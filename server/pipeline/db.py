# pipeline/db.py
# Neo4j driver wrapper — all graph read/write operations go through here.
# Usage:
#   from pipeline.db import GraphDB
#   with GraphDB() as db:
#       db.write_app(app_node)
#       findings = db.get_findings(app_id="com.example.app")

from __future__ import annotations

import uuid
from contextlib import contextmanager
from dataclasses import dataclass, field
from datetime import datetime
from typing import Any, Generator

from neo4j import GraphDatabase, Driver, Session
from neo4j.exceptions import ServiceUnavailable

import sys
import os

sys.path.insert(0, os.path.join(os.path.dirname(__file__), ".."))
from config.settings import neo4j_cfg


# ── Data models (plain dataclasses — no ORM overhead) ────────────────────


@dataclass
class AppNode:
    app_id: str  # e.g. com.example.app
    name: str
    platform: str  # "android" | "ios"
    version: str
    obfuscated: bool
    obfuscation_technique: str = (
        "none"  # none|rename|string-encrypt|control-flow|packing
    )
    apk_path: str = ""
    analysed_at: str = field(default_factory=lambda: datetime.utcnow().isoformat())


@dataclass
class ComponentNode:
    component_id: str  # {app_id}::{technique}::{class_name}
    app_id: str
    class_name: str
    component_type: str  # activity|service|receiver|provider|custom
    exported: bool
    permissions: list[str] = field(default_factory=list)
    obfuscation_technique: str = "none"
    from_manifest: bool = False  # True = real runtime name from manifest


@dataclass
class MethodNode:
    method_id: str  # {class_name}::{method_name}{descriptor}
    app_id: str
    class_name: str
    method_name: str
    descriptor: str  # JVM type descriptor
    is_entry_point: bool = False
    is_sink: bool = False
    sink_type: str = ""  # crypto|network|file|ipc|log


@dataclass
class FindingNode:
    finding_id: str = field(default_factory=lambda: str(uuid.uuid4()))
    app_id: str = ""
    title: str = ""
    description: str = ""
    source: str = ""  # static|dynamic|fuzzing
    severity: str = "MEDIUM"  # CRITICAL|HIGH|MEDIUM|LOW|INFO
    cwe_id: str = ""
    obfuscated: bool = False
    obfuscation_technique: str = "none"
    platform: str = "android"
    evidence: str = ""
    component_id: str = ""
    method_id: str = ""
    confidence: float = 0.8
    created_at: str = field(default_factory=lambda: datetime.utcnow().isoformat())


# ── Graph DB wrapper ──────────────────────────────────────────────────────


class GraphDB:
    """Neo4j driver wrapper. Use as context manager or call close() manually."""

    def __init__(self):
        self._driver: Driver = GraphDatabase.driver(
            neo4j_cfg.uri,
            auth=(neo4j_cfg.user, neo4j_cfg.password),
        )

    def close(self):
        self._driver.close()

    def __enter__(self) -> "GraphDB":
        return self

    def __exit__(self, *_):
        self.close()

    def verify(self) -> bool:
        """Ping the database. Returns True if reachable."""
        try:
            self._driver.verify_connectivity()
            return True
        except ServiceUnavailable:
            return False

    @contextmanager
    def _session(self) -> Generator[Session, None, None]:
        with self._driver.session() as s:
            yield s

    # ── Write operations ──────────────────────────────────────────────────

    def write_app(self, app: AppNode) -> None:
        with self._session() as s:
            s.run(
                """
                MERGE (a:App {appId: $appId})
                SET a.name               = $name,
                    a.platform           = $platform,
                    a.version            = $version,
                    a.obfuscated         = $obfuscated,
                    a.obfuscationTech    = $obfuscationTech,
                    a.apkPath            = $apkPath,
                    a.analysedAt         = $analysedAt
            """,
                appId=app.app_id,
                name=app.name,
                platform=app.platform,
                version=app.version,
                obfuscated=app.obfuscated,
                obfuscationTech=app.obfuscation_technique,
                apkPath=app.apk_path,
                analysedAt=app.analysed_at,
            )

    def write_component(self, comp: ComponentNode) -> None:
        with self._session() as s:
            s.run(
                """
                MERGE (c:Component {componentId: $cid})
                SET c.appId              = $appId,
                    c.className          = $className,
                    c.componentType      = $componentType,
                    c.exported           = $exported,
                    c.permissions        = $permissions,
                    c.obfuscationTech    = $tech,
                    c.fromManifest       = $fromManifest
                WITH c
                MATCH (a:App {appId: $appId})
                MERGE (a)-[:HAS_COMPONENT]->(c)
            """,
                cid=comp.component_id,
                appId=comp.app_id,
                className=comp.class_name,
                componentType=comp.component_type,
                exported=comp.exported,
                permissions=comp.permissions,
                tech=comp.obfuscation_technique,
                fromManifest=comp.from_manifest,
            )

    def write_method(self, method: MethodNode) -> None:
        with self._session() as s:
            s.run(
                """
                MERGE (m:Method {methodId: $mid})
                SET m.appId        = $appId,
                    m.className    = $className,
                    m.methodName   = $methodName,
                    m.descriptor   = $descriptor,
                    m.isEntryPoint = $isEntryPoint,
                    m.isSink       = $isSink,
                    m.sinkType     = $sinkType
                WITH m
                MATCH (a:App {appId: $appId})
                MERGE (a)-[:HAS_METHOD]->(m)
            """,
                mid=method.method_id,
                appId=method.app_id,
                className=method.class_name,
                methodName=method.method_name,
                descriptor=method.descriptor,
                isEntryPoint=method.is_entry_point,
                isSink=method.is_sink,
                sinkType=method.sink_type,
            )

    def write_call_edge(
        self,
        caller_id: str,
        callee_id: str,
        callee_is_sink: bool = False,
        callee_sink_type: str = "",
        callee_app_id: str = "",
    ) -> None:
        """
        Write a CALLS edge between caller and callee.
        If the callee does not exist (e.g. it is an external library sink),
        it is created as a Method node with isSink=True so taint paths
        can traverse from app entry points through to external sinks.
        """
        with self._session() as s:
            # MERGE the callee — creates it if missing (external sink case)
            s.run(
                """
                MERGE (callee:Method {methodId: $calleeId})
                ON CREATE SET
                    callee.appId      = $appId,
                    callee.className  = $className,
                    callee.methodName = $methodName,
                    callee.descriptor = "()",
                    callee.isSink     = $isSink,
                    callee.sinkType   = $sinkType,
                    callee.isEntryPoint = false
                WITH callee
                MATCH (caller:Method {methodId: $callerId})
                MERGE (caller)-[:CALLS]->(callee)
            """,
                calleeId=callee_id,
                callerId=caller_id,
                appId=callee_app_id or caller_id.split("::")[0],
                className=callee_id.split("::")[0],
                methodName=callee_id.split("::")[-1].split("(")[0],
                isSink=callee_is_sink,
                sinkType=callee_sink_type,
            )

    def write_finding(self, finding: FindingNode) -> None:
        # Use deterministic ID so re-running doesn't create duplicates
        import hashlib

        stable_id = hashlib.sha256(
            f"{finding.app_id}:{finding.title}:{finding.source}:"
            f"{finding.obfuscation_technique}:{finding.cwe_id}".encode()
        ).hexdigest()[:24]

        with self._session() as s:
            s.run(
                """
                MERGE (f:Finding {findingId: $fid})
                SET f.appId               = $appId,
                    f.title               = $title,
                    f.description         = $description,
                    f.source              = $source,
                    f.severity            = $severity,
                    f.cweId               = $cweId,
                    f.obfuscated          = $obfuscated,
                    f.obfuscationTech     = $obfuscationTech,
                    f.platform            = $platform,
                    f.evidence            = $evidence,
                    f.confidence          = $confidence,
                    f.createdAt           = $createdAt
                WITH f
                MATCH (a:App {appId: $appId})
                MERGE (a)-[:HAS_FINDING]->(f)
            """,
                fid=stable_id,
                appId=finding.app_id,
                title=finding.title,
                description=finding.description,
                source=finding.source,
                severity=finding.severity,
                cweId=finding.cwe_id,
                obfuscated=finding.obfuscated,
                obfuscationTech=finding.obfuscation_technique or "none",
                platform=finding.platform,
                evidence=finding.evidence,
                confidence=finding.confidence,
                createdAt=finding.created_at,
            )

            # Link to Vulnerability type if CWE provided
            if finding.cwe_id:
                s.run(
                    """
                    MATCH (f:Finding {findingId: $fid})
                    MATCH (v:Vulnerability {cweId: $cweId})
                    MERGE (f)-[:INSTANCE_OF]->(v)
                """,
                    fid=finding.finding_id,
                    cweId=finding.cwe_id,
                )

            # Link to Obfuscation node if obfuscated
            if finding.obfuscated and finding.obfuscation_technique != "none":
                s.run(
                    """
                    MATCH (f:Finding {findingId: $fid})
                    MATCH (o:Obfuscation {obfuscId: $obfuscId})
                    MERGE (f)-[:MASKED_BY]->(o)
                """,
                    fid=finding.finding_id,
                    obfuscId=finding.obfuscation_technique,
                )

    def write_enables_edge(
        self, from_finding_id: str, to_finding_id: str, reason: str = ""
    ) -> None:
        """Link two findings as a vulnerability chain."""
        with self._session() as s:
            s.run(
                """
                MATCH (f1:Finding {findingId: $fid1})
                MATCH (f2:Finding {findingId: $fid2})
                MERGE (f1)-[:ENABLES {reason: $reason}]->(f2)
            """,
                fid1=from_finding_id,
                fid2=to_finding_id,
                reason=reason,
            )

    # ── Read / query operations ───────────────────────────────────────────

    def get_findings(
        self, app_id: str, source: str | None = None, obfuscated: bool | None = None
    ) -> list[dict[str, Any]]:
        """Return findings for an app, optionally filtered."""
        filters = "WHERE f.appId = $appId"
        params: dict[str, Any] = {"appId": app_id}
        if source:
            filters += " AND f.source = $source"
            params["source"] = source
        if obfuscated is not None:
            filters += " AND f.obfuscated = $obfuscated"
            params["obfuscated"] = obfuscated

        with self._session() as s:
            result = s.run(f"MATCH (f:Finding) {filters} RETURN f", **params)
            return [dict(r["f"]) for r in result]

    def get_taint_paths(
        self, app_id: str, max_depth: int = 10, technique: str = "none"
    ) -> list[dict[str, Any]]:
        """Find all call paths from entry points to sinks for a specific technique."""
        depth = int(max_depth)
        query = f"""
            MATCH path = (entry:Method {{appId: $appId, isEntryPoint: true,
                                         obfuscationTech: $tech}})
                         -[:CALLS*1..{depth}]->
                         (sink:Method {{appId: $appId, isSink: true,
                                        obfuscationTech: $tech}})
            RETURN
              entry.methodId   AS entryMethod,
              sink.methodId    AS sinkMethod,
              sink.sinkType    AS sinkType,
              length(path)     AS hopCount,
              [n IN nodes(path) | n.methodId] AS pathNodes
            ORDER BY hopCount
        """
        with self._session() as s:
            result = s.run(query, appId=app_id, tech=technique)
            rows = [dict(r) for r in result]
            # Fallback to unfiltered if technique-specific returns nothing
            if not rows and technique != "none":
                result2 = s.run(
                    query.replace(
                        "obfuscationTech: $tech}}\n                         -[:CALLS",
                        "}}\n                         -[:CALLS",
                    ).replace(
                        "obfuscationTech: $tech}})",
                        "}}\n                                        )",
                    ),
                    appId=app_id,
                    tech=technique,
                )
            return rows

    def get_obfuscation_comparison(self) -> list[dict[str, Any]]:
        """
        Core research query — for each vulnerability type and obfuscation
        technique, count findings detected vs missed across all apps.
        """
        with self._session() as s:
            result = s.run(
                """
                MATCH (f:Finding)-[:INSTANCE_OF]->(v:Vulnerability)
                OPTIONAL MATCH (f)-[:MASKED_BY]->(o:Obfuscation)
                RETURN
                  v.name                          AS vulnType,
                  v.cweId                         AS cweId,
                  f.source                        AS analysisTrack,
                  COALESCE(o.technique, "none")   AS obfuscTechnique,
                  COUNT(f)                        AS findingCount,
                  AVG(f.confidence)               AS avgConfidence
                ORDER BY vulnType, obfuscTechnique
            """
            )
            return [dict(r) for r in result]

    def get_vuln_chains(self, app_id: str) -> list[dict[str, Any]]:
        """Return all multi-hop finding chains for an app."""
        with self._session() as s:
            result = s.run(
                """
                MATCH chain = (f1:Finding {appId: $appId})-[:ENABLES*1..5]->(fn:Finding)
                WHERE NOT ()-[:ENABLES]->(f1)
                RETURN
                  f1.findingId AS chainStart,
                  fn.findingId AS chainEnd,
                  length(chain) AS chainLength,
                  [n IN nodes(chain) | n.title] AS steps
                ORDER BY chainLength DESC
            """,
                appId=app_id,
            )
            return [dict(r) for r in result]

    # ── CWE canonical titles ──────────────────────────────────────────────

    # Maps CWE ID → canonical short title used consistently across all tracks
    # Static may say "Taint path to rawQuery", dynamic says "SQL injection at runtime"
    # Both are CWE-89 — this gives the canonical title for reports
    CWE_TITLES: dict[str, str] = {
        "CWE-89": "SQL Injection",
        "CWE-312": "Cleartext Storage of Sensitive Information",
        "CWE-327": "Use of Broken or Risky Cryptographic Algorithm",
        "CWE-532": "Insertion of Sensitive Information into Log File",
        "CWE-319": "Cleartext Transmission of Sensitive Information",
        "CWE-295": "Improper Certificate Validation",
        "CWE-749": "Exposed Dangerous Method or Function",
        "CWE-284": "Improper Access Control",
        "CWE-798": "Use of Hard-coded Credentials",
        "CWE-22": "Path Traversal",
        "CWE-79": "Cross-site Scripting",
        "CWE-200": "Exposure of Sensitive Information",
        "CWE-276": "Incorrect Default Permissions",
        "CWE-311": "Missing Encryption of Sensitive Data",
        "CWE-338": "Use of Cryptographically Weak PRNG",
        "CWE-400": "Uncontrolled Resource Consumption",
        "CWE-693": "Protection Mechanism Failure",
        "CWE-20": "Improper Input Validation",
    }

    def get_canonical_title(self, cwe_id: str) -> str:
        """Return the canonical vulnerability title for a CWE ID."""
        return self.CWE_TITLES.get(cwe_id, cwe_id)

    def write_activity_crash(
        self,
        app_id: str,
        activity_class: str,
        technique: str,
        reason: str = "",
    ) -> None:
        """
        Record an activity that crashed during dynamic testing.
        Stored as a Finding (CWE-693) and linked to the activity Component.
        """
        import hashlib

        finding_id = hashlib.sha256(
            f"{app_id}:{activity_class}:{technique}:crash".encode()
        ).hexdigest()[:24]

        node = FindingNode(
            app_id=app_id,
            title=f"Activity crash: {activity_class.split('.')[-1]}",
            description=(
                f"Activity {activity_class} crashed during dynamic analysis "
                f"under {technique} obfuscation. "
                f"Reason: {reason or 'unknown'}"
            ),
            source="dynamic",
            severity="HIGH",
            cwe_id="CWE-693",
            obfuscated=technique != "none",
            obfuscation_technique=technique,
            platform="android",
            evidence=(
                f"[ActivityCrash/{technique}] "
                f"{activity_class.split('.')[-1]} "
                f"failed to launch or crashed during injection"
            ),
            confidence=1.0,
        )
        self.write_finding(node)

        # Also tag the Component node as crashed
        with self._session() as s:
            s.run(
                """
                MATCH (c:Component {appId:$app_id, className:$cls})
                SET c.crashedOnTechnique = coalesce(
                    c.crashedOnTechnique, []) + [$tech],
                    c.lastCrashReason = $reason
            """,
                app_id=app_id,
                cls=activity_class,
                tech=technique,
                reason=reason or "",
            )

    def get_server_requests(
        self,
        app_id: str | None = None,
        endpoint: str | None = None,
        min_status: int = 0,
        crashes_only: bool = False,
        limit: int = 100,
    ) -> list[dict]:
        """
        Query ServerRequestNode entries written by the FastAPI middleware.
        Used by correlation_agent to correlate client-side events with
        server-side behaviour (e.g. SQL injection → 500 crash on /auth/login).
        """
        filters = []
        params: dict = {"limit": limit}
        if crashes_only:
            filters.append("r.isCrash = true")
        if min_status > 0:
            filters.append("r.statusCode >= $min_status")
            params["min_status"] = min_status
        if endpoint:
            filters.append("r.endpoint CONTAINS $endpoint")
            params["endpoint"] = endpoint

        where = ("WHERE " + " AND ".join(filters)) if filters else ""

        with self._session() as s:
            rows = s.run(
                f"""
                MATCH (r:ServerRequestNode)
                {where}
                RETURN r.requestId  AS requestId,
                       r.endpoint   AS endpoint,
                       r.method     AS method,
                       r.statusCode AS statusCode,
                       r.requestBody  AS requestBody,
                       r.responseBody AS responseBody,
                       r.duration   AS duration,
                       r.isCrash    AS isCrash,
                       r.stackTrace AS stackTrace,
                       r.timestamp  AS timestamp
                ORDER BY r.timestamp DESC
                LIMIT $limit
            """,
                **params,
            )
            return [dict(r) for r in rows]

    def get_server_crashes(self, limit: int = 50) -> list[dict]:
        """Return ServerCrashNode entries — unique crash signatures."""
        with self._session() as s:
            rows = s.run(
                """
                MATCH (c:ServerCrashNode)
                RETURN c.crashId   AS crashId,
                       c.endpoint  AS endpoint,
                       c.stackTrace AS stackTrace,
                       c.timestamp AS timestamp,
                       c.requestId AS requestId
                ORDER BY c.timestamp DESC
                LIMIT $limit
            """,
                limit=limit,
            )
            return [dict(r) for r in rows]

    def stats(self) -> dict[str, int]:
        """Quick summary counts for health checks."""
        with self._session() as s:
            counts = {}
            for label in [
                "App",
                "Component",
                "Method",
                "Finding",
                "Vulnerability",
                "MASVSRule",
            ]:
                r = s.run(f"MATCH (n:{label}) RETURN count(n) AS c")
                counts[label] = r.single()["c"]
            return counts

    # ── Replay script storage ──────────────────────────────────────────────

    def write_replay_script(
        self,
        app_id: str,
        technique: str,
        backend: str,
        model: str,
        script_js: str,
        verified: bool,
        verification_score: float,
        attempt: int,
        findings_triggered: int = 0,
        script_type: str = "injection",  # injection | monitoring | generated
    ) -> str:
        """
        Store a Frida script as a ReplayScript node.
        Links to App node and optionally to dynamic Finding nodes.

        script_type:
          - injection:   handcrafted injection_hooks.js
          - generated:   LLM-generated app-specific hooks
          - monitoring:  passive hooks (crypto, network, storage)
        """
        import hashlib, datetime

        script_id = hashlib.sha256(
            f"{app_id}:{technique}:{script_type}:{script_js[:200]}".encode()
        ).hexdigest()[:16]

        with self._session() as s:
            s.run(
                """
                MERGE (r:ReplayScript {scriptId: $sid})
                SET r.appId             = $app_id,
                    r.technique         = $technique,
                    r.backend           = $backend,
                    r.model             = $model,
                    r.scriptJs          = $script_js,
                    r.verified          = $verified,
                    r.verificationScore = $score,
                    r.attempt           = $attempt,
                    r.findingsTriggered = $findings,
                    r.createdAt         = $created,
                    r.scriptSize        = $size,
                    r.scriptType        = $stype
                WITH r
                MATCH (a:App {appId: $app_id})
                MERGE (a)-[:HAS_REPLAY_SCRIPT]->(r)
            """,
                sid=script_id,
                app_id=app_id,
                technique=technique,
                backend=backend,
                model=model,
                script_js=script_js,
                verified=verified,
                score=verification_score,
                attempt=attempt,
                findings=findings_triggered,
                created=datetime.datetime.utcnow().isoformat(),
                size=len(script_js),
                stype=script_type,
            )
        return script_id

    def link_script_to_findings(
        self, script_id: str, app_id: str, technique: str
    ) -> int:
        """
        Link a ReplayScript to all dynamic findings it triggered.
        Creates TRIGGERED relationship: ReplayScript-[:TRIGGERED]->Finding
        Returns number of findings linked.
        """
        with self._session() as s:
            r = s.run(
                """
                MATCH (r:ReplayScript {scriptId: $sid})
                MATCH (f:Finding {appId: $app_id, source: 'dynamic',
                                  obfuscationTech: $tech})
                MERGE (r)-[:TRIGGERED]->(f)
                RETURN count(f) AS n
            """,
                sid=script_id,
                app_id=app_id,
                tech=technique,
            )
            row = r.single()
            return row["n"] if row else 0

    def update_script_findings_count(self, app_id: str, technique: str) -> None:
        """
        Update findingsTriggered count on ReplayScript after dynamic run.
        Also links script to all findings it triggered.
        """
        with self._session() as s:
            # Count dynamic findings for this technique
            r = s.run(
                """
                MATCH (f:Finding {appId:$id, source:'dynamic',
                                  obfuscationTech:$tech})
                RETURN count(DISTINCT f.title + f.cweId) AS n
            """,
                id=app_id,
                tech=technique,
            )
            row = r.single()
            count = row["n"] if row else 0

            # Update all replay scripts for this technique
            s.run(
                """
                MATCH (r:ReplayScript {appId:$id, technique:$tech})
                SET r.findingsTriggered = $n
                WITH r
                MATCH (f:Finding {appId:$id, source:'dynamic',
                                  obfuscationTech:$tech})
                MERGE (r)-[:TRIGGERED]->(f)
            """,
                id=app_id,
                tech=technique,
                n=count,
            )

    def get_replay_scripts(
        self, app_id: str, technique: str | None = None
    ) -> list[dict]:
        """Retrieve replay scripts, optionally filtered by technique."""
        with self._session() as s:
            query = (
                """
                MATCH (a:App {appId:$id})-[:HAS_REPLAY_SCRIPT]->(r:ReplayScript)
                """
                + ("WHERE r.technique = $tech\n" if technique else "")
                + """
                RETURN r.scriptId AS scriptId, r.technique AS technique,
                       r.backend AS backend, r.model AS model,
                       r.verified AS verified, r.verificationScore AS score,
                       r.attempt AS attempt, r.findingsTriggered AS findings,
                       r.createdAt AS createdAt, r.scriptSize AS size,
                       r.scriptJs AS scriptJs
                ORDER BY r.createdAt DESC
            """
            )
            params = {"id": app_id}
            if technique:
                params["tech"] = technique
            return [dict(row) for row in s.run(query, **params)]

    def get_replay_script_js(self, app_id: str, technique: str) -> str | None:
        """Get the most recent verified script JS for a technique."""
        scripts = self.get_replay_scripts(app_id, technique)
        verified = [s for s in scripts if s.get("verified")]
        return (verified or scripts or [{}])[0].get("scriptJs")

    # ── Vulnerability context (static → dynamic bridge) ───────────────────

    def write_vulnerability_context(
        self,
        app_id: str,
        activity_class: str,
        cwe_id: str,
        sink_method: str,
        sink_type: str,
        entry_method: str,
        input_fields: list[str],
        suggested_payloads: list[str],
        obfuscation_technique: str = "none",
        renamed_class: str = "",  # DEX-level name if ClassRename obfuscated it
    ) -> None:
        """
        Write a VulnerabilityContext node linking:
          Activity → vulnerability → sink method → input fields → payloads
        This is the static→dynamic bridge used by the script generator.
        """
        import hashlib

        # Include technique in hash so each technique gets its own context node
        ctx_id = hashlib.sha256(
            f"{app_id}:{activity_class}:{cwe_id}:{sink_method}:{obfuscation_technique}".encode()
        ).hexdigest()[:16]

        with self._session() as s:
            s.run(
                """
                MERGE (v:VulnerabilityContext {ctxId: $cid})
                SET v.appId              = $app_id,
                    v.activityClass      = $activity,
                    v.activityShort      = $short,
                    v.cweId              = $cwe,
                    v.sinkMethod         = $sink_method,
                    v.sinkType           = $sink_type,
                    v.entryMethod        = $entry_method,
                    v.inputFields        = $fields,
                    v.suggestedPayloads  = $payloads,
                    v.obfuscationTech    = $tech,
                    v.renamedClass       = $renamed_class
                WITH v
                MATCH (a:App {appId: $app_id})
                MERGE (a)-[:HAS_VULN_CONTEXT]->(v)
            """,
                cid=ctx_id,
                app_id=app_id,
                activity=activity_class,
                short=activity_class.split(".")[-1],
                cwe=cwe_id,
                sink_method=sink_method,
                sink_type=sink_type,
                entry_method=entry_method,
                fields=input_fields,
                payloads=suggested_payloads,
                tech=obfuscation_technique,
                renamed_class=renamed_class or "",
            )

    def get_vulnerability_contexts(
        self,
        app_id: str,
        obfuscation_technique: str = "none",
    ) -> list[dict]:
        """
        Get all vulnerability contexts for an app variant.
        Used by the Frida script generator to create targeted injections.
        """
        with self._session() as s:
            r = s.run(
                """
                MATCH (a:App {appId:$id})-[:HAS_VULN_CONTEXT]->(v:VulnerabilityContext)
                WHERE v.obfuscationTech = $tech
                RETURN v.activityClass     AS activityClass,
                       v.activityShort     AS activityShort,
                       v.cweId             AS cweId,
                       v.sinkMethod        AS sinkMethod,
                       v.sinkType          AS sinkType,
                       v.entryMethod       AS entryMethod,
                       v.inputFields       AS inputFields,
                       v.suggestedPayloads AS suggestedPayloads,
                       v.renamedClass      AS renamedClass
                ORDER BY v.sinkType
            """,
                id=app_id,
                tech=obfuscation_technique,
            )
            return [dict(row) for row in r]
