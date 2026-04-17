#!/usr/bin/env python3
# pipeline/static/vuln_context_builder.py
#
# Builds VulnerabilityContext nodes in Neo4j by linking:
#   Static finding (CWE) → Activity class → Taint path → Sink method
#                        → Input field names → Suggested payloads
#
# This is the static→dynamic bridge:
#   Static analysis finds WHERE vulnerabilities are (method + line)
#   This builder maps them to WHICH fields trigger them (editText names)
#   Dynamic analysis uses this to type payloads into the RIGHT fields
#
# Run after static analysis:
#   python -m pipeline.static.vuln_context_builder --app-id jakhar.aseem.diva

from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).parent.parent.parent))

from pipeline.db import GraphDB

try:
    from rich.console import Console

    console = Console()

    def log(msg: str, style: str = "") -> None:
        console.print(f"[{style}]{msg}[/{style}]" if style else msg)

except ImportError:

    def log(msg: str, style: str = "") -> None:  # type: ignore
        print(msg)


# ── Payload catalogue by sink type ────────────────────────────────────────

PAYLOADS_BY_SINK = {
    "db": [
        "' OR '1'='1",
        "1 UNION SELECT null,null,null--",
        "'; DROP TABLE users--",
        "' OR SLEEP(3)--",
    ],
    "file": [
        "../../../etc/passwd",
        "/sdcard/../data/data/jakhar.aseem.diva/databases/",
        "sensitive_injected_data",
        "%2e%2e%2f%2e%2e%2fetc%2fpasswd",
    ],
    "crypto": [
        "0000000000000000",
        "weak_key_injected_test",
        "AAAAAAAAAAAAAAAA",
    ],
    "log": [
        "4111111111111111",
        "supersecret123",
        "sensitive_log_data",
    ],
    "network": [
        "http://injection-test.evil.com/steal?data=",
        "javascript:alert(document.cookie)",
        "file:///etc/passwd",
    ],
    "ipc": [
        "content://jakhar.aseem.diva.provider/../../../data",
        "file:///data/data/jakhar.aseem.diva/",
    ],
    "default": [
        "' OR '1'='1",
        "injection_test_payload",
        "<script>alert(1)</script>",
    ],
}

# ── Known field mappings for DIVA ─────────────────────────────────────────
# Maps activity short name → list of EditText field hints/IDs
# Derived from DIVA source + static analysis of XML layouts

KNOWN_FIELD_MAPPINGS = {
    "SQLInjectionActivity": {
        "fields": ["Enter user name to search"],
        "button": "SEARCH",
        "cwe": "CWE-89",
    },
    "SQLInjection2Activity": {
        "fields": ["Enter user name to search"],
        "button": "ACCESS",
        "cwe": "CWE-89",
    },
    "InsecureDataStorage1Activity": {
        "fields": [
            "Enter 3rd party service user name",
            "Enter 3rd party service password",
        ],
        "button": "SAVE",
        "cwe": "CWE-312",
    },
    "InsecureDataStorage2Activity": {
        "fields": [
            "Enter 3rd party service user name",
            "Enter 3rd party service password",
        ],
        "button": "SAVE",
        "cwe": "CWE-312",
    },
    "InsecureDataStorage3Activity": {
        "fields": [
            "Enter 3rd party service user name",
            "Enter 3rd party service password",
        ],
        "button": "SAVE",
        "cwe": "CWE-312",
    },
    "InsecureDataStorage4Activity": {
        "fields": [
            "Enter 3rd party service user name",
            "Enter 3rd party service password",
        ],
        "button": "SAVE",
        "cwe": "CWE-312",
    },
    "LogActivity": {
        "fields": ["Enter your credit card number"],
        "button": "CHECKOUT",
        "cwe": "CWE-532",
    },
    "HardcodeActivity": {
        "fields": ["Enter the vendor key"],
        "button": "ACCESS",
        "cwe": "CWE-798",
    },
    "Hardcode2Activity": {
        "fields": ["Enter the vendor key"],
        "button": "ACCESS",
        "cwe": "CWE-798",
    },
    "InputValidation1Activity": {
        "fields": ["Enter the website name"],
        "button": "VIEW",
        "cwe": "CWE-79",
    },
    "InputValidation2URISchemeActivity": {
        "fields": ["Enter the website name"],
        "button": "VIEW",
        "cwe": "CWE-939",
    },
    "InputValidation3Activity": {
        "fields": ["Enter Launch Code for WOMD"],
        "button": "LAUNCH",
        "cwe": "CWE-89",
    },
    "APICredsActivity": {
        "fields": [],
        "button": "CHECK",
        "cwe": "CWE-798",
    },
    "APICreds2Activity": {
        "fields": [],
        "button": "CHECK",
        "cwe": "CWE-798",
    },
    "AccessControl1Activity": {
        "fields": [],
        "button": "VIEW API CREDENTIALS",
        "cwe": "CWE-284",
    },
    "AccessControl2Activity": {
        "fields": ["Enter PIN"],
        "button": "VIEW API CREDENTIALS",
        "cwe": "CWE-284",
    },
    "AccessControl3NotesActivity": {
        "fields": ["Note Title", "Note"],
        "button": "SAVE",
        "cwe": "CWE-284",
    },
}


# ── Helper functions ──────────────────────────────────────────────────────


def _cwe_for_sink(sink_type: str) -> str:
    """Return the most relevant CWE for a given sink type."""
    return {
        "db": "CWE-89",
        "file": "CWE-312",
        "crypto": "CWE-327",
        "log": "CWE-532",
        "network": "CWE-319",
        "ipc": "CWE-284",
    }.get(sink_type, "CWE-20")


def _sink_type_for_cwe(cwe: str) -> str:
    """Return the most relevant sink type for a given CWE."""
    return {
        "CWE-89": "db",
        "CWE-312": "file",
        "CWE-327": "crypto",
        "CWE-532": "log",
        "CWE-319": "network",
        "CWE-284": "ipc",
        "CWE-79": "network",
        "CWE-798": "crypto",
        "CWE-749": "ipc",
        "CWE-939": "ipc",
        "CWE-276": "file",
    }.get(cwe, "default")


# ── Context builder ────────────────────────────────────────────────────────


def build_vulnerability_contexts(
    app_id: str,
    obfuscation_technique: str = "none",
    class_mapping_path: str | None = None,
) -> int:
    """
    Build one VulnerabilityContext per activity in 3 phases:
    1. Taint path entries (precise — entry method + sink known)
    2. KNOWN_FIELD_MAPPINGS matched to findings (field-aware)
    3. All remaining exported activities (generic — nothing missed)

    class_mapping_path: optional path to structural hash mapping JSON
        e.g. reports/class_mapping_rename.json
        Produced by: python -m pipeline.static.structural_hasher
        When provided, original class names are resolved to their renamed
        equivalents, improving detection for ClassRename variants.

    Returns number of contexts written.
    """
    db = GraphDB()
    count = 0
    seen: set[str] = set()

    log(f"\n[bold]Building vulnerability contexts: {app_id}[/bold]")
    log(f"  Technique: {obfuscation_technique}")

    # ── Load structural hash mapping (optional) ───────────────────────────────
    # Maps original short class names → obfuscated short class names
    # e.g. {"SQLInjectionActivity": {"obfuscated": "p5de75165", ...}}
    struct_map: dict[str, str] = {}  # original_short → obfuscated_short
    struct_map_rev: dict[str, str] = {}  # obfuscated_short → original_short

    # Auto-detect mapping file for rename technique if not specified
    if class_mapping_path is None and obfuscation_technique == "rename":
        auto_path = (
            Path(__file__).parent.parent.parent
            / "reports"
            / "class_mapping_rename.json"
        )
        if auto_path.exists():
            class_mapping_path = str(auto_path)
            log(f"  Auto-detected mapping: {auto_path}")

    if class_mapping_path and Path(class_mapping_path).exists():
        try:
            raw_map = json.loads(Path(class_mapping_path).read_text())
            for orig, info in raw_map.items():
                obs = (
                    info.get("obfuscated", "") if isinstance(info, dict) else str(info)
                )
                if obs:
                    struct_map[orig] = obs
                    struct_map_rev[obs] = orig
            log(f"  Structural mapping loaded: {len(struct_map)} class pairs")
        except Exception as e:
            log(f"  [WARN] Could not load mapping: {e}", style="yellow")
    elif obfuscation_technique == "rename":
        log(
            f"  [INFO] No structural mapping — run structural_hasher first "
            f"for better rename detection",
            style="yellow",
        )

    log(f"\n[bold]Building vulnerability contexts: {app_id}[/bold]")
    log(f"  Technique: {obfuscation_technique}")

    try:
        taint_paths = db.get_taint_paths(
            app_id, max_depth=8, technique=obfuscation_technique
        )
        log(f"  Taint paths found: {len(taint_paths)}")

        with db._session() as s:
            findings_r = s.run(
                """
                MATCH (f:Finding {appId:$id, source:'static'})
                WHERE f.obfuscationTech = $tech
                   OR f.obfuscationTech IS NULL
                   OR f.obfuscationTech = ''
                RETURN f.cweId AS cwe, f.title AS title,
                       f.evidence AS evidence, f.severity AS severity
            """,
                id=app_id,
                tech=obfuscation_technique,
            )
            findings = [dict(r) for r in findings_r]

            comps_r = s.run(
                """
                MATCH (a:App {appId:$id})-[:HAS_COMPONENT]->(c:Component)
                WHERE c.componentType = 'activity'
                  AND (c.obfuscationTech = $tech OR c.obfuscationTech IS NULL)
                RETURN c.className AS className, c.exported AS exported,
                       c.fromManifest AS fromManifest
            """,
                id=app_id,
                tech=obfuscation_technique,
            )
            all_comps = [dict(r) for r in comps_r]

            # Prefer manifest-sourced class names over jadx-decompiled names.
            # jadx renames packages (e.g. ui → p003ui) which breaks Java.choose().
            # Manifest names are always the real runtime names.
            manifest_activities = [
                a for a in all_comps if a.get("fromManifest") is True
            ]
            raw_activities = manifest_activities if manifest_activities else all_comps

            # If no fromManifest flag, filter out jadx package-renamed classes.
            # Pattern: p003ui, p001data etc. (jadx prefix for renamed packages)
            if not manifest_activities:
                import re as _re_jadx

                filtered = [
                    a
                    for a in raw_activities
                    if not _re_jadx.search(
                        r"\.p\d{3}[a-zA-Z]", a.get("className", "") or ""
                    )
                ]
                if filtered:
                    raw_activities = filtered

        # Filter out obfuscated class names (pe8244c8e) for non-ClassRename techniques
        # These leak into Neo4j from the rename variant's graph population
        import re as _re_filt

        if obfuscation_technique != "rename":
            all_activities = [
                a
                for a in raw_activities
                if not _re_filt.match(
                    r"^p[0-9a-f]{6,}$", (a.get("className", "") or "").split(".")[-1]
                )
            ]
            if len(all_activities) < len(raw_activities):
                log(
                    f"  Filtered {len(raw_activities)-len(all_activities)} "
                    f"obfuscated names (from rename variant)"
                )
        else:
            all_activities = raw_activities

        log(f"  Static findings: {len(findings)}")
        log(f"  Activities: {len(all_activities)}")

        # Build activity lookup: short_name → full class name
        # all_activities is list of dicts {className: ..., exported: ...}
        activity_map = {}
        for c in all_activities:
            cls = c.get("className", "") if isinstance(c, dict) else c
            if cls:
                activity_map[cls.split(".")[-1]] = cls

        # Also load original (none-technique) activity map for reverse mapping
        # of renamed classes (pe8244c8e → LogActivity)
        activity_map_none = dict(activity_map)  # start with current
        if obfuscation_technique != "none":
            try:
                with db._session() as s:
                    r = s.run(
                        """
                        MATCH (a:App {appId:$id})-[:HAS_COMPONENT]->(c:Component)
                        WHERE c.componentType = 'activity'
                          AND c.obfuscationTech = 'none'
                        RETURN c.className AS cls
                    """,
                        id=app_id,
                    )
                    for row in r:
                        cls = row["cls"]
                        if cls:
                            activity_map_none[cls.split(".")[-1]] = cls
            except Exception:
                pass

        # Build findings lookup: group by CWE and by activity name in evidence
        findings_by_cwe: dict[str, list] = {}
        findings_by_activity: dict[str, list] = {}
        for f in findings:
            cwe = f.get("cwe", "") or ""
            evidence = f.get("evidence", "") or ""
            if cwe:
                findings_by_cwe.setdefault(cwe, []).append(f)
            # Check if evidence mentions a specific activity
            for short in activity_map:
                if short in evidence:
                    findings_by_activity.setdefault(short, []).append(f)

        # ── Phase 0: Dynamic context from Neo4j findings (app-agnostic) ──────
        # Primary path for apps NOT in KNOWN_FIELD_MAPPINGS.
        # Builds contexts purely from static findings + activity list.
        # Works for any app without any hardcoded knowledge.
        app_in_known_map = any(short in KNOWN_FIELD_MAPPINGS for short in activity_map)

        # Framework activity prefixes to skip — not app-owned screens
        _FRAMEWORK_PREFIXES = (
            "androidx.",
            "android.",
            "com.google.",
            "kotlin.",
            "com.android.",
            "org.jetbrains.",
        )

        def _is_app_activity(cls: str) -> bool:
            if not cls:
                return False
            for prefix in _FRAMEWORK_PREFIXES:
                if cls.startswith(prefix):
                    return False
            return True

        if not app_in_known_map:
            log(f"  [Phase 0] Unknown app — building contexts from findings")
            # Only use app-owned activities
            app_activities = {
                short: full_cls
                for short, full_cls in activity_map.items()
                if _is_app_activity(full_cls)
            }
            if not app_activities:
                # Fallback: use all if none pass filter
                app_activities = activity_map

            for cwe, cwe_findings in findings_by_cwe.items():
                sink_type = _sink_type_for_cwe(cwe)
                payloads = PAYLOADS_BY_SINK.get(sink_type, PAYLOADS_BY_SINK["default"])
                matched = False
                for f in cwe_findings[:3]:
                    evidence = f.get("evidence", "") or ""
                    for short, full_cls in app_activities.items():
                        if short in seen:
                            continue
                        if short.lower() in evidence.lower():
                            db.write_vulnerability_context(
                                app_id=app_id,
                                activity_class=full_cls,
                                cwe_id=cwe,
                                sink_method="",
                                sink_type=sink_type,
                                entry_method="",
                                input_fields=["input"],
                                suggested_payloads=payloads,
                                obfuscation_technique=obfuscation_technique,
                            )
                            seen.add(short)
                            count += 1
                            log(f"  [dynamic-ctx] {short} ({cwe}) via evidence")
                            matched = True
                            break
                    if matched:
                        break

                # No evidence match — assign to app activities only
                if not matched:
                    for short, full_cls in app_activities.items():
                        key = f"{short}|{cwe}"
                        if key in seen:
                            continue
                        db.write_vulnerability_context(
                            app_id=app_id,
                            activity_class=full_cls,
                            cwe_id=cwe,
                            sink_method="",
                            sink_type=sink_type,
                            entry_method="",
                            input_fields=["input"],
                            suggested_payloads=payloads,
                            obfuscation_technique=obfuscation_technique,
                        )
                        seen.add(key)
                        count += 1
                        log(f"  [dynamic-ctx] {short} ({cwe})")

        # ── Phase 1: taint paths → highest confidence contexts ─────────────
        # Taint path directly links entry activity → sink method
        # These are the most important — confirmed code paths to vulnerable sinks

        for path in taint_paths:
            raw = path.get("entryMethod", "") or ""
            entry_class = raw.split("::")[0] if "::" in raw else ""
            if not entry_class:
                continue
            short = entry_class.split(".")[-1]

            # Skip obfuscated classes from taint paths — they're inner classes,
            # not launchable activities for the current technique
            import re as _re

            if _re.match(r"^p[0-9a-f]{6,}$", short):
                if obfuscation_technique == "rename":
                    log(f"  [taint-skip] {short} — will handle in Phase 4")
                # For non-rename techniques, these are stale taint paths from
                # the rename variant — skip silently
                continue

            sink_type = path.get("sinkType", "default") or "default"
            fi = KNOWN_FIELD_MAPPINGS.get(short, {})
            cwe = fi.get("cwe") or _cwe_for_sink(sink_type)
            db.write_vulnerability_context(
                app_id=app_id,
                activity_class=entry_class,
                cwe_id=cwe,
                sink_method=path.get("sinkMethod", ""),
                sink_type=sink_type,
                entry_method=raw,
                input_fields=fi.get("fields", ["input"]),
                suggested_payloads=PAYLOADS_BY_SINK.get(
                    sink_type, PAYLOADS_BY_SINK["default"]
                ),
                obfuscation_technique=obfuscation_technique,
            )
            seen.add(short)
            count += 1
            log(f"  [taint]   {short} → {sink_type.upper()} ({cwe})")

        # ── Phase 2: static findings that mention a specific activity ───────
        # Semgrep rules often include the class name in evidence
        # e.g. "SQLInjectionActivity: rawQuery called with user input"

        for short, activity_findings in findings_by_activity.items():
            if short in seen:
                continue
            full_class = activity_map.get(short, f"{app_id}.{short}")
            fi = KNOWN_FIELD_MAPPINGS.get(short, {})
            # Use the most severe finding's CWE
            best = sorted(
                activity_findings,
                key=lambda f: {"CRITICAL": 0, "HIGH": 1, "MEDIUM": 2, "LOW": 3}.get(
                    f.get("severity", ""), 4
                ),
            )[0]
            cwe = best.get("cwe") or fi.get("cwe", "CWE-20")
            sink_type = _sink_type_for_cwe(cwe)
            db.write_vulnerability_context(
                app_id=app_id,
                activity_class=full_class,
                cwe_id=cwe,
                sink_method="",
                sink_type=sink_type,
                entry_method="",
                input_fields=fi.get("fields", ["input"]),
                suggested_payloads=PAYLOADS_BY_SINK.get(
                    sink_type, PAYLOADS_BY_SINK["default"]
                ),
                obfuscation_technique=obfuscation_technique,
            )
            seen.add(short)
            count += 1
            log(f"  [evidence] {short} ({cwe}) from static finding")

        # ── Phase 3: CWE → activity mapping via KNOWN_FIELD_MAPPINGS ────────
        # Only runs for known apps (DIVA etc.) with hardcoded activity→CWE maps.
        # For unknown apps, Phase 0 already built contexts from Neo4j findings.
        if app_in_known_map:
            for cwe, cwe_findings in findings_by_cwe.items():
                sink_type = _sink_type_for_cwe(cwe)
                for short, fi in KNOWN_FIELD_MAPPINGS.items():
                    if short in seen:
                        continue
                    if fi.get("cwe") != cwe:
                        continue

                    if short in activity_map:
                        full_class = activity_map[short]
                    elif short in struct_map and struct_map[short] in activity_map:
                        renamed_short = struct_map[short]
                        full_class = activity_map[renamed_short]
                        log(
                            f"  [struct-map] {short} → {renamed_short} (resolved via hash)"
                        )
                    else:
                        log(
                            f"  [skip] {short} not found — may be renamed "
                            f"(run structural_hasher to fix)"
                        )
                        continue

                    db.write_vulnerability_context(
                        app_id=app_id,
                        activity_class=full_class,
                        cwe_id=cwe,
                        sink_method="",
                        sink_type=sink_type,
                        entry_method="",
                        input_fields=fi.get("fields", []),
                        suggested_payloads=PAYLOADS_BY_SINK.get(
                            sink_type, PAYLOADS_BY_SINK["default"]
                        ),
                        obfuscation_technique=obfuscation_technique,
                    )
                    seen.add(short)
                    count += 1
                    log(f"  [cwe-map] {short} ({cwe})")

        # ── Phase 4: Handle renamed/obfuscated activities ────────────────────
        # Activities with obfuscated names (e.g. pe8244c8e) CAN still be tested.
        # We know their renamed class path from static analysis.
        # Force-launch via explicit Intent → Java.choose(renamed_class) works
        # because the JVM loads classes by their actual (renamed) name.
        import re as _re

        # Build map: renamed_short → inferred CWE from taint paths
        renamed_cwe: dict[str, str] = {}
        for path in taint_paths:
            entry = (path.get("entryMethod") or "").split("::")[0]
            entry_short = entry.split(".")[-1]
            if _re.match(r"^p[0-9a-f]{6,}$", entry_short):
                sink_type = path.get("sinkType", "default") or "default"
                renamed_cwe[entry_short] = _cwe_for_sink(sink_type)

        # Only add renamed classes that are actual Activity subclasses
        # confirmed from the Component/Neo4j node (not inner classes)
        for act in all_activities:
            full_class = act.get("className", "") if isinstance(act, dict) else act
            if not full_class:
                continue
            short = full_class.split(".")[-1]
            if short in seen:
                continue
            if not _re.match(r"^p[0-9a-f]{6,}$", short):
                continue
            # Verify it's a confirmed Activity component (in manifest)
            # For ClassRename: activity_map has p5de75165 → full.class.path
            # For non-renamed: activity_map has SQLInjectionActivity → full.class.path
            # Only skip if NEITHER the short name NOR the full class is in activity_map
            if short not in activity_map and full_class not in activity_map.values():
                log(f"  [skip-renamed] {short} — not in manifest (inner class?)")
                continue

            cwe = renamed_cwe.get(short, "CWE-693")
            sink_type = _sink_type_for_cwe(cwe) if cwe != "CWE-693" else "default"
            payloads = PAYLOADS_BY_SINK.get(sink_type, PAYLOADS_BY_SINK["default"])

            # Map renamed class → original activity name via CWE match
            # KNOWN_FIELD_MAPPINGS has original names + their CWEs
            # Match by CWE to find which original activity this was
            original_short = None
            original_class = None
            for orig_name, fi in KNOWN_FIELD_MAPPINGS.items():
                if fi.get("cwe") == cwe and orig_name not in seen:
                    orig_cls = (
                        activity_map_none.get(orig_name) or f"{app_id}.{orig_name}"
                    )
                    original_short = orig_name
                    original_class = orig_cls
                    break

            if original_short:
                log(
                    f"  [renamed] {short} → {original_short} ({cwe}) "
                    f"— launch as {original_short}, inject via Java.choose({short!r})"
                )
                # Store both: launch_class=original, inject_class=renamed
                db.write_vulnerability_context(
                    app_id=app_id,
                    activity_class=original_class,  # manifest name for am start
                    cwe_id=cwe,
                    sink_method="",
                    sink_type=sink_type,
                    entry_method="",
                    input_fields=KNOWN_FIELD_MAPPINGS.get(original_short, {}).get(
                        "fields", []
                    ),
                    suggested_payloads=payloads,
                    obfuscation_technique=obfuscation_technique,
                    renamed_class=full_class,  # DEX name for Java.choose
                )
                seen.add(original_short)
            else:
                log(
                    f"  [renamed] {short} ({full_class}) — "
                    f"no original mapping found, skipping"
                )

            seen.add(short)
            count += 1

        total = len(all_activities)
        renamed_count = sum(
            1
            for act in all_activities
            if _re.match(
                r"^p[0-9a-f]{6,}$",
                (act.get("className", "") if isinstance(act, dict) else act).split(".")[
                    -1
                ],
            )
        )
        log(
            f"\n  Summary: {count} contexts "
            f"({renamed_count} renamed but still testable) "
            f"out of {total} activities"
        )

    finally:
        db.close()

    return count


def get_contexts_for_script(app_id: str, technique: str = "none") -> list[dict]:
    """
    Public API used by frida_script_generator to get field-specific contexts.
    Returns list of dicts with activityClass, inputFields, suggestedPayloads etc.
    """
    db = GraphDB()
    try:
        return db.get_vulnerability_contexts(app_id, technique)
    finally:
        db.close()


# ── CLI ───────────────────────────────────────────────────────────────────


def main() -> None:
    parser = argparse.ArgumentParser(
        description="Build VulnerabilityContext nodes linking static findings to dynamic fields"
    )
    parser.add_argument("--app-id", required=True)
    parser.add_argument("--technique", default="none")
    parser.add_argument(
        "--class-mapping",
        default=None,
        help="Path to structural hash mapping JSON "
        "(auto-detected for rename technique)",
    )
    args = parser.parse_args()

    count = build_vulnerability_contexts(
        args.app_id, args.technique, class_mapping_path=args.class_mapping
    )
    print(f"Built {count} vulnerability contexts")
    sys.exit(0)


if __name__ == "__main__":
    main()
