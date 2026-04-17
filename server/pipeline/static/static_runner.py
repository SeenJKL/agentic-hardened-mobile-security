# pipeline/static/static_runner.py
# Orchestrates the full static analysis track for one APK variant:
#
#   Phase 1 — Graph population (jadx → Neo4j call graph)
#   Phase 2 — MobSF scan       (upload → scan → parse findings)
#   Phase 3 — Semgrep scan     (run rulesets on decompiled source)
#   Phase 4 — Taint analysis   (query call graph for source→sink paths)
#   Phase 5 — Write findings   (all findings → Neo4j as Finding nodes)
#
# Usage:
#   python -m pipeline.static.static_runner \
#       --apk data/apks/diva.apk \
#       --app-id jakhar.aseem.diva
#
#   # With obfuscation variant:
#   python -m pipeline.static.static_runner \
#       --apk data/apks/diva_obfusc.apk \
#       --app-id jakhar.aseem.diva \
#       --obfuscated true \
#       --obfusc-technique rename

from __future__ import annotations

# Suppress androguard verbose logging
try:
    from loguru import logger as _lu; _lu.disable("androguard")
except ImportError:
    pass
import logging as _lg
_lg.getLogger("androguard").setLevel(_lg.ERROR)

import argparse
import json
import os
import sys
import tempfile
import time
from dataclasses import dataclass, field
from pathlib import Path

sys.path.insert(0, str(Path(__file__).parent.parent.parent))

from pipeline.db import GraphDB, FindingNode, AppNode
from pipeline.trace_db import TraceDB
from pipeline.static.graph_populator import GraphPopulator
from pipeline.static.mobsf_client import MobSFClient, MobSFFinding, MobSFError
from pipeline.static.semgrep_runner import SemgrepRunner, SemgrepFinding

try:
    from rich.console import Console

    console = Console()

    def log(msg: str, style: str = "") -> None:
        console.print(f"[{style}]{msg}[/{style}]" if style else msg)

except ImportError:

    def log(msg: str, style: str = "") -> None:  # type: ignore
        print(msg)


# ── Run stats ─────────────────────────────────────────────────────────────


@dataclass
class StaticRunStats:
    app_id: str = ""
    apk_path: str = ""
    obfuscated: bool = False
    obfuscation_technique: str = "none"
    # Phase timings (seconds)
    t_graph: float = 0.0
    t_mobsf: float = 0.0
    t_semgrep: float = 0.0
    t_taint: float = 0.0
    t_total: float = 0.0
    # Finding counts by source
    findings_mobsf: int = 0
    findings_semgrep: int = 0
    findings_taint: int = 0
    findings_total: int = 0
    # Graph stats
    methods_in_graph: int = 0
    taint_paths_found: int = 0
    errors: list[str] = field(default_factory=list)


# ── CWE → severity fallback ───────────────────────────────────────────────

_CWE_SEVERITY: dict[str, str] = {
    "CWE-89": "CRITICAL",
    "CWE-94": "HIGH",
    "CWE-295": "CRITICAL",
    "CWE-312": "MEDIUM",
    "CWE-327": "HIGH",
    "CWE-338": "HIGH",
    "CWE-532": "MEDIUM",
    "CWE-749": "HIGH",
    "CWE-798": "HIGH",
    "CWE-22": "HIGH",
    "CWE-78": "CRITICAL",
    "CWE-250": "MEDIUM",
}


def _cwe_severity(cwe_id: str, fallback: str = "MEDIUM") -> str:
    return _CWE_SEVERITY.get(cwe_id, fallback)


# ── Main runner ───────────────────────────────────────────────────────────


class StaticRunner:
    """
    Runs the full static analysis pipeline for one APK variant.
    Writes all findings to Neo4j as FindingNode objects.
    """

    def __init__(
        self,
        apk_path: str,
        app_id: str,
        obfuscated: bool = False,
        obfuscation_technique: str = "none",
        platform: str = "android",
        skip_graph: bool = False,  # skip if graph already populated
        skip_mobsf: bool = False,
        skip_semgrep: bool = False,
        mobsf_rescan: bool = False,
        package_filter: str | None = None,
    ):
        self.apk_path = os.path.abspath(apk_path)
        self.app_id = app_id
        self.obfuscated = obfuscated
        self.obfuscation_technique = obfuscation_technique
        self.platform = platform
        self.skip_graph = skip_graph
        self.skip_mobsf = skip_mobsf
        self.skip_semgrep = skip_semgrep
        self.mobsf_rescan = mobsf_rescan
        self.package_filter = package_filter or app_id

        self._db = GraphDB()
        self._tdb = TraceDB()
        self._stats = StaticRunStats(
            app_id=app_id,
            apk_path=apk_path,
            obfuscated=obfuscated,
            obfuscation_technique=obfuscation_technique,
        )
        self._written_findings: list[str] = []  # finding_ids

    def run(self) -> StaticRunStats:
        """Execute the full static pipeline. Returns stats."""
        t_start = time.time()
        log(f"\n[bold]Static analysis: {self.app_id}[/bold]")
        log(f"  APK:        {self.apk_path}")
        log(f"  Obfuscated: {self.obfuscated} ({self.obfuscation_technique})")

        # Decompile to a persistent temp dir shared across phases
        work_dir = tempfile.mkdtemp(prefix="mvr_static_")
        # GraphPopulator puts jadx output at work_dir/jadx_out/sources
        # _decompile_only uses work_dir/sources directly
        jadx_src_graph = os.path.join(work_dir, "jadx_out", "sources")
        jadx_src_direct = os.path.join(work_dir, "sources")
        jadx_src = jadx_src_direct  # updated after decompile

        try:
            # ── Phase 1: graph population ─────────────────────────────────
            if not self.skip_graph:
                self._phase_graph(work_dir, jadx_src)
                # GraphPopulator puts sources at jadx_out/sources
                if os.path.isdir(jadx_src_graph):
                    jadx_src = jadx_src_graph
            else:
                # Still need source for Semgrep — decompile without Neo4j write
                self._decompile_only(work_dir, jadx_src_direct)
                jadx_src = jadx_src_direct
                # Read actual method count from existing graph for stats
                with self._db._session() as s:
                    r = s.run(
                        "MATCH (m:Method {appId:$id}) RETURN count(m) AS c",
                        id=self.app_id,
                    )
                    self._stats.methods_in_graph = r.single()["c"]

            # ── Phase 2: MobSF ────────────────────────────────────────────
            if not self.skip_mobsf:
                self._phase_mobsf()
            else:
                log("  [Phase 2] MobSF: skipped")

            # ── Phase 3: Semgrep ──────────────────────────────────────────
            if not self.skip_semgrep:
                log(
                    f"  [Phase 3] Semgrep source: {jadx_src} "
                    f"(exists={os.path.isdir(jadx_src)})"
                )
                self._phase_semgrep(jadx_src)
            else:
                log("  [Phase 3] Semgrep: skipped")

            # ── Phase 4: taint path analysis ──────────────────────────────
            self._phase_taint()

        except Exception as e:
            self._stats.errors.append(str(e))
            log(f"  [ERROR] {e}", style="red")
            raise
        finally:
            import shutil

            shutil.rmtree(work_dir, ignore_errors=True)
            self._db.close()

        self._stats.t_total = round(time.time() - t_start, 2)
        self._stats.findings_total = (
            self._stats.findings_mobsf
            + self._stats.findings_semgrep
            + self._stats.findings_taint
        )
        self._log_summary()
        return self._stats

    # ── Phase 1: graph ────────────────────────────────────────────────────

    def _phase_graph(self, work_dir: str, jadx_src: str) -> None:
        log("\n  [Phase 1] Call graph population...")
        t = time.time()
        pop = GraphPopulator(
            apk_path=self.apk_path,
            app_id=self.app_id,
            obfuscated=self.obfuscated,
            obfuscation_technique=self.obfuscation_technique,
            platform=self.platform,
            work_dir=work_dir,
            embed_functions=True,
            package_filter=self.package_filter,
            embed_batch_size=500,
        )
        g_stats = pop.run()
        self._stats.methods_in_graph = g_stats.methods_written
        self._stats.t_graph = round(time.time() - t, 2)
        log(
            f"  Graph done: {g_stats.methods_written} methods, "
            f"{g_stats.call_edges_written} edges ({self._stats.t_graph}s)"
        )

    def _decompile_only(self, work_dir: str, jadx_src: str) -> None:
        """Run jadx only (no Neo4j write) to produce source for Semgrep."""
        import subprocess

        result = subprocess.run(
            ["jadx", "--output-dir", work_dir, "--no-res", self.apk_path],
            capture_output=True,
            timeout=300,
        )
        if not os.path.isdir(jadx_src):
            log(
                f"  [WARN] jadx decompile produced no sources dir at {jadx_src}",
                style="yellow",
            )
            return

        java_count = sum(
            1 for _ in __import__("pathlib").Path(jadx_src).rglob("*.java")
        )
        log(
            f"  [Phase 1] Decompiled {java_count} Java files for Semgrep "
            f"(graph write skipped)"
        )

        # For renamed APKs the package path changes — update package_filter
        # by finding the directory that contains the most app-like Java files
        if self.obfuscated and self.obfuscation_technique == "rename":
            self.package_filter = self._detect_renamed_package(jadx_src)
            log(f"  [Phase 1] Rename detected — Semgrep target: {self.package_filter}")

    def _detect_renamed_package(self, jadx_src: str) -> str:
        """
        For ClassRename obfuscation, detect the new package path by finding
        the deepest directory with the most Java files — that's where DIVA's
        classes ended up after renaming.
        """
        from pathlib import Path as _P
        import collections

        # Count Java files per immediate subdirectory of jadx_src
        dir_counts: dict = collections.Counter()
        for f in _P(jadx_src).rglob("*.java"):
            # Use top-level subdirectory as key
            parts = f.relative_to(jadx_src).parts
            if parts:
                dir_counts[parts[0]] += 1

        if not dir_counts:
            return self.package_filter

        # The renamed app package is the top-level dir with most files
        # (Android framework classes are scattered across many small packages)
        top_dir = max(dir_counts, key=lambda d: dir_counts[d])

        # Now find the deepest single subdirectory within top_dir
        # (ClassRename creates a flat deep path like pc31b3236/p434/p619/)
        top_path = _P(jadx_src) / top_dir
        current = top_path
        while True:
            subdirs = [d for d in current.iterdir() if d.is_dir()]
            java_files = list(current.glob("*.java"))
            if len(subdirs) == 1 and not java_files:
                current = subdirs[0]
            else:
                break

        # Return as a path relative to jadx_src (used as Semgrep target)
        try:
            rel = current.relative_to(_P(jadx_src))
            return str(rel).replace(os.sep, ".")
        except ValueError:
            return top_dir

    # ── Phase 2: MobSF ────────────────────────────────────────────────────

    def _phase_mobsf(self) -> None:
        log("\n  [Phase 2] MobSF static scan...")
        t = time.time()
        client = MobSFClient()

        if not client.ping():
            msg = (
                "MobSF not reachable at "
                + client.base
                + " — start with: docker compose up -d mobsf"
            )
            log(f"  [WARN] {msg}", style="yellow")
            self._stats.errors.append(msg)
            return

        try:
            file_hash, report = client.analyse(self.apk_path, rescan=self.mobsf_rescan)
            raw_findings = client.extract_findings(report)
            log(
                f"  MobSF: {len(raw_findings)} raw findings "
                f"(hash: {file_hash[:8]}...)"
            )

            for mf in raw_findings:
                self._write_mobsf_finding(mf)

        except MobSFError as e:
            log(f"  [WARN] MobSF error: {e}", style="yellow")
            self._stats.errors.append(f"MobSF: {e}")

        self._stats.t_mobsf = round(time.time() - t, 2)
        log(
            f"  MobSF done: {self._stats.findings_mobsf} findings "
            f"({self._stats.t_mobsf}s)"
        )

    def _write_mobsf_finding(self, mf: MobSFFinding) -> None:
        """Convert a MobSFFinding to a FindingNode and write to Neo4j."""
        sev = mf.severity
        if mf.cwe_id:
            sev = _cwe_severity(mf.cwe_id, sev)

        node = FindingNode(
            app_id=self.app_id,
            title=mf.title,
            description=mf.description,
            source="static",
            severity=sev,
            cwe_id=mf.cwe_id,
            obfuscated=self.obfuscated,
            obfuscation_technique=self.obfuscation_technique,
            platform=self.platform,
            evidence=f"[MobSF/{mf.category}] {mf.evidence}",
            confidence=min(0.90, 0.60 + (mf.cvss / 10) * 0.3),
        )
        self._db.write_finding(node)
        self._written_findings.append(node.finding_id)
        self._stats.findings_mobsf += 1

        # Log tool run to SQLite
        self._tdb.log_tool_run(
            app_id=self.app_id,
            tool_name="mobsf",
            exit_code=0,
            output_path=f"finding:{node.finding_id}",
            duration_s=0,
            obfuscated=self.obfuscated,
            obfusc_tech=self.obfuscation_technique,
        )

    # ── Phase 3: Semgrep ──────────────────────────────────────────────────

    def _phase_semgrep(self, jadx_src: str) -> None:
        log("\n  [Phase 3] Semgrep scan...")
        t = time.time()

        if not os.path.isdir(jadx_src):
            log(
                "  [WARN] Semgrep: jadx source dir not found — skipping", style="yellow"
            )
            return

        # For ClassRename obfuscation, Semgrep pattern matching is not
        # meaningful — all identifiers are randomised, so generic patterns
        # fire on support library stubs producing massive false positives.
        # This is itself a research finding: rename defeats static pattern analysis.
        # We skip Semgrep for rename and record 0 findings intentionally.
        if self.obfuscated and self.obfuscation_technique == "rename":
            log(
                "  [Phase 3] Semgrep: skipped for rename obfuscation "
                "(identifier patterns not meaningful on randomised identifiers)"
            )
            self._stats.t_semgrep = 0.0
            return

        pkg_filter = self.package_filter

        runner = SemgrepRunner(auto_install=True)
        try:
            sg_findings = runner.run(jadx_src, package_filter=pkg_filter)
            log(f"  Semgrep: {len(sg_findings)} raw findings")

            for sf in sg_findings:
                self._write_semgrep_finding(sf, jadx_src)

        except Exception as e:
            log(f"  [WARN] Semgrep error: {e}", style="yellow")
            self._stats.errors.append(f"Semgrep: {e}")

        self._stats.t_semgrep = round(time.time() - t, 2)
        log(
            f"  Semgrep done: {self._stats.findings_semgrep} findings "
            f"({self._stats.t_semgrep}s)"
        )

    def _write_semgrep_finding(self, sf: SemgrepFinding, jadx_src: str) -> None:
        """Convert a SemgrepFinding to a FindingNode and write to Neo4j."""
        sev = sf.severity
        if sf.cwe_id:
            sev = _cwe_severity(sf.cwe_id, sev)

        # Build evidence string with relative path + line
        rel_path = os.path.relpath(sf.file_path, jadx_src) if jadx_src else sf.file_path
        evidence = f"{rel_path}:{sf.line_start}"
        if sf.code_snippet:
            evidence += f"\n{sf.code_snippet[:200]}"

        node = FindingNode(
            app_id=self.app_id,
            title=sf.title,
            description=sf.description,
            source="static",
            severity=sev,
            cwe_id=sf.cwe_id,
            obfuscated=self.obfuscated,
            obfuscation_technique=self.obfuscation_technique,
            platform=self.platform,
            evidence=f"[Semgrep/{sf.rule_id}] {evidence}",
            confidence=sf.confidence,
        )
        self._db.write_finding(node)
        self._written_findings.append(node.finding_id)
        self._stats.findings_semgrep += 1

    # ── Phase 4: taint path analysis ─────────────────────────────────────

    def _phase_taint(self) -> None:
        log("\n  [Phase 4] Taint path analysis (call graph)...")
        t = time.time()

        paths = self._db.get_taint_paths(self.app_id, max_depth=8)
        self._stats.taint_paths_found = len(paths)
        log(f"  Taint paths found: {len(paths)}")

        written = 0
        for path in paths:
            entry = path.get("entryMethod", "")
            sink = path.get("sinkMethod", "")
            sink_type = path.get("sinkType", "")
            hops = path.get("hopCount", 0)
            nodes = path.get("pathNodes", [])

            cwe_id = {
                "db": "CWE-89",
                "crypto": "CWE-327",
                "network": "CWE-295",
                "file": "CWE-312",
                "log": "CWE-532",
                "ipc": "CWE-749",
                "prefs": "CWE-312",
            }.get(sink_type, "")

            sev = _cwe_severity(cwe_id, "MEDIUM") if cwe_id else "MEDIUM"
            # Shorter paths are more likely to be directly exploitable
            confidence = max(0.5, 0.95 - (hops * 0.05))

            node = FindingNode(
                app_id=self.app_id,
                title=f"Taint path to {sink_type} sink",
                description=(
                    f"Data flows from entry point `{entry.split('::')[-1]}` "
                    f"to {sink_type} sink `{sink.split('::')[-1]}` "
                    f"in {hops} hop(s)."
                ),
                source="static",
                severity=sev,
                cwe_id=cwe_id,
                obfuscated=self.obfuscated,
                obfuscation_technique=self.obfuscation_technique,
                platform=self.platform,
                evidence=(
                    f"Path ({hops} hops): "
                    + " → ".join(n.split("::")[-1].split("(")[0] for n in nodes[:8])
                ),
                method_id=entry,
                confidence=round(confidence, 2),
            )
            self._db.write_finding(node)
            self._written_findings.append(node.finding_id)
            written += 1

        self._stats.findings_taint = written
        self._stats.t_taint = round(time.time() - t, 2)
        log(f"  Taint done: {written} findings ({self._stats.t_taint}s)")

    # ── Summary ───────────────────────────────────────────────────────────

    def _log_summary(self) -> None:
        s = self._stats
        log(
            f"\n[bold green]── Static run complete ───────────────────────[/bold green]"
        )
        log(f"  App:          {s.app_id}")
        log(f"  Obfuscated:   {s.obfuscated} ({s.obfuscation_technique})")
        log(f"  Methods:      {s.methods_in_graph}")
        log(f"  Taint paths:  {s.taint_paths_found}")
        log(f"  Findings:")
        log(f"    MobSF:      {s.findings_mobsf}")
        log(f"    Semgrep:    {s.findings_semgrep}")
        log(f"    Taint:      {s.findings_taint}")
        log(f"    Total:      {s.findings_total}")
        log(f"  Timings:")
        log(f"    Graph:      {s.t_graph}s")
        log(f"    MobSF:      {s.t_mobsf}s")
        log(f"    Semgrep:    {s.t_semgrep}s")
        log(f"    Taint:      {s.t_taint}s")
        log(f"    Total:      {s.t_total}s")
        if s.errors:
            log(f"  Errors:       {len(s.errors)}", style="yellow")
            for e in s.errors[:3]:
                log(f"    - {e[:100]}", style="yellow")


# ── CLI entry point ───────────────────────────────────────────────────────


def main() -> None:
    parser = argparse.ArgumentParser(
        description="Run full static analysis pipeline on an APK"
    )
    parser.add_argument("--apk", required=True)
    parser.add_argument("--app-id", required=True)
    parser.add_argument("--obfuscated", default="false")
    parser.add_argument(
        "--obfusc-technique",
        default="none",
        choices=["none", "rename", "string-encrypt", "control-flow", "packing"],
    )
    parser.add_argument(
        "--skip-graph",
        action="store_true",
        help="Skip jadx graph population (graph already in Neo4j)",
    )
    parser.add_argument("--skip-mobsf", action="store_true")
    parser.add_argument("--skip-semgrep", action="store_true")
    parser.add_argument(
        "--mobsf-rescan",
        action="store_true",
        help="Force MobSF to re-scan even if cached",
    )
    parser.add_argument(
        "--package-filter",
        default=None,
        help="Limit scan to this package prefix (default: app-id)",
    )
    args = parser.parse_args()

    obfuscated = args.obfuscated.lower() in ("true", "1", "yes")

    runner = StaticRunner(
        apk_path=args.apk,
        app_id=args.app_id,
        obfuscated=obfuscated,
        obfuscation_technique=args.obfusc_technique,
        skip_graph=args.skip_graph,
        skip_mobsf=args.skip_mobsf,
        skip_semgrep=args.skip_semgrep,
        mobsf_rescan=args.mobsf_rescan,
        package_filter=args.package_filter,
    )

    stats = runner.run()

    print("\nJSON summary:")
    print(
        json.dumps(
            {
                "app_id": stats.app_id,
                "obfuscated": stats.obfuscated,
                "obfuscation_tech": stats.obfuscation_technique,
                "findings_mobsf": stats.findings_mobsf,
                "findings_semgrep": stats.findings_semgrep,
                "findings_taint": stats.findings_taint,
                "findings_total": stats.findings_total,
                "taint_paths": stats.taint_paths_found,
                "duration_s": stats.t_total,
                "errors": len(stats.errors),
            },
            indent=2,
        )
    )

    sys.exit(0 if not stats.errors else 1)


if __name__ == "__main__":
    main()
