# pipeline/static/semgrep_runner.py
# Runs Semgrep with mobile security rulesets against jadx-decompiled source.
#
# ISOLATION: Semgrep 1.x requires opentelemetry-sdk~=1.37 which conflicts
# with chromadb 0.5.0 (needs ~=1.25). This runner therefore executes Semgrep
# in its own isolated virtual environment so the two packages never share
# the same Python process.
#
# The semgrep venv is created once at ~/.mvr/semgrep_venv and reused
# on all subsequent calls — creation takes ~30s the first time.

from __future__ import annotations

import json
import os
import subprocess
import sys
import venv
from dataclasses import dataclass
from pathlib import Path

sys.path.insert(0, os.path.join(os.path.dirname(__file__), "..", ".."))


# ── CWE inference map ─────────────────────────────────────────────────────

_RULE_CWE_MAP: dict[str, str] = {
    "sql": "CWE-89",
    "sqli": "CWE-89",
    "injection": "CWE-89",
    "hardcoded": "CWE-798",
    "hardcode": "CWE-798",
    "crypto": "CWE-327",
    "weak-crypto": "CWE-327",
    "ecb": "CWE-327",
    "md5": "CWE-327",
    "sha1": "CWE-327",
    "ssl": "CWE-295",
    "tls": "CWE-295",
    "certificate": "CWE-295",
    "hostname": "CWE-295",
    "trust": "CWE-295",
    "log": "CWE-532",
    "logging": "CWE-532",
    "storage": "CWE-312",
    "shared-pref": "CWE-312",
    "sharedpref": "CWE-312",
    "external-storage": "CWE-312",
    "webview": "CWE-749",
    "javascript": "CWE-749",
    "intent": "CWE-749",
    "exported": "CWE-749",
    "random": "CWE-338",
    "insecure-random": "CWE-338",
    "path-traversal": "CWE-22",
    "command": "CWE-78",
}

_SEVERITY_MAP = {
    "ERROR": "HIGH",
    "WARNING": "MEDIUM",
    "INFO": "LOW",
}

# Isolated semgrep venv location
_SEMGREP_VENV = Path.home() / ".mvr" / "semgrep_venv"


@dataclass
class SemgrepFinding:
    rule_id: str
    title: str
    description: str
    severity: str
    cwe_id: str
    file_path: str
    line_start: int
    line_end: int
    code_snippet: str
    confidence: float


def _infer_cwe(rule_id: str) -> str:
    rule_lower = rule_id.lower()
    for pattern, cwe in _RULE_CWE_MAP.items():
        if pattern in rule_lower:
            return cwe
    return ""


def _semgrep_bin() -> str:
    """Return path to semgrep binary in isolated venv, creating venv if needed."""
    bin_dir = _SEMGREP_VENV / ("Scripts" if sys.platform == "win32" else "bin")
    semgrep_bin = bin_dir / "semgrep"

    if not semgrep_bin.exists():
        print("  Creating isolated Semgrep venv (one-time, ~30s)...")
        _SEMGREP_VENV.parent.mkdir(parents=True, exist_ok=True)
        # Create venv without system packages to keep it clean
        venv.create(str(_SEMGREP_VENV), with_pip=True, clear=True)
        pip = bin_dir / "pip"
        subprocess.run(
            [str(pip), "install", "semgrep", "--quiet"],
            check=True,
            timeout=300,
        )
        print(f"  Semgrep installed at {semgrep_bin}")

    return str(semgrep_bin)


class SemgrepRunner:
    """
    Runs Semgrep in an isolated venv to avoid opentelemetry version conflicts.
    Local rules in pipeline/static/semgrep_rules/ are always run first.
    Registry rulesets (p/android etc.) are run if internet is available.
    """

    RULESETS = [
        "p/android",
        "p/java",
        "p/owasp-top-ten",
    ]

    def __init__(
        self,
        auto_install: bool = True,
        custom_rules_dir: str | None = None,
        timeout_per_file: int = 30,
        max_memory_mb: int = 1024,
    ):
        self.auto_install = auto_install
        self.custom_rules_dir = custom_rules_dir or str(
            Path(__file__).parent / "semgrep_rules"
        )
        self.timeout_per_file = timeout_per_file
        self.max_memory_mb = max_memory_mb

    def run(self, source_dir: str, package_filter: str = "") -> list[SemgrepFinding]:
        """Run Semgrep against source_dir, narrowed to package_filter if given."""
        semgrep = _semgrep_bin()

        # Resolve scan target
        scan_target = source_dir
        if package_filter:
            pkg_path = package_filter.replace(".", os.sep)
            for candidate in [
                os.path.join(source_dir, pkg_path),
                os.path.join(os.path.dirname(source_dir), pkg_path),
            ]:
                if os.path.isdir(candidate):
                    scan_target = candidate
                    break

        java_files = list(Path(scan_target).rglob("*.java"))
        if not java_files:
            print(f"  [WARN] No Java files in {scan_target} — skipping Semgrep")
            return []
        print(f"  Semgrep target: {scan_target} ({len(java_files)} Java files)")
        print(f"  Semgrep scanning {len(java_files)} Java files...")

        findings: list[SemgrepFinding] = []

        # 1. Local rules first — always work, no internet needed
        if os.path.isdir(self.custom_rules_dir):
            print(f"  Running local rules...")
            batch = self._run_ruleset(semgrep, self.custom_rules_dir, scan_target)
            print(f"  Local rules: {len(batch)} findings")
            findings.extend(batch)

        # 2. Registry rulesets — skip on network error
        for ruleset in self.RULESETS:
            batch = self._run_ruleset(semgrep, ruleset, scan_target)
            if batch:
                print(f"  Registry {ruleset}: {len(batch)} findings")
            findings.extend(batch)

        # Deduplicate
        seen: set[str] = set()
        unique: list[SemgrepFinding] = []
        for f in findings:
            key = f"{f.rule_id}|{f.file_path}|{f.line_start}"
            if key not in seen:
                seen.add(key)
                unique.append(f)
        return unique

    def _run_ruleset(
        self, semgrep_bin: str, ruleset: str, target: str
    ) -> list[SemgrepFinding]:
        """Run one ruleset and return parsed findings.
        Uses absolute binary path and a clean env to avoid the active
        venv's PATH shadowing the isolated semgrep binary.
        """
        import copy

        # Build a clean environment that strips the active venv from PATH
        # so Python won't resolve "semgrep" to .venv/bin/pysemgrep instead
        # of the absolute path we pass as the first cmd argument.
        env = copy.copy(os.environ)
        venv_bin = os.path.join(sys.prefix, "bin")
        path_parts = [p for p in env.get("PATH", "").split(os.pathsep) if p != venv_bin]
        env["PATH"] = os.pathsep.join(path_parts)
        # Unset VIRTUAL_ENV so semgrep doesn't inherit the active venv
        env.pop("VIRTUAL_ENV", None)
        env.pop("PYTHONPATH", None)

        cmd = [
            semgrep_bin,  # absolute path to isolated venv binary
            "--config",
            ruleset,
            "--json",
            "--quiet",
            "--timeout",
            str(self.timeout_per_file),
            "--max-memory",
            str(self.max_memory_mb),
            "--no-git-ignore",
            target,
        ]
        try:
            result = subprocess.run(
                cmd,
                capture_output=True,
                text=True,
                timeout=300,
                env=env,  # clean env — no active venv on PATH
            )
        except subprocess.TimeoutExpired:
            print(f"  semgrep timeout on {ruleset}")
            return []
        except FileNotFoundError:
            print(f"  semgrep binary not found at {semgrep_bin}")
            return []

        if not result.stdout.strip():
            if result.stderr.strip():
                err = result.stderr.strip()
                # Suppress normal "no findings" output, show real errors
                if "error" in err.lower() and "Ran" not in err:
                    print(f"  semgrep stderr ({ruleset}): {err[:300]}")
            return []

        try:
            data = json.loads(result.stdout)
        except json.JSONDecodeError:
            return []

        return self._parse_results(data)

    def _parse_results(self, data: dict) -> list[SemgrepFinding]:
        findings = []
        for r in data.get("results", []):
            rule_id = r.get("check_id", "")
            message = r.get("extra", {}).get("message", "")
            sev_raw = r.get("extra", {}).get("severity", "WARNING")
            severity = _SEVERITY_MAP.get(sev_raw.upper(), "MEDIUM")
            cwe_id = _infer_cwe(rule_id)
            confidence = {"HIGH": 0.85, "MEDIUM": 0.70, "LOW": 0.55}.get(severity, 0.65)
            start = r.get("start", {})
            end = r.get("end", {})
            snippet = r.get("extra", {}).get("lines", "").strip()[:300]
            findings.append(
                SemgrepFinding(
                    rule_id=rule_id,
                    title=rule_id.split(".")[-1]
                    .replace("-", " ")
                    .replace("_", " ")
                    .title(),
                    description=message,
                    severity=severity,
                    cwe_id=cwe_id,
                    file_path=r.get("path", ""),
                    line_start=start.get("line", 0),
                    line_end=end.get("line", 0),
                    code_snippet=snippet,
                    confidence=confidence,
                )
            )
        return findings
