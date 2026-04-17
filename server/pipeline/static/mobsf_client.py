# pipeline/static/mobsf_client.py
# MobSF REST API client.
# Wraps the full scan workflow:
#   upload → scan → wait → fetch report JSON → parse findings
#
# MobSF REST API docs: http://localhost:8000/api/docs
# All methods raise MobSFError on failure so the runner can catch cleanly.

from __future__ import annotations

import hashlib
import json
import sys
import os
import time
from dataclasses import dataclass

import requests
from requests.exceptions import ConnectionError, Timeout

sys.path.insert(0, os.path.join(os.path.dirname(__file__), "..", ".."))
from config.settings import mobsf_cfg


class MobSFError(Exception):
    pass


# ── Parsed finding from MobSF report ─────────────────────────────────────


@dataclass
class MobSFFinding:
    title: str
    description: str
    severity: str  # CRITICAL | HIGH | WARNING | INFO → normalised
    cwe_id: str  # CWE-xxx or ""
    masvs: str  # MASVS rule reference or ""
    category: str  # permissions | code | manifest | network | binary
    evidence: str  # file + line reference where available
    cvss: float = 0.0  # 0.0–10.0, 0 if not provided


# ── Severity normalisation ────────────────────────────────────────────────

_SEV_MAP = {
    "critical": "CRITICAL",
    "high": "HIGH",
    "warning": "MEDIUM",  # MobSF uses "warning" for medium-risk
    "medium": "MEDIUM",
    "info": "INFO",
    "low": "LOW",
    "secure": "INFO",
    "good": "INFO",
}


def _norm_sev(raw: str) -> str:
    return _SEV_MAP.get(raw.lower().strip(), "MEDIUM")


# ── MobSF client ─────────────────────────────────────────────────────────


class MobSFClient:
    """
    Thin wrapper around the MobSF REST API.
    Handles upload, scan trigger, polling, report fetch, and finding parse.
    """

    def __init__(
        self, url: str | None = None, api_key: str | None = None, timeout: int = 120
    ):
        self.base = (url or mobsf_cfg.url).rstrip("/")
        self.api_key = api_key or mobsf_cfg.api_key
        self.timeout = timeout
        self._session = requests.Session()
        self._session.headers.update({"Authorization": self.api_key})

    # ── Health ────────────────────────────────────────────────────────────

    def ping(self) -> bool:
        """
        Return True if MobSF is reachable.
        /api/v1/ping was removed in MobSF v4.x — use the root URL instead.
        A 200 or 302 (redirect to login) both indicate a live server.
        """
        try:
            r = self._session.get(f"{self.base}/", timeout=10)
            return r.status_code in (200, 302)
        except (ConnectionError, Timeout):
            return False

    # ── Upload ────────────────────────────────────────────────────────────

    def upload(self, apk_path: str, scan_type: str = "apk") -> str:
        """
        Upload an APK/IPA to MobSF. Returns the file hash used as scan ID.
        MobSF v4 requires scan_type at upload time.
        Raises MobSFError on failure.
        """
        fname = os.path.basename(apk_path)
        # Infer scan_type from extension if not specified
        if scan_type == "apk" and fname.lower().endswith(".ipa"):
            scan_type = "ipa"
        with open(apk_path, "rb") as f:
            resp = self._session.post(
                f"{self.base}/api/v1/upload",
                files={"file": (fname, f, "application/octet-stream")},
                data={"scan_type": scan_type},
                timeout=self.timeout,
            )
        if resp.status_code != 200:
            raise MobSFError(f"Upload failed ({resp.status_code}): {resp.text[:300]}")
        data = resp.json()
        file_hash = data.get("hash")
        if not file_hash:
            raise MobSFError(f"Upload response missing hash: {data}")
        return file_hash

    # ── Scan ──────────────────────────────────────────────────────────────

    def scan(self, file_hash: str, rescan: bool = False) -> dict:
        """
        Trigger static analysis for an uploaded APK.
        Returns the raw scan response dict.
        """
        payload = {"hash": file_hash, "re_scan": "1" if rescan else "0"}
        resp = self._session.post(
            f"{self.base}/api/v1/scan",
            data=payload,
            timeout=self.timeout,
        )
        if resp.status_code != 200:
            raise MobSFError(f"Scan failed ({resp.status_code}): {resp.text[:300]}")
        return resp.json()

    # ── Report fetch ──────────────────────────────────────────────────────

    def get_report_json(
        self, file_hash: str, poll_interval: int = 5, max_wait: int = 300
    ) -> dict:
        """
        Fetch the full JSON report for a completed scan.
        Polls until the report is available or max_wait seconds pass.
        Returns the raw report dict.
        """
        deadline = time.time() + max_wait
        while time.time() < deadline:
            resp = self._session.post(
                f"{self.base}/api/v1/report_json",
                data={"hash": file_hash},
                timeout=self.timeout,
            )
            if resp.status_code == 200:
                data = resp.json()
                # MobSF v4 returns a dict report when ready,
                # or {"error": "..."} while scan is in progress.
                # Guard: if data is a list, it's not a valid report.
                if isinstance(data, dict) and "error" not in data:
                    return data
                if isinstance(data, list) and len(data) > 0:
                    # Some MobSF versions wrap report in a list
                    first = data[0]
                    if isinstance(first, dict) and "error" not in first:
                        return first
            time.sleep(poll_interval)

        raise MobSFError(f"Report not ready after {max_wait}s for hash {file_hash}")

    # ── Score fetch ───────────────────────────────────────────────────────

    def get_scorecard(self, file_hash: str) -> dict:
        """Fetch the CVSS scorecard for a completed scan."""
        resp = self._session.post(
            f"{self.base}/api/v1/scorecard",
            data={"hash": file_hash},
            timeout=self.timeout,
        )
        if resp.status_code == 200:
            return resp.json()
        return {}

    # ── One-shot: upload + scan + report ─────────────────────────────────

    def analyse(
        self, apk_path: str, rescan: bool = False, scan_type: str = "apk"
    ) -> tuple[str, dict]:
        """
        Full workflow: upload → scan → wait → report.
        Returns (file_hash, report_dict).
        """
        file_hash = self.upload(apk_path, scan_type=scan_type)
        self.scan(file_hash, rescan=rescan)
        report = self.get_report_json(file_hash)
        return file_hash, report

    # ── Finding extraction ────────────────────────────────────────────────

    def extract_findings(self, report: dict) -> list[MobSFFinding]:
        """
        Parse a MobSF v4.x JSON report into a flat list of MobSFFindings.

        MobSF v4 structure (confirmed from live report):
          code_analysis.findings = {
            rule_id: {
              "files": {"path/File.java": "line,line", ...},  # dict, NOT list
              "metadata": {
                "cvss": 7.5,
                "cwe": "CWE-532: Description...",  # includes description
                "masvs": "MSTG-STORAGE-3",
                "owasp-mobile": "...",
              }
            }
          }
          manifest_analysis = [
            {"rule": "...", "title": "...", "severity": "high",
             "description": "...", "component": "..."}
          ]
        """
        # Guard: some MobSF versions return list instead of dict
        if isinstance(report, list):
            report = report[0] if report and isinstance(report[0], dict) else {}
        if not isinstance(report, dict):
            return []

        import re as _re

        findings: list[MobSFFinding] = []

        def _extract_cwe(raw: str) -> str:
            """Extract bare CWE-NNN from strings like 'CWE-532: Description'."""
            if not raw:
                return ""
            m = _re.match(r"(CWE-\d+)", raw.strip())
            return m.group(1) if m else ""

        # ── Code analysis ─────────────────────────────────────────────────
        # findings dict: {rule_id: {"files": {path: lines}, "metadata": {...}}}
        for rule_id, issue in (
            report.get("code_analysis", {}).get("findings", {}).items()
        ):
            if not isinstance(issue, dict):
                continue
            meta = issue.get("metadata", {})

            # files is {filepath: "line,line"} in v4
            files_raw = issue.get("files", {})
            if isinstance(files_raw, dict):
                # Take first file as primary evidence
                first_file = next(iter(files_raw), "")
                first_lines = files_raw.get(first_file, "")
                evidence = f"{first_file}:{first_lines}" if first_file else rule_id
                # All affected files for description
                all_files = ", ".join(
                    f"{p}:{l}" for p, l in list(files_raw.items())[:5]
                )
            else:
                evidence = rule_id
                all_files = ""

            cwe_id = _extract_cwe(str(meta.get("cwe", "")))
            masvs = meta.get("masvs", "")
            cvss = float(meta.get("cvss", 0) or 0)
            # severity not in metadata for code_analysis — infer from cvss
            if cvss >= 9.0:
                sev = "CRITICAL"
            elif cvss >= 7.0:
                sev = "HIGH"
            elif cvss >= 4.0:
                sev = "MEDIUM"
            elif cvss > 0:
                sev = "LOW"
            else:
                sev = "MEDIUM"

            findings.append(
                MobSFFinding(
                    title=rule_id.replace("_", " ").title(),
                    description=str(meta.get("cwe", rule_id)),
                    severity=sev,
                    cwe_id=cwe_id,
                    masvs=masvs,
                    category="code",
                    evidence=evidence,
                    cvss=cvss,
                )
            )

        # ── Manifest analysis ─────────────────────────────────────────────
        # List of {"rule": ..., "title": ..., "severity": "high"|"warning",
        #          "description": ..., "component": ...}
        for issue in report.get("manifest_analysis", []):
            if not isinstance(issue, dict):
                continue
            # v4 uses "title" as the human-readable finding name
            title = issue.get("title") or issue.get("rule", "Manifest issue")
            findings.append(
                MobSFFinding(
                    title=title[:120],
                    description=issue.get("description", ""),
                    severity=_norm_sev(issue.get("severity", "warning")),
                    cwe_id=_extract_cwe(str(issue.get("cwe", ""))),
                    masvs=issue.get("masvs", ""),
                    category="manifest",
                    evidence=issue.get("component", "AndroidManifest.xml"),
                    cvss=float(issue.get("cvss", 0) or 0),
                )
            )

        # ── Permissions ───────────────────────────────────────────────────
        # {"perm.name": {"status": "dangerous|normal", "description": ...}}
        for perm, details in report.get("permissions", {}).items():
            if not isinstance(details, dict):
                continue
            status = details.get("status", "").lower()
            if status == "dangerous":
                findings.append(
                    MobSFFinding(
                        title=f"Dangerous permission: {perm.split('.')[-1]}",
                        description=details.get("description", perm),
                        severity="HIGH",
                        cwe_id="CWE-250",
                        masvs="M8",
                        category="permissions",
                        evidence=perm,
                        cvss=0.0,
                    )
                )

        # ── Binary analysis ───────────────────────────────────────────────
        # {"check_name": {"severity": "high", "description": ...}}
        binary = report.get("binary_analysis", {})
        if isinstance(binary, dict):
            for check_name, result in binary.items():
                if not isinstance(result, dict):
                    continue
                sev_raw = result.get("severity", "")
                if _norm_sev(sev_raw) in ("HIGH", "CRITICAL"):
                    findings.append(
                        MobSFFinding(
                            title=f"Binary: {check_name.replace('_', ' ').title()}",
                            description=result.get("description", ""),
                            severity=_norm_sev(sev_raw),
                            cwe_id="",
                            masvs="M7",
                            category="binary",
                            evidence=check_name,
                            cvss=0.0,
                        )
                    )

        # ── Network security ──────────────────────────────────────────────
        # List of {"rule"|"name": ..., "description": ..., "severity": ...}
        for issue in report.get("network_security", []):
            if not isinstance(issue, dict):
                continue
            title = issue.get("rule") or issue.get("name") or "Network security issue"
            findings.append(
                MobSFFinding(
                    title=title.replace("_", " ").title()[:120],
                    description=issue.get("description", ""),
                    severity=_norm_sev(issue.get("severity", "warning")),
                    cwe_id=_extract_cwe(str(issue.get("cwe", "CWE-295"))),
                    masvs="M5",
                    category="network",
                    evidence=issue.get("name", issue.get("rule", "")),
                    cvss=float(issue.get("cvss", 0) or 0),
                )
            )

        # ── iOS-specific sections ────────────────────────────────────────
        # appsec: {"high": [...], "warning": [...], "info": [...], ...}
        appsec = report.get("appsec", {})
        sev_map = {
            "high": "HIGH",
            "warning": "MEDIUM",
            "info": "INFO",
            "hotspot": "HIGH",
        }
        for sev_key, sev_val in sev_map.items():
            for issue in appsec.get(sev_key, []):
                if not isinstance(issue, dict):
                    continue
                title = issue.get("title") or issue.get("issue") or "iOS security issue"
                findings.append(
                    MobSFFinding(
                        title=title[:120],
                        description=issue.get("description", ""),
                        severity=sev_val,
                        cwe_id=_extract_cwe(str(issue.get("cwe", ""))),
                        masvs=issue.get("masvs", ""),
                        category="appsec",
                        evidence=issue.get("section", sev_key),
                        cvss=float(issue.get("cvss", 0) or 0),
                    )
                )

        # macho_analysis: {"pie": bool, "arc": bool, "nx": bool,
        #                  "stack_canary": bool, ...}
        macho = report.get("macho_analysis", {})
        if isinstance(macho, dict):
            if macho.get("pie") is False:
                findings.append(
                    MobSFFinding(
                        title="Binary missing PIE (Position Independent Executable)",
                        description="PIE not enabled — ASLR less effective",
                        severity="HIGH",
                        cwe_id="CWE-119",
                        masvs="MSTG-CODE-9",
                        category="binary",
                        evidence="macho_analysis.pie=false",
                        cvss=0.0,
                    )
                )
            if macho.get("stack_canary") is False:
                findings.append(
                    MobSFFinding(
                        title="Binary missing stack canary protection",
                        description="Stack canaries not present — buffer overflow risk",
                        severity="HIGH",
                        cwe_id="CWE-121",
                        masvs="MSTG-CODE-9",
                        category="binary",
                        evidence="macho_analysis.stack_canary=false",
                        cvss=0.0,
                    )
                )
            if macho.get("arc") is False:
                findings.append(
                    MobSFFinding(
                        title="Binary not compiled with ARC",
                        description="Automatic Reference Counting not enabled — memory safety risk",
                        severity="MEDIUM",
                        cwe_id="CWE-119",
                        masvs="MSTG-CODE-9",
                        category="binary",
                        evidence="macho_analysis.arc=false",
                        cvss=0.0,
                    )
                )
            if macho.get("nx") is False:
                findings.append(
                    MobSFFinding(
                        title="Binary missing NX bit (no-execute stack)",
                        description="NX bit not set — stack execution possible",
                        severity="HIGH",
                        cwe_id="CWE-119",
                        masvs="MSTG-CODE-9",
                        category="binary",
                        evidence="macho_analysis.nx=false",
                        cvss=0.0,
                    )
                )

        # ats_analysis: {"ats_findings": [...], "ats_summary": ...}
        for ats in report.get("ats_analysis", {}).get("ats_findings", []):
            if not isinstance(ats, dict):
                continue
            findings.append(
                MobSFFinding(
                    title=ats.get("issue", "ATS misconfiguration")[:120],
                    description=ats.get("description", ""),
                    severity=_norm_sev(ats.get("severity", "warning")),
                    cwe_id="CWE-319",
                    masvs="MSTG-NETWORK-2",
                    category="ats",
                    evidence=ats.get("domain", "Info.plist ATS"),
                    cvss=0.0,
                )
            )

        # binary_analysis: list of per-file dicts
        # [{name, nx: {is_nx, severity, description},
        #   stack_canary: {...}, relocation_readonly: {...}, ...}]
        _bin_raw = report.get("binary_analysis", [])
        if isinstance(_bin_raw, list):
            # Security checks per binary file
            BINARY_CHECKS = [
                "nx",
                "stack_canary",
                "relocation_readonly",
                "rpath",
                "runpath",
                "fortify",
                "pie",
            ]
            for bin_entry in _bin_raw:
                if not isinstance(bin_entry, dict):
                    continue
                bin_name = bin_entry.get("name", "binary")
                for check in BINARY_CHECKS:
                    result = bin_entry.get(check)
                    if not isinstance(result, dict):
                        continue
                    sev_raw = result.get("severity", "")
                    if _norm_sev(sev_raw) in ("HIGH", "CRITICAL", "MEDIUM"):
                        findings.append(
                            MobSFFinding(
                                title=f"Binary: {check.replace('_',' ').title()} — {bin_name.split('/')[-1]}",
                                description=result.get("description", ""),
                                severity=_norm_sev(sev_raw),
                                cwe_id="CWE-693",
                                masvs="MSTG-CODE-9",
                                category="binary",
                                evidence=f"{bin_name}:{check}",
                                cvss=0.0,
                            )
                        )
        elif isinstance(_bin_raw, dict):
            # Older MobSF format: {check_name: {severity, description}}
            bin_findings = _bin_raw.get("findings", _bin_raw)
            for check_name, result in bin_findings.items():
                if not isinstance(result, dict):
                    continue
                sev_raw = result.get("severity", "")
                if _norm_sev(sev_raw) in ("HIGH", "CRITICAL", "MEDIUM"):
                    findings.append(
                        MobSFFinding(
                            title=f"Binary: {check_name.replace('_',' ').title()}",
                            description=result.get("description", ""),
                            severity=_norm_sev(sev_raw),
                            cwe_id="",
                            masvs="MSTG-CODE-9",
                            category="binary",
                            evidence=check_name,
                            cvss=0.0,
                        )
                    )

        # logs: list of log lines containing sensitive data
        logs = report.get("logs", [])
        if logs:
            findings.append(
                MobSFFinding(
                    title=f"Sensitive data found in application logs ({len(logs)} entries)",
                    description="Application logs contain potentially sensitive information",
                    severity="MEDIUM",
                    cwe_id="CWE-532",
                    masvs="MSTG-STORAGE-3",
                    category="logs",
                    evidence=f"logs[0]: {str(logs[0])[:80]}",
                    cvss=0.0,
                )
            )

        # Deduplicate on title+evidence ─────────────────────────────────
        seen: set[str] = set()
        unique: list[MobSFFinding] = []
        for f in findings:
            key = f"{f.title}|{f.evidence}"
            if key not in seen:
                seen.add(key)
                unique.append(f)

        return unique
