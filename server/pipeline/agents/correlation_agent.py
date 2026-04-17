#!/usr/bin/env python3
# pipeline/agents/correlation_agent.py
# AI agent that correlates findings across static, dynamic, and fuzzing tracks.
#
# Uses Claude (claude-sonnet-4-5) to:
#   1. Group findings by CWE and identify cross-track confirmations
#   2. Rank vulnerabilities by exploitability and research value
#   3. Identify which findings survive obfuscation (research contribution)
#   4. Generate a structured vulnerability report
#
# Usage:
#   python -m pipeline.agents.correlation_agent \
#       --app-id jakhar.aseem.diva

from __future__ import annotations

import argparse
import json
import os
import sys
import time
from dataclasses import dataclass, field
from pathlib import Path

sys.path.insert(0, str(Path(__file__).parent.parent.parent))

# Load .env before anything that needs ANTHROPIC_API_KEY
try:
    from dotenv import load_dotenv

    # Walk up from this file to find .env in project root
    _env_path = Path(__file__).parent.parent.parent / ".env"
    if _env_path.exists():
        load_dotenv(_env_path)
except ImportError:
    pass  # dotenv optional — env vars can be set externally

from pipeline.db import GraphDB


# ── Shared LLM caller ─────────────────────────────────────────────────────


def _call_llm(
    system: str,
    user: str,
    backend: str = "claude",
    model: str | None = None,
) -> str:
    """
    Call an LLM backend. Supports:
      - claude   (Anthropic API, requires ANTHROPIC_API_KEY)
      - ollama   (local, free, requires: ollama serve + ollama pull <model>)
    """
    if backend == "ollama":
        import urllib.request

        _model = model or "llama3.1:8b"
        payload = json.dumps(
            {
                "model": _model,
                "messages": [
                    {"role": "system", "content": system},
                    {"role": "user", "content": user},
                ],
                "stream": False,
                "options": {"temperature": 0.2, "num_predict": 4096},
            }
        ).encode()
        req = urllib.request.Request(
            "http://localhost:11434/api/chat",
            data=payload,
            headers={"Content-Type": "application/json"},
            method="POST",
        )
        log(f"  Calling Ollama ({_model})...")
        with urllib.request.urlopen(req, timeout=300) as resp:
            return json.loads(resp.read())["message"]["content"]

    else:  # default: claude
        import anthropic

        _model = model or "claude-sonnet-4-5"
        client = anthropic.Anthropic(api_key=os.environ.get("ANTHROPIC_API_KEY", ""))
        msg = client.messages.create(
            model=_model,
            max_tokens=4096,
            system=system,
            messages=[{"role": "user", "content": user}],
        )
        return msg.content[0].text


try:
    import anthropic

    HAS_ANTHROPIC = True
except ImportError:
    HAS_ANTHROPIC = False

try:
    from rich.console import Console
    from rich.markdown import Markdown

    console = Console()

    def log(msg: str, style: str = "") -> None:
        console.print(f"[{style}]{msg}[/{style}]" if style else msg)

    def log_md(text: str) -> None:
        console.print(Markdown(text))

except ImportError:

    def log(msg: str, style: str = "") -> None:  # type: ignore
        print(msg)

    def log_md(text: str) -> None:  # type: ignore
        print(text)


# ── Finding summary for Claude ────────────────────────────────────────────


def _format_findings_for_prompt(findings: list[dict]) -> str:
    """Format Neo4j findings into a compact summary for the LLM prompt."""
    lines = []
    for i, f in enumerate(findings[:80], 1):  # cap at 80 findings
        lines.append(
            f"{i}. [{f.get('source','?').upper()}] "
            f"[{f.get('severity','?')}] "
            f"{f.get('cweId','?')} — "
            f"{f.get('title','?')} "
            f"(confidence={f.get('confidence',0):.2f})"
        )
    return "\n".join(lines)


def _format_taint_paths(paths: list[dict]) -> str:
    """Format taint paths for the prompt."""
    lines = []
    for p in paths[:10]:
        chain = " → ".join(
            n.split("::")[-1].split("(")[0] for n in (p.get("pathNodes") or [])[:6]
        )
        lines.append(
            f"• {p.get('sinkType','?').upper()} sink: "
            f"{chain} "
            f"({p.get('hopCount','?')} hops)"
        )
    return "\n".join(lines) if lines else "No taint paths found."


# ── Correlation agent ─────────────────────────────────────────────────────


@dataclass
class CorrelationResult:
    app_id: str = ""
    report_markdown: str = ""
    top_findings: list[dict] = field(default_factory=list)
    cross_validated: list[dict] = field(default_factory=list)
    obfuscation_resilient: list[str] = field(default_factory=list)
    risk_score: float = 0.0
    duration_s: float = 0.0
    error: str = ""


class CorrelationAgent:
    """
    AI agent that correlates findings from all three analysis tracks
    and produces a structured vulnerability research report.
    """

    SYSTEM_PROMPT = """You are a mobile security research assistant specialising in 
Android vulnerability analysis. You analyse findings from three complementary sources:

1. STATIC analysis — code patterns, taint paths, manifest issues (may have false positives)
2. DYNAMIC analysis — runtime observations via Frida hooks (high confidence, app must run)  
3. FUZZING — crash-inducing inputs sent to exported components (confirmed crashes only)

Your role is to:
- Correlate findings across sources to identify true positives
- Rank vulnerabilities by exploitability (can an attacker actually trigger this?)
- Identify which vulnerabilities are resilient to code obfuscation (research value)
- Produce actionable findings for a security research paper

Be precise, use OWASP Mobile Top 10 and CWE references.
Format your response as structured Markdown."""

    def __init__(
        self,
        app_id: str,
        obfuscated: bool = False,
        obfuscation_technique: str = "none",
        backend: str = "claude",
        model: str | None = None,
    ):
        self.app_id = app_id
        self.obfuscated = obfuscated
        self.obfuscation_technique = obfuscation_technique
        self.backend = backend
        self.model = model
        self._db = GraphDB()

    def run(self) -> CorrelationResult:
        t_start = time.time()
        result = CorrelationResult(app_id=self.app_id)

        if self.backend == "claude" and not HAS_ANTHROPIC:
            result.error = (
                "anthropic package not installed — run: pip install anthropic"
            )
            log(f"  [ERROR] {result.error}", style="red")
            return result

        # Validate backend availability
        if self.backend == "claude":
            api_key = os.environ.get("ANTHROPIC_API_KEY", "")
            if not api_key:
                result.error = "ANTHROPIC_API_KEY not set"
                log(f"  [ERROR] {result.error}", style="red")
                return result
        elif self.backend == "ollama":
            import urllib.request

            try:
                urllib.request.urlopen("http://localhost:11434/api/tags", timeout=3)
            except Exception:
                result.error = "Ollama not running — start with: ollama serve"
                log(f"  [ERROR] {result.error}", style="red")
                return result

        log(f"\n[bold]Correlation agent: {self.app_id}[/bold]")

        # Fetch all data from Neo4j
        findings = self._fetch_findings()
        taint_paths = self._fetch_taint_paths()
        summary = self._compute_summary(findings)

        log(
            f"  Findings: {len(findings)} "
            f"(static={summary['static']}, "
            f"dynamic={summary['dynamic']}, "
            f"fuzzing={summary['fuzzing']})"
        )
        log(f"  Taint paths: {len(taint_paths)}")

        if not findings:
            result.error = "No findings in Neo4j — run analysis pipeline first"
            log(f"  [ERROR] {result.error}", style="yellow")
            self._db.close()
            return result

        # Build prompt
        prompt = self._build_prompt(findings, taint_paths, summary)

        # Call LLM (Claude or Ollama)
        log(f"  Calling {self.backend} for correlation analysis...")
        try:
            report = _call_llm(
                system=self.SYSTEM_PROMPT,
                user=prompt,
                backend=self.backend,
                model=self.model,
            )
            result.report_markdown = report

            # Extract structured data from the report
            result.top_findings = self._extract_top_findings(findings)
            result.cross_validated = self._extract_cross_validated(findings)
            result.risk_score = self._compute_risk_score(findings, taint_paths)

        except Exception as e:
            result.error = str(e)
            log(f"  [ERROR] Claude API call failed: {e}", style="red")

        result.duration_s = round(time.time() - t_start, 2)
        self._db.close()
        return result

    # ── Data fetching ─────────────────────────────────────────────────────

    def _fetch_findings(self) -> list[dict]:
        """Fetch all findings for this app from Neo4j."""
        with self._db._session() as s:
            result = s.run(
                """
                MATCH (f:Finding {appId:$id})
                RETURN f.source      AS source,
                       f.severity    AS severity,
                       f.cweId       AS cweId,
                       f.title       AS title,
                       f.description AS description,
                       f.evidence    AS evidence,
                       f.confidence  AS confidence,
                       f.obfuscated  AS obfuscated
                ORDER BY
                  CASE f.severity
                    WHEN 'CRITICAL' THEN 1
                    WHEN 'HIGH'     THEN 2
                    WHEN 'MEDIUM'   THEN 3
                    WHEN 'LOW'      THEN 4
                    ELSE 5
                  END
            """,
                id=self.app_id,
            )
            return [dict(r) for r in result]

    def _fetch_taint_paths(self) -> list[dict]:
        """Fetch taint paths from the call graph."""
        return self._db.get_taint_paths(self.app_id, max_depth=8)

    def _compute_summary(self, findings: list[dict]) -> dict:
        """Count findings by source and severity."""
        summary: dict = {
            "static": 0,
            "dynamic": 0,
            "fuzzing": 0,
            "CRITICAL": 0,
            "HIGH": 0,
            "MEDIUM": 0,
            "LOW": 0,
            "cwes": set(),
        }
        for f in findings:
            src = f.get("source", "")
            sev = f.get("severity", "")
            cwe = f.get("cweId", "")
            if src in summary:
                summary[src] += 1
            if sev in summary:
                summary[sev] += 1
            if cwe:
                summary["cwes"].add(cwe)
        summary["cwes"] = list(summary["cwes"])
        return summary

    # ── Prompt building ───────────────────────────────────────────────────

    def _build_prompt(
        self,
        findings: list[dict],
        taint_paths: list[dict],
        summary: dict,
    ) -> str:
        obfusc_note = (
            f"This is the **obfuscated variant** (technique: {self.obfuscation_technique}). "
            f"Note which findings are still detectable despite obfuscation."
            if self.obfuscated
            else "This is the **original unobfuscated** APK variant."
        )

        return f"""# Mobile Vulnerability Correlation Request

## App: `{self.app_id}`
{obfusc_note}

## Finding Summary
- Static findings:  {summary['static']}
- Dynamic findings: {summary['dynamic']}
- Fuzzing findings: {summary['fuzzing']}
- Unique CWEs:      {len(summary.get('cwes', []))}
- Critical:         {summary['CRITICAL']}
- High:             {summary['HIGH']}
- Medium:           {summary['MEDIUM']}

## All Findings (ordered by severity)
{_format_findings_for_prompt(findings)}

## Taint Paths (call graph — entry point → sink)
{_format_taint_paths(taint_paths)}

---

Please provide a structured analysis with these sections:

### 1. Cross-Track Confirmed Vulnerabilities
List vulnerabilities confirmed by 2+ analysis sources. These are the highest-confidence findings.
Format: `CWE-XX | Severity | Sources confirmed | Why this is exploitable`

### 2. Top 5 Most Exploitable Findings
Rank by: (1) attacker reachability, (2) impact, (3) ease of exploitation.
For each: title, CWE, why exploitable, recommended PoC approach.

### 3. False Positive Assessment
Which static findings are likely false positives (not confirmed by dynamic/fuzzing)?

### 4. Obfuscation Impact
{"Which findings would survive/fail detection if the APK were obfuscated?" if not self.obfuscated else "Which of these findings survived obfuscation? What does that tell us about detection resilience?"}

### 5. Research Contribution Summary
For a paper comparing detection rates across obfuscation techniques:
- What is the baseline detection rate for this app?
- Which vulnerability classes are most obfuscation-resilient?
- What detection gaps exist across the three analysis tracks?
"""

    # ── Post-processing ───────────────────────────────────────────────────

    def _extract_top_findings(self, findings: list[dict]) -> list[dict]:
        """Return top 5 findings by severity + confidence."""
        severity_order = {"CRITICAL": 0, "HIGH": 1, "MEDIUM": 2, "LOW": 3}
        sorted_findings = sorted(
            findings,
            key=lambda f: (
                severity_order.get(f.get("severity", ""), 4),
                -(f.get("confidence") or 0),
            ),
        )
        return sorted_findings[:5]

    def _extract_cross_validated(self, findings: list[dict]) -> list[dict]:
        """Return findings confirmed by 2+ sources."""
        from collections import defaultdict

        by_cwe: dict = defaultdict(set)
        by_cwe_findings: dict = defaultdict(list)

        for f in findings:
            cwe = f.get("cweId", "")
            src = f.get("source", "")
            if cwe:
                by_cwe[cwe].add(src)
                by_cwe_findings[cwe].append(f)

        cross = []
        for cwe, sources in by_cwe.items():
            if len(sources) >= 2:
                # Take the highest-severity finding for this CWE
                cross.append(
                    {
                        "cwe": cwe,
                        "sources": list(sources),
                        "count": len(by_cwe_findings[cwe]),
                        "title": by_cwe_findings[cwe][0].get("title", ""),
                        "severity": by_cwe_findings[cwe][0].get("severity", ""),
                    }
                )

        return sorted(cross, key=lambda x: len(x["sources"]), reverse=True)

    def _compute_risk_score(
        self, findings: list[dict], taint_paths: list[dict]
    ) -> float:
        """
        Composite risk score (0–10):
          - Any CRITICAL finding:         +3.0
          - Each additional CRITICAL:     +0.5 (capped at +2.0)
          - Any HIGH finding:             +2.0
          - Each additional HIGH:         +0.3 (capped at +1.5)
          - Taint paths confirmed:        +1.5 (if any)
          - Cross-validated findings:     +0.5 each (capped at +2.0)
        Total capped at 10.
        """
        critical = sum(1 for f in findings if f.get("severity") == "CRITICAL")
        high = sum(1 for f in findings if f.get("severity") == "HIGH")
        cross = len(self._extract_cross_validated(findings))
        has_paths = len(taint_paths) > 0

        score = 0.0
        if critical > 0:
            score += 3.0 + min((critical - 1) * 0.5, 2.0)
        if high > 0:
            score += 2.0 + min((high - 1) * 0.3, 1.5)
        if has_paths:
            score += 1.5
        score += min(cross * 0.5, 2.0)

        return round(min(score, 10.0), 1)


# ── CLI ───────────────────────────────────────────────────────────────────


def main() -> None:
    parser = argparse.ArgumentParser(
        description="Run AI correlation agent on collected findings"
    )
    parser.add_argument("--app-id", required=True)
    parser.add_argument("--obfuscated", default="false")
    parser.add_argument("--obfusc-technique", default="none")
    parser.add_argument("--output", default=None, help="Save report to this .md file")
    parser.add_argument(
        "--backend",
        default="claude",
        choices=["claude", "ollama"],
        help="LLM backend (default: claude)",
    )
    parser.add_argument("--model", default=None, help="Model name (e.g. llama3.1:8b)")
    args = parser.parse_args()

    agent = CorrelationAgent(
        app_id=args.app_id,
        obfuscated=args.obfuscated.lower() in ("true", "1", "yes"),
        obfuscation_technique=args.obfusc_technique,
        backend=args.backend,
        model=args.model,
    )
    result = agent.run()

    if result.error:
        print(f"ERROR: {result.error}")
        sys.exit(1)

    print("\n" + "=" * 60)
    print(result.report_markdown)
    print("=" * 60)

    print(f"\nRisk score: {result.risk_score}/10")
    print(f"Cross-validated findings: {len(result.cross_validated)}")
    for cv in result.cross_validated:
        print(
            f"  {cv['cwe']} ({cv['severity']}) — "
            f"confirmed by: {', '.join(cv['sources'])}"
        )

    if args.output:
        Path(args.output).write_text(result.report_markdown)
        print(f"\nReport saved to: {args.output}")

    sys.exit(0)


if __name__ == "__main__":
    main()
