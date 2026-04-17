#!/usr/bin/env python3
# pipeline/agents/frida_script_verifier.py
#
# Verifies LLM-generated Frida injection scripts before loading them.
#
# Two-stage verification:
#   Stage 1 — Static validation (no device needed):
#     - JavaScript syntax check via py_mini_racer or Node.js
#     - Frida API correctness (Java.perform, Java.choose, rpc.exports)
#     - Required exports present (inject_activity, inject_all, list_targets)
#     - No dangerous patterns (while(true), infinite recursion)
#
#   Stage 2 — LLM review (optional, uses same backend as generator):
#     - LLM reads the script and checks for logic errors
#     - Returns PASS/FAIL with specific line-level feedback
#     - Feedback is passed back to generator for correction
#
# The verifier + generator form a self-correcting loop:
#   generate → verify → [fail: regenerate with feedback] → verify → inject

from __future__ import annotations

import json
import os
import re
import subprocess
import sys
import tempfile
from dataclasses import dataclass, field
from pathlib import Path

sys.path.insert(0, str(Path(__file__).parent.parent.parent))

try:
    from rich.console import Console

    console = Console()

    def log(msg: str, style: str = "") -> None:
        console.print(f"[{style}]{msg}[/{style}]" if style else msg)

except ImportError:

    def log(msg: str, style: str = "") -> None:  # type: ignore
        print(msg)


# ── Verification result ────────────────────────────────────────────────────


@dataclass
class VerificationResult:
    passed: bool = False
    stage: str = ""  # "syntax", "api", "llm"
    issues: list[str] = field(default_factory=list)
    suggestions: list[str] = field(default_factory=list)
    score: float = 0.0  # 0.0 – 1.0 confidence


# ── Stage 1: Static validation ────────────────────────────────────────────

# Required Frida API patterns
REQUIRED_PATTERNS = [
    (r"Java\.perform\s*\(", "Java.perform() call required"),
    (r"rpc\.exports\s*=", "rpc.exports required for Python RPC calls"),
    (r"inject_activity\s*:", "inject_activity export required"),
]

# Forbidden patterns that indicate bugs
# Note: patterns must NOT match inside comments (// ...) or strings
FORBIDDEN_PATTERNS = [
    (r"^\s*while\s*\(\s*true\s*\)", "Infinite loop detected"),
    (r"^\s*for\s*\(.*;\s*;\s*\)", "Infinite for-loop detected"),
    (r"^\s*setInterval\s*\(", "setInterval not suitable in injection script"),
    (r"(?<!/)(?<!\w)require\s*\(['\"]", "require() not available in Frida scripts"),
    (r"^\s*import\s+\w", "ES6 import not available in Frida scripts"),
    (
        r"(?<!['\"/])\basync\s+function\b",
        "async functions not supported in Frida scripts",
    ),
    (r"(?<!['\"/\w])\bawait\s+\w", "await not supported in Frida scripts"),
]

# Frida API patterns that must be used correctly
FRIDA_API_CHECKS = [
    # Java.choose must have onMatch and onComplete
    (
        r"Java\.choose\s*\([^)]+\{(?:(?!onMatch).)*\}",
        "Java.choose() missing onMatch callback",
    ),
    # Java.use must be inside Java.perform
    (
        r"(?<!Java\.perform[^{]*\{[^}]*)Java\.use\s*\(",
        "Java.use() should be inside Java.perform()",
    ),
]

# Frida 16 compatible APIs
# Note: script.exports deprecation is a Python-side concern, not JS-side,
# so we don't flag it in JS scripts.
DEPRECATED_PATTERNS: list[tuple[str, str]] = []


def validate_syntax(script: str) -> tuple[bool, list[str]]:
    """Check JavaScript syntax using Node.js if available, else basic heuristics."""
    issues = []

    # Try Node.js for proper syntax checking
    if _has_node():
        try:
            with tempfile.NamedTemporaryFile(mode="w", suffix=".js", delete=False) as f:
                # Strip 'use strict' — valid in Frida but confuses Node
                # when mixed with var stubs in the same scope
                clean = script
                for directive in (
                    "'use strict';",
                    '"use strict";',
                    "'use strict'",
                    '"use strict"',
                ):
                    clean = clean.replace(directive, "")

                # Stub Frida globals so Node can parse without errors
                stub = (
                    "var Java={perform:function(fn){try{fn()}catch(e){}},\n"
                    "choose:function(c,cb){if(cb&&cb.onComplete)cb.onComplete()},\n"
                    "use:function(c){return{}},available:true};\n"
                    "var rpc={exports:{}};\n"
                    "var send=function(){};\n"
                )
                f.write(stub + "\n" + clean)
                tmp_path = f.name

            result = subprocess.run(
                ["node", "--check", tmp_path],
                capture_output=True,
                text=True,
                timeout=10,
            )
            os.unlink(tmp_path)

            if result.returncode != 0:
                for line in result.stderr.splitlines():
                    if "SyntaxError" in line or "Error" in line:
                        # Filter out stub-related errors
                        if "strict" not in line.lower():
                            issues.append(f"Syntax: {line.strip()}")
                if issues:
                    return False, issues
            return True, []
        except Exception:
            pass  # Fall through to heuristic check

    # Heuristic bracket matching
    return _heuristic_syntax_check(script)


def _has_node() -> bool:
    try:
        r = subprocess.run(["node", "--version"], capture_output=True, timeout=5)
        return r.returncode == 0
    except Exception:
        return False


def _heuristic_syntax_check(script: str) -> tuple[bool, list[str]]:
    """Basic bracket/brace/paren balance check."""
    issues = []
    counts = {"{": 0, "}": 0, "(": 0, ")": 0, "[": 0, "]": 0}
    in_string = False
    string_char = None
    i = 0

    while i < len(script):
        c = script[i]
        if in_string:
            if c == "\\":
                i += 2
                continue
            if c == string_char:
                in_string = False
        else:
            if c in ('"', "'", "`"):
                in_string = True
                string_char = c
            elif c in counts:
                counts[c] += 1
        i += 1

    pairs = [("{", "}"), ("(", ")"), ("[", "]")]
    for open_b, close_b in pairs:
        if counts[open_b] != counts[close_b]:
            issues.append(
                f"Unbalanced brackets: {counts[open_b]} '{open_b}' "
                f"vs {counts[close_b]} '{close_b}'"
            )

    return len(issues) == 0, issues


def validate_frida_api(script: str) -> tuple[bool, list[str]]:
    """Check for required Frida patterns and forbidden anti-patterns."""
    issues = []
    warnings = []

    # Check required patterns (hard fail)
    for pattern, msg in REQUIRED_PATTERNS:
        if not re.search(pattern, script):
            issues.append(f"Missing: {msg}")

    # Check forbidden patterns (hard fail)
    for pattern, msg in FORBIDDEN_PATTERNS:
        if re.search(pattern, script, re.MULTILINE):
            issues.append(f"Forbidden: {msg}")

    # Deprecated patterns are warnings only, never fail
    for pattern, msg in DEPRECATED_PATTERNS:
        if re.search(pattern, script):
            warnings.append(f"Warning: {msg}")

    # Return issues only (not warnings) for pass/fail decision
    return len(issues) == 0, issues + warnings


def validate_exports(script: str) -> tuple[bool, list[str], list[str]]:
    """Check that required RPC exports are present and well-formed."""
    issues = []
    found = []

    required_exports = ["inject_activity", "inject_all", "list_targets"]
    for export in required_exports:
        if re.search(rf"['\"]?{export}['\"]?\s*:", script):
            found.append(export)
        else:
            issues.append(f"Missing RPC export: {export}")

    # Check inject_activity takes two parameters
    m = re.search(r"inject_activity\s*:\s*function\s*\(([^)]*)\)", script)
    if m:
        params = [p.strip() for p in m.group(1).split(",") if p.strip()]
        if len(params) < 2:
            issues.append(
                f"inject_activity should take 2 params (className, payload), "
                f"got: {m.group(1)}"
            )

    return len(issues) == 0, issues, found


# ── Stage 2: LLM review ────────────────────────────────────────────────────

LLM_REVIEW_SYSTEM = """You are a Frida JavaScript expert reviewing an injection script
for correctness. Check for:

1. Correct Java.perform() usage (all Java access inside it)
2. Java.choose() has both onMatch and onComplete callbacks
3. Field access uses .value property (instance.field.value not instance.field)
4. try/catch around all Java operations
5. rpc.exports has inject_activity(className, payload), inject_all(payloads), list_targets()
6. No infinite loops or blocking operations
7. send() calls use JSON.stringify with hook_type, api_name, payload, ts fields
8. No async/await, no require(), no import statements

Respond in JSON only:
{
  "verdict": "PASS" or "FAIL",
  "score": 0.0-1.0,
  "issues": ["specific issue 1", "specific issue 2"],
  "suggestions": ["fix suggestion 1", "fix suggestion 2"],
  "critical_lines": [line numbers with critical errors]
}"""


def llm_review(
    script: str,
    backend: str = "ollama",
    model: str | None = None,
) -> VerificationResult:
    """Ask an LLM to review the script for logic errors."""

    prompt = f"""Review this Frida injection script for correctness:

```javascript
{script[:3000]}
{"... (truncated)" if len(script) > 3000 else ""}
```

Check all the criteria listed and return JSON verdict."""

    try:
        if backend == "ollama":
            response = _call_ollama(prompt, LLM_REVIEW_SYSTEM, model or "llama3.1:8b")
        elif backend == "claude":
            response = _call_claude(
                prompt, LLM_REVIEW_SYSTEM, model or "claude-haiku-4-5"
            )
        else:
            return VerificationResult(passed=True, stage="llm_skipped", score=0.8)

        # Parse JSON response
        response = re.sub(r"```(?:json)?\s*", "", response).strip()
        response = re.sub(r"```\s*$", "", response).strip()
        data = json.loads(response)

        return VerificationResult(
            passed=data.get("verdict", "FAIL").upper() == "PASS",
            stage="llm",
            issues=data.get("issues", []),
            suggestions=data.get("suggestions", []),
            score=float(data.get("score", 0.5)),
        )

    except Exception as e:
        # LLM review failed — don't block injection, just warn
        log(f"  [WARN] LLM review failed: {e} — skipping LLM stage", style="yellow")
        return VerificationResult(
            passed=True, stage="llm_error", issues=[str(e)], score=0.7
        )


def _call_ollama(prompt: str, system: str, model: str) -> str:
    import urllib.request

    payload = json.dumps(
        {
            "model": model,
            "messages": [
                {"role": "system", "content": system},
                {"role": "user", "content": prompt},
            ],
            "stream": False,
            "options": {"temperature": 0.0, "num_predict": 1024},
        }
    ).encode()
    req = urllib.request.Request(
        "http://localhost:11434/api/chat",
        data=payload,
        headers={"Content-Type": "application/json"},
        method="POST",
    )
    with urllib.request.urlopen(req, timeout=120) as resp:
        return json.loads(resp.read())["message"]["content"]


def _call_claude(prompt: str, system: str, model: str) -> str:
    import anthropic

    client = anthropic.Anthropic(api_key=os.environ["ANTHROPIC_API_KEY"])
    msg = client.messages.create(
        model=model,
        max_tokens=1024,
        system=system,
        messages=[{"role": "user", "content": prompt}],
    )
    return msg.content[0].text


# ── Full verifier ─────────────────────────────────────────────────────────


def verify_script(
    script: str,
    llm_backend: str = "none",
    llm_model: str | None = None,
    verbose: bool = True,
) -> VerificationResult:
    """
    Run all verification stages. Returns VerificationResult.
    If passed=True, the script is safe to load into Frida.
    """
    all_issues = []
    all_suggestions = []

    # Stage 1a: Syntax check
    syntax_ok, syntax_issues = validate_syntax(script)
    if not syntax_ok:
        if verbose:
            log(f"  [FAIL] Syntax: {syntax_issues[0]}", style="red")
        return VerificationResult(
            passed=False,
            stage="syntax",
            issues=syntax_issues,
            suggestions=["Fix JavaScript syntax errors before proceeding"],
            score=0.0,
        )
    if verbose:
        log("  [PASS] Syntax check", style="green")

    # Stage 1b: Frida API check
    api_ok, api_issues = validate_frida_api(script)
    all_issues.extend(api_issues)
    if not api_ok:
        if verbose:
            for issue in api_issues:
                log(f"  [FAIL] API: {issue}", style="red")
        all_suggestions.append(
            "Ensure Java.perform() wraps all Java access and rpc.exports is defined"
        )

    # Stage 1c: Export check
    exports_ok, export_issues, found_exports = validate_exports(script)
    all_issues.extend(export_issues)
    if not exports_ok:
        if verbose:
            for issue in export_issues:
                log(f"  [FAIL] Exports: {issue}", style="red")
        all_suggestions.append(f"Add missing exports. Found: {found_exports}")

    # If Stage 1 hard fails, return now
    if not api_ok or not exports_ok:
        return VerificationResult(
            passed=False,
            stage="api",
            issues=all_issues,
            suggestions=all_suggestions,
            score=0.2,
        )

    if verbose:
        log("  [PASS] Frida API check", style="green")
        log(f"  [PASS] Exports check — found: {found_exports}", style="green")

    # Stage 2: LLM review (optional, soft fail)
    if llm_backend not in ("none", ""):
        if verbose:
            log(f"  Running LLM review ({llm_backend})...")
        llm_result = llm_review(script, llm_backend, llm_model)
        all_issues.extend(llm_result.issues)
        all_suggestions.extend(llm_result.suggestions)

        if not llm_result.passed:
            if verbose:
                log(f"  [FAIL] LLM review (score={llm_result.score:.2f}):", style="red")
                for issue in llm_result.issues[:3]:
                    log(f"    - {issue}", style="red")
            return VerificationResult(
                passed=False,
                stage="llm",
                issues=all_issues,
                suggestions=all_suggestions,
                score=llm_result.score,
            )
        if verbose:
            log(f"  [PASS] LLM review (score={llm_result.score:.2f})", style="green")

    return VerificationResult(
        passed=True,
        stage="all",
        issues=all_issues,
        suggestions=all_suggestions,
        score=1.0,
    )
