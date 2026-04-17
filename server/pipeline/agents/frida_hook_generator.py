#!/usr/bin/env python3
# pipeline/agents/frida_hook_generator.py
#
# Generates app-specific Frida injection hooks from static analysis data.
# Unlike the hardcoded injection_hooks.js, this agent reads Neo4j and
# generates targeted hooks for ANY app — not just DIVA.
#
# Input:  Neo4j (VulnerabilityContext, Finding, Method nodes)
# Output: frida_hooks/generated_{app_id}.js
#
# Usage:
#   python -m pipeline.agents.frida_hook_generator \
#       --app-id jakhar.aseem.diva \
#       --technique none \
#       --output pipeline/dynamic/frida_hooks/generated_diva.js

from __future__ import annotations

import argparse
import json
import os
import re
import subprocess
import sys
import tempfile
from pathlib import Path

sys.path.insert(0, str(Path(__file__).parent.parent.parent))

from pipeline.db import GraphDB

try:
    from dotenv import load_dotenv

    load_dotenv(Path(__file__).parent.parent.parent / ".env")
except ImportError:
    pass

try:
    from rich.console import Console

    console = Console()

    def log(msg: str, style: str = "") -> None:
        console.print(f"[{style}]{msg}[/{style}]" if style else msg)

except ImportError:

    def log(msg: str, style: str = "") -> None:  # type: ignore
        print(msg)


# ── System prompt ─────────────────────────────────────────────────────────

SYSTEM_PROMPT = """You are an expert Android security researcher and Frida 16.7.3 engineer.

Your task: generate a Frida JavaScript file that directly calls vulnerable methods
on Android app instances. The script must work for ANY Android app given its
static analysis data.

FRIDA 16.7.3 RULES:
- All Java access inside Java.perform(function() { ... })
- Use Java.choose(className, {onMatch:function(i){}, onComplete:function(){}})
- NEVER use Java.use() on Activity classes — only Java.choose()
- Java.use() only for utility classes: SQLiteDatabase, SharedPreferences, Log, etc.
- To get a field: var f = instance.getClass().getDeclaredField('fieldName'); f.setAccessible(true); var val = Java.cast(f.get(instance), Java.use('fully.qualified.Type'));
- No async/await, no require(), no import
- Always wrap in try/catch, send error events on failure

REQUIRED OUTPUT STRUCTURE:
var INJECTIONS = {
    'ShortActivityName': function(payload) {
        Java.choose('full.package.ShortActivityName', {
            onMatch: function(instance) {
                try {
                    // call the vulnerable method directly
                    // DO NOT interact with UI or EditText
                } catch(e) {
                    send(JSON.stringify({hook_type:'injection',
                        api_name:'ShortActivityName.error',
                        payload:{error:e.toString()},ts:Date.now()}));
                }
            },
            onComplete: function() {}
        });
    },
    // ... one entry per vulnerable activity
};

function injectGeneric(className, payload) {
    Java.choose(className, {
        onMatch: function(instance) {
            try {
                send(JSON.stringify({hook_type:'injection',
                    api_name:className.split('.').pop()+'.generic',
                    payload:{p:payload.substring(0,80)},ts:Date.now()}));
            } catch(e) {}
        },
        onComplete: function() {}
    });
}

rpc.exports = {
    injectActivity: function(className, payload) {
        Java.perform(function() {
            var shortName = className.split('.').pop();
            if (INJECTIONS[shortName]) {
                try {
                    INJECTIONS[shortName](payload);
                    send(JSON.stringify({hook_type:'injection',
                        api_name:shortName+'.injected',
                        payload:{payload:payload.substring(0,80)},ts:Date.now()}));
                } catch(e) {
                    send(JSON.stringify({hook_type:'injection',
                        api_name:shortName+'.inject_error',
                        payload:{error:e.toString()},ts:Date.now()}));
                }
            } else { injectGeneric(className, payload); }
        });
    },
    injectAll: function(payloads) {
        Java.perform(function() {
            Object.keys(INJECTIONS).forEach(function(name) {
                payloads.forEach(function(p) {
                    try { INJECTIONS[name](p); } catch(e) {}
                });
            });
        });
        return Object.keys(INJECTIONS);
    },
    listTargets: function() { return Object.keys(INJECTIONS); },
    clearFields: function() { return true; }
};

CRITICAL OUTPUT RULES:
1. Output ONLY the var INJECTIONS = { ... }; block — nothing else
2. Do NOT include rpc.exports, injectGeneric, or any function outside INJECTIONS
3. The INJECTIONS entry must ALWAYS include a login step first when credentials fields exist
4. For apps with etUsername+etPassword+btnLogin: ALWAYS set these first, then click btnLogin
5. Only after login, inject the test payload into other fields

OUTPUT: raw JavaScript var INJECTIONS = {...}; block only. No rpc.exports. No markdown."""


# ── Context builder ────────────────────────────────────────────────────────


def build_hook_context(
    app_id: str,
    obfuscation_technique: str = "none",
) -> dict:
    """
    Pull everything needed to generate hooks:
    - VulnerabilityContexts (activity, CWE, fields, payloads, sink)
    - Activity field names from Neo4j method inspection
    - Taint paths (entry → sink)
    - Structural class mapping (for rename variants)
    Works for ANY Android app — not just DIVA.
    """
    db = GraphDB()
    try:
        # Vulnerability contexts — one per activity
        vuln_ctxs = db.get_vulnerability_contexts(app_id, obfuscation_technique)
        if not vuln_ctxs:
            vuln_ctxs = db.get_vulnerability_contexts(app_id, "none")

        # Taint paths — gives us entry method + sink method
        taint_paths = db.get_taint_paths(app_id, max_depth=8)

        # Static findings for context
        with db._session() as s:
            r = s.run(
                """
                MATCH (f:Finding {appId:$id, source:'static',
                                  obfuscationTech:$tech})
                RETURN f.cweId AS cwe, f.title AS title,
                       f.evidence AS evidence, f.severity AS severity
                ORDER BY f.severity LIMIT 30
            """,
                id=app_id,
                tech=obfuscation_technique,
            )
            findings = [dict(row) for row in r]

            # Methods per activity class
            r2 = s.run(
                """
                MATCH (m:Method {appId:$id})
                WHERE NOT m.isExternalSink
                RETURN m.className AS cls, m.methodName AS method,
                       m.methodSig AS sig, m.isSink AS isSink,
                       m.sinkType AS sinkType
                LIMIT 100
            """,
                id=app_id,
            )
            methods = [dict(row) for row in r2]

        # Structural class mapping — resolves renamed classes back to originals
        # Load from auto-generated mapping file if available
        class_mapping: dict = {}
        import glob as _glob

        mapping_files = sorted(
            _glob.glob(
                f"reports/class_mapping_{obfuscation_technique}_"
                f"{app_id.replace('.','_')}.json"
            )
        )
        if not mapping_files:
            # Also check generic rename mapping
            mapping_files = sorted(
                _glob.glob(f"reports/class_mapping_{obfuscation_technique}_*.json")
            )
        if mapping_files:
            try:
                import json as _json

                raw = _json.loads(Path(mapping_files[-1]).read_text())
                # Build reverse map: obfuscated_short → original_short
                for orig, info in raw.items():
                    if isinstance(info, dict):
                        obs = info.get("obfuscated", "")
                        if obs:
                            class_mapping[obs] = orig
                            class_mapping[orig] = obs  # both directions
            except Exception:
                pass

        return {
            "app_id": app_id,
            "technique": obfuscation_technique,
            "vuln_contexts": vuln_ctxs,
            "taint_paths": taint_paths,
            "findings": findings,
            "methods": methods,
            "class_mapping": class_mapping,  # {renamed → original, original → renamed}
        }
    finally:
        db.close()


def format_context(ctx: dict) -> str:
    """Format context into a structured prompt for the LLM."""
    app_id = ctx["app_id"]
    technique = ctx["technique"]
    lines = [
        f"App: {app_id}",
        f"Obfuscation: {technique}",
        "",
    ]

    # Include class mapping for rename variants
    class_mapping = ctx.get("class_mapping", {})
    if class_mapping and technique in ("rename", "rename-method", "rename-field"):
        lines.append("CLASS NAME MAPPING (original → renamed at runtime):")
        lines.append("CRITICAL: Use the RENAMED class names in Java.choose() calls.")
        shown = 0
        for orig, obs in class_mapping.items():
            # Only show original→renamed direction (not reverse)
            if not orig.startswith("p") or len(orig) < 6:
                lines.append(f"  {orig} → {obs}")
                shown += 1
                if shown >= 10:
                    break
        lines.append("")

    lines.append("VULNERABILITY CONTEXTS (use these to write injection functions):")

    # Group methods by class for quick lookup
    methods_by_class: dict[str, list] = {}
    for m in ctx.get("methods", []):
        cls = (m.get("cls") or "").split(".")[-1]
        methods_by_class.setdefault(cls, []).append(m)

    # Deduplicate contexts by activity short name
    seen_activities: set = set()
    for v in ctx.get("vuln_contexts", [])[:12]:
        short = (v.get("activityShort") or "").replace("$", "")
        full_cls = v.get("activityClass") or f"{app_id}.{short}"
        cwe = v.get("cweId", "")
        sink_type = v.get("sinkType", "")
        sink_meth = v.get("sinkMethod", "")
        fields = v.get("inputFields") or []
        payloads = v.get("suggestedPayloads") or []

        # Runtime-inspected data (most reliable)
        sink_field = v.get("sinkFieldName", "")
        trigger_methods = v.get("triggerMethods") or []

        # Get declared methods from Neo4j Method nodes
        cls_methods = [
            m["method"]
            for m in methods_by_class.get(short, [])
            if m.get("method")
            not in ("onCreate", "<init>", "onResume", "onPause", "onDestroy")
        ]
        call_methods = trigger_methods or cls_methods[:5]

        # Separate UI fields into buttons vs inputs
        btn_fields = [
            f
            for f in fields
            if f.startswith("[btn]") or "btn" in f.lower() or "button" in f.lower()
        ]
        input_fields = [
            f for f in fields if not f.startswith("[btn]") and "btn" not in f.lower()
        ]
        btn_names = [f.replace("[btn]", "") for f in btn_fields]

        act_key = f"{short}|{cwe}"
        if act_key in seen_activities:
            continue
        seen_activities.add(act_key)

        lines.append(f"\n  Activity: {full_cls}")
        lines.append(f"  CWE: {cwe} | Sink type: {sink_type}")
        lines.append(f"  Sink method: {sink_meth or 'unknown'}")
        lines.append(f"  Sink field (runtime): {sink_field or 'unknown'}")
        lines.append(f"  Input field names: {input_fields[:5]}")
        lines.append(f"  Button names: {btn_names[:5]}")
        lines.append(f"  Methods available: {call_methods[:5]}")
        lines.append(f"  Suggested payloads: {[p[:60] for p in payloads[:3]]}")

    # Add taint paths
    if ctx.get("taint_paths"):
        lines.append("\nTAINT PATHS (confirmed code paths to sinks):")
        for p in ctx["taint_paths"][:5]:
            entry = (p.get("entryMethod") or "").split("::")
            entry_cls = entry[0].split(".")[-1] if entry else "?"
            entry_meth = entry[1] if len(entry) > 1 else "?"
            sink = p.get("sinkMethod") or "?"
            sink_type = p.get("sinkType") or "?"
            lines.append(f"  {entry_cls}.{entry_meth} → {sink_type}.{sink}")

    lines.append(
        """
INJECTION STRATEGY — for ANY Android app:

For each Activity in VULNERABILITY CONTEXTS, write one INJECTIONS[shortName] entry.

STEP 1 — Get the live activity instance via Java.choose(fullClassName, {...})
STEP 2 — Use getDeclaredField(fieldName) with the EXACT field names from "Input field names"
STEP 3 — Call the button's performClick() using the exact name from "Button names"
         OR call the method directly from "Methods available"

CONFIRMED WORKING PATTERN for Android View-based apps:
Use Java.registerClass + Handler.post to run on UI thread.
setText MUST use Editable.insert(0, javaString) — direct setText() fails.

    'ActivityShortName': function(payload) {
        Java.choose('full.package.ActivityShortName', {
            onMatch: function(activity) {
                var Handler  = Java.use('android.os.Handler');
                var Looper   = Java.use('android.os.Looper');
                var EditText = Java.use('android.widget.EditText');
                var Button   = Java.use('android.widget.Button');
                var String_  = Java.use('java.lang.String');
                var handler  = Handler.$new(Looper.getMainLooper());

                Java.registerClass({
                    name: 'com.research.Inject_' + Date.now(),
                    implements: [Java.use('java.lang.Runnable')],
                    methods: {
                        run: function() {
                            try {
                                var cls = activity.getClass();
                                // Set each input field:
                                var uf = cls.getDeclaredField('FIELD_NAME');
                                uf.setAccessible(true);
                                var et = Java.cast(uf.get(activity), EditText);
                                et.getText().clear();
                                et.getText().insert(0, String_.$new(payload));
                                // Click button:
                                var bf = cls.getDeclaredField('BUTTON_NAME');
                                bf.setAccessible(true);
                                Java.cast(bf.get(activity), Button).performClick();
                            } catch(e) {
                                Java.use('android.util.Log').d('inject', e.toString());
                            }
                        }
                    }
                }).$new();  // DON'T call handler.post — Java.registerClass auto-runs? NO.

                // CORRECT: create instance then post
                var runnableClass = Java.registerClass({...});
                handler.post(runnableClass.$new());
            },
            onComplete: function() {}
        });
    }

RULES:
1. Use EXACT field names from "Input field names" — do NOT guess
2. Use EXACT button names from "Button names" — do NOT guess  
3. ALWAYS use Handler.post + Java.registerClass for UI thread safety
4. ALWAYS use Editable.insert(0, String_.$new(value)) not setText()
5. For network sinks: set all input fields THEN click the trigger button
6. ALWAYS wrap inner run() in try/catch"""
    )

    lines.append("\nEXAMPLE using CONFIRMED WORKING PATTERN (Handler+registerClass):")
    lines.append(
        """
    'MainActivity': function(payload) {
        Java.choose('com.example.app.ui.MainActivity', {
            onMatch: function(activity) {
                var Handler  = Java.use('android.os.Handler');
                var Looper   = Java.use('android.os.Looper');
                var EditText = Java.use('android.widget.EditText');
                var Button   = Java.use('android.widget.Button');
                var String_  = Java.use('java.lang.String');
                var handler  = Handler.$new(Looper.getMainLooper());
                var RunClass = Java.registerClass({
                    name: 'com.research.Inj_' + Math.floor(Math.random()*1000000),
                    implements: [Java.use('java.lang.Runnable')],
                    methods: {
                        run: function() {
                            try {
                                var cls = activity.getClass();
                                var uf = cls.getDeclaredField('etUsername');
                                uf.setAccessible(true);
                                var etU = Java.cast(uf.get(activity), EditText);
                                etU.getText().clear();
                                etU.getText().insert(0, String_.$new(payload));
                                var pf = cls.getDeclaredField('etPassword');
                                pf.setAccessible(true);
                                var etP = Java.cast(pf.get(activity), EditText);
                                etP.getText().clear();
                                etP.getText().insert(0, String_.$new('test123'));
                                var bf = cls.getDeclaredField('btnLogin');
                                bf.setAccessible(true);
                                Java.cast(bf.get(activity), Button).performClick();
                            } catch(e) {
                                Java.use('android.util.Log').d('inject', e.toString());
                            }
                        }
                    }
                });
                handler.post(RunClass.$new());
            },
            onComplete: function() {}
        });
    }"""
    )

    # Add explicit login strategy if login fields detected
    all_fields = []
    for v in ctx.get("vuln_contexts", []):
        all_fields.extend(v.get("inputFields") or [])
    has_login = any("etUsername" in f or "btnLogin" in f for f in all_fields)

    if has_login:
        lines.append(
            """
LOGIN-FIRST STRATEGY (app has etUsername + btnLogin):
The INJECTIONS['MainActivity'] function MUST:
1. First set etUsername='admin' and etPassword='admin123' and click btnLogin
2. Wait is NOT needed — the click triggers async Retrofit call
3. Then also set the test payload into OTHER fields (etSearchQuery, etExportFormat etc.)
4. Then click btnSearch or btnExport to trigger those vulnerabilities too
All in ONE registerClass.run() block — the app handles async internally.
"""
        )

    lines.append(
        """
For EACH activity in VULNERABILITY CONTEXTS, write ONE INJECTIONS entry.
Use ONLY the exact field names and button names provided — do not invent names.
Output ONLY: var INJECTIONS = { 'ActivityName': function(payload) { ... } };
"""
    )

    return "\n".join(lines)


# ── LLM caller ────────────────────────────────────────────────────────────


def call_claude(prompt: str, model: str = "claude-sonnet-4-5") -> str:
    import anthropic

    client = anthropic.Anthropic(api_key=os.environ.get("ANTHROPIC_API_KEY", ""))
    msg = client.messages.create(
        model=model,
        max_tokens=8192,
        system=SYSTEM_PROMPT,
        messages=[{"role": "user", "content": prompt}],
    )
    return msg.content[0].text


def call_ollama(prompt: str, model: str = "llama3.1:8b") -> str:
    import urllib.request

    payload = json.dumps(
        {
            "model": model,
            "messages": [
                {"role": "system", "content": SYSTEM_PROMPT},
                {"role": "user", "content": prompt},
            ],
            "stream": False,
            "options": {"temperature": 0.1, "num_predict": 8192},
        }
    ).encode()
    req = urllib.request.Request(
        "http://localhost:11434/api/chat",
        data=payload,
        headers={"Content-Type": "application/json"},
        method="POST",
    )
    with urllib.request.urlopen(req, timeout=300) as resp:
        return json.loads(resp.read())["message"]["content"]


# ── Verifier ──────────────────────────────────────────────────────────────


def verify_js(script: str) -> tuple[bool, list[str]]:
    """Verify JS syntax and required structure."""
    issues = []

    # Syntax check via Node.js
    try:
        with tempfile.NamedTemporaryFile(mode="w", suffix=".js", delete=False) as f:
            stub = (
                "var Java={perform:function(fn){try{fn()}catch(e){}},\n"
                "choose:function(c,cb){if(cb&&cb.onComplete)cb.onComplete()},\n"
                "use:function(c){return{$new:function(){return{}}}},\n"
                "cast:function(o,t){return o},implement:function(i,o){return o}};\n"
                "var rpc={exports:{}};\nvar send=function(){};\n"
            )
            clean = script.replace("'use strict';", "").replace('"use strict";', "")
            f.write(stub + "\n" + clean)
            tmp = f.name
        result = subprocess.run(
            ["node", "--check", tmp], capture_output=True, text=True, timeout=10
        )
        os.unlink(tmp)
        if result.returncode != 0:
            for line in result.stderr.splitlines():
                if "SyntaxError" in line or "Error" in line:
                    if "strict" not in line.lower():
                        issues.append(f"Syntax: {line.strip()}")
            if issues:
                return False, issues
    except Exception:
        pass

    # Required structure checks — generated hook only needs INJECTIONS + Java.choose
    # rpc.exports is provided by injection_hooks.js, not the generated hook
    if "var INJECTIONS" not in script and "INJECTIONS =" not in script:
        issues.append("Missing: INJECTIONS object")
    if "Java.choose" not in script:
        issues.append("Missing: Java.choose() calls")
    if "registerClass" not in script and "runOnUiThread" not in script:
        issues.append("Missing: UI thread mechanism (registerClass or runOnUiThread)")

    return len(issues) == 0, issues


# ── Main generator ────────────────────────────────────────────────────────


def generate_hooks(
    app_id: str,
    obfuscation_technique: str = "none",
    backend: str = "claude",
    model: str | None = None,
    output_path: str | None = None,
    max_attempts: int = 3,
) -> tuple[str, bool]:
    """
    Generate app-specific Frida hooks from static analysis.
    Returns (script_js, verified).
    """
    log(f"\n[bold]Generating Frida hooks: {app_id}[/bold]")
    log(f"  Technique: {obfuscation_technique} | Backend: {backend}")

    # Build context from Neo4j
    ctx = build_hook_context(app_id, obfuscation_technique)
    n_contexts = len(ctx.get("vuln_contexts", []))
    log(f"  Vulnerability contexts: {n_contexts}")

    if n_contexts == 0:
        log(
            "  [WARN] No vulnerability contexts — using minimal template",
            style="yellow",
        )

    prompt = format_context(ctx)
    log(f"  Prompt: {len(prompt)} chars")

    previous_issues: list[str] = []

    for attempt in range(1, max_attempts + 1):
        log(f"  Attempt {attempt}/{max_attempts}...")

        if previous_issues and attempt > 1:
            feedback = "\n".join(f"  - {i}" for i in previous_issues[:5])
            full_prompt = (
                prompt + "\n\nPREVIOUS ATTEMPT FAILED — fix these issues:\n" + feedback
            )
        else:
            full_prompt = prompt

        try:
            if backend == "claude":
                raw = call_claude(full_prompt, model or "claude-sonnet-4-5")
            elif backend == "ollama":
                raw = call_ollama(full_prompt, model or "llama3.1:8b")
            else:
                log("  Unknown backend", style="red")
                return _minimal_template(app_id, ctx), False

            # Clean markdown fences if present
            script = re.sub(r"```(?:javascript|js)?\s*", "", raw)
            script = re.sub(r"```\s*$", "", script).strip()

            # Strip rpc.exports BEFORE verify — generated hook should only
            # contain INJECTIONS block; rpc.exports is in injection_hooks.js
            if "rpc.exports" in script:
                # Remove from rpc.exports to end of file
                idx = script.find("\nrpc.exports")
                if idx < 0:
                    idx = script.find("rpc.exports")
                if idx > 0:
                    script = script[:idx].strip()
            # Strip standalone helper functions
            for fn_sig in ["\nfunction injectGeneric", "\nfunction injectAll"]:
                if fn_sig in script:
                    script = script[: script.find(fn_sig)].strip()

        except Exception as e:
            log(f"  [ERROR] Generation failed: {e}", style="red")
            previous_issues = [str(e)]
            continue

        # Verify
        passed, issues = verify_js(script)
        if passed:
            log(f"  [bold green]Verified on attempt {attempt}[/bold green]")

            # Strip rpc.exports if present — injection_hooks.js provides it
            if "rpc.exports" in script:
                import re as _re

                # Remove everything from rpc.exports onwards
                script = _re.sub(
                    r"\nrpc\.exports\s*=\s*\{.*", "", script, flags=_re.DOTALL
                ).strip()
                # Also strip standalone helper functions added by Claude
                for fn in ["function injectGeneric", "function injectAll"]:
                    if fn in script:
                        idx = script.find(fn)
                        # Find matching closing brace
                        script = script[:idx].strip()

            # Save to file
            if output_path:
                Path(output_path).parent.mkdir(parents=True, exist_ok=True)
                Path(output_path).write_text(script)
                log(f"  Saved: {output_path}")

            # Save to Neo4j with type=generated
            try:
                db = GraphDB()
                script_id = db.write_replay_script(
                    app_id=app_id,
                    technique=obfuscation_technique,
                    backend=backend,
                    model=model or "claude-sonnet-4-5",
                    script_js=script,
                    verified=True,
                    verification_score=1.0,
                    attempt=attempt,
                    script_type="generated",
                )
                db.close()
                log(f"  Saved to Neo4j (id={script_id}, type=generated)")
            except Exception as e:
                log(f"  [WARN] Neo4j save: {e}", style="yellow")

            return script, True

        previous_issues = issues
        log(f"  Verification failed — {issues[:2]}", style="yellow")

    # All attempts failed — use minimal template
    log(f"  [WARN] All {max_attempts} attempts failed — using template", style="yellow")
    fallback = _minimal_template(app_id, ctx)
    if output_path:
        Path(output_path).parent.mkdir(parents=True, exist_ok=True)
        Path(output_path).write_text(fallback)
    return fallback, False


def _minimal_template(app_id: str, ctx: dict) -> str:
    """Minimal working template when LLM fails."""
    vuln_ctxs = ctx.get("vuln_contexts", [])
    entries = []
    for v in vuln_ctxs[:8]:
        short = (v.get("activityShort") or "Unknown").replace("$", "")
        full_cls = v.get("activityClass") or f"{app_id}.{short}"
        payloads = v.get("suggestedPayloads") or ["test_payload"]
        p0 = payloads[0].replace("'", "\\'")[:80]
        entries.append(
            f"""    '{short}': function(payload) {{
        Java.choose('{full_cls}', {{
            onMatch: function(i) {{
                try {{
                    send(JSON.stringify({{hook_type:'injection',
                        api_name:'{short}.called',
                        payload:{{p:payload.substring(0,80)}},ts:Date.now()}}));
                }} catch(e) {{}}
            }},
            onComplete: function() {{}}
        }});
    }}"""
        )

    injections = (
        ",\n".join(entries) if entries else "    '__placeholder__': function(p) {}"
    )

    return f"""// Auto-generated Frida hooks for {app_id}
// Generated by frida_hook_generator.py (template fallback)
var INJECTIONS = {{
{injections}
}};

function injectGeneric(className, payload) {{
    Java.choose(className, {{
        onMatch: function(i) {{
            try {{
                send(JSON.stringify({{hook_type:'injection',
                    api_name:className.split('.').pop()+'.generic',
                    payload:{{p:payload.substring(0,80)}},ts:Date.now()}}));
            }} catch(e) {{}}
        }},
        onComplete: function() {{}}
    }});
}}

rpc.exports = {{
    injectActivity: function(className, payload) {{
        Java.perform(function() {{
            var s = className.split('.').pop();
            if (INJECTIONS[s]) {{
                try {{
                    INJECTIONS[s](payload);
                    send(JSON.stringify({{hook_type:'injection',
                        api_name:s+'.injected',
                        payload:{{payload:payload.substring(0,80)}},ts:Date.now()}}));
                }} catch(e) {{
                    send(JSON.stringify({{hook_type:'injection',
                        api_name:s+'.error',payload:{{error:e.toString()}},ts:Date.now()}}));
                }}
            }} else {{ injectGeneric(className, payload); }}
        }});
    }},
    injectAll: function(payloads) {{
        Java.perform(function() {{
            Object.keys(INJECTIONS).forEach(function(n) {{
                payloads.forEach(function(p) {{
                    try {{ INJECTIONS[n](p); }} catch(e) {{}}
                }});
            }});
        }});
        return Object.keys(INJECTIONS);
    }},
    listTargets: function() {{ return Object.keys(INJECTIONS); }},
    clearFields: function() {{ return true; }}
}};
"""


# ── CLI ───────────────────────────────────────────────────────────────────


def main() -> None:
    parser = argparse.ArgumentParser(
        description="Generate app-specific Frida hooks from static analysis"
    )
    parser.add_argument("--app-id", required=True)
    parser.add_argument("--technique", default="none")
    parser.add_argument("--backend", default="claude", choices=["claude", "ollama"])
    parser.add_argument("--model", default=None)
    parser.add_argument("--output", default=None, help="Output JS file path")
    parser.add_argument("--attempts", type=int, default=3)
    args = parser.parse_args()

    if not args.output:
        safe_id = args.app_id.replace(".", "_")
        args.output = f"pipeline/dynamic/frida_hooks/generated_{safe_id}.js"

    script, verified = generate_hooks(
        app_id=args.app_id,
        obfuscation_technique=args.technique,
        backend=args.backend,
        model=args.model,
        output_path=args.output,
        max_attempts=args.attempts,
    )
    print(f"\nResult: {'VERIFIED' if verified else 'FALLBACK'}")
    print(f"Output: {args.output}")
    print(f"Size:   {len(script)} chars")
    print(f"First 200 chars:\n{script[:200]}")


if __name__ == "__main__":
    main()
