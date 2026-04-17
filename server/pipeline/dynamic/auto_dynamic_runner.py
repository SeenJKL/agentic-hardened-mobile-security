#!/usr/bin/env python3
# pipeline/dynamic/auto_dynamic_runner.py
# Automated dynamic analysis — combines Frida API hooking with UI automation.
#
# Architecture:
#   - Frida hooks observe WHAT the app does (crypto, SQL, network, storage)
#   - UI automation drives WHERE the app goes (opens screens, inputs data)
#
# This eliminates manual interaction during dynamic analysis.
#
# UI Automation strategies (in order of preference):
#   1. ADB monkey   — random UI events (fast, no setup)
#   2. ADB input    — targeted screen taps + text input per component
#   3. Intent storm — launch each exported activity with test data
#
# The combination gives ~90% code coverage for simple apps like DIVA.

from __future__ import annotations

import json
import os
import subprocess
import sys
import time
import threading
from dataclasses import dataclass, field
from pathlib import Path

sys.path.insert(0, str(Path(__file__).parent.parent.parent))

from pipeline.db import GraphDB, FindingNode
from pipeline.trace_db import TraceDB

try:
    import frida

    HAS_FRIDA = True
except ImportError:
    HAS_FRIDA = False

try:
    from rich.console import Console

    console = Console()

    def log(msg: str, style: str = "") -> None:
        console.print(f"[{style}]{msg}[/{style}]" if style else msg)

except ImportError:

    def log(msg: str, style: str = "") -> None:  # type: ignore
        print(msg)


# ── Hook script (same as dynamic_runner.py) ───────────────────────────────

HOOKS_DIR = Path(__file__).parent / "frida_hooks"
HOOK_FILES = [
    "bypass_hooks.js",
    "crypto_hooks.js",
    "network_hooks.js",
    "file_hooks.js",
    "ipc_hooks.js",
    "injection_hooks.js",  # direct method injection via Frida RPC
]

# ── Finding rules (same as dynamic_runner.py) ────────────────────────────

_EVENT_FINDINGS = [
    # V5: password leaked in any event args/payload
    {
        "match": lambda e: (
            "password_from_server" in str(e.get("args", ""))
            or "password_from_server" in str(e.get("payload", ""))
        ),
        "title": "Plaintext password received from server",
        "cwe": "CWE-200",
        "severity": "HIGH",
        "source": "dynamic",
    },
    # V5: JWT token in show() args
    {
        "match": lambda e: (
            "eyJ" in str(e.get("args", ""))
            and "token" in str(e.get("args", "")).lower()
        ),
        "title": "JWT token exposed in UI",
        "cwe": "CWE-200",
        "severity": "HIGH",
        "source": "dynamic",
    },
    # V5: password in http response
    {
        "match": lambda e: (
            e.get("type") == "http_request"
            and '"password"' in str(e.get("respBody", ""))
            and e.get("result", "") in ("200", "201")
        ),
        "title": "Server response leaks plaintext password (V5)",
        "cwe": "CWE-200",
        "severity": "HIGH",
        "source": "dynamic",
    },
    # V1: SQL injection attempt triggered network request
    {
        "match": lambda e: (
            e.get("type") == "http_request"
            and ("OR" in str(e.get("args", [])) or "' OR" in str(e.get("args", [])))
        ),
        "title": "SQL injection payload sent to server",
        "cwe": "CWE-89",
        "severity": "HIGH",
        "source": "dynamic",
    },
    {
        "match": lambda e: e["hook_type"] == "crypto"
        and e["api_name"] == "Cipher.getInstance"
        and e["payload"].get("weak"),
        "title": "Weak cipher mode detected at runtime",
        "cwe": "CWE-327",
        "severity": "HIGH",
    },
    {
        "match": lambda e: e["hook_type"] == "crypto"
        and e["api_name"] == "SecretKeySpec"
        and len(e["payload"].get("key_hex", "")) > 0,
        "title": "Encryption key extracted at runtime",
        "cwe": "CWE-312",
        "severity": "HIGH",
    },
    {
        "match": lambda e: e["hook_type"] == "crypto"
        and e["api_name"] == "MessageDigest.getInstance"
        and e["payload"].get("weak"),
        "title": "Weak hash algorithm used at runtime",
        "cwe": "CWE-327",
        "severity": "HIGH",
    },
    {
        "match": lambda e: e["hook_type"] == "storage"
        and e["api_name"] == "SQLiteDatabase.rawQuery"
        and e["payload"].get("has_injection_risk"),
        "title": "SQL injection risk observed at runtime",
        "cwe": "CWE-89",
        "severity": "CRITICAL",
    },
    {
        "match": lambda e: e["hook_type"] == "storage"
        and e["api_name"] == "SharedPreferences.putString"
        and e["payload"].get("sensitive"),
        "title": "Sensitive data written to SharedPreferences",
        "cwe": "CWE-312",
        "severity": "HIGH",
    },
    {
        "match": lambda e: e["hook_type"] == "network"
        and e["api_name"] == "SSLContext.init"
        and e["payload"].get("trust_managers") == "null",
        "title": "Null TrustManager — all certificates accepted",
        "cwe": "CWE-295",
        "severity": "CRITICAL",
    },
    {
        "match": lambda e: e["hook_type"] == "network"
        and e["api_name"] == "URL.openConnection"
        and e["payload"].get("is_http"),
        "title": "Cleartext HTTP connection at runtime",
        "cwe": "CWE-319",
        "severity": "HIGH",
    },
    {
        "match": lambda e: e["hook_type"] == "ipc"
        and e["api_name"] == "WebView.addJavascriptInterface",
        "title": "JavaScript interface added to WebView at runtime",
        "cwe": "CWE-749",
        "severity": "HIGH",
    },
    {
        "match": lambda e: e["hook_type"] == "storage"
        and e["api_name"] == "FileOutputStream.open"
        and e["payload"].get("is_external"),
        "title": "Sensitive data written to external storage",
        "cwe": "CWE-312",
        "severity": "HIGH",
    },
    # Log activity — sensitive data written to logcat
    {
        "match": lambda e: e["hook_type"] == "storage"
        and e["api_name"] == "SQLiteDatabase.execSQL",
        "title": "Sensitive data written to SQLite database",
        "cwe": "CWE-312",
        "severity": "HIGH",
    },
    # Insecure logging — any Log.d/v/i call with sensitive-looking content
    {
        "match": lambda e: e["hook_type"] == "ipc"
        and e["api_name"] == "Activity.startActivityForResult",
        "title": "Activity started with implicit Intent",
        "cwe": "CWE-284",
        "severity": "MEDIUM",
    },
    # WebView loading URL
    {
        "match": lambda e: e["hook_type"] == "ipc"
        and e["api_name"] == "WebView.loadUrl"
        and e["payload"].get("url", "").startswith("http://"),
        "title": "WebView loading cleartext HTTP URL",
        "cwe": "CWE-319",
        "severity": "HIGH",
    },
    # SharedPreferences read of sensitive key
    {
        "match": lambda e: e["hook_type"] == "storage"
        and e["api_name"] == "SharedPreferences.getString"
        and e["payload"].get("sensitive"),
        "title": "Sensitive data read from SharedPreferences",
        "cwe": "CWE-312",
        "severity": "MEDIUM",
    },
    # Any rawQuery — even without injection risk — confirms DB access
    {
        "match": lambda e: e["hook_type"] == "storage"
        and e["api_name"] == "SQLiteDatabase.rawQuery"
        and not e["payload"].get("has_injection_risk"),
        "title": "SQLite database query at runtime",
        "cwe": "CWE-89",
        "severity": "MEDIUM",
    },
]

# ── DIVA-specific UI automation scripts ───────────────────────────────────
# Maps activity short names to a sequence of UI actions that trigger
# the vulnerability in that activity.

DIVA_INTERACTIONS = {
    "SQLInjectionActivity": [
        ("input_text", "' OR '1'='1"),
        ("tap_button", None),
    ],
    "SQLInjection2Activity": [
        ("input_text", "' OR '1'='1"),
        ("tap_button", None),
    ],
    "HardcodeActivity": [
        ("tap_button", None),  # just opening triggers hardcode check
    ],
    "Hardcode2Activity": [
        ("input_text", "supersecret"),
        ("tap_button", None),
    ],
    "InsecureDataStorage1Activity": [
        ("input_text_field1", "testuser"),
        ("input_text_field2", "testpass123"),
        ("tap_button", None),
    ],
    "InsecureDataStorage2Activity": [
        ("input_text", "sensitive_data"),
        ("tap_button", None),
    ],
    "InsecureDataStorage3Activity": [
        ("input_text", "external_secret"),
        ("tap_button", None),
    ],
    "InsecureDataStorage4Activity": [
        ("input_text", "temp_data"),
        ("tap_button", None),
    ],
    "LogActivity": [
        ("input_text", "creditcard:4111111111111111"),
        ("tap_button", None),
    ],
    "InputValidation1Activity": [
        ("input_text", "<script>alert(1)</script>"),
        ("tap_button", None),
    ],
    "InputValidation2URISchemeActivity": [
        ("input_text", "javascript:alert(1)"),
        ("tap_button", None),
    ],
    "InputValidation3Activity": [
        ("input_text", "' OR 1=1--"),
        ("tap_button", None),
    ],
    "APICredsActivity": [
        ("tap_button", None),
    ],
    "APICreds2Activity": [
        ("tap_button", None),
    ],
    "AccessControl1Activity": [
        ("tap_button", None),
    ],
}


# ── Stats ──────────────────────────────────────────────────────────────────


@dataclass
class AutoDynamicStats:
    app_id: str = ""
    events_collected: int = 0
    activities_visited: int = 0
    findings_written: int = 0
    duration_s: float = 0.0
    errors: list[str] = field(default_factory=list)


# ── Auto Dynamic Runner ───────────────────────────────────────────────────


class AutoDynamicRunner:
    """
    Automated dynamic analysis — no human interaction required.

    Combines:
    - Frida hooks (observe API calls)
    - Activity-by-activity UI automation (drive the app)
    - Monkey testing (catch any remaining screens)
    """

    def __init__(
        self,
        app_id: str,
        apk_path: str,
        device_id: str | None = None,
        obfuscated: bool = False,
        obfuscation_technique: str = "none",
        per_activity_timeout: int = 8,
        llm_backend: str = "none",  # "ollama", "claude", "template", "none"
        llm_model: str | None = None,
    ):
        self.app_id = app_id
        self.apk_path = apk_path
        self.device_id = device_id
        self.obfuscated = obfuscated
        self.obfuscation_technique = obfuscation_technique
        self.per_activity_timeout = per_activity_timeout
        self.llm_backend = llm_backend
        self.llm_model = llm_model
        self._generated_hook: str | None = None
        self._script_verified: bool = False
        self._current_pkg: str = app_id  # actual pkg (may differ after obfuscation)

        self._db = GraphDB()
        self._tdb = TraceDB()
        self._stats = AutoDynamicStats(app_id=app_id)
        self._events: list[dict] = []
        self._session = None
        self._script = None
        self._lock = threading.Lock()
        self._vuln_contexts: dict = {}  # short_name → VulnerabilityContext

    def run(self) -> AutoDynamicStats:
        if not HAS_FRIDA:
            self._stats.errors.append("frida not installed")
            return self._stats

        t_start = time.time()
        log(f"\n[bold]Auto dynamic analysis: {self.app_id}[/bold]")

        try:
            device = self._get_device()
            pid = self._get_pid(device)
            if pid is None:
                self._launch_app()
                time.sleep(2)
                pid = self._get_pid(device)
            if pid is None:
                raise RuntimeError("Cannot find app PID")

            # Generate app-specific Frida hooks via Claude
            # Uses VulnerabilityContext + field names from runtime inspection
            # Generated hooks register INJECTIONS[shortName] handlers that
            # call actual app methods (login, search, export) with payloads
            if self.llm_backend not in ("none", "template", ""):
                log(f"  Generating app-specific hooks via {self.llm_backend}...")
                self.generate_app_hooks()
            else:
                log(f"  Using injection_hooks.js for direct injection")

            log(f"  Attaching to PID {pid}...")
            self._session = device.attach(pid)
            script_src = self._load_hooks()
            self._script = self._session.create_script(script_src)
            self._script.on("message", self._on_message)
            self._script.load()
            log(f"  Hooks loaded")

            # Load VulnerabilityContexts from Neo4j — drives targeted testing
            # Fall back to "none" (original) contexts if technique has none
            # Field names don't change between obfuscation variants
            try:
                from pipeline.db import GraphDB as _GDB

                _db2 = _GDB()

                # Debug: show what techniques have contexts
                with _db2._session() as _s:
                    _r = _s.run(
                        """
                        MATCH (v:VulnerabilityContext {appId:$id})
                        RETURN DISTINCT v.obfuscationTech AS tech,
                               count(v) AS n
                        ORDER BY tech
                    """,
                        id=self.app_id,
                    )
                    _all = {row["tech"]: row["n"] for row in _r}
                log(f"  Available contexts in Neo4j: {_all}")
                log(f"  Querying for technique: {self.obfuscation_technique!r}")

                _ctxs = _db2.get_vulnerability_contexts(
                    self.app_id, self.obfuscation_technique
                )
                log(
                    f"  Found {len(_ctxs)} contexts for "
                    f"{self.obfuscation_technique!r}"
                )

                # Fallback: if no contexts for this technique,
                # use whichever technique has the most contexts
                if not _ctxs:
                    best_tech = max(_all, key=lambda t: _all[t]) if _all else "none"
                    log(
                        f"  No contexts for {self.obfuscation_technique!r} "
                        f"— falling back to {best_tech!r} "
                        f"({_all.get(best_tech, 0)} contexts)",
                        style="yellow",
                    )
                    _ctxs = _db2.get_vulnerability_contexts(self.app_id, best_tech)
                    log(f"  Fallback found {len(_ctxs)} contexts")

                self._vuln_contexts = {
                    c["activityShort"]: c for c in _ctxs if c.get("activityShort")
                }
                _db2.close()
                log(f"  VulnerabilityContexts loaded: {len(self._vuln_contexts)}")
            except Exception as e:
                log(f"  [WARN] VulnerabilityContext load failed: {e}", style="yellow")
                import traceback

                traceback.print_exc()

            # Phase A: Activity-by-activity targeted interaction
            log(f"\n  [Phase A] Targeted activity interaction...")
            components = self._get_exported_components()
            for comp in components:
                name = comp.get("name", "")
                short = name.split(".")[-1]
                self._visit_activity(name, short)
                self._stats.activities_visited += 1

            log(f"  Events collected: {self._stats.events_collected}")

        except Exception as e:
            log(f"  [ERROR] {e}", style="red")
            self._stats.errors.append(str(e))
        finally:
            self._cleanup()

        self._process_events()
        self._stats.duration_s = round(time.time() - t_start, 2)
        self._log_summary()

        # Update findings count and link script → findings in Neo4j
        try:
            self._db.update_script_findings_count(
                self.app_id, self.obfuscation_technique
            )
        except Exception as e:
            log(f"  [WARN] Script-findings link: {e}", style="yellow")

        self._db.close()
        return self._stats

    # ── Device helpers ─────────────────────────────────────────────────────

    def _adb(self, *args: str) -> subprocess.CompletedProcess:
        cmd = ["adb"]
        if self.device_id:
            cmd += ["-s", self.device_id]
        cmd += list(args)
        return subprocess.run(cmd, capture_output=True, text=True, timeout=15)

    def _get_device(self):
        try:
            return frida.get_usb_device(timeout=5)
        except Exception:
            return frida.get_remote_device()

    def _get_pid(self, device) -> int | None:
        # Use actual installed package name (may differ for ClassRename variants)
        pkg = getattr(self, "_current_pkg", self.app_id)
        for try_pkg in list(dict.fromkeys([pkg, self.app_id])):
            r = self._adb("shell", "pidof", try_pkg)
            for token in r.stdout.strip().split():
                if token.isdigit():
                    return int(token)
        # App not running — try to launch it before giving up
        log(f"  App not running, launching {pkg}...")
        self._launch_app()
        import time as _t

        _t.sleep(3)
        for try_pkg in list(dict.fromkeys([pkg, self.app_id])):
            r = self._adb("shell", "pidof", try_pkg)
            for token in r.stdout.strip().split():
                if token.isdigit():
                    return int(token)
        return None

    def _launch_app(self) -> None:
        # Use dumpsys to find actual activity names (handles ClassRename)
        import re

        pkg = getattr(self, "_current_pkg", self.app_id)
        shorts: list[str] = []
        try:
            r = self._adb("shell", "dumpsys", "package", pkg)
            for line in r.stdout.splitlines():
                m = re.search(r"[a-z0-9.]+/\.([a-zA-Z][a-zA-Z0-9_]+)", line)
                if m and m.group(1) not in shorts:
                    shorts.append(m.group(1))
        except Exception:
            pass

        # Try each activity — some crash (ClassRename layout issues), try all
        for short in shorts or ["SQLInjectionActivity"]:
            self._adb("shell", "am", "start", "-n", f"{pkg}/.{short}")
            time.sleep(2.5)
            pid_r = self._adb("shell", "pidof", pkg)
            if pid_r.stdout.strip():
                log(f"  Launched: {pkg}/.{short} (pid={pid_r.stdout.strip()})")
                return
        # Last resort: monkey
        self._adb(
            "shell", "monkey", "-p", pkg, "-c", "android.intent.category.LAUNCHER", "1"
        )

    def _get_screen_center(self) -> tuple[int, int]:
        r = self._adb("shell", "wm", "size")
        import re

        m = re.search(r"(\d+)x(\d+)", r.stdout)
        if m:
            return int(m.group(1)) // 2, int(m.group(2)) // 2
        return 540, 960

    def _get_exported_components(self) -> list[dict]:
        """
        Get all activities to visit for dynamic testing.
        Combines:
        1. Component nodes from Neo4j (jadx-discovered activities)
        2. VulnerabilityContext activities (includes renamed pe8244c8e classes)
           that may not appear in Component nodes due to ClassRename
        """
        seen: set[str] = set()
        components: list[dict] = []

        # Framework activities to skip — not app-owned screens
        _FW = (
            "androidx.",
            "android.",
            "com.google.",
            "kotlin.",
            "com.android.",
            "org.jetbrains.",
        )

        def _is_app_cls(cls: str) -> bool:
            return bool(cls) and not any(cls.startswith(p) for p in _FW)

        # Source 1: Component nodes
        # Prefer fromManifest=True nodes (real runtime names) over jadx names.
        # If both exist, manifest names win and jadx names are skipped.
        try:
            with self._db._session() as s:
                result = s.run(
                    """
                    MATCH (a:App {appId:$id})-[:HAS_COMPONENT]->(c:Component)
                    WHERE c.componentType = 'activity'
                    RETURN c.className AS name, c.exported AS exported,
                           coalesce(c.fromManifest, false) AS fromManifest
                    ORDER BY fromManifest DESC
                    LIMIT 30
                """,
                    id=self.app_id,
                )
                manifest_shorts: set = set()
                rows = list(result)
                # First pass: collect manifest short names
                for r in rows:
                    if r["fromManifest"]:
                        manifest_shorts.add(r["name"].split(".")[-1])
                # Second pass: add, skipping jadx names shadowed by manifest
                for r in rows:
                    cls = r["name"]
                    short = cls.split(".")[-1] if cls else ""
                    # Skip framework activities and jadx-renamed duplicates
                    if not _is_app_cls(cls):
                        continue
                    if not r["fromManifest"] and short in manifest_shorts:
                        continue
                    if cls and cls not in seen:
                        components.append({"name": cls, "exported": r["exported"]})
                        seen.add(cls)
        except Exception:
            pass

        # Source 2: VulnerabilityContext nodes — catches renamed activities
        # (pe8244c8e etc.) that Phase 4 of context builder recorded
        try:
            with self._db._session() as s:
                result = s.run(
                    """
                    MATCH (v:VulnerabilityContext {
                        appId:$id, obfuscationTech:$tech
                    })
                    WHERE v.activityClass IS NOT NULL
                    RETURN v.activityClass AS name
                """,
                    id=self.app_id,
                    tech=self.obfuscation_technique,
                )
                for r in result:
                    cls = r["name"]
                    if cls and cls not in seen and _is_app_cls(cls):
                        components.append({"name": cls, "exported": True})
                        seen.add(cls)
                        log(f"  + {cls.split('.')[-1]} (from VulnerabilityContext)")
        except Exception:
            pass

        # Sort: MainActivity last (may crash and kill Frida session)
        def _sort(c: dict) -> int:
            short = (c.get("name") or "").split(".")[-1]
            if short == "MainActivity":
                return 999
            return 0

        return sorted(components, key=_sort)

    # ── Activity interaction via Frida injection ─────────────────────────────

    def _visit_activity(self, component: str, short_name: str) -> None:
        """
        Inject payloads directly into the activity via Frida RPC.
        NO UI interaction — calls vulnerable methods directly on the instance.

        Flow:
        1. Launch activity (puts it on the heap)
        2. injectActivity(component, payload) — Frida finds the live instance
           via Java.choose() and calls the vulnerable method directly
        3. Existing hooks (storage, crypto, network) observe the API calls
        """
        pkg = getattr(self, "_current_pkg", self.app_id)
        orig_pkg = self.app_id

        def _try_launch(comp_arg: str) -> bool:
            r = self._adb("shell", "am", "start", "-n", comp_arg)
            out = (r.stdout + r.stderr) if hasattr(r, "stdout") else ""
            return "Error" not in out and "does not exist" not in out

        short = component.split(".")[-1]

        # Build candidates — dot-prefix (.ShortName) works for ALL cases:
        # - Normal:      jakhar.aseem.diva/.SQLInjectionActivity
        # - ClassRename: pbb962086.p5ca1327c.paa62f852/.p5de75165
        candidates = [
            f"{pkg}/.{short}",  # dot-prefix (confirmed working)
            f"{pkg}/{component}",  # full class path
            f"{pkg}/{orig_pkg}.{short}",  # renamed pkg + orig class
        ]
        # Deduplicate while preserving order
        seen_c: set = set()
        candidates = [c for c in candidates if not (c in seen_c or seen_c.add(c))]

        launched = False
        for comp_arg in candidates:
            if _try_launch(comp_arg):
                launched = True
                break

        time.sleep(2.5)

        if self._script is None:
            return

        # Get context-specific payloads
        ctx = self._vuln_contexts.get(short_name, {})
        payloads = ctx.get("suggestedPayloads") or [
            "' OR '1'='1",
            "sensitive_test_data",
            "test_user_input",
        ]
        cwe = ctx.get("cweId", "?")
        sink = ctx.get("sinkType", "?")

        # For ClassRename: renamedClass is the DEX name (pe8244c8e)
        # inject_activity must use this name for Java.choose() to find it
        renamed_class = ctx.get("renamedClass") or ""
        inject_target = renamed_class if renamed_class else component

        log(f"  [{cwe}/{sink}] {short_name} — {len(payloads)} payloads")

        # Direct injection — no UI, no EditText, no keyboard
        injected = 0
        crashed = False
        for payload in payloads[:3]:
            safe = self._sanitize_payload(payload)
            if not safe:
                continue
            try:
                # Use renamed DEX class if available, else manifest class
                self._script.exports_sync.inject_activity(inject_target, safe)
                injected += 1
                time.sleep(0.5)  # let hooks observe the API call
            except Exception as e:
                log(f"    [WARN] inject failed: {e}", style="yellow")
                crashed = True
                break

        if crashed and injected == 0:
            # Record activity crash in Neo4j
            try:
                self._db.write_activity_crash(
                    app_id=self.app_id,
                    activity_class=component,
                    technique=self.obfuscation_technique,
                    reason="inject_activity RPC failed — activity may have crashed",
                )
            except Exception:
                pass

        log(
            f"    Direct: {injected} payloads injected into {short_name}"
            + (" [CRASHED]" if crashed and injected == 0 else "")
        )

    def _context_ui_interact(self, input_fields: list, payloads: list) -> None:
        """
        Set field values directly via Frida setField RPC — no keyboard simulation.
        Instant, reliable, no clearing needed since setText replaces existing text.
        Falls back to adb only if Frida unavailable.
        """
        cx, cy = self._get_screen_center()
        h = cy * 2
        used_frida = False

        for payload in payloads[:2]:
            safe = self._sanitize_payload(payload)
            if not safe:
                continue

            if self._script:
                try:
                    if input_fields:
                        for hint in input_fields[:2]:
                            self._script.exports_sync.set_field(hint, safe)
                            time.sleep(0.05)
                    else:
                        self._script.exports_sync.set_field("", safe)
                    used_frida = True
                except Exception:
                    # Frida unavailable — adb fallback
                    for idx in range(min(2, max(1, len(input_fields)))):
                        field_y = int(h * (0.35 + idx * 0.13))
                        self._clear_and_type(cx, field_y, safe)
            else:
                self._clear_and_type(cx, int(h * 0.40), safe)

            # Tap submit
            time.sleep(0.2)
            for btn_y in [int(h * 0.62), int(h * 0.55), int(h * 0.70)]:
                self._adb("shell", "input", "tap", str(cx), str(btn_y))
                time.sleep(0.1)
            time.sleep(0.5)

        method = "Frida setField" if used_frida else "adb input"
        log(
            f"    [UI] {len(input_fields)} fields x "
            f"{len(payloads[:2])} payloads via {method}"
        )

    def _frida_clear_fields(self) -> bool:
        """
        Use Frida clear_fields() RPC to instantly setText("") on all EditTexts.
        This is the fastest possible clear — single RPC call, no keyboard events.
        Returns True if succeeded.
        """
        if not self._script:
            return False

        # Try dedicated clear_fields export (added to all generated scripts)
        try:
            self._script.exports_sync.clear_fields()
            time.sleep(0.1)
            return True
        except Exception:
            pass

        # Fallback: load a one-shot clear script
        if self._session:
            try:
                clear_script = self._session.create_script(
                    "Java.perform(function(){"
                    "Java.choose('android.widget.EditText',{"
                    "onMatch:function(et){try{et.setText('');"
                    "et.setSelection(0);}catch(e){}},"
                    "onComplete:function(){}})});"
                    "rpc.exports={clear:function(){}};"
                )
                clear_script.load()
                time.sleep(0.1)
                clear_script.unload()
                return True
            except Exception:
                pass

        return False

    @staticmethod
    def _sanitize_payload(text: str) -> str:
        """
        Strip payload prefixes like 'creditcard:', 'password:', 'INJECTED:'.
        Only the actual value should be typed into the field.
        e.g. 'creditcard:4111111111' → '4111111111'
             'INJECTED:password:abc' → 'abc'
             "' OR '1'='1"          → "' OR '1'='1"  (no prefix, unchanged)
        """
        # Strip known prefixes
        for prefix in (
            "INJECTED:",
            "creditcard:",
            "password:",
            "token:",
            "secret:",
            "key:",
        ):
            if text.lower().startswith(prefix.lower()):
                text = text[len(prefix) :]
        # Only keep printable ASCII, replace spaces with %s for adb
        safe = "".join(
            c if (c.isascii() and c.isprintable() and c != " ") else "%s"
            for c in text[:100]
        )
        return safe

    def _clear_and_type(self, x: int, y: int, text: str) -> None:
        """
        Clear a field and type new text using Frida setText for reliable clear.
        Clears immediately before typing to prevent stale text interference.
        """
        # Step 1: Tap to focus
        self._adb("shell", "input", "tap", str(x), str(y))
        time.sleep(0.2)

        # Step 2: Frida clear RIGHT before typing (not earlier)
        cleared = self._frida_clear_fields()
        if not cleared:
            # Fallback: CTRL+A + DEL
            self._adb("shell", "input", "keyevent", "KEYCODE_CTRL_A")
            time.sleep(0.05)
            self._adb("shell", "input", "keyevent", "KEYCODE_DEL")
        time.sleep(0.15)  # wait for clear to settle

        # Step 3: Verify clear with one more DEL just in case
        self._adb("shell", "input", "keyevent", "KEYCODE_MOVE_END")
        self._adb("shell", "input", "keyevent", "KEYCODE_DEL")
        time.sleep(0.05)

        # Step 4: Type sanitized payload (strip prefixes like 'password:')
        safe = self._sanitize_payload(text)
        if safe:
            self._adb("shell", "input", "text", safe)
        time.sleep(0.2)

    def _tap_button_in_region(self, cx: int, y_start: int, y_end: int) -> None:
        """
        Tap multiple positions in a vertical region to hit buttons/radio buttons.
        Radio buttons in DIVA are often at ~60-75% screen height.
        Tries 3 positions to improve hit rate.
        """
        step = (y_end - y_start) // 3
        for y in [y_start, y_start + step, y_start + step * 2]:
            self._adb("shell", "input", "tap", str(cx), str(y))
            time.sleep(0.15)

    def _adb_fallback_interact(self, short_name: str, payload: str) -> None:
        """
        Fallback UI interaction when Frida injection is unavailable.
        Properly clears existing text before typing, and tries multiple
        positions for buttons and radio buttons.
        """
        cx, cy = self._get_screen_center()
        w, h = cx * 2, cy * 2

        # DIVA layout constants (1080x1920 screen, scaled proportionally)
        field1_y = int(h * 0.36)  # first text input
        field2_y = int(h * 0.48)  # second text input (if any)
        button_y = int(h * 0.62)  # primary action button
        radio_y = int(h * 0.55)  # radio button region start
        radio_end = int(h * 0.75)  # radio button region end

        # 1. Clear and type into first field
        self._clear_and_type(cx, field1_y, payload)

        # 2. For activities with two fields (e.g. InsecureDataStorage1)
        #    fill second field with a different value
        self._clear_and_type(cx, field2_y, "testpass_" + payload[:10])

        # 3. Try to interact with radio buttons / checkboxes
        #    Scan horizontally across the radio region
        for x_offset in [-cx // 3, 0, cx // 3]:
            for y in range(radio_y, radio_end, int(h * 0.04)):
                self._adb("shell", "input", "tap", str(cx + x_offset), str(y))
                time.sleep(0.08)

        # 4. Tap the primary button
        self._adb("shell", "input", "tap", str(cx), str(button_y))
        time.sleep(0.3)

        # 5. Also try button at slightly different positions
        self._tap_button_in_region(cx, int(h * 0.60), int(h * 0.70))
        time.sleep(0.4)

    # ── Hook loading + messaging ───────────────────────────────────────────

    def _generate_injection_script(self) -> None:
        """
        Generate and verify a Frida injection script.
        Uses self-correcting loop: generate → verify → regenerate if failed.
        Saves verified script to Neo4j as a replay artifact.
        Falls back to template if all attempts fail.
        """
        try:
            from pipeline.agents.frida_script_generator import generate_and_verify

            log(
                f"  Generating + verifying injection script "
                f"via {self.llm_backend} (max 3 attempts)..."
            )
            script, verified = generate_and_verify(
                app_id=self.app_id,
                backend=self.llm_backend,
                model=self.llm_model,
                max_attempts=3,
                llm_verify=True,
                obfuscation_technique=self.obfuscation_technique,
            )
            self._generated_hook = script
            self._script_verified = verified
            status = "verified" if verified else "fallback (template)"
            log(f"  Injection script ready ({len(script)} chars, {status})")

            # Save to Neo4j with correct technique tag
            try:
                self._db.write_replay_script(
                    app_id=self.app_id,
                    technique=self.obfuscation_technique,
                    backend=self.llm_backend,
                    model=self.llm_model or "template",
                    script_js=script,
                    verified=verified,
                    verification_score=1.0 if verified else 0.0,
                    attempt=1,
                )
                log(
                    f"  Replay script saved to Neo4j "
                    f"(technique={self.obfuscation_technique})"
                )
            except Exception as db_err:
                log(f"  [WARN] Neo4j replay save: {db_err}", style="yellow")

        except Exception as e:
            log(
                f"  [WARN] Script generation failed: {e} — using default hooks",
                style="yellow",
            )
            self._generated_hook = None
            self._script_verified = False

    def _load_hooks(self) -> str:
        """
        Load Frida hooks for this app.

        Load order:
        1. Monitoring hooks (bypass, crypto, network, file, ipc)
        2. Generated app-specific hook — registers INJECTIONS[shortName]
           with targeted injection functions from Claude analysis
        3. injection_hooks.js LAST — its rpc.exports is authoritative
           (injectActivity checks INJECTIONS first, falls back to generic)
        """
        parts = []
        parts.append(
            """send(JSON.stringify({
    hook_type:'system', api_name:'script_loaded',
    payload:{status:'ok'}, ts:Date.now()
}));"""
        )

        # 1. Monitoring hooks
        monitoring = [f for f in HOOK_FILES if f != "injection_hooks.js"]
        for fname in monitoring:
            hook_path = HOOKS_DIR / fname
            if hook_path.exists():
                parts.append(hook_path.read_text())

        # 2. Generated app-specific hook (registers INJECTIONS handlers)
        safe_id = self.app_id.replace(".", "_")
        safe_tech = self.obfuscation_technique.replace("-", "_")
        generated = HOOKS_DIR / f"generated_{safe_id}_{safe_tech}.js"
        if generated.exists():
            parts.append(generated.read_text())
            log(f"  Loading: {generated.name} (Claude-generated injection)")
        else:
            log(
                f"  No generated hook for {self.app_id}/{self.obfuscation_technique} — using generic injection"
            )

        # 3. injection_hooks.js LAST — rpc.exports is authoritative
        injection = HOOKS_DIR / "injection_hooks.js"
        if injection.exists():
            parts.append(injection.read_text())
            log(f"  Loading: injection_hooks.js (authoritative RPC)")
        else:
            log(f"  [WARN] injection_hooks.js not found!", style="yellow")

        return "\n\n".join(parts)

    def generate_app_hooks(self) -> bool:
        """
        Generate app-specific Frida hooks for this technique via Claude.
        Creates generated_{app_id}_{technique}.js with targeted injection
        functions built from this technique's static analysis data.
        Returns True if generation succeeded.
        """
        safe_id = self.app_id.replace(".", "_")
        safe_tech = self.obfuscation_technique.replace("-", "_")
        output = HOOKS_DIR / f"generated_{safe_id}_{safe_tech}.js"

        if output.exists():
            log(f"  Hooks exist: {output.name}")
            return True

        try:
            from pipeline.agents.frida_hook_generator import generate_hooks

            log(
                f"  Generating hooks for {self.app_id} "
                f"[{self.obfuscation_technique}] via "
                f"{self.llm_backend}..."
            )
            script, verified = generate_hooks(
                app_id=self.app_id,
                obfuscation_technique=self.obfuscation_technique,
                backend=(
                    self.llm_backend
                    if self.llm_backend not in ("none", "template")
                    else "claude"
                ),
                output_path=str(output),
                max_attempts=3,
            )
            log(
                f"  Hooks {'verified' if verified else 'template'}: "
                f"{len(script)} chars → {output.name}"
            )
            return True
        except Exception as e:
            log(f"  [WARN] Hook generation failed: {e}", style="yellow")
            return False

    def _on_message(self, message: dict, data) -> None:
        if message.get("type") == "send":
            try:
                payload = message["payload"]
                event = json.loads(payload) if isinstance(payload, str) else payload

                # Normalise event format:
                # injection_hooks.js: {"type":"http_request", "args":[method,url,body]}
                # other hooks:        {"hook_type":"network",  "api_name":"..."}
                event_type = event.get("type", "")
                if event_type and "hook_type" not in event:
                    event["hook_type"] = (
                        "network" if event_type == "http_request" else event_type
                    )
                    event["api_name"] = event_type

                hook_type = event.get("hook_type", "")
                api_name = event.get("api_name", "")

                with self._lock:
                    self._events.append(event)
                    self._stats.events_collected += 1

                # Write PacketNode + log for HTTP traffic
                if event_type == "http_request":
                    self._write_packet_node(event)
                    args = event.get("args", [])
                    url = args[1] if len(args) > 1 else ""
                    method = args[0] if len(args) > 0 else ""
                    status = event.get("result", "?")
                    log(f"  [network ] {method} {url[:60]} → {status}")
                elif hook_type in ("bypass", "system"):
                    pass  # suppress SSL/system noise
                elif api_name.endswith("_hooks_loaded") or api_name.endswith(
                    "_registered"
                ):
                    pass  # suppress hook setup noise
                elif hook_type == "injection":
                    # Only log meaningful injection outcomes
                    if any(
                        x in api_name
                        for x in ("all_injected", "error", "login_triggered")
                    ):
                        log(f"  [inject  ] {api_name}")
                elif hook_type in ("crypto", "storage", "network", "ipc", "tls"):
                    log(f"  [{hook_type:8s}] {api_name}")
                # method_call, activity_resume/pause suppressed — too noisy

                self._tdb.log_frida_event(
                    app_id=self.app_id,
                    hook_type=hook_type,
                    api_name=api_name,
                    payload=json.dumps(event.get("payload", event.get("args", {}))),
                    obfuscated=self.obfuscated,
                    obfusc_tech=self.obfuscation_technique,
                )
            except Exception:
                pass
        elif message.get("type") == "error":
            desc = message.get("description", "")
            if "Java" not in desc:
                log(f"  [Frida] {desc[:80]}", style="yellow")

    def _write_packet_node(self, event: dict) -> None:
        """Write HTTP request/response as PacketNode to Neo4j."""
        try:
            import hashlib as _h, time as _t

            args = event.get("args", [])
            method = args[0] if len(args) > 0 else ""
            url = args[1] if len(args) > 1 else ""
            body = args[2] if len(args) > 2 else ""
            resp = event.get("respBody", "")
            status = event.get("result", "")
            ts = event.get("timestamp", int(_t.time() * 1000))
            pid = _h.sha256(f"{url}{ts}".encode()).hexdigest()[:16]
            with self._db._session() as s:
                s.run(
                    """
                    MERGE (p:PacketNode {packetId: $pid})
                    SET p.endpoint     = $url,
                        p.method       = $method,
                        p.statusCode   = $status,
                        p.requestBody  = $req,
                        p.responseBody = $resp,
                        p.timestamp    = $ts,
                        p.appId        = $appId,
                        p.obfuscTech   = $tech,
                        p.source       = 'frida'
                """,
                    pid=pid,
                    url=url,
                    method=method,
                    status=status,
                    req=body[:2000],
                    resp=resp[:2000],
                    ts=ts / 1000.0,
                    appId=self.app_id,
                    tech=self.obfuscation_technique,
                )
        except Exception:
            pass

    def _process_events(self) -> None:
        seen: set[str] = set()
        for raw_event in self._events:
            if raw_event.get("api_name", "").endswith("_hooks_loaded"):
                continue
            # Normalise event — injection_hooks.js uses "type"/"args" format
            event = dict(raw_event)
            if event.get("type") and not event.get("hook_type"):
                event["hook_type"] = event["type"]
                event["api_name"] = event.get(
                    "methodName", event.get("method", event["type"])
                )
                event["payload"] = {"args": event.get("args", [])}
            for rule in _EVENT_FINDINGS:
                try:
                    if rule["match"](event):
                        key = f"{rule['title']}|{event['api_name']}"
                        if key in seen:
                            continue
                        seen.add(key)
                        payload = event.get("payload", {})
                        evidence = (
                            f"[AutoDynamic/{event['hook_type']}] "
                            f"{event['api_name']}: "
                            + ", ".join(
                                f"{k}={str(v)[:60]}"
                                for k, v in list(payload.items())[:3]
                            )
                        )
                        node = FindingNode(
                            app_id=self.app_id,
                            title=rule["title"],
                            description=f"Observed via automated dynamic analysis",
                            source="dynamic",
                            severity=rule["severity"],
                            cwe_id=rule["cwe"],
                            obfuscated=self.obfuscated,
                            obfuscation_technique=self.obfuscation_technique,
                            platform="android",
                            evidence=evidence,
                            confidence=0.95,
                        )
                        self._db.write_finding(node)
                        self._stats.findings_written += 1
                        log(f"  [FINDING] [{rule['severity']}] {rule['title']}")
                except Exception:
                    pass

    def _cleanup(self) -> None:
        try:
            if self._script:
                self._script.unload()
        except Exception:
            pass
        try:
            if self._session:
                self._session.detach()
        except Exception:
            pass

    def _log_summary(self) -> None:
        s = self._stats
        log(
            f"\n[bold green]── Auto dynamic complete ──────────────────────[/bold green]"
        )
        log(f"  Activities visited: {s.activities_visited}")
        log(f"  Events collected:   {s.events_collected}")
        log(f"  Findings:           {s.findings_written}")
        log(f"  Duration:           {s.duration_s}s")
