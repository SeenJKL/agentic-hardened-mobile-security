#!/usr/bin/env python3
# pipeline/dynamic/dynamic_runner.py
# Orchestrates Frida dynamic analysis for one APK variant:
#
#   1. Push frida-server to device if not present
#   2. Install APK on device
#   3. Spawn app with Frida, inject all hook scripts
#   4. Collect events for a configurable duration or until app closes
#   5. Write events to SQLite trace DB + findings to Neo4j
#
# Requires:
#   pip install frida frida-tools
#   A rooted Android device or emulator connected via ADB
#   frida-server matching device arch in tools/frida-server
#
# Usage:
#   python -m pipeline.dynamic.dynamic_runner \
#       --apk data/apks/diva.apk \
#       --app-id jakhar.aseem.diva \
#       --duration 120

from __future__ import annotations

import argparse
import json
import os
import subprocess
import sys
import tempfile
import time
from dataclasses import dataclass, field
from pathlib import Path

_ROOT = str(Path(__file__).parent.parent.parent)
if _ROOT not in sys.path:
    sys.path.insert(0, _ROOT)

from pipeline.db import GraphDB, FindingNode, AppNode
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


# ── Hook script paths ─────────────────────────────────────────────────────

HOOKS_DIR = Path(__file__).parent / "frida_hooks"
HOOK_FILES = [
    "bypass_hooks.js",  # load first — disables anti-analysis
    "crypto_hooks.js",
    "network_hooks.js",
    "file_hooks.js",
    "ipc_hooks.js",
]

# Script loaded before all hooks to ensure Java VM is ready
JAVA_WAIT_SCRIPT = """
'use strict';
var _javaReady = false;
var _pendingHooks = [];

function _runWhenJavaReady(fn) {
    if (Java.available) {
        fn();
    } else {
        _pendingHooks.push(fn);
        if (!_javaReady) {
            _javaReady = true;
            var _interval = setInterval(function() {
                if (Java.available) {
                    clearInterval(_interval);
                    send(JSON.stringify({hook_type:'system',
                        api_name:'java_vm_ready',
                        payload:{available:true}, ts:Date.now()}));
                    _pendingHooks.forEach(function(f) { try { f(); } catch(e) {} });
                    _pendingHooks = [];
                }
            }, 100);
        }
    }
}
"""

# ── Finding rules from dynamic events ────────────────────────────────────
# Map (hook_type, api_name) patterns to Finding metadata

_EVENT_FINDINGS: list[dict] = [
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
    {
        "match": lambda e: e["hook_type"] == "bypass"
        and "ssl_pinning" in e["api_name"],
        "title": "SSL certificate pinning bypassed",
        "cwe": "CWE-295",
        "severity": "HIGH",
    },
]


# ── Run stats ─────────────────────────────────────────────────────────────


@dataclass
class DynamicRunStats:
    app_id: str = ""
    apk_path: str = ""
    obfuscated: bool = False
    obfuscation_technique: str = "none"
    duration_s: float = 0.0
    events_collected: int = 0
    findings_written: int = 0
    errors: list[str] = field(default_factory=list)


# ── Dynamic Runner ────────────────────────────────────────────────────────


class DynamicRunner:
    """
    Runs Frida dynamic analysis against an installed APK.
    Requires a rooted device/emulator connected via ADB.
    """

    def __init__(
        self,
        apk_path: str,
        app_id: str,
        obfuscated: bool = False,
        obfuscation_technique: str = "none",
        duration: int = 120,
        device_id: str | None = None,
        spawn: bool = True,
        gadget_mode: bool = False,
    ):
        """
        gadget_mode: if True, attach to Frida Gadget instead of spawning.
            Use this for non-rooted devices where frida-server can't run.
            Requires the APK to be repackaged with Frida Gadget embedded.
            See: https://frida.re/docs/gadget/
        """
        self.apk_path = os.path.abspath(apk_path)
        self.app_id = app_id
        self.obfuscated = obfuscated
        self.obfuscation_technique = obfuscation_technique
        self.duration = duration
        self.device_id = device_id
        self.spawn = spawn
        self.gadget_mode = gadget_mode

        self._db = GraphDB()
        self._tdb = TraceDB()
        self._stats = DynamicRunStats(
            app_id=app_id,
            apk_path=apk_path,
            obfuscated=obfuscated,
            obfuscation_technique=obfuscation_technique,
        )
        self._events: list[dict] = []
        self._session = None
        self._script = None

    def run(self) -> DynamicRunStats:
        if not HAS_FRIDA:
            msg = (
                "frida Python package not installed. "
                "Run: pip install frida frida-tools"
            )
            log(f"[ERROR] {msg}", style="red")
            self._stats.errors.append(msg)
            return self._stats

        t_start = time.time()
        log(f"\n[bold]Dynamic analysis: {self.app_id}[/bold]")
        log(f"  APK:      {self.apk_path}")
        log(f"  Duration: {self.duration}s")

        try:
            # Step 1: connect to device
            device = self._get_device()
            log(f"  Device:   {device.name} (id={device.id})")

            # Step 2: install APK
            self._install_apk()

            # Step 3: load hook scripts
            script_source = self._load_hooks()
            log(f"  Hooks:    {len(HOOK_FILES)} scripts loaded")

            # Step 4: spawn/attach and inject
            if self.gadget_mode:
                # Gadget mode: APK has Frida Gadget embedded — attach to it
                log(f"  Gadget mode: attaching to Gadget in {self.app_id}...")
                log(f"  Launch {self.app_id} on the device now if not running...")
                time.sleep(3)
                self._session = device.attach("Gadget")
                self._script = self._session.create_script(script_source)
                self._script.on("message", self._on_message)
                self._script.load()
            elif self.spawn:
                # Spawn, resume, wait for ART, then load script
                log(f"  Spawning {self.app_id}...")
                pid = device.spawn([self.app_id])
                self._session = device.attach(pid)
                self._script = self._session.create_script(script_source)
                self._script.on("message", self._on_message)
                device.resume(pid)
                log(f"  Waiting for ART VM to initialise (3s)...")
                time.sleep(3)
                try:
                    self._script.load()
                    log(f"  Hooks loaded — interact with the app now...")
                except Exception as e:
                    # Spawn+load can fail on some emulators — fall back to attach
                    log(
                        f"  Spawn failed ({e}), retrying with attach...", style="yellow"
                    )
                    self._session.detach()
                    time.sleep(1)
                    self._launch_app()
                    _fb_pid = self._get_pid(device)
                    self._session = device.attach(_fb_pid or self.app_id)
                    self._script = self._session.create_script(script_source)
                    self._script.on("message", self._on_message)
                    self._script.load()
                    log(f"  Hooks loaded via attach fallback...")
            else:
                # Launch app then attach by PID (avoids name mismatch issues)
                log(f"  Launching {self.app_id}...")
                self._launch_app()
                pid = self._get_pid(device)
                if pid is None:
                    raise RuntimeError(
                        f"Could not find PID for {self.app_id}. "
                        f"Is the app installed? Run: adb install -r {self.apk_path}"
                    )
                log(f"  Attaching to PID {pid}...")
                self._session = device.attach(pid)
                self._script = self._session.create_script(script_source)
                self._script.on("message", self._on_message)
                self._script.load()
                log(f"  Hooks loaded — interact with the app now...")

            # Step 5: collect events for duration
            log(
                f"  Collecting events for {self.duration}s "
                f"(interact with the app)..."
            )
            # Use a loop with short sleeps so the GIL releases regularly
            # and Frida's message thread can deliver events to _on_message.
            deadline = time.time() + self.duration
            while time.time() < deadline:
                time.sleep(0.5)

        except Exception as e:
            log(f"  [ERROR] {e}", style="red")
            self._stats.errors.append(str(e))
        finally:
            self._cleanup()

        # Step 6: process events → findings
        self._process_events()

        self._stats.duration_s = round(time.time() - t_start, 2)
        self._log_summary()
        self._db.close()
        return self._stats

    # ── Device setup ──────────────────────────────────────────────────────

    def _get_device(self):
        if self.device_id:
            return frida.get_device(self.device_id)
        # Try USB first, then any connected device (includes emulators)
        try:
            return frida.get_usb_device(timeout=5)
        except Exception:
            pass
        # Fall back to enumerating all devices
        devices = frida.enumerate_devices()
        for d in devices:
            if d.type in ("usb", "remote"):
                return d
        raise RuntimeError(
            "No Frida-compatible device found. "
            "Ensure frida-server is running on a rooted device, "
            "or use --gadget mode for non-rooted devices."
        )

    def _install_apk(self) -> None:
        adb = ["adb"]
        if self.device_id:
            adb += ["-s", self.device_id]

        # Try upgrade install first
        result = subprocess.run(
            adb + ["install", "-r", self.apk_path],
            capture_output=True,
            text=True,
            timeout=60,
        )

        # If signature mismatch (obfuscapk re-signs with its own keystore),
        # uninstall then install fresh
        if result.returncode != 0 and (
            "INSTALL_FAILED_UPDATE_INCOMPATIBLE" in result.stdout
            or "INSTALL_FAILED_UPDATE_INCOMPATIBLE" in result.stderr
        ):
            log(f"  Signature mismatch — uninstalling previous version...")
            subprocess.run(
                adb + ["uninstall", self.app_id],
                capture_output=True,
                text=True,
                timeout=30,
            )
            result = subprocess.run(
                adb + ["install", self.apk_path],
                capture_output=True,
                text=True,
                timeout=60,
            )

        if (
            result.returncode != 0
            and "INSTALL_FAILED_ALREADY_EXISTS" not in result.stderr
        ):
            log(f"  [WARN] APK install: {result.stderr[:100]}", style="yellow")

    def _launch_app(self) -> None:
        """Launch the app and return its PID."""
        adb = ["adb"]
        if self.device_id:
            adb += ["-s", self.device_id]
        result = subprocess.run(
            adb
            + [
                "shell",
                "monkey",
                "-p",
                self.app_id,
                "-c",
                "android.intent.category.LAUNCHER",
                "1",
            ],
            capture_output=True,
            text=True,
            timeout=15,
        )
        log(f"  Launched {self.app_id}")
        time.sleep(2)

    def _get_pid(self, device) -> int | None:
        """
        Get the PID of the running app.
        Uses adb pidof (most reliable) since Frida lists apps by label
        ('Diva') not package name ('jakhar.aseem.diva').
        """
        adb = ["adb"]
        if self.device_id:
            adb += ["-s", self.device_id]

        # Primary: adb shell pidof <package>
        result = subprocess.run(
            adb + ["shell", "pidof", self.app_id],
            capture_output=True,
            text=True,
            timeout=10,
        )
        for token in result.stdout.strip().split():
            if token.isdigit():
                pid = int(token)
                log(f"  Found PID {pid} via pidof")
                return pid

        # Secondary: adb shell ps -A | grep <package>
        result2 = subprocess.run(
            adb + ["shell", "ps", "-A"], capture_output=True, text=True, timeout=10
        )
        for line in result2.stdout.splitlines():
            if self.app_id in line:
                # ps -A format: USER PID PPID ... NAME
                parts = line.split()
                if len(parts) >= 2 and parts[1].isdigit():
                    pid = int(parts[1])
                    log(f"  Found PID {pid} via ps")
                    return pid

        log(f"  [WARN] Could not find PID for {self.app_id}", style="yellow")
        return None

    # ── Hook loading ──────────────────────────────────────────────────────

    def _load_hooks(self) -> str:
        """Concatenate all hook JS files into a single script."""
        parts = []
        # Preamble: send a test event immediately to verify messaging works
        parts.append(
            """
// ── preamble ──────────────────────────────────────────────────────────────
send(JSON.stringify({
    hook_type: 'system',
    api_name: 'script_loaded',
    payload: {status: 'ok'},
    ts: Date.now()
}));
"""
        )
        for fname in HOOK_FILES:
            hook_path = HOOKS_DIR / fname
            if not hook_path.exists():
                log(f"  [WARN] Hook not found: {hook_path}", style="yellow")
                continue
            # Load as-is. Java.perform() defers until ART is ready.
            parts.append(f"// ── {fname} ──")
            parts.append(hook_path.read_text())
        return "\n\n".join(parts)

    # ── Event handling ────────────────────────────────────────────────────

    def _on_message(self, message: dict, data) -> None:
        if message.get("type") == "send":
            try:
                payload = message["payload"]
                # Frida may deliver payload as a string or already-parsed dict
                if isinstance(payload, str):
                    event = json.loads(payload)
                elif isinstance(payload, dict):
                    event = payload
                else:
                    return

                self._events.append(event)
                self._stats.events_collected += 1

                # Log interesting events in real time
                hook_type = event.get("hook_type", "")
                api_name = event.get("api_name", "")
                if hook_type not in ("bypass", "system") and not api_name.endswith(
                    "_hooks_loaded"
                ):
                    log(f"  [{hook_type:8s}] {api_name}")

                # Store raw event to SQLite
                self._tdb.log_frida_event(
                    app_id=self.app_id,
                    hook_type=hook_type,
                    api_name=api_name,
                    payload=json.dumps(event.get("payload", {})),
                    obfuscated=self.obfuscated,
                    obfusc_tech=self.obfuscation_technique,
                )
            except Exception as e:
                log(f"  [msg parse error] {e}: {str(message)[:100]}")
        elif message.get("type") == "error":
            log(
                f"  [Frida error] {message.get('description', '')[:100]}",
                style="yellow",
            )

    # ── Finding generation ────────────────────────────────────────────────

    def _process_events(self) -> None:
        """Match collected events against finding rules and write to Neo4j."""
        log(f"\n  Processing {len(self._events)} events...")
        seen_findings: set[str] = set()

        for event in self._events:
            if event.get("api_name", "").endswith("_hooks_loaded"):
                continue
            for rule in _EVENT_FINDINGS:
                try:
                    if rule["match"](event):
                        # Deduplicate on title + evidence key
                        evidence_key = f"{rule['title']}|{event['api_name']}"
                        if evidence_key in seen_findings:
                            continue
                        seen_findings.add(evidence_key)

                        payload = event.get("payload", {})
                        evidence = (
                            f"[Dynamic/{event['hook_type']}] "
                            f"{event['api_name']}: "
                            + ", ".join(
                                f"{k}={str(v)[:80]}"
                                for k, v in list(payload.items())[:3]
                            )
                        )
                        node = FindingNode(
                            app_id=self.app_id,
                            title=rule["title"],
                            description=f"Observed at runtime via Frida hook on "
                            f"{event['api_name']}",
                            source="dynamic",
                            severity=rule["severity"],
                            cwe_id=rule["cwe"],
                            obfuscated=self.obfuscated,
                            obfuscation_technique=self.obfuscation_technique,
                            platform="android",
                            evidence=evidence,
                            confidence=0.95,  # dynamic findings are high confidence
                        )
                        self._db.write_finding(node)
                        self._stats.findings_written += 1
                        log(f"  [FINDING] [{rule['severity']}] {rule['title']}")
                except Exception:
                    pass

    # ── Cleanup ───────────────────────────────────────────────────────────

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

    # ── Summary ───────────────────────────────────────────────────────────

    def _log_summary(self) -> None:
        s = self._stats
        log(
            f"\n[bold green]── Dynamic run complete ──────────────────────────[/bold green]"
        )
        log(f"  App:        {s.app_id}")
        log(f"  Duration:   {s.duration_s}s")
        log(f"  Events:     {s.events_collected}")
        log(f"  Findings:   {s.findings_written}")
        if s.errors:
            log(f"  Errors:     {len(s.errors)}", style="yellow")
            for e in s.errors[:3]:
                log(f"    - {e[:100]}", style="yellow")


# ── CLI ───────────────────────────────────────────────────────────────────


def main() -> None:
    parser = argparse.ArgumentParser(
        description="Run Frida dynamic analysis on an Android APK"
    )
    parser.add_argument("--apk", required=True)
    parser.add_argument("--app-id", required=True)
    parser.add_argument(
        "--duration",
        type=int,
        default=120,
        help="Seconds to collect events (default: 120)",
    )
    parser.add_argument(
        "--device", default=None, help="ADB device ID (default: first USB device)"
    )
    parser.add_argument(
        "--attach",
        action="store_true",
        help="Attach to running app instead of spawning",
    )
    parser.add_argument(
        "--gadget",
        action="store_true",
        help="Use Frida Gadget mode (non-rooted device, "
        "APK must be repackaged with Gadget embedded)",
    )
    parser.add_argument("--obfuscated", default="false")
    parser.add_argument("--obfusc-technique", default="none")
    args = parser.parse_args()

    runner = DynamicRunner(
        apk_path=args.apk,
        app_id=args.app_id,
        obfuscated=args.obfuscated.lower() in ("true", "1", "yes"),
        obfuscation_technique=args.obfusc_technique,
        duration=args.duration,
        device_id=args.device,
        spawn=not args.attach,
        gadget_mode=args.gadget,
    )
    stats = runner.run()
    print(
        json.dumps(
            {
                "events": stats.events_collected,
                "findings": stats.findings_written,
                "duration_s": stats.duration_s,
                "errors": len(stats.errors),
            },
            indent=2,
        )
    )
    sys.exit(0 if not stats.errors else 1)


if __name__ == "__main__":
    main()
