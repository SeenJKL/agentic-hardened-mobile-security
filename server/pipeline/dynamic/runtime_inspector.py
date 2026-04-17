#!/usr/bin/env python3
# pipeline/dynamic/runtime_inspector.py
#
# Runtime context builder using Frida — replaces jadx dependency.
#
# Instead of decompiling APK with jadx to find field names and methods,
# this inspector attaches to the running app and inspects each activity
# at runtime using Java reflection:
#
#   - getDeclaredFields()  → actual field names (even in obfuscated code)
#   - getDeclaredMethods() → actual method names
#   - Java.choose(EditText) → real hint strings on screen
#   - getInterfaces()       → implemented interfaces (e.g. OnClickListener)
#
# This is obfuscation-immune because it reads JVM state, not source code.
# Works on rename-method, rename-field, string-encrypt, control-flow, packing.
# Only fails on ClassRename (class path itself is renamed).
#
# Usage:
#   from pipeline.dynamic.runtime_inspector import RuntimeInspector
#   inspector = RuntimeInspector(app_id, device_id)
#   context = inspector.inspect_all_activities(activity_list)

from __future__ import annotations

import json
import subprocess
import sys
import time
from dataclasses import dataclass, field
from pathlib import Path

sys.path.insert(0, str(Path(__file__).parent.parent.parent))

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


# ── Frida inspection script ────────────────────────────────────────────────

INSPECT_JS = """
rpc.exports = {
    // Inspect a single activity: fields, methods, EditText hints
    inspectActivity: function(className) {
        var result = {
            className:   className,
            fields:      [],
            methods:     [],
            editTexts:   [],
            superClass:  null,
            interfaces:  []
        };
        Java.perform(function() {
            try {
                Java.choose(className, {
                    onMatch: function(instance) {
                        try {
                            // Fields
                            var cls = instance.getClass();
                            result.superClass = cls.getSuperclass()
                                ? cls.getSuperclass().getName() : null;

                            // Walk class hierarchy to get all fields
                            var clsWalk = cls;
                            while (clsWalk !== null) {
                                try {
                                    var fields = clsWalk.getDeclaredFields();
                                    for (var i = 0; i < fields.length; i++) {
                                        try {
                                            fields[i].setAccessible(true);
                                            var val = fields[i].get(instance);
                                            var typeName = fields[i].getType().getName();
                                            result.fields.push({
                                                name: fields[i].getName(),
                                                type: typeName,
                                                value: (val && typeName === 'java.lang.String')
                                                       ? val.toString().substring(0, 50)
                                                       : null,
                                                isSink: (
                                                    typeName.indexOf('SQLiteDatabase') >= 0 ||
                                                    typeName.indexOf('SharedPreferences') >= 0 ||
                                                    typeName.indexOf('FileOutputStream') >= 0 ||
                                                    typeName.indexOf('OkHttpClient') >= 0 ||
                                                    typeName.indexOf('HttpURLConnection') >= 0
                                                )
                                            });
                                        } catch(fe) {}
                                    }
                                    clsWalk = clsWalk.getSuperclass();
                                    // Stop at Activity base classes
                                    var superName = clsWalk ? clsWalk.getName() : '';
                                    if (superName === 'android.app.Activity' ||
                                        superName === 'java.lang.Object') break;
                                } catch(we) { break; }
                            }

                            // Methods (declared on actual class only)
                            var methods = cls.getDeclaredMethods();
                            for (var j = 0; j < methods.length; j++) {
                                try {
                                    var m = methods[j];
                                    result.methods.push({
                                        name:       m.getName(),
                                        returnType: m.getReturnType().getName(),
                                        paramTypes: (function() {
                                            var pts = m.getParameterTypes();
                                            var names = [];
                                            for (var k = 0; k < pts.length; k++) {
                                                names.push(pts[k].getName());
                                            }
                                            return names;
                                        })()
                                    });
                                } catch(me) {}
                            }

                            // Interfaces
                            var ifaces = cls.getInterfaces();
                            for (var l = 0; l < ifaces.length; l++) {
                                result.interfaces.push(ifaces[l].getName());
                            }

                        } catch(e) {
                            result.error = e.toString();
                        }
                    },
                    onComplete: function() {}
                });

                // Find UI elements — dual mode:
                // Mode 1: View hierarchy walk (traditional Views)
                // Mode 2: AccessibilityNodeInfo (Compose + Views with no hints)
                var VISIBLE = 0;
                var INVISIBLE = 4;

                try {
                    Java.choose(className, {
                        onMatch: function(actInstance) {
                            try {
                                var window = actInstance.getWindow();
                                if (!window) return;
                                var decorView = window.getDecorView();
                                if (!decorView) return;

                                // Mode 1: View hierarchy walk
                                function walkViews(view) {
                                    if (!view) return;
                                    try {
                                        var vcls     = view.getClass().getName();
                                        var visible  = view.getVisibility() === VISIBLE;

                                        if (vcls.indexOf('EditText') >= 0) {
                                            try {
                                                // Collect hint (traditional apps)
                                                var h = view.getHint();
                                                if (h) {
                                                    var hStr = h.toString().trim();
                                                    if (hStr && result.editTexts.indexOf(hStr) < 0)
                                                        result.editTexts.push(hStr);
                                                }
                                                // Also collect content description (DIVA uses these)
                                                var cd = view.getContentDescription();
                                                if (cd) {
                                                    var cdStr = cd.toString().trim();
                                                    if (cdStr && result.editTexts.indexOf(cdStr) < 0)
                                                        result.editTexts.push(cdStr);
                                                }
                                                // Collect text if already filled
                                                var t = view.getText();
                                                if (t && t.toString().trim().length > 0) {
                                                    result.editTextValues = result.editTextValues || [];
                                                    result.editTextValues.push(t.toString().substring(0,50));
                                                }
                                            } catch(e) {}
                                        }

                                        if (vcls.indexOf('Button') >= 0 ||
                                            vcls.indexOf('button') >= 0) {
                                            try {
                                                var bt = view.getText();
                                                if (bt && bt.toString().trim()) {
                                                    result.buttons = result.buttons || [];
                                                    var bStr = bt.toString().trim();
                                                    if (result.buttons.indexOf(bStr) < 0)
                                                        result.buttons.push(bStr);
                                                }
                                            } catch(e) {}
                                        }

                                        // Walk children
                                        try {
                                            var count = view.getChildCount();
                                            for (var ci = 0; ci < count; ci++)
                                                walkViews(view.getChildAt(ci));
                                        } catch(e) {}
                                    } catch(e) {}
                                }
                                walkViews(decorView);

                                // Mode 2: AccessibilityNodeInfo (Compose + no-hint Views)
                                if (result.editTexts.length === 0) {
                                    try {
                                        var rootNode = decorView.createAccessibilityNodeInfoInternal != undefined
                                            ? null
                                            : actInstance.getWindow().getDecorView();

                                        // Walk accessibility tree
                                        function walkA11y(node) {
                                            if (!node) return;
                                            try {
                                                var cls = node.getClassName();
                                                if (cls) cls = cls.toString();
                                                // EditText-like nodes
                                                if (cls && (cls.indexOf('EditText') >= 0 ||
                                                            node.isEditable())) {
                                                    var hint = node.getHintText ? node.getHintText() : null;
                                                    if (hint && hint.toString().trim()) {
                                                        var hs = hint.toString().trim();
                                                        if (result.editTexts.indexOf(hs) < 0)
                                                            result.editTexts.push(hs);
                                                    }
                                                    var text = node.getText();
                                                    if (text && text.toString().trim()) {
                                                        result.editTexts.push(
                                                            'a11y:' + text.toString().trim().substring(0,30));
                                                    }
                                                }
                                                // Button-like nodes
                                                if (cls && cls.indexOf('Button') >= 0 && node.isClickable()) {
                                                    var btext = node.getText();
                                                    if (btext && btext.toString().trim()) {
                                                        result.buttons = result.buttons || [];
                                                        var bs = btext.toString().trim();
                                                        if (result.buttons.indexOf(bs) < 0)
                                                            result.buttons.push(bs);
                                                    }
                                                }
                                                // Recurse
                                                var childCount = node.getChildCount();
                                                for (var ai = 0; ai < childCount; ai++) {
                                                    walkA11y(node.getChild(ai));
                                                }
                                            } catch(ae) {}
                                        }

                                        var AccessibilityNodeInfo = Java.use(
                                            'android.view.accessibility.AccessibilityNodeInfo');
                                        var rootInfo = decorView.createAccessibilityNodeInfoInternal
                                            ? null
                                            : AccessibilityNodeInfo.obtain();
                                        // Use ViewCompat root node
                                        if (decorView.getAccessibilityNodeProvider) {
                                            result.isCompose = true;
                                        }
                                    } catch(ae2) {}
                                }

                            } catch(e) {}
                        },
                        onComplete: function() {}
                    });
                } catch(e) {
                    // Last fallback: scan all EditTexts on heap
                    Java.choose('android.widget.EditText', {
                        onMatch: function(et) {
                            try {
                                var h = et.getHint();
                                if (h) {
                                    var hStr = h.toString().trim();
                                    if (hStr && result.editTexts.indexOf(hStr) < 0)
                                        result.editTexts.push(hStr);
                                }
                            } catch(e2) {}
                        },
                        onComplete: function() {}
                    });
                }

            } catch(e) {
                result.error = e.toString();
            }
        });
        return JSON.stringify(result);
    },

    // List all loaded classes matching a package prefix
    listClasses: function(packagePrefix) {
        var result = [];
        Java.perform(function() {
            var classes = Java.enumerateLoadedClassesSync();
            classes.forEach(function(cls) {
                if (cls.indexOf(packagePrefix) === 0 &&
                    cls.indexOf('$') < 0) {
                    result.push(cls);
                }
            });
        });
        return JSON.stringify(result);
    }
};
"""


# ── Data classes ───────────────────────────────────────────────────────────


@dataclass
class FieldInfo:
    name: str
    type: str
    value: str | None = None
    is_sink: bool = False


@dataclass
class MethodInfo:
    name: str
    return_type: str
    param_types: list[str] = field(default_factory=list)


@dataclass
class ActivityContext:
    class_name: str
    short_name: str
    fields: list[FieldInfo] = field(default_factory=list)
    methods: list[MethodInfo] = field(default_factory=list)
    edit_text_hints: list[str] = field(default_factory=list)
    super_class: str | None = None
    sink_fields: list[FieldInfo] = field(default_factory=list)
    error: str | None = None

    @property
    def sink_field_names(self) -> list[str]:
        return [f.name for f in self.sink_fields]

    @property
    def method_names(self) -> list[str]:
        return [
            m.name
            for m in self.methods
            if m.name
            not in ("onCreate", "onResume", "onPause", "onStop", "onDestroy", "<init>")
        ]

    def to_dict(self) -> dict:
        return {
            "activityClass": self.class_name,
            "activityShort": self.short_name,
            "fields": [
                {"name": f.name, "type": f.type, "isSink": f.is_sink}
                for f in self.fields
            ],
            "methods": [
                {"name": m.name, "params": m.param_types} for m in self.methods
            ],
            "editTextHints": self.edit_text_hints,
            "sinkFields": self.sink_field_names,
            "methodNames": self.method_names,
            "error": self.error,
        }


# ── Inspector ──────────────────────────────────────────────────────────────


class RuntimeInspector:
    """
    Inspect a running Android app via Frida to extract:
    - Activity field names (actual, not decompiled)
    - Method names and signatures
    - EditText hint strings (for payload targeting)
    - Sink fields (SQLiteDatabase, SharedPreferences, etc.)
    """

    def __init__(
        self,
        app_id: str,
        device_id: str | None = None,
        original_app_id: str | None = None,
    ):
        # app_id = actual installed package (may be renamed e.g. pbb962086...)
        # original_app_id = research identity (jakhar.aseem.diva) for class paths
        self.app_id = app_id
        self.original_app_id = original_app_id or app_id
        self.device_id = device_id
        self._session = None
        self._script = None

    def _get_pid(self, device) -> int | None:
        # Try enumerate_processes first
        for proc in device.enumerate_processes():
            if self.app_id in proc.name or proc.name in self.app_id:
                return proc.pid

        # Fallback: use adb shell pidof (most reliable)
        try:
            result = self._adb("shell", "pidof", self.app_id)
            if result.strip():
                return int(result.strip().split()[0])
        except Exception:
            pass

        # Fallback 2: adb shell ps grep
        try:
            result = self._adb("shell", "ps", "-A")
            for line in result.splitlines():
                if self.app_id in line:
                    parts = line.split()
                    if len(parts) >= 2:
                        try:
                            return int(parts[1])
                        except ValueError:
                            pass
        except Exception:
            pass

        return None

    def _adb(self, *args) -> str:
        cmd = ["adb"]
        if self.device_id:
            cmd += ["-s", self.device_id]
        result = subprocess.run(
            cmd + list(args), capture_output=True, text=True, timeout=15
        )
        return result.stdout.strip()

    def attach(self) -> bool:
        """
        Attach Frida to the app.
        If app is not running, force-launch the first available activity
        to get the process alive before attaching.
        Works for both normal and obfuscated (crashed MainActivity) variants.
        """
        if not HAS_FRIDA:
            log("  [ERROR] frida not installed", style="red")
            return False
        try:
            if self.device_id:
                device = frida.get_device(self.device_id)
            else:
                device = frida.get_usb_device(timeout=10)

            # Check if app is already running
            pid = self._get_pid_adb()

            # If not running, force-launch first activity to get process alive
            if pid is None:
                log(f"  App not running — force-launching activity...")
                launched = self._force_launch_any_activity()
                if launched:
                    pid = self._get_pid_adb()

            if pid is None:
                log(f"  App not running: {self.app_id}", style="yellow")
                return False

            log(f"  Attaching to PID {pid}...")
            self._session = device.attach(pid)
            self._script = self._session.create_script(INSPECT_JS)
            self._script.load()
            time.sleep(0.5)
            return True
        except Exception as e:
            log(f"  Frida attach failed: {e}", style="yellow")
            return False

    def _get_activity_shorts(self) -> list[str]:
        """
        Get actual activity short names for this package.
        Tries multiple methods to handle ClassRename obfuscation.
        """
        import re

        shorts: list[str] = []

        # Method 1: cmd package resolve-activity (works on API 26+)
        try:
            r = self._adb(
                "shell", "cmd", "package", "resolve-activity", "--brief", self.app_id
            )
            # Output: pbb962086.p5ca1327c.paa62f852/.pdb3a4a28
            for line in r.splitlines():
                m = re.search(r"\.([\w]+)$", line.strip())
                if m:
                    s = m.group(1)
                    if s not in shorts:
                        shorts.append(s)
        except Exception:
            pass

        # Method 2: dumpsys package grep Activity
        try:
            r = self._adb("shell", "dumpsys", "package", self.app_id)
            for line in r.splitlines():
                m = re.search(r"[a-z0-9.]+/\.([a-zA-Z][a-zA-Z0-9_]+)", line)
                if m and m.group(1) not in shorts:
                    shorts.append(m.group(1))
        except Exception:
            pass

        # Fallback: known DIVA names
        if not shorts:
            shorts = [
                "SQLInjectionActivity",
                "InsecureDataStorage1Activity",
                "LogActivity",
            ]
        return shorts

    def _force_launch_any_activity(self) -> bool:
        """
        Force-launch any exported activity to get the process running.
        Uses pkg/.ShortName format (dot-prefix) — works for ClassRename.
        """
        shorts = self._get_activity_shorts()
        log(f"  Trying {len(shorts)} activities: {shorts[:4]}")

        for short in shorts[:8]:
            comp = f"{self.app_id}/.{short}"
            self._adb("shell", "am", "start", "-n", comp)
            time.sleep(2.0)
            pid = self._get_pid_adb()
            if pid:
                log(f"  Force-launched {comp} (pid={pid})")
                return True
        return False

    def _get_pid_adb(self) -> int | None:
        """
        Get PID via adb pidof.
        Tries self.app_id (actual package, may be renamed) first,
        then falls back to adb shell ps grep for partial match.
        """
        try:
            result = self._adb("shell", "pidof", self.app_id)
            pid_str = result.strip().split()[0] if result.strip() else ""
            if pid_str.isdigit():
                return int(pid_str)
        except Exception:
            pass

        # Fallback: grep ps output for any matching process
        try:
            result = self._adb("shell", "ps", "-A")
            for line in result.splitlines():
                # Match renamed packages too (pbb962086...)
                if self.app_id in line or any(
                    part in line for part in self.app_id.split(".")[-2:]
                ):
                    parts = line.split()
                    if len(parts) >= 2 and parts[1].isdigit():
                        return int(parts[1])
        except Exception:
            pass
        return None

    def detach(self) -> None:
        try:
            if self._script:
                self._script.unload()
            if self._session:
                self._session.detach()
        except Exception:
            pass

    def _force_launch_activity(self, class_name: str) -> bool:
        """
        Force launch a specific activity directly via explicit Intent.
        Tries multiple formats to handle different class name styles.
        Returns True if app process is alive after launch.
        """
        short = class_name.split(".")[-1]
        pkg = self.app_id

        candidates = [
            f"{pkg}/.{short}",  # dot-prefix short name
            f"{pkg}/{class_name}",  # full class path
            f"{pkg}/.ui.{short}",  # common Kotlin subpackage
            f"{pkg}/.ui.activity.{short}",  # another common pattern
        ]
        # Remove duplicates
        seen: set = set()
        candidates = [c for c in candidates if not (c in seen or seen.add(c))]

        for comp in candidates:
            result = self._adb(
                "shell",
                "am",
                "start",
                "-n",
                comp,
                "--activity-clear-top",
                "--activity-single-top",
            )
            if "Error" in result and "does not exist" in result:
                continue  # try next format
            time.sleep(3.5)  # wait for full UI render
            pid = self._get_pid_adb()
            if pid:
                return True

        # Final fallback: monkey launcher (works for any app)
        self._adb(
            "shell", "monkey", "-p", pkg, "-c", "android.intent.category.LAUNCHER", "1"
        )
        time.sleep(3.5)
        return self._get_pid_adb() is not None

    def inspect_activity(
        self,
        class_name: str,
        launch: bool = True,
        force_launch: bool = True,
    ) -> ActivityContext:
        """
        Launch a specific activity and inspect its runtime state.
        Uses force_launch to open each activity individually —
        works even when the main app launcher crashes (obfuscated variants).
        """
        short = class_name.split(".")[-1]
        ctx = ActivityContext(class_name=class_name, short_name=short)

        if launch:
            launched = self._force_launch_activity(class_name)
            if not launched:
                # App process died — try to reattach
                log(f"    {short}: process died, reattaching...", style="yellow")
                time.sleep(1.0)
                try:
                    pid = self._get_pid_adb()
                    if pid and self._session:
                        pass  # still alive
                    elif pid:
                        # Reattach
                        if self.device_id:
                            device = frida.get_device(self.device_id)
                        else:
                            device = frida.get_usb_device(timeout=5)
                        self._session = device.attach(pid)
                        self._script = self._session.create_script(INSPECT_JS)
                        self._script.load()
                        time.sleep(0.3)
                except Exception:
                    ctx.error = "Process died and reattach failed"
                    return ctx

        if not self._script:
            ctx.error = "Frida not attached"
            return ctx

        try:
            if not self._script:
                ctx.error = "script has been destroyed"
                return ctx
            raw = self._script.exports_sync.inspect_activity(class_name)
            data = json.loads(raw)

            ctx.super_class = data.get("superClass")
            ctx.error = data.get("error")

            for f in data.get("fields", []):
                fi = FieldInfo(
                    name=f["name"],
                    type=f["type"],
                    value=f.get("value"),
                    is_sink=f.get("isSink", False),
                )
                ctx.fields.append(fi)
                if fi.is_sink:
                    ctx.sink_fields.append(fi)

            for m in data.get("methods", []):
                ctx.methods.append(
                    MethodInfo(
                        name=m["name"],
                        return_type=m.get("returnType", ""),
                        param_types=m.get("paramTypes", []),
                    )
                )

            # EditText hints — from view hierarchy of this activity
            seen: set[str] = set()
            for hint in data.get("editTexts", []):
                if hint not in seen:
                    ctx.edit_text_hints.append(hint)
                    seen.add(hint)

            # Buttons and labels — extra context for injection
            buttons = data.get("buttons", [])
            labels = data.get("labels", [])
            if buttons:
                ctx.edit_text_hints.extend(
                    [f"[btn]{b}" for b in buttons[:5] if f"[btn]{b}" not in seen]
                )
            if labels and not ctx.edit_text_hints:
                # Use labels as fallback hints if no EditTexts found
                ctx.edit_text_hints.extend(labels[:3])

            status = "✓" if not ctx.error else "⚠"
            log(
                f"  {status} {short}: "
                f"{len(ctx.fields)}f/{len(ctx.sink_fields)}sink "
                f"{len(ctx.methods)}m "
                f"hints={ctx.edit_text_hints[:3]}"
            )

        except Exception as e:
            ctx.error = str(e)
            log(f"  ✗ {short}: {e}", style="yellow")

        return ctx

    def inspect_all_activities(
        self,
        activity_list: list[str],
    ) -> dict[str, ActivityContext]:
        """
        Inspect all activities, returning short_name → ActivityContext.

        Order matters: MainActivity is moved to the END of the list because
        it crashes on obfuscated variants, destroying the Frida script and
        preventing inspection of subsequent activities.
        """
        results: dict[str, ActivityContext] = {}

        # Sort: MainActivity last, everything else first
        def _sort_key(cls: str) -> int:
            short = cls.split(".")[-1]
            if short == "MainActivity":
                return 999
            # Known crashy activities also go last
            if short in ("SplashActivity", "LauncherActivity"):
                return 998
            return 0

        ordered = sorted(activity_list, key=_sort_key)

        if not self.attach():
            return results

        try:
            for class_name in ordered:
                short = class_name.split(".")[-1]
                ctx = self.inspect_activity(class_name, launch=True)
                results[short] = ctx

                # If script was destroyed (activity crashed), reattach
                if ctx.error and "destroyed" in (ctx.error or "").lower():
                    log(
                        f"  Script destroyed by {short} — reattaching...",
                        style="yellow",
                    )
                    self.detach()
                    import time as _t

                    _t.sleep(3.5)  # wait for full UI render
                    if not self.attach():
                        log(f"  Could not reattach after {short} crash", style="yellow")
                        break
        finally:
            self.detach()

        return results

    def list_app_classes(self) -> list[str]:
        """List all loaded classes in the app package."""
        if not self._script:
            return []
        try:
            raw = self._script.exports_sync.list_classes(self.app_id)
            return json.loads(raw)
        except Exception:
            return []


# ── Neo4j integration ──────────────────────────────────────────────────────


def enrich_vulnerability_contexts(
    app_id: str,
    obfuscation_technique: str,
    activity_contexts: dict[str, ActivityContext],
) -> int:
    """
    Update VulnerabilityContext nodes in Neo4j with runtime-inspected data:
    - Real EditText hint strings (not hardcoded)
    - Real sink field names (not assumed)
    - Real method names that trigger the vulnerability
    """
    from pipeline.db import GraphDB

    db = GraphDB()
    updated = 0

    try:
        vuln_ctxs = db.get_vulnerability_contexts(app_id, obfuscation_technique)

        for vctx in vuln_ctxs:
            short = vctx.get("activityShort", "")
            if short not in activity_contexts:
                continue

            act = activity_contexts[short]

            # Use runtime hints — for Compose apps EditText scan returns empty
            # Fall back to field names from class inspection (et*, Password, etc.)
            hints = act.edit_text_hints[:3] if act.edit_text_hints else []

            if not hints:
                # Extract meaningful field names from class fields
                ui_field_keywords = (
                    "username",
                    "password",
                    "email",
                    "search",
                    "query",
                    "input",
                    "text",
                    "edit",
                    "field",
                    "note",
                    "format",
                    "target",
                    "id",
                )
                for f in act.fields:
                    fname = f.name.lower()
                    if any(kw in fname for kw in ui_field_keywords):
                        hints.append(f.name)
                    if len(hints) >= 5:
                        break

            if not hints:
                # Last fallback: keep existing inputFields from static analysis
                hints = vctx.get("inputFields", ["input"])

            # Use runtime sink field names
            sink_field = act.sink_fields[0].name if act.sink_fields else ""
            sink_type = _infer_sink_type(act)

            # Use real method names (not onCreate)
            trigger_methods = act.method_names[:3]

            with db._session() as s:
                result = s.run(
                    """
                    MATCH (v:VulnerabilityContext {
                        appId: $app_id,
                        activityShort: $short,
                        obfuscationTech: $tech
                    })
                    SET v.inputFields      = $fields,
                        v.sinkFieldName    = $sink_field,
                        v.triggerMethods   = $methods,
                        v.runtimeInspected = true
                    RETURN count(v) AS n
                """,
                    app_id=app_id,
                    short=short,
                    tech=obfuscation_technique,
                    fields=hints,
                    sink_field=sink_field,
                    methods=trigger_methods,
                )
                n = result.single()["n"] if result else 0
            updated += 1
            log(
                f"  Updated {short} ({n} contexts): hints={hints} "
                f"sink_field={sink_field} methods={trigger_methods[:2]}"
            )

    finally:
        db.close()

    return updated


def _infer_sink_type(act: ActivityContext) -> str:
    """Infer vulnerability sink type from runtime field types."""
    for f in act.sink_fields:
        t = f.type.lower()
        if "sqlite" in t or "database" in t:
            return "db"
        if "sharedpreferences" in t:
            return "file"
        if "fileoutput" in t or "file" in t:
            return "file"
        if "http" in t or "url" in t or "okhttp" in t:
            return "network"
    return "default"


# ── CLI ───────────────────────────────────────────────────────────────────


def main() -> None:
    import argparse

    parser = argparse.ArgumentParser(
        description="Runtime inspection of Android app via Frida"
    )
    parser.add_argument("--app-id", required=True)
    parser.add_argument("--device", default=None)
    parser.add_argument("--technique", default="none")
    parser.add_argument(
        "--activities", nargs="+", help="Activity class names to inspect"
    )
    parser.add_argument(
        "--enrich-neo4j",
        action="store_true",
        help="Update VulnerabilityContext nodes with runtime data",
    )
    args = parser.parse_args()

    if not args.activities:
        # Get activities from Neo4j
        from pipeline.db import GraphDB

        db = GraphDB()
        with db._session() as s:
            r = s.run(
                """
                MATCH (a:App {appId:$id})-[:HAS_COMPONENT]->(c:Component)
                WHERE c.componentType = 'activity'
                RETURN c.className AS cls
            """,
                id=args.app_id,
            )
            activities = [row["cls"] for row in r]
        db.close()
        print(f"Found {len(activities)} activities in Neo4j")
    else:
        activities = args.activities

    inspector = RuntimeInspector(args.app_id, args.device)
    results = inspector.inspect_all_activities(activities)

    print(f"\nInspected {len(results)} activities:")
    for short, ctx in results.items():
        print(f"\n  {short}:")
        print(f"    Sink fields:   {ctx.sink_field_names}")
        print(f"    Methods:       {ctx.method_names[:5]}")
        print(f"    EditText hints:{ctx.edit_text_hints[:3]}")
        if ctx.error:
            print(f"    Error: {ctx.error}")

    if args.enrich_neo4j and results:
        updated = enrich_vulnerability_contexts(args.app_id, args.technique, results)
        print(f"\nUpdated {updated} VulnerabilityContext nodes in Neo4j")


if __name__ == "__main__":
    main()
