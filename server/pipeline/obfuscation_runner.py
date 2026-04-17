#!/usr/bin/env python3
# pipeline/obfuscation_runner.py
# Runs the complete analysis pipeline across all APK variants:
#   - Original
#   - Rename obfuscated
#   - String-encrypted
#   - Control-flow obfuscated
#   - Packed/repackaged
#
# Generates obfuscated APKs using obfuscapk, then runs:
#   static analysis → dynamic analysis → fuzzing
# on each variant and stores results tagged with obfuscation metadata.
#
# Usage:
#   python -m pipeline.obfuscation_runner \
#       --apk data/apks/diva.apk \
#       --app-id jakhar.aseem.diva \
#       --techniques rename string-encrypt control-flow
#
#   # Skip APK generation (already have obfuscated APKs):
#   python -m pipeline.obfuscation_runner \
#       --app-id jakhar.aseem.diva \
#       --no-generate \
#       --apk-dir data/apks/

from __future__ import annotations

import argparse
import json
import os
import shutil
import subprocess
import sys
import time
from dataclasses import dataclass, field
from pathlib import Path

sys.path.insert(0, str(Path(__file__).parent.parent))

from pipeline.db import GraphDB, AppNode
from pipeline.static.static_runner import StaticRunner
from pipeline.static.graph_populator import GraphPopulator

try:
    from dotenv import load_dotenv

    load_dotenv(Path(__file__).parent.parent / ".env")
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


# ── Obfuscation technique definitions ────────────────────────────────────

# Obfuscapk technique names (verified from --help output):
# AdvancedReflection, ArithmeticBranch, CallIndirection, DebugRemoval,
# Goto, MethodOverload, Nop, Reflection, Reorder, AssetEncryption,
# ConstStringEncryption, LibEncryption, ResStringEncryption,
# ClassRename, FieldRename, MethodRename, RandomManifest,
# NewAlignment, NewSignature, Rebuild
#
# We combine multiple obfuscators per technique for realistic obfuscation:
#   rename      = ClassRename + FieldRename + MethodRename
#   string-encrypt = ConstStringEncryption + ResStringEncryption
#   control-flow   = Goto + ArithmeticBranch
#   packing        = Reorder + Nop + NewSignature

TECHNIQUES = {
    "none": {
        "label": "Original (no obfuscation)",
        "obfuscapk_flags": [],
        "suffix": "",
        "description": "Baseline — unmodified DIVA APK.",
    },
    "rename": {
        "label": "Rename-Full (class+method+field)",
        "obfuscapk_flags": [
            "-o",
            "ClassRename",
            "-o",
            "FieldRename",
            "-o",
            "MethodRename",
            "-o",
            "Rebuild",
            "-o",
            "NewSignature",
        ],
        "suffix": "_rename",
        "description": "Full rename: classes+methods+fields. "
        "Crashes app (manifest mismatch). Dynamic infeasible.",
    },
    "rename-method": {
        "label": "Rename-Method (method+field)",
        "obfuscapk_flags": [
            "-o",
            "MethodRename",
            "-o",
            "FieldRename",
            "-o",
            "Rebuild",
            "-o",
            "NewSignature",
        ],
        "suffix": "_rename_method",
        "description": "Renames methods and fields but not classes. "
        "App stays functional. Defeats method-name Semgrep patterns.",
    },
    "rename-field": {
        "label": "Rename-Field (field only)",
        "obfuscapk_flags": [
            "-o",
            "FieldRename",
            "-o",
            "Rebuild",
            "-o",
            "NewSignature",
        ],
        "suffix": "_rename_field",
        "description": "Renames fields only — least aggressive rename. "
        "App fully functional. Partial Semgrep impact.",
    },
    "string-encrypt": {
        "label": "String encryption",
        "obfuscapk_flags": [
            "-o",
            "ConstStringEncryption",
            "-o",
            "ResStringEncryption",
            "-o",
            "Rebuild",
            "-o",
            "NewSignature",
        ],
        "suffix": "_strenc",
        "description": "Encrypts string constants and resource strings, decrypts at runtime. "
        "Defeats hardcoded-secret detection; dynamic hooks still capture decrypted values.",
    },
    "control-flow": {
        "label": "Control-flow obfuscation",
        "obfuscapk_flags": [
            "-o",
            "Goto",
            "-o",
            "ArithmeticBranch",
            "-o",
            "Rebuild",
            "-o",
            "NewSignature",
        ],
        "suffix": "_ctrlflow",
        "description": "Inserts goto jumps and arithmetic branches to obscure control flow. "
        "Disrupts taint path analysis; Frida hooks at API call level are unaffected.",
    },
    "packing": {
        "label": "Reorder + Nop insertion",
        "obfuscapk_flags": [
            "-o",
            "Reorder",
            "-o",
            "Nop",
            "-o",
            "Rebuild",
            "-o",
            "NewSignature",
        ],
        "suffix": "_packed",
        "description": "Reorders code blocks, inserts nop sleds, and re-signs. "
        "Tests robustness of call graph construction and signature-based detection.",
    },
}


# ── Per-variant stats ─────────────────────────────────────────────────────


@dataclass
class VariantStats:
    technique: str = ""
    label: str = ""
    apk_path: str = ""
    apk_size_kb: float = 0.0
    # Static
    methods_found: int = 0
    taint_paths: int = 0
    static_findings: int = 0
    semgrep_findings: int = 0
    mobsf_findings: int = 0
    # Dynamic
    dynamic_findings: int = 0
    frida_events: int = 0
    # Fuzzing
    intents_sent: int = 0
    fuzzing_findings: int = 0
    # Totals
    total_findings: int = 0
    duration_s: float = 0.0
    errors: list[str] = field(default_factory=list)


@dataclass
class ObfuscationStudyStats:
    app_id: str = ""
    variants: list[VariantStats] = field(default_factory=list)
    duration_s: float = 0.0
    report_path: str = ""
    analysis_path: str = ""


# ── APK generation ────────────────────────────────────────────────────────


def generate_obfuscated_apk(
    original_apk: str,
    technique: str,
    output_dir: str,
) -> str | None:
    """
    Generate an obfuscated APK using obfuscapk via Docker.
    The original Obfuscapk pip package was archived in 2024.
    Docker image is the recommended installation method.

    Prerequisites:
        docker pull claudiugeorgiu/obfuscapk
        docker tag claudiugeorgiu/obfuscapk obfuscapk
    """
    if technique == "none":
        return original_apk

    cfg = TECHNIQUES.get(technique)
    if not cfg:
        log(f"  Unknown technique: {technique}", style="yellow")
        return None

    suffix = cfg["suffix"]
    stem = Path(original_apk).stem
    out_path = os.path.join(output_dir, f"{stem}{suffix}.apk")

    if os.path.exists(out_path):
        log(f"  Using cached {technique} APK: {out_path}")
        return out_path

    if not shutil.which("docker"):
        log("  docker not found — cannot generate obfuscated APK", style="red")
        return None

    # Mount the APK directory into the container
    apk_dir = os.path.abspath(os.path.dirname(original_apk))
    apk_name = os.path.basename(original_apk)
    out_name = f"{stem}{suffix}.apk"

    # Docker run: mount apk_dir as /apks, use -d flag for direct output
    obfuscapk_flags = cfg["obfuscapk_flags"]
    cmd = (
        [
            "docker",
            "run",
            "--rm",
            "-v",
            f"{apk_dir}:/apks",
            "obfuscapk",
        ]
        + obfuscapk_flags
        + [
            "-d",
            f"/apks/{out_name}",
            f"/apks/{apk_name}",
        ]
    )

    log(f"  Generating {technique} APK via Docker...")
    log(f"    {' '.join(cmd)}")

    try:
        result = subprocess.run(cmd, capture_output=True, text=True, timeout=300)
        if result.returncode != 0:
            log(f"  [ERROR] obfuscapk Docker failed:", style="red")
            log(f"    stdout: {result.stdout[:200]}")
            log(f"    stderr: {result.stderr[:200]}")
            return None

        # Output written directly to apk_dir/out_name by -d flag
        generated = os.path.join(apk_dir, out_name)
        if not os.path.exists(generated):
            log(f"  [ERROR] Output APK not found: {generated}", style="red")
            return None

        # Copy to output_dir if different from apk_dir
        if os.path.abspath(output_dir) != apk_dir:
            shutil.copy2(generated, out_path)
        else:
            out_path = generated

        size_kb = os.path.getsize(out_path) / 1024
        log(f"  Generated: {out_path} ({size_kb:.0f} KB)")
        return out_path

    except subprocess.TimeoutExpired:
        log(f"  [ERROR] obfuscapk timed out for {technique}", style="red")
        return None
    except Exception as e:
        log(f"  [ERROR] obfuscapk error: {e}", style="red")
        return None


# ── Main runner ───────────────────────────────────────────────────────────


class ObfuscationRunner:
    """
    Runs the full analysis pipeline on original + obfuscated APK variants.
    """

    def __init__(
        self,
        apk_path: str,
        app_id: str,
        techniques: list[str],
        apk_dir: str = "data/apks",
        skip_graph: bool = False,
        skip_dynamic: bool = True,  # default skip — needs device
        skip_fuzzing: bool = True,  # default skip — needs device
        skip_generate: bool = False,
        skip_static: bool = False,  # skip static analysis (use existing Neo4j data)
        device_id: str | None = None,
        llm_backend: str = "auto",  # LLM for guided dynamic analysis
    ):
        self.apk_path = os.path.abspath(apk_path)
        self.app_id = app_id
        # Build techniques list — only prepend "none" if explicitly requested
        # or if no other techniques are specified
        filtered = [t for t in techniques if t != "none"]
        if "none" in techniques:
            self.techniques = ["none"] + filtered
        elif not filtered:
            self.techniques = ["none"]  # default to original only
        else:
            self.techniques = filtered  # obfuscated only — skip original
        self.apk_dir = apk_dir
        self.skip_graph = skip_graph
        self.skip_dynamic = skip_dynamic
        self.skip_fuzzing = skip_fuzzing
        self.skip_generate = skip_generate
        self.skip_static = skip_static
        self.device_id = device_id
        self._current_pkg = app_id  # actual package name (may differ after obfuscation)
        self.llm_backend = llm_backend
        self._db = GraphDB()

    def run(self) -> ObfuscationStudyStats:
        t_start = time.time()
        stats = ObfuscationStudyStats(app_id=self.app_id)

        log(f"\n[bold]Obfuscation study: {self.app_id}[/bold]")
        log(f"  Techniques: {', '.join(self.techniques)}")
        log(f"  Original APK: {self.apk_path}")

        os.makedirs(self.apk_dir, exist_ok=True)

        for technique in self.techniques:
            log(f"\n{'='*60}")
            log(f"[bold cyan]Variant: {TECHNIQUES[technique]['label']}[/bold cyan]")
            log(f"{'='*60}")

            variant = self._run_variant(technique)
            stats.variants.append(variant)

            # Print variant summary
            log(f"\n  Results for {technique}:")
            log(f"    Static findings:  {variant.static_findings}")
            log(f"    Dynamic findings: {variant.dynamic_findings}")
            log(f"    Fuzzing findings: {variant.fuzzing_findings}")
            log(f"    Total:            {variant.total_findings}")

        stats.duration_s = round(time.time() - t_start, 2)
        self._db.close()

        self._print_comparison_table(stats)

        # ── Phase 5: Post-study agent phases ─────────────────────────────────
        os.makedirs("reports", exist_ok=True)

        # Phase 5a: Correlation agent — vulnerability report
        if self.llm_backend not in ("none", "template", ""):
            log(f"\n\n{'='*60}")
            log("[bold cyan]Phase 5a: Vulnerability correlation report[/bold cyan]")
            log(f"{'='*60}")
            try:
                from pipeline.agents.correlation_agent import CorrelationAgent

                agent = CorrelationAgent(
                    app_id=self.app_id,
                    backend=self.llm_backend,
                )
                result = agent.run()
                if result.report_markdown:
                    report_path = f"reports/{self.app_id.replace('.','_')}_report.md"
                    with open(report_path, "w") as f:
                        f.write(result.report_markdown)
                    log(f"  Report saved: {report_path}")
                    log(f"  Risk score: {result.risk_score:.1f}/10")
                    log(f"  Top findings: {len(result.top_findings)}")
                    log(f"  Cross-validated: {len(result.cross_validated)}")
                    stats.report_path = report_path
                else:
                    log(
                        f"  [WARN] Report generation failed: {result.error}",
                        style="yellow",
                    )
            except Exception as e:
                log(f"  [WARN] Correlation agent failed: {e}", style="yellow")

        # Phase 5b: Frida script verification — verify generated hooks
        log(f"\n\n{'='*60}")
        log("[bold cyan]Phase 5b: Frida script verification[/bold cyan]")
        log(f"{'='*60}")
        try:
            from pipeline.agents.frida_script_verifier import verify_script

            hooks_dir = Path(__file__).parent / "dynamic" / "frida_hooks"
            safe_id = self.app_id.replace(".", "_")
            verified_count = 0
            for technique in self.techniques:
                safe_tech = technique.replace("-", "_")
                hook_file = hooks_dir / f"generated_{safe_id}_{safe_tech}.js"
                if hook_file.exists():
                    script_text = hook_file.read_text()
                    vresult = verify_script(
                        script=script_text,
                        llm_backend=(
                            self.llm_backend
                            if self.llm_backend not in ("none", "template", "")
                            else "none"
                        ),
                        verbose=False,
                    )
                    status = "✓" if vresult.passed else "✗"
                    issues = ", ".join(vresult.issues[:2]) if vresult.issues else "ok"
                    log(
                        f"  {status} {hook_file.name}: "
                        f"stage={vresult.stage} "
                        f"score={vresult.score:.0%} "
                        f"issues={issues}"
                    )
                    verified_count += 1
            if verified_count == 0:
                log("  No generated hooks found to verify")
        except Exception as e:
            log(f"  [WARN] Script verification failed: {e}", style="yellow")

        # Phase 5c: Obfuscation analysis (only when multiple techniques run)
        if len(self.techniques) > 1 and self.llm_backend not in (
            "none",
            "template",
            "",
        ):
            log(f"\n\n{'='*60}")
            log("[bold cyan]Phase 5c: Obfuscation impact analysis[/bold cyan]")
            log(f"{'='*60}")
            try:
                from pipeline.agents.obfuscation_analyst import run_analysis

                study_path = f"reports/{self.app_id.replace('.','_')}_study.json"
                # Save study data for analyst
                import json as _json

                study_data = {
                    "app_id": self.app_id,
                    "techniques": self.techniques,
                    "variants": [v.to_dict() for v in stats.variants],
                    "duration_s": stats.duration_s,
                }
                with open(study_path, "w") as f:
                    _json.dump(study_data, f, indent=2)
                analysis_path = (
                    f"reports/{self.app_id.replace('.','_')}_obfuscation_analysis.md"
                )
                report = run_analysis(
                    study_path=study_path,
                    output_path=analysis_path,
                    backend=self.llm_backend,
                )
                log(f"  Analysis saved: {analysis_path}")
                stats.analysis_path = analysis_path
            except Exception as e:
                log(f"  [WARN] Obfuscation analysis failed: {e}", style="yellow")

        return stats

    def _get_apk_package(self, apk_path: str) -> str:
        """
        Get actual package name from APK using aapt2 from Android SDK.
        Falls back to reading from device after install.
        Binary manifest parsing is unreliable — package stored as UTF-16LE.
        """
        import shutil, re

        # Method 1: aapt2 from Android SDK (most reliable)
        aapt2 = shutil.which("aapt2") or self._find_sdk_tool("aapt2")
        if aapt2:
            try:
                r = subprocess.run(
                    [aapt2, "dump", "packagename", apk_path],
                    capture_output=True,
                    text=True,
                    timeout=15,
                )
                pkg = r.stdout.strip().splitlines()[0].strip()
                if pkg and "." in pkg and " " not in pkg:
                    return pkg
            except Exception:
                pass

        # Method 2: aapt (older build tools)
        aapt = shutil.which("aapt") or self._find_sdk_tool("aapt")
        if aapt:
            try:
                r = subprocess.run(
                    [aapt, "dump", "badging", apk_path],
                    capture_output=True,
                    text=True,
                    timeout=15,
                )
                m = re.search(r"name='([^']+)'", r.stdout)
                if m:
                    return m.group(1)
            except Exception:
                pass

        # Method 3: install APK and read package from device
        # This is the most reliable but requires device connection
        adb = ["adb"]
        if self.device_id:
            adb += ["-s", self.device_id]
        try:
            # Install (may already be installed)
            subprocess.run(
                adb + ["install", "-r", apk_path], capture_output=True, timeout=60
            )
            # Get all packages and find the new one
            # by comparing before/after or looking for recent install
            r = subprocess.run(
                adb + ["shell", "pm", "list", "packages", "-f"],
                capture_output=True,
                text=True,
                timeout=15,
            )
            apk_name = os.path.basename(apk_path)
            for line in r.stdout.splitlines():
                # line format: package:/data/app/com.pkg-xxx=/path.apk
                if "=" in line:
                    parts = line.split("=")
                    if len(parts) >= 2 and apk_name in parts[-1]:
                        pkg = parts[0].replace("package:", "").strip()
                        if pkg and "." in pkg:
                            return pkg
        except Exception:
            pass

        return self.app_id

    def _find_sdk_tool(self, tool: str) -> str | None:
        """Find Android SDK tool in common macOS/Linux locations."""
        import glob

        sdk_root = os.path.expanduser("~/Library/Android/sdk")
        patterns = [
            f"{sdk_root}/build-tools/*/{tool}",
            f"/usr/local/lib/android/sdk/build-tools/*/{tool}",
        ]
        for pattern in patterns:
            matches = glob.glob(pattern)
            if matches:
                return sorted(matches)[-1]
        return None

    def _find_sdk_tool(self, tool: str) -> str | None:
        """Find an Android SDK tool (aapt, aapt2) in common locations."""
        import glob

        sdk_root = os.path.expanduser("~/Library/Android/sdk")
        patterns = [
            f"{sdk_root}/build-tools/*/{tool}",
            f"{sdk_root}/build-tools/{tool}",
            f"/usr/local/bin/{tool}",
        ]
        for pattern in patterns:
            matches = glob.glob(pattern)
            if matches:
                return sorted(matches)[-1]  # latest version
        return None

    def _install_apk(self, apk: str, app_id: str) -> bool:
        """Install APK, detecting actual package name after obfuscation."""
        adb = ["adb"]
        if self.device_id:
            adb += ["-s", self.device_id]

        # Detect actual package name (obfuscapk renames it)
        actual_pkg = self._get_apk_package(apk)
        if actual_pkg != app_id:
            log(f"  Package renamed by obfuscator: {app_id} → {actual_pkg}")
        self._current_pkg = actual_pkg

        result = subprocess.run(
            adb + ["install", "-r", apk], capture_output=True, text=True, timeout=60
        )
        if result.returncode == 0:
            log(f"  APK installed: {os.path.basename(apk)} ({self._current_pkg})")
            return True

        # Signature mismatch — uninstall by actual package name then reinstall
        if "INCOMPATIBLE" in result.stdout + result.stderr:
            log(f"  Signature mismatch — uninstalling {self._current_pkg}...")
            subprocess.run(
                adb + ["uninstall", self._current_pkg],
                capture_output=True,
                text=True,
                timeout=30,
            )
            # Also try original app_id
            subprocess.run(
                adb + ["uninstall", app_id], capture_output=True, text=True, timeout=30
            )
            result2 = subprocess.run(
                adb + ["install", apk], capture_output=True, text=True, timeout=60
            )
            if result2.returncode == 0:
                log(f"  APK installed: {os.path.basename(apk)}")
                return True

        log(f"  [WARN] Install failed: {result.stderr[:100]}", style="yellow")
        return False

    def _get_activity_shorts(self, apk_path: str | None = None) -> list[str]:
        """
        Get activity short names — uses device (most reliable) then APK manifest.
        Works for ClassRename where all names are obfuscated.
        """
        import re

        shorts: list[str] = []
        pkg = getattr(self, "_current_pkg", self.app_id)
        adb_cmd = ["adb"]
        if self.device_id:
            adb_cmd += ["-s", self.device_id]

        # Method 1: cmd package resolve-activity (launcher activity)
        try:
            r = subprocess.run(
                adb_cmd
                + ["shell", "cmd", "package", "resolve-activity", "--brief", pkg],
                capture_output=True,
                text=True,
                timeout=10,
            )
            for line in r.stdout.splitlines():
                # e.g. pbb962086.p5ca1327c.paa62f852/.pdb3a4a28
                m = re.search(r"\.([a-zA-Z][a-zA-Z0-9_]+)\s*$", line.strip())
                if m:
                    s = m.group(1)
                    if s not in shorts:
                        shorts.append(s)
        except Exception:
            pass

        # Method 2: dumpsys package — finds ALL activity short names
        # Output lines like: .p00cc0154  or  .SQLInjectionActivity
        try:
            r = subprocess.run(
                adb_cmd + ["shell", "dumpsys", "package", pkg],
                capture_output=True,
                text=True,
                timeout=15,
            )
            for line in r.stdout.splitlines():
                m = re.search(r"[a-z0-9.]+/\.([a-zA-Z][a-zA-Z0-9_]+)", line)
                if m and m.group(1) not in shorts:
                    shorts.append(m.group(1))
        except Exception:
            pass

        # Method 3: jadx manifest fallback
        if not shorts and apk_path and Path(apk_path).exists():
            try:
                import tempfile
                import xml.etree.ElementTree as ET

                with tempfile.TemporaryDirectory() as tmp:
                    subprocess.run(
                        ["jadx", "--no-src", "--no-res", "-d", tmp, apk_path],
                        capture_output=True,
                        timeout=60,
                    )
                    manifest = Path(tmp) / "resources" / "AndroidManifest.xml"
                    if manifest.exists():
                        tree = ET.parse(str(manifest))
                        root = tree.getroot()
                        app = root.find("application")
                        if app is not None:
                            for act in app.findall("activity"):
                                name = ""
                                for k, v in act.attrib.items():
                                    if "name" in k:
                                        name = v
                                        break
                                short = name.split(".")[-1]
                                if short and short not in shorts:
                                    shorts.append(short)
            except Exception:
                pass

        # Deduplicate, put MainActivity last
        seen: set = set()
        main = []
        result = []
        for s in shorts:
            if s in seen:
                continue
            seen.add(s)
            if s == "MainActivity":
                main.append(s)
            else:
                result.append(s)
        return result + main

    def _verify_app_launches(self) -> bool:
        """
        Verify app is testable by launching activities via dot-prefix format.
        Gets actual activity names from APK manifest (handles ClassRename).
        """
        adb = ["adb"]
        if self.device_id:
            adb += ["-s", self.device_id]
        pkg = getattr(self, "_current_pkg", self.app_id)

        import time as _t

        # Get activity short names from the current APK being tested
        # This reflects the actual names after obfuscation
        apk = getattr(self, "_current_apk", None)
        test_shorts: list[str] = []
        if apk and Path(apk).exists():
            test_shorts = self._get_activity_shorts(apk)

        # Fallback: Neo4j Component nodes for current technique
        if not test_shorts:
            try:
                with self._db._session() as s:
                    r = s.run(
                        """
                        MATCH (a:App {appId:$id})-[:HAS_COMPONENT]->(c:Component)
                        WHERE c.componentType = 'activity'
                          AND NOT c.className CONTAINS 'MainActivity'
                        RETURN c.className AS cls LIMIT 10
                    """,
                        id=self.app_id,
                    )
                    test_shorts = [row["cls"].split(".")[-1] for row in r]
            except Exception:
                pass

        # Always try monkey launcher first — most reliable
        subprocess.run(
            adb
            + [
                "shell",
                "monkey",
                "-p",
                pkg,
                "-c",
                "android.intent.category.LAUNCHER",
                "1",
            ],
            capture_output=True,
            text=True,
            timeout=10,
        )
        _t.sleep(2.5)
        result = subprocess.run(
            adb + ["shell", "pidof", pkg], capture_output=True, text=True, timeout=5
        )
        if result.stdout.strip():
            log(f"  App launched via monkey (pid={result.stdout.strip()})")
            return True

        # Fallback: try explicit activity names
        for short in test_shorts[:6]:
            comp = f"{pkg}/.{short}"
            subprocess.run(
                adb + ["shell", "am", "start", "-n", comp],
                capture_output=True,
                text=True,
                timeout=10,
            )
            _t.sleep(2.5)
            pid_r = subprocess.run(
                adb + ["shell", "pidof", pkg], capture_output=True, text=True, timeout=5
            )
            if pid_r.stdout.strip():
                log(f"  App reachable: {comp} (pid={pid_r.stdout.strip()})")
                return True
            log(f"  {short} crashed, trying next...", style="yellow")

        return False

    def _write_crash_finding(self, technique: str) -> None:
        """Write a crash finding to Neo4j when obfuscation breaks app functionality."""
        from pipeline.db import FindingNode

        node = FindingNode(
            app_id=self.app_id,
            title=f"App crash caused by {technique} obfuscation",
            description=(
                f"The {technique} obfuscation technique caused the app to crash "
                f"on launch. This indicates the obfuscation broke internal class "
                f"or method references that are required for app functionality. "
                f"Dynamic analysis and fuzzing were skipped or limited."
            ),
            source="dynamic",
            severity="HIGH",
            cwe_id="CWE-693",  # Protection Mechanism Failure
            obfuscated=True,
            obfuscation_technique=technique,
            platform="android",
            evidence=f"[ObfuscationCrash] App failed to launch after {technique} obfuscation",
            confidence=1.0,
        )
        self._db.write_finding(node)
        log(f"  Crash finding written to Neo4j for {technique}", style="yellow")

    def _clear_app_data(self, app_id: str) -> None:
        """Clear app data/cache to ensure clean state between variants."""
        adb = ["adb"]
        if self.device_id:
            adb += ["-s", self.device_id]
        pkg = getattr(self, "_current_pkg", app_id)
        result = subprocess.run(
            adb + ["shell", "pm", "clear", pkg],
            capture_output=True,
            text=True,
            timeout=15,
        )
        if "Success" in result.stdout:
            log(f"  App data cleared: {pkg}")
        else:
            log(f"  [WARN] pm clear: {result.stdout.strip()[:60]}", style="yellow")

    def _get_installed_package(self, apk_path: str) -> str:
        """Get actual package name from APK (may differ from app_id after obfuscation)."""
        try:
            result = subprocess.run(
                ["aapt", "dump", "badging", apk_path],
                capture_output=True,
                text=True,
                timeout=15,
            )
            for line in result.stdout.splitlines():
                if line.startswith("package:"):
                    # package: name='com.example' versionCode=...
                    import re

                    m = re.search(r"name='([^']+)'", line)
                    if m:
                        return m.group(1)
        except Exception:
            pass
        return self.app_id  # fallback to original

    def _uninstall_apk(self, app_id: str, apk_path: str | None = None) -> None:
        """Uninstall app — handles package name changes from ClassRename."""
        adb = ["adb"]
        if self.device_id:
            adb += ["-s", self.device_id]

        # Try to get actual package name from APK if provided
        pkg_id = app_id
        if apk_path and os.path.exists(apk_path):
            actual = self._get_installed_package(apk_path)
            if actual != app_id:
                log(f"  Package renamed: {app_id} → {actual}")
                pkg_id = actual

        # Uninstall by actual package name
        result = subprocess.run(
            adb + ["uninstall", pkg_id], capture_output=True, text=True, timeout=30
        )
        if result.returncode == 0:
            log(f"  Uninstalled {pkg_id}")
        else:
            # Try original app_id as fallback
            if pkg_id != app_id:
                subprocess.run(
                    adb + ["uninstall", app_id], capture_output=True, timeout=15
                )
            log(f"  Uninstall done (or not installed)")

    def _run_variant(self, technique: str) -> VariantStats:
        cfg = TECHNIQUES[technique]
        variant = VariantStats(
            technique=technique,
            label=cfg["label"],
        )
        t_start = time.time()

        # Step 1: get/generate APK
        if technique == "none":
            apk = self.apk_path
        elif self.skip_generate:
            suffix = cfg["suffix"]
            stem = Path(self.apk_path).stem
            apk = os.path.join(self.apk_dir, f"{stem}{suffix}.apk")
            if not os.path.exists(apk):
                log(f"  APK not found: {apk} — skipping variant", style="yellow")
                variant.errors.append(f"APK not found: {apk}")
                return variant
        else:
            apk = generate_obfuscated_apk(self.apk_path, technique, self.apk_dir)
            if not apk:
                variant.errors.append("APK generation failed")
                return variant

        variant.apk_path = apk
        variant.apk_size_kb = os.path.getsize(apk) / 1024 if os.path.exists(apk) else 0

        # Detect actual package name early — needed for graph population filter
        self._current_apk = apk  # store for activity name lookup
        self._current_pkg = self._get_apk_package(apk)
        if self._current_pkg != self.app_id:
            log(f"  Package renamed: {self.app_id} → {self._current_pkg}")

        # Step 2+3: static analysis (skip if --skip-static, use existing Neo4j data)
        if self.skip_static:
            log(f"\n  [Phase 1+2] Static analysis: SKIPPED (using existing Neo4j data)")
            # Read existing counts from Neo4j for the report
            try:
                with self._db._session() as s:
                    r = s.run(
                        """
                        MATCH (f:Finding {appId:$id, obfuscationTech:$tech,
                                          source:'static'})
                        RETURN count(DISTINCT f.title + f.cweId) AS static_c
                    """,
                        id=self.app_id,
                        tech=technique,
                    )
                    row = r.single()
                    if row:
                        variant.static_findings = row["static_c"] or 0
            except Exception:
                pass
        else:
            # Graph population
            log(f"\n  [Phase 1] Graph population...")
            try:
                # Use actual package name as filter for obfuscated APKs
                # ClassRename changes package from jakhar.aseem.diva → pbb962086...
                actual_pkg = getattr(self, "_current_pkg", self.app_id)
                pop = GraphPopulator(
                    apk_path=apk,
                    app_id=self.app_id,  # keep original for Neo4j identity
                    obfuscated=technique != "none",
                    obfuscation_technique=technique,
                    package_filter=actual_pkg,  # filter by actual package
                    embed_batch_size=500,
                )
                g_stats = pop.run()
                variant.methods_found = g_stats.methods_written
                log(
                    f"    Methods: {g_stats.methods_written} | "
                    f"Edges: {g_stats.call_edges_written} "
                    f"(package={actual_pkg})"
                )
            except Exception as e:
                log(f"  [ERROR] Graph population failed: {e}", style="red")
                variant.errors.append(f"Graph: {e}")

            # Static analysis (MobSF + Semgrep + taint)
            log(f"\n  [Phase 2] Static analysis...")
            try:
                actual_pkg = getattr(self, "_current_pkg", self.app_id)
                runner = StaticRunner(
                    apk_path=apk,
                    app_id=self.app_id,  # Neo4j identity stays original
                    obfuscated=technique != "none",
                    obfuscation_technique=technique,
                    skip_graph=True,
                    package_filter=actual_pkg,  # filter by actual package
                )
                s_stats = runner.run()
                variant.taint_paths = s_stats.taint_paths_found
                variant.semgrep_findings = s_stats.findings_semgrep
                variant.mobsf_findings = s_stats.findings_mobsf
                variant.static_findings = s_stats.findings_total
                log(
                    f"    MobSF: {s_stats.findings_mobsf} | "
                    f"Semgrep: {s_stats.findings_semgrep} | "
                    f"Taint: {s_stats.findings_taint}"
                )
            except Exception as e:
                log(f"  [ERROR] Static analysis failed: {e}", style="red")
                variant.errors.append(f"Static: {e}")

        # Build VulnerabilityContext nodes (static→dynamic bridge)
        # Always build when static ran so each technique gets its own contexts.
        # Contexts are tagged with obfuscationTech so dynamic can find them.
        # When --skip-static, fall back to "none" contexts (field names unchanged).
        if not self.skip_static:
            log(
                f"\n  [Phase 2b] Building vulnerability contexts " f"for {technique}..."
            )

            # ── Structural hash mapping (ClassRename support) ──────────────
            # When technique involves class renaming, compute structural
            # fingerprints to map original class names → renamed class names.
            # This is app-agnostic: works for any app, not just DIVA.
            class_mapping_path = None
            if technique in ("rename", "rename-method", "rename-field"):
                try:
                    from pipeline.static.structural_hasher import StructuralHasher
                    import tempfile as _tf

                    # Decompile original APK to get fingerprints
                    original_apk = os.path.join(
                        os.path.dirname(apk),
                        os.path.basename(apk)
                        .replace(f"_{technique}", "")
                        .replace("_rename-method", "")
                        .replace("_rename-field", ""),
                    )
                    # Find original APK — look for the none/original variant
                    apk_dir = os.path.dirname(apk)
                    apk_base = os.path.splitext(os.path.basename(apk))[0]
                    # Strip technique suffix to find original
                    for suffix in [
                        f"_{technique}",
                        "_rename",
                        "_rename-method",
                        "_rename-field",
                    ]:
                        if apk_base.endswith(suffix):
                            orig_base = apk_base[: -len(suffix)]
                            orig_apk = os.path.join(apk_dir, f"{orig_base}.apk")
                            if os.path.exists(orig_apk):
                                original_apk = orig_apk
                                break

                    if os.path.exists(original_apk) and original_apk != apk:
                        log(
                            f"  [struct-hash] Mapping {technique}: "
                            f"{os.path.basename(original_apk)} → "
                            f"{os.path.basename(apk)}"
                        )
                        orig_dir = _tf.mkdtemp(prefix="mvr_orig_jadx_")
                        obs_dir = _tf.mkdtemp(prefix="mvr_obs_jadx_")
                        try:
                            import subprocess as _sp

                            _sp.run(
                                [
                                    "jadx",
                                    "--output-dir",
                                    orig_dir,
                                    "--no-res",
                                    original_apk,
                                ],
                                capture_output=True,
                                timeout=120,
                            )
                            _sp.run(
                                ["jadx", "--output-dir", obs_dir, "--no-res", apk],
                                capture_output=True,
                                timeout=120,
                            )

                            orig_src = os.path.join(orig_dir, "sources")
                            obs_src = os.path.join(obs_dir, "sources")

                            if os.path.isdir(orig_src) and os.path.isdir(obs_src):
                                hasher = StructuralHasher()
                                mapping = hasher.map_apk_variants(
                                    orig_src,
                                    obs_src,
                                    original_package=self.package_filter or self.app_id,
                                    min_confidence=0.4,
                                )
                                if mapping:
                                    import json as _json

                                    mapping_file = os.path.join(
                                        "reports",
                                        f"class_mapping_{technique}_"
                                        f"{self.app_id.replace('.','_')}.json",
                                    )
                                    os.makedirs("reports", exist_ok=True)
                                    Path(mapping_file).write_text(
                                        _json.dumps(mapping, indent=2)
                                    )
                                    class_mapping_path = mapping_file
                                    log(
                                        f"  [struct-hash] Mapped "
                                        f"{len(mapping)} classes → "
                                        f"{mapping_file}"
                                    )
                        finally:
                            import shutil as _sh

                            _sh.rmtree(orig_dir, ignore_errors=True)
                            _sh.rmtree(obs_dir, ignore_errors=True)
                    else:
                        log(
                            f"  [struct-hash] Original APK not found — "
                            f"skipping mapping for {technique}",
                            style="yellow",
                        )
                except Exception as e:
                    log(f"  [WARN] Structural hash mapping failed: {e}", style="yellow")

            try:
                from pipeline.static.vuln_context_builder import (
                    build_vulnerability_contexts,
                )

                ctx_count = build_vulnerability_contexts(
                    self.app_id,
                    obfuscation_technique=technique,
                    class_mapping_path=class_mapping_path,
                )
                log(f"    Vulnerability contexts: {ctx_count}")
            except Exception as e:
                log(f"  [WARN] Context builder failed: {e}", style="yellow")
        else:
            # Skip-static mode: contexts already in Neo4j from static phase
            # AutoDynamicRunner will fall back to "none" contexts automatically
            try:
                with self._db._session() as s:
                    r = s.run(
                        """
                        MATCH (a:App {appId:$id})-[:HAS_VULN_CONTEXT]->(v)
                        WHERE v.obfuscationTech = $tech
                           OR v.obfuscationTech = 'none'
                        RETURN count(DISTINCT v) AS n
                    """,
                        id=self.app_id,
                        tech=technique,
                    )
                    n = r.single()["n"]
                log(
                    f"\n  [Phase 2b] {n} vulnerability contexts "
                    f"available (technique={technique} + none fallback)"
                )
            except Exception:
                log(f"\n  [Phase 2b] Using existing vulnerability contexts")

        # Steps 4+5: dynamic analysis AND fuzzing run on the same installed APK
        # Lifecycle: install → runtime inspect → dynamic → uninstall
        needs_device = not self.skip_dynamic or not self.skip_fuzzing
        if needs_device:
            log(f"\n  [Device phases] Installing {os.path.basename(apk)}...")
            installed = self._install_apk(apk, self.app_id)
            if not installed:
                variant.errors.append("APK install failed — skipping device phases")
                log(
                    f"  [WARN] Skipping dynamic+fuzzing for {technique}", style="yellow"
                )
            else:
                # Clear stale app data before testing this variant
                self._clear_app_data(getattr(self, "_current_pkg", self.app_id))
                # Check if app launches — warn but don't skip if it crashes
                # Frida hooks target framework APIs so fire even during crash
                log(f"  Checking {self.app_id} launch status...")
                app_ok = self._verify_app_launches()
                if not app_ok:
                    log(
                        f"  [WARN] App crashes on main launcher ({technique})",
                        style="yellow",
                    )
                    variant.errors.append(
                        "App crashes on launch (obfuscation broke UI)"
                    )
                    self._write_crash_finding(technique)
                    # Record which activities crash individually
                    try:
                        adb = ["adb"]
                        if self.device_id:
                            adb += ["-s", self.device_id]
                        with self._db._session() as s:
                            r = s.run(
                                """
                                MATCH (a:App {appId:$id})-[:HAS_COMPONENT]->(c:Component)
                                WHERE c.componentType = 'activity'
                                RETURN c.className AS cls
                            """,
                                id=self.app_id,
                            )
                            activities = [row["cls"] for row in r]
                        pkg = getattr(self, "_current_pkg", self.app_id)
                        for cls in activities[:5]:
                            result = subprocess.run(
                                adb
                                + [
                                    "shell",
                                    "am",
                                    "start",
                                    "-n",
                                    f"{pkg}/.{cls.split('.')[-1]}",
                                ],
                                capture_output=True,
                                text=True,
                                timeout=10,
                            )
                            import time as _t

                            _t.sleep(1.5)
                            pid_r = subprocess.run(
                                adb + ["shell", "pidof", pkg],
                                capture_output=True,
                                text=True,
                                timeout=5,
                            )
                            if not pid_r.stdout.strip():
                                self._db.write_activity_crash(
                                    app_id=self.app_id,
                                    activity_class=cls,
                                    technique=technique,
                                    reason=f"Activity crashed under {technique} obfuscation",
                                )
                                log(
                                    f"  Crash recorded: {cls.split('.')[-1]}",
                                    style="yellow",
                                )
                    except Exception as ce:
                        log(f"  [WARN] Activity crash recording: {ce}", style="yellow")

                # Phase 2c: Runtime inspection — runs for ALL variants
                # including crashed ones by launching each activity individually.
                # This is obfuscation-immune: reads JVM state, not source code.
                log(f"\n  [Phase 2c] Runtime inspection via Frida...")
                try:
                    from pipeline.dynamic.runtime_inspector import (
                        RuntimeInspector,
                        enrich_vulnerability_contexts,
                    )

                    with self._db._session() as s:
                        r = s.run(
                            """
                            MATCH (a:App {appId:$id})-[:HAS_COMPONENT]->(c:Component)
                            WHERE c.componentType = 'activity'
                            RETURN c.className AS cls,
                                   coalesce(c.fromManifest, false) AS fromManifest
                            ORDER BY fromManifest DESC
                        """,
                            id=self.app_id,
                        )
                        rows = list(r)
                        # Prefer manifest class names — skip jadx-renamed if
                        # manifest already has the same short name
                        manifest_shorts = {
                            row["cls"].split(".")[-1]
                            for row in rows
                            if row["fromManifest"]
                        }
                        activities = [
                            row["cls"]
                            for row in rows
                            if row["fromManifest"]
                            or row["cls"].split(".")[-1] not in manifest_shorts
                        ]

                    actual_pkg = getattr(self, "_current_pkg", self.app_id)
                    inspector = RuntimeInspector(
                        app_id=actual_pkg,
                        device_id=self.device_id,
                        original_app_id=self.app_id,  # for class path resolution
                    )
                    # attach() uses adb pidof — works even after main crash
                    if inspector.attach():
                        runtime_ctxs = inspector.inspect_all_activities(activities)
                        inspector.detach()
                        updated = enrich_vulnerability_contexts(
                            self.app_id, technique, runtime_ctxs
                        )
                        log(f"    Updated {updated} contexts with runtime data")
                    else:
                        log(
                            f"    [WARN] Could not attach — using static data",
                            style="yellow",
                        )
                except Exception as e:
                    log(f"    [WARN] Runtime inspection failed: {e}", style="yellow")

                if not app_ok:
                    # Skip dynamic for fully crashed variants
                    log(f"  Skipping dynamic — app crashed on launch", style="yellow")
                else:
                    # Proceed with dynamic analysis
                    # Re-launch a stable activity to ensure process is alive
                    # (Phase 2c inspection may have left the process in an
                    #  unstable state after visiting all activities)
                    pkg = getattr(self, "_current_pkg", self.app_id)
                    shorts = self._get_activity_shorts()
                    if shorts:
                        adb_cmd = ["adb"]
                        if self.device_id:
                            adb_cmd += ["-s", self.device_id]
                        for short in shorts[:3]:
                            subprocess.run(
                                adb_cmd
                                + ["shell", "am", "start", "-n", f"{pkg}/.{short}"],
                                capture_output=True,
                                timeout=10,
                            )
                            import time as _t2

                            _t2.sleep(2)
                            pid_r = subprocess.run(
                                adb_cmd + ["shell", "pidof", pkg],
                                capture_output=True,
                                text=True,
                                timeout=5,
                            )
                            if pid_r.stdout.strip():
                                log(f"  App ready for dynamic: {pkg}/.{short}")
                                break

                    # Phase 3: Static-guided automated dynamic analysis
                    if not self.skip_dynamic:
                        log(f"\n  [Phase 3] Guided dynamic analysis ({technique})...")
                        try:
                            from pipeline.dynamic.auto_dynamic_runner import (
                                AutoDynamicRunner,
                            )

                            dyn = AutoDynamicRunner(
                                app_id=self.app_id,
                                apk_path=apk,
                                device_id=self.device_id,
                                obfuscated=technique != "none",
                                obfuscation_technique=technique,
                                llm_backend=(
                                    self.llm_backend
                                    if self.llm_backend not in ("none", "")
                                    else "template"
                                ),
                            )
                            d_stats = dyn.run()
                            variant.dynamic_findings = d_stats.findings_written
                            variant.frida_events = d_stats.events_collected
                            log(
                                f"  Dynamic done: {d_stats.events_collected} events, "
                                f"{d_stats.findings_written} findings"
                            )
                        except Exception as e:
                            log(f"  [WARN] Dynamic failed: {e}", style="yellow")
                            variant.errors.append(f"Dynamic: {e}")

                    # Phase 4: Fuzzing (same installed APK)
                    if not self.skip_fuzzing and app_ok:
                        log(f"\n  [Phase 4] Fuzzing ({technique})...")
                        try:
                            from pipeline.fuzzing.intent_fuzzer import IntentFuzzer

                            fuzz = IntentFuzzer(
                                app_id=self.app_id,
                                device_id=self.device_id,
                                obfuscated=technique != "none",
                                obfuscation_technique=technique,
                                duration=60,
                            )
                            f_stats = fuzz.run()
                            variant.intents_sent = f_stats.intents_sent
                            variant.fuzzing_findings = f_stats.findings_written
                            log(
                                f"  Fuzzing done: {f_stats.intents_sent} intents, "
                                f"{f_stats.findings_written} findings"
                            )
                        except Exception as e:
                            log(f"  [WARN] Fuzzing failed: {e}", style="yellow")
                            variant.errors.append(f"Fuzzing: {e}")

                # Clear app data then uninstall before next variant
                log(f"\n  Clearing app data for {self.app_id}...")
                self._clear_app_data(getattr(self, "_current_pkg", self.app_id))
                pkg = getattr(self, "_current_pkg", self.app_id)
                log(f"  Uninstalling {pkg}...")
                self._uninstall_apk(pkg, apk_path=apk)

        variant.total_findings = (
            variant.static_findings
            + variant.dynamic_findings
            + variant.fuzzing_findings
        )
        variant.duration_s = round(time.time() - t_start, 2)
        return variant

    def _get_unique_counts(self, technique: str) -> dict:
        """Get deduplicated finding counts from Neo4j for accurate comparison."""
        try:
            with self._db._session() as s:
                r = s.run(
                    """
                    MATCH (f:Finding {appId:$id, obfuscationTech:$tech})
                    WITH f.source AS source,
                         count(DISTINCT f.title + f.cweId) AS n
                    RETURN source, n
                """,
                    id=self.app_id,
                    tech=technique,
                )
                counts = {row["source"]: row["n"] for row in r}
                return {
                    "static": counts.get("static", 0),
                    "dynamic": counts.get("dynamic", 0),
                    "fuzzing": counts.get("fuzzing", 0),
                    "total": sum(counts.values()),
                }
        except Exception:
            return {"static": 0, "dynamic": 0, "fuzzing": 0, "total": 0}

    def _print_comparison_table(self, stats: ObfuscationStudyStats) -> None:
        """Print a comparison table of detection rates across variants."""
        log(f"\n\n{'='*70}")
        log("[bold]OBFUSCATION COMPARISON TABLE[/bold]")
        log(f"{'='*70}")

        # Header
        log(
            f"\n{'Technique':<22} {'Static':>8} {'Semgrep':>8} "
            f"{'MobSF':>7} {'Taint':>7} {'Dynamic':>8} {'Fuzzing':>8} "
            f"{'Total':>7} {'Time':>7}"
        )
        log("-" * 70)

        # Baseline (original)
        baseline = next((v for v in stats.variants if v.technique == "none"), None)

        for v in stats.variants:
            # Show detection rate relative to baseline
            if baseline and baseline.total_findings > 0 and v.technique != "none":
                pct = round(v.total_findings / baseline.total_findings * 100)
                pct_str = f" ({pct}%)"
            else:
                pct_str = " (100%)" if v.technique == "none" else ""

            log(
                f"{v.label[:22]:<22} "
                f"{v.static_findings:>8} "
                f"{v.semgrep_findings:>8} "
                f"{v.mobsf_findings:>7} "
                f"{v.taint_paths:>7} "
                f"{v.dynamic_findings:>8} "
                f"{v.fuzzing_findings:>8} "
                f"{str(v.total_findings) + pct_str:>14} "
                f"{v.duration_s:>6.0f}s"
            )

        log(f"\nTotal study duration: {stats.duration_s:.0f}s")
        log(f"{'='*70}\n")

        # Save as JSON for the agent
        output = {
            "app_id": stats.app_id,
            "variants": [
                {
                    "technique": v.technique,
                    "label": v.label,
                    "apk_size_kb": v.apk_size_kb,
                    "methods_found": v.methods_found,
                    "taint_paths": v.taint_paths,
                    "static_findings": v.static_findings,
                    "semgrep_findings": v.semgrep_findings,
                    "mobsf_findings": v.mobsf_findings,
                    "dynamic_findings": v.dynamic_findings,
                    "fuzzing_findings": v.fuzzing_findings,
                    "total_findings": v.total_findings,
                    "errors": v.errors,
                }
                for v in stats.variants
            ],
            "duration_s": stats.duration_s,
        }
        os.makedirs("reports", exist_ok=True)
        with open("reports/obfuscation_study.json", "w") as f:
            json.dump(output, f, indent=2)
        log("Results saved to: reports/obfuscation_study.json")


# ── CLI ───────────────────────────────────────────────────────────────────


def main() -> None:
    parser = argparse.ArgumentParser(
        description="Run full analysis pipeline across obfuscation variants"
    )
    parser.add_argument("--apk", required=True)
    parser.add_argument("--app-id", required=True)
    parser.add_argument(
        "--techniques",
        nargs="+",
        default=["rename", "string-encrypt", "control-flow", "packing"],
        choices=list(TECHNIQUES.keys()),
        help="Obfuscation techniques to test",
    )
    parser.add_argument("--apk-dir", default="data/apks")
    parser.add_argument(
        "--no-generate",
        action="store_true",
        help="Skip APK generation (use existing files)",
    )
    parser.add_argument(
        "--skip-static",
        action="store_true",
        help="Skip static analysis (use existing Neo4j data)",
    )
    parser.add_argument(
        "--with-dynamic",
        action="store_true",
        help="Include dynamic analysis (needs device)",
    )
    parser.add_argument(
        "--with-fuzzing", action="store_true", help="Include fuzzing (needs device)"
    )
    parser.add_argument("--device", default=None)
    parser.add_argument(
        "--llm-backend",
        default="template",
        choices=["auto", "ollama", "claude", "openai", "template", "none"],
        help="LLM for guided dynamic analysis (default: template)",
    )
    args = parser.parse_args()

    runner = ObfuscationRunner(
        apk_path=args.apk,
        app_id=args.app_id,
        techniques=args.techniques,
        apk_dir=args.apk_dir,
        skip_generate=args.no_generate,
        skip_static=args.skip_static,
        skip_dynamic=not args.with_dynamic,
        skip_fuzzing=not args.with_fuzzing,
        device_id=args.device,
        llm_backend=getattr(args, "llm_backend", "auto"),
    )
    stats = runner.run()

    sys.exit(0 if all(not v.errors for v in stats.variants) else 1)


if __name__ == "__main__":
    main()
