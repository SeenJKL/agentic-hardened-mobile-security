# pipeline/static/graph_populator.py
# Main graph populator — orchestrates the full pipeline:
#   1. Run jadx to decompile an APK
#   2. Parse AndroidManifest.xml for component metadata
#   3. Walk all decompiled .java files and parse classes/methods/calls
#   4. Write App, Component, Method nodes and CALLS edges to Neo4j
#   5. Embed function bodies into Chroma for semantic search
#
# Usage:
#   python -m pipeline.static.graph_populator \
#       --apk data/apks/diva.apk \
#       --app-id com.payatu.diva \
#       --obfuscated false
#
# Or from Python:
#   from pipeline.static.graph_populator import GraphPopulator
#   pop = GraphPopulator("data/apks/diva.apk", "com.payatu.diva")
#   stats = pop.run()

from __future__ import annotations

import argparse
import json
import os
import re
import shutil
import subprocess
import sys
import tempfile
import time
import xml.etree.ElementTree as ET
from dataclasses import dataclass, field
from pathlib import Path

# Make imports work whether run as script or module
sys.path.insert(0, str(Path(__file__).parent.parent.parent))

from pipeline.db import GraphDB, AppNode, ComponentNode, MethodNode
from pipeline.vector_db import VectorDB
from pipeline.static.java_parser import JavaFileParser, iter_java_files
from pipeline.static.sink_catalogue import classify_component

try:
    from rich.console import Console
    from rich.progress import (
        Progress,
        SpinnerColumn,
        TextColumn,
        BarColumn,
        TaskProgressColumn,
    )
    from rich import print as rprint

    HAS_RICH = True
    console = Console()
except ImportError:
    HAS_RICH = False
    console = None  # type: ignore


# ── Stats dataclass ───────────────────────────────────────────────────────


@dataclass
class PopulatorStats:
    apk_path: str = ""
    app_id: str = ""
    java_files_parsed: int = 0
    classes_found: int = 0
    methods_written: int = 0
    call_edges_written: int = 0
    components_written: int = 0
    sinks_found: int = 0
    entry_points_found: int = 0
    embeddings_stored: int = 0
    duration_s: float = 0.0
    errors: list[str] = field(default_factory=list)


# ── AndroidManifest parser ────────────────────────────────────────────────

ANDROID_NS = "http://schemas.android.com/apk/res/android"


def _attr(elem: ET.Element, name: str) -> str:
    return elem.get(f"{{{ANDROID_NS}}}{name}", "")


def parse_manifest(manifest_path: str) -> dict:
    """
    Extract package name, version, and component declarations
    (activities, services, receivers, providers) from AndroidManifest.xml.

    Returns a dict:
      {
        "package": str,
        "version": str,
        "components": [
          {"class": str, "type": str, "exported": bool, "permissions": [str]}
        ]
      }
    """
    result: dict = {"package": "", "version": "", "components": []}
    try:
        tree = ET.parse(manifest_path)
        root = tree.getroot()

        result["package"] = root.get("package", "")
        result["version"] = (
            _attr(root, "versionName") or _attr(root, "versionCode") or "unknown"
        )

        app_elem = root.find("application")
        if app_elem is None:
            return result

        for tag, comp_type in [
            ("activity", "activity"),
            ("service", "service"),
            ("receiver", "receiver"),
            ("provider", "provider"),
            ("activity-alias", "activity"),
        ]:
            for elem in app_elem.findall(tag):
                class_name = _attr(elem, "name")
                if not class_name:
                    continue

                # Resolve relative class names (.MainActivity → com.example.MainActivity)
                if class_name.startswith("."):
                    class_name = result["package"] + class_name
                elif "." not in class_name:
                    class_name = f"{result['package']}.{class_name}"

                exported_str = _attr(elem, "exported")
                # Components with intent-filters are implicitly exported
                has_intent_filter = elem.find("intent-filter") is not None
                if exported_str.lower() == "true":
                    exported = True
                elif exported_str.lower() == "false":
                    exported = False
                else:
                    exported = has_intent_filter  # implicit export rule

                permissions = []
                perm = _attr(elem, "permission")
                if perm:
                    permissions.append(perm)

                result["components"].append(
                    {
                        "class": class_name,
                        "type": comp_type,
                        "exported": exported,
                        "permissions": permissions,
                    }
                )

    except Exception as e:
        result["errors"] = [str(e)]  # type: ignore

    return result


# ── Main populator class ──────────────────────────────────────────────────


class GraphPopulator:
    """
    Decompiles an APK with jadx and writes the complete call graph
    into Neo4j, plus function body embeddings into Chroma.
    """

    def __init__(
        self,
        apk_path: str,
        app_id: str,
        obfuscated: bool = False,
        obfuscation_technique: str = "none",
        platform: str = "android",
        jadx_path: str = "jadx",
        work_dir: str | None = None,
        embed_functions: bool = True,
        batch_size: int = 50,
        package_filter: str | None = None,
        embed_batch_size: int = 500,
    ):
        """
        package_filter: only process classes whose FQN starts with this prefix.
            Defaults to app_id so framework code is skipped (much faster).
            Pass "" to process ALL decompiled classes including Android framework.
        embed_batch_size: functions per Chroma upsert call (default 500).
            Raises throughput from ~100/s to ~5000/s vs one-at-a-time.
        """
        self.apk_path = os.path.abspath(apk_path)
        self.app_id = app_id
        # Default: only embed the app's own package, not Android framework
        self.package_filter: str = (
            package_filter if package_filter is not None else app_id
        )
        self.embed_batch_size = embed_batch_size
        self.obfuscated = obfuscated
        self.obfuscation_technique = obfuscation_technique
        self.platform = platform
        self.jadx_path = jadx_path
        self.work_dir = work_dir  # if None, uses a tempdir
        self.embed_functions = embed_functions
        self.batch_size = batch_size  # Neo4j write batch size

        self._db = GraphDB()
        self._vdb = VectorDB() if embed_functions else None
        self._stats = PopulatorStats(apk_path=apk_path, app_id=app_id)

        # method_id → list of callee method_ids (resolved after all files parsed)
        self._pending_calls: dict[str, list[str]] = {}
        self._manifest_short_names: set = set()  # short names from manifest
        # class_name → ParsedClass (for cross-class call resolution)
        self._class_index: dict[str, object] = {}

    # ── Public entry point ────────────────────────────────────────────────

    def run(self) -> PopulatorStats:
        """Execute the full population pipeline. Returns stats."""
        t_start = time.time()
        self._log("Starting graph population", style="bold")
        self._log(f"  APK:       {self.apk_path}")
        self._log(f"  App ID:    {self.app_id}")
        self._log(f"  Obfusc:    {self.obfuscated} ({self.obfuscation_technique})")

        use_temp = self.work_dir is None
        work = tempfile.mkdtemp(prefix="mvr_jadx_") if use_temp else self.work_dir
        assert work is not None

        try:
            # Step 1 — decompile
            jadx_out = os.path.join(work, "jadx_out")
            self._run_jadx(jadx_out)

            # Step 2 — parse manifest
            manifest_data = self._parse_manifest(jadx_out)
            version = manifest_data.get("version", "unknown")

            # Step 3 — write App node
            app_node = AppNode(
                app_id=self.app_id,
                name=manifest_data.get("package", self.app_id),
                platform=self.platform,
                version=version,
                obfuscated=self.obfuscated,
                obfuscation_technique=self.obfuscation_technique,
                apk_path=self.apk_path,
            )
            self._db.write_app(app_node)
            self._log(f"  App node written: {self.app_id} v{version}")

            # Step 4 — write Component nodes from manifest
            manifest_comps = manifest_data.get("components", [])
            # Track short names so jadx-decompiled names don't shadow them
            self._manifest_short_names = {
                c["class"].split(".")[-1] for c in manifest_comps
            }
            self._write_manifest_components(manifest_comps)

            # Step 5 — parse all Java files and write nodes
            src_root = os.path.join(jadx_out, "sources")
            if not os.path.isdir(src_root):
                src_root = jadx_out  # fallback if jadx puts sources at root

            self._parse_and_write_all(src_root)

            # Step 6 — resolve + write call edges
            self._write_call_edges()

        except Exception as e:
            self._stats.errors.append(str(e))
            self._log(f"[ERROR] {e}", style="red")
            raise
        finally:
            if use_temp:
                shutil.rmtree(work, ignore_errors=True)
            self._db.close()

        self._stats.duration_s = round(time.time() - t_start, 2)
        self._log_summary()
        return self._stats

    # ── Step 1: jadx ─────────────────────────────────────────────────────

    def _run_jadx(self, output_dir: str) -> None:
        self._log("Running jadx decompilation...")
        cmd = [
            self.jadx_path,
            "--output-dir",
            output_dir,
            "--threads-count",
            "4",
            "--show-bad-code",  # include partially-decompiled methods
            # NOTE: --deobf removed — it renames packages (ui→p003ui) which
            # breaks Java.choose() at runtime. Use structural_hasher instead.
            "--no-res",  # skip resources (faster)
            self.apk_path,
        ]
        self._log(f"  CMD: {' '.join(cmd)}")
        result = subprocess.run(
            cmd,
            capture_output=True,
            text=True,
            timeout=300,  # 5 min max
        )
        # jadx exit codes: 0=ok, 1=warnings, 2=some errors, 3=errors+output
        # Only fail if NO Java files produced — exit 3 still produces output.
        java_files = list(Path(output_dir).rglob("*.java"))
        if not java_files:
            raise RuntimeError(
                f"jadx produced no Java files (exit {result.returncode}):\n"
                f"{result.stderr[:500]}"
            )
        if result.returncode != 0:
            self._log(
                f"  jadx completed with warnings (exit "
                f"{result.returncode}): {result.stderr[:100]}"
            )
        self._log(f"  jadx produced {len(java_files)} Java files")

    # ── Step 2: manifest ──────────────────────────────────────────────────

    def _parse_manifest(self, jadx_out: str) -> dict:
        # jadx places manifest at <out>/resources/AndroidManifest.xml
        candidates = [
            os.path.join(jadx_out, "resources", "AndroidManifest.xml"),
            os.path.join(jadx_out, "AndroidManifest.xml"),
        ]
        for path in candidates:
            if os.path.isfile(path):
                self._log(f"  Parsing manifest: {path}")
                result = parse_manifest(path)
                # Validate — if no components found, try APK binary manifest
                if result.get("components"):
                    return result
        # Fallback: extract binary AndroidManifest.xml from APK using axmlparser
        self._log("  Trying APK binary manifest fallback...", style="yellow")
        try:
            result = self._parse_apk_manifest()
            if result.get("components"):
                self._log(f"  APK manifest: {len(result['components'])} components")
                return result
        except Exception as e:
            self._log(f"  APK manifest fallback failed: {e}", style="yellow")
        self._log("  Manifest not found — using defaults", style="yellow")
        return {"package": self.app_id, "version": "unknown", "components": []}

    def _parse_apk_manifest(self) -> dict:
        """Parse AndroidManifest.xml directly from APK binary.
        Uses androguard (in requirements.txt) then aapt as fallback.
        Always returns real runtime class names — never jadx-renamed ones.
        """
        import re as _re2

        result = {"package": self.app_id, "version": "unknown", "components": []}

        # Try androguard (already in requirements.txt)
        try:
            from androguard.misc import AnalyzeAPK

            a, _, _ = AnalyzeAPK(self.apk_path)
            pkg = a.get_package() or self.app_id
            result["package"] = pkg
            for comp_type, getter, tag in [
                ("activity", a.get_activities, "activity"),
                ("service", a.get_services, "service"),
                ("receiver", a.get_receivers, "receiver"),
                ("provider", a.get_providers, "provider"),
            ]:
                for cls in getter():
                    if not cls:
                        continue
                    if cls.startswith("."):
                        cls = pkg + cls
                    elif "." not in cls:
                        cls = f"{pkg}.{cls}"
                    result["components"].append(
                        {
                            "class": cls,
                            "type": comp_type,
                            "exported": True,
                            "permissions": [],
                        }
                    )
            if result["components"]:
                self._log(
                    f"  androguard manifest: {len(result['components'])} components"
                )
                return result
        except Exception as e:
            self._log(f"  androguard failed: {e}", style="yellow")

        # aapt fallback
        import re as _re
        import shutil as _sh
        import subprocess as _sp
        import glob as _gl

        aapt = _sh.which("aapt")
        if not aapt:
            sdk = os.path.expanduser("~/Library/Android/sdk/build-tools")
            hits = sorted(_gl.glob(f"{sdk}/*/aapt"), reverse=True)
            aapt = hits[0] if hits else None
        if aapt:
            try:
                r = _sp.run(
                    [aapt, "dump", "xmltree", self.apk_path, "AndroidManifest.xml"],
                    capture_output=True,
                    text=True,
                    timeout=30,
                )
                pkg = self.app_id
                in_activity = False
                for line in r.stdout.splitlines():
                    s = line.strip()
                    if "package=" in s:
                        m = _re.search(r'Raw: "([^"]+)"', s)
                        if m:
                            pkg = m.group(1)
                    if "E: activity " in s:
                        in_activity = True
                    elif in_activity and "android:name" in s:
                        m = _re.search(r'Raw: "([^"]+)"', s)
                        if m:
                            cls = m.group(1)
                            if cls.startswith("."):
                                cls = pkg + cls
                            elif "." not in cls:
                                cls = f"{pkg}.{cls}"
                            result["components"].append(
                                {
                                    "class": cls,
                                    "type": "activity",
                                    "exported": True,
                                    "permissions": [],
                                }
                            )
                        in_activity = False
                    elif s.startswith("E: "):
                        in_activity = False
                if result["components"]:
                    result["package"] = pkg
                    self._log(
                        f"  aapt manifest: {len(result['components'])} components"
                    )
                    return result
            except Exception as e:
                self._log(f"  aapt failed: {e}", style="yellow")

        return result

    # ── Step 3: write manifest components ────────────────────────────────

    def _write_manifest_components(self, components: list[dict]) -> None:
        self._log(f"  Writing {len(components)} manifest components...")
        for comp in components:
            class_name = comp["class"]
            comp_node = ComponentNode(
                component_id=f"{self.app_id}::{self.obfuscation_technique}::{class_name}",
                app_id=self.app_id,
                class_name=class_name,
                component_type=comp["type"],
                exported=comp["exported"],
                permissions=comp.get("permissions", []),
                obfuscation_technique=self.obfuscation_technique,
                from_manifest=True,  # real runtime class name from manifest
            )
            self._db.write_component(comp_node)
            self._stats.components_written += 1

    # ── Step 4+5: parse Java and write Method nodes ───────────────────────

    def _parse_and_write_all(self, src_root: str) -> None:
        java_files = list(iter_java_files(src_root))
        self._log(f"  Parsing {len(java_files)} Java files...")

        method_batch: list[MethodNode] = []
        embed_batch: list[tuple[str, str]] = []  # (method_id, snippet)

        # Apply package filter — skip framework/library code if set
        if self.package_filter:
            pkg = self.package_filter.replace(".", os.sep)
            java_files = [f for f in java_files if pkg in f]
            self._log(
                f"  Package filter '{self.package_filter}': "
                f"{len(java_files)} files after filtering"
            )

        for java_file in java_files:
            self._stats.java_files_parsed += 1
            try:
                parser = JavaFileParser(java_file, self.app_id)
                parsed_classes = parser.parse()
            except Exception as e:
                self._stats.errors.append(f"Parse error {java_file}: {e}")
                continue

            for pc in parsed_classes:
                # Secondary filter: skip classes outside app package
                if self.package_filter and not pc.class_name.startswith(
                    self.package_filter
                ):
                    continue
                self._stats.classes_found += 1
                self._class_index[pc.class_name] = pc

                # Write jadx-decompiled class as component ONLY if no
                # manifest component with the same short name exists.
                # This prevents p003ui.MainActivity shadowing ui.MainActivity.
                comp_id = f"{self.app_id}::{pc.class_name}"
                if pc.component_type != "custom":
                    short = pc.class_name.split(".")[-1]
                    if short not in self._manifest_short_names:
                        comp_node = ComponentNode(
                            component_id=f"{comp_id}::{self.obfuscation_technique}",
                            app_id=self.app_id,
                            class_name=pc.class_name,
                            component_type=pc.component_type,
                            exported=False,
                            permissions=[],
                            obfuscation_technique=self.obfuscation_technique,
                            from_manifest=False,
                        )
                        self._db.write_component(comp_node)
                        self._stats.components_written += 1

                for pm in pc.methods:
                    method_node = MethodNode(
                        method_id=pm.method_id,
                        app_id=self.app_id,
                        class_name=pm.class_name,
                        method_name=pm.method_name,
                        descriptor=pm.descriptor,
                        is_entry_point=pm.is_entry_point,
                        is_sink=pm.is_sink,
                        sink_type=pm.sink_type,
                    )
                    method_batch.append(method_node)

                    if pm.is_sink:
                        self._stats.sinks_found += 1
                    if pm.is_entry_point:
                        self._stats.entry_points_found += 1

                    # Store pending calls for edge resolution
                    if pm.calls:
                        self._pending_calls[pm.method_id] = pm.calls

                    # Queue for embedding
                    if pm.source_snippet.strip():
                        embed_batch.append((pm.method_id, pm.source_snippet))

                    # Write in batches to avoid large transactions
                    if len(method_batch) >= self.batch_size:
                        self._flush_methods(method_batch)
                        method_batch.clear()

        # Flush remaining
        if method_batch:
            self._flush_methods(method_batch)

        # Embed function bodies into Chroma
        if self._vdb and embed_batch:
            self._embed_functions(embed_batch)

        self._log(
            f"  Methods: {self._stats.methods_written} | "
            f"Sinks: {self._stats.sinks_found} | "
            f"Entry points: {self._stats.entry_points_found}"
        )

    def _flush_methods(self, batch: list[MethodNode]) -> None:
        for node in batch:
            self._db.write_method(node)
            self._stats.methods_written += 1

    def _embed_functions(self, batch: list[tuple[str, str]]) -> None:
        total = len(batch)
        self._log(
            f"  Embedding {total} function bodies into Chroma "
            f"(batch size {self.embed_batch_size})..."
        )
        metadata_extra = {
            "obfuscated": self.obfuscated,
            "obfuscation_technique": self.obfuscation_technique,
        }
        # Send in large batches — single HTTP call per batch, ~100x faster
        for i in range(0, total, self.embed_batch_size):
            chunk = batch[i : i + self.embed_batch_size]
            try:
                stored = self._vdb.add_functions_batch(  # type: ignore
                    app_id=self.app_id,
                    items=chunk,
                    metadata_extra=metadata_extra,
                )
                self._stats.embeddings_stored += stored
                self._log(
                    f"    Embedded {min(i + self.embed_batch_size, total)}/{total}..."
                )
            except Exception as e:
                self._stats.errors.append(f"Embed batch error at {i}: {e}")

    # ── Step 6: write call edges ──────────────────────────────────────────

    def _write_call_edges(self) -> None:
        self._log("  Writing call graph edges...")
        total = 0
        from pipeline.static.sink_catalogue import classify_sink

        for caller_id, callees in self._pending_calls.items():
            for callee_raw in callees:
                # ── Resolve local calls to same-class method IDs ───────────
                if callee_raw.startswith("__local__::"):
                    mth_name = callee_raw.split("::")[1].rstrip("()")
                    caller_class = caller_id.split("::")[0]
                    resolved = self._resolve_local_call(caller_class, mth_name)
                    if resolved:
                        callee_id = resolved
                    else:
                        continue  # intra-class call target not found, skip
                else:
                    callee_id = callee_raw

                # ── Detect if callee is a known external sink ──────────────
                # e.g. "android.database.sqlite.SQLiteDatabase::rawQuery()"
                # These are never written as Method nodes from decompiled
                # source (they're in the Android framework), so we create
                # them on-the-fly as sink nodes so taint paths can traverse.
                callee_class = callee_id.split("::")[0]
                callee_method = callee_id.split("::")[-1].split("(")[0]
                sink_def = classify_sink(callee_class, callee_method)

                try:
                    self._db.write_call_edge(
                        caller_id=caller_id,
                        callee_id=callee_id,
                        callee_is_sink=sink_def is not None,
                        callee_sink_type=sink_def.sink_type if sink_def else "",
                        callee_app_id=self.app_id,
                    )
                    total += 1
                except Exception as e:
                    self._stats.errors.append(
                        f"Edge error {caller_id}→{callee_id}: {e}"
                    )

        self._stats.call_edges_written = total
        self._log(f"  Call edges written: {total}")

    def _resolve_local_call(self, class_name: str, method_name: str) -> str | None:
        """Try to find the method_id for a local call within the same class."""
        pc = self._class_index.get(class_name)
        if pc is None:
            return None
        for pm in pc.methods:  # type: ignore
            if pm.method_name == method_name:
                return pm.method_id
        return None

    # ── Logging ───────────────────────────────────────────────────────────

    def _log(self, msg: str, style: str = "") -> None:
        if HAS_RICH and console:
            if style:
                console.print(f"[{style}]{msg}[/{style}]")
            else:
                console.print(msg)
        else:
            print(msg)

    def _log_summary(self) -> None:
        s = self._stats
        self._log(
            "\n── Graph population complete ──────────────────", style="bold green"
        )
        self._log(f"  Duration:        {s.duration_s}s")
        self._log(f"  Java files:      {s.java_files_parsed}")
        self._log(f"  Classes:         {s.classes_found}")
        self._log(f"  Components:      {s.components_written}")
        self._log(f"  Methods:         {s.methods_written}")
        self._log(f"  Entry points:    {s.entry_points_found}")
        self._log(f"  Sinks:           {s.sinks_found}")
        self._log(f"  Call edges:      {s.call_edges_written}")
        self._log(f"  Embeddings:      {s.embeddings_stored}")
        if s.errors:
            self._log(
                f"  Errors:          {len(s.errors)} (check logs)", style="yellow"
            )


# ── CLI entry point ───────────────────────────────────────────────────────


def main() -> None:
    parser = argparse.ArgumentParser(
        description="Populate Neo4j call graph from an Android APK via jadx"
    )
    parser.add_argument("--apk", required=True, help="Path to APK file")
    parser.add_argument(
        "--app-id", required=True, help="App package ID, e.g. com.example.app"
    )
    parser.add_argument(
        "--obfuscated",
        default="false",
        help="Is this the obfuscated variant? (true/false)",
    )
    parser.add_argument(
        "--obfusc-technique",
        default="none",
        choices=["none", "rename", "string-encrypt", "control-flow", "packing"],
        help="Obfuscation technique applied",
    )
    parser.add_argument("--jadx", default="jadx", help="Path to jadx binary")
    parser.add_argument(
        "--work-dir",
        default=None,
        help="Temp directory for jadx output (default: system temp)",
    )
    parser.add_argument(
        "--no-embed",
        action="store_true",
        help="Skip Chroma embedding (faster, no semantic search)",
    )
    parser.add_argument(
        "--batch-size",
        type=int,
        default=50,
        help="Neo4j write batch size (default: 50)",
    )
    parser.add_argument(
        "--package-filter",
        default=None,
        help="Only process classes matching this prefix "
        "(default: app-id). Pass '' to process all classes.",
    )
    parser.add_argument(
        "--embed-batch-size",
        type=int,
        default=500,
        help="Functions per Chroma upsert batch (default: 500)",
    )
    args = parser.parse_args()

    obfuscated = args.obfuscated.lower() in ("true", "1", "yes")
    pkg_filter = args.package_filter  # None → defaults to app_id inside __init__

    populator = GraphPopulator(
        apk_path=args.apk,
        app_id=args.app_id,
        obfuscated=obfuscated,
        obfuscation_technique=args.obfusc_technique,
        jadx_path=args.jadx,
        work_dir=args.work_dir,
        embed_functions=not args.no_embed,
        batch_size=args.batch_size,
        package_filter=pkg_filter,
        embed_batch_size=args.embed_batch_size,
    )

    stats = populator.run()

    # Print JSON summary for CI/scripting use
    print("\nJSON summary:")
    print(
        json.dumps(
            {
                "app_id": stats.app_id,
                "methods": stats.methods_written,
                "call_edges": stats.call_edges_written,
                "components": stats.components_written,
                "sinks": stats.sinks_found,
                "entry_points": stats.entry_points_found,
                "embeddings": stats.embeddings_stored,
                "duration_s": stats.duration_s,
                "errors": len(stats.errors),
            },
            indent=2,
        )
    )

    sys.exit(0 if not stats.errors else 1)


if __name__ == "__main__":
    main()
