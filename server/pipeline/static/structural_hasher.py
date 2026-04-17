#!/usr/bin/env python3
# pipeline/static/structural_hasher.py
#
# Structural hash mapping between original and obfuscated APK variants.
#
# Problem:
#   ClassRename changes class names:
#     jakhar.aseem.diva.SQLInjectionActivity → pbb962086.p5ca1327c.p5de75165
#   VulnerabilityContext is built from original names, but dynamic analysis
#   needs renamed class names for Java.choose() injection.
#
# Solution:
#   Compute a structural fingerprint for each class based on:
#     - Number of methods
#     - Number of fields
#     - Field types (SQLiteDatabase, SharedPreferences, etc.)
#     - Method signatures (parameter types, return types)
#     - Superclass name
#     - String literals in the class
#   Classes with matching fingerprints are the same class under different names.
#
# Usage:
#   from pipeline.static.structural_hasher import StructuralHasher
#   mapper = StructuralHasher()
#   mapping = mapper.map(original_jadx_dir, renamed_jadx_dir)
#   # mapping = {"SQLInjectionActivity": "p5de75165", ...}

from __future__ import annotations

import hashlib
import json
import os
import re
from dataclasses import dataclass, field
from pathlib import Path
from typing import Optional


@dataclass
class ClassFingerprint:
    """Structural fingerprint of a Java/decompiled class."""

    class_name: str
    short_name: str
    superclass: str = ""
    method_count: int = 0
    field_count: int = 0
    field_types: list[str] = field(default_factory=list)  # sorted type names
    method_sigs: list[str] = field(default_factory=list)  # sorted param types
    string_literals: list[str] = field(default_factory=list)  # sorted strings
    sink_types: list[str] = field(default_factory=list)  # SQLiteDatabase etc.

    # Computed hash — identity of class structure
    struct_hash: str = ""

    # Weighted score fields for fuzzy matching
    sink_hash: str = ""  # hash of sink field types only
    string_hash: str = ""  # hash of string literals only
    method_hash: str = ""  # hash of method signatures only

    def compute_hashes(self) -> None:
        """Compute all structural hashes."""
        # Full structural hash
        full = (
            f"super:{self.superclass}|"
            f"methods:{self.method_count}|"
            f"fields:{self.field_count}|"
            f"ftypes:{','.join(sorted(self.field_types))}|"
            f"sigs:{','.join(sorted(self.method_sigs))}|"
            f"strings:{','.join(sorted(self.string_literals[:10]))}"
        )
        self.struct_hash = hashlib.md5(full.encode()).hexdigest()

        # Sink-only hash (most reliable for vulnerability mapping)
        sink = f"sinks:{','.join(sorted(self.sink_types))}"
        self.sink_hash = (
            hashlib.md5(sink.encode()).hexdigest() if self.sink_types else ""
        )

        # String hash
        strs = f"strings:{','.join(sorted(self.string_literals[:5]))}"
        self.string_hash = (
            hashlib.md5(strs.encode()).hexdigest() if self.string_literals else ""
        )

        # Method signature hash
        sigs = f"sigs:{','.join(sorted(self.method_sigs))}"
        self.method_hash = (
            hashlib.md5(sigs.encode()).hexdigest() if self.method_sigs else ""
        )


# Sink type keywords to detect in field types
SINK_KEYWORDS = {
    "SQLiteDatabase": "db",
    "SharedPreferences": "prefs",
    "FileOutputStream": "file",
    "FileWriter": "file",
    "OkHttpClient": "http",
    "HttpURLConnection": "http",
    "Cipher": "crypto",
    "MessageDigest": "crypto",
    "SecretKey": "crypto",
    "Cursor": "db",
    "ContentResolver": "content",
    "ClipboardManager": "clipboard",
}

# Strings that are semantically meaningful for matching
MEANINGFUL_STRINGS = re.compile(
    r"(Enter|Password|Credit|SQL|user|admin|login|key|secret|"
    r"http|https|token|credential|pin\\b|card)",
    re.IGNORECASE,
)


class JavaFileParser:
    """
    Lightweight parser for jadx-decompiled .java files.
    Extracts structural information without full AST parsing.
    """

    # Regex patterns
    CLASS_RE = re.compile(
        r"(?:public\s+)?(?:class|interface|enum)\s+(\w+)" r"(?:\s+extends\s+(\w+))?"
    )
    FIELD_RE = re.compile(
        r"(?:private|protected|public)\s+"
        r"(?:static\s+)?(?:final\s+)?"
        r"([\w.<>[\],\s]+?)\s+\w+\s*;"
    )
    METHOD_RE = re.compile(
        r"(?:public|private|protected)\s+"
        r"(?:static\s+)?(?:final\s+)?"
        r"[\w<>\[\]]+\s+\w+\s*\(([^)]*)\)"
    )
    STRING_RE = re.compile(r'"([^"]{3,60})"')

    def parse(self, java_path: str) -> ClassFingerprint | None:
        """Parse a .java file and return its structural fingerprint."""
        try:
            src = Path(java_path).read_text(errors="replace")
        except Exception:
            return None

        # Find class declaration
        cls_match = self.CLASS_RE.search(src)
        if not cls_match:
            return None

        class_name = cls_match.group(1)
        superclass = cls_match.group(2) or ""

        fp = ClassFingerprint(
            class_name=class_name,
            short_name=class_name,
            superclass=superclass,
        )

        # Fields
        field_types = []
        sink_types = []
        for m in self.FIELD_RE.finditer(src):
            type_str = m.group(1).strip()
            # Extract base type (remove generics)
            base = re.sub(r"<[^>]+>", "", type_str).strip()
            base = base.split(".")[-1].split(" ")[-1]
            if base and len(base) > 1:
                field_types.append(base)
            # Check for sink types
            for kw in SINK_KEYWORDS:
                if kw in type_str:
                    sink_types.append(SINK_KEYWORDS[kw])

        fp.field_types = sorted(set(field_types))
        fp.field_count = len(field_types)
        fp.sink_types = sorted(set(sink_types))

        # Methods
        method_sigs = []
        for m in self.METHOD_RE.finditer(src):
            params = m.group(1).strip()
            if params:
                # Extract parameter types only
                param_types = []
                for p in params.split(","):
                    p = p.strip()
                    if p:
                        base = p.split()[-2] if len(p.split()) >= 2 else p.split()[0]
                        base = re.sub(r"<[^>]+>", "", base).strip()
                        param_types.append(base)
                method_sigs.append(",".join(sorted(param_types)))
        fp.method_sigs = sorted(set(method_sigs))
        fp.method_count = len(method_sigs)

        # String literals
        strings = []
        for m in self.STRING_RE.finditer(src):
            s = m.group(1).strip()
            if MEANINGFUL_STRINGS.search(s):
                strings.append(s[:50])
        fp.string_literals = sorted(set(strings))[:15]

        fp.compute_hashes()
        return fp


class StructuralHasher:
    """
    Maps original class names to obfuscated class names using structural
    fingerprinting of jadx-decompiled Java source files.
    """

    def __init__(self):
        self._parser = JavaFileParser()

    def fingerprint_dir(
        self, jadx_dir: str, package_filter: str = ""
    ) -> dict[str, ClassFingerprint]:
        """
        Compute structural fingerprints for all .java files in a jadx output dir.
        Returns: {short_class_name: ClassFingerprint}
        """
        fps: dict[str, ClassFingerprint] = {}
        root = Path(jadx_dir)

        for java_file in root.rglob("*.java"):
            # Filter by package if specified
            if package_filter:
                rel = str(java_file.relative_to(root))
                if package_filter.replace(".", "/") not in rel:
                    continue

            fp = self._parser.parse(str(java_file))
            if fp:
                fps[fp.short_name] = fp

        return fps

    def map_classes(
        self,
        original_fps: dict[str, ClassFingerprint],
        obfuscated_fps: dict[str, ClassFingerprint],
        min_confidence: float = 0.5,
    ) -> dict[str, str]:
        """
        Map original class names → obfuscated class names.

        Matching strategy (in priority order):
        1. Exact structural hash match (100% confidence)
        2. Sink type + method count match (high confidence)
        3. String literals match (medium confidence)
        4. Method signatures + field count (lower confidence)

        Returns: {original_short_name: obfuscated_short_name}
        """
        mapping: dict[str, str] = {}
        confidence: dict[str, float] = {}
        used_obfuscated: set[str] = set()

        # Build lookup indices for obfuscated classes
        by_struct: dict[str, str] = {}  # struct_hash → short_name
        by_sink: dict[str, list[str]] = {}  # sink_hash → [short_names]
        by_string: dict[str, list[str]] = {}  # string_hash → [short_names]
        by_method: dict[str, list[str]] = {}  # method_hash → [short_names]

        for name, fp in obfuscated_fps.items():
            if fp.struct_hash:
                by_struct[fp.struct_hash] = name
            if fp.sink_hash:
                by_sink.setdefault(fp.sink_hash, []).append(name)
            if fp.string_hash:
                by_string.setdefault(fp.string_hash, []).append(name)
            if fp.method_hash:
                by_method.setdefault(fp.method_hash, []).append(name)

        for orig_name, orig_fp in original_fps.items():
            best_match: Optional[str] = None
            best_score: float = 0.0

            # Level 1: Exact structural hash
            if orig_fp.struct_hash in by_struct:
                candidate = by_struct[orig_fp.struct_hash]
                if candidate not in used_obfuscated:
                    best_match = candidate
                    best_score = 1.0

            # Level 2: Sink type match + method count proximity
            if best_score < 1.0 and orig_fp.sink_hash:
                for candidate in by_sink.get(orig_fp.sink_hash, []):
                    if candidate in used_obfuscated:
                        continue
                    obs_fp = obfuscated_fps[candidate]
                    score = 0.7
                    # Boost if method count is close
                    if abs(orig_fp.method_count - obs_fp.method_count) <= 2:
                        score += 0.15
                    if abs(orig_fp.field_count - obs_fp.field_count) <= 1:
                        score += 0.1
                    if score > best_score:
                        best_match = candidate
                        best_score = score

            # Level 3: String literals match
            if best_score < 0.7 and orig_fp.string_hash:
                for candidate in by_string.get(orig_fp.string_hash, []):
                    if candidate in used_obfuscated:
                        continue
                    if 0.6 > best_score:
                        best_match = candidate
                        best_score = 0.6

            # Level 4: Method signatures
            if best_score < 0.6 and orig_fp.method_hash:
                for candidate in by_method.get(orig_fp.method_hash, []):
                    if candidate in used_obfuscated:
                        continue
                    obs_fp = obfuscated_fps[candidate]
                    score = 0.5
                    if orig_fp.field_count == obs_fp.field_count:
                        score += 0.05
                    if score > best_score:
                        best_match = candidate
                        best_score = score

            if best_match and best_score >= min_confidence:
                mapping[orig_name] = best_match
                confidence[orig_name] = round(best_score, 2)
                used_obfuscated.add(best_match)

        return mapping

    def map_apk_variants(
        self,
        original_jadx_dir: str,
        obfuscated_jadx_dir: str,
        original_package: str = "jakhar.aseem.diva",
        min_confidence: float = 0.5,
    ) -> dict[str, dict]:
        """
        Full pipeline: fingerprint both dirs, map classes.

        Returns rich mapping dict:
        {
          "SQLInjectionActivity": {
            "obfuscated": "p5de75165",
            "confidence": 0.85,
            "sink_types": ["db"],
            "method_count": 3,
          },
          ...
        }
        """
        print(f"  Fingerprinting original: {original_jadx_dir}")
        orig_fps = self.fingerprint_dir(original_jadx_dir, original_package)
        print(f"    {len(orig_fps)} classes")

        print(f"  Fingerprinting obfuscated: {obfuscated_jadx_dir}")
        obs_fps = self.fingerprint_dir(obfuscated_jadx_dir)
        print(f"    {len(obs_fps)} classes")

        mapping = self.map_classes(orig_fps, obs_fps, min_confidence)

        # Build rich result
        result: dict[str, dict] = {}
        for orig, obs in mapping.items():
            orig_fp = orig_fps.get(orig)
            obs_fp = obs_fps.get(obs)
            result[orig] = {
                "obfuscated": obs,
                "original_full": f"{original_package}.{orig}",
                "sink_types": orig_fp.sink_types if orig_fp else [],
                "method_count": orig_fp.method_count if orig_fp else 0,
                "field_count": orig_fp.field_count if orig_fp else 0,
                "string_hints": orig_fp.string_literals[:3] if orig_fp else [],
                "struct_hash": orig_fp.struct_hash if orig_fp else "",
            }

        return result


def save_mapping(mapping: dict, output_path: str) -> None:
    Path(output_path).parent.mkdir(parents=True, exist_ok=True)
    Path(output_path).write_text(json.dumps(mapping, indent=2))


def load_mapping(path: str) -> dict:
    return json.loads(Path(path).read_text())


if __name__ == "__main__":
    import argparse

    parser = argparse.ArgumentParser(
        description="Structural hash mapping between original and obfuscated APK"
    )
    parser.add_argument(
        "--original", required=True, help="jadx output dir of original APK"
    )
    parser.add_argument(
        "--obfuscated", required=True, help="jadx output dir of obfuscated APK"
    )
    parser.add_argument(
        "--package", default="jakhar.aseem.diva", help="Original package name filter"
    )
    parser.add_argument("--output", default="reports/class_mapping.json")
    parser.add_argument("--min-confidence", type=float, default=0.5)
    args = parser.parse_args()

    hasher = StructuralHasher()
    mapping = hasher.map_apk_variants(
        args.original, args.obfuscated, args.package, args.min_confidence
    )

    save_mapping(mapping, args.output)

    print(f"\nMapped {len(mapping)} classes → {args.output}")
    for orig, info in sorted(mapping.items()):
        sinks = ",".join(info["sink_types"]) or "-"
        print(f"  {orig:40s} → {info['obfuscated']:12s} " f"(sinks:{sinks})")
