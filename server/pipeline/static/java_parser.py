# pipeline/static/java_parser.py
# Parses jadx-decompiled Java source files to extract:
#   - Class names and superclass hierarchy
#   - Method signatures and descriptors
#   - Method-to-method call edges
#   - Annotations (@JavascriptInterface, @Override, etc.)
#   - Exported component hints from class hierarchy
#
# Sink detection strategy (v2):
#   Sinks are detected by scanning the METHOD BODY for calls to known sink
#   APIs, NOT by checking if the method declaration itself is a sink.
#   This correctly handles both direct calls (Log.d(...)) and calls via
#   local variables (SQLiteDatabase db = ...; db.rawQuery(...)).

from __future__ import annotations

import re
import os
from dataclasses import dataclass, field
from pathlib import Path
from typing import Iterator

from pipeline.static.sink_catalogue import (
    classify_sink,
    is_entry_point,
    classify_component,
    SINK_CATALOGUE,
)


# ── Output data classes ───────────────────────────────────────────────────


@dataclass
class ParsedClass:
    class_name: str
    superclass: str
    interfaces: list[str]
    component_type: str
    source_file: str
    methods: list["ParsedMethod"] = field(default_factory=list)


@dataclass
class ParsedMethod:
    method_id: str
    class_name: str
    method_name: str
    descriptor: str
    is_entry_point: bool
    is_sink: bool  # True if this method CALLS a known sink API
    sink_type: str  # type of sink called, or ""
    sink_cwe: str
    sink_severity: str
    annotations: list[str]
    calls: list[str]  # resolved sink call method_ids
    source_snippet: str


# ── Regex patterns ────────────────────────────────────────────────────────

_RE_CLASS = re.compile(
    r"(?:public\s+|private\s+|protected\s+|abstract\s+|final\s+)*"
    r"(?:class|interface|enum)\s+"
    r"([\w$]+)"
    r"(?:\s+extends\s+([\w$.]+))?"
    r"(?:\s+implements\s+([\w$.,\s]+?))?"
    r"\s*\{",
    re.MULTILINE,
)

_RE_METHOD = re.compile(
    r"(?:public\s+|private\s+|protected\s+|static\s+|final\s+|"
    r"synchronized\s+|native\s+|abstract\s+|"
    r"@[\w.]+\s+)*"
    r"(?:[\w$<>\[\],.\s]+?)\s+"
    r"([\w$]+)\s*"  # method name — group 1
    r"\(([^)]*)\)\s*"  # params      — group 2
    r"(?:throws\s+[\w$.,\s]+)?\s*"
    r"\{",
    re.MULTILINE,
)

_RE_ANNOTATION = re.compile(r"@([\w.]+)(?:\([^)]*\))?")
_RE_PACKAGE = re.compile(r"^\s*package\s+([\w.]+)\s*;", re.MULTILINE)
_RE_IMPORT = re.compile(r"^\s*import\s+(?:static\s+)?([\w.*]+)\s*;", re.MULTILINE)

# Matches:  SomeClass.method(  or  someVar.method(
_RE_DOTCALL = re.compile(r"\b([\w$]+)\s*\.\s*([\w$]+)\s*\(")

# Matches local variable type declarations:  TypeName varName = ...
# e.g.  SQLiteDatabase db = ...   or   Cipher cipher = ...
_RE_VAR_DECL = re.compile(
    r"\b([\w$.]+)\s+([\w$]+)\s*(?:=|;)",
    re.MULTILINE,
)


# ── Parser ────────────────────────────────────────────────────────────────


class JavaFileParser:

    def __init__(self, file_path: str, app_id: str):
        self.file_path = file_path
        self.app_id = app_id
        self._source = Path(file_path).read_text(encoding="utf-8", errors="replace")
        self._package = self._extract_package()
        self._imports = self._extract_imports()

    def _extract_package(self) -> str:
        m = _RE_PACKAGE.search(self._source)
        return m.group(1) if m else ""

    def _extract_imports(self) -> dict[str, str]:
        """Return {simple_name: fully_qualified} from import statements."""
        imports: dict[str, str] = {}
        for m in _RE_IMPORT.finditer(self._source):
            fqn = m.group(1)
            simple = fqn.split(".")[-1]
            if simple != "*":
                imports[simple] = fqn
        return imports

    def _resolve(self, simple: str) -> str:
        """Resolve a simple name to FQN using imports, then package fallback."""
        if "." in simple:
            return simple
        if simple in self._imports:
            return self._imports[simple]
        if self._package:
            return f"{self._package}.{simple}"
        return simple

    def _extract_annotations(self, text: str) -> list[str]:
        lines = text.split("\n")[-6:]
        anns = []
        for line in lines:
            for m in _RE_ANNOTATION.finditer(line):
                anns.append(f"@{m.group(1)}")
        return anns

    def _extract_method_body(self, source: str, start: int) -> str:
        """Return the text between the matching { } starting at `start`."""
        depth = 0
        i = start
        body_start = -1
        while i < len(source):
            c = source[i]
            if c == "{":
                if depth == 0:
                    body_start = i + 1
                depth += 1
            elif c == "}":
                depth -= 1
                if depth == 0:
                    return source[body_start:i] if body_start != -1 else ""
            i += 1
        return source[body_start:] if body_start != -1 else ""

    def _build_var_type_map(self, body: str) -> dict[str, str]:
        """
        Scan a method body for local variable type declarations and return
        {var_name: resolved_fqn}.  E.g.:
            SQLiteDatabase db = ...  →  {"db": "android.database.sqlite.SQLiteDatabase"}
            Cipher cipher = ...      →  {"cipher": "javax.crypto.Cipher"}
        """
        var_types: dict[str, str] = {}
        for m in _RE_VAR_DECL.finditer(body):
            type_name = m.group(1)
            var_name = m.group(2)
            # Skip Java keywords that look like type names
            if type_name in (
                "return",
                "new",
                "throw",
                "if",
                "else",
                "for",
                "while",
                "do",
                "try",
                "catch",
                "final",
                "static",
                "private",
                "public",
                "protected",
                "true",
                "false",
                "null",
                "this",
                "super",
                "instanceof",
            ):
                continue
            if var_name and type_name:
                var_types[var_name] = self._resolve(type_name)
        return var_types

    def _scan_body_for_sinks(self, body: str) -> tuple[bool, str, str, str, list[str]]:
        """
        Scan a method body for calls to known sink APIs.

        Strategy:
          1. Build a local variable → type map from declarations in the body.
          2. For every  receiver.method(  call:
             - If receiver is an imported/known class  → resolve directly.
             - If receiver is a local variable        → look up its type.
             - Either way, run classify_sink() on the resolved class + method.
          3. Return the WORST (highest-severity) sink found, plus all
             sink call method_ids for the calls list.

        Returns:
            (is_sink, sink_type, cwe_id, severity, sink_call_ids)
        """
        SEVERITY_ORDER = {"CRITICAL": 4, "HIGH": 3, "MEDIUM": 2, "LOW": 1, "": 0}

        var_types = self._build_var_type_map(body)

        worst_sink = None
        sink_calls: list[str] = []

        for m in _RE_DOTCALL.finditer(body):
            receiver = m.group(1)
            method = m.group(2)

            # Resolve receiver to a class FQN
            if receiver[0].isupper():
                # Starts with uppercase → treat as class name
                cls_fqn = self._resolve(receiver)
            elif receiver in var_types:
                # Known local variable → use its declared type
                cls_fqn = var_types[receiver]
            else:
                # Unknown local variable → try resolving as class anyway
                cls_fqn = self._resolve(receiver)

            sink_def = classify_sink(cls_fqn, method)
            if sink_def:
                call_id = f"{cls_fqn}::{method}()"
                sink_calls.append(call_id)

                if worst_sink is None or SEVERITY_ORDER.get(
                    sink_def.severity, 0
                ) > SEVERITY_ORDER.get(worst_sink.severity, 0):
                    worst_sink = sink_def

        if worst_sink:
            return (
                True,
                worst_sink.sink_type,
                worst_sink.cwe_id,
                worst_sink.severity,
                sink_calls,
            )
        return (False, "", "", "", sink_calls)

    def _extract_local_calls(self, body: str) -> list[str]:
        """
        Extract intra-class method calls (bare method(...) without a receiver).
        Returns list of  __local__::{method_name}()  strings.
        """
        _KEYWORDS = frozenset(
            {
                "if",
                "while",
                "for",
                "switch",
                "return",
                "new",
                "throw",
                "catch",
                "super",
                "this",
                "else",
                "do",
                "try",
                "finally",
                "assert",
                "synchronized",
                "instanceof",
                "case",
                "default",
            }
        )
        # Bare calls: word( not preceded by a dot
        local_calls: set[str] = set()
        for m in re.finditer(r"(?<!\.)(?<!\w)\b([\w$]+)\s*\(", body):
            name = m.group(1)
            if name not in _KEYWORDS and not name[0].isupper():
                local_calls.add(f"__local__::{name}()")
        return list(local_calls)

    def parse(self) -> list[ParsedClass]:
        parsed_classes: list[ParsedClass] = []

        for cls_match in _RE_CLASS.finditer(self._source):
            simple_name = cls_match.group(1)
            superclass_simple = cls_match.group(2) or ""
            interfaces_raw = cls_match.group(3) or ""

            class_fqn = self._resolve(simple_name)
            superclass_fqn = (
                self._resolve(superclass_simple) if superclass_simple else ""
            )
            interfaces = [
                self._resolve(i.strip()) for i in interfaces_raw.split(",") if i.strip()
            ]

            comp_type = classify_component([superclass_fqn] + interfaces)

            parsed_class = ParsedClass(
                class_name=class_fqn,
                superclass=superclass_fqn,
                interfaces=interfaces,
                component_type=comp_type,
                source_file=os.path.relpath(self.file_path),
                methods=[],
            )

            cls_body_start = cls_match.end()
            cls_body = self._extract_method_body(self._source, cls_body_start - 1)

            for mth_match in _RE_METHOD.finditer(cls_body):
                method_name = mth_match.group(1)
                params_raw = mth_match.group(2) or ""

                if method_name in (
                    "if",
                    "else",
                    "while",
                    "for",
                    "switch",
                    "try",
                    "catch",
                    "finally",
                    "do",
                ):
                    continue

                params = [
                    p.strip().split()[-1] for p in params_raw.split(",") if p.strip()
                ]
                descriptor = f"({'|'.join(params) if params else ''})"
                method_id = f"{class_fqn}::{method_name}{descriptor}"

                text_before = cls_body[: mth_match.start()]
                annotations = self._extract_annotations(text_before)
                entry = is_entry_point(method_name, annotations)

                # Extract body
                body_abs = cls_body_start - 1 + mth_match.end() - 1
                body = self._extract_method_body(self._source, body_abs)
                snippet = body[:500] if body else ""

                # ── Sink detection: scan the body, not the declaration ──
                is_snk, sink_type, sink_cwe, sink_sev, sink_calls = (
                    self._scan_body_for_sinks(body)
                )

                # ── Collect all call edges ──────────────────────────────
                local_calls = self._extract_local_calls(body)
                all_calls = list(set(sink_calls + local_calls))

                parsed_class.methods.append(
                    ParsedMethod(
                        method_id=method_id,
                        class_name=class_fqn,
                        method_name=method_name,
                        descriptor=descriptor,
                        is_entry_point=entry,
                        is_sink=is_snk,
                        sink_type=sink_type,
                        sink_cwe=sink_cwe,
                        sink_severity=sink_sev,
                        annotations=annotations,
                        calls=all_calls,
                        source_snippet=snippet,
                    )
                )

            parsed_classes.append(parsed_class)

        return parsed_classes


def iter_java_files(root_dir: str) -> Iterator[str]:
    """Yield all .java file paths under root_dir, skipping generated files."""
    skip = {"R.java", "BuildConfig.java", "Manifest.java"}
    for dirpath, _, filenames in os.walk(root_dir):
        for fname in filenames:
            if fname.endswith(".java") and fname not in skip:
                yield os.path.join(dirpath, fname)
