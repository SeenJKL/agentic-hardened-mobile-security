# pipeline/static/sink_catalogue.py
# Catalogue of known Android sink methods and entry points used by the
# graph populator to label Method nodes in Neo4j.
#
# Each sink entry maps a (class_prefix, method_name) pattern to a
# (sink_type, cwe_id, severity) tuple.  The populator checks every
# extracted method against this catalogue at write time.

from __future__ import annotations
from dataclasses import dataclass


@dataclass
class SinkDef:
    sink_type: str  # crypto | network | file | ipc | log | db | prefs
    cwe_id: str  # primary CWE for this sink category
    severity: str  # CRITICAL | HIGH | MEDIUM | LOW


# ── Sink catalogue ────────────────────────────────────────────────────────
# Key: (class_substring, method_name)  — both lowercased for matching.
# Value: SinkDef

SINK_CATALOGUE: dict[tuple[str, str], SinkDef] = {
    # Crypto sinks
    ("secretkeyspec", "secretkeyspec"): SinkDef("crypto", "CWE-327", "HIGH"),
    ("cipher", "getinstance"): SinkDef("crypto", "CWE-327", "HIGH"),
    ("cipher", "init"): SinkDef("crypto", "CWE-327", "HIGH"),
    ("cipher", "dofinal"): SinkDef("crypto", "CWE-327", "MEDIUM"),
    ("messagedigest", "getinstance"): SinkDef("crypto", "CWE-327", "HIGH"),
    ("mac", "getinstance"): SinkDef("crypto", "CWE-327", "HIGH"),
    ("random", "setseed"): SinkDef("crypto", "CWE-338", "HIGH"),
    ("securerandom", "setseed"): SinkDef("crypto", "CWE-338", "HIGH"),
    ("pbkdf2withhmacsha", "secretkeyfactory"): SinkDef("crypto", "CWE-916", "MEDIUM"),
    # Network sinks
    ("httpurlconnection", "openconnection"): SinkDef("network", "CWE-295", "HIGH"),
    ("httpurlconnection", "connect"): SinkDef("network", "CWE-295", "HIGH"),
    ("httpsurlconnection", "setdefaulthostnameverifier"): SinkDef(
        "network", "CWE-295", "CRITICAL"
    ),
    ("httpsurlconnection", "setsslsocketfactory"): SinkDef(
        "network", "CWE-295", "CRITICAL"
    ),
    ("trustmanager", "checkservertrusted"): SinkDef("network", "CWE-295", "CRITICAL"),
    ("x509trustmanager", "checkservertrusted"): SinkDef(
        "network", "CWE-295", "CRITICAL"
    ),
    ("hostnameverifier", "verify"): SinkDef("network", "CWE-295", "CRITICAL"),
    ("okhttp", "newcall"): SinkDef("network", "CWE-295", "MEDIUM"),
    ("retrofit", "create"): SinkDef("network", "CWE-295", "MEDIUM"),
    ("volley", "add"): SinkDef("network", "CWE-295", "MEDIUM"),
    ("urlconnection", "getinputstream"): SinkDef("network", "CWE-295", "MEDIUM"),
    # File / storage sinks
    ("fileoutputstream", "write"): SinkDef("file", "CWE-312", "MEDIUM"),
    ("fileoutputstream", "fileoutputstream"): SinkDef("file", "CWE-312", "MEDIUM"),
    ("fileinputstream", "read"): SinkDef("file", "CWE-312", "LOW"),
    ("randomaccessfile", "write"): SinkDef("file", "CWE-312", "MEDIUM"),
    ("openfileoutput", "openfileoutput"): SinkDef("file", "CWE-312", "MEDIUM"),
    ("openfileinput", "openfileinput"): SinkDef("file", "CWE-312", "LOW"),
    # Shared preferences (often stores credentials/tokens)
    ("sharedpreferences", "edit"): SinkDef("prefs", "CWE-312", "MEDIUM"),
    ("sharedpreferences", "putstring"): SinkDef("prefs", "CWE-312", "MEDIUM"),
    ("sharedpreferences", "putint"): SinkDef("prefs", "CWE-312", "LOW"),
    ("editor", "putstring"): SinkDef("prefs", "CWE-312", "MEDIUM"),
    ("editor", "commit"): SinkDef("prefs", "CWE-312", "LOW"),
    ("editor", "apply"): SinkDef("prefs", "CWE-312", "LOW"),
    # SQLite database
    ("sqlitedatabase", "execsql"): SinkDef("db", "CWE-89", "CRITICAL"),
    ("sqlitedatabase", "rawquery"): SinkDef("db", "CWE-89", "CRITICAL"),
    ("sqlitedatabase", "query"): SinkDef("db", "CWE-89", "HIGH"),
    ("sqlitedatabase", "insert"): SinkDef("db", "CWE-89", "MEDIUM"),
    ("sqlitedatabase", "update"): SinkDef("db", "CWE-89", "HIGH"),
    ("sqlitedatabase", "delete"): SinkDef("db", "CWE-89", "MEDIUM"),
    ("contentresolver", "query"): SinkDef("db", "CWE-89", "HIGH"),
    # Log sinks (sensitive data leakage)
    ("log", "d"): SinkDef("log", "CWE-532", "MEDIUM"),
    ("log", "e"): SinkDef("log", "CWE-532", "MEDIUM"),
    ("log", "i"): SinkDef("log", "CWE-532", "MEDIUM"),
    ("log", "v"): SinkDef("log", "CWE-532", "LOW"),
    ("log", "w"): SinkDef("log", "CWE-532", "LOW"),
    ("log", "wtf"): SinkDef("log", "CWE-532", "MEDIUM"),
    ("system.out", "println"): SinkDef("log", "CWE-532", "MEDIUM"),
    ("system.err", "println"): SinkDef("log", "CWE-532", "MEDIUM"),
    ("printstream", "print"): SinkDef("log", "CWE-532", "LOW"),
    # IPC / intent sinks
    ("intent", "putextra"): SinkDef("ipc", "CWE-749", "MEDIUM"),
    ("intent", "setdata"): SinkDef("ipc", "CWE-749", "MEDIUM"),
    ("context", "startactivity"): SinkDef("ipc", "CWE-749", "LOW"),
    ("context", "sendbroadcast"): SinkDef("ipc", "CWE-749", "MEDIUM"),
    ("context", "startservice"): SinkDef("ipc", "CWE-749", "LOW"),
    ("pendingintent", "getactivity"): SinkDef("ipc", "CWE-749", "MEDIUM"),
    # WebView JS bridge
    ("webview", "loadurl"): SinkDef("ipc", "CWE-94", "HIGH"),
    ("webview", "loaddata"): SinkDef("ipc", "CWE-94", "HIGH"),
    ("webview", "evaluatejavascript"): SinkDef("ipc", "CWE-94", "HIGH"),
    ("webview", "addjavascriptinterface"): SinkDef("ipc", "CWE-749", "CRITICAL"),
    ("webviewclient", "shouldoverrideurlloading"): SinkDef("ipc", "CWE-94", "HIGH"),
    ("websettings", "setjavascriptenabled"): SinkDef("ipc", "CWE-94", "MEDIUM"),
}

# ── Entry-point patterns ──────────────────────────────────────────────────
# Android lifecycle methods and IPC handlers that receive external input.
# These become isEntryPoint=True nodes in the graph.

ENTRY_POINT_METHODS: set[str] = {
    # Activity lifecycle
    "oncreate",
    "onstart",
    "onresume",
    "onrestart",
    "onpause",
    "onstop",
    "ondestroy",
    # Intent handling
    "onnewintent",
    "onactivityresult",
    # Service lifecycle
    "onstartcommand",
    "onbind",
    "onunbind",
    # BroadcastReceiver
    "onreceive",
    # ContentProvider
    "query",
    "insert",
    "update",
    "delete",
    "call",
    # Fragment
    "oncreateview",
    "onviewcreated",
    "onattach",
    # Click / UI handlers
    "onclick",
    "ontouch",
    "onkey",
    "onmenuitemselected",
    # WebView JS interface (any @JavascriptInterface method is an entry point)
    # — detected by annotation, handled separately
    # Deeplink / URL handling
    "onbrowse",
    "handledeeplink",
    "handleurl",
}

# ── Android component class patterns ─────────────────────────────────────
# Used to classify Component node type from the class hierarchy.

COMPONENT_PATTERNS: list[tuple[str, str]] = [
    # (superclass_substring, component_type)
    ("activity", "activity"),
    ("fragmentactivity", "activity"),
    ("appcompatactivity", "activity"),
    ("service", "service"),
    ("intentservice", "service"),
    ("jobintentservice", "service"),
    ("broadcastreceiver", "receiver"),
    ("contentprovider", "provider"),
    ("fragment", "fragment"),
    ("dialogfragment", "fragment"),
    ("bottomsheetdialog", "fragment"),
    ("application", "application"),
]


def classify_sink(class_name: str, method_name: str) -> SinkDef | None:
    """
    Check if a (class_name, method_name) pair matches any known sink.
    Returns the matching SinkDef or None.

    Matching is substring-based on lowercased names so it catches both
    fully-qualified names (android.util.Log) and short names (Log).
    """
    cls_lower = class_name.lower()
    mth_lower = method_name.lower()

    for (cls_pat, mth_pat), sink_def in SINK_CATALOGUE.items():
        if cls_pat in cls_lower and mth_pat == mth_lower:
            return sink_def
    return None


def is_entry_point(method_name: str, annotations: list[str] | None = None) -> bool:
    """Return True if this method name is a known Android entry point."""
    if method_name.lower() in ENTRY_POINT_METHODS:
        return True
    # @JavascriptInterface annotation makes any method an entry point
    if annotations and any("javascriptinterface" in a.lower() for a in annotations):
        return True
    return False


def classify_component(superclasses: list[str]) -> str:
    """
    Given a list of superclass names, return the Android component type.
    Falls back to 'custom' if no pattern matches.
    """
    for superclass in superclasses:
        sc_lower = superclass.lower()
        for pattern, comp_type in COMPONENT_PATTERNS:
            if pattern in sc_lower:
                return comp_type
    return "custom"
