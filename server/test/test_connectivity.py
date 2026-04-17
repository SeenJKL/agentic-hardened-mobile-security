#!/usr/bin/env python3
# test_connectivity.py
# Verifies: VulnLab server + Neo4j + Android emulator
# Run: source .venv/bin/activate && python test_connectivity.py

import json, time, warnings, socket
import requests

urllib3_imported = False
try:
    import urllib3

    urllib3.disable_warnings(urllib3.exceptions.InsecureRequestWarning)
    urllib3_imported = True
except ImportError:
    pass

SERVER_URL = "https://10.0.2.2:8443"  # from emulator
SERVER_URL_LOCAL = "https://localhost:8443"  # from Mac
NEO4J_URL = "http://localhost:7474"
NEO4J_AUTH = ("neo4j", "vulnlab123")

PASS = "✓"
FAIL = "✗"
results = []


def check(name, ok, detail=""):
    status = PASS if ok else FAIL
    msg = f"  {status}  {name}"
    if detail:
        msg += f"  — {detail}"
    print(msg)
    results.append((name, ok))
    return ok


def section(title):
    print(f"\n{'─'*50}\n  {title}\n{'─'*50}")


# ── 1. Service health ─────────────────────────────────────────────────────
section("1. Service health")

try:
    r = requests.get(f"{SERVER_URL_LOCAL}/health", verify=False, timeout=5)
    check("VulnLab server reachable", r.status_code == 200, f"status={r.status_code}")
    check(
        "VulnLab TLS active", r.json().get("tls") is True, f"tls={r.json().get('tls')}"
    )
except Exception as e:
    check("VulnLab server reachable", False, str(e))
    check("VulnLab TLS active", False, "server unreachable")

try:
    r = requests.get(NEO4J_URL, auth=NEO4J_AUTH, timeout=3)
    check("Neo4j reachable", r.status_code == 200)
except Exception as e:
    check("Neo4j reachable", False, str(e))

try:
    r = requests.get("http://localhost:8002/api/v1/heartbeat", timeout=3)
    check("Chroma reachable", r.status_code == 200)
except Exception as e:
    check("Chroma reachable", False, str(e))

try:
    r = requests.get("http://localhost:8008", timeout=3)
    check("MobSF reachable", r.status_code == 200)
except Exception as e:
    check("MobSF reachable", False, str(e))

# ── 2. VulnLab API endpoints ──────────────────────────────────────────────
section("2. VulnLab API endpoints")

session = requests.Session()
session.verify = False
token = None
user_id = None

try:
    r = session.post(
        f"{SERVER_URL_LOCAL}/auth/login",
        json={"username": "admin", "password": "admin123"},
        timeout=5,
    )
    ok = r.status_code == 200
    check("POST /auth/login", ok, f"status={r.status_code}")
    if ok:
        token = r.json().get("token")
        user_id = r.json().get("user_id")
        check("V5: password leak in response", "password" in r.json())
except Exception as e:
    check("POST /auth/login", False, str(e))

headers = {"Authorization": f"Bearer {token}"} if token else {}

try:
    r = session.get(
        f"{SERVER_URL_LOCAL}/users/search?q=admin", headers=headers, timeout=5
    )
    check("GET /users/search", r.status_code == 200, f"status={r.status_code}")
except Exception as e:
    check("GET /users/search", False, str(e))

try:
    r = session.get(f"{SERVER_URL_LOCAL}/users/1/profile", headers=headers, timeout=5)
    check(
        "GET /users/1/profile (IDOR)", r.status_code == 200, f"status={r.status_code}"
    )
except Exception as e:
    check("GET /users/1/profile", False, str(e))

# ── 3. Vulnerability triggers ─────────────────────────────────────────────
section("3. Vulnerability triggers")

try:
    r = session.post(
        f"{SERVER_URL_LOCAL}/auth/login",
        json={"username": "admin' OR '1'='1", "password": "x"},
        timeout=5,
    )
    check(
        "V1: SQL injection bypass",
        r.status_code == 200,
        "bypassed" if r.status_code == 200 else f"status={r.status_code}",
    )
except Exception as e:
    check("V1: SQL injection", False, str(e))

if token:
    try:
        import jwt

        forged = jwt.encode(
            {"sub": "99", "username": "h", "role": "admin"},
            "secret123",
            algorithm="HS256",
        )
        r = session.get(
            f"{SERVER_URL_LOCAL}/admin/users",
            headers={"Authorization": f"Bearer {forged}"},
            timeout=5,
        )
        check(
            "V2: JWT forgery",
            r.status_code == 200,
            "accepted" if r.status_code == 200 else f"status={r.status_code}",
        )
    except Exception as e:
        check("V2: JWT forgery", False, str(e))

    try:
        r = session.post(
            f"{SERVER_URL_LOCAL}/users/1/export",
            headers=headers,
            json={"format": "json; echo INJECTED"},
            timeout=8,
        )
        injected = "INJECTED" in r.json().get("stdout", "")
        check(
            "V4: command injection",
            injected,
            "executed" if injected else "not executed",
        )
    except Exception as e:
        check("V4: command injection", False, str(e))

# ── 4. Neo4j server logging ───────────────────────────────────────────────
section("4. Neo4j server logging")

try:
    from neo4j import GraphDatabase

    driver = GraphDatabase.driver("bolt://localhost:7687", auth=("neo4j", "vulnlab123"))
    with driver.session() as s:
        c = s.run("MATCH (n:ServerRequestNode) RETURN count(n) AS c").single()["c"]
        check("ServerRequestNode written", c > 0, f"{c} requests logged")
    driver.close()
except Exception as e:
    check("Neo4j server logging", False, str(e))

# ── 5. Android emulator ───────────────────────────────────────────────────
section("5. Android emulator")

try:
    import subprocess

    r = subprocess.run(["adb", "devices"], capture_output=True, text=True, timeout=5)
    devices = [
        l for l in r.stdout.splitlines() if "emulator" in l and "offline" not in l
    ]
    check(
        "Emulator connected", len(devices) > 0, devices[0] if devices else "not found"
    )

    if devices:
        r2 = subprocess.run(
            ["adb", "shell", "pgrep", "-f", "frida-server"],
            capture_output=True,
            text=True,
            timeout=5,
        )
        check(
            "frida-server running",
            r2.returncode == 0,
            (
                f"pid={r2.stdout.strip()}"
                if r2.returncode == 0
                else "start: adb shell '/data/local/tmp/frida-server &'"
            ),
        )

        # Verify NO proxy set
        r3 = subprocess.run(
            ["adb", "shell", "settings", "get", "global", "http_proxy"],
            capture_output=True,
            text=True,
            timeout=5,
        )
        proxy_val = r3.stdout.strip()
        check(
            "Emulator proxy cleared",
            proxy_val in ("null", ""),
            f"proxy={proxy_val}" if proxy_val not in ("null", "") else "no proxy",
        )
except FileNotFoundError:
    check("adb available", False, "adb not in PATH")
except Exception as e:
    check("Android emulator", False, str(e))

# ── Summary ───────────────────────────────────────────────────────────────
print("\n" + "=" * 50)
passed = sum(1 for _, ok in results if ok)
failed = len(results) - passed
print(
    f"  Results: {passed}/{len(results)} passed"
    + (f"  ({failed} failed)" if failed else "  — all good")
)
print("=" * 50)
if failed:
    print("\n  Failed checks:")
    for name, ok in results:
        if not ok:
            print(f"    {FAIL}  {name}")
