#!/usr/bin/env python3
# observe_traffic.py
# Hooks OkHttp in the VulnLab client and prints all HTTP traffic.
# Run: source .venv/bin/activate && python observe_traffic.py

import frida, json, time, sys, subprocess

PACKAGE = "com.vulnlab.client"
HOOK = "pipeline/dynamic/frida_hooks/injection_hooks.js"

# ── Pretty printer ────────────────────────────────────────────────────────

RESET = "\033[0m"
CYAN = "\033[96m"
GREEN = "\033[92m"
RED = "\033[91m"
YELLOW = "\033[93m"
GRAY = "\033[90m"
BOLD = "\033[1m"


def on_message(msg, data):
    if msg["type"] == "error":
        print(f"{RED}[JS ERROR] {msg['description']}{RESET}")
        return
    if msg["type"] != "send":
        return

    payload = msg["payload"]

    # Handle dict payload (injection_hooks.js format)
    if isinstance(payload, dict):
        e = payload
    else:
        try:
            e = json.loads(payload)
        except Exception:
            print(f"{GRAY}  {str(payload)[:100]}{RESET}")
            return

    event_type = e.get("type", e.get("hook_type", ""))
    cls = e.get("className", "")
    method = e.get("methodName", e.get("method", e.get("api_name", "")))
    args = e.get("args", [])
    result = e.get("result", e.get("respBody", ""))

    if event_type == "http_request":
        url = args[1] if len(args) > 1 else ""
        meth = args[0] if len(args) > 0 else ""
        body = args[2] if len(args) > 2 else ""
        status = result
        print(f"\n{BOLD}{CYAN}→ {meth} {url}{RESET}")
        if body:
            try:
                print(f"  Body: {json.dumps(json.loads(body), indent=2)[:300]}")
            except Exception:
                print(f"  Body: {body[:200]}")
        if e.get("respBody"):
            rb = e["respBody"]
            color = GREEN if str(status).startswith("2") else RED
            print(f"{color}← {status} {url[:70]}{RESET}")
            try:
                print(f"  Body: {json.dumps(json.loads(rb), indent=2)[:400]}")
            except Exception:
                print(f"  Body: {rb[:200]}")

    elif event_type == "ssl_unpin":
        print(
            f"{YELLOW}🔒 SSL unpin: {cls}.{method}({', '.join(str(a) for a in args)}){RESET}"
        )

    elif event_type == "activity_resume":
        print(f"{GRAY}  [Activity] {cls}{RESET}")

    elif event_type == "method_call":
        print(
            f"{GRAY}  [hook] {cls}.{method}({', '.join(str(a) for a in args[:2])}){RESET}"
        )

    elif event_type in ("network_client_init",):
        print(f"{YELLOW}  [{event_type}] {cls}.{method}{RESET}")

    elif event_type == "system" or e.get("hook_type") == "system":
        api = e.get("api_name", method)
        print(f"{GRAY}  [{api}]{RESET}")

    # Also handle network hook format from network_hooks.js
    elif e.get("hook_type") == "network":
        a_name = e.get("api_name", "")
        p = e.get("payload", {})
        if "request" in a_name:
            print(f"\n{BOLD}{CYAN}→ {p.get('method')} {p.get('url')}{RESET}")
            if p.get("body"):
                try:
                    print(
                        f"  Body: {json.dumps(json.loads(p['body']), indent=2)[:300]}"
                    )
                except Exception:
                    print(f"  Body: {p['body'][:200]}")
        elif "response" in a_name:
            color = GREEN if str(p.get("status", "")).startswith("2") else RED
            print(f"{color}← {p.get('status')} {p.get('url','')[:70]}{RESET}")
            if p.get("body"):
                try:
                    print(
                        f"  Body: {json.dumps(json.loads(p['body']), indent=2)[:400]}"
                    )
                except Exception:
                    print(f"  Body: {p['body'][:200]}")


# ── Main ──────────────────────────────────────────────────────────────────


def main():
    # Ensure frida-server is running
    subprocess.run(
        ["adb", "shell", "/data/local/tmp/frida-server &"], capture_output=True
    )
    time.sleep(1)

    print(f"Hooking {PACKAGE}...")

    try:
        device = frida.get_usb_device(timeout=5)
    except frida.TimedOutError:
        print("No USB device found — is the emulator running?")
        sys.exit(1)

    # Kill any existing instance
    try:
        device.kill(PACKAGE)
        time.sleep(0.5)
    except Exception:
        pass

    pid = device.spawn([PACKAGE])
    session = device.attach(pid)
    script = session.create_script(open(HOOK).read())

    script.on("message", on_message)
    script.load()
    device.resume(pid)

    print(f"Spawned PID {pid}")
    print(f"{'─'*60}")
    print(f"Waiting for HTTP traffic — use the app in the emulator")
    print(f"{'─'*60}\n")

    try:
        while True:
            time.sleep(0.5)
    except KeyboardInterrupt:
        print(f"\n{GRAY}Detaching...{RESET}")
        session.detach()


if __name__ == "__main__":
    main()
