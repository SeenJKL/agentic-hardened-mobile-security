"""
Frida Relay — Phase D (Simple attach mode)
Attaches to a running VulnLab process and receives hook events
via Frida's built-in send() mechanism, writing ExecutionNodes to Neo4j.

Use frida_pipeline.py for spawn+discovery mode.
Use this for quick attach to an already running process.

Usage:
    python frida_relay.py \
        --neo4j bolt://localhost:7687 \
        --hooks injection_hooks.js \
        --pkg   com.vulnlab.client \
        --obfusc original
"""

import argparse, hashlib, json, time, sys
from pathlib import Path
import frida
from neo4j import GraphDatabase

driver = None
obfusc_variant = "original"


def write_execution_node(data: dict):
    if not driver:
        return

    cls_name = data.get("className", "")
    method_name = data.get("methodName", data.get("method", ""))  # support both keys
    timestamp = data.get("timestamp", int(time.time() * 1000))

    node_id = hashlib.sha256(
        f"{cls_name}{method_name}{timestamp}".encode()
    ).hexdigest()[:16]

    with driver.session() as s:
        s.run(
            """
            MERGE (e:ExecutionNode {executionId: $eid})
            SET e.className  = $cls,
                e.methodName = $method,
                e.args       = $args,
                e.returnValue = $result,
                e.activity   = $activity,
                e.variant    = $variant,
                e.timestamp  = $ts

            // Link to MethodNode
            WITH e
            OPTIONAL MATCH (m:MethodNode {variant: $variant})
            WHERE m.className = split(e.className, '.')[-1]
              AND m.name = e.methodName
            FOREACH (_ IN CASE WHEN m IS NOT NULL THEN [1] ELSE [] END |
                MERGE (e)-[:EXECUTES]->(m)
            )

            // Link to nearest PacketNode ±2s
            WITH e
            OPTIONAL MATCH (p:PacketNode)
            WHERE abs(p.timestamp - (e.timestamp / 1000.0)) < 2.0
            WITH e, p ORDER BY abs(p.timestamp - (e.timestamp / 1000.0)) LIMIT 1
            FOREACH (_ IN CASE WHEN p IS NOT NULL THEN [1] ELSE [] END |
                MERGE (e)-[:TRIGGERED_PACKET]->(p)
            )
        """,
            eid=node_id,
            cls=cls_name,
            method=method_name,
            args=json.dumps(data.get("args", [])),
            result=str(data.get("returnValue", data.get("result", ""))),
            activity=data.get("activity", "unknown"),
            variant=obfusc_variant,
            ts=timestamp,
        )


def write_packet_node(data: dict):
    """Write HTTP traffic as PacketNode to Neo4j."""
    if not driver:
        return
    import hashlib as _h, time as _t

    args = data.get("args", [])
    url = args[1] if len(args) > 1 else ""
    meth = args[0] if len(args) > 0 else ""
    body = args[2] if len(args) > 2 else ""
    resp = data.get("respBody", "")
    ts = data.get("timestamp", int(_t.time() * 1000))
    pid = _h.sha256(f"{url}{ts}".encode()).hexdigest()[:16]
    with driver.session() as s:
        s.run(
            """
            MERGE (p:PacketNode {packetId: $pid})
            SET p.endpoint   = $url,
                p.method     = $method,
                p.requestBody = $req,
                p.responseBody = $resp,
                p.timestamp  = $ts,
                p.source     = 'frida'
        """,
            pid=pid,
            url=url,
            method=meth,
            req=body[:2000],
            resp=resp[:2000],
            ts=ts / 1000.0,
        )


def on_message(message, data):
    if message["type"] == "send":
        payload = message["payload"]
        if not isinstance(payload, dict):
            return
        event_type = payload.get("type", "?")
        cls = payload.get("className", "")
        method = payload.get("methodName", payload.get("method", ""))
        activity = payload.get("activity", "")

        if event_type == "http_request":
            args = payload.get("args", [])
            url = args[1] if len(args) > 1 else ""
            meth = args[0] if len(args) > 0 else ""
            body = args[2] if len(args) > 2 else ""
            resp = payload.get("respBody", "")
            status = payload.get("result", "?")
            print(f"\n→ {meth} {url}")
            if body:
                print(f"  Req: {body[:150]}")
            print(f"← {status} {url[:60]}")
            if resp:
                print(f"  Resp: {resp[:150]}")
            write_packet_node(payload)
        elif event_type in ("ssl_unpin",):
            print(f"🔒 {cls}.{method}({payload.get('args',[])})")
        elif event_type == "activity_resume":
            print(f"  [Activity] {cls}")
        elif event_type == "method_call":
            print(f"  [hook] {cls}.{method}")
        elif event_type not in ("system",):
            print(f"[exec] {event_type} | {cls}.{method} | activity={activity}")

        write_execution_node(payload)
    elif message["type"] == "error":
        print(f"[!] Frida error: {message['description']}")


def main():
    global driver, obfusc_variant

    parser = argparse.ArgumentParser()
    parser.add_argument("--neo4j", default="bolt://localhost:7687")
    parser.add_argument("--hooks", default="injection_hooks.js")
    parser.add_argument("--pkg", default="com.vulnlab.client")
    parser.add_argument("--obfusc", default="original")
    args = parser.parse_args()

    obfusc_variant = args.obfusc

    hooks_path = Path(args.hooks)
    if not hooks_path.exists():
        print(f"[!] Hooks file not found: {hooks_path}")
        sys.exit(1)

    import os

    driver = GraphDatabase.driver(
        args.neo4j, auth=("neo4j", os.environ.get("NEO4J_PASSWORD", "vulnlab123"))
    )
    print(f"[*] Neo4j connected: {args.neo4j}")
    print(f"[*] Variant: {obfusc_variant}")

    device = frida.get_usb_device()
    print(f"[*] Device: {device.name}")
    print(f"[*] Spawning: {args.pkg}")

    pid = device.spawn([args.pkg])
    session = device.attach(pid)
    script = session.create_script(hooks_path.read_text())
    script.on("message", on_message)
    script.load()
    device.resume(pid)

    print(f"[*] App spawned (pid={pid}), hooks active")
    print("[*] Tap buttons in the app — ExecutionNodes will appear here")
    print("[*] Press Ctrl+C to stop\n")

    try:
        sys.stdin.read()
    except KeyboardInterrupt:
        print("\n[*] Stopping...")
    finally:
        session.detach()
        driver.close()


if __name__ == "__main__":
    main()
