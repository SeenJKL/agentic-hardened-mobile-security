# Agentic fuzzing in hardened mobile application

---

## Client (Self-develop mobile application)

- Kotlin on Android Studio
- Emulator: `Pixel 3 API 28`
- This mobile app all ready use `certificate pinning` to `cert.pem` in the server at `https://10.0.2.2:8443`
- Require `adb` and `emulator` shell command

Start emulator (Install as `Google API`)

```bash
emulator -avd <emulator_name> -writable-system -no-snapshot -no-audio &
emulator -avd Pixel_3 -writable-system -no-snapshot -no-audio &
```

`Root` emulator (Require install as `Google API`)

```bash
adb root
adb remount
adb shell whoami # Should return 'root'
```

Install `frida server` to `emulator`

```bash
adb push frida-server-<frida_version>-<system>-<architecture> /datalocal/tmp-frida-server
adb push frida-server-16.7.3-android-x86 /data/local/tmp/frida-server
adb shell chmod 755 /data/local/tmp/frida-server
```

Attach `frida server` (Keep it running)

```bash
adb shell "/data/local/tmp/frida-server &"
```

---

## Server

- Python `3.11.9`
- GraphDB (Neo4j): `5.18-community`
- VectorDB (Chroma): `0.5.0`
- Frida: `16.7.3`
- Mobsf: `4.5.0`

### Vulnerabilities

**DO NOT deploy in any real environment.**

| ID  | Endpoint                    | Type                                       | CWE     |
| --- | --------------------------- | ------------------------------------------ | ------- |
| V1  | `POST /auth/login`          | SQL injection (username/password)          | CWE-89  |
| V1  | `GET /users/search?q=`      | SQL injection (q param)                    | CWE-89  |
| V2  | `POST /auth/login`          | Weak JWT (no expiry, alg confusion)        | CWE-347 |
| V3  | `GET /users/{id}/profile`   | IDOR (no ownership check)                  | CWE-284 |
| V3  | `PUT /users/{id}/profile`   | IDOR (any user updates any profile)        | CWE-284 |
| V3  | `DELETE /users/{id}/delete` | IDOR (no role check)                       | CWE-284 |
| V4  | `POST /users/{id}/export`   | Command injection (format → shell)         | CWE-78  |
| V5  | `POST /auth/login`          | Sensitive data leak (password in response) | CWE-200 |
| V5  | `GET /users/{id}/profile`   | Sensitive data leak (password + token)     | CWE-200 |
| V5  | `POST /users/{id}/export`   | Info leak (cmd string + stderr)            | CWE-200 |

### Port summary

| Service       | Port | Protocol |
| ------------- | ---- | -------- |
| Server HTTP   | 8080 | HTTP     |
| Server HTTPS  | 8443 | HTTPS    |
| MobSF         | 8000 | HTTP     |
| Neo4j browser | 7474 | HTTP     |
| Neo4j bolt    | 7687 | Bolt     |

---

## Init

Install `requirements`

```bash
python -m venv .venv
source .venv/bin/activate # macOS
cd server/
pip install -r requirements.txt
```

Run `docker` to init server

```bash
docker compose up -d
```

Insert schema to GraphDB

```bash
docker exec -i mvr-neo4j cypher-shell \
  -u neo4j -p vulnlab123 \
  < schema/init_schema.cypher
```

---

## Certificate Pinning

### Generate certification

```bash
./gen_certs.sh
```

Return `key.pem`, `cert.pem`, and `sha256/...`
Copy `cert.pem` to `client/app/src/main/res/raw/cert.pem`
Copy `sha256/...` to `client/app/src/main/java/com/vulnlab/client/api/NetworkClient.kt` at `CERT_PIN`

---

## Run Server

`HTTPS` server at 8443

```bash
cd server/
uvicorn main:app \
    --host 0.0.0.0 \
    --port 8443 \
    --ssl-keyfile key.pem \
    --ssl-certfile cert.pem
```

---

## Test connectivity

```bash
cd server/
python test.test_connectivity.py
#==================================================
#  Results: 16/16 passed  — all good
#==================================================
```

---

## Run study

Run `vulnerability discovery`

- DIVA (Not require server)

```bash
python -m pipeline.obfuscation_runner \
  --apk data/apks/diva.apk \
  --app-id jakhar.aseem.diva \
  --techniques none rename rename-method rename-field string-encrypt control-flow packing \
  --apk-dir data/apks \
  --no-generate \         # Reuse generated frida script
  --with-dynamic \
  --llm-backend claude \
  --device emulator-5554
```

- InsecureBankv2 (Not require server)

```bash
python -m pipeline.obfuscation_runner \
  --apk data/apks/InsecureBankv2.apk \
  --app-id com.android.insecurebankv2 \
  --techniques none \
  --apk-dir data/apks \
  --no-generate \         # Reuse generated frida script
  --with-dynamic \
  --llm-backend claude \
  --device emulator-5554
```

- Self client (Require server)

```bash
python -m pipeline.obfuscation_runner \
  --apk data/apks/vulnlab-client.apk \
  --app-id com.vulnlab.client \
  --techniques rename-field string-encrypt control-flow packing \
  --apk-dir data/apks \
  --with-dynamic \
  --llm-backend claude \
  --device emulator-5554
```

---

## Generate reports

App correlation

```bash
python -m pipeline.agents.correlation_agent \
    --app-id jakhar.aseem.diva \
    --backend claude \
    --output reports/diva_correlation.md
```

Obfuscation analysis

```bash
python -m pipeline.agents.correlation_agent \
    --app-id jakhar.aseem.diva \
    --backend claude \
    --output reports/diva_correlation.md
```

---

## Other commands

### Static analysis only (no dynamic)

```bash
python -m pipeline.obfuscation_runner \
    --apk data/apks/diva.apk \
    --app-id jakhar.aseem.diva \
    --techniques none rename string-encrypt \
    --apk-dir data/apks \
    --no-generate \
    --device emulator-5554
```

### Single technique

```bash
python -m pipeline.obfuscation_runner \
    --apk data/apks/diva.apk \
    --app-id jakhar.aseem.diva \
    --techniques rename \
    --apk-dir data/apks \
    --no-generate \
    --with-dynamic \
    --llm-backend claude \
    --device emulator-5554
```

---

## Static Analysis (Individual Steps)

Run static analysis for one APK

```bash
python -m pipeline.static.static_runner \
    --apk data/apks/diva.apk \
    --app-id jakhar.aseem.diva

# With obfuscation technique
python -m pipeline.static.static_runner \
    --apk data/apks/diva_rename.apk \
    --app-id jakhar.aseem.diva \
    --obfuscated true \
    --obfusc-technique rename
```

---

## Dynamic Analysis (Individual Steps)

Run dynamic analysis for one technique

```bash
python -m pipeline.dynamic.auto_dynamic_runner \
    --app-id jakhar.aseem.diva \
    --technique none \
    --device emulator-5554
```

---

## Neo4J - Graph Schema & Queries

Context graph, storing all static findings, and dynanic events, network packets, and vulnerability contexts as connected nodes

### Connection

```
URL:      bolt://localhost:7687
User:     neo4j
Password: vulnlab123
Browser:  http://localhost:7474
```

### Graph Schema Diagram

```
AppNode
  │
  ├─[:HAS_COMPONENT]──► ComponentNode (Activity/Service/Receiver)
  │                       className, exported, obfuscationTech
  │
  ├─[:HAS_FINDING]────► FindingNode (static | dynamic)
  │                       cweId, severity, source, obfuscationTech
  │                         │
  │                         └─[:HAS_CONTEXT]──► VulnerabilityContext
  │                                               activityClass, sinkType
  │                                               inputFields, payloads
  │                                                 │
  │                                                 └─[:TRIGGERED]──► AttackEvent
  │                                                                     hookType, payload
  │                                                                       │
  │                                                                       └─[:CAPTURED_IN]──► PacketNode
  │
  └─[:HAS_METHOD]─────► MethodNode (call graph)
                          className, methodName, obfuscationTech
                            │
                            └─[:CALLS]──► MethodNode
```

### Node Types

#### AppNode

```cypher
(:App {
    appId:             "jakhar.aseem.diva",
    packageName:       "jakhar.aseem.diva",
    obfuscationTech:   "rename",     // none | rename | rename-method | ...
    apkPath:           "/path/to/apk",
    analysisTimestamp: 1234567890
})
```

#### FindingNode

A security finding from any analysis track.

```cypher
(:Finding {
    findingId:        "jakhar.aseem.diva::static::CWE-89::SQLInjection",
    appId:            "jakhar.aseem.diva",
    title:            "SQL Injection via rawQuery",
    description:      "...",
    severity:         "HIGH",          // CRITICAL | HIGH | MEDIUM | LOW | INFO
    cweId:            "CWE-89",
    source:           "static",        // static | dynamic
    evidence:         "[Semgrep] SQLInjectionActivity.java:42",
    obfuscationTech:  "none",
    cvss:             7.5
})
```

#### ComponentNode

An Android Activity, Service, Receiver, or Provider.

```cypher
(:Component {
    componentId:      "jakhar.aseem.diva::none::SQLInjectionActivity",
    appId:            "jakhar.aseem.diva",
    className:        "jakhar.aseem.diva.SQLInjectionActivity",
    componentType:    "activity",
    exported:         true,
    obfuscationTech:  "none"
})
```

**Important:** `componentId` includes `obfuscationTech` to prevent cross-contamination between variants.

#### VulnerabilityContext

Links a static finding to dynamic injection parameters.

```cypher
(:VulnerabilityContext {
    contextId:          "jakhar.aseem.diva::SQLInjectionActivity::CWE-89::none",
    appId:              "jakhar.aseem.diva",
    activityClass:      "jakhar.aseem.diva.SQLInjectionActivity",
    cweId:              "CWE-89",
    sinkMethod:         "rawQuery",
    sinkType:           "sql",
    entryMethod:        "...",
    inputFields:        ["searchInput"],
    suggestedPayloads:  ["' OR '1'='1", "'; DROP TABLE--"],
    obfuscationTech:    "none"
})
```

#### AttackEventNode

A dynamic event captured by Frida during injection.

```cypher
(:AttackEvent {
    eventId:          "...",
    appId:            "jakhar.aseem.diva",
    hookType:         "sql",           // sql | crypto | storage | network | auth
    apiName:          "rawQuery",
    payload:          "' OR '1'='1",
    result:           "INJECTED",
    timestamp:        1234567890,
    obfuscationTech:  "none"
})
```

#### PacketNode

```cypher
(:Packet {
    packetId:    "...",
    appId:       "jakhar.aseem.diva",
    method:      "POST",
    url:         "https://api.example.com/login",
    statusCode:  200,
    bodySnippet: "{\"token\": \"...\"}",
    timestamp:   1234567890
})
```

#### Relationships

```
(:App)-[:HAS_COMPONENT]->(:Component)
(:App)-[:HAS_FINDING]->(:Finding)
(:Finding)-[:HAS_CONTEXT]->(:VulnerabilityContext)
(:VulnerabilityContext)-[:TRIGGERED]->(:AttackEvent)
(:AttackEvent)-[:CAPTURED_IN]->(:Packet)
(:Finding)-[:ENABLES]->(:Finding)
```

### Key Queries

#### Detection rate by technique

```cypher
MATCH (f:Finding {appId: "jakhar.aseem.diva"})
WITH f.obfuscationTech AS tech,
     f.source AS source,
     count(DISTINCT coalesce(f.cweId,'') + '|' + coalesce(f.title,'')) AS cnt
RETURN tech, source, cnt
ORDER BY tech, source
```

#### CWEs detected across all techniques

```cypher
MATCH (f:Finding {appId: "jakhar.aseem.diva"})
WHERE f.cweId IS NOT NULL
WITH f.cweId AS cwe,
     collect(DISTINCT f.obfuscationTech) AS techniques
RETURN cwe, techniques, size(techniques) AS coverage
ORDER BY coverage DESC
```

#### CWEs lost under ClassRename

```cypher
MATCH (f:Finding {appId: "jakhar.aseem.diva"})
WHERE f.cweId IS NOT NULL
WITH f.cweId AS cwe,
     collect(DISTINCT f.obfuscationTech) AS detected_in
WHERE "none" IN detected_in
  AND NOT "rename" IN detected_in
RETURN cwe, detected_in
ORDER BY cwe
```

#### Static vs dynamic cross-track correlation

```cypher
MATCH (f:Finding {appId: "jakhar.aseem.diva", obfuscationTech: "none"})
WHERE f.cweId IS NOT NULL
WITH f.cweId AS cwe,
     collect(DISTINCT f.source) AS sources
RETURN cwe,
       sources,
       CASE
         WHEN "static" IN sources AND "dynamic" IN sources THEN "both"
         WHEN "static" IN sources THEN "static-only"
         ELSE "dynamic-only"
       END AS track
ORDER BY track, cwe
```

#### Vulnerability contexts for dynamic injection

```cypher
MATCH (vc:VulnerabilityContext {
    appId: "jakhar.aseem.diva",
    obfuscationTech: "none"
})
RETURN vc.activityClass AS activity,
       vc.cweId AS cwe,
       vc.sinkType AS sink,
       vc.inputFields AS fields,
       vc.suggestedPayloads AS payloads
ORDER BY vc.cweId
```

#### Full attack chain

```cypher
MATCH (f:Finding)-[:HAS_CONTEXT]->(vc:VulnerabilityContext)
      -[:TRIGGERED]->(ae:AttackEvent)
WHERE f.appId = "jakhar.aseem.diva"
RETURN f.cweId, f.title, vc.activityClass,
       ae.hookType, ae.apiName, ae.payload
LIMIT 20
```

#### Components per technique (contamination check)

```cypher
MATCH (c:Component {appId: "jakhar.aseem.diva"})
RETURN c.obfuscationTech AS tech,
       count(c) AS components
ORDER BY tech
```

---
