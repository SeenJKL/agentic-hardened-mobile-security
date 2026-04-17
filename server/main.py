"""
VulnLab Server — intentionally vulnerable FastAPI backend.
Research target for CS6215 agentic grey-box fuzzing project.

Vulnerabilities deliberately embedded:
  V1 - SQL injection          : /users/search, /auth/login
  V2 - Broken auth / JWT      : weak secret, no expiry check, alg confusion
  V3 - IDOR                   : /users/{id}/profile, /users/{id}/delete
  V4 - Command injection      : /users/{id}/export
  V5 - Sensitive data leak    : /users/{id}/profile returns password hash + token

DO NOT deploy this in any real environment.
"""

import sqlite3, os, subprocess, jwt, hashlib, time, json
from fastapi import FastAPI, Header, HTTPException, Request
from fastapi.responses import JSONResponse, PlainTextResponse
from starlette.middleware.base import BaseHTTPMiddleware
from pydantic import BaseModel
from typing import Optional

app = FastAPI(title="VulnLab", version="1.0.0")

DB_PATH = "vulnlab.db"
JWT_SECRET = "secret123"
JWT_ALGORITHM = "HS256"

# ── Neo4j writer (optional — gracefully skipped if neo4j unreachable) ─────────


def get_neo4j():
    try:
        from neo4j import GraphDatabase

        uri = os.environ.get("NEO4J_URI", "bolt://localhost:7687")
        user = os.environ.get("NEO4J_USER", "neo4j")
        password = os.environ.get("NEO4J_PASSWORD", "vulnlab123")
        return GraphDatabase.driver(uri, auth=(user, password))
    except Exception:
        return None


# ── Request monitor middleware ────────────────────────────────────────────────


class RequestMonitorMiddleware(BaseHTTPMiddleware):
    async def dispatch(self, request: Request, call_next):
        start = time.time()
        req_body = b""
        try:
            req_body = await request.body()
        except Exception:
            pass

        # Rebuild body for downstream handlers
        async def receive():
            return {"type": "http.request", "body": req_body}

        request._receive = receive

        status_code = 500
        resp_body = b""
        exc_info = None
        try:
            response = await call_next(request)
            status_code = response.status_code
            # Collect response body
            chunks = []
            async for chunk in response.body_iterator:
                chunks.append(chunk)
            resp_body = b"".join(chunks)

            from starlette.responses import Response

            response = Response(
                content=resp_body,
                status_code=status_code,
                headers=dict(response.headers),
                media_type=response.media_type,
            )
        except Exception as e:
            import traceback

            exc_info = traceback.format_exc()
            status_code = 500
            response = JSONResponse({"error": str(e)}, status_code=500)

        duration = time.time() - start
        self._write_to_neo4j(
            request, req_body, resp_body, status_code, duration, exc_info
        )
        return response

    def _write_to_neo4j(self, request, req_body, resp_body, status, duration, exc_info):
        driver = get_neo4j()
        if not driver:
            return
        endpoint = f"{request.method} {request.url.path}"
        req_hash = hashlib.sha256(f"{endpoint}{time.time_ns()}".encode()).hexdigest()[
            :16
        ]
        try:
            with driver.session() as s:
                s.run(
                    """
                    MERGE (r:ServerRequestNode {requestId: $rid})
                    SET r.endpoint     = $ep,
                        r.method       = $method,
                        r.path         = $path,
                        r.statusCode   = $status,
                        r.duration     = $dur,
                        r.requestBody  = $req,
                        r.responseBody = $resp,
                        r.timestamp    = $ts,
                        r.isCrash      = $crash,
                        r.stackTrace   = $stack
                """,
                    rid=req_hash,
                    ep=endpoint,
                    method=request.method,
                    path=request.url.path,
                    status=status,
                    dur=round(duration, 4),
                    req=req_body.decode(errors="replace")[:1000],
                    resp=resp_body.decode(errors="replace")[:1000],
                    ts=time.time(),
                    crash=(status >= 500),
                    stack=exc_info or "",
                )

                # Write ServerCrashNode if 500
                if status >= 500:
                    crash_hash = hashlib.sha256(
                        f"{endpoint}{exc_info or ''}".encode()
                    ).hexdigest()[:16]
                    s.run(
                        """
                        MERGE (c:ServerCrashNode {crashId: $cid})
                        SET c.endpoint   = $ep,
                            c.stackTrace = $stack,
                            c.timestamp  = $ts,
                            c.requestId  = $rid
                    """,
                        cid=crash_hash,
                        ep=endpoint,
                        stack=exc_info or "",
                        ts=time.time(),
                        rid=req_hash,
                    )
        except Exception:
            pass
        finally:
            driver.close()


app.add_middleware(RequestMonitorMiddleware)


# ── Database bootstrap ────────────────────────────────────────────────────────


def get_db():
    conn = sqlite3.connect(DB_PATH)
    conn.row_factory = sqlite3.Row
    return conn


def init_db():
    conn = get_db()
    conn.executescript(
        """
        CREATE TABLE IF NOT EXISTS users (
            id       INTEGER PRIMARY KEY AUTOINCREMENT,
            username TEXT UNIQUE NOT NULL,
            password TEXT NOT NULL,
            email    TEXT,
            role     TEXT DEFAULT 'user',
            token    TEXT,
            notes    TEXT DEFAULT ''
        );
        INSERT OR IGNORE INTO users (username, password, email, role, notes)
        VALUES
            ('admin',   'admin123',  'admin@vulnlab.local',  'admin', 'Admin internal notes: DB backup at /opt/backup'),
            ('alice',   'alice456',  'alice@example.com',    'user',  'My favourite colour is blue'),
            ('bob',     'bob789',    'bob@example.com',      'user',  'Bob private note');
    """
    )
    conn.commit()
    conn.close()


@app.on_event("startup")
def startup():
    init_db()


# ── Models ────────────────────────────────────────────────────────────────────


class LoginRequest(BaseModel):
    username: str
    password: str


class RegisterRequest(BaseModel):
    username: str
    password: str
    email: Optional[str] = None


class UpdateProfileRequest(BaseModel):
    email: Optional[str] = None
    notes: Optional[str] = None


class ExportRequest(BaseModel):
    format: str = "json"  # V4: format passed to shell command


# ── Auth helpers ──────────────────────────────────────────────────────────────


def make_token(user_id: int, username: str, role: str) -> str:
    # V2: no expiry (exp claim missing), weak secret
    payload = {"sub": str(user_id), "username": username, "role": role}
    return jwt.encode(payload, JWT_SECRET, algorithm=JWT_ALGORITHM)


def decode_token(token: str) -> dict:
    # V2: algorithm confusion — accepts both HS256 and HS512, no validation of exp
    try:
        return jwt.decode(token, JWT_SECRET, algorithms=["HS256", "HS512"])
    except jwt.PyJWTError as e:
        raise HTTPException(status_code=401, detail=f"Invalid token: {e}")


def current_user(authorization: str = Header(None)) -> dict:
    if not authorization or not authorization.startswith("Bearer "):
        raise HTTPException(status_code=401, detail="Missing token")
    return decode_token(authorization[7:])


# ── Endpoints ─────────────────────────────────────────────────────────────────


@app.post("/auth/register")
def register(req: RegisterRequest):
    conn = get_db()
    try:
        # V1: password stored in plaintext
        conn.execute(
            "INSERT INTO users (username, password, email) VALUES (?, ?, ?)",
            (req.username, req.password, req.email),
        )
        conn.commit()
        user = conn.execute(
            "SELECT * FROM users WHERE username = ?", (req.username,)
        ).fetchone()
        token = make_token(user["id"], user["username"], user["role"])
        conn.execute("UPDATE users SET token = ? WHERE id = ?", (token, user["id"]))
        conn.commit()
        return {"message": "registered", "user_id": user["id"], "token": token}
    except sqlite3.IntegrityError:
        raise HTTPException(status_code=409, detail="Username taken")
    finally:
        conn.close()


@app.post("/auth/login")
def login(req: LoginRequest):
    conn = get_db()
    # V1: SQL injection — username interpolated directly into query string
    query = f"SELECT * FROM users WHERE username = '{req.username}' AND password = '{req.password}'"
    try:
        user = conn.execute(query).fetchone()
    except sqlite3.OperationalError as e:
        # Still leaks query structure in error
        raise HTTPException(status_code=400, detail=str(e))
    finally:
        conn.close()

    if not user:
        raise HTTPException(status_code=401, detail="Bad credentials")

    token = make_token(user["id"], user["username"], user["role"])
    conn = get_db()
    conn.execute("UPDATE users SET token = ? WHERE id = ?", (token, user["id"]))
    conn.commit()
    conn.close()
    # V5: response includes password in plaintext
    return {
        "token": token,
        "user_id": user["id"],
        "username": user["username"],
        "password": user["password"],  # V5: sensitive leak
        "role": user["role"],
    }


@app.get("/users/search")
def search_users(q: str, authorization: str = Header(None)):
    current_user(authorization)
    conn = get_db()
    # V1: SQL injection via query param
    query = f"SELECT id, username, email, role FROM users WHERE username LIKE '%{q}%'"
    try:
        rows = conn.execute(query).fetchall()
    except sqlite3.OperationalError as e:
        raise HTTPException(status_code=400, detail=str(e))
    finally:
        conn.close()
    return {"results": [dict(r) for r in rows]}


@app.get("/users/{user_id}/profile")
def get_profile(user_id: int, authorization: str = Header(None)):
    me = current_user(authorization)
    conn = get_db()
    # V3: IDOR — no check that me["sub"] == user_id; any authed user can read any profile
    user = conn.execute("SELECT * FROM users WHERE id = ?", (user_id,)).fetchone()
    conn.close()
    if not user:
        raise HTTPException(status_code=404, detail="User not found")
    # V5: returns password, token, and internal notes
    return {
        "id": user["id"],
        "username": user["username"],
        "email": user["email"],
        "role": user["role"],
        "password": user["password"],  # V5
        "token": user["token"],  # V5
        "notes": user["notes"],
    }


@app.put("/users/{user_id}/profile")
def update_profile(
    user_id: int, req: UpdateProfileRequest, authorization: str = Header(None)
):
    me = current_user(authorization)
    # V3: IDOR — any authenticated user can update any profile
    conn = get_db()
    conn.execute(
        "UPDATE users SET email = ?, notes = ? WHERE id = ?",
        (req.email, req.notes, user_id),
    )
    conn.commit()
    conn.close()
    return {"message": "updated"}


@app.delete("/users/{user_id}/delete")
def delete_user(user_id: int, authorization: str = Header(None)):
    me = current_user(authorization)
    # V3: IDOR — no role/ownership check
    conn = get_db()
    conn.execute("DELETE FROM users WHERE id = ?", (user_id,))
    conn.commit()
    conn.close()
    return {"message": "deleted"}


@app.post("/users/{user_id}/export")
def export_profile(user_id: int, req: ExportRequest, authorization: str = Header(None)):
    me = current_user(authorization)
    conn = get_db()
    user = conn.execute("SELECT * FROM users WHERE id = ?", (user_id,)).fetchone()
    conn.close()
    if not user:
        raise HTTPException(status_code=404, detail="User not found")

    data = json.dumps(dict(user))
    tmp = f"/tmp/export_{user_id}.json"
    with open(tmp, "w") as f:
        f.write(data)

    # V4: command injection — req.format injected into shell command unsanitized
    cmd = f'cat {tmp} | python3 -c "import sys,json; d=json.load(sys.stdin); print(d)" > /tmp/out.{req.format} && echo done'
    result = subprocess.run(cmd, shell=True, capture_output=True, text=True, timeout=5)
    return {
        "stdout": result.stdout,
        "stderr": result.stderr,  # V5: leaks shell errors / path info
        "cmd": cmd,  # V5: leaks the full command string
    }


@app.get("/admin/users")
def list_all_users(authorization: str = Header(None)):
    me = current_user(authorization)
    # V2/V3: role check reads from JWT payload which client controls — role can be forged
    if me.get("role") != "admin":
        raise HTTPException(status_code=403, detail="Admins only")
    conn = get_db()
    rows = conn.execute("SELECT * FROM users").fetchall()
    conn.close()
    # V5: returns full rows including passwords
    return {"users": [dict(r) for r in rows]}


@app.get("/health")
def health(request: Request):
    # Detect TLS from the actual connection scope, not env var
    tls = request.scope.get("scheme", "http") == "https"
    return {"status": "ok", "server": "VulnLab v1.0", "tls": tls}


# ── Entry point ───────────────────────────────────────────────────────────────
# Run directly:
#   python main.py
#   SSL_CERTFILE=cert.pem SSL_KEYFILE=key.pem python main.py
#
# Or via uvicorn:
#   uvicorn main:app --host 0.0.0.0 --port 8080
#   uvicorn main:app --host 0.0.0.0 --port 8443 --ssl-certfile cert.pem --ssl-keyfile key.pem

if __name__ == "__main__":
    import uvicorn

    host = os.environ.get("HOST", "0.0.0.0")
    certfile = os.environ.get("SSL_CERTFILE", "")
    keyfile = os.environ.get("SSL_KEYFILE", "")

    if certfile and keyfile:
        port = int(os.environ.get("PORT", "8443"))
        print(f"Starting VulnLab HTTPS on {host}:{port}")
        uvicorn.run(
            "main:app",
            host=host,
            port=port,
            ssl_certfile=certfile,
            ssl_keyfile=keyfile,
            reload=False,
        )
    else:
        port = int(os.environ.get("PORT", "8080"))
        print(f"Starting VulnLab HTTP on {host}:{port} (no TLS)")
        uvicorn.run("main:app", host=host, port=port, reload=False)
