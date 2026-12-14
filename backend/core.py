"""Single-process local demo state and request handling."""

import hashlib
import hmac
import json
import os
import secrets
import time
from collections import deque
from datetime import datetime, timezone
from pathlib import Path

import socketio
from dotenv import load_dotenv
from fastapi import FastAPI, HTTPException, Request, Response
from fastapi.responses import JSONResponse
from starlette.datastructures import UploadFile

ROOT = Path(__file__).resolve().parent.parent
DATA = ROOT / "server" / "data"
load_dotenv(ROOT / ".env")
demo = json.loads((ROOT / "backend/demo.json").read_text(encoding="utf8"))
users = demo["users"]
cases = demo["cases"]
api = FastAPI(title="Suspicious Python API", docs_url="/api/reference", redoc_url=None)
io = socketio.AsyncServer(async_mode="asgi")
events = deque(maxlen=100)
sessions = {}
limits = {}


def now():
    return datetime.now(timezone.utc).isoformat().replace("+00:00", "Z")


@api.middleware("http")
async def guard(req: Request, call_next):
    if req.url.path.startswith("/api/"):
        if (
            int(req.headers.get("content-length") or 0) > 26 * 1024**2
            or "transfer-encoding" in req.headers
        ):
            return JSONResponse(
                {"detail": "Request exceeds the upload limit or lacks a fixed size."},
                413,
            )
        if (
            req.method not in ("GET", "HEAD")
            and req.headers.get("sec-fetch-site") == "cross-site"
        ):
            return JSONResponse({"detail": "Cross-site requests are disabled."}, 403)
        if req.url.path.startswith(("/api/v1/", "/api/auth/login")):
            recent = limits.setdefault(
                req.client.host if req.client else "local", deque()
            )
            while recent and recent[0] < time.monotonic() - 60:
                recent.popleft()
            if len(recent) >= 120:
                return JSONResponse(
                    {"detail": "Rate limit exceeded"},
                    429,
                    headers={"Retry-After": "60"},
                )
            recent.append(time.monotonic())
    r = await call_next(req)
    r.headers["X-Content-Type-Options"] = "nosniff"
    r.headers["X-Frame-Options"] = "SAMEORIGIN"
    r.headers["Referrer-Policy"] = "no-referrer"
    if req.url.path.startswith("/api/"):
        r.headers["Cache-Control"] = "no-store"
    return r


async def body(req: Request):
    ct = req.headers.get("content-type", "")
    if "multipart/" in ct or "urlencoded" in ct:
        async with req.form(
            max_files=1, max_fields=80, max_part_size=2 * 1024**2
        ) as form:
            result = {}
            for k, v in form.multi_items():
                if isinstance(v, UploadFile):
                    result.update(
                        _bytes=await v.read(),
                        _filename=Path(
                            (v.filename or "upload").replace("\\", "/")
                        ).name,
                        _mime=v.content_type,
                    )
                elif not k.startswith("_"):
                    result[k] = v
            return result
    raw = await req.body()
    if len(raw) > 2 * 1024**2:
        raise HTTPException(413, "JSON body exceeds 2 MB")
    try:
        data = json.loads(raw or b"{}")
    except (ValueError, RecursionError):
        raise HTTPException(400, "Invalid JSON")
    if not isinstance(data, dict):
        raise HTTPException(400, "Expected a JSON object")
    return {k: v for k, v in data.items() if not k.startswith("_")}


def session_cookie(req: Request):
    # Browsers share cookies across ports, but each local server has its own sessions.
    server = req.scope.get("server")
    port = server[1] if server else None
    return "suspicious_python" if port in (None, 8000) else f"suspicious_python_{port}"


def token(req):
    return req.cookies.get(session_cookie(req)) or req.headers.get("authorization", "").removeprefix(
        "Bearer "
    )


def current(req: Request):
    key = token(req)
    user, end = sessions.get(key, (None, 0))
    if end <= time.time():
        sessions.pop(key, None)
        return None
    return user


def auth(req: Request):
    u = current(req)
    if not u:
        raise HTTPException(401, "Not authenticated")
    return u


def cert(req: Request):
    u = auth(req)
    if not u["is_cert"] and not u["is_admin"]:
        raise HTTPException(403, "CERT role required")
    return u


salt = secrets.token_bytes(16)


def digest(password):
    return hashlib.pbkdf2_hmac("sha256", str(password).encode(), salt, 120000)


password_hash = digest(os.getenv("DEMO_PASSWORD", "suspicious"))


@api.post("/api/auth/login")
@api.post("/api/auth/sso")
async def login(req: Request, response: Response):
    data = await body(req)
    u = users[0]
    if req.url.path.endswith("/login"):
        name = str(data.get("username", "")).lower().strip()
        if name in (
            "admin",
            "admin@meridian.example",
            "elena.voss",
            "elena.voss@meridian.example",
        ):
            name = users[0]["email"]
        u = next(
            (
                x
                for x in users
                if name in (x["name"].lower(), x["email"], x["email"].split("@")[0])
            ),
            None,
        )
        if (
            not hmac.compare_digest(digest(data.get("password", "")), password_hash)
            or not u
        ):
            raise HTTPException(401, "Invalid username or password")
    elif os.getenv("DEMO_SSO", "true").lower() != "true":
        raise HTTPException(403, "Demo SSO disabled")
    key = secrets.token_urlsafe(40)
    sessions[key] = (u, time.time() + 86400)
    response.set_cookie(
        session_cookie(req),
        key,
        max_age=86400,
        httponly=True,
        secure=req.url.scheme == "https",
        samesite="lax",
    )
    return dict(u, access_token=key)


@api.post("/api/auth/logout")
def logout(req: Request, response: Response):
    sessions.pop(token(req), None)
    response.delete_cookie(session_cookie(req))
    return {"ok": True}


@api.get("/api/auth/session")
def session(req: Request):
    u = current(req)
    return dict(authenticated=bool(u), user=u)


@api.get("/api/me")
@api.patch("/api/me")
async def me(req: Request):
    u = auth(req)
    if req.method == "PATCH":
        data = await body(req)
        for k in ("name", "country"):
            if k in data:
                value = str(data[k] or "").strip()[:120]
                if value or k == "country":
                    u[k] = value or None
    return u


@io.event
async def connect(sid, environ, auth=None):
    await io.emit(
        "monitoring_history",
        dict(
            events=list(events),
            connectedClients=len(io.manager.rooms.get("/", {}).get(None, {})),
        ),
        to=sid,
    )


@io.event
async def subscribe(sid, organization=None):
    org = str(organization or "default")[:100]
    await io.enter_room(sid, "org:" + org)
    await io.emit("subscribed", dict(organizationId=org), to=sid)


@io.event
async def unsubscribe(sid, organization=None):
    org = str(organization or "default")[:100]
    await io.leave_room(sid, "org:" + org)
    await io.emit("unsubscribed", dict(organizationId=org), to=sid)


@io.event
async def ping(sid, data=None):
    await io.emit("pong", dict(timestamp=now()), to=sid)


async def notify(verdict, message):
    kind = {"DANGEROUS": "blocked", "SUSPICIOUS": "threat_detected"}.get(
        verdict, "detection"
    )
    payload = dict(
        id=secrets.token_hex(8),
        timestamp=now(),
        verdict=verdict,
        message=message,
        severity={"blocked": "critical", "threat_detected": "high"}.get(kind, "low"),
    )
    events.appendleft(dict(payload, type=kind, data=payload))
    await io.emit(kind, payload)
    return events[0]
