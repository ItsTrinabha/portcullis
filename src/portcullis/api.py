"""HTTP API and dashboard."""

from __future__ import annotations

import hmac
import os
from collections.abc import Callable
from pathlib import Path
from typing import Any

from fastapi import Depends, FastAPI, Header, HTTPException
from fastapi.responses import FileResponse, PlainTextResponse
from pydantic import BaseModel, Field

from portcullis.audit import AuditLog
from portcullis.gateway import Gateway

# agent: submit calls and results. analyst: read events and settle approvals. admin: both.
ROLES = {"agent", "analyst", "admin"}


def parse_keys(raw: str) -> dict[str, tuple[str, str]]:
    """Parse "name:role:key,name:role:key" into {key: (name, role)}."""
    keys = {}
    for item in filter(None, (p.strip() for p in raw.split(","))):
        name, role, key = item.split(":", 2)
        if role not in ROLES:
            raise ValueError(f"unknown API role '{role}'")
        if len(key) < 16:
            raise ValueError(f"the key for '{name}' must be at least 16 characters")
        keys[key] = (name, role)
    return keys


class SessionIn(BaseModel):
    task: str | None = Field(None, max_length=20_000)
    role: str = "standard"


class MemberIn(BaseModel):
    name: str = Field("agent", max_length=80)
    role: str = "standard"


class MessageIn(BaseModel):
    to: str
    text: str


class CallIn(BaseModel):
    tool: str = Field(max_length=200)
    args: dict[str, Any] = {}
    approval_id: str | None = None


class ResultIn(BaseModel):
    tool: str = Field(max_length=200)
    text: str


class ResolveIn(BaseModel):
    approve: bool


def create_app(gateway: Gateway | None = None, keys: dict[str, tuple[str, str]] | None = None) -> FastAPI:
    if keys is None:
        keys = parse_keys(os.environ.get("PORTCULLIS_KEYS", ""))
    if not keys:
        raise RuntimeError("Set PORTCULLIS_KEYS, for example: bot:agent:<key>,me:analyst:<key>")
    gw = gateway or Gateway(audit=AuditLog(os.environ.get("PORTCULLIS_DB", "portcullis.db")))
    app = FastAPI(title="Portcullis", version="0.1.0")

    def need(*allowed: str) -> Callable[..., str]:
        def check(x_api_key: str = Header("")) -> str:
            found = None
            for key, who in keys.items():  # compare with every key so timing does not reveal a match
                if hmac.compare_digest(key.encode(), x_api_key.encode()):
                    found = who
            if found is None:
                raise HTTPException(401, "missing or wrong X-API-Key")
            if found[1] not in {*allowed, "admin"}:
                raise HTTPException(403, f"role '{found[1]}' may not do this")
            return found[0]

        return check

    agent, analyst = Depends(need("agent")), Depends(need("analyst"))

    def known(session_id: str) -> None:
        if session_id not in gw.sessions:
            raise HTTPException(404, "unknown session")

    @app.get("/", include_in_schema=False)
    def dashboard() -> FileResponse:
        return FileResponse(Path(__file__).with_name("static") / "index.html")

    @app.get("/healthz")
    def healthz() -> dict[str, str]:
        return {"status": "ok"}

    @app.post("/v1/sessions", dependencies=[agent])
    def open_session(body: SessionIn) -> dict[str, str]:
        try:
            return {"session_id": gw.open_session(body.task, body.role).id}
        except ValueError as e:
            raise HTTPException(422, str(e)) from e

    @app.post("/v1/sessions/{session_id}/calls", dependencies=[agent])
    def check_call(session_id: str, body: CallIn) -> dict[str, Any]:
        known(session_id)
        d, ticket = gw.check_call(session_id, body.tool, body.args, body.approval_id)
        return {"action": d.action, "reasons": d.reasons, "surprise": d.surprise, "approval_id": ticket}

    @app.post("/v1/sessions/{session_id}/results", dependencies=[agent])
    def check_result(session_id: str, body: ResultIn) -> dict[str, Any]:
        known(session_id)
        v = gw.check_result(session_id, body.tool, body.text)
        return {"flagged": v.flagged, "score": round(v.score, 4), "text": v.text}

    @app.post("/v1/sessions/{session_id}/members", dependencies=[agent])
    def add_member(session_id: str, body: MemberIn) -> dict[str, str]:
        known(session_id)
        try:
            return {"session_id": gw.open_session(role=body.role, parent=session_id, name=body.name).id}
        except ValueError as e:
            raise HTTPException(422, str(e)) from e

    @app.post("/v1/sessions/{session_id}/messages", dependencies=[agent])
    def send_message(session_id: str, body: MessageIn) -> dict[str, Any]:
        known(session_id)
        known(body.to)
        try:
            v = gw.send_message(session_id, body.to, body.text)
        except ValueError as e:
            raise HTTPException(409, str(e)) from e
        return {"flagged": v.flagged, "score": round(v.score, 4), "text": v.text}

    @app.get("/v1/sessions/{session_id}/team", dependencies=[analyst])
    def team(session_id: str) -> list[dict[str, Any]]:
        known(session_id)
        return gw.team(session_id)

    @app.post("/v1/sessions/{session_id}/quarantine")
    def quarantine(session_id: str, who: str = analyst) -> dict[str, Any]:
        known(session_id)
        return {"reached": gw.quarantine(session_id, who)}

    @app.get("/v1/events", dependencies=[analyst])
    def events(limit: int = 100) -> list[dict[str, Any]]:
        return gw.audit.recent(max(1, min(limit, 500)))

    @app.get("/v1/approvals", dependencies=[analyst])
    def approvals() -> list[dict[str, Any]]:
        pending = [a for a in list(gw.approvals.values()) if a.status == "pending"]
        return [dict(id=a.id, tool=a.tool, args=a.args, reasons=a.reasons, created=a.created) for a in pending]

    @app.post("/v1/approvals/{approval_id}")
    def resolve(approval_id: str, body: ResolveIn, who: str = analyst) -> dict[str, str]:
        if approval_id not in gw.approvals:
            raise HTTPException(404, "unknown approval")
        try:
            return {"status": gw.resolve(approval_id, body.approve, who).status}
        except ValueError as e:
            raise HTTPException(409, str(e)) from e

    @app.get("/v1/stats", dependencies=[analyst])
    def stats() -> dict[str, Any]:
        return gw.stats()

    @app.get("/v1/audit/verify", dependencies=[analyst])
    def verify() -> dict[str, Any]:
        bad = gw.audit.verify()
        return {"intact": bad is None, "first_bad_event": bad}

    @app.get("/metrics", dependencies=[analyst])
    def metrics() -> PlainTextResponse:
        lines = [f"portcullis_{k} {v}" for k, v in gw.stats().items()]
        return PlainTextResponse("\n".join(lines) + "\n")

    return app
