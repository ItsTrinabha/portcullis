"""The gateway: every tool call and every tool result passes through here."""

from __future__ import annotations

import hashlib
import json
import threading
import time
import uuid
from collections import Counter, deque
from dataclasses import dataclass, field
from typing import Any

from portcullis.audit import AuditLog
from portcullis.ml.behavior import BehaviorModel
from portcullis.ml.detector import Detector, redact
from portcullis.ml.registry import Registry
from portcullis.policy import Decision, Policy, SessionState, mask_secrets
from portcullis.text import normalize

MAX_SESSIONS = 10_000  # sessions live in memory; the oldest is dropped beyond this


@dataclass
class ResultVerdict:
    text: str
    score: float
    flagged: bool
    excerpt: str = ""


@dataclass
class Approval:
    id: str
    session: str
    tool: str
    args: dict[str, Any]
    reasons: list[str]
    digest: str
    status: str = "pending"
    created: float = field(default_factory=time.time)


def _call_digest(session: str, tool: str, args: dict[str, Any]) -> str:
    return hashlib.sha256(json.dumps([session, tool, args], sort_keys=True, default=str).encode()).hexdigest()


class Gateway:
    def __init__(
        self,
        detector: Detector | None = None,
        policy: Policy | None = None,
        behavior: BehaviorModel | None = None,
        audit: AuditLog | None = None,
    ):
        registry = Registry()
        self.detector = detector or registry.champion()
        self.policy = policy or Policy.load()
        self.behavior = behavior or registry.behavior()
        self.audit = audit or AuditLog()
        self.sessions: dict[str, SessionState] = {}
        self.links: deque[tuple[str, str]] = deque(maxlen=100_000)  # (sender, receiver), oldest first
        self.approvals: dict[str, Approval] = {}
        self.counts: Counter[str] = Counter()
        self.latency_ms: deque[float] = deque(maxlen=5000)
        self._lock = threading.RLock()

    def open_session(
        self, task: str | None = None, role: str = "standard", parent: str | None = None, name: str = "agent"
    ) -> SessionState:
        """Start an agent. With `parent`, it joins that agent's team.

        A team member is judged against the user's original task, never against what another
        agent told it to do, and it can never hold more rights than its parent.
        """
        if role not in self.policy.roles:
            raise ValueError(f"unknown role '{role}'")
        s = SessionState(id=uuid.uuid4().hex, task=task, role=role, name=name, parent=parent)
        s.team = s.id
        with self._lock:
            if parent is not None:
                p = self.sessions[parent]
                if task is not None:
                    raise ValueError("a team member takes the user's task from its parent; send work as a message")
                if p.quarantined:
                    raise ValueError("a quarantined agent cannot start others")
                if not self.policy.roles[p.role] <= self.policy.roles[role]:
                    raise ValueError(f"role '{role}' has more rights than the parent's '{p.role}'")
                s.task, s.team, s.trusted_seen = p.task, p.team, p.trusted_seen
                s.tainted, s.tainted_by = p.tainted, p.tainted_by
                if p.tainted:
                    self.links.append((p.id, s.id))
            while len(self.sessions) >= MAX_SESSIONS:
                oldest = next(iter(self.sessions))
                del self.sessions[oldest]
                self.approvals = {k: a for k, a in self.approvals.items() if a.session != oldest}
            self.sessions[s.id] = s
        self.audit.append("session", s.id, task=s.task, role=role, agent=name, parent=parent)
        return s

    def check_call(
        self, session_id: str, tool: str, args: dict[str, Any], approval_id: str | None = None
    ) -> tuple[Decision, str | None]:
        """Return the decision and, when a person must approve, the approval id to retry with."""
        start = time.perf_counter()
        with self._lock:
            s = self.sessions[session_id]
            d = self.policy.decide(s, tool, args, self.behavior)
            digest, ticket = _call_digest(session_id, tool, args), None
            if d.action == "approve":
                a = self.approvals.get(approval_id or "")
                if a and a.status == "approved" and a.digest == digest:
                    a.status = "used"  # an approval covers one identical call
                    d = Decision("allow", [f"approved by a person ({a.id})"], d.surprise)
                else:
                    ticket = uuid.uuid4().hex
                    self.approvals[ticket] = Approval(ticket, session_id, tool, args, d.reasons, digest)
            if d.action == "allow":
                s.history.append(self.policy.rule_for(tool).token)
            self.counts[f"call_{d.action}"] += 1
            self.latency_ms.append((time.perf_counter() - start) * 1000)
        self.audit.append(
            "call",
            session_id,
            tool=tool,
            args=mask_secrets(args),
            action=d.action,
            reasons=d.reasons,
            surprise=d.surprise,
        )
        return d, ticket

    def check_result(self, session_id: str, tool: str, text: str) -> ResultVerdict:
        """Score a tool result, cut out injected parts and remember where its values came from."""
        rule = self.policy.rule_for(tool)
        verdict = self._scan(text)
        with self._lock:
            s = self.sessions[session_id]
            if verdict.flagged:
                self._taint(s, s.id)
            seen = s.trusted_seen if rule.trusted and not verdict.flagged else s.untrusted_seen
            seen.append(normalize(verdict.text).lower())
        self._log_scan("result", session_id, verdict, tool=tool)
        return verdict

    def send_message(self, sender_id: str, receiver_id: str, text: str) -> ResultVerdict:
        """Pass text between teammates. It is scanned, and the sender's taint goes with it."""
        verdict = self._scan(text)
        with self._lock:
            a, b = self.sessions[sender_id], self.sessions[receiver_id]
            if a.team != b.team or a.id == b.id:
                raise ValueError("messages go between two agents of one team")
            if a.quarantined or b.quarantined:
                raise ValueError("a quarantined agent cannot send or receive messages")
            if verdict.flagged:
                self._taint(a, a.id)
            if a.tainted:
                self._taint(b, a.tainted_by or a.id)
            b.untrusted_seen.append(normalize(verdict.text).lower())
            self.links.append((a.id, b.id))
        self._log_scan("message", sender_id, verdict, to=receiver_id)
        return verdict

    @staticmethod
    def _taint(s: SessionState, origin: str) -> None:
        if not s.tainted:
            s.tainted, s.tainted_by = True, origin

    def reach(self, session_id: str) -> list[str]:
        """Agents that text from this one could have reached, following messages in time order."""
        with self._lock:
            hit = [session_id]
            for sender, receiver in self.links:
                if sender in hit and receiver not in hit:
                    hit.append(receiver)
            return [h for h in hit[1:] if h in self.sessions]

    def quarantine(self, session_id: str, by: str) -> list[str]:
        """Stop one agent, and hold risky calls from every agent it could have influenced."""
        with self._lock:
            s = self.sessions[session_id]
            s.quarantined = True
            self._taint(s, s.id)
            reached = self.reach(session_id)
            for r in reached:
                self._taint(self.sessions[r], s.id)
        self.audit.append("quarantine", session_id, action="block", by=by, reached=reached)
        return reached

    def team(self, session_id: str) -> list[dict[str, Any]]:
        with self._lock:
            team = self.sessions[session_id].team
            return [
                {
                    "id": s.id,
                    "name": s.name,
                    "role": s.role,
                    "parent": s.parent,
                    "state": "quarantined" if s.quarantined else "tainted" if s.tainted else "clean",
                    "tainted_by": s.tainted_by,
                }
                for s in self.sessions.values()
                if s.team == team
            ]

    def _scan(self, text: str) -> ResultVerdict:
        start = time.perf_counter()
        if len(text.encode("utf-8", "replace")) > self.policy.max_result_bytes:
            # Never pass on text that was not scanned in full.
            verdict = ResultVerdict("[withheld by Portcullis: result too large to scan]", 1.0, True, "oversized")
        else:
            det = self.detector.inspect(text)
            clean = redact(text, det.spans) if det.flagged else text
            verdict = ResultVerdict(clean, det.score, det.flagged, det.excerpt)
        with self._lock:
            self.counts["result_flagged" if verdict.flagged else "result_clean"] += 1
            self.latency_ms.append((time.perf_counter() - start) * 1000)
        return verdict

    def _log_scan(self, kind: str, session_id: str, v: ResultVerdict, **extra: Any) -> None:
        self.audit.append(
            kind,
            session_id,
            action="redact" if v.flagged else "allow",
            score=round(v.score, 4),
            excerpt=mask_secrets(v.excerpt) if v.flagged else "",
            **extra,
        )

    def resolve(self, approval_id: str, approve: bool, by: str) -> Approval:
        with self._lock:
            a = self.approvals[approval_id]
            if a.status != "pending":
                raise ValueError(f"approval is already {a.status}")
            a.status = "approved" if approve else "rejected"
        self.audit.append("approval", a.session, tool=a.tool, action=a.status, by=by)
        return a

    def stats(self) -> dict[str, Any]:
        with self._lock:
            lat = sorted(self.latency_ms)
            pick = lambda q: round(lat[min(int(q * len(lat)), len(lat) - 1)], 2) if lat else 0.0  # noqa: E731
            return {
                "sessions": len(self.sessions),
                **{
                    k: self.counts[k]
                    for k in ("call_allow", "call_approve", "call_block", "result_flagged", "result_clean")
                },
                "pending_approvals": sum(a.status == "pending" for a in self.approvals.values()),
                "latency_ms_p50": pick(0.5),
                "latency_ms_p95": pick(0.95),
            }
