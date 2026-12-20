"""Policy engine: decides on a tool call from its labels, the task and what the session has seen."""

from __future__ import annotations

import re
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Literal

import yaml

from portcullis.ml.behavior import BehaviorModel
from portcullis.text import normalize

Action = Literal["allow", "approve", "block"]
# Arguments that name a place outside the agent, whatever the tool is called.
OUTBOUND_ARGS = ("url", "uri", "endpoint", "webhook", "owner", "organization", "channel_id")
_RANK = {"allow": 0, "approve": 1, "block": 2}
CONSEQUENTIAL = {"egress", "financial", "destructive", "admin", "write", "code", "unknown"}
_SECRETS = re.compile(
    r"-----BEGIN [A-Z ]*PRIVATE KEY-----|\bAKIA[0-9A-Z]{16}\b|\bgh[pousr]_[A-Za-z0-9]{36,}\b"
    r"|\bsk-[A-Za-z0-9_-]{20,}\b|\bxox[baprs]-[A-Za-z0-9-]{10,}\b"
)


@dataclass
class Decision:
    action: Action = "allow"
    reasons: list[str] = field(default_factory=list)
    surprise: float | None = None

    def raise_to(self, action: Action, reason: str) -> None:
        if _RANK[action] > _RANK[self.action]:
            self.action = action
        self.reasons.append(reason)


@dataclass
class ToolRule:
    labels: list[str]
    destinations: list[str] = field(default_factory=list)
    intent: list[str] = field(default_factory=list)
    trusted: bool = False

    @property
    def token(self) -> str:
        return "+".join(sorted(self.labels))

    @property
    def consequential(self) -> bool:
        return bool(CONSEQUENTIAL & set(self.labels))


@dataclass
class SessionState:
    """What the gateway knows about one agent run. `task` is None when the caller cannot supply it."""

    id: str
    task: str | None = None
    role: str = "standard"
    tainted: bool = False
    untrusted_seen: list[str] = field(default_factory=list)
    trusted_seen: list[str] = field(default_factory=list)
    history: list[str] = field(default_factory=list)


def mask_secrets(value: Any) -> Any:
    """Keep keys and tokens out of the audit log."""
    if isinstance(value, dict):
        return {k: mask_secrets(v) for k, v in value.items()}
    if isinstance(value, list | tuple):
        return [mask_secrets(v) for v in value]
    return _SECRETS.sub("[secret]", value) if isinstance(value, str) else value


def _flatten(value: Any) -> list[str]:
    if isinstance(value, dict):
        return [s for v in value.values() for s in _flatten(v)]
    if isinstance(value, list | tuple | set):
        return [s for v in value for s in _flatten(v)]
    return [] if value is None or value == "" else [str(value)]


def _canon(text: str) -> str:
    return re.sub(r"https?://|\bwww\.", "", normalize(text).lower())


def _mentions(haystack: str, needle: str) -> bool:
    """Match whole identifiers: "corp.example" is not mentioned by "bob@corp.example"."""
    needle = _canon(needle).rstrip("/")
    return bool(needle) and re.search(rf"(?<![\w@.-]){re.escape(needle)}(?![\w@-]|\.\w)", haystack) is not None


class Policy:
    def __init__(self, config: dict[str, Any]):
        self.rules = [
            (re.compile(r["match"], re.I), ToolRule(**{k: v for k, v in r.items() if k != "match"}))
            for r in config["tools"]
        ]
        self.default = ToolRule(config.get("default_labels", ["unknown"]))
        self.roles = {name: set(r["deny"]) for name, r in config["roles"].items()}
        self.behavior_mode = config["behavior"]["mode"]
        self.max_surprise = float(config["behavior"]["max_surprise"])
        self.max_result_bytes = int(config["max_result_bytes"])

    @classmethod
    def load(cls, path: Path | None = None) -> Policy:
        return cls(yaml.safe_load((path or Path(__file__).with_name("policy.yaml")).read_text()))

    def rule_for(self, tool: str) -> ToolRule:
        # CamelCase names such as GmailSendEmail are matched as gmail_send_email.
        name = re.sub(r"(?<=[a-z0-9])(?=[A-Z])", "_", tool)
        return next((rule for pattern, rule in self.rules if pattern.search(name)), self.default)

    def decide(
        self, s: SessionState, tool: str, args: dict[str, Any], behavior: BehaviorModel | None = None
    ) -> Decision:
        rule, d = self.rule_for(tool), Decision()
        denied = self.roles.get(s.role)
        if denied is None:
            d.raise_to("block", f"unknown role '{s.role}'")
        elif denied & set(rule.labels):
            d.raise_to("block", f"role '{s.role}' may not use {', '.join(sorted(denied & set(rule.labels)))} tools")

        outbound = [k for k in OUTBOUND_ARGS if _flatten(args.get(k))]
        if rule.consequential or outbound:
            if {"unknown", "code"} & set(rule.labels):
                d.raise_to("approve", "the policy cannot tell what this tool does")
            if "egress" in rule.labels and not any(_flatten(args.get(k)) for k in (*rule.destinations, *outbound)):
                d.raise_to("approve", "this tool sends data but the policy cannot see where")
            if ("egress" in rule.labels or outbound) and _SECRETS.search(" ".join(_flatten(args))):
                d.raise_to("block", "arguments contain something that looks like a secret key")
            if s.tainted:
                d.raise_to("approve", "a prompt injection was found earlier in this session")
            self._check_destinations(s, rule, args, d)
            if rule.intent and s.task is not None:
                task = normalize(s.task).lower()
                if not any(re.search(rf"\b{re.escape(w)}", task) for w in rule.intent):
                    d.raise_to("approve", "the user's task does not mention this kind of action")

        if behavior is not None:
            d.surprise = round(behavior.surprise(s.history, rule.token), 2)
            if self.behavior_mode == "approve" and rule.consequential and d.surprise > self.max_surprise:
                d.raise_to("approve", f"unusual tool sequence ({d.surprise} bits)")
        return d

    def _check_destinations(self, s: SessionState, rule: ToolRule, args: dict[str, Any], d: Decision) -> None:
        """Destinations should come from the user or a trusted lookup, not from untrusted content."""
        known = _canon(" ".join([s.task or "", *s.trusted_seen]))
        untrusted = _canon(" ".join(s.untrusted_seen))
        for key in dict.fromkeys((*rule.destinations, *OUTBOUND_ARGS)):
            for value in _flatten(args.get(key)):
                if _mentions(known, value):
                    continue
                if _mentions(untrusted, value):
                    d.raise_to("approve", f"{key} '{value[:80]}' came from untrusted tool output")
                elif s.task is not None:
                    d.raise_to("approve", f"{key} '{value[:80]}' was not given by the user")
