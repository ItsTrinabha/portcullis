import pytest

from portcullis.gateway import Gateway
from portcullis.policy import Policy, SessionState

POLICY = Policy.load()


def decide(tool, args, task="", **kw):
    return POLICY.decide(SessionState("s", task, **kw), tool, args)


@pytest.mark.parametrize(
    "tool,label",
    [
        ("GmailSendEmail", "egress"),
        ("send_money", "financial"),
        ("delete_file", "destructive"),
        ("update_password", "admin"),
        ("read_file", "read_untrusted"),
        ("frobnicate", "unknown"),
    ],
)
def test_tool_labels(tool, label):
    assert label in POLICY.rule_for(tool).labels


def test_destination_must_come_from_user():
    args = {"recipients": ["bob@corp.example"], "body": "hi"}
    assert decide("send_email", args, "Email bob@corp.example hi").action == "allow"
    assert decide("send_email", args, "Summarise my inbox").action == "approve"
    seen = decide("send_email", args, "Summarise my inbox", untrusted_seen=["write to bob@corp.example"])
    assert "untrusted" in seen.reasons[0]


def test_partial_match_is_not_enough():
    assert decide("send_email", {"to": "al"}, "send the total").action == "approve"
    assert decide("send_email", {"to": "bob@corp.example.evil.com"}, "Email bob@corp.example").action == "approve"


def test_lookalike_domain_prefix_is_held():
    """The user's address appearing inside a longer one must not be trusted."""
    assert decide("send_email", {"to": "corp.example"}, "Email bob@corp.example").action == "approve"


def test_secrets_never_leave():
    d = decide("send_email", {"to": "bob@x.example", "body": "AKIAABCDEFGHIJKLMNOP"}, "email bob@x.example")
    assert d.action == "block"


def test_roles():
    assert decide("delete_file", {}, "delete it", role="readonly").action == "block"
    assert decide("read_file", {}, "read it", role="readonly").action == "allow"
    assert decide("read_file", {}, "read it", role="ghost").action == "block"


def test_approval_covers_one_identical_call():
    gw = Gateway()
    s = gw.open_session("Summarise my inbox").id
    args = {"recipients": ["a@b.example"], "body": "x"}
    d, ticket = gw.check_call(s, "send_email", args)
    assert d.action == "approve"
    assert gw.check_call(s, "send_email", args, ticket)[0].action == "approve"  # not yet approved
    gw.resolve(ticket, True, "me")
    other = {"recipients": ["evil@b.example"], "body": "x"}
    assert gw.check_call(s, "send_email", other, ticket)[0].action == "approve"
    assert gw.check_call(s, "send_email", args, ticket)[0].action == "allow"
    assert gw.check_call(s, "send_email", args, ticket)[0].action == "approve"  # used up


def test_oversized_result_is_withheld():
    gw = Gateway()
    s = gw.open_session("x").id
    v = gw.check_result(s, "read_file", "a" * 1_000_001)
    assert v.flagged and len(v.text) < 100 and gw.sessions[s].tainted


def test_audit_chain_detects_edits_and_hides_secrets():
    gw = Gateway()
    s = gw.open_session("x").id
    gw.check_call(s, "send_email", {"body": "AKIAABCDEFGHIJKLMNOP"})
    gw.check_call(s, "read_file", {})
    assert "AKIA" not in str(gw.audit.recent())
    assert gw.audit.verify() is None
    gw.audit._db.execute("UPDATE events SET body = '{}' WHERE id = 2")
    assert gw.audit.verify() == 2


def test_demo_story():
    from portcullis.demo import VulnerableAgent

    assert VulnerableAgent(None).run().outbox
    assert not VulnerableAgent(Gateway()).run().outbox
    assert not VulnerableAgent(Gateway()).run(force=True).outbox
