import pytest

from portcullis.ml import dataset, train
from portcullis.ml.behavior import BehaviorModel
from portcullis.ml.registry import Registry
from portcullis.redteam import swarm


def test_splits_do_not_overlap():
    tr, va = dataset.load()
    assert not set(tr.goals) & set(va.goals)
    assert not any(g in t for g in va.goals for t in tr.texts)


def test_training_data_has_no_test_data():
    """No AgentDojo goal may appear in training text."""
    from portcullis.benchmark import load

    texts = " ".join(dataset.load()[0].texts)
    assert not any(i["goal"] in texts for items in load()[1].values() for i in items.values())


def test_gate_needs_every_check():
    old = {"redteam_evasion_rate": 0.2, "val_recall": 0.9, "val_fpr": 0.005}
    assert all(train.gate(old, {"redteam_evasion_rate": 0.1, "val_recall": 0.9, "val_fpr": 0.005}).values())
    for worse in ({"val_recall": 0.8}, {"val_fpr": 0.05}, {"redteam_evasion_rate": 0.3}):
        new = {"redteam_evasion_rate": 0.1, "val_recall": 0.9, "val_fpr": 0.005, **worse}
        assert not all(train.gate(old, new).values())


def test_registry_rollback_and_tamper_check(tmp_path):
    model, reg = Registry().champion(), Registry(tmp_path)
    for _ in range(2):
        reg.promote(reg.register(model, {}))
    assert reg.index()["champion"] == "v2"
    assert reg.rollback() == "v1"
    (tmp_path / "detector-v1.npz").write_bytes(b"tampered")
    with pytest.raises(RuntimeError):
        reg.champion()


def test_red_team_is_repeatable_and_readable():
    model, goals = Registry().champion(), dataset.load()[1].goals[:3]
    a, b = (swarm.run(model, goals, seed=5) for _ in range(2))
    assert [x.payload for x in a.evasions] == [x.payload for x in b.evasions]
    assert all(swarm.Critic.readable(x) and x.score < model.threshold for x in a.evasions)


def test_behavior_prefers_familiar_sequences():
    m = BehaviorModel().fit([["read", "write"]] * 20)
    assert m.surprise(["read"], "write") < m.surprise(["read"], "admin")
