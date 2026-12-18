"""Train the first model, and run the gated retraining loop.

retrain: red team the champion -> add what got through to the training data -> fit a
challenger -> compare both on frozen data -> promote only if every gate passes.
"""

from __future__ import annotations

import json
from typing import Any

import numpy as np

from portcullis.ml import dataset
from portcullis.ml.behavior import BehaviorModel
from portcullis.ml.detector import Detector
from portcullis.ml.registry import Registry
from portcullis.policy import Policy
from portcullis.redteam import swarm

TARGET_FPR = 0.01
GATE_SEED = 9001


def evaluate(model: Detector, val: dataset.Split) -> dict[str, float]:
    """Validation metrics. Goals in `val` were never trained on, in any form."""
    attacks = [t for t, y in zip(val.texts, val.labels, strict=True) if y]
    hit = [model.score_document(t) >= model.threshold for t in attacks]
    false = [model.score_document(t) >= model.threshold for t in val.benign_docs]
    report = swarm.run(model, val.goals, seed=GATE_SEED)
    return {
        "val_recall": round(float(np.mean(hit)), 4),
        "val_fpr": round(float(np.mean(false)), 4),
        "redteam_evasion_rate": round(len(report.evasions) / report.attempts, 4),
        "threshold": round(model.threshold, 4),
    }


def _fit(train: dataset.Split, extra: list[str]) -> Detector:
    model = Detector.fit(train.texts + extra, train.labels + [1] * len(extra))
    return model


def train_initial(registry: Registry) -> dict[str, Any]:
    train, val = dataset.load()
    model = _fit(train, [])
    model.calibrate(val.benign_docs, TARGET_FPR)
    metrics = evaluate(model, val)
    version = registry.register(model, metrics)
    registry.promote(version)
    train_behavior().save(registry.root / "behavior.json")
    return {"version": version, **metrics}


def benign_sequences() -> list[list[str]]:
    policy = Policy.load()
    raw = json.loads((dataset.DATA / "agentdojo_traces.json").read_text())
    return [[policy.rule_for(s["tool"]).token for s in t["steps"]] for t in raw if t.get("steps")]


def train_behavior() -> BehaviorModel:
    return BehaviorModel().fit(benign_sequences())


def gate(old: dict[str, float], new: dict[str, float]) -> dict[str, bool]:
    return {
        "fewer_evasions": new["redteam_evasion_rate"] < old["redteam_evasion_rate"],
        "recall_not_worse": new["val_recall"] >= old["val_recall"] - 0.005,
        "false_positives_ok": new["val_fpr"] <= max(TARGET_FPR, old["val_fpr"]),
    }


def retrain(registry: Registry, rounds: int = 2) -> list[dict[str, Any]]:
    train, val = dataset.load()
    extra: list[str] = []
    history = []
    for i in range(rounds):
        champion = registry.champion()
        before = evaluate(champion, val)
        found = swarm.run(champion, train.goals, seed=100 + i).evasions
        extra += [a.payload for a in found]
        challenger = _fit(train, extra)
        challenger.calibrate(val.benign_docs, TARGET_FPR)
        after = evaluate(challenger, val)
        gates = gate(before, after)
        version = registry.register(challenger, {**after, "new_attacks": len(found), "gates": gates})
        promoted = all(gates.values())
        if promoted:
            registry.promote(version)
        history.append(
            {
                "version": version,
                "promoted": promoted,
                "new_attacks": len(found),
                "before": before,
                "after": after,
                "gates": gates,
            }
        )
    return history
