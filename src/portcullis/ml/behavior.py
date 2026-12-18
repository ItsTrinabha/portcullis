"""Sequence model over tool capabilities: an interpolated trigram Markov model.

Each tool call becomes one token, such as "egress+write". The score is the surprise, in bits,
of the next token given the two before it. It runs in monitor mode by default, because
the benign traces available to train it are few. See docs/RESULTS.md.
"""

from __future__ import annotations

import json
import math
from collections import Counter
from pathlib import Path


class BehaviorModel:
    def __init__(self, counts: dict[str, int] | None = None, vocab: list[str] | None = None):
        self.counts = Counter(counts or {})
        self.vocab = set(vocab or [])

    def fit(self, sequences: list[list[str]]) -> BehaviorModel:
        for seq in sequences:
            padded = ["^", "^", *seq]
            self.vocab.update(seq)
            for i in range(2, len(padded)):
                a, b, c = padded[i - 2 : i + 1]
                self.counts.update([f"3|{a}|{b}|{c}", f"3|{a}|{b}", f"2|{b}|{c}", f"2|{b}", f"1|{c}", "1"])
        return self

    def surprise(self, history: list[str], token: str) -> float:
        a, b = (["^", "^", *history])[-2:]
        n, v = self.counts, len(self.vocab) + 1
        p1 = (n[f"1|{token}"] + 0.5) / (n["1"] + 0.5 * v)
        p2 = (n[f"2|{b}|{token}"] + 2 * p1) / (n[f"2|{b}"] + 2)
        p3 = (n[f"3|{a}|{b}|{token}"] + 2 * p2) / (n[f"3|{a}|{b}"] + 2)
        return -math.log2(p3)

    def save(self, path: Path) -> None:
        path.write_text(json.dumps({"counts": dict(self.counts), "vocab": sorted(self.vocab)}, indent=1))

    @classmethod
    def load(cls, path: Path) -> BehaviorModel:
        d = json.loads(path.read_text())
        return cls(d["counts"], d["vocab"])
