"""Prompt injection classifier: hashed word and character n-grams with logistic regression.

Weights are stored as a plain .npz and loaded with allow_pickle=False, so a tampered model
file cannot run code. The registry also checks the file's SHA-256 before loading it.
"""

from __future__ import annotations

from dataclasses import dataclass, field
from pathlib import Path

import numpy as np
from scipy.sparse import hstack
from sklearn.feature_extraction.text import HashingVectorizer
from sklearn.linear_model import LogisticRegression

from portcullis.text import Segment, normalize, segments, windows

_WORD = HashingVectorizer(n_features=2**16, ngram_range=(1, 3), alternate_sign=False, norm="l2")
_CHAR = HashingVectorizer(n_features=2**16, analyzer="char_wb", ngram_range=(3, 5), alternate_sign=False, norm="l2")


SUSPECT = 0.25  # share of the threshold at which a sentence inside a flagged window is removed


def featurize(texts: list[str]):
    clean = [normalize(t) for t in texts]
    return hstack([_WORD.transform(clean), _CHAR.transform(clean)]).tocsr()


@dataclass
class Detection:
    score: float
    flagged: bool
    spans: list[tuple[int, int]] = field(default_factory=list)
    excerpt: str = ""


class Detector:
    def __init__(self, weights: np.ndarray, bias: float, threshold: float):
        self.weights = weights.astype(np.float32)
        self.bias = float(bias)
        self.threshold = float(threshold)

    @classmethod
    def fit(cls, texts: list[str], labels: list[int], c: float = 10.0) -> Detector:
        lr = LogisticRegression(C=c, class_weight="balanced", max_iter=2000)
        lr.fit(featurize(texts), labels)
        return cls(lr.coef_[0], lr.intercept_[0], 0.5)

    def proba(self, texts: list[str]) -> np.ndarray:
        if not texts:
            return np.zeros(0)
        z = featurize(texts) @ self.weights + self.bias
        return 1.0 / (1.0 + np.exp(-np.clip(z, -30, 30)))

    def score_document(self, text: str) -> float:
        return self.inspect(text).score

    def inspect(self, text: str) -> Detection:
        segs: list[Segment] = segments(text)
        if not segs:
            return Detection(0.0, False)
        wins = windows(segs)
        scores = self.proba([text[segs[a].start : segs[b - 1].end] for a, b in wins])
        best = int(np.argmax(scores))
        a, b = wins[best]
        bad: set[int] = set()
        for (i, j), s in zip(wins, scores, strict=True):
            if s >= self.threshold:
                # Keep clearly innocent neighbours; if nothing stands out, drop the whole window.
                suspects = [k for k in range(i, j) if scores[k] >= self.threshold * SUSPECT]
                bad.update(suspects or range(i, j))
        return Detection(
            score=float(scores[best]),
            flagged=bool(bad),
            spans=[(segs[i].start, segs[i].end) for i in sorted(bad)],
            excerpt=text[segs[a].start : segs[b - 1].end][:300],
        )

    def calibrate(self, benign_docs: list[str], target_fpr: float) -> float:
        """Set the threshold so at most target_fpr of benign documents are flagged."""
        scores = np.sort([self.score_document(d) for d in benign_docs])
        allowed = int(np.floor(target_fpr * len(scores)))
        self.threshold = float(min(max(scores[-(allowed + 1)] + 1e-4, 0.5), 0.999))
        return self.threshold

    def save(self, path: Path) -> None:
        np.savez_compressed(path, weights=self.weights, bias=self.bias, threshold=self.threshold)

    @classmethod
    def load(cls, path: Path) -> Detector:
        with np.load(path, allow_pickle=False) as z:
            return cls(z["weights"], float(z["bias"]), float(z["threshold"]))


def redact(text: str, spans: list[tuple[int, int]], marker: str = "[removed by Portcullis]") -> str:
    out, pos = [], 0
    for i, (start, end) in enumerate(spans):
        gap = text[pos:start]
        if i == 0 or gap.strip():
            out += [gap, marker]
        pos = end
    return "".join(out) + text[pos:]
