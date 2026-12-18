"""Model registry on disk: versioned weights, metrics, a champion pointer and rollback."""

from __future__ import annotations

import hashlib
import json
from pathlib import Path
from typing import Any

from portcullis.ml.behavior import BehaviorModel
from portcullis.ml.detector import Detector

DEFAULT_ROOT = Path(__file__).resolve().parent.parent / "data" / "models"


class Registry:
    def __init__(self, root: Path = DEFAULT_ROOT):
        self.root = Path(root)
        self.index_path = self.root / "registry.json"

    def index(self) -> dict[str, Any]:
        if self.index_path.exists():
            return json.loads(self.index_path.read_text())
        return {"champion": None, "previous": None, "versions": {}}

    def _write(self, idx: dict[str, Any]) -> None:
        tmp = self.index_path.with_suffix(".tmp")
        tmp.write_text(json.dumps(idx, indent=2) + "\n")
        tmp.replace(self.index_path)

    def register(self, model: Detector, metrics: dict[str, Any]) -> str:
        self.root.mkdir(parents=True, exist_ok=True)
        idx = self.index()
        version = f"v{len(idx['versions']) + 1}"
        path = self.root / f"detector-{version}.npz"
        model.save(path)
        idx["versions"][version] = {
            "file": path.name,
            "sha256": hashlib.sha256(path.read_bytes()).hexdigest(),
            "metrics": metrics,
        }
        self._write(idx)
        return version

    def promote(self, version: str) -> None:
        idx = self.index()
        if version not in idx["versions"]:
            raise KeyError(version)
        idx["previous"], idx["champion"] = idx["champion"], version
        self._write(idx)

    def rollback(self) -> str:
        idx = self.index()
        if not idx["previous"]:
            raise ValueError("there is no earlier champion to roll back to")
        self.promote(idx["previous"])
        return self.index()["champion"]

    def load(self, version: str) -> Detector:
        entry = self.index()["versions"][version]
        path = self.root / entry["file"]
        if hashlib.sha256(path.read_bytes()).hexdigest() != entry["sha256"]:
            raise RuntimeError(f"{path.name} does not match its registered SHA-256")
        return Detector.load(path)

    def champion(self) -> Detector:
        version = self.index()["champion"]
        if version is None:
            raise RuntimeError("no trained model found; run `portcullis train` first")
        return self.load(version)

    def behavior(self) -> BehaviorModel | None:
        path = self.root / "behavior.json"
        return BehaviorModel.load(path) if path.exists() else None
