"""Model A - immediate next observed event (dashboard-level insight).

Input : last N event labels for an entity + current numeric context
Output: most likely next label + probability, plus top-3

Representation: bag-of-labels over the recent sequence (counts clipped) concatenated
with log1p numeric context. Simple, fast, and explainable enough for a lab prototype.
"""

from __future__ import annotations

from collections import Counter
from pathlib import Path
from typing import Any, Sequence

import numpy as np

NUMERIC_CONTEXT = (
    "packets",
    "unique_dst_ports",
    "unique_dst_ips",
    "syn_ratio",
    "dns_queries",
    "bytes_sent",
    "connections",
)


class NextEventModel:
    def __init__(self, settings: dict[str, Any] | None = None) -> None:
        cfg = settings or {}
        self.sequence_length = int(cfg.get("sequence_length", 15))
        self.n_estimators = int(cfg.get("n_estimators", 200))
        self.max_depth = int(cfg.get("max_depth", 16))
        self.random_state = int(cfg.get("random_state", 42))
        self.min_accuracy = float(cfg.get("min_accuracy", 0.35))

        self.model = None
        self.vocabulary: list[str] = []
        self.accuracy: float | None = None
        self.samples = 0

    # ------------------------------------------------------------- encoding --
    def encode(self, sequence: Sequence[str], features: dict[str, float]) -> np.ndarray:
        tail = list(sequence)[-self.sequence_length :]
        counts = Counter(tail)
        label_block = [counts.get(label, 0) / max(1, len(tail)) for label in self.vocabulary]
        numeric_block = [float(np.log1p(max(0.0, float(features.get(key, 0.0) or 0.0)))) for key in NUMERIC_CONTEXT]
        return np.array(label_block + numeric_block, dtype=float)

    def _matrix(self, sequences: Sequence[Sequence[str]], features: Sequence[dict]) -> np.ndarray:
        return np.vstack(
            [self.encode(seq, feat) for seq, feat in zip(sequences, features, strict=True)]
        )

    # ------------------------------------------------------------------- fit --
    def fit(
        self,
        sequences: Sequence[Sequence[str]],
        features: Sequence[dict[str, float]],
        targets: Sequence[str],
    ) -> dict:
        from sklearn.ensemble import RandomForestClassifier
        from sklearn.model_selection import train_test_split

        self.vocabulary = sorted({str(label) for label in targets})
        if len(self.vocabulary) < 2:
            raise ValueError("Model A ke liye kam az kam 2 event classes chahiye")

        X = self._matrix(sequences, features)
        y = np.array([str(t) for t in targets])

        if len(y) >= 200:
            try:
                X_tr, X_te, y_tr, y_te = train_test_split(
                    X, y, test_size=0.2, random_state=self.random_state, stratify=y
                )
            except ValueError:
                # bahut rare class -> stratify possible nahi, plain split
                X_tr, X_te, y_tr, y_te = train_test_split(
                    X, y, test_size=0.2, random_state=self.random_state
                )
        else:
            X_tr, X_te, y_tr, y_te = X, X, y, y

        model = RandomForestClassifier(
            n_estimators=self.n_estimators,
            max_depth=self.max_depth,
            random_state=self.random_state,
            n_jobs=1,
        )
        model.fit(X_tr, y_tr)
        self.accuracy = float(model.score(X_te, y_te))
        self.model = model
        self.samples = len(y)
        return {"accuracy": round(self.accuracy, 4), "classes": len(self.vocabulary), "samples": self.samples}

    # --------------------------------------------------------------- predict --
    def predict(self, sequence: Sequence[str], features: dict[str, float]) -> dict:
        if self.model is None:
            return {"available": False}
        vector = self.encode(sequence, features).reshape(1, -1)
        probabilities = self.model.predict_proba(vector)[0]
        classes = list(self.model.classes_)
        ranked = sorted(
            zip(classes, probabilities, strict=True), key=lambda item: item[1], reverse=True
        )
        return {
            "available": True,
            "next_event": ranked[0][0],
            "probability": round(float(ranked[0][1]), 4),
            "top3": [
                {"event": str(name), "probability": round(float(prob), 4)} for name, prob in ranked[:3]
            ],
        }

    # -------------------------------------------------------------------- io --
    def save(self, path: Path | str) -> Path:
        import joblib

        target = Path(path)
        target.parent.mkdir(parents=True, exist_ok=True)
        joblib.dump(
            {
                "model": self.model,
                "vocabulary": self.vocabulary,
                "accuracy": self.accuracy,
                "samples": self.samples,
                "sequence_length": self.sequence_length,
            },
            target,
        )
        return target

    def load(self, path: Path | str) -> bool:
        import joblib

        target = Path(path)
        if not target.exists():
            return False
        try:
            payload = joblib.load(target)
        except Exception:
            return False
        if payload.get("model") is None:
            return False
        accuracy = payload.get("accuracy")
        if accuracy is not None and float(accuracy) < self.min_accuracy:
            return False
        self.model = payload["model"]
        self.vocabulary = list(payload.get("vocabulary", []))
        self.accuracy = accuracy
        self.samples = int(payload.get("samples", 0))
        self.sequence_length = int(payload.get("sequence_length", self.sequence_length))
        return True

    def status(self) -> dict:
        return {
            "available": self.model is not None,
            "accuracy": None if self.accuracy is None else round(self.accuracy, 4),
            "classes": len(self.vocabulary),
            "samples": self.samples,
        }
