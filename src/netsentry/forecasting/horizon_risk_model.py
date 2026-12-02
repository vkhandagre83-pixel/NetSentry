"""Model B - per-class probability that the risk appears in the next horizon.

Ek binary classifier per risk class (multi-label). Ek hi window mein C2 aur
exfiltration dono active ho sakte hain, isliye independent classifiers.
"""

from __future__ import annotations

from pathlib import Path
from typing import Any, Sequence

import numpy as np

FEATURE_KEYS: tuple[str, ...] = (
    "packets",
    "bytes",
    "avg_bytes",
    "bytes_sent",
    "bytes_recv",
    "unique_dst_ips",
    "unique_dst_ports",
    "unique_src_ports",
    "connections",
    "syn_packets",
    "rst_packets",
    "syn_ratio",
    "tcp_packets",
    "udp_packets",
    "icmp_packets",
    "auth_service_attempts",
    "remote_admin_attempts",
    "dns_queries",
    "dns_unique_names",
    "dns_max_qname_len",
    "dns_avg_entropy",
    "dns_long_query_ratio",
    "ports_per_second",
    "new_dst_ips",
)


def vectorize(features: dict[str, float]) -> np.ndarray:
    return np.array(
        [float(np.log1p(max(0.0, float(features.get(key, 0.0) or 0.0)))) for key in FEATURE_KEYS],
        dtype=float,
    )


class HorizonRiskModel:
    def __init__(self, settings: dict[str, Any] | None = None) -> None:
        cfg = settings or {}
        self.classes: list[str] = list(cfg.get("classes") or [])
        self.n_estimators = int(cfg.get("n_estimators", 200))
        self.max_depth = int(cfg.get("max_depth", 12))
        self.random_state = int(cfg.get("random_state", 42))
        self.min_samples_per_class = int(cfg.get("min_samples_per_class", 40))
        self.horizon_seconds = int(cfg.get("horizon_seconds", 600))

        self.models: dict[str, Any] = {}
        self.class_metrics: dict[str, dict] = {}
        self.skipped: dict[str, str] = {}
        self.samples = 0

    # ------------------------------------------------------------------- fit --
    def fit(self, X: np.ndarray, labels: dict[str, np.ndarray]) -> dict:
        from sklearn.ensemble import RandomForestClassifier

        self.models.clear()
        self.class_metrics.clear()
        self.skipped.clear()
        self.samples = int(len(X))

        for name in self.classes:
            y = labels.get(name)
            if y is None:
                self.skipped[name] = "no labels"
                continue

            mask = y >= 0  # -1 = unknown outcome -> exclude
            y_clean = y[mask]
            X_clean = X[mask]
            positives = int((y_clean == 1).sum())

            if len(y_clean) < self.min_samples_per_class or positives < 5:
                self.skipped[name] = f"insufficient samples (n={len(y_clean)}, pos={positives})"
                continue

            model = RandomForestClassifier(
                n_estimators=self.n_estimators,
                max_depth=self.max_depth,
                random_state=self.random_state,
                n_jobs=1,
                class_weight="balanced_subsample",
            )
            model.fit(X_clean, y_clean)
            self.models[name] = model
            self.class_metrics[name] = {
                "samples": int(len(y_clean)),
                "positives": positives,
                "positive_rate": round(positives / max(1, len(y_clean)), 4),
            }

        return {
            "trained_classes": sorted(self.models),
            "skipped_classes": self.skipped,
            "samples": self.samples,
        }

    # --------------------------------------------------------------- predict --
    def predict(self, features: dict[str, float]) -> dict[str, float]:
        if not self.models:
            return {}
        row = vectorize(features).reshape(1, -1)
        result: dict[str, float] = {}
        for name, model in self.models.items():
            try:
                result[name] = round(float(model.predict_proba(row)[0][1]), 4)
            except Exception:  # pragma: no cover
                continue
        return result

    # -------------------------------------------------------------------- io --
    def save(self, path: Path | str) -> Path:
        import joblib

        target = Path(path)
        target.parent.mkdir(parents=True, exist_ok=True)
        joblib.dump(
            {
                "models": self.models,
                "classes": self.classes,
                "class_metrics": self.class_metrics,
                "skipped": self.skipped,
                "samples": self.samples,
                "feature_keys": list(FEATURE_KEYS),
                "horizon_seconds": self.horizon_seconds,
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
        if list(payload.get("feature_keys", [])) != list(FEATURE_KEYS):
            return False
        self.models = payload.get("models") or {}
        self.classes = payload.get("classes") or self.classes
        self.class_metrics = payload.get("class_metrics") or {}
        self.skipped = payload.get("skipped") or {}
        self.samples = int(payload.get("samples", 0))
        self.horizon_seconds = int(payload.get("horizon_seconds", self.horizon_seconds))
        return bool(self.models)

    def status(self) -> dict:
        return {
            "available": bool(self.models),
            "trained_classes": sorted(self.models),
            "skipped_classes": self.skipped,
            "metrics": self.class_metrics,
            "samples": self.samples,
            "horizon_seconds": self.horizon_seconds,
        }
