"""Isolation Forest anomaly scoring with an automatic warm-up baseline.

Design: `min_samples` feature vectors are buffered first, then the model is
fitted. After that it refits every `retrain_interval_seconds` so that
baseline drift is handled. The raw decision score is mapped to 0-100 from the
p1/p99 of the training distribution.
"""

from __future__ import annotations

import threading
from collections import deque
from pathlib import Path

import numpy as np

from ..logging_setup import get_logger
from ..utils import clamp, now_ts

log = get_logger("detection.anomaly")

# Stable vector order - the model trains on exactly this order.
NUMERIC_FEATURE_KEYS: tuple[str, ...] = (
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
    "syn_ratio",
    "rst_packets",
    "tcp_packets",
    "udp_packets",
    "icmp_packets",
    "auth_service_attempts",
    "remote_admin_attempts",
    "dns_queries",
    "dns_unique_names",
    "dns_max_qname_len",
    "dns_avg_entropy",
    "interval_cv",
    "avg_flow_bytes",
    "new_dst_ips",
)


def vectorize(features: dict[str, float]) -> np.ndarray:
    """log1p transform -> large counters do not destabilise the model."""
    return np.array(
        [float(np.log1p(max(0.0, float(features.get(key, 0.0) or 0.0)))) for key in NUMERIC_FEATURE_KEYS],
        dtype=float,
    )


class AnomalyDetector:
    def __init__(self, settings, models_dir: Path | None = None) -> None:
        self.cfg = settings
        self.model_path = (Path(models_dir) / "anomaly_model.joblib") if models_dir else None
        self._model = None
        self._lo = 0.0
        self._hi = 1.0
        self._buffer: deque[np.ndarray] = deque(maxlen=max(2000, int(settings.min_samples) * 4))
        self._lock = threading.RLock()
        self._fitted_at = 0.0
        self._trained_samples = 0
        self._state = "warming_up"
        self.load()

    # ------------------------------------------------------------------- fit --
    def observe(self, features: dict[str, float]) -> None:
        if not self.cfg.enabled:
            return
        with self._lock:
            self._buffer.append(vectorize(features))

    def maybe_fit(self, force: bool = False) -> bool:
        if not self.cfg.enabled:
            return False
        with self._lock:
            if len(self._buffer) < int(self.cfg.min_samples):
                # A model loaded from disk is ready even though this process has not
                # buffered `min_samples` vectors yet. Downgrading the state to
                # "warming_up" here is what made a restart look like a cold start
                # (40/300) while a trained model was actually scoring every event.
                if self._model is None:
                    self._state = "warming_up"
                return False
            if not force and self._model is not None:
                if now_ts() - self._fitted_at < float(self.cfg.retrain_interval_seconds):
                    return False
            data = np.vstack(list(self._buffer))
            return self._fit_locked(data)

    def _fit_locked(self, data: np.ndarray) -> bool:
        try:
            from sklearn.ensemble import IsolationForest

            model = IsolationForest(
                n_estimators=int(self.cfg.n_estimators),
                contamination=float(self.cfg.contamination),
                random_state=int(self.cfg.random_state),
                n_jobs=1,
            )
            model.fit(data)
            raw = -model.decision_function(data)
            self._lo = float(np.percentile(raw, 1))
            self._hi = float(np.percentile(raw, 99))
            if self._hi <= self._lo:
                self._hi = self._lo + 1e-6
            self._model = model
            self._fitted_at = now_ts()
            self._trained_samples = len(data)
            self._state = "ready"
            self.save()
            log.info("Anomaly model fit: %d samples (lo=%.4f hi=%.4f)", len(data), self._lo, self._hi)
            return True
        except Exception as exc:  # pragma: no cover
            self._state = f"error: {exc}"
            log.warning("Anomaly model fit fail: %s", exc)
            return False

    @property
    def is_ready(self) -> bool:
        """Is the model trained? If not, the anomaly score is treated as absent."""
        return bool(self.cfg.enabled) and self._model is not None

    # ----------------------------------------------------------------- score --
    def score(self, features: dict[str, float]) -> float:
        if not self.cfg.enabled:
            return 0.0
        with self._lock:
            model = self._model
            lo, hi = self._lo, self._hi
        if model is None:
            return 0.0
        try:
            raw = float(-model.decision_function([vectorize(features)])[0])
        except Exception:  # pragma: no cover
            return 0.0
        if hi <= lo:
            return 0.0
        return round(clamp(((raw - lo) / (hi - lo)) * 100.0), 2)

    # ------------------------------------------------------------------- io ---
    def save(self) -> None:
        if not self.model_path or self._model is None:
            return
        try:
            import joblib

            self.model_path.parent.mkdir(parents=True, exist_ok=True)
            joblib.dump(
                {
                    "model": self._model,
                    "lo": self._lo,
                    "hi": self._hi,
                    "keys": list(NUMERIC_FEATURE_KEYS),
                    "fitted_at": self._fitted_at,
                    "samples": self._trained_samples,
                },
                self.model_path,
            )
        except Exception as exc:  # pragma: no cover
            log.debug("anomaly model save fail: %s", exc)

    def load(self) -> bool:
        if not self.model_path or not self.model_path.exists():
            return False
        try:
            import joblib

            payload = joblib.load(self.model_path)
            if list(payload.get("keys", [])) != list(NUMERIC_FEATURE_KEYS):
                log.info("Ignored an old anomaly model (feature set changed)")
                return False
            self._model = payload["model"]
            self._lo = float(payload.get("lo", 0.0))
            self._hi = float(payload.get("hi", 1.0))
            self._fitted_at = float(payload.get("fitted_at", 0.0))
            self._trained_samples = int(payload.get("samples", 0))
            self._state = "ready"
            log.info("Anomaly model loaded (%d samples)", self._trained_samples)
            return True
        except Exception as exc:  # pragma: no cover
            log.debug("anomaly model load fail: %s", exc)
            return False

    # ---------------------------------------------------------------- status --
    def status(self) -> dict:
        with self._lock:
            return {
                "enabled": bool(self.cfg.enabled),
                "state": self._state,
                "samples_buffered": len(self._buffer),
                "min_samples": int(self.cfg.min_samples),
                "trained_samples": self._trained_samples,
                "fitted_at": self._fitted_at,
                "score_bounds": [round(self._lo, 4), round(self._hi, 4)],
            }
