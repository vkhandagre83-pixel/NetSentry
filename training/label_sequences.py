"""Ground-truth labelling for horizon windows.

Design (page 6):
  Label A = t ke baad ka pehla observed event
  Label B = (t, t+horizon] mein confirmed har risky class ka yes/no

Incomplete observation: agar horizon run ke end se aage jaata hai, us class ka
outcome unknown hai -> -1 (training mein exclude, negative label nahi).
"""

from __future__ import annotations

from typing import Any, Iterable, Sequence

import numpy as np

RISK_CLASSES = (
    "port_scanning",
    "c2_beaconing",
    "dns_tunneling",
    "lateral_movement",
    "credential_stuffing",
    "data_exfiltration",
    "privilege_escalation",
)


def label_window(
    events: Sequence[dict[str, Any]],
    t: float,
    horizon_seconds: float,
    effective_end: float,
    classes: Iterable[str] = RISK_CLASSES,
    feature_window_seconds: float = 0.0,
) -> dict[str, int]:
    """Ek window (features [t-W, t], lookahead (t, t+H]) ke liye label: 1 / 0 / -1.

    `feature_window_seconds` include karne ki wajah: agar attack abhi chal raha hai
    (window ke andar), to woh bhi positive hai - warna 1-second port scan ke saare
    windows negative label ho jaate aur model kabhi seekh hi nahi paata.
    """
    labels: dict[str, int] = {}
    window_start = t - max(0.0, float(feature_window_seconds))
    window_end = t + horizon_seconds

    for risk_class in classes:
        positive = any(
            str(event.get("class")) == risk_class
            and float(event.get("ts", 0.0)) <= window_end
            and float(event.get("end_ts", 0.0)) > window_start
            for event in events
        )
        if positive:
            labels[risk_class] = 1
        elif window_end <= effective_end:
            labels[risk_class] = 0
        else:
            labels[risk_class] = -1  # outcome unknown
    return labels


def label_matrix(windows: Sequence[Any], classes: Iterable[str] = RISK_CLASSES) -> dict[str, np.ndarray]:
    """Windows -> per-class label arrays."""
    classes = list(classes)
    return {
        name: np.array([int(window.labels.get(name, -1)) for window in windows], dtype=int)
        for name in classes
    }


def next_label_after(timeline: Sequence[tuple[float, str]], t: float) -> str | None:
    """Label A: t ke strictly baad ka pehla event label."""
    for ts, label in timeline:
        if ts > t:
            return label
    return None
