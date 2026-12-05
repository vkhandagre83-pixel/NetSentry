"""Train Model A (next observed event) from labelled lab windows.

    python -m training.train_next_event_model
"""

from __future__ import annotations

import time
from pathlib import Path

from netsentry.forecasting.next_event_model import NextEventModel
from netsentry.settings import PROJECT_ROOT, load_yaml
from training.build_sequences import get_dataset, split_by_run


def main() -> int:
    started = time.time()
    forecasting = load_yaml("forecasting.yaml")
    model_cfg = dict(forecasting.get("model_a") or {})
    seq_len = int(model_cfg.get("sequence_length", 15))

    print("Loading dataset ...")
    windows = [window for window in get_dataset() if window.next_event]
    if not windows:
        print("No labelled next-event window was found.")
        return 1

    (train, val, _test), (train_runs, val_runs, _test_runs) = split_by_run(windows)
    print(f"\nRun-level split: train={len(train_runs)} runs/{len(train)} | val={len(val_runs)}/{len(val)}")

    # sequence = the previous events up to that window (rolling history of labels)
    histories: dict[tuple[str, str], list[str]] = {}
    for window in sorted(windows, key=lambda item: item.ts):
        key = (window.run_id, window.entity_key)
        history = histories.setdefault(key, [])
        if window.next_event:
            history.append(window.next_event)

    def build_rows(subset):
        sequences, features, targets = [], [], []
        for window in subset:
            key = (window.run_id, window.entity_key)
            history = histories.get(key, [])
            if len(history) < 2:
                continue
            sequences.append(history[:-1][-seq_len:])
            features.append(window.features)
            targets.append(window.next_event)
        return sequences, features, targets

    seq_train, feat_train, y_train = build_rows(train)
    seq_val, feat_val, y_val = build_rows(val)
    print(f"Model A rows: train={len(y_train)} val={len(y_val)}")

    model = NextEventModel(model_cfg)
    summary = model.fit(seq_train, feat_train, y_train)
    print(f"\nTrain summary: {summary}")

    if seq_val:
        correct = 0
        top3 = 0
        for sequence, features, target in zip(seq_val, feat_val, y_val, strict=True):
            prediction = model.predict(sequence, features)
            if not prediction.get("available"):
                continue
            correct += int(prediction["next_event"] == target)
            top3 += int(target in [item["event"] for item in prediction["top3"]])
        print(
            f"Validation: top-1 accuracy={correct / max(1, len(y_val)):.3f}, "
            f"top-3={top3 / max(1, len(y_val)):.3f}"
        )

    path = Path(PROJECT_ROOT) / "models" / "next_event_model.joblib"
    model.save(path)
    print(f"\nSaved: {path}")
    print(f"Done in {time.time() - started:.1f}s")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
