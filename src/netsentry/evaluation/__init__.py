"""Phase 4 evaluation: acceptance metrics from labelled pcaps + evidence report.

Package layout:

* `expectations.py` - reads `config/evaluation.yaml` (ground truth + targets).
* `benchmark.py`    - replays a labelled pcap through the *real* pipeline and
                      derives the per-run outcome (TP/FN/FP/skipped).
* `report.py`       - aggregate metrics, acceptance verdict and the Markdown report.
* `cli.py`          - implementation of `run_netsentry.py evaluate`.

This module is for offline evaluation only: the runtime detection code
never reads these expectations.
"""
