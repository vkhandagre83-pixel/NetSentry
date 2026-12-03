"""Phase 4 evaluation: labelled pcaps se acceptance metrics + evidence report.

Package ke hisse:

* `expectations.py` - `config/evaluation.yaml` (ground truth + targets) padhta hai.
* `benchmark.py`    - labelled pcap ko *asli* pipeline se replay karta hai aur
                      per-run outcome (TP/FN/FP/skipped) nikaalta hai.
* `report.py`       - aggregate metrics, acceptance verdict aur Markdown report.
* `cli.py`          - `run_netsentry.py evaluate` ka implementation.

Yeh module sirf offline evaluation ke liye hai: runtime ka detection code
in expectations ko kabhi nahi padhta.
"""
