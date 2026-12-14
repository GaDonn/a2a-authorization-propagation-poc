# Reference results

These are the final observations and supporting reports from the thesis experiments. New runs write to `results/local/`.

| Files | Content |
| --- | --- |
| `benchmark.csv` | Original 900-row dataset: 400 benign and 500 controlled attack observations |
| `performance_summary.csv`, `attack_detection.csv`, `quality_metrics.json`, `analysis_report.json` | Tables and summaries calculated from that dataset |
| `benchmark_summary.json`, `benchmark_run.json` | Original row validation and benchmark execution report |
| `environment.json` | Recorded benchmark environment, with local executable/project paths removed |
| `normal_workflows.json` | Four successful benign network workflows |
| `adversarial_matrix.json` | Functional attack matrix, including the accepted scope-widening limitation |
| `authorized_intermediary.json` | Separate shared-HMAC trust-boundary limitation case |
| `sender_impersonation.json`, `replay_domains.json` | Sender impersonation and separate replay-domain evidence |
| `figures/` | Original latency and payload distribution plots |

The dataset, tables and figures are retained unchanged. Diagnostic log dumps and machine-local paths were removed from the selected supporting reports before publication. These historical reports retain their original experiment names, test paths and metadata; the current runners use descriptive names documented in `docs/reproducibility.md`.

The CSV includes experimental nonces, not private keys. Reproduce tables with `python -m scripts.analyze_benchmark` and figures with `python -m scripts.generate_thesis_plots_distributions` after setup.
