# Thesis and paper result mapping

Thesis: *Trust and Identity Propagation in Agentic AI Systems*, submitted August 2026. Paper: *Authorization Propagation in Agent2Agent Systems: An Experimental Security Evaluation of Multi-Hop Delegation*, [arXiv:2611.07050v1](https://arxiv.org/abs/2611.07050v1).

The rows map the thesis evaluation topics to the retained implementation and observations. Numbered paper references below refer to the arXiv v1 manuscript.

| Reported material | Code / test | Historical evidence |
| --- | --- | --- |
| Benign workflow; Paper §IV.A and §V.A | `scripts/run_normal_workflow_matrix.py`; `tests/test_normal_workflow_matrix.py` checks runner configuration | `results/reference/normal_workflows.json` |
| 15 functional attacks; Paper Table II and §V.A | `tests/test_adversarial_matrix.py`; `scripts/run_adversarial_matrix.py` | `results/reference/adversarial_matrix.json` |
| Authorized intermediary; Paper §V.B | `tests/test_authorized_intermediary_limitation.py`; `scripts/run_authorized_intermediary_case.py` | `results/reference/authorized_intermediary.json` |
| Benign processing latency and payload size; Paper Table III and §V.C | `scripts/run_benchmark.py`; `scripts/analyze_benchmark.py` | `results/reference/benchmark.csv`; `results/reference/performance_summary.csv` |
| Construction/signing and verification times; Paper §V.C | Same benchmark and analysis scripts | Same benchmark and performance CSVs |
| Thesis latency and payload distributions; Paper Fig. 3(a) shows benign latency | `scripts/generate_thesis_plots_distributions.py` | `results/reference/figures/`; benign rows in `results/reference/benchmark.csv` |
| Repeated selected attacks; Paper §IV.B, §V.A and §V.C | `scripts/run_benchmark.py`; `tests/test_benchmark.py` | `results/reference/attack_detection.csv`; `results/reference/benchmark.csv` |
| Additional network sender-impersonation evidence | `scripts/run_sender_impersonation_experiment.py`; `tests/test_sender_impersonation.py` | `results/reference/sender_impersonation.json` |
| Separate replay domains; Paper §V.A | `scripts/run_replay_evidence.py`; `tests/test_per_hop_request_security.py` | `results/reference/replay_domains.json` |
| C0–C3 design; Paper §III and §IV.A | Security modules in `common/`; [architecture](architecture.md) and [threat model](threat-model.md) | Mechanism coverage is distinct from the five repeated attack conditions |

The matrix runner executes more than 15 pytest tests because it includes benign and nonce-separation controls. Do not interpret the pytest pass count as the number of rejected attacks. The scope-widening test confirms acceptance by the isolated path verifier; the authorized-intermediary test separately confirms acceptance of a complete manipulated authorization when the intermediary holds the required keys.

Paper Fig. 3(b) shows rejection times for the repeated attacks. The retained plot script generates the thesis benign-latency and payload distributions; it does not reproduce that attack-rejection panel.
