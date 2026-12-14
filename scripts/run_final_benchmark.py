"""Run the repeated benchmark and record its environment and validation results."""
from __future__ import annotations

import argparse
import importlib.metadata
import json
import os
import platform
import subprocess
import sys
from datetime import datetime, timezone
from pathlib import Path


PROJECT_ROOT = Path(__file__).resolve().parents[1]
DEFAULT_OUTPUT_DIR = PROJECT_ROOT / "results" / "local" / "benchmark"
BENCHMARK_SCRIPT = PROJECT_ROOT / "scripts" / "run_benchmark.py"


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--runs", type=int, default=100)
    parser.add_argument("--output-dir", type=Path, default=DEFAULT_OUTPUT_DIR)
    args = parser.parse_args()
    if args.runs <= 0:
        parser.error("--runs must be positive")

    output_dir = args.output_dir.resolve()
    output_dir.mkdir(parents=True, exist_ok=True)
    environment = {
        "captured_at_utc": datetime.now(timezone.utc).isoformat(),
        "python_version": platform.python_version(),
        "installed_packages": sorted(
            f"{package.metadata['Name']}=={package.version}"
            for package in importlib.metadata.distributions()
        ),
        "platform": {
            "system": platform.system(),
            "release": platform.release(),
            "version": platform.version(),
            "machine": platform.machine(),
            "processor": platform.processor(),
            "logical_cpu_count": os.cpu_count(),
        },
        "latency_scope": "local_security_pipeline_only",
        "size_scope": "serialized_local_benchmark_payload_not_http_wire_bytes",
    }
    (output_dir / "environment.json").write_text(
        json.dumps(environment, indent=2, sort_keys=True) + "\n", encoding="utf-8"
    )

    started = datetime.now(timezone.utc)
    completed = subprocess.run(
        [sys.executable, str(BENCHMARK_SCRIPT), "--runs", str(args.runs),
         "--output-dir", str(output_dir)],
        cwd=PROJECT_ROOT, check=False,
    )
    finished = datetime.now(timezone.utc)
    if completed.returncode != 0:
        raise SystemExit(completed.returncode)

    summary = json.loads((output_dir / "benchmark_summary.json").read_text(encoding="utf-8"))
    report = {
        "benchmark": "local_security_benchmark",
        "runs_per_condition": args.runs,
        "condition_count": 9,
        "started_at_utc": started.isoformat(),
        "finished_at_utc": finished.isoformat(),
        "duration_seconds": (finished - started).total_seconds(),
        "row_validation": summary["row_validation"],
        "latency_scope": environment["latency_scope"],
        "size_scope": environment["size_scope"],
        "passed": summary["row_validation"]["valid"],
    }
    (output_dir / "benchmark_run.json").write_text(
        json.dumps(report, indent=2, sort_keys=True) + "\n", encoding="utf-8"
    )
    print(f"Runs per condition: {args.runs}")
    print(f"Row validation: {report['row_validation']['valid']}")
    print("Overall: " + ("PASS" if report["passed"] else "FAIL"))
    raise SystemExit(0 if report["passed"] else 1)


if __name__ == "__main__":
    main()
