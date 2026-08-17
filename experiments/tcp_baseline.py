"""Backward-compatible alias for :mod:`tcp_simulated_baseline`.

The formula-based TCP model was renamed to ``tcp_simulated_baseline`` to make it
explicit that it is a deterministic simulation rather than a socket measurement.
This shim keeps ``experiments/tcp_baseline.py`` importable and runnable.
"""

from __future__ import annotations

import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))

from tcp_simulated_baseline import (  # noqa: F401
    FIELDS,
    DropRateJob,
    main,
    parse_args,
    percentile,
    print_rows,
    run_drop_rate_job,
    run_experiment,
    run_trial,
)

__all__ = [
    "FIELDS",
    "DropRateJob",
    "main",
    "parse_args",
    "percentile",
    "print_rows",
    "run_drop_rate_job",
    "run_experiment",
    "run_trial",
]


if __name__ == "__main__":
    main()
