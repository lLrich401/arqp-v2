# Contributing

## Setup

```powershell
python -m venv .venv
.\.venv\Scripts\Activate.ps1
python -m pip install -e .[dev]
```

## Quality Checks

Run these before committing:

```powershell
python -m ruff check .
python -m mypy
python -m pytest
python -m compileall -q src tests examples experiments
python -m build
```

## Experiment Reproducibility

Regenerate CSV and PNG outputs with:

```powershell
python experiments/run_all_experiments.py --security aead --trials 300 --deadline-ms 100 --drop-rates 0.0 0.05 0.1 0.2 0.3 0.4 0.5 0.6 0.7 0.8 --results-dir results
python experiments/plot_results.py --results-dir results
python experiments/update_readme_results.py --readme README.md --summary results/summary.csv --language en
python experiments/update_readme_results.py --readme README.ko.md --summary results/summary.csv --language ko
```

## Contribution Guidelines

- Keep experiment commands backward-compatible when possible.
- Do not remove existing CSV columns without a compatibility reason.
- Add tests for new metrics or protocol behavior.
- Keep security warnings clear and visible.
- Document limitations honestly.
- Avoid claiming production readiness.
