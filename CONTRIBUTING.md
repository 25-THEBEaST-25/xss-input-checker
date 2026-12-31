# Contributing

Issues and pull requests are welcome.

## Development setup

```bash
python3.12 -m venv .venv
source .venv/bin/activate
pip install -e ".[dev]"      # or: pip install -e . pytest ruff
```

## Before opening a pull request

Run the same checks CI runs:

```bash
ruff check .
python -m pytest -q
```

## Adding a detection pattern

1. Add a `Pattern(...)` entry to `xss_checker/patterns.py` with a stable `id`, a clear
   `description`, a `remediation` hint, and an appropriate `Severity`.
2. Add tests to `tests/test_detector.py`: at least one **positive** case (a payload that should
   match) and one **negative** case (legitimate input that must *not* match — guard against false
   positives).
3. Keep regexes free of nested quantifiers (`(.*)+` and friends) to avoid catastrophic
   backtracking.

## Commit style

Short, imperative subject lines; explain the *why* in the body when it is not obvious.
