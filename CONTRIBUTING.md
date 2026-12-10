# Contributing to DataSecure

Thank you for contributing to DataSecure. All contributions are licensed under the project's [MIT License](LICENSE).

## Development Setup

DataSecure targets Python `>=3.9` and uses `setuptools` with `pyproject.toml`.

```bash
git clone https://github.com/akashgtub/DataSecure.git
cd DataSecure
python -m venv .venv
source .venv/bin/activate
python -m pip install -e ".[dev]"
```

Verify the CLI entrypoint works:

```bash
datasecure version
```

## Running Tests and Local Checks

Run the full test suite before opening a pull request:

```bash
pytest -v
```

Run a targeted test module while iterating:

```bash
pytest tests/test_model_scanner.py -v
```

Run DataSecure's own security gate (matching `.github/workflows/ci.yml`):

```bash
datasecure scan . --fail-on HIGH --format json --output datasecure-report.json
datasecure report --input datasecure-report.json --format html --output datasecure-report.html
```

Do not commit generated `datasecure-report.json`, `datasecure-report.html`, `.venv/`, `__pycache__/`, or `*.pyc` files.

## Pull Request Workflow

1. Branch from `main` with a focused change scope.
2. Add or update unit and regression tests in `tests/` for every new feature, scanner rule, or bug fix.
3. Verify `pytest -v` passes locally and `datasecure scan . --fail-on HIGH` exits `0`.
4. Open a pull request targeting `main`. CI (`.github/workflows/ci.yml`) runs `pytest -v` and the `datasecure scan` security gate across Python `3.10`, `3.11`, and `3.12`.

## Code Quality Expectations

- **Python `>=3.9` compatibility:** Use `typing` annotations (`Optional`, `List`, `Dict`, `Tuple`, `Set`) rather than Python 3.10+ `X | Y` union syntax or `match`/`case` statements.
- **Modular design:** Keep scanner rules, static inspectors, and helpers small, well-typed, and documented with concise docstrings.
- **Consistent reporting:** Preserve existing finding IDs, severity semantics, and plain-text/JSON/HTML output parity.

## Security-Conscious Contribution Guidelines

- **Static / Zero-Execution Guarantee:** Model and source-code scanners must **never** `pickle.load()`, `torch.load()`, `exec()`, `eval()`, or import untrusted target artifacts. Use static parsing (`ast`, `pickletools.genops`, `zipfile`, bounded binary reads).
- **Bounded Resources:** Enforce file-size, chunk-read, opcode-count, and response-size limits, and emit incomplete-scan findings (such as `DS-MOD-007`) rather than silently treating truncated scans as clean.
- **Secret Redaction & Output Safety:** Sanitize credentials whenever `config.redact_secrets` is enabled, and ensure HTML report output remains properly escaped (`html.escape`).
- **Safe Test Fixtures:** Never commit real API keys, sensitive datasets, or live external endpoints. Use synthetic placeholder tokens and local mock servers (`127.0.0.1`) for network tests.
- **Vulnerability Reports:** If you discover a security vulnerability in DataSecure itself, do **not** open a public issue or pull request—follow [SECURITY.md](SECURITY.md) to submit a private report via GitHub Private Vulnerability Reporting.
