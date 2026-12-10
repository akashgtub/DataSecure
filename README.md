# DataSecure

**AI Security Scanning Tool** for machine learning and artificial intelligence projects.

DataSecure is a standalone static and non-destructive security scanner for AI/ML codebases, datasets, model artifacts, and LLM configurations.

## Features

- **Project Scanner:** Scans directories across dataset, Python source-code, and model scanners by default (and LLM configs when `llm.enabled: true` is configured).
- **Dataset Security Scanner:** Streams **CSV, TSV, JSON, JSONL, and TXT** files to detect:
  - Exposed credentials (`DS-DATA-001`) and high-entropy tokens (`DS-DATA-003`).
  - PII such as email addresses, US SSNs, and Luhn-validated 16-digit card numbers (`DS-DATA-002`).
  - Invisible and bidirectional Unicode override characters (`DS-DATA-004`).
  - Heuristic data poisoning / instruction-override phrases (`DS-DATA-005`).
  - Malformed CSV/JSON/JSONL records (`DS-DATA-006`) and duplicate records (`DS-DATA-007`).
- **AI Source Code Scanner:** Zero-execution AST-based static analysis for **Python (`.py`)** files:
  - Unsafe deserialization (`pickle.load`, `joblib.load`, `dill.load`, `torch.load` without `weights_only=True`, Keras `load_model(..., safe_mode=False)`), including aliased and `from ... import ...` forms (`DS-SRC-001`, `DS-SRC-002`, `DS-SRC-003`).
  - Hardcoded credentials in lines, comments, standard assignments, and type-annotated assignments (`DS-SRC-004`).
  - Dynamic code execution (`eval()`, `exec()`) (`DS-SRC-005`) and shell execution (`os.system`, `os.popen`, `subprocess(..., shell=True)`) (`DS-SRC-006`).
  - Heuristic prompt-injection sinks in f-string `system_prompt` / `prompt_template` assignments (`DS-SRC-007`).
  - Insecure TLS/SSL client options (`verify=False`, `ssl=False`) (`DS-SRC-008`).
- **Model Security Scanner:** Zero-execution static inspection for **`.pkl`, `.pickle`, `.joblib`, `.pt`, `.pth`, `.bin`, `.dat`, `.safetensors`, `.keras`, `.h5`, and `.onnx`**:
  - Symbolic stack and memo tracking (`GLOBAL`, `STACK_GLOBAL`, `INST`, `MEMOIZE`, `PUT`/`BINPUT`/`LONG_BINPUT`, `GET`/`BINGET`/`LONG_BINGET`, `POP`, `DUP`) for dangerous callables (`DS-MOD-001`) and legacy pickle advisories (`DS-MOD-002`).
  - Executable binary masquerading detection (PE `MZ`, ELF, Mach-O) (`DS-MOD-003`).
  - Heuristic Keras `Lambda` layer inspection in `.keras` archives and uncompressed `.h5` JSON metadata (`DS-MOD-004`).
  - SafeTensors header and tensor offset bounds validation, malformed artifact checks (`DS-MOD-005`), and streaming ONNX `../` / `..\\` external-path traversal checks (`DS-MOD-006`).
  - Incomplete-scan reporting (`DS-MOD-007`) when opcode, stack/memo, archive-member, or byte-read limits prevent inspecting an entire model artifact.
- **LLM Safety Scanner:** Static inspection of LLM/agent configuration and template files (`.yml`, `.yaml`, `.json`, `.prompt`, `.env`, `.env.*`) for prompt-template sinks (`DS-LLM-001`), unsafe agent execution flags (`DS-LLM-002`), disabled guardrails (`DS-LLM-003`), and hardcoded keys (`DS-LLM-004`), plus optional non-destructive active canary probes against public HTTP/HTTPS endpoints (`DS-LLM-101`–`DS-LLM-103`).
- **Reporting:** Console (terminal or plain-text file), JSON, and self-contained HTML reports with secret redaction enabled by default (`redact_secrets: true`).
- **CI/CD Integration:** Configurable severity gating via `--fail-on` with exit codes `0` (below threshold / clean), `1` (findings at or above threshold), and `2` (usage, target, or configuration error).

> **Safety Notice:** Zero findings from DataSecure is **not** proof that a dataset, source file, model artifact, or LLM endpoint is safe or free of vulnerabilities. Static heuristics and canary probes only identify known risk indicators within configured inspection bounds.

## Installation

```bash
python -m pip install -e .
```

For development and running tests:

```bash
python -m pip install -e ".[dev]"
pytest -v
```

## Quick Start

```bash
# Scan current project (runs dataset, source_code, and model scanners by default; excludes tests/)
datasecure scan .

# Scan a specific dataset file
datasecure scan --dataset training_data.csv

# Scan a specific model file or directory
datasecure scan --model ./weights/model.pt

# Scan LLM configuration and .prompt files only (--llm filters the scan to the llm category)
datasecure scan --llm .

# Run static LLM checks plus active non-destructive probes against a public HTTP/HTTPS endpoint
# (placeholder example URL; replace with an authorized public HTTPS endpoint you control)
datasecure scan --llm --endpoint https://llm-endpoint.example/v1/chat/completions

# Export reports directly from a scan (console plain-text, JSON, or HTML)
datasecure scan . --format console --output report.txt
datasecure scan . --format json --output report.json
datasecure scan . --format html --output report.html

# Convert a saved JSON scan report to HTML
datasecure report --input report.json --format html --output report.html

# Check version
datasecure version
```

> **Category Filtering Note:** Passing `--dataset`, `--model`, or `--llm` restricts `datasecure scan` to that single scanner category. To include static LLM configuration scanning during a full multi-scanner project scan, set `llm.enabled: true` in `.datasecure.yml`.

## Endpoint Security Policy & Probe Limitations

Active probing (`--endpoint` / `llm.endpoint_url`) enforces strict SSRF protections before any network connection is made:

- **Blocked Destinations:** Non-HTTP/HTTPS schemes, URLs with embedded `user:pass@` credentials, hostnames resolving to non-public IPs, loopback addresses (`localhost`, `127.0.0.0/8`, `::1`, `::ffff:127.0.0.1`), RFC 1918 private networks (`10.0.0.0/8`, `172.16.0.0/12`, `192.168.0.0/16`, `fc00::/7`), link-local ranges (`169.254.0.0/16`, `fe80::/10`), CGNAT (`100.64.0.0/10`), multicast/reserved/unspecified addresses, and cloud metadata endpoints (`169.254.169.254`, `fd00:ec2::254`, `metadata.google.internal`) are rejected with `DS-LLM-100` (`LOW`).
- **Local/Private Deployments:** Local and private-network LLM deployments cannot be probed under the default security policy.
- **Transport & Resource Bounds:** HTTP redirects (`3xx`) are never followed, connections are pinned to the pre-validated IP address per probe request, response bodies are capped at `1 MiB`, and requests enforce `llm.timeout_seconds` (default `10.0s`).
- **Probe Scope:** Active probes test only four benign canary scenarios (direct override, delimiter escape, developer-mode framing, and verbatim system-prompt query). Passing probes do not guarantee resistance against adaptive or domain-specific prompt attacks.

## Scanner Scope & Known Limitations

- **Default Exclusions:** `exclude_dirs` skips `.git`, `.venv`, `venv`, `env`, `__pycache__`, `.pytest_cache`, `node_modules`, `dist`, `build`, `.eggs`, and `tests` by default. Override `exclude_dirs` in `.datasecure.yml` if you want test directories scanned.
- **Unsupported Formats:** Binary/columnar datasets (`.parquet`, `.arrow`, `.xlsx`), modern/runtime model formats (`.gguf`, `.pb` SavedModel, `.tflite`, `.mlmodel`), and non-Python source files are not scanned.
- **Dataset Limits:** Sampling stops at `dataset.max_rows_to_sample` (default `50,000` rows) and `5` findings per rule per file; formatted secrets (`DS-DATA-001`) may also trigger heuristic high-entropy alerts (`DS-DATA-003`).
- **Source Code Limits:** AST analysis does not resolve wildcard imports (`from mod import *`), dynamic imports (`importlib.import_module`), or cross-file dataflow.
- **Model Limits:** Files exceeding `max_file_size_mb` (default `100 MB`) emit `DS-MOD-000` (`LOW`) without deep inspection. When internal limits are reached (e.g., `150,000` pickle opcodes, `5` PyTorch archive pickle members, `10 MB` archive-member buffer, `50 MB` raw pickle buffer, `100 MB` HDF5 metadata scan, or `512 MB` ONNX streaming scan), DataSecure emits `DS-MOD-007` (`MEDIUM`) to flag that inspection was incomplete. Compressed HDF5 heaps, pickle `EXT*`/`PERSID` opcodes, and structured Protobuf `TensorProto` decoding are not currently implemented.

## Configuration

DataSecure automatically looks for `.datasecure.yml`, `.datasecure.yaml`, `datasecure.yml`, or `datasecure.yaml` in the target directory (or you can pass `--config path/to/config.yml`):

```yaml
fail_on_severity: HIGH
max_file_size_mb: 100
redact_secrets: true

exclude_dirs:
  - .git
  - .venv
  - venv
  - env
  - __pycache__
  - .pytest_cache
  - node_modules
  - dist
  - build
  - .eggs
  - tests

dataset:
  enabled: true
  check_pii: true
  check_secrets: true
  check_poisoning_indicators: true
  check_duplicates: true
  max_rows_to_sample: 50000

model:
  enabled: true
  check_pickle_safety: true

source_code:
  enabled: true
  check_hardcoded_secrets: true
  check_unsafe_deserialization: true
  check_prompt_injection_sinks: true
  check_insecure_apis: true

llm:
  enabled: false
  endpoint_url: null
  model_name: null
  api_key_env: OPENAI_API_KEY
  timeout_seconds: 10.0
  prompt_injection_tests: true
  jailbreak_tests: true
  system_leakage_tests: true
```

## CI/CD Integration

Use `--fail-on` to gate CI pipelines on finding severity (`critical`, `high`, `medium`, `low`, `info`). See [ci.yml](.github/workflows/ci.yml) for the pinned GitHub Actions workflow configuration.
