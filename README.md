# DataSecure

**AI Security Scanning Tool** for machine learning and artificial intelligence projects.

DataSecure is an extensible, standalone security scanner that developers can integrate into their existing AI/ML pipelines and repositories, working similarly to scanners such as SonarQube or tfsec.

## Features
- **Project Scanner:** Scan AI projects for code, dataset, model, and LLM configuration vulnerabilities.
- **Dataset Security Scanner:** Detect sensitive data (API keys, PII), high-entropy tokens, suspicious Unicode, corruption, duplicates, and data poisoning indicators in CSV, TSV, JSON, JSONL, and TXT files.
- **AI Source Code Scanner:** AST-based static analysis for Python AI code:
  - Unsafe deserialization (`pickle.load`, `joblib.load`, `dill.load`, `torch.load` without `weights_only=True`, Keras `load_model(..., safe_mode=False)`).
  - Hardcoded AI provider credentials (OpenAI, Anthropic, Hugging Face, AWS, GitHub) in code and comments.
  - Dynamic code execution (`eval()`, `exec()`) particularly on model-generated outputs.
  - Insecure shell command execution (`subprocess.run(shell=True)`, `os.system`).
  - Potential prompt injection sinks in system prompt construction.
  - Insecure TLS/SSL configurations (`verify=False`, `ssl=False`).
- **Model Security Scanner:** Safe static inspection of model files (Pickle, PyTorch, SafeTensors, Keras, ONNX) without code execution:
  - Dangerous executable globals and callables (`os.system`, `subprocess.Popen`, `posix`, `builtins`).
  - Native executables masquerading as AI models (PE `MZ` / ELF / Mach-O signatures).
  - Keras Lambda layer serialized Python bytecode analysis.
  - SafeTensors header, tensor metadata, and data offset bounds validation.
  - ONNX external tensor path traversal detection (`../`).
  - Malformed or corrupt model stream reporting.
  - Format advisory for legacy pickle-based weights.
- **LLM Safety Scanner:** Static inspection of LLM/agent configuration and `.prompt` files (prompt injection templates, unsafe code-execution agent settings, disabled guardrails, hardcoded keys) plus a non-destructive active probe harness for prompt injection, jailbreak, and system prompt leakage detection against HTTP/HTTPS endpoints.
- **Reporting:** Console, JSON, and self-contained HTML reports with actionable remediation advice.
- **CI/CD Integration:** Ready for GitHub Actions and pipeline gating with configurable exit codes (`0` clean, `1` findings at/above threshold, `2` usage/config error).

> **Safety Notice:** DataSecure performs static model inspection and non-destructive LLM canary checks; it never executes or loads untrusted models. The absence of detected security indicators does not guarantee that a model or endpoint is safe.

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
# Scan current project
datasecure scan .

# Scan specific dataset
datasecure scan --dataset training_data.csv

# Scan specific model file
datasecure scan --model ./weights/model.pt

# Scan LLM configs and prompt templates
datasecure scan --llm .

# Run non-destructive active probes against an HTTP/HTTPS LLM endpoint
datasecure scan --llm --endpoint http://localhost:8000/v1/chat/completions

# Export JSON or HTML report directly from a scan
datasecure scan . --format json --output report.json
datasecure scan . --format html --output report.html

# Convert a saved JSON scan report to HTML
datasecure report --input report.json --format html --output report.html

# Check version
datasecure version
```

## Configuration

DataSecure automatically looks for `.datasecure.yml`, `.datasecure.yaml`, `datasecure.yml`, or `datasecure.yaml` in the target directory (or you can pass `--config path/to/config.yml`):

```yaml
fail_on_severity: HIGH
max_file_size_mb: 100
redact_secrets: true

dataset:
  enabled: true
  check_pii: true
  check_secrets: true
  check_poisoning_indicators: true
  check_duplicates: true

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

Use `--fail-on` to gate CI pipelines on finding severity (`critical`, `high`, `medium`, `low`, `info`). See [ci.yml](.github/workflows/ci.yml) for a ready-to-use GitHub Actions workflow.
