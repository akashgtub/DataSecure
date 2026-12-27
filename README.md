# DataSecure – AI/ML Security Scanner

![DataSecure](https://github.com/akashgtub/DataSecure/blob/main/DataSecure%20AI%20Security%20Banner.png)

## 1. The Problem with AI/ML Security

AI/ML pipelines handle datasets, source code, model files, and configurations. These can introduce security risks such as:

- Exposed personal information and credentials.
- Suspicious or malformed training data.
- Potential data poisoning.
- Unsafe serialized model files.
- Vulnerable Python code.
- Insecure LLM configurations

Traditional security scanners may not cover all these AI/ML-specific risks.

**DataSecure helps developers identify security issues across AI/ML workflows.**

## 2. What is DataSecure?

DataSecure is a security scanning tool designed for AI/ML projects.

It provides:

| Scanner | Purpose |
|---|---|
| Dataset Scanner | Detects PII, secrets and suspicious data. |
| Python AST Scanner | Analyzes Python code without executing it. |
| Model Artifact Scanner | Inspects supported ML model files. |
| LLM Security Scanner | Static LLM configuration, prompt template, and `.env` secret safety checks. |

DataSecure supports local scanning and GitHub Actions integration.

## 3. Why DataSecure?

- AI/ML-focused security scanning.
- Dataset privacy and secret detection.
- Suspicious data identification.
- Python static code analysis.
- Safe model artifact inspection.
- CI/CD integration.
- Developer-friendly security findings.

## 4. Key Features

### 4.1 Dataset Security Scanner

Scans datasets before machine learning training.

**Supported formats:** CSV, TSV, JSON, JSONL and TXT.

| Security Check | Purpose |
|---|---|
| PII Detection | Finds potential personal information. |
| Secret Detection | Identifies exposed credentials. |
| High Entropy | Finds suspicious high-entropy strings. |
| Duplicate Detection | Identifies duplicate records. |
| Malformed Data | Detects invalid structures. |
| Unicode Analysis | Identifies suspicious Unicode patterns. |
| Poisoning Indicators | Highlights unusual data patterns. |

These checks identify potential risks, not confirmed malicious activity.

### 4.2 Python AST Scanner

Uses Python Abstract Syntax Trees (AST) to analyze source code without executing it.

- Identifies suspicious code patterns.
- Checks configured security rules.
- Inspects Python source structures.

### 4.3 Model Artifact Scanner

Inspects supported ML model files without loading or executing them.

**Supported formats:**
- Pickle
- PyTorch
- SafeTensors
- Keras
- ONNX

Zero-execution inspection does not guarantee detection of every malicious artifact.

### 4.4 LLM Security

Potential security checks include:

- Excessive token limits.
- High-privilege tool configurations.
- Exposed configuration secrets.
- Insecure HTTP communication.

Implementation status must be verified before claiming these checks are supported.

---

## 5. Architecture Overview

DataSecure uses a modular architecture to validate inputs, select scanners, analyze files, and generate security findings.

### High-Level Architecture

```mermaid
flowchart TD
    A["Developer / CI Pipeline"] --> B["DataSecure Entry Point"]
    B --> C["Input Validation"]
    C --> D["Scanner Orchestrator"]

    D --> E["Dataset Scanner"]
    D --> F["Python AST Scanner"]
    D --> G["Model Artifact Scanner"]

    E --> H["Finding Aggregation"]
    F --> H
    G --> H

    H --> I["Security Analysis"]
    I --> J["Finding Classification"]
    J --> K["Security Results"]
    K --> L["Developer Remediation"]

    style B fill:#6D28D9,color:#fff
    style D fill:#6D28D9,color:#fff
    style H fill:#2563EB,color:#fff
    style K fill:#15803D,color:#fff
```

### Architecture Components

| Component | Responsibility |
|---|---|
| CLI | Accepts scan requests. |
| Input Validation | Validates files. |
| Orchestrator | Selects and coordinates scanners. |
| Scanners | Analyze datasets, code and models. |
| Finding Aggregation | Collects security findings. |
| Report Generation | Displays scan results. |

## 6. Dataset Scanning Workflow

The dataset scanner:

1. Validates the input file.
2. Identifies its format.
3. Parses the dataset.
4. Applies security checks.
5. Collects findings.
6. Generates results.

## 7. Python AST Scanning Workflow

The Python AST scanner:

1. Validates Python source files.
2. Parses the source into an AST.
3. Analyzes code structures.
4. Checks security rules.
5. Generates findings.

## 8. Model Artifact Scanning Workflow

The model artifact scanner:

1. Validates the input.
2. Identifies the artifact format.
3. Performs format-specific inspection.
4. Checks for supported security indicators.
5. Generates findings.

## 9. Installation

### Prerequisites

- Python 3.10 or later.
- Git.
- pip.
- Linux, Windows or macOS.

### GitHub Marketplace

Use DataSecure in GitHub Actions:

```yaml
name: DataSecure Security Scan

on:
  push:
  pull_request:

jobs:
  security-scan:
    runs-on: ubuntu-latest

    steps:
      - name: Checkout Repository
        uses: actions/checkout@v4

      - name: Run DataSecure
        uses: akashgtub/DataSecure@v1.1.0
```

Refer to the repository's `action.yml` for available inputs and outputs.

## 10. Using DataSecure

### Basic Usage

```bash
datasecure --help
```

### Dataset Scanning

```bash
datasecure scan dataset.csv
```

Other supported input families include:

- CSV, TSV, JSON, JSONL and TXT.
- Python source files.
- Supported ML model artifacts.

Use `datasecure --help` to view available commands and options.

## 11. Example Security Findings

The following are illustrative examples, not benchmark results.

### Example 1: PII Detection

```text
Category: PII
Location: dataset.csv
Finding: Potential personal information detected.
Action: Review affected records.
```

### Example 2: Secret Detection

```text
Category: Secret Detection
Location: training_data.json
Finding: Credential-like value identified.
Action: Investigate and rotate exposed credentials if necessary.
```

### Example 3: Suspicious Data

```text
Category: Data Quality
Finding: Unusual data pattern identified.
Action: Validate affected records before training.
```

## 12. Security Scanning in CI/CD

DataSecure integrates with GitHub Actions to automate security checks during development.

**Benefits:**

- Automated scanning.
- Early detection of potential risks.
- Consistent security checks.
- Reduced manual inspection.

## 13. Testing and Quality Assurance

Automated tests cover:

- Dataset scanning.
- PII and secret detection.
- Malformed input handling.
- Python AST scanning.
- Model artifact scanning.
- CLI behavior and edge cases.

Run tests using:

```bash
pytest
```

For detailed output:

```bash
pytest -v
```

Add test counts and coverage only after verifying the current test results.

## 14. Security and Privacy

DataSecure helps identify potential security issues in AI/ML workflows.

Important considerations:

- Scan untrusted files in isolated environments.
- Protect sensitive scan results.
- Never execute untrusted source code or serialized artifacts.
- Review findings before remediation.
- Keep dependencies and rules updated.

A clean scan does not guarantee complete security.

## 15. Comparison with Existing Security Tools

| Capability | Bandit | Semgrep | DataSecure |
|---|---|---|---|
| Python Analysis | Yes | Yes | Yes |
| Dataset PII Detection | Not primary focus | Rule-dependent | Yes |
| Dataset Secret Detection | Not primary focus | Rule-dependent | Yes |
| Dataset Anomaly Indicators | No | Rule-dependent | Yes |
| ML Artifact Inspection | No | Not primary focus | Yes |
| AI/ML Security Focus | Limited | Rule-dependent | Core focus |
| GitHub Actions | Yes | Yes | Yes |

DataSecure focuses on AI/ML data and artifact security. It complements rather than replaces general-purpose security tools.

## 16. Supported Technologies

| Area | Technology |
|---|---|
| Language | Python |
| Source Analysis | Python AST |
| Dataset Processing | Python parsers |
| Model Inspection | Format-specific inspection |
| Automation | GitHub Actions |
| Testing | pytest |
| Version Control | Git / GitHub |

## 17. Project Structure

```text
DataSecure/
│
├── datasecure/
│   ├── scanners/
│   │   ├── dataset/
│   │   ├── source/
│   │   └── artifacts/
│   └── cli/
│
├── tests/
├── examples/
├── .github/
│   └── workflows/
│
├── action.yml
├── pyproject.toml
├── README.md
└── LICENSE
```

Refer to the repository for the complete structure.

## 18. Roadmap

- [x] Dataset scanning foundation.
- [x] CSV, JSON, JSONL and TXT support.
- [x] TSV compatibility.
- [x] Python AST scanning foundation.
- [x] Zero-execution model artifact scanning foundation.
- [ ] Complete LLM security scanner.
- [ ] Expand detection rules.
- [ ] Improve reporting.
- [ ] Support additional ML formats.
- [ ] Additional CI/CD integrations.

## 19. Limitations

- Detection rules may produce false positives.
- Suspicious patterns require manual review.
- Static analysis cannot detect every form of data poisoning.
- Artifact inspection cannot guarantee detection of all malicious payloads.
- Supported formats and rules determine scanning capabilities.
- A successful scan is not a complete security audit.

## 20. Contributing

Contributions are welcome!

You can help by reporting bugs, suggesting rules, improving scanners, adding tests, or improving documentation.

### Contribution Workflow

```bash
# Fork and clone the repository
git clone https://github.com/YOUR_USERNAME/DataSecure.git

cd DataSecure

# Create a feature branch
git checkout -b feature/your-feature

# Install dependencies
pip install -e .

# Run tests
pytest

# Commit changes
git add .
git commit -m "Add your feature"

# Push changes
git push origin feature/your-feature
```

Then open a Pull Request against the main repository.

## 21. Reporting Security Issues

Report security vulnerabilities responsibly.

Avoid publishing sensitive vulnerability details or credentials in public issues. Use the repository's private vulnerability reporting mechanism where available.

## 22. License

DataSecure is licensed under the MIT License.

See the [LICENSE](LICENSE) file for details.

## 23. Project Links

- **GitHub Repository:** https://github.com/akashgtub/DataSecure
- **GitHub Marketplace:** https://github.com/marketplace
- **Issues:** https://github.com/akashgtub/DataSecure/issues
- **Releases:** https://github.com/akashgtub/DataSecure/releases

---

<p align="center">

**DataSecure**

Securing the Data. Protecting the Model. Strengthening the AI Pipeline.

Built for developers who believe AI security starts before deployment.

</p>
