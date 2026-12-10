# Security Policy

## Supported Versions

DataSecure is currently in Alpha (`0.1.0`) on the `main` branch. Only the latest version on `main` receives security fixes:

| Version | Supported |
| :--- | :--- |
| `0.1.0` (`main`) | Yes |
| Older commits | No |

## Reporting a Vulnerability

**Please do not report security vulnerabilities through public GitHub issues, pull requests, or discussions.**

DataSecure uses **GitHub Private Vulnerability Reporting (PVR)** on [https://github.com/akashgtub/DataSecure](https://github.com/akashgtub/DataSecure):

1. Navigate to the repository on GitHub: `https://github.com/akashgtub/DataSecure`.
2. Open the **Security** tab in the top repository navigation bar.
3. Under **Vulnerability reporting** / **Advisories**, click **Report a vulnerability**.
4. Complete the private advisory form with as much detail as possible and submit it.

## What to Include in a Report

To help reproduce and assess the issue safely, please include:

- The DataSecure version (`datasecure version`) and Python version.
- The affected component, command, or file path (for example, CLI, dataset/source-code/model/LLM scanner, or HTML/JSON reporting).
- Minimal, non-destructive reproduction steps or a sanitized proof-of-concept fixture (do not include real API keys, sensitive datasets, or live external targets).
- Description of the security impact (for example, arbitrary code execution during scanning, SSRF bypass, secret exposure in redacted reports, or HTML/XSS injection).

## Scope

### In Scope
- Arbitrary code execution or unsafe deserialization in DataSecure's static scanners or configuration loaders.
- SSRF, redirect, or unbounded-resource protections in `LLMProbeRunner`.
- Secret redaction bypasses when `redact_secrets: true` is enabled.
- Injection vulnerabilities (such as XSS) in generated JSON or HTML reports.
- Repository CI/CD and package distribution security issues.

### Out of Scope
- Vulnerabilities inside third-party models, datasets, codebases, or LLM endpoints that DataSecure is asked to scan.
- Documented scanner coverage boundaries (for example, unsupported model/dataset formats, static analysis limits, or `DS-MOD-007` incomplete-scan limits described in `README.md`).

## Responsible Disclosure

- Keep vulnerability details confidential within the GitHub Security Advisory thread until maintainers have reviewed the issue and coordinated a fix or advisory.
- All triage, follow-up questions, and fix coordination take place through the GitHub Private Vulnerability Reporting advisory thread.
- Avoid testing against third-party or unauthorized endpoints; reproduce active probe issues only against isolated local test fixtures.
