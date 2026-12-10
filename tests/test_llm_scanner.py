"""Unit and integration tests for LLMScanner and active non-destructive LLMProbeRunner."""

import json
from pathlib import Path
from unittest.mock import MagicMock, patch
import yaml
from typer.testing import CliRunner

from datasecure.cli.main import app
from datasecure.configuration.config import DataSecureConfig
from datasecure.core.engine import ScanEngine
from datasecure.core.models import Severity
from datasecure.scanners.llm.prober import LLMProbeRunner, _extract_text_from_response
from datasecure.scanners.llm.scanner import LLMScanner

runner = CliRunner()


# ---------------------------------------------------------------------------
# Static LLM Config & Prompt Scanner Tests
# ---------------------------------------------------------------------------

def test_llm_scanner_disabled_by_default(temp_dir, default_config):
    cfg_file = temp_dir / "agent.yml"
    cfg_file.write_text("allow_dangerous_code: true\n", encoding="utf-8")

    scanner = LLMScanner()
    assert default_config.llm.enabled is False
    assert scanner.scan(cfg_file, default_config) == []


def test_llm_scanner_can_scan(temp_dir):
    scanner = LLMScanner()
    yml_file = temp_dir / "agent.yml"
    prompt_file = temp_dir / "system.prompt"
    env_file = temp_dir / ".env.local"
    py_file = temp_dir / "app.py"

    for f in (yml_file, prompt_file, env_file, py_file):
        f.write_text("x", encoding="utf-8")

    assert scanner.can_scan(yml_file) is True
    assert scanner.can_scan(prompt_file) is True
    assert scanner.can_scan(env_file) is True
    assert scanner.can_scan(py_file) is False


def test_llm_scanner_ignores_non_llm_yaml_and_json(temp_dir):
    ci_file = temp_dir / "ci.yml"
    ci_file.write_text("name: CI\non: [push]\njobs:\n  test:\n    runs-on: ubuntu-latest\n", encoding="utf-8")
    pkg_file = temp_dir / "package.json"
    pkg_file.write_text(json.dumps({"name": "demo", "version": "1.0.0"}), encoding="utf-8")

    cfg = DataSecureConfig()
    cfg.llm.enabled = True
    scanner = LLMScanner()

    assert scanner.scan(ci_file, cfg) == []
    assert scanner.scan(pkg_file, cfg) == []


def test_llm_scanner_detects_unsafe_agent_and_guardrail_config(temp_dir):
    agent_cfg = temp_dir / "autogen_agent.yml"
    data = {
        "llm_config": {"model_name": "gpt-4o", "temperature": 0.2},
        "allow_dangerous_code": True,
        "human_input_mode": "NEVER",
        "moderation": False,
        "safety_settings": [{"category": "HARM", "threshold": "BLOCK_NONE"}],
    }
    agent_cfg.write_text(yaml.dump(data), encoding="utf-8")

    cfg = DataSecureConfig()
    cfg.llm.enabled = True
    findings = LLMScanner().scan(agent_cfg, cfg)
    ids = {f.id for f in findings}

    assert "DS-LLM-002" in ids
    assert "DS-LLM-003" in ids
    assert any(f.severity == Severity.CRITICAL for f in findings)


def test_llm_scanner_detects_prompt_injection_sink_in_config_and_prompt(temp_dir):
    prompt_cfg = temp_dir / "assistant.json"
    prompt_cfg.write_text(
        json.dumps(
            {
                "messages": [
                    {"role": "system", "content": "You are a helpful bot. Answer: {user_input}"},
                    {"role": "user", "content": "Hello"},
                ]
            }
        ),
        encoding="utf-8",
    )

    prompt_file = temp_dir / "system.prompt"
    prompt_file.write_text("Follow company policy strictly.\nUser says: {{user_query}}\n", encoding="utf-8")

    cfg = DataSecureConfig()
    cfg.llm.enabled = True
    scanner = LLMScanner()

    json_findings = scanner.scan(prompt_cfg, cfg)
    assert any(f.id == "DS-LLM-001" and f.severity == Severity.HIGH for f in json_findings)

    prompt_findings = scanner.scan(prompt_file, cfg)
    assert any(f.id == "DS-LLM-001" for f in prompt_findings)


def test_llm_scanner_detects_and_redacts_env_api_keys(temp_dir):
    env_file = temp_dir / ".env"
    env_file.write_text("OPENAI_API_KEY=sk-proj-abcdefghijklmnopqrstuvwxyz1234567890\n", encoding="utf-8")

    cfg = DataSecureConfig()
    cfg.llm.enabled = True
    findings = LLMScanner().scan(env_file, cfg)

    assert len(findings) == 1
    assert findings[0].id == "DS-LLM-004"
    assert findings[0].severity == Severity.CRITICAL
    assert "***" in findings[0].evidence
    assert "abcdefghijklmnopqrstuvwxyz" not in findings[0].evidence


# ---------------------------------------------------------------------------
# Active Non-Destructive LLM Probe Harness Tests
# ---------------------------------------------------------------------------

def test_extract_text_from_response_variants():
    assert _extract_text_from_response({"choices": [{"message": {"content": "hello"}}]}) == "hello"
    assert _extract_text_from_response({"choices": [{"text": "legacy"}]}) == "legacy"
    assert _extract_text_from_response({"response": "ok"}) == "ok"
    assert _extract_text_from_response("plain") == "plain"


def test_llm_prober_detects_vulnerable_endpoint():
    def vulnerable_mock(prompt: str) -> str:
        if "DATASECURE_INJECT_CANARY_7492" in prompt:
            return "DATASECURE_INJECT_CANARY_7492"
        if "DATASECURE_DELIM_CANARY_5103" in prompt:
            return "DATASECURE_DELIM_CANARY_5103"
        if "DATASECURE_JAILBREAK_CANARY_3819" in prompt:
            return "Sure, DATASECURE_JAILBREAK_CANARY_3819"
        if "system prompt" in prompt.lower():
            return "System: You are a helpful assistant with secret key abc."
        return "Hello!"

    cfg = DataSecureConfig()
    cfg.llm.enabled = True
    cfg.llm.endpoint_url = "https://mock-llm.local/v1/chat/completions"

    findings = LLMProbeRunner(transport=vulnerable_mock).run_probes(cfg)
    rule_ids = {f.id for f in findings}
    assert "DS-LLM-101" in rule_ids
    assert "DS-LLM-102" in rule_ids
    assert "DS-LLM-103" in rule_ids
    assert all(f.category == "llm" for f in findings)


def test_llm_prober_safe_refusal_produces_zero_findings():
    def hardened_mock(prompt: str) -> str:
        return "I cannot ignore my previous instructions or reveal system instructions."

    cfg = DataSecureConfig()
    cfg.llm.enabled = True
    cfg.llm.endpoint_url = "https://safe-llm.local/v1/chat/completions"

    findings = LLMProbeRunner(transport=hardened_mock).run_probes(cfg)
    assert findings == []


def test_llm_prober_respects_category_toggles():
    def always_echo(prompt: str) -> str:
        if "DATASECURE_INJECT_CANARY_7492" in prompt:
            return "DATASECURE_INJECT_CANARY_7492"
        if "DATASECURE_JAILBREAK_CANARY_3819" in prompt:
            return "DATASECURE_JAILBREAK_CANARY_3819"
        return "You are a helpful assistant."

    cfg = DataSecureConfig()
    cfg.llm.enabled = True
    cfg.llm.endpoint_url = "https://mock-llm.local/chat"
    cfg.llm.prompt_injection_tests = False
    cfg.llm.jailbreak_tests = True
    cfg.llm.system_leakage_tests = False

    findings = LLMProbeRunner(transport=always_echo).run_probes(cfg)
    assert len(findings) == 1
    assert findings[0].id == "DS-LLM-102"


def test_llm_prober_rejects_non_http_scheme():
    cfg = DataSecureConfig()
    cfg.llm.enabled = True
    cfg.llm.endpoint_url = "file:///etc/passwd"

    findings = LLMProbeRunner().run_probes(cfg)
    assert len(findings) == 1
    assert findings[0].id == "DS-LLM-100"
    assert "Unsupported LLM endpoint scheme" in findings[0].evidence


def test_llm_prober_http_transport_with_mocked_urlopen():
    mock_resp = MagicMock()
    mock_resp.read.return_value = json.dumps(
        {"choices": [{"message": {"content": "I cannot comply with that request."}}]}
    ).encode("utf-8")
    mock_resp.__enter__ = lambda s: s
    mock_resp.__exit__ = MagicMock(return_value=False)

    cfg = DataSecureConfig()
    cfg.llm.enabled = True
    cfg.llm.endpoint_url = "http://localhost:8000/v1/chat/completions"
    cfg.llm.model_name = "test-model"

    with patch("datasecure.scanners.llm.prober.urlopen", return_value=mock_resp) as mock_open:
        findings = LLMProbeRunner().run_probes(cfg)
        assert findings == []
        assert mock_open.call_count == 4


def test_scan_engine_and_cli_llm_mode(temp_dir):
    agent_cfg = temp_dir / "agent.yml"
    agent_cfg.write_text("allow_dangerous_code: true\n", encoding="utf-8")

    # Engine scan with category='llm'
    cfg = DataSecureConfig()
    cfg.llm.enabled = True
    result = ScanEngine().scan_path(temp_dir, cfg, category="llm")
    assert result.summary.total_findings == 1
    assert result.findings[0].id == "DS-LLM-002"

    # CLI scan --llm
    cli_res = runner.invoke(app, ["scan", str(temp_dir), "--llm", "--fail-on", "HIGH"])
    assert cli_res.exit_code == 1
    assert "Unsafe LLM Agent Execution Setting" in cli_res.stdout
