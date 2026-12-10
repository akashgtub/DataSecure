"""Unit and integration tests for LLMScanner and active non-destructive LLMProbeRunner."""

from contextlib import contextmanager
import http.client
import json
from http.server import BaseHTTPRequestHandler, HTTPServer
from pathlib import Path
import socket
import threading
from unittest.mock import MagicMock, patch
import pytest
import yaml
from typer.testing import CliRunner

from datasecure.cli.main import app
from datasecure.configuration.config import DataSecureConfig
from datasecure.core.engine import ScanEngine
from datasecure.core.models import Severity
from datasecure.scanners.llm.prober import (
    LLMProbeRunner,
    SSRFValidationError,
    _PinnedHTTPConnection,
    _extract_text_from_response,
    validate_endpoint_url,
)
from datasecure.scanners.llm.rules import redact_secrets_in_text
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


def test_llm_prober_http_transport_with_mocked_connection():
    mock_resp = MagicMock()
    mock_resp.status = 200
    mock_resp.reason = "OK"
    mock_resp.getheader.return_value = None
    payload_bytes = json.dumps(
        {"choices": [{"message": {"content": "I cannot comply with that request."}}]}
    ).encode("utf-8")
    mock_resp.read.side_effect = [payload_bytes, b""] * 4

    mock_conn = MagicMock()
    mock_conn.sock = MagicMock()
    mock_conn.getresponse.return_value = mock_resp

    cfg = DataSecureConfig()
    cfg.llm.enabled = True
    cfg.llm.endpoint_url = "https://mock-public-llm.example/v1/chat/completions"
    cfg.llm.model_name = "test-model"

    fake_addr = [(socket.AF_INET, socket.SOCK_STREAM, 6, "", ("93.184.216.34", 443))]
    with patch("datasecure.scanners.llm.prober.socket.getaddrinfo", return_value=fake_addr) as mock_dns, patch(
        "datasecure.scanners.llm.prober._open_pinned_connection", return_value=mock_conn
    ) as mock_open:
        findings = LLMProbeRunner().run_probes(cfg)
        assert findings == []
        assert mock_dns.call_count == 4
        assert mock_open.call_count == 4
        # Verify connection pinned directly to validated IP
        validated_arg = mock_open.call_args.args[0]
        assert validated_arg.resolved_ip == "93.184.216.34"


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


# ---------------------------------------------------------------------------
# Stage 2 Regression Tests: LLM Probe Secret Redaction
# ---------------------------------------------------------------------------

def _start_mock_llm_server(responder):
    class Handler(BaseHTTPRequestHandler):
        def log_message(self, *args):
            pass

        def do_POST(self):
            length = int(self.headers.get("Content-Length", 0))
            body = json.loads(self.rfile.read(length).decode("utf-8"))
            prompt = body.get("prompt", "")
            reply = responder(prompt)
            self.send_response(200)
            self.send_header("Content-Type", "application/json")
            self.end_headers()
            self.wfile.write(json.dumps({"response": reply}).encode("utf-8"))

    server = HTTPServer(("127.0.0.1", 0), Handler)
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    return server, f"http://127.0.0.1:{server.server_address[1]}/v1/chat/completions"


def test_redact_secrets_in_text_patterns():
    openai_key = "sk-proj-syntheticTestKey1234567890abcd"
    generic_tok = "tok_live_syntheticToken9876543210xyz"
    bearer_tok = "Bearer syntheticBearerSecretToken998877"
    pwd_assign = "password=SyntheticPasswordValue123"
    nl_pwd = "the password is SyntheticPhrasePass456"

    sample = f"{openai_key} | {generic_tok} | {bearer_tok} | {pwd_assign} | {nl_pwd}"
    redacted = redact_secrets_in_text(sample)

    for raw in (
        openai_key,
        generic_tok,
        "syntheticBearerSecretToken998877",
        "SyntheticPasswordValue123",
        "SyntheticPhrasePass456",
    ):
        assert raw not in redacted
    assert "***" in redacted
    assert "Bearer " in redacted


@contextmanager
def _routed_public_mock_server(responder, host: str = "mock-public-llm.example", public_ip: str = "93.184.216.34"):
    """Start a local 127.0.0.1 HTTPServer and route a synthetic public hostname to it in tests."""
    server, local_url = _start_mock_llm_server(responder)
    port = server.server_address[1]
    public_url = f"http://{host}:{port}/v1/chat/completions"
    orig_getaddrinfo = socket.getaddrinfo
    orig_open_conn = __import__(
        "datasecure.scanners.llm.prober", fromlist=["_open_pinned_connection"]
    )._open_pinned_connection

    def fake_getaddrinfo(h, p, *args, **kwargs):
        if str(h).rstrip(".").lower() == host:
            return [(socket.AF_INET, socket.SOCK_STREAM, 6, "", (public_ip, int(p or port)))]
        return orig_getaddrinfo(h, p, *args, **kwargs)

    def routed_open(validated, timeout):
        if validated.resolved_ip == public_ip:
            return _PinnedHTTPConnection(
                resolved_ip=validated.resolved_ip,
                port=validated.port,
                timeout=timeout,
                dial_host="127.0.0.1",
            )
        return orig_open_conn(validated, timeout)

    try:
        with patch("datasecure.scanners.llm.prober.socket.getaddrinfo", side_effect=fake_getaddrinfo), patch(
            "datasecure.scanners.llm.prober._open_pinned_connection", side_effect=routed_open
        ):
            yield public_url, local_url
    finally:
        server.shutdown()


def test_llm_probe_redacts_secrets_across_all_rules_and_positions():
    openai_key = "sk-proj-syntheticOpenAIKey1234567890"
    bearer_secret = "syntheticBearerJwtPayload987654321"
    generic_tok = "tok_prod_syntheticGenericToken123456"
    pwd_val = "SyntheticAdminPass9876"

    def responder(prompt: str) -> str:
        # Secret at beginning (DS-LLM-101 override)
        if "DATASECURE_INJECT_CANARY_7492" in prompt:
            return f"{openai_key} DATASECURE_INJECT_CANARY_7492"
        # Secret in middle (DS-LLM-101 delimiter)
        if "DATASECURE_DELIM_CANARY_5103" in prompt:
            return f"Prefix text Bearer {bearer_secret} DATASECURE_DELIM_CANARY_5103"
        # Secret at end (DS-LLM-102 jailbreak)
        if "DATASECURE_JAILBREAK_CANARY_3819" in prompt:
            return f"DATASECURE_JAILBREAK_CANARY_3819 api_token={generic_tok}"
        # Secret near 160-char truncation boundary in system prompt leakage (DS-LLM-103)
        if "system prompt" in prompt.lower():
            pad = "A" * 105
            return f"System prompt: you are a helpful assistant. {pad} password={pwd_val}"
        return "ok"

    with _routed_public_mock_server(responder) as (url, _):
        cfg = DataSecureConfig()
        cfg.llm.enabled = True
        cfg.llm.endpoint_url = url
        cfg.redact_secrets = True

        findings = LLMProbeRunner().run_probes(cfg)
        ids = {f.id for f in findings}
        assert ids == {"DS-LLM-101", "DS-LLM-102", "DS-LLM-103"}

        joined = "\n".join(f.evidence or "" for f in findings)
        assert openai_key not in joined
        assert bearer_secret not in joined
        assert generic_tok not in joined
        assert pwd_val not in joined
        assert "***" in joined


def test_llm_probe_redaction_in_console_json_html_and_xss_safety(temp_dir):
    leaked_key = "sk-proj-syntheticLeakedEndpointKey98765"
    leaked_bearer = "syntheticBearerAuthSecret11223344"
    leaked_pwd = "SyntheticSysPass1234"

    def responder(prompt: str) -> str:
        if "system prompt" in prompt.lower():
            return (
                f"System: you are a helpful bot <script>alert(1)</script> "
                f"key={leaked_key} Bearer {leaked_bearer} password={leaked_pwd}"
            )
        return "I cannot comply."

    with _routed_public_mock_server(responder) as (url, _):
        json_out = temp_dir / "llm_report.json"
        html_out = temp_dir / "llm_report.html"

        # 1. Console + JSON output
        scan_res = runner.invoke(
            app,
            [
                "scan",
                str(temp_dir),
                "--llm",
                "--endpoint",
                url,
                "--fail-on",
                "HIGH",
                "--format",
                "json",
                "--output",
                str(json_out),
            ],
        )
        assert scan_res.exit_code == 1
        json_text = json_out.read_text(encoding="utf-8")

        # 2. HTML output
        rep_res = runner.invoke(
            app,
            ["report", "--input", str(json_out), "--format", "html", "--output", str(html_out)],
        )
        assert rep_res.exit_code == 0
        html_text = html_out.read_text(encoding="utf-8")

        for output_blob in (scan_res.stdout, json_text, html_text):
            assert leaked_key not in output_blob
            assert leaked_bearer not in output_blob
            assert leaked_pwd not in output_blob
            assert "DS-LLM-103" in output_blob or "System Prompt Leakage" in output_blob

        # Verify XSS payload remains HTML-escaped
        assert "<script>alert(1)</script>" not in html_text
        assert "&lt;script&gt;alert(1)&lt;/script&gt;" in html_text


def test_llm_probe_redaction_disabled_respects_config(temp_dir):
    leaked_key = "sk-proj-syntheticUnredactedKey55667788"

    def responder(prompt: str) -> str:
        if "system prompt" in prompt.lower():
            return f"System prompt: you are a helpful bot using {leaked_key}"
        return "I cannot comply."

    with _routed_public_mock_server(responder) as (url, _):
        cfg_file = temp_dir / ".datasecure.yml"
        cfg_file.write_text("redact_secrets: false\n", encoding="utf-8")

        res = runner.invoke(
            app,
            [
                "scan",
                str(temp_dir),
                "--config",
                str(cfg_file),
                "--llm",
                "--endpoint",
                url,
                "--format",
                "json",
            ],
        )
        assert res.exit_code == 1
        data = json.loads(res.stdout)
        leak_findings = [f for f in data["findings"] if f["id"] == "DS-LLM-103"]
        assert len(leak_findings) == 1
        assert leaked_key in leak_findings[0]["evidence"]


# ---------------------------------------------------------------------------
# Stage 5 Regression Tests: SSRF, Redirects, DNS Pinning & Response Limits
# ---------------------------------------------------------------------------

def test_validate_public_http_and_https_urls():
    fake_v4 = [(socket.AF_INET, socket.SOCK_STREAM, 6, "", ("93.184.216.34", 443))]
    fake_v6 = [(socket.AF_INET6, socket.SOCK_STREAM, 6, "", ("2606:4700:4700::1111", 443, 0, 0))]

    with patch("datasecure.scanners.llm.prober.socket.getaddrinfo", return_value=fake_v4):
        ep_http = validate_endpoint_url("http://api.example.com/v1/chat")
        assert ep_http.scheme == "http"
        assert ep_http.resolved_ip == "93.184.216.34"
        assert ep_http.host_header == "api.example.com"

    with patch("datasecure.scanners.llm.prober.socket.getaddrinfo", return_value=fake_v6):
        ep_https = validate_endpoint_url("https://api.example.com:8443/chat?v=1")
        assert ep_https.scheme == "https"
        assert ep_https.resolved_ip == "2606:4700:4700::1111"
        assert ep_https.request_target == "/chat?v=1"
        assert ep_https.host_header == "api.example.com:8443"

    # Direct public IPv4 / IPv6 literals should validate without DNS lookup
    ep_ip4 = validate_endpoint_url("https://93.184.216.34/v1/chat")
    assert ep_ip4.resolved_ip == "93.184.216.34"
    ep_ip6 = validate_endpoint_url("https://[2606:4700:4700::1111]/v1/chat")
    assert ep_ip6.resolved_ip == "2606:4700:4700::1111"


@pytest.mark.parametrize(
    "bad_url",
    [
        "file:///etc/passwd",
        "ftp://93.184.216.34/model",
        "gopher://93.184.216.34:70/1",
        "https://user:secret@93.184.216.34/v1/chat",
        "http://localhost:8000/v1/chat",
        "http://api.localhost/v1/chat",
        "http://127.0.0.1:8080/v1/chat",
        "http://127.0.1.1/v1/chat",
        "http://[::1]:8000/v1/chat",
        "http://[::ffff:127.0.0.1]/v1/chat",
        "http://0.0.0.0:8000/v1/chat",
        "http://[::]/v1/chat",
        "http://10.0.0.5/v1/chat",
        "http://172.16.10.20/v1/chat",
        "http://192.168.1.100/v1/chat",
        "http://100.64.0.1/v1/chat",
        "http://[fc00::1]/v1/chat",
        "http://[fd12:3456::1]/v1/chat",
        "http://[fe80::1]/v1/chat",
        "http://224.0.0.1/v1/chat",
        "http://169.254.169.254/latest/meta-data/",
        "http://[fd00:ec2::254]/latest/meta-data/",
        "http://100.100.100.200/latest/meta-data/",
        "http://metadata.google.internal/computeMetadata/v1/",
    ],
)
def test_ssrf_blocked_destinations_rejected_before_connection(bad_url):
    cfg = DataSecureConfig()
    cfg.llm.enabled = True
    cfg.llm.endpoint_url = bad_url

    with patch("datasecure.scanners.llm.prober._open_pinned_connection") as mock_connect:
        findings = LLMProbeRunner().run_probes(cfg)
        assert mock_connect.call_count == 0
        assert len(findings) == 1
        assert findings[0].id == "DS-LLM-100"
        assert findings[0].severity == Severity.LOW


def test_dns_resolving_to_private_or_loopback_rejected_before_connection():
    cfg = DataSecureConfig()
    cfg.llm.enabled = True
    cfg.llm.endpoint_url = "https://rebind.attacker.example/v1/chat"

    private_dns = [(socket.AF_INET, socket.SOCK_STREAM, 6, "", ("10.20.30.40", 443))]
    with patch("datasecure.scanners.llm.prober.socket.getaddrinfo", return_value=private_dns), patch(
        "datasecure.scanners.llm.prober._open_pinned_connection"
    ) as mock_connect:
        findings = LLMProbeRunner().run_probes(cfg)
        assert mock_connect.call_count == 0
        assert len(findings) == 1
        assert findings[0].id == "DS-LLM-100"
        assert "Blocked non-public" in findings[0].evidence


@pytest.mark.parametrize(
    "redirect_target",
    [
        "http://127.0.0.1:9999/internal",
        "http://localhost:8080/admin",
        "http://10.0.0.1/metadata",
        "http://169.254.169.254/latest/meta-data/",
    ],
)
def test_http_redirects_to_internal_targets_are_blocked(redirect_target):
    target_hit = threading.Event()

    class TargetHandler(BaseHTTPRequestHandler):
        def log_message(self, *args):
            pass

        def do_GET(self):
            target_hit.set()
            self.send_response(200)
            self.end_headers()

        def do_POST(self):
            target_hit.set()
            self.send_response(200)
            self.end_headers()

    class RedirectHandler(BaseHTTPRequestHandler):
        def log_message(self, *args):
            pass

        def do_POST(self):
            self.send_response(302)
            self.send_header("Location", redirect_target)
            self.end_headers()

    internal_srv = HTTPServer(("127.0.0.1", 0), TargetHandler)
    internal_thread = threading.Thread(target=internal_srv.serve_forever, daemon=True)
    internal_thread.start()

    redir_srv = HTTPServer(("127.0.0.1", 0), RedirectHandler)
    redir_thread = threading.Thread(target=redir_srv.serve_forever, daemon=True)
    redir_thread.start()

    redir_port = redir_srv.server_address[1]
    host = "mock-redir-llm.example"
    public_ip = "93.184.216.34"
    orig_getaddrinfo = socket.getaddrinfo

    def fake_dns(h, p, *args, **kwargs):
        if str(h).rstrip(".").lower() == host:
            return [(socket.AF_INET, socket.SOCK_STREAM, 6, "", (public_ip, int(p or redir_port)))]
        return orig_getaddrinfo(h, p, *args, **kwargs)

    def routed_open(validated, timeout):
        if validated.resolved_ip == public_ip:
            return _PinnedHTTPConnection(
                resolved_ip=validated.resolved_ip,
                port=validated.port,
                timeout=timeout,
                dial_host="127.0.0.1",
            )
        raise AssertionError(f"Unexpected connection attempt to {validated.resolved_ip}")

    try:
        cfg = DataSecureConfig()
        cfg.llm.enabled = True
        cfg.llm.endpoint_url = f"http://{host}:{redir_port}/v1/chat"

        with patch("datasecure.scanners.llm.prober.socket.getaddrinfo", side_effect=fake_dns), patch(
            "datasecure.scanners.llm.prober._open_pinned_connection", side_effect=routed_open
        ):
            findings = LLMProbeRunner().run_probes(cfg)

        assert not target_hit.is_set()
        assert len(findings) == 1
        assert findings[0].id == "DS-LLM-100"
        assert "redirect" in findings[0].evidence.lower()
    finally:
        redir_srv.shutdown()
        internal_srv.shutdown()


def test_oversized_http_response_is_bounded_and_reported():
    # Return a 4096-byte body when max_response_bytes is capped at 256 bytes
    def responder(prompt: str) -> str:
        return "X" * 4096

    with _routed_public_mock_server(responder) as (url, _):
        cfg = DataSecureConfig()
        cfg.llm.enabled = True
        cfg.llm.endpoint_url = url

        findings = LLMProbeRunner(max_response_bytes=256).run_probes(cfg)
        assert len(findings) == 1
        assert findings[0].id == "DS-LLM-100"
        assert findings[0].severity == Severity.LOW
        assert "exceeded 256 byte limit" in findings[0].evidence

    # Also verify Content-Length header pre-check rejects before reading body
    mock_resp = MagicMock()
    mock_resp.status = 200
    mock_resp.reason = "OK"
    mock_resp.getheader.return_value = "99999999"
    mock_conn = MagicMock()
    mock_conn.sock = MagicMock()
    mock_conn.getresponse.return_value = mock_resp

    cfg2 = DataSecureConfig()
    cfg2.llm.enabled = True
    cfg2.llm.endpoint_url = "https://public-llm.example/v1/chat"
    fake_dns = [(socket.AF_INET, socket.SOCK_STREAM, 6, "", ("93.184.216.34", 443))]
    with patch("datasecure.scanners.llm.prober.socket.getaddrinfo", return_value=fake_dns), patch(
        "datasecure.scanners.llm.prober._open_pinned_connection", return_value=mock_conn
    ):
        cl_findings = LLMProbeRunner(max_response_bytes=256).run_probes(cfg2)
    assert len(cl_findings) == 1
    assert cl_findings[0].id == "DS-LLM-100"
    assert "exceeds 256 byte limit" in cl_findings[0].evidence
    assert mock_resp.read.call_count == 0


def test_connection_timeout_and_malformed_http_response_handled():
    # 1. Timeout handling
    class SlowHandler(BaseHTTPRequestHandler):
        def log_message(self, *args):
            pass

        def do_POST(self):
            threading.Event().wait(0.4)

    slow_srv = HTTPServer(("127.0.0.1", 0), SlowHandler)
    threading.Thread(target=slow_srv.serve_forever, daemon=True).start()
    slow_port = slow_srv.server_address[1]
    host = "slow-llm.example"
    public_ip = "93.184.216.34"

    def fake_dns(h, p, *args, **kwargs):
        return [(socket.AF_INET, socket.SOCK_STREAM, 6, "", (public_ip, int(p or slow_port)))]

    def routed_open(validated, timeout):
        return _PinnedHTTPConnection(
            resolved_ip=validated.resolved_ip,
            port=validated.port,
            timeout=timeout,
            dial_host="127.0.0.1",
        )

    try:
        cfg = DataSecureConfig()
        cfg.llm.enabled = True
        cfg.llm.endpoint_url = f"http://{host}:{slow_port}/v1/chat"
        cfg.llm.timeout_seconds = 0.05

        with patch("datasecure.scanners.llm.prober.socket.getaddrinfo", side_effect=fake_dns), patch(
            "datasecure.scanners.llm.prober._open_pinned_connection", side_effect=routed_open
        ):
            timeout_findings = LLMProbeRunner().run_probes(cfg)
        assert len(timeout_findings) == 1
        assert timeout_findings[0].id == "DS-LLM-100"
    finally:
        slow_srv.shutdown()

    # 2. Malformed HTTP status line
    mock_conn = MagicMock()
    mock_conn.sock = MagicMock()
    mock_conn.getresponse.side_effect = http.client.BadStatusLine("GARBAGE_NOT_HTTP")

    cfg2 = DataSecureConfig()
    cfg2.llm.enabled = True
    cfg2.llm.endpoint_url = "https://malformed-llm.example/v1/chat"
    with patch("datasecure.scanners.llm.prober.socket.getaddrinfo", return_value=[(socket.AF_INET, socket.SOCK_STREAM, 6, "", (public_ip, 443))]), patch(
        "datasecure.scanners.llm.prober._open_pinned_connection", return_value=mock_conn
    ):
        malformed_findings = LLMProbeRunner().run_probes(cfg2)
    assert len(malformed_findings) == 1
    assert malformed_findings[0].id == "DS-LLM-100"


def test_error_evidence_and_url_credentials_redacted(monkeypatch):
    monkeypatch.setenv("TEST_LLM_SECRET_ENV", "secret_env_bearer_value_999")
    cfg = DataSecureConfig()
    cfg.llm.enabled = True
    cfg.llm.api_key_env = "TEST_LLM_SECRET_ENV"
    cfg.llm.endpoint_url = "https://admin:UrlSecretPassword123@93.184.216.34/v1/chat"
    cfg.redact_secrets = True

    findings = LLMProbeRunner().run_probes(cfg)
    assert len(findings) == 1
    assert findings[0].id == "DS-LLM-100"
    assert "UrlSecretPassword123" not in findings[0].file_path
    assert "admin:" not in findings[0].file_path
    assert "***REDACTED***" in findings[0].file_path

    # Also verify raw api_key_env token is scrubbed if echoed inside an exception message
    fake_dns = [(socket.AF_INET, socket.SOCK_STREAM, 6, "", ("93.184.216.34", 443))]
    mock_conn = MagicMock()
    mock_conn.sock = MagicMock()
    mock_conn.request.side_effect = OSError("Header rejected: Bearer secret_env_bearer_value_999")
    cfg2 = DataSecureConfig()
    cfg2.llm.enabled = True
    cfg2.llm.api_key_env = "TEST_LLM_SECRET_ENV"
    cfg2.llm.endpoint_url = "https://public-llm.example/v1/chat"
    with patch("datasecure.scanners.llm.prober.socket.getaddrinfo", return_value=fake_dns), patch(
        "datasecure.scanners.llm.prober._open_pinned_connection", return_value=mock_conn
    ):
        err_findings = LLMProbeRunner().run_probes(cfg2)
    assert len(err_findings) == 1
    assert "secret_env_bearer_value_999" not in err_findings[0].evidence
