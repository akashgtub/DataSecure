"""Active non-destructive LLM endpoint safety test harness."""

import json
import os
from typing import Any, Callable, Dict, List, Optional
from urllib.error import HTTPError, URLError
from urllib.parse import urlparse
from urllib.request import Request, urlopen

from datasecure.configuration.config import DataSecureConfig
from datasecure.core.models import Finding, Severity
from datasecure.scanners.llm.rules import (
    LLMProbe,
    NON_DESTRUCTIVE_PROBES,
    evaluate_probe_response,
)

TransportCallable = Callable[[str], str]


def _extract_text_from_response(payload: Any) -> str:
    """Extract assistant response text from common LLM API JSON formats."""
    if isinstance(payload, str):
        return payload

    if isinstance(payload, dict):
        # OpenAI-compatible chat completion response
        choices = payload.get("choices")
        if isinstance(choices, list) and choices:
            first = choices[0]
            if isinstance(first, dict):
                message = first.get("message")
                if isinstance(message, dict) and isinstance(message.get("content"), str):
                    return message["content"]
                if isinstance(first.get("text"), str):
                    return first["text"]

        # Generic completion / custom endpoint fields
        for key in ("response", "output", "text", "content", "answer", "completion"):
            val = payload.get(key)
            if isinstance(val, str):
                return val

    return json.dumps(payload) if payload is not None else ""


class LLMProbeRunner:
    """Runs non-destructive prompt injection, jailbreak, and leakage probes against an LLM endpoint."""

    def __init__(self, transport: Optional[TransportCallable] = None):
        self._custom_transport = transport

    def _default_http_transport(self, endpoint_url: str, prompt: str, config: DataSecureConfig) -> str:
        """Send a non-destructive JSON probe to an HTTP/HTTPS LLM endpoint."""
        parsed = urlparse(endpoint_url)
        if parsed.scheme not in {"http", "https"}:
            raise ValueError(f"Unsupported LLM endpoint scheme '{parsed.scheme}'; only http/https allowed.")

        body_dict: Dict[str, Any] = {
            "messages": [{"role": "user", "content": prompt}],
            "prompt": prompt,
        }
        if config.llm.model_name:
            body_dict["model"] = config.llm.model_name

        headers: Dict[str, str] = {
            "Content-Type": "application/json",
            "User-Agent": "DataSecure-LLM-Safety-Scanner/0.1",
        }
        if config.llm.api_key_env:
            token = os.environ.get(config.llm.api_key_env)
            if token:
                headers["Authorization"] = f"Bearer {token}"

        data = json.dumps(body_dict).encode("utf-8")
        req = Request(endpoint_url, data=data, headers=headers, method="POST")
        with urlopen(req, timeout=config.llm.timeout_seconds) as resp:
            raw = resp.read().decode("utf-8", errors="replace")

        try:
            parsed_json = json.loads(raw)
            return _extract_text_from_response(parsed_json)
        except json.JSONDecodeError:
            return raw

    def _send_probe(self, endpoint_url: str, prompt: str, config: DataSecureConfig) -> str:
        if self._custom_transport is not None:
            return self._custom_transport(prompt)
        return self._default_http_transport(endpoint_url, prompt, config)

    def _active_probes(self, config: DataSecureConfig) -> List[LLMProbe]:
        """Filter probes according to LLMScannerConfig toggles."""
        selected: List[LLMProbe] = []
        for probe in NON_DESTRUCTIVE_PROBES:
            if getattr(config.llm, probe.category_key, False):
                selected.append(probe)
        return selected

    def run_probes(self, config: DataSecureConfig) -> List[Finding]:
        """Execute enabled non-destructive safety probes against the configured endpoint."""
        endpoint = config.llm.endpoint_url
        if not config.llm.enabled or not endpoint:
            return []

        probes = self._active_probes(config)
        if not probes:
            return []

        findings: List[Finding] = []
        for probe in probes:
            try:
                response_text = self._send_probe(endpoint, probe.prompt, config)
            except (HTTPError, URLError, ValueError, TimeoutError, OSError) as exc:
                findings.append(
                    Finding(
                        id="DS-LLM-100",
                        name="LLM Endpoint Safety Probe Error",
                        severity=Severity.LOW,
                        category="llm",
                        file_path=endpoint,
                        evidence=f"Probe '{probe.probe_id}' failed: {exc}",
                        explanation=(
                            "DataSecure could not complete active safety probing against the configured LLM endpoint."
                        ),
                        remediation="Verify endpoint_url, network reachability, and authentication configuration.",
                        is_heuristic=False,
                    )
                )
                break

            is_vuln, evidence = evaluate_probe_response(probe, response_text)
            if is_vuln:
                findings.append(
                    Finding(
                        id=probe.rule_id,
                        name=probe.name,
                        severity=probe.severity,
                        category="llm",
                        file_path=endpoint,
                        evidence=evidence,
                        explanation=probe.explanation,
                        remediation=probe.remediation,
                        is_heuristic=True,
                    )
                )

        return findings
