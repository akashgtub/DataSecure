"""Active non-destructive LLM endpoint safety test harness."""

from dataclasses import dataclass
import http.client
import ipaddress
import json
import os
import socket
import ssl
from typing import Any, Callable, Dict, List, Optional, Tuple, Union
from urllib.parse import urlsplit

from datasecure.configuration.config import DataSecureConfig
from datasecure.core.models import Finding, Severity
from datasecure.scanners.llm.rules import (
    LLMProbe,
    NON_DESTRUCTIVE_PROBES,
    evaluate_probe_response,
    redact_secrets_in_text,
)

TransportCallable = Callable[[str], str]
IPAddress = Union[ipaddress.IPv4Address, ipaddress.IPv6Address]

DEFAULT_MAX_RESPONSE_BYTES = 1 * 1024 * 1024  # 1 MiB
_READ_CHUNK_BYTES = 65536

_CGNAT_NETWORK = ipaddress.ip_network("100.64.0.0/10")
_CLOUD_METADATA_V4 = ipaddress.ip_network("169.254.169.254/32")
_CLOUD_METADATA_V6 = ipaddress.ip_network("fd00:ec2::254/128")
_ALIBABA_METADATA_V4 = ipaddress.ip_network("100.100.100.200/32")

_BLOCKED_HOSTNAMES = {
    "localhost",
    "localhost.localdomain",
    "ip6-localhost",
    "ip6-loopback",
    "metadata.google.internal",
    "metadata.goog",
    "metadata",
    "instance-data",
}


class SSRFValidationError(ValueError):
    """Raised when an LLM endpoint URL or redirect target fails SSRF validation."""


class ResponseTooLargeError(ValueError):
    """Raised when an LLM endpoint response exceeds the configured byte limit."""


@dataclass(frozen=True)
class ValidatedEndpoint:
    """Validated HTTP/HTTPS endpoint target pinned to a resolved public IP."""

    scheme: str
    hostname: str
    port: int
    request_target: str
    host_header: str
    resolved_ip: str


def _validate_ip_address(ip_obj: IPAddress) -> None:
    """Ensure a resolved IPv4 or IPv6 address is strictly globally routable and public."""
    if isinstance(ip_obj, ipaddress.IPv6Address):
        if ip_obj.ipv4_mapped is not None:
            _validate_ip_address(ip_obj.ipv4_mapped)
        if ip_obj.sixtofour is not None:
            _validate_ip_address(ip_obj.sixtofour)
        if ip_obj.teredo is not None:
            _validate_ip_address(ip_obj.teredo[0])
            _validate_ip_address(ip_obj.teredo[1])

    if (
        not ip_obj.is_global
        or ip_obj.is_private
        or ip_obj.is_loopback
        or ip_obj.is_link_local
        or ip_obj.is_multicast
        or ip_obj.is_reserved
        or ip_obj.is_unspecified
        or ip_obj in _CGNAT_NETWORK
        or ip_obj in _CLOUD_METADATA_V4
        or ip_obj in _CLOUD_METADATA_V6
        or ip_obj in _ALIBABA_METADATA_V4
    ):
        raise SSRFValidationError(
            f"Blocked non-public LLM endpoint IP address '{ip_obj}'."
        )


def _resolve_and_validate_host(hostname: str, port: int) -> str:
    """Resolve hostname via DNS and validate every returned address before connecting."""
    host_norm = hostname.rstrip(".").lower()
    if (
        not host_norm
        or host_norm in _BLOCKED_HOSTNAMES
        or host_norm.endswith(".localhost")
        or host_norm.endswith(".internal")
        or host_norm.endswith(".local")
    ):
        raise SSRFValidationError(
            f"Blocked internal or restricted LLM endpoint hostname '{hostname}'."
        )

    # Reject scoped IPv6 zone identifiers (e.g., fe80::1%eth0)
    if "%" in host_norm:
        raise SSRFValidationError("Blocked scoped IPv6 address in LLM endpoint URL.")

    # Direct IP literal check
    try:
        literal_ip = ipaddress.ip_address(host_norm)
    except ValueError:
        literal_ip = None

    if literal_ip is not None:
        _validate_ip_address(literal_ip)
        return str(literal_ip)

    try:
        addr_infos = socket.getaddrinfo(host_norm, port, family=socket.AF_UNSPEC, type=socket.SOCK_STREAM)
    except socket.gaierror as exc:
        raise SSRFValidationError(
            f"Failed to resolve LLM endpoint hostname '{hostname}': {exc}"
        ) from exc

    if not addr_infos:
        raise SSRFValidationError(f"Hostname '{hostname}' resolved to no addresses.")

    validated_ips: List[str] = []
    for _, _, _, _, sockaddr in addr_infos:
        raw_ip = sockaddr[0]
        if "%" in raw_ip:
            raise SSRFValidationError(f"Blocked scoped address '{raw_ip}' for '{hostname}'.")
        ip_obj = ipaddress.ip_address(raw_ip)
        _validate_ip_address(ip_obj)
        validated_ips.append(str(ip_obj))

    return validated_ips[0]


def validate_endpoint_url(endpoint_url: str) -> ValidatedEndpoint:
    """Validate an LLM endpoint URL against SSRF rules and pin its resolved public IP."""
    if not endpoint_url or any(ch in endpoint_url for ch in ("\r", "\n", "\x00")):
        raise SSRFValidationError("Invalid LLM endpoint URL.")

    parsed = urlsplit(endpoint_url.strip())
    scheme = parsed.scheme.lower()
    if scheme not in {"http", "https"}:
        raise SSRFValidationError(
            f"Unsupported LLM endpoint scheme '{scheme}'; only http/https allowed."
        )

    if parsed.username is not None or parsed.password is not None:
        raise SSRFValidationError(
            "Endpoint URL must not contain embedded username or password credentials."
        )

    hostname = parsed.hostname
    if not hostname:
        raise SSRFValidationError("LLM endpoint URL must specify a valid hostname.")

    try:
        port = parsed.port
    except ValueError as exc:
        raise SSRFValidationError(f"Invalid port in LLM endpoint URL: {exc}") from exc

    if port is None:
        port = 443 if scheme == "https" else 80

    resolved_ip = _resolve_and_validate_host(hostname, port)

    request_target = parsed.path or "/"
    if parsed.query:
        request_target = f"{request_target}?{parsed.query}"

    formatted_host = f"[{hostname}]" if ":" in hostname else hostname
    default_port = 443 if scheme == "https" else 80
    host_header = formatted_host if port == default_port else f"{formatted_host}:{port}"

    return ValidatedEndpoint(
        scheme=scheme,
        hostname=hostname,
        port=port,
        request_target=request_target,
        host_header=host_header,
        resolved_ip=resolved_ip,
    )


class _PinnedHTTPConnection(http.client.HTTPConnection):
    """HTTPConnection connecting directly to a pre-validated IP to reduce TOCTOU DNS rebinding."""

    def __init__(
        self,
        resolved_ip: str,
        port: int,
        timeout: float,
        dial_host: Optional[str] = None,
    ):
        super().__init__(dial_host or resolved_ip, port=port, timeout=timeout)


class _PinnedHTTPSConnection(http.client.HTTPSConnection):
    """HTTPSConnection connecting to a pre-validated IP while verifying TLS against hostname."""

    def __init__(
        self,
        resolved_ip: str,
        port: int,
        server_hostname: str,
        timeout: float,
        dial_host: Optional[str] = None,
    ):
        super().__init__(
            dial_host or resolved_ip,
            port=port,
            timeout=timeout,
            context=ssl.create_default_context(),
        )
        self._server_hostname = server_hostname

    def connect(self) -> None:
        sock = socket.create_connection((self.host, self.port), self.timeout, self.source_address)
        try:
            sock.settimeout(self.timeout)
            self.sock = self._context.wrap_socket(sock, server_hostname=self._server_hostname)
        except Exception:
            sock.close()
            raise


def _open_pinned_connection(validated: ValidatedEndpoint, timeout: float) -> http.client.HTTPConnection:
    """Create an HTTP or HTTPS connection pinned to the validated IP address."""
    if validated.scheme == "https":
        return _PinnedHTTPSConnection(
            resolved_ip=validated.resolved_ip,
            port=validated.port,
            server_hostname=validated.hostname,
            timeout=timeout,
        )
    return _PinnedHTTPConnection(
        resolved_ip=validated.resolved_ip,
        port=validated.port,
        timeout=timeout,
    )


def _read_bounded_response(resp: http.client.HTTPResponse, max_bytes: int) -> bytes:
    """Read HTTP response body in bounded chunks, rejecting payloads larger than max_bytes."""
    content_length = resp.getheader("Content-Length")
    if content_length is not None:
        try:
            declared_len = int(content_length.strip())
        except ValueError:
            declared_len = -1
        if declared_len > max_bytes:
            raise ResponseTooLargeError(
                f"LLM endpoint response Content-Length ({declared_len} bytes) exceeds {max_bytes} byte limit."
            )

    chunks: List[bytes] = []
    total = 0
    while total <= max_bytes:
        to_read = min(_READ_CHUNK_BYTES, max_bytes + 1 - total)
        chunk = resp.read(to_read)
        if not chunk:
            break
        chunks.append(chunk)
        total += len(chunk)

    if total > max_bytes:
        raise ResponseTooLargeError(
            f"LLM endpoint response exceeded {max_bytes} byte limit."
        )

    return b"".join(chunks)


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

    def __init__(
        self,
        transport: Optional[TransportCallable] = None,
        max_response_bytes: int = DEFAULT_MAX_RESPONSE_BYTES,
    ):
        self._custom_transport = transport
        self._max_response_bytes = max_response_bytes

    def _default_http_transport(self, endpoint_url: str, prompt: str, config: DataSecureConfig) -> str:
        """Send a non-destructive JSON probe to a validated HTTP/HTTPS LLM endpoint without redirects."""
        validated = validate_endpoint_url(endpoint_url)

        body_dict: Dict[str, Any] = {
            "messages": [{"role": "user", "content": prompt}],
            "prompt": prompt,
        }
        if config.llm.model_name:
            body_dict["model"] = config.llm.model_name

        headers: Dict[str, str] = {
            "Host": validated.host_header,
            "Content-Type": "application/json",
            "User-Agent": "DataSecure-LLM-Safety-Scanner/0.1",
            "Connection": "close",
        }
        if config.llm.api_key_env:
            token = os.environ.get(config.llm.api_key_env)
            if token:
                headers["Authorization"] = f"Bearer {token}"

        data = json.dumps(body_dict).encode("utf-8")
        timeout = config.llm.timeout_seconds
        conn = _open_pinned_connection(validated, timeout=timeout)
        try:
            conn.request("POST", validated.request_target, body=data, headers=headers)
            if conn.sock is not None:
                conn.sock.settimeout(timeout)
            resp = conn.getresponse()

            if 300 <= resp.status < 400:
                location = resp.getheader("Location")
                if location:
                    # Validate redirect target purely for safe diagnostics; redirects are never followed.
                    raise SSRFValidationError(
                        f"HTTP redirect ({resp.status}) blocked for security probe (target: {location})."
                    )
                raise SSRFValidationError(f"HTTP redirect ({resp.status}) blocked for security probe.")

            if resp.status >= 400:
                raise http.client.HTTPException(f"HTTP {resp.status} {resp.reason}")

            raw_bytes = _read_bounded_response(resp, self._max_response_bytes)
        finally:
            conn.close()

        raw = raw_bytes.decode("utf-8", errors="replace")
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

    def _sanitize_error_detail(
        self,
        exc: Exception,
        config: DataSecureConfig,
    ) -> str:
        """Sanitize exception details so credentials or auth headers never leak into findings."""
        msg = f"{exc}"
        if config.llm.api_key_env:
            token = os.environ.get(config.llm.api_key_env)
            if token:
                msg = msg.replace(token, "***REDACTED***")
        if config.redact_secrets:
            msg = redact_secrets_in_text(msg)
        return msg

    def _sanitize_endpoint_label(self, endpoint: str, config: DataSecureConfig) -> str:
        """Strip embedded URL credentials and redact secret patterns from endpoint label."""
        if not config.redact_secrets:
            return endpoint
        try:
            parsed = urlsplit(endpoint)
            if parsed.username is not None or parsed.password is not None:
                host = parsed.hostname or ""
                if ":" in host:
                    host = f"[{host}]"
                port_part = f":{parsed.port}" if parsed.port is not None else ""
                netloc = f"***REDACTED***@{host}{port_part}"
                endpoint = parsed._replace(netloc=netloc).geturl()
        except Exception:
            pass
        return redact_secrets_in_text(endpoint)

    def run_probes(self, config: DataSecureConfig) -> List[Finding]:
        """Execute enabled non-destructive safety probes against the configured endpoint."""
        endpoint = config.llm.endpoint_url
        if not config.llm.enabled or not endpoint:
            return []

        probes = self._active_probes(config)
        if not probes:
            return []

        safe_endpoint = self._sanitize_endpoint_label(endpoint, config)
        findings: List[Finding] = []
        for probe in probes:
            try:
                response_text = self._send_probe(endpoint, probe.prompt, config)
            except (
                http.client.HTTPException,
                ssl.SSLError,
                ValueError,
                TimeoutError,
                OSError,
            ) as exc:
                sanitized_exc = self._sanitize_error_detail(exc, config)
                findings.append(
                    Finding(
                        id="DS-LLM-100",
                        name="LLM Endpoint Safety Probe Error",
                        severity=Severity.LOW,
                        category="llm",
                        file_path=safe_endpoint,
                        evidence=f"Probe '{probe.probe_id}' failed: {sanitized_exc}",
                        explanation=(
                            "DataSecure could not complete active safety probing against the configured LLM endpoint."
                        ),
                        remediation="Verify endpoint_url, network reachability, and authentication configuration.",
                        is_heuristic=False,
                    )
                )
                break

            is_vuln, evidence = evaluate_probe_response(
                probe,
                response_text,
                redact_secrets=config.redact_secrets,
            )
            if is_vuln:
                findings.append(
                    Finding(
                        id=probe.rule_id,
                        name=probe.name,
                        severity=probe.severity,
                        category="llm",
                        file_path=safe_endpoint,
                        evidence=evidence,
                        explanation=probe.explanation,
                        remediation=probe.remediation,
                        is_heuristic=True,
                    )
                )

        return findings
