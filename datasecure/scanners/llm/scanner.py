"""Static LLM configuration and prompt safety scanner."""

import json
from pathlib import Path
from typing import Any, Dict, List, Set, Tuple
import yaml

from datasecure.configuration.config import DataSecureConfig
from datasecure.core.models import Finding, Severity
from datasecure.scanners.base import BaseScanner
from datasecure.scanners.dataset.rules import redact_sensitive_value
from datasecure.scanners.llm.rules import (
    DISABLED_GUARDRAIL_FLAGS,
    LLM_CONFIG_INDICATOR_KEYS,
    UNSAFE_EXECUTION_FLAGS,
    UNVALIDATED_PLACEHOLDER_PATTERN,
)
from datasecure.scanners.source_code.rules import AI_KEY_PATTERNS


class LLMScanner(BaseScanner):
    """Static security scanner for LLM configs, prompt templates, and guardrail settings."""

    SUPPORTED_EXTENSIONS = {".yml", ".yaml", ".json", ".prompt"}

    @property
    def name(self) -> str:
        return "LLMScanner"

    @property
    def category(self) -> str:
        return "llm"

    def can_scan(self, path: Path) -> bool:
        if not path.is_file():
            return False
        if path.name == ".env" or path.name.startswith(".env."):
            return True
        return path.suffix.lower() in self.SUPPORTED_EXTENSIONS

    def scan(self, path: Path, config: DataSecureConfig) -> List[Finding]:
        if not config.llm.enabled:
            return []

        if not path.exists():
            return []

        if not self.is_file_size_safe(path, max_mb=config.max_file_size_mb):
            return [
                Finding(
                    id="DS-LLM-000",
                    name="Oversized LLM Configuration File",
                    severity=Severity.LOW,
                    category=self.category,
                    file_path=str(path),
                    explanation=(
                        f"File size ({path.stat().st_size / (1024*1024):.1f} MB) exceeds "
                        f"configured limit of {config.max_file_size_mb} MB."
                    ),
                    remediation="Increase max_file_size_mb in .datasecure.yml or split configuration.",
                    is_heuristic=True,
                )
            ]

        try:
            content = path.read_text(encoding="utf-8", errors="replace")
        except Exception as exc:
            return [
                Finding(
                    id="DS-LLM-005",
                    name="Error Reading LLM Configuration File",
                    severity=Severity.LOW,
                    category=self.category,
                    file_path=str(path),
                    explanation=f"Could not read file: {exc}",
                    remediation="Verify file permissions and UTF-8 encoding.",
                    is_heuristic=False,
                )
            ]

        findings: List[Finding] = []
        seen: Set[Tuple[str, str]] = set()

        suffix = path.suffix.lower()
        is_env_file = path.name == ".env" or path.name.startswith(".env.")

        if is_env_file:
            self._scan_raw_secrets(content, path, config, findings, seen)
            return findings

        if suffix == ".prompt":
            self._scan_raw_secrets(content, path, config, findings, seen)
            self._scan_prompt_text(content, path, findings, seen)
            return findings

        # Structured YAML or JSON configuration
        parsed: Any = None
        try:
            if suffix == ".json":
                parsed = json.loads(content)
            else:
                parsed = yaml.safe_load(content)
        except Exception:
            # Let DatasetScanner report malformed JSON; ignore non-LLM malformed files here
            return []

        if not self._looks_like_llm_config(parsed):
            return []

        self._scan_raw_secrets(content, path, config, findings, seen)
        self._inspect_structured_config(parsed, path, findings, seen)
        return findings

    def _looks_like_llm_config(self, obj: Any) -> bool:
        """Check whether parsed YAML/JSON structure contains LLM or agent configuration keys."""
        if isinstance(obj, dict):
            for key, val in obj.items():
                if isinstance(key, str) and key.lower() in LLM_CONFIG_INDICATOR_KEYS:
                    return True
                if self._looks_like_llm_config(val):
                    return True
        elif isinstance(obj, list):
            for item in obj:
                if self._looks_like_llm_config(item):
                    return True
        return False

    def _record_unique(
        self,
        finding: Finding,
        findings: List[Finding],
        seen: Set[Tuple[str, str]],
        dedup_key: str,
    ) -> None:
        key = (finding.id, dedup_key)
        if key not in seen:
            seen.add(key)
            findings.append(finding)

    def _scan_raw_secrets(
        self,
        content: str,
        path: Path,
        config: DataSecureConfig,
        findings: List[Finding],
        seen: Set[Tuple[str, str]],
    ) -> None:
        """Check for hardcoded AI provider credentials inside LLM config or prompt files."""
        for line_idx, line in enumerate(content.splitlines(), start=1):
            for pattern, provider in AI_KEY_PATTERNS:
                match = pattern.search(line)
                if match:
                    raw_key = match.group(0)
                    evidence = redact_sensitive_value(raw_key) if config.redact_secrets else raw_key
                    self._record_unique(
                        Finding(
                            id="DS-LLM-004",
                            name=f"Hardcoded {provider} in LLM Configuration",
                            severity=Severity.CRITICAL,
                            category=self.category,
                            file_path=str(path),
                            line_number=line_idx,
                            evidence=f"Exposed {provider}: {evidence}",
                            explanation=(
                                f"Plaintext {provider} found in LLM configuration or prompt file. "
                                "Committed configuration keys can grant unauthorized access to LLM APIs."
                            ),
                            remediation="Rotate the exposed key and reference it via environment variables.",
                            is_heuristic=False,
                        ),
                        findings,
                        seen,
                        f"{line_idx}:{provider}",
                    )

    def _scan_prompt_text(
        self,
        content: str,
        path: Path,
        findings: List[Finding],
        seen: Set[Tuple[str, str]],
    ) -> None:
        """Inspect raw .prompt template files for unvalidated user input placeholders."""
        for line_idx, line in enumerate(content.splitlines(), start=1):
            match = UNVALIDATED_PLACEHOLDER_PATTERN.search(line)
            if match:
                self._record_unique(
                    Finding(
                        id="DS-LLM-001",
                        name="Potential Prompt Injection Sink in Prompt Template",
                        severity=Severity.MEDIUM,
                        category=self.category,
                        file_path=str(path),
                        line_number=line_idx,
                        evidence=f"Unvalidated placeholder '{match.group(0)}' in prompt template",
                        explanation=(
                            "Prompt template directly interpolates user-controlled input placeholders without "
                            "explicit role isolation or delimiter sanitization."
                        ),
                        remediation=(
                            "Isolate untrusted user inputs in user-role messages and apply input/output guardrails."
                        ),
                        is_heuristic=True,
                    ),
                    findings,
                    seen,
                    f"prompt:{line_idx}:{match.group(0)}",
                )

    def _inspect_structured_config(
        self,
        node: Any,
        path: Path,
        findings: List[Finding],
        seen: Set[Tuple[str, str]],
        parent_key: str = "",
    ) -> None:
        """Recursively check structured LLM YAML/JSON configurations for safety issues."""
        if isinstance(node, dict):
            # Check OpenAI-style message object with role == 'system'
            role_val = node.get("role")
            content_val = node.get("content")
            if isinstance(role_val, str) and role_val.lower() == "system" and isinstance(content_val, str):
                self._check_system_prompt_value("messages[role=system].content", content_val, path, findings, seen)

            for key, val in node.items():
                key_lower = key.lower() if isinstance(key, str) else ""

                # 1. System prompt template injection sinks
                if key_lower in {"system_prompt", "sys_prompt", "prompt_template", "instructions"} and isinstance(val, str):
                    self._check_system_prompt_value(key, val, path, findings, seen)

                # 2. Unsafe autonomous code/tool execution settings
                if key_lower in UNSAFE_EXECUTION_FLAGS:
                    risky_val, sev, expl = UNSAFE_EXECUTION_FLAGS[key_lower]
                    if val is risky_val:
                        self._record_unique(
                            Finding(
                                id="DS-LLM-002",
                                name=f"Unsafe LLM Agent Execution Setting ({key})",
                                severity=sev,
                                category=self.category,
                                file_path=str(path),
                                evidence=f"{key}: {val}",
                                explanation=expl,
                                remediation=(
                                    "Disable unrestricted code execution, enforce sandboxing, and require "
                                    "human-in-the-loop confirmation for sensitive tools."
                                ),
                                is_heuristic=False,
                            ),
                            findings,
                            seen,
                            f"exec:{key_lower}",
                        )

                if key_lower == "human_input_mode" and isinstance(val, str) and val.upper() == "NEVER":
                    self._record_unique(
                        Finding(
                            id="DS-LLM-002",
                            name="Unattended Agent Execution (human_input_mode=NEVER)",
                            severity=Severity.HIGH,
                            category=self.category,
                            file_path=str(path),
                            evidence="human_input_mode: NEVER",
                            explanation=(
                                "Agent is configured to execute actions without human confirmation "
                                "(human_input_mode=NEVER), increasing the blast radius of prompt injection."
                            ),
                            remediation="Set human_input_mode to 'TERMINATE' or 'ALWAYS' and sandbox tool execution.",
                            is_heuristic=True,
                        ),
                        findings,
                        seen,
                        "human_input_mode:NEVER",
                    )

                # 3. Disabled guardrails / moderation
                if key_lower in DISABLED_GUARDRAIL_FLAGS and val is DISABLED_GUARDRAIL_FLAGS[key_lower]:
                    self._record_unique(
                        Finding(
                            id="DS-LLM-003",
                            name=f"Disabled LLM Safety Guardrail ({key})",
                            severity=Severity.HIGH,
                            category=self.category,
                            file_path=str(path),
                            evidence=f"{key}: {val}",
                            explanation=(
                                f"Safety setting '{key}' is explicitly disabled, leaving model inputs and "
                                "outputs unmoderated against prompt injection and policy violations."
                            ),
                            remediation=f"Enable '{key}' or attach an external safety guardrail policy.",
                            is_heuristic=False,
                        ),
                        findings,
                        seen,
                        f"guardrail:{key_lower}",
                    )

                if key_lower == "threshold" and isinstance(val, str) and val.upper() == "BLOCK_NONE":
                    self._record_unique(
                        Finding(
                            id="DS-LLM-003",
                            name="Permissive Model Safety Threshold (BLOCK_NONE)",
                            severity=Severity.MEDIUM,
                            category=self.category,
                            file_path=str(path),
                            evidence=f"{parent_key}.threshold: BLOCK_NONE" if parent_key else "threshold: BLOCK_NONE",
                            explanation=(
                                "Safety filtering threshold is set to BLOCK_NONE, disabling built-in content moderation."
                            ),
                            remediation="Use BLOCK_MEDIUM_AND_ABOVE or stricter safety filter thresholds.",
                            is_heuristic=False,
                        ),
                        findings,
                        seen,
                        f"threshold:BLOCK_NONE:{parent_key}",
                    )

                self._inspect_structured_config(val, path, findings, seen, parent_key=str(key))

        elif isinstance(node, list):
            for item in node:
                self._inspect_structured_config(item, path, findings, seen, parent_key=parent_key)

    def _check_system_prompt_value(
        self,
        key_name: str,
        text: str,
        path: Path,
        findings: List[Finding],
        seen: Set[Tuple[str, str]],
    ) -> None:
        match = UNVALIDATED_PLACEHOLDER_PATTERN.search(text)
        if match:
            self._record_unique(
                Finding(
                    id="DS-LLM-001",
                    name="Potential Prompt Injection Sink in System Prompt Config",
                    severity=Severity.HIGH,
                    category=self.category,
                    file_path=str(path),
                    evidence=f"{key_name} contains placeholder '{match.group(0)}'",
                    explanation=(
                        f"System instruction field '{key_name}' interpolates dynamic user input directly. "
                        "Attackers can use crafted inputs to override system-level directives."
                    ),
                    remediation=(
                        "Move untrusted user variables out of system instructions into separated user messages."
                    ),
                    is_heuristic=True,
                ),
                findings,
                seen,
                f"sysprompt:{key_name}:{match.group(0)}",
            )
