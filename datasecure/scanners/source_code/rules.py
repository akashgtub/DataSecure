"""AST-based security rules and visitor for Python AI/ML source code."""

import ast
from pathlib import Path
import re
from typing import Dict, List, Optional, Set, Tuple

from datasecure.configuration.config import DataSecureConfig
from datasecure.core.models import Finding, Severity
from datasecure.scanners.dataset.rules import redact_sensitive_value

# Regex patterns for AI provider API keys & credentials in source code
AI_KEY_PATTERNS = [
    (re.compile(r"\b(sk-[a-zA-Z0-9_-]{20,})\b"), "OpenAI API Key"),
    (re.compile(r"\b(sk-ant-[a-zA-Z0-9_-]{20,})\b"), "Anthropic API Key"),
    (re.compile(r"\b(AKIA[0-9A-Z]{16})\b"), "AWS Access Key"),
    (re.compile(r"\b(hf_[a-zA-Z0-9]{34,})\b"), "Hugging Face Access Token"),
    (re.compile(r"\b(gh[pousr]_[A-Za-z0-9_]{36,})\b"), "GitHub Token"),
]

# Variable names commonly used for hardcoded secrets in source code
SENSITIVE_VAR_NAMES: Set[str] = {
    "api_key",
    "apikey",
    "api_token",
    "openai_api_key",
    "anthropic_api_key",
    "cohere_api_key",
    "pinecone_api_key",
    "secret",
    "secret_key",
    "client_secret",
    "aws_secret_access_key",
    "auth_token",
    "access_token",
    "token",
    "hf_token",
    "huggingface_token",
    "model_key",
    "password",
    "passwd",
    "private_key",
}

# Suspicious variables suggesting AI model outputs
MODEL_OUTPUT_NAMES: Set[str] = {
    "response",
    "completion",
    "output",
    "generated",
    "model_output",
    "llm_output",
    "result",
    "content",
    "answer",
}


def _get_call_func_name(node: ast.Call) -> str:
    """Recursively resolve full attribute chain, e.g. 'tf.keras.models.load_model'."""
    parts: List[str] = []
    curr = node.func
    while isinstance(curr, ast.Attribute):
        parts.append(curr.attr)
        curr = curr.value
    if isinstance(curr, ast.Name):
        parts.append(curr.id)
    parts.reverse()
    return ".".join(parts)


def _get_kwarg(node: ast.Call, arg_name: str) -> Optional[ast.keyword]:
    """Retrieve keyword argument from Call node if present."""
    for kw in node.keywords:
        if kw.arg == arg_name:
            return kw
    return None


def _is_truthy_constant(node: ast.AST) -> bool:
    """Check if AST node represents a boolean True constant."""
    return isinstance(node, ast.Constant) and node.value is True


def _is_falsy_constant(node: ast.AST) -> bool:
    """Check if AST node represents a boolean False constant."""
    return isinstance(node, ast.Constant) and node.value is False


def _extract_target_names(target: ast.AST) -> List[str]:
    """Recursively collect bound variable names from assignment or loop targets."""
    if isinstance(target, ast.Name):
        return [target.id]
    if isinstance(target, (ast.Tuple, ast.List)):
        names: List[str] = []
        for elt in target.elts:
            names.extend(_extract_target_names(elt))
        return names
    if isinstance(target, ast.Starred):
        return _extract_target_names(target.value)
    return []


def _extract_arg_names(args: ast.arguments) -> List[str]:
    """Collect all parameter names declared on a function or lambda."""
    names: List[str] = []
    for group in (args.posonlyargs, args.args, args.kwonlyargs):
        for arg in group:
            names.append(arg.arg)
    if args.vararg:
        names.append(args.vararg.arg)
    if args.kwarg:
        names.append(args.kwarg.arg)
    return names


class SourceCodeSecurityVisitor(ast.NodeVisitor):
    """AST visitor implementing static security checks for AI source code."""

    def __init__(self, file_path: Path, source_lines: List[str], config: DataSecureConfig):
        self.file_path = str(file_path)
        self.source_lines = source_lines
        self.config = config
        self.findings: List[Finding] = []
        self._seen_findings: Set[Tuple[str, Optional[int]]] = set()
        # Lexical scope stack mapping local identifier -> canonical import path (or None if shadowed)
        self._scopes: List[Dict[str, Optional[str]]] = [{}]

    def _bind_name(self, local_name: str, target: Optional[str]) -> None:
        """Bind or shadow a name in the innermost lexical scope."""
        self._scopes[-1][local_name] = target

    def _lookup_binding(self, local_name: str) -> Tuple[bool, Optional[str]]:
        """Look up a local name across lexical scopes.

        Returns:
            (found_in_scope, canonical_target) where canonical_target is None if shadowed.
        """
        for scope in reversed(self._scopes):
            if local_name in scope:
                return True, scope[local_name]
        return False, None

    def _resolve_expr_chain(self, expr: ast.AST) -> Optional[str]:
        """Resolve a Name or Attribute chain using active import/alias bindings."""
        parts: List[str] = []
        curr = expr
        while isinstance(curr, ast.Attribute):
            parts.append(curr.attr)
            curr = curr.value
        if not isinstance(curr, ast.Name):
            return None
        parts.append(curr.id)
        parts.reverse()

        root = parts[0]
        found, canonical = self._lookup_binding(root)
        if found:
            if canonical is None:
                # Explicitly shadowed by a local variable, parameter, or non-import reassignment
                return None
            return ".".join([canonical] + parts[1:])
        return ".".join(parts)

    def _resolve_call_func_name(self, node: ast.Call) -> str:
        """Resolve call target to canonical qualified name when possible."""
        resolved = self._resolve_expr_chain(node.func)
        return resolved if resolved is not None else ""

    def _update_binding_from_value(self, target: ast.AST, value: Optional[ast.AST]) -> None:
        """Propagate alias copies or shadow overwritten local bindings."""
        if isinstance(target, ast.Name):
            if value is not None and isinstance(value, (ast.Name, ast.Attribute)):
                resolved = self._resolve_expr_chain(value)
                # Only propagate if RHS resolves to a tracked imported binding
                root = value.id if isinstance(value, ast.Name) else None
                if root is not None:
                    found, canonical = self._lookup_binding(root)
                    if found and canonical is not None and resolved is not None:
                        self._bind_name(target.id, resolved)
                        return
                elif isinstance(value, ast.Attribute) and resolved is not None:
                    # Attribute chain rooted at a tracked import (e.g., fn = pickle.load)
                    base = value
                    while isinstance(base, ast.Attribute):
                        base = base.value
                    if isinstance(base, ast.Name):
                        found, canonical = self._lookup_binding(base.id)
                        if found and canonical is not None:
                            self._bind_name(target.id, resolved)
                            return
            self._bind_name(target.id, None)
            return

        for name in _extract_target_names(target):
            self._bind_name(name, None)

    def visit_Import(self, node: ast.Import) -> None:
        """Track module imports and their local aliases."""
        for alias in node.names:
            if alias.asname:
                self._bind_name(alias.asname, alias.name)
            else:
                top_level = alias.name.split(".")[0]
                self._bind_name(top_level, top_level)

    def visit_ImportFrom(self, node: ast.ImportFrom) -> None:
        """Track from-imports and their aliases (ignoring wildcard and relative imports)."""
        if node.level > 0 or not node.module:
            return
        for alias in node.names:
            if alias.name == "*":
                continue
            local_name = alias.asname or alias.name
            self._bind_name(local_name, f"{node.module}.{alias.name}")

    def _visit_function_like(self, node: ast.AST, name: str, args: ast.arguments, body: List[ast.stmt], decorators: List[ast.expr]) -> None:
        for dec in decorators:
            self.visit(dec)
        for default in args.defaults:
            self.visit(default)
        for kw_default in args.kw_defaults:
            if kw_default is not None:
                self.visit(kw_default)

        self._bind_name(name, None)
        self._scopes.append({})
        try:
            for arg_name in _extract_arg_names(args):
                self._bind_name(arg_name, None)
            for stmt in body:
                self.visit(stmt)
        finally:
            self._scopes.pop()

    def visit_FunctionDef(self, node: ast.FunctionDef) -> None:
        self._visit_function_like(node, node.name, node.args, node.body, node.decorator_list)

    def visit_AsyncFunctionDef(self, node: ast.AsyncFunctionDef) -> None:
        self._visit_function_like(node, node.name, node.args, node.body, node.decorator_list)

    def visit_ClassDef(self, node: ast.ClassDef) -> None:
        for dec in node.decorator_list:
            self.visit(dec)
        for base in node.bases:
            self.visit(base)
        for kw in node.keywords:
            self.visit(kw.value)

        self._bind_name(node.name, None)
        self._scopes.append({})
        try:
            for stmt in node.body:
                self.visit(stmt)
        finally:
            self._scopes.pop()

    def visit_Lambda(self, node: ast.Lambda) -> None:
        for default in node.args.defaults:
            self.visit(default)
        for kw_default in node.args.kw_defaults:
            if kw_default is not None:
                self.visit(kw_default)

        self._scopes.append({})
        try:
            for arg_name in _extract_arg_names(node.args):
                self._bind_name(arg_name, None)
            self.visit(node.body)
        finally:
            self._scopes.pop()

    def visit_For(self, node: ast.For) -> None:
        self.visit(node.iter)
        for name in _extract_target_names(node.target):
            self._bind_name(name, None)
        for stmt in node.body:
            self.visit(stmt)
        for stmt in node.orelse:
            self.visit(stmt)

    def visit_AsyncFor(self, node: ast.AsyncFor) -> None:
        self.visit(node.iter)
        for name in _extract_target_names(node.target):
            self._bind_name(name, None)
        for stmt in node.body:
            self.visit(stmt)
        for stmt in node.orelse:
            self.visit(stmt)

    def visit_With(self, node: ast.With) -> None:
        for item in node.items:
            self.visit(item.context_expr)
            if item.optional_vars is not None:
                for name in _extract_target_names(item.optional_vars):
                    self._bind_name(name, None)
        for stmt in node.body:
            self.visit(stmt)

    def visit_AsyncWith(self, node: ast.AsyncWith) -> None:
        for item in node.items:
            self.visit(item.context_expr)
            if item.optional_vars is not None:
                for name in _extract_target_names(item.optional_vars):
                    self._bind_name(name, None)
        for stmt in node.body:
            self.visit(stmt)

    def visit_ExceptHandler(self, node: ast.ExceptHandler) -> None:
        if node.type is not None:
            self.visit(node.type)
        if node.name:
            self._bind_name(node.name, None)
        for stmt in node.body:
            self.visit(stmt)

    def visit_Delete(self, node: ast.Delete) -> None:
        for target in node.targets:
            for name in _extract_target_names(target):
                self._bind_name(name, None)

    def _visit_comprehension(self, generators: List[ast.comprehension], exprs: List[ast.expr]) -> None:
        """Track comprehension loop targets in an isolated scope to avoid false positives."""
        self._scopes.append({})
        try:
            for gen in generators:
                self.visit(gen.iter)
                for name in _extract_target_names(gen.target):
                    self._bind_name(name, None)
                for cond in gen.ifs:
                    self.visit(cond)
            for expr in exprs:
                self.visit(expr)
        finally:
            self._scopes.pop()

    def visit_ListComp(self, node: ast.ListComp) -> None:
        self._visit_comprehension(node.generators, [node.elt])

    def visit_SetComp(self, node: ast.SetComp) -> None:
        self._visit_comprehension(node.generators, [node.elt])

    def visit_GeneratorExp(self, node: ast.GeneratorExp) -> None:
        self._visit_comprehension(node.generators, [node.elt])

    def visit_DictComp(self, node: ast.DictComp) -> None:
        self._visit_comprehension(node.generators, [node.key, node.value])

    def add_finding(self, finding: Finding) -> None:
        """Add finding if not already reported on the same line to avoid duplicates."""
        key = (finding.id, finding.line_number)
        if key not in self._seen_findings:
            self._seen_findings.add(key)
            self.findings.append(finding)

    def scan_line_based_secrets(self) -> None:
        """Scan raw source code lines for hardcoded credentials (including in comments)."""
        if not self.config.source_code.check_hardcoded_secrets:
            return

        for line_idx, line in enumerate(self.source_lines, start=1):
            for pattern, provider in AI_KEY_PATTERNS:
                match = pattern.search(line)
                if match:
                    raw_key = match.group(0)
                    evidence = redact_sensitive_value(raw_key) if self.config.redact_secrets else raw_key
                    self.add_finding(
                        Finding(
                            id="DS-SRC-004",
                            name=f"Hardcoded {provider} Detected",
                            severity=Severity.CRITICAL,
                            category="source_code",
                            file_path=self.file_path,
                            line_number=line_idx,
                            evidence=f"Exposed {provider}: {evidence}",
                            explanation=(
                                f"Found plaintext {provider} embedded in source file (or comment). "
                                "Hardcoded credentials can be leaked through version control or distributed binaries."
                            ),
                            remediation="Rotate this API key immediately and store it in an environment variable.",
                            is_heuristic=False,
                        )
                    )

    def visit_Call(self, node: ast.Call) -> None:
        """Inspect function calls for dangerous deserialization, exec, and insecure configs."""
        func_name = self._resolve_call_func_name(node)

        # -------------------------------------------------------------------
        # 1. Insecure Model Loading & Deserialization
        # -------------------------------------------------------------------
        if self.config.source_code.check_unsafe_deserialization:
            # Dangerous pickle / joblib / dill calls
            if func_name in {
                "pickle.load",
                "pickle.loads",
                "_pickle.load",
                "_pickle.loads",
                "joblib.load",
                "dill.load",
                "dill.loads",
                "shelve.open",
            }:
                self.add_finding(
                    Finding(
                        id="DS-SRC-001",
                        name=f"Unsafe Object Deserialization: {func_name}",
                        severity=Severity.CRITICAL,
                        category="source_code",
                        file_path=self.file_path,
                        line_number=node.lineno,
                        evidence=f"Call to {func_name}()",
                        explanation=(
                            f"Using {func_name}() on untrusted files allows arbitrary code execution via Python "
                            "deserialization gadgets (__reduce__ / global imports)."
                        ),
                        remediation=(
                            "Replace pickle serialization with safe formats such as SafeTensors, or load "
                            "weights strictly using safe tensor loaders."
                        ),
                        is_heuristic=False,
                    )
                )

            # PyTorch torch.load check
            elif func_name == "torch.load":
                weights_only_kw = _get_kwarg(node, "weights_only")
                # Flag if weights_only is not specified, or explicitly set to False
                if weights_only_kw is None or _is_falsy_constant(weights_only_kw.value):
                    kw_status = "weights_only=False" if weights_only_kw else "weights_only omitted (defaults to False)"
                    self.add_finding(
                        Finding(
                            id="DS-SRC-002",
                            name="Unsafe PyTorch Model Loading (torch.load)",
                            severity=Severity.HIGH,
                            category="source_code",
                            file_path=self.file_path,
                            line_number=node.lineno,
                            evidence=f"torch.load() with {kw_status}",
                            explanation=(
                                "torch.load() deserializes arbitrary pickled Python objects unless weights_only=True "
                                "is explicitly set. Untrusted .pt or .pth files can execute arbitrary commands."
                            ),
                            remediation=(
                                "Specify weights_only=True in torch.load(..., weights_only=True) or use "
                                "safetensors.torch.load_file()."
                            ),
                            is_heuristic=False,
                        )
                    )

            # TensorFlow / Keras load_model with safe_mode=False
            elif func_name in {
                "keras.models.load_model",
                "tf.keras.models.load_model",
                "tensorflow.keras.models.load_model",
                "load_model",
            }:
                safe_mode_kw = _get_kwarg(node, "safe_mode")
                if safe_mode_kw and _is_falsy_constant(safe_mode_kw.value):
                    self.add_finding(
                        Finding(
                            id="DS-SRC-003",
                            name="Insecure Keras Model Loading (safe_mode=False)",
                            severity=Severity.HIGH,
                            category="source_code",
                            file_path=self.file_path,
                            line_number=node.lineno,
                            evidence="load_model(..., safe_mode=False)",
                            explanation=(
                                "Loading Keras models with safe_mode=False enables loading arbitrary Python bytecode "
                                "and Lambda layers from untrusted H5 or SavedModel files."
                            ),
                            remediation="Set safe_mode=True or use SafeTensors format.",
                            is_heuristic=False,
                        )
                    )

        # -------------------------------------------------------------------
        # 2. Unsafe Dynamic Code Execution (eval, exec, shell)
        # -------------------------------------------------------------------
        if func_name in {"eval", "exec", "builtins.eval", "builtins.exec"}:
            exec_short = func_name.split(".")[-1]
            is_model_output = False
            # Check if an argument refers to a variable commonly holding LLM output
            if node.args:
                arg = node.args[0]
                if isinstance(arg, ast.Name) and arg.id.lower() in MODEL_OUTPUT_NAMES:
                    is_model_output = True
                elif isinstance(arg, ast.Attribute) and arg.attr.lower() in MODEL_OUTPUT_NAMES:
                    is_model_output = True

            sev = Severity.CRITICAL if is_model_output else Severity.HIGH
            desc = (
                f"Direct execution of model-generated output via {exec_short}()"
                if is_model_output
                else f"Dynamic code execution via {exec_short}()"
            )
            self.add_finding(
                Finding(
                    id="DS-SRC-005",
                    name=f"Dangerous Dynamic Code Execution ({exec_short})",
                    severity=sev,
                    category="source_code",
                    file_path=self.file_path,
                    line_number=node.lineno,
                    evidence=f"{desc} at line {node.lineno}",
                    explanation=(
                        f"Calling {exec_short}() dynamically executes arbitrary Python code. In AI applications, "
                        "executing untrusted user input or un-sandboxed LLM completions leads to immediate Remote Code Execution."
                    ),
                    remediation=(
                        "Never execute dynamically generated LLM code directly in production. Use a strict, "
                        "containerized sandbox or structured output parsing."
                    ),
                    is_heuristic=False,
                )
            )

        # Shell command execution via os.system / os.popen / subprocess with shell=True
        elif func_name in {"os.system", "os.popen", "posix.system"}:
            is_dynamic_arg = bool(
                node.args and not (isinstance(node.args[0], ast.Constant) and isinstance(node.args[0].value, str))
            )
            evidence = (
                f"Call to {func_name} with dynamic command argument"
                if is_dynamic_arg
                else f"Call to {func_name}"
            )
            self.add_finding(
                Finding(
                    id="DS-SRC-006",
                    name=f"Insecure Shell Execution: {func_name}",
                    severity=Severity.HIGH,
                    category="source_code",
                    file_path=self.file_path,
                    line_number=node.lineno,
                    evidence=evidence,
                    explanation=(
                        f"{func_name}() invokes a system shell and exposes the host to command injection risks."
                    ),
                    remediation="Use subprocess.run(['cmd', arg], shell=False) with parameterized arguments.",
                    is_heuristic=False,
                )
            )

        elif func_name in {"subprocess.run", "subprocess.Popen", "subprocess.call", "subprocess.check_output"}:
            shell_kw = _get_kwarg(node, "shell")
            if shell_kw and _is_truthy_constant(shell_kw.value):
                self.add_finding(
                    Finding(
                        id="DS-SRC-006",
                        name="Insecure Subprocess Execution with shell=True",
                        severity=Severity.HIGH,
                        category="source_code",
                        file_path=self.file_path,
                        line_number=node.lineno,
                        evidence="subprocess call with shell=True",
                        explanation=(
                            "Executing subprocess commands with shell=True allows command injection if arguments are untrusted."
                        ),
                        remediation="Pass command arguments as a list with shell=False.",
                        is_heuristic=False,
                    )
                )

        # -------------------------------------------------------------------
        # 3. Insecure AI API Configuration (SSL verification disabled)
        # -------------------------------------------------------------------
        if self.config.source_code.check_insecure_apis:
            verify_kw = _get_kwarg(node, "verify")
            ssl_kw = _get_kwarg(node, "ssl")
            if (verify_kw and _is_falsy_constant(verify_kw.value)) or (ssl_kw and _is_falsy_constant(ssl_kw.value)):
                display_name = func_name or _get_call_func_name(node)
                self.add_finding(
                    Finding(
                        id="DS-SRC-008",
                        name="Insecure TLS/SSL Configuration (verify=False)",
                        severity=Severity.HIGH,
                        category="source_code",
                        file_path=self.file_path,
                        line_number=node.lineno,
                        evidence=f"Call to {display_name}() with SSL verification disabled",
                        explanation=(
                            "Disabling SSL/TLS certificate validation (verify=False / ssl=False) enables Man-in-the-Middle "
                            "(MitM) attacks, allowing eavesdropping and tampering with AI API payloads and API keys."
                        ),
                        remediation="Ensure verify=True (the secure default) is used for all outgoing AI API connections.",
                        is_heuristic=False,
                    )
                )

        self.generic_visit(node)

    def _inspect_assignment_target(self, target: ast.AST, value: ast.AST, lineno: int) -> None:
        """Inspect a single assignment target for hardcoded secrets and prompt injection sinks."""
        if isinstance(target, ast.Name):
            raw_name = target.id
        elif isinstance(target, ast.Attribute):
            raw_name = target.attr
        else:
            return

        var_name = raw_name.lower()

        # 1. Hardcoded secrets check on variable assignment
        if self.config.source_code.check_hardcoded_secrets:
            if var_name in SENSITIVE_VAR_NAMES and isinstance(value, ast.Constant) and isinstance(value.value, str):
                val_str = value.value
                # Filter out placeholders or env var names like "$OPENAI_API_KEY"
                if len(val_str) >= 8 and not val_str.startswith("$"):
                    evidence = redact_sensitive_value(val_str) if self.config.redact_secrets else val_str
                    self.add_finding(
                        Finding(
                            id="DS-SRC-004",
                            name="Hardcoded Secret in Variable Assignment",
                            severity=Severity.CRITICAL,
                            category="source_code",
                            file_path=self.file_path,
                            line_number=lineno,
                            evidence=f"{raw_name} = '{evidence}'",
                            explanation=(
                                f"Hardcoded credential assigned to sensitive variable '{raw_name}'. "
                                "Hardcoded secrets can be extracted from source repositories and build artifacts."
                            ),
                            remediation=(
                                "Retrieve credentials from environment variables using os.environ or a secrets manager."
                            ),
                            is_heuristic=False,
                        )
                    )

        # 2. Prompt injection sink check (f-string in system prompts)
        if self.config.source_code.check_prompt_injection_sinks:
            if any(term in var_name for term in ["system_prompt", "sys_prompt", "prompt_template"]):
                if isinstance(value, ast.JoinedStr):
                    self.add_finding(
                        Finding(
                            id="DS-SRC-007",
                            name="Potential Prompt Injection Sink in System Prompt",
                            severity=Severity.MEDIUM,
                            category="source_code",
                            file_path=self.file_path,
                            line_number=lineno,
                            evidence=f"Dynamic string formatting in '{raw_name}'",
                            explanation=(
                                f"System prompt '{raw_name}' interpolates dynamic variables directly. "
                                "If untrusted user input is placed into the system prompt instruction without "
                                "delimiters or guardrails, attackers can override instructions."
                            ),
                            remediation=(
                                "Separate system instructions from user inputs using message roles "
                                "({'role': 'system'}, {'role': 'user'}) or apply strict input validation."
                            ),
                            is_heuristic=True,
                        )
                    )

    def visit_Assign(self, node: ast.Assign) -> None:
        """Inspect variable assignments for hardcoded secrets, prompt sinks, and alias bindings."""
        self.generic_visit(node)
        for target in node.targets:
            self._inspect_assignment_target(target, node.value, node.lineno)
            self._update_binding_from_value(target, node.value)

    def visit_AnnAssign(self, node: ast.AnnAssign) -> None:
        """Inspect type-annotated assignments for hardcoded secrets, prompt sinks, and alias bindings."""
        self.generic_visit(node)
        if node.value is not None:
            self._inspect_assignment_target(node.target, node.value, node.lineno)
            self._update_binding_from_value(node.target, node.value)
