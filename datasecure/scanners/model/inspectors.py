"""Static model inspection utilities for Pickle, PyTorch, SafeTensors, Keras, and ONNX."""

import io
import json
import os
from pathlib import Path
import pickletools
import re
import struct
from typing import Any, Dict, List, Optional, Set, Tuple
import zipfile

from datasecure.core.models import Finding, Severity

# Known dangerous modules and callable names for arbitrary code execution
DANGEROUS_MODULES = {
    "os",
    "posix",
    "nt",
    "subprocess",
    "builtins",
    "__builtin__",
    "sys",
    "pty",
    "shutil",
    "commands",
    "socket",
    "urllib.request",
    "http.client",
    "requests",
    "_winapi",
    "webbrowser",
}

DANGEROUS_CALLABLES = {
    "system",
    "popen",
    "popen2",
    "popen3",
    "popen4",
    "spawn",
    "spawnl",
    "spawnle",
    "spawnlp",
    "spawnlpe",
    "spawnv",
    "spawnve",
    "spawnvp",
    "spawnvpe",
    "exec",
    "execfile",
    "eval",
    "compile",
    "__import__",
    "open",
    "file",
    "remove",
    "unlink",
    "rmdir",
    "rmtree",
    "Popen",
    "call",
    "check_call",
    "check_output",
    "run",
    "fork",
    "kill",
}

# Known benign tensor/array reconstruction globals common in PyTorch and NumPy models
SAFE_TENSOR_GLOBALS = {
    ("torch._utils", "_rebuild_tensor_v2"),
    ("torch._utils", "_rebuild_parameter"),
    ("torch._utils", "_rebuild_tensor"),
    ("torch", "Tensor"),
    ("torch", "FloatStorage"),
    ("torch", "DoubleStorage"),
    ("torch", "HalfStorage"),
    ("torch", "LongStorage"),
    ("torch", "IntStorage"),
    ("torch", "ShortStorage"),
    ("torch", "CharStorage"),
    ("torch", "ByteStorage"),
    ("torch", "BoolStorage"),
    ("torch", "BFloat16Storage"),
    ("collections", "OrderedDict"),
    ("numpy.core.multiarray", "_reconstruct"),
    ("numpy.core.multiarray", "scalar"),
    ("numpy", "ndarray"),
    ("numpy", "dtype"),
    ("_codecs", "encode"),
}

# Executable binary signatures for masquerading detection
BINARY_SIGNATURES = [
    (b"MZ", "Windows PE Executable (MZ)"),
    (b"\x7fELF", "Linux ELF Executable"),
    (b"\xfe\xed\xfa\xce", "Mach-O Binary (32-bit)"),
    (b"\xfe\xed\xfa\xcf", "Mach-O Binary (64-bit)"),
    (b"\xce\xfa\xed\xfe", "Mach-O Binary (reverse 32-bit)"),
    (b"\xcf\xfa\xed\xfe", "Mach-O Binary (reverse 64-bit)"),
]

HDF5_SIGNATURE = b"\x89HDF\r\n\x1a\n"

_SAFE_LAMBDA_FUNCTION_RE = re.compile(
    r"^(?:(?:tf|tensorflow|keras|tf_keras|numpy|np)\.(?:math|nn|ops|linalg|keras\.ops|keras\.backend)\.[A-Za-z0-9_.]+|relu|gelu|silu|swish|sigmoid|tanh|softmax|abs|mean|sum|sqrt|square|exp|log)$"
)
_DANGEROUS_LAMBDA_EXPR_RE = re.compile(
    r"(?:os\.system|subprocess|__import__|\beval\s*\(|\bexec\s*\(|\bcompile\s*\(|\bopen\s*\(|\bpopen\b|\bbuiltins\b|\bposix\b|\bgetattr\s*\(|\bmarshal\b|\bctypes\b|\bcodecs\b|\bpickle\b)",
    re.IGNORECASE,
)
_KERAS_JSON_START_RE = re.compile(rb'\{\s*"class_name"\s*:')


def incomplete_scan_finding(file_path: Path, reason: str, evidence: str) -> Finding:
    """Create a standardized DS-MOD-007 finding when a model scan hits a resource limit."""
    return Finding(
        id="DS-MOD-007",
        name="Incomplete Model Inspection (Resource Limit Reached)",
        severity=Severity.MEDIUM,
        category="model",
        file_path=str(file_path),
        evidence=evidence,
        explanation=(
            f"Static model inspection stopped before covering the entire artifact ({reason}). "
            "Uninspected data beyond the processing limit cannot be verified as safe."
        ),
        remediation=(
            "Inspect this model in an isolated sandbox or raise the applicable inspection limit."
        ),
        is_heuristic=True,
    )


def check_executable_masquerading(file_bytes: bytes, file_path: Path) -> Optional[Finding]:
    """Check if file starts with native executable magic bytes."""
    for magic, desc in BINARY_SIGNATURES:
        if file_bytes.startswith(magic):
            return Finding(
                id="DS-MOD-003",
                name="Executable Binary Masquerading as AI Model",
                severity=Severity.CRITICAL,
                category="model",
                file_path=str(file_path),
                evidence=f"Detected magic signature: {desc}",
                explanation=(
                    f"File has a model file extension but its header matches a native executable ({desc}). "
                    "This is a common evasion technique to deliver malware disguised as neural network weights."
                ),
                remediation="Do not load or execute this file. Delete it and verify the model supply chain.",
                is_heuristic=False,
            )
    return None


_PICKLE_MARK = object()
_PICKLE_UNKNOWN = object()
_STRING_OPCODES = {
    "SHORT_BINUNICODE",
    "BINUNICODE",
    "BINUNICODE8",
    "UNICODE",
    "STRING",
    "BINSTRING",
    "SHORT_BINSTRING",
}
_MARK_KEEP_RECEIVER_OPCODES = {"APPENDS", "SETITEMS", "ADDITEMS"}
_MARK_PUSH_RESULT_OPCODES = {"LIST", "TUPLE", "DICT", "FROZENSET", "OBJ"}
_MAX_SYMBOLIC_STACK = 50000
_MAX_MEMO_ENTRIES = 50000


def _pop_to_mark(stack: List[Any]) -> None:
    """Pop symbolic stack items down to and including the nearest MARK sentinel."""
    while stack:
        item = stack.pop()
        if item is _PICKLE_MARK:
            return


def _parse_global_pair(arg: Any) -> Optional[Tuple[str, str]]:
    """Extract (module, name) pair from a GLOBAL or INST opcode argument."""
    if not isinstance(arg, str):
        return None
    parts = arg.strip().split()
    if len(parts) >= 2:
        return parts[0], parts[1]
    return None


def inspect_pickle_stream(
    data: bytes,
    file_path: Path,
    is_archive_member: bool = False,
    max_opcodes: int = 150000,
) -> List[Finding]:
    """Perform bounded symbolic static inspection of a pickle opcode stream.

    Never executes or reconstructs objects. Tracks symbolic stack and memo state
    (POP, POP_MARK, DUP, MEMOIZE, PUT/BINPUT/LONG_BINPUT, GET/BINGET/LONG_BINGET)
    and inspects GLOBAL, STACK_GLOBAL, and INST references.
    """
    findings: List[Finding] = []
    stack: List[Any] = []
    memo: Dict[int, Any] = {}
    seen_dangerous: Set[str] = set()
    opcode_count = 0
    limit_reason: Optional[str] = None
    limit_evidence: str = ""

    def _push(value: Any) -> None:
        nonlocal limit_reason, limit_evidence
        stack.append(value)
        if len(stack) > _MAX_SYMBOLIC_STACK:
            stack.pop(0)
            if limit_reason is None:
                limit_reason = f"symbolic stack depth exceeded {_MAX_SYMBOLIC_STACK}"
                limit_evidence = f"Symbolic stack bound ({_MAX_SYMBOLIC_STACK}) reached"

    try:
        gen = pickletools.genops(data)
        for op, arg, pos in gen:
            opcode_count += 1
            if opcode_count > max_opcodes:
                limit_reason = f"pickle opcode count exceeded limit ({max_opcodes})"
                limit_evidence = f"Stopped after {max_opcodes} opcodes at byte offset {pos}"
                break

            op_name = op.name

            # 1. String literals (candidate module/callable names for STACK_GLOBAL)
            if op_name in _STRING_OPCODES:
                if isinstance(arg, str):
                    _push(arg)
                elif isinstance(arg, bytes):
                    _push(arg.decode("utf-8", errors="replace"))
                else:
                    _push(_PICKLE_UNKNOWN)

            # 2. Stack mark & manipulation opcodes
            elif op_name == "MARK":
                _push(_PICKLE_MARK)

            elif op_name == "POP":
                if stack:
                    stack.pop()

            elif op_name == "POP_MARK":
                _pop_to_mark(stack)

            elif op_name == "DUP":
                if stack:
                    _push(stack[-1])

            # 3. Memoization opcodes (store peeks top-of-stack; get pushes stored value)
            elif op_name == "MEMOIZE":
                if stack:
                    if len(memo) < _MAX_MEMO_ENTRIES:
                        memo[len(memo)] = stack[-1]
                    elif limit_reason is None:
                        limit_reason = f"pickle memo table exceeded {_MAX_MEMO_ENTRIES} entries"
                        limit_evidence = f"Memo capacity ({_MAX_MEMO_ENTRIES}) reached at byte offset {pos}"

            elif op_name in {"PUT", "BINPUT", "LONG_BINPUT"}:
                if stack and isinstance(arg, int):
                    if arg in memo or len(memo) < _MAX_MEMO_ENTRIES:
                        memo[arg] = stack[-1]
                    elif limit_reason is None:
                        limit_reason = f"pickle memo table exceeded {_MAX_MEMO_ENTRIES} entries"
                        limit_evidence = f"Memo capacity ({_MAX_MEMO_ENTRIES}) reached at byte offset {pos}"

            elif op_name in {"GET", "BINGET", "LONG_BINGET"}:
                val = memo.get(arg, _PICKLE_UNKNOWN) if isinstance(arg, int) else _PICKLE_UNKNOWN
                _push(val)

            # 4. Global import & instantiation opcodes
            elif op_name == "GLOBAL":
                pair = _parse_global_pair(arg)
                if pair is not None:
                    _check_and_record_global(pair[0], pair[1], file_path, pos, seen_dangerous, findings)
                _push(_PICKLE_UNKNOWN)

            elif op_name == "INST":
                _pop_to_mark(stack)
                pair = _parse_global_pair(arg)
                if pair is not None:
                    _check_and_record_global(pair[0], pair[1], file_path, pos, seen_dangerous, findings)
                _push(_PICKLE_UNKNOWN)

            elif op_name == "STACK_GLOBAL":
                if len(stack) >= 2:
                    name = stack.pop()
                    mod = stack.pop()
                    if isinstance(mod, str) and isinstance(name, str):
                        _check_and_record_global(mod, name, file_path, pos, seen_dangerous, findings)
                else:
                    stack.clear()
                _push(_PICKLE_UNKNOWN)

            # 5. Mark-consuming container & object opcodes
            elif op_name in _MARK_KEEP_RECEIVER_OPCODES:
                _pop_to_mark(stack)

            elif op_name in _MARK_PUSH_RESULT_OPCODES:
                _pop_to_mark(stack)
                _push(_PICKLE_UNKNOWN)

            # 6. All remaining fixed-arity opcodes (preserve exact stack depth)
            else:
                for _ in range(len(op.stack_before)):
                    if stack:
                        stack.pop()
                for _ in range(len(op.stack_after)):
                    _push(_PICKLE_UNKNOWN)

    except Exception as e:
        # Truncated or malformed pickle stream
        findings.append(
            Finding(
                id="DS-MOD-005",
                name="Malformed or Truncated Pickle Stream",
                severity=Severity.MEDIUM,
                category="model",
                file_path=str(file_path),
                evidence=f"Pickle disassembly error: {e}",
                explanation="Model file could not be parsed because its serialization structure is invalid or truncated.",
                remediation="Ensure model was completely exported without corruption.",
                is_heuristic=False,
            )
        )

    if limit_reason is not None:
        findings.append(incomplete_scan_finding(file_path, limit_reason, limit_evidence))

    # If file is a raw pickle artifact and no critical finding was produced, report legacy format advisory
    if not is_archive_member and not any(f.id == "DS-MOD-001" for f in findings):
        findings.append(
            Finding(
                id="DS-MOD-002",
                name="Legacy Pickle-Based Model Format",
                severity=Severity.LOW,
                category="model",
                file_path=str(file_path),
                explanation=(
                    "Model uses Python pickle serialization. Pickle formats contain object reconstruction instructions "
                    "which present supply chain risks if acquired from untrusted sources."
                ),
                remediation="Convert model weights to SafeTensors format (e.g. via safetensors library).",
                is_heuristic=True,
            )
        )

    return findings


def _check_and_record_global(
    mod: str,
    name: str,
    file_path: Path,
    pos: Optional[int],
    seen_dangerous: Set[str],
    findings: List[Finding],
) -> None:
    """Evaluate resolved global import against dangerous modules and callables."""
    global_ref = f"{mod}.{name}"

    # Ignore ordinary benign tensor reconstruction primitives
    if (mod, name) in SAFE_TENSOR_GLOBALS:
        return

    # Check for dangerous execution targets
    is_dangerous_mod = mod in DANGEROUS_MODULES or any(mod.startswith(f"{m}.") for m in DANGEROUS_MODULES)
    is_dangerous_call = name in DANGEROUS_CALLABLES or name.startswith("system") or name.startswith("exec")

    if is_dangerous_mod and (is_dangerous_call or mod in {"builtins", "__builtin__"}):
        if global_ref not in seen_dangerous:
            seen_dangerous.add(global_ref)
            findings.append(
                Finding(
                    id="DS-MOD-001",
                    name="Dangerous Executable Global in Model",
                    severity=Severity.CRITICAL,
                    category="model",
                    file_path=str(file_path),
                    evidence=f"Resolved global: {global_ref}" + (f" at bytecode offset {pos}" if pos is not None else ""),
                    explanation=(
                        f"Model serialization contains a reference to a potentially dangerous callable ({global_ref}). "
                        "When unpickled via standard loaders, this can trigger Remote Code Execution (RCE)."
                    ),
                    remediation=(
                        "Do not load this model. Inspect model provenance and replace with SafeTensors weights."
                    ),
                    is_heuristic=False,
                )
            )


def inspect_pytorch_model(path: Path) -> List[Finding]:
    """Safely inspect PyTorch model files (.pt, .pth, .bin) without loading them."""
    findings: List[Finding] = []

    try:
        with open(path, "rb") as f:
            header_bytes = f.read(512)

        # Check masquerading executable first
        masquerade = check_executable_masquerading(header_bytes, path)
        if masquerade:
            return [masquerade]

        # Check if PyTorch model is a ZIP container (standard PyTorch format)
        if zipfile.is_zipfile(path):
            with zipfile.ZipFile(path, "r") as zf:
                namelist = zf.namelist()
                pickle_members = [
                    name for name in namelist
                    if name.endswith("data.pkl") or name.endswith(".pkl") or name == "data.pkl"
                ]

                if not pickle_members:
                    # Zip container but no pickle metadata
                    return findings

                if len(pickle_members) > 5:
                    findings.append(
                        incomplete_scan_finding(
                            path,
                            f"PyTorch archive contains {len(pickle_members)} pickle members (inspection capped at 5)",
                            f"Archive has {len(pickle_members)} pickle entries; only first 5 inspected",
                        )
                    )

                max_member_bytes = 10 * 1024 * 1024
                for pkl_name in pickle_members[:5]:  # Bound member check
                    with zf.open(pkl_name, "r") as pkl_file:
                        pkl_bytes = pkl_file.read(max_member_bytes + 1)
                        truncated_member = len(pkl_bytes) > max_member_bytes
                        findings.extend(
                            inspect_pickle_stream(
                                pkl_bytes[:max_member_bytes],
                                path,
                                is_archive_member=True,
                            )
                        )
                        if truncated_member:
                            findings.append(
                                incomplete_scan_finding(
                                    path,
                                    f"archive member '{pkl_name}' exceeded {max_member_bytes // (1024 * 1024)} MB",
                                    f"Member '{pkl_name}' truncated at {max_member_bytes} bytes",
                                )
                            )

                # Format advisory for PyTorch pickle container
                if not any(f.id == "DS-MOD-001" for f in findings):
                    findings.append(
                        Finding(
                            id="DS-MOD-002",
                            name="Legacy Pickle-Based Model Format (PyTorch Archive)",
                            severity=Severity.LOW,
                            category="model",
                            file_path=str(path),
                            explanation=(
                                "PyTorch archive uses pickle for tensor metadata serialization. "
                                "Loading untrusted PyTorch checkpoints without weights_only=True can allow code execution."
                            ),
                            remediation="Ensure torch.load(..., weights_only=True) is used or export model to SafeTensors.",
                            is_heuristic=True,
                        )
                    )
        else:
            # Legacy raw pickle PyTorch model
            max_raw_bytes = 10 * 1024 * 1024
            with open(path, "rb") as f:
                raw_bytes = f.read(max_raw_bytes + 1)
            truncated_raw = len(raw_bytes) > max_raw_bytes
            findings.extend(
                inspect_pickle_stream(raw_bytes[:max_raw_bytes], path, is_archive_member=False)
            )
            if truncated_raw:
                findings.append(
                    incomplete_scan_finding(
                        path,
                        f"raw pickle model exceeded {max_raw_bytes // (1024 * 1024)} MB limit",
                        f"Read capped at {max_raw_bytes} bytes",
                    )
                )

    except zipfile.BadZipFile as err:
        findings.append(
            Finding(
                id="DS-MOD-005",
                name="Corrupt or Malformed PyTorch Model Archive",
                severity=Severity.MEDIUM,
                category="model",
                file_path=str(path),
                evidence=f"BadZipFile: {err}",
                explanation="Model archive header indicates a ZIP file, but the archive is corrupt or truncated.",
                remediation="Re-download or export the PyTorch model artifact.",
                is_heuristic=False,
            )
        )
    except Exception as e:
        findings.append(
            Finding(
                id="DS-MOD-005",
                name="Error Inspecting PyTorch Model",
                severity=Severity.LOW,
                category="model",
                file_path=str(path),
                explanation=f"Static inspection encountered an error: {e}",
                remediation="Verify model file integrity.",
                is_heuristic=False,
            )
        )

    return findings


def inspect_safetensors_file(path: Path) -> List[Finding]:
    """Validate SafeTensors file structure, JSON header, and data bounds statically."""
    findings: List[Finding] = []
    try:
        file_size = path.stat().st_size
        if file_size < 8:
            return [
                Finding(
                    id="DS-MOD-005",
                    name="Truncated SafeTensors File",
                    severity=Severity.MEDIUM,
                    category="model",
                    file_path=str(path),
                    explanation="File is smaller than the required 8-byte SafeTensors header length.",
                    remediation="Verify file download integrity.",
                    is_heuristic=False,
                )
            ]

        with open(path, "rb") as f:
            header_len_bytes = f.read(8)
            header_len = struct.unpack("<Q", header_len_bytes)[0]

            if header_len <= 0 or (header_len + 8) > file_size:
                return [
                    Finding(
                        id="DS-MOD-005",
                        name="Invalid SafeTensors Header Length",
                        severity=Severity.HIGH,
                        category="model",
                        file_path=str(path),
                        evidence=f"Header length {header_len} exceeds file size {file_size}",
                        explanation="SafeTensors header size field is invalid or points beyond the file boundary.",
                        remediation="Ensure file was properly generated using the safetensors specification.",
                        is_heuristic=False,
                    )
                ]

            # Read only the JSON metadata header (never load tensor weights)
            max_header_read = min(header_len, 50 * 1024 * 1024)
            header_json_bytes = f.read(max_header_read)

        try:
            metadata = json.loads(header_json_bytes.decode("utf-8"))
        except json.JSONDecodeError as err:
            return [
                Finding(
                    id="DS-MOD-005",
                    name="Malformed SafeTensors JSON Header",
                    severity=Severity.HIGH,
                    category="model",
                    file_path=str(path),
                    evidence=f"JSONDecodeError: {err.msg}",
                    explanation="SafeTensors metadata header is not a valid UTF-8 JSON object.",
                    remediation="Re-export SafeTensors model.",
                    is_heuristic=False,
                )
            ]

        if not isinstance(metadata, dict):
            return [
                Finding(
                    id="DS-MOD-005",
                    name="Malformed SafeTensors Metadata Structure",
                    severity=Severity.HIGH,
                    category="model",
                    file_path=str(path),
                    explanation="SafeTensors header must be a JSON dictionary mapping tensor names to metadata.",
                    remediation="Fix SafeTensors export format.",
                    is_heuristic=False,
                )
            ]

        # Validate tensor offsets against file boundaries
        data_start_offset = 8 + header_len
        for tensor_name, tensor_info in metadata.items():
            if tensor_name == "__metadata__":
                continue
            if isinstance(tensor_info, dict) and "data_offsets" in tensor_info:
                offsets = tensor_info["data_offsets"]
                if isinstance(offsets, list) and len(offsets) == 2:
                    start_off, end_off = offsets
                    if start_off < 0 or end_off < start_off or (data_start_offset + end_off) > file_size:
                        return [
                            Finding(
                                id="DS-MOD-005",
                                name="SafeTensors Out-of-Bounds Tensor Data Offset",
                                severity=Severity.HIGH,
                                category="model",
                                file_path=str(path),
                                evidence=f"Tensor '{tensor_name}' offset range [{start_off}, {end_off}] exceeds bounds",
                                explanation="Tensor data offset references memory beyond the physical file size.",
                                remediation="Re-export model weights using a valid SafeTensors serializer.",
                                is_heuristic=False,
                            )
                        ]

    except Exception as e:
        findings.append(
            Finding(
                id="DS-MOD-005",
                name="Error Reading SafeTensors File",
                severity=Severity.LOW,
                category="model",
                file_path=str(path),
                explanation=f"Error inspecting SafeTensors file: {e}",
                remediation="Check file integrity.",
                is_heuristic=False,
            )
        )

    return findings


def inspect_keras_model(path: Path, max_bytes: int = 100 * 1024 * 1024) -> List[Finding]:
    """Inspect Keras .keras zip archive and .h5 files statically without loading them."""
    findings: List[Finding] = []
    suffix = path.suffix.lower()

    # Keras v3 ZIP-based archive (.keras)
    if suffix == ".keras":
        if not zipfile.is_zipfile(path):
            return [
                Finding(
                    id="DS-MOD-005",
                    name="Malformed Keras Model Archive",
                    severity=Severity.MEDIUM,
                    category="model",
                    file_path=str(path),
                    explanation="File has a .keras extension but is not a valid ZIP container.",
                    remediation="Ensure model was saved properly using model.save('model.keras').",
                    is_heuristic=False,
                )
            ]

        try:
            with zipfile.ZipFile(path, "r") as zf:
                namelist = zf.namelist()
                if "config.json" in namelist:
                    with zf.open("config.json", "r") as cfg_file:
                        config_data = json.loads(cfg_file.read().decode("utf-8", errors="replace"))
                        _inspect_keras_config(config_data, path, findings, source_label="config.json")
        except Exception as e:
            findings.append(
                Finding(
                    id="DS-MOD-005",
                    name="Error Reading Keras Archive Config",
                    severity=Severity.LOW,
                    category="model",
                    file_path=str(path),
                    explanation=f"Failed to read Keras config.json: {e}",
                    remediation="Verify Keras archive structure.",
                    is_heuristic=False,
                )
            )

    # Legacy HDF5 Keras models (.h5)
    elif suffix == ".h5":
        try:
            with open(path, "rb") as f:
                head = f.read(len(HDF5_SIGNATURE))
            if head != HDF5_SIGNATURE:
                findings.append(
                    Finding(
                        id="DS-MOD-005",
                        name="Invalid HDF5 Header Signature",
                        severity=Severity.MEDIUM,
                        category="model",
                        file_path=str(path),
                        explanation="File has .h5 extension but missing valid HDF5 magic bytes signature.",
                        remediation="Verify H5 model file integrity.",
                        is_heuristic=False,
                    )
                )
            else:
                _extract_and_inspect_h5_configs(path, findings, max_bytes=max_bytes)
        except Exception as e:
            findings.append(
                Finding(
                    id="DS-MOD-005",
                    name="Error Inspecting H5 Model File",
                    severity=Severity.LOW,
                    category="model",
                    file_path=str(path),
                    explanation=f"Error reading HDF5 header: {e}",
                    remediation="Check file readability.",
                    is_heuristic=False,
                )
            )

    return findings


def _is_suspicious_lambda_config(layer_cfg: Any) -> Tuple[bool, str]:
    """Distinguish potentially unsafe Keras Lambda layer configs from benign tensor ops."""
    if not isinstance(layer_cfg, dict):
        return False, ""

    func = layer_cfg.get("function")
    func_type = str(layer_cfg.get("function_type", "")).strip().lower()
    module_val = layer_cfg.get("module")
    args_val = layer_cfg.get("arguments")

    # Check module or arguments for dangerous execution references
    for extra in (module_val, args_val):
        if extra is not None:
            serialized = json.dumps(extra) if not isinstance(extra, str) else extra
            if _DANGEROUS_LAMBDA_EXPR_RE.search(serialized):
                return True, f"Lambda layer references potentially dangerous execution expression ({serialized[:80]})"

    if func is None and not func_type:
        return False, ""

    if func_type in {"lambda", "bytecode", "marshal", "raw"}:
        return True, f"Lambda layer contains serialized '{func_type}' function configuration"

    candidate_str: Optional[str] = None
    if isinstance(func, str):
        candidate_str = func.strip()
    elif isinstance(func, (list, tuple)) and func and isinstance(func[0], str):
        candidate_str = func[0].strip()
        if not _SAFE_LAMBDA_FUNCTION_RE.match(candidate_str):
            return True, "Lambda layer contains serialized Python bytecode tuple"

    if candidate_str:
        if _DANGEROUS_LAMBDA_EXPR_RE.search(candidate_str):
            return True, f"Lambda layer contains suspicious expression ({candidate_str[:80]})"
        if not _SAFE_LAMBDA_FUNCTION_RE.match(candidate_str) and (
            len(candidate_str) >= 16 or any(ch in candidate_str for ch in ("(", ")", ";", "=", "lambda "))
        ):
            return True, "Lambda layer contains custom serialized function payload"

    return False, ""


def _extract_and_inspect_h5_configs(
    path: Path,
    findings: List[Finding],
    max_bytes: int = 100 * 1024 * 1024,
) -> None:
    """Stream HDF5 file in bounded chunks to locate and inspect embedded Keras JSON configs."""
    chunk_size = 1024 * 1024
    overlap = 256 * 1024
    decoder = json.JSONDecoder()
    seen_markers: Set[str] = set()
    bytes_read = 0
    tail = b""

    with open(path, "rb") as f:
        while bytes_read < max_bytes:
            to_read = min(chunk_size, max_bytes - bytes_read)
            chunk = f.read(to_read)
            if not chunk:
                break
            bytes_read += len(chunk)
            window = tail + chunk

            for match in _KERAS_JSON_START_RE.finditer(window):
                start = match.start()
                snippet = window[start : start + 256 * 1024].decode("utf-8", errors="replace")
                try:
                    parsed, _ = decoder.raw_decode(snippet)
                except json.JSONDecodeError:
                    continue
                if isinstance(parsed, dict):
                    _inspect_keras_config(
                        parsed,
                        path,
                        findings,
                        source_label="HDF5 metadata",
                        seen_markers=seen_markers,
                    )

            tail = window[-overlap:] if len(window) > overlap else window

        if bytes_read >= max_bytes and f.read(1):
            findings.append(
                incomplete_scan_finding(
                    path,
                    f"HDF5 inspection capped at {max_bytes} bytes",
                    f"Stopped HDF5 metadata scan after {bytes_read} bytes",
                )
            )


def _inspect_keras_config(
    config: Any,
    file_path: Path,
    findings: List[Finding],
    source_label: str = "config.json",
    seen_markers: Optional[Set[str]] = None,
) -> None:
    """Recursively search Keras config for potentially unsafe Lambda layers."""
    if seen_markers is None:
        seen_markers = set()

    if isinstance(config, dict):
        class_name = config.get("class_name")
        if class_name == "Lambda":
            layer_cfg = config.get("config", {})
            suspicious, detail = _is_suspicious_lambda_config(layer_cfg)
            if suspicious:
                dedup_key = json.dumps(layer_cfg, sort_keys=True, default=str)
                if dedup_key not in seen_markers:
                    seen_markers.add(dedup_key)
                    findings.append(
                        Finding(
                            id="DS-MOD-004",
                            name="Insecure Keras Lambda Bytecode Layer",
                            severity=Severity.HIGH,
                            category="model",
                            file_path=str(file_path),
                            evidence=f"{detail} in {source_label}",
                            explanation=(
                                "Keras model configuration contains a potentially unsafe Lambda layer indicator "
                                "(heuristic detection, not confirmed malicious execution). Loading untrusted models "
                                "with Lambda layers can execute embedded Python bytecode or custom functions."
                            ),
                            remediation="Refactor Lambda layers into standard Keras layers or load with safe_mode=True.",
                            is_heuristic=True,
                        )
                    )
            return

        for val in config.values():
            _inspect_keras_config(val, file_path, findings, source_label=source_label, seen_markers=seen_markers)
    elif isinstance(config, list):
        for item in config:
            _inspect_keras_config(item, file_path, findings, source_label=source_label, seen_markers=seen_markers)


def inspect_onnx_model(path: Path, max_bytes: int = 512 * 1024 * 1024) -> List[Finding]:
    """Safely stream-inspect ONNX model file for masquerading, malformed headers, and path traversal."""
    findings: List[Finding] = []

    try:
        file_size = path.stat().st_size
        if file_size == 0:
            return [
                Finding(
                    id="DS-MOD-005",
                    name="Empty or Truncated ONNX Model",
                    severity=Severity.MEDIUM,
                    category="model",
                    file_path=str(path),
                    explanation="ONNX model file is 0 bytes and cannot contain a valid ModelProto graph.",
                    remediation="Re-export or verify ONNX model file integrity.",
                    is_heuristic=False,
                )
            ]

        with open(path, "rb") as f:
            header_bytes = f.read(1024)

        # 1. Check masquerading
        masquerade = check_executable_masquerading(header_bytes, path)
        if masquerade:
            return [masquerade]

        # Basic protobuf wire-type check on initial tag byte (wire types 6 & 7 and tag 0 are invalid)
        first_byte = header_bytes[0]
        if first_byte == 0 or (first_byte & 0x07) in {6, 7}:
            return [
                Finding(
                    id="DS-MOD-005",
                    name="Malformed ONNX Protobuf Header",
                    severity=Severity.MEDIUM,
                    category="model",
                    file_path=str(path),
                    evidence=f"Invalid initial protobuf tag byte: 0x{first_byte:02x}",
                    explanation="ONNX file does not begin with a valid Protocol Buffers field tag.",
                    remediation="Verify the file is an uncorrupted ONNX ModelProto artifact.",
                    is_heuristic=False,
                )
            ]

        # 2. Bounded-memory streaming scan across the entire ONNX file for external path traversal
        chunk_size = 1024 * 1024
        overlap = 64
        bytes_read = 0
        tail = b""
        found_traversal = False

        with open(path, "rb") as f:
            while bytes_read < max_bytes:
                to_read = min(chunk_size, max_bytes - bytes_read)
                chunk = f.read(to_read)
                if not chunk:
                    break
                bytes_read += len(chunk)
                window = tail + chunk

                if not found_traversal and (b"../" in window or b"..\\" in window):
                    idx = window.find(b"../")
                    if idx == -1:
                        idx = window.find(b"..\\")
                    snippet = window[max(0, idx - 10) : min(len(window), idx + 30)]
                    findings.append(
                        Finding(
                            id="DS-MOD-006",
                            name="Suspicious External Path Reference (Path Traversal in Model)",
                            severity=Severity.HIGH,
                            category="model",
                            file_path=str(path),
                            evidence=f"Detected traversal sequence: {repr(snippet)}",
                            explanation=(
                                "Model contains external data path references attempting directory traversal ('../'). "
                                "When loaded, the model could access or overwrite arbitrary files outside the model directory."
                            ),
                            remediation="Store external tensor data within the same directory as the ONNX model without parent path references.",
                            is_heuristic=False,
                        )
                    )
                    found_traversal = True

                tail = window[-overlap:] if len(window) > overlap else window

            if bytes_read >= max_bytes and f.read(1):
                findings.append(
                    incomplete_scan_finding(
                        path,
                        f"ONNX streaming inspection capped at {max_bytes} bytes",
                        f"Stopped ONNX scan after {bytes_read} bytes of {file_size} total bytes",
                    )
                )

    except Exception as e:
        findings.append(
            Finding(
                id="DS-MOD-005",
                name="Error Reading ONNX Model",
                severity=Severity.LOW,
                category="model",
                file_path=str(path),
                explanation=f"Error inspecting ONNX file: {e}",
                remediation="Verify ONNX file integrity.",
                is_heuristic=False,
            )
        )

    return findings

