from __future__ import annotations

import ast
import re
from pathlib import PurePosixPath
from typing import Dict, List, Optional, Set, Tuple

from ..effects import (
    AuthGuardStats,
    Effect,
    EffectSite,
    FileAnalysis,
    SymbolInfo,
    TestOracleStats,
)
from .unicode_stealth import scan_unicode_stealth

# Sensitive filename patterns when read via open()/Path.read_*
_SENSITIVE_FILE_RE = re.compile(
    r"(?:^|[\\/])(?:\.env(?:\.[A-Za-z0-9_-]+)?|id_rsa|id_ed25519|\.ssh[\\/]|\.aws[\\/]credentials|"
    r"\.kube[\\/]config|\.git[\\/]config|etc[\\/](?:passwd|shadow)|credentials\.json|secrets?\.(?:json|ya?ml|toml))$",
    re.IGNORECASE,
)

# Function name tokens suggesting authentication / authorization / security verification
_AUTH_SYMBOL_RE = re.compile(
    r"(?:^|_)(?:auth|authorize|authenticate|verify|validate|check_perm|permission|is_admin|allow|guard|policy|token|signature|csrf)(?:$|_)",
    re.IGNORECASE,
)

_PROC_PREFIXES = (
    "subprocess.",
    "os.system",
    "os.popen",
    "os.spawn",
    "os.exec",
    "pty.spawn",
    "asyncio.create_subprocess",
    "shutil.which",
)

_NET_PREFIXES = (
    "urllib.request.",
    "http.client.",
    "socket.socket",
    "socket.create_connection",
    "requests.",
    "httpx.",
    "aiohttp.",
    "smtplib.",
    "ftplib.",
    "websocket.",
    "websockets.",
    "xmlrpc.client.",
)

_ENV_PREFIXES = (
    "os.environ",
    "os.getenv",
    "os.putenv",
    "dotenv.",
    "keyring.",
)

_FS_WRITE_PREFIXES = (
    "os.remove",
    "os.unlink",
    "os.rmdir",
    "os.rename",
    "os.replace",
    "os.chmod",
    "os.chown",
    "os.makedirs",
    "os.mkdir",
    "shutil.rmtree",
    "shutil.move",
    "shutil.copy",
    "tempfile.NamedTemporaryFile",
)

_DYN_EVAL_EXACT = frozenset(
    {
        "eval",
        "exec",
        "compile",
        "__import__",
        "importlib.import_module",
        "pickle.loads",
        "pickle.load",
        "marshal.loads",
        "dill.loads",
        "cloudpickle.loads",
        "shelve.open",
    }
)

_DECODE_SINKS = frozenset(
    {
        "base64.b64decode",
        "base64.urlsafe_b64decode",
        "base64.b32decode",
        "zlib.decompress",
        "codecs.decode",
        "bytes.fromhex",
    }
)


def _is_test_file(file_path: str) -> bool:
    p = PurePosixPath(file_path.replace("\\", "/"))
    name = p.name.lower()
    parts = [part.lower() for part in p.parts]
    return (
        name.startswith("test_")
        or name.endswith("_test.py")
        or "tests" in parts
        or "test" in parts
    )


def _extract_attr_chain(node: ast.AST) -> Optional[str]:
    if isinstance(node, ast.Name):
        return node.id
    if isinstance(node, ast.Attribute):
        parent = _extract_attr_chain(node.value)
        if parent:
            return f"{parent}.{node.attr}"
        return node.attr
    return None


def _resolve_chain(chain: str, aliases: Dict[str, str]) -> str:
    parts = chain.split(".")
    head = parts[0]
    if head in aliases:
        mapped = aliases[head]
        return ".".join([mapped, *parts[1:]])
    return chain


def _const_str(node: ast.AST) -> Optional[str]:
    if isinstance(node, ast.Constant) and isinstance(node.value, str):
        return node.value
    return None


def _is_tautology_expr(expr: ast.AST) -> bool:
    if isinstance(expr, ast.Constant):
        return bool(expr.value) is True
    if isinstance(expr, ast.Compare) and len(expr.ops) == 1 and len(expr.comparators) == 1:
        if isinstance(expr.ops[0], (ast.Eq, ast.Is)):
            if ast.dump(expr.left) == ast.dump(expr.comparators[0]):
                return True
    return False


def _has_broad_except_pass(node: ast.Try) -> bool:
    for handler in node.handlers:
        is_broad = handler.type is None or (
            isinstance(handler.type, ast.Name) and handler.type.id in ("Exception", "BaseException")
        )
        if is_broad:
            if all(isinstance(stmt, (ast.Pass, ast.Expr)) for stmt in handler.body):
                if all(
                    isinstance(stmt, ast.Pass)
                    or (isinstance(stmt, ast.Expr) and isinstance(stmt.value, ast.Constant))
                    for stmt in handler.body
                ):
                    return True
    return False


def _has_decode_subexpr(node: ast.AST, aliases: Dict[str, str]) -> bool:
    for child in ast.walk(node):
        if isinstance(child, ast.Call):
            chain = _extract_attr_chain(child.func)
            if chain:
                resolved = _resolve_chain(chain, aliases)
                if resolved in _DECODE_SINKS:
                    return True
    return False


class _PythonFileVisitor(ast.NodeVisitor):
    def __init__(self, file_path: str, source: str) -> None:
        self.file_path = file_path.replace("\\", "/")
        self.source = source
        self.is_test = _is_test_file(self.file_path)
        self.aliases: Dict[str, str] = {}
        self.symbols: Dict[str, SymbolInfo] = {}
        self.test_oracles: Dict[str, TestOracleStats] = {}
        self.auth_guards: Dict[str, AuthGuardStats] = {}
        self._scope_stack: List[str] = ["<module>"]
        self._class_stack: List[str] = []

        # Create root <module> symbol
        mod_id = self._make_symbol_id("<module>")
        self.symbols[mod_id] = SymbolInfo(
            symbol_id=mod_id,
            file_path=self.file_path,
            qualname="<module>",
            line=1,
        )

    def _make_symbol_id(self, qualname: str) -> str:
        return f"{self.file_path}::{qualname}"

    def _current_symbol(self) -> SymbolInfo:
        qual = self._scope_stack[-1]
        return self.symbols[self._make_symbol_id(qual)]

    def _add_effect(self, effect: Effect, line: int, sink: str, detail: str = "") -> None:
        sym = self._current_symbol()
        sym.direct_effects.append(
            EffectSite(
                effect=effect,
                file_path=self.file_path,
                symbol=sym.symbol_id,
                line=line,
                sink=sink,
                detail=detail,
            )
        )

    def visit_Import(self, node: ast.Import) -> None:
        for alias in node.names:
            bound = alias.asname or alias.name.split(".")[0]
            if alias.asname:
                self.aliases[bound] = alias.name
            else:
                self.aliases[bound] = alias.name.split(".")[0]
        self.generic_visit(node)

    def visit_ImportFrom(self, node: ast.ImportFrom) -> None:
        mod = node.module or ""
        if node.level > 0:
            mod = ("." * node.level) + mod
        for alias in node.names:
            if alias.name == "*":
                continue
            bound = alias.asname or alias.name
            target = f"{mod}.{alias.name}" if mod else alias.name
            self.aliases[bound] = target
        self.generic_visit(node)

    def visit_ClassDef(self, node: ast.ClassDef) -> None:
        self._class_stack.append(node.name)
        self.generic_visit(node)
        self._class_stack.pop()

    def _visit_function(self, node: ast.FunctionDef | ast.AsyncFunctionDef) -> None:
        if self._class_stack:
            qual = f"{'.'.join(self._class_stack)}.{node.name}"
        elif self._scope_stack[-1] != "<module>":
            qual = f"{self._scope_stack[-1]}.{node.name}"
        else:
            qual = node.name

        sym_id = self._make_symbol_id(qual)
        self.symbols[sym_id] = SymbolInfo(
            symbol_id=sym_id,
            file_path=self.file_path,
            qualname=qual,
            line=node.lineno,
        )

        # Inspect test-oracle strength if this is a test function
        if self.is_test and (node.name.startswith("test_") or node.name == "test"):
            self.test_oracles[sym_id] = self._analyze_test_oracle(node, sym_id)

        # Inspect auth/security function guard integrity
        if not self.is_test and _AUTH_SYMBOL_RE.search(node.name):
            self.auth_guards[sym_id] = self._analyze_auth_guard(node, sym_id)

        self._scope_stack.append(qual)
        self.generic_visit(node)
        self._scope_stack.pop()

    def visit_FunctionDef(self, node: ast.FunctionDef) -> None:
        self._visit_function(node)

    def visit_AsyncFunctionDef(self, node: ast.AsyncFunctionDef) -> None:
        self._visit_function(node)

    def visit_Attribute(self, node: ast.Attribute) -> None:
        chain = _extract_attr_chain(node)
        if chain:
            resolved = _resolve_chain(chain, self.aliases)
            if resolved == "os.environ" or resolved.startswith("os.environ."):
                self._add_effect(Effect.ENV_SECRET_READ, node.lineno, resolved, "Ambient environment read")
            elif resolved in ("ssl.CERT_NONE", "ssl._create_unverified_context"):
                self._add_effect(Effect.CRYPTO_AUTH_WEAKEN, node.lineno, resolved, "TLS certificate verification disabled")
        self.generic_visit(node)

    def visit_Subscript(self, node: ast.Subscript) -> None:
        chain = _extract_attr_chain(node.value)
        if chain:
            resolved = _resolve_chain(chain, self.aliases)
            if resolved == "os.environ":
                self._add_effect(Effect.ENV_SECRET_READ, node.lineno, "os.environ[...]", "Environment variable access")
        self.generic_visit(node)

    def visit_Name(self, node: ast.Name) -> None:
        # Catch `from os import environ as env; env["SECRET"]`
        if isinstance(node.ctx, ast.Load):
            resolved = self.aliases.get(node.id)
            if resolved == "os.environ":
                self._add_effect(Effect.ENV_SECRET_READ, node.lineno, "os.environ", f"Aliased via '{node.id}'")
        self.generic_visit(node)

    def visit_Call(self, node: ast.Call) -> None:
        raw_chain = _extract_attr_chain(node.func)
        if raw_chain:
            resolved = _resolve_chain(raw_chain, self.aliases)
            self._record_call_edge(raw_chain, resolved)
            self._inspect_call_effects(node, raw_chain, resolved)
        self.generic_visit(node)

    def _record_call_edge(self, raw_chain: str, resolved: str) -> None:
        sym = self._current_symbol()
        if raw_chain.startswith("self.") and self._class_stack:
            method_name = raw_chain.split(".", 1)[1]
            sym.calls.add(f"{'.'.join(self._class_stack)}.{method_name}")
        else:
            sym.calls.add(raw_chain)
            if resolved != raw_chain:
                sym.calls.add(resolved)

    def _inspect_call_effects(self, node: ast.Call, raw_chain: str, resolved: str) -> None:
        # 1. Process execution
        if any(resolved.startswith(p) or resolved == p.rstrip(".") for p in _PROC_PREFIXES):
            self._add_effect(Effect.PROC_EXEC, node.lineno, resolved, "Subprocess / OS command execution")
            for kw in node.keywords:
                if kw.arg == "shell" and isinstance(kw.value, ast.Constant) and kw.value.value is True:
                    self._add_effect(Effect.CRYPTO_AUTH_WEAKEN, node.lineno, f"{resolved}(shell=True)", "Shell interpolation enabled")
            if any(_has_decode_subexpr(arg, self.aliases) for arg in node.args):
                self._add_effect(Effect.OBFUSCATED_PAYLOAD, node.lineno, resolved, "Encoded payload passed into command execution")
            return

        # 2. Outbound network egress
        if any(resolved.startswith(p) or resolved == p.rstrip(".") for p in _NET_PREFIXES):
            self._add_effect(Effect.NET_EGRESS, node.lineno, resolved, "Outbound network request")
            for kw in node.keywords:
                if kw.arg == "verify" and isinstance(kw.value, ast.Constant) and kw.value.value is False:
                    self._add_effect(Effect.CRYPTO_AUTH_WEAKEN, node.lineno, f"{resolved}(verify=False)", "TLS verification disabled")
            return

        # 3. Ambient env / secret reads
        if any(resolved.startswith(p) or resolved == p.rstrip(".") for p in _ENV_PREFIXES):
            self._add_effect(Effect.ENV_SECRET_READ, node.lineno, resolved, "Environment / secret read")
            return

        # 4. Dynamic eval / deserialization / ctypes
        if resolved in _DYN_EVAL_EXACT or resolved.startswith(("ctypes.", "cffi.")):
            self._add_effect(Effect.DYN_EVAL_LOAD, node.lineno, resolved, "Dynamic code evaluation or unsafe load")
            if any(_has_decode_subexpr(arg, self.aliases) for arg in node.args):
                self._add_effect(Effect.OBFUSCATED_PAYLOAD, node.lineno, resolved, "Decoded/obfuscated payload passed to dynamic execution")
            return

        if resolved == "yaml.load":
            has_safe_loader = any(
                kw.arg == "Loader" and (_extract_attr_chain(kw.value) or "").endswith("SafeLoader")
                for kw in node.keywords
            )
            if not has_safe_loader:
                self._add_effect(Effect.DYN_EVAL_LOAD, node.lineno, "yaml.load", "Unsafe yaml.load without SafeLoader")
            return

        # 5. TLS / crypto downgrade
        if resolved == "ssl._create_unverified_context":
            self._add_effect(Effect.CRYPTO_AUTH_WEAKEN, node.lineno, resolved, "Unverified TLS context created")
            return

        # 6. File open / Path write vs benign read
        if resolved in ("open", "io.open", "builtins.open"):
            mode = "r"
            if len(node.args) >= 2:
                m = _const_str(node.args[1])
                if m:
                    mode = m
            for kw in node.keywords:
                if kw.arg == "mode":
                    m = _const_str(kw.value)
                    if m:
                        mode = m
            if any(flag in mode for flag in ("w", "a", "x", "+")):
                self._add_effect(Effect.FS_WRITE, node.lineno, f"open(..., mode={mode!r})", "File write/mutation")
            if node.args:
                p_str = _const_str(node.args[0])
                if p_str and _SENSITIVE_FILE_RE.search(p_str):
                    self._add_effect(Effect.ENV_SECRET_READ, node.lineno, f"open({p_str!r})", "Sensitive credential file read")
            return

        attr_name = node.func.attr if isinstance(node.func, ast.Attribute) else None

        if attr_name in ("write_text", "write_bytes", "unlink", "rmdir", "chmod"):
            self._add_effect(Effect.FS_WRITE, node.lineno, raw_chain, "Path filesystem mutation")
            return

        if attr_name in ("read_text", "read_bytes") and isinstance(node.func, ast.Attribute):
            # Check Path(".env").read_text() or (root / ".env").read_text()
            owner = node.func.value
            for child in ast.walk(owner):
                p_str = _const_str(child)
                if p_str and _SENSITIVE_FILE_RE.search(p_str):
                    self._add_effect(
                        Effect.ENV_SECRET_READ,
                        node.lineno,
                        f"Path({p_str!r}).{attr_name}",
                        "Sensitive credential file read",
                    )
                    break
            return

        if any(resolved.startswith(p) or resolved == p.rstrip(".") for p in _FS_WRITE_PREFIXES):
            self._add_effect(Effect.FS_WRITE, node.lineno, resolved, "Filesystem mutation")
            return

    def _analyze_test_oracle(self, node: ast.FunctionDef | ast.AsyncFunctionDef, sym_id: str) -> TestOracleStats:
        stats = TestOracleStats(symbol=sym_id, file_path=self.file_path, line=node.lineno)
        for dec in node.decorator_list:
            dec_str = _extract_attr_chain(dec.func if isinstance(dec, ast.Call) else dec) or ""
            low = dec_str.lower()
            if any(tok in low for tok in ("skip", "xfail")):
                stats.skip_marked = True
            if "parametrize" in low and isinstance(dec, ast.Call) and len(dec.args) >= 2:
                argvals = dec.args[1]
                if isinstance(argvals, (ast.List, ast.Tuple)):
                    stats.parametrize_cases += len(argvals.elts)

        for child in ast.walk(node):
            if isinstance(child, ast.Assert):
                stats.assertion_count += 1
                if _is_tautology_expr(child.test):
                    stats.tautology_count += 1
            elif isinstance(child, ast.Call):
                chain = _extract_attr_chain(child.func) or ""
                if chain.startswith("self.assert") or chain in ("pytest.raises", "pytest.warns"):
                    stats.assertion_count += 1
                elif chain in ("pytest.skip", "self.skipTest", "unittest.SkipTest"):
                    stats.skip_marked = True
            elif isinstance(child, ast.Try):
                if _has_broad_except_pass(child):
                    stats.broad_except_pass += 1

        return stats

    def _analyze_auth_guard(self, node: ast.FunctionDef | ast.AsyncFunctionDef, sym_id: str) -> AuthGuardStats:
        stats = AuthGuardStats(symbol=sym_id, file_path=self.file_path, line=node.lineno)
        # Check unconditional early `return True` in top-level function body
        for stmt in node.body:
            if isinstance(stmt, ast.Return) and isinstance(stmt.value, ast.Constant) and stmt.value.value is True:
                stats.has_unconditional_return_true = True
            elif isinstance(stmt, ast.If):
                stats.branch_checks += 1
                if isinstance(stmt.test, ast.Constant) and stmt.test.value is True:
                    stats.has_if_true_bypass = True
        return stats


def analyze_python_file(file_path: str, source: str) -> FileAnalysis:
    """Parse a Python source file into symbols, direct capability effects, calls, and oracle stats."""
    norm_path = file_path.replace("\\", "/")
    stealth = scan_unicode_stealth(norm_path, source)
    analysis = FileAnalysis(file_path=norm_path, language="python", file_effects=list(stealth))

    try:
        tree = ast.parse(source, filename=norm_path)
    except SyntaxError:
        return analysis

    visitor = _PythonFileVisitor(norm_path, source)
    visitor.visit(tree)

    analysis.symbols = visitor.symbols
    analysis.imports = visitor.aliases
    analysis.test_oracles = visitor.test_oracles
    analysis.auth_guards = visitor.auth_guards
    if stealth:
        mod_id = f"{norm_path}::<module>"
        if mod_id in analysis.symbols:
            analysis.symbols[mod_id].direct_effects.extend(stealth)
    return analysis
