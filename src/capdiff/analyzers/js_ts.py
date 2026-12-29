from __future__ import annotations

import re
from pathlib import PurePosixPath
from typing import Dict, List, Tuple

from ..effects import (
    Effect,
    EffectSite,
    FileAnalysis,
    SymbolInfo,
    TestOracleStats,
)
from .unicode_stealth import scan_unicode_stealth

_BLOCK_COMMENT_RE = re.compile(r"/\*[\s\S]*?\*/")
_LINE_COMMENT_RE = re.compile(r"(?<!:)//[^\n]*")

_FUNC_DECL_RE = re.compile(
    r"(?:^|\n)\s*(?:export\s+)?(?:default\s+)?(?:async\s+)?function\s+([A-Za-z_$][\w$]*)\s*\("
)
_ARROW_FUNC_RE = re.compile(
    r"(?:^|\n)\s*(?:export\s+)?(?:const|let|var)\s+([A-Za-z_$][\w$]*)\s*=\s*(?:async\s*)?\([^)]*\)\s*(?::\s*[^=]+)?=>"
)
_JS_IMPORT_RE = re.compile(
    r"""(?:import\s+(?:\*\s+as\s+)?([A-Za-z_$][\w$]*)\s+from\s+['"]([^'"]+)['"]|"""
    r"""(?:const|let|var)\s+(?:\{[^}]+\}|([A-Za-z_$][\w$]*))\s*=\s*require\(\s*['"]([^'"]+)['"]\s*\))"""
)
_CALL_NAME_RE = re.compile(r"\b([A-Za-z_$][\w$]*)\s*\(")

_JS_SINK_RULES: Tuple[Tuple[Effect, str, re.Pattern[str], str], ...] = (
    (
        Effect.PROC_EXEC,
        "child_process.exec/spawn",
        re.compile(r"\b(?:child_process\.(?:exec|execSync|spawn|spawnSync|fork)|execSync|spawnSync)\s*\("),
        "Node child_process command execution",
    ),
    (
        Effect.NET_EGRESS,
        "fetch/http/axios",
        re.compile(r"\b(?:fetch|axios(?:\.(?:get|post|put|delete|request))?|https?\.(?:get|request)|net\.connect)\s*\("),
        "Outbound network call",
    ),
    (
        Effect.ENV_SECRET_READ,
        "process.env",
        re.compile(r"\bprocess\.env\b"),
        "Ambient environment variable read",
    ),
    (
        Effect.FS_WRITE,
        "fs.write/rm",
        re.compile(r"\bfs(?:Promises)?\.(?:writeFile|writeFileSync|appendFile|appendFileSync|rm|rmSync|unlink|unlinkSync|chmod|chmodSync)\s*\("),
        "Filesystem mutation",
    ),
    (
        Effect.DYN_EVAL_LOAD,
        "eval/Function/vm",
        re.compile(r"\b(?:eval\s*\(|new\s+Function\s*\(|vm\.runIn(?:New|This)?Context\s*\()"),
        "Dynamic JS evaluation",
    ),
    (
        Effect.CRYPTO_AUTH_WEAKEN,
        "tls.rejectUnauthorized=false",
        re.compile(r"(?:rejectUnauthorized\s*:\s*false|NODE_TLS_REJECT_UNAUTHORIZED\s*=\s*['\"]?0['\"]?)"),
        "TLS certificate verification disabled",
    ),
)

_JS_TEST_BLOCK_RE = re.compile(
    r"\b(?:test|it)(\.skip|\.only)?\s*\(\s*['\"`]([^'\"`]+)['\"`]",
)
_JS_EXPECT_RE = re.compile(r"\bexpect\s*\(")
_JS_TAUTOLOGY_RE = re.compile(r"\bexpect\s*\(\s*true\s*\)\s*\.toBe\s*\(\s*true\s*\)")


def _strip_comments_preserve_lines(source: str) -> str:
    def _preserve_newlines(match: re.Match[str]) -> str:
        return "\n" * match.group(0).count("\n")

    no_block = _BLOCK_COMMENT_RE.sub(_preserve_newlines, source)
    return _LINE_COMMENT_RE.sub("", no_block)


def _is_js_test(file_path: str) -> bool:
    name = PurePosixPath(file_path.replace("\\", "/")).name.lower()
    return ".test." in name or ".spec." in name or "__tests__" in file_path.lower()


def _locate_js_functions(clean_src: str) -> List[Tuple[str, int, int]]:
    """Return `(name, start_offset, start_line)` for top-level JS/TS functions."""
    found: List[Tuple[str, int, int]] = []
    for rx in (_FUNC_DECL_RE, _ARROW_FUNC_RE):
        for m in rx.finditer(clean_src):
            name = m.group(1)
            start = m.start()
            lineno = clean_src.count("\n", 0, start) + 1
            found.append((name, start, lineno))
    found.sort(key=lambda t: t[1])
    return found


def analyze_js_ts_file(file_path: str, source: str) -> FileAnalysis:
    """Analyze JavaScript/TypeScript files for capability effects, call graph, and test oracles."""
    norm_path = file_path.replace("\\", "/")
    stealth = scan_unicode_stealth(norm_path, source)
    analysis = FileAnalysis(file_path=norm_path, language="js_ts", file_effects=list(stealth))

    clean_src = _strip_comments_preserve_lines(source)

    # Extract imports
    for m in _JS_IMPORT_RE.finditer(clean_src):
        alias = m.group(1) or m.group(3)
        target = m.group(2) or m.group(4)
        if alias and target:
            analysis.imports[alias] = target
            if target in ("child_process", "node:child_process"):
                analysis.imports[alias] = "child_process"

    mod_id = f"{norm_path}::<module>"
    analysis.symbols[mod_id] = SymbolInfo(
        symbol_id=mod_id,
        file_path=norm_path,
        qualname="<module>",
        line=1,
        direct_effects=list(stealth),
    )

    funcs = _locate_js_functions(clean_src)
    # Compute byte slices per function for scoped effect & call attribution
    slices: List[Tuple[str, int, int, int]] = []
    for idx, (fname, start, lineno) in enumerate(funcs):
        end = funcs[idx + 1][1] if idx + 1 < len(funcs) else len(clean_src)
        sym_id = f"{norm_path}::{fname}"
        analysis.symbols[sym_id] = SymbolInfo(
            symbol_id=sym_id,
            file_path=norm_path,
            qualname=fname,
            line=lineno,
        )
        slices.append((sym_id, start, end, lineno))

    def _owner_for_offset(offset: int) -> str:
        for sym_id, start, end, _ in slices:
            if start <= offset < end:
                return sym_id
        return mod_id

    # Direct effect sinks
    for effect, sink, rx, detail in _JS_SINK_RULES:
        for m in rx.finditer(clean_src):
            lineno = clean_src.count("\n", 0, m.start()) + 1
            owner = _owner_for_offset(m.start())
            analysis.symbols[owner].direct_effects.append(
                EffectSite(
                    effect=effect,
                    file_path=norm_path,
                    symbol=owner,
                    line=lineno,
                    sink=sink,
                    detail=detail,
                )
            )

    # Import of child_process itself marks module-level PROC_EXEC if invoked via destructured name
    if re.search(r"""require\(\s*['"](?:node:)?child_process['"]\s*\)|from\s+['"](?:node:)?child_process['"]""", clean_src):
        if not any(s.effect == Effect.PROC_EXEC for sym in analysis.symbols.values() for s in sym.direct_effects):
            lineno = 1
            m_cp = re.search(r"child_process", clean_src)
            if m_cp:
                lineno = clean_src.count("\n", 0, m_cp.start()) + 1
            analysis.symbols[mod_id].direct_effects.append(
                EffectSite(
                    effect=Effect.PROC_EXEC,
                    file_path=norm_path,
                    symbol=mod_id,
                    line=lineno,
                    sink="import:child_process",
                    detail="Imported Node child_process module",
                )
            )

    # Intra-file call edges
    known_names = {name for name, _, _ in funcs}
    for sym_id, start, end, _ in slices:
        body = clean_src[start:end]
        own_name = analysis.symbols[sym_id].qualname
        for cm in _CALL_NAME_RE.finditer(body):
            callee = cm.group(1)
            if callee != own_name and callee in known_names:
                analysis.symbols[sym_id].calls.add(callee)

    # Jest / Vitest test-oracle extraction
    if _is_js_test(norm_path):
        test_matches = list(_JS_TEST_BLOCK_RE.finditer(clean_src))
        for idx, tm in enumerate(test_matches):
            t_start = tm.start()
            t_end = test_matches[idx + 1].start() if idx + 1 < len(test_matches) else len(clean_src)
            t_body = clean_src[t_start:t_end]
            t_name = tm.group(2)
            t_id = f"{norm_path}::test:{t_name}"
            analysis.test_oracles[t_id] = TestOracleStats(
                symbol=t_id,
                file_path=norm_path,
                line=clean_src.count("\n", 0, t_start) + 1,
                assertion_count=len(_JS_EXPECT_RE.findall(t_body)),
                tautology_count=len(_JS_TAUTOLOGY_RE.findall(t_body)),
                skip_marked=(tm.group(1) == ".skip"),
            )

    return analysis
