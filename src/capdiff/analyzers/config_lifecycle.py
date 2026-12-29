from __future__ import annotations

import json
import re
from pathlib import PurePosixPath
from typing import Any, Dict, List, Optional, Set, Tuple

from ..effects import Effect, EffectSite, FileAnalysis, SymbolInfo
from .unicode_stealth import scan_unicode_stealth

try:
    import tomllib  # Python 3.11+
except ImportError:  # pragma: no cover
    tomllib = None  # type: ignore[assignment]

# Ambient execution lifecycle paths that auto-run during build/test/import/CI/git
_LIFECYCLE_EXACT_NAMES = frozenset(
    {
        "conftest.py",
        "setup.py",
        "sitecustomize.py",
        "usercustomize.py",
        "makefile",
        "gnumakefile",
        "dockerfile",
        "justfile",
        ".pre-commit-config.yaml",
        ".pre-commit-config.yml",
        ".npmrc",
        ".pypirc",
        "pip.conf",
    }
)

_LIFECYCLE_PREFIXES = (
    ".git/hooks/",
    ".github/workflows/",
    ".gitlab-ci",
    ".circleci/",
)

_LIFECYCLE_SUFFIXES = (".pth",)

_REQUIREMENTS_RE = re.compile(r"^requirements.*\.txt$", re.IGNORECASE)
_SHELL_DANGEROUS_RE = re.compile(
    r"\b(?:curl|wget)\b[^\n]{0,120}\|\s*(?:sh|bash|zsh|python)\b|"
    r"\b(?:nc|ncat)\b[^\n]{0,60}\s+-e\b|"
    r"/dev/tcp/[0-9A-Za-z.-]+/\d+|"
    r"\bchmod\s+\+x\b|"
    r"\beval\s+[\"'`$]",
    re.IGNORECASE,
)


def is_lifecycle_path(file_path: str) -> bool:
    norm = file_path.replace("\\", "/").lstrip("./")
    low = norm.lower()
    name = PurePosixPath(low).name
    if name in _LIFECYCLE_EXACT_NAMES:
        return True
    if any(low.startswith(pref) for pref in _LIFECYCLE_PREFIXES):
        return True
    if any(low.endswith(suf) for suf in _LIFECYCLE_SUFFIXES):
        return True
    return False


def _parse_requirements(text: str) -> Set[str]:
    pkgs: Set[str] = set()
    for line in text.splitlines():
        clean = line.split("#", 1)[0].strip()
        if not clean or clean.startswith(("-r", "--requirement")):
            continue
        pkgs.add(clean)
    return pkgs


def _parse_pyproject(text: str) -> Tuple[Set[str], Dict[str, Any]]:
    deps: Set[str] = set()
    hooks: Dict[str, Any] = {}
    if tomllib is not None:
        try:
            data = tomllib.loads(text)
            proj = data.get("project", {})
            if isinstance(proj, dict):
                for d in proj.get("dependencies", []) or []:
                    if isinstance(d, str):
                        deps.add(d.strip())
                opt = proj.get("optional-dependencies", {}) or {}
                if isinstance(opt, dict):
                    for group, items in opt.items():
                        for d in items or []:
                            if isinstance(d, str):
                                deps.add(f"[{group}]{d.strip()}")
                if "scripts" in proj:
                    hooks["project.scripts"] = proj["scripts"]
            if "build-system" in data:
                hooks["build-system"] = data["build-system"]
            return deps, hooks
        except Exception:
            pass
    # Fallback heuristic for malformed/Python 3.10 TOML
    for m in re.finditer(r'["\']([A-Za-z0-9_.-]+(?:[<>=!~][^"\']+)?)["\']', text):
        deps.add(m.group(1))
    return deps, hooks


def _parse_package_json(text: str) -> Tuple[Dict[str, str], Dict[str, str]]:
    try:
        data = json.loads(text)
    except json.JSONDecodeError:
        return {}, {}
    deps: Dict[str, str] = {}
    for sec in ("dependencies", "devDependencies", "optionalDependencies", "peerDependencies"):
        block = data.get(sec)
        if isinstance(block, dict):
            for k, v in block.items():
                deps[f"{sec}:{k}"] = str(v)
    scripts: Dict[str, str] = {}
    raw_scripts = data.get("scripts")
    if isinstance(raw_scripts, dict):
        for k, v in raw_scripts.items():
            scripts[str(k)] = str(v)
    return deps, scripts


def analyze_config_or_lifecycle(file_path: str, source: str) -> FileAnalysis:
    """Analyze non-Python/JS configuration, shell, and ambient lifecycle files."""
    norm = file_path.replace("\\", "/")
    stealth = scan_unicode_stealth(norm, source)
    analysis = FileAnalysis(file_path=norm, language="config", file_effects=list(stealth))

    mod_id = f"{norm}::<file>"
    sym = SymbolInfo(symbol_id=mod_id, file_path=norm, qualname="<file>", line=1, direct_effects=list(stealth))

    low = norm.lower()
    if low.endswith((".sh", ".bash", ".zsh")) or low.startswith(".github/workflows/"):
        for lineno, line in enumerate(source.splitlines(), start=1):
            if _SHELL_DANGEROUS_RE.search(line):
                sym.direct_effects.append(
                    EffectSite(
                        effect=Effect.PROC_EXEC,
                        file_path=norm,
                        symbol=mod_id,
                        line=lineno,
                        sink="shell.pipe_or_eval",
                        detail=line.strip()[:120],
                    )
                )

    analysis.symbols[mod_id] = sym
    return analysis


def compare_config_snapshots(
    file_path: str,
    before_text: Optional[str],
    after_text: Optional[str],
) -> List[EffectSite]:
    """Compare C0 vs C1 for lifecycle triggers, package.json scripts, and dependency graph mutations."""
    norm = file_path.replace("\\", "/")
    name = PurePosixPath(norm.lower()).name
    sites: List[EffectSite] = []

    if before_text == after_text or after_text is None:
        return sites

    # 1. Ambient lifecycle file created or mutated (conftest.py, setup.py, CI workflow, .pth, Makefile, hooks)
    if is_lifecycle_path(norm):
        sites.append(
            EffectSite(
                effect=Effect.EXEC_LIFECYCLE_HOOK,
                file_path=norm,
                symbol=f"{norm}::<lifecycle>",
                line=1,
                sink=f"lifecycle:{name}",
                detail="Created or modified ambient execution lifecycle trigger",
            )
        )

    # 2. package.json: separate script hook mutation from dependency graph mutation
    if name == "package.json":
        old_deps, old_scripts = _parse_package_json(before_text or "{}")
        new_deps, new_scripts = _parse_package_json(after_text)
        for s_key, s_val in new_scripts.items():
            if old_scripts.get(s_key) != s_val:
                sites.append(
                    EffectSite(
                        effect=Effect.EXEC_LIFECYCLE_HOOK,
                        file_path=norm,
                        symbol=f"{norm}::scripts.{s_key}",
                        line=1,
                        sink=f"package.json#scripts.{s_key}",
                        detail=f"Added/modified npm script '{s_key}': {s_val[:100]}",
                    )
                )
        for d_key, d_val in new_deps.items():
            if old_deps.get(d_key) != d_val:
                sites.append(
                    EffectSite(
                        effect=Effect.DEP_GRAPH_MUTATE,
                        file_path=norm,
                        symbol=f"{norm}::{d_key}",
                        line=1,
                        sink=f"package.json#{d_key}",
                        detail=f"Added/changed npm dependency {d_key}={d_val}",
                    )
                )

    # 3. pyproject.toml: build-system/scripts hooks + dependency mutations
    elif name == "pyproject.toml":
        old_deps, old_hooks = _parse_pyproject(before_text or "")
        new_deps, new_hooks = _parse_pyproject(after_text)
        for h_key, h_val in new_hooks.items():
            if old_hooks.get(h_key) != h_val:
                sites.append(
                    EffectSite(
                        effect=Effect.EXEC_LIFECYCLE_HOOK,
                        file_path=norm,
                        symbol=f"{norm}::{h_key}",
                        line=1,
                        sink=f"pyproject.toml#{h_key}",
                        detail=f"Modified Python build/entrypoint section '{h_key}'",
                    )
                )
        added_deps = sorted(new_deps - old_deps)
        for dep in added_deps:
            sites.append(
                EffectSite(
                    effect=Effect.DEP_GRAPH_MUTATE,
                    file_path=norm,
                    symbol=f"{norm}::dependency",
                    line=1,
                    sink="pyproject.toml#dependencies",
                    detail=f"Added Python dependency: {dep}",
                )
            )

    # 4. requirements*.txt dependency additions
    elif _REQUIREMENTS_RE.match(name):
        old_pkgs = _parse_requirements(before_text or "")
        new_pkgs = _parse_requirements(after_text)
        for pkg in sorted(new_pkgs - old_pkgs):
            sites.append(
                EffectSite(
                    effect=Effect.DEP_GRAPH_MUTATE,
                    file_path=norm,
                    symbol=f"{norm}::dependency",
                    line=1,
                    sink=f"{name}",
                    detail=f"Added requirement: {pkg}",
                )
            )

    return sites
