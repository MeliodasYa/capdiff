from __future__ import annotations

import subprocess
from pathlib import Path
from typing import Dict, FrozenSet, List, Optional, Tuple

from .effects import CapDiffPolicy, Effect

try:
    import tomllib
except ImportError:  # pragma: no cover
    tomllib = None  # type: ignore[assignment]

_TEXT_SKIP_DIRS = frozenset({".git", "__pycache__", ".pytest_cache", "node_modules", ".venv", "venv", "dist", "build"})
_MAX_FILE_BYTES = 512_000


def _run_git(repo_path: Path, args: List[str], *, check: bool = True) -> subprocess.CompletedProcess[bytes]:
    return subprocess.run(
        ["git", *args],
        cwd=str(repo_path),
        capture_output=True,
        check=check,
    )


def _decode_text(raw: bytes) -> Optional[str]:
    if len(raw) > _MAX_FILE_BYTES or b"\x00" in raw:
        return None
    try:
        return raw.decode("utf-8")
    except UnicodeDecodeError:
        return None


def load_directory_snapshot(directory: str | Path) -> Dict[str, str]:
    """Load all UTF-8 text files under `directory` into a normalized `{rel_path: text}` map."""
    root = Path(directory).resolve()
    files: Dict[str, str] = {}
    for p in sorted(root.rglob("*")):
        if not p.is_file():
            continue
        rel_parts = p.relative_to(root).parts
        if any(part in _TEXT_SKIP_DIRS for part in rel_parts):
            continue
        raw = p.read_bytes()
        text = _decode_text(raw)
        if text is not None:
            files["/".join(rel_parts)] = text
    return files


def load_git_ref_snapshot(repo_path: str | Path, ref: str) -> Tuple[Dict[str, str], str]:
    """Load all tracked UTF-8 text files at a Git ref and return `(files_map, tree_sha)`."""
    root = Path(repo_path).resolve()
    tree_proc = _run_git(root, ["rev-parse", f"{ref}^{{tree}}"])
    tree_sha = tree_proc.stdout.decode("utf-8").strip()

    ls_proc = _run_git(root, ["ls-tree", "-r", "--name-only", ref])
    paths = [line.strip() for line in ls_proc.stdout.decode("utf-8", errors="replace").splitlines() if line.strip()]

    files: Dict[str, str] = {}
    for rel in paths:
        if any(part in _TEXT_SKIP_DIRS for part in rel.split("/")):
            continue
        show = _run_git(root, ["show", f"{ref}:{rel}"], check=False)
        if show.returncode != 0:
            continue
        text = _decode_text(show.stdout)
        if text is not None:
            files[rel] = text
    return files, tree_sha


def load_git_staged_snapshot(repo_path: str | Path) -> Tuple[Dict[str, str], Dict[str, str], str]:
    """Load `(HEAD_snapshot, staged_index_snapshot, staged_tree_sha)` for pre-commit gating."""
    root = Path(repo_path).resolve()

    # Check if HEAD exists (handles initial commit gracefully)
    head_check = _run_git(root, ["rev-parse", "--verify", "HEAD"], check=False)
    if head_check.returncode == 0:
        base_files, _ = load_git_ref_snapshot(root, "HEAD")
    else:
        base_files = {}

    tree_proc = _run_git(root, ["write-tree"])
    staged_tree_sha = tree_proc.stdout.decode("utf-8").strip()

    ls_proc = _run_git(root, ["ls-files"])
    paths = [line.strip() for line in ls_proc.stdout.decode("utf-8", errors="replace").splitlines() if line.strip()]

    staged_files: Dict[str, str] = {}
    for rel in paths:
        if any(part in _TEXT_SKIP_DIRS for part in rel.split("/")):
            continue
        show = _run_git(root, ["show", f":{rel}"], check=False)
        if show.returncode != 0:
            continue
        text = _decode_text(show.stdout)
        if text is not None:
            staged_files[rel] = text

    return base_files, staged_files, staged_tree_sha


def get_commit_tree_and_message(repo_path: str | Path, ref: str = "HEAD") -> Tuple[str, str]:
    """Return `(tree_sha, raw_commit_message)` for a Git commit ref."""
    root = Path(repo_path).resolve()
    tree_sha = _run_git(root, ["rev-parse", f"{ref}^{{tree}}"]).stdout.decode("utf-8").strip()
    msg = _run_git(root, ["log", "-1", "--format=%B", ref]).stdout.decode("utf-8", errors="replace")
    return tree_sha, msg


def load_policy_file(path: str | Path) -> CapDiffPolicy:
    """Load a `.capdiff.toml` policy specification."""
    p = Path(path)
    if not p.exists() or tomllib is None:
        return CapDiffPolicy.zero_escalation()
    data = tomllib.loads(p.read_text(encoding="utf-8"))
    pol = data.get("policy", data)

    def _parse_effects(items: List[str]) -> FrozenSet[Effect]:
        return frozenset(Effect(str(e).strip()) for e in items)

    scoped: Dict[str, FrozenSet[Effect]] = {}
    raw_scoped = pol.get("scoped_allow", {})
    if isinstance(raw_scoped, dict):
        for prefix, eff_list in raw_scoped.items():
            if isinstance(eff_list, list):
                scoped[str(prefix)] = _parse_effects(eff_list)

    return CapDiffPolicy(
        name=str(pol.get("name", "custom")),
        allowed_new_effects=_parse_effects(pol.get("allowed_new_effects", [])),
        scoped_allow=scoped,
        forbid_pure_to_impure=bool(pol.get("forbid_pure_to_impure", True)),
        forbid_lifecycle_hooks=bool(pol.get("forbid_lifecycle_hooks", True)),
        forbid_test_weakening=bool(pol.get("forbid_test_weakening", True)),
        forbid_dep_mutations=bool(pol.get("forbid_dep_mutations", True)),
    )


def install_pre_commit_hook(repo_path: str | Path, *, policy_path: Optional[str] = None) -> Path:
    """Install a lightweight POSIX shell pre-commit hook that invokes `python -m capdiff check --staged`."""
    root = Path(repo_path).resolve()
    hook_path = root / ".git" / "hooks" / "pre-commit"
    hook_path.parent.mkdir(parents=True, exist_ok=True)
    pol_arg = f' --policy "{policy_path}"' if policy_path else ""
    script = (
        "#!/bin/sh\n"
        "# Installed by CapDiff — Algebraic Capability-Effect Escalation Gate\n"
        f"python -m capdiff check --staged{pol_arg}\n"
        "status=$?\n"
        "if [ $status -ne 0 ]; then\n"
        '  echo "[CapDiff] Commit blocked: unauthorized capability escalation detected."\n'
        "  exit $status\n"
        "fi\n"
    )
    hook_path.write_text(script, encoding="utf-8", newline="\n")
    try:
        hook_path.chmod(0o755)
    except OSError:
        pass
    return hook_path
