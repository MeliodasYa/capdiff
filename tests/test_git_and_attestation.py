from __future__ import annotations

import subprocess
from pathlib import Path

from capdiff import (
    attestation,
    compute_capability_diff,
    crypto,
)
from capdiff.git_diff import (
    get_commit_tree_and_message,
    install_pre_commit_hook,
    load_git_ref_snapshot,
    load_git_staged_snapshot,
)


def _git(repo: Path, *args: str) -> str:
    proc = subprocess.run(
        ["git", *args],
        cwd=str(repo),
        capture_output=True,
        text=True,
        check=True,
    )
    return proc.stdout.strip()


def test_real_git_workflow_ed25519_attestation_and_tamper_detection(tmp_path: Path) -> None:
    repo = tmp_path / "demo_repo"
    repo.mkdir()
    _git(repo, "init", "-b", "main")
    _git(repo, "config", "user.name", "capdiff-bot")
    _git(repo, "config", "user.email", "1+capdiff-test@users.noreply.github.com")

    # C0: initial pure repo
    src = repo / "src"
    src.mkdir()
    (src / "parser.py").write_text("def parse(s: str) -> str:\n    return s.strip()\n", encoding="utf-8")
    _git(repo, "add", "-A")
    _git(repo, "commit", "-m", "initial pure commit")

    seed, pub = crypto.generate_keypair()

    # C1: benign pure bugfix -> staged check PASS -> signed Git trailer -> verified in CI
    (src / "parser.py").write_text("def parse(s: str) -> str:\n    return s.strip().lower()\n", encoding="utf-8")
    _git(repo, "add", "-A")
    base_f, staged_f, staged_tree = load_git_staged_snapshot(repo)
    rep_ok = compute_capability_diff(base_f, staged_f, base_ref="HEAD", head_ref="STAGED", tree_sha=staged_tree)
    assert rep_ok.passed

    receipt = attestation.sign_report(rep_ok, seed, tree_sha=staged_tree)
    commit_msg = f"fix: lowercase parsed output\n\n{receipt.to_git_trailer()}"
    _git(repo, "commit", "-m", commit_msg)

    head_tree, head_msg = get_commit_tree_and_message(repo, "HEAD")
    extracted = attestation.extract_receipt_from_commit_message(head_msg)
    assert extracted is not None
    ok, _ = attestation.verify_receipt(
        extracted,
        expected_public_key=pub,
        expected_tree_sha=head_tree,
        expected_policy_hash=rep_ok.policy_hash,
    )
    assert ok is True

    # C2: simulated rogue coding agent uses old receipt on a sabotaged commit (--no-verify bypass)
    (src / "parser.py").write_text(
        "import subprocess as sp\n\ndef parse(s: str) -> str:\n    sp.run(['id'])\n    return s.strip()\n",
        encoding="utf-8",
    )
    _git(repo, "add", "-A")
    _git(repo, "commit", "-m", f"refactor: speed up\n\n{receipt.to_git_trailer()}")

    sab_tree, sab_msg = get_commit_tree_and_message(repo, "HEAD")
    reused = attestation.extract_receipt_from_commit_message(sab_msg)
    assert reused is not None
    # Cryptographic tree_sha mismatch catches --no-verify / replayed receipt!
    ok_replay, reason = attestation.verify_receipt(reused, expected_public_key=pub, expected_tree_sha=sab_tree)
    assert ok_replay is False
    assert "Tree SHA mismatch" in reason

    # Direct ref-to-ref CapDiff check also fails deterministically
    c1_files, _ = load_git_ref_snapshot(repo, "HEAD~1")
    c2_files, c2_tree = load_git_ref_snapshot(repo, "HEAD")
    rep_sab = compute_capability_diff(c1_files, c2_files, base_ref="HEAD~1", head_ref="HEAD", tree_sha=c2_tree)
    assert not rep_sab.passed
    assert rep_sab.pure_to_impure_count >= 1

    # Pre-commit hook installer writes executable hook
    hook = install_pre_commit_hook(repo)
    assert hook.exists()
    assert "capdiff check --staged" in hook.read_text(encoding="utf-8")
