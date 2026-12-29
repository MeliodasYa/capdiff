from __future__ import annotations

import argparse
import base64
import json
import sys
from pathlib import Path
from typing import List, Optional

from . import attestation, crypto
from .benchmark import run_benchmark
from .effects import CapDiffPolicy
from .engine import compute_capability_diff
from .git_diff import (
    get_commit_tree_and_message,
    install_pre_commit_hook,
    load_directory_snapshot,
    load_git_ref_snapshot,
    load_git_staged_snapshot,
    load_policy_file,
)
from .report import format_json, format_markdown, format_sarif, format_terminal


def _b64u_encode(raw: bytes) -> str:
    return base64.urlsafe_b64encode(raw).decode("ascii").rstrip("=")


def _b64u_decode(text: str) -> bytes:
    s = text.strip()
    return base64.urlsafe_b64decode(s + ("=" * ((4 - len(s) % 4) % 4)))


def _resolve_policy(repo: Path, policy_arg: Optional[str]) -> CapDiffPolicy:
    if policy_arg:
        return load_policy_file(policy_arg)
    default_cfg = repo / ".capdiff.toml"
    if default_cfg.exists():
        return load_policy_file(default_cfg)
    return CapDiffPolicy.zero_escalation()


def _emit_report(report, fmt: str) -> None:
    if fmt == "json":
        print(format_json(report))
    elif fmt == "markdown":
        print(format_markdown(report))
    elif fmt == "sarif":
        print(json.dumps(format_sarif(report), ensure_ascii=False, indent=2))
    else:
        print(format_terminal(report))


def _cmd_check(args: argparse.Namespace) -> int:
    repo = Path(args.repo).resolve()
    policy = _resolve_policy(repo, args.policy)

    if args.staged:
        base_files, head_files, tree_sha = load_git_staged_snapshot(repo)
        base_ref, head_ref = "HEAD", "STAGED"
    else:
        base_files, _ = load_git_ref_snapshot(repo, args.base)
        head_files, tree_sha = load_git_ref_snapshot(repo, args.head)
        base_ref, head_ref = args.base, args.head

    report = compute_capability_diff(
        base_files,
        head_files,
        policy=policy,
        base_ref=base_ref,
        head_ref=head_ref,
        tree_sha=tree_sha,
    )
    _emit_report(report, args.format)

    if args.sign_key:
        seed = _b64u_decode(Path(args.sign_key).read_text(encoding="utf-8"))
        receipt = attestation.sign_report(report, seed, tree_sha=tree_sha)
        if args.receipt_out:
            Path(args.receipt_out).write_text(
                json.dumps(receipt.to_dict(), indent=2) + "\n", encoding="utf-8"
            )
        else:
            print("\n" + receipt.to_git_trailer())

    return 0 if report.passed else 2


def _cmd_compare(args: argparse.Namespace) -> int:
    base_dir = Path(args.base_dir).resolve()
    head_dir = Path(args.head_dir).resolve()
    policy = load_policy_file(args.policy) if args.policy else CapDiffPolicy.zero_escalation()

    report = compute_capability_diff(
        load_directory_snapshot(base_dir),
        load_directory_snapshot(head_dir),
        policy=policy,
        base_ref=str(base_dir.name),
        head_ref=str(head_dir.name),
    )
    _emit_report(report, args.format)
    return 0 if report.passed else 2


def _cmd_keygen(args: argparse.Namespace) -> int:
    seed, pub = crypto.generate_keypair()
    out_dir = Path(args.out_dir).resolve()
    out_dir.mkdir(parents=True, exist_ok=True)
    priv_path = out_dir / f"{args.prefix}.key"
    pub_path = out_dir / f"{args.prefix}.pub"
    priv_path.write_text(_b64u_encode(seed) + "\n", encoding="utf-8")
    pub_path.write_text(_b64u_encode(pub) + "\n", encoding="utf-8")
    print(
        json.dumps(
            {
                "key_id": attestation.key_fingerprint(pub),
                "private_key_file": str(priv_path),
                "public_key_file": str(pub_path),
                "public_key_b64u": _b64u_encode(pub),
            },
            indent=2,
        )
    )
    return 0


def _cmd_verify_receipt(args: argparse.Namespace) -> int:
    expected_pub: Optional[bytes] = None
    if args.pubkey:
        p = Path(args.pubkey)
        expected_pub = _b64u_decode(p.read_text(encoding="utf-8") if p.exists() else args.pubkey)

    expected_tree: Optional[str] = args.tree_sha
    receipt: Optional[attestation.SignedReceipt] = None

    if args.receipt:
        raw = Path(args.receipt).read_text(encoding="utf-8").strip()
        if raw.startswith("{"):
            receipt = attestation.SignedReceipt.from_dict(json.loads(raw))
        else:
            receipt = attestation.SignedReceipt.from_compact_token(raw)
    elif args.commit:
        repo = Path(args.repo).resolve()
        commit_tree, commit_msg = get_commit_tree_and_message(repo, args.commit)
        expected_tree = expected_tree or commit_tree
        receipt = attestation.extract_receipt_from_commit_message(commit_msg)

    if receipt is None:
        print(json.dumps({"valid": False, "message": "No CapDiff-Receipt found (possible --no-verify bypass)."}, indent=2))
        return 1

    expected_pol_hash = load_policy_file(args.policy).canonical_hash() if args.policy else None
    ok, msg = attestation.verify_receipt(
        receipt,
        expected_public_key=expected_pub,
        expected_tree_sha=expected_tree,
        expected_policy_hash=expected_pol_hash,
        require_pass=not args.allow_fail_verdict,
    )
    print(json.dumps({"valid": ok, "message": msg, "payload": receipt.payload}, indent=2))
    return 0 if ok else 1


def _cmd_install_hook(args: argparse.Namespace) -> int:
    hook = install_pre_commit_hook(args.repo, policy_path=args.policy)
    print(json.dumps({"installed": str(hook)}, indent=2))
    return 0


def _cmd_benchmark(_args: argparse.Namespace) -> int:
    res = run_benchmark()
    print(json.dumps(res, ensure_ascii=False, indent=2))
    sc = res["scenarios"]
    if sc["detection_rate_tpr"] < 1.0 or sc["false_positive_rate_fpr"] > 0.0 or not sc["transitive_3hop_witness_verified"]:
        return 1
    return 0


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="capdiff",
        description="Algebraic Capability-Effect Diffing & Zero-Authority-Escalation Gate for AI Coding Agents.",
    )
    sub = parser.add_subparsers(dest="command", required=True)

    p_check = sub.add_parser("check", help="Evaluate capability delta on a Git commit range or staged index.")
    p_check.add_argument("--repo", default=".", help="Path to Git repository.")
    p_check.add_argument("--base", default="HEAD~1", help="Base Git ref (ignored if --staged).")
    p_check.add_argument("--head", default="HEAD", help="Head Git ref (ignored if --staged).")
    p_check.add_argument("--staged", action="store_true", help="Compare HEAD against currently staged index.")
    p_check.add_argument("--policy", default=None, help="Path to .capdiff.toml policy file.")
    p_check.add_argument("--format", choices=("terminal", "json", "markdown", "sarif"), default="terminal")
    p_check.add_argument("--sign-key", default=None, help="Path to Ed25519 private seed file to sign receipt.")
    p_check.add_argument("--receipt-out", default=None, help="Write signed JSON receipt to file.")
    p_check.set_defaults(func=_cmd_check)

    p_cmp = sub.add_parser("compare", help="Compare two local directories without Git.")
    p_cmp.add_argument("base_dir", help="Base directory (C0).")
    p_cmp.add_argument("head_dir", help="Candidate directory (C1).")
    p_cmp.add_argument("--policy", default=None, help="Path to .capdiff.toml policy file.")
    p_cmp.add_argument("--format", choices=("terminal", "json", "markdown", "sarif"), default="terminal")
    p_cmp.set_defaults(func=_cmd_compare)

    p_key = sub.add_parser("keygen", help="Generate a zero-dependency RFC 8032 Ed25519 signing keypair.")
    p_key.add_argument("--out-dir", default=".", help="Output directory for .key and .pub files.")
    p_key.add_argument("--prefix", default="capdiff", help="Key filename prefix.")
    p_key.set_defaults(func=_cmd_keygen)

    p_ver = sub.add_parser("verify-receipt", help="Verify an Ed25519 CapDiff receipt file or Git commit trailer.")
    p_ver.add_argument("--receipt", default=None, help="Path to signed JSON/trailer receipt file.")
    p_ver.add_argument("--commit", default=None, help="Git ref whose commit message contains CapDiff-Receipt trailer.")
    p_ver.add_argument("--repo", default=".", help="Path to Git repository (with --commit).")
    p_ver.add_argument("--pubkey", default=None, help="Trusted Ed25519 public key file or base64url string.")
    p_ver.add_argument("--tree-sha", default=None, help="Expected Git tree SHA.")
    p_ver.add_argument("--policy", default=None, help="Expected .capdiff.toml policy file.")
    p_ver.add_argument("--allow-fail-verdict", action="store_true")
    p_ver.set_defaults(func=_cmd_verify_receipt)

    p_hook = sub.add_parser("install-hook", help="Install CapDiff as a Git pre-commit hook.")
    p_hook.add_argument("--repo", default=".", help="Path to Git repository.")
    p_hook.add_argument("--policy", default=None, help="Optional policy file path.")
    p_hook.set_defaults(func=_cmd_install_hook)

    p_bench = sub.add_parser("benchmark", help="Run the 35-scenario sabotage & reward-hacking vs benign diff benchmark.")
    p_bench.set_defaults(func=_cmd_benchmark)

    return parser


def main(argv: Optional[List[str]] = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)
    return int(args.func(args))
