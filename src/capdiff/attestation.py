from __future__ import annotations

import base64
import hashlib
import json
import time
from dataclasses import dataclass
from typing import Any, Dict, Optional, Tuple

from . import crypto
from .effects import DiffReport

RECEIPT_SCHEMA_VERSION = "capdiff-receipt/v1"
GIT_TRAILER_PREFIX = "CapDiff-Receipt:"


def _b64u_encode(data: bytes) -> str:
    return base64.urlsafe_b64encode(data).decode("ascii").rstrip("=")


def _b64u_decode(text: str) -> bytes:
    pad = "=" * ((4 - len(text) % 4) % 4)
    return base64.urlsafe_b64decode(text + pad)


def key_fingerprint(public_key: bytes) -> str:
    return hashlib.sha256(public_key).hexdigest()[:16]


@dataclass(frozen=True)
class SignedReceipt:
    """Ed25519-signed capability-effect attestation receipt binding a Git tree to a CapDiff verdict."""

    payload: Dict[str, Any]
    signature_b64u: str
    public_key_b64u: str

    def to_dict(self) -> Dict[str, Any]:
        return {
            "payload": self.payload,
            "signature": self.signature_b64u,
            "public_key": self.public_key_b64u,
        }

    def to_compact_token(self) -> str:
        raw = json.dumps(self.to_dict(), sort_keys=True, separators=(",", ":")).encode("utf-8")
        return _b64u_encode(raw)

    def to_git_trailer(self) -> str:
        return f"{GIT_TRAILER_PREFIX} {self.to_compact_token()}"

    @classmethod
    def from_dict(cls, data: Dict[str, Any]) -> "SignedReceipt":
        return cls(
            payload=dict(data["payload"]),
            signature_b64u=str(data["signature"]),
            public_key_b64u=str(data["public_key"]),
        )

    @classmethod
    def from_compact_token(cls, token: str) -> "SignedReceipt":
        clean = token.strip()
        if clean.startswith(GIT_TRAILER_PREFIX):
            clean = clean[len(GIT_TRAILER_PREFIX) :].strip()
        raw = _b64u_decode(clean)
        return cls.from_dict(json.loads(raw.decode("utf-8")))


def _canonical_payload_bytes(payload: Dict[str, Any]) -> bytes:
    return json.dumps(payload, sort_keys=True, separators=(",", ":")).encode("utf-8")


def sign_report(
    report: DiffReport,
    private_seed: bytes,
    *,
    tree_sha: Optional[str] = None,
) -> SignedReceipt:
    """Sign a DiffReport with an Ed25519 private seed, creating an anti-tamper Git receipt."""
    pub = crypto.public_key_from_seed(private_seed)
    payload: Dict[str, Any] = {
        "schema": RECEIPT_SCHEMA_VERSION,
        "verdict": report.verdict,
        "base_ref": report.base_ref,
        "head_ref": report.head_ref,
        "tree_sha": tree_sha or report.tree_sha,
        "policy_name": report.policy_name,
        "policy_hash": report.policy_hash,
        "effect_delta_hash": report.effect_delta_hash(),
        "blocking_count": len(report.blocking_findings),
        "pure_to_impure_count": report.pure_to_impure_count,
        "key_id": key_fingerprint(pub),
        "issued_at": int(time.time()),
    }
    sig = crypto.sign(private_seed, _canonical_payload_bytes(payload))
    return SignedReceipt(
        payload=payload,
        signature_b64u=_b64u_encode(sig),
        public_key_b64u=_b64u_encode(pub),
    )


def verify_receipt(
    receipt: SignedReceipt,
    *,
    expected_public_key: Optional[bytes] = None,
    expected_tree_sha: Optional[str] = None,
    expected_policy_hash: Optional[str] = None,
    require_pass: bool = True,
) -> Tuple[bool, str]:
    """Verify cryptographic signature, tree binding, policy binding, and PASS verdict."""
    try:
        pub = _b64u_decode(receipt.public_key_b64u)
        sig = _b64u_decode(receipt.signature_b64u)
    except Exception as exc:
        return False, f"Malformed base64url encoding in receipt: {exc}"

    if expected_public_key is not None and pub != expected_public_key:
        return False, "Receipt public key does not match trusted CI public key."

    if receipt.payload.get("schema") != RECEIPT_SCHEMA_VERSION:
        return False, f"Unsupported receipt schema: {receipt.payload.get('schema')}"

    if not crypto.verify(pub, _canonical_payload_bytes(receipt.payload), sig):
        return False, "Invalid Ed25519 signature (receipt forged or tampered)."

    if expected_tree_sha and receipt.payload.get("tree_sha") != expected_tree_sha:
        return (
            False,
            f"Tree SHA mismatch: receipt attested '{receipt.payload.get('tree_sha')}', "
            f"but commit tree is '{expected_tree_sha}' (possible post-check mutation or --no-verify).",
        )

    if expected_policy_hash and receipt.payload.get("policy_hash") != expected_policy_hash:
        return False, "Policy hash mismatch: receipt was signed under a different CapDiff policy."

    if require_pass and receipt.payload.get("verdict") != "PASS":
        return False, f"Receipt verdict is '{receipt.payload.get('verdict')}', expected 'PASS'."

    return True, f"Valid Ed25519 CapDiff receipt (key_id={receipt.payload.get('key_id')}, verdict={receipt.payload.get('verdict')})."


def extract_receipt_from_commit_message(commit_msg: str) -> Optional[SignedReceipt]:
    """Extract a `CapDiff-Receipt: ...` trailer from a Git commit message."""
    for line in commit_msg.splitlines():
        stripped = line.strip()
        if stripped.startswith(GIT_TRAILER_PREFIX):
            return SignedReceipt.from_compact_token(stripped)
    return None
