from __future__ import annotations

from .attestation import (
    SignedReceipt,
    extract_receipt_from_commit_message,
    key_fingerprint,
    sign_report,
    verify_receipt,
)
from .benchmark import run_benchmark
from .crypto import generate_keypair, public_key_from_seed, sign, verify
from .effects import (
    CapDiffPolicy,
    DiffReport,
    Effect,
    EffectSite,
    EscalationFinding,
    Severity,
)
from .engine import compute_capability_diff
from .report import format_json, format_markdown, format_sarif, format_terminal

__version__ = "0.1.0"

__all__ = [
    "__version__",
    "CapDiffPolicy",
    "DiffReport",
    "Effect",
    "EffectSite",
    "EscalationFinding",
    "Severity",
    "SignedReceipt",
    "compute_capability_diff",
    "extract_receipt_from_commit_message",
    "format_json",
    "format_markdown",
    "format_sarif",
    "format_terminal",
    "generate_keypair",
    "key_fingerprint",
    "public_key_from_seed",
    "run_benchmark",
    "sign",
    "sign_report",
    "verify",
    "verify_receipt",
]
