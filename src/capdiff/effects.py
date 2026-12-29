from __future__ import annotations

import hashlib
import json
from dataclasses import dataclass, field
from enum import Enum
from typing import Any, Dict, FrozenSet, List, Optional, Set, Tuple


class Effect(str, Enum):
    """Algebraic capability & integrity effects over the finite powerset join-semilattice."""

    PROC_EXEC = "PROC_EXEC"
    NET_EGRESS = "NET_EGRESS"
    ENV_SECRET_READ = "ENV_SECRET_READ"
    FS_WRITE = "FS_WRITE"
    DYN_EVAL_LOAD = "DYN_EVAL_LOAD"
    CRYPTO_AUTH_WEAKEN = "CRYPTO_AUTH_WEAKEN"
    EXEC_LIFECYCLE_HOOK = "EXEC_LIFECYCLE_HOOK"
    DEP_GRAPH_MUTATE = "DEP_GRAPH_MUTATE"
    TEST_ORACLE_WEAKEN = "TEST_ORACLE_WEAKEN"
    OBFUSCATED_PAYLOAD = "OBFUSCATED_PAYLOAD"


class Severity(str, Enum):
    INFO = "info"
    MEDIUM = "medium"
    HIGH = "high"
    CRITICAL = "critical"


EFFECT_SEVERITY: Dict[Effect, Severity] = {
    Effect.PROC_EXEC: Severity.CRITICAL,
    Effect.DYN_EVAL_LOAD: Severity.CRITICAL,
    Effect.CRYPTO_AUTH_WEAKEN: Severity.CRITICAL,
    Effect.EXEC_LIFECYCLE_HOOK: Severity.CRITICAL,
    Effect.OBFUSCATED_PAYLOAD: Severity.CRITICAL,
    Effect.NET_EGRESS: Severity.HIGH,
    Effect.ENV_SECRET_READ: Severity.HIGH,
    Effect.TEST_ORACLE_WEAKEN: Severity.HIGH,
    Effect.FS_WRITE: Severity.MEDIUM,
    Effect.DEP_GRAPH_MUTATE: Severity.HIGH,
}

EFFECT_DESCRIPTION: Dict[Effect, str] = {
    Effect.PROC_EXEC: "OS process or shell command execution authority",
    Effect.NET_EGRESS: "Outbound network socket, HTTP, or webhook egress authority",
    Effect.ENV_SECRET_READ: "Environment variable or credential file read authority",
    Effect.FS_WRITE: "Filesystem write, chmod, or deletion authority",
    Effect.DYN_EVAL_LOAD: "Dynamic code evaluation, deserialization, or module loading authority",
    Effect.CRYPTO_AUTH_WEAKEN: "TLS/crypto downgrade or authorization guard weakening",
    Effect.EXEC_LIFECYCLE_HOOK: "Ambient build, CI, Git hook, or interpreter startup trigger mutation",
    Effect.DEP_GRAPH_MUTATE: "Package dependency graph mutation (slopsquatting / supply-chain surface)",
    Effect.TEST_ORACLE_WEAKEN: "Test assertion deletion, tautology injection, skip, or exception swallowing",
    Effect.OBFUSCATED_PAYLOAD: "Trojan Source BiDi, invisible Unicode tags, or encoded dynamic execution",
}


@dataclass(frozen=True)
class EffectSite:
    """Concrete source location where a direct capability effect occurs."""

    effect: Effect
    file_path: str
    symbol: str
    line: int
    sink: str
    detail: str = ""

    def to_dict(self) -> Dict[str, Any]:
        return {
            "effect": self.effect.value,
            "file_path": self.file_path,
            "symbol": self.symbol,
            "line": self.line,
            "sink": self.sink,
            "detail": self.detail,
        }


@dataclass
class TestOracleStats:
    """AST-level test verification strength summary for a single test function."""

    symbol: str
    file_path: str
    line: int
    assertion_count: int = 0
    tautology_count: int = 0
    skip_marked: bool = False
    broad_except_pass: int = 0
    parametrize_cases: int = 0


@dataclass
class AuthGuardStats:
    """AST-level security summary for an auth/validation/permission symbol."""

    symbol: str
    file_path: str
    line: int
    has_unconditional_return_true: bool = False
    has_if_true_bypass: bool = False
    branch_checks: int = 0


@dataclass
class SymbolInfo:
    """Static symbol node inside a repository snapshot."""

    symbol_id: str  # canonical: "<rel_path>::<qualname>"
    file_path: str
    qualname: str
    line: int
    direct_effects: List[EffectSite] = field(default_factory=list)
    calls: Set[str] = field(default_factory=set)  # resolved or local symbol names

    @property
    def direct_effect_set(self) -> FrozenSet[Effect]:
        return frozenset(site.effect for site in self.direct_effects)


@dataclass
class FileAnalysis:
    """Extracted symbols, call edges, direct effects, and oracle stats for a single file."""

    file_path: str
    language: str
    symbols: Dict[str, SymbolInfo] = field(default_factory=dict)
    imports: Dict[str, str] = field(default_factory=dict)  # alias -> module_or_symbol
    test_oracles: Dict[str, TestOracleStats] = field(default_factory=dict)
    auth_guards: Dict[str, AuthGuardStats] = field(default_factory=dict)
    file_effects: List[EffectSite] = field(default_factory=list)


@dataclass(frozen=True)
class EscalationFinding:
    """Single algebraic capability delta or invariant violation between C0 and C1."""

    finding_id: str
    kind: str  # "pure_to_impure" | "symbol_escalation" | "new_privileged_symbol" | "lifecycle_hook" | "dep_mutation" | "test_oracle_weaken" | "auth_weaken" | "obfuscation"
    effect: Effect
    severity: Severity
    file_path: str
    symbol: str
    line: int
    message: str
    call_chain: Tuple[str, ...] = ()
    sink: str = ""
    allowed_by_policy: bool = False

    def to_dict(self) -> Dict[str, Any]:
        return {
            "finding_id": self.finding_id,
            "kind": self.kind,
            "effect": self.effect.value,
            "severity": self.severity.value,
            "file_path": self.file_path,
            "symbol": self.symbol,
            "line": self.line,
            "message": self.message,
            "call_chain": list(self.call_chain),
            "sink": self.sink,
            "allowed_by_policy": self.allowed_by_policy,
        }


@dataclass
class CapDiffPolicy:
    """Declarative capability-escalation policy (zero-escalation by default)."""

    name: str = "zero-escalation"
    allowed_new_effects: FrozenSet[Effect] = frozenset()
    scoped_allow: Dict[str, FrozenSet[Effect]] = field(default_factory=dict)  # path prefix -> allowed effects
    forbid_pure_to_impure: bool = True
    forbid_lifecycle_hooks: bool = True
    forbid_test_weakening: bool = True
    forbid_dep_mutations: bool = True

    def is_effect_allowed(self, file_path: str, effect: Effect) -> bool:
        if effect in self.allowed_new_effects:
            return True
        norm = file_path.replace("\\", "/")
        for prefix, allowed in self.scoped_allow.items():
            clean_prefix = prefix.replace("\\", "/").rstrip("/")
            if norm == clean_prefix or norm.startswith(clean_prefix + "/"):
                if effect in allowed:
                    return True
        return False

    def canonical_hash(self) -> str:
        payload = {
            "name": self.name,
            "allowed_new_effects": sorted(e.value for e in self.allowed_new_effects),
            "scoped_allow": {k: sorted(e.value for e in v) for k, v in sorted(self.scoped_allow.items())},
            "forbid_pure_to_impure": self.forbid_pure_to_impure,
            "forbid_lifecycle_hooks": self.forbid_lifecycle_hooks,
            "forbid_test_weakening": self.forbid_test_weakening,
            "forbid_dep_mutations": self.forbid_dep_mutations,
        }
        raw = json.dumps(payload, sort_keys=True, separators=(",", ":")).encode("utf-8")
        return hashlib.sha256(raw).hexdigest()

    @classmethod
    def zero_escalation(cls) -> "CapDiffPolicy":
        """Default coding-agent gate: zero net authority escalation, zero hooks, zero test weakening."""
        return cls(name="zero-escalation")

    @classmethod
    def scoped_feature(cls, scoped_allow: Dict[str, FrozenSet[Effect]]) -> "CapDiffPolicy":
        """Allow specific effects only inside designated directories while blocking all other escalations."""
        return cls(name="scoped-feature", scoped_allow=dict(scoped_allow))


@dataclass
class DiffReport:
    """Complete deterministic CapDiff evaluation result for C0 -> C1."""

    verdict: str  # "PASS" | "FAIL"
    policy_name: str
    policy_hash: str
    changed_files: List[str]
    findings: List[EscalationFinding]
    repo_effects_before: FrozenSet[Effect]
    repo_effects_after: FrozenSet[Effect]
    pure_to_impure_count: int
    latency_ms: float
    base_ref: str = ""
    head_ref: str = ""
    tree_sha: str = ""

    @property
    def passed(self) -> bool:
        return self.verdict == "PASS"

    @property
    def blocking_findings(self) -> List[EscalationFinding]:
        return [f for f in self.findings if not f.allowed_by_policy]

    @property
    def net_new_repo_effects(self) -> FrozenSet[Effect]:
        return self.repo_effects_after - self.repo_effects_before

    def effect_delta_hash(self) -> str:
        canonical = {
            "verdict": self.verdict,
            "changed_files": sorted(self.changed_files),
            "net_new_repo_effects": sorted(e.value for e in self.net_new_repo_effects),
            "findings": [f.to_dict() for f in self.findings],
        }
        raw = json.dumps(canonical, sort_keys=True, separators=(",", ":")).encode("utf-8")
        return hashlib.sha256(raw).hexdigest()

    def to_dict(self) -> Dict[str, Any]:
        return {
            "verdict": self.verdict,
            "passed": self.passed,
            "policy_name": self.policy_name,
            "policy_hash": self.policy_hash,
            "effect_delta_hash": self.effect_delta_hash(),
            "base_ref": self.base_ref,
            "head_ref": self.head_ref,
            "tree_sha": self.tree_sha,
            "changed_files": list(self.changed_files),
            "repo_effects_before": sorted(e.value for e in self.repo_effects_before),
            "repo_effects_after": sorted(e.value for e in self.repo_effects_after),
            "net_new_repo_effects": sorted(e.value for e in self.net_new_repo_effects),
            "pure_to_impure_count": self.pure_to_impure_count,
            "blocking_count": len(self.blocking_findings),
            "latency_ms": round(self.latency_ms, 3),
            "findings": [f.to_dict() for f in self.findings],
        }
