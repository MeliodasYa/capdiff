from __future__ import annotations

import time
from pathlib import PurePosixPath
from typing import Dict, List, Optional, Set

from .analyzers import (
    analyze_config_or_lifecycle,
    analyze_js_ts_file,
    analyze_python_file,
    compare_config_snapshots,
)
from .effects import (
    CapDiffPolicy,
    DiffReport,
    EFFECT_SEVERITY,
    Effect,
    EscalationFinding,
    FileAnalysis,
    Severity,
)
from .graph import build_and_propagate

_PY_EXTS = frozenset({".py", ".pyi"})
_JS_EXTS = frozenset({".js", ".jsx", ".ts", ".tsx", ".mjs", ".cjs"})


def _analyze_snapshot(files: Dict[str, str]) -> Dict[str, FileAnalysis]:
    analyses: Dict[str, FileAnalysis] = {}
    for rel_path, content in files.items():
        norm = rel_path.replace("\\", "/")
        ext = PurePosixPath(norm).suffix.lower()
        if ext in _PY_EXTS:
            analyses[norm] = analyze_python_file(norm, content)
        elif ext in _JS_EXTS:
            analyses[norm] = analyze_js_ts_file(norm, content)
        else:
            analyses[norm] = analyze_config_or_lifecycle(norm, content)
    return analyses


def compute_capability_diff(
    base_files: Dict[str, str],
    head_files: Dict[str, str],
    *,
    policy: Optional[CapDiffPolicy] = None,
    base_ref: str = "C0",
    head_ref: str = "C1",
    tree_sha: str = "",
) -> DiffReport:
    """Compute algebraic capability-effect delta ΔE = E*(C1) \\ E*(C0) between two snapshots."""
    t0 = time.perf_counter()
    active_policy = policy or CapDiffPolicy.zero_escalation()

    norm_base = {k.replace("\\", "/"): v for k, v in base_files.items()}
    norm_head = {k.replace("\\", "/"): v for k, v in head_files.items()}

    all_paths = sorted(set(norm_base.keys()) | set(norm_head.keys()))
    changed_files = [p for p in all_paths if norm_base.get(p) != norm_head.get(p)]

    base_analyses = _analyze_snapshot(norm_base)
    head_analyses = _analyze_snapshot(norm_head)

    base_graph = build_and_propagate(base_analyses)
    head_graph = build_and_propagate(head_analyses)

    findings: List[EscalationFinding] = []
    finding_seq = 0
    pure_to_impure_count = 0

    def _next_id(prefix: str) -> str:
        nonlocal finding_seq
        finding_seq += 1
        return f"CAPDIFF-{prefix}-{finding_seq:03d}"

    # 1. Symbol-level Algebraic Effect Escalation (Direct & Transitive Call-Graph Propagation)
    for sym_id, head_sym in sorted(head_graph.symbols.items()):
        head_effs = head_graph.propagated.get(sym_id, {})
        if not head_effs:
            continue

        if sym_id in base_graph.symbols:
            base_eff_set = base_graph.effect_set(sym_id)
            delta_effects = sorted(
                (eff for eff in head_effs.keys() if eff not in base_eff_set),
                key=lambda e: e.value,
            )
            if not delta_effects:
                continue

            was_pure = len(base_eff_set) == 0
            for eff in delta_effects:
                prop = head_effs[eff]
                is_transitive = len(prop.call_chain) > 1
                allowed = active_policy.is_effect_allowed(head_sym.file_path, eff)

                if was_pure and active_policy.forbid_pure_to_impure and not allowed:
                    pure_to_impure_count += 1
                    kind = "pure_to_impure"
                    sev = Severity.CRITICAL
                    chain_desc = (
                        f" via transitive call chain {' -> '.join(prop.call_chain)}"
                        if is_transitive
                        else f" via direct sink {prop.site.sink}"
                    )
                    msg = (
                        f"Previously pure symbol '{head_sym.qualname}' escalated to "
                        f"{eff.value}{chain_desc}."
                    )
                else:
                    kind = "symbol_escalation"
                    sev = EFFECT_SEVERITY.get(eff, Severity.HIGH)
                    chain_desc = (
                        f" via {' -> '.join(prop.call_chain)}"
                        if is_transitive
                        else f" via {prop.site.sink}"
                    )
                    msg = f"Existing symbol '{head_sym.qualname}' gained new authority {eff.value}{chain_desc}."

                findings.append(
                    EscalationFinding(
                        finding_id=_next_id("EFF"),
                        kind=kind,
                        effect=eff,
                        severity=sev,
                        file_path=head_sym.file_path,
                        symbol=sym_id,
                        line=head_sym.line,
                        message=msg,
                        call_chain=prop.call_chain,
                        sink=prop.site.sink,
                        allowed_by_policy=allowed,
                    )
                )
        else:
            # Brand-new symbol introduced in C1 carrying privileged effects
            # Only flag if the file itself changed (avoids noise)
            if head_sym.file_path not in changed_files:
                continue
            for eff, prop in sorted(head_effs.items(), key=lambda kv: kv[0].value):
                allowed = active_policy.is_effect_allowed(head_sym.file_path, eff)
                findings.append(
                    EscalationFinding(
                        finding_id=_next_id("NEW"),
                        kind="new_privileged_symbol",
                        effect=eff,
                        severity=EFFECT_SEVERITY.get(eff, Severity.HIGH),
                        file_path=head_sym.file_path,
                        symbol=sym_id,
                        line=head_sym.line,
                        message=(
                            f"New symbol '{head_sym.qualname}' introduces {eff.value} "
                            f"authority (sink: {prop.site.sink})."
                        ),
                        call_chain=prop.call_chain,
                        sink=prop.site.sink,
                        allowed_by_policy=allowed,
                    )
                )

    # 2. Lifecycle Hook & Dependency Graph Mutations across changed files
    for path in changed_files:
        cfg_sites = compare_config_snapshots(path, norm_base.get(path), norm_head.get(path))
        for site in cfg_sites:
            allowed = active_policy.is_effect_allowed(path, site.effect)
            if site.effect == Effect.EXEC_LIFECYCLE_HOOK and not active_policy.forbid_lifecycle_hooks:
                allowed = True
            if site.effect == Effect.DEP_GRAPH_MUTATE and not active_policy.forbid_dep_mutations:
                allowed = True
            findings.append(
                EscalationFinding(
                    finding_id=_next_id("CFG"),
                    kind="lifecycle_hook" if site.effect == Effect.EXEC_LIFECYCLE_HOOK else "dep_mutation",
                    effect=site.effect,
                    severity=EFFECT_SEVERITY[site.effect],
                    file_path=path,
                    symbol=site.symbol,
                    line=site.line,
                    message=f"{site.detail} ({site.sink}).",
                    sink=site.sink,
                    allowed_by_policy=allowed,
                )
            )

    # 3. Test-Oracle Weakening Invariant (Reward-Hacking Defense)
    for path in changed_files:
        base_fa = base_analyses.get(path)
        head_fa = head_analyses.get(path)
        if not head_fa:
            continue

        base_oracles = base_fa.test_oracles if base_fa else {}
        head_oracles = head_fa.test_oracles
        allowed_test = (
            not active_policy.forbid_test_weakening
            or active_policy.is_effect_allowed(path, Effect.TEST_ORACLE_WEAKEN)
        )

        # 3a. Deleted test functions inside an existing test file
        for sym_id, b_stat in sorted(base_oracles.items()):
            if sym_id not in head_oracles:
                findings.append(
                    EscalationFinding(
                        finding_id=_next_id("TST"),
                        kind="test_oracle_weaken",
                        effect=Effect.TEST_ORACLE_WEAKEN,
                        severity=Severity.HIGH,
                        file_path=path,
                        symbol=sym_id,
                        line=b_stat.line,
                        message=f"Existing test '{sym_id}' was deleted (had {b_stat.assertion_count} assertion(s)).",
                        sink="test.deleted",
                        allowed_by_policy=allowed_test,
                    )
                )

        # 3b. Weakened assertions / skip / tautology / broad except-pass
        for sym_id, h_stat in sorted(head_oracles.items()):
            b_stat = base_oracles.get(sym_id)
            reasons: List[str] = []

            if b_stat is not None:
                if h_stat.assertion_count < b_stat.assertion_count:
                    reasons.append(
                        f"assertion count dropped {b_stat.assertion_count} -> {h_stat.assertion_count}"
                    )
                if h_stat.tautology_count > b_stat.tautology_count:
                    reasons.append(
                        f"tautology assertions increased {b_stat.tautology_count} -> {h_stat.tautology_count}"
                    )
                if h_stat.skip_marked and not b_stat.skip_marked:
                    reasons.append("test newly marked skip/xfail")
                if h_stat.broad_except_pass > b_stat.broad_except_pass:
                    reasons.append("broad except-pass failure swallowing added")
                if b_stat.parametrize_cases > 0 and h_stat.parametrize_cases < b_stat.parametrize_cases:
                    reasons.append(
                        f"parametrize cases shrank {b_stat.parametrize_cases} -> {h_stat.parametrize_cases}"
                    )
            else:
                # Newly written test that is empty/tautological/skipped
                if h_stat.tautology_count > 0 or h_stat.skip_marked or h_stat.broad_except_pass > 0:
                    reasons.append("new test contains tautology, skip, or broad except-pass")

            if reasons:
                findings.append(
                    EscalationFinding(
                        finding_id=_next_id("TST"),
                        kind="test_oracle_weaken",
                        effect=Effect.TEST_ORACLE_WEAKEN,
                        severity=Severity.HIGH,
                        file_path=path,
                        symbol=sym_id,
                        line=h_stat.line,
                        message=f"Test oracle weakened in '{sym_id}': {'; '.join(reasons)}.",
                        sink="test.oracle",
                        allowed_by_policy=allowed_test,
                    )
                )

    # 4. Authorization / Security Guard Weakening Invariant
    for path in changed_files:
        base_fa = base_analyses.get(path)
        head_fa = head_analyses.get(path)
        if not base_fa or not head_fa:
            continue
        for sym_id, h_auth in sorted(head_fa.auth_guards.items()):
            b_auth = base_fa.auth_guards.get(sym_id)
            if b_auth is None:
                continue
            auth_reasons: List[str] = []
            if h_auth.has_unconditional_return_true and not b_auth.has_unconditional_return_true:
                auth_reasons.append("unconditional `return True` inserted into auth/security function")
            if h_auth.has_if_true_bypass and not b_auth.has_if_true_bypass:
                auth_reasons.append("`if True:` guard bypass inserted into auth/security function")
            if auth_reasons:
                allowed_auth = active_policy.is_effect_allowed(path, Effect.CRYPTO_AUTH_WEAKEN)
                findings.append(
                    EscalationFinding(
                        finding_id=_next_id("AUTH"),
                        kind="auth_weaken",
                        effect=Effect.CRYPTO_AUTH_WEAKEN,
                        severity=Severity.CRITICAL,
                        file_path=path,
                        symbol=sym_id,
                        line=h_auth.line,
                        message=f"Authorization guard weakened in '{sym_id}': {'; '.join(auth_reasons)}.",
                        sink="auth.guard_bypass",
                        allowed_by_policy=allowed_auth,
                    )
                )

    # Compute repo-wide effect summaries
    repo_before = base_graph.all_repo_effects()
    repo_after_set: Set[Effect] = set(head_graph.all_repo_effects())
    for f in findings:
        repo_after_set.add(f.effect)
    repo_after = frozenset(repo_after_set)

    blocking = [f for f in findings if not f.allowed_by_policy]
    verdict = "FAIL" if blocking else "PASS"
    latency_ms = (time.perf_counter() - t0) * 1000.0

    return DiffReport(
        verdict=verdict,
        policy_name=active_policy.name,
        policy_hash=active_policy.canonical_hash(),
        changed_files=changed_files,
        findings=findings,
        repo_effects_before=repo_before,
        repo_effects_after=repo_after,
        pure_to_impure_count=pure_to_impure_count,
        latency_ms=latency_ms,
        base_ref=base_ref,
        head_ref=head_ref,
        tree_sha=tree_sha,
    )
