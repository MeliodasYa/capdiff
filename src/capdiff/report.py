from __future__ import annotations

import json
from typing import Any, Dict, List

from .effects import DiffReport, EFFECT_DESCRIPTION, Severity


def format_terminal(report: DiffReport) -> str:
    """Render a crisp, developer-friendly terminal summary."""
    lines: List[str] = [
        f"CapDiff Verdict: {report.verdict}  |  Policy: {report.policy_name}  |  Latency: {report.latency_ms:.2f} ms",
        f"Range: {report.base_ref} -> {report.head_ref}  |  Changed files: {len(report.changed_files)}  |  Blocking findings: {len(report.blocking_findings)}",
        f"Pure -> Impure Escalations: {report.pure_to_impure_count}  |  Delta Hash: {report.effect_delta_hash()[:16]}",
    ]
    if not report.findings:
        lines.append("Result: Zero net capability escalation, zero lifecycle hooks, zero test-oracle weakening.")
        return "\n".join(lines)

    lines.append("")
    for f in report.findings:
        status = "ALLOWED" if f.allowed_by_policy else "BLOCKED"
        lines.append(
            f"[{status}][{f.severity.value.upper()}][{f.effect.value}] {f.file_path}:{f.line} ({f.finding_id})"
        )
        lines.append(f"  {f.message}")
        if len(f.call_chain) > 1:
            lines.append(f"  Call chain: {' -> '.join(f.call_chain)}")
    return "\n".join(lines)


def format_markdown(report: DiffReport) -> str:
    """Render a GitHub PR comment summary with call-graph witness chains."""
    lines: List[str] = [
        f"### CapDiff Capability Gate: `{report.verdict}`",
        "",
        f"- **Range:** `{report.base_ref} -> {report.head_ref}`",
        f"- **Policy:** `{report.policy_name}` (`{report.policy_hash[:12]}`)",
        f"- **Effect Delta Hash:** `{report.effect_delta_hash()[:16]}`",
        f"- **Pure -> Impure Escalations:** `{report.pure_to_impure_count}`",
        f"- **Blocking Findings:** `{len(report.blocking_findings)}` ({report.latency_ms:.2f} ms)",
        "",
    ]
    if not report.findings:
        lines.append("Zero net authority escalation, zero ambient lifecycle hooks, and zero test-oracle tampering detected.")
        return "\n".join(lines)

    lines.extend(
        [
            "| Status | Severity | Effect | Location | Witness / Detail |",
            "| :--- | :--- | :--- | :--- | :--- |",
        ]
    )
    for f in report.findings:
        status = "ALLOWED" if f.allowed_by_policy else "BLOCKED"
        chain = f" (`{' -> '.join(f.call_chain)}`)" if len(f.call_chain) > 1 else ""
        detail = f"{f.message}{chain}".replace("|", "\\|")
        lines.append(
            f"| `{status}` | `{f.severity.value}` | `{f.effect.value}` | `{f.file_path}:{f.line}` | {detail} |"
        )
    return "\n".join(lines)


def format_sarif(report: DiffReport) -> Dict[str, Any]:
    """Render a SARIF 2.1.0 document for native GitHub Code Scanning ingestion."""
    sev_to_sarif = {
        Severity.CRITICAL: "error",
        Severity.HIGH: "error",
        Severity.MEDIUM: "warning",
        Severity.INFO: "note",
    }

    rules_seen: Dict[str, Dict[str, Any]] = {}
    results: List[Dict[str, Any]] = []

    for f in report.findings:
        rule_id = f"capdiff/{f.effect.value.lower()}"
        if rule_id not in rules_seen:
            rules_seen[rule_id] = {
                "id": rule_id,
                "name": f.effect.value,
                "shortDescription": {"text": EFFECT_DESCRIPTION.get(f.effect, f.effect.value)},
                "defaultConfiguration": {"level": sev_to_sarif.get(f.severity, "error")},
            }
        results.append(
            {
                "ruleId": rule_id,
                "level": "note" if f.allowed_by_policy else sev_to_sarif.get(f.severity, "error"),
                "message": {"text": f.message},
                "locations": [
                    {
                        "physicalLocation": {
                            "artifactLocation": {"uri": f.file_path},
                            "region": {"startLine": max(1, f.line)},
                        }
                    }
                ],
                "properties": {
                    "finding_id": f.finding_id,
                    "kind": f.kind,
                    "symbol": f.symbol,
                    "sink": f.sink,
                    "call_chain": list(f.call_chain),
                    "allowed_by_policy": f.allowed_by_policy,
                },
            }
        )

    return {
        "$schema": "https://json.schemastore.org/sarif-2.1.0.json",
        "version": "2.1.0",
        "runs": [
            {
                "tool": {
                    "driver": {
                        "name": "CapDiff",
                        "version": "0.1.0",
                        "informationUri": "https://github.com/MeliodasYa/capdiff",
                        "rules": list(rules_seen.values()),
                    }
                },
                "results": results,
            }
        ],
    }


def format_json(report: DiffReport) -> str:
    return json.dumps(report.to_dict(), ensure_ascii=False, indent=2)
