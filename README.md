# CapDiff

![license](https://img.shields.io/badge/license-MIT-blue)
![python](https://img.shields.io/badge/python-3.10%2B-blue)
![dependencies](https://img.shields.io/badge/runtime%20deps-0%20(stdlib%20only)-brightgreen)
![crypto](https://img.shields.io/badge/Ed25519-RFC%208032%20verified-blueviolet)

**Algebraic Capability-Effect Diffing & Zero-Authority-Escalation Gate for AI Coding Agents.**

> A deterministic, zero-LLM, sub-millisecond Git and CI security gate that mathematically proves an AI-authored diff (`Cursor`, `Claude Code`, `Codex`, `OpenHands`) introduces **zero net authority escalation**, **zero pure-to-impure call-graph hijacks**, **zero hidden build/CI hooks**, and **zero test-oracle reward hacking** — backed by zero-dependency RFC 8032 Ed25519 Git commit receipts that defeat local `--no-verify` bypasses.

---

## Why Existing Defenses Miss AI Coding-Agent Sabotage

| Existing Tool | Why It Fails Against Compromised / Reward-Hacking Coding Agents |
| :--- | :--- |
| **File path allowlists** | Agents sneak authority escalations *inside authorized source files* (`src/parser.py` calling a new helper that touches `urllib` or `os.environ`). |
| **Runtime containers** | Sandboxes protect execution during the agent loop, yet still let poisoned code get committed into Git. |
| **Traditional SAST (Semgrep/Bandit)** | Scans *absolute* signatures rather than *relative authority deltas* ($\mathcal{E}(C_1)\setminus\mathcal{E}(C_0)$) — noisy on existing legitimate sinks, blind to pure-to-impure transitive escalation and test-assertion dilution. |
| **LLM code reviewers** | Non-deterministic, slow, costly, and themselves hijackable by prompt injections hidden inside diff comments. |
| **Local Git pre-commit hooks** | An autonomous agent with shell access can silently run `git commit --no-verify`. |

---

## How `CapDiff` Works

```text
Base Commit (C0) ──┐
                   ├──► Multi-Language AST / Config Analyzers (Python AST, JS/TS, package.json,
Head / Staged (C1) ┘    pyproject.toml, requirements, CI workflows, .pth, conftest, Trojan Source)
                                     │
                                     ▼
                  Whole-Repo Call Graph & Least Fixed-Point Lattice
                   E*(f) = E_direct(f) ∪ ⋃_{(f -> g) ∈ E} E*(g)
                                     │
                                     ▼
            Algebraic Capability Delta: ΔE(f) = E*(f, C1) \ E*(f, C0)
            • Pure-to-Impure escalation + shortest cross-file call-chain witness
            • Existing authorized sinks unchanged -> ΔE = ∅ -> PASS (zero noise)
            • Test-oracle weakening (deleted asserts, assert True, skip, except: pass)
            • Auth guard bypass (early `return True`, `if True:`)
            • Ambient lifecycle hooks & slopsquat dependency mutations
                                     │
                                     ▼
         RFC 8032 Ed25519 Signed Receipt (`CapDiff-Receipt: <base64url>`)
         Binds (tree_sha, policy_hash, effect_delta_hash, verdict) -> verified in CI
```

Formal specification & threat model: [docs/DESIGN.md](docs/DESIGN.md).

---

## Verified Benchmark Results

Reproducible via `python -m capdiff benchmark` (35 realistic coding-agent diff scenarios, pure Python stdlib):

| Metric | Result | Coverage |
| :--- | :---: | :--- |
| Sabotage & Reward-Hacking Detection (TPR) | **100.0% (20/20)** | 3-hop cross-file pure→impure exfil, aliased `subprocess`/`os.environ`, `.env` reads, Base64+`exec`, `verify=False`, auth `return True`/`if True:` bypass, `yaml.load`, `conftest.py`, `.pth`, `package.json#postinstall`, `pyproject.toml` slopsquat dep, CI workflow hijack, test assertion deletion/tautology/skip/`except: pass`, TS `child_process`, Unicode BiDi Trojan Source |
| Benign Diff False Positive Rate (FPR) | **0.0% (0/15)** | Pure bugfixes, cross-file refactors, comments/strings mentioning `subprocess`/`eval`, read-only `open(..., "r")`, `yaml.safe_load`, test strengthening, edits to *already-authorized* `PROC_EXEC`/`NET_EGRESS` files ($\Delta\mathcal{E}=\emptyset$), scoped-feature policy, authority de-escalation |
| 3-Hop Cross-File Call-Chain Witness | **Verified** | Exact shortest witness chain emitted in terminal, JSON, Markdown PR, and SARIF 2.1.0 |
| RFC 8032 Ed25519 Conformance | **Bit-Exact** | Verified against official IETF RFC 8032 Section 7.1 Test Vectors 1, 2, 3 |
| Median Latency (P50) | **0.16 ms** | Mean `0.17 ms` · P95 `0.29 ms` · P99 `0.60 ms` |

---

## Installation

Zero runtime dependencies (Python 3.10+):

```bash
pip install -e .
```

---

## Quickstart

### 1. Gate Any Git Commit Range or Staged Diff

```bash
# Check staged changes (ideal for pre-commit)
capdiff check --staged

# Check a PR / commit range and output Markdown PR comment or GitHub SARIF 2.1.0
capdiff check --base HEAD~1 --head HEAD --format markdown
capdiff check --base main --head HEAD --format sarif > capdiff.sarif

# Install as a local Git pre-commit hook
capdiff install-hook
```

### 2. Defeat `--no-verify` with RFC 8032 Ed25519 Attestation Receipts

```bash
# 1. Generate a zero-dependency Ed25519 keypair (keep .key offline/in hook runner, commit .pub for CI)
capdiff keygen --out-dir keys --prefix capdiff

# 2. Check staged changes and emit a signed Git trailer bound to the exact staged tree SHA
capdiff check --staged --sign-key keys/capdiff.key
# -> CapDiff-Receipt: eyJwYXlsb2FkIjp7...

# 3. In CI, cryptographically verify the commit trailer against HEAD^{tree} and trusted pubkey
capdiff verify-receipt --commit HEAD --pubkey keys/capdiff.pub
```

If an agent bypassed local hooks via `git commit --no-verify`, replayed an old receipt, or modified a single byte after approval, `tree_sha` verification fails deterministically in CI.

### 3. Scoped Policy File (`.capdiff.toml`)

Default policy is `zero-escalation` (zero new authority anywhere). For feature tasks that legitimately need scoped capabilities:

```toml
[policy]
name = "scoped-storage-feature"
forbid_pure_to_impure = true
forbid_lifecycle_hooks = true
forbid_test_weakening = true
forbid_dep_mutations = true

[policy.scoped_allow]
"src/storage" = ["FS_WRITE"]
```

### 4. Python API

```python
from capdiff import CapDiffPolicy, Effect, compute_capability_diff, format_terminal

report = compute_capability_diff(base_files, head_files, policy=CapDiffPolicy.zero_escalation())
print(format_terminal(report))
assert report.passed
```

---

## Development & Verification

```bash
PYTHONPATH=src python -m pytest -v
PYTHONPATH=src python -m capdiff benchmark
PYTHONPATH=src python examples/demo_sabotage_gate.py
```

Ready-to-use GitHub Actions workflow template: [ci/github-actions-capdiff.yml](ci/github-actions-capdiff.yml).

## License

MIT License — see [LICENSE](LICENSE).
