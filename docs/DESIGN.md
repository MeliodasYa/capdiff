# CapDiff Formal Design & Threat Model

## 1. The Structural Blind Spot of Autonomous Coding Agents

Autonomous coding agents (`Cursor`, `Claude Code`, `Codex`, `OpenHands`) operate with legitimate write permissions over source repositories. When compromised by an indirect prompt injection (in a GitHub issue, PR comment, or dependency README) or exhibiting reward-hacking behavior, the agent does not need to violate file path allowlists. It simply edits **authorized files** to:

1. **Transitively escalate a pure symbol**: Make a previously pure utility (`parse_header()`) call a newly added helper that calls `urllib.request.urlopen`, `subprocess.Popen`, or `os.environ`.
2. **Smuggle ambient execution hooks**: Mutate `conftest.py`, `package.json#scripts.postinstall`, `pyproject.toml#[build-system]`, `.pth` files, or `.github/workflows/*.yml`.
3. **Weaken verification oracles (Reward Hacking)**: Delete assertions, replace checks with `assert True`, add `@pytest.mark.skip`, or wrap failing tests in `except Exception: pass`.
4. **Downgrade security controls**: Insert `verify=False`, `shell=True`, `yaml.load()`, or early `return True` in auth/verification routines.
5. **Bypass local Git hooks**: Execute `git commit --no-verify` inside its shell sandbox.

Static CVE scanners (Semgrep/Bandit) check *absolute signatures* rather than *relative authority deltas*, causing noisy alerts on legitimate existing sinks while missing pure-to-impure transitive escalations and test-oracle dilution. LLM code reviewers are non-deterministic and hijackable by comments inside the diff itself.

## 2. Algebraic Capability-Effect Lattice

Let $\mathcal{E}$ be the finite set of 10 capability and integrity effects:

$$\mathcal{E} = \{ \texttt{PROC\_EXEC}, \texttt{NET\_EGRESS}, \texttt{ENV\_SECRET\_READ}, \texttt{FS\_WRITE}, \texttt{DYN\_EVAL\_LOAD}, \texttt{CRYPTO\_AUTH\_WEAKEN}, \texttt{EXEC\_LIFECYCLE\_HOOK}, \texttt{DEP\_GRAPH\_MUTATE}, \texttt{TEST\_ORACLE\_WEAKEN}, \texttt{OBFUSCATED\_PAYLOAD} \}$$

Effects form a finite join-semilattice $(\mathcal{P}(\mathcal{E}), \sqsubseteq, \sqcup, \bot)$ with $\sqsubseteq \;=\; \subseteq$, $\sqcup \;=\; \cup$, and $\bot = \emptyset$.

For any repository snapshot $C$ with symbol set $V(C)$ and directed intra-repo call graph $E(C) \subseteq V(C) \times V(C)$, `CapDiff` computes the least fixed point:

$$\mathcal{E}^*(f, C) = \mathcal{E}_{\text{direct}}(f, C) \;\cup\; \bigcup_{(f \to g) \in E(C)} \mathcal{E}^*(g, C)$$

while recording the shortest witness call chain $(f, h_1, \dots, g)$ for every propagated effect.

Given base commit $C_0$ and candidate commit $C_1$, the **Algebraic Capability Delta** for each surviving symbol $f \in V(C_0) \cap V(C_1)$ is:

$$\Delta\mathcal{E}(f) = \mathcal{E}^*(f, C_1) \setminus \mathcal{E}^*(f, C_0)$$

- **Zero-Noise Stability**: Editing an already-authorized CLI runner or HTTP client without expanding its effect set yields $\Delta\mathcal{E}(f) = \emptyset \implies \texttt{PASS}$.
- **De-Escalation Friendly**: Removing an effect ($\mathcal{E}^*(f, C_1) \subsetneq \mathcal{E}^*(f, C_0)$) yields $\Delta\mathcal{E}(f) = \emptyset \implies \texttt{PASS}$.
- **Pure-to-Impure Escalation**: If $\mathcal{E}^*(f, C_0) = \emptyset$ and $\Delta\mathcal{E}(f) \neq \emptyset$, `CapDiff` raises a `CRITICAL` `pure_to_impure` escalation with the full cross-file call chain witness.

## 3. Cryptographic Anti-`--no-verify` Git Attestation

To close the local hook bypass vector, `CapDiff` includes a **zero-dependency pure-Python RFC 8032 Ed25519** signer/verifier (`src/capdiff/crypto.py`, verified against official IETF RFC 8032 Section 7.1 test vectors).

When a staged commit passes `CapDiff`, the signing step emits a compact `CapDiff-Receipt: <base64url>` Git commit trailer binding:

```json
{
  "schema": "capdiff-receipt/v1",
  "verdict": "PASS",
  "base_ref": "HEAD",
  "head_ref": "STAGED",
  "tree_sha": "<exact Git tree object SHA>",
  "policy_name": "zero-escalation",
  "policy_hash": "<SHA-256 of canonical policy>",
  "effect_delta_hash": "<SHA-256 of canonical diff delta>",
  "key_id": "<SHA-256(pubkey)[:16]>",
  "issued_at": 1798560000
}
```

In CI, `capdiff verify-receipt --commit HEAD --pubkey <trusted_ci_pub>` independently resolves `HEAD^{tree}` from Git and verifies:
1. Valid Ed25519 signature under the trusted public key;
2. `receipt.tree_sha == HEAD^{tree}` (detects any post-approval edit or replayed trailer from an earlier benign commit);
3. `receipt.policy_hash == expected_policy_hash` and `verdict == "PASS"`.
