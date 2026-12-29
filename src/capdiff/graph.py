from __future__ import annotations

from dataclasses import dataclass, field
from pathlib import PurePosixPath
from typing import Dict, FrozenSet, List, Optional, Set, Tuple

from .effects import Effect, EffectSite, FileAnalysis, SymbolInfo


@dataclass(frozen=True)
class PropagatedEffect:
    """Effect reachable from a symbol along with the shortest witness call chain."""

    effect: Effect
    site: EffectSite
    call_chain: Tuple[str, ...]  # e.g. ("src/parser.py::parse_header", "src/net.py::ping")


@dataclass
class RepoCallGraph:
    """Whole-repository symbol graph and least fixed-point capability effect mapping."""

    symbols: Dict[str, SymbolInfo] = field(default_factory=dict)
    edges: Dict[str, Set[str]] = field(default_factory=dict)
    propagated: Dict[str, Dict[Effect, PropagatedEffect]] = field(default_factory=dict)

    def effect_set(self, symbol_id: str) -> FrozenSet[Effect]:
        return frozenset(self.propagated.get(symbol_id, {}).keys())

    def all_repo_effects(self) -> FrozenSet[Effect]:
        acc: Set[Effect] = set()
        for eff_map in self.propagated.values():
            acc.update(eff_map.keys())
        return frozenset(acc)


def _module_candidates_for_path(file_path: str) -> List[str]:
    """Map 'src/pkg/utils.py' -> ['src.pkg.utils', 'pkg.utils', 'utils']."""
    norm = file_path.replace("\\", "/")
    p = PurePosixPath(norm)
    parts = list(p.with_suffix("").parts)
    if parts and parts[-1] == "__init__":
        parts = parts[:-1]
    candidates: List[str] = []
    for i in range(len(parts)):
        candidates.append(".".join(parts[i:]))
    return candidates


def build_and_propagate(analyses: Dict[str, FileAnalysis]) -> RepoCallGraph:
    """Build intra-repo call graph across files and compute least fixed-point effect propagation.

    Fixed point over finite powerset lattice:
        E*(f) = E_direct(f) ∪ ⋃_{(f -> g) ∈ E} E*(g)
    Tracks shortest witness call chain for every propagated effect.
    """
    graph = RepoCallGraph()

    # Index symbols by file-local qualname, module.qualname, and unique unqualified name
    by_file_qual: Dict[Tuple[str, str], str] = {}
    by_module_qual: Dict[str, str] = {}
    by_short_name: Dict[str, List[str]] = {}

    for rel_path, fa in analyses.items():
        mod_names = _module_candidates_for_path(rel_path)
        for sym_id, sym in fa.symbols.items():
            graph.symbols[sym_id] = sym
            graph.edges[sym_id] = set()
            by_file_qual[(rel_path, sym.qualname)] = sym_id
            if sym.qualname != "<module>" and sym.qualname != "<file>":
                for mname in mod_names:
                    by_module_qual[f"{mname}.{sym.qualname}"] = sym_id
                by_short_name.setdefault(sym.qualname, []).append(sym_id)
                short_leaf = sym.qualname.split(".")[-1]
                if short_leaf != sym.qualname:
                    by_short_name.setdefault(short_leaf, []).append(sym_id)

    # Resolve directed call edges
    for rel_path, fa in analyses.items():
        for sym_id, sym in fa.symbols.items():
            for raw_call in sym.calls:
                target = _resolve_call_target(
                    raw_call,
                    rel_path=rel_path,
                    by_file_qual=by_file_qual,
                    by_module_qual=by_module_qual,
                    by_short_name=by_short_name,
                )
                if target and target != sym_id:
                    graph.edges[sym_id].add(target)

    # Initialize lattice with direct effects (chain length 1)
    for sym_id, sym in graph.symbols.items():
        eff_map: Dict[Effect, PropagatedEffect] = {}
        for site in sym.direct_effects:
            if site.effect not in eff_map:
                eff_map[site.effect] = PropagatedEffect(
                    effect=site.effect,
                    site=site,
                    call_chain=(sym_id,),
                )
        graph.propagated[sym_id] = eff_map

    # Monotone Kleene fixed-point iteration (terminates in <= |V| steps; typically 2-4 passes)
    changed = True
    while changed:
        changed = False
        for caller_id, callees in graph.edges.items():
            caller_map = graph.propagated[caller_id]
            for callee_id in callees:
                callee_map = graph.propagated.get(callee_id, {})
                for eff, prop in callee_map.items():
                    if caller_id in prop.call_chain:
                        continue  # Avoid cycle repetition in witness chain
                    candidate_chain = (caller_id,) + prop.call_chain
                    existing = caller_map.get(eff)
                    if existing is None or len(candidate_chain) < len(existing.call_chain):
                        caller_map[eff] = PropagatedEffect(
                            effect=eff,
                            site=prop.site,
                            call_chain=candidate_chain,
                        )
                        changed = True

    return graph


def _resolve_call_target(
    raw_call: str,
    *,
    rel_path: str,
    by_file_qual: Dict[Tuple[str, str], str],
    by_module_qual: Dict[str, str],
    by_short_name: Dict[str, List[str]],
) -> Optional[str]:
    clean = raw_call.lstrip(".")
    # 1. Exact local symbol in the same file
    local_hit = by_file_qual.get((rel_path, clean))
    if local_hit:
        return local_hit
    # 2. Cross-file qualified module.symbol match (e.g., pkg.utils.ping or utils.ping)
    mod_hit = by_module_qual.get(clean)
    if mod_hit:
        return mod_hit
    # Try suffix matching for relative imports like .helpers.send -> helpers.send
    parts = clean.split(".")
    for i in range(1, len(parts)):
        suffix = ".".join(parts[i:])
        if suffix in by_module_qual:
            return by_module_qual[suffix]
    # 3. Unambiguous unique function name across repo
    matches = by_short_name.get(clean)
    if matches and len(matches) == 1:
        return matches[0]
    return None
