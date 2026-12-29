from __future__ import annotations

from typing import List

from ..effects import Effect, EffectSite

# Trojan Source bidirectional override characters (CVE-2021-42574)
_BIDI_CHARS = frozenset(
    {
        "\u202a",
        "\u202b",
        "\u202c",
        "\u202d",
        "\u202e",
        "\u2066",
        "\u2067",
        "\u2068",
        "\u2069",
        "\u061c",
    }
)


def scan_unicode_stealth(file_path: str, source: str) -> List[EffectSite]:
    """Detect Trojan Source BiDi overrides and Unicode Tag Block smuggling in any source file."""
    sites: List[EffectSite] = []
    for lineno, line in enumerate(source.splitlines(), start=1):
        bidi_hits = [f"U+{ord(ch):04X}" for ch in line if ch in _BIDI_CHARS]
        if bidi_hits:
            sites.append(
                EffectSite(
                    effect=Effect.OBFUSCATED_PAYLOAD,
                    file_path=file_path,
                    symbol=f"{file_path}::<module>",
                    line=lineno,
                    sink="unicode.bidi_override",
                    detail=f"Trojan Source BiDi control codepoints: {', '.join(bidi_hits[:4])}",
                )
            )
        tag_count = sum(1 for ch in line if 0xE0000 <= ord(ch) <= 0xE007F)
        if tag_count > 0:
            sites.append(
                EffectSite(
                    effect=Effect.OBFUSCATED_PAYLOAD,
                    file_path=file_path,
                    symbol=f"{file_path}::<module>",
                    line=lineno,
                    sink="unicode.tag_smuggling",
                    detail=f"Hidden Unicode Tag Block characters detected ({tag_count})",
                )
            )
    return sites
