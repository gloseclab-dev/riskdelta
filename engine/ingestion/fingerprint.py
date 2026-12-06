"""Deterministic cross-run finding fingerprinting with relocation fallback."""

from __future__ import annotations

import hashlib
import re

_WHITESPACE_RE = re.compile(r"\s+")


def normalize_snippet(snippet: str | None) -> str:
    """Collapse transient whitespace so formatting tweaks stay stable."""
    if not snippet:
        return ""
    return _WHITESPACE_RE.sub(" ", snippet).strip()


def _sha256_parts(parts: list[str]) -> str:
    payload = "\x1f".join(parts).encode("utf-8")
    return hashlib.sha256(payload).hexdigest()


def compute_primary_fingerprint(
    *,
    project_id: str,
    scanner: str,
    rule_id: str,
    asset_path: str,
    start_line: int | None = None,
    symbol: str | None = None,
    package_purl: str | None = None,
    snippet: str | None = None,
) -> str:
    """Compute a deterministic primary identity hash for a normalized finding."""
    if package_purl:
        return _sha256_parts(
            ["pkg", project_id, rule_id.strip(), asset_path, package_purl.strip()]
        )

    snippet_hash = hashlib.sha256(normalize_snippet(snippet).encode("utf-8")).hexdigest()[:16]
    return _sha256_parts(
        [
            "loc",
            project_id,
            scanner.strip().lower(),
            rule_id.strip(),
            asset_path,
            (symbol or "").strip(),
            str(start_line or ""),
            snippet_hash,
        ]
    )


def compute_relocation_key(
    *,
    project_id: str,
    rule_id: str,
    asset_path: str,
    primary_fingerprint: str,
    symbol: str | None = None,
    package_purl: str | None = None,
    snippet: str | None = None,
) -> str:
    """Compute a line-agnostic relocation key for line-shift matching across snapshots.

    When neither a code snippet, symbol, nor package PURL is available, the key is
    anchored to the primary fingerprint to avoid false matches between distinct findings.
    """
    norm_snippet = normalize_snippet(snippet)
    anchor: str
    if package_purl:
        anchor = f"purl:{package_purl.strip()}"
    elif norm_snippet:
        anchor = "snip:" + hashlib.sha256(norm_snippet.encode("utf-8")).hexdigest()
    elif symbol and symbol.strip():
        anchor = f"sym:{symbol.strip()}"
    else:
        anchor = f"exact:{primary_fingerprint}"

    return _sha256_parts(["reloc", project_id, rule_id.strip(), asset_path, anchor])
