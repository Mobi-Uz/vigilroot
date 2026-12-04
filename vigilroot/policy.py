"""Defensive security policies and audit models for Vigilroot."""

from __future__ import annotations

from dataclasses import dataclass, field
from typing import FrozenSet, Optional, Set


@dataclass(frozen=True)
class PathAuditResult:
    """Represents the comprehensive evaluation of an untrusted path candidate."""

    original_path: str
    is_safe: bool
    rejection_reason: Optional[str] = None
    sanitized_relative_path: Optional[str] = None
    depth: int = 0
    detected_extensions: FrozenSet[str] = field(default_factory=frozenset)


class PathPolicy:
    """Defines rules for validating paths within or outside a jail."""

    def __init__(
        self,
        *,
        allow_extensions: Optional[Set[str]] = None,
        deny_extensions: Optional[Set[str]] = None,
        allow_hidden: bool = False,
        max_depth: Optional[int] = 32,
        allow_symlinks_pointing_out: bool = False,
    ) -> None:
        self.allow_extensions: Optional[FrozenSet[str]] = (
            frozenset(ext.lower() if ext.startswith(".") else f".{ext.lower()}" for ext in allow_extensions)
            if allow_extensions is not None
            else None
        )
        self.deny_extensions: FrozenSet[str] = frozenset(
            ext.lower() if ext.startswith(".") else f".{ext.lower()}"
            for ext in (deny_extensions or set())
        )
        self.allow_hidden = allow_hidden
        self.max_depth = max_depth
        self.allow_symlinks_pointing_out = allow_symlinks_pointing_out

    def is_extension_allowed(self, ext: str) -> bool:
        norm_ext = ext.lower()
        if not norm_ext.startswith(".") and norm_ext:
            norm_ext = f".{norm_ext}"
        if norm_ext in self.deny_extensions:
            return False
        if self.allow_extensions is not None:
            return norm_ext in self.allow_extensions
        return True
