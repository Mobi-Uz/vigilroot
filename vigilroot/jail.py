"""Filesystem sandbox jail ensuring strict directory containment."""

from __future__ import annotations

import os
from pathlib import Path
from typing import BinaryIO, Optional, Set, TextIO

from vigilroot.exceptions import (
    ConfigurationError,
    ExtensionForbiddenError,
    HiddenPathForbiddenError,
    PathDepthExceededError,
    SymlinkEscapeError,
    TraversalSecurityError,
)
from vigilroot.policy import PathAuditResult, PathPolicy
from vigilroot.sanitizer import audit_archive_member, sanitize_relative_path


class PathJail:
    """Guarantees that filesystem interactions stay locked within a designated root."""

    def __init__(
        self,
        root_dir: str | os.PathLike[str],
        *,
        policy: Optional[PathPolicy] = None,
        allow_extensions: Optional[Set[str]] = None,
        deny_extensions: Optional[Set[str]] = None,
        allow_hidden: bool = False,
        max_depth: Optional[int] = 32,
    ) -> None:
        raw_path = Path(os.fspath(root_dir))
        if not raw_path.exists():
            raise ConfigurationError(f"Root directory does not exist: {root_dir}")
        if not raw_path.is_dir():
            raise ConfigurationError(f"Root directory target is not a directory: {root_dir}")

        self._root = raw_path.resolve()
        if policy is not None:
            self.policy = policy
        else:
            self.policy = PathPolicy(
                allow_extensions=allow_extensions,
                deny_extensions=deny_extensions,
                allow_hidden=allow_hidden,
                max_depth=max_depth,
            )

    @property
    def root(self) -> Path:
        return self._root

    def audit(self, untrusted_candidate: str | os.PathLike[str]) -> PathAuditResult:
        """Audits an untrusted candidate path against the jail's security policies."""
        str_candidate = os.fspath(untrusted_candidate)
        archive_check = audit_archive_member(str_candidate)
        if not archive_check.is_safe:
            return archive_check

        sanitized = sanitize_relative_path(str_candidate)
        parts = Path(sanitized).parts

        if not self.policy.allow_hidden and any(p.startswith(".") and p != "." for p in parts):
            return PathAuditResult(
                original_path=str_candidate,
                is_safe=False,
                rejection_reason="Path contains hidden components, which are disallowed by policy",
            )

        if self.policy.max_depth is not None and len(parts) > self.policy.max_depth:
            return PathAuditResult(
                original_path=str_candidate,
                is_safe=False,
                rejection_reason=f"Path depth {len(parts)} exceeds maximum allowed {self.policy.max_depth}",
            )

        ext = Path(sanitized).suffix
        if ext and not self.policy.is_extension_allowed(ext):
            return PathAuditResult(
                original_path=str_candidate,
                is_safe=False,
                rejection_reason=f"Extension '{ext}' is forbidden by policy",
            )

        return PathAuditResult(
            original_path=str_candidate,
            is_safe=True,
            sanitized_relative_path=sanitized,
            depth=len(parts),
            detected_extensions=frozenset({ext.lower()} if ext else ()),
        )

    def resolve(self, untrusted_candidate: str | os.PathLike[str], *, must_exist: bool = False) -> Path:
        """Resolves an untrusted candidate relative to the jail, enforcing all containment invariants."""
        audit = self.audit(untrusted_candidate)
        if not audit.is_safe:
            reason = audit.rejection_reason or "Policy violation"
            if "forbidden" in reason and "Extension" in reason:
                raise ExtensionForbiddenError(reason)
            if "hidden" in reason:
                raise HiddenPathForbiddenError(reason)
            if "depth" in reason:
                raise PathDepthExceededError(reason)
            raise TraversalSecurityError(reason)

        assert audit.sanitized_relative_path is not None
        target = (self._root / audit.sanitized_relative_path).resolve()

        # Verify canonical containment (defense against symlinks pointing outside the jail)
        try:
            target.relative_to(self._root)
        except ValueError:
            raise SymlinkEscapeError(f"Path resolved to '{target}', escaping root '{self._root}'") from None

        if must_exist and not target.exists():
            raise FileNotFoundError(f"Target path does not exist inside jail: {target}")

        return target

    def contains(self, path: Path | str) -> bool:
        """Checks if an existing path is strictly enclosed within this jail."""
        try:
            candidate = Path(path).resolve()
            candidate.relative_to(self._root)
            return True
        except (ValueError, RuntimeError):
            return False

    def read_text(self, untrusted_candidate: str | os.PathLike[str], encoding: str = "utf-8") -> str:
        """Safely reads text from a path within the jail."""
        target = self.resolve(untrusted_candidate, must_exist=True)
        return target.read_text(encoding=encoding)

    def write_text(
        self,
        untrusted_candidate: str | os.PathLike[str],
        content: str,
        encoding: str = "utf-8",
        create_parents: bool = True,
    ) -> Path:
        """Safely writes text to a path within the jail, creating subdirectories if requested."""
        target = self.resolve(untrusted_candidate, must_exist=False)
        if create_parents:
            target.parent.mkdir(parents=True, exist_ok=True)
            # Re-verify parent didn't escape via directory symlink injection
            target.parent.resolve().relative_to(self._root)
        target.write_text(content, encoding=encoding)
        return target

    def read_bytes(self, untrusted_candidate: str | os.PathLike[str]) -> bytes:
        """Safely reads binary data from a path within the jail."""
        target = self.resolve(untrusted_candidate, must_exist=True)
        return target.read_bytes()

    def write_bytes(
        self,
        untrusted_candidate: str | os.PathLike[str],
        content: bytes,
        create_parents: bool = True,
    ) -> Path:
        """Safely writes binary data within the jail."""
        target = self.resolve(untrusted_candidate, must_exist=False)
        if create_parents:
            target.parent.mkdir(parents=True, exist_ok=True)
            target.parent.resolve().relative_to(self._root)
        target.write_bytes(content)
        return target

    def safe_open(
        self,
        untrusted_candidate: str | os.PathLike[str],
        mode: str = "r",
        encoding: Optional[str] = None,
    ) -> TextIO | BinaryIO:
        """Safely opens a file strictly enclosed within the jail."""
        must_exist = "r" in mode and "+" not in mode and "w" not in mode and "a" not in mode
        target = self.resolve(untrusted_candidate, must_exist=must_exist)
        if "w" in mode or "a" in mode:
            target.parent.mkdir(parents=True, exist_ok=True)
        return open(target, mode=mode, encoding=encoding)
