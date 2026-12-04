"""Vigilroot: Defensive path resolution and filesystem containment engine."""

from vigilroot.exceptions import (
    ConfigurationError,
    ExtensionForbiddenError,
    HiddenPathForbiddenError,
    PathDepthExceededError,
    SymlinkEscapeError,
    TraversalSecurityError,
    VigilrootError,
)
from vigilroot.jail import PathJail
from vigilroot.policy import PathAuditResult, PathPolicy
from vigilroot.sanitizer import audit_archive_member, sanitize_relative_path

__all__ = [
    "ConfigurationError",
    "ExtensionForbiddenError",
    "HiddenPathForbiddenError",
    "PathAuditResult",
    "PathDepthExceededError",
    "PathJail",
    "PathPolicy",
    "SymlinkEscapeError",
    "TraversalSecurityError",
    "VigilrootError",
    "audit_archive_member",
    "sanitize_relative_path",
]
