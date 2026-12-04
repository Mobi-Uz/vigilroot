"""Exception hierarchy for Vigilroot."""


class VigilrootError(Exception):
    """Base exception for all Vigilroot security and configuration errors."""


class ConfigurationError(VigilrootError):
    """Raised when a policy or jail configuration is invalid."""


class TraversalSecurityError(VigilrootError):
    """Raised when a path escapes its containment boundary."""


class SymlinkEscapeError(TraversalSecurityError):
    """Raised when a symbolic link targets a location outside containment."""


class ExtensionForbiddenError(VigilrootError):
    """Raised when a file extension violates the active policy."""


class HiddenPathForbiddenError(VigilrootError):
    """Raised when a hidden path component is disallowed by policy."""


class PathDepthExceededError(VigilrootError):
    """Raised when the nested directory depth exceeds configured limits."""
