"""Pure functional path sanitization and archive entry auditing."""

from __future__ import annotations

import os
import re
import unicodedata
from vigilroot.policy import PathAuditResult

_INVALID_CHARACTERS = re.compile(r"[\x00-\x1f<>:\"\\|?*]")
_RESERVED_DOS_NAMES = frozenset({
    "CON", "PRN", "AUX", "NUL",
    "COM1", "COM2", "COM3", "COM4", "COM5", "COM6", "COM7", "COM8", "COM9",
    "LPT1", "LPT2", "LPT3", "LPT4", "LPT5", "LPT6", "LPT7", "LPT8", "LPT9",
})


def _normalize_unicode_path(path_str: str) -> str:
    normalized = unicodedata.normalize("NFKC", path_str)
    normalized = normalized.replace("\uFF0F", "/").replace("\u2215", "/")
    return normalized


def sanitize_relative_path(untrusted_path: str | os.PathLike[str]) -> str:
    """Converts an untrusted input path into a safe, normalized relative POSIX-style path."""
    raw = os.fspath(untrusted_path)
    if not raw or not raw.strip():
        return "."

    norm = _normalize_unicode_path(raw)
    norm = norm.replace("\\", "/")

    if "\x00" in norm:
        raise ValueError("Path contains forbidden null bytes")

    segments = norm.split("/")
    clean_segments: list[str] = []

    for segment in segments:
        segment = segment.strip()
        if not segment or segment == ".":
            continue
        if segment == "..":
            if clean_segments:
                clean_segments.pop()
            continue

        stem = segment.split(".")[0].upper()
        if stem in _RESERVED_DOS_NAMES:
            segment = f"_{segment}"

        clean_segments.append(segment)

    return "/".join(clean_segments) if clean_segments else "."


def audit_archive_member(candidate_path: str | os.PathLike[str]) -> PathAuditResult:
    """Audits an archive member filename (tar/zip entry) for ZipSlip vulnerabilities."""
    raw = os.fspath(candidate_path)
    if not raw or not raw.strip():
        return PathAuditResult(
            original_path=raw,
            is_safe=False,
            rejection_reason="Path is empty or whitespace only",
            depth=0,
        )

    normalized = _normalize_unicode_path(raw)
    if "\x00" in normalized:
        return PathAuditResult(
            original_path=raw,
            is_safe=False,
            rejection_reason="Null byte detected in entry path",
        )

    if normalized.startswith("/") or normalized.startswith("\\"):
        return PathAuditResult(
            original_path=raw,
            is_safe=False,
            rejection_reason="Absolute root paths are not permitted in archive entries",
        )

    if len(normalized) >= 2 and normalized[1] == ":":
        return PathAuditResult(
            original_path=raw,
            is_safe=False,
            rejection_reason="Windows drive letter paths are not permitted in archive entries",
        )

    standardized = normalized.replace("\\", "/")
    parts = standardized.split("/")
    depth_counter = 0
    reconstructed: list[str] = []

    for part in parts:
        trimmed = part.strip()
        if not trimmed or trimmed == ".":
            continue
        if trimmed == "..":
            depth_counter -= 1
            if depth_counter < 0:
                return PathAuditResult(
                    original_path=raw,
                    is_safe=False,
                    rejection_reason="Directory traversal sequence ('..') escapes relative root",
                    depth=depth_counter,
                )
            if reconstructed:
                reconstructed.pop()
            continue

        depth_counter += 1
        reconstructed.append(trimmed)

    sanitized = "/".join(reconstructed) if reconstructed else "."
    exts: set[str] = set()
    if "." in reconstructed[-1] if reconstructed else False:
        exts.add(f".{reconstructed[-1].rsplit('.', 1)[-1].lower()}")

    return PathAuditResult(
        original_path=raw,
        is_safe=True,
        rejection_reason=None,
        sanitized_relative_path=sanitized,
        depth=depth_counter,
        detected_extensions=frozenset(exts),
    )
