# Vigilroot

> Defensive path resolution, directory jail containment, and traversal audit engine for Python.

`Vigilroot` provides high-assurance path sanitization, root containment jails, and defensive archive path auditing for Python 3.12 applications without third-party dependencies. It prevents directory traversal attacks (such as `../` sequences, symlink target escapes, unicode homoglyph slashes, and Windows alternate data streams) when processing untrusted input, user uploads, or archive entries.

---

## Key Features

- **Strict Containment Jails**: Enforce that all resolved filesystem operations remain locked within designated root directories.
- **Symlink Boundary Defense**: Detects and neutralizes symlink hops that point outside the authorized jail, including recursive link cycles.
- **Archive Entry Sanitization**: Built-in ZipSlip and TarBomb traversal auditing for untrusted archives prior to disk extraction.
- **Policy Enforcement**: Granular rules for file extension allow/deny lists, hidden file blocks (`.dotfiles`), maximum path depths, and case-folding collision defenses.
- **Audit & Dry-Run Mode**: Inspect untrusted candidate paths and receive deterministic `PathAuditResult` reports without touching disk.
- **Zero External Dependencies**: Pure Python 3.12 standard library implementation.

---

## Quick Start

### 1. Guarding User-Provided Paths

```python
import tempfile
from vigilroot import PathJail, TraversalSecurityError

with tempfile.TemporaryDirectory() as base_dir:
    jail = PathJail(base_dir, allow_extensions={".json", ".txt"})

    # Safe path within jail
    safe_target = jail.resolve("reports/2026/summary.txt")
    jail.write_text("reports/2026/summary.txt", "all systems operational")

    # Traversal attempts raise TraversalSecurityError
    try:
        jail.resolve("../../etc/passwd")
    except TraversalSecurityError as exc:
        print(f"Blocked traversal attempt: {exc}")
```

### 2. Auditing Untrusted Archive Entries (ZipSlip Prevention)

```python
from vigilroot import audit_archive_member

member_names = [
    "docs/readme.txt",
    "../../evil.sh",
    "subfolder/../safe.csv",
    "/absolute/system/file.bin",
]

for name in member_names:
    audit = audit_archive_member(name)
    if not audit.is_safe:
        print(f"Rejected unsafe entry '{name}': {audit.rejection_reason}")
    else:
        print(f"Allowed safe entry: {audit.sanitized_relative_path}")
```

---

## Running Tests

Run the test suite using Python's standard library test runner:

```bash
python -m unittest discover -v
```

---

## License

MIT License. See project metadata for details.
