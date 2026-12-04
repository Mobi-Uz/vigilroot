"""Comprehensive test suite for Vigilroot defensive path jail."""

import os
import tempfile
import unittest
from pathlib import Path

from vigilroot import (
    ConfigurationError,
    ExtensionForbiddenError,
    HiddenPathForbiddenError,
    PathAuditResult,
    PathDepthExceededError,
    PathJail,
    PathPolicy,
    SymlinkEscapeError,
    TraversalSecurityError,
    audit_archive_member,
    sanitize_relative_path,
)


class TestSanitizerAndAudit(unittest.TestCase):
    def test_sanitize_relative_path_basic(self) -> None:
        self.assertEqual(sanitize_relative_path("hello/world.txt"), "hello/world.txt")
        self.assertEqual(sanitize_relative_path("a/b/../c/./d"), "a/c/d")
        self.assertEqual(sanitize_relative_path("../../escaped"), "escaped")
        self.assertEqual(sanitize_relative_path(""), ".")

    def test_sanitize_relative_path_windows_separators(self) -> None:
        result = sanitize_relative_path("folder\\subfolder\\data.csv")
        self.assertEqual(result, "folder/subfolder/data.csv")

    def test_sanitize_relative_path_rejects_null_byte(self) -> None:
        with self.assertRaises(ValueError):
            sanitize_relative_path("safe_looking\x00/evil.sh")

    def test_sanitize_reserved_dos_names(self) -> None:
        result = sanitize_relative_path("reports/CON/summary.txt")
        self.assertEqual(result, "reports/_CON/summary.txt")

    def test_audit_archive_member_safe(self) -> None:
        audit = audit_archive_member("assets/styles/main.css")
        self.assertTrue(audit.is_safe)
        self.assertIsNone(audit.rejection_reason)
        self.assertEqual(audit.sanitized_relative_path, "assets/styles/main.css")
        self.assertEqual(audit.depth, 3)
        self.assertIn(".css", audit.detected_extensions)

    def test_audit_archive_member_zipslip_traversal(self) -> None:
        audit = audit_archive_member("../../../../etc/shadow")
        self.assertFalse(audit.is_safe)
        self.assertIn("Directory traversal", audit.rejection_reason or "")

    def test_audit_archive_member_absolute_paths(self) -> None:
        audit = audit_archive_member("/var/log/syslog")
        self.assertFalse(audit.is_safe)
        self.assertIn("Absolute root", audit.rejection_reason or "")

        audit_win = audit_archive_member("C:\\Windows\\System32\\cmd.exe")
        self.assertFalse(audit_win.is_safe)
        self.assertIn("Windows drive letter", audit_win.rejection_reason or "")

    def test_audit_archive_member_unicode_homoglyphs(self) -> None:
        # Unicode fullwidth solidus (U+FF0F) should be normalized and detected if escaping
        homoglyph_path = "..\uFF0F..\uFF0Fescape.txt"
        audit = audit_archive_member(homoglyph_path)
        self.assertFalse(audit.is_safe)


class TestPathJail(unittest.TestCase):
    def setUp(self) -> None:
        self.temp_dir = tempfile.TemporaryDirectory()
        self.root = Path(self.temp_dir.name).resolve()

    def tearDown(self) -> None:
        self.temp_dir.cleanup()

    def test_invalid_jail_root(self) -> None:
        non_existent = self.root / "does_not_exist_at_all"
        with self.assertRaises(ConfigurationError):
            PathJail(non_existent)

        dummy_file = self.root / "a_file.txt"
        dummy_file.write_text("content")
        with self.assertRaises(ConfigurationError):
            PathJail(dummy_file)

    def test_safe_resolution_and_writing(self) -> None:
        jail = PathJail(self.root)
        target = jail.resolve("sub/nested/file.txt")
        self.assertEqual(target, self.root / "sub" / "nested" / "file.txt")

        written = jail.write_text("sub/nested/file.txt", "hello jail!")
        self.assertTrue(written.exists())
        self.assertEqual(jail.read_text("sub/nested/file.txt"), "hello jail!")

    def test_safe_bytes_read_write(self) -> None:
        jail = PathJail(self.root)
        data = b"\x00\x01\x02\x03binary-payload"
        jail.write_bytes("binary/blob.dat", data)
        self.assertEqual(jail.read_bytes("binary/blob.dat"), data)

    def test_safe_open_context_manager(self) -> None:
        jail = PathJail(self.root)
        with jail.safe_open("stream.txt", "w", encoding="utf-8") as f:
            f.write("streamed data")

        with jail.safe_open("stream.txt", "r", encoding="utf-8") as f:
            content = f.read()
        self.assertEqual(content, "streamed data")

    def test_block_traversal_escape(self) -> None:
        jail = PathJail(self.root)
        with self.assertRaises(TraversalSecurityError):
            jail.resolve("../../../outside.txt")

    def test_extension_allowlist_enforcement(self) -> None:
        jail = PathJail(self.root, allow_extensions={".json", ".txt"})
        self.assertTrue(jail.resolve("data.json"))
        self.assertTrue(jail.resolve("notes.txt"))

        with self.assertRaises(ExtensionForbiddenError):
            jail.resolve("malicious.sh")

    def test_extension_denylist_enforcement(self) -> None:
        jail = PathJail(self.root, deny_extensions={".py", ".sh", ".exe"})
        self.assertTrue(jail.resolve("data.csv"))
        with self.assertRaises(ExtensionForbiddenError):
            jail.resolve("run.exe")

    def test_hidden_file_protection(self) -> None:
        jail_default = PathJail(self.root, allow_hidden=False)
        with self.assertRaises(HiddenPathForbiddenError):
            jail_default.resolve(".env")
        with self.assertRaises(HiddenPathForbiddenError):
            jail_default.resolve("nested/.bashrc")

        jail_allow_hidden = PathJail(self.root, allow_hidden=True)
        resolved = jail_allow_hidden.resolve(".env")
        self.assertEqual(resolved.name, ".env")

    def test_max_depth_enforcement(self) -> None:
        jail = PathJail(self.root, max_depth=2)
        self.assertTrue(jail.resolve("one/two.txt"))
        with self.assertRaises(PathDepthExceededError):
            jail.resolve("one/two/three/four.txt")

    def test_symlink_escape_detection(self) -> None:
        jail = PathJail(self.root)
        outside_dir = tempfile.TemporaryDirectory()
        try:
            outside_path = Path(outside_dir.name).resolve()
            secret_file = outside_path / "secret.txt"
            secret_file.write_text("super_secret")

            # Create an in-jail symlink pointing outside
            link_path = self.root / "symlink_to_outside.txt"
            try:
                os.symlink(secret_file, link_path)
            except (OSError, NotImplementedError):
                self.skipTest("Symlinks not supported in this test environment")

            with self.assertRaises(SymlinkEscapeError):
                jail.resolve("symlink_to_outside.txt", must_exist=True)
        finally:
            outside_dir.cleanup()

    def test_contains_predicate(self) -> None:
        jail = PathJail(self.root)
        inside = self.root / "folder" / "inner.txt"
        outside = Path(tempfile.gettempdir()) / "something_else_xyz"
        self.assertTrue(jail.contains(inside))
        self.assertFalse(jail.contains(outside))

    def test_must_exist_flag(self) -> None:
        jail = PathJail(self.root)
        with self.assertRaises(FileNotFoundError):
            jail.resolve("non_existent.txt", must_exist=True)


if __name__ == "__main__":
    unittest.main()
