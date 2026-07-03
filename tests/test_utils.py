"""
test_utils.py
=============
Unit tests for the utils module (formatting and validation helpers
that do not require an actual capture file or PyShark/TShark).
"""

import os
import sys
import tempfile
import unittest

sys.path.insert(0, os.path.join(os.path.dirname(__file__), "..", "src"))

import utils  # noqa: E402


class TestFormatTimestamp(unittest.TestCase):
    """Tests for utils.format_timestamp."""

    def test_valid_timestamp(self) -> None:
        result = utils.format_timestamp("1700000000.123456")
        self.assertNotEqual(result, "Unknown")
        self.assertIn("-", result)

    def test_none_timestamp(self) -> None:
        self.assertEqual(utils.format_timestamp(None), "Unknown")

    def test_invalid_timestamp(self) -> None:
        self.assertEqual(utils.format_timestamp("not-a-number"), "Unknown")

    def test_empty_string(self) -> None:
        self.assertEqual(utils.format_timestamp(""), "Unknown")


class TestSafeGetattr(unittest.TestCase):
    """Tests for utils.safe_getattr."""

    class DummyLayer:
        existing_field = "value123"

    def test_existing_attribute(self) -> None:
        obj = self.DummyLayer()
        self.assertEqual(utils.safe_getattr(obj, "existing_field"), "value123")

    def test_missing_attribute_returns_default(self) -> None:
        obj = self.DummyLayer()
        self.assertEqual(utils.safe_getattr(obj, "missing_field"), "N/A")

    def test_missing_attribute_custom_default(self) -> None:
        obj = self.DummyLayer()
        self.assertEqual(
            utils.safe_getattr(obj, "missing_field", default="none"), "none"
        )


class TestBytesToHumanReadable(unittest.TestCase):
    """Tests for utils.bytes_to_human_readable."""

    def test_bytes(self) -> None:
        self.assertEqual(utils.bytes_to_human_readable(500), "500.00 B")

    def test_kilobytes(self) -> None:
        self.assertEqual(utils.bytes_to_human_readable(2048), "2.00 KB")

    def test_megabytes(self) -> None:
        self.assertEqual(utils.bytes_to_human_readable(5 * 1024 * 1024), "5.00 MB")


class TestValidateCaptureFile(unittest.TestCase):
    """Tests for utils.validate_capture_file."""

    def test_empty_path(self) -> None:
        self.assertFalse(utils.validate_capture_file(""))

    def test_nonexistent_file(self) -> None:
        self.assertFalse(utils.validate_capture_file("/tmp/does_not_exist.pcap"))

    def test_wrong_extension(self) -> None:
        with tempfile.NamedTemporaryFile(suffix=".txt", delete=False) as temp_file:
            temp_path = temp_file.name
            temp_file.write(b"not a capture")

        try:
            self.assertFalse(utils.validate_capture_file(temp_path))
        finally:
            os.remove(temp_path)

    def test_valid_pcap_extension(self) -> None:
        with tempfile.NamedTemporaryFile(suffix=".pcap", delete=False) as temp_file:
            temp_path = temp_file.name
            temp_file.write(b"dummy content")

        try:
            self.assertTrue(utils.validate_capture_file(temp_path))
        finally:
            os.remove(temp_path)

    def test_valid_pcapng_extension(self) -> None:
        with tempfile.NamedTemporaryFile(suffix=".pcapng", delete=False) as temp_file:
            temp_path = temp_file.name
            temp_file.write(b"dummy content")

        try:
            self.assertTrue(utils.validate_capture_file(temp_path))
        finally:
            os.remove(temp_path)


if __name__ == "__main__":
    unittest.main()
