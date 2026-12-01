import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

from check_classic_contents import PLUGIN_NAME, REQUIRED, SAMPLE_NAME, audit


class ClassicContentsTest(unittest.TestCase):
    def setUp(self):
        root = self.enterContext(tempfile.TemporaryDirectory())
        self.volume = Path(root) / "volume"
        self.volume.mkdir()
        for name in REQUIRED:
            (self.volume / name).write_text("fixture")
        self.metadata = self.enterContext(patch("check_classic_contents.metadata"))
        self.sample = self.enterContext(patch("check_classic_contents.class_metadata"))

    def test_one_plugin_passes(self):
        audit(self.volume)
        self.metadata.assert_called_once_with(self.volume / PLUGIN_NAME)
        self.sample.assert_not_called()

    def test_optional_demo_passes(self):
        (self.volume / SAMPLE_NAME).write_text("demo")
        audit(self.volume)
        self.sample.assert_called_once_with(self.volume / SAMPLE_NAME)

    def test_unexpected_items_fail_even_with_valid_plugin(self):
        for name in ("Classes", "QEMU RNG Driver", "Seed.bin", "Seed.img",
                     "SDK", "CodeWarrior", "REALBasic TLS Copy", "test.key"):
            with self.subTest(name=name):
                item = self.volume / name
                item.mkdir()
                try:
                    with self.assertRaisesRegex(ValueError, "unexpected files"):
                        audit(self.volume)
                finally:
                    item.rmdir()

    def test_missing_plugin_fails(self):
        (self.volume / PLUGIN_NAME).unlink()
        with self.assertRaisesRegex(ValueError, "missing files"):
            audit(self.volume)

    def test_symlink_at_allowed_path_fails(self):
        (self.volume / SAMPLE_NAME).symlink_to(self.volume / PLUGIN_NAME)
        with self.assertRaisesRegex(ValueError, "regular file"):
            audit(self.volume)

    def test_empty_notices_fail(self):
        (self.volume / "Third-Party Notices.txt").write_text(" \n")
        with self.assertRaisesRegex(ValueError, "nonempty text"):
            audit(self.volume)

    def test_metadata_failure_propagates(self):
        self.metadata.side_effect = ValueError("missing resource fork")
        with self.assertRaisesRegex(ValueError, "missing resource fork"):
            audit(self.volume)


if __name__ == "__main__":
    unittest.main()
