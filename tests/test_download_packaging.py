"""Run with python3 -m unittest discover -s tests -p 'test_download_packaging.py'."""
import contextlib
import io
from pathlib import Path
import struct
import subprocess
import sys
import tempfile
import unittest
import zipfile

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "tools"))
import package_download as p


class Packaging(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.d = Path(self.tmp.name)
        self.capture = contextlib.redirect_stdout(io.StringIO())
        self.capture.__enter__()
        self.addCleanup(self.capture.__exit__, None, None, None)
        self.approved = self.d / "source.zip"
        p.make_source(self.approved)

    def test_exact_source_is_reproducible(self):
        duplicate = self.d / "duplicate.zip"
        p.make_source(duplicate)
        self.assertEqual(self.approved.read_bytes(), duplicate.read_bytes())
        with self.assertRaises(ValueError):
            p.make_source(self.approved)
        link = self.d / "dangling.zip"
        link.symlink_to(self.d / "not-created")
        with self.assertRaises(ValueError):
            p.make_source(link)
        self.assertFalse((self.d / "not-created").exists())

    def test_reject_arbitrary_changed_and_mutated_source_wrappers(self):
        with zipfile.ZipFile(self.approved) as z:
            approved = {name: z.read(name) for name in z.namelist()}
        for modified in (
            {"fixture.pem": b"bogus"},
            {**approved, "fixture.pem": b"bogus"},
            {**approved, "certdata.txt": b"bogus"},
            {**approved, p.MANIFEST_NAME: b"{}"},
        ):
            out = self.d / "altered.zip"
            p.write_zip(out, modified)
            with self.assertRaises(ValueError):
                p.verify_source_zip(out.read_bytes())
            out.unlink()
        with self.assertRaises(ValueError):
            p.verify_source_zip(self.approved.read_bytes() + b"trailing junk")

    @unittest.skipUnless(sys.platform == "darwin" and Path("/usr/bin/macbinary").exists(),
                         "requires macOS MacBinary and xattrs")
    def test_e2e_synthetic_plugin(self):
        plugin = self.d / "REALBasic TLS"
        plugin.write_bytes(b"synthetic data fork")
        # Basic resource fork: one named-independent TEST resource, ID 128.
        data = struct.pack(">I", 4) + b"test"
        header = struct.pack(">4I", 256, 256 + len(data), len(data), 50)
        resource_map = (header + b"\0" * 6 + struct.pack(">HH", 28, 50)
                        + b"\0\0TEST" + struct.pack(">HH", 0, 10)
                        + struct.pack(">HHII", 128, 65535, 0, 0))
        resource = header.ljust(256, b"\0") + data + resource_map
        for name, value in (("com.apple.FinderInfo", b"RBPlRBv2" + b"\0" * 24),
                            ("com.apple.ResourceFork", resource)):
            subprocess.run(["/usr/bin/xattr", "-wx", name, value.hex(), plugin], check=True)
        notices = self.d / "Notices.txt"
        notices.write_text(f"Synthetic test only. MPL data: {p.TRUST_NAME}.\n")
        readme = self.d / "Read Me.txt"
        readme.write_text("Synthetic MacBinary test: use StuffIt Expander and Plugins.\n")
        license_path = Path(__file__).resolve().parents[1] / "LICENSE"
        one, two = self.d / "one.zip", self.d / "two.zip"
        for out in (one, two):
            p.make(plugin, notices, license_path, readme, self.approved, out)
        self.assertEqual(one.read_bytes(), two.read_bytes())
        with zipfile.ZipFile(one) as z:
            self.assertEqual(z.namelist(), [p.PAYLOAD_NAME, p.READ_ME_NAME, p.LICENSE_NAME,
                                            p.NOTICE_NAME, p.TRUST_NAME, p.CHECKSUM_NAME])
            self.assertEqual(z.read(p.TRUST_NAME), self.approved.read_bytes())
            p.verify_blob(z.read(p.PAYLOAD_NAME), *p.metadata(plugin))
            self.assertEqual(z.read(p.CHECKSUM_NAME).decode("ascii").splitlines(),
                             [f"{p.sha(z.read(name))}  {name}" for name in z.namelist()[:-1]])
        notices.write_text("No valid trust link\n")
        bad = self.d / "bad.zip"
        with self.assertRaises(ValueError):
            p.make(plugin, notices, license_path, readme, self.approved, bad)
        self.assertFalse(bad.exists())
