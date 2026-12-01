"""Offline checks with disposable RSA and EC certificates, no vendor files."""

import base64
import hashlib
from pathlib import Path
import subprocess
import tempfile
import unittest

import compare_anchors as tool


def openssl(*args):
    return subprocess.run(["openssl", *map(str, args)], check=True, capture_output=True).stdout


def encoded(name, value):
    return f"static const unsigned char {name}[] = {{" + ",".join(f"0x{x:02x}" for x in value) + "};\n"


def cert(d, name, ec=False, ca=True):
    pem = d / f"{name}.pem"
    key = d / f"{name}.key"
    params = ("-newkey", "ec", "-pkeyopt", "ec_paramgen_curve:P-384") if ec else (
        "-newkey", "rsa:2048", "-pkeyopt", "rsa_keygen_pubexp:65537")
    openssl("req", "-x509", *params, "-nodes", "-subj", "/CN=Disposable Test CA",
            "-days", "1", "-keyout", key, "-out", pem,
            "-addext", f"basicConstraints=critical,CA:{str(ca).upper()}")
    return pem, key


def c_snapshot(rsa, ec, curve="BR_EC_secp384r1"):
    files = {}
    for idx, (pem, key) in enumerate((rsa, ec)):
        certder = openssl("x509", "-in", pem, "-outform", "DER")
        tbs = list(tool.der_items(tool.sequence(certder)[0][1]))
        files[f"TA{idx}_DN"] = tbs[5][2]
        if idx == 0:
            modulus = openssl("x509", "-in", pem, "-noout", "-modulus")
            files["TA0_RSA_N"] = bytes.fromhex(modulus.decode().strip().split("=")[1])
            files["TA0_RSA_E"] = b"\x01\x00\x01"
        else:
            pubder = openssl("pkey", "-in", key, "-pubout", "-outform", "DER")
            encoded_key = tool.sequence(pubder)[1][1]
            assert encoded_key[0] == 0
            files["TA1_EC_Q"] = encoded_key[1:]
    return ("".join(encoded(k, v) for k, v in sorted(files.items())) +
            """
void init_rsa_anchor(int slot) {
    g_anchors[slot].flags = BR_X509_TA_CA;
}
void init_ec_anchor(int slot) {
    g_anchors[slot].flags = BR_X509_TA_CA;
}
void Init(void) {
    init_rsa_anchor(0, TA0_DN, sizeof TA0_DN, TA0_RSA_N, sizeof TA0_RSA_N,
                    TA0_RSA_E, sizeof TA0_RSA_E);
    init_ec_anchor(1, TA1_DN, sizeof TA1_DN,
""" + curve + """, TA1_EC_Q, sizeof TA1_EC_Q);
}
""").encode()


class Comparison(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.temp = tempfile.TemporaryDirectory(prefix="rbtls-trust-test-")
        cls.addClassCleanup(cls.temp.cleanup)
        d = Path(cls.temp.name)
        cls.rsa = cert(d, "rsa")
        cls.ec = cert(d, "ec", ec=True)
        cls.wrong_key = cert(d, "wrong-key")
        cls.source = c_snapshot(cls.rsa, cls.ec)
        cls.pem = cls.rsa[0].read_bytes() + cls.ec[0].read_bytes()

    def test_exact_unordered_match(self):
        result = tool.compare(self.source, self.pem, "2026-05-14", hashlib.sha256(self.pem).hexdigest())
        self.assertTrue(result["exact_identity_multiset"])
        self.assertEqual(result["matching_identity_count"], 2)
        self.assertEqual(result["missing_from_pem"], [])
        self.assertEqual(result["extra_in_pem"], [])
        reversed_pem = self.ec[0].read_bytes() + self.rsa[0].read_bytes()
        reversed_result = tool.compare(self.source, reversed_pem, "2026-05-14")
        self.assertTrue(reversed_result["exact_identity_multiset"])
        self.assertNotEqual(result["pem_sha256"], reversed_result["pem_sha256"])
        self.assertEqual(result["source_anchors"], reversed_result["source_anchors"])

    def test_same_subject_different_key(self):
        pem = self.wrong_key[0].read_bytes() + self.ec[0].read_bytes()
        result = tool.compare(self.source, pem, "2026-05-14")
        self.assertFalse(result["exact_identity_multiset"])
        self.assertEqual(result["matching_identity_count"], 1)
        self.assertEqual(result["missing_from_pem"][0]["key_type"], "RSA")
        self.assertEqual(result["extra_in_pem"][0]["key_type"], "RSA")
        self.assertEqual(result["missing_from_pem"][0]["subject_der_sha256"],
                         result["extra_in_pem"][0]["subject_der_sha256"])

    def test_same_key_and_subject_wrong_ca_flag(self):
        pem = Path(self.temp.name) / "non-ca.pem"
        openssl("req", "-x509", "-key", self.rsa[1], "-subj", "/CN=Disposable Test CA",
                "-days", "1", "-out", pem, "-addext", "basicConstraints=critical,CA:FALSE")
        result = tool.compare(self.source, pem.read_bytes() + self.ec[0].read_bytes(), "2026-05-14")
        self.assertFalse(result["exact_identity_multiset"])
        self.assertEqual(result["matching_identity_count"], 1)
        self.assertEqual(result["extra_in_pem"][0]["anchor_flag"], "not-CA")

    def test_duplicate_is_not_equivalent(self):
        result = tool.compare(self.source, self.pem + self.ec[0].read_bytes(), "2026-05-14")
        self.assertFalse(result["exact_identity_multiset"])
        self.assertEqual(result["matching_identity_count"], 2)
        self.assertEqual(result["extra_in_pem"][0]["count"], 1)

    def test_reject_bad_source_bytes_and_digest(self):
        bad = self.source.replace(b"flags = BR_X509_TA_CA", b"flags = 0", 1)
        with self.assertRaisesRegex(ValueError, "anchor flags"):
            tool.compare(bad, self.pem, "2026-05-14")
        with self.assertRaisesRegex(ValueError, "SHA-256"):
            tool.compare(self.source, self.pem, "2026-05-14", "0" * 64)

    def test_malformed_cert_is_not_equivalent(self):
        damaged = b"-----BEGIN CERTIFICATE-----\n" + base64.b64encode(b"\x30\xff") + b"\n-----END CERTIFICATE-----\n"
        result = tool.compare(self.source, self.pem + damaged, "2026-05-14")
        self.assertFalse(result["exact_identity_multiset"])
        self.assertEqual(len(result["unparsed_pem_entries"]), 1)


if __name__ == "__main__":
    unittest.main()
