#!/usr/bin/env python3
"""Offline exact-input Classic PPC anchor generator. No fetch, build or launch."""
import argparse
import base64
from collections import Counter
import json
from pathlib import Path
import re
import tempfile

from compare_anchors import (CURVES, EC, PEM, RSA, bounded_file, cert_identity,
                             compare, der_items, ec_parts, parse_c, require,
                             rsa_part, sequence, sha)

DATE = "2026-11-05"
PEM_URL = "https://curl.se/ca/cacert-2026-11-05.pem"
PEM_HASH = "427c064216761a1e72a8b30f0d954d08cb6e4435a82091fb865afd20c8497285"
CERTDATA_URL = ("https://raw.githubusercontent.com/mozilla-firefox/firefox/"
                "7ff62457dcf126523608e2f4b90d232d49d58185/security/nss/lib/ckfw/builtins/certdata.txt")
CERTDATA_HASH = "3ec2b4d240dc12c747eaf450061db84af757c483bbda302f9e29ceb5d70be510"
LICENSE_URL = "https://www.mozilla.org/media/MPL/2.0/index.f75d2927d3c1.txt"
LICENSE_HASH = "3f3d9e0024b1921b067d6f7f88deb4a60cbe7a78e76c64e3f1d7fc3b779b9d04"
TOTAL = 118
NOTICE = """/* SPDX-License-Identifier: MPL-2.0
 * Mozilla NSS CA certificate data via the cURL dated PEM archive.
 * Reproducible output; do not edit generated arrays or slot count.
 * This Source Code Form is subject to the terms of the Mozilla Public
 * License, v. 2.0. If a copy of the MPL was not distributed with this
 * file, You can obtain one at https://www.mozilla.org/MPL/2.0/.
 */
"""


def exact(path, expected):
    data = bounded_file(path)
    require(sha(data) == expected, f"{path.name}: wrong SHA-256")
    return data


def parse_pem(pem, certdata):
    require(re.search(rb"Thu Nov +5 04:12:01 2026 GMT", pem) is not None and
            CERTDATA_HASH.encode("ascii") in pem, "unexpected PEM provenance")
    certs = [base64.b64decode(b"".join(m[1].split()), validate=True)
             for m in PEM.finditer(pem)]
    require(len(certs) == TOTAL == pem.count(b"-----BEGIN CERTIFICATE-----") ==
            pem.count(b"-----END CERTIFICATE-----") and len(set(certs)) == TOTAL,
            "unexpected, malformed or duplicate certificates")
    nss = set()
    for block in re.findall(rb"^CKA_VALUE MULTILINE_OCTAL\r?\n(.*?)^END\b",
                             certdata, re.M | re.S):
        require(re.fullmatch(rb"(?:\s|\\[0-7]{3})+", block) is not None,
                "unexpected NSS certificate octal")
        nss.add(bytes(int(o, 8) for o in re.findall(rb"\\([0-7]{3})", block)))
    require(nss and set(certs) <= nss, "NSS certdata is missing a complete DER certificate")
    records = []
    for cert in certs:
        identity, constrained = cert_identity(cert)
        require(identity[-1] == "CA", "unexpected non-CA certificate")
        tbs = list(der_items(sequence(cert)[0][1]))
        if tbs[0][0] == 0xA0:
            tbs.pop(0)
        algorithm, bits = list(der_items(tbs[5][1]))
        alg = list(der_items(algorithm[1]))
        pub = bits[1][1:]
        if alg[0][1] == RSA:
            parts = sequence(pub)
            key = tuple(rsa_part(i[1], der=True) for i in parts)
            method, curve = "rsa", None
        else:
            require(alg[0][1] == EC, "unsupported public-key kind")
            curve = next((name for name, (oid, _) in CURVES.items() if oid == alg[1][1].hex()), None)
            require(curve is not None, "unsupported EC curve")
            _, point = ec_parts(alg[1][1].hex(), pub)
            method, key = "ec", (point,)
        records.append(dict(dn=tbs[4][2], method=method, curve=curve, key=key,
                            identity=identity, fingerprint=sha(cert),
                            constraint_extension=constrained))
    require(len({r["identity"] for r in records}) == TOTAL, "duplicate represented trust identities")
    return records


def row(name, b):
    octets = ["0x%02X" % value for value in b]
    return f"static const unsigned char {name}[] = {{\n" + ",\n".join(
        "    " + ", ".join(octets[i:i+12]) for i in range(0, len(octets), 12)) + "\n};\n\n"


def emit(records):
    source = NOTICE + '\n#include "ostls_b3_anchors.h"\n\n'
    inits = []
    for i, r in enumerate(records):
        stem = f"TA{i}"
        d = stem + "_DN"
        source += row(d, r["dn"])
        if r["method"] == "rsa":
            n, e = stem + "_RSA_N", stem + "_RSA_E"
            source += row(n, r["key"][0]) + row(e, r["key"][1])
            inits.append(f"    init_rsa_anchor({i}, {d}, sizeof {d},\n"
                         f"                    {n}, sizeof {n}, {e}, sizeof {e});\n")
        else:
            q = stem + "_EC_Q"
            source += row(q, r["key"][0])
            inits.append(f"    init_ec_anchor({i}, {d}, sizeof {d},\n"
                         f"                   {r['curve']}, {q}, sizeof {q});\n")
    source += """static br_x509_trust_anchor g_anchors[OSTLS_B3_NUM_ANCHORS];
static int initialized;

static void init_rsa_anchor(int slot, const unsigned char *dn, size_t dlen,
                            const unsigned char *n, size_t nlen,
                            const unsigned char *e, size_t elen)
{
    g_anchors[slot].dn.data = (unsigned char *)dn;
    g_anchors[slot].dn.len = dlen;
    g_anchors[slot].flags = BR_X509_TA_CA;
    g_anchors[slot].pkey.key_type = BR_KEYTYPE_RSA;
    g_anchors[slot].pkey.key.rsa.n = (unsigned char *)n;
    g_anchors[slot].pkey.key.rsa.nlen = nlen;
    g_anchors[slot].pkey.key.rsa.e = (unsigned char *)e;
    g_anchors[slot].pkey.key.rsa.elen = elen;
}

static void init_ec_anchor(int slot, const unsigned char *dn, size_t dlen,
                           int curve, const unsigned char *q, size_t qlen)
{
    g_anchors[slot].dn.data = (unsigned char *)dn;
    g_anchors[slot].dn.len = dlen;
    g_anchors[slot].flags = BR_X509_TA_CA;
    g_anchors[slot].pkey.key_type = BR_KEYTYPE_EC;
    g_anchors[slot].pkey.key.ec.curve = curve;
    g_anchors[slot].pkey.key.ec.q = (unsigned char *)q;
    g_anchors[slot].pkey.key.ec.qlen = qlen;
}

static void initialize(void)
{
    if (initialized) return;
""" + "".join(inits) + """    initialized = 1;
}

void OSTLS_B3_GetAnchors(const br_x509_trust_anchor **anchors, size_t *count)
{
    initialize();
    if (anchors) *anchors = g_anchors;
    if (count) *count = OSTLS_B3_NUM_ANCHORS;
}
"""
    header = NOTICE + f"""
#ifndef OSTLS_B3_ANCHORS_H
#define OSTLS_B3_ANCHORS_H
#include <stddef.h>
#include "bearssl_x509.h"
/* C arrays and runtime slots are generated together from one pinned PEM. */
#define OSTLS_B3_NUM_ANCHORS {len(records)}
void OSTLS_B3_GetAnchors(const br_x509_trust_anchor **anchors, size_t *count);
#endif
"""
    return source.encode("ascii"), header.encode("ascii")


def generate(pem_path, nss_path, fmt_path, out):
    require(not out.exists() and not out.is_symlink() and out.is_absolute()
            and out.resolve().is_relative_to(Path("/private/tmp")),
            "pass a new directory in private /tmp")
    pem, nss = exact(pem_path, PEM_HASH), exact(nss_path, CERTDATA_HASH)
    exact(fmt_path, LICENSE_HASH)
    records = parse_pem(pem, nss)
    source, header = emit(records)
    require(list(parse_c(source).values()) == [r["identity"] for r in records],
            "generated identities/slot order failed readback")
    checked = compare(source, pem, DATE, PEM_HASH)
    require(checked["exact_identity_multiset"] and
            checked["matching_identity_count"] == len(records), "readback count/inventory mismatch")
    checked["pem_url"] = PEM_URL
    checked["source_certdata"] = {"url":CERTDATA_URL,"sha256":CERTDATA_HASH}
    checked["license"] = {"spdx":"MPL-2.0","url":LICENSE_URL,"sha256":LICENSE_HASH}
    checked["generated_header_sha256"] = sha(header)
    checked["pem_full_der_matches_nss"] = len(records)
    checked["key_families"] = dict(Counter(r["method"] for r in records))
    with tempfile.TemporaryDirectory(dir=out.parent) as temp:
        t = Path(temp) / "verified"
        t.mkdir()
        (t / "ostls_b3_anchors.c").write_bytes(source)
        (t / "ostls_b3_anchors.h").write_bytes(header)
        (t / "ANCHOR-IDENTITIES.json").write_text(json.dumps(checked, indent=2, sort_keys=True)+"\n")
        t.rename(out)


if __name__ == "__main__":
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument("pem", type=Path)
    p.add_argument("nss_certdata", type=Path)
    p.add_argument("license", type=Path)
    p.add_argument("new_out", type=Path)
    a = p.parse_args()
    try:
        generate(a.pem, a.nss_certdata, a.license, a.new_out)
    except (OSError, ValueError) as exc:
        p.exit(1, f"generation stopped: {exc}\n")
