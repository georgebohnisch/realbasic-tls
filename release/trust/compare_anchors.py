#!/usr/bin/env python3
"""Compare pinned macTLS trust anchors to a local PEM; never change trust data."""

import argparse
import base64
from collections import Counter
import hashlib
import json
from pathlib import Path
import re

LIMIT = 8 * 1024 * 1024
CURVES = {
    "BR_EC_secp256r1": ("2a8648ce3d030107", 65),
    "BR_EC_secp384r1": ("2b81040022", 97),
    "BR_EC_secp521r1": ("2b81040023", 133),
}
RSA = bytes.fromhex("2a864886f70d010101")
EC = bytes.fromhex("2a8648ce3d0201")
CONSTRAINTS = bytes.fromhex("551d13")
NAME_CONSTRAINTS = bytes.fromhex("551d1e")
PEM = re.compile(rb"-----BEGIN CERTIFICATE-----\s*([A-Za-z0-9+/=\s]+?)-----END CERTIFICATE-----")


def require(ok, why):
    if not ok:
        raise ValueError(why)


def sha(data):
    return hashlib.sha256(data).hexdigest()


def bounded_file(path):
    with path.open("rb") as f:
        data = f.read(LIMIT + 1)
    require(0 < len(data) <= LIMIT, f"{path.name}: file is empty or exceeds {LIMIT} bytes")
    return data


def der_items(data):
    """Shallow DER read, sufficient for public subject, SPKI and extension flags."""
    pos = 0
    while pos < len(data):
        start = pos
        require(len(data) - pos >= 2, "truncated DER tag or length")
        tag, n = data[pos:pos + 2]
        pos += 2
        require(tag & 31 != 31, "unsupported high DER tag")
        if n >= 128:
            width = n & 127
            require(1 <= width <= 4 and len(data) - pos >= width, "invalid DER length")
            require(data[pos] != 0, "nonminimal DER length")
            n = int.from_bytes(data[pos:pos + width], "big")
            require(n >= 128, "nonminimal DER length")
            pos += width
        end = pos + n
        require(end <= len(data), "truncated DER value")
        yield tag, data[pos:end], data[start:end]
        pos = end


def sequence(data):
    items = list(der_items(data))
    require(len(items) == 1 and items[0][0] == 0x30, "expected one DER sequence")
    return list(der_items(items[0][1]))


def identity(dn, kind, key_parts, ca):
    require(len(dn) > 2 and dn[0] == 0x30, "missing subject DN")
    key = kind.encode("ascii") + b"\0" + b"".join(len(p).to_bytes(4, "big") + p for p in key_parts)
    return sha(dn), kind, sha(key), "CA" if ca else "not-CA"


def rsa_part(raw, der=False):
    require(bool(raw) and (not der or raw[0] < 128), "missing or negative RSA integer")
    if der and len(raw) > 1 and raw[0] == 0:
        require(raw[1] >= 128, "nonminimal DER RSA integer")
    value = raw.lstrip(b"\0")
    require(bool(value), "zero RSA integer")
    return value


def ec_parts(curve_hex, point):
    lengths = dict(CURVES.values())
    require(curve_hex in lengths, "unsupported EC curve")
    require(len(point) == lengths[curve_hex] and point[0] == 4, "unsupported EC point encoding")
    return bytes.fromhex(curve_hex), point


def cert_identity(cert):
    fields = sequence(cert)
    require(len(fields) == 3 and [i[0] for i in fields] == [0x30, 0x30, 0x03], "bad certificate envelope")
    tbs = list(der_items(fields[0][1]))
    if tbs and tbs[0][0] == 0xA0:
        tbs = tbs[1:]
    require(len(tbs) >= 6 and [i[0] for i in tbs[:6]] == [0x02, 0x30, 0x30, 0x30, 0x30, 0x30],
            "bad TBSCertificate fields")
    algorithm, bits = list(der_items(tbs[5][1]))
    require(algorithm[0] == 0x30 and bits[0] == 0x03 and bits[1][:1] == b"\0", "invalid SPKI")
    alg = list(der_items(algorithm[1]))
    require(bool(alg) and alg[0][0] == 0x06, "missing public-key OID")
    if alg[0][1] == RSA:
        require(len(alg) == 1 or (len(alg) == 2 and alg[1][:2] == (0x05, b"")), "invalid RSA parameters")
        parts = sequence(bits[1][1:])
        require(len(parts) == 2 and all(i[0] == 0x02 for i in parts), "invalid RSA public key")
        kind, key = "RSA", [rsa_part(i[1], der=True) for i in parts]
    elif alg[0][1] == EC:
        require(len(alg) == 2 and alg[1][0] == 0x06, "missing EC named curve")
        kind, key = "EC", ec_parts(alg[1][1].hex(), bits[1][1:])
    else:
        raise ValueError("unsupported public-key OID")
    ca = False
    seen = set()
    extension_blocks = [item[1] for item in tbs[6:] if item[0] == 0xA3]
    require(len(extension_blocks) <= 1, "duplicate extension block")
    for ext_block in extension_blocks:
        for ext in sequence(ext_block):
            require(ext[0] == 0x30, "invalid extension")
            items = list(der_items(ext[1]))
            require([i[0] for i in items] in ([0x06, 0x04], [0x06, 0x01, 0x04]), "bad extension fields")
            oid = items[0][1]
            require(oid not in seen, "duplicate extension")
            seen.add(oid)
            if oid == CONSTRAINTS:
                flags = sequence(items[-1][1])
                if flags and flags[0][0] == 0x01:
                    require(flags[0][1] in (b"\0", b"\xff"), "bad basicConstraints CA flag")
                    ca = flags[0][1] == b"\xff"
    return identity(tbs[4][2], kind, key, ca), NAME_CONSTRAINTS in seen


def parse_c(data):
    source = data.decode("ascii")
    source = re.sub(r"/\*.*?\*/|//[^\n]*", "", source, flags=re.S)
    arrays = {}
    literal = r"0[xX][0-9a-fA-F]{2}"
    for name, body in re.findall(r"static\s+const\s+unsigned\s+char\s+(TA\d+_\w+)\s*\[\s*\]\s*=\s*\{(.*?)\}\s*;", source, flags=re.S):
        require(name not in arrays and re.fullmatch(rf"\s*{literal}(?:\s*,\s*{literal})*\s*,?\s*", body), "unsupported or duplicate anchor byte array")
        arrays[name] = bytes(int(b, 16) for b in re.findall(literal, body))
    flags = re.findall(r"g_anchors\[slot\]\.flags\s*=\s*([^;]+);", source)
    require(flags == ["BR_X509_TA_CA", "BR_X509_TA_CA"], "unrecognized anchor flags")
    records = {}
    used = set()

    def extract(args, suffix, slot):
        expected = f"TA{slot}_{suffix}"
        require(args == [expected, f"sizeof {expected}"] and expected in arrays and expected not in used,
                f"anchor {slot}: inconsistent {suffix} array reference")
        used.add(expected)
        return arrays[expected]

    for method, argstr in re.findall(r"\binit_(rsa|ec)_anchor\s*\(\s*([0-9]+\s*,[^;]+?)\)\s*;", source):
        parts = [" ".join(p.split()) for p in argstr.split(",")]
        slot = int(parts[0])
        require(len(parts) == (7 if method == "rsa" else 6) and slot not in records,
                "unsupported or duplicate anchor initializer")
        dn = extract(parts[1:3], "DN", slot)
        if method == "rsa":
            key = [rsa_part(extract(parts[3:5], "RSA_N", slot)),
                   rsa_part(extract(parts[5:7], "RSA_E", slot))]
        else:
            require(parts[3] in CURVES, "unsupported anchor EC curve")
            key = ec_parts(CURVES[parts[3]][0], extract(parts[4:6], "EC_Q", slot))
        records[slot] = identity(dn, method.upper(), key, True)
    require(len(re.findall(r"\binit_(?:rsa|ec)_anchor\s*\(", source)) == len(records) + 2 and records and set(records) == set(range(len(records))) and used == set(arrays),
            "missing, noncontiguous, or unused source anchors")
    return records


def compare(anchor_data, pem_data, date, expected_pem_sha256=None):
    pem_hash = sha(pem_data)
    if expected_pem_sha256 is not None:
        require(pem_hash == expected_pem_sha256.lower(), "PEM SHA-256 differs from expected digest")
    source = parse_c(anchor_data)
    certs = list(PEM.finditer(pem_data))
    require(certs and len(certs) == pem_data.count(b"-----BEGIN CERTIFICATE-----") == pem_data.count(b"-----END CERTIFICATE-----"), "missing or malformed PEM certificate block")
    by_identity = {}
    errors = []
    constrained = []
    for i, match in enumerate(certs, 1):
        der = base64.b64decode(b"".join(match[1].split()), validate=True)
        fingerprint = sha(der)
        try:
            key, name_constraints = cert_identity(der)
        except ValueError as e:
            errors.append({"pem_entry": i, "certificate_sha256": fingerprint, "reason": str(e)})
            continue
        by_identity.setdefault(key, []).append(fingerprint)
        if name_constraints:
            constrained.append(fingerprint)
    src = Counter(source.values())
    pem = Counter({key: len(values) for key, values in by_identity.items()})

    def description(key):
        return dict(zip(("subject_der_sha256", "key_type", "public_key_sha256", "anchor_flag"), key))

    def expanded(counts):
        return [{**description(key), "count": count} for key, count in sorted(counts.items())]

    return {
        "format_version": 1,
        "input_pem_date_declared": date,
        "pem_sha256": pem_hash,
        "anchor_source_sha256": sha(anchor_data),
        "source_anchor_count": len(source),
        "pem_certificate_count": len(certs),
        "matching_identity_count": sum((src & pem).values()),
        "exact_identity_multiset": src == pem and not errors,
        "missing_from_pem": expanded(src - pem),
        "extra_in_pem": expanded(pem - src),
        "unparsed_pem_entries": errors,
        "pem_certificates_with_embedded_name_constraints": sorted(constrained),
        "source_anchors": [{"slot": slot, **description(key),
                            "matching_certificate_sha256": sorted(by_identity.get(key, []))}
                           for slot, key in sorted(source.items())],
    }


def main():
    from datetime import date

    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument("--anchors", type=Path, required=True)
    p.add_argument("--pem", type=Path, required=True)
    p.add_argument("--pem-date", type=date.fromisoformat, required=True, help="independently documented snapshot date")
    p.add_argument("--pem-sha256", help="optional independently trusted expected SHA-256")
    args = p.parse_args()
    try:
        result = compare(bounded_file(args.anchors), bounded_file(args.pem),
                         args.pem_date.isoformat(), args.pem_sha256)
    except (ValueError, OSError) as e:
        p.exit(2, f"comparison stopped: {e}\n")
    print(json.dumps(result, indent=2, sort_keys=True))
    return 0 if result["exact_identity_multiset"] else 1


if __name__ == "__main__":
    raise SystemExit(main())
