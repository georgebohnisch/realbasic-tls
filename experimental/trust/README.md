# Offline comparison of the historical root bundle

`compare_anchors.py` checks the subject DER, RSA modulus/exponent or EC
curve and point, and CA status that the pinned macTLS C source represents.
It reports exact input hashes, matching/missing/additional identities, slot
order, duplicates, and unrecognized certificates. It does not modify anchors
or decide what to trust. It consumes the pinned C layout, not arbitrary C
programs, and prints a private diagnostic manifest to stdout.

The macTLS tree's latest anchor rewrite is
`a44d975af839bb6a3627546bba93ac5eb44f945a` (May 25, 2026).
The [curl CA archive](https://curl.se/docs/caextract.html) shows May 14, 2026
as the nearest preceding dated 121-certificate snapshot. August and
September also have 121 certificates, so the count is not provenance.
The authoritative [May 14 PEM](https://curl.se/ca/cacert-2026-05-14.pem)
matched all **121 of 121** represented identities with no extra, missing,
or unparsed entries. The PEM SHA-256 matches the [archive sidecar](https://curl.se/ca/cacert-2026-05-14.pem.sha256):
`86a1f3366afac7c6f8ae9f3c779ac221129328c43f0ab2b8817eb2f362a5025c`.
The tested C source SHA-256 is
`2348bc2162ae8efd0b1dbc2ca2ac63b0281c7e3f79a56a92ba74e989a7c796c9`.
This establishes represented trust-anchor equivalence, not the historic
input's file bytes, current policy or release approval.

1. Obtain the file from the authoritative dated archive and its published
   SHA-256 through a trusted path. Verify and retain the exact PEM bytes,
   dated source URL, and applicable original notices. Do not substitute the
   current rolling `cacert.pem` for a dated candidate.
2. From an independently verified checkout of macTLS
   `36596d300673d811cd11747e681bcd8ec907850c`, run:

   ```sh
   python3 experimental/trust/compare_anchors.py \
     --anchors /path/to/pinned-macTLS/os9/ostls_b3_anchors.c \
     --pem /path/to/cacert-2026-05-14.pem \
     --pem-date 2026-05-14 --pem-sha256 "$EXPECTED_PEM_SHA256" \
     > /private/path/anchor-comparison.json
   ```

   Exit 0 means equivalent represented identities including duplicates; 1
   means non-match or an unsupported cert entry; 2 means malformed input,
   unsupported source layout, or hash/read failure. The date is declared
   __by the operator__, not inferred from a certificate or filesystem.
3. Source stores DER subject and public-key material, not the whole
   certificate. Reissued certs with the same DER subject, key, and CA flag
   cannot be distinguished solely by the C arrays. The report tracks full
   certificate fingerprints for matching PEM entries, but an identity
   match is evidence for the dated-input hypothesis, not proof of the
   historical input file's byte-for-byte identity.

This is not a certificate verification library. An identity match does not
check date validity, certificate path policy, revocation, issuer trust,
Mozilla trust bits, or the source generator's exact array output. The report
notes embedded `nameConstraints` extensions separately; curl notes its PEM
conversion omits restrictions applied by Firefox outside the certificates.
Neither this comparison nor a regenerated PEM makes the result
Firefox-equivalent. Before distribution, review which constraints and roots
are actually retained, retain applicable [MPL source and notices](https://www.mozilla.org/en-US/MPL/2.0/),
and record a deterministic generation and update procedure. Do not run
the pinned tree's old regeneration script over the 121-slot table.

## Host tests

```sh
PYTHONDONTWRITEBYTECODE=1 python3 -m unittest discover -s experimental/trust -v
```

The synthetic suite uses disposable OpenSSL RSA and ECC certificates. Tests
cover identity equivalence, extra entries and duplicate counting, different
keys under the same subject, differing CA flags, incorrect input hashes, and
malformed certificates. No fixture keys are written into the repository.
