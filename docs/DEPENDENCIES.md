# Dependencies and notices

This candidate carries the dated CA source/data and original runtime compatibility
code, not the vendor toolchain, SDK, or full macTLS/BearSSL source trees. Each retains its own
notice and rights. A privately generated build kit is not a release item.

- macTLS: use [our fork at `36596d3`](https://github.com/georgebohnisch/macTLS/tree/36596d300673d811cd11747e681bcd8ec907850c) for builds.
  The original [macTLS project](https://github.com/ptrickyy/macTLS) is by Patrick Britton.
  Its root MIT license covers macTLS-authored code only.
- BearSSL: upstream revision
  7bea48e5e850ab4cafbe68d3765cdaba13a86d6f, vendored in that precise
  macTLS checkout. BearSSL MIT notice: bearssl/LICENSE.txt.
- Certainly: https://github.com/minorbug/certainly, Matt Baker, MIT.
  Notice retained in pinned macTLS THIRD_PARTY_NOTICES.md; applies to
  adapted TLS 1.3 handshake, key schedule, and record modules.
- Certificate data: pinned ostls_b3_anchors.c describes 121 Mozilla
  CCADB roots generated via BearSSL brssl from curl.se/cacert.pem.
  macTLS excludes these data from its root license. Before distribution,
  review associated notices, update and removal process, and differences
  from the repository regeneration script. The [offline provenance check](../experimental/trust/README.md)
  found all 121 represented trust-anchor identities match the hash-verified
  May 14, 2026 curl archive. This does not establish browser-equivalent
  name constraints or approve those historical roots for a current release.
  That historical snapshot is not the present candidate. The
  [dated 2026-11-05 refresh](../release/trust/NOTICE.md) has 118 anchors
  and preserves Mozilla NSS provenance, MPL text and corresponding
  source. It is not a reproduction of browser trust policy.
  **Do not run the pinned `tools/regenerate_anchors.sh`.** It fetches ten
  roots and rewrites the static arrays without regenerating the
  121-entry initializer, so it does not reproduce the verified bundle.
  Do not substitute today's download for the identified historical
  identity set. For any replacement, use a separately versioned,
  dated PEM bundle, record its source URL, date and SHA-256, retain
  applicable MPL notices and corresponding source, and generate the
  arrays, initializer and count together from that input. Verify
  deterministic output and rerun positive and certificate-rejection
  tests before use.
- REALbasic/CodeWarrior/Apple SDKs, glue, stubs and runtime libraries:
  obtain and use locally under applicable terms. No bundle/sublicense
  assumed. Before any plugin binary distribution, separately establish
  the binary distribution rights for embedded SDK glue and linked runtime
  components; source-only staging does not establish those rights.

The original wrapper, adapter, staging tooling, documentation and
examples are licensed under the [MIT License](../LICENSE). The MIT
license does not relicense any third-party code or certificate data.
Private build kits and vendor materials are not distribution artifacts.
