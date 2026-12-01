# One release: HTTPS requests and an encrypted client socket

One plug-in contains both public classes. The complete native references
are [HTTPTLSSocket](API.md) and [TLSSocket](TLS-SOCKETS.md). They follow the
conventions of REALbasic's `HTTPSecureSocket` and `SSLSocket` without
replacing them or promising drop-in compatibility.

Both classes register natively. The HTTP socket uses
`PageReceived`, `Error(Code)`, and `Cancel`; it does not expose
`Connected` or `Disconnect`. Raw TLS has `Connected`, `DataAvailable`,
parameterless `Error`, and both `Close` and `Disconnect`. No BASIC wrapper
or manual event pumping is required.

The acceptance plan below is for maintainers. A design item is not a
compatibility claim. See [verification results](STATUS.md) and
[the exact-artifact matrix](RELEASE-TEST-MATRIX.md) for the current evidence.

## Architecture and acceptance order

1. Shared, profiled macTLS engine; immutable per-connection settings
   (network address/port, explicit verified DNS identity, transport
   budget, TLS floor, ALPN). HTTP requests retain http/1.1; raw sockets
   omit ALPN by default, with no HTTP behavior. Both TLS 1.2 and 1.3
   upstream paths presently hardcode HTTP ALPN. Add a per-connection
   profile in BOTH paths and verify actual offered/accepted ALPN before
   enabling the adapter. Never route raw through the existing HTTP wrapper.
2. Use one refcounted Open Transport provider with independently owned
   connection objects; isolate per-instance buffers, timers/errors and
   cancel/close lifecycle. Make authentication errors terminal, never a
   retry with weaker protocol. Rate-limit Timer budget and avoid callbacks
   after disposal; leave public methods/events on the ordinary class.
3. Keep HTTP/1.1 formatting/framing, status/headers and request lifecycle
   above verified stream API. Keep current positive/expired regression;
   add asynchronous Get → PageReceived/Error through the actual class,
   404 ordinary status, bounded malformed-response tests and cancel.
4. Wire raw native backend only after profile and closure gates. Emit
   Connected only after verified TLS. The pinned engine conflates bare
   FIN and authenticated close_notify, and its TLS 1.3 close path does
   not send a close alert. Until fixed, classify remote EOF as unverified
   (potential truncation), never clean completion, and don't advertise
   local graceful closure or send-drain signals. Validate peer close,
   partial reads/writes, reentrancy, close/cancel and per-instance states
   with deterministic tests and a controlled no-secret fixture.
5. Verify controlled TLS 1.0 and 1.1 refusal and 1.2/1.3 success,
   hostname/expiry/trust rejection, entropy on first boot, session
   resumption policy, clean Classic fresh build and standalone. Verify
   raw binary echo through the same TLS core, no proxy, no credentials.
   Finish rights review, documentation and fork-preserving packaging.
   An HTTPS-only milestone is not a release.

The experimental/raw-tls code provides a C89 **source-only seam**, not an
installed plugin API. It refuses any backend that does not explicitly provide raw no-ALPN,
TLS 1.2 floor, and verified DNS identity. Mock tests cover that refusal,
hostname/port validation, two independent instances, initial pending state,
Connected-once, partial writes, read/write caps, failed certificate
state, unknown EOF, single terminal event, and idempotent disposal.
That early seam alone proves no native connection or event parity. Later
native builds have separate IDE, standalone, and wire evidence in [Status](STATUS.md).


## Cipher policy gate (separate from protocol floor)

The current pin offers TLS 1.3 suites 0x1303 and 0x1301 (ChaCha20-
Poly1305/SHA-256 and AES-128-GCM/SHA-256). Its mixed handshake also
offers four TLS 1.2 ECDHE AEAD suites: 0xCCA9 and 0xCCA8 (ECDSA and RSA
with ChaCha20-Poly1305), and 0xC02B and 0xC02F (ECDSA and RSA with
AES-128-GCM). The separate pure TLS 1.2 engine still initializes the
broad historical BearSSL profiles, rather than explicitly restricting
that retry to those four suites. Minimum protocol version does not
enforce a cipher suite policy.

Before either surface ships, set those same four suites explicitly
on every native TLS 1.2 application path, normal/fallback/raw, and run
positive and negative suite fixtures in PPC Classic. Strong-only
fixtures should succeed; CBC-, 3DES- or static-RSA-only fixtures should
not negotiate. Keep 1.3 acceptance and certificate failures in the
matrix. Do not promise AES-256 or SHA-384 under the pinned PPC
implementation. This is documentation only, not a binary change.

## Session resumption gate

Disable both session caches for the initial release. The pin keys the
TLS 1.3 ticket cache only by host and the TLS 1.2 cache by host and port.
Any future resumption design must bind the verified DNS identity, port,
ALPN/connection profile, and relevant trust and security policy. Test
profile separation before enabling resumption on either surface.
