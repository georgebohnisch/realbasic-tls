# Native PageReceived integration proof (private lab)

Exact V2 source: NativeSockets.cpp SHA-256
`198d9b9921d0130a9603556d435cf78e718c4ebc691f49e68428777c7f77d82b`
(normalized LF). The cold guest source and BASIC fixture matched their
staged byte manifests; the linked Classic resource was PLPC/128. Build
in a private CodeWarrior 8.3 Classic PPC target with the local SDK, one
PluginEntry, and `core/http_fields.c` added to the other required sources.
Do not include a BASIC polling helper. The public callback uses a fresh
native Dictionary and native-owned Timer; no LabHTTPCompleted event.

## What passed

Mac OS 9.2.1, REALbasic 5.5.5 Classic: the IDE and a separately built
Classic PPC application (IDE closed, external plugin folder parked)
each passed 11 actual HTTP/1.1 over TLS 1.3 loopback transactions and
the raw exact authenticated 18-byte binary echo. The controlled
incorrect raw routing tuple was rejected before a second connection.
Each environment used its own fresh one-shot host CSPRNG lab cartridge.
The matching peer independently observed every request, negotiated
protocol, HTTP ALPN, absence of TLS resumption, and exact test bytes.

- GET, POST, HEAD, PUT, PATCH, DELETE, and OPTIONS arrived using the
  right method, and each returned its expected status/body through
  public `PageReceived`.
- HEAD returned a valid empty BASIC String. HTTP 204 also returned a
  valid empty String and an independently retained header Dictionary
  without a Content-Length header. A zero-byte Classic string is nil
  at the C SDK boundary and is not an allocation failure.
- A generic GET returned the complete HTTP 404 entity via PageReceived
  rather than Error. Stated-length truncation instead sent Error(-22)
  with no PageReceived. Binary response and request octets were
  preserved, including 0x00 and 0xFF.
- Callback tests verified URL, status, and binary bodies, lowercase
  field keys, SP/HTAB trimming, first case-insensitive duplicate wins,
  empty-valued headers, and omitted Set-Cookie. BASIC kept the
  previous mutated Dictionary alive; a new independent Dictionary
  was delivered each time. Requests started from the callback received
  a later callback after the method had returned.
- The same independent app, fully offline and unseeded, returned
  Error(2010) for both public classes.

The response field visitor is bounded to 8 KiB, validates before
exposing output, and drops rather than exposes a partial Dictionary
on a construction error. It does not implement a cookie jar or merge
duplicate values. Host C89 and ASan/UBSan tests cover malformed bytes,
empty fields, duplicates/cookies, visitor failure, and the maximum
2048-field input. Earlier exact-artifact TLS 1.2 and obsolete-only
protocol results are separate from this V2 callback proof; see
LAB-WIRE.md.

## Certificate controls on the same standalone binary

With the IDE closed and external plugin parked, each of the two classes
returned Error(2012) for each distinct local test: wrong SAN on a currently
valid leaf signed by the trusted fixture CA, a valid-name self-signed
untrusted leaf, and an expired valid-name leaf signed by the fixture CA.
For all six attempted TLS handshakes the independently logging TLS 1.3
peers recorded EOF before completing the handshake, with no HTTP or raw
application bytes. These are certificate failures on the permitted route,
distinct from the separate wrong-routing-tuple test.

The wrong-SAN peer completed an independent hostname-verifying positive
control using the leaf's alternate name. The untrusted leaf completed
an independent control with that specific leaf trusted only by the host
control client. The expired leaf passed trusted-name/path validation at a
historical instant within its dates and failed expiration validation at
current time. The tested app's trust or clock were not weakened or
modified; a fresh private seed was used per negative boot.

## Release boundary

The ordinary build remains fail closed with no shipping transport
readiness. This private lab uses a restricted route, fixture trust,
and externally seeded test media; it must not ship. No new runtime
helper is required for the public event itself. A supported automatic
first-use entropy provider, release trust and exact binary rights
review, callback exception-unwinding proof, physical Classic hardware
verification, and an independently validated final package are not
implied by these tests.
