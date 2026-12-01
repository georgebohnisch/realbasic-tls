# Verification and release status

## MacBinary package verification

The November 24 MacBinary/ZIP was decoded and installed in a clean Mac OS
9.2.1 QEMU guest with REALbasic 5.5.5 Professional. Both public classes
registered in the IDE and in a compiled Classic PPC app. The exact binary
connected through both classes to example.com over TLS 1.3, returned a
complete chunked HTTP 200, and rejected an untrusted root on a controlled
fixture before sending application data. The build initialized its random
number generator without a manually supplied seed. These passes do not
qualify first-use randomness, physical hardware, cloned VMs, or the full
failure and concurrency matrix.

See [the API guides](GETTING-STARTED.md) and [the release gates](RELEASING.md).
The results below describe individual build stages unless noted.

## Drop-in native class prototype

One private plug-in registered `HTTPTLSSocket` and `TLSSocket` directly
in REALbasic 5.5.5 Professional on Mac OS 9.2.1 under QEMU. No BASIC
wrapper or BASIC Timer was needed. In the IDE and an independently
built Classic PPC app, the plug-in's own Timer delivered deferred
errors for all seven HTTP methods, `SendRequest`, and raw `Connect`.
Retrying from an error handler triggered a later callback rather than
recursive delivery. Canceling or releasing the last reference suppressed
late callbacks.

The offline build verified the failure paths with networking and seeding
disabled. A second private build used the same native classes and plug-in
Timer to pass authenticated TLS 1.3 on controlled loopback peers in both
runtimes. The peer saw all seven named HTTP methods, generic GET with a
404 response, a binary POST, and a deliberately truncated response.
The raw TLS class exchanged an exact binary payload. These tests used
a private trust anchor and freshly provisioned lab entropy for each run.

The same build also passed the HTTP request matrix and exact raw binary
echo in a standalone Classic PPC app against TLS 1.2-only loopback peers.
For the raw test, the peer allowed the reconnect needed to complete the
TLS 1.2 fallback. Both classes rejected separate TLS 1.0-only and TLS
1.1-only peers before any application data. Independent controls verified
that each peer could negotiate its advertised legacy protocol. This is
protocol-floor evidence for the private build, not for a packaged release.

The native HTTP wire fixture reported status and length through a
private test event. It did not verify the public `PageReceived`
Dictionary, automatic first-run seeding, or a distributable artifact.

A separate offline probe populated built-in Dictionaries from native
code. A typed callback fixture then delivered 128 populated Dictionaries,
URL/status, and a byte-exact body containing NUL and 0xFF in both the IDE
and standalone PPC. The test retained earlier values after native
temporary references were released. This establishes the offline
callback and ownership behavior; it does not test event delivery from
the asynchronous HTTPS transport.

The following bundled native candidate passed the live asynchronous
`PageReceived` wire matrix in the Classic IDE on the controlled TLS 1.3
peer. It verified all seven methods, an empty HEAD response, empty HTTP
204 with no Content-Length, 404 as a completed response, Error on
truncation, and binary content. Header keys are lowercase, the first
duplicate wins, empty values are preserved, and Set-Cookie is omitted.
The program retained an earlier header Dictionary across later callbacks
and the raw class passed its simultaneous binary echo. The same wire
matrix also passed in an independently built standalone Classic PPC app, with the IDE closed and the external plug-in parked.
Before the separate seeded run, that app's offline no-seed check
returned Error(2010) on both public classes. This is a private lab
build, not a shipping configuration.

The same standalone build rejected wrong-name, untrusted, and expired
certificates in both classes. All six controlled handshakes ended before
application data. See [the asynchronous native test record](../experimental/native-classes/sdk/ASYNC-PAGE.md)
for the exact cases and independent controls.

## Earlier paired wire evidence (BASIC wrappers)

On November 23, 2026, both BASIC-wrapped public classes ran together in the REALbasic
5.5.5 Professional IDE and in a separately compiled Classic PPC app with
the IDE closed, on Mac OS 9.2.1 in QEMU:

- The private paired build passed authenticated TLS 1.3 against
  controlled endpoints. All seven named HTTP verbs and a generic GET
  passed; POST, PUT, and PATCH used ASCII bodies. A complete HTTP 404
  reached `PageReceived`, and a truncated response raised `Error`.
- `TLSSocket` exchanged an exact binary payload containing NUL and FF,
  rejected a wrong certificate name before receiving plaintext, and
  treated bare TCP EOF as unauthenticated.
- A separate no-seed paired build refused connections in both runtime
  modes. Native raw TLS 1.2 binary echo also passed separately, but the
  paired TLS 1.3 build did not verify TLS 1.2 or fallback.

The paired live tests used a private trust anchor and one-time host
entropy. A production Classic seed path, current public trust bundle,
real-hardware verification, and an exact installable artifact with
reviewed distribution rights remain open. Physical Classic Macs and
QEMU are both intended targets; the tested version is not a claim of
support for all REALbasic or Classic Mac OS versions. See
[the detailed Classic verification](CLASSIC-VERIFICATION.md) and
[the release criteria](RELEASING.md).

## Historical HTTPS prototype

Before the current neutral rename, on Mac OS 9.2.1 with REALbasic 5.5.5
Classic, the historical prototype loaded and
both the IDE-launched and compiled standalone Classic PPC test, with the
IDE closed, independently showed:

- Google /robots.txt: HTTP 200, 12,510 bytes, suite 0x1303 (TLS 1.3
  ChaCha20-Poly1305), adapter=0, TLS=0, begins User-agent: *.
- expired.badssl.com: no HTTP response, empty body, X.509 validation
  error BR_ERR_X509_EXPIRED (54). TLS verification was not bypassed.

This proves a narrow live path, not comprehensive protocol compliance.
The first two builds importing base CarbonLib failed at launch with
dsBadLibrary 1010. Classic import ordering fixed that startup issue.
The separately built TLS floor proof also returned HTTP 200 from a
TLS 1.2 endpoint, preserved the 1.3 success and rejected an expired
certificate. Do not treat those earlier results as an execution test of
the renamed transport, new async hooks, or class façade.

### Original GET prototype limits

One synchronous GET operation at a time, cooperative UI yielding but
high poll counts; public sample allowlist; domain same as SNI; port 443.
64 KiB body, 8 KiB header, 60-second overall timeout. Only 2xx responses
framed by one Content-Length and identity encoding, no redirects,
chunked/compressed/EOF-delimited responses, auth or private data.
Return currently overloads empty body for error versus empty success;
The bridge status helper returns diagnostic text, not a stable result contract.
Guest clock and trusted roots affect certificate verification.
Entropy has no enforced first-boot seed-quality gate; do not rely on
this prototype for user data. A positive request does not establish
entropy quality. Compatibility outside the tested PPC guest is unknown.

## Audited non-fixture no-MSL candidate

The Classic PPC link was audited against 148 ordered inputs, with no MSL
archive/member attribution and 118 dated 2026-11-05 anchors. All linked
anchor DN/public-key arrays matched the generated source. The exact
PLPC resource was found unchanged in a standalone app. Independent
source reconstruction reproduced all 208 input file hashes. This is
not positive end-to-end validation against the default public trust table
or acceptance of an installable release image.

### TLS 1.3 ticket-discard candidate

The later default-trust Classic PPC link uses 149 ordered inputs, includes
the audited ticket parser call, retains the same 118 roots and does not
link MSL archive objects. The source generator reproduced its exact 210
inputs. A separate private-CA fixture build passed zero- and two-ticket
TLS 1.3 HTTP/raw cases in the Classic IDE and a standalone PPC app.
That is not default-trust positive runtime, download-install acceptance. Complete authenticated tickets are discarded;
no resumption and no fragmented post-handshake message support. See the
[audited recipes](../release/nomsl/README.md#audited-tls-13-ticket-discard-candidate) for the source/fixture
distinction.

### Bounded HTTP/1.1 chunked-response candidate

The later default-trust no-MSL candidate reproduces 210 audited inputs
and has 149 ordered link entries. Native inspection verifies the actual
chunked parser calls and that the same 118 root records and ticket-discard
handler remain in the binary. Host mocks pass bounded fragmented inputs
and adverse framing. The native link audit is not default-trust positive
runtime or clean download-install acceptance.

## Release verification still needed

1. Verify the release candidate enforces TLS 1.2 or later on every
   BearSSL path, including any TLS 1.3 fallback; disabling TLS 1.3 alone
   is not a minimum-version control. Keep the same strict trust,
   certificate date and hostname checks. Review and enforce a fail-closed
   entropy policy for first boot and seed persistence; if it cannot be
   established, keep the release experimental and no-secret.
2. Extend exact-package testing of public async methods and events.
   Cover cancel/reuse, simultaneous sockets, disposal and reentry, timeout,
   valid empty responses, and unsupported framing. The internal timer
   pumps both classes; applications do not call Start or Poll.
3. Retain fail-closed bounded framing. Re-run strict chunked regression
   on the exact release candidate and package, including worst-case inputs,
   before expanding public-host support. Optional redirects require their own revalidation and
   explicit policy; no automatic credential forwarding or downgrade.
4. Test controlled TLS 1.0/1.1 refusal and 1.2/1.3 success, hostname
   mismatch, unknown trust, expiry, clock/seed failures, malformed/large
   responses, timeouts, cancellation, and repeat use. Test native Classic
   PPC guest / standalone, then independently built clean environment
   and a real Classic PPC machine if available.
5. Verify embedded SDK and runtime redistribution rights and dependency
   notices. The project MIT grant covers original materials only.
   Only then prepare a fork-preserving versioned distribution and verify
   its exact downloadable artifact in a fresh guest. Publish only with
   separate authorization.

## Previously installed Classic GET build

The earlier GET-only CodeWarrior project built with zero
errors; the focused TLS-floor relink reported 1,733 duplicate-stub
warnings. It loaded in the REALbasic 5.5.5 Classic IDE. Its native stepping demo verified:

- Begin/Poll/Body: Google robots.txt returned completion=1 and HTTP 200,
  12,510 bytes, TLS 1.3 suite 0x1303.
- Expiry: completed with native failure=-1, no HTTP, zero body,
  and BearSSL X.509 expiry error 54.
- Cancellation: Begin returned 0, Cancel returned 1, and a subsequent
  Poll returned -1, with no stale operation left active.

The included native stepping smoke uses a tight polling loop solely
as a small regression. A production-style Timer, the staged
HTTPTLSSocket class event flow, headers and non-2xx migration
behavior have not yet been verified. The neutral standalone application
has not been built. The prior floor-proof variant's TLS 1.2 runtime
success is separate. See the native class prototype above for later
TLS 1.0/1.1-only refusal tests.


## Source tranche: seven methods (host mocks only)

The canonical source now builds GET, POST, HEAD, PUT, PATCH, DELETE and
OPTIONS requests, with bounded headers and exact byte lengths for
POST/PUT/PATCH. Host sanitizer tests cover statuses 3xx/4xx/5xx,
HEAD/204/205/304, framed identity payloads, negative request grammar and
framing, partial reads/writes, and mock TLS rejection before write.
Redirects are not followed. Chunked and close-delimited bodies remain
unsupported. The native bridge and BASIC class recipe are staged code,
not a native guest verification. The prior installed GET binary is
unchanged. Non-GET requests in this tranche were tested only with
mock transport. No JSON parser in this project.

## Renamed HTTPS bridge on Mac OS 9

On November 20, 2026 (UTC), the exact short-name bridge rebuilt in
CodeWarrior and loaded in REALbasic 5.5.5 Classic on Mac OS 9.2.1
(PowerPC guest). In the IDE, a live GET returned HTTP 200, 12,510 body
bytes and 670 header bytes over TLS 1.3 (`0x1303`). The cancel check
returned begin=0, cancel=1, then poll=-1 with no request pending.

A separately named compiled Classic PPC application, with the IDE
closed, repeated the successful GET and rejected the expired test
certificate (X.509 error 54, no HTTP response, no body). An earlier
connection timeout was not counted as a certificate check. Neither
test exercised the public `HTTPTLSSocket` event facade or live non-GET
traffic. The original prototype is retained as a fallback.

## Public HTTPS class with scripted transport

The complete `HTTPTLSSocket` class, timer, and event-handling subclass
compiled and ran in REALbasic 5.5.5 Classic on Mac OS 9.2.1. This run
used the earlier offline fixture; it did
not connect to the network.

| Class method | Fixture result |
| --- | --- |
| `Get` | HTTP 200 |
| `Post` | HTTP 200 |
| `Head` | HTTP 200, empty body |
| `Put` | HTTP 204, empty body |
| `Patch` | HTTP 200 |
| `Delete` | Expected HTTP 404 via `PageReceived` |
| `Options` | HTTP 200 |

The suite also exercised `SendRequest`, configuring and clearing
headers, setting request content, `Cancel` followed by reuse, and
`Error` for invalid input and truncated content. A dummy
`TLSSocket` class showed that both public names could coexist
with the two built-in classes. It was only a name check, not
an implementation or runtime test of the raw socket.

The same HTTP matrix also passed in a compiled Classic PPC app with
the IDE closed, including an explicit idle-cancel check in addition to
active cancellation and reuse. See [the Classic verification matrix](CLASSIC-VERIFICATION.md)
for the exact method, event, and rebuild coverage.

## Public HTTPS class with native transport

In REALbasic 5.5.5 Classic on Mac OS 9.2.1, the actual public
`HTTPTLSSocket` class passed a live GET through the native plug-in
both in the IDE and in a compiled Classic PPC app with the IDE closed.
`PageReceived` carried HTTP 200, 12,510 bytes, and parsed response
headers. The negotiated TLS 1.3 cipher suite was `0x1303`.

Both builds also exercised cancel/reuse and raised `Error` without an
HTTP response for an expired certificate (BearSSL 54) and a hostname
mismatch (BearSSL 56). The standalone harness passed with its memory
partition set to 8 MiB minimum and 16 MiB preferred; that is a tested
configuration, not a universal minimum. This earlier test was GET-only;
see the current paired evidence above for live non-GET and raw coverage.
