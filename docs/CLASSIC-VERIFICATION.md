# Classic Mac OS verification notes

These are reproducible records for individual prototype and lab builds.
For verification of the MacBinary package, see [current verification](STATUS.md).
For code you can use in an application, start with the [API guides](GETTING-STARTED.md).

The commands below record local QA procedures. The historical fixture and
BASIC project generators they reference are not part of the public source
export. Use the [audited source build](BUILD.md) to reproduce the plug-in
and the API guides to make a standalone test project.

This is maintainer QA, not a released application or a setup guide for
end users. Keep the local vendor SDK, guest image, generated private build
kit, binary and test-only transport out of the public source tree.

## Make a local donor project

In REALbasic 5.5.5 Classic, create a disposable Desktop Application. In
Window1, add a PushButton with a short, nonempty Action body (for example,
a message box). Leave the standard menu and window in place.

Create a new class named Class1 with Super set to Timer. In its source
editor, add:

- Property Marker As Integer.
- Event definition Signal(Code As Integer) with no return type.
- Method Probe(Code As Integer) with body Signal(Code).
- Inherited Timer Action handler with body Signal(1).

Save As with XML selected in the Format menu. Use only a fresh donor,
not a production or personal app. The generator reads its visible project
and code structure; nothing proprietary is bundled with this repo.

## Generate and run a local test

~~~sh
python3 tools/prepare_realbasic_smoke.py \
  --donor /path/to/local-donor.xml --mode fixture --out /tmp/http-matrix.xml
~~~

Transfer the generated XML as a text file and open it from REALbasic's
File menu (the converted project can be saved as an ordinary .rb file).
Use Run in the IDE or choose Mac OS 8–9 (Classic) in Build Settings and
verify the unique application name before building. Run Tests starts the
matrix. This mode requires the accompanying
earlier scripted fixture.
It does not connect to a network or verify live TLS. Install either the
fixture or the real native build, not both. Restore the real plug-in when
you finish.

Using --mode live-get generates a smaller class test for the real build
and known public GET smoke checks. Do not run mutating methods against public
hosts. Both generated apps contain a dummy TLSSocket name solely for namespace
checks. They neither implement nor verify the real raw TLS class.

## Observed in REALbasic 5.5.5 Classic, Mac OS 9.2.1 PPC

The HTTPTLSSocket class, Timer subclass and event handlers compiled from the
canonical recipe. It needed no identifier substitutions: Delete remained Delete.
The scripted guest run observed:

| Public API | Observed result |
| --- | --- |
| Get | HTTP 200 and expected body |
| Post | HTTP 200, expected exact body on the wire |
| Head | HTTP 200, no response body |
| Put | HTTP 204, no response body |
| Patch | HTTP 200 and expected body |
| Delete | Expected HTTP 404 delivered as a normal response |
| Options | HTTP 200, expected Allow header |
| SendRequest | HTTP 304 with no body; unsupported TRACE returned Error(-5) |
| SetRequestHeader | Allowed Accept accepted; Authorization returned Error(-6) |
| ClearRequestHeaders | Cleared before next validated fixture request |
| SetPostContent | Exact JSON body bytes and empty reset state |
| Cancel | Idle cancellation, active cancellation, and immediate reuse, with no stale response |
| PageReceived | Fired for complete 200/204/304/404/500 responses |
| Error | Fired for truncated body (-22), unsupported method (-5), and forbidden header (-6) |

The same matrix passed in a uniquely named Classic PPC standalone with
REALbasic closed, including the added explicit idle Cancel check.

Separately, the exact TLS-prefixed native bridge compiled and ran in the
IDE and in the uniquely named Classic PPC standalone with the IDE closed.
A live public GET returned HTTP 200, nonempty body and headers, and TLS
1.3 suite 0x1303. The standalone rejected an expired certificate (BearSSL
54) without returning HTTP or content. The bridge also passed cancellation.
These bridge checks do not imply all public methods ran over live TLS.

With the real native candidate restored, the same HTTPTLSSocket class
then delivered live PageReceived (HTTP 200, 12,510 body bytes, parsed
Content-Length header, TLS 1.3 suite 0x1303) after immediate cancel and
reuse. Its Error event reported the expired certificate (BearSSL 54)
and hostname mismatch (BearSSL 56), both with HTTP status 0. These were
public GET-only Classic IDE tests; all other methods remain independently
verified using the in-process, non-network fixture.

The real class Classic PPC standalone also delivered live PageReceived and rejected
both expired and hostname-mismatched certificates with the IDE closed. Its donor's original 4 MiB preferred / 2 MiB minimum
partition exhausted memory; 16 MiB preferred / 8 MiB minimum resolved
that failure in the smoke app. This is not a measured product-wide
minimum. The generator sets these larger partitions in live-get mode.

## Raw socket API: scripted guest conformance

A separate test-only Classic plug-in drove the actual TLSSocket class with
an in-process scripted transport. The test passed in the REALbasic 5.5.5
Classic IDE and a separate Classic PPC standalone with the IDE closed.
The earlier raw fixture instructions provide
the donor-driven test generator and the no-network build workflow.

| Raw API | Observed with scripted transport |
| --- | --- |
| Address, Port, ServerName, Connect | Set/read public properties through a base socket and create distinct handles; DNS name required for an IPv4 address; pending same-instance close/reconnect works |
| IsConnected, SSLConnected, SSLConnecting, Connected | Flags transition consistently; one event after the scripted open |
| Write, BytesLeftToSend | Length-aware binary writes; exact queue counts, 4 KiB cap and a recoverable overflow error |
| DataAvailable, BytesAvailable, Read, ReadAll | Two independent, fragmented echoes; partial and complete reads, including an embedded NUL, recover exact bytes |
| Close, Disconnect | Idempotent close/disconnect and cancel during a pending connection; flags and queues reset |
| Error, LastErrorCode | Synthetic identity rejection, missing verification name, unverified EOF and queue backpressure reported separately |

These are guest runtime tests of the API and state machine, not live
network/TLS tests. The fixture has no real socket, encryption, certificate
validator or seed source. Keep fixture binaries out of packages.

## Optional bitmap palette preview

The isolated `RBTLSPaletteBitmap` target built as `RBTLS Palette Bitmap`
in Classic CodeWarrior 8.3, then loaded in REALbasic 5.5.5 Classic on
Mac OS 9.2.1 PPC. The local fork reader reported `PLPC` 128 (4,752
bytes) and both `PICT` resources, 28640 and 28641 (866 bytes each).
The earlier vector artwork caused an IDE startup stall even with both
988-byte PICT resources present. The icon-free control loaded normally.
These are separate probes, not changes to the ordinary plug-in.

The bitmap lock appeared in Controls and dragged onto Window1. The
instance was still at Left 110, Top 85 after saving `RBTLS Bitmap Drag
Test.rb`, quitting REALbasic, and reopening that file. The resulting
Classic PPC app, `RBTLS Bitmap Faceless`, ran with the IDE closed and
the prototype removed from Plugins. It drew no control in its window.

The palette shows a distinct drag highlight; the captured inner lock
pixels were unchanged, so use of the second bitmap was not established.
This preview neither implements nor calls either TLS socket class and
was not distributed. The regular TLS plug-in was left installed.

## Strict raw native fail-closed build

A separate private target, `RBTLSStrictRawLink`, linked 142 inputs in
CodeWarrior 8.3 on Mac OS 9.2.1 PPC. The build reported 0 errors and
1,738 warnings, including the existing duplicate vendor stubs and
missing-prototype warnings; it is not a clean release build. The 248K
Classic plug-in loaded in REALbasic 5.5.5. Calling its test-only
`TLSStrictNoSeedProof()` from a compiled debug app returned `-7003`
(provider unavailable), as expected when no seed callback exists.
The probe would have reported a separate internal fault if an Open
Transport context or connection handle remained. No endpoint, seed
medium or network handshake was exercised. The prototype is not for
distribution; the ordinary plug-in was restored.

### Strict raw backend: authenticated loopback wire proof (2026-11-23)

A separately linked private CodeWarrior 8.3 Classic PPC test plug-in called the
strict raw C bridge from REALbasic 5.5.5 on a disposable Mac OS 9.2.1 guest. The
test trusted only its test CA and consumed distinct host CSPRNG seed blocks
from disposable read-only media. The original development guest was not modified.

| Case | Verified result |
| --- | --- |
| Missing seed callback | `-7003`, no transport attempt, no authenticated connection or plaintext, no retained context. |
| TLS 1.3 | Authenticated connection and exact 18-byte bidirectional binary echo (including `00`/`FF`); ChaCha20-Poly1305 `0x1303`. |
| Wrong hostname | BearSSL `56`, bridge `2012`; no authenticated connection or plaintext, no retained context. |
| Direct TLS 1.2 | Authenticated connection and exact 18-byte bidirectional binary echo; ECDHE-RSA ChaCha20-Poly1305 `0xCCA8`. |
| Bare TCP close after each successful echo | `-7101`, not treated as authenticated TLS close; transport context released. |

The server observed the expected SNI, no ALPN or PSK offer, and no session
reuse. TLS 1.2 offered `CCA9/CCA8/C02B/C02F`; the mixed offer additionally
included `1303/1301`. An earlier leaf outside the guest time interpretation
failed closed with BearSSL `54`; the retry used a separately issued test leaf
valid across the observed clock offset rather than disabling date validation.

This test did not exercise fallback from a TLS 1.3 offer, a production entropy
provider, or either public class in the same combined native build. It is
not a release-readiness or native public-class verification claim.

### Paired Classic native load and no-entropy proof (2026-11-23)

An isolated CodeWarrior 8.3 Classic PPC build linked 145 inputs with no
errors (1,733 linker warnings, principally duplicate import descriptors
from the historical InterfaceLib/CarbonLib library set). Finder showed a
408K private plug-in and CodeWarrior produced a linker map. This successful
link depended on including the raw provider interface without its separate
implementation and using the SDK definition of the C-linkage `PluginEntry`.
The new plug-in loaded in a separate Mac OS 9.2.1 guest's REALbasic 5.5.5.

One project containing both public socket classes and their timers ran in
the IDE and as a separate Classic PPC executable with the IDE quit. All
seven named HTTP calls and generic `SendRequest` emitted `Error(-7003)`
when the entropy source was deliberately unavailable, without a
`PageReceived` event. Configured headers/content and idle Cancel were
exercised. `TLSSocket` did the same for Connect and reconnect, without
`Connected` or `DataAvailable`; disconnected Write emitted `-7005`, reads
and connection-state queries were empty/false, and Close/Disconnect were
safe. This does not verify live paired successful transfers.

`tools/prepare_realbasic_paired_no_seed.py` generates the exact private BASIC
test from locally generated HTTP live-smoke and raw matrix XML donors, not
from a product installer. The 5.5.5 IDE requires Classic XML formatting, CR
line endings and Finder type `TEXT`; setting creator `RBv2` lets Finder open
it in REALbasic. The version tested saved as `RBTLS Paired QA 1123.rb` and built
`RBTLS Paired NoSeed PPC`. Do not distribute either test plug-in or executable.

### Paired Classic authenticated loopback proof (2026-11-23)

A second disposable, cold-copied guest ran a separate private paired
build with a single test CA, a fixed QEMU loopback route and fresh,
nonpersistent one-use host CSPRNG data. No seed existed on the original
guest or the tested no-seed baseline. The paired target linked all 145
inputs in CodeWarrior 8.3 (no errors, 1,733 historical library-import
warnings); the private resource plug-in was 348K in Finder.

Both classes ran **in one compiled project**, in the REALbasic 5.5.5 IDE
and as a separately built Classic PPC app with the IDE fully quit.
The fixture servers and guest agreed on the following:

| Proof | Both runtime modes |
| --- | --- |
| `HTTPTLSSocket` Get, Post, Head, Put, Patch, Delete, Options | Authenticated TLS 1.3, exact Host/SNI, negotiated `http/1.1`, no resumption, expected HTTP responses. POST/PUT/PATCH sent exactly three ASCII bytes; other methods sent no body, and HEAD returned none. |
| HTTP generic `SendRequest` GET with 404 | Delivered through `PageReceived`, not a transport error. |
| Truncated fixed-length HTTP response | `Error(-22)`, no `PageReceived`. |
| Concurrent `TLSSocket` traffic | Exact bidirectional 18-byte binary echo including NUL and FF through the public Read/Write API; authenticated TLS 1.3 suite `0x1303`, no ALPN or PSK offer, no resumption. |
| Raw bare TCP EOF and wrong name | Bare EOF was `-7101`, not authenticated close. Wrong TLS name rejected without another connection event or new plaintext. |

A separate paired IDE run deliberately gave HTTP POST a body containing
NUL. The Classic HTTP bridge rejected it locally with `-6` and the
server saw no POST; this is the existing HTTP string ABI guard, not a
raw socket restriction. The live paired checks above used ordinary
ASCII request bodies; raw byte preservation was separately validated
live through the public raw class.

This private test is not a public build. It does not establish a
production Classic entropy provider, physical Mac support, successful
TLS 1.3 to 1.2 fallback, ticket processing, or general web compatibility.
The loopback peers disabled session tickets. Direct native TLS 1.2
success is the separate strict raw proof recorded above, not live paired
public-class proof for TLS 1.2.
