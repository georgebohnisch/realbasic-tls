# REALBasic TLS release test matrix

Run each gate against recorded source and dependency revisions. A mock pass,
a private native probe and an exact-artifact pass are different results.
The first supported target is whichever hardware/runtime this matrix actually
passes on; do not generalize from OS 9.2.1 / REALbasic 5.5.5 in QEMU.

## 1. Native transport proof (private)

- Link the strict PowerPC raw target. Keep the installed HTTPS baseline and
  the guest disk intact. Verify the no-entropy path fails before a network
  connection starts.
- In an isolated guest, use fresh host CSPRNG bytes per attempt, with a
  disposable local test CA and endpoint. Cold boot and discard the provisioned
  state after the run. Do not use this provider with public servers or secrets.
- Verify authenticated binary echo over TLS 1.2 and 1.3; test concurrent sockets,
  partial I/O, cancel/reopen, hostname and trust failures, and authenticated
  closure versus raw EOF. Record observed suites and distinct retry seeding.
- The no-ticket fixture proves plumbing only. Test normal TLS 1.3 ticket
  delivery without resumption, define and test KeyUpdate behavior, and check
  that raw sends no ALPN. See the earlier strict transport test notes.

## 2. One candidate with both public classes

- Use the strict transport and audited entropy path for **both** classes.
  A private native build runs both classes on the shared transport with lab
  entropy. Test simultaneous raw and HTTPS connections, including canceling
  or destroying one without affecting the other.
- Confirm a clean REALbasic project can use both classes after installing
  only the plug-in. Class exports and wrappers are used only for older wrapper tests.
- Verify HTTP `Get`, `Post`, `Head`, `Put`, `Patch`, `Delete`, `Options`, and
  `SendRequest` against a controlled endpoint. Inspect method, allowed headers,
  and byte-exact request/response. Test `204`, `404` and `500`, malformed and
  truncated framing, oversized responses, timeout/cancel and reuse. Assert one
  terminal event and no stale event after disposal. Check intentional framing
  limits against the documentation, not against assumptions of browser parity.
- On both surfaces verify approved suites, TLS 1.2/1.3, rejection of legacy
  versions and excluded suites, bad name/chain/expiry, correct date handling,
  no application data sent on authentication failure, and clean repeat use.
- Exercise the **shipping** entropy provider on cold boot, missing/exhausted
  source, failed retry, and restored/cloned environments. Fail closed. No
  persistent guest seed is a substitute for freshness. Define the supported
  host/hardware and snapshot model before claiming compatibility.
- Repeat acceptance in the IDE and a compiled Classic PowerPC app with the IDE
  closed. The optional palette icon is not a release gate.

## 3. Exact artifact and distribution

- Review the actual linker map and source inputs: REALbasic glue, Metrowerks
  runtime/MSL, Apple imports vs embedded code, TLS dependencies, and exact CA
  provenance/version/notice. MIT covers original code only. No keys, private
  trust roots, SDK/tools, VM disks, or test harnesses in the binary package.
- Build the fork-preserving image and checksum. Mount that exact image in a
  clean supported guest, install through Finder, verify both forks and Finder
  type/creator, and repeat positive and negative tests for both public classes.
  Keep the package private until these gates pass and publication is authorized.

## Current evidence

- Historical prototype: native HTTPS GET and expired-certificate rejection.
- Private native plug-in: both classes registered and ran in the REALbasic
  5.5.5 Professional IDE and in a standalone Classic PPC app on QEMU OS 9.2.1.
  Its own Timer delivered offline HTTP and raw errors; cancellation and
  disposal suppressed late callbacks.
- Controlled TLS 1.3 in both runtimes: all seven named HTTP methods, generic
  GET with 404, binary POST, truncated response rejection, and raw binary
  echo. The same standalone build passed the HTTP matrix and raw binary
  echo on TLS 1.2-only peers and rejected TLS 1.0-only and TLS 1.1-only peers
  before application data. This used lab entropy and private trust, not the
  proposed shipping configuration.
- A later native lab build delivered asynchronous public `PageReceived`
  with populated independent header Dictionaries, exact binary content,
  and supported empty replies over TLS 1.3 in both runtimes. The same
  standalone binary refused both HTTP and raw TLS without lab entropy.
- The exact private MacBinary/ZIP passed clean QEMU installation, TLS 1.3
  success through both classes, and untrusted-root rejection. First-run
  randomness quality, physical hardware, clone behavior, the full
  failure/concurrency matrix, and redistribution remain open. See
  [verified status](STATUS.md).

### Internal QA: running the local HTTP fixture

The fixture scripts in this section belong to the internal QA checkout
and are not included in the public source export.

Use a disposable test certificate and key and a fixture-specific guest trust
configuration. On the host:

```sh
python3 tests/os9-http-fixture/wire_server.py \
  --tls 1.3 --port 24444 --cert /private/test-leaf.pem --key /private/test-key.pem
```

It binds only to host loopback; configure isolated guest access, not public
forwarding. `/echo` reports received method, `X-RBTLS-Test`, hex-encoded body,
negotiated TLS version and ALPN. `/empty`, `/404`, and `/500` exercise complete
responses. `/truncated`, `/unframed`, `/duplicate-length`, `/chunked`,
`/oversize`, and `/timeout` exercise failures or documented framing limits.
Repeat with `--tls 1.2`. This fixture disables tickets; run the separate
normal-ticket case with `--tls 1.3 --tickets` before making a general
interoperability claim. The response also reports whether the connection was
resumed. Run `python3 tests/os9-http-fixture/test_wire_server.py` to check the
host fixture independently, including both TLS 1.3 ticket settings. This host
test uses a disposable certificate and does not start QEMU.

The separately linked ticket-discard candidate has an audited default-trust
binary and positive TLS 1.3 zero/two-ticket tests on a different controlled
IDE/standalone fixture build. Do not count those tests as positive coverage
of the exact default-trust binary or download. See the
[audited build recipe](../release/nomsl/README.md).

The separately audited chunked candidate retains fixed-length framing and
adds bounded HTTP/1.1 chunked response decoding. Exercise complete chunks,
split size lines, ignored extensions and trailers, truncation, malformed
chunks, mixed lengths, and the decoded/wire limits. Separate exact
default-trust measurements from controlled fixture results.
