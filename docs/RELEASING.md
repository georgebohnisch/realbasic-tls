# Preparing a Classic release

Publish both public classes together in one MacBinary/ZIP download. Use
this checklist to verify the exact asset, review its distribution terms,
and prepare release notes that match what was tested.

## Test the exact build

Record the repository revision or source hashes, pinned dependency
revisions, compiler and build settings, protocol and trust policy, and
guest version. Record whether each result used mock TLS, a live public
GET, or a controlled endpoint. Keep test-only backends and trust material
out of the release build.

| Area | Verify in REALbasic 5.5.5 Classic PowerPC |
| --- | --- |
| Installation | A fresh project can use both shipped classes without manually transcribing a recipe or calling bridge functions. No conflicting names or existing project changes. |
| HTTPS | All seven named methods and dynamic dispatch; request headers, byte-counted bodies, bodyless responses, complete 404/500, and errors for unsupported or incomplete responses. Use disposable data on a controlled test endpoint for writes. |
| Events | A verified complete response fires `PageReceived` once; a failed request fires `Error` once. Verify cancellation, repeat use, rejected overlap or independent sockets as documented, and closing an owner during a request. |
| Raw TLS | Open a verified connection, exchange binary data, exercise partial I/O and independent objects, and verify that ambiguous EOF is not reported as authenticated closure. |
| TLS policy | TLS 1.2 and 1.3 succeed with approved suites; obsolete versions and excluded suites are refused. Expired, wrong-name, and untrusted certificates fail before sending request data. Verify fresh seed and restored-VM seed handling, no silent downgrade, and the intended session and ALPN policy. |
| Standalone | Repeat the acceptance tests in a Classic PPC application with the REALbasic IDE closed. |
| Distribution | Extract the exact proposed image into a clean Classic environment, install with Finder, and repeat load and runtime smoke tests. Record compatibility only for environments actually tested. |

See [the paired-release criteria](PAIRED-RELEASE.md) and
[test status](STATUS.md) for outstanding technical gates. Use the
[release test matrix](RELEASE-TEST-MATRIX.md) to distinguish private
transport probes from testing the exact combined artifact.

## Review the distribution terms

The project [MIT license](../LICENSE) covers original project materials.
It does not license embedded third-party runtime or SDK code. Check the
applicable agreements and the exact linker map before distributing a
binary. Keep a private evidence record of approved terms, provenance,
and notices rather than shipping vendor license files or tools without
permission.

The private native link recorded 147 ordered inputs (141 sources and six
libraries). It included the SDK's `PluginMain.cpp` and linked
`InterfaceLib`, `ThreadsLib`, `MathLib`, `CarbonLib`,
`MSL_C_Carbon.Lib`, and `MSL_Runtime_PPC.Lib`. An input list does not show
which MSL objects entered the binary or which Apple fragments are runtime
imports. For the shipping target, retain the resolved linker map and
inspect the CFM imports. Save both privately with the packaged plug-in's
fork hashes and final notices. The private build's fixture anchors and
lab seed reader are not inputs to a shipping build.

A later private async candidate supplied a resolved link map and extracted
CFM import table, checked against its resource-fork hash. It embeds the
REALbasic SDK entry/resolver glue and retained object code from both
Metrowerks libraries, rather than importing the runtime dynamically.
Its 42 system imports are from InterfaceLib, ThreadsLib, MathLib, and
weak Open Transport references through Apple's networking fragment;
there is no direct CarbonLib import. This narrows the license review but
is not redistribution clearance for this build or for a later rebuild.

- **REALbasic SDK:** the period SDK agreement grants object-code
  incorporation of qualifying sample code. Confirm its applicability
  to the embedded glue; do not ship SDK source or templates. Preserve
  applicable notices and review its export and naming conditions.
- **CodeWarrior:** Pro 8's Metrowerks Standard Library and Runtime
  object-code grant has conditions, including written distribution terms
  and attribution. Confirm that the installed versions and standalone
  plug-in are covered and that downstream binary terms satisfy the
  agreement. A GitHub MIT license alone is not that determination.
- **Apple and TLS dependencies:** distinguish system-library imports
  from code copied into the binary. Include the applicable macTLS,
  BearSSL, and Certainly copyright and permission notices. Account for
  the exact certificate bundle's MPL-covered source and notices without
  applying proprietary terms to that material. See
  [dependencies and notices](DEPENDENCIES.md).

Do not package SDK files, CodeWarrior, a guest disk, registration data,
test certificates, private keys, or local build output folders.

The separately audited no-MSL candidate uses the 2026-11-05 trust refresh.
Its [reproducible local source inputs](../release/nomsl/README.md) and
[component notices](../release/notices/) are distinct from installable
assets. It no longer links MSL archive code, but the REALbasic SDK
object-code review still applies. Do not change source, roots, or link
inputs without repeating the audit.

For the separate ticket-enabled candidate, use the 210-input /
149-link-entry lock in [the audited source recipe](../release/nomsl/README.md).
The controlled zero/two-ticket IDE and PPC tests used another binary with
private test trust. Verify the exact default-trust artifact and the exact
download after staging. No resumption or fragmented post-handshake
support is implied.

For the newer chunked-response candidate, verify the separate 210-input
lock and actual parser links. Check fixed-length control, chunked success,
truncation and conflicting/forbidden fields on the exact downloadable
binary. The retained fixture/baseline evidence is not interchangeable.

## Package the Classic download

Use the [MacBinary/ZIP workflow](DOWNLOAD-PACKAGING.md) for the normal
download. Its inner MacBinary is what users transfer unchanged to a writable
folder on Classic Mac OS. The ZIP includes the matching MPL trust source,
the MIT license, reviewed third-party notices, installation instructions,
and a member checksum manifest. Verify the exact decoded file in a clean
REALbasic install, and separately hash the outer ZIP intended for handoff.

## Make an optional optical QA image

On macOS, with Python 3.11 or newer, pass the exact plug-in obtained
through a fork-preserving transfer and the reviewed UTF-8 notice file
for that build. Do not use a data-fork-only copy or a plug-in extracted
by a tool that drops Macintosh metadata.

~~~sh
python3 tools/package_classic.py \
  --plugin "/path/to/REALBasic TLS" \
  --version 0.1.0-alpha.1 \
  --notices /path/to/reviewed-binary-notices.txt \
  --out /path/to/verification-output
~~~

The tool creates a versioned HFS+ optical image and SHA-256 file. It
opens the image read-only on macOS and compares both forks, Finder
type/creator and flags, and the included text files. It refuses reduced
copies, refuses to overwrite existing output, and makes no network
requests. A matching checksum identifies the image that must still be
tested in Classic Mac OS. Mount it as a CD in the test guest; copy the
plug-in to the Plugins folder using Classic Finder.

If the candidate delivers its public classes as Classic exports, pass
`--class-file` once for each tested export: `HTTPTLSSocket`, `HTTPTLSPump`,
`TLSSocket`, and `TLSSocketPump`. In this mode the packager rejects an
incomplete bundle and verifies each item's data fork, resource fork, and
Finder type/creator/flags after mounting. Copy `Classes` out of the image
using Classic Finder and use File > Import in a clean project. Confirm the
items are copied, not externally linked, by reopening the project after
the source image is detached. A successful mount alone does not prove the
exports are importable or use the exact paired plug-in.

Pass `--sample-project` with the exact verified editable `REALBasic TLS Demo.rb`
project to include a sample. The packager verifies its forks and Finder
metadata in the same way. Do not substitute a compiled demo; that would need
its own runtime redistribution review.

If the execution environment does not allow mounting images, run the
verification in a macOS session that can attach a read-only disk image.
Do not bypass the verification or assume that a plain ZIP preserves
the plug-in. On macOS, a synthetic end-to-end smoke verified both forks,
Finder type/creator and flags, the independent contents audit, and the
generated checksum after a read-only remount. An executor without
disk image access failed closed and emitted neither image nor checksum.
This tested packaging mechanics only, not the release binary or guest
installation.

## Check the single-plugin distribution

For a build that registers both public classes natively, do not pass
`--class-file`. Use the class-export path above only when testing
earlier wrapper-based prototypes. Documentation and source examples may
be shared separately and must not be required to install the plugin.

After the packager verifies the image, mount that same image read-only
and run this separate contents check:

~~~sh
PYTHONDONTWRITEBYTECODE=1 python3 tests/check_classic_contents.py "/Volumes/REALBasic TLS"
~~~

The image should contain one fork-bearing `REALBasic TLS` plugin, the
three generated text documents, and optionally the reviewed editable
`REALBasic TLS Demo.rb` project. The check rejects unexpected items,
including a wrapper directory, another plugin, helper drivers, seed
files, and SDK or toolchain materials. It verifies the plugin's Classic
file metadata, not its machine code, its notices' legal sufficiency, or
the optional demo's content. Review the exact image contents and link
map, then install only the plugin in a clean Classic environment.
Verify that a new project can use both classes without imports, drivers,
companion programs, or manual seed setup. Mount and use the same image
on a physical Classic Mac as well as in QEMU before claiming both.

Run the contents-check fixtures without mounting or building an image:

~~~sh
PYTHONDONTWRITEBYTECODE=1 python3 -m unittest discover -s tests -p test_classic_contents.py
~~~

## Hand off the release

Hand the maintainer the verified MacBinary download ZIP, its SHA-256,
and [release notes](GITHUB-RELEASE-NOTES.md). Record both the outer
ZIP hash and the inner MacBinary hash actually tested on Classic.
After the maintainer uploads, compare the ZIP's `sha256:` digest and
byte size in [GitHub’s release asset metadata](https://docs.github.com/en/rest/releases/assets#list-release-assets)
with the verified local bytes. The automatic GitHub source archives are
not the installable download. Build the initial source tree from
[the explicit source allowlist](../release/SOURCE-ALLOWLIST.txt), not an
unfiltered working checkout.

Keep raw QA evidence, dependency/source fingerprints, link maps,
and any restricted SDK terms in private records. Do not publish toolchains,
test materials, or the guest image. Do not name untested combinations in
the release notes.
