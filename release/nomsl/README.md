# Reproduce the audited Classic PPC source inputs

This recipe creates a local CodeWarrior project, not an installable binary.
It uses the original compatibility modules here, removes both MSL archive
inputs, and applies only the pinned, 118-anchor trust update. It reconstructs
the exact 208 inputs audited for the non-fixture RC without requiring an
earlier lab kit. Restricted files are input dependencies, not repo payload.

Obtain independently:

- CodeWarrior 8.3 Classic PPC and the installed Apple headers/import libraries.
- REALbasic 5.5.5 Classic Plugins SDK, with `Includes` and
  `Glue Code/PluginMain.cpp`; the SDK's ordinary **Example TestPlugin**
  **Classic PowerPC** target exported as CodeWarrior XML. Only local use of
  this XML is intended. The verified local sanitized template's SHA-256 was
  `ded8ead035c3979bad3a098d2cf1418c4993f921074f4afcad4408941873b02b`;
  the script retains necessary target/build settings, replaces the
  project file list, and applies explicit Boolean and linker-map settings.
  A differently serialized template may normalize to the same final XML.
  The final XML and each SDK input must match the manifest for exact RC
  verification. No vendor template, headers or glue source are supplied.
- An independently obtained clean Git checkout of
  [macTLS 36596d3](https://github.com/ptrickyy/macTLS/tree/36596d300673d811cd11747e681bcd8ec907850c);
  its source tree already contains the pinned BearSSL sources.

On a macOS host with Python 3.11+ and Git, from the repository checkout:

~~~sh
scratch=$(mktemp -d /tmp/rbtls-build.XXXXXX)
python3 release/nomsl/prepare_release.py \
  --mactls /absolute/path/to/mactls \
  --sdk /absolute/path/to/REALbasic-Plugins-SDK \
  --template /absolute/path/to/LocalClassicTarget.xml \
  --out "$scratch/Classic"
~~~

All 208 logical source-kit file hashes must match
`AUDITED-NATIVE-INPUTS.json` before the output directory is emitted.
The exact ordered link includes 148 inputs and ends with InterfaceLib,
ThreadsLib, MathLib and CarbonLib, with neither MSL archive.
The final CFM dependency audit distinguishes actually resolved library
imports from that link order. This step cannot check the installed
SDK/toolchain's license, resource fork, compiler behavior or link results.

Transfer the local kit to the Classic guest preserving Finder type (mark
the C/C++/header and XML files `TEXT` before constructing private HFS media).
Copy to a writable folder. Import `RBTLSNoMSLRC.xml` in CodeWarrior 8.3,
save the project in that folder, and make the Classic PPC target from a
clean build. Use only installed vendor libraries, not prebuilt libraries
from the macTLS checkout. The output is `RBTLS NoMSL RC`, a native
`PLPC` resource (ID 128), Finder type `RBPl`, creator `RBv2`. Keep the
resolved link map and any extracted object/resources private.

The audited candidate PEF SHA-256 was
`188058aa10f8c65e45ccee04ea44e5a4aac8e577e3b4609f2ec24f561a6f0777`.
Its zero-byte data fork is normal, and its resource fork SHA-256 was
`60b54928ff6e7e343b9ff5f1ce0dab0acb82bb14e326240ac3f02475a2efe97c`.
A checkout reconstruction matched all 208 files of the native build kit;
it was not separately rebuilt by this script. No-MSL linkage and exact
root bytes do not establish runtime QA, distribution rights or packaged
installation. See [release checks](../../docs/RELEASING.md).

## Audited TLS 1.3 ticket-discard candidate

The baseline above is unchanged. To reconstruct the separate ticketed
default-trust candidate, use the same scratch directory and pass the
verified baseline output to the added stage:

~~~sh
python3 release/nomsl/prepare_ticket_candidate.py   "$scratch/Classic" "$scratch/ClassicTickets"
~~~

The second command refuses a fixture donor and verifies the exact 210
input hashes and 149-entry link order in
[`AUDITED-TICKET-INPUTS.json`](AUDITED-TICKET-INPUTS.json). Open
`RBTLSNoMSLTicketsQA.xml` in CodeWarrior and build `RBTLS NoMSL Tickets QA`
in a fresh writable PPC project, never over the first target. The source
recipe verifies bytes, not the local machine's binary. The attached audit
fingerprints identify the separately compiled default-trust link and a
different controlled fixture build, not interchangeable installers.

The change validates and discards complete, authenticated TLS 1.3
NewSessionTicket messages after the handshake. It does not cache tickets,
resume sessions, enable PSK or early data, support KeyUpdate, or assemble
fragmented post-handshake messages across records. Unsupported/malformed
messages fail closed. The no-MSL linkage, 118-root table, certificate and
macTLS entropy controls are unchanged.

The default-trust binary was linked and its actual parser call, CFM
imports and 118 root entries were inspected. A **different** native
build with controlled private trust and routing passed zero- and
two-ticket TLS 1.3 cases with HTTP and raw TLS in the Classic IDE and
PPC standalone. That test proves the code path under the fixture, not
default-trust positive runtime or installation from a download. The
fixture and its trust are not distributed.

The host parser test does not contact a peer or require the SDK:

~~~sh
cc -std=c89 -pedantic-errors -Wall -Wextra -Werror   experimental/paired/rbtls_ticket_discard.c   experimental/paired/ticket_discard_test.c -o "$scratch/ticket-test"
"$scratch/ticket-test"
~~~

## Audited chunked-response candidate

The earlier recipes are unchanged. After the ticketed recipe, run:

~~~sh
python3 release/nomsl/prepare_chunked_candidate.py   "$scratch/ClassicTickets" "$scratch/ClassicChunks"
~~~

The third stage uses the unchanged audited ticket donor plus the two
[chunked adapter sources](chunked/https_adapter.c). It rejects fixture
donors and verifies all 210 final inputs against
[`AUDITED-CHUNKED-INPUTS.json`](AUDITED-CHUNKED-INPUTS.json). Open
`RBTLSNoMSLChunksQA.xml` in CodeWarrior and build `RBTLS NoMSL Chunks QA`
in a separate writable Classic PPC project. The link order still has 149
inputs. There is no need for an earlier private or fixture source kit.

The default-trust native audit confirms both parser calls, 118 unchanged
roots, and no MSL attribution. This does not establish default-trust
positive runtime or clean installation from a download. No private CA,
test peer, run harness or vendor SDK is included. This candidate retains
the ticketed candidate's no-resumption and post-handshake limitations.

From the repository root, with the same pinned local macTLS checkout:

~~~sh
clang -std=c89 -pedantic-errors -Wall -Wextra -Werror   -fsanitize=address,undefined -I /path/to/macTLS/os9   -I release/nomsl/chunked   release/nomsl/chunked/https_adapter.c   release/nomsl/chunked/http_adapter_test.c -o "$scratch/chunk-test"
"$scratch/chunk-test"
~~~

This host test injects a mock transport and checks existing fixed-length
handling, chunk extensions/trailers, split/bytewise feeds, malformed
and truncated input, and configured limits; no socket is opened.
