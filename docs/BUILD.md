# Build REALBasic TLS for Classic PowerPC

For the paired no-MSL candidate with refreshed trust, follow the
[audited baseline, ticketed and chunked source-input recipes](../release/nomsl/README.md). That recipe
uses your locally obtained SDK and build tools. It verifies 208 inputs for
the baseline and 210 for the final chunked build. The MSL-based steps below
reproduce an older prototype,
not the current candidate.

## Earlier bridge-based prototype (historical)

Requirements: REALbasic 5.5.5 Classic with its matching **Plugins SDK**;
CodeWarrior 8.3 for PPC with its installed MSL and Apple Universal
headers/libraries; CarbonLib and Open Transport on a Classic PPC Mac.
Verified runtime is Mac OS 9.2.1 in QEMU, not a promise of compatibility
with all OS 8–9 releases. Host kit preparation uses Python 3.11+ and Git.

1. Under your own license, open the installed REALbasic Plugins SDK
   Example TestPlugin CodeWarrior project, choose its unmodified
   **Classic PowerPC** target, and export its project as XML. Use that
   XML locally (export just the Classic target if necessary). The SDK
   folder must contain Includes and Glue Code/PluginMain.cpp.
2. Obtain the exact macTLS revision listed in DEPENDENCIES.md and keep
   it checked out cleanly. Do not execute its scripts.
3. Run the staging tool with your independently obtained paths:
   ```sh
   python3 tools/prepare_classic.py --sdk /path/to/PluginsSDK \
     --template /path/to/ClassicTarget.xml --mactls /path/to/macTLS \
     --out /path/to/private-native-build
   ```
   Keep that private output outside the source candidate. It uses
   the exact 127 C translation units listed by the pinned macTLS target
   (excluding fake ostls_ot_stubs.c, keeping the C89 ssl_engine_cw8.c);
   plus 3 original units and the unmodified SDK Classic glue.
   It guards the exact pinned async C source by SHA-256 and inserts one
   TLS 1.2-only BearSSL bounds call, leaving the independent TLS 1.3
   implementation and all certificate checks intact.
4. Transfer the entire private kit preserving Mac file metadata to
   a writable guest folder. On a modern macOS host, CodeWarrior's
   classic file dialog can be helped by applying Finder type TEXT to
   the staged source/header/XML inputs before making an HFS transfer
   image, e.g. `SetFile -t TEXT path` then
   `hdiutil makehybrid -hfs -hfs-volume-name NativeHTTPS -o transfer.iso private-native-build`.
   Copy the kit out of the mounted read-only image to a writable guest
   folder before building; the generated XML uses classic CR line endings.
5. CodeWarrior: File > Import Project, select REALBasicTLS.xml, and save
   REALBasicTLS.mcp in the same writable folder. Verify access paths
   include the build folder and Sources, Headers, Includes and Glue Code
   (recursive project-relative where available), plus the installed
   CodeWarrior system paths. The generated XML keeps the vendor template's
   first project-relative access path. If any listed vendor library
   appears missing, select its installed copy with Project > Add Files,
   not the macTLS repo's prebuilt binaries.
6. Verify final Link Order, after the source entries:
   **InterfaceLib, ThreadsLib, MathLib, CarbonLib, MSL_C_Carbon.Lib,
   MSL_Runtime_PPC.Lib**. Do not change the order. Compare the
   local manifest's 137 link inputs. Classic SDK glue and C++ use the
   Classic header environment; only C sources use the Carbon prefix.
   The plugin is a PPC PEF code resource: PLPC ID 128, Native header,
   file type RBPl, creator RBv2, main entry, no init/term entries.
7. Project > Make. Existing verified build linked with zero errors and
   1,733 warnings, predominantly duplicate imports from overlapping
   Apple stubs. Keep the load-time check: direct strong CarbonLib must
   not remain. MathLib supplies num2dec and ThreadsLib supplies
   YieldToAnyThread; weak Apple;Carbon;Networking provides Open Transport.
8. Quit REALbasic, copy the output to its Plugins folder using Classic
   Finder and relaunch. Failed prior prototypes must not be installed
   alongside it. The maintained release test instructions are in
   [Preparing a Classic release](RELEASING.md). Test both IDE Run and a Classic PPC standalone. Set a distinct output name before building, because old
   REALbasic can overwrite an existing default-name output without a
   new save dialog.

## Binary release transport (not included)

See [Preparing a Classic release](RELEASING.md) for the release gates
and the private, fork-preserving packaging command.

A Classic plugin may have zero data-fork bytes and its actual program
in the resource fork. A bare zip, Git object, or drag across
fork-unaware filesystems can silently lose the plugin. For any future
approved binary, use an HFS/HFS+ disk image or historically supported
MacBinary/BinHex envelope; document extraction with Finder and do not
publish before rights review. Verify by unpacking the downloadable
artifact in a fresh guest, comparing both forks and Finder type/creator,
loading it in REALbasic, and rerunning both HTTPS acceptance and bad-cert
rejection. Do not distribute the code signing/registration data, SDK,
toolchain, ROMs, VM, or Apple libraries as part of that release.


## Host-only HTTP contract test

Use the pinned local macTLS headers; no upstream code is compiled or
run, and no network connections occur:

~~~sh
scratch=$(mktemp -d)
clang -std=c89 -pedantic-errors -Wall -Wextra -Werror \
  -fsanitize=address,undefined -I /path/to/macTLS/os9 -I src \
  src/https_adapter.c tests/http_adapter_test.c -o "$scratch/http-test"
"$scratch/http-test"
~~~

This tests the original C adapter against a mock of the TLS API. It is
not a CodeWarrior, REALbasic or live TLS check.
