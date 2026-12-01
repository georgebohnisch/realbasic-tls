# Classic download packaging

This is a macOS host packaging procedure, not release permission or a plug-in
build recipe. Use only a reviewed, exact build of the fork-bearing file
`REALBasic TLS` (Finder type/creator `RBPl/RBv2`). It requires Python 3 and
Apple's `xattr` and `macbinary` commands. No Classic software is bundled.

Run from the repository root with existing, private output directories and new
filenames (the tools never overwrite existing files):

```sh
python3 tools/package_download.py trust-source '/path/to/trust-source.zip'
python3 tools/package_download.py download \
  '/path/to/REALBasic TLS' '/path/to/reviewed-notices.txt' LICENSE \
  '/path/to/reviewed-install-readme.txt' '/path/to/trust-source.zip' \
  '/path/to/REALBasic-TLS-download.zip'
```

The source command verifies the independently pinned audited trust manifest and
every exact source file. The download command rejects alternate, added,
missing, or modified nested files, and noncanonical inner ZIP wrappers. It cannot
prove that the plug-in was linked against that exact trust table; establish that
from the reviewed build manifest. The reviewed third-party notices must point to
`Corresponding Trust Source.zip` in the same download and identify the MPL
terms. Do not substitute these syntactic checks for a full release-rights review
or strip existing third-party notices. The source-only README within the nested
archive describes the audited staged inputs; the outer notice tells binary
recipients how to obtain the adjacent archive.

The outer ZIP stores only the MacBinary payload, the Read Me, the complete MIT
license and reviewed third-party notices, the corresponding trust source ZIP,
and a SHA-256 manifest covering the other five members. The output ZIP timestamps
are fixed, but the MacBinary envelope preserves classic source dates; identical
input forks, metadata and dates are required for identical output. Both forks,
Finder type/creator and relevant flags are checked by host round-trip. The Finder
init flag may be normalized by a decoder; desktop coordinates are not promised.

## Install on Classic Mac OS

1. On a modern computer, extract the outer ZIP. Keep the accompanying notices
   and trust source with your download. Verify the optional SHA-256 manifest
   before transfer if desired.
2. Transfer `REALBasic-TLS.bin` unchanged in binary mode. Copy it to a writable
   folder on the Classic Mac; do not unpack from a read-only transfer disk.
3. Open the `.bin` with StuffIt Expander 6 (drag it onto the application if
   needed). Keep the resulting fork-bearing `REALBasic TLS` file on a
   fork-aware Mac volume.
4. Quit REALbasic and drag the resulting file into REALbasic's `Plugins`
   folder. Restart the IDE.

This route avoids extracting or copying the raw plug-in through a non-fork-aware
filesystem. The November 24 verification ZIP passed clean native extraction and both
classes loaded successfully. Re-run the same verification for any different
binary. See [verified status](STATUS.md).
