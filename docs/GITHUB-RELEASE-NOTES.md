# GitHub release notes template

Use this only after the [release gates](RELEASING.md) pass. Replace the
bracketed fields with verified facts from the exact release download. Expand
the relative documentation links to tag-pinned GitHub page links before
pasting into a release. Do not publish placeholders or describe the
laboratory build as a release.

---

# REALBasic TLS [version]

A native HTTPS client and raw TLS socket for REALbasic on Classic Mac OS.
One plug-in provides both classes. There is no separate proxy or BASIC wrapper.

- **`HTTPTLSSocket`:** Make asynchronous HTTPS requests and handle the HTTP
  status, headers, and response body in `PageReceived`.
- **`TLSSocket`:** Connect to a verified TLS peer and read or write bytes for
  protocols other than HTTP.

## Install

1. Extract the download ZIP on a modern computer, then transfer
   `REALBasic-TLS.bin` unchanged to a writable folder on Classic Mac OS.
2. Open the `.bin` with StuffIt Expander 6. This preserves the plug-in's
   resource fork and Finder file type.
3. Quit REALbasic, drag the decoded `REALBasic TLS` into its `Plugins`
   folder in Finder, and relaunch. Remove any older copy first.

- Verified environments: [exact OS, REALbasic, architecture, and hardware or emulator]
- Response framing: [list the framing verified on this exact asset, and
  link to the corresponding HTTP reference].
- Compatibility limitations: no TLS session resumption or fragmented post-handshake message support. [Any additional verified restrictions]
- Assets: [exact download ZIP and SHA-256 filenames]
- Mozilla CA data: 2026-11-05 snapshot, 118 anchors. Exact corresponding source and notices are in the download.
- Security limitation: first-use randomness has not been independently validated. Use only public or disposable test data.

See [Getting started](GETTING-STARTED.md) and the API guides for
[HTTPS](HTTP-CLIENT.md) and [raw TLS](TLS-SOCKETS.md). Original project code
is MIT-licensed; see the download’s notices for third-party components.
