# REALBasic TLS

Make HTTPS requests and open authenticated TLS streams from REALbasic on
Classic Mac OS. Both classes run inside your PowerPC application over Open
Transport. No proxy, helper app, or manual seed entry is required.

> **Compatibility.** Tested with REALbasic 5.5.5 Professional on Mac OS
> 9.2.1 (PowerPC under QEMU). Physical hardware and cloned VMs have not
> been qualified. First-use randomness has not been independently
> validated; use only public or disposable test data.

![TLS Inspector on Mac OS 9 showing HTTP 200, a verified certificate, and TLS 1.3 with ChaCha20-Poly1305](docs/images/tls-inspector.png)

*TLS Inspector on Mac OS 9. The controlled HTTPS endpoint reports the protocol
and cipher it negotiated for this request.*

## Choose a socket

| Use | When you need |
| --- | --- |
| [`HTTPTLSSocket`](docs/HTTP-CLIENT.md) | An HTTPS URL, HTTP status, headers, and body. |
| [`TLSSocket`](docs/TLS-SOCKETS.md) | An encrypted stream for a protocol you handle yourself. |

Both classes come in one plug-in. They follow familiar REALbasic conventions
without replacing the built-in `HTTPSecureSocket` or `SSLSocket`.

## Start here

- [Install the plug-in and make your first request](docs/GETTING-STARTED.md)
- [HTTPS recipes](docs/HTTP-CLIENT.md) and [complete HTTP API reference](docs/API.md)
- [Raw TLS recipes and complete API reference](docs/TLS-SOCKETS.md)
- [Build from source](docs/BUILD.md) or [check what has been verified](docs/STATUS.md)

## For maintainers

[Verification](docs/STATUS.md) records which configurations passed and what
remains unverified. The [release checklist](docs/RELEASING.md)
covers the exact binary and download. The `experimental/` and fixture notes
record individual experiments; the two API references above describe the
native plug-in, not the prototype shims.

## License

Original project code, tooling, documentation, and examples are licensed
under the [MIT License](LICENSE). Third-party components retain their own
terms. The build SDK, vendor runtime libraries, and compiled plug-in are not
included in this source tree. The exact corresponding CA source and notices
are described in [Dependencies](docs/DEPENDENCIES.md).

REALBasic TLS is an independent project and is not affiliated with REAL
Software or Xojo.
