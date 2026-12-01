# Getting started

- [Install the plug-in](#install-the-plug-in)
- [Make your first HTTPS request](#make-your-first-https-request)
- [Where to go next](#where-to-go-next)

## Install the plug-in

Use the MacBinary download for your version, rather than GitHub's
automatic source archive. The verified setup is REALbasic 5.5.5 Professional
on Mac OS 9.2.1 (PowerPC under QEMU). See [verification and limitations](STATUS.md).

1. Extract the outer ZIP, then transfer `REALBasic-TLS.bin` unchanged to a
   writable folder on the Classic Mac.
2. Expand the `.bin` with StuffIt Expander 6 on the Classic Mac. This
   preserves the resource fork that REALbasic needs.
3. Quit REALbasic, remove any older copy of this plug-in, place the
   resulting file in `Plugins`, and reopen the IDE.

See [Classic download packaging](DOWNLOAD-PACKAGING.md) if the class does
not appear after installation.

## Make your first HTTPS request

Create a class called `ExampleRequest` and set its **Super** to
`HTTPTLSSocket`. Add a window property named `Request` of type
`ExampleRequest`. Keeping the socket in a property lets it outlive the
button handler. In a pushbutton's **Action** event:

~~~vb
If Request = Nil Then Request = New ExampleRequest
Request.Get("https://example.com/")
~~~

In the subclass's **PageReceived** event:

~~~vb
MsgBox "HTTP " + Str(HTTPStatus) + Chr(13) + Left(Content, 80)
~~~

In the subclass's **Error** event:

~~~vb
MsgBox "The request could not complete: " + Str(Code)
~~~

An HTTP 404 goes to **PageReceived**. A failed certificate check goes
to **Error**. Don't start another request on the same socket while one is
active. To stop it, call `Request.Cancel`; no callback fires for a cancellation.

Use a correctly set system clock and only public or disposable test data.
The example URL illustrates the API, not a service guarantee.

## Where to go next

- [HTTPS client](HTTP-CLIENT.md): send JSON and handle status, headers, and errors.
- [HTTP reference](API.md): signatures, limits, and supported framing.
- [TLS sockets](TLS-SOCKETS.md): connect and exchange bytes with your own protocol.
- [Build from source](BUILD.md): prepare a Classic PPC build with your own SDK.
