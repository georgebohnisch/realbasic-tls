# TLS sockets

Use `TLSSocket` when your server speaks a protocol other than HTTP.
For URLs, headers, and status codes, use [HTTPTLSSocket](HTTP-CLIENT.md)
instead.

The raw class completed an authenticated TLS 1.3 exchange in the verified
MacBinary package. Binary echo over TLS 1.2
and 1.3 was verified in separate controlled builds. See [test results](STATUS.md).

## Connect to a test service

A raw socket exchanges bytes with a server; it does not send HTTP
requests, add line breaks, or figure out where one message ends. This
example assumes a private test service that echoes a CRLF-terminated
line. It uses a reserved hostname that you would replace with the
DNS name on your fixture's valid certificate.

For the example, create a subclass named `EchoSocket` with
`TLSSocket` as its Super. Add a private `Pending As String` property
to the subclass and put the socket event handlers there. On the window,
add a `Stream As EchoSocket` property. In the action that starts
the connection, create a fresh socket instance:

~~~vb
Stream = New EchoSocket
Stream.Address = "fixture.example.test"
Stream.Port = 8443
Stream.Connect
~~~

In the socket's **Connected** event:

~~~vb
Me.Write("PING" + Chr(13) + Chr(10))
~~~

The **Connected** event means TLS authenticated the peer, not
just that TCP connected. Write application data after that event, not
immediately after `Connect`.

## Read a complete line

Network events do not align with message boundaries. Accumulate chunks
in the socket's `Pending` property in **DataAvailable**. For this example
the fixture sends exactly one short line at a time:

~~~vb
Dim lineEnd As Integer

Pending = Pending + Me.ReadAll
lineEnd = InStr(Pending, Chr(13) + Chr(10))

If lineEnd > 0 Then
  MsgBox Left(Pending, lineEnd - 1)
  Pending = Mid(Pending, lineEnd + 2)
End If
~~~

For a general line protocol, process all complete lines, cap the buffer,
and reject overlong messages. For binary protocols, use the protocol's
own framing. Do not treat a closed TCP connection as proof the entire
TLS message arrived.

The raw **Error** event takes no parameters, matching the
historical `SSLSocket` pattern. In that event, read the reason from the
socket instead:

~~~vb
MsgBox "The TLS stream failed: " + Str(Me.LastErrorCode)
~~~

See [paired-release criteria](PAIRED-RELEASE.md) for socket lifecycle,
peer identity, backpressure, and closure requirements. There is no
server/listen mode or plaintext switch planned for the first release.

## API reference

Create a socket with `New TLSSocket` or subclass it to handle events.
Set `Address` and `Port` before connecting; a new instance has an empty
address, port 0, and no `ServerName` override. Configuration changes apply
to the next connection.

### Methods

| Method | Behavior |
| --- | --- |
| `Connect()` | Starts an asynchronous client handshake using `Address`, `Port`, and `ServerName` when supplied. Wait for `Connected` before sending. |
| `Write(Data As String)` | Queues bytes for TLS. The send queue holds 4,096 bytes. If the whole write will not fit, it reports backpressure and accepts none of that write. Queued does not mean sent. |
| `Read(Bytes As Integer) As String` | Returns up to the requested number of available bytes. A nonpositive count returns an empty string. Use the actual length when framing messages. |
| `ReadAll() As String` | Returns all bytes currently available, not all bytes in the message or connection. No automatic decoding. |
| `Close()` | Closes or aborts the local connection. Safe to call more than once. This method does not guarantee a graceful authenticated close. |
| `Disconnect()` | Same local shutdown behavior as `Close()`. |
| `IsConnected() As Boolean`, `SSLConnected() As Boolean` | True only once the peer is authenticated over TLS. The SSL name mirrors REALbasic’s historical API. |
| `SSLConnecting() As Boolean` | True while the connection is being established and authenticated. |
| `BytesAvailable() As Integer` | Bytes ready for the caller to read, not bytes still on the network. |
| `BytesLeftToSend() As Integer` | Bytes still queued on the socket. |
| `LastErrorCode() As Integer` | The last operation error. Read it in `Error()`; a later operation may replace or clear it. |

### Properties

| Property | Meaning |
| --- | --- |
| `Address As String` | Destination DNS name or IPv4 address. A DNS name is used for certificate verification by default. |
| `Port As Integer` | Destination port, 1–65535. Set it explicitly. |
| `ServerName As String` | Optional DNS name to verify instead of `Address`. Required when the address is IPv4. |

### Events

| Event | Behavior |
| --- | --- |
| `Connected()` | Fires after the TLS handshake succeeds and the peer is verified. |
| `DataAvailable()` | Fires when new decrypted bytes are available to read. |
| `Error()` | The raw-socket error event takes no arguments; inspect `LastErrorCode`. |

## Buffering and errors

The receive and send queues each hold 4,096 bytes. Write after
`Connected()` and check `BytesLeftToSend()` before adding more. A smaller
queue means the plug-in has handed bytes to TLS, not that the peer has
received them. For larger messages, pace writes through your event loop.
A local close does not emit a close event.

| Diagnostic | Meaning |
| --- | --- |
| `-7001` | Invalid argument, destination, port, or peer name. |
| `-7002` | The socket is already connecting or connected. |
| `-7003` | The TLS engine or scheduler could not start. |
| `-7005` | The operation requires an authenticated connection. |
| `-7101` | The peer closed without a verified TLS shutdown. Check your protocol framing before accepting the message. |
| `-7102` | The whole write did not fit. Wait for queue space before retrying. |

Transport and TLS failures can also return lower-level codes. There is no
send-progress event, file transfer API, text-encoding overload, server
mode, or plaintext option.
