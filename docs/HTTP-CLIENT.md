# HTTPS client

- [Make a request](#make-a-request)
- [Read the response](#read-the-response)
- [Send a JSON body](#send-a-json-body)
- [Choose an HTTP method](#choose-an-http-method)
- [Migrate from HTTPSecureSocket](#migrate-from-httpsecuresocket)

Use `HTTPTLSSocket` when you need headers, an HTTP status, and a body.
Start with
[installation](GETTING-STARTED.md) or consult the [full reference](API.md).

## Make a request

Once the class is available in your project, create a subclass named
`RobotsRequest` with `HTTPTLSSocket` as its Super. Put the response and
error handlers below in that subclass. Add a window property
`Request As RobotsRequest` so the socket survives after the button
handler returns. In the button's **Action** event:

~~~vb
If Request = Nil Then Request = New RobotsRequest
Request.SetRequestHeader("Accept", "text/plain")
Request.Get("https://example.com/")
~~~

In the socket's **PageReceived** event, paste this body. The IDE provides
`URL`, `HTTPStatus`, `Headers`, and `Content` as event parameters:

~~~vb
If HTTPStatus >= 200 And HTTPStatus < 300 Then
  MsgBox Left(Content, 120)
Else
  MsgBox "The server returned HTTP " + Str(HTTPStatus)
End If
~~~

In its **Error** event, use the `Code` parameter:

~~~vb
MsgBox "The request could not complete: " + Str(Code)
~~~

A complete, supported HTTP 404 or 503 reaches **PageReceived**. It is a
reply from the server. A failed handshake, network failure, or an
unsupported or incomplete HTTP reply reaches **Error**. A status code
on the wire does not make an incomplete response usable.

Start only one request per socket at a time. Call `Request.Cancel` before
closing the owning window. Cancellation does not dispatch a terminal
event; reset any busy indicator you own.

## Read the response

For a JSON endpoint, set `Accept` to `application/json`. In
`PageReceived`, `Content` is still a `String`, such as
`{"status":"ok"}`. The plug-in neither parses JSON nor turns it into a
`Dictionary`. The separate `Headers` dictionary contains response
fields, not JSON keys. Response header keys are lowercase:

~~~vb
If Headers.HasKey("content-type") Then
  MsgBox Headers.Value("content-type").StringValue
End If
~~~

The client keeps the first value if a field repeats and omits
`Set-Cookie`. It does not store cookies, follow redirects, or
automatically decompress a response. See [API and limits](API.md) for
supported framing and byte limits.

## Send a JSON body

Send writes only to a disposable test fixture with a trusted certificate.
The sample uses the implicit HTTPS port, 443.

~~~vb
Request.SetRequestHeader("Accept", "application/json")
Request.SetPostContent("{""name"":""Classic Mac""}", "application/json")
Request.Post("https://fixture.example.test/items")
~~~

Replace the reserved sample hostname with your own configured fixture.
The doubled quotes are REALbasic string syntax; the request body
contains ordinary JSON quotes. The adapter sets `Content-Length`
itself. It does not generate JSON or convert encodings. Use only public or disposable test data.

The configured body, type, and headers stay on the socket.
Use `Request.SetPostContent("", "")` to clear the body and type, and
`Request.ClearRequestHeaders` to reset the request headers before
reusing the object for a different task.

## Choose an HTTP method

| Method | Example | Uses configured body? |
| --- | --- | --- |
| GET | `Request.Get(URL)` | No |
| POST | `Request.Post(URL)` | Yes |
| HEAD | `Request.Head(URL)` | No |
| PUT | `Request.Put(URL)` | Yes |
| PATCH | `Request.Patch(URL)` | Yes |
| DELETE | `Request.Delete(URL)` | No |
| OPTIONS | `Request.Options(URL)` | No |

If you select a verb at runtime, call `Request.SendRequest(Method, URL)`
with an uppercase verb. Each shortcut uses the same request path and
events. PUT, PATCH, and DELETE
can change data; try them only against disposable records on your own
fixture. A successful HEAD delivers headers and an empty body. Statuses
204, 205, and 304 also deliver no body when their framing is valid.

## Migrate from HTTPSecureSocket

The class keeps the familiar `Get`, `Post`, `SetPostContent`,
`SetRequestHeader`, `PageReceived`, and `Error` conventions. Use the
new class name rather than replacing a built-in. File downloads,
`SetFormData`, blocking overloads, and progress events are not part of
the native class. Do not use the prototype shims as compatibility
methods. The [paired-release reference](PAIRED-RELEASE.md) separates
the planned surface from later additions.

### Receiving a chunked response

The HTTP adapter decodes bounded HTTP/1.1 body
chunks before `PageReceived`; it never publishes a truncated body. The
initial Transfer-Encoding header remains visible, but extensions and
trailers are not exposed. Fixed-length responses still work. See
[limits and errors](API.md#response-and-transport-limits). This feature
is not present in earlier candidate binaries.
