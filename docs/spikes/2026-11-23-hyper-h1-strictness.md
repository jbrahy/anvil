# Spike: is hyper's HTTP/1 server strict enough for spec section 9.1?

Date: 2026-11-23. hyper 1.13.0, `server::conn::http1::Builder` defaults, macOS. Raw bytes were written to a
TCP socket and the response read back; the service echoed what it saw.

| Case | hyper result | Visible to anvil after parsing? |
|---|---|---|
| Content-Length then Transfer-Encoding: chunked | 200, Content-Length removed | No |
| Transfer-Encoding: chunked then Content-Length | 200, Content-Length removed | No |
| Duplicate Content-Length, same value | 200, merged | No |
| Duplicate Content-Length, different values | 400 | n/a |
| Empty Content-Length | 400 | n/a |
| Bare LF line endings | 200 | No |
| Bare CR in a header value | 400 | n/a |
| obs-fold | 400 | n/a |
| TE `chunked, gzip` | 400 | n/a |
| TE `gzip, chunked` | 200 | Yes |
| TE header twice | 200 | Yes |
| TE `Chunked` (case) | 200 | Yes |
| Duplicate Host | 200 | Yes |
| No Host, HTTP/1.1 | 200 | Yes |
| No Host, HTTP/1.0 | 200 | Yes |
| Space before colon | 400 | n/a |
| Absolute-form target | 200 | Yes |
| NUL in a value | 400 | n/a |
| Chunk extension `1;x=y` | 200 | No |
| Chunk-size line ended by bare LF | 200, body read errored | No |
| Content-Length `+1`, `1, 1` | 400 | n/a |
| TE on HTTP/1.0 | 400 | n/a |
| CONNECT | 200 | Yes |

hyper's choices follow RFC 9112's lenient options (a server MAY process CL+TE by TE). Spec 9.1 asks for the
strict options. Three of the rejections it requires (CL+TE, bare LF, duplicate identical CL) cannot be
detected once hyper has parsed the request, and a second validating parser in front of hyper would be two
parsers reading the same bytes, which is how desync bugs arise.

Decision: anvil owns a strict HTTP/1 server codec (crate `anvil-h1`, built on `httparse` for tokenizing plus
its own framing rules). hyper stays for HTTP/2 (server and client) and the upstream HTTP/1 client in phase 1.
