//! A very small HTTP/1.1 server, enough to serve one local web UI.
//!
//! Written rather than taken from a crate for a specific reason: this process runs as
//! root and formats disks, so its network surface is the part most worth being able to
//! read in full. What is here is the subset the UI uses — `GET`, `POST` with a
//! `Content-Length` body, and Server-Sent Events for progress — with every limit
//! explicit. No chunked transfer encoding, no keep-alive, no TLS.
//!
//! # Why a token, on a loopback-only socket
//!
//! Binding to `127.0.0.1` keeps other machines out. It does not keep out a web page
//! the user happens to have open: a browser will let any origin `POST` a form to
//! `http://127.0.0.1:<port>/` cross-origin without a preflight, which for this process
//! would mean a hostile page could start a disk wipe. So every `/api/` request must
//! carry a random per-run token in a custom header, which a cross-origin *simple*
//! request cannot set, and any request arriving with a foreign `Origin` or a
//! `Sec-Fetch-Site` other than `same-origin` is refused outright.

use std::io::{BufRead, BufReader, Read, Write};
use std::net::{TcpListener, TcpStream};
use std::sync::Arc;

/// Largest request line plus headers we will read, in bytes.
const MAX_HEAD: usize = 16 * 1024;

/// Largest request body we will read, in bytes.
///
/// The biggest thing the UI posts is a selection list; a megabyte is far more than that
/// and still small enough that a stuck client cannot exhaust memory.
const MAX_BODY: usize = 1024 * 1024;

/// The header carrying the per-run token.
pub const TOKEN_HEADER: &str = "x-oubliette-token";

/// A parsed request.
#[derive(Debug, Clone, Default)]
pub struct Request {
    /// `GET`, `POST`, …
    pub method: String,
    /// Path with the query string removed.
    pub path: String,
    /// Raw query string, without the `?`.
    pub query: String,
    /// Header names lowercased, values trimmed.
    pub headers: Vec<(String, String)>,
    /// Request body, empty for `GET`.
    pub body: Vec<u8>,
}

impl Request {
    /// A header's value, by lowercase name.
    pub fn header(&self, name: &str) -> Option<&str> {
        self.headers
            .iter()
            .find(|(k, _)| k == name)
            .map(|(_, v)| v.as_str())
    }

    /// A query parameter's value, undecoded beyond `+` and `%XX`.
    pub fn param(&self, key: &str) -> Option<String> {
        self.query.split('&').find_map(|pair| {
            let (k, v) = pair.split_once('=')?;
            (k == key).then(|| percent_decode(v))
        })
    }
}

/// Minimal percent-decoding, for query parameters.
fn percent_decode(s: &str) -> String {
    let b = s.as_bytes();
    let mut out = Vec::with_capacity(b.len());
    let mut i = 0;
    while i < b.len() {
        match b[i] {
            b'+' => {
                out.push(b' ');
                i += 1;
            }
            b'%' if i + 2 < b.len() => match u8::from_str_radix(&s[i + 1..i + 3], 16) {
                Ok(byte) => {
                    out.push(byte);
                    i += 3;
                }
                Err(_) => {
                    out.push(b'%');
                    i += 1;
                }
            },
            other => {
                out.push(other);
                i += 1;
            }
        }
    }
    String::from_utf8_lossy(&out).into_owned()
}

/// What a handler sends back.
pub enum Body {
    /// A complete response, written in one go.
    Bytes(Vec<u8>),
    /// A Server-Sent Events stream, one `data:` frame per item, ending when the
    /// iterator does.
    ///
    /// Taking an iterator rather than a callback means the progress channel can be
    /// handed over directly: `rx.into_iter()` blocks until the next message and ends
    /// when the sender is dropped, which is exactly the lifetime wanted here.
    Events(Box<dyn Iterator<Item = String> + Send>),
}

/// A response.
pub struct Response {
    /// HTTP status code.
    pub status: u16,
    /// `Content-Type`, ignored for [`Body::Events`].
    pub content_type: &'static str,
    /// The payload.
    pub body: Body,
}

impl Response {
    /// A JSON response.
    pub fn json(status: u16, body: impl Into<Vec<u8>>) -> Self {
        Self {
            status,
            content_type: "application/json; charset=utf-8",
            body: Body::Bytes(body.into()),
        }
    }

    /// A response carrying one of the embedded UI assets.
    pub fn asset(content_type: &'static str, body: impl Into<Vec<u8>>) -> Self {
        Self {
            status: 200,
            content_type,
            body: Body::Bytes(body.into()),
        }
    }

    /// A plain-text error.
    pub fn error(status: u16, message: &str) -> Self {
        Self {
            status,
            content_type: "application/json; charset=utf-8",
            body: Body::Bytes(
                serde_json::to_vec(&serde_json::json!({ "error": message }))
                    .unwrap_or_else(|_| br#"{"error":"internal"}"#.to_vec()),
            ),
        }
    }

    /// A Server-Sent Events stream.
    pub fn events(items: Box<dyn Iterator<Item = String> + Send>) -> Self {
        Self {
            status: 200,
            content_type: "text/event-stream",
            body: Body::Events(items),
        }
    }
}

/// Human-readable reason phrases, for the few statuses used.
fn reason(status: u16) -> &'static str {
    match status {
        200 => "OK",
        400 => "Bad Request",
        403 => "Forbidden",
        404 => "Not Found",
        405 => "Method Not Allowed",
        409 => "Conflict",
        413 => "Payload Too Large",
        422 => "Unprocessable Content",
        500 => "Internal Server Error",
        _ => "Status",
    }
}

/// Why a request was refused before reaching a handler.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Refusal {
    /// The token header was missing or wrong.
    BadToken,
    /// The request came from another origin.
    ForeignOrigin,
}

impl Refusal {
    /// What to tell the client. Deliberately the same shape for both, so a probe
    /// learns nothing about which check it tripped.
    pub fn message(self) -> &'static str {
        "this request did not come from the installer's own page"
    }
}

/// Decide whether an `/api/` request may proceed.
///
/// Separate from the server loop so it can be tested directly; the rules are in this
/// module's header comment.
pub fn authorize(req: &Request, token: &str, own_origins: &[String]) -> Result<(), Refusal> {
    if let Some(site) = req.header("sec-fetch-site") {
        // Chromium and Firefox both send this. "none" is a typed URL or a bookmark,
        // which for a page we serve ourselves is fine; anything cross-site is not.
        if site != "same-origin" && site != "none" {
            return Err(Refusal::ForeignOrigin);
        }
    }
    if let Some(origin) = req.header("origin") {
        if !own_origins.iter().any(|o| o == origin) {
            return Err(Refusal::ForeignOrigin);
        }
    }
    let supplied = req.header(TOKEN_HEADER).unwrap_or("");
    if !constant_time_eq(supplied.as_bytes(), token.as_bytes()) {
        return Err(Refusal::BadToken);
    }
    Ok(())
}

/// Compare two byte strings without an early exit on the first difference.
///
/// The token is compared on every API call, so a naive comparison would leak its
/// prefix byte by byte to a local process able to time the responses.
fn constant_time_eq(a: &[u8], b: &[u8]) -> bool {
    use subtle::ConstantTimeEq;
    // Length is not secret — the token is a fixed width this build chooses — but
    // ct_eq needs equal lengths, so an unequal length is a plain false.
    a.len() == b.len() && bool::from(a.ct_eq(b))
}

/// Why reading a request failed.
#[derive(Debug, thiserror::Error)]
enum ReadError {
    #[error("io: {0}")]
    Io(#[from] std::io::Error),
    #[error("malformed request")]
    Malformed,
    #[error("request head over {MAX_HEAD} bytes")]
    HeadTooBig,
    #[error("request body over {MAX_BODY} bytes")]
    BodyTooBig,
}

/// Read one request off a connection.
fn read_request(stream: &mut BufReader<&TcpStream>) -> Result<Request, ReadError> {
    let mut head = String::new();
    loop {
        // What is left of the head budget, and the read is bounded by it.
        //
        // `BufRead::read_line` reads until a newline or end of input with no bound of
        // its own, and `MAX_HEAD` was checked after it returned -- which is after the
        // line has already been buffered. So a client that opened the socket and sent
        // bytes with no newline among them grew this `String` until the process ran out
        // of memory, on one connection, before any of the origin and token checks this
        // server relies on were reached. The limit has to be applied to the read, not
        // to its result.
        //
        // One byte over the budget, so that a line which exactly fills the remaining
        // space is read whole and told apart from one that overruns.
        let remaining = MAX_HEAD.saturating_sub(head.len());
        if remaining == 0 {
            return Err(ReadError::HeadTooBig);
        }
        let mut line = String::new();
        let n = Read::take(&mut *stream, remaining as u64 + 1).read_line(&mut line)?;
        if n == 0 {
            return Err(ReadError::Malformed);
        }
        if n > remaining {
            return Err(ReadError::HeadTooBig);
        }
        head.push_str(&line);
        if line == "\r\n" || line == "\n" {
            break;
        }
    }

    let mut lines = head.lines();
    let start = lines.next().ok_or(ReadError::Malformed)?;
    let mut parts = start.split_whitespace();
    let method = parts.next().ok_or(ReadError::Malformed)?.to_string();
    let target = parts.next().ok_or(ReadError::Malformed)?;
    let (path, query) = match target.split_once('?') {
        Some((p, q)) => (p.to_string(), q.to_string()),
        None => (target.to_string(), String::new()),
    };

    let mut headers = Vec::new();
    for line in lines {
        if line.is_empty() {
            continue;
        }
        if let Some((k, v)) = line.split_once(':') {
            headers.push((k.trim().to_ascii_lowercase(), v.trim().to_string()));
        }
    }

    let len: usize = headers
        .iter()
        .find(|(k, _)| k == "content-length")
        .and_then(|(_, v)| v.parse().ok())
        .unwrap_or(0);
    if len > MAX_BODY {
        return Err(ReadError::BodyTooBig);
    }
    let mut body = vec![0u8; len];
    if len > 0 {
        stream.read_exact(&mut body)?;
    }

    Ok(Request {
        method,
        path,
        query,
        headers,
        body,
    })
}

/// Write a response out.
fn write_response(stream: &mut TcpStream, res: Response) -> std::io::Result<()> {
    match res.body {
        Body::Bytes(bytes) => {
            let head = format!(
                "HTTP/1.1 {} {}\r\n\
                 Content-Type: {}\r\n\
                 Content-Length: {}\r\n\
                 Cache-Control: no-store\r\n\
                 X-Content-Type-Options: nosniff\r\n\
                 Connection: close\r\n\r\n",
                res.status,
                reason(res.status),
                res.content_type,
                bytes.len(),
            );
            stream.write_all(head.as_bytes())?;
            stream.write_all(&bytes)?;
            stream.flush()
        }
        Body::Events(items) => {
            stream.write_all(
                b"HTTP/1.1 200 OK\r\n\
                  Content-Type: text/event-stream\r\n\
                  Cache-Control: no-store\r\n\
                  Connection: close\r\n\r\n",
            )?;
            stream.flush()?;
            for item in items {
                // One SSE frame. A payload containing newlines needs one `data:` per
                // line, or the receiver stops at the first bare newline.
                for line in item.split('\n') {
                    stream.write_all(b"data: ")?;
                    stream.write_all(line.as_bytes())?;
                    stream.write_all(b"\n")?;
                }
                stream.write_all(b"\n")?;
                // A client that closed the tab makes this fail, which is the signal
                // to stop pulling from the iterator rather than an error to report.
                if stream.flush().is_err() {
                    return Ok(());
                }
            }
            Ok(())
        }
    }
}

/// A routed handler: takes a request, returns a response.
pub type Handler = Arc<dyn Fn(&Request) -> Response + Send + Sync>;

/// Serve connections until the listener fails.
///
/// One thread per connection, which for a single-page UI on loopback means at most a
/// handful at a time. `token` guards every path starting `/api/`.
pub fn serve(listener: &TcpListener, token: &str, handler: Handler) {
    let own_origins = match listener.local_addr() {
        Ok(addr) => vec![
            format!("http://{addr}"),
            format!("http://localhost:{}", addr.port()),
        ],
        Err(_) => Vec::new(),
    };

    for stream in listener.incoming() {
        let Ok(mut stream) = stream else { continue };
        let handler = Arc::clone(&handler);
        let token = token.to_string();
        let own_origins = own_origins.clone();
        // A panicking handler takes down only its own connection. Spawning can fail
        // under resource pressure; dropping that connection is the right answer.
        let _ = std::thread::Builder::new()
            .name("oubliette-http".into())
            .spawn(move || {
                let res = {
                    let mut reader = BufReader::new(&stream);
                    match read_request(&mut reader) {
                        Ok(req) => {
                            if req.path.starts_with("/api/") {
                                match authorize(&req, &token, &own_origins) {
                                    Ok(()) => handler(&req),
                                    Err(why) => Response::error(403, why.message()),
                                }
                            } else {
                                handler(&req)
                            }
                        }
                        Err(ReadError::BodyTooBig) => Response::error(413, "request too large"),
                        Err(ReadError::HeadTooBig) => Response::error(413, "headers too large"),
                        Err(_) => Response::error(400, "malformed request"),
                    }
                };
                let _ = write_response(&mut stream, res);
                let _ = stream.shutdown(std::net::Shutdown::Both);
            });
    }
}

#[cfg(test)]
#[allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    reason = "a test that cannot assert is not a test"
)]
mod tests {
    use super::*;

    fn req(headers: &[(&str, &str)]) -> Request {
        Request {
            method: "POST".into(),
            path: "/api/install".into(),
            headers: headers
                .iter()
                .map(|(k, v)| (k.to_string(), v.to_string()))
                .collect(),
            ..Default::default()
        }
    }

    const TOKEN: &str = "0123456789abcdef0123456789abcdef";
    fn origins() -> Vec<String> {
        vec![
            "http://127.0.0.1:7865".into(),
            "http://localhost:7865".into(),
        ]
    }

    #[test]
    fn the_right_token_from_our_own_page_is_allowed() {
        let r = req(&[
            (TOKEN_HEADER, TOKEN),
            ("origin", "http://127.0.0.1:7865"),
            ("sec-fetch-site", "same-origin"),
        ]);
        assert_eq!(authorize(&r, TOKEN, &origins()), Ok(()));
    }

    #[test]
    fn a_request_with_no_token_is_refused() {
        // This is the case that matters: a cross-origin form POST cannot set a custom
        // header, so it arrives exactly like this.
        let r = req(&[]);
        assert_eq!(authorize(&r, TOKEN, &origins()), Err(Refusal::BadToken));
    }

    #[test]
    fn a_wrong_token_is_refused() {
        let r = req(&[(TOKEN_HEADER, "0123456789abcdef0123456789abcdee")]);
        assert_eq!(authorize(&r, TOKEN, &origins()), Err(Refusal::BadToken));
    }

    #[test]
    fn a_token_of_the_wrong_length_is_refused_without_panicking() {
        for candidate in ["", "0", &"0".repeat(1000)] {
            let r = req(&[(TOKEN_HEADER, candidate)]);
            assert_eq!(authorize(&r, TOKEN, &origins()), Err(Refusal::BadToken));
        }
    }

    #[test]
    fn a_foreign_origin_is_refused_even_with_the_token() {
        // Belt and suspenders: if the token ever leaked into a page's console output, the
        // origin check is what still stops evil.example using it.
        let r = req(&[(TOKEN_HEADER, TOKEN), ("origin", "http://evil.example")]);
        assert_eq!(
            authorize(&r, TOKEN, &origins()),
            Err(Refusal::ForeignOrigin)
        );
    }

    #[test]
    fn a_cross_site_fetch_is_refused_even_with_the_token() {
        let r = req(&[(TOKEN_HEADER, TOKEN), ("sec-fetch-site", "cross-site")]);
        assert_eq!(
            authorize(&r, TOKEN, &origins()),
            Err(Refusal::ForeignOrigin)
        );
    }

    #[test]
    fn both_refusals_say_the_same_thing() {
        // A probe should not be able to tell which check it tripped.
        assert_eq!(
            Refusal::BadToken.message(),
            Refusal::ForeignOrigin.message()
        );
    }

    #[test]
    fn query_parameters_are_decoded() {
        let r = Request {
            query: "device=%2Fdev%2Fsdb&name=my+stick".into(),
            ..Default::default()
        };
        assert_eq!(r.param("device").as_deref(), Some("/dev/sdb"));
        assert_eq!(r.param("name").as_deref(), Some("my stick"));
        assert_eq!(r.param("absent"), None);
    }

    #[test]
    fn a_truncated_percent_escape_does_not_panic() {
        assert_eq!(percent_decode("%"), "%");
        assert_eq!(percent_decode("%2"), "%2");
        assert_eq!(percent_decode("%zz"), "%zz");
    }

    #[test]
    fn an_unterminated_request_line_is_bounded_by_the_limit_and_not_by_the_socket() {
        // The shape that mattered: bytes with no newline among them, and the connection
        // held open so there is no end of input either. `read_line` has no bound of its
        // own, and the `MAX_HEAD` check came after it returned, so this grew a `String`
        // until the process ran out of memory -- on one connection, before any of the
        // origin and token checks this server leans on were reached.
        //
        // The old code returns `HeadTooBig` too, eventually, which is why this test is
        // built the way it is. A read timeout is set on the socket, and the assertion
        // is that the refusal comes from the limit rather than from the socket giving
        // up: unbounded, `read_line` swallows the whole flood and then blocks for the
        // newline that never arrives, so the error is an I/O timeout instead.
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let addr = listener.local_addr().unwrap();

        // Comfortably over the budget and comfortably inside any socket buffer, so the
        // client's write does not block and the test does not depend on how the kernel
        // sized it.
        let flood = vec![b'A'; MAX_HEAD + 1024];
        let (release, wait) = std::sync::mpsc::channel::<()>();
        let client = std::thread::spawn(move || {
            let mut c = TcpStream::connect(addr).unwrap();
            let _ = c.write_all(&flood);
            let _ = c.flush();
            // Held open. A client that closed here would give `read_line` an end of
            // input to stop at, which is the case that already worked.
            let _ = wait.recv_timeout(std::time::Duration::from_secs(30));
        });

        let (stream, _) = listener.accept().unwrap();
        stream
            .set_read_timeout(Some(std::time::Duration::from_secs(10)))
            .unwrap();
        let mut reader = BufReader::new(&stream);
        let err = read_request(&mut reader).expect_err("an over-long head must be refused");
        assert!(
            matches!(err, ReadError::HeadTooBig),
            "the refusal should come from the head limit, not from the socket: {err:?}"
        );

        let _ = release.send(());
        client.join().unwrap();
    }

    #[test]
    fn a_head_that_fits_the_budget_is_still_read() {
        // The bound is one byte over what is left on purpose, so a line that exactly
        // fills the remaining space is read whole rather than counted as an overrun. A
        // limit that refused a request of exactly the permitted size would pass the
        // case above and reject ordinary requests with long headers.
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let addr = listener.local_addr().unwrap();

        // A request whose head comes to exactly MAX_HEAD bytes, most of it in one
        // header value.
        let fixed = "GET /api/state HTTP/1.1\r\nHost: 127.0.0.1\r\nX-Pad: \r\n\r\n";
        let pad = MAX_HEAD - fixed.len();
        let head = fixed.replace("X-Pad: \r\n", &format!("X-Pad: {}\r\n", "p".repeat(pad)));
        assert_eq!(
            head.len(),
            MAX_HEAD,
            "the fixture should be exactly the budget"
        );

        let t = std::thread::spawn(move || {
            let mut c = TcpStream::connect(addr).unwrap();
            c.write_all(head.as_bytes()).unwrap();
        });
        let (stream, _) = listener.accept().unwrap();
        stream
            .set_read_timeout(Some(std::time::Duration::from_secs(10)))
            .unwrap();
        let mut reader = BufReader::new(&stream);
        let r = read_request(&mut reader).expect("a head of exactly the budget is allowed");
        t.join().unwrap();
        assert_eq!(r.path, "/api/state");
        assert_eq!(r.header("x-pad").map(str::len), Some(pad));
    }

    #[test]
    fn a_request_is_parsed_into_method_path_query_and_headers() {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let addr = listener.local_addr().unwrap();
        let t = std::thread::spawn(move || {
            let mut c = TcpStream::connect(addr).unwrap();
            c.write_all(
                b"POST /api/plan?dry=1 HTTP/1.1\r\n\
                  Host: 127.0.0.1\r\n\
                  Content-Length: 7\r\n\
                  X-Oubliette-Token: abc\r\n\r\n\
                  {\"a\":1}",
            )
            .unwrap();
        });
        let (stream, _) = listener.accept().unwrap();
        let mut reader = BufReader::new(&stream);
        let r = read_request(&mut reader).unwrap();
        t.join().unwrap();
        assert_eq!(r.method, "POST");
        assert_eq!(r.path, "/api/plan");
        assert_eq!(r.query, "dry=1");
        assert_eq!(r.header(TOKEN_HEADER), Some("abc"));
        assert_eq!(r.body, b"{\"a\":1}");
    }

    #[test]
    fn an_oversized_content_length_is_rejected_before_allocating() {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let addr = listener.local_addr().unwrap();
        let t = std::thread::spawn(move || {
            let mut c = TcpStream::connect(addr).unwrap();
            let _ = c.write_all(
                format!(
                    "POST /api/plan HTTP/1.1\r\nContent-Length: {}\r\n\r\n",
                    u32::MAX
                )
                .as_bytes(),
            );
        });
        let (stream, _) = listener.accept().unwrap();
        let mut reader = BufReader::new(&stream);
        let err = read_request(&mut reader).unwrap_err();
        t.join().unwrap();
        assert!(matches!(err, ReadError::BodyTooBig), "{err}");
    }
}
