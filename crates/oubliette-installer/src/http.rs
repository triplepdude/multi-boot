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
//!
//! A `GET` may carry that token in a `token` query parameter instead, because the
//! progress stream is opened by `EventSource`, which cannot set headers; see
//! [`authorize`]. Nothing under `/api/` changes state on a `GET`.
//!
//! # Why the `Host` header is checked, on every path
//!
//! Neither of those checks catches DNS rebinding, and the page itself is where the
//! token lives: `/` is not under `/api/`, so it was served to a request bearing any
//! `Host` at all, with `<html data-token="...">` in it. A page on `evil.example`
//! whose name is then repointed at `127.0.0.1` is *same-origin* as far as the browser
//! is concerned, so it sends `Sec-Fetch-Site: same-origin` and -- a same-origin `GET`
//! carrying no `Origin` at all -- passes both. It could read the token out of `/` and
//! then read every `GET` endpoint with it, including `/api/state`, whose event log
//! names the target disk, every container and its role, and the vault salt. For a tool
//! whose purpose is deniability, a remote site learning that this machine is building
//! a stick with a duress container is the disclosure the loopback bind was for.
//!
//! What distinguishes the page we served from a name merely pointed here is the `Host`
//! header, so it is checked against the address actually bound, on every request --
//! assets and `/` included.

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

/// How long one read may wait for bytes that never come.
///
/// `read_line` and `read_exact` have no bound of their own, and both run before
/// `authorize`, so no token was needed to park a thread in one of them for good: a
/// connection declaring `Content-Length: 1048576` and sending no body held its thread
/// and its buffer indefinitely. Measured: 400 such connections took the process from
/// one thread to 401, with nothing reclaimed seven seconds later. The module header
/// claims every limit here is explicit; the time a connection may hold a thread was
/// not one of them.
///
/// This is per read, which is what a socket timeout is, and it used to be documented as
/// "how long a client may take to send its request head and body" -- a bound on the
/// whole request, which it is not and cannot be. [`REQUEST_DEADLINE`] is that bound.
const READ_TIMEOUT: std::time::Duration = std::time::Duration::from_secs(15);

/// How long a client has to deliver its whole request, head and body.
///
/// Every byte that arrives refreshes a socket timeout, so [`READ_TIMEOUT`] alone is
/// satisfied forever by a client that dribbles: `MAX_HEAD` plus `MAX_BODY` is 1,064,960
/// bytes, and one byte every fourteen seconds delivers that in about 173 days while
/// holding one of the [`MAX_CONNECTIONS`] slots the whole time. Thirty-two of those and
/// the page the user is looking at cannot load, with no token needed for any of it.
///
/// Thirty seconds: many times what a local page on loopback needs to post a selection
/// list, and short enough that a wedged connection clears without anyone intervening.
///
/// # What this still does not bound
///
/// It is checked *between* reads -- before each line of the head and before each chunk
/// of the body -- and the socket timeout is shrunk to whatever is left of it, so no
/// single read can outlive the deadline. Inside one `BufRead::read_line` the standard
/// library loops over its own reads with nothing to interrupt it, so a client sending
/// bytes with no newline among them can still hold that one call for up to `MAX_HEAD`
/// reads. Closing that would mean parsing the head byte-wise here rather than with
/// `read_line`, in the one function where a bounds mistake has already cost a
/// memory-exhaustion bug, and the client it would stop is a local process on a
/// single-user live image that could kill this server outright instead. The body, which
/// is 64 of every 65 bytes of the exposure, is bounded exactly.
const REQUEST_DEADLINE: std::time::Duration = std::time::Duration::from_secs(30);

/// How long one write to a client may block.
///
/// Applies per write, so the long-lived progress stream is unaffected: it waits on its
/// own condition variable between events, not on the socket. What this does bound is a
/// client that stops reading until the socket buffer fills.
const WRITE_TIMEOUT: std::time::Duration = std::time::Duration::from_secs(30);

/// How many connections may be in flight at once.
///
/// One page, which holds open one progress stream and makes one request at a time;
/// anything beyond a handful is not this UI. Generous enough that a reload racing the
/// previous page's stream is never refused.
///
/// A cap means refusing, and while something holds it full a legitimate request is
/// refused too. That is the better failure: without it, 400 half-open connections took
/// the process from one thread to 401 and it kept climbing to whatever the process
/// limits allow, after which `spawn` fails and the server drops connections --
/// including the page's -- with nothing to recover it. Measured with the cap and the
/// timeout in place: 33 threads at the peak, and back to one, answering normally,
/// fifteen seconds later without intervention.
const MAX_CONNECTIONS: usize = 32;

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
            // Two hex digits after the `%`, read as bytes.
            //
            // Slicing the `&str` to parse them -- `&s[i + 1..i + 3]` -- panicked
            // whenever the `%` was followed by a character of three bytes or more,
            // because `i + 3` then lands inside that character and is not a char
            // boundary. A query string is arbitrary client input and `?a=%\u{20ac}` is
            // enough to do it, so this walks bytes and never slices.
            b'%' if i + 2 < b.len() => match (hex_digit(b[i + 1]), hex_digit(b[i + 2])) {
                (Some(hi), Some(lo)) => {
                    out.push(hi << 4 | lo);
                    i += 3;
                }
                _ => {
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

/// One hexadecimal digit's value, or `None` for anything else.
///
/// Written out rather than deferred to `u8::from_str_radix`, which also accepts a
/// leading sign -- it read `%+1` as the byte 1.
fn hex_digit(b: u8) -> Option<u8> {
    match b {
        b'0'..=b'9' => Some(b - b'0'),
        b'a'..=b'f' => Some(b - b'a' + 10),
        b'A'..=b'F' => Some(b - b'A' + 10),
        _ => None,
    }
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

/// Decide whether a request addressed this server by a name that reaches it.
///
/// Absent is allowed: HTTP/1.0 clients send no `Host`, and a browser -- which is the
/// only client that can be made to rebind -- always sends one.
pub fn host_is_ours(req: &Request, own_hosts: &[String]) -> Result<(), Refusal> {
    match req.header("host") {
        None => Ok(()),
        Some(host) if own_hosts.iter().any(|h| h == host) => Ok(()),
        Some(_) => Err(Refusal::ForeignOrigin),
    }
}

/// The `Host` values that name this listener.
///
/// Both spellings of loopback plus the IPv6 form, with the port omitted as well when
/// it is the default one a browser would not send.
pub fn own_hosts(addr: &std::net::SocketAddr) -> Vec<String> {
    let port = addr.port();
    let mut hosts = Vec::new();
    for name in ["127.0.0.1", "localhost", "[::1]"] {
        hosts.push(format!("{name}:{port}"));
        if port == 80 {
            hosts.push(name.to_string());
        }
    }
    hosts
}

/// The `Origin` values that name this listener.
///
/// Derived from [`own_hosts`] rather than written out a second time, which is the whole
/// of the point. An origin is a scheme and a host, and the two lists were built in
/// different places and disagreed: `own_hosts` omits the port when it is 80, because a
/// browser does -- the default port for a scheme is left out of the `Host` header and
/// out of a serialized origin alike -- and it has a test saying so. The hand-written
/// origin list did not. It held `http://127.0.0.1:80` and `http://localhost:80`, while a
/// page served on `--port 80` sends `Origin: http://127.0.0.1`, so nothing matched and
/// [`authorize`] refused every POST from the installer's own page as foreign: a UI that
/// loads and whose every button fails with "this request did not come from the
/// installer's own page". It also left out `[::1]`, which `own_hosts` accepts.
pub fn own_origins(addr: &std::net::SocketAddr) -> Vec<String> {
    own_hosts(addr)
        .iter()
        .map(|h| format!("http://{h}"))
        .collect()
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
    // The token normally arrives in a header, which is what makes it a defense against
    // a cross-origin request: a *simple* request cannot set one. But `EventSource`,
    // the only way a page can read Server-Sent Events, takes a URL and nothing else --
    // it has no header argument at all -- so a progress stream gated on a header is a
    // stream the page can never open. For a `GET`, which every endpoint here answers
    // without changing anything, the token may therefore also arrive as a `token`
    // query parameter. `POST`, which is where a disk wipe is started, still requires
    // the header: a cross-origin form post can put anything in a query string.
    let from_query = (req.method == "GET")
        .then(|| req.param("token"))
        .flatten()
        .unwrap_or_default();
    let supplied = req.header(TOKEN_HEADER).unwrap_or(&from_query);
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
    Io(std::io::Error),
    #[error("malformed request")]
    Malformed,
    #[error("request head over {MAX_HEAD} bytes")]
    HeadTooBig,
    #[error("the client stopped sending")]
    TimedOut,
    #[error("request body over {MAX_BODY} bytes")]
    BodyTooBig,
}

impl From<std::io::Error> for ReadError {
    fn from(e: std::io::Error) -> Self {
        // `set_read_timeout` expiring surfaces as `WouldBlock` on Unix and `TimedOut`
        // on Windows, and either way it means the client stopped sending rather than
        // that it sent something malformed. Classified here so the two get different
        // statuses -- 408 and 400 -- without the read path having to know.
        match e.kind() {
            std::io::ErrorKind::WouldBlock | std::io::ErrorKind::TimedOut => Self::TimedOut,
            _ => Self::Io(e),
        }
    }
}

/// Read one request off a connection, within [`REQUEST_DEADLINE`].
fn read_request(stream: &mut BufReader<&TcpStream>) -> Result<Request, ReadError> {
    read_request_within(stream, REQUEST_DEADLINE)
}

/// What is left of the whole-request budget, applied to the socket before the next read.
///
/// Shrinking the socket timeout to the remainder is what keeps a single read from
/// outliving the deadline: without it the last read of a request that has already used
/// 29 of its 30 seconds would still get a fresh [`READ_TIMEOUT`].
fn bound_next_read(
    stream: &BufReader<&TcpStream>,
    started: std::time::Instant,
    deadline: std::time::Duration,
) -> Result<(), ReadError> {
    let left = deadline
        .checked_sub(started.elapsed())
        .ok_or(ReadError::TimedOut)?;
    if left.is_zero() {
        return Err(ReadError::TimedOut);
    }
    stream
        .get_ref()
        .set_read_timeout(Some(left.min(READ_TIMEOUT)))
        .map_err(ReadError::Io)?;
    Ok(())
}

/// [`read_request`], with the whole-request budget as an argument.
///
/// Separate only so a test can use a budget measured in milliseconds: proving that a
/// dribbling client is cut off should not take [`REQUEST_DEADLINE`] to do it.
fn read_request_within(
    stream: &mut BufReader<&TcpStream>,
    deadline: std::time::Duration,
) -> Result<Request, ReadError> {
    let started = std::time::Instant::now();
    let mut head = String::new();
    loop {
        bound_next_read(stream, started, deadline)?;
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
    // In chunks rather than one `read_exact`, so the deadline is re-checked as the body
    // arrives. `read_exact` loops inside the standard library, and every byte that
    // arrives refreshes the socket timeout, so a client feeding one byte at a time held
    // this call -- and its thread, and its megabyte of buffer -- for as long as it cared
    // to. That is the half of `REQUEST_DEADLINE` that can be bounded exactly, and it is
    // 64 of every 65 bytes a request may carry.
    let mut body = vec![0u8; len];
    let mut filled = 0;
    while filled < len {
        bound_next_read(stream, started, deadline)?;
        let n = stream.read(&mut body[filled..])?;
        if n == 0 {
            // The client closed before delivering what its Content-Length promised.
            return Err(ReadError::Malformed);
        }
        filled += n;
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
    let (own_origins, own_hosts) = match listener.local_addr() {
        Ok(addr) => (own_origins(&addr), own_hosts(&addr)),
        // Fails closed: with no address to compare against, nothing matches and every
        // request with an `Origin` or a `Host` is refused.
        Err(_) => (Vec::new(), Vec::new()),
    };

    // Live connection count, shared with every connection thread.
    let live = Arc::new(std::sync::atomic::AtomicUsize::new(0));

    for stream in listener.incoming() {
        let Ok(mut stream) = stream else { continue };

        // Dropped rather than answered with a 503. Writing a refusal here would be
        // work done on the accept loop, and an excess connection that does not read
        // its refusal would stall every other client for as long as the write timeout
        // allows -- which is the problem, not the fix.
        if live.load(std::sync::atomic::Ordering::SeqCst) >= MAX_CONNECTIONS {
            let _ = stream.shutdown(std::net::Shutdown::Both);
            continue;
        }

        // Set before anything is read, because reading is what used to block forever.
        // A failure here is itself a reason not to proceed: an unbounded read is the
        // state this avoids.
        if stream.set_read_timeout(Some(READ_TIMEOUT)).is_err()
            || stream.set_write_timeout(Some(WRITE_TIMEOUT)).is_err()
        {
            let _ = stream.shutdown(std::net::Shutdown::Both);
            continue;
        }

        let handler = Arc::clone(&handler);
        let token = token.to_string();
        let own_origins = own_origins.clone();
        let own_hosts = own_hosts.clone();
        let counted = Counted::new(Arc::clone(&live));
        // A panicking handler takes down only its own connection. Spawning can fail
        // under resource pressure; dropping that connection is the right answer.
        //
        // The slot is released by `counted`, which this closure owns. When
        // `pthread_create` fails the closure never runs and is dropped instead -- std's
        // unix implementation reconstructs the box to do it, precisely because "the
        // thread failed to start and as a result p was not consumed" -- so
        // `Counted::drop` has already given the slot back by the time `spawn` returns
        // the error. There is deliberately no compensating decrement after this call.
        // One used to sit there, and it was a second release of the same slot: `live`
        // wrapped past zero on the first spawn failure, which made
        // `live >= MAX_CONNECTIONS` true for every connection afterwards, and the
        // installer refused all of them until it was restarted. A single transient
        // EAGAIN from the thread spawner -- what resource pressure produces, on an
        // image where RAM is also the scratch space -- was enough to make the UI
        // permanently unreachable.
        let _ = std::thread::Builder::new()
            .name("oubliette-http".into())
            .spawn(move || {
                // Decremented when this thread ends, by whichever path -- a panicking
                // handler included.
                let _counted = counted;
                let res = {
                    let mut reader = BufReader::new(&stream);
                    match read_request(&mut reader).map(Scrubbed) {
                        // Checked before the path is looked at, because the page at
                        // `/` carries the token and so needs this as much as `/api/`
                        // does.
                        Ok(Scrubbed(ref req)) => match host_is_ours(req, &own_hosts) {
                            Err(why) => Response::error(403, why.message()),
                            Ok(()) if req.path.starts_with("/api/") => {
                                match authorize(req, &token, &own_origins) {
                                    Ok(()) => handler(req),
                                    Err(why) => Response::error(403, why.message()),
                                }
                            }
                            Ok(()) => handler(req),
                        },
                        Err(ReadError::BodyTooBig) => Response::error(413, "request too large"),
                        Err(ReadError::HeadTooBig) => Response::error(413, "headers too large"),
                        Err(ReadError::TimedOut) => Response::error(408, "request timed out"),
                        Err(_) => Response::error(400, "malformed request"),
                    }
                };
                let _ = write_response(&mut stream, res);
                let _ = stream.shutdown(std::net::Shutdown::Both);
            });
    }
}

/// A request whose body is scrubbed when it is dropped.
///
/// The body of a `POST /api/install` is the JSON text carrying every passphrase the
/// user typed, the duress one included. It was freed unscrubbed on this connection
/// thread, leaving them readable in the heap of a root process that goes on running
/// after the install -- the kiosk session lasts until the machine is shut down. The
/// route's own copies are zeroized; this is the copy they were parsed out of.
struct Scrubbed(Request);

impl Drop for Scrubbed {
    fn drop(&mut self) {
        scrub(&mut self.0);
    }
}

/// Overwrite whatever a request body may have been carrying.
///
/// Separate from the `Drop` above so it can be tested: observing the buffer after the
/// drop would mean reading memory the allocator has taken back.
///
/// The slice is zeroed rather than the `Vec`. `Vec::zeroize` also clears the length,
/// which leaves nothing a test can read back and so no way to tell a scrub from a
/// no-op; what it adds over this is covering spare capacity, and a body has none --
/// [`read_request`] allocates it at exactly the declared `Content-Length` and fills
/// it with one `read_exact`.
fn scrub(req: &mut Request) {
    use zeroize::Zeroize;
    req.body.as_mut_slice().zeroize();
}

/// Holds one of the [`MAX_CONNECTIONS`] slots for as long as it is alive.
///
/// A guard rather than a decrement at the end of the thread body, so a handler that
/// panics releases its slot too; otherwise a panicking route -- and there was one,
/// reachable from a query string -- would retire a slot permanently and the server
/// would stop answering after thirty-two of them.
struct Counted(Arc<std::sync::atomic::AtomicUsize>);

impl Counted {
    fn new(live: Arc<std::sync::atomic::AtomicUsize>) -> Self {
        live.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
        Self(live)
    }
}

impl Drop for Counted {
    fn drop(&mut self) {
        // Saturating, where `fetch_sub` wraps. Releasing a slot twice is a bug wherever
        // it comes from, but the cost of one should be a miscounted slot, not a count of
        // `usize::MAX` -- which makes `live >= MAX_CONNECTIONS` true for the life of the
        // process and refuses every connection from then on. That is what the removed
        // decrement in `serve` did on its first spawn failure.
        //
        // Spelled out as the compare-exchange loop rather than written with
        // `fetch_update`, which Rust 1.100 deprecated in favor of `try_update`: with
        // warnings denied, the deprecation was a build failure on a toolchain that had
        // it and `try_update` a build failure on one that did not. The loop is what
        // either name expands to, and depends on no release.
        let mut live = self.0.load(std::sync::atomic::Ordering::SeqCst);
        loop {
            match self.0.compare_exchange_weak(
                live,
                live.saturating_sub(1),
                std::sync::atomic::Ordering::SeqCst,
                std::sync::atomic::Ordering::SeqCst,
            ) {
                Ok(_) => break,
                Err(actual) => live = actual,
            }
        }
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

    /// The failed-spawn path must release a connection slot exactly once.
    ///
    /// `serve` takes the slot on the accept loop and hands the guard to the closure the
    /// new thread will own. When `pthread_create` fails, that closure is dropped rather
    /// than run, so the guard's `Drop` is what gives the slot back -- and a second,
    /// compensating release is what used to wrap the count past zero and leave the
    /// server refusing every connection for the rest of the process's life.
    #[test]
    fn a_connection_slot_is_released_once_when_the_thread_never_starts() {
        use std::sync::atomic::Ordering::SeqCst;

        let live = Arc::new(std::sync::atomic::AtomicUsize::new(0));
        let counted = Counted::new(Arc::clone(&live));
        assert_eq!(live.load(SeqCst), 1, "the slot is taken before the spawn");

        // The closure `serve` builds, as far as the slot is concerned.
        let closure = move || {
            let _counted = counted;
        };
        // And what std does with it when the thread cannot start.
        drop(closure);

        assert_eq!(
            live.load(SeqCst),
            0,
            "the guard's Drop released the slot, so serve must not release it again"
        );
    }

    /// Releasing one slot too many must clamp, not wrap.
    #[test]
    fn a_slot_released_twice_clamps_at_zero_rather_than_wrapping() {
        use std::sync::atomic::Ordering::SeqCst;

        let live = Arc::new(std::sync::atomic::AtomicUsize::new(0));
        let first = Counted::new(Arc::clone(&live));
        let second = Counted::new(Arc::clone(&live));
        assert_eq!(live.load(SeqCst), 2);
        drop(first);
        drop(second);
        assert_eq!(live.load(SeqCst), 0);

        // A release with no matching take. `fetch_sub` would leave `usize::MAX` here,
        // and `live >= MAX_CONNECTIONS` would be true for every later connection.
        drop(Counted(Arc::clone(&live)));
        assert_eq!(
            live.load(SeqCst),
            0,
            "clamped at zero; a wrapped count locks the server out permanently"
        );
        assert!(live.load(SeqCst) < MAX_CONNECTIONS);
    }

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

    /// A `GET` with the token in the query string, which is all `EventSource` can send.
    fn stream_req(query: &str) -> Request {
        Request {
            method: "GET".into(),
            path: "/api/progress".into(),
            query: query.into(),
            headers: vec![
                ("origin".into(), "http://127.0.0.1:7865".into()),
                ("sec-fetch-site".into(), "same-origin".into()),
            ],
            ..Default::default()
        }
    }

    #[test]
    fn the_progress_stream_the_page_opens_is_allowed() {
        // The regression this exists for: `/api/progress` is read with `EventSource`,
        // which cannot set a request header, so requiring one made the install's only
        // live log and progress channel permanently 403 -- an install that writes a
        // disk for most of an hour reported nothing at all while it ran.
        let r = stream_req(&format!("token={TOKEN}"));
        assert_eq!(authorize(&r, TOKEN, &origins()), Ok(()));
    }

    #[test]
    fn a_query_token_still_has_to_be_the_right_one() {
        for query in ["", "token=", "token=nope", "nottoken=0123456789abcdef"] {
            let r = stream_req(query);
            assert_eq!(
                authorize(&r, TOKEN, &origins()),
                Err(Refusal::BadToken),
                "query {query:?} should not have been accepted"
            );
        }
    }

    #[test]
    fn a_post_cannot_use_a_query_token() {
        // The header requirement is what stops a cross-origin form post, and a form's
        // action can carry any query string, so the relaxation must not reach `POST`.
        let r = Request {
            method: "POST".into(),
            path: "/api/install".into(),
            query: format!("token={TOKEN}"),
            ..Default::default()
        };
        assert_eq!(authorize(&r, TOKEN, &origins()), Err(Refusal::BadToken));
    }

    #[test]
    fn a_query_token_does_not_excuse_a_foreign_origin() {
        let mut r = stream_req(&format!("token={TOKEN}"));
        r.headers = vec![("origin".into(), "http://evil.example".into())];
        assert_eq!(
            authorize(&r, TOKEN, &origins()),
            Err(Refusal::ForeignOrigin)
        );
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
    fn a_request_naming_another_host_is_refused() {
        // The rebinding shape: a page served from evil.example whose name now points
        // at 127.0.0.1. The browser calls that same-origin and sends no Origin, so
        // only the Host header tells the two apart -- and `/`, which carries the
        // token in the page it serves, is not under `/api/` and was not gated at all.
        let hosts = own_hosts(&"127.0.0.1:7865".parse().unwrap());
        for host in [
            "evil.example:7865",
            "evil.example",
            "127.0.0.1:7866",
            "127.0.0.1.evil.example:7865",
            "",
        ] {
            let r = Request {
                method: "GET".into(),
                path: "/".into(),
                headers: vec![
                    ("host".into(), host.to_string()),
                    ("sec-fetch-site".into(), "same-origin".into()),
                ],
                ..Default::default()
            };
            assert_eq!(
                host_is_ours(&r, &hosts),
                Err(Refusal::ForeignOrigin),
                "host {host:?} should not have been accepted"
            );
        }
    }

    #[test]
    fn the_page_we_served_names_a_host_that_reaches_us() {
        let hosts = own_hosts(&"127.0.0.1:7865".parse().unwrap());
        for host in ["127.0.0.1:7865", "localhost:7865", "[::1]:7865"] {
            let r = Request {
                headers: vec![("host".into(), host.to_string())],
                ..Default::default()
            };
            assert_eq!(host_is_ours(&r, &hosts), Ok(()), "{host}");
        }
        // No Host at all: HTTP/1.0 and plain scripted clients. A browser always sends
        // one, and a browser is the only client that can be made to rebind.
        assert_eq!(host_is_ours(&Request::default(), &hosts), Ok(()));
    }

    #[test]
    fn a_default_port_may_be_left_off_as_a_browser_leaves_it_off() {
        let hosts = own_hosts(&"127.0.0.1:80".parse().unwrap());
        for host in ["127.0.0.1", "localhost", "127.0.0.1:80"] {
            let r = Request {
                headers: vec![("host".into(), host.to_string())],
                ..Default::default()
            };
            assert_eq!(host_is_ours(&r, &hosts), Ok(()), "{host}");
        }
    }

    #[test]
    fn an_origin_may_leave_a_default_port_off_as_a_browser_leaves_it_off() {
        /* The `Host` list handled this and had a test for it; the origin list was
         * written out separately, two lines of `format!` in `serve`, and did not. A
         * browser leaves the default port for a scheme out of both -- so a page served
         * on `--port 80` sends `Origin: http://127.0.0.1` with no port, which matched
         * neither `http://127.0.0.1:80` nor `http://localhost:80`.
         *
         * `authorize` then refused it as a foreign origin. Browsers send `Origin` on
         * every POST, including same-origin ones, and POST is where a provisioning run
         * is started: the installer's page would load and every button on it would fail
         * with "this request did not come from the installer's own page". */
        let origins = own_origins(&"127.0.0.1:80".parse().unwrap());
        let post = |origin: &str| Request {
            method: "POST".into(),
            path: "/api/start".into(),
            headers: vec![
                ("origin".into(), origin.to_string()),
                (TOKEN_HEADER.into(), "tok".into()),
            ],
            ..Default::default()
        };
        for origin in [
            "http://127.0.0.1",
            "http://localhost",
            "http://[::1]",
            "http://127.0.0.1:80",
        ] {
            assert_eq!(
                authorize(&post(origin), "tok", &origins),
                Ok(()),
                "a page on port 80 sends {origin:?} and this is its own request"
            );
        }
        // And nothing was loosened on the way: a foreign origin is still foreign, and
        // the near-miss that a prefix comparison would have let through still fails.
        for origin in [
            "http://evil.example",
            "http://127.0.0.1.evil.example",
            "http://127.0.0.1:81",
            "https://127.0.0.1",
        ] {
            assert_eq!(
                authorize(&post(origin), "tok", &origins),
                Err(Refusal::ForeignOrigin),
                "origin {origin:?} should not have been accepted"
            );
        }
    }

    #[test]
    fn the_origin_list_and_the_host_list_cannot_disagree() {
        /* The bug above was not a missing case, it was two lists of the same thing
         * maintained in two places. Asserted as a relationship rather than as a set of
         * strings, so a spelling added to one has to appear in the other or this fails.
         */
        for port in [80u16, 443, 7865, 8080] {
            let addr: std::net::SocketAddr = format!("127.0.0.1:{port}").parse().unwrap();
            let hosts = own_hosts(&addr);
            let origins = own_origins(&addr);
            assert_eq!(
                origins.len(),
                hosts.len(),
                "port {port}: {} hosts but {} origins",
                hosts.len(),
                origins.len()
            );
            for host in &hosts {
                assert!(
                    origins.contains(&format!("http://{host}")),
                    "port {port}: host {host:?} has no matching origin in {origins:?}"
                );
            }
        }
    }

    #[test]
    fn a_dribbling_client_is_cut_off_by_the_whole_request_deadline() {
        /* A socket timeout is refreshed by every byte that arrives, so READ_TIMEOUT
         * alone was satisfied forever by a client sending one byte at a time: MAX_HEAD
         * plus MAX_BODY at one byte per fourteen seconds is about 173 days holding one
         * of the 32 connection slots, with no token needed for any of it. Its own doc
         * comment said it bounded "the request head and body", which it never did.
         *
         * Driven through `read_request_within` with a short budget, because the thing
         * being proved is that there IS a whole-request bound, not what its value is.
         */
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let addr = listener.local_addr().unwrap();

        let (release, wait) = std::sync::mpsc::channel::<()>();
        let client = std::thread::spawn(move || {
            let mut c = TcpStream::connect(addr).unwrap();
            // A complete head promising a body, then the body one byte at a time,
            // slowly enough to be a dribble and fast enough to beat a per-read timeout
            // forever. This is the shape; only the rate differs from the real case.
            let _ = c.write_all(b"POST /api/start HTTP/1.1\r\nContent-Length: 4096\r\n\r\n");
            let _ = c.flush();
            for _ in 0..4096 {
                // Stops as soon as the server has given up, which it signals. Without
                // this the thread kept dribbling its whole 4096 bytes into a socket
                // buffer nobody was reading, and `join` below waited out all 82
                // seconds of it -- a test that proved a bound by taking 83 seconds.
                if wait.try_recv().is_ok() {
                    break;
                }
                if c.write_all(b"x").is_err() || c.flush().is_err() {
                    break;
                }
                std::thread::sleep(std::time::Duration::from_millis(20));
            }
        });

        let (stream, _) = listener.accept().unwrap();
        let mut reader = BufReader::new(&stream);
        let budget = std::time::Duration::from_millis(300);
        let start = std::time::Instant::now();
        let err = read_request_within(&mut reader, budget)
            .expect_err("a client still dribbling at the deadline must be cut off");
        let took = start.elapsed();

        assert!(
            matches!(err, ReadError::TimedOut),
            "the refusal should be the deadline, not something else: {err:?}"
        );
        /* The bound is the point: the client would have taken 4096 * 20ms = 82 seconds
         * to finish, and every one of its reads succeeded well inside READ_TIMEOUT, so
         * nothing but the whole-request budget can have stopped this. Generous upper
         * bound so a loaded machine does not make it flaky, and far below the 82
         * seconds the old code would have waited. */
        assert!(
            took < std::time::Duration::from_secs(10),
            "it took {took:?}, so the deadline did not bound it"
        );
        assert!(
            took >= budget,
            "it gave up after {took:?}, before the budget it was given"
        );

        let _ = release.send(());
        client.join().unwrap();
    }

    #[test]
    fn the_last_read_of_a_request_cannot_outlive_the_deadline() {
        /* The deadline is checked between reads, which on its own would let the read
         * that happens to be in flight when it expires run for a further READ_TIMEOUT:
         * a request that has used 29 of its 30 seconds would get a fresh fifteen. So
         * `bound_next_read` shrinks the socket timeout to whatever is left, and this is
         * the assertion that it does. A client that sends a complete head promising a
         * body and then sends nothing blocks in the body read, and the only thing that
         * can end it is that timeout being the remaining budget rather than the
         * per-read one. */
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let addr = listener.local_addr().unwrap();
        let (release, wait) = std::sync::mpsc::channel::<()>();
        let client = std::thread::spawn(move || {
            let mut c = TcpStream::connect(addr).unwrap();
            let _ = c.write_all(b"POST /api/start HTTP/1.1\r\nContent-Length: 64\r\n\r\n");
            let _ = c.flush();
            // Held open and silent, so there is no end of input to stop at either.
            let _ = wait.recv_timeout(std::time::Duration::from_secs(5));
        });

        let (stream, _) = listener.accept().unwrap();
        let mut reader = BufReader::new(&stream);
        let budget = std::time::Duration::from_millis(250);
        let start = std::time::Instant::now();
        let err =
            read_request_within(&mut reader, budget).expect_err("a silent body must time out");
        let took = start.elapsed();
        assert!(matches!(err, ReadError::TimedOut), "{err:?}");
        assert!(
            took < READ_TIMEOUT,
            "it waited {took:?}, which is the per-read timeout rather than the {budget:?} \
             left of the request's own budget"
        );
        let _ = release.send(());
        client.join().unwrap();
    }

    #[test]
    fn a_body_that_arrives_promptly_is_still_read_whole() {
        // The other half: the body is read in chunks now, so the loop that does it has
        // to actually assemble the whole body. A short read mishandled here would
        // truncate a selection list rather than fail, which is worse than refusing.
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let addr = listener.local_addr().unwrap();
        let body: Vec<u8> = (0..8192u32).map(|i| (i % 251) as u8).collect();
        let expect = body.clone();
        let t = std::thread::spawn(move || {
            let mut c = TcpStream::connect(addr).unwrap();
            let head = format!(
                "POST /api/start HTTP/1.1\r\nContent-Length: {}\r\n\r\n",
                body.len()
            );
            c.write_all(head.as_bytes()).unwrap();
            // In pieces, with the stream flushed between them, so the reader really
            // does see several short reads rather than one.
            for chunk in body.chunks(777) {
                c.write_all(chunk).unwrap();
                c.flush().unwrap();
            }
        });
        let (stream, _) = listener.accept().unwrap();
        let mut reader = BufReader::new(&stream);
        let r = read_request(&mut reader).expect("a prompt body must be read");
        t.join().unwrap();
        assert_eq!(r.body.len(), expect.len());
        assert_eq!(
            r.body, expect,
            "the chunked read reassembled the body wrongly"
        );
    }

    #[test]
    fn the_whole_request_deadline_is_the_one_the_server_uses() {
        /* `read_request_within` exists for the tests, and a constant that nothing reads
         * is a bound nobody has. This is the assertion that the real path goes through
         * REQUEST_DEADLINE rather than through some other number. */
        assert!(
            REQUEST_DEADLINE > READ_TIMEOUT,
            "a whole-request budget shorter than one read's is not a budget: \
             {REQUEST_DEADLINE:?} vs {READ_TIMEOUT:?}"
        );
        let me = include_str!("http.rs");
        let code = me
            .split_once("#[cfg(test)]")
            .map(|(before, _)| before)
            .expect("there is a test module below the code");
        let body = code
            .split_once("fn read_request(")
            .map(|(_, rest)| rest)
            .expect("read_request is in this file")
            .split_once("\nfn ")
            .map(|(b, _)| b)
            .expect("something is defined after it");
        assert!(
            body.contains("REQUEST_DEADLINE"),
            "read_request must pass REQUEST_DEADLINE, or the deadline only exists in \
             the tests that pass their own"
        );
    }

    #[test]
    fn an_unknown_bound_address_refuses_every_named_host() {
        // `local_addr` failing leaves nothing to compare against, and the answer to
        // "I cannot tell" is no.
        let r = Request {
            headers: vec![("host".into(), "127.0.0.1:7865".into())],
            ..Default::default()
        };
        assert_eq!(host_is_ours(&r, &[]), Err(Refusal::ForeignOrigin));
    }

    #[test]
    fn a_request_body_is_scrubbed_when_the_connection_ends() {
        // The body of a POST /api/install is the JSON text holding every passphrase
        // the user typed, the duress one included. This is what `Scrubbed`'s `Drop`
        // runs; the drop itself cannot be observed, because by then the buffer belongs
        // to the allocator again.
        let secret = b"{\"passphrases\":{\"cover\":\"correct horse battery\"}}";
        let mut req = Request {
            method: "POST".into(),
            path: "/api/install".into(),
            body: secret.to_vec(),
            ..Default::default()
        };
        scrub(&mut req);
        assert!(
            req.body.iter().all(|b| *b == 0),
            "the passphrase survived: {:?}",
            String::from_utf8_lossy(&req.body)
        );
        // Not vacuous: a body that had been emptied rather than overwritten would
        // satisfy the assertion above by having nothing in it.
        assert_eq!(req.body.len(), secret.len());
    }

    #[test]
    fn a_connection_slot_is_released_however_its_thread_ends() {
        use std::sync::atomic::{AtomicUsize, Ordering};
        let live = Arc::new(AtomicUsize::new(0));

        let held = Counted::new(Arc::clone(&live));
        assert_eq!(live.load(Ordering::SeqCst), 1);
        drop(held);
        assert_eq!(live.load(Ordering::SeqCst), 0);

        // The case a plain decrement at the end of the thread body would miss. A
        // handler that panics has to give its slot back, or a panicking route -- and
        // there was one, reachable from a query string -- would retire slots one at a
        // time until the server answered nothing at all.
        let hushed = std::panic::take_hook();
        std::panic::set_hook(Box::new(|_| {}));
        let counted = Counted::new(Arc::clone(&live));
        let result = std::panic::catch_unwind(move || {
            let _counted = counted;
            panic!("a handler fell over");
        });
        std::panic::set_hook(hushed);
        assert!(result.is_err());
        assert_eq!(
            live.load(Ordering::SeqCst),
            0,
            "a panicking handler kept its connection slot"
        );
    }

    #[test]
    fn a_stalled_read_is_a_timeout_not_a_malformed_request() {
        // The two deserve different answers: one client gave up, the other sent
        // nonsense. `WouldBlock` is what an expired `set_read_timeout` gives on Unix.
        for kind in [std::io::ErrorKind::WouldBlock, std::io::ErrorKind::TimedOut] {
            let e = ReadError::from(std::io::Error::new(kind, "slow"));
            assert!(matches!(e, ReadError::TimedOut), "{kind:?} became {e:?}");
        }
        let other = ReadError::from(std::io::Error::new(
            std::io::ErrorKind::ConnectionReset,
            "gone",
        ));
        assert!(matches!(other, ReadError::Io(_)), "{other:?}");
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
        // A sign is not a hex digit, though `u8::from_str_radix` took one and read this
        // as the byte 1.
        assert_eq!(percent_decode("%+1"), "% 1");
    }

    #[test]
    fn a_percent_before_a_multibyte_character_does_not_panic() {
        // These are the shapes the ASCII cases above missed: the two bytes after the
        // `%` fall inside one character, so parsing them by slicing the `&str` was a
        // panic on a char boundary rather than a parse failure. Three bytes, four
        // bytes, and one of each in a full query string.
        assert_eq!(percent_decode("%\u{20ac}"), "%\u{20ac}");
        assert_eq!(percent_decode("%\u{20ac}x"), "%\u{20ac}x");
        assert_eq!(percent_decode("%\u{1f600}"), "%\u{1f600}");
        let r = Request {
            query: "name=%\u{1f600}&token=%\u{20ac}".into(),
            ..Default::default()
        };
        assert_eq!(r.param("name").as_deref(), Some("%\u{1f600}"));
        assert_eq!(r.param("token").as_deref(), Some("%\u{20ac}"));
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
