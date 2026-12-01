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
//!
//! # Why the user at the other end is checked, before anything else
//!
//! The token keeps out web pages. It does not keep out the machine's other users: the
//! page at `/` has to hand the token to the browser, so any local process that asked
//! for `/` with the right `Host` got it, whatever user it ran as -- and with it full
//! authority over a process running as root: wiping any disk, reading the install
//! log, holding the one-install latch. On the live image that is no boundary, since
//! everything there runs as root. On a desktop where someone ran
//! `sudo oubliette-installer`, it made every other account a disk-wiping one.
//!
//! Loopback TCP carries no credentials, but the kernel records which user created
//! each socket, and `/proc/net/tcp` shows it. So every connection is matched to its
//! client socket there, and answered only for root, the user this process runs as,
//! and the user who started it through sudo or pkexec -- see [`Peers`]. A connection
//! whose owner cannot be found is refused: this fails closed.

use std::io::{Read, Write};
use std::net::{SocketAddr, TcpListener, TcpStream};
use std::sync::Arc;

use zeroize::Zeroizing;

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
/// # How it is applied
///
/// It is checked before every read -- each byte of the head and each chunk of the body
/// -- and the socket timeout is shrunk to whatever is left of it, so no single read can
/// outlive the deadline. The head used to be read with `BufRead::read_line`, inside
/// which the standard library loops over its own reads with nothing to interrupt it, so
/// a client sending bytes with no newline among them could hold that one call for up to
/// `MAX_HEAD` reads; that gap closed when the head came to be read a byte at a time,
/// for the reason given on [`Request::body`].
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
#[derive(Debug, Clone)]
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
    ///
    /// The body of a `POST /api/install` is the JSON text carrying every passphrase
    /// the user typed, the duress one included, and this process is root and keeps
    /// running after the install for as long as the kiosk session lasts. So the body
    /// is wiped when the request is dropped, and it is wiped by its type rather than
    /// by a wrapper the serve loop had to remember to apply: a `Zeroizing` has no path
    /// on which it is freed unwiped, whoever holds it.
    ///
    /// The wrapper was not the whole problem. The head was read through a `BufReader`
    /// over the socket, and a `BufReader` reads ahead: for a small `POST` the whole
    /// body arrives in the same segment as the head, so the reader's 8 KiB buffer held
    /// a complete copy of the JSON -- passphrases included -- that nothing wiped, and
    /// it was freed with the reader when the connection thread ended. The scrub ran on
    /// the copy in this field and missed the one in the buffer it had been read from.
    /// `read_request` therefore takes the head a byte at a time, straight off the
    /// socket into a `Zeroizing` buffer of its own, and the body in chunks into this
    /// one; there is no buffer between the socket and this field.
    ///
    /// What remains out of reach is inside `serde_json`. A string with no escape
    /// sequences is borrowed from this body and copied once, into the `String` that
    /// becomes the `Zeroizing<String>` in `JobRequest::passphrases`. A string with an
    /// escape in it -- `JSON.stringify` escapes a double quote, a backslash and the
    /// control characters, and nothing else -- is unescaped into the deserializer's
    /// own scratch `Vec<u8>` first, and that scratch is freed unwiped when the
    /// deserializer is. A passphrase containing one of those three characters leaves
    /// that one copy behind, and nothing short of a fork of the parser would stop it.
    pub body: Zeroizing<Vec<u8>>,
}

// Written out rather than derived: `Zeroizing` has no `Default` impl, and the tests
// build requests with `..Default::default()`.
impl Default for Request {
    fn default() -> Self {
        Self {
            method: String::new(),
            path: String::new(),
            query: String::new(),
            headers: Vec::new(),
            body: Zeroizing::new(Vec::new()),
        }
    }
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
fn read_request(stream: &TcpStream) -> Result<Request, ReadError> {
    read_request_within(stream, REQUEST_DEADLINE)
}

/// What is left of the whole-request budget, applied to the socket before the next read.
///
/// Shrinking the socket timeout to the remainder is what keeps a single read from
/// outliving the deadline: without it the last read of a request that has already used
/// 29 of its 30 seconds would still get a fresh [`READ_TIMEOUT`].
fn bound_next_read(
    stream: &TcpStream,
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
        .set_read_timeout(Some(left.min(READ_TIMEOUT)))
        .map_err(ReadError::Io)?;
    Ok(())
}

/// Whether a head ends in the blank line that separates it from the body.
///
/// Both line endings, because the old line-by-line reader accepted a blank line spelled
/// either way and so does everything that speaks to this server: `\r\n\r\n` ends in
/// `\n\r\n`, a bare `\n\n` is the other spelling, and a `\n` line followed by a
/// `\r\n` one is the mixed case that only the three-byte check catches.
fn head_is_complete(head: &[u8]) -> bool {
    head.ends_with(b"\n\n") || head.ends_with(b"\n\r\n")
}

/// [`read_request`], with the whole-request budget as an argument.
///
/// Separate only so a test can use a budget measured in milliseconds: proving that a
/// dribbling client is cut off should not take [`REQUEST_DEADLINE`] to do it.
fn read_request_within(
    mut stream: &TcpStream,
    deadline: std::time::Duration,
) -> Result<Request, ReadError> {
    let started = std::time::Instant::now();

    // The head, one byte at a time, straight off the socket, into a buffer that is
    // wiped when this function returns.
    //
    // A byte at a time because anything that reads more than it needs has to keep the
    // excess somewhere, and for a small POST the excess is the body: the `BufReader`
    // this replaced held the whole JSON of a `POST /api/install`, passphrases and all,
    // in a buffer nothing wiped. `TcpStream::peek` could look ahead without consuming,
    // but it returns at once whenever anything is waiting, so a client that sent half a
    // head and stalled would spin this thread until the deadline, and a terminator split
    // across two arrivals needs a second code path. One `read` per byte is two system
    // calls per byte with the deadline check; a request head from the page is a few
    // hundred bytes and the connection is loopback, so that is well under a millisecond,
    // and the 16 KiB worst case is a few. The limit is applied to the read itself, not
    // to its result -- the bug this reader's predecessor had was checking `MAX_HEAD`
    // after `read_line` had already buffered the line -- and the deadline is checked
    // before every byte, which closes the one gap `read_line` left: nothing here can
    // sit in a single call for longer than the budget allows.
    let mut head: Zeroizing<Vec<u8>> = Zeroizing::new(Vec::with_capacity(1024));
    let mut byte = [0u8; 1];
    loop {
        if head.len() >= MAX_HEAD {
            return Err(ReadError::HeadTooBig);
        }
        bound_next_read(stream, started, deadline)?;
        let n = stream.read(&mut byte)?;
        if n == 0 {
            return Err(ReadError::Malformed);
        }
        head.push(byte[0]);
        if head_is_complete(&head) {
            break;
        }
    }

    // Parsed from the wiped buffer in place; nothing below copies the head out whole.
    let text = std::str::from_utf8(&head).map_err(|_| ReadError::Malformed)?;
    let mut lines = text.lines();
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
    // to. Read directly into the buffer that becomes `Request::body`, so the only copy
    // of the body is the one that is wiped with the request.
    let mut body = Zeroizing::new(vec![0u8; len]);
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

/// The local users this server will answer.
///
/// Root; the user this process runs as, which is root for an install and someone's
/// own account for a preview; and whoever started it through `sudo` or `pkexec`, who
/// is the person at the browser on a desktop. Read from `SUDO_UID` and `PKEXEC_UID`,
/// which only the program that elevated this process could have set, it running as
/// root by then.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Peers {
    allowed: Vec<u32>,
}

/// What a connection from anyone else is told.
pub const NOT_A_PEER: &str = "this installer answers only root and the user who started it \
     (through sudo or pkexec), because it runs as root and can erase any disk";

impl Peers {
    /// Root, this process's own user, and `SUDO_UID` or `PKEXEC_UID` if either is set.
    pub fn from_environment() -> Self {
        let elevated_by = ["SUDO_UID", "PKEXEC_UID"]
            .iter()
            .filter_map(|var| std::env::var(var).ok()?.trim().parse().ok());
        Self::only(own_uid().into_iter().chain(elevated_by))
    }

    /// Root and the users given.
    pub fn only(users: impl IntoIterator<Item = u32>) -> Self {
        let mut allowed: Vec<u32> = std::iter::once(0).chain(users).collect();
        allowed.sort_unstable();
        allowed.dedup();
        Self { allowed }
    }

    /// Whether a connection from this user is answered. `None` -- an owner that could
    /// not be found -- is not.
    pub fn admits(&self, uid: Option<u32>) -> bool {
        uid.is_some_and(|uid| self.allowed.contains(&uid))
    }

    /// The users answered, for the startup line.
    pub fn users(&self) -> &[u32] {
        &self.allowed
    }
}

/// This process's effective user, from `/proc/self/status`.
fn own_uid() -> Option<u32> {
    let status = std::fs::read_to_string("/proc/self/status").ok()?;
    let line = status.lines().find(|l| l.starts_with("Uid:"))?;
    // Real, effective, saved, filesystem.
    line.split_whitespace().nth(2)?.parse().ok()
}

/// The user that created the client end of a loopback TCP connection.
fn peer_uid(stream: &TcpStream) -> Option<u32> {
    let client = stream.peer_addr().ok()?;
    let server = stream.local_addr().ok()?;
    let table = match client {
        SocketAddr::V4(_) => "/proc/net/tcp",
        SocketAddr::V6(_) => "/proc/net/tcp6",
    };
    socket_owner(&std::fs::read_to_string(table).ok()?, client, server)
}

/// The `uid` column of the row in a `/proc/net/tcp` table whose local address is
/// `client` and whose remote address is `server`: the client's own socket, as the
/// kernel lists it. The server's socket for the same connection is the row the other
/// way round, and owned by this process, so matching it would admit everyone.
fn socket_owner(table: &str, client: SocketAddr, server: SocketAddr) -> Option<u32> {
    let local = proc_net_address(client);
    let remote = proc_net_address(server);
    table.lines().skip(1).find_map(|row| {
        let mut fields = row.split_whitespace().skip(1);
        let (l, r) = (fields.next()?, fields.next()?);
        if l != local || r != remote {
            return None;
        }
        // st, tx_queue:rx_queue, tr:tm->when, retrnsmt, then uid.
        fields.nth(4)?.parse().ok()
    })
}

/// An address as `/proc/net/tcp` and `tcp6` print one: each 32-bit word of the address
/// as the kernel holds it, which is network order read as a native integer, in `%08X`,
/// then the port in `%04X`. Measured on a loopback connection: 127.0.0.1 port 7865 is
/// `0100007F:1EB9` on x86-64.
fn proc_net_address(addr: SocketAddr) -> String {
    let words: String = match addr {
        SocketAddr::V4(a) => format!("{:08X}", u32::from_ne_bytes(a.ip().octets())),
        SocketAddr::V6(a) => {
            let octets = a.ip().octets();
            let (words, _) = octets.as_chunks::<4>();
            words
                .iter()
                .map(|w| format!("{:08X}", u32::from_ne_bytes(*w)))
                .collect()
        }
    };
    format!("{words}:{:04X}", addr.port())
}

/// Serve connections until the listener fails.
///
/// One thread per connection, which for a single-page UI on loopback means at most a
/// handful at a time. Only `peers` are answered at all; `token` guards every path
/// starting `/api/`.
pub fn serve(listener: &TcpListener, token: &str, handler: Handler, peers: &Peers) {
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
        let peers = peers.clone();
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
                    // Read straight off the socket: a buffered reader here would hold
                    // its own copy of the body. See `Request::body`. The request, and
                    // with it the only copy of the body, is dropped at the end of this
                    // block, which is what wipes it.
                    // Looked up in this thread rather than on the accept loop, which
                    // does no work for a connection beyond handing it on; answered
                    // once the request has been read, so the refusal is not lost to
                    // the reset that closing on unread bytes sends.
                    let admitted = peers.admits(peer_uid(&stream));
                    match read_request(&stream) {
                        // Before anything else, because the page at `/` carries the
                        // token. See "Why the user at the other end is checked".
                        Ok(_) if !admitted => Response::error(403, NOT_A_PEER),
                        // Checked before the path is looked at, because the page at
                        // `/` carries the token and so needs this as much as `/api/`
                        // does.
                        Ok(ref req) => match host_is_ours(req, &own_hosts) {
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
        let budget = std::time::Duration::from_millis(300);
        let start = std::time::Instant::now();
        let err = read_request_within(&stream, budget)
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
        let budget = std::time::Duration::from_millis(250);
        let start = std::time::Instant::now();
        let err = read_request_within(&stream, budget).expect_err("a silent body must time out");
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
        let r = read_request(&stream).expect("a prompt body must be read");
        t.join().unwrap();
        assert_eq!(r.body.len(), expect.len());
        assert_eq!(
            *r.body, expect,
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
    fn the_body_is_wiped_by_its_type_rather_than_by_a_wrapper() {
        /* The body of a POST /api/install is the JSON text holding every passphrase
         * the user typed, the duress one included. It used to be a plain `Vec<u8>`
         * scrubbed by a wrapper applied in `serve`, and the scrub could be observed
         * only on the copy in the field -- while a second copy, in the `BufReader`
         * the field had been filled from, was freed unwiped. Now the field's type is
         * what wipes it, so the statement is made at compile time: a `Request` whose
         * body is not a `Zeroizing` does not build. The drop itself is still not
         * observable, because by then the buffer belongs to the allocator again. */
        fn wiped(req: &Request) -> &Zeroizing<Vec<u8>> {
            &req.body
        }
        let secret = b"{\"passphrases\":{\"cover\":\"correct horse battery\"}}";
        let req = Request {
            method: "POST".into(),
            path: "/api/install".into(),
            body: secret.to_vec().into(),
            ..Default::default()
        };
        assert_eq!(wiped(&req).as_slice(), secret);
    }

    #[test]
    fn nothing_buffers_between_the_socket_and_the_request() {
        /* The half of the fix no runtime test can see. A `BufReader` over the socket
         * reads ahead, and for a small POST the whole body arrives with the head, so
         * the reader's buffer held a copy of the passphrases that no scrub reached.
         * There is no buffer to inspect for the residue once it is gone, so this is
         * asserted structurally, the way `the_whole_request_deadline_is_the_one_the_
         * server_uses` is: the production half of this file must not name a buffered
         * reader at all. A `read_to_end`, a `read_line` or a `BufReader` put back
         * between the socket and `Request::body` fails here, with the test module cut
         * off first so this sentence does not satisfy the search. */
        let me = include_str!("http.rs");
        let code = me
            .split_once("#[cfg(test)]")
            .map(|(before, _)| before)
            .expect("there is a test module below the code");
        // Code lines only: the comments above are allowed to say what was wrong.
        let code: String = code
            .lines()
            .filter(|line| !line.trim_start().starts_with("//"))
            .collect::<Vec<_>>()
            .join("\n");
        for buffered in [
            "BufReader",
            "BufRead",
            "read_line",
            "read_to_end",
            "read_until",
        ] {
            assert!(
                !code.contains(buffered),
                "http.rs uses {buffered} again; whatever it reads ahead of the request \
                 is a copy of the body that nothing wipes"
            );
        }
    }

    #[test]
    fn a_body_split_across_two_writes_is_read_whole() {
        /* The body is read in chunks off the raw socket now, with nothing to assemble
         * short reads for it, so the loop has to do that itself. Split at an odd
         * boundary with a pause between the halves long enough that the second half
         * cannot already be in the socket buffer when the first `read` returns: a loop
         * that took one short read for the whole body would hand the route a truncated
         * JSON document, which fails to parse -- an install refused for a malformed
         * request that the page sent correctly. */
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let addr = listener.local_addr().unwrap();
        let body = br#"{"passphrases":{"work":"correct horse battery staple"},"confirmDevice":"/dev/sdb"}"#;
        let split = 23;
        let t = std::thread::spawn(move || {
            let mut c = TcpStream::connect(addr).unwrap();
            let head = format!(
                "POST /api/install HTTP/1.1\r\nContent-Length: {}\r\n\r\n",
                body.len()
            );
            c.write_all(head.as_bytes()).unwrap();
            c.write_all(&body[..split]).unwrap();
            c.flush().unwrap();
            std::thread::sleep(std::time::Duration::from_millis(150));
            c.write_all(&body[split..]).unwrap();
            c.flush().unwrap();
        });
        let (stream, _) = listener.accept().unwrap();
        let r = read_request(&stream).expect("a body in two writes must be read");
        t.join().unwrap();
        assert_eq!(r.path, "/api/install");
        // One assertion on the content rather than one on the length first: the buffer
        // is allocated at the declared length before anything is read, so a loop that
        // stopped after one read would still be the right length, zero-filled.
        assert!(
            r.body.as_slice() == body,
            "the body was not read whole: {:?}",
            String::from_utf8_lossy(&r.body)
        );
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
        let err = read_request(&stream).expect_err("an over-long head must be refused");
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
        let r = read_request(&stream).expect("a head of exactly the budget is allowed");
        t.join().unwrap();
        assert_eq!(r.path, "/api/state");
        assert_eq!(r.header("x-pad").map(str::len), Some(pad));
    }

    #[test]
    fn a_request_is_parsed_into_method_path_query_and_headers() {
        // Head and body in a single write, which is how a small POST from the page
        // arrives: one segment, body and all. The body assertion at the end is what
        // catches a head reader that takes more than the head -- a byte of the body
        // swallowed with the blank line would show up as a short, unparseable body.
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
        let r = read_request(&stream).unwrap();
        t.join().unwrap();
        assert_eq!(r.method, "POST");
        assert_eq!(r.path, "/api/plan");
        assert_eq!(r.query, "dry=1");
        assert_eq!(r.header(TOKEN_HEADER), Some("abc"));
        assert_eq!(*r.body, b"{\"a\":1}");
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
        let err = read_request(&stream).unwrap_err();
        t.join().unwrap();
        assert!(matches!(err, ReadError::BodyTooBig), "{err}");
    }

    /// Two rows of `/proc/net/tcp` for one loopback connection, as the kernel printed
    /// them on this project's build host: the server's socket (127.0.0.1:50369, owned
    /// by root) and the client's (127.0.0.1:48018, owned here by uid 1000 -- edited from
    /// the 0 it was measured at, so the two rows differ), with the header and an
    /// unrelated listener around them.
    const TABLE: &str = concat!(
        "  sl  local_address rem_address   st tx_queue rx_queue tr tm->when retrnsmt   uid  timeout inode\n",
        "   0: 0100007F:1EB9 00000000:0000 0A 00000000:00000000 00:00000000 00000000     0        0 81000 1 0000000000000000 100 0 0 10 0\n",
        "  24: 0100007F:C4C1 0100007F:BB92 01 00000000:00000000 00:00000000 00000000     0        0 82071 1 0000000098887be2 20 0 0 10 -1\n",
        "  27: 0100007F:BB92 0100007F:C4C1 01 00000000:00000000 00:00000000 00000000  1000        0 82070 2 00000000db6b20e9 20 0 0 10 -1\n",
    );

    #[test]
    #[cfg(target_endian = "little")]
    fn the_client_end_of_a_connection_is_found_by_its_own_address() {
        // The client's socket is the row whose local address is the client's, and its
        // owner is what is checked. The server's row for the same connection is the
        // mirror image and belongs to this process, so matching that one instead would
        // admit everyone. Mutation: swapping `local` and `remote` in `socket_owner`
        // answers 0, the server's owner, and fails this.
        let client: SocketAddr = "127.0.0.1:48018".parse().unwrap();
        let server: SocketAddr = "127.0.0.1:50369".parse().unwrap();
        assert_eq!(proc_net_address(client), "0100007F:BB92");
        assert_eq!(socket_owner(TABLE, client, server), Some(1000));
        // A connection the table does not list has no owner, and is refused.
        let gone: SocketAddr = "127.0.0.1:48019".parse().unwrap();
        assert_eq!(socket_owner(TABLE, gone, server), None);
        assert!(!Peers::only([1000]).admits(None));
        // And the IPv6 form, four words: ::1 is three zero words and then 1 in network
        // order.
        let v6: SocketAddr = "[::1]:7865".parse().unwrap();
        assert_eq!(
            proc_net_address(v6),
            "00000000000000000000000001000000:1EB9"
        );
    }

    #[test]
    fn a_user_it_does_not_answer_gets_a_refusal_and_not_the_page() {
        /* The page at `/` carries the token, and the token is full authority over a
         * process running as root. A local process under any other user used to get it
         * by asking for `/`. Against the real `serve`, on a real loopback connection, so
         * what is pinned is that the check runs before the page is served -- for the
         * user this test runs as, refused by a server that answers nobody, and then
         * answered by one that answers it.
         *
         * Mutation: dropping the `!admitted` arm in `serve` serves the page to the
         * first request. */
        let start = |peers: Peers| {
            let listener = TcpListener::bind("127.0.0.1:0").unwrap();
            let addr = listener.local_addr().unwrap();
            let page: Handler =
                Arc::new(|_| Response::asset("text/html", "<html data-token=\"secret\">"));
            // Left running: `serve` returns only when the listener fails, and the test
            // process's exit is what ends it.
            std::thread::spawn(move || serve(&listener, TOKEN, page, &peers));
            addr
        };
        let get = |addr: SocketAddr| {
            let mut s = TcpStream::connect(addr).unwrap();
            write!(s, "GET / HTTP/1.1\r\nHost: {addr}\r\n\r\n").unwrap();
            let mut got = String::new();
            s.read_to_string(&mut got).unwrap();
            got
        };

        let refused = get(start(Peers {
            allowed: Vec::new(),
        }));
        assert!(refused.starts_with("HTTP/1.1 403"), "{refused}");
        assert!(refused.contains("answers only root"), "{refused}");
        assert!(
            !refused.contains("secret"),
            "the page was served: {refused}"
        );

        let me = own_uid().expect("this process has a uid");
        let served = get(start(Peers::only([me])));
        assert!(served.starts_with("HTTP/1.1 200"), "{served}");
        assert!(served.contains("secret"), "{served}");
    }

    #[test]
    fn root_is_always_answered_and_the_list_is_tidy() {
        assert_eq!(Peers::only([1000, 0, 1000]).users(), &[0, 1000]);
        assert!(Peers::only([]).admits(Some(0)));
        assert!(!Peers::only([]).admits(Some(1000)));
    }
}
