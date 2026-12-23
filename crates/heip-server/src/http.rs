//! The small slice of HTTP/1.1 this service needs: one JSON request per
//! connection, over `std::net`.
//!
//! Everything a client controls is bounded before it is acted on: the
//! header block, the body, how long a request may take to arrive and how
//! many connections are served at once. The bearer token is checked before
//! any of the body is read. Without a token, requests that a web page could
//! have sent are refused instead: see `check_not_a_web_page`.

use std::io::{ErrorKind, Read, Write};
use std::net::{IpAddr, Ipv4Addr, Shutdown, SocketAddr, TcpListener, TcpStream};
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::mpsc::{self, RecvTimeoutError};
use std::sync::Arc;
use std::time::{Duration, Instant};

use serde_json::{json, Value};

const MAX_HEAD_BYTES: usize = 16 * 1024;
pub const MAX_BODY_BYTES: usize = 1024 * 1024;
const MAX_CONNECTIONS: usize = 64;
/// How long a client may take to deliver its whole request.
const READ_TIMEOUT: Duration = Duration::from_secs(10);
const WRITE_TIMEOUT: Duration = Duration::from_secs(10);
/// How long a request waits for the calculations before it. The time limit for
/// its own calculation only starts after that, so that the wait can't cause a
/// context to be lost.
const QUEUE_TIMEOUT: Duration = Duration::from_secs(300);
const MIN_TOKEN_LEN: usize = 16;

type Reply = (u16, Value);

/// A request for the thread that owns the contexts.
pub struct Job {
    pub method: String,
    pub path: String,
    pub body: Value,
    /// Set by whoever comes first: the thread that starts the work, or the
    /// one that gives up waiting for it.
    taken: Arc<AtomicBool>,
    reply: mpsc::SyncSender<Reply>,
}

impl Job {
    pub fn new(method: &str, path: &str, body: Value) -> (Self, mpsc::Receiver<Reply>) {
        let (reply, result) = mpsc::sync_channel(1);
        (
            Self {
                method: method.to_string(),
                path: path.to_string(),
                body,
                taken: Arc::default(),
                reply,
            },
            result,
        )
    }

    /// Call this before work that takes long. False if the client has already
    /// been told that nothing will be done.
    pub fn start(&self) -> bool {
        !self.taken.swap(true, Ordering::SeqCst)
    }

    pub fn finish(self, reply: Reply) {
        let _ = self.reply.send(reply);
    }
}

/// Where to listen, and the token clients must send. Loopback works without
/// any setup; every other address requires a token.
pub fn listen_config(
    bind: Option<String>,
    token: Option<String>,
    port: u16,
) -> Result<(SocketAddr, Option<String>), String> {
    let ip = match bind.filter(|b| !b.is_empty()) {
        Some(bind) => bind
            .parse()
            .map_err(|_| format!("HEIP_SERVER_BIND must be an IP address, got '{bind}'"))?,
        None => IpAddr::V4(Ipv4Addr::LOCALHOST),
    };
    let token = token.filter(|t| !t.is_empty());
    if let Some(token) = &token {
        if token.len() < MIN_TOKEN_LEN {
            return Err(format!(
                "HEIP_SERVER_TOKEN must be at least {MIN_TOKEN_LEN} characters"
            ));
        }
    } else if !ip.is_loopback() {
        return Err(format!("refusing to listen on {ip} without authentication: set HEIP_SERVER_TOKEN, or bind to 127.0.0.1"));
    }
    Ok((SocketAddr::new(ip, port), token))
}

/// Accepts connections forever, handing complete requests to `jobs`.
pub fn accept(listener: &TcpListener, token: Option<String>, jobs: &mpsc::Sender<Job>) {
    let token: Option<Arc<str>> = token.map(Arc::from);
    let active = Arc::new(AtomicUsize::new(0));
    loop {
        let mut stream = match listener.accept() {
            Ok((stream, _)) => stream,
            Err(e) => {
                eprintln!("[heip-server] accept failed: {e}");
                std::thread::sleep(Duration::from_millis(100));
                continue;
            }
        };
        let slot = Slot::take(&active);
        if active.load(Ordering::SeqCst) > MAX_CONNECTIONS {
            let _ = stream.set_nonblocking(true);
            let _ = write_response(
                &mut stream,
                503,
                &json!({ "error": "too many connections" }),
            );
            continue;
        }
        let (token, jobs) = (token.clone(), jobs.clone());
        let spawned = std::thread::Builder::new().spawn(move || {
            let _slot = slot;
            serve_connection(stream, token.as_deref(), &jobs);
        });
        if let Err(e) = spawned {
            eprintln!("[heip-server] could not start a connection thread: {e}");
        }
    }
}

struct Slot(Arc<AtomicUsize>);

impl Slot {
    fn take(active: &Arc<AtomicUsize>) -> Self {
        active.fetch_add(1, Ordering::SeqCst);
        Self(active.clone())
    }
}

impl Drop for Slot {
    fn drop(&mut self) {
        self.0.fetch_sub(1, Ordering::SeqCst);
    }
}

fn serve_connection(mut stream: TcpStream, token: Option<&str>, jobs: &mpsc::Sender<Job>) {
    if stream.set_write_timeout(Some(WRITE_TIMEOUT)).is_err() {
        return;
    }
    let (status, payload) = match read_request(&mut stream, token, Instant::now() + READ_TIMEOUT) {
        Ok((method, path, body)) => run(&method, &path, body, jobs, QUEUE_TIMEOUT),
        Err((status, message)) => (status, json!({ "error": message })),
    };
    if write_response(&mut stream, status, &payload).is_err() {
        return;
    }
    // Closing with unread input makes the kernel reset the connection, which
    // can discard the response before the client reads it.
    let _ = stream.shutdown(Shutdown::Write);
    let deadline = Instant::now() + Duration::from_secs(1);
    let mut scratch = [0u8; 4096];
    while matches!(read_some(&mut stream, &mut scratch, deadline), Ok(n) if n > 0) {}
}

fn run(method: &str, path: &str, body: Value, jobs: &mpsc::Sender<Job>, wait: Duration) -> Reply {
    let (job, result) = Job::new(method, path, body);
    let taken = job.taken.clone();
    let lost = |_| {
        (
            500,
            json!({ "error": "the server stopped working on the request" }),
        )
    };
    if jobs.send(job).is_err() {
        return (500, json!({ "error": "server is shutting down" }));
    }
    match result.recv_timeout(wait) {
        Ok(reply) => reply,
        Err(RecvTimeoutError::Timeout) if !taken.swap(true, Ordering::SeqCst) => (
            503,
            json!({ "error": "the server is busy with other requests; nothing was done, so try again later" }),
        ),
        // It has started. From here on the calculation's own limit applies.
        Err(_) => result.recv().unwrap_or_else(lost),
    }
}

fn read_some(
    stream: &mut TcpStream,
    buf: &mut [u8],
    deadline: Instant,
) -> Result<usize, (u16, String)> {
    let timed_out = || (408, "the request took too long to arrive".to_string());
    let left = deadline.saturating_duration_since(Instant::now());
    if left.is_zero() {
        return Err(timed_out());
    }
    stream
        .set_read_timeout(Some(left))
        .map_err(|e| (400, e.to_string()))?;
    stream.read(buf).map_err(|e| match e.kind() {
        ErrorKind::WouldBlock | ErrorKind::TimedOut => timed_out(),
        _ => (400, format!("could not read the request: {e}")),
    })
}

fn read_request(
    stream: &mut TcpStream,
    token: Option<&str>,
    deadline: Instant,
) -> Result<(String, String, Value), (u16, String)> {
    let bad = |message: &str| (400, message.to_string());
    let mut chunk = [0u8; 4096];
    let mut data = Vec::new();
    let head_len = loop {
        if let Some(end) = data.windows(4).position(|w| w == b"\r\n\r\n") {
            break end;
        }
        if data.len() > MAX_HEAD_BYTES {
            return Err((431, "request headers are too large".to_string()));
        }
        match read_some(stream, &mut chunk, deadline)? {
            0 => return Err(bad("incomplete request")),
            n => data.extend_from_slice(&chunk[..n]),
        }
    };
    let mut body = data.split_off(head_len + 4);
    data.truncate(head_len);
    let head = String::from_utf8(data).map_err(|_| bad("request headers are not valid text"))?;

    let mut lines = head.split("\r\n");
    let mut request_line = lines.next().unwrap_or_default().split(' ');
    let (method, path) = match (
        request_line.next(),
        request_line.next(),
        request_line.next(),
    ) {
        (Some(method), Some(path), Some(version)) if version.starts_with("HTTP/1.") => {
            (method.to_string(), path.to_string())
        }
        _ => return Err(bad("malformed request line")),
    };

    let (mut length, mut authorization, mut expects_continue) = (None, None, false);
    for line in lines {
        let (name, value) = line
            .split_once(':')
            .ok_or_else(|| bad("malformed header"))?;
        let value = value.trim();
        let name = name.to_ascii_lowercase();
        if token.is_none() {
            check_not_a_web_page(&name, value)?;
        }
        match name.as_str() {
            "content-length" => {
                let parsed: u64 = value.parse().map_err(|_| bad("invalid Content-Length"))?;
                if length
                    .replace(parsed)
                    .is_some_and(|earlier| earlier != parsed)
                {
                    return Err(bad("conflicting Content-Length headers"));
                }
            }
            "transfer-encoding" => {
                return Err((
                    501,
                    "Transfer-Encoding is not supported; send a Content-Length".to_string(),
                ))
            }
            "authorization" => authorization = Some(value),
            "expect" => expects_continue = value.eq_ignore_ascii_case("100-continue"),
            _ => {}
        }
    }

    if let Some(token) = token {
        let given = authorization
            .and_then(|v| v.split_once(' '))
            .filter(|(kind, _)| kind.eq_ignore_ascii_case("bearer"))
            .map(|(_, given)| given.trim());
        if !given.is_some_and(|given| same_token(given, token)) {
            return Err((401, "missing or wrong bearer token".to_string()));
        }
    }

    let length = match usize::try_from(length.unwrap_or(0)) {
        Ok(length) if length <= MAX_BODY_BYTES => length,
        _ => {
            return Err((
                413,
                format!("request body is too large (max {MAX_BODY_BYTES} bytes)"),
            ))
        }
    };
    if expects_continue && body.len() < length {
        stream
            .write_all(b"HTTP/1.1 100 Continue\r\n\r\n")
            .map_err(|e| (400, e.to_string()))?;
    }
    while body.len() < length {
        match read_some(stream, &mut chunk, deadline)? {
            0 => return Err(bad("incomplete request body")),
            n => body.extend_from_slice(&chunk[..n]),
        }
    }
    body.truncate(length);
    Ok((
        method,
        path,
        serde_json::from_slice(&body).unwrap_or(Value::Null),
    ))
}

/// Loopback keeps other machines out, but not web pages in a local browser.
/// A browser names the page in `Origin` on every cross-site POST. A page that
/// points its own domain at 127.0.0.1 counts as same-site, but still has that
/// domain in `Host`. Programs send neither, so any `Origin` is refused.
fn check_not_a_web_page(name: &str, value: &str) -> Result<(), (u16, String)> {
    match name {
        "origin" => Err((
            403,
            "requests from web pages are not accepted without a HEIP_SERVER_TOKEN".to_string(),
        )),
        "host" if !is_loopback_host(value) => Err((
            403,
            format!(
                "'{value}' is not a loopback address; to use another name, set HEIP_SERVER_TOKEN"
            ),
        )),
        _ => Ok(()),
    }
}

/// Accepts `localhost` or a loopback IP address, with or without a port.
fn is_loopback_host(host: &str) -> bool {
    if let Ok(addr) = host.parse::<SocketAddr>() {
        return addr.ip().is_loopback();
    }
    if let Some(ip) = host.strip_prefix('[').and_then(|h| h.strip_suffix(']')) {
        return ip
            .parse::<std::net::Ipv6Addr>()
            .is_ok_and(|ip| ip.is_loopback());
    }
    let name = match host.split_once(':') {
        Some((name, port)) if port.parse::<u16>().is_ok() => name,
        Some(_) => return false,
        None => host,
    };
    name.eq_ignore_ascii_case("localhost")
        || name.parse::<Ipv4Addr>().is_ok_and(|ip| ip.is_loopback())
}

/// Compares every byte, so timing doesn't show how much of a guess matched.
fn same_token(given: &str, token: &str) -> bool {
    given.len() == token.len()
        && given
            .bytes()
            .zip(token.bytes())
            .fold(0, |diff, (a, b)| diff | (a ^ b))
            == 0
}

fn write_response(stream: &mut TcpStream, status: u16, payload: &Value) -> std::io::Result<()> {
    let reason = match status {
        200 => "OK",
        400 => "Bad Request",
        401 => "Unauthorized",
        403 => "Forbidden",
        404 => "Not Found",
        408 => "Request Timeout",
        410 => "Gone",
        413 => "Content Too Large",
        431 => "Request Header Fields Too Large",
        501 => "Not Implemented",
        503 => "Service Unavailable",
        504 => "Gateway Timeout",
        _ => "Internal Server Error",
    };
    let body = payload.to_string();
    let response = format!("HTTP/1.1 {status} {reason}\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}", body.len());
    stream.write_all(response.as_bytes())
}

#[cfg(test)]
mod tests {
    use super::*;

    const TOKEN: &str = "0123456789abcdef";

    #[test]
    fn only_loopback_listens_without_a_token() {
        let config = |bind: Option<&str>, token: Option<&str>| {
            listen_config(bind.map(str::to_string), token.map(str::to_string), 8787)
        };

        let (addr, token) = config(None, None).unwrap();
        assert_eq!((addr.to_string().as_str(), token), ("127.0.0.1:8787", None));
        assert!(config(Some("::1"), None).is_ok());

        assert!(config(Some("0.0.0.0"), None).is_err());
        assert!(config(Some("0.0.0.0"), Some("")).is_err());
        assert!(config(Some("::"), None).is_err());
        assert!(config(Some("192.168.1.5"), Some("short")).is_err());
        assert!(config(Some("not-an-ip"), Some(TOKEN)).is_err());
        assert_eq!(
            config(Some("0.0.0.0"), Some(TOKEN)).unwrap().1.as_deref(),
            Some(TOKEN)
        );
    }

    /// Sends raw bytes to a server that echoes the body it parsed.
    fn exchange(token: Option<&str>, request: &str) -> String {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let addr = listener.local_addr().unwrap();
        let (jobs, queue) = mpsc::channel::<Job>();
        let token = token.map(str::to_string);
        std::thread::spawn(move || accept(&listener, token, &jobs));
        std::thread::spawn(move || {
            for job in queue {
                let body = job.body.clone();
                job.finish((200, body));
            }
        });
        let mut stream = TcpStream::connect(addr).unwrap();
        stream.write_all(request.as_bytes()).unwrap();
        let mut response = String::new();
        stream.read_to_string(&mut response).unwrap();
        response
    }

    #[test]
    fn requests_need_the_configured_token() {
        let post =
            |auth: &str| format!("POST /x HTTP/1.1\r\n{auth}Content-Length: 7\r\n\r\n{{\"a\":1}}");
        assert!(exchange(None, &post("")).ends_with("{\"a\":1}"));
        assert!(exchange(
            Some(TOKEN),
            &post(&format!("Authorization: Bearer {TOKEN}\r\n"))
        )
        .ends_with("{\"a\":1}"));
        assert!(exchange(Some(TOKEN), &post("")).starts_with("HTTP/1.1 401"));
        assert!(exchange(
            Some(TOKEN),
            &post("Authorization: Bearer 0123456789abcdeX\r\n")
        )
        .starts_with("HTTP/1.1 401"));
    }

    #[test]
    fn web_pages_cannot_call_a_server_without_a_token() {
        let post = |headers: &str| {
            format!("POST /x HTTP/1.1\r\n{headers}Content-Length: 7\r\n\r\n{{\"a\":1}}")
        };
        for host in [
            "localhost:8787",
            "LOCALHOST",
            "127.0.0.1:8787",
            "127.0.0.1",
            "[::1]:8787",
            "[::1]",
        ] {
            assert!(
                exchange(None, &post(&format!("Host: {host}\r\n"))).starts_with("HTTP/1.1 200"),
                "{host}"
            );
        }
        // A page's own domain, resolved to this machine.
        for host in [
            "evil.example:8787",
            "localhost.evil.example",
            "127.0.0.1.evil.example",
            "localhost:80@evil.example",
            "192.168.1.5:8787",
            "[::1].evil.example",
            "",
        ] {
            assert!(
                exchange(None, &post(&format!("Host: {host}\r\n"))).starts_with("HTTP/1.1 403"),
                "{host}"
            );
        }
        for origin in ["https://evil.example", "http://localhost:3000", "null"] {
            assert!(
                exchange(
                    None,
                    &post(&format!("Host: localhost:8787\r\nOrigin: {origin}\r\n"))
                )
                .starts_with("HTTP/1.1 403"),
                "{origin}"
            );
        }
        assert!(
            exchange(None, &post("Host: localhost\r\nHost: evil.example\r\n"))
                .starts_with("HTTP/1.1 403")
        );

        // A page can't know the token, so with one the server may be reached under any name.
        let auth = format!("Host: heip.example\r\nOrigin: https://heip.example\r\nAuthorization: Bearer {TOKEN}\r\n");
        assert!(exchange(Some(TOKEN), &post(&auth)).starts_with("HTTP/1.1 200"));
    }

    #[test]
    fn oversized_requests_are_rejected_without_reading_them() {
        for length in ["1048577", "1000000000000000", "18446744073709551615"] {
            let response = exchange(
                None,
                &format!("POST /x HTTP/1.1\r\nContent-Length: {length}\r\n\r\n{{"),
            );
            assert!(response.starts_with("HTTP/1.1 413"), "{length}: {response}");
        }
        assert!(
            exchange(None, "POST /x HTTP/1.1\r\nContent-Length: -1\r\n\r\n")
                .starts_with("HTTP/1.1 400")
        );
        assert!(exchange(
            None,
            "POST /x HTTP/1.1\r\nTransfer-Encoding: chunked\r\n\r\n"
        )
        .starts_with("HTTP/1.1 501"));
        assert!(exchange(
            None,
            &format!(
                "GET / HTTP/1.1\r\nX: {}\r\n\r\n",
                "a".repeat(MAX_HEAD_BYTES + 4096)
            )
        )
        .starts_with("HTTP/1.1 431"));
    }

    #[test]
    fn slow_requests_time_out() {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let mut client = TcpStream::connect(listener.local_addr().unwrap()).unwrap();
        client
            .write_all(b"POST /x HTTP/1.1\r\nContent-Length: 10\r\n\r\n{")
            .unwrap();
        let (mut stream, _) = listener.accept().unwrap();
        let result = read_request(
            &mut stream,
            None,
            Instant::now() + Duration::from_millis(200),
        );
        assert_eq!(result.unwrap_err().0, 408);
    }

    #[test]
    fn a_request_that_waited_too_long_is_not_started() {
        let (jobs, queue) = mpsc::channel();
        let wait = Duration::from_millis(50);
        assert_eq!(run("POST", "/x", Value::Null, &jobs, wait).0, 503);
        assert!(
            !queue.recv().unwrap().start(),
            "started work nobody waits for"
        );

        // Once started, the result is waited for.
        std::thread::spawn(move || {
            let job: Job = queue.recv().unwrap();
            assert!(job.start());
            std::thread::sleep(4 * wait);
            job.finish((200, Value::Null));
        });
        assert_eq!(run("POST", "/x", Value::Null, &jobs, wait).0, 200);
    }
}
