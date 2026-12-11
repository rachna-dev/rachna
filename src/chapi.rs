//! A minimal HTTP/1.1 client for Cloud Hypervisor's REST API, over the
//! `--api-socket` Unix socket.
//!
//! This is how `pause`/`snapshot`/`restore`/`resume`/`shutdown` are driven
//! on Linux — `04` §3 measured the exact flow with `ch-remote`; this is the
//! same protocol without depending on that binary being installed. Only
//! what rachna needs exists: a `PUT` with an optional JSON body, reading
//! back the status line. CH answers these calls with `204` and a short or
//! empty body, and `Connection: close` means the reply ends at EOF, so no
//! chunked decoding is needed.

use std::io::{Read, Write};
use std::os::unix::net::UnixStream;
use std::path::Path;

/// How long one API call may take. `04` §1 measured snapshot at 44 ms and
/// restore at ~150 ms with `shared=on` at 2 GiB; the budget is generous
/// because it also covers a loaded host, and a hung call must not hang the
/// supervisor forever.
const CALL_TIMEOUT: std::time::Duration = std::time::Duration::from_secs(60);

/// One call to the CH API: `method path` with an optional JSON body,
/// returning the HTTP status code.
///
/// The reply is read until the response is COMPLETE, not until EOF: CH does
/// not necessarily close the connection after answering (measured on the
/// minipc: `vm.pause` answered but kept the socket open, and a
/// read-to-EOF client hung until its timeout). A `204` has no body by
/// definition; otherwise `Content-Length` says when the body is whole.
pub fn call(socket: &Path, method: &str, path: &str, body: Option<&str>) -> Result<u16, String> {
    let mut stream = UnixStream::connect(socket)
        .map_err(|error| format!("cannot connect to {}: {error}", socket.display()))?;
    stream
        .set_read_timeout(Some(CALL_TIMEOUT))
        .map_err(|error| format!("cannot set the read timeout: {error}"))?;
    let body = body.unwrap_or("");
    let request = format!(
        "{method} {path} HTTP/1.1\r\n\
         Host: localhost\r\n\
         Content-Type: application/json\r\n\
         Content-Length: {}\r\n\
         Connection: close\r\n\
         \r\n\
         {body}",
        body.len()
    );
    stream
        .write_all(request.as_bytes())
        .map_err(|error| format!("cannot send {method} {path}: {error}"))?;

    let mut response: Vec<u8> = Vec::new();
    let mut buf = [0_u8; 4096];
    loop {
        if let Some(end) = header_end(&response) {
            let head = String::from_utf8_lossy(&response[..end]).into_owned();
            let status = parse_status(&head, method, path)?;
            // 1xx/204/304 carry no body; otherwise Content-Length decides.
            let no_body = (100..200).contains(&status) || status == 204 || status == 304;
            let length = content_length(&head).unwrap_or(0);
            if no_body || response.len() >= end + 4 + length {
                return Ok(status);
            }
        }
        let n = stream
            .read(&mut buf)
            .map_err(|error| format!("cannot read the reply to {method} {path}: {error}"))?;
        if n == 0 {
            // EOF before a complete response: report what arrived, if anything.
            let head: String = String::from_utf8_lossy(&response)
                .chars()
                .take(200)
                .collect();
            return parse_status(&head, method, path);
        }
        response.extend_from_slice(&buf[..n]);
    }
}

/// The offset just past the blank line ending the response headers.
fn header_end(response: &[u8]) -> Option<usize> {
    response.windows(4).position(|w| w == b"\r\n\r\n")
}

/// The status code from a response's head, or an error naming the call.
fn parse_status(head: &str, method: &str, path: &str) -> Result<u16, String> {
    head.split_whitespace()
        .nth(1)
        .and_then(|code| code.parse::<u16>().ok())
        .ok_or_else(|| {
            let shown: String = head.chars().take(200).collect();
            format!("unparseable reply from CH to {method} {path}: {shown}")
        })
}

/// The `Content-Length` header's value, if present.
fn content_length(head: &str) -> Option<usize> {
    head.lines().find_map(|line| {
        line.to_ascii_lowercase()
            .strip_prefix("content-length: ")
            .and_then(|value| value.trim().parse().ok())
    })
}

/// Maps a status code to `Ok(())` for the codes CH uses to mean "done".
fn expect_done(status: Result<u16, String>, what: &str) -> Result<(), String> {
    match status {
        Ok(code) if code == 200 || code == 204 => Ok(()),
        Ok(code) => Err(format!("CH refused {what} with HTTP {code}")),
        Err(error) => Err(error),
    }
}

/// `PUT /api/v1/vm.pause` — freeze the guest. Required before `snapshot`.
pub fn pause(socket: &Path) -> Result<(), String> {
    expect_done(call(socket, "PUT", "/api/v1/vm.pause", None), "pause")
}

/// `PUT /api/v1/vm.resume` — unfreeze a paused guest.
pub fn resume(socket: &Path) -> Result<(), String> {
    expect_done(call(socket, "PUT", "/api/v1/vm.resume", None), "resume")
}

/// `PUT /api/v1/vm.shutdown` — ask the guest to shut down gracefully.
pub fn shutdown(socket: &Path) -> Result<(), String> {
    expect_done(call(socket, "PUT", "/api/v1/vm.shutdown", None), "shutdown")
}

/// `PUT /api/v1/vm.snapshot` — write the paused VM's state to
/// `destination_url` (a `file://` URL). The destination must be an EXISTING
/// EMPTY directory — measured on the minipc: a missing one is HTTP 500
/// "Destination is not a directory" — so the caller creates it.
pub fn snapshot(socket: &Path, destination_url: &str) -> Result<(), String> {
    let body = format!(r#"{{"destination_url": "{destination_url}"}}"#);
    expect_done(
        call(socket, "PUT", "/api/v1/vm.snapshot", Some(&body)),
        "snapshot",
    )
}

/// `PUT /api/v1/vm.restore` — load a snapshot into the (paused) VM.
/// `02` §4's restore lands paused, so `resume` follows.
pub fn restore(socket: &Path, source_url: &str) -> Result<(), String> {
    let body = format!(r#"{{"source_url": "{source_url}"}}"#);
    expect_done(
        call(socket, "PUT", "/api/v1/vm.restore", Some(&body)),
        "restore",
    )
}

/// A `file://` URL for a path, percent-encoding everything outside the
/// unreserved set — a project directory with a space must not break the
/// URL CH parses.
#[must_use]
pub fn file_url(path: &Path) -> String {
    let mut url = String::from("file://");
    for byte in path.to_string_lossy().bytes() {
        match byte {
            b'a'..=b'z' | b'A'..=b'Z' | b'0'..=b'9' | b'/' | b'-' | b'.' | b'_' | b'~' => {
                url.push(byte as char)
            }
            other => url.push_str(&format!("%{other:02X}")),
        }
    }
    url
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::os::unix::net::UnixListener;

    /// Reads one full HTTP request (headers + announced body) from a stream.
    fn read_request(stream: &mut UnixStream) -> String {
        let mut request = Vec::new();
        let mut buf = [0_u8; 4096];
        loop {
            let n = stream.read(&mut buf).expect("read");
            if n == 0 {
                break;
            }
            request.extend_from_slice(&buf[..n]);
            let text = String::from_utf8_lossy(&request);
            if let Some(pos) = text.find("\r\n\r\n") {
                let length: usize = text[..pos]
                    .lines()
                    .find_map(|line| {
                        line.to_ascii_lowercase()
                            .strip_prefix("content-length: ")
                            .and_then(|v| v.trim().parse().ok())
                    })
                    .unwrap_or(0);
                if request.len() >= pos + 4 + length {
                    break;
                }
            }
        }
        String::from_utf8_lossy(&request).into_owned()
    }

    #[test]
    fn a_put_is_sent_with_the_right_request_line_and_the_status_is_read() {
        let dir = std::env::temp_dir().join(format!("rachna-chapi-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).expect("temp dir");
        let socket = dir.join("api.sock");
        let listener = UnixListener::bind(&socket).expect("bind");
        let server = std::thread::spawn(move || {
            let (mut stream, _) = listener.accept().expect("one connection");
            let request = read_request(&mut stream);
            assert!(
                request.starts_with("PUT /api/v1/vm.pause HTTP/1.1\r\n"),
                "{request}"
            );
            assert!(request.contains("Connection: close\r\n"), "{request}");
            stream
                .write_all(b"HTTP/1.1 204 No Content\r\nContent-Length: 0\r\n\r\n")
                .expect("write reply");
        });
        let status = call(&socket, "PUT", "/api/v1/vm.pause", None).expect("call");
        server.join().expect("server thread");
        let _ = std::fs::remove_dir_all(&dir);
        assert_eq!(status, 204);
    }

    #[test]
    fn a_non_2xx_status_is_reported_with_the_code() {
        let dir = std::env::temp_dir().join(format!("rachna-chapi-err-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).expect("temp dir");
        let socket = dir.join("api.sock");
        let listener = UnixListener::bind(&socket).expect("bind");
        let server = std::thread::spawn(move || {
            let (mut stream, _) = listener.accept().expect("one connection");
            let mut buf = [0_u8; 1024];
            let _ = stream.read(&mut buf).expect("read");
            let _ = stream
                .write_all(b"HTTP/1.1 500 Internal Server Error\r\nContent-Length: 0\r\n\r\n");
        });
        let err = pause(&socket).expect_err("500 must be an error");
        server.join().expect("server thread");
        assert!(err.contains("500"), "{err}");
        assert!(err.contains("pause"), "{err}");
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn a_missing_socket_is_an_error_not_a_hang() {
        let socket = std::env::temp_dir().join(format!("rachna-chapi-none-{}", std::process::id()));
        let err = pause(&socket).expect_err("no server");
        assert!(err.contains("cannot connect"), "{err}");
    }

    #[test]
    fn snapshot_sends_the_destination_url_as_json() {
        let dir = std::env::temp_dir().join(format!("rachna-chapi-snap-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).expect("temp dir");
        let socket = dir.join("api.sock");
        let listener = UnixListener::bind(&socket).expect("bind");
        let server = std::thread::spawn(move || {
            let (mut stream, _) = listener.accept().expect("one connection");
            let request = read_request(&mut stream);
            assert!(
                request.starts_with("PUT /api/v1/vm.snapshot HTTP/1.1"),
                "{request}"
            );
            assert!(
                request.ends_with(r#"{"destination_url": "file:///tmp/x/snap"}"#),
                "{request}"
            );
            let _ = stream.write_all(b"HTTP/1.1 204 No Content\r\nContent-Length: 0\r\n\r\n");
        });
        snapshot(&socket, "file:///tmp/x/snap").expect("204");
        server.join().expect("server thread");
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn a_reply_is_complete_at_content_length_without_eof() {
        // THE regression: CH answers but keeps the connection open (measured
        // on the minipc — `vm.pause` replied, then a read-to-EOF client hung
        // until its 60s timeout and the suspend looked like a 120s hang).
        // The client must return once headers + Content-Length bytes arrived.
        let dir = std::env::temp_dir().join(format!("rachna-chapi-noeof-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).expect("temp dir");
        let socket = dir.join("api.sock");
        let listener = UnixListener::bind(&socket).expect("bind");
        let server = std::thread::spawn(move || {
            let (mut stream, _) = listener.accept().expect("one connection");
            let request = read_request(&mut stream);
            assert!(
                request.starts_with("PUT /api/v1/vm.resume HTTP/1.1"),
                "{request}"
            );
            // Reply with a body, then HOLD the connection open.
            stream
                .write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\n{}")
                .expect("write reply");
            std::thread::sleep(std::time::Duration::from_secs(5));
        });
        let started = std::time::Instant::now();
        let status = call(&socket, "PUT", "/api/v1/vm.resume", None).expect("returns before EOF");
        assert_eq!(status, 200);
        assert!(
            started.elapsed() < std::time::Duration::from_secs(4),
            "waited for EOF instead of stopping at Content-Length"
        );
        server.join().expect("server thread");
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn file_url_percent_encodes_spaces_and_keeps_slashes() {
        assert_eq!(
            file_url(Path::new("/home/u/my project/snapshots/a b.chsnap")),
            "file:///home/u/my%20project/snapshots/a%20b.chsnap"
        );
        assert_eq!(file_url(Path::new("/plain/path")), "file:///plain/path");
    }
}
