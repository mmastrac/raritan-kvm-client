//! MCP over plain HTTP/1.0: each request is one connection, a POST of a
//! JSON-RPC message answered with `application/json` (MCP's Streamable HTTP
//! transport without the optional SSE stream). Tool calls run one at a time.

use std::io::{BufRead, BufReader, Read, Write};
use std::net::{TcpListener, TcpStream};
use std::sync::mpsc::Sender;
use std::sync::Arc;
use std::time::Duration;

use anyhow::{bail, Context, Result};
use serde_json::Value;

use crate::agent::{self, Host};
use crate::console::MouseInfo;
use crate::net::Shared;

const MAX_BODY: usize = 1 << 20;
const MAX_HEADERS: usize = 64 << 10;

/// The running client as seen by the tools.
pub struct NativeHost {
    pub shared: Arc<Shared>,
    pub input: Sender<Vec<u8>>,
}

impl Host for NativeHost {
    fn screen_size(&self) -> (u32, u32) {
        let fb = self.shared.fb.lock().unwrap();
        (fb.width, fb.height)
    }

    fn screenshot(&mut self) -> Result<(u32, u32, Vec<u8>, String)> {
        let (w, h, rgb) = {
            let fb = self.shared.fb.lock().unwrap();
            let rgb = fb.pixels.iter().flat_map(|p| {
                let [r, g, b, _] = p.to_le_bytes();
                [r, g, b]
            });
            let rgb: Vec<u8> = rgb.collect();
            (fb.width, fb.height, rgb)
        };
        let mut png = Vec::new();
        let mut enc = png::Encoder::new(&mut png, w, h);
        enc.set_color(png::ColorType::Rgb);
        enc.set_depth(png::BitDepth::Eight);
        enc.set_compression(png::Compression::Fast);
        enc.write_header()?.write_image_data(&rgb)?;
        let status = self.shared.status.lock().unwrap().clone();
        Ok((w, h, png, status))
    }

    fn send(&mut self, msg: Vec<u8>) {
        let _ = self.input.send(msg);
    }

    fn mouse(&self) -> MouseInfo {
        self.shared.mouse.lock().unwrap().clone()
    }

    fn sleep(&mut self, ms: u64) {
        std::thread::sleep(Duration::from_millis(ms));
    }
}

/// Binds the MCP endpoint. A bare port number means 127.0.0.1:PORT.
pub fn bind(addr: &str) -> Result<TcpListener> {
    let addr = if addr.bytes().all(|b| b.is_ascii_digit()) { format!("127.0.0.1:{addr}") } else { addr.to_string() };
    let listener = TcpListener::bind(&addr).with_context(|| format!("MCP server: binding {addr}"))?;
    let local = listener.local_addr()?;
    eprintln!("MCP server on http://{local}/mcp");
    if !local.ip().is_loopback() {
        eprintln!("warning: the MCP server has no authentication; anyone who can reach {local} controls the target");
    }
    Ok(listener)
}

/// Serves MCP forever (call from its own thread).
pub fn serve(listener: TcpListener, mut host: impl Host) {
    let mut agent = agent::Agent::default();
    for conn in listener.incoming() {
        let Ok(mut conn) = conn else { continue };
        let _ = conn.set_read_timeout(Some(Duration::from_secs(10)));
        if let Err(e) = handle_conn(&mut conn, &mut agent, &mut host) {
            let _ = respond(&mut conn, "400 Bad Request", "text/plain", format!("{e:#}\n").as_bytes(), &[]);
        }
    }
}

struct Request {
    method: String,
    path: String,
    headers: Vec<(String, String)>,
    body: Vec<u8>,
}

impl Request {
    fn header(&self, name: &str) -> Option<&str> {
        self.headers.iter().find(|(k, _)| k.eq_ignore_ascii_case(name)).map(|(_, v)| v.as_str())
    }
}

fn read_request(conn: &mut TcpStream) -> Result<Request> {
    let mut r = BufReader::new(conn.try_clone()?);
    let mut line = String::new();
    r.read_line(&mut line)?;
    let mut it = line.split_whitespace();
    let (Some(method), Some(target), Some(_version)) = (it.next(), it.next(), it.next()) else {
        bail!("bad request line");
    };
    let path = target.split('?').next().unwrap_or("").to_string();
    let method = method.to_string();
    let mut headers = Vec::new();
    let mut total = 0;
    loop {
        let mut h = String::new();
        let n = r.read_line(&mut h)?;
        total += n;
        if total > MAX_HEADERS {
            bail!("headers too large");
        }
        let h = h.trim_end();
        if n == 0 || h.is_empty() {
            break;
        }
        if let Some((k, v)) = h.split_once(':') {
            headers.push((k.trim().to_string(), v.trim().to_string()));
        }
    }
    let mut req = Request { method, path, headers, body: Vec::new() };
    let len: usize = match req.header("content-length") {
        Some(v) => v.parse().context("bad Content-Length")?,
        None => 0,
    };
    if len > MAX_BODY {
        bail!("body too large");
    }
    if req.header("expect").is_some_and(|v| v.eq_ignore_ascii_case("100-continue")) {
        conn.write_all(b"HTTP/1.1 100 Continue\r\n\r\n")?;
    }
    req.body.resize(len, 0);
    r.read_exact(&mut req.body)?;
    Ok(req)
}

fn respond(conn: &mut TcpStream, status: &str, ctype: &str, body: &[u8], extra: &[(&str, &str)]) -> Result<()> {
    let mut head = format!("HTTP/1.0 {status}\r\nContent-Length: {}\r\nConnection: close\r\n", body.len());
    if !body.is_empty() {
        head += &format!("Content-Type: {ctype}\r\n");
    }
    for (k, v) in extra {
        head += &format!("{k}: {v}\r\n");
    }
    head += "\r\n";
    conn.write_all(head.as_bytes())?;
    conn.write_all(body)?;
    conn.flush()?;
    Ok(())
}

/// Browsers can be steered at localhost by any page (DNS rebinding); MCP
/// servers must refuse requests from foreign origins.
fn origin_ok(origin: Option<&str>) -> bool {
    let Some(o) = origin else { return true };
    let host = o.split("://").nth(1).unwrap_or(o);
    let host = host.rsplit_once(':').filter(|(_, p)| p.bytes().all(|b| b.is_ascii_digit())).map_or(host, |(h, _)| h);
    matches!(host, "localhost" | "127.0.0.1" | "[::1]")
}

fn handle_conn(conn: &mut TcpStream, agent: &mut agent::Agent, host: &mut dyn Host) -> Result<()> {
    let req = read_request(conn)?;
    if req.path != "/mcp" && req.path != "/" {
        return respond(conn, "404 Not Found", "text/plain", b"MCP endpoint is /mcp\n", &[]);
    }
    if !origin_ok(req.header("origin")) {
        return respond(conn, "403 Forbidden", "text/plain", b"origin not allowed\n", &[]);
    }
    match req.method.as_str() {
        "POST" => {}
        // No server-initiated stream and no sessions to end.
        _ => return respond(conn, "405 Method Not Allowed", "text/plain", b"POST only\n", &[("Allow", "POST")]),
    }
    let reply = match serde_json::from_slice::<Value>(&req.body) {
        Err(e) => Some(agent::parse_error(&e.to_string())),
        Ok(Value::Array(batch)) => {
            let replies: Vec<Value> = batch.iter().filter_map(|m| agent.handle(m, host)).collect();
            (!replies.is_empty()).then_some(Value::Array(replies))
        }
        Ok(msg) => agent.handle(&msg, host),
    };
    match reply {
        Some(v) => respond(conn, "200 OK", "application/json", &serde_json::to_vec(&v)?, &[]),
        None => respond(conn, "202 Accepted", "", b"", &[]),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn origins() {
        assert!(origin_ok(None));
        assert!(origin_ok(Some("http://localhost:6274")));
        assert!(origin_ok(Some("http://127.0.0.1")));
        assert!(origin_ok(Some("http://[::1]:80")));
        assert!(!origin_ok(Some("https://evil.example")));
        assert!(!origin_ok(Some("http://localhost.evil.example:80")));
    }

    struct Dummy;
    impl Host for Dummy {
        fn screen_size(&self) -> (u32, u32) {
            (640, 480)
        }
        fn screenshot(&mut self) -> Result<(u32, u32, Vec<u8>, String)> {
            Ok((640, 480, vec![], "test".into()))
        }
        fn send(&mut self, _: Vec<u8>) {}
        fn sleep(&mut self, _: u64) {}
        fn mouse(&self) -> MouseInfo {
            MouseInfo::default()
        }
    }

    fn roundtrip(port: u16, req: &str) -> String {
        let mut s = TcpStream::connect(("127.0.0.1", port)).unwrap();
        s.write_all(req.as_bytes()).unwrap();
        let mut out = String::new();
        s.read_to_string(&mut out).unwrap();
        out
    }

    #[test]
    fn http_round_trips() {
        let l = bind("127.0.0.1:0").unwrap();
        let port = l.local_addr().unwrap().port();
        std::thread::spawn(move || serve(l, Dummy));

        let body = r#"{"jsonrpc":"2.0","id":7,"method":"ping"}"#;
        let r = roundtrip(port, &format!("POST /mcp HTTP/1.1\r\nHost: x\r\nContent-Length: {}\r\n\r\n{body}", body.len()));
        assert!(r.starts_with("HTTP/1.0 200 OK\r\n"), "{r}");
        assert!(r.ends_with(r#"{"id":7,"jsonrpc":"2.0","result":{}}"#), "{r}");

        let body = r#"{"jsonrpc":"2.0","method":"notifications/initialized"}"#;
        let r = roundtrip(port, &format!("POST /mcp HTTP/1.0\r\nContent-Length: {}\r\n\r\n{body}", body.len()));
        assert!(r.starts_with("HTTP/1.0 202 Accepted\r\n"), "{r}");

        let r = roundtrip(port, "GET /mcp HTTP/1.1\r\n\r\n");
        assert!(r.starts_with("HTTP/1.0 405"), "{r}");
        let r = roundtrip(port, "POST /mcp HTTP/1.1\r\nOrigin: https://evil.example\r\nContent-Length: 2\r\n\r\n{}");
        assert!(r.starts_with("HTTP/1.0 403"), "{r}");
        let r = roundtrip(port, "POST /mcp HTTP/1.1\r\nContent-Length: 3\r\n\r\n{x}");
        assert!(r.contains("-32700"), "{r}");
    }
}
