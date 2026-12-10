//! Network/replay thread: feeds the decoder and sends client messages.

use std::io::{ErrorKind, Read, Write};
use std::net::TcpStream;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::mpsc::Receiver;
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use anyhow::{bail, Context, Result};

use crate::protocol::{self, Framebuffer};
use crate::auth;

pub struct Connect {
    pub host: String,
    /// Console (video/keyboard) port, 443 by default.
    pub console_port: u16,
    /// Control (XML login) port, 5000 by default.
    pub control_port: u16,
    pub tls: bool,
    pub user: String,
    pub password: String,
    /// KVM port to open, by id (`P_...`) or name. Optional if there's only one.
    pub target: Option<String>,
    /// Assume the console stream is already past the handshake (relay setups).
    pub skip_handshake: bool,
    /// Hex-dump the control channel and the start of the console stream.
    pub debug: bool,
    /// Disk image to serve as virtual media once the console is up, and the
    /// channel the UI uses to eject / re-insert it.
    pub media: Option<(crate::vmedia::Image, Receiver<crate::vmedia::Command>)>,
}

pub enum Source {
    Connect(Connect),
    /// Decode a captured server-to-client stream (bytes after the handshake).
    Replay { path: String },
}

pub struct Shared {
    pub fb: Mutex<Framebuffer>,
    pub dirty: AtomicBool,
}

impl Shared {
    pub fn new(w: u32, h: u32) -> Self {
        Self { fb: Mutex::new(Framebuffer::new(w, h)), dirty: AtomicBool::new(true) }
    }
}

pub type Wake = Box<dyn Fn() + Send>;

pub fn run(source: Source, shared: Arc<Shared>, keys: Receiver<Vec<u8>>, wake: Wake) -> Result<()> {
    match source {
        Source::Replay { path } => replay(&path, &shared, keys, &wake),
        Source::Connect(c) => connect(c, &shared, keys, &wake),
    }
}

trait Stream: Read + Write + Send {}
impl<T: Read + Write + Send> Stream for T {}

fn tls_connector() -> Result<openssl::ssl::SslConnector> {
    use openssl::ssl::{SslConnector, SslMethod, SslOptions, SslVerifyMode, SslVersion};
    // The KX II speaks TLS 1.0 with old ciphers, a self-signed certificate and
    // possibly no secure-renegotiation extension. Allow all of that; this is
    // a LAN appliance we can't upgrade.
    let mut b = SslConnector::builder(SslMethod::tls_client())?;
    b.set_verify(SslVerifyMode::NONE);
    b.set_security_level(0);
    b.set_min_proto_version(Some(SslVersion::TLS1))?;
    b.set_cipher_list("ALL:@SECLEVEL=0")?;
    // SSL_OP_LEGACY_SERVER_CONNECT (0x4) isn't exposed by the openssl crate.
    const LEGACY_SERVER_CONNECT: SslOptions = SslOptions::from_bits_retain(0x4);
    // DONT_INSERT_EMPTY_FRAGMENTS: OpenSSL's TLS 1.0 CBC countermeasure sends an
    // empty record before each data record; the KX II appears to stall on it.
    b.set_options(
        LEGACY_SERVER_CONNECT
            | SslOptions::ALLOW_UNSAFE_LEGACY_RENEGOTIATION
            | SslOptions::DONT_INSERT_EMPTY_FRAGMENTS,
    );
    Ok(b.build())
}

fn open(host: &str, port: u16, tls: bool, timeout: Duration) -> Result<Box<dyn Stream>> {
    let tcp = TcpStream::connect((host, port)).with_context(|| format!("connecting to {host}:{port}"))?;
    tcp.set_nodelay(true)?;
    tcp.set_read_timeout(Some(timeout))?;
    if !tls {
        return Ok(Box::new(tcp));
    }
    start_tls(host, port, tcp)
}

/// Runs a TLS client handshake over an already-connected socket.
fn start_tls(host: &str, port: u16, tcp: TcpStream) -> Result<Box<dyn Stream>> {
    use openssl::ssl::HandshakeError;
    let cfg = tls_connector()?.configure()?.verify_hostname(false).use_server_name_indication(false);
    let mut r = cfg.connect(host, tcp);
    loop {
        match r {
            Ok(s) => return Ok(Box::new(s)),
            Err(HandshakeError::WouldBlock(mid)) => r = mid.handshake(),
            Err(HandshakeError::SetupFailure(e)) => return Err(e).context("TLS setup"),
            Err(HandshakeError::Failure(mid)) => {
                return Err(mid.into_error()).with_context(|| format!("TLS to {host}:{port}"))
            }
        }
    }
}

fn connect(mut c: Connect, shared: &Shared, keys: Receiver<Vec<u8>>, wake: &Wake) -> Result<()> {
    let console_timeout = Duration::from_millis(10);
    if c.skip_handshake {
        let mut console = open(&c.host, c.console_port, c.tls, console_timeout)?;
        return session(&mut console, false, shared, keys, wake, None);
    }

    let mut control = csc_connect(&c, "RDM", "ctl", usize::MAX)?;
    let sess = auth::login(&mut control, &c.user, &c.password)?;
    eprintln!("logged in, session {}", sess.id);
    let ports = auth::list_ports(&mut control)?;
    let port = pick_port(&ports, c.target.as_deref())?;
    eprintln!("opening port {} ({})", port.name, port.id);

    // Keep the control session alive the way the vendor client does: it
    // re-reads the device list every ~45 s.
    std::thread::spawn(move || loop {
        std::thread::sleep(Duration::from_secs(45));
        if auth::list_ports(&mut control).is_err() {
            eprintln!("control channel closed");
            return;
        }
    });

    // The console (vendor nn.pp RCCoreImpl / DeviceConnector) is a direct
    // TLSv1 connection to the console port (443), no CSC preamble; the client
    // speaks first with `e-RIC AUTH=` and authenticates with the session token.
    let console = open(&c.host, c.console_port, c.tls, console_timeout)?;
    let mut console: Box<dyn Stream> = if c.debug {
        Box::new(Trace::new(console, "con", 4096, c.password.as_bytes().to_vec()))
    } else {
        console
    };
    console_handshake(&mut console, &sess.token(), &port.id, shared)?;

    // Virtual media needs the console's session id and the KVM's interface
    // list, both of which arrive on the console after the handshake.
    let on_vm: Option<OnVm> = c.media.take().map(|(img, commands)| {
        let (host, port, tls, debug) = (c.host.clone(), c.console_port, c.tls, c.debug);
        let (token, redact) = (sess.token(), c.password.clone().into_bytes());
        Box::new(move |server_id: u32, config: &[u8]| {
            let Some(index) = crate::vmedia::pick_interface(config) else {
                eprintln!("virtual media: this port has no usable virtual media interface ({config:02x?})");
                return;
            };
            std::thread::spawn(move || {
                let run = || -> Result<()> {
                    let s = open(&host, port, tls, Duration::from_millis(500))?;
                    let mut s: Box<dyn Stream> =
                        if debug { Box::new(Trace::new(s, "vm", 4096, redact)) } else { s };
                    crate::vmedia::serve(&mut s, img, &token, index, server_id, commands)
                };
                if let Err(e) = run() {
                    eprintln!("{e:#}");
                }
            });
        }) as OnVm
    });
    session(&mut console, true, shared, keys, wake, on_vm)
}

/// Starts virtual media given the console's server id and VM config.
type OnVm = Box<dyn FnOnce(u32, &[u8])>;

/// Opens a port-5000 session the way the vendor client does (CSCConnect /
/// TRConnection): the KVM greets in the clear (<CSC/>), the client acks it,
/// the KVM sends <CSC_Info>, the client sends <CSC_Start_Session ProtocolID=..>
/// and starts TLS on the same socket straight away.
fn csc_connect(c: &Connect, protocol: &str, tag: &'static str, trace_limit: usize) -> Result<Box<dyn Stream>> {
    let mut tcp = TcpStream::connect((c.host.as_str(), c.control_port))
        .with_context(|| format!("connecting to {}:{}", c.host, c.control_port))?;
    tcp.set_nodelay(true)?;
    tcp.set_read_timeout(Some(Duration::from_secs(15)))?;

    let greeting = auth::read_frame(&mut tcp).with_context(|| format!("{protocol}: reading greeting"))?;
    if c.debug {
        eprintln!("{tag} <- (clear) {greeting}");
    }
    auth::write_frame(&mut tcp, "<CSC_Ack/>")?;
    let info = auth::read_frame(&mut tcp).with_context(|| format!("{protocol}: reading CSC_Info"))?;
    if c.debug {
        eprintln!("{tag} <- (clear) {info}");
    }
    auth::write_frame(&mut tcp, &auth::start_session(protocol))?;
    if c.debug {
        eprintln!("{tag} -> (clear) {}", auth::start_session(protocol));
    }
    let s = if c.tls { start_tls(&c.host, c.control_port, tcp)? } else { Box::new(tcp) as Box<dyn Stream> };
    let s: Box<dyn Stream> =
        if c.debug { Box::new(Trace::new(s, tag, trace_limit, c.password.as_bytes().to_vec())) } else { s };
    Ok(s)
}

/// Debug wrapper: hex-dumps traffic (up to `limit` bytes each way), with the
/// password replaced by `*` in the dump.
struct Trace<S> {
    inner: S,
    tag: &'static str,
    left_rx: usize,
    left_tx: usize,
    redact: Vec<u8>,
}

impl<S> Trace<S> {
    fn new(inner: S, tag: &'static str, limit: usize, redact: Vec<u8>) -> Self {
        Self { inner, tag, left_rx: limit, left_tx: limit, redact }
    }
}

fn dump(tag: &str, dir: &str, data: &[u8], redact: &[u8]) {
    let mut d = data.to_vec();
    if !redact.is_empty() {
        let mut i = 0;
        while i + redact.len() <= d.len() {
            if d[i..i + redact.len()] == *redact {
                d[i..i + redact.len()].fill(b'*');
                i += redact.len();
            } else {
                i += 1;
            }
        }
    }
    for (n, chunk) in d.chunks(16).enumerate() {
        let hex: Vec<String> = chunk.iter().map(|b| format!("{b:02x}")).collect();
        let txt: String = chunk.iter().map(|&b| if (0x20..0x7f).contains(&b) { b as char } else { '.' }).collect();
        eprintln!("{tag} {dir} {:05x}  {:<48} {txt}", n * 16, hex.join(" "));
    }
}

impl<S: Read> Read for Trace<S> {
    fn read(&mut self, buf: &mut [u8]) -> std::io::Result<usize> {
        let n = self.inner.read(buf)?;
        if self.left_rx > 0 && n > 0 {
            let k = n.min(self.left_rx);
            dump(self.tag, "<-", &buf[..k], &self.redact);
            self.left_rx -= k;
        }
        Ok(n)
    }
}

impl<S: Write> Write for Trace<S> {
    fn write(&mut self, buf: &[u8]) -> std::io::Result<usize> {
        let n = self.inner.write(buf)?;
        if self.left_tx > 0 && n > 0 {
            let k = n.min(self.left_tx);
            dump(self.tag, "->", &buf[..k], &self.redact);
            self.left_tx -= k;
        }
        Ok(n)
    }
    fn flush(&mut self) -> std::io::Result<()> {
        self.inner.flush()
    }
}

fn pick_port(ports: &[auth::KvmPort], want: Option<&str>) -> Result<auth::KvmPort> {
    let list = || ports.iter().map(|p| format!("  {} ({})", p.name, p.id)).collect::<Vec<_>>().join("\n");
    match want {
        Some(w) => ports
            .iter()
            .find(|p| p.id == w || p.name.eq_ignore_ascii_case(w))
            .cloned()
            .with_context(|| format!("no KVM port {w:?}; available:\n{}", list())),
        None if ports.len() == 1 => Ok(ports[0].clone()),
        None if ports.is_empty() => bail!("the KVM reported no KVM ports"),
        None => bail!("several KVM ports; choose one with --target:\n{}", list()),
    }
}

fn read_exact_patient<S: Read + ?Sized>(s: &mut S, buf: &mut [u8], what: &str) -> Result<()> {
    let deadline = Instant::now() + Duration::from_secs(15);
    let mut got = 0;
    while got < buf.len() {
        if Instant::now() > deadline {
            bail!("timed out waiting for {what}");
        }
        match s.read(&mut buf[got..]) {
            Ok(0) => bail!("connection closed waiting for {what}"),
            Ok(n) => got += n,
            Err(e) if is_timeout(&e) => {}
            Err(e) => return Err(e.into()),
        }
    }
    Ok(())
}

/// Console handshake, from the lab capture:
///   C: `e-RIC AUTH=`
///   S: `e-RIC RFB 01.29\n`
///   C: the banner echoed back, then 0x20 (client type)
///   S: 0x20 xx
///   C: 0x21 session token
///   S: 0x21 00 (accepted)
///   C: setup (port selection, encodings, pixel format, update request)
fn console_handshake<S: Read + Write + ?Sized>(s: &mut S, token: &str, port_id: &str, shared: &Shared) -> Result<()> {
    s.write_all(protocol::CONSOLE_HELLO)?;
    s.flush()?;
    let mut banner = [0u8; 16];
    read_exact_patient(s, &mut banner, "console banner")?;
    if &banner[..9] != b"e-RIC RFB" {
        bail!("unexpected console banner {:?}", String::from_utf8_lossy(&banner));
    }
    eprintln!("console banner: {:?}", String::from_utf8_lossy(&banner).trim_end());
    s.write_all(&banner)?;
    s.flush()?;
    s.write_all(protocol::CONSOLE_CLIENT_TYPE)?;
    s.flush()?;

    let mut r = [0u8; 2];
    read_exact_patient(s, &mut r, "client type reply")?;
    if r[0] != 0x20 {
        bail!("unexpected reply to client type: {:02x} {:02x}", r[0], r[1]);
    }
    s.write_all(&protocol::console_auth(token))?;
    s.flush()?;
    read_exact_patient(s, &mut r, "console auth reply")?;
    if r != [0x21, 0] {
        bail!("console rejected the session (reply {:02x} {:02x})", r[0], r[1]);
    }

    let (w, h) = {
        let fb = shared.fb.lock().unwrap();
        (fb.width as u16, fb.height as u16)
    };
    for m in protocol::console_setup_messages(token, port_id, w, h) {
        s.write_all(&m)?;
        s.flush()?;
    }
    s.flush()?;
    Ok(())
}

fn session<S: Read + Write + ?Sized>(
    s: &mut S,
    setup_sent: bool,
    shared: &Shared,
    keys: Receiver<Vec<u8>>,
    wake: &Wake,
    mut on_vm: Option<OnVm>,
) -> Result<()> {
    let mut server_id = None;
    let mut vm_config = None;
    if !setup_sent {
        let fb = shared.fb.lock().unwrap();
        let req = protocol::update_request(false, 0, 0, fb.width as u16, fb.height as u16);
        drop(fb);
        s.write_all(&req)?;
    }
    let mut total_skipped = 0usize;
    // Report each unhandled message type / rectangle encoding once.
    let mut reported_types = std::collections::BTreeSet::new();
    let mut reported_encodings = std::collections::BTreeSet::new();

    let mut buf = Vec::with_capacity(1 << 20);
    let mut tmp = vec![0u8; 64 * 1024];
    let mut ping_serial = 0u32;
    let mut last_ping = Instant::now();
    loop {
        // One write per message: the KX II reads each from its own TLS record.
        while let Ok(k) = keys.try_recv() {
            s.write_all(&k)?;
            s.flush()?;
        }
        if last_ping.elapsed() > Duration::from_secs(5) {
            ping_serial = ping_serial.wrapping_add(1);
            s.write_all(&protocol::ping(ping_serial))?;
            s.flush()?;
            last_ping = Instant::now();
        }

        match s.read(&mut tmp) {
            Ok(0) => bail!("connection closed by KVM"),
            Ok(n) => buf.extend_from_slice(&tmp[..n]),
            Err(e) if is_timeout(&e) => continue,
            Err(e) => return Err(e.into()),
        }

        let (used, seen) = {
            let mut fb = shared.fb.lock().unwrap();
            protocol::decode_messages(&buf, &mut fb)?
        };
        buf.drain(..used);
        server_id = seen.server_id.or(server_id);
        vm_config = seen.vm_config.or(vm_config);
        if let (Some(id), Some(cfg)) = (server_id, vm_config.as_deref()) {
            if let Some(start) = on_vm.take() {
                start(id, cfg);
            }
        }
        for serial in &seen.ping_requests {
            s.write_all(&protocol::ping_reply(*serial))?;
            s.flush()?;
        }
        if seen.skipped > 0 {
            total_skipped += seen.skipped;
            eprintln!("skipped {} bytes after an unsized server message ({total_skipped} total)", seen.skipped);
        }
        for t in &seen.ignored {
            if reported_types.insert(*t) {
                eprintln!("ignoring server message type {t} (logged once)");
            }
        }
        for e in &seen.unsupported_rects {
            if reported_encodings.insert(*e) {
                eprintln!("skipping rectangles with unsupported encoding {e:#x} (logged once)");
            }
        }
        for e in &seen.bad_rects {
            eprintln!("bad rectangle: {e}");
        }
        if let Some((w, h)) = seen.resized {
            eprintln!("framebuffer is {w}x{h}");
            shared.dirty.store(true, Ordering::Release);
            wake();
        }
        if seen.updates > 0 {
            shared.dirty.store(true, Ordering::Release);
            wake();
            let fb = shared.fb.lock().unwrap();
            let req = protocol::update_request(true, 0, 0, fb.width as u16, fb.height as u16);
            drop(fb);
            s.write_all(&req)?;
        }
    }
}

fn replay(path: &str, shared: &Shared, keys: Receiver<Vec<u8>>, wake: &Wake) -> Result<()> {
    let data = std::fs::read(path).with_context(|| format!("reading {path}"))?;
    let (used, seen) = {
        let mut fb = shared.fb.lock().unwrap();
        protocol::decode_messages(&data, &mut fb)?
    };
    eprintln!(
        "replay: {} updates, {} pings, {} of {} bytes decoded",
        seen.updates, seen.pings, used, data.len()
    );
    shared.dirty.store(true, Ordering::Release);
    wake();
    // No KVM to talk to: just show what would be sent.
    for m in keys {
        let hex: Vec<String> = m.iter().map(|b| format!("{b:02x}")).collect();
        eprintln!("send -> {}", hex.join(" "));
    }
    Ok(())
}

pub(crate) fn is_timeout(e: &std::io::Error) -> bool {
    matches!(e.kind(), ErrorKind::WouldBlock | ErrorKind::TimedOut | ErrorKind::Interrupted)
}
