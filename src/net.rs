//! Native I/O: sockets, TLS, threads and timers around the sans-IO protocol
//! state machines in `control`, `console` and `vmedia`.

use std::io::{ErrorKind, Read, Write};
use std::net::{TcpStream, ToSocketAddrs};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::mpsc::{Receiver, RecvTimeoutError};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use anyhow::{anyhow, bail, Context, Result};

use crate::console::{self, Console};
use crate::control::{self, Control, Transmit};
use crate::image::Image;
use crate::protocol::{self, Framebuffer};
use crate::vmedia::{self, Command, Msp};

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
    pub media: Option<(Image, Receiver<Command>)>,
}

pub enum Source {
    Connect(Connect),
    /// Decode a captured server-to-client stream (bytes after the handshake).
    Replay { path: String },
}

pub struct Shared {
    pub fb: Mutex<Framebuffer>,
    pub dirty: AtomicBool,
    /// Latest connection status, as also passed to the [`Status`] callback.
    pub status: Mutex<String>,
    /// The KVM's mouse modes for the open port.
    pub mouse: Mutex<console::MouseInfo>,
}

impl Shared {
    pub fn new(w: u32, h: u32) -> Self {
        Self { fb: Mutex::new(Framebuffer::new(w, h)), dirty: AtomicBool::new(true), status: Mutex::new("connecting".into()),
            mouse: Mutex::default(),
        }
    }

    fn report(&self, status: &Status, msg: String) {
        *self.status.lock().unwrap() = msg.clone();
        status(msg);
    }
}

pub type Wake = Box<dyn Fn() + Send>;
/// Short connection status for the UI ("pi-c", "reconnecting in 4 s ...").
pub type Status = Box<dyn Fn(String) + Send>;

/// Runs until the source is exhausted (replay) or a connection fails in a way
/// retrying can't fix (bad login, unknown port); other failures reconnect.
pub fn run(source: Source, shared: Arc<Shared>, keys: Receiver<Vec<u8>>, wake: Wake, status: Status) -> Result<()> {
    match source {
        Source::Replay { path } => replay(&path, &shared, keys, &wake),
        Source::Connect(c) => connect_loop(c, &shared, &keys, &wake, &status),
    }
}

/// Reconnect delays: 1, 2, 4 ... 30 s, back to 1 s after a session that
/// stayed up for a while.
struct Backoff(Duration);

impl Backoff {
    const FIRST: Duration = Duration::from_secs(1);
    const MAX: Duration = Duration::from_secs(30);

    fn new() -> Self {
        Self(Self::FIRST)
    }

    fn next(&mut self) -> Duration {
        let d = self.0;
        self.0 = (d * 2).min(Self::MAX);
        d
    }

    fn reset(&mut self) {
        self.0 = Self::FIRST;
    }
}

/// A session that stays up this long resets the backoff.
const STABLE: Duration = Duration::from_secs(30);
/// No bytes at all from the console for this long (we ping every 5 s and the
/// KVM answers) means the KVM is gone even if TCP hasn't noticed.
const SILENCE: Duration = Duration::from_secs(20);

fn connect_loop(mut c: Connect, shared: &Shared, keys: &Receiver<Vec<u8>>, wake: &Wake, status: &Status) -> Result<()> {
    let media: Option<MediaSlot> = c
        .media
        .take()
        .map(|(img, commands)| Arc::new(Mutex::new(Some(MediaState { img, commands, ejected: false }))));
    let mut backoff = Backoff::new();
    loop {
        // Don't replay input typed while disconnected into the new session.
        while keys.try_recv().is_ok() {}
        let stop = Arc::new(AtomicBool::new(false));
        let started = Instant::now();
        let mut running = false;
        let r = session(&c, shared, keys, wake, status, media.as_ref(), &stop, &mut running);
        // Stops the control keepalive and virtual media of this session.
        stop.store(true, Ordering::Release);
        let e = r.err().unwrap_or_else(|| anyhow!("session ended"));
        if e.chain().any(|x| x.is::<control::Fatal>()) {
            return Err(e);
        }
        if running && started.elapsed() > STABLE {
            backoff.reset();
        }
        let delay = backoff.next();
        let msg = format!("{e:#}; reconnecting in {} s", delay.as_secs());
        eprintln!("connection: {msg}");
        shared.report(status, msg);
        std::thread::sleep(delay);
        shared.report(status, "reconnecting".into());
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

/// TCP connect with a timeout, so a KVM that's powered off fails in seconds
/// rather than after the OS's ~75 s.
fn tcp_connect(host: &str, port: u16) -> Result<TcpStream> {
    let go = || -> std::io::Result<TcpStream> {
        let mut last = None;
        for addr in (host, port).to_socket_addrs()? {
            match TcpStream::connect_timeout(&addr, Duration::from_secs(10)) {
                Ok(s) => return Ok(s),
                Err(e) => last = Some(e),
            }
        }
        Err(last.unwrap_or_else(|| std::io::Error::new(ErrorKind::NotFound, "no addresses")))
    };
    go().with_context(|| format!("connecting to {host}:{port}"))
}

fn open(host: &str, port: u16, tls: bool, timeout: Duration) -> Result<Box<dyn Stream>> {
    let tcp = tcp_connect(host, port)?;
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

/// One login + console session; returns when it fails. `running` is set once
/// the console handshake completes.
#[allow(clippy::too_many_arguments)]
fn session(
    c: &Connect,
    shared: &Shared,
    keys: &Receiver<Vec<u8>>,
    wake: &Wake,
    status: &Status,
    media: Option<&MediaSlot>,
    stop: &Arc<AtomicBool>,
    running: &mut bool,
) -> Result<()> {
    let console_timeout = Duration::from_millis(10);
    if c.skip_handshake {
        let mut s = open(&c.host, c.console_port, c.tls, console_timeout)?;
        let con = Console::without_handshake(&shared.fb.lock().unwrap());
        return run_console(&mut s, con, shared, keys, wake, status, &c.host, None, running);
    }

    let (mut conn, mut ctl, sess, ports) = control_login(c)?;
    eprintln!("logged in, session {}", sess.id);
    let port =
        control::pick_port(&ports, c.target.as_deref()).map_err(|e| anyhow::Error::new(control::Fatal(format!("{e:#}"))))?;
    eprintln!("opening port {} ({})", port.name, port.id);

    // Keep the control session alive the way the vendor client does: it
    // re-reads the device list every ~45 s.
    let (host, control_port, debug) = (c.host.clone(), c.control_port, c.debug);
    let keepalive_stop = stop.clone();
    std::thread::spawn(move || loop {
        if !sleep_unless(&keepalive_stop, Duration::from_secs(45)) {
            return;
        }
        ctl.request_ports();
        let mut ports = |e: &control::Event| matches!(e, control::Event::Ports(_));
        if pump_control(&mut conn, &mut ctl, &host, control_port, debug, "", &mut ports).is_err() {
            if !keepalive_stop.load(Ordering::Acquire) {
                eprintln!("control channel closed");
            }
            return;
        }
    });

    // The console (vendor nn.pp RCCoreImpl / DeviceConnector) is a direct
    // TLSv1 connection to the console port (443), no CSC preamble.
    let s = open(&c.host, c.console_port, c.tls, console_timeout)?;
    let mut s = traced(s, c.debug, "con", 4096, &c.password);
    let token = sess.token();

    // Virtual media needs the console's session id and the KVM's interface
    // list, both of which arrive on the console after the handshake.
    let on_vm: Option<OnVm> = media.map(|slot| {
        let (host, port, tls, debug) = (c.host.clone(), c.console_port, c.tls, c.debug);
        let (token, password) = (token.clone(), c.password.clone());
        let (slot, stop) = (slot.clone(), stop.clone());
        Box::new(move |server_id: u32, config: &[u8]| {
            let Some(index) = vmedia::pick_interface(config) else {
                eprintln!("virtual media: this port has no usable virtual media interface ({config:02x?})");
                return;
            };
            std::thread::spawn(move || {
                let connect = || -> Result<Box<dyn Stream>> {
                    let s = open(&host, port, tls, Duration::from_millis(500))?;
                    Ok(traced(s, debug, "vm", 4096, &password))
                };
                let new_msp = |img: &Image| Msp::new(&token, index, server_id, img.medium);
                media_thread(&slot, &stop, connect, new_msp);
            });
        }) as OnVm
    });
    let con = Console::new(&token, &port.id);
    run_console(&mut s, con, shared, keys, wake, status, &port.name, on_vm, running)
}

/// Sleeps for `d` in short steps; false if `stop` was set meanwhile.
fn sleep_unless(stop: &AtomicBool, d: Duration) -> bool {
    let end = Instant::now() + d;
    while Instant::now() < end {
        if stop.load(Ordering::Acquire) {
            return false;
        }
        std::thread::sleep(Duration::from_millis(100).min(end - Instant::now()));
    }
    !stop.load(Ordering::Acquire)
}

/// The image, the UI's eject/insert commands and whether the user ejected:
/// these outlive a console session so a reconnect picks them up.
struct MediaState {
    img: Image,
    commands: Receiver<Command>,
    ejected: bool,
}

/// Held by whichever session's media thread is running (`None` meanwhile).
type MediaSlot = Arc<Mutex<Option<MediaState>>>;

/// Serves virtual media for one console session, reconnecting MSP with a
/// backoff if it drops, until `stop`; then hands the state back.
fn media_thread<S: Read + Write + ?Sized>(
    slot: &MediaSlot,
    stop: &AtomicBool,
    mut connect: impl FnMut() -> Result<Box<S>>,
    new_msp: impl Fn(&Image) -> Msp,
) {
    // The previous session's thread notices its stop within half a second.
    let deadline = Instant::now() + Duration::from_secs(5);
    let mut st = loop {
        if let Some(st) = slot.lock().unwrap().take() {
            break st;
        }
        if Instant::now() > deadline || !sleep_unless(stop, Duration::from_millis(50)) {
            eprintln!("virtual media: the previous session didn't let go of the image");
            return;
        }
    };
    let mut backoff = Backoff::new();
    loop {
        let started = Instant::now();
        let r = serve_media(&mut connect, &new_msp, &mut st, stop);
        if stop.load(Ordering::Acquire) {
            break;
        }
        let Err(e) = r else { break }; // the UI went away
        if started.elapsed() > STABLE {
            backoff.reset();
        }
        let delay = backoff.next();
        eprintln!("{e:#}; reconnecting virtual media in {} s", delay.as_secs());
        if !sleep_unless(stop, delay) {
            break;
        }
    }
    *slot.lock().unwrap() = Some(st);
}

/// Starts virtual media given the console's server id and VM config.
type OnVm = Box<dyn FnOnce(u32, &[u8])>;

fn traced(s: Box<dyn Stream>, debug: bool, tag: &'static str, limit: usize, password: &str) -> Box<dyn Stream> {
    if debug {
        Box::new(Trace::new(s, tag, limit, password.as_bytes().to_vec()))
    } else {
        s
    }
}

/// The control connection: plain TCP until the login switches it to TLS.
enum Conn {
    Plain(TcpStream),
    Secure(Box<dyn Stream>),
    Closed,
}

impl Conn {
    fn stream(&mut self) -> Result<&mut dyn Stream> {
        Ok(match self {
            Conn::Plain(t) => t,
            Conn::Secure(s) => s.as_mut(),
            Conn::Closed => bail!("control connection closed"),
        })
    }
}

/// Logs in on the control port; returns the connection and machine for the
/// keepalive, the session, and the KVM's ports.
fn control_login(c: &Connect) -> Result<(Conn, Control, control::Session, Vec<control::KvmPort>)> {
    let tcp = tcp_connect(&c.host, c.control_port)?;
    tcp.set_nodelay(true)?;
    tcp.set_read_timeout(Some(Duration::from_secs(15)))?;
    let mut conn = Conn::Plain(tcp);
    let mut ctl = Control::new(&c.user, &c.password);
    let mut session = None;
    loop {
        let mut wanted = |e: &control::Event| matches!(e, control::Event::LoggedIn(_) | control::Event::Ports(_));
        match pump_control(&mut conn, &mut ctl, &c.host, c.control_port, c.debug, &c.password, &mut wanted)? {
            control::Event::LoggedIn(s) => session = Some(s),
            control::Event::Ports(ports) => {
                let s = session.context("port list before login")?;
                return Ok((conn, ctl, s, ports));
            }
            _ => unreachable!(),
        }
    }
}

/// Drives the control machine until it produces an event `wanted` accepts
/// (other events are logged in debug mode).
fn pump_control(
    conn: &mut Conn,
    ctl: &mut Control,
    host: &str,
    port: u16,
    debug: bool,
    password: &str,
    wanted: &mut dyn FnMut(&control::Event) -> bool,
) -> Result<control::Event> {
    let mut buf = vec![0u8; 16 * 1024];
    loop {
        while let Some(t) = ctl.poll_transmit() {
            match t {
                Transmit::Data(d) => {
                    if debug && matches!(conn, Conn::Plain(_)) {
                        dump("ctl", "-> (clear)", &d, &[]);
                    }
                    let s = conn.stream()?;
                    s.write_all(&d)?;
                    s.flush()?;
                }
                Transmit::StartTls => {
                    let Conn::Plain(tcp) = std::mem::replace(conn, Conn::Closed) else {
                        bail!("TLS requested twice on the control connection");
                    };
                    let s = start_tls(host, port, tcp)?;
                    *conn = Conn::Secure(traced(s, debug, "ctl", usize::MAX, password));
                }
            }
        }
        while let Some(e) = ctl.poll_event() {
            if wanted(&e) {
                return Ok(e);
            }
            if debug {
                if let control::Event::Greeting(x) | control::Event::Info(x) = &e {
                    eprintln!("ctl <- (clear) {x}");
                }
            }
        }
        let n = conn.stream()?.read(&mut buf).context("reading the control connection")?;
        if n == 0 {
            bail!("control connection closed by KVM");
        }
        ctl.receive(&buf[..n])?;
    }
}

#[allow(clippy::too_many_arguments)]
fn run_console(
    s: &mut Box<dyn Stream>,
    mut con: Console,
    shared: &Shared,
    keys: &Receiver<Vec<u8>>,
    wake: &Wake,
    status: &Status,
    label: &str,
    mut on_vm: Option<OnVm>,
    running: &mut bool,
) -> Result<()> {
    let handshake_deadline = Instant::now() + Duration::from_secs(15);
    let mut last_ping = Instant::now();
    let mut last_heard = Instant::now();
    let mut tmp = vec![0u8; 64 * 1024];
    let redraw = || {
        shared.dirty.store(true, Ordering::Release);
        wake();
    };
    loop {
        while let Ok(k) = keys.try_recv() {
            con.send(k);
        }
        if last_ping.elapsed() > Duration::from_secs(5) {
            con.ping();
            last_ping = Instant::now();
        }
        // One write per message: the KX II reads each from its own TLS record.
        while let Some(m) = con.poll_transmit() {
            s.write_all(&m)?;
            s.flush()?;
        }
        while let Some(e) = con.poll_event() {
            match e {
                console::Event::Banner(b) => eprintln!("console banner: {b:?}"),
                console::Event::Running => {
                    *running = true;
                    shared.report(status, format!("connected to {label}"));
                }
                console::Event::Updated => redraw(),
                console::Event::Resized(w, h) => {
                    eprintln!("framebuffer is {w}x{h}");
                    redraw();
                }
                console::Event::VirtualMedia { server_id, config } => {
                    if let Some(start) = on_vm.take() {
                        start(server_id, &config);
                    }
                }
                console::Event::Mouse(m) => {
                    let names = |ms: &[protocol::MouseMode]| ms.iter().map(|m| m.name()).collect::<Vec<_>>().join(", ");
                    // The KVM reports support one mode at a time, then the
                    // current one; log once it's complete.
                    if let Some(cur) = m.current {
                        eprintln!("mouse mode: {} (supported: {})", cur.name(), names(&m.supported));
                    }
                    *shared.mouse.lock().unwrap() = m;
                }
                console::Event::Ignored(t) => eprintln!("ignoring server message type {t} (logged once)"),
                console::Event::UnsupportedEncoding(e) => {
                    eprintln!("skipping rectangles with unsupported encoding {e:#x} (logged once)")
                }
                console::Event::BadRect(e) => eprintln!("bad rectangle: {e}"),
                console::Event::Skipped { bytes, total } => {
                    eprintln!("skipped {bytes} bytes after an unsized server message ({total} total)")
                }
            }
        }
        if !con.is_running() && Instant::now() > handshake_deadline {
            bail!("timed out waiting for the console handshake");
        }
        if con.is_running() && last_heard.elapsed() > SILENCE {
            bail!("the KVM stopped responding");
        }
        match s.read(&mut tmp) {
            Ok(0) => bail!("connection closed by KVM"),
            Ok(n) => {
                last_heard = Instant::now();
                con.receive(&tmp[..n], &mut shared.fb.lock().unwrap())?
            }
            Err(e) if is_timeout(&e) => {}
            Err(e) => return Err(e.into()),
        }
    }
}

/// Serves virtual media, one MSP connection at a time: ejecting closes the
/// connection (the drive disappears from the target), inserting after that
/// opens a new one. Returns Ok when `stop` is set or the UI goes away, Err
/// when the connection fails.
fn serve_media<S: Read + Write + ?Sized>(
    mut connect: impl FnMut() -> Result<Box<S>>,
    new_msp: impl Fn(&Image) -> Msp,
    st: &mut MediaState,
    stop: &AtomicBool,
) -> Result<()> {
    loop {
        while st.ejected {
            if stop.load(Ordering::Acquire) {
                return Ok(());
            }
            match st.commands.recv_timeout(Duration::from_millis(200)) {
                Ok(Command::Eject) => eprintln!("virtual media: already ejected"),
                Ok(Command::Insert) => match st.img.reopen() {
                    Ok(()) => {
                        eprintln!("virtual media: inserting {}", st.img.path);
                        st.ejected = false;
                    }
                    Err(e) => eprintln!("virtual media: {e:#}"),
                },
                Err(RecvTimeoutError::Timeout) => {}
                Err(RecvTimeoutError::Disconnected) => return Ok(()),
            }
        }
        let mut s = connect()?;
        let msp = new_msp(&st.img);
        match run_media(&mut *s, &mut st.img, msp, &st.commands, stop)? {
            MediaEnd::Stopped => return Ok(()),
            MediaEnd::Ejected => {
                drop(s);
                st.ejected = true;
                eprintln!("virtual media: ejected; the drive is disconnected from the target");
            }
        }
    }
}

enum MediaEnd {
    Ejected,
    Stopped,
}

/// Runs one MSP connection until the user ejects or `stop` is set (Ok), or
/// the KVM ends it or the connection drops (Err).
fn run_media<S: Read + Write + ?Sized>(
    s: &mut S,
    img: &mut Image,
    mut msp: Msp,
    commands: &Receiver<Command>,
    stop: &AtomicBool,
) -> Result<MediaEnd> {
    let mount_deadline = Instant::now() + Duration::from_secs(15);
    let mut last_check = Instant::now();
    let mut insert_started: Option<Instant> = None;
    let mut reads = 0u64;
    let mut buf = Vec::new();
    let mut tmp = vec![0u8; 64 * 1024];
    loop {
        if stop.load(Ordering::Acquire) {
            return Ok(MediaEnd::Stopped);
        }
        // While mounted, act on UI commands and on the image file being
        // replaced; stop waiting for an insert the KVM doesn't answer.
        if let Some(t) = insert_started {
            if !msp.insert_pending() {
                insert_started = None;
            } else if t.elapsed() > Duration::from_secs(2) {
                msp.insert_timed_out();
                insert_started = None;
            }
        }
        if msp.is_mounted() {
            let mut cmd = commands.try_recv().ok();
            if cmd.is_none() && msp.is_idle() && last_check.elapsed() > Duration::from_secs(1) {
                last_check = Instant::now();
                if img.changed_on_disk() {
                    eprintln!("virtual media: {} changed on disk", img.path);
                    cmd = Some(Command::Insert);
                }
            }
            match cmd {
                Some(Command::Eject) => {
                    eprintln!("virtual media: ejecting");
                    return Ok(MediaEnd::Ejected);
                }
                Some(Command::Insert) if !msp.is_idle() => {
                    eprintln!("virtual media: busy with an insert; ignoring this one")
                }
                Some(Command::Insert) => {
                    eprintln!("virtual media: re-inserting");
                    match img.reopen() {
                        Ok(()) => {
                            msp.insert(img.medium);
                            insert_started = Some(Instant::now());
                        }
                        Err(e) => eprintln!("virtual media: {e:#}; the drive is unchanged"),
                    }
                }
                None => {}
            }
        }
        while let Some(e) = msp.poll_event() {
            match e {
                vmedia::Event::Version(v) => eprintln!("virtual media: MSP {:02}.{:02}", v.major, v.minor),
                vmedia::Event::Mounted => {
                    eprintln!("virtual media: {} mounted as {}", img.path, img.medium.describe())
                }
                vmedia::Event::Read { start, count } => {
                    let r = img.read_sectors(start, count as u64, &mut buf);
                    if let Err(e) = &r {
                        eprintln!("virtual media: reading {count} sectors at {start}: {e}");
                    }
                    reads += 1;
                    if reads == 1 {
                        eprintln!("virtual media: target is reading the image");
                    }
                    msp.read_done(r.ok().map(|_| &buf[..]))?;
                }
                vmedia::Event::Write { start, data } => {
                    let ok = match img.write_sectors(start, &data) {
                        Ok(()) => true,
                        Err(e) => {
                            eprintln!("virtual media: writing {} bytes at sector {start}: {e}", data.len());
                            false
                        }
                    };
                    msp.write_done(ok)?;
                }
                // The KX II doesn't answer inserts; the disc is back either way.
                vmedia::Event::Inserted | vmedia::Event::InsertUnanswered => {
                    eprintln!("virtual media: re-inserted {} ({} sectors)", img.path, img.medium.sectors)
                }
                vmedia::Event::InsertRefused(why) => eprintln!("virtual media: KVM refused the insert ({why})"),
            }
        }
        while let Some(m) = msp.poll_transmit() {
            s.write_all(&m)?;
            s.flush()?;
        }
        if !msp.is_mounted() && Instant::now() > mount_deadline {
            bail!("virtual media: timed out waiting for the KVM");
        }
        match s.read(&mut tmp) {
            Ok(0) => bail!("virtual media: connection closed by KVM"),
            Ok(n) => msp.receive(&tmp[..n])?,
            Err(e) if is_timeout(&e) => {}
            Err(e) => return Err(e.into()),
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
    *shared.status.lock().unwrap() = format!("replay of {path}");
    shared.dirty.store(true, Ordering::Release);
    wake();
    // No KVM to talk to: just show what would be sent.
    for m in keys {
        let hex: Vec<String> = m.iter().map(|b| format!("{b:02x}")).collect();
        eprintln!("send -> {}", hex.join(" "));
    }
    Ok(())
}

fn is_timeout(e: &std::io::Error) -> bool {
    matches!(e.kind(), ErrorKind::WouldBlock | ErrorKind::TimedOut | ErrorKind::Interrupted)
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

#[cfg(test)]
mod tests {
    use super::*;

    /// A scripted KVM that hands out one chunk per read.
    struct Fake {
        chunks: std::collections::VecDeque<Vec<u8>>,
        output: Vec<u8>,
    }
    impl Read for Fake {
        fn read(&mut self, b: &mut [u8]) -> std::io::Result<usize> {
            let Some(c) = self.chunks.pop_front() else { return Ok(0) };
            b[..c.len()].copy_from_slice(&c);
            Ok(c.len())
        }
    }
    impl Write for Fake {
        fn write(&mut self, b: &[u8]) -> std::io::Result<usize> {
            self.output.extend_from_slice(b);
            Ok(b.len())
        }
        fn flush(&mut self) -> std::io::Result<()> {
            Ok(())
        }
    }

    fn ok() -> Vec<u8> {
        vec![128, 1, 0, 0, 0x32, 2, 0, 0]
    }

    fn req(medium: u8, last: u64) -> Vec<u8> {
        let mut m = vec![1, 0, 0, 1, medium, 0, 8, 0, 0, 0, 0, 23, 0, 0, 0, 0];
        m.extend(last.to_be_bytes());
        m
    }

    fn mount(last: u64) -> Vec<u8> {
        let mut want = vmedia::HELLO.to_vec();
        want.extend(b"e-RIC MSP 01.06\n");
        want.extend(vmedia::auth_message("t"));
        want.extend(req(0, last));
        want
    }

    fn iso(name: &str, sectors: usize) -> std::path::PathBuf {
        let path = std::env::temp_dir().join(format!("vm-net-{name}-{}.iso", std::process::id()));
        std::fs::write(&path, vec![0u8; sectors * 2048]).unwrap();
        path
    }

    #[test]
    fn reinsert_reopens_the_image() {
        let path = iso("reinsert", 2);
        let mut img = Image::open(path.to_str().unwrap(), true, false).unwrap();
        let msp = Msp::new("t", 0, 23, img.medium);
        std::fs::write(&path, vec![0u8; 5 * 2048]).unwrap(); // replaced before the insert

        let chunks = [b"e-RIC MSP 01.06\n".to_vec(), ok(), ok(), vec![3, 0, 0, 0, 0, 0, 0, 1]];
        let mut f = Fake { chunks: chunks.into(), output: Vec::new() };
        let (tx, rx) = std::sync::mpsc::channel();
        tx.send(Command::Insert).unwrap();
        let err = run_media(&mut f, &mut img, msp, &rx, &AtomicBool::new(false)).err().unwrap();
        assert!(err.to_string().contains("ended the session"), "{err}");

        let mut want = mount(1);
        want.extend(req(255, 4)); // the "removed" request alone, with the new size
        assert_eq!(f.output, want);
        std::fs::remove_file(path).unwrap();
    }

    #[test]
    fn eject_closes_and_insert_reconnects() {
        let path = iso("eject", 2);
        let img = Image::open(path.to_str().unwrap(), true, false).unwrap();
        let (tx, rx) = std::sync::mpsc::channel();
        let mut conns = 0;
        let connect = || -> Result<Box<Fake>> {
            conns += 1;
            if conns > 2 {
                bail!("no more connections");
            }
            // Eject once mounted; the second connection is ended by the KVM.
            if conns == 1 {
                tx.send(Command::Eject).unwrap();
            }
            let mut chunks = vec![b"e-RIC MSP 01.06\n".to_vec(), ok(), ok()];
            if conns == 2 {
                chunks.push(vec![3, 0, 0, 0, 0, 0, 0, 1]);
            }
            Ok(Box::new(Fake { chunks: chunks.into(), output: Vec::new() }))
        };
        let tx2 = tx.clone();
        std::thread::spawn(move || {
            std::thread::sleep(Duration::from_millis(200));
            tx2.send(Command::Insert).unwrap();
        });
        let mut st = MediaState { img, commands: rx, ejected: false };
        let new_msp = |img: &Image| Msp::new("t", 0, 23, img.medium);
        let err = serve_media(connect, new_msp, &mut st, &AtomicBool::new(false)).unwrap_err();
        assert!(err.to_string().contains("ended the session"), "{err}");
        assert_eq!(conns, 2);
        assert!(!st.ejected);
        std::fs::remove_file(path).unwrap();
    }

    #[test]
    fn backoff_doubles_to_a_cap_and_resets() {
        let mut b = Backoff::new();
        let secs: Vec<u64> = (0..7).map(|_| b.next().as_secs()).collect();
        assert_eq!(secs, [1, 2, 4, 8, 16, 30, 30]);
        b.reset();
        assert_eq!(b.next().as_secs(), 1);
    }

    #[test]
    fn media_state_survives_a_reconnect() {
        let path = iso("handoff", 2);
        let img = Image::open(path.to_str().unwrap(), true, false).unwrap();
        let (tx, rx) = std::sync::mpsc::channel();
        // The user ejected during the first session.
        let slot: MediaSlot = Arc::new(Mutex::new(Some(MediaState { img, commands: rx, ejected: true })));
        let new_msp = |img: &Image| Msp::new("t", 0, 23, img.medium);

        // Session 1 waits for an insert until its console goes away.
        let stop1 = Arc::new(AtomicBool::new(false));
        let t = {
            let (slot, stop1) = (slot.clone(), stop1.clone());
            std::thread::spawn(move || {
                let connect = || -> Result<Box<Fake>> { bail!("should stay ejected") };
                media_thread(&slot, &stop1, connect, new_msp);
            })
        };
        std::thread::sleep(Duration::from_millis(100));
        assert!(slot.lock().unwrap().is_none(), "session 1 holds the image");
        stop1.store(true, Ordering::Release);
        t.join().unwrap();
        assert!(slot.lock().unwrap().as_ref().unwrap().ejected, "still ejected after the reconnect");

        // Session 2 picks it up; an insert then mounts on a new connection.
        let stop2 = Arc::new(AtomicBool::new(false));
        tx.send(Command::Insert).unwrap();
        let mut conns = 0;
        let s2 = stop2.clone();
        let connect = || -> Result<Box<Fake>> {
            conns += 1;
            s2.store(true, Ordering::Release); // the console drops right after
            let chunks = vec![b"e-RIC MSP 01.06\n".to_vec(), ok(), ok()];
            Ok(Box::new(Fake { chunks: chunks.into(), output: Vec::new() }))
        };
        media_thread(&slot, &stop2, connect, new_msp);
        assert_eq!(conns, 1);
        assert!(!slot.lock().unwrap().as_ref().unwrap().ejected);
        std::fs::remove_file(path).unwrap();
    }
}
