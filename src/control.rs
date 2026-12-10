//! Control channel (TCP 5000): XML login that yields the session ID and key
//! the console connection authenticates with, plus the list of KVM ports.
//!
//! This is a sans-IO state machine: feed it what the KVM sends with
//! [`Control::receive`], and write what [`Control::poll_transmit`] returns,
//! each item in its own write. It never touches a socket or a clock.
//!
//! Framing, from the lab capture: each message is a big-endian u32 total
//! length (including those 4 bytes), then an XML document ending in a NUL.
//!
//! Sequence (vendor CSCConnect.GetCSCInfo + startNewCSCSession):
//!   S: `<CSC/>` in the clear            C: `<CSC_Ack/>`
//!   S: `<CSC_Info>...`                   C: `<CSC_Start_Session ProtocolID="RDM"/>`
//!   C: starts TLS on the same socket straight away
//!   C: `<CSC_Auth .../>`                 S: `<CSC_Pass/>`
//!   C: `<Session><GetSessionID/>`        S: session id and key
//!   C: device list request               S: ports (repeated as a keepalive)

use std::collections::VecDeque;

use anyhow::{bail, Context, Result};

/// What to do next on the control connection.
#[derive(Debug, PartialEq, Eq)]
pub enum Transmit {
    /// Write these bytes, as one write (one TLS record once TLS is up).
    Data(Vec<u8>),
    /// Start TLS on the socket now, before writing anything else.
    StartTls,
}

#[derive(Debug, PartialEq, Eq)]
pub enum Event {
    /// The plain-text greeting and `<CSC_Info>`, for debugging.
    Greeting(String),
    Info(String),
    LoggedIn(Session),
    /// Reply to a device list request.
    Ports(Vec<KvmPort>),
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Session {
    pub id: String,
    pub key: String,
}

impl Session {
    /// `"s_123":"base64key"`, the form the console connection sends.
    pub fn token(&self) -> String {
        format!("\"{}\":\"{}\"", self.id, self.key)
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct KvmPort {
    pub id: String,
    pub name: String,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum State {
    Greeting,
    Info,
    Auth,
    SessionId,
    Ready,
}

pub struct Control {
    state: State,
    user: String,
    password: String,
    rx: Vec<u8>,
    tx: VecDeque<Transmit>,
    events: VecDeque<Event>,
    /// Device list requests sent and not yet answered.
    port_requests: usize,
}

impl Control {
    pub fn new(user: &str, password: &str) -> Self {
        Control {
            state: State::Greeting,
            user: user.into(),
            password: password.into(),
            rx: Vec::new(),
            tx: VecDeque::new(),
            events: VecDeque::new(),
            port_requests: 0,
        }
    }

    /// Feeds bytes read from the connection (before or after TLS).
    pub fn receive(&mut self, data: &[u8]) -> Result<()> {
        self.rx.extend_from_slice(data);
        while let Some(xml) = take_frame(&mut self.rx)? {
            self.on_frame(&xml)?;
        }
        Ok(())
    }

    pub fn poll_transmit(&mut self) -> Option<Transmit> {
        self.tx.pop_front()
    }

    pub fn poll_event(&mut self) -> Option<Event> {
        self.events.pop_front()
    }

    /// Asks for the device list again. The vendor client does this every
    /// ~45 s, which also keeps the control session alive.
    pub fn request_ports(&mut self) {
        self.send_frame(
            "<Database><Get><Select>/System/Device</Select><Nodes>*</Nodes><SubNodes>*</SubNodes></Get></Database>",
        );
        self.port_requests += 1;
    }

    fn on_frame(&mut self, xml: &str) -> Result<()> {
        match self.state {
            State::Greeting => {
                self.events.push_back(Event::Greeting(xml.into()));
                self.send_frame("<CSC_Ack/>");
                self.state = State::Info;
            }
            State::Info => {
                self.events.push_back(Event::Info(xml.into()));
                self.send_frame(r#"<CSC_Start_Session ProtocolID="RDM"/>"#);
                self.tx.push_back(Transmit::StartTls);
                let auth = format!(
                    r#"<CSC_Auth UserName="{}" Password="{}"/>"#,
                    xml_escape(&self.user),
                    xml_escape(&self.password)
                );
                self.send_frame(&auth);
                self.state = State::Auth;
            }
            State::Auth => {
                if xml.trim() != "<CSC_Pass/>" {
                    return Err(Fatal(format!("login rejected: {xml}")).into());
                }
                self.send_frame("<Session><GetSessionID/></Session>");
                self.state = State::SessionId;
            }
            State::SessionId => {
                let id = between(xml, "<SessionID>", "</SessionID>").context("no SessionID in reply")?;
                let key = between(xml, "<SessionKey>", "</SessionKey>").context("no SessionKey in reply")?;
                self.events.push_back(Event::LoggedIn(Session { id: id.into(), key: key.into() }));
                self.state = State::Ready;
                self.request_ports();
            }
            State::Ready => {
                if self.port_requests == 0 {
                    bail!("unexpected control message: {xml}");
                }
                self.port_requests -= 1;
                self.events.push_back(Event::Ports(parse_ports(xml)));
            }
        }
        Ok(())
    }

    /// Queues a frame the way the vendor client writes it: length, XML and NUL
    /// as three separate writes, so over TLS each is its own record. The KX II
    /// stalls if the whole frame arrives in one record (it seems to wait on
    /// the socket between reads rather than draining its TLS buffer).
    fn send_frame(&mut self, xml: &str) {
        let len = (4 + xml.len() + 1) as u32;
        self.tx.push_back(Transmit::Data(len.to_be_bytes().to_vec()));
        self.tx.push_back(Transmit::Data(xml.as_bytes().to_vec()));
        self.tx.push_back(Transmit::Data(vec![0]));
    }
}

/// The whole frame in one buffer.
pub fn frame(xml: &str) -> Vec<u8> {
    let len = 4 + xml.len() + 1;
    let mut m = Vec::with_capacity(len);
    m.extend_from_slice(&(len as u32).to_be_bytes());
    m.extend_from_slice(xml.as_bytes());
    m.push(0);
    m
}

/// Removes one complete frame from the front of `buf`, if there is one.
fn take_frame(buf: &mut Vec<u8>) -> Result<Option<String>> {
    if buf.len() < 4 {
        return Ok(None);
    }
    let len = u32::from_be_bytes([buf[0], buf[1], buf[2], buf[3]]) as usize;
    if !(5..=16 << 20).contains(&len) {
        bail!("bad control frame length {len}");
    }
    if buf.len() < len {
        return Ok(None);
    }
    let mut body: Vec<u8> = buf.drain(..len).skip(4).collect();
    while body.last() == Some(&0) {
        body.pop();
    }
    Ok(Some(String::from_utf8_lossy(&body).into_owned()))
}

fn xml_escape(v: &str) -> String {
    v.replace('&', "&amp;").replace('"', "&quot;").replace('<', "&lt;").replace('>', "&gt;")
}

fn between<'a>(s: &'a str, open: &str, close: &str) -> Option<&'a str> {
    let start = s.find(open)? + open.len();
    let end = s[start..].find(close)? + start;
    Some(s[start..end].trim())
}

/// KVM target ports (`<Port id="P_..." Class="KVM" ...><Name>..</Name>`).
pub fn parse_ports(xml: &str) -> Vec<KvmPort> {
    let mut out = Vec::new();
    let mut rest = xml;
    while let Some(i) = rest.find("<Port ") {
        rest = &rest[i..];
        let tag_end = rest.find('>').unwrap_or(rest.len());
        let tag = &rest[..tag_end];
        let attr = |name: &str| between(tag, &format!(" {name}=\""), "\"").map(str::to_string);
        let name = between(&rest[tag_end..], "<Name>", "</Name>").unwrap_or("").to_string();
        if let Some(id) = attr("id") {
            if id.starts_with("P_") && attr("Class").as_deref() == Some("KVM") {
                out.push(KvmPort { id, name });
            }
        }
        rest = &rest[tag_end..];
    }
    out
}

/// Picks the KVM port to open, by id or name; optional when there's only one.
/// An error reconnecting won't fix (wrong password, unknown port).
#[derive(Debug)]
pub struct Fatal(pub String);

impl std::fmt::Display for Fatal {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(&self.0)
    }
}

impl std::error::Error for Fatal {}

pub fn pick_port(ports: &[KvmPort], want: Option<&str>) -> Result<KvmPort> {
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

#[cfg(test)]
mod tests {
    use super::*;

    fn drain(c: &mut Control) -> Vec<Transmit> {
        std::iter::from_fn(|| c.poll_transmit()).collect()
    }

    fn data(parts: &[&[u8]]) -> Vec<Transmit> {
        parts.iter().map(|p| Transmit::Data(p.to_vec())).collect()
    }

    #[test]
    fn frame_matches_capture() {
        let f = frame(r#"<CSC_Auth UserName="test" Password="test"/>"#);
        assert_eq!(&f[..4], &[0, 0, 0, 0x30]);
        assert_eq!(*f.last().unwrap(), 0);
    }

    #[test]
    fn login_flow() {
        let mut c = Control::new("u", "p&");
        assert!(drain(&mut c).is_empty(), "the KVM speaks first");

        // Greeting and info may arrive split anywhere.
        let mut server = frame("<CSC/>");
        server.extend(frame("<CSC_Info/>"));
        let (a, b) = server.split_at(3);
        c.receive(a).unwrap();
        c.receive(b).unwrap();
        let auth = r#"<CSC_Auth UserName="u" Password="p&amp;"/>"#;
        let mut want = data(&[&[0, 0, 0, 15], b"<CSC_Ack/>", &[0]]);
        want.extend(data(&[&[0, 0, 0, 42], br#"<CSC_Start_Session ProtocolID="RDM"/>"#, &[0]]));
        want.push(Transmit::StartTls);
        want.extend(data(&[&[0, 0, 0, auth.len() as u8 + 5], auth.as_bytes(), &[0]]));
        assert_eq!(drain(&mut c), want);

        c.receive(&frame("<CSC_Pass/>")).unwrap();
        c.receive(&frame(
            "<Session><GetSessionID><SessionID>s_1</SessionID> <SessionKey>abc==</SessionKey></GetSessionID></Session>",
        ))
        .unwrap();
        assert_eq!(c.poll_event(), Some(Event::Greeting("<CSC/>".into())));
        assert_eq!(c.poll_event(), Some(Event::Info("<CSC_Info/>".into())));
        let Some(Event::LoggedIn(s)) = c.poll_event() else { panic!() };
        assert_eq!(s.token(), r#""s_1":"abc==""#);

        // The port list is requested straight after login.
        let sent: Vec<u8> = drain(&mut c)
            .into_iter()
            .flat_map(|t| match t {
                Transmit::Data(d) => d,
                Transmit::StartTls => panic!(),
            })
            .collect();
        assert!(String::from_utf8_lossy(&sent).contains("<GetSessionID/>"));
        assert!(String::from_utf8_lossy(&sent).contains("/System/Device"));
        c.receive(&frame(r#"<Port id="P_1_14" Class="KVM"><Name>pi-c</Name></Port>"#)).unwrap();
        assert_eq!(
            c.poll_event(),
            Some(Event::Ports(vec![KvmPort { id: "P_1_14".into(), name: "pi-c".into() }]))
        );
    }

    #[test]
    fn rejected_login() {
        let mut c = Control::new("u", "p");
        c.receive(&frame("<CSC/>")).unwrap();
        c.receive(&frame("<CSC_Info/>")).unwrap();
        let err = c.receive(&frame("<CSC/>")).unwrap_err();
        assert!(err.to_string().contains("login rejected"), "{err}");
    }

    #[test]
    fn ports() {
        let xml = r#"<Device id="D_1"><Port id="P_1_14" Class="KVM" Type="FG"><Name>pi-c</Name></Port><Port id="Admin" Class="HTML"><Name>Admin</Name></Port></Device>"#;
        let p = parse_ports(xml);
        assert_eq!(p.len(), 1);
        assert_eq!((p[0].id.as_str(), p[0].name.as_str()), ("P_1_14", "pi-c"));
        assert_eq!(pick_port(&p, None).unwrap().name, "pi-c");
        assert_eq!(pick_port(&p, Some("PI-C")).unwrap().id, "P_1_14");
        assert!(pick_port(&p, Some("nope")).is_err());
    }
}
