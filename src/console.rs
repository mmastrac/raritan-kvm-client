//! Console connection (TLS to 443): handshake, then the RFB stream.
//!
//! A sans-IO state machine like [`crate::control::Control`]: feed it bytes
//! with [`Console::receive`] and write each item from
//! [`Console::poll_transmit`] as its own write (the KX II reads each message
//! from its own TLS record). Timers are the caller's: call [`Console::ping`]
//! every few seconds.
//!
//! Handshake, from the lab capture and the vendor RfbHelloMsgV01_00:
//!   C: `e-RIC AUTH=`
//!   S: `e-RIC RFB 01.29\n`
//!   C: the banner echoed back, then 0x20 (client type)
//!   S: 0x20 xx
//!   C: 0x21 session token
//!   S: 0x21 00 (accepted)
//!   C: setup (port selection, encodings, pixel format, update request)

use std::collections::{BTreeSet, VecDeque};

use anyhow::{bail, Result};

use crate::protocol::{self, Framebuffer, MouseMode};

/// The KVM's mouse modes for this port, from its ServerCommands.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct MouseInfo {
    pub current: Option<MouseMode>,
    pub supported: Vec<MouseMode>,
}

#[derive(Debug, PartialEq, Eq)]
pub enum Event {
    /// The server's banner, e.g. `e-RIC RFB 01.29`.
    Banner(String),
    /// The KVM accepted the session; video follows.
    Running,
    /// The framebuffer changed size (the target changed resolution).
    Resized(u32, u32),
    /// The framebuffer has new pixels to show.
    Updated,
    /// What virtual media needs from the console: this session's id on the
    /// KVM (ServerInit) and its mass-storage interfaces (VirtualMediaConfig).
    /// Sent once, when both have arrived.
    VirtualMedia { server_id: u32, config: Vec<u8> },
    /// A server message type parsed and ignored (reported once per type).
    Ignored(u8),
    /// Rectangles in an encoding we can't decode (reported once per encoding).
    UnsupportedEncoding(i32),
    /// A rectangle that failed to decode; the session continues.
    BadRect(String),
    /// Bytes skipped after a message type we can't size.
    Skipped { bytes: usize, total: usize },
    /// The current or supported mouse modes changed.
    Mouse(MouseInfo),
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum State {
    Banner,
    ClientType,
    Auth,
    Running,
}

pub struct Console {
    state: State,
    token: String,
    port_id: String,
    rx: Vec<u8>,
    tx: VecDeque<Vec<u8>>,
    events: VecDeque<Event>,
    /// Input queued before the session was running.
    held: Vec<Vec<u8>>,
    ping_serial: u32,
    server_id: Option<u32>,
    vm_config: Option<Vec<u8>>,
    vm_reported: bool,
    reported_types: BTreeSet<u8>,
    reported_encodings: BTreeSet<i32>,
    mouse: MouseInfo,
    total_skipped: usize,
}

impl Console {
    /// A console that logs in with `token` (from the control channel) and
    /// opens the KVM port `port_id`.
    pub fn new(token: &str, port_id: &str) -> Self {
        let mut c = Self::with_state(State::Banner, token, port_id);
        c.tx.push_back(protocol::CONSOLE_HELLO.to_vec());
        c
    }

    /// A console whose stream is already past the handshake (relay setups):
    /// starts with a full update request.
    pub fn without_handshake(fb: &Framebuffer) -> Self {
        let mut c = Self::with_state(State::Running, "", "");
        c.tx.push_back(protocol::update_request(false, 0, 0, fb.width as u16, fb.height as u16).to_vec());
        c
    }

    fn with_state(state: State, token: &str, port_id: &str) -> Self {
        Console {
            state,
            token: token.into(),
            port_id: port_id.into(),
            rx: Vec::with_capacity(1 << 20),
            tx: VecDeque::new(),
            events: VecDeque::new(),
            held: Vec::new(),
            ping_serial: 0,
            server_id: None,
            vm_config: None,
            vm_reported: false,
            reported_types: BTreeSet::new(),
            reported_encodings: BTreeSet::new(),
            mouse: MouseInfo::default(),
            total_skipped: 0,
        }
    }

    pub fn is_running(&self) -> bool {
        self.state == State::Running
    }

    pub fn poll_transmit(&mut self) -> Option<Vec<u8>> {
        self.tx.pop_front()
    }

    pub fn poll_event(&mut self) -> Option<Event> {
        self.events.pop_front()
    }

    /// Queues a client message (key, pointer); held until the session runs.
    pub fn send(&mut self, msg: Vec<u8>) {
        if self.is_running() {
            self.tx.push_back(msg);
        } else {
            self.held.push(msg);
        }
    }

    /// Queues a keepalive ping (the vendor client sends one every 5 s).
    pub fn ping(&mut self) {
        if self.is_running() {
            self.ping_serial = self.ping_serial.wrapping_add(1);
            self.tx.push_back(protocol::ping(self.ping_serial).to_vec());
        }
    }

    /// Feeds bytes read from the connection, drawing updates into `fb`.
    pub fn receive(&mut self, data: &[u8], fb: &mut Framebuffer) -> Result<()> {
        self.rx.extend_from_slice(data);
        loop {
            match self.state {
                State::Banner => {
                    let Some(b) = self.take(16) else { return Ok(()) };
                    if &b[..9] != b"e-RIC RFB" {
                        bail!("unexpected console banner {:?}", String::from_utf8_lossy(&b));
                    }
                    let text = String::from_utf8_lossy(&b).trim_end().to_string();
                    self.events.push_back(Event::Banner(text));
                    self.tx.push_back(b);
                    self.tx.push_back(protocol::CONSOLE_CLIENT_TYPE.to_vec());
                    self.state = State::ClientType;
                }
                State::ClientType => {
                    let Some(r) = self.take(2) else { return Ok(()) };
                    if r[0] != 0x20 {
                        bail!("unexpected reply to client type: {:02x} {:02x}", r[0], r[1]);
                    }
                    self.tx.push_back(protocol::console_auth(&self.token));
                    self.state = State::Auth;
                }
                State::Auth => {
                    let Some(r) = self.take(2) else { return Ok(()) };
                    if r != [0x21, 0] {
                        bail!("console rejected the session (reply {:02x} {:02x})", r[0], r[1]);
                    }
                    let (w, h) = (fb.width as u16, fb.height as u16);
                    self.tx.extend(protocol::console_setup_messages(&self.token, &self.port_id, w, h));
                    self.tx.extend(self.held.drain(..));
                    self.state = State::Running;
                    self.events.push_back(Event::Running);
                }
                State::Running => return self.decode(fb),
            }
        }
    }

    fn take(&mut self, n: usize) -> Option<Vec<u8>> {
        (self.rx.len() >= n).then(|| self.rx.drain(..n).collect())
    }

    fn decode(&mut self, fb: &mut Framebuffer) -> Result<()> {
        let (used, seen) = protocol::decode_messages(&self.rx, fb)?;
        self.rx.drain(..used);

        self.server_id = seen.server_id.or(self.server_id);
        self.vm_config = seen.vm_config.or(self.vm_config.take());
        if !self.vm_reported {
            if let (Some(server_id), Some(config)) = (self.server_id, &self.vm_config) {
                self.vm_reported = true;
                self.events.push_back(Event::VirtualMedia { server_id, config: config.clone() });
            }
        }
        let before = self.mouse.clone();
        for (name, value) in &seen.server_commands {
            let yes = value.eq_ignore_ascii_case("yes");
            if name.eq_ignore_ascii_case("current_mouse_mode") {
                self.mouse.current = MouseMode::from_wire(value);
            } else if let Some(m) = name.strip_prefix("support_mouse_").and_then(MouseMode::from_wire) {
                self.mouse.supported.retain(|s| *s != m);
                if yes {
                    self.mouse.supported.push(m);
                }
            }
        }
        if self.mouse != before {
            self.mouse.supported.sort_by_key(|m| MouseMode::ALL.iter().position(|a| a == m));
            self.events.push_back(Event::Mouse(self.mouse.clone()));
        }
        for serial in &seen.ping_requests {
            self.tx.push_back(protocol::ping_reply(*serial).to_vec());
        }
        if seen.skipped > 0 {
            self.total_skipped += seen.skipped;
            self.events.push_back(Event::Skipped { bytes: seen.skipped, total: self.total_skipped });
        }
        for t in seen.ignored {
            if self.reported_types.insert(t) {
                self.events.push_back(Event::Ignored(t));
            }
        }
        for e in seen.unsupported_rects {
            if self.reported_encodings.insert(e) {
                self.events.push_back(Event::UnsupportedEncoding(e));
            }
        }
        self.events.extend(seen.bad_rects.into_iter().map(Event::BadRect));
        if let Some((w, h)) = seen.resized {
            self.events.push_back(Event::Resized(w, h));
        }
        if seen.updates > 0 {
            self.events.push_back(Event::Updated);
            self.tx.push_back(protocol::update_request(true, 0, 0, fb.width as u16, fb.height as u16).to_vec());
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn drain(c: &mut Console) -> Vec<Vec<u8>> {
        std::iter::from_fn(|| c.poll_transmit()).collect()
    }

    #[test]
    fn handshake() {
        let mut fb = Framebuffer::new(1024, 768);
        let mut c = Console::new("\"s\":\"k\"", "P_1");
        assert_eq!(drain(&mut c), [b"e-RIC AUTH=".to_vec()]);

        c.send(protocol::key_message(1, true).to_vec()); // before the session runs
        c.ping(); // ignored until running
        c.receive(b"e-RIC RFB 01.29\n\x20", &mut fb).unwrap();
        assert_eq!(drain(&mut c), [b"e-RIC RFB 01.29\n".to_vec(), protocol::CONSOLE_CLIENT_TYPE.to_vec()]);
        c.receive(b"\x01", &mut fb).unwrap();
        assert_eq!(drain(&mut c), [protocol::console_auth("\"s\":\"k\"")]);
        c.receive(b"\x21\x00", &mut fb).unwrap();
        let mut want = protocol::console_setup_messages("\"s\":\"k\"", "P_1", 1024, 768);
        want.push(protocol::key_message(1, true).to_vec());
        assert_eq!(drain(&mut c), want);
        assert_eq!(c.poll_event(), Some(Event::Banner("e-RIC RFB 01.29".into())));
        assert_eq!(c.poll_event(), Some(Event::Running));

        c.receive(b"\x05\xdf\xfc\x68\x00\x00\x00\x17", &mut fb).unwrap(); // ServerInit, id 23
        c.receive(b"\xa8\x02\x19\x1c", &mut fb).unwrap(); // VirtualMediaConfig
        c.receive(b"\x94\x00\x00\x00\x00\x00\x00\x07", &mut fb).unwrap(); // PingRequest 7
        assert_eq!(c.poll_event(), Some(Event::Ignored(5)));
        assert_eq!(c.poll_event(), Some(Event::VirtualMedia { server_id: 23, config: vec![0x19, 0x1c] }));
        assert_eq!(c.poll_event(), Some(Event::Ignored(168)));
        assert_eq!(drain(&mut c), [protocol::ping_reply(7).to_vec()]);
    }

    #[test]
    fn rejected_session() {
        let mut fb = Framebuffer::new(8, 8);
        let mut c = Console::new("t", "P_1");
        let err = c.receive(b"e-RIC RFB 01.29\n\x20\x00\x21\x01", &mut fb).unwrap_err();
        assert!(err.to_string().contains("rejected"), "{err}");
    }
}
