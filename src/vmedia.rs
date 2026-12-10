//! Virtual media: serves a disk image to the target as a USB CD-ROM or
//! removable drive, using the KX II "MSP" protocol (vendor nn.pp.vmcore).
//!
//! A sans-IO state machine: feed it bytes with [`Msp::receive`], write each
//! item from [`Msp::poll_transmit`], and answer its [`Event::Read`] and
//! [`Event::Write`] requests from the image with [`Msp::read_done`] and
//! [`Msp::write_done`]. It stops parsing while a request is outstanding, so
//! the storage behind it can be slow or asynchronous. It never touches a
//! file, a socket or a clock; see `crate::image` for a file-backed image.
//!
//! MSP runs on its own TLS connection to the console port (443):
//!   C: `e-RIC MSP P` + 8 zero bytes        S: `e-RIC MSP 01.xx\n`
//!   C: the version echoed back
//!   C: AuthRdmSessionId (7, len, `"sid":"key"`, NUL)
//!   S: ResponseConnection (128): the login result
//!   C: RequestConnection (1): mount the image on mass-storage interface N
//!   S: ResponseConnection (128): the mount result
//!   then the KVM drives: RequestData (129) -> SendData (2) with sectors,
//!   SendData (2) -> DataAck (130) for writes, Ping (4) -> Pong (5), Quit (3).
//!
//! The KVM emulates the drive itself: when the target ejects the disc the
//! drive stays empty and nothing is sent to us. Tested on a KX II (2.7.0):
//! - RequestConnection with medium type 255 ("removed", what the vendor's
//!   VMCoreImpl sends on a medium change) puts the disc back: the target
//!   sees a medium change and the disc is readable. The KVM doesn't answer.
//! - A second RequestConnection for the disc while it's mounted empties the
//!   drive, so none is sent.
//! - There's no request that leaves the drive empty; closing the connection
//!   removes the whole USB drive from the target, which is how the client
//!   ejects (see `net.rs`).
//!
//! Message layouts changed in 01.04 (bigger connection response/quit) and
//! 01.06 (64-bit sector numbers); all three are handled.

use std::collections::VecDeque;

use anyhow::{bail, Result};

/// Medium types in RequestConnection (vendor MspHandler.getMspMediumType).
const MEDIUM_CDROM: u8 = 0;
const MEDIUM_REMOVABLE: u8 = 2;
const MEDIUM_REMOVED: u8 = 255;

/// 01.04+ connection responses carry this reason on success.
const REASON_OK_V04: u32 = 0x3202_0000;

/// Requests from the UI to the virtual media session.
#[derive(Clone, Copy, Debug, PartialEq)]
pub enum Command {
    /// Take the disc out of the virtual drive.
    Eject,
    /// Reopen the image and put it (back) in the drive.
    Insert,
}

/// The disc or drive as the KVM sees it.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Medium {
    /// A CD-ROM (ISO image) rather than a removable USB drive.
    pub cdrom: bool,
    pub sector_size: u16,
    pub sectors: u64,
    pub read_only: bool,
}

impl Medium {
    fn kind(&self) -> u8 {
        if self.cdrom {
            MEDIUM_CDROM
        } else {
            MEDIUM_REMOVABLE
        }
    }

    pub fn describe(&self) -> String {
        format!(
            "{} ({} x {} bytes, {})",
            if self.cdrom { "CD-ROM" } else { "removable drive" },
            self.sectors,
            self.sector_size,
            if self.read_only { "read-only" } else { "read-write" },
        )
    }
}

#[derive(Debug, PartialEq, Eq)]
pub enum Event {
    /// The KVM's protocol version.
    Version(Version),
    /// The image is mounted; the target can see it.
    Mounted,
    /// The target reads `count` sectors from `start`: answer with
    /// [`Msp::read_done`] before anything else is parsed.
    Read { start: u64, count: u16 },
    /// The target writes whole sectors from `start`: answer with
    /// [`Msp::write_done`].
    Write { start: u64, data: Vec<u8> },
    /// The KVM accepted an [`Msp::insert`].
    Inserted,
    /// The KVM refused an [`Msp::insert`]; the drive is as it was.
    InsertRefused(String),
    /// The KVM didn't answer an [`Msp::insert`] (see
    /// [`Msp::insert_timed_out`]). The KX II never does, and the disc is
    /// back anyway.
    InsertUnanswered,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Version {
    pub major: u8,
    pub minor: u8,
}

impl Version {
    fn v04(self) -> bool {
        (self.major, self.minor) >= (1, 4)
    }
    fn v06(self) -> bool {
        (self.major, self.minor) >= (1, 6)
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum State {
    Banner,
    Login,
    Mount,
    Mounted,
}

/// What the storage owes the KVM before parsing resumes.
#[derive(Clone, Copy)]
enum Waiting {
    Read { count: u16 },
    Write,
}

pub struct Msp {
    state: State,
    version: Version,
    token: String,
    ms_index: u8,
    rfb_session_id: u32,
    medium: Medium,
    rx: Vec<u8>,
    tx: VecDeque<Vec<u8>>,
    events: VecDeque<Event>,
    /// An insert is waiting for the KVM's answer.
    inserting: bool,
    waiting: Option<Waiting>,
}

pub const HELLO: &[u8; 19] = b"e-RIC MSP P\0\0\0\0\0\0\0\0";

impl Msp {
    /// A session that logs in with the console's session token and mounts
    /// `medium` on mass-storage interface `ms_index` (see [`pick_interface`])
    /// for the console session `rfb_session_id` (its ServerInit id).
    pub fn new(token: &str, ms_index: u8, rfb_session_id: u32, medium: Medium) -> Self {
        Msp {
            state: State::Banner,
            version: Version { major: 0, minor: 0 },
            token: token.into(),
            ms_index,
            rfb_session_id,
            medium,
            rx: Vec::new(),
            tx: VecDeque::from([HELLO.to_vec()]),
            events: VecDeque::new(),
            inserting: false,
            waiting: None,
        }
    }

    pub fn is_mounted(&self) -> bool {
        self.state == State::Mounted
    }

    /// An insert is waiting for the KVM's answer.
    pub fn insert_pending(&self) -> bool {
        self.inserting
    }

    /// Stops waiting for the KVM to answer an insert.
    pub fn insert_timed_out(&mut self) {
        if std::mem::take(&mut self.inserting) {
            self.events.push_back(Event::InsertUnanswered);
        }
    }

    /// Mounted, and no medium change or storage request in progress.
    pub fn is_idle(&self) -> bool {
        self.is_mounted() && !self.inserting && self.waiting.is_none()
    }

    pub fn poll_transmit(&mut self) -> Option<Vec<u8>> {
        self.tx.pop_front()
    }

    pub fn poll_event(&mut self) -> Option<Event> {
        self.events.pop_front()
    }

    /// Puts the disc back in the drive, now as `medium` (the image may have
    /// changed): a RequestConnection with medium type 255, which makes the
    /// target see a medium change. Returns false if not idle.
    pub fn insert(&mut self, medium: Medium) -> bool {
        if !self.is_idle() {
            return false;
        }
        self.medium = medium;
        self.tx.push_back(self.request(MEDIUM_REMOVED));
        self.inserting = true;
        true
    }

    /// Answers the outstanding [`Event::Read`]: the sectors, or `None` if
    /// reading them failed.
    pub fn read_done(&mut self, data: Option<&[u8]>) -> Result<()> {
        let Some(Waiting::Read { count }) = self.waiting.take() else {
            bail!("virtual media: read_done without a read request");
        };
        let ss = self.medium.sector_size;
        let reply = match data {
            Some(d) if d.len() == count as usize * ss as usize => send_data(self.version, 0, count, ss, d),
            _ => send_data(self.version, 2, 0, ss, &[]),
        };
        self.tx.push_back(reply);
        self.parse()
    }

    /// Answers the outstanding [`Event::Write`].
    pub fn write_done(&mut self, ok: bool) -> Result<()> {
        let Some(Waiting::Write) = self.waiting.take() else {
            bail!("virtual media: write_done without a write request");
        };
        self.tx.push_back(vec![130, ok as u8]);
        self.parse()
    }

    /// Feeds bytes read from the connection.
    pub fn receive(&mut self, data: &[u8]) -> Result<()> {
        self.rx.extend_from_slice(data);
        self.parse()
    }

    fn request(&self, medium: u8) -> Vec<u8> {
        medium_request(self.version, &self.medium, medium, self.ms_index, self.rfb_session_id)
    }

    fn take(&mut self, n: usize) -> Option<Vec<u8>> {
        (self.rx.len() >= n).then(|| self.rx.drain(..n).collect())
    }

    fn parse(&mut self) -> Result<()> {
        while self.waiting.is_none() {
            if self.state == State::Banner {
                let Some(b) = self.take(16) else { return Ok(()) };
                self.version = parse_banner(&b)?;
                self.tx.push_back(b);
                self.tx.push_back(auth_message(&self.token));
                self.events.push_back(Event::Version(self.version));
                self.state = State::Login;
                continue;
            }
            let Some(&t) = self.rx.first() else { return Ok(()) };
            let v = self.version;
            // Each message's length, including the type byte.
            let need = match t {
                128 if v.v04() => 8,
                128 => 3,
                129 if v.v06() => 16,
                129 => 8,
                2 => {
                    let hdr = if v.v06() { 16 } else { 12 };
                    if self.rx.len() < hdr {
                        return Ok(());
                    }
                    let count = u16::from_be_bytes([self.rx[2], self.rx[3]]) as usize;
                    let size = u16::from_be_bytes([self.rx[4], self.rx[5]]) as usize;
                    hdr + count * size
                }
                4 | 5 => 1,
                3 if v.v04() => 8,
                3 => 2,
                t => bail!("virtual media: unknown message type {t}"),
            };
            let Some(m) = self.take(need) else { return Ok(()) };
            self.on_message(&m)?;
        }
        Ok(())
    }

    fn on_message(&mut self, m: &[u8]) -> Result<()> {
        let v = self.version;
        match m[0] {
            128 => {
                let (ok, reason) = if v.v04() {
                    let reason = u32::from_be_bytes([m[4], m[5], m[6], m[7]]);
                    (m[1] != 0 && reason == REASON_OK_V04, reason)
                } else {
                    (m[1] != 0 && m[2] == 0, m[2] as u32)
                };
                let why = || format!("reason {reason:#x}{}", old_reason(v, reason));
                match self.state {
                    State::Login | State::Mount if !ok => {
                        let what = if self.state == State::Login { "login" } else { "mount" };
                        bail!("virtual media: KVM refused the {what} ({})", why());
                    }
                    State::Login => {
                        self.tx.push_back(self.request(self.medium.kind()));
                        self.state = State::Mount;
                    }
                    State::Mount => {
                        self.state = State::Mounted;
                        self.events.push_back(Event::Mounted);
                    }
                    // Reply to an insert we started (if the KVM ever sends one).
                    _ => {
                        let inserting = std::mem::take(&mut self.inserting);
                        if !ok {
                            self.events.push_back(Event::InsertRefused(why()));
                        } else if inserting {
                            self.events.push_back(Event::Inserted);
                        }
                    }
                }
            }
            129 => {
                let count = u16::from_be_bytes([m[2], m[3]]);
                let start = if v.v06() {
                    u64::from_be_bytes(m[8..16].try_into().unwrap())
                } else {
                    u32::from_be_bytes([m[4], m[5], m[6], m[7]]) as u64
                };
                self.waiting = Some(Waiting::Read { count });
                self.events.push_back(Event::Read { start, count });
            }
            2 => {
                let (start, data) = if v.v06() {
                    (u64::from_be_bytes(m[8..16].try_into().unwrap()), &m[16..])
                } else {
                    (u32::from_be_bytes([m[8], m[9], m[10], m[11]]) as u64, &m[12..])
                };
                if self.medium.read_only {
                    self.tx.push_back(vec![130, 0]);
                } else {
                    self.waiting = Some(Waiting::Write);
                    self.events.push_back(Event::Write { start, data: data.to_vec() });
                }
            }
            // Ping and Pong are the type byte alone (MspPingMsgV01_02).
            4 => self.tx.push_back(vec![5]),
            5 => {}
            3 => {
                let reason = if v.v04() { u32::from_be_bytes([m[4], m[5], m[6], m[7]]) } else { m[1] as u32 };
                bail!("virtual media: KVM ended the session (reason {reason:#x})");
            }
            _ => unreachable!(),
        }
        Ok(())
    }
}

/// Which mass-storage interface to mount on, from the console's
/// VirtualMediaConfig message (168): one byte per interface; bit 0 means it
/// offers the drive type the vendor's image panel uses (RFBView.getVMConfigInfo).
pub fn pick_interface(config: &[u8]) -> Option<u8> {
    config.iter().position(|b| b & 1 != 0).map(|i| i as u8)
}

/// Parses `e-RIC MSP 01.06\n`.
pub fn parse_banner(b: &[u8]) -> Result<Version> {
    let ok = b.len() == 16
        && b.starts_with(b"e-RIC MSP ")
        && b[10..12].iter().all(u8::is_ascii_digit)
        && b[12] == b'.'
        && b[13..15].iter().all(u8::is_ascii_digit)
        && b[15] == b'\n';
    if !ok {
        bail!("not an MSP banner: {:?}", String::from_utf8_lossy(b));
    }
    let n = |i: usize| (b[i] - b'0') * 10 + (b[i + 1] - b'0');
    Ok(Version { major: n(10), minor: n(13) })
}

pub fn auth_message(token: &str) -> Vec<u8> {
    let mut m = vec![7, token.len() as u8 + 1];
    m.extend_from_slice(token.as_bytes());
    m.push(0);
    m
}

/// RequestConnection mounting `medium`.
pub fn connection_request(v: Version, medium: &Medium, ms_index: u8, rfb_session_id: u32) -> Vec<u8> {
    medium_request(v, medium, medium.kind(), ms_index, rfb_session_id)
}

/// RequestConnection with an explicit medium type (255 = medium removed).
fn medium_request(v: Version, md: &Medium, kind: u8, ms_index: u8, rfb_session_id: u32) -> Vec<u8> {
    let mut m = vec![1, ms_index, 0, md.read_only as u8, kind, 0];
    m.extend_from_slice(&md.sector_size.to_be_bytes());
    let last = md.sectors - 1;
    if v.v06() {
        m.extend_from_slice(&rfb_session_id.to_be_bytes());
        m.extend_from_slice(&0u32.to_be_bytes());
        m.extend_from_slice(&last.to_be_bytes());
    } else {
        m.extend_from_slice(&(last.min(u32::MAX as u64) as u32).to_be_bytes());
        if v.v04() {
            m.extend_from_slice(&rfb_session_id.to_be_bytes());
        }
    }
    m
}

/// SendData reply to a RequestData: status 0 = ok, 2 = read failed.
pub fn send_data(v: Version, status: u8, count: u16, sector_size: u16, data: &[u8]) -> Vec<u8> {
    let mut m = vec![2, status];
    m.extend_from_slice(&count.to_be_bytes());
    m.extend_from_slice(&sector_size.to_be_bytes());
    m.extend_from_slice(&[0, 0]);
    if v.v06() {
        m.extend_from_slice(&[0; 8]);
    } else {
        m.extend_from_slice(&[0; 4]);
    }
    m.extend_from_slice(data);
    m
}

/// Pre-01.04 reason codes (vendor MspHandler.getOldErrorReason).
fn old_reason(v: Version, r: u32) -> &'static str {
    if v.v04() {
        return "";
    }
    match r {
        1 => ": drive redirection not available",
        2 => ": another drive redirection is already active on this device",
        3 => ": another virtual image is already set on this device",
        5 => ": authentication failed",
        6 => ": not allowed to redirect drives",
        8 => ": mass storage index not available",
        _ => "",
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const V2: Version = Version { major: 1, minor: 2 };
    const V4: Version = Version { major: 1, minor: 4 };
    const V6: Version = Version { major: 1, minor: 6 };
    const OK_V06: [u8; 8] = [128, 1, 0, 0, 0x32, 2, 0, 0];

    fn cd(sectors: u64) -> Medium {
        Medium { cdrom: true, sector_size: 2048, sectors, read_only: true }
    }

    /// Runs a scripted KVM against the machine, serving reads from an image
    /// where every byte of sector n is n. Returns what the client sent.
    fn run(msp: &mut Msp, kvm: &[u8]) -> (Vec<u8>, Result<()>) {
        let mut out = Vec::new();
        let mut result = msp.receive(kvm);
        loop {
            while let Some(m) = msp.poll_transmit() {
                out.extend(m);
            }
            let Some(ev) = msp.poll_event() else { break };
            if let Event::Read { start, count } = ev {
                let ss = msp.medium.sector_size as u64;
                let data: Vec<u8> = (start * ss..(start + count as u64) * ss).map(|i| (i / ss) as u8).collect();
                result = msp.read_done(Some(&data));
            }
        }
        (out, result)
    }

    #[test]
    fn banner() {
        assert_eq!(parse_banner(b"e-RIC MSP 01.06\n").unwrap(), V6);
        assert!(parse_banner(b"e-RIC RFB 01.29\n").is_err());
    }

    #[test]
    fn interface_from_config() {
        // From a live KX2-432: two interfaces, the first offers drive type 1.
        assert_eq!(pick_interface(&[0x19, 0x1c]), Some(0));
        assert_eq!(pick_interface(&[0x1c, 0x19]), Some(1));
        assert_eq!(pick_interface(&[0x1c]), None);
    }

    #[test]
    fn messages() {
        let md = cd(3);
        assert_eq!(auth_message("\"s\":\"k\""), b"\x07\x08\"s\":\"k\"\0");
        assert_eq!(connection_request(V2, &md, 0, 23), [1, 0, 0, 1, 0, 0, 8, 0, 0, 0, 0, 2]);
        assert_eq!(connection_request(V4, &md, 1, 23), [1, 1, 0, 1, 0, 0, 8, 0, 0, 0, 0, 2, 0, 0, 0, 23]);
        assert_eq!(
            connection_request(V6, &md, 0, 23),
            [1, 0, 0, 1, 0, 0, 8, 0, 0, 0, 0, 23, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 2]
        );
        assert_eq!(send_data(V2, 0, 1, 512, &[9]), [2, 0, 0, 1, 2, 0, 0, 0, 0, 0, 0, 0, 9]);
        assert_eq!(send_data(V6, 0, 0, 512, &[]).len(), 16);
    }

    #[test]
    fn serves_a_read_v06() {
        let mut msp = Msp::new("\"s\":\"k\"", 0, 23, cd(4));
        let mut kvm = b"e-RIC MSP 01.06\n".to_vec();
        kvm.extend(OK_V06); // login ok
        kvm.extend(OK_V06); // mount ok
        kvm.extend([129, 0, 0, 2, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1]); // 2 sectors from 1
        kvm.extend([4]); // ping: answered after the read, which blocks parsing
        kvm.extend([3, 0, 0, 0, 0, 0, 0, 1]); // quit
        let (out, result) = run(&mut msp, &kvm);
        let err = result.unwrap_err();
        assert!(err.to_string().contains("ended the session"), "{err}");

        let mut want = HELLO.to_vec();
        want.extend(b"e-RIC MSP 01.06\n");
        want.extend(auth_message("\"s\":\"k\""));
        want.extend([1, 0, 0, 1, 0, 0, 8, 0, 0, 0, 0, 23, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 3]);
        want.extend([2, 0, 0, 2, 8, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0]);
        want.extend(std::iter::repeat_n(1u8, 2048));
        want.extend(std::iter::repeat_n(2u8, 2048));
        want.push(5);
        assert_eq!(out, want);
    }

    #[test]
    fn split_input_and_writes() {
        let rw = Medium { cdrom: false, sector_size: 512, sectors: 4, read_only: false };
        let mut msp = Msp::new("t", 0, 23, rw);
        let mut kvm = b"e-RIC MSP 01.04\n".to_vec();
        kvm.extend(OK_V06);
        kvm.extend(OK_V06);
        kvm.extend([2, 0, 0, 1, 2, 0, 0, 0, 0, 0, 0, 3]); // write 1 sector at 3
        kvm.extend([7u8; 512]);
        for b in &kvm {
            msp.receive(&[*b]).unwrap();
        }
        let events: Vec<Event> = std::iter::from_fn(|| msp.poll_event()).collect();
        assert_eq!(events[..2], [Event::Version(V4), Event::Mounted]);
        assert_eq!(events[2], Event::Write { start: 3, data: vec![7; 512] });
        msp.write_done(true).unwrap();
        assert_eq!(std::iter::from_fn(|| msp.poll_transmit()).last(), Some(vec![130, 1]));
    }

    #[test]
    fn insert_sends_only_the_removed_request() {
        let mut msp = Msp::new("t", 1, 23, cd(2));
        let mut kvm = b"e-RIC MSP 01.06\n".to_vec();
        kvm.extend(OK_V06); // login
        kvm.extend(OK_V06); // mount
        run(&mut msp, &kvm).1.unwrap();
        assert!(msp.is_idle());
        assert!(msp.insert(cd(5)));
        assert!(!msp.insert(cd(5)), "one insert at a time");
        let (out, result) = run(&mut msp, &[4]); // a ping mid-insert must not stall
        result.unwrap();

        let mut want = vec![1, 1, 0, 1, MEDIUM_REMOVED, 0, 8, 0, 0, 0, 0, 23, 0, 0, 0, 0];
        want.extend(4u64.to_be_bytes()); // the new image's last sector
        want.push(5); // pong
        assert_eq!(out, want);

        // The KX II doesn't answer; the caller gives up and nothing more is sent.
        assert!(msp.insert_pending());
        msp.insert_timed_out();
        assert_eq!(msp.poll_event(), Some(Event::InsertUnanswered));
        assert_eq!(msp.poll_transmit(), None);
        assert!(msp.is_idle());

        // A KVM that does answer.
        assert!(msp.insert(cd(5)));
        let (_, result) = run(&mut msp, &OK_V06);
        result.unwrap();
        assert!(msp.is_idle());
        msp.insert(cd(5));
        msp.receive(&[128, 0, 0, 0, 0, 0, 0, 9]).unwrap();
        msp.poll_transmit();
        assert_eq!(msp.poll_event(), Some(Event::InsertRefused("reason 0x9".into())));
    }

    #[test]
    fn refused_mount_reports_reason() {
        let mut msp = Msp::new("t", 0, 23, cd(1));
        let mut kvm = b"e-RIC MSP 01.02\n".to_vec();
        kvm.extend([128, 1, 0, 128, 0, 3]);
        let err = run(&mut msp, &kvm).1.unwrap_err().to_string();
        assert!(err.contains("refused the mount") && err.contains("another virtual image"), "{err}");
    }
}
