//! Virtual media: serves a local disk image to the target as a USB CD-ROM or
//! removable drive, using the KX II "MSP" protocol (vendor nn.pp.vmcore).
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
//! drive stays empty and nothing is sent to us. The client puts a disc back
//! the way the vendor's VMCoreImpl does on a medium change: RequestConnection
//! with medium type 255 ("removed"), then a normal RequestConnection.
//!
//! Message layouts changed in 01.04 (bigger connection response/quit) and
//! 01.06 (64-bit sector numbers); all three are handled.

use std::fs::{File, OpenOptions};
use std::io::{Read, Seek, SeekFrom, Write};
use std::sync::mpsc::Receiver;
use std::time::{Duration, Instant, SystemTime};

use anyhow::{bail, Context, Result};

/// Medium types in RequestConnection (vendor MspHandler.getMspMediumType).
const MEDIUM_CDROM: u8 = 0;
const MEDIUM_REMOVABLE: u8 = 2;
const MEDIUM_REMOVED: u8 = 255;

/// Requests from the UI to the virtual media session.
#[derive(Clone, Copy, Debug, PartialEq)]
pub enum Command {
    /// Take the disc out of the virtual drive.
    Eject,
    /// Reopen the image file and put it (back) in the drive.
    Insert,
}

/// 01.04+ connection responses carry this reason on success.
const REASON_OK_V04: u32 = 0x3202_0000;

pub struct Image {
    file: File,
    path: String,
    medium: u8,
    sector_size: u16,
    sectors: u64,
    read_only: bool,
    writable: bool,
    /// Size and mtime when opened, to notice the file being replaced.
    stamp: (u64, Option<SystemTime>),
}

impl Image {
    /// An ISO image as a CD-ROM (2048-byte sectors), or a raw disk image as a
    /// removable USB drive (512-byte sectors), like the vendor's RedirectedImage.
    pub fn open(path: &str, cdrom: bool, writable: bool) -> Result<Self> {
        let file = OpenOptions::new()
            .read(true)
            .write(writable && !cdrom)
            .open(path)
            .with_context(|| format!("opening {path}"))?;
        let meta = file.metadata()?;
        let len = meta.len();
        let sector_size: u16 = if cdrom { 2048 } else { 512 };
        let sectors = len / sector_size as u64;
        if sectors == 0 {
            bail!("{path} is smaller than one {sector_size}-byte sector");
        }
        if len % sector_size as u64 != 0 {
            eprintln!("warning: {path} is not a whole number of {sector_size}-byte sectors; the tail is ignored");
        }
        Ok(Image {
            file,
            path: path.to_string(),
            medium: if cdrom { MEDIUM_CDROM } else { MEDIUM_REMOVABLE },
            sector_size,
            sectors,
            read_only: cdrom || !writable,
            writable,
            stamp: (len, meta.modified().ok()),
        })
    }

    /// Reopens the file, picking up a new size or contents.
    fn reopen(&mut self) -> Result<()> {
        *self = Image::open(&self.path, self.medium == MEDIUM_CDROM, self.writable)?;
        Ok(())
    }

    /// True if the file on disk has changed since it was opened.
    fn changed_on_disk(&self) -> bool {
        match std::fs::metadata(&self.path) {
            Ok(m) => (m.len(), m.modified().ok()) != self.stamp,
            Err(_) => false,
        }
    }

    fn read_sectors(&mut self, start: u64, count: u64, buf: &mut Vec<u8>) -> std::io::Result<()> {
        let ss = self.sector_size as u64;
        buf.clear();
        buf.resize((count * ss) as usize, 0);
        // Reads past the end come back as zeros rather than failing.
        let avail = self.sectors.saturating_sub(start).min(count);
        if avail > 0 {
            self.file.seek(SeekFrom::Start(start * ss))?;
            self.file.read_exact(&mut buf[..(avail * ss) as usize])?;
        }
        Ok(())
    }

    fn write_sectors(&mut self, start: u64, data: &[u8]) -> std::io::Result<()> {
        if start + (data.len() as u64).div_ceil(self.sector_size as u64) > self.sectors {
            return Err(std::io::Error::other("write past the end of the image"));
        }
        self.file.seek(SeekFrom::Start(start * self.sector_size as u64))?;
        self.file.write_all(data)
    }
}

/// Which mass-storage interface to mount on, from the console's
/// VirtualMediaConfig message (168): one byte per interface; bit 0 means it
/// offers the drive type the vendor's image panel uses (RFBView.getVMConfigInfo).
pub fn pick_interface(config: &[u8]) -> Option<u8> {
    config.iter().position(|b| b & 1 != 0).map(|i| i as u8)
}

#[derive(Clone, Copy, Debug, PartialEq)]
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

pub const HELLO: &[u8; 19] = b"e-RIC MSP P\0\0\0\0\0\0\0\0";

/// Parses `e-RIC MSP 01.06\n`.
pub fn parse_banner(b: &[u8; 16]) -> Result<Version> {
    let ok = b.starts_with(b"e-RIC MSP ")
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

pub fn connection_request(v: Version, img: &Image, ms_index: u8, rfb_session_id: u32) -> Vec<u8> {
    medium_request(v, img, img.medium, ms_index, rfb_session_id)
}

/// RequestConnection with an explicit medium type (255 = medium removed).
fn medium_request(v: Version, img: &Image, medium: u8, ms_index: u8, rfb_session_id: u32) -> Vec<u8> {
    let mut m = vec![1, ms_index, 0, img.read_only as u8, medium, 0];
    m.extend_from_slice(&img.sector_size.to_be_bytes());
    let last = img.sectors - 1;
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

fn read_exact<S: Read + ?Sized>(s: &mut S, buf: &mut [u8], deadline: Option<Instant>) -> Result<()> {
    let mut got = 0;
    while got < buf.len() {
        if deadline.is_some_and(|d| Instant::now() > d) {
            bail!("virtual media: timed out waiting for the KVM");
        }
        match s.read(&mut buf[got..]) {
            Ok(0) => bail!("virtual media: connection closed by KVM"),
            Ok(n) => got += n,
            Err(e) if crate::net::is_timeout(&e) => {}
            Err(e) => return Err(e.into()),
        }
    }
    Ok(())
}

fn send<S: Write + ?Sized>(s: &mut S, m: &[u8]) -> Result<()> {
    s.write_all(m)?;
    s.flush()?;
    Ok(())
}

/// Runs a virtual media session until the KVM ends it or the connection drops.
pub fn serve<S: Read + Write + ?Sized>(
    s: &mut S,
    mut img: Image,
    token: &str,
    ms_index: u8,
    rfb_session_id: u32,
    commands: Receiver<Command>,
) -> Result<()> {
    let handshake = Some(Instant::now() + Duration::from_secs(15));
    send(s, HELLO)?;
    let mut banner = [0u8; 16];
    read_exact(s, &mut banner, handshake)?;
    let v = parse_banner(&banner)?;
    send(s, &banner)?;
    eprintln!("virtual media: MSP {:02}.{:02}", v.major, v.minor);
    send(s, &auth_message(token))?;

    let mut responses = 0;
    let mut buf = Vec::new();
    let mut reads = 0u64;
    // Medium change in progress: a removal was sent; insert when it's acked.
    let mut pending: Option<Command> = None;
    let mut last_check = Instant::now();
    loop {
        // While mounted and idle, act on UI commands and on the image file
        // being replaced.
        if responses >= 2 && pending.is_none() {
            let mut cmd = commands.try_recv().ok();
            if cmd.is_none() && last_check.elapsed() > Duration::from_secs(1) {
                last_check = Instant::now();
                if img.changed_on_disk() {
                    eprintln!("virtual media: {} changed on disk, re-inserting", img.path);
                    cmd = Some(Command::Insert);
                }
            }
            if let Some(c) = cmd {
                eprintln!("virtual media: {}", if c == Command::Eject { "ejecting" } else { "re-inserting" });
                send(s, &medium_request(v, &img, MEDIUM_REMOVED, ms_index, rfb_session_id))?;
                pending = Some(c);
            }
        }

        let mut t = [0u8; 1];
        if responses < 2 {
            read_exact(s, &mut t, handshake)?;
        } else {
            match s.read(&mut t) {
                Ok(0) => bail!("virtual media: connection closed by KVM"),
                Ok(_) => {}
                Err(e) if crate::net::is_timeout(&e) => continue,
                Err(e) => return Err(e.into()),
            }
        }
        match t[0] {
            128 => {
                let (ok, reason) = if v.v04() {
                    let mut r = [0u8; 7];
                    read_exact(s, &mut r, handshake)?;
                    let reason = u32::from_be_bytes([r[3], r[4], r[5], r[6]]);
                    (r[0] != 0 && reason == REASON_OK_V04, reason)
                } else {
                    let mut r = [0u8; 2];
                    read_exact(s, &mut r, handshake)?;
                    (r[0] != 0 && r[1] == 0, r[1] as u32)
                };
                responses += 1;
                if responses > 2 {
                    // Reply to a medium change we started.
                    match pending.take() {
                        Some(Command::Eject) if ok => eprintln!("virtual media: ejected"),
                        Some(Command::Insert) if ok => {
                            if let Err(e) = img.reopen() {
                                eprintln!("virtual media: {e:#}; the drive stays empty");
                                continue;
                            }
                            // The KX II doesn't acknowledge the insert itself.
                            send(s, &connection_request(v, &img, ms_index, rfb_session_id))?;
                            eprintln!("virtual media: re-inserted {} ({} sectors)", img.path, img.sectors);
                        }
                        None if ok => {}
                        _ => eprintln!(
                            "virtual media: KVM refused the medium change (reason {reason:#x}{})",
                            old_reason(v, reason)
                        ),
                    }
                    continue;
                }
                if !ok {
                    let what = if responses == 1 { "login" } else { "mount" };
                    bail!("virtual media: KVM refused the {what} (reason {reason:#x}{})", old_reason(v, reason));
                }
                if responses == 1 {
                    send(s, &connection_request(v, &img, ms_index, rfb_session_id))?;
                } else {
                    eprintln!(
                        "virtual media: {} mounted as {} ({} x {} bytes, {})",
                        img.path,
                        if img.medium == MEDIUM_CDROM { "CD-ROM" } else { "removable drive" },
                        img.sectors,
                        img.sector_size,
                        if img.read_only { "read-only" } else { "read-write" },
                    );
                }
            }
            129 => {
                let mut r = [0u8; 15];
                let r = if v.v06() { &mut r[..] } else { &mut r[..7] };
                read_exact(s, r, None)?;
                let count = u16::from_be_bytes([r[1], r[2]]);
                let start = if v.v06() {
                    u64::from_be_bytes(r[7..15].try_into().unwrap())
                } else {
                    u32::from_be_bytes([r[3], r[4], r[5], r[6]]) as u64
                };
                let reply = match img.read_sectors(start, count as u64, &mut buf) {
                    Ok(()) => send_data(v, 0, count, img.sector_size, &buf),
                    Err(e) => {
                        eprintln!("virtual media: reading {count} sectors at {start}: {e}");
                        send_data(v, 2, 0, img.sector_size, &[])
                    }
                };
                send(s, &reply)?;
                reads += 1;
                if reads == 1 {
                    eprintln!("virtual media: target is reading the image");
                }
            }
            2 => {
                let mut r = [0u8; 15];
                let r = if v.v06() { &mut r[..] } else { &mut r[..11] };
                read_exact(s, r, None)?;
                let count = u16::from_be_bytes([r[1], r[2]]) as usize;
                let size = u16::from_be_bytes([r[3], r[4]]) as usize;
                let start = if v.v06() {
                    u64::from_be_bytes(r[7..15].try_into().unwrap())
                } else {
                    u32::from_be_bytes([r[7], r[8], r[9], r[10]]) as u64
                };
                buf.resize(count * size, 0);
                read_exact(s, &mut buf, None)?;
                let ok = !img.read_only
                    && match img.write_sectors(start, &buf) {
                        Ok(()) => true,
                        Err(e) => {
                            eprintln!("virtual media: writing {count} sectors at {start}: {e}");
                            false
                        }
                    };
                send(s, &[130, ok as u8])?;
            }
            // Ping and Pong are the type byte alone (MspPingMsgV01_02).
            4 => send(s, &[5])?,
            5 => {}
            3 => {
                let reason = if v.v04() {
                    let mut r = [0u8; 7];
                    read_exact(s, &mut r, None)?;
                    u32::from_be_bytes([r[3], r[4], r[5], r[6]])
                } else {
                    let mut r = [0u8; 1];
                    read_exact(s, &mut r, None)?;
                    r[0] as u32
                };
                bail!("virtual media: KVM ended the session (reason {reason:#x})");
            }
            t => bail!("virtual media: unknown message type {t}"),
        }
    }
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

    fn image(sectors: u64, cdrom: bool) -> (Image, std::path::PathBuf) {
        let ss = if cdrom { 2048 } else { 512 };
        let path = std::env::temp_dir().join(format!("vm-test-{}-{sectors}-{cdrom}.img", std::process::id()));
        let data: Vec<u8> = (0..sectors * ss).map(|i| (i / ss) as u8).collect();
        std::fs::write(&path, data).unwrap();
        (Image::open(path.to_str().unwrap(), cdrom, false).unwrap(), path)
    }

    #[test]
    fn banner() {
        assert_eq!(parse_banner(b"e-RIC MSP 01.06\n").unwrap(), Version { major: 1, minor: 6 });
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
        let (img, path) = image(3, true);
        assert_eq!(auth_message("\"s\":\"k\""), b"\x07\x08\"s\":\"k\"\0");
        let v2 = Version { major: 1, minor: 2 };
        let v4 = Version { major: 1, minor: 4 };
        let v6 = Version { major: 1, minor: 6 };
        assert_eq!(connection_request(v2, &img, 0, 23), [1, 0, 0, 1, 0, 0, 8, 0, 0, 0, 0, 2]);
        assert_eq!(connection_request(v4, &img, 1, 23), [1, 1, 0, 1, 0, 0, 8, 0, 0, 0, 0, 2, 0, 0, 0, 23]);
        assert_eq!(
            connection_request(v6, &img, 0, 23),
            [1, 0, 0, 1, 0, 0, 8, 0, 0, 0, 0, 23, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 2]
        );
        assert_eq!(send_data(v2, 0, 1, 512, &[9]), [2, 0, 0, 1, 2, 0, 0, 0, 0, 0, 0, 0, 9]);
        assert_eq!(send_data(v6, 0, 0, 512, &[]).len(), 16);
        std::fs::remove_file(path).unwrap();
    }

    /// A scripted KVM: what it sends, and what the client wrote.
    struct Fake {
        input: std::io::Cursor<Vec<u8>>,
        output: Vec<u8>,
    }
    impl Read for Fake {
        fn read(&mut self, b: &mut [u8]) -> std::io::Result<usize> {
            self.input.read(b)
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

    #[test]
    fn serves_a_read_v06() {
        let (img, path) = image(4, true);
        let mut kvm = b"e-RIC MSP 01.06\n".to_vec();
        kvm.extend([128, 1, 0, 0, 0x32, 2, 0, 0]); // login ok
        kvm.extend([128, 1, 0, 0, 0x32, 2, 0, 0]); // mount ok
        kvm.extend([129, 0, 0, 2, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1]); // 2 sectors from 1
        kvm.extend([4]); // ping
        kvm.extend([3, 0, 0, 0, 0, 0, 0, 1]); // quit
        let mut f = Fake { input: std::io::Cursor::new(kvm), output: Vec::new() };
        let (_tx, rx) = std::sync::mpsc::channel();
        let err = serve(&mut f, img, "\"s\":\"k\"", 0, 23, rx).unwrap_err();
        assert!(err.to_string().contains("ended the session"), "{err}");

        let mut want = HELLO.to_vec();
        want.extend(b"e-RIC MSP 01.06\n");
        want.extend(auth_message("\"s\":\"k\""));
        want.extend([1, 0, 0, 1, 0, 0, 8, 0, 0, 0, 0, 23, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 3]);
        want.extend([2, 0, 0, 2, 8, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0]);
        want.extend(std::iter::repeat_n(1u8, 2048));
        want.extend(std::iter::repeat_n(2u8, 2048));
        want.push(5);
        assert_eq!(f.output, want);
        std::fs::remove_file(path).unwrap();
    }

    #[test]
    fn reinsert_sends_removal_then_insert() {
        let (img, path) = image(2, true);
        let mut kvm = b"e-RIC MSP 01.06\n".to_vec();
        let ok = [128, 1, 0, 0, 0x32, 2, 0, 0];
        kvm.extend(ok); // login
        kvm.extend(ok); // mount
        kvm.extend(ok); // removal acked
        kvm.extend([4]); // a ping while mounted must not stall the session
        kvm.extend(ok); // insert acked
        kvm.extend([3, 0, 0, 0, 0, 0, 0, 1]);
        let mut f = Fake { input: std::io::Cursor::new(kvm), output: Vec::new() };
        let (tx, rx) = std::sync::mpsc::channel();
        tx.send(Command::Insert).unwrap();
        serve(&mut f, img, "t", 1, 23, rx).unwrap_err();

        let req = |medium: u8| {
            let mut m = vec![1, 1, 0, 1, medium, 0, 8, 0, 0, 0, 0, 23, 0, 0, 0, 0];
            m.extend(1u64.to_be_bytes());
            m
        };
        let mut want = HELLO.to_vec();
        want.extend(b"e-RIC MSP 01.06\n");
        want.extend(auth_message("t"));
        want.extend(req(MEDIUM_CDROM));
        want.extend(req(MEDIUM_REMOVED));
        want.extend(req(MEDIUM_CDROM));
        want.push(5); // pong
        assert_eq!(f.output, want);
        std::fs::remove_file(path).unwrap();
    }

    #[test]
    fn refused_mount_reports_reason() {
        let (img, path) = image(1, false);
        let mut kvm = b"e-RIC MSP 01.02\n".to_vec();
        kvm.extend([128, 1, 0, 128, 0, 3]);
        let mut f = Fake { input: std::io::Cursor::new(kvm), output: Vec::new() };
        let (_tx, rx) = std::sync::mpsc::channel();
        let err = serve(&mut f, img, "t", 0, 23, rx).unwrap_err().to_string();
        assert!(err.contains("refused the mount") && err.contains("another virtual image"), "{err}");
        std::fs::remove_file(path).unwrap();
    }
}
