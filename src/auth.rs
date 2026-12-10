//! Control channel (TCP 5000): XML login that yields the session ID and key
//! the console connection authenticates with, plus the list of KVM ports.
//!
//! Framing, from the lab capture: each message is a big-endian u32 total
//! length (including those 4 bytes), then an XML document ending in a NUL.
//!
//! Sequence (from the vendor client's CSCConnect.startNewCSCSession):
//! plain TCP, `<CSC_Start_Session ProtocolID="RDM"/>`, TLS on the same
//! socket, `<CSC_Auth .../>` -> `<CSC_Pass/>`, then `<Session><GetSessionID/>`.

use std::io::{Read, Write};

use anyhow::{bail, Context, Result};

/// `CSC_Start_Session`, sent in the clear before TLS starts on port 5000.
/// "RDM" is the control session, "RFP" the console (remote framebuffer).
pub fn start_session(protocol: &str) -> String {
    format!(r#"<CSC_Start_Session ProtocolID="{protocol}"/>"#)
}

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

#[derive(Debug, Clone)]
pub struct KvmPort {
    pub id: String,
    pub name: String,
}

pub fn frame(xml: &str) -> Vec<u8> {
    let len = 4 + xml.len() + 1;
    let mut m = Vec::with_capacity(len);
    m.extend_from_slice(&(len as u32).to_be_bytes());
    m.extend_from_slice(xml.as_bytes());
    m.push(0);
    m
}

pub fn read_frame<S: Read>(s: &mut S) -> Result<String> {
    let mut hdr = [0u8; 4];
    s.read_exact(&mut hdr).context("reading control frame header")?;
    let len = u32::from_be_bytes(hdr) as usize;
    if !(5..=16 << 20).contains(&len) {
        bail!("bad control frame length {len}");
    }
    let mut body = vec![0u8; len - 4];
    s.read_exact(&mut body)?;
    while body.last() == Some(&0) {
        body.pop();
    }
    Ok(String::from_utf8_lossy(&body).into_owned())
}

/// Writes a frame the way the vendor client does: length, XML and NUL as three
/// separate writes, so over TLS each is its own record. The KX II stalls if
/// the whole frame arrives in one record (it seems to wait on the socket
/// between reads rather than draining its TLS buffer).
pub fn write_frame<S: Write + ?Sized>(s: &mut S, xml: &str) -> Result<()> {
    let len = (4 + xml.len() + 1) as u32;
    s.write_all(&len.to_be_bytes())?;
    s.flush()?;
    s.write_all(xml.as_bytes())?;
    s.flush()?;
    s.write_all(&[0])?;
    s.flush()?;
    Ok(())
}

fn request<S: Read + Write>(s: &mut S, xml: &str) -> Result<String> {
    write_frame(s, xml)?;
    read_frame(s)
}

fn xml_escape(v: &str) -> String {
    v.replace('&', "&amp;").replace('"', "&quot;").replace('<', "&lt;").replace('>', "&gt;")
}

fn between<'a>(s: &'a str, open: &str, close: &str) -> Option<&'a str> {
    let start = s.find(open)? + open.len();
    let end = s[start..].find(close)? + start;
    Some(s[start..end].trim())
}

/// `CSC_Auth` with the account's credentials; the KVM answers `<CSC_Pass/>`.
pub fn csc_auth<S: Read + Write>(s: &mut S, user: &str, password: &str) -> Result<()> {
    let reply = request(
        s,
        &format!(r#"<CSC_Auth UserName="{}" Password="{}"/>"#, xml_escape(user), xml_escape(password)),
    )?;
    if reply.trim() != "<CSC_Pass/>" {
        bail!("login rejected: {reply}");
    }
    Ok(())
}

pub fn login<S: Read + Write>(s: &mut S, user: &str, password: &str) -> Result<Session> {
    csc_auth(s, user, password)?;
    let reply = request(s, "<Session><GetSessionID/></Session>")?;
    let id = between(&reply, "<SessionID>", "</SessionID>").context("no SessionID in reply")?;
    let key = between(&reply, "<SessionKey>", "</SessionKey>").context("no SessionKey in reply")?;
    Ok(Session { id: id.into(), key: key.into() })
}

/// KVM target ports (`<Port id="P_..." Class="KVM" ...><Name>..</Name>`).
pub fn list_ports<S: Read + Write>(s: &mut S) -> Result<Vec<KvmPort>> {
    let reply = request(
        s,
        "<Database><Get><Select>/System/Device</Select><Nodes>*</Nodes><SubNodes>*</SubNodes></Get></Database>",
    )?;
    Ok(parse_ports(&reply))
}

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

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn frame_matches_capture() {
        let f = frame(r#"<CSC_Auth UserName="test" Password="test"/>"#);
        assert_eq!(&f[..4], &[0, 0, 0, 0x30]);
        assert_eq!(*f.last().unwrap(), 0);
    }

    #[test]
    fn login_flow() {
        let mut server = Vec::new();
        server.extend(frame("<CSC_Pass/>"));
        server.extend(frame(
            "<Session><GetSessionID><SessionID>s_1</SessionID> <SessionKey>abc==</SessionKey></GetSessionID></Session>",
        ));
        let mut io = Duplex { rx: std::io::Cursor::new(server), tx: Vec::new() };
        let s = login(&mut io, "u", "p").unwrap();
        assert_eq!(s.token(), r#""s_1":"abc==""#);
    }

    #[test]
    fn ports() {
        let xml = r#"<Device id="D_1"><Port id="P_1_14" Class="KVM" Type="FG"><Name>pi-c</Name></Port><Port id="Admin" Class="HTML"><Name>Admin</Name></Port></Device>"#;
        let p = parse_ports(xml);
        assert_eq!(p.len(), 1);
        assert_eq!((p[0].id.as_str(), p[0].name.as_str()), ("P_1_14", "pi-c"));
    }

    struct Duplex {
        rx: std::io::Cursor<Vec<u8>>,
        tx: Vec<u8>,
    }
    impl Read for Duplex {
        fn read(&mut self, b: &mut [u8]) -> std::io::Result<usize> {
            self.rx.read(b)
        }
    }
    impl Write for Duplex {
        fn write(&mut self, b: &[u8]) -> std::io::Result<usize> {
            self.tx.write(b)
        }
        fn flush(&mut self) -> std::io::Result<()> {
            Ok(())
        }
    }
}
