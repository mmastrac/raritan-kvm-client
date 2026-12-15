//! KX II wire protocol: server message framing, the LRLE video codec
//! (sub-encodings 0/1) and the client messages we send.
//!
//! See https://github.com/mmastrac/raritan-kxii-protocol (SPEC.md, KEYBOARD.md).

use anyhow::{bail, Result};


/// An RGBA8 framebuffer that grows to fit whatever the KVM draws.
pub struct Framebuffer {
    pub width: u32,
    pub height: u32,
    pub pixels: Vec<u32>, // 0xAABBGGRR little-endian == RGBA8 bytes
}

impl Framebuffer {
    pub fn new(width: u32, height: u32) -> Self {
        Self { width, height, pixels: vec![BLACK; (width * height) as usize] }
    }

    /// Sets the exact size (ServerFBFormat), keeping the overlapping pixels.
    pub fn resize(&mut self, w: u32, h: u32) {
        if (w, h) == (self.width, self.height) {
            return;
        }
        let mut px = vec![BLACK; (w * h) as usize];
        for y in 0..self.height.min(h) as usize {
            let n = self.width.min(w) as usize;
            px[y * w as usize..][..n].copy_from_slice(&self.pixels[y * self.width as usize..][..n]);
        }
        *self = Self { width: w, height: h, pixels: px };
    }

    fn ensure(&mut self, w: u32, h: u32) {
        if w <= self.width && h <= self.height {
            return;
        }
        let (nw, nh) = (w.max(self.width), h.max(self.height));
        let mut px = vec![BLACK; (nw * nh) as usize];
        for y in 0..self.height as usize {
            let src = &self.pixels[y * self.width as usize..][..self.width as usize];
            px[y * nw as usize..][..self.width as usize].copy_from_slice(src);
        }
        *self = Self { width: nw, height: nh, pixels: px };
    }

    pub fn rgb_bytes(&self) -> &[u8] {
        bytemuck::cast_slice(&self.pixels)
    }
}

const BLACK: u32 = rgba(0, 0, 0);

const fn rgba(r: u8, g: u8, b: u8) -> u32 {
    u32::from_le_bytes([r, g, b, 0xff])
}

fn rgb555(v: u16) -> u32 {
    let l = |c: u16| ((c & 31) as u32 * 33 / 4) as u8;
    rgba(l(v >> 10), l(v >> 5), l(v))
}

fn grey6(g: u8) -> u32 {
    let v = ((g & 63) as u32 * 65 / 16) as u8;
    rgba(v, v, v)
}

/// Outcome of feeding the decoder.
#[derive(Debug, Default, PartialEq, Eq)]
pub struct Decoded {
    pub updates: usize,
    pub pings: usize,
    /// Serials of the KVM's PingRequests; each must be answered with
    /// [`ping_reply`] or the KVM may drop the session.
    pub ping_requests: Vec<u32>,
    /// Other messages parsed by length and ignored, by type.
    pub ignored: Vec<u8>,
    /// ServerInit (5): this console session's id on the KVM.
    pub server_id: Option<u32>,
    /// VirtualMediaConfig (168): one byte per mass-storage interface.
    pub vm_config: Option<Vec<u8>>,
    /// Rectangles skipped because their encoding isn't supported, by encoding.
    pub unsupported_rects: Vec<i32>,
    /// Rectangles whose data failed to decode (skipped, session continues).
    pub bad_rects: Vec<String>,
    /// Framebuffer size announced by a ServerFBFormat message.
    pub resized: Option<(u32, u32)>,
    /// ServerCommand (type 132) name/value pairs, e.g. the mouse modes.
    pub server_commands: Vec<(String, String)>,
    /// Bytes skipped to resync after a message type we can't size.
    pub skipped: usize,
}

/// Server message types and layouts, from the vendor client's RFB 1.29
/// handler (RfbHandler.processProtocol and the Rfb*Msg read methods).
pub mod msg {
    pub const FRAMEBUFFER_UPDATE: u8 = 0;
    pub const USER_NOTIFICATION: u8 = 3;
    pub const PORT_LIST: u8 = 4;
    pub const SERVER_INIT: u8 = 5;
    pub const UTF8_STRING: u8 = 7;
    pub const VIDEO_SETTINGS: u8 = 8;
    pub const KEYBOARD_LAYOUT: u8 = 9;
    pub const OSD_STATE: u8 = 16;
    pub const VIDEO_QUALITY: u8 = 17;
    pub const CONNECTION_PARAMETERS: u8 = 18;
    pub const ACK_PIXEL_FORMAT: u8 = 19;
    pub const AUTH_CAPS: u8 = 32;
    pub const SESSION_CHALLENGE: u8 = 33;
    pub const AUTH_SUCCESSFUL: u8 = 34;
    pub const SERVER_FB_FORMAT: u8 = 128;
    pub const SERVER_RC_MESSAGE: u8 = 131;
    pub const SERVER_COMMAND: u8 = 132;
    pub const PING_REQUEST: u8 = 148;
    pub const PING_REPLY: u8 = 149;
    pub const BANDWIDTH_REQUEST: u8 = 150;
    pub const VM_MOUNTS_RESPONSE: u8 = 166;
    pub const VM_SHARE_TABLE: u8 = 167;
    pub const VIRTUAL_MEDIA_CONFIG: u8 = 168;
    pub const USB_PROFILE_LIST: u8 = 170;
}

/// Length of the server message at the front of `b`: `Some(Some(n))` if
/// known and complete, `Some(None)` if more bytes are needed, `None` if the
/// type's layout is unknown.
fn message_len(b: &[u8]) -> Option<Option<usize>> {
    use msg::*;
    let u8_at = |i: usize| b.get(i).map(|&v| v as usize);
    let u16_at = |i: usize| Some(u16::from_be_bytes([*b.get(i)?, *b.get(i + 1)?]) as usize);
    let u32_at = |i: usize| Some(u32::from_be_bytes([*b.get(i)?, *b.get(i + 1)?, *b.get(i + 2)?, *b.get(i + 3)?]) as usize);
    let need = |n: Option<usize>| Some(n.filter(|&n| n <= b.len()));
    let fixed = |n: usize| need(Some(n));
    match b[0] {
        FRAMEBUFFER_UPDATE => {
            let extra = if u8_at(1)? & 1 != 0 { 8 } else { 0 };
            need(u32_at(4).map(|size| 8 + extra + size))
        }
        USER_NOTIFICATION | SERVER_INIT | AUTH_SUCCESSFUL | PING_REQUEST | PING_REPLY | VM_MOUNTS_RESPONSE => {
            fixed(8)
        }
        VIDEO_QUALITY => fixed(3),
        AUTH_CAPS => fixed(2),
        ACK_PIXEL_FORMAT => fixed(20),
        // type, u8, u16 width, u16 height, 16-byte pixel format
        SERVER_FB_FORMAT => fixed(22),
        VIDEO_SETTINGS => fixed(28),
        UTF8_STRING | KEYBOARD_LAYOUT => need(u16_at(2).map(|n| 4 + n)),
        OSD_STATE => need(u16_at(4).map(|n| 6 + n)),
        SESSION_CHALLENGE | VIRTUAL_MEDIA_CONFIG => need(u8_at(1).map(|n| 2 + n)),
        SERVER_RC_MESSAGE => need(u32_at(4).map(|n| 8 + n)),
        SERVER_COMMAND => need(u16_at(2).and_then(|a| u16_at(4).map(|c| 6 + a + c))),
        BANDWIDTH_REQUEST => need(u16_at(2).map(|n| 4 + (n & 0x7fff))),
        CONNECTION_PARAMETERS => {
            // u8 count, then count x (u8 key len, u8 value len, key, value)
            let Some(count) = u8_at(1) else { return Some(None) };
            let mut at = 2;
            for _ in 0..count {
                let (Some(k), Some(v)) = (u8_at(at), u8_at(at + 1)) else { return Some(None) };
                at += 2 + k + v;
            }
            fixed(at)
        }
        PORT_LIST => {
            // u8, u16 count, then count x (u8 kvm perm, u8 vm perm, u16 index,
            // u16 id len, u16 name len, id, name)
            let Some(count) = u16_at(2) else { return Some(None) };
            let mut at = 4;
            for _ in 0..count {
                let (Some(x), Some(y)) = (u16_at(at + 4), u16_at(at + 6)) else { return Some(None) };
                at += 8 + x + y;
            }
            fixed(at)
        }
        VM_SHARE_TABLE => {
            // u8 count, then count x (u8 a, u8 b, a bytes, b bytes)
            let Some(count) = u8_at(1) else { return Some(None) };
            let mut at = 2;
            for _ in 0..count {
                let (Some(x), Some(y)) = (u8_at(at), u8_at(at + 1)) else { return Some(None) };
                at += 2 + x + y;
            }
            fixed(at)
        }
        USB_PROFILE_LIST => {
            // u16 count, then count x (u8 name len, u16 html len, u8 flags, u16 id, name, html)
            let Some(count) = u16_at(1) else { return Some(None) };
            let mut at = 3;
            for _ in 0..count {
                let (Some(n), Some(h)) = (u8_at(at), u16_at(at + 1)) else { return Some(None) };
                at += 6 + n + h;
            }
            fixed(at)
        }
        _ => None,
    }
}

/// Fallback for message types we can't size (VideoQuality, virtual media):
/// skip to the next plausible FramebufferUpdate or PingReply.
fn resync(b: &[u8]) -> usize {
    for i in 1..b.len() {
        let c = &b[i..];
        if c.len() < 24 {
            return i; // too short to rule out; wait for more
        }
        let update = c[0] == 0 && c[1] <= 1 && c[2..4] != [0, 0] && c[16..20] == [0, 0, 0x10, 0x80];
        let ping = c[0] == msg::PING_REPLY && c[1..4] == [0, 0, 0];
        if update || ping {
            return i;
        }
    }
    b.len()
}

/// Decodes as many complete server messages from the front of `buf` as
/// possible. Returns the number of bytes consumed and what was seen.
pub fn decode_messages(buf: &[u8], fb: &mut Framebuffer) -> Result<(usize, Decoded)> {
    let mut pos = 0;
    let mut seen = Decoded::default();
    while pos < buf.len() {
        let b = &buf[pos..];
        let len = match message_len(b) {
            Some(Some(n)) => n,
            Some(None) => break,
            None => {
                let n = resync(b);
                pos += n;
                seen.skipped += n;
                if n == b.len() || b.len() - n < 24 {
                    break;
                }
                continue;
            }
        };
        let m = &b[..len];
        match m[0] {
            msg::FRAMEBUFFER_UPDATE => {
                let count = u16::from_be_bytes([m[2], m[3]]) as usize;
                let header = if m[1] & 1 != 0 { 16 } else { 8 };
                decode_rects(&m[header..], count, fb, &mut seen);
                seen.updates += 1;
            }
            msg::PING_REPLY => seen.pings += 1,
            msg::PING_REQUEST => seen.ping_requests.push(u32::from_be_bytes([m[4], m[5], m[6], m[7]])),
            msg::SERVER_FB_FORMAT => {
                let w = u16::from_be_bytes([m[2], m[3]]) as u32;
                let h = u16::from_be_bytes([m[4], m[5]]) as u32;
                if w > 0 && h > 0 {
                    fb.resize(w, h);
                    seen.resized = Some((w, h));
                }
            }
            msg::SERVER_COMMAND => {
                // type, u8, u16 name len, u16 value len, name, value
                let n = u16::from_be_bytes([m[2], m[3]]) as usize;
                let text = |b: &[u8]| String::from_utf8_lossy(b).into_owned();
                seen.server_commands.push((text(&m[6..6 + n]), text(&m[6 + n..])));
            }
            t => {
                if t == msg::SERVER_INIT {
                    seen.server_id = Some(u32::from_be_bytes([m[4], m[5], m[6], m[7]]));
                } else if t == msg::VIRTUAL_MEDIA_CONFIG {
                    seen.vm_config = Some(m[2..].to_vec());
                }
                seen.ignored.push(t)
            }
        }
        pos += len;
    }
    Ok((pos, seen))
}

/// Encoding field: low byte is the encoding (11 and 128 are both LRLE),
/// bits 8-11 mean zlib-streamed, bit 17 zlib-compressed, bits 12-15 the
/// LRLE sub-encoding (vendor RfbHandlerV01_29).
fn decode_rects(mut body: &[u8], count: usize, fb: &mut Framebuffer, seen: &mut Decoded) {
    for _ in 0..count {
        if body.len() < 16 {
            seen.bad_rects.push("rectangle header truncated".into());
            return;
        }
        let u16_at = |i: usize| u16::from_be_bytes([body[i], body[i + 1]]) as u32;
        let (x, y, w, h) = (u16_at(0), u16_at(2), u16_at(4), u16_at(6));
        let encoding = i32::from_be_bytes(body[8..12].try_into().unwrap());
        let len = (u32::from_be_bytes(body[12..16].try_into().unwrap()) as usize).min(body.len() - 16);
        let data = &body[16..16 + len];
        let lrle = matches!(encoding & 0xff, 11 | 0x80);
        let zlib = encoding & 0xf00 != 0 || encoding & 0x20000 != 0;
        if lrle && !zlib && matches!((encoding >> 12) & 0xf, 0 | 1) {
            if let Err(e) = decode_lrle15(fb, x, y, w, h, data) {
                seen.bad_rects.push(format!("{e:#}"));
            }
        } else {
            seen.unsupported_rects.push(encoding);
        }
        let step = ((16 + len + 3) & !3).min(body.len());
        body = &body[step..];
    }
}

/// LRLE, sub-encodings 0 and 1: 15-bit literals, 6-bit greys, 16x16 tiles.
pub fn decode_lrle15(fb: &mut Framebuffer, x: u32, y: u32, w: u32, h: u32, data: &[u8]) -> Result<()> {
    fb.ensure(x + w, y + h);
    let stride = fb.width as usize;
    let mut it = data.iter().copied();
    let mut next = || it.next().ok_or_else(|| anyhow::anyhow!("LRLE data ends early in {w}x{h} at ({x},{y})"));

    let mut above = [BLACK; 16];
    let mut color = BLACK;
    let mut copying = false;
    for ty in (y..y + h).step_by(16) {
        for tx in (x..x + w).step_by(16) {
            let tw = 16.min(x + w - tx) as usize;
            let th = 16.min(y + h - ty) as usize;
            let (mut px, mut py) = (0usize, 0usize);
            while py < th {
                let code = next()?;
                let run = if code & 0xe0 == 0xe0 {
                    copying = true;
                    if code == 0xff { next()? } else { code & 0x1f }
                } else if code < 0x80 {
                    color = rgb555(u16::from_be_bytes([code, next()?]));
                    copying = false;
                    0
                } else if code < 0xc0 {
                    color = grey6(code);
                    copying = false;
                    0
                } else {
                    code & 0x1f
                };
                for _ in 0..=run as usize {
                    if py >= th {
                        bail!("LRLE run crosses end of tile at ({tx},{ty})");
                    }
                    if !copying {
                        above[px] = color;
                    }
                    fb.pixels[(ty as usize + py) * stride + tx as usize + px] = above[px];
                    px += 1;
                    if px == tw {
                        px = 0;
                        py += 1;
                    }
                }
            }
        }
    }
    Ok(())
}

// ---- client -> KVM ----

/// Console handshake, sent after the server's `e-RIC RFB 01.29\n` banner.
/// Laid out from the lab capture; fields not understood are sent verbatim.
/// The client speaks first (vendor RfbHelloMsgV01_00): `e-RIC AUTH=`, then
/// the server's `e-RIC RFB xx.xx\n` banner, which the client echoes back.
pub const CONSOLE_HELLO: &[u8] = b"e-RIC AUTH=";

/// Message 0x20 (meaning of the fields unknown; "super" verbatim).
pub const CONSOLE_CLIENT_TYPE: &[u8] = b"\x20\x10\x06\x00\x00\x00\x00\x00super\x00";

/// Message 0x21: the session token from the control channel, NUL-terminated,
/// with a u8 length (including the NUL).
pub fn console_auth(token: &str) -> Vec<u8> {
    let mut m = vec![0x21, (token.len() + 1) as u8];
    m.extend_from_slice(token.as_bytes());
    m.push(0);
    m
}

/// Everything the client sends once the console accepted the session:
/// an unknown 0x07, the token again (0x08), port selection (0x89),
/// SetEncodings (LRLE 0x1080), SetPixelFormat and a full update request.
pub fn console_setup(token: &str, port_id: &str, w: u16, h: u16) -> Vec<u8> {
    console_setup_messages(token, port_id, w, h).concat()
}

/// The same, one message per element: the KX II wants each in its own write.
pub fn console_setup_messages(token: &str, port_id: &str, w: u16, h: u16) -> Vec<Vec<u8>> {
    let mut auth = vec![0x08, 0];
    auth.extend_from_slice(&(token.len() as u16).to_be_bytes());
    auth.extend_from_slice(token.as_bytes());
    let mut port = vec![0x89, 0];
    port.extend_from_slice(&(port_id.len() as u16).to_be_bytes());
    port.extend_from_slice(port_id.as_bytes());
    // SetEncodings: type 2, pad, count 4: 0x1080 then three zeros (as captured).
    let mut enc = vec![0x02, 0, 0, 4, 0, 0, 0x10, 0x80];
    enc.extend_from_slice(&[0; 12]);
    // SetPixelFormat: type 0, 3 pad, 16bpp depth 16 BE truecolor 5-6-5.
    let pf = vec![0, 0, 0, 0, 16, 16, 1, 1, 0, 31, 0, 63, 0, 31, 11, 5, 0, 0, 0, 0];
    vec![vec![0x07, 0, 0, 0x04], auth, port, enc, pf, update_request(false, 0, 0, w, h).to_vec()]
}

/// Key change message (type 4).
pub fn key_message(key_number: u8, down: bool) -> [u8; 4] {
    [4, 0, if down { 0x80 } else { 0 }, key_number]
}

/// Mouse buttons in a PointerEvent mask (vendor MouseHandler).
pub const BUTTON_LEFT: u8 = 1;
pub const BUTTON_MIDDLE: u8 = 2;
pub const BUTTON_RIGHT: u8 = 4;

/// Absolute PointerEvent (vendor RfbPointerEventMsgV01_22): type 5, u8
/// buttons, u16 x, u16 y (framebuffer pixels), u16 z (wheel notches, signed,
/// positive = scroll down). In the KVM's intelligent and standard mouse modes
/// it turns these into relative movement for the target. (The same message
/// with type 147 carries relative deltas, but the KX II 2.7 doesn't act on
/// it.)
pub fn pointer_event(x: u16, y: u16, wheel: i16, buttons: u8) -> [u8; 8] {
    let mut m = [5, buttons, 0, 0, 0, 0, 0, 0];
    m[2..4].copy_from_slice(&x.to_be_bytes());
    m[4..6].copy_from_slice(&y.to_be_bytes());
    m[6..8].copy_from_slice(&wheel.to_be_bytes());
    m
}

/// The KVM's mouse modes (vendor RCCore.MouseMode), named as in its UI.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum MouseMode {
    /// Absolute positions; needs a target that supports an absolute USB
    /// pointer.
    Absolute,
    /// "Intelligent": relative movement the KVM aligns with the target's
    /// cursor (vendor AUTOMATIC).
    Intelligent,
    /// "Standard": plain relative movement (vendor STANDARD).
    Standard,
}

impl MouseMode {
    pub const ALL: [MouseMode; 3] = [MouseMode::Absolute, MouseMode::Intelligent, MouseMode::Standard];

    /// The value in `current_mouse_mode` and the `support_mouse_*` names.
    pub fn wire(self) -> &'static str {
        match self {
            MouseMode::Absolute => "absolute",
            MouseMode::Intelligent => "auto",
            MouseMode::Standard => "direct",
        }
    }

    pub fn from_wire(s: &str) -> Option<Self> {
        Self::ALL.into_iter().find(|m| m.wire().eq_ignore_ascii_case(s))
    }

    pub fn name(self) -> &'static str {
        match self {
            MouseMode::Absolute => "absolute",
            MouseMode::Intelligent => "intelligent",
            MouseMode::Standard => "standard",
        }
    }

    pub fn from_name(s: &str) -> Option<Self> {
        Self::ALL.into_iter().find(|m| m.name().eq_ignore_ascii_case(s))
    }
}

/// SetConnectionParameter (vendor RfbSetConnectionParameterMsgV01_27):
/// type 155, u8 key len, u8 value len, key, value.
pub fn set_connection_parameter(key: &str, value: &str) -> Vec<u8> {
    let mut m = vec![155, key.len() as u8, value.len() as u8];
    m.extend_from_slice(key.as_bytes());
    m.extend_from_slice(value.as_bytes());
    m
}

/// Asks the KVM to switch mouse mode; it confirms with a ServerCommand.
pub fn set_mouse_mode(mode: MouseMode) -> Vec<u8> {
    set_connection_parameter("current_mouse_mode", mode.wire())
}

/// MouseSync (vendor RfbMouseSyncEventMsgV01_22): type 134, kind
/// (0 normal, 1 hard, 2 fast). Realigns the target's cursor in Intelligent
/// mode.
pub fn mouse_sync(kind: u8) -> [u8; 2] {
    [134, kind]
}

/// RFB-style FramebufferUpdateRequest (type 3).
pub fn update_request(incremental: bool, x: u16, y: u16, w: u16, h: u16) -> [u8; 10] {
    let mut m = [0u8; 10];
    m[0] = 3;
    m[1] = incremental as u8;
    m[2..4].copy_from_slice(&x.to_be_bytes());
    m[4..6].copy_from_slice(&y.to_be_bytes());
    m[6..8].copy_from_slice(&w.to_be_bytes());
    m[8..10].copy_from_slice(&h.to_be_bytes());
    m
}

/// Answer to the KVM's PingRequest (vendor RfbPingReplyMsgV01_22).
pub fn ping_reply(serial: u32) -> [u8; 8] {
    let mut m = [0x95, 0, 0, 0, 0, 0, 0, 0];
    m[4..].copy_from_slice(&serial.to_be_bytes());
    m
}

/// Ping (type 148); the KVM answers with a PingReply carrying the serial.
pub fn ping(serial: u32) -> [u8; 8] {
    let mut m = [0x94, 0, 0, 0, 0, 0, 0, 0];
    m[4..].copy_from_slice(&serial.to_be_bytes());
    m
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn mouse_messages() {
        assert_eq!(set_mouse_mode(MouseMode::Intelligent), b"\x9b\x12\x04current_mouse_modeauto");
        assert_eq!(mouse_sync(1), [134, 1]);
        assert_eq!(MouseMode::from_wire("DIRECT"), Some(MouseMode::Standard));
        assert_eq!(MouseMode::from_name("intelligent"), Some(MouseMode::Intelligent));

        let mut m = vec![132, 0, 0, 18, 0, 8];
        m.extend(b"current_mouse_modeabsolute");
        let (used, seen) = decode_messages(&m, &mut Framebuffer::new(8, 8)).unwrap();
        assert_eq!(used, m.len());
        assert_eq!(seen.server_commands, [("current_mouse_mode".to_string(), "absolute".to_string())]);
    }

    #[test]
    fn pointer_event_layout() {
        assert_eq!(pointer_event(0x123, 0x45, -1, BUTTON_LEFT | BUTTON_RIGHT), [5, 5, 1, 0x23, 0, 0x45, 0xff, 0xff]);
    }

    #[test]
    fn update_request_matches_capture() {
        assert_eq!(update_request(true, 0, 0, 1024, 768), [3, 1, 0, 0, 0, 0, 4, 0, 3, 0]);
    }

    #[test]
    fn spec_example_message() {
        let stream = hex("000000010000001c00400040001000100000108000000009817fbf8b81dec0ffdb0000009500000000000253");
        let mut fb = Framebuffer::new(1024, 768);
        let (n, seen) = decode_messages(&stream, &mut fb).unwrap();
        assert_eq!(n, stream.len());
        assert_eq!(seen, Decoded { updates: 1, pings: 1, ..Default::default() });
        assert_eq!(fb.pixels[64 * 1024 + 65].to_le_bytes()[..3], [255, 239, 255]);
    }

    #[test]
    fn partial_messages_wait_for_more() {
        let stream = hex("000000010000001c00400040001000100000108000000009817fbf8b81dec0ffdb000000");
        let mut fb = Framebuffer::new(1024, 768);
        let (n, _) = decode_messages(&stream[..20], &mut fb).unwrap();
        assert_eq!(n, 0);
    }

    const SPEC_UPDATE: &str = "000000010000001c00400040001000100000108000000009817fbf8b81dec0ffdb0000009500000000000253";

    #[test]
    fn parses_startup_messages() {
        // AuthSuccessful (8), then connection parameters: 1 entry hw_enc=yes
        // (the start of the captured 0x12 list), then an update and a ping.
        let mut stream = hex("2200000000000000");
        stream.extend(b"\x12\x01\x06\x03hw_encyes");
        stream.extend(hex(SPEC_UPDATE));
        let mut fb = Framebuffer::new(1024, 768);
        let (used, seen) = decode_messages(&stream, &mut fb).unwrap();
        assert_eq!(used, stream.len());
        assert_eq!(seen.updates, 1);
        assert_eq!(seen.ignored, vec![msg::AUTH_SUCCESSFUL, msg::CONNECTION_PARAMETERS]);
        assert_eq!(seen.skipped, 0);
    }

    #[test]
    fn collects_ping_requests_and_resizes() {
        // PingRequest serial 7, then ServerFBFormat as captured from a KX2-432
        // but announcing 1280x1024.
        let mut stream = hex("9400000000000007");
        stream.extend(hex("8000050004001010010100" /* type, u8, 1280, 1024, pf... */));
        stream.extend(hex("1f003f001f0b0500000000"));
        let mut fb = Framebuffer::new(1024, 768);
        let (used, seen) = decode_messages(&stream, &mut fb).unwrap();
        assert_eq!(used, stream.len());
        assert_eq!(seen.ping_requests, vec![7]);
        assert_eq!(seen.resized, Some((1280, 1024)));
        assert_eq!((fb.width, fb.height), (1280, 1024));
        assert_eq!(ping_reply(7), [0x95, 0, 0, 0, 0, 0, 0, 7]);
    }

    #[test]
    fn skips_unsupported_rects_without_failing() {
        // One update with a Raw (encoding 0) rect, 4 bytes of data.
        // Header: type 0, flags 0, 1 rect, size 20; rect 1x1 at (0,0), encoding 0, 4 bytes.
        let stream = hex(concat!("0000000100000014", "0000000000010001", "0000000000000004", "11223344"));
        let mut fb = Framebuffer::new(16, 16);
        let (used, seen) = decode_messages(&stream, &mut fb).unwrap();
        assert_eq!(used, stream.len());
        assert_eq!(seen.unsupported_rects, vec![0]);
        assert_eq!(seen.updates, 1);
    }

    #[test]
    fn parses_captured_setup_messages() {
        // From a live KX2-432 session (port ids shortened, username elided).
        let msgs: &[&[u8]] = &[
            b"\x04\x76\x00\x02\x00\x00\x00\x09\x00\x03\x00\x07P_8proxmox\x02\x02\x00\x0f\x00\x04\x00\x04P_14pi-c",
            b"\x07\x15\x00\x04user",
            b"\x05\xdf\xfc\x68\x00\x00\x00\x17",
            b"\x10\x01\x00\x00\x00\x1bNo video from target server",
            b"\x09\x76\x00\x05pc109",
            b"\x84\x00\x00\x05\x00\x02videono",
            b"\x80\x00\x04\x00\x03\x00\x10\x10\x01\x01\x00\x1f\x00\x3f\x00\x1f\x0b\x05\x00\x00\x00\x00",
            b"\xa7\x00",
            b"\xa8\x02\x19\x1c",
            b"\xaa\x00\x02\x07\x00\x03\x07\x00\x00Generic<b>\x05\x00\x00\x00\x00\x01Linux",
        ];
        let mut stream: Vec<u8> = msgs.concat();
        stream.extend(hex(SPEC_UPDATE));
        let mut fb = Framebuffer::new(800, 600);
        let (used, seen) = decode_messages(&stream, &mut fb).unwrap();
        assert_eq!(used, stream.len());
        assert_eq!(seen.skipped, 0);
        // All but the format change and the server command are ignored.
        assert_eq!(seen.ignored.len(), msgs.len() - 2);
        assert_eq!(seen.server_commands, [("video".to_string(), "no".to_string())]);
        assert_eq!(seen.resized, Some((1024, 768)));
        assert_eq!(seen.server_id, Some(23));
        assert_eq!(seen.vm_config.as_deref(), Some(&[0x19, 0x1c][..]));
        assert_eq!((seen.updates, seen.pings), (1, 1));
    }

    #[test]
    fn resyncs_past_unknown_types() {
        let mut stream = vec![0xa5, 1, 2, 3, 4, 5];
        let n = stream.len();
        stream.extend(hex(SPEC_UPDATE));
        let mut fb = Framebuffer::new(1024, 768);
        let (used, seen) = decode_messages(&stream, &mut fb).unwrap();
        assert_eq!(used, stream.len());
        assert_eq!((seen.updates, seen.pings, seen.skipped), (1, 1, n));
    }

    #[test]
    fn console_setup_matches_capture() {
        let tok = r#""s_123456789":"AAAAAAAAAAAAAAAAAAAAAA==""#;
        let a = console_auth(tok);
        assert_eq!(&a[..2], &[0x21, 0x29]);
        let m = console_setup(tok, "P_000000000001_14", 1280, 1024);
        let want = hex("0700000408000028");
        assert_eq!(&m[..8], &want[..]);
        assert_eq!(&m[8..48], tok.as_bytes());
        assert_eq!(&m[48..52], &[0x89, 0, 0, 0x11]);
        let tail = hex(concat!(
            "0200000400001080000000000000000000000000",
            "00000000", "10100101", "001f003f", "001f0b05", "00000000",
            "03000000000005000400",
        ));
        assert_eq!(&m[m.len() - tail.len()..], &tail[..]);
    }

    pub(crate) fn hex(s: &str) -> Vec<u8> {
        (0..s.len()).step_by(2).map(|i| u8::from_str_radix(&s[i..i + 2], 16).unwrap()).collect()
    }
}
