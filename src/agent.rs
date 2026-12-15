//! MCP tools for driving the target from an agent: screenshots, mouse and
//! keyboard. JSON-RPC in, JSON-RPC out; the screen and the input channel are
//! behind [`Host`], so this module does no I/O of its own (see `mcp_http`
//! for the HTTP server and the native host).

use anyhow::{bail, Context, Result};
use serde_json::{json, Value};
use winit::keyboard::KeyCode as K;

use crate::console::MouseInfo;
use crate::protocol::MouseMode;
use crate::{keymap, protocol};

/// What the tools need from the running client.
pub trait Host {
    /// Current framebuffer size.
    fn screen_size(&self) -> (u32, u32);
    /// PNG of the current screen, plus a one-line connection status.
    fn screenshot(&mut self) -> Result<(u32, u32, Vec<u8>, String)>;
    /// Queues one message for the console.
    fn send(&mut self, msg: Vec<u8>);
    fn sleep(&mut self, ms: u64);
    /// The KVM's current and supported mouse modes.
    fn mouse(&self) -> MouseInfo;
}

pub const SERVER_NAME: &str = "raritan-kvm-client";
const PROTOCOL_VERSIONS: [&str; 4] = ["2025-11-25", "2025-06-18", "2025-03-26", "2024-11-05"];

/// Gaps between input events, so the KVM's USB emulation sees distinct
/// presses rather than one burst.
const KEY_GAP_MS: u64 = 15;
const CLICK_GAP_MS: u64 = 40;
const MAX_DELAY_MS: u64 = 10_000;

/// Tool state across requests: what the agent is holding down.
#[derive(Default)]
pub struct Agent {
    held: Held,
}

#[derive(Default)]
struct Held {
    /// Key number and the name the agent used, in press order.
    keys: Vec<(u8, String)>,
    /// Mouse buttons held with mouse_down; every pointer event carries them.
    buttons: u8,
    /// Last pointer position sent.
    pos: Option<(u16, u16)>,
}

impl Held {
    fn pointer(&mut self, host: &mut dyn Host, x: u16, y: u16, wheel: i16, extra: u8) {
        host.send(protocol::pointer_event(x, y, wheel, self.buttons | extra).to_vec());
        self.pos = Some((x, y));
    }

    fn describe(&self) -> String {
        let mut parts: Vec<String> = self.keys.iter().map(|(_, n)| n.clone()).collect();
        for (b, n) in BUTTONS {
            if self.buttons & b != 0 {
                parts.push(format!("{n} button"));
            }
        }
        parts.join("+")
    }
}

const BUTTONS: [(u8, &str); 3] =
    [(protocol::BUTTON_LEFT, "left"), (protocol::BUTTON_MIDDLE, "middle"), (protocol::BUTTON_RIGHT, "right")];

impl Agent {
    /// Handles one JSON-RPC message; None for notifications (no reply).
    pub fn handle(&mut self, msg: &Value, host: &mut dyn Host) -> Option<Value> {
        handle(msg, host, &mut self.held)
    }
}

fn handle(msg: &Value, host: &mut dyn Host, held: &mut Held) -> Option<Value> {
    let id = msg.get("id").cloned();
    let method = msg.get("method").and_then(Value::as_str).unwrap_or("");
    let params = msg.get("params").cloned().unwrap_or(Value::Null);
    let id = match id {
        Some(Value::Null) | None => {
            // A notification (notifications/initialized, cancelled, ...) or
            // a response to something we never sent.
            return None;
        }
        Some(id) => id,
    };
    let result = match method {
        "initialize" => Ok(initialize(&params)),
        "ping" => Ok(json!({})),
        "tools/list" => Ok(json!({ "tools": tools() })),
        "tools/call" => return Some(ok(id, call(&params, host, held))),
        _ => Err((-32601, format!("method not found: {method}"))),
    };
    Some(match result {
        Ok(r) => ok(id, r),
        Err((code, message)) => json!({ "jsonrpc": "2.0", "id": id, "error": { "code": code, "message": message } }),
    })
}

/// The JSON-RPC error for a body that isn't JSON.
pub fn parse_error(why: &str) -> Value {
    json!({ "jsonrpc": "2.0", "id": null, "error": { "code": -32700, "message": format!("parse error: {why}") } })
}

fn ok(id: Value, result: Value) -> Value {
    json!({ "jsonrpc": "2.0", "id": id, "result": result })
}

fn initialize(params: &Value) -> Value {
    let asked = params.get("protocolVersion").and_then(Value::as_str).unwrap_or("");
    let version = PROTOCOL_VERSIONS.iter().find(|v| **v == asked).unwrap_or(&PROTOCOL_VERSIONS[1]);
    json!({
        "protocolVersion": version,
        "capabilities": { "tools": {} },
        "serverInfo": { "name": SERVER_NAME, "version": env!("CARGO_PKG_VERSION") },
        "instructions": "Controls a computer through a Raritan KX II KVM. Coordinates are \
            screen pixels of the target, as in the latest screenshot (top-left is 0,0). \
            Take a screenshot first; input is not echoed, so take another to see the result. \
            Keys and buttons held with key_down / mouse_down stay down until key_up / mouse_up or \
            release_all. Positions are exact only in absolute mouse mode (see mouse_mode). In \
            intelligent and standard mode the KVM turns them into relative movement, so the target's \
            cursor can drift: run mouse_sync in intelligent mode, and check where the cursor really is.",
    })
}

fn tools() -> Value {
    let xy = json!({
        "x": { "type": "integer", "minimum": 0, "description": "Screen x in pixels" },
        "y": { "type": "integer", "minimum": 0, "description": "Screen y in pixels" },
    });
    let with = |extra: Value| {
        let mut p = xy.as_object().unwrap().clone();
        p.extend(extra.as_object().unwrap().clone());
        Value::Object(p)
    };
    let button = json!({ "type": "string", "enum": ["left", "right", "middle"], "default": "left" });
    json!([
        {
            "name": "screenshot",
            "description": "Capture the target's screen as a PNG. Also reports the screen size and the connection status.",
            "inputSchema": { "type": "object", "properties": {
                "delay_ms": { "type": "integer", "minimum": 0, "maximum": MAX_DELAY_MS,
                    "description": "Wait this long first, for the screen to settle after input" },
            } },
        },
        {
            "name": "mouse_move",
            "description": "Move the pointer to a screen position.",
            "inputSchema": { "type": "object", "properties": xy, "required": ["x", "y"] },
        },
        {
            "name": "click",
            "description": "Move the pointer to a screen position and click.",
            "inputSchema": { "type": "object", "properties": with(json!({
                "button": button,
                "count": { "type": "integer", "minimum": 1, "maximum": 3, "default": 1, "description": "2 for a double click" },
            })), "required": ["x", "y"] },
        },
        {
            "name": "drag",
            "description": "Press a button at one position, move to another and release.",
            "inputSchema": { "type": "object", "properties": {
                "from_x": { "type": "integer", "minimum": 0 }, "from_y": { "type": "integer", "minimum": 0 },
                "to_x": { "type": "integer", "minimum": 0 }, "to_y": { "type": "integer", "minimum": 0 },
                "button": button,
            }, "required": ["from_x", "from_y", "to_x", "to_y"] },
        },
        {
            "name": "scroll",
            "description": "Turn the mouse wheel at a screen position.",
            "inputSchema": { "type": "object", "properties": with(json!({
                "amount": { "type": "integer", "minimum": -50, "maximum": 50,
                    "description": "Wheel notches; positive scrolls down, negative up" },
            })), "required": ["x", "y", "amount"] },
        },
        {
            "name": "type_text",
            "description": "Type text as US-layout key presses. Newline presses Enter, tab presses Tab.",
            "inputSchema": { "type": "object", "properties": {
                "text": { "type": "string" },
            }, "required": ["text"] },
        },
        {
            "name": "press_keys",
            "description": "Press key combinations, in order. Space-separated chords, keys in a chord joined by '+': \
                e.g. \"ctrl+alt+delete\", \"ctrl+c\", \"alt+f4 enter\". Names: a-z, 0-9, f1-f16, enter, esc, tab, \
                space, backspace, delete, insert, home, end, pageup, pagedown, up, down, left, right, ctrl, shift, \
                alt, meta (Windows/Cmd key), capslock, numlock, scrolllock, menu, and punctuation characters.",
            "inputSchema": { "type": "object", "properties": {
                "keys": { "type": "string" },
            }, "required": ["keys"] },
        },
        {
            "name": "key_down",
            "description": "Press and hold keys until key_up or release_keys, e.g. \"shift\" before a click to \
                shift-click, or \"ctrl+alt\". Same key names as press_keys; '+' joins several.",
            "inputSchema": { "type": "object", "properties": {
                "keys": { "type": "string" },
            }, "required": ["keys"] },
        },
        {
            "name": "key_up",
            "description": "Release keys held with key_down, e.g. \"shift\" or \"ctrl+alt\".",
            "inputSchema": { "type": "object", "properties": {
                "keys": { "type": "string" },
            }, "required": ["keys"] },
        },
        {
            "name": "mouse_down",
            "description": "Press and hold a mouse button until mouse_up or release_all. Moves first if x and y \
                are given. While held, mouse_move drags.",
            "inputSchema": { "type": "object", "properties": with(json!({ "button": button })) },
        },
        {
            "name": "mouse_up",
            "description": "Release a mouse button held with mouse_down, after moving to x, y if given.",
            "inputSchema": { "type": "object", "properties": with(json!({ "button": button })) },
        },
        {
            "name": "mouse_mode",
            "description": "Report the KVM's mouse mode for this port and the modes it supports, or switch to \
                another: absolute (exact positions; needs a target with absolute USB pointer support), \
                intelligent (the KVM aligns relative movement with the target's cursor; run mouse_sync \
                after switching) or standard (plain relative movement).",
            "inputSchema": { "type": "object", "properties": {
                "mode": { "type": "string", "enum": ["absolute", "intelligent", "standard"],
                    "description": "Leave out to only report" },
            } },
        },
        {
            "name": "mouse_sync",
            "description": "Ask the KVM to realign the target's cursor with ours (intelligent mode).",
            "inputSchema": { "type": "object", "properties": {
                "kind": { "type": "string", "enum": ["normal", "hard", "fast"], "default": "normal" },
            } },
        },
        {
            "name": "release_all",
            "description": "Release every key and mouse button held with key_down or mouse_down.",
            "inputSchema": { "type": "object", "properties": {} },
        },
    ])
}

/// Runs a tool. Failures are reported as tool errors (isError), which the
/// model sees, rather than as JSON-RPC errors.
fn call(params: &Value, host: &mut dyn Host, held: &mut Held) -> Value {
    let name = params.get("name").and_then(Value::as_str).unwrap_or("");
    let args = params.get("arguments").cloned().unwrap_or(json!({}));
    match run_tool(name, &args, host, held) {
        Ok(content) => json!({ "content": content, "isError": false }),
        Err(e) => json!({ "content": [{ "type": "text", "text": format!("{e:#}") }], "isError": true }),
    }
}

fn text(s: impl Into<String>) -> Result<Value> {
    Ok(json!([{ "type": "text", "text": s.into() }]))
}

fn run_tool(name: &str, a: &Value, host: &mut dyn Host, held: &mut Held) -> Result<Value> {
    match name {
        "screenshot" => {
            let delay = opt_u64(a, "delay_ms")?.unwrap_or(0).min(MAX_DELAY_MS);
            if delay > 0 {
                host.sleep(delay);
            }
            let (w, h, png, status) = host.screenshot()?;
            let d = held.describe();
            let keys = if d.is_empty() { String::new() } else { format!("; holding {d}") };
            let mouse = host.mouse().current.map_or(String::new(), |m| format!("; mouse {}", m.name()));
            Ok(json!([
                { "type": "image", "data": base64(&png), "mimeType": "image/png" },
                { "type": "text", "text": format!("screen {w}x{h}; {status}{mouse}{keys}") },
            ]))
        }
        "mouse_move" => {
            let (x, y) = point(a, "x", "y", host)?;
            held.pointer(host, x, y, 0, 0);
            text(format!("moved to {x},{y}"))
        }
        "click" => {
            let (x, y) = point(a, "x", "y", host)?;
            let b = button(a)?;
            let count = opt_u64(a, "count")?.unwrap_or(1).clamp(1, 3);
            held.pointer(host, x, y, 0, 0);
            for _ in 0..count {
                host.sleep(CLICK_GAP_MS);
                held.pointer(host, x, y, 0, b);
                host.sleep(CLICK_GAP_MS);
                held.pointer(host, x, y, 0, 0);
            }
            text(format!("clicked {} at {x},{y}{}", arg_str(a, "button").unwrap_or("left"), times(count)))
        }
        "drag" => {
            let (x1, y1) = point(a, "from_x", "from_y", host)?;
            let (x2, y2) = point(a, "to_x", "to_y", host)?;
            let b = button(a)?;
            held.pointer(host, x1, y1, 0, 0);
            host.sleep(CLICK_GAP_MS);
            held.pointer(host, x1, y1, 0, b);
            // Move in steps so the target sees a drag, not a jump.
            const STEPS: i32 = 10;
            for i in 1..=STEPS {
                let lerp = |a: u16, b: u16| (a as i32 + (b as i32 - a as i32) * i / STEPS) as u16;
                host.sleep(KEY_GAP_MS);
                held.pointer(host, lerp(x1, x2), lerp(y1, y2), 0, b);
            }
            host.sleep(CLICK_GAP_MS);
            held.pointer(host, x2, y2, 0, 0);
            text(format!("dragged from {x1},{y1} to {x2},{y2}"))
        }
        "scroll" => {
            let (x, y) = point(a, "x", "y", host)?;
            let amount = a.get("amount").and_then(Value::as_i64).context("amount must be an integer")?.clamp(-50, 50);
            held.pointer(host, x, y, 0, 0);
            for _ in 0..amount.unsigned_abs() {
                host.sleep(KEY_GAP_MS);
                held.pointer(host, x, y, amount.signum() as i16, 0);
            }
            text(format!("scrolled {amount} at {x},{y}"))
        }
        "type_text" => {
            let t = arg_str(a, "text").context("text must be a string")?;
            let strokes = t.chars().map(|c| char_key(c).with_context(|| format!("can't type {c:?}"))).collect::<Result<Vec<_>>>()?;
            for (key, shift) in strokes {
                let chord: &[u8] = if shift { &[SHIFT, key] } else { &[key] };
                press_chord(chord, host);
            }
            text(format!("typed {} characters", t.chars().count()))
        }
        "press_keys" => {
            let spec = arg_str(a, "keys").context("keys must be a string")?;
            let chords = parse_keys(spec)?;
            for chord in &chords {
                press_chord(chord, host);
            }
            text(format!("pressed {spec}"))
        }
        "key_down" => {
            let names = chord_names(a)?;
            let mut pressed = Vec::new();
            for name in names {
                let k = key_name(name)?;
                if !held.keys.iter().any(|(h, _)| *h == k) && !pressed.iter().any(|(p, _)| *p == k) {
                    pressed.push((k, name.to_string()));
                }
            }
            for (k, name) in pressed {
                host.send(protocol::key_message(k, true).to_vec());
                host.sleep(KEY_GAP_MS);
                held.keys.push((k, name));
            }
            text(format!("holding {}", held.describe()))
        }
        "key_up" => {
            let names = chord_names(a)?;
            let keys = names.iter().map(|n| key_name(n)).collect::<Result<Vec<u8>>>()?;
            for (k, name) in keys.iter().zip(&names) {
                if !held.keys.iter().any(|(h, _)| h == k) {
                    bail!("{name} isn't held");
                }
            }
            for k in keys.iter().rev() {
                host.send(protocol::key_message(*k, false).to_vec());
                host.sleep(KEY_GAP_MS);
                held.keys.retain(|(h, _)| h != k);
            }
            Ok(holding(held))
        }
        "mouse_down" | "mouse_up" => {
            let down = name == "mouse_down";
            let b = button(a)?;
            let (x, y) = if a.get("x").is_some() || a.get("y").is_some() {
                point(a, "x", "y", host)?
            } else {
                held.pos.context("give x and y: the pointer hasn't been placed yet")?
            };
            let bname = arg_str(a, "button").unwrap_or("left");
            if down && held.buttons & b != 0 {
                bail!("the {bname} button is already held");
            }
            if !down && held.buttons & b == 0 {
                bail!("the {bname} button isn't held");
            }
            if held.pos != Some((x, y)) {
                held.pointer(host, x, y, 0, 0);
                host.sleep(CLICK_GAP_MS);
            }
            if down {
                held.buttons |= b;
            } else {
                held.buttons &= !b;
            }
            held.pointer(host, x, y, 0, 0);
            Ok(holding(held))
        }
        "mouse_mode" => {
            let info = host.mouse();
            let Some(want) = arg_str(a, "mode") else { return text(describe_mouse(&info)) };
            let mode = MouseMode::from_name(want).with_context(|| format!("unknown mouse mode {want:?}"))?;
            if !info.supported.is_empty() && !info.supported.contains(&mode) {
                bail!("the KVM doesn't offer {want} mode here; {}", describe_mouse(&info));
            }
            if info.current == Some(mode) {
                return text(describe_mouse(&info));
            }
            host.send(protocol::set_mouse_mode(mode));
            // The KVM confirms with a ServerCommand.
            for _ in 0..30 {
                host.sleep(100);
                let now = host.mouse();
                if now.current == Some(mode) {
                    return text(describe_mouse(&now));
                }
            }
            bail!("the KVM didn't confirm the switch to {want} mode; {}", describe_mouse(&host.mouse()))
        }
        "mouse_sync" => {
            let kind = match arg_str(a, "kind").unwrap_or("normal") {
                "normal" => 0,
                "hard" => 1,
                "fast" => 2,
                k => bail!("unknown sync kind {k:?}"),
            };
            host.send(protocol::mouse_sync(kind).to_vec());
            text("asked the KVM to sync the mouse")
        }
        "release_all" => {
            let (keys, buttons) = (held.keys.len(), held.buttons.count_ones());
            for (k, _) in std::mem::take(&mut held.keys).into_iter().rev() {
                host.send(protocol::key_message(k, false).to_vec());
                host.sleep(KEY_GAP_MS);
            }
            if held.buttons != 0 {
                held.buttons = 0;
                let (x, y) = held.pos.unwrap_or((0, 0));
                held.pointer(host, x, y, 0, 0);
            }
            text(format!("released {keys} keys and {buttons} mouse buttons"))
        }
        _ => bail!("unknown tool {name:?}"),
    }
}

/// The keys of one chord ("ctrl+alt"), for key_down / key_up.
fn chord_names(a: &Value) -> Result<Vec<&str>> {
    let spec = arg_str(a, "keys").context("keys must be a string")?.trim();
    if spec.is_empty() || spec.contains(char::is_whitespace) {
        bail!("give one chord, like \"shift\" or \"ctrl+alt\"");
    }
    Ok(match spec.strip_suffix("++") {
        Some(p) => p.split('+').chain(["+"]).collect(),
        None => spec.split('+').collect(),
    })
}

fn describe_mouse(m: &MouseInfo) -> String {
    let cur = m.current.map_or("not reported yet", |c| c.name());
    let sup: Vec<&str> = m.supported.iter().map(|m| m.name()).collect();
    let sup = if sup.is_empty() { "not reported yet".to_string() } else { sup.join(", ") };
    format!("mouse mode: {cur}; supported: {sup}")
}

fn holding(held: &Held) -> Value {
    let d = held.describe();
    json!([{ "type": "text", "text": if d.is_empty() { "nothing held".to_string() } else { format!("holding {d}") } }])
}

fn times(n: u64) -> String {
    if n == 1 { String::new() } else { format!(" {n} times") }
}

fn arg_str<'a>(a: &'a Value, k: &str) -> Option<&'a str> {
    a.get(k).and_then(Value::as_str)
}

fn opt_u64(a: &Value, k: &str) -> Result<Option<u64>> {
    match a.get(k) {
        None | Some(Value::Null) => Ok(None),
        Some(v) => Ok(Some(v.as_u64().with_context(|| format!("{k} must be a non-negative integer"))?)),
    }
}

/// A position, checked against the current screen.
fn point(a: &Value, kx: &str, ky: &str, host: &dyn Host) -> Result<(u16, u16)> {
    let x = a.get(kx).and_then(Value::as_u64).with_context(|| format!("{kx} must be a non-negative integer"))?;
    let y = a.get(ky).and_then(Value::as_u64).with_context(|| format!("{ky} must be a non-negative integer"))?;
    let (w, h) = host.screen_size();
    if x >= w as u64 || y >= h as u64 {
        bail!("{x},{y} is outside the {w}x{h} screen");
    }
    Ok((x as u16, y as u16))
}

fn button(a: &Value) -> Result<u8> {
    Ok(match arg_str(a, "button").unwrap_or("left") {
        "left" => protocol::BUTTON_LEFT,
        "right" => protocol::BUTTON_RIGHT,
        "middle" => protocol::BUTTON_MIDDLE,
        b => bail!("unknown button {b:?}"),
    })
}

fn kn(k: K) -> u8 {
    keymap::key_number(k).expect("mapped key")
}

const SHIFT: u8 = 41;

/// Presses the keys of a chord in order, then releases them in reverse.
fn press_chord(chord: &[u8], host: &mut dyn Host) {
    for &k in chord {
        host.send(protocol::key_message(k, true).to_vec());
        host.sleep(KEY_GAP_MS);
    }
    for &k in chord.iter().rev() {
        host.send(protocol::key_message(k, false).to_vec());
        host.sleep(KEY_GAP_MS);
    }
}

/// A character on a US keyboard: key number and whether Shift is needed.
fn char_key(c: char) -> Option<(u8, bool)> {
    const DIGITS: [K; 10] =
        [K::Digit0, K::Digit1, K::Digit2, K::Digit3, K::Digit4, K::Digit5, K::Digit6, K::Digit7, K::Digit8, K::Digit9];
    const LETTERS: [K; 26] = [
        K::KeyA, K::KeyB, K::KeyC, K::KeyD, K::KeyE, K::KeyF, K::KeyG, K::KeyH, K::KeyI, K::KeyJ, K::KeyK, K::KeyL,
        K::KeyM, K::KeyN, K::KeyO, K::KeyP, K::KeyQ, K::KeyR, K::KeyS, K::KeyT, K::KeyU, K::KeyV, K::KeyW, K::KeyX,
        K::KeyY, K::KeyZ,
    ];
    let (k, shift) = match c {
        'a'..='z' => (LETTERS[c as usize - 'a' as usize], false),
        'A'..='Z' => (LETTERS[c as usize - 'A' as usize], true),
        '0'..='9' => (DIGITS[c as usize - '0' as usize], false),
        ')' => (K::Digit0, true),
        '!' => (K::Digit1, true),
        '@' => (K::Digit2, true),
        '#' => (K::Digit3, true),
        '$' => (K::Digit4, true),
        '%' => (K::Digit5, true),
        '^' => (K::Digit6, true),
        '&' => (K::Digit7, true),
        '*' => (K::Digit8, true),
        '(' => (K::Digit9, true),
        ' ' => (K::Space, false),
        '\n' => (K::Enter, false),
        '\t' => (K::Tab, false),
        '`' => (K::Backquote, false),
        '~' => (K::Backquote, true),
        '-' => (K::Minus, false),
        '_' => (K::Minus, true),
        '=' => (K::Equal, false),
        '+' => (K::Equal, true),
        '[' => (K::BracketLeft, false),
        '{' => (K::BracketLeft, true),
        ']' => (K::BracketRight, false),
        '}' => (K::BracketRight, true),
        '\\' => (K::Backslash, false),
        '|' => (K::Backslash, true),
        ';' => (K::Semicolon, false),
        ':' => (K::Semicolon, true),
        '\'' => (K::Quote, false),
        '"' => (K::Quote, true),
        ',' => (K::Comma, false),
        '<' => (K::Comma, true),
        '.' => (K::Period, false),
        '>' => (K::Period, true),
        '/' => (K::Slash, false),
        '?' => (K::Slash, true),
        _ => return None,
    };
    Some((kn(k), shift))
}

/// "ctrl+alt+delete enter" -> [[ctrl, alt, delete], [enter]].
fn parse_keys(spec: &str) -> Result<Vec<Vec<u8>>> {
    let chords: Vec<Vec<u8>> = spec
        .split_whitespace()
        .map(|chord| {
            // "ctrl++" is ctrl and plus.
            let parts: Vec<&str> = if let Some(p) = chord.strip_suffix("++") {
                p.split('+').chain(["+"]).collect()
            } else {
                chord.split('+').collect()
            };
            parts.into_iter().map(key_name).collect::<Result<Vec<u8>>>()
        })
        .collect::<Result<_>>()?;
    if chords.is_empty() {
        bail!("no keys given");
    }
    Ok(chords)
}

fn key_name(name: &str) -> Result<u8> {
    let lower = name.to_ascii_lowercase();
    let k = match lower.as_str() {
        "ctrl" | "control" | "lctrl" => K::ControlLeft,
        "rctrl" => K::ControlRight,
        "shift" | "lshift" => K::ShiftLeft,
        "rshift" => K::ShiftRight,
        "alt" | "option" | "lalt" => K::AltLeft,
        "ralt" | "altgr" => K::AltRight,
        "meta" | "super" | "win" | "windows" | "cmd" | "command" => K::SuperLeft,
        "enter" | "return" => K::Enter,
        "esc" | "escape" => K::Escape,
        "tab" => K::Tab,
        "space" => K::Space,
        "backspace" => K::Backspace,
        "delete" | "del" => K::Delete,
        "insert" | "ins" => K::Insert,
        "home" => K::Home,
        "end" => K::End,
        "pageup" | "pgup" => K::PageUp,
        "pagedown" | "pgdn" => K::PageDown,
        "up" => K::ArrowUp,
        "down" => K::ArrowDown,
        "left" => K::ArrowLeft,
        "right" => K::ArrowRight,
        "capslock" => K::CapsLock,
        "numlock" => K::NumLock,
        "scrolllock" => K::ScrollLock,
        "menu" | "contextmenu" => K::ContextMenu,
        "plus" => K::Equal,
        "minus" => K::Minus,
        f if f.starts_with('f') && f.len() > 1 && f[1..].bytes().all(|b| b.is_ascii_digit()) => {
            const F: [K; 16] = [
                K::F1, K::F2, K::F3, K::F4, K::F5, K::F6, K::F7, K::F8, K::F9, K::F10, K::F11, K::F12, K::F13, K::F14,
                K::F15, K::F16,
            ];
            let n: usize = f[1..].parse()?;
            *F.get(n.wrapping_sub(1)).with_context(|| format!("no key {name:?}"))?
        }
        _ => {
            // A single character: its key, without the shift it may need
            // (so "ctrl+A" is ctrl+a; add shift explicitly).
            let mut cs = lower.chars();
            match (cs.next(), cs.next()) {
                (Some(c), None) => return char_key(c).map(|(k, _)| k).with_context(|| format!("no key {name:?}")),
                _ => bail!("no key {name:?}"),
            }
        }
    };
    keymap::key_number(k).with_context(|| format!("key {name:?} isn't supported by the KVM"))
}

pub fn base64(data: &[u8]) -> String {
    const A: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    let mut out = String::with_capacity(data.len().div_ceil(3) * 4);
    for c in data.chunks(3) {
        let n = (c[0] as u32) << 16 | (*c.get(1).unwrap_or(&0) as u32) << 8 | *c.get(2).unwrap_or(&0) as u32;
        for i in 0..4 {
            if i <= c.len() {
                out.push(A[(n >> (18 - 6 * i) & 63) as usize] as char);
            } else {
                out.push('=');
            }
        }
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[derive(Default)]
    struct Fake {
        sent: Vec<Vec<u8>>,
        slept: u64,
        held: Held,
        mouse: MouseInfo,
        accept_mode: bool,
    }
    impl Host for Fake {
        fn screen_size(&self) -> (u32, u32) {
            (1024, 768)
        }
        fn screenshot(&mut self) -> Result<(u32, u32, Vec<u8>, String)> {
            Ok((1024, 768, b"PNG".to_vec(), "connected to pi-c".into()))
        }
        fn send(&mut self, msg: Vec<u8>) {
            self.sent.push(msg);
        }
        fn sleep(&mut self, ms: u64) {
            self.slept += ms;
            // The KVM confirms a mode switch shortly after it's asked.
            if let Some(m) = self.sent.last().filter(|m| m[0] == 155) {
                let wire = std::str::from_utf8(&m[3 + m[1] as usize..]).unwrap();
                if self.accept_mode {
                    self.mouse.current = MouseMode::from_wire(wire);
                }
            }
        }
        fn mouse(&self) -> MouseInfo {
            self.mouse.clone()
        }
    }

    fn rpc(host: &mut Fake, method: &str, params: Value) -> Value {
        let mut held = std::mem::take(&mut host.held);
        let r = handle(&json!({ "jsonrpc": "2.0", "id": 1, "method": method, "params": params }), host, &mut held);
        host.held = held;
        r.unwrap()
    }

    fn tool(host: &mut Fake, name: &str, args: Value) -> Value {
        rpc(host, "tools/call", json!({ "name": name, "arguments": args }))["result"].clone()
    }

    #[test]
    fn initialize_and_list() {
        let mut h = Fake::default();
        let r = rpc(&mut h, "initialize", json!({ "protocolVersion": "2025-06-18", "capabilities": {} }));
        assert_eq!(r["result"]["protocolVersion"], "2025-06-18");
        assert!(r["result"]["capabilities"]["tools"].is_object());
        let r = rpc(&mut h, "initialize", json!({ "protocolVersion": "1999-01-01" }));
        assert_eq!(r["result"]["protocolVersion"], PROTOCOL_VERSIONS[1]);
        assert!(Agent::default().handle(&json!({ "jsonrpc": "2.0", "method": "notifications/initialized" }), &mut h).is_none());
        let names: Vec<String> = rpc(&mut h, "tools/list", json!({}))["result"]["tools"]
            .as_array()
            .unwrap()
            .iter()
            .map(|t| t["name"].as_str().unwrap().to_string())
            .collect();
        assert_eq!(
            names,
            [
                "screenshot", "mouse_move", "click", "drag", "scroll", "type_text", "press_keys", "key_down", "key_up",
                "mouse_down", "mouse_up", "mouse_mode", "mouse_sync", "release_all"
            ]
        );
        assert_eq!(rpc(&mut h, "nope", json!({}))["error"]["code"], -32601);
    }

    #[test]
    fn screenshot_is_a_png_image() {
        let mut h = Fake::default();
        let r = tool(&mut h, "screenshot", json!({ "delay_ms": 250 }));
        assert_eq!(r["content"][0]["type"], "image");
        assert_eq!(r["content"][0]["data"], base64(b"PNG"));
        assert_eq!(r["content"][1]["text"], "screen 1024x768; connected to pi-c");
        assert_eq!(h.slept, 250);
    }

    #[test]
    fn click_moves_then_presses_and_releases() {
        let mut h = Fake::default();
        let r = tool(&mut h, "click", json!({ "x": 100, "y": 200, "button": "right" }));
        assert_eq!(r["isError"], false);
        let p = |b| protocol::pointer_event(100, 200, 0, b).to_vec();
        assert_eq!(h.sent, [p(0), p(protocol::BUTTON_RIGHT), p(0)]);
    }

    #[test]
    fn off_screen_is_a_tool_error() {
        let mut h = Fake::default();
        let r = tool(&mut h, "click", json!({ "x": 1024, "y": 0 }));
        assert_eq!(r["isError"], true);
        assert!(r["content"][0]["text"].as_str().unwrap().contains("outside the 1024x768 screen"));
        assert!(h.sent.is_empty());
    }

    #[test]
    fn typing_uses_shift_for_capitals_and_symbols() {
        let mut h = Fake::default();
        tool(&mut h, "type_text", json!({ "text": "aB!\n" }));
        let (d, u) = (|k| protocol::key_message(k, true).to_vec(), |k| protocol::key_message(k, false).to_vec());
        let (a, b, one, enter) = (kn(K::KeyA), kn(K::KeyB), kn(K::Digit1), kn(K::Enter));
        assert_eq!(
            h.sent,
            [d(a), u(a), d(SHIFT), d(b), u(b), u(SHIFT), d(SHIFT), d(one), u(one), u(SHIFT), d(enter), u(enter)]
        );
        // Nothing is sent if any character can't be typed.
        let mut h = Fake::default();
        let r = tool(&mut h, "type_text", json!({ "text": "ok é" }));
        assert_eq!(r["isError"], true);
        assert!(h.sent.is_empty());
    }

    #[test]
    fn key_chords() {
        let ctrl = kn(K::ControlLeft);
        assert_eq!(parse_keys("ctrl+alt+delete").unwrap(), [vec![ctrl, kn(K::AltLeft), kn(K::Delete)]]);
        assert_eq!(parse_keys("ctrl+C  F4 enter").unwrap(), [vec![ctrl, kn(K::KeyC)], vec![kn(K::F4)], vec![kn(K::Enter)]]);
        assert_eq!(parse_keys("ctrl++").unwrap(), [vec![ctrl, kn(K::Equal)]]);
        assert_eq!(parse_keys("meta+/").unwrap(), [vec![105, kn(K::Slash)]]);
        assert!(parse_keys("ctrl+bogus").is_err());
        assert!(parse_keys("f17").is_err());
        assert!(parse_keys("  ").is_err());
    }

    #[test]
    fn held_keys_and_buttons() {
        let mut h = Fake::default();
        let (d, u) = (|k| protocol::key_message(k, true).to_vec(), |k| protocol::key_message(k, false).to_vec());
        let p = |x, y, b| protocol::pointer_event(x, y, 0, b).to_vec();
        let (ctrl, shift) = (kn(K::ControlLeft), kn(K::ShiftLeft));
        const L: u8 = protocol::BUTTON_LEFT;

        // Holding a key; pressing it again is a no-op.
        assert_eq!(tool(&mut h, "key_down", json!({ "keys": "shift" }))["content"][0]["text"], "holding shift");
        tool(&mut h, "key_down", json!({ "keys": "ctrl+shift" }));
        assert_eq!(h.sent, [d(shift), d(ctrl)]);

        // A button can't go down before the pointer has a position.
        assert_eq!(tool(&mut h, "mouse_down", json!({}))["isError"], true);
        h.sent.clear();
        tool(&mut h, "mouse_down", json!({ "x": 10, "y": 20 }));
        tool(&mut h, "mouse_move", json!({ "x": 30, "y": 40 })); // a drag
        assert_eq!(h.sent, [p(10, 20, 0), p(10, 20, L), p(30, 40, L)]);
        let shot = tool(&mut h, "screenshot", json!({}));
        assert_eq!(shot["content"][1]["text"], "screen 1024x768; connected to pi-c; holding shift+ctrl+left button");

        h.sent.clear();
        tool(&mut h, "mouse_up", json!({}));
        assert_eq!(h.sent, [p(30, 40, 0)]);
        assert_eq!(tool(&mut h, "mouse_up", json!({}))["isError"], true);
        assert_eq!(tool(&mut h, "key_up", json!({ "keys": "alt" }))["isError"], true);

        h.sent.clear();
        tool(&mut h, "key_up", json!({ "keys": "ctrl" }));
        tool(&mut h, "mouse_down", json!({ "button": "right" }));
        let r = tool(&mut h, "release_all", json!({}));
        assert_eq!(r["content"][0]["text"], "released 1 keys and 1 mouse buttons");
        let rb = protocol::BUTTON_RIGHT;
        assert_eq!(h.sent, [u(ctrl), p(30, 40, rb), u(shift), p(30, 40, 0)]);
        assert_eq!(tool(&mut h, "release_all", json!({}))["content"][0]["text"], "released 0 keys and 0 mouse buttons");
    }

    #[test]
    fn mouse_modes() {
        let mut h = Fake {
            mouse: MouseInfo { current: Some(MouseMode::Absolute), supported: MouseMode::ALL.to_vec() },
            accept_mode: true,
            ..Default::default()
        };
        let text = |r: Value| r["content"][0]["text"].as_str().unwrap().to_string();
        assert_eq!(
            text(tool(&mut h, "mouse_mode", json!({}))),
            "mouse mode: absolute; supported: absolute, intelligent, standard"
        );
        assert!(h.sent.is_empty());
        let r = tool(&mut h, "mouse_mode", json!({ "mode": "standard" }));
        assert_eq!(text(r), "mouse mode: standard; supported: absolute, intelligent, standard");
        assert_eq!(h.sent, [protocol::set_mouse_mode(MouseMode::Standard)]);
        let shot = tool(&mut h, "screenshot", json!({}));
        assert_eq!(shot["content"][1]["text"], "screen 1024x768; connected to pi-c; mouse standard");

        // Unsupported, or never confirmed.
        h.mouse.supported = vec![MouseMode::Absolute, MouseMode::Standard];
        assert_eq!(tool(&mut h, "mouse_mode", json!({ "mode": "intelligent" }))["isError"], true);
        h.accept_mode = false;
        let r = tool(&mut h, "mouse_mode", json!({ "mode": "absolute" }));
        assert_eq!(r["isError"], true);
        assert!(text(r).contains("didn't confirm"));

        h.sent.clear();
        tool(&mut h, "mouse_sync", json!({ "kind": "hard" }));
        assert_eq!(h.sent, [vec![134, 1]]);
    }

    #[test]
    fn base64_matches_rfc4648() {
        for (i, o) in [("", ""), ("f", "Zg=="), ("fo", "Zm8="), ("foo", "Zm9v"), ("foobar", "Zm9vYmFy")] {
            assert_eq!(base64(i.as_bytes()), o);
        }
    }
}
