//! Checks the LRLE decoder against the captured vectors from
//! raritan-kxii-protocol/tests/vectors.json.

use raritan_kvm_client::protocol::{decode_messages, Framebuffer};

fn hex(s: &str) -> Vec<u8> {
    (0..s.len()).step_by(2).map(|i| u8::from_str_radix(&s[i..i + 2], 16).unwrap()).collect()
}

#[test]
fn captured_vectors() {
    let json: serde_json::Value =
        serde_json::from_str(include_str!("data/vectors.json")).unwrap();
    let vectors = json["vectors"].as_array().unwrap();
    assert!(!vectors.is_empty());
    for v in vectors {
        let name = v["name"].as_str().unwrap();
        let stream = hex(v["stream"].as_str().unwrap());
        let r: Vec<u32> = v["region"].as_array().unwrap().iter().map(|n| n.as_u64().unwrap() as u32).collect();
        let want = hex(v["rgb"].as_str().unwrap());

        let mut fb = Framebuffer::new(1024, 768);
        let (n, _) = decode_messages(&stream, &mut fb).unwrap_or_else(|e| panic!("{name}: {e}"));
        assert_eq!(n, stream.len(), "{name}: stream not fully consumed");

        let mut got = Vec::with_capacity(want.len());
        for y in r[1]..r[1] + r[3] {
            for x in r[0]..r[0] + r[2] {
                got.extend_from_slice(&fb.pixels[(y * fb.width + x) as usize].to_le_bytes()[..3]);
            }
        }
        assert!(got == want, "{name}: pixels differ");
    }
}
