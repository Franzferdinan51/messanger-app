//! Deterministic cute avatars — spec/AGENT-MESH.md section 3.
//!
//! The avatar is a pure function of SHA-256(ik): same identity key yields a
//! byte-identical 256x256 SVG everywhere, with no RNG and no server storage.
//! Custom avatars are hash-pinned (custom_sha256) and verified on receipt.

use sha2::{Digest, Sha256};

pub const ACCESSORIES: [&str; 8] = ["cap", "bow", "glasses", "headphones", "halo", "antenna", "scarf", "crown"];
pub const FACES: [&str; 6] = ["happy", "calm", "wink", "starry", "smug", "sleepy"];
pub const BACKGROUNDS: [&str; 4] = ["solid", "gradient", "dots", "rays"];

/// The deterministic parameter slice picked from SHA-256(ik).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AvatarParams {
    pub hue: u16,
    pub accessory: u8,
    pub face: u8,
    pub blush: bool,
    pub bg: u8,
    pub micro: u32,
}

pub fn seed(ik: &[u8; 32]) -> [u8; 32] {
    let mut h = Sha256::new();
    h.update(ik);
    h.finalize().into()
}

pub fn params(ik: &[u8; 32]) -> AvatarParams {
    let s = seed(ik);
    AvatarParams {
        hue: u16::from_be_bytes([s[0], s[1]]) % 360,
        accessory: s[2] % 8,
        face: s[3] % 6,
        blush: s[4] % 2 == 0,
        bg: s[5] % 4,
        micro: u32::from_be_bytes([s[6], s[7], s[8], s[9]]),
    }
}

fn hsl(h: u16, sat: u16, l: u16) -> String {
    format!("hsl({},{},{}%)", h % 360, sat.min(100), l.min(100))
}

/// Render the deterministic avatar SVG for an identity key.
pub fn generate_svg(ik: &[u8; 32]) -> String {
    let p = params(ik);
    let h = p.hue;
    let accent = (h + 180) % 360;
    let beak_h = (28 + (p.micro % 16) as u16) % 360;
    let pupil_r = 6 + (p.micro % 3) as u16;
    let mut s = String::with_capacity(4096);
    s.push_str("<svg xmlns=\"http://www.w3.org/2000/svg\" viewBox=\"0 0 256 256\" width=\"256\" height=\"256\">\n");

    // Background.
    match p.bg {
        1 => {
            let h2 = (h + 45) % 360;
            s.push_str(&format!(
                "<defs><linearGradient id=\"g\" x1=\"0\" y1=\"0\" x2=\"1\" y2=\"1\"><stop offset=\"0\" stop-color=\"{}\"/><stop offset=\"1\" stop-color=\"{}\"/></linearGradient></defs><rect width=\"256\" height=\"256\" fill=\"url(#g)\"/>\n",
                hsl(h, 45, 24), hsl(h2, 45, 12)
            ));
        }
        2 => {
            s.push_str(&format!("<rect width=\"256\" height=\"256\" fill=\"{}\"/>\n", hsl(h, 32, 16)));
            for i in 0..8u32 {
                let x = 20 + ((p.micro >> i) & 7) * 30;
                let y = 20 + ((p.micro >> (i + 3)) & 7) * 30;
                let r = 3 + ((p.micro >> i) & 3);
                s.push_str(&format!(
                    "<circle cx=\"{}\" cy=\"{}\" r=\"{}\" fill=\"{}\" opacity=\"0.5\"/>\n",
                    x, y, r, hsl(h, 40, 34)
                ));
            }
        }
        3 => {
            s.push_str(&format!("<rect width=\"256\" height=\"256\" fill=\"{}\"/>\n", hsl(h, 32, 16)));
            for k in 0..6 {
                s.push_str(&format!(
                    "<polygon points=\"128,128 268,88 268,168\" fill=\"{}\" opacity=\"0.35\" transform=\"rotate({} 128 128)\"/>\n",
                    hsl(h, 45, 28), k * 60
                ));
            }
        }
        _ => {
            s.push_str(&format!("<rect width=\"256\" height=\"256\" fill=\"{}\"/>\n", hsl(h, 32, 16)));
        }
    }

    // Head.
    s.push_str(&format!(
        "<ellipse cx=\"128\" cy=\"142\" rx=\"86\" ry=\"78\" fill=\"{}\" stroke=\"{}\" stroke-width=\"4\"/>\n",
        hsl(h, 72, 64), hsl(h, 60, 38)
    ));
    // Tuft.
    s.push_str(&format!(
        "<path d=\"M 116 68 Q 120 46 140 56 Q 130 62 128 70 Z\" fill=\"{}\"/>\n",
        hsl(h, 65, 50)
    ));

    // Eyes (style depends on face).
    let lx = 96u32;
    let rx = 160u32;
    let ey = 124u32;
    match p.face {
        1 => {
            // calm: half-lidded
            s.push_str(&format!(
                "<circle cx=\"{}\" cy=\"{}\" r=\"16\" fill=\"#fff\" stroke=\"#2b3442\" stroke-width=\"3\"/><circle cx=\"{}\" cy=\"{}\" r=\"{}\" fill=\"#1c2330\"/><path d=\"M {} {} L {} {} L {} {} L {} {} Z\" fill=\"{}\"/><circle cx=\"{}\" cy=\"{}\" r=\"16\" fill=\"#fff\" stroke=\"#2b3442\" stroke-width=\"3\"/><circle cx=\"{}\" cy=\"{}\" r=\"{}\" fill=\"#1c2330\"/><path d=\"M {} {} L {} {} L {} {} L {} {} Z\" fill=\"{}\"/>\n",
                lx, ey, lx, ey + 4, pupil_r,
                lx - 16, ey - 16, lx + 16, ey - 16, lx + 16, ey - 4, lx - 16, ey - 4, hsl(h, 72, 64),
                rx, ey, rx, ey + 4, pupil_r,
                rx - 16, ey - 16, rx + 16, ey - 16, rx + 16, ey - 4, rx - 16, ey - 4, hsl(h, 72, 64)
            ));
        }
        2 => {
            // wink: left arc, right open
            s.push_str(&format!(
                "<path d=\"M {} {} Q {} {} {} {}\" fill=\"none\" stroke=\"#1c2330\" stroke-width=\"5\" stroke-linecap=\"round\"/><circle cx=\"{}\" cy=\"{}\" r=\"16\" fill=\"#fff\" stroke=\"#2b3442\" stroke-width=\"3\"/><circle cx=\"{}\" cy=\"{}\" r=\"{}\" fill=\"#1c2330\"/>\n",
                lx - 12, ey, lx, ey - 10, lx + 12, ey,
                rx, ey, rx + 2, ey - 2, pupil_r
            ));
        }
        3 => {
            // starry: star pupils
            let star = |cx: u32, cy: u32| {
                let pts: [(i32, i32); 10] = [
                    (cx as i32, cy as i32 - 9),
                    (cx as i32 + 3, cy as i32 - 3),
                    (cx as i32 + 9, cy as i32 - 3),
                    (cx as i32 + 4, cy as i32 + 2),
                    (cx as i32 + 6, cy as i32 + 9),
                    (cx as i32, cy as i32 + 4),
                    (cx as i32 - 6, cy as i32 + 9),
                    (cx as i32 - 4, cy as i32 + 2),
                    (cx as i32 - 9, cy as i32 - 3),
                    (cx as i32 - 3, cy as i32 - 3),
                ];
                let mut d = String::new();
                for (i, (x, y)) in pts.iter().enumerate() {
                    d.push_str(if i == 0 { "M" } else { "L" });
                    d.push_str(&format!("{} {} ", x, y));
                }
                format!("<path d=\"{}Z\" fill=\"#ffd75e\"/>", d)
            };
            s.push_str(&format!(
                "<circle cx=\"{}\" cy=\"{}\" r=\"16\" fill=\"#fff\" stroke=\"#2b3442\" stroke-width=\"3\"/>{}<circle cx=\"{}\" cy=\"{}\" r=\"16\" fill=\"#fff\" stroke=\"#2b3442\" stroke-width=\"3\"/>{}\n",
                lx, ey, star(lx, ey), rx, ey, star(rx, ey)
            ));
        }
        4 => {
            // smug: left flat, right raised
            s.push_str(&format!(
                "<path d=\"M {} {} L {} {}\" stroke=\"#1c2330\" stroke-width=\"5\" stroke-linecap=\"round\"/><circle cx=\"{}\" cy=\"{}\" r=\"16\" fill=\"#fff\" stroke=\"#2b3442\" stroke-width=\"3\"/><circle cx=\"{}\" cy=\"{}\" r=\"{}\" fill=\"#1c2330\"/>\n",
                lx - 12, ey, lx + 12, ey,
                rx, ey - 3, rx + 3, ey - 6, pupil_r
            ));
        }
        5 => {
            // sleepy: closed arcs
            s.push_str(&format!(
                "<path d=\"M {} {} Q {} {} {} {}\" fill=\"none\" stroke=\"#1c2330\" stroke-width=\"5\" stroke-linecap=\"round\"/><path d=\"M {} {} Q {} {} {} {}\" fill=\"none\" stroke=\"#1c2330\" stroke-width=\"5\" stroke-linecap=\"round\"/>\n",
                lx - 12, ey - 2, lx, ey + 8, lx + 12, ey - 2,
                rx - 12, ey - 2, rx, ey + 8, rx + 12, ey - 2
            ));
        }
        _ => {
            // happy: round pupils
            s.push_str(&format!(
                "<circle cx=\"{}\" cy=\"{}\" r=\"16\" fill=\"#fff\" stroke=\"#2b3442\" stroke-width=\"3\"/><circle cx=\"{}\" cy=\"{}\" r=\"{}\" fill=\"#1c2330\"/><circle cx=\"{}\" cy=\"{}\" r=\"16\" fill=\"#fff\" stroke=\"#2b3442\" stroke-width=\"3\"/><circle cx=\"{}\" cy=\"{}\" r=\"{}\" fill=\"#1c2330\"/>\n",
                lx, ey, lx + 2, ey - 2, pupil_r,
                rx, ey, rx + 2, ey - 2, pupil_r
            ));
        }
    }

    // Blush.
    if p.blush {
        s.push_str(&format!(
            "<ellipse cx=\"74\" cy=\"160\" rx=\"13\" ry=\"7\" fill=\"hsl(350,85%,72%)\" opacity=\"0.55\"/><ellipse cx=\"182\" cy=\"160\" rx=\"13\" ry=\"7\" fill=\"hsl(350,85%,72%)\" opacity=\"0.55\"/>\n"
        ));
    }

    // Beak.
    s.push_str(&format!(
        "<ellipse cx=\"128\" cy=\"180\" rx=\"34\" ry=\"17\" fill=\"{}\" stroke=\"{}\" stroke-width=\"3\"/><path d=\"M 100 180 L 156 180\" stroke=\"{}\" stroke-width=\"3\" stroke-linecap=\"round\"/>\n",
        hsl(beak_h, 92, 56), hsl(beak_h, 85, 36), hsl(beak_h, 85, 40)
    ));

    // Accessory.
    match p.accessory {
        0 => s.push_str(&format!(
            "<path d=\"M 62 96 Q 128 34 194 96 Z\" fill=\"{}\"/><rect x=\"54\" y=\"92\" width=\"148\" height=\"12\" rx=\"6\" fill=\"{}\"/>\n",
            hsl(accent, 60, 45), hsl(accent, 60, 35)
        )),
        1 => s.push_str(&format!(
            "<path d=\"M 128 52 L 96 36 L 96 68 Z\" fill=\"hsl(340,85%,62%)\"/><path d=\"M 128 52 L 160 36 L 160 68 Z\" fill=\"hsl(340,85%,62%)\"/><circle cx=\"128\" cy=\"52\" r=\"8\" fill=\"hsl(340,85%,48%)\"/>\n"
        )),
        2 => s.push_str(
            "<circle cx=\"96\" cy=\"124\" r=\"22\" fill=\"none\" stroke=\"#2b3442\" stroke-width=\"5\"/><circle cx=\"160\" cy=\"124\" r=\"22\" fill=\"none\" stroke=\"#2b3442\" stroke-width=\"5\"/><path d=\"M 118 124 L 138 124\" stroke=\"#2b3442\" stroke-width=\"5\"/><path d=\"M 74 120 L 52 112\" stroke=\"#2b3442\" stroke-width=\"5\"/><path d=\"M 182 120 L 204 112\" stroke=\"#2b3442\" stroke-width=\"5\"/>\n",
        ),
        3 => s.push_str(&format!(
            "<path d=\"M 52 130 Q 128 40 204 130\" fill=\"none\" stroke=\"#2b3442\" stroke-width=\"10\"/><rect x=\"38\" y=\"116\" width=\"22\" height=\"40\" rx=\"9\" fill=\"{}\"/><rect x=\"196\" y=\"116\" width=\"22\" height=\"40\" rx=\"9\" fill=\"{}\"/>\n",
            hsl(accent, 55, 42), hsl(accent, 55, 42)
        )),
        4 => s.push_str(
            "<ellipse cx=\"128\" cy=\"32\" rx=\"44\" ry=\"12\" fill=\"none\" stroke=\"hsl(48,95%,62%)\" stroke-width=\"7\"/>\n",
        ),
        5 => s.push_str(
            "<path d=\"M 128 64 L 128 30\" stroke=\"#2b3442\" stroke-width=\"5\"/><circle cx=\"128\" cy=\"24\" r=\"9\" fill=\"hsl(0,85%,60%)\"/>\n",
        ),
        6 => s.push_str(&format!(
            "<rect x=\"70\" y=\"206\" width=\"116\" height=\"22\" rx=\"10\" fill=\"{}\"/><path d=\"M 168 224 L 188 250 L 164 246 Z\" fill=\"{}\"/>\n",
            hsl((h + 140) % 360, 70, 50), hsl((h + 140) % 360, 70, 42)
        )),
        _ => s.push_str(
            "<path d=\"M 84 70 L 96 40 L 112 62 L 128 34 L 144 62 L 160 40 L 172 70 Z\" fill=\"hsl(46,92%,58%)\" stroke=\"hsl(46,80%,40%)\" stroke-width=\"3\"/><circle cx=\"128\" cy=\"58\" r=\"4\" fill=\"hsl(0,80%,55%)\"/>\n",
        ),
    }

    s.push_str("</svg>\n");
    s
}

/// Verify a custom avatar file against its hash pin (spec section 3.2).
pub fn verify_custom(svg_bytes: &[u8], expected_sha256_hex: &str) -> bool {
    let mut h = Sha256::new();
    h.update(svg_bytes);
    let d = h.finalize();
    quack_core::hexmod::encode(&d) == expected_sha256_hex
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn deterministic_and_distinct() {
        let ik1 = [1u8; 32];
        let ik2 = [2u8; 32];
        let a = generate_svg(&ik1);
        let b = generate_svg(&ik1);
        assert_eq!(a, b, "same key must render byte-identical avatars");
        assert_ne!(a, generate_svg(&ik2), "different keys should differ");
        assert!(a.starts_with("<svg xmlns="));
        assert!(a.trim_end().ends_with("</svg>"));
    }

    #[test]
    fn params_cover_the_space() {
        let mut seen_acc = std::collections::HashSet::new();
        let mut seen_face = std::collections::HashSet::new();
        for i in 0..200u32 {
            let mut ik = [0u8; 32];
            ik[..4].copy_from_slice(&i.to_be_bytes());
            let p = params(&ik);
            seen_acc.insert(p.accessory);
            seen_face.insert(p.face);
            assert!(generate_svg(&ik).contains("<svg"));
        }
        assert_eq!(seen_acc.len(), 8);
        assert_eq!(seen_face.len(), 6);
    }

    #[test]
    fn custom_hash_verification() {
        let svg = b"<svg>custom</svg>";
        let mut h = Sha256::new();
        h.update(svg);
        let hex = quack_core::hexmod::encode(&h.finalize());
        assert!(verify_custom(svg, &hex));
        assert!(!verify_custom(b"<svg>other</svg>", &hex));
    }
}
