//! Tiny hex codec (no external dependency).

pub fn encode(bytes: &[u8]) -> String {
    let mut s = String::with_capacity(bytes.len() * 2);
    for b in bytes {
        s.push(char::from_digit((b >> 4) as u32, 16).unwrap());
        s.push(char::from_digit((b & 0xf) as u32, 16).unwrap());
    }
    s
}

pub fn decode(s: &str) -> Result<Vec<u8>, String> {
    if s.len() % 2 != 0 {
        return Err("odd hex length".into());
    }
    let b = s.as_bytes();
    let mut out = Vec::with_capacity(s.len() / 2);
    for i in (0..b.len()).step_by(2) {
        let hi = (b[i] as char).to_digit(16).ok_or("invalid hex char")?;
        let lo = (b[i + 1] as char).to_digit(16).ok_or("invalid hex char")?;
        out.push((hi * 16 + lo) as u8);
    }
    Ok(out)
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn roundtrip() {
        let v = vec![0x00, 0x0f, 0xa5, 0xff];
        assert_eq!(encode(&v), "000fa5ff");
        assert_eq!(decode("000fa5ff").unwrap(), v);
        assert!(decode("0").is_err());
        assert!(decode("zz").is_err());
    }
}
