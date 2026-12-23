//! Minimal hex helpers so the crate needs no extra dependency.

pub fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|b| format!("{b:02x}")).collect()
}

pub fn unhex(s: &str) -> Result<Vec<u8>, String> {
    let s = s.trim().trim_start_matches("0x");
    // Digits only, checked before any slicing: the strings come from files, and
    // one holding a multi-byte character must be an error rather than a slice
    // across it, and a sign is not a hex digit though `from_str_radix` takes one.
    if !s.bytes().all(|b| b.is_ascii_hexdigit()) {
        return Err(format!("not a hex string: {s}"));
    }
    if s.len() % 2 != 0 {
        return Err(format!("odd-length hex string: {s}"));
    }
    (0..s.len())
        .step_by(2)
        .map(|i| u8::from_str_radix(&s[i..i + 2], 16).map_err(|e| format!("bad hex: {e}")))
        .collect()
}

pub fn unhex32(s: &str) -> Result<[u8; 32], String> {
    let v = unhex(s)?;
    v.try_into().map_err(|v: Vec<u8>| format!("expected 32 bytes, got {}", v.len()))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn hex_round_trips() {
        let bytes = [0x00, 0x0f, 0xa5, 0xff];
        assert_eq!(hex(&bytes), "000fa5ff");
        assert_eq!(unhex("000fa5ff").unwrap(), bytes);
        assert_eq!(unhex(" 0x000FA5ff\n").unwrap(), bytes);
        assert_eq!(unhex("").unwrap(), Vec::<u8>::new());
        assert_eq!(unhex32(&"ab".repeat(32)).unwrap(), [0xab; 32]);
    }

    #[test]
    fn what_is_not_hex_is_an_error_and_never_a_panic() {
        for bad in ["abc", "zz", "+a", "-1", "a b0", "\u{e9}\u{e9}", "a\u{20ac}", "\u{1f600}"] {
            assert!(unhex(bad).is_err(), "{bad:?}");
        }
        assert!(unhex32("abcd").unwrap_err().contains("expected 32 bytes, got 2"));
    }
}
