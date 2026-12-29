//! RFC 9849 `ECHConfigList` Base64 decoding and structural validation.
//!
//! Check the same structure before creating an `SSL_CTX` or caching DNS data.
//! Malformed explicit lists reject the node; malformed HTTPS records are misses.

use base64::Engine as _;
use base64::engine::general_purpose;

/// Maximum RFC 9849 `ECHConfigList` wire length: 2-byte length prefix plus 65,535-byte body.
const MAX_ECH_CONFIG_LIST_BYTES: usize = 65_537;

/// Maximum Base64 encoding length for `MAX_ECH_CONFIG_LIST_BYTES` bytes (`ceil(65537 / 3) * 4`).
pub const MAX_ECH_CONFIG_BASE64_LEN: usize = 87_384;

const ECH_CONFIG_VERSION_V13: u16 = 0xfe0d;

/// Decode a Base64-encoded `ECHConfigList` (standard or URL-safe, padded or unpadded).
///
/// Check both text and decoded size bounds before allocating.
fn decode_ech_config_list(encoded: &str) -> Result<Vec<u8>, &'static str> {
    let trimmed = encoded.trim_ascii();
    if trimmed.is_empty() {
        return Err("ECHConfigList must not be empty");
    }
    if trimmed.len() > MAX_ECH_CONFIG_BASE64_LEN {
        return Err("ECHConfigList exceeds maximum size");
    }
    let mut has_standard = false;
    let mut has_url_safe = false;
    let mut pad_count = 0usize;
    for &byte in trimmed.as_bytes() {
        match byte {
            b'A'..=b'Z' | b'a'..=b'z' | b'0'..=b'9' if pad_count == 0 => {}
            b'+' | b'/' if pad_count == 0 => has_standard = true,
            b'-' | b'_' if pad_count == 0 => has_url_safe = true,
            b'=' if pad_count < 2 => pad_count += 1,
            _ => return Err("invalid base64 ECHConfigList"),
        }
    }
    if has_standard && has_url_safe {
        return Err("invalid base64 ECHConfigList");
    }
    let rem = match trimmed.len() % 4 {
        0 => 0,
        2 => 1,
        3 => 2,
        _ => return Err("invalid base64 ECHConfigList"),
    };
    if pad_count > 0 && rem != 0 {
        return Err("invalid base64 ECHConfigList");
    }
    let decoded_len = (trimmed.len() / 4) * 3 + rem - pad_count;
    if decoded_len > MAX_ECH_CONFIG_LIST_BYTES {
        return Err("ECHConfigList exceeds maximum size");
    }
    let engine = match (has_url_safe, pad_count > 0) {
        (false, true) => &general_purpose::STANDARD,
        (false, false) => &general_purpose::STANDARD_NO_PAD,
        (true, true) => &general_purpose::URL_SAFE,
        (true, false) => &general_purpose::URL_SAFE_NO_PAD,
    };
    let decoded = engine
        .decode(trimmed)
        .map_err(|_| "invalid base64 ECHConfigList")?;
    debug_assert_eq!(decoded.len(), decoded_len);
    Ok(decoded)
}

/// Validate RFC 9849 `ECHConfigList` wire structure with zero allocations.
///
/// Matches BoringSSL `ssl_is_valid_ech_config_list`: unknown versions are skipped
/// for forward compatibility, non-empty `public_name` values are not LDH-checked,
/// and mandatory high-bit extensions are accepted structurally.
pub fn validate_ech_config_list(bytes: &[u8]) -> Result<(), &'static str> {
    check_list(bytes).map(|_| ())
}

/// Whether a structurally valid list offers a supported v13 configuration for strict discovery.
pub fn has_selectable_ech_v13(bytes: &[u8]) -> bool {
    check_list(bytes).unwrap_or(false)
}

fn check_list(bytes: &[u8]) -> Result<bool, &'static str> {
    let mut selectable = false;
    let mut cursor = bytes;
    let mut list = read_u16_prefixed(&mut cursor).ok_or("truncated ECHConfigList outer length")?;
    if !cursor.is_empty() {
        return Err("invalid ECHConfigList: trailing bytes");
    }
    if list.is_empty() {
        return Err("invalid ECHConfigList: empty list");
    }
    while !list.is_empty() {
        let version = read_u16(&mut list).ok_or("truncated ECHConfigList entry version")?;
        let contents = read_u16_prefixed(&mut list).ok_or("truncated ECHConfigList entry")?;
        if version == ECH_CONFIG_VERSION_V13 {
            selectable |= validate_ech_config_contents(contents)?;
        }
    }
    Ok(selectable)
}

/// Decode a Base64 `ECHConfigList` and validate its RFC 9849 wire structure.
pub fn decode_and_validate_ech_config_list(encoded: &str) -> Result<Vec<u8>, &'static str> {
    let bytes = decode_ech_config_list(encoded)?;
    validate_ech_config_list(&bytes)?;
    Ok(bytes)
}

fn validate_ech_config_contents(mut contents: &[u8]) -> Result<bool, &'static str> {
    read_u8(&mut contents).ok_or("truncated ECHConfig config_id")?;
    let kem = read_u16(&mut contents).ok_or("truncated ECHConfig kem_id")?;
    let public_key = read_u16_prefixed(&mut contents).ok_or("truncated ECHConfig public_key")?;
    if public_key.is_empty() {
        return Err("invalid ECHConfig: empty public_key");
    }
    let suites = read_u16_prefixed(&mut contents).ok_or("truncated ECHConfig cipher_suites")?;
    if suites.is_empty() || !suites.len().is_multiple_of(4) {
        return Err("invalid ECHConfig: invalid cipher_suites");
    }
    read_u8(&mut contents).ok_or("truncated ECHConfig maximum_name_length")?;
    let public_name = read_u8_prefixed(&mut contents).ok_or("truncated ECHConfig public_name")?;
    if public_name.is_empty() {
        return Err("invalid ECHConfig: empty public_name");
    }
    let mut exts = read_u16_prefixed(&mut contents).ok_or("truncated ECHConfig extensions")?;
    if !contents.is_empty() {
        return Err("invalid ECHConfig: trailing bytes in contents");
    }
    let mut mandatory = false;
    while !exts.is_empty() {
        let kind = read_u16(&mut exts).ok_or("truncated ECHConfig extension type")?;
        mandatory |= kind & 0x8000 != 0;
        read_u16_prefixed(&mut exts).ok_or("truncated ECHConfig extension body")?;
    }
    Ok(!mandatory
        && valid_public_name(public_name)
        && kem == 0x0020
        && public_key.len() == 32
        && suites
            .as_chunks::<4>()
            .0
            .iter()
            .any(|s| matches!(s, [0, 1, 0, 1..=3])))
}

// Match BoringSSL's LDH and numeric-ending checks without narrowing structural validation.
fn valid_public_name(name: &[u8]) -> bool {
    if name.len() > 253
        || !name.split(|&b| b == b'.').all(|label| {
            (1..=63).contains(&label.len())
                && !label.starts_with(b"-")
                && !label.ends_with(b"-")
                && label
                    .iter()
                    .all(|b| b.is_ascii_alphanumeric() || *b == b'-')
        })
    {
        return false;
    }
    let last = name.rsplit(|&b| b == b'.').next().unwrap();
    !last.iter().all(u8::is_ascii_digit)
        && !matches!(last, [b'0', b'x' | b'X', rest @ ..] if rest.iter().all(u8::is_ascii_hexdigit))
}

pub(super) fn valid_query_name(name: &str) -> bool {
    name.contains('.') && valid_public_name(name.as_bytes())
}

/// Validate a multi-label ECH query owner without accepting URLs, IPs or surrounding whitespace.
pub fn normalize_ech_query_name(name: &str) -> Result<String, &'static str> {
    if !valid_query_name(name) {
        return Err("ECH query server name must be a multi-label ASCII DNS name");
    }
    Ok(name.to_ascii_lowercase())
}

fn read_u8(input: &mut &[u8]) -> Option<u8> {
    let (&first, rest) = input.split_first()?;
    *input = rest;
    Some(first)
}

fn read_u16(input: &mut &[u8]) -> Option<u16> {
    let (head, rest) = input.split_first_chunk::<2>()?;
    *input = rest;
    Some(u16::from_be_bytes(*head))
}

fn read_u8_prefixed<'a>(input: &mut &'a [u8]) -> Option<&'a [u8]> {
    let len = usize::from(read_u8(input)?);
    let (body, rest) = input.split_at_checked(len)?;
    *input = rest;
    Some(body)
}

fn read_u16_prefixed<'a>(input: &mut &'a [u8]) -> Option<&'a [u8]> {
    let len = usize::from(read_u16(input)?);
    let (body, rest) = input.split_at_checked(len)?;
    *input = rest;
    Some(body)
}

/// Only DNS names can have an HTTPS record. Keep TLS name normalization separate from the endpoint.
pub fn ech_discovery_name(server_name: &str) -> Option<&str> {
    let name = server_name.trim_end_matches('.');
    (!name.is_empty()
        && super::unbracket_ipv6(name)
            .parse::<std::net::IpAddr>()
            .is_err())
    .then_some(name)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn selectable_ech_requires_a_supported_entry_in_a_valid_list() {
        let valid = decode_and_validate_ech_config_list(
            "AD7+DQA6AQAgACBCQkJCQkJCQkJCQkJCQkJCQkJCQkJCQkJCQkJCQkJCQgAEAAEAAUALZXhhbXBsZS5jb20AAA==",
        ).unwrap();
        for (i, byte, accepted) in [
            (3, 14, false),
            (8, 33, false),
            (46, 2, false),
            (48, 1, true),
            (48, 2, true),
            (48, 3, true),
            (48, 4, false),
        ] {
            let mut changed = valid.clone();
            changed[i] = byte;
            validate_ech_config_list(&changed).unwrap();
            assert_eq!(has_selectable_ech_v13(&changed), accepted, "{i}: {byte}");
        }
        let mut list = valid.clone();
        list[1] += 4;
        list[5] += 4;
        *list.last_mut().unwrap() = 4;
        list.extend_from_slice(&[0x80, 1, 0, 0]);
        validate_ech_config_list(&list).unwrap();
        assert!(!has_selectable_ech_v13(&list));
        list[1] += valid.len() as u8 - 2;
        list.extend_from_slice(&valid[2..]);
        assert!(has_selectable_ech_v13(&list));
        list.push(0);
        assert!(!has_selectable_ech_v13(&list));
        assert!(!has_selectable_ech_v13(
            &decode_and_validate_ech_config_list("ABb+DQASAQAgAAKquwAEAAEAASABYQAA").unwrap()
        ));
    }

    #[test]
    fn ech_public_name_requires_ldh_and_a_non_numeric_final_label() {
        for name in [
            "",
            "_ech.test",
            "bad..test",
            ".test",
            "test.",
            "-bad.test",
            "a-.test",
            "127.0.0.1",
            "[::1]",
            "test.123",
            "test.0xFf",
            "test.0X",
            "tést.com",
        ] {
            assert!(!valid_public_name(name.as_bytes()), "{name}");
        }
        assert!(valid_public_name(b"xn--e1a.123.Ex-Ample"));
        assert!(!valid_public_name(&[b'a'; 64]));
        let mut name = format!("{}{}", "a".repeat(63) + ".", "b.".repeat(94));
        name.push('c');
        assert_eq!(name.len(), 253);
        assert!(valid_public_name(name.as_bytes()));
        name.push('d');
        assert!(!valid_public_name(name.as_bytes()));
    }

    #[test]
    fn ech_wire_lengths_and_vectors() {
        let valid =
            decode_and_validate_ech_config_list("ABb+DQASAQAgAAKquwAEAAEAASABYQAA").unwrap();
        for end in 0..valid.len() {
            assert!(validate_ech_config_list(&valid[..end]).is_err());
        }
        for (at, value) in [
            (1, 21),
            (5, 17),
            (10, 0),
            (14, 0),
            (14, 3),
            (20, 0),
            (23, 1),
        ] {
            let mut bytes = valid.clone();
            bytes[at] = value;
            assert!(validate_ech_config_list(&bytes).is_err(), "at {at}");
        }
        for ext in [&[0x80, 1, 0, 1, 9][..], &[0x80], &[0x80, 1, 0, 2, 9]] {
            let mut list = valid.clone();
            list[1] += ext.len() as u8;
            list[5] += ext.len() as u8;
            list[23] = ext.len() as u8;
            list.extend_from_slice(ext);
            assert_eq!(
                validate_ech_config_list(&list).is_ok(),
                ext.len() == 5 && ext[3] == 1
            );
        }
        let mut mixed = vec![0, 26, 0xfe, 14, 0, 0];
        mixed.extend_from_slice(&valid[2..]);
        validate_ech_config_list(&mixed).unwrap();
        mixed.push(0);
        assert!(validate_ech_config_list(&mixed).is_err());
        for bad in [&[0, 0][..], &[0, 3, 0, 1, 0], &[0, 4, 0, 1, 0, 1]] {
            assert!(validate_ech_config_list(bad).is_err());
        }
    }

    #[test]
    fn ech_base64_limits_and_alphabets() {
        let mut list = vec![0xff; MAX_ECH_CONFIG_LIST_BYTES];
        list[4..6].copy_from_slice(&65_531_u16.to_be_bytes());
        for engine in [
            general_purpose::STANDARD,
            general_purpose::URL_SAFE,
            general_purpose::STANDARD_NO_PAD,
            general_purpose::URL_SAFE_NO_PAD,
        ] {
            let text = engine.encode(&list);
            assert_eq!(
                decode_and_validate_ech_config_list(&format!(" \t{text}\r\n")).unwrap(),
                list
            );
        }
        for bad in [
            "",
            "  ",
            "AA=",
            "AA==AA",
            "AA===",
            "A",
            "AB==",
            "AA AA",
            "a+_b",
            "\u{a0}AA==",
        ] {
            assert!(decode_ech_config_list(bad).is_err(), "{bad:?}");
        }
        for len in [MAX_ECH_CONFIG_BASE64_LEN, MAX_ECH_CONFIG_BASE64_LEN + 1] {
            assert!(decode_ech_config_list(&"A".repeat(len)).is_err());
        }
    }
}
