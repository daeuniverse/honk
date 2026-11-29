//! RFC 9849 `ECHConfigList` Base64 decoding and structural validation.
//!
//! Validation mirrors BoringSSL's `ssl_is_valid_ech_config_list` so inline
//! configuration, file loads, and DNS HTTPS-RR discovery agree fail-closed
//! without constructing an `SSL_CTX`.

use base64::Engine as _;
use base64::engine::general_purpose;

/// Maximum RFC 9849 `ECHConfigList` wire length: 2-byte length prefix plus 65,535-byte body.
const MAX_ECH_CONFIG_LIST_BYTES: usize = 65_537;

/// Maximum Base64 encoding length for `MAX_ECH_CONFIG_LIST_BYTES` bytes (`ceil(65537 / 3) * 4`).
pub const MAX_ECH_CONFIG_BASE64_LEN: usize = 87_384;

const ECH_CONFIG_VERSION_V13: u16 = 0xfe0d;

/// Decode a Base64-encoded `ECHConfigList` (standard or URL-safe, padded or unpadded).
///
/// Rejects empty, oversized, mixed-alphabet, or malformed inputs before allocating.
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
            validate_ech_config_contents(contents)?;
        }
    }
    Ok(())
}

/// Decode a Base64 `ECHConfigList` and validate its RFC 9849 wire structure.
pub fn decode_and_validate_ech_config_list(encoded: &str) -> Result<Vec<u8>, &'static str> {
    let bytes = decode_ech_config_list(encoded)?;
    validate_ech_config_list(&bytes)?;
    Ok(bytes)
}

fn validate_ech_config_contents(mut contents: &[u8]) -> Result<(), &'static str> {
    read_u8(&mut contents).ok_or("truncated ECHConfig config_id")?;
    read_u16(&mut contents).ok_or("truncated ECHConfig kem_id")?;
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
    while !exts.is_empty() {
        read_u16(&mut exts).ok_or("truncated ECHConfig extension type")?;
        read_u16_prefixed(&mut exts).ok_or("truncated ECHConfig extension body")?;
    }
    Ok(())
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

#[cfg(test)]
mod tests {
    use super::*;

    fn push_u16_prefixed(out: &mut Vec<u8>, body: &[u8]) {
        out.extend_from_slice(&u16::try_from(body.len()).unwrap().to_be_bytes());
        out.extend_from_slice(body);
    }

    fn build_v13_contents(
        public_key: &[u8],
        cipher_suites: &[u8],
        public_name: &[u8],
        extensions: &[(u16, &[u8])],
    ) -> Vec<u8> {
        let mut out = Vec::new();
        out.push(1);
        out.extend_from_slice(&0x0020u16.to_be_bytes());
        push_u16_prefixed(&mut out, public_key);
        push_u16_prefixed(&mut out, cipher_suites);
        out.push(32);
        out.push(u8::try_from(public_name.len()).unwrap());
        out.extend_from_slice(public_name);
        let mut ext_bytes = Vec::new();
        for &(ext_type, body) in extensions {
            ext_bytes.extend_from_slice(&ext_type.to_be_bytes());
            push_u16_prefixed(&mut ext_bytes, body);
        }
        push_u16_prefixed(&mut out, &ext_bytes);
        out
    }

    fn build_list(entries: &[(u16, &[u8])]) -> Vec<u8> {
        let mut body = Vec::new();
        for &(version, contents) in entries {
            body.extend_from_slice(&version.to_be_bytes());
            push_u16_prefixed(&mut body, contents);
        }
        let mut out = Vec::new();
        push_u16_prefixed(&mut out, &body);
        out
    }

    #[test]
    fn validates_v13_unknown_versions_non_ldh_names_and_mandatory_extensions() {
        let valid_v13 = build_v13_contents(&[0xaa, 0xbb], &[0x00, 0x01, 0x00, 0x01], b"a", &[]);
        let single = build_list(&[(ECH_CONFIG_VERSION_V13, &valid_v13)]);
        assert!(validate_ech_config_list(&single).is_ok());

        let fixture =
            decode_and_validate_ech_config_list("ABb+DQASAQAgAAKquwAEAAEAASABYQAA").unwrap();
        assert_eq!(fixture, single);

        let unknown_only_empty = build_list(&[(0xfe0e, &[])]);
        let unknown_only_opaque = build_list(&[(0xfe0e, &[1, 2, 3])]);
        let mixed = build_list(&[
            (0xfe0e, &[0xff, 0xee]),
            (ECH_CONFIG_VERSION_V13, &valid_v13),
            (0x1234, &[]),
        ]);
        for case in [unknown_only_empty, unknown_only_opaque, mixed] {
            assert!(validate_ech_config_list(&case).is_ok());
        }

        let non_ldh = build_v13_contents(
            &[0x01],
            &[0x00, 0x01, 0x00, 0x01, 0x00, 0x02, 0x00, 0x03],
            b"bad_name!@# \x00",
            &[],
        );
        let non_ldh_list = build_list(&[(ECH_CONFIG_VERSION_V13, &non_ldh)]);
        assert!(validate_ech_config_list(&non_ldh_list).is_ok());

        let mandatory_ext = build_v13_contents(
            &[0x01],
            &[0x00, 0x01, 0x00, 0x01],
            b"public.example",
            &[(0x8001, &[0xde, 0xad]), (0xffff, &[])],
        );
        let mandatory_ext_list = build_list(&[(ECH_CONFIG_VERSION_V13, &mandatory_ext)]);
        assert!(validate_ech_config_list(&mandatory_ext_list).is_ok());
    }

    #[test]
    fn rejects_malformed_truncated_empty_and_trailing_wire_lists() {
        let valid_v13 =
            build_v13_contents(&[0xaa, 0xbb], &[0x00, 0x01, 0x00, 0x01], b"a", &[(1, &[9])]);
        let valid_list = build_list(&[(ECH_CONFIG_VERSION_V13, &valid_v13)]);

        assert!(decode_and_validate_ech_config_list("AA==").is_err());
        assert!(validate_ech_config_list(&[]).is_err());
        assert!(validate_ech_config_list(&[0x00]).is_err());
        assert!(validate_ech_config_list(&[0x00, 0x00]).is_err());

        for cut in 0..valid_list.len() {
            assert!(
                validate_ech_config_list(&valid_list[..cut]).is_err(),
                "prefix of length {cut} must fail"
            );
        }

        let mut trailing_outer = valid_list.clone();
        trailing_outer.push(0);
        assert!(validate_ech_config_list(&trailing_outer).is_err());

        let mut trailing_contents = valid_v13.clone();
        trailing_contents.push(0);
        let trailing_list = build_list(&[(ECH_CONFIG_VERSION_V13, &trailing_contents)]);
        assert!(validate_ech_config_list(&trailing_list).is_err());

        let empty_pk = build_v13_contents(&[], &[0x00, 0x01, 0x00, 0x01], b"a", &[]);
        let empty_suites = build_v13_contents(&[1], &[], b"a", &[]);
        let short_suites = build_v13_contents(&[1], &[0, 1], b"a", &[]);
        let odd_suites = build_v13_contents(&[1], &[0, 1, 0, 1, 0, 2], b"a", &[]);
        let empty_name = build_v13_contents(&[1], &[0, 1, 0, 1], b"", &[]);
        for bad_contents in [empty_pk, empty_suites, short_suites, odd_suites, empty_name] {
            let bad_list = build_list(&[(ECH_CONFIG_VERSION_V13, &bad_contents)]);
            assert!(validate_ech_config_list(&bad_list).is_err());
        }

        let mut truncated_ext_type = build_v13_contents(&[1], &[0, 1, 0, 1], b"a", &[]);
        let ext_len_pos = truncated_ext_type.len() - 2;
        truncated_ext_type[ext_len_pos..].copy_from_slice(&1u16.to_be_bytes());
        truncated_ext_type.push(0x80);
        let bad_ext_type = build_list(&[(ECH_CONFIG_VERSION_V13, &truncated_ext_type)]);
        assert!(validate_ech_config_list(&bad_ext_type).is_err());

        let mut truncated_ext_body = build_v13_contents(&[1], &[0, 1, 0, 1], b"a", &[]);
        let ext_len_pos = truncated_ext_body.len() - 2;
        truncated_ext_body[ext_len_pos..].copy_from_slice(&5u16.to_be_bytes());
        truncated_ext_body.extend_from_slice(&[0x00, 0x01, 0x00, 0x05, 0xff]);
        let bad_ext_body = build_list(&[(ECH_CONFIG_VERSION_V13, &truncated_ext_body)]);
        assert!(validate_ech_config_list(&bad_ext_body).is_err());

        assert!(validate_ech_config_list(&[0x00, 0x05, 0xfe, 0x0e, 0x00, 0x04, 0x01]).is_err());
    }

    #[test]
    fn base64_decoding_handles_alphabets_padding_and_size_bounds() {
        let contents = build_v13_contents(
            &[0x00, 0xfb, 0xef, 0xfe],
            &[0x00, 0x01, 0x00, 0x01],
            b"a.example",
            &[],
        );
        let wire = build_list(&[(ECH_CONFIG_VERSION_V13, &contents)]);

        let std_pad = general_purpose::STANDARD.encode(&wire);
        let std_nopad = general_purpose::STANDARD_NO_PAD.encode(&wire);
        let url_pad = general_purpose::URL_SAFE.encode(&wire);
        let url_nopad = general_purpose::URL_SAFE_NO_PAD.encode(&wire);
        assert!(std_pad.contains('+') && std_pad.contains('/') && std_pad.ends_with('='));
        assert!(url_pad.contains('-') && url_pad.contains('_') && url_pad.ends_with('='));

        for encoded in [
            std_pad.as_str(),
            std_nopad.as_str(),
            url_pad.as_str(),
            url_nopad.as_str(),
        ] {
            assert_eq!(decode_and_validate_ech_config_list(encoded).unwrap(), wire);
        }
        assert_eq!(
            decode_and_validate_ech_config_list(&format!(" \t{std_pad}\r\n")).unwrap(),
            wire
        );

        let mixed = std_pad.replacen('+', "-", 1);
        assert!(decode_ech_config_list(&mixed).is_err());
        for bad in [
            "",
            "   \t\r\n",
            "\u{00a0}AA==",
            "AA ==",
            "A",
            "AA=",
            "A===",
            "====",
            "AA=A",
            "AB==",
            "AAAA==",
            "not!base64",
        ] {
            assert!(decode_ech_config_list(bad).is_err(), "{bad:?}");
        }

        let max_contents = vec![0u8; 65_531];
        let max_wire = build_list(&[(0xfe0e, &max_contents)]);
        assert_eq!(max_wire.len(), MAX_ECH_CONFIG_LIST_BYTES);
        let max_padded = general_purpose::STANDARD.encode(&max_wire);
        let max_unpadded = general_purpose::STANDARD_NO_PAD.encode(&max_wire);
        assert_eq!(max_padded.len(), MAX_ECH_CONFIG_BASE64_LEN);
        assert_eq!(max_unpadded.len(), MAX_ECH_CONFIG_BASE64_LEN - 1);
        assert_eq!(
            decode_and_validate_ech_config_list(&max_padded).unwrap(),
            max_wire
        );
        assert_eq!(
            decode_and_validate_ech_config_list(&max_unpadded).unwrap(),
            max_wire
        );

        let over_unpadded = "A".repeat(MAX_ECH_CONFIG_BASE64_LEN);
        assert!(decode_ech_config_list(&over_unpadded).is_err());
        let over_len = "A".repeat(MAX_ECH_CONFIG_BASE64_LEN + 1);
        assert!(decode_ech_config_list(&over_len).is_err());
    }
}
