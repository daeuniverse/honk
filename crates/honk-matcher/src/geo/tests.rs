use super::*;
use crate::domain::GeositeMatcher;

// Two categories; only mall.example and exact.shop carry the cn attribute.
const ATTR_FIXTURE: &[u8] = b"\x0aS\x0a\x04SHOP\
    \x12\x18\x08\x02\x12\x0cmall.example\x1a\x06\x0a\x02cn\x10\x01\
    \x12\x12\x08\x02\x12\x0eglobal.example\
    \x12\x1d\x08\x03\x12\x0aexact.shop\x1a\x06\x0a\x02CN\x10\x01\x1a\x05\x0a\x03ads\
    \x0a\x1a\x0a\x05PLAIN\
    \x12\x11\x08\x02\x12\x0dplain.example";

fn assets_for(codes: &[&str]) -> GeoAssets {
    let codes = codes.iter().map(|c| c.to_string()).collect();
    GeoAssets::from_bytes(Some(ATTR_FIXTURE), &codes, None, &HashSet::new(), |_| {})
}

#[test]
fn attr_filter_selects_only_carrying_entries() {
    let assets = assets_for(&["shop@cn"]);

    let filtered = assets.geosite_domains(&["shop@cn".to_string()]);
    assert_eq!(filtered.len(), 2);
    let matcher = GeositeMatcher::build(&filtered);
    assert!(matcher.matches("www.mall.example"));
    assert!(matcher.matches("exact.shop"));
    assert!(!matcher.matches("global.example"));

    // EqualFold: the query case does not matter, nor does the key case.
    let folded = assets.geosite_domains(&["SHOP@Cn".to_string()]);
    assert_eq!(folded.len(), 2);
}

#[test]
fn no_attr_code_behavior_unchanged() {
    let assets = assets_for(&["shop", "plain"]);

    let all = assets.geosite_domains(&["shop".to_string()]);
    assert_eq!(all.len(), 3);
    // Plain-only reference: the index must not materialize attr vectors.
    let index = assets.geosite.as_ref().unwrap();
    assert!(index.get("shop").unwrap().attrs.is_none());
    assert!(index.get("plain").unwrap().attrs.is_none());
}

#[test]
fn mixed_plain_and_attr_references_share_one_index() {
    let assets = assets_for(&["shop", "shop@cn"]);
    assert!(assets.geosite.as_ref().unwrap()["shop"].attrs.is_some());

    assert_eq!(assets.geosite_domains(&["shop".to_string()]).len(), 3);
    assert_eq!(assets.geosite_domains(&["shop@cn".to_string()]).len(), 2);
}

#[test]
fn unknown_attr_and_multi_at_expand_to_zero() {
    let assets = assets_for(&["shop@nope", "shop@cn@extra", "noshop"]);

    // dae Cut semantics: the attr is everything after the FIRST '@', so
    // "cn@extra" matches no attribute key — like any unknown selector.
    assert!(
        assets
            .geosite_domains(&["shop@nope".to_string()])
            .is_empty()
    );
    assert!(
        assets
            .geosite_domains(&["shop@cn@extra".to_string()])
            .is_empty()
    );
    assert!(assets.geosite_domains(&["noshop".to_string()]).is_empty());
}

#[test]
fn geo_length_guard_rejects_a_wrapping_length() {
    // Field 1, length-delimited, with u64::MAX encoded as a ten-byte varint. It exceeds
    // usize on a 32-bit target and would wrap `pos + len` past the guard on a 64-bit one.
    let asset = [
        0x0a, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0x01,
    ];
    let mut decoder = ProtoDecoder::new(&asset);
    decoder.read_tag().expect("tag");
    assert!(decoder.read_len_delimited().is_err());

    let mut decoder = ProtoDecoder::new(&asset);
    decoder.read_tag().expect("tag");
    assert!(decoder.skip_field(2).is_err());

    // 2^64 needs a tenth byte of 0x02, whose payload would be shifted out of u64 and leave a
    // length of zero — an empty field where the asset declared a huge one.
    let wider_than_u64 = [
        0x0a, 0x80, 0x80, 0x80, 0x80, 0x80, 0x80, 0x80, 0x80, 0x80, 0x02,
    ];
    let mut decoder = ProtoDecoder::new(&wider_than_u64);
    decoder.read_tag().expect("tag");
    assert!(decoder.read_len_delimited().is_err());
}

#[test]
fn validate_entries_counts_non_empty_categories() {
    assert_eq!(validate_geosite(ATTR_FIXTURE).unwrap(), 2);
    // Entry with missing code (no field 1) and entry with empty code (field 1 len 0).
    let no_code = b"\x0a\x00\x0a\x02\x0a\x00";
    assert_eq!(validate_geosite(no_code).unwrap(), 0);
    assert_eq!(validate_geoip(no_code).unwrap(), 0);
    // GeoIP entry: code "CN" + 1.2.3.0/24 (field 1 = bytes[1,2,3,0], field 2 = varint 24).
    let geoip = b"\x0a\x0e\x0a\x02CN\x12\x08\x0a\x04\x01\x02\x03\x00\x10\x18";
    assert_eq!(validate_geoip(geoip).unwrap(), 1);
}
