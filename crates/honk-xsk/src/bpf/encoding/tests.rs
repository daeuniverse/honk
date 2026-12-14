use super::*;
use aya_obj::btf::Btf;

#[test]
fn gateway_function_btf_has_two_global_typed_entry_points() {
    use std::ffi::CStr;
    use std::mem::offset_of;
    assert_eq!(size_of::<FuncInfo>(), 8);
    assert_eq!(
        [
            offset_of!(FuncInfo, insn_off),
            offset_of!(FuncInfo, type_id)
        ],
        [0, 4]
    );
    let route = RoutingSubprog {
        insn_off: 37,
        input_size: 128,
        output_size: 376,
    };
    let bytes = build_gateway_btf(route.input_size, route.output_size);
    let btf = Btf::parse(&bytes, Default::default()).unwrap();
    let records = route.func_info();
    assert_eq!(
        records.map(|r| (r.insn_off, r.type_id)),
        [(0, 12), (37, 14)]
    );
    for (name, id) in [("honk_gw_main", 12), ("honk_gw_route", 14)] {
        assert_eq!(btf.id_by_type_name_kind(name, BtfKind::Func).unwrap(), id);
    }
    assert_eq!(u16::from_ne_bytes(bytes[..2].try_into().unwrap()), 0xeb9f);
    assert_eq!(&bytes[2..4], &[1, 0]);
    let word = |at: usize| u32::from_ne_bytes(bytes[at..at + 4].try_into().unwrap());
    assert_eq!((word(4), word(8), word(12)), (24, 0, word(16)));
    let end = 24 + word(12) as usize;
    let strings = &bytes[end..];
    assert_eq!(strings.len(), word(20) as usize);
    assert_eq!((strings.first(), strings.last()), (Some(&0), Some(&0)));
    let name = |off: u32| {
        CStr::from_bytes_until_nul(&strings[off as usize..])
            .unwrap()
            .to_str()
            .unwrap()
    };
    let (words, tail) = bytes[24..end].as_chunks::<4>();
    assert!(tail.is_empty());
    let types: Vec<_> = words.iter().copied().map(u32::from_ne_bytes).collect();
    assert_eq!(24 + 4 * types.len(), end);
    let mut cursor = types.as_slice();
    let mut record = |tag: &str, kind: u32, vlen: u32, size: u32, payload: usize| {
        let (r, rest) = cursor.split_at(3 + payload);
        cursor = rest;
        assert_eq!((name(r[0]), r[1], r[2]), (tag, (kind << 24) | vlen, size));
        &r[3..]
    };
    assert_eq!(record("int", 1, 0, 4, 1), [0x01000020]);
    assert_eq!(record("u32", 1, 0, 4, 1), [32]);
    assert_eq!(record("u64", 1, 0, 8, 1), [64]);
    for (id, count, tag) in [(4, 16, "honk_gw_in"), (7, 47, "honk_gw_out")] {
        assert_eq!(record("", 3, 0, 0, 3), [3, 2, count]);
        let member = record(tag, 4, 1, count * 8, 3);
        assert_eq!((name(member[0]), member[1], member[2]), ("words", id, 0));
        record("", 2, 0, id + 1, 0);
    }
    record("", 2, 0, 0, 0);
    let main = record("", 13, 1, 1, 2);
    assert_eq!((name(main[0]), main[1]), ("ctx", 10));
    record("honk_gw_main", 12, 1, 11, 0);
    let route = record("", 13, 3, 1, 6);
    assert_eq!(
        route
            .as_chunks::<2>()
            .0
            .iter()
            .map(|p| (name(p[0]), p[1]))
            .collect::<Vec<_>>(),
        [("input", 6), ("output", 9), ("ready", 2)]
    );
    record("honk_gw_route", 12, 1, 13, 0);
    assert!(cursor.is_empty());
}
