use super::*;
use honk_dns::{
    executor::{
        ExchangeError, ExchangeReply, ExchangeRequest, Promotion, QueryInput, Source,
        UpstreamExchange,
    },
    query::DnsRequestMeta,
};
use std::{
    net::{Ipv6Addr, SocketAddrV6},
    time::Duration,
};

struct Unavailable;
impl Promotion for Unavailable {
    fn promote(self) {
        unreachable!()
    }
}
impl UpstreamExchange for Unavailable {
    type Promotion = Unavailable;
    async fn exchange(
        &self,
        _: ExchangeRequest<'_>,
    ) -> Result<ExchangeReply<Unavailable>, ExchangeError> {
        Err(ExchangeError::Timeout)
    }
}

#[tokio::test(start_paused = true)]
async fn strict_restore_hits_fresh_then_stale_without_crossing_keys() {
    let dir = tempfile::tempdir().unwrap();
    let db = test_db(&dir);
    let p = pipeline(600);
    let (key, response, _) = fixture(IngressProfile::Internal, "first");
    let mut put = row(key.clone(), response.into(), unix_now() + 40);
    put.view = WinningView {
        prefer: PreferMode::Ipv4,
        project: false,
    };
    let writer = DnsCachePersister::spawn(db.clone());
    writer.enqueue(put);
    writer.shutdown().await.unwrap();
    let cache = fresh_cache(16);
    let restart = DnsCachePersister::spawn(db);
    assert_eq!(restart.restore(cache.clone(), p.clone()).await.unwrap(), 1);
    let mut wire = key.identity.canonical_wire().to_vec();
    wire[..2].copy_from_slice(&0x1234u16.to_be_bytes());
    let input = QueryInput {
        forced: Some("first"),
        ..QueryInput::new(&wire, IngressProfile::Internal)
    };
    let hit = p
        .execute(&Unavailable, &cache, input, &mut Default::default())
        .await
        .unwrap();
    assert_eq!(hit.source, Source::Cache);
    assert_eq!(&hit.rendered[..2], &[0x12, 0x34]);
    assert_eq!(hit.answer.resolver.as_ref(), "first");
    assert_eq!(hit.answer.winning_view.encode(), [1, 0]);
    assert_eq!(hit.projection, ProjectionPermission::Retain);
    assert!(
        p.execute(
            &Unavailable,
            &cache,
            QueryInput {
                forced: Some("second"),
                ..input
            },
            &mut Default::default()
        )
        .await
        .is_err()
    );
    assert!(
        p.execute(
            &Unavailable,
            &cache,
            QueryInput {
                ingress: IngressProfile::Tcp,
                ..input
            },
            &mut Default::default()
        )
        .await
        .is_err()
    );
    let mut flags = wire.clone();
    flags[3] ^= 0x10;
    assert!(
        p.execute(
            &Unavailable,
            &cache,
            QueryInput {
                wire: &flags,
                ..input
            },
            &mut Default::default()
        )
        .await
        .is_err()
    );
    tokio::time::advance(Duration::from_secs(39)).await;
    let refresh = p
        .execute(&Unavailable, &cache, input, &mut Default::default())
        .await
        .unwrap();
    assert!(refresh.refresh.is_some());
    drop(refresh);
    tokio::time::advance(Duration::from_secs(2)).await;
    let stale = p
        .execute(&Unavailable, &cache, input, &mut Default::default())
        .await
        .unwrap();
    assert_eq!(stale.source, Source::Stale);
    assert_eq!(stale.answer.winning_view.encode(), [1, 0]);
    restart.shutdown().await.unwrap();
}

#[test]
fn ipv6_scope_flowinfo_and_resolve_id_are_key_material_but_view_is_not() {
    let p = pipeline(600);
    let (_, response, q) = fixture(IngressProfile::Tcp, "default");
    let id = p.request_id(&q, "example.com").unwrap();
    let key = |scope, flow| {
        p.cache_key(
            &q,
            id,
            DnsRequestMeta::new(
                None,
                Some(
                    SocketAddrV6::new("fe80::53".parse::<Ipv6Addr>().unwrap(), 53, flow, scope)
                        .into(),
                ),
            ),
        )
        .unwrap()
    };
    let base = key(3, 4);
    let mut put = row(base.clone(), response.into(), unix_now() + 120);
    put.leaf = "asis".into();
    let encoded = codec::encode(&put);
    let (restored, _) = codec::decode(&encoded.suffix, &encoded.bytes, &p, unix_now()).unwrap();
    assert_eq!(restored, base);
    for other in [
        key(5, 4),
        key(3, 7),
        CacheKey {
            asis_dst: None,
            ..base.clone()
        },
        CacheKey {
            resolve_cache_id: p.resolve_cache_id("default").unwrap(),
            ..base
        },
    ] {
        assert_ne!(codec::key_suffix(&other), encoded.suffix);
    }
    put.view.project = false;
    assert_eq!(codec::encode(&put).suffix, encoded.suffix);
}

#[tokio::test]
async fn old_version_wrong_policy_invalid_view_expiry_and_hash_are_counted() {
    let dir = tempfile::tempdir().unwrap();
    let db = test_db(&dir);
    let p = pipeline(600);
    let mut rows = vec![];
    for (i, tag) in ["default", "first", "second", "old", "new"]
        .into_iter()
        .enumerate()
    {
        let (mut k, w, _) = fixture(IngressProfile::Internal, tag);
        if i == 1 {
            let q = QueryContext::parse(k.identity.canonical_wire()).unwrap();
            k.identity = KeyIdentity::new(&q, pipeline(601).policy);
        }
        let put = row(
            k,
            w.clone().into(),
            if i == 3 {
                unix_now() - 1
            } else {
                unix_now() + 60
            },
        );
        let mut e = codec::encode(&put);
        match i {
            0 => e.bytes[4] = 2,
            2 => {
                let at = e.bytes.len() - w.len() - put.leaf.len() - 4 - 1 - 2;
                e.bytes[at] = 0xff;
            }
            4 => e.suffix = "bad hash".into(),
            _ => {}
        }
        rows.push((e.suffix, unix_now() + 90, e.bytes));
    }
    db.write_dns(rows).unwrap();
    let actor = DnsCachePersister::spawn(db);
    assert_eq!(actor.restore(fresh_cache(16), p).await.unwrap(), 0);
    let c = actor.counters();
    assert_eq!(
        (c.version_mismatch, c.policy_mismatch, c.corrupt, c.stale),
        (1, 1, 2, 1)
    );
    actor.shutdown().await.unwrap();
}

#[test]
fn legacy_synthetic_nodata_stays_rejected_after_restore() {
    let p = pipeline(600);
    let (k, _, q) = fixture(IngressProfile::Internal, "default");
    let w = honk_dns::response::make_error_response(&q, 0);
    let mut put = row(k, w.into(), unix_now() + 60);
    let positive = codec::encode(&put);
    put.status = OutcomeStatus::Rejected;
    let rejected = codec::encode(&put);
    assert_eq!(positive.suffix, rejected.suffix);
    assert_eq!(
        codec::decode(&positive.suffix, &positive.bytes, &p, unix_now())
            .unwrap()
            .1
            .projection,
        ProjectionPermission::ClearFamily
    );
    let (_, r) = codec::decode(&rejected.suffix, &rejected.bytes, &p, unix_now()).unwrap();
    assert_eq!(r.status, OutcomeStatus::Rejected);
    assert_eq!(r.projection, ProjectionPermission::Retain);
}

#[test]
fn accepted_history_rejects_nonzero_full_rcodes() {
    let p = pipeline(600);
    let (key, mut wire, _) = fixture(IngressProfile::Internal, "first");
    wire[11] = 1;
    let opt = wire.len();
    wire.extend_from_slice(&[0, 0, 41, 4, 208, 0, 0, 0, 0, 0, 0]);
    for code in [0u16, 1, 4, 5, 16] {
        wire[3] = (wire[3] & 0xf0) | (code as u8 & 15);
        wire[opt + 5] = (code >> 4) as u8;
        assert_eq!(honk_dns::response::response_rcode(&wire), Ok(code));
        let encoded = codec::encode(&row(key.clone(), wire.clone().into(), unix_now() + 300));
        let result = codec::decode(&encoded.suffix, &encoded.bytes, &p, unix_now());
        if code == 0 {
            assert!(result.is_ok());
        } else {
            assert!(
                matches!(result, Err(codec::DecodeError::Corrupt)),
                "accepted historical RCODE {code}"
            );
        }
    }
}
#[test]
fn reload_fences_each_restore_row_even_if_policy_returns() {
    let cache = fresh_cache(8);
    let p = pipeline(600);
    let epoch = cache.epoch();
    assert_eq!(
        cache.restore_if_current(epoch, p.policy, || None),
        Some(false)
    );
    cache.publish_policy(Some(pipeline(601).policy));
    assert_eq!(
        cache.restore_if_current(cache.epoch(), p.policy, || panic!(
            "decoded after policy change"
        )),
        None
    );
    cache.publish_policy(Some(p.policy));
    assert_eq!(
        cache.restore_if_current(epoch, p.policy, || panic!("decoded after epoch change")),
        None
    );
}
