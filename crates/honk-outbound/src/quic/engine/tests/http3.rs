use super::{
    super::{error::H3Error, h3::H3Client, testutil::Peer},
    peer::*,
};
use bytes::Bytes;
use quiche::h3::{self, Event, Header, NameValue};
use std::{collections::HashMap, pin::pin, time::Duration};

fn headers(path: &[u8]) -> Vec<Header> {
    [
        (b":method".as_slice(), b"POST".as_slice()),
        (b":scheme", b"https"),
        (b":authority", b"localhost"),
        (b":path", path),
    ]
    .into_iter()
    .map(|(k, v)| Header::new(k, v))
    .collect()
}
fn field<'a>(headers: &'a [Header], name: &[u8]) -> &'a [u8] {
    headers.iter().find(|h| h.name() == name).unwrap().value()
}
fn server_h3(
    mut on: impl FnMut(&mut h3::Connection, &mut quiche::Connection) + Send + 'static,
) -> impl FnMut(&mut quiche::Connection) + Send + 'static {
    let mut h = None;
    move |c| {
        let h = h.get_or_insert_with(|| {
            h3::Connection::with_transport(c, &h3::Config::new().unwrap()).unwrap()
        });
        on(h, c);
    }
}

#[tokio::test]
async fn concurrent_doh_posts_and_hy2_auth_preserve_status_headers_and_body() {
    bounded(async {
        let mut requests = HashMap::<u64, (Vec<u8>, Vec<u8>)>::new();
        let mut finished = Vec::new();
        let server = Server::new(server_h3(move |h, c| {
            while let Ok((id, event)) = h.poll(c) {
                match event {
                    Event::Headers { list, .. } => {
                        assert_eq!(field(&list, b":method"), b"POST");
                        requests.insert(id, (field(&list, b":path").to_vec(), Vec::new()));
                    }
                    Event::Data => {
                        let mut buf = [0; 128];
                        while let Ok(n) = h.recv_body(c, id, &mut buf) {
                            requests
                                .get_mut(&id)
                                .unwrap()
                                .1
                                .extend_from_slice(&buf[..n]);
                        }
                    }
                    Event::Finished => finished.push(id),
                    _ => (),
                }
            }
            if finished.len() == 3 {
                for id in finished.drain(..).rev() {
                    let (path, body) = requests.remove(&id).unwrap();
                    let auth = path == b"/auth";
                    h.send_response(
                        c,
                        id,
                        &[
                            Header::new(b":status", if auth { b"233" } else { b"200" }),
                            Header::new(b"hysteria-udp", b"true"),
                        ],
                        auth,
                    )
                    .unwrap();
                    if !auth {
                        assert_eq!(path, b"/dns-query");
                        h.send_body(c, id, &body, true).unwrap();
                    }
                }
            }
        }))
        .await;
        let conn = connect(server.addr, settings("h3-mux", Default::default())).await;
        let h = H3Client::new(conn.clone()).unwrap();
        let dns = headers(b"/dns-query");
        let auth = headers(b"/auth");
        let (a, b, hy) = tokio::join!(
            h.send_request(&dns, Bytes::from_static(b"dns-wire-a"), 10),
            h.send_request(&dns, Bytes::from_static(b"dns-wire-bb"), 11),
            h.send_request(&auth, Bytes::new(), 0)
        );
        let (a, b, hy) = (a.unwrap(), b.unwrap(), hy.unwrap());
        assert_eq!((a.status, b.status, hy.status), (200, 200, 233));
        assert_eq!(a.body, b"dns-wire-a");
        assert_eq!(b.body, b"dns-wire-bb");
        assert_eq!(field(&hy.headers, b"hysteria-udp"), b"true");
        assert!(conn.shutdown(Duration::from_secs(1)).await);
    })
    .await;
}

#[tokio::test]
async fn goaway_rejects_cutoff_and_new_requests_but_not_the_older_stream() {
    bounded(async {
        let mut seen = std::collections::BTreeSet::new();
        let server = Server::new(server_h3(move |h, c| {
            while let Ok((id, event)) = h.poll(c) {
                if matches!(event, Event::Headers { .. }) && seen.insert(id) && seen.len() == 2 {
                    assert_eq!(seen, [0, 4].into());
                    h.send_goaway(c, 4).unwrap();
                    h.send_response(c, 0, &[Header::new(b":status", b"200")], true)
                        .unwrap();
                }
            }
        }))
        .await;
        let conn = connect(
            server.addr,
            settings("h3-goaway-driver", Default::default()),
        )
        .await;
        let h = H3Client::new(conn.clone()).unwrap();
        let hdr = headers(b"/dns-query");
        let (a, b) = tokio::join!(biased;
            h.send_request(&hdr, Bytes::new(), 0),
            h.send_request(&hdr, Bytes::new(), 0)
        );
        assert_eq!(a.unwrap().status, 200);
        assert!(matches!(b, Err(H3Error::GoAway)));
        assert!(matches!(
            h.send_request(&hdr, Bytes::new(), 0).await,
            Err(H3Error::GoAway)
        ));
        assert!(conn.close_reason().is_none());
        assert!(conn.shutdown(Duration::from_secs(1)).await);
    })
    .await;
}

#[tokio::test]
async fn cancelled_request_resets_and_stops_at_peer_with_h3_request_cancelled() {
    bounded(async {
        let (seen, mut received) = tokio::sync::mpsc::unbounded_channel();
        let (observed, mut codes) = tokio::sync::mpsc::unbounded_channel();
        let mut stream = None;
        let mut peer = Peer::new();
        peer.config.set_initial_max_stream_data_bidi_remote(256);
        let server = Server::with(
            peer,
            None,
            server_h3(move |h, c| {
                while let Ok((id, event)) = h.poll(c) {
                    match event {
                        Event::Headers { .. } => {
                            stream = Some(id);
                            let _ = seen.send(id);
                        }
                        Event::Reset(code) => {
                            let _ = observed.send(("RESET_STREAM", code));
                        }
                        _ => (), // Leave the request body flow-controlled so both halves are still open.
                    }
                }
                if let Some(id) = stream
                    && let Err(quiche::Error::StreamStopped(code)) = c.stream_capacity(id)
                {
                    let _ = observed.send(("STOP_SENDING", code));
                }
            }),
        )
        .await;
        let conn = connect(server.addr, settings("h3-cancel", Default::default())).await;
        let h = H3Client::new(conn.clone()).unwrap();
        let hdr = headers(b"/dns-query");
        {
            let mut request = pin!(h.send_request(&hdr, Bytes::from(vec![42; 8192]), 512));
            tokio::select! {
                r = &mut request => panic!("request completed: {r:?}"),
                id = received.recv() => assert_eq!(id, Some(0)),
            }
        }
        let mut wire = Vec::new();
        for _ in 0..2 {
            wire.push(
                tokio::time::timeout(Duration::from_secs(2), codes.recv())
                    .await
                    .expect("peer did not receive both cancellation frames")
                    .unwrap(),
            );
        }
        wire.sort_unstable();
        assert_eq!(wire, [("RESET_STREAM", 0x10c), ("STOP_SENDING", 0x10c)]);
        assert!(conn.close_reason().is_none());
        assert!(conn.shutdown(Duration::from_secs(1)).await);
    })
    .await;
}

#[tokio::test]
async fn oversized_response_fails_only_that_request() {
    bounded(async {
        let server = Server::new(server_h3(|h, c| {
            while let Ok((id, event)) = h.poll(c) {
                if let Event::Headers { list, .. } = event {
                    let status = Header::new(b":status", b"200");
                    if field(&list, b":path") == b"/declared" {
                        h.send_response(
                            c,
                            id,
                            &[status, Header::new(b"content-length", b"4")],
                            false,
                        )
                        .unwrap();
                    } else {
                        h.send_response(c, id, &[status], false).unwrap();
                        h.send_body(c, id, b"four", true).unwrap();
                    }
                }
            }
        }))
        .await;
        let conn = connect(server.addr, settings("h3-limit", Default::default())).await;
        let h = H3Client::new(conn.clone()).unwrap();
        let declared = headers(b"/declared");
        let result = tokio::time::timeout(
            Duration::from_secs(1),
            h.send_request(&declared, Bytes::new(), 3),
        )
        .await
        .expect("oversized Content-Length must be rejected without waiting for body bytes");
        assert!(matches!(result, Err(H3Error::BodyLimit(4))));
        let hdr = headers(b"/dns-query");
        assert!(matches!(
            h.send_request(&hdr, Bytes::new(), 3).await,
            Err(H3Error::BodyLimit(4))
        ));
        assert_eq!(
            h.send_request(&hdr, Bytes::new(), 4).await.unwrap().body,
            b"four"
        );
        assert!(conn.shutdown(Duration::from_secs(1)).await);
    })
    .await;
}

#[tokio::test]
async fn content_length_validates_ows_digits_and_all_fields_on_one_connection() {
    const VALUES: &[&[&[u8]]] = &[
        &[b" \t4\t"],
        &[b"+4"],
        &[b"\r4"],
        &[b"4\n"],
        &[b""],
        &[b"18446744073709551616"],
        &[b"4", b"5"],
        &[b"5", b"4"],
        &[b"4", b" 04\t"],
        &[b"-4"],
        &[b"4 0"],
        &[b"4\x0c"],
        &[b"4,4"],
        &[b"4", b"+4"],
    ];
    bounded(async {
        let server = Server::new(server_h3(|h, c| {
            while let Ok((id, event)) = h.poll(c) {
                let Event::Headers { list, .. } = event else {
                    continue;
                };
                let index: usize = std::str::from_utf8(&field(&list, b":path")[1..])
                    .unwrap()
                    .parse()
                    .unwrap();
                let mut headers = vec![Header::new(b":status", b"200")];
                headers.extend(
                    VALUES[index]
                        .iter()
                        .map(|v| Header::new(b"content-length", v)),
                );
                h.send_response(c, id, &headers, false).unwrap();
                if field(&list, b"x-body") == b"yes" {
                    h.send_body(c, id, b"four", true).unwrap();
                }
            }
        }))
        .await;
        let conn = connect(server.addr, settings("h3-length", Default::default())).await;
        let h = H3Client::new(conn.clone()).unwrap();
        let request = |index, max, body| {
            let h = &h;
            async move {
                let mut hdr = headers(format!("/{index}").as_bytes());
                hdr.push(Header::new(b"x-body", if body { b"yes" } else { b"no" }));
                h.send_request(&hdr, Bytes::new(), max).await
            }
        };
        assert!(
            matches!(request(0, 3, false).await, Err(H3Error::BodyLimit(4))),
            "OWS length must be checked before DATA"
        );
        for index in 1..VALUES.len() {
            if index == 8 {
                assert_eq!(request(index, 4, true).await.unwrap().body, b"four");
            } else {
                assert!(
                    matches!(request(index, 4, false).await, Err(H3Error::Protocol(_))),
                    "malformed length at index {index}"
                );
            }
        }
        assert_eq!(request(0, 4, true).await.unwrap().body, b"four");
        assert!(conn.shutdown(Duration::from_secs(1)).await);
    })
    .await;
}

#[tokio::test]
async fn early_success_retires_unfinished_upload() {
    bounded(async {
        let (reset, observed) = tokio::sync::oneshot::channel();
        let mut reset = Some(reset);
        let mut peer = Peer::new();
        peer.config.set_initial_max_streams_bidi(1);
        peer.config.set_initial_max_stream_data_bidi_remote(256);
        let server = Server::with(
            peer,
            None,
            server_h3(move |h, c| {
                while let Ok((id, event)) = h.poll(c) {
                    match event {
                        Event::Headers { .. } => {
                            h.send_response(c, id, &[Header::new(b":status", b"200")], false)
                                .unwrap();
                            h.send_body(c, id, b"ok", true).unwrap();
                        }
                        Event::Reset(code) => reset.take().unwrap().send(code).unwrap(),
                        _ => (),
                    }
                }
            }),
        )
        .await;
        let conn = connect(
            server.addr,
            settings("h3-early-success", Default::default()),
        )
        .await;
        let h = H3Client::new(conn.clone()).unwrap();
        let hdr = headers(b"/dns-query");
        let response = h
            .send_request_observed(&hdr, Bytes::from_static(&[b'x'; 512]), 2, || {
                panic!("incomplete upload was reported as sent")
            })
            .await
            .unwrap();
        assert_eq!(response.status, 200);
        assert_eq!(response.body, b"ok");
        let code = tokio::time::timeout(Duration::from_secs(1), observed)
            .await
            .expect("early response left the request upload open")
            .unwrap();
        assert_eq!(code, 0x10c);
        assert_eq!(
            h.send_request(&hdr, Bytes::new(), 2).await.unwrap().body,
            b"ok"
        );
        assert!(conn.shutdown(Duration::from_secs(1)).await);
    })
    .await;
}

#[tokio::test]
async fn stopped_upload_still_receives_early_response() {
    bounded(async {
        let (reset, observed) = tokio::sync::oneshot::channel();
        let mut reset = Some(reset);
        let mut request_id = None;
        let mut peer = Peer::new();
        peer.config.set_initial_max_stream_data_bidi_remote(256);
        let server = Server::with(
            peer,
            None,
            server_h3(move |h, c| {
                while let Ok((id, event)) = h.poll(c) {
                    if let Event::Headers { list, .. } = event {
                        if field(&list, b":path") == b"/dns-query" {
                            request_id = Some(id);
                            c.stream_shutdown(id, quiche::Shutdown::Read, 0x100)
                                .unwrap();
                        } else {
                            h.send_response(
                                c,
                                request_id.take().unwrap(),
                                &[Header::new(b":status", b"413")],
                                true,
                            )
                            .unwrap();
                            h.send_response(c, id, &[Header::new(b":status", b"200")], true)
                                .unwrap();
                        }
                    }
                }
                if let Some(id) = request_id
                    && c.stream_finished(id)
                    && let Some(reset) = reset.take()
                {
                    let _ = reset.send(());
                }
            }),
        )
        .await;
        let conn = connect(server.addr, settings("h3-early-stop", Default::default())).await;
        let h = H3Client::new(conn.clone()).unwrap();
        let hdr = headers(b"/dns-query");
        let mut request = pin!(h.send_request_observed(
            &hdr,
            Bytes::from_static(&[b'x'; 512]),
            0,
            || panic!("stopped upload was reported as sent")
        ));
        // Do not ask the peer to send final headers until the upload has seen STOP_SENDING.
        tokio::select! {
            biased;
            result = &mut request => panic!("request completed without final headers: {result:?}"),
            reset = observed => reset.unwrap(),
        }
        let hdr = headers(b"/next");
        let (response, next) = tokio::join!(request, h.send_request(&hdr, Bytes::new(), 0));
        assert_eq!(response.unwrap().status, 413);
        assert_eq!(next.unwrap().status, 200);
        assert!(conn.shutdown(Duration::from_secs(1)).await);
    })
    .await;
}
