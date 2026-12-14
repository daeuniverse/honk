use super::*;
use crate::quic::engine::{
    driver::Shared,
    testutil::{CLIENT, Pipe, SERVER},
};

#[test]
fn complete_response_precedes_peer_close_in_the_same_receive_batch() {
    let mut p = Pipe::ready("response-and-close");
    let config = h3::Config::new().unwrap();
    let mut client = h3::Connection::with_transport(&mut p.client.conn, &config).unwrap();
    let mut server = h3::Connection::with_transport(&mut p.server, &config).unwrap();
    let headers = [
        Header::new(b":method", b"GET"),
        Header::new(b":scheme", b"https"),
        Header::new(b":authority", b"localhost"),
        Header::new(b":path", b"/"),
    ];
    let mut requests = Vec::new();
    for _ in 0..2 {
        let id = client
            .send_request(&mut p.client.conn, &headers, true)
            .unwrap();
        let (tx, rx) = oneshot::channel();
        p.client.requests.slots.insert(
            id,
            Slot {
                response: Default::default(),
                max: 16,
                send_finished: true,
                reply: tx,
            },
        );
        requests.push((id, rx));
    }
    p.client.h3 = Some(client);
    p.deliver_to_server();
    while server.poll(&mut p.server).is_ok() {}
    server
        .send_response(
            &mut p.server,
            requests[0].0,
            &[Header::new(b":status", b"200")],
            false,
        )
        .unwrap();
    server
        .send_body(&mut p.server, requests[0].0, b"good", true)
        .unwrap();
    let mut datagrams = Vec::new();
    let mut drain = |conn: &mut quiche::Connection| {
        let mut wire = [0; 1500];
        while let Ok((n, info)) = conn.send(&mut wire) {
            datagrams.push((
                wire[..n].to_vec(),
                quiche::RecvInfo {
                    from: info.from,
                    to: info.to,
                },
            ));
        }
    };
    drain(&mut p.server);
    p.server.close(true, 0, b"finished").unwrap();
    drain(&mut p.server);
    let count = datagrams.len();
    let bytes = datagrams.iter().map(|(b, _)| b.len()).sum();
    let shared = Shared {
        submit: Default::default(),
        core: parking_lot::Mutex::new(p.client),
        tx_wake: Default::default(),
        timer_changed: Default::default(),
        protocol_progress: Default::default(),
        remote: SERVER,
        local: CLIENT,
    };
    shared
        .receive(
            datagrams
                .iter_mut()
                .map(|(buf, info)| (buf.as_mut_slice(), *info)),
            bytes,
            count,
            1,
        )
        .unwrap();
    let response = requests[0].1.try_recv().unwrap().unwrap();
    assert_eq!(response.status, 200);
    assert_eq!(response.body, b"good");
    assert!(matches!(
        requests[1].1.try_recv().unwrap(),
        Err(H3Error::Connection(ConnectionError::ApplicationClosed {
            error_code: 0,
            ..
        }))
    ));
    assert!(matches!(
        shared.core.lock().close_reason(),
        Some(ConnectionError::ApplicationClosed { error_code: 0, .. })
    ));
}
