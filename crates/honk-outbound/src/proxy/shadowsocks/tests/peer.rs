use super::*;
use crate::proxy::shadowsocks::aead2022::{AesBlock, TAG_LEN, unix_timestamp};

/// Independent SIP022 UDP server-side wire peer for the shared-association
/// tests; it frames both directions without the production session codec.
pub(in crate::proxy::shadowsocks) struct Peer2022 {
    method: &'static str,
    chacha: bool,
    psk: Vec<u8>,
}

/// One client datagram as the server sees it.
pub(in crate::proxy::shadowsocks) struct ClientPacket {
    pub(in crate::proxy::shadowsocks) session_id: u64,
    pub(in crate::proxy::shadowsocks) packet_id: u64,
    pub(in crate::proxy::shadowsocks) padding: usize,
    /// `address | payload`, padding already skipped.
    pub(in crate::proxy::shadowsocks) rest: Vec<u8>,
}

pub(in crate::proxy::shadowsocks) const METHODS_2022: [(&str, &str); 3] = [
    ("2022-blake3-aes-128-gcm", "AAECAwQFBgcICQoLDA0ODw=="),
    (
        "2022-blake3-aes-256-gcm",
        "AAECAwQFBgcICQoLDA0ODxAREhMUFRYXGBkaGxwdHh8=",
    ),
    (
        "2022-blake3-chacha20-poly1305",
        "AAECAwQFBgcICQoLDA0ODxAREhMUFRYXGBkaGxwdHh8=",
    ),
];

impl Peer2022 {
    pub(in crate::proxy::shadowsocks) fn new(method: &'static str) -> Self {
        Self {
            method,
            chacha: method.contains("chacha"),
            psk: if method.ends_with("128-gcm") {
                (0..16).collect()
            } else {
                (0..32).collect()
            },
        }
    }

    fn aes_ecb(&self) -> AesBlock {
        AesBlock::new(&self.psk).unwrap()
    }

    fn session_cipher(&self, session_id: &[u8]) -> AeadCipher {
        let mut material = self.psk.clone();
        material.extend_from_slice(session_id);
        let key = blake3::derive_key("shadowsocks 2022 session subkey", &material);
        AeadCipher::new(self.method, &key[..self.psk.len()]).unwrap()
    }

    pub(in crate::proxy::shadowsocks) fn open(&self, packet: &[u8]) -> ClientPacket {
        self.open_with_identities(packet, &[])
    }

    pub(in crate::proxy::shadowsocks) fn open_with_identities(
        &self,
        packet: &[u8],
        ids: &[Vec<u8>],
    ) -> ClientPacket {
        let (session_id, packet_id, body);
        if self.chacha {
            let plain = AeadCipher::new_xchacha20(&self.psk)
                .unwrap()
                .open(&packet[..24], &packet[24..])
                .unwrap();
            session_id = u64::from_be_bytes(plain[..8].try_into().unwrap());
            packet_id = u64::from_be_bytes(plain[8..16].try_into().unwrap());
            body = plain[16..].to_vec();
        } else {
            let mut header: [u8; 16] = packet[..16].try_into().unwrap();
            AesBlock::new(ids.first().unwrap_or(&self.psk))
                .unwrap()
                .decrypt(&mut header);
            for (i, key) in ids.iter().enumerate() {
                let mut eih: [u8; 16] = packet[16 + 16 * i..32 + 16 * i].try_into().unwrap();
                AesBlock::new(key).unwrap().decrypt(&mut eih);
                let next = ids.get(i + 1).unwrap_or(&self.psk);
                let hash = blake3::hash(next);
                for (j, byte) in eih.iter().enumerate() {
                    assert_eq!(
                        *byte,
                        hash.as_bytes()[j] ^ header[j],
                        "EIH key or XOR order"
                    );
                }
            }
            session_id = u64::from_be_bytes(header[..8].try_into().unwrap());
            packet_id = u64::from_be_bytes(header[8..].try_into().unwrap());
            body = self
                .session_cipher(&header[..8])
                .open(&header[4..], &packet[16 + 16 * ids.len()..])
                .unwrap();
        }
        assert_eq!(body[0], 0, "client header type");
        let padding = u16::from_be_bytes([body[9], body[10]]) as usize;
        ClientPacket {
            session_id,
            packet_id,
            padding,
            rest: body[11 + padding..].to_vec(),
        }
    }

    /// A server datagram with explicit header fields so tests can forge
    /// replays, stale timestamps and wrong sessions.
    #[allow(clippy::too_many_arguments)]
    pub(in crate::proxy::shadowsocks) fn seal_raw(
        &self,
        header_type: u8,
        timestamp: u64,
        client_session: u64,
        server_session: u64,
        packet_id: u64,
        padding: &[u8],
        rest: &[u8],
    ) -> Vec<u8> {
        let mut ids = [0u8; 16];
        ids[..8].copy_from_slice(&server_session.to_be_bytes());
        ids[8..].copy_from_slice(&packet_id.to_be_bytes());
        let mut body = Vec::new();
        if self.chacha {
            body.extend_from_slice(&ids);
        }
        body.push(header_type);
        body.extend_from_slice(&timestamp.to_be_bytes());
        body.extend_from_slice(&client_session.to_be_bytes());
        body.extend_from_slice(&(padding.len() as u16).to_be_bytes());
        body.extend_from_slice(padding);
        body.extend_from_slice(rest);
        if self.chacha {
            let mut nonce = [0u8; 24];
            rand::rng().fill_bytes(&mut nonce);
            let mut packet = nonce.to_vec();
            packet.extend_from_slice(
                &AeadCipher::new_xchacha20(&self.psk)
                    .unwrap()
                    .seal(&nonce, &body)
                    .unwrap(),
            );
            return packet;
        }
        let mut packet = ids;
        self.aes_ecb().encrypt(&mut packet);
        let mut packet = packet.to_vec();
        packet.extend_from_slice(
            &self
                .session_cipher(&ids[..8])
                .seal(&ids[4..], &body)
                .unwrap(),
        );
        packet
    }

    pub(in crate::proxy::shadowsocks) fn seal(
        &self,
        client: u64,
        server: u64,
        packet_id: u64,
        addr: &[u8],
        payload: &[u8],
    ) -> Vec<u8> {
        self.seal_raw(
            1,
            unix_timestamp(),
            client,
            server,
            packet_id,
            &[],
            &[addr, payload].concat(),
        )
    }

    /// Fixed bytes a client datagram carries around its payload, for an
    /// IPv4 destination on a port that draws no padding.
    pub(in crate::proxy::shadowsocks) fn client_overhead(&self) -> usize {
        let framing = if self.chacha { 24 + 16 } else { 16 };
        framing + 1 + 8 + 2 + 7 + TAG_LEN
    }

    pub(in crate::proxy::shadowsocks) fn server_overhead(&self) -> usize {
        let framing = if self.chacha { 24 + 16 } else { 16 };
        framing + 1 + 8 + 8 + 2 + 7 + TAG_LEN
    }
}
