// BLAKE2b-256 (RFC 7693) — salamander obfuscation key derivation.

const BLAKE2B_IV: [u64; 8] = [
    0x6a09e667f3bcc908,
    0xbb67ae8584caa73b,
    0x3c6ef372fe94f82b,
    0xa54ff53a5f1d36f1,
    0x510e527fade682d1,
    0x9b05688c2b3e6c1f,
    0x1f83d9abfb41bd6b,
    0x5be0cd19137e2179,
];

const BLAKE2B_SIGMA: [[usize; 16]; 12] = [
    [0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15],
    [14, 10, 4, 8, 9, 15, 13, 6, 1, 12, 0, 2, 11, 7, 5, 3],
    [11, 8, 12, 0, 5, 2, 15, 13, 10, 14, 3, 6, 7, 1, 9, 4],
    [7, 9, 3, 1, 13, 12, 11, 14, 2, 6, 5, 10, 4, 0, 15, 8],
    [9, 0, 5, 7, 2, 4, 10, 15, 14, 1, 11, 12, 6, 8, 3, 13],
    [2, 12, 6, 10, 0, 11, 8, 3, 4, 13, 7, 5, 15, 14, 1, 9],
    [12, 5, 1, 15, 14, 13, 4, 10, 0, 7, 6, 3, 9, 2, 8, 11],
    [13, 11, 7, 14, 12, 1, 3, 9, 5, 0, 15, 4, 8, 6, 2, 10],
    [6, 15, 14, 9, 11, 3, 0, 8, 12, 2, 13, 7, 1, 4, 10, 5],
    [10, 2, 8, 4, 7, 6, 1, 5, 15, 11, 9, 14, 3, 12, 13, 0],
    [0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15],
    [14, 10, 4, 8, 9, 15, 13, 6, 1, 12, 0, 2, 11, 7, 5, 3],
];

#[allow(clippy::many_single_char_names)]
fn blake2b_compress(h: &mut [u64; 8], m: &[u64; 16], t: u128, last: bool) {
    let mut v = [0u64; 16];
    v[..8].copy_from_slice(h);
    v[8..].copy_from_slice(&BLAKE2B_IV);
    v[12] ^= t as u64;
    v[13] ^= (t >> 64) as u64;
    if last {
        v[14] = !v[14];
    }
    for round in &BLAKE2B_SIGMA {
        #[inline(always)]
        fn g(v: &mut [u64; 16], a: usize, b: usize, c: usize, d: usize, x: u64, y: u64) {
            v[a] = v[a].wrapping_add(v[b]).wrapping_add(x);
            v[d] = (v[d] ^ v[a]).rotate_right(32);
            v[c] = v[c].wrapping_add(v[d]);
            v[b] = (v[b] ^ v[c]).rotate_right(24);
            v[a] = v[a].wrapping_add(v[b]).wrapping_add(y);
            v[d] = (v[d] ^ v[a]).rotate_right(16);
            v[c] = v[c].wrapping_add(v[d]);
            v[b] = (v[b] ^ v[c]).rotate_right(63);
        }
        g(&mut v, 0, 4, 8, 12, m[round[0]], m[round[1]]);
        g(&mut v, 1, 5, 9, 13, m[round[2]], m[round[3]]);
        g(&mut v, 2, 6, 10, 14, m[round[4]], m[round[5]]);
        g(&mut v, 3, 7, 11, 15, m[round[6]], m[round[7]]);
        g(&mut v, 0, 5, 10, 15, m[round[8]], m[round[9]]);
        g(&mut v, 1, 6, 11, 12, m[round[10]], m[round[11]]);
        g(&mut v, 2, 7, 8, 13, m[round[12]], m[round[13]]);
        g(&mut v, 3, 4, 9, 14, m[round[14]], m[round[15]]);
    }
    for i in 0..8 {
        h[i] ^= v[i] ^ v[i + 8];
    }
}

const BLOCK_LEN: usize = 128;
pub(in crate::proxy::hysteria2) const SALAMANDER_SALT_LEN: usize = 8;

fn block_words(block: &[u8; BLOCK_LEN]) -> [u64; 16] {
    let words = block.as_chunks::<8>().0;
    std::array::from_fn(|i| u64::from_le_bytes(words[i]))
}

fn blake2b_init() -> [u64; 8] {
    let mut h = BLAKE2B_IV;
    // RFC 7693 §2.5 parameter block: digest=32, key=0, fanout=1, depth=1.
    h[0] ^= 0x0101_0020;
    h
}

pub(super) struct Cipher {
    head: [u64; 8],
    tail: [u64; 16],
    tail_len: usize,
    total_len: u128,
}

impl std::fmt::Debug for Cipher {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("SalamanderCipher").finish_non_exhaustive()
    }
}

impl Cipher {
    pub(super) fn new(password: &[u8]) -> Self {
        let mut head = blake2b_init();
        let (blocks, tail) = password.as_chunks::<BLOCK_LEN>();
        for (i, block) in blocks.iter().enumerate() {
            blake2b_compress(
                &mut head,
                &block_words(block),
                (i as u128 + 1) * BLOCK_LEN as u128,
                false,
            );
        }
        let mut block = [0; BLOCK_LEN];
        block[..tail.len()].copy_from_slice(tail);
        Self {
            head,
            tail: block_words(&block),
            tail_len: tail.len(),
            total_len: password.len() as u128 + SALAMANDER_SALT_LEN as u128,
        }
    }

    fn key(&self, salt: [u8; SALAMANDER_SALT_LEN]) -> [u64; 4] {
        let mut h = self.head;
        let mut block = self.tail;
        let word = self.tail_len / 8;
        let shift = (self.tail_len % 8) * 8;
        let salt = u64::from_le_bytes(salt);
        block[word] |= salt << shift;
        if shift != 0 {
            let remaining = salt >> (64 - shift);
            if let Some(next) = block.get_mut(word + 1) {
                *next = remaining;
            } else {
                let spill = shift / 8;
                blake2b_compress(&mut h, &block, self.total_len - spill as u128, false);
                block = [0; 16];
                block[0] = remaining;
            }
        }
        blake2b_compress(&mut h, &block, self.total_len, true);
        [h[0], h[1], h[2], h[3]]
    }

    pub(super) fn seal(&self, salt: [u8; SALAMANDER_SALT_LEN], data: &[u8], out: &mut [u8]) {
        assert_eq!(out.len(), SALAMANDER_SALT_LEN + data.len());
        let (prefix, payload) = out.split_at_mut(SALAMANDER_SALT_LEN);
        prefix.copy_from_slice(&salt);
        let key = self.key(salt);
        let (src, tail) = data.as_chunks::<32>();
        let (dst, dst_tail) = payload.as_chunks_mut::<32>();
        for (src, dst) in src.iter().zip(dst) {
            *dst = xor_block(src, &key);
        }
        if !tail.is_empty() {
            let key = digest_bytes(&key);
            for ((dst, src), key) in dst_tail.iter_mut().zip(tail).zip(key) {
                *dst = src ^ key;
            }
        }
    }

    pub(super) fn open(&self, packet: &mut [u8]) -> Option<usize> {
        let len = packet.len().checked_sub(SALAMANDER_SALT_LEN)?;
        if len == 0 {
            return None;
        }
        let salt = *packet.first_chunk::<SALAMANDER_SALT_LEN>()?;
        let key = self.key(salt);
        let tail_start = len / 32 * 32;
        for i in (0..tail_start).step_by(32) {
            let input = packet[i + SALAMANDER_SALT_LEN..]
                .first_chunk::<32>()
                .unwrap();
            let decoded = xor_block(input, &key);
            packet[i..i + 32].copy_from_slice(&decoded);
        }
        if tail_start != len {
            let key = digest_bytes(&key);
            for (i, byte) in (tail_start..len).zip(key) {
                packet[i] = packet[i + SALAMANDER_SALT_LEN] ^ byte;
            }
        }
        Some(len)
    }
}

#[inline]
fn xor_block(src: &[u8; 32], key: &[u64; 4]) -> [u8; 32] {
    let words = src.as_chunks::<8>().0;
    digest_bytes(&std::array::from_fn(|i| {
        u64::from_le_bytes(words[i]) ^ key[i]
    }))
}

fn digest_bytes(words: &[u64; 4]) -> [u8; 32] {
    let mut out = [0; 32];
    for (dst, word) in out.as_chunks_mut::<8>().0.iter_mut().zip(words) {
        *dst = word.to_le_bytes();
    }
    out
}

/// BLAKE2b with a 32-byte digest and no key (what Go's `blake2b.Sum256`
/// computes, `salamander.go:50`).
#[cfg(test)]
pub(in crate::proxy::hysteria2) fn blake2b256(data: &[u8]) -> [u8; 32] {
    let mut h = blake2b_init();
    let mut t = 0u128;
    // Compress all full 128-byte blocks except the trailing chunk, which is
    // zero-padded into the final block and gets the finalization flag.
    let full_blocks = data.len() / BLOCK_LEN;
    let head_len = if data.len().is_multiple_of(BLOCK_LEN) && full_blocks > 0 {
        (full_blocks - 1) * BLOCK_LEN
    } else {
        full_blocks * BLOCK_LEN
    };
    let (head, tail) = data.split_at(head_len);
    for chunk in head.as_chunks::<BLOCK_LEN>().0 {
        t += BLOCK_LEN as u128;
        blake2b_compress(&mut h, &block_words(chunk), t, false);
    }
    let mut last_block = [0u8; BLOCK_LEN];
    last_block[..tail.len()].copy_from_slice(tail);
    t += tail.len() as u128;
    blake2b_compress(&mut h, &block_words(&last_block), t, true);
    digest_bytes(&[h[0], h[1], h[2], h[3]])
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn cached_password_matches_wire_hash_and_overlapping_xor() {
        let data: Vec<_> = (0..101).map(|i| i as u8).collect();
        let salt = [0x91, 0xc3, 0xff, 0x21, 0x85, 0x90, 0x44, 0x71];
        for len in 0..=384 {
            let password: Vec<_> = (0..len).map(|i| (i * 29) as u8).collect();
            let mut input = password.clone();
            input.extend(salt);
            let expected_key = blake2b256(&input);
            let cipher = Cipher::new(&password);
            let mut packet = vec![0; data.len() + SALAMANDER_SALT_LEN];
            cipher.seal(salt, &data, &mut packet);
            assert_eq!(&packet[..SALAMANDER_SALT_LEN], &salt);
            assert!(
                packet[SALAMANDER_SALT_LEN..]
                    .iter()
                    .enumerate()
                    .all(|(i, byte)| { *byte == data[i] ^ expected_key[i % expected_key.len()] }),
                "password length {len}"
            );
            assert_eq!(cipher.open(&mut packet), Some(data.len()));
            assert_eq!(&packet[..data.len()], data, "password length {len}");
        }
    }

    #[test]
    fn boundary_payload_lengths_short_open_and_debug_redaction() {
        let password = b"super-secret-salamander-psk";
        let cipher = Cipher::new(password);
        let salt = [0x12, 0x34, 0x56, 0x78, 0x9a, 0xbc, 0xde, 0xf0];
        let mut key_input = password.to_vec();
        key_input.extend(salt);
        let expected_key = blake2b256(&key_input);

        for payload_len in [0, 1, 7, 8, 31, 32, 33, 64, 101] {
            let data: Vec<u8> = (0..payload_len).map(|i| (i * 17 + 3) as u8).collect();
            let mut packet = vec![0u8; SALAMANDER_SALT_LEN + payload_len];
            cipher.seal(salt, &data, &mut packet);
            assert_eq!(&packet[..SALAMANDER_SALT_LEN], &salt);
            for (i, &byte) in packet[SALAMANDER_SALT_LEN..].iter().enumerate() {
                assert_eq!(
                    byte,
                    data[i] ^ expected_key[i % expected_key.len()],
                    "payload_len={payload_len}, offset={i}"
                );
            }
            if payload_len == 0 {
                assert_eq!(cipher.open(&mut packet), None);
            } else {
                assert_eq!(cipher.open(&mut packet), Some(payload_len));
                assert_eq!(&packet[..payload_len], data.as_slice());
            }
        }

        for short_len in 0..=SALAMANDER_SALT_LEN {
            let mut packet = vec![0xab; short_len];
            assert_eq!(cipher.open(&mut packet), None, "short_len={short_len}");
        }

        let secret = std::str::from_utf8(password).unwrap();
        let head0 = cipher.head[0].to_string();
        let tail0 = cipher.tail[0].to_string();
        for rendered in [format!("{cipher:?}"), format!("{cipher:#?}")] {
            assert!(!rendered.contains(secret));
            assert!(!rendered.contains(&head0));
            assert!(!rendered.contains(&tail0));
            assert!(!rendered.contains("tail"));
            assert!(rendered.contains("SalamanderCipher"));
        }
    }

    #[test]
    #[should_panic]
    fn seal_panics_on_mismatched_output_length() {
        let cipher = Cipher::new(b"password");
        let mut short = [0u8; SALAMANDER_SALT_LEN + 3];
        cipher.seal([0; SALAMANDER_SALT_LEN], b"four", &mut short);
    }
}
