//! Carrier-free SS records. A read ends at each prologue boundary; the body
//! can then open a whole batch, retaining a length across partial payloads.
use super::super::{
    aead2022::{HEADER_TYPE_SERVER, NONCE_LEN, TAG_LEN, unix_timestamp},
    increment_nonce,
};
use super::*;
use anyhow::ensure;
use std::io::{IoSlice, IoSliceMut, Read, Write};
use std::time::Instant;

#[derive(Clone, Copy)]
pub(in crate::proxy::shadowsocks) enum Stage {
    LegacySalt(CipherKind, [u8; 32]),
    Salt2022(CipherKind, [u8; 32], [u8; 32]),
    Fixed2022([u8; 32], usize),
    First2022(usize),
    Body,
}
use Stage::*;

pub struct Codec {
    stage: Stage,
    pub(crate) peer_authenticated: bool,
    send_cipher: AeadCipher,
    pub(super) send_nonce: [u8; NONCE_LEN],
    pub(super) send_buf: Vec<u8>,
    pub(super) send_off: usize,
    pub(super) recv_cipher: Option<AeadCipher>,
    pub(super) recv_nonce: [u8; NONCE_LEN],
    pub(super) recv_pending_len: Option<u16>,
    recv_err: Option<io::Error>,
    pub(super) recv_buf: Vec<u8>,
    pub(super) plain_start: usize,
    pub(super) plain_end: usize,
    pub(super) carry_start: usize,
    pub(super) carry: usize,
    credit: Option<honk_quota::MemoryCharge>,
    arrival: Option<(Instant, bool)>,
}

fn invalid(e: anyhow::Error) -> io::Error {
    io::Error::new(io::ErrorKind::InvalidData, crate::proxy::NodeFailure(e))
}

impl Codec {
    pub(super) fn new(send_cipher: AeadCipher, send_nonce: [u8; NONCE_LEN], stage: Stage) -> Self {
        Self {
            stage,
            peer_authenticated: false,
            send_cipher,
            send_nonce,
            send_buf: Vec::new(),
            send_off: 0,
            recv_cipher: None,
            recv_nonce: [0; NONCE_LEN],
            recv_pending_len: None,
            recv_err: None,
            recv_buf: Vec::new(),
            plain_start: 0,
            plain_end: 0,
            carry_start: 0,
            carry: 0,
            credit: None,
            arrival: None,
        }
    }

    fn seal(&mut self, plain: &[u8], out: &mut Vec<u8>) -> io::Result<()> {
        seal_chunks_into(&self.send_cipher, &mut self.send_nonce, plain, out)
            .map_err(io::Error::other)
    }

    pub(super) fn seal_pending(&mut self, plain: &[u8]) -> io::Result<()> {
        let mut buf = std::mem::take(&mut self.send_buf);
        buf.reserve_exact(SEND_BUF_CAP);
        self.seal(plain, &mut buf)?;
        self.send_buf = buf;
        Ok(())
    }

    fn boundary(&self) -> Option<usize> {
        Some(match &self.stage {
            LegacySalt(kind, _) | Salt2022(kind, ..) => kind.key_len(),
            Fixed2022(_, len) => 11 + len + TAG_LEN,
            First2022(n) => n + TAG_LEN,
            Body => return None,
        })
    }

    fn prologue(&mut self, buf: &mut [u8]) -> anyhow::Result<()> {
        let len = buf.len();
        self.stage = match self.stage {
            LegacySalt(kind, master) => {
                let mut key = [0; 32];
                hkdf_sha1_derive(&master[..len], buf, &mut key[..len]);
                self.recv_cipher = Some(kind.keyed(&key[..len])?);
                Body
            }
            Salt2022(kind, psk, echo) => {
                let key = super::super::Ss2022Method::session_subkey_with(&psk[..len], buf);
                self.recv_cipher = Some(kind.keyed(&key)?);
                Fixed2022(echo, len)
            }
            Fixed2022(..) | First2022(_) => {
                let n = self
                    .recv_cipher
                    .as_ref()
                    .unwrap()
                    .open_in_place(&self.recv_nonce, buf)
                    .map_err(|e| anyhow::anyhow!(e))?;
                increment_nonce(&mut self.recv_nonce);
                if let Fixed2022(salt, len) = self.stage {
                    ensure!(
                        buf[0] == HEADER_TYPE_SERVER,
                        "bad response header type {}",
                        buf[0]
                    );
                    let ts = u64::from_be_bytes(buf[1..9].try_into().unwrap());
                    ensure!(
                        unix_timestamp().abs_diff(ts) <= 30,
                        "bad response timestamp"
                    );
                    ensure!(
                        buf[9..n - 2] == salt[..len],
                        "response request-salt mismatch"
                    );
                    First2022(u16::from_be_bytes([buf[n - 2], buf[n - 1]]) as usize)
                } else {
                    self.plain_end = n;
                    Body
                }
            }
            Body => unreachable!(),
        };
        Ok(())
    }

    pub fn check_error(&mut self) -> io::Result<()> {
        if let Some(err) = self.recv_err.take() {
            self.carry = 0;
            self.recv_pending_len = None;
            return Err(err);
        }
        Ok(())
    }

    pub(super) fn eof(&self) -> io::Result<()> {
        if self.carry != 0 || self.boundary().is_some() {
            return Err(io::ErrorKind::UnexpectedEof.into());
        }
        Ok(())
    }

    pub(super) fn space<'a>(&self, buf: &'a mut [u8]) -> &'a mut [u8] {
        let end = buf.len().min(self.boundary().unwrap_or(buf.len()));
        &mut buf[self.carry..end]
    }

    pub(super) fn decode<const STAGED: bool>(&mut self, buf: &mut [u8]) -> io::Result<()> {
        if let Some(end) = self.boundary() {
            self.carry = buf.len();
            if self.carry == end {
                self.carry = 0;
                self.prologue(buf).map_err(invalid)?;
            }
        } else {
            (
                self.plain_start,
                self.plain_end,
                self.carry_start,
                self.carry,
            ) = decrypt_batch::<STAGED>(
                self.recv_cipher.as_ref().unwrap(),
                &mut self.recv_nonce,
                &mut self.recv_pending_len,
                buf,
                TAG_LEN,
                &mut self.recv_err,
            )
            .map_err(invalid)?;
            #[cfg(test)]
            if STAGED && self.carry_start != buf.len() - self.carry {
                super::super::tests::CARRY_COMPACTION
                    .set(super::super::tests::CARRY_COMPACTION.get() + self.carry);
            }
        }
        self.peer_authenticated |= self.plain_end != 0;
        Ok(())
    }

    pub fn pending(&self) -> usize {
        self.plain_end - self.plain_start
    }

    pub(super) fn consume(&mut self, n: usize) {
        assert!(n <= self.pending());
        self.plain_start += n;
        if self.pending() == 0 {
            if self.carry != 0 && self.carry_start != 0 {
                self.recv_buf
                    .copy_within(self.carry_start..self.carry_start + self.carry, 0);
                #[cfg(test)]
                super::super::tests::DRAIN_SHIFT
                    .set(super::super::tests::DRAIN_SHIFT.get() + self.carry);
            }
            self.plain_start = 0;
            self.plain_end = 0;
            self.carry_start = 0;
        }
    }
}

impl std::fmt::Debug for Codec {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("SS")
    }
}

impl Codec {
    pub fn buffered(&self) -> usize {
        self.recv_buf.capacity() + self.send_buf.capacity()
    }
    pub fn claim(&mut self, credit: honk_quota::MemoryCharge) {
        self.credit = Some(credit);
        self.cool();
    }
    fn cool(&mut self) {
        if self.pending() + self.carry == 0 {
            self.recv_buf = Vec::new();
        }
        if !self.tail() {
            self.send_buf = Vec::new();
            self.send_off = 0;
        }
        let bytes = self.buffered();
        self.credit.as_mut().unwrap().shrink_to(bytes);
    }
    fn reserve(&mut self, n: usize) -> io::Result<()> {
        self.credit
            .as_mut()
            .unwrap()
            .try_grow(n)
            .then_some(())
            .ok_or_else(|| {
                io::Error::new(
                    io::ErrorKind::OutOfMemory,
                    crate::LocalRefusal::InboundBudget,
                )
            })
    }
    pub fn tail(&self) -> bool {
        self.send_off < self.send_buf.len()
    }
    pub fn flush_tail(&mut self, mut socket: &std::net::TcpStream) -> io::Result<usize> {
        let n = socket.write(&self.send_buf[self.send_off..])?;
        self.send_off += n;
        self.cool();
        Ok(n)
    }
    /// Accepted plaintext and whether a positive short write needs an ET re-poll.
    pub fn send(
        &mut self,
        mut socket: &std::net::TcpStream,
        parts: &[IoSlice<'_>],
        buf: &mut [u8],
        out: &mut Vec<u8>,
    ) -> io::Result<(usize, bool)> {
        debug_assert!(!self.tail());
        let mut plain = &mut buf[..RELAY_BATCH];
        let mut n = 0;
        for p in parts {
            n += plain.write(p)?;
        }
        self.seal(&buf[..n], out)?;
        let sent = loop {
            match socket.write(out) {
                Ok(0) => return Err(io::ErrorKind::WriteZero.into()),
                Ok(k) => break k,
                Err(e) if e.kind() == io::ErrorKind::WouldBlock => break 0,
                Err(e) if e.kind() == io::ErrorKind::Interrupted => continue,
                Err(e) => return Err(e),
            }
        };
        if sent < out.len() {
            self.reserve(out.len() - sent)?;
            self.send_buf = out[sent..].to_vec();
        }
        Ok((n, sent != 0 && self.tail()))
    }
    // Stack credit may arrive after the next upload. Date the whole batch once.
    pub fn arrival(&mut self, now: Instant, after_upload: bool) -> (Instant, bool) {
        *self
            .arrival
            .get_or_insert_with(|| (now.max(Instant::now()), after_upload))
    }
    pub fn has_runnable_input(&self) -> bool {
        self.pending() != 0 || self.recv_err.is_some()
    }
    pub fn receive(
        &mut self,
        mut socket: &std::net::TcpStream,
        scratch: &mut [u8],
    ) -> io::Result<usize> {
        self.check_error()?;
        debug_assert_eq!(self.pending(), 0);
        let mut owned = std::mem::take(&mut self.recv_buf);
        let buf = if owned.is_empty() {
            scratch
        } else {
            &mut owned[..]
        };
        // An incomplete record already owns 72 KiB. Append there rather
        // than trying to finish a 65,569-byte record in the 64 KiB slab.
        let result = socket.read(self.space(buf));
        if let Ok(n) = result {
            if n == 0 {
                self.eof()?;
            } else {
                self.decode::<true>(&mut buf[..self.carry + n])?;
            }
        }
        self.recv_buf = owned;
        result
    }
    pub fn scatter(&self, scratch: &[u8], spare: &mut [IoSliceMut<'_>]) -> io::Result<usize> {
        let buf = if self.recv_buf.is_empty() {
            scratch
        } else {
            &self.recv_buf
        };
        (&buf[self.plain_start..self.plain_end]).read_vectored(spare)
    }
    // Called before another read or any yield, including a refused Stack loan.
    pub fn park(&mut self, scratch: &[u8], delivered: usize) -> io::Result<()> {
        if self.recv_buf.is_empty() && (self.pending() != delivered || self.carry != 0) {
            self.reserve(RECV_BUF_CAP)?;
            self.recv_buf = vec![0; RECV_BUF_CAP];
            let end = self.plain_end.max(self.carry_start + self.carry);
            self.recv_buf[..end].copy_from_slice(&scratch[..end]);
        }
        self.consume(delivered);
        if self.pending() == 0 {
            self.arrival = None;
        }
        self.cool();
        Ok(())
    }
}
