//! Validated Ethernet headers for device output.

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct LinkPath {
    pub physical_ifindex: u32,
    pub vlan_proto: [u16; 2],
    pub vlan_tci: [u16; 2],
    pub vlan_count: u8,
}

impl LinkPath {
    pub const fn untagged(physical_ifindex: u32) -> Self {
        Self {
            physical_ifindex,
            vlan_proto: [0; 2],
            vlan_tci: [0; 2],
            vlan_count: 0,
        }
    }

    pub fn valid(self) -> bool {
        self.physical_ifindex != 0
            && self.vlan_count <= 2
            && (0..2).all(|index| {
                if index < usize::from(self.vlan_count) {
                    matches!(self.vlan_proto[index], 0x8100 | 0x88a8)
                        && self.vlan_tci[index] & 0x0fff != 0x0fff
                } else {
                    self.vlan_proto[index] == 0 && self.vlan_tci[index] == 0
                }
            })
    }

    pub fn header(
        self,
        source: [u8; 6],
        destination: [u8; 6],
        ipv6: bool,
    ) -> Option<EthernetHeader> {
        if !self.valid() {
            return None;
        }
        let mut bytes = [0; 22];
        bytes[..6].copy_from_slice(&destination);
        bytes[6..12].copy_from_slice(&source);
        let mut at = 12;
        for index in 0..usize::from(self.vlan_count) {
            bytes[at..at + 2].copy_from_slice(&self.vlan_proto[index].to_be_bytes());
            bytes[at + 2..at + 4].copy_from_slice(&self.vlan_tci[index].to_be_bytes());
            at += 4;
        }
        bytes[at..at + 2]
            .copy_from_slice(&(if ipv6 { 0x86ddu16 } else { 0x0800u16 }).to_be_bytes());
        Some(EthernetHeader { bytes, len: at + 2 })
    }
}

#[derive(Clone, Copy)]
pub struct EthernetHeader {
    bytes: [u8; 22],
    len: usize,
}

impl std::ops::Deref for EthernetHeader {
    type Target = [u8];
    fn deref(&self) -> &[u8] {
        &self.bytes[..self.len]
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn qinq_reply_keeps_tag_order_priority_and_inner_family() {
        let path = LinkPath {
            physical_ifindex: 2,
            vlan_proto: [0x88a8, 0x8100],
            vlan_tci: [0xb023, 0x4007],
            vlan_count: 2,
        };
        assert_eq!(
            &*path.header([1; 6], [2; 6], true).unwrap(),
            &[
                2, 2, 2, 2, 2, 2, 1, 1, 1, 1, 1, 1, 0x88, 0xa8, 0xb0, 0x23, 0x81, 0, 0x40, 7, 0x86,
                0xdd
            ],
        );
        assert!(
            LinkPath {
                vlan_tci: [0xfff, 7],
                ..path
            }
            .header([1; 6], [2; 6], false)
            .is_none()
        );
    }
}
