#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum HostFraming {
    Ethernet,
    BareIp,
    RawIpProbe,
}
