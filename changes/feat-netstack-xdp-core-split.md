Removed

- Retire userspace XDP Core forwarding, firewall and NAT from the proxy branch. Reject the removed profile and keys instead of bypassing policy. XDP and TUN retain explicit Endpoint execution; omitted datapath still selects TC.
