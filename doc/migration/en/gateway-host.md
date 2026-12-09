# Migrate XDP Gateway Host configuration

Remove `xsk_mode` from inside `datapath.host`, including an explicit null in a structured configuration. If you also use physical XDP capture, move its binding mode to `datapath.xdp.xsk`.

A Host-only configuration can use the following block. It requires a build with `packet-ebpf` (included by `ebpf`).

```dae
datapath {
    xdp { host: eth0.100 }
}
```

List one to four distinct egress interface names. `auto` and `lo` are invalid. Choose names separate from every physical or auxiliary LAN. An auxiliary LAN still requires a physical XDP interface, as does `workers: 2`. Change the Host interface list with a restart.

Host supports configured gateway DNS projection. The effective bypass mark must be nonzero and must leave all bits in `0xc800_0000` clear. Omitting `global.so_mark_from_dae` or setting it to `0` selects `0x100`.

The following old setting is rejected with `removed-host-xsk-mode`; delete it rather than moving it onto Host.

```dae
datapath {
    host { xsk_mode: copy }
}
```

For the rest of a flat configuration, see [datapath backend migration](./datapath-v2.md).

[简体中文](../zh/gateway-host.md)
