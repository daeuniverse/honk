# 全域與資料路徑設定參考

本頁涵蓋 `global { ... }`（行程級設定、TC 網卡、mark、健康檢查、日誌與路徑）以及 `datapath { tc {} | xdp { ... } | tun { ... } }`（擷取後端選擇）。

## 快速開始：選擇資料路徑

| 場景 | 資料路徑選擇 | 網卡設定 | NFQUEUE 與關鍵前提 |
| --- | --- | --- | --- |
| **TC — 本機模式** | 省略 `datapath`（或 `datapath {}` / `datapath { tc {} }`） | `global.wan_interface: auto`（省略 `lan_interface`，不要寫 `lo`） | `nfqueue_enable` 預設 `true`（`--mock-ebpf` 設為 `false`）。需 Linux 6.12+ 與 `ebpf`（`legacy-tc`）。 |
| **TC — LAN 路由器 / 閘道器** | 省略 `datapath`（或 `datapath {}` / `datapath { tc {} }`） | `global.lan_interface: br0`（多介面以逗號分隔）+ 選用 `global.wan_interface: auto` | `nfqueue_enable: true`（預設；暫存有歧義的 LAN UDP 首包）。需 Linux 6.12+ 與 `ebpf`（`legacy-tc`）。 |
| **XDP — 閘道器與本機** | `datapath { xdp { ... } }` | `xdp.lan`（實體乙太網路/802.3ad bond + 選用 `?` 裸 IP LAN 如 `wg0?`）、`xdp.wan`（僅實體介面，不得承載預設路由）、`xdp.host`（路由器/本機自身出口）。**必須留空 `global.lan_interface`/`wan_interface`。** | 明確設 `global.nfqueue_enable: false`（省略會產生 `datapath-nfqueue-auto-disabled` Info，設 `true` 會被拒絕）。`xsk` 預設強制 `zerocopy`；不支援零拷貝的網卡請設 `xsk: auto` 或 `copy`。`xdp.host` 需要 `packet-ebpf`（`ebpf`）。 |
| **TUN — 端點模式** | `datapath { tun { ... } }` | 由 honk 建立的非持久化 TUN（`name`、`address4`/`address6`、`table`、`rule_priority`、`capture { ... }`）。**必須留空 `global.lan_interface`/`wan_interface`。** | 明確設 `global.nfqueue_enable: false`（省略會產生 Info，設 `true` 會被拒絕）。IPv4 TUN 要求啟動前將 `net.ipv4.conf.all.rp_filter` 設為 `0` 或 `2`（嚴格模式 `1` 拒絕啟動）。`host_facts: true` 需要 `queues: 1` 與 `packet-ebpf`。 |

關鍵互斥與設定要點：

- **TC 專用網卡鍵：** `global.lan_interface` 與 `global.wan_interface` 僅用於 TC；在 `datapath.xdp` 或 `datapath.tun` 下設定任一項都會拒絕啟動。
- **NFQUEUE 互斥：** XDP 和 TUN 拒絕 `global.nfqueue_enable: true`（或舊鍵 `experimental.udp_nfqueue.enabled: true`）；明確寫 `nfqueue_enable: false` 可做到零診斷提示。
- **`xdp.host` 與 `xdp.wan`：** XDP 啟動時拒絕任何承載預設路由的實體 `xdp.lan`/`xdp.wan` 介面。要代理路由器或本機經預設路由出口發起的流量，請設在 `xdp.host`，不要設在 `xdp.wan`。
- **XDP `xsk` 預設值：** 省略 `xdp.xsk` 仍強制 `zerocopy`，不會自動退回 `copy`；虛擬網卡或不支援 AF_XDP 零拷貝的驅動程式請設 `xsk: auto`（或 `xsk: copy`）。
- **TUN IPv4 `rp_filter`：** 啟用 IPv4 TUN 前須將 `sysctl net.ipv4.conf.all.rp_filter` 設為 `0` 或 `2`。

從上游 `dae` 或舊版 `honk` 遷移？請先看[快速遷移指南](../../migration/zh/quick-migration.md)，或查閱專項遷移說明：[平鋪 `datapath` 遷移到 v2](../../migration/zh/datapath-v2.md)、[XDP Host 遷移](../../migration/zh/gateway-host.md) 與 [已移除的 XDP core 模式](../../migration/zh/xdp-core.md)。

## 範例

```dae
global {
    tproxy_port: 12345
    log_level: info
    log_file: 'honk.log'
    data_dir: '/var/lib/honk'
    store_subscribe: true
    nfqueue_enable: true

    lan_interface: br0
    wan_interface: auto

    tcp_check_url: 'https://www.gstatic.com/generate_204'
    tcp_check_http_method: HEAD
    # 明確列出目的地才會授權路由 UDP 復原。
    # udp_check_dns: 'dns.google:53', '8.8.8.8', '2001:4860:4860::8888'
    check_interval: 30s
    check_tolerance: 50ms

    dial_mode: domain++
    bootstrap_resolver: '223.5.5.5:53'

    preconnect_node_count: 'auto'
    udp_warm_node_count: 0
    max_concurrent_dials: 64
}
```

### 資料路徑起步配方

以下為各擷取後端的零警告起步設定（完整規則見[擷取後端選擇](#擷取後端選擇)）：

**TC 路由器（LAN 用戶端 + 閘道器本機）：** 省略 `datapath` 即使用 TC（等價於 `datapath { tc {} }`）。僅代理本機時刪除 `lan_interface`；`--mock-ebpf` 開發請設為 `nfqueue_enable: false`。

```dae
global {
    wan_interface: auto            # 本機發起的出站流量
    lan_interface: br-lan          # LAN 轉發流量（多介面以逗號分隔：eth1, eth2）
    log_level: info
    dial_mode: domain++
    bootstrap_resolver: '223.5.5.5:53'
    nfqueue_enable: true           # TC 預設值；暫存有歧義的 LAN UDP 首包
}
```

**XDP 閘道器 + 本機（實體 LAN + 選用 WireGuard 輔助 LAN + 本機出口）：** 若僅用 Host 模式而無實體 LAN 擷取，可只寫 `datapath { xdp { host: eth0 } }`（預設 `workers: 1`，需 `packet-ebpf`/`ebpf` 建置）。

```dae
global {
    nfqueue_enable: false          # 避免 datapath-nfqueue-auto-disabled 提示；XDP 下設為 true 會被拒絕
    log_level: info
    dial_mode: domain
    bootstrap_resolver: '223.5.5.5:53'
    # 不要設定 lan_interface / wan_interface（僅限 TC）。
}

datapath {
    xdp {
        lan: eth1, wg0?            # 實體 LAN 根介面 + 選用裸 IP（WireGuard）輔助 LAN
        host: eth0                 # 路由器自身出口（需 packet-ebpf；不要把預設路由 WAN 放進 wan）
        xsk: auto                  # zerocopy（預設）| auto | copy
        # workers: 2               # 1..=4（預設 1）；需單一實體網卡至少 W 個佇列且親和集合至少 W 個 CPU
        # dns_projection: true     # 設定了 lan 或 host 時預設開啟
    }
}
```

**TUN 端點（獨立 L3 擷取）：**

```dae
# IPv4 TUN 前提：啟動前須將 sysctl net.ipv4.conf.all.rp_filter 設為 0 或 2（不能為 1）。
global {
    nfqueue_enable: false          # 避免 datapath-nfqueue-auto-disabled 提示；TUN 下設為 true 會被拒絕
    log_level: info
    dial_mode: domain
    bootstrap_resolver: '223.5.5.5:53'
    # 不要設定 lan_interface / wan_interface（僅限 TC）。
}

datapath {
    tun {
        name: honk0
        address4: 198.18.0.1/32
        address6: fd00:686f:6e6b:100::1/128  # 僅 IPv4 時省略此行並移除下方 ::/0
        table: 202
        rule_priority: 10000                 # 佔用 10000..=10004（須全部空閒且 < 32766）
        # mtu: 1500                          # 預設 1500（1280..=65535）
        # queues: 1                          # 預設 1（1..=8）；>1 時要求 host_facts: false
        # host_facts: true                   # 預設 false；啟用 pname() 規則（需 queues: 1 與 packet-ebpf）
        capture {
            0.0.0.0/0
            ::/0
        }
    }
}
```

## 欄位

`global` 中的所有欄位都可省略，省略時使用下表中的預設值。啟用 DNS 稽核時，`syslog_addr` 必填。

以下欄位需重啟才能改動：`tproxy_port`、`tproxy_port_protect`、`pprof_port`、`so_mark_from_dae`、`log_level`、`log_file`（解析後的實際目標變化時）、`syslog_addr`、`syslog_dns_enabled`、`syslog_cee_enabled`、`syslog_hostname`、`syslog_app_name`、`lan_interface`、`wan_interface`、`auto_config_kernel_parameter`、`nfqueue_enable`（啟動時確實降級的情況除外）、`data_dir`、`store_subscribe`，以及 [reload 健康檢查與 TLS 模式](#reload-健康檢查與-tls-模式) 列出的健康檢查輸入。reload 若改動健康檢查輸入會被拒絕，目前生效的設定保持不變。

### 生效的執行期設定

#### 攔截與 mark

| Key | 內部欄位 | 預設值 | 含義 |
| --- | -------- | ------ | ---- |
| `tproxy_port` | `tproxy_port` | `12345` | TCP/UDP 透明代理連接埠（TC）；見 [`tproxy_port`](#tproxy_port)。 |
| `so_mark_from_dae` | `so_mark_from_dae` | `0`（實際 `0x100`） | honk 主動建立的 socket 使用的行程級 `SO_MARK` 與資料路徑精確旁路值。**`.dae` 中十六進位優先**（裸寫 `10` 表示 `0x10` = 16，務必寫 `0x100`）；見 [socket mark](#socket-mark)。 |
| `lan_interface` | `lan_interface` | `[]` | **僅限 TC**，逗號分隔的 LAN 網卡，攔截轉發流量（寫 `eth0, eth1` 或 `'eth0', 'eth1'`，不要寫 `'eth0,eth1'`）；XDP/TUN 下非空會被拒絕。見[網卡語義](#網卡語義)。 |
| `wan_interface` | `wan_interface` | `[]` | **僅限 TC**，逗號分隔的 WAN 網卡，攔截本機發起的 TCP/UDP（`auto` = 最低 metric IPv4 預設路由）；XDP/TUN 下非空會被拒絕。見[網卡語義](#網卡語義)。 |
| `nfqueue_enable` | `nfqueue_enable` | TC: `true`; XDP/TUN: `false` | 把有歧義的 LAN 轉發 UDP 留在 NFQUEUE（僅 TC；XDP/TUN 設為 `true` 會被拒絕）；見 [`nfqueue_enable`](#nfqueue_enable)。 |

#### 路由、撥號與 TLS

| Key | 內部欄位 | 預設值 | 含義 |
| --- | -------- | ------ | ---- |
| `dial_mode` | `dial_mode` | `"domain"` | 目的網域探索和路由模式（`ip`、`domain`、`domain+`、`domain++`）；見 [`dial_mode`](#dial_mode)。 |
| `bootstrap_resolver` | `bootstrap_resolver` | `""` | 節點主機名稱和控制面撥號使用的帶 mark UDP/TCP resolver（亦用作 `direct` 健康檢查目標）；見 [`bootstrap_resolver`](#bootstrap_resolver)。 |
| `tls_implementation` | `tls_implementation` | `"tls"` | 寫 `utls`（不區分大小寫）會啟用 honk 的 Chrome 風格 ClientHello 模擬，不保證精確的瀏覽器身分。其他任何值，包括空值和拼寫錯誤，都會選擇一般 BoringSSL 用戶端設定，不報錯也不產生 warning。 |

#### 健康檢查、預熱與撥號預算

| Key | 內部欄位 | 預設值 | 含義 |
| --- | -------- | ------ | ---- |
| `tcp_check_url` | `tcp_check_url` | `["https://www.gstatic.com/generate_204"]` | TCP/HTTP 健康檢查 URL（首項也是 Score QUIC 探測目標）；見 [`tcp_check_url`](#tcp_check_url)。 |
| `tcp_check_http_method` | `tcp_check_http_method` | `"HEAD"` | URL 健康檢查使用的 HTTP 方法，例如 `HEAD` 或 `GET`。空值按 `HEAD` 處理；無效的方法會讓每次 HTTP 探測都因請求無效而失敗。 |
| `udp_check_dns` | `udp_check_dns` | `["dns.google:53", "8.8.8.8", "2001:4860:4860::8888"]` | UDP 健康檢查的 DNS 目標（明確非空清單也授權路由 UDP 復原）；見 [`udp_check_dns`](#udp_check_dns)。 |
| `check_interval` | `check_interval_secs` | `30s` | 全域健康檢查間隔，單位是整秒；見 [`check_interval`](#check_interval)。 |
| `check_tolerance` | `check_tolerance_ms` | `50ms` | URLTest 切換成員前要求的延遲改善量；見 [`check_tolerance`](#check_tolerance)。 |
| `preconnect_node_count` | `preconnect_node_count` | `"auto"` | 啟動時預熱裸 TCP 的節點數；見 [`preconnect_node_count`](#preconnect_node_count)。 |
| `udp_warm_node_count` | `udp_warm_node_count` | `0` | 每個代理群組的 UDP 預熱候選數；見 [`udp_warm_node_count`](#udp_warm_node_count)。 |
| `max_concurrent_dials` | `max_concurrent_dials` | `64` | 每個 generation 的實體出站連線和協定握手上限；見 [`max_concurrent_dials`](#max_concurrent_dials)。 |

#### 日誌、路徑、關閉與 DNS syslog

| Key | 內部欄位 | 預設值 | 含義 |
| --- | -------- | ------ | ---- |
| `log_level` | `log_level` | `"info"` | 啟動日誌過濾器，語法同 `RUST_LOG`；見 [`log_level`](#log_level)。 |
| `log_file` | `log_file` | `""` | 以附加方式寫入的日誌路徑；見 [`log_file`](#log_file)。 |
| `data_dir` | `data_dir` | `"/var/lib/honk"` | 生成狀態和相對執行期資源的根目錄；見[資料目錄與資源路徑](#資料目錄與資源路徑)。 |
| `store_subscribe` | `store_subscribe` | `true` | 將每個訂閱最近一次有效的正文持久化到 `data_dir/state/honk.db`，僅供啟動恢復；reload 沿用作用中的節點，不讀取已儲存的正文。 |
| `shutdown_wait_connections` | `shutdown_wait_connections` | `false` | TC 退出時給業務連線的寬限等待（XDP/TUN 無效）；見[關閉](#關閉)。 |
| `syslog_addr` | `syslog_addr` | `""` | TCP syslog 接收端；啟用 `syslog_dns_enabled: true` 時必填。見 [`syslog_addr`](#syslog_addr)。 |
| `syslog_dns_enabled` | `syslog_dns_enabled` | `false` | 透過 RFC 5424 syslog 傳送用戶端 DNS 稽核（需 `dns-syslog` feature）；見 [`syslog_dns_enabled`](#syslog_dns_enabled)。 |
| `syslog_cee_enabled` | `syslog_cee_enabled` | `false` | 為 JSON 正文加上 `@cee: ` 字首，供支援 CEE 的接收端使用；見 [`syslog_cee_enabled`](#syslog_cee_enabled)。 |
| `syslog_hostname` | `syslog_hostname` | `""` | RFC 5424 header 中的傳送端主機名稱；見 [`syslog_hostname`](#syslog_hostname)。 |
| `syslog_app_name` | `syslog_app_name` | `"honk"` | RFC 5424 header 中的應用程式名稱：1–48 位元組、不含空格的可列印 ASCII。 |

### 相容空操作欄位（繼承自 `dae`，執行期不生效）

以下 key 只為相容既有 `dae` 設定而接受：解析器會存入 `GlobalConfig`，但目前的 honk 不讀取；新設定建議省略。

| Key | 內部欄位 | 預設值 | 含義 |
| --- | -------- | ------ | ---- |
| `tproxy_port_protect` | `tproxy_port_protect` | `true` | 用於避免透明代理連接埠被再次攔截的相容開關；目前的 honk 不讀取它。 |
| `pprof_port` | `pprof_port` | `0` | pprof HTTP 連接埠相容欄位；見 [`pprof_port`](#pprof_port)。 |
| `disable_waiting_network` | `disable_waiting_network` | `false` | 相容 key；目前的啟動路徑不讀取它。尚未解析的 `auto` 網卡本來就會保持待定，不會阻塞啟動。 |
| `auto_config_kernel_parameter` | `auto_config_kernel_parameter` | `false` | sysctl 自動設定的相容開關；見 [`auto_config_kernel_parameter`](#auto_config_kernel_parameter)。 |
| `allow_insecure` | `allow_insecure` | `false` | 全域 TLS 驗證備援的相容欄位；見 [`allow_insecure`](#allow_insecure)。 |
| `sniffing_timeout` | `sniffing_timeout_ms` | `30ms` | 嗅探逾時的相容欄位；見 [`sniffing_timeout`](#sniffing_timeout)。 |
| `utls_imitate` | `utls_imitate` | `"chrome_auto"` | 相容指紋請求；見 [`utls_imitate`](#utls_imitate)。 |
| `tls_fragment` | `tls_fragment` | `false` | TLS ClientHello 分片相容開關；目前的 TLS connector 不讀取它。 |
| `tls_fragment_length` | `tls_fragment_length` | `""` | 分片長度範圍的相容欄位；目前的 TLS connector 不讀取它。 |
| `tls_fragment_interval` | `tls_fragment_interval` | `""` | 分片間隔範圍的相容欄位；目前的 TLS connector 不讀取它。 |
| `mptcp` | `mptcp` | `false` | MPTCP 相容開關；目前的撥號路徑不讀取它。 |
| `fallback_resolver` | `fallback_resolver` | `"8.8.8.8:53"` | 備援 resolver 相容值；目前的 honk 不讀取它（請改用 [`bootstrap_resolver`](#bootstrap_resolver)）。 |
| `bandwidth_max_tx` | `bandwidth_max_tx` | `""` | 傳送頻寬提示的相容值，例如 `'200 mbps'`；目前的 honk 不讀取它。 |
| `bandwidth_max_rx` | `bandwidth_max_rx` | `""` | 接收頻寬提示的相容值；目前的 honk 不讀取它。 |

### 僅內部欄位（`.dae` 語法不可設定）

以下五個 `GlobalConfig` 欄位無法在 dae 語法中設定（寫入 `global {}` 會報告 `unknown-key` 並被忽略）。

| 內部欄位 | 預設值 | 含義 |
| -------- | ------ | ---- |
| `tproxy_mark` | `0x08000000` | 使用者空間策略路由與編譯後的 eBPF 資料路徑共用的固定 fwmark。 |
| `udphop_interval_secs` | `30s` | 舊的全域 UDP hop 間隔。目前的撥號器不讀取它；協定專屬的連接埠跳躍使用節點欄位。 |
| `connect_timeout_ms` | `3000ms` | 代理連線、協定準備、預連線、健康檢查和控制面撥號使用的階段逾時。透明 TCP 候選 race 與 UDP transport preparation 還共用絕對總預算 `max(10s, 4 × connect_timeout)`；不新增設定 key。 |
| `dns_resolve_timeout_ms` | `2000ms` | 控制面 DNS 解析逾時，包括撥號前必須轉換為 IP 的目標。 |
| `relay_idle_timeout_secs` | `300s` | 舊中繼閒置逾時；目前的中繼路徑不讀取它。 |

## 欄位詳解

### tproxy_port

把 TCP/UDP 透明代理連接埠寫入使用者空間 listener 和 eBPF 資料路徑。

取值為十進位連接埠號。其他文字（包括十六進位）會產生 `legacy-config-warning`，並退回 `12345`。

### pprof_port

pprof HTTP 連接埠相容欄位；`0` 表示關閉。honk 目前不啟動 pprof 服務，也不讀取該欄位。

不是十進位連接埠號的值會產生 warning，並退回 `0`。

### log_level

啟動時的日誌過濾器，語法同 `RUST_LOG`，例如 `info` 或 `'info,honk_core=debug'`。值為空白時按 `info` 處理。

優先順序從高到低是有效的 `RUST_LOG`、`--debug`、該值。

`info` 涵蓋執行狀態：啟動、reload、健康檢查和訂閱。逐條連線的分流記錄（`TCP connection`、`UDP connection`、eBPF 卸載）位於 `debug` 等級，以免路由器的 syslog 被逐連線日誌佔滿。

UDP 連線與卸載決策會記錄已知的 `dscp` 及 `domain_verification`。`UDP blocked` 表示遭政策封鎖（含封包路徑的 UDP 連接埠 53），不是撥號失敗。`reason=auxiliary_retired` 表示首次傳送獲確認前回覆繫結已撤銷。在 Linux TC 上，一般 UDP 回覆 socket 要求 512 KiB 的傳送緩衝區，各位址族共用的連接埠 53 socket 要求 2 MiB；實際值受核心上限限制。

透過 SIGHUP 修改不會生效，必須重啟。原生 API 的 `log.level` PATCH 會替換該過濾器，直到下次啟用。

要核對分流結果，就用 `debug` 執行，或從 API 讀取 `/logs?level=debug`。

### log_file

以附加方式寫入的日誌路徑。空值或只有空白的值會關閉檔案輸出，主控台日誌仍然啟用。

相對路徑在 `data_dir` 下解析；見[資料目錄與資源路徑](#資料目錄與資源路徑)。

只有在解析後的實際目標改變時，SIGHUP 才需要重啟。`--log-file` 優先於此設定值。

### syslog_addr

TCP syslog 接收端：數字 IP 加連接埠，例如 `192.0.2.10:514` 或 `[2001:db8::10]:514`。

啟用 DNS 稽核時必填。此時必須是單播 IP 加非零連接埠，否則以 `invalid-config-value` 驗證失敗。

### syslog_dns_enabled

需要 `dns-syslog` Cargo feature。啟用後，honk 傳送用戶端 DNS 結果：訊息依 RFC 5424 固定，正文為 JSON，經一條 TCP 長連線傳輸，並以 RFC 6587 的長度字首劃分訊框。

稽核獨立於原生 API 歷史記錄和日誌等級。傳送分批進行且有上限，重連會退避；沒有應用層確認，也不會寫入磁碟。

見 [DNS 稽核](../design/dns-syslog.md)。

### syslog_cee_enabled

為固定 JSON 正文加上 `@cee: ` 字首，用於支援 CEE 的接收端，例如 VictoriaLogs。一般 JSON 請保持 `false`。

該欄位不會啟用稽核，也不會編譯 `dns-syslog` feature。

### syslog_hostname

設定 RFC 5424 header 中的傳送端主機名稱。空值會在啟動時讀取一次系統主機名稱，失敗時退回 `-`。

明確指定的值必須是 1–255 位元組、不含空格的可列印 ASCII，關閉 DNS 稽核時也一樣要驗證。

### auto_config_kernel_parameter

自動設定 sysctl 的相容開關。在 TC 上，執行期不依該欄位分支；真實 TC 資料路徑一律執行固定的 best-effort sysctl 設定。

該設定會把 `net.ipv6.conf.all.forwarding` 固定為 1，因此會為每個 WAN 根介面寫入 `net.ipv6.conf.<wan>.accept_ra=2`，包括同時作為 LAN 的介面。介面出現在網卡拓撲中時就會立即寫入，無論是啟動時已存在或之後才出現；寫入不等待該介面的 hook，也不要求連結 UP。這樣一來，SLAAC/RA 學到的 IPv6 預設路由不會因為 forwarding 被固定而過期消失。

該設定還會為第一個已解析、存在且未被拒絕的 LAN 名稱寫入 `net.ipv4.conf.<lan>.rp_filter=0`，依設定原樣寫入，不做正規化。

每個值約一秒後會再寫一次：新裝置加入時，udev 的 `systemd-sysctl` 會在首次寫入後立即還原發行版預設值。此後 honk 不再改動，直到該裝置被重建。

使用 systemd-networkd 的主機，建議在 WAN 的 `.network` 檔案中明確設定 `IPv6AcceptRA=yes`。

### nfqueue_enable

把有歧義的 LAN 轉發 UDP 原始封包留在 NFQUEUE，直到使用者空間做出最終決策。此功能需要真實 eBPF 後端。

XDP/TUN（包括未宣告 `datapath` 的嵌入式裸 TUN）省略 `global.nfqueue_enable` 時會自動關閉 NFQUEUE，並產生一則 `datapath-nfqueue-auto-disabled` Info；明確設定 `global.nfqueue_enable: false` 不會產生這則提示。全域鍵或已棄用的實驗鍵任一明確設為 `true`，即使另一處為 `false`，也會被拒絕。

在 TC 上，啟動降級會記錄 `NFQUEUE is unavailable at startup; continuing with NFQUEUE staging disabled`，並帶 `reason` 欄位：`the mock eBPF backend was selected`、`honk-core was built without the ebpf feature`，或固定佇列前置檢查的錯誤。honk 不改寫設定檔，在本行程內保持關閉。

單一執行個體交接後，固定佇列不可用，或資料路徑 admission 之前佇列、規則、健康檢查失敗時，honk 會記一條 warning，並在本行程內關閉該功能，不改寫設定。安裝階段會回收保留的 nftables table。

持久化 token generation 恢復失敗，以及 [admission 後的失敗](../design/nfqueue.md#啟用與範圍)，仍然是 fatal。

`experimental.udp_nfqueue.enabled` 已棄用，改用 `nfqueue_enable`。舊寫法仍被接受，並產生遷移 warning；TC 後端兩者同時存在時以 `nfqueue_enable` 為準。

只有確實發生過降級時，寫入和 reload 才能繼續請求 `nfqueue_enable: true`，而 NFQUEUE 的生效值保持關閉。省略該 key、採用預設值 `true`，也算這種請求。降級分兩種：啟動早期的降級（mock、建置缺少 `legacy-tc`（`ebpf` 會啟用它），或固定佇列的前置檢查失敗），以及資料路徑 admission 之前較晚發生的佇列、規則或健康檢查降級。請求的來源文字保持原樣，生效值在本行程的整個生命週期內都是 `false`。honk 不會自動重試啟用，只有重啟才會重試。沒有發生降級時，開關的變更仍需重啟。[通用 reload 流程](../design/control-plane.md#reload-與執行時-generation) 會在指紋/no-op 檢查之前正規化生效設定；原生 API 的寫入前檢查與完整驗證使用同一套重啟策略。

`0.1.0-beta.4` 及更早版本沒有這個豁免：啟動降級後，該欄位仍在需重啟的比較範圍內，所以請求 `true`（包括省略該 key）的寫入和 reload 都會因需重啟而被拒絕，重新啟動後也一樣。只有在來源檔案裡寫 `nfqueue_enable: false` 才能寫入。

`nfqueue_enable` 同時控制 [LAN UDP/53 分片交付](../design/nfqueue.md#lan-dns-分片)：DNS 控制器和 raw group 處理的分片都要求 NFQUEUE 處於 ready，否則直接丟棄，不能繞過 DNS 策略。原生 `direct(must)` 和未分片的 DNS 不變。

### tcp_check_url

設定以逗號分隔的 TCP/HTTP 健康檢查 URL。健康檢查迴圈只使用第一個值；首項缺失或為空時，退回一般的 TCP 檢查。

只支援 `http://`、`https://` 和不帶 scheme 的 URL。其他 scheme 或連接埠 `0` 仍能載入，但每次 HTTP 探測都會因為請求無效而失敗。

URI 解析會分別處理 userinfo、帶方括號的 IPv6、連接埠、路徑、查詢和片段。userinfo 不會變成 authorization header。請求會保留路徑和查詢，不傳送片段；沒有斜線的查詢以 `/?query` 傳送。

明確指定 HTTP/HTTPS 的目標預設使用 80/443 連接埠。不帶 scheme 的健康檢查目標使用 HTTP/80；URLTest 的不帶 scheme 目標使用 HTTPS/443，並對解碼後的路徑和查詢字串送出 HEAD。

第一個 URL 同時也是 Score 的 QUIC 探測目標；見 [reload 健康檢查與 TLS 模式](#reload-健康檢查與-tls-模式)。

```dae
global {
    tcp_check_url: 'https://www.gstatic.com/generate_204'
}
```

### udp_check_dns

設定以逗號分隔的 UDP 健康檢查 DNS 目標。裸 IPv4/IPv6、`[IPv6]` 和網域預設使用連接埠 `53`；明確指定的連接埠必須是 `1..65535` 內的整數。

括號或連接埠格式錯誤時，驗證失敗並產生含位置的診斷。

一般節點探測優先選擇第一個 IP 常值，沒有就解析第一個網域名稱。解析與 Score 共用解碼後的主機和連接埠，網域名稱解析後仍保留網域身分。省略這個設定時使用上表所列的預設值。

針對[路由 UDP 復原](./groups.md#出口存活)，請列出允許 honk 透過受影響的鏈或群組出口查詢的 DNS 伺服器。省略這個設定或提供空清單時，系統不會送出復原查詢。復原會優先選擇設定中第一個與受影響健康位址族相同的 IP 常值。若沒有，僅使用已設定的 DNS 服務查找已設定網域名稱的同族位址，不退回 bootstrap DNS。封裝 UDP 的跳點必須允許目的連接埠。

```dae
global {
    udp_check_dns: 'dns.google:53', '8.8.8.8', '2001:4860:4860::8888'
}
```

### check_interval

設定全域健康檢查間隔，單位是整秒。取整數，可以不加字尾，也可以加 `s`、`m`、`h`；`ms` 值會向上取整到秒（`500ms` 變成 `1s`），`1.5s` 無效。

該值必須為正。解析失敗的值會變成零，並在驗證時被拒絕。

UDP 預熱協調器也使用這個間隔，但實際下限為 10 秒。

```dae
global {
    check_interval: 30s
}
```

### check_tolerance

設定 URLTest 切換所選成員前要求的延遲改善量，單位為整毫秒。接受裸毫秒數、帶 `ms` 的整數或帶 `s` 的值，包括零。

不足一毫秒的部分會被截去，因此 `0.0005s` 變成 `0ms`，`0.5ms` 無效。其他寫法會保留預設值 `50ms` 並記錄 warning。

```dae
global {
    check_tolerance: 50ms
}
```

### dial_mode

選擇目的網域探索和路由模式：`ip`、`domain`、`domain+` 或 `domain++`。拼寫不區分大小寫。

未知名稱會以 `invalid-config-value` 拒絕驗證。各模式見[撥號模式](#撥號模式)。

```dae
global {
    dial_mode: domain++
}
```

### allow_insecure

全域 TLS 驗證備援的相容欄位。目前的 TLS connector 不讀取該欄位。

跳過證書驗證需在節點分享連結中按節點設定。

### sniffing_timeout

嗅探逾時的相容欄位；目前的控制面不使用它。解析規則和無效值的處理方式同 [`check_tolerance`](#check_tolerance)；無效值會保留預設的 `30ms` 並記錄 warning。

### utls_imitate

相容指紋請求。`utls` 模式只使用一個 Chrome 風格設定，因此此值不會切換設定。

非空且不以小寫 `chrome` 開頭的值，會在啟動時記錄 warning。

### bootstrap_resolver

設定用來解析節點主機名稱和控制面撥號目標的帶 mark UDP/TCP resolver。取值是數字 IP 加連接埠：`223.5.5.5:53`、`udp://223.5.5.5:53`、`tcp://223.5.5.5:53` 或 `[2001:4860:4860::8888]:53`。

只有 `tcp://` 會選擇 TCP，其他 scheme（例如 `tls://`）都按明文 UDP 處理。寫成主機名稱或缺少連接埠時，resolver 不會生效，也不會報錯。

bootstrap 為空或查詢失敗時，honk 先查 `/etc/hosts`，再向 `/etc/resolv.conf` 裡第一個數字 nameserver 送出帶 mark 的 DNS；它不呼叫 libc NSS，也不附加搜尋字尾。

去掉 scheme 後的同一位址，還會用作週期性 `direct` 健康檢查的目標；無效時退回 `223.5.5.5:53`。

對於訂閱節點的伺服器網域，可改用現代 DNS 的 [`node_host` 區塊](./dns.md#節點伺服器網域)（`dns { node_host { ... } }`），或舊版 `dns.routing.request` 中的 `subtag()` 規則接管解析。

```dae
global {
    bootstrap_resolver: '223.5.5.5:53'
}
```

### preconnect_node_count

啟動時執行一輪裸 TCP 預熱，只執行一次。`"auto"` 最多選擇八個合格節點，最多同時嘗試四次；明確指定 `N` 時最多選擇 `N` 個，同時最多 `min(N, 8)` 個。各群組目前的選擇優先，之後再依節點設定順序補充。`0` 關閉這一輪預熱。

可接受的取值見[預熱與撥號預算](#預熱與撥號預算)。

### udp_warm_node_count

啟用獨立的 UDP 預熱協調器，並設定每個代理群組的 UDP 預熱候選數。`0` 關閉。

正值 `N` 表示每個群組、每個 IP family 最多挑選 `min(N, 3)` 個可重複使用的 UDP 葉節點，去除重複後全域最多保留 `4 × N` 個。最多同時進行四次嘗試。

第一輪預熱立即開始。之後每批完成後再等 `max(check_interval, 10s)`；群組的選擇改變時，會提前開始。

### max_concurrent_dials

請求每個 generation 的實體出站連線和協定握手上限。執行期資源預算可能進一步收緊。

實際值至少為一，最多為 `1024`；更大的設定值會被接受，但會收緊到上限。重疊的 reload generation 還會共用一個由檔案描述元推導出的上限。

Ready 池命中與在已熱 transport 上打開的邏輯流不佔 permit。`block` 從不撥號；新的實體 `direct` TCP 連線會佔用一個 permit。下放到資料路徑的直連流與經標記 HTTP 用戶端直連的 UI 下載不經過此閘門。

## 列表取值

預設值欄中的 `[]` 表示空列表。dae 沒有列表常值，`lan_interface: []` 會建立字面名稱為 `[]` 的網卡；清空網卡列表請寫 `lan_interface: ''` 或 `wan_interface: ''`。`tcp_check_url: ''` 保留一個空項，從而關閉 HTTP 探測。

列表項應逐項加引號或保持裸寫：

- `lan_interface` 與 `wan_interface` 請寫 `eth0, eth1` 或 `'eth0', 'eth1'`。若用一對引號包住整串逗號列表（如 `'eth0,eth1'`），會建立一個字面名為 `eth0,eth1` 的**單一**網卡，而不是兩個。
- `tcp_check_url` 和 `udp_check_dns` 整串加引號（例如 `'dns.google:53,8.8.8.8'`）為相容舊設定仍會拆分，但會產生 `legacy-quoted-list` warning。

## 已移除的鍵

`syslog_dns_template` 和 `syslog_dns_json` 已移除，因為 DNS syslog 使用固定的 JSON schema。無論取值為何，出現任一 key 都會以 `removed-config-setting` 拒絕設定；請刪除該 key。

## HTTP 健康檢查請求

HTTP 健康檢查和 URLTest 請求的 `Host` 只含主機與連接埠，不含憑證。IPv6 會保留方括號，非預設連接埠不會省略。建立連線和處理 TLS 伺服器名稱時，使用的是不帶方括號的主機。

請求路徑和查詢字串會保留設定中的原始點路徑段和百分號編碼。建構請求之前，honk 會拒絕 authority 含多餘斜線、包含反斜線或內嵌 ASCII 空白／控制字元的 URL。被拒絕的 URL 不會出現在健康檢查的 warning 中。

HTTP 探測會把 `200–499` 的任何最終狀態碼視為成功，因此重新導向或 `404` 也算通過。回應 header 超過 16 KiB 或不完整時，探測失敗。

## 關閉

在 TC 後端，`shutdown_wait_connections: true` 讓已接受的連線在退出時最多有五秒自然結束，之後關閉剩餘連線並等待其退出。這段寬限只在正常關閉、資料路徑健康且有作用中的 runtime epoch 時生效，不分長短連線。

關閉時使用最近接受的設定；reload 被拒絕時保留舊值。這個開關不影響 reload 退役、DNS/狀態持久化、NFQUEUE/eBPF 清理，也不影響原生 API 獨立的[五秒 HTTP 寬限期](./api.md#原生-api)。

XDP 先關閉擷取准入並卸離實體鏈路，再等待 Endpoint 的輸出與完成佇列排空。TUN 先關閉准入並撤下擷取路由，在 Endpoint 排空期間保留黑洞路由；確認正常停止後才移除自有規則，失敗則保留防護與設定收據。此開關不會讓 XDP 或 TUN 封包連線取得自然結束的寬限期。

這不是優雅重啟，也不是總退出時間的限制：[已持有的清理和阻塞工作](../design/control-plane.md#終止所有權)仍須完成。

## socket mark

`so_mark_from_dae: 0` 或省略該項時，保留歷史上的實際 mark `0x100`。非零值會取代 `0x100`，不會和它按位元 OR。honk 會在 connect/send 之前原樣套用這個 mark，作用於代理 carrier、bootstrap/DNS、健康檢查、訂閱和 UI 下載。資料路徑依設定值做精確的旁路比對；只帶有 `0x100` 這一個位元並不能免於攔截。TC 會清除透明監聽接受的 TCP socket 上繼承的 mark。TUN 和啟用 Host 的 XDP 在綁定 DNS、Clash 與原生 API 監聽前設定並核對旁路 mark，服務端接受的 socket 保留該值。必須設定 mark 的實體出站 socket 會傳播權限拒絕等錯誤。

dae 全域純量沿用 honk 既有的**十六進位優先**詞法規則：裸寫 `10` 和 `0x10` 都表示十進位 **16**，而不是 10。格式錯誤或溢位的文字會產生診斷，並退回原始值 `0`（實際生效 `0x100`），務必明確寫 `0x` 字首（如 `0x100`）。這與[直連規則 mark](./routing.md#策略路由-mark) 不同：後者沒有字首時按十進位解析（`direct(mark: 10)` 就是 10），錯誤值直接拒絕設定。

全域與規則 mark 的驗證都會拒絕保留位 `0xc0000000`；全域 mark 還會拒絕 TPROXY 位 `0x08000000`，daens 會把該位路由到自己的 listener，因此全域 mark 保留的是 `0xc8000000`。

這個值在啟動網路 I/O 之前確定，作用於整個行程；修改需要重啟，不能透過 SIGHUP 切換。非零的直連規則 mark 會取代該直連流的全域策略路由有效位，代理 carrier 和 bootstrap 仍使用全域值。直連流還會攜帶內部分類中繼資料；請使用 [路由參考](./routing.md#策略路由-mark) 中帶遮罩的 IPv4/IPv6 `ip rule` 範例。honk 不負責安裝使用者的 WAN 策略路由表、路由、來源位址規則或 NAT 設定。

## reload 健康檢查與 TLS 模式

以下參數在啟動時確定。reload 若改變生效值會被拒絕，目前的設定與已安裝的探測器保持不變：

- `check_interval`。
- 第一個 `tcp_check_url`，包括其備援位址、路徑和查詢字串。首項缺失或為空都會關閉 HTTP 探測；後續項不參與比較。
- HTTP 探測啟用時的 `tcp_check_http_method`。空值與 `HEAD` 等價。
- 一般節點探測使用的 `udp_check_dns` 生效目標。選擇時會去除首尾空白、忽略空項，依序取第一個 IP 常值、第一個網域名稱或最後的 `8.8.8.8:53`。reload 檢查只比較設定中的位址或網域名稱及其連接埠，不解析 DNS。網域名稱比較不區分大小寫，並忽略一個結尾句點，因此 `dns.example:53` 和 `DNS.EXAMPLE.:53` 是同一目標。保留該生效目標時，reload 可以更新路由復原用的明確清單。
- `tls_implementation` 在原生 TLS 與 uTLS 之間的切換。比較 `utls` 時不區分大小寫。

dae 設定中的 `check_tolerance` 仍可透過 reload 更新 URLTest 群組的容差。群組層級的檢查 URL 和直接連線探測仍沿現有路徑動態更新。reload `utls_imitate` 只會儲存相容設定值，不會改變指紋。

Score 群組還會對第一個 `tcp_check_url` 發起 QUIC 握手探測。重新載入後新增第一個 Score 群組即可啟用，無須重新啟動。URL 必須以小寫 `https://` 開頭，否則 Score 只使用其他探測，並透過 `quic_probe` 回報降級。

UDP DNS 目標在啟動時按健康檢查逾時嘗試初始化。本機拒絕或初始化逾時會讓設定目標保持待定，留給後續健康檢查週期重試；honk 不會替換預設目標，也不會降低節點健康狀態，獨立的 QUIC 檢查仍可繼續。首次成功解析出的位址隨後保持固定。延後的解析和 DNS 交換共用同一次探測的絕對期限；一般解析失敗仍保留既有的預設回退。

## 流量入口與攔截

預設由 TC 攔截流量。可透過 `datapath { ... }` 明確選用 [Linux XDP](#擷取後端選擇)（閘道器與/或 [Host Endpoint](#xdp-host-endpoint)）或 [Linux TUN Endpoint](#linux-tun-endpoint)。

- **TC（預設）：** `lan_interface` 上的 hook 會攔截 LAN 用戶端經本機轉發的流量，`wan_interface` 上的 hook 會攔截本機發起的 TCP/UDP。需要使用者空間處理的流量經 `dae0` 送進 `daens` 命名空間，由 `sk_lookup` 交給 `tproxy_port` 上的透明代理 TCP/UDP listener；有歧義的 LAN 轉發 UDP 由 NFQUEUE 暫存（`nfqueue_enable`）。
- **XDP（`datapath.xdp`）：** 實體 `lan`/`wan` 介面透過 AF_XDP 擷取封包（[輔助裸 IP LAN](#輔助-l3-lan) 經 TCX ingress 與私有 `honk-l3-<n>` TUN），`xdp.host` 透過 TCX 與私有 `honk-host-<n>` TUN 攔截本機發起的出站流量。需要中繼的 TCP/UDP 由 Endpoint 在本機終止，不經過 `dae0`、`daens` 或 NFQUEUE。
- **TUN（`datapath.tun`）：** 符合 `capture { ... }` 前綴的路由透過五條自有 RPDB 規則進入 honk 獨佔的 Linux TUN，並在 Endpoint 本機終止，不使用 TC hook、`dae0`/`daens` 或 NFQUEUE。
- **Mock（`--mock-ebpf`）：** 不攔截流量（僅限 TC；XDP 和 TUN 拒絕該參數）。

honk 不提供 `mixed-port`、`redir-port`、HTTP 或 SOCKS 代理監聽。Clash API 的 `GET /configs` 將 `port`、`socks-port` 和 `mixed-port` 回報為 `0`。`tun` 物件會回報已接受的 TUN 設定（包括 `enable`）。就緒狀態另行回報。除透明代理監聽外，honk 只監聽選用的 [DNS 位址](./dns.md#獨立-listenerbind)與 [experimental](./experimental.md) 設定的 API 位址。請參閱 [TC 封包路徑](../design/overview.md#封包路徑)。

## 網卡語義

`lan_interface` 為空時，honk 不安裝 LAN TC hook，也絕不會用 `lo` 替代。僅有 WAN 的閘道器因此只使用 `wan_interface`；經過這些 WAN hook 的本機 TCP/UDP 流量仍會被代理，但不會額外安裝 LAN 攔截。

多個網卡使用 `lan_interface: 'eth0', 'eth1'`；`wan_interface` 也採用相同語法。將整個逗號分隔列表放在一組引號內，例如 `lan_interface: 'eth0,eth1'`，會建立一個網卡名稱，而不是兩個。

在乙太網路父裝置上，VID 非零的 VLAN 標籤訊框屬於 VLAN 裝置。要管理該子網路，請列出 `eth1.20`；VLAN-aware bridge 則列出 `br0.N`。VLAN-aware bridge 拓撲尚未經過真實流量驗證。參見[介面 hook 集合](../design/datapath.md#介面-hook-集合)。

`auto` 在所有使用處都會去除首尾空白，且不區分 ASCII 大小寫，所以 `AUTO`、` auto ` 和只剩空白的項目都算 `auto`。`.dae` 的列表解析器會丟棄真正為空的項，因此空列表仍表示沒有介面。`auto` 會解析為擁有最低 metric IPv4 預設路由的網卡。沒有這條路由時，該項目會保持待定，絕不退回 `lo`，直到預設路由出現。同一列表裡明確命名的網卡照常運作。只有存在 `auto` 項時才會讀取路由表；路由表讀不出來是錯誤，不能當作沒有預設路由：啟動時會失敗，執行期間失敗則保持現有繫結不變。

網卡存在即繫結，不要求 `IFF_UP`。角色按網卡區分，見[介面 hook 集合](../design/datapath.md#介面-hook-集合)，因此 LAN/WAN 共用的網卡不會改變其他 LAN 網卡的 hook。bond、bridge 或其他 master 的成員會透過該 master 繫結，但 `vrf` 和 `openvswitch` 的成員則保持自身。LAN bridge 還會以 LAN 角色繫結它的連接埠；bond 的 hook 只掛在邏輯 master 上，不會掛到成員。

每個已設定的項目都是 lazy 繫結，不會導致啟動失敗。網卡尚不存在、沒有預設路由的 `auto` 項目，或被拒絕的連結型別，都不會繫結任何 hook，其流量在繫結之前不會被攔截。TCX link 建立、更新或驗證失敗時，項目可能只繫結了部分 hook，此時有效的 hook 仍可能攔截流量。項目完全沒繫結 hook，或只繫結了部分 hook，都會由 `interface_binding` [降級](./api.md#原生-api)報告；`lifecycle.state` 仍是 `running`，監控時必須讀取這條降級。比對只看核心的主名稱，altname 視為不存在。裝置出現時會繫結，消失時會釋放 hook，以新網卡 index 重建的裝置會重新繫結。屬於尚不存在網卡的 `dns.bind` 位址不算網卡項目：繫結它仍會導致啟動失敗，錯誤為 `EADDRNOTAVAIL`。

連結型別決定程式族：

| 連結型別（`ifi_type`） | 訊框格式 |
| --- | --- |
| 乙太網路：eth、bond/team（其第一個連接埠為乙太網路時）、bridge、vlan、macvlan/macvtap、ipvlan、veth、netkit、vxlan、geneve、gretap、tap、dummy、macsec | `_l2` |
| `ARPHRD_NONE`（wireguard、tun、`collect_md` GRE、無 MAC 模式的 geneve/VXLAN-GPE）、PPP、RAWIP、IPIP、IP6TNL、SIT | `_l3` |
| GRE / IP6GRE | 僅當置位 `IFF_POINTOPOINT` 且未置位 `IFF_BROADCAST` 時為 `_l3`；否則拒絕 |
| `lo`、`vcan`、InfiniBand、802.15.4、nlmon 及其他所有型別 | 拒絕 |

這張表描述的是分類器，不是經過驗證的裝置支援矩陣。IPv4 GRE 和 `collect_md` GRE 的核心測試只檢查旗標與 TCX hook，不驗證隧道負載轉發。真實的 IP6GRE、IPIP、SIT、IP6TNL、PPP、RAWIP、tun 和 wireguard 裝置尚未經過實機驗證；GRE 以及這些 L3/NONE 程式族也都缺少端對端流量覆蓋。

如果核心回報網路 header 位於訊框起點後 14 位元組，且第 12–13 位元組與封包協定一致，`_l3` 程式就會按乙太網路 header 解析，而不是按裸 IP 解析。先設成乙太網路、再改為 RAWIP 的裝置就會這樣。線性頭超過 65550 位元組的訊框仍按裸 IP 解析。L3 bond 上經 AF_PACKET raw socket 發出的裸 IP，如果來源位址位元組恰好等於 EtherType，會被誤當作乙太網路解析；這類傳送方需要 `CAP_NET_RAW`，而該權限本身就能設定 honk 的 bypass mark。核心測試涵蓋了改型別為 RAWIP 的 TAP，不包括真實的行動網路模組。

IP6GRE 如果只有單播 remote、沒有明確的 local 位址，可能不帶 `IFF_POINTOPOINT`；即使它的封包本來可以按裸 IP 處理，也會被拒絕。既有 IP6GRE 不支援用 `ip link change` 原地修改：核心可能改掉點對點旗標，卻不清理 `header_ops`，於是隧道 header 仍在時，分類器會選擇 `_l3`。請刪除並重建裝置，不要原地修改。IP6GRE 的建立和流量都還沒有驗證。

被拒絕的項目不會繫結任何 hook，並會按每個 episode 記錄一次錯誤日誌，寫明網卡和原因。原因包括：連結型別不受支援；不支援的 bond/bridge 巢狀，或自身即是 master；`vrf` 裝置，此時應設定它的成員，VRF 成員會繫結自身；`dae0` 或 `dae0peer`。降級會以原因 `unsupported_type` 報告。即使被拒絕的是第一個已解析的 LAN 或 WAN 項目，也不會導致啟動失敗，或阻止其他項目繫結。型別不受支援的 bridge 連接埠會被默默跳過。bond 或 team master 的型別取自它目前的第一個連接埠，因此 InfiniBand bond 會被拒絕。L3S 模式的 ipvlan 和 `reorder_hdr off` 的 VLAN 裝置屬於不受支援的組合。

`IfaceWatcher` 訂閱連結、位址和 IPv4/IPv6 路由事件，每 60 秒協調一次。如果無法訂閱或無法註冊輪詢，它仍每 60 秒協調一次，但沒有事件通知，並報告 `iface_watch` 降級。它會隨網卡和預設路由的變化建立、更新或釋放所需的 LAN/WAN hook。拓撲變化仍用於 ECS 重新整理，並立即喚醒受健康狀態控制的出站探測；不過 honk 不再生成閘道器位址的 `direct(must)` 規則，也沒有隱藏的核心位址白名單。網卡列表設定本身的變更仍需重啟；閘道器管理存取請用[明確使用者路由](./routing.md#顯式本地路由)。啟動順序和會導致啟動失敗的條件見[介面協調](../design/datapath.md#介面協調)。

真實 LAN 繫結還會執行提示性的[自保覆蓋檢查](./routing.md#顯式本地路由)。無法確認時只會記錄 warning，不拒絕啟動或 reload，也不插入路由規則。

## 撥號模式

| 模式 | 嗅探 | 網域驗證 | 路由與撥號行為 |
| ---- | ---- | -------- | -------------- |
| `ip` | 否 | 不適用 | 保留原始目的 IP；不嗅探，也不重新執行路由。 |
| `domain` | 是 | 嗅探到的名稱必須通過與目的 IP 的 reality check。 | 驗證通過後可按網域重新執行路由；沒有網域規則命中時，仍由一般 IP/連接埠規則決定。代理出站可按已驗證的網域撥號。 |
| `domain+` | 是 | 否 | 保留初始 IP 規則決策，但允許代理出站使用嗅探到的網域作為目標。 |
| `domain++` | 是 | 否 | 根據嗅探到的 SNI/Host 重新計算非保留決策，再使用所得的代理網域目標。 |

直連、阻擋、`must` 及其他保留 handoff 保持最終決策，並保留原始 IP 目標。

## 資料目錄與資源路徑

`data_dir` 預設為 `/var/lib/honk`，必須是非空絕對路徑，並在行程內只設定一次。啟動時 honk 會遞迴建立目錄，再用一個私有隨機檔案做 create-new/remove 探測。候選目錄不可用時，只有通過同一探測的行程工作目錄能作為備援；兩者都不可用時，啟動失敗並報告兩項原因。使用 `--store db` 或啟用原生 API 密碼登入時，啟動過程不允許這種備援。舊根目錄是 `/var/share/honk`，也稱 `LEGACY_DATA_DIR`，用於讓既有資源繼續可用。舊快取和訂閱匯入會把符合條件的狀態複製到 `state/honk.db`。即使使用自訂的 `data_dir`，也遵循相同的備援順序。絕對的子路徑保持原樣。

`geoip.dat` 和 `geosite.dat` 嚴格使用以下順序中第一個已存在的普通檔案：

1. `$DAE_LOCATION_ASSET/<name>`
2. `<data_dir>/<name>`
3. `/var/share/honk/<name>`，也就是 `LEGACY_DATA_DIR`
4. 行程工作目錄中的 `./<name>`
5. `/usr/local/share/honk/<name>`，然後 `/usr/share/honk/<name>`
6. `/usr/local/share/dae/<name>`、`/usr/share/dae/<name>`，然後 `/etc/dae/<name>`

其他相對執行期路徑會按下表保留舊安裝。除日誌外，每次查詢會先檢查實際生效資料目錄中已有的副本，再檢查 `/var/share/honk` 中已有的副本，最後檢查各呼叫端既有的舊候選路徑。都不存在時，傳回 `data_dir` 下的路徑供建立使用；絕對路徑保持原樣。

| 路徑 | 解析與舊路徑回退 |
| ---- | ---------------- |
| 節點 `ech_config_path` | 依序優先使用已存在的 `<data_dir>/<path>`、已存在的 `/var/share/honk/<path>`，以及已存在的工作目錄相對路徑。都不存在時解析為 `<data_dir>/<path>`，讓讀取錯誤指出預期位置。 |
| `global.log_file` | 相對路徑一律透過只供建立使用的路徑 helper 解析為 `<data_dir>/<path>`，啟動時建立父目錄；它不會讀取或遷移 `/var/share/honk` 裡已有的日誌。絕對路徑保持原樣。在 Linux 上，新日誌檔案使用 mode `0600`；符號連結和非普通檔案會被拒絕，既有普通檔案的權限保持不變。honk 以附加方式寫入，檔案達到 10 MiB 時輪轉：目前檔案改名為 `<name>.1`，覆蓋舊副本，然後按相同檢查開啟新檔案，因此日誌最多佔用 20 MiB。重啟交接期間兩個執行個體共用該檔案時，只有檔案仍在原路徑上的執行個體會執行改名，另一個執行個體直接切換到新檔案，所以不會互相覆蓋輪轉副本。輪轉失敗時，例如新檔案打不開，honk 不再嘗試輪轉，繼續寫目前檔案直到 20 MiB，之後丟棄日誌行，並在 stderr 輸出一次 warning，直到重啟。主控台和檔案裡的時間戳記都是主機的本地時間，帶 UTC 偏移，例如 `2026-09-12T02:30:15.123456+10:00`。 |
| `experimental.cache_file.path` | 不再決定儲存位置，狀態儲存在 `<data_dir>/state/honk.db`。首次啟動時會依原有的解析順序讀取一次，用於匯入舊的 `cache.db`。見[升級說明](./experimental.md#從-cachedb-升級)。 |
| `experimental.clash_api.external_ui` | 依序優先使用已存在的 `<data_dir>/<path>`、已存在的 `/var/share/honk/<path>`，以及已存在的工作目錄相對目錄。都不存在時，dashboard 下載會使用 `<data_dir>/<path>`。 |
| 訂閱儲存 | 正文儲存在 `<data_dir>/state/honk.db` 中。每次啟動時，honk 會依序在 `<data_dir>/.sub`、`/var/share/honk/.sub`、`./.sub` 中尋找第一個私有的舊儲存，匯入已啟用訂閱的正文，然後刪除已複製的檔案。見[訂閱參考](./subscription.md#抓取持久化與恢復)。 |

## 預熱與撥號預算

`preconnect_node_count`、`udp_warm_node_count` 和 `max_concurrent_dials` 取非負整數，例如 `4`；`preconnect_node_count` 還接受不區分大小寫的 `auto`。其他值會以 `invalid-config-value` 拒絕設定。這三個欄位與代理群組的互動見[群組設計](../design/groups.md)。

## 擷取後端選擇

省略 `datapath` 時，常駐程式使用 TC；`datapath {}` 或 `datapath { tc {} }` 明確選擇 TC。Linux XDP 使用 `xdp` 子塊：

```dae
global {
    dial_mode: ip
}
datapath {
    xdp {
        lan: lan0
        wan: wan0
    }
}
```

`xdp.lan`、`xdp.wan`、`xdp.host` 三者合計至少設定一個介面。

| `xdp` 欄位 | 預設值 | 取值、上限與准入規則 |
| --- | --- | --- |
| `lan` | `[]` | 逗號分隔的明確介面名稱（1–15 位元組 ASCII `[A-Za-z0-9_.-]`，拒絕 `.`、`..`、`lo` 與不分大小寫的 `auto`），跨重複行或 include 追加。容納實體乙太網路/802.3ad bond 根介面與[輔助裸 IP（`ARPHRD_NONE`）介面](#輔助-l3-lan)。僅 `lan` 接受緊接名稱後的未加引號 `?`（如 `wg0?` 或 `'wg0'?`；拒絕 `'wg0?'`、`wg0 ?` 以及已存在的乙太網路介面加 `?`）。上限：`lan + wan <= 24`，帶 `?` 的選用 L3 LAN `<= 8`（且 `lan`/`wan` 至少有一個非選用實體候選介面），實體根介面 `<= 16`；名稱在 `lan`/`wan`/`host` 三表間唯一（`wg0` 與 `wg0?` 衝突）。不得有預設路由從被擷取的 LAN 介面輸出。變更需重新啟動。 |
| `wan` | `[]` | 逗號分隔的純實體明確介面名稱（`<= 16`，`lan + wan <= 24`，不接受 `?`，三表間唯一）。啟動時拒絕任何經被擷取介面輸出的預設路由——路由器/本機自身的預設路由出口應設定到 `host`。變更需重新啟動。 |
| `host` | `[]` | 逗號分隔的本機出口明確介面名稱（`0..=4`，不接受 `?`，因為 `host` 本就支援等待缺失連結；三表間唯一，且不得與實體或輔助擷取樹重疊）。可單獨執行（純 Host 模式需 `packet-ebpf`/`ebpf` 建置且 `workers` 為預設 `1`）。見 [XDP Host Endpoint](#xdp-host-endpoint)。變更需重新啟動。 |
| `xsk` | `zerocopy`（強制） | 實體 AF_XDP 擷取模式：`zerocopy`、`auto` 或 `copy`。省略仍強制 `zerocopy`，失敗**不會**退回 `copy`；`auto` 依各成員能力與所需區段數選擇。省略與明確 `zerocopy` 在 reload 時等價；切換生效模式需重新啟動。Host 不使用 AF_XDP 佇列。 |
| `workers` | `1` | 規範單一數字 `1`、`2`、`3` 或 `4`。`W > 1` 要求 `lan`/`wan` 至少有一個非選用實體候選介面、至少一個實體成員具有 `W` 個雙向佇列，且繼承的 CPU 親和集合至少包含 `W` 個 CPU。純 Host 模式僅允許 `1`。變更需重新啟動。 |
| `dns_projection` | `true`（設定了 `lan` 或 `host` 時） | 嚴格布林值 `true` 或 `false`。僅在 `lan` 或 `host` 非空時允許明確設定；純 WAN XDP 拒絕任何明確布林值。見 [XDP Endpoint DNS 投影](#xdp-endpoint-dns-投影)。變更需重新啟動。 |
| `poll_mode` | `adaptive`（策略） | `event` 或 `adaptive`。二者均從 Event 啟動；僅在符合 `busy_poll` 與 `calibration` 時進入 Busy。**可熱重新載入**（重置本機資格累計，不重置行程配額或債務）。見[有界自適應輪詢](#有界自適應輪詢)。 |
| `busy_poll { ... }` | 無 | 選用單例區塊，內含 9 個必填無號十進位整數及選用單例 `calibration { ... }` 子區塊。**可熱重新載入。** 見[有界自適應輪詢](#有界自適應輪詢)。 |
| `tcp_congestion_control` | `cubic` | `cubic` 或 `bbr`（BBRv3，不含 ECN），套用於主 XDP realm 與輔助 L3 LAN / Host scope 的使用者空間 TCP。省略與明確指定 `cubic` 在重新載入時相同；拒絕明確 `null` 及在 `datapath.tc` 中設定。切換生效演算法須重新啟動。低封包遺失區域網路維持 `cubic`，高 BDP、封包遺失或弱 Wi-Fi 連線依需求選用 `bbr`。 |

需要中繼的 Direct TCP/UDP 由 Endpoint 在本機終止，再用新 socket 轉發。選擇 XDP 不會把所有封包都改為中繼。舊版平鋪設定見[遷移說明](../../migration/zh/datapath-v2.md)。

介面角色是可信的 LAN/WAN 入站分區，不是執行方式；必須繫結發現的全部 RX 佇列。XDP 不可同時設定 `global.lan_interface` 或 `global.wan_interface`。切換後端、改變 LAN/WAN/Host 各自的順序、LAN 的 `?` 或生效的裝置設定都需要重新啟動。未知欄位和不支援的流量標記均拒絕。`wan` 只接收實體介面，`lan` 也接收[輔助裸 IP 介面](#輔助-l3-lan)。

實體擷取的 `datapath.xdp.xsk` 可設為 `copy`、`zerocopy`（預設）或 `auto`；省略仍強制 ZeroCopy。Auto 依成員能力與所需區段數選擇，每次繫結都會回讀確認，選定模式失敗後不會重試其他模式。省略與明確設定 `zerocopy` 在 reload 時等價；變更模式需要重新啟動。TC 和 TUN 拒絕明確設定模式；Host 不使用 AF_XDP 佇列。

`datapath.xdp.workers` 僅適用於 XDP，接受 `1`（預設）、`2`、`3` 或 `4`，修改有效值需要重新啟動。設定 `W > 1` 時，至少一個實體成員必須有 `W` 個雙向佇列，行程繼承的 CPU 親和集合也至少要有 `W` 個 CPU。不同成員的佇列不可相加；Host 和輔助 LAN 不提供實體佇列。每個實體 worker 在獨立執行緒上持有自己的佇列與 Stack 分片。獨立的非同步協調器負責 Host 擷取；純 Host 設定不啟動任何實體 worker。實體 worker 共用記憶體與流數上限，以及一份可選的 Busy 配額；校準涵蓋每個 worker 的佇列與 CPU。

舊部署若依賴 Copy，請在新 `xdp` 子塊中指定 `xsk: copy`；省略 `xsk` 不會自動回退到 Copy。

JSON、TOML 和 YAML 都在 `datapath` 下放一個非 null 的後端物件。空的 `datapath` 物件或多個後端鍵都會被拒絕；明確選擇 TC 寫作 `{"datapath":{"tc":{}}}`。介面清單是字串陣列。以下三例選擇相同的裝置：

```json
{"datapath":{"xdp":{"lan":["eth1","wg0?"],"xsk":"auto"}}}
```

```toml
[datapath.xdp]
lan = ["eth1", "wg0?"]
xsk = "auto"
```

```yaml
datapath:
  xdp:
    lan: [eth1, "wg0?"]
    xsk: auto
```

### XDP 准入限制

XDP 不可同時設定 TC 的 `global.lan_interface` 或 `global.wan_interface`。每個實體成員必須繫結所有發現的 RX 佇列，且不得已有外部 XDP 程式；任何預設路由都不能從受擷取的輸出離開。啟動後仍須由操作者維持這項條件。實體入口提供來源 MAC，但沒有經認證的行程事實；未啟用 Host 時，pname 使用 Missing 語義並透過現有 `pname_routing` 回報降級，路由器本機發起的流留在核心。具 IP 位址的乙太網路與 bond 介面皆可作為實體根介面，位址本身不是拒絕理由。實體 link 由 FD 持有，行程退出時 detach；honk 修改的 VLAN RX stripping 位元在正常停止或啟動失敗時恢復，SIGKILL 後保持關閉。更多限制見 [XDP 介面選擇與重新載入](../design/datapath.md#xdp-介面選擇與重新載入)。

### 輔助 L3 LAN

```dae
datapath {
    xdp { lan: eth1, wg0? }
}
```

至少設定一個實體 XDP `lan` 或 `wan` 後，`xdp.lan` 可額外加入裸 IP 入口。最多設定八個名稱不同的輔助介面；它們不計入實體 worker 或 RX 佇列。介面必須實際承載裸 IP（`ARPHRD_NONE`）、沒有硬體位址、MTU 為 1280–65535、不得作為預設路由的出口，且未啟用 BIG TCP。乙太網路、PPP 或 GRE 裝置不會只因名稱而獲准。此角色不適用於 TC 或 TUN。Host 出口必須與這些介面分開。實體介面 XDP 准入失敗時，絕不退回 TCX。

缺少 `wg0?` 時以 `waiting_link` 啟動；缺少 `wg0`，或已存在的乙太網路介面帶 `?`，都會拒絕啟動。合格但尚未啟用的介面可用任一種寫法等待。就緒後，兩種寫法都會在介面重建時重新繫結，但絕不繫結不合規的替代介面。作用中的繫結使用 TCX ingress 與自有、無位址、非持久的 `honk-l3-<n>` TUN。不要將這些生成名稱用作設定的介面名稱。honk 不為內部 TUN 建立路由、策略規則或位址，也不移除既有 ingress 過濾器：若 Endpoint 重定向會略過既有的傳統分類器，該輔助介面便無法繫結。在**被實體擷取的介面**上監聽 UDP 53 的 WireGuard 伺服器，需要為該監聽器設定明確的靜態 `direct(must)` 流量規則；本機服務豁免不涵蓋連接埠 53。

### XDP Endpoint DNS 投影

`datapath.xdp.dns_projection` 是選用布林值，僅適用於至少有一個 `lan` 或 `host` 介面的 XDP 設定。省略與 `true` 都啟用投影；`false` 關閉。有效值變更需要重新啟動。TC、TUN 與沒有合格介面的 XDP Endpoint 必須省略；在這些設定中明確寫出任一布林值都會被拒絕。合併分段或 include 中的重複宣告，以及結構化輸入中的明確 `null`，也會被拒絕。

LAN、輔助 L3 LAN、Host、TUN、TC 與設定的 `dns.bind` 監聽器在同一個控制面內共用 DNS 路由事實。實體 XDP WAN 可以回應連接埠 53，但不發布也不查詢這些事實，也不觸發回填；VLAN 繼承其根介面角色。

目的連接埠非 53 的純 TCP SYN 或完整 UDP 資料報，在有序策略選中無 mark 的 `direct(must)`，或在任意 `dial_mode` 的 Rule 模式中選中一般無 mark 的 `direct` 時，可走核心路由。事實缺失、過期或衝突時，不授權新的原生流；靜態 D1 規則，包括 `:53 direct(must)`，維持不變。

完整的 UDP 資料報可以有空酬載，或帶有 IPv6 atomic fragment 標頭。真正需要重組的第一片無法取得或續簽 DNS 原生歸屬：新流走 Endpoint 路徑，而既有的原生 pending 流若沒有 conntrack 匹配，會丟棄該封包。後續分片沒有連接埠，沿用既有的分片判定，不重新查詢 DNS。靜態 Direct 與已確認的 conntrack 匹配維持原行為。

TCP 與 UDP 合計最多有 8,192 條等待相符 conntrack 證據的 DNS 原生流。達到上限時，新流改為競爭 Endpoint 歸屬。在 conntrack 接手之前，重複的 SYN 或後續資料報仍須符合當時的策略；失去許可時會丟棄該封包，不會拆分同一條流。同一條流競爭且有限次檢查仍無法判定所有者時，只丟棄該封包。相符的 conntrack 項目，或閒置 30 秒後的回收，可以退役 pending 記錄；30 秒不是保證刪除時間。

啟用 DNS 投影時，觀測到 `notrack` 會在每次擷取中警告一次並設定 [`notrack_observed`](./api.md)，不會停用投影。不可達或只作用於迴環的規則，以及 Host 出口，不受影響。若規則讓被捕獲的 LAN 或輔助 L3 LAN 流量無法建立 conntrack，非 SYN TCP 可能遭丟棄，不同的未確認 tuple 可能累積至 8,192 上限。此時請設 `datapath.xdp.dns_projection: false` 並重新啟動。非零或無法證明的 zone 在啟動時與定期檢查中都會造成致命錯誤。

### XDP Host Endpoint

使用包含 `packet-ebpf` 的建置（`ebpf` 也包含此特性），可在明確指定的出口介面上分類本機發起的 TCP/UDP：

```dae
datapath {
    xdp { host: eth0 }
}
```

設定 1–4 個不同名稱。拒絕 `lo`、`auto`、與實體擷取範圍（包括 bond 成員與 VLAN）或輔助 LAN 重疊的介面。見[遷移說明](../../migration/zh/gateway-host.md)。純 Host 設定不需要實體佇列，因此只支援預設的單一 worker。更改介面清單需要重新啟動。

支援的乙太網路、VLAN、網橋或裸 IP 出口（例如 WireGuard）需要 MTU 1280–65535 與一般的 GRO/GSO 大小。介面不存在時等待連結出現；不相容的介面無法取得 hook。每個使用中的出口各自擁有一個無位址、非持久的 `honk-host-<n>` TUN。不要為這些私有裝置新增位址、路由或封包改寫程式。honk 不修改主路由，也不要求主機防火牆為空。

#### XDP Host 的 PPP 出口

`pppoe0` 等 PPP 出口必須為 `ARPHRD_PPP`、kind `ppp`，設有 `POINTOPOINT` 而未設 `BROADCAST`，沒有硬體位址或獨立的父介面，MTU 為 1280–65535，且未啟用 BIG TCP。RTNL 不會揭露 PPP 通道的承載裝置：不得將底層實體介面、其 VLAN 或主介面同時納入實體或輔助擷取。刪除並重建介面，或變更 ifindex、管理狀態、MTU，會觸發重新繫結；只更換 IP 位址則不會。既有 TCP 連線不會移轉至新繫結。

#### XDP Host 的 RAWIP 與固定隧道出口

`ARPHRD_RAWIP` 接受未提供、空白或 6 位元組的鏈路位址。傳送時逐一核對封包：僅接受裸 IP 或帶有 14 位元組乙太網路標頭的 IP；回注一律使用裸 IP。底層承載介面（包括裝置未回報者）不得與擷取拓樸重疊。點對點 `ipip`、`ip6tnl`、`sit` 及 IPv4 `gre` 必須有固定單播端點，並明確指定同一網路命名空間內不重疊的承載介面。固定隧道需要 MTU 1280–65535，且不得啟用 BIG TCP。不接受 `ip6gre`、多點或中繼資料 GRE、GRE tap/ERSPAN、自動 SIT、`vti`/`vti6`/`bareudp`。這些規則不擴大輔助裸 IP LAN 的准入範圍。

固定隧道不支援 FOU/GUE。承載介面不得是迴路介面、無法驗證的裝置（包含私有 TUN）或另一個已設定的 Host 介面；同層 VLAN 可以共用未受擷取的底層介面。

已證明可 Direct 的封包沿用原 socket，Endpoint 流固定在原出口，回覆由該出口注入 Linux。行程名稱是 socket 觀測，不能證明每次 `sendmsg` 的呼叫者。Host 模式中，honk 要求本機發起的 socket、管理與 DNS 監聽器使用有效的 bypass mark。容量與延遲封包見 [XDP 資料路徑設計](../design/datapath.md#xdp-介面選擇與重新載入)。`datapath.tun` 有獨立的 `host_facts` 契約。

### Linux TUN Endpoint

以 `datapath.tun` 明確選用 honk 建立的非持久化 Linux TUN。以下資源由操作者選擇。

```dae
global {
    so_mark_from_dae: 0x100
    dial_mode: ip
}
datapath {
    tun {
        name: honk0
        mtu: 1500
        queues: 1
        host_facts: true
        address4: 198.18.0.1/32
        address6: fd00:686f:6e6b:100::1/128
        table: 202
        rule_priority: 10000
        capture {
            0.0.0.0/0
            ::/0
        }
    }
}
routing {
    fallback: direct
}
```

| `tun` 欄位 | 必需值與准入 |
| --- | --- |
| `name` | 必填；1–15 個 ASCII 位元組，僅限 `[A-Za-z0-9_.-]`，拒絕 `.`、`..`、`lo` 和不分大小寫的 `auto`。該 netns 內必須尚無同名連結，絕不接管或替換既有連結。 |
| `mtu` | 可省略，預設 `1500`；整數 `1280..=65535`。 |
| `queues` | 可省略，預設 `1`。接受 1 到 8 的整數，包括非 2 的冪。大於 1 時要求 `host_facts: false`。變更需重新啟動。 |
| `address4` / `address6` | 至少設定一個，嚴格使用 `/32`、`/128` 主機前綴。拒絕 unspecified、multicast、broadcast、mapped IPv6、link-local 及重複的本機位址。 |
| `table` | 必填；`1..=0xfffffffe`，排除 `253..=255`。任何現存 route/rule 都不得使用此專用表。 |
| `rule_priority` | 必填，第一優先順序 P；`P >= 1` 且 checked `P+4 < 32766`。五個優先順序 `[P,P+4]` 必須全部空閒。 |
| `host_facts` | 可省略的嚴格布林值，預設 `false`。`true` 要求 `queues: 1`、包含 `packet-ebpf` 的建置與真實來源擷取。變更需重新啟動。 |
| `capture { ... }` | 必填，1–64 條已設定位址族內的規範 CIDR 網路。拒絕主機位元與互相包含的冗餘前綴；排序並去重。僅接受裸前綴，不接受鍵值條目或巢狀區塊。 |
| `tcp_congestion_control` | 可省略，預設 `cubic`（序列化時預設省略）；`cubic` 或 `bbr`（BBRv3，不含 ECN），套用於一般及 `host_facts` TUN scope 的使用者空間 TCP。拒絕明確 `null`，切換生效演算法須重新啟動。低封包遺失本機連線維持 `cubic`，高 BDP、封包遺失或遠端用戶端連線依需求選用 `bbr`。 |

TUN 不接受 XDP 介面、繫結或輪詢設定。dae 的多個分段或 include 可補充同一 `tun` 後端的不同設定，不可重複欄位或 `capture` 區塊。結構化輸入只接受一個 `tun` 物件。

要求 Linux、`/dev/net/tun`、建立/設定 TUN 與套用 `SO_MARK` 的權限，不能傳 `--mock-ebpf`。NFQUEUE 可省略或設為 `false`，並保持 `global.lan_interface`/`wan_interface` 為空。拒絕非零 traffic rule/default mark、MAC 謂詞及其否定；行程名稱謂詞要求單佇列 HostFacts。既有四種 dial mode 均可使用。參見 [pname](./routing.md#pname)。

對每個已啟用位址族，honk 驗證系統 priority-0 local rule，並安裝恰好五條自有 RPDB rule；M 為有效 `global.so_mark_from_dae`，T 為 `tun.table`，P 為 `tun.rule_priority`：

| 優先順序 | 精確匹配 | 動作 |
| --- | --- | --- |
| P | `fwmark M/0xffffffff` | `lookup main` |
| P+1 | `fwmark M/0xffffffff` | `prohibit` |
| P+2 | `iif <tun.name>` | `lookup main` |
| P+3 | `iif <tun.name>` | `prohibit` |
| P+4 | 全部流量 | `lookup T` |

系統 local rule 先執行，32766/32767 的普通 main/default rule 保留。T 中每條 capture prefix 先安裝 metric 32760 的 static blackhole guard，Endpoint 啟動後才加入經 TUN 的 metric-1024 unicast route。不複製 main 表，不合成私網豁免。daemon socket 經 P/P+1 旁路；寫入 TUN 的回覆作為新介面 ingress 進入核心，經 P+2/P+3 回程。main 缺路由時終止，不重新進入 TUN。

兩個位址族的使用中 capture 都使用 metric 1024：Linux 會規範化 IPv6 的 metric 0，而 IPv4 刪除時 metric 0 表示通配。Exclusive create、回讀與刪除均使用完整 route key：table、位址族、prefix、output interface 與 metric。Blackhole guard 保持 32760。

操作者持有 main/default 路由、WAN/LAN 位址、NAT、防火牆與 forwarding 開關，並須保持拓撲穩定。每個已啟用族都須有可用來源位址與非 TUN 的 main uplink；拒絕 main/default 中經 TUN 的路徑、額外 local rule、P 之前的其他 rule、VRF/l3mdev、未知 selector/action 及其他對 T 的引用。擷取段與回包段必須保持實際 L3 策略輸入，不宣稱外部 NAT 等價。拓撲變化或通知遺失關閉擷取；watcher 不是抵禦並行特權路由修改的原子柵欄。僅自有 TUN 設定 `rp_filter=0`，IPv6 關閉自動位址產生/RA，明確設定 NODAD 位址。

啟用 IPv4 時，TUN 啟動會在建立 TUN 裝置或其設定收據之前讀取 `net.ipv4.conf.all.rp_filter`。啟用 `host_facts: true` 時，會先建立來源收據、pin 目錄與 BPF 程式。接受 `0` 和 `2`；嚴格模式（`1`）、未知值或讀取失敗均拒絕啟動。請在啟動 honk 前將其設為 `0` 或 `2`。Linux 驗證本機交付回覆的來源位址時，使用 `iif=lo` 和封包的 mark（未標記的實體承載回覆為 `0`）反向查路由。在 TUN capture RPDB 下，該查詢命中經 TUN 的捕獲路由，與真實入站介面不符，因此嚴格模式會丟棄代理/Direct 承載回覆。有效設定取 `max(all, interface)`，自有 TUN 的 `0` 無法降低全域 `1`。honk 從不寫入全域值，也不修改 WAN/LAN 的 `rp_filter`。操作者在啟動後改為嚴格模式不會被執行時偵測。僅 IPv6 的 TUN 不讀取也不因該 IPv4 設定而拒絕啟動；IPv6 沒有對應的 `rp_filter` 設定。

Setup 以 create-new、拒絕符號連結、mode 0600 建立 `<data_dir>/state/tun-<netns_cookie>-<instance_nonce>.json` 收據，記錄完整原始碼 SHA、PID/starttime、netns cookie、link/attachment identity 及精確 address/route/rule key。每次外部變更前先持久化 Intent；ACK 與 Removed 狀態均持久化並 fsync。它只供操作者精確核對清理，不授權重放 setup、接管資源或刪除歸屬不明物件。詳見 [TUN setup 與拆卸](../design/datapath.md#linux-tun-endpoint)。

Direct TCP/UDP 明確使用 Endpoint relay：真實 TUN FD read → scoped Stack → canonical Router → 新建 direct/proxy outbound → 生成回覆 → 所屬分片的 FD。啟用 `host_facts: true` 時，經認證的應用 socket 記錄攜帶原始來源事實進入獨立 Host scope；見證過但沒有歸屬的記錄仍按 plain 處理，尚未證明為 Transit。只有經認證的 Host 來源且名稱存在時，才提供行程名稱；Missing 不匹配正向謂詞，但匹配其否定。兩個 scope 共用一份行程級 capture 預算：有效記憶體不可讀時為 384 MiB，否則取有效記憶體（主機與 cgroup 限制中可讀取的較小值）的八分之一、限制在 384 MiB–4 GiB，並在有效記憶體低於 768 MiB 時進一步縮減（見 [netstack 設計](../design/netstack.md)）。獨立 DNS 與透明 DNS 共用路由事實。來源准入要求真實支援，來源錯誤不能回退 plain；讀取延遲不刷新原始來源有效期。生成回覆不提供原 operation 或 pre-NAT/TTL 等價。

切換後端或改變規範化後的 TUN 裝置設定（包括 `queues`、`host_facts` 與 `tcp_congestion_control`）均需重新啟動。省略時分別等同於 MTU 1500、`queues: 1`、`host_facts: false` 與 `tcp_congestion_control: cubic`。policy/group/DNS/訂閱/mode 更新沿用既有 FD 與 scope。`dns.bind` 語義變化仍需重新啟動。正常停止時先撤銷 capture，等待真實 owner 退出，再移除自有 rule/guard 與設定收據，恢復 main 路由。失敗或未確認清理時保留 blackhole、rule 與收據，供停源後核對並精確清理；不自動重開、接管或回退後端。

`/configs.tun` 報告已接受設定（`enable`、`device`、`mtu`、`stack: "honk"`），IPv6 投影由 `address6` 決定；這些欄位不是就緒證明。就緒由 `capture_ready()` 後的 lifecycle Running、`TUN datapath ready` 與 sd_notify 表達；native datapath 可見性為 `partial`（`state` 可為 `unknown`）。

### 有界自適應輪詢

XDP 的 `datapath.xdp.poll_mode` 接受 `event` 或 `adaptive`。省略表示選擇 adaptive **策略**，不是立即進入 Busy：owner 從 Event 開始。明確設定 `event` 禁止主動輪詢，但允許保留完全相同的調參與校準區塊，用於 Event/adaptive 對照。TC/TUN 拒絕任何明確模式（包括 `event`）及任何 `busy_poll` 區塊。輪詢與校準可重新載入而不重建裝置；變更會清除本機資格累計，但不重置行程配額或債務。

`datapath.xdp.busy_poll` 是選用的單例區塊；出現時下列九個整數全部必填，不提供已校準的 PPS 預設值。值採用無號十進位整數，不接受 duration 字串或浮點數。

| 欄位 | 型別 | 接受的安全/表示邊界 |
| --- | --- | --- |
| `pps_enter` | `u32` | `1..=4294967295` |
| `pps_exit` | `u32` | `0 <= pps_exit < pps_enter` |
| `observation_window_us` | `u32` | `1..=60000000` 微秒 |
| `enter_windows` | `u16` | `2..=65535` 個連續完整視窗 |
| `exit_windows` | `u16` | `1..=65535` 個連續完整視窗 |
| `max_busy_us` | `u32` | `1..=1000` 微秒且 `<= budget_us` |
| `empty_rounds` | `u16` | `1..=65535` 個完整空裝置輪次 |
| `budget_window_us` | `u32` | `1..=60000000` 微秒（W） |
| `budget_us` | `u32` | `0 < budget_us < budget_window_us`（B） |

唯一的可選子區塊是單例 `datapath.xdp.busy_poll.calibration`。出現時全部欄位必填：正整數 `schema: u16`、正整數 `counting_revision: u32`、`executable_sha256`、`context_sha256`、`parameter_sha256`、`status: candidate | qualified` 和 `evidence_manifest_sha256`。四個摘要各為恰好 64 個小寫十六進位字元。消費端要求 schema 1 / counting revision 1；格式正確的其他版本維持 Event 並回報不匹配原因，不會假設相容。

`candidate` 的 `evidence_manifest_sha256` 綁定**已預先登記的實驗清單**。候選資格也要求行程啟動時帶上 `--busy-poll-calibration-experiment`，不能靠設定重載開啟。`qualified` 的摘要綁定經過審查的已完成資格證據清單。兩種狀態都必須精確匹配執行檔、實際裝置/上下文及參數。摘要/狀態不是簽章、下載的測量結果或收益證明；設定不提供清單路徑或 URL。

未知鍵/區塊、重複欄位/區塊（包括合併 section/include）、不完整區塊、正負號、小數、溢位及非法邊界都拒絕准入。型別化 adapter 拒絕 XDP 選用欄位（包括 `xsk`）的明確 `null`。不提供全域校準別名或逐介面配額。

缺少調參/校準、證據不匹配、必要上下文不可用或無法證明共用行程記帳時，仍可正常使用 Event 網路，並保留資格原因。Busy 還要求持續達到獨立的 RX 或 TX PPS、存在具體可輪詢的裝置工作，並有行程額度。RX 統計已證明准入的結果，來源回執不計入；TX 統計完整的 producer 發布，描述元或 CQ 事件不計入。行程帳本同時至多允許一個 Busy 區間，初始額度為零，按完整 BOOTTIME 流逝時間（包括停頓）收費，跨重新載入保留債務，並放棄未結算區間跨越的補充額度。Busy 到達邊界/截止時間後退出並讓出執行，再重新評估；僅有配額不會喚醒閒置 owner。Event 不是對有效業務或總 CPU 的限額。

這些是協作式安全邊界，不是實測閾值或硬即時保證。時鐘連續性觀察無法排除短於保留不確定性的 suspend；此不確定性來自非原子讀取與解析度。缺少與精確綁定上下文相符的完整證據與審查時，不宣稱吞吐、延遲、CPU 或能耗收益。

## 相關文件

- [快速遷移指南](../../migration/zh/quick-migration.md)
- [設定指南](../configuration.md)
- [資料路徑設計](../design/datapath.md)
- [節點參考](./nodes.md)
- [群組參考](./groups.md)
- [群組設計](../design/groups.md)
