# honk 設定指南

安裝步驟，以及只走直連、代理、介面/API 的起步設定，見[啟動指南](./how-to-start.md#最小設定)，各欄位的含義見參考文件。

**範本與遷移快速導覽：**
- [`config.min.dae`](../../config.min.dae) — 最小 TC 起步範本（適合本機代理或 `--mock-ebpf` 開發）。
- [`config.dae`](../../config.dae) — 生產級英文範本（包含新版 DNS v2、Score v2、訂閱與 API）。
- [`example.dae`](../../example.dae) — 附完整中文註解的範例範本，涵蓋全部主要設定區段。
- **從 `dae` 或舊版 `honk` 遷移？** 先閱讀[快速遷移指南](../migration/zh/quick-migration.md)。

honk 使用 dae 設定語法的方言，與 dae 的已知差異見[方言參考](./reference/dialect.md)。下表列出執行階段的設定區段和 CLI 入口。`include {}` 用來把設定拆到多個檔案。

| 設定區段 | 用途 | 參考 |
| --- | --- | --- |
| `global` | 選擇介面、撥號行為、健康檢查與執行階段路徑。 | [Global 參考](./reference/global.md) |
| `datapath` | 選擇 TC、XDP 或 TUN；省略保留 TC。 | [擷取後端選擇](./reference/global.md#擷取後端選擇) |
| `node` | 宣告靜態代理節點與鏈式節點。 | [節點參考](./reference/nodes.md) |
| `group` | 在節點與巢狀代理群組之間選擇。 | [代理群組參考](./reference/groups.md) |
| `routing` | 套用有序流量規則與預設出站。 | [路由參考](./reference/routing.md) |
| `dns` | 設定上游、解析器管線、扁平或舊版路由與快取。 | [DNS 參考](./reference/dns.md) |
| `subscription` | 取得遠端節點清單。 | [訂閱參考](./reference/subscription.md) |
| `assets` | 為 geodata、外部 UI 和訂閱設定下載預設值。 | [Assets 參考](./reference/assets.md) |
| `experimental` | 啟用原生 API（doona）、Clash API 或持久化狀態快取。 | [Experimental 參考](./reference/experimental.md) |
| CLI | 選擇設定、後端、目標檔或本機命令。 | [CLI 參考](./reference/cli.md) |

內建出站 `direct` 和 `block` 在啟動時注入，可以用在群組和路由規則裡。

## 設定格式

入口檔案和所有被包含的 `.dae` 檔案必須使用 UTF-8。

- **區塊與鍵值：** 設定項放在 `section { ... }` 區塊中，每行一個 `key: value`（也接受 `global { log_level: debug }` 這類單行區塊）。左大括號 `{` 前必須留空白。
- **引號與清單：** URL、含空白的值以及含 `:`、`+`、`#` 的值建議以單引號或雙引號括起，並在同行閉合。引號內按字面讀取（不解碼 `\n`，反斜線只防止下一個引號結束字串，因此 `name(regex: '^edge\.example$')` 會向 regex 傳入 `^edge\.example$`）。清單項目以引號外的逗號分隔（`lan_interface: eth0, eth1`、`dport(80, 443)`），不要將整串清單放進同一對引號（`'eth0,eth1'` 會被解析為單一介面名稱）。matcher 裡的引號保留 `,`、`)`、`&&` 和 `->` 的字面值（`group(...)` 與 `qtype(...)` 仍會依逗號拆分）。
- **時間長度格式：** 秒級設定項（`check_interval`、訂閱 `interval`）僅接受整秒（裸數字或 `s`/`m`/`h`；`ms` 會向上取整；無效值報 warning 並成為 `0`，`check_interval` 會拒絕 `0`）。毫秒設定項（`check_tolerance`）接受裸毫秒、`ms` 或帶小數的 `s`（如 `1.5s` = `1500` ms；無效值報 warning 並保留預設值）。
- **註解與大括號：** 引號外、token 開頭的 `#` 開始註解；行內 `#` 前必須留空白（`val # note`，緊貼會觸發 `legacy-glued-hash`），註解內不要寫 `{`/`}`，且 `dns.upstream` 行尾不要加行內 `#`。引號內大括號視為資料；多餘的 `}` 報診斷並忽略，未閉合區塊直接拒絕檔案。
- **寬鬆段與嚴格段：** 寬鬆區段中的未知純量 key 會回報診斷並忽略，未知巢狀區塊按完整的已閉合子樹跳過（僅保留文件列出的 `node`/`subscription` 包裝相容）。未知的 `experimental` 外層設定及不支援的舊版 NFQUEUE 內容皆為錯誤。**`datapath` 擴充採用嚴格規則**：未知設定/區塊、重複設定/子區塊、無效值與不支援的組合都會拒絕設定，不會被忽略。見[方言參考](./reference/dialect.md#設定區段與-include)。

### 使用 `include {}` 拆分設定

```dae
include {
    config.d/*.dae
    config.d/*/*.dae
    'config.d/extra config.dae'
}
```

- **Glob 與載入順序：** 條目為裸路徑或帶引號的 `.dae` glob（支援 `*`、`?`、`[]`；`**` 只比對一層目錄，不會遞迴）。模式依宣告順序展開，每個模式的相符項目依字典序載入；無相符項的模式、目錄與非 `.dae` 檔案會被跳過；允許空檔案或純註解片段。
- **語法要點：** 建議在同一行寫 `include {`（另起一行會觸發 `legacy-include-opener`），行內 `#` 前留空白（路徑裡的字面 `#` 請加引號），且不能把片段拼接到尚未閉合的區塊中。
- **目錄限制與合併順序：** 相對路徑一律相對於 `--config` 入口檔案所在目錄解析；越出該目錄的絕對路徑/符號連結以及重複或循環包含均遭拒。無論 `include {}` 寫在哪裡，入口檔案自身設定區段皆最先合併，隨後依序合併被包含檔案：後出現的純量覆蓋先前值，集合條目（節點、訂閱、群組、DNS 上游、固定 TTL、路由規則）依序追加。

## 選擇資料路徑

在 `datapath` 中只選一個後端：`tc {}`、`xdp { ... }` 或 `tun { ... }`。省略 `datapath` 或寫 `datapath {}` 皆選擇 TC。多個 `include` 檔案可補充同一後端（XDP 介面清單依宣告順序追加）；重名介面、重複純量或混用後端都會被拒絕。

| 拓撲情境 | 後端 | 最小設定 | 關鍵規則與前置條件 |
| --- | --- | --- | --- |
| **TC — 單機本機代理** | TC（預設） | 省略 `datapath`，設 `global.wan_interface: auto` | Linux 6.12+（`ebpf`）。省略 `global.lan_interface`（切勿填 `lo`）。`lan_interface`/`wan_interface` 僅限 TC。 |
| **TC — LAN 路由器 / 閘道器** | TC（預設） | 省略 `datapath`，設 `global.wan_interface: auto` + `global.lan_interface: br-lan` | TC 上 `nfqueue_enable` 預設 `true` 以暫存有歧義的 LAN UDP。需明確加入 `dip(geoip: private) && !dport(53) -> direct(must)` 保護路由器管理流量。 |
| **XDP — 閘道器與主機出口** | `datapath { xdp { ... } }` | `global.nfqueue_enable: false` + `datapath.xdp`（`lan: bond0, wg0?`、`host: eth0`、`xsk: auto`） | 必須留空 `global.lan_interface`/`wan_interface`，設 `nfqueue_enable: false`（明確 `true` 拒絕）。預設路由上的本機出口放 `xdp.host`（需 `packet-ebpf`），**不要**放 `xdp.wan`。`xsk` 預設強制 `zerocopy`（不支援 ZC 的網卡改用 `auto`/`copy`）。僅裸 IP `xdp.lan` 允許 `?`。不支援 `--mock-ebpf`。 |
| **TUN — 策略路由端點** | `datapath { tun { ... } }` | `global.nfqueue_enable: false` + `datapath.tun`（`name`、`address4`/`address6`、`table`、`rule_priority`、`capture`） | 必須留空 `global.lan_interface`/`wan_interface`，設 `nfqueue_enable: false`（明確 `true` 拒絕）。IPv4 TUN 要求 `net.ipv4.conf.all.rp_filter` 為 `0` 或 `2`（不能為 `1`）。`pname()` 需 `host_facts: true` + `queues: 1` + `packet-ebpf`；拒絕 `mac()` 與非零路由 mark。不支援 `--mock-ebpf`。 |

### XDP 閘道器範例

XDP Endpoint 閘道器設定邏輯 LAN 介面（允許帶位址的乙太網路介面或 bond），還可把 `xsk` 設為 `auto`，由 honk 依每個成員選擇繫結模式。僅裸 IP LAN 可用 `?` 等待尚不存在的介面；既有的乙太網路介面加 `?` 會被拒絕：

```dae
datapath {
    xdp {
        lan: bond0, wg0?
        xsk: auto
    }
}
routing {
    dip(10.10.10.1) && dport(53) -> direct(must)
    fallback: direct
}
```

> **提示：** 在 XDP 上省略 `global.nfqueue_enable` 會自動停用 NFQUEUE 並產生一則 `datapath-nfqueue-auto-disabled` Info 提示。生產 XDP 設定建議明確寫上 `global { nfqueue_enable: false }`，並確認 `global.lan_interface`/`wan_interface` 未設定。

只有需要將該位址的 53 埠交給本機監聽器時，才加入上例的 `direct(must)` 規則，並放在網域規則之前。介面准入與重新載入條件見 [XDP 介面選擇與重新載入](./design/datapath.md#xdp-介面選擇與重新載入)。

實體 LAN、[輔助裸 IP LAN](./reference/global.md#輔助-l3-lan)（`wg0?`）與可選的 [Host 出口](./reference/global.md#xdp-host-endpoint)（需要 `packet-ebpf` 建置）保有各自的封包歸屬，但共用同一控制面的 DNS 路由事實；實體 XDP WAN 既不發布也不查詢這些事實。合格的 TCP SYN 或完整 UDP 資料報可利用共享的 DNS 路由事實走核心路由（需要重組的 UDP 首片不能建立或更新 DNS 原生流）。要停用 [DNS 投影](./reference/global.md#xdp-endpoint-dns-投影)，請設 `datapath.xdp.dns_projection: false` 並重新啟動。

### Linux TUN Endpoint 起步設定

[Linux TUN Endpoint](./reference/global.md#linux-tun-endpoint) 自行管理 TUN 裝置、位址、路由表、連續 5 條策略規則優先順序（`rule_priority` 至 `rule_priority + 4`）與擷取前綴。啟用 IPv4 TUN 前需先確認 `net.ipv4.conf.all.rp_filter` 為 `0` 或 `2`：

```dae
# IPv4 TUN 前置條件：net.ipv4.conf.all.rp_filter 必須為 0 或 2（不能為 1）。
global {
    nfqueue_enable: false
    log_level: info
    dial_mode: domain
    bootstrap_resolver: '223.5.5.5:53'
}

datapath {
    tun {
        name: honk0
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
```

詳見[擷取後端選擇](./reference/global.md#擷取後端選擇)；若需遷移舊版平鋪 `datapath.*` 鍵，請見[快速遷移指南](../migration/zh/quick-migration.md)。

## 執行階段資料目錄

`global.data_dir` 是執行階段狀態和相對執行階段資源的程式層級根目錄，預設 `/var/lib/honk`，必須是非空的絕對路徑。修改後要重新啟動。

啟動時，honk 會遞迴建立目錄，然後新建並刪除一個私有檔案，確認目錄能不能用。`data_dir` 不可用時，只有通過同一項檢查的工作目錄可以作為後備；`--store db` 和啟用的原生 API 密碼登入不允許這種後備。

相對路徑的可寫資源和唯讀依賴，依序使用第一個存在的路徑：

1. `<data_dir>/<path>`。
2. `/var/share/honk/<path>`。
3. 呼叫端的舊位置：快取使用原始設定目錄，其他依賴使用工作目錄。

都不存在時，honk 會傳回 `<data_dir>/<path>` 供建立。舊根目錄 `/var/share/honk` 對應常數 `LEGACY_DATA_DIR`，裡面的資源仍可經這些後備路徑使用，但舊快取和訂閱匯入會把符合條件的狀態複製到 `state/honk.db`。相對日誌一律建立在 `<data_dir>/<path>`。絕對路徑保持原樣。

Geo 資源另外依一般檔案尋找：`$DAE_LOCATION_ASSET`、`<data_dir>`、`/var/share/honk`、工作目錄、honk share 目錄，最後是 dae share 目錄。

詳見 [Global 參考](./reference/global.md)。

## 最小設定

部署前要換掉 `eth0` 和範例節點位址。

```dae
# 設定攔截基準。
global {
    # 跟隨 IPv4 預設路由介面。
    wan_interface: auto
    # 攔截來自該 LAN 介面的轉送流量。
    lan_interface: eth0
    # 輸出一般執行日誌。
    log_level: info
    # 同時追加寫入 <data_dir>/honk.log。
    log_file: 'honk.log'
    # 嗅探網域並驗證目的 IP。
    dial_mode: domain
    # 為相容 dae 而保留；honk 依固定規則設定 sysctl。
    auto_config_kernel_parameter: true
    # 解析代理主機名稱時避免自我攔截。
    bootstrap_resolver: '1.1.1.1:53'
}

# 宣告一個靜態代理節點。
node {
    # 將 SOCKS5 分享連結命名為 `edge`。
    edge: 'socks5://192.0.2.2:1080'
}

# 將節點組成可選擇的出站。
group {
    proxy {
        # 只包含指定節點。
        filter: name('edge')
        # 固定第一個符合的成員。
        policy: fixed(0)
    }
}

# 私網目的地直連，Web 流量經由代理群組。
routing {
    # 私網目的地不經過代理。
    # 此規則也會繞過私網 DNS；需要保留接管時，明確加上 && !dport(53)。
    dip(10.0.0.0/8, 172.16.0.0/12, 192.168.0.0/16) -> direct(must)
    # 代理常用的 Web 連接埠。
    dport(80, 443) -> proxy
    # 其餘流量直連。
    fallback: direct
}

# 用直連路徑保持 DNS 可用。
dns {
    upstream {
        # 使用一般的直連 DNS 伺服器。
        public: 'udp://1.1.1.1:53' -> direct
    }
    routing {
        request {
            # 未比對到的查詢傳送到 `public`。
            fallback: public
        }
    }
}
```

> **新部署建議：** 生產環境建議採用新版 Tier 2 `dns {}` 與 `policy: score`（見 [`config.dae`](../../config.dae)、下文[建置代理群組](#建置代理群組)與 [DNS 設定](#dns-設定)）。`auto_config_kernel_parameter` 僅為相容舊 `dae` 而保留，在 honk 中為無效操作，新設定可直接省略。

## 完整設定

本例組合了訂閱、靜態後備節點、`subtag` 過濾、Geo 路由、經代理的 DoH、Clash API 與持久化狀態。

```dae
global {
    wan_interface: auto
    lan_interface: br-lan
    log_level: info
    log_file: 'honk.log'
    dial_mode: domain++
    auto_config_kernel_parameter: true
    data_dir: '/var/lib/honk'
    bootstrap_resolver: '1.1.1.1:53'
    store_subscribe: true
}

node {
    backup: 'socks5://192.0.2.2:1080'
}

subscription {
    paid: 'https://subscription.example/sub' {
        interval: 3600s
    }
}

assets {
    subscription {
        ua: 'clash.meta'
    }
    ui {
        url: 'https://example.com/dashboard.zip'
        route: proxy
    }
}

group {
    proxy {
        filter: subtag('paid') && !name(keyword: 'ExpireAt-')
        filter: name('backup')
        policy: fallback
        final: block
    }
}

routing {
    # 此規則也會繞過私網 DNS；需要保留接管時，明確加上 && !dport(53)。
    dip(geoip: private) -> direct(must)
    domain(geosite: geolocation-cn) -> direct
    domain(geosite: geolocation-!cn) -> proxy
    fallback: proxy
}

dns {
    ipversion_prefer: 4
    # client_subnet: auto  # 選用：為具名上游推斷公網路徑上的一個 /24。
    upstream {
        direct_dns: 'udp://1.1.1.1:53' -> direct
        proxy_doh: 'https://dns.google/dns-query' -> proxy
    }
    routing {
        request {
            qname(geosite: geolocation-cn) -> direct_dns
            fallback: proxy_doh
        }
        response {
            fallback: accept
        }
    }
}

experimental {
    clash_api {
        external_controller: '127.0.0.1:9090'
        external_ui: 'ui'
        secret: 'replace-me'
        default_mode: 'Rule'
    }
    cache_file {
        enabled: true
        store_dns: true
    }
}
```

> **新部署建議：** 上例展示的是相容舊版的 Tier 0 `dns` 與 `policy: fallback`。全新設定建議參考 [`config.dae`](../../config.dae) 與下文 [DNS 設定](#dns-設定)，改用新版 Tier 2 `dns {}` 與 `policy: score`，並省略無實際作用的 `auto_config_kernel_parameter`。

## 選擇介面

`global.lan_interface` 與 `global.wan_interface` **僅適用於 TC 後端**；使用 `datapath { xdp { ... } }` 或 `datapath { tun { ... } }` 時必須將這兩項留空。

- `lan_interface` 設為接收 LAN 轉送流量的介面，多個介面用引號外的逗號分隔（`eth0, eth1`，不要寫成 `'eth0,eth1'`）。
- `wan_interface` 設為承載本機發起流量的介面。`auto` 跟隨 IPv4 預設路由介面；沒有預設路由時會保持待定，不會退回 loopback 介面，等到連結、位址或路由變化時再重新協調。
- 只代理本機流量時省略 `lan_interface`：已設定的 WAN hook 仍會處理本機發起的 TCP 和 UDP。不要把 `lo` 當成 LAN 介面加進設定。

介面不存在、遭拒或掛接不上，都不會阻止啟動。遭拒的包括 `lo`、VRF 裝置和 `dae0`。見[介面語義](./reference/global.md#網卡語義)。

介面設定詳見 [Global 參考](./reference/global.md)。

## 選擇撥號模式

| 模式 | 適用場景 |
| --- | --- |
| `ip` | 只依 IP 中繼資料路由，不做網域嗅探。 |
| `domain` | 預設：嗅探網域並驗證目的 IP，只有驗證通過才重新執行路由。沒比對到就繼續套用一般 IP/連接埠規則。代理出站可以依驗證過的名稱撥號。 |
| `domain+` | 嗅探但不對目的 IP 做 reality check，保留初始路由，只把嗅探到的名稱當成代理目標。 |
| `domain++` | 嗅探但不驗證，並強制依 SNI/HTTP Host 重新執行非保留決策。 |

撥號模式詳見 [Global 參考](./reference/global.md)。

## 宣告節點

`node` 行通常是一條分享連結，寫成 `tag: 'scheme://...'`，或只寫帶引號的連結。明確的 tag 會成為路由和 API 中使用的名稱，並蓋過連結裡內嵌的名稱；沒有 tag 的連結使用 fragment 或產生的協定/主機名稱。憑證、TLS/REALITY、傳輸和協定調校都放在連結的 userinfo 與查詢參數裡。格式錯誤的連結會附上診斷後跳過。未知或已移除的協定、已移除的 VLESS `vless_mode` 參數，以及單獨的 `mux` 行，都是設定錯誤；`mux=` 要寫在每條 VLESS 連結上。用不帶引號的 `->` 連接節點名稱的帶 tag 行（如 `via: front -> land`）宣告的是[鏈式節點](./reference/nodes.md#鏈式節點)；無效的鏈式節點是設定錯誤。

`direct` 和 `block` 保留給內建出站，不能當作節點名稱。群組名稱不能和節點名稱相同；載入訂閱時，與群組同名的節點會被捨棄，並記錄一則警告。新增的群組不能使用正在使用的訂閱節點的名稱。

詳見 [節點參考](./reference/nodes.md)。

## 建置代理群組

依下列順序建置群組：

1. 選擇成員：靜態名稱使用 `filter: name(...)`，訂閱來源使用 `filter: subtag(...)`，巢狀群組使用 `filter: group(...)`。
2. `name(...)` 和 `subtag(...)` 謂詞用 `&&` 組合表示 AND，用 `!` 否定單一謂詞。`group(...)` 必須獨佔整個 `filter:` 值，與 `&&` 或 `!` 組合在一起的行會附上診斷後被忽略。多個 `filter:` 行之間是 OR。既沒有過濾條件也沒有巢狀群組時會包含全部一般代理節點，不包含內建 `direct` 或 `block`；只有巢狀群組時不會自動包含全部節點。
3. 選擇策略：建議使用 `score`（Score v2 自動策略，結合真實 TCP/UDP 流量健康度且零調參旋鈕），亦可用 `selector`/`fixed`、`urltest`/`min_moving_avg`、`loadbalance`/`roundrobin` 或 `fallback`。用 `final` 指定策略選不出成員時的結果。

多數生產環境建議用 `policy: score` 建立自動地區池，再由頂層 `policy: selector` 群組手動切換：

```dae
group {
    hk {
        filter: subtag('paid') && name(keyword: 'HK')
        policy: score
    }
    proxy {
        filter: group(hk)
        filter: name('backup')
        policy: selector
        default: 'hk'
        final: block
    }
}
```

群組宣告的區塊標頭，以及 `->`、`fallback:` 後面的群組名稱，即使含空格也不要加引號。這些位置的引號會成為名稱的一部分，所以 `fallback: 'proxy'` 找不到群組 `proxy`。`group(...)`、`final` 和 `default` 會去掉引號。子群組和節點選擇要放在不同的過濾行：

```dae
group {
    Hong Kong {
        filter: name(regex: '^edge\.example$')
    }
    proxy {
        filter: group('Hong Kong')
        filter: name('edge')
    }
}
routing {
    dport(443) -> Hong Kong
    fallback: Hong Kong
}
```

Selector 的 TCP 和 UDP 都跟隨已選成員，不會因健康狀態切換到同層成員。同一葉節點的 TCP 最後嘗試也無法繞過巢狀 Selector 的選擇。帶 [`exit`](./reference/groups.md#出口) 的群組會將出口附加到選定葉節點的路徑。多跳 UDP 路徑的每一跳（包括入口）都必須支援隧道 TCP，出口還必須支援隧道內的 UDP。折疊成單一節點的路徑沿用該節點的一般 UDP 規則。

每份設定最多可定義 250 個頂層使用者群組；更高的序號由路由 ABI 保留。

詳見 [群組參考](./reference/groups.md)。

## 撰寫路由規則

規則依 `priority` 升序執行，dae 解析器依原始碼順序分配 `0, 1, ...`，同優先順序的規則保持原始碼順序。目標可以是 `direct`、`block` 或群組；直接寫節點名稱會在載入時遭拒，要先把節點加進群組，例如 `filter: name('node')`。`(must)` 決策是最終結果：跳過嗅探，Clash Global/Direct 模式也蓋不過 `must` 或 `block`。GeoIP 用 `dip(geoip: private)`/`dip(geoip: cn)`，geosite 用 `domain(geosite: category)`。

閘道器管理存取和私網 DNS 繞過依[顯式本機路由遷移](./reference/routing.md#顯式本地路由)設定；honk 不會自動產生介面規則。

出站失效時通常按 fail-closed 處理：新流會被丟棄，不會漏到 `direct`。沒設定 `final`、只有一個唯一葉節點的 TCP 群組，只能在目前 Selector 成員路徑內對同一個代理做最後嘗試；UDP 群組和全部葉節點都失效的多葉節點群組仍然 fail-closed。公網 `fallback` 要指向這樣的群組：多成員、`policy: fallback`、帶明確 fail-closed 的 `final`；同時至少保留一個強制經 `direct` 的 DNS 上游。

詳見 [路由參考](./reference/routing.md)。

## DNS 設定

新設定建議使用 **新版 DNS v2（Tier 2）**：`cache {}`、帶明確 `-> direct` / `-> proxy` 的 `upstream {}`、具名 `resolver {}` 管線、扁平 `routing {}` 以及選用的 `node_host {}`。既有設定可繼續沿用舊版 `request`/`response` 路由。見[解析器管線](./reference/dns.md#解析器管線)。

### 建議的新版 DNS v2（Tier 2）設定

```dae
dns {
    use_host: true
    ipversion_prefer: 4
    cache {
        size: 10000
    }

    upstream {
        # 直連 IP 上游無需 bootstrap 解析。
        alidns: 'udp://223.5.5.5:53' -> direct
        dnspod: 'udp://119.29.29.29:53' -> direct
        # 經代理群組存取的可信遠端上游。
        googledns: 'https://dns.google/dns-query' -> proxy
    }

    resolver {
        cn_direct {
            upstream: fallback(alidns, dnspod, wait: 150ms)
            ttl: 60..600
        }
        smart_cn: fallback(cn_direct, googledns, accept: resp_ip(geoip: cn))
    }

    # 選用：直連解析訂閱節點網域（目標必須全鏈路 direct-safe）。
    node_host {
        subtag('paid') -> alidns
    }

    routing {
        qtype(https, svcb) -> reject(nodata)
        qname(geosite: category-ads-all) -> reject(nxdomain)
        qname(geosite: cn) -> cn_direct
        qname(geosite: geolocation-!cn) -> googledns
        fallback: smart_cn
    }
}
```

**新版 DNS 重點及從舊版 `request`/`response` 遷移速查：**
- **回應 IP 比對器變更：** Tier 2 的 `accept:` 與 `response {}` 使用 `resp_ip(...)`，不再使用舊版 `ip(...)`。
- **嚴禁跨層級混用（含 `include`）：** 不可混用扁平 `routing {}` 與 `request`/`response`（`mixed-dns-routing`）、`cache {}` 與 `optimistic_cache*`/`max_cache_size`（`mixed-dns-cache`），或 `node_host {}` 與舊版請求 `subtag()`（`mixed-dns-node-host`）。
- **快取 TTL 預設值變化：** 寫入 `cache {}` 後預設正向 `ttl` 由舊版 `600` 秒改為 `0`（遵循上游線纜 TTL），且拒絕 `size: 0`。
- **Bootstrap 與節點網域解析：** 只要代理節點或 DoH/DoT 上游含網域，務必設定數值 IP 的 `global.bootstrap_resolver`（如 `'223.5.5.5:53'`；`fallback_resolver` 不會被執行階段讀取），至少保留一個 `-> direct` 上游，並確保 `node_host {}` 只指向 direct-safe 目標。
- **語法護欄：** `upstream {}` 中 `#` 註解必須獨立成行（行內 `#` 會報 `legacy-upstream-comment`）；多行管線續行時把 `->` 寫在下一行開頭；Tier 2 規則表請明確寫 `fallback:`（`default:` 僅限舊版）。

上游可以只寫 `host:port`，預設走 UDP，也可以用 `udp://`、`tcp://`、`tcp+udp://`/`udp+tcp://`、`tls://`、`https://`、`quic://`，以及 `h3://` 或其別名 `http3://`。加上 `-> node-or-group` 可以強制撥號路徑；只要所選葉節點具備對應 capability，上面這些 transport 都能走代理出站。DoQ 和 DoH3 要求葉節點提供支援 UDP 的 `PacketTransport`；缺少代理 registry 或 packet capability 時會 fail-closed。

### 舊版 Tier 0 / 來源 IP（`sip`）範例

舊版 `request`/`response` 路由中，請求路由選擇 `reject`、`asis` 或具名上游，回應路由選擇 `accept`、`reject` 或用於有界重新查詢的具名上游：

```dae
dns {
    upstream {
        home: 'udp://223.5.5.5:53' -> direct
        lan_proxy: 'https://dns.google/dns-query' -> proxy
    }
    routing {
        request {
            sip(192.168.50.0/24, 100.64.0.0/10) -> lan_proxy
            sip(127.0.0.0/8, ::1/128) && qname(suffix: example-isp.cn) -> asis
            fallback: home
        }
    }
}
```

`sip(...)` 僅用於請求側（同時支援 Tier 2 扁平 `routing {}` 與舊版 `request {}`），把邏輯 DNS 用戶端 IP 與主機位址或 CIDR 比對。透明 53 連接埠和 `dns.bind` 查詢使用 socket peer；為已通過 admission 的 TCP/UDP 流做的 DNS 查詢使用該流的用戶端位址。內部、bootstrap、prefetch 和 Clash API 查詢沒有用戶端來源，所以 `sip(...)` 和 `!sip(...)` 都不會比對到，直接走 fallback。有來源的流查詢仍然沒有被攔截 DNS 伺服器的原始目的位址，所以選 `asis` 會 fail-closed。

`bind` 留空只會關閉獨立 listener，不會關閉透明 53 連接埠攔截；[流量規則所有權](./reference/routing.md#出站目標與-must)仍然適用。獨立 listener 的每種寫法都要求明確連接埠：裸 `IP:port`（UDP）、`udp://host:port`、`tcp://host:port` 或 `tcp+udp://host:port`（host 為空表示繫結通配位址）。除非有主機防火牆保護 LAN 側暴露，否則只繫結 loopback。不寫 `ipversion_prefer` 時為 `both`；設為 `4`/`6` 會同時決定 DNS 結果和 bootstrap 解析出的上游撥號順序，首選位址族撥號失敗時退回另一個位址族。

`client_subnet` 預設關閉。要確定性的 ECS，寫固定 IPv4/CIDR；寫 `auto` 則不靠 DNS 或 HTTP，而是把公網路徑上的第一個公網 hop 推斷成 `/24`。自動推斷會在 reload 和網路變化時重新整理，有界探測失敗時不產生 ECS。用戶端自帶的 ECS 一律優先。啟用前先讀參考文件裡的隱私警告。

詳見 [DNS 參考](./reference/dns.md)。

## 訂閱

每個來源寫成 `tag: 'url'`，`subtag(...)` 會比對該標籤。要單獨覆蓋 `ua`、`interval`、`cache` 或 `route`，在帶引號的 URL 後接一個區塊。

- 共用預設值：`assets.subscription` 提供 `ua`、`interval` 和 `cache`；未單獨設定下載出口時使用 `assets.route`。
- 請求身分：請求預設使用 `honk/<version>`，條目或 `assets.subscription` 設定的 `ua` 會蓋過它。快取 key 包含設定中的覆蓋值，因此不同的請求身分會使用不同的已存內容。
- 持久化：`global.store_subscribe` 預設為 `true`。只有它和條目生效的 `cache` 都為 `true` 時，成功取得並解析的原始內容才會存入狀態資料庫。更改 `store_subscribe` 需重新啟動。
- 啟動與 reload：啟動時先還原有效且非空的已存內容，再於背景重新整理。SIGHUP 沿用作用中的訂閱節點，不從儲存恢復。
- 失敗處理：取得或解析失敗，或沒有可用節點時，作用中的節點和上一次有效的內容都會保留。訂閱節點只存在於執行階段。

詳見 [訂閱參考](./reference/subscription.md)。

## 原生 API（doona）、Clash API、狀態快取與 NFQUEUE

### 原生 API（doona）
- **建置與認證：** 按需啟用，編譯需加 `--features native-api` 或 `native-ui`（full 與 `-native-api` 發行產物已包含）。設定 `experimental.native_api.enabled: true`，並三選一設定認證：bearer `secret`（請使用夠長的隨機值）、`password_auth: true`，或僅限本機開發的 loopback `allow_anonymous_loopback: true`。預設監聽 `127.0.0.1:9527`，除舊的 geodata URL 和出口欄位外，所有生效欄位變更均須重新啟動。
- **UI 與歷史：** `ui` 可指向含可讀 `index.html` 的目錄，或搭配 `--features native-ui` 使用 `ui: embedded` / `ui: embedded-lite`（輕量預覽版），內嵌固定版本 doona，執行階段不下載也不建置。觀測與有界歷史預設開啟（流量 3,600 點 / 3,600 秒，記憶體 600 點 / 600 秒）；將 `record_traffic` 或 `record_memory` 設為 `false` 並重新啟動可釋放對應緩衝。
- **設定寫入與 `--store db`：** `config_write` 預設 `false`，需非空 `secret` 或 `password_auth` 才可開啟，涵蓋主檔案節點/訂閱增刪改、整源 PUT、受限群組 PATCH、非憑證 include 編輯及驗證後的 geodata 更新（啟用失敗後不自動回滾已寫入位元組，避免並行外部編輯）。讀取設定會遮蔽 listener secret，含 listener secret 的原始檔不能整源寫入，但可以編輯其中的群組、節點和 provider。使用 `--store db` 時執行資料庫目前修訂版，僅在庫空時匯入 `-c`。
- 詳見[原生設定](./reference/experimental.md#native_api)、[API 契約](./reference/api.md#原生-api)、[設定來源與重載安全](./reference/api.md#設定來源驗證與操作)、[主檔案項目與 geodata 管理](./reference/api.md#主檔案項目與-geodata-管理)及[設定資料庫](./reference/api.md#設定資料庫--store-db)。

### Clash API
- `experimental.clash_api.external_controller` 非空即啟用；沒有防火牆和非空 `secret` 保護時應只繫結 loopback（`secret` 為空會關閉驗證）。
- 相對路徑 `external_ui` 依序尋找 `<data_dir>`、`/var/share/honk` 與工作目錄；皆不存在時依 `assets.ui.url`（可用 `HONK_UI_DOWNLOAD_URL` 覆蓋）與 `assets.ui.route`（預設沿用 `assets.route`，未設則走一般路由）下載 ZIP 至 `data_dir` 下。

### 狀態快取（`cache_file`）
- 預設將 Selector 選擇與延遲樣本儲存在 `<data_dir>/state/honk.db`。
- 設 `experimental.cache_file.enabled: true` 後，在未啟用原生 API 時還會儲存 Clash 模式與 GLOBAL 選擇（原生 API 啟用時這兩項維持暫時）；再加 `store_dns: true` 可持久化符合條件的 DNS 回應。設 `enabled: false` 則上述狀態皆不儲存。
- 舊鍵 `path`、`cache_id`、`store_fakeip` 已失效；首次啟動會自動匯入並刪除舊 `cache.db`（見[升級說明](./reference/experimental.md#從-cachedb-升級)）。

### NFQUEUE（首包保留 UDP）
- **TC 後端：** `global.nfqueue_enable` 預設 `true`，透過固定佇列 `320` 與自有 nftables 物件（`inet honk_nfqueue` / `udp_decision`；執行期間防火牆管理器不得改動）暫存有歧義的 LAN 轉送 UDP。變更需重新啟動；mock eBPF、缺少 `legacy-tc` 或前置檢查失敗時會記 warning 並在目前行程關閉 NFQUEUE，不改寫設定檔。
- **XDP / TUN 後端：** 省略 `global.nfqueue_enable` 時自動關閉並產生一則 `datapath-nfqueue-auto-disabled` Info；明確寫 `false` 可靜默。若 `global.nfqueue_enable` 或已棄用的 `experimental.udp_nfqueue.enabled` 任一為 `true`（即使另一處為 `false`），皆會直接拒絕。

詳見 [Global 參考](./reference/global.md)、[Experimental 參考](./reference/experimental.md)與 [UDP NFQUEUE 設計](./design/nfqueue.md)。

## 預熱與撥號預算

這些機制彼此獨立，都受已設定群組或明確預算限制，不會隨原始訂閱規模無限成長。隨選 Clash 延遲測試走另一條路徑：冷的 session/QUIC 節點只在臨時 runtime 裡預熱 transport，測量結束後關閉。

| 機制 | 設定項 | 預設 | 行為 |
| --- | --- | --- | --- |
| 裸 TCP 預先連線 | `preconnect_node_count` | `'auto'` | 啟動時執行一輪。`'auto'` 最多選擇 8 個合格節點，優先採用群組目前的選擇，並最多同時執行 4 個嘗試；`0` 關閉。明確的 `N` 最多選擇 N 個節點，最多同時執行 min(N, 8) 個。帶 session 的 AnyTLS/VLESS 模式、QUIC、`direct` 和 `block` 會跳過。 |
| Selector 常駐 | — | 一律啟用 | 讓每個 Selector 已設定的葉節點保持熱態，包括不健康但被明確選中的節點。協定允許時保留可重複使用的 session/client 或一條到伺服器端的裸 TCP；切換選擇和 reload 只轉移所有權，不會中斷作用中的流。 |
| UDP 預熱集合 | `udp_warm_node_count` | `0` | 每個群組每個 IP 族取前 `min(N,3)` 個 UDP 葉節點，最多同時嘗試 4 個，常駐節點不超過 `4×N`。UDP 和 Selector 的所有權互不影響。 |
| 並行撥號上限 | `max_concurrent_dials` | `64` | 依 generation 限制實體代理連線和握手。命中 Ready 池、已熱 transport 上的邏輯流、`direct` 和 `block` 不佔用額度；重疊的 reload generation 還會共用啟動時的描述符 gate。 |

週期性 HTTP 健康檢查和 Clash 延遲測試使用同一條臨時預熱路徑：冷但可重複使用的 transport 在計時之外預熱，結束後關閉。回報的延遲是預熱連線上第二個請求的耗時，也就是一次往返，不含撥號和 TLS 握手。只有預熱後的目標交換成功，才會回報健康並提供選擇 RTT；setup 或交換失敗都會更新活性和冷卻，但不會產生延遲樣本，也不計入排名 strike。掃描不會為每個節點保留一條閒置隧道。

詳見 [群組選擇設計](./design/groups.md)。

## 執行

```bash
# 使用內嵌目標檔案的真實 eBPF。
sudo ./target/release/honk-core --config /etc/honk/config.dae

# 使用外部目標檔案的真實 eBPF。
sudo ./target/release/honk-core \
  --config /etc/honk/config.dae \
  --bpf-object /etc/honk/honk-ebpf.o

# 使用 mock 後端進行非特權開發。
cargo run --release -p honk-core -- \
  --config config.min.dae --mock-ebpf --debug
```

詳見 [CLI 參考](./reference/cli.md)。

## 驗證建議

1. 從儲存庫的 `config.min.dae` 或 `config.dae` 開始，換掉其中的介面、endpoint 和憑證。
2. 確認每條路由規則和 `fallback`、DNS `fallback`、群組 `final`，以及 `->` 後面的代理目標，都依情境指向既有的群組、節點、`direct` 或 `block`。
3. 對首次連線的網域規則使用 `dial_mode: domain`/`domain++`，或確保用戶端 DNS 經過 honk，填入網域路由 map。
4. 修改群組或策略後，SIGHUP 會重建 `GroupManager`；仍有效的 Selector 選擇會遷移到新的執行階段 generation。
5. 修改 `global.nfqueue_enable` 後要重新啟動；想啟用暫存，就先確認真實 eBPF 後端和啟動前置條件都滿足，並確認防火牆管理器不會改動 `inet honk_nfqueue` / `udp_decision`。
6. 增改設定 fixture 時，執行 `cargo test -p honk-config`，讓解析器範例保持有效。

## 相關文件

- [快速遷移指南](../migration/zh/quick-migration.md)
- [設計總覽](./design/overview.md)
- [Global 設定參考](./reference/global.md)
- [DNS 發行維運](./operations/dns-rollout.md)
