# 原生 API、Clash API 與 `/stats` 參考

原生 API 和已實作的 Clash 相容 HTTP 介面共用同一個引擎 handle 與使用者態統計，但兩者的 Cargo feature、listener、憑證和 HTTP 邊界各自獨立。Clash 相容介面從[啟用與認證](#啟用與認證)開始，路由見 [endpoint 表](#endpoint-表)。

## 原生 API

原生 API 不是預設功能，建置時要明確啟用 `native-api` feature：加上 `--features native-api`，或改用 `native-ui`。不需要 Clash API 時，用 `--no-default-features --features native-api` 單獨建置。發行產物依包含的介面區分：

| 發行產物 | 原生 API | 內嵌 UI | Clash API |
| --- | --- | --- | --- |
| Full | 有 | 有（`native-ui`） | 有 |
| `-native-api` | 有 | 無 | 無 |
| `-clash-api` | 無 | 無 | 有 |

listener 預設關閉，需要在設定裡明確啟用 [`experimental.native_api`](./experimental.md#native_api)。設定格式仍是 `.dae`。取得寫入授權後，原生 API 可以讀取並替換 `-c` 指定的已接受原始檔；也可以加上 `--store db`，把修訂記錄存進 SQLite 設定資料庫，見[設定資料庫](#設定資料庫--store-db)。

原生契約來自 [api-standardize e6b0dbab5599689d965bc18a71be67c809d99d0f](https://github.com/daeuniverse/api-standardize/tree/e6b0dbab5599689d965bc18a71be67c809d99d0f)，涵蓋認證、節點與 provider 管理、geodata 與自動策略覆寫，另有 `read_only_reason`、geodata cron 排程等本地擴充功能。本地測試使用的契約定義在 `crates/honk-core/tests/fixtures/native_api_openapi.yaml`。`GET` 與 `PUT /api/v1/x-honk/runtime/mode` 可讀寫執行模式。honk 宣告 `base` profile，目前不提供 `full_transparency`。

在 Linux 與 Android 上啟用 `embedded` feature 時，`EmbeddedEngine::api_router()` 在行程內提供同一組路由，不繫結 HTTP listener，也不套用 listener 憑證。尚未掛載裸 TUN 時，`GET /api/v1/runtime` 回報 `lifecycle.state: "standby"`。待命命令遭拒後，狀態保持不變；待命迴圈只在命令分派回傳 `false` 時發布 `failed`，例如已接受的重載遺失 supervisor 交接。如果儲存的設定未通過准入，路由器進入 recovery，只提供 `GET /api/v1/runtime`（回傳 `{"lifecycle":"recovery"}`）、`GET /api/v1/x-honk/config/revisions`、`POST /api/v1/config/validate`、`POST /api/v1/x-honk/nodes/preview` 與 `POST /api/v1/x-honk/config/revisions/{number}/activate`；啟用某個修訂後恢復執行。

透過 HTTP listener 存取時，來源管理要求 honk 從真實的 `.dae` 檔案啟動。寫入還需要啟用 `config_write`，並設定非空 `secret` 或 `password_auth`。嵌入模式在行程內執行，屬於受信呼叫方，直接使用已儲存的修訂，不需要這些 listener 憑證。某項功能是否可用，要看 capability 宣告與每個來源的權限，不要依路由名稱推斷。

| 方法 | 路徑 | 說明 |
| --- | --- | --- |
| GET | `/api` | 公開發現介面。所有請求都能取得認證狀態與登入連結；已放行的請求還會取得固定的 `/api/v1` base 和全部契約連結。 |
| POST | `/api/v1/auth/setup` | 建立第一個密碼模式管理員，並簽發 session。 |
| POST | `/api/v1/auth/login` | 驗證密碼模式管理員，並簽發 session。 |
| POST | `/api/v1/auth/logout` | 撤銷已通過認證的密碼模式 session。 |
| GET | `/api/v1/version` | 回傳原生契約身分、引擎建置版本、建置提交與目標平台；`built_at` 一律為 `null`。 |
| GET | `/api/v1/capabilities` | 回傳已實作的資源與請求上限。 |
| GET | `/api/v1/runtime?detail=summary\|full` | 引擎階段、已接受的 generation、可為 `null` 的 `mode`，以及獨立取樣的使用者態流量。 |
| GET | `/api/v1/connections?type=all\|tcp\|udp&src=192.0.2.1&mac=aa:bb:cc:dd:ee:ff&limit=100&detail=summary\|full` | 列出可見的使用中使用者態連線。可選的 `src` 必須是不帶連接埠的 IP literal。 |
| DELETE | `/api/v1/connections/{connection_id}`、`/api/v1/connections` | 確認精確的傳輸 owner 已關閉。批次關閉要帶過濾器，或明確指定 `all=true`。 |
| GET | `/api/v1/flows`、`/api/v1/flows/{flow_id}` | 列出使用中與保留的終態使用者態決策。詳情會帶追蹤，證據按來源記錄。 |
| GET | `/api/v1/nodes` | 回傳穩定的節點 ID、目前的直接成員或來源，以及符合資格要求的測量。 |
| POST | `/api/v1/nodes` | 以 `{name,link}` 建立主檔案的 inline 節點，或以 `{name,hops}` 建立鏈式節點。啟用後回傳 201。 |
| GET | `/api/v1/nodes/{id}` | 回傳節點詳細資料，`health[].history` 列出最近成功的探測；未知 ID 回傳 404。 |
| DELETE | `/api/v1/nodes/{id}` | 刪除主檔案的 inline 或鏈式節點，回傳 `{deleted:0\|1}`。 |
| GET | `/api/v1/groups`、`/api/v1/groups/{groupId}` | 唯讀的代理群組觀測，含直接成員、設定修訂與擷取的健康資料；清單依設定中的宣告順序排列。 |
| POST | `/api/v1/groups` | 在主檔案中建立代理群組，回傳 `201`、`Location` 及已生效的群組詳細資料。 |
| GET | `/api/v1/groups/{groupId}/config` | 讀取 `{name,policy,config}`，`ETag` 為已接受的修訂。 |
| PUT | `/api/v1/groups/{groupId}/selection` | 依直接成員 ID 設定 `tcp`、`udp` 或 `both` 的選擇。寫入 Selector 會替換它的選擇；寫入自動代理群組會固定成員。 |
| DELETE | `/api/v1/groups/{groupId}/selection` | 清除自動代理群組在 `tcp`、`udp` 或 `both` 上的固定成員。 |
| PATCH | `/api/v1/groups/{groupId}/config` | 對可寫的 `.dae` 來源套用受限的 JSON Patch，並回傳實際執行的更新操作。 |
| DELETE | `/api/v1/groups/{groupId}` | 從宣告該群組的來源中刪除這筆宣告；啟用後回傳 `{deleted:0\|1}`。 |
| GET | `/api/v1/events` | 有界、需認證的 SSE。續傳游標會繫結過濾器。 |
| GET | `/api/v1/runtime/outbounds` | 依 `kind/name` 區分出站計數，生命週期與共用計數器一致。 |
| GET | `/api/v1/runtime/memory` | 回傳實際行程 RSS，以及可讀的 cgroup v2 記憶體資料。 |
| GET | `/api/v1/runtime/traffic/history` | 流量樣本與視窗峰值。`window_seconds` 為 1–3600，預設 3600。`max_points` 為 1–600，預設 600。 |
| GET | `/api/v1/runtime/memory/history` | 記憶體樣本。兩個參數的範圍皆為 1–600，預設 600。 |
| GET, PUT | `/api/v1/x-honk/runtime/mode` | 讀取或原子發布執行模式及選用的 Global 目標身分。 |
| GET | `/api/v1/x-honk/config/export` | 下載 `portable`（預設）或 `archive` 格式的已接受設定。 |
| POST | `/api/v1/x-honk/config/import` | 重新讀取 `-c` 來源樹，透過 reload 操作記錄為新的資料庫修訂。 |
| GET | `/api/v1/x-honk/config/revisions` | 由新到舊列出資料庫中的修訂中繼資料，不含內容。 |
| GET, PATCH | `/api/v1/x-honk/config/revisions/{number}` | 讀取修訂的來源檔案或設定修訂名稱。 |
| POST | `/api/v1/x-honk/config/revisions/{number}/activate` | 驗證並啟用已存修訂；正常啟用會記錄新修訂，嵌入式 recovery 則將 `head` 指向既有修訂。 |
| PATCH | `/api/v1/x-honk/providers/{provider_id}` | 編輯主檔案中的 HTTP(S) 訂閱。 |
| GET | `/api/v1/x-honk/runtime/usage` | 依小時或依日讀取保留 90 天的使用者態流量位元組數與連線數。 |
| GET | `/api/v1/x-honk/nodes/{node_id}/share-link` | 匯出可無損表示的單跳代理節點分享連結。 |
| POST | `/api/v1/x-honk/nodes/preview` | 預覽逐行列出的分享連結，不匯入節點。 |
| GET, PATCH | `/api/v1/runtime/settings` | 讀取或更新記錄器設定，以及可用的持久化 geodata 與訂閱設定。 |
| GET | `/api/v1/datapath?detail=summary\|full` | 有界的後端觀測，預設 `summary`。 |
| POST | `/api/v1/probes` | 對節點或群組做有界的 TCP、HTTP、DNS 測量。 |
| POST | `/api/v1/dns/query` | 明確的 DNS 診斷。 |
| GET | `/api/v1/dns/cache`、`/api/v1/dns/log` | 精確快取快照與用戶端查詢歷史。 |
| DELETE | `/api/v1/dns/cache/{entry_id}`、`/api/v1/dns/cache` | 刪除單一精確的快取 incarnation，或依完整名稱與可選 type 刪除。 |
| POST | `/api/v1/dns/cache/flush` | 等待記憶體快取與已啟用的持久化快取確認失效；不清空網域名稱路由事實。 |
| POST | `/api/v1/routing/trace` | 固定目前 generation 的離線路由模擬，只支援 `resolve=none`。 |
| GET | `/api/v1/rules` | 讀取目前 generation 的規則字典、來源位置及位元組計數，含 fallback 列。 |
| GET | `/api/v1/dns/rules` | 回傳目前 generation 的 DNS 規則：舊請求與回應清單、扁平的 `routing` 與 `node_host` 表，以及解析器回應表。 |
| GET | `/api/v1/x-honk/dns/upstreams` | 同一世代生效的 DNS 上游與來源；不回傳 URI 路徑、憑證或查詢參數。 |
| GET | `/api/v1/x-honk/dns/stats` | 回傳目前原生 API 執行個體啟動以來的行程層級 DNS 計數增量。 |
| GET | `/api/v1/providers`、`/api/v1/providers/{id}` | 回傳實際訂閱 owner 的狀態；讀取時不抓取。 |
| POST | `/api/v1/providers/{id}/refresh` | 明確重新整理訂閱，並等待實際的執行時發布操作。 |
| POST | `/api/v1/providers` | 用 `{name,kind:"subscription",url}` 建立尚未抓取的主檔案訂閱，可選 `update_interval`、`user_agent`、`route`、`cache`。 |
| DELETE | `/api/v1/providers/{id}` | 刪除主檔案的 HTTP(S) 訂閱及其已載入的節點。 |
| GET | `/api/v1/geodata` | 讀取流量與 DNS 路由載入的資產及 `updating` 狀態。 |
| POST | `/api/v1/geodata/update` | 下載設定資產，完整驗證後透過操作啟用精確的候選位元組。 |
| GET | `/api/v1/logs` | 經過安全投影的結構化原生日誌 SSE，獨立於 Clash 的格式化日誌。 |
| GET | `/api/v1/config` | 認證後回傳已接受的來源快照、設定修訂與安全診斷；只遮蔽 listener secret 值。 |
| GET | `/api/v1/config/sources/{source_id}` | 認證後回傳單一已接受來源的中繼資料與內容；只遮蔽 listener secret 值。 |
| POST | `/api/v1/config/validate` | `syntax` 或離線 `full` 驗證；不寫入磁碟，也不 reload。 |
| PUT | `/api/v1/config/sources/{source_id}` | 在 RFC 9110 `If-Match` 保護下替換單一來源的原文。寫入磁碟後排入實際 reload，並回傳對應操作。 |
| PUT | `/api/v1/x-honk/config/sources/{source_id}/sections/{section}` | 在 RFC 9110 `If-Match` 保護下只替換來源中的 `routing` 或 `dns` 區段，再排入實際 reload，並回傳對應操作。 |
| POST | `/api/v1/config/sources` | 新建一個由 include 模式載入的 `.dae` 檔案；寫入磁碟後排入 reload 並回傳操作。 |
| POST | `/api/v1/operations/reload` | 從磁碟 reload，回傳常駐程式持有的操作。內容留空或為 `{}`。 |
| POST | `/api/v1/operations/suspend`、`/api/v1/operations/resume` | 已註冊但不可用，回傳 `404 capability_not_supported`。 |
| GET | `/api/v1/operations/{id}` | 查詢操作的排隊、執行與終態結果。 |

### 連線觀測

使用 Bearer 認證的請求與已放行的匿名 loopback 請求會讀到同一份連線資料。回傳的顯示欄位會遮蔽 listener secret 值。

| 參數 | 預設值 | 取值 |
| --- | --- | --- |
| `detail` | `summary` | `summary` 省略 `src`、`src_mac`、`dst`、`domain`；`full` 會帶上這些欄位。未知網域名稱為 null。 |
| `type` | `all` | `all`、`tcp`、`udp` |
| `src` | — | 精確比對不含連接埠的來源 IP |
| `mac` | — | 精確比對來源 MAC，不區分大小寫：`aa:bb:cc:dd:ee:ff`、`aa-bb-cc-dd-ee-ff`、`aabb.ccdd.eeff` 或 `aabbccddeeff` |
| `limit` | 100 | 1–1000，TCP 與 UDP 共用此上限 |

回傳完整詳情不會擴大權限。API 會拒絕未知參數與重複的單值參數。

`GET /connections?detail=full` 回傳以下結構：

```json
{"observed_at":"2026-11-13T00:00:00Z","instance_id":"instance","visibility":"partial","truncated":false,"tcp":[{"id":"connection-id","flow_id":null,"owner_uid":null,"pname":null,"state":"active","src":"192.0.2.1:50000","src_mac":"aa:bb:cc:dd:ee:ff","dst":"198.51.100.1:443","domain":null,"outbound":"proxy","chain":[],"chain_source":"unknown","rule_id":null,"rule_expression":null,"rule_source":"unknown","ingress":null,"domain_source":null,"started_at":"2026-11-12T23:59:59Z","observed_by":"userspace","upload_bytes":"128","download_bytes":"256","upload_bytes_per_second":null,"download_bytes_per_second":null}],"udp":[],"total_tcp":1,"total_udp":0}
```

`total_tcp` 與 `total_udp` 是套用上限之前的匹配數。`src`、`src_mac`、`dst`、`domain` 只在 `detail=full` 時出現。位元組計數以十進位字串表示。

`src_mac` 是准入時取得的來源 MAC，以小寫冒號格式表示。交接資料或封包快照沒有可靠來源 MAC 時為 `null`，不能僅憑回程路徑推斷。未知 MAC 不符合 `mac`。摘要模式也可過濾。混用分隔符號或格式錯誤回傳 400。

`owner_uid` 是可為 `null` 的 SafeUInt（0–4294967294）。嵌入端可註冊系統 UID 解析器，引擎在背景依原始 TCP 或 UDP 元組查詢。`started_at` 優先採用保留的 flow 記錄時間，關閉 flow 記錄或記錄已淘汰時採用連線登錄的 UTC 時間。行程內直接呼叫 router 的用戶端需在觀測期間持有 `enable_connection_tracking()` 回傳的 guard。

過濾發生在總量統計與合計上限檢查之前，總量包含所有匹配的可見記錄。記錄依註冊的觀測時間由新到舊排列；時間相同時，依 ID 字典序由低到高排列。

IPv4 對映的 IPv6 來源依 IPv4 位址比較。

連線中的 `outbound` 是選路當時的群組或動作，既不是目前的葉節點，也不是依現狀重建的選擇。開啟記錄後，`flow_id`、`chain`、首次觀測的 UTC 時間，以及規則與網域名稱來源都會關聯到保留的證據。`chain` 列出從根開始的群組 ID 與最後的葉 ID；路由記錄了選擇時 `chain_source` 為 `evaluation`，否則為 `unknown`。缺少證據或證據已被淘汰時保持 unknown。

逐連線速率仍為 null。清單為空只表示 `visibility: partial`，不能據此斷定裝置上沒有連線。Mock 資料面顯示 `disabled` 與 `none`。

真實後端只依實際程式、hook、路由 root、listener 與 admission 的觀測報告狀態。未知項為 unknown 或 null，涵蓋範圍仍是 partial。HTTP 已就緒時，資料面仍可能尚未就緒。

TCP 在 copy 讀取成功或 splice 寫入目標 socket 成功時立即計數，成功寫出的嗅探字首只計一次。UDP 仍依逐封包語意計數。行程內只有一個一秒取樣器，以它實際經過的時間間隔計算。

初次取樣、重設與 overflow 時，速率回傳 null，不補零。`counter_since` 屬於共用計數器的生命週期，`sampled_at` 屬於流量樣本，`observed_at` 屬於本次 HTTP 觀察。UInt64 以十進位字串表示，有界的數量仍是 JSON number。

`process.cpu_percent` 在取得兩次可用 CPU 樣本之前為 null，見[出站、記憶體與歷史](#出站記憶體與歷史)。`generation.activated_at` 是目前 generation 的發布時間；啟動時的 generation 取引擎首次進入執行狀態的時間。設定啟用期間，`generation.state` 為 `reloading`；引擎執行且健康時，`lifecycle.state` 也回報 `reloading`。

有來源管理器時，回應會帶設定修訂。`last_reload` 是最近完成的 API reload 操作結果，沒有時為 null。

`GET /runtime` 接受 `detail=summary`（預設）或 `full`。回應包含 `observed_at`、`instance_id`、`mode`、`lifecycle`、`generation`、`datapath`、`traffic`、`process`、`last_reload` 與 `degradations`：

| 欄位 | 內容 |
| --- | --- |
| `lifecycle` | `state`、UTC `started_at`，以及十進位字串 `uptime_seconds`。`state` 為 `starting`、`running`、`reloading`、`degraded`、`draining` 或 `failed`；嵌入模式尚未掛載裸 TUN 時為 `standby`，待命控制命令失敗後為 `failed`。 |
| `mode` | `rule`、`direct` 或 `global`。尚未安裝模式控制器時為 `null`。 |
| `generation` | `active_id`、可空的 `config_revision`、`state`（`active` 或 `reloading`）與可空的 `activated_at` |
| `datapath` | `kind`、`state`、`visibility` 與 `ebpf`，摘要同 [`GET /datapath`](#連線關閉模式與資料面生命週期) |
| `traffic` | `scope: "visible"`、`observed_by: "userspace"`、`counter_since`、`sampled_at`、`connections`（`tcp`、`udp`、`total`）、`bytes`（`upload`、`download`）與 `rates`（`null`，或含 `window_seconds`、`upload_bytes_per_second`、`download_bytes_per_second`）。首次取樣前，`sampled_at`、計數、位元組與 `rates` 均為 `null`。 |
| `process` | `cpu_percent`；只有 `detail=full` 額外包含 `pid` |

### 執行時降級

`degradations` 列出功能受損的元件。原因有兩種：故障恢復後仍處於降級狀態，或已設定的介面還沒完全繫結。每個元件最多一項。

| 欄位 | 說明 |
| --- | --- |
| `code`、`message`、`details.reason` | 安全的錯誤資訊 |
| `component` | 受影響的元件 |
| `since` | 首次降級時間；重複故障不更新 |

空清單表示沒有已知的降級項目。項目不會改變 `lifecycle.state`：已設定介面還沒繫結時，該狀態仍是 `running`。要監控這類問題，請檢查 `interface_binding`。

項目新增、變化或清除時發布 `runtime.updated`。

| 元件 | 條件 | 重新判定或恢復時機 |
| --- | --- | --- |
| `persistence` | 啟動時無法開啟或重設狀態資料庫。 | 重啟 |
| `state_cache` | 無法開啟狀態資料庫的快取表。 | 重啟 |
| `quic_probe` | Score 群組需要 QUIC 探測，但啟動時的目標或用戶端不可用，詳見下文。 | 已套用的設定不再含 Score 群組，或重啟後目標解析成功時清除。 |
| `pname_routing` | 規則使用 `pname()`，但行程名稱支援只有縮減版、僅 Host 版或不可用。 | 每次套用設定 |
| `iface_watch` | 真實後端無法訂閱 rtnetlink 事件或註冊輪詢。 | 重啟 |
| `interface_binding` | 某個已設定的 `lan_interface` 或 `wan_interface` 項目尚未完全繫結。 | 所有項目繫結後自動清除。 |
| `udp_trace` | 記錄 flow 時，核心 UDP 接收追蹤不可用。 | 每次啟動 UDP listener |

`quic_probe` 的目標或用戶端故障包括：

- 第一個 `tcp_check_url` 不是 HTTPS URL。
- 目標主機無法解析。
- 無法建立 QUIC 用戶端。

重新載入後新增第一個 Score 群組，便會啟用已設定目標的探測；移除最後一個 Score 群組則會清除該降級項目。重新載入遭拒時，兩者均維持不變。

就 `pname_routing` 而言，`pname_routing_reduced`（原因 `comm_fallback`）表示條件改用執行緒名稱而非 argv；`pname_routing_disabled`（原因 `cgroup_unavailable`）表示行程名稱不可用，因為缺少 cgroup hook 或未開啟 XDP Host capture。此時 `pname()` 條件拿不到行程名稱，肯定條件永遠不匹配，否定條件則一律匹配。

對已准入的 packet Host 來源，行程名稱支援僅限 Host，並非全域能力：錯誤碼 `pname_routing_host_only` 的原因為 `host_only`，僅執行緒名稱可用時為 `host_only_comm_fallback`。plain 記錄與缺少可用名稱的 Host 記錄仍遵循相同的 Missing/否定語意。

進入 `iface_watch` 降級後，介面協調改為每 60 秒執行一次，不再接收事件通知。錯誤碼是 `interface_watcher_disabled`，原因為 `subscribe_failed` 或 `poll_setup_failed`。

`interface_binding` 的錯誤碼為 `interface_binding_incomplete`，訊息為 `A configured network interface is not fully bound; traffic interception may be incomplete.`

| `details.reason` | 說明，依優先順序由高到低排列 |
| --- | --- |
| `attach_failed` | TCX 連結建立、更新或驗證失敗。有效 hook 仍可能攔截部分流量。 |
| `unsupported_type` | 項目被[拒絕](./global.md#網卡語義)，包括不支援的巢狀或本身即主介面。 |
| `pending` | 介面不存在，或 `auto` 項目沒有 IPv4 預設路由。 |

多個原因同時存在時，取表中靠前的一個。訊息不含介面名稱，名稱只出現在日誌中。拓撲讀取失敗不會改變這個項目。

`udp_trace` 的錯誤碼固定為 `udp_trace_unavailable`。失敗只影響 IPv4 或 IPv6 其中一個 listener 位址族時，`details.reason` 為 `ipv4_unavailable` 或 `ipv6_unavailable`；兩個都受影響時為 `unavailable`。仍然可用的位址族會繼續記錄核心路由證據。

掛接失敗的 warning 用 `family` 欄位指出缺少的是哪個位址族。listener 的 warning 帶 `ipv4_unavailable` 與 `ipv6_unavailable` 欄位。listener 啟動時會重新判定，但不會重試 fallback hook 的掛接：每個真實後端只嘗試一次，改了核心或 BTF 支援後要重啟。

所有認證模式都公開 `GET /api`，首次設定密碼與登入的 POST 也公開。version、capabilities 與其他 API 資源要求已設定的靜態 Bearer 或有效的密碼 session；明確啟用匿名 loopback 存取時例外。

這些例外只適用於不帶憑證的請求。帶憑證的請求無論介面是否公開都會驗證；憑證錯誤或重複時直接拒絕，不會退回匿名。查詢字串中的 token 一律拒絕。沒有 `secret` 的開發模式要求明確開啟匿名 loopback 授權，並拒絕 `Sec-Fetch-Site: cross-site`。

Host 與 Origin 驗證先於這些認證例外執行，公開靜態檔案也不例外。OPTIONS preflight 不需要 Bearer，但要通過 Host、Origin、方法與 header 白名單。回應不回傳 cookie credentials，也不回傳通配 CORS。

預檢只允許 `Authorization`、`Last-Event-ID`、`Content-Type`、`If-Match`、`Idempotency-Key` 與 `Accept` 這些 header。預檢成功回傳 204。方法不支援回傳 404，header 不允許回傳 403，格式錯誤回傳 400。對允許的 Origin，回應會暴露 `Location`、`Retry-After` 與 `ETag`。401 回應帶 `WWW-Authenticate: Bearer`。

### HTTP 錯誤與上限

錯誤信封為 `{error:{code,message,details},request_id}`。

| 條件 | JSON 回應 |
| --- | --- |
| 已知但不可用的操作 | `404 capability_not_supported` |
| 未知路徑 | `404 resource_not_found` |
| 已知資源不支援的方法 | `405 method_not_allowed`，附帶 `Allow`；GET 資源包含 HEAD |
| 設定來源可讀但未授權寫入 | PUT 回傳 `403 permission_denied` |

HEAD 沿用 GET 的狀態碼與回應 header，但不回傳內容。API 回應帶 `Cache-Control: no-store` 與 `X-Content-Type-Options: nosniff`。

| 應用層限制 | 位元組數 |
| --- | --- |
| 正規化請求目標 | 4096 |
| 正規化 header 名稱與值合計 | 16384 |
| 請求內容，包括分塊傳輸 | 65536（`POST /config/validate` 為 1048576） |

已認證的 GET/HEAD 請求如果帶非空的請求內容，會被拒絕。一般的觀測讀取不會觸發探測或選擇變化；`/dns/query` 是會連網的明確診斷請求。

錯誤的 `details` 只指出被拒絕的物件，不會回顯提交的值或設定中的值。請求邊界錯誤會給出 `header`，或請求的部位（`field` 為 `query`、`body` 或 `target`），以及 `kind`。JSON 請求內容無法解析或不符合 schema 時，該 endpoint 回傳 `400 invalid_request`，`details` 為 `{field,kind}`。這裡的 `field` 可以是出錯成員的點分路徑，例如 `sources[0].content`；也可以是含未知 key 的物件，或 `body`。

`kind` 的取值為 `invalid_json`、`missing`、`wrong_type`、`unknown_field`、`duplicate`、`invalid_value` 或 `too_large`。422 的 `unsupported_value` 會給出被拒絕的 `field` 或 `fields`，並視情況附帶受管項目的 `resource` 路徑、`allowed` 可選值或路徑、未通過的 `check`，或能放行該請求的 `settings`。

原生伺服器最多同時接受 64 條 HTTP/1.1 連線，同一個正規化 socket 對端 IP 最多 16 條。達到全域上限時暫停 accept。超過單一對端上限的連線在 accept 後立刻關閉，不回傳 HTTP 回應，並記錄一條 DEBUG 日誌。

Forwarded header 不改變對端位址，因此同一個反向代理後方的用戶端共用該代理的額度。header 讀取的 deadline 是五秒。關閉時所有連線共用五秒的 graceful drain，然後 abort，並逐一等待結束。

30 秒的讀取閒置 deadline 只在連線沒有進行中的請求時計時，從請求內容結束算到回應完成；寫入停滯另受 30 秒 deadline 約束。SSE heartbeat 寫入成功會讓健康的長連線保持活躍，讀取不能延長阻塞 writer 的 deadline。TLS 與 HTTP/2 可以交給可信的反向代理終止。

Forwarded header 不改寫固定的發現介面路徑，也不授予 Host/Origin 權限。

密碼模式下，先關閉憑證 admission，再進行前面說的 HTTP 寬限期，最後等待真實正在執行的阻塞憑證任務結束。五秒的 HTTP 預算不限制最後這段 KDF 或資料庫等待。

HTTP 傳輸邊界：Hyper 可能在應用處理之前就以 400/414/431 或斷線拒絕畸形或硬性超限的 HTTP。這類傳輸層拒絕不保證回傳 JSON 信封或應用 header。

應用層的 target/header 上限針對的是 Hyper 解析並正規化之後的表示，不是原始 wire 位元組。Hyper 可能先去掉 request-target 中的片段，或合併相同的 `Content-Length` 欄位，再交給應用計量。因此這類原始文字即使超過應用上限，也可能得到正常回應而不是 413。

原始輸入仍然受 Hyper 的傳輸處理約束。這是已接受的邊界差異：honk 不另寫 HTTP 解析器，也不承諾原始 wire 大小上的限制。內容限制仍然涵蓋實際交付的全部內容位元組。

設定 `ui` 後，`/` 與 `/ui` 都重新導向到 `/ui/`。外部 UI 目錄託管會保留無副檔名的 SPA fallback。靜態資產、fonts/icons、manifest 或 service worker 缺少時回傳 404，不回傳 HTML。

建置時加上 `--features native-ui`，完整發行產物已經包含這個 feature。再設定 `ui: embedded`，就能直接提供固定的 doona 正式發行版，不解壓到磁碟，也不連網。`ui: embedded-lite` 選用更輕的 doona lite 預覽版，同樣需要 `native-ui`。兩個版本都連線與頁面同源的原生 API。

內嵌 UI 的 hash router 使用 `/ui/#/...`。其他合法的內嵌導覽路徑都重新導向回 `/ui/`，這樣相對資產與 service worker 的路徑才會正確。內嵌 UI 以預先壓縮的形式儲存，瀏覽器接受時以 brotli 或 gzip 傳輸。

外部 UI 目錄託管也依同樣方式提供管理員放好的同名 `.br`/`.gz` 檔案。`assets/` 下檔名帶內容 hash 的依 immutable 快取一年，其他靜態回應使用 `no-cache`。靜態回應帶 `nosniff`，但不帶 framing header，方便 LuCI 之類的面板嵌入 UI。

要防範 clickjacking，請在反向代理上加 `X-Frame-Options` 或 `Content-Security-Policy: frame-ancestors`。公開資產仍要經過 Host/Origin 驗證。發現介面與密碼 setup/login 適用前面說的公開例外；其他 API 請求要求靜態 Bearer 或 session Bearer，明確啟用匿名 loopback 存取時例外。

不向 UI 注入憑證。

### 認證發現與密碼 session

發現介面回傳 `auth: {mode, setup_required, anonymous_loopback}`。設定了非空 `secret`，或使用匿名 loopback 開發模式時，`mode` 為 `token`。`secret` 為空且啟用 `password_auth` 時，`mode` 為 `password`。

只有在密碼模式還沒有管理員記錄時，`setup_required` 才為 true。只有在實際繫結於 loopback 並明確開啟開發模式時，`anonymous_loopback` 才為 true。密碼模式下，`links.auth_setup`、`links.auth_login`、`links.auth_logout` 給出對應 endpoint 的路徑。

其他模式下這三個連結均為 null。

沒有憑證又未獲放行的請求只會取得 `name`、`api_major`、`links.auth_setup`、`links.auth_login`、`auth.mode` 與 `auth.setup_required`，其餘欄位都省略。透過 Bearer、session 或明確的匿名 loopback 放行的請求會取得完整回應。

以下是已放行的 token 模式發現回應，`links` 有刪減：

```json
{"name":"daeuniverse/native","status":"draft","api_major":1,"base_path":"/api/v1",
 "links":{"version":"/api/v1/version","capabilities":"/api/v1/capabilities","runtime":"/api/v1/runtime","operations":"/api/v1/operations/{operation_id}","auth_login":null,"x-honk":{"config_export":"/api/v1/x-honk/config/export"}},
 "auth":{"mode":"token","setup_required":false,"anonymous_loopback":false}}
```

`links` 還包含 `config`、`config_validate`、`runtime_outbounds`、`traffic_history`、`memory_history`、`logs`、`providers`、`rules`、`geodata`、`auth_setup` 和 `auth_logout`。`links.x-honk` 包含 `config_export`、`config_import`、`config_revisions`、`config_revision`、`config_section_edit`、`node_share_link`、`node_link_preview`、`provider_edit`、`runtime_usage`、`runtime_mode`、`dns_stats`、`dns_upstreams`、`exit_ip`。token 模式下 `auth_*` 連結為 `null`。

`GET /version` 回傳：

```json
{"api":{"name":"daeuniverse/native","major":1,"status":"draft"},"engine":{"name":"honk","version":"<build-version>"},"build":{"revision":null,"target":null,"built_at":null}}
```

建置沒有設定 `build.revision` 與 `build.target` 時，兩者為 `null`；`built_at` 一律為 `null`。

`GET /capabilities` 回傳 `observed_at`、`profiles: ["base"]`、`limits` 與 `resources`。`limits` 含 `max_request_target_bytes` 4096、`max_header_bytes` 16384、`max_json_body_bytes` 65536。`resources` 依資源名稱索引，並含 `x-honk` 擴充。使用某個資源之前，先看它的 `available` 與宣告的欄位。

Token 模式不提供三個密碼 endpoint，回傳 `404 capability_not_supported`。密碼模式使用以下契約：

| endpoint | 請求與成功回應 | 模式特定失敗 |
| --- | --- | --- |
| `POST /api/v1/auth/setup` | `{"username":"admin","password":"..."}` → `201 {"token":"hnk1_…","expires_at":"..."}` | 對端位址不符合要求時回傳 `403 permission_denied`；第一個管理員發布後回傳 `409 setup_already_completed`。 |
| `POST /api/v1/auth/login` | 相同內容 → `200 {"token":"hnk1_…","expires_at":"..."}` | 首次設定前回傳 `409 setup_required`；使用者名稱或密碼錯誤都回傳 `401 invalid_credentials`。 |
| `POST /api/v1/auth/logout` | `Authorization: Bearer <session>` → `204` | 無效或過期的 session 依一般 Bearer 認證失敗。 |

`expires_at` 是 RFC 3339 UTC 時間戳記。首次設定與登入使用以下限制：

| 輸入 | 要求 |
| --- | --- |
| `Content-Type` | `application/json` |
| 查詢字串 | 不允許 |
| 未知 JSON 欄位 | 不允許 |
| 請求內容 | 最多 4096 位元組 |
| 使用者名稱 | 區分大小寫的 ASCII，符合 `[A-Za-z0-9_.-]{1,64}` |
| 密碼 | 8–128 個 Unicode 純量值，UTF-8 編碼最多 512 位元組 |

無效的 JSON 或欄位會回傳 `400 invalid_request`。缺少媒體型別或使用其他媒體型別時，回傳 `415 unsupported_media_type`。

Media type 不區分大小寫。`Content-Type` 重複或不是文字時，回傳 `400 invalid_request`。設定、認證、探測與路由診斷共用同一套 JSON/header 解析邊界。

首次設定只看已接受 socket 的對端位址，不讀 `Forwarded`、`X-Forwarded-For` 或其他 header。允許的位址範圍是 `127.0.0.0/8`、`::1`、RFC 1918、`fc00::/7`、`169.254.0.0/16` 與 `fe80::/10`。IPv4-mapped IPv6 歸類為 IPv4。

其他對端在讀取帳戶狀態或處理憑證之前，就會收到 `403 permission_denied`。

首次設定與登入每分鐘依正規化對端 IP 最多接受 5 次嘗試，全域最多 10 次。同一個對端連續 5 次憑證驗證失敗時，只鎖定它 60 秒，從最後一次失敗起算。其他對端的失敗或成功登入都不會延長或清除這把鎖。

成功的 setup/login 只清除該對端的失敗狀態，這次嘗試仍然計入嘗試視窗。被拒絕時回傳 `429 rate_limited` 與 `Retry-After`。計數器與鎖定狀態只儲存在行程的記憶體中。

對端狀態是有界的：嘗試視窗與鎖定都過期之後，honk 丟棄這份狀態。因此閒置的對端即使連續失敗還沒到閾值，記錄也會過期。全域嘗試視窗對所有對端仍然共同生效。

憑證任務最多同時執行一個，放在 Tokio worker 之外執行；重疊的請求回傳 429 與 `Retry-After: 1`。HTTP 請求取消不會釋放這個名額，也不會丟棄它已經算出的憑證處理結果。發現介面只讀取一份短時持有的憑證狀態，不會去等跨越 KDF 或資料庫 I/O 的鎖。

session token 是 `hnk1_…` 形式的不透明值，以 `Authorization: Bearer <session>` 提交。每個 session 預設有效 12 小時。[執行時設定](#原生日誌與執行時設定)的 `auth.session_lifetime_seconds` 可調整之後簽發的 session 的有效期，已簽發的 session 仍依原來的 `expires_at` 到期。行程只儲存 token 的 SHA-256 摘要，最多保留 32 個有效 session。

簽發新 session 時會淘汰最早的 session，重啟則結束全部 session。session 因登出、過期或被淘汰而結束時，它開啟的 `/events` 與 `/logs` flow 也隨之關閉，用戶端要重新認證後再連。

透過設定的 `secret` 或密碼登入發起的操作屬於管理員，不屬於某個 token，因此登出不會刪除操作。

密碼模式把唯一的憑證記錄儲存在狀態資料庫 `<data_dir>/state/honk.db` 的 `admin` 資料列中，檔案權限 0600、目錄 0700，見[設定資料庫](#設定資料庫--store-db)。記錄格式不對時 honk 拒絕啟動；狀態資料庫損壞時同樣拒絕啟動，密碼模式不會把它移走。

記錄使用 PBKDF2-HMAC-SHA256、100,000 次迭代與新產生的 16 位元組隨機鹽。密碼模式直接使用設定的 `global.data_dir`：該目錄不可用時啟動失敗，不會退回其他目錄，以免在別處把首次設定重新開啟。首次設定只插入這一列，不替換已有記錄，因此兩個行程在同一個狀態資料庫上同時做首次設定時，只有一個會成功。

如果寫入開始前資料庫正忙，或者插入失敗但已復原，首次設定就算失敗，可以重試。如果提交或這次復原本身失敗，就無法確定該列有沒有寫入磁碟，行程在重啟之前會拒絕登入與再次設定。

首次設定一旦佔用憑證狀態，發現介面就回傳 `setup_required:false`，即使持久化結果還沒確認也一樣。無法確認寫入時回傳 503 與 `durability_confirmed:false`，不帶 `Retry-After`，也不會聲稱 `written:true`；要重啟才能重新確認資料庫中的帳戶狀態。

honk 不提供 HTTP 密碼重設。需要恢復存取時，先停掉 honk，執行 `honk-core admin reset`，重啟後重新設定管理員。把 `<data_dir>/state` 整個移走也能恢復，但會丟掉其他所有持久化狀態。

重設命令在檢查資料庫是否存在之前，先取得狀態目錄的排他鎖，因此不會和正在建立資料庫的首次啟動發生 race。

### 使用者態記錄流

已放行的匿名 loopback 請求與 Bearer 認證請求會讀到同一份 flow 資料。

用戶端透過 GET 建立並已放行的 `/events` 或 `/logs` SSE 串流，在連線期間持有通用 attachment。最後一條串流關閉之後，或成功 GET `/flows`、`/flows/{id}`、`/dns/log` 之後，通用 attachment 再保留 60 秒。它只開啟一般事件擷取，不會啟動任何 Auto 診斷記錄器；診斷需求是另一套：

| 已放行請求 | Auto 診斷需求 |
| --- | --- |
| `/events` 帶明確的 flow kinds 或有效的 flow 事件 `flow_id` 過濾器 | 僅 flow |
| 成功 GET `/flows` 或 `/flows/{id}` | 僅 flow |
| GET `/logs` SSE | 僅日誌 |
| 成功 GET `/dns/log` | 僅 DNS 日誌 |
| 無過濾/非 flow 的 `/events`、一般 API、validation、失敗 GET 或 HEAD | 無 |

flow 事件需求指的是：明確的 `kinds` 中包含 `flow.updated` 或 `flow.gap`，或者 `flow_id` 非空白、有效的 kinds 中含 flow 事件。既沒有這個過濾器又省略 `kinds` 時，不會請求 flow 記錄。每條已放行的串流各自持有一份本次請求需要的 lease。

admission 失敗時不會取得 lease；關閉或 Drop 時就釋放，即使從未 poll 過。flow、日誌、DNS 日誌三類需求各自在最後一條對應串流關閉後，或對應 GET 成功後，單獨保留 60 秒寬限期。通用活動和其他需求都不能延長這個期限。

DNS 日誌沒有 SSE 型別。記錄從需求建立時開始，因此第一次讀到的歷史是空的。

嵌入式引擎沒有每秒執行的背景取樣器。寬限期結束後，下次 `sample_traffic_now()` 或 GET `/runtime/settings`、`/dns/log` 會在讀取前清除過期狀態。DNS 日誌 GET 成功後才為後續查詢延長期限。此需求在重新載入設定後仍有效，而 `record_dns_log: "on"` 的執行時覆寫會重設為 `auto`。

`record_flows` 預設為 true，flow 診斷需求有效時允許記錄。把執行時設定明確改成 `record_flows: "on"`，就能在沒有用戶端時持續記錄。執行時設成 `"off"` 強制關閉；設定中寫 `record_flows: false` 則禁止記錄，改了要重啟。

記錄實際停止時會釋放 flow 記錄與快照。行程內最多保留 1024 條 flow，每條 64 個步驟；含快照與核心字典預留在內，總預算 8 MiB。終態最多保留 300 秒，記憶體吃緊時可能提前淘汰，重啟後清空。

清理沿用既有的取樣器，沒有新增計時器。

核心 witness 的產出沿用既有的組合 datapath 旗標，跟隨實際的 flow 記錄狀態。既有取樣器會在之後的 tick 同步這個變化。排程、遙測與發布鎖競爭都可能讓收斂變慢，honk 不承諾一秒內完成。

記錄開啟之前就已經路由的流量，會明確回報核心證據不足。關掉需求不會丟棄已經保留的 witness 與字典，不改變路由或 NFQUEUE 的 authority，也不撤銷操作已經取得的擷取資格。沒有錄製的操作會跳過 witness 解碼。

flow ID 標示的是 incarnation，不是五元組。TCP/UDP flow 記錄會擷取實際執行的路由謂詞與短路、嗅探與驗證、群組選擇、DNS 子查詢、實體嘗試、session 重用與重試，以及終態邊界。撥號失敗或被阻斷時，即使沒有即時 connection，記錄也會保留。

名稱、ID 與 generation 都取自實際使用它們的操作，不會依目前設定或路由模擬重建。DNS lookup 與 parent ID、outbound attempt 與 parent ID 之間保留因果關係。重用 carrier 時記錄為 attachment，不會偽造一次新的實體撥號。

協定的請求、確認階段旗標必須有真實協定證據；DNS 子步驟就緒不能當作業務目標已確認的證據。TCP/UDP 的終態跟隨所屬的清理邊界。核心 offload 的觀察以 unknown 結束，不會偽造成 closed。

只有該 flow 範圍內、截至目前進度已執行的決策全部被擷取，`trace_status` 與 `trace.status` 才是 `complete`。active、failed、closed 狀態都可以是完整。這既不證明該 flow 成功，也不證明全域涵蓋。

來源缺少或歧義、listener secret 值被遮蔽、擷取預算耗盡時，狀態保持 `partial`，並在 `missing` 中列出原因。達到追蹤上限不會停止轉發。使用者態 TCP/UDP 與攔截 DNS 的整體涵蓋仍是 `partial`，只由核心處理的 direct/block/bypass 仍是 `none`，honk 不開放 `full_transparency`。

每條 flow 的條件表示式採用設定來源中的寫法，快取在編譯 generation 上；GeoIP 保留引用，不展開成網段清單。這樣不會只因為展開就發生截斷，但實際的上限仍然存在：原始設定文字超限、遮蔽、來源缺少、步驟或位元組預算耗盡，仍會回報為 partial 追蹤。

轉交流量的核心規則結果來自編譯程式實際執行到的分支 witness，使用者態不重算。UDP 還必須使用收到的封包裡帶的 capture ID。五元組、decision token、路由 generation 與動作都要與保留的 witness 匹配；同一個五元組後來的 incarnation 不能給舊封包提供證據。

Capture ID 不會繞回。凍結字典最多 16 份，每份 128 KiB，合計 2 MiB，計入記錄器的預留。字典被拒絕或淘汰、witness 缺少、TCP 對應關係有歧義，以及實際執行超過 256 個規則或條件值，都會讓證據不完整。

未執行的規則超過這個上限，本身不會造成執行證據遺失。

如果策略的核心追蹤字典會超過 128 KiB，這個策略在啟動與 reload 時都會以關閉核心路由追蹤的方式發布，並記錄一條 warning。它的 flow 會回報 `kernel_trace_not_captured`，不再產生無法解碼的 witness。檢查時依最長的 generation 編號估算規則 ID，因此剛好卡在上限附近的策略，也可能已經以關閉追蹤的方式發布。

原生擴充欄位保留來源細節，不虛構身分：路由輸入可以帶 `ingress`、`domain_fact_bitmap`、`domain_fact_state`，但不會偽造網域名稱 rule ID。DNS association 的 outbound/connection step 帶 `lookup_id`，已知的實體對端帶 `server_addr`。選擇事實保留健康的位址族，以及這個決策是實際套用還是只 peek。

Score 的 `previous_leaf_node_id` 與 `previous_member_id` 分開記錄：只有葉節點歷史，無法重建過去經過的子群組路徑。

flow 分頁結果是 `{instance_id,observed_at,coverage,dropped_records,flows,next_cursor}`。`dropped_records` 是十進位字串，最後一頁的 `next_cursor` 為 `null`。`coverage` 對 `userspace_tcp`、`userspace_udp`、`dns_intercept`、`kernel_direct`、`kernel_block` 與 `kernel_bypass` 分別回報 `partial` 或 `none`。

`GET /flows/{flow_id}` 回傳帶 `input` 與 `trace` 的單筆記錄。清單列只在 `detail=full` 時帶 `input`，從不帶 `trace`：

```json
{"id":"flow-id","instance_id":"instance","revision":1,"network":"tcp","state":"observed","pname":null,"connection_id":null,"outbound":null,"chain":[],"chain_source":"unknown","rule_id":null,"rule_generation_id":null,"rule_expression":null,"rule_source":"unknown","ingress":null,"domain_source":null,"observed_by":"userspace","started_at":"2026-11-13T00:00:00Z","ended_at":null,"trace_status":"partial","input":{"src":"192.0.2.1:50000","dst":"198.51.100.1:443","domain":null,"domain_source":null,"pid":null,"uid":null,"process_path":null,"src_mac":null,"ingress":null,"domain_rule_ids":null,"dscp":null,"mark":null},"trace":{"status":"partial","missing":["not_instrumented"],"steps":[]}}
```

`trace.missing` 的原因為 `not_instrumented`、`started_late`、`buffer_overflow` 與 `redacted`。每個步驟含 `seq`、`observed_at`、可空的 `elapsed_us` 與 `generation_id`、`evidence`、`stage` 與 `data`。`stage` 取 `input`、`route`、`dns`、`datapath`、`dial_mode`、`reroute`、`outbound` 或 `connection`，決定 `data` 中有哪些欄位。

flow 清單接受 `network/state/connection_id/detail/limit/cursor`。最多保留八份有界、不可變的快照，TTL 30 秒；游標繫結 instance 與原來的過濾器及 detail。可識別的游標如果帶著不同的過濾器、詳情或 limit，回傳 `400 invalid_request`。

| 參數 | 預設值 | 取值 |
| --- | --- | --- |
| `network` | `all` | `all`、`tcp`、`udp` |
| `state` | `all` | `all`、`observed`、`routing`、`dialing`、`active`、`closed`、`blocked`、`failed`、`unknown` |
| `detail` | `summary` | `summary`、`full` |
| `limit` | 100 | 1–1000 |
| `connection_id` | 省略 | 非空字串 |
| `cursor` | 省略 | 非空不透明游標 |

表滿時淘汰最舊的快照。只有保留位元組預算耗盡時，才回傳 `503 snapshot_unavailable` 與 Retry-After。過期或已被淘汰的清單回傳 `410 snapshot_expired`；已淘汰的已知 ID 由有界 tombstone 回傳 `410 flow_expired`；未知 ID 回傳 `404 resource_not_found`。

詳情介面不接受查詢參數，一律回傳保留的完整 input 與 trace。計數是十進位字串，revision、seq、elapsed_us 是 safe JSON number。顯示欄位在 512 位元組的 `MAX_TEXT` 上限內保留路徑、`@` 與 URL。

識別符號單獨驗證。無法表示或超限的文字、步驟或位元組預算溢位，都會明確回報為證據不完整，不會丟棄因果 ID 或結果。保留的規則展示屬於擷取時的 generation，不從目前設定重建。

### 節點與代理群組

`resources.groups.can_create` 為真時，`POST /groups` 接受 `name`、`policy`（`kind` 與 `native` 相同）以及非空的 `member_ids` 陣列，成員必須是互不重複的節點或子群組 ID。選用的 `exit`、`default_member_id`、`final_outbound`、`tolerance`、`idle_timeout`、`interrupt_connections` 與 `check_url` 使用和群組設定編輯相同的值。空清單回傳 `400`；與任何來源中的既有群組同名回傳 `409`。停用寫入或請求內容含受保護金鑰時回傳 `403`，主檔案無法使用時回傳 `404`。建立作業是同步的，不使用冪等鍵，也不必輪詢。

最簡請求：`{"name":"Work","policy":{"kind":"selector","native":"selector"},"member_ids":["<node-id>"]}`。

`Node.stream_transport` 是可選、可為 null 的字串，反映已接受的 Trojan/VMess/VLESS 設定：`tcp`、`ws`、`grpc` 或 `xhttp`，包括 `splithttp` 別名。無法識別或不適用時，honk 回傳 null。這個欄位表示設定中的傳輸方式，不表示協商結果或健康狀態。

`protocol` 與 TCP/UDP 健康傳輸欄位的意義不變。`stream_transport` 不暴露憑證、host、路徑、extra 選項或連結。測試 fixture 來自 doona 契約包，並包含 `tcp_udp_affinity`、`read_only_reason`、geodata cron 排程等本地擴充；本地檔案的 SHA-256 是 `b880e6ce9496d5b7e3552e4c52713e7a794099f3d8afb06e09a55e9eb3b2bb0d`。

這個固定版本無法確定對應的已發行前端版本。

節點讀取接受 `group_id`、`limit`（1–1000）與 `cursor`。篩選只作用於直接成員，不展開葉節點。節點分頁最多使用八份快照、30 秒與 4 MiB，分頁期間凍結觀測。

`limit` 預設 100。分頁結果是 `{observed_at,nodes,next_cursor}`，不含 `total`；最後一頁的 `next_cursor` 為 `null`。節點列含 `id`（UUID）、`name`、`protocol`、可空的 `stream_transport`、可空的 `subscription_tag`、`provider_id`、`group_ids`（直接所屬的群組）與 `health`。`provider_id` 是訂閱 ID；設定檔中的節點為 `"inline"`，`direct` 與 `block` 為 `null`。

節點清單與詳情都回傳可為 `null` 的 `server`（主機）、`port`（連接埠數字）及 `tls`（布林值）。Hysteria2、TUIC、Juicity、AnyTLS 的 `tls` 為 `true`，Trojan、VMess、VLESS 取決於 TLS 或 REALITY，Shadowsocks、SOCKS5、WireGuard 為 `false`。內建與鏈式節點的這三個欄位皆為 `null`。只有鏈式節點的 `hops` 會回傳從入口到出口排列的節點名稱，其餘為 `null`。顯示的主機及各跳名稱會遮蔽監聽密鑰。

容量不足時回傳 `503 snapshot_unavailable`，帶 `Retry-After`。無法識別的游標回傳 `410 snapshot_expired`；可識別但過濾器或 `limit` 不同的游標回傳 `400 invalid_request`。群組回傳摘要陣列。

群組詳情含 `config_revision`，但不帶 `ETag`。`GET /groups/{groupId}/config` 回傳 `{name, policy, config}`，並以該修訂作為帶引號的 `ETag`。群組 ID 是行程生命週期內的隨機身分：同名 reload 或重排會保留 ID，刪除後重新新增會取得新 ID，重啟後則要重新發現。它不用位置 UUID，也不用名稱 hash。

| 群組檢視 | 欄位 |
| --- | --- |
| 清單列 | `id`、`name`、可為 `null` 的 `icon` 與 `exit`、`config_revision`、`policy`（`kind`、`native`）、`member_count`、`selection`（`tcp_member_id`、`udp_member_id`，均可空） |
| 詳情 | `id`、`name`、`icon`、`config_revision`、`policy`、`members`、`config`、`runtime`、`capabilities` |
| `members[]` | `id`、`name`、`kind`（`node` 或 `group`）；Score 詳情另有 `coverage` 及下列五項葉節點指標 |
| `config` | `member_ids`、`default_member_id`、可為 `null` 的 `exit`、`final_outbound`、`check_url`、`check_interval`、`tolerance`、`idle_timeout`、`interrupt_connections`、`tcp_udp_affinity` |
| `runtime` | `selection`（`tcp`、`udp`）與 `health`，Score 群組另有 `score` |
| 執行時選擇 | `null` 或 `{member_id,resolved_leaf_node_id,source}`；`source` 為 `runtime`、`override`、`health` 或 `policy` |
| `capabilities` | `can_select`、`can_override`、`supports_nested_groups`、`mutable_config`、`probe_transports` |

`config.check_interval` 是唯讀的：週期檢查使用全域間隔，值為 0 時讀出來是 `null`。

清單列回傳 `exit`，詳情與設定文件回傳 `config.exit`。PATCH `/config/exit` 可設定或清除出口。[群組出口規則](./groups.md#出口)

Score 群組的 `runtime.score` 加總 TCP 與 UDP 的計數，`connections_started`、`trials_succeeded`、`trials_failed`、`trials_cancelled` 皆為 UInt64 十進位字串。其中 `coverage` 的 `candidates`、`evaluated`、`unevaluated`、`pending` 為 SafeUInt 數字，取 TCP 驗證快照，缺少時取 UDP。每個直接成員的 `coverage` 是 `{state,usable,question}`，狀態為 `evaluated`、`pending`、`unevaluated` 或 `excluded`。

只有 Score 群組的 `GET /api/v1/groups/{id}` 詳情新增下列唯讀欄位。清單、其他策略及設定/PATCH 文件均不含這些欄位。

| 欄位 | 意義 |
| --- | --- |
| `runtime.score.last_switch_reason`、`last_switch_at` | 同一次實際切換的原因與 UTC RFC3339 時間。原因限 `initial`、`failover`、`wave_promotion`、`dial_promotion`、`slow_escape`、`canary_rollback`、`reload_eviction`。首次切換前兩者皆為 `null`；依單調時間取最近事件，同時取 TCP。保留勝者的重新載入不算切換。 |
| `runtime.score.canary_rollbacks` | TCP 與 UDP 的 Canary 回復次數飽和相加，以 UInt64 十進位字串表示。沒有可排名成員時也不清除次數或最近事件。 |
| `members[].probe_rtt_ms`、`fail_streak` | 實測探測 RTT 的整數毫秒（不使用撥號 RTT）與連續失敗次數，皆為可空 SafeUInt。 |
| `members[].sustained_tx_bps`、`sustained_rx_bps` | 傳送與接收各以 **bit/s** 表示，內部 byte/s 乘 8 後飽和轉換為 UInt64 十進位字串。某方向沒有樣本或樣本已滿 120 秒時，該方向為 `null`。 |
| `members[].avoided_targets` | 該葉節點至少發生兩次目標故障，且最後一次距今不足 600 秒的項目數。已知集合為空時為 `0`。 |

這五項與 `coverage` 同層，使用其回報網路。兩個網路都沒有排名快照時，已登記的葉節點仍讀取 TCP 分片。未登記的葉節點與子群組的五項皆為 `null`，子群組的涵蓋彙總維持不變。不匯出業務網域、IP、連接埠、鍵、雜湊或探測來源位址；原有設定的檢查 URL 及健康觀測不受影響。

節點名稱、訂閱標籤、群組名稱與成員名稱、icon、檢查 URL、final 出站標籤以及出站計數名稱，
都以與來源內容、flow 顯示相同的規則遮蔽 listener secret。節點快照在有界序列化之前就遮
蔽憑證，續頁沿用同一份已遮蔽的位元組；不透明 ID、修訂 hash、成員身分與游標繫結都不
受影響。遮蔽閾值沒有變：不足八位元組的 listener secret 值不遮蔽，啟動時會發一條
warning。

健康資料來自生產者已經完成、且符合資格要求的測量。樂觀的存活旗標、跨 IPv4/IPv6 複製過來的排名訊號、合成出來的失敗、從快取還原的延遲，都不算真實測量。

健康列含 `transport`（`tcp`、`udp`）、`purpose`（`data`、`dns`）、`ip_version`（`ipv4`、`ipv6`）、`warmth`（`cold`、`warm`、`unknown`）、`measurement`（`tcp_connect`、`http_headers`、`dns_round_trip`、`quic_handshake`、`mixed`）、`sample_source: "probe"`、`state`（`healthy`、`unavailable`）、可空的 `latency_ms`、`moving_avg_ms` 與 `avg10_ms`、`observed_at` 以及可空的 `error`。群組健康列另含 `member_id`、`resolved_leaf_node_id`，以及為 `null` 的 `sorting_latency_ms` 與 `ranking`。

僅 `GET /api/v1/nodes/{node_id}` 回傳 `health[].history`：每個健康狀態鍵最多保留最近 10 次成功探測，依舊到新列出 `observed_at` 與 `latency_ms`。失敗不會寫入或清除紀錄。節點清單與群組回應不含此欄位。

節點與群組的健康列從第一輪完成後開始回傳 `stability`。`window` 固定為 10，`attempts` 是視窗內已完成的輪數，`successes` 是其中的成功輪數。`jitter_ms` 是視窗內最近兩次成功 RTT 差值的絕對值，不足兩次時為 null。即使全部失敗，仍回報零次成功。自訂群組探測改用另一個葉節點或替換紀錄時重新計數。

HTTP 嘗試多個位址時，節點依位址族每輪計一次，自訂群組檢查每輪計一次。網路預熱失敗回報 `error: "warm_failed"`；UDP 撥號失敗依選定的 DNS 或 QUIC 測量類型回報，延遲為 null。取消與本機拒絕不產生失敗樣本。

原始 TCP、HTTP 回應 header、DNS 交換與 QUIC 握手測量會保留實際的目標位址族與完成時間。節點列還帶每個測量維度的兩個平均值；它們只累計成功的原生探測，重啟後歸零：

| 欄位 | 計算方式 |
| --- | --- |
| `moving_avg_ms` | URLTest 排名使用的減半平均 `(previous + sample) / 2` |
| `avg10_ms` | 最近十次成功探測的算術平均；預熱期不足十次時依已有次數計算 |

測量列不可用時兩者為 null；針對特定群組的測量中，兩者恆為 null。未知的排名與冷熱狀態保持 null 或 unknown。針對特定群組的測量保留測量當時的成員與葉節點，不繫結到後來的選擇。

GET 不會推進 URLTest、輪詢或 Score 狀態。`icon` 回傳通過設定驗證、並已遮蔽 listener secret 的 HTTP(S) URL 或 data URI；沒設定時為 null，honk 不會去猜，也不抓取圖示。

節點與群組的穩定性視窗和延遲平均值，對每個測量鍵使用相同的時序規則。相同時間戳記的重播只更新該列，不重複計數。較早完成的樣本會被捨棄，除非系統時鐘回撥後，已保留的時間戳記晚於目前時間。新接受的探測輪次會推進視窗；成功的 RTT 也會更新延遲平均值。群組專用樣本最多保留 4096 個測量鍵。

容量滿時採第二次機會替換，而不是嚴格淘汰最久未更新的 key：掃描器自上次經過之後重新整理過的 key 會被跳過，因此一直有在重新整理的 key 比長期沒更新的 key 留得更久。

`PUT /groups/{groupId}/selection` 的請求內容是 `{"member_id":"<direct-member-id>","network":"tcp"}`，`network` 必填，也可以填 `udp` 或 `both`。寫入 Selector 會替換它的選擇，回報 `source: runtime`。TCP 與 UDP 的選擇分開儲存，只寫 TCP 不會變更 UDP 固定項，但未固定的自動 UDP 選擇可以跟隨 TCP；`both` 在發布前一次驗證兩個網路，然後原子發布選擇。

寫入自動代理群組（`can_override: true`）會把該成員固定住，回報 `source: override`。固定成員不可用時，honk 不會改選同群組的其他成員。固定只存在於執行時，不持久化，每次設定啟用都會清除，包括改了節點的訂閱重新整理。

內容沒變或為空的重新整理不會啟用設定，固定保留，健康檢查照常執行。`DELETE /groups/{groupId}/selection?network=` 清除 `tcp`、`udp` 或 `both`（預設）上的固定，回傳 `GroupOverrideCleared` 與各網路目前的選擇。沒有固定的網路保持原選擇；對 Selector 呼叫 DELETE 回傳 `409 state_conflict`。

原生與 Clash 的寫入都由同一個 `control/reload` owner 序列處理，並沿用既有的持久化與預熱邏輯。Clash 的寫入等價於 `both`，讀 `now` 得到的是 TCP 投影。回應回傳獨立的 `selection_revision` 與實際的 `connections_interrupted`，不要把選擇修訂當作設定 ETag。啟用 `interrupt_connections` 時，honk 依流量建立時擷取的群組身分與路徑、以及發生變更的網路關閉舊 owner，而不是依目前可達的葉名稱刪除記錄。

重複寫入目前選擇不會觸發中斷。關閉確認失敗時，報錯可能發生在選擇已經發布之後，honk 不承諾復原。

`member_id` 為 1–256 位元組。PUT 回傳 `{group_id,member_id,network,source,selection_revision,connections_interrupted}`。DELETE 回傳 `{group_id,network,selection_revision,connections_interrupted,selection}`，其中 `selection` 的 `tcp` 與 `udp` 採用前面說的執行時選擇結構。`selection_revision` 與設定修訂互相獨立。

選擇介面會回傳這些錯誤：群組或成員不存在回傳 `404 resource_not_found`；成員或操作不受支援回傳 `422 unsupported_value`；狀態衝突，例如清除 Selector 的覆寫，回傳 `409 state_conflict`；無法確認切換結果回傳 `503 temporarily_unavailable`。

#### 代理群組設定修補

`PATCH /groups/{groupId}/config` 有三項要求：

- `Content-Type: application/json-patch+json`。
- 非空的 RFC 6902 陣列，最多 32 項操作。
- RFC 9110 `If-Match`，依 `GET /groups/{groupId}/config` ETag 中的已接受修訂求值。

`If-Match` 的清單與多個 header 欄位行依合併處理。弱標籤永遠不匹配；`*` 匹配已存在的群組。條件不匹配時回傳 412。

如果偵測到並行來源或依賴變化、但條件仍然匹配，回傳 409。

多來源取代若在檔案變更後中斷，會回傳 `503 temporarily_unavailable`，`error.details` 為 `stage: "partial_replace", written: true, committed: false`，不附 `Retry-After`。請先檢查檔案再重試。

操作物件中 `op`、`path`、`from`、`value` 以外的成員一律忽略。請求內容錯誤（400、413）先於過期的 `If-Match`（412）回報。`add`、`replace`、`remove`、`test`、`copy`、`move` 都限於以下路徑：

| 路徑 | 接受的值 |
| --- | --- |
| `/policy` | 只能包含 `kind` 與 `native` 兩個字串 key，值必須相同，接受 `selector`、`urltest`、`loadbalance`、`fallback` 或 `score` |
| `/config/default_member_id` | 直接成員 ID |
| `/config/final_outbound` | 已設定的出站名稱 |
| `/config/tolerance` | 非負安全整數，單位毫秒，或 `null`；只有 URLTest 接受非 `null` 值 |
| `/config/idle_timeout` | 非負安全整數，單位秒，或 `null`（1800 秒） |
| `/config/interrupt_connections` | 布林值或 null |
| `/config/tcp_udp_affinity` | 布林值或 null |
| `/config/check_url` | null 或滿足以下要求的 URL |
| `/name` | 可用於宣告與參照的非空新群組名稱。保留名稱或已使用的名稱會遭拒。 |
| `/config/exit` | 出口節點名稱，或以 `null` 清除。 |
| `/config/member_ids` | 非空且不重複的直接成員清單，每項為節點 UUID 或子群組 ID。 |

`check_url` 必須滿足：

- 以小寫 `http://` 或 `https://` 開頭，且包含主機。
- 不含 userinfo、空白、控制字元或逗號。
- 不同時含單引號和雙引號。
- 正規化後不超過 2048 位元組。

PATCH 儲存的是正規化之後的 URL，GET 顯示的與探測實際傳送的也是這個形式：去掉片段，空路徑補成 `/`，主機轉小寫，預設連接埠省略。`test` 依這個形式比較。Selector 群組也會儲存 `check_url`，但不用它探測。

只有 URLTest 群組會回報並接受 `tolerance`。其他策略回報 null，`mutable_config` 中也沒有這個欄位。把它設成非 null 值會回傳 `422 unsupported_value`；`remove` 是允許的。

在同一個修補中把策略改成 URLTest 時，可以一併設定這個欄位。

刪除可為空的純量或設為 `null` 會恢復 dae 預設值。`/name` 與 `/config/member_ids` 拒絕刪除或 `null`。來源中沒有設定 `tolerance` 或 `interrupt_connections` 時，GET 回報 null，但引擎仍會套用 `global.check_tolerance` 或預設的 `interrupt_connections: false`。GET 一律回傳 `config.tcp_udp_affinity`，省略時為 null，實際值為 `true`。PATCH 可寫入布林值，寫入 null 或移除可恢復省略狀態。明確指定 `true` 和省略對應不同的設定修訂版本。

| 失敗原因 | HTTP 狀態 |
| --- | --- |
| 不支援的路徑或值 | 422 |
| 修補格式錯誤 | 400 |
| `test` 失敗 | 409 |
| 缺少前置條件 | 428 |
| 修訂已過期 | 412 |

重新命名會重寫所有已接受來源中解析到的群組宣告及參照，包括路由、DNS 上游繞行設定與其他群組的參照。含 listener secret 的來源也會改寫，但 secret 保持不變。重新命名會改變受保護、需重新啟動的繞行設定，或會讓被參照的來源多出 listener secret 值時，在寫入前回傳 `422 unsupported_value`。操作完成後請使用結果中的新 `group_id`。

寫入 `/config/member_ids` 會以指定成員的明確篩選條件取代全部舊 `filter:` 行，包括 `subtag` 與正規表示式。寫入前會核對組裝後的直接成員集合與請求完全相同，並驗證預設成員仍有效。圖示與動態篩選運算式需編輯來源檔案。

設定寫入無法使用時 `mutable_config` 為空，PATCH 回傳 `404 capability_not_supported`。宣告該群組的來源可以含 listener secret，寫入前依[條目編輯的檢查](#設定來源驗證與操作)處理。PATCH 只改解析器定位到的來源片段，其他原文位元組、註解與 include 結構都保留。權限、完整離線驗證、耐久替換與操作冪等沿用設定來源協調器。

這裡的 `If-Match` 是已接受的群組或設定修訂，不是檔案 SHA-256。寫入前會驗證修訂，同時獨立檢查來源位元組 hash 與依賴拓撲；真正啟用之前，還會在 reload lock 下再檢查一次已接受修訂。並行的 provider 發布可以讓寫入之後的啟用被拒絕，這時回傳 `written:true,committed:false`，磁碟不復原。自動策略的 pin 與 clear 可用（`can_override: true`）。

### 原生事件

介面需要 Bearer 認證時，請用串流 fetch，帶上 Bearer 與 `Accept: text/event-stream`。瀏覽器的 EventSource 不能設定 Authorization header。可選的 `kinds/flow_id` 會繫結到續傳游標。

`kinds` 是逗號分隔的清單，取值來自 capability 中 `events.kinds` 列出的名稱，不能重複；省略就選全部。無論過濾條件是什麼，每條串流都以 `stream.ready` 開始。`flow_id` 必須是 1–256 位元組，且不含控制字元。過濾條件無效時回傳 `400 invalid_request`。

恢復時，把最後收到的事件 `id` 以 `Last-Event-ID` 傳送：

```http
GET /api/v1/events?kinds=flow.updated,flow.gap&flow_id=flow-id HTTP/1.1
Authorization: Bearer <secret>
Accept: text/event-stream
Last-Event-ID: <previous-opaque-cursor>
```

最多保留 512 個事件、60 秒；同時支援 16 個用戶端，每個用戶端的即時佇列最多 64 條。佇列滿時直接斷開串流，不會悄悄跳過事件。16 個名額用滿後，新連線回傳 `503 temporarily_unavailable`，帶 `Retry-After`。

每 15 秒送一次 heartbeat。每個連線都先送 ready。有效續傳的順序是 ready、重放、即時：ready 保留請求中的游標，之後由重放推進，原子掛接，不留空檔。

游標過期、未知、屬於舊實例或對應不同過濾器時，在 HTTP 200 之前回傳 `409 event_cursor_expired`。

每條事件或日誌記錄最多為它的第一個精確過濾繫結快取一份完整幀，其他繫結仍然各自簽章。既有 2 MiB 的留存 ring 預算會在發布前預留酬載、一份可能的快取幀以及快取 cell，因此接近單條上限的酬載可能在達到條數上限之前就過期。這個 ring 預算不是所有排隊資料或 HTTP 持有引用的行程級記憶體上限。

新連線取得的 ready 游標是一個不透明檢查點，不是保留的事件記錄。舊歷史已經過期時，新簽發的檢查點仍能立即續傳；它不會恢復已淘汰的記錄游標，也不能越過更新事件的遺失。時間、過濾器、instance 與記錄重設的檢查照舊有效。

這裡的順序指投遞與重放的位置，不是游標位元組的排序。

發布的事件有 `stream.ready`、`runtime.updated`、`flow.updated`、`flow.gap`、`generation.changed`、`operation.updated` 與 `x-honk.socket_error`。作業事件反映實際受理的工作，不依賴可寫入的 `.dae` 來源。世代事件只在設定發布後產生，收到重新載入請求不會觸發。

`x-honk.socket_error` 事件回報 `instance_id`、`observed_at`、`dialed_ip` 和 `os_error`，不需要開啟連線或日誌記錄。每個引擎在任意 10 秒內最多發出 8 則，同一 IP 與錯誤的組合最多一則。訂閱一般事件即可接收；沒有訂閱且事件記錄關閉時不保證重播。位址分類與系統權限提示由用戶端決定。

事件中只有有界的安全 ID 與狀態，不含封包內容或原始設定。flow 與 event 記錄只存在記憶體中，不是持久化日誌。

每個事件的 JSON 資料都含 `instance_id` 與 UTC 的 `observed_at`：

| 事件 | 其他資料欄位 |
| --- | --- |
| `runtime.updated` | `href` |
| `flow.updated` | `resource_id`、安全整數 `revision`、`href` |
| `flow.gap` | 可空的 `resource_id`、`reason`（`buffer_overflow`、`evicted` 或 `recording_changed`）、可空的十進位字串 `dropped_records` |
| `operation.updated` | 操作的 `resource_id`、`status`（`queued`、`running`、`succeeded` 或 `failed`）與 `href`；訂閱重新整理另以 `target_id` 識別訂閱 |
| `generation.changed` | `previous_generation_id`、`generation_id` |
| `x-honk.socket_error` | 第一跳實體通訊端發生錯誤時的 `dialed_ip` 與 `os_error` |

`flow.updated` 是一則失效通知：要用它的 `href` 去讀最新的保留修訂。每個用戶端的即時佇列只留同一 flow 還沒送出的最新通知，並依新事件的序號追加到隊尾。修訂號可以跳，但傳送游標保持有序。

發布仍然是即時的，終態更新也一樣，沒有增加批次計時器。事件擷取開啟時，重放環記錄每一次發布，重放時不做合併。其他事件型別與日誌不合併。

不同 flow 的事件、以及其他不可替換的事件，仍然會在即時佇列滿時斷流。flow 資料、修訂與擷取到的追蹤 steps 不變。

用戶端連線著，或者已放行的記錄器透過明確的執行時設定持續開啟時，事件擷取就是開啟的。閒置的事件中心仍接受新串流；停止擷取後，舊事件游標失效。事件擷取開啟時，手動或自動切換記錄狀態會用 `flow.gap` 的 `reason=recording_changed` 表示記錄連續性中斷，它不表示封包遺失，也不表示沒擷取到的 flow 數量。

閒置的事件中心不會重放關閉期間的 gap；重新連線會建立新的記錄邊界。

### 出站、記憶體與歷史

`runtime/outbounds` 沿用逐出站的帳本，不依 HTTP 用戶端建立計數器。`kind` 區分 `builtin`、`node`、`group`，名稱可能相同，因此不能只依 name 合併。累計連線數、upload/download 位元組與錯誤都以完整的 UInt64 十進位字串表示。

`active_connections` 是 safe JSON number。計數與 `counter_since` 屬於共用的 StatsManager 生命週期，reload 不會歸零。

`GET /runtime/outbounds` 回傳 `{observed_at,counter_since,outbounds}`。每列含 `name`、`kind`、數字 `active_connections`，以及十進位字串 `total_connections`、`upload_bytes`、`download_bytes` 與 `errors`。

`GET /runtime/memory` 回傳 `observed_at`、`process`（`rss_bytes`）、`cgroup` 與 `kernel`。`cgroup` 為 `null`，或含 `scope`（`service`、`shared` 或 `unknown`）、`current_bytes`、`limit_bytes` 與 `events`（`high`、`oom`、`oom_kill`）。`kernel` 為 `null`，或 `{ebpf_bytes, sampled_at}`。所有位元組值與事件計數都是十進位字串或 `null`。

兩個歷史介面都回傳 `{observed_at,window_seconds,sampled_every_seconds,samples}`。流量樣本含 `sampled_at`、`upload_bytes_per_second`、`download_bytes_per_second` 與可空的數字 `connections`。記憶體樣本含 `sampled_at`、`rss_bytes`、`cgroup_current_bytes` 與 `kernel_ebpf_bytes`。其餘樣本值是十進位字串或 `null`。

流量歷史回應頂層另有 `peak_upload_bytes_per_second` 與 `peak_download_bytes_per_second`，各取降採樣前整個視窗內該方向的最大非空速率，以 UInt64 十進位字串回傳。該方向沒有有效速率時為 `null`。

`/runtime` 的 `process.cpu_percent` 以行程 CPU 時間（`CLOCK_PROCESS_CPUTIME_ID`）的增量，除以取樣器實際經過的牆鐘間隔，以單一 CPU 為 100% 計算：一個核心滿載是 100，多執行緒負載可以超過 100。名義取樣週期為一秒。在取得兩次可用樣本之前，或者讀數不可用、時間或計數倒退、牆鐘間隔為零時，回傳 null。

RSS 來自 `/proc/self/status`。cgroup v2 依實際的 membership 與 mountinfo 定位，讀取 `memory.current`、`memory.max` 與 `memory.events`。無法讀取或未知的值一律為 null，不偽造成零。

`memory.max=max` 時 `limit_bytes` 為 `null`。honk 是某個葉 cgroup 中唯一的行程，且該 cgroup 沒有子 cgroup 時，`scope` 為 `service`；cgroup 中還有其他行程或子 cgroup 時為 `shared`；無法讀取成員資訊時為 `unknown`。行程與 cgroup 用量互相重疊，不能相加。

capability 中的 `runtime_memory.metrics` 列出已經讀到的指標：初始是啟動時可讀的那些，之後的取樣只會增加名稱，不會刪除。自己的 BPF 物件都沒有可讀的 fdinfo memlock 時，`kernel` 為 `null`；可以讀出之後，`metrics` 會出現 `kernel.ebpf_bytes`，它對每個核心物件各計一次 memlock 再求和，不是行程或 cgroup 記憶體。

`record_traffic` 與 `record_memory` 預設開啟。共用的一秒取樣器會跳過錯過的取樣，即使沒有用戶端也會記錄。流量歷史最多保留 3600 點、3600 秒，記憶體歷史最多 600 點、600 秒。預設查詢視窗各等於保留時長，兩者的 `max_points` 預設 600。重新啟動會清空環形緩衝區。

沒有原生記憶體取樣器的嵌入引擎會依需求讀取目前的記憶體用量，即使設定了 `record_memory: true` 也不提供記憶體歷史。

設成 false 並重啟後，對應的緩衝會釋放，history 回傳 `404 capability_not_supported`，即時的 runtime、outbounds、memory 仍可讀。`max_points` 從最新點往前，依能滿足上限的最小 stride 抽取，再依時間由舊到新回傳。`sampled_every_seconds` 是這個名義 stride，不保證沒有缺口。

原始時間戳記、null 與取樣缺口都保留，不做插值，也不補零。

### 設定來源、驗證與操作

只有從真實 `.dae` 啟動、載入時擷取到的來源集合，才會啟用設定管理。在程式裡建構的 Config，或以 serde 格式載入的設定，都不是無損來源，其設定 capability 不可用。GET 回傳最後已接受的快照，不會臨時重新掃描磁碟。

來源 ID 不含路徑。來源的 `path` 與規則的 `file` 保留正規化後、相對入口目錄的名稱，例如 `config.d/routing.dae`；來源的 `absolute_path` 另外給出正規化絕對路徑。原文 SHA-256、位元組數、載入時間與每個來源的 `writable` 分別提供。來源集合與驗證最多 32 個來源、8 MiB 原始位元組；依賴每載入一次，也各計一份來源數量與位元組預算。

`GET /config` 回傳 `{generation_id,revision,sources,diagnostics,secrets_redacted,x-honk:{store}}`。每個來源含 `id`、`path`、`kind`（`main` 或 `include`）、`content_sha256`、`content`、`bytes`、`line_count`、`writable` 與 `loaded_at`。清單項目的 `parent_source_id` 指向直接引入該檔案的來源，主檔案為 `null`。唯讀來源另含 `read_only_reason`；檔案模式另含 `absolute_path`。`GET /config/sources/{source_id}` 回傳單一來源物件，不含 `parent_source_id`、`writable`、`read_only_reason` 與 `loaded_at`。

geodata 檔案是引擎整體載入的執行時資產，只參與 hash 衝突偵測，不計入前面說的來源預算。HTTP JSON 內容的上限獨立生效，超限回傳 413：`POST /config/validate` 為 1 MiB（`config_validate.x-honk.max_body_bytes`），其他請求為 64 KiB。因此 capabilities 中的 `config.max_bytes` 是 61440：從 65536 位元組的內容上限中扣掉 4096 位元組的建立信封，就是單次請求能攜帶的最大替換或新建內容。

`config_validate.max_bytes` 是 8 MiB 預算，因為完整驗證還要算上從磁碟讀到的依賴。`resources.config` 中沒有 `content` 欄位。替換或新建的內容超過 `config.max_bytes` 時，回傳 `413 request_too_large`。

reload 會重新整理之前擷取的依賴指紋；來源與指紋都沒變時，保留原來的設定修訂。

已放行的匿名 loopback 請求與 Bearer 認證請求會讀到同一份設定資料。已接受的內容中會有一般憑證、分享連結與路徑。honk 只遮蔽宣告的原生或 Clash listener secret 值，包括重複的宣告、被覆寫的宣告，以及這些值出現在來源中其他位置的情況。

honk 用解析器給出的範圍來識別憑證值，非憑證文字與行結構保持不變。宣告或含有 listener secret 的來源不能整源寫入，hash 仍然對應原始位元組。整源寫入的內容中含有被遮蔽的值時，無論原文還是 JSON 轉義寫法，都回傳 `403 permission_denied`。

這樣的來源可以做條目編輯，因為 honk 會讀取原始位元組，只改寫這次編輯涉及的部分。條目編輯包括：建立、修改、重新命名或刪除群組；建立或刪除節點；建立、修改或刪除 provider；替換單一區段。群組重新命名還會改寫參照該群組的地方。寫入前，honk 會拒絕以下編輯：改變 listener secret 宣告或 listener 設定；讓被編輯的來源多出被遮蔽的值；其他宣告 listener secret 的來源已有變化。`writable` 與 `read_only_reason` 只描述整源寫入。

`PUT /api/v1/x-honk/config/sources/{source_id}/sections/{section}` 只替換 `routing` 或 `dns` 區段，其他區段名稱回傳 404。請求內容是 `{"content":"routing { ... }"}`，內容必須恰好是一個完整的同名區段，區段外只能有空白，否則回傳 `422 unsupported_value`。來源中沒有該區段時，honk 會把它附加到末尾；同一個來源多次宣告該區段時，回傳 `409 state_conflict`。原有區段含有被遮蔽的值時回傳 403，原因為 `listener_secret_in_content`。`If-Match`、`Idempotency-Key`、大小限制與操作回應和來源 PUT 相同。`resources.config.x-honk.section_edit` 列出可替換的區段，僅在設定可編輯時出現。

不足八位元組的值既不遮蔽，也不拒絕寫入，可以寫進一般來源，讀出來是原樣。`secrets_redacted` 是必備欄位，布林值，表示這次有沒有遮蔽 listener secret 值。遮蔽之後的內容不能拿去編輯再回寫。

啟用 `config_write`、並設定了非空 secret 或 `password_auth` 時，已接受且不含憑證的主檔案與所有不含憑證的 include 都可以整源寫入。只有已接受的來源 ID 才能授權替換；新建只接受由 include 模式載入的新 `.dae` 路徑，呼叫方給的路徑不能用來授權寫入任意檔案。generated 與 subscription 來源不可寫。

一般 include 仍然沿用原來的語意：入口相對 glob、排序、無匹配以及重複或越界檢查。API 不允許修改原生設定，也不允許改變或移動 API 憑證。要透過 API 整源替換含憑證的主檔案，先在本地把憑證遷到專門的 include，然後重啟；這個遷移無法透過 API 完成。條目編輯不需要遷移。

設定寫入被拒絕時，`details.reason` 給出原因，並與 `stage` 等其他 details 欄位合併。details 不是物件時，原值放在 `value` 中。`code`、`message` 與 HTTP 狀態都不變。

每個回應只回報第一個未通過的檢查：

| 原因 | 首個未通過的檢查 |
| --- | --- |
| `writes_disabled` | 未啟用 `config_write`，或既未設定 secret 也未啟用 `password_auth` |
| `configuration_unavailable` | 設定協調器未執行 |
| `listener_secret_source` | 該來源宣告了原生或 Clash listener secret，寫入後會宣告，或條目編輯會改變其宣告 |
| `listener_secret_in_content` | 該來源或寫入內容含有 listener secret 值，或條目編輯提交、移動、複製、測試或增加了一處該值；資料庫模式下也包括來源路徑含有該值 |
| `listener_settings_changed` | 候選設定相對目前執行設定修改了 `experimental.native_api`（geodata 下載 URL 和出口除外）、`clash_api.secret`，或在資料庫模式下修改了 `global.data_dir` |
| `credential_sources_changed` | 本次寫入，或上次 reload 後的磁碟編輯，改變了宣告 listener secret 的來源；reload honk 後重試 |
| `import_entry_changed` | `-c` 入口不是資料庫目前修訂的入口 |
| `unsafe_path` | 儲存拒絕目標路徑 |

這些原因會出現在這些回應中：來源 PUT、新建、import 與修訂啟用回傳的 `403 permission_denied`；寫入停用或不可用時，群組 PATCH、群組刪除以及節點、provider 寫入/刪除回傳的 `404 capability_not_supported`（`POST /groups` 在 `writes_disabled` 時回傳 `403 permission_denied`）；條目寫入或刪除遇到不安全目標路徑（`unsafe_path`）時回傳的 `503 temporarily_unavailable`；條目編輯被安全檢查拒絕時回傳的 `403 permission_denied`；群組重新命名觸及受保護設定或在另一來源中增加 listener secret 出現次數時回傳的 `422 unsupported_value`（原因為 `listener_settings_changed` 或 `listener_secret_in_content`）；儲存拒絕新建來源時回傳的 `400 invalid_request`。資料庫 import 如果在憑證欄位之外還有 listener secret 值，回傳 `422 unsupported_value`，原因為 `listener_secret_in_content`。來源寫入與管理寫入都先檢查 `writes_disabled`，再檢查 `configuration_unavailable`。

候選設定依序檢查：憑證宣告、內容中的憑證值、憑證來源變化、listener 設定變化。其他拒絕不帶 `reason`。帶原因的拒絕會以 INFO 等級寫進請求日誌列，附帶 `reason`，不記錄路徑與內容。

原生 `/logs` 會顯示這一列的 `reason` 與 `status`，其他請求列仍然不輸出。

在 `GET /config` 中，`writable: false` 的來源用 `read_only_reason` 回報第一個未通過的檢查。可寫的來源省略這個欄位。這兩個欄位只描述整源寫入。這裡的原因只反映已接受的快照：

| 原因 | 說明 |
| --- | --- |
| `writes_disabled` | 設定寫入已停用，意義同上。 |
| `store_blocked` | 資料庫模式下記錄失敗，在重新啟用目前 head 修訂前拒絕寫入。 |
| `listener_secret_source` | 來源宣告了 listener secret。 |
| `listener_secret_in_content` | 來源包含 listener secret 值。 |

來源中含 listener secret 值時不能整源寫入，honk 照常執行。啟動時以及每次 reload 被接受之後，honk 都會為每個這樣的來源記錄一條 WARN 日誌，內容沒變的 reload 也一樣。宣告憑證的來源、以及停用設定寫入的情況，同樣照此處理。

warning 中有來源 ID 與依清單方式遮蔽的路徑。換成任何來源中都沒有的憑證之後，這個來源就恢復可寫。

驗證請求使用 `Content-Type: application/json`，例如 `{"mode":"syntax","sources":[{"id":"candidate","content":"..."}]}`。`mode` 可以是 `syntax` 或 `full`，每個來源的 `id` 與 `path` 都可以省略。`syntax` 只解析提交的文件；路徑只作來源標籤，不授權檔案存取，也不會去跟隨磁碟上的 include。

當 `resources.config_validate.x-honk.diff` 為真時，傳送 `"mode":"full","include_diff":true` 可比較設定語意。省略或關閉此選項時，回應不含 `diff`；在 `syntax` 模式要求比較會回傳 `422 unsupported_value`。候選設定無效，或處於沒有執行中世代的復原模式時，回傳 `diff:null`。

`diff.base_generation_id` 與 `base_revision` 指出比較基準；沒有已接受的來源時，修訂號為 `null`。`changed` 僅涵蓋列出的部分。節點排除訂閱擷取的節點；群組比較設定選項（含 `tcp_udp_affinity`）與靜態成員，訂閱與生效的具名 DNS 上游只顯示遮蔽後的名稱。流量、DNS 請求與回應規則依出現次數及順序比較，另外回報後備規則的變更；項目只列從 0 起算的位置。全域設定、資料路徑、資源、`dns`（bind、hosts、client_subnet、扁平路由、strategy、cache、fixed_domain_ttl、resolver、node_host）與 `experimental` 只回報是否變更。各部分的計數均為總數，最多列出 64 項，超出時 `truncated` 為真。名稱最多 128 個 UTF-8 位元組，不安全的名稱不顯示。比較不會套用候選設定。

`GET /api/v1/config` 與通過 `full` 驗證的回應，在 `x-honk.compatibility` 中列出已接受或候選來源樹的相容情形。範圍僅限常駐程式或嵌入式裸 TUN 中已登錄的設定鍵與已查證的情境，不檢查任意鍵名。生效的明確宣告可標為 `skipped` 或 `partially_applied`；省略的預設值及未引用的檔案不計入。每個項目提供來源 ID 與 UTF-8 位元組範圍，不回傳原始值、路徑或憑證。總數與 `by_source` 包含所有符合的項目，`items` 依原始碼順序最多顯示 128 項。`requires_restart_to_change` 表示變更有效設定是否需要重新啟動；`null` 表示取決於實際變更。僅檢查語法或驗證失敗時不回傳報告。復原模式沒有使用中的世代或差異。兩種資源都在能力宣告中提供 `x-honk.compatibility` 與 `max_compatibility_items`。

`Selector` 群組只在註冊自動探測時略過 `group.check_url`；明確發起的原生 HTTP 群組探測仍會使用它。`tcp+udp://` 只在 `dns.upstream` 中折合為 UDP；在 `dns.bind` 中仍會同時啟用 TCP 與 UDP。

省略的 `sources[].id` 依序預設為 `source-1`、`source-2`，以此類推。ID 是 1–128 位元組的 ASCII 字母、數字、`-`、`_` 或 `.`，在請求內唯一，用於標註診斷及相容性項目。提供的路徑必須非空且唯一。ID 或路徑無效、`sources` 是空陣列時回傳 400；來源超過 32 個回傳 413；`mode` 未知回傳 422。

診斷物件是 `{level,source_id,line,column,span,code,message}`，靜態設定欄位路徑可用時附加選填的 `field`（整檔錯誤或含索引路徑省略）。`level` 為 `error`、`warning` 或 `info`。解析器能定位原始碼範圍時，`span` 為 `{start_line,start_column,end_line,end_column}`。行號與 UTF-8 位元組欄位皆從 1 開始，範圍不含終點。無法定位的位置為 `null`。

對於未提交的被引入檔案，`full` 驗證在已接受的 ID 未被佔用時使用該 ID。否則使用 `included-N`。回應中如有相容性報告，報告使用相同的 ID。

`full` 模式下，第一份文件對應入口主檔案，額外的路徑必須落在入口根目錄之內。完整離線 admission 會用到 overlay、已放行的本地 include、唯讀訂閱快取，以及實際的本地 geodata/hosts/ECH 依賴。從未抓取過的訂閱依 warning 等級 admission，不會產生快取節點。

已經有相同抓取設定的使用中節點仍然可以 rebase。其他缺少或無效的依賴都算錯誤。`full` 模式下，如果第一份文件的 `path` 不是入口主檔案、不是 `.dae`，或者跑到入口根目錄之外，回傳 `400 invalid_request`。

驗證不連網，不建立目錄，也不改權限，不啟動 worker，不發布 generation。執行完成但無效的 dry-run 回傳 `200` 與 `valid:false`。它代替不了之後真實 reload 時的執行時驗證，也不保證 reload 一定成功。

`full` 驗證先依 include 順序合併，再判定有效設定的語意。沒有進入實際 include 樹的提交文件只做結構檢查，包括 lexer 恢復之後保留的錯誤；它的設定與 warning 不影響有效候選。但它的位元組與來源數量仍然和每次依賴載入共用同一份預算。

PUT 與驗證的請求內容中如果有未知欄位，包括 `secrets_redacted`，回傳 `400 invalid_request`。PUT 的 JSON 內容是 `{"content":"..."}`，`If-Match` 依 RFC 9110 求值。

來源的強 ETag 是加上雙引號的小寫 SHA-256；把讀到的 `content_sha256` 加上雙引號就能用。它比較的是磁碟上目前的原始位元組，不是設定修訂，也不是執行時 generation。清單與多個 header 欄位行依合併處理，只要有一個 strong 標籤匹配，條件就算滿足。

weak 標籤語法合法，但永遠不匹配；`*` 匹配已存在的資源。合法卻不匹配的 opaque 標籤，包括大小寫不同的 hash，回傳 412，而不是格式錯誤。來源 GET 回傳的仍是已接受快照，因此外部編輯之後可能需要本地處理或明確 reload，而不是拿舊快照去覆寫磁碟。

| 寫入條件/結果 | HTTP 語意 |
| --- | --- |
| 缺少 `If-Match`（先於 `Content-Type` 與內容檢查） | `428 precondition_required` |
| 畸形 `If-Match` 語法或非文字值 | `400 invalid_request`；清單、weak、`*` 與多個 header field line 本身合法 |
| 條件不匹配；偵測到目標/依賴變化後重新求值仍不匹配 | `412 stale_revision`，偵測到的外部內容不覆寫 |
| 偵測到目標/依賴變化，但條件仍成立（例如 `*` 或匹配清單） | `409 state_conflict`，不覆寫並行變化 |
| 候選設定或依賴驗證失敗 | `422 unsupported_value`，不寫入磁碟、不 reload |
| 修改目前執行設定中需重啟的項目 | `422 unsupported_value`，不寫入磁碟、不 reload；每個設定一則 `error` 級 `restart-required` 診斷，訊息寫明設定名稱 |
| 未授權的來源、憑證或原生設定修改 | `403 permission_denied` |
| 操作容量或協調佇列繁忙 | `503 temporarily_unavailable` 與 `Retry-After` |

reload 會拒絕那些修改了需重啟設定的候選設定，但已經寫入的檔案不會復原。於是磁碟上的 hash 與已接受的 hash 不再一致，後續寫入都會回傳 412。因此協調器在寫入之前就拒絕這類修改。群組 PATCH、節點與 provider 編輯、資料庫模式的 import 與修訂啟用同樣如此；`full` 驗證會以 warning 回報這些診斷。需重啟的設定請在設定檔中改，然後重啟 honk。

完整准入也會在修改磁碟檔案或資料庫之前檢查所選資料面設定。切換後端要求重啟。XDP 下，`lan`、`wan`、`host` 介面清單、有效 `xsk` 模式、有效 `workers` 數量與有效 `dns_projection` 變化都要求重啟；省略與明確 `zerocopy` 等價。`poll_mode` 與 `busy_poll` 仍可熱重載。TUN 的任何一項設定變化都要求重啟。這裡只驗證設定策略，不驗證實體裝置能力。

協調器在產生副作用之前先預留操作，把 API 新寫入與 SIGHUP 序列化處理。SIGHUP 也要先入佇列，再去讀取磁碟。

單一來源的覆寫通過完整驗證後，寫入使用目錄檔案描述符，依序執行：

1. 檢查目標為非符號連結的一般檔案。
2. 建立獨佔暫存檔案並保留檔案權限。
3. 對檔案執行 fsync。
4. 複查目標與完整依賴集。
5. 原子重新命名。
6. 對目錄執行 fsync。

外部編輯器不受協調器約束，最後一次檢查與 rename 之間仍然有 race 視窗。UI 正在儲存時，不要同時手動修改同一個檔案。rename 之後如果目錄 fsync 失敗，503 會明確帶上 `written:true,durability_confirmed:false`，且不帶 `Retry-After`：可見內容已經改變，這不表示沒有寫入成功，也不表示已復原。

寫入之後 reload 無法入佇列時，同樣回傳 `written:true`，不帶 `Retry-After`。

`POST /api/v1/config/sources` 用來新建一個原始檔。只有 `config.writable` 為 true 時，capability 中的 `config.create` 才為 true。設定不可用或不可寫時，回應與 PUT 相同。

設定可寫但 `config.create` 為 false 時回傳 `404 capability_not_supported`。請求內容是 `{"path":"config.d/proxies.dae","content":"..."}`。`path` 相對入口目錄，只含一般路徑段，以 `.dae` 結尾，不超過 1024 位元組，不含控制字元。

父目錄必須位於入口根目錄之內；透過符號連結指向根目錄外同樣會被拒絕。不滿足時回傳 `400 invalid_request`。路徑已經在磁碟上存在，或屬於已接受的來源時，回傳 `409 state_conflict`，不覆寫。

建立時，子路徑已被占用的 `error.details.reason` 為 `already_exists`；候選內容同時變更但入口前置條件仍成立時為 `concurrent_change`。`If-Match` 不符仍回傳 `412 stale_revision`。

候選設定要通過和 PUT 一樣的完整驗證、憑證檢查與需重啟設定檢查，而且新檔案必須被某個 include 模式載入進來。否則回傳 422，並帶上 `source-not-included` 錯誤診斷：歸屬主檔案，位置為 null。檔案先寫入暫存檔，再用不覆寫目標的 rename 寫入，權限沿用入口檔案的 mode。

資料庫模式將新來源記錄為新修訂。檔案模式下，重新載入失敗不會刪除已建立的檔案。寫入前因前置條件或驗證失敗而拒絕的請求不含 `written` 或 `committed`。若作業已受理但啟用失敗，用戶端應查看作業錯誤的詳細資訊：`written` 表示是否已寫入儲存區，`committed` 表示是否已啟用（`true`、`false`，或無法確認時的 `null`）。

若要讓入口檔直接納入新來源，請加入 `"include_in":{"source_id":"<入口來源 ID>"}`，並傳送一個 `If-Match` 標頭，值為加上雙引號的入口來源 `content_sha256`，而非設定修訂號。只有儲存區與入口來源都可寫入時，`resources.config.x-honk.create_include_in` 才是 `true`。未知的 ID 回傳 404，非入口來源回傳 422，唯讀入口回傳 403 並說明原因。缺少標頭回傳 428，格式錯誤或重複回傳 400，只有弱標籤或標籤不符時回傳 412。未指定 `include_in` 卻傳送 `If-Match` 會回傳 400。

請使用相對於入口的 `.dae` 字面路徑，不可含空白、萬用字元 `*?[]`、引號、`#`、大括號或反斜線。檔案模式不接受路徑中的目錄為符號連結。若入口已有規則符合新來源，就保留入口原文；否則新增一條加上引號的 include。資料庫模式以同一修訂記錄兩個來源。檔案模式先同步兩個暫存檔，再以不覆寫的方式安裝子檔案並同步其目錄，最後取代入口並同步其目錄。兩個檔案無法保證在斷電時同時更新。子檔案可見後，雙檔寫入失敗會回傳 `503 temporarily_unavailable`，詳細資訊為 `stage:"partial_replace", written:true, committed:false`，不含 `Retry-After`。子檔案不會自動刪除，重試前請檢查兩個檔案。

大小限制、`Idempotency-Key` 以及 413、415、429、503 回應都與 PUT 相同。

只有耐久寫入完成並進入真實 reload 佇列之後，PUT 才回傳 `202`。明確的 POST reload 進入協調佇列後回傳 `202`。回應含 `operation_id`、`href`、同樣的 `Location` 與 `Retry-After: 1`，不表示設定已經生效。

admission 的結果是 `{operation_id,kind,status,href}`。輪詢 `href` 回傳：

```json
{"operation_id":"operation-id","kind":"reload","status":"queued","created_at":"2026-11-13T00:00:00Z","started_at":null,"finished_at":null,"result":null,"error":null}
```

`status` 為 `queued`、`running`、`succeeded` 或 `failed`；還沒到終態時，回應帶 `Retry-After: 1`。操作結束之前，`result` 與 `error` 都是 `null`。

| `kind` | 成功時的 `result` |
| --- | --- |
| `reload` | `{active_generation_id,datapath_generation_id}`，兩個 ID 均可空 |
| `probe` | 有界探測一節中的探測結果 |
| `provider_refresh` | 下文的 provider 結構 |
| `group_update` | `{group_id,config_revision}` |
| `geodata_update` | 下文的 GeoData 結構 |

操作由常駐程式持有。HTTP 斷線不會取消操作，也不會中斷監督器的狀態協調。

可選的 `Idempotency-Key` 繫結主體、方法、路徑、實例與原始內容。同一個 key、同樣內容的並行請求或重試共用結果，不會重複寫入或 reload。如果遺失第一個 202，還可以用原來的 If-Match 重試。內容不同則回傳 `409 idempotency_conflict`。

`Idempotency-Key` 重複、為空或不是文字時回傳 `400 invalid_request`。

預留與保留的操作合計最多 32 個，終態最多保留 300 秒。儲存滿時，新的 admission 先淘汰最早結束的終態操作，那個 ID 之後回傳 404。操作結束後的 300 秒內，它的 `Idempotency-Key` 仍然重放原來的 `202`，內容不同仍然回傳 `409`。

被淘汰的 key 最多保留 1024 個，上限由 `resources.operations.max_replay_keys` 給出；超出就丟掉最早的一個。只有當全部名額都落在準備中或執行中的操作上時，才回傳 `503 temporarily_unavailable` 與 `Retry-After: 1`。重啟後不保留。

真實結果要透過 GET 操作、`runtime.last_reload` 與 `operation.updated` 去讀，不能把收到 202 當成 succeeded。reload 被拒絕時，舊的已接受快照與 generation 保留，但已經寫入的位元組不復原。提交之後進入 degraded 時，保留新的快照與 generation，並回報 failed，而不是聲稱舊 generation 還在運作。

管理員應該依磁碟內容與操作結果去修，然後再明確 reload。磁碟檔案載入不了時，失敗的操作與 `last_reload` 會回傳 `unsupported_value` 錯誤、`details.diagnostics`（與寫入同樣內容時的回應相同）與 `committed:false`，並標明已接受的來源 ID 與行號。如果全部診斷列超過操作錯誤 details 的 4 KiB 上限，只保留 error 等級的列。

每次失敗的 reload、來源寫入，以及節點或 provider 寫入，都會在 `error.details.committed` 中回報結果（`false`、`true` 或 `null`）。一般 reload 的 details 不帶 `written`，只有寫入類操作才帶。SIGHUP 本身不會建立 API 操作。

只改註解也會更新來源 hash 與設定修訂，但有效設定沒變時不會新增執行時 generation。有效群組成員變化會改變修訂，健康測量變化不會。來源 hash、設定修訂與執行時 generation 是三種不同的並行 token，不能互相替代。

設定 `secret` 或密碼登入保護 listener 時，所有 session 共用一個管理員操作 principal，登出不會刪除保留的操作。操作也用於探測、訂閱重新整理與群組更新。探測與訂閱重新整理不要求來源管理 capability。

原生暫停與恢復仍不可用，回傳 `404 capability_not_supported`。

### 設定資料庫（`--store db`）

`honk-core --store db` 把受管理的 `.dae` 來源以修訂形式存進狀態資料庫 `<data_dir>/state/honk.db`。`data_dir` 取自 `--data-dir`（預設 `/var/lib/honk`），必須與 `global.data_dir` 一致，不會退回工作目錄。`state` 目錄權限 0700，檔案 0600；兩者都屬於常駐程式使用者，且不能是符號連結。

啟動時，或執行 `honk-core admin reset` 時，如果這兩者屬於常駐程式使用者、只是多了群組或其他使用者的讀取與執行權限，honk 會移除這些權限並記錄一條 warning。其他情況一律拒絕，群組或其他使用者可以寫入時也一樣。`config export` 與其他離線讀取遇到 0700 與 0600 以外的權限時一律拒絕，也不改權限。

資料庫使用 WAL 模式，同目錄下的 `honk.db-wal` 與 `honk.db-shm` 權限與主檔案相同。檔案系統不支援 WAL 時，例如不支援共用記憶體，honk 退回回滾日誌 `honk.db-journal` 並記錄一條 warning。設定中只有 `.dae` 來源會進資料庫。

訂閱內容在兩種模式下都儲存在資料庫中。hosts、ECH 與 geodata 仍然在磁碟上，依 `data_dir` 解析。匯入來源樹所在的目錄不授權任何依賴。

資料庫為空時，啟動過程會匯入 `-c`。這要求啟用 `native_api.enabled` 與 `config_write`，並設定憑證。匯入會刪掉 `native_api` 與 `clash_api` 中所有的 `secret:`，確認去掉憑證的來源樹在重新套上憑證後解析出同樣的設定，然後以 principal `startup` 記錄修訂 1。如果憑證值刪掉後還有殘留，例如留在註解或檔名中，匯入就被拒絕。

已經有修訂時，啟動過程載入目前修訂，不讀 `-c`。如果啟動期間另一個實例移動了 `head`，啟動會終止。只有不持實例鎖的 mock 模式實例會造成這種情況。

資料庫模式不提供 Clash API：不管是匯入的來源樹還是目前修訂，只要
`experimental.clash_api.external_controller` 非空，啟動就會被拒絕。資料庫損壞、
`application_id` 不符，或 schema 版本更高時，也拒絕啟動，honk 不會給資料庫改名或
重建。啟動與 API 重新匯入都會恢復剝離掉的憑證，對齊解析器臨時產生的群組與訂閱 ID
以及解析時間戳記，再嚴格比較設定值。節點派生身分、endpoint、群組定義與訂閱抓取設定仍
然必須一致。

監聽密鑰與修訂分開儲存，通過認證的 HTTP 封存匯出可還原密鑰。寫入不能改 listener secret、`native_api` 設定（geodata 下載 URL 和出口除外）或 `global.data_dir`，否則回傳 403。寫入後來源會含有已儲存的憑證值時，也會被拒絕。

一般來源讀取與 CLI 的 `--without-secrets` 匯出都會遮蔽這兩個已儲存的值。資料庫模式下來源省略 `absolute_path` 欄位，來源路徑只是標籤，不對應任何檔案。`If-Match` 比較的是資料庫中儲存的來源位元組。

寫入先啟用，再記錄。只有啟用提交之後，包括 degraded 與 reconciliation 失敗的提交，才寫入修訂列並移動 `head`。啟用被拒絕時不增加記錄，並回報 `written:false`。

記錄失敗時，操作以錯誤碼 `store_unavailable` 失敗，`details` 為 `{committed:true,written:false,active_generation_id}`。引擎在確認啟用之前就停了，操作錯誤碼是 `activation_unconfirmed`，`details` 為 `{committed:null}`。這兩種情況下，`store.recorded` 都會變成 false，capabilities 回報設定不可寫，匯出檔名不帶修訂，寫入回傳 `503 temporarily_unavailable` 與 `details.stage:"store"`。

啟用 `head` 所在的修訂會重新啟用它，不新增記錄，並解除這個狀態。重啟也會解除；重啟後載入 `head`。最多保留 50 個修訂，依儲存的 JSON 計算共 16 MiB，從最舊的開始清理，目前修訂不刪。

JSON 轉義會讓修訂比原始檔本身更大。單一修訂的 JSON 超過 16 MiB 時拒絕寫入。

新的已接受來源已經發布、但耐久記錄還沒完成時，`store.recorded` 為 false，匯出檔名是 `honk.dae`；`revision` 與 `parent` 仍然描述耐久的 head。如果讀到的舊已接受來源本身沒變，仍可回報為已記錄。協調器要等阻塞的 SQLite promotion 結束，才完成操作、處理下一項修改或確認關閉。

`GET /config` 回傳 `x-honk.store {kind,revision,parent,recorded}`，其中 `kind` 為 `file` 或 `db`。能力回應提供 `config.x-honk.store`，並在 `resources.x-honk` 下列出以下欄位。

| 資源 | 欄位 |
| --- | --- |
| `config_export` | `available` |
| `config_import` | `available, replace_required` |
| `config_revisions` | `available, can_activate, max_revisions` |
| `config_revision` | `available, can_rename` |
| `config_section_edit` | `available` |
| `node_share_link` | `available` |
| `node_link_preview` | `available`, `max_bytes`, `max_lines` |
| `dns_upstreams` | `available` |
| `provider_edit` | `available` |
| `runtime_usage` | `available, retention_days` |
| `runtime_mode` | `available, writable` |
| `dns_stats` | `available` |

已放行的探索回應在 `links.x-honk` 列出這些連結。以下路徑皆相對於 `/api/v1/x-honk`。

- `GET /config/export?kind=portable`（預設）合併已接受的來源，移除監聽密鑰宣告並遮蔽受保護的副本。省略密鑰宣告時，檔案以 `# listener secrets omitted` 開頭。`kind=archive` 在檔案模式保留來源宣告，在 DB 模式還原已儲存且生效的監聽密鑰。封存檔含有生效或曾被覆寫的監聽密鑰時，需要有效的 Bearer 憑證或密碼工作階段，匿名 loopback 會收到 `403 permission_denied`。兩種格式都回傳 `text/plain; charset=utf-8`、依實際回應位元組計算的強 ETag 及 `Cache-Control: no-store`。`Content-Disposition` 附件名稱在 DB 修訂已記錄時是 `honk-r<n>.dae`，其餘情況為 `honk.dae`。
- `POST /config/import` 用於資料庫模式，要求可寫。它接受嚴格 JSON `{"replace":bool}`，必須帶 `Idempotency-Key`。它會重新讀取 `-c` 來源樹，透過 reload 操作記錄成 origin 為 `import` 的新修訂。因為啟動過程總會記錄修訂 1，這裡必須提交 `replace:true`，其他請求回傳 `409 state_conflict`。憑證副本在刪除後還有殘留時回傳 `422 unsupported_value`。來源樹必須保持入口路徑、listener secret、`native_api` 設定（geodata 下載 URL 和出口除外）與 `data_dir` 不變，否則回傳 403。
- `GET /config/revisions` 用於資料庫模式，回傳 `{active, max_revisions, revisions:[{revision, parent, restored_from, name, created_at, principal, origin, content_sha256, bytes, sources:[{path, sha256}]}]}`，由新到舊排列，不含內容。`active` 與各列來自同一個資料庫快照。`parent` 是上一個生效的修訂，`restored_from` 是還原時選用的歷史修訂。清理時先預扣 `active`，再於每層 `max_revisions` 與 16 MiB 儲存 JSON 預算內優先保留已命名修訂，最後保留未命名修訂。各自的目標被清除後，對應欄位會變為 `null`；舊紀錄與一般寫入沒有還原來源。
- `GET /config/revisions/{number}` 在該修訂的中繼資料中增加 `files:[{path,parent,sha256,content}]`。檔案的 `parent` 是父檔案從 0 開始的索引，主檔案為 `null`。回應會遮蔽監聽密鑰。`PATCH` 接受 `{"name":"備份"}` 或 `{"name":null}`。名稱長 1–128 個字元，不含控制字元。成功後回傳更新的中繼資料，修訂編號與 head 維持原值。
- `POST /config/revisions/{n}/activate` 僅在資料庫模式且可寫時可用。它接受空內容或 `{}`，`Idempotency-Key` 可選。它會驗證並啟用修訂 `n`，再記錄成 origin 為 `activate` 的新修訂。在嵌入式 recovery 中，啟用只會把 `head` 指向修訂 `n`，不會記錄新修訂。`store.recorded` 為 true 時，啟用目前修訂不會產生變更。未知的 `n` 回傳 `404 resource_not_found`。
  嵌入式 Recovery 會拒絕空值、重複或非文字的 `Idempotency-Key`（400）。組態驗證未通過會回傳 `422 unsupported_value`；`error.details.diagnostics[].code` 可能是 `unsupported-embedded-tun-setting`，寫入設定來源時亦同。儲存或執行階段故障回傳 503，仍處於 Recovery，作用中的修訂不變。
  選用的 `If-Match` 使用加雙引號的作用中資料庫修訂編號（如 `"12"`），不是設定 UUID 或來源雜湊值。清單與多個欄位行合併判斷，弱標籤不符；`*` 僅符合已存在的作用中修訂。格式錯誤回傳 400，條件不符回傳 `412 stale_revision`。已受理的請求以相同 key 和內容重試時，即使作用中的修訂已變更，仍回傳原本的 202。
- `PATCH /providers/{provider_id}` 編輯主檔案的 HTTP(S) 訂閱。請至少提交 `name`、`user_agent`、`route`、`update_interval`（秒）或 `cache` 中的一項。`user_agent:null` 還原設定的預設值；`route:null` 移除下載路由覆寫，恢復繼承 `assets.route`。抓取身分變更時可能更換 provider ID，並清空節點或從快取還原。請以 `200 {provider,nodes_cleared}` 回應中的 `provider.id` 與 `nodes_cleared` 為準。重新命名會保留其他來源中 `subtag(...)` 參照的原文。
- `GET /dns/stats` 回傳 `{counter_since,observed_at,counters}`。這 27 個十進位字串統計目前原生 API 執行個體建立以來整個行程的 DNS 事件，不依賴 DNS 日誌，重新載入設定不會歸零。
- `GET /runtime/usage` 讀取狀態資料庫保留 90 天的 UTC 每小時流量。`granularity` 為 `hour` 或 `day`（預設）。選填 `days`（`1`–`90`，僅接受純 ASCII 數字，無效或超界回傳 `400 invalid_request`）限定查詢視窗，回應中的 `retention_days` 維持 `90`。按日查詢時，依每小時區間起點在 `tz_offset_minutes`（−840 至 840，預設 0）下的日期，加總整個區間。每筆含 `bucket_start`、`date`（依小時查詢時為 `null`），以及十進位字串 `upload_bytes`、`download_bytes`。回應含 `observed_at`、`granularity`、`tz_offset_minutes`、`retention_days` 與 `buckets`；桶按時間升冪排列，並包含待寫入的樣本；沒有已儲存或待寫入的用量時，`buckets` 為 `[]`。用量儲存服務無法使用時回傳 `404 capability_not_supported`。未啟動 `NativeServer` 的嵌入端需定時呼叫 `sample_usage_now()`，關閉時等候 `flush_usage()` 完成。
  `connections` 以十進位字串表示使用者態出站連線的登錄次數，包含零位元組連線。計數依取樣時刻歸入 UTC 小時區間，而非依連線的確切起始時間。升級到 v5 前的舊區間以 `0` 相容，不代表當時確實沒有連線。
- `GET /nodes/{node_id}/share-link` 為可無損表示的單跳代理節點回傳 `{link}`。內建節點、鏈式節點或明文 Trojan 等無法無損還原的設定回傳 `422 unsupported_value`。顯示名稱會遮蔽監聽密鑰。若連結仍含受保護的監聽密鑰，回傳 `403 permission_denied`。
- `POST /api/v1/x-honk/nodes/preview` 接受 `{text}`（整個 JSON 最多 64 KiB，最多 1,024 個實體行）。空行不產生結果。`importable` 包含原行號、安全名稱、協定及警告代碼；`skipped` 包含行號、錯誤代碼與選填的 `field`。相容性警告仍計入可匯入行數。每行最多保留 8 個警告，每次最多 128 個；有省略時 `warnings_truncated` 為真。不安全的名稱改用「協定-行號」。預覽不連網、不寫入設定，唯讀、Standby 及 Recovery 模式也可使用。
  `skipped[].code` 的終態碼為 `config-parse`、`unknown-protocol`、`invalid-config-value`、`removed-vless-mode`、`unsupported-vless-parameter`、`duplicate-vless-parameter`、`unsupported-wireguard-peers`。`legacy-*` 警告屬於可匯入的資料列。
  `skipped[].field` 僅回傳靜態設定欄位路徑，例如 `nodes.tls`、`nodes.multiplex.padding` 或 `config.protocol`，不回傳提交的鍵名或值。連結明確寫連接埠 `0` 時回傳 `nodes.port`。整條連結的語法錯誤與含索引的路徑均省略此欄位。
- `GET` 與 `PUT /runtime/mode` 讀寫目前模式與目標。[模式與資料面生命週期](#連線關閉模式與資料面生命週期)

檔案模式下，import 與修訂路由回傳 `404 capability_not_supported`。

要恢復檔案模式：

1. 執行 `honk-core config export --out /etc/honk/config.dae`。
2. 去掉 `--store db` 後重啟。

之後再用資料庫模式啟動時，從 `head` 繼續。對檔案的改動只能透過 `replace:true` 的匯入進資料庫。

恢復損壞的資料庫：

1. 執行 `honk-core config export --out exported.dae`。匯出只檢查應用 ID 與模式版本，因此仍可能讀取損壞的檔案。
2. 停止 honk。
3. 執行 `mv <data_dir>/state <data_dir>/state.bad`，移走整個目錄，確保 `honk.db-wal` 與主檔案一起移動。
4. 以 `--store db -c exported.dae` 啟動。

### 出口 IP

`POST /api/v1/x-honk/exit-ip` 只接受 JSON，不接受查詢參數：`{"target":{"type":"node","node_id":"…"},"ip_version":"auto"}`。查詢群組時請改用 `{"type":"group","group_id":"…"}`。內外層皆拒絕未知欄位。獲准的 Live 探索回應與 `capabilities.resources["x-honk"].exit_ip` 會列出此端點，Recovery 不提供。

`ipv4`、`ipv6` 只查指定的位址族。預設 `auto` 先查 IPv4；只有在 IPv4 因 `timeout` 和 `cancelled` 以外的原因失敗，且共用的 8 秒期限尚有剩餘時間時，才嘗試 IPv6。`both` 在同一期限內查詢兩族。HTTP 200 回傳 `observed_at`、`target`、`ip_version`、`ipv4` 與 `ipv6`。未查詢的位址族為 null；每個已查詢列包含 `ip`、該族實際末跳的 `resolved_node_id`、固定的 `target` URL、可為 null 的靜態 `error` 及實際首跳的 `socket_error`。允許部分成功；冷啟動選擇不明確或負載平衡未固定時，不推測出口。回應不包含原始本文或錯誤文字。

這項明確請求會向 Cloudflare 的 `https://1.1.1.1/cdn-cgi/trace` 或 `https://[2606:4700:4700::1111]/cdn-cgi/trace` 揭露出口 IP。用戶端驗證憑證的 IP SAN、不跟隨重新導向，回應本文上限為 4096 位元組。查詢不推進選擇或寫入健康資料；各跳使用暫時工作階段，WireGuard 共用控制平面的通道登錄表，查詢不會關閉正式通道。Standby 不會自動查詢。未知 ID 回傳 404；4 個名額已滿、正在排空或引擎無法使用時回傳 503。每分鐘最多 30 次，超過時回傳 429 與 `Retry-After`。

### 有界探測

`POST /probes` 要求 JSON，例如 `{"target":{"type":"node","node_id":"<id>"},"kind":"http","transport":["tcp"],"ip_version":"ipv4","warmth":"cold"}`。

`target`、`kind`、`transport`、`ip_version` 與 `warmth` 都必填。`members` 可以省略，但不能為 `null`；成員 ID 清單不能含空 ID 或重複 ID，節點目標不能帶 `members`。以下是同時使用兩種傳輸的 DNS 探測：

```json
{"target":{"type":"group","group_id":"<id>"},"kind":"dns","transport":["tcp","udp"],"ip_version":"ipv4","warmth":"cold","members":"direct"}
```

| 欄位 | 取值 |
| --- | --- |
| 節點目標 | `{"type":"node","node_id":"<id>"}`；不接受 `members` |
| 批次節點 | `{"type":"nodes","node_ids":["<uuid>","<uuid>"]}`；至少一個已設定的節點 ID，不得重複或附帶 `members` |
| `attempt_timeout_ms` | 選填整數，範圍 500–15000，預設 5000。超出範圍時回傳 `422 unsupported_value`。 |
| 群組目標 | `{"type":"group","group_id":"<id>"}` |
| 群組 `members` | `"direct"`（預設）、`"leaves"` 或非空直接成員 ID 清單 |
| `kind` | `tcp_connect`、`http` 為資料探測，僅使用 TCP；`dns` 為 DNS 探測，可使用 TCP、UDP 或兩者。 |
| `transport` | `["tcp"]`、`["udp"]` 或 `["tcp","udp"]`；只有 `dns` 接受 UDP |
| `ip_version` | `ipv4`、`ipv6`、`any` |
| `warmth` | `cold`、`warm` |

honk 不接受呼叫方指定的 URL。探測用途由 `kind` 決定，不用在請求中提交：`tcp_connect` 與 `http` 是資料探測，只用 TCP；`dns` 是 DNS 探測，可以用 TCP、UDP 或兩者。

群組可以用直接成員、葉節點或明確的成員 ID。honk 先固定目前設定、成員與註冊的 generation，再去重執行測量，並保留成員到葉節點的 association。TCP 連線探測測的是節點實際設定的連接埠，不接受呼叫方指定任意連接埠。

HTTP 使用設定中的檢查 URL，不跟隨重新導向。DNS 執行真實的 UDP 交換或帶長度幀的 TCP 交換。探測目標只來自已接受的設定；honk 不對目標或節點伺服器施加位址、連接埠策略。

探測目標和節點伺服器名稱使用接納探測時的 DNS 設定。若這份設定無法回答（例如使用 `asis` 路由），探測使用同一份設定的 bootstrap DNS，不會改用重載後的解析器。IPv4-mapped IPv6 會正規化成 IPv4；選中的 IP 保持固定，HTTP Host 與 TLS SNI 保留設定中的名稱。探測、geodata 和共用下載都使用設定中的目標，不設位址或連接埠白名單，私網、loopback 位址和非預設連接埠也無需額外放行。

代理入口指定了 ECH 查詢名稱，但接納時的 DNS 設定缺少 `ech_upstream` 時，HTTP、DNS 探測與出口 IP 檢查回報 `local_refusal`，不解析實體入口或分流下載端，也不寫入健康樣本。同批其他候選與裸 `tcp_connect` 探測不受影響。

能夠寫入設定或控制訂閱內容的人，決定這些目標是什麼。provider 內容屬於可信的設定。

對 `direct`、`block` 節點做 `tcp_connect`、以[鏈式節點](./nodes.md#鏈式節點)為目標做 `tcp_connect`，或對不支援 UDP 的節點做 UDP 探測，會在這項測量開始之前回傳 `422 unsupported_value`。對群組做 `tcp_connect` 探測時，其他成員照常測量；鏈式節點成員結果列的 `state` 為 `unavailable`，`error` 為 `no_node_address`，因為鏈式節點沒有自己的伺服器位址。

探測結果列包含 `socket_error`，通常為 `null`。若錯誤為 `probe_failed`、`timeout` 或 `connection_refused`，此欄位可能包含 `dialed_ip`（實際第一跳的正規 IP 位址）和 `os_error`（`permission_denied`、`network_unreachable` 或 `host_unreachable`）。訂閱與地理資料下載失敗時，錯誤詳細資料也可包含相同物件。使用環境代理伺服器時記錄的是代理伺服器的 IP；此診斷不含 URL 主機名稱、連接埠或原始系統錯誤訊息。

原生介面的鏈式 HTTP 探測（`cold` 和 `warm`）及採用長度訊框的 TCP DNS 探測，每次測量都會建立由清理守衛管理的私有鏈執行環境和各實體跳的私有執行環境。它們共用當代與行程的撥號額度，以及 VLESS 載體額度。探測不借用業務工作階段，也不會將工作階段放入業務連線池。準備時會用任務擷取的 DNS 世代分別固定探測目標 IP 和實體入口伺服器 IP。後續跳的伺服器網域名稱仍由前一跳解析。

上傳或分流下載伺服器的 hosts 別名會依[別名目標的節點網域規則](./dns.md#節點伺服器網域)解析。即使檢查 URL 使用相同網域，仍依探測目的地的 DNS 原則解析，兩者不共用別名結果。如果目的地沒有所要求 IP 位址族的位址，探測不會查詢上傳或下載伺服器的網域。

HTTP `cold` 從撥號開始計時，包含適用的目標 TLS 交握，以及一次依設定送出的 HTTP 請求和回應驗證。`warm` 在同一條連線上先送出並驗證 HEAD，再對隨後依設定送出的請求計時。符合退回條件的傳輸失敗可以回報已驗證的 HEAD 樣本。回應無效或收到不完整的 HTTP/1 回應標頭時，測量失敗。探測完成、取消或逾期後，操作均會等候私有執行環境清理完畢。

| 探測預算 | 上限 |
| --- | --- |
| 每項群組探測任務的成員關聯數 | 64 |
| 每項任務的結果行 | 256 |
| 每項任務的並行測量 | 最多 32，受目前世代的撥號上限和檔案描述元預算限制 |
| 使用中任務 | 4 |
| 排隊任務 | 16 |
| 每個目標的任務 | 1 |
| 準備、排隊與測量 | 依波次縮放的 30–90 秒任務期限（`clamp(ceil(attempts / 32) × attempt_timeout_ms, 30s, 90s)`，`job_timeout_ms: 90000` 上限） |
| 每個驗證主體與全域的每分鐘探測請求數 | 常駐程式 30 次，行程內嵌入式主程式 180 次 |

批次探測依請求順序回傳結果，任務結束前會占用每個節點的探測名額。其他批次或單一節點任務只要有重疊就回傳 429。結果上限為 256 列，依節點數 × 傳輸種類數 × 位址族數計算（`any` 算兩種）。例如同時使用兩種傳輸和兩個位址族的 DNS 探測最多接受 64 個節點。空清單、重複或格式錯誤的 ID 回傳 400，未知的 ID 回傳 404。直接展開超出上限時回傳 413 並附帶 `error.details: {"max_members": 64, "max_results": 256}`；若是子群組展開超限，`error.details` 會提供 `group_id`、遮罩後的 `group_name` 和 `max_results`（256）。

每個葉節點、傳輸和位址族的組合從開始嘗試時個別計算 `attempt_timeout_ms`，包括等候撥號許可與 HTTP 或 DNS 往返。所有嘗試共用該任務依波次縮放的期限（30–90 秒，依 `ceil(attempts / 32) × attempt_timeout_ms` 縮放，上限為 `job_timeout_ms: 90000`）。因 `attempt_timeout_ms` 或任務期限而中斷的列，`state` 為 `unknown`，`error` 為 `deadline`，不降低節點健康度。大型批次可能在所有列開始前就到期；這些列保留 `error: "not_started"`。在嘗試的期限之前回報的逾時會傳回 `timeout`。通訊端連線遭拒時回報 `connection_refused`。兩者與 `probe_failed` 一樣屬於已完成的失敗。代理伺服器回覆的拒絕仍回報 `probe_failed`。

已完成的測量會更新各節點的健康狀態與穩定度。群組探測保留各成員的群組觀測；使用全域目標時，也會為實際測量的葉節點記錄一次。群組明確指定 `check_url` 時，即使與全域 URL 相同，HTTP 樣本也只用於該群組。過期票據不能寫回樣本。

最終傳輸 owner 的清理即使超期，也要等到結束，因此一個操作的總耗時可能超過任務期限（最長 90 秒）。限流回傳 `429 rate_limited`；容量不足或 owner 不可用回傳 503，兩者都帶正數的 `Retry-After`。

即使已經有四個使用中任務，也會立刻回傳 202 與一個 `queued` 操作。

202 只表示常駐程式接手了任務。在測量開始前就結束的任務，會以 `probe_cancelled`、`probe_deadline`、`unsupported_value` 或 `engine_unavailable` 失敗。`unsupported_value` 表示本地解析被拒絕，或者節點無法把 UDP 轉發到探測連接埠。斷開 HTTP 連線不會取消任務。

重複使用可選的 `Idempotency-Key` 時，會重放仍然保留的探測 admission 結果。

結果會保留真實的 measurement、位址族、warmth 與時間，以及健康狀態更新有沒有被目前時期接受。過時的 generation、取消或超期不會偽造成 unhealthy，TCP-connect 也不會冒充 HTTP 排名樣本。最終清理失敗時，操作以 `probe_cleanup_failed` 失敗，`result` 保持 null，已完成的測量放在 `error.details` 中。

探測操作成功時的 `result`：

```json
{"target":{"type":"group","group_id":"group-id"},"selection_changed":{"tcp":false,"udp":false},"selection_before":{"tcp":"member-id","udp":null},"selection_after":{"tcp":"member-id","udp":null},"results":[{"member_id":"member-id","resolved_leaf_node_id":"node-id","kind":"dns","purpose":"dns","transport":"udp","ip_version":"ipv4","warmth":"cold","state":"healthy","latency_ms":12.5,"health_updated":true,"error":null,"observed_at":"2026-11-13T00:00:00Z"}]}
```

`latency_ms`、`resolved_leaf_node_id` 與 `error` 可為 `null`。`health_updated` 表示該樣本是否計入健康狀態。

直接成員中的子群組，會透過它選中的一個葉節點來探測。選這個葉節點可能展開後代；除了沒有子群組、也沒設定 `final` 的 Selector，規劃圖超過 256 項就拒絕。目標群組仍然受 64 個成員與 256 列結果限制，更大的群組可以用 `members` 清單分批，每批最多 64 個 ID。`members: "leaves"` 在整組圖超過 256 項時也會被拒絕。

### DNS 查詢、快取與結果歷史

`POST /dns/query` 要求嚴格的 JSON 請求內容，`Content-Type` 必須是 `application/json`；其他媒體型別回傳 415。

嵌入式 `TunnelConfig.disable_ipv6` 只影響通道用戶端，不影響這個診斷端點。因此，這裡的 AAAA 回應可能與通道內的回應不同。

請求內容上限 4096 位元組，超出回傳 `413 request_too_large`。

| 欄位 | 位置 | 要求或預設值 |
| --- | --- | --- |
| `domain` | 請求內容 | 必填 |
| `type` | 請求內容 | 可選非空陣列，最多八個不同記錄型別；預設 `["A"]`。超過上限回傳 `413 request_too_large`。 |
| `cache_mode` | 請求內容 | `normal` 為預設值，或 `bypass` |
| `upstream` | 請求內容 | 已設定的上游名稱，包括未被規則引用的上游 |
| `resolver` | 請求內容 | 設定中的具名解析器，不區分 ASCII 大小寫。與 `upstream` 同時提供回傳 400；未知目標回傳 422，暫停回傳 503。 |
| `detail` | 查詢字串 | `summary` 為預設值，或 `full` |

支援 A、AAAA、NS、CNAME、SOA、PTR、MX、TXT、SRV、SVCB、HTTPS 和 CAA。

型別可以寫成大寫名稱、十進位數字，或 `TYPE` 加數字，所以 `"A"`、`"1"` 與 `"TYPE1"` 等價。型別名稱區分大小寫。型別無效或重複時回傳 400；合法但不在上面十二種之內的型別回傳 422。快取與日誌的 `type` 過濾接受任意合法型別。

所有型別固定同一個 DNS generation，共用十秒 deadline。唯一認證主體與全域各限每分鐘 30 次。

指定 upstream 會替換請求階段的路由選擇，但不改變 hosts 與 strategy 的優先順序，也不改變回應側策略，包括重新查詢。命中本地 hosts 記錄時，仍然回報預設路由，而且沒有 upstream。

`bypass` 不執行以下操作：

- 讀取或寫入正快取、負快取及過期快取。
- 加入會寫入快取的 singleflight。
- 替換快取項目或啟動重新整理。

沒有提供 `cache_mode` 時，保留正常的生產語意。完整詳情會展示經過驗證的答案記錄；各型別的逾時、拒絕或錯誤仍依實際結果回報。

`detail=full` 回應如下；摘要省略 `answers`：

```json
{"domain":"example.com.","cache_mode":"normal","query_time":"2026-11-13T00:00:00Z","results":[{"type":"A","question":{"name":"example.com.","type":"A","class":"IN"},"elapsed_ms":12,"cached":false,"cache_entry_id":null,"resolver":"dns1","upstream":"dns1","route":{"source":"default","rule":null},"status":"NOERROR","answers":[{"name":"example.com.","type":"A","class":"IN","ttl":60,"data":"192.0.2.1"}]}]}
```

`route.source` 為 `default`、`dns.routing` 或 `forced`，`route.rule` 可空。快取結果的 `upstream` 為 `null`。`status` 為回應碼；某個型別失敗時為 `TIMEOUT`、`REFUSED` 或 `ERROR`。

DNS 查詢、快取回應與 DNS 日誌分頁都會遮蔽用於顯示的 listener secret 值，但不改變不透明 ID 或游標繫結。

字面值 `.` 表示 DNS 根，可以用在實際查詢、精確快取清單與依名稱刪除中。一般輸入名稱不區分大小寫，末尾的點可以省略；展示名稱會保留正規化後的末尾點。合法的根域 wire 問題也走一般嚴格 DNS 路徑；非 UTF-8 標籤仍不在這份消費者契約範圍內。

名稱去掉可選的末尾點之後是 1–253 位元組，由 1–63 位元組的標籤組成，標籤只含 ASCII 字母、數字、`-` 或 `_`。即時查詢、快取的 `name` 與路由追蹤的 `domain` 都使用這條規則。

快取 GET 只觀察執行時精確 key 上的正、負記錄（`persistent:false`），不會提升 LRU 優先順序，也不計入命中統計。它支援 `name` 精確名稱、`domain` 子字串、可重複的 `type`、`include_expired=false|true`、`detail`、`limit`（1–1000，預設 100）與 `cursor`。最多保留 8 份繫結過濾器與實例的不可變快照，30 秒，合計 8 MiB；底層記錄被淘汰之後，快照佔用的空間仍計入預算。

`name` 匹配一個精確名稱；`domain` 匹配大小寫不敏感的子字串。分頁結果是 `{observed_at,coverage,entries,total,next_cursor,usage}`，`total` 是匹配的項目數。項目為 `{entry_id,domain,type,class,status,resolver,winning_view,expires_at,stale_until}`，`stale_until` 可空；`detail=full` 時另含 `answers`。 項目保存正規解析器名稱。`winning_view` 是勝出分支的 `prefer` 與 `project`，不含請求端的覆寫；重新載入後讀取同一快照的下一頁也不重算。

超出這份預算時回傳 `503 snapshot_unavailable`。游標無法識別時回傳 `410 snapshot_expired`；可識別但過濾器或 `limit` 不同的游標回傳 `400 invalid_request`。`entry_id` 標示精確的 incarnation，用舊 ID 刪不掉替代它的記錄。

依 name 刪除可以跨精確 key 的各種變體，並用 type 限定範圍。刪除與 flush 與入庫發布序列化，會等已啟用的持久化確認失效；確認之後，舊的 foreground 或 refresh 不能把已刪的快取復活。flush 不清空 DNS 路由投影。

DNS 查詢、快取與日誌的完整 JSON 回應上限都是 262144 位元組。快取與日誌分頁如果下一筆會超出上限，就提前結束並回傳 `next_cursor`，因此 `limit` 只是上限，不保證筆數。單筆記錄本身就超限時，會獨佔一頁完整回傳，不受這個上限約束。

原始封包最長 65535 位元組，展開後大小有界；拒絕它會讓其後的記錄都讀不出來。查詢回應超限或無法保留快照時回傳 503 與 `Retry-After`，不會裁剪 RRset 去冒充完整答案。

`DELETE /dns/cache/{entry_id}` 不接受請求內容或查詢參數，回傳 `{deleted}`。`DELETE /dns/cache?name=...&type=A` 不接受請求內容，回傳 `{matched,deleted}`，省略 `type` 時選擇該名稱的全部型別。`POST /dns/cache/flush` 接受空請求內容或 JSON `{}`，回傳 `{matched,deleted}`。

全部清除（`All`）還會在 O(1) 時間內使現役上游池的 bootstrap 位址與進行中的解析失效，即使答案表為空也生效。這些位址不計入刪除筆數。按名稱或條目 ID 刪除不會清除它們。

名稱、型別與過期篩選在快照的位元組 admission 與複製之前就完成；沒選中的快取記錄不佔本次快照預算。負回應優先順序與過期篩選使用同一個觀測時刻。

每頁還帶 `usage {entries, entry_capacity}`，描述快照那一刻的整個執行時快取，不受過濾器影響。`entry_capacity` 是設定的快取容量（`dns.cache.size`，或舊版 `dns.max_cache_size`）限制到 1–100,000 之後的值。兩個值都是十進位字串，在所有分片同時加鎖時讀取。

同一快照的後續頁會重複同樣的值。淘汰依分片處理，也受快取回應位元組數限制，因此某個分片可能已經在淘汰，而合計值看起來還有餘量。`usage.entries` 還會計入 `total` 不包含的過期記錄與非精確 key 記錄。

`record_dns_log` 預設為 `true`，獨立 DNS 日誌需求有效時允許記錄，最多保留 512 筆、8 MiB。明確設成 `record_dns_log: "on"` 之後，即使沒有用戶端也會持續記錄。設定中寫 `false` 就禁止記錄，改了要重啟。

記錄實際停止時會釋放歷史，已有的游標隨之失效。記錄發生在用戶端請求實際完成時：記的是一般 DNS 查詢結果，以及來源已知的用戶端解析結果，包括已知的用戶端 socket、入口，還有能解析出結果的拒絕或錯誤。原生與 Clash 的診斷呼叫、以及背景重新整理產生的重複記錄都排除在外。

只存在記憶體中。完整的原始封包與中繼資料一起計入預算，淘汰時依整筆舊記錄計算。`GET /dns/log` 依最新優先，支援大小寫不敏感的 `name` 子字串、`type`、不帶連接埠的 `src`、`limit`（1–500，預設 100），以及與過濾器繫結的 `cursor`。

`name` 匹配大小寫不敏感的子字串；`src` 是不帶連接埠的 IP 位址。分頁結果是 `{observed_at,total,next_cursor,records}`，`total` 是全部保留記錄數，不是匹配數。記錄含 `id`、`observed_at`、可空的用戶端 `src`（位址加連接埠）、`question`、`status`、`cached`、可空的 `upstream`、`route`、`elapsed_ms` 與 `answers`，結構與 DNS 查詢結果相同。

淘汰或縮容會讓受影響的游標失效；無法識別的游標回傳 `410 snapshot_expired`。可識別但過濾器或 `limit` 不同的游標回傳 `400 invalid_request`。停止記錄不影響正常的 DNS 服務。

### 路由模擬與規則位置

已放行的匿名 loopback 請求與 Bearer 認證請求，在讀取規則與路由模擬上的權限相同。`POST /routing/trace` 接受 `{"input":{"network":"tcp","domain":"example.com","dst_port":443},"resolve":"none"}`。`input` 要求 TCP 或 UDP、非零目標連接埠，以及至少一個 `domain` 或 `dst_ip`。

其他輸入欄位都可選：`dst_ip`、`src_ip`、`src_port`（1–65535）、`pname`、`dscp`（0–63）與 `mark`（32 位元，接受但不參與求值）。未知欄位回傳 400。`resolve` 預設為 `none`，回傳固定 `instance_id` 與 `generation_id` 的 `simulation` 結果。`live` 要求帶 `domain` 且不能帶 `dst_ip`，違反這個結構回傳 400。

結構合法但暫時不支援的 `live` 請求回傳 422。`Content-Type`、JSON 與 schema、`input` 與 `resolve` 的驗證先於限流 admission；被驗證拒絕的請求不佔路由模擬的限流名額。

模擬固定目前已編譯的路由器、設定與 generation：不查 DNS，不探測，不推進群組選擇，也不建立連線。缺少的輸入保留 `indeterminate/missing_inputs`，不能當作歷史 flow 證據，也不表示實際流量會這樣轉發。上限是 1 個位址、5 秒；唯一認證主體與全域各限每分鐘 30 次。步驟上限透過 `routing_trace.max_rule_steps` 公布，取 4096 與目前策略開銷中較大的那個（開銷是 1，再加上每條規則的 1 與它的條件數），所以任何已載入的策略都能完成模擬。

`GET /rules` 回傳目前完整字典，含 fallback，從不截斷。`max_rules` 取 4096 與目前字典列數中較大的那個；`dns_rules.max_rules` 同樣不小於較長的那個 DNS 清單。fallback 項目的 `expression` 是它的來源語句，例如 `fallback: proxy`。

`GET /rules` 回傳 `{generation_id,rules,fallback}`。規則含 `rule_id`、`index`、`expression`、`outbound`、`must`、可空的 `source` 與 `kind`；`fallback` 為 `{outbound,source}`。

`rules[]` 的每一列（含最後的 `kind:"fallback"` 列）都有 UInt64 十進位字串 `upload_bytes` 與 `download_bytes`，歸屬於目前 generation 實際執行的使用者態規則。新的 generation 會重新計數。頂層 `fallback` 只含出站與來源。

追蹤結果為 `{mode,instance_id,generation_id,observed_at,evaluations,dns}`。每個求值含可空的 `dst_ip`、`decision`、可空的 `outbound`、`missing_inputs` 與 `rules`。規則求值為 `{rule_id,expression,result,missing_inputs,conditions}`，條件為 `{id,expression,result,missing_inputs}`；`result` 為 `matched`、`not_matched`、`indeterminate` 或 `skipped`。

沒有保留來源文字時，用 `fallback: <outbound>`。路由模擬的求值結果也用 `fallback: <outbound>`。兩者在 deadline 內無法固定路由器時，回傳 `503 snapshot_unavailable`，帶 `Retry-After`。

規則 ID 與使用者態擷取證據共用同一個 generation 範圍內的身分。有已接受的解析器來源位置時，給出不透明的 `source_id`、從 1 開始的 `line` 與依位元組計的 `column`。`file` 與該來源相對入口目錄的 `path` 一致；否則 `source` 為 null。

規則、群組、DNS 上游與訂閱提供者的 `source` 可為空，否則包含 `source_id`、`content_sha256` 與完整陳述式的 `span`。行號與 UTF-8 位元組欄位從 1 開始，範圍不含終點。訂閱的 `ua_span` 指向本機宣告的 UA 值；繼承或未設定時為 `null`。舊訂閱包裝區塊只標示宣告標頭。隱含回退的 `source` 為 `null`；`fallback_anchor`（DNS 為 `request_fallback_anchor`、`response_fallback_anchor`）指出對應區塊 `section_span` 和右大括號前的零寬插入點 `insert_at`。沒有區塊時錨點為 `null`。僅對雜湊相符的來源位元組使用這些座標。

歷史 flow 不會從目前字典重建；核心 final 的來源仍然可能是 unknown。編輯時請用來源 ID 與對應的內容權限，不要從顯示標籤推導檔案系統路徑。

對已接受 `.dae` 設定中的規則，包括含憑證來源的規則，`/rules` 與 `/routing/trace` 的規則 `expression` 保留編寫時的條件值，包括 geosite/geoip 名稱、否定與帶引號引數，同時去掉註解與出站子句。追蹤的逐條件表示式依實際編譯後的順序，以 dae 寫法顯示設定值，不加引號：一個 `domain(...)` 中的一般網域名稱候選與 geosite 會合成一個聯集條件，否定作用於整個聯集。目標 IP 與 geoip 候選同樣共用一個條件。

listener secret 值仍然被遮蔽。一般條件文字不需要寫入權限就能讀到。沒有已接受來源中繼資料的規則，顯示編譯後的條件值，來源保持 null。

編譯後的展示反映的是正規化之後的謂詞，不等於原始寫法，也不展開 geodata。追蹤的展示中繼資料與決策固定在同一已接受 generation 上。磁碟上的編輯只有在 reload 被接受之後，才會更新這兩種回應。

reload 被拒絕時保留舊的表示式。歷史 flow 保留各自 generation 擷取到的有界編譯後值，包括在程式裡建構路由器時的值。

### DNS 路由規則

`GET /dns/rules` 回傳 `{generation_id, request, response, request_fallback_anchor, response_fallback_anchor, routing, node_host, resolvers}`。舊 `request` 和 `response` 清單保留 fallback。`routing`、`node_host` 顯示扁平宣告；`resolvers` 中每項有 `resolver` 名稱和獨立 `response` 清單。管線表的列含 `index`、`kind`、`expression`、`target` 與可空的 `source`；解析器定位到語句時，`source` 除行列陳述式 `span` 外還包含 UTF-8 位元組半開區間 `byte_span` 與續行 `segments`。這些是設定宣告，不代表述詞已經執行。

舊 `request` 和 `response` 清單依求值順序排列，結尾各恰好有一個 `kind: "fallback"` 項目。舊清單項目含 `rule_id`、從 0 開始的 `index`、`expression`、`action`、`upstream`、`source` 與 `kind`。請求 action 為 `upstream`、`asis`、`reject`；回應 action 為 `accept`、`reject`、`requery`。

當 action 為 `upstream` 或 `requery` 時，`upstream` 是引擎實際使用的小寫名稱；其他 action 下為 `null`。`expression` 是編寫時的整條語句，含 action，去掉行尾註解，例如 `qname(suffix: example.com) -> AliDNS` 或 `fallback: googledns`。

管線表保留宣告順序，只在宣告提供 fallback 時包含 `kind: "fallback"` 列。已接受的來源中繼資料定位到該列時，`expression` 取自設定原文；否則由解析後的條件組成，fallback 列渲染為 `fallback: <target>`，其中 `target` 是序列化後的 JSON 字串。

在舊清單中，設定沒寫的 fallback 仍會列出引擎預設動作：請求側是 `upstream` `default`，回應側是 `accept`。它的 `expression` 是 `fallback: <action>`，`source` 為 `null`。解析器以 warning 等級忽略的規則不會列出。

`rule_id` 的格式是 `{instance}:{generation}:dns_request:rule:{index}` 或 `{instance}:{generation}:dns_request:fallback`，回應清單把 `dns_request` 換成 `dns_response`。它在請求與回應兩個舊清單間唯一，並隨 generation 變化，因此定位一條規則要同時用 `generation_id` 與 `rule_id`。

`source` 與 `/rules` 結構相同：

| 欄位 | 說明 |
| --- | --- |
| `source_id` | 不透明的來源識別碼 |
| `file` | 與該來源相對入口目錄的 `path` 一致的顯示值 |
| `line` | 語句在該來源中的起始行號，從 1 開始 |
| `column` | 語句在該來源中的起始位元組欄，從 1 開始 |
| `span` | 整條語句在該來源中的 UTF-8 位元組半開區間 |
| `segments` | 語句各段的 UTF-8 位元組半開區間，至少一項 |

沒有已接受來源中繼資料的規則，`source` 為 `null`，`expression` 由解析後的條件產生。舊清單完整回傳，包含 fallback；管線表回傳所有宣告的規則與已宣告的 fallback。`resources.dns_rules.max_rules` 至少是 4096，也不小於目前最長清單的筆數。

5 秒內無法固定目前設定時回傳 `503 snapshot_unavailable`，帶 `Retry-After`。磁碟上的編輯只有在 reload 被接受之後才會反映到回應中。

### Provider 觀測與重新整理

已放行的匿名 loopback 請求與 Bearer 認證請求會讀到同一份 provider 資料。provider 的 GET 不連網。訂閱項目把真實的 SubscriptionSupervisor 觀測與已接受節點的 `subscription_id` 關聯起來；可以用 `Node.provider_id` 去對應。

分頁為 `{providers,next_cursor}`。provider 含 `id`、`name`、`kind`（`inline` 或 `subscription`）、可空的 `url_redacted`、`updated_at` 與 `expires_at`、`node_count`、`status`（`ok`、`stale` 或 `error`）、`traffic`（`null`，或十進位字串組成的 `{upload_bytes,download_bytes,total_bytes}`）、`last_error`（`null` 或 `{code,message,details}`）與 `download`（下述路由物件或 `null`）。

訂閱列的 `format` 是上次接受的內容格式（`clash`、`sing_box`、`sip008`、`uri` 或 `records`），尚未識別時為 `null`。`user_agent` 是實際請求使用的 UA，顯示時遮蔽監聽密鑰。`inline` 的這兩個欄位皆為 `null`。

`update_interval` 是設定的訂閱更新間隔，單位為秒。`0` 表示不定期更新，`inline` 回傳 `null`。

訂閱物件帶的是設定中的名稱，`url_redacted` 回傳完整 URL；欄位名是為了相容用戶端才保留的。GET 與成功操作的結果使用同一種表示。

`traffic` 與 `expires_at` 來自 provider 的 `subscription-userinfo` 回應 header；沒有這個 header 時為 null。設定名稱如果和舊的 `provider-<id>` 標籤相同，那只是一般名稱，不當 ID 別名。從未載入、正在等待載入，或已停用又沒有快取時，狀態為 `stale`，節點數為零，時間與錯誤都是 null。

只有真的失敗、且沒有可用節點時，狀態才是 `error`；保留了舊節點或快取節點時是 `stale`。訂閱項目還帶 `download`，也就是由 `download_detour` 決定的抓取路由，結構與 geodata 路由相同：`route` 為 `routing`、`direct` 或 `group`，`group_id` 是該群組在 `GET /groups` 中的 ID，其他路由或群組已不存在時為 `null`。inline 項目的 `download` 為 `null`。沒有檔案 provider 這種型別。

抓取失敗時，`last_error.code` 為 `fetch_failed`。訂閱的下載路由暫時沒有可用節點時為 `route_unavailable`，見[訂閱參考](./subscription.md#抓取持久化與恢復)。已分類的 `fetch_failed` 錯誤會用 `details` 給出失敗階段 `stage`，例如 `connection_failed`、`download_timeout`、`tls_failed`、`parse_failed`，以及選中的節點 `node` 和選中該節點的群組 `group_id`。無效 URL 或未分類的重新導向錯誤回傳 `details: null`。允許 HTTP 訂閱。即使起始位址是 HTTP，只要上一步是 HTTPS，就會在連線至下一個 HTTP 位址前拒絕降級。訂閱與重新整理作業皆回傳 `fetch_failed`，`details.stage` 為 `redirect_downgrade`；作業詳情不含 URL 或通訊端錯誤。直連下載、選中節點之前就失敗，以及解析失敗到無法保留抓取歸屬時，`node` 為 null；沒有群組歸屬，或對應的群組已經不在目錄中時，`group_id` 為 null。設定驗證拒絕發布時，例如節點與靜態節點重複，`last_error.code` 為 `publication_rejected`，診斷程式碼寫在 `details.diagnostic_code` 中，例如 `duplicate-node-id`。

下載成功但無法從正文解析出可用節點時，重新整理作業失敗，`error.code` 為 `fetch_failed`，`error.details` 僅為 `{"stage":"parse_failed"}`。訂閱的 `last_error.details` 仍為 `{"stage":"parse_failed","node":null,"group_id":null}`。目前生效的節點與 `updated_at` 維持不變。`supervisor_stopped` 與 `provider_replaced` 都不會沿用上次抓取的 `parse_failed` 階段。

訂閱伺服器傳回不接受的 HTTP 狀態時，`last_error.details.http_status` 和重新整理操作的 `error.details.http_status` 都提供整數狀態碼（如 403、404、503）。404 的階段是 `http_not_found`，其他遭拒的狀態對應 `http_status_rejected`。其他失敗省略 `http_status`。兩處錯誤都不含 URL、憑證或回應正文。

`Provider.last_error.details.socket_error` 是選擇性的第一跳實體通訊端證據，僅存於記憶體中，重新啟動後不保留。

發布遭拒時，重新整理作業會回傳相同的 `details.diagnostic_code`。若擷取失敗且有第一跳實體通訊端的證據，作業錯誤的詳細資訊會包含 `stage` 與 `socket_error`，不含 `node`、`group_id`、URL 或原始錯誤。路由歸屬請見訂閱的 `last_error`。清單的 `limit` 預設為 100，範圍為 1–1000；快照上限為 8 份、30 秒、4 MiB，容量不足時回傳 `503 snapshot_unavailable` 並附上 `Retry-After`。游標無法辨識時回傳 `410 snapshot_expired`；可辨識但篩選條件或 `limit` 不同的游標回傳 `400 invalid_request`。

訂閱已啟用、且 supervisor 正在執行時，才能向 refresh endpoint 送出 POST。訂閱已停用，或沒有掛接 supervisor（`can_refresh: false`）時，回傳 `404 capability_not_supported`。同一個 provider 上不同的並行 refresh 回傳 409；保留的冪等重放先於衝突檢查。

重新整理在排隊、下載或等待發布時，`refreshing` 皆為 `true`。手動重新整理的 `refresh_operation_id` 是操作 ID，自動重新整理或閒置時為 `null`。`inline` 一律為閒置。只有相同訂閱修訂正在手動重新整理時，`409` 才包含 `details.operation_id`。既有游標仍讀取原快照。

`POST /providers/{id}/refresh` 要求空請求內容，可以帶 `Idempotency-Key`，回傳 202 操作回應。

重新整理成功的要求是真實的 revision-fenced 發布被接受；抓取成功或寫了快取都不算成功，HTTP 斷線也不會丟結果。虛擬的 inline provider 不能重新整理，也不能刪除。它關聯的是 `provider_id: inline` 的靜態、非內建節點；內建歸屬保持 null，訂閱 ID 仍是 UUID。

### 原生日誌與執行時設定

`record_logs` 預設為 `true`，獨立 `/logs` SSE 需求有效時允許擷取日誌，最多保留 512 筆、60 秒。日誌 capability 用 `max_buffered_records` 與 `retention_seconds` 宣告這兩個上限，並列出 `filters: [level, target]`。明確把執行時設定改成 `record_logs: "on"` 後，即使沒有用戶端也會持續擷取。設定中寫 `false` 就禁止擷取，改了要重啟。

記錄實際停止時會釋放日誌，續傳游標隨之失效。真實的 `ts`、`level`、`target` 會保留。只有審查過的靜態訊息，以及有界、型別明確的安全欄位可以輸出；其他 `message` 與 `fields` 明確標記為不輸出。honk 不靠正規表示式去猜所有秘密，也不轉發主控台或 Clash 的格式化輸出。

`GET /logs` 以 SSE 向已認證的呼叫方與已放行的匿名 loopback 呼叫方回傳 `stream.ready` 和日誌，可選最低 `level` 與 `target` 字首作為過濾。續傳使用 `Last-Event-ID`，游標繫結串流、實例與過濾器。續傳順序和 `/events` 一樣，是 ready、重放、即時：ready 保留請求中的游標，之後才由重放推進。

`GET /logs` 接受 `level` 與 `target`。`level` 是小寫的 `error`、`warn`、`info`、`debug` 或 `trace`，預設 `trace`；`target` 是 1–256 位元組的模組路徑字首。過濾只是從已擷取的記錄中挑選，不會提高擷取等級。每個 `log` 事件的資料是 `{ts,level,target,message,fields}`，`fields` 可空。不會輸出的訊息顯示為 `[message withheld: not audited for native disclosure]`。

`Outbound dial failed` 是 debug 紀錄，包含 `protocol`、`reason`；已知實體通訊端錯誤時也包含 `os_error`。所有執行緒的 TCP 與 UDP 共用 500 ms 冷卻期，不能以此計算失敗總數。訂閱重新整理警告回報 `code`，並在已知時附上 `stage` 與 `os_error`。Geo 警告回報 `reason` 或 `diagnostic_code`。TUN 擁有者因故障關閉與嵌入式通道狀態轉換（`phase`、`reason`）分別記錄。這些稽核紀錄的 JSON 均小於 512 位元組，不含對端位址、URL、訂閱名稱或原始錯誤。

`Routing reload stage failed` 的 `stage` 標明失敗階段（如 `build_router`、`compile_plan` 或 `publish_plan`）。`Packet endpoint worker failed` 用 `reason` 標明原因（如 `tcp_task_panic`）；`Embedded engine operation failed` 用 `stage` 標明階段（如 `runtime_shutdown`）。標籤只取固定列舉值，原生日誌不含規則原文、路徑或原始錯誤。已放行的事件若另帶未經稽核的欄位，原生日誌會省略這些欄位並標記 `native_withheld_fields: true`。

嵌入端可在開啟引擎前，將 `EmbedOptions.logging.extra_layer`（`EmbedLogging::extra_layer`）設為 `Some(Box::new(layer))`，例如接上平台日誌。此層依宿主日誌層級接收一般引擎事件，不沿用原生 SSE 的揭露規則。

每條串流最多 16 個用戶端，每個用戶端最多排隊 64 個事件，每 15 秒送一次心跳註解。名額全滿時，新連線收到帶 `Retry-After` 的 `503 temporarily_unavailable`。游標過期、屬於別的串流或實例、或過濾器不同時，在 HTTP 200 之前回傳 `409 event_cursor_expired`；佇列已滿或重放記錄遺失時直接斷流。

縮容會讓被淘汰記錄的游標失效。

與 Clash `/logs` 相同，擷取時排除 `boringtun`：其交握重試與工作階段到期日誌不含節點名稱，WireGuard 驅動程式會回報含節點名稱的事件。

`PATCH /runtime/settings` 使用 JSON 合併語意，只接受 capability 宣告列出的欄位：

完整合併請求範例：`{"log":{"level":"debug","buffered_records":128},"flows":{"retention_seconds":60}}`。

| 欄位 | 允許的值 | 設定值 |
| --- | --- | --- |
| `record_flows`、`record_logs`、`record_dns_log` | `"on"`、`"off"`、`"auto"` | `"auto"` |
| `log.level` | `trace`、`debug`、`info`、`warn`、`error` | 設定的 `global.log_level` |
| `log.buffered_records` | 64–512 | 512 |
| `dns_log.max_records` | 64–512 | 512 |
| `flows.max_flows` | 64–1024 | 1024 |
| `flows.retention_seconds` | 1–300 | 300 |
| `geodata` | 見 [Geodata 來源與自動更新](#geodata-來源與自動更新) | 單獨儲存，啟用時只替換設定檔中改動過的 URL 和出口 |
| `subscriptions.auto_update` | 布林值 | `true`；儲存在狀態資料庫中，不因重啟或啟用重設 |
| `auth.session_lifetime_seconds` | 3600–7776000（1 小時到 90 天） | 43200；儲存在狀態資料庫中，不因重啟或啟用重設 |

未知欄位、null、空物件與越界值都算結構或邊界錯誤，回傳 `400 invalid_request`。`geodata: null` 是例外，它表示清除已儲存的 geodata 設定。匿名請求包含 `geodata`、`subscriptions` 或 `auth` 時，會在解析這些設定之前回傳 `403 permission_denied`。以下欄位在未宣告支援時會回傳 `422 unsupported_value`，包括設定禁止了對應記錄器時的 `log.*`、`dns_log.*`、`flows.*`，沒有狀態資料庫與 geodata owner 時的 `geodata`，以及非密碼模式下的 `auth`。

有狀態資料庫時，`resources.runtime_settings.fields` 包含 `subscriptions.auto_update`。提交 `{"subscriptions":{"auto_update":false}}` 可暫停自動抓取，訂閱管理器仍會還原快取節點、接受手動重新整理，各訂閱的間隔會保留。有憑證但沒有狀態資料庫時，寫入會回傳 `404 capability_not_supported`。

密碼模式支援 `auth.session_lifetime_seconds`。提交 `{"auth":{"session_lifetime_seconds":2592000}}` 後，下次首次設定或登入簽發的 session 有效 30 天。重啟後設定保留，session 不保留。

GET 與成功的 PATCH 回傳內部一致的記錄器設定快照，含 `source: "config"|"runtime"`。持久化的 geodata、訂閱與 session 設定分開讀取，可能已反映並行更新。

整個合併結果通過驗證後，記錄器設定由同一個 owner 原子發布，`source` 為 `runtime`。只改 geodata 或訂閱設定時，頂層 `source` 保持不變。縮容會淘汰舊記錄，並讓受影響的游標失效。

capability 宣告的是取值範圍，不是目前值：`logs.min_buffered_records`、`dns_log.min_records` 與 `flows.min_flows` 都是 64；`flows` capability 宣告回傳 `max_flows` 與 `retention_seconds` 的上限，即 1024 與 300。修改 `log.level` 會同時替換主控台與日誌檔案的過濾器，包括由 `RUST_LOG` 或 `--debug` 設下的過濾器。Clash `/logs` 仍依各請求的等級過濾。

這些記錄器覆寫值不會寫進 `.dae` 或快取資料庫。每次明確的設定啟用被接受時，包括 no-op 或提交後 degraded 的啟用，都會恢復設定中的等級、啟動時的主控台與日誌檔案過濾器、初始留存上限，並把記錄模式重設成 `"auto"`。啟用被拒絕、provider 重新整理或網路重新整理時，執行時設定保留。

`resources.runtime_settings.log_level_if_match` 為真時，用戶端可以還原暫時的日誌層級，不會蓋掉較新的設定。每次成功寫入 `log.level`，即使層級相同，也會回傳新的 `log.level_version` UUID。變更其他欄位不影響版本，重新啟用設定後版本為 `null`。條件式更新請將 UUID 加上雙引號作為 `If-Match`，並在 PATCH 中包含 `log.level`，不可混用 `geodata`、`subscriptions` 或 `auth`。僅強標籤能比對成功；`*` 要求目前已有覆寫值。過期或弱標籤回傳 `412 stale_revision`，語法有誤或不適用的條件回傳 `400 invalid_request`。設定回應不傳送 `ETag`。

在頂層記錄欄位中，`"on"` 讓已放行的記錄器一直開著，`"off"` 強制關閉。初始的 `"auto"` 讓 flow、日誌、DNS 日誌各自依對應的獨立診斷需求決定。省略的欄位保持不變。

null 會被拒絕。設定中寫了 `false` 就禁止記錄；執行時請求開啟這個記錄器，會讓整次 PATCH 以 `422 unsupported_value` 被拒絕。哪些等級與留存控制可用，由設定權限決定，和記錄器是不是暫時停著無關。

GET 與成功的 PATCH 回應中有唯讀的 `recording`：`flows`、`logs`、`dns_log` 各含 `{allowed, mode, active}`，其中 `mode` 為 `"auto"`、`"on"` 或 `"off"`。`events.active` 表示事件擷取是否開啟；`grace_remaining_seconds` 表示通用連線的寬限期還剩幾秒，不是任何獨立 flow、日誌或 DNS 日誌診斷需求的倒數計時。還有通用串流連線時，這個欄位為零。

讀取設定不會延長任何期限。

### 主檔案項目與 geodata 管理

`POST /api/v1/nodes` 接受 `{name,link}`（連結長 1–8192 個字元）或 `{name,hops}`（依入口到出口排列的 2–4 個節點名稱）。更長的宣告要透過編輯設定來源寫入，例如接近 16 KiB header 上限的 XHTTP `extra`。引擎拒絕的連結回傳 `422 unsupported_value`，`error.message` 是解析器給出的靜態原因，例如 `XHTTP xPaddingBytes must stay within 1-8192`，`details.fields` 為 `["name","link"]`。

回應不會回顯提交的名稱、連結或選項值，也不會寫入任何內容。`POST /api/v1/providers` 用同樣方式回報被拒絕的訂閱項目。其他拒絕仍然使用通用訊息。

`resources.nodes.can_manage` 與 `resources.providers.can_manage` 要求來源協調器正在執行，且設定寫入已啟用。已接受的主檔案可以含 listener secret，寫入前依[條目編輯的檢查](#設定來源驗證與操作)處理。建立節點提交 `{"name":"edge","link":"socks5://192.0.2.2:1080"}`。建立 provider 提交 `{"name":"feed","kind":"subscription","url":"https://example.net/sub"}`。

`resources.providers.create_options` 列出省略 provider 欄位時實際生效的預設值：

| 欄位 | 限制 | 內建預設值 |
| --- | --- | --- |
| `update_interval` | 秒，最多一年；`0` 表示僅依請求重新整理 | `86400` |
| `user_agent` | 1–256 個可列印 ASCII 字元 | `honk/<version>` |
| `route` | `direct`、`routing` 或已設定的策略群組名稱（1–64 個字元，不含控制字元）；預設繼承 `assets.route` | `routing` |
| `cache` | 僅在 `global.store_subscribe` 開啟訂閱儲存時可用 | `true` |

如果 `assets.subscription` 設定了對應的預設值，`create_options` 回傳那個值，而不是內建的 fallback 值。

`resources.providers` 也會宣告 `create_unfetched: true`，表示先建立、暫不抓取。明確指定的選項寫在 `tag: 'url' { ... }` 區塊內；編輯 `route` 時會移除舊的 `download_detour`。路由無效時回傳 `400 invalid_request`，並標明 `details.field: "route"`。

未宣告的選項回傳 `422 unsupported_value`，例如沒有 store 時的 `cache`。嚴格 JSON 與 64 KiB 內容限制不變。這裡沿用引擎解析器、完整離線 admission、相對於 FD 的耐久寫入與實際 reload。

只有啟用與訂閱協調都完成之後，才以 `201` 回傳目前的 Node 或 Provider 與 `Location`。HTTP 斷線不會取消已經入佇列的工作。使用 `--store db` 時，這些操作記錄新修訂，不重寫主檔案。

節點名稱 1–64 字元，連結最多 8192 字元。provider 名稱是 1–64 個字元，不含控制字元；`[A-Za-z0-9_.-]` 以外的名稱加引號寫入，設定無法加引號的名稱回傳 `422 unsupported_value`。HTTP(S) URL 最多 4096 字元。違反結構定義中的長度、匹配模式、列舉或邊界要求時，回傳 `400 invalid_request`。

重名回傳 409。結構合法但不支援的連結、身分、provider URL scheme 或選項回傳 422。新 provider 即使有舊的快取內容，也從零節點、`stale`、沒有更新時間的狀態開始。

同一個來源定義上的延遲抓取狀態，會在無關編輯與 reload 中保留，直到明確 refresh。修改這份 specification 或重啟之後，恢復一般的訂閱啟動行為。API 不會建立相同抓取設定的別名。

刪除時如果歸屬有歧義，直接拒絕，不會轉移 ID 或節點。

DELETE 不接受請求內容與查詢參數：帶了任意一個就回傳 `400 invalid_request`；內容超限回傳 `413 request_too_large`。兩種都不帶 `Retry-After`。未知 ID 回傳 `{"deleted":0}`，不寫入。成功刪除則在啟用之後回傳 `{"deleted":1}`。

主檔案的 inline 或鏈式節點可以刪除。內建節點、訂閱派生節點、非主檔案項目，以及不支援或有歧義的歸屬，都回傳 `404 capability_not_supported`。靜態 include 仍然在 inline 檢視中可見。固定的用戶端契約沒有逐節點的 `writable` 欄位，所以介面上的刪除按鈕仍可能被拒絕。

節點被群組的 `final`、`exit` 或鏈式節點參照時，刪除會回傳 `409 state_conflict`。`details.groups` 列出群組 ID，有鏈式參照時 `details.chains` 列出鏈 ID。其他仍被引用的項目要先改掉引用，否則寫入前的驗證會失敗。主檔案讀取之後又在磁碟上被改動時，回傳 `409 state_conflict`。

`DELETE /api/v1/groups/{groupId}` 對請求內容、查詢參數與未知 ID 的處理與節點相同。它需要 `resources.groups.can_delete`，該欄位的條件與 `resources.nodes.can_manage` 一致；宣告可以位於任何來源，刪除時改寫宣告它的那個來源。沒有任何來源宣告該群組時回傳 `403 permission_denied`，`details.reason` 為 `not_source_owned`。宣告它的來源可以含 listener secret，刪除時 secret 保持不變。同名群組宣告了多次時回傳 `409 state_conflict`，`details.reason` 為 `declared_more_than_once`，`details.sources` 列出宣告它的來源路徑，因為只刪一處宣告會讓另一處生效。路由規則、路由 fallback、DNS 上游、其他群組（`group('<name>')`、`final` 或 `default`）、下載路由（`assets.route`、`assets.geodata.route`、`assets.ui.route`，或 `/api/v1/runtime/settings` 中儲存的 geodata 路由 `geodata.download`）或訂閱的 `route` 仍引用該群組時，回傳 `409 state_conflict`，不刪除任何內容。`details.routing_fallback` 一律提供；其餘清單只在非空時出現：`details.routing_rules` 列出從 1 開始的規則序號，`details.dns_upstreams` 列出上游名稱，其中的 listener secret 值會被遮蔽，`details.groups` 列出群組 ID，`details.download_routes` 列出設定路徑，`details.providers` 列出 provider ID。未設定的 `assets.geodata.route`、`assets.ui.route` 或訂閱 `route` 繼承 `assets.route`，會與它一起列出。

既有節點與訂閱 URL 透過來源 PUT 編輯。可用 `PATCH /api/v1/x-honk/providers/{provider_id}` 修改主檔案訂閱的其他支援欄位。

這些同步動作和來源 PUT、群組 PATCH、SIGHUP 共用協調器，會檢查已接受修訂、磁碟位元組與依賴，但攔不住任意的外部編輯器。失敗時的 `details` 含 `stage`、`written`、`durability_confirmed` 與 `committed`；這類同步寫入始終帶 `stage`，`durability_confirmed` 只在 `written` 為 true 時出現。無法確認時為 null，不偽造成 false。

生命週期與執行失敗回傳帶 `Retry-After` 的 503；POST 重名衝突回傳 409；寫入期間磁碟上的來源被改動時回傳 `409 state_conflict`，這類請求沒有前置條件。DELETE 的其他驗證失敗仍然對映成 503。已經耐久寫入、但啟用被拒絕時，回報 `written:true` 與 `committed:false`。

`--store db` 在啟用之前不寫入，被拒絕時回報 `written:false`。提交後 degraded 時回報 `committed:true`，並帶上 `active_generation_id`；無法確認時為 null，不承諾復原。來源 PUT 仍然使用獨立的磁碟 hash If-Match，舊編輯器在管理修改之後會收到衝突。

已放行的匿名 loopback 請求與 Bearer 認證請求會讀到同一份 geodata。geodata 的 GET 依既有的 router-before-config 鎖序讀取流量與 DNS 的保留中繼資料，不掃描磁碟，也不連網。這裡的 hash 與大小屬於已載入的位元組，不是之後在磁碟上做的外部編輯。

`GET /geodata` 回傳 `{observed_at,updating,assets}`。geodata 更新操作進行中時 `updating` 為 `true`。請依操作 ID 查詢最終結果。資產為 `{kind,sha256,size_bytes,modified_at,source_redacted}`：`kind` 為 `geosite` 或 `geoip`，`size_bytes` 是十進位字串，`modified_at` 與 `source_redacted` 可空。存在已初始化的 geodata owner 時，每個資產還含 `fetched_url_redacted`、`verified` 與 `download_route`，回應也含下文的更新狀態欄位。

沒有記錄或前後不一致的修改時間為 null。`source_redacted` 保留了欄位名，在 GET 與成功操作的結果中回傳第一個下載 URL：去掉 userinfo、查詢與片段，可能含憑證的路徑段替換成 `[redacted]`，再遮蔽 listener secret。沒有 URL 的資產，或無法安全顯示的 URL，為 null。

沒有用到的資產不會列出。已載入快照互相衝突時回報不可用，不會隨便挑一個。

更新需要 `config_write`、來源寫入權限，且每個已載入資產都要有下載 URL：來自設定檔的 `assets.geodata.geosite`/`assets.geodata.geoip`，或在來源可設定時來自已儲存或內建的 URL，見下節。URL 不作為請求參數。只接受最終直達的 HTTP(S) URL，拒絕 userinfo、片段與 redirect。傳輸正文與解壓後的正文分別受大小限制。

HTTPS 會驗證憑證。直連請求只用設定中那個數字位址的 `global.bootstrap_resolver` 解析網域名稱，不會退回系統 DNS。`routing` 依路由規則匹配時，先用這個解析器查網域名稱；沒設定或查詢失敗時，再查 `/etc/hosts` 與系統網域名稱伺服器。

請求使用下一節說的下載路由，預設是 `routing`。一次更新最多兩個資產，各 256 MiB。每個 URL 對應的檔案必須在請求送出後 30 秒內送出回應 header；內容每次停頓不得超過 30 秒，整個下載最長 10 分鐘。

檔案下載完成後，校驗檔案請求另有 10 秒 deadline，涵蓋路由決策、網域名稱解析、隧道與 TLS 在內的整個請求。校驗、磁碟操作與必須完成的等待，都不構成硬性的總時限保證。

要等全部下載完成、解析並編譯出完整候選之後，才會替換任何檔案。新檔案缺少目前設定用到的分類時，更新以 `asset_validation_failed` 失敗，已載入的檔案保持不變。已載入檔案位於 `global.data_dir` 或 `$DAE_LOCATION_ASSET` 時，就地替換。

已載入檔案來自優先順序更低的位置時，例如套件安裝的 `/usr/share/honk`，honk 不會覆寫它，而是改在 `global.data_dir/<file>` 新建檔案；如果這期間該路徑已經出現了檔案，就拒絕替換。此後查詢時會優先使用新檔案。檔案透過不跟隨符號連結的父目錄 FD 與檔案 FD 開啟；別名、位元組、來源或依賴衝突，以及不安全的路徑，都拒絕。

父目錄分量只在安全開啟之後才做身分正規化。各檔案獨立原子替換，並確認耐久，這不是跨多個檔案的原子交易。第一個 rename 之後失敗時，會保留逐資產的 written 與 durability 資訊，不會自動撤回。

實際 reload 在 no-op 與重建兩條路徑上都使用不可變的、已驗證的 geo 快照，之後磁碟上的改動替換不了啟用的位元組。成功結果來自實際發布的 GeoData。被拒絕或降級時仍然失敗，並回報提交資訊。

重試之前，先修掉磁碟上的衝突。快取訂閱仍然參與 admission 的依賴檢查，但它的指紋
標籤指向資料庫列，不是檔案路徑。geodata 更新會在 rename 之前做最後一次重新擷取，
檢查內容有沒有變；只有真實的檔案依賴才會取得 inode guard。

`POST /geodata/update` 不帶內容。同 key 的冪等重放先於互斥檢查；不同的在途請求回傳 409；操作容量滿回傳 503。`202` 只證明常駐程式接手了任務；檔案或路由仍可能尚未改變。

下載內容和已載入檔案相同的資產不會寫入。所有資產都相同時，更新直接成功：不啟用，不產生 generation 事件，也不改 `runtime.last_reload`。更新一旦進入啟用階段，之後就會寫 `runtime.last_reload`。

啟用之前失敗時，這個欄位不變。

### Geodata 來源與自動更新

有狀態資料庫、且 geodata owner 已初始化時，`resources.geodata.configurable_sources` 為 true，`runtime_settings.fields` 中會列出 `geodata`。capability 還會回報 `max_urls: 4`、`interval_hours: {min: 6, max: 168, default: 24}` 與 `lifecycle: {file_values: activation, overrides_persist: true}`。在 cron 排程下，`interval_hours` 讀出來就是這個預設值。`lifecycle` 說明設定檔的值何時生效：啟動時全部讀取，之後的啟用只讀取改動過的 URL 和出口。API 覆寫在重啟後仍然保留。不管有沒有狀態資料庫，`checksum` 都是 `sha256sum`。啟用原生 API 時，honk 總會嘗試開啟 `<data_dir>/state/honk.db`。

資料庫模式、啟用了 `password_auth`、資料庫裡是外來的 application ID 或更新的 schema、或者資料庫被另一個 honk 實例佔用時，開啟失敗會中止啟動。其他開啟失敗時，honk 可能以無持久化的模式繼續執行。開啟成功時，設定會存在其中一張嚴格表 `geodata_settings` 中，重啟與啟用之後都保留。

如果這張表打不開，listener 仍會啟動，記錄一條 warning，不宣告 geodata capability。沒有狀態資料庫或 geodata owner 時，只用設定檔中的 URL，以下這些欄位都不會出現。

這種情況下，`GET /runtime/settings` 中會含 `geodata`：`source`、`geosite.urls`、`geoip.urls`、`auto_update`（`enabled`、`interval_hours`、`cron`）、`download`（`route`、`group_id`）與 `verify_checksum`。只有已儲存的設定生效。啟動時，honk 會把 `assets.geodata` 中設定的下載 URL、出口、`auto_update`、`cron` 或 `checksum` 寫進已儲存的設定，覆寫透過 API 改過的值。

如果設定檔沒有給某個資產設定 URL，之前由設定檔寫入的清單會被刪掉，改用內建 URL；透過 API 改過的清單則保留。更新排程與 `verify_checksum` 同理：設定檔不再設定時，之前由設定檔寫入的值會被刪掉，恢復預設值；API 改過的值保留。

reload 對每個下載 URL 和出口也按這個規則處理，但只處理設定檔中生效值有變化的那幾項。其他啟用不會動到已儲存的設定，所以透過 API 改過的值會保留到設定檔修改該項或下次啟動為止。更新排程與校驗開關由啟動階段持有，reload 如果改變它們，會因為需要重啟而被拒絕。

| `source` | 說明 |
| --- | --- |
| `config` | 已儲存的清單全部來自設定檔。 |
| `override` | 至少一個已儲存清單來自 API URL 修改。 |
| `default` | 沒有已儲存清單。使用內建 MetaCubeX `meta-rules-dat` 發行檔案，先嘗試 raw.githubusercontent.com，再嘗試 fastly.jsdelivr.net。 |

`download.route` 決定每個 geodata 請求的出口，校驗檔案請求也算。`routing` 是預設值，和使用者流量一樣遵循路由規則。`group` 始終走 `group_id` 指定的那個群組，這個 ID 就是 `GET /groups` 回傳的 ID。

`direct` 用 bootstrap 解析器解析主機，並以 bypass mark 直連。走規則或群組的請求，和外部 UI 下載共用路由決策與隧道。路由不可用時，這個 URL 會依連線錯誤失敗：

| `last_error.code` | 條件 |
| --- | --- |
| `group_unavailable` | 群組不存在或沒有可選成員 |
| `route_blocked` | 路由規則選擇 `block` |
| `connection_failed` | 隧道無法建立 |

之後 honk 會改試下一個 URL，不會退回直連。啟動後不久，如果路由或規則選中的群組還沒有可達節點，更新也依連線錯誤處理。經節點下載時，網域名稱由節點出口解析。

啟動時，以及 reload 改變了生效的出口時，`assets.geodata.route` 優先於 `assets.route`，生效的出口會寫進已儲存的設定，覆寫 API 改過的值。設定檔沒有設定出口時，保留透過 API 改過的出口；否則遵循路由規則，並刪掉之前由設定檔寫入的出口。

出口不影響 `source`。見 [Assets 參考](./assets.md)。

`PATCH /runtime/settings` 會合併並儲存 `geodata`，不觸發下載。`urls` 清單含 1–4 個互不相同的 HTTP(S) URL，每個最長 4096 位元組，不含 userinfo 或片段，依 fallback 順序整體替換原清單。修改一個資產時只存這個資產的清單，`source` 不管原來是什麼都會變成 `override`，另一個資產仍然取設定檔或內建 URL。

`auto_update` 單獨儲存。帶 `interval_hours`（6–168）就切換成間隔排程，帶 `cron` 就切換成 cron 排程；同一個請求裡兩個都帶回傳 400，只帶 `enabled` 時保留目前排程。cron 排程讀出來是 `interval_hours: 24`，`cron` 為表示式；間隔排程的 `cron` 是 null。`assets.geodata.auto_update` 與 `cron` 會在啟動時寫進這裡，見 [Assets 參考](./assets.md)。`download` 也單獨儲存。`group` 路由必須帶 `group_id`，其他路由不能帶。

以下 `PATCH /runtime/settings` 請求內容分別只替換 geosite URL 清單，以及啟用經群組下載的 cron 排程：

```json
{"geodata":{"geosite":{"urls":["https://example.net/geosite.dat"]}}}
```

```json
{"geodata":{"auto_update":{"enabled":true,"cron":"0 3 * * *"},"download":{"route":"group","group_id":"<id-from-GET-groups>"}}}
```

cron 語法與日曆解析不依賴時區。geodata owner 啟動與 PATCH 還會拒絕一種明確的 cron：在實際本地時區中沒有未來的觸發時間，即使 `enabled: false` 也拒絕。保留的排程要到啟用時才做這個檢查：不可用的排程仍然可以透過 PATCH 停用或修正，有效的檔案覆寫值也能在啟動時修正舊的已儲存排程。不可用的排程不會被換成預設值。

ID 不對應目前任何群組時回傳 `409 state_conflict`。已儲存的群組被後續啟用刪掉後，`group_id` 讀出來是 null，下載以 `group_unavailable` 失敗，直到改動路由為止。`verify_checksum` 單獨儲存，`assets.geodata.checksum` 在啟動時寫進它。

`"geodata": null` 刪除已儲存的設定。設定檔中的值會在下次啟動時重新寫入；reload 只寫入設定檔中改動過的 URL 或出口。頂層 `source` 不受影響。

`geodata` 和其他欄位在同一個請求中一起驗證，任何一部分驗證失敗，全部都不改。匿名
loopback 主體不能修改 `geodata`，會收到 `403 permission_denied`。所有已放行的呼
叫方都能讀到原始 URL，只有 listener secret 被遮蔽。如果 geodata 已經儲存，而關閉
過程讓記錄器設定無法生效，PATCH 回傳 `503 temporarily_unavailable`，並帶
`details.geodata_stored: true`；已儲存的 geodata 不會復原。

更新會依序嘗試資產的各個 URL；遇到連線錯誤、非 200 狀態、逾時或校驗失敗，就改試下一個。校驗檔案的 URL 是在原 URL 路徑末尾加上 `.sha256sum`，查詢部分保留。回傳 200 時，它的第一個欄位必須等於檔案的 SHA-256。

回傳 404 視為沒有發布校驗檔案，檔案依未校驗處理。其他狀態或失敗，都會讓這個 URL 失敗。某個資產的所有 URL 都失敗時，失敗詳情描述最後嘗試的那個 URL，給出 `stage` 與失敗的資產 `asset`（`geosite` 或 `geoip`）。

如果這個 URL 是因為伺服器回應而失敗，還會給出該回應的 `http_status`，也就是檔案回傳非 200，或校驗檔案回傳非 200 且非 404 的那個狀態。`asset: geoip, stage: checksum_unavailable, http_status: 403` 表示伺服器拒絕的是 `.sha256sum`，不是檔案本身。

`stage` 取以下值之一：

| Stage | 說明 |
| --- | --- |
| `invalid_source` | URL 無法解析，或缺少 host、連接埠。 |
| `download_timeout` | 30 秒內沒有回應標頭，回應內容連續 30 秒沒有進展，整個下載超過 10 分鐘，或校驗請求超過 10 秒期限。 |
| `connection_failed` | 連線或隧道無法建立。 |
| `tls_failed` | TLS 建立或憑證驗證失敗。 |
| `http_failed` | 連線建立後 HTTP 交換失敗，例如回應格式錯誤或讀取回應內容出錯。 |
| `http_not_found` | 檔案 URL 回傳 404。 |
| `http_status_rejected` | 檔案 URL 回傳 200 以外的狀態，或校驗 URL 回傳 200、404 以外的狀態；`http_status` 給出狀態碼。 |
| `content_encoding_rejected` | 伺服器回傳不支援或疊加的編碼。可不編碼或使用 `identity`、`gzip`、`x-gzip`、`br` 其中一種。 |
| `asset_too_large` | 回應內容超過 256 MiB，或校驗回應內容超過 1 KiB。 |
| `route_blocked` | 下載路由把請求交給 `block`。 |
| `group_unavailable` | 路由或其代理群組沒有可用的出站或節點。 |
| `checksum_unavailable` | 校驗請求回傳 404 以外的狀態，或出現其他失敗。 |
| `checksum_mismatch` | 發布的摘要與檔案的 SHA-256 不一致。 |
| `asset_validation_failed` | 下載的檔案無法滿足目前設定的 geodata 要求，例如缺少需要的分類。 |
| `candidate_validation_failed` | 換上新資產的候選設定未通過驗證。 |
| `staging_failed` | 已驗證的位元組無法暫存為替換檔案。 |
| `replacement_failed` | 替換在寫入前被拒絕或失敗；該資產在磁碟上的位元組未改變。 |
| `directory_sync_failed` | 位元組已寫入磁碟，但無法確認目錄項目已持久化。 |
| `written_asset_conflict` | 最終檢查前，已寫入的檔案發生變化。 |

設定檔、已儲存與內建的 geodata URL，包括校驗檔案請求，都不設位址或連接埠白名單。

`verify_checksum` 預設為 `true`。設成 `false` 後，手動與自動更新都不再請求 `.sha256sum`，下載的檔案一律依未校驗處理：`verified` 為 `false`，`sha256` 照常回報。這個設定用於那些缺少校驗檔案時會回傳非 404 狀態、或回傳非校驗內容頁面的鏡像站。

以 `checksum_unavailable` 或 `checksum_mismatch` 失敗時，日誌中的 warning 會指出這個設定。校驗不會被自動關掉。

geodata owner 存在時，`GET /geodata` 還會報告下面這些欄位：

| 範圍 | 欄位 | 說明 |
| --- | --- | --- |
| 每個資產 | `fetched_url_redacted` | 已載入檔案的下載 URL，顯示方式與 `source_redacted` 相同 |
| 每個資產 | `verified` | 下載是否經過校驗 |
| 每個資產 | `download_route.route` | 該次下載使用的路由設定 |
| 每個資產 | `download_route.group_id` | 請求經過的群組，包括規則選中的群組；否則為 null |
| 頂層 | `last_checked_at`、`last_updated_at`、`next_check_at`、`last_error` | 更新狀態與排程 |
| 頂層 | `required_codes` | 目前設定為每個已載入資產引用的分類，依順序排列 |

`last_error.code` 表示失敗階段，例如 `http_status_rejected`、`checksum_mismatch` 或 `asset_validation_failed`。

`last_checked_at`、`last_updated_at`、`last_error` 與連續失敗次數都存在狀態資料庫的嚴格表 `geodata_status` 中。每次啟動會依這些狀態重新計算 `next_check_at`，並重新抽一次隨機延遲；這個欄位本身不儲存。

每個資產的欄位只存在記憶體中。重啟後、下一次嘗試之前，這些欄位為 null，`verified` 為 false。

自動更新預設開啟，每天本地時間 03:00（`0 3 * * *`）。把 `auto_update.enabled` 設成 `false` 就關掉。cron 排程在上次記錄的檢查之後、表示式依系統本地時區給出的第一個時間執行；間隔排程則在上次檢查之後過了一個間隔時執行，這種排程可能由 API 設定，也可能是沿用 cron 排程出現之前存下的記錄。啟動後從上次記錄的檢查時間繼續計時。

不存在的本地時間會跳過；重複的時間只在第一次出現時觸發。如果之後的時區變化讓排程變得不可用，honk 在進入該狀態時發出一條 warning，不再安排未來的排程下載。失敗退避仍然單獨生效，因此 `next_check_at` 仍可能表示重試時間。`last_error` 繼續描述最後一次實際的更新嘗試。

符合以下任一條件時，第一次檢查在啟動後五分鐘再加隨機延遲執行：

- 上次檢查距今已超過等待時間，或此後已經錯過 cron 表示式給出的時間。
- 上次檢查時間晚於目前時間，也就是時鐘曾經超前。
- 沒有上次檢查記錄。

因此重啟不會立刻觸發下載；重啟間隔比更新排程還短的主機，也仍會更新。`POST /geodata/update` 可以立即更新。

自動更新使用同一個 `geodata_update` 操作。自動更新執行期間，手動更新回傳 `409 state_conflict`。

自動更新到期時如果已經有更新在執行，下次時間由那次更新的結果決定。每次排程檢查都加 0–60 分鐘的隨機延遲。連續失敗後先等 1 小時，之後每次失敗加倍，但不會晚於下一次排程檢查；失敗次數在重啟後保留。

成功後恢復正常排程。

### 內嵌 doona 來源

預設關閉的 `native-ui` 隱含啟用 `native-api`。建置時內嵌以下兩個版本：

| 版本 | 資產絕對目錄 |
| --- | --- |
| 標準版 doona | `HONK_DOONA_DIR` |
| doona lite | `${HONK_DOONA_DIR}-lite`，忽略 `HONK_DOONA_DIR` 的末尾斜槓 |

兩個目錄都必須含 `index.html`。只需設定 `HONK_DOONA_DIR` 這一個環境變數。

| `.github/ci/pins.env` 中的固定項 | 值 |
| --- | --- |
| doona 版本 | `0.1.0-rc.10` |
| 提交 | `d620618db166a72e99c071fe06d8bedcf2bca705` |
| 壓縮檔檢查碼 | `DOONA_SHA256`、`DOONA_LITE_SHA256` |

在倉庫根目錄執行 `export HONK_DOONA_DIR=$(ci/fetch-doona.sh)`。指令碼依序執行：

1. 從固定發行版本下載兩種壓縮檔。
2. 分別核對壓縮檔的檢查碼。
3. 將各壓縮檔解壓到臨時目錄，並刪除 `fonts/`。
4. 檢查 `LICENSE`、`NOTICE`、`THIRD-PARTY-NOTICES.txt` 及 `NOTICE` 引用的全部 `LICENSES/` 檔案。
5. 將標準版移入指定目錄、將 lite 移入其 `-lite` 同級目錄，然後只輸出標準版目錄。

未設定該變數時，`just lint` 與 `just test-ci` 自動執行指令碼。

完整發行產物包含內嵌 UI，精簡的 `-clash-api` 與 `-native-api` 產物不包含。二進位檔中內嵌兩個版本各自的授權條款（AGPL-3.0-only）與宣告；每個完整發行壓縮檔也會在 `doona/` 與 `doona-lite/` 目錄中附帶這些檔案。lite 版使用系統字型。

兩個版本共用的 AGPL-3.0-only 原始碼，是 doona 標籤 [`v0.1.0-rc.10`](https://github.com/Zakkaus/doona/tree/v0.1.0-rc.10)。發行流程會把 `doona-source-0.1.0-rc.10.tar.gz` 附加到正式標籤發行與滾動 Debug 發行上。這個包由 `ci/fetch-doona.sh --source` 產生：先確認標籤仍指向固定的提交，再執行 `git archive --format=tar --prefix=doona/ v0.1.0-rc.10 | gzip -n`，使用 GNU gzip。

再散布 `native-ui` 二進位檔時，要保留宣告，並依 AGPL-3.0 第 6 條允許的方式提供對應的原始碼。

重現時，把原始碼包解壓到獨立目錄，使用符合 `^22.13.0 || ^24.0.0 || >=26.0.0` 的 Node 與 `pnpm@11.15.1`。在解壓後的原始碼目錄中依序執行：

1. `pnpm install --frozen-lockfile`。
2. `pnpm build`。
3. `pnpm -C apps/lite build`。
4. `SOURCE_DATE_EPOCH=1793194168 pnpm package`。

這個時間戳記是固定上游提交的時間。原始碼包中沒有 Git 歷史。需要安裝 brotli，`PATH` 中必須是 GNU tar 與 GNU gzip；已驗證的是 tar 1.35 與 gzip 1.15。

換成別的 gzip 實作，即使壓縮的是同樣的 tar 位元組，也可能得到不同的包摘要。Cargo 建置只內嵌 `HONK_DOONA_DIR` 與它 `-lite` 同級目錄中的檔案，既不建置也不下載前端。這份原始碼的檢查器是 `tools/conformance.mjs`。

即時 walk 是唯讀的，會跳過控制、診斷與缺少已觀測 ID 的資源。基礎契約與管理契約要分別核對，瀏覽器操作另外驗收。模式檢查通過，不等於完整的 UI、核心或部署矩陣都通過了。

字型、UI 安裝與打包見 [doona 手冊](https://daeuniverse.org/doona/)。

### 連線關閉、模式與資料面生命週期

單項 DELETE 的 `204` 表示已經確認對應的 owner 完成關閉，而不只是刪掉了連線追蹤記錄：

| owner | 完成條件 |
| --- | --- |
| 精確 TCP UUID | 轉發任務結束 |
| 精確 UDP token/generation/source view | 完成退役、後端確認，以及已通過 admission 的傳送與回覆排空 |

共享 XUDP 只關閉目前檢視，不關閉其他檢視共用的 carrier，也不重放封包。

同一個 owner 還在連線追蹤記錄中時，並行或重複的關閉會共用同一個真實完成訊號，也就是 `Pending`，並繼承成功或 `Failed` 的結果。處於 `Closing` 或 `Failed` 狀態的 owner 不會被回報成 `Gone` 或 404。ID 不存在，或擷取的 owner 已被別的 incarnation 替換時，仍然回傳 `Gone` 或 404；不可關閉的非使用者態 owner 回傳 409；無法確認退役回傳 503。

批次關閉只選取一次 `type=tcp|udp|all`、`src` 和 `mac` 的交集。單獨指定 `mac` 即可；未指定 `type=tcp`、`type=udp`、`src` 或 `mac` 時必須帶 `all=true`。它不會覆蓋過濾條件，也不會放行格式錯誤的 MAC。不接受 `detail` 和 `limit`。符合條件的記錄超過 1000 筆（含不可關閉的記錄）時先回傳 413，一條連線都不關。

成功時回傳實際的 `closed/skipped`。關閉選定集合之後新出現的連線不受影響。批次關閉中只要有一項退役無法確認，就等所有選定的連線處理完，再回傳 503，`error.details` 帶上 `closed/skipped` 計數；這些連線不會復原。

DELETE 請求內容必須為空。重複 `Idempotency-Key` 仍檢查目前連線狀態，不重放舊結果。

`GET /api/v1/x-honk/runtime/mode` 回傳 `{mode,source,revision,writable,target}`。`source` 為 `config` 或 `runtime`。`target` 為 `null` 或 `{kind,id,name,available}`，顯示名稱會遮蔽監聽密鑰。`resources.x-honk.runtime_mode.available` 表示可以讀取，`writable` 表示引擎目前可接受寫入。

`PUT` 接受 `mode`（`rule`、`direct` 或 `global`）及選用的 `target`，例如 `{"mode":"global","target":{"kind":"group","id":"<group_id>"}}`。選擇節點時使用 `kind:"node"` 及節點 UUID。省略 `target` 或設為 `null` 時，Global 會沿用有效的固定目標。先前沒有固定目標時選第一個群組，沒有群組則選第一個節點。模式與目標透過一次後端寫入發布。寫入失敗時兩者及修訂編號都會保留。

| 狀態碼 | 說明 |
| --- | --- |
| 200 | GET 或 PUT 成功。HEAD 只回傳 GET 的標頭。 |
| 404 `capability_not_supported` | 尚未安裝模式控制器。 |
| 409 `state_conflict` | 引擎正在啟動、排空、關閉或已進入失敗階段，寫入發生衝突。 |
| 422 `unsupported_value` | 模式或目標無效，或 Global 沒有可用目標。 |
| 503 `temporarily_unavailable` | 命令通道已滿或關閉、flags 尚未初始化、資料面不健康，或後端寫入失敗。 |

啟用原生 API 時，模式與具型別的目標由同一個記憶體控制器管理，單獨編入 `native-api` 即可使用。編入 Clash 時兩種 API 共用此狀態。啟動時使用 `mode: "rule"`、`source: "config"` 與 `target: null`。明確啟用設定（含 no-op）會保留目前模式，依 ID 重新繫結 Global 目標。若目標 ID 已不存在，則清除目標、回復至 Rule、遞增版本並傳送 `runtime.updated`。

重新整理 provider 或網路時會保留目前模式。如果重新整理後 Global 目標消失，新流量依 fail-closed 處理，也就是拒絕轉發，不會退回一般路由，也不會改投同名的替代者。原生 API 未啟用時，保留原來的 Clash 快取行為。

明確的設定啟用時，設定提交與模式發布是兩個獨立的結果。路由與設定已經提交、但後端寫入模式失敗時，記錄器設定已經恢復成設定值，模式及其來源還保留著之前的值。控制面關閉 admission，回報 `committed-degraded`，操作失敗。

可透過 `GET /api/v1/x-honk/runtime/mode` 與設定操作結果核對實際狀態。`must` 與 `block` 一律為最終決策。

`GET /datapath` 與執行時中的資料面摘要都使用後端的程式、掛接、路由與 admission 觀測，不依設定的介面去猜。Mock 回報 `disabled` 與 `none`。真實觀測是 `partial`，沒有驗證過的事實保留未知值或 `null`，路由 generation 的身分獨立於執行時 generation。知道對映容量不等於知道佔用量。hook 已掛接也不說明 admission 已經開啟，也不宣告 `full_transparency`。

`GET /datapath` 回傳 `{observed_at,kind,state,visibility,ebpf,errors,x-honk}`。`kind` 不是 `ebpf` 時 `ebpf` 為 `null`；只有 `kind:"userspace"` 才有 `x-honk.routing`。`detail=full` 增加 `ebpf.attachments` 與 `ebpf.maps`，預設的 `summary` 省略二者。

`kind:"userspace"`（PacketUserspace）在資料面不健康或觀測出錯時回報 `degraded`；否則准入關閉為 `disabled`，准入開放且路由世代已驗證為 `active`，證據不足為 `unknown`。`GET /datapath` 另有 `x-honk.routing.{state,generation_id}`。

Linux 一般 TUN 執行時，`GET /api/v1/datapath` 的兩種檢視都包含 `x-honk.tun.queues`。每個佇列各占一列，包含 `queue_id`（從 0 到 `queues - 1`）、`udp_io_backend`（預設 `epoll`，明確設定 `HONK_UDP_IO_BACKEND=io_uring` 時可為 `io_uring`）、`epoll` 等待計數及 `direct_udp` 提交與重試計數（可為 null）。計數均為十進位字串。各執行緒在啟動及結束時取樣，執行期間每秒最多取樣一次，不設定閒置計時器。停止後移除 `x-honk.tun`；TUN 和裸 TUN 的 `x-honk.tun_write_pressure_drops` 仍是獨立的十進位計數。

只有嵌入式裸 TUN 的 `GET /api/v1/datapath` 會傳回 `x-honk.tcp_admission`（預設、`summary` 和 `full` 一致）。`pre_accept_capacity_drops` 統計因容量不足在 SYN-ACK 前無回應地捨棄的新 SYN；`post_accept_budget_aborts` 統計准入後因本機必要資源預留失敗而中止的連線。兩項皆為累計的 `UInt64` 十進位字串，不含位址或 UID，改用備援路徑成功時不計數。`EmbeddedEngine::tcp_admission()` 讀取同一組計數，同一控制面重新啟動通道時不會歸零。當 TUN 或嵌入式裸 TUN 處於作用中且 `kind:"userspace"` 時，`x-honk.tun_write_pressure_drops` 亦以 `UInt64` 十進位字串回報累計的 `ENOBUFS`/`ENOMEM` TUN 寫入捨棄。

| 欄位 | 取值 |
| --- | --- |
| `kind` | `ebpf`、`userspace`、`mock`、`unknown` |
| `state` | `active`、`degraded`、`detached`、`disabled`、`unknown` |
| `visibility` | `ebpf` 與 `userspace` 為 `partial`，其他為 `none` |
| `ebpf` | `backend: "real"`、`programs`、`hooks`、`routing`、`health`、可空的 `last_error`、`checked_at` |
| `ebpf.programs` | `loaded`、`not_loaded`、`error`、`unknown` |
| `ebpf.hooks` | `attached`、`detached`、`partially_attached`、`unknown` |
| `ebpf.routing` | `state`（`published`、`not_published`、`error`、`unknown`）、形如 `<instance>:datapath:<n>` 的可空 `generation_id`、為 `null` 的 `epoch` |
| `ebpf.health` | `healthy`、`degraded`、`unknown` |
| `ebpf.attachments[]` | `name`、`kind: "interface"`、`interface`、`direction`（`ingress` 或 `egress`）、`state`（`attached`、`detached`、`error`、`unknown`） |
| `ebpf.maps` | `state`（`partial`、`error`、`unknown`）與 `conn_state`：`null` 或 `{occupancy,capacity,occupancy_known}` |

`errors[]` 為 `{code,message}`，`code` 取 `program_observation_failed`、`hook_observation_incomplete`、`routing_observation_failed`、`admission_observation_failed`、`map_observation_failed` 或 `observation_limit_reached`。

`kind:"userspace"`（PacketUserspace）在資料面不健康或觀測出錯時回報 `degraded`；否則准入關閉為 `disabled`，准入開放且路由世代已驗證為 `active`，證據不足為 `unknown`。`GET /datapath` 另有 `x-honk.routing.{state,generation_id}`。

XDP 另以 `x-honk.xdp` 回傳 capture owner 最新觀測。摘要檢視省略 `queues` 與 `truncated`；`detail=full` 包含全部 XDP 欄位。Clash `GET /stats` 的 `xdp` 使用同一完整投影。尚未安裝 XDP owner（包括 TC/TUN）時為 null；生產者不依賴任一 HTTP feature。每個 XDP 投影至多 64 KiB；`truncated: true` 表示只容納了依准入裝置/佇列順序排列的前若干項，`queue_count` 仍為全部已准入佇列數。

`cross_worker_handoffs` 統計成功排入其他工作執行緒的封包，不保證送達。`handoffs[destination][kind]` 依目的執行緒（`0 <= destination < W`，不記錄來源）與種類（0：需繼續分類的入向封包；1：Endpoint）拆分。為相容舊格式，單執行緒仍回傳目的 1 的全零列。`packets`、`l3_bytes` 是成功入列的封包數與 L3 位元組；`refused`、`refused_l3_bytes` 是共享 cell 用盡或目的佇列未接納的封包數與 L3 位元組。均不含 L2、裝置中繼資料或本地處理的封包；統計的是交接次數，不是 TCP 應用位元組或去重封包數。只在同一次擷取內比較差值。`dispatch_dropped` 統計歸屬選擇因記憶體不足而失敗的封包；目的佇列已滿的情況計入 `handoffs`。

`handoff_edges[目的][種類]` 依實際目的執行緒將拒絕分為 `no_cell`、`mailbox_full` 與 `mailbox_closed`。`received` 只表示正常出列，不代表處理成功；`close_drained` 表示關閉時清空捨棄的封包。即時計數與各執行緒的取樣並不同步，請等生產者停止且佇列清空後再核對。

`worker_edges[worker]` 以十進位字串回傳累計值。取樣沿用就緒、服務回合內每秒至多一次與正常關閉前的時點，GET 不會觸發更新。

- `ingress` 依 IP 協定區分本機嘗試、跨執行緒嘗試與入列成功。分片在重組前分開統計。RX 與信箱的 `WouldBlock`、`OutOfMemory` 可與嘗試次數重疊。
- `tx.control` 與 `tx.bulk` 區分首次產出、生產者發布、缺少對端、連接埠壓力與範圍預留失敗。`idle` 表示已有預留但單一封包拉取沒有輸出。`burst_empty_or_short_cancelled` 統計退回的未用預留訊框數，不是批次數。
- `epoll` 統計中止睡眠與依最早期限分類的實際等待，不含非阻塞探測。`driver_due` 表示已到期。同時傳回多個就緒描述元時，優先計為 eventfd 喚醒。
- `direct_udp` 彙總本機反應器，沒有時為 null。`send_batches` 和 `submitted_packets` 分別統計通訊端接受的批次和資料包數。epoll 在系統呼叫傳回時計數，`io_uring` 在成功完成時計數。尚未完成或失敗的傳送不列入。`gso_batches` 和 `gso_packets` 只統計成功的多資料包 `UDP_SEGMENT` 傳送。GSO 遭拒後改用的一般傳送只計入傳送總數。

完整檢視的 `queues[].port` 在首次取樣前為 null。`counters` 區分 TX 描述元與已發布封包數。`port.counters.rx_oversize_drops` 以十進位字串表示因長度超過實體 MTU 加 22 位元組而捨棄的完整有效 RX 封包數，按封包而非描述元計數。`wakeups` 依呼叫點與 RX/TX 區分檢查、旗標設定、系統呼叫、閘控抑制與暫時性錯誤。

`ownership_dir_full`、`udp_reply_queue_full` 與 `remote_backpressure` 分別反映 TCP 歸屬登記、UDP 回包准入與遠端 TCP 緩衝的壓力，不能當成封包遺失數。`direct_attach_fallback` 統計 Direct 未接入後嘗試改用 Remote 的次數，其中未能繫結 Remote 的計入 `direct_attach_fallback_failed`。摘要與完整檢視均使用十進位字串；交接與 Direct 回退計數到達上限後不再增長。

`dns_projection_state` 區分 `disabled_by_config`、`inactive_no_domain_rules`、`staged_closed`、`active_tcp_udp`、`degraded_fallback`（原因見 `dns_projection_reason`）與 `closed`。`would_pass_dns` 統計影子判定，不是原生流量。`dns_projection_counters` 含取樣 bank 的 `bank_id`、`inserted`、`memory_bytes`、`reclaim_errors`、`reclaimed`、`renewals`、`revocations`、`saturated`、`saturation_rotations`、`scanned` 與 `skipped`；`revocations` 僅統計策略撤銷，`renewals` 與 `saturation_rotations` 分別統計續期與滿表壓力輪替。不匯出網域名稱或 IP。

摘要與完整檢視的 `notrack_observed` 都是布林值。它表示本次擷取曾觀測到規則，不表示流量命中或投影已回退；一旦為 `true`，重新載入也不會清除。

`dns_decisions` 是本次擷取累計計數的低頻取樣。`pass_dns_d1` 計首次原生授權；`pass_dns_d1_pending_retry` 計命中 conntrack 前仍獲授權的封包。兩者都不含 CT 命中，也不證明已送達。`drop_native_pending_conflict` 計已有 pending 但無法重新授權而捨棄的封包；`dns_native_pending_capped` 是原生名額已滿，不等於遺失封包。`drop_hold_contention`、`drop_hold_unavailable`、`hold_guard_release_failed` 分別表示同鍵競爭未決、歸屬保護資源不可用、已持有的 guard 釋放失敗。`hold_insert_failed` 統計 pending hold 表插入失敗後捨棄的封包；Host TCP 的 `host_direct_tcp_insert_failed` 統計 TCP 歸屬登記插入失敗的次數。計數以十進位字串表示，null 表示未取得讀數，不是零。

`hold_retire_failed` 獨立記錄 pending 清理或計費失敗；已確認的 CT 放行不是原生名額已歸還的證據。

對 XDP Host，`host_meta_insert_failed` 計 Endpoint 中繼資料發布被拒的次數。`host_direct_unrecorded` 計目前策略已明確判為 Direct、但因表滿不能記錄新 UDP 歸屬的封包，不是建連成功數。`host_late_packet` 計私有 TUN 因准入時間戳缺失、無效、來自未來或已超過 30 秒而拒絕的輸入，不表示 TCP 閒置逾時或網卡封包遺失。

每個佇列保留實際的 `namespace_cookie`、`attachment_generation`、`ifindex`、`queue_id`、實際 `mode`（`copy` 或 `zerocopy`）、`ring_capacity` 以及 RX/control/bulk frame 容量。一個實體佇列可服務多個邏輯 realm。`sequence`、`attempted_at_unix_ms` 與 `last_success_at_unix_ms` 分別標識取樣次數、最近嘗試與最近成功的 socket 讀取；時間為十進位 Unix 毫秒字串，所有完整寬度整數均為十進位字串，序列與錯誤計數飽和。`socket` 保存六項原始累計 XDP_STATISTICS：`rx_dropped`、`rx_invalid_descs`、`tx_invalid_descs`、`rx_ring_full`、`rx_fill_ring_empty_descs`、`tx_ring_empty_descs`。`rings` 保存 `rx`、`tx`、`fill`、`cq` 的原始 u32 `producer`/`consumer` 索引；索引會回繞，單位為 descriptor，不是封包數。

取樣不受 DEBUG 過濾影響，只在既有 owner turn 中至多每秒執行一次，正常 socket 關閉前另取最終樣本。不增加閒置 timer，安靜佇列可能保留較舊樣本。Socket、ring、各佇列均循序讀取，不是跨計數器/ring/佇列的原子快照。`socket_available: false` 且 `socket: null` 表示尚未觀測或不可用，不表示零遺失；嘗試失敗後 `socket_error` 為 `statistics_unavailable`，`socket_errno` 有值時保留數字 errno，即使錯誤無 errno 也增加 `socket_read_errors`。失敗可保留舊 `last_success_at_unix_ms`，但不會將舊成功計數冒充本次資料。統計讀取失敗不終止 capture。`rx_fill_ring_empty_descs` 是核心空 FILL 事件，不是封包遺失率；目前 FILL 有內容不能否定歷史飢餓。不會相加為總遺失，也不推導速率或增量。

生命週期從真實啟用前的 `starting` 進入 `active`；關閉 capture admission 後為 `closing`，完成 socket 拆除後為 `closed`，失敗且保留 capture 所有權/UMEM 時為終態 `failed_retained`。終態不再改變生命週期；策略重新載入保留同一 attachment 身分與計數。HTTP 只讀保留值，不讀取 socket、不推進序列、不重置計數，也不改變 polling/admission。診斷讀者在持有觀測期間保留其記憶體計費，不持有 Port、FD 或封包 lease。

關閉時間沒有硬上限。abort async 的外層不會取消已經開始執行的 blocking 工作。StateTick 維護的 owner 超過名義停止期限後，honk 會記錄一條 warning，然後繼續等真實的 SQLite 工作結束。

憑證的 KDF 與資料庫工作、以及已經開始的系統解析與 NSS，同樣會等到真實結束。可選的[業務連線寬限等待](./global.md#關閉)不允許在清理階段超期時丟掉 owner，來聲稱關閉成功。

原生 HTTP 自己另有五秒的 graceful drain；上面這些阻塞等待結束之前，總退出時間還可能被拉長。見[終止所有權](../design/control-plane.md#終止所有權)。

## 啟用與認證

只有 `experimental.clash_api.external_controller` 非空，且二進位檔包含預設啟用的 `clash-api` feature 時，API 服務才會啟動。控制器位址必須是 `127.0.0.1:9090` 或 `[::1]:9090` 這樣的數字 socket 位址，不能寫 DNS 主機名稱。寫成 `:port` 會繫結到 `0.0.0.0:port`。

無效位址只會寫入日誌，不會停止引擎。

當 `experimental.clash_api.secret` 非空時，API 請求必須攜帶：

```http
Authorization: Bearer <secret>
```

WebSocket 升級也可以改用 `?token=<percent-encoded-secret>`。honk 會先對 token 做百分號解碼，再精確比較。查詢參數中的 token 認證只適用於 WebSocket 升級；一般 HTTP 請求要使用 Bearer header。

header 必須精確是 `Bearer ` 加憑證，大小寫一致，中間只有一個空格。WebSocket 升級帶了非空 `token` 時只檢查 `token`，不檢查 header，因此 `token` 寫錯時，即使 header 是對的也會失敗。失敗回傳 `401 {"message":"Unauthorized"}`。

`secret` 為空時關閉認證。`/ui` 靜態目錄不經過 API 認證層。

API 自身不提供 TLS。請把它繫結到 localhost，或在前方放一個 TLS 反向代理；如果有不可信的用戶端能存取 listener，必須設定足夠強的 `secret`。

Clash listener 允許任意 CORS 來源，沒有原生 API 那樣的 Host 與 Origin 檢查。

隨附的 `config.dae` 繫結的是 `127.0.0.1:9090`。如果控制器位址不是 loopback、`secret` 又為空，啟動會發出一條 warning，但仍然允許監聽；這時不管有沒有設防火牆，通配位址與已分配的介面位址都適用。

## endpoint 表

下表與 `crates/honk-core/src/clash_api.rs` 中的 router 一致。

| 方法 | 路徑 | 用途 |
| --- | --- | --- |
| GET | `/` | 回傳 Clash hello 文件；啟用外部 UI 託管時，將非 JSON 用戶端重新導向到 `/ui/`。 |
| GET | `/version` | 回傳 `honk <build-version>`（包含發行標籤，與 CLI 共用建置版本）及 Clash premium/meta capability 旗標。 |
| GET | `/configs` | 回傳目前模式、已實作的 Clash 相容設定快照，以及 `honk-diagnostics` 下目前設定的安全診斷。 |
| PUT | `/configs` | 相容性 no-op；接受請求並回傳 `204 No Content`。 |
| PATCH | `/configs` | 將 `mode` 設為 `Rule`、`Global` 或 `Direct`；匹配不區分大小寫。 |
| GET | `/proxies` | 回傳所有節點與群組，以及合成的 `GLOBAL` Selector。 |
| GET | `/proxies/{name}` | 回傳一個節點、群組或 `GLOBAL` Selector。 |
| PUT | `/proxies/{name}` | 用 `{"name":"member"}` 選擇 Selector 群組的直接成員；也可修改合成的 `GLOBAL` Selector。包括 Score 在內的自動群組會拒絕寫入。 |
| GET | `/proxies/{name}/delay` | 使用呼叫方的 `?url=`，對節點或群組執行按需代理延遲測試。已預熱的傳輸會重用；每個尚未預熱的可重用 session 或 QUIC 用戶端都會先在臨時執行時中預熱，再開始計時。 |
| GET | `/group/{name}/delay` | 使用呼叫方的 `?url=` 測試全部群組成員，最多並行 `URLTEST_MAX_CONCURRENT`（32）次代理撥號，受目前世代的撥號上限限制，並以相同計時語意回傳成功成員的延遲。 |
| GET | `/rules` | 每條路由回傳一列。簡單 matcher 使用原生 Clash rule type；組合、取反與 `must` 規則使用 `complex`，並保留完整 dae 語句。 |
| GET | `/connections` | 回傳連線快照；WebSocket 升級後改為推送快照。 |
| DELETE | `/connections` | 關閉所有已追蹤連線。 |
| DELETE | `/connections/{id}` | 關閉一個已追蹤連線。 |
| GET | `/traffic` | 透過 WebSocket 或分塊 JSON 列推送每秒流量。 |
| GET | `/memory` | 透過 WebSocket 或分塊 JSON 列推送行程 RSS。 |
| GET | `/stats` | 回傳下文所述的使用者態出站、ready 池、熱資源、Score 選路原因與 UDP 快照。 |
| GET | `/logs` | 透過 WebSocket 或分塊 JSON 列推送 tracing 事件；所有訂閱者共用一個 256 槽位的廣播佇列，`?level=` 預設為 `info`。 |
| GET | `/dns/query` | 經 honk DNS 解析 `?name=` 並回傳 DoH 風格 JSON；`?type=` 預設為 `A`。 |
| POST | `/cache/fakeip/flush` | 相容性 no-op，回傳 204；沒有持久化 FakeIP 對映可清除。 |
| POST | `/cache/dns/flush` | 清除存活 DNS 快取及其持久化 DNS 狀態。 |
| GET | `/providers/proxies` | 將非空群組暴露為 Clash proxy provider。每個 provider 是一個代理群組，不是訂閱；訂閱狀態見 [Provider 觀測與重新整理](#provider-觀測與重新整理)。 |
| GET | `/providers/rules` | 回傳目前空樁文件 `{"providers":[]}`。 |
| GET | `/ui`, `/ui/*` | 將 `/ui` 重新導向到 `/ui/`，並提供已設定的外部 UI 目錄。 |

一般 HTTP GET 下，`/traffic`、`/memory` 與 `/logs` 每列送一個 JSON 文件。`/logs` 只在有訂閱者時才開啟動態的 `tracing` 事件過濾；沒有訂閱者時，Clash 日誌層不格式化事件。每個訂閱者的等級過濾發生在共用佇列之後。

訂閱者落後時會跳過被覆寫的事件，且不會收到事件遺失標記。

`GET /` 回傳 `{"hello":"clash"}`；啟用外部 UI 且 `Accept` 不含 `application/json` 時，回傳指向 `/ui/` 的 302。`/ui` 以 301 重新導向。`GET /version` 回傳：

```json
{"version":"honk <build-version>","premium":true,"meta":true}
```

`GET /configs` 還回傳 `mode-list: ["Rule","Global","Direct"]`、值為 0 的 `port`、`socks-port` 與 `mixed-port`、`allow-lan: false`、`bind-address: "*"` 與設定的 `log-level`。未設定 `datapath.tun` 時，`ipv6` 為 true，`tun` 為 `{"enable":false}`。設定了 TUN 時，只有設定 `address6` 才令 `ipv6` 為 true，`tun` 為 `{"enable":true,"device":"<name>","mtu":<mtu>,"stack":"honk"}`；這些欄位回報已接受的設定，不是執行時健康狀態。

`GET /proxies` 回傳 `{"proxies":{"<name>":<document>}}`；`GET /proxies/{name}` 回傳單一文件。節點文件含 `name`、`type`、`udp: true`、`alive` 與 `history`。群組文件含 `name`、`type`、成員名稱清單 `all`、TCP 選擇 `now` 與 `history`；Score 另含 `scoreVerification`。`GLOBAL` 含 `type: "selector"`、`all` 與 `now`，沒有 `history`。

節點 `type` 為 `Shadowsocks`、`Trojan`、`Vmess`、`Vless`、`Socks5`、`Hysteria2`、`Tuic`、`Juicity`、`AnyTLS`、`WireGuard`、`Chain`、`Direct` 或 `Reject`，其中 `Reject` 對應 `block`。群組 `type` 為 `selector`、`url_test`、`load_balance` 或 `fallback`；Score 回報為 `url_test`。`history` 項目為 `{time,delay}`，取最近一次真實 TCP IPv4 測量。

`alive` 表示已測的 TCP 位址族中至少一個存活，或兩個位址族都還沒有結果。未測的位址族不能掩蓋失敗。死亡節點仍可能保留 `history`。`Chain` 依鏈本身的 ID 判斷，不彙總各跳。`Direct` 和 `Reject` 同樣依自身 ID 判斷，內建 direct 和 block 不因失敗被判死。提供者項目採用代表葉節點的狀態，群組和 `GLOBAL` 不含 `alive`。

`GET /rules` 回傳 `{"rules":[{"type","payload","proxy"}]}`，由設定的路由規則產生，不含原生規則 ID，也沒有 fallback 列。

`GET /connections` 回傳 `{downloadTotal,uploadTotal,connections,memory}`。兩個總量是目前各列之和，`memory` 是行程 RSS 位元組數。每列為 `{id,metadata,upload,download,start,chains,rule,rulePayload}`。`metadata` 含 `network`、`type`、字串形式的 `sourceIP`、`destinationIP`、`sourcePort` 與 `destinationPort`、`host`、`dnsMode: "normal"`、`process` 與 `processPath`；未知值為 `""`。`chains` 從撥號的節點倒推到規則的目標：先是節點，再是選中它的各層群組。[鏈式節點](./nodes.md#鏈式節點)前面先列出它的各跳，出口在前。經群組 [`exit`](./groups.md#出口) 的路由同樣列出各跳，從最外層出口一直到葉節點。

WebSocket 連線上，`?interval=` 設定推送間隔，單位毫秒，預設 1000。它會向上取整到 100、200、500、1000、2000、5000、10000、30000 或 60000，最大 60000。

`DELETE /connections/{id}` 在連線已關閉或 ID 未知時回傳 204，無法關閉時回傳 409，關閉失敗時回傳 503。`DELETE /connections` 回傳 204，任一關閉失敗時回傳 503。兩者都沒有回應內容。

`/traffic` 幀為 `{"up":<bytes>,"down":<bytes>}`，即上一幀以來的位元組數。`/memory` 幀為 `{"inuse":<rss-bytes>,"oslimit":0}`；無法讀取 RSS 時 `inuse` 為 0。

`/logs?level=` 接受 `trace`、`debug`、`info`、`warn`、`warning` 或 `error`，不區分大小寫；其他值回傳 `400 {"message":"invalid log level"}`。幀為 `{"type":"<level>","payload":"<text>"}`。

`GET /dns/query` 接受 `name` 與 `type`。`type` 可以是 `A`、`NS`、`CNAME`、`SOA`、`PTR`、`MX`、`TXT`、`AAAA`、`SRV`、`SVCB`、`HTTPS`、`CAA` 這些名稱，不區分大小寫，也可以是數字。缺少名稱或型別無效時回傳 400。回應是數字型別的 DoH JSON：

```json
{"Status":0,"Question":[{"name":"example.com","type":1}],"Answer":[{"name":"example.com.","type":1,"TTL":60,"data":"192.0.2.1"}]}
```

解析失敗時仍回傳 200，`Status` 為 2，`Answer` 為空。

`GET /providers/proxies` 回傳 `{"providers":{"<group>":{"name","type":"Proxy","vehicleType":"Compatible","updatedAt":null,"proxies":[...]}}}`，每個代理為節點文件。

### `/configs` 中的診斷資訊

`GET /configs` 保留現有的 Clash 欄位，另外新增 `honk-diagnostics`。設定項與診斷資訊來自同一份已提交的設定快照。啟動時只發布通過 admission 的檔案診斷與訂閱診斷。reload 失敗或訂閱重新整理被拒絕時，目前診斷清單保持不變；介面不快取最近一次失敗的嘗試。

有效設定沒變的成功 reload，可以替換診斷資訊而不遞增 `generation`。訂閱重新整理通過授權與 admission 檢查之後，只替換這個訂閱的診斷，即使節點沒變也一樣；靜態檔案與其他訂閱的診斷保持不變。

函式庫呼叫方要傳給 `ControlPlane::reload_runtime_config(config, diagnostics)` 一個 `DiagnosticBuckets`，分別儲存靜態設定與訂閱內容的診斷。程式裡建構、沒有診斷的輸入用 `DiagnosticBuckets::default()`。`merge_subscription_nodes(provider, nodes, diagnostics)` 接收這個訂閱的診斷向量，也支援已通過 admission 但沒有 worker 宣告的訂閱。

完整設定替換會移入候選設定的全部診斷來源資訊；訂閱替換只影響對應的訂閱。SIGHUP 只保留重建候選設定時實際沿用的那些訂閱內容的診斷。自動產生的拓撲與 ECS 更新保留原輸入的來源。

所有修改都沿用設定寫鎖的發布屏障：先拿設定鎖，再拿診斷鎖。

完整替換的酬載中，provider bucket 必須使用唯一的 UUID。出現重複 UUID 時，整個 reload 會在發布前被拒絕，即使有效設定沒變也一樣；目前設定與診斷都保持不變。

| 欄位 | 說明 |
| --- | --- |
| `honk-diagnostics.generation` | 目前設定的 `generation`；啟動時為 `0`。 |
| `honk-diagnostics.sources` | 保留的診斷所引用的來源及這些來源的祖先，僅包含中繼資料。 |
| `sources[].id` | 本次快照內的不透明數字來源識別碼，供 `diagnostics[].source` 引用。 |
| `sources[].ordinal` | 來源在單次解析嘗試的來源表中的原始序號，從 `0` 開始。 |
| `sources[].parent` | 父來源的 `id`；根來源為 `null`。 |
| `honk-diagnostics.diagnostics` | 目前設定與已通過 admission 的訂閱保留的安全診斷。 |
| `diagnostics[].code` | 穩定的診斷程式碼。 |
| `diagnostics[].severity` | 小寫嚴重等級：`info`、`warning` 或 `error`。 |
| `diagnostics[].source` | 對應的 `sources[].id`。 |
| `diagnostics[].span` | 從 `0` 開始的位元組範圍 `{start, end}`，不含 `end`；未知時為 `null`。 |
| `diagnostics[].line` | 原始文字中的行號；未知時為 `null`。 |
| `diagnostics[].byte_column` | 依位元組計數的欄號；未知時為 `null`。 |
| `diagnostics[].setting` | 含原始項目序號的固定設定欄位路徑，不含使用者提供的名稱。 |
| `diagnostics[].value` | 安全值表示；私有值經過遮蔽。 |
| `diagnostics[].message` | 靜態診斷訊息。 |
| `diagnostics[].entry_index` | 原始項目序號；未知時為 `null`。 |
| `diagnostics[].related_indices` | 相關原始項目的序號。 |
| `diagnostics[].terminal` | 該診斷是否表示本次嘗試的終止錯誤。 |

設定的 `generation` 與目前 DNS 執行時一致。來源識別碼只在本次快照內有效，不是檔案
系統識別碼。來源的排列順序是：先靜態檔案，再依設定中的訂閱宣告順序，最後依保留
bucket 的順序列出已通過 admission 的非 worker 訂閱；各來源表內部保留原始順序。只
列出診斷引用到的來源及其祖先，不匯出檔案路徑、原始輸入、憑證、訂閱名稱或訂閱 ID。

### 延遲測量

兩個介面使用上表所列的 URL 參數與並行上限。

兩個延遲介面都接受以毫秒計的 `timeout`；省略或為 0 時為 15000。範例：`GET /proxies/edge/delay?url=https%3A%2F%2Fexample.com%2Fgenerate_204&timeout=5000`。

延遲測試使用正規的 HTTP 檢查目標解碼器。HEAD 保留原始路徑與查詢字串，點段與只有查詢字串的 `/?query` 也算在內；authority 會去掉憑證與預設連接埠；片段不會送出。它和週期健康檢查共用 HTTP 實作，回報第二輪請求的熱路徑 RTT，不含代理撥號、目標 TLS 與第一輪請求。HTTPS 會驗證憑證，協商 HTTP/2 或 HTTP/1.1，並停用伺服器 push。

兩輪最終回應的解碼狀態都必須是有效的 200–499。第二輪傳輸失敗或逾時時，可以退回已經驗證過的第一輪樣本。HTTP/1 的部分回應即使逾時也不退回；正常的 HTTP/2 GOAWAY 則可以退回。

每輪 HTTP/1 的臨時回應 header 與最終回應 header 累計上限是 16 KiB，HTTP/2 的回應 header 清單上限也是 16 KiB。工作階段預熱、撥號、目標 TLS、HTTP/2 啟動與每輪請求各自使用階段預算。一般可重用節點尚未預熱時，使用帶清理守衛的臨時執行環境，結束後關閉。Clash 延遲測試、舊版 URLTest 和週期 HTTP 健康檢查借用當代已准入的鏈，因此可能重用實體入口的現有工作階段。原生介面使用自己的私有執行環境，見[有界探測](#有界探測)。

鏈式節點的 TCP IPv4 健康狀態已判為失效時，Clash 延遲測試可在連續兩次探測成功後恢復該位址族的健康狀態。

HTTP/2 驅動任務在完成或取消後釋放，因此群組掃描不會為每個已測試節點留下新的常駐可重用執行時。

重載前已接納的測量仍可回傳結果。已登記節點只有在健康登記和實際撥號路徑都未變時才更新健康歷程。對未登記的一般節點，`/proxies/{name}/delay` 成功後只更新 Clash 顯示的歷程，不改變健康狀態或 Score。只要同一實體節點始終未登記，無關的重載會保留它的樣本，進行中的測量仍可寫入結果。單一節點失敗回傳 `503`；群組測量省略失敗成員。手動測試失敗不會增加實際撥號的連續失敗次數。

`/proxies/{name}/delay` 回傳 `{"delay":12}`；`/group/{name}/delay` 回傳 `{"<member>":12,...}`。延遲以毫秒計，上限 65535。只有原群組管理器仍在使用時，這兩個介面才可能依測量結果重新選擇 URLTest 成員。

隨選延遲測試既不是業務結果，也不是可參與比較的 Score 探測輪次。

兩個延遲介面都會一直持有已接納的任務，直到測量清理結束，即使 HTTP 用戶端已經斷開。owner 接納失敗時回傳 `503`，這個回應會區分容量耗盡、檢查已停止與 worker 失敗。

QUIC 探測逾時或等待正常關閉都屬於測量結果，不是健康檢查任務失敗。探測在呼叫端任務中驅動交握與限時關閉，關閉寬限期不計入延遲。

真正的受管 worker 失敗，仍然會關閉健康檢查的接納。

### Score 代理群組表示

Clash 將 Score 顯示為自動的 `type: "url_test"`。`all` 僅列直接成員標籤，`now` 採用彙總 TCP 選擇；拒絕 `PUT /proxies/{name}`。此檢視與 `/stats` 不新增原生 Score 詳情欄位；`/connections` 保留既有目的地中繼資料。

## 模式與 Selector 修改

`PATCH /configs` 不看 `Content-Type`，直接依 JSON 解析請求內容，只處理字串 `mode`。沒有該欄位時回傳 204，不做修改。JSON 無效或模式未知時回傳 400，模式切換失敗時回傳 500 或 503。例如：

```json
{"mode":"Global"}
```

模式更新走 `DatapathFlagsHandle`。它是 shared mode 與 `DATAPATH_FLAGS_MAP` 唯一的序列化 writer，因此模式修改會和 reload 的 NFQUEUE fence、reopen、disable 操作原子地組合，不會重新發布過期的就緒狀態 bit。

由規則派生的 feature bit 屬於不可變的路由 policy descriptor。原生 API 未啟用時，啟用快取資料庫會儲存正規化的模式。原生 API 啟用後，兩種 API 共用一種臨時模式：不恢復，不持久化，明確啟用設定時僅在 Global 目標 ID 消失後回復至 Rule。

`PUT /proxies/{name}` 不要求特定的 `Content-Type`。對已設定的 Selector，目標必須是直接成員的標籤；只能透過巢狀群組到達的葉節點不是直接成員。

寫入會同時原子地設定 TCP 與 UDP，Clash 的 `now` 只顯示 TCP。原生 API 可以分別設定兩種網路。有效變更透過共用的 `control/reload` owner 發布；狀態快取可用時，預設分別持久化網路選擇。

只有明確設定 `experimental.cache_file.enabled: false` 才會關閉；省略這個設定仍然保留持久化。`interrupt_connections` 會依建立時擷取的群組路徑與發生變化的網路，關閉對應的精確 TCP/UDP owner，並等待確認，不再只是刪掉 tracker。選擇沒有變化時不會觸發中斷。

URLTest、LoadBalance、Fallback 和 Score 都拒絕手動選擇。

`GLOBAL` 是合成的 Selector，但它的 `all` 中每個成員都是具體的已設定群組或節點，也都有對應的頂層 proxy 文件。`PUT /proxies/GLOBAL` 只接受這些名稱，並透過同一個 `DatapathFlagsHandle` 更新。原生 API 未啟用時，快取資料庫以 `GLOBAL` 為 key 儲存選擇；空值、已移除、未知與舊的虛擬選擇都會退回第一個具體成員。

原生 API 啟用時，保留共用的穩定目標身分，不持久化；目標消失時，不會自動改投同名物件或其他成員。

## 外部 UI hosting

設定 `experimental.clash_api.external_ui` 可以提供一個靜態控制面板目錄。目錄缺少或為空時，honk 會在背景下載 ZIP；啟動不會等它，檔案可用之前靜態路由回傳 `404`。`assets.ui.url` 會替換內建的 zashboard URL，`HONK_UI_DOWNLOAD_URL` 則保持最高的覆寫優先順序。

每次下載請求連同重新導向在內只接受 HTTP(S)，最多跟隨五次重新導向，下載的 ZIP 內容上限 128 MiB；解壓上限同為 128 MiB 與 10,000 項。允許從 HTTPS 降級到 HTTP，也允許 URL 直接寫 IP 位址；每一跳都遵循路由或 `assets.ui.route`、`assets.route` 中生效的出口。

`assets.ui.route` 優先於 `assets.route`，對初始請求與每次重新導向都適用。`direct` 走直連的 HTTP 用戶端，群組名稱則強制經過選中的出站葉節點。沒有設定出口時，每個 URL 都遵循 honk 目前的流量路由決策：`direct` 走直連用戶端，`block` 中止下載，代理結果則經過選中的出站葉節點。

凡是直連或經代理、且實際經過 Score 群組的 HTTP 請求，都會向路徑上經過的 Score 群組回報真實的 host 或 IP、連接埠、建立、首次回應、位元組與終態。其他路徑不會建立評分 reporter 或 cell。建立的記錄點在連線與 TLS 準備完成之後、送出 HTTP 請求之前。

首次回應仍然由實際回應觸發。共用 HTTP 錯誤會保留原始的 typed cause：目標故障歸因於目標，typed carrier 故障即使在建立之後也仍然歸因於 node。下載或解壓失敗只寫日誌，不會停掉引擎。

## `GET /stats`

`GET /stats` 是使用者態快照，而不是 eBPF `OUTBOUND_STATS` map，也不暴露該 map 的封包計數器。固定 DNS、TCP、UDP 與 NFQUEUE 模式不建立動態的逐節點標籤。

```text
{
  outbounds: [{ name, totalConns, activeConns, upload, download, errors }],
  xdp: null | { state, state_changed_at_unix_ms, queue_count, cross_worker_handoffs, handoffs, handoff_edges, worker_edges, dispatch_dropped, notrack_observed, ownership_dir_full, udp_reply_queue_full, remote_backpressure, direct_attach_fallback, direct_attach_fallback_failed, dns_projection_state, dns_projection_reason, would_pass_dns, dns_decisions, dns_projection_counters, truncated, queues },
  pool: { readyHits, readyMisses, entries },
  dns: {
    exchange_budget_exceeded, parallel_loser_cancelled, fallback_hedged,
    persistence_oversize_dropped, swr_refresh_dropped, swr_refresh_failed,
    node_host_lookup_failed, cache_bypassed, projection_suppressed,
    socketAdmission: { refused, timeouts },
    proxyAdmission: { timeouts },
    pressure: { retiredUdpPools, retiredTransports }
  },
  quic: {
    activeConnections, srttUs, cwndBytes, flowReceivedBytes, flowSentBytes,
    receiveWindowBytes, receiveWindowAvailableBytes, streamReceiveWindowBytes,
    sendWindowBytes, sendWindowAvailableBytes, lossRatePpm, sentPackets,
    ackFrames, lostPackets,
    sentPlpmtudProbes, lostPlpmtudProbes, currentMtu, blackHoles,
    congestionEvents, txBytes, rxBytes, txDatagrams, rxDatagrams, txIos, rxIos,
    transportTxWouldBlock, transportTxDrops, transportRxDrops, sessionRxDrops,
    sendTimeouts, pathStalls
  },
  warm: {
    nodes: { preconnect, health, udp, selector, traffic },
    sessions: { anytls, vless, tuic, juicity, hysteria2 }
  },
  tcp: {
    activeFlows, limit, capacity: { rejected }
  },
  score: {
    groups: [{ name, tcp: R, udp: R, verification: { tcp: V, udp: V }, budget: { tcp: B, udp: B } }],
    businessStarts,
    cache: {
      exactCells, aggregateCells, exactEvictions, aggregateEvictions,
      comparisonCells, comparisonLogicalBytes, comparisonLogicalCapacity,
      comparisonEvictions, comparisonExpired, comparisonRejected
    }
  },
  udp: {
    endpoint: { hits, misses },
    latency: {
      route: H, dial: H, replyReady: H, firstSend: H, firstReply: H
    },
    capacity: { rejected },
    slowPermit: { accepted, rejected, closed },
    queue: { accepted, full, flowFull, globalPayloadFull, closed },
    firstSend: { failures },
    stagger: { attempts, winners, cancellations },
    warm: { attempts, successes, failures },
    nfqueue: {
      received, activeFlows, kernelQueueDepth, kernelStatsAvailable,
      kernelStatsReadErrors, kernelDropped, kernelUserDropped, heldPackets,
      heldPeak, socketReceiveBufferBytes, actorQueueFull, correlatorFull,
      actorQueueDepth, actorQueuedBytes, actorOldestAgeNanos, directAccepted,
      proxyCopied, proxyDropped, block, cancel, drop, tokenMismatch,
      tokenExhaustion, tokenRollovers, verdictErrors, receiptToVerdict: H
    }
  }
}
H = { count, sumNanos, buckets }  // buckets has 64 fixed log2 slots
R = {
  coldExplore, periodicExplore, reliabilityWinner, performanceWinner,
  incumbentHeld, insufficientEvidenceHeld, directionalTradeoffHeld, incumbentIneligible,
  freshFailureBypass, deadFiltered, ordinarySwitch, switchFlap,
  failStreakExcluded, exploreBackedOff, carrierPressure, carrierRttPressure,
  carrierLossPressure, carrierValidation
} // every R value is a u64 count
V = { provisionalSelections, usableSelections, validationSelections }
B = { businessStarts, sources: { cold, periodic, recovery }, trialStarts,
      reserved, spent, budgetBlocked, inFlightBlocked, refunded, expired,
      coldAllowance, coldAvailable, earnedAvailable, earningPeriod, scopes,
      trialSuccess, trialFailure, trialCancelled, trialSetupHistogram,
      trialSetupMillis, trialElapsedMillis }
```

### DNS 欄位

全部 `dns` 欄位都是行程生命週期 `u64` 事件計數器，由使用中與退役 generation 共用，reload 不會歸零。各欄位獨立取樣，單次快照不保證跨計數器一致。Clash `/stats` 提供行程總數；原生 `GET /api/v1/x-honk/dns/stats` 提供目前執行個體建立以來的增量。

| 欄位 | 說明 |
| --- | --- |
| `socketAdmission.refused` | Endpoint 網路 bootstrap 需要兩個額度，而整個 DNS socket 分割區不足兩個時被拒絕的次數。 |
| `socketAdmission.timeouts` | 因 admission 期限耗盡而回傳的必要實體 socket admission 呼叫。 |
| `proxyAdmission.timeouts` | 因 admission 期限耗盡而回傳的必要代理 stream 或非原始 packet 準備 admission 呼叫。 |
| `pressure.retiredUdpPools` | 因壓力而選中退役的空閒 UDP socket pool，每個被摘除的 pool 只計一次。 |
| `pressure.retiredTransports` | 首次因壓力而選中退役的空閒 TCP/TLS/H2/QUIC transport pool；恢復已保留的 teardown 不重複計數。 |
| `exchange_budget_exceeded` | 共用的 12 次交換預算用盡，拒絕新的嘗試。 |
| `parallel_loser_cancelled` | 已啟動且仍在執行的並行敗方遭取消。 |
| `fallback_hedged` | 實際送出的備援對沖，不含未獲准入的候選。 |
| `persistence_oversize_dropped` | 一筆持久化記錄在編碼前或編碼後超過 4 KiB。 |
| `swr_refresh_dropped` | 重新整理未獲准入。 |
| `swr_refresh_failed` | 已啟動的重新整理失敗。 |
| `node_host_lookup_failed` | 已接管的節點網域發生權威解析失敗。 |
| `cache_bypassed` | 解析略過回應快取。 |
| `projection_suppressed` | 原本有效的路由投影被關閉；一般的保留不計。 |

`socketAdmission.refused` 與 `socketAdmission.timeouts` 互不重疊。初次競爭、可選 UDP shard 擴充失敗與呼叫方取消，都不算 admission 失敗。計數在 admission 處累加，不依 singleflight follower 或用戶端回應重複累加。壓力計數表示被選中的資源，不是查詢數、遺失封包數，也不是已經釋放的描述符數；一個 transport pool 可能持有多個 socket。DNS admission 失敗可能表現為 `SERVFAIL`，和 singleflight 的 `REFUSED` 各自獨立。既有的節流失敗日誌保持不變。

### TCP 欄位

| 欄位 | 說明 |
| --- | --- |
| `activeFlows` | 目前持有 TCP admission permit 的透明 TCP flow。 |
| `limit` | 目前行程級 TCP flow admission 上限；從描述符推導出的下限開始，並隨閒置描述符餘量動態擴縮。 |
| `capacity.rejected` | 因 TCP 預算已滿而等待 permit 的 accept-loop 單調計數；已接受 socket 保留在核心 backlog 中，不會被丟棄。 |

### QUIC 欄位

| QUIC 欄位 | 說明 |
| --- | --- |
| `srttUs`、`cwndBytes`、`currentMtu` | 使用中連線的平均值；沒有使用中連線時為零 |
| `receiveWindowBytes`、`receiveWindowAvailableBytes`、`streamReceiveWindowBytes` | 使用中連線的平均值；沒有使用中連線時為零 |
| `sendWindowBytes`、`sendWindowAvailableBytes` | 分別為對端通告的累計連線額度與剩餘額度。兩者均取使用中連線的平均值；沒有使用中連線時為零。 |
| `flowReceivedBytes` | 解除接收流控占用的串流位元組數，包含丟棄的資料，不只計入應用程式讀取量。 |
| `flowSentBytes` | 計入待傳送的串流位元組數，不是對端已確認的位元組數。取消尚未傳送的資料可能減少此計數。 |

位元組計數包含已完成的池化連線。封包、UDP 位元組、I/O、遺失封包、黑洞與壅塞計數同樣包含這些連線。

池中的 TUIC、Juicity 與 Hysteria2 連線每秒取樣一次流量控制狀態。只有連線和串流的接收下限會自適應調整。接收速率 EWMA 使用連線的接收位元組計數變化估算 BDP，初始化後每個新樣本的權重為 10%。

| 視窗增長依據 | 效果 |
| --- | --- |
| 接收有進展、RTT 至少為 80 ms，且估算的 BDP 接近目前連線接收視窗 | 計入一個合格的連線樣本。升檔目標約為 `2 × BDP`，需要累計三個合格樣本。 |
| 對端的 `DATA_BLOCKED` | 繞過 RTT 門檻計入一個合格的連線樣本。升檔目標取一般 BDP 目標和目前連線接收視窗兩倍中的較大值，因為受限視窗可能壓低估算的速率。 |
| 對端的 `STREAM_DATA_BLOCKED` | 目標為目前串流接收視窗的兩倍，無須三個樣本。連線的彙總吞吐量無法反映單一串流的需求。 |
| 接收無進展且沒有新的 `DATA_BLOCKED` | 只有 RTT 和 BDP 仍符合條件且接收額度仍受限，才保留而不增加既有的連線級連續樣本計數。 |

兩個接收下限各有五分鐘的升檔冷卻期。自動升檔上限為 32 MiB，但不會降低更大的明確設定。下限適用於目前連線及其現有與後續的串流，無須重新連線。

honk 不會因為應用需求低就縮小已經學到的視窗，也不會在使用中連線上切換壅塞控制。

| 計數器 | 說明 |
| --- | --- |
| `ackFrames` | 收到的 ACK 幀，表示路徑進展；重複幀可能重複計數。 |
| `lossRatePpm` | 排除 PLPMTUD 探測的遺失封包率；分母為 `sentPackets - sentPlpmtudProbes` |
| `lostPackets` | 排除 PLPMTUD 探測的遺失封包數 |
| `sentPlpmtudProbes`、`lostPlpmtudProbes` | 獨立的 PLPMTUD 探測計數 |
| `txIos`、`rxIos` | 反映批處理效率的 I/O 次數 |
| `transportTxWouldBlock` | 保留的相容欄位；傳送路徑不再經過中間佇列 |
| `transportTxDrops` | 代理傳輸回報壅塞或逾時後主動丟棄的封包數 |
| `transportRxDrops` | 保留的相容欄位；驅動程式直接從傳輸層接收 |
| `sessionRxDrops` | 因 TUIC/Hysteria2 會話接收佇列已滿而丟棄的資料報數 |
| `sendTimeouts` | 啟用指標的連線上，仍計入目前 no-ACK 等待、但傳送期限已到的 UDP 傳送次數 |
| `pathStalls` | 路徑監視器在完整 no-ACK 寬限期後退役的共享 QUIC 連線數 |

`sendTimeouts` 是壅塞診斷，不是全部逾時、節點故障或恢復次數。`pathStalls` 不是遺失封包數、受影響 flow 數或恢復次數。兩者都是行程生命週期內的累計值。

### Score 選路原因欄位

`/stats.score.groups` 依群組回報 TCP、UDP 各自的計數。`ordinarySwitch` 表示模型離開既有勝者，首次選出不計；`switchFlap` 是相容計數，不是切換規則。`deadFiltered` 與 `failStreakExcluded` 統計候選，不是獨立業務故障數。載體壓力可以加快探測比較，不會增加失敗流數。讀取不改變計數。

### Score 驗證資訊

`/proxies` 與 `/proxies/{name}` 的 `scoreVerification` 是唯讀相容檢視，保留 `objective`、`scope` 與獨立的 TCP/UDP 結果。`selected` 為一般彙總選擇或 `null`；`state` 表示所選葉節點是否記錄過回覆。`coverage` 為 `{scope, candidates, evaluated, unevaluated, pending}`，其中 `scope` 為 `bounded` 或 `all`。`network` 為 `tcp` 或 `udp`，`healthFamily` 固定為 `ipv4`，`targetFamily` 固定為 `null`，`targetSpecific` 固定為 `false`。`challengers` 為空。

所有已評估的熱候選都處於斷路退避期時，`selected` 為 `null`，`coverage` 保留 `candidates` 與 `evaluated` 的實際計數。此時 `nextAction` 為 `backoff`，`question` 為 `recovery`，`waitReason` 為 `backoff`；其他情況下這三個欄位皆為 `none`。讀取不派送工作，也不證明該路徑最佳。

### Score 工作預算與觀測成本

相容鍵維持不變。根層級 `businessStarts` 統計不重複的原始業務准入，群組內按網路計數；後續嘗試計入相應分片的 `sources.recovery`。不能將巢狀群組加總當成唯一流數。v2 的可選試用額度、支出、比較儲存及成本欄位保持為零，不依預算派送流量。精確快取計數反映有上限的目標避讓，不顯示目標身分。

### 出站與 ready pool 欄位

| 欄位 | 說明 |
| --- | --- |
| `outbounds[].name` | 出站名稱。 |
| `outbounds[].totalConns` | 經該出站啟動的連線數。 |
| `outbounds[].activeConns` | 目前經該出站開啟的連線數。 |
| `outbounds[].upload` | 使用者態中從用戶端到 proxy 的位元組數。 |
| `outbounds[].download` | 使用者態中從 proxy 到用戶端的位元組數。 |
| `outbounds[].errors` | 歸因於該出站的連線嘗試失敗數。 |
| `pool.readyHits` | ready 裸連線池命中數。 |
| `pool.readyMisses` | ready 裸連線池未命中數。 |
| `pool.entries` | 目前 ready 裸連線項目數。 |

### Histogram 格式

每個 `H` 都是 `{count, sumNanos, buckets}`。`count` 是觀測數，`sumNanos` 是以奈秒計的總和。`buckets` 是包含 64 個非累積計數的陣列：槽位 $n$ 涵蓋 $2^n$ 到 $2^{n+1}-1$ ns，槽位 0 還包含零，最後一個槽位在 `u64::MAX` 飽和。

### UDP 欄位

| 欄位 | 說明 |
| --- | --- |
| `endpoint.hits` | 已建立 UDP endpoint fast 路徑處理的封包數。 |
| `endpoint.misses` | 冷啟動 flow 的 endpoint lookup miss 數。 |
| `latency.route` | 冷啟動 route selection 延遲。 |
| `latency.dial` | 冷啟動 UDP dial attempt 延遲。 |
| `latency.replyReady` | endpoint 驅動任務 commit 前同步準備 reply socket 的延遲。 |
| `latency.firstSend` | 首次傳送嘗試延遲。 |
| `latency.firstReply` | 第一個回應成功重新注入用戶端之前的時間。 |
| `capacity.rejected` | 精確 endpoint capacity reservation 被拒次數。 |
| `slowPermit.accepted` | 進入使用中 UDP slow 路徑的 admission 數。 |
| `slowPermit.rejected` | 因 shared connection semaphore 已滿而拒絕的 slow-path admission 數。 |
| `slowPermit.closed` | generation draining 期間拒絕的 slow-path admission 數。 |
| `queue.accepted` | 進入有界 endpoint-driver 佇列的封包數。 |
| `queue.full` | retained 佇列的 drop-newest 事件總數。 |
| `queue.flowFull` | 單一 flow packet 槽位上限導致的 drop-newest 數。 |
| `queue.globalPayloadFull` | 全域 retained 酬載 byte 上限導致的 drop-newest 數。 |
| `queue.closed` | 對正在關閉或已關閉 endpoint 驅動任務發起的佇列嘗試數。 |
| `firstSend.failures` | 首次傳送錯誤或逾時數；兩者都依 ambiguous send 處理。 |
| `stagger.attempts` | 已啟動的冷啟動 URLTest speculative preparation 嘗試數。 |
| `stagger.winners` | 首個滿足條件且成功的 staggered preparation 數。 |
| `stagger.cancellations` | 其他 candidate 獲勝後取消的已啟動 speculative preparation 數。 |
| `warm.attempts` | 已啟動的 generation-owned UDP 預熱 dispatch 數。 |
| `warm.successes` | 回傳 `Ready` 的預熱 dispatch 數。 |
| `warm.failures` | generation 仍存活時的真實預熱 failure 數。`NotApplicable` 保持中性。 |

`queue` 衡量 endpoint-driver 佇列；它不同於衡量 UDP slow 路徑 admission 的 `slowPermit`。

### NFQUEUE 欄位

| 欄位 | 說明 |
| --- | --- |
| `received` | NFQUEUE listener 投遞的封包數。 |
| `activeFlows` | 目前由 pending-verdict correlator 持有的 flow cell 數。 |
| `kernelQueueDepth` | 目前使用中 kernel 佇列實例中的排隊封包數。 |
| `kernelStatsAvailable` | 最近一次 kernel 佇列 statistics 讀取是否成功。 |
| `kernelStatsReadErrors` | 累計 kernel 佇列 statistics 讀取失敗數。 |
| `kernelDropped` | 因 kernel NFQUEUE 達到佇列上限而丟棄的封包數；跨佇列 hard rebind 累加為行程生命週期計數器。 |
| `kernelUserDropped` | kernel 向使用者態投遞 NFQUEUE message 時丟棄的封包數；跨佇列 hard rebind 累加為行程生命週期計數器。 |
| `heldPackets` | 目前已投遞但 verdict guard 仍被持有的封包數。 |
| `heldPeak` | 佇列 service 回報的同時持有 verdict guard 峰值。 |
| `socketReceiveBufferBytes` | netlink socket 的有效接收緩衝區大小。 |
| `actorQueueFull` | 因有界 ingest 執行單元佇列已滿而失敗時拒絕轉發丟棄的封包數。 |
| `correlatorFull` | 達到任一 correlator 硬上限時丟棄的封包數：4,096 個 flow cell 或每 flow 64 個 retained verdict。 |
| `actorQueueDepth` | 目前 ingest 執行單元佇列項目數。 |
| `actorQueuedBytes` | 目前 ingest 執行單元佇列保留的酬載位元組數。 |
| `actorOldestAgeNanos` | 目前最舊 ingest 執行單元項目的年齡，單位為奈秒。 |
| `directAccepted` | direct 決策成功執行 marked `NF_ACCEPT` verdict 的次數。 |
| `proxyCopied` | 酬載所有權轉交給正規 UDP 初始化器的次數。 |
| `proxyDropped` | proxy 決策成功對原始封包執行 `NF_DROP` verdict 的次數。 |
| `block` | policy block 成功執行 drop verdict 的次數。 |
| `cancel` | cancellation 成功執行 drop verdict 的次數。 |
| `drop` | 其他成功執行的失敗時拒絕轉發 drop verdict 數。 |
| `tokenMismatch` | 過期或不匹配的 decision token/flow identity 事件數。 |
| `tokenExhaustion` | 觀測到持久化 decision-token allocator 耗盡的次數。 |
| `tokenRollovers` | token 耗盡後成功完成 generation rotation 的次數。 |
| `verdictErrors` | `NF_ACCEPT` 或 `NF_DROP` 操作失敗數。 |
| `receiptToVerdict` | 從 listener 收包到成功 terminal verdict 的 histogram；它不是 kernel 佇列 residence time。 |

獨立的一秒取樣器讀取自己的 kernel 佇列，不依賴封包 dispatch。讀取失敗之後，之前的 `kernelQueueDepth`、`kernelDropped` 與 `kernelUserDropped` 仍然可見，而本地的 held-packet 與 receive-buffer 瞬時值會繼續重新整理。

### 熱資源欄位

| 欄位 | 說明 |
| --- | --- |
| `warm.nodes.preconnect` | 歸因於啟動時裸 TCP 預連線的熱節點。 |
| `warm.nodes.health` | 健康狀態 probing 期間觀測到的熱節點。 |
| `warm.nodes.udp` | 歸因於 UDP 預熱 coordinator 的熱節點。 |
| `warm.nodes.selector` | 作為已設定 Selector 葉節點而保留的熱節點。 |
| `warm.nodes.traffic` | 沒有顯式 attribution mark、因而歸因於 traffic 的熱節點。 |
| `warm.sessions.anytls` | 保留的 AnyTLS 池 session 數。 |
| `warm.sessions.vless` | 保留的 VLESS 池 session 數。 |
| `warm.sessions.tuic` | 已佔用的 TUIC 用戶端槽位數。 |
| `warm.sessions.juicity` | 已佔用的 Juicity 用戶端槽位數。 |
| `warm.sessions.hysteria2` | 已佔用的 Hysteria2 用戶端槽位數。 |

一個節點可以同時計入多個明確原因。瞬時值跟隨目前執行時 generation；已排乾資源會從下一次快照中消失。

## 相關文件

- [Experimental 設定](./experimental.md)
- [NFQUEUE 設計](../design/nfqueue.md)
- [控制面設計](../design/control-plane.md)
