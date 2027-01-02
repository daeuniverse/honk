# 代理群組選擇、健康檢查與預熱設計

honk 將代理群組解析為葉節點出站，追蹤其健康狀態，並限制預熱資源的保留量。

## 範圍

群組執行時由下列部分組成：`GroupManager`、`AliveDialerSet`、一律編譯的 Score 評分器、冷啟動 URLTest 準備流程，以及預熱資源協調器。群組欄位與策略語法見[群組參考](../reference/groups.md)。行程級的健康檢查、預熱與撥號設定 key 見[全域參考](../reference/global.md)。

## 代理群組管理器與選擇管線

`SharedGroupManager` 是穩定、可熱切換的 handle：

`SharedGroupManager = Arc<parking_lot::RwLock<Arc<GroupManager>>>`

普通 reload 會建構一個完整的替代 `GroupManager`。它先透過 `migrate_selector_choices_from`，把 TCP 和 UDP Selector 裡仍然存在的成員身分分別遷過去，再安裝連線中斷、預熱和持久化回呼，最後切換內部 `Arc`。已刪除節點的選擇不會轉到同名的新節點上。原生 API 和 Clash API 的選擇寫入，以及管理器替換，都由同一個 `control/reload` owner 依序處理；寫入已被替換的管理器無法確認。因此讀取方看到的只會是完整的舊管理器或新管理器。

共用 reload 的正規化在 `control/reload/fingerprint.rs` 裡做。它依名稱保留設定群組的 UUID 和 `created_at`，插入、刪除、重排都不影響。改名即視為新群組，不繼承舊身分；程式化改名如果還帶著舊 UUID，也會重新生成。SIGHUP、明確啟用，以及 provider/runtime reload，包括 no-op 比較，都依這條規則處理，與原生觀測是否啟用無關。

`src/group/` 對外介面與內部實作依職責拆分：

| 模組 | 職責 |
| --- | --- |
| `mod.rs` | `GroupManager` 型別、共享 handle 與選擇計畫入口 |
| `resolver.rs` | 巢狀群組展開、成員/葉節點內省、環路切斷與 Selector 選擇遷移 |
| `filter.rs` | 依網路與位址族過濾存活性 |
| `policy.rs` | Selector、URLTest、LoadBalance、Fallback 選擇與延遲排名 |
| `score.rs`、`score/selection.rs` | 發布群組所有權、選擇合格葉節點並讀取目前分片 |
| `score/model.rs`、`score/flow.rs` | 熱池、斷路保護、勝者切換與已准入流量的結果 |
| `score/wave.rs`、`score/pressure.rs` | 比較同一輪探測樣本，接收載體壓力提示 |
| `score/verification.rs` | Native 與 Clash 的唯讀報告型別 |
| `state.rs` | URLTest/Fallback 快取、Selector 選擇與回呼 |

選擇遵循一條不變量：解析和存活性過濾完成後，撥號路徑只用策略選出的結果。Selector 返回有效的手動選擇，URLTest 返回目前勝者，LoadBalance 返回下一個成員，Fallback 返回固定成員，Score 返回熱池中的合格葉節點。失敗後的重試 race 由 `connection/` 負責，其他地方不再加並行 race。

唯一的多候選例外是沒有測量值的頂層 URLTest 群組。已有測量值的 URLTest，以及所有非 URLTest 計畫，都是權威的單葉節點計畫。未設定 `final` 的群組如果只剩一個唯一葉節點，而 TCP 存活性過濾把它排除了，那麼只有當目前 Selector 選擇路徑能到達該節點時，才會把它作為權威的最後嘗試。此時健康狀態仍是 dead，但真實撥號可以證明恢復，而且不會洩漏到其他成員或 `direct`。UDP 仍執行正常的存活性排除。最後嘗試服務會記一則限流 warning，每個群組 60 秒一則；預熱 peek 保持靜默。

UDP 在一般策略排序和 Score 比較前檢查組合後的路徑。一般節點與單跳折疊使用節點本身的承載能力。設定鏈和經群組出口的多跳路由要求前綴的每個實體跳點（包括入口）都支援隧道 TCP，且出口支援隧道內的 UDP。`block` 仍可被選為終止動作。Selector 的已選路徑無法使用時，只能走設定的 `final`。VLESS UDP/443 拒絕等目的地專屬策略仍會在准入時終止。見[經出口的 UDP](../reference/groups.md#經出口的-udp)。

## 策略語意

| 策略 | 執行時行為 |
| --- | --- |
| Selector | TCP 和 UDP 各維護一份選擇。健康過濾之前，依序尋找對應網路的執行時選擇、`group.default`，再找第一個成員；只有 tag 缺失或不是成員時才繼續往後找。沒有合格葉節點時，只執行顯式 `final` 或同葉 TCP 最後嘗試。原生 API 可寫 tcp、udp 或 both；Clash 寫 both，讀的是 TCP 投影。寫入 both 時一次驗證、原子發布。有效選擇依網路持久化。啟用 `interrupt_connections` 時，會關閉捕獲了該群組路徑的舊 transport owner，不只是刪掉 tracker。 |
| URLTest | 選擇最小的減半遞推移動平均，TCP 和 UDP 各存一份選擇，套用 tolerance 滯後，並在撥號和選擇查詢時 lazy 重算。真實選擇變化時可以呼叫 `InterruptCallback`。 |
| LoadBalance | 依宣告順序輪流使用合格成員。每個群組的 TCP 和 UDP 各有一個獨立的 `AtomicUsize` 游標。輪轉從不呼叫 `InterruptCallback`。 |
| Fallback | TCP 和 UDP 各自固定為宣告順序裡的第一個合格成員。 UDP 優先使用本群組符合條件的 TCP 選擇。 |
| Score | TCP 與 UDP 各自從熱池選擇一個合格葉節點；同一目的地反覆失敗時可避開現任。 |

群組中斷依連線建立時捕獲的已選群組身分或路徑，加上網路選擇，精確匹配 TCP/UDP owner。它不依目前群組成員或葉名稱重建匹配，也不依賴流 recorder 是否啟用。顯式選擇在發布前捕獲舊集合；回呼在同步 guard 之外執行，然後等待選中的網路確認關閉。選擇沒變就不會重撥。TCP 繫結 UUID、cancel 和 completion；UDP 繫結 token、generation 和 source view，並確認 backend 和 driver 已經退役。共享 XUDP 不會關閉其他 view 的 carrier，也不重放資料。選擇已經發布、但關閉確認失敗時可以返回錯誤，這不表示回滾。

同一已捕獲 owner 的並行 close 共用實際完成結果。退役失敗也由所有等待者繼承；不會僅因為已經處於 Closing 或 Failed 就報告 `Gone`。不存在或已被替換的 owner 仍是 `Gone`。自動中斷回呼只發起退役，需要確認的呼叫者等待該 owner 的 completion。

群組設定和執行時選擇是分開的。受限的原生 JSON Patch 依解析器記錄的來源位置，經既有協調器寫入 `.dae`，完整驗證後才執行真正的 reload。已接受的設定 revision 和磁碟檔案的 SHA-256 分別驗證，啟用前還會再查一次 revision。設定裡的 `icon` 只以驗證通過的 HTTP(S) URL 或 data URI 展示；至少 8 位元組長的 listener secret 值會被遮蔽。honk 不推測圖示，也不下載圖示。自動策略的固定成員只存在於目前 GroupManager 中，設定一啟用就失效。節點和 provider 的建立、刪除走另一套主檔案來源交易；修改既有條目仍用來源 PUT，見[API 參考](../reference/api.md#主檔案項目與-geodata-管理)。

`tcp_udp_affinity` 預設開啟。URLTest 和 Fallback 在競速或排序前，從篩選後的 UDP 候選中查詢 TCP 固定項或快取選擇。各群組獨立解析，UDP 固定項優先。預熱在截短清單前把合格的首選節點提前，不提交切換。

### Score 評分與生命週期

Score 在鎖定 UDP 前讀取 TCP 固定項或勝者。前景選擇可對齊 UDP 勝者，不計為晉升。預覽不會安裝投影池。UDP 探測回合仍採樣 RTT 並允許容錯移轉，但 TCP 選擇可用時抑制晉升。斷路、目的地迴避、重試和慢速連線限制仍然生效。

每個 Score 群組分別維護 TCP 與 UDP 分片。通過路徑與健康過濾後，只從熱池選擇一個葉節點。登記葉節點數為 `n` 時，容量為 `min(n, clamp(ceil(sqrt(n)) + 1, 4, 12))`。巢狀群組只提供目前的代表。同一葉節點、位址族與目的地在十分鐘內發生兩次目標故障後，後續請求降低該路徑的優先順序，不必更換整個分片的勝者。每個分片最多保留 256 筆目標鍵。

三次獨立的硬故障觸發斷路保護，退避從五分鐘倍增至最多六小時。到期後，TCP 只放行一次持有 60 秒租約的復原嘗試；UDP 使用來自同一來源的不同輪探測復原。復原需要兩次成功。共享載體的同一故障不重複計數；目標拒絕不會停用整條線路，用戶端斷線也不算節點失敗。已准入流量保留實際路徑與成員身分。TCP 建立失敗可在原期限內改試另一個合格葉節點一次，不推定 `final`，也不重送酬載。

一般探測只比較同一回合、來源、位址、authority 與方法的 RTT。挑戰者通常須連續兩回合比現任快至少 15 ms 或現任 RTT 的 20%，取兩者較大值。現任的有效載體壓力提示可將要求縮為一回合，但不降低門檻。滿池時一般替換有測量值的節點、`idle_timeout: 0` 時比較已測 TCP 撥號 RTT 也採用相同門檻。首輪掃描每回合最多探測兩個不同的直連冷節點，之後每五分鐘輪測一次。補空位、UDP 對齊、容錯移轉與回復不要求延遲優勢。

Score 依第一個實體躍點的主機劃分叢集，忽略連接埠。代理鏈歸入入口節點的叢集。Direct、Block 與主機不明的節點不屬於任何叢集。因慢速連線切換、啟動延遲試驗、容錯移轉或因封包遺失切換時，如果其他叢集最快的合格備選比同叢集最快備選多出的 RTT 不超過後者的 50% 與 40 ms 中的較大值，Score 優先選擇其他叢集。撥號晉升不受此偏好影響。

熱池已滿時，子群組代表與受 Canary 保護的位置不參與替換。優先替換允許移除的斷路或 UDP 資料探測失敗節點，即使是現任或首選；其他情況下保護現任與首選節點。未降級的冷節點在 RTT 不更高時可優先替換降級節點，也可替換占用至少三個位置的叢集中的節點，引進熱池尚無的叢集。後一種情況要求雙方叢集已知。每次替換後重新統計，其他情況仍採用一般速度門檻。

子群組因特定目的地暫時改道時，父群組會保留原來的位置。准入時重新檢查該位置與兩個節點的斷路狀態，並依實際使用的葉節點記錄回饋。

租約到期允許下一次嘗試。長連線只有在租約未被取代時才能結算，首次確認成功就釋放租約。已斷路的 TCP 節點連續三次試探無法判定（取消、拒絕、目的地或路徑失敗、未確認成功或放棄結算），或建立後發生一次 I/O 錯誤，就會重新退避。這只限制復原流量，不增加節點故障或目的地迴避計數。多群組准入回復、捨棄和明確關閉不計入。

熱池中的葉節點全部斷路時，TCP 的 `TrippedFallback` 依 `avoid`、待復原狀態與上次嘗試的時間戳記輪替葉節點。只有標記為 `fresh` 且已確認成功的嘗試才計入復原。同一葉節點累計兩次後即解除斷路保護並晉升為勝者。失敗時，Score 會設定 `recovered = 0`，輪替至下一個葉節點，不推進退避。

沒有可用熱節點時，每回合都可立即探測冷節點。一個合格的直連冷節點成功即可恢復替換。UDP 可替換斷路的直連節點；只要還有熱節點可用，TCP 就保留這些位置供實際連線試探。兩次重設之間的替換上限為熱池容量加二。僅依撥號測量的 TCP 遇到兩條獨立慢速連線後，可改試未測節點，一般撥號晉升仍須實測。

Score 優先使用實際 QUIC 結果，包括明確的失敗。沒有 QUIC 測量時才採用 DNS。若同回合有可用節點，可立即容錯移轉；若 QUIC 全部失敗，則不新增相對懲罰。這不會關閉一般 UDP 通路。通用控制命令分派器在切換網路時重設 Score 暫存狀態，排程的 ECS 重試不觸發重設。獨立的封包端點維護和嵌入式重新整理處理不在此範圍內。

只有活躍、未固定且使用探測的現任能要求比較。開啟親和時，若 UDP 與 TCP 首選節點相同或 TCP 固定至子群組，UDP 不重複提出要求。喚醒、換主、固定項變更或重新載入前的舊壓力不計入。每個網路的兩個位址族合計每 15 秒最多觸發一次要求。

載體取樣要求流量活躍且 ACK 有進展。傳送酬載的樣本最多累計 30 秒，不計僅接收期間的 ACK。每個視窗至少傳送 32 個封包，且傳送量達 4 KiB 或 32 個資料報。連續三個視窗各遺失至少三個封包、遺失位元組數非零且遺失率至少 5% 時回報壓力。Linux TCP 連續三個活躍樣本的傳送 MSS 大於零、小於 536 位元組且不超過通告 MSS（至少 1024 位元組）的一半時，也回報封包遺失壓力。間隔超過 10 秒會中斷連續計數；沒有活躍且獲確認的流量時，RTT 基準最多保留 120 秒，保活封包不延長有效期。

每個方向須在 1 至 8 秒的持續傳輸中累計至少 64 KiB。長時間停頓、孤立突發與保活封包不能證明持續傳輸速率。兩個方向各自回報完整視窗。Score 在連線結束時或經過 2 秒後的決策中確認慢速連線。引擎關閉或放棄觀察時撤銷該連線的計票。空資料報與連線結束不會產生速率樣本。兩條獨立慢速連線可觸發一次帶冷卻期的切換，即使沒有備選也會清除這次計數。晉升後進入 30 秒、至多五次准入的 Canary 觀察期；符合條件的硬故障才會回復，只有目標失敗時不回復。

Score 可在斷路前切換。最近 32 個已結算的業務結果至少有 8 個樣本且失敗比例達八分之一時，可觸發容錯移轉。120 秒內若 3 個不同 IPv6 主機沒有回應，可僅避開 IPv6；若 4 個不同 IPv4 主機沒有回應且近期沒有有效回應（TCP 為 10 秒），可切換勝者。只有 DataUdp 業務回應能恢復資料路徑的可信度。只有已接受上傳、沒有任何下載且上游先正常關閉才計為無回應關閉。多個網站遭到靜默攔截，也可能被誤判為出口故障。

各方向的峰值每 30 分鐘衰減一半。慢速門檻從 512 KiB/s 起，峰值達到 4 MiB/s 後取峰值的四分之一，最高 4 MiB/s。快速視窗清除該方向不晚於此視窗的慢速連線票，並撤銷同一連線在兩個方向尚未確認的慢速票。若 2 秒寬限期屆滿或連線結束後已經切換，延遲送達的回報不會撤銷這次切換。Remote 與 Direct 每條連線各保留最近 8 個已完成的視窗，Direct 的兩個方向共用這份紀錄。備選也慢或延遲試驗無定論時，暫停試驗 10、20 或 40 分鐘。同來源探測的共同 RTT 上升最多抑制即時流量校正 120 秒。除一般延遲晉升外，近期封包遺失證據可觸發切換；同回合實測的備選 RTT 不得高於現任的 1.5 倍與現任加 40 ms 兩者中較大的值。

速率達 512 KiB/s 但低於調高後的門檻時，若同方向在過去 30 秒內有快速樣本，則不累計慢速連線。在此區間，僅同一已知主機的兩條慢速連線不會觸發切換，第二個主機的慢速連線仍可觸發。低於 512 KiB/s 時兩項限制均不適用。

可比較的 TCP 中繼採用開啟連線的耗時，加上首次接受傳送至首次接受回應的時間，不計首次傳送前的閒置時間，也不使用預先建好的連線或經群組出口的開啟耗時。兩個端點退化，或至少四個端點的下四分位數過高，可啟動 30 秒、最多五個樣本的延遲試驗。僅在此試驗中，UDP 親和暫時跟隨仍可用的前任。無定論時回復計一次實際回復，不因來源網站緩慢而懲罰備選。

只有前景 TCP 中繼首次選路時能在未設定 `exit` 的 Score 群組中主動校準。根 Score 群組可設定 `check_url`。巢狀 Score 群組不能設定 `check_url`，所選路徑上的上層群組必須全是未設定 `exit` 和 `check_url` 的 Selector。未選取的同層分支設定出口不影響校準。固定到某個成員的自動群組不算 Selector。重試與備援不能重用校準票證。只從直接成員選取前兩名一般熱備與至多一名復原候選。相同目的位址族、主機及連接埠有近期基準時，最早第 32 次選擇可校準；有近期持續速率時，最早第 64 次可校準。單次保留兩秒，提交間隔至少 15 秒。勝者變更會使待決比較失效。三對延遲樣本或明顯的方向速率優勢可證明備選更好；復原必須驗證原問題，包括每個受限方向。

Native 與 Clash 回報試驗成功、失敗與取消次數。每條校準連線只在首次有效比較時計一次；前兩對有效延遲樣本計為成功，第三對依判定結果計算。尚無結論時，目前任期內的有效錯誤或未獲回應計為失敗，未得出結論的關閉、捨棄或任期失效計為取消。延遲試驗在判定或發生符合條件的故障時計一次，待決時被捨棄則計為取消，回復不重複計數。校準已計入業務連線，因此 `trial_starts` 維持為零。

#### 有條件的驗證結論

讀取不會初始化熱池或占用復原租約。涵蓋數反映不重複的合格葉節點及其熱池成員身分，不是全群組兩兩比較。已評估的熱候選全部處於熔斷退避時，`score_verification` 回報 `selected: null`、`next_action: Backoff`、`question: Recovery` 與 `wait_reason: Backoff`，並保留 `candidate_count` 與 `evaluated_count` 的實際計數。排名為空時仍保留最近的實際切換與 Canary 回復次數。保留勝者的重新載入只攔截舊輪次，不產生切換事件。詳見[群組 API](../reference/api.md#節點與代理群組)與 [Clash 相容檢視](../reference/api.md#score-驗證資訊)。

### URLTest 排名與滯後

延遲採減半遞推移動平均：

`next = (previous + sample) / 2`

第一筆樣本直接初始化平均值。這個演算法沿用 dae 的 `min_moving_avg` 語意：近期變化能較快體現，單次抖動不會成為既定值。

`SelectionNetwork::Tcp` 和 `SelectionNetwork::Udp` 各自保留勝者。TCP 用 TCP 探測的平均值；群組設定了自訂目標時，改用 `(member tag, check_url)` 的平均值。未命中親和選擇時，UDP 先用 `DataUdp`，再用 `DnsUdp`。僅當 `tcp_udp_affinity: false` 時，如果在目前位址族下，所有合格候選在這兩個域保留的移動平均值裡都沒有真實的 UDP 排名依據，就沿用 TCP 的選擇。僅由撥號失敗產生的合成樣本不會讓這個回退失效；真實樣本被歷史環狀緩衝區淘汰後，保留下來的排名依據仍然有效。所以有效的回退順序是 `DataUdp → DnsUdp → TCP`。

有效 tolerance 是 `max(configured tolerance, 1 ms)`，即 `group.tolerance.max(1)`。滿足下式時保留目前選擇：

`best latency + tolerance >= incumbent current measured latency`

目前選擇的基線在每次選擇時重新讀取，不保留勝出時的舊值，所以已經退化的現任可以被替換；這與 sing-box 的 `Select()` 行為一致。現任如果帶著未清除的失敗標記，即 strike，就跳過滯後，立即替換這個剛失敗的節點。

探測失敗只更新活性和冷卻，不產生合成延遲樣本，也不記排名 strike。只有連續兩次真實撥號失敗，才會追加一個不顯示的 10 秒合成佔位樣本，並記一次失敗 strike。單次瞬時失敗，也就是這條流量被重試 race 救回的那種，不留下任何選路狀態。連續計數只在真實撥號成功時清零，所以探測仍存活但撥號失敗的節點仍會繼續累積失敗。真實歷史和移動平均都保留，但帶有未清除撥號失敗 strike 的候選會排在所有未降級候選之後。strike 只有連續 `max(strikes, 2)` 次真實成功後才會清除，避免不穩定節點靠一次探測成功就重新排到第一。

真實流量也會直接回饋排名，但只對 TCP 生效。每個節點為自己新鮮的撥號延遲維護一個自引用 EMA，α=1/8，前 3 次撥號算預熱期。命中就緒連線池的撥號沒有網路往返，不計入。連續 3 次撥號慢於 `max(min(2×EMA, EMA+500 ms), 250 ms)`，在 `report_dial_latency` 裡寫作 `max(min(2×ema, ema+500ms), 250ms)`，就記一次失敗 strike 並觸發緊急探測。250 ms 的下限是為了避免目前選中的低延遲節點因正常負載抖動誤判，例如從 60 ms 變成 120 ms。探測的移動平均不受影響。誤報，也就是目標分佈變化而非節點變差，會自行恢復：緊急探測成功後，連續的探測成功會清除 strike。漸進式劣化仍由探測週期負責；UDP 劣化還是依探測週期加 `DataUdp` 流量閾值處理。

權威 URLTest 建立失敗保留既有的單輪前三名候選重賽。重賽的新 deadline 不會建立另一份原始 Score 業務，即使首輪在自己的 deadline 之後才結束。Score 所屬建立失敗則至多依序嘗試一個不同葉節點，在排名前排除失敗 `NodeId`，不要求普通評分先改選。只有首次選擇就是 `TrippedFallback` 時，`score_retry_dial_plan` 才允許重試使用 `TrippedFallback`。Score 兩次嘗試共享一個絕對建立 deadline 和實體撥號預算；規範解析保留 Selector 選擇，只允許首選真正經過的 final 群組邊，顯示名稱不授權備援。型別化本機拒絕、未通過 admission 時容量耗盡、取消和 generation 關閉均為終態；應用負載寫入後不重試。

群組的 `check_url` 會建立獨立的 TCP-only 存活性和延遲狀態，key 為 `(member tag, check_url)`。失敗只會從使用該目標的群組中排除該成員。Selector 群組忽略 `check_url` 並印出 warning。任何策略的群組在超過 `idle_timeout` 後都會暫停週期探測；未設定時使用健康層預設的 30 分鐘，`idle_timeout: 0` 讓群組在兩次選擇之間保持閒置且不會觸發逐次選路喚醒探測。經由未固定自動群組的真實選擇會立即喚醒其直接成員及實際遍歷到的自動子群組，而活躍的 `Selector`（或對應網路已手動固定的自動群組）絕不喚醒未選中的直接成員或未選中的子群組。Selector 目前選中的節點（TCP 與 UDP 選擇）、自動群組中手動固定的節點（含該群組的自訂 `check_url`）以及非內建 `final` 節點在所屬群組閒置時仍持續探測。在兩次完整週期之間，閒置恢復僅在所屬閒置自動群組於 IPv4 TCP 或可承載 UDP 的資料 UDP 上已無任何存活的非內建可達葉節點時才探測被暫停節點（略過 `DnsUdp` 與未選中的 `Selector` 成員），並在自訂 `check_url` 群組全員失效或固定成員失效時執行恢復。

## 巢狀代理群組與成員身分

`Group.groups` 指定子群組。每個子群組只貢獻一個候選：該子群組策略針對目前網路和位址族選出的葉節點。父群組將其作為一個成員排名或固定，不把所有後代合併進父策略。

解析受 `MAX_GROUP_DEPTH = 8` 和每次遍歷的 visited set 限制。建構階段還會對群組邊執行 DFS，切斷每條形成環的邊並印出 warning，防止異常群組圖阻塞選擇或內省。分配 eBPF outbound ID 和登記健康檢查時，都遍歷設定自身的群組圖（`honk_config::group_graph`），深度上限相同，也依路徑防環，但不切邊，所以被切掉的邊不會把葉節點挪到另一個 outbound 槽位；群組的閒置探測表則只記錄各群組的直接節點成員與直接節點 `final` 邊，讓巢狀子群組僅在實際遍歷到時才被啟用。

成員邊與顯式 `final` 邊使用同一個有界遞迴解析器。子群組策略沒有合格選擇時，
只沿自己的設定 final 繼續；父群組仍把該子群組視為已選成員。Final 鏈保留選擇鏈和
Score 歸屬。普通成員/展示清單不包含 final 邊；健康註冊、預熱發現、Score 成員
和 datapath 連通性使用包含 final 的可達集合。葉節點健康轉換會重算所有受影響
祖先的 alive slot，而不只更新首次對映到的一個群組。IPv6 健康位址族重試會先選
可用的普通 IPv4 代理路徑，再執行 final，業務目標位址族不變。缺失或成環的
final 仍然拒絕；這裡不重試傳輸錯誤或終態 packet rejection。

Selector 在候選展開和健康過濾前繫結具體節點或子群組成員；依名稱設定的預設選擇和 Clash 寫入在節點 tag 重複時，依宣告順序繫結第一個匹配的 `NodeId`；原生成員 ID 可選擇特定直接成員。服務選擇只對已選子群組執行 Apply，再檢查父群組健康條件；不預覽未選兄弟，也不要求子群組已提交的 Peek 必須先成功。TCP 與 UDP 的已選路徑不可用時，都只能透過其明確設定的 final 繼續選擇。候選保留來源子群組的引用，不再根據顯示 tag 反查身分。選中的自動策略子群組仍可在自己的成員範圍內選擇其他葉節點。唯一 TCP 葉節點的最後嘗試遍歷也遵守每一級 Selector 選擇，而顯式延遲測試仍可檢查全部成員以發現恢復。

展示和 API 輸出仍使用成員 tag；即使實體撥號落到更深的葉節點，實際選擇也會單獨保留具體節點或子群組身分：

| API | 返回內容 |
| --- | --- |
| `node_names_in_group` | 直接節點 tag 加子群組 tag |
| `leaf_node_names_in_group` | 該群組下可達且去重的真實葉節點 |
| `delay_test_members` | 每個有效成員一個 `(member tag, current leaf)` 對 |
| `selection_chain` | 從群組經已選子群組到葉節點的目前鏈 |

自訂 URL 探測會在每個週期重新解析 `delay_test_members`。子群組透過其目前選擇接受探測，但結果記錄在子群組 tag 下。因此父群組把子群組視為一個穩定成員，符合 sing-box RealTag 語意。

## 冷啟動 URLTest UDP 準備

只有沒有可用測量值的頂層 URLTest 計畫，才能準備多個 UDP transport。候選依絕對偏移 `0 ms`、`30 ms`、`80 ms` 啟動，之後每隔 `80 ms` 啟動一個，同時最多三個準備任務。絕對排程可以避免較早的慢任務把後面所有啟動時間一起推後。

第一個成功且仍然合格的候選勝出。出現勝者或到達 deadline 時，honk 會在 scheduler 返回之前中止並排空所有已啟動的 loser。隨後它再次檢查勝者資格，並在 endpoint 發布或傳送第一個應用封包之前提交協定狀態。只有已經觀察到的準備 `Err` 會影響流量健康。未啟動的任務、取消、已經變為不合格的成功結果，以及成功排空的 loser，都是中性的；排空時發現的已完成錯誤仍算已觀察錯誤，會計數。AnyTLS 用呼叫者自己的 provisional pool slot，所以 loser 不會發布 session。QUIC 協定建構 detached client，只發布最終勝者；loser client 連同它的推測任務一起關閉。

權威單節點計畫和冷啟動 URLTest 共用一個絕對的 transport preparation deadline：`max(10s, 4 × connect_timeout)`。它在前面的準備開始前就建立，覆蓋代理主機名稱解析、實體撥號 admission、協定／控制協商、stagger 等待、滿三個任務時的容量等待，以及最終勝者的 commit；到期後不再啟動新候選。此前的嗅探／路由，以及之後的 reply socket 建立、endpoint driver ready 和封包傳送，不在這段 deadline 之內，繼續依各自的生命週期或 I/O 上限處理。

## 健康狀態與探測

`AliveDialerSet` 使用節點 `NodeId` UUID 作為節點健康狀態、註冊、歷史、緊急觸發器與延遲集合的 key。顯示名只用於日誌和探測查詢，不是身分。每個節點有六個獨立狀態：三個域分別覆蓋 IPv4 與 IPv6。

| 失敗來源 | `Tcp` | `DnsUdp` | `DataUdp` |
| --- | ---: | ---: | ---: |
| 週期探測 | 3 | 3 | 3 |
| 真實流量 | 10 | 3 | 50 |

探測失敗和流量失敗各有獨立的計數器。探測失敗用 5 秒到 300 秒的指數冷卻。另有一個 `min(5s, check_interval)` 的恢復排程器，只檢查冷卻已到期的死亡域和位址族；深度退避的狀態仍依 300 秒節奏繼續探測，不會永久停掉。

週期檢查用 `Tcp`/IPv4 和 `DataUdp`/IPv4 的冷卻分別決定 TCP 探測和共享 UDP 探測的 admission。TCP 還在冷卻，不會阻止已經到期的 UDP 探測。派送時兩個條件都還沒出冷卻的節點不會建立 worker，留到後續週期再查。只做 TCP 的緊急探測只清除節點的 TCP IPv4/IPv6 冷卻，兩個 UDP 域的冷卻保留。

相較之下，Go 版 dae 用 TCP=1，一次短暫的探測丟包就會在 URLTest 選擇前把目前節點從候選集裡移出，繞過 tolerance 滯後。

死亡狀態通常需要連續兩次探測成功才能恢復。相關鏈路、位址或路由變化後，`notify_network_change` 會清除舊冷卻，把已死亡狀態的連續成功計數設為恢復閾值減一，並觸發探測，使一次新的成功即可驗證恢復。新註冊節點有 60 秒寬限期；其間非強制失敗會寫入記錄，但不計入死亡。健康狀態為每個節點、域和位址族保留連續的探測與流量失敗計數。

| 探測路徑 | 行為 |
| --- | --- |
| TCP | 透過節點向 `tcp_check_url` 傳送設定的 HTTP 方法；HTTP 探測不適用時，改成裸 TCP 連線。`ProxyHttpProber` 把 HTTP 的執行交給 outbound 的共享測量路徑。只有 `NodeRuntime::is_warm_or_stateless_for(WarmRequirement::Session)` 成立時才重用 runtime，否則探測結束後關閉 guarded cold runtime。只有成功的 warm-path RTT 會進入對應 TCP 位址族的狀態；setup 和目標交換失敗只更新 liveness/cooldown，不貢獻 latency，也不記 ranking strike。 |
| UDP 健康 | 透過節點的 packet path，向第一個 `udp_check_dns` 目標送出一個最小的 DNS query。它單獨檢查 `NodeRuntime::is_warm_or_stateless_for(WarmRequirement::Udp)`；這個 requirement 沒有預熱時，探測結束後關閉 guarded cold runtime。DNS 成功給兩個域各記一次成功，即使 HTTPS 目的地不支援 H3。兩項都成功時各取自己的 RTT。DNS 失敗給兩個域各記一次失敗；若 QUIC 握手成功，則只有 `DnsUdp` 失敗。死亡的域通常要連續兩次成功才恢復。第一次只解除冷卻，不發復活通知，也不寫入排名 RTT。實際流量收到回覆仍可立即恢復。UDP 探測不改變 TCP 健康狀態。 |
| Score QUIC 品質 | 排程選中的 UDP 探測可對設定的 HTTPS 目的地發起 ALPN 為 `h3` 的 TLS-in-QUIC 握手。其 `DataUdp` RTT 不計為業務成功或傳輸率樣本。 DNS 失敗時，成功的握手計入 `DataUdp` 的恢復進度。 |
| 依群組 URL | 用和全域 TCP 探測相同的臨時暖路徑計時，探測動態解析出的 `(member tag, current leaf)` 對。狀態是 TCP-only，連續三次失敗即死亡，冷卻和恢復規則同上，連續兩次成功才恢復。reload 時 `sync_group_check_urls` 替換有效的群組/URL 登錄表。 |

`has_udp_state(node)` 用來區分兩種情況：節點從沒觀察過 UDP，以及節點已被明確觀察為死亡。對普通 endpoint，終止性的 send/receive error，以及從未收到 reply 時的 idle expiry，會在 driver 捕獲到 terminal 的 per-flow Score outcome 之後回報 `DataUdp` failure。對來源共享協定，transport health 由 source owner 回報，每個繫結 endpoint 仍保留並結算自己的 Score reporter；匹配的 reply 屬於對應 endpoint，外來的 reply 沒有 flow Score owner。source 的 terminal event 會退役它的 endpoints，並把 terminal outcome 分派給這些流。

型別化 policy、size，以及 `PacketRejection::Capacity` 拒絕，對候選都是 terminal，但不影響 health 或 Score；CLI 呼叫方收到的是 capacity error，不是 `NotApplicable`。單包壅塞、已有 reply 之後的 idle expiry、主動退役、節點死亡取消和行程關閉，也都不影響健康。alive→dead 轉換會呼叫帶 `(NodeId, name)` 的控制面回呼，清除 pool connection 和 UDP endpoint。同族的另一個 UDP 域已經明確存活時，就跳過這個 UDP 域的死亡清理，避免被阻斷的 `:53` 探測把正常流一起清除。

每個節點最近一次真實 TCP 延遲樣本每 60 秒寫入狀態資料庫；啟動時只恢復不超過 24 小時的樣本。存活性不從快取恢復。合成的 10 秒佔位樣本帶標記，不出現在歷史裡，不進入移動平均，也不會當作最近真實樣本持久化。選擇降級由失敗 strike 計數負責，與佔位樣本無關。

- `src/alive/` API 包括 `register_node`、`notify_check_tcp`、`notify_check_dns_udp`、`record_dial_failure`、`report_dial_latency`、`notify_network_change`，以及套用 `HealthSignal` 類型流量與探測結果的 `apply_signal`。群組表和 `(member tag, check_url)` 狀態仍以名稱為 key，因為群組沒有 NodeId、成員可能是子群組，即 sing-box RealTag。
  `mod.rs` 負責 registry、閾值、探測退避和緊急觸發佇列。`store.rs` 負責逐節點健康狀態、集合和失敗計數。`health.rs` 負責訊號套用、恢復、回呼和連通性發布。`probe.rs` 負責 HTTP/raw-connect 的 `probe_node`，以及經 `dial_udp_transport` 的 DNS `probe_node_udp` 測量。`runner.rs` 負責健康檢查的 admission、取消和排空，並行探測週期，以及週期、恢復、緊急三種探測迴圈。`urltest.rs` 負責按群組的 `(member tag, check_url)` 探測 registry。`collection.rs` 負責 `DialerCollection` 的延遲、移動平均和撥號失敗追蹤。`latencies.rs` 用操作複雜度 O(1)、容量 10 的環狀緩衝區，測量的 `SystemTime` 提供真實 Clash 歷史時間。`last_real_sample()` 排除合成條目，避免儀表板顯示錯誤的 10000ms。

`honk-outbound/src/urltest.rs` 負責 HTTP 請求建構和測量，URL 解釋委託給
`honk-config::check` 的規範解碼器。core 和 generation URLTest 還共享顯式的冷
session 預熱，並在建立資源或回饋之前保留一個可以失敗的節點 admission；獨立工具呼
叫保留 handler 內部的 setup 和 CLI 外層的 deadline。請求使用不含憑證的 authority，
只保留非預設連接埠，去掉 fragment，原始路徑、查詢字串和點段照舊；只有查詢字串的 URL 寫
成 `/?query`。HTTPS 會驗證憑證並協商 `h2,http/1.1`，停用 server push。第一輪用
HEAD，第二輪用設定的方法，delay 測試是 HEAD；兩輪最終回應的解碼狀態都必須是有效
的 200–499。HTTP/1 會在同一輪內先讀取臨時回應標頭再讀最終回應，但不支援協定切換；
每輪回應標頭累計上限 16 KiB。HTTP/2 的回應標頭清單用同樣的上限。

HTTP/2 探測連線遇到第一個本機檢測到的協定錯誤就終止，避免後面的遠端 reset 掩蓋已
經拒絕的回應標頭錯誤、誤觸發首輪樣本回退。已取消流的記錄保留視窗是每輪超時的兩倍，
覆蓋兩輪請求的預算，遲到的合法 warm 流訊框仍可忽略。每次探測最多保留兩筆流記錄；完
成或取消時隨連線釋放，不等記錄過期。

報告值是第二輪熱路徑的 RTT，不含代理撥號、目標 TLS 和 session 準備。第二輪傳輸失
敗時可以返回已驗證的第一輪樣本；HTTP/1 要求沒有部分回應，HTTP/2 接受正常的
GOAWAY 或遠端 `REFUSED_STREAM`，畸形或部分回應仍然算失敗。冷可重用探測會關閉
guarded runtime，HTTP/2 driver 在完成或取消後停止。準備、撥號、TLS、HTTP/2 啟動
和每輪請求各有階段預算，core 保留連線超時。delay URL 留空時用
`https://www.gstatic.com/generate_204`。健康排程由 `alive` 負責，只有真實流量會
增加撥號失敗 strike；群組 delay 的並行上限仍是 10。API 返回的首輪預熱回退值不會作
為設定方法的 Score 證據發布；只有成功測得的第二輪才更新該方法的品質 cohort。

## UDP 候選資格

一般資料 UDP 候選確認承載能力後，依下列規則判斷健康狀態：

- `DataUdp` 存活或 `DnsUdp` 存活：可選擇。
- 兩個 UDP 域都明確死亡：排除，即使 TCP 存活。
- 從未記錄過 UDP 狀態：繼承 TCP 存活性。

路由 UDP 還會檢查相符健康域與代理健康位址族的實體跳點故障及有序前綴故障。前序各跳點的 TCP 必須健康。送達的回覆提供新的 UDP 路徑證據。主動復原需要明確設定同族 DNS 目標，移除原有路徑後便會結束。見[出口存活](../reference/groups.md#出口存活)。

## eBPF 連通性發布

eBPF 存活槽歸群組所有。一般群組依槽的健康域與位址族，對合格的可達葉節點狀態取 OR，並保留單葉節點 TCP 准入例外。帶出口的群組透過群組管理器預覽路徑資格。可達支援 UDP 的設定鏈的群組也會用這項預覽計算 UDP 槽。相關跳點、前綴及 Selector 變更會依已提交的槽編號重新計算受影響的路由 UDP 槽。預覽保留策略計數與試用預留。見[出站存活狀態](./datapath.md#出站存活狀態)。

reload 先把舊群組或新群組佈局需要的所有 slot 置為存活，讓轉換期 fail-open。發布新路由 generation 後，honk 再寫入精確的新群組快照。這樣群組重排不會繼承過時的 ordinal 狀態；精確發布中途失敗時，還沒填的轉換 slot 保持 fail-open，不會錯誤地把某個群組標成失效。

## 預熱與所有權

預熱有三個相互獨立的機制：

| 機制 | 候選與生命週期 | 保留資源 | 邊界 |
| --- | --- | --- | --- |
| 啟動預連線 | 僅在啟動時執行一輪；先取各群組目前選擇，再依設定順序。只有可池化裸 TCP 的代理節點合格。 | 向池中存入一條服務端裸 TCP 連線 | `'auto'` 最多選擇 8 個節點；`0` 關閉。它不持有策略 retention bit。 |
| Selector 固定 | 追蹤每個 Selector 的 TCP 設定選擇葉，包括不健康的顯式選擇；共享葉依 UUID 去重。UDP 預熱另依 UDP 選擇。 | TCP path 選擇的可重用 session（AnyTLS 或 VLESS H2/shared Mux.Cool）、一個 QUIC client/connection，否則一條服務端裸 TCP | 有效選擇變化會立即喚醒；10 秒週期修復遺失、已消費或已過期狀態。 |
| UDP 預熱集 | 需明確啟用；每輪對每個位址族重新選擇各群組 top `min(N, 3)` 的可重用 UDP 葉節點，再依 UUID 全域去重。 | UDP path 選擇的可重用狀態，包括 VLESS H2/shared/separate Mux.Cool pool，或一個 QUIC client | 最多同時 4 個預熱嘗試；行程保留集會重新排名並以 `4 × N` 為上限。 |

Selector 和 UDP ownership 是 reusable node runtime 上兩個互相獨立的 bit。
`WarmRequirement::Session` 跟隨 TCP path，`WarmRequirement::Udp` 跟隨 UDP path。
所以只有 UDP 的 VLESS pool 不會改變 direct-TCP warming 或 bare-TCP eligibility。
移除一個 owner 時，另一個 owner 仍可保留共享 pool；最後一個適用的 owner 釋放後，
才停止後續重用並排空資源。active 流不會被切斷，啟動預連線只往池裡放初始連線。

reload 時，設定沒變的節點把現有 `NodeRuntime` 轉給 replacement，包括 AnyTLS、
VLESS pool/source key 和 QUIC 狀態；設定變了的節點得到 fresh runtime。現有
outbound maintenance pass 會和其他 idle resource 一起回收未受 retention 的 idle
VLESS carrier，不建立新的 protocol timer。

原生探測固定成員到葉節點的 association 以及 generation owner，不推進策略狀態。實際的 TCP-connect、HTTP 和 TCP/UDP DNS 測量保留傳輸協定、用途、位址族和冷熱狀態；過期或取消的結果不發布新的健康狀態。探測、geodata 和共享下載使用設定的目標，不設位址或連接埠白名單。誰能寫設定、誰控制訂閱內容，誰就決定這些目標；provider 內容屬於可信的設定。探測仍然固定解析出來的 IP。參見[有界探測](../reference/api.md#有界探測)。

## 撥號 admission 預算

`max_concurrent_dials` 預設為 64，並為實體代理連線和協定握手各建立一個 generation-local semaphore。設定值會被啟動時算出的不可變行程級描述符 gate 限制。reload 可以改動替代 generation 的本地上限，但重疊的新舊 generation 仍共享同一個行程 gate。

Ready 池命中和已預熱 generation 傳輸上的邏輯流不佔額度。`block` 不會撥號；`DirectHandler::dial` 和其他實體連線一樣經過 `admit_physical_dial`。已經下放到資料路徑的直連流量，以及透過已標記的 HTTP 用戶端直連的 UI 下載，不使用這個 handler 的 admission gate。裸 TCP 池命中仍要執行協定握手，所以仍受撥號預算 admission。

每條 VLESS 實體 carrier 還要從啟動時確定的行程 carrier gate 取得 permit，reload
generation 和 DNS fork 共用這個 gate。permit 跨越 provisional、active、draining
和 idle carrier I/O，一直持有到 task teardown。這個全域 gate 就是權威邊界；
Mux.Cool 不再疊加逐節點兩 carrier 的限制。

## 相關文件

- [出站設計](./outbound.md)
- [控制面設計](./control-plane.md)
- [群組參考](../reference/groups.md)
- [全域參考](../reference/global.md)
