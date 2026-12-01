# 使用者空間網路堆疊

`embedded` 建置支援呼叫端移交的單佇列裸 IP TUN。單一堆疊使用共用擷取預算的一半；Linux 常駐程式仍使用固定的 384 MiB 總預算。裸封包不含 virtio 標頭，一律驗證檢查碼，不啟用分段卸載。必須關閉 NFQUEUE，不支援介面擷取、流量標記、Host 身分及程序或 MAC 規則。此設定不會建立 VPN 服務。

同一批封包共用一個接收時間戳記。`Stack` 提供以下接收介面。

| 呼叫 | 行為 |
| --- | --- |
| `receive(now, packet)` | 驗證檢查碼並回傳 `Rx`。WireGuard 使用這個入口。 |
| `receive_reported(packet, options, on_source)` | `ReceiveOptions::new(ingress_at, meta)` 提供接收時間與裝置中繼資料。驗證通過後，在更新協定狀態前呼叫來源回呼。`ReceiveReport` 區分已驗證的來源與協定接收結果，並提供新被動 TCP 連線的 `FlowId`。`with_context` 需要事先配置來源儲存空間。`with_realm` 提供半開連線的准入回呼，並在接收後恢復服務時鐘。 |
| `try_receive_realm_tcp(ingress_at, service_at, packet, on_source)` | 在未配置來源儲存空間的堆疊上，回呼可要求延後處理已驗證的完整 TCP 封包。回傳 `Err` 時保留原時鐘、收包計數與丟包計數。 |
| `reassemble_for_dispatch(ingress_at, service_at, packet)` | 由編號 0 的擁有者重組分片，再選擇傳輸層擁有者。重組完成的封包仍占用記憶體預算。 |

只有透明模式可採用裝置提供的檢查碼資訊。Endpoint 模式遇到 `RxMeta::VERIFY` 以外的中繼資料會回傳 `DropReason::Unsupported`。

AF_XDP TX 在同步批次結束、讀取佇列或歸屬、顯式喚醒及處理 CQ 時發布完整封包的描述符前綴。獨立傳送立即發布並喚醒。批次中止時保留已完成前綴的歸屬，直到實際 CQ 歸還。

實體 XDP 只在啟動時協商 TX 檢查碼中繼資料。同一 realm 的所有輸出佇列都必須實際繫結 ZeroCopy、宣告 netdev XSK TX 檢查碼能力並註冊 32 位元組前綴，實體及帶標籤的邏輯 MTU 也都必須容得下單一區塊，否則由堆疊計算完整檢查碼。各佇列與 realm 的 `XDP queue bound` 日誌會記錄宣告位元、註冊長度、生效狀態及回退原因。所有 TX 位址皆依前綴平移，Full 封包也會明確清除旗標。只有未分片的 TCP 資料和 UDP 資料包會要求補算 L4 檢查碼，IPv4 標頭檢查碼仍由軟體計算。Linux 6.12.0 與 7.2.5 的 veth Copy 僅在測試中驗證這套 ABI；上游 i40e X710 不宣告此能力，採用軟體路徑。Copy 測試不能認證具此能力的網卡或韌體。

即使 TCP/DNS 入口槽已滿，已就緒且非 53 埠的 UDP 流量仍可使用自己的佇列；新流量與 53 埠資料包仍須取得入口槽。關閉時先停止後續入列，再排空端點池。

每個實體本機擁有者有 256 個可重複使用的 UDP 回覆槽，待傳內容上限為 2 MiB。取消尚未領取的傳送會立即歸還額度；領取後取消不會重送。回程路徑已驗證的 Direct 與代理回覆（含空資料包）可直接寫入單一 UMEM 訊框。先前的 bulk 輸出和 UDP 分片優先；超過 MTU 的資料包仍在已計費的 CPU 訊框中產生首片。TX 生產者索引發布後才確認傳送，之後的喚醒錯誤不會提早歸還 CQ 資源。

Worker Remote TCP 的上傳借用原區塊，下載直接讀入已計費的 4 KiB 或 16 KiB 環形佇列區塊。持續讀滿批次區塊且額度足夠時，可升至 64 KiB。Worker 准入及 Direct 回退另預留單一 4 KiB 預讀區塊及其中繼資料、控制代碼，使寫入佇列已滿時仍可觀察首個回覆或 EOF。僅 TCP 堆疊實際接受的位元組列入交付。

XDP 傳送完整 MSS 的 TCP 新資料時，依約 1 ms 的速率額度選擇最多 32 個各自計算檢查碼的封包。權杖桶上限為 2 ms 的流量，至少可傳送一個封包。

## 獨立 TUN 多佇列

`host_facts: false` 支援 1 到 8 個佇列。多佇列使用一個非實體 realm，每個佇列各由一個 `PacketDriver` 驅動自己的 Stack。半開 TCP、待處理 UDP 與 ICMP 限額在 realm 內共享。每個佇列的 RX 緩衝區和 FIFO 均在啟動時向共用的 384 MiB 擷取預算預留空間。FIFO 按最大 IP 封包與中繼資料大小計費。實體 XDP 維持原本的 1 或 2 個擁有者。

未啟用 HostFacts 時，TUN 可從共用擷取預算為每個佇列配置一個 Direct TCP reactor，容量等於該佇列設定的 TCP 槽位數。只有內建 Direct 獲選且嗅探緩衝區為空時，佇列才接手已連線的上游通訊端。註冊遭拒時，共用中繼會沿用同一個通訊端。當預算無法涵蓋所有佇列時，整個裝置使用共用中繼。啟用 HostFacts 時，兩個 scope 都使用共用中繼。

一般 TUN 在啟動時協商成對的 USO4/6；核心拒絕這項選用能力時，兩個位址族都維持原有模式。一般 TUN 啟用 `udp_csum4` 與 `udp_csum6`：未分片 UDP 回覆在偏移 6 的檢查碼欄位填入虛擬標頭總和，不請求分段。分片、HostFacts 的兩個範圍、WireGuard 與 `udp_send_from` 仍使用完整檢查碼。實體 XDP 只有在 realm 已協商 TX 檢查碼中繼資料且封包符合條件時才要求補算，否則使用完整檢查碼。一般 TUN 或能直接產生輸出的 XDP Endpoint 佇列使用既有的 epoll 驅動符合條件的私有 Direct 通訊端，各流量共用佇列的接收緩衝區。註冊遭拒時，一般驅動程式沿用同一個帶標記的未連線通訊端，不重送已接受的資料包。

由佇列接手的 Direct 通訊端每輪最多處理 32 個邏輯資料報或 256 KiB。Linux 通訊端可選用 GRO：每一段各自保留對端並分別交付，末段可以較短。連續傳給同一對端的等長資料報可使用通訊端 GSO。核心拒絕分段時，同一通訊端會立即改以一般批次傳送，只提交尚未接受的資料報。一般 TUN 協商成功後，Direct 回覆可將同一流量已備妥的資料報直接裝入一個已計費訊框，不等待湊批。較短的非空末段結束該批；空資料報及超長資料報沿用原路徑。以實際接受的資料報計數，不改變 XDP 完成歸屬。

實體 XDP 與多佇列 TUN 都按用戶端的標準化 IP 位址和 UDP 來源埠選擇擁有者。同一用戶端來源埠送往不同目的地時，封包和回覆都由同一擁有者處理。

單佇列可選用獨立 HostFacts scope，且維持單一來源讀取者。獨立 DNS 在 plain scope 學習，多佇列分片共用同一個 plain DNS 範圍。請參閱 [TUN 資料路徑](./datapath.md#linux-tun-endpoint)。

完整的協定、記憶體與排程設計請參閱[英文版](../../en/design/netstack.md)。
