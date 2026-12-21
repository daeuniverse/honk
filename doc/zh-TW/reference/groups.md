# 代理群組參考

`group { ... }` 設定代理群組及其成員選擇規則。每份設定最多可定義 250 個頂層使用者群組；更高的路由序號由 ABI 保留。

## 快速開始

```dae
group {
    hk {
        filter: subtag('airport') && name(keyword: 'HK')
        policy: score
    }

    jp {
        filter: subtag('airport') && name(keyword: 'JP')
        policy: score
    }

    proxy {
        filter: group('hk', 'jp')
        policy: selector
        default: 'hk'
    }
}
```

自動群組推薦使用 `policy: score`（[Score v2](#score-策略)）：無需調參，依真實 TCP/UDP 流健康、慢速連線與目的地故障動態選路；手動切換子群組使用 `policy: selector` 搭配 `default:`。從 `dae` 或舊版 `honk` 遷移：`policy: honk` 會被拒絕（改用 `score`）；`min` 與 `random` 不受支援（告警並退回 `selector`），`min_moving_avg` 等同於 `urltest`（建議改用 `score`）；`fixed(0)` 對映為 `selector` 且忽略索引（改用 `selector` + `default:`）。

## 完整選項範例

下例展示可選的依群組欄位以及舊版 `dae` 策略別名（`min_moving_avg`、`select`）：

```dae
group {
    hk {
        filter: subtag('airport') && name(keyword: 'HK')
        filter: name(regex: '^Hong Kong ')
        policy: min_moving_avg
        check_url: 'https://probe.example:8443/check,192.0.2.10,2001:db8::10'
        icon: 'https://example.com/icon.svg'
        tolerance: 50
        idle_timeout: 1800
        interrupt_connections: true
        final: direct
    }

    proxy {
        filter: group('hk')
        filter: name('backup')
        policy: select
        default: 'hk'
        final: direct
    }
}
```

## 欄位

| Key | 預設值 | 含義 |
| --- | --- | --- |
| （子節名） | 必填 | 在路由和 API 中用作出站的群組 tag；內部欄位為 `name`。 |
| `policy` | `selector` | 成員選擇策略；接受的拼寫見[策略](#策略)。 |
| `filter: name(...)` | `[]` | 依節點名稱選擇節點；結果存入 `filters` 和 `nodes`，符合的項目由解析器解析為節點 UUID。 |
| `filter: subtag(...)` | `[]` | 依產生節點的訂閱目前的 tag 選擇節點；結果存入 `filters` 和 `nodes`，tag 來自訂閱項目，見[內部模型](./subscription.md#內部模型)。 |
| `filter: group(...)` | `[]` | 把巢狀群組 tag 加入 `groups`；接受逗號分隔的引數和豎線分隔的 tag。 |
| `default` | `null` | `selector` 的初始或備援成員 tag。 |
| `final` | `null` | 群組策略沒有合格選擇時使用的目標，見 [`final`](#final)。 |
| `exit` | `null` | 實驗性。在選定路徑的末端加入一個[支援隧道撥號的代理節點](./nodes.md#鏈式節點)。該跳不支援 VLESS 的 TCP 多工或依網域名稱探索 ECH 設定。見[多跳 UDP 路徑要求](#經出口的-udp)。明確指定的 `block` 仍是終止動作。 |
| `check_url` | `null` | 給非 Selector 策略用的依群組 TCP 健康檢查目標，見 [`check_url`](#check_url)。 |
| `tolerance` | `50` | URLTest 切換門檻，單位為毫秒，見 [`tolerance`](#tolerance)。 |
| `idle_timeout` | `null` | 群組連續多少秒沒有被選用後暫停成員探測，見 [`idle_timeout`](#idle_timeout)。 |
| `interrupt_connections` | `false` | 選擇變化時關閉受影響的使用者態傳輸，見 [`interrupt_connections`](#interrupt_connections)。 |
| `tcp_udp_affinity` | `true` | UDP 優先使用本群組符合條件的 TCP 選擇，見 [`tcp_udp_affinity`](#tcp_udp_affinity)。 |
| `icon` | `null` | 原生群組讀取傳回的群組圖示，見 [`icon`](#icon)。 |
| —（`check_interval`，dae 中不可設定） | `null` | 依群組的間隔欄位，單位為秒。目前的執行時不讀取該欄位，而使用全域間隔。 |
| —（`id`，dae 中不可設定） | 隨機 UUID | 欄位缺少時產生的內部群組識別碼。 |

本文區分三個詞：健康檢查是代理群組週期性執行的檢查；延遲測試是透過 API 或介面按需觸發的測試；探測是一次測量，前兩者都由探測組成。

### final

群組策略沒有合格選擇時使用的目標；巢狀時同樣生效。

取值是節點、群組、`direct` 或 `block`。預設 `null`，也就是沒有設定 final 目標；內部欄位為 `final_outbound`。

未知目標會使設定在啟動或 reload 時以 `invalid-group-final-target` 被拒絕。`final` 節點仍受健康檢查約束。繞回自身的 `final` 路徑不選擇任何節點，也不會退回 `direct`。

```dae
group {
    hk {
        filter: name('HK')
        final: direct
    }
}
```

### check_url

給非 Selector 策略用的依群組 TCP 健康檢查目標。

該值取 HTTP(S) URL；沒寫協定的目標按 HTTP 處理。URL 後面可以接逗號分隔的 IPv4 或 IPv6 字面位址，這些位址使用 URL 的連接埠，並先於 DNS 傳回的位址嘗試；無效的項目會被忽略。

預設 `null`。

不要在 Selector 上設定：honk 只記一條 warning，從不探測這個 URL。但 Selector 的 TCP 選擇仍會讀取該 URL 的健康狀態，未探測即視為健康，於是 TCP 健康檢查不再約束該群組。該 key 不影響 UDP。

```dae
group {
    hk {
        filter: name('HK')
        policy: urltest
        check_url: 'https://probe.example:8443/check,192.0.2.10,2001:db8::10'
    }
}
```

### tolerance

另一個 URLTest 成員的延遲要低出多少毫秒，群組才切換過去。

只接受純整數，例如 `tolerance: 50`；`50ms` 無效。有效下限為 1 ms。

預設 `50`；dae URLTest 群組未明確設定時，繼承 `global.check_tolerance`。

URLTest 群組會保留目前成員，直到另一個成員的延遲比它低出 `max(tolerance, 1 ms)`。目前成員沒有新的測量值，或近期有失敗時，不享有這份保留。

```dae
group {
    hk {
        filter: name('HK')
        policy: urltest
        tolerance: 50
    }
}
```

### idle_timeout

群組連續多少秒沒有被選用後暫停成員探測；作用類似 Clash 的 `lazy`。

只接受純秒整數，例如 `idle_timeout: 1800`；`30m` 無效。`idle_timeout: 0` 讓群組在兩次選擇之間保持閒置且不會觸發逐次選路喚醒探測，它不是連線逾時。

預設 `null`，此時使用 1800 秒。

自動策略群組在第一次被選中之前保持閒置，之後只要連續 `idle_timeout` 秒沒有流量選中它，就再次轉入閒置。閒置期間暫停直接成員的週期探測，下一次未固定選擇時恢復（實際遍歷到的自動子群組按需喚醒）。

活躍的 `Selector` 或對應網路已手動固定的自動群組絕不喚醒未選中的直接成員或未選中的子群組。群組閒置時仍保持週期探測的只有三類：Selector 目前選中的節點（TCP 與 UDP 選擇）、自動群組中手動固定的成員（含該群組的自訂 `check_url`），以及非內建 `final` 節點。選擇或固定切換到被暫停的節點時，會立即探測該節點。當節點所屬的全部自動群組均閒置且沒有任何群組固定持有該節點時，其週期探測暫停。完整週期之間，只有所屬閒置自動群組在 TCP、資料 UDP 或自訂 `check_url` 上已無任何存活成員時，才對被暫停節點執行恢復探測。

```dae
group {
    hk {
        filter: name('HK')
        policy: urltest
        idle_timeout: 1800
    }
}
```

### interrupt_connections

選擇變化時，依擷取的群組身分和網路關閉受影響的使用者態傳輸。

該值接受 `true`/`false`、`yes`/`no`、`on`/`off` 或 `1`/`0`，不區分 ASCII 大小寫。上述取值以外的值會使設定被拒絕。

預設 `false`。

這會退役傳輸，而不只是移除追蹤記錄；共享 UDP carrier 保留未受影響的檢視。LoadBalance 輪換從不關閉連線。只有真正發生選擇變化的網路受影響，並依既有流量擷取的群組路徑比對，不用目前的葉節點清單倒推。

```dae
group {
    hk {
        filter: name('HK')
        interrupt_connections: true
    }
}
```

### tcp_udp_affinity

URLTest、Fallback 和 Score 為新的 UDP 流量優先選擇目前的 TCP 成員，即使其他成員的 UDP 延遲更低。只固定 TCP 時可跟隨該成員；手動固定 UDP 一律優先。Selector 和 LoadBalance 忽略此項，巢狀群組各用自己的設定。這不保證公用 IP 相同，也不會移轉現有連線。

該成員必須支援完整的 UDP 路徑並通過健康檢查。URLTest 跳過因失敗而降級的成員，命中時不進行冷啟動競速。Score 仍遵守斷路、目的地迴避、重試和慢速連線冷卻限制。無法跟隨時依原本的 UDP 策略選擇。預熱也優先考慮符合條件的成員。

在群組內設定 `tcp_udp_affinity: false` 可恢復原本的行為：Fallback 和 Score 各自維護 TCP 與 UDP 勝者，URLTest 僅在沒有 UDP 排名依據時沿用 TCP。預設值為 `true`，嚴格布林值寫法與 `interrupt_connections` 相同。

### icon

原生群組讀取傳回的群組圖示。

該值取帶主機名稱且不含認證資訊的絕對 HTTP(S) URL，或 data URI；最多 2048 個字元，不能含空白。

預設 `null`。

不符合上述格式的值會使設定被拒絕。原生群組讀取會遮蔽至少 8 位元組長的 listener secret 值，不推測圖示。

```dae
group {
    hk {
        filter: name('HK')
        icon: 'https://example.com/icon.svg'
    }
}
```

## 策略

| 規範名 | 接受的 dae 拼寫 | 行為 |
| ------ | --------------- | ---- |
| `selector` | `selector`、`select`、`fixed`、`fixed(0)` | TCP 和 UDP 各自維護執行時選擇：先看對應網路的選擇，再看 `default`，最後取第一個現存成員，全部在健康過濾之前決定。健康狀態不會把有效選擇換成兄弟成員；選擇可以是直接節點，也可以是巢狀群組 tag。 |
| `urltest` | `urltest`、`min_moving_avg`、`min_avg10`、`min_last_delay` | 選擇減半移動平均 `(prev + sample) / 2` 最低的存活成員；近期失敗尚未恢復的成員排在其他成員之後。`tolerance` 限制切換。UDP 優先使用本群組符合條件的 TCP 選擇。 |
| `loadbalance` | `loadbalance`、`roundrobin`、`round_robin`、`balance` | 對存活成員輪詢；每個群組以及 TCP/UDP 網路各有獨立計數器。連向同一目標的相鄰連線會從不同節點出去，TCP 與 UDP 也各自輪換，因此把 session 繫結到用戶端位址的服務會斷線：登入狀態失效，Cloudflare 會重新要求驗證其放行狀態。需要穩定出口時改用 `urltest` 或 `score`。 |
| `fallback` | `fallback` | 固定第一個存活成員，直到它失效或 UDP 改用另一個合格的 TCP 成員。 |
| `score` | `score` | TCP 與 UDP 各自從熱池選擇一個合格葉節點；同一目的地反覆失敗時可避開現任。 |

策略名稱不區分 ASCII 大小寫。解析器比對前會去掉任何括號字尾，因此 `fixed(0)` 也可以用。無法辨識的策略會當作 `selector` 處理，診斷資訊會註明群組名稱；舊策略名 `honk` 明確無效，必須改用 `score`。

直接成員的順序來自節點清單，與過濾器行和引數順序無關：`filter: name(backup, primary)` 不會把 `backup` 排到前面。巢狀群組排在全部直接成員之後，依 tag 的書寫順序排列。這個順序決定 Selector 的首個成員、Fallback 優先順序和 LoadBalance 輪換順序。

要明確指定 Fallback 優先順序，把每個節點放進單獨的子群組，再依序列出這些子群組：

```dae
group {
    primary-only {
        filter: name('primary')
    }
    backup-only {
        filter: name('backup')
    }
    preferred {
        filter: group('primary-only', 'backup-only')
        policy: fallback
    }
}
```

未命中親和選擇時，TCP 依 TCP 探測延遲排序；設定了 `check_url` 時，依該群組的 `check_url` 探測排序。UDP 先依資料 UDP 探測延遲排序，其次依 DNS UDP；沒有 UDP 測量值的成員排在最後，不會借用它的 TCP 延遲。`check_url` 不提供 UDP 測量值。

選擇缺少，或者選中的成員已不屬於該群組時，才退回 `default` 或宣告順序裡的第一個成員。選中的成員沒有合格葉節點時，TCP 和 UDP 都不會改選兄弟成員：只能繼續執行明確設定的 `final`，或下述針對同一葉節點的 TCP 最後嘗試。選中的巢狀群組仍執行自己的策略，因此 URLTest 可以在該子群組內部挑另一個葉節點。

選中的子群組會先解析自己的明確 `final`，然後向父群組傳回空結果。父群組不會改選其他 Selector 兄弟成員，也不會重試終態的協定拒絕。IPv6 目標仍會先嘗試經 IPv4 代理健康狀態可達的普通已選葉節點，之後才走 final 路徑。

UDP 選擇及 Score 比較要求路徑合格且健康狀態相符。僅啟用 TCP 的節點（例如未啟用 UoT v2 的 VMess）只要符合路徑對 TCP 跳點的要求，且出口能封裝 UDP，就可以成為[多跳 UDP 路徑](#經出口的-udp)的一部分。已啟用 UoT v2 且網路允許 UDP 的 VMess 也可作為符合這些條件的出口。Selector 的已選路徑無法使用時，只能走設定的 `final`。內建 `block` 和針對特定目的地的 UDP 策略拒絕仍是終止動作。

不同節點共用同一個顯示 tag 時，依名稱指定的預設選擇和 Clash 寫入會在健康過濾之前，繫結群組內宣告順序裡第一個符合成員的 `NodeId`。原生 API 的成員 ID 可以直接選中某個直接成員。健康狀態不會把任何一個選擇改到同名的健康節點上。依名稱指定的 `final` 節點同樣繫結設定裡第一個符合的宣告，不會被健康的同名節點替換；選擇和 `final` 節點的健康註冊使用同一個身分。

群組只有一個葉節點、沒有設定 `final`，而 TCP 健康狀態排除了這個節點時，honk 仍可把它當作最後嘗試，但目前 Selector 的選擇路徑必須能到達它。這不能繞過選中的空子群組，也不表示退回 `direct`。節點保持失效，直到真實流量或探測讓它恢復；UDP 仍依正常規則排除失效成員。走到這種最後嘗試時，honk 會記錄限流 warning，每個群組每 60 秒一條。

每個已設定 Selector 的代理葉節點都維持預熱。解析巢狀選擇後，honk 會依葉節點協定保留可重複使用的多工 session、QUIC client 或一條到伺服器端的裸 TCP 連線；`direct` 與 `block` 不需要預熱資源。Selector 的固定預熱跟隨 TCP 選擇，UDP 預熱集使用 UDP 選擇。

原生 `PUT /api/v1/groups/{groupId}/selection` 用直接成員的 `member_id` 更新選擇，`network: "tcp"|"udp"|"both"` 必填。`both` 會一起驗證、原子發布，只寫 TCP 不會改變 UDP 固定項，但可影響自動 UDP 選擇。Clash 寫入對映為 `both`，`now` 明確顯示 TCP 選擇。兩者共用 `control/reload` owner、依網路分開的持久化和預熱回呼。依網路的選擇在 reload 和持久化後仍然保留，中斷只在真正關閉後確認。自動代理群組可以在執行時固定成員；下次設定啟用，或透過 DELETE 請求清除固定成員時，固定失效。

群組 PATCH 依解析器記錄的來源位置，改寫可寫的 `.dae` 檔案裡的 `policy`、`name`（跨來源改名）、靜態直接成員（`member_ids`）、`default`、`final`、`exit`、`tolerance`、`idle_timeout`、`interrupt_connections`、`tcp_udp_affinity` 和 `check_url`。其他原文字元組保持不變。改動仍會經過完整驗證、持久寫入和真實 reload；寫入完成不等於啟用成功。

請求必須帶針對群組 ETag 的強 `If-Match`，並獨立於來源檔案 hash 驗證。寫入後啟用被拒絕時，磁碟內容不會復原。`icon` 與動態 `filter` 運算式仍需在設定或來源編輯器裡修改。詳見[原生群組控制](./api.md#節點與代理群組)。

### URLTest 冷啟動

未命中親和選擇時，在任何成員有延遲測量值之前，路由到 URLTest 群組的連線會讓多個成員 race，採用最先連通的一個。TCP 最多啟動三個成員，間隔 200 ms。UDP 在 0、30、80、160 ms 依序啟動成員，之後每隔 80 ms 再啟動一個，同時最多三個，並在勝出者確定前不傳送應用資料。巢狀在其他群組中的冷啟動 URLTest 群組只貢獻一個成員，不參與 race。

### Score 策略

`policy: score` 啟用 Score v2，不需 feature 或調校參數；省略策略仍選擇 `selector`。TCP 與 UDP 分別維護勝者。實際流量可在斷路前觸發切換。同一目的地反覆失敗時可改走其他成員，不表示整條線路已失效。

少量新 TCP 中繼連線可能選擇其他直接成員進行校準。UDP 不主動校準。即使 `tcp_udp_affinity: true`，TCP 與 UDP 也可能暫時使用不同出口位址；分流比例不固定，不保證工作階段綁定。

一般探測比較 RTT；`idle_timeout: 0` 時 TCP 改用實際新連線的 RTT。晉升後進入短期 Canary 觀察，硬故障可回復到仍合格的前任。手動固定成員不會產生切換紀錄。門檻、復原及熱池上限見[生命週期](../design/groups.md#score-評分與生命週期)。

[原生群組詳情](./api.md#節點與代理群組)回傳實際切換、回復次數，以及葉節點的探測 RTT、連續失敗數、各方向速率與避讓目標數，不列出業務目的地。Clash 保留自動 `url_test` 型別與唯讀 `scoreVerification`。

## 宣告

每個群組都是 `group { ... }` 中的命名子節。同名宣告不會合併，以最後一份為準。不要在包含檔案裡重複宣告同一個群組來擴充它。

`filter:` 項目累加。其他 key 都以最後一次出現的值為準，較早的無效值不會被檢查。

## 過濾解析

1. 單獨的 `group('tag')` 行把巢狀 tag 加入 `groups`，不作為節點述詞求值。巢狀 tag 可以貢獻該群組目前策略選出的葉節點。包含其他述詞或尾隨文字的 `group(...)` 行會被忽略並回報診斷資訊；如果群組內只有這一條過濾器，該群組的成員為空。
2. `name(...)` 比對 `Node.name`。`subtag(...)` 把 `Node.subscription_id` 對映到目前訂閱 tag 並比對該 tag。普通引數是精確比對，`keyword:` 是子字串比對，`regex:` 使用 [Rust regex 語法](https://docs.rs/regex/latest/regex/#syntax)。比對區分大小寫；同一述詞中的多個引數互為替代選項。正規表示式無效時，honk 忽略該過濾器行；其他過濾器行仍可提供成員。
3. 同一行中由 `&&` 連接的述詞依 AND 求值。在述詞前加 `!` 會對其取反。不同的 `name(...)` 與 `subtag(...)` `filter:` 行之間依 OR 求值；單獨的 `group(...)` 行只加入巢狀候選。
4. 每次訂閱重新整理後都會重建過濾後的成員關係。因此訂閱來源變化後，即使節點 UUID 沒變，舊的成員關係也不會留下。
5. 既沒有節點過濾器也沒有巢狀群組的群組會接收目前全部節點。明確的 `group()`、空過濾器、空巢狀群組或訂閱重新整理後變空的過濾器均不選擇節點。這些空結果在 JSON/YAML/TOML 序列化、重新解析和重新整理後仍然保留；有效的同層過濾器繼續依 OR 提供候選，`final` 保持獨立。

honk 會忽略無法解析的過濾器，並在診斷中註明它在群組內節點過濾器中的序號；只有非空的獨立 `group(...)` 行不參與計數，混合述詞行仍參與計數。`group()` 會產生 `empty-subgroup` warning。需要全部節點時請刪除過濾器；明確的 `group()` 目前不選擇任何節點。注入的 `direct` 與 `block` 是出站，不是節點池成員：無過濾器的群組、`keyword:`、`regex:` 和 `subtag(...)` 都不會選中它們，只有依名稱寫出的過濾器才會收入，例如 `filter: name(direct)`。

```dae
group {
    paid-nodes {
        filter: subtag(paid, regex: '^premium-') && !name(keyword: 'Expired')
    }
    named-nodes {
        filter: name('primary', 'backup')
    }
    literal-names {
        filter: name('a&&b', 'a,b', 'keyword: HK')
    }
    provider-only {
        filter: subtag('paid') && !subtag('expired-provider')
    }
}
```

值含 `&&` 或 `,` 時應加引號，例如 `name('a&&b')`。`name(keyword: 'HK')` 比對子字串，`name('keyword: HK')` 則只比對名稱恰好為 `keyword: HK` 的節點。

內嵌節點等沒有目前訂閱 tag 的節點永遠不比對 `subtag(...)`，因此會比對 `!subtag(...)`。只允許訂閱節點時，再加一個正向 `subtag(...)`。

巢狀群組建議寫成 `group('hk', 'jp')`，也可以寫 `group(hk|jp)`。引號在這裡不保護 `|` 和 `,`：`group('hk|jp')` 仍會加入兩個群組，並產生 `legacy-quoted-list`。重複的 tag 會被去掉。

## 巢狀代理群組

巢狀 tag 必須指向已宣告的群組；未知 tag 會使設定在啟動或 reload 時以 `invalid-nested-group-reference` 被拒絕。群組管理器建圖時會刪除每條構成環的邊並記錄 warning。巢狀選擇深度上限為 8。每個巢狀群組貢獻其自身策略選出的單一葉節點，因此每次撥號最終都會解析到一個節點。

面向 Clash 的群組輸出保留成員 tag：`all` 欄位列出直接節點名稱和巢狀群組 tag，而不展開巢狀群組。面向葉節點的健康狀態與連通性遍歷會展開這些 tag 下的實際節點。

## 出口

帶 `exit: E` 的群組把選中的葉節點當作一條路由撥號：先是葉節點，再從最內層的群組往外，依序經過選中路徑上每個群組的出口。

- 一般路由要求葉節點可選、各出口可達，而且節點之間的路徑可用。即使子群組傳回 `final`，父群組也會檢查整條路徑。Selector 不會切換到未選取的同層成員。沒有可用路徑時才採用設定的 `final`；`block` 是終止動作，不會連線到出口。根群組只有一個 TCP 葉節點且沒有 `final` 時，仍可在已選路徑上做原有的最後一次嘗試。
- [出口存活](#出口存活)區分節點故障和通往該節點的路徑故障。新建 TCP 連線經確認後，建立連線的時間只計入最外層出口，涵蓋應用程式交換資料前的各跳。
- 共享下載（訂閱、geodata、外部 UI）與使用 TCP、DoT、DoH 或代理 UDP 的 DNS 上游走路由的 TCP 串流。DoQ 和 DoH3 必須選到合格的節點，見 [DNS 出站選擇](./dns.md#出站選擇)。
- 探測、延遲測試和群組上顯示的延遲只測量葉節點。flow 和 DNS flow 回報選中路由時捕獲的葉節點；Clash 連線鏈還列出路由的各跳。
- `final: direct` 合併為單一出口時，原生 TCP 和 DNS 撥號記錄的 `selection_path` 以內建 `direct` 成員結尾，`leaf_node_id` 和 `leaf_node_name` 標識實際撥號的出口。健康狀態和 Score 重試排除仍使用該出口。Clash 連線鏈依序列出出口、`direct` 和各群組。
- 若加入的出口與前一跳相同，不會重複撥號。不相鄰的同名出口仍算單獨的一跳；葉節點本身的設定鏈維持不變。
- 驗證拒絕超過四跳的路由。它沿用選路的上限：巢狀最多八層，同一路徑上每個群組只進入一次，`final` 只取第一個同名節點。驗證比選路更嚴格：它走訪未切斷循環的群組圖，從每個宣告的群組出發，包括被後面同名宣告取代的群組。群組內沒有葉節點時，也計入它經過的各個出口；因此它可能拒絕選路永遠不會撥出的路由。

### 經出口的 UDP

- 多跳 UDP 路由遵循[鏈的載體和出口要求](./nodes.md#鏈式節點)。折疊成單一節點時保留其原生 UDP 和來源共用能力；明確指定的 `block` 仍為終止成員，不建立載體。
- UDP 選擇會檢查選定的葉節點與封裝封包的出口、前序實體跳點的 TCP 健康狀態，以及相符的 UDP 跳點和前綴健康狀態。代理可以在未經獨立直連探測的情況下擔任出口，既有健康狀態與確認的路由故障仍會限制其資格。自動策略可以選擇其他合格成員，Selector 的已選路徑無法使用時，只能走設定的 `final`。
- 由群組出口組成的多跳路由，每條流都會開啟自己的 UDP 傳輸。honk 在繫結流時檢查選定的路徑。傳輸接手第一個資料報前，如果選定的路徑改變，honk 會取消這次傳送，折疊成單一節點的路由也適用。一旦寫入端已接受部分位元組或接手資料報，就可以在原有期限內完成這次傳送。UDP 預熱以可重複使用的節點傳輸為對象。
- 能定位到實體代理的故障，依該跳執行的操作計數，分別統計承載位元組串流和封裝 UDP。下一跳連線被明確拒絕時，故障計入截至該跳的有序前綴。同一範圍和健康位址族累計 50 次符合條件的獨立 `DataUdp` 失敗後，該範圍便無法使用。共用故障在同一範圍只計一次。原因不明的斷線會終止受影響的流量。最終目的地拒絕、本機拒絕與取消對路由 UDP 的健康計數保持中立。
- 實際送達的回覆為經過的路徑提供成功證據。準備或提交載體、送出資料報、收到 TCP 回應都不會更新 UDP 復原證據。`A → E` 的前綴故障與 `B → E` 和直接連線到 `E` 各自獨立。資格依實際使用的代理健康位址族判斷，包括對 IPv6 目的地照常退回 IPv4 健康狀態的情況。

### 路由數量

只有選中候選時才組裝路由，每個 generation 最多快取 4096 條路由；超過上限時，撥號仍會組裝路由，只是不快取。一個設定能產生的路由數量不隨設定規模線性增長：巢狀的出口群組會相乘。三層各 n 個群組，相鄰兩層全部互連，最底層共用一個葉節點，就會產生 n³ 條不同的路由。

執行階段的快取不是健康記錄的數量上限。honk 依實體路徑前綴、健康域與位址族記錄回應順序，避免較晚抵達的失敗覆蓋較新的成功證據。發布新設定或替換群組管理器時，會清除只有成功證據的記錄。仍獲准使用的路徑若已確認失效，則保留其故障狀態。

### 出口存活

出口不必能由 honk 直接連線。如果前置節點 `A` 反覆明確拒絕連線到出口 `E`，同一健康檢查位址族上累計 10 次符合條件的 TCP 失敗，就會關閉以 `A → E` 開頭的路由。`B → E` 與直接連線到 `E` 不受影響。能歸因到實體代理的故障計入該代理；設定鏈內部的故障計入邏輯鏈。最終目的地拒絕、原因不明的下游斷線、本機准入失敗或取消都不會將實體代理標示為失效。

TCP 復原檢查會經獲准的路由連線到既有的 HTTP 健康檢查目標。同一健康位址族的有效回應，可以復原該路由實際依序通過的故障前綴。只送出請求、取得串流卻未收到回應、換用其他前置節點或使用舊設定的結果，都不符合條件。若沒有獲准的檢查，前綴會維持關閉，直到符合條件的流量提供上述證據。

主動 UDP 復原需要明確設定 [`global.udp_check_dns`](./global.md#udp_check_dns)。省略這個設定或提供空清單時，系統不會送出路由復原探測流量。復原探測透過同一條獲准的鏈或路由送出 UDP DNS 查詢，目的地必須已設定，且與失敗的健康位址族相同。

有效回應必須來自預期的對端位址和連接埠，且 DNS 交易 ID 和問題相符。授權這次檢查的設定與 Selector 選擇必須仍然有效。回應只能復原已驗證的故障範圍。一般節點探測繼續使用其生效的預設值。

移除原有的鏈或路由時，該路徑的主動 UDP 復原便會結束。經過其他前置節點的回應不算是該路徑的復原證據。

### 出口驗證

設定、reload 或訂閱重新整理未通過以下任一檢查時會被拒絕，正在執行的設定保持不變：

| 檢查 | 診斷代碼 |
| --- | --- |
| `exit` 恰好對應一個已組裝的節點 | 沒有符合的節點時為 `invalid-group-exit-target`，符合多個時為 `ambiguous-group-exit-target` |
| 出口不是群組、`direct`、`block` 或鏈式節點，並且支援隧道撥號 | `unsupported-group-exit-target` |
| 每個成員的路由都不超過四跳 | `group-exit-route-too-long` |

## 相關文件

- [節點參考](./nodes.md)
- [路由參考](./routing.md)
- [群組設計](../design/groups.md)
