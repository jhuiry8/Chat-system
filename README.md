# Cloudflare Workers 聊天 + 語音（類 Discord）

跑在 Cloudflare Workers 上的小型聊天系統：帳號、伺服器（guild）、文字與語音頻道、邀請碼、即時訊息、檔案上傳、語音通話。

- **Durable Objects**：每個頻道一個房間，負責即時訊息廣播和語音名單（使用 WebSocket Hibernation）
- **D1**：帳號、伺服器、頻道、成員、邀請碼、訊息紀錄
- **R2**：上傳的檔案（經由 Worker 上傳，瀏覽器拿不到任何 R2 金鑰）
- **Cloudflare Realtime SFU**：語音頻道（App token 只放在伺服器端）
- **Workers 靜態資源**：`public/` 裡的網頁前端

## 功能

- 註冊／登入（PBKDF2 雜湊密碼、HS256 JWT，7 天有效）
- 建立伺服器和頻道（文字／語音），產生 7 天有效的邀請碼
- 即時文字聊天，進頻道會載入最近 50 則訊息
- 上傳檔案（10 MB 以內）；PNG、JPEG、GIF、WebP 直接顯示，其他檔案一律以下載方式提供
- 語音頻道：加入後自動聽到頻道裡其他人的聲音，關掉分頁會自動離開通話
- 所有 API 和 WebSocket 都會檢查是否為該伺服器成員

## 本機開發

需要 Node.js 22.13 以上。

```bash
npm install
cp .dev.vars.example .dev.vars        # 填入 JWT_SECRET（至少 16 字元的亂數字串）
npm run db:init:local                 # 建立本機 D1 資料表
npm run dev                           # http://localhost:8787
```

開兩個瀏覽器分頁（或一個無痕視窗），各註冊一個帳號，就能測試聊天和邀請。

本機開發時 D1、R2、Durable Objects 都由 wrangler 在本機模擬，不需要先在 Cloudflare 建立資源。

## 部署到 Cloudflare

```bash
npx wrangler login
npx wrangler d1 create chat_d1        # 把印出的 database_id 貼到 wrangler.toml
npx wrangler r2 bucket create chat-uploads
npm run db:init:remote
npx wrangler secret put JWT_SECRET
npm run deploy
```

## 啟用語音（選用）

沒設定語音時，文字聊天照常可用，加入語音頻道會顯示「voice is not set up」。

1. 到 Cloudflare 後台的 **Realtime → SFU** 建立一個應用程式，取得 **App ID** 和 **App token**。
2. 本機開發：填進 `.dev.vars` 的 `REALTIME_APP_ID`、`REALTIME_APP_TOKEN`。
3. 正式環境：
   ```bash
   npx wrangler secret put REALTIME_APP_ID
   npx wrangler secret put REALTIME_APP_TOKEN
   ```

語音流程：瀏覽器建立 session → 把麥克風推上 SFU（publish）→ 房間廣播通話名單 → 其他人把你的音軌拉下來（subscribe + renegotiate）。所有 SFU 呼叫都經過 Worker，App token 不會送到瀏覽器。

麥克風權限需要 HTTPS 或 `localhost`。

## 測試

```bash
npm test
```

測試用 Node 內建的 SQLite 模擬 D1，並模擬 R2、Durable Objects 和 Realtime API，不需要網路或 Cloudflare 帳號。

## API 一覽

| 方法 | 路徑 | 說明 |
|---|---|---|
| POST | `/api/register` | `{ email, password, display_name? }` |
| POST | `/api/login` | `{ email, password }` → `{ token }` |
| GET | `/api/me` | 目前登入的使用者 |
| GET / POST | `/api/guilds` | 列出／建立伺服器 |
| GET / POST | `/api/guilds/:id/channels` | 列出／建立頻道 `{ name, kind: 'text' \| 'voice' }` |
| POST | `/api/guilds/:id/invites` | 產生邀請碼 |
| POST | `/api/invites/:code/accept` | 使用邀請碼加入 |
| GET / POST | `/api/channels/:id/messages` | 訊息紀錄（`?before=時間戳`）／發送訊息 |
| POST | `/api/channels/:id/attachments?filename=` | 上傳檔案（request body 就是檔案內容） |
| GET | `/files/:key` | 下載檔案 |
| WS | `/ws/channel/:id?token=` | 即時訊息與語音名單 |
| POST | `/api/voice/:id/session` · `publish` · `subscribe` · `renegotiate` · `leave` | 語音 |

## 上線前還可以加強

- 登入和註冊的頻率限制（例如 Cloudflare Rate Limiting 規則）
- `/files/` 目前靠無法猜到的隨機網址保護，知道網址的人就能下載；若要更嚴格可改成需要登入
- 刪除訊息、踢出成員、頻道權限
