<p align="center">
  <img src="docs/assets/edgelens-social-card.png" alt="EdgeLens — $0 Cloudflare Edge Bot & Scanner Telemetry" width="100%" />
</p>

<h1 align="center">EdgeLens</h1>

<p align="center">
  <strong>Zero-cost, zero-PII Cloudflare edge traffic, bot, and vulnerability-scanner telemetry.</strong><br/>
  Built on Cloudflare Workers + Workers Analytics Engine + D1. Runs on Cloudflare's Free Tier (<strong>$0/mo</strong> up to 100k req/day).
</p>

<p align="center">
  <img src="https://img.shields.io/badge/Cloudflare-Workers%20%2B%20D1%20%2B%20AE-F38020?style=flat-square&logo=cloudflare&logoColor=white" alt="Cloudflare" />
  <img src="https://img.shields.io/badge/Cost-$0%2Fmo%20Free%20Tier-2ea043?style=flat-square" alt="Free Tier" />
  <img src="https://img.shields.io/badge/Privacy-Zero--PII-58a6ff?style=flat-square" alt="Zero PII" />
  <img src="https://img.shields.io/badge/License-MIT-blue?style=flat-square" alt="MIT License" />
</p>

---

## Why EdgeLens?

An empty domain behind Cloudflare can get hit with **100,000+ automated HTTP requests** in weeks — with **0 recorded visits** and **0% cache hit rate** — and Cloudflare's default Free/Pro dashboard won't tell you *what* is actually hitting you.

EdgeLens drops a lightweight, non-blocking Cloudflare Worker in front of your domain (or parked/unused zones) to classify every request in real time:

- **WordPress / CMS probes** (`/wp-login.php`, `/wp-admin/`, `/xmlrpc.php`)
- **PHP webshell & CVE exploit scanners** (`/alfa.php`, `/wso.php`, `/lock360.php`, `/ioxi-o.php`, `/cgi-bin/`)
- **Secrets & VCS probes** (`/.env`, `/.git/config`, `aws/credentials`)
- **AI crawlers & search bots** (`GPTBot`, `ClaudeBot`, `PerplexityBot`, `Bytespider`, `Googlebot`)
- **Spoofed browser UAs** (flags scripted bots claiming `Chrome`/`Firefox` while negotiating `HTTP/1.1` instead of `HTTP/2`/`HTTP/3`)
- **Retry-loop detector** (flags single daily-salted actors hammering the same path `>= 50 req/hr`)

### Live Dashboard Preview

<p align="center">
  <img src="docs/assets/dashboard-overview.png" alt="EdgeLens Dashboard Overview" width="100%" />
</p>

<p align="center">
  <img src="docs/assets/dashboard-paths.png" alt="EdgeLens Top ASNs, User-Agents & Sanitized Paths" width="100%" />
</p>

---

## Architecture

```mermaid
flowchart LR
    Client["Incoming HTTP Traffic"] --> Edge["Cloudflare Worker<br/>(EdgeLens Telemetry)"]
    Edge -->|"Immediate 404 / 204<br/>(< 2ms CPU)"| Client
    Edge -->|"Non-blocking writeDataPoint()"| AE["Workers Analytics Engine<br/>(Time-Series Metrics)"]
    Edge -->|"ctx.waitUntil() batched upserts"| D1["Cloudflare D1<br/>(Hourly Rollups & Signatures)"]
    Cron["Hourly Cron (5 * * * *)"] -->|"Rotate daily salt & prune >30d"| D1
    Admin["Protected Dashboard<br/>(/__telemetry)"] -->|"HTTP Basic / Bearer Auth"| D1
```

## Privacy-First by Design (Zero PII)

EdgeLens is engineered so you can inspect hostile/automated traffic without accidentally becoming a liability:

- **Never stores:** raw IP addresses, request bodies, `Authorization`, `Cookie`, `X-API-Key`, or query parameter *values*.
- **Daily rotating IP hash:** computes `SHA-256(ip + daily_salt)` (truncated to 16 hex chars) for per-hour burst detection, then deletes prior days' salts via Cron so hashes are permanently unlinkable across days.
- **Path & query sanitization:** strips emails, UUIDs, long tokens (`>= 24` chars), and numeric IDs; retains sorted query *key names* only.
- **Locked by default:** `/__telemetry` returns `503` if `ADMIN_TOKEN` is unset and enforces constant-time verification via HTTP Basic Auth or `Authorization: Bearer`.

---

## Quickstart (5 Minutes, $0/mo)

### 1. Clone & install
```bash
git clone https://github.com/tego101/edgelens.git
cd edgelens
bun install
bun test
bun run typecheck
```

### 2. Create the D1 database
```bash
bunx --bun wrangler d1 create edgelens-telemetry
```
Copy the returned `database_id` into `wrangler.toml`.

### 3. Apply migrations & set your admin password
```bash
bun run db:migrate:remote
bunx --bun wrangler secret put ADMIN_TOKEN
```

### 4. Attach your domain & deploy
Uncomment `routes` in `wrangler.toml` with your Cloudflare zone:
```toml
routes = [
  { pattern = "example.com/*", zone_name = "example.com" },
  { pattern = "*.example.com/*", zone_name = "example.com" }
]
```
Then deploy:
```bash
bun run deploy
```

Open `https://example.com/__telemetry` (leave username blank, enter your `ADMIN_TOKEN` as password).

---

## Estimated Operating Costs

| Service | Cloudflare Free Tier | Usage at ~10k req/day | Monthly Cost |
| :--- | :--- | :--- | :--- |
| **Workers** | 100,000 req/day | ~10,000 req/day | **$0.00** |
| **Analytics Engine** | 100,000 writes/day | ~10,000 writes/day | **$0.00** |
| **D1 (SQLite)** | 5M reads/day, 100k writes/day, 5 GB | Rolled-up counters | **$0.00** |
| **Total** | | | **$0.00/mo** |

---

## License

[MIT](LICENSE)
