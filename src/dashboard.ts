import {
  APPLE_TOUCH_ICON_BASE64,
  FAVICON_ICO_BASE64,
  LOGO_64_DATA_URI,
} from "./brand";
import { constantTimeEqual } from "./privacy";
import type { Env } from "./types";

function decodeBase64(b64: string): Uint8Array {
  const bin = atob(b64);
  const bytes = new Uint8Array(bin.length);
  for (let i = 0; i < bin.length; i++) {
    bytes[i] = bin.charCodeAt(i);
  }
  return bytes;
}

function verifyAdminAuth(request: Request, adminToken: string): boolean {
  const auth = request.headers.get("authorization");
  if (!auth) return false;

  if (auth.startsWith("Bearer ")) {
    return constantTimeEqual(auth.slice(7).trim(), adminToken);
  }

  if (auth.startsWith("Basic ")) {
    try {
      const decoded = atob(auth.slice(6).trim());
      const colonIdx = decoded.indexOf(":");
      if (colonIdx === -1) return false;
      const password = decoded.slice(colonIdx + 1);
      return constantTimeEqual(password, adminToken);
    } catch {
      return false;
    }
  }

  return false;
}

export async function handleDashboardRequest(
  request: Request,
  env: Env,
  adminPath: string
): Promise<Response> {
  if (!env.ADMIN_TOKEN) {
    return new Response(
      "Telemetry dashboard disabled: set ADMIN_TOKEN via `wrangler secret put ADMIN_TOKEN`.",
      { status: 503, headers: { "content-type": "text/plain; charset=utf-8" } }
    );
  }

  if (!verifyAdminAuth(request, env.ADMIN_TOKEN)) {
    return new Response("Unauthorized", {
      status: 401,
      headers: {
        "www-authenticate": 'Basic realm="EdgeLens Telemetry"',
        "cache-control": "no-store",
      },
    });
  }

  const url = new URL(request.url);

  if (url.pathname === `${adminPath}/favicon.ico`) {
    return new Response(decodeBase64(FAVICON_ICO_BASE64), {
      status: 200,
      headers: {
        "content-type": "image/x-icon",
        "cache-control": "public, max-age=86400",
      },
    });
  }

  if (url.pathname === `${adminPath}/apple-touch-icon.png`) {
    return new Response(decodeBase64(APPLE_TOUCH_ICON_BASE64), {
      status: 200,
      headers: {
        "content-type": "image/png",
        "cache-control": "public, max-age=86400",
      },
    });
  }

  if (url.pathname === `${adminPath}/api/summary`) {
    const hoursParam = Number(url.searchParams.get("hours") || "24");
    const hours = Number.isFinite(hoursParam)
      ? Math.min(Math.max(Math.floor(hoursParam), 1), 720)
      : 24;
    const cutoff =
      new Date(Date.now() - hours * 3_600_000).toISOString().slice(0, 13) +
      ":00:00Z";

    const [
      totals,
      hourlySeries,
      categories,
      topPaths,
      topAsns,
      topCountries,
      uaFamilies,
      protocols,
      methods,
      retryLoops,
    ] = await env.DB.batch([
      env.DB.prepare(
        `SELECT COALESCE(SUM(req_count), 0) AS total_requests,
                COUNT(DISTINCT asn) AS distinct_asns,
                COUNT(DISTINCT country) AS distinct_countries,
                COALESCE(SUM(CASE
                  WHEN ua_family IN ('Chrome-UA', 'Firefox-UA', 'Safari-UA', 'Edge-UA')
                   AND http_proto IN ('HTTP/1.1', 'HTTP/1.0')
                  THEN req_count ELSE 0 END), 0) AS spoofed_browser_hits
         FROM hourly_rollups WHERE bucket_hour >= ?`
      ).bind(cutoff),

      env.DB.prepare(
        `SELECT bucket_hour, SUM(req_count) AS requests
         FROM hourly_rollups WHERE bucket_hour >= ?
         GROUP BY bucket_hour ORDER BY bucket_hour ASC`
      ).bind(cutoff),

      env.DB.prepare(
        `SELECT category, COUNT(*) AS unique_paths, SUM(total_hits) AS hits
         FROM path_signatures
         GROUP BY category ORDER BY hits DESC`
      ),

      env.DB.prepare(
        `SELECT path_pattern, query_keys, category, total_hits, first_seen, last_seen
         FROM path_signatures
         ORDER BY total_hits DESC LIMIT 50`
      ),

      env.DB.prepare(
        `SELECT r.asn, COALESCE(a.as_org, 'Unknown') AS as_org, r.country, SUM(r.req_count) AS hits
         FROM hourly_rollups r
         LEFT JOIN asn_profiles a ON a.asn = r.asn
         WHERE r.bucket_hour >= ?
         GROUP BY r.asn, a.as_org, r.country
         ORDER BY hits DESC LIMIT 25`
      ).bind(cutoff),

      env.DB.prepare(
        `SELECT country, SUM(req_count) AS hits
         FROM hourly_rollups WHERE bucket_hour >= ?
         GROUP BY country ORDER BY hits DESC LIMIT 15`
      ).bind(cutoff),

      env.DB.prepare(
        `SELECT ua_family, SUM(req_count) AS hits
         FROM hourly_rollups WHERE bucket_hour >= ?
         GROUP BY ua_family ORDER BY hits DESC LIMIT 20`
      ).bind(cutoff),

      env.DB.prepare(
        `SELECT http_proto, SUM(req_count) AS hits
         FROM hourly_rollups WHERE bucket_hour >= ?
         GROUP BY http_proto ORDER BY hits DESC`
      ).bind(cutoff),

      env.DB.prepare(
        `SELECT method, SUM(req_count) AS hits
         FROM hourly_rollups WHERE bucket_hour >= ?
         GROUP BY method ORDER BY hits DESC`
      ).bind(cutoff),

      env.DB.prepare(
        `SELECT bucket_hour, actor_hash, path_pattern, asn, ua_family, req_count
         FROM actor_bursts
         WHERE bucket_hour >= ? AND req_count >= 50
         ORDER BY req_count DESC LIMIT 25`
      ).bind(cutoff),
    ]);

    return Response.json(
      {
        windowHours: hours,
        generatedAt: new Date().toISOString(),
        totals: totals.results[0] ?? {
          total_requests: 0,
          distinct_asns: 0,
          distinct_countries: 0,
          spoofed_browser_hits: 0,
        },
        hourlySeries: hourlySeries.results,
        categories: categories.results,
        topPaths: topPaths.results,
        topAsns: topAsns.results,
        topCountries: topCountries.results,
        uaFamilies: uaFamilies.results,
        protocols: protocols.results,
        methods: methods.results,
        retryLoops: retryLoops.results,
      },
      { headers: { "cache-control": "no-store" } }
    );
  }

  return new Response(renderDashboardHtml(adminPath), {
    status: 200,
    headers: {
      "content-type": "text/html; charset=utf-8",
      "cache-control": "no-store",
      "x-robots-tag": "noindex, nofollow",
    },
  });
}

function renderDashboardHtml(adminPath: string): string {
  return `<!doctype html>
<html lang="en">
<head>
  <meta charset="utf-8" />
  <meta name="viewport" content="width=device-width,initial-scale=1" />
  <meta name="robots" content="noindex, nofollow" />
  <link rel="icon" type="image/x-icon" href="${adminPath}/favicon.ico" />
  <link rel="icon" type="image/png" href="${LOGO_64_DATA_URI}" />
  <link rel="apple-touch-icon" sizes="180x180" href="${adminPath}/apple-touch-icon.png" />
  <meta name="theme-color" content="#0b0e14" />
  <title>EdgeLens — Cloudflare Edge Telemetry</title>
  <style>
    :root { color-scheme: dark; --bg: #0b0e14; --card: #131823; --border: #232b3b; --text: #e6edf3; --muted: #8b949e; --accent: #f85149; --ok: #3fb950; --warn: #d29922; }
    * { box-sizing: border-box; }
    body { margin: 0; font-family: ui-sans-serif, system-ui, -apple-system, sans-serif; background: var(--bg); color: var(--text); padding: 24px; line-height: 1.45; }
    header { display: flex; flex-wrap: wrap; align-items: center; justify-content: space-between; gap: 12px; margin-bottom: 20px; border-bottom: 1px solid var(--border); padding-bottom: 16px; }
    h1 { font-size: 20px; margin: 0; }
    .sub { color: var(--muted); font-size: 13px; }
    .controls { display: flex; gap: 8px; }
    button { background: var(--card); color: var(--text); border: 1px solid var(--border); padding: 7px 12px; border-radius: 6px; cursor: pointer; font-size: 13px; }
    button.active { border-color: var(--accent); color: #fff; }
    .kpis { display: grid; grid-template-columns: repeat(auto-fit, minmax(180px, 1fr)); gap: 12px; margin-bottom: 20px; }
    .card { background: var(--card); border: 1px solid var(--border); border-radius: 10px; padding: 16px; }
    .kpi-label { color: var(--muted); font-size: 12px; text-transform: uppercase; letter-spacing: 0.04em; }
    .kpi-val { font-size: 26px; font-weight: 700; margin-top: 6px; }
    .grid { display: grid; grid-template-columns: repeat(auto-fit, minmax(420px, 1fr)); gap: 16px; margin-bottom: 16px; }
    h2 { font-size: 15px; margin: 0 0 12px; }
    table { width: 100%; border-collapse: collapse; font-size: 13px; }
    th, td { text-align: left; padding: 7px 8px; border-bottom: 1px solid var(--border); vertical-align: top; }
    th { color: var(--muted); font-weight: 600; font-size: 12px; }
    code { font-family: ui-monospace, SFMono-Regular, Menlo, monospace; font-size: 12px; word-break: break-all; }
    .pill { display: inline-block; padding: 2px 7px; border-radius: 999px; font-size: 11px; border: 1px solid var(--border); background: #1c2333; }
    .pill.cve_exploit, .pill.env_secrets, .pill.git_vcs { border-color: var(--accent); color: #ff9b96; }
    .pill.api_like { border-color: var(--warn); color: #f2cc60; }
    .pill.wordpress_cms { border-color: #58a6ff; color: #79c0ff; }
    .bars { display: flex; align-items: flex-end; gap: 3px; height: 90px; padding-top: 8px; }
    .bar { flex: 1; background: var(--accent); min-height: 2px; border-radius: 2px 2px 0 0; opacity: 0.85; }
    .empty { color: var(--muted); font-size: 13px; padding: 12px 0; }
  </style>
</head>
<body>
  <header>
    <div style="display:flex;align-items:center;gap:12px;">
      <img src="${LOGO_64_DATA_URI}" alt="EdgeLens" width="38" height="38" style="border-radius:8px;background:#131823;padding:4px;border:1px solid var(--border);" />
      <div>
        <h1>EdgeLens — Passive Edge Telemetry</h1>
        <div class="sub" id="status">Loading… (Zero-PII: no raw IPs, bodies, cookies, or query values stored)</div>
      </div>
    </div>
    <div class="controls">
      <button id="btn24" class="active" onclick="loadData(24)">24h</button>
      <button id="btn168" onclick="loadData(168)">7d</button>
      <button onclick="exportJson()">Export JSON</button>
    </div>
  </header>

  <section class="kpis" id="kpis"></section>

  <div class="card" style="margin-bottom:16px">
    <h2>Requests per Hour</h2>
    <div class="bars" id="bars"></div>
  </div>

  <div class="grid">
    <div class="card">
      <h2>Path Categories (All-Time D1 Signatures)</h2>
      <table id="catTable"><thead><tr><th>Category</th><th>Unique Paths</th><th>Total Hits</th></tr></thead><tbody></tbody></table>
    </div>
    <div class="card">
      <h2>Retry-Loop Detector (&ge; 50 req/hr from 1 daily actor)</h2>
      <table id="burstTable"><thead><tr><th>Hour</th><th>Actor</th><th>Path</th><th>ASN / UA</th><th>Hits</th></tr></thead><tbody></tbody></table>
    </div>
  </div>

  <div class="grid">
    <div class="card">
      <h2>Top ASNs</h2>
      <table id="asnTable"><thead><tr><th>ASN</th><th>Organization</th><th>Country</th><th>Hits</th></tr></thead><tbody></tbody></table>
    </div>
    <div class="card">
      <h2>User-Agent Families &amp; Protocols</h2>
      <table id="uaTable"><thead><tr><th>UA Family</th><th>Hits</th></tr></thead><tbody></tbody></table>
    </div>
  </div>

  <div class="card">
    <h2>Top 50 Sanitized Paths</h2>
    <table id="pathTable"><thead><tr><th>Path</th><th>Query Keys</th><th>Category</th><th>Hits</th><th>Last Seen</th></tr></thead><tbody></tbody></table>
  </div>

  <script>
    const API = ${JSON.stringify(`${adminPath}/api/summary`)};
    let lastPayload = null;

    function esc(s) {
      return String(s ?? "").replace(/[&<>"']/g, (c) => ({ "&":"&amp;","<":"&lt;",">":"&gt;",'"':"&quot;","'":"&#39;" }[c]));
    }

    async function loadData(hours) {
      document.getElementById("btn24").classList.toggle("active", hours === 24);
      document.getElementById("btn168").classList.toggle("active", hours === 168);
      const res = await fetch(API + "?hours=" + hours);
      const data = await res.json();
      lastPayload = data;

      document.getElementById("status").textContent =
        "Window: last " + data.windowHours + "h • Updated " + new Date(data.generatedAt).toLocaleString();

      const t = data.totals;
      const topMethod = data.methods[0] ? data.methods[0].method + " (" + data.methods[0].hits + ")" : "—";
      const topProto = data.protocols[0] ? data.protocols[0].http_proto + " (" + data.protocols[0].hits + ")" : "—";
      document.getElementById("kpis").innerHTML = [
        ["Requests (" + hours + "h)", Number(t.total_requests).toLocaleString()],
        ["Spoofed HTTP/1.1 UAs", Number(t.spoofed_browser_hits || 0).toLocaleString()],
        ["Distinct ASNs", Number(t.distinct_asns).toLocaleString()],
        ["Distinct Countries", Number(t.distinct_countries).toLocaleString()],
        ["Top Protocol", topProto],
        ["Retry-Loop Alerts", data.retryLoops.length]
      ].map(([l, v]) => '<div class="card"><div class="kpi-label">' + esc(l) + '</div><div class="kpi-val">' + esc(v) + '</div></div>').join("");

      const maxH = Math.max(1, ...data.hourlySeries.map((r) => r.requests));
      document.getElementById("bars").innerHTML = data.hourlySeries.length
        ? data.hourlySeries.map((r) => '<div class="bar" title="' + esc(r.bucket_hour + ": " + r.requests) + '" style="height:' + Math.max(4, Math.round((r.requests / maxH) * 100)) + '%"></div>').join("")
        : '<div class="empty">No traffic recorded in this window yet.</div>';

      document.querySelector("#catTable tbody").innerHTML = data.categories.map((r) =>
        '<tr><td><span class="pill ' + esc(r.category) + '">' + esc(r.category) + '</span></td><td>' + r.unique_paths + '</td><td>' + Number(r.hits).toLocaleString() + '</td></tr>'
      ).join("") || '<tr><td colspan="3" class="empty">No data yet</td></tr>';

      document.querySelector("#burstTable tbody").innerHTML = data.retryLoops.map((r) =>
        '<tr><td>' + esc(r.bucket_hour.slice(5, 16)) + '</td><td><code>' + esc(r.actor_hash) + '</code></td><td><code>' + esc(r.path_pattern) + '</code></td><td>AS' + r.asn + ' / ' + esc(r.ua_family) + '</td><td><b>' + r.req_count + '</b></td></tr>'
      ).join("") || '<tr><td colspan="5" class="empty">No retry loops (&ge;50 req/hr) detected</td></tr>';

      document.querySelector("#asnTable tbody").innerHTML = data.topAsns.map((r) =>
        '<tr><td>AS' + r.asn + '</td><td>' + esc(r.as_org) + '</td><td>' + esc(r.country) + '</td><td>' + Number(r.hits).toLocaleString() + '</td></tr>'
      ).join("") || '<tr><td colspan="4" class="empty">No data yet</td></tr>';

      document.querySelector("#uaTable tbody").innerHTML = data.uaFamilies.map((r) =>
        '<tr><td>' + esc(r.ua_family) + '</td><td>' + Number(r.hits).toLocaleString() + '</td></tr>'
      ).join("") || '<tr><td colspan="2" class="empty">No data yet</td></tr>';

      document.querySelector("#pathTable tbody").innerHTML = data.topPaths.map((r) =>
        '<tr><td><code>' + esc(r.path_pattern) + '</code></td><td><code>' + esc(r.query_keys) + '</code></td><td><span class="pill ' + esc(r.category) + '">' + esc(r.category) + '</span></td><td>' + Number(r.total_hits).toLocaleString() + '</td><td>' + esc(r.last_seen.slice(0, 19).replace("T", " ")) + '</td></tr>'
      ).join("") || '<tr><td colspan="5" class="empty">No data yet</td></tr>';
    }

    function exportJson() {
      if (!lastPayload) return;
      const blob = new Blob([JSON.stringify(lastPayload, null, 2)], { type: "application/json" });
      const a = document.createElement("a");
      a.href = URL.createObjectURL(blob);
      a.download = "edgelens-telemetry-" + new Date().toISOString().slice(0, 10) + ".json";
      a.click();
    }

    loadData(24);
  </script>
</body>
</html>`;
}
