import type { PathCategory } from "./types";

export function clampInt(
  raw: unknown,
  fallback: number,
  min: number,
  max: number
): number {
  const n = Number(raw);
  if (!Number.isFinite(n)) return fallback;
  return Math.min(Math.max(Math.floor(n), min), max);
}

export function cutoffHourIso(hours: number): string {
  return (
    new Date(Date.now() - hours * 3_600_000).toISOString().slice(0, 13) +
    ":00:00Z"
  );
}

export async function getTrafficSummary(db: D1Database, hoursRaw: unknown = 24) {
  const hours = clampInt(hoursRaw, 24, 1, 720);
  const cutoff = cutoffHourIso(hours);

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
  ] = await db.batch([
    db
      .prepare(
        `SELECT COALESCE(SUM(req_count), 0) AS total_requests,
                COUNT(DISTINCT asn) AS distinct_asns,
                COUNT(DISTINCT country) AS distinct_countries,
                COALESCE(SUM(CASE
                  WHEN ua_family IN ('Chrome-UA', 'Firefox-UA', 'Safari-UA', 'Edge-UA')
                   AND http_proto IN ('HTTP/1.1', 'HTTP/1.0')
                  THEN req_count ELSE 0 END), 0) AS spoofed_browser_hits
         FROM hourly_rollups WHERE bucket_hour >= ?`
      )
      .bind(cutoff),

    db
      .prepare(
        `SELECT bucket_hour, SUM(req_count) AS requests
         FROM hourly_rollups WHERE bucket_hour >= ?
         GROUP BY bucket_hour ORDER BY bucket_hour ASC`
      )
      .bind(cutoff),

    db.prepare(
      `SELECT category, COUNT(*) AS unique_paths, SUM(total_hits) AS hits
       FROM path_signatures
       GROUP BY category ORDER BY hits DESC`
    ),

    db.prepare(
      `SELECT path_pattern, query_keys, category, total_hits, first_seen, last_seen
       FROM path_signatures
       ORDER BY total_hits DESC LIMIT 50`
    ),

    db
      .prepare(
        `SELECT r.asn, COALESCE(a.as_org, 'Unknown') AS as_org, r.country, SUM(r.req_count) AS hits
         FROM hourly_rollups r
         LEFT JOIN asn_profiles a ON a.asn = r.asn
         WHERE r.bucket_hour >= ?
         GROUP BY r.asn, a.as_org, r.country
         ORDER BY hits DESC LIMIT 25`
      )
      .bind(cutoff),

    db
      .prepare(
        `SELECT country, SUM(req_count) AS hits
         FROM hourly_rollups WHERE bucket_hour >= ?
         GROUP BY country ORDER BY hits DESC LIMIT 15`
      )
      .bind(cutoff),

    db
      .prepare(
        `SELECT ua_family, SUM(req_count) AS hits
         FROM hourly_rollups WHERE bucket_hour >= ?
         GROUP BY ua_family ORDER BY hits DESC LIMIT 20`
      )
      .bind(cutoff),

    db
      .prepare(
        `SELECT http_proto, SUM(req_count) AS hits
         FROM hourly_rollups WHERE bucket_hour >= ?
         GROUP BY http_proto ORDER BY hits DESC`
      )
      .bind(cutoff),

    db
      .prepare(
        `SELECT method, SUM(req_count) AS hits
         FROM hourly_rollups WHERE bucket_hour >= ?
         GROUP BY method ORDER BY hits DESC`
      )
      .bind(cutoff),

    db
      .prepare(
        `SELECT bucket_hour, actor_hash, path_pattern, asn, ua_family, req_count
         FROM actor_bursts
         WHERE bucket_hour >= ? AND req_count >= 50
         ORDER BY req_count DESC LIMIT 25`
      )
      .bind(cutoff),
  ]);

  return {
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
  };
}

export async function listTopPaths(
  db: D1Database,
  opts: { category?: PathCategory; search?: string; limit?: number }
) {
  const limit = clampInt(opts.limit, 50, 1, 200);
  const clauses: string[] = [];
  const binds: unknown[] = [];

  if (opts.category) {
    clauses.push("category = ?");
    binds.push(opts.category);
  }
  if (opts.search) {
    clauses.push("path_pattern LIKE ?");
    binds.push(`%${opts.search}%`);
  }

  const where = clauses.length ? `WHERE ${clauses.join(" AND ")}` : "";
  const sql = `SELECT path_pattern, query_keys, category, total_hits, first_seen, last_seen
               FROM path_signatures ${where}
               ORDER BY total_hits DESC LIMIT ?`;
  const res = await db
    .prepare(sql)
    .bind(...binds, limit)
    .all();
  return res.results;
}

export async function listTopAsns(
  db: D1Database,
  opts: { hours?: number; country?: string; limit?: number }
) {
  const hours = clampInt(opts.hours, 24, 1, 720);
  const limit = clampInt(opts.limit, 25, 1, 100);
  const cutoff = cutoffHourIso(hours);

  const clauses = ["r.bucket_hour >= ?"];
  const binds: unknown[] = [cutoff];

  if (opts.country) {
    clauses.push("r.country = ?");
    binds.push(opts.country.toUpperCase());
  }

  const sql = `SELECT r.asn, COALESCE(a.as_org, 'Unknown') AS as_org, r.country, SUM(r.req_count) AS hits
               FROM hourly_rollups r
               LEFT JOIN asn_profiles a ON a.asn = r.asn
               WHERE ${clauses.join(" AND ")}
               GROUP BY r.asn, a.as_org, r.country
               ORDER BY hits DESC LIMIT ?`;
  const res = await db
    .prepare(sql)
    .bind(...binds, limit)
    .all();
  return { windowHours: hours, asns: res.results };
}

export async function detectSpoofedBrowsers(
  db: D1Database,
  opts: { hours?: number; limit?: number }
) {
  const hours = clampInt(opts.hours, 24, 1, 720);
  const limit = clampInt(opts.limit, 25, 1, 100);
  const cutoff = cutoffHourIso(hours);

  const res = await db
    .prepare(
      `SELECT r.asn, COALESCE(a.as_org, 'Unknown') AS as_org, r.country,
              r.ua_family, r.http_proto, SUM(r.req_count) AS hits
       FROM hourly_rollups r
       LEFT JOIN asn_profiles a ON a.asn = r.asn
       WHERE r.bucket_hour >= ?
         AND r.ua_family IN ('Chrome-UA', 'Firefox-UA', 'Safari-UA', 'Edge-UA')
         AND r.http_proto IN ('HTTP/1.1', 'HTTP/1.0')
       GROUP BY r.asn, a.as_org, r.country, r.ua_family, r.http_proto
       ORDER BY hits DESC LIMIT ?`
    )
    .bind(cutoff, limit)
    .all();

  const totalSpoofed = (res.results as Array<{ hits: number }>).reduce(
    (sum, r) => sum + Number(r.hits || 0),
    0
  );

  return {
    windowHours: hours,
    totalSpoofedHits: totalSpoofed,
    breakdown: res.results,
  };
}

export async function detectRetryLoops(
  db: D1Database,
  opts: { hours?: number; minRequestsPerHour?: number; limit?: number }
) {
  const hours = clampInt(opts.hours, 24, 1, 720);
  const minReqs = clampInt(opts.minRequestsPerHour, 50, 5, 100_000);
  const limit = clampInt(opts.limit, 25, 1, 100);
  const cutoff = cutoffHourIso(hours);

  const res = await db
    .prepare(
      `SELECT bucket_hour, actor_hash, path_pattern, asn, ua_family, req_count
       FROM actor_bursts
       WHERE bucket_hour >= ? AND req_count >= ?
       ORDER BY req_count DESC LIMIT ?`
    )
    .bind(cutoff, minReqs, limit)
    .all();

  return {
    windowHours: hours,
    minRequestsPerHour: minReqs,
    alerts: res.results,
  };
}

export async function getHourlySeries(
  db: D1Database,
  opts: { hours?: number; asn?: number; country?: string; uaFamily?: string }
) {
  const hours = clampInt(opts.hours, 24, 1, 720);
  const cutoff = cutoffHourIso(hours);

  const clauses = ["bucket_hour >= ?"];
  const binds: unknown[] = [cutoff];

  if (typeof opts.asn === "number" && Number.isFinite(opts.asn)) {
    clauses.push("asn = ?");
    binds.push(Math.floor(opts.asn));
  }
  if (opts.country) {
    clauses.push("country = ?");
    binds.push(opts.country.toUpperCase());
  }
  if (opts.uaFamily) {
    clauses.push("ua_family = ?");
    binds.push(opts.uaFamily);
  }

  const res = await db
    .prepare(
      `SELECT bucket_hour, SUM(req_count) AS requests
       FROM hourly_rollups
       WHERE ${clauses.join(" AND ")}
       GROUP BY bucket_hour ORDER BY bucket_hour ASC`
    )
    .bind(...binds)
    .all();

  return { windowHours: hours, series: res.results };
}

export async function generateWafRecommendations(
  db: D1Database,
  hoursRaw: unknown = 168
) {
  const hours = clampInt(hoursRaw, 168, 1, 720);
  const [summary, spoofed] = await Promise.all([
    getTrafficSummary(db, hours),
    detectSpoofedBrowsers(db, { hours, limit: 10 }),
  ]);

  const rules: Array<{
    name: string;
    action: "block" | "managed_challenge";
    reason: string;
    expression: string;
  }> = [];

  const catMap = new Map<string, number>();
  for (const c of summary.categories as Array<{
    category: string;
    hits: number;
  }>) {
    catMap.set(c.category, Number(c.hits || 0));
  }

  if ((catMap.get("wordpress_cms") || 0) + (catMap.get("cve_exploit") || 0) > 0) {
    rules.push({
      name: "EdgeLens: Block WordPress & PHP Webshell Probes",
      action: "block",
      reason: `Detected ${catMap.get("wordpress_cms") || 0} WordPress probes and ${catMap.get("cve_exploit") || 0} CVE/PHP webshell probes.`,
      expression:
        '(http.request.uri.path contains "/wp-login.php") or (http.request.uri.path contains "/wp-admin") or (http.request.uri.path contains "/xmlrpc.php") or (ends_with(lower(http.request.uri.path), ".php"))',
    });
  }

  if ((catMap.get("env_secrets") || 0) + (catMap.get("git_vcs") || 0) > 0) {
    rules.push({
      name: "EdgeLens: Block Secret & VCS Probes",
      action: "block",
      reason: `Detected ${catMap.get("env_secrets") || 0} secret/config probes and ${catMap.get("git_vcs") || 0} VCS probes.`,
      expression:
        '(http.request.uri.path contains "/.env") or (http.request.uri.path contains "/.git") or (http.request.uri.path contains "/.svn")',
    });
  }

  if (spoofed.totalSpoofedHits >= 10) {
    rules.push({
      name: "EdgeLens: Challenge Spoofed Browser UAs over HTTP/1.1",
      action: "managed_challenge",
      reason: `Detected ${spoofed.totalSpoofedHits} requests claiming Chrome/Firefox/Safari/Edge while using HTTP/1.1 or HTTP/1.0.`,
      expression:
        '(http.request.version in {"HTTP/1.0" "HTTP/1.1"}) and ((http.user_agent contains "Chrome/") or (http.user_agent contains "Firefox/")) and not cf.client.bot',
    });
  }

  const highVolAsns = (
    summary.topAsns as Array<{ asn: number; as_org: string; hits: number }>
  )
    .filter((a) => Number(a.hits) >= 100 && a.asn > 0)
    .slice(0, 5);

  if (highVolAsns.length > 0) {
    const asnList = highVolAsns.map((a) => a.asn).join(" ");
    rules.push({
      name: "EdgeLens: Challenge High-Volume Scanner ASNs",
      action: "managed_challenge",
      reason: `Top burst ASNs (>=100 hits in ${hours}h): ${highVolAsns.map((a) => `AS${a.asn} (${a.as_org}: ${a.hits})`).join(", ")}.`,
      expression: `(ip.geoip.asnum in {${asnList}}) and not cf.client.bot`,
    });
  }

  return {
    windowHours: hours,
    generatedAt: new Date().toISOString(),
    recommendationCount: rules.length,
    rules,
  };
}
