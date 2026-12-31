import type { TelemetryEvent } from "./types";

// Per-isolate cache for today's salt to avoid a D1 read on every request
let cachedSaltDay = "";
let cachedSaltValue = "";

function generateRandomSalt(): string {
  const bytes = new Uint8Array(16);
  crypto.getRandomValues(bytes);
  return Array.from(bytes, (b) => b.toString(16).padStart(2, "0")).join("");
}

export async function getOrCreateDailySalt(
  db: D1Database,
  dayUtc: string
): Promise<string> {
  if (cachedSaltDay === dayUtc && cachedSaltValue) {
    return cachedSaltValue;
  }

  const candidate = generateRandomSalt();
  await db
    .prepare("INSERT OR IGNORE INTO daily_salts (day_utc, salt) VALUES (?, ?)")
    .bind(dayUtc, candidate)
    .run();

  const row = await db
    .prepare("SELECT salt FROM daily_salts WHERE day_utc = ?")
    .bind(dayUtc)
    .first<{ salt: string }>();

  const salt = row?.salt || candidate;
  cachedSaltDay = dayUtc;
  cachedSaltValue = salt;
  return salt;
}

/**
 * Batches all 4 lightweight D1 counter upserts into a single round-trip.
 */
export async function recordTelemetryToD1(
  db: D1Database,
  ev: TelemetryEvent
): Promise<void> {
  await db.batch([
    db
      .prepare(
        `INSERT INTO hourly_rollups
          (bucket_hour, hostname, method, status_code, country, asn, ua_family, http_proto, req_count)
         VALUES (?, ?, ?, ?, ?, ?, ?, ?, 1)
         ON CONFLICT(bucket_hour, hostname, method, status_code, country, asn, ua_family, http_proto)
         DO UPDATE SET req_count = req_count + 1`
      )
      .bind(
        ev.bucketHour,
        ev.hostname,
        ev.method,
        ev.statusCode,
        ev.country,
        ev.asn,
        ev.uaFamily,
        ev.httpProto
      ),

    db
      .prepare(
        `INSERT INTO path_signatures
          (path_pattern, query_keys, category, first_seen, last_seen, total_hits)
         VALUES (?, ?, ?, ?, ?, 1)
         ON CONFLICT(path_pattern, query_keys)
         DO UPDATE SET
           total_hits = total_hits + 1,
           last_seen = excluded.last_seen`
      )
      .bind(
        ev.pathPattern,
        ev.queryKeys,
        ev.category,
        ev.timestampIso,
        ev.timestampIso
      ),

    db
      .prepare(
        `INSERT INTO asn_profiles
          (asn, as_org, country, first_seen, last_seen, total_hits)
         VALUES (?, ?, ?, ?, ?, 1)
         ON CONFLICT(asn)
         DO UPDATE SET
           total_hits = total_hits + 1,
           last_seen = excluded.last_seen,
           as_org = CASE WHEN excluded.as_org != '' THEN excluded.as_org ELSE asn_profiles.as_org END`
      )
      .bind(ev.asn, ev.asOrg, ev.country, ev.timestampIso, ev.timestampIso),

    db
      .prepare(
        `INSERT INTO actor_bursts
          (bucket_hour, actor_hash, path_pattern, asn, ua_family, req_count)
         VALUES (?, ?, ?, ?, ?, 1)
         ON CONFLICT(bucket_hour, actor_hash, path_pattern)
         DO UPDATE SET req_count = req_count + 1`
      )
      .bind(ev.bucketHour, ev.actorHash, ev.pathPattern, ev.asn, ev.uaFamily),
  ]);
}

/**
 * Hourly cron maintenance:
 * 1. Deletes prior days' salts so old actor hashes are permanently unlinkable.
 * 2. Prunes hourly_rollups and actor_bursts older than retentionDays.
 */
export async function runMaintenance(
  db: D1Database,
  retentionDays: number
): Promise<void> {
  const now = new Date();
  const todayUtc = now.toISOString().slice(0, 10);
  const cutoff = new Date(now.getTime() - retentionDays * 86_400_000)
    .toISOString()
    .slice(0, 13) + ":00:00Z";

  await db.batch([
    db.prepare("DELETE FROM daily_salts WHERE day_utc < ?").bind(todayUtc),
    db.prepare("DELETE FROM hourly_rollups WHERE bucket_hour < ?").bind(cutoff),
    db.prepare("DELETE FROM actor_bursts WHERE bucket_hour < ?").bind(cutoff),
  ]);
}
