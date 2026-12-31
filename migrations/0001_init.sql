-- Passive Traffic Telemetry Schema (Privacy-Preserving, Zero PII)
-- Stores NO raw IPs, NO request bodies, NO auth headers, NO cookies, NO query values.

CREATE TABLE IF NOT EXISTS hourly_rollups (
  bucket_hour   TEXT NOT NULL,      -- 'YYYY-MM-DDTHH:00:00Z'
  hostname      TEXT NOT NULL,
  method        TEXT NOT NULL,
  status_code   INTEGER NOT NULL,
  country       TEXT NOT NULL,
  asn           INTEGER NOT NULL,
  ua_family     TEXT NOT NULL,
  http_proto    TEXT NOT NULL,
  req_count     INTEGER NOT NULL DEFAULT 0,
  PRIMARY KEY (bucket_hour, hostname, method, status_code, country, asn, ua_family, http_proto)
);

CREATE INDEX IF NOT EXISTS idx_hourly_rollups_bucket
  ON hourly_rollups (bucket_hour DESC);

CREATE TABLE IF NOT EXISTS path_signatures (
  path_pattern  TEXT NOT NULL,      -- Sanitized path (UUIDs/tokens/emails stripped, max 200 chars)
  query_keys    TEXT NOT NULL DEFAULT '', -- Sorted query key names only (values stripped)
  category      TEXT NOT NULL DEFAULT 'other',
  first_seen    TEXT NOT NULL,
  last_seen     TEXT NOT NULL,
  total_hits    INTEGER NOT NULL DEFAULT 0,
  PRIMARY KEY (path_pattern, query_keys)
);

CREATE INDEX IF NOT EXISTS idx_path_signatures_hits
  ON path_signatures (total_hits DESC);

CREATE TABLE IF NOT EXISTS asn_profiles (
  asn           INTEGER PRIMARY KEY,
  as_org        TEXT NOT NULL,
  country       TEXT NOT NULL DEFAULT 'XX',
  first_seen    TEXT NOT NULL,
  last_seen     TEXT NOT NULL,
  total_hits    INTEGER NOT NULL DEFAULT 0
);

CREATE INDEX IF NOT EXISTS idx_asn_profiles_hits
  ON asn_profiles (total_hits DESC);

-- Tracks daily-salted actor hashes per hour + path to detect retry loops (>100 req/hr)
CREATE TABLE IF NOT EXISTS actor_bursts (
  bucket_hour   TEXT NOT NULL,
  actor_hash    TEXT NOT NULL,      -- Truncated SHA-256(ip + daily_salt), unlinkable after 24h
  path_pattern  TEXT NOT NULL,
  asn           INTEGER NOT NULL,
  ua_family     TEXT NOT NULL,
  req_count     INTEGER NOT NULL DEFAULT 0,
  PRIMARY KEY (bucket_hour, actor_hash, path_pattern)
);

CREATE INDEX IF NOT EXISTS idx_actor_bursts_bucket_hits
  ON actor_bursts (bucket_hour DESC, req_count DESC);

-- Daily rotating salt (only today's salt is kept; prior days are deleted by cron)
CREATE TABLE IF NOT EXISTS daily_salts (
  day_utc       TEXT PRIMARY KEY,   -- 'YYYY-MM-DD'
  salt          TEXT NOT NULL
);
