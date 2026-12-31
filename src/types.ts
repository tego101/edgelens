export interface Env {
  TRAFFIC_AE: AnalyticsEngineDataset;
  DB: D1Database;
  RESPONSE_STATUS?: string;
  ADMIN_PATH?: string;
  RETENTION_DAYS?: string;
  ADMIN_TOKEN?: string;
}

export type PathCategory =
  | "wordpress_cms"
  | "env_secrets"
  | "git_vcs"
  | "cve_exploit"
  | "robots_sitemap"
  | "root"
  | "api_like"
  | "other";

export interface TelemetryEvent {
  timestampIso: string;
  bucketHour: string;
  dayUtc: string;
  hostname: string;
  method: string;
  statusCode: number;
  pathPattern: string;
  queryKeys: string;
  category: PathCategory;
  country: string;
  asn: number;
  asOrg: string;
  colo: string;
  uaFamily: string;
  httpProto: string;
  tlsVersion: string;
  refererHost: string;
  actorHash: string;
}
