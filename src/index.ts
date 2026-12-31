import { handleDashboardRequest } from "./dashboard";
import {
  classifyPath,
  classifyUserAgent,
  extractQueryKeys,
  extractRefererHost,
  hashActorDaily,
  sanitizePath,
} from "./privacy";
import { getOrCreateDailySalt, recordTelemetryToD1, runMaintenance } from "./storage";
import type { Env, TelemetryEvent } from "./types";

function parseResponseStatus(raw: string | undefined): number {
  const n = Number(raw || "404");
  return n === 204 || n === 403 || n === 404 || n === 410 ? n : 404;
}

export default {
  async fetch(
    request: Request,
    env: Env,
    ctx: ExecutionContext
  ): Promise<Response> {
    const url = new URL(request.url);
    const adminPath = env.ADMIN_PATH || "/__telemetry";

    if (
      url.pathname === adminPath ||
      url.pathname.startsWith(`${adminPath}/`)
    ) {
      return handleDashboardRequest(request, env, adminPath);
    }

    const statusCode = parseResponseStatus(env.RESPONSE_STATUS);
    const now = new Date();
    const timestampIso = now.toISOString();
    const bucketHour = `${timestampIso.slice(0, 13)}:00:00Z`;
    const dayUtc = timestampIso.slice(0, 10);

    const cf = request.cf as
      | {
          asn?: number;
          asOrganization?: string;
          country?: string;
          colo?: string;
          httpProtocol?: string;
          tlsVersion?: string;
        }
      | undefined;

    const pathPattern = sanitizePath(url.pathname);
    const queryKeys = extractQueryKeys(url.search);
    const category = classifyPath(pathPattern);
    const uaFamily = classifyUserAgent(request.headers.get("user-agent"));
    const refererHost = extractRefererHost(request.headers.get("referer"));

    const asn = typeof cf?.asn === "number" ? cf.asn : 0;
    const asOrg = String(cf?.asOrganization || "Unknown").slice(0, 100);
    const country = String(cf?.country || "XX").slice(0, 8);
    const colo = String(cf?.colo || "UNK").slice(0, 12);
    const httpProto = String(cf?.httpProtocol || "unknown").slice(0, 16);
    const tlsVersion = String(cf?.tlsVersion || "none").slice(0, 16);
    const hostname = url.hostname.toLowerCase().slice(0, 120);
    const method = request.method.toUpperCase().slice(0, 12);

    // Non-blocking Analytics Engine write (zero-PII high-cardinality time series)
    if (env.TRAFFIC_AE) {
      env.TRAFFIC_AE.writeDataPoint({
        indexes: [hostname],
        blobs: [
          method,
          pathPattern,
          category,
          uaFamily,
          country,
          asOrg,
          colo,
          httpProto,
          tlsVersion,
          refererHost,
          queryKeys,
        ],
        doubles: [asn, statusCode, 1],
      });
    }

    // Async D1 rollup + daily-salted actor burst detection (never blocks response)
    const clientIp = request.headers.get("cf-connecting-ip") || "";
    ctx.waitUntil(
      (async () => {
        try {
          const salt = await getOrCreateDailySalt(env.DB, dayUtc);
          const actorHash = await hashActorDaily(clientIp, salt);
          const event: TelemetryEvent = {
            timestampIso,
            bucketHour,
            dayUtc,
            hostname,
            method,
            statusCode,
            pathPattern,
            queryKeys,
            category,
            country,
            asn,
            asOrg,
            colo,
            uaFamily,
            httpProto,
            tlsVersion,
            refererHost,
            actorHash,
          };
          await recordTelemetryToD1(env.DB, event);
        } catch (err) {
          console.error("telemetry_d1_error", err);
        }
      })()
    );

    const headers: Record<string, string> = {
      "cache-control": "no-store",
      "x-robots-tag": "noindex, nofollow",
    };

    if (statusCode === 204) {
      return new Response(null, { status: 204, headers });
    }

    return new Response("Not Found\n", {
      status: statusCode,
      headers: { ...headers, "content-type": "text/plain; charset=utf-8" },
    });
  },

  async scheduled(
    _controller: ScheduledController,
    env: Env,
    ctx: ExecutionContext
  ): Promise<void> {
    const retentionDays = Math.max(
      1,
      Math.min(90, Number(env.RETENTION_DAYS || "30") || 30)
    );
    ctx.waitUntil(runMaintenance(env.DB, retentionDays));
  },
} satisfies ExportedHandler<Env>;
