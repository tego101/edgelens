import {
  classifyPath,
  classifyUserAgent,
  extractQueryKeys,
  extractRefererHost,
  sanitizePath,
} from "./privacy";
import {
  detectRetryLoops,
  detectSpoofedBrowsers,
  generateWafRecommendations,
  getHourlySeries,
  getTrafficSummary,
  listTopAsns,
  listTopPaths,
} from "./queries";
import type { Env, PathCategory } from "./types";

const PROTOCOL_VERSION = "2025-03-26";
const SERVER_INFO = {
  name: "edgelens",
  version: "0.2.0",
};

interface JsonRpcRequest {
  jsonrpc: "2.0";
  id?: string | number | null;
  method: string;
  params?: Record<string, unknown>;
}

const VALID_CATEGORIES = new Set<PathCategory>([
  "wordpress_cms",
  "env_secrets",
  "git_vcs",
  "cve_exploit",
  "robots_sitemap",
  "root",
  "api_like",
  "other",
]);

const MCP_TOOLS = [
  {
    name: "get_traffic_summary",
    description:
      "Get full EdgeLens telemetry summary (totals, spoofed HTTP/1.1 browser count, hourly series, path categories, top paths, top ASNs, countries, UA families, HTTP protocols, methods, and retry-loop alerts).",
    inputSchema: {
      type: "object",
      properties: {
        hours: {
          type: "integer",
          description: "Lookback window in hours (1 to 720, default 24).",
          minimum: 1,
          maximum: 720,
          default: 24,
        },
      },
      additionalProperties: false,
    },
  },
  {
    name: "list_top_paths",
    description:
      "List top sanitized URL paths observed at the edge, optionally filtered by scanner category or substring search.",
    inputSchema: {
      type: "object",
      properties: {
        category: {
          type: "string",
          enum: Array.from(VALID_CATEGORIES),
          description: "Filter by EdgeLens path category.",
        },
        search: {
          type: "string",
          description: "Case-insensitive substring match against sanitized path_pattern (e.g. '.php', 'wp-').",
        },
        limit: {
          type: "integer",
          minimum: 1,
          maximum: 200,
          default: 50,
        },
      },
      additionalProperties: false,
    },
  },
  {
    name: "list_top_asns",
    description:
      "List top ASNs and network organizations hitting the domain, optionally filtered by ISO country code.",
    inputSchema: {
      type: "object",
      properties: {
        hours: { type: "integer", minimum: 1, maximum: 720, default: 24 },
        country: {
          type: "string",
          description: "Optional 2-letter ISO country code (e.g. 'US', 'FR').",
        },
        limit: { type: "integer", minimum: 1, maximum: 100, default: 25 },
      },
      additionalProperties: false,
    },
  },
  {
    name: "detect_spoofed_browsers",
    description:
      "Detect scripted bots/scanners claiming modern browser User-Agents (Chrome, Firefox, Safari, Edge) while negotiating HTTP/1.1 or HTTP/1.0.",
    inputSchema: {
      type: "object",
      properties: {
        hours: { type: "integer", minimum: 1, maximum: 720, default: 24 },
        limit: { type: "integer", minimum: 1, maximum: 100, default: 25 },
      },
      additionalProperties: false,
    },
  },
  {
    name: "detect_retry_loops",
    description:
      "Find high-frequency bursts where a single daily-salted actor hits the same path repeatedly in one hour.",
    inputSchema: {
      type: "object",
      properties: {
        hours: { type: "integer", minimum: 1, maximum: 720, default: 24 },
        min_requests_per_hour: {
          type: "integer",
          minimum: 5,
          maximum: 100000,
          default: 50,
        },
        limit: { type: "integer", minimum: 1, maximum: 100, default: 25 },
      },
      additionalProperties: false,
    },
  },
  {
    name: "get_hourly_series",
    description:
      "Get hourly request volume time series with optional filters by ASN, country, or User-Agent family.",
    inputSchema: {
      type: "object",
      properties: {
        hours: { type: "integer", minimum: 1, maximum: 720, default: 24 },
        asn: { type: "integer", description: "Optional ASN filter (e.g. 218105)." },
        country: { type: "string", description: "Optional 2-letter country code." },
        ua_family: {
          type: "string",
          description: "Optional normalized UA family (e.g. 'Chrome-UA', 'GPTBot').",
        },
      },
      additionalProperties: false,
    },
  },
  {
    name: "generate_waf_recommendations",
    description:
      "Analyze live EdgeLens telemetry and generate ready-to-paste Cloudflare WAF Custom Rule expressions for observed scanners, spoofed HTTP/1.1 browsers, and high-volume ASNs.",
    inputSchema: {
      type: "object",
      properties: {
        hours: { type: "integer", minimum: 1, maximum: 720, default: 168 },
      },
      additionalProperties: false,
    },
  },
  {
    name: "classify_sample_request",
    description:
      "Dry-run EdgeLens's zero-PII sanitizer and classifier on a sample path, query string, User-Agent, and Referer.",
    inputSchema: {
      type: "object",
      properties: {
        path: { type: "string", description: "URL pathname to sanitize and classify." },
        query: { type: "string", description: "Optional raw query string (values will be stripped)." },
        user_agent: { type: "string", description: "Optional User-Agent header." },
        referer: { type: "string", description: "Optional Referer header." },
      },
      required: ["path"],
      additionalProperties: false,
    },
  },
] as const;

const MCP_RESOURCES = [
  {
    uri: "edgelens://summary/24h",
    name: "EdgeLens 24h Traffic Summary",
    description: "Live 24-hour EdgeLens telemetry rollup as JSON.",
    mimeType: "application/json",
  },
  {
    uri: "edgelens://summary/7d",
    name: "EdgeLens 7-Day Traffic Summary",
    description: "Live 168-hour (7-day) EdgeLens telemetry rollup as JSON.",
    mimeType: "application/json",
  },
  {
    uri: "edgelens://waf/recommendations",
    name: "Cloudflare WAF Recommendations (7d)",
    description: "Generated Cloudflare WAF expressions based on the last 7 days of telemetry.",
    mimeType: "application/json",
  },
] as const;

const CORS_HEADERS: Record<string, string> = {
  "access-control-allow-origin": "*",
  "access-control-allow-methods": "POST, OPTIONS",
  "access-control-allow-headers": "Content-Type, Authorization, Mcp-Session-Id",
  "cache-control": "no-store",
};

function rpcResult(id: string | number | null | undefined, result: unknown): Response {
  return Response.json(
    { jsonrpc: "2.0", id: id ?? null, result },
    { status: 200, headers: CORS_HEADERS }
  );
}

function rpcError(
  id: string | number | null | undefined,
  code: number,
  message: string,
  status = 200
): Response {
  return Response.json(
    { jsonrpc: "2.0", id: id ?? null, error: { code, message } },
    { status, headers: CORS_HEADERS }
  );
}

async function executeTool(
  name: string,
  args: Record<string, unknown>,
  env: Env
): Promise<{ content: Array<{ type: "text"; text: string }>; structuredContent?: unknown; isError?: boolean }> {
  let payload: unknown;

  switch (name) {
    case "get_traffic_summary":
      payload = await getTrafficSummary(env.DB, args.hours ?? 24);
      break;

    case "list_top_paths": {
      const cat =
        typeof args.category === "string" &&
        VALID_CATEGORIES.has(args.category as PathCategory)
          ? (args.category as PathCategory)
          : undefined;
      payload = await listTopPaths(env.DB, {
        category: cat,
        search: typeof args.search === "string" ? args.search : undefined,
        limit: typeof args.limit === "number" ? args.limit : undefined,
      });
      break;
    }

    case "list_top_asns":
      payload = await listTopAsns(env.DB, {
        hours: typeof args.hours === "number" ? args.hours : undefined,
        country: typeof args.country === "string" ? args.country : undefined,
        limit: typeof args.limit === "number" ? args.limit : undefined,
      });
      break;

    case "detect_spoofed_browsers":
      payload = await detectSpoofedBrowsers(env.DB, {
        hours: typeof args.hours === "number" ? args.hours : undefined,
        limit: typeof args.limit === "number" ? args.limit : undefined,
      });
      break;

    case "detect_retry_loops":
      payload = await detectRetryLoops(env.DB, {
        hours: typeof args.hours === "number" ? args.hours : undefined,
        minRequestsPerHour:
          typeof args.min_requests_per_hour === "number"
            ? args.min_requests_per_hour
            : undefined,
        limit: typeof args.limit === "number" ? args.limit : undefined,
      });
      break;

    case "get_hourly_series":
      payload = await getHourlySeries(env.DB, {
        hours: typeof args.hours === "number" ? args.hours : undefined,
        asn: typeof args.asn === "number" ? args.asn : undefined,
        country: typeof args.country === "string" ? args.country : undefined,
        uaFamily:
          typeof args.ua_family === "string" ? args.ua_family : undefined,
      });
      break;

    case "generate_waf_recommendations":
      payload = await generateWafRecommendations(env.DB, args.hours ?? 168);
      break;

    case "classify_sample_request": {
      if (typeof args.path !== "string") {
        return {
          isError: true,
          content: [{ type: "text", text: "Missing required string parameter: path" }],
        };
      }
      const sanitizedPath = sanitizePath(args.path);
      payload = {
        sanitizedPath,
        category: classifyPath(sanitizedPath),
        queryKeys: extractQueryKeys(
          typeof args.query === "string" ? args.query : ""
        ),
        uaFamily: classifyUserAgent(
          typeof args.user_agent === "string" ? args.user_agent : null
        ),
        refererHost: extractRefererHost(
          typeof args.referer === "string" ? args.referer : null
        ),
      };
      break;
    }

    default:
      return {
        isError: true,
        content: [{ type: "text", text: `Unknown tool: ${name}` }],
      };
  }

  return {
    content: [{ type: "text", text: JSON.stringify(payload, null, 2) }],
    structuredContent: payload,
  };
}

export async function handleMcpRequest(
  request: Request,
  env: Env
): Promise<Response> {
  if (request.method === "OPTIONS") {
    return new Response(null, { status: 204, headers: CORS_HEADERS });
  }

  if (request.method !== "POST") {
    return new Response("Method Not Allowed: use POST with JSON-RPC 2.0", {
      status: 405,
      headers: { ...CORS_HEADERS, allow: "POST, OPTIONS" },
    });
  }

  let body: JsonRpcRequest;
  try {
    body = (await request.json()) as JsonRpcRequest;
  } catch {
    return rpcError(null, -32700, "Parse error: invalid JSON", 400);
  }

  if (!body || body.jsonrpc !== "2.0" || typeof body.method !== "string") {
    return rpcError(body?.id, -32600, "Invalid Request", 400);
  }

  // Notifications have no id and expect 202 Accepted
  if (body.id === undefined && body.method.startsWith("notifications/")) {
    return new Response(null, { status: 202, headers: CORS_HEADERS });
  }

  try {
    switch (body.method) {
      case "initialize": {
        const clientProto =
          typeof body.params?.protocolVersion === "string"
            ? body.params.protocolVersion
            : PROTOCOL_VERSION;
        return rpcResult(body.id, {
          protocolVersion:
            clientProto === "2024-11-05" ? "2024-11-05" : PROTOCOL_VERSION,
          capabilities: {
            tools: { listChanged: false },
            resources: { listChanged: false, subscribe: false },
          },
          serverInfo: SERVER_INFO,
        });
      }

      case "ping":
        return rpcResult(body.id, {});

      case "tools/list":
        return rpcResult(body.id, { tools: MCP_TOOLS });

      case "tools/call": {
        const toolName = body.params?.name;
        const toolArgs =
          body.params?.arguments && typeof body.params.arguments === "object"
            ? (body.params.arguments as Record<string, unknown>)
            : {};
        if (typeof toolName !== "string") {
          return rpcError(body.id, -32602, "Invalid params: missing tool name");
        }
        const result = await executeTool(toolName, toolArgs, env);
        return rpcResult(body.id, result);
      }

      case "resources/list":
        return rpcResult(body.id, { resources: MCP_RESOURCES });

      case "resources/read": {
        const uri = body.params?.uri;
        if (typeof uri !== "string") {
          return rpcError(body.id, -32602, "Invalid params: missing resource uri");
        }
        let data: unknown;
        if (uri === "edgelens://summary/24h") {
          data = await getTrafficSummary(env.DB, 24);
        } else if (uri === "edgelens://summary/7d") {
          data = await getTrafficSummary(env.DB, 168);
        } else if (uri === "edgelens://waf/recommendations") {
          data = await generateWafRecommendations(env.DB, 168);
        } else {
          return rpcError(body.id, -32002, `Resource not found: ${uri}`);
        }
        return rpcResult(body.id, {
          contents: [
            {
              uri,
              mimeType: "application/json",
              text: JSON.stringify(data, null, 2),
            },
          ],
        });
      }

      default:
        return rpcError(body.id, -32601, `Method not found: ${body.method}`);
    }
  } catch (err) {
    const msg = err instanceof Error ? err.message : "Internal server error";
    return rpcError(body.id, -32603, msg, 500);
  }
}
