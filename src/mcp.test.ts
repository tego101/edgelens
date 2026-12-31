import { describe, expect, test } from "bun:test";
import worker from "./index";
import type { Env } from "./types";

function createMockDb(): D1Database {
  const makeStmt = (sql: string) => ({
    bind: (..._args: unknown[]) => makeStmt(sql),
    all: async () => {
      if (sql.includes("HTTP/1.1")) {
        return {
          results: [
            {
              asn: 218105,
              as_org: "Private Customer",
              country: "US",
              ua_family: "Chrome-UA",
              http_proto: "HTTP/1.1",
              hits: 1280,
            },
          ],
        };
      }
      return { results: [] };
    },
    first: async () => null,
    run: async () => ({ success: true }),
  });

  return {
    prepare: (sql: string) => makeStmt(sql),
    batch: async (stmts: unknown[]) => {
      // Matches the 10-query batch in getTrafficSummary
      if (stmts.length === 10) {
        return [
          {
            results: [
              {
                total_requests: 1614,
                distinct_asns: 42,
                distinct_countries: 20,
                spoofed_browser_hits: 1444,
              },
            ],
          },
          { results: [{ bucket_hour: "2026-12-29T18:00:00Z", requests: 1279 }] },
          {
            results: [
              { category: "wordpress_cms", unique_paths: 873, hits: 930 },
              { category: "cve_exploit", unique_paths: 354, hits: 385 },
              { category: "env_secrets", unique_paths: 8, hits: 8 },
            ],
          },
          { results: [{ path_pattern: "/wp-login.php", total_hits: 7 }] },
          {
            results: [
              {
                asn: 218105,
                as_org: "Private Customer",
                country: "US",
                hits: 1280,
              },
            ],
          },
          { results: [{ country: "US", hits: 1478 }] },
          { results: [{ ua_family: "Chrome-UA", hits: 1086 }] },
          { results: [{ http_proto: "HTTP/1.1", hits: 1444 }] },
          { results: [{ method: "GET", hits: 1606 }] },
          { results: [] },
        ];
      }
      return [];
    },
  } as unknown as D1Database;
}

function makeEnv(overrides: Partial<Env> = {}): Env {
  return {
    DB: createMockDb(),
    TRAFFIC_AE: { writeDataPoint: () => {} } as unknown as AnalyticsEngineDataset,
    ADMIN_PATH: "/__telemetry",
    ADMIN_TOKEN: "test-secret-token",
    ...overrides,
  };
}

const dummyCtx = {
  waitUntil: () => {},
  passThroughOnException: () => {},
} as unknown as ExecutionContext;

function mcpPost(body: unknown, token?: string): Request {
  const headers: Record<string, string> = { "content-type": "application/json" };
  if (token) headers.authorization = `Bearer ${token}`;
  return new Request("https://example.com/__telemetry/mcp", {
    method: "POST",
    headers,
    body: JSON.stringify(body),
  });
}

describe("EdgeLens Streamable HTTP MCP server", () => {
  test("rejects unauthenticated requests with 401 and missing secret with 503", async () => {
    const res401 = await worker.fetch(
      mcpPost({ jsonrpc: "2.0", id: 1, method: "ping" }),
      makeEnv(),
      dummyCtx
    );
    expect(res401.status).toBe(401);

    const res503 = await worker.fetch(
      mcpPost({ jsonrpc: "2.0", id: 1, method: "ping" }, "test-secret-token"),
      makeEnv({ ADMIN_TOKEN: undefined }),
      dummyCtx
    );
    expect(res503.status).toBe(503);
  });

  test("handles CORS preflight OPTIONS without auth", async () => {
    const res = await worker.fetch(
      new Request("https://example.com/__telemetry/mcp", { method: "OPTIONS" }),
      makeEnv(),
      dummyCtx
    );
    expect(res.status).toBe(204);
    expect(res.headers.get("access-control-allow-methods")).toContain("POST");
  });

  test("handles initialize, notifications/initialized, ping, tools/list, and resources/list", async () => {
    const env = makeEnv();

    const initRes = await worker.fetch(
      mcpPost(
        {
          jsonrpc: "2.0",
          id: 1,
          method: "initialize",
          params: { protocolVersion: "2025-03-26" },
        },
        "test-secret-token"
      ),
      env,
      dummyCtx
    );
    const initJson = (await initRes.json()) as {
      result: { serverInfo: { name: string }; protocolVersion: string };
    };
    expect(initRes.status).toBe(200);
    expect(initJson.result.serverInfo.name).toBe("edgelens");
    expect(initJson.result.protocolVersion).toBe("2025-03-26");

    const notifRes = await worker.fetch(
      mcpPost(
        { jsonrpc: "2.0", method: "notifications/initialized" },
        "test-secret-token"
      ),
      env,
      dummyCtx
    );
    expect(notifRes.status).toBe(202);

    const toolsRes = await worker.fetch(
      mcpPost({ jsonrpc: "2.0", id: 2, method: "tools/list" }, "test-secret-token"),
      env,
      dummyCtx
    );
    const toolsJson = (await toolsRes.json()) as {
      result: { tools: Array<{ name: string }> };
    };
    expect(toolsJson.result.tools.length).toBe(8);
    expect(toolsJson.result.tools.map((t) => t.name)).toContain(
      "generate_waf_recommendations"
    );

    const resList = await worker.fetch(
      mcpPost(
        { jsonrpc: "2.0", id: 3, method: "resources/list" },
        "test-secret-token"
      ),
      env,
      dummyCtx
    );
    const resListJson = (await resList.json()) as {
      result: { resources: Array<{ uri: string }> };
    };
    expect(resListJson.result.resources.length).toBe(3);
  });

  test("executes classify_sample_request and generate_waf_recommendations tools", async () => {
    const env = makeEnv();

    const classifyRes = await worker.fetch(
      mcpPost(
        {
          jsonrpc: "2.0",
          id: 4,
          method: "tools/call",
          params: {
            name: "classify_sample_request",
            arguments: {
              path: "/wp-login.php",
              query: "?token=secret123&user=admin",
              user_agent: "Go-http-client/1.1",
            },
          },
        },
        "test-secret-token"
      ),
      env,
      dummyCtx
    );
    const classifyJson = (await classifyRes.json()) as {
      result: {
        structuredContent: {
          sanitizedPath: string;
          category: string;
          queryKeys: string;
          uaFamily: string;
        };
      };
    };
    expect(classifyJson.result.structuredContent.category).toBe("wordpress_cms");
    expect(classifyJson.result.structuredContent.queryKeys).toBe("token,user");
    expect(classifyJson.result.structuredContent.uaFamily).toBe("Go-http-client");

    const wafRes = await worker.fetch(
      mcpPost(
        {
          jsonrpc: "2.0",
          id: 5,
          method: "tools/call",
          params: {
            name: "generate_waf_recommendations",
            arguments: { hours: 168 },
          },
        },
        "test-secret-token"
      ),
      env,
      dummyCtx
    );
    const wafJson = (await wafRes.json()) as {
      result: { structuredContent: { recommendationCount: number; rules: Array<{ expression: string }> } };
    };
    expect(wafJson.result.structuredContent.recommendationCount).toBeGreaterThanOrEqual(3);
    expect(wafJson.result.structuredContent.rules[0].expression).toContain(
      "wp-login.php"
    );
  });

  test("returns JSON-RPC -32601 on unknown method", async () => {
    const res = await worker.fetch(
      mcpPost({ jsonrpc: "2.0", id: 9, method: "does/not/exist" }, "test-secret-token"),
      makeEnv(),
      dummyCtx
    );
    const json = (await res.json()) as { error: { code: number } };
    expect(json.error.code).toBe(-32601);
  });
});
