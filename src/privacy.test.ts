import { describe, expect, test } from "bun:test";
import {
  classifyPath,
  classifyUserAgent,
  constantTimeEqual,
  extractQueryKeys,
  extractRefererHost,
  hashActorDaily,
  sanitizePath,
} from "./privacy";

describe("privacy & classification helpers", () => {
  test("sanitizePath strips emails, UUIDs, long tokens, and numeric IDs", () => {
    expect(
      sanitizePath(
        "/api/users/alice@example.com/550e8400-e29b-41d4-a716-446655440000/123456/eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9"
      )
    ).toBe("/api/users/:email/:uuid/:num/:token");
  });

  test("sanitizePath truncates overly long paths and handles bad encoding", () => {
    const longPath = "/seg".repeat(80);
    expect(sanitizePath(longPath).length).toBe(200);
    expect(sanitizePath("/%E0%A4%A")).toBe("/%E0%A4%A");
  });

  test("extractQueryKeys strips all values and returns sorted unique keys", () => {
    expect(extractQueryKeys("?token=supersecret&id=42&token=other&b=1")).toBe(
      "b,id,token"
    );
    expect(extractQueryKeys("")).toBe("");
  });

  test("extractRefererHost keeps only hostname", () => {
    expect(
      extractRefererHost("https://Example.COM/private/path?secret=123")
    ).toBe("example.com");
    expect(extractRefererHost("not-a-url")).toBe("");
    expect(extractRefererHost(null)).toBe("");
  });

  test("classifyUserAgent groups bots, AI crawlers, HTTP clients, and browsers", () => {
    expect(classifyUserAgent("Mozilla/5.0 (compatible; GPTBot/1.0)")).toBe(
      "GPTBot"
    );
    expect(classifyUserAgent("Go-http-client/1.1")).toBe("Go-http-client");
    expect(classifyUserAgent("python-requests/2.31.0")).toBe("python-requests");
    expect(classifyUserAgent("Nuclei - Open-source project")).toBe("Nuclei");
    expect(classifyUserAgent("")).toBe("Empty/Missing");
  });

  test("classifyPath tags common scanner probes vs API routes", () => {
    expect(classifyPath("/")).toBe("root");
    expect(classifyPath("/wp-login.php")).toBe("wordpress_cms");
    expect(classifyPath("/.env")).toBe("env_secrets");
    expect(classifyPath("/.git/config")).toBe("git_vcs");
    expect(classifyPath("/cgi-bin/luci")).toBe("cve_exploit");
    expect(classifyPath("/api/v1/webhook")).toBe("api_like");
    expect(classifyPath("/robots.txt")).toBe("robots_sitemap");
  });

  test("hashActorDaily is deterministic within a day and changes with salt", async () => {
    const h1 = await hashActorDaily("203.0.113.10", "salt-day-1");
    const h2 = await hashActorDaily("203.0.113.10", "salt-day-1");
    const h3 = await hashActorDaily("203.0.113.10", "salt-day-2");
    expect(h1).toBe(h2);
    expect(h1).not.toBe(h3);
    expect(h1.length).toBe(16);
  });

  test("constantTimeEqual compares strings safely", () => {
    expect(constantTimeEqual("secret-token", "secret-token")).toBe(true);
    expect(constantTimeEqual("secret-token", "secret-tokeN")).toBe(false);
    expect(constantTimeEqual("short", "longer")).toBe(false);
  });
});
