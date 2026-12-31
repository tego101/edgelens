import type { PathCategory } from "./types";

const MAX_PATH_LEN = 200;
const MAX_QUERY_KEYS = 20;

const EMAIL_RE = /[A-Z0-9._%+-]+@[A-Z0-9.-]+\.[A-Z]{2,}/gi;
const UUID_RE =
  /\b[0-9a-f]{8}-[0-9a-f]{4}-[1-5][0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}\b/gi;
const LONG_TOKEN_RE = /(?<=\/)[A-Za-z0-9_-]{24,}(?=\/|$)/g;
const NUMERIC_SEG_RE = /(?<=\/)\d{3,}(?=\/|$)/g;

/**
 * Strips potentially sensitive values (emails, UUIDs, long tokens, numeric IDs)
 * from URL paths and truncates to 200 characters.
 */
export function sanitizePath(rawPathname: string): string {
  let path = rawPathname || "/";
  try {
    path = decodeURIComponent(path);
  } catch {
    // Keep raw path if malformed percent-encoding (common in scanner probes)
  }

  path = path
    .replace(/[\r\n\t\0]/g, "")
    .replace(/\/{2,}/g, "/")
    .replace(EMAIL_RE, ":email")
    .replace(UUID_RE, ":uuid")
    .replace(LONG_TOKEN_RE, ":token")
    .replace(NUMERIC_SEG_RE, ":num");

  if (!path.startsWith("/")) {
    path = `/${path}`;
  }

  return path.length > MAX_PATH_LEN ? path.slice(0, MAX_PATH_LEN) : path;
}

/**
 * Extracts ONLY sorted unique query parameter key names.
 * Query values are NEVER stored.
 */
export function extractQueryKeys(search: string): string {
  if (!search || search === "?") return "";
  const params = new URLSearchParams(search);
  const keys = new Set<string>();

  for (const key of params.keys()) {
    const cleaned = key.replace(/[^A-Za-z0-9_.-]/g, "").slice(0, 40);
    if (cleaned) keys.add(cleaned);
    if (keys.size >= MAX_QUERY_KEYS) break;
  }

  return Array.from(keys).sort().join(",");
}

/**
 * Extracts only the hostname from a Referer header (strips path & query).
 */
export function extractRefererHost(referer: string | null): string {
  if (!referer) return "";
  try {
    const url = new URL(referer);
    return url.hostname.toLowerCase().slice(0, 120);
  } catch {
    return "";
  }
}

/**
 * Groups User-Agent strings into clean families without storing arbitrary UA payloads.
 */
export function classifyUserAgent(ua: string | null): string {
  if (!ua || !ua.trim()) return "Empty/Missing";
  const lower = ua.toLowerCase();

  // AI crawlers & agents
  if (lower.includes("gptbot")) return "GPTBot";
  if (lower.includes("oai-searchbot") || lower.includes("chatgpt-user"))
    return "OpenAI-Search";
  if (lower.includes("claudebot") || lower.includes("anthropic-ai"))
    return "ClaudeBot";
  if (lower.includes("perplexitybot")) return "PerplexityBot";
  if (lower.includes("bytespider")) return "Bytespider";
  if (lower.includes("ccbot")) return "CCBot";
  if (lower.includes("amazonbot")) return "Amazonbot";
  if (lower.includes("meta-externalagent") || lower.includes("facebookexternalhit"))
    return "MetaBot";

  // Search engines & internet scanners
  if (lower.includes("googlebot")) return "Googlebot";
  if (lower.includes("bingbot")) return "Bingbot";
  if (lower.includes("yandexbot")) return "YandexBot";
  if (lower.includes("censys")) return "CensysInspect";
  if (lower.includes("shodan")) return "Shodan";
  if (lower.includes("palo alto") || lower.includes("expanse"))
    return "Cortex/Expanse";
  if (lower.includes("internetmeasurement")) return "InternetMeasurement";
  if (lower.includes("nuclei")) return "Nuclei";
  if (lower.includes("zgrab")) return "ZGrab";
  if (lower.includes("masscan")) return "Masscan";
  if (lower.includes("nikto")) return "Nikto";

  // Programmatic HTTP clients
  if (lower.includes("go-http-client")) return "Go-http-client";
  if (lower.includes("python-requests")) return "python-requests";
  if (lower.includes("python-urllib") || lower.includes("aiohttp") || lower.includes("httpx"))
    return "Python-HTTP";
  if (lower.includes("curl/")) return "curl";
  if (lower.includes("wget/")) return "wget";
  if (lower.includes("axios") || lower.includes("node-fetch") || lower.includes("undici"))
    return "Node-HTTP";
  if (lower.includes("libwww-perl")) return "libwww-perl";
  if (lower.includes("java/") || lower.includes("okhttp")) return "Java-HTTP";
  if (lower.includes("headlesschrome")) return "HeadlessChrome";

  // Standard browser families (often spoofed by bots, still useful to separate)
  if (lower.includes("edg/")) return "Edge-UA";
  if (lower.includes("chrome/") && !lower.includes("chromium")) return "Chrome-UA";
  if (lower.includes("firefox/")) return "Firefox-UA";
  if (lower.includes("safari/") && !lower.includes("chrome")) return "Safari-UA";

  return "Other";
}

/**
 * Classifies sanitized paths into diagnostic buckets.
 */
export function classifyPath(path: string): PathCategory {
  const lower = path.toLowerCase();

  if (lower === "/" || lower === "/index.html" || lower === "/index.php") {
    return "root";
  }

  if (
    lower === "/robots.txt" ||
    lower === "/sitemap.xml" ||
    lower === "/favicon.ico" ||
    lower === "/ads.txt" ||
    lower === "/security.txt" ||
    lower.startsWith("/.well-known/")
  ) {
    return "robots_sitemap";
  }

  if (
    lower.includes("wp-login") ||
    lower.includes("wp-admin") ||
    lower.includes("wp-content") ||
    lower.includes("wp-includes") ||
    lower.includes("xmlrpc.php") ||
    lower.includes("wlwmanifest.xml")
  ) {
    return "wordpress_cms";
  }

  if (
    lower.includes(".env") ||
    lower.includes("config.php") ||
    lower.includes("aws/credentials") ||
    lower.includes("docker-compose") ||
    lower.includes("phpinfo") ||
    lower.includes("secret") ||
    lower.includes("backup")
  ) {
    return "env_secrets";
  }

  if (lower.includes("/.git") || lower.includes("/.svn") || lower.includes("/.hg")) {
    return "git_vcs";
  }

  if (
    lower.includes("boaform") ||
    lower.includes("cgi-bin") ||
    lower.includes("actuator") ||
    lower.includes("HNAP1") ||
    lower.includes("hnap1") ||
    lower.includes("vendor/phpunit") ||
    lower.includes("solr/") ||
    lower.includes("geoserver") ||
    lower.includes("owa/") ||
    lower.includes("autodiscover") ||
    lower.includes("eval-stdin") ||
    lower.includes("jndi:") ||
    lower.includes("..\\") ||
    lower.includes("../") ||
    lower.endsWith(".php") ||
    lower.endsWith(".asp") ||
    lower.endsWith(".aspx") ||
    lower.endsWith(".jsp")
  ) {
    return "cve_exploit";
  }

  if (
    lower.startsWith("/api/") ||
    lower.startsWith("/v1/") ||
    lower.startsWith("/v2/") ||
    lower.startsWith("/graphql") ||
    lower.startsWith("/webhook") ||
    lower.startsWith("/hooks/") ||
    lower.startsWith("/health")
  ) {
    return "api_like";
  }

  return "other";
}

/**
 * Computes a truncated SHA-256 hash of IP + daily rotating salt.
 * Unlinkable across days once the daily salt is purged by cron.
 */
export async function hashActorDaily(ip: string, dailySalt: string): Promise<string> {
  const input = new TextEncoder().encode(`${ip || "unknown"}:${dailySalt}`);
  const digest = await crypto.subtle.digest("SHA-256", input);
  const bytes = new Uint8Array(digest);
  let hex = "";
  for (let i = 0; i < 8; i++) {
    hex += bytes[i].toString(16).padStart(2, "0");
  }
  return hex;
}

/**
 * Constant-time string comparison for admin token verification.
 */
export function constantTimeEqual(a: string, b: string): boolean {
  const enc = new TextEncoder();
  const ab = enc.encode(a);
  const bb = enc.encode(b);
  if (ab.length !== bb.length) return false;
  let diff = 0;
  for (let i = 0; i < ab.length; i++) {
    diff |= ab[i] ^ bb[i];
  }
  return diff === 0;
}
