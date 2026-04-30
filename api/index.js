import { Redis } from "@upstash/redis";

export const config = {
  api: { bodyParser: false },
  maxDuration: 60,
};

const TARGET_BASE = (process.env.TARGET_DOMAIN || "").replace(/\/$/, "");
const API_KEY = process.env.API_KEY || "";

// --- Redis (Upstash)
const redis = Redis.fromEnv();

// --- CONFIG
const RATE_LIMIT = 120; // per minute
const CACHE_TTL = 30; // seconds

const WHITELIST = (process.env.DOMAIN_WHITELIST || "")
  .split(",")
  .map(s => s.trim())
  .filter(Boolean);

// --- security headers strip
const STRIP_HEADERS = new Set([
  "host",
  "connection",
  "keep-alive",
  "proxy-authenticate",
  "proxy-authorization",
  "te",
  "trailer",
  "transfer-encoding",
  "upgrade",
  "forwarded",
]);

function getIP(req) {
  return (
    (req.headers["x-forwarded-for"] || "")
      .split(",")[0]
      .trim() ||
    req.socket?.remoteAddress ||
    "unknown"
  );
}

// --- fingerprint (light anti-bot)
function getFingerprint(req) {
  return [
    req.headers["user-agent"] || "",
    req.headers["accept-language"] || "",
    getIP(req),
  ].join("|");
}

// --- Redis rate limit
async function rateLimit(ip) {
  const key = `rate:${ip}`;
  const count = await redis.incr(key);

  if (count === 1) {
    await redis.expire(key, 60);
  }

  return count <= RATE_LIMIT;
}

// --- caching
async function getCache(key) {
  return await redis.get(key);
}

async function setCache(key, value) {
  await redis.set(key, value, { ex: CACHE_TTL });
}

// --- whitelist
function isAllowedDomain(url) {
  if (!WHITELIST.length) return true;
  return WHITELIST.some(d => url.startsWith(d));
}

// --- headers cleaner
function cleanHeaders(req) {
  const headers = {};

  for (const [k, v] of Object.entries(req.headers)) {
    const key = k.toLowerCase();
    if (STRIP_HEADERS.has(key)) continue;
    if (key.startsWith("x-vercel-")) continue;
    headers[key] = Array.isArray(v) ? v.join(",") : v;
  }

  return headers;
}

// --- fetch with retry
async function fetchWithRetry(url, opts, retries = 2) {
  for (let i = 0; i <= retries; i++) {
    try {
      const res = await fetch(url, opts);
      if (res.ok) return res;
    } catch (e) {}

    await new Promise(r => setTimeout(r, 200 * (i + 1)));
  }

  return fetch(url, opts);
}

export default async function handler(req, res) {
  if (!TARGET_BASE || !TARGET_BASE.startsWith("https://")) {
    return res.status(500).end("Misconfigured TARGET");
  }

  // --- API KEY protection
  if (API_KEY && req.headers["x-api-key"] !== API_KEY) {
    return res.status(403).end("Forbidden");
  }

  const ip = getIP(req);

  // --- rate limit (Redis)
  if (!(await rateLimit(ip))) {
    return res.status(429).end("Rate limit exceeded");
  }

  const url = TARGET_BASE + req.url;

  // --- whitelist
  if (!isAllowedDomain(url)) {
    return res.status(403).end("Domain blocked");
  }

  // --- cache key
  const cacheKey = `cache:${url}`;

  // --- cache hit
  const cached = await getCache(cacheKey);
  if (cached) {
    res.setHeader("x-cache", "HIT");
    return res.end(cached);
  }

  const fingerprint = getFingerprint(req);

  try {
    const method = req.method || "GET";
    const hasBody = method !== "GET" && method !== "HEAD";

    const upstream = await fetchWithRetry(url, {
      method,
      headers: {
        ...cleanHeaders(req),
        "x-fp": fingerprint,
      },
      body: hasBody ? req : undefined,
      redirect: "manual",
    });

    res.statusCode = upstream.status;

    const chunks = [];

    upstream.headers.forEach((v, k) => {
      if (k.toLowerCase() === "transfer-encoding") return;
      try { res.setHeader(k, v); } catch {}
    });

    res.setHeader("x-proxy", "vercel-pro");

    if (!upstream.body) {
      return res.end();
    }

    const reader = upstream.body.getReader();

    while (true) {
      const { done, value } = await reader.read();
      if (done) break;

      chunks.push(value);
      res.write(value);
    }

    const buffer = Buffer.concat(chunks);
    await setCache(cacheKey, buffer);

    res.end();

  } catch (err) {
    console.error("proxy error:", err?.message);
    res.status(502).end("Bad Gateway");
  }
}
