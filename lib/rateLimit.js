// Lightweight in-memory sliding-window rate limiter for Vercel serverless functions.
// Limits per-IP requests per instance to control API cost and abuse.

const buckets = new Map();

export function getClientIp(req) {
  const fwd = req.headers?.["x-forwarded-for"];
  if (typeof fwd === "string" && fwd.length > 0) {
    return fwd.split(",")[0].trim();
  }
  const realIp = req.headers?.["x-real-ip"];
  if (typeof realIp === "string" && realIp.length > 0) {
    return realIp.trim();
  }
  return req.socket?.remoteAddress || "unknown";
}

export function checkRateLimit(key, maxRequests = 20, windowMs = 10 * 60 * 1000) {
  const now = Date.now();
  const cutoff = now - windowMs;

  // Periodic cleanup to keep memory bounded
  if (buckets.size > 2000) {
    for (const [k, stamps] of buckets.entries()) {
      const fresh = stamps.filter((t) => t > cutoff);
      if (fresh.length === 0) buckets.delete(k);
      else buckets.set(k, fresh);
    }
  }

  const existing = (buckets.get(key) || []).filter((t) => t > cutoff);
  if (existing.length >= maxRequests) {
    const oldest = existing[0];
    const retryAfterSec = Math.max(1, Math.ceil((oldest + windowMs - now) / 1000));
    buckets.set(key, existing);
    return { allowed: false, remaining: 0, retryAfterSec };
  }

  existing.push(now);
  buckets.set(key, existing);
  return {
    allowed: true,
    remaining: Math.max(0, maxRequests - existing.length),
    retryAfterSec: 0,
  };
}
