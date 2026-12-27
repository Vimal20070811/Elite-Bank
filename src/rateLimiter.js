/**
 * Sliding-window in-memory rate limiter with automatic stale bucket pruning.
 */
export class RateLimiter {
  constructor() {
    this.buckets = new Map();
    this.lastCleanup = Date.now();
  }

  check(key, { max = 60, windowMs = 60_000 } = {}) {
    const now = Date.now();
    if (now - this.lastCleanup > 60_000) {
      this.#cleanup(now);
      this.lastCleanup = now;
    }

    let entry = this.buckets.get(key);
    if (!entry || now >= entry.resetAt) {
      entry = { count: 0, resetAt: now + windowMs };
      this.buckets.set(key, entry);
    }

    entry.count += 1;
    const remaining = Math.max(0, max - entry.count);
    const allowed = entry.count <= max;
    const retryAfterSec = allowed ? 0 : Math.max(1, Math.ceil((entry.resetAt - now) / 1000));

    return { allowed, remaining, retryAfterSec, limit: max, resetAt: entry.resetAt };
  }

  #cleanup(now) {
    for (const [key, entry] of this.buckets.entries()) {
      if (now >= entry.resetAt) {
        this.buckets.delete(key);
      }
    }
  }
}
