import { clientIp, ipRateLimitKey } from './real-ip';

export interface RateLimitRule {
  limit: number;
  windowMs: number;
}

export const RATE_LIMIT_BUCKETS: Record<string, RateLimitRule> = {
  'domains.check': { limit: 60, windowMs: 60_000 },
  'domains.register': { limit: 10, windowMs: 300_000 },
  'domains.update': { limit: 30, windowMs: 300_000 },
  'domains.renew': { limit: 10, windowMs: 300_000 },
  'auth.login': { limit: 15, windowMs: 300_000 },
  'auth.oauth': { limit: 30, windowMs: 300_000 },
  'setup.submit': { limit: 10, windowMs: 300_000 },
  'admin.write': { limit: 60, windowMs: 60_000 }
};

const MAX_STORE_ENTRIES = 10_000;

interface BucketEntry {
  timestamps: number[];
  /** Window length of the bucket that created this entry (for expiry pruning). */
  windowMs: number;
}

const globalStore = globalThis as unknown as {
  __pfsRateLimitStore?: Map<string, BucketEntry>;
};

function getStore(): Map<string, BucketEntry> {
  if (!globalStore.__pfsRateLimitStore) {
    globalStore.__pfsRateLimitStore = new Map();
  }
  return globalStore.__pfsRateLimitStore;
}

export interface RateLimitResult {
  allowed: boolean;
  remaining: number;
  retryAfterSec: number;
}

/**
 * Evicts stale entries from the store before falling back to removing the
 * least-recently-touched entry. This prevents a spray attack with many distinct
 * identities from evicting legitimate buckets and thereby bypassing limits.
 */
function pruneStore(store: Map<string, BucketEntry>, now: number): void {
  if (store.size <= MAX_STORE_ENTRIES) return;

  // 1. Drop entries whose entire timestamp window has expired.
  for (const [key, entry] of store) {
    const cutoff = now - entry.windowMs;
    const latest = entry.timestamps.length ? entry.timestamps[entry.timestamps.length - 1] : 0;
    const oldest = entry.timestamps[0] ?? 0;
    // An entry is stale if it has no timestamps or all are older than its window.
    if (entry.timestamps.length === 0 || latest <= cutoff) {
      store.delete(key);
    } else if (oldest <= cutoff && entry.timestamps.length === 1) {
      store.delete(key);
    }
  }

  // 2. If still over the cap, remove the oldest entries (Map preserves insertion
  //    order and we re-insert on touch, so this approximates LRU).
  while (store.size > MAX_STORE_ENTRIES) {
    const firstKey = store.keys().next().value;
    if (firstKey === undefined) break;
    store.delete(firstKey);
  }
}

export function checkRateLimit(
  bucket: keyof typeof RATE_LIMIT_BUCKETS | string,
  identity: string,
  now = Date.now()
): RateLimitResult {
  const rule = RATE_LIMIT_BUCKETS[bucket] ?? { limit: 60, windowMs: 60_000 };
  const store = getStore();
  const key = `${bucket}:${identity}`;
  const cutoff = now - rule.windowMs;

  let entry = store.get(key);
  if (!entry) {
    entry = { timestamps: [], windowMs: rule.windowMs };
  } else {
    // Re-insert so insertion order ~ recency (LRU approximation).
    store.delete(key);
  }
  entry.windowMs = rule.windowMs;
  store.set(key, entry);

  entry.timestamps = entry.timestamps.filter((ts) => ts > cutoff);

  if (entry.timestamps.length >= rule.limit) {
    const oldest = entry.timestamps[0] ?? now;
    const retryAfterSec = Math.max(1, Math.ceil((oldest + rule.windowMs - now) / 1000));
    return { allowed: false, remaining: 0, retryAfterSec };
  }

  entry.timestamps.push(now);

  pruneStore(store, now);

  return {
    allowed: true,
    remaining: Math.max(0, rule.limit - entry.timestamps.length),
    retryAfterSec: 0
  };
}

export function checkRequestRateLimit(
  req: Request,
  bucket: keyof typeof RATE_LIMIT_BUCKETS | string,
  userId?: string
): RateLimitResult {
  const identity = userId ? `u:${userId}` : `ip:${ipRateLimitKey(clientIp(req))}`;
  return checkRateLimit(bucket, identity);
}

export function clearRateLimitsForTests(): void {
  getStore().clear();
}
