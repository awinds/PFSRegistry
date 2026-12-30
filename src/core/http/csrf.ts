import { NextResponse } from 'next/server';

/**
 * State-changing HTTP methods that must be protected against CSRF.
 */
const MUTATING_METHODS = new Set(['POST', 'PUT', 'PATCH', 'DELETE']);

/**
 * Endpoints that are NOT browser-session authenticated and therefore must not be
 * subject to the same-origin CSRF check:
 *  - `/api/webhooks/*`  — verified by HMAC signature (server-to-server)
 *  - `/api/cron/*`      — verified by Bearer secret / admin auth (external cron)
 *  - `/api/auth/*`      — OAuth login/callback/logout flows, which legitimately
 *                         arrive as cross-site top-level redirects (GET) or as
 *                         SameSite=Lax-protected POSTs; they carry their own
 *                         state/CSRF semantics.
 *  - `/api/setup/...`   — may be called before a session exists (setup wizard).
 *  - `/api/locale`      — cosmetic cookie only; harmless.
 */
const CSRF_EXEMPT_PREFIXES = [
  '/api/webhooks/',
  '/api/cron/',
  '/api/auth/',
  '/api/setup/',
  '/api/locale'
];

function isExempt(pathname: string): boolean {
  return CSRF_EXEMPT_PREFIXES.some(
    (prefix) =>
      pathname === prefix || pathname.startsWith(prefix.endsWith('/') ? prefix : `${prefix}/`)
  );
}

function getExpectedOrigins(request: Request): string[] {
  const origins = new Set<string>();
  const configured = process.env.NEXT_PUBLIC_APP_URL?.trim();
  if (configured) {
    try {
      origins.add(new URL(configured).origin);
    } catch {
      // ignore malformed config
    }
  }
  // Same-origin requests always use the request's own host as origin.
  try {
    origins.add(new URL(request.url).origin);
  } catch {
    // ignore
  }
  const host = request.headers.get('host');
  if (host) {
    const proto = request.headers.get('x-forwarded-proto')?.split(',')[0]?.trim() || 'https';
    origins.add(`${proto}://${host}`);
  }
  return [...origins];
}

/**
 * CSRF protection for cookie-authenticated, state-changing API requests.
 *
 * Strategy: require a same-origin `Origin` header (or, when absent, a valid
 * `Sec-Fetch-Site: same-origin`) on every mutating request. Requests with
 * neither signal are rejected — browsers always send `Origin` on cross-origin
 * POST/PUT/PATCH/DELETE, so a missing `Origin` with no same-origin fetch
 * metadata is treated as untrusted.
 *
 * Returns a 403 response when the request is rejected, otherwise null.
 */
export function enforceCsrf(request: Request, pathname: string): NextResponse | null {
  if (!MUTATING_METHODS.has(request.method.toUpperCase())) return null;
  if (isExempt(pathname)) return null;

  const origin = request.headers.get('origin');
  const secFetchSite = request.headers.get('sec-fetch-site');

  // Modern browsers always attach `Sec-Fetch-Site` to fetch/navigation requests.
  if (secFetchSite) {
    const site = secFetchSite.trim().toLowerCase();
    if (site === 'same-origin' || site === 'none') return null;
    // cross-site / same-site → reject (same-site covers sibling subdomains)
    return deny();
  }

  if (origin) {
    if (origin.trim() === 'null') return deny();
    const expected = getExpectedOrigins(request);
    if (expected.includes(origin.trim())) return null;
    return deny();
  }

  // No Origin and no Sec-Fetch-Site: conservatively reject mutating requests
  // that are not clearly same-origin. (Non-browser clients should not hold a
  // session cookie anyway; APIs that need this can be exempted above.)
  return deny();
}

function deny(): NextResponse {
  return NextResponse.json(
    { error: 'Cross-site request blocked', code: 'csrf_rejected' },
    { status: 403 }
  );
}
