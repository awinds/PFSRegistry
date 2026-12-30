import { NextResponse, type NextRequest } from 'next/server';
import { enforceCsrf } from '@/core/http/csrf';

export function proxy(request: NextRequest) {
  // CSRF protection for cookie-authenticated, state-changing API requests.
  const csrfRejection = enforceCsrf(request, request.nextUrl.pathname);
  if (csrfRejection) return csrfRejection;

  const ref = request.nextUrl.searchParams.get('ref')?.trim().toUpperCase();
  const res = NextResponse.next();

  // Persist invite referral code from ?ref=CODE into an HttpOnly cookie
  if (ref && /^[A-Z0-9]{4,16}$/.test(ref)) {
    res.cookies.set('pfs_ref', ref, {
      httpOnly: true,
      sameSite: 'lax',
      secure: process.env.NODE_ENV === 'production',
      path: '/',
      maxAge: 7 * 24 * 60 * 60
    });
  }

  return res;
}

export const config = {
  matcher: [
    '/((?!_next|[^?]*\\.(?:html?|css|js(?!on)|jpe?g|webp|png|gif|svg|ttf|woff2?|ico|webmanifest)).*)',
    '/(api)(.*)'
  ]
};
