import { NextResponse } from 'next/server';
import { getOptionalViewer } from '@/core/auth/guards';
import { listSuffixCatalogForApi } from '@/services/suffixes';

export const dynamic = 'force-dynamic';

/**
 * Public catalog of enabled suffixes available for registration on this panel.
 * Shared suffixes are visible to everyone; private suffixes only to admins and
 * explicitly granted users.
 */
export async function GET(req: Request) {
  const viewer = await getOptionalViewer(req);
  const rows = listSuffixCatalogForApi(viewer);
  return NextResponse.json({ suffixes: rows });
}
