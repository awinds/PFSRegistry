import { NextResponse } from 'next/server';
import { z } from 'zod';
import { getRegistryDriver } from '@/core/drivers/registry';
import { ApiError, handleApiError, requireAdmin } from '@/core/auth/guards';
import { assertSafeOutboundUrl } from '@/core/net/ssrf';
import { checkRequestRateLimit } from '@/core/net/rate-limit';
import { isSetupCompleted } from '@/services/settings';

const testPfsSchema = z.object({
  baseUrl: z.string().trim().min(1),
  apiToken: z.string().trim().min(4)
});

export async function POST(req: Request) {
  try {
    const completed = isSetupCompleted();
    if (completed) {
      await requireAdmin();
    } else {
      // Setup is not complete yet: this endpoint is unauthenticated, so it must
      // be rate-limited and SSRF-guarded against arbitrary internal hosts.
      const rl = checkRequestRateLimit(req, 'setup.submit');
      if (!rl.allowed) {
        throw new ApiError('Too many setup attempts', 429, 'rate_limited');
      }
    }

    const body = testPfsSchema.parse(await req.json());
    if (body.baseUrl !== 'mock://local') {
      const parsed = await assertSafeOutboundUrl(body.baseUrl, {
        allowHttp: true,
        label: 'PFS Base URL'
      }).catch((err: unknown) => {
        throw new ApiError(
          err instanceof Error ? err.message : 'Invalid PFS Base URL',
          400,
          'invalid_url'
        );
      });
      if (parsed.protocol !== 'https:' && parsed.protocol !== 'http:') {
        throw new ApiError('PFS Base URL must start with https:// or http://', 400, 'invalid_url');
      }
    }

    const driver = getRegistryDriver({
      baseUrl: body.baseUrl,
      apiToken: body.apiToken
    });
    const result = await driver.testConnection();
    return NextResponse.json(result, { status: result.ok ? 200 : 400 });
  } catch (err) {
    return handleApiError(err);
  }
}
