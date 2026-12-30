import { NextResponse } from 'next/server';
import nodemailer from 'nodemailer';
import { z } from 'zod';
import { ApiError, handleApiError, requireAdmin } from '@/core/auth/guards';
import { assertSafeOutboundHost } from '@/core/net/ssrf';
import { checkRequestRateLimit } from '@/core/net/rate-limit';
import { isSetupCompleted } from '@/services/settings';
import { buildTestEmail } from '@/core/drivers/mail/templates';

export const dynamic = 'force-dynamic';

const testSmtpSchema = z.object({
  host: z.string().trim().min(1, 'SMTP host is required').max(255),
  port: z.coerce.number().int().min(1).max(65535).default(587),
  secure: z.boolean().default(false),
  user: z.string().trim().max(255).optional().default(''),
  pass: z.string().max(512).optional().default(''),
  fromEmail: z.string().trim().email('Valid From email is required'),
  fromName: z.string().trim().max(120).optional().default('PFS Registry'),
  toEmail: z.string().trim().email('Valid recipient email is required')
});

/**
 * POST /api/setup/test-smtp
 * Tests arbitrary SMTP credentials (used during Setup Wizard before saving, or by Admin).
 */
export async function POST(req: Request) {
  try {
    const completed = isSetupCompleted();
    if (completed) {
      await requireAdmin();
    } else {
      // Setup is not complete yet: this endpoint is unauthenticated, so it must
      // be rate-limited and protected from connecting to arbitrary internal hosts.
      const rl = checkRequestRateLimit(req, 'setup.submit');
      if (!rl.allowed) {
        throw new ApiError('Too many setup attempts', 429, 'rate_limited');
      }
    }

    const body = testSmtpSchema.parse(await req.json());
    const safeHost = await assertSafeOutboundHost(body.host, 'SMTP host').catch((err: unknown) => {
      throw new ApiError(
        err instanceof Error ? err.message : 'Invalid SMTP host',
        400,
        'invalid_smtp_host'
      );
    });
    const transporter = nodemailer.createTransport({
      host: safeHost,
      port: body.port,
      secure: body.secure,
      ...(body.user ? { auth: { user: body.user, pass: body.pass } } : {}),
      connectionTimeout: 10_000,
      greetingTimeout: 10_000,
      socketTimeout: 15_000
    });

    await transporter.verify();
    const tpl = buildTestEmail();
    const from = body.fromName
      ? `"${body.fromName.replace(/"/g, '')}" <${body.fromEmail}>`
      : body.fromEmail;

    const info = await transporter.sendMail({
      from,
      to: body.toEmail,
      subject: tpl.subject,
      html: tpl.html,
      text: tpl.text
    });

    return NextResponse.json({
      ok: true,
      messageId: info.messageId
    });
  } catch (err) {
    if (err instanceof ApiError) return handleApiError(err);
    if (err instanceof z.ZodError) return handleApiError(err);
    console.error('[setup/test-smtp] SMTP test failed:', err);
    return NextResponse.json(
      {
        ok: false,
        error: 'SMTP connection or delivery failed',
        code: 'smtp_test_failed'
      },
      { status: 400 }
    );
  }
}
