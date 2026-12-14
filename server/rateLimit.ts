import type { NextFunction, Request, Response } from 'express';
import { settings } from './config.ts';

class SlidingWindowRateLimiter {
  private hits = new Map<string, number[]>();

  isAllowed(key: string, limit: number, windowSeconds: number): { allowed: boolean; retryAfter: number } {
    const now = Date.now() / 1000;
    const cutoff = now - windowSeconds;
    const timestamps = (this.hits.get(key) || []).filter((t) => t > cutoff);

    if (timestamps.length >= limit) {
      const retryAfter = Math.max(1, Math.ceil(timestamps[0] + windowSeconds - now));
      this.hits.set(key, timestamps);
      return { allowed: false, retryAfter };
    }

    timestamps.push(now);
    this.hits.set(key, timestamps);
    if (this.hits.size > 5000) {
      this.prune(cutoff);
    }
    return { allowed: true, retryAfter: 0 };
  }

  private prune(cutoff: number): void {
    for (const [k, v] of this.hits.entries()) {
      const kept = v.filter((t) => t > cutoff);
      if (kept.length === 0) {
        this.hits.delete(k);
      } else {
        this.hits.set(k, kept);
      }
    }
  }
}

const limiter = new SlidingWindowRateLimiter();

function getClientIp(req: Request): string {
  const xff = req.header('x-forwarded-for');
  if (xff) return xff.split(',')[0].trim();
  const realIp = req.header('x-real-ip');
  if (realIp) return realIp.trim();
  return req.ip || 'unknown';
}

export function securityHeadersMiddleware(_req: Request, res: Response, next: NextFunction): void {
  res.setHeader('X-Content-Type-Options', 'nosniff');
  res.setHeader('Referrer-Policy', 'strict-origin-when-cross-origin');
  res.setHeader('Permissions-Policy', 'camera=(), microphone=(), geolocation=()');
  next();
}

export function createRateLimiter() {
  return (req: Request, res: Response, next: NextFunction): void => {
    const reqPath = req.path || req.originalUrl || '';

    const hasByokKey = Boolean(req.header('x-llm-api-key')?.trim());

    if (
      !settings.rateLimitEnabled ||
      hasByokKey ||
      reqPath === '/api/health' ||
      reqPath === '/api/config' ||
      reqPath === '/api/docs' ||
      reqPath.startsWith('/api/v1/health') ||
      reqPath.startsWith('/api/v1/status') ||
      reqPath.startsWith('/api/v1/llm/') ||
      reqPath.startsWith('/api/auth/')
    ) {
      next();
      return;
    }

    const clientIp = getClientIp(req);

    const globalCheck = limiter.isAllowed(`global:${clientIp}`, settings.rateLimitPerMinute, 60);
    if (!globalCheck.allowed) {
      res.setHeader('Retry-After', String(globalCheck.retryAfter));
      res.status(429).json({
        detail: `Rate limit exceeded. Try again in ${globalCheck.retryAfter} seconds.`,
        retry_after: globalCheck.retryAfter,
        cooldown_seconds: globalCheck.retryAfter,
        provider: 'server',
        suggestion:
          'Bring your own free API key (Gemini, Groq, OpenAI, OpenRouter) to bypass community limits.',
      });
      return;
    }

    if (reqPath.includes('/analyze') || reqPath.includes('/chat')) {
      const aiCheck = limiter.isAllowed(`ai:${clientIp}`, settings.rateLimitAiPerMinute, 60);
      if (!aiCheck.allowed) {
        res.setHeader('Retry-After', String(aiCheck.retryAfter));
        res.status(429).json({
          detail: `Analysis rate limit exceeded. Try again in ${aiCheck.retryAfter} seconds.`,
          retry_after: aiCheck.retryAfter,
          cooldown_seconds: aiCheck.retryAfter,
          provider: 'server',
          suggestion:
            'Bring your own free API key (Gemini, Groq, OpenAI, OpenRouter) to bypass community limits.',
        });
        return;
      }
    }

    next();
  };
}
