import type { NextFunction, Request, Response } from 'express';

export class ServiceError extends Error {
  statusCode: number;
  detail: string;
  headers?: Record<string, string>;

  constructor(detail: string, statusCode = 500, headers?: Record<string, string>) {
    super(detail);
    this.name = new.target.name;
    this.detail = detail;
    this.statusCode = statusCode;
    this.headers = headers;
  }
}

export class BadInputError extends ServiceError {
  constructor(detail: string) {
    super(detail, 422);
  }
}

export class UnsupportedMediaError extends ServiceError {
  constructor(detail: string) {
    super(detail, 415);
  }
}

export class PayloadTooLargeError extends ServiceError {
  constructor(detail: string) {
    super(detail, 413);
  }
}

export class ModelUnavailableError extends ServiceError {
  constructor(detail: string) {
    super(detail, 503);
  }
}

export class LLMRateLimitError extends ServiceError {
  retryAfter: number;
  provider: string;

  constructor(detail: string, retryAfter = 15, provider = 'llm') {
    const secs = Math.max(1, Math.round(retryAfter));
    super(detail, 429, { 'Retry-After': String(secs) });
    this.retryAfter = secs;
    this.provider = provider;
  }
}

export function errorMiddleware(
  err: unknown,
  _req: Request,
  res: Response,
  next: NextFunction
): void {
  if (res.headersSent) {
    next(err);
    return;
  }

  if (err && typeof err === 'object' && 'code' in err && (err as { code?: string }).code === 'LIMIT_FILE_SIZE') {
    res.status(413).json({
      error: 'Image exceeds maximum upload size limit (25 MB).',
      detail: 'Uploaded file exceeds maximum allowed size (25 MB).',
      status: 413,
    });
    return;
  }

  if (err instanceof SyntaxError && 'body' in err) {
    res.status(400).json({
      error: 'Invalid JSON request body.',
      detail: 'Invalid JSON request body.',
      status: 400,
    });
    return;
  }

  if (err instanceof LLMRateLimitError) {
    res.setHeader('Retry-After', String(err.retryAfter));
    res.status(429).json({
      error: 'Rate limit exceeded',
      detail: err.detail,
      status: 429,
      retry_after: err.retryAfter,
      cooldown_seconds: err.retryAfter,
      provider: err.provider,
      suggestion:
        'Bring your own free API key (Gemini, Groq, OpenAI, OpenRouter) to bypass community limits.',
    });
    return;
  }

  if (err instanceof ServiceError) {
    if (err.headers) {
      for (const [k, v] of Object.entries(err.headers)) {
        res.setHeader(k, v);
      }
    }
    res.status(err.statusCode).json({
      error: err.detail,
      detail: err.detail,
      status: err.statusCode,
    });
    return;
  }

  console.error('[express] unhandled error:', err);
  res.status(500).json({
    error: 'Internal server error',
    detail: 'Internal server error',
    status: 500,
  });
}
