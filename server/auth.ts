import crypto from 'node:crypto';
import type { NextFunction, Request, Response } from 'express';
import jwt from 'jsonwebtoken';
import { settings } from './config.ts';
import { store } from './store.ts';
import type { UserRecord } from './types.ts';

export const COOKIE_NAME = 'suspicious_token';

export interface AuthedRequest extends Request {
  currentUser?: UserRecord;
}

export function hashPassword(password: string): string {
  const salt = crypto.randomBytes(16).toString('hex');
  const digest = crypto.pbkdf2Sync(password, salt, 120000, 32, 'sha256').toString('hex');
  return `pbkdf2_sha256$${salt}$${digest}`;
}

export function verifyPassword(password: string, storedHash: string): boolean {
  try {
    const parts = storedHash.split('$');
    if (parts.length !== 3 || parts[0] !== 'pbkdf2_sha256') return false;
    const [, salt, expectedHex] = parts;
    const digest = crypto.pbkdf2Sync(password, salt, 120000, 32, 'sha256').toString('hex');
    const a = Buffer.from(digest, 'hex');
    const b = Buffer.from(expectedHex, 'hex');
    return a.length === b.length && crypto.timingSafeEqual(a, b);
  } catch {
    return false;
  }
}

export function createAccessToken(user: UserRecord, expiresHours = 24): string {
  return jwt.sign(
    {
      sub: String(user.id),
      email: user.email,
      role: user.role,
    },
    settings.secretKey,
    { algorithm: 'HS256', expiresIn: `${expiresHours}h` }
  );
}

export function decodeToken(token: string): { sub?: string } | null {
  try {
    const decoded = jwt.verify(token, settings.secretKey, { algorithms: ['HS256'] });
    if (typeof decoded === 'object' && decoded !== null) {
      return decoded as { sub?: string };
    }
    return null;
  } catch {
    return null;
  }
}

export function serializeUser(user: UserRecord) {
  return {
    id: user.id,
    name: user.name,
    email: user.email,
    role: user.role,
    is_cert: user.is_cert,
    is_admin: user.is_admin,
    country: user.country,
    created_at: user.created_at,
  };
}

export function resolveRequestUser(req: Request): UserRecord | null {
  let token = req.cookies?.[COOKIE_NAME] as string | undefined;
  if (!token) {
    const authHeader = req.headers.authorization || '';
    if (authHeader.startsWith('Bearer ')) {
      token = authHeader.slice(7).trim();
    }
  }
  if (!token) return null;

  const payload = decodeToken(token);
  if (!payload?.sub) return null;

  return store.users.find((u) => u.id === Number(payload.sub)) ?? null;
}

export function getCurrentUser(req: AuthedRequest, res: Response, next: NextFunction): void {
  const user = resolveRequestUser(req);
  if (!user) {
    res.status(401).json({ detail: 'Not authenticated' });
    return;
  }

  req.currentUser = user;
  next();
}

export function requireCert(req: AuthedRequest, res: Response, next: NextFunction): void {
  getCurrentUser(req, res, () => {
    const user = req.currentUser;
    if (!user || (!user.is_cert && !user.is_admin)) {
      res.status(403).json({ detail: 'CERT role required' });
      return;
    }
    next();
  });
}
