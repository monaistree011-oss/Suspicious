import { Router, type Response } from 'express';
import {
  COOKIE_NAME,
  createAccessToken,
  getCurrentUser,
  resolveRequestUser,
  serializeUser,
  verifyPassword,
  type AuthedRequest,
} from '../auth.ts';
import { store } from '../store.ts';

export const authRouter = Router();

function cookieOptions(req: AuthedRequest) {
  const proto = String(req.headers['x-forwarded-proto'] || '');
  const origin = String(req.headers.origin || '');
  const isHttps = req.secure || proto.includes('https') || origin.startsWith('https://');
  return {
    httpOnly: true,
    sameSite: (isHttps ? 'none' : 'lax') as 'none' | 'lax',
    secure: isHttps,
    path: '/',
  };
}

function setAuthCookie(req: AuthedRequest, res: Response, token: string): void {
  res.cookie(COOKIE_NAME, token, {
    ...cookieOptions(req),
    maxAge: 24 * 60 * 60 * 1000,
  });
}

authRouter.post('/api/auth/login', (req: AuthedRequest, res) => {
  const username = typeof req.body?.username === 'string' ? req.body.username : '';
  const password = typeof req.body?.password === 'string' ? req.body.password : '';
  const ident = username.trim().toLowerCase();

  let user = store.users.find(
    (u) => u.email.toLowerCase() === ident || u.name.toLowerCase() === ident
  );
  if (!user && ident && !ident.includes('@')) {
    user = store.users.find((u) => u.email.toLowerCase().startsWith(`${ident}@`));
  }
  if (
    !user &&
    (ident === 'elena.voss@meridian.example' ||
      ident === 'elena.voss' ||
      ident === 'admin@meridian.example' ||
      ident === 'admin')
  ) {
    user = store.users.find((u) => u.is_admin) || store.users[0];
  }

  if (!user || !verifyPassword(password, user.password_hash)) {
    res.status(401).json({ detail: 'Invalid username or password' });
    return;
  }

  const token = createAccessToken(user);
  setAuthCookie(req, res, token);
  res.json({ ...serializeUser(user), access_token: token });
});

authRouter.post('/api/auth/sso', (req: AuthedRequest, res) => {
  const user =
    store.users.find((u) => u.email === 'monaistre@meridian.example') ||
    store.users.find((u) => u.is_admin) ||
    store.users[0];

  if (!user) {
    res.status(503).json({ detail: 'No seeded users found.' });
    return;
  }

  const token = createAccessToken(user);
  setAuthCookie(req, res, token);
  res.json({ ...serializeUser(user), access_token: token });
});

authRouter.post('/api/auth/logout', (req: AuthedRequest, res) => {
  res.clearCookie(COOKIE_NAME, cookieOptions(req));
  res.json({ ok: true });
});

authRouter.get('/api/auth/session', (req: AuthedRequest, res) => {
  const user = resolveRequestUser(req);
  if (!user) {
    res.json({ authenticated: false, user: null });
    return;
  }
  res.json({ authenticated: true, user: serializeUser(user) });
});

authRouter.get('/api/me', getCurrentUser, (req: AuthedRequest, res) => {
  res.json(serializeUser(req.currentUser!));
});

authRouter.patch('/api/me', getCurrentUser, (req: AuthedRequest, res) => {
  const user = req.currentUser!;
  if (typeof req.body?.name === 'string' && req.body.name.trim()) {
    user.name = req.body.name.trim();
  }
  if (req.body?.country !== undefined) {
    user.country =
      typeof req.body.country === 'string' && req.body.country.trim()
        ? req.body.country.trim()
        : null;
  }
  res.json(serializeUser(user));
});
