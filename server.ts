import fs from 'node:fs';
import http from 'node:http';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import cookieParser from 'cookie-parser';
import express from 'express';
import { settings } from './server/config.ts';
import { errorMiddleware } from './server/errors.ts';
import { createRateLimiter, securityHeadersMiddleware } from './server/rateLimit.ts';
import { authRouter } from './server/routes/auth.ts';
import { dashboardRouter } from './server/routes/dashboard.ts';
import { detectionRouter } from './server/routes/detection.ts';
import { investigationRouter } from './server/routes/investigation.ts';
import { iocsRouter } from './server/routes/iocs.ts';
import { monitoringRouter } from './server/routes/monitoring.ts';
import { multimodalRouter } from './server/routes/multimodal.ts';
import { submissionsRouter } from './server/routes/submissions.ts';
import { llmVerifyRouter } from './server/routes/llmVerify.ts';
import { byoLlmRouter } from './server/routes/byoLlm.ts';
import { v1MultimodalRouter } from './server/routes/v1Multimodal.ts';
import { fileScanRouter } from './server/routes/fileScan.ts';
import { modelMetricsRouter } from './server/routes/modelMetrics.ts';
import { sandboxRouter } from './server/routes/sandbox.ts';
import { initMonitoringSocket } from './server/services/monitoring.ts';

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const PORT = Number(process.env.PORT || 3000);
const HOST = process.env.HOST || '0.0.0.0';

async function startServer() {
  const app = express();
  const httpServer = http.createServer(app);
  initMonitoringSocket(httpServer);
  app.set('trust proxy', 1);
  app.use(securityHeadersMiddleware);
  app.use(express.json({ limit: '2mb' }));
  app.use(express.urlencoded({ extended: true }));
  app.use(cookieParser());

  // Health & public config endpoints
  app.get('/api/health', (_req, res) => {
    res.json({
      status: 'ok',
      app_name: settings.appName,
      org_name: settings.orgName,
      report_address: settings.reportAddress,
      version: settings.appVersion,
      virustotal_configured: Boolean(settings.vtApiKey),
    });
  });

  app.get('/api/config', (_req, res) => {
    res.json({
      org_name: settings.orgName,
      report_address: settings.reportAddress,
      app_name: settings.appName,
      version: settings.appVersion,
      virustotal_configured: Boolean(settings.vtApiKey),
    });
  });

  app.get('/api/docs', (_req, res) => {
    res.json({
      title: `${settings.appName} API`,
      version: settings.appVersion,
      endpoints: [
        'GET /api/health',
        'GET /api/config',
        'POST /api/auth/login',
        'POST /api/auth/sso',
        'POST /api/auth/logout',
        'GET /api/me',
        'PATCH /api/me',
        'GET /api/submissions',
        'POST /api/submissions',
        'POST /api/submissions/upload',
        'GET /api/submissions/:id',
        'POST /api/submissions/:id/recheck',
        'POST /api/submissions/:id/comments',
        'GET /api/investigation',
        'PATCH /api/investigation/:id',
        'GET /api/dashboard',
        'GET /api/iocs',
        'GET /api/iocs/stats',
        'POST /api/iocs',
        'POST /api/iocs/check',
        'POST /api/iocs/bulk',
        'POST /api/v1/ioc/check',
        'POST /api/v1/ioc/bulk-check',
        'GET /api/v1/ioc/search',
        'POST /api/v1/ioc/report',
        'POST /api/v1/ioc/block',
        'GET /api/v1/ioc/stats',
        'POST /api/detection/analyze',
        'GET /api/multimodal/providers',
        'POST /api/multimodal/analyze',
        'GET /api/status',
        'POST /api/text_check',
        'POST /api/url_check',
        'POST /api/image_check',
        'POST /api/chat_multipart',
        'POST /api/chat',
        'POST /api/fusion',
        'GET /api/v1/health',
        'GET /api/v1/status',
        'POST /api/v1/analyze/text',
        'POST /api/v1/analyze/url',
        'POST /api/v1/analyze/image',
        'POST /api/v1/analyze/multimodal',
        'POST /api/v1/chat',
        'GET /api/v1/monitoring/events',
        'POST /api/v1/monitoring/probe',
        'POST /api/scan/file',
        'POST /api/analyze-file',
        'GET /api/model/metrics',
        'POST /api/model/metrics/refresh',
        'GET /api/llm/config',
        'PUT /api/llm/config',
        'DELETE /api/llm/config',
        'POST /api/llm/models',
        'POST /api/llm/test',
        'GET /api/sandbox/profiles',
        'GET /api/sandbox/samples',
        'POST /api/sandbox/samples',
        'GET /api/sandbox/samples/:id',
        'DELETE /api/sandbox/samples/:id',
        'POST /api/sandbox/samples/:id/analyze',
        'POST /api/sandbox/samples/:id/ask',
        'POST /api/sandbox/samples/:id/reports',
        'POST /api/sandbox/samples/:id/reports/:reportId/accept-format',
        'GET /api/sandbox/samples/:id/export',
        'POST /api/sandbox/rest-mapping/preview',
      ],
    });
  });

  // Mount API routes
  app.use(authRouter);
  app.use(submissionsRouter);
  app.use(investigationRouter);
  app.use(dashboardRouter);
  app.use(iocsRouter);
  app.use(detectionRouter);
  app.use(fileScanRouter);
  app.use(sandboxRouter);
  app.use(modelMetricsRouter);
  app.use(byoLlmRouter);
  app.use(multimodalRouter);
  app.use('/api/v1', createRateLimiter());
  app.use('/api/v1/llm', llmVerifyRouter);
  app.use(v1MultimodalRouter);
  app.use(monitoringRouter);

  app.use('/api', (_req, res) => {
    res.status(404).json({ detail: 'API route not found' });
  });

  app.use(errorMiddleware);

  const isProd = process.env.NODE_ENV === 'production';

  if (isProd) {
    const rootDist = path.resolve(__dirname, 'dist');
    const frontendDist = path.resolve(__dirname, 'frontend', 'dist');
    const distDir = fs.existsSync(path.join(rootDist, 'index.html')) ? rootDist : frontendDist;
    app.use(express.static(distDir));
    app.get('*', (_req, res) => {
      res.sendFile(path.join(distDir, 'index.html'));
    });
  } else {
    const vitePromise = import('vite').then(({ createServer: createViteServer }) =>
      createViteServer({
        configFile: path.resolve(__dirname, 'vite.config.ts'),
        server: { middlewareMode: true, hmr: false, ws: false },
        appType: 'custom',
      })
    );

    vitePromise.catch((err) => {
      console.error('Failed to initialize Vite:', err);
      process.exit(1);
    });

    app.use(async (req, res, next) => {
      try {
        const vite = await vitePromise;
        vite.middlewares(req, res, next);
      } catch (err) {
        next(err);
      }
    });

    app.get('*', async (req, res, next) => {
      try {
        const vite = await vitePromise;
        const indexPath = path.resolve(__dirname, 'frontend', 'index.html');
        let html = fs.readFileSync(indexPath, 'utf-8');
        html = await vite.transformIndexHtml(req.originalUrl, html);
        res.status(200).set({ 'Content-Type': 'text/html' }).end(html);
      } catch (err) {
        next(err);
      }
    });
  }

  httpServer.listen(PORT, HOST, () => {
    console.log(`Server running on http://${HOST}:${PORT}`);
  });
  httpServer.keepAliveTimeout = 65_000;
  httpServer.headersTimeout = 66_000;
  httpServer.requestTimeout = 180_000;
}

process.on('uncaughtException', (err) => {
  console.error('Uncaught exception in server (kept alive):', err instanceof Error ? err.message : err);
});

process.on('unhandledRejection', (reason) => {
  console.error('Unhandled rejection in server:', reason instanceof Error ? reason.message : reason);
});

startServer().catch((err) => {
  console.error('Failed to start server:', err);
  process.exit(1);
});
