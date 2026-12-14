import { Router } from 'express';
import multer from 'multer';
import { getCurrentUser } from '../auth.ts';
import { broadcastEvent } from '../services/monitoring.ts';
import {
  type DetectionMode,
  detectImageMimeType,
  runLocalMultimodalPipeline,
} from '../services/multimodalPipeline.ts';

export const detectionRouter = Router();

const MAX_IMAGE = 5 * 1024 * 1024;
const VALID_MODES = new Set<DetectionMode>(['text', 'sms', 'emails', 'urls', 'script', 'images', 'chat']);

const upload = multer({
  storage: multer.memoryStorage(),
  limits: { fileSize: MAX_IMAGE },
});

detectionRouter.post(
  '/api/detection/analyze',
  getCurrentUser,
  (req, res, next) => {
    const ct = String(req.headers['content-type'] || '').toLowerCase();
    if (!ct.includes('multipart/form-data')) {
      next();
      return;
    }
    upload.single('file')(req, res, (err: unknown) => {
      if (err) {
        const isLarge = err instanceof Error && err.message.includes('File too large');
        res.status(isLarge ? 413 : 400).json({ detail: isLarge ? 'Image exceeds 5 MiB' : 'Invalid upload' });
        return;
      }
      next();
    });
  },
  async (req, res) => {
    const modeRaw = String(req.body?.mode || '');
    const mode = modeRaw as DetectionMode;
    const text =
      typeof req.body?.text === 'string'
        ? req.body.text.trim()
        : typeof req.body?.query === 'string'
          ? req.body.query.trim()
          : '';
    const legitimateDomain =
      typeof req.body?.legitimateDomain === 'string' ? req.body.legitimateDomain.trim() : '';
    const legitimateUrl =
      typeof req.body?.legitimateUrl === 'string' ? req.body.legitimateUrl.trim() : '';

    if (!VALID_MODES.has(mode)) {
      res.status(400).json({ detail: 'Invalid detection mode' });
      return;
    }

    const fileBuffer = req.file?.buffer || null;
    if (fileBuffer) {
      const mime = detectImageMimeType(fileBuffer);
      if (!mime) {
        res.status(400).json({ detail: 'Image must be PNG, JPEG, GIF, or WebP' });
        return;
      }
    }

    if (mode === 'images' && !fileBuffer) {
      res.status(400).json({ detail: 'Choose an image to analyze' });
      return;
    }
    if (mode !== 'images' && !text && !fileBuffer) {
      res.status(400).json({ detail: 'Enter text, a URL, or upload an image to analyze' });
      return;
    }
    if (text.length > 100000) {
      res.status(400).json({ detail: 'Input exceeds 100,000 characters' });
      return;
    }
    if (mode === 'urls' && !text) {
      res.status(400).json({ detail: 'Enter at least one valid public URL or domain' });
      return;
    }

    const result = await runLocalMultimodalPipeline({
      mode,
      text,
      imageBuffer: fileBuffer,
      legitimateDomain,
      legitimateUrl,
    });

    const severity =
      result.verdict === 'DANGEROUS' ? 'critical' : result.verdict === 'SUSPICIOUS' ? 'high' : 'low';
    const eventType =
      result.verdict === 'DANGEROUS'
        ? 'blocked'
        : result.verdict === 'SUSPICIOUS'
          ? 'threat_detected'
          : mode === 'urls'
            ? 'url_analyzed'
            : mode === 'emails'
              ? 'email_analyzed'
              : 'detection';

    broadcastEvent(eventType, {
      id: `evt-detect-${Date.now()}`,
      mode,
      url: result.extracted_url || undefined,
      verdict: result.verdict,
      severity,
      confidenceScore: result.confidence,
      message:
        mode === 'urls'
          ? `URL detection (${result.verdict}): ${result.extracted_url || text.slice(0, 80)} (fused ${Math.round(result.fusion.fused_prob * 100)}%)`
          : `${mode.toUpperCase()} multimodal fusion completed (${result.verdict}, fused ${Math.round(result.fusion.fused_prob * 100)}%)`,
      timestamp: new Date().toISOString(),
    });

    res.json({
      provider: 'Local Multimodal Fusion',
      model: fileBuffer ? 'Tesseract OCR + Heuristics + Fusion' : 'Heuristics + URL + Fusion',
      mode,
      ...result,
    });
  }
);
