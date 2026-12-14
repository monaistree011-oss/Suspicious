import { Router, type NextFunction, type Request, type RequestHandler, type Response } from 'express';
import multer from 'multer';
import { resolveRequestUser } from '../auth.ts';
import { settings } from '../config.ts';
import {
  BadInputError,
  PayloadTooLargeError,
  UnsupportedMediaError,
} from '../errors.ts';
import { extractSingleUrl, fuseAll, fusedProbToVerdict } from '../services/fusion.ts';
import { extractLlmConfig, llmService, type RequestLlmConfig } from '../services/llm.ts';
import { broadcastEvent } from '../services/monitoring.ts';
import {
  derivePipelineContributions,
  detectImageMimeType,
  heuristicIntent,
  type LocalMultimodalOutput,
  runLocalMultimodalPipeline,
} from '../services/multimodalPipeline.ts';
import { ocrService } from '../services/ocr.ts';
import { recordDetectionSubmission } from '../services/submissionRecorder.ts';

export const v1MultimodalRouter = Router();

const upload = multer({
  storage: multer.memoryStorage(),
  limits: { fileSize: settings.maxUploadBytes },
});

const uploadAnyImage = upload.fields([
  { name: 'file', maxCount: 1 },
  { name: 'image_file', maxCount: 1 },
]);

function asyncHandler(
  fn: (req: Request, res: Response, next: NextFunction) => Promise<void> | void
): RequestHandler {
  return (req, res, next) => {
    Promise.resolve(fn(req, res, next)).catch(next);
  };
}

function handleUpload(req: Request, res: Response, next: NextFunction) {
  const ct = String(req.headers['content-type'] || '').toLowerCase();
  if (!ct.includes('multipart/form-data')) {
    next();
    return;
  }
  uploadAnyImage(req, res, (err: unknown) => {
    if (err) {
      if (err instanceof Error && (err.message.includes('File too large') || (err as { code?: string }).code === 'LIMIT_FILE_SIZE')) {
        next(new PayloadTooLargeError(`Image exceeds ${settings.maxUploadMb} MB upload limit.`));
        return;
      }
      next(new BadInputError('Invalid multipart image upload.'));
      return;
    }
    next();
  });
}

function getUploadedFile(req: Request): Express.Multer.File | undefined {
  const filesMap = req.files as Record<string, Express.Multer.File[]> | undefined;
  return filesMap ? filesMap.file?.[0] || filesMap.image_file?.[0] : req.file;
}

function validateImageOrThrow(file: Express.Multer.File): string {
  if (file.size > settings.maxUploadBytes) {
    throw new PayloadTooLargeError(`Image exceeds ${settings.maxUploadMb} MB upload limit.`);
  }
  const mime = detectImageMimeType(file.buffer);
  if (!mime) {
    throw new UnsupportedMediaError('Unsupported image format. Please upload PNG, JPEG, GIF, or WebP.');
  }
  return mime;
}

function validateTextOrThrow(text: string): string {
  const trimmed = text.trim();
  if (trimmed.length > settings.maxTextChars) {
    throw new BadInputError(`Input exceeds maximum ${settings.maxTextChars.toLocaleString()} characters.`);
  }
  return trimmed;
}

async function enrichWithLlm(params: {
  modality: string;
  base: LocalMultimodalOutput;
  content: string;
  imageBuffer?: Buffer | null;
  imageMime?: string | null;
  userId?: number | null;
  llmConfig?: RequestLlmConfig | null;
}) {
  const startedAt = Date.now() - params.base.latency_ms;
  let result = { ...params.base };
  let visionScore: number | null = null;

  // Optional vision signal when server LLM provider is configured and image is supplied
  if (params.imageBuffer && params.imageMime && llmService.isConfigured(params.userId, params.llmConfig)) {
    const vision = await llmService.classifyImageVision(
      params.imageBuffer,
      params.imageMime,
      result.ocr_text,
      params.userId,
      params.llmConfig
    );
    if (vision) {
      visionScore = vision.score;
      const fused = fuseAll(
        result.fusion.text,
        result.fusion.url,
        vision.score,
        result.fusion.ocr,
        settings.fusionAlpha
      );
      const verdict = fusedProbToVerdict(fused.fused_prob, result.reports);
      const phishingProb = fused.fused_prob;
      const safeProb = Number(Math.max(0, 1 - phishingProb).toFixed(4));
      const signals = Array.from(new Set([`Vision AI: ${vision.reason}`, ...result.signals])).slice(0, 20);
      const nextLabel: 0 | 1 = verdict === 'DANGEROUS' || verdict === 'SUSPICIOUS' || fused.label === 1 ? 1 : 0;

      result = {
        ...result,
        verdict,
        label: nextLabel,
        phishing_score: phishingProb,
        score: Math.max(result.score, Math.round(phishingProb * 100) / 10),
        confidence: Math.max(result.confidence, Math.round(phishingProb * 100)),
        probs: {
          benign: safeProb,
          phishing: phishingProb,
        },
        fusion: fused,
        signals,
      };
    }
  }

  const explained = await llmService.evaluateAndExplain({
    modality: params.modality,
    content: params.content,
    url: result.extracted_url,
    ocrText: result.ocr_text,
    predLabel: result.label,
    score: result.phishing_score,
    signals: result.signals,
    userId: params.userId,
    llmConfig: params.llmConfig,
  });

  const latencyMs = Math.max(1, Date.now() - startedAt);
  const llmScoreContribution = explained.source === 'local-multimodal-fusion' ? null : result.phishing_score;
  const hasImage = Boolean(params.imageBuffer);
  const imageProb = hasImage ? visionScore ?? result.phishing_score : null;

  const modelContributions = derivePipelineContributions({
    mode: params.modality,
    isThreat: result.label === 1,
    phishingProb: result.phishing_score,
    textProb: result.fusion.text,
    urlProb: result.fusion.url,
    ocrProb: result.fusion.ocr,
    imageProb,
    hasImage,
    ocrText: result.ocr_text,
    fusionAlpha: settings.fusionAlpha,
    bertDetail: result.model_contributions.bert.active ? result.model_contributions.bert.detail : undefined,
    resnetDetail: visionScore !== null ? 'Vision AI & visual classifier' : 'Image visual analysis',
    raw: {
      text: result.model_contributions.text,
      url: result.model_contributions.url,
      image: visionScore ?? result.model_contributions.image,
      ocr_score: result.model_contributions.ocr_score,
      heuristics: result.model_contributions.heuristics,
      llm: llmScoreContribution,
    },
  });

  return {
    provider: explained.provider,
    model: explained.model,
    ...result,
    label: (result.label === 1 ? 'phishing' : 'benign') as 'phishing' | 'benign',
    model_contributions: modelContributions,
    explanation: explained.explanation,
    summary: explained.explanation,
    explanation_source: explained.source,
    llm_provider: explained.provider,
    llm_model: explained.model,
    latency_ms: latencyMs,
  };
}

function emitTelemetry(mode: string, verdict: string, summary: string, url?: string | null) {
  const severity = verdict === 'DANGEROUS' ? 'critical' : verdict === 'SUSPICIOUS' ? 'high' : 'low';
  const evtType =
    verdict === 'DANGEROUS'
      ? 'blocked'
      : verdict === 'SUSPICIOUS'
        ? 'threat_detected'
        : mode === 'url' || mode === 'urls'
          ? 'url_analyzed'
          : 'detection';

  broadcastEvent(evtType, {
    id: `evt-v1-${Date.now()}`,
    mode,
    url: url || undefined,
    verdict,
    severity,
    message: `[${mode.toUpperCase()}] ${verdict}: ${summary.slice(0, 120)}`,
    timestamp: new Date().toISOString(),
  });
}

v1MultimodalRouter.get('/api/v1/health', (_req, res) => {
  res.json({
    status: 'ok',
    version: settings.appVersion,
    virustotal_configured: Boolean(settings.vtApiKey),
  });
});

v1MultimodalRouter.get('/api/v1/status', (req, res) => {
  const userId = resolveRequestUser(req)?.id;
  const llmConfig = extractLlmConfig(req);
  const activeLlm = llmService.getActiveProviderAndModel(userId, llmConfig);
  res.json({
    status: 'ok',
    version: settings.appVersion,
    environment: settings.environment,
    ocr_enabled: ocrService.enabled,
    fusion_enabled: true,
    virustotal_configured: Boolean(settings.vtApiKey),
    llm: {
      provider: activeLlm.provider,
      model: activeLlm.model,
      source: activeLlm.sourceType,
      configured: llmService.isConfigured(userId, llmConfig),
    },
    rate_limit: {
      enabled: settings.rateLimitEnabled,
      per_minute: settings.rateLimitPerMinute,
      ai_per_minute: settings.rateLimitAiPerMinute,
    },
  });
});

v1MultimodalRouter.post(
  '/api/v1/analyze/text',
  asyncHandler(async (req, res) => {
    const rawText = typeof req.body?.text === 'string' ? req.body.text : '';
    const rawSender = typeof req.body?.senderAddress === 'string' ? req.body.senderAddress : '';
    const rawSubject = typeof req.body?.subject === 'string' ? req.body.subject : '';
    const text = validateTextOrThrow(rawText);
    const senderAddress = validateTextOrThrow(rawSender).slice(0, 320);
    const subject = validateTextOrThrow(rawSubject).slice(0, 500);
    if (!text && !senderAddress && !subject) {
      throw new BadInputError('Text, sender address, or subject input is required.');
    }

    const userId = resolveRequestUser(req)?.id;
    const rawMode = typeof req.body?.mode === 'string' ? req.body.mode.toLowerCase().trim() : 'text';
    const scanMode = ['emails', 'sms', 'script', 'text'].includes(rawMode) ? rawMode : 'text';
    const base = await runLocalMultimodalPipeline({
      mode: scanMode as 'text',
      text,
      senderAddress,
      subject,
    });
    const combinedContent = [
      senderAddress ? `Sender: ${senderAddress}` : '',
      subject ? `Subject: ${subject}` : '',
      text,
    ]
      .filter(Boolean)
      .join('\n');
    const enriched = await enrichWithLlm({
      modality: 'text',
      base,
      content: combinedContent,
      userId,
      llmConfig: extractLlmConfig(req),
    });
    emitTelemetry(scanMode, enriched.verdict, enriched.explanation, enriched.extracted_url);
    const scan = recordDetectionSubmission({
      userId,
      mode: scanMode,
      inputText: combinedContent,
      verdict: enriched.verdict,
      phishingScore: enriched.phishing_score,
      extractedUrl: enriched.extracted_url,
      signals: enriched.signals,
      reports: enriched.reports,
      provider: enriched.provider,
      model: enriched.model,
      explanation: enriched.explanation,
    });

    res.json({
      ...enriched,
      mode: 'text',
      ...(scan ? { scan } : {}),
    });
  })
);

v1MultimodalRouter.post(
  '/api/v1/analyze/url',
  asyncHandler(async (req, res) => {
    const rawUrl = typeof req.body?.url === 'string' ? req.body.url : '';
    const url = validateTextOrThrow(rawUrl);
    if (!url) {
      throw new BadInputError('URL input is required.');
    }
    const userId = resolveRequestUser(req)?.id;

    const base = await runLocalMultimodalPipeline({
      mode: 'urls',
      text: url,
      legitimateDomain: typeof req.body?.legitimateDomain === 'string' ? req.body.legitimateDomain : '',
      legitimateUrl: typeof req.body?.legitimateUrl === 'string' ? req.body.legitimateUrl : '',
    });
    const enriched = await enrichWithLlm({
      modality: 'url',
      base,
      content: url,
      userId,
      llmConfig: extractLlmConfig(req),
    });
    emitTelemetry('url', enriched.verdict, enriched.explanation, enriched.extracted_url || url);
    const scan = recordDetectionSubmission({
      userId,
      mode: 'urls',
      inputText: url,
      verdict: enriched.verdict,
      phishingScore: enriched.phishing_score,
      extractedUrl: enriched.extracted_url || url,
      signals: enriched.signals,
      reports: enriched.reports,
      provider: enriched.provider,
      model: enriched.model,
      explanation: enriched.explanation,
    });

    res.json({
      ...enriched,
      mode: 'url',
      url: enriched.extracted_url || url,
      ...(scan ? { scan } : {}),
    });
  })
);

v1MultimodalRouter.post(
  '/api/v1/analyze/image',
  handleUpload,
  asyncHandler(async (req, res) => {
    const file = getUploadedFile(req);
    if (!file) {
      throw new BadInputError('Image file is required.');
    }
    const mime = validateImageOrThrow(file);
    const text = validateTextOrThrow(typeof req.body?.text === 'string' ? req.body.text : '');

    const userId = resolveRequestUser(req)?.id;
    const base = await runLocalMultimodalPipeline({
      mode: 'images',
      text,
      imageBuffer: file.buffer,
    });
    const enriched = await enrichWithLlm({
      modality: 'image',
      base,
      content: text,
      imageBuffer: file.buffer,
      imageMime: mime,
      userId,
      llmConfig: extractLlmConfig(req),
    });
    emitTelemetry('image', enriched.verdict, enriched.explanation, enriched.extracted_url);
    const scan = recordDetectionSubmission({
      userId,
      mode: 'images',
      inputText: text,
      filename: file.originalname || 'screenshot.png',
      verdict: enriched.verdict,
      phishingScore: enriched.phishing_score,
      extractedUrl: enriched.extracted_url,
      ocrText: enriched.ocr_text,
      signals: enriched.signals,
      reports: enriched.reports,
      provider: enriched.provider,
      model: enriched.model,
      explanation: enriched.explanation,
    });

    res.json({
      ...enriched,
      mode: 'image',
      ...(scan ? { scan } : {}),
    });
  })
);

v1MultimodalRouter.post(
  '/api/v1/analyze/multimodal',
  handleUpload,
  asyncHandler(async (req, res) => {
    const file = getUploadedFile(req);
    const mime = file ? validateImageOrThrow(file) : null;
    const textPart = validateTextOrThrow(typeof req.body?.text === 'string' ? req.body.text : '');
    const urlPart = validateTextOrThrow(typeof req.body?.url === 'string' ? req.body.url : '');
    const combinedText = [textPart, urlPart].filter(Boolean).join('\n');

    if (!combinedText && !file) {
      throw new BadInputError('Provide text, a URL, or an image to analyze.');
    }
    const userId = resolveRequestUser(req)?.id;

    const base = await runLocalMultimodalPipeline({
      mode: file ? 'chat' : urlPart && !textPart ? 'urls' : 'text',
      text: combinedText,
      imageBuffer: file?.buffer || null,
      legitimateDomain: typeof req.body?.legitimateDomain === 'string' ? req.body.legitimateDomain : '',
      legitimateUrl: typeof req.body?.legitimateUrl === 'string' ? req.body.legitimateUrl : '',
    });

    const enriched = await enrichWithLlm({
      modality: 'multimodal',
      base,
      content: combinedText,
      imageBuffer: file?.buffer || null,
      imageMime: mime,
      userId,
      llmConfig: extractLlmConfig(req),
    });
    emitTelemetry('fusion', enriched.verdict, enriched.explanation, enriched.extracted_url || urlPart || null);
    const scan = recordDetectionSubmission({
      userId,
      mode: file ? 'images' : urlPart && !textPart ? 'urls' : 'fusion',
      inputText: combinedText,
      filename: file?.originalname || null,
      verdict: enriched.verdict,
      phishingScore: enriched.phishing_score,
      extractedUrl: enriched.extracted_url || urlPart || null,
      ocrText: enriched.ocr_text,
      signals: enriched.signals,
      reports: enriched.reports,
      provider: enriched.provider,
      model: enriched.model,
      explanation: enriched.explanation,
    });

    res.json({
      ...enriched,
      mode: 'fusion',
      ...(scan ? { scan } : {}),
      raw: {
        fusion: enriched.fusion,
        reports: enriched.reports,
      },
    });
  })
);

async function executeChatHandler(req: Request, res: Response) {
  const file = getUploadedFile(req);
  const mime = file ? validateImageOrThrow(file) : null;
  const query = validateTextOrThrow(typeof req.body?.query === 'string' ? req.body.query : '');
  const startedAt = Date.now();
  const userId = resolveRequestUser(req)?.id;
  const llmConfig = extractLlmConfig(req);

  if (!query && !file) {
    throw new BadInputError('Enter a query or attach an image.');
  }

  const llmIntent = !file ? await llmService.classifyIntent(query, false, userId, llmConfig) : null;
  const intent = llmIntent || heuristicIntent(query, Boolean(file));

  if (intent === 'image_check' && !file) {
    res.json({
      mode: 'chat',
      intent,
      reply: 'It looks like you want a screenshot checked. Please attach an image and send again.',
      explanation: 'It looks like you want a screenshot checked. Please attach an image and send again.',
      summary: 'It looks like you want a screenshot checked. Please attach an image and send again.',
      explanation_source: 'fallback',
      latency_ms: Math.max(1, Date.now() - startedAt),
    });
    return;
  }

  if (intent === 'chat') {
    const chatRes = await llmService.chatReply(query || 'hello', userId, llmConfig);
    res.json({
      mode: 'chat',
      intent,
      provider: chatRes.provider,
      model: chatRes.model,
      reply: chatRes.reply,
      explanation: chatRes.reply,
      summary: chatRes.reply,
      explanation_source: chatRes.source,
      llm_provider: chatRes.provider,
      llm_model: chatRes.model,
      latency_ms: Math.max(1, Date.now() - startedAt),
    });
    return;
  }

  const extracted = intent === 'url_check' ? extractSingleUrl(query) || query : query;
  const pipelineMode =
    intent === 'image_check' ? 'images' : intent === 'url_check' ? 'urls' : 'chat';

  const base = await runLocalMultimodalPipeline({
    mode: pipelineMode,
    text: extracted,
    imageBuffer: file?.buffer || null,
  });

  const enriched = await enrichWithLlm({
    modality: intent === 'url_check' ? 'url' : intent === 'image_check' ? 'image' : 'chat',
    base,
    content: query,
    imageBuffer: file?.buffer || null,
    imageMime: mime,
    userId,
    llmConfig,
  });
  emitTelemetry(pipelineMode, enriched.verdict, enriched.explanation, enriched.extracted_url);
  const scan = recordDetectionSubmission({
    userId,
    mode: pipelineMode,
    inputText: query,
    filename: file?.originalname || null,
    verdict: enriched.verdict,
    phishingScore: enriched.phishing_score,
    extractedUrl: enriched.extracted_url,
    ocrText: enriched.ocr_text,
    signals: enriched.signals,
    reports: enriched.reports,
    provider: enriched.provider,
    model: enriched.model,
    explanation: enriched.explanation,
  });

  res.json({
    ...enriched,
    intent,
    reply: enriched.explanation,
    mode: 'chat',
    ...(scan ? { scan } : {}),
    raw: {
      fusion: enriched.fusion,
      reports: enriched.reports,
    },
  });
}

v1MultimodalRouter.post('/api/v1/chat', handleUpload, asyncHandler(executeChatHandler));

// ---- Legacy /api/* compatibility routes ------------------------------

v1MultimodalRouter.get('/api/status', (req, res) => {
  const userId = resolveRequestUser(req)?.id;
  const activeLlm = llmService.getActiveProviderAndModel(userId, extractLlmConfig(req));
  res.json({
    ok: true,
    ocr_enabled: ocrService.enabled,
    fusion_enabled: true,
    virustotal_configured: Boolean(settings.vtApiKey),
    llm_provider: activeLlm.provider,
    llm_model: activeLlm.model,
    llm_source: activeLlm.sourceType,
    use_llm_intent: settings.useLlmIntent,
  });
});

v1MultimodalRouter.post(
  '/api/text_check',
  asyncHandler(async (req, res) => {
    const rawText = typeof req.body?.text === 'string' ? req.body.text : '';
    const text = validateTextOrThrow(rawText);
    if (!text) {
      throw new BadInputError('Text input is required.');
    }
    const userId = resolveRequestUser(req)?.id;
    const base = await runLocalMultimodalPipeline({ mode: 'text', text });
    const enriched = await enrichWithLlm({
      modality: 'text',
      base,
      content: text,
      userId,
      llmConfig: extractLlmConfig(req),
    });
    emitTelemetry('text', enriched.verdict, enriched.explanation, enriched.extracted_url);
    const scan = recordDetectionSubmission({
      userId,
      mode: 'text',
      inputText: text,
      verdict: enriched.verdict,
      phishingScore: enriched.phishing_score,
      extractedUrl: enriched.extracted_url,
      signals: enriched.signals,
      reports: enriched.reports,
      provider: enriched.provider,
      model: enriched.model,
      explanation: enriched.explanation,
    });

    res.json({
      ...enriched,
      mode: 'text',
      label: enriched.label === 'phishing' ? 'PHISHING' : 'BENIGN',
      ...(scan ? { scan } : {}),
    });
  })
);

v1MultimodalRouter.post(
  '/api/url_check',
  asyncHandler(async (req, res) => {
    const rawUrl = typeof req.body?.url === 'string' ? req.body.url : '';
    const url = validateTextOrThrow(rawUrl);
    if (!url) {
      throw new BadInputError('URL input is required.');
    }
    const userId = resolveRequestUser(req)?.id;
    const base = await runLocalMultimodalPipeline({ mode: 'urls', text: url });
    const enriched = await enrichWithLlm({
      modality: 'url',
      base,
      content: url,
      userId,
      llmConfig: extractLlmConfig(req),
    });
    emitTelemetry('url', enriched.verdict, enriched.explanation, enriched.extracted_url || url);
    const scan = recordDetectionSubmission({
      userId,
      mode: 'urls',
      inputText: url,
      verdict: enriched.verdict,
      phishingScore: enriched.phishing_score,
      extractedUrl: enriched.extracted_url || url,
      signals: enriched.signals,
      reports: enriched.reports,
      provider: enriched.provider,
      model: enriched.model,
      explanation: enriched.explanation,
    });

    res.json({
      ...enriched,
      mode: 'url',
      url: enriched.extracted_url || url,
      label: enriched.label === 'phishing' ? 'PHISHING' : 'BENIGN',
      ...(scan ? { scan } : {}),
    });
  })
);

v1MultimodalRouter.post(
  '/api/image_check',
  handleUpload,
  asyncHandler(async (req, res) => {
    const file = getUploadedFile(req);
    if (!file) {
      res.status(400).json({ error: 'no image provided' });
      return;
    }
    const mime = validateImageOrThrow(file);
    const text = validateTextOrThrow(typeof req.body?.text === 'string' ? req.body.text : '');
    const userId = resolveRequestUser(req)?.id;
    const base = await runLocalMultimodalPipeline({
      mode: 'images',
      text,
      imageBuffer: file.buffer,
    });
    const enriched = await enrichWithLlm({
      modality: 'image',
      base,
      content: text,
      imageBuffer: file.buffer,
      imageMime: mime,
      userId,
      llmConfig: extractLlmConfig(req),
    });
    emitTelemetry('image', enriched.verdict, enriched.explanation, enriched.extracted_url);
    const scan = recordDetectionSubmission({
      userId,
      mode: 'images',
      inputText: text,
      filename: file.originalname || 'screenshot.png',
      verdict: enriched.verdict,
      phishingScore: enriched.phishing_score,
      extractedUrl: enriched.extracted_url,
      ocrText: enriched.ocr_text,
      signals: enriched.signals,
      reports: enriched.reports,
      provider: enriched.provider,
      model: enriched.model,
      explanation: enriched.explanation,
    });

    res.json({
      ...enriched,
      mode: 'image',
      label: enriched.label === 'phishing' ? 'PHISHING' : 'BENIGN',
      ...(scan ? { scan } : {}),
    });
  })
);

v1MultimodalRouter.post('/api/chat_multipart', handleUpload, asyncHandler(executeChatHandler));
v1MultimodalRouter.post('/api/chat', asyncHandler(executeChatHandler));

v1MultimodalRouter.post(
  '/api/fusion',
  handleUpload,
  asyncHandler(async (req, res) => {
    const file = getUploadedFile(req);
    const mime = file ? validateImageOrThrow(file) : null;
    const textPart = validateTextOrThrow(typeof req.body?.text === 'string' ? req.body.text : '');
    const urlPart = validateTextOrThrow(typeof req.body?.url === 'string' ? req.body.url : '');
    const combinedText = [textPart, urlPart].filter(Boolean).join('\n');

    if (!combinedText && !file) {
      throw new BadInputError('Provide text, a URL, or an image to analyze.');
    }
    const userId = resolveRequestUser(req)?.id;

    const base = await runLocalMultimodalPipeline({
      mode: file ? 'chat' : urlPart && !textPart ? 'urls' : 'text',
      text: combinedText,
      imageBuffer: file?.buffer || null,
    });
    const enriched = await enrichWithLlm({
      modality: 'multimodal',
      base,
      content: combinedText,
      imageBuffer: file?.buffer || null,
      imageMime: mime,
      userId,
      llmConfig: extractLlmConfig(req),
    });
    emitTelemetry('fusion', enriched.verdict, enriched.explanation, enriched.extracted_url || urlPart || null);
    const scan = recordDetectionSubmission({
      userId,
      mode: file ? 'images' : urlPart && !textPart ? 'urls' : 'fusion',
      inputText: combinedText,
      filename: file?.originalname || null,
      verdict: enriched.verdict,
      phishingScore: enriched.phishing_score,
      extractedUrl: enriched.extracted_url || urlPart || null,
      ocrText: enriched.ocr_text,
      signals: enriched.signals,
      reports: enriched.reports,
      provider: enriched.provider,
      model: enriched.model,
      explanation: enriched.explanation,
    });

    res.json({
      ...enriched,
      fusion: enriched.fusion,
      ocr: enriched.ocr,
      explanation: enriched.explanation,
      ...(scan ? { scan } : {}),
    });
  })
);
