import os from 'node:os';
import path from 'node:path';
import { createWorker } from 'tesseract.js';

let worker = null;

async function ensureWorker() {
  if (!worker) {
    worker = await createWorker('eng', 1, {
      cachePath: path.join(os.tmpdir(), 'suspicious-tesseract-cache'),
      errorHandler: (err) => {
        console.error('[ocrWorker]', err instanceof Error ? err.message : String(err));
      },
    });
  }
  return worker;
}

process.on('uncaughtException', (err) => {
  console.error('[ocrWorker] uncaughtException:', err instanceof Error ? err.message : String(err));
  process.exit(1);
});

process.on('unhandledRejection', (err) => {
  console.error('[ocrWorker] unhandledRejection:', err instanceof Error ? err.message : String(err));
  process.exit(1);
});

process.on('message', async (msg) => {
  if (!msg || typeof msg !== 'object') return;
  const { id, imageBase64 } = msg;
  if (!id || typeof imageBase64 !== 'string') return;

  try {
    const buf = Buffer.from(imageBase64, 'base64');
    const w = await ensureWorker();
    const res = await w.recognize(buf);
    const text = res?.data?.text?.trim() || null;
    if (process.send) process.send({ id, text });
  } catch (err) {
    if (process.send) {
      process.send({ id, text: null, error: err instanceof Error ? err.message : String(err) });
    }
  }
});
