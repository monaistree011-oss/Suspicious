import { fork, type ChildProcess } from 'node:child_process';
import crypto from 'node:crypto';
import path from 'node:path';
import { settings } from '../config.ts';

export interface OCRResult {
  text: string | null;
  durationMs: number;
  error?: string;
}

interface PendingJob {
  resolve: (result: OCRResult) => void;
  timer: NodeJS.Timeout;
  startedAt: number;
}

const WORKER_PATH = path.resolve(process.cwd(), 'server', 'ocrWorker.mjs');

class OCRService {
  private worker: ChildProcess | null = null;
  private pending = new Map<string, PendingJob>();
  private queue: Promise<unknown> = Promise.resolve();

  get enabled(): boolean {
    return settings.useOcr;
  }

  private ensureWorker(): ChildProcess {
    if (this.worker && !this.worker.killed && this.worker.connected) {
      return this.worker;
    }

    const child = fork(WORKER_PATH, [], {
      stdio: ['ignore', 'ignore', 'pipe', 'ipc'],
    });

    child.stderr?.on('data', (chunk) => {
      const msg = String(chunk).trim();
      if (msg) console.error(msg);
    });

    child.on('message', (msg: { id?: string; text?: string | null; error?: string }) => {
      const id = msg?.id;
      if (!id) return;
      const job = this.pending.get(id);
      if (!job) return;
      clearTimeout(job.timer);
      this.pending.delete(id);
      job.resolve({
        text: typeof msg.text === 'string' && msg.text.trim() ? msg.text.trim() : null,
        durationMs: Date.now() - job.startedAt,
        error: msg.error,
      });
    });

    child.on('exit', () => {
      if (this.worker === child) {
        this.worker = null;
      }
      for (const [id, job] of this.pending.entries()) {
        clearTimeout(job.timer);
        this.pending.delete(id);
        job.resolve({
          text: null,
          durationMs: Date.now() - job.startedAt,
          error: 'OCR worker exited unexpectedly',
        });
      }
    });

    this.worker = child;
    return child;
  }

  async extractText(imageBuffer: Buffer, timeoutMs = 25000): Promise<OCRResult> {
    if (!this.enabled) {
      return { text: null, durationMs: 0 };
    }
    if (!imageBuffer || imageBuffer.length < 16) {
      return { text: null, durationMs: 0, error: 'Empty or invalid image buffer' };
    }

    const run = async (): Promise<OCRResult> => {
      const startedAt = Date.now();
      return new Promise((resolve) => {
        const id = crypto.randomUUID();
        let child: ChildProcess;
        try {
          child = this.ensureWorker();
        } catch (err) {
          resolve({
            text: null,
            durationMs: Date.now() - startedAt,
            error: err instanceof Error ? err.message : 'Unable to start OCR worker',
          });
          return;
        }

        const timer = setTimeout(() => {
          if (this.pending.has(id)) {
            this.pending.delete(id);
            try {
              child.kill('SIGKILL');
            } catch {
              // ignore kill error
            }
            if (this.worker === child) {
              this.worker = null;
            }
            resolve({
              text: null,
              durationMs: Date.now() - startedAt,
              error: 'OCR timed out',
            });
          }
        }, timeoutMs);

        this.pending.set(id, { resolve, timer, startedAt });
        try {
          child.send({ id, imageBase64: imageBuffer.toString('base64') });
        } catch (err) {
          clearTimeout(timer);
          this.pending.delete(id);
          if (this.worker === child) {
            this.worker = null;
          }
          resolve({
            text: null,
            durationMs: Date.now() - startedAt,
            error: err instanceof Error ? err.message : 'Failed to dispatch OCR job',
          });
        }
      });
    };

    const next = this.queue.then(run, run);
    this.queue = next.catch(() => null);
    return next;
  }
}

export const ocrService = new OCRService();
