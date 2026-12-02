// src/workers/verifactu-pdf.worker.ts
import { extractVerifactuUrlsFromPdfBytes } from '../utils/verifactu-pdf';

export interface VerifactuPdfWorkerRequest {
  pdfBuffer: ArrayBuffer;
}

export interface VerifactuPdfWorkerResponse {
  status: 'done' | 'error';
  urls?: string[];
  error?: string;
}

self.onmessage = (e: MessageEvent<VerifactuPdfWorkerRequest>) => {
  const { pdfBuffer } = e.data || {};
  let bytes: Uint8Array | null = null;
  try {
    if (!(pdfBuffer instanceof ArrayBuffer)) {
      throw new Error('Invalid PDF buffer');
    }
    bytes = new Uint8Array(pdfBuffer);
    const urls = extractVerifactuUrlsFromPdfBytes(bytes);
    self.postMessage({ status: 'done', urls } satisfies VerifactuPdfWorkerResponse);
  } catch (err: any) {
    self.postMessage({
      status: 'error',
      error: err?.message || 'Error al analizar los flujos del PDF.',
    } satisfies VerifactuPdfWorkerResponse);
  } finally {
    try {
      if (bytes && bytes.length > 0) bytes.fill(0);
    } catch {
      // Buffer already released
    }
  }
};
