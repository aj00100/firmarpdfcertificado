// src/workers/cert-checker.worker.ts
/**
 * 100% Client-Side PKCS#12 Certificate Checker Web Worker.
 * Keeps heavy PBKDF2 / ASN.1 parsing off the main UI thread.
 */
import { inspectCertMetadata } from '../utils/cert-checker-core';

self.onmessage = async (event: MessageEvent<{ buffer: ArrayBuffer; password: string }>) => {
  const { buffer, password } = event.data;
  try {
    const result = await inspectCertMetadata(buffer, password);
    (self as any).postMessage({ ok: true, result });
  } catch (err: any) {
    (self as any).postMessage({
      ok: false,
      error: err?.message || 'Contraseña incorrecta o archivo .p12/.pfx dañado. Verifica tu clave de exportación.',
    });
  } finally {
    try {
      if (buffer && buffer.byteLength > 0) {
        new Uint8Array(buffer).fill(0);
      }
    } catch {
      // Buffer already detached/released
    }
  }
};
