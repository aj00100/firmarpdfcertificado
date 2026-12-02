// src/utils/verifactu-pdf.ts
/**
 * Client-side PDF stream & URI extractor for VeriFactu QR links.
 * Executed inside an isolated Web Worker so main-thread UI never blocks on FlateDecode inflation.
 */
import pako from 'pako';

const MAX_STREAM_INFLATE_BYTES = 8 * 1024 * 1024;
const MAX_TOTAL_INFLATE_BYTES = 32 * 1024 * 1024;

function inflateStreamCapped(
  slice: Uint8Array,
  capBytes: number
): { data: Uint8Array | null; producedBytes: number } {
  if (capBytes <= 0) {
    return { data: null, producedBytes: 0 };
  }
  const inflator = new pako.Inflate();
  const chunks: Uint8Array[] = [];
  let produced = 0;
  let aborted = false;

  inflator.onData = (chunk: Uint8Array) => {
    produced += chunk.length;
    if (produced > capBytes) {
      aborted = true;
      throw new Error('INFLATE_CAP_EXCEEDED');
    }
    chunks.push(chunk.slice());
  };

  try {
    inflator.push(slice, true);
  } catch {
    return { data: null, producedBytes: produced };
  }

  if (aborted || inflator.err !== 0 || !inflator.ended || produced === 0) {
    return { data: null, producedBytes: produced };
  }

  const out = new Uint8Array(produced);
  let offset = 0;
  for (const chunk of chunks) {
    out.set(chunk, offset);
    offset += chunk.length;
  }
  return { data: out, producedBytes: produced };
}

function decodeUtf16BeBomBytes(bytes: Uint8Array): string {
  let out = '';
  for (let i = 2; i + 1 < bytes.length; i += 2) {
    out += String.fromCharCode((bytes[i] << 8) | bytes[i + 1]);
  }
  return out;
}

function unescapePdfLiteralString(rawLiteral: string): string {
  let out = '';
  for (let i = 0; i < rawLiteral.length; i++) {
    const ch = rawLiteral[i];
    if (ch !== '\\') {
      out += ch;
      continue;
    }
    if (i + 1 >= rawLiteral.length) break;
    const next = rawLiteral[i + 1];
    // Backslash followed by CR, LF, or CRLF is a line continuation (omitted per ISO 32000-1 §7.3.4.2)
    if (next === '\r') {
      i += rawLiteral[i + 2] === '\n' ? 2 : 1;
      continue;
    }
    if (next === '\n') {
      i += 1;
      continue;
    }
    if (next === '(' || next === ')' || next === '\\') {
      out += next;
      i += 1;
      continue;
    }
    if (next === 'n') { out += '\n'; i += 1; continue; }
    if (next === 'r') { out += '\r'; i += 1; continue; }
    if (next === 't') { out += '\t'; i += 1; continue; }
    if (next === 'b') { out += '\b'; i += 1; continue; }
    if (next === 'f') { out += '\f'; i += 1; continue; }
    if (next >= '0' && next <= '7') {
      const octMatch = rawLiteral.slice(i + 1, i + 4).match(/^[0-7]{1,3}/);
      if (octMatch) {
        out += String.fromCharCode(parseInt(octMatch[0], 8) & 0xff);
        i += octMatch[0].length;
        continue;
      }
    }
    out += next;
    i += 1;
  }
  if (out.startsWith('\u00fe\u00ff')) {
    const bytes = new Uint8Array(out.length);
    for (let k = 0; k < out.length; k++) {
      bytes[k] = out.charCodeAt(k) & 0xff;
    }
    return decodeUtf16BeBomBytes(bytes);
  }
  return out;
}

function decodePdfHexUri(rawHex: string): string {
  let cleanHex = rawHex.replace(/\s+/g, '');
  if (!cleanHex) return '';
  if (cleanHex.length % 2 === 1) cleanHex += '0';
  const bytes = new Uint8Array(cleanHex.length / 2);
  for (let i = 0; i < bytes.length; i++) {
    bytes[i] = parseInt(cleanHex.slice(i * 2, i * 2 + 2), 16);
  }
  if (bytes.length >= 2 && bytes[0] === 0xfe && bytes[1] === 0xff) {
    return decodeUtf16BeBomBytes(bytes);
  }
  return new TextDecoder('latin1').decode(bytes);
}

function extractUrlsFromPdfText(text: string, found: Set<string>): void {
  const bareUrlRe =
    /https?:\/\/(?:(?:www2\.agenciatributaria\.gob\.es|prewww2\.aeat\.es|www2\.aeat\.es)\/wlpl\/TIKE-CONT\/[^\s)>\]"'\\]+|[^\s)>\]"'\\\/]+\/wlpl\/TIKE-CONT\/ValidarQR[^\s)>\]"'\\]*)/gi;
  const literalUrlRe =
    /https?:\/\/(?:(?:www2\.agenciatributaria\.gob\.es|prewww2\.aeat\.es|www2\.aeat\.es)\/wlpl\/TIKE-CONT\/[^\s"'<>]+|[^\s"'<>\/]+\/wlpl\/TIKE-CONT\/ValidarQR[^\s"'<>]*)/gi;

  // Extract hex-encoded /URI <...> link annotations per ISO 32000-1 §12.6.4.7
  const hexUriRe = /\/URI\s*<([0-9A-Fa-f\s]+)>/gi;
  let hexMatch: RegExpExecArray | null;
  while ((hexMatch = hexUriRe.exec(text)) !== null) {
    const decodedHex = decodePdfHexUri(hexMatch[1]);
    if (decodedHex) {
      for (const m of decodedHex.match(literalUrlRe) || []) {
        found.add(m);
      }
    }
  }

  const outsideChunks: string[] = [];
  let cursor = 0;
  let i = 0;

  while (i < text.length) {
    if (text[i] === '(') {
      const openIdx = i;
      let depth = 1;
      let j = i + 1;
      const limit = Math.min(text.length, openIdx + 8192);
      while (j < limit && depth > 0) {
        const c = text[j];
        if (c === '\\') {
          if (text[j + 1] === '\r' && text[j + 2] === '\n') j += 3;
          else j += 2;
          continue;
        }
        if (c === '(') depth++;
        else if (c === ')') depth--;
        j++;
      }
      if (depth === 0) {
        const literalContent = unescapePdfLiteralString(text.slice(openIdx + 1, j - 1));
        const matches = literalContent.match(literalUrlRe);
        if (matches && matches.length > 0) {
          outsideChunks.push(text.slice(cursor, openIdx));
          for (const m of matches) found.add(m);
          cursor = j;
        }
        i = j;
        continue;
      }
    }
    i++;
  }

  outsideChunks.push(text.slice(cursor));
  for (const chunk of outsideChunks) {
    for (const m of chunk.match(bareUrlRe) || []) {
      found.add(m);
    }
  }
}

/**
 * Extracts AEAT ValidarQR links from PDF /URI annotations (literal & hex) or deflated streams in browser RAM.
 */
export function extractVerifactuUrlsFromPdfBytes(pdfBytes: Uint8Array): string[] {
  const decoder = new TextDecoder('latin1');
  const raw = decoder.decode(pdfBytes);
  const found = new Set<string>();

  extractUrlsFromPdfText(raw, found);

  // Inflate FlateDecode streams with strict per-stream (8 MB) and per-PDF (32 MB) output caps
  const streamStartRe = /(?:^|[\r\n\s>\]])stream\r?\n/g;
  let streamMatch: RegExpExecArray | null;
  let totalInflatedBytes = 0;

  while ((streamMatch = streamStartRe.exec(raw)) !== null) {
    const dataStart = streamMatch.index + streamMatch[0].length;
    const endIdx = raw.indexOf('endstream', dataStart);
    if (endIdx === -1) break;
    streamStartRe.lastIndex = endIdx + 9;

    const rawWindow = raw.slice(Math.max(0, streamMatch.index - 4096), streamMatch.index);
    const lastBoundary = Math.max(
      rawWindow.lastIndexOf('endobj'),
      rawWindow.lastIndexOf('endstream')
    );
    const dictHeader = lastBoundary >= 0 ? rawWindow.slice(lastBoundary) : rawWindow;
    if (
      /\/Subtype\s*\/Image\b|\/(?:DCTDecode|JPXDecode|JBIG2Decode|CCITTFaxDecode)\b|\/Length1\s+\d+/.test(
        dictHeader
      )
    ) {
      continue;
    }

    const remainingCap = MAX_TOTAL_INFLATE_BYTES - totalInflatedBytes;
    if (remainingCap <= 0) break;

    const slice = pdfBytes.subarray(dataStart, endIdx);
    if (slice.length > 8 && slice.length < 4 * 1024 * 1024) {
      const streamCap = Math.min(MAX_STREAM_INFLATE_BYTES, remainingCap);
      const { data: inflated, producedBytes } = inflateStreamCapped(slice, streamCap);
      totalInflatedBytes += producedBytes;
      if (inflated) {
        const text = decoder.decode(inflated);
        extractUrlsFromPdfText(text, found);
      }
    }
  }

  return Array.from(found);
}
