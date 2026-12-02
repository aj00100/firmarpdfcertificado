// src/utils/verifactu-qr.ts
/**
 * Client-side VeriFactu QR & Invoice URL Auditor (Orden HAC/1177/2024, Art. 21).
 * Executes 100% in browser RAM with zero server uploads.
 */
import pako from 'pako';

export interface VerifactuCheckItem {
  field: string;
  status: 'ok' | 'warn' | 'error';
  message: string;
}

export interface VerifactuAuditResult {
  overall: 'valid' | 'warning' | 'invalid';
  modality: 'VERI*FACTU' | 'NO VERI*FACTU' | 'DESCONOCIDA';
  environment: 'Producción AEAT' | 'Pruebas AEAT (Preproducción)' | 'Dominio No Oficial';
  normalizedUrl: string;
  params: {
    nif: string;
    numserie: string;
    fecha: string;
    importe: string;
  };
  requiredLabel: string;
  requiredFooter: string;
  checks: VerifactuCheckItem[];
}

const DNI_LETTERS = 'TRWAGMYFPDXBNJZSQVHLCKE';
const CIF_CONTROL_LETTERS = 'JABCDEFGHI';

export function validateSpanishTaxId(raw: string): { valid: boolean; kind: string; reason: string } {
  const taxId = raw.trim().toUpperCase().replace(/[\s-]/g, '');
  if (!taxId) {
    return { valid: false, kind: 'Vacío', reason: 'Falta el parámetro obligatorio nif.' };
  }

  // DNI: 8 digits + letter
  const dniMatch = taxId.match(/^([0-9]{8})([A-Z])$/);
  if (dniMatch) {
    const expected = DNI_LETTERS[parseInt(dniMatch[1], 10) % 23];
    return expected === dniMatch[2]
      ? { valid: true, kind: 'DNI / NIF Persona Física', reason: 'Formato y letra de control DNI válidos.' }
      : { valid: false, kind: 'DNI / NIF Persona Física', reason: `Letra de control incorrecta (esperada ${expected}).` };
  }

  // NIE: X/Y/Z + 7 digits + letter
  const nieMatch = taxId.match(/^([XYZ])([0-9]{7})([A-Z])$/);
  if (nieMatch) {
    const prefixMap: Record<string, string> = { X: '0', Y: '1', Z: '2' };
    const num = parseInt(prefixMap[nieMatch[1]] + nieMatch[2], 10);
    const expected = DNI_LETTERS[num % 23];
    return expected === nieMatch[3]
      ? { valid: true, kind: 'NIE', reason: 'Formato y dígito de control NIE válidos.' }
      : { valid: false, kind: 'NIE', reason: `Letra de control NIE incorrecta (esperada ${expected}).` };
  }

  // NIF especiales de persona física: K (menores <14), L (españoles en extranjero), M (extranjeros sin NIE)
  const klmMatch = taxId.match(/^([KLM])([0-9]{7})([A-Z])$/);
  if (klmMatch) {
    const expected = DNI_LETTERS[parseInt(klmMatch[2], 10) % 23];
    return expected === klmMatch[3]
      ? { valid: true, kind: `NIF Persona Física (${klmMatch[1]})`, reason: `Formato y letra de control NIF (${klmMatch[1]}) válidos.` }
      : { valid: false, kind: `NIF Persona Física (${klmMatch[1]})`, reason: `Letra de control NIF (${klmMatch[1]}) incorrecta (esperada ${expected}).` };
  }

  // CIF / NIF entidad jurídica
  const cifMatch = taxId.match(/^([ABCDEFGHJNPQRSUVW])([0-9]{7})([0-9A-J])$/);
  if (cifMatch) {
    const orgType = cifMatch[1];
    const digits = cifMatch[2];
    const control = cifMatch[3];
    let evenSum = 0;
    let oddSum = 0;
    for (let i = 0; i < digits.length; i++) {
      const d = parseInt(digits[i], 10);
      if (i % 2 === 1) {
        evenSum += d;
      } else {
        const doubled = d * 2;
        oddSum += Math.floor(doubled / 10) + (doubled % 10);
      }
    }
    const unit = (evenSum + oddSum) % 10;
    const digitCtrl = unit === 0 ? '0' : String(10 - unit);
    const letterCtrl = CIF_CONTROL_LETTERS[unit === 0 ? 0 : 10 - unit];
    const mustBeLetter = 'PQRSNW'.includes(orgType);
    const mustBeDigit = 'ABEH'.includes(orgType);
    const ok = mustBeLetter
      ? control === letterCtrl
      : mustBeDigit
        ? control === digitCtrl
        : control === digitCtrl || control === letterCtrl;

    return ok
      ? { valid: true, kind: 'NIF / CIF Persona Jurídica', reason: 'Dígito de control societario válido.' }
      : {
          valid: false,
          kind: 'NIF / CIF Persona Jurídica',
          reason: `Carácter de control CIF incorrecto (esperado ${mustBeLetter ? letterCtrl : mustBeDigit ? digitCtrl : `${digitCtrl} o ${letterCtrl}`}).`,
        };
  }

  return { valid: false, kind: 'Desconocido', reason: 'No coincide con formato DNI, NIE, NIF (K/L/M) o CIF español.' };
}

function validateDdmmyyyy(fecha: string): { valid: boolean; reason: string } {
  const m = fecha.trim().match(/^(\d{2})-(\d{2})-(\d{4})$/);
  if (!m) {
    return {
      valid: false,
      reason: 'Formato inválido: Orden HAC/1177/2024 exige DD-MM-YYYY (ej. 29-11-2026), no barras ni YYYY-MM-DD.',
    };
  }
  const day = parseInt(m[1], 10);
  const month = parseInt(m[2], 10);
  const year = parseInt(m[3], 10);
  const dt = new Date(Date.UTC(year, month - 1, day));
  const ok =
    dt.getUTCFullYear() === year &&
    dt.getUTCMonth() === month - 1 &&
    dt.getUTCDate() === day &&
    year >= 2024 &&
    year <= 2099;
  return ok
    ? { valid: true, reason: `Fecha calendario válida (${fecha}).` }
    : { valid: false, reason: `Fecha inexistente o fuera de rango (${fecha}).` };
}

function validateAmount(importe: string): { valid: boolean; reason: string } {
  const val = importe.trim();
  if (!val) {
    return { valid: false, reason: 'Falta el parámetro obligatorio importe.' };
  }
  if (val.includes(',')) {
    return {
      valid: false,
      reason: 'Usa coma decimal: la AEAT exige punto decimal (.) sin separador de miles (ej. 1250.50).',
    };
  }
  if (!/^-?\d{1,12}(\.\d{1,2})?$/.test(val)) {
    return {
      valid: false,
      reason: 'Formato numérico inválido (ImporteSgn12.2Type AEAT): máximo 12 dígitos enteros, signo - opcional y punto decimal con hasta 2 decimales (ej. 121.00 o -121.00).',
    };
  }
  return { valid: true, reason: `Importe formateado conforme a AEAT (${val} €).` };
}

export function auditVerifactuQrUrl(rawInput: string): VerifactuAuditResult {
  const trimmed = rawInput.trim();
  const checks: VerifactuCheckItem[] = [];

  let parsed: URL;
  try {
    parsed = new URL(trimmed);
  } catch {
    return {
      overall: 'invalid',
      modality: 'DESCONOCIDA',
      environment: 'Dominio No Oficial',
      normalizedUrl: trimmed,
      params: { nif: '', numserie: '', fecha: '', importe: '' },
      requiredLabel: 'QR tributario:',
      requiredFooter: 'VERI*FACTU (o frase AEAT si es verificable)',
      checks: [
        {
          field: 'URL del QR',
          status: 'error',
          message: 'El texto introducido no es una URL válida. Debe comenzar por https://www2.agenciatributaria.gob.es/...',
        },
      ],
    };
  }

  const host = parsed.hostname.toLowerCase();
  const path = parsed.pathname;

  let environment: VerifactuAuditResult['environment'] = 'Dominio No Oficial';
  if (host === 'www2.agenciatributaria.gob.es' || host === 'www2.aeat.es') {
    environment = 'Producción AEAT';
    checks.push({
      field: 'Sede AEAT',
      status: parsed.protocol === 'https:' ? 'ok' : 'error',
      message:
        parsed.protocol === 'https:'
          ? `Dominio oficial de producción AEAT (${host}) con HTTPS.`
          : 'El enlace debe usar HTTPS obligatorio.',
    });
  } else if (host === 'prewww2.aeat.es') {
    environment = 'Pruebas AEAT (Preproducción)';
    checks.push({
      field: 'Sede AEAT',
      status: parsed.protocol === 'https:' ? 'warn' : 'error',
      message:
        parsed.protocol === 'https:'
          ? 'Entorno de preproducción/pruebas AEAT (prewww2.aeat.es). Cámbialo a www2.agenciatributaria.gob.es en facturas reales.'
          : 'El enlace de pruebas AEAT (prewww2.aeat.es) debe usar HTTPS obligatorio.',
    });
  } else {
    checks.push({
      field: 'Sede AEAT',
      status: 'error',
      message: `Dominio "${host}" no reconocido como endpoint oficial de cotejo AEAT.`,
    });
  }

  let modality: VerifactuAuditResult['modality'] = 'DESCONOCIDA';
  let requiredFooter = 'VERI*FACTU';
  if (path === '/wlpl/TIKE-CONT/ValidarQR') {
    modality = 'VERI*FACTU';
    requiredFooter = 'VERI*FACTU (o "Factura verificable en la sede electrónica de la AEAT")';
    checks.push({
      field: 'Endpoint TIKE-CONT',
      status: 'ok',
      message: 'Ruta oficial VERI*FACTU (/wlpl/TIKE-CONT/ValidarQR) detectada.',
    });
  } else if (path === '/wlpl/TIKE-CONT/ValidarQRNoVerifactu') {
    modality = 'NO VERI*FACTU';
    requiredFooter = 'Omitir frase VERI*FACTU (solo rótulo superior "QR tributario:")';
    checks.push({
      field: 'Endpoint TIKE-CONT',
      status: 'ok',
      message: 'Ruta oficial NO VERI*FACTU (/wlpl/TIKE-CONT/ValidarQRNoVerifactu): recuerda mantener registro local firmado y log de eventos.',
    });
  } else {
    checks.push({
      field: 'Endpoint TIKE-CONT',
      status: 'error',
      message: `Ruta "${path}" no coincide con /wlpl/TIKE-CONT/ValidarQR ni ValidarQRNoVerifactu.`,
    });
  }

  const nif = parsed.searchParams.get('nif') || '';
  const numserie = parsed.searchParams.get('numserie') || '';
  const fecha = parsed.searchParams.get('fecha') || '';
  const importe = parsed.searchParams.get('importe') || '';

  const nifRes = validateSpanishTaxId(nif);
  checks.push({
    field: 'Parámetro nif',
    status: nifRes.valid ? 'ok' : 'error',
    message: nif ? `${nif.toUpperCase()} (${nifRes.kind}): ${nifRes.reason}` : nifRes.reason,
  });

  if (!numserie) {
    checks.push({ field: 'Parámetro numserie', status: 'error', message: 'Falta el parámetro obligatorio numserie (serie + número de factura).' });
  } else if (numserie.length > 60) {
    checks.push({ field: 'Parámetro numserie', status: 'error', message: `Longitud ${numserie.length} caracteres supera el límite técnico de 60 caracteres.` });
  } else {
    checks.push({ field: 'Parámetro numserie', status: 'ok', message: `Serie y número decodificados correctamente (${numserie}).` });
  }

  const dateRes = validateDdmmyyyy(fecha);
  checks.push({
    field: 'Parámetro fecha',
    status: dateRes.valid ? 'ok' : 'error',
    message: dateRes.reason,
  });

  const amountRes = validateAmount(importe);
  checks.push({
    field: 'Parámetro importe',
    status: amountRes.valid ? 'ok' : 'error',
    message: amountRes.reason,
  });

  const hasError = checks.some((c) => c.status === 'error');
  const hasWarn = checks.some((c) => c.status === 'warn');

  return {
    overall: hasError ? 'invalid' : hasWarn ? 'warning' : 'valid',
    modality,
    environment,
    normalizedUrl: parsed.toString(),
    params: { nif: nif.toUpperCase(), numserie, fecha, importe },
    requiredLabel: 'QR tributario:',
    requiredFooter,
    checks,
  };
}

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
  return out;
}

function extractUrlsFromPdfText(text: string, found: Set<string>): void {
  const bareUrlRe = /https?:\/\/(?:www2\.agenciatributaria\.gob\.es|prewww2\.aeat\.es|www2\.aeat\.es)\/wlpl\/TIKE-CONT\/ValidarQR[^\s)>\]"'\\]+/gi;
  const literalUrlRe = /https?:\/\/(?:www2\.agenciatributaria\.gob\.es|prewww2\.aeat\.es|www2\.aeat\.es)\/wlpl\/TIKE-CONT\/ValidarQR[^\s"'<>]+/gi;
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
 * Extracts AEAT ValidarQR links from PDF /URI annotations or deflated streams in browser RAM.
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
