// src/utils/verifactu-qr.ts
/**
 * Client-side VeriFactu QR & Invoice URL Auditor (Orden HAC/1177/2024, Art. 21).
 * Executes 100% in browser RAM with zero server uploads.
 */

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

function computeCifControl(digits: string): { digitCtrl: string; letterCtrl: string } {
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
  const idx = unit === 0 ? 0 : 10 - unit;
  return {
    digitCtrl: idx === 0 ? '0' : String(idx),
    letterCtrl: CIF_CONTROL_LETTERS[idx],
  };
}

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
  // Usan algoritmo DNI módulo 23 (TRWAGMYFPDXBNJZSQVHLCKE) sobre los 7 dígitos centrales (RD 1065/2007)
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
    const { digitCtrl, letterCtrl } = computeCifControl(digits);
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
  const hasAuthorityOverride = Boolean(parsed.port || parsed.username || parsed.password);

  let environment: VerifactuAuditResult['environment'] = 'Dominio No Oficial';
  if (host === 'www2.agenciatributaria.gob.es' || host === 'www2.aeat.es') {
    environment = 'Producción AEAT';
    checks.push({
      field: 'Sede AEAT',
      status: parsed.protocol === 'https:' && !hasAuthorityOverride ? 'ok' : 'error',
      message:
        parsed.protocol !== 'https:'
          ? 'El enlace debe usar HTTPS obligatorio.'
          : hasAuthorityOverride
            ? 'La URL oficial AEAT no debe incluir puerto explícito ni credenciales (usuario/contraseña).'
            : `Dominio oficial de producción AEAT (${host}) con HTTPS.`,
    });
  } else if (host === 'prewww2.aeat.es') {
    environment = 'Pruebas AEAT (Preproducción)';
    checks.push({
      field: 'Sede AEAT',
      status: parsed.protocol !== 'https:' || hasAuthorityOverride ? 'error' : 'warn',
      message:
        parsed.protocol !== 'https:'
          ? 'El enlace de pruebas AEAT (prewww2.aeat.es) debe usar HTTPS obligatorio.'
          : hasAuthorityOverride
            ? 'La URL de pruebas AEAT no debe incluir puerto explícito ni credenciales (usuario/contraseña).'
            : 'Entorno de preproducción/pruebas AEAT (prewww2.aeat.es). Cámbialo a www2.agenciatributaria.gob.es en facturas reales.',
    });
  } else {
    checks.push({
      field: 'Sede AEAT',
      status: 'error',
      message: `Dominio "${host}" no reconocido como endpoint oficial de cotejo AEAT.`,
    });
  }

  if (parsed.hash) {
    checks.push({
      field: 'URL del QR',
      status: 'error',
      message: 'La URL del QR no debe incluir fragmentos (#) según la especificación técnica AEAT.',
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

  const allowedParams = new Set(['nif', 'numserie', 'fecha', 'importe']);
  const unexpectedParams = Array.from(
    new Set(Array.from(parsed.searchParams.keys()).filter((k) => !allowedParams.has(k)))
  );
  if (unexpectedParams.length > 0) {
    checks.push({
      field: 'Parámetros adicionales',
      status: 'warn',
      message: `Se detectaron parámetros no estándar en la URL (${unexpectedParams.join(', ')}). La especificación AEAT solo define nif, numserie, fecha e importe.`,
    });
  }

  const rawNifList = parsed.searchParams.getAll('nif');
  const rawNumList = parsed.searchParams.getAll('numserie');
  const rawFechaList = parsed.searchParams.getAll('fecha');
  const rawImporteList = parsed.searchParams.getAll('importe');

  const nif = rawNifList[0] ?? '';
  const numserie = rawNumList[0] ?? '';
  const fecha = rawFechaList[0] ?? '';
  const importe = rawImporteList[0] ?? '';

  if (rawNifList.length > 1) {
    checks.push({
      field: 'Parámetro nif',
      status: 'error',
      message: 'Parámetro nif duplicado en la URL (la AEAT exige un único parámetro nif).',
    });
  } else if (nif !== nif.trim()) {
    checks.push({
      field: 'Parámetro nif',
      status: 'error',
      message: 'El parámetro nif contiene espacios iniciales o finales sin recortar.',
    });
  } else if (/[\s-]/.test(nif)) {
    checks.push({
      field: 'Parámetro nif',
      status: 'error',
      message:
        'El parámetro nif no debe contener guiones ni espacios internos (Orden HAC/1177/2024 exige 9 caracteres continuos, ej. 12345678Z).',
    });
  } else {
    const nifRes = validateSpanishTaxId(nif);
    checks.push({
      field: 'Parámetro nif',
      status: nifRes.valid ? 'ok' : 'error',
      message: nif ? `${nif.toUpperCase()} (${nifRes.kind}): ${nifRes.reason}` : nifRes.reason,
    });
  }

  if (rawNumList.length > 1) {
    checks.push({
      field: 'Parámetro numserie',
      status: 'error',
      message: 'Parámetro numserie duplicado en la URL (ambigüedad de lectura AEAT).',
    });
  } else if (!numserie) {
    checks.push({ field: 'Parámetro numserie', status: 'error', message: 'Falta el parámetro obligatorio numserie (serie + número de factura).' });
  } else if (numserie !== numserie.trim()) {
    checks.push({
      field: 'Parámetro numserie',
      status: 'error',
      message: 'El parámetro numserie contiene espacios iniciales o finales sin recortar.',
    });
  } else if (numserie.length > 60) {
    checks.push({ field: 'Parámetro numserie', status: 'error', message: `Longitud ${numserie.length} caracteres supera el límite técnico de 60 caracteres.` });
  } else {
    checks.push({ field: 'Parámetro numserie', status: 'ok', message: `Serie y número decodificados correctamente (${numserie}).` });
  }

  if (rawFechaList.length > 1) {
    checks.push({
      field: 'Parámetro fecha',
      status: 'error',
      message: 'Parámetro fecha duplicado en la URL (ambigüedad de lectura AEAT).',
    });
  } else if (fecha !== fecha.trim()) {
    checks.push({
      field: 'Parámetro fecha',
      status: 'error',
      message: 'El parámetro fecha contiene espacios iniciales o finales sin recortar.',
    });
  } else {
    const dateRes = validateDdmmyyyy(fecha);
    checks.push({
      field: 'Parámetro fecha',
      status: dateRes.valid ? 'ok' : 'error',
      message: dateRes.reason,
    });
  }

  if (rawImporteList.length > 1) {
    checks.push({
      field: 'Parámetro importe',
      status: 'error',
      message: 'Parámetro importe duplicado en la URL (ambigüedad de lectura AEAT).',
    });
  } else if (importe !== importe.trim()) {
    checks.push({
      field: 'Parámetro importe',
      status: 'error',
      message: 'El parámetro importe contiene espacios iniciales o finales sin recortar.',
    });
  } else {
    const amountRes = validateAmount(importe);
    checks.push({
      field: 'Parámetro importe',
      status: amountRes.valid ? 'ok' : 'error',
      message: amountRes.reason,
    });
  }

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
