#!/usr/bin/env node
/**
 * VeriFactu QR & PDF Stream Extractor Regression Suite
 *
 * Verifies src/utils/verifactu-qr.ts:
 *  1. Standard positive invoice URLs pass validation.
 *  2. Negative amounts (e.g. importe=-121.00 on facturas rectificativas) pass validation.
 *  3. Invalid amounts (comma decimal, >2 decimals, non-numeric, empty) fail validation.
 *  4. extractVerifactuUrlsFromPdfBytes() cleanly inflates FlateDecode streams even when
 *     PDF metadata/dicts contain substrings like "upstream" or "endstream" beforehand.
 */
const fs = require('fs');
const path = require('path');
const assert = require('assert');
const esbuild = require('../node_modules/esbuild');
const pako = require('../node_modules/pako');

const tsPath = path.join(__dirname, '../src/utils/verifactu-qr.ts');
const tsCode = fs.readFileSync(tsPath, 'utf8');
const jsCode = esbuild.transformSync(tsCode, { loader: 'ts', format: 'cjs' }).code;

const mod = { exports: {} };
new Function('module', 'exports', 'require', jsCode)(mod, mod.exports, (id) => {
  if (id === 'pako') return pako;
  return require(id);
});

const pdfTsPath = path.join(__dirname, '../src/utils/verifactu-pdf.ts');
const pdfTsCode = fs.readFileSync(pdfTsPath, 'utf8');
const pdfJsCode = esbuild.transformSync(pdfTsCode, { loader: 'ts', format: 'cjs' }).code;

const pdfMod = { exports: {} };
new Function('module', 'exports', 'require', pdfJsCode)(pdfMod, pdfMod.exports, (id) => {
  if (id === 'pako') return pako;
  return require(id);
});

const { auditVerifactuQrUrl } = mod.exports;
const { extractVerifactuUrlsFromPdfBytes } = pdfMod.exports;

let passed = 0;
let total = 0;
function check(cond, label) {
  total++;
  assert(cond, `Assertion failed: ${label}`);
  passed++;
  console.log(`  [PASS ✅] ${label}`);
}

console.log('=== VeriFactu QR & PDF Stream Extraction Regression Tests ===');

// 1. Standard positive VeriFactu QR URL
{
  const url = 'https://www2.agenciatributaria.gob.es/wlpl/TIKE-CONT/ValidarQR?nif=12345678Z&numserie=F2026-001&fecha=01-12-2026&importe=121.00';
  const res = auditVerifactuQrUrl(url);
  check(res.overall === 'valid', 'Positive standard invoice importe=121.00 returns overall=valid');
  check(res.params.importe === '121.00', 'Parsed positive importe=121.00');
}

// 2. Regression: Negative rectificative invoice importe=-121.00 (Orden HAC/1177/2024)
{
  const rectUrl = 'https://www2.agenciatributaria.gob.es/wlpl/TIKE-CONT/ValidarQR?nif=12345678Z&numserie=R2026-001&fecha=01-12-2026&importe=-121.00';
  const res = auditVerifactuQrUrl(rectUrl);
  const amountCheck = res.checks.find((c) => c.field === 'Parámetro importe');
  check(res.overall === 'valid', 'Rectificative negative invoice importe=-121.00 returns overall=valid');
  check(amountCheck?.status === 'ok', 'Parámetro importe check status is ok for -121.00');
  check(res.params.importe === '-121.00', 'Parsed negative importe=-121.00');
}

// 3. Invalid amounts must still be rejected
{
  for (const bad of ['121,00', '-121,00', '121.123', '--121.00', '+121.00', 'abc', '']) {
    const url = `https://www2.agenciatributaria.gob.es/wlpl/TIKE-CONT/ValidarQR?nif=12345678Z&numserie=F1&fecha=01-12-2026&importe=${encodeURIComponent(bad)}`;
    const res = auditVerifactuQrUrl(url);
    const amountCheck = res.checks.find((c) => c.field === 'Parámetro importe');
    check(amountCheck?.status === 'error', `Rejected invalid importe "${bad}"`);
  }
}

// 4. Regression: extractVerifactuUrlsFromPdfBytes must not derail on "upstream" or "endstream"
{
  const targetUrl = 'https://www2.agenciatributaria.gob.es/wlpl/TIKE-CONT/ValidarQR?nif=12345678Z&numserie=R-99&fecha=01-12-2026&importe=-121.00';
  const compressedStream = Buffer.from(pako.deflate(Buffer.from(`BT (${targetUrl}) Tj ET`, 'latin1')));

  const pdfHeader = Buffer.from(
    `%PDF-1.4\n` +
      `1 0 obj\n<< /Producer (upstream-erp-v2 endstream-tagger) /Notes (stream without newline) >>\nendobj\n` +
      `2 0 obj\n<< /Length ${compressedStream.length} /Filter /FlateDecode >>\nstream\n`,
    'latin1'
  );
  const pdfFooter = Buffer.from(`\nendstream\nendobj\n%%EOF\n`, 'latin1');
  const syntheticPdf = new Uint8Array(Buffer.concat([pdfHeader, compressedStream, pdfFooter]));

  const extracted = extractVerifactuUrlsFromPdfBytes(syntheticPdf);
  check(extracted.length === 1 && extracted[0] === targetUrl, 'Extracted VeriFactu URL from FlateDecode stream despite preceding "upstream" and "endstream" words');

  // Also test >>stream\r\n (no space between >> and stream, CRLF EOL)
  const pdfHeaderTight = Buffer.from(
    `%PDF-1.4\n1 0 obj\n<< /Creator (upstream) >>stream\r\n`,
    'latin1'
  );
  const syntheticPdfTight = new Uint8Array(Buffer.concat([pdfHeaderTight, compressedStream, pdfFooter]));
  const extractedTight = extractVerifactuUrlsFromPdfBytes(syntheticPdfTight);
  check(extractedTight.length === 1 && extractedTight[0] === targetUrl, 'Extracted VeriFactu URL from >>stream\\r\\n boundary');
}

// 5. Regression: Anchored & case-sensitive TIKE-CONT paths + prewww2 HTTPS check
{
  const prefixEvil = auditVerifactuQrUrl('https://www2.agenciatributaria.gob.es/evil/wlpl/TIKE-CONT/ValidarQR?nif=12345678Z&numserie=F1&fecha=01-12-2026&importe=10.00');
  const epEvil = prefixEvil.checks.find((c) => c.field === 'Endpoint TIKE-CONT');
  check(prefixEvil.overall === 'invalid' && epEvil?.status === 'error', 'Rejected non-anchored /evil/wlpl/TIKE-CONT/ValidarQR path');

  const wrongCase = auditVerifactuQrUrl('https://www2.agenciatributaria.gob.es/wlpl/tike-cont/validarqr?nif=12345678Z&numserie=F1&fecha=01-12-2026&importe=10.00');
  const epCase = wrongCase.checks.find((c) => c.field === 'Endpoint TIKE-CONT');
  check(wrongCase.overall === 'invalid' && epCase?.status === 'error', 'Rejected lowercase /wlpl/tike-cont/validarqr path');

  const httpPre = auditVerifactuQrUrl('http://prewww2.aeat.es/wlpl/TIKE-CONT/ValidarQR?nif=12345678Z&numserie=F1&fecha=01-12-2026&importe=10.00');
  const preCheck = httpPre.checks.find((c) => c.field === 'Sede AEAT');
  check(httpPre.overall === 'invalid' && preCheck?.status === 'error', 'Rejected insecure http://prewww2.aeat.es pre-prod link');

  const httpsPre = auditVerifactuQrUrl('https://prewww2.aeat.es/wlpl/TIKE-CONT/ValidarQRNoVerifactu?nif=12345678Z&numserie=F1&fecha=01-12-2026&importe=10.00');
  check(httpsPre.overall === 'warning' && httpsPre.modality === 'NO VERI*FACTU', 'Warned (not invalid) on https://prewww2.aeat.es ValidarQRNoVerifactu');
}

// 6. Regression: Special personal NIFs K/L/M & 12-integer-digit AEAT ImporteSgn12.2Type cap
{
  for (const nif of ['K1234567L', 'L1234567L', 'M1234567L']) {
    const res = auditVerifactuQrUrl(`https://www2.agenciatributaria.gob.es/wlpl/TIKE-CONT/ValidarQR?nif=${nif}&numserie=F1&fecha=01-12-2026&importe=10.00`);
    check(res.overall === 'valid', `Accepted valid personal NIF ${nif}`);
  }
  const badK = auditVerifactuQrUrl('https://www2.agenciatributaria.gob.es/wlpl/TIKE-CONT/ValidarQR?nif=K1234567D&numserie=F1&fecha=01-12-2026&importe=10.00');
  check(badK.overall === 'invalid', 'Rejected invalid/legacy-CIF-ctrl NIF K1234567D');

  const ok12 = auditVerifactuQrUrl('https://www2.agenciatributaria.gob.es/wlpl/TIKE-CONT/ValidarQR?nif=12345678Z&numserie=F1&fecha=01-12-2026&importe=999999999999.99');
  check(ok12.overall === 'valid', 'Accepted 12-integer-digit AEAT ImporteSgn12.2Type max amount');

  const over13 = auditVerifactuQrUrl('https://www2.agenciatributaria.gob.es/wlpl/TIKE-CONT/ValidarQR?nif=12345678Z&numserie=F1&fecha=01-12-2026&importe=1234567890123.00');
  check(over13.overall === 'invalid', 'Rejected 13-integer-digit importe exceeding AEAT ImporteSgn12.2Type');
}

// 7. Regression: FlateDecode zip-bomb stream capped safely without crash or OOM
{
  const bombDeflated = Buffer.from(pako.deflate(new Uint8Array(20 * 1024 * 1024)));
  const cleanUrl = 'https://www2.agenciatributaria.gob.es/wlpl/TIKE-CONT/ValidarQR?nif=12345678Z&numserie=BOMB-OK&fecha=01-12-2026&importe=50.00';
  const cleanDeflated = Buffer.from(pako.deflate(Buffer.from(`BT (${cleanUrl}) Tj ET`, 'latin1')));
  const bombPdf = Buffer.concat([
    Buffer.from(`%PDF-1.4\n1 0 obj\n<< /Length ${bombDeflated.length} /Filter /FlateDecode >>\nstream\n`, 'latin1'),
    bombDeflated,
    Buffer.from(`\nendstream\nendobj\n2 0 obj\n<< /Length ${cleanDeflated.length} /Filter /FlateDecode >>\nstream\n`, 'latin1'),
    cleanDeflated,
    Buffer.from(`\nendstream\nendobj\n%%EOF\n`, 'latin1'),
  ]);
  const urlsAfterBomb = extractVerifactuUrlsFromPdfBytes(new Uint8Array(bombPdf));
  check(urlsAfterBomb.length === 1 && urlsAfterBomb[0] === cleanUrl, 'Aborted 20MB FlateDecode bomb safely at cap and still extracted subsequent valid stream');
}

// 8. Regression: Escaped parentheses and backslash line continuations inside PDF /URI (...) literal strings
{
  const escapedParenPdf = Buffer.from(
    `%PDF-1.4\n1 0 obj\n<< /S /URI /URI (https://www2.agenciatributaria.gob.es/wlpl/TIKE-CONT/ValidarQR?nif=K0867756N&numserie=FAC\\(2026\\)/01&fecha=01-12-2026&importe=121.00) >>\nendobj\n%%EOF\n`,
    'latin1'
  );
  const parenUrls = extractVerifactuUrlsFromPdfBytes(new Uint8Array(escapedParenPdf));
  const expectedParenUrl = 'https://www2.agenciatributaria.gob.es/wlpl/TIKE-CONT/ValidarQR?nif=K0867756N&numserie=FAC(2026)/01&fecha=01-12-2026&importe=121.00';
  check(
    parenUrls.length === 1 && parenUrls[0] === expectedParenUrl,
    'Extracted full VeriFactu URL preserving escaped parentheses without truncated duplicate'
  );

  const lineContRaw = `BT (https://www2.agenciatributaria.gob.es/wlpl/TIKE-CONT/ValidarQR?nif=12345678Z&numserie=FAC\\\r\n2026&fecha=01-12-2026&importe=99.50) Tj ET`;
  const lineContDeflated = Buffer.from(pako.deflate(Buffer.from(lineContRaw, 'latin1')));
  const lineContPdf = Buffer.concat([
    Buffer.from(`%PDF-1.4\n1 0 obj\n<< /Length ${lineContDeflated.length} /Filter /FlateDecode >>\nstream\n`, 'latin1'),
    lineContDeflated,
    Buffer.from(`\nendstream\nendobj\n%%EOF\n`, 'latin1'),
  ]);
  const contUrls = extractVerifactuUrlsFromPdfBytes(new Uint8Array(lineContPdf));
  const expectedContUrl = 'https://www2.agenciatributaria.gob.es/wlpl/TIKE-CONT/ValidarQR?nif=12345678Z&numserie=FAC2026&fecha=01-12-2026&importe=99.50';
  check(
    contUrls.length === 1 && contUrls[0] === expectedContUrl,
    'Extracted full VeriFactu URL across backslash CRLF line continuation inside FlateDecode stream'
  );
}

// 9. Regression: Reject duplicate mandatory parameters & untrimmed query whitespace
{
  const dupNif = auditVerifactuQrUrl('https://www2.agenciatributaria.gob.es/wlpl/TIKE-CONT/ValidarQR?nif=12345678Z&nif=87654321X&numserie=F1&fecha=01-12-2026&importe=10.00');
  check(dupNif.overall === 'invalid' && dupNif.checks.some((c) => c.field === 'Parámetro nif' && c.status === 'error'), 'Rejected duplicate nif query parameter');

  const dupAmt = auditVerifactuQrUrl('https://www2.agenciatributaria.gob.es/wlpl/TIKE-CONT/ValidarQR?nif=12345678Z&numserie=F1&fecha=01-12-2026&importe=10.00&importe=99.00');
  check(dupAmt.overall === 'invalid' && dupAmt.checks.some((c) => c.field === 'Parámetro importe' && c.status === 'error'), 'Rejected duplicate importe query parameter');

  const wsFecha = auditVerifactuQrUrl('https://www2.agenciatributaria.gob.es/wlpl/TIKE-CONT/ValidarQR?nif=12345678Z&numserie=F1&fecha=%2001-12-2026%20&importe=10.00');
  check(wsFecha.overall === 'invalid' && wsFecha.checks.some((c) => c.field === 'Parámetro fecha' && c.status === 'error'), 'Rejected untrimmed whitespace around fecha parameter');

  const wsNif = auditVerifactuQrUrl('https://www2.agenciatributaria.gob.es/wlpl/TIKE-CONT/ValidarQR?nif=%2012345678Z&numserie=F1&fecha=01-12-2026&importe=10.00');
  check(wsNif.overall === 'invalid' && wsNif.checks.some((c) => c.field === 'Parámetro nif' && c.status === 'error'), 'Rejected untrimmed leading whitespace in nif parameter');
}

// 10. Regression: Extract PDF hex-string /URI <...> (ASCII & UTF-16BE BOM)
{
  const hexTarget = 'https://www2.agenciatributaria.gob.es/wlpl/TIKE-CONT/ValidarQR?nif=12345678Z&numserie=HEX-01&fecha=01-12-2026&importe=45.00';
  const asciiHex = Buffer.from(hexTarget, 'latin1').toString('hex').toUpperCase();
  const hexPdf = Buffer.from(`%PDF-1.4\n1 0 obj\n<< /S /URI /URI <${asciiHex}> >>\nendobj\n%%EOF\n`, 'latin1');
  const hexUrls = extractVerifactuUrlsFromPdfBytes(new Uint8Array(hexPdf));
  check(hexUrls.length === 1 && hexUrls[0] === hexTarget, 'Extracted ASCII hex-encoded /URI <...> VeriFactu link');

  const utf16Target = 'https://www2.agenciatributaria.gob.es/wlpl/TIKE-CONT/ValidarQR?nif=12345678Z&numserie=U16-02&fecha=01-12-2026&importe=88.50';
  const utf16Bytes = [0xfe, 0xff];
  for (let i = 0; i < utf16Target.length; i++) {
    const code = utf16Target.charCodeAt(i);
    utf16Bytes.push((code >> 8) & 0xff, code & 0xff);
  }
  const utf16Hex = Buffer.from(utf16Bytes).toString('hex');
  const utf16Pdf = Buffer.from(`%PDF-1.4\n1 0 obj\n<< /S /URI /URI <${utf16Hex}> >>\nendobj\n%%EOF\n`, 'latin1');
  const utf16Urls = extractVerifactuUrlsFromPdfBytes(new Uint8Array(utf16Pdf));
  check(utf16Urls.length === 1 && utf16Urls[0] === utf16Target, 'Extracted UTF-16BE BOM hex-encoded /URI <FEFF...> VeriFactu link');
}

// 11. Regression: Reject hyphenated/internal-space nif & extract malformed AEAT/unofficial TIKE-CONT PDF URLs
{
  for (const badNif of ['12345678-Z', '12345678 Z', 'B-12345674']) {
    const res = auditVerifactuQrUrl(`https://www2.agenciatributaria.gob.es/wlpl/TIKE-CONT/ValidarQR?nif=${encodeURIComponent(badNif)}&numserie=F1&fecha=01-12-2026&importe=10.00`);
    const nifCheck = res.checks.find((c) => c.field === 'Parámetro nif');
    check(res.overall === 'invalid' && nifCheck?.status === 'error', `Rejected hyphenated/spaced nif "${badNif}"`);
  }

  const badEndpointUrl = 'https://www2.agenciatributaria.gob.es/wlpl/TIKE-CONT/ValidarTYPO?nif=12345678Z&numserie=F1&fecha=01-12-2026&importe=10.00';
  const spoofDomainUrl = 'https://evil-portal.example/wlpl/TIKE-CONT/ValidarQR?nif=12345678Z&numserie=F2&fecha=01-12-2026&importe=10.00';
  const malformedPdf = Buffer.from(
    `%PDF-1.4\n1 0 obj\n<< /S /URI /URI (${badEndpointUrl}) >>\nendobj\n2 0 obj\n<< /S /URI /URI (${spoofDomainUrl}) >>\nendobj\n%%EOF\n`,
    'latin1'
  );
  const extractedBad = extractVerifactuUrlsFromPdfBytes(new Uint8Array(malformedPdf));
  check(
    extractedBad.includes(badEndpointUrl) && extractedBad.includes(spoofDomainUrl),
    'Captured malformed AEAT endpoint & unofficial TIKE-CONT URLs from PDF for audit'
  );
}

// 12. Regression: Reject port/userinfo/fragment, warn on extra query params, & decode UTF-16BE BOM literal /URI (\376\377...)
{
  const unsafeFull = 'https://user:pass@www2.agenciatributaria.gob.es:8443/wlpl/TIKE-CONT/ValidarQR?nif=12345678Z&numserie=F1&fecha=01-12-2026&importe=10.00#frag';
  const resFull = auditVerifactuQrUrl(unsafeFull);
  check(
    resFull.overall === 'invalid' &&
      resFull.checks.some((c) => c.field === 'Sede AEAT' && c.status === 'error') &&
      resFull.checks.some((c) => c.field === 'URL del QR' && c.status === 'error'),
    'Rejected URL with user:pass@, :8443 port, and #frag fragment'
  );

  const resPort = auditVerifactuQrUrl('https://www2.agenciatributaria.gob.es:8443/wlpl/TIKE-CONT/ValidarQR?nif=12345678Z&numserie=F1&fecha=01-12-2026&importe=10.00');
  check(resPort.overall === 'invalid' && resPort.checks.some((c) => c.field === 'Sede AEAT' && c.status === 'error'), 'Rejected non-empty port :8443');

  const resUser = auditVerifactuQrUrl('https://user:pass@www2.agenciatributaria.gob.es/wlpl/TIKE-CONT/ValidarQR?nif=12345678Z&numserie=F1&fecha=01-12-2026&importe=10.00');
  check(resUser.overall === 'invalid' && resUser.checks.some((c) => c.field === 'Sede AEAT' && c.status === 'error'), 'Rejected user:pass@ credentials');

  const resFrag = auditVerifactuQrUrl('https://www2.agenciatributaria.gob.es/wlpl/TIKE-CONT/ValidarQR?nif=12345678Z&numserie=F1&fecha=01-12-2026&importe=10.00#frag');
  check(resFrag.overall === 'invalid' && resFrag.checks.some((c) => c.field === 'URL del QR' && c.status === 'error'), 'Rejected URL fragment #frag');

  const resExtra = auditVerifactuQrUrl('https://www2.agenciatributaria.gob.es/wlpl/TIKE-CONT/ValidarQR?nif=12345678Z&numserie=F1&fecha=01-12-2026&importe=10.00&extra=1');
  check(
    resExtra.overall === 'warning' && resExtra.checks.some((c) => c.field === 'Parámetros adicionales' && c.status === 'warn'),
    'Warned on unexpected extra query parameter &extra=1'
  );

  const utf16LitTarget = 'https://www2.agenciatributaria.gob.es/wlpl/TIKE-CONT/ValidarQR?nif=12345678Z&numserie=U16LIT&fecha=01-12-2026&importe=77.25';
  let litOctalPayload = '\\376\\377';
  for (let i = 0; i < utf16LitTarget.length; i++) {
    const code = utf16LitTarget.charCodeAt(i);
    const hi = ((code >> 8) & 0xff).toString(8).padStart(3, '0');
    const lo = (code & 0xff).toString(8).padStart(3, '0');
    litOctalPayload += `\\${hi}\\${lo}`;
  }
  const utf16LitPdf = Buffer.from(`%PDF-1.4\n1 0 obj\n<< /S /URI /URI (${litOctalPayload}) >>\nendobj\n%%EOF\n`, 'latin1');
  const utf16LitUrls = extractVerifactuUrlsFromPdfBytes(new Uint8Array(utf16LitPdf));
  check(
    utf16LitUrls.length === 1 && utf16LitUrls[0] === utf16LitTarget,
    'Decoded UTF-16BE BOM PDF literal string /URI (\\376\\377...)'
  );
}

// 13. Regression (M2): Skip /Subtype /Image streams before inflating so 32 MB budget isn't exhausted
{
  const bigZeroDeflated = Buffer.from(pako.deflate(Buffer.alloc(7 * 1024 * 1024)));
  const imgChunks = [];
  for (let i = 1; i <= 5; i++) {
    imgChunks.push(
      Buffer.from(
        `${i} 0 obj\n<< /Type /XObject /Subtype /Image /Width 2000 /Height 3500 /Length ${bigZeroDeflated.length} /Filter /FlateDecode >>\nstream\n`,
        'latin1'
      ),
      bigZeroDeflated,
      Buffer.from(`\nendstream\nendobj\n`, 'latin1')
    );
  }
  const targetQr = 'https://www2.agenciatributaria.gob.es/wlpl/TIKE-CONT/ValidarQR?nif=12345678Z&numserie=IMG-BUDGET&fecha=01-12-2026&importe=250.00';
  const qrDeflated = Buffer.from(pako.deflate(Buffer.from(`BT (${targetQr}) Tj ET`, 'latin1')));
  const budgetPdf = Buffer.concat([
    Buffer.from('%PDF-1.4\n', 'latin1'),
    ...imgChunks,
    Buffer.from(`6 0 obj\n<< /Length ${qrDeflated.length} /Filter /FlateDecode >>\nstream\n`, 'latin1'),
    qrDeflated,
    Buffer.from(`\nendstream\nendobj\n%%EOF\n`, 'latin1'),
  ]);
  const extractedAfterImages = extractVerifactuUrlsFromPdfBytes(new Uint8Array(budgetPdf));
  check(
    extractedAfterImages.length === 1 && extractedAfterImages[0] === targetQr,
    'Skipped 5 x 7 MB /Subtype /Image streams (35 MB) and extracted ValidarQR URL cleanly'
  );
}

{
  const targetQrAdjacent =
    'https://www2.agenciatributaria.gob.es/wlpl/TIKE-CONT/ValidarQR?nif=12345678Z&numserie=ADJ-IMG-01&fecha=02-12-2026&importe=121.00';
  const qrStreamAdjacent = Buffer.from(pako.deflate(Buffer.from(`BT (${targetQrAdjacent}) Tj ET`, 'latin1')));
  const adjacentPdf = Buffer.concat([
    Buffer.from(
      '%PDF-1.4\n1 0 obj\n<< /Type /XObject /Subtype /Image /Width 1 /Height 1 /Length 4 >>\nstream\n\x00\x01\x02\x03\nendstream\nendobj\n' +
        `2 0 obj\n<< /Length ${qrStreamAdjacent.length} /Filter /FlateDecode >>\nstream\n`,
      'latin1'
    ),
    qrStreamAdjacent,
    Buffer.from('\nendstream\nendobj\n%%EOF\n', 'latin1'),
  ]);
  const extractedAdjacent = extractVerifactuUrlsFromPdfBytes(new Uint8Array(adjacentPdf));
  check(
    extractedAdjacent.length === 1 && extractedAdjacent[0] === targetQrAdjacent,
    'Extracted ValidarQR URL from FlateDecode stream immediately after small /Subtype /Image (<512B)'
  );
}

console.log(`\n=== ALL VERIFACTU QR TESTS PASSED: ${passed}/${total} ===`);
