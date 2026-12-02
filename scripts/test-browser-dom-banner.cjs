#!/usr/bin/env node
/**
 * End-to-End Browser DOM Banner & UI Assertion Test Suite
 *
 * Uses JSDOM to load the exact HTML and client-side JavaScript from ValidatorStudio.astro.
 * Simulates user file drops across positive and tampered PDF files.
 * Verifies that the DOM layer renders the correct banners, alert titles,
 * and that no tampered file EVER sneaks past with a positive or neutral banner.
 */

const fs = require('fs');
const path = require('path');
const { webcrypto } = require('crypto');
const { JSDOM } = require('jsdom');
const esbuild = require('esbuild');

// 1. Read component HTML template and client script
const studioPath = path.join(__dirname, '../src/components/ValidatorStudio.astro');
const studioCode = fs.readFileSync(studioPath, 'utf8');

const templateHtml = studioCode.slice(0, studioCode.indexOf('<script>')).replace(/^---[\s\S]*?---/, '').trim();
const scriptContent = studioCode.slice(studioCode.indexOf('<script>') + 8, studioCode.indexOf('</script>'));

// 2. Transpile client script from TypeScript to CommonJS
const transpiledJs = esbuild.transformSync(
  scriptContent.replace(/import\s+[^;]+;/g, 'const trackEvent = () => {};'),
  { loader: 'ts', format: 'cjs' }
).code;

let totalDomAssertions = 0;
let passedDomAssertions = 0;

function assert(condition, message) {
  totalDomAssertions++;
  if (!condition) {
    console.error(`  ❌ DOM ASSERTION FAILED: ${message}`);
    throw new Error(`DOM Assertion failed: ${message}`);
  }
  passedDomAssertions++;
  console.log(`  ✅ ${message}`);
}

// 3. Test Runner using JSDOM environment
async function testDomForFile(filePath, expectedType, testLabel) {
  console.log(`\n---------------------------------------------------------------`);
  console.log(`[DOM TEST] ${testLabel} (${path.basename(filePath)})`);
  console.log(`---------------------------------------------------------------`);

  const fileBytes = fs.readFileSync(filePath);

  // Setup fresh JSDOM for each test
  const dom = new JSDOM(`<!DOCTYPE html><html><body>${templateHtml}</body></html>`, {
    runScripts: 'outside-only',
    url: 'https://firmarpdfcertificado.com/validar-firma-digital-pdf/'
  });

  const { window } = dom;
  window.crypto = webcrypto;

  // Provide mock File class
  class MockFile {
    constructor(buffer, name) {
      this._buf = buffer;
      this.name = name;
      this.size = buffer.length;
    }
    async arrayBuffer() {
      return this._buf.buffer.slice(this._buf.byteOffset, this._buf.byteOffset + this._buf.byteLength);
    }
  }

  // Execute client script inside window context
  const runScript = new Function('window', 'document', 'File', 'crypto', 'globalThis', transpiledJs);
  runScript(window, window.document, MockFile, webcrypto, window);

  // Trigger file input handler
  const fileInput = window.document.getElementById('pdf-audit-input');
  const mockFile = new MockFile(fileBytes, path.basename(filePath));
  Object.defineProperty(fileInput, 'files', { value: [mockFile], writable: true });

  fileInput.dispatchEvent(new window.Event('change'));

  // Wait for async execution of handleFile
  let attempts = 0;
  const statusBanner = window.document.getElementById('audit-status-banner');
  const statusTitle = window.document.getElementById('audit-status-title');
  const statusDesc = window.document.getElementById('audit-status-desc');
  const signaturesList = window.document.getElementById('signatures-list');

  while ((!statusTitle.textContent || statusTitle.textContent.trim() === '') && attempts < 50) {
    await new Promise((r) => setTimeout(r, 100));
    attempts++;
  }

  const title = statusTitle.textContent.trim();
  const desc = statusDesc.textContent.trim();
  const bannerClass = statusBanner.className;
  const listHtml = signaturesList.innerHTML;

  console.log(`  Rendered Banner Class: "${bannerClass}"`);
  console.log(`  Rendered Title:        "${title}"`);
  console.log(`  Rendered Desc:         "${desc.slice(0, 100)}..."`);

  // Hard Negative Regression Assertions (Item 4)
  const renderedHtml = window.document.documentElement.innerHTML;
  assert(!renderedHtml.includes('PAdES-B válida'), 'Rendered DOM does NOT contain forbidden string "PAdES-B válida"');
  assert(!renderedHtml.includes('Conforme al Reglamento'), 'Rendered DOM does NOT contain forbidden string "Conforme al Reglamento"');
  assert(!renderedHtml.includes('validez jurídica garantizada'), 'Rendered DOM does NOT contain forbidden string "validez jurídica garantizada"');

  if (expectedType === 'NEUTRAL_VALID') {
    assert(bannerClass.includes('bg-slate-100'), 'Positive file renders neutral slate banner (bg-slate-100)');
    assert(!bannerClass.includes('bg-red-50'), 'Positive file DOES NOT render red alert banner');
    assert(title.includes('Análisis Local: Integridad de Bytes y Firma Matemática Coincidentes'), 'Title confirms byte integrity and math match without claiming full verification');
    assert(desc.includes('Estructura interna PDF (árbol de objetos y tabla xref) no analizada'), 'Description explicitly disclaims unanalyzed PDF object graph');
    assert(listHtml.includes('Integridad Matemática Comprobada') || listHtml.includes('Algoritmo SHA-1'), 'Signature card confirms mathematical integrity');
  } else if (expectedType === 'ALERT_TAMPERED') {
    assert(bannerClass.includes('bg-red-50'), 'Tampered file MUST render red alert banner (bg-red-50)');
    assert(!bannerClass.includes('bg-slate-100'), 'Tampered file NEVER renders neutral slate banner');
    assert(title.startsWith('Alerta:'), 'Title MUST start with "Alerta:"');
    assert(!title.includes('Verificada'), 'Tampered title MUST NOT claim "Verificada"');
    assert(
      title.includes('Integridad Criptográfica Comprometida') ||
      title.includes('Modificación Posterior') ||
      title.includes('Manipulación Detectada'),
      'Title specifically states compromised integrity or posterior modification'
    );
  } else if (expectedType === 'ALERT_TRAILING_DATA') {
    assert(bannerClass.includes('bg-red-50'), 'Trailing data file renders red alert banner');
    assert(title.includes('Modificación Posterior') || title.includes('Integridad Criptográfica Comprometida'), 'Title indicates posterior modification');
    assert(!listHtml.includes('Integridad Matemática Comprobada'), 'Trailing data signature card badge MUST NOT claim "Integridad Matemática Comprobada"');
    assert(listHtml.includes('bg-red-100') && listHtml.includes('Modificación Posterior'), 'Trailing data signature card badge renders red "Modificación Posterior" alert');
  }
}

async function main() {
  const ciSynthetic = process.argv.includes('--ci-synthetic');
  const { execSync } = require('child_process');
  if (
    !fs.existsSync('/tmp/pades_e2e_test/signed_pbmac1.pdf') ||
    !fs.existsSync('/tmp/tamper_tests/tamper_sig_pbmac1.pdf') ||
    !fs.existsSync('/tmp/tamper_matrix_full/tamper_cert_substitution.pdf')
  ) {
    console.log('[BOOTSTRAP] Generating prerequisite /tmp/ fixtures via test-validator-studio.cjs --ci-synthetic...');
    execSync(`node "${path.join(__dirname, 'test-validator-studio.cjs')}" --ci-synthetic`, { stdio: 'inherit' });
  }
  console.log('=====================================================================');
  console.log('=== STARTING BROWSER DOM BANNER & TAMPER UI INTEGRATION SUITE ===');
  console.log('=====================================================================');

  // Hard Negative Static Source Assertions (Item 4)
  const pagePath = path.join(__dirname, '../src/pages/validar-firma-digital-pdf.astro');
  const pageCode = fs.readFileSync(pagePath, 'utf8');
  assert(!pageCode.includes('PAdES-B válida'), 'validar-firma-digital-pdf.astro does NOT contain "PAdES-B válida"');
  assert(!pageCode.includes('Conforme al Reglamento'), 'validar-firma-digital-pdf.astro does NOT contain "Conforme al Reglamento"');
  assert(!pageCode.includes('validez jurídica garantizada'), 'validar-firma-digital-pdf.astro does NOT contain "validez jurídica garantizada"');
  assert(!studioCode.includes('PAdES-B válida'), 'ValidatorStudio.astro does NOT contain "PAdES-B válida"');
  assert(!studioCode.includes('Conforme al Reglamento'), 'ValidatorStudio.astro does NOT contain "Conforme al Reglamento"');
  assert(!studioCode.includes('validez jurídica garantizada'), 'ValidatorStudio.astro does NOT contain "validez jurídica garantizada"');
  assert(pageCode.includes('title="Comprobar Firma Digital PDF Online: Inspector Criptográfico Local (Sin Subir Archivos)"'), 'Title matches exact SEO requirement');
  assert(pageCode.includes('canonicalPath="/validar-firma-digital-pdf/"'), 'Canonical URL slug is preserved untouched');
  assert(studioCode.includes('Autofirmado: ninguna autoridad respalda esta identidad'), 'Self-signed label matches exact agreed text');

  // 1. Positive Tests (Should render neutral slate banner)
  await testDomForFile('/tmp/pades_e2e_test/signed_pbmac1.pdf', 'NEUTRAL_VALID', 'Positive Synthetic PBMAC1');
  await testDomForFile('/tmp/pades_e2e_test/signed_legacy.pdf', 'NEUTRAL_VALID', 'Positive Synthetic Legacy 3DES');
  if (!ciSynthetic) {
    await testDomForFile('/tmp/pades_e2e_test/signed_ecdsa_valid.pdf', 'NEUTRAL_VALID', 'Positive Synthetic ECDSA P-256');
  }

  // 2. Cryptographic Negative Tests (MUST render red alert banner)
  await testDomForFile('/tmp/tamper_tests/tamper_sig_pbmac1.pdf', 'ALERT_TAMPERED', 'T1: Flipped RSA Signature Byte');
  await testDomForFile('/tmp/tamper_tests/tamper_time_pbmac1.pdf', 'ALERT_TAMPERED', 'T2: Mutated signingTime in signedAttrs');
  await testDomForFile('/tmp/tamper_tests/tamper_content_pbmac1.pdf', 'ALERT_TAMPERED', 'T3: Mutated PDF Document Body');
  if (!ciSynthetic) {
    await testDomForFile('/tmp/tamper_matrix_full/tamper_sha1_convenio.pdf', 'ALERT_TAMPERED', 'Real AutoFirma SHA-1 Mutated Body');
    await testDomForFile('/tmp/tamper_matrix_full/tamper_sha512_dss.pdf', 'ALERT_TAMPERED', 'Real EU DSS SHA-512 Mutated Body');
    await testDomForFile('/tmp/tamper_matrix_full/tamper_ecdsa_sig.pdf', 'ALERT_TAMPERED', 'Detached ECDSA Flipped Sig Byte');
  }
  await testDomForFile('/tmp/tamper_matrix_full/tamper_cert_substitution.pdf', 'ALERT_TAMPERED', 'T4: Certificate Substitution Attack');

  // Synthetic Trailing Data Test (runs unconditionally even under --ci-synthetic)
  const synthTrailingPath = '/tmp/tamper_tests/tamper_trailing_pbmac1.pdf';
  fs.writeFileSync(
    synthTrailingPath,
    Buffer.concat([
      fs.readFileSync('/tmp/pades_e2e_test/signed_pbmac1.pdf'),
      Buffer.from('\n% Modificacion posterior no firmada\n', 'latin1'),
    ])
  );
  await testDomForFile(synthTrailingPath, 'ALERT_TRAILING_DATA', 'Synthetic Trailing Bytes After Signature');

  // Synthetic sidMatched === false UI warning check
  {
    const forgeSid = require('../node_modules/node-forge');
    const pbBuf = fs.readFileSync('/tmp/pades_e2e_test/signed_pbmac1.pdf');
    const pbStr = pbBuf.toString('latin1');
    const m = pbStr.match(/\/ByteRange\s*\[\s*(\d+)\s+(\d+)\s+(\d+)\s+(\d+)\s*\]/);
    const l0 = parseInt(m[2], 10);
    const b1 = parseInt(m[3], 10);
    const slotHex = pbStr.slice(l0, b1).match(/<([0-9A-Fa-f\s]+)>/)[1];
    const cleanHex = slotHex.replace(/[^0-9A-Fa-f]/g, '');
    const cmsBytes = Buffer.from(cleanHex, 'hex');
    const cmsAsn1 = forgeSid.asn1.fromDer(forgeSid.util.createBuffer(cmsBytes.toString('binary')), {
      parseAllBytes: false,
    });
    const sdSeq = cmsAsn1.value[1].value[0];
    const siNode = sdSeq.value[sdSeq.value.length - 1].value[0];
    siNode.value[1].value[1] = forgeSid.asn1.create(forgeSid.asn1.Class.UNIVERSAL, forgeSid.asn1.Type.INTEGER, false, '\x7f');
    const mutCmsHex = forgeSid.asn1.toDer(cmsAsn1).toHex().toUpperCase().padEnd(slotHex.length, '0');
    const sidMutPath = '/tmp/tamper_tests/tamper_sid_mismatch.pdf';
    fs.writeFileSync(
      sidMutPath,
      Buffer.concat([pbBuf.subarray(0, l0), Buffer.from('<' + mutCmsHex + '>', 'latin1'), pbBuf.subarray(b1)])
    );

    const sidDom = new JSDOM(`<!DOCTYPE html><html><body>${templateHtml}</body></html>`, {
      runScripts: 'outside-only',
      url: 'https://firmarpdfcertificado.com/validar-firma-digital-pdf/',
    });
    sidDom.window.crypto = webcrypto;
    class MockFileSid {
      constructor(b, n) { this._b = b; this.name = n; this.size = b.length; }
      async arrayBuffer() { return this._b.buffer.slice(this._b.byteOffset, this._b.byteOffset + this._b.byteLength); }
    }
    new Function('window', 'document', 'File', 'crypto', 'globalThis', transpiledJs)(
      sidDom.window, sidDom.window.document, MockFileSid, webcrypto, sidDom.window
    );
    const sidInput = sidDom.window.document.getElementById('pdf-audit-input');
    const sidBytes = fs.readFileSync(sidMutPath);
    Object.defineProperty(sidInput, 'files', { value: [new MockFileSid(sidBytes, 'sid_mismatch.pdf')], writable: true });
    sidInput.dispatchEvent(new sidDom.window.Event('change'));
    let tries = 0;
    while (!sidDom.window.document.getElementById('signatures-list').textContent.includes('Firma #1') && tries < 50) {
      await new Promise((r) => setTimeout(r, 50));
      tries++;
    }
    const sidListText = sidDom.window.document.getElementById('signatures-list').textContent;
    assert(
      sidListText.includes('SignerIdentifier (sid) no coincide'),
      'ValidatorStudio UI surfaces sidMatched === false warning in signature card'
    );

    // Synthetic out-of-validity signingTime & missing-embedded-cert UI warning checks
    const expKeys = forgeSid.pki.rsa.generateKeyPair(2048);
    const expCert = forgeSid.pki.createCertificate();
    expCert.publicKey = expKeys.publicKey;
    expCert.serialNumber = '2A';
    expCert.validity.notBefore = new Date('2020-01-01T00:00:00Z');
    expCert.validity.notAfter = new Date('2021-01-01T00:00:00Z');
    expCert.setSubject([{ name: 'commonName', value: 'Expired Cert Signer' }]);
    expCert.setIssuer([{ name: 'commonName', value: 'Expired Cert Signer' }]);
    expCert.sign(expKeys.privateKey, forgeSid.md.sha256.create());

    const slotLen = 8192;
    const brPat = '[0 00000000 00000000 00000000]';
    const expPdfTemplate = `%PDF-1.4\n1 0 obj\n<< /Type /Catalog >>\nendobj\n2 0 obj\n<< /Type /Sig /Filter /Adobe.PPKLite /SubFilter /ETSI.CAdES.detached /ByteRange ${brPat} /Contents <${'0'.repeat(slotLen)}> >>\nendobj\n%%EOF\n`;
    const expBuf = Buffer.from(expPdfTemplate, 'latin1');
    const cStartExp = expPdfTemplate.indexOf(`<${'0'.repeat(slotLen)}>`);
    const cEndExp = cStartExp + slotLen + 2;
    const realBr = `[0 ${cStartExp} ${cEndExp} ${expBuf.length - cEndExp}]`.padEnd(brPat.length, ' ');
    expBuf.write(realBr, expPdfTemplate.indexOf(brPat), brPat.length, 'latin1');
    const signedSliceExp = Buffer.concat([expBuf.subarray(0, cStartExp), expBuf.subarray(cEndExp)]);
    const expP7 = forgeSid.pkcs7.createSignedData();
    expP7.content = forgeSid.util.createBuffer(signedSliceExp.toString('binary'));
    expP7.addCertificate(expCert);
    expP7.addSigner({
      key: expKeys.privateKey,
      certificate: expCert,
      digestAlgorithm: forgeSid.pki.oids.sha256,
      authenticatedAttributes: [
        { type: forgeSid.pki.oids.contentType, value: forgeSid.pki.oids.data },
        { type: forgeSid.pki.oids.messageDigest },
        { type: forgeSid.pki.oids.signingTime, value: new Date('2026-12-01T12:00:00Z') },
      ],
    });
    expP7.sign({ detached: true });
    const expHex = Buffer.from(forgeSid.asn1.toDer(expP7.toAsn1()).getBytes(), 'binary').toString('hex').toUpperCase().padEnd(slotLen, '0');
    expBuf.write(expHex, cStartExp + 1, slotLen, 'latin1');

    const expDom = new JSDOM(`<!DOCTYPE html><html><body>${templateHtml}</body></html>`, {
      runScripts: 'outside-only',
      url: 'https://firmarpdfcertificado.com/validar-firma-digital-pdf/',
    });
    expDom.window.crypto = webcrypto;
    new Function('window', 'document', 'File', 'crypto', 'globalThis', transpiledJs)(
      expDom.window, expDom.window.document, MockFileSid, webcrypto, expDom.window
    );
    const expInput = expDom.window.document.getElementById('pdf-audit-input');
    Object.defineProperty(expInput, 'files', { value: [new MockFileSid(expBuf, 'expired_cert.pdf')], writable: true });
    expInput.dispatchEvent(new expDom.window.Event('change'));
    tries = 0;
    while (!expDom.window.document.getElementById('signatures-list').textContent.includes('Firma #1') && tries < 50) {
      await new Promise((r) => setTimeout(r, 50));
      tries++;
    }
    const expBannerCls = expDom.window.document.getElementById('audit-status-banner').className;
    const expTitle = expDom.window.document.getElementById('audit-status-title').textContent;
    const expListText = expDom.window.document.getElementById('signatures-list').textContent;
    assert(
      expBannerCls.includes('bg-amber-50') &&
        !expBannerCls.includes('bg-slate-100') &&
        expTitle.includes('Fuera de Vigencia') &&
        expListText.includes('⚠ Certificado Fuera de Vigencia'),
      'ValidatorStudio UI surfaces amber warning banner and card badge when signingTime is outside cert validity'
    );

    // Missing embedded certificate UI warning check (NOT_CHECKED + "Certificado embebido ausente")
    const noCertAsn1 = forgeSid.asn1.fromDer(forgeSid.util.createBuffer(Buffer.from(cleanHex, 'hex').toString('binary')), {
      parseAllBytes: false,
    });
    const noCertSd = noCertAsn1.value[1].value[0];
    noCertSd.value = noCertSd.value.filter(
      (n) => !(n.tagClass === forgeSid.asn1.Class.CONTEXT_SPECIFIC && n.type === 0)
    );
    const noCertHex = forgeSid.asn1.toDer(noCertAsn1).toHex().toUpperCase().padEnd(slotHex.length, '0');
    const noCertBuf = Buffer.concat([pbBuf.subarray(0, l0), Buffer.from('<' + noCertHex + '>', 'latin1'), pbBuf.subarray(b1)]);
    const noCertDom = new JSDOM(`<!DOCTYPE html><html><body>${templateHtml}</body></html>`, {
      runScripts: 'outside-only',
      url: 'https://firmarpdfcertificado.com/validar-firma-digital-pdf/',
    });
    noCertDom.window.crypto = webcrypto;
    new Function('window', 'document', 'File', 'crypto', 'globalThis', transpiledJs)(
      noCertDom.window, noCertDom.window.document, MockFileSid, webcrypto, noCertDom.window
    );
    const noCertInput = noCertDom.window.document.getElementById('pdf-audit-input');
    Object.defineProperty(noCertInput, 'files', { value: [new MockFileSid(noCertBuf, 'no_cert.pdf')], writable: true });
    noCertInput.dispatchEvent(new noCertDom.window.Event('change'));
    tries = 0;
    while (!noCertDom.window.document.getElementById('signatures-list').textContent.includes('Firma #1') && tries < 50) {
      await new Promise((r) => setTimeout(r, 50));
      tries++;
    }
    const ncBannerCls = noCertDom.window.document.getElementById('audit-status-banner').className;
    const ncTitle = noCertDom.window.document.getElementById('audit-status-title').textContent;
    const ncListText = noCertDom.window.document.getElementById('signatures-list').textContent;
    assert(
      ncBannerCls.includes('bg-amber-50') &&
        ncTitle.includes('Certificado Embebido Ausente') &&
        ncListText.includes('Certificado embebido ausente') &&
        !ncListText.includes('Algoritmo No Soportado'),
      'ValidatorStudio UI surfaces amber NOT_CHECKED warning for missing embedded certificate without mislabeling as unsupported algorithm'
    );
  }

  if (!ciSynthetic) {
    // 3. Structural Negative Tests (MUST render red alert banner)
    await testDomForFile('/tmp/negative_test_pdfs/dss_modified_after_sig.pdf', 'ALERT_TRAILING_DATA', 'EU DSS Modified After Signature');
    await testDomForFile('/tmp/negative_test_pdfs/dss_pdf_corrupted.pdf', 'ALERT_TAMPERED', 'EU DSS Corrupted Document Stream');
    await testDomForFile('/tmp/negative_test_pdfs/dss_out_of_byterange.pdf', 'ALERT_TAMPERED', 'EU DSS Out-of-ByteRange Modification');
    await testDomForFile('/tmp/negative_test_pdfs/afirma_shadow_attack.pdf', 'ALERT_TRAILING_DATA', 'Spanish Gov Shadow Attack Revision');
  }

  // 4. Adversarial DOM-XSS Regression Test (untrusted HTML/JS payloads inside X.509 RDN fields & filename)
  await (async function runAdversarialXssTest() {
    const assertXss = require('assert');
    const fsXss = require('fs');
    const pathXss = require('path');
    const cryptoXss = require('crypto');
    const { JSDOM: JSDOMXss } = require('jsdom');
    const esbuildXss = require('../node_modules/esbuild');
    const forgeXss = require('../node_modules/node-forge');
    const { PDFDocument, PDFName, PDFNumber, PDFString, PDFHexString } = require('../node_modules/pdf-lib');

    console.log('\n---------------------------------------------------------------');
    console.log('[DOM XSS TEST] Adversarial HTML/JS Payload in X.509 Cert + Filename');
    console.log('---------------------------------------------------------------');

    const { privateKey: pemPriv } = cryptoXss.generateKeyPairSync('rsa', {
      modulusLength: 2048,
      privateKeyEncoding: { type: 'pkcs1', format: 'pem' },
      publicKeyEncoding: { type: 'spki', format: 'pem' },
    });
    const privKey = forgeXss.pki.privateKeyFromPem(pemPriv);
    const pubKey = forgeXss.pki.setRsaPublicKey(privKey.n, privKey.e);

    const xssCn = 'Ana <img src=x onerror="window.__validatorXss=1"> Gomez';
    const xssO = 'Org <svg onload="window.__validatorXss=2"> S.A.';
    const xssOu = 'Dept <script>window.__validatorXss=3</script>';
    const xssSerial = 'NIF-<iframe srcdoc="x" onload="window.__validatorXss=4">12345678Z';
    const cert = forgeXss.pki.createCertificate();
    cert.publicKey = pubKey;
    cert.serialNumber = '01deadbeef';
    const now = new Date();
    cert.validity.notBefore = new Date(now.getTime() - 3600 * 1000);
    cert.validity.notAfter = new Date(now.getTime() + 365 * 24 * 3600 * 1000);
    const attrs = [
      { name: 'commonName', value: xssCn, valueTagClass: forgeXss.asn1.Type.UTF8 },
      { name: 'organizationName', value: xssO, valueTagClass: forgeXss.asn1.Type.UTF8 },
      { shortName: 'OU', value: xssOu, valueTagClass: forgeXss.asn1.Type.UTF8 },
      { type: '2.5.4.5', value: xssSerial, valueTagClass: forgeXss.asn1.Type.UTF8 },
      { name: 'countryName', value: 'ES' },
    ];
    cert.setSubject(attrs);
    cert.setIssuer(attrs);
    cert.sign(privKey, forgeXss.md.sha256.create());

    const SENTINEL = 1000000000;
    const SIG_CAP = 16384;
    const pdfDoc = await PDFDocument.create();
    const page = pdfDoc.addPage([595, 842]);
    const sigDict = pdfDoc.context.obj({
      Type: 'Sig',
      Filter: 'Adobe.PPKLite',
      SubFilter: 'ETSI.CAdES.detached',
      ByteRange: [PDFNumber.of(0), PDFNumber.of(SENTINEL), PDFNumber.of(SENTINEL), PDFNumber.of(SENTINEL)],
      Contents: PDFHexString.of('0'.repeat(SIG_CAP)),
      Reason: PDFString.of('<img src=x onerror="window.__validatorXss=5">'),
      Location: PDFString.of('<svg onload="window.__validatorXss=6">'),
      M: PDFString.of(`D:${now.toISOString().replace(/[-:T]/g, '').slice(0, 14)}+00'00'`),
      Name: PDFString.of(xssCn),
    });
    const sigRef = pdfDoc.context.register(sigDict);
    const widgetRef = pdfDoc.context.register(pdfDoc.context.obj({
      Type: 'Annot', Subtype: 'Widget', FT: 'Sig', Rect: [50, 50, 250, 120],
      V: sigRef, T: PDFString.of('Signature_XSS_Test'), F: 132, P: page.ref,
    }));
    page.node.addAnnot(widgetRef);
    pdfDoc.catalog.set(PDFName.of('AcroForm'), pdfDoc.context.register(pdfDoc.context.obj({
      Fields: pdfDoc.context.obj([widgetRef]), SigFlags: 3,
    })));
    const prepBytes = await pdfDoc.save({ useObjectStreams: false });
    const pdfStr = new TextDecoder('latin1').decode(prepBytes);
    const brPat = '/ByteRange [ 0 1000000000 1000000000 1000000000 ]';
    const altBrPat = '/ByteRange [0 1000000000 1000000000 1000000000]';
    let brIdx = pdfStr.lastIndexOf(brPat);
    let actPat = brPat;
    if (brIdx === -1) { brIdx = pdfStr.lastIndexOf(altBrPat); actPat = altBrPat; }
    const cStart = pdfStr.indexOf(`<${'0'.repeat(SIG_CAP)}>`, brIdx);
    const cEnd = cStart + SIG_CAP + 2;
    const len2 = prepBytes.length - cEnd;
    prepBytes.set(new TextEncoder().encode(`/ByteRange [0 ${cStart} ${cEnd} ${len2}]`.padEnd(actPat.length, ' ')), brIdx);

    const p7 = forgeXss.pkcs7.createSignedData();
    p7.content = forgeXss.util.createBuffer();
    p7.content.putBytes(forgeXss.util.createBuffer(prepBytes.subarray(0, cStart)).getBytes());
    p7.content.putBytes(forgeXss.util.createBuffer(prepBytes.subarray(cEnd)).getBytes());
    p7.addCertificate(cert);
    const cMd = forgeXss.md.sha256.create();
    cMd.update(forgeXss.asn1.toDer(forgeXss.pki.certificateToAsn1(cert)).getBytes(), 'raw');
    const scv2 = forgeXss.asn1.create(forgeXss.asn1.Class.UNIVERSAL, forgeXss.asn1.Type.SEQUENCE, true, [
      forgeXss.asn1.create(forgeXss.asn1.Class.UNIVERSAL, forgeXss.asn1.Type.OID, false, forgeXss.asn1.oidToDer('1.2.840.113549.1.9.16.2.47').getBytes()),
      forgeXss.asn1.create(forgeXss.asn1.Class.UNIVERSAL, forgeXss.asn1.Type.SET, true, [
        forgeXss.asn1.create(forgeXss.asn1.Class.UNIVERSAL, forgeXss.asn1.Type.SEQUENCE, true, [
          forgeXss.asn1.create(forgeXss.asn1.Class.UNIVERSAL, forgeXss.asn1.Type.SEQUENCE, true, [
            forgeXss.asn1.create(forgeXss.asn1.Class.UNIVERSAL, forgeXss.asn1.Type.SEQUENCE, true, [
              forgeXss.asn1.create(forgeXss.asn1.Class.UNIVERSAL, forgeXss.asn1.Type.OCTETSTRING, false, cMd.digest().getBytes()),
            ]),
          ]),
        ]),
      ]),
    ]);
    p7.addSigner({
      key: privKey,
      certificate: cert,
      digestAlgorithm: forgeXss.pki.oids.sha256,
      authenticatedAttributes: [{ type: forgeXss.pki.oids.contentType, value: forgeXss.pki.oids.data }, { type: forgeXss.pki.oids.messageDigest }],
    });
    p7.sign({ detached: true });
    const signer = p7.signers[0];
    signer.authenticatedAttributesAsn1.value.push(scv2);
    signer.authenticatedAttributesAsn1.value.sort((a, b) => {
      const da = forgeXss.asn1.toDer(a).getBytes();
      const db = forgeXss.asn1.toDer(b).getBytes();
      return da < db ? -1 : da > db ? 1 : 0;
    });
    const attrsDer = forgeXss.asn1.toDer(forgeXss.asn1.create(forgeXss.asn1.Class.UNIVERSAL, forgeXss.asn1.Type.SET, true, signer.authenticatedAttributesAsn1.value)).getBytes();
    const sMd = forgeXss.md.sha256.create();
    sMd.update(attrsDer, 'raw');
    signer.signature = privKey.sign(sMd);
    p7.signerInfos = [
      forgeXss.asn1.create(forgeXss.asn1.Class.UNIVERSAL, forgeXss.asn1.Type.SEQUENCE, true, [
        forgeXss.asn1.create(forgeXss.asn1.Class.UNIVERSAL, forgeXss.asn1.Type.INTEGER, false, forgeXss.asn1.integerToDer(signer.version).getBytes()),
        forgeXss.asn1.create(forgeXss.asn1.Class.UNIVERSAL, forgeXss.asn1.Type.SEQUENCE, true, [
          forgeXss.pki.distinguishedNameToAsn1({ attributes: signer.issuer }),
          forgeXss.asn1.create(forgeXss.asn1.Class.UNIVERSAL, forgeXss.asn1.Type.INTEGER, false, forgeXss.util.hexToBytes(signer.serialNumber)),
        ]),
        forgeXss.asn1.create(forgeXss.asn1.Class.UNIVERSAL, forgeXss.asn1.Type.SEQUENCE, true, [
          forgeXss.asn1.create(forgeXss.asn1.Class.UNIVERSAL, forgeXss.asn1.Type.OID, false, forgeXss.asn1.oidToDer(signer.digestAlgorithm).getBytes()),
          forgeXss.asn1.create(forgeXss.asn1.Class.UNIVERSAL, forgeXss.asn1.Type.NULL, false, ''),
        ]),
        signer.authenticatedAttributesAsn1,
        forgeXss.asn1.create(forgeXss.asn1.Class.UNIVERSAL, forgeXss.asn1.Type.SEQUENCE, true, [
          forgeXss.asn1.create(forgeXss.asn1.Class.UNIVERSAL, forgeXss.asn1.Type.OID, false, forgeXss.asn1.oidToDer(signer.signatureAlgorithm).getBytes()),
          forgeXss.asn1.create(forgeXss.asn1.Class.UNIVERSAL, forgeXss.asn1.Type.NULL, false, ''),
        ]),
        forgeXss.asn1.create(forgeXss.asn1.Class.UNIVERSAL, forgeXss.asn1.Type.OCTETSTRING, false, signer.signature),
      ]),
    ];
    const cmsHex = forgeXss.asn1.toDer(p7.toAsn1()).toHex().toUpperCase();
    prepBytes.set(new TextEncoder().encode(cmsHex.padEnd(SIG_CAP, '0')), cStart + 1);

    fsXss.mkdirSync('/tmp/pades_e2e_test', { recursive: true });
    const xssPdfPath = '/tmp/pades_e2e_test/xss_cert_payload.pdf';
    fsXss.writeFileSync(xssPdfPath, prepBytes);

    const astroSrc = fsXss.readFileSync(pathXss.join(__dirname, '../src/components/ValidatorStudio.astro'), 'utf8');
    const withoutFm = astroSrc.replace(/^---[\s\S]*?---\s*/, '');
    const scriptMatch = withoutFm.match(/<script>([\s\S]*?)<\/script>/);
    assertXss.ok(scriptMatch, 'ValidatorStudio.astro must contain <script>');
    const htmlOnly = withoutFm.replace(/<script>[\s\S]*?<\/script>/, '');
    const jsCode = esbuildXss.transformSync(scriptMatch[1], { loader: 'ts', format: 'iife' }).code;

    const xssDom = new JSDOMXss(`<!DOCTYPE html><html><body>${htmlOnly}</body></html>`, {
      runScripts: 'dangerously',
      url: 'https://firmarpdfcertificado.com/validar-firma-digital-pdf/',
    });
    Object.defineProperty(xssDom.window, 'crypto', { value: cryptoXss.webcrypto, configurable: true });
    xssDom.window.TextEncoder = TextEncoder;
    xssDom.window.TextDecoder = TextDecoder;
    xssDom.window.alert = () => {};
    xssDom.window.eval(jsCode);

    const fileInput = xssDom.window.document.getElementById('pdf-audit-input');
    const mockFile = {
      name: 'contrato_<img src=x onerror="window.__validatorXss=9">.pdf',
      size: prepBytes.length,
      type: 'application/pdf',
      arrayBuffer: async () => prepBytes.buffer.slice(prepBytes.byteOffset, prepBytes.byteOffset + prepBytes.byteLength),
    };
    Object.defineProperty(fileInput, 'files', { value: [mockFile], configurable: true });
    fileInput.dispatchEvent(new xssDom.window.Event('change'));

    const deadline = Date.now() + 5000;
    const resultsPanel = xssDom.window.document.getElementById('audit-results-panel');
    const sigList = xssDom.window.document.getElementById('signatures-list');
    while (Date.now() < deadline) {
      if (!resultsPanel.classList.contains('hidden') && sigList.children.length > 0 && sigList.textContent.includes('Integridad')) {
        break;
      }
      await new Promise((r) => setTimeout(r, 25));
    }

    assertXss.strictEqual(xssDom.window.__validatorXss, undefined, 'XSS payload must NEVER execute in JSDOM window');
    assertXss.strictEqual(sigList.querySelectorAll('img, svg, script, iframe, object, embed').length, 0, 'signatures-list must contain zero injected HTML/SVG/script/iframe nodes');
    assertXss.strictEqual(xssDom.window.document.getElementById('audit-filename').querySelectorAll('img, svg, script, iframe').length, 0, 'audit-filename must contain zero injected HTML nodes');
    assertXss.ok(sigList.textContent.includes(xssCn), 'rendered textContent must preserve escaped CN payload as harmless literal text');
    assertXss.ok(sigList.textContent.includes(xssO) || sigList.textContent.includes(xssSerial), 'rendered textContent must preserve escaped Org/Serial payload as harmless literal text');
    assertXss.ok(sigList.textContent.includes('Integridad Matemática Comprobada'), 'synthetic adversarial-cert PDF must verify mathematically cleanly');
    assertXss.ok(xssDom.window.document.getElementById('audit-status-banner').className.includes('bg-slate-100'), 'synthetic adversarial-cert PDF must render neutral verified slate banner');

    console.log('  ✅ Adversarial XSS cert fixture written to /tmp/pades_e2e_test/xss_cert_payload.pdf');
    console.log('  ✅ window.__validatorXss stayed undefined (zero script execution)');
    console.log('  ✅ #signatures-list & #audit-filename contain zero img/svg/script/iframe elements');
    console.log('  ✅ Escaped literal <img...>/<svg...> text preserved safely via textContent');
    console.log('  ✅ Adversarial-cert PDF still verified mathematically with neutral slate banner');

    // Audit Oversized (> 100 MB) rejection banner + SignerIdentifier (sid) mismatch UI warning in ValidatorStudio DOM
    Object.defineProperty(fileInput, 'files', {
      value: [{
        name: 'oversized_120mb.pdf',
        size: 120 * 1024 * 1024,
        type: 'application/pdf',
        arrayBuffer: async () => { throw new Error('Should not allocate buffer over 100 MB'); },
      }],
      configurable: true,
    });
    fileInput.dispatchEvent(new xssDom.window.Event('change'));
    await new Promise((r) => setTimeout(r, 30));
    assert(
      xssDom.window.document.getElementById('audit-status-title').textContent.includes('demasiado grande') &&
        xssDom.window.document.getElementById('audit-status-banner').className.includes('bg-red-50'),
      'ValidatorStudio DOM: Rejects >100 MB PDF with red size-limit banner without calling arrayBuffer()'
    );

    Object.defineProperty(fileInput, 'files', {
      value: [{
        name: 'empty_0b.pdf',
        size: 0,
        type: 'application/pdf',
        arrayBuffer: async () => { throw new Error('Should not allocate buffer for 0-byte PDF'); },
      }],
      configurable: true,
    });
    fileInput.dispatchEvent(new xssDom.window.Event('change'));
    await new Promise((r) => setTimeout(r, 30));
    assert(
      xssDom.window.document.getElementById('audit-status-title').textContent.includes('Archivo PDF vacío (0 bytes)') &&
        xssDom.window.document.getElementById('audit-status-banner').className.includes('bg-red-50'),
      'ValidatorStudio DOM: Rejects 0-byte PDF with red empty-file banner without calling arrayBuffer()'
    );

    const sidMutBytes = new Uint8Array(prepBytes);
    const sidCmsAsn1 = forgeXss.asn1.fromDer(forgeXss.util.createBuffer(Buffer.from(cmsHex, 'hex')));
    const sidSdSeq = sidCmsAsn1.value[1].value[0];
    const sidSiNode = sidSdSeq.value[sidSdSeq.value.length - 1].value[0];
    sidSiNode.value[1].value[1] = forgeXss.asn1.create(forgeXss.asn1.Class.UNIVERSAL, forgeXss.asn1.Type.INTEGER, false, '\x7f');
    const sidMutHex = forgeXss.util.bytesToHex(forgeXss.asn1.toDer(sidCmsAsn1).getBytes()).toUpperCase().padEnd(SIG_CAP, '0');
    sidMutBytes.set(new TextEncoder().encode(sidMutHex), cStart + 1);
    sigList.textContent = '';
    Object.defineProperty(fileInput, 'files', {
      value: [{
        name: 'sid_mismatch.pdf',
        size: sidMutBytes.length,
        type: 'application/pdf',
        arrayBuffer: async () => sidMutBytes.buffer.slice(sidMutBytes.byteOffset, sidMutBytes.byteOffset + sidMutBytes.byteLength),
      }],
      configurable: true,
    });
    fileInput.dispatchEvent(new xssDom.window.Event('change'));
    const dlSid = Date.now() + 5000;
    while (Date.now() < dlSid && !sigList.textContent.includes('SignerIdentifier')) {
      await new Promise((r) => setTimeout(r, 25));
    }
    assert(
      xssDom.window.document.getElementById('audit-status-banner').className.includes('bg-amber-50') &&
        xssDom.window.document.getElementById('audit-status-title').textContent.includes('SignerIdentifier') &&
        sigList.textContent.includes('SignerIdentifier (sid) No Coincidente'),
      'ValidatorStudio DOM: sidMatched === false escalates to amber banner & card badge'
    );
  })();

  // -----------------------------------------------------------------
  // [PAGE DOM INTEGRATION] quitar-firma-digital-pdf.astro
  // -----------------------------------------------------------------
  console.log('\n---------------------------------------------------------------');
  console.log('[PAGE DOM TEST] quitar-firma-digital-pdf.astro (Forms, Orphan Sig, Locks, Encrypted)');
  console.log('---------------------------------------------------------------');
  await (async () => {
    const { PDFDocument, PDFName, PDFString, PDFDict, PDFArray } = require('../node_modules/pdf-lib');
    const rmPath = path.join(__dirname, '../src/pages/quitar-firma-digital-pdf.astro');
    const rmSrc = fs.readFileSync(rmPath, 'utf8').replace(/^---[\s\S]*?---\s*/, '');
    const rmScriptMatch = rmSrc.match(/<script>([\s\S]*?)<\/script>/);
    assert(Boolean(rmScriptMatch), 'quitar-firma-digital-pdf.astro contains <script>');
    const rmHtml = rmSrc.replace(/<script>[\s\S]*?<\/script>/, '');
    const rmJs = esbuild.transformSync(rmScriptMatch[1], { loader: 'ts', format: 'cjs' }).code;

    const capturedBlobs = [];
    const rmDom = new JSDOM(`<!DOCTYPE html><html><body>${rmHtml}</body></html>`, {
      url: 'https://firmarpdfcertificado.com/quitar-firma-digital-pdf/',
    });
    class MockBlob {
      constructor(parts, opts) {
        this.parts = parts;
        this.type = opts?.type || '';
      }
    }
    rmDom.window.Blob = MockBlob;
    rmDom.window.URL.createObjectURL = (blob) => {
      capturedBlobs.push(blob);
      return `blob:mock/${capturedBlobs.length}`;
    };
    rmDom.window.URL.revokeObjectURL = () => {};

    new Function('window', 'document', 'URL', 'Blob', 'require', rmJs)(
      rmDom.window,
      rmDom.window.document,
      rmDom.window.URL,
      MockBlob,
      (id) => (id === 'pdf-lib' ? require('../node_modules/pdf-lib') : require(id))
    );

    // Prepare signed PDF with: filled text field (/V PDFString), checkbox (/V /Yes), nested /Kids sig, /Perms, /DSS
    const baseSigned = fs.readFileSync('/tmp/pades_e2e_test/signed_pbmac1.pdf');
    const doc = await PDFDocument.load(baseSigned, { ignoreEncryption: true });
    const page0 = doc.getPages()[0];
    const form = doc.getForm();
    form.createTextField('Nombre').setText('Texto Relleno España');
    form.createCheckBox('Acepto').check();

    // Add a hierarchical /Kids group containing a nested signature field + orphaned /Perms & /DSS
    const nestedSigValRef = doc.context.register(doc.context.obj({
      Type: 'Sig',
      Filter: 'Adobe.PPKLite',
      SubFilter: 'ETSI.CAdES.detached',
      ByteRange: [0, 10, 20, 30],
      Contents: require('../node_modules/pdf-lib').PDFHexString.of('AA'.repeat(32)),
    }));
    const nestedSigChildRef = doc.context.register(doc.context.obj({
      FT: 'Sig',
      T: PDFString.of('Sig_Hija'),
      V: nestedSigValRef,
    }));
    const parentGroupRef = doc.context.register(doc.context.obj({
      T: PDFString.of('GrupoFirmas'),
      Kids: [nestedSigChildRef],
    }));
    const acro = doc.catalog.lookup(PDFName.of('AcroForm'));
    acro.get(PDFName.of('Fields')).push(parentGroupRef);
    doc.catalog.set(PDFName.of('Perms'), doc.context.obj({ DocMDP: nestedSigValRef }));
    doc.catalog.set(PDFName.of('DSS'), doc.context.obj({ VRI: doc.context.obj({}) }));
    const fixtureBytes = await doc.save({ useObjectStreams: false });

    const rmInput = rmDom.window.document.getElementById('rm-pdf-input');
    const rmResultBox = rmDom.window.document.getElementById('rm-result-box');
    const rmResultDesc = rmDom.window.document.getElementById('rm-result-desc');
    const rmStatusBox = rmDom.window.document.getElementById('rm-status-box');

    Object.defineProperty(rmInput, 'files', {
      value: [{ name: 'formulario_firmado.pdf', size: fixtureBytes.length, arrayBuffer: async () => fixtureBytes.buffer.slice(fixtureBytes.byteOffset, fixtureBytes.byteOffset + fixtureBytes.byteLength) }],
      configurable: true,
    });
    rmInput.dispatchEvent(new rmDom.window.Event('change'));

    const deadlineRm = Date.now() + 5000;
    while (Date.now() < deadlineRm && rmResultBox.classList.contains('hidden') && !rmStatusBox.className.includes('bg-red-50')) {
      await new Promise((r) => setTimeout(r, 20));
    }

    assert(!rmResultBox.classList.contains('hidden'), 'quitar-firma: Filled form + /Perms + /DSS PDF stripped without UnexpectedObjectTypeError crash');
    assert(rmResultDesc.textContent.includes('eliminado 2 firma(s)'), `quitar-firma: Counted 2 unique signatures accurately (got "${rmResultDesc.textContent}")`);
    assert(capturedBlobs.length === 1, 'quitar-firma: Generated cleaned PDF blob');

    const cleanedBytes = new Uint8Array(capturedBlobs[0].parts[0]);
    const cleanedLatin1 = Buffer.from(cleanedBytes).toString('latin1');
    assert(!/\/Type\s*\/Sig\b/.test(cleanedLatin1) && !/\/ByteRange\s*\[/.test(cleanedLatin1), 'quitar-firma: Zero orphaned /Type /Sig or /ByteRange left in cleaned PDF');

    const cleanedDoc = await PDFDocument.load(cleanedBytes);
    assert(cleanedDoc.catalog.get(PDFName.of('Perms')) === undefined, 'quitar-firma: /Perms lock removed from catalog');
    assert(cleanedDoc.catalog.get(PDFName.of('DSS')) === undefined, 'quitar-firma: /DSS store removed from catalog');
    assert(cleanedDoc.getForm().getTextField('Nombre').getText() === 'Texto Relleno España', 'quitar-firma: Filled form field Nombre preserved intact');

    // Verify encrypted PDF fails cleanly instead of writing broken PDF
    const encPayload = Buffer.from(
      Buffer.from(fixtureBytes).toString('latin1').replace('trailer\n<<', 'trailer\n<<\n/Encrypt << /Filter /Standard /V 2 /R 3 /Length 128 /P -4 /O <' + '00'.repeat(32) + '> /U <' + '00'.repeat(32) + '> >>'),
      'latin1'
    );
    Object.defineProperty(rmInput, 'files', {
      value: [{ name: 'cifrado.pdf', size: encPayload.length, arrayBuffer: async () => encPayload.buffer.slice(encPayload.byteOffset, encPayload.byteOffset + encPayload.byteLength) }],
      configurable: true,
    });
    rmStatusBox.className = 'hidden';
    rmStatusBox.textContent = '';
    rmResultBox.classList.add('hidden');
    rmInput.dispatchEvent(new rmDom.window.Event('change'));
    const deadlineEnc = Date.now() + 3000;
    while (
      Date.now() < deadlineEnc &&
      !rmStatusBox.className.includes('bg-red-50') &&
      rmResultBox.classList.contains('hidden')
    ) {
      await new Promise((r) => setTimeout(r, 20));
    }
    assert(rmStatusBox.className.includes('bg-red-50') && /cifrado|contraseña/i.test(rmStatusBox.textContent), 'quitar-firma: Encrypted PDF rejected cleanly with Spanish unlock error');
    assert(capturedBlobs.length === 1, 'quitar-firma: Encrypted PDF did NOT generate corrupted output blob');

    // 0-byte empty PDF rejection
    Object.defineProperty(rmInput, 'files', {
      value: [{
        name: 'empty.pdf',
        size: 0,
        arrayBuffer: async () => { throw new Error('Should not call arrayBuffer on 0-byte PDF'); },
      }],
      configurable: true,
    });
    rmStatusBox.className = 'hidden';
    rmStatusBox.textContent = '';
    rmInput.dispatchEvent(new rmDom.window.Event('change'));
    await new Promise((r) => setTimeout(r, 20));
    assert(
      rmStatusBox.className.includes('bg-red-50') && rmStatusBox.textContent.includes('vacío (0 bytes)'),
      'quitar-firma: Rejects 0-byte PDF cleanly without calling arrayBuffer()'
    );

    // Split signature field + widget pair (parent field in /Fields with /V, child widget in /Annots with /Parent & no /V) -> MUST count 1, NOT 2
    const splitDoc = await PDFDocument.create();
    const sPage = splitDoc.addPage([595, 842]);
    const splitSigRef = splitDoc.context.register(splitDoc.context.obj({
      Type: 'Sig',
      Filter: 'Adobe.PPKLite',
      SubFilter: 'ETSI.CAdES.detached',
      ByteRange: [0, 10, 20, 30],
      Contents: require('../node_modules/pdf-lib').PDFHexString.of('BB'.repeat(32)),
    }));
    const splitKidsArr = splitDoc.context.obj([]);
    const splitFieldRef = splitDoc.context.register(splitDoc.context.obj({
      FT: 'Sig',
      T: PDFString.of('SplitSig_Signed_Token'),
      V: splitSigRef,
      Kids: splitKidsArr,
    }));
    const splitWidgetRef = splitDoc.context.register(splitDoc.context.obj({
      Type: 'Annot',
      Subtype: 'Widget',
      Parent: splitFieldRef,
      Rect: [10, 10, 120, 50],
      P: sPage.ref,
    }));
    splitKidsArr.push(splitWidgetRef);
    sPage.node.set(PDFName.of('Annots'), splitDoc.context.obj([splitWidgetRef]));
    splitDoc.catalog.set(PDFName.of('AcroForm'), splitDoc.context.register(splitDoc.context.obj({ Fields: [splitFieldRef], SigFlags: 3 })));
    const splitBytes = await splitDoc.save({ useObjectStreams: false });

    const runStripAndRead = async (bytes, fname) => {
      const prevCount = capturedBlobs.length;
      Object.defineProperty(rmInput, 'files', {
        value: [{ name: fname, size: bytes.length, arrayBuffer: async () => bytes.buffer.slice(bytes.byteOffset, bytes.byteOffset + bytes.byteLength) }],
        configurable: true,
      });
      rmStatusBox.className = 'hidden';
      rmResultBox.classList.add('hidden');
      rmInput.dispatchEvent(new rmDom.window.Event('change'));
      const dlS = Date.now() + 3000;
      while (Date.now() < dlS && rmResultBox.classList.contains('hidden') && !rmStatusBox.className.includes('bg-red-50')) {
        await new Promise((r) => setTimeout(r, 20));
      }
      assert(!rmResultBox.classList.contains('hidden') && capturedBlobs.length === prevCount + 1, `quitar-firma: Processed ${fname} cleanly`);
      return {
        desc: rmResultDesc.textContent,
        outBytes: new Uint8Array(capturedBlobs[capturedBlobs.length - 1].parts[0]),
      };
    };

    const splitRes = await runStripAndRead(splitBytes, 'split_signed.pdf');
    assert(splitRes.desc.includes('eliminado 1 firma(s)'), `quitar-firma: Split signed field+widget counted as exactly 1 signature (got "${splitRes.desc}")`);
    const cleanedSplit = await PDFDocument.load(splitRes.outBytes);
    for (const [, obj] of cleanedSplit.context.enumerateIndirectObjects()) {
      if (obj instanceof PDFDict) {
        assert(obj.get(PDFName.of('Type'))?.toString() !== '/Sig', 'quitar-firma: Split /Type /Sig indirect object deleted');
        assert(obj.get(PDFName.of('FT'))?.toString() !== '/Sig', 'quitar-firma: Split /FT /Sig field object deleted');
        assert(obj.get(PDFName.of('Subtype'))?.toString() !== '/Widget', 'quitar-firma: Split /Widget object deleted');
      }
    }

    // Unsigned split signature field+widget pair -> MUST ALSO count 1 and delete both
    const uSplitDoc = await PDFDocument.create();
    const uPage = uSplitDoc.addPage([595, 842]);
    const uKidsArr = uSplitDoc.context.obj([]);
    const uFieldRef = uSplitDoc.context.register(uSplitDoc.context.obj({
      FT: 'Sig',
      T: PDFString.of('Unsigned_Split_Token'),
      Kids: uKidsArr,
    }));
    const uWidgetRef = uSplitDoc.context.register(uSplitDoc.context.obj({
      Type: 'Annot',
      Subtype: 'Widget',
      Parent: uFieldRef,
      Rect: [10, 10, 120, 50],
      P: uPage.ref,
    }));
    uKidsArr.push(uWidgetRef);
    uPage.node.set(PDFName.of('Annots'), uSplitDoc.context.obj([uWidgetRef]));
    uSplitDoc.catalog.set(PDFName.of('AcroForm'), uSplitDoc.context.register(uSplitDoc.context.obj({ Fields: [uFieldRef] })));
    const uSplitBytes = await uSplitDoc.save({ useObjectStreams: false });

    const uSplitRes = await runStripAndRead(uSplitBytes, 'split_unsigned.pdf');
    assert(uSplitRes.desc.includes('eliminado 1 firma(s)'), `quitar-firma: Unsigned split field+widget counted as 1 signature (got "${uSplitRes.desc}")`);
    const cleanedUSplit = await PDFDocument.load(uSplitRes.outBytes);
    for (const [, obj] of cleanedUSplit.context.enumerateIndirectObjects()) {
      if (obj instanceof PDFDict) {
        assert(obj.get(PDFName.of('FT'))?.toString() !== '/Sig', 'quitar-firma: Unsigned split /FT /Sig field deleted');
        assert(obj.get(PDFName.of('Subtype'))?.toString() !== '/Widget', 'quitar-firma: Unsigned split /Widget deleted');
      }
    }

    // Stamped signature with /AP /N stream + /DSS /Certs stream MUST purge PII streams while keeping live Page streams
    const piiDoc = await PDFDocument.create();
    const piiPage = piiDoc.addPage([595, 842]);
    piiPage.drawText('CONTENIDO LIVE DOCUMENTO');
    const apStreamRef = piiDoc.context.register(
      piiDoc.context.flateStream('BT /F1 10 Tf (MARIA_STAMP_PII_77665544X) Tj ET', {
        Type: 'XObject',
        Subtype: 'Form',
        BBox: [0, 0, 200, 60],
      })
    );
    const dssCertRef = piiDoc.context.register(
      piiDoc.context.stream('DSS_CERT_PII_BINARY_PAYLOAD_XYZ')
    );
    const piiSigValRef = piiDoc.context.register(
      piiDoc.context.obj({
        Type: 'Sig',
        Filter: 'Adobe.PPKLite',
        SubFilter: 'ETSI.CAdES.detached',
        ByteRange: [0, 10, 20, 30],
        Contents: require('../node_modules/pdf-lib').PDFHexString.of('BB'.repeat(16)),
      })
    );
    const piiWidgetRef = piiDoc.context.register(
      piiDoc.context.obj({
        Type: 'Annot',
        Subtype: 'Widget',
        FT: 'Sig',
        T: PDFString.of('Sig_With_AP'),
        V: piiSigValRef,
        AP: { N: apStreamRef },
        Rect: [10, 10, 210, 70],
        P: piiPage.ref,
      })
    );
    piiPage.node.set(PDFName.of('Annots'), piiDoc.context.obj([piiWidgetRef]));
    piiDoc.catalog.set(
      PDFName.of('AcroForm'),
      piiDoc.context.register(piiDoc.context.obj({ Fields: [piiWidgetRef], SigFlags: 3 }))
    );
    piiDoc.catalog.set(
      PDFName.of('DSS'),
      piiDoc.context.register(piiDoc.context.obj({ Certs: [dssCertRef] }))
    );
    const piiPdfBytes = await piiDoc.save({ useObjectStreams: false });
    const piiRes = await runStripAndRead(piiPdfBytes, 'stamped_with_dss.pdf');
    const piiCleanedDoc = await PDFDocument.load(piiRes.outBytes);
    const uncompressedCheckBytes = await piiCleanedDoc.save({ useObjectStreams: false });
    // Inspect all raw indirect streams in cleaned PDF to verify zero lingering PII streams
    let residualApStreamFound = false;
    let residualDssStreamFound = false;
    const pakoPii = require('../node_modules/pako');
    for (const [, obj] of piiCleanedDoc.context.enumerateIndirectObjects()) {
      const rawContents = obj?.contents;
      if (!rawContents) continue;
      let decodedStr = Buffer.from(rawContents).toString('latin1');
      try {
        decodedStr = Buffer.from(pakoPii.inflate(rawContents)).toString('latin1');
      } catch {
        // Uncompressed stream
      }
      if (decodedStr.includes('MARIA_STAMP_PII_77665544X')) residualApStreamFound = true;
      if (decodedStr.includes('DSS_CERT_PII_BINARY_PAYLOAD_XYZ')) residualDssStreamFound = true;
    }
    assert(
      !residualApStreamFound &&
        !residualDssStreamFound &&
        uncompressedCheckBytes.length > 0 &&
        piiRes.desc.includes('eliminado 1 firma(s)'),
      'quitar-firma: Purged orphan /AP /N stamp PII and /DSS /Certs streams while preserving live document'
    );

    const mdpCatDoc = await PDFDocument.create();
    const mdpPage = mdpCatDoc.addPage([595, 842]);
    mdpPage.drawText('DOCUMENTO CERTIFICADO DOCMDP');
    const rootCatalogRef = mdpCatDoc.context.trailerInfo.Root;
    const mdpSigRef = mdpCatDoc.context.register(
      mdpCatDoc.context.obj({
        Type: 'Sig',
        Filter: 'Adobe.PPKLite',
        SubFilter: 'ETSI.CAdES.detached',
        ByteRange: [0, 10, 20, 30],
        Contents: require('../node_modules/pdf-lib').PDFHexString.of('CC'.repeat(16)),
        Reference: [
          {
            Type: 'SigRef',
            TransformMethod: 'DocMDP',
            Data: rootCatalogRef,
            TransformParams: { Type: 'TransformParams', P: 1, V: '1.2' },
          },
        ],
      })
    );
    const mdpWidgetRef = mdpCatDoc.context.register(
      mdpCatDoc.context.obj({
        Type: 'Annot',
        Subtype: 'Widget',
        FT: 'Sig',
        T: PDFString.of('Certifying_DocMDP'),
        V: mdpSigRef,
        Rect: [10, 10, 200, 60],
        P: mdpPage.ref,
      })
    );
    mdpPage.node.set(PDFName.of('Annots'), mdpCatDoc.context.obj([mdpWidgetRef]));
    mdpCatDoc.catalog.set(
      PDFName.of('AcroForm'),
      mdpCatDoc.context.register(mdpCatDoc.context.obj({ Fields: [mdpWidgetRef], SigFlags: 3 }))
    );
    mdpCatDoc.catalog.set(PDFName.of('Perms'), mdpCatDoc.context.obj({ DocMDP: mdpSigRef }));
    const mdpCatBytes = await mdpCatDoc.save({ useObjectStreams: false });
    const mdpCatRes = await runStripAndRead(mdpCatBytes, 'docmdp_data_root.pdf');
    const mdpCleaned = await PDFDocument.load(mdpCatRes.outBytes);
    assert(
      mdpCleaned.getPageCount() === 1 &&
        mdpCleaned.catalog.get(PDFName.of('Perms')) === undefined &&
        mdpCatRes.desc.includes('eliminado 1 firma(s)'),
      'quitar-firma: /Perms /DocMDP /Reference /Data <Root> purged without deleting PDF Catalog'
    );
  })();

  // -----------------------------------------------------------------
  // [PAGE DOM INTEGRATION] comprobar-validez-certificado-digital.astro
  // -----------------------------------------------------------------
  console.log('\n---------------------------------------------------------------');
  console.log('[PAGE DOM TEST] comprobar-validez-certificado-digital.astro (Expiry <24h, Future, UTF-8, Public-only)');
  console.log('---------------------------------------------------------------');
  await (async () => {
    const forgeCheck = require('../node_modules/node-forge');
    const { execSync } = require('child_process');
    const ckPath = path.join(__dirname, '../src/pages/comprobar-validez-certificado-digital.astro');
    const ckSrc = fs.readFileSync(ckPath, 'utf8').replace(/^---[\s\S]*?---\s*/, '');
    const ckScriptMatch = ckSrc.match(/<script>([\s\S]*?)<\/script>/);
    assert(Boolean(ckScriptMatch), 'comprobar-validez: page contains <script>');
    const ckHtml = ckSrc.replace(/<script>[\s\S]*?<\/script>/, '');
    const ckCodeWithMock = ckScriptMatch[1].replace(
      /import\s+CertCheckerWorker\s+from\s+['"][^'"]+['"];/,
      'const CertCheckerWorker = (globalThis as any).__MockCertCheckerWorker;'
    );
    const ckBundledJs = esbuild.buildSync({
      stdin: { contents: ckCodeWithMock, resolveDir: path.dirname(ckPath), loader: 'ts' },
      bundle: true,
      write: false,
      format: 'cjs',
      platform: 'node',
    }).outputFiles[0].text;
    const ckWorkerPath = path.join(__dirname, '../src/workers/cert-checker.worker.ts');
    const ckWorkerJs = esbuild.buildSync({
      entryPoints: [ckWorkerPath],
      bundle: true,
      write: false,
      format: 'cjs',
      platform: 'node',
    }).outputFiles[0].text;

    const runCheckerWithP12 = async (p12Bytes, passStr = 'test1234', fileName = 'cert.p12') => {
      const ckDom = new JSDOM(`<!DOCTYPE html><html><body>${ckHtml}</body></html>`, {
        url: 'https://firmarpdfcertificado.com/comprobar-validez-certificado-digital/',
      });
      Object.defineProperty(ckDom.window, 'crypto', { value: webcrypto, configurable: true });
      class MockCertCheckerWorker {
        constructor() {
          this.onmessage = null;
          this.onerror = null;
        }
        postMessage(payload) {
          setTimeout(() => {
            const mockSelf = {
              onmessage: null,
              postMessage: (msg) => this.onmessage?.({ data: msg }),
            };
            try {
              const fnW = new Function('self', 'require', 'globalThis', 'crypto', ckWorkerJs);
              fnW(mockSelf, require, globalThis, webcrypto);
              Promise.resolve(mockSelf.onmessage({ data: payload })).catch((err) =>
                this.onerror?.(err)
              );
            } catch (err) {
              this.onerror?.(err);
            }
          }, 5);
        }
        terminate() {}
      }
      ckDom.window.__MockCertCheckerWorker = MockCertCheckerWorker;
      ckDom.window.Worker = MockCertCheckerWorker;
      new Function('window', 'document', 'crypto', 'Worker', 'globalThis', 'TextEncoder', 'TextDecoder', 'require', ckBundledJs)(
        ckDom.window,
        ckDom.window.document,
        webcrypto,
        MockCertCheckerWorker,
        ckDom.window,
        TextEncoder,
        TextDecoder,
        require
      );
      const inputEl = ckDom.window.document.getElementById('cert-check-input');
      const passEl = ckDom.window.document.getElementById('cert-check-pass');
      const btnEl = ckDom.window.document.getElementById('cert-check-btn');
      const resBox = ckDom.window.document.getElementById('cert-check-result');
      const statBox = ckDom.window.document.getElementById('cert-check-status');

      Object.defineProperty(inputEl, 'files', {
        value: [{ name: fileName, size: p12Bytes.length, arrayBuffer: async () => p12Bytes.buffer.slice(p12Bytes.byteOffset, p12Bytes.byteOffset + p12Bytes.byteLength) }],
        configurable: true,
      });
      inputEl.dispatchEvent(new ckDom.window.Event('change'));
      passEl.value = passStr;
      btnEl.click();
      const disabledWhileRunning = btnEl.disabled === true;

      const dl = Date.now() + 5000;
      while (Date.now() < dl && resBox.classList.contains('hidden') && !statBox.className.includes('bg-red-50')) {
        await new Promise((r) => setTimeout(r, 20));
      }
      ckDom.window.dispatchEvent(new ckDom.window.Event('pagehide'));
      return {
        disabledWhileRunning,
        disabledAfterDone: btnEl.disabled,
        resultHidden: resBox.classList.contains('hidden'),
        statusText: statBox.textContent,
        bannerClass: ckDom.window.document.getElementById('cert-banner').className,
        bannerTitle: ckDom.window.document.getElementById('cert-banner-title').textContent,
        bannerDesc: ckDom.window.document.getElementById('cert-banner-desc').textContent,
        bannerBadge: ckDom.window.document.getElementById('cert-banner-badge').textContent,
        cn: ckDom.window.document.getElementById('res-cn').textContent,
        nif: ckDom.window.document.getElementById('res-nif').textContent,
        issuer: ckDom.window.document.getElementById('res-issuer').textContent,
        cipherText: ckDom.window.document.getElementById('res-cipher').textContent,
        keyText: ckDom.window.document.getElementById('res-key').textContent,
        keyClass: ckDom.window.document.getElementById('res-key').className,
        macText: ckDom.window.document.getElementById('res-mac').textContent,
      };
    };

    const ckKeys = forgeCheck.pki.rsa.generateKeyPair(1024);
    const makeP12 = (notBefore, notAfter) => {
      const c = forgeCheck.pki.createCertificate();
      c.publicKey = ckKeys.publicKey;
      c.serialNumber = '01';
      c.validity.notBefore = notBefore;
      c.validity.notAfter = notAfter;
      c.setSubject([{ name: 'commonName', value: 'Test Cert Expiry' }]);
      c.setIssuer([{ name: 'commonName', value: 'Test Cert Expiry' }]);
      c.sign(ckKeys.privateKey, forgeCheck.md.sha256.create());
      const p12Asn1 = forgeCheck.pkcs12.toPkcs12Asn1(ckKeys.privateKey, [c], 'test1234', { algorithm: '3des' });
      return Buffer.from(forgeCheck.asn1.toDer(p12Asn1).getBytes(), 'binary');
    };

    // C1: Expired 5 hours ago must show RED CADUCADO (never "Próximo a Caducar" / -0 días)
    const exp5h = await runCheckerWithP12(makeP12(new Date(Date.now() - 86400000), new Date(Date.now() - 5 * 3600000)));
    assert(
      !exp5h.resultHidden &&
        exp5h.bannerClass.includes('bg-red-50') &&
        exp5h.bannerBadge === 'CADUCADO' &&
        exp5h.bannerTitle.includes('hace 5 horas') &&
        exp5h.cipherText.includes('Legado'),
      `comprobar-validez: Cert expired 5h ago shows RED CADUCADO & Legacy cipher ("${exp5h.bannerTitle}" / "${exp5h.cipherText}")`
    );

    // C2: Future notBefore must show AÚN NO VIGENTE (never ACTIVO · VÁLIDO)
    const futureCert = await runCheckerWithP12(makeP12(new Date(Date.now() + 10 * 86400000), new Date(Date.now() + 375 * 86400000)));
    assert(
      !futureCert.resultHidden &&
        futureCert.bannerClass.includes('bg-amber-50') &&
        futureCert.bannerBadge === 'AÚN NO VIGENTE',
      `comprobar-validez: Future notBefore shows AÚN NO VIGENTE ("${futureCert.bannerBadge}")`
    );

    // C3: Accented Spanish UTF-8 cert + CIF + SHA-512 MAC + PBES2 #res-cipher
    const tmpCk = '/tmp/ck_dom_test';
    fs.mkdirSync(tmpCk, { recursive: true });
    execSync(
      `openssl req -x509 -utf8 -newkey rsa:2048 -keyout "${tmpCk}/k.pem" -out "${tmpCk}/c.pem" -days 180 -nodes ` +
        `-subj "/C=ES/O=FÁBRICA NACIONAL DE MONEDA Y TIMBRE/CN=MARÍA GARCÍA NÚÑEZ/2.5.4.97=VATES-B12345674"`,
      { stdio: 'pipe' }
    );
    execSync(
      `openssl pkcs12 -export -macalg SHA512 -in "${tmpCk}/c.pem" -inkey "${tmpCk}/k.pem" -out "${tmpCk}/utf8.p12" -passout pass:test1234`,
      { stdio: 'pipe' }
    );
    const ckUtf8 = await runCheckerWithP12(fs.readFileSync(`${tmpCk}/utf8.p12`));
    assert(
      ckUtf8.cn === 'MARÍA GARCÍA NÚÑEZ' &&
        ckUtf8.issuer === 'MARÍA GARCÍA NÚÑEZ' &&
        ckUtf8.nif === 'B12345674' &&
        ckUtf8.cipherText.includes('PBES2 AES-256-CBC') &&
        ckUtf8.macText.includes('HMAC-SHA512 PKCS#12'),
      `comprobar-validez: Decoded UTF-8 CN/Issuer, CIF (${ckUtf8.nif}), #res-cipher (${ckUtf8.cipherText}), and SHA-512 MAC (${ckUtf8.macText})`
    );

    // C4: Public-only -nokeys -nomac .p12 succeeds cleanly & does NOT render "Sin MAC · Sin MAC"
    execSync(
      `openssl pkcs12 -export -nokeys -nomac -in "${tmpCk}/c.pem" -out "${tmpCk}/pub.p12" -passout pass:test1234`,
      { stdio: 'pipe' }
    );
    const ckPub = await runCheckerWithP12(fs.readFileSync(`${tmpCk}/pub.p12`));
    assert(
      !ckPub.resultHidden &&
        ckPub.disabledWhileRunning === true &&
        ckPub.disabledAfterDone === false &&
        ckPub.keyText.includes('No incluye clave privada') &&
        ckPub.keyClass.includes('text-rose-700') &&
        !ckPub.keyClass.includes('text-emerald-700') &&
        !ckPub.macText.includes('Sin MAC · Sin MAC') &&
        ckPub.macText.startsWith('Sin MAC'),
      `comprobar-validez: Public-only nomac .p12 works cleanly & toggles rose styling (key="${ckPub.keyText}", mac="${ckPub.macText}")`
    );

    // C5: -certpbe NONE -keypbe AES-256-CBC .p12 succeeds in DOM & displays PBES2 AES-256-CBC in #res-cipher
    execSync(
      `openssl pkcs12 -export -certpbe NONE -keypbe AES-256-CBC -in "${tmpCk}/c.pem" -inkey "${tmpCk}/k.pem" -out "${tmpCk}/certnone_aes256.p12" -passout pass:test1234`,
      { stdio: 'pipe' }
    );
    const ckCertNone = await runCheckerWithP12(fs.readFileSync(`${tmpCk}/certnone_aes256.p12`));
    assert(
      !ckCertNone.resultHidden &&
        ckCertNone.cn === 'MARÍA GARCÍA NÚÑEZ' &&
        ckCertNone.cipherText.includes('PBES2 AES-256-CBC') &&
        ckCertNone.keyText.includes('Sí (Apto para firmar PDF)') &&
        ckCertNone.keyClass.includes('text-emerald-700'),
      `comprobar-validez: -certpbe NONE + AES-256-CBC renders cleanly with #res-cipher="${ckCertNone.cipherText}"`
    );

    const ckEmptyDom = new JSDOM(`<!DOCTYPE html><html><body>${ckHtml}</body></html>`, {
      url: 'https://firmarpdfcertificado.com/comprobar-validez-certificado-digital/',
    });
    const ckPassAttr = ckEmptyDom.window.document.getElementById('cert-check-pass');
    assert(
      ckPassAttr?.getAttribute('autocomplete') === 'new-password' &&
        ckPassAttr?.getAttribute('data-lpignore') === 'true' &&
        ckPassAttr?.hasAttribute('data-1p-ignore'),
      'comprobar-validez: #cert-check-pass sets password-manager suppression attributes'
    );
    new Function('window', 'document', 'crypto', 'Worker', 'globalThis', 'TextEncoder', 'TextDecoder', 'require', ckBundledJs)(
      ckEmptyDom.window, ckEmptyDom.window.document, webcrypto, () => {}, ckEmptyDom.window, TextEncoder, TextDecoder, require
    );
    const ckEmptyInput = ckEmptyDom.window.document.getElementById('cert-check-input');
    Object.defineProperty(ckEmptyInput, 'files', {
      value: [{ name: 'empty.p12', size: 0, arrayBuffer: async () => new ArrayBuffer(0) }],
      configurable: true,
    });
    ckEmptyInput.dispatchEvent(new ckEmptyDom.window.Event('change'));
    assert(
      ckEmptyDom.window.document.getElementById('cert-check-status').textContent.includes('vacío (0 bytes)'),
      'comprobar-validez: Rejects 0-byte file in handleFile'
    );
  })();

  // -----------------------------------------------------------------
  // [COMPONENT DOM INTEGRATION] SigningStudio.astro
  // -----------------------------------------------------------------
  console.log('\n---------------------------------------------------------------');
  console.log('[COMPONENT DOM TEST] SigningStudio.astro (Dynamic Madrid Date/TZ, Preview, Worker)');
  console.log('---------------------------------------------------------------');
  await (async () => {
    const ssPath = path.join(__dirname, '../src/components/SigningStudio.astro');
    const ssSrc = fs.readFileSync(ssPath, 'utf8').replace(/^---[\s\S]*?---\s*/, '');
    const ssScriptMatch = ssSrc.match(/<script>([\s\S]*?)<\/script>/);
    assert(Boolean(ssScriptMatch), 'SigningStudio.astro contains <script>');
    const ssHtml = ssSrc.replace(/<script>[\s\S]*?<\/script>/, '');
    assert(!ssHtml.includes('{new Date().toLocaleDateString'), 'SigningStudio.astro HTML does NOT freeze build-time Date');

    const ssCodeWithMock = ssScriptMatch[1].replace(
      /import\s+SignerWorker\s+from\s+['"][^'"]+['"];/,
      'const SignerWorker = (globalThis as any).__MockSignerWorker;'
    );
    const ssJs = esbuild.transformSync(ssCodeWithMock, { loader: 'ts', format: 'cjs' }).code;

    const ssDom = new JSDOM(`<!DOCTYPE html><html><body>${ssHtml}</body></html>`, {
      url: 'https://firmarpdfcertificado.com/',
    });
    const ssBlobs = [];
    class MockBlobSs {
      constructor(parts, opts) { this.parts = parts; this.type = opts?.type || ''; }
    }
    ssDom.window.Blob = MockBlobSs;
    ssDom.window.URL.createObjectURL = (b) => { ssBlobs.push(b); return 'blob:ss/1'; };
    ssDom.window.URL.revokeObjectURL = () => {};
    ssDom.window.__MockSignerWorker = class {
      constructor() { this.onmessage = null; this.onerror = null; }
      postMessage() {
        setTimeout(() => {
          this.onmessage?.({
            data: {
              status: 'done',
              signedPdf: new Uint8Array([0x25, 0x50, 0x44, 0x46]).buffer,
              metadata: {
                signer: 'ANA GARCÍA LÓPEZ',
                nif: '12345678Z',
                issuer: 'FNMT-RCM',
                timestamp: '2026-07-15T12:00:00Z',
              },
            },
          });
        }, 10);
      }
      terminate() {}
    };

    new Function('window', 'document', 'Blob', 'URL', 'globalThis', ssJs)(
      ssDom.window,
      ssDom.window.document,
      MockBlobSs,
      ssDom.window.URL,
      ssDom.window
    );

    const previewDate = ssDom.window.document.getElementById('preview-date').textContent;
    const previewTz = ssDom.window.document.getElementById('preview-tz').textContent;
    const initReason = ssDom.window.document.getElementById('preview-reason-text').textContent.trim();
    assert(/^\d{2}\/\d{2}\/\d{4}$/.test(previewDate), `SigningStudio: #preview-date formatted dynamically as DD/MM/YYYY ("${previewDate}")`);
    assert(previewTz === 'CET' || previewTz === 'CEST', `SigningStudio: #preview-tz set dynamically ("${previewTz}")`);
    assert(
      initReason === 'Firma digital conforme a eIDAS y Ley 6/2020',
      `SigningStudio: Default preview reason matches worker ("${initReason}")`
    );

    const roleInput = ssDom.window.document.getElementById('custom-role');
    const reasonInput = ssDom.window.document.getElementById('custom-reason');
    roleInput.value = 'Directora Financiera';
    roleInput.dispatchEvent(new ssDom.window.Event('input'));
    reasonInput.value = 'Aprobación contrato';
    reasonInput.dispatchEvent(new ssDom.window.Event('input'));
    assert(
      ssDom.window.document.getElementById('preview-role-text').textContent.includes('Directora Financiera') &&
        ssDom.window.document.getElementById('preview-reason-text').textContent === 'Aprobación contrato',
      'SigningStudio: customRole and customReason live-update stamp preview'
    );

    const ssPassEl = ssDom.window.document.getElementById('cert-password');
    assert(
      ssPassEl?.getAttribute('autocomplete') === 'new-password' &&
        ssPassEl?.getAttribute('data-lpignore') === 'true' &&
        ssPassEl?.hasAttribute('data-1p-ignore'),
      'SigningStudio: #cert-password sets password-manager suppression attributes'
    );

    const pdfInp = ssDom.window.document.getElementById('pdf-input');
    const p12Inp = ssDom.window.document.getElementById('p12-input');
    Object.defineProperty(pdfInp, 'files', {
      value: [{ name: 'empty.pdf', size: 0, arrayBuffer: async () => new ArrayBuffer(0) }],
      configurable: true,
    });
    pdfInp.dispatchEvent(new ssDom.window.Event('change'));
    assert(
      ssDom.window.document.getElementById('status-box').textContent.includes('vacío (0 bytes)'),
      'SigningStudio: Rejects 0-byte PDF cleanly in handlePdfFile'
    );
    Object.defineProperty(p12Inp, 'files', {
      value: [{ name: 'empty.p12', size: 0, arrayBuffer: async () => new ArrayBuffer(0) }],
      configurable: true,
    });
    p12Inp.dispatchEvent(new ssDom.window.Event('change'));
    assert(
      ssDom.window.document.getElementById('status-box').textContent.includes('vacío (0 bytes)'),
      'SigningStudio: Rejects 0-byte certificate cleanly in handleP12File'
    );
    Object.defineProperty(pdfInp, 'files', {
      value: [{ name: 'huge_105mb.pdf', size: 105 * 1024 * 1024, arrayBuffer: async () => { throw new Error('Should not allocate >100MB'); } }],
      configurable: true,
    });
    pdfInp.dispatchEvent(new ssDom.window.Event('change'));
    assert(
      ssDom.window.document.getElementById('status-box').textContent.includes('100 MB'),
      'SigningStudio: Rejects >100 MB PDF cleanly in handlePdfFile'
    );
    Object.defineProperty(pdfInp, 'files', {
      value: [{ name: 'doc.pdf', size: 1024, arrayBuffer: async () => new Uint8Array([1, 2, 3]).buffer }],
      configurable: true,
    });
    Object.defineProperty(p12Inp, 'files', {
      value: [{ name: 'cert.p12', size: 1024, arrayBuffer: async () => new Uint8Array([4, 5, 6]).buffer }],
      configurable: true,
    });
    pdfInp.dispatchEvent(new ssDom.window.Event('change'));
    p12Inp.dispatchEvent(new ssDom.window.Event('change'));
    ssDom.window.document.getElementById('sign-btn').click();

    const dlSs = Date.now() + 3000;
    const resContainer = ssDom.window.document.getElementById('result-container');
    while (Date.now() < dlSs && resContainer.classList.contains('hidden')) {
      await new Promise((r) => setTimeout(r, 15));
    }
    assert(
      !resContainer.classList.contains('hidden') &&
        ssDom.window.document.getElementById('preview-signer').textContent.includes('ANA GARCÍA LÓPEZ') &&
        ssDom.window.document.getElementById('preview-date').textContent === '15/07/2026' &&
        ssDom.window.document.getElementById('preview-tz').textContent === 'CEST' &&
        ssBlobs.length === 1,
      'SigningStudio: Worker signing completion updates signer, July CEST timestamp, and download blob'
    );
    ssDom.window.dispatchEvent(new ssDom.window.Event('pagehide'));
  })();

  // -----------------------------------------------------------------
  // [PAGE DOM INTEGRATION] verificador-qr-verifactu.astro
  // -----------------------------------------------------------------
  console.log('\n---------------------------------------------------------------');
  console.log('[PAGE DOM TEST] verificador-qr-verifactu.astro (Zero innerHTML, Profiles, PDF, Bitmap Close)');
  console.log('---------------------------------------------------------------');
  await (async () => {
    const vfPath = path.join(__dirname, '../src/pages/verificador-qr-verifactu.astro');
    const vfSrc = fs.readFileSync(vfPath, 'utf8');
    assert(!/\.innerHTML\s*=/.test(vfSrc), 'verificador-qr-verifactu.astro contains ZERO innerHTML assignments');

    const vfBody = vfSrc.replace(/^---[\s\S]*?---\s*/, '');
    const vfScriptMatch = vfBody.match(/<script>([\s\S]*?)<\/script>/);
    assert(Boolean(vfScriptMatch), 'verificador-qr-verifactu.astro contains <script>');
    const vfHtml = vfBody.replace(/<script>[\s\S]*?<\/script>/, '');
    const vfBuildRes = await esbuild.build({
      stdin: { contents: vfScriptMatch[1], resolveDir: path.dirname(vfPath), loader: 'ts' },
      bundle: true,
      write: false,
      format: 'cjs',
      platform: 'node',
      plugins: [
        {
          name: 'worker-stub',
          setup(build) {
            build.onResolve({ filter: /\?worker$/ }, (args) => ({
              path: args.path,
              namespace: 'worker-stub',
            }));
            build.onLoad({ filter: /.*/, namespace: 'worker-stub' }, () => ({
              contents: 'export default function MockWorkerCtor() { return new globalThis.__MockVerifactuPdfWorker(); }',
              loader: 'js',
            }));
          },
        },
      ],
    });
    const vfBundledJs = vfBuildRes.outputFiles[0].text;
    const vfWorkerPath = path.join(__dirname, '../src/workers/verifactu-pdf.worker.ts');
    const vfWorkerJs = esbuild.buildSync({
      entryPoints: [vfWorkerPath],
      bundle: true,
      write: false,
      format: 'cjs',
      platform: 'node',
    }).outputFiles[0].text;

    let bitmapClosedCount = 0;
    const vfDom = new JSDOM(`<!DOCTYPE html><html><body>${vfHtml}</body></html>`, {
      url: 'https://firmarpdfcertificado.com/verificador-qr-verifactu/',
    });
    class MockVerifactuPdfWorker {
      constructor() {
        this.onmessage = null;
        this.onerror = null;
      }
      postMessage(payload) {
        setTimeout(() => {
          const mockSelf = {
            onmessage: null,
            postMessage: (msg) => this.onmessage?.({ data: msg }),
          };
          try {
            const mockModule = { exports: {} };
            const fnW = new Function('self', 'require', 'module', 'exports', 'globalThis', vfWorkerJs);
            fnW(mockSelf, require, mockModule, mockModule.exports, globalThis);
            Promise.resolve(mockSelf.onmessage({ data: payload })).catch((err) =>
              this.onerror?.(err)
            );
          } catch (err) {
            this.onerror?.(err);
          }
        }, 5);
      }
      terminate() {}
    }
    vfDom.window.__MockVerifactuPdfWorker = MockVerifactuPdfWorker;
    vfDom.window.Worker = MockVerifactuPdfWorker;
    vfDom.window.createImageBitmap = async () => ({
      close() {
        bitmapClosedCount++;
      },
    });
    vfDom.window.BarcodeDetector = class {
      async detect() {
        throw new Error('Simulated BarcodeDetector failure');
      }
    };

    new Function('window', 'document', 'TextDecoder', 'createImageBitmap', 'Worker', 'globalThis', 'require', vfBundledJs)(
      vfDom.window,
      vfDom.window.document,
      TextDecoder,
      vfDom.window.createImageBitmap,
      MockVerifactuPdfWorker,
      vfDom.window,
      require
    );

    // 1. Sample QR audit button
    const sampleBtn = vfDom.window.document.querySelector('.vf-sample-btn');
    sampleBtn.click();
    assert(
      !vfDom.window.document.getElementById('vf-result').classList.contains('hidden') &&
        vfDom.window.document.getElementById('vf-checks-list').children.length > 0 &&
        vfDom.window.document.getElementById('vf-banner-badge').textContent.length > 0,
      'verificador-qr: Sample QR audit populates banner and check rows via DOM nodes'
    );

    // 2. Profile switcher buttons
    const pymeBtn = vfDom.window.document.querySelector('.vf-profile-btn[data-vf-profile="pyme"]');
    pymeBtn.click();
    const profOut = vfDom.window.document.getElementById('vf-profile-output');
    assert(
      profOut.querySelectorAll('p').length === 3 &&
        profOut.textContent.includes('6 de octubre de 2028') &&
        profOut.textContent.includes('50.000 €'),
      'verificador-qr: Profile switcher renders 3 DOM paragraphs for pyme profile'
    );

    // 3. PDF upload extracts FlateDecode ValidarQR URL
    const pako = require('../node_modules/pako');
    const vfUrl = 'https://www2.agenciatributaria.gob.es/wlpl/TIKE-CONT/ValidarQR?nif=12345678Z&numserie=F-2026&fecha=01-12-2026&importe=121.00';
    const compStream = Buffer.from(pako.deflate(Buffer.from(`BT (${vfUrl}) Tj ET`, 'latin1')));
    const vfPdfBytes = new Uint8Array(
      Buffer.concat([
        Buffer.from(`%PDF-1.4\n1 0 obj\n<< /Length ${compStream.length} /Filter /FlateDecode >>\nstream\n`, 'latin1'),
        compStream,
        Buffer.from(`\nendstream\nendobj\n%%EOF\n`, 'latin1'),
      ])
    );
    const vfFileInput = vfDom.window.document.getElementById('vf-file-input');
    Object.defineProperty(vfFileInput, 'files', {
      value: [{ name: 'factura.pdf', type: 'application/pdf', size: vfPdfBytes.length, arrayBuffer: async () => vfPdfBytes.buffer.slice(vfPdfBytes.byteOffset, vfPdfBytes.byteOffset + vfPdfBytes.byteLength) }],
      configurable: true,
    });
    vfFileInput.dispatchEvent(new vfDom.window.Event('change'));
    const vfDeadline = Date.now() + 3000;
    while (Date.now() < vfDeadline && vfDom.window.document.getElementById('vf-url-input').value !== vfUrl) {
      await new Promise((r) => setTimeout(r, 20));
    }
    assert(
      vfDom.window.document.getElementById('vf-url-input').value === vfUrl &&
        vfDom.window.document.getElementById('vf-banner-badge').textContent === 'VÁLIDO · AEAT',
      'verificador-qr: PDF upload extracts FlateDecode QR URL and validates VÁLIDO · AEAT'
    );

    // 4. Image upload with throwing BarcodeDetector.detect() MUST still call bitmap.close()
    Object.defineProperty(vfFileInput, 'files', {
      value: [{ name: 'qr.png', type: 'image/png', size: 128, arrayBuffer: async () => new ArrayBuffer(8) }],
      configurable: true,
    });
    vfFileInput.dispatchEvent(new vfDom.window.Event('change'));
    const imgDeadline = Date.now() + 3000;
    while (
      Date.now() < imgDeadline &&
      !vfDom.window.document.getElementById('vf-status').textContent.includes('No se pudo leer la imagen')
    ) {
      await new Promise((r) => setTimeout(r, 20));
    }
    assert(
      bitmapClosedCount === 1 &&
        vfDom.window.document.getElementById('vf-status').textContent.includes('No se pudo leer la imagen'),
      'verificador-qr: ImageBitmap.close() guaranteed in finally block even when BarcodeDetector.detect() throws'
    );

    // 5. Oversized >50 MB rejection + multi-QR PDF choice selector
    Object.defineProperty(vfFileInput, 'files', {
      value: [{ name: 'huge_60mb.pdf', type: 'application/pdf', size: 60 * 1024 * 1024, arrayBuffer: async () => { throw new Error('Should not allocate >50MB'); } }],
      configurable: true,
    });
    vfFileInput.dispatchEvent(new vfDom.window.Event('change'));
    await new Promise((r) => setTimeout(r, 20));
    assert(
      vfDom.window.document.getElementById('vf-status').textContent.includes('50 MB'),
      'verificador-qr: Rejects >50 MB upload without calling arrayBuffer()'
    );

    const vfUrl2 = 'https://www2.agenciatributaria.gob.es/wlpl/TIKE-CONT/ValidarQR?nif=B12345674&numserie=SEG-02&fecha=02-12-2026&importe=250.00';
    const compMulti = Buffer.from(pako.deflate(Buffer.from(`BT (${vfUrl}) Tj (${vfUrl2}) Tj ET`, 'latin1')));
    const multiPdfBytes = new Uint8Array(
      Buffer.concat([
        Buffer.from(`%PDF-1.4\n1 0 obj\n<< /Length ${compMulti.length} /Filter /FlateDecode >>\nstream\n`, 'latin1'),
        compMulti,
        Buffer.from(`\nendstream\nendobj\n%%EOF\n`, 'latin1'),
      ])
    );
    Object.defineProperty(vfFileInput, 'files', {
      value: [{ name: 'multi_qr.pdf', type: 'application/pdf', size: multiPdfBytes.length, arrayBuffer: async () => multiPdfBytes.buffer.slice(multiPdfBytes.byteOffset, multiPdfBytes.byteOffset + multiPdfBytes.byteLength) }],
      configurable: true,
    });
    vfFileInput.dispatchEvent(new vfDom.window.Event('change'));
    await new Promise((r) => setTimeout(r, 40));
    const choiceBtns = vfDom.window.document.querySelectorAll('#vf-multi-qr .vf-qr-choice');
    assert(
      choiceBtns.length === 2 && !vfDom.window.document.getElementById('vf-multi-qr').classList.contains('hidden'),
      `verificador-qr: Multi-QR PDF renders ${choiceBtns.length} clickable QR selector buttons`
    );
    choiceBtns[1].click();
    assert(
      vfDom.window.document.getElementById('vf-url-input').value === vfUrl2 &&
        vfDom.window.document.getElementById('vf-banner-badge').textContent === 'VÁLIDO · AEAT',
      'verificador-qr: Clicking QR #2 selector switches URL input and audits SEG-02 invoice'
    );

    // 6. Production URL with extra param MUST NOT claim "PRUEBAS AEAT"
    const prodExtraUrl = 'https://www2.agenciatributaria.gob.es/wlpl/TIKE-CONT/ValidarQR?nif=12345678Z&numserie=F-EXTRA&fecha=01-12-2026&importe=121.00&extra=1';
    vfDom.window.document.getElementById('vf-url-input').value = prodExtraUrl;
    vfDom.window.document.getElementById('vf-audit-btn').click();
    assert(
      vfDom.window.document.getElementById('vf-banner-badge').textContent === 'VÁLIDO CON AVISOS' &&
        !vfDom.window.document.getElementById('vf-banner-title').textContent.includes('Pruebas AEAT'),
      'verificador-qr: Production URL with &extra=1 shows "VÁLIDO CON AVISOS" (not "PRUEBAS AEAT")'
    );

    // 7. 0-byte file rejection in inspectFile()
    Object.defineProperty(vfFileInput, 'files', {
      value: [{
        name: 'empty_vf.pdf',
        type: 'application/pdf',
        size: 0,
        arrayBuffer: async () => { throw new Error('Should not allocate buffer for 0-byte file'); },
      }],
      configurable: true,
    });
    vfFileInput.dispatchEvent(new vfDom.window.Event('change'));
    await new Promise((r) => setTimeout(r, 20));
    assert(
      vfDom.window.document.getElementById('vf-status').textContent.includes('vacío (0 bytes)'),
      'verificador-qr: Rejects 0-byte file upload without calling arrayBuffer()'
    );
  })();

  console.log('\n=====================================================================');
  console.log(`=== ALL DOM ASSERTIONS PASSED: ${passedDomAssertions}/${totalDomAssertions} SUCCEEDED (100%) ===`);
  console.log('=====================================================================');
}

main().catch((err) => {
  console.error('\n[FATAL DOM TEST FAILURE]:', err);
  process.exit(1);
});
