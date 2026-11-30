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
    url: 'https://firmarpdfcertificado.es/validar-firma-digital-pdf/'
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
  }
}

async function main() {
  const ciSynthetic = process.argv.includes('--ci-synthetic');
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
      M: PDFString.of("D:20261129120000+00'00'"),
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
  })();

  console.log('\n=====================================================================');
  console.log(`=== ALL DOM ASSERTIONS PASSED: ${passedDomAssertions}/${totalDomAssertions} SUCCEEDED (100%) ===`);
  console.log('=====================================================================');
}

main().catch((err) => {
  console.error('\n[FATAL DOM TEST FAILURE]:', err);
  process.exit(1);
});
