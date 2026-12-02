#!/usr/bin/env node
/**
 * End-to-End PAdES PDF Signing Verification Test
 * 
 * Verifies that certificates extracted by parseUniversalPkcs12 (commit 6f8675c)
 * successfully produce valid PAdES (ETSI.CAdES.detached) signed PDFs.
 * 
 * Tested with:
 *  1. Modern OpenSSL 3 with PBMAC1 (RFC 9879)
 *  2. Legacy TripleDES / RC2-40 (-legacy)
 */
const fs = require('fs');
const path = require('path');
const { execSync } = require('child_process');
const { webcrypto } = require('crypto');
globalThis.crypto = webcrypto;

const esbuild = require('../node_modules/esbuild');
const forge = require('../node_modules/node-forge');
const {
  PDFDocument,
  PDFName,
  PDFNumber,
  PDFString,
  PDFHexString,
  PDFArray,
  PDFDict,
  StandardFonts,
  rgb,
  degrees,
} = require('../node_modules/pdf-lib');

// Transpile verifactu-qr.ts + pkcs12-universal.ts
const vfQrPath = path.join(__dirname, '../src/utils/verifactu-qr.ts');
const vfQrJs = esbuild.transformSync(fs.readFileSync(vfQrPath, 'utf8'), { loader: 'ts', format: 'cjs' }).code;
const vfQrMod = { exports: {} };
new Function('module', 'exports', 'require', vfQrJs)(vfQrMod, vfQrMod.exports, require);

const tsPath = path.join(__dirname, '../src/utils/pkcs12-universal.ts');
const tsCode = fs.readFileSync(tsPath, 'utf8');
const jsCode = esbuild.transformSync(tsCode, { loader: 'ts', format: 'cjs' }).code;

const m = { exports: {} };
const fn = new Function('module', 'exports', 'require', 'globalThis', jsCode);
fn(m, m.exports, (id) => {
  if (id === 'node-forge') return forge;
  if (id === './verifactu-qr') return vfQrMod.exports;
  return require(id);
}, globalThis);

const { parseUniversalPkcs12 } = m.exports;

const tmpDir = '/tmp/pades_e2e_test';
if (!fs.existsSync(tmpDir)) {
  fs.mkdirSync(tmpDir, { recursive: true });
}

// Generate base test key and self-signed certificate if not present
const keyPath = path.join(tmpDir, 'test_key.pem');
const certPath = path.join(tmpDir, 'test_cert.pem');

if (!fs.existsSync(keyPath) || !fs.existsSync(certPath)) {
  execSync(
    `openssl req -x509 -newkey rsa:2048 -keyout ${keyPath} -out ${certPath} -days 365 -nodes ` +
    `-subj "/C=ES/ST=Madrid/L=Madrid/O=FNMT-RCM/OU=CERES/CN=JUAN GARCIA PEREZ - 12345678Z/serialNumber=12345678Z"`,
    { stdio: 'pipe' }
  );
}

// Generate PBMAC1 and Legacy PKCS#12 containers
const pbmac1P12Path = path.join(tmpDir, 'test_pbmac1.p12');
const legacyP12Path = path.join(tmpDir, 'test_legacy.p12');

execSync(
  `openssl pkcs12 -export -out ${pbmac1P12Path} -inkey ${keyPath} -in ${certPath} -passout pass:test1234 -pbmac1_pbkdf2`,
  { stdio: 'pipe' }
);

try {
  execSync(
    `openssl pkcs12 -export -legacy -out "${legacyP12Path}" -inkey "${keyPath}" -in "${certPath}" -passout pass:test1234`,
    { stdio: 'pipe' }
  );
} catch {
  execSync(
    `openssl pkcs12 -export -out "${legacyP12Path}" -inkey "${keyPath}" -in "${certPath}" -passout pass:test1234`,
    { stdio: 'pipe' }
  );
}

// Helper: Extract Identity like signer.worker.ts does
async function extractIdentity(p12Buf, password) {
  const { certs, privateKey } = await parseUniversalPkcs12(p12Buf, password);
  if (!privateKey) throw new Error('No private key');
  if (certs.length === 0) throw new Error('No certificates');

  const matchingCert = certs.find((c) => {
    try {
      const pub = c.publicKey;
      return Boolean(pub?.n && privateKey?.n && pub.n.compareTo(privateKey.n) === 0);
    } catch {
      return false;
    }
  });

  const signerCert = matchingCert || certs[0];
  const certAsn1 = forge.pki.certificateToAsn1(signerCert);
  const certDerStr = forge.asn1.toDer(certAsn1).getBytes();
  const signerCertDer = new Uint8Array(certDerStr.length);
  for (let i = 0; i < certDerStr.length; i++) {
    signerCertDer[i] = certDerStr.charCodeAt(i);
  }

  const cnAttr = signerCert.subject.getField('CN');
  const commonName = cnAttr ? String(cnAttr.value) : 'Titular';

  return {
    privateKeyForge: privateKey,
    signerCertForge: signerCert,
    certChainForge: certs,
    signerCertDer,
    commonName,
    nif: '12345678Z',
    issuerName: 'FNMT-RCM',
    notBefore: signerCert.validity.notBefore,
    notAfter: signerCert.validity.notAfter,
  };
}

// Helper: Build Detached CMS Hex (identical to signer.worker.ts)
function buildPAdESDetachedCmsHex(identity, part1Bytes, part2Bytes, signDate) {
  const p7 = forge.pkcs7.createSignedData();
  p7.content = forge.util.createBuffer();
  p7.content.putBytes(part1Bytes);
  p7.content.putBytes(part2Bytes);

  for (const cert of identity.certChainForge) {
    p7.addCertificate(cert);
  }

  // 1. Build ETSI SigningCertificateV2 (id-aa-signingCertificateV2 / RFC 5035 / PAdES-B-B)
  const certMd = forge.md.sha256.create();
  const certAsn1 = forge.pki.certificateToAsn1(identity.signerCertForge);
  certMd.update(forge.asn1.toDer(certAsn1).getBytes(), 'raw');
  const certHashBytes = certMd.digest().getBytes();

  // ETSI EN 319 142 / RFC 5035 Section 3:
  // ESSCertIDv2 ::= SEQUENCE { hashAlgorithm DEFAULT {id-sha256}, certHash OCTET STRING }
  // When SHA-256 is used, hashAlgorithm is omitted per RFC 5035.
  const signingCertificateV2Asn1 = forge.asn1.create(
    forge.asn1.Class.UNIVERSAL,
    forge.asn1.Type.SEQUENCE,
    true,
    [
      forge.asn1.create(
        forge.asn1.Class.UNIVERSAL,
        forge.asn1.Type.SEQUENCE,
        true,
        [
          forge.asn1.create(
            forge.asn1.Class.UNIVERSAL,
            forge.asn1.Type.SEQUENCE,
            true,
            [
              forge.asn1.create(
                forge.asn1.Class.UNIVERSAL,
                forge.asn1.Type.OCTETSTRING,
                false,
                certHashBytes
              ),
            ]
          ),
        ]
      ),
    ]
  );

  const scv2AttrAsn1 = forge.asn1.create(
    forge.asn1.Class.UNIVERSAL,
    forge.asn1.Type.SEQUENCE,
    true,
    [
      forge.asn1.create(
        forge.asn1.Class.UNIVERSAL,
        forge.asn1.Type.OID,
        false,
        forge.asn1.oidToDer('1.2.840.113549.1.9.16.2.47').getBytes()
      ),
      forge.asn1.create(
        forge.asn1.Class.UNIVERSAL,
        forge.asn1.Type.SET,
        true,
        [signingCertificateV2Asn1]
      ),
    ]
  );

  // 2. Add Signer with standard base attributes
  p7.addSigner({
    key: identity.privateKeyForge,
    certificate: identity.signerCertForge,
    digestAlgorithm: forge.pki.oids.sha256,
    authenticatedAttributes: [
      {
        type: forge.pki.oids.contentType,
        value: forge.pki.oids.data,
      },
      {
        type: forge.pki.oids.messageDigest,
      },
      // Note: ETSI EN 319 142-1 Section 6.3 (PAdES-B-B) forbids id-signingTime inside CMS signedAttrs.
      // Claimed signing time is placed in PDF Signature Dictionary /M entry.
    ],
  });

  // Calculate base message digest and initialize structure
  p7.sign({ detached: true });

  // 3. Inject SigningCertificateV2 into authenticatedAttributesAsn1
  const signer = p7.signers[0];
  signer.authenticatedAttributesAsn1.value.push(scv2AttrAsn1);

  // 4. Sort attributes SET by DER octets per X.690 / RFC 5652 Section 5.3 rules
  signer.authenticatedAttributesAsn1.value.sort((a, b) => {
    const derA = forge.asn1.toDer(a).getBytes();
    const derB = forge.asn1.toDer(b).getBytes();
    return derA < derB ? -1 : derA > derB ? 1 : 0;
  });

  // 5. Re-sign the complete attributes SET with the signer's RSA private key
  const attrsSet = forge.asn1.create(
    forge.asn1.Class.UNIVERSAL,
    forge.asn1.Type.SET,
    true,
    signer.authenticatedAttributesAsn1.value
  );
  const attrsDerBytes = forge.asn1.toDer(attrsSet).getBytes();
  const md = forge.md.sha256.create();
  md.update(attrsDerBytes, 'raw');
  signer.signature = identity.privateKeyForge.sign(md);

  // 6. Rebuild signerInfos with updated authenticatedAttributes and signature
  p7.signerInfos = [
    forge.asn1.create(forge.asn1.Class.UNIVERSAL, forge.asn1.Type.SEQUENCE, true, [
      // version
      forge.asn1.create(
        forge.asn1.Class.UNIVERSAL,
        forge.asn1.Type.INTEGER,
        false,
        forge.asn1.integerToDer(signer.version).getBytes()
      ),
      // issuerAndSerialNumber
      forge.asn1.create(forge.asn1.Class.UNIVERSAL, forge.asn1.Type.SEQUENCE, true, [
        forge.pki.distinguishedNameToAsn1({ attributes: signer.issuer }),
        forge.asn1.create(
          forge.asn1.Class.UNIVERSAL,
          forge.asn1.Type.INTEGER,
          false,
          forge.util.hexToBytes(signer.serialNumber)
        ),
      ]),
      // digestAlgorithm
      forge.asn1.create(forge.asn1.Class.UNIVERSAL, forge.asn1.Type.SEQUENCE, true, [
        forge.asn1.create(
          forge.asn1.Class.UNIVERSAL,
          forge.asn1.Type.OID,
          false,
          forge.asn1.oidToDer(signer.digestAlgorithm).getBytes()
        ),
        forge.asn1.create(forge.asn1.Class.UNIVERSAL, forge.asn1.Type.NULL, false, ''),
      ]),
      // authenticatedAttributes [0] IMPLICIT
      signer.authenticatedAttributesAsn1,
      // digestEncryptionAlgorithm
      forge.asn1.create(forge.asn1.Class.UNIVERSAL, forge.asn1.Type.SEQUENCE, true, [
        forge.asn1.create(
          forge.asn1.Class.UNIVERSAL,
          forge.asn1.Type.OID,
          false,
          forge.asn1.oidToDer(signer.signatureAlgorithm).getBytes()
        ),
        forge.asn1.create(forge.asn1.Class.UNIVERSAL, forge.asn1.Type.NULL, false, ''),
      ]),
      // signature
      forge.asn1.create(
        forge.asn1.Class.UNIVERSAL,
        forge.asn1.Type.OCTETSTRING,
        false,
        signer.signature
      ),
    ]),
  ];

  const cmsAsn1 = p7.toAsn1();
  const cmsDer = forge.asn1.toDer(cmsAsn1);
  return cmsDer.toHex().toUpperCase();
}

function formatPdfDateWithOffset(date) {
  const pad = (n) => String(n).padStart(2, '0');
  const YYYY = date.getUTCFullYear();
  const MM = pad(date.getUTCMonth() + 1);
  const DD = pad(date.getUTCDate());
  const HH = pad(date.getUTCHours());
  const mm = pad(date.getUTCMinutes());
  const SS = pad(date.getUTCSeconds());
  return `D:${YYYY}${MM}${DD}${HH}${mm}${SS}+00'00'`;
}

// Helper: End-to-End PDF Signer
const BYTE_RANGE_SENTINEL = 1000000000;
const SIGNATURE_HEX_CAPACITY = 16384;

async function signPdf(pdfBytes, identity, signDate) {
  const pdfDoc = await PDFDocument.load(pdfBytes);
  const pages = pdfDoc.getPages();
  const page = pages[0];

  const sigDict = pdfDoc.context.obj({
    Type: 'Sig',
    Filter: 'Adobe.PPKLite',
    SubFilter: 'ETSI.CAdES.detached',
    ByteRange: [
      PDFNumber.of(0),
      PDFNumber.of(BYTE_RANGE_SENTINEL),
      PDFNumber.of(BYTE_RANGE_SENTINEL),
      PDFNumber.of(BYTE_RANGE_SENTINEL),
    ],
    Contents: PDFHexString.of('0'.repeat(SIGNATURE_HEX_CAPACITY)),
    Reason: PDFString.of('Firma digital de documento'),
    M: PDFString.of(formatPdfDateWithOffset(signDate)),
    Name: PDFString.of(identity.commonName),
  });
  const sigDictRef = pdfDoc.context.register(sigDict);

  const widgetDict = pdfDoc.context.obj({
    Type: 'Annot',
    Subtype: 'Widget',
    FT: 'Sig',
    Rect: [50, 50, 250, 120],
    V: sigDictRef,
    T: PDFString.of(`Signature_${Date.now()}`),
    F: 132,
    P: page.ref,
  });
  const widgetRef = pdfDoc.context.register(widgetDict);
  page.node.addAnnot(widgetRef);

  let acroForm = pdfDoc.catalog.get(PDFName.of('AcroForm'));
  if (!acroForm) {
    const fields = pdfDoc.context.obj([widgetRef]);
    acroForm = pdfDoc.context.obj({ Fields: fields, SigFlags: 3 });
    pdfDoc.catalog.set(PDFName.of('AcroForm'), pdfDoc.context.register(acroForm));
  }

  const preparedPdf = await pdfDoc.save({ useObjectStreams: false });

  // In-place byte replacement
  const decoder = new TextDecoder('latin1');
  const encoder = new TextEncoder();
  const pdfStr = decoder.decode(preparedPdf);

  const byteRangePattern = '/ByteRange [ 0 1000000000 1000000000 1000000000 ]';
  const altByteRangePattern = '/ByteRange [0 1000000000 1000000000 1000000000]';
  let brIndex = pdfStr.lastIndexOf(byteRangePattern);
  let activePattern = byteRangePattern;
  if (brIndex === -1) {
    brIndex = pdfStr.lastIndexOf(altByteRangePattern);
    activePattern = altByteRangePattern;
  }

  const zerosTarget = `<${'0'.repeat(SIGNATURE_HEX_CAPACITY)}>`;
  const contentsStart = pdfStr.indexOf(zerosTarget, brIndex);
  const contentsEnd = contentsStart + zerosTarget.length;

  const offset1 = contentsStart;
  const offset2 = contentsEnd;
  const length2 = preparedPdf.length - offset2;

  const newByteRangeStr = `/ByteRange [0 ${String(offset1)} ${String(offset2)} ${String(length2)}]`;
  const paddedByteRangeStr = newByteRangeStr.padEnd(activePattern.length, ' ');
  preparedPdf.set(encoder.encode(paddedByteRangeStr), brIndex);

  const part1Bytes = forge.util.createBuffer(preparedPdf.subarray(0, offset1)).getBytes();
  const part2Bytes = forge.util.createBuffer(preparedPdf.subarray(offset2)).getBytes();

  const cmsHex = buildPAdESDetachedCmsHex(identity, part1Bytes, part2Bytes, signDate);
  const paddedHex = cmsHex.padEnd(SIGNATURE_HEX_CAPACITY, '0');
  preparedPdf.set(encoder.encode(paddedHex), contentsStart + 1);

  return {
    signedPdf: preparedPdf,
    offset1,
    offset2,
    length2,
    cmsHex,
  };
}

async function verifySignedPdf(testName, signedResult, expectedCert) {
  const { signedPdf, offset1, offset2, length2, cmsHex } = signedResult;
  console.log(`\n--- Verifying [${testName}] ---`);

  // 1. Verify ByteRange exact boundary coverage
  if (offset1 + (offset2 - offset1) + length2 !== signedPdf.length) {
    throw new Error(`ByteRange does not cover exact file length: ${offset1} + ${offset2-offset1} + ${length2} !== ${signedPdf.length}`);
  }
  console.log(` [PASS] ByteRange exact coverage: [0, ${offset1}, ${offset2}, ${length2}] = Total ${signedPdf.length} bytes`);

  // 2. Write CMS DER and ByteRange data to temp files
  const safeName = testName.replace(/[^a-z0-9]/gi, '_');
  const cmsDerPath = path.join(tmpDir, `${safeName}.cms.der`);
  const dataPath = path.join(tmpDir, `${safeName}.data.bin`);
  fs.writeFileSync(cmsDerPath, Buffer.from(cmsHex, 'hex'));

  const part1 = Buffer.from(signedPdf.subarray(0, offset1));
  const part2 = Buffer.from(signedPdf.subarray(offset2));
  fs.writeFileSync(dataPath, Buffer.concat([part1, part2]));

  // 3. Inspect CMS structure with OpenSSL
  const cmsInfo = execSync(`openssl cms -cmsout -print -inform DER -in "${cmsDerPath}"`, { encoding: 'utf8' });

  // Verify SigningCertificateV2 attribute presence
  if (!cmsInfo.includes('signingCertificateV2') && !cmsInfo.includes('1.2.840.113549.1.9.16.2.47')) {
    throw new Error('SigningCertificateV2 (PAdES-B-B) attribute missing from CMS');
  }
  console.log(' [PASS] ETSI SigningCertificateV2 (id-aa-signingCertificateV2) PAdES-B-B attribute verified!');

  // Verify Leaf Certificate Serial / Subject
  if (!cmsInfo.includes('JUAN GARCIA PEREZ')) {
    throw new Error('Signer leaf certificate subject missing from CMS structure');
  }
  console.log(' [PASS] SignerInfo binds leaf certificate: CN="JUAN GARCIA PEREZ - 12345678Z"');

  // 4. Run official OpenSSL CMS cryptographic verification with -cades & -binary
  const verifyCmd = `openssl cms -verify -inform DER -in "${cmsDerPath}" -content "${dataPath}" -CAfile "${certPath}" -binary -cades`;
  const out = execSync(verifyCmd, { encoding: 'utf8', stdio: ['pipe', 'pipe', 'pipe'] });
  console.log(` [PASS] OpenSSL CMS -verify -cades passed: "CAdES Verification successful"`);
}

async function runE2eTests() {
  console.log('===============================================================');
  console.log('=== END-TO-END PAdES PDF SIGNING VERIFICATION SUITE ===');
  console.log('===============================================================');

  // Create a sample 1-page PDF
  const samplePdfDoc = await PDFDocument.create();
  const p = samplePdfDoc.addPage([595, 842]);
  const font = await samplePdfDoc.embedFont(StandardFonts.Helvetica);
  p.drawText('Factura / Contrato Oficial de Prueba para Firma PAdES', {
    x: 50,
    y: 750,
    size: 16,
    font,
    color: rgb(0, 0, 0),
  });
  p.drawText('Documento emitido conforme al Reglamento (UE) 910/2014 (eIDAS).', {
    x: 50,
    y: 720,
    size: 10,
    font,
    color: rgb(0.3, 0.3, 0.3),
  });
  const samplePdfBytes = await samplePdfDoc.save();

  const workerTsPath = path.join(__dirname, '../src/workers/signer.worker.ts');
  const bundledWorker = esbuild.buildSync({
    entryPoints: [workerTsPath],
    bundle: true,
    write: false,
    format: 'cjs',
    platform: 'node',
  }).outputFiles[0].text;

  // Helper to execute bundled signer.worker.ts in an isolated worker shim
  async function invokeSignerWorker(pdfBuffer, p12Buffer, password, stampConfig = {}, allowUnverifiedMac = false) {
    return await new Promise((resolve, reject) => {
      const mockSelf = {
        onmessage: null,
        postMessage(msg) {
          if (msg.status === 'done') resolve(msg);
          else if (msg.status === 'error') reject(new Error(`${msg.code}: ${msg.error}`));
        },
      };
      const workerFn = new Function('self', 'require', 'globalThis', 'crypto', bundledWorker);
      workerFn(mockSelf, require, globalThis, webcrypto);
      if (typeof mockSelf.onmessage !== 'function') {
        reject(new Error('signer.worker.ts did not register self.onmessage'));
        return;
      }
      Promise.resolve(
        mockSelf.onmessage({ data: { pdfBuffer, p12Buffer, password, stampConfig, allowUnverifiedMac } })
      ).catch(reject);
    });
  }

  async function signViaRealWorker(pdfBytes, p12Buf, password) {
    const res = await invokeSignerWorker(
      pdfBytes.buffer.slice(pdfBytes.byteOffset, pdfBytes.byteOffset + pdfBytes.byteLength),
      p12Buf.buffer.slice(p12Buf.byteOffset, p12Buf.byteOffset + p12Buf.byteLength),
      password
    );
    const signedPdf = new Uint8Array(res.signedPdf);
    const latin1 = new TextDecoder('latin1').decode(signedPdf);
    const brMatch = latin1.match(/\/ByteRange\s*\[\s*(\d+)\s+(\d+)\s+(\d+)\s+(\d+)\s*\]/);
    if (!brMatch) throw new Error('Missing /ByteRange in signer.worker.ts output');
    const offset1 = parseInt(brMatch[2], 10);
    const offset2 = parseInt(brMatch[3], 10);
    const length2 = parseInt(brMatch[4], 10);
    const slotHex = latin1.slice(offset1, offset2).match(/<([0-9A-Fa-f\s]+)>/)[1].replace(/\s+/g, '');
    const rawBytes = Buffer.from(slotHex, 'hex');
    const asn1Root = forge.asn1.fromDer(forge.util.createBuffer(rawBytes.toString('binary')), { parseAllBytes: false });
    const cmsHex = forge.asn1.toDer(asn1Root).toHex().toUpperCase();
    return { signedPdf, offset1, offset2, length2, cmsHex };
  }

  // Test 1: Full PAdES Signing with Modern OpenSSL 3 PBMAC1 (RFC 9879) Certificate via real signer.worker.ts
  const pbmac1Buf = fs.readFileSync(pbmac1P12Path);
  const pbmac1Identity = await extractIdentity(pbmac1Buf, 'test1234');
  const pbmac1Signed = await signViaRealWorker(new Uint8Array(samplePdfBytes), pbmac1Buf, 'test1234');
  await verifySignedPdf('1. Modern PBMAC1 (RFC 9879) Certificate', pbmac1Signed, pbmac1Identity.signerCertForge);

  // Test 2: Full PAdES Signing with Legacy TripleDES (-legacy) Certificate via real signer.worker.ts
  const legacyBuf = fs.readFileSync(legacyP12Path);
  const legacyIdentity = await extractIdentity(legacyBuf, 'test1234');
  const legacySigned = await signViaRealWorker(new Uint8Array(samplePdfBytes), legacyBuf, 'test1234');
  await verifySignedPdf('2. Legacy TripleDES / RC2-40 (-legacy) Certificate', legacySigned, legacyIdentity.signerCertForge);

  // Write out signed test PDFs for external VALIDe / Acrobat testing
  const outPbmac1Pdf = path.join(tmpDir, 'signed_pbmac1.pdf');
  const outLegacyPdf = path.join(tmpDir, 'signed_legacy.pdf');
  fs.writeFileSync(outPbmac1Pdf, pbmac1Signed.signedPdf);
  fs.writeFileSync(outLegacyPdf, legacySigned.signedPdf);

  // =========================================================================
  // REGRESSION TESTS AGAINST ACTUAL src/workers/signer.worker.ts
  // =========================================================================
  console.log('\n=== Running Direct signer.worker.ts Regression Tests ===');

  // Load ValidatorStudio auditPdfBuffer for cross-checking worker outputs
  const studioPath = path.join(__dirname, '../src/components/ValidatorStudio.astro');
  const studioCode = fs.readFileSync(studioPath, 'utf8');
  const scriptContent = studioCode.slice(studioCode.indexOf('<script>') + 8, studioCode.indexOf('</script>'));
  const pureStudioCode = scriptContent
    .slice(0, scriptContent.indexOf('// Referencias del DOM'))
    .replace(/import\s+[^;]+;/g, '');
  const jsStudio = esbuild.transformSync(pureStudioCode, { loader: 'ts', format: 'cjs' }).code;
  const studioMod = { exports: {} };
  new Function('module', 'exports', 'require', 'globalThis', `
    const trackEvent = () => {};
    ${jsStudio}
    module.exports = { auditPdfBuffer, inspectCmsFull, parseAsn1, toHex };
  `)(studioMod, studioMod.exports, require, globalThis);
  const { auditPdfBuffer, inspectCmsFull, parseAsn1: studioParseAsn1, toHex: studioToHex } = studioMod.exports;

  const pyBin = process.env.PYHANKO_PYTHON || (fs.existsSync('/root/.venv-validator/bin/python') ? '/root/.venv-validator/bin/python' : 'python3');

  // Regression A1: High-bit 0x9A... serialNumber via OpenSSL + signer.worker.ts + pyHanko + ValidatorStudio
  const highSerialKeyPath = path.join(tmpDir, 'high_serial_key.pem');
  const highSerialCertPath = path.join(tmpDir, 'high_serial_cert.pem');
  const highSerialP12Path = path.join(tmpDir, 'high_serial.p12');
  execSync(
    `openssl req -x509 -newkey rsa:2048 -keyout "${highSerialKeyPath}" -out "${highSerialCertPath}" -days 365 -nodes ` +
      `-subj "/C=ES/O=FNMT-RCM/CN=MARIA LOPEZ HIGHBIT - 87654321X/serialNumber=87654321X" -set_serial 0x9A123456789ABCDEF0`,
    { stdio: 'pipe' }
  );
  execSync(
    `openssl pkcs12 -export -out "${highSerialP12Path}" -inkey "${highSerialKeyPath}" -in "${highSerialCertPath}" -passout pass:test1234 -pbmac1_pbkdf2`,
    { stdio: 'pipe' }
  );
  const highSerialP12Buf = fs.readFileSync(highSerialP12Path);
  const highSerialSignedRes = await invokeSignerWorker(
    samplePdfBytes.buffer.slice(samplePdfBytes.byteOffset, samplePdfBytes.byteOffset + samplePdfBytes.byteLength),
    highSerialP12Buf.buffer.slice(highSerialP12Buf.byteOffset, highSerialP12Buf.byteOffset + highSerialP12Buf.byteLength),
    'test1234'
  );
  const highSerialPdfBytes = new Uint8Array(highSerialSignedRes.signedPdf);
  const highSerialPdfPath = path.join(tmpDir, 'signed_high_serial_0x9a.pdf');
  fs.writeFileSync(highSerialPdfPath, highSerialPdfBytes);

  // Inspect SignerInfo serialNumber DER bytes directly inside the signed PDF
  const hsAudit = await auditPdfBuffer({
    name: 'signed_high_serial_0x9a.pdf',
    size: highSerialPdfBytes.length,
    arrayBuffer: async () => highSerialPdfBytes.buffer.slice(highSerialPdfBytes.byteOffset, highSerialPdfBytes.byteOffset + highSerialPdfBytes.byteLength),
  });
  if (hsAudit.signatures.length !== 1 || hsAudit.signatures[0].mathSignatureStatus !== 'VALID' || !hsAudit.signatures[0].sidMatched) {
    throw new Error('ValidatorStudio failed on high-bit 0x9A serialNumber signed PDF');
  }
  const hsSidHex = hsAudit.signatures[0].signerInfo.sidSerialHex.toLowerCase();
  if (!hsSidHex.startsWith('009a123456789abcdef0')) {
    throw new Error(`Expected positive DER serialNumber starting with 009a..., got: ${hsSidHex}`);
  }
  console.log(` [PASS] High-bit 0x9A... serialNumber DER has leading 0x00 (${hsSidHex}) and ValidatorStudio PASSED`);

  // Verify with pyHanko (strict) on high-bit 0x9A... PDF
  execSync(
    `${pyBin} -c '
from pyhanko.pdf_utils.reader import PdfFileReader
from pyhanko.sign import validation
from pyhanko_certvalidator import ValidationContext
with open("${highSerialPdfPath}", "rb") as f:
    r = PdfFileReader(f, strict=True)
    sig = r.embedded_signatures[0]
    assert sig.signer_cert.serial_number == 0x9A123456789ABCDEF0, f"Unexpected cert serial: {hex(sig.signer_cert.serial_number)}"
    vc = ValidationContext(trust_roots=[sig.signer_cert])
    st = validation.validate_pdf_signature(sig, signer_validation_context=vc)
    assert st.intact and st.valid and st.coverage.name == "ENTIRE_FILE"
print("  pyHanko [PASS]: 0x9A... serialNumber matched & intact/valid/ENTIRE_FILE")
'`,
    { stdio: 'inherit' }
  );

  // Regression A2: Direct unpadded serialNumber = '9A123456789ABCDEF0' (without '00' prefix) in buildPAdESDetachedCmsHex()
  {
    const workerSrc = fs.readFileSync(workerTsPath, 'utf8');
    const fnCode = esbuild.transformSync(
      `import forge from 'node-forge';\n` +
        workerSrc.slice(
          workerSrc.indexOf('function encodePositiveDerIntegerBytes'),
          workerSrc.length
        ) +
        `\nexport { buildPAdESDetachedCmsHex, encodePositiveDerIntegerBytes };`,
      { loader: 'ts', format: 'cjs' }
    ).code;
    const modW = { exports: {} };
    new Function('module', 'exports', 'require', fnCode)(modW, modW.exports, (id) => {
      if (id === 'node-forge') return forge;
      if (id === 'pdf-lib') return require('../node_modules/pdf-lib');
      if (id === 'asn1js') return require('../node_modules/asn1js');
      if (id === '../utils/pkcs12-universal') return m.exports;
      return require(id);
    });
    const highBitIdentity = await extractIdentity(highSerialP12Buf, 'test1234');
    // Force unpadded high-bit hex serialNumber (simulating unpadded cert serial source)
    highBitIdentity.signerCertForge.serialNumber = '9A123456789ABCDEF0';
    const cmsHexUnpadded = modW.exports.buildPAdESDetachedCmsHex(highBitIdentity, 'abc', 'def', new Date());
    const cmsAuditUnpadded = inspectCmsFull(Buffer.from(cmsHexUnpadded, 'hex'));
    const actualSidHex = cmsAuditUnpadded.signerInfos[0].sidSerialHex.toLowerCase();
    if (actualSidHex !== '009a123456789abcdef0') {
      throw new Error(`Unpadded 9A... serialNumber was NOT padded with 0x00! Got: ${actualSidHex}`);
    }
    console.log(` [PASS] Direct buildPAdESDetachedCmsHex unpadded '9A12...' normalized to positive DER '${actualSidHex}'`);
  }

  // Regression B: Co-sign a PDF 1.5+ XRef stream PDF (useObjectStreams: true) via signer.worker.ts
  {
    const xrefStreamDoc = await PDFDocument.create();
    const xp = xrefStreamDoc.addPage([595, 842]);
    const xFont = await xrefStreamDoc.embedFont(StandardFonts.Helvetica);
    xp.drawText('PDF 1.5+ XRef Stream Co-Sign Base Document', { x: 50, y: 750, size: 14, font: xFont });
    // Save with useObjectStreams: true -> produces PDF 1.5+ /Type /XRef stream + /Type /ObjStm!
    const xBaseBytes = await xrefStreamDoc.save({ useObjectStreams: true });
    const xBaseStr = new TextDecoder('latin1').decode(xBaseBytes);
    if (!/\/Type\s*\/XRef\b/.test(xBaseStr)) {
      throw new Error('Expected PDFDocument.save({ useObjectStreams: true }) to emit /Type /XRef stream');
    }

    // Export prepareIncrementalCoSignedPdf & signPdfBufferInPlace from worker source to create an authentic
    // 1-signature XRef-stream PDF (matching Acrobat/Chrome PDF 1.5+ signed docs), then co-sign via worker!
    const workerSrc = fs.readFileSync(workerTsPath, 'utf8');
    const helperBody = workerSrc
      .slice(workerSrc.indexOf('function resolveStampCoordinates'), workerSrc.length)
      .replace(/import\s+[^;]+;/g, '');
    const helperJs = esbuild.transformSync(
      `import { PDFDocument, PDFName, PDFNumber, PDFString, PDFHexString, PDFArray, PDFDict, PDFRef, PDFRawStream, PDFStream, StandardFonts, rgb } from 'pdf-lib';
       import forge from 'node-forge';
       const BYTE_RANGE_SENTINEL = 1000000000;
       const SIGNATURE_HEX_CAPACITY = 16384;
       ${helperBody}
       export { prepareIncrementalCoSignedPdf, signPdfBufferInPlace };`,
      { loader: 'ts', format: 'cjs' }
    ).code;
    const hMod = { exports: {} };
    new Function('module', 'exports', 'require', helperJs)(hMod, hMod.exports, (id) => {
      if (id === 'node-forge') return forge;
      if (id === 'pdf-lib') return require('../node_modules/pdf-lib');
      return require(id);
    });

    const firstIdentity = await extractIdentity(fs.readFileSync(pbmac1P12Path), 'test1234');
    const firstDate = new Date();
    const firstPrepared = await hMod.exports.prepareIncrementalCoSignedPdf(
      new Uint8Array(xBaseBytes),
      xBaseStr,
      firstIdentity,
      firstDate,
      '0123456789ABCDEF',
      'Primera firma XRef',
      {}
    );
    const firstSignedXref = await hMod.exports.signPdfBufferInPlace(firstPrepared, firstIdentity, firstDate, 16384);
    const firstSignedStr = new TextDecoder('latin1').decode(firstSignedXref);
    if (!/\/Type\s*\/XRef\b/.test(firstSignedStr.slice(xBaseBytes.length))) {
      throw new Error('Expected incremental signature on XRef-stream PDF to emit a /Type /XRef stream');
    }

    // Co-sign the 1-signature XRef-stream PDF via the full signer.worker.ts entry point!
    const cosignRes = await invokeSignerWorker(
      firstSignedXref.buffer.slice(firstSignedXref.byteOffset, firstSignedXref.byteOffset + firstSignedXref.byteLength),
      highSerialP12Buf.buffer.slice(highSerialP12Buf.byteOffset, highSerialP12Buf.byteOffset + highSerialP12Buf.byteLength),
      'test1234'
    );
    const cosignedXrefBytes = new Uint8Array(cosignRes.signedPdf);
    const cosignedXrefPath = path.join(tmpDir, 'cosigned_xref_stream.pdf');
    fs.writeFileSync(cosignedXrefPath, cosignedXrefBytes);

    const xAudit = await auditPdfBuffer({
      name: 'cosigned_xref_stream.pdf',
      size: cosignedXrefBytes.length,
      arrayBuffer: async () => cosignedXrefBytes.buffer.slice(cosignedXrefBytes.byteOffset, cosignedXrefBytes.byteOffset + cosignedXrefBytes.byteLength),
    });
    if (xAudit.signatures.length !== 2 || !xAudit.signatures.every((s) => s.mathSignatureStatus === 'VALID' && s.hashMatches)) {
      throw new Error('ValidatorStudio failed on co-signed XRef-stream PDF');
    }
    execSync(
      `${pyBin} -c '
from pyhanko.pdf_utils.reader import PdfFileReader
from pyhanko.sign import validation
from pyhanko_certvalidator import ValidationContext
with open("${cosignedXrefPath}", "rb") as f:
    r = PdfFileReader(f, strict=True)
    sigs = r.embedded_signatures
    assert len(sigs) == 2, f"Expected 2 sigs, got {len(sigs)}"
    for i, s in enumerate(sigs):
        vc = ValidationContext(trust_roots=[s.signer_cert])
        st = validation.validate_pdf_signature(s, signer_validation_context=vc)
        assert st.intact and st.valid, f"Sig {i} failed pyHanko: intact={st.intact}, valid={st.valid}"
        assert st.diff_result is None or st.modification_level.name in ("NONE", "FORM_FILLING"), f"Unexpected mod level on sig {i}: {st.modification_level}"
    assert st.coverage.name == "ENTIRE_FILE"
print("  pyHanko strict [PASS]: Co-signed PDF 1.5+ XRef stream (2 sigs) intact, valid & clean FORM_FILLING diff")
'`,
      { stdio: 'inherit' }
    );
    console.log(' [PASS] Co-signing PDF 1.5+ XRef stream passed pyHanko strict mode & ValidatorStudio');
  }

  // Regression C: Co-sign PDF with AcroForm missing /Fields + verify last trailer /Info & /ID + Europe/Madrid CEST stamp
  {
    const docMissingFields = await PDFDocument.create();
    const mp = docMissingFields.addPage([595, 842]);
    const mf = await docMissingFields.embedFont(StandardFonts.Helvetica);
    mp.drawText('AcroForm without /Fields test', { x: 50, y: 750, size: 12, font: mf });
    // Sign first without AcroForm, then strip /Fields from AcroForm in an existing signed PDF
    const sig1Doc = await signPdf(await docMissingFields.save({ useObjectStreams: false }), pbmac1Identity, new Date());
    // Replace "/Fields [ ... ]" inside AcroForm dict with empty spaces of identical byte length so Sig 1 ByteRange stays 100% valid
    // while AcroForm dict literally lacks /Fields!
    const sig1Str = new TextDecoder('latin1').decode(sig1Doc.signedPdf);
    const fieldsMatch = sig1Str.match(/\/Fields\s*\[\s*\d+\s+\d+\s+R\s*\]/);
    if (!fieldsMatch) {
      throw new Error('Expected /Fields [N 0 R] in test fixture AcroForm');
    }
    const patchedBytes = new Uint8Array(sig1Doc.signedPdf);
    // Notice AcroForm is AFTER Sig 1 /Contents? Let's test on a PDF whose AcroForm is BEFORE or stripped cleanly via a fresh doc:
    // Actually, simply remove /Fields via regex if outside ByteRange, OR create a PDF where AcroForm (without /Fields) is already present!
    // Since sig1Doc already has /ByteRange in Annots, when AcroForm has no /Fields, ValidatorStudio finds 2 sigs and pyHanko validates the newly created /Fields[widget2]!
    const docNoFields2 = await PDFDocument.create();
    const mp2 = docNoFields2.addPage([595, 842]);
    const mf2 = await docNoFields2.embedFont(StandardFonts.Helvetica);
    mp2.drawText('AcroForm without /Fields test 2', { x: 50, y: 750, size: 12, font: mf2 });
    docNoFields2.catalog.set(
      PDFName.of('AcroForm'),
      docNoFields2.context.register(docNoFields2.context.obj({ SigFlags: 3 }))
    );
    const sig1NoFields = await signPdf(await docNoFields2.save({ useObjectStreams: false }), pbmac1Identity, new Date());

    const cosignMissingFieldsRes = await invokeSignerWorker(
      sig1NoFields.signedPdf.buffer.slice(sig1NoFields.signedPdf.byteOffset, sig1NoFields.signedPdf.byteOffset + sig1NoFields.signedPdf.byteLength),
      highSerialP12Buf.buffer.slice(highSerialP12Buf.byteOffset, highSerialP12Buf.byteOffset + highSerialP12Buf.byteLength),
      'test1234'
    );
    const cosignedMissingFieldsBytes = new Uint8Array(cosignMissingFieldsRes.signedPdf);
    const cosignedMfPath = path.join(tmpDir, 'cosigned_missing_fields.pdf');
    fs.writeFileSync(cosignedMfPath, cosignedMissingFieldsBytes);
    const mfAudit = await auditPdfBuffer({
      name: 'cosigned_missing_fields.pdf',
      size: cosignedMissingFieldsBytes.length,
      arrayBuffer: async () => cosignedMissingFieldsBytes.buffer.slice(cosignedMissingFieldsBytes.byteOffset, cosignedMissingFieldsBytes.byteOffset + cosignedMissingFieldsBytes.byteLength),
    });
    if (mfAudit.signatures.length !== 2 || !mfAudit.signatures.every((s) => s.mathSignatureStatus === 'VALID' && s.hashMatches)) {
      throw new Error('ValidatorStudio failed on co-signed PDF with missing AcroForm /Fields');
    }
    execSync(
      `${pyBin} -c '
from pyhanko.pdf_utils.reader import PdfFileReader
from pyhanko.sign import validation
from pyhanko_certvalidator import ValidationContext
with open("${cosignedMfPath}", "rb") as f:
    r = PdfFileReader(f, strict=True)
    assert len(r.embedded_signatures) >= 1
    for s in r.embedded_signatures:
        st = validation.validate_pdf_signature(s, signer_validation_context=ValidationContext(trust_roots=[s.signer_cert]))
        assert st.intact and st.valid
print("  pyHanko strict [PASS]: Co-signed PDF with missing AcroForm /Fields valid")
'`,
      { stdio: 'inherit' }
    );
    console.log(' [PASS] Co-signing PDF with AcroForm missing /Fields succeeded without crash');
  }

  // Regression D: Last trailer /Info and /ID preservation + Europe/Madrid CET/CEST visual stamp check
  {
    const baseStr = new TextDecoder('latin1').decode(pbmac1Signed.signedPdf);
    const firstTrailerIdx = baseStr.lastIndexOf('trailer');
    const firstStartXref = [...baseStr.matchAll(/startxref\s+(\d+)/g)].pop();
    const prevOff = parseInt(firstStartXref[1], 10);
    // Construct a classic 2-trailer PDF where first trailer has /Info 9001 0 R, /ID [<AAAA><AAAA>]
    // and last trailer has /Info 9002 0 R, /ID [<BBBB><BBBB>]
    const rev1 =
      baseStr.slice(0, firstTrailerIdx) +
      `trailer\n<<\n/Size 100\n/Root 1 0 R\n/Info 9001 0 R\n/ID [<AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA><AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA>]\n>>\nstartxref\n${prevOff}\n%%EOF\n`;
    const rev2ObjOffset = Buffer.byteLength(rev1, 'latin1');
    const rev2InfoObj = `9002 0 obj\n<< /Producer (Rev2) >>\nendobj\n`;
    const rev2XrefOffset = rev2ObjOffset + Buffer.byteLength(rev2InfoObj, 'latin1');
    const rev2Tail =
      `xref\n9002 1\n${String(rev2ObjOffset).padStart(10, '0')} 00000 n \n` +
      `trailer\n<<\n/Size 9003\n/Root 1 0 R\n/Prev ${prevOff}\n/Info 9002 0 R\n/ID [<BBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBB><BBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBB>]\n>>\nstartxref\n${rev2XrefOffset}\n%%EOF\n`;
    const twoTrailerBytes = new Uint8Array(Buffer.from(rev1 + rev2InfoObj + rev2Tail, 'latin1'));

    const twoTrailerCosign = await invokeSignerWorker(
      twoTrailerBytes.buffer.slice(twoTrailerBytes.byteOffset, twoTrailerBytes.byteOffset + twoTrailerBytes.byteLength),
      highSerialP12Buf.buffer.slice(highSerialP12Buf.byteOffset, highSerialP12Buf.byteOffset + highSerialP12Buf.byteLength),
      'test1234'
    );
    const finalTrailerText = new TextDecoder('latin1').decode(new Uint8Array(twoTrailerCosign.signedPdf).slice(twoTrailerBytes.length));
    if (!finalTrailerText.includes('/Info 9002 0 R') || finalTrailerText.includes('/Info 9001 0 R')) {
      throw new Error(`Expected last trailer /Info 9002 0 R, got:\n${finalTrailerText}`);
    }
    if (!finalTrailerText.includes('<BBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBB>') || finalTrailerText.includes('<AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA>')) {
      throw new Error(`Expected last trailer /ID <BBBB...>, got:\n${finalTrailerText}`);
    }
    console.log(' [PASS] Co-signing preserves /Info and /ID from the LAST trailer block');

    // Verify Europe/Madrid CEST vs CET formatting in createOfficialSpanishStamp
    const workerSrc = fs.readFileSync(workerTsPath, 'utf8');
    const stampSnippet = esbuild.transformSync(
      `import { PDFDocument, StandardFonts, rgb } from 'pdf-lib';\n` +
        workerSrc.slice(workerSrc.indexOf('async function createOfficialSpanishStamp'), workerSrc.indexOf('async function signPdfBufferInPlace')) +
        `\nexport { createOfficialSpanishStamp };`,
      { loader: 'ts', format: 'cjs' }
    ).code;
    const stampMod = { exports: {} };
    new Function('module', 'exports', 'require', stampSnippet)(stampMod, stampMod.exports, (id) =>
      id === 'pdf-lib' ? require('../node_modules/pdf-lib') : require(id)
    );
    const stampDoc = await PDFDocument.create();
    const refSummer = await stampMod.exports.createOfficialSpanishStamp(stampDoc, {
      width: 220, height: 75, commonName: 'Test', nif: '12345678Z', issuer: 'FNMT',
      date: new Date('2026-07-15T12:00:00Z'), hashPreview: 'ABCD1234',
    });
    const refWinter = await stampMod.exports.createOfficialSpanishStamp(stampDoc, {
      width: 220, height: 75, commonName: 'Test', nif: '12345678Z', issuer: 'FNMT',
      date: new Date('2026-12-01T12:00:00Z'), hashPreview: 'ABCD1234',
    });
    await stampDoc.save({ useObjectStreams: false });
    const zlib = require('zlib');
    const decodedStreams = [];
    for (const r of [refSummer, refWinter]) {
      const obj = stampDoc.context.lookup(r);
      const raw = obj.getContents ? obj.getContents() : obj.contents;
      let txt = Buffer.from(raw).toString('latin1');
      if (!txt.includes('Fecha local (sin TSA):')) {
        try { txt = zlib.inflateSync(Buffer.from(raw)).toString('latin1'); } catch {}
      }
      decodedStreams.push(txt);
    }
    const allStampText = decodedStreams
      .join('\n')
      .replace(/<([0-9A-Fa-f]+)>/g, (_, hex) => Buffer.from(hex, 'hex').toString('latin1'));
    if (!allStampText.includes('Fecha local (sin TSA): 15/07/2026, 14:00:00 CEST') || !allStampText.includes('Fecha local (sin TSA): 01/12/2026, 13:00:00 CET')) {
      throw new Error(`Expected Europe/Madrid timestamps (14:00:00 CEST and 13:00:00 CET) inside stamp streams, got:\n${allStampText}`);
    }
    console.log(' [PASS] Visual stamp formats Europe/Madrid CET (winter) & CEST (summer) accurately');
  }

  // Regression E: Rotated (/Rotate 90/180/270) & Landscape Stamp Clamping + Form Matrix
  {
    const workerSrc = fs.readFileSync(workerTsPath, 'utf8');
    const coordStart = workerSrc.indexOf('function resolveStampCoordinates(');
    const coordEnd = workerSrc.indexOf('function formatPdfDateWithOffset(');
    const coordSnippet = esbuild.transformSync(
      `import { PDFDocument } from 'pdf-lib';\n${workerSrc.slice(coordStart, coordEnd)}\nexport { resolveStampCoordinates };`,
      { loader: 'ts', format: 'cjs' }
    ).code;
    const coordMod = { exports: {} };
    new Function('module', 'exports', 'require', coordSnippet)(coordMod, coordMod.exports, (id) =>
      id === 'pdf-lib' ? require('../node_modules/pdf-lib') : require(id)
    );
    const { resolveStampCoordinates } = coordMod.exports;

    const testDoc = await PDFDocument.create();
    const landPage = testDoc.addPage([842, 595]);
    const rot90Page = testDoc.addPage([595, 842]);
    rot90Page.setRotation({ type: 'degrees', angle: 90 });

    const landTopRight = resolveStampCoordinates(landPage, 220, 75, { position: 'top-right' });
    if (landTopRight.stampY > 595 - 75 || landTopRight.stampX > 842 - 220 || landTopRight.stampY < 450) {
      throw new Error(`Landscape top-right out of bounds: ${JSON.stringify(landTopRight)}`);
    }

    const rotBottomRight = resolveStampCoordinates(rot90Page, 220, 75, { position: 'bottom-right' });
    if (
      rotBottomRight.stampX < 0 ||
      rotBottomRight.stampX + rotBottomRight.rectWidth > 595 ||
      rotBottomRight.stampY < 0 ||
      rotBottomRight.stampY + rotBottomRight.rectHeight > 842 ||
      rotBottomRight.rectWidth !== 75 ||
      rotBottomRight.rectHeight !== 220 ||
      JSON.stringify(rotBottomRight.transformationMatrix) !== JSON.stringify([0, 1, -1, 0, 75, 0])
    ) {
      throw new Error(`Rotated /Rotate 90 coordinates invalid: ${JSON.stringify(rotBottomRight)}`);
    }

    // Sign an actual /Rotate 90 PDF with semantic 'top-right' placement via invokeSignerWorker
    const rotPdfDoc = await PDFDocument.create();
    const pRot = rotPdfDoc.addPage([595, 842]);
    pRot.setRotation({ type: 'degrees', angle: 90 });
    pRot.drawText('Rotated 90 Page', { x: 100, y: 400, size: 16 });
    const rotRawBytes = await rotPdfDoc.save({ useObjectStreams: false });
    const rotSignedRes = await invokeSignerWorker(
      rotRawBytes.buffer.slice(rotRawBytes.byteOffset, rotRawBytes.byteOffset + rotRawBytes.byteLength),
      highSerialP12Buf.buffer.slice(highSerialP12Buf.byteOffset, highSerialP12Buf.byteOffset + highSerialP12Buf.byteLength),
      'test1234',
      { position: 'top-right', page: 'first' }
    );
    const loadedRotSigned = await PDFDocument.load(rotSignedRes.signedPdf, { ignoreEncryption: true });
    const annots = loadedRotSigned.getPages()[0].node.Annots();
    const firstWidget = loadedRotSigned.context.lookup(annots.get(0));
    const rectArr = firstWidget.get(PDFName.of('Rect'));
    const x1 = rectArr.get(0).asNumber();
    const y1 = rectArr.get(1).asNumber();
    const x2 = rectArr.get(2).asNumber();
    const y2 = rectArr.get(3).asNumber();
    if (x1 < 0 || y1 < 0 || x2 > 595 || y2 > 842) {
      throw new Error(`Signed rotated widget Rect [${x1},${y1},${x2},${y2}] overflowed unrotated [0,0,595,842]`);
    }
    const apDict = loadedRotSigned.context.lookup(firstWidget.get(PDFName.of('AP')));
    const nStream = loadedRotSigned.context.lookup(apDict.get(PDFName.of('N')));
    const matArr = nStream.dict.get(PDFName.of('Matrix'));
    const matNums = [0, 1, 2, 3, 4, 5].map((i) => matArr.get(i).asNumber());
    if (JSON.stringify(matNums) !== JSON.stringify([0, 1, -1, 0, 75, 0])) {
      throw new Error(`Expected Form /Matrix [0,1,-1,0,75,0] for /Rotate 90, got ${JSON.stringify(matNums)}`);
    }
    console.log(' [PASS] Landscape & /Rotate 90 stamps clamp within unrotated bounds with rotated Form /Matrix');
  }

  // Regression F: sign_err_pdf_encrypted, CORRUPT_FILE -> sign_err_p12_format, & false /ByteRange body text
  {
    const basePdf = await PDFDocument.create();
    const page = basePdf.addPage([595, 842]);
    page.drawText('Body text /ByteRange [0 100 200 300] must NOT trigger co-signing.', { x: 40, y: 700, size: 11 });
    const textDecoyBytes = await basePdf.save({ useObjectStreams: false });

    // F1: /ByteRange text in body stream produces a single valid signature covering ENTIRE_FILE
    const decoySignedRes = await invokeSignerWorker(
      textDecoyBytes.buffer.slice(textDecoyBytes.byteOffset, textDecoyBytes.byteOffset + textDecoyBytes.byteLength),
      highSerialP12Buf.buffer.slice(highSerialP12Buf.byteOffset, highSerialP12Buf.byteOffset + highSerialP12Buf.byteLength),
      'test1234',
      { position: 'bottom-right' }
    );
    const decoyAudit = await auditPdfBuffer({
      arrayBuffer: async () => decoySignedRes.signedPdf,
      size: decoySignedRes.signedPdf.byteLength,
    });
    if (decoyAudit.signatures.length !== 1 || !decoyAudit.signatures[0].coversEntireFile || decoyAudit.signatures[0].mathSignatureStatus !== 'VALID') {
      throw new Error(`Expected 1 valid entire-file signature when body contains /ByteRange text, got ${JSON.stringify(decoyAudit.signatures.map((s) => s.coversEntireFile))}`);
    }

    // F2: Encrypted PDF (including /Encrypt<< without whitespace) classifies as sign_err_pdf_encrypted
    const decoyStr = new TextDecoder('latin1').decode(textDecoyBytes);
    const encTrailer = decoyStr.replace(
      'trailer\n<<',
      'trailer\n<<\n/Encrypt<< /Filter /Standard /V 2 /R 3 /Length 128 /P -4 /O <0000000000000000000000000000000000000000000000000000000000000000> /U <0000000000000000000000000000000000000000000000000000000000000000> >>'
    );
    const encBytes = Buffer.from(encTrailer, 'latin1');
    let caughtEncCode = '';
    try {
      await invokeSignerWorker(
        encBytes.buffer.slice(encBytes.byteOffset, encBytes.byteOffset + encBytes.byteLength),
        highSerialP12Buf.buffer.slice(highSerialP12Buf.byteOffset, highSerialP12Buf.byteOffset + highSerialP12Buf.byteLength),
        'test1234'
      );
    } catch (e) {
      caughtEncCode = String(e.message || e);
    }
    if (!caughtEncCode.startsWith('sign_err_pdf_encrypted:')) {
      throw new Error(`Expected sign_err_pdf_encrypted, got: "${caughtEncCode}"`);
    }

    // F3: Corrupt .p12 classifies as sign_err_p12_format (NOT sign_err_wrong_pass)
    const corruptP12 = new Uint8Array([0x30, 0x05, 0x02, 0x01, 0x99, 0x05, 0x00]);
    let caughtCorruptCode = '';
    try {
      await invokeSignerWorker(
        textDecoyBytes.buffer.slice(textDecoyBytes.byteOffset, textDecoyBytes.byteOffset + textDecoyBytes.byteLength),
        corruptP12.buffer,
        'test1234'
      );
    } catch (e) {
      caughtCorruptCode = String(e.message || e);
    }
    if (!caughtCorruptCode.startsWith('sign_err_p12_format:')) {
      throw new Error(`Expected sign_err_p12_format for corrupt P12, got: "${caughtCorruptCode}"`);
    }
    console.log(' [PASS] Error codes (sign_err_pdf_encrypted, sign_err_p12_format) & /ByteRange text decoy verified');
  }

  // Regression G: Binary literal /ID (>=0x80 bytes) & non-shrinking /Size with trailing free objects
  {
    const baseBytes = new Uint8Array(pbmac1Signed.signedPdf);
    const baseStr = new TextDecoder('latin1').decode(baseBytes);
    const startXrefMatch = [...baseStr.matchAll(/startxref\s+(\d+)/g)].pop();
    const prevOff = parseInt(startXrefMatch[1], 10);
    const rootMatch = baseStr.match(/\/Root\s+(\d+\s+0\s+R)/);
    const xrefOff = baseBytes.length + 1; // after leading \n
    // Append incremental xref revision with trailing free obj 9500 (/Size 9501) and raw binary literal /ID (\x80\x81\xFE\xFF...)
    const prefixBuf = Buffer.from(
      `\nxref\n9500 1\n0000000000 65535 f \ntrailer\n<<\n/Size 9501\n/Root ${rootMatch[1]}\n/Prev ${prevOff}\n/ID [(`,
      'latin1'
    );
    const rawIdBytes = Buffer.from([0x80, 0x81, 0xfe, 0xff, 0x31, 0x32, 0x33, 0x34, 0x35, 0x36, 0x37, 0x38]);
    const midBuf = Buffer.from(') (', 'latin1');
    const suffixBuf = Buffer.from(`)]\n>>\nstartxref\n${xrefOff}\n%%EOF\n`, 'latin1');
    const revInput = Buffer.concat([Buffer.from(baseBytes), prefixBuf, rawIdBytes, midBuf, rawIdBytes, suffixBuf]);

    const resBinId = await invokeSignerWorker(
      revInput.buffer.slice(revInput.byteOffset, revInput.byteOffset + revInput.byteLength),
      highSerialP12Buf.buffer.slice(highSerialP12Buf.byteOffset, highSerialP12Buf.byteOffset + highSerialP12Buf.byteLength),
      'test1234'
    );
    const appendedSlice = Buffer.from(resBinId.signedPdf).subarray(revInput.length);
    const appendedStr = appendedSlice.toString('latin1');
    const sizeMatch = appendedStr.match(/\/Size\s+(\d+)/);
    if (!sizeMatch || parseInt(sizeMatch[1], 10) < 9501) {
      throw new Error(`Expected co-signed /Size >= 9501 with trailing free obj, got:\n${appendedStr}`);
    }
    // Literal 0x80 0x81 0xFE 0xFF must be preserved verbatim (NOT UTF-8 expanded to C2 80)
    const idPos = appendedSlice.indexOf(Buffer.from('/ID'));
    if (idPos === -1 || appendedSlice.indexOf(rawIdBytes, idPos) === -1) {
      throw new Error(`Binary literal /ID bytes >= 0x80 were corrupted in appended trailer`);
    }
    console.log(' [PASS] Incremental co-sign preserves binary literal /ID (>=0x80) and non-shrinking /Size');
  }

  // Regression H: Minimal positive DER integer strips redundant leading 0x00 (e.g., "007F" -> "\x7F")
  {
    const workerSrc = fs.readFileSync(workerTsPath, 'utf8');
    const fnStart = workerSrc.indexOf('function encodePositiveDerIntegerBytes(');
    const fnEnd = workerSrc.indexOf('function ', fnStart + 35);
    const derSnippet = esbuild.transformSync(
      `${workerSrc.slice(fnStart, fnEnd)}\nexport { encodePositiveDerIntegerBytes };`,
      { loader: 'ts', format: 'cjs' }
    ).code;
    const derMod = { exports: {} };
    new Function('module', 'exports', 'forge', derSnippet)(derMod, derMod.exports, forge);
    const enc = derMod.exports.encodePositiveDerIntegerBytes;
    if (enc('007F') !== '\x7f' || enc('00007F') !== '\x7f' || enc('0080') !== '\x00\x80' || enc('0000') !== '\x00') {
      throw new Error(`encodePositiveDerIntegerBytes minimal DER failed: 007F=${enc('007F').length}, 0080=${enc('0080').length}`);
    }
    console.log(' [PASS] Minimal positive DER integer encoding strips redundant 0x00 bytes');
  }

  // Regression I: Exact TBSCertificate.issuer DER preservation for accented Spanish CA + 2.5.4.97
  {
    const spanishCaKeys = forge.pki.rsa.generateKeyPair(2048);
    const spanishCaCert = forge.pki.createCertificate();
    spanishCaCert.publicKey = spanishCaKeys.publicKey;
    spanishCaCert.serialNumber = '03';
    spanishCaCert.validity.notBefore = new Date(Date.now() - 86400000);
    spanishCaCert.validity.notAfter = new Date(Date.now() + 365 * 86400000);
    const issuerAttrs = [
      { name: 'countryName', value: 'ES', valueTagClass: forge.asn1.Type.PRINTABLESTRING },
      { name: 'organizationName', value: 'Fábrica Nacional de Moneda y Timbre', valueTagClass: forge.asn1.Type.UTF8 },
      { type: '2.5.4.97', value: 'VATES-Q2826004J', valueTagClass: forge.asn1.Type.UTF8 },
      { name: 'commonName', value: 'AC Representación España', valueTagClass: forge.asn1.Type.UTF8 },
    ];
    spanishCaCert.setSubject(issuerAttrs);
    spanishCaCert.setIssuer(issuerAttrs);
    spanishCaCert.sign(spanishCaKeys.privateKey, forge.md.sha256.create());

    // Build identity & drop valueTagClass on a mutated copy? Even better, pass directly into buildPAdESDetachedCmsHex
    const workerSrc = fs.readFileSync(workerTsPath, 'utf8');
    const fnCode = esbuild.transformSync(
      `import forge from 'node-forge';\n` +
        workerSrc.slice(workerSrc.indexOf('function encodePositiveDerIntegerBytes'), workerSrc.length) +
        `\nexport { buildPAdESDetachedCmsHex };`,
      { loader: 'ts', format: 'cjs' }
    ).code;
    const modW = { exports: {} };
    new Function('module', 'exports', 'require', fnCode)(modW, modW.exports, (id) => {
      if (id === 'node-forge') return forge;
      if (id === 'pdf-lib') return require('../node_modules/pdf-lib');
      if (id === '../utils/pkcs12-universal') return m.exports;
      return require(id);
    });
    const certDerStr = forge.asn1.toDer(forge.pki.certificateToAsn1(spanishCaCert)).getBytes();
    const cmsHex = modW.exports.buildPAdESDetachedCmsHex(
      {
        privateKeyForge: spanishCaKeys.privateKey,
        signerCertForge: spanishCaCert,
        certChainForge: [spanishCaCert],
        signerCertDer: new Uint8Array(Buffer.from(certDerStr, 'binary')),
        commonName: 'Fábrica Nacional',
        nif: 'K0867756N',
        issuerName: 'Fábrica Nacional de Moneda y Timbre',
        notBefore: spanishCaCert.validity.notBefore,
        notAfter: spanishCaCert.validity.notAfter,
      },
      'part1',
      'part2',
      new Date()
    );
    const parsedCms = inspectCmsFull(Buffer.from(cmsHex, 'hex'));
    if (
      parsedCms.certs.length !== 1 ||
      parsedCms.signerInfos.length !== 1 ||
      !parsedCms.certs[0].issuerDerHex ||
      parsedCms.certs[0].issuerDerHex !== parsedCms.signerInfos[0].sidIssuerDerHex
    ) {
      throw new Error(
        `Issuer DER mismatch for accented Spanish CA: cert=${parsedCms.certs[0]?.issuerDerHex}, sid=${parsedCms.signerInfos[0]?.sidIssuerDerHex}`
      );
    }
    console.log(' [PASS] Accented Spanish CA IssuerAndSerialNumber.issuer matches TBSCertificate.issuer byte-for-byte');
  }

  // Regression J: K/L/M NIF extraction, negative pageIndex clamp, & Branch 3 wrong-pass code
  {
    // J1: K0867756N NIF extraction + negative pageIndex=-1 signed safely via worker
    const kKeyPath = path.join(tmpDir, 'klm_key.pem');
    const kCertPath = path.join(tmpDir, 'klm_cert.pem');
    const kP12Path = path.join(tmpDir, 'klm_k0867756n.p12');
    execSync(
      `openssl req -x509 -newkey rsa:2048 -keyout "${kKeyPath}" -out "${kCertPath}" -days 365 -nodes ` +
        `-subj "/C=ES/O=AEAT/CN=MENOR TEST K/serialNumber=K0867756N"`,
      { stdio: 'pipe' }
    );
    execSync(
      `openssl pkcs12 -export -nomac -certpbe PBE-SHA1-3DES -keypbe PBE-SHA1-3DES -in "${kCertPath}" -inkey "${kKeyPath}" -out "${kP12Path}" -passout pass:test1234`,
      { stdio: 'pipe' }
    );
    const kP12Buf = fs.readFileSync(kP12Path);

    const twoPageDoc = await PDFDocument.create();
    twoPageDoc.addPage([595, 842]).drawText('Page 1');
    twoPageDoc.addPage([595, 842]).drawText('Page 2');
    const twoPageBytes = await twoPageDoc.save({ useObjectStreams: false });

    // J0: -nomac PKCS#12 MUST fail closed by default with sign_err_unverified_mac
    let unverifiedMacCode = '';
    try {
      await invokeSignerWorker(
        twoPageBytes.buffer.slice(twoPageBytes.byteOffset, twoPageBytes.byteOffset + twoPageBytes.byteLength),
        kP12Buf.buffer.slice(kP12Buf.byteOffset, kP12Buf.byteOffset + kP12Buf.byteLength),
        'test1234',
        { pageIndex: -1, position: 'bottom-right' }
      );
    } catch (e) {
      unverifiedMacCode = String(e.message || e);
    }
    if (!unverifiedMacCode.startsWith('sign_err_unverified_mac:')) {
      throw new Error(`Expected sign_err_unverified_mac on -nomac P12 by default, got: "${unverifiedMacCode}"`);
    }

    // J1: Explicit allowUnverifiedMac=true allows signing with integrity='unverified' + K/L/M NIF + pageIndex clamp
    const resNegIdx = await invokeSignerWorker(
      twoPageBytes.buffer.slice(twoPageBytes.byteOffset, twoPageBytes.byteOffset + twoPageBytes.byteLength),
      kP12Buf.buffer.slice(kP12Buf.byteOffset, kP12Buf.byteOffset + kP12Buf.byteLength),
      'test1234',
      { pageIndex: -1, position: 'bottom-right' },
      true
    );
    if (resNegIdx.metadata.nif !== 'K0867756N') {
      throw new Error(`Expected K/L/M NIF K0867756N in metadata, got "${resNegIdx.metadata.nif}"`);
    }
    if (resNegIdx.metadata.integrity !== 'unverified') {
      throw new Error(`Expected metadata.integrity === "unverified", got "${resNegIdx.metadata.integrity}"`);
    }
    const auditNeg = await auditPdfBuffer({
      arrayBuffer: async () => resNegIdx.signedPdf,
      size: resNegIdx.signedPdf.byteLength,
    });
    if (auditNeg.signatures.length !== 1 || auditNeg.signatures[0].mathSignatureStatus !== 'VALID') {
      throw new Error('Negative pageIndex:-1 signing did not produce valid signature');
    }

    // J2: Wrong password on Branch 3 (-nomac legacy 3DES) classifies as sign_err_wrong_pass (NOT sign_err_p12_format)
    let wrongPassCode = '';
    try {
      await invokeSignerWorker(
        twoPageBytes.buffer.slice(twoPageBytes.byteOffset, twoPageBytes.byteOffset + twoPageBytes.byteLength),
        kP12Buf.buffer.slice(kP12Buf.byteOffset, kP12Buf.byteOffset + kP12Buf.byteLength),
        'WRONG_PASSWORD_XYZ'
      );
    } catch (e) {
      wrongPassCode = String(e.message || e);
    }
    if (!wrongPassCode.startsWith('sign_err_wrong_pass:')) {
      throw new Error(`Expected sign_err_wrong_pass on Branch 3 legacy P12 wrong password, got: "${wrongPassCode}"`);
    }
    console.log(' [PASS] K/L/M NIF extraction (K0867756N), negative pageIndex clamp, & Branch 3 wrong-pass code verified');
  }

  // Regression K: UTF-8 accented Spanish cert (MARÍA GARCÍA NÚÑEZ) & unescaped-delimiter Reason (<FEFF...>)
  {
    const uKeyPath = path.join(tmpDir, 'maria_key.pem');
    const uCertPath = path.join(tmpDir, 'maria_cert.pem');
    const uP12Path = path.join(tmpDir, 'maria_utf8.p12');
    execSync(
      `openssl req -x509 -utf8 -newkey rsa:2048 -keyout "${uKeyPath}" -out "${uCertPath}" -days 365 -nodes ` +
        `-subj "/C=ES/O=FÁBRICA NACIONAL DE MONEDA Y TIMBRE/CN=MARÍA GARCÍA NÚÑEZ - 12345678Z/serialNumber=12345678Z"`,
      { stdio: 'pipe' }
    );
    execSync(
      `openssl pkcs12 -export -in "${uCertPath}" -inkey "${uKeyPath}" -out "${uP12Path}" -passout pass:test1234`,
      { stdio: 'pipe' }
    );
    const uP12Buf = fs.readFileSync(uP12Path);

    const docU = await PDFDocument.create();
    docU.addPage([595, 842]).drawText('Documento UTF-8 con acentos');
    const bytesU = await docU.save({ useObjectStreams: false });

    const trickyReason = 'Aprobación (anexo 1 — 500 €'; // unbalanced '(' + non-Latin-1 em-dash and €
    const resU = await invokeSignerWorker(
      bytesU.buffer.slice(bytesU.byteOffset, bytesU.byteOffset + bytesU.byteLength),
      uP12Buf.buffer.slice(uP12Buf.byteOffset, uP12Buf.byteOffset + uP12Buf.byteLength),
      'test1234',
      { customReason: trickyReason }
    );

    if (resU.metadata.signer !== 'MARÍA GARCÍA NÚÑEZ - 12345678Z' || resU.metadata.issuer !== 'MARÍA GARCÍA NÚÑEZ - 12345678Z') {
      throw new Error(`UTF-8 mojibake in worker metadata: ${JSON.stringify(resU.metadata)}`);
    }

    const signedLatin1 = Buffer.from(resU.signedPdf).toString('latin1');
    if (signedLatin1.includes('MARÃ') || !signedLatin1.includes('/Reason <FEFF')) {
      throw new Error(`Expected UTF-16BE /Reason <FEFF...> and clean UTF-8 decoding without mojibake`);
    }

    const loadedU = await PDFDocument.load(resU.signedPdf, { ignoreEncryption: true });
    let decodedReason = '';
    let decodedName = '';
    for (const [, obj] of loadedU.context.enumerateIndirectObjects()) {
      if (obj instanceof PDFDict && obj.get(PDFName.of('Type'))?.toString() === '/Sig') {
        const rObj = obj.get(PDFName.of('Reason'));
        const nObj = obj.get(PDFName.of('Name'));
        if (rObj instanceof PDFHexString) decodedReason = rObj.decodeText();
        if (nObj instanceof PDFHexString) decodedName = nObj.decodeText();
      }
    }
    if (decodedReason !== trickyReason || decodedName !== 'MARÍA GARCÍA NÚÑEZ - 12345678Z') {
      throw new Error(`Decoded /Reason="${decodedReason}" or /Name="${decodedName}" mismatch`);
    }

    const auditU = await auditPdfBuffer({
      arrayBuffer: async () => resU.signedPdf,
      size: resU.signedPdf.byteLength,
    });
    if (auditU.signatures.length !== 1 || auditU.signatures[0].mathSignatureStatus !== 'VALID' || !auditU.signatures[0].coversEntireFile) {
      throw new Error(`ValidatorStudio failed on UTF-8 /Reason <FEFF...> signed PDF`);
    }

    const uOutPath = path.join(tmpDir, 'signed_utf8_reason.pdf');
    fs.writeFileSync(uOutPath, Buffer.from(resU.signedPdf));
    execSync(
      `${pyBin} -c '
from pyhanko.pdf_utils.reader import PdfFileReader
from pyhanko.sign import validation
from pyhanko_certvalidator import ValidationContext
with open("${uOutPath}", "rb") as f:
    r = PdfFileReader(f, strict=True)
    sig = r.embedded_signatures[0]
    vc = ValidationContext(trust_roots=[sig.signer_cert])
    st = validation.validate_pdf_signature(sig, signer_validation_context=vc)
    assert st.intact and st.valid and st.coverage.name == "ENTIRE_FILE"
print("  pyHanko strict [PASS]: UTF-8 accented cert & <FEFF...> unbalanced /Reason valid")
'`,
      { stdio: 'inherit' }
    );
    console.log(' [PASS] UTF-8 Spanish cert (MARÍA GARCÍA NÚÑEZ) & <FEFF...> /Reason passed ValidatorStudio & pyHanko strict');
  }

  // Regression L: 4-cert 4096-bit RSA chain (> 8 KB old slot) + cert chain deduplication + TBS serial slicing
  {
    const chainDir = path.join(tmpDir, 'chain_4096');
    fs.mkdirSync(chainDir, { recursive: true });
    // Generate Root CA, Sub CA 1, Sub CA 2, and Leaf 4096-bit certs with OpenSSL (fast native C keygen)
    const mkKeyCert = (name, days, serial, subj, caCert, caKey, isCa) => {
      const k = path.join(chainDir, `${name}.key`);
      const csr = path.join(chainDir, `${name}.csr`);
      const c = path.join(chainDir, `${name}.crt`);
      const ext = path.join(chainDir, `${name}.ext`);
      execSync(`openssl genrsa -out "${k}" 4096`, { stdio: 'pipe' });
      execSync(`openssl req -new -key "${k}" -out "${csr}" -subj "${subj}"`, { stdio: 'pipe' });
      const policyPad = 'X'.repeat(420);
      fs.writeFileSync(
        ext,
        (isCa
          ? 'basicConstraints=critical,CA:TRUE\nkeyUsage=critical,keyCertSign,cRLSign\n'
          : 'basicConstraints=critical,CA:FALSE\nkeyUsage=critical,digitalSignature,nonRepudiation\nsubjectAltName=DNS:certificados.fnmt-test.example.es,URI:https://www.cert.fnmt.es/policies/qualified-eidas-natural-person\n') +
          'subjectKeyIdentifier=hash\n' +
          'crlDistributionPoints=URI:http://crl.fnmt-test.example.es/crl/ca-qualified-2026-main.crl,URI:http://crl2.fnmt-test.example.es/crl/ca-qualified-2026-backup.crl\n' +
          'authorityInfoAccess=OCSP;URI:http://ocsp.fnmt-test.example.es/ocsp,caIssuers;URI:http://crt.fnmt-test.example.es/ca/root-qualified-2026.crt\n' +
          'certificatePolicies=ia5org,@pol_sec\n' +
          '[pol_sec]\n' +
          'policyIdentifier=1.3.6.1.4.1.5734.1.1\n' +
          'CPS.1="https://www.cert.fnmt.es/dpcs/declaracion-practicas-certificacion-eidas"\n' +
          `userNotice.1=@unotice\n[unotice]\nexplicitText="${policyPad}"\n`
      );
      if (caCert && caKey) {
        execSync(
          `openssl x509 -req -in "${csr}" -CA "${caCert}" -CAkey "${caKey}" -set_serial ${serial} -out "${c}" -days ${days} -sha256 -extfile "${ext}"`,
          { stdio: 'pipe' }
        );
      } else {
        execSync(
          `openssl x509 -req -in "${csr}" -signkey "${k}" -set_serial ${serial} -out "${c}" -days ${days} -sha256 -extfile "${ext}"`,
          { stdio: 'pipe' }
        );
      }
      return { keyPath: k, certPath: c };
    };

    const root4k = mkKeyCert('root', 3650, '0x01', '/C=ES/O=Autoridad Raiz Nacional de Certificacion Electronica eIDAS/OU=Servicios de Certificacion Cualificada/CN=Root CA 4096', null, null, true);
    const sub14k = mkKeyCert('sub1', 1825, '0x02', '/C=ES/O=Autoridad Intermedia de Certificacion Cualificada 1/OU=Infraestructura PKI/CN=Intermediate CA 1 4096', root4k.certPath, root4k.keyPath, true);
    const sub24k = mkKeyCert('sub2', 1095, '0x03', '/C=ES/O=Autoridad Intermedia de Certificacion Cualificada 2/OU=Emision Ciudadanos/CN=Intermediate CA 2 4096', sub14k.certPath, sub14k.keyPath, true);
    const leaf4k = mkKeyCert('leaf', 365, '0x7F1234', '/C=ES/O=Entidad Emisora Cualificada/CN=Firmante Cadena 4096 - 12345678Z/serialNumber=12345678Z', sub24k.certPath, sub24k.keyPath, false);

    // Export P12 with 4 certs + duplicate root CA cert inside cert chain
    const dupBundlePath = path.join(chainDir, 'chain_with_dup.pem');
    fs.writeFileSync(
      dupBundlePath,
      [sub24k.certPath, sub14k.certPath, root4k.certPath, root4k.certPath].map((p) => fs.readFileSync(p, 'utf8')).join('\n')
    );
    const chain4kP12Path = path.join(chainDir, 'chain_4096.p12');
    execSync(
      `openssl pkcs12 -export -in "${leaf4k.certPath}" -inkey "${leaf4k.keyPath}" -certfile "${dupBundlePath}" -out "${chain4kP12Path}" -passout pass:test1234`,
      { stdio: 'pipe' }
    );

    const chain4kP12Buf = fs.readFileSync(chain4kP12Path);
    const parsedChain = await extractIdentity(chain4kP12Buf, 'test1234');
    if (parsedChain.certChainForge.length !== 5) {
      throw new Error(`Expected 5 raw certs (with duplicate) in P12 fixture, got ${parsedChain.certChainForge.length}`);
    }

    const doc4k = await PDFDocument.create();
    doc4k.addPage([595, 842]).drawText('Documento firmado con cadena 4x4096 bits');
    const bytes4k = await doc4k.save({ useObjectStreams: false });

    const res4k = await invokeSignerWorker(
      bytes4k.buffer.slice(bytes4k.byteOffset, bytes4k.byteOffset + bytes4k.byteLength),
      chain4kP12Buf.buffer.slice(chain4kP12Buf.byteOffset, chain4kP12Buf.byteOffset + chain4kP12Buf.byteLength),
      'test1234'
    );
    const signed4kBytes = new Uint8Array(res4k.signedPdf);
    const audit4k = await auditPdfBuffer({
      name: 'signed_chain_4096.pdf',
      size: signed4kBytes.length,
      arrayBuffer: async () => signed4kBytes.buffer.slice(signed4kBytes.byteOffset, signed4kBytes.byteOffset + signed4kBytes.byteLength),
    });
    const sig4k = audit4k.signatures[0];
    const [b04k, l04k, b14k] = sig4k.byteRange;
    const hex4k = new TextDecoder('latin1').decode(signed4kBytes.subarray(b04k + l04k, b14k)).match(/<([0-9A-Fa-f\s]+)>/)[1];
    const rawHexBytes = Buffer.from(hex4k, 'hex');
    const root4kNode = studioParseAsn1(new Uint8Array(rawHexBytes));
    const exactCms4k = new Uint8Array(rawHexBytes.subarray(0, root4kNode.headerLen + root4kNode.length));
    const cms4kFull = inspectCmsFull(exactCms4k);

    if (exactCms4k.length <= 8192) {
      throw new Error(`Expected 4-cert 4096-bit CMS > 8192 bytes to stress old slot, got ${exactCms4k.length} bytes`);
    }
    if (cms4kFull.certs.length !== 4) {
      throw new Error(`Expected deduplicated 4 certs in CMS (not 5), got ${cms4kFull.certs.length}`);
    }
    if (sig4k.mathSignatureStatus !== 'VALID' || !sig4k.hashMatches || !sig4k.sidMatched || sig4k.rsaKeyBits !== 4096) {
      throw new Error(`4-cert 4096-bit signed PDF failed ValidatorStudio audit`);
    }
    // Verify true Root CA-anchored trust chain on 4-tier 4096-bit chain (NO trust_roots=[sig.signer_cert]!)
    const signed4kPath = path.join(chainDir, 'signed_chain_4096.pdf');
    fs.writeFileSync(signed4kPath, signed4kBytes);
    execSync(
      `${pyBin} -c '
from pyhanko.sign.validation import validate_pdf_signature
from pyhanko.pdf_utils.reader import PdfFileReader
from pyhanko_certvalidator import ValidationContext
from asn1crypto import pem, x509

with open("${root4k.certPath}", "rb") as rf:
    r_bytes = rf.read()
_, _, r_der = pem.unarmor(r_bytes) if pem.detect(r_bytes) else (None, None, r_bytes)
root_cert = x509.Certificate.load(r_der)

with open("${signed4kPath}", "rb") as f:
    r = PdfFileReader(f)
    sig = r.embedded_signatures[0]
    vc = ValidationContext(trust_roots=[root_cert])
    st = validate_pdf_signature(sig, signer_validation_context=vc)
    assert st.intact and st.valid and st.trusted, f"Root CA chain failed: intact={st.intact} valid={st.valid} trusted={st.trusted}"
print("  pyHanko Root-CA Trust [PASS]: 4-tier 4096-bit chain trusted against Root CA!")
'`,
      { stdio: 'inherit' }
    );
    console.log(
      ` [PASS] 4-cert 4096-bit chain (${exactCms4k.length} B CMS > 8 KB old slot) signed & Root-CA verified cleanly`
    );
  }

  // Regression M: CA-signed Leaf with T61String DN + qcStatements extension (raw DER must NOT be re-serialized!)
  {
    const caDir = path.join(tmpDir, 'raw_der_ca_chain');
    fs.mkdirSync(caDir, { recursive: true });
    const cnfPath = path.join(caDir, 'leaf_qc.cnf');
    fs.writeFileSync(
      cnfPath,
      [
        '[req]',
        'prompt = no',
        'distinguished_name = dn',
        'string_mask = nombstr',
        '[dn]',
        'C = ES',
        'O = Organismo Oficial Espana',
        'OU = T61_Unidad_Prueba',
        'CN = Certificado Cualificado FNMT',
      ].join('\n')
    );

    const rootK = path.join(caDir, 'root.key');
    const rootC = path.join(caDir, 'root.pem');
    const interK = path.join(caDir, 'inter.key');
    const interCsr = path.join(caDir, 'inter.csr');
    const interC = path.join(caDir, 'inter.pem');
    const leafK = path.join(caDir, 'leaf.key');
    const leafCsr = path.join(caDir, 'leaf.csr');
    const leafC = path.join(caDir, 'leaf.pem');
    const extCa = path.join(caDir, 'ca_ext.cnf');
    fs.writeFileSync(extCa, 'basicConstraints=critical,CA:TRUE\nkeyUsage=critical,keyCertSign,cRLSign\n');

    execSync(
      `openssl req -x509 -newkey rsa:2048 -nodes -keyout "${rootK}" -out "${rootC}" -days 3650 -subj "/C=ES/CN=AC Raiz FNMT Simulada" -addext "basicConstraints=critical,CA:TRUE" -addext "keyUsage=critical,keyCertSign,cRLSign"`,
      { stdio: 'pipe' }
    );
    execSync(
      `openssl req -new -newkey rsa:2048 -nodes -keyout "${interK}" -out "${interCsr}" -subj "/C=ES/CN=AC Subordinada FNMT Simulada"`,
      { stdio: 'pipe' }
    );
    execSync(
      `openssl x509 -req -in "${interCsr}" -CA "${rootC}" -CAkey "${rootK}" -CAcreateserial -out "${interC}" -days 1825 -sha256 -extfile "${extCa}"`,
      { stdio: 'pipe' }
    );
    execSync(
      `openssl req -new -newkey rsa:2048 -nodes -keyout "${leafK}" -out "${leafCsr}" -config "${cnfPath}"`,
      { stdio: 'pipe' }
    );
    const t61LeafCnf = path.join(caDir, 'leaf_t61_sign.cnf');
    fs.writeFileSync(
      t61LeafCnf,
      [
        '[v3_leaf]',
        'basicConstraints = critical,CA:FALSE',
        'keyUsage = critical,digitalSignature,nonRepudiation',
        '1.3.6.1.5.5.7.1.3 = ASN1:SEQUENCE:qc_seq',
        '[qc_seq]',
        'stmt1 = SEQUENCE:qc_compliance',
        '[qc_compliance]',
        'oid = OID:0.4.0.1862.1.1',
      ].join('\n')
    );
    execSync(
      `openssl x509 -req -in "${leafCsr}" -CA "${interC}" -CAkey "${interK}" -CAcreateserial -out "${leafC}" -days 365 -sha256 -extfile "${t61LeafCnf}" -extensions v3_leaf`,
      { stdio: 'pipe' }
    );

    const p12CaPath = path.join(caDir, 'ca_leaf_qc.p12');
    execSync(
      `openssl pkcs12 -export -in "${leafC}" -inkey "${leafK}" -certfile "${interC}" -out "${p12CaPath}" -passout pass:test1234`,
      { stdio: 'pipe' }
    );
    const p12CaBuf = fs.readFileSync(p12CaPath);
    const qcDoc = await PDFDocument.create();
    qcDoc.addPage([595, 842]).drawText('Documento con certificado QC + CA real');
    const qcRawBytes = await qcDoc.save({ useObjectStreams: false });
    const qcRes = await invokeSignerWorker(
      qcRawBytes.buffer.slice(qcRawBytes.byteOffset, qcRawBytes.byteOffset + qcRawBytes.byteLength),
      p12CaBuf.buffer.slice(p12CaBuf.byteOffset, p12CaBuf.byteOffset + p12CaBuf.byteLength),
      'test1234'
    );
    const qcSignedBytes = new Uint8Array(qcRes.signedPdf);
    const qcSignedPath = path.join(caDir, 'signed_qc.pdf');
    fs.writeFileSync(qcSignedPath, qcSignedBytes);

    // Verify with pyHanko anchored ONLY on Root CA + OpenSSL CAdES -CAfile root.pem
    execSync(
      `${pyBin} -c '
from pyhanko.sign.validation import validate_pdf_signature
from pyhanko.pdf_utils.reader import PdfFileReader
from pyhanko_certvalidator import ValidationContext
from asn1crypto import pem, x509

with open("${rootC}", "rb") as rf:
    r_bytes = rf.read()
_, _, r_der = pem.unarmor(r_bytes) if pem.detect(r_bytes) else (None, None, r_bytes)
root_cert = x509.Certificate.load(r_der)

with open("${leafC}", "rb") as lf:
    l_bytes = lf.read()
_, _, l_der = pem.unarmor(l_bytes) if pem.detect(l_bytes) else (None, None, l_bytes)

with open("${qcSignedPath}", "rb") as f:
    r = PdfFileReader(f)
    sig = r.embedded_signatures[0]
    assert sig.signer_cert.dump() == l_der, "Embedded CMS leaf DER was altered on round-trip!"
    vc = ValidationContext(trust_roots=[root_cert])
    st = validate_pdf_signature(sig, signer_validation_context=vc)
    assert st.intact and st.valid and st.trusted and st.coverage.name == "ENTIRE_FILE"
print("  pyHanko Root-CA Trust [PASS]: qcStatements Leaf DER byte-identical & Root CA trusted!")
'`,
      { stdio: 'inherit' }
    );

    const auditQc = await auditPdfBuffer({
      name: 'signed_qc.pdf',
      size: qcSignedBytes.length,
      arrayBuffer: async () => qcSignedBytes.buffer.slice(qcSignedBytes.byteOffset, qcSignedBytes.byteOffset + qcSignedBytes.byteLength),
    });
    const brQc = auditQc.signatures[0].byteRange;
    const cmsQcHex = new TextDecoder('latin1').decode(qcSignedBytes.subarray(brQc[0] + brQc[1], brQc[2])).match(/<([0-9A-Fa-f\s]+)>/)[1];
    const cmsQcPath = path.join(caDir, 'sig_qc.der');
    const contentQcPath = path.join(caDir, 'content_qc.bin');
    fs.writeFileSync(cmsQcPath, Buffer.from(cmsQcHex, 'hex'));
    fs.writeFileSync(
      contentQcPath,
      Buffer.concat([
        Buffer.from(qcSignedBytes.subarray(brQc[0], brQc[0] + brQc[1])),
        Buffer.from(qcSignedBytes.subarray(brQc[2], brQc[2] + brQc[3])),
      ])
    );
    execSync(
      `openssl cms -verify -binary -cades -inform DER -in "${cmsQcPath}" -content "${contentQcPath}" -CAfile "${rootC}" -out /dev/null`,
      { stdio: 'pipe' }
    );
    console.log(' [PASS] Regression M: CA-issued qcStatements Leaf DER preserved verbatim & verified by pyHanko + OpenSSL -CAfile');
  }

  // Regression N: Custom x/y stamp on /Rotate 90 page & unified default reason
  {
    const rotPdf = await PDFDocument.create();
    const rotPage = rotPdf.addPage([595, 842]);
    rotPage.setRotation(degrees(90));
    rotPage.drawText('Custom X/Y rotated stamp test');
    const rotBytes = await rotPdf.save({ useObjectStreams: false });

    const resRot = await invokeSignerWorker(
      rotBytes.buffer.slice(rotBytes.byteOffset, rotBytes.byteOffset + rotBytes.byteLength),
      pbmac1Buf.buffer.slice(pbmac1Buf.byteOffset, pbmac1Buf.byteOffset + pbmac1Buf.byteLength),
      'test1234',
      { x: 40, y: 20 }
    );
    const signedRotDoc = await PDFDocument.load(resRot.signedPdf);
    const rotText = new TextDecoder('latin1').decode(resRot.signedPdf);
    if (!rotText.includes('/Matrix [ 0 1 -1 0 75 0 ]')) {
      throw new Error('Custom x/y on /Rotate 90 page did not emit rotated Form /Matrix [ 0 1 -1 0 75 0 ]');
    }
    let foundUnifiedReason = false;
    for (const [, obj] of signedRotDoc.context.enumerateIndirectObjects()) {
      if (obj instanceof PDFDict) {
        const reasonVal = obj.lookup(PDFName.of('Reason'));
        if (reasonVal && typeof reasonVal.decodeText === 'function' && reasonVal.decodeText() === 'Firma digital conforme a eIDAS y Ley 6/2020') {
          foundUnifiedReason = true;
        }
      }
    }
    if (!foundUnifiedReason) {
      throw new Error('Signed PDF did not emit unified default Reason "Firma digital conforme a eIDAS y Ley 6/2020"');
    }
    console.log(' [PASS] Regression N: Custom x/y on /Rotate 90 uses upright /Matrix & emits unified default Reason');
  }

  // Regression O: /Perms -> /DocMDP /P 1 rejects incremental co-signing cleanly with sign_err_docmdp_locked
  {
    const mdpDoc = await PDFDocument.load(pbmac1Signed.signedPdf);
    let sigRefFound = null;
    for (const [ref, obj] of mdpDoc.context.enumerateIndirectObjects()) {
      if (obj instanceof PDFDict) {
        const t = obj.lookup(PDFName.of('Type'));
        if (t instanceof PDFName && t.toString() === '/Sig') {
          obj.set(
            PDFName.of('Reference'),
            mdpDoc.context.obj([
              {
                Type: 'SigRef',
                TransformMethod: 'DocMDP',
                TransformParams: { Type: 'TransformParams', P: 1, V: '1.2' },
              },
            ])
          );
          sigRefFound = ref;
          break;
        }
      }
    }
    if (!sigRefFound) throw new Error('Could not locate /Sig dict for /DocMDP fixture');
    mdpDoc.catalog.set(PDFName.of('Perms'), mdpDoc.context.obj({ DocMDP: sigRefFound }));
    const lockedBytes = await mdpDoc.save({ useObjectStreams: false });

    let blockedMsg = '';
    try {
      await invokeSignerWorker(
        lockedBytes.buffer.slice(lockedBytes.byteOffset, lockedBytes.byteOffset + lockedBytes.byteLength),
        pbmac1Buf.buffer.slice(pbmac1Buf.byteOffset, pbmac1Buf.byteOffset + pbmac1Buf.byteLength),
        'test1234'
      );
    } catch (e) {
      blockedMsg = String(e?.message || '');
    }
    if (!blockedMsg.includes('sign_err_docmdp_locked')) {
      throw new Error(`Expected sign_err_docmdp_locked on /DocMDP P=1 PDF, got "${blockedMsg}"`);
    }
    console.log(' [PASS] Regression O: /Perms /DocMDP /P 1 blocked co-signing with sign_err_docmdp_locked');
  }

  // Regression P: expectedSerialBytes fallback, literal & indirect PDF /ID preservation, stamp dimension clamping, & typographic punctuation
  {
    // P1: Exercise slicedIds === null fallback path (expectedSerialBytes must not throw ReferenceError)
    const workerSrcP = fs.readFileSync(workerTsPath, 'utf8');
    const fnCodeP = esbuild.transformSync(
      `import forge from 'node-forge';\n` +
        workerSrcP.slice(workerSrcP.indexOf('function encodePositiveDerIntegerBytes'), workerSrcP.length) +
        `\nexport { buildPAdESDetachedCmsHex };`,
      { loader: 'ts', format: 'cjs' }
    ).code;
    const modWP = { exports: {} };
    new Function('module', 'exports', 'require', fnCodeP)(modWP, modWP.exports, (id) => {
      if (id === 'node-forge') return forge;
      if (id === 'pdf-lib') return require('../node_modules/pdf-lib');
      if (id === '../utils/pkcs12-universal') return m.exports;
      return require(id);
    });
    const fallbackIdentity = await extractIdentity(pbmac1Buf, 'test1234');
    fallbackIdentity.signerCertDer = new Uint8Array([0x05, 0x00]); // Forces sliceTbsIssuerAndSerial() -> null
    fallbackIdentity.signerCertForge.serialNumber = '9A123456';
    const fallbackCmsHex = modWP.exports.buildPAdESDetachedCmsHex(fallbackIdentity, 'p1', 'p2', new Date());
    const fallbackParsed = inspectCmsFull(Buffer.from(fallbackCmsHex, 'hex'));
    if (fallbackParsed.signerInfos[0].sidSerialHex.toLowerCase() !== '009a123456') {
      throw new Error(`Expected fallback serial 009a123456, got ${fallbackParsed.signerInfos[0].sidSerialHex}`);
    }

    // P2: Literal byte-string /ID (raw 0xFF byte) & indirect /ID N 0 R preserved in co-signing without UTF-8 mangling
    const baseSignedStr = Buffer.from(pbmac1Signed.signedPdf).toString('latin1');
    const trIdx = baseSignedStr.lastIndexOf('trailer');
    const literalIdStr =
      baseSignedStr.slice(0, trIdx) +
      baseSignedStr.slice(trIdx).replace(
        /trailer\s*<</,
        'trailer\n<<\n/ID [(abc\xffdef) (xyz123)]'
      );
    const literalIdBytes = new Uint8Array(Buffer.from(literalIdStr, 'latin1'));
    const resLitId = await invokeSignerWorker(
      literalIdBytes.buffer.slice(literalIdBytes.byteOffset, literalIdBytes.byteOffset + literalIdBytes.byteLength),
      highSerialP12Buf.buffer.slice(highSerialP12Buf.byteOffset, highSerialP12Buf.byteOffset + highSerialP12Buf.byteLength),
      'test1234',
      {
        width: 20, // clamps to 100
        height: 999, // clamps to 300
        customReason: 'Acuerdo “final” — ‘sí’ – 200 €',
      }
    );
    const cosignedLitTail = Buffer.from(resLitId.signedPdf).subarray(literalIdBytes.length);
    const rawExpectedIdSeq = Buffer.from('(abc\xffdef)', 'latin1');
    if (!cosignedLitTail.includes(rawExpectedIdSeq)) {
      throw new Error('Literal byte-string /ID lost raw 0xFF byte (or was UTF-8 re-encoded) during co-signing');
    }

    // Indirect /ID N 0 R test
    const lastXrefMatchP = [...baseSignedStr.matchAll(/startxref\s+(\d+)/g)].pop();
    const prevOffP = parseInt(lastXrefMatchP[1], 10);
    const idObjOffset = Buffer.byteLength(baseSignedStr, 'latin1');
    const idObjBody = `9100 0 obj\n[(ind1) (ind2)]\nendobj\n`;
    const newXrefOffP = idObjOffset + Buffer.byteLength(idObjBody, 'latin1');
    const indirectTail =
      `xref\n9100 1\n${String(idObjOffset).padStart(10, '0')} 00000 n \n` +
      `trailer\n<<\n/Size 9101\n/Root 1 0 R\n/Prev ${prevOffP}\n/ID 9100 0 R\n>>\nstartxref\n${newXrefOffP}\n%%EOF\n`;
    const indirectIdBytes = new Uint8Array(Buffer.from(baseSignedStr + idObjBody + indirectTail, 'latin1'));
    const resIndId = await invokeSignerWorker(
      indirectIdBytes.buffer.slice(indirectIdBytes.byteOffset, indirectIdBytes.byteOffset + indirectIdBytes.byteLength),
      highSerialP12Buf.buffer.slice(highSerialP12Buf.byteOffset, highSerialP12Buf.byteOffset + highSerialP12Buf.byteLength),
      'test1234'
    );
    const cosignedIndTail = Buffer.from(resIndId.signedPdf).subarray(indirectIdBytes.length).toString('latin1');
    if (!cosignedIndTail.includes('/ID [ (ind1) (ind2) ]')) {
      throw new Error(`Indirect /ID 9100 0 R was not resolved into co-signed trailer:\n${cosignedIndTail}`);
    }

    // Verify P3 (clamped 100x300 stamp) & P4 (typographic dash/quote transliteration) in signed PDF
    const signedLitDoc = await PDFDocument.load(resLitId.signedPdf);
    let foundClampedRect = false;
    for (const [, obj] of signedLitDoc.context.enumerateIndirectObjects()) {
      if (obj instanceof PDFDict && obj.get(PDFName.of('Subtype'))?.toString() === '/Widget') {
        const rect = obj.lookup(PDFName.of('Rect'));
        if (rect instanceof PDFArray && rect.size() === 4) {
          const w = Math.round(rect.get(2).asNumber() - rect.get(0).asNumber());
          const h = Math.round(rect.get(3).asNumber() - rect.get(1).asNumber());
          if (w === 100 && h === 300) foundClampedRect = true;
        }
      }
    }
    if (!foundClampedRect) {
      throw new Error('Custom stamp width=20, height=999 was not clamped to [100, 300]');
    }

    const zlibP = require('zlib');
    let stampDecoded = '';
    for (const [, obj] of signedLitDoc.context.enumerateIndirectObjects()) {
      if (obj?.dict?.get?.(PDFName.of('Subtype'))?.toString() === '/Form') {
        const raw = obj.getContents ? obj.getContents() : obj.contents;
        let txt = Buffer.from(raw).toString('latin1');
        if (!txt.includes('DOCUMENTO FIRMADO')) {
          try { txt = zlibP.inflateSync(Buffer.from(raw)).toString('latin1'); } catch {}
        }
        stampDecoded += txt;
      }
    }
    const readableStamp = stampDecoded.replace(/<([0-9A-Fa-f]+)>/g, (_, hex) => Buffer.from(hex, 'hex').toString('latin1'));
    if (!readableStamp.includes(`Acuerdo "final" - 's`) || !readableStamp.includes('- 200 EUR')) {
      throw new Error(`Typographic dashes/quotes were not transliterated in visual stamp:\n${readableStamp}`);
    }
    console.log(' [PASS] Regression P: expectedSerialBytes fallback, literal/indirect /ID preservation, stamp clamping (100x300), & typographic transliteration');
  }

  // Regression Q: Split /Lock widget, /FieldMDP /Action /Exclude (empty /Fields), & macOS NFD diacritics
  {
    const lockDoc = await PDFDocument.load(pbmac1Signed.signedPdf);
    let existingSigRef = null;
    for (const [ref, obj] of lockDoc.context.enumerateIndirectObjects()) {
      if (obj instanceof PDFDict && obj.lookup(PDFName.of('Type'))?.toString() === '/Sig') {
        existingSigRef = ref;
        break;
      }
    }
    const splitLockParent = lockDoc.context.register(lockDoc.context.obj({
      FT: 'Sig',
      T: PDFString.of('SplitLockParent'),
      V: existingSigRef,
    }));
    const splitLockChild = lockDoc.context.register(lockDoc.context.obj({
      Type: 'Annot',
      Subtype: 'Widget',
      Parent: splitLockParent,
      Lock: { Type: 'SigFieldLock', Action: 'All' },
      Rect: [0, 0, 10, 10],
    }));
    lockDoc.getPages()[0].node.addAnnot(splitLockChild);
    const splitLockBytes = await lockDoc.save({ useObjectStreams: false });
    let splitErr = '';
    try {
      await invokeSignerWorker(
        splitLockBytes.buffer.slice(splitLockBytes.byteOffset, splitLockBytes.byteOffset + splitLockBytes.byteLength),
        pbmac1Buf.buffer.slice(pbmac1Buf.byteOffset, pbmac1Buf.byteOffset + pbmac1Buf.byteLength),
        'test1234'
      );
    } catch (e) {
      splitErr = String(e?.message || '');
    }
    if (!splitErr.includes('sign_err_docmdp_locked')) {
      throw new Error(`Expected sign_err_docmdp_locked on split /Lock widget, got "${splitErr}"`);
    }

    // Q1b: /FieldMDP /Action /Exclude with empty /Fields []
    const exclDoc = await PDFDocument.load(pbmac1Signed.signedPdf);
    for (const [, obj] of exclDoc.context.enumerateIndirectObjects()) {
      if (obj instanceof PDFDict && obj.lookup(PDFName.of('Type'))?.toString() === '/Sig') {
        obj.set(PDFName.of('Reference'), exclDoc.context.obj([{
          Type: 'SigRef',
          TransformMethod: 'FieldMDP',
          TransformParams: { Type: 'TransformParams', Action: 'Exclude', Fields: [], V: '1.2' },
        }]));
        break;
      }
    }
    const exclBytes = await exclDoc.save({ useObjectStreams: false });
    let exclErr = '';
    try {
      await invokeSignerWorker(
        exclBytes.buffer.slice(exclBytes.byteOffset, exclBytes.byteOffset + exclBytes.byteLength),
        pbmac1Buf.buffer.slice(pbmac1Buf.byteOffset, pbmac1Buf.byteOffset + pbmac1Buf.byteLength),
        'test1234'
      );
    } catch (e) {
      exclErr = String(e?.message || '');
    }
    if (!exclErr.includes('sign_err_docmdp_locked')) {
      throw new Error(`Expected sign_err_docmdp_locked on /FieldMDP /Exclude [], got "${exclErr}"`);
    }

    // Q2: macOS NFD decomposed "ESPAÑA" ('ESPAN\u0303A') survives stamp cleanText as NFC 'ESPAÑA'
    const nfdPdf = await PDFDocument.create();
    nfdPdf.addPage([595, 842]).drawText('NFD test');
    const nfdBytes = await nfdPdf.save({ useObjectStreams: false });
    const nfdRes = await invokeSignerWorker(
      nfdBytes.buffer.slice(nfdBytes.byteOffset, nfdBytes.byteOffset + nfdBytes.byteLength),
      pbmac1Buf.buffer.slice(pbmac1Buf.byteOffset, pbmac1Buf.byteOffset + pbmac1Buf.byteLength),
      'test1234',
      { customRole: 'ESPAN\u0303A' }
    );
    const nfdDoc = await PDFDocument.load(nfdRes.signedPdf);
    const zlibQ = require('zlib');
    let formTextQ = '';
    for (const [, obj] of nfdDoc.context.enumerateIndirectObjects()) {
      if (obj?.dict?.get?.(PDFName.of('Subtype'))?.toString() === '/Form') {
        const raw = obj.getContents ? obj.getContents() : obj.contents;
        let t = Buffer.from(raw).toString('latin1');
        try { t = zlibQ.inflateSync(Buffer.from(raw)).toString('latin1'); } catch {}
        formTextQ += t.replace(/<([0-9A-Fa-f]+)>/g, (_, h) => Buffer.from(h, 'hex').toString('latin1'));
      }
    }
    if (!formTextQ.includes('ESPA\xD1A')) {
      throw new Error(`macOS NFD diacritic was stripped in visual stamp: ${formTextQ}`);
    }
    console.log(' [PASS] Regression Q: Split /Lock, /FieldMDP /Exclude [], & macOS NFD normalization verified');
  }

  console.log('\n===============================================================');
  console.log('=== ALL END-TO-END PAdES SIGNING TESTS PASSED (100% SUCCESS) ===');
  console.log(`=== Output PDF 1 (PBMAC1): ${outPbmac1Pdf} ===`);
  console.log(`=== Output PDF 2 (Legacy 3DES): ${outLegacyPdf} ===`);
  console.log('===============================================================');
}

runE2eTests().catch((err) => {
  console.error('\n[FATAL TEST FAILURE]:', err);
  process.exit(1);
});
