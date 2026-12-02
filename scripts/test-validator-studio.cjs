#!/usr/bin/env node
/**
 * ValidatorStudio Comprehensive Verification & Cryptographic Negative Test Suite
 * 
 * Verifies that the client-side auditPdfBuffer() logic from ValidatorStudio.astro:
 *  1. Correctly verifies positive signed PDFs (PBMAC1, Legacy 3DES, AutoFirma, EU DSS)
 *     with mathematical RSA verification (WebCrypto), sid cert binding, PAdES detection,
 *     and ETSI ESSCertIDv2 certificate hash binding.
 *  2. Handles Multi-Signature / Incremental Saves without false-red warnings on co-signed PDFs.
 *  3. Verifies official external negative fixtures from EU DSS and Spanish Government (@firma).
 *  4. Enforces the complete Negative Cryptographic Attack Matrix:
 *     - T1: Bit-flipped RSA signature value (mathSignatureStatus === "INVALID")
 *     - T2: Tampered signingTime in signedAttrs (mathSignatureStatus === "INVALID")
 *     - T3: Tampered document content in ByteRange (hashMatches === false)
 *     - T4: Certificate substitution attack (certSubstitutionDetected === true)
 *     - T5: ByteRange gap injection / wrapping attack (gapIntegrityValid === false)
 *     - T6: Graceful handling of unsupported algorithms (RSA-PSS) without false corruption flag
 *  5. Executes independent pyHanko audit on output files.
 */
const fs = require('fs');
const path = require('path');
const { execSync } = require('child_process');
const { webcrypto } = require('crypto');
globalThis.crypto = webcrypto;
const forge = require('../node_modules/node-forge');

// Load ValidatorStudio functions directly from component source
const studioPath = path.join(__dirname, '../src/components/ValidatorStudio.astro');
const studioCode = fs.readFileSync(studioPath, 'utf8');

const scriptStart = studioCode.indexOf('<script>');
const scriptEnd = studioCode.indexOf('</script>');
const scriptContent = studioCode.slice(scriptStart + 8, scriptEnd);

const esbuild = require('../node_modules/esbuild');

// Extract pure cryptographic analysis functions (before DOM manipulation)
const cutoffIdx = scriptContent.indexOf('// Referencias del DOM');
const pureFunctionsCode = scriptContent.slice(0, cutoffIdx).replace(/import\s+[^;]+;/g, '');

const jsTranspiled = esbuild.transformSync(pureFunctionsCode, { loader: 'ts', format: 'cjs' }).code;

const scriptToRun = `
  const trackEvent = () => {};
  ${jsTranspiled}
  
  module.exports = {
    auditPdfBuffer,
    inspectPkcs7Cms,
    inspectCmsFull,
    parseAsn1,
    encodeNodeAsDer,
    decodeAsn1Time,
    hexToBytes,
    toHex,
    decodeOid
  };
`;

const m = { exports: {} };
const fn = new Function('module', 'exports', 'require', 'globalThis', scriptToRun);
fn(m, m.exports, require, globalThis);

const { auditPdfBuffer, inspectCmsFull, hexToBytes, parseAsn1, encodeNodeAsDer, decodeAsn1Time, toHex, decodeOid } = m.exports;

let totalAssertions = 0;
let passedAssertions = 0;

function assert(condition, message) {
  totalAssertions++;
  if (!condition) {
    console.error(`  ❌ ASSERTION FAILED: ${message}`);
    throw new Error(`Assertion failed: ${message}`);
  }
  passedAssertions++;
  console.log(`  ✅ ${message}`);
}

async function auditBuffer(buf, label) {
  const mockFile = {
    name: label,
    size: buf.length,
    arrayBuffer: async () => buf.buffer.slice(buf.byteOffset, buf.byteOffset + buf.byteLength),
  };
  return await auditPdfBuffer(mockFile);
}

async function runPositiveTest(filePath, label, expected = {}) {
  console.log(`\n===============================================================`);
  console.log(`[POSITIVE TEST] ${label}`);
  console.log(`===============================================================`);

  if (!fs.existsSync(filePath)) {
    throw new Error(`Fixture file not found: ${filePath}`);
  }

  const buf = fs.readFileSync(filePath);
  const result = await auditBuffer(buf, label);

  console.log(`  Signatures detected: ${result.signatures.length}`);
  assert(result.signatures.length > 0, `At least 1 signature detected in ${label}`);

  for (const sig of result.signatures) {
    console.log(`  - Signature #${sig.index}:`);
    console.log(`    ByteRange: [${sig.byteRange.join(', ')}]`);
    console.log(`    Gap Integrity Valid: ${sig.gapIntegrityValid}`);
    console.log(`    Covers Entire File: ${sig.coversEntireFile}`);
    console.log(`    Digest Algorithm: ${sig.signerInfo?.digestAlgorithm}`);
    console.log(`    Hash Matches: ${sig.hashMatches}`);
    console.log(`    Math Status: ${sig.mathSignatureStatus} (${sig.sigAlgorithmLabel})`);
    console.log(`    SID Cert Matched: ${sig.sidMatched}`);
    console.log(`    ESSCertIDv2 Hash Matched: ${sig.certHashMatches}`);
    console.log(`    Signer CN: "${sig.cmsInfo?.subject?.CN || 'N/A'}"`);

    assert(sig.rangeValidBounds === true, `Signature #${sig.index} ByteRange is within file bounds`);
    assert(sig.gapIntegrityValid === true, `Signature #${sig.index} ByteRange gap is clean (/Contents hex only)`);
    assert(sig.hashMatches === true, `Signature #${sig.index} hash matches messageDigest`);
    assert(sig.mathSignatureStatus === 'VALID', `Signature #${sig.index} mathematical verification succeeds (mathSignatureStatus === "VALID")`);
    assert(sig.sidMatched === true, `Signature #${sig.index} certificate matched via SignerIdentifier (sid)`);

    if (expected.digestAlgorithm) {
      assert(sig.signerInfo?.digestAlgorithm === expected.digestAlgorithm, `Signature #${sig.index} uses ${expected.digestAlgorithm}`);
    }
    if (expected.isSha1 !== undefined) {
      assert(sig.isSha1 === expected.isSha1, `Signature #${sig.index} isSha1 matches expected (${expected.isSha1})`);
    }
    if (expected.requireCertHashMatch) {
      assert(sig.certHashMatches === true, `Signature #${sig.index} certificate raw DER hash matches ESSCertIDv2 certHash`);
    }
  }
}

async function runMultiSigTest(filePath, label) {
  console.log(`\n===============================================================`);
  console.log(`[MULTI-SIGNATURE TEST] ${label}`);
  console.log(`===============================================================`);

  const buf = fs.readFileSync(filePath);
  const result = await auditBuffer(buf, label);

  console.log(`  Signatures detected: ${result.signatures.length}`);
  assert(result.signatures.length >= 2, `Multiple signatures detected (${result.signatures.length})`);

  const latestSig = result.signatures[result.signatures.length - 1];
  const hasTrailingData = (latestSig.byteRange[2] + latestSig.byteRange[3] < buf.length);
  assert(hasTrailingData === false, 'Latest signature covers the file; no false trailing-data flag on valid multi-sig document');

  for (let i = 0; i < result.signatures.length; i++) {
    const sig = result.signatures[i];
    assert(sig.hashMatches === true, `Signature #${sig.index} ByteRange hash matches messageDigest`);
    assert(sig.certSubstitutionDetected === false, `Signature #${sig.index} does not falsely trigger cert substitution`);
    if (sig.isLatestSignature) {
      assert(sig.coversEntireFile === true, `Final signature #${sig.index} covers entire file`);
    } else {
      assert(sig.isHistoricalRevision === true, `Intermediate signature #${sig.index} correctly identified as historical revision`);
      assert(sig.isEnclosedBySubsequent === true, `Intermediate signature #${sig.index} correctly enclosed by subsequent signature`);
    }
  }
}

async function runNegativeFixture(filePath, label, expectedFailures = {}) {
  console.log(`\n===============================================================`);
  console.log(`[NEGATIVE FIXTURE TEST] ${label}`);
  console.log(`===============================================================`);

  const buf = fs.readFileSync(filePath);
  const result = await auditBuffer(buf, label);

  console.log(`  Signatures detected: ${result.signatures.length}`);
  assert(result.signatures.length > 0, `Signature structure detected for negative audit`);

  const latestSig = result.signatures[result.signatures.length - 1];
  const hasTrailingData = (latestSig.byteRange[2] + latestSig.byteRange[3] < buf.length);

  if (expectedFailures.hasTrailingData) {
    assert(hasTrailingData === true, 'Correctly detected unauthenticated trailing data / shadow revision at end of file');
  }

  for (const sig of result.signatures) {
    if (expectedFailures.hashMatches === false) {
      assert(sig.hashMatches === false, `Correctly detected document content tampering (hashMatches === false) on signature #${sig.index}`);
    }
  }
}

async function runNegativeAttackMatrix() {
  console.log(`\n===============================================================`);
  console.log(`[NEGATIVE ATTACK MATRIX] Cryptographic Tamper & Attack Vectors`);
  console.log(`===============================================================`);

  const originalPath = '/tmp/pades_e2e_test/signed_pbmac1.pdf';
  const originalBuf = fs.readFileSync(originalPath);
  const latin1 = originalBuf.toString('latin1');
  const match = latin1.match(/\/ByteRange\s*\[\s*(\d+)\s+(\d+)\s+(\d+)\s+(\d+)\s*\]/);
  const [_, b0, l0, b1, l1] = match.map(Number);
  const hexSlice = latin1.slice(b0 + l0, b1).match(/<([0-9A-Fa-f\s]+)>/)[1];
  const cmsBytes = hexToBytes(hexSlice);

  // T1: Bit-flip inside RSA signature value in CMS
  console.log(`\n--- [T1 Attack Vector] Bit-flipped RSA Signature Value ---`);
  const t1Der = new Uint8Array(cmsBytes);
  t1Der[t1Der.length - 100] ^= 0x01;
  const t1Hex = toHex(t1Der) + '0'.repeat(hexSlice.length - t1Der.length * 2);
  const t1Buf = Buffer.concat([
    originalBuf.slice(0, b0 + l0),
    Buffer.from('<' + t1Hex + '>'),
    originalBuf.slice(b1)
  ]);
  if (!fs.existsSync('/tmp/tamper_tests')) fs.mkdirSync('/tmp/tamper_tests', { recursive: true });
  fs.writeFileSync('/tmp/tamper_tests/tamper_sig_pbmac1.pdf', t1Buf);

  const t1Res = await auditBuffer(t1Buf, 'T1 Tampered RSA Signature');
  assert(t1Res.signatures[0].mathSignatureStatus === 'INVALID', 'T1: WebCrypto correctly marks tampered RSA signature as INVALID');

  // T2: Tamper signedAttrs (Authenticated Attributes) Attack Vector
  console.log(`\n--- [T2 Attack Vector] Tampered Attribute in signedAttrs ---`);
  const t2Der = new Uint8Array(cmsBytes);
  // Find taggedAttrs [0xa0] inside SignerInfo and mutate an attribute byte inside it
  const cmsAsn1 = parseAsn1(t2Der);
  let mutated = false;
  function mutateSignedAttrs(node) {
    if (node.tag === 0xa0 && node.children && node.children.length >= 2) {
      t2Der[node.valueStart + 5] ^= 0x01;
      mutated = true;
      return;
    }
    if (node.children) {
      for (const ch of node.children) {
        if (!mutated) mutateSignedAttrs(ch);
      }
    }
  }
  mutateSignedAttrs(cmsAsn1);
  const t2Hex = toHex(t2Der) + '0'.repeat(hexSlice.length - t2Der.length * 2);
  const t2Buf = Buffer.concat([
    originalBuf.slice(0, b0 + l0),
    Buffer.from('<' + t2Hex + '>'),
    originalBuf.slice(b1)
  ]);
  if (!fs.existsSync('/tmp/tamper_tests')) fs.mkdirSync('/tmp/tamper_tests', { recursive: true });
  fs.writeFileSync('/tmp/tamper_tests/tamper_time_pbmac1.pdf', t2Buf);

  const t2Res = await auditBuffer(t2Buf, 'T2 Tampered signedAttrs');
  assert(t2Res.signatures[0].mathSignatureStatus === 'INVALID', 'T2: Mutating attribute inside signedAttrs breaks signature verification (INVALID)');

  // T3: Tamper document content in ByteRange
  console.log(`\n--- [T3 Attack Vector] Tampered Document Content Inside ByteRange ---`);
  const t3Buf = Buffer.from(originalBuf);
  t3Buf[10] ^= 0x01; // mutate a byte in the signed PDF header
  fs.writeFileSync('/tmp/tamper_tests/tamper_content_pbmac1.pdf', t3Buf);
  const t3Res = await auditBuffer(t3Buf, 'T3 Tampered Content');
  assert(t3Res.signatures[0].hashMatches === false, 'T3: Tampered PDF content correctly caught by ByteRange hash mismatch');

  // T4: Clean Single-Variable Certificate-Substitution Attack (Item 5)
  console.log(`\n--- [T4 Attack Vector] Clean Certificate Substitution (Attacker Cert B + Victim Cert A ESSCertIDv2) ---`);
  const pki = forge.pki;

  // 1. Victim Cert A
  const keysA = pki.rsa.generateKeyPair(2048);
  const certA = pki.createCertificate();
  certA.publicKey = keysA.publicKey;
  certA.serialNumber = '01';
  certA.validity.notBefore = new Date(Date.now() - 86400000);
  certA.validity.notAfter = new Date(Date.now() + 365 * 86400000);
  certA.setSubject([{ name: 'commonName', value: 'Victim Citizen A' }]);
  certA.setIssuer([{ name: 'commonName', value: 'FNMT-RCM' }]);
  certA.sign(keysA.privateKey, forge.md.sha256.create());
  const certADer = forge.asn1.toDer(pki.certificateToAsn1(certA)).getBytes();
  const mdA = forge.md.sha256.create();
  mdA.update(certADer);
  const certAHashBytes = mdA.digest().getBytes();

  // 2. Attacker Cert B (uncompromised ASN.1, valid dates, valid RSA-2048 keypair)
  const keysB = pki.rsa.generateKeyPair(2048);
  const certB = pki.createCertificate();
  certB.publicKey = keysB.publicKey;
  certB.serialNumber = '02';
  certB.validity.notBefore = new Date(Date.now() - 86400000);
  certB.validity.notAfter = new Date(Date.now() + 365 * 86400000);
  certB.setSubject([{ name: 'commonName', value: 'Attacker B' }]);
  certB.setIssuer([{ name: 'commonName', value: 'FNMT-RCM' }]);
  certB.sign(keysB.privateKey, forge.md.sha256.create());

  // 3. Document bytes in original ByteRange: originalBuf[0..l0] + originalBuf[b1..b1+l1]
  const signedDocBytes = Buffer.concat([originalBuf.slice(0, l0), originalBuf.slice(b1, b1 + l1)]);

  // 4. Create CMS container signed by Attacker B over signedDocBytes
  const p7Sub = forge.pkcs7.createSignedData();
  p7Sub.content = forge.util.createBuffer(signedDocBytes.toString('binary'));
  p7Sub.addCertificate(certB);
  p7Sub.addSigner({
    key: keysB.privateKey,
    certificate: certB,
    digestAlgorithm: forge.pki.oids.sha256,
    authenticatedAttributes: [
      { type: forge.pki.oids.contentType, value: forge.pki.oids.data },
      { type: forge.pki.oids.messageDigest }
    ]
  });
  p7Sub.sign({ detached: true });

  // 5. Inject ESSCertIDv2 containing Victim Cert A's hash into Attacker's signedAttrs
  const scv2SubAsn1 = forge.asn1.create(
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
                    forge.asn1.Type.SEQUENCE,
                    true,
                    [
                      forge.asn1.create(
                        forge.asn1.Class.UNIVERSAL,
                        forge.asn1.Type.OCTETSTRING,
                        false,
                        certAHashBytes
                      )
                    ]
                  )
                ]
              )
            ]
          )
        ]
      )
    ]
  );
  const signerSub = p7Sub.signers[0];
  signerSub.authenticatedAttributesAsn1.value.push(scv2SubAsn1);
  signerSub.authenticatedAttributesAsn1.value.sort((a, b) => {
    const derA = forge.asn1.toDer(a).getBytes();
    const derB = forge.asn1.toDer(b).getBytes();
    return derA < derB ? -1 : derA > derB ? 1 : 0;
  });

  // 6. Attacker B signs the complete signedAttrs SET with Attacker Key B
  const attrsSetSub = forge.asn1.create(
    forge.asn1.Class.UNIVERSAL,
    forge.asn1.Type.SET,
    true,
    signerSub.authenticatedAttributesAsn1.value
  );
  const attrsDerSub = forge.asn1.toDer(attrsSetSub).getBytes();
  const mdSub = forge.md.sha256.create();
  mdSub.update(attrsDerSub, 'raw');
  signerSub.signature = keysB.privateKey.sign(mdSub);

  // Rebuild signerInfos with updated authenticatedAttributes and signature
  p7Sub.signerInfos = [
    forge.asn1.create(forge.asn1.Class.UNIVERSAL, forge.asn1.Type.SEQUENCE, true, [
      forge.asn1.create(
        forge.asn1.Class.UNIVERSAL,
        forge.asn1.Type.INTEGER,
        false,
        forge.asn1.integerToDer(signerSub.version).getBytes()
      ),
      forge.asn1.create(forge.asn1.Class.UNIVERSAL, forge.asn1.Type.SEQUENCE, true, [
        forge.pki.distinguishedNameToAsn1({ attributes: signerSub.issuer }),
        forge.asn1.create(
          forge.asn1.Class.UNIVERSAL,
          forge.asn1.Type.INTEGER,
          false,
          forge.util.hexToBytes(signerSub.serialNumber)
        ),
      ]),
      forge.asn1.create(forge.asn1.Class.UNIVERSAL, forge.asn1.Type.SEQUENCE, true, [
        forge.asn1.create(
          forge.asn1.Class.UNIVERSAL,
          forge.asn1.Type.OID,
          false,
          forge.asn1.oidToDer(signerSub.digestAlgorithm).getBytes()
        ),
        forge.asn1.create(forge.asn1.Class.UNIVERSAL, forge.asn1.Type.NULL, false, ''),
      ]),
      signerSub.authenticatedAttributesAsn1,
      forge.asn1.create(forge.asn1.Class.UNIVERSAL, forge.asn1.Type.SEQUENCE, true, [
        forge.asn1.create(
          forge.asn1.Class.UNIVERSAL,
          forge.asn1.Type.OID,
          false,
          forge.asn1.oidToDer(signerSub.signatureAlgorithm).getBytes()
        ),
        forge.asn1.create(forge.asn1.Class.UNIVERSAL, forge.asn1.Type.NULL, false, ''),
      ]),
      forge.asn1.create(
        forge.asn1.Class.UNIVERSAL,
        forge.asn1.Type.OCTETSTRING,
        false,
        signerSub.signature
      ),
    ]),
  ];

  const t4CmsDer = forge.asn1.toDer(p7Sub.toAsn1()).getBytes();
  const t4Hex = forge.util.bytesToHex(t4CmsDer).padEnd(hexSlice.length, '0');
  const t4Buf = Buffer.concat([
    originalBuf.slice(0, b0 + l0),
    Buffer.from('<' + t4Hex + '>'),
    originalBuf.slice(b1)
  ]);

  if (!fs.existsSync('/tmp/tamper_matrix_full')) fs.mkdirSync('/tmp/tamper_matrix_full', { recursive: true });
  fs.writeFileSync('/tmp/tamper_matrix_full/tamper_cert_substitution.pdf', t4Buf);

  const t4Res = await auditBuffer(t4Buf, 'T4 Clean Certificate Substitution');
  assert(t4Res.signatures[0].hashMatches === true, 'T4: Document content digest is 100% valid (hashMatches === true)');
  assert(t4Res.signatures[0].mathSignatureStatus === 'VALID', 'T4: Attacker RSA signature is 100% mathematically valid');
  assert(t4Res.signatures[0].certHashMatches === false, 'T4: ESSCertIDv2 hash mismatch detected against embedded cert');
  assert(t4Res.signatures[0].certSubstitutionDetected === true, 'T4: Certificate substitution detected exclusively via ESSCertIDv2 certHash mismatch');
  assert(t4Res.signatures[0].hasMalformedEssCert === false, 'T4: Valid ASN.1 structure has hasMalformedEssCert === false');
  assert(t4Res.signatures[0].rsaKeyBits === 2048, 'T4: Attacker B key is verified as RSA-2048');
  assert(t4Res.signatures[0].isWeakRsaKey === false, 'T4: RSA-2048 is not marked as weak key');

  // T4b: Malformed SigningCertificateV2 Attribute (Case a - Defense against corruption bypass)
  console.log(`\n--- [T4b Vector] Malformed SigningCertificateV2 (Attacker Corrupts ASN.1 Attribute) ---`);
  const t4bDer = new Uint8Array(Buffer.from(t4CmsDer, 'binary'));
  const certAHashBuf = Buffer.from(certAHashBytes, 'binary');
  for (let i = 0; i < t4bDer.length - 34; i++) {
    if (t4bDer[i] === 0x04 && t4bDer[i + 1] === 32 && t4bDer[i + 2] === certAHashBuf[0] && t4bDer[i + 3] === certAHashBuf[1]) {
      t4bDer[i] = 0x05; // corrupt OCTET STRING tag to NULL
      break;
    }
  }
  const t4bHex = toHex(t4bDer) + '0'.repeat(hexSlice.length - t4bDer.length * 2);
  const t4bBuf = Buffer.concat([
    originalBuf.slice(0, b0 + l0),
    Buffer.from('<' + t4bHex + '>'),
    originalBuf.slice(b1)
  ]);
  const t4bRes = await auditBuffer(t4bBuf, 'T4b Malformed SigningCertificateV2');
  assert(t4bRes.signatures[0].hasMalformedEssCert === true, 'T4b: Malformed SigningCertificateV2 correctly flagged as hasMalformedEssCert === true');
  assert(t4bRes.signatures[0].certSubstitutionDetected === false, 'T4b: Malformed attribute does not falsely claim certSubstitutionDetected');

  // T5: ByteRange Gap Injection / Wrapping Attack
  console.log(`\n--- [T5 Attack Vector] ByteRange Gap Injection (Signature Wrapping) ---`);
  // Inject arbitrary PDF operators inside the /Contents gap
  const t5Gap = '<' + hexSlice.slice(0, 100) + '>> /Injected (Attack) <' + hexSlice.slice(100 + 24) + '>';
  const t5Buf = Buffer.concat([
    originalBuf.slice(0, b0 + l0),
    Buffer.from(t5Gap),
    originalBuf.slice(b1)
  ]);
  const t5Res = await auditBuffer(t5Buf, 'T5 Gap Injection');
  assert(t5Res.signatures[0].gapIntegrityValid === false, 'T5: Non-hexadecimal injection in /Contents gap rejected (gapIntegrityValid === false)');

  // T6: Unsupported Algorithm (RSA-PSS) Graceful Handling
  console.log(`\n--- [T6 Vector] Unsupported Algorithm (RSA-PSS) Graceful Handling ---`);
  const t6Der = new Uint8Array(cmsBytes);
  // Find signatureAlgorithm OID 1.2.840.113549.1.1.1 and mutate last byte 0x01 -> 0x0A (1.2.840.113549.1.1.10 = rsassa-pss)
  for (let i = t6Der.length - 300; i < t6Der.length - 10; i++) {
    if (t6Der[i] === 0x06 && t6Der[i + 1] === 0x09 && t6Der[i + 2] === 0x2a && t6Der[i + 3] === 0x86 && t6Der[i + 10] === 0x01) {
      t6Der[i + 10] = 0x0a; // mutate to rsassa-pss OID
      break;
    }
  }
  const t6Hex = toHex(t6Der) + '0'.repeat(hexSlice.length - t6Der.length * 2);
  const t6Buf = Buffer.concat([
    originalBuf.slice(0, b0 + l0),
    Buffer.from('<' + t6Hex + '>'),
    originalBuf.slice(b1)
  ]);
  const t6Res = await auditBuffer(t6Buf, 'T6 RSA-PSS');
  assert(t6Res.signatures[0].mathSignatureStatus === 'UNSUPPORTED_ALGORITHM', 'T6: RSA-PSS gracefully reported as UNSUPPORTED_ALGORITHM without false corruption failure');
  assert(t6Res.signatures[0].mathSignatureValid === null, 'T6: mathSignatureValid is null (unverified, not marked false/corrupt)');
}

async function runParserHardeningTests() {
  console.log(`\n===============================================================`);
  console.log(`[PARSER HARDENING TESTS] CMS unsignedAttrs & ByteRange/Sig Dict`);
  console.log(`===============================================================`);

  const originalPath = '/tmp/pades_e2e_test/signed_pbmac1.pdf';
  const originalBuf = fs.readFileSync(originalPath);
  const latin1 = originalBuf.toString('latin1');
  const match = latin1.match(/\/ByteRange\s*\[\s*(\d+)\s+(\d+)\s+(\d+)\s+(\d+)\s*\]/);
  const [_, b0, l0, b1, l1] = match.map(Number);
  const hexSlice = latin1.slice(b0 + l0, b1).match(/<([0-9A-Fa-f\s]+)>/)[1];
  const primaryCmsBytes = hexToBytes(hexSlice);

  // H1: Nested RFC 3161 TSA token inside unsignedAttrs [1] IMPLICIT (tag 0xA1) must NOT hijack signerInfos[0] or certs
  {
    const pki = forge.pki;
    const tsaKeys = pki.rsa.generateKeyPair(2048);
    const tsaCert = pki.createCertificate();
    tsaCert.publicKey = tsaKeys.publicKey;
    tsaCert.serialNumber = '77';
    tsaCert.validity.notBefore = new Date(Date.now() - 86400000);
    tsaCert.validity.notAfter = new Date(Date.now() + 365 * 86400000);
    tsaCert.setSubject([{ name: 'commonName', value: 'Nested TSA Authority' }]);
    tsaCert.setIssuer([{ name: 'commonName', value: 'Nested TSA Authority' }]);
    tsaCert.sign(tsaKeys.privateKey, forge.md.sha256.create());

    const tsaP7 = forge.pkcs7.createSignedData();
    tsaP7.content = forge.util.createBuffer('nested-tst-info');
    tsaP7.addCertificate(tsaCert);
    tsaP7.addSigner({
      key: tsaKeys.privateKey,
      certificate: tsaCert,
      digestAlgorithm: forge.pki.oids.sha256,
      authenticatedAttributes: [
        { type: forge.pki.oids.contentType, value: forge.pki.oids.data },
        { type: forge.pki.oids.messageDigest },
      ],
    });
    tsaP7.sign({ detached: false });
    const tsaCmsAsn1 = tsaP7.toAsn1();

    // Build primary SignedData and attach unsignedAttrs [1] IMPLICIT (0xA1) containing tsaCmsAsn1
    const primaryAsn1 = forge.asn1.fromDer(forge.util.createBuffer(Buffer.from(primaryCmsBytes).toString('binary')));
    const signedDataSeq = primaryAsn1.value[1].value[0];
    const signerInfosSet = signedDataSeq.value[signedDataSeq.value.length - 1];
    const primarySignerInfo = signerInfosSet.value[0];

    const unsignedAttrSeq = forge.asn1.create(forge.asn1.Class.UNIVERSAL, forge.asn1.Type.SEQUENCE, true, [
      forge.asn1.create(forge.asn1.Class.UNIVERSAL, forge.asn1.Type.OID, false, forge.asn1.oidToDer('1.2.840.113549.1.9.16.2.14').getBytes()),
      forge.asn1.create(forge.asn1.Class.UNIVERSAL, forge.asn1.Type.SET, true, [tsaCmsAsn1]),
    ]);
    // Tag 0xA1 = Context-Specific [1] Constructed (unsignedAttrs [1] IMPLICIT)
    const unsignedAttrsNode = forge.asn1.create(forge.asn1.Class.CONTEXT_SPECIFIC, 1, true, [unsignedAttrSeq]);
    primarySignerInfo.value.push(unsignedAttrsNode);

    const cmsWithTsaDer = Buffer.from(forge.asn1.toDer(primaryAsn1).getBytes(), 'binary');
    const parsedWithTsa = inspectCmsFull(new Uint8Array(cmsWithTsaDer));
    assert(parsedWithTsa.signerInfos.length === 1, 'H1: Nested TSA SignerInfo in unsignedAttrs (0xA1) ignored (1 primary SignerInfo)');
    assert(parsedWithTsa.certs.length === 1, 'H1: Nested TSA Certificate in unsignedAttrs (0xA1) ignored (1 primary Cert)');
    assert(parsedWithTsa.certs[0].subjectMap.CN !== 'Nested TSA Authority', 'H1: Primary signer certificate preserved ahead of nested TSA');

    // Also verify nested TSA does NOT hijack signerInfos[0]:
    // (a) Classic PKCS#7 without signedAttrs parses primary SignerInfo only (hasSignedAttrs === false)
    const primaryWithoutAttrs = forge.asn1.fromDer(forge.util.createBuffer(cmsWithTsaDer.toString('binary')));
    const siNoAttrs = primaryWithoutAttrs.value[1].value[0].value[primaryWithoutAttrs.value[1].value[0].value.length - 1].value[0];
    siNoAttrs.value = siNoAttrs.value.filter((child) => !(child.tagClass === forge.asn1.Class.CONTEXT_SPECIFIC && child.type === 0));
    const cmsNoAttrsDer = Buffer.from(forge.asn1.toDer(primaryWithoutAttrs).getBytes(), 'binary');
    const parsedNoAttrs = inspectCmsFull(new Uint8Array(cmsNoAttrsDer));
    assert(parsedNoAttrs.signerInfos.length === 1 && !parsedNoAttrs.signerInfos[0].hasSignedAttrs, 'H1b: PKCS#7 without signedAttrs keeps only primary SignerInfo (ignores nested TSA in 0xA1)');

    // (b) Truly malformed primary SignerInfo (missing OCTET STRING signature) still yields 0 signerInfos
    const primaryMalformed = forge.asn1.fromDer(forge.util.createBuffer(cmsWithTsaDer.toString('binary')));
    const siMalformed = primaryMalformed.value[1].value[0].value[primaryMalformed.value[1].value[0].value.length - 1].value[0];
    siMalformed.value = siMalformed.value.filter((child) => !(child.tagClass === forge.asn1.Class.UNIVERSAL && child.type === forge.asn1.Type.OCTETSTRING));
    const parsedMalformed = inspectCmsFull(new Uint8Array(Buffer.from(forge.asn1.toDer(primaryMalformed).getBytes(), 'binary')));
    assert(parsedMalformed.signerInfos.length === 0, 'H1c: Malformed primary SignerInfo does NOT allow nested TSA in 0xA1 to hijack signerInfos[0]');
  }

  // H2: Widened /Contents adjacency (>20 chars whitespace + PDF comment before <hex>) must verify cleanly
  {
    const { PDFDocument, PDFName, PDFNumber, PDFString, PDFHexString } = require('../node_modules/pdf-lib');
    const pki = forge.pki;
    const keys = pki.rsa.generateKeyPair(2048);
    const cert = pki.createCertificate();
    cert.publicKey = keys.publicKey;
    cert.serialNumber = '05';
    cert.validity.notBefore = new Date(Date.now() - 86400000);
    cert.validity.notAfter = new Date(Date.now() + 365 * 86400000);
    cert.setSubject([{ name: 'commonName', value: 'Comment Gap Signer' }]);
    cert.setIssuer([{ name: 'commonName', value: 'Comment Gap Signer' }]);
    cert.sign(keys.privateKey, forge.md.sha256.create());

    const doc = await PDFDocument.create();
    const page = doc.addPage([595, 842]);
    const sigDict = doc.context.obj({
      Type: 'Sig',
      Filter: 'Adobe.PPKLite',
      SubFilter: 'ETSI.CAdES.detached',
      ByteRange: [PDFNumber.of(0), PDFNumber.of(1000000000), PDFNumber.of(1000000000), PDFNumber.of(1000000000)],
      Contents: PDFHexString.of('0'.repeat(16384)),
      M: PDFString.of("D:20261201120000+00'00'"),
    });
    const sigRef = doc.context.register(sigDict);
    const wRef = doc.context.register(doc.context.obj({
      Type: 'Annot', Subtype: 'Widget', FT: 'Sig', Rect: [50, 50, 200, 100], V: sigRef, T: PDFString.of('Sig_Gap'), F: 132, P: page.ref,
    }));
    page.node.addAnnot(wRef);
    doc.catalog.set(PDFName.of('AcroForm'), doc.context.register(doc.context.obj({ Fields: [wRef], SigFlags: 3 })));
    const prepStr = new TextDecoder('latin1').decode(await doc.save({ useObjectStreams: false }));

    // Insert >20 chars of whitespace + PDF comment between /Contents and <0000...>
    const targetToken = `/Contents <${'0'.repeat(16384)}>`;
    const paddedToken = `/Contents\n% comentario PDF largo de mas de veinte caracteres antes del bloque hexadecimal\n            <${'0'.repeat(16384)}>`;
    if (!prepStr.includes(targetToken)) throw new Error('Expected /Contents <000...> in prepared PDF');
    const widenedStr = prepStr.replace(targetToken, paddedToken);
    const widenedBytes = new Uint8Array(Buffer.from(widenedStr, 'latin1'));
    const brPat = '/ByteRange [ 0 1000000000 1000000000 1000000000 ]';
    const altBrPat = '/ByteRange [0 1000000000 1000000000 1000000000]';
    let brIdx = widenedStr.lastIndexOf(brPat);
    let actPat = brPat;
    if (brIdx === -1) { brIdx = widenedStr.lastIndexOf(altBrPat); actPat = altBrPat; }
    const cStart = widenedStr.indexOf(`<${'0'.repeat(16384)}>`, brIdx);
    const cEnd = cStart + 16384 + 2;
    const len2 = widenedBytes.length - cEnd;
    widenedBytes.set(new TextEncoder().encode(`/ByteRange [0 ${cStart} ${cEnd} ${len2}]`.padEnd(actPat.length, ' ')), brIdx);

    const p7 = forge.pkcs7.createSignedData();
    p7.content = forge.util.createBuffer();
    p7.content.putBytes(forge.util.createBuffer(widenedBytes.subarray(0, cStart)).getBytes());
    p7.content.putBytes(forge.util.createBuffer(widenedBytes.subarray(cEnd)).getBytes());
    p7.addCertificate(cert);
    p7.addSigner({
      key: keys.privateKey,
      certificate: cert,
      digestAlgorithm: forge.pki.oids.sha256,
      authenticatedAttributes: [
        { type: forge.pki.oids.contentType, value: forge.pki.oids.data },
        { type: forge.pki.oids.messageDigest },
      ],
    });
    p7.sign({ detached: true });
    const wCmsHex = forge.asn1.toDer(p7.toAsn1()).toHex().toUpperCase().padEnd(16384, '0');
    widenedBytes.set(new TextEncoder().encode(wCmsHex), cStart + 1);

    const h2Res = await auditBuffer(Buffer.from(widenedBytes), 'H2 Widened /Contents with PDF comment');
    assert(h2Res.signatures.length === 1, 'H2: Exactly 1 signature detected');
    assert(h2Res.signatures[0].gapIntegrityValid === true, 'H2: >20 char whitespace + PDF comment before /Contents <hex> passes gapIntegrityValid');
    assert(h2Res.signatures[0].hashMatches === true, 'H2: ByteRange hash matches cleanly');
    assert(h2Res.signatures[0].mathSignatureStatus === 'VALID', 'H2: Mathematical signature verified as VALID');
  }

  // H3: Decoy /ByteRange blocks inside streams, comments, strings, or non-Sig dicts must be ignored
  {
    const decoyPayload = Buffer.from(
      `\n% /ByteRange [0 10 20 30]\n` +
      `998 0 obj\n<< /Type /Catalog /ByteRange [0 10 20 30] /Reason (/ByteRange [0 10 20 30]) >>\nendobj\n` +
      `999 0 obj\n<< /Length 30 >>\nstream\n/ByteRange [0 10 20 30]\nendstream\nendobj\n`,
      'latin1'
    );
    const withDecoys = Buffer.concat([originalBuf, decoyPayload]);
    const h3Res = await auditBuffer(withDecoys, 'H3 Decoy /ByteRange blocks');
    assert(h3Res.signatures.length === 1, `H3: Ignored decoy /ByteRange blocks in comment/stream/string/Catalog (found ${h3Res.signatures.length})`);
  }

  // Helper: build a synthetic signed PDF with explicit sigDict overrides and arbitrary CMS SignedData builder
  const { PDFDocument, PDFName, PDFNumber, PDFString, PDFHexString } = require('../node_modules/pdf-lib');

  async function buildAndSignPdf(sigDictProps, cmsBuilderFn, opts = {}) {
    const doc = await PDFDocument.create();
    const page = doc.addPage([595, 842]);
    page.drawText(opts.pageText || 'Documento de prueba ValidatorStudio', { x: 40, y: 760, size: 12 });
    const slotHexLen = opts.slotHexLen || 24576;
    const rawDict = {
      Filter: 'Adobe.PPKLite',
      ByteRange: [PDFNumber.of(0), PDFNumber.of(1000000000), PDFNumber.of(1000000000), PDFNumber.of(1000000000)],
      Contents: PDFHexString.of('0'.repeat(slotHexLen)),
      ...sigDictProps,
    };
    const sigDict = doc.context.obj(rawDict);
    const sigRef = doc.context.register(sigDict);
    const wRef = doc.context.register(doc.context.obj({
      Type: 'Annot', Subtype: 'Widget', FT: 'Sig', Rect: [50, 50, 200, 100], V: sigRef, T: PDFString.of(opts.fieldName || 'Sig_Test'), F: 132, P: page.ref,
    }));
    page.node.addAnnot(wRef);
    doc.catalog.set(PDFName.of('AcroForm'), doc.context.register(doc.context.obj({ Fields: [wRef], SigFlags: 3 })));

    const prepBytes = await doc.save({ useObjectStreams: false });
    const prepStr = new TextDecoder('latin1').decode(prepBytes);
    const brPat = '/ByteRange [ 0 1000000000 1000000000 1000000000 ]';
    const altBrPat = '/ByteRange [0 1000000000 1000000000 1000000000]';
    let brIdx = prepStr.lastIndexOf(brPat);
    let actPat = brPat;
    if (brIdx === -1) { brIdx = prepStr.lastIndexOf(altBrPat); actPat = altBrPat; }
    if (brIdx === -1) throw new Error('ByteRange placeholder not found');
    const cStart = prepStr.indexOf(`<${'0'.repeat(slotHexLen)}>`, brIdx);
    const cEnd = cStart + slotHexLen + 2;
    const outBytes = new Uint8Array(prepBytes);
    const len2 = outBytes.length - cEnd;
    outBytes.set(new TextEncoder().encode(`/ByteRange [0 ${cStart} ${cEnd} ${len2}]`.padEnd(actPat.length, ' ')), brIdx);

    const signedBytes = Buffer.concat([Buffer.from(outBytes.subarray(0, cStart)), Buffer.from(outBytes.subarray(cEnd))]);
    const cmsDer = cmsBuilderFn(signedBytes, { outBytes, cStart, cEnd });
    const cmsHex = Buffer.from(cmsDer).toString('hex').toUpperCase().padEnd(slotHexLen, '0');
    if (cmsHex.length > slotHexLen) throw new Error('CMS exceeded slotHexLen');
    outBytes.set(new TextEncoder().encode(cmsHex), cStart + 1);
    return { pdfBytes: outBytes, cStart, cEnd, slotHexLen };
  }

  function makeSelfOrIssuedCert({ commonName, org, serialHex = '01', issuerCert, issuerKey, skiHex }) {
    const pki = forge.pki;
    const keys = pki.rsa.generateKeyPair(2048);
    const cert = pki.createCertificate();
    cert.publicKey = keys.publicKey;
    cert.serialNumber = serialHex;
    cert.validity.notBefore = new Date(Date.now() - 86400000);
    cert.validity.notAfter = new Date(Date.now() + 365 * 86400000);
    const attrs = [{ name: 'commonName', value: commonName }];
    if (org) attrs.push({ name: 'organizationName', value: org });
    cert.setSubject(attrs);
    cert.setIssuer(issuerCert ? issuerCert.subject.attributes : attrs);
    if (skiHex) {
      cert.setExtensions([{ name: 'subjectKeyIdentifier', subjectKeyIdentifier: skiHex }]);
    }
    cert.sign(issuerKey || keys.privateKey, forge.md.sha256.create());
    return { keys, cert };
  }

  // H4: DocTimeStamp (ETSI.RFC3161) — TSTInfo integrity verification + genTime vs forged /M
  {
    const { keys: tsaKeys, cert: tsaCert } = makeSelfOrIssuedCert({ commonName: 'RFC3161 TSA Test', serialHex: '07' });
    const tstGenTimeStr = '20261201103045Z';
    let savedTstImprintHex = '';
    const { pdfBytes, cStart, cEnd } = await buildAndSignPdf(
      { Type: 'DocTimeStamp', SubFilter: 'ETSI.RFC3161', M: PDFString.of('D:20260101000000Z') },
      (signedBytes) => {
        const mdPdf = forge.md.sha256.create();
        mdPdf.update(signedBytes.toString('binary'));
        const pdfDigestRaw = mdPdf.digest().getBytes();
        savedTstImprintHex = Buffer.from(pdfDigestRaw, 'binary').toString('hex');

        const tstInfoAsn1 = forge.asn1.create(forge.asn1.Class.UNIVERSAL, forge.asn1.Type.SEQUENCE, true, [
          forge.asn1.create(forge.asn1.Class.UNIVERSAL, forge.asn1.Type.INTEGER, false, '\x01'),
          forge.asn1.create(forge.asn1.Class.UNIVERSAL, forge.asn1.Type.OID, false, forge.asn1.oidToDer('1.2.3.4.5').getBytes()),
          forge.asn1.create(forge.asn1.Class.UNIVERSAL, forge.asn1.Type.SEQUENCE, true, [
            forge.asn1.create(forge.asn1.Class.UNIVERSAL, forge.asn1.Type.SEQUENCE, true, [
              forge.asn1.create(forge.asn1.Class.UNIVERSAL, forge.asn1.Type.OID, false, forge.asn1.oidToDer(forge.pki.oids.sha256).getBytes()),
              forge.asn1.create(forge.asn1.Class.UNIVERSAL, forge.asn1.Type.NULL, false, ''),
            ]),
            forge.asn1.create(forge.asn1.Class.UNIVERSAL, forge.asn1.Type.OCTETSTRING, false, pdfDigestRaw),
          ]),
          forge.asn1.create(forge.asn1.Class.UNIVERSAL, forge.asn1.Type.INTEGER, false, '\x63'),
          forge.asn1.create(forge.asn1.Class.UNIVERSAL, forge.asn1.Type.GENERALIZEDTIME, false, tstGenTimeStr),
        ]);
        const tstDerRaw = forge.asn1.toDer(tstInfoAsn1).getBytes();
        const tstMd = forge.md.sha256.create();
        tstMd.update(tstDerRaw);
        const tstDigestRaw = tstMd.digest().getBytes();

        const attrContentType = forge.asn1.create(forge.asn1.Class.UNIVERSAL, forge.asn1.Type.SEQUENCE, true, [
          forge.asn1.create(forge.asn1.Class.UNIVERSAL, forge.asn1.Type.OID, false, forge.asn1.oidToDer(forge.pki.oids.contentType).getBytes()),
          forge.asn1.create(forge.asn1.Class.UNIVERSAL, forge.asn1.Type.SET, true, [
            forge.asn1.create(forge.asn1.Class.UNIVERSAL, forge.asn1.Type.OID, false, forge.asn1.oidToDer('1.2.840.113549.1.9.16.1.4').getBytes()),
          ]),
        ]);
        const attrMsgDigest = forge.asn1.create(forge.asn1.Class.UNIVERSAL, forge.asn1.Type.SEQUENCE, true, [
          forge.asn1.create(forge.asn1.Class.UNIVERSAL, forge.asn1.Type.OID, false, forge.asn1.oidToDer(forge.pki.oids.messageDigest).getBytes()),
          forge.asn1.create(forge.asn1.Class.UNIVERSAL, forge.asn1.Type.SET, true, [
            forge.asn1.create(forge.asn1.Class.UNIVERSAL, forge.asn1.Type.OCTETSTRING, false, tstDigestRaw),
          ]),
        ]);
        const attrs = [attrContentType, attrMsgDigest].sort((a, b) =>
          forge.asn1.toDer(a).getBytes() < forge.asn1.toDer(b).getBytes() ? -1 : 1
        );
        const signedAttrsSet = forge.asn1.create(forge.asn1.Class.UNIVERSAL, forge.asn1.Type.SET, true, attrs);
        const setDerBytes = forge.asn1.toDer(signedAttrsSet).getBytes();
        const sigMd = forge.md.sha256.create();
        sigMd.update(setDerBytes);
        const rsaSig = tsaKeys.privateKey.sign(sigMd);

        const certAsn1 = forge.pki.certificateToAsn1(tsaCert);
        const signerInfoAsn1 = forge.asn1.create(forge.asn1.Class.UNIVERSAL, forge.asn1.Type.SEQUENCE, true, [
          forge.asn1.create(forge.asn1.Class.UNIVERSAL, forge.asn1.Type.INTEGER, false, '\x01'),
          forge.asn1.create(forge.asn1.Class.UNIVERSAL, forge.asn1.Type.SEQUENCE, true, [
            forge.pki.distinguishedNameToAsn1(tsaCert.issuer),
            forge.asn1.create(forge.asn1.Class.UNIVERSAL, forge.asn1.Type.INTEGER, false, forge.util.hexToBytes('07')),
          ]),
          forge.asn1.create(forge.asn1.Class.UNIVERSAL, forge.asn1.Type.SEQUENCE, true, [
            forge.asn1.create(forge.asn1.Class.UNIVERSAL, forge.asn1.Type.OID, false, forge.asn1.oidToDer(forge.pki.oids.sha256).getBytes()),
            forge.asn1.create(forge.asn1.Class.UNIVERSAL, forge.asn1.Type.NULL, false, ''),
          ]),
          forge.asn1.create(forge.asn1.Class.CONTEXT_SPECIFIC, 0, true, attrs),
          forge.asn1.create(forge.asn1.Class.UNIVERSAL, forge.asn1.Type.SEQUENCE, true, [
            forge.asn1.create(forge.asn1.Class.UNIVERSAL, forge.asn1.Type.OID, false, forge.asn1.oidToDer(forge.pki.oids.rsaEncryption).getBytes()),
            forge.asn1.create(forge.asn1.Class.UNIVERSAL, forge.asn1.Type.NULL, false, ''),
          ]),
          forge.asn1.create(forge.asn1.Class.UNIVERSAL, forge.asn1.Type.OCTETSTRING, false, rsaSig),
        ]);
        const signedDataAsn1 = forge.asn1.create(forge.asn1.Class.UNIVERSAL, forge.asn1.Type.SEQUENCE, true, [
          forge.asn1.create(forge.asn1.Class.UNIVERSAL, forge.asn1.Type.INTEGER, false, '\x03'),
          forge.asn1.create(forge.asn1.Class.UNIVERSAL, forge.asn1.Type.SET, true, [
            forge.asn1.create(forge.asn1.Class.UNIVERSAL, forge.asn1.Type.SEQUENCE, true, [
              forge.asn1.create(forge.asn1.Class.UNIVERSAL, forge.asn1.Type.OID, false, forge.asn1.oidToDer(forge.pki.oids.sha256).getBytes()),
              forge.asn1.create(forge.asn1.Class.UNIVERSAL, forge.asn1.Type.NULL, false, ''),
            ]),
          ]),
          forge.asn1.create(forge.asn1.Class.UNIVERSAL, forge.asn1.Type.SEQUENCE, true, [
            forge.asn1.create(forge.asn1.Class.UNIVERSAL, forge.asn1.Type.OID, false, forge.asn1.oidToDer('1.2.840.113549.1.9.16.1.4').getBytes()),
            forge.asn1.create(forge.asn1.Class.CONTEXT_SPECIFIC, 0, true, [
              forge.asn1.create(forge.asn1.Class.UNIVERSAL, forge.asn1.Type.OCTETSTRING, false, tstDerRaw),
            ]),
          ]),
          forge.asn1.create(forge.asn1.Class.CONTEXT_SPECIFIC, 0, true, [certAsn1]),
          forge.asn1.create(forge.asn1.Class.UNIVERSAL, forge.asn1.Type.SET, true, [signerInfoAsn1]),
        ]);
        const contentInfo = forge.asn1.create(forge.asn1.Class.UNIVERSAL, forge.asn1.Type.SEQUENCE, true, [
          forge.asn1.create(forge.asn1.Class.UNIVERSAL, forge.asn1.Type.OID, false, forge.asn1.oidToDer(forge.pki.oids.signedData).getBytes()),
          forge.asn1.create(forge.asn1.Class.CONTEXT_SPECIFIC, 0, true, [signedDataAsn1]),
        ]);
        return Buffer.from(forge.asn1.toDer(contentInfo).getBytes(), 'binary');
      },
      { pageText: 'DocTimeStamp RFC3161 Original Content' }
    );

    const h4Valid = await auditBuffer(Buffer.from(pdfBytes), 'H4 Valid DocTimeStamp');
    assert(h4Valid.signatures.length === 1, 'H4: DocTimeStamp signature detected');
    assert(h4Valid.signatures[0].signerInfo.isDocTimeStamp === true, 'H4: Recognized as DocTimeStamp');
    assert(h4Valid.signatures[0].hashMatches === true && h4Valid.signatures[0].mathSignatureStatus === 'VALID', 'H4: Valid DocTimeStamp passes hashMatches & TSA math signature');
    assert(
      h4Valid.signatures[0].signerInfo.tstGenTime && h4Valid.signatures[0].signerInfo.tstGenTime.toISOString() === '2026-12-01T10:30:45.000Z',
      'H4: Authoritative TSTInfo.genTime extracted instead of forged /M (2026-01-01)'
    );

    // Forgery attack: modify PDF byte in ByteRange AND update TSTInfo.messageImprint inside CMS WITHOUT re-signing signedAttrs
    const forgedPdf = new Uint8Array(pdfBytes);
    const targetByteIdx = 50;
    forgedPdf[targetByteIdx] = forgedPdf[targetByteIdx] === 0x20 ? 0x25 : 0x20;
    const alteredSigned = Buffer.concat([Buffer.from(forgedPdf.subarray(0, cStart)), Buffer.from(forgedPdf.subarray(cEnd))]);
    const newMd = forge.md.sha256.create();
    newMd.update(alteredSigned.toString('binary'));
    const newImprintHex = newMd.digest().toHex().toUpperCase();
    const oldImprintHex = savedTstImprintHex.toUpperCase();
    const forgedAscii = new TextDecoder('latin1').decode(forgedPdf);
    const updatedAscii = forgedAscii.slice(0, cStart) + forgedAscii.slice(cStart, cEnd).replace(oldImprintHex, newImprintHex) + forgedAscii.slice(cEnd);
    assert(updatedAscii !== forgedAscii, 'H4 Attack Setup: Replaced TSTInfo.messageImprint without touching signedAttrs');
    const h4Forged = await auditBuffer(Buffer.from(updatedAscii, 'latin1'), 'H4 Forged TSTInfo');
    assert(h4Forged.signatures[0].hashMatches === false, 'H4: Forged TSTInfo.messageImprint fails closed (hashMatches === false)');
  }

  // H5: Optional /Type /Sig omitted with valid /Filter + /SubFilter
  {
    const { keys, cert } = makeSelfOrIssuedCert({ commonName: 'NoType Signer', serialHex: '09' });
    const { pdfBytes } = await buildAndSignPdf(
      { SubFilter: 'adbe.pkcs7.detached', M: PDFString.of("D:20261201120000+00'00'") },
      (signedBytes) => {
        const p7 = forge.pkcs7.createSignedData();
        p7.content = forge.util.createBuffer(signedBytes.toString('binary'));
        p7.addCertificate(cert);
        p7.addSigner({
          key: keys.privateKey,
          certificate: cert,
          digestAlgorithm: forge.pki.oids.sha256,
          authenticatedAttributes: [
            { type: forge.pki.oids.contentType, value: forge.pki.oids.data },
            { type: forge.pki.oids.messageDigest },
          ],
        });
        p7.sign({ detached: true });
        return Buffer.from(forge.asn1.toDer(p7.toAsn1()).getBytes(), 'binary');
      }
    );
    const h5Res = await auditBuffer(Buffer.from(pdfBytes), 'H5 Omitted /Type /Sig');
    assert(h5Res.signatures.length === 1 && h5Res.signatures[0].hashMatches === true && h5Res.signatures[0].mathSignatureStatus === 'VALID', 'H5: Signature omitting optional /Type /Sig passes cleanly');
  }

  // H6: CMS v3 SubjectKeyIdentifier (sid tag 0x80) & Colliding Serial 01 with Distinct Issuers
  {
    const { cert: otherCert } = makeSelfOrIssuedCert({
      commonName: 'Colliding Serial Other CA',
      org: 'Other CA Org',
      serialHex: '01',
      skiHex: true,
    });
    const { keys: leafKeys, cert: leafCert } = makeSelfOrIssuedCert({
      commonName: 'Leaf Real Signer',
      org: 'Signer Org',
      serialHex: '01',
      skiHex: true,
    });
    const leafSkiHex = leafCert.getExtension('subjectKeyIdentifier').subjectKeyIdentifier;

    // H6a: IssuerAndSerialNumber with colliding serial '01' (otherCert placed first!)
    const { pdfBytes: pdf6a } = await buildAndSignPdf(
      { Type: 'Sig', SubFilter: 'ETSI.CAdES.detached' },
      (signedBytes) => {
        const p7 = forge.pkcs7.createSignedData();
        p7.content = forge.util.createBuffer(signedBytes.toString('binary'));
        p7.addCertificate(otherCert);
        p7.addCertificate(leafCert);
        p7.addSigner({
          key: leafKeys.privateKey,
          certificate: leafCert,
          digestAlgorithm: forge.pki.oids.sha256,
          authenticatedAttributes: [
            { type: forge.pki.oids.contentType, value: forge.pki.oids.data },
            { type: forge.pki.oids.messageDigest },
          ],
        });
        p7.sign({ detached: true });
        return Buffer.from(forge.asn1.toDer(p7.toAsn1()).getBytes(), 'binary');
      }
    );
    const h6aRes = await auditBuffer(Buffer.from(pdf6a), 'H6a Colliding Serial Distinct Issuer');
    assert(h6aRes.signatures[0].matchedCert.subjectMap.CN === 'Leaf Real Signer' && h6aRes.signatures[0].mathSignatureStatus === 'VALID', 'H6a: Matched Leaf Real Signer via Issuer+Serial instead of colliding Other CA cert[0]');

    // H6b: CMS v3 SubjectKeyIdentifier [0] IMPLICIT (otherCert placed first!)
    const { pdfBytes: pdf6b } = await buildAndSignPdf(
      { Type: 'Sig', SubFilter: 'ETSI.CAdES.detached' },
      (signedBytes) => {
        const p7 = forge.pkcs7.createSignedData();
        p7.content = forge.util.createBuffer(signedBytes.toString('binary'));
        p7.addCertificate(otherCert);
        p7.addCertificate(leafCert);
        p7.addSigner({
          key: leafKeys.privateKey,
          certificate: leafCert,
          digestAlgorithm: forge.pki.oids.sha256,
          authenticatedAttributes: [
            { type: forge.pki.oids.contentType, value: forge.pki.oids.data },
            { type: forge.pki.oids.messageDigest },
          ],
        });
        p7.sign({ detached: true });
        const asn1 = p7.toAsn1();
        const sdSeq = asn1.value[1].value[0];
        const siNode = sdSeq.value[sdSeq.value.length - 1].value[0];
        // Set version = 3 and replace sid (index 1) with [0] IMPLICIT leafSkiHex
        siNode.value[0] = forge.asn1.create(forge.asn1.Class.UNIVERSAL, forge.asn1.Type.INTEGER, false, '\x03');
        siNode.value[1] = forge.asn1.create(forge.asn1.Class.CONTEXT_SPECIFIC, 0, false, forge.util.hexToBytes(leafSkiHex));
        return Buffer.from(forge.asn1.toDer(asn1).getBytes(), 'binary');
      }
    );
    const h6bRes = await auditBuffer(Buffer.from(pdf6b), 'H6b CMS v3 SubjectKeyIdentifier');
    assert(h6bRes.signatures[0].sidMatched === true && h6bRes.signatures[0].matchedCert.subjectMap.CN === 'Leaf Real Signer' && h6bRes.signatures[0].mathSignatureStatus === 'VALID', 'H6b: CMS v3 SubjectKeyIdentifier (0x80) matched leaf signer over certs[0] CA');
  }

  // H7: Classic PKCS#7 /adbe.pkcs7.detached without signedAttrs
  {
    const { keys, cert } = makeSelfOrIssuedCert({ commonName: 'NoSignedAttrs Classic Signer', serialHex: '0A' });
    const { pdfBytes } = await buildAndSignPdf(
      { Type: 'Sig', SubFilter: 'adbe.pkcs7.detached' },
      (signedBytes) => {
        const p7 = forge.pkcs7.createSignedData();
        p7.content = forge.util.createBuffer(signedBytes.toString('binary'));
        p7.addCertificate(cert);
        p7.addSigner({
          key: keys.privateKey,
          certificate: cert,
          digestAlgorithm: forge.pki.oids.sha256,
        });
        p7.sign({ detached: true });
        return Buffer.from(forge.asn1.toDer(p7.toAsn1()).getBytes(), 'binary');
      }
    );
    const h7Res = await auditBuffer(Buffer.from(pdfBytes), 'H7 PKCS#7 Without signedAttrs');
    assert(h7Res.signatures.length === 1 && h7Res.signatures[0].hashMatches === true && h7Res.signatures[0].mathSignatureStatus === 'VALID', 'H7: Classic PKCS#7 without signedAttrs validates cleanly');
  }

  // H8: DER 32-bit sign-bit length overflow (0x84 0x80 0x00 0x00 0x05) & >64-deep indefinite 30 80 DoS guard
  {
    const signBitOverflowDer = new Uint8Array([0x30, 0x84, 0x80, 0x00, 0x00, 0x05, 0x05, 0x00]);
    assert(parseAsn1(signBitOverflowDer) === null, 'H8: DER 4-byte length >= 0x80000000 rejected cleanly without signed shift wrap');

    const depth = 120;
    const deepBuf = new Uint8Array(depth * 4);
    for (let i = 0; i < depth; i++) {
      deepBuf[i * 2] = 0x30;
      deepBuf[i * 2 + 1] = 0x80;
      deepBuf[depth * 2 + i * 2] = 0x00;
      deepBuf[depth * 2 + i * 2 + 1] = 0x00;
    }
    const deepParsed = parseAsn1(deepBuf);
    assert(deepParsed === null, 'H8: 120-deep indefinite 30 80 fails closed within MAX_ASN1_DEPTH without stack overflow');
    const cmsDeep = inspectCmsFull(deepBuf);
    assert(cmsDeep === null, 'H8: inspectCmsFull fails closed on 120-deep 30 80 without RangeError');
  }

  // H9: decodeAsn1Time seconds/TZ + disjoint ByteRange + out-of-order ByteRange sorting + multi-SignerInfo tamper
  {
    // H9a: decodeAsn1Time precision & TZ offset
    const utcStr = '261201123045+0200';
    const utcBytes = new TextEncoder().encode(utcStr);
    const utcNode = { tag: 0x17, headerLen: 2, length: utcBytes.length, start: 0, valueStart: 0 };
    const dtUtc = decodeAsn1Time(utcBytes, utcNode);
    assert(dtUtc && dtUtc.toISOString() === '2026-12-01T10:30:45.000Z', 'H9a: decodeAsn1Time UTCTime preserves seconds and +0200 offset');

    const genStr = '20261201103045.500-0500';
    const genBytes = new TextEncoder().encode(genStr);
    const genNode = { tag: 0x18, headerLen: 2, length: genBytes.length, start: 0, valueStart: 0 };
    const dtGen = decodeAsn1Time(genBytes, genNode);
    assert(dtGen && dtGen.toISOString() === '2026-12-01T15:30:45.500Z', 'H9a: decodeAsn1Time GeneralizedTime preserves fractional ms and -0500 offset');

    // H9b: Disjoint non-enclosed historical ByteRange + out-of-order placement in PDF
    const { keys: k1, cert: c1 } = makeSelfOrIssuedCert({ commonName: 'Disjoint Sig 1', serialHex: '11' });
    const { keys: k2, cert: c2 } = makeSelfOrIssuedCert({ commonName: 'Disjoint Sig 2', serialHex: '12' });
    const { pdfBytes: pdfBase1 } = await buildAndSignPdf(
      { Type: 'Sig', SubFilter: 'ETSI.CAdES.detached' },
      (signedBytes) => {
        const p7 = forge.pkcs7.createSignedData();
        p7.content = forge.util.createBuffer(signedBytes.toString('binary'));
        p7.addCertificate(c1);
        p7.addSigner({
          key: k1.privateKey,
          certificate: c1,
          digestAlgorithm: forge.pki.oids.sha256,
          authenticatedAttributes: [
            { type: forge.pki.oids.contentType, value: forge.pki.oids.data },
            { type: forge.pki.oids.messageDigest },
          ],
        });
        p7.sign({ detached: true });
        return Buffer.from(forge.asn1.toDer(p7.toAsn1()).getBytes(), 'binary');
      }
    );
    // Append a second signature dict whose ByteRange starts at b0=100 (disjoint, does NOT start at 0!)
    const baseLen = pdfBase1.length;
    const dummySigBytes = Buffer.alloc(64, 0xab);
    const sig2SlotHex = dummySigBytes.toString('hex').padEnd(512, '0');
    const appHeader = `\n999 0 obj\n<< /Type /Sig /Filter /Adobe.PPKLite /SubFilter /ETSI.CAdES.detached /ByteRange [100 00000000 00000000 00000000] /Contents <${sig2SlotHex}> >>\nendobj\n`;
    const combinedBuf = Buffer.concat([Buffer.from(pdfBase1), Buffer.from(appHeader, 'latin1')]);
    let combinedStr = combinedBuf.toString('latin1');
    const c2Start = combinedStr.indexOf(`<${sig2SlotHex}>`);
    const c2End = c2Start + sig2SlotHex.length + 2;
    const len2Disjoint = combinedBuf.length - c2End;
    const patDisjoint = '[100 00000000 00000000 00000000]';
    const realDisjoint = `[100 ${c2Start - 100} ${c2End} ${len2Disjoint}]`.padEnd(patDisjoint.length, ' ');
    combinedBuf.write(realDisjoint, combinedStr.indexOf(patDisjoint), patDisjoint.length, 'latin1');
    const h9bRes = await auditBuffer(combinedBuf, 'H9b Disjoint Historical ByteRange');
    assert(h9bRes.signatures.length === 2, 'H9b: Both signatures detected');
    assert(h9bRes.signatures[0].isHistoricalRevision === true && h9bRes.signatures[0].isEnclosedBySubsequent === false, 'H9b: Disjoint subsequent signature does NOT mark earlier sig as isEnclosedBySubsequent');

    // H9c: Out-of-order physical placement sorted by b1+l1 (earlier revision appended after later one still ends up index 0)
    const fakeEarlierDict = Buffer.from(
      `\n997 0 obj\n<< /Type /Sig /Filter /Adobe.PPKLite /SubFilter /ETSI.CAdES.detached /ByteRange [0 200 ${200 + 20} 100] /Contents <${'0'.repeat(18)}> >>\nendobj\n`,
      'latin1'
    );
    const outOfOrderBuf = Buffer.concat([Buffer.from(pdfBase1), fakeEarlierDict]);
    const h9cRes = await auditBuffer(outOfOrderBuf, 'H9c Out-of-order ByteRange Sorting');
    assert(
      h9cRes.signatures.length === 2 &&
      h9cRes.signatures[1].isLatestSignature === true &&
      h9cRes.signatures[1].byteRange[2] + h9cRes.signatures[1].byteRange[3] === baseLen,
      'H9c: Signature covering highest b1+l1 is LatestSignature even if another Sig dict appears later in file bytes'
    );

    // H9d: Multi-SignerInfo inside single CMS SignedData — valid passes, tampered 2nd SignerInfo fails closed
    const buildMultiSignerPdf = async (tamperSecond) =>
      buildAndSignPdf({ Type: 'Sig', SubFilter: 'ETSI.CAdES.detached' }, (signedBytes) => {
        const p7 = forge.pkcs7.createSignedData();
        p7.content = forge.util.createBuffer(signedBytes.toString('binary'));
        p7.addCertificate(c1);
        p7.addCertificate(c2);
        for (const [k, c] of [[k1, c1], [k2, c2]]) {
          p7.addSigner({
            key: k.privateKey,
            certificate: c,
            digestAlgorithm: forge.pki.oids.sha256,
            authenticatedAttributes: [
              { type: forge.pki.oids.contentType, value: forge.pki.oids.data },
              { type: forge.pki.oids.messageDigest },
            ],
          });
        }
        p7.sign({ detached: true });
        const asn1 = p7.toAsn1();
        if (tamperSecond) {
          const siSet = asn1.value[1].value[0].value[asn1.value[1].value[0].value.length - 1];
          const sigOct = siSet.value[1].value[siSet.value[1].value.length - 1];
          const bytesStr = sigOct.value;
          const flippedFirst = String.fromCharCode(bytesStr.charCodeAt(0) ^ 0xff);
          sigOct.value = flippedFirst + bytesStr.slice(1);
        }
        return Buffer.from(forge.asn1.toDer(asn1).getBytes(), 'binary');
      }, { slotHexLen: 49152 });

    const { pdfBytes: multiOkPdf } = await buildMultiSignerPdf(false);
    const h9dOk = await auditBuffer(Buffer.from(multiOkPdf), 'H9d Multi-SignerInfo Valid');
    assert(h9dOk.signatures[0].mathSignatureStatus === 'VALID' && h9dOk.signatures[0].additionalSigners.length === 1 && h9dOk.signatures[0].additionalSigners[0].mathSignatureStatus === 'VALID', 'H9d: Valid multi-SignerInfo verifies both signers');

    const { pdfBytes: multiTamperPdf } = await buildMultiSignerPdf(true);
    const h9dBad = await auditBuffer(Buffer.from(multiTamperPdf), 'H9d Multi-SignerInfo Tampered 2nd');
    assert(h9dBad.signatures[0].mathSignatureStatus === 'INVALID', 'H9d: Tampered 2nd SignerInfo fails closed (mathSignatureStatus === INVALID)');
  }

  // H10: Regression tests for enclosure l0>=b1+l1, no-signedAttrs pkcs7.sha1 strip / RSA-PSS, & unsupported digest OIDs
  {
    const { keys: k10, cert: c10 } = makeSelfOrIssuedCert({ commonName: 'H10 Test Signer', serialHex: '1A' });

    // H10a: Co-signature with b0=0 and b1+l1 > baseEnd, BUT l0 < baseEnd (leaves unsigned gap inside Revision 1)
    const { pdfBytes: basePdf10 } = await buildAndSignPdf(
      { Type: 'Sig', SubFilter: 'ETSI.CAdES.detached' },
      (signedBytes) => {
        const p7 = forge.pkcs7.createSignedData();
        p7.content = forge.util.createBuffer(signedBytes.toString('binary'));
        p7.addCertificate(c10);
        p7.addSigner({
          key: k10.privateKey,
          certificate: c10,
          digestAlgorithm: forge.pki.oids.sha256,
          authenticatedAttributes: [
            { type: forge.pki.oids.contentType, value: forge.pki.oids.data },
            { type: forge.pki.oids.messageDigest },
          ],
        });
        p7.sign({ detached: true });
        return Buffer.from(forge.asn1.toDer(p7.toAsn1()).getBytes(), 'binary');
      }
    );
    const baseLen10 = basePdf10.length;
    const overlapSlot = '0'.repeat(128);
    // Notice /ByteRange [0 120 <cStart/cEnd>] where l0 = 120 < baseLen10 even though c2End + tail2 > baseLen10!
    const overlapObj = `\n998 0 obj\n<< /Type /Sig /Filter /Adobe.PPKLite /SubFilter /ETSI.CAdES.detached /ByteRange [0 00000000 00000000 00000000] /Contents <${overlapSlot}> >>\nendobj\n`;
    const overlapBuf = Buffer.concat([Buffer.from(basePdf10), Buffer.from(overlapObj, 'latin1')]);
    const overlapStr = overlapBuf.toString('latin1');
    const c2Start = overlapStr.indexOf(`<${overlapSlot}>`, baseLen10);
    const c2End = c2Start + overlapSlot.length + 2;
    const tail2 = overlapBuf.length - c2End;
    const overlapPat = '[0 00000000 00000000 00000000]';
    const overlapReal = `[0 120 ${c2End} ${tail2}]`.padEnd(overlapPat.length, ' ');
    overlapBuf.write(overlapReal, overlapStr.indexOf(overlapPat, baseLen10), overlapPat.length, 'latin1');

    const h10aRes = await auditBuffer(overlapBuf, 'H10a Overlapping Non-Covering Co-Sig');
    assert(h10aRes.signatures.length === 2, 'H10a: Both signatures parsed');
    assert(h10aRes.signatures[0].isEnclosedBySubsequent === false, 'H10a: Co-signature with l0 < prevEnd does NOT falsely mark Revision 1 as isEnclosedBySubsequent');

    // H10b: /adbe.pkcs7.sha1 without signedAttrs and stripped empty eContent MUST fail closed (hashMatches === false)
    const { pdfBytes: sha1StripPdf } = await buildAndSignPdf(
      { Type: 'Sig', SubFilter: 'adbe.pkcs7.sha1' },
      (signedBytes) => {
        const p7 = forge.pkcs7.createSignedData();
        p7.content = forge.util.createBuffer(signedBytes.toString('binary'));
        p7.addCertificate(c10);
        p7.addSigner({
          key: k10.privateKey,
          certificate: c10,
          digestAlgorithm: forge.pki.oids.sha1,
        });
        p7.sign({ detached: true });
        return Buffer.from(forge.asn1.toDer(p7.toAsn1()).getBytes(), 'binary');
      }
    );
    const h10bRes = await auditBuffer(Buffer.from(sha1StripPdf), 'H10b adbe.pkcs7.sha1 stripped eContent');
    assert(h10bRes.signatures[0].hashMatches === false, 'H10b: /adbe.pkcs7.sha1 without signedAttrs and empty eContent fails closed (hashMatches === false)');

    // H10c: No-signedAttrs /adbe.pkcs7.detached with RSA-PSS (UNSUPPORTED_ALGORITHM) -> hashMatches MUST be false & digestSkippedUnsupported true
    const { pdfBytes: noAttrPssPdf } = await buildAndSignPdf(
      { Type: 'Sig', SubFilter: 'adbe.pkcs7.detached' },
      (signedBytes) => {
        const p7 = forge.pkcs7.createSignedData();
        p7.content = forge.util.createBuffer(signedBytes.toString('binary'));
        p7.addCertificate(c10);
        p7.addSigner({
          key: k10.privateKey,
          certificate: c10,
          digestAlgorithm: forge.pki.oids.sha256,
        });
        p7.sign({ detached: true });
        const asn1 = p7.toAsn1();
        const sdSeq = asn1.value[1].value[0];
        const siNode = sdSeq.value[sdSeq.value.length - 1].value[0];
        // Change digestEncryptionAlgorithm OID (index 3 when no signedAttrs) -> rsassa-pss 1.2.840.113549.1.1.10
        siNode.value[3].value[0].value = forge.asn1.oidToDer('1.2.840.113549.1.1.10').getBytes();
        return Buffer.from(forge.asn1.toDer(asn1).getBytes(), 'binary');
      }
    );
    const h10cRes = await auditBuffer(Buffer.from(noAttrPssPdf), 'H10c No-signedAttrs RSA-PSS');
    assert(
      h10cRes.signatures[0].mathSignatureStatus === 'UNSUPPORTED_ALGORITHM' &&
        h10cRes.signatures[0].hashMatches === false &&
        h10cRes.signatures[0].digestSkippedUnsupported === true,
      'H10c: No-signedAttrs RSA-PSS does NOT falsely set hashMatches=true (digestSkippedUnsupported=true)'
    );

    // H10d: Unrecognized digest OID (MD5 1.2.840.113549.2.5) -> UNSUPPORTED_ALGORITHM with raw OID (NOT SHA-256 tamper)
    const { pdfBytes: md5Pdf } = await buildAndSignPdf(
      { Type: 'Sig', SubFilter: 'ETSI.CAdES.detached' },
      (signedBytes) => {
        const p7 = forge.pkcs7.createSignedData();
        p7.content = forge.util.createBuffer(signedBytes.toString('binary'));
        p7.addCertificate(c10);
        p7.addSigner({
          key: k10.privateKey,
          certificate: c10,
          digestAlgorithm: forge.pki.oids.md5,
          authenticatedAttributes: [
            { type: forge.pki.oids.contentType, value: forge.pki.oids.data },
            { type: forge.pki.oids.messageDigest },
          ],
        });
        p7.sign({ detached: true });
        return Buffer.from(forge.asn1.toDer(p7.toAsn1()).getBytes(), 'binary');
      }
    );
    const h10dRes = await auditBuffer(Buffer.from(md5Pdf), 'H10d Unrecognized Digest OID (MD5)');
    assert(
      h10dRes.signatures[0].mathSignatureStatus === 'UNSUPPORTED_ALGORITHM' &&
        h10dRes.signatures[0].digestSkippedUnsupported === true &&
        h10dRes.signatures[0].sigAlgorithmLabel.includes('1.2.840.113549.2.5'),
      'H10d: Unrecognized digest OID (MD5) reports UNSUPPORTED_ALGORITHM with raw OID instead of false SHA-256 tamper'
    );

    // H10e: DocTimeStamp with SHA-1 PDF imprint wrapped in SHA-256 TSA signature flags isSha1 === true
    const { pdfBytes: sha1TstPdf } = await buildAndSignPdf(
      { Type: 'DocTimeStamp', SubFilter: 'ETSI.RFC3161' },
      (signedBytes) => {
        const mdPdf1 = forge.md.sha1.create();
        mdPdf1.update(signedBytes.toString('binary'));
        const pdfDigestRaw = mdPdf1.digest().getBytes();
        const tstInfoAsn1 = forge.asn1.create(forge.asn1.Class.UNIVERSAL, forge.asn1.Type.SEQUENCE, true, [
          forge.asn1.create(forge.asn1.Class.UNIVERSAL, forge.asn1.Type.INTEGER, false, '\x01'),
          forge.asn1.create(forge.asn1.Class.UNIVERSAL, forge.asn1.Type.OID, false, forge.asn1.oidToDer('1.2.3.4.5').getBytes()),
          forge.asn1.create(forge.asn1.Class.UNIVERSAL, forge.asn1.Type.SEQUENCE, true, [
            forge.asn1.create(forge.asn1.Class.UNIVERSAL, forge.asn1.Type.SEQUENCE, true, [
              forge.asn1.create(forge.asn1.Class.UNIVERSAL, forge.asn1.Type.OID, false, forge.asn1.oidToDer(forge.pki.oids.sha1).getBytes()),
              forge.asn1.create(forge.asn1.Class.UNIVERSAL, forge.asn1.Type.NULL, false, ''),
            ]),
            forge.asn1.create(forge.asn1.Class.UNIVERSAL, forge.asn1.Type.OCTETSTRING, false, pdfDigestRaw),
          ]),
          forge.asn1.create(forge.asn1.Class.UNIVERSAL, forge.asn1.Type.INTEGER, false, '\x2a'),
          forge.asn1.create(forge.asn1.Class.UNIVERSAL, forge.asn1.Type.GENERALIZEDTIME, false, '20261201120000Z'),
        ]);
        const tstDerRaw = forge.asn1.toDer(tstInfoAsn1).getBytes();
        const tstMd = forge.md.sha256.create();
        tstMd.update(tstDerRaw);
        const attrCt = forge.asn1.create(forge.asn1.Class.UNIVERSAL, forge.asn1.Type.SEQUENCE, true, [
          forge.asn1.create(forge.asn1.Class.UNIVERSAL, forge.asn1.Type.OID, false, forge.asn1.oidToDer(forge.pki.oids.contentType).getBytes()),
          forge.asn1.create(forge.asn1.Class.UNIVERSAL, forge.asn1.Type.SET, true, [
            forge.asn1.create(forge.asn1.Class.UNIVERSAL, forge.asn1.Type.OID, false, forge.asn1.oidToDer('1.2.840.113549.1.9.16.1.4').getBytes()),
          ]),
        ]);
        const attrMd = forge.asn1.create(forge.asn1.Class.UNIVERSAL, forge.asn1.Type.SEQUENCE, true, [
          forge.asn1.create(forge.asn1.Class.UNIVERSAL, forge.asn1.Type.OID, false, forge.asn1.oidToDer(forge.pki.oids.messageDigest).getBytes()),
          forge.asn1.create(forge.asn1.Class.UNIVERSAL, forge.asn1.Type.SET, true, [
            forge.asn1.create(forge.asn1.Class.UNIVERSAL, forge.asn1.Type.OCTETSTRING, false, tstMd.digest().getBytes()),
          ]),
        ]);
        const attrs = [attrCt, attrMd].sort((a, b) => (forge.asn1.toDer(a).getBytes() < forge.asn1.toDer(b).getBytes() ? -1 : 1));
        const sigMd = forge.md.sha256.create();
        sigMd.update(forge.asn1.toDer(forge.asn1.create(forge.asn1.Class.UNIVERSAL, forge.asn1.Type.SET, true, attrs)).getBytes());
        const siAsn1 = forge.asn1.create(forge.asn1.Class.UNIVERSAL, forge.asn1.Type.SEQUENCE, true, [
          forge.asn1.create(forge.asn1.Class.UNIVERSAL, forge.asn1.Type.INTEGER, false, '\x01'),
          forge.asn1.create(forge.asn1.Class.UNIVERSAL, forge.asn1.Type.SEQUENCE, true, [
            forge.pki.distinguishedNameToAsn1(c10.issuer),
            forge.asn1.create(forge.asn1.Class.UNIVERSAL, forge.asn1.Type.INTEGER, false, forge.util.hexToBytes('1A')),
          ]),
          forge.asn1.create(forge.asn1.Class.UNIVERSAL, forge.asn1.Type.SEQUENCE, true, [
            forge.asn1.create(forge.asn1.Class.UNIVERSAL, forge.asn1.Type.OID, false, forge.asn1.oidToDer(forge.pki.oids.sha256).getBytes()),
            forge.asn1.create(forge.asn1.Class.UNIVERSAL, forge.asn1.Type.NULL, false, ''),
          ]),
          forge.asn1.create(forge.asn1.Class.CONTEXT_SPECIFIC, 0, true, attrs),
          forge.asn1.create(forge.asn1.Class.UNIVERSAL, forge.asn1.Type.SEQUENCE, true, [
            forge.asn1.create(forge.asn1.Class.UNIVERSAL, forge.asn1.Type.OID, false, forge.asn1.oidToDer(forge.pki.oids.rsaEncryption).getBytes()),
            forge.asn1.create(forge.asn1.Class.UNIVERSAL, forge.asn1.Type.NULL, false, ''),
          ]),
          forge.asn1.create(forge.asn1.Class.UNIVERSAL, forge.asn1.Type.OCTETSTRING, false, k10.privateKey.sign(sigMd)),
        ]);
        const sdAsn1 = forge.asn1.create(forge.asn1.Class.UNIVERSAL, forge.asn1.Type.SEQUENCE, true, [
          forge.asn1.create(forge.asn1.Class.UNIVERSAL, forge.asn1.Type.INTEGER, false, '\x03'),
          forge.asn1.create(forge.asn1.Class.UNIVERSAL, forge.asn1.Type.SET, true, [
            forge.asn1.create(forge.asn1.Class.UNIVERSAL, forge.asn1.Type.SEQUENCE, true, [
              forge.asn1.create(forge.asn1.Class.UNIVERSAL, forge.asn1.Type.OID, false, forge.asn1.oidToDer(forge.pki.oids.sha256).getBytes()),
              forge.asn1.create(forge.asn1.Class.UNIVERSAL, forge.asn1.Type.NULL, false, ''),
            ]),
          ]),
          forge.asn1.create(forge.asn1.Class.UNIVERSAL, forge.asn1.Type.SEQUENCE, true, [
            forge.asn1.create(forge.asn1.Class.UNIVERSAL, forge.asn1.Type.OID, false, forge.asn1.oidToDer('1.2.840.113549.1.9.16.1.4').getBytes()),
            forge.asn1.create(forge.asn1.Class.CONTEXT_SPECIFIC, 0, true, [
              forge.asn1.create(forge.asn1.Class.UNIVERSAL, forge.asn1.Type.OCTETSTRING, false, tstDerRaw),
            ]),
          ]),
          forge.asn1.create(forge.asn1.Class.CONTEXT_SPECIFIC, 0, true, [forge.pki.certificateToAsn1(c10)]),
          forge.asn1.create(forge.asn1.Class.UNIVERSAL, forge.asn1.Type.SET, true, [siAsn1]),
        ]);
        const ci = forge.asn1.create(forge.asn1.Class.UNIVERSAL, forge.asn1.Type.SEQUENCE, true, [
          forge.asn1.create(forge.asn1.Class.UNIVERSAL, forge.asn1.Type.OID, false, forge.asn1.oidToDer(forge.pki.oids.signedData).getBytes()),
          forge.asn1.create(forge.asn1.Class.CONTEXT_SPECIFIC, 0, true, [sdAsn1]),
        ]);
        return Buffer.from(forge.asn1.toDer(ci).getBytes(), 'binary');
      }
    );
    const h10eRes = await auditBuffer(Buffer.from(sha1TstPdf), 'H10e DocTimeStamp SHA-1 Imprint');
    assert(
      h10eRes.signatures[0].hashMatches === true && h10eRes.signatures[0].mathSignatureStatus === 'VALID' && h10eRes.signatures[0].isSha1 === true,
      'H10e: DocTimeStamp with SHA-1 messageImprint and SHA-256 TSA signature flags isSha1 === true'
    );
  }

  // H11: BER indefinite-length signedAttrs (0xA0 0x80 ... 0x00 0x00) + nested indefinite SET (0x31 0x80 ... 0x00 0x00)
  {
    const { keys: k11, cert: c11 } = makeSelfOrIssuedCert({ commonName: 'BER Indefinite Signer', serialHex: '1B' });
    const buildBerIndefPdf = async (tamperAttr, nestedIndef) =>
      buildAndSignPdf({ Type: 'Sig', SubFilter: 'ETSI.CAdES.detached' }, (signedBytes) => {
        const p7 = forge.pkcs7.createSignedData();
        p7.content = forge.util.createBuffer(signedBytes.toString('binary'));
        p7.addCertificate(c11);
        p7.addSigner({
          key: k11.privateKey,
          certificate: c11,
          digestAlgorithm: forge.pki.oids.sha256,
          authenticatedAttributes: [
            { type: forge.pki.oids.contentType, value: forge.pki.oids.data },
            { type: forge.pki.oids.messageDigest },
          ],
        });
        p7.sign({ detached: true });
        const asn1 = p7.toAsn1();
        const sdSeq = asn1.value[1].value[0];
        const siNode = sdSeq.value[sdSeq.value.length - 1].value[0];
        const origSignedAttrs = siNode.value[3]; // 0xA0 definite
        const attrBuffers = origSignedAttrs.value.map((attr) => {
          if (nestedIndef) {
            // Re-encode inner AttributeValue SET (attr.value[1]) as BER indefinite 0x31 0x80 ... 0x00 0x00
            const oidDer = Buffer.from(forge.asn1.toDer(attr.value[0]).getBytes(), 'binary');
            const setVals = Buffer.concat(
              attr.value[1].value.map((v) => Buffer.from(forge.asn1.toDer(v).getBytes(), 'binary'))
            );
            const indefSet = Buffer.concat([Buffer.from([0x31, 0x80]), setVals, Buffer.from([0x00, 0x00])]);
            const seqLen = oidDer.length + indefSet.length;
            const seqHdr = seqLen < 128 ? Buffer.from([0x30, seqLen]) : Buffer.from([0x30, 0x81, seqLen]);
            return Buffer.concat([seqHdr, oidDer, indefSet]);
          }
          return Buffer.from(forge.asn1.toDer(attr).getBytes(), 'binary');
        });
        if (tamperAttr) {
          // Flip last byte of messageDigest attribute value AFTER signing!
          const lastAttr = attrBuffers[attrBuffers.length - 1];
          lastAttr[lastAttr.length - 1] ^= 0x01;
        }
        const indefSignedAttrs = Buffer.concat([
          Buffer.from([0xa0, 0x80]),
          ...attrBuffers,
          Buffer.from([0x00, 0x00]),
        ]);
        const derBefore = Buffer.from(forge.asn1.toDer(asn1).getBytes(), 'binary');
        const origAttrsDer = Buffer.from(forge.asn1.toDer(origSignedAttrs).getBytes(), 'binary');
        const pos = derBefore.indexOf(origAttrsDer);
        if (pos === -1) throw new Error('Could not locate signedAttrs DER bytes for BER rewrite');
        // Note: outer CMS SEQUENCE/SET lengths only change if parent uses definite lengths, so wrap using BER indefinite SignedData/ContentInfo/SignerInfo
        const vDer = Buffer.from(forge.asn1.toDer(siNode.value[0]).getBytes(), 'binary');
        const sidDer = Buffer.from(forge.asn1.toDer(siNode.value[1]).getBytes(), 'binary');
        const digDer = Buffer.from(forge.asn1.toDer(siNode.value[2]).getBytes(), 'binary');
        const sigAlgDer = Buffer.from(forge.asn1.toDer(siNode.value[4]).getBytes(), 'binary');
        const sigValDer = Buffer.from(forge.asn1.toDer(siNode.value[5]).getBytes(), 'binary');
        const siBer = Buffer.concat([
          Buffer.from([0x30, 0x80]),
          vDer, sidDer, digDer, indefSignedAttrs, sigAlgDer, sigValDer,
          Buffer.from([0x00, 0x00]),
        ]);
        const siSetBer = Buffer.concat([Buffer.from([0x31, 0x80]), siBer, Buffer.from([0x00, 0x00])]);
        const sdVer = Buffer.from(forge.asn1.toDer(sdSeq.value[0]).getBytes(), 'binary');
        const sdDigs = Buffer.from(forge.asn1.toDer(sdSeq.value[1]).getBytes(), 'binary');
        const sdEci = Buffer.from(forge.asn1.toDer(sdSeq.value[2]).getBytes(), 'binary');
        const sdCerts = Buffer.from(forge.asn1.toDer(sdSeq.value[3]).getBytes(), 'binary');
        const sdBer = Buffer.concat([
          Buffer.from([0x30, 0x80]),
          sdVer, sdDigs, sdEci, sdCerts, siSetBer,
          Buffer.from([0x00, 0x00]),
        ]);
        const eciWrapped = Buffer.concat([Buffer.from([0xa0, 0x80]), sdBer, Buffer.from([0x00, 0x00])]);
        const sdOid = Buffer.from(forge.asn1.toDer(asn1.value[0]).getBytes(), 'binary');
        return Buffer.concat([Buffer.from([0x30, 0x80]), sdOid, eciWrapped, Buffer.from([0x00, 0x00])]);
      });

    const { pdfBytes: berOkPdf } = await buildBerIndefPdf(false, false);
    const h11Ok = await auditBuffer(Buffer.from(berOkPdf), 'H11 BER Indefinite signedAttrs');
    assert(
      h11Ok.signatures.length === 1 && h11Ok.signatures[0].hashMatches === true && h11Ok.signatures[0].mathSignatureStatus === 'VALID',
      'H11a: BER indefinite-length signedAttrs (0xA0 0x80 ... 0x00 0x00) re-encoded to DER SET and verified VALID'
    );

    const { pdfBytes: berNestedOkPdf } = await buildBerIndefPdf(false, true);
    const h11Nested = await auditBuffer(Buffer.from(berNestedOkPdf), 'H11b Nested BER Indefinite SET in signedAttrs');
    assert(
      h11Nested.signatures.length === 1 && h11Nested.signatures[0].mathSignatureStatus === 'VALID',
      'H11b: Nested BER indefinite SET inside signedAttrs converted cleanly to DER and verified VALID'
    );

    const { pdfBytes: berTamperPdf } = await buildBerIndefPdf(true, false);
    const h11Bad = await auditBuffer(Buffer.from(berTamperPdf), 'H11c Tampered BER Indefinite signedAttrs');
    assert(
      h11Bad.signatures[0].mathSignatureStatus === 'INVALID',
      'H11c: Tampered BER indefinite-length signedAttrs rejected as INVALID'
    );
  }

  // H12: X.509 v1 Certificate (omits explicit [0] version tag in TBSCertificate)
  {
    const { keys: k12, cert: c12Base } = makeSelfOrIssuedCert({ commonName: 'X509 V1 Legacy Signer', org: 'V1 Org', serialHex: '1C' });
    const v1CertAsn1 = forge.pki.certificateToAsn1(c12Base);
    // Remove [0] EXPLICIT version at tbs.value[0]
    v1CertAsn1.value[0].value.shift();
    const v1TbsDer = forge.asn1.toDer(v1CertAsn1.value[0]).getBytes();
    const v1Md = forge.md.sha256.create();
    v1Md.update(v1TbsDer, 'raw');
    const v1Sig = k12.privateKey.sign(v1Md);
    v1CertAsn1.value[2] = forge.asn1.create(forge.asn1.Class.UNIVERSAL, forge.asn1.Type.BITSTRING, false, '\x00' + v1Sig);

    const { pdfBytes: v1Pdf } = await buildAndSignPdf({ Type: 'Sig', SubFilter: 'ETSI.CAdES.detached' }, (signedBytes) => {
      const p7 = forge.pkcs7.createSignedData();
      p7.content = forge.util.createBuffer(signedBytes.toString('binary'));
      p7.addCertificate(c12Base);
      p7.addSigner({
        key: k12.privateKey,
        certificate: c12Base,
        digestAlgorithm: forge.pki.oids.sha256,
        authenticatedAttributes: [
          { type: forge.pki.oids.contentType, value: forge.pki.oids.data },
          { type: forge.pki.oids.messageDigest },
        ],
      });
      p7.sign({ detached: true });
      const asn1 = p7.toAsn1();
      const sdSeq = asn1.value[1].value[0];
      // Replace embedded cert in SignedData.certificates [0] with X.509 v1 certAsn1
      const certsNode = sdSeq.value.find((n) => n.tagClass === forge.asn1.Class.CONTEXT_SPECIFIC && n.type === 0);
      certsNode.value[0] = v1CertAsn1;
      return Buffer.from(forge.asn1.toDer(asn1).getBytes(), 'binary');
    });
    const h12Res = await auditBuffer(Buffer.from(v1Pdf), 'H12 X.509 v1 Certificate');
    assert(
      h12Res.signatures.length === 1 &&
        h12Res.signatures[0].matchedCert !== null &&
        h12Res.signatures[0].cmsInfo.subject.CN === 'X509 V1 Legacy Signer' &&
        h12Res.signatures[0].rsaKeyBits === 2048 &&
        h12Res.signatures[0].sidMatched === true &&
        h12Res.signatures[0].mathSignatureStatus === 'VALID',
      'H12: X.509 v1 certificate (without [0] version tag) parsed and verified cleanly'
    );
  }

  // H13: TeletexString (0x14) DN with Spanish Latin-1 octets decoded cleanly without U+FFFD
  {
    const { keys: k13, cert: c13 } = makeSelfOrIssuedCert({ commonName: 'PLACEHOLDER', org: 'PLACEHOLDER', serialHex: '1D' });
    const t61CertAsn1 = forge.pki.certificateToAsn1(c13);
    const setT61Cn = (dnSeq) => {
      for (const rdn of dnSeq.value) {
        const atv = rdn.value[0];
        const oid = forge.asn1.derToOid(atv.value[0].value);
        if (oid === '2.5.4.3') {
          atv.value[1] = forge.asn1.create(
            forge.asn1.Class.UNIVERSAL,
            0x14, // TeletexString / T61String
            false,
            Buffer.from('MARÍA PEÑA', 'latin1').toString('binary')
          );
        } else if (oid === '2.5.4.10') {
          atv.value[1] = forge.asn1.create(
            forge.asn1.Class.UNIVERSAL,
            0x14, // TeletexString / T61String
            false,
            Buffer.from('FÁBRICA ESPAÑA', 'latin1').toString('binary')
          );
        }
      }
    };
    setT61Cn(t61CertAsn1.value[0].value[3]);
    setT61Cn(t61CertAsn1.value[0].value[5]);
    const t61TbsDer = forge.asn1.toDer(t61CertAsn1.value[0]).getBytes();
    const t61Md = forge.md.sha256.create();
    t61Md.update(t61TbsDer, 'raw');
    t61CertAsn1.value[2] = forge.asn1.create(
      forge.asn1.Class.UNIVERSAL,
      forge.asn1.Type.BITSTRING,
      false,
      '\x00' + k13.privateKey.sign(t61Md)
    );

    const { pdfBytes: t61Pdf } = await buildAndSignPdf({ Type: 'Sig', SubFilter: 'ETSI.CAdES.detached' }, (signedBytes) => {
      const p7 = forge.pkcs7.createSignedData();
      p7.content = forge.util.createBuffer(signedBytes.toString('binary'));
      p7.addCertificate(c13);
      p7.addSigner({
        key: k13.privateKey,
        certificate: c13,
        digestAlgorithm: forge.pki.oids.sha256,
        authenticatedAttributes: [
          { type: forge.pki.oids.contentType, value: forge.pki.oids.data },
          { type: forge.pki.oids.messageDigest },
        ],
      });
      p7.sign({ detached: true });
      const asn1 = p7.toAsn1();
      const sdSeq = asn1.value[1].value[0];
      const certsNode = sdSeq.value.find((n) => n.tagClass === forge.asn1.Class.CONTEXT_SPECIFIC && n.type === 0);
      certsNode.value[0] = t61CertAsn1;
      const siNode = sdSeq.value[sdSeq.value.length - 1].value[0];
      siNode.value[1].value[0] = forge.asn1.fromDer(forge.util.createBuffer(forge.asn1.toDer(t61CertAsn1.value[0].value[3]).getBytes()));
      return Buffer.from(forge.asn1.toDer(asn1).getBytes(), 'binary');
    });
    const h13Res = await auditBuffer(Buffer.from(t61Pdf), 'H13 TeletexString 0x14 Latin-1 DN');
    const cn13 = h13Res.signatures[0]?.cmsInfo?.subject?.CN || '';
    const org13 = h13Res.signatures[0]?.cmsInfo?.subject?.O || '';
    assert(
      cn13 === 'MARÍA PEÑA' && org13 === 'FÁBRICA ESPAÑA' && !cn13.includes('\ufffd') && h13Res.signatures[0].mathSignatureStatus === 'VALID',
      `H13: TeletexString (0x14) decoded cleanly as Latin-1 ("${cn13}" / "${org13}") without U+FFFD`
    );
  }

  // H14: Synthetic ECDSA P-256 PAdES signature (verified unconditionally even in --ci-synthetic)
  {
    const nodeCrypto = require('crypto');
    const { privateKey: ecPriv, publicKey: ecPub } = nodeCrypto.generateKeyPairSync('ec', { namedCurve: 'P-256' });
    const spkiDer = ecPub.export({ type: 'spki', format: 'der' });
    const ecDn = forge.pki.distinguishedNameToAsn1({
      attributes: [{ type: '2.5.4.3', value: 'ECDSA P-256 Synthetic', valueTagClass: forge.asn1.Type.UTF8 }],
    });
    const ecTbs = forge.asn1.create(forge.asn1.Class.UNIVERSAL, forge.asn1.Type.SEQUENCE, true, [
      forge.asn1.create(forge.asn1.Class.CONTEXT_SPECIFIC, 0, true, [
        forge.asn1.create(forge.asn1.Class.UNIVERSAL, forge.asn1.Type.INTEGER, false, '\x02'),
      ]),
      forge.asn1.create(forge.asn1.Class.UNIVERSAL, forge.asn1.Type.INTEGER, false, '\x2a'),
      forge.asn1.create(forge.asn1.Class.UNIVERSAL, forge.asn1.Type.SEQUENCE, true, [
        forge.asn1.create(forge.asn1.Class.UNIVERSAL, forge.asn1.Type.OID, false, forge.asn1.oidToDer('1.2.840.10045.4.3.2').getBytes()),
      ]),
      ecDn,
      forge.asn1.create(forge.asn1.Class.UNIVERSAL, forge.asn1.Type.SEQUENCE, true, [
        forge.asn1.create(forge.asn1.Class.UNIVERSAL, forge.asn1.Type.UTCTIME, false, '260101000000Z'),
        forge.asn1.create(forge.asn1.Class.UNIVERSAL, forge.asn1.Type.UTCTIME, false, '271231235959Z'),
      ]),
      ecDn,
      forge.asn1.fromDer(forge.util.createBuffer(Buffer.from(spkiDer).toString('binary'))),
    ]);
    const ecTbsBuf = Buffer.from(forge.asn1.toDer(ecTbs).getBytes(), 'binary');
    const ecCertSig = nodeCrypto.sign('sha256', ecTbsBuf, ecPriv);
    const ecCertAsn1 = forge.asn1.create(forge.asn1.Class.UNIVERSAL, forge.asn1.Type.SEQUENCE, true, [
      ecTbs,
      forge.asn1.create(forge.asn1.Class.UNIVERSAL, forge.asn1.Type.SEQUENCE, true, [
        forge.asn1.create(forge.asn1.Class.UNIVERSAL, forge.asn1.Type.OID, false, forge.asn1.oidToDer('1.2.840.10045.4.3.2').getBytes()),
      ]),
      forge.asn1.create(forge.asn1.Class.UNIVERSAL, forge.asn1.Type.BITSTRING, false, '\x00' + ecCertSig.toString('binary')),
    ]);

    const buildEcPdf = async (tamperSig) =>
      buildAndSignPdf({ Type: 'Sig', SubFilter: 'ETSI.CAdES.detached' }, (signedBytes) => {
        const pdfHash = nodeCrypto.createHash('sha256').update(signedBytes).digest();
        const attrCt = forge.asn1.create(forge.asn1.Class.UNIVERSAL, forge.asn1.Type.SEQUENCE, true, [
          forge.asn1.create(forge.asn1.Class.UNIVERSAL, forge.asn1.Type.OID, false, forge.asn1.oidToDer(forge.pki.oids.contentType).getBytes()),
          forge.asn1.create(forge.asn1.Class.UNIVERSAL, forge.asn1.Type.SET, true, [
            forge.asn1.create(forge.asn1.Class.UNIVERSAL, forge.asn1.Type.OID, false, forge.asn1.oidToDer(forge.pki.oids.data).getBytes()),
          ]),
        ]);
        const attrMd = forge.asn1.create(forge.asn1.Class.UNIVERSAL, forge.asn1.Type.SEQUENCE, true, [
          forge.asn1.create(forge.asn1.Class.UNIVERSAL, forge.asn1.Type.OID, false, forge.asn1.oidToDer(forge.pki.oids.messageDigest).getBytes()),
          forge.asn1.create(forge.asn1.Class.UNIVERSAL, forge.asn1.Type.SET, true, [
            forge.asn1.create(forge.asn1.Class.UNIVERSAL, forge.asn1.Type.OCTETSTRING, false, pdfHash.toString('binary')),
          ]),
        ]);
        const attrs = [attrCt, attrMd].sort((a, b) => (forge.asn1.toDer(a).getBytes() < forge.asn1.toDer(b).getBytes() ? -1 : 1));
        const setBytes = Buffer.from(forge.asn1.toDer(forge.asn1.create(forge.asn1.Class.UNIVERSAL, forge.asn1.Type.SET, true, attrs)).getBytes(), 'binary');
        const sigDer = Buffer.from(nodeCrypto.sign('sha256', setBytes, ecPriv));
        if (tamperSig) sigDer[sigDer.length - 1] ^= 0x01;

        const si = forge.asn1.create(forge.asn1.Class.UNIVERSAL, forge.asn1.Type.SEQUENCE, true, [
          forge.asn1.create(forge.asn1.Class.UNIVERSAL, forge.asn1.Type.INTEGER, false, '\x01'),
          forge.asn1.create(forge.asn1.Class.UNIVERSAL, forge.asn1.Type.SEQUENCE, true, [
            ecDn,
            forge.asn1.create(forge.asn1.Class.UNIVERSAL, forge.asn1.Type.INTEGER, false, '\x2a'),
          ]),
          forge.asn1.create(forge.asn1.Class.UNIVERSAL, forge.asn1.Type.SEQUENCE, true, [
            forge.asn1.create(forge.asn1.Class.UNIVERSAL, forge.asn1.Type.OID, false, forge.asn1.oidToDer(forge.pki.oids.sha256).getBytes()),
            forge.asn1.create(forge.asn1.Class.UNIVERSAL, forge.asn1.Type.NULL, false, ''),
          ]),
          forge.asn1.create(forge.asn1.Class.CONTEXT_SPECIFIC, 0, true, attrs),
          forge.asn1.create(forge.asn1.Class.UNIVERSAL, forge.asn1.Type.SEQUENCE, true, [
            forge.asn1.create(forge.asn1.Class.UNIVERSAL, forge.asn1.Type.OID, false, forge.asn1.oidToDer('1.2.840.10045.4.3.2').getBytes()),
          ]),
          forge.asn1.create(forge.asn1.Class.UNIVERSAL, forge.asn1.Type.OCTETSTRING, false, sigDer.toString('binary')),
        ]);
        const sd = forge.asn1.create(forge.asn1.Class.UNIVERSAL, forge.asn1.Type.SEQUENCE, true, [
          forge.asn1.create(forge.asn1.Class.UNIVERSAL, forge.asn1.Type.INTEGER, false, '\x01'),
          forge.asn1.create(forge.asn1.Class.UNIVERSAL, forge.asn1.Type.SET, true, [
            forge.asn1.create(forge.asn1.Class.UNIVERSAL, forge.asn1.Type.SEQUENCE, true, [
              forge.asn1.create(forge.asn1.Class.UNIVERSAL, forge.asn1.Type.OID, false, forge.asn1.oidToDer(forge.pki.oids.sha256).getBytes()),
              forge.asn1.create(forge.asn1.Class.UNIVERSAL, forge.asn1.Type.NULL, false, ''),
            ]),
          ]),
          forge.asn1.create(forge.asn1.Class.UNIVERSAL, forge.asn1.Type.SEQUENCE, true, [
            forge.asn1.create(forge.asn1.Class.UNIVERSAL, forge.asn1.Type.OID, false, forge.asn1.oidToDer(forge.pki.oids.data).getBytes()),
          ]),
          forge.asn1.create(forge.asn1.Class.CONTEXT_SPECIFIC, 0, true, [ecCertAsn1]),
          forge.asn1.create(forge.asn1.Class.UNIVERSAL, forge.asn1.Type.SET, true, [si]),
        ]);
        const ci = forge.asn1.create(forge.asn1.Class.UNIVERSAL, forge.asn1.Type.SEQUENCE, true, [
          forge.asn1.create(forge.asn1.Class.UNIVERSAL, forge.asn1.Type.OID, false, forge.asn1.oidToDer(forge.pki.oids.signedData).getBytes()),
          forge.asn1.create(forge.asn1.Class.CONTEXT_SPECIFIC, 0, true, [sd]),
        ]);
        return Buffer.from(forge.asn1.toDer(ci).getBytes(), 'binary');
      });

    const { pdfBytes: ecOkPdf } = await buildEcPdf(false);
    const h14Ok = await auditBuffer(Buffer.from(ecOkPdf), 'H14a Synthetic ECDSA P-256 Valid');
    assert(
      h14Ok.signatures.length === 1 &&
        h14Ok.signatures[0].mathSignatureStatus === 'VALID' &&
        h14Ok.signatures[0].sigAlgorithmLabel.includes('ECDSA (P-256)'),
      'H14a: Synthetic ECDSA P-256 signature verified VALID under --ci-synthetic'
    );

    const { pdfBytes: ecBadPdf } = await buildEcPdf(true);
    const h14Bad = await auditBuffer(Buffer.from(ecBadPdf), 'H14b Synthetic ECDSA P-256 Tampered');
    assert(
      h14Bad.signatures[0].mathSignatureStatus === 'INVALID',
      'H14b: Tampered synthetic ECDSA P-256 signature rejected as INVALID'
    );
  }

  // H15: SignerIdentifier (sid) mismatch reports sidMatched === false
  {
    const { keys: k15, cert: c15 } = makeSelfOrIssuedCert({ commonName: 'SID Mismatch Signer', serialHex: '20' });
    const { pdfBytes: sidBadPdf } = await buildAndSignPdf({ Type: 'Sig', SubFilter: 'ETSI.CAdES.detached' }, (signedBytes) => {
      const p7 = forge.pkcs7.createSignedData();
      p7.content = forge.util.createBuffer(signedBytes.toString('binary'));
      p7.addCertificate(c15);
      p7.addSigner({
        key: k15.privateKey,
        certificate: c15,
        digestAlgorithm: forge.pki.oids.sha256,
        authenticatedAttributes: [
          { type: forge.pki.oids.contentType, value: forge.pki.oids.data },
          { type: forge.pki.oids.messageDigest },
        ],
      });
      p7.sign({ detached: true });
      const asn1 = p7.toAsn1();
      const sdSeq = asn1.value[1].value[0];
      const siNode = sdSeq.value[sdSeq.value.length - 1].value[0];
      // Mutate SignerIdentifier serialNumber from 0x20 to 0x7F
      siNode.value[1].value[1] = forge.asn1.create(forge.asn1.Class.UNIVERSAL, forge.asn1.Type.INTEGER, false, '\x7f');
      return Buffer.from(forge.asn1.toDer(asn1).getBytes(), 'binary');
    });
    const h15Res = await auditBuffer(Buffer.from(sidBadPdf), 'H15 SignerIdentifier Mismatch');
    assert(
      h15Res.signatures.length === 1 && h15Res.signatures[0].sidMatched === false && h15Res.signatures[0].matchedCert !== null,
      'H15: SignerIdentifier serial mismatch sets sidMatched === false cleanly'
    );
  }

  // H16: decodeOid multi-byte VLQ first subidentifier (joint-iso-itu-t arc >= 48)
  {
    const { decodeOid } = m.exports;
    // 2.48 -> 2*40+48 = 128 -> VLQ [0x81, 0x00]
    const n1 = parseAsn1(new Uint8Array([0x06, 0x02, 0x81, 0x00]));
    // 2.100.3 -> 2*40+100 = 180 -> VLQ [0x81, 0x34, 0x03]
    const n2 = parseAsn1(new Uint8Array([0x06, 0x03, 0x81, 0x34, 0x03]));
    assert(
      decodeOid(new Uint8Array([0x06, 0x02, 0x81, 0x00]), n1) === '2.48' &&
        decodeOid(new Uint8Array([0x06, 0x03, 0x81, 0x34, 0x03]), n2) === '2.100.3',
      'H16: decodeOid decodes multi-byte VLQ first subidentifiers (2.48 & 2.100.3) accurately'
    );
  }

  // H17: Literal-string /Contents (...) valid verification + trailing gap tampering rejection
  {
    const { keys: k17, cert: c17 } = makeSelfOrIssuedCert({ commonName: 'Literal Contents User', serialHex: '21' });
    const encodePdfLiteral = (buf) => {
      let out = '(';
      for (let i = 0; i < buf.length; i++) {
        const b = buf[i];
        if (b === 0x5c) out += '\\\\';
        else if (b === 0x28) out += '\\(';
        else if (b === 0x29) out += '\\)';
        else if (b === 0x0d) out += '\\r';
        else if (b === 0x0a) out += '\\n';
        else out += String.fromCharCode(b);
      }
      return out + ')';
    };
    const slotLen17 = 14000;
    const basePdf17 =
      '%PDF-1.4\n1 0 obj\n<< /Type /Catalog /Pages 2 0 R >>\nendobj\n' +
      '2 0 obj\n<< /Type /Pages /Kids [3 0 R] /Count 1 >>\nendobj\n' +
      '3 0 obj\n<< /Type /Page /Parent 2 0 R /MediaBox [0 0 612 792] >>\nendobj\n' +
      '4 0 obj\n<< /Type /Sig /Filter /Adobe.PPKLite /SubFilter /adbe.pkcs7.detached ' +
      '/ByteRange [0 1000000000 1000000000 1000000000] /Contents (' +
      'A'.repeat(slotLen17) +
      ') >>\nendobj\nxref\n0 1\n0000000000 65535 f \ntrailer\n<< /Size 5 /Root 1 0 R >>\nstartxref\n0\n%%EOF\n';
    const buf17 = Buffer.from(basePdf17, 'latin1');
    const cStart = basePdf17.indexOf('(' + 'A'.repeat(slotLen17));
    const cEnd = cStart + slotLen17 + 2;
    const brPattern17 = '/ByteRange [0 1000000000 1000000000 1000000000]';
    const brIdx17 = basePdf17.indexOf(brPattern17);
    const brNew17 = `/ByteRange [0 ${cStart} ${cEnd} ${buf17.length - cEnd}]`.padEnd(brPattern17.length, ' ');
    buf17.write(brNew17, brIdx17, 'latin1');

    const signed17Data = Buffer.concat([buf17.subarray(0, cStart), buf17.subarray(cEnd)]);
    const p7 = forge.pkcs7.createSignedData();
    p7.content = forge.util.createBuffer(signed17Data.toString('binary'));
    p7.addCertificate(c17);
    p7.addSigner({
      key: k17.privateKey,
      certificate: c17,
      digestAlgorithm: forge.pki.oids.sha256,
      authenticatedAttributes: [
        { type: forge.pki.oids.contentType, value: forge.pki.oids.data },
        { type: forge.pki.oids.messageDigest },
      ],
    });
    p7.sign({ detached: true });
    const cmsDer17 = Buffer.from(forge.asn1.toDer(p7.toAsn1()).getBytes(), 'binary');
    const litEncoded = encodePdfLiteral(cmsDer17);
    if (litEncoded.length > slotLen17 + 2) throw new Error('Literal slot overflow in H17');
    const paddedLit = litEncoded.slice(0, -1) + ' '.repeat(slotLen17 + 2 - litEncoded.length) + ')';
    // Re-sign over the space-padded literal slot length (ByteRange stays exact same offsets!)
    buf17.write(paddedLit, cStart, 'latin1');
    const h17Ok = await auditBuffer(buf17, 'H17a Literal String /Contents Valid');
    assert(
      h17Ok.signatures.length === 1 &&
        h17Ok.signatures[0].gapIntegrityValid === true &&
        h17Ok.signatures[0].hashMatches === true &&
        h17Ok.signatures[0].mathSignatureStatus === 'VALID',
      'H17a: Balanced escaped literal-string /Contents (...) verified VALID without wrapping false positive'
    );

    // Gap injection outside closed ) inside ByteRange gap must still fail gapIntegrityValid
    const buf17Bad = Buffer.from(buf17);
    const closedIdx = cStart + litEncoded.length - 1;
    buf17Bad.write(') /X 1   ', closedIdx, 'latin1');
    const h17Bad = await auditBuffer(buf17Bad, 'H17b Literal String Gap Injection');
    assert(
      h17Bad.signatures.length === 1 && h17Bad.signatures[0].gapIntegrityValid === false,
      'H17b: Trailing tokens after literal-string /Contents (...) correctly fail gapIntegrityValid'
    );
  }

  // H18: ESSCertIDv2 with unsupported hash OID (SHA3-256) returns null instead of false Certificate Substitution
  {
    const { keys: k18, cert: c18 } = makeSelfOrIssuedCert({ commonName: 'SHA3 ESS User', serialHex: '22' });
    const { pdfBytes: sha3EssPdf } = await buildAndSignPdf({ Type: 'Sig', SubFilter: 'ETSI.CAdES.detached' }, (signedBytes) => {
      const sha3Oid = '2.16.840.1.101.3.4.2.8';
      const essWithSha3 = forge.asn1.create(forge.asn1.Class.UNIVERSAL, forge.asn1.Type.SEQUENCE, true, [
        forge.asn1.create(forge.asn1.Class.UNIVERSAL, forge.asn1.Type.SEQUENCE, true, [
          forge.asn1.create(forge.asn1.Class.UNIVERSAL, forge.asn1.Type.SEQUENCE, true, [
            forge.asn1.create(forge.asn1.Class.UNIVERSAL, forge.asn1.Type.SEQUENCE, true, [
              forge.asn1.create(forge.asn1.Class.UNIVERSAL, forge.asn1.Type.OID, false, forge.asn1.oidToDer(sha3Oid).getBytes()),
            ]),
            forge.asn1.create(forge.asn1.Class.UNIVERSAL, forge.asn1.Type.OCTETSTRING, false, Buffer.alloc(32, 0xaa).toString('binary')),
          ]),
        ]),
      ]);
      const scv2Attr = forge.asn1.create(forge.asn1.Class.UNIVERSAL, forge.asn1.Type.SEQUENCE, true, [
        forge.asn1.create(forge.asn1.Class.UNIVERSAL, forge.asn1.Type.OID, false, forge.asn1.oidToDer('1.2.840.113549.1.9.16.2.47').getBytes()),
        forge.asn1.create(forge.asn1.Class.UNIVERSAL, forge.asn1.Type.SET, true, [essWithSha3]),
      ]);
      const p7 = forge.pkcs7.createSignedData();
      p7.content = forge.util.createBuffer(signedBytes.toString('binary'));
      p7.addCertificate(c18);
      p7.addSigner({
        key: k18.privateKey,
        certificate: c18,
        digestAlgorithm: forge.pki.oids.sha256,
        authenticatedAttributes: [
          { type: forge.pki.oids.contentType, value: forge.pki.oids.data },
          { type: forge.pki.oids.messageDigest },
        ],
      });
      p7.sign({ detached: true });
      const si = p7.signers[0];
      si.authenticatedAttributesAsn1.value.push(scv2Attr);
      si.authenticatedAttributesAsn1.value.sort((a, b) => {
        const da = forge.asn1.toDer(a).getBytes();
        const db = forge.asn1.toDer(b).getBytes();
        return da < db ? -1 : da > db ? 1 : 0;
      });
      const md = forge.md.sha256.create();
      md.update(
        forge.asn1
          .toDer(forge.asn1.create(forge.asn1.Class.UNIVERSAL, forge.asn1.Type.SET, true, si.authenticatedAttributesAsn1.value))
          .getBytes(),
        'raw'
      );
      si.signature = k18.privateKey.sign(md);
      const cmsAsn1 = p7.toAsn1();
      const siAsn1 = cmsAsn1.value[1].value[0].value[cmsAsn1.value[1].value[0].value.length - 1].value[0];
      siAsn1.value[3] = si.authenticatedAttributesAsn1;
      siAsn1.value[5].value = si.signature;
      return Buffer.from(forge.asn1.toDer(cmsAsn1).getBytes(), 'binary');
    });
    const h18Res = await auditBuffer(Buffer.from(sha3EssPdf), 'H18 Unsupported ESSCertIDv2 OID');
    assert(
      h18Res.signatures.length === 1 &&
        h18Res.signatures[0].signerInfo.hasPadesEssCertIdV2 === true &&
        h18Res.signatures[0].certHashMatches === null &&
        h18Res.signatures[0].certSubstitutionDetected === false &&
        h18Res.signatures[0].hasMalformedEssCert === false &&
        h18Res.signatures[0].mathSignatureStatus === 'VALID',
      'H18: Unsupported ESSCertIDv2 hash OID (SHA3-256) yields certHashMatches=null without false Certificate Substitution'
    );
  }

  // H19: ECDSA multi-leading-zero INTEGER P-1363 normalization
  {
    const { derEcdsaToP1363 } = (() => {
      // Extract derEcdsaToP1363 via inspectCmsFull/parseAsn1 context? Check directly with forged double-00 prefix in P-256 sig!
      return { derEcdsaToP1363: null };
    })();
    void derEcdsaToP1363;
    const { generateKeyPairSync, createSign } = require('crypto');
    const ec19 = generateKeyPairSync('ec', { namedCurve: 'prime256v1' });
    const ecPubDer19 = ec19.publicKey.export({ type: 'spki', format: 'der' });
    const spkiNode19 = forge.asn1.fromDer(forge.util.createBuffer(ecPubDer19));
    const { keys: _dummy19, cert: base19 } = makeSelfOrIssuedCert({ commonName: 'EC MultiZero Signer', serialHex: '23' });
    const base19Asn1 = forge.pki.certificateToAsn1(base19);
    base19Asn1.value[0].value[6] = spkiNode19;
    const ecCert19Der = Buffer.from(forge.asn1.toDer(base19Asn1).getBytes(), 'binary');
    const ecCert19Asn1 = forge.asn1.fromDer(forge.util.createBuffer(ecCert19Der));
    const ecCertHash19 = require('crypto').createHash('sha256').update(ecCert19Der).digest('binary');
    const { pdfBytes: ecDoubleZeroPdf } = await buildAndSignPdf({ Type: 'Sig', SubFilter: 'ETSI.CAdES.detached' }, (signedBytes) => {
      const pdfDigest = require('crypto').createHash('sha256').update(signedBytes).digest('binary');
      const attrs = [
        forge.asn1.create(forge.asn1.Class.UNIVERSAL, forge.asn1.Type.SEQUENCE, true, [
          forge.asn1.create(forge.asn1.Class.UNIVERSAL, forge.asn1.Type.OID, false, forge.asn1.oidToDer(forge.pki.oids.contentType).getBytes()),
          forge.asn1.create(forge.asn1.Class.UNIVERSAL, forge.asn1.Type.SET, true, [
            forge.asn1.create(forge.asn1.Class.UNIVERSAL, forge.asn1.Type.OID, false, forge.asn1.oidToDer(forge.pki.oids.data).getBytes()),
          ]),
        ]),
        forge.asn1.create(forge.asn1.Class.UNIVERSAL, forge.asn1.Type.SEQUENCE, true, [
          forge.asn1.create(forge.asn1.Class.UNIVERSAL, forge.asn1.Type.OID, false, forge.asn1.oidToDer(forge.pki.oids.messageDigest).getBytes()),
          forge.asn1.create(forge.asn1.Class.UNIVERSAL, forge.asn1.Type.SET, true, [
            forge.asn1.create(forge.asn1.Class.UNIVERSAL, forge.asn1.Type.OCTETSTRING, false, pdfDigest),
          ]),
        ]),
        forge.asn1.create(forge.asn1.Class.UNIVERSAL, forge.asn1.Type.SEQUENCE, true, [
          forge.asn1.create(forge.asn1.Class.UNIVERSAL, forge.asn1.Type.OID, false, forge.asn1.oidToDer('1.2.840.113549.1.9.16.2.47').getBytes()),
          forge.asn1.create(forge.asn1.Class.UNIVERSAL, forge.asn1.Type.SET, true, [
            forge.asn1.create(forge.asn1.Class.UNIVERSAL, forge.asn1.Type.SEQUENCE, true, [
              forge.asn1.create(forge.asn1.Class.UNIVERSAL, forge.asn1.Type.SEQUENCE, true, [
                forge.asn1.create(forge.asn1.Class.UNIVERSAL, forge.asn1.Type.SEQUENCE, true, [
                  forge.asn1.create(forge.asn1.Class.UNIVERSAL, forge.asn1.Type.OCTETSTRING, false, ecCertHash19),
                ]),
              ]),
            ]),
          ]),
        ]),
      ];
      attrs.sort((a, b) => {
        const da = forge.asn1.toDer(a).getBytes();
        const db = forge.asn1.toDer(b).getBytes();
        return da < db ? -1 : da > db ? 1 : 0;
      });
      const signedSetDer = Buffer.from(
        forge.asn1.toDer(forge.asn1.create(forge.asn1.Class.UNIVERSAL, forge.asn1.Type.SET, true, attrs)).getBytes(),
        'binary'
      );
      const signer = createSign('SHA256');
      signer.update(signedSetDer);
      const origSigDer = signer.sign(ec19.privateKey);
      // Prepend redundant 0x00 to r INTEGER in DER ECDSA signature to stress multi-zero stripping
      const origSigAsn1 = forge.asn1.fromDer(forge.util.createBuffer(origSigDer));
      origSigAsn1.value[0].value = '\x00\x00' + origSigAsn1.value[0].value;
      const paddedSigDer = Buffer.from(forge.asn1.toDer(origSigAsn1).getBytes(), 'binary');

      const si = forge.asn1.create(forge.asn1.Class.UNIVERSAL, forge.asn1.Type.SEQUENCE, true, [
        forge.asn1.create(forge.asn1.Class.UNIVERSAL, forge.asn1.Type.INTEGER, false, '\x01'),
        forge.asn1.create(forge.asn1.Class.UNIVERSAL, forge.asn1.Type.SEQUENCE, true, [
          ecCert19Asn1.value[0].value[3],
          ecCert19Asn1.value[0].value[1],
        ]),
        forge.asn1.create(forge.asn1.Class.UNIVERSAL, forge.asn1.Type.SEQUENCE, true, [
          forge.asn1.create(forge.asn1.Class.UNIVERSAL, forge.asn1.Type.OID, false, forge.asn1.oidToDer(forge.pki.oids.sha256).getBytes()),
          forge.asn1.create(forge.asn1.Class.UNIVERSAL, forge.asn1.Type.NULL, false, ''),
        ]),
        forge.asn1.create(forge.asn1.Class.CONTEXT_SPECIFIC, 0, true, attrs),
        forge.asn1.create(forge.asn1.Class.UNIVERSAL, forge.asn1.Type.SEQUENCE, true, [
          forge.asn1.create(forge.asn1.Class.UNIVERSAL, forge.asn1.Type.OID, false, forge.asn1.oidToDer('1.2.840.10045.4.3.2').getBytes()),
        ]),
        forge.asn1.create(forge.asn1.Class.UNIVERSAL, forge.asn1.Type.OCTETSTRING, false, paddedSigDer.toString('binary')),
      ]);
      const sd = forge.asn1.create(forge.asn1.Class.UNIVERSAL, forge.asn1.Type.SEQUENCE, true, [
        forge.asn1.create(forge.asn1.Class.UNIVERSAL, forge.asn1.Type.INTEGER, false, '\x01'),
        forge.asn1.create(forge.asn1.Class.UNIVERSAL, forge.asn1.Type.SET, true, [
          forge.asn1.create(forge.asn1.Class.UNIVERSAL, forge.asn1.Type.SEQUENCE, true, [
            forge.asn1.create(forge.asn1.Class.UNIVERSAL, forge.asn1.Type.OID, false, forge.asn1.oidToDer(forge.pki.oids.sha256).getBytes()),
            forge.asn1.create(forge.asn1.Class.UNIVERSAL, forge.asn1.Type.NULL, false, ''),
          ]),
        ]),
        forge.asn1.create(forge.asn1.Class.UNIVERSAL, forge.asn1.Type.SEQUENCE, true, [
          forge.asn1.create(forge.asn1.Class.UNIVERSAL, forge.asn1.Type.OID, false, forge.asn1.oidToDer(forge.pki.oids.data).getBytes()),
        ]),
        forge.asn1.create(forge.asn1.Class.CONTEXT_SPECIFIC, 0, true, [ecCert19Asn1]),
        forge.asn1.create(forge.asn1.Class.UNIVERSAL, forge.asn1.Type.SET, true, [si]),
      ]);
      const ci = forge.asn1.create(forge.asn1.Class.UNIVERSAL, forge.asn1.Type.SEQUENCE, true, [
        forge.asn1.create(forge.asn1.Class.UNIVERSAL, forge.asn1.Type.OID, false, forge.asn1.oidToDer(forge.pki.oids.signedData).getBytes()),
        forge.asn1.create(forge.asn1.Class.CONTEXT_SPECIFIC, 0, true, [sd]),
      ]);
      return Buffer.from(forge.asn1.toDer(ci).getBytes(), 'binary');
    });
    const h19Res = await auditBuffer(Buffer.from(ecDoubleZeroPdf), 'H19 ECDSA Double Leading Zero');
    assert(
      h19Res.signatures.length === 1 && h19Res.signatures[0].mathSignatureStatus === 'VALID',
      'H19: ECDSA DER signature with redundant double 0x00 prefix normalizes cleanly to IEEE P-1363 and verifies VALID'
    );
  }

  // H20: Post-PR21 Audit Hardening (Truncated Indefinite BER, Definite 0x00 0x00, High-Tag 0x1F 0x1F, encodeNodeAsDer Depth Fail-Closed, Serial 0x00, Missing Embedded Cert)
  {
    // H20a: Truncated indefinite-length BER (missing 0x00 0x00 EOC) must return null
    assert(
      parseAsn1(new Uint8Array([0x30, 0x80, 0x02, 0x01, 0x01])) === null,
      'H20a: Truncated indefinite-length BER without EOC 0x00 0x00 returns null'
    );
    assert(
      parseAsn1(new Uint8Array([0x30, 0x80, 0x02, 0x05, 0x01])) === null,
      'H20a: Truncated child inside indefinite-length BER returns null'
    );

    // H20b: 0x00 0x00 inside definite-length SEQUENCE must NOT be treated as EOC or drop trailing child
    const defZeroBytes = new Uint8Array([0x30, 0x05, 0x00, 0x00, 0x02, 0x01, 0x2a]);
    const defZeroNode = parseAsn1(defZeroBytes);
    assert(
      defZeroNode !== null &&
        defZeroNode.children &&
        defZeroNode.children.length === 2 &&
        defZeroNode.children[0].tag === 0x00 &&
        defZeroNode.children[1].tag === 0x02 &&
        defZeroBytes[defZeroNode.children[1].valueStart] === 0x2a,
      'H20b: Definite-length SEQUENCE containing 0x00 0x00 preserves trailing INTEGER child'
    );

    // H20c: High-tag-number ASN.1 tag 0x1F 0x1F (and multi-byte 0x1F 0x81 0x1F) + truncated rejection
    const highTagBytes = new Uint8Array([0x1f, 0x1f, 0x01, 0x42]);
    const highTagNode = parseAsn1(highTagBytes);
    assert(
      highTagNode !== null &&
        highTagNode.tag === 0x1f &&
        highTagNode.headerLen === 3 &&
        highTagNode.length === 1 &&
        highTagBytes[highTagNode.valueStart] === 0x42,
      'H20c: High-tag-number 0x1F 0x1F parses tag octets and payload cleanly'
    );
    const highTagMulti = parseAsn1(new Uint8Array([0x1f, 0x81, 0x1f, 0x01, 0x55]));
    assert(
      highTagMulti !== null && highTagMulti.headerLen === 4 && highTagMulti.length === 1,
      'H20c: Multi-octet high-tag-number 0x1F 0x81 0x1F parses cleanly'
    );
    assert(
      parseAsn1(new Uint8Array([0x1f, 0x1f])) === null && parseAsn1(new Uint8Array([0x1f, 0x81])) === null,
      'H20c: Truncated high-tag-number ASN.1 input returns null'
    );

    // H20d: encodeNodeAsDer fails closed (returns empty Uint8Array) when depth > MAX_ASN1_DEPTH && hasIndefiniteLength
    const deepIndefNode = {
      tag: 0x30,
      headerLen: 2,
      length: 2,
      start: 0,
      valueStart: 2,
      isIndefinite: true,
      children: [],
    };
    const derDepthExceeded = encodeNodeAsDer(new Uint8Array([0x30, 0x80, 0x00, 0x00]), deepIndefNode, undefined, 65);
    assert(
      derDepthExceeded instanceof Uint8Array && derDepthExceeded.length === 0,
      'H20d: encodeNodeAsDer fails closed (empty Uint8Array) at depth > MAX_ASN1_DEPTH with indefinite length'
    );

    // H20e: Serial 0x00 normalizes to "0" (not "") and matches non-first cert via IssuerAndSerialNumber
    const { cert: decoyCert20 } = makeSelfOrIssuedCert({
      commonName: 'Decoy Cert 01',
      org: 'Decoy Org',
      serialHex: '01',
    });
    const { keys: zeroKeys, cert: zeroCert } = makeSelfOrIssuedCert({
      commonName: 'Zero Serial Signer',
      org: 'Zero Org',
      serialHex: '00',
    });
    const { pdfBytes: zeroSerialPdf } = await buildAndSignPdf(
      { Type: 'Sig', SubFilter: 'ETSI.CAdES.detached' },
      (signedBytes) => {
        const p7 = forge.pkcs7.createSignedData();
        p7.content = forge.util.createBuffer(signedBytes.toString('binary'));
        p7.addCertificate(decoyCert20);
        p7.addCertificate(zeroCert);
        p7.addSigner({
          key: zeroKeys.privateKey,
          certificate: zeroCert,
          digestAlgorithm: forge.pki.oids.sha256,
          authenticatedAttributes: [
            { type: forge.pki.oids.contentType, value: forge.pki.oids.data },
            { type: forge.pki.oids.messageDigest },
          ],
        });
        p7.sign({ detached: true });
        return Buffer.from(forge.asn1.toDer(p7.toAsn1()).getBytes(), 'binary');
      }
    );
    const h20eRes = await auditBuffer(Buffer.from(zeroSerialPdf), 'H20e Serial 0x00 Matching');
    assert(
      h20eRes.signatures.length === 1 &&
        h20eRes.signatures[0].sidMatched === true &&
        h20eRes.signatures[0].matchedCert?.subjectMap?.CN === 'Zero Serial Signer' &&
        h20eRes.signatures[0].mathSignatureStatus === 'VALID',
      'H20e: Certificate with serial 0x00 matches via IssuerAndSerialNumber instead of falling back to decoy certs[0]'
    );

    // H20f: Missing embedded certificate sets NOT_CHECKED + "Certificado embebido ausente" (not UNSUPPORTED_ALGORITHM)
    const { pdfBytes: missingCertPdf } = await buildAndSignPdf(
      { Type: 'Sig', SubFilter: 'ETSI.CAdES.detached' },
      (signedBytes) => {
        const p7 = forge.pkcs7.createSignedData();
        p7.content = forge.util.createBuffer(signedBytes.toString('binary'));
        p7.addCertificate(zeroCert);
        p7.addSigner({
          key: zeroKeys.privateKey,
          certificate: zeroCert,
          digestAlgorithm: forge.pki.oids.sha256,
          authenticatedAttributes: [
            { type: forge.pki.oids.contentType, value: forge.pki.oids.data },
            { type: forge.pki.oids.messageDigest },
          ],
        });
        p7.sign({ detached: true });
        const asn1 = p7.toAsn1();
        const sdSeq = asn1.value[1].value[0];
        // Strip [0] certificates node from SignedData
        sdSeq.value = sdSeq.value.filter(
          (n) => !(n.tagClass === forge.asn1.Class.CONTEXT_SPECIFIC && n.type === 0)
        );
        return Buffer.from(forge.asn1.toDer(asn1).getBytes(), 'binary');
      }
    );
    const h20fRes = await auditBuffer(Buffer.from(missingCertPdf), 'H20f Missing Embedded Certificate');
    assert(
      h20fRes.signatures.length === 1 &&
        h20fRes.signatures[0].mathSignatureStatus === 'NOT_CHECKED' &&
        h20fRes.signatures[0].sigAlgorithmLabel === 'Certificado embebido ausente' &&
        h20fRes.signatures[0].hashMatches === true,
      'H20f: Signature without embedded certificate reports NOT_CHECKED and "Certificado embebido ausente"'
    );
  }

  // H21: Batch B Audit Hardening (Definite truncated child, Stream decoy obj, pkcs7.sha1, ESSCertIDv2 malformed, UTF-8 T61String)
  {
    // H21a (C1): Definite-length SEQUENCE with truncated child MUST return null (no silent break)
    const truncChildDef = new Uint8Array([0x30, 0x06, 0x02, 0x01, 0x01, 0x02, 0x05, 0x01]);
    assert(parseAsn1(truncChildDef) === null, 'H21a: Definite-length SEQUENCE with truncated child returns null');

    // H21b (H1): Stream containing full fake "99 0 obj << /Type /Sig ... /ByteRange [...] >> endobj" MUST be ignored
    const streamObjDecoy = Buffer.from(
      `\n990 0 obj\n<< /Length 140 >>\nstream\n991 0 obj\n<< /Type /Sig /Filter /Adobe.PPKLite /SubFilter /ETSI.CAdES.detached /ByteRange [0 10 20 30] /Contents <0011> >>\nendobj\nendstream\nendobj\n`,
      'latin1'
    );
    const h21bRes = await auditBuffer(Buffer.concat([originalBuf, streamObjDecoy]), 'H21b Stream-Embedded Obj Decoy');
    assert(
      h21bRes.signatures.length === 1,
      `H21b: Ignored full /Type /Sig object embedded inside PDF stream (found ${h21bRes.signatures.length})`
    );

    // H21c (H2): /adbe.pkcs7.sha1 WITH signedAttrs + empty eContent MUST fail closed & flag isSha1 === true
    const { keys: k21, cert: c21 } = makeSelfOrIssuedCert({ commonName: 'H21 SHA1 Signer', serialHex: '25' });
    const { pdfBytes: sha1WithAttrsEmpty } = await buildAndSignPdf(
      { Type: 'Sig', SubFilter: 'adbe.pkcs7.sha1' },
      (signedBytes) => {
        const p7 = forge.pkcs7.createSignedData();
        p7.content = forge.util.createBuffer(signedBytes.toString('binary'));
        p7.addCertificate(c21);
        p7.addSigner({
          key: k21.privateKey,
          certificate: c21,
          digestAlgorithm: forge.pki.oids.sha256,
          authenticatedAttributes: [
            { type: forge.pki.oids.contentType, value: forge.pki.oids.data },
            { type: forge.pki.oids.messageDigest },
          ],
        });
        p7.sign({ detached: true });
        return Buffer.from(forge.asn1.toDer(p7.toAsn1()).getBytes(), 'binary');
      }
    );
    const h21cRes = await auditBuffer(Buffer.from(sha1WithAttrsEmpty), 'H21c pkcs7.sha1 signedAttrs empty eContent');
    assert(
      h21cRes.signatures[0].hashMatches === false && h21cRes.signatures[0].isSha1 === true,
      'H21c: /adbe.pkcs7.sha1 with signedAttrs and empty eContent fails closed and flags isSha1=true'
    );

    // H21d (H3): ESSCertIDv2 with unsupported hash OID AND missing certHash MUST flag hasMalformedEssCert=true
    const { pdfBytes: badEssMissingHash } = await buildAndSignPdf(
      { Type: 'Sig', SubFilter: 'ETSI.CAdES.detached' },
      (signedBytes) => {
        const sha3Oid = '2.16.840.1.101.3.4.2.8';
        const malformedEss = forge.asn1.create(forge.asn1.Class.UNIVERSAL, forge.asn1.Type.SEQUENCE, true, [
          forge.asn1.create(forge.asn1.Class.UNIVERSAL, forge.asn1.Type.SEQUENCE, true, [
            forge.asn1.create(forge.asn1.Class.UNIVERSAL, forge.asn1.Type.SEQUENCE, true, [
              forge.asn1.create(forge.asn1.Class.UNIVERSAL, forge.asn1.Type.SEQUENCE, true, [
                forge.asn1.create(forge.asn1.Class.UNIVERSAL, forge.asn1.Type.OID, false, forge.asn1.oidToDer(sha3Oid).getBytes()),
              ]),
            ]),
          ]),
        ]);
        const scv2Attr = forge.asn1.create(forge.asn1.Class.UNIVERSAL, forge.asn1.Type.SEQUENCE, true, [
          forge.asn1.create(forge.asn1.Class.UNIVERSAL, forge.asn1.Type.OID, false, forge.asn1.oidToDer('1.2.840.113549.1.9.16.2.47').getBytes()),
          forge.asn1.create(forge.asn1.Class.UNIVERSAL, forge.asn1.Type.SET, true, [malformedEss]),
        ]);
        const p7 = forge.pkcs7.createSignedData();
        p7.content = forge.util.createBuffer(signedBytes.toString('binary'));
        p7.addCertificate(c21);
        p7.addSigner({
          key: k21.privateKey,
          certificate: c21,
          digestAlgorithm: forge.pki.oids.sha256,
          authenticatedAttributes: [
            { type: forge.pki.oids.contentType, value: forge.pki.oids.data },
            { type: forge.pki.oids.messageDigest },
          ],
        });
        p7.sign({ detached: true });
        const si = p7.signers[0];
        si.authenticatedAttributesAsn1.value.push(scv2Attr);
        si.authenticatedAttributesAsn1.value.sort((a, b) =>
          forge.asn1.toDer(a).getBytes() < forge.asn1.toDer(b).getBytes() ? -1 : 1
        );
        const md = forge.md.sha256.create();
        md.update(forge.asn1.toDer(forge.asn1.create(forge.asn1.Class.UNIVERSAL, forge.asn1.Type.SET, true, si.authenticatedAttributesAsn1.value)).getBytes(), 'raw');
        si.signature = k21.privateKey.sign(md);
        const cmsAsn1 = p7.toAsn1();
        const siAsn1 = cmsAsn1.value[1].value[0].value[cmsAsn1.value[1].value[0].value.length - 1].value[0];
        siAsn1.value[3] = si.authenticatedAttributesAsn1;
        siAsn1.value[5].value = si.signature;
        return Buffer.from(forge.asn1.toDer(cmsAsn1).getBytes(), 'binary');
      }
    );
    const h21dRes = await auditBuffer(Buffer.from(badEssMissingHash), 'H21d Malformed ESSCertIDv2 Missing Hash');
    assert(
      h21dRes.signatures[0].hasMalformedEssCert === true,
      'H21d: ESSCertIDv2 with unsupported OID but missing certHash flags hasMalformedEssCert=true'
    );

    // H21e (M4): UTF-8 octets inside TeletexString (0x14) decoded cleanly without mojibake
    {
      const { keys: k21e, cert: c21e } = makeSelfOrIssuedCert({ commonName: 'PLACEHOLDER', org: 'PLACEHOLDER', serialHex: '26' });
      const utf8T61Asn1 = forge.pki.certificateToAsn1(c21e);
      const setUtf8T61 = (dnSeq) => {
        for (const rdn of dnSeq.value) {
          const atv = rdn.value[0];
          const oid = forge.asn1.derToOid(atv.value[0].value);
          if (oid === '2.5.4.3') {
            atv.value[1] = forge.asn1.create(forge.asn1.Class.UNIVERSAL, 0x14, false, forge.util.encodeUtf8('PEÑA NÚÑEZ'));
          } else if (oid === '2.5.4.10') {
            atv.value[1] = forge.asn1.create(forge.asn1.Class.UNIVERSAL, 0x14, false, forge.util.encodeUtf8('ESPAÑA'));
          }
        }
      };
      setUtf8T61(utf8T61Asn1.value[0].value[3]);
      setUtf8T61(utf8T61Asn1.value[0].value[5]);
      const tbs21e = forge.asn1.toDer(utf8T61Asn1.value[0]).getBytes();
      const md21e = forge.md.sha256.create();
      md21e.update(tbs21e, 'raw');
      utf8T61Asn1.value[2] = forge.asn1.create(forge.asn1.Class.UNIVERSAL, forge.asn1.Type.BITSTRING, false, '\x00' + k21e.privateKey.sign(md21e));
      const { pdfBytes: utf8T61Pdf } = await buildAndSignPdf({ Type: 'Sig', SubFilter: 'ETSI.CAdES.detached' }, (signedBytes) => {
        const p7 = forge.pkcs7.createSignedData();
        p7.content = forge.util.createBuffer(signedBytes.toString('binary'));
        p7.addCertificate(c21e);
        p7.addSigner({
          key: k21e.privateKey,
          certificate: c21e,
          digestAlgorithm: forge.pki.oids.sha256,
          authenticatedAttributes: [
            { type: forge.pki.oids.contentType, value: forge.pki.oids.data },
            { type: forge.pki.oids.messageDigest },
          ],
        });
        p7.sign({ detached: true });
        const asn1 = p7.toAsn1();
        const sdSeq = asn1.value[1].value[0];
        const certsNode = sdSeq.value.find((n) => n.tagClass === forge.asn1.Class.CONTEXT_SPECIFIC && n.type === 0);
        certsNode.value[0] = utf8T61Asn1;
        const siNode = sdSeq.value[sdSeq.value.length - 1].value[0];
        siNode.value[1].value[0] = forge.asn1.fromDer(forge.util.createBuffer(forge.asn1.toDer(utf8T61Asn1.value[0].value[3]).getBytes()));
        return Buffer.from(forge.asn1.toDer(asn1).getBytes(), 'binary');
      });
      const h21eRes = await auditBuffer(Buffer.from(utf8T61Pdf), 'H21e UTF-8 TeletexString 0x14');
      assert(
        h21eRes.signatures[0]?.cmsInfo?.subject?.CN === 'PEÑA NÚÑEZ' &&
        h21eRes.signatures[0]?.cmsInfo?.subject?.O === 'ESPAÑA' &&
        h21eRes.signatures[0].mathSignatureStatus === 'VALID',
        'H21e: UTF-8 octets inside TeletexString (0x14) decode cleanly without mojibake'
      );
    }
  }
}

async function runIndependentPyHankoAudit(ciSynthetic = false) {
  console.log(`\n===============================================================`);
  console.log(`[INDEPENDENT AUDIT] Third-Party pyHanko Validation`);
  console.log(`===============================================================`);

  const targetRows = ciSynthetic
    ? '("/tmp/pades_e2e_test/signed_pbmac1.pdf", "PBMAC1"), ("/tmp/pades_e2e_test/signed_legacy.pdf", "Legacy 3DES")'
    : '("/tmp/pades_e2e_test/signed_pbmac1.pdf", "PBMAC1"), ("/tmp/pades_e2e_test/signed_legacy.pdf", "Legacy 3DES"), ("/tmp/pades_e2e_test/signed_ecdsa_valid.pdf", "Detached ECDSA P-256")';

  const pyScript = `
from pyhanko.pdf_utils.reader import PdfFileReader
from pyhanko.sign import validation
from pyhanko_certvalidator import ValidationContext

targets = [${targetRows}]

for path, label in targets:
    with open(path, "rb") as f:
        r = PdfFileReader(f)
        sig = r.embedded_signatures[0]
        vc = ValidationContext(trust_roots=[sig.signer_cert]) if sig.signer_cert else None
        st = validation.validate_pdf_signature(sig, signer_validation_context=vc)
        assert st.intact, f"pyHanko reported signature not intact on {label}"
        assert st.valid, f"pyHanko reported signature invalid on {label}"
        assert st.coverage.name == "ENTIRE_FILE", f"pyHanko reported coverage {st.coverage.name} on {label}"
        print(f"  pyHanko [PASS]: {label} -> intact={st.intact}, valid={st.valid}, coverage={st.coverage.name}")
`;

  const pyBin = process.env.PYHANKO_PYTHON || (fs.existsSync('/root/.venv-validator/bin/python') ? '/root/.venv-validator/bin/python' : 'python3');
  try {
    const output = execSync(`${pyBin} -c '${pyScript.trim()}'`, { encoding: 'utf8' });
    console.log(output.trim());
    assert(true, 'pyHanko independently confirmed cryptographic integrity and ENTIRE_FILE coverage on signed PDFs');
  } catch (err) {
    console.error('pyHanko error output:', err.stdout || err.message);
    throw err;
  }
}

async function main() {
  const ciSynthetic = process.argv.includes('--ci-synthetic');
  if (
    !fs.existsSync('/tmp/pades_e2e_test/signed_pbmac1.pdf') ||
    !fs.existsSync('/tmp/pades_e2e_test/signed_legacy.pdf')
  ) {
    console.log('[BOOTSTRAP] Generating /tmp/pades_e2e_test fixtures via test-pades-e2e.cjs...');
    execSync(`node "${path.join(__dirname, 'test-pades-e2e.cjs')}"`, { stdio: 'inherit' });
  }
  console.log(`=====================================================================`);
  console.log(`=== STARTING ENHANCED VALIDATOR AUDIT & SECURITY ATTACK MATRIX ===`);
  console.log(`=====================================================================`);

  // 1. Positive Test Suite (Individual Documents)
  await runPositiveTest(
    '/tmp/pades_e2e_test/signed_pbmac1.pdf',
    'OUR ENGINE: Modern PBMAC1 (RFC 9879) Signed PDF',
    { digestAlgorithm: 'SHA-256', isSha1: false, requireCertHashMatch: true }
  );

  await runPositiveTest(
    '/tmp/pades_e2e_test/signed_legacy.pdf',
    'OUR ENGINE: Legacy 3DES Signed PDF',
    { digestAlgorithm: 'SHA-256', isSha1: false, requireCertHashMatch: true }
  );

  if (!ciSynthetic) {
    await runPositiveTest(
      '/tmp/real_signed_pdfs/afirma_convenio_firmado.pdf',
      'REAL-WORLD: Spanish Government AutoFirma Convenio (SHA-1)',
      { digestAlgorithm: 'SHA-1', isSha1: true }
    );

    await runPositiveTest(
      '/tmp/real_signed_pdfs/afirma_abogacia_estado.pdf',
      'REAL-WORLD: Spanish Government AutoFirma Abogacía del Estado (BER Indefinite Length)',
      { digestAlgorithm: 'SHA-1', isSha1: true }
    );

    await runPositiveTest(
      '/tmp/real_signed_pdfs/pades_bes_dss.pdf',
      'REAL-WORLD: European Commission DSS PAdES-BES (SHA-512)',
      { digestAlgorithm: 'SHA-512', isSha1: false }
    );

    await runPositiveTest(
      '/tmp/pades_e2e_test/signed_ecdsa_valid.pdf',
      'OUR ENGINE / INDEPENDENT: Detached ECDSA P-256 Signed PDF',
      { digestAlgorithm: 'SHA-256', isSha1: false }
    );

    // 2. Multi-Signature / Incremental Saves Suite
    await runMultiSigTest(
      '/tmp/real_signed_pdfs/pades_5_sigs_dss.pdf',
      'REAL-WORLD: European Commission DSS Multi-Signature Document (6 signatures)'
    );

    // 3. Official External Negative Fixture Suite
    await runNegativeFixture(
      '/tmp/negative_test_pdfs/dss_modified_after_sig.pdf',
      'OFFICIAL EU DSS: Modified After Signature (github.com/esig/dss)',
      { hasTrailingData: true }
    );

    await runNegativeFixture(
      '/tmp/negative_test_pdfs/dss_pdf_corrupted.pdf',
      'OFFICIAL EU DSS: Corrupted Document Content (github.com/esig/dss)',
      { hashMatches: false }
    );

    await runNegativeFixture(
      '/tmp/negative_test_pdfs/afirma_shadow_attack.pdf',
      'OFFICIAL SPANISH GOV: Shadow Attack PDF (github.com/ctt-gob-es/clienteafirma)',
      { hasTrailingData: true }
    );
  }

  // 4. Negative Attack Matrix (T1 - T6)
  await runNegativeAttackMatrix();

  // 4b. Parser Hardening Tests (H1 - H3)
  await runParserHardeningTests();

  // Mirror freshly generated base & tamper test files to /sdcard/Download/pades_test/
  const sdcardDir = '/sdcard/Download/pades_test';
  if (!ciSynthetic && fs.existsSync('/sdcard/Download')) {
    if (!fs.existsSync(sdcardDir)) fs.mkdirSync(sdcardDir, { recursive: true });
    fs.copyFileSync('/tmp/pades_e2e_test/signed_pbmac1.pdf', path.join(sdcardDir, 'signed_pbmac1.pdf'));
    fs.copyFileSync('/tmp/tamper_tests/tamper_sig_pbmac1.pdf', path.join(sdcardDir, 'tamper_sig_pbmac1.pdf'));
    fs.copyFileSync('/tmp/tamper_tests/tamper_time_pbmac1.pdf', path.join(sdcardDir, 'tamper_time_pbmac1.pdf'));
    fs.copyFileSync('/tmp/tamper_tests/tamper_content_pbmac1.pdf', path.join(sdcardDir, 'tamper_content_pbmac1.pdf'));
    fs.copyFileSync('/tmp/tamper_matrix_full/tamper_cert_substitution.pdf', path.join(sdcardDir, 'tamper_cert_substitution.pdf'));
    console.log(`[EXPORT] Copied fresh base and 4 tamper fixtures to ${sdcardDir}`);
  }

  // 5. Independent pyHanko Cryptographic Audit
  await runIndependentPyHankoAudit(ciSynthetic);

  console.log(`\n=====================================================================`);
  console.log(`=== ALL AUDITS PASSED: ${passedAssertions}/${totalAssertions} ASSERTIONS SUCCEEDED (100%) ===`);
  console.log(`=====================================================================`);
}

main().catch((err) => {
  console.error('\n[FATAL AUDIT FAILURE]:', err);
  process.exit(1);
});
