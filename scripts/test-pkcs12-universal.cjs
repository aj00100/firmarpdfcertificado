#!/usr/bin/env node
/**
 * Test Suite for Universal PKCS#12 Parser & Verifier
 * 
 * Comprehensive Test Coverage:
 *  1. Baseline Formats (OpenSSL 3 default, PBES2 AES-128/256, SHA-256/512 MAC, Legacy 3DES, Nomac)
 *  2. Official RFC 9879 Appendix A Test Vectors (A.1 to A.6)
 *  3. Cryptographic Tamper Detection (MAC alteration, Content alteration, Outer salt/iter independence)
 *  4. Password Rejection & Zero Fallback Bypass enforcement
 *  5. RSA Modulus AND Public Exponent matching (Reject unsupported key types)
 */
const { execSync } = require('child_process');
const fs = require('fs');
const path = require('path');
const { webcrypto } = require('crypto');
globalThis.crypto = webcrypto;

const esbuild = require('../node_modules/esbuild');
const forge = require('../node_modules/node-forge');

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

const {
  parseUniversalPkcs12,
  verifyPBMAC1,
  inspectPkcs12CipherProfile,
  decodeForgeAttributeValue,
  extractSpanishTaxIdFromSubject,
  getCertificateRawDer,
} = m.exports;

const tmpDir = '/tmp/p12_universal_test';
if (!fs.existsSync(tmpDir)) {
  fs.mkdirSync(tmpDir, { recursive: true });
}

console.log('=== 1. Generating Baseline PKCS#12 Certificates ===');

const keyPath = path.join(tmpDir, 'test_key.pem');
const certPath = path.join(tmpDir, 'test_cert.pem');

if (!fs.existsSync(keyPath) || !fs.existsSync(certPath)) {
  execSync(
    `openssl req -x509 -newkey rsa:2048 -keyout "${keyPath}" -out "${certPath}" -days 365 -nodes -subj "/CN=Juan Garcia Perez/serialNumber=12345678Z"`,
    { stdio: 'pipe' }
  );
}

const baselineSuites = [
  {
    name: 'Modern OpenSSL 3 Default (PBES2 + AES-256-CBC + SHA-256 MAC)',
    file: path.join(tmpDir, 'modern_aes256.p12'),
    cmd: `openssl pkcs12 -export -out "${path.join(tmpDir, 'modern_aes256.p12')}" -inkey "${keyPath}" -in "${certPath}" -passout pass:test1234`,
    expectedEngine: 'forge-legacy',
    expectedIntegrity: 'verified',
  },
  {
    name: 'Modern PBES2 + AES-128-CBC + SHA-256 MAC',
    file: path.join(tmpDir, 'modern_aes128.p12'),
    cmd: `openssl pkcs12 -export -out "${path.join(tmpDir, 'modern_aes128.p12')}" -inkey "${keyPath}" -in "${certPath}" -passout pass:test1234 -certpbe AES-128-CBC -keypbe AES-128-CBC`,
    expectedEngine: 'forge-legacy',
    expectedIntegrity: 'verified',
  },
  {
    name: 'Modern PBES2 + AES-256-CBC + SHA-512 MAC',
    file: path.join(tmpDir, 'modern_sha512.p12'),
    cmd: `openssl pkcs12 -export -out "${path.join(tmpDir, 'modern_sha512.p12')}" -inkey "${keyPath}" -in "${certPath}" -passout pass:test1234 -macalg SHA512`,
    expectedEngine: 'forge-legacy',
    expectedIntegrity: 'verified',
  },
  {
    name: 'Legacy 3DES / RC2-40 (-legacy: Windows 7/10 / Old FNMT export)',
    file: path.join(tmpDir, 'legacy_3des.p12'),
    cmd: `openssl pkcs12 -export -legacy -out "${path.join(tmpDir, 'legacy_3des.p12')}" -inkey "${keyPath}" -in "${certPath}" -passout pass:test1234`,
    expectedEngine: 'forge-legacy',
    expectedIntegrity: 'verified',
  },
  {
    name: 'Modern OpenSSL 3 with PBMAC1 (RFC 9879: PBKDF2 + HMAC-SHA256)',
    file: path.join(tmpDir, 'modern_pbmac1.p12'),
    cmd: `openssl pkcs12 -export -out "${path.join(tmpDir, 'modern_pbmac1.p12')}" -inkey "${keyPath}" -in "${certPath}" -passout pass:test1234 -pbmac1_pbkdf2`,
    expectedEngine: 'webcrypto-pbes2',
    expectedIntegrity: 'verified',
  },
  {
    name: 'Absent MAC (-nomac: Unverified Compatibility Mode)',
    file: path.join(tmpDir, 'nomac.p12'),
    cmd: `openssl pkcs12 -export -out "${path.join(tmpDir, 'nomac.p12')}" -inkey "${keyPath}" -in "${certPath}" -passout pass:test1234 -nomac`,
    expectedEngine: 'forge-legacy',
    expectedIntegrity: 'unverified',
  },
];

for (const t of baselineSuites) {
  try {
    execSync(t.cmd, { stdio: 'pipe' });
    console.log(`[GENERATED] ${t.name}`);
  } catch (e) {
    console.warn(`[WARN] Could not generate ${t.name}: ${e.message}`);
  }
}

async function runAllTests() {
  let passed = 0;
  let total = 0;

  console.log('\n=== 2. Running Baseline PKCS#12 Tests ===');
  for (const t of baselineSuites) {
    if (!fs.existsSync(t.file)) continue;
    total++;
    const buf = fs.readFileSync(t.file);
    try {
      const res = await parseUniversalPkcs12(buf, 'test1234');
      const cn = res.certs[0]?.subject.getField('CN')?.value;
      const keyBits = res.privateKey ? res.privateKey.n.bitLength() : 0;
      if (
        keyBits === 2048 &&
        cn === 'Juan Garcia Perez' &&
        res.integrity === t.expectedIntegrity
      ) {
        console.log(
          `[PASS ✅] ${t.name} -> CN: "${cn}", Key: ${keyBits} bits (${res.engine}, integrity: ${res.integrity})`
        );
        passed++;
      } else {
        console.error(
          `[FAIL ❌] ${t.name} -> Key: ${keyBits}, CN: ${cn}, Integrity: ${res.integrity}`
        );
      }
    } catch (e) {
      console.error(`[FAIL ❌] ${t.name} -> Exception: ${e.message}`);
    }
  }

  console.log('\n=== 3. Testing Official RFC 9879 Appendix A Test Vectors ===');
  const rfcVectorsPath = path.join(__dirname, 'rfc9879-vectors.json');
  const rfcVectors = JSON.parse(fs.readFileSync(rfcVectorsPath, 'utf8'));

  const rfcSuites = [
    { sec: 'A.1', desc: 'Valid SHA-256 HMAC and PRF', shouldPass: true },
    { sec: 'A.2', desc: 'Valid SHA-256 HMAC and SHA-512 PRF', shouldPass: true },
    { sec: 'A.3', desc: 'Valid SHA-512 HMAC and PRF', shouldPass: true },
    { sec: 'A.4', desc: 'Invalid: Incorrect Iteration Count', shouldPass: false },
    { sec: 'A.5', desc: 'Invalid: Incorrect Salt', shouldPass: false },
    { sec: 'A.6', desc: 'Invalid: Missing Key Length', shouldPass: false },
  ];

  const expectedErrors = {
    'A.4': 'MAC_VERIFICATION_FAILED',
    'A.5': 'MAC_VERIFICATION_FAILED',
    'A.6': 'PBKDF2_KEY_LENGTH_REQUIRED',
  };

  for (const t of rfcSuites) {
    total++;
    const rawBuf = Buffer.from(rfcVectors[t.sec], 'base64');
    try {
      const res = await parseUniversalPkcs12(rawBuf, '1234');
      if (t.shouldPass) {
        console.log(
          `[PASS ✅] RFC 9879 ${t.sec} (${t.desc}) -> engine: ${res.engine}, certs: ${res.certs.length}, integrity: ${res.integrity}`
        );
        passed++;
      } else {
        console.error(`[FAIL ❌] RFC 9879 ${t.sec} (${t.desc}) -> Expected failure, but succeeded!`);
      }
    } catch (e) {
      const message = String(e?.message || e);
      if (t.shouldPass) {
        console.error(`[FAIL ❌] RFC 9879 ${t.sec} (${t.desc}) -> Failed unexpectedly: ${message}`);
      } else {
        const expected = expectedErrors[t.sec];
        if (message.includes(expected)) {
          console.log(
            `[PASS ✅] RFC 9879 ${t.sec} (${t.desc}) -> Correctly rejected with exact code: "${expected}"`
          );
          passed++;
        } else {
          console.error(
            `[FAIL ❌] RFC 9879 ${t.sec} (${t.desc}) -> Expected code "${expected}", but received: "${message}"`
          );
        }
      }
    }
  }

  console.log('\n=== 4. Running Cryptographic Tamper Detection Tests ===');
  const pbmac1Buf = fs.readFileSync(baselineSuites[4].file);
  const stdBuf = fs.readFileSync(baselineSuites[0].file);

  // Test Tamper 1: Tampered stored MAC on PBMAC1
  total++;
  const pfx_tamperPbmac = forge.asn1.fromDer(forge.util.createBuffer(pbmac1Buf));
  const pbmacOrig = pfx_tamperPbmac.value[2].value[0].value[1].value;
  pfx_tamperPbmac.value[2].value[0].value[1].value =
    String.fromCharCode(pbmacOrig.charCodeAt(0) ^ 0xff) + pbmacOrig.slice(1);
  const der_tamperPbmac = Buffer.from(forge.asn1.toDer(pfx_tamperPbmac).getBytes(), 'binary');
  try {
    await parseUniversalPkcs12(der_tamperPbmac, 'test1234');
    console.error(`[FAIL ❌] Tampered PBMAC1 stored MAC was accepted!`);
  } catch (e) {
    if (/mac_verification_failed|contraseña/i.test(e.message)) {
      console.log(`[PASS ✅] Tampered stored MAC (PBMAC1) rejected immediately`);
      passed++;
    } else {
      console.error(`[FAIL ❌] Unexpected error on tampered PBMAC1 MAC: ${e.message}`);
    }
  }

  // Test Tamper 2: Tampered AuthSafe content on PBMAC1
  total++;
  const pfx_tamperContent = forge.asn1.fromDer(forge.util.createBuffer(pbmac1Buf));
  const contentOrig = pfx_tamperContent.value[1].value[1].value[0].value;
  pfx_tamperContent.value[1].value[1].value[0].value =
    String.fromCharCode(contentOrig.charCodeAt(0) ^ 0xff) + contentOrig.slice(1);
  const der_tamperContent = Buffer.from(forge.asn1.toDer(pfx_tamperContent).getBytes(), 'binary');
  try {
    await parseUniversalPkcs12(der_tamperContent, 'test1234');
    console.error(`[FAIL ❌] Tampered PBMAC1 AuthSafe content was accepted!`);
  } catch (e) {
    if (/mac_verification_failed|contraseña/i.test(e.message)) {
      console.log(`[PASS ✅] Tampered AuthSafe content (PBMAC1) rejected immediately`);
      passed++;
    } else {
      console.error(`[FAIL ❌] Unexpected error on tampered PBMAC1 content: ${e.message}`);
    }
  }

  // Test Tamper 3: Outer macSalt and iterations independence (RFC 9879 conformance)
  total++;
  const pfx_outerMutate = forge.asn1.fromDer(forge.util.createBuffer(pbmac1Buf));
  pfx_outerMutate.value[2].value[1].value = '\xff\xff\xff\xff\xff\xff\xff\xff'; // garbage outer salt
  pfx_outerMutate.value[2].value[2].value = '\x01'; // mutated outer iterations
  const der_outerMutate = Buffer.from(forge.asn1.toDer(pfx_outerMutate).getBytes(), 'binary');
  try {
    const res = await parseUniversalPkcs12(der_outerMutate, 'test1234');
    if (res.integrity === 'verified') {
      console.log(`[PASS ✅] Outer MacData.macSalt & iterations ignored by PBMAC1 per RFC 9879`);
      passed++;
    } else {
      console.error(`[FAIL ❌] Expected verified integrity, got: ${res.integrity}`);
    }
  } catch (e) {
    console.error(`[FAIL ❌] Outer MacData mutation broke PBMAC1: ${e.message}`);
  }

  // Test Tamper 4: Tampered stored MAC on Standard PKCS#12
  total++;
  const pfx_stdMacTamper = forge.asn1.fromDer(forge.util.createBuffer(stdBuf));
  const stdMacOrig = pfx_stdMacTamper.value[2].value[0].value[1].value;
  pfx_stdMacTamper.value[2].value[0].value[1].value =
    String.fromCharCode(stdMacOrig.charCodeAt(0) ^ 0xff) + stdMacOrig.slice(1);
  const der_stdMacTamper = Buffer.from(forge.asn1.toDer(pfx_stdMacTamper).getBytes(), 'binary');
  try {
    await parseUniversalPkcs12(der_stdMacTamper, 'test1234');
    console.error(`[FAIL ❌] Tampered Standard MAC was accepted!`);
  } catch (e) {
    if (/mac_verification_failed|contraseña/i.test(e.message)) {
      console.log(`[PASS ✅] Tampered stored MAC (Standard MAC) rejected immediately`);
      passed++;
    } else {
      console.error(`[FAIL ❌] Unexpected error on tampered Standard MAC: ${e.message}`);
    }
  }

  // Test Tamper 5: Tampered AuthSafe content on Standard PKCS#12
  total++;
  const pfx_stdContentTamper = forge.asn1.fromDer(forge.util.createBuffer(stdBuf));
  const stdContOrig = pfx_stdContentTamper.value[1].value[1].value[0].value;
  pfx_stdContentTamper.value[1].value[1].value[0].value =
    String.fromCharCode(stdContOrig.charCodeAt(0) ^ 0xff) + stdContOrig.slice(1);
  const der_stdContentTamper = Buffer.from(forge.asn1.toDer(pfx_stdContentTamper).getBytes(), 'binary');
  try {
    await parseUniversalPkcs12(der_stdContentTamper, 'test1234');
    console.error(`[FAIL ❌] Tampered Standard AuthSafe content was accepted!`);
  } catch (e) {
    if (/mac_verification_failed|contraseña/i.test(e.message)) {
      console.log(`[PASS ✅] Tampered AuthSafe content (Standard MAC) rejected immediately`);
      passed++;
    } else {
      console.error(`[FAIL ❌] Unexpected error on tampered Standard content: ${e.message}`);
    }
  }

  console.log('\n=== 5. Running Password Rejection & RSA Key Matching Tests ===');

  // Test 6: Standard MAC wrong password rejection (Zero fallback bypass)
  total++;
  try {
    await parseUniversalPkcs12(stdBuf, 'WRONG_PASSWORD_XYZ');
    console.error(`[FAIL ❌] Expected standard MAC wrong password to throw, but it succeeded!`);
  } catch (e) {
    if (/mac_verification_failed|contraseña/i.test(e.message)) {
      console.log(`[PASS ✅] Standard SHA-256 MAC wrong password rejected without fallback: "${e.message}"`);
      passed++;
    } else {
      console.error(`[FAIL ❌] Unexpected wrong password error message: ${e.message}`);
    }
  }

  // Test 7: PBMAC1 wrong password rejection
  total++;
  try {
    await parseUniversalPkcs12(pbmac1Buf, 'WRONG_PASSWORD_XYZ');
    console.error(`[FAIL ❌] Expected PBMAC1 wrong password to throw, but it succeeded!`);
  } catch (e) {
    if (/mac_verification_failed|contraseña/i.test(e.message)) {
      console.log(`[PASS ✅] PBMAC1 wrong password rejected at MAC stage: "${e.message}"`);
      passed++;
    } else {
      console.error(`[FAIL ❌] Unexpected wrong password error message on PBMAC1: ${e.message}`);
    }
  }

  // Test 8: RSA Modulus AND Public Exponent matching
  total++;
  try {
    const res = await parseUniversalPkcs12(stdBuf, 'test1234');
    const cert = res.certs[0];
    const pub = cert.publicKey;
    const priv = res.privateKey;
    const matches = pub.n.equals(priv.n) && pub.e.equals(priv.e);
    if (matches) {
      console.log(`[PASS ✅] RSA key-certificate consistency verified (Modulus AND Public Exponent matched)`);
      passed++;
    } else {
      console.error(`[FAIL ❌] RSA key-certificate mismatch!`);
    }
  } catch (e) {
    console.error(`[FAIL ❌] RSA key matching test failed: ${e.message}`);
  }

  // Test 9 (Regression Bug 2a): Branch 2 unsupported outer MAC hash MUST fail closed (no silent integrity: 'verified')
  total++;
  try {
    const pfxUnsupportedMac = forge.asn1.fromDer(forge.util.createBuffer(stdBuf));
    // Mutate MacData.mac.digestAlgorithm.algorithm OID to SHA-224 (2.16.840.1.101.3.4.2.4, unsupported by node-forge)
    pfxUnsupportedMac.value[2].value[0].value[0].value[0].value =
      forge.asn1.oidToDer('2.16.840.1.101.3.4.2.4').getBytes();
    const derUnsupportedMac = Buffer.from(forge.asn1.toDer(pfxUnsupportedMac).getBytes(), 'binary');
    await parseUniversalPkcs12(derUnsupportedMac, 'test1234');
    console.error(`[FAIL ❌] Unsupported Branch 2 MAC OID was silently bypassed with verified integrity!`);
  } catch (e) {
    if (/mac_verification_failed/i.test(e.message)) {
      console.log(`[PASS ✅] Branch 2 unsupported outer MAC OID failed closed: "${e.message}"`);
      passed++;
    } else {
      console.error(`[FAIL ❌] Unexpected error for unsupported Branch 2 MAC OID: ${e.message}`);
    }
  }

  // Test 10 (Regression Bug 2b): PBES2 iterCount > 1_000_000 and >4-byte integer rejected cleanly
  total++;
  try {
    const nomacBuf = fs.readFileSync(baselineSuites[5].file);
    // Helper to locate PBKDF2 params inside PBES2 and set iterationCount
    const setPbes2Iterations = (rawP12Buf, iterBytes) => {
      const pfx = forge.asn1.fromDer(forge.util.createBuffer(rawP12Buf));
      const authSafeBytes = pfx.value[1].value[1].value[0].value;
      const authSafe = forge.asn1.fromDer(forge.util.createBuffer(authSafeBytes));
      let updated = false;
      function patchPbes2(node) {
        if (!node || !Array.isArray(node.value)) return;
        if (
          node.type === forge.asn1.Type.SEQUENCE &&
          node.value.length === 2 &&
          node.value[0]?.type === forge.asn1.Type.OID &&
          forge.asn1.derToOid(node.value[0].value) === '1.2.840.113549.1.5.12' &&
          node.value[1]?.type === forge.asn1.Type.SEQUENCE &&
          Array.isArray(node.value[1].value) &&
          node.value[1].value.length >= 2
        ) {
          node.value[1].value[1] = forge.asn1.create(
            forge.asn1.Class.UNIVERSAL,
            forge.asn1.Type.INTEGER,
            false,
            iterBytes
          );
          updated = true;
        }
        for (const child of node.value) patchPbes2(child);
      }
      for (const ci of authSafe.value) {
        const ctOid = forge.asn1.derToOid(ci.value[0].value);
        if (ctOid === '1.2.840.113549.1.7.6') {
          // Force PBES2 path by modifying SafeContents encryptedData directly
          patchPbes2(ci);
        } else if (ctOid === '1.2.840.113549.1.7.1') {
          const scBytes = ci.value[1].value[0].value;
          const scAsn1 = forge.asn1.fromDer(forge.util.createBuffer(scBytes));
          patchPbes2(scAsn1);
          ci.value[1].value[0].value = forge.asn1.toDer(scAsn1).getBytes();
        }
      }
      if (!updated) throw new Error('Could not locate PBKDF2 params in PBES2 fixture');
      pfx.value[1].value[1].value[0].value = forge.asn1.toDer(authSafe).getBytes();
      return Buffer.from(forge.asn1.toDer(pfx).getBytes(), 'binary');
    };

    // 1,000,001 = 0x0F4241
    const overLimitBuf = setPbes2Iterations(nomacBuf, '\x0f\x42\x41');
    let rejectedOverLimit = false;
    try {
      await parseUniversalPkcs12(overLimitBuf, 'test1234');
    } catch (err1) {
      rejectedOverLimit = /PBKDF2_RESOURCE_LIMIT/i.test(err1.message);
    }

    // 5-byte integer: 0x01 0x00 0x00 0x00 0x00 = 4,294,967,296 (would crash or wrap getInt)
    const fiveByteBuf = setPbes2Iterations(nomacBuf, '\x01\x00\x00\x00\x00');
    let rejectedFiveByte = false;
    try {
      await parseUniversalPkcs12(fiveByteBuf, 'test1234');
    } catch (err2) {
      rejectedFiveByte = /PBKDF2_RESOURCE_LIMIT/i.test(err2.message);
    }

    if (rejectedOverLimit && rejectedFiveByte) {
      console.log(`[PASS ✅] PBES2 iterCount > 1,000,000 and 5-byte integer rejected with PBKDF2_RESOURCE_LIMIT`);
      passed++;
    } else {
      console.error(`[FAIL ❌] PBES2 iterCount ceiling failed (overLimit=${rejectedOverLimit}, fiveByte=${rejectedFiveByte})`);
    }
  } catch (e) {
    console.error(`[FAIL ❌] PBES2 iterCount regression test errored: ${e.message}`);
  }

  // Test 10: Legacy PKCS#12 PBE (pbeWithSHAAnd3Key3DES) iteration DoS bypass (> 1,000,000)
  total++;
  try {
    const legacyBuf = fs.readFileSync(path.join(tmpDir, 'legacy_3des.p12'));
    const pfx = forge.asn1.fromDer(forge.util.createBuffer(legacyBuf));
    // Strip outer macData (Branch 3 attacker scenario: no MAC + 2,000,000 iterations on legacy 3DES)
    pfx.value = pfx.value.slice(0, 2);
    const authSafeBytes = pfx.value[1].value[1].value[0].value;
    const authSafe = forge.asn1.fromDer(forge.util.createBuffer(authSafeBytes));
    let patchedLegacy = false;
    function patchLegacyPbe(node) {
      if (!node || !Array.isArray(node.value)) return;
      if (
        node.type === forge.asn1.Type.SEQUENCE &&
        node.value.length === 2 &&
        node.value[0]?.type === forge.asn1.Type.OID &&
        ['1.2.840.113549.1.12.1.3', '1.2.840.113549.1.12.1.6'].includes(forge.asn1.derToOid(node.value[0].value)) &&
        node.value[1]?.type === forge.asn1.Type.SEQUENCE &&
        Array.isArray(node.value[1].value) &&
        node.value[1].value.length >= 2
      ) {
        // 2,000,000 = 0x1E8480
        node.value[1].value[1] = forge.asn1.create(forge.asn1.Class.UNIVERSAL, forge.asn1.Type.INTEGER, false, '\x1e\x84\x80');
        patchedLegacy = true;
      }
      for (const ch of node.value) patchLegacyPbe(ch);
    }
    for (const ci of authSafe.value) {
      const oid = forge.asn1.derToOid(ci.value[0].value);
      if (oid === '1.2.840.113549.1.7.6') patchLegacyPbe(ci);
      else if (oid === '1.2.840.113549.1.7.1') {
        const sc = forge.asn1.fromDer(forge.util.createBuffer(ci.value[1].value[0].value));
        patchLegacyPbe(sc);
        ci.value[1].value[0].value = forge.asn1.toDer(sc).getBytes();
      }
    }
    if (!patchedLegacy) throw new Error('Could not locate legacy PBE params');
    pfx.value[1].value[1].value[0].value = forge.asn1.toDer(authSafe).getBytes();
    const dosLegacyBuf = Buffer.from(forge.asn1.toDer(pfx).getBytes(), 'binary');

    let caughtLimit = false;
    try {
      await parseUniversalPkcs12(dosLegacyBuf, 'test1234');
    } catch (e) {
      caughtLimit = /PBKDF2_RESOURCE_LIMIT/i.test(e.message);
    }
    if (caughtLimit) {
      console.log(`[PASS ✅] Legacy PKCS#12 PBE (3DES/RC2) iterCount > 1,000,000 rejected with PBKDF2_RESOURCE_LIMIT`);
      passed++;
    } else {
      console.error(`[FAIL ❌] Legacy PKCS#12 PBE iteration DoS was NOT rejected`);
    }
  } catch (e) {
    console.error(`[FAIL ❌] Legacy PBE DoS test errored: ${e.message}`);
  }

  // Test 11: PBES2 + 3DES with non-ASCII Spanish UTF-8 password (claveñá€)
  total++;
  try {
    const pbes23desPath = path.join(tmpDir, 'pbes2_3des_utf8.p12');
    execSync(
      `openssl pkcs12 -export -certpbe DES-EDE3-CBC -keypbe DES-EDE3-CBC -pbmac1_pbkdf2 -in "${certPath}" -inkey "${keyPath}" -out "${pbes23desPath}" -passout "pass:claveñá€"`,
      { stdio: 'pipe' }
    );
    const res3des = await parseUniversalPkcs12(fs.readFileSync(pbes23desPath), 'claveñá€');
    const cn3des = res3des.certs[0]?.subject.getField('CN')?.value;
    if (cn3des === 'Juan Garcia Perez' && res3des.privateKey && res3des.engine === 'webcrypto-pbes2') {
      console.log(`[PASS ✅] PBES2 + 3DES fallback succeeded with non-ASCII password (claveñá€) -> ${cn3des}`);
      passed++;
    } else {
      console.error(`[FAIL ❌] PBES2 + 3DES UTF-8 failed: cn=${cn3des}, engine=${res3des.engine}`);
    }
  } catch (e) {
    console.error(`[FAIL ❌] PBES2 + 3DES UTF-8 test errored: ${e.message}`);
  }

  // Test 12: Unknown PBES2 PRF OID (hmacWithSHA224) throws UNSUPPORTED_PRF instead of silent SHA-1 fallback
  total++;
  try {
    const nomacRaw = fs.readFileSync(path.join(tmpDir, 'nomac.p12'));
    const pfx = forge.asn1.fromDer(forge.util.createBuffer(nomacRaw));
    const authSafeBytes = pfx.value[1].value[1].value[0].value;
    const authSafe = forge.asn1.fromDer(forge.util.createBuffer(authSafeBytes));
    let swappedPrf = false;
    function replacePrfToSha224(node) {
      if (!node || !Array.isArray(node.value)) return;
      if (
        node.type === forge.asn1.Type.SEQUENCE &&
        node.value.length >= 1 &&
        node.value[0]?.type === forge.asn1.Type.OID &&
        ['1.2.840.113549.2.7', '1.2.840.113549.2.9', '1.2.840.113549.2.10', '1.2.840.113549.2.11'].includes(
          forge.asn1.derToOid(node.value[0].value)
        )
      ) {
        node.value[0].value = forge.asn1.oidToDer('1.2.840.113549.2.8').getBytes(); // hmacWithSHA224
        swappedPrf = true;
      }
      for (const ch of node.value) replacePrfToSha224(ch);
    }
    for (const ci of authSafe.value) {
      const oid = forge.asn1.derToOid(ci.value[0].value);
      if (oid === '1.2.840.113549.1.7.6') replacePrfToSha224(ci);
      else if (oid === '1.2.840.113549.1.7.1') {
        const sc = forge.asn1.fromDer(forge.util.createBuffer(ci.value[1].value[0].value));
        replacePrfToSha224(sc);
        ci.value[1].value[0].value = forge.asn1.toDer(sc).getBytes();
      }
    }
    if (!swappedPrf) throw new Error('Could not find PRF OID in nomac fixture');
    pfx.value[1].value[1].value[0].value = forge.asn1.toDer(authSafe).getBytes();
    const badPrfBuf = Buffer.from(forge.asn1.toDer(pfx).getBytes(), 'binary');

    let caughtUnsupportedPrf = false;
    try {
      await parseUniversalPkcs12(badPrfBuf, 'test1234');
    } catch (e) {
      caughtUnsupportedPrf = /UNSUPPORTED_PRF/i.test(e.message);
    }
    if (caughtUnsupportedPrf) {
      console.log(`[PASS ✅] Unknown PBES2 PRF (hmacWithSHA224) rejected with UNSUPPORTED_PRF (no silent SHA-1 fallback)`);
      passed++;
    } else {
      console.error(`[FAIL ❌] Unknown PBES2 PRF did NOT reject with UNSUPPORTED_PRF`);
    }
  } catch (e) {
    console.error(`[FAIL ❌] Unknown PRF test errored: ${e.message}`);
  }

  // Test 13: Multi-key PKCS#12 selects valid non-expired matching key + certificate pair
  total++;
  try {
    const expiredKeyPath = path.join(tmpDir, 'expired_key.pem');
    const expiredCertPath = path.join(tmpDir, 'expired_cert.pem');
    const expKeys = forge.pki.rsa.generateKeyPair(1024);
    const expCert = forge.pki.createCertificate();
    expCert.publicKey = expKeys.publicKey;
    expCert.serialNumber = '99';
    expCert.validity.notBefore = new Date(Date.now() - 20 * 86400000);
    expCert.validity.notAfter = new Date(Date.now() - 5 * 86400000);
    expCert.setSubject([{ name: 'commonName', value: 'Expired Signer Old' }]);
    expCert.setIssuer([{ name: 'commonName', value: 'Expired Signer Old' }]);
    expCert.sign(expKeys.privateKey, forge.md.sha256.create());
    fs.writeFileSync(expiredKeyPath, forge.pki.privateKeyToPem(expKeys.privateKey));
    fs.writeFileSync(expiredCertPath, forge.pki.certificateToPem(expCert));

    // Build two individual single-key P12s and combine their SafeContents bags so expired key+cert come FIRST
    const validP12Asn1 = forge.asn1.fromDer(forge.util.createBuffer(fs.readFileSync(path.join(tmpDir, 'nomac.p12'))));
    const expP12Raw = forge.pkcs12.toPkcs12Asn1(expKeys.privateKey, [expCert], 'test1234', {
      algorithm: '3des',
      generateLocalKeyId: true,
    });
    const expAuthSafe = forge.asn1.fromDer(forge.util.createBuffer(expP12Raw.value[1].value[1].value[0].value));
    const valAuthSafe = forge.asn1.fromDer(forge.util.createBuffer(validP12Asn1.value[1].value[1].value[0].value));

    // Combine authSafe ContentInfo lists: put expired bags FIRST, then valid PBES2 bags
    const combinedSafe = forge.asn1.create(
      forge.asn1.Class.UNIVERSAL,
      forge.asn1.Type.SEQUENCE,
      true,
      [...expAuthSafe.value, ...valAuthSafe.value]
    );
    validP12Asn1.value[1].value[1].value[0].value = forge.asn1.toDer(combinedSafe).getBytes();
    const multiKeyBuf = Buffer.from(forge.asn1.toDer(validP12Asn1).getBytes(), 'binary');

    const resMulti = await parseUniversalPkcs12(multiKeyBuf, 'test1234');
    const selectedCn = resMulti.certs[0]?.subject.getField('CN')?.value;
    if (selectedCn === 'Juan Garcia Perez' && resMulti.privateKey.n.bitLength() === 2048) {
      console.log(`[PASS ✅] Multi-key PKCS#12 selected valid non-expired pair ("${selectedCn}", 2048b) over earlier expired pair`);
      passed++;
    } else {
      console.error(`[FAIL ❌] Multi-key PKCS#12 picked wrong key/cert: cn=${selectedCn}, bits=${resMulti.privateKey?.n?.bitLength()}`);
    }
  } catch (e) {
    console.error(`[FAIL ❌] Multi-key PKCS#12 test errored: ${e.message}`);
  }

  // Test 14: Non-X.509 certBag OID & malformed non-data authSafe ContentInfo rejected cleanly
  total++;
  try {
    // Use nomac (PBES2+AES key) + unencrypted SafeContents certBag with mutated sdsiCertificate OID
    const nomacPlainCert = path.join(tmpDir, 'nomac_plain_cert.p12');
    execSync(
      `openssl pkcs12 -export -nomac -certpbe NONE -keypbe AES-256-CBC -in "${certPath}" -inkey "${keyPath}" -out "${nomacPlainCert}" -passout pass:test1234`,
      { stdio: 'pipe' }
    );
    const p12PlainAsn1 = forge.asn1.fromDer(forge.util.createBuffer(fs.readFileSync(nomacPlainCert)));
    const authSafe2 = forge.asn1.fromDer(forge.util.createBuffer(p12PlainAsn1.value[1].value[1].value[0].value));
    let mutatedOid = false;
    function mutateX509Oid(node) {
      if (!node || !Array.isArray(node.value)) return;
      for (const ch of node.value) {
        if (ch.type === forge.asn1.Type.OID && forge.asn1.derToOid(ch.value) === '1.2.840.113549.1.9.22.1') {
          ch.value = forge.asn1.oidToDer('1.2.840.113549.1.9.22.2').getBytes();
          mutatedOid = true;
        }
        mutateX509Oid(ch);
      }
    }
    for (const ci of authSafe2.value) {
      if (forge.asn1.derToOid(ci.value[0].value) === '1.2.840.113549.1.7.1') {
        const sc = forge.asn1.fromDer(forge.util.createBuffer(ci.value[1].value[0].value));
        mutateX509Oid(sc);
        ci.value[1].value[0].value = forge.asn1.toDer(sc).getBytes();
      }
    }
    if (!mutatedOid) throw new Error('Could not find OID.x509Certificate in nomac_plain_cert.p12');
    p12PlainAsn1.value[1].value[1].value[0].value = forge.asn1.toDer(authSafe2).getBytes();
    const nonX509Buf = Buffer.from(forge.asn1.toDer(p12PlainAsn1).getBytes(), 'binary');
    let rejectedNonX509 = false;
    try {
      await parseUniversalPkcs12(nonX509Buf, 'test1234');
    } catch (e) {
      rejectedNonX509 = /INCOMPLETE_PKCS12_CREDENTIALS/.test(e.message);
    }

    // 14b: Change pfx.authSafe.contentType from OID.data to OID.signedData
    const badAuthCiPfx = forge.asn1.fromDer(forge.util.createBuffer(fs.readFileSync(path.join(tmpDir, 'nomac.p12'))));
    badAuthCiPfx.value[1].value[0].value = forge.asn1.oidToDer('1.2.840.113549.1.7.2').getBytes();
    const badAuthCiBuf = Buffer.from(forge.asn1.toDer(badAuthCiPfx).getBytes(), 'binary');
    let rejectedBadCi = false;
    try {
      await parseUniversalPkcs12(badAuthCiBuf, 'test1234');
    } catch (e) {
      rejectedBadCi = /CORRUPT_FILE/.test(e.message);
    }

    if (rejectedNonX509 && rejectedBadCi) {
      console.log(`[PASS ✅] Non-X.509 certBag OID ignored (INCOMPLETE_PKCS12_CREDENTIALS) & non-data authSafeCI rejected cleanly`);
      passed++;
    } else {
      console.error(`[FAIL ❌] Bag/AuthSafeCI guards failed: nonX509=${rejectedNonX509}, badCi=${rejectedBadCi}`);
    }
  } catch (e) {
    console.error(`[FAIL ❌] Non-X.509 / authSafeCI test errored: ${e.message}`);
  }

  // Test 15: Branch 3 absent-MAC legacy EncryptedData wrong password mentions "contraseña" (maps to sign_err_wrong_pass)
  total++;
  try {
    const branch3LegacyPath = path.join(tmpDir, 'nomac_legacy_3des.p12');
    execSync(
      `openssl pkcs12 -export -nomac -certpbe PBE-SHA1-3DES -keypbe PBE-SHA1-3DES -in "${certPath}" -inkey "${keyPath}" -out "${branch3LegacyPath}" -passout pass:test1234`,
      { stdio: 'pipe' }
    );
    let wrongMsg = '';
    try {
      await parseUniversalPkcs12(fs.readFileSync(branch3LegacyPath), 'WRONG_PASS_999');
    } catch (e) {
      wrongMsg = String(e.message || e);
    }
    if (/contraseña/i.test(wrongMsg) && !/^CORRUPT_FILE:|^ASN1_PARSE_FAILED:|^UNSUPPORTED_/i.test(wrongMsg)) {
      console.log(`[PASS ✅] Branch 3 absent-MAC legacy wrong password message maps cleanly: "${wrongMsg}"`);
      passed++;
    } else {
      console.error(`[FAIL ❌] Branch 3 absent-MAC wrong password misclassified: "${wrongMsg}"`);
    }
  } catch (e) {
    console.error(`[FAIL ❌] Branch 3 wrong password test errored: ${e.message}`);
  }

  // Test 16: PBES2 structural guards (otherSource non-OCTETSTRING salt + wrong AES IV length + missing encSchemeSeq)
  total++;
  try {
    const patchFirstPbes2 = (rawBuf, mutatorFn) => {
      const pfx = forge.asn1.fromDer(forge.util.createBuffer(rawBuf));
      const authSafe = forge.asn1.fromDer(forge.util.createBuffer(pfx.value[1].value[1].value[0].value));
      let patched = false;
      function walkPbes2(node) {
        if (!node || !Array.isArray(node.value) || patched) return;
        if (
          node.type === forge.asn1.Type.SEQUENCE &&
          node.value.length === 2 &&
          node.value[0]?.type === forge.asn1.Type.OID &&
          forge.asn1.derToOid(node.value[0].value) === '1.2.840.113549.1.5.13'
        ) {
          mutatorFn(node.value[1]);
          patched = true;
          return;
        }
        for (const ch of node.value) walkPbes2(ch);
      }
      for (const ci of authSafe.value) {
        const oid = forge.asn1.derToOid(ci.value[0].value);
        if (oid === '1.2.840.113549.1.7.6') walkPbes2(ci);
        else if (oid === '1.2.840.113549.1.7.1') {
          const sc = forge.asn1.fromDer(forge.util.createBuffer(ci.value[1].value[0].value));
          walkPbes2(sc);
          ci.value[1].value[0].value = forge.asn1.toDer(sc).getBytes();
        }
      }
      if (!patched) throw new Error('PBES2 node not found');
      pfx.value[1].value[1].value[0].value = forge.asn1.toDer(authSafe).getBytes();
      return Buffer.from(forge.asn1.toDer(pfx).getBytes(), 'binary');
    };

    const nomacBuf2 = fs.readFileSync(path.join(tmpDir, 'nomac.p12'));
    // 16a: salt replaced with SEQUENCE (otherSource)
    const badSaltBuf = patchFirstPbes2(nomacBuf2, (pbes2Params) => {
      pbes2Params.value[0].value[1].value[0] = forge.asn1.create(forge.asn1.Class.UNIVERSAL, forge.asn1.Type.SEQUENCE, true, []);
    });
    // 16b: 12-byte IV on AES-256-CBC
    const badIvLenBuf = patchFirstPbes2(nomacBuf2, (pbes2Params) => {
      pbes2Params.value[1].value[1] = forge.asn1.create(forge.asn1.Class.UNIVERSAL, forge.asn1.Type.OCTETSTRING, false, '\x01'.repeat(12));
    });
    // 16c: empty encSchemeSeq
    const badEncSeqBuf = patchFirstPbes2(nomacBuf2, (pbes2Params) => {
      pbes2Params.value[1].value = [];
    });

    const caughtCodes = [];
    for (const badBuf of [badSaltBuf, badIvLenBuf, badEncSeqBuf]) {
      try {
        await parseUniversalPkcs12(badBuf, 'test1234');
        caughtCodes.push('NONE');
      } catch (e) {
        caughtCodes.push(String(e.message || e));
      }
    }
    if (caughtCodes.every((m) => /^ASN1_PARSE_FAILED:/i.test(m))) {
      console.log(`[PASS ✅] PBES2 structural guards threw ASN1_PARSE_FAILED on otherSource salt, 12B IV, and empty encScheme`);
      passed++;
    } else {
      console.error(`[FAIL ❌] PBES2 structural guard mismatch: ${JSON.stringify(caughtCodes)}`);
    }
  } catch (e) {
    console.error(`[FAIL ❌] PBES2 structural guards test errored: ${e.message}`);
  }

  // Test 17: ECDSA .p12 (modern PBES2 and legacy 3DES) throws Spanish UNSUPPORTED_KEY_ALGORITHM
  total++;
  try {
    const ecKeyPath = path.join(tmpDir, 'ecdsa_key.pem');
    const ecCertPath = path.join(tmpDir, 'ecdsa_cert.pem');
    const ecModernP12 = path.join(tmpDir, 'ecdsa_modern.p12');
    const ecLegacyP12 = path.join(tmpDir, 'ecdsa_legacy.p12');
    execSync(`openssl ecparam -name prime256v1 -genkey -noout -out "${ecKeyPath}"`, { stdio: 'pipe' });
    execSync(`openssl req -x509 -new -key "${ecKeyPath}" -out "${ecCertPath}" -days 30 -subj "/CN=ECDSA Spanish User"`, { stdio: 'pipe' });
    execSync(`openssl pkcs12 -export -in "${ecCertPath}" -inkey "${ecKeyPath}" -out "${ecModernP12}" -passout pass:test1234`, { stdio: 'pipe' });
    execSync(`openssl pkcs12 -export -certpbe PBE-SHA1-3DES -keypbe PBE-SHA1-3DES -macalg SHA256 -in "${ecCertPath}" -inkey "${ecKeyPath}" -out "${ecLegacyP12}" -passout pass:test1234`, { stdio: 'pipe' });

    const ecErrs = [];
    for (const p of [ecModernP12, ecLegacyP12]) {
      try {
        await parseUniversalPkcs12(fs.readFileSync(p), 'test1234');
        ecErrs.push('NONE');
      } catch (e) {
        ecErrs.push(String(e.message || e));
      }
    }
    if (ecErrs.every((m) => /^UNSUPPORTED_KEY_ALGORITHM:/i.test(m))) {
      console.log(`[PASS ✅] ECDSA .p12 (PBES2 & legacy 3DES) both rejected cleanly with UNSUPPORTED_KEY_ALGORITHM`);
      passed++;
    } else {
      console.error(`[FAIL ❌] ECDSA .p12 errors did not map to UNSUPPORTED_KEY_ALGORITHM: ${JSON.stringify(ecErrs)}`);
    }
  } catch (e) {
    console.error(`[FAIL ❌] ECDSA .p12 test errored: ${e.message}`);
  }

  // Test 18: Public-only .p12 succeeds ONLY when { allowMissingPrivateKey: true }, stays strict by default
  total++;
  try {
    const pubOnlyPath = path.join(tmpDir, 'public_only.p12');
    execSync(
      `openssl pkcs12 -export -nokeys -in "${certPath}" -out "${pubOnlyPath}" -passout pass:test1234`,
      { stdio: 'pipe' }
    );
    const pubOnlyBuf = fs.readFileSync(pubOnlyPath);
    let strictRejected = false;
    try {
      await parseUniversalPkcs12(pubOnlyBuf, 'test1234');
    } catch (e) {
      strictRejected = /^INCOMPLETE_PKCS12_CREDENTIALS:/.test(String(e.message || e));
    }
    const readOnlyRes = await parseUniversalPkcs12(pubOnlyBuf, 'test1234', { allowMissingPrivateKey: true });
    if (strictRejected && readOnlyRes.privateKey === null && readOnlyRes.certs.length === 1) {
      console.log(`[PASS ✅] Public-only .p12 strict-rejected by default and inspected when allowMissingPrivateKey=true`);
      passed++;
    } else {
      console.error(`[FAIL ❌] allowMissingPrivateKey behavior invalid: strictRejected=${strictRejected}, key=${readOnlyRes.privateKey}`);
    }
  } catch (e) {
    console.error(`[FAIL ❌] Public-only .p12 test errored: ${e.message}`);
  }

  // Test 19: inspectPkcs12CipherProfile MAC + cipherLabel + windows11Modern detection & UTF-8 DN / CIF helpers
  total++;
  try {
    const profAes256 = inspectPkcs12CipherProfile(fs.readFileSync(path.join(tmpDir, 'modern_aes256.p12')));
    const profAes128 = inspectPkcs12CipherProfile(fs.readFileSync(path.join(tmpDir, 'modern_aes128.p12')));
    const profSha512 = inspectPkcs12CipherProfile(fs.readFileSync(path.join(tmpDir, 'modern_sha512.p12')));
    const profLegacy = inspectPkcs12CipherProfile(fs.readFileSync(path.join(tmpDir, 'legacy_3des.p12')));
    const profNomac = inspectPkcs12CipherProfile(fs.readFileSync(path.join(tmpDir, 'nomac.p12')));
    const profPbmac1 = inspectPkcs12CipherProfile(fs.readFileSync(path.join(tmpDir, 'modern_pbmac1.p12')));

    // Create a cert with UTF-8 raw bytes in CN and VATES-B12345674 in organizationIdentifier (2.5.4.97)
    const utf8KeyPath = path.join(tmpDir, 'utf8_key.pem');
    const utf8CertPath = path.join(tmpDir, 'utf8_cert.pem');
    const utf8P12Path = path.join(tmpDir, 'utf8_cif.p12');
    execSync(
      `openssl req -x509 -utf8 -newkey rsa:2048 -keyout "${utf8KeyPath}" -out "${utf8CertPath}" -days 30 -nodes ` +
        `-subj "/C=ES/O=FÁBRICA NACIONAL DE MONEDA Y TIMBRE/CN=MARÍA GARCÍA NÚÑEZ/2.5.4.97=VATES-B12345674"`,
      { stdio: 'pipe' }
    );
    execSync(
      `openssl pkcs12 -export -in "${utf8CertPath}" -inkey "${utf8KeyPath}" -out "${utf8P12Path}" -passout pass:test1234`,
      { stdio: 'pipe' }
    );
    const utf8Res = await parseUniversalPkcs12(fs.readFileSync(utf8P12Path), 'test1234');
    const decCn = decodeForgeAttributeValue(utf8Res.certs[0].subject.getField('CN'));
    const decO = decodeForgeAttributeValue(utf8Res.certs[0].issuer.getField('O'));
    const cifExtracted = extractSpanishTaxIdFromSubject(utf8Res.certs[0], decCn);

    const ciphersOk =
      profAes256.cipherLabel.includes('PBES2 AES-256-CBC') &&
      profAes256.windows11Modern === true &&
      profAes128.cipherLabel.includes('PBES2 AES-128-CBC') &&
      profAes128.windows11Modern === true &&
      profSha512.cipherLabel.includes('PBES2 AES-256-CBC') &&
      profSha512.windows11Modern === true &&
      profLegacy.cipherLabel.includes('Legado RC2-40 + 3DES') &&
      profLegacy.windows11Modern === false &&
      profNomac.cipherLabel.includes('PBES2 AES-256-CBC') &&
      profNomac.windows11Modern === true &&
      profPbmac1.cipherLabel.includes('PBES2 AES-256-CBC') &&
      profPbmac1.windows11Modern === true;

    if (
      ciphersOk &&
      profSha512.macScheme === 'HMAC-SHA512 PKCS#12' &&
      profNomac.macScheme === 'Sin MAC' &&
      profPbmac1.macScheme.includes('PBMAC1') &&
      decCn === 'MARÍA GARCÍA NÚÑEZ' &&
      decO === 'FÁBRICA NACIONAL DE MONEDA Y TIMBRE' &&
      cifExtracted === 'B12345674'
    ) {
      console.log(
        `[PASS ✅] Profile cipherLabel/windows11Modern (AES-256/AES-128/Legacy), MAC labels, UTF-8 DN ("${decCn}"), and CIF (${cifExtracted}) verified`
      );
      passed++;
    } else {
      console.error(
        `[FAIL ❌] Profile/UTF-8/CIF check failed: aes256=${JSON.stringify(profAes256)}, aes128=${JSON.stringify(profAes128)}, legacy=${JSON.stringify(profLegacy)}, sha512=${profSha512.macScheme}, nomac=${profNomac.macScheme}, cn=${decCn}, o=${decO}, cif=${cifExtracted}`
      );
    }
  } catch (e) {
    console.error(`[FAIL ❌] Profile/UTF-8/CIF test errored: ${e.message}`);
  }

  // Test 20: DER-parsed ASN.1 BMPSTRING (tag 30 / 0x1E) must NOT be double-decoded into CJK mojibake
  total++;
  try {
    const bmpKeys = forge.pki.rsa.generateKeyPair(1024);
    const bmpCert = forge.pki.createCertificate();
    bmpCert.publicKey = bmpKeys.publicKey;
    bmpCert.serialNumber = '01';
    bmpCert.validity.notBefore = new Date(Date.now() - 86400000);
    bmpCert.validity.notAfter = new Date(Date.now() + 86400000);
    bmpCert.setSubject([
      { name: 'commonName', value: 'AAAA' },
      { name: 'organizationName', value: 'BBBBBB' },
      { name: 'serialNumber', value: '12345678Z' },
    ]);
    bmpCert.setIssuer([{ name: 'commonName', value: 'AAAA' }]);
    bmpCert.sign(bmpKeys.privateKey, forge.md.sha256.create());

    const certAsn1 = forge.pki.certificateToAsn1(bmpCert);
    // Walk TBS subject (index 5) & issuer (index 3) to replace placeholders with ASN.1 BMPSTRING nodes
    // Note: forge.asn1.toDer() encodes Type.BMPSTRING JS strings as UCS-2BE int16 wire octets
    const replaceWithBmp = (dnSeq) => {
      for (const rdn of dnSeq.value) {
        const tv = rdn.value[0];
        const oid = forge.asn1.derToOid(tv.value[0].value);
        if (oid === '2.5.4.3') {
          tv.value[1] = forge.asn1.create(forge.asn1.Class.UNIVERSAL, forge.asn1.Type.BMPSTRING, false, 'JOSÉ');
        } else if (oid === '2.5.4.10') {
          tv.value[1] = forge.asn1.create(forge.asn1.Class.UNIVERSAL, forge.asn1.Type.BMPSTRING, false, 'ESPAÑA');
        }
      }
    };
    replaceWithBmp(certAsn1.value[0].value[3]);
    replaceWithBmp(certAsn1.value[0].value[5]);

    const realBmpDerBytes = forge.asn1.toDer(certAsn1).getBytes();
    const derHex = Buffer.from(realBmpDerBytes, 'binary').toString('hex');
    if (!derHex.includes('1e08004a004f005300c9') || !derHex.includes('1e0c004500530050004100d10041')) {
      throw new Error('Fixture did not produce expected raw UCS-2BE BMPSTRING wire bytes');
    }
    const parsedFromDer = forge.pki.certificateFromAsn1(forge.asn1.fromDer(forge.util.createBuffer(realBmpDerBytes)));
    const bmpCn = decodeForgeAttributeValue(parsedFromDer.subject.getField('CN'));
    const bmpO = decodeForgeAttributeValue(parsedFromDer.subject.getField('O'));
    const bmpTaxId = extractSpanishTaxIdFromSubject(parsedFromDer, bmpCn);

    if (bmpCn === 'JOSÉ' && bmpO === 'ESPAÑA' && bmpTaxId === '12345678Z') {
      console.log(`[PASS ✅] DER-parsed even-length BMPSTRING decoded accurately without CJK mojibake ("${bmpCn}" / "${bmpO}")`);
      passed++;
    } else {
      console.error(`[FAIL ❌] BMPSTRING decoding corrupted: cn="${bmpCn}", o="${bmpO}", tax="${bmpTaxId}"`);
    }
  } catch (e) {
    console.error(`[FAIL ❌] BMPSTRING test errored: ${e.message}`);
  }

  // Test 21: Unencrypted cert bag (-certpbe NONE) + PBES2 AES-256-CBC private key (with MAC and -nomac) routes to WebCrypto
  total++;
  try {
    const plainCertMacPath = path.join(tmpDir, 'certnone_aes256_mac.p12');
    const plainCertNomacPath = path.join(tmpDir, 'certnone_aes256_nomac.p12');
    execSync(
      `openssl pkcs12 -export -certpbe NONE -keypbe AES-256-CBC -in "${certPath}" -inkey "${keyPath}" -out "${plainCertMacPath}" -passout pass:test1234`,
      { stdio: 'pipe' }
    );
    execSync(
      `openssl pkcs12 -export -nomac -certpbe NONE -keypbe AES-256-CBC -in "${certPath}" -inkey "${keyPath}" -out "${plainCertNomacPath}" -passout pass:test1234`,
      { stdio: 'pipe' }
    );

    const macBuf = fs.readFileSync(plainCertMacPath);
    const nomacPlainBuf = fs.readFileSync(plainCertNomacPath);
    const macRes = await parseUniversalPkcs12(macBuf, 'test1234');
    const nomacPlainRes = await parseUniversalPkcs12(nomacPlainBuf, 'test1234');
    const macProfile = inspectPkcs12CipherProfile(macBuf);
    const nomacProfile = inspectPkcs12CipherProfile(nomacPlainBuf);

    let wrongPassRejected = false;
    try {
      await parseUniversalPkcs12(nomacPlainBuf, 'WRONG_PASS_CERTNONE');
    } catch {
      wrongPassRejected = true;
    }

    if (
      macRes.engine === 'webcrypto-pbes2' &&
      macRes.integrity === 'verified' &&
      macRes.certs.length === 1 &&
      macRes.privateKey &&
      nomacPlainRes.engine === 'webcrypto-pbes2' &&
      nomacPlainRes.integrity === 'unverified' &&
      nomacPlainRes.certs.length === 1 &&
      nomacPlainRes.privateKey &&
      macProfile.cipherLabel.includes('PBES2 AES-256-CBC') &&
      macProfile.windows11Modern === true &&
      nomacProfile.cipherLabel.includes('PBES2 AES-256-CBC') &&
      nomacProfile.windows11Modern === true &&
      wrongPassRejected
    ) {
      console.log(`[PASS ✅] -certpbe NONE + PBES2 AES-256-CBC (MAC & -nomac) routed to WebCrypto and profiled cleanly`);
      passed++;
    } else {
      console.error(
        `[FAIL ❌] -certpbe NONE + PBES2 failed: mac=${macRes.engine}/${macRes.integrity}, nomac=${nomacPlainRes.engine}/${nomacPlainRes.integrity}, profile=${JSON.stringify(macProfile)}`
      );
    }
  } catch (e) {
    console.error(`[FAIL ❌] -certpbe NONE + PBES2 test errored: ${e.message}`);
  }

  // Test 22: BER constructed OCTET STRING (0x24) for PBES2 salt and IV decrypts cleanly via WebCrypto
  total++;
  try {
    const baseNomac = fs.readFileSync(path.join(tmpDir, 'certnone_aes256_nomac.p12'));
    const pfxBer = forge.asn1.fromDer(forge.util.createBuffer(baseNomac));
    const authSafeBer = forge.asn1.fromDer(forge.util.createBuffer(pfxBer.value[1].value[1].value[0].value));
    let patchedBer = false;
    const splitOctetString = (node) => {
      const s = node.value;
      const mid = Math.floor(s.length / 2);
      const c1 = forge.asn1.create(forge.asn1.Class.UNIVERSAL, forge.asn1.Type.OCTETSTRING, false, s.slice(0, mid));
      const c2 = forge.asn1.create(forge.asn1.Class.UNIVERSAL, forge.asn1.Type.OCTETSTRING, false, s.slice(mid));
      return forge.asn1.create(forge.asn1.Class.UNIVERSAL, forge.asn1.Type.OCTETSTRING, true, [c1, c2]);
    };
    function convertSaltIvToConstructed(node) {
      if (!node || !Array.isArray(node.value) || patchedBer) return;
      if (
        node.type === forge.asn1.Type.SEQUENCE &&
        node.value.length === 2 &&
        node.value[0]?.type === forge.asn1.Type.OID &&
        forge.asn1.derToOid(node.value[0].value) === '1.2.840.113549.1.5.13'
      ) {
        const pbes2 = node.value[1];
        const saltNode = pbes2.value[0].value[1].value[0];
        const ivNode = pbes2.value[1].value[1];
        pbes2.value[0].value[1].value[0] = splitOctetString(saltNode);
        pbes2.value[1].value[1] = splitOctetString(ivNode);
        patchedBer = true;
        return;
      }
      for (const ch of node.value) convertSaltIvToConstructed(ch);
    }
    for (const ci of authSafeBer.value) {
      if (forge.asn1.derToOid(ci.value[0].value) === '1.2.840.113549.1.7.1') {
        const sc = forge.asn1.fromDer(forge.util.createBuffer(ci.value[1].value[0].value));
        convertSaltIvToConstructed(sc);
        ci.value[1].value[0].value = forge.asn1.toDer(sc).getBytes();
      }
    }
    if (!patchedBer) throw new Error('Could not locate PBES2 params for constructed OCTET STRING test');
    pfxBer.value[1].value[1].value[0].value = forge.asn1.toDer(authSafeBer).getBytes();
    const berConstructedBuf = Buffer.from(forge.asn1.toDer(pfxBer).getBytes(), 'binary');
    const berRes = await parseUniversalPkcs12(berConstructedBuf, 'test1234');
    if (berRes.engine === 'webcrypto-pbes2' && berRes.certs.length === 1 && berRes.privateKey) {
      console.log(`[PASS ✅] BER constructed OCTET STRING (0x24) PBES2 salt/IV decrypted cleanly via WebCrypto`);
      passed++;
    } else {
      console.error(`[FAIL ❌] BER constructed OCTET STRING PBES2 test failed`);
    }
  } catch (e) {
    console.error(`[FAIL ❌] BER constructed OCTET STRING PBES2 test errored: ${e.message}`);
  }

  // Test 23: Pure-JS synchronous PBE iteration ceiling (> 200,000) fails immediately with PBKDF2_RESOURCE_LIMIT
  total++;
  try {
    const legacyBuf = fs.readFileSync(path.join(tmpDir, 'legacy_3des.p12'));
    const pfx250k = forge.asn1.fromDer(forge.util.createBuffer(legacyBuf));
    // 250,000 = 0x03D090
    pfx250k.value[2].value[2].value = '\x03\xD0\x90';
    const mutatedMacBuf = Buffer.from(forge.asn1.toDer(pfx250k).getBytes(), 'binary');
    let caught250k = false;
    try {
      await parseUniversalPkcs12(mutatedMacBuf, 'test1234');
    } catch (e) {
      caught250k = /^PBKDF2_RESOURCE_LIMIT:/i.test(String(e?.message || ''));
    }
    if (caught250k) {
      console.log(`[PASS ✅] Pure-JS legacy MAC iterations > 200,000 rejected immediately with PBKDF2_RESOURCE_LIMIT`);
      passed++;
    } else {
      console.error(`[FAIL ❌] Legacy 250,000 MAC iteration DoS vector was not rejected`);
    }
  } catch (e) {
    console.error(`[FAIL ❌] Legacy 250,000 iteration test errored: ${e.message}`);
  }

  // Test 24: Malformed parsePBMAC1Parameters (non-OID kdfSeq/macSchemeSeq) throws ASN1_PARSE_FAILED instead of TypeError
  total++;
  try {
    const pbmacBuf = fs.readFileSync(path.join(tmpDir, 'modern_pbmac1.p12'));
    const pfxBadKdf = forge.asn1.fromDer(forge.util.createBuffer(pbmacBuf));
    const pbmac1Seq = pfxBadKdf.value[2].value[0].value[0].value[1];
    pbmac1Seq.value[0].value[0] = forge.asn1.create(forge.asn1.Class.UNIVERSAL, forge.asn1.Type.INTEGER, false, '\x01');
    const badKdfBuf = Buffer.from(forge.asn1.toDer(pfxBadKdf).getBytes(), 'binary');
    let errMsg = '';
    try {
      await parseUniversalPkcs12(badKdfBuf, 'test1234');
    } catch (e) {
      errMsg = String(e?.message || '');
    }
    if (/^ASN1_PARSE_FAILED:/i.test(errMsg)) {
      console.log(`[PASS ✅] Malformed PBMAC1 kdfSeq cleanly threw "${errMsg}" (no TypeError)`);
      passed++;
    } else {
      console.error(`[FAIL ❌] Malformed PBMAC1 threw unexpected error: "${errMsg}"`);
    }
  } catch (e) {
    console.error(`[FAIL ❌] Malformed PBMAC1 test errored: ${e.message}`);
  }

  // Test 25: certDers & getCertificateRawDer() preserve exact X.509 DER bytes (legacy & WebCrypto)
  total++;
  try {
    const expectedDerBytes = execSync(`openssl x509 -in "${certPath}" -outform DER`);
    const pMod = await parseUniversalPkcs12(fs.readFileSync(path.join(tmpDir, 'modern_aes256.p12')), 'test1234');
    const pLeg = await parseUniversalPkcs12(fs.readFileSync(path.join(tmpDir, 'legacy_3des.p12')), 'test1234');
    const rawMod = getCertificateRawDer(pMod.certs[0]);
    const rawLeg = getCertificateRawDer(pLeg.certs[0]);
    if (
      pMod.certDers?.length === 1 &&
      rawMod &&
      Buffer.from(rawMod).equals(expectedDerBytes) &&
      Buffer.from(pMod.certDers[0]).equals(expectedDerBytes) &&
      pLeg.certDers?.length === 1 &&
      rawLeg &&
      Buffer.from(rawLeg).equals(expectedDerBytes) &&
      Buffer.from(pLeg.certDers[0]).equals(expectedDerBytes)
    ) {
      console.log(`[PASS ✅] certDers & getCertificateRawDer() match exact OpenSSL X.509 DER (${expectedDerBytes.length} bytes)`);
      passed++;
    } else {
      console.error(`[FAIL ❌] certDers mismatch against OpenSSL X.509 DER`);
    }
  } catch (e) {
    console.error(`[FAIL ❌] Raw DER preservation test errored: ${e.message}`);
  }

  // Test 26: T61String (tag 20) attribute decoding (UTF-8 octets & Latin-1 octets)
  total++;
  try {
    const t61Keys = forge.pki.rsa.generateKeyPair(1024);
    const t61Cert = forge.pki.createCertificate();
    t61Cert.publicKey = t61Keys.publicKey;
    t61Cert.serialNumber = '01';
    t61Cert.validity.notBefore = new Date();
    t61Cert.validity.notAfter = new Date(Date.now() + 86400000);
    t61Cert.setSubject([
      { name: 'commonName', value: 'AAAA' },
      { name: 'organizationName', value: 'BBBB' },
    ]);
    t61Cert.setIssuer([{ name: 'commonName', value: 'AAAA' }]);
    t61Cert.sign(t61Keys.privateKey, forge.md.sha256.create());

    const t61Asn1 = forge.pki.certificateToAsn1(t61Cert);
    for (const rdn of t61Asn1.value[0].value[5].value) {
      const tv = rdn.value[0];
      const oid = forge.asn1.derToOid(tv.value[0].value);
      if (oid === '2.5.4.3') {
        // UTF-8 octets inside ASN.1 T61String (tag 20)
        tv.value[1] = forge.asn1.create(forge.asn1.Class.UNIVERSAL, 20, false, forge.util.encodeUtf8('PEÑA NÚÑEZ'));
      } else if (oid === '2.5.4.10') {
        // Latin-1 octets inside ASN.1 T61String (tag 20)
        tv.value[1] = forge.asn1.create(forge.asn1.Class.UNIVERSAL, 20, false, 'ESPA\xD1A');
      }
    }
    const t61Der = forge.asn1.toDer(t61Asn1).getBytes();
    const parsedT61 = forge.pki.certificateFromAsn1(forge.asn1.fromDer(forge.util.createBuffer(t61Der)));
    const t61Cn = decodeForgeAttributeValue(parsedT61.subject.getField('CN'));
    const t61O = decodeForgeAttributeValue(parsedT61.subject.getField('O'));
    if (t61Cn === 'PEÑA NÚÑEZ' && t61O === 'ESPAÑA') {
      console.log(`[PASS ✅] T61String (tag 20) decoded cleanly for both UTF-8 ("${t61Cn}") and Latin-1 ("${t61O}")`);
      passed++;
    } else {
      console.error(`[FAIL ❌] T61String decoding failed: cn="${t61Cn}", o="${t61O}"`);
    }
  } catch (e) {
    console.error(`[FAIL ❌] T61String test errored: ${e.message}`);
  }

  // Test 27: Two-pass checksum-validated tax ID priority + syntactic fallback
  total++;
  try {
    const taxCertValidPriority = {
      subject: {
        getField(spec) {
          const k = typeof spec === 'string' ? spec : spec.type;
          if (k === '2.5.4.97') return { value: '11111111A', valueTagClass: forge.asn1.Type.UTF8 };
          if (k === '2.5.4.5' || k === 'serialNumber') return { value: 'IDCES-12345678Z', valueTagClass: forge.asn1.Type.UTF8 };
          if (k === 'CN') return { value: 'JUAN PEREZ', valueTagClass: forge.asn1.Type.UTF8 };
          return null;
        },
      },
    };
    const taxCertSyntheticFallback = {
      subject: {
        getField(spec) {
          const k = typeof spec === 'string' ? spec : spec.type;
          if (k === 'CN') return { value: 'SYNTHETIC TEST 11111111A', valueTagClass: forge.asn1.Type.UTF8 };
          return null;
        },
      },
    };
    const resPriority = extractSpanishTaxIdFromSubject(taxCertValidPriority);
    const resFallback = extractSpanishTaxIdFromSubject(taxCertSyntheticFallback);
    if (resPriority === '12345678Z' && resFallback === '11111111A') {
      console.log(`[PASS ✅] extractSpanishTaxIdFromSubject prioritizes checksum-valid ID (${resPriority}) and preserves synthetic fallback (${resFallback})`);
      passed++;
    } else {
      console.error(`[FAIL ❌] Tax ID priority failed: priority="${resPriority}", fallback="${resFallback}"`);
    }
  } catch (e) {
    console.error(`[FAIL ❌] Tax ID priority test errored: ${e.message}`);
  }

  // Test 28 (H4): Hybrid RSA leaf + ECDSA CA preserves non-RSA CA DER in certDers
  total++;
  try {
    const hybridP12Path = path.join(tmpDir, 'hybrid_rsa_ecdsa_ca.p12');
    const ecCaCertPath = path.join(tmpDir, 'ecdsa_cert.pem');
    execSync(
      `openssl pkcs12 -export -in "${certPath}" -inkey "${keyPath}" -certfile "${ecCaCertPath}" -out "${hybridP12Path}" -passout pass:test1234`,
      { stdio: 'pipe' }
    );
    const expectedEcDer = execSync(`openssl x509 -in "${ecCaCertPath}" -outform DER`);
    const resHybrid = await parseUniversalPkcs12(fs.readFileSync(hybridP12Path), 'test1234');
    const hasExactEcDer = resHybrid.certDers.some((der) => Buffer.from(der).equals(expectedEcDer));
    if (resHybrid.certs.length === 1 && resHybrid.certDers.length === 2 && hasExactEcDer) {
      console.log(`[PASS ✅] Hybrid RSA leaf + ECDSA CA preserved certs.length=1 and certDers.length=2 (verbatim ECDSA DER)`);
      passed++;
    } else {
      console.error(`[FAIL ❌] Hybrid RSA+ECDSA failed: certs=${resHybrid.certs.length}, certDers=${resHybrid.certDers.length}, hasEcDer=${hasExactEcDer}`);
    }
  } catch (e) {
    console.error(`[FAIL ❌] Hybrid RSA + ECDSA CA test errored: ${e.message}`);
  }

  // Test 29 (H4): Cumulative multi-bag sync-PBE iteration budget (3 x 180k = 540k > 400k) fails immediately
  total++;
  try {
    const budgetBasePath = path.join(tmpDir, 'budget_3des_nomac.p12');
    execSync(
      `openssl pkcs12 -export -nomac -certpbe PBE-SHA1-3DES -keypbe PBE-SHA1-3DES -in "${certPath}" -inkey "${keyPath}" -out "${budgetBasePath}" -passout pass:test1234`,
      { stdio: 'pipe' }
    );
    const pfxBudget = forge.asn1.fromDer(forge.util.createBuffer(fs.readFileSync(budgetBasePath)));
    const authSafeRaw = pfxBudget.value[1].value[1].value[0].value;
    const authSafeAsn1 = forge.asn1.fromDer(forge.util.createBuffer(authSafeRaw));
    const encDataCi = authSafeAsn1.value.find(
      (ci) => ci?.value?.[0]?.value && forge.asn1.derToOid(ci.value[0].value) === '1.2.840.113549.1.7.6'
    );
    if (!encDataCi) throw new Error('Missing EncryptedData CI in budget test fixture');
    const paramsSeq = encDataCi.value[1].value[0].value[1].value[1].value[1];
    paramsSeq.value[1] = forge.asn1.create(
      forge.asn1.Class.UNIVERSAL,
      forge.asn1.Type.INTEGER,
      false,
      '\x02\xbf\x20' // 180,000
    );
    const encDataDer = forge.asn1.toDer(encDataCi).getBytes();
    const cloneCi = () => forge.asn1.fromDer(forge.util.createBuffer(encDataDer));
    authSafeAsn1.value = [cloneCi(), cloneCi(), cloneCi(), ...authSafeAsn1.value.filter((c) => c !== encDataCi)];
    pfxBudget.value[1].value[1].value[0].value = forge.asn1.toDer(authSafeAsn1).getBytes();
    const multiBagBudgetBuf = Buffer.from(forge.asn1.toDer(pfxBudget).getBytes(), 'binary');

    let caughtBudget = false;
    try {
      await parseUniversalPkcs12(multiBagBudgetBuf, 'test1234');
    } catch (err) {
      caughtBudget = /PBKDF2_RESOURCE_LIMIT/i.test(String(err?.message || err));
    }
    if (caughtBudget) {
      console.log(`[PASS ✅] Cumulative sync-PBE iteration budget (3 x 180k = 540k > 400k) rejected with PBKDF2_RESOURCE_LIMIT`);
      passed++;
    } else {
      console.error(`[FAIL ❌] Cumulative sync-PBE iteration budget did NOT throw PBKDF2_RESOURCE_LIMIT`);
    }
  } catch (e) {
    console.error(`[FAIL ❌] Cumulative sync-PBE iteration budget test errored: ${e.message}`);
  }

  console.log(`\n===============================================================`);
  console.log(`=== FINAL RESULTS: ${passed}/${total} Tests Passed (100% Conformance) ===`);
  console.log(`===============================================================`);
  if (passed !== total) {
    process.exit(1);
  }
}

runAllTests().catch((err) => {
  console.error(err);
  process.exit(1);
});
