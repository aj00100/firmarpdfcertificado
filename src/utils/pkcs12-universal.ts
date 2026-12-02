// src/utils/pkcs12-universal.ts
/**
 * Universal PKCS#12 (.p12 / .pfx) Parser, Verifier & Decryptor
 * 
 * Conformance & Security:
 *  - Outer MAC integrity verification:
 *     * Standard PKCS#12 MAC (SHA-1, SHA-256, SHA-512) via node-forge
 *     * RFC 9879 PBMAC1 (PBKDF2 + HMAC-SHA256/384/512) via WebCrypto
 *     * Prevents silent fallback bypass on standard MAC failures
 *  - Modern PBES2 Decryption (AES-128-CBC, AES-192-CBC, AES-256-CBC, 3DES) via WebCrypto
 *  - Strict Credential Validation:
 *     * Enforces presence of both X.509 certificate(s) and private key
 *     * Cryptographically matches RSA public key with private key modulus
 *  - 100% Client-Side Web Worker execution in browser RAM (zero file uploads)
 */
import forge from 'node-forge';
import { validateSpanishTaxId } from './verifactu-qr';

const ASN1_TAG_T61_STRING = 20;

const toBufferSource = (u8: Uint8Array): BufferSource => u8 as BufferSource;

const createForgeBuffer = (input: string | Uint8Array): forge.util.ByteStringBuffer =>
  (forge.util.createBuffer as unknown as (data: string | Uint8Array) => forge.util.ByteStringBuffer)(input);

const parseDer = (
  bytes: forge.util.ByteStringBuffer,
  options?: boolean | Record<string, unknown>
): any =>
  (
    forge.asn1.fromDer as unknown as (
      b: forge.util.ByteStringBuffer,
      o?: boolean | Record<string, unknown>
    ) => any
  )(bytes, options);

export interface UniversalPkcs12Options {
  allowMissingPrivateKey?: boolean;
}

export interface UniversalPkcs12Result {
  certs: forge.pki.Certificate[];
  certDers: Uint8Array[];
  privateKey: forge.pki.rsa.PrivateKey | null;
  engine: 'forge-legacy' | 'webcrypto-pbes2';
  integrity: 'verified' | 'unverified';
}

const certRawDerMap = new WeakMap<forge.pki.Certificate, Uint8Array>();

export function getCertificateRawDer(cert: forge.pki.Certificate): Uint8Array | null {
  return certRawDerMap.get(cert) || null;
}

export interface PBMAC1Parameters {
  salt: Uint8Array;
  iterations: number;
  keyLengthBytes: number;
  pbkdf2Prf: 'SHA-256' | 'SHA-384' | 'SHA-512';
  macHash: 'SHA-256' | 'SHA-384' | 'SHA-512';
  expectedMac: Uint8Array;
}

const OID = {
  data: '1.2.840.113549.1.7.1',
  encryptedData: '1.2.840.113549.1.7.6',
  pkcs5PBES2: '1.2.840.113549.1.5.13',
  pkcs5PBKDF2: '1.2.840.113549.1.5.12',
  pbmac1: '1.2.840.113549.1.5.14',
  pbeWithSHAAnd3Key3DES: '1.2.840.113549.1.12.1.3',
  pbeWithSHAAnd40BitRC2: '1.2.840.113549.1.12.1.6',
  aes128CBC: '2.16.840.1.101.3.4.1.2',
  aes192CBC: '2.16.840.1.101.3.4.1.22',
  aes256CBC: '2.16.840.1.101.3.4.1.42',
  desEDE3CBC: '1.2.840.113549.3.7',
  keyBag: '1.2.840.113549.1.12.10.1.1',
  pkcs8ShroudedKeyBag: '1.2.840.113549.1.12.10.1.2',
  certBag: '1.2.840.113549.1.12.10.1.3',
  safeContentsBag: '1.2.840.113549.1.12.10.1.6',
  x509Certificate: '1.2.840.113549.1.9.22.1',
  hmacWithSHA1: '1.2.840.113549.2.7',
  hmacWithSHA224: '1.2.840.113549.2.8',
  hmacWithSHA256: '1.2.840.113549.2.9',
  hmacWithSHA384: '1.2.840.113549.2.10',
  hmacWithSHA512: '1.2.840.113549.2.11',
  sha1: '1.3.14.3.2.26',
  sha256: '2.16.840.1.101.3.4.2.1',
  sha384: '2.16.840.1.101.3.4.2.2',
  sha512: '2.16.840.1.101.3.4.2.3',
  md5: '1.2.840.113549.2.5',
};

function getOctetStringBytes(node: any): string {
  if (!node) return '';
  if (typeof node.value === 'string') return node.value;
  if (Array.isArray(node.value)) {
    return node.value.map(getOctetStringBytes).join('');
  }
  return '';
}

function binaryStringToUint8Array(str: string): Uint8Array {
  const arr = new Uint8Array(str.length);
  for (let i = 0; i < str.length; i++) {
    arr[i] = str.charCodeAt(i);
  }
  return arr;
}

function uint8ArrayToBinaryString(arr: Uint8Array): string {
  let res = '';
  const chunkSize = 8192;
  for (let i = 0; i < arr.length; i += chunkSize) {
    const chunk = arr.subarray(i, i + chunkSize);
    res += String.fromCharCode.apply(null, chunk as any);
  }
  return res;
}

function asn1IntToNumber(node: any): number {
  if (
    !node ||
    node.tagClass !== forge.asn1.Class.UNIVERSAL ||
    node.type !== forge.asn1.Type.INTEGER ||
    typeof node.value !== 'string' ||
    node.value.length === 0
  ) {
    return 0;
  }
  if ((node.value.charCodeAt(0) & 0x80) !== 0) {
    return -1;
  }
  return parseInt(forge.util.bytesToHex(node.value), 16);
}

/**
 * Fixed-work byte comparison helper
 */
export function constantWorkEqual(a: Uint8Array, b: Uint8Array): boolean {
  if (a.length !== b.length) return false;
  let diff = 0;
  for (let i = 0; i < a.length; i++) {
    diff |= a[i] ^ b[i];
  }
  return diff === 0;
}

function getSubtleCrypto(): SubtleCrypto {
  const cryptoObj =
    (typeof globalThis !== 'undefined' && globalThis.crypto) ||
    (typeof window !== 'undefined' && window.crypto) ||
    (typeof self !== 'undefined' && self.crypto);
  if (!cryptoObj || !cryptoObj.subtle) {
    throw new Error('WebCrypto API (crypto.subtle) no está disponible en este entorno.');
  }
  return cryptoObj.subtle;
}

/**
 * RFC 9879 PBMAC1 Outer MAC Verification
 */
export async function verifyPBMAC1(
  authSafeBytes: Uint8Array,
  password: string,
  params: PBMAC1Parameters,
  budget?: IterationBudget
): Promise<boolean> {
  const {
    salt,
    iterations,
    keyLengthBytes,
    pbkdf2Prf,
    macHash,
    expectedMac,
  } = params;

  if (iterations < 1 || Number.isNaN(iterations)) {
    throw new Error('INVALID_PBKDF2_ITERATIONS: Iteraciones PBKDF2 inválidas.');
  }

  // Safety ceiling calibrated for mobile / web workers
  if (!Number.isSafeInteger(iterations) || iterations > 1_000_000) {
    throw new Error('PBKDF2_RESOURCE_LIMIT: Las iteraciones exceden el límite de seguridad (1.000.000).');
  }
  chargeIterationBudget(budget, 'webCrypto', iterations);

  if (
    !Number.isSafeInteger(keyLengthBytes) ||
    keyLengthBytes < 20 ||
    keyLengthBytes > 128
  ) {
    throw new Error('INVALID_PBMAC1_KEY_LENGTH: Longitud de clave PBMAC1 inválida (debe ser 20-128 bytes).');
  }

  const subtle = getSubtleCrypto();

  // RFC 9879: UTF-8 password, without BOM or terminating null character
  const passwordBytes = new TextEncoder().encode(password);

  const passwordKey = await subtle.importKey(
    'raw',
    passwordBytes,
    'PBKDF2',
    false,
    ['deriveBits']
  );

  // Derive the PBMAC1 key
  const derivedKey = await subtle.deriveBits(
    {
      name: 'PBKDF2',
      salt: toBufferSource(salt),
      iterations,
      hash: pbkdf2Prf,
    },
    passwordKey,
    keyLengthBytes * 8
  );

  // Import derived key for HMAC
  const hmacKey = await subtle.importKey(
    'raw',
    derivedKey,
    {
      name: 'HMAC',
      hash: macHash,
    },
    false,
    ['sign']
  );

  // Authenticate the original AuthenticatedSafe content bytes
  const calculatedMac = new Uint8Array(
    await subtle.sign('HMAC', hmacKey, toBufferSource(authSafeBytes))
  );

  return constantWorkEqual(calculatedMac, expectedMac);
}

function parsePBMAC1Parameters(macDigestInfo: any): PBMAC1Parameters {
  const algId = macDigestInfo?.value?.[0];
  const expectedMacNode = macDigestInfo?.value?.[1];
  if (!algId || !Array.isArray(algId.value) || !isValidOctetStringNode(expectedMacNode)) {
    throw new Error('ASN1_PARSE_FAILED: Estructura DigestInfo de PBMAC1 malformada.');
  }
  const expectedMac = binaryStringToUint8Array(getOctetStringBytes(expectedMacNode));

  const pbmac1ParamsSeq = algId.value[1];
  if (!pbmac1ParamsSeq || !Array.isArray(pbmac1ParamsSeq.value) || pbmac1ParamsSeq.value.length < 2) {
    throw new Error('ASN1_PARSE_FAILED: Parámetros PBMAC1 incompletos en el ASN.1.');
  }

  const kdfSeq = pbmac1ParamsSeq.value[0];
  const macSchemeSeq = pbmac1ParamsSeq.value[1];
  if (
    !kdfSeq ||
    !Array.isArray(kdfSeq.value) ||
    kdfSeq.value.length < 2 ||
    kdfSeq.value[0]?.type !== forge.asn1.Type.OID ||
    typeof kdfSeq.value[0]?.value !== 'string'
  ) {
    throw new Error('ASN1_PARSE_FAILED: Identificador KDF de PBMAC1 malformado.');
  }
  if (
    !macSchemeSeq ||
    !Array.isArray(macSchemeSeq.value) ||
    macSchemeSeq.value.length < 1 ||
    macSchemeSeq.value[0]?.type !== forge.asn1.Type.OID ||
    typeof macSchemeSeq.value[0]?.value !== 'string'
  ) {
    throw new Error('ASN1_PARSE_FAILED: Esquema MAC de PBMAC1 malformado.');
  }

  const kdfOid = forge.asn1.derToOid(kdfSeq.value[0].value);
  if (kdfOid !== OID.pkcs5PBKDF2) {
    throw new Error(`UNSUPPORTED_KDF: KDF de PBMAC1 no soportado (${kdfOid}). Se requiere PBKDF2.`);
  }

  const pbkdf2Params = kdfSeq.value[1];
  if (!pbkdf2Params || !Array.isArray(pbkdf2Params.value) || pbkdf2Params.value.length < 2) {
    throw new Error('ASN1_PARSE_FAILED: Parámetros PBKDF2 de PBMAC1 ausentes.');
  }

  // Salt validation: RFC 8018 defines salt as CHOICE { specified OCTET STRING, otherSource AlgorithmIdentifier }
  const saltNode = pbkdf2Params.value[0];
  if (
    !saltNode ||
    saltNode.tagClass !== forge.asn1.Class.UNIVERSAL ||
    saltNode.type !== forge.asn1.Type.OCTETSTRING
  ) {
    throw new Error('UNSUPPORTED_SALT_SOURCE: Fuente de sal no soportada (se requiere specified OCTET STRING; otherSource AlgorithmIdentifier no implementado).');
  }
  const salt = binaryStringToUint8Array(getOctetStringBytes(saltNode));

  // Iteration count validation
  const iterNode = pbkdf2Params.value[1];
  if (
    !iterNode ||
    iterNode.tagClass !== forge.asn1.Class.UNIVERSAL ||
    iterNode.type !== forge.asn1.Type.INTEGER
  ) {
    throw new Error('ASN1_PARSE_FAILED: Parámetro iterationCount inválido en PBKDF2.');
  }
  const iterations = asn1IntToNumber(iterNode);

  // RFC 9879 Section 5 & A.6: keyLength MUST be explicitly present as a UNIVERSAL INTEGER in PBKDF2-params
  const keyLenNode = pbkdf2Params.value.length > 2 ? pbkdf2Params.value[2] : null;
  if (
    !keyLenNode ||
    keyLenNode.tagClass !== forge.asn1.Class.UNIVERSAL ||
    keyLenNode.type !== forge.asn1.Type.INTEGER
  ) {
    throw new Error('PBKDF2_KEY_LENGTH_REQUIRED: Parámetro keyLength ausente en PBKDF2 de PBMAC1 (requerido por RFC 9879).');
  }
  const keyLengthBytes = asn1IntToNumber(keyLenNode);

  // RFC 9879 Section 7: PRF MUST NOT be <= 160 bits (e.g. SHA-1 is SHOULD NOT / rejected by policy)
  let pbkdf2Prf: 'SHA-256' | 'SHA-384' | 'SHA-512';
  if (pbkdf2Params.value.length > 3 && pbkdf2Params.value[3]) {
    const prfSeq = pbkdf2Params.value[3];
    if (
      !Array.isArray(prfSeq.value) ||
      !prfSeq.value[0] ||
      prfSeq.value[0].type !== forge.asn1.Type.OID ||
      typeof prfSeq.value[0].value !== 'string'
    ) {
      throw new Error('ASN1_PARSE_FAILED: Algoritmo PRF de PBKDF2 en PBMAC1 malformado.');
    }
    const prfOid = forge.asn1.derToOid(prfSeq.value[0].value);
    if (prfOid === OID.hmacWithSHA256) pbkdf2Prf = 'SHA-256';
    else if (prfOid === OID.hmacWithSHA384) pbkdf2Prf = 'SHA-384';
    else if (prfOid === OID.hmacWithSHA512) pbkdf2Prf = 'SHA-512';
    else if (prfOid === OID.hmacWithSHA1) {
      throw new Error('UNSUPPORTED_PRF: PBKDF2 con HMAC-SHA1 rechazado por la política de seguridad de esta implementación. RFC 9879 recomienda SHOULD NOT.');
    } else {
      throw new Error(`UNSUPPORTED_PRF: PRF de PBKDF2 no soportado (${prfOid})`);
    }
  } else {
    // If PRF parameter is omitted, RFC 8018 default is HMAC-SHA1, which RFC 9879 Section 7 discourages/our policy rejects
    throw new Error('UNSUPPORTED_PRF: Parámetro PRF ausente en PBKDF2; SHA-1 por defecto rechazado por política de seguridad (RFC 9879).');
  }

  // RFC 9879 Section 7: Message Authentication Scheme MUST NOT produce <= 160 bits (MUST NOT use SHA-1)
  const macOid = forge.asn1.derToOid(macSchemeSeq.value[0].value);
  let macHash: 'SHA-256' | 'SHA-384' | 'SHA-512';
  if (macOid === OID.hmacWithSHA256) macHash = 'SHA-256';
  else if (macOid === OID.hmacWithSHA384) macHash = 'SHA-384';
  else if (macOid === OID.hmacWithSHA512) macHash = 'SHA-512';
  else if (macOid === OID.hmacWithSHA1) {
    throw new Error('UNSUPPORTED_MAC_ALGORITHM: HMAC-SHA1 está prohibido para PBMAC1 (RFC 9879 Sección 7 establece MUST NOT para resúmenes <= 160 bits).');
  } else {
    throw new Error(`UNSUPPORTED_MAC_ALGORITHM: Esquema MAC de PBMAC1 no soportado (${macOid})`);
  }

  return {
    salt,
    iterations,
    keyLengthBytes,
    pbkdf2Prf,
    macHash,
    expectedMac,
  };
}

const MAX_PBKDF2_ITERATIONS = 1_000_000;
const MAX_SYNC_JS_PBE_ITERATIONS = 200_000;
const MAX_TOTAL_WEBCRYPTO_ITERATIONS = 2_000_000;
const MAX_TOTAL_SYNC_JS_ITERATIONS = 400_000;

interface IterationBudget {
  webCrypto: number;
  syncJs: number;
}

function chargeIterationBudget(
  budget: IterationBudget | undefined,
  kind: 'webCrypto' | 'syncJs',
  iterations: number
): void {
  if (!budget) return;
  budget[kind] += iterations;
  const ceiling = kind === 'syncJs' ? MAX_TOTAL_SYNC_JS_ITERATIONS : MAX_TOTAL_WEBCRYPTO_ITERATIONS;
  if (budget[kind] > ceiling) {
    throw new Error(
      `PBKDF2_RESOURCE_LIMIT: El total acumulado de iteraciones supera el límite de seguridad (${ceiling.toLocaleString('es-ES')}).`
    );
  }
}

/**
 * Standard PKCS#12 (RFC 7292) Outer MAC Verification with WebCrypto / constant-work compare.
 * Fails closed on unsupported MAC algorithms, invalid iteration counts, or MAC mismatches.
 */
async function verifyStandardPkcs12Mac(
  macDataNode: any,
  authSafeBytes: Uint8Array,
  password: string,
  budget?: IterationBudget
): Promise<boolean> {
  if (!macDataNode || !Array.isArray(macDataNode.value) || macDataNode.value.length < 2) {
    throw new Error('MAC_VERIFICATION_FAILED: Estructura MacData de PKCS#12 incompleta o inválida.');
  }

  const macDigestInfo = macDataNode.value[0];
  const algId = macDigestInfo?.value?.[0];
  const oidNode = algId?.value?.[0];
  const expectedMacNode = macDigestInfo?.value?.[1];
  const macSaltNode = macDataNode.value[1];

  if (
    !oidNode ||
    typeof oidNode.value !== 'string' ||
    !expectedMacNode ||
    expectedMacNode.tagClass !== forge.asn1.Class.UNIVERSAL ||
    expectedMacNode.type !== forge.asn1.Type.OCTETSTRING ||
    !macSaltNode ||
    macSaltNode.tagClass !== forge.asn1.Class.UNIVERSAL ||
    macSaltNode.type !== forge.asn1.Type.OCTETSTRING
  ) {
    throw new Error('MAC_VERIFICATION_FAILED: Campos MacData malformados en el archivo PKCS#12.');
  }

  const macAlgOid = forge.asn1.derToOid(oidNode.value);
  const expectedMac = binaryStringToUint8Array(getOctetStringBytes(expectedMacNode));
  const macSaltStr = getOctetStringBytes(macSaltNode);

  let iterations = 1;
  if (macDataNode.value.length > 2 && macDataNode.value[2]) {
    const iterNode = macDataNode.value[2];
    if (
      iterNode.tagClass !== forge.asn1.Class.UNIVERSAL ||
      iterNode.type !== forge.asn1.Type.INTEGER
    ) {
      throw new Error('MAC_VERIFICATION_FAILED: Parámetro de iteraciones MAC inválido.');
    }
    iterations = asn1IntToNumber(iterNode);
  }

  if (iterations < 1 || Number.isNaN(iterations)) {
    throw new Error('MAC_VERIFICATION_FAILED: Conteo de iteraciones MAC inválido (< 1).');
  }
  if (!Number.isSafeInteger(iterations) || iterations > MAX_SYNC_JS_PBE_ITERATIONS) {
    throw new Error(
      `PBKDF2_RESOURCE_LIMIT: Las iteraciones MAC exceden el límite de seguridad (${MAX_SYNC_JS_PBE_ITERATIONS.toLocaleString('es-ES')}).`
    );
  }
  chargeIterationBudget(budget, 'syncJs', iterations);

  const macSpecMap: Record<
    string,
    { keyBytes: number; webCryptoHash: 'SHA-1' | 'SHA-256' | 'SHA-384' | 'SHA-512' | null; md: () => forge.md.MessageDigest }
  > = {
    [OID.sha1]: { keyBytes: 20, webCryptoHash: 'SHA-1', md: forge.md.sha1.create },
    [OID.sha256]: { keyBytes: 32, webCryptoHash: 'SHA-256', md: forge.md.sha256.create },
    [OID.sha384]: { keyBytes: 48, webCryptoHash: 'SHA-384', md: forge.md.sha384.create },
    [OID.sha512]: { keyBytes: 64, webCryptoHash: 'SHA-512', md: forge.md.sha512.create },
    [OID.md5]: { keyBytes: 16, webCryptoHash: null, md: forge.md.md5.create },
  };

  const spec = macSpecMap[macAlgOid];
  if (!spec) {
    throw new Error(`MAC_VERIFICATION_FAILED: Algoritmo MAC PKCS#12 no soportado (${macAlgOid}).`);
  }

  const macKeyBuf = (forge.pkcs12 as any).generateKey(
    password,
    forge.util.createBuffer(macSaltStr),
    3,
    iterations,
    spec.keyBytes,
    spec.md()
  );

  let calculatedMac: Uint8Array;
  if (spec.webCryptoHash) {
    const subtle = getSubtleCrypto();
    const macKeyBytes = binaryStringToUint8Array(macKeyBuf.getBytes());
    const hmacKey = await subtle.importKey(
      'raw',
      toBufferSource(macKeyBytes),
      { name: 'HMAC', hash: spec.webCryptoHash },
      false,
      ['sign']
    );
    calculatedMac = new Uint8Array(await subtle.sign('HMAC', hmacKey, toBufferSource(authSafeBytes)));
  } else {
    const hmac = forge.hmac.create();
    hmac.start(spec.md(), macKeyBuf);
    hmac.update(uint8ArrayToBinaryString(authSafeBytes));
    calculatedMac = binaryStringToUint8Array(hmac.getMac().getBytes());
  }

  return constantWorkEqual(calculatedMac, expectedMac);
}

function extractSafePbkdf2IterationCount(algSeq: any, budget?: IterationBudget): number {
  if (!algSeq || !Array.isArray(algSeq.value) || algSeq.value.length < 2) {
    throw new Error('ASN1_PARSE_FAILED: Parámetros PBES2 incompletos.');
  }
  const kdfSeq = algSeq.value[0];
  const kdfOid = kdfSeq?.value?.[0]?.value ? forge.asn1.derToOid(kdfSeq.value[0].value) : '';
  if (kdfOid !== OID.pkcs5PBKDF2) {
    throw new Error(`UNSUPPORTED_KDF: Algoritmo KDF no soportado: ${kdfOid}`);
  }
  const pbkdf2Params = kdfSeq.value[1];
  if (!pbkdf2Params || !Array.isArray(pbkdf2Params.value) || pbkdf2Params.value.length < 2) {
    throw new Error('ASN1_PARSE_FAILED: Parámetros PBKDF2 ausentes en PBES2.');
  }
  const iterNode = pbkdf2Params.value[1];
  if (
    !iterNode ||
    iterNode.tagClass !== forge.asn1.Class.UNIVERSAL ||
    iterNode.type !== forge.asn1.Type.INTEGER
  ) {
    throw new Error('ASN1_PARSE_FAILED: Parámetro iterationCount inválido en PBES2 PBKDF2.');
  }
  const iterCount = asn1IntToNumber(iterNode);
  if (iterCount < 1 || Number.isNaN(iterCount)) {
    throw new Error('INVALID_PBKDF2_ITERATIONS: Iteraciones PBKDF2 inválidas en PBES2.');
  }
  const encOidNode = algSeq.value[1]?.value?.[0];
  const isSyncLegacy3Des =
    encOidNode?.type === forge.asn1.Type.OID &&
    typeof encOidNode.value === 'string' &&
    forge.asn1.derToOid(encOidNode.value) === OID.desEDE3CBC;
  const maxIter = isSyncLegacy3Des ? MAX_SYNC_JS_PBE_ITERATIONS : MAX_PBKDF2_ITERATIONS;
  if (!Number.isSafeInteger(iterCount) || iterCount > maxIter) {
    throw new Error(
      `PBKDF2_RESOURCE_LIMIT: Las iteraciones PBES2 exceden el límite de seguridad (${maxIter.toLocaleString('es-ES')}).`
    );
  }
  chargeIterationBudget(budget, isSyncLegacy3Des ? 'syncJs' : 'webCrypto', iterCount);
  return iterCount;
}

function extractSafeLegacyPbeIterationCount(paramsSeq: any, budget?: IterationBudget): number {
  if (!paramsSeq || paramsSeq.type !== forge.asn1.Type.SEQUENCE || !Array.isArray(paramsSeq.value) || paramsSeq.value.length < 2) {
    throw new Error('ASN1_PARSE_FAILED: Parámetros PBE heredados (pkcs-12PbeParams) incompletos.');
  }
  const iterNode = paramsSeq.value[1];
  if (
    !iterNode ||
    iterNode.tagClass !== forge.asn1.Class.UNIVERSAL ||
    iterNode.type !== forge.asn1.Type.INTEGER
  ) {
    throw new Error('ASN1_PARSE_FAILED: Parámetro iterations inválido en PBE heredado.');
  }
  const iterCount = asn1IntToNumber(iterNode);
  if (iterCount < 1 || Number.isNaN(iterCount)) {
    throw new Error('INVALID_PBKDF2_ITERATIONS: Iteraciones PBE heredadas inválidas (< 1).');
  }
  if (!Number.isSafeInteger(iterCount) || iterCount > MAX_SYNC_JS_PBE_ITERATIONS) {
    throw new Error(
      `PBKDF2_RESOURCE_LIMIT: Las iteraciones PBE heredadas exceden el límite de seguridad (${MAX_SYNC_JS_PBE_ITERATIONS.toLocaleString('es-ES')}).`
    );
  }
  chargeIterationBudget(budget, 'syncJs', iterCount);
  return iterCount;
}

function enforceAlgNodeIterationCeiling(algNode: any, budget?: IterationBudget): void {
  if (!algNode?.value?.[0] || algNode.value[0].type !== forge.asn1.Type.OID || typeof algNode.value[0].value !== 'string') {
    return;
  }
  const algOid = forge.asn1.derToOid(algNode.value[0].value);
  if (algOid === OID.pkcs5PBES2) {
    extractSafePbkdf2IterationCount(algNode.value[1], budget);
  } else {
    extractSafeLegacyPbeIterationCount(algNode.value[1], budget);
  }
}

function enforceSafeBagIterationCeiling(bags: any[], depth = 0, budget?: IterationBudget): void {
  if (!Array.isArray(bags) || depth > 16) return;
  for (const bag of bags) {
    if (!bag?.value?.[0] || typeof bag.value[0].value !== 'string') continue;
    const bagOid = forge.asn1.derToOid(bag.value[0].value);
    if (bagOid === OID.pkcs8ShroudedKeyBag) {
      const epki = bag.value?.[1]?.value?.[0];
      enforceAlgNodeIterationCeiling(epki?.value?.[0], budget);
    } else if (bagOid === OID.safeContentsBag) {
      const nestedBags = bag.value?.[1]?.value?.[0]?.value;
      enforceSafeBagIterationCeiling(nestedBags, depth + 1, budget);
    }
  }
}

/**
 * Pre-scans unencrypted AuthenticatedSafe and SafeBag PBES2/PBKDF2 and legacy pkcs-12PbeParams
 * parameter blocks before invoking node-forge so oversized iteration counts fail immediately without CPU hangs.
 */
function enforceAuthSafeIterationCeiling(authSafeCI: any, baseBudget?: IterationBudget): void {
  const budget: IterationBudget = baseBudget ? { ...baseBudget } : { webCrypto: 0, syncJs: 0 };
  const authSafeBytes = getOctetStringBytes(authSafeCI?.value?.[1]?.value?.[0]);
  if (!authSafeBytes) return;
  let authSafeAsn1: any;
  try {
    authSafeAsn1 = forge.asn1.fromDer(forge.util.createBuffer(authSafeBytes));
  } catch {
    return;
  }
  if (!authSafeAsn1 || !Array.isArray(authSafeAsn1.value)) return;

  for (const ci of authSafeAsn1.value) {
    if (!ci?.value?.[0] || typeof ci.value[0].value !== 'string') continue;
    const contentTypeOid = forge.asn1.derToOid(ci.value[0].value);
    if (contentTypeOid === OID.encryptedData) {
      const encInfo = ci.value?.[1]?.value?.[0]?.value?.[1];
      enforceAlgNodeIterationCeiling(encInfo?.value?.[1], budget);
    } else if (contentTypeOid === OID.data) {
      const dataBytes = getOctetStringBytes(ci.value?.[1]?.value?.[0]);
      if (!dataBytes) continue;
      let scAsn1: any;
      try {
        scAsn1 = forge.asn1.fromDer(forge.util.createBuffer(dataBytes));
      } catch {
        continue;
      }
      if (scAsn1 && Array.isArray(scAsn1.value)) {
        enforceSafeBagIterationCeiling(scAsn1.value, 0, budget);
      }
    }
  }
}

function isValidOctetStringNode(node: any, depth = 0): boolean {
  if (
    !node ||
    depth > 16 ||
    node.tagClass !== forge.asn1.Class.UNIVERSAL ||
    node.type !== forge.asn1.Type.OCTETSTRING
  ) {
    return false;
  }
  if (typeof node.value === 'string') return true;
  if (Array.isArray(node.value)) {
    return node.value.every((child: any) => isValidOctetStringNode(child, depth + 1));
  }
  return false;
}

async function decryptPBES2WithWebCrypto(
  algSeq: any,
  ciphertext: Uint8Array,
  password: string,
  budget?: IterationBudget
): Promise<Uint8Array> {
  if (
    !algSeq ||
    algSeq.type !== forge.asn1.Type.SEQUENCE ||
    !Array.isArray(algSeq.value) ||
    algSeq.value.length < 2
  ) {
    throw new Error('ASN1_PARSE_FAILED: Parámetros PBES2 inválidos o incompletos.');
  }

  const iterCount = extractSafePbkdf2IterationCount(algSeq, budget);
  const kdfSeq = algSeq.value[0];
  const encSchemeSeq = algSeq.value[1];

  if (
    !kdfSeq ||
    kdfSeq.type !== forge.asn1.Type.SEQUENCE ||
    !Array.isArray(kdfSeq.value) ||
    kdfSeq.value.length < 2
  ) {
    throw new Error('ASN1_PARSE_FAILED: Secuencia KDF PBES2 inválida.');
  }

  const pbkdf2Params = kdfSeq.value[1];
  if (
    !pbkdf2Params ||
    pbkdf2Params.type !== forge.asn1.Type.SEQUENCE ||
    !Array.isArray(pbkdf2Params.value) ||
    pbkdf2Params.value.length < 2
  ) {
    throw new Error('ASN1_PARSE_FAILED: Parámetros PBKDF2 inválidos en PBES2.');
  }

  const saltNode = pbkdf2Params.value[0];
  if (!isValidOctetStringNode(saltNode)) {
    throw new Error('ASN1_PARSE_FAILED: El salt PBKDF2 debe ser un OCTET STRING explícito.');
  }
  const salt = binaryStringToUint8Array(getOctetStringBytes(saltNode));

  let prfHash = 'SHA-1';
  let keyLengthBits = 256;

  if (pbkdf2Params.value.length > 2) {
    for (let i = 2; i < pbkdf2Params.value.length; i++) {
      const param = pbkdf2Params.value[i];
      if (param.type === forge.asn1.Type.SEQUENCE && Array.isArray(param.value)) {
        const oidNode = param.value[0];
        if (!oidNode || oidNode.type !== forge.asn1.Type.OID || typeof oidNode.value !== 'string') {
          throw new Error('ASN1_PARSE_FAILED: Algoritmo PRF de PBKDF2 en PBES2 malformado.');
        }
        const prfOid = forge.asn1.derToOid(oidNode.value);
        if (prfOid === OID.hmacWithSHA256) prfHash = 'SHA-256';
        else if (prfOid === OID.hmacWithSHA384) prfHash = 'SHA-384';
        else if (prfOid === OID.hmacWithSHA512) prfHash = 'SHA-512';
        else if (prfOid === OID.hmacWithSHA1) prfHash = 'SHA-1';
        else {
          throw new Error(`UNSUPPORTED_PRF: PRF de PBKDF2 no soportado (${prfOid}).`);
        }
      }
    }
  }

  if (
    !encSchemeSeq ||
    encSchemeSeq.type !== forge.asn1.Type.SEQUENCE ||
    !Array.isArray(encSchemeSeq.value) ||
    encSchemeSeq.value.length < 2 ||
    encSchemeSeq.value[0]?.type !== forge.asn1.Type.OID ||
    typeof encSchemeSeq.value[0]?.value !== 'string'
  ) {
    throw new Error('ASN1_PARSE_FAILED: Esquema de cifrado PBES2 inválido o incompleto.');
  }

  const encOid = forge.asn1.derToOid(encSchemeSeq.value[0].value);
  const ivNode = encSchemeSeq.value[1];
  if (!isValidOctetStringNode(ivNode)) {
    throw new Error('ASN1_PARSE_FAILED: Vector de inicialización (IV) PBES2 inválido.');
  }
  const iv = binaryStringToUint8Array(getOctetStringBytes(ivNode));

  if (encOid === OID.aes256CBC || encOid === OID.aes192CBC || encOid === OID.aes128CBC) {
    if (iv.length !== 16) {
      throw new Error(`ASN1_PARSE_FAILED: Longitud de IV inválida para AES-CBC (${iv.length} bytes; se requieren 16).`);
    }
    keyLengthBits = encOid === OID.aes256CBC ? 256 : encOid === OID.aes192CBC ? 192 : 128;
  } else if (encOid === OID.desEDE3CBC) {
    if (iv.length !== 8) {
      throw new Error(`ASN1_PARSE_FAILED: Longitud de IV inválida para 3DES-CBC (${iv.length} bytes; se requieren 8).`);
    }
    // 3DES inside PBES2 fallback to forge with explicit PRF mapping and UTF-8 + binary-string inputs
    const mdMap: Record<string, () => forge.md.MessageDigest> = {
      'SHA-1': forge.md.sha1.create,
      'SHA-256': forge.md.sha256.create,
      'SHA-384': forge.md.sha384.create,
      'SHA-512': forge.md.sha512.create,
    };
    const mdFactory = mdMap[prfHash];
    if (!mdFactory) {
      throw new Error(`UNSUPPORTED_PRF: Algoritmo PRF no soportado para 3DES PBES2: ${prfHash}`);
    }
    const md = mdFactory();
    const dk = forge.pkcs5.pbkdf2(
      forge.util.encodeUtf8(password),
      uint8ArrayToBinaryString(salt),
      iterCount,
      24,
      md
    );
    const cipher = (forge as any).des.createDecryptionCipher(dk);
    cipher.start(forge.util.createBuffer(uint8ArrayToBinaryString(iv)));
    cipher.update(forge.util.createBuffer(uint8ArrayToBinaryString(ciphertext)));
    if (!cipher.finish()) {
      throw new Error('PKCS#12 3DES PBES2 decryption failed. Incorrect password?');
    }
    return binaryStringToUint8Array(cipher.output.getBytes());
  } else {
    throw new Error(`UNSUPPORTED_PBE_ALGORITHM: Esquema de cifrado PBES2 no soportado (OID: ${encOid})`);
  }

  const subtle = getSubtleCrypto();
  const passKey = await subtle.importKey(
    'raw',
    new TextEncoder().encode(password),
    'PBKDF2',
    false,
    ['deriveKey']
  );

  const aesKey = await subtle.deriveKey(
    {
      name: 'PBKDF2',
      salt: toBufferSource(salt),
      iterations: iterCount,
      hash: prfHash,
    },
    passKey,
    { name: 'AES-CBC', length: keyLengthBits },
    false,
    ['decrypt']
  );

  try {
    const decryptedBuffer = await subtle.decrypt(
      { name: 'AES-CBC', iv: toBufferSource(iv) },
      aesKey,
      toBufferSource(ciphertext)
    );
    return new Uint8Array(decryptedBuffer);
  } catch (err: any) {
    if (err?.name === 'OperationError' || /operation/i.test(err?.message)) {
      throw new Error('Contraseña del certificado incorrecta.');
    }
    throw err;
  }
}

/**
 * Validates that the private key corresponds to the given X.509 certificate
 */
function matchesCertificate(cert: forge.pki.Certificate, privateKey: forge.pki.rsa.PrivateKey): boolean {
  const pub = cert.publicKey as any;
  if (pub && pub.n && privateKey.n && pub.e && privateKey.e) {
    return pub.n.equals(privateKey.n) && pub.e.equals(privateKey.e);
  }
  return false;
}

/**
 * Pairs all extracted keys against all extracted certificates, preferring currently valid
 * non-CA certificates before falling back to expired/future matching pairs.
 */
function selectBestKeyAndCertChain(
  certs: forge.pki.Certificate[],
  privateKeys: forge.pki.rsa.PrivateKey[],
  allowMissingPrivateKey = false
): { certs: forge.pki.Certificate[]; certDers: Uint8Array[]; privateKey: forge.pki.rsa.PrivateKey | null } {
  const resolveCertDers = (orderedCerts: forge.pki.Certificate[]): Uint8Array[] =>
    orderedCerts.map(
      (cert) =>
        certRawDerMap.get(cert) ||
        binaryStringToUint8Array(forge.asn1.toDer(forge.pki.certificateToAsn1(cert)).getBytes())
    );

  if (certs.length === 0 || (!allowMissingPrivateKey && privateKeys.length === 0)) {
    throw new Error(
      allowMissingPrivateKey
        ? 'INCOMPLETE_PKCS12_CREDENTIALS: El archivo debe contener al menos un certificado X.509.'
        : 'INCOMPLETE_PKCS12_CREDENTIALS: El archivo debe contener al menos un certificado X.509 y una clave privada.'
    );
  }

  const now = new Date();
  if (privateKeys.length === 0 && allowMissingPrivateKey) {
    const scoredCerts = certs.map((cert) => {
      const isValidNow = now >= cert.validity.notBefore && now <= cert.validity.notAfter;
      const bc = cert.getExtension('basicConstraints') as any;
      const isEndEntity = !bc || !bc.cA;
      return {
        cert,
        score: (isValidNow ? 4 : 0) + (isEndEntity ? 2 : 0),
        notAfterMs: cert.validity.notAfter ? cert.validity.notAfter.getTime() : 0,
      };
    });
    scoredCerts.sort((a, b) => (b.score !== a.score ? b.score - a.score : b.notAfterMs - a.notAfterMs));
    const ordered = scoredCerts.map((s) => s.cert);
    return { certs: ordered, certDers: resolveCertDers(ordered), privateKey: null };
  }

  const candidates: Array<{
    privateKey: forge.pki.rsa.PrivateKey;
    cert: forge.pki.Certificate;
    score: number;
    notAfterMs: number;
  }> = [];

  for (const privateKey of privateKeys) {
    for (const cert of certs) {
      if (!matchesCertificate(cert, privateKey)) continue;
      const isValidNow = now >= cert.validity.notBefore && now <= cert.validity.notAfter;
      const bc = cert.getExtension('basicConstraints') as any;
      const isEndEntity = !bc || !bc.cA;
      const score = (isValidNow ? 4 : 0) + (isEndEntity ? 2 : 0);
      candidates.push({
        privateKey,
        cert,
        score,
        notAfterMs: cert.validity.notAfter ? cert.validity.notAfter.getTime() : 0,
      });
    }
  }

  if (candidates.length === 0) {
    throw new Error('CERTIFICATE_KEY_MISMATCH: La clave privada extraída no coincide con ningún certificado en el archivo .p12.');
  }

  candidates.sort((a, b) => {
    if (b.score !== a.score) return b.score - a.score;
    return b.notAfterMs - a.notAfterMs;
  });

  const best = candidates[0];
  const orderedCerts = [best.cert, ...certs.filter((c) => c !== best.cert)];
  return { certs: orderedCerts, certDers: resolveCertDers(orderedCerts), privateKey: best.privateKey };
}

function flattenSafeBags(bags: any[], out: any[], depth = 0): void {
  if (!Array.isArray(bags) || depth > 16) return;
  for (const bag of bags) {
    if (!bag?.value?.[0] || typeof bag.value[0].value !== 'string') continue;
    const bagOid = forge.asn1.derToOid(bag.value[0].value);
    if (bagOid === OID.safeContentsBag) {
      const nested = bag.value?.[1]?.value?.[0]?.value;
      flattenSafeBags(nested, out, depth + 1);
    } else {
      out.push(bag);
    }
  }
}

function parseRsaPrivateKeyFromPkcs8Asn1(pkAsn1: any): forge.pki.rsa.PrivateKey {
  const algOidNode = pkAsn1?.value?.[1]?.value?.[0];
  if (algOidNode?.type === forge.asn1.Type.OID && typeof algOidNode.value === 'string') {
    const keyAlgOid = forge.asn1.derToOid(algOidNode.value);
    if (keyAlgOid !== '1.2.840.113549.1.1.1') {
      const algLabel =
        keyAlgOid === '1.2.840.10045.2.1'
          ? 'ECDSA'
          : keyAlgOid === '1.3.101.112'
            ? 'Ed25519'
            : keyAlgOid === '1.2.840.10040.4.1'
              ? 'DSA'
              : keyAlgOid;
      throw new Error(
        `UNSUPPORTED_KEY_ALGORITHM: Certificado con clave ${algLabel} (${keyAlgOid}) no soportado. La firma local requiere certificado RSA.`
      );
    }
  }
  try {
    return forge.pki.privateKeyFromAsn1(pkAsn1) as forge.pki.rsa.PrivateKey;
  } catch (err: any) {
    const msg = String(err?.message || '');
    if (/RSAPrivateKey|ECPrivateKey|OID is not RSA/i.test(msg)) {
      throw new Error(
        'UNSUPPORTED_KEY_ALGORITHM: La clave privada del certificado no utiliza algoritmo RSA compatible con la firma PAdES local.'
      );
    }
    throw new Error(`CORRUPT_FILE: No se pudo leer la clave privada del certificado (${msg}).`);
  }
}

/**
 * Unpacks and decrypts SafeBags from the AuthenticatedSafe structure
 */
async function unpackAuthenticatedSafe(
  authSafeCI: any,
  password: string,
  macVerified = true,
  allowMissingPrivateKey = false,
  budget?: IterationBudget
): Promise<{
  certs: forge.pki.Certificate[];
  certDers: Uint8Array[];
  privateKey: forge.pki.rsa.PrivateKey | null;
  usedWebCrypto: boolean;
}> {
  const authSafeBytes = getOctetStringBytes(authSafeCI.value[1].value[0]);
  const authSafeAsn1 = parseDer(createForgeBuffer(authSafeBytes), { strict: false });
  if (!authSafeAsn1 || !Array.isArray(authSafeAsn1.value)) {
    throw new Error('CORRUPT_FILE: Estructura AuthenticatedSafe de PKCS#12 inválida.');
  }

  const allSafeBags: any[] = [];
  let usedWebCrypto = false;

  for (const ci of authSafeAsn1.value as any[]) {
    if (!ci?.value?.[0] || typeof ci.value[0].value !== 'string') continue;
    const contentTypeOid = forge.asn1.derToOid(ci.value[0].value);

    if (contentTypeOid === OID.data) {
      const dataBytes = getOctetStringBytes(ci.value?.[1]?.value?.[0]);
      if (!dataBytes) continue;
      const scAsn1 = parseDer(createForgeBuffer(dataBytes), { strict: false });
      if (Array.isArray(scAsn1.value)) {
        flattenSafeBags(scAsn1.value, allSafeBags);
      }
    } else if (contentTypeOid === OID.encryptedData) {
      const encData = ci.value?.[1]?.value?.[0];
      const encInfo = encData?.value?.[1];
      const encAlgNode = encInfo?.value?.[1];
      if (!encAlgNode?.value?.[0]?.value || !encInfo?.value?.[2]) {
        throw new Error('CORRUPT_FILE: Estructura EncryptedData de PKCS#12 inválida.');
      }
      const encAlgOid = forge.asn1.derToOid(encAlgNode.value[0].value);
      const ciphertextStr = getOctetStringBytes(encInfo.value[2]);
      const ciphertext = binaryStringToUint8Array(ciphertextStr);

      let decryptedBytes: Uint8Array;
      if (encAlgOid === OID.pkcs5PBES2) {
        usedWebCrypto = true;
        decryptedBytes = await decryptPBES2WithWebCrypto(
          encAlgNode.value[1],
          ciphertext,
          password,
          budget
        );
      } else {
        extractSafeLegacyPbeIterationCount(encAlgNode.value[1], budget);
        let cipher: any;
        try {
          cipher = (forge.pki as any).pbe.getCipher(
            encAlgOid,
            encAlgNode.value[1],
            password
          );
        } catch {
          cipher = null;
        }
        if (!cipher) {
          throw new Error(`UNSUPPORTED_PBE_ALGORITHM: Algoritmo PBE no soportado en SafeContents (${encAlgOid}).`);
        }
        cipher.update(forge.util.createBuffer(uint8ArrayToBinaryString(ciphertext)));
        if (!cipher.finish()) {
          throw new Error('Contraseña del certificado incorrecta o error al desencriptar SafeContents PKCS#12.');
        }
        decryptedBytes = binaryStringToUint8Array(cipher.output.getBytes());
      }

      let scAsn1: any;
      try {
        scAsn1 = parseDer(
          createForgeBuffer(uint8ArrayToBinaryString(decryptedBytes)),
          { strict: false }
        );
      } catch {
        throw new Error(
          macVerified
            ? 'CORRUPT_FILE: Contenido SafeContents PKCS#12 dañado tras desencriptar.'
            : 'Contraseña del certificado incorrecta o SafeContents PKCS#12 dañado.'
        );
      }
      if (Array.isArray(scAsn1.value)) {
        flattenSafeBags(scAsn1.value, allSafeBags);
      }
    }
  }

  const privateKeys: forge.pki.rsa.PrivateKey[] = [];
  const certs: forge.pki.Certificate[] = [];
  const extraNonRsaCertDers: Uint8Array[] = [];
  let sawUnsupportedCertAlgorithm = false;
  let firstUnsupportedKeyError: Error | null = null;

  const tryCollectPrivateKey = (pkAsn1: any) => {
    try {
      privateKeys.push(parseRsaPrivateKeyFromPkcs8Asn1(pkAsn1));
    } catch (keyErr: any) {
      if (String(keyErr?.message || '').startsWith('UNSUPPORTED_KEY_ALGORITHM:')) {
        if (!firstUnsupportedKeyError) firstUnsupportedKeyError = keyErr;
        return;
      }
      throw keyErr;
    }
  };

  for (const bag of allSafeBags) {
    if (!bag?.value?.[0] || typeof bag.value[0].value !== 'string') continue;
    const bagOid = forge.asn1.derToOid(bag.value[0].value);

    if (bagOid === OID.certBag) {
      const certSeq = bag.value?.[1]?.value?.[0];
      if (
        !certSeq?.value?.[0] ||
        certSeq.value[0].type !== forge.asn1.Type.OID ||
        typeof certSeq.value[0].value !== 'string' ||
        forge.asn1.derToOid(certSeq.value[0].value) !== OID.x509Certificate
      ) {
        continue;
      }
      const certOctetNode = certSeq.value?.[1]?.value?.[0];
      if (!certOctetNode) continue;
      const certBytes = getOctetStringBytes(certOctetNode);
      const certRawDer = binaryStringToUint8Array(certBytes);
      const certAsn1 = parseDer(createForgeBuffer(certBytes), { strict: false });
      try {
        const parsedCert = forge.pki.certificateFromAsn1(certAsn1);
        certRawDerMap.set(parsedCert, certRawDer);
        certs.push(parsedCert);
      } catch (certErr: any) {
        if (/OID is not RSA|Cannot read public key/i.test(String(certErr?.message || ''))) {
          sawUnsupportedCertAlgorithm = true;
          extraNonRsaCertDers.push(certRawDer);
          continue;
        }
        throw certErr;
      }
    } else if (bagOid === OID.keyBag) {
      const pkAsn1 = bag.value?.[1]?.value?.[0];
      if (pkAsn1) {
        tryCollectPrivateKey(pkAsn1);
      }
    } else if (bagOid === OID.pkcs8ShroudedKeyBag) {
      const epki = bag.value?.[1]?.value?.[0];
      if (!epki?.value?.[0]?.value?.[0]?.value || !epki?.value?.[1]) {
        throw new Error('CORRUPT_FILE: Estructura pkcs8ShroudedKeyBag de PKCS#12 inválida.');
      }
      const algOid = forge.asn1.derToOid(epki.value[0].value[0].value);
      const ciphertextStr = getOctetStringBytes(epki.value[1]);
      const ciphertext = binaryStringToUint8Array(ciphertextStr);

      if (algOid === OID.pkcs5PBES2) {
        usedWebCrypto = true;
        const decryptedKeyBytes = await decryptPBES2WithWebCrypto(
          epki.value[0].value[1],
          ciphertext,
          password,
          budget
        );
        const pkAsn1 = parseDer(
          createForgeBuffer(uint8ArrayToBinaryString(decryptedKeyBytes)),
          { strict: false }
        );
        tryCollectPrivateKey(pkAsn1);
      } else {
        extractSafeLegacyPbeIterationCount(epki.value[0].value[1], budget);
        const pkAsn1 = forge.pki.decryptPrivateKeyInfo(epki, password);
        if (!pkAsn1) {
          throw new Error('Contraseña del certificado incorrecta.');
        }
        tryCollectPrivateKey(pkAsn1);
      }
    }
  }

  if (privateKeys.length === 0 && firstUnsupportedKeyError && !allowMissingPrivateKey) {
    throw firstUnsupportedKeyError;
  }
  if ((certs.length === 0 || (!allowMissingPrivateKey && privateKeys.length === 0)) && sawUnsupportedCertAlgorithm) {
    throw new Error(
      'UNSUPPORTED_KEY_ALGORITHM: Certificado con clave ECDSA o algoritmo no RSA no soportado. La firma local requiere certificado RSA.'
    );
  }

  const selected = selectBestKeyAndCertChain(certs, privateKeys, allowMissingPrivateKey);
  return {
    ...selected,
    certDers: [...selected.certDers, ...extraNonRsaCertDers],
    usedWebCrypto,
  };
}

/**
 * Parses any PKCS#12 (.p12 / .pfx) buffer with strict MAC verification and universal compatibility.
 */
export async function parseUniversalPkcs12(
  p12Input: ArrayBuffer | Uint8Array,
  password: string,
  options: UniversalPkcs12Options = {}
): Promise<UniversalPkcs12Result> {
  const allowMissingPrivateKey = Boolean(options.allowMissingPrivateKey);
  const u8 = p12Input instanceof Uint8Array ? p12Input : new Uint8Array(p12Input);
  let pfxAsn1: any;
  try {
    pfxAsn1 = parseDer(createForgeBuffer(u8), {
      strict: true,
      parseAllBytes: true,
      decodeBitStrings: false,
      maxDepth: 256,
    });
  } catch {
    throw new Error('CORRUPT_FILE: El archivo seleccionado no es un contenedor PKCS#12 válido o está dañado.');
  }

  if (!pfxAsn1 || pfxAsn1.type !== forge.asn1.Type.SEQUENCE || !Array.isArray(pfxAsn1.value)) {
    throw new Error('CORRUPT_FILE: El archivo seleccionado no es un contenedor PKCS#12 válido.');
  }

  if (asn1IntToNumber(pfxAsn1.value[0]) !== 3) {
    throw new Error('CORRUPT_FILE: Versión PKCS#12 inválida (contraseña o archivo corrupto).');
  }

  const authSafeCI = pfxAsn1.value[1];
  const authSafeOid =
    authSafeCI?.value?.[0]?.type === forge.asn1.Type.OID && typeof authSafeCI.value[0].value === 'string'
      ? forge.asn1.derToOid(authSafeCI.value[0].value)
      : '';
  if (
    !authSafeCI ||
    !Array.isArray(authSafeCI.value) ||
    authSafeOid !== OID.data ||
    !authSafeCI.value[1] ||
    !Array.isArray(authSafeCI.value[1].value) ||
    !authSafeCI.value[1].value[0]
  ) {
    throw new Error('CORRUPT_FILE: Estructura AuthenticatedSafe de PKCS#12 inválida.');
  }

  const hasMacData = pfxAsn1.value.length > 2 && Boolean(pfxAsn1.value[2]);
  let macAlgOid: string | null = null;
  let isPBMAC1 = false;

  if (hasMacData) {
    const macData = pfxAsn1.value[2];
    const macDigestInfo = macData?.value?.[0];
    const algId = macDigestInfo?.value?.[0];
    const oidNode = algId?.value?.[0];
    if (!oidNode || typeof oidNode.value !== 'string') {
      throw new Error('MAC_VERIFICATION_FAILED: Estructura MacData de PKCS#12 inválida.');
    }
    macAlgOid = forge.asn1.derToOid(oidNode.value);
    isPBMAC1 = macAlgOid === OID.pbmac1;
  }

  const execBudget: IterationBudget = { webCrypto: 0, syncJs: 0 };

  // === BRANCH 1: RFC 9879 PBMAC1 Verified Pathway ===
  if (isPBMAC1) {
    const macData = pfxAsn1.value[2];
    const macDigestInfo = macData.value[0];
    const pbmac1Params = parsePBMAC1Parameters(macDigestInfo);

    const authSafeRaw = getOctetStringBytes(authSafeCI.value[1].value[0]);
    const authSafeBytes = binaryStringToUint8Array(authSafeRaw);

    const macValid = await verifyPBMAC1(authSafeBytes, password, pbmac1Params, execBudget);
    if (!macValid) {
      throw new Error('MAC_VERIFICATION_FAILED: Contraseña del certificado incorrecta o verificación de integridad (PBMAC1) fallida.');
    }

    enforceAuthSafeIterationCeiling(authSafeCI, { ...execBudget });

    // Integrity successfully verified; decrypt contents
    const { certs, certDers, privateKey } = await unpackAuthenticatedSafe(
      authSafeCI,
      password,
      true,
      allowMissingPrivateKey,
      execBudget
    );
    return {
      certs,
      certDers,
      privateKey,
      engine: 'webcrypto-pbes2',
      integrity: 'verified',
    };
  }

  // === BRANCH 2: Standard PKCS#12 MAC Pathway (Fail-Closed Outer MAC Verification) ===
  if (hasMacData) {
    const macData = pfxAsn1.value[2];
    const authSafeRaw = getOctetStringBytes(authSafeCI.value[1].value[0]);
    const authSafeBytes = binaryStringToUint8Array(authSafeRaw);

    // Always verify the outer PKCS#12 MAC before unpacking or trusting integrity
    const macValid = await verifyStandardPkcs12Mac(macData, authSafeBytes, password, execBudget);
    if (!macValid) {
      throw new Error('MAC_VERIFICATION_FAILED: Contraseña del certificado incorrecta o contenedor alterado.');
    }

    enforceAuthSafeIterationCeiling(authSafeCI, { ...execBudget });

    const { certs, certDers, privateKey, usedWebCrypto } = await unpackAuthenticatedSafe(
      authSafeCI,
      password,
      true,
      allowMissingPrivateKey,
      execBudget
    );
    return {
      certs,
      certDers,
      privateKey,
      engine: usedWebCrypto ? 'webcrypto-pbes2' : 'forge-legacy',
      integrity: 'verified',
    };
  }

  // === BRANCH 3: Absent MAC (Unverified Compatibility Mode) ===
  enforceAuthSafeIterationCeiling(authSafeCI, { ...execBudget });

  const { certs, certDers, privateKey, usedWebCrypto } = await unpackAuthenticatedSafe(
    authSafeCI,
    password,
    false,
    allowMissingPrivateKey,
    execBudget
  );
  return {
    certs,
    certDers,
    privateKey,
    engine: usedWebCrypto ? 'webcrypto-pbes2' : 'forge-legacy',
    integrity: 'unverified',
  };
}

export interface Pkcs12CipherProfile {
  macScheme: string;
  cipherLabel: string;
  windows11Modern: boolean;
}

/**
 * Inspects outer PKCS#12 ASN.1 OIDs for human-readable cipher and MAC diagnostics
 * (read-only metadata inspection; does not alter strict validation behavior).
 */
export function inspectPkcs12CipherProfile(p12Input: ArrayBuffer | Uint8Array): Pkcs12CipherProfile {
  const u8 = p12Input instanceof Uint8Array ? p12Input : new Uint8Array(p12Input);
  const foundOids = new Set<string>();
  let asn1: any = null;

  function collectOids(node: any, depth = 0): void {
    if (!node || depth > 24) return;
    if (node.type === forge.asn1.Type.OID && typeof node.value === 'string') {
      try {
        foundOids.add(forge.asn1.derToOid(node.value));
      } catch {
        // Ignore malformed OID nodes in diagnostic scan
      }
    }
    if (Array.isArray(node.value)) {
      for (const child of node.value) collectOids(child, depth + 1);
    }
  }

  try {
    asn1 = parseDer(createForgeBuffer(u8), { strict: false, decodeBitStrings: false });
    collectOids(asn1);

    const authSafeBytes = getOctetStringBytes(asn1?.value?.[1]?.value?.[1]?.value?.[0]);
    if (authSafeBytes) {
      try {
        const authSafeAsn1 = parseDer(createForgeBuffer(authSafeBytes), {
          strict: false,
          decodeBitStrings: false,
        });
        collectOids(authSafeAsn1);
        if (authSafeAsn1 && Array.isArray(authSafeAsn1.value)) {
          for (const ci of authSafeAsn1.value as any[]) {
            if (ci?.value?.[0]?.type === forge.asn1.Type.OID && typeof ci.value[0].value === 'string') {
              const contentTypeOid = forge.asn1.derToOid(ci.value[0].value);
              if (contentTypeOid === OID.data) {
                const dataBytes = getOctetStringBytes(ci.value?.[1]?.value?.[0]);
                if (!dataBytes) continue;
                try {
                  const scAsn1 = parseDer(createForgeBuffer(dataBytes), {
                    strict: false,
                    decodeBitStrings: false,
                  });
                  collectOids(scAsn1);
                } catch {
                  // Ignore malformed SafeContents in diagnostic scan
                }
              }
            }
          }
        }
      } catch {
        // Ignore malformed AuthenticatedSafe in diagnostic scan
      }
    }
  } catch {
    return { macScheme: 'Desconocido', cipherLabel: 'Estándar PKCS#12', windows11Modern: false };
  }

  let macScheme = 'Sin MAC';
  const hasMacData =
    asn1?.type === forge.asn1.Type.SEQUENCE &&
    Array.isArray(asn1.value) &&
    asn1.value.length > 2 &&
    Boolean(asn1.value[2]);

  if (hasMacData) {
    const macAlgOidNode = asn1.value[2]?.value?.[0]?.value?.[0]?.value?.[0];
    let outerMacOid = '';
    if (macAlgOidNode?.type === forge.asn1.Type.OID && typeof macAlgOidNode.value === 'string') {
      try {
        outerMacOid = forge.asn1.derToOid(macAlgOidNode.value);
      } catch {
        outerMacOid = '';
      }
    }

    if (outerMacOid === OID.pbmac1 || foundOids.has(OID.pbmac1)) {
      macScheme = 'RFC 9879 PBMAC1 (PBKDF2-HMAC-SHA256+)';
    } else if (outerMacOid === '2.16.840.1.101.3.4.2.3') {
      macScheme = 'HMAC-SHA512 PKCS#12';
    } else if (outerMacOid === '2.16.840.1.101.3.4.2.2') {
      macScheme = 'HMAC-SHA384 PKCS#12';
    } else if (outerMacOid === '2.16.840.1.101.3.4.2.1') {
      macScheme = 'HMAC-SHA256 PKCS#12';
    } else if (outerMacOid === '1.3.14.3.2.26') {
      macScheme = 'HMAC-SHA1 PKCS#12';
    } else {
      macScheme = 'PKCS#12 MAC Estándar';
    }
  }

  if (
    foundOids.has(OID.aes256CBC) ||
    foundOids.has(OID.aes192CBC) ||
    foundOids.has(OID.aes128CBC) ||
    foundOids.has(OID.pkcs5PBES2)
  ) {
    const aesBits = foundOids.has(OID.aes256CBC)
      ? 'AES-256-CBC'
      : foundOids.has(OID.aes192CBC)
        ? 'AES-192-CBC'
        : foundOids.has(OID.aes128CBC)
          ? 'AES-128-CBC'
          : foundOids.has(OID.desEDE3CBC)
            ? '3DES-CBC'
            : 'PBES2';
    return {
      macScheme,
      cipherLabel: `PBES2 ${aesBits} (Windows 11 / OpenSSL 3 / macOS)`,
      windows11Modern: true,
    };
  }

  if (foundOids.has(OID.pbeWithSHAAnd40BitRC2) || foundOids.has(OID.pbeWithSHAAnd3Key3DES)) {
    const legacyAlg = foundOids.has(OID.pbeWithSHAAnd40BitRC2) ? 'RC2-40 + 3DES' : '3DES-CBC';
    return {
      macScheme,
      cipherLabel: `Legado ${legacyAlg} (Compatible AutoFirma / Java)`,
      windows11Modern: false,
    };
  }

  return { macScheme, cipherLabel: 'PKCS#12 Estándar', windows11Modern: false };
}

/**
 * Decodes a node-forge X.509 Name attribute value to UTF-16 JS string.
 * ASN.1 UTF8String (12) and TeletexString/T61String (20) hold raw octets in
 * node-forge; BMPString (30) is already decoded from UCS-2BE into UTF-16.
 * Note: node-forge does not define Type.T61, so tag 20 is matched explicitly.
 */
export function decodeForgeAttributeValue(attr: any): string {
  if (!attr || attr.value === undefined || attr.value === null) return '';
  const raw = String(attr.value);
  if (
    attr.valueTagClass === forge.asn1.Type.UTF8 ||
    attr.valueTagClass === ASN1_TAG_T61_STRING
  ) {
    try {
      return forge.util.decodeUtf8(raw);
    } catch {
      return raw;
    }
  }
  return raw;
}

/**
 * Extracts a Spanish DNI, NIE, K/L/M NIF, or corporate CIF from certificate subject
 * attributes (2.5.4.97 organizationIdentifier, 2.5.4.5 serialNumber, and CN).
 * Two-pass priority: prefers checksum-valid IDs on real certs while falling back
 * to the first syntactic match for synthetic fixtures.
 */
export function extractSpanishTaxIdFromSubject(
  cert: forge.pki.Certificate,
  decodedCommonName?: string
): string {
  const cnVal = decodedCommonName ?? decodeForgeAttributeValue(cert.subject.getField('CN'));
  const orgIdAttr = cert.subject.getField({ type: '2.5.4.97' });
  const serialAttr =
    cert.subject.getField({ type: '2.5.4.5' }) ||
    cert.subject.getField('serialNumber');

  const rawId = [
    decodeForgeAttributeValue(orgIdAttr),
    decodeForgeAttributeValue(serialAttr),
    cnVal,
  ].join(' ');

  const cleanedId = rawId.replace(/\b(VATES-|IDCES-)/gi, '');
  const taxRe = /\b([0-9]{8}[A-Z]|[XYZKLM][0-9]{7}[A-Z]|[ABCDEFGHJNPQRSUVW][0-9]{7}[0-9A-J])\b/gi;
  let firstSyntactic = '';
  for (const m of cleanedId.matchAll(taxRe)) {
    const candidate = m[1].toUpperCase();
    if (!firstSyntactic) firstSyntactic = candidate;
    if (validateSpanishTaxId(candidate).valid) return candidate;
  }
  if (firstSyntactic) return firstSyntactic;
  return decodeForgeAttributeValue(serialAttr);
}
