// src/utils/cert-checker-core.ts
/**
 * Shared PKCS#12 certificate metadata inspection helper.
 * Used inside cert-checker.worker.ts (and lazy fallback when Web Workers are unavailable).
 */
import {
  inspectPkcs12CipherProfile,
  parseUniversalPkcs12,
  decodeForgeAttributeValue,
  extractSpanishTaxIdFromSubject,
  type Pkcs12CipherProfile,
} from './pkcs12-universal';

export interface CertCheckSummary {
  cn: string;
  nif: string | null;
  issuer: string;
  notBeforeMs: number;
  notAfterMs: number;
  certSerialHex: string;
  hasPrivateKey: boolean;
  integrity: 'verified' | 'unverified';
  cipherProfile: Pkcs12CipherProfile;
}

export async function inspectCertMetadata(
  buf: ArrayBuffer | Uint8Array,
  password: string
): Promise<CertCheckSummary> {
  const u8 = buf instanceof Uint8Array ? buf : new Uint8Array(buf);
  const cipherProfile = inspectPkcs12CipherProfile(u8);
  const { certs, privateKey, integrity } = await parseUniversalPkcs12(u8, password, {
    allowMissingPrivateKey: true,
  });

  if (certs.length === 0) {
    throw new Error('No se encontraron certificados X.509 en el archivo .p12/.pfx.');
  }

  const signerCert = certs[0];
  const hasPrivateKey = Boolean(privateKey);

  const cnAttr = signerCert.subject.getField('CN');
  const cn = cnAttr ? decodeForgeAttributeValue(cnAttr) : 'Titular Reconocido';
  const nif = extractSpanishTaxIdFromSubject(signerCert, cn);

  const issuerAttr = signerCert.issuer.getField('CN') || signerCert.issuer.getField('O');
  const issuer = issuerAttr ? decodeForgeAttributeValue(issuerAttr) : 'Autoridad de Certificación';

  return {
    cn,
    nif,
    issuer,
    notBeforeMs: signerCert.validity.notBefore.getTime(),
    notAfterMs: signerCert.validity.notAfter.getTime(),
    certSerialHex: String(signerCert.serialNumber || '—').toUpperCase(),
    hasPrivateKey,
    integrity,
    cipherProfile,
  };
}
