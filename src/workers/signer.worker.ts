// src/workers/signer.worker.ts
import {
  PDFDocument,
  PDFName,
  PDFNumber,
  PDFString,
  PDFHexString,
  PDFArray,
  PDFDict,
  PDFRef,
  PDFRawStream,
  PDFStream,
  StandardFonts,
  EncryptedPDFError,
  rgb,
} from 'pdf-lib';
import forge from 'node-forge';
import {
  parseUniversalPkcs12,
  decodeForgeAttributeValue,
  extractSpanishTaxIdFromSubject,
  getCertificateRawDer,
} from '../utils/pkcs12-universal';

type StampPosition = 'bottom-right' | 'bottom-left' | 'bottom-center' | 'top-right' | 'first-bottom-right';

interface SignRequest {
  pdfBuffer: ArrayBuffer;
  p12Buffer: ArrayBuffer;
  password: string;
  allowUnverifiedMac?: boolean;
  stampConfig?: {
    position?: StampPosition;
    pageIndex?: number;
    x?: number;
    y?: number;
    width?: number;
    height?: number;
    customRole?: string;
    customReason?: string;
  };
}

class SignerError extends Error {
  constructor(public readonly signerCode: string, message: string) {
    super(message);
    this.name = 'SignerError';
  }
}

interface ExtractedIdentity {
  privateKeyForge: forge.pki.rsa.PrivateKey;
  signerCertForge: forge.pki.Certificate;
  certChainForge: forge.pki.Certificate[];
  signerCertDer: Uint8Array;
  certDers?: Uint8Array[];
  commonName: string;
  nif: string;
  issuerName: string;
  notBefore: Date;
  notAfter: Date;
  integrity: 'verified' | 'unverified';
}

const BYTE_RANGE_SENTINEL = 1000000000;
const SIGNATURE_HEX_CAPACITY = 32768; // 16384 bytes (16 KB) minimum reserved for CMS DER

const VALID_SIG_SUBFILTERS = new Set([
  '/adbe.pkcs7.detached',
  '/adbe.pkcs7.sha1',
  '/adbe.x509.rsa_sha1',
  '/ETSI.CAdES.detached',
  '/ETSI.RFC3161',
]);

function isSignatureDict(dict: PDFDict, context: PDFDocument['context']): boolean {
  const byteRangeVal = context.lookup(dict.get(PDFName.of('ByteRange')));
  if (!(byteRangeVal instanceof PDFArray) || byteRangeVal.size() !== 4) return false;
  for (let i = 0; i < 4; i++) {
    if (!(context.lookup(byteRangeVal.get(i)) instanceof PDFNumber)) return false;
  }
  const contentsVal = context.lookup(dict.get(PDFName.of('Contents')));
  if (!(contentsVal instanceof PDFHexString || contentsVal instanceof PDFString)) return false;

  const typeVal = context.lookup(dict.get(PDFName.of('Type')));
  const typeStr = typeVal instanceof PDFName ? typeVal.toString() : null;
  const filterVal = context.lookup(dict.get(PDFName.of('Filter')));
  const subFilterVal = context.lookup(dict.get(PDFName.of('SubFilter')));
  const subFilterStr = subFilterVal instanceof PDFName ? subFilterVal.toString() : null;

  if (typeStr === '/Sig') return true;
  if (typeStr === '/DocTimeStamp' && subFilterStr === '/ETSI.RFC3161') return true;
  if (typeStr === null && Boolean(filterVal) && Boolean(subFilterStr && VALID_SIG_SUBFILTERS.has(subFilterStr))) {
    return true;
  }
  return false;
}

function hasExistingPdfSignatures(pdfDoc: PDFDocument): boolean {
  const ctx = pdfDoc.context;
  for (const [, obj] of ctx.enumerateIndirectObjects()) {
    if (obj instanceof PDFDict && isSignatureDict(obj, ctx)) {
      return true;
    }
  }
  const acroEntry = pdfDoc.catalog.get(PDFName.of('AcroForm'));
  const acroDict = ctx.lookup(acroEntry);
  if (acroDict instanceof PDFDict) {
    const visited = new Set<any>();
    const scanField = (node: any, depth = 0): boolean => {
      if (!node || depth > 16 || visited.has(node)) return false;
      visited.add(node);
      const resolved = ctx.lookup(node);
      if (resolved instanceof PDFArray) {
        for (let i = 0; i < resolved.size(); i++) {
          if (scanField(resolved.get(i), depth + 1)) return true;
        }
      } else if (resolved instanceof PDFDict) {
        if (isSignatureDict(resolved, ctx)) return true;
        const v = ctx.lookup(resolved.get(PDFName.of('V')));
        if (v instanceof PDFDict && isSignatureDict(v, ctx)) return true;
        const kids = resolved.get(PDFName.of('Kids'));
        if (kids && scanField(kids, depth + 1)) return true;
      }
      return false;
    };
    const fields = acroDict.get(PDFName.of('Fields'));
    if (fields && scanField(fields)) return true;
  }
  return false;
}

function hasStrictLockInSigOrField(dictObj: any, ctx: PDFDocument['context']): boolean {
  const dict = ctx.lookup(dictObj);
  if (!(dict instanceof PDFDict)) return false;

  const isLockActionAll = (d: PDFDict): boolean => {
    const action = ctx.lookup(d.get(PDFName.of('Action')));
    const pVal = ctx.lookup(d.get(PDFName.of('P')));
    const fieldsArr = ctx.lookup(d.get(PDFName.of('Fields')));
    const excludeAll =
      action instanceof PDFName &&
      action.toString() === '/Exclude' &&
      (!(fieldsArr instanceof PDFArray) || fieldsArr.size() === 0);
    return (
      (action instanceof PDFName && action.toString() === '/All') ||
      excludeAll ||
      (pVal instanceof PDFNumber && pVal.asNumber() === 1)
    );
  };

  // 1. Check /Reference for /DocMDP /P 1 or /FieldMDP /Action /All (or /Exclude [])
  const refArr = ctx.lookup(dict.get(PDFName.of('Reference')));
  if (refArr instanceof PDFArray) {
    for (let i = 0; i < refArr.size(); i++) {
      const refDict = ctx.lookup(refArr.get(i));
      if (!(refDict instanceof PDFDict)) continue;
      const method = ctx.lookup(refDict.get(PDFName.of('TransformMethod')));
      const params = ctx.lookup(refDict.get(PDFName.of('TransformParams')));
      if (!(params instanceof PDFDict)) continue;

      if (method instanceof PDFName && method.toString() === '/DocMDP') {
        const pVal = ctx.lookup(params.get(PDFName.of('P')));
        if (pVal instanceof PDFNumber && pVal.asNumber() === 1) return true;
      }
      if (method instanceof PDFName && method.toString() === '/FieldMDP' && isLockActionAll(params)) {
        return true;
      }
    }
  }

  // 2. Check /Lock on already-signed signature fields (including split parent/widget hierarchies)
  const lockDict = ctx.lookup(dict.get(PDFName.of('Lock')));
  if (lockDict instanceof PDFDict && isLockActionAll(lockDict)) {
    const seen = new Set<PDFDict>();
    let cur: PDFDict | null = dict;
    for (let depth = 0; depth < 16 && cur && !seen.has(cur); depth++) {
      seen.add(cur);
      if (ctx.lookup(cur.get(PDFName.of('V'))) instanceof PDFDict) return true;
      const p: any = ctx.lookup(cur.get(PDFName.of('Parent')));
      cur = p instanceof PDFDict ? p : null;
    }
    const kids = ctx.lookup(dict.get(PDFName.of('Kids')));
    if (kids instanceof PDFArray) {
      for (let i = 0; i < kids.size(); i++) {
        const k = ctx.lookup(kids.get(i));
        if (k instanceof PDFDict && ctx.lookup(k.get(PDFName.of('V'))) instanceof PDFDict) return true;
      }
    }
  }
  return false;
}

function assertCoSigningPermitted(pdfDoc: PDFDocument): void {
  const ctx = pdfDoc.context;
  const throwLocked = () => {
    throw new SignerError(
      'sign_err_docmdp_locked',
      'El documento PDF está certificado o bloqueado (DocMDP /P 1 o FieldMDP /All: sin cambios permitidos) y no admite cofirmas.'
    );
  };

  const permsDict = ctx.lookup(pdfDoc.catalog.get(PDFName.of('Perms')));
  if (permsDict instanceof PDFDict) {
    const docMdp = permsDict.get(PDFName.of('DocMDP'));
    if (docMdp && hasStrictLockInSigOrField(docMdp, ctx)) throwLocked();
    const fieldMdp = permsDict.get(PDFName.of('FieldMDP'));
    if (fieldMdp && hasStrictLockInSigOrField(fieldMdp, ctx)) throwLocked();
  }

  for (const [, obj] of ctx.enumerateIndirectObjects()) {
    if (!(obj instanceof PDFDict)) continue;
    const ft = ctx.lookup(obj.get(PDFName.of('FT')));
    const isSigField = ft instanceof PDFName && ft.toString() === '/Sig';
    const subtype = ctx.lookup(obj.get(PDFName.of('Subtype')));
    const isWidget = subtype instanceof PDFName && subtype.toString() === '/Widget';
    if ((isSignatureDict(obj, ctx) || isSigField || isWidget) && hasStrictLockInSigOrField(obj, ctx)) {
      throwLocked();
    }
  }

  // Also scan direct AcroForm /Fields entries in case a locked /FT /Sig dictionary is inline
  const acroDict = ctx.lookup(pdfDoc.catalog.get(PDFName.of('AcroForm')));
  if (acroDict instanceof PDFDict) {
    const visited = new Set<any>();
    const scanLockedField = (node: any, depth = 0): void => {
      if (!node || depth > 16 || visited.has(node)) return;
      visited.add(node);
      const resolved = ctx.lookup(node);
      if (resolved instanceof PDFArray) {
        for (let i = 0; i < resolved.size(); i++) scanLockedField(resolved.get(i), depth + 1);
      } else if (resolved instanceof PDFDict) {
        const ft = ctx.lookup(resolved.get(PDFName.of('FT')));
        const isSigField = ft instanceof PDFName && ft.toString() === '/Sig';
        const subtype = ctx.lookup(resolved.get(PDFName.of('Subtype')));
        const isWidget = subtype instanceof PDFName && subtype.toString() === '/Widget';
        if ((isSignatureDict(resolved, ctx) || isSigField || isWidget) && hasStrictLockInSigOrField(resolved, ctx)) {
          throwLocked();
        }
        const v = resolved.get(PDFName.of('V'));
        if (v && hasStrictLockInSigOrField(v, ctx)) throwLocked();
        const kids = resolved.get(PDFName.of('Kids'));
        if (kids) scanLockedField(kids, depth + 1);
      }
    };
    const fields = acroDict.get(PDFName.of('Fields'));
    if (fields) scanLockedField(fields);
  }
}

self.onmessage = async (e: MessageEvent<SignRequest>) => {
  const { pdfBuffer, p12Buffer, password, allowUnverifiedMac = false, stampConfig = {} } = e.data;

  try {
    self.postMessage({ status: 'parsing', message: 'Desencriptando certificado digital (.p12 / .pfx)...' });

    // 1. EXTRACT IDENTITY (Matches exact Public/Private Key Modulus + Corporate CIFs)
    const identity = await extractPkcs12Identity(p12Buffer, password);

    if (identity.integrity === 'unverified' && !allowUnverifiedMac) {
      throw new SignerError(
        'sign_err_unverified_mac',
        'Este certificado (.p12 / .pfx) carece de MAC de integridad (MacData ausente) y podría haber sido alterado. Confirma explícitamente si deseas firmar bajo tu responsabilidad.'
      );
    }

    const now = new Date();
    if (now < identity.notBefore) {
      throw new SignerError(
        'sign_err_cert_not_yet_valid',
        `El certificado digital aún no es válido (su vigencia comienza el ${identity.notBefore.toLocaleDateString('es-ES')}).`
      );
    }
    if (now > identity.notAfter) {
      throw new SignerError(
        'sign_err_cert_expired',
        `El certificado digital está caducado (expiró el ${identity.notAfter.toLocaleDateString('es-ES')}).`
      );
    }

    self.postMessage({ status: 'preparing', message: 'Generando sello administrativo y estructura PAdES-B-B...' });

    const originalUint8 = new Uint8Array(pdfBuffer);
    let pdfDoc: PDFDocument;
    try {
      pdfDoc = await PDFDocument.load(originalUint8);
    } catch (loadErr: any) {
      if (loadErr instanceof EncryptedPDFError || loadErr?.name === 'EncryptedPDFError' || /encrypted/i.test(String(loadErr?.message || ''))) {
        throw new SignerError(
          'sign_err_pdf_encrypted',
          'Este PDF está protegido con contraseña o cifrado. Debe desbloquearlo antes de firmar para no corromper el documento.'
        );
      }
      throw loadErr;
    }

    if (pdfDoc.isEncrypted || pdfDoc.context.trailerInfo.Encrypt) {
      throw new SignerError(
        'sign_err_pdf_encrypted',
        'Este PDF está protegido con contraseña o cifrado. Debe desbloquearlo antes de firmar para no corromper el documento.'
      );
    }

    const prelimHashBuffer = await crypto.subtle.digest('SHA-256', originalUint8);
    const prelimHashHex = Array.from(new Uint8Array(prelimHashBuffer))
      .map((b) => b.toString(16).padStart(2, '0'))
      .join('')
      .slice(0, 16)
      .toUpperCase();

    const signDate = new Date();
    const effectiveReason =
      stampConfig.customReason?.trim() ||
      'Firma digital conforme a eIDAS y Ley 6/2020';

    const estimatedChainBytes = identity.certDers?.reduce((sum, c) => sum + c.length, 0) ?? 4096;
    const dynamicHexCapacity = Math.max(
      SIGNATURE_HEX_CAPACITY,
      Math.ceil((estimatedChainBytes + 8192) / 1024) * 2048
    );

    // Context-aware detection of existing cryptographic signature dictionaries
    const hasExistingSignatures = hasExistingPdfSignatures(pdfDoc);

    let preparedPdfBytes: Uint8Array;

    if (!hasExistingSignatures) {
      preparedPdfBytes = await prepareInitialSignedPdf(
        originalUint8,
        identity,
        signDate,
        prelimHashHex,
        effectiveReason,
        stampConfig,
        pdfDoc,
        dynamicHexCapacity
      );
    } else {
      assertCoSigningPermitted(pdfDoc);
      preparedPdfBytes = await prepareIncrementalCoSignedPdf(
        originalUint8,
        '',
        identity,
        signDate,
        prelimHashHex,
        effectiveReason,
        stampConfig,
        pdfDoc,
        dynamicHexCapacity
      );
    }

    self.postMessage({ status: 'signing', message: 'Calculando firma criptográfica PAdES-B-B (SHA-256)...' });

    const signedPdfBytes = await signPdfBufferInPlace(
      preparedPdfBytes,
      identity,
      signDate,
      dynamicHexCapacity
    );

    (self as unknown as { postMessage: (msg: unknown, transfer?: Transferable[]) => void }).postMessage(
      {
        status: 'done',
        signedPdf: signedPdfBytes,
        metadata: {
          signer: identity.commonName,
          nif: identity.nif,
          issuer: identity.issuerName,
          timestamp: signDate.toISOString(),
          integrity: identity.integrity,
        },
      },
      [signedPdfBytes.buffer as ArrayBuffer]
    );
  } catch (err: any) {
    const rawMsg = err?.message || 'Error al procesar el certificado digital o firmar el PDF.';
    let errorCode = 'sign_err_unknown';
    if (err instanceof SignerError || typeof err?.signerCode === 'string') {
      errorCode = err.signerCode;
    } else if (/no contiene ninguna página/i.test(rawMsg)) {
      errorCode = 'sign_err_pdf_empty';
    } else if (
      err instanceof EncryptedPDFError ||
      err?.name === 'EncryptedPDFError' ||
      /PDF.*protegido|protegido con contraseña|desbloquearlo|is encrypted/i.test(rawMsg)
    ) {
      errorCode = 'sign_err_pdf_encrypted';
    } else if (/^CORRUPT_FILE:|^ASN1_PARSE_FAILED:|^UNSUPPORTED_|no es un contenedor PKCS#12/i.test(rawMsg)) {
      errorCode = 'sign_err_p12_format';
    } else if (/^INCOMPLETE_PKCS12_CREDENTIALS:|sin clave privada|no contiene clave privada|No se encontraron certificados/i.test(rawMsg)) {
      errorCode = 'sign_err_no_private_key';
    } else if (/^MAC_VERIFICATION_FAILED:|contraseña|password/i.test(rawMsg)) {
      errorCode = 'sign_err_wrong_pass';
    } else if (/caducado|expiró/i.test(rawMsg)) {
      errorCode = 'sign_err_cert_expired';
    } else if (/vigencia|no es válido/i.test(rawMsg)) {
      errorCode = 'sign_err_cert_not_yet_valid';
    } else if (/formato|cifrado|contenedor|pkcs/i.test(rawMsg)) {
      errorCode = 'sign_err_p12_format';
    }

    self.postMessage({
      status: 'error',
      error: rawMsg,
      code: errorCode,
    });
  } finally {
    try {
      if (p12Buffer && p12Buffer.byteLength > 0) {
        new Uint8Array(p12Buffer).fill(0);
      }
    } catch {
      // Buffer already detached/released
    }
  }
};

/**
 * Computes safe visual stamp coordinates and appearance /Matrix in unrotated default user space,
 * respecting non-zero MediaBox/CropBox origins, landscape pages, and /Rotate flags (90/180/270).
 */
function resolveStampCoordinates(
  targetPage: any,
  stampWidth: number,
  stampHeight: number,
  stampConfig: NonNullable<SignRequest['stampConfig']>
) {
  const box = targetPage.getCropBox() || targetPage.getMediaBox();
  const originX = box.x || 0;
  const originY = box.y || 0;
  const pageW = box.width;
  const pageH = box.height;
  const rawAngle = targetPage.getRotation().angle || 0;
  const rotation = ((Math.round(rawAngle / 90) * 90) % 360 + 360) % 360;

  // Effective visible dimensions on screen
  const visW = rotation === 90 || rotation === 270 ? pageH : pageW;
  const visH = rotation === 90 || rotation === 270 ? pageW : pageH;

  let visX: number;
  let visY: number;
  const useSemanticPosition = Boolean(stampConfig.position) || (stampConfig.x === undefined && stampConfig.y === undefined);

  if (useSemanticPosition) {
    const pos = stampConfig.position || 'bottom-right';
    const marginX = Math.min(30, Math.max(4, Math.floor((visW - stampWidth) / 4)));
    const marginY = Math.min(30, Math.max(4, Math.floor((visH - stampHeight) / 4)));

    if (pos === 'bottom-left') {
      visX = marginX;
      visY = marginY;
    } else if (pos === 'bottom-center') {
      visX = (visW - stampWidth) / 2;
      visY = marginY;
    } else if (pos === 'top-right') {
      visX = visW - stampWidth - marginX;
      visY = visH - stampHeight - marginY;
    } else {
      visX = visW - stampWidth - marginX;
      visY = marginY;
    }
  } else {
    visX = stampConfig.x !== undefined ? stampConfig.x : Math.max(0, visW - stampWidth - 30);
    visY = stampConfig.y !== undefined ? stampConfig.y : 30;
  }

  visX = Math.max(0, Math.min(visX, Math.max(0, visW - stampWidth)));
  visY = Math.max(0, Math.min(visY, Math.max(0, visH - stampHeight)));

  let stampX: number;
  let stampY: number;
  let rectWidth: number;
  let rectHeight: number;
  let transformationMatrix: [number, number, number, number, number, number];

  if (rotation === 90) {
    rectWidth = Math.min(stampHeight, pageW);
    rectHeight = Math.min(stampWidth, pageH);
    stampX = originX + pageW - visY - rectWidth;
    stampY = originY + visX;
    transformationMatrix = [0, 1, -1, 0, stampHeight, 0];
  } else if (rotation === 180) {
    rectWidth = Math.min(stampWidth, pageW);
    rectHeight = Math.min(stampHeight, pageH);
    stampX = originX + pageW - visX - rectWidth;
    stampY = originY + pageH - visY - rectHeight;
    transformationMatrix = [-1, 0, 0, -1, stampWidth, stampHeight];
  } else if (rotation === 270) {
    rectWidth = Math.min(stampHeight, pageW);
    rectHeight = Math.min(stampWidth, pageH);
    stampX = originX + visY;
    stampY = originY + pageH - visX - rectHeight;
    transformationMatrix = [0, -1, 1, 0, 0, stampWidth];
  } else {
    rectWidth = Math.min(stampWidth, pageW);
    rectHeight = Math.min(stampHeight, pageH);
    stampX = originX + visX;
    stampY = originY + visY;
    transformationMatrix = [1, 0, 0, 1, 0, 0];
  }

  // Strictly clamp inside unrotated page bounds so the stamp can never render off-page
  stampX = Math.max(originX, Math.min(stampX, originX + Math.max(0, pageW - rectWidth)));
  stampY = Math.max(originY, Math.min(stampY, originY + Math.max(0, pageH - rectHeight)));

  return { stampX, stampY, rectWidth, rectHeight, transformationMatrix };
}

function formatPdfDateWithOffset(date: Date): string {
  const pad = (n: number) => String(n).padStart(2, '0');
  const YYYY = date.getUTCFullYear();
  const MM = pad(date.getUTCMonth() + 1);
  const DD = pad(date.getUTCDate());
  const HH = pad(date.getUTCHours());
  const mm = pad(date.getUTCMinutes());
  const SS = pad(date.getUTCSeconds());
  return `D:${YYYY}${MM}${DD}${HH}${mm}${SS}+00'00'`;
}

function safeLookup<T>(
  ctx: PDFDocument['context'],
  val: any,
  ctor: Function & { prototype: T }
): T | null {
  const resolved = ctx.lookup(val);
  return resolved instanceof (ctor as any) ? (resolved as T) : null;
}

function resolveStampDimensions(stampConfig: NonNullable<SignRequest['stampConfig']>): {
  stampWidth: number;
  stampHeight: number;
} {
  const rawStampW = stampConfig.width == null ? NaN : Number(stampConfig.width);
  const rawStampH = stampConfig.height == null ? NaN : Number(stampConfig.height);
  return {
    stampWidth: Number.isFinite(rawStampW) ? Math.max(100, Math.min(rawStampW, 500)) : 220,
    stampHeight: Number.isFinite(rawStampH) ? Math.max(55, Math.min(rawStampH, 300)) : 75,
  };
}

async function prepareInitialSignedPdf(
  pdfBytes: Uint8Array,
  identity: ExtractedIdentity,
  signDate: Date,
  prelimHashHex: string,
  effectiveReason: string,
  stampConfig: NonNullable<SignRequest['stampConfig']>,
  loadedPdfDoc?: PDFDocument,
  hexCapacity: number = SIGNATURE_HEX_CAPACITY
): Promise<Uint8Array> {
  const pdfDoc = loadedPdfDoc || (await PDFDocument.load(pdfBytes));
  const pages = pdfDoc.getPages();
  if (pages.length === 0) {
    throw new Error('El archivo PDF no contiene ninguna página válida.');
  }
  const effectivePageIdx = stampConfig.position === 'first-bottom-right' ? 0 : stampConfig.pageIndex;
  const targetPageIndex =
    effectivePageIdx !== undefined &&
    Number.isInteger(effectivePageIdx) &&
    effectivePageIdx >= 0 &&
    effectivePageIdx < pages.length
      ? effectivePageIdx
      : pages.length - 1;
  const targetPage = pages[targetPageIndex];

  const { stampWidth, stampHeight } = resolveStampDimensions(stampConfig);
  const { stampX, stampY, rectWidth, rectHeight, transformationMatrix } = resolveStampCoordinates(
    targetPage,
    stampWidth,
    stampHeight,
    stampConfig
  );

  const appearanceStreamRef = await createOfficialSpanishStamp(pdfDoc, {
    width: stampWidth,
    height: stampHeight,
    commonName: identity.commonName,
    nif: identity.nif,
    issuer: identity.issuerName,
    date: signDate,
    hashPreview: prelimHashHex,
    customRole: stampConfig.customRole?.trim(),
    customReason: effectiveReason,
    transformationMatrix,
  });

  const existingAcroForm = pdfDoc.catalog.get(PDFName.of('AcroForm'));
  let acroForm: PDFDict | null = existingAcroForm
    ? safeLookup(pdfDoc.context, existingAcroForm, PDFDict)
    : null;
  let fieldsArray: PDFArray;
  if (!acroForm) {
    fieldsArray = pdfDoc.context.obj([]);
    acroForm = pdfDoc.context.obj({
      Fields: fieldsArray,
      SigFlags: 3,
    });
    pdfDoc.catalog.set(PDFName.of('AcroForm'), pdfDoc.context.register(acroForm));
  } else {
    acroForm.set(PDFName.of('SigFlags'), PDFNumber.of(3));
    const existingFields = acroForm.get(PDFName.of('Fields'));
    const resolvedFields = existingFields
      ? safeLookup(pdfDoc.context, existingFields, PDFArray)
      : null;
    if (!resolvedFields) {
      fieldsArray = pdfDoc.context.obj([]);
      acroForm.set(PDFName.of('Fields'), fieldsArray);
    } else {
      fieldsArray = resolvedFields;
    }
  }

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
    Contents: PDFHexString.of('0'.repeat(hexCapacity)),
    Reason: PDFHexString.fromText(effectiveReason),
    M: PDFString.of(formatPdfDateWithOffset(signDate)),
    Name: PDFHexString.fromText(identity.commonName),
  });
  const sigDictRef = pdfDoc.context.register(sigDict);

  const widgetDict = pdfDoc.context.obj({
    Type: 'Annot',
    Subtype: 'Widget',
    FT: 'Sig',
    Rect: [stampX, stampY, stampX + rectWidth, stampY + rectHeight],
    V: sigDictRef,
    T: PDFString.of(`Signature_${Date.now()}`),
    F: 132,
    P: targetPage.ref,
    AP: pdfDoc.context.obj({ N: appearanceStreamRef }),
  });
  const widgetRef = pdfDoc.context.register(widgetDict);

  targetPage.node.addAnnot(widgetRef);
  fieldsArray.push(widgetRef);

  return await pdfDoc.save({ useObjectStreams: false });
}

async function prepareIncrementalCoSignedPdf(
  originalBytes: Uint8Array,
  _originalText: string,
  identity: ExtractedIdentity,
  signDate: Date,
  prelimHashHex: string,
  effectiveReason: string,
  stampConfig: NonNullable<SignRequest['stampConfig']>,
  loadedPdfDoc?: PDFDocument,
  hexCapacity: number = SIGNATURE_HEX_CAPACITY
): Promise<Uint8Array> {
  const latin1Decoder = new TextDecoder('latin1');
  let tailOffset = Math.max(0, originalBytes.length - 65536);
  let tailText = latin1Decoder.decode(originalBytes.subarray(tailOffset));
  let startXrefMatches = [...tailText.matchAll(/startxref\s+(\d+)/g)];
  if (startXrefMatches.length === 0 && tailOffset > 0) {
    tailOffset = Math.max(0, originalBytes.length - 1048576);
    tailText = latin1Decoder.decode(originalBytes.subarray(tailOffset));
    startXrefMatches = [...tailText.matchAll(/startxref\s+(\d+)/g)];
  }
  if (startXrefMatches.length === 0) {
    throw new Error('No se encontró la tabla startxref en el PDF firmado original.');
  }
  const lastStartXrefMatch = startXrefMatches[startXrefMatches.length - 1];
  const prevXrefOffset = parseInt(lastStartXrefMatch[1], 10);
  if (!Number.isFinite(prevXrefOffset) || prevXrefOffset < 0 || prevXrefOffset >= originalBytes.length) {
    throw new Error('El desplazamiento startxref del PDF firmado original no es válido.');
  }

  const prevSectionHead = latin1Decoder
    .decode(originalBytes.subarray(prevXrefOffset, Math.min(originalBytes.length, prevXrefOffset + 32768)))
    .trimStart();
  const prevHeaderBeforeStream = prevSectionHead.split(/\bstream\b/)[0] || prevSectionHead;
  const prevIsClassicXref = /^xref(?:\s|$)/.test(prevSectionHead);
  const prevIsXrefStream =
    !prevIsClassicXref &&
    /^\d+\s+\d+\s+obj\b/.test(prevSectionHead) &&
    /\/Type\s*\/XRef\b/.test(prevHeaderBeforeStream);

  if (!prevIsClassicXref && !prevIsXrefStream) {
    throw new Error('No se pudo identificar una tabla xref ni un flujo /Type /XRef válido en el PDF original.');
  }

  const pdfDoc = loadedPdfDoc || (await PDFDocument.load(originalBytes));
  const pages = pdfDoc.getPages();
  if (pages.length === 0) {
    throw new Error('El archivo PDF no contiene ninguna página válida.');
  }
  const effectivePageIdx = stampConfig.position === 'first-bottom-right' ? 0 : stampConfig.pageIndex;
  const targetPageIndex =
    effectivePageIdx !== undefined &&
    Number.isInteger(effectivePageIdx) &&
    effectivePageIdx >= 0 &&
    effectivePageIdx < pages.length
      ? effectivePageIdx
      : pages.length - 1;
  const targetPage = pages[targetPageIndex];
  const targetPageRef = targetPage.ref;

  const { stampWidth, stampHeight } = resolveStampDimensions(stampConfig);
  const { stampX, stampY, rectWidth, rectHeight, transformationMatrix } = resolveStampCoordinates(
    targetPage,
    stampWidth,
    stampHeight,
    stampConfig
  );

  // Extract previous trailer /Size, /Info, and /ID before allocating new objects
  let prevTrailerSize = 0;
  let infoLine = '';
  let idRawBytes: Uint8Array | null = null;
  const lastStartXrefAbsIdx = tailOffset + (lastStartXrefMatch.index ?? tailText.length);
  if (!prevIsXrefStream) {
    const trWinStart = Math.max(0, lastStartXrefAbsIdx - 65536);
    const beforeStartXref = latin1Decoder.decode(originalBytes.subarray(trWinStart, lastStartXrefAbsIdx));
    const trailerHeaders = [...beforeStartXref.matchAll(/(?:^|[\r\n])\s*trailer\s*<</g)];
    if (trailerHeaders.length > 0) {
      const lastTrailerStart = trailerHeaders[trailerHeaders.length - 1].index!;
      const lastTrailerSlice = beforeStartXref.slice(lastTrailerStart);
      const sizeMatch = lastTrailerSlice.match(/\/Size\s+(\d+)/);
      if (sizeMatch) {
        prevTrailerSize = parseInt(sizeMatch[1], 10);
      }
      const infoMatch = lastTrailerSlice.match(/\/Info\s+(\d+\s+\d+\s+R)/);
      if (infoMatch) {
        infoLine = `/Info ${infoMatch[1]}\n`;
      }
    }
  } else {
    const sizeMatch = prevHeaderBeforeStream.match(/\/Size\s+(\d+)/);
    if (sizeMatch) {
      prevTrailerSize = parseInt(sizeMatch[1], 10);
    }
    if (pdfDoc.context.trailerInfo.Info instanceof PDFRef) {
      const ir = pdfDoc.context.trailerInfo.Info;
      infoLine = `/Info ${ir.objectNumber} ${ir.generationNumber} R\n`;
    }
  }
  const resolvedIdObj = pdfDoc.context.trailerInfo.ID
    ? pdfDoc.context.lookup(pdfDoc.context.trailerInfo.ID)
    : undefined;
  if (resolvedIdObj instanceof PDFArray) {
    const idBuf = new Uint8Array(resolvedIdObj.sizeInBytes());
    resolvedIdObj.copyBytesInto(idBuf, 0);
    idRawBytes = idBuf;
  }

  let maxObjNum = pdfDoc.context.largestObjectNumber;
  const objHeaderRegex = /(?:^|[\r\n])\s*(\d+)\s+\d+\s+obj\b/g;
  for (const m of tailText.matchAll(objHeaderRegex)) {
    const num = parseInt(m[1], 10);
    if (Number.isSafeInteger(num) && num < 10_000_000 && num > maxObjNum) {
      maxObjNum = num;
    }
  }
  if (Number.isSafeInteger(prevTrailerSize) && prevTrailerSize > 0 && prevTrailerSize - 1 > maxObjNum) {
    maxObjNum = prevTrailerSize - 1;
  }

  let nextObjNum = maxObjNum + 1;
  const allocRef = () => PDFRef.of(nextObjNum++, 0);

  const scratchDoc = await PDFDocument.create();
  const scratchStampRef = await createOfficialSpanishStamp(scratchDoc, {
    width: stampWidth,
    height: stampHeight,
    commonName: identity.commonName,
    nif: identity.nif,
    issuer: identity.issuerName,
    date: signDate,
    hashPreview: prelimHashHex,
    customRole: stampConfig.customRole?.trim(),
    customReason: effectiveReason,
    transformationMatrix,
  });

  await scratchDoc.save({ useObjectStreams: false });

  const scratchMap = new Map<number, PDFRef>();
  const reachableScratchNums: number[] = [];

  function collectScratchRefs(val: any) {
    if (!val) return;
    if (val instanceof PDFRef) {
      if (!scratchMap.has(val.objectNumber)) {
        scratchMap.set(val.objectNumber, allocRef());
        reachableScratchNums.push(val.objectNumber);
        const lookedUp = scratchDoc.context.lookup(val);
        collectScratchRefs(lookedUp);
      }
      return;
    }
    if (val instanceof PDFDict) {
      for (const [, entryVal] of val.entries()) collectScratchRefs(entryVal);
    } else if (val instanceof PDFArray) {
      for (let i = 0; i < val.size(); i++) collectScratchRefs(val.get(i));
    } else if (val instanceof PDFRawStream || val instanceof PDFStream) {
      collectScratchRefs(val.dict);
    }
  }

  collectScratchRefs(scratchStampRef);

  function remapScratchRefs(val: any): any {
    if (val instanceof PDFRef) {
      return scratchMap.get(val.objectNumber) || val;
    }
    if (val instanceof PDFDict) {
      for (const [k, v] of val.entries()) {
        val.set(k, remapScratchRefs(v));
      }
      return val;
    }
    if (val instanceof PDFArray) {
      for (let i = 0; i < val.size(); i++) {
        val.set(i, remapScratchRefs(val.get(i)));
      }
      return val;
    }
    if (val instanceof PDFRawStream || val instanceof PDFStream) {
      remapScratchRefs(val.dict);
      return val;
    }
    return val;
  }

  const incrementalObjects: Array<{ ref: PDFRef; obj: any }> = [];

  for (const oldNum of reachableScratchNums) {
    const newRef = scratchMap.get(oldNum)!;
    const rawObj = scratchDoc.context.lookup(PDFRef.of(oldNum, 0));
    remapScratchRefs(rawObj);
    incrementalObjects.push({ ref: newRef, obj: rawObj });
  }

  const mappedAppearanceRef = scratchMap.get(scratchStampRef.objectNumber)!;

  const sigDictRef = allocRef();
  const widgetRef = allocRef();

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
    Contents: PDFHexString.of('0'.repeat(hexCapacity)),
    Reason: PDFHexString.fromText(effectiveReason),
    M: PDFString.of(formatPdfDateWithOffset(signDate)),
    Name: PDFHexString.fromText(identity.commonName),
  });

  const widgetDict = pdfDoc.context.obj({
    Type: 'Annot',
    Subtype: 'Widget',
    FT: 'Sig',
    Rect: [stampX, stampY, stampX + rectWidth, stampY + rectHeight],
    V: sigDictRef,
    T: PDFString.of(`Signature_${Date.now()}_${nextObjNum}`),
    F: 132,
    P: targetPageRef,
    AP: pdfDoc.context.obj({ N: mappedAppearanceRef }),
  });

  incrementalObjects.push({ ref: sigDictRef, obj: sigDict });
  incrementalObjects.push({ ref: widgetRef, obj: widgetDict });

  const annotsEntry = targetPage.node.get(PDFName.of('Annots'));
  const resolvedAnnotsArr =
    annotsEntry instanceof PDFRef ? safeLookup(pdfDoc.context, annotsEntry, PDFArray) : null;
  if (annotsEntry instanceof PDFRef && resolvedAnnotsArr) {
    resolvedAnnotsArr.push(widgetRef);
    incrementalObjects.push({ ref: annotsEntry, obj: resolvedAnnotsArr });
  } else if (annotsEntry instanceof PDFArray) {
    annotsEntry.push(widgetRef);
    incrementalObjects.push({ ref: targetPageRef, obj: targetPage.node });
  } else {
    targetPage.node.set(PDFName.of('Annots'), pdfDoc.context.obj([widgetRef]));
    incrementalObjects.push({ ref: targetPageRef, obj: targetPage.node });
  }

  let rootRef: PDFRef | null = null;
  for (const [ref, obj] of pdfDoc.context.enumerateIndirectObjects()) {
    if (obj === pdfDoc.catalog) {
      rootRef = ref;
      break;
    }
  }
  if (!rootRef && pdfDoc.context.trailerInfo.Root instanceof PDFRef) {
    rootRef = pdfDoc.context.trailerInfo.Root;
  }
  if (!rootRef) {
    throw new Error('No se pudo localizar la referencia /Root en el PDF original.');
  }

  const acroFormEntry = pdfDoc.catalog.get(PDFName.of('AcroForm'));
  const resolvedAcroForm =
    acroFormEntry instanceof PDFRef ? safeLookup(pdfDoc.context, acroFormEntry, PDFDict) : acroFormEntry;
  if (acroFormEntry instanceof PDFRef && resolvedAcroForm instanceof PDFDict) {
    const curSigFlags = safeLookup(pdfDoc.context, resolvedAcroForm.get(PDFName.of('SigFlags')), PDFNumber);
    const sigFlagsChanged = !curSigFlags || curSigFlags.asNumber() !== 3;
    if (sigFlagsChanged) resolvedAcroForm.set(PDFName.of('SigFlags'), PDFNumber.of(3));
    const fieldsEntry = resolvedAcroForm.get(PDFName.of('Fields'));
    const resolvedFieldsArr =
      fieldsEntry instanceof PDFRef ? safeLookup(pdfDoc.context, fieldsEntry, PDFArray) : null;
    if (fieldsEntry instanceof PDFRef && resolvedFieldsArr) {
      resolvedFieldsArr.push(widgetRef);
      incrementalObjects.push({ ref: fieldsEntry, obj: resolvedFieldsArr });
      if (sigFlagsChanged) incrementalObjects.push({ ref: acroFormEntry, obj: resolvedAcroForm });
    } else if (fieldsEntry instanceof PDFArray) {
      fieldsEntry.push(widgetRef);
      incrementalObjects.push({ ref: acroFormEntry, obj: resolvedAcroForm });
    } else {
      resolvedAcroForm.set(PDFName.of('Fields'), pdfDoc.context.obj([widgetRef]));
      incrementalObjects.push({ ref: acroFormEntry, obj: resolvedAcroForm });
    }
  } else if (resolvedAcroForm instanceof PDFDict) {
    const curSigFlags = safeLookup(pdfDoc.context, resolvedAcroForm.get(PDFName.of('SigFlags')), PDFNumber);
    const sigFlagsChanged = !curSigFlags || curSigFlags.asNumber() !== 3;
    if (sigFlagsChanged) resolvedAcroForm.set(PDFName.of('SigFlags'), PDFNumber.of(3));
    const fieldsEntry = resolvedAcroForm.get(PDFName.of('Fields'));
    const resolvedFieldsArr =
      fieldsEntry instanceof PDFRef ? safeLookup(pdfDoc.context, fieldsEntry, PDFArray) : null;
    if (fieldsEntry instanceof PDFRef && resolvedFieldsArr) {
      resolvedFieldsArr.push(widgetRef);
      incrementalObjects.push({ ref: fieldsEntry, obj: resolvedFieldsArr });
      if (sigFlagsChanged) incrementalObjects.push({ ref: rootRef, obj: pdfDoc.catalog });
    } else if (fieldsEntry instanceof PDFArray) {
      fieldsEntry.push(widgetRef);
      incrementalObjects.push({ ref: rootRef, obj: pdfDoc.catalog });
    } else {
      resolvedAcroForm.set(PDFName.of('Fields'), pdfDoc.context.obj([widgetRef]));
      incrementalObjects.push({ ref: rootRef, obj: pdfDoc.catalog });
    }
  } else {
    const newAcroRef = allocRef();
    const newAcroDict = pdfDoc.context.obj({
      Fields: [widgetRef],
      SigFlags: 3,
    });
    pdfDoc.catalog.set(PDFName.of('AcroForm'), newAcroRef);
    incrementalObjects.push({ ref: newAcroRef, obj: newAcroDict });
    incrementalObjects.push({ ref: rootRef, obj: pdfDoc.catalog });
  }

  // Deduplicate by object number (keep latest) and sort ascending
  const dedupMap = new Map<number, { ref: PDFRef; obj: any }>();
  for (const item of incrementalObjects) {
    dedupMap.set(item.ref.objectNumber, item);
  }
  const uniqueIncrementalObjects = Array.from(dedupMap.values()).sort(
    (a, b) => a.ref.objectNumber - b.ref.objectNumber
  );

  const encoder = new TextEncoder();
  const chunks: Uint8Array[] = [originalBytes];
  let currentOffset = originalBytes.length;

  const pushBytes = (bytes: Uint8Array) => {
    chunks.push(bytes);
    currentOffset += bytes.length;
  };
  const pushStr = (str: string) => pushBytes(encoder.encode(str));

  if (
    originalBytes[originalBytes.length - 1] !== 0x0a &&
    originalBytes[originalBytes.length - 1] !== 0x0d
  ) {
    pushStr('\n');
  }

  const xrefOffsets = new Map<number, number>();

  for (const item of uniqueIncrementalObjects) {
    xrefOffsets.set(item.ref.objectNumber, currentOffset);
    pushStr(`${item.ref.objectNumber} ${item.ref.generationNumber} obj\n`);
    const objSize = item.obj.sizeInBytes();
    const objBuf = new Uint8Array(objSize);
    item.obj.copyBytesInto(objBuf, 0);
    pushBytes(objBuf);
    pushStr('\nendobj\n');
  }

  const emitIdEntry = () => {
    if (idRawBytes && idRawBytes.length > 0) {
      pushStr('/ID ');
      pushBytes(idRawBytes);
      pushStr('\n');
    }
  };

  if (prevIsXrefStream) {
    // ISO 32000-1 §7.5.8: Incremental update on an XRef-stream PDF MUST emit a /Type /XRef stream
    const xrefStreamRef = allocRef();
    const newXrefOffset = currentOffset;
    const entries = [
      ...uniqueIncrementalObjects.map((item) => ({
        objNum: item.ref.objectNumber,
        genNum: item.ref.generationNumber,
        offset: xrefOffsets.get(item.ref.objectNumber)!,
      })),
      {
        objNum: xrefStreamRef.objectNumber,
        genNum: xrefStreamRef.generationNumber,
        offset: newXrefOffset,
      },
    ];

    const indexArray: number[] = [];
    let eIdx = 0;
    while (eIdx < entries.length) {
      const firstNum = entries[eIdx].objNum;
      let endEIdx = eIdx;
      while (
        endEIdx + 1 < entries.length &&
        entries[endEIdx + 1].objNum === entries[endEIdx].objNum + 1
      ) {
        endEIdx++;
      }
      indexArray.push(firstNum, endEIdx - eIdx + 1);
      eIdx = endEIdx + 1;
    }

    const offsetBytes = newXrefOffset > 0xffffffff ? 6 : 4;
    const entryWidth = 1 + offsetBytes + 2;
    const xrefBytes = new Uint8Array(entries.length * entryWidth);
    for (let i = 0; i < entries.length; i++) {
      const base = i * entryWidth;
      const entry = entries[i];
      xrefBytes[base] = 1; // Type 1: uncompressed indirect object
      let offVal = entry.offset;
      for (let b = offsetBytes - 1; b >= 0; b--) {
        xrefBytes[base + 1 + b] = offVal % 256;
        offVal = Math.floor(offVal / 256);
      }
      xrefBytes[base + 1 + offsetBytes] = (entry.genNum >> 8) & 0xff;
      xrefBytes[base + 1 + offsetBytes + 1] = entry.genNum & 0xff;
    }

    const xrefDictHeader =
      `${xrefStreamRef.objectNumber} ${xrefStreamRef.generationNumber} obj\n` +
      `<<\n` +
      `/Type /XRef\n` +
      `/Size ${nextObjNum}\n` +
      `/W [1 ${offsetBytes} 2]\n` +
      `/Index [${indexArray.join(' ')}]\n` +
      `/Length ${xrefBytes.length}\n` +
      `/Root ${rootRef.objectNumber} ${rootRef.generationNumber} R\n` +
      `/Prev ${prevXrefOffset}\n` +
      `${infoLine}`;
    pushStr(xrefDictHeader);
    emitIdEntry();
    pushStr(`>>\nstream\n`);
    pushBytes(xrefBytes);
    pushStr(`\nendstream\nendobj\nstartxref\n${newXrefOffset}\n%%EOF\n`);
  } else {
    const newXrefOffset = currentOffset;
    pushStr('xref\n');

    let idx = 0;
    while (idx < uniqueIncrementalObjects.length) {
      const startObjNum = uniqueIncrementalObjects[idx].ref.objectNumber;
      let endIdx = idx;
      while (
        endIdx + 1 < uniqueIncrementalObjects.length &&
        uniqueIncrementalObjects[endIdx + 1].ref.objectNumber ===
          uniqueIncrementalObjects[endIdx].ref.objectNumber + 1
      ) {
        endIdx++;
      }
      const count = endIdx - idx + 1;
      pushStr(`${startObjNum} ${count}\n`);
      for (let k = idx; k <= endIdx; k++) {
        const objNum = uniqueIncrementalObjects[k].ref.objectNumber;
        const genNum = uniqueIncrementalObjects[k].ref.generationNumber;
        const offset = xrefOffsets.get(objNum)!;
        const entry = `${String(offset).padStart(10, '0')} ${String(genNum).padStart(5, '0')} n \n`;
        pushStr(entry);
      }
      idx = endIdx + 1;
    }

    pushStr(`trailer\n<<\n/Size ${nextObjNum}\n/Root ${rootRef.objectNumber} ${rootRef.generationNumber} R\n/Prev ${prevXrefOffset}\n${infoLine}`);
    emitIdEntry();
    pushStr(`>>\nstartxref\n${newXrefOffset}\n%%EOF\n`);
  }

  const finalBuffer = new Uint8Array(currentOffset);
  let writePos = 0;
  for (const chunk of chunks) {
    finalBuffer.set(chunk, writePos);
    writePos += chunk.length;
  }

  return finalBuffer;
}

async function extractPkcs12Identity(
  p12Buffer: ArrayBuffer,
  password: string
): Promise<ExtractedIdentity> {
  const { certs, certDers, privateKey: privateKeyForge, integrity } = await parseUniversalPkcs12(
    p12Buffer,
    password
  );

  if (!privateKeyForge) {
    throw new Error('El archivo no contiene clave privada (.p12/.pfx exportado sin clave privada).');
  }

  if (certs.length === 0) {
    throw new Error('No se encontraron certificados X.509 en el archivo .p12/.pfx.');
  }

  // E13: Match the exact certificate whose public key modulus equals the private key modulus
  const matchingCert = certs.find((c) => {
    try {
      const pub = c.publicKey as forge.pki.rsa.PublicKey;
      return Boolean(pub?.n && privateKeyForge?.n && pub.n.compareTo(privateKeyForge.n) === 0);
    } catch {
      return false;
    }
  });

  if (!matchingCert) {
    throw new Error('CERTIFICATE_KEY_MISMATCH: La clave privada extraída no coincide con ningún certificado en el archivo .p12.');
  }
  const signerCert = matchingCert;

  const resolveRawDer = (cert: forge.pki.Certificate, fallbackIdx?: number): Uint8Array => {
    const mapped = getCertificateRawDer(cert);
    if (mapped) return mapped;
    if (fallbackIdx !== undefined && certDers?.[fallbackIdx]) return certDers[fallbackIdx];
    const certDerStr = forge.asn1.toDer(forge.pki.certificateToAsn1(cert)).getBytes();
    const out = new Uint8Array(certDerStr.length);
    for (let i = 0; i < certDerStr.length; i++) out[i] = certDerStr.charCodeAt(i);
    return out;
  };

  const signerIdx = certs.indexOf(signerCert);
  const signerCertDer = resolveRawDer(signerCert, signerIdx >= 0 ? signerIdx : 0);

  const uniqueCertDers: Uint8Array[] = [];
  const seenDerKeys = new Set<string>();
  const toDerKey = (u8: Uint8Array): string => {
    let key = '';
    for (let i = 0; i < u8.length; i++) key += String.fromCharCode(u8[i]);
    return key;
  };
  const pushCertDer = (der: Uint8Array) => {
    const key = toDerKey(der);
    if (!seenDerKeys.has(key)) {
      seenDerKeys.add(key);
      uniqueCertDers.push(der);
    }
  };
  pushCertDer(signerCertDer);
  for (let i = 0; i < certs.length; i++) {
    pushCertDer(resolveRawDer(certs[i], i));
  }
  if (Array.isArray(certDers)) {
    for (const der of certDers) {
      if (der && der.length > 0) pushCertDer(der);
    }
  }

  const cnAttr = signerCert.subject.getField('CN');
  const commonName = cnAttr ? decodeForgeAttributeValue(cnAttr) : 'Titular de Certificado Digital';

  const extractedTaxId = extractSpanishTaxIdFromSubject(signerCert, commonName);
  const nif = extractedTaxId || 'Verificado en Certificado';

  const issuerCn = signerCert.issuer.getField('CN') || signerCert.issuer.getField('O');
  const issuerName = issuerCn ? decodeForgeAttributeValue(issuerCn) : 'FNMT-RCM / Autoridad de Certificación';

  return {
    privateKeyForge,
    signerCertForge: signerCert,
    certChainForge: certs,
    signerCertDer,
    certDers: uniqueCertDers,
    commonName,
    nif,
    issuerName,
    notBefore: signerCert.validity.notBefore,
    notAfter: signerCert.validity.notAfter,
    integrity,
  };
}

async function createOfficialSpanishStamp(
  pdfDoc: PDFDocument,
  opts: {
    width: number;
    height: number;
    commonName: string;
    nif: string;
    issuer: string;
    date: Date;
    hashPreview: string;
    customRole?: string;
    customReason?: string;
    transformationMatrix?: [number, number, number, number, number, number];
  }
) {
  const fontBold = await pdfDoc.embedFont(StandardFonts.HelveticaBold);
  const fontRegular = await pdfDoc.embedFont(StandardFonts.Helvetica);

  const tempPage = pdfDoc.addPage([opts.width, opts.height]);

  tempPage.drawRectangle({
    x: 1,
    y: 1,
    width: opts.width - 2,
    height: opts.height - 2,
    color: rgb(0.97, 0.98, 1.0),
    borderColor: rgb(0.12, 0.23, 0.54),
    borderWidth: 1.2,
  });

  tempPage.drawRectangle({
    x: 1,
    y: 1,
    width: 4,
    height: opts.height - 2,
    color: rgb(0.12, 0.23, 0.54),
  });

  const dateStr = opts.date.toLocaleString('es-ES', {
    timeZone: 'Europe/Madrid',
    day: '2-digit',
    month: '2-digit',
    year: 'numeric',
    hour: '2-digit',
    minute: '2-digit',
    second: '2-digit',
    timeZoneName: 'short',
  });

  const cleanText = (str: string, maxLen: number) =>
    str
      .normalize('NFC')
      .replace(/\u20AC/g, 'EUR')
      .replace(/[\u00A0\u202F]/g, ' ')
      .replace(/[\u2013\u2014]/g, '-')
      .replace(/[\u2018\u2019]/g, "'")
      .replace(/[\u201C\u201D]/g, '"')
      .replace(/[^\x20-\x7E\xA0-\xFF]/g, '')
      .slice(0, maxLen);

  const drawFittedText = (
    text: string,
    x: number,
    y: number,
    baseSize: number,
    font: any,
    color: ReturnType<typeof rgb>
  ) => {
    const availW = Math.max(40, opts.width - x - 6);
    const measured = font.widthOfTextAtSize(text, baseSize);
    const size = measured > availW ? Math.max(3.2, baseSize * (availW / measured)) : baseSize;
    tempPage.drawText(text, { x, y, size, font, color });
  };

  drawFittedText('DOCUMENTO FIRMADO DIGITALMENTE', 10, opts.height - 13, 7, fontBold, rgb(0.12, 0.23, 0.54));

  drawFittedText(`Firmante: ${cleanText(opts.commonName, 58)}`, 10, opts.height - 25, 6.5, fontBold, rgb(0.1, 0.1, 0.1));

  const thirdLine = opts.customRole
    ? `NIF/CIF: ${cleanText(opts.nif, 20)} | Cargo/Entidad: ${cleanText(opts.customRole, 35)}`
    : `NIF/CIF: ${cleanText(opts.nif, 20)} | Emisor: ${cleanText(opts.issuer, 36)}`;

  drawFittedText(thirdLine, 10, opts.height - 36, 6, fontRegular, rgb(0.2, 0.2, 0.2));

  drawFittedText(`Fecha local (sin TSA): ${cleanText(dateStr, 40)}`, 10, opts.height - 47, 6, fontRegular, rgb(0.2, 0.2, 0.2));

  drawFittedText(`Huella SHA-256: ${opts.hashPreview}...`, 10, opts.height - 58, 5.5, fontRegular, rgb(0.35, 0.35, 0.35));

  const bottomLine =
    opts.customReason || 'Firma digital conforme a eIDAS y Ley 6/2020';

  drawFittedText(cleanText(bottomLine, 56), 10, 6, 5, fontRegular, rgb(0.3, 0.3, 0.3));

  const embeddedPage = await pdfDoc.embedPage(tempPage, undefined, opts.transformationMatrix);
  pdfDoc.removePage(pdfDoc.getPageCount() - 1);
  return embeddedPage.ref;
}

async function signPdfBufferInPlace(
  pdfBytes: Uint8Array,
  identity: ExtractedIdentity,
  signDate: Date,
  hexCapacity: number
): Promise<Uint8Array> {
  const decoder = new TextDecoder('latin1');
  const encoder = new TextEncoder();

  const byteRangePattern = '/ByteRange [ 0 1000000000 1000000000 1000000000 ]';
  const altByteRangePattern = '/ByteRange [0 1000000000 1000000000 1000000000]';
  const zerosTarget = `<${'0'.repeat(hexCapacity)}>`;

  const locateMarkers = (windowStart: number): { brIndex: number; contentsStart: number; activePattern: string } | null => {
    const sliceStr = decoder.decode(windowStart === 0 ? pdfBytes : pdfBytes.subarray(windowStart));
    let localBr = sliceStr.lastIndexOf(byteRangePattern);
    let activePattern = byteRangePattern;
    if (localBr === -1) {
      localBr = sliceStr.lastIndexOf(altByteRangePattern);
      activePattern = altByteRangePattern;
    }
    if (localBr === -1) return null;
    const localContents = sliceStr.indexOf(zerosTarget, localBr);
    if (localContents === -1) return null;
    return {
      brIndex: windowStart + localBr,
      contentsStart: windowStart + localContents,
      activePattern,
    };
  };

  const tailWindowStart = Math.max(0, pdfBytes.length - Math.max(hexCapacity + 65536, 262144));
  const markers = locateMarkers(tailWindowStart) || (tailWindowStart > 0 ? locateMarkers(0) : null);
  if (!markers) {
    throw new Error('No se pudo localizar el marcador /ByteRange o /Contents en el binario PDF.');
  }

  const { brIndex, contentsStart, activePattern } = markers;
  const contentsEnd = contentsStart + zerosTarget.length;

  const offset1 = contentsStart;
  const offset2 = contentsEnd;
  const length2 = pdfBytes.length - offset2;

  const newByteRangeStr = `/ByteRange [0 ${String(offset1)} ${String(offset2)} ${String(length2)}]`;
  if (newByteRangeStr.length > activePattern.length) {
    throw new Error('El tamaño del ByteRange excede el espacio reservado.');
  }
  const paddedByteRangeStr = newByteRangeStr.padEnd(activePattern.length, ' ');

  const brBytes = encoder.encode(paddedByteRangeStr);
  pdfBytes.set(brBytes, brIndex);

  const part1 = pdfBytes.subarray(0, offset1);
  const part2 = pdfBytes.subarray(offset2);
  let precomputedContentDigest: Uint8Array | undefined;
  let precomputedCertDigest: Uint8Array | undefined;
  if (typeof crypto !== 'undefined' && crypto.subtle) {
    const signedConcat = new Uint8Array(part1.length + part2.length);
    signedConcat.set(part1, 0);
    signedConcat.set(part2, part1.length);
    precomputedContentDigest = new Uint8Array(await crypto.subtle.digest('SHA-256', signedConcat));
    if (identity.signerCertDer && identity.signerCertDer.length > 0) {
      const certCopy = new Uint8Array(identity.signerCertDer.length);
      certCopy.set(identity.signerCertDer);
      precomputedCertDigest = new Uint8Array(await crypto.subtle.digest('SHA-256', certCopy));
    }
  }

  const cmsDerHex = buildPAdESDetachedCmsHex(
    identity,
    part1,
    part2,
    signDate,
    precomputedContentDigest,
    precomputedCertDigest
  );

  if (cmsDerHex.length > hexCapacity) {
    throw new Error(
      `El tamaño de la firma (${cmsDerHex.length} hex chars) supera el espacio reservado (${hexCapacity}).`
    );
  }

  const paddedHex = cmsDerHex.padEnd(hexCapacity, '0');
  const hexBytes = encoder.encode(paddedHex);
  pdfBytes.set(hexBytes, contentsStart + 1);

  return pdfBytes;
}

/**
 * Normalizes a hexadecimal certificate serialNumber into positive ASN.1 DER INTEGER value bytes:
 * pads odd hex length, converts to raw bytes, and prepends 0x00 if the MSB is set (>= 0x80).
 */
function encodePositiveDerIntegerBytes(hexSerial: string): string {
  let cleanHex = (hexSerial || '').replace(/[^0-9a-fA-F]/g, '');
  if (!cleanHex) {
    return '\x00';
  }
  if (cleanHex.length % 2 === 1) {
    cleanHex = '0' + cleanHex;
  }
  let rawBytes = forge.util.hexToBytes(cleanHex);
  if (rawBytes.length === 0) {
    return '\x00';
  }
  while (rawBytes.length > 1 && rawBytes.charCodeAt(0) === 0x00) {
    rawBytes = rawBytes.slice(1);
  }
  if ((rawBytes.charCodeAt(0) & 0x80) !== 0) {
    return '\x00' + rawBytes;
  }
  return rawBytes;
}

function derBinToU8(bin: string): Uint8Array {
  const out = new Uint8Array(bin.length);
  for (let i = 0; i < bin.length; i++) {
    out[i] = bin.charCodeAt(i) & 0xff;
  }
  return out;
}

function derEncodeLen(len: number): Uint8Array {
  if (len < 128) return Uint8Array.from([len]);
  if (len <= 0xff) return Uint8Array.from([0x81, len]);
  if (len <= 0xffff) return Uint8Array.from([0x82, (len >> 8) & 0xff, len & 0xff]);
  if (len <= 0xffffff) {
    return Uint8Array.from([0x83, (len >> 16) & 0xff, (len >> 8) & 0xff, len & 0xff]);
  }
  return Uint8Array.from([
    0x84,
    (len >>> 24) & 0xff,
    (len >> 16) & 0xff,
    (len >> 8) & 0xff,
    len & 0xff,
  ]);
}

function derConcat(...parts: Uint8Array[]): Uint8Array {
  let total = 0;
  for (const p of parts) total += p.length;
  const out = new Uint8Array(total);
  let pos = 0;
  for (const p of parts) {
    out.set(p, pos);
    pos += p.length;
  }
  return out;
}

function derWrap(tag: number, content: Uint8Array): Uint8Array {
  const lenBytes = derEncodeLen(content.length);
  const out = new Uint8Array(1 + lenBytes.length + content.length);
  out[0] = tag;
  out.set(lenBytes, 1);
  out.set(content, 1 + lenBytes.length);
  return out;
}

function compareDerOctets(a: Uint8Array, b: Uint8Array): number {
  const minLen = Math.min(a.length, b.length);
  for (let i = 0; i < minLen; i++) {
    if (a[i] !== b[i]) return a[i] - b[i];
  }
  return a.length - b.length;
}

function updateMdChunked(md: forge.md.MessageDigest, input: string | Uint8Array): void {
  if (typeof input === 'string') {
    md.update(input, 'raw');
    return;
  }
  const CHUNK = 8192;
  for (let i = 0; i < input.length; i += CHUNK) {
    const sub = input.subarray(i, Math.min(i + CHUNK, input.length));
    md.update(String.fromCharCode(...sub), 'raw');
  }
}

function readDerElementAt(
  buf: Uint8Array,
  offset: number
): { tag: number; start: number; end: number } | null {
  if (offset < 0 || offset >= buf.length) return null;
  let pos = offset;
  const tag = buf[pos++];
  if ((tag & 0x1f) === 0x1f) {
    while (pos < buf.length && (buf[pos++] & 0x80) !== 0) {
      // Advance multi-byte identifier tag
    }
  }
  if (pos >= buf.length) return null;
  const firstLen = buf[pos++];
  if ((firstLen & 0x80) !== 0) {
    const octets = firstLen & 0x7f;
    if (octets === 0 || pos + octets > buf.length) return null;
    let len = 0;
    for (let i = 0; i < octets; i++) {
      len = len * 256 + buf[pos++];
    }
    const end = pos + len;
    if (end > buf.length) return null;
    return { tag, start: pos, end };
  }
  const end = pos + firstLen;
  if (end > buf.length) return null;
  return { tag, start: pos, end };
}

function sliceTbsIssuerAndSerial(
  certDer: Uint8Array
): { issuerTlv: Uint8Array; serialTlv: Uint8Array } | null {
  const outer = readDerElementAt(certDer, 0);
  if (!outer || outer.tag !== 0x30) return null;
  const tbs = readDerElementAt(certDer, outer.start);
  if (!tbs || tbs.tag !== 0x30) return null;
  const c0 = readDerElementAt(certDer, tbs.start);
  if (!c0) return null;

  const serialOffset = c0.tag === 0xa0 ? c0.end : tbs.start;
  const serialElem = readDerElementAt(certDer, serialOffset);
  if (!serialElem || serialElem.tag !== 0x02 || serialElem.end <= serialElem.start) return null;

  const sigAlgElem = readDerElementAt(certDer, serialElem.end);
  if (!sigAlgElem) return null;

  const issuerOffset = sigAlgElem.end;
  const issuerElem = readDerElementAt(certDer, issuerOffset);
  if (!issuerElem || issuerElem.tag !== 0x30) return null;

  // RFC 5652 §10.2.4: preserve exact TBSCertificate.issuer & TBSCertificate.serialNumber TLVs verbatim
  return {
    issuerTlv: certDer.subarray(issuerOffset, issuerElem.end),
    serialTlv: certDer.subarray(serialOffset, serialElem.end),
  };
}

function u8ToUpperHex(bytes: Uint8Array): string {
  const hexChars: string[] = new Array(bytes.length);
  for (let i = 0; i < bytes.length; i++) {
    hexChars[i] = bytes[i].toString(16).padStart(2, '0').toUpperCase();
  }
  return hexChars.join('');
}

function buildPAdESDetachedCmsHex(
  identity: ExtractedIdentity,
  part1Bytes: string | Uint8Array,
  part2Bytes: string | Uint8Array,
  _signDate?: Date,
  precomputedContentDigest?: Uint8Array,
  precomputedCertDigest?: Uint8Array
): string {
  // 1. Resolve raw DER bytes for signer cert and chain without re-serializing original certs when preserved
  const signerCertDer =
    identity.signerCertDer && identity.signerCertDer.length > 0
      ? identity.signerCertDer
      : derBinToU8(forge.asn1.toDer(forge.pki.certificateToAsn1(identity.signerCertForge)).getBytes());

  const candidateCertDers: Uint8Array[] = [signerCertDer];
  if (identity.certDers && identity.certDers.length > 0) {
    candidateCertDers.push(...identity.certDers);
  } else if (Array.isArray(identity.certChainForge)) {
    for (const c of identity.certChainForge) {
      if (!c || c === identity.signerCertForge) continue;
      candidateCertDers.push(
        derBinToU8(forge.asn1.toDer(forge.pki.certificateToAsn1(c)).getBytes())
      );
    }
  }

  const seenCertKeys = new Set<string>();
  const uniqueCertDers: Uint8Array[] = [];
  for (const certDer of candidateCertDers) {
    if (!certDer || certDer.length === 0) continue;
    let key = '';
    for (let i = 0; i < certDer.length; i++) key += String.fromCharCode(certDer[i]);
    if (seenCertKeys.has(key)) continue;
    seenCertKeys.add(key);
    uniqueCertDers.push(certDer);
  }

  // 2. Compute messageDigest (chunked over ByteRange slices) & ESSCertIDv2 hash (over exact raw DER cert)
  let contentDigestBytes: Uint8Array;
  if (precomputedContentDigest && precomputedContentDigest.length === 32) {
    contentDigestBytes = precomputedContentDigest;
  } else {
    const contentMd = forge.md.sha256.create();
    updateMdChunked(contentMd, part1Bytes);
    updateMdChunked(contentMd, part2Bytes);
    contentDigestBytes = derBinToU8(contentMd.digest().getBytes());
  }

  let certDigestBytes: Uint8Array;
  if (precomputedCertDigest && precomputedCertDigest.length === 32) {
    certDigestBytes = precomputedCertDigest;
  } else {
    const certMd = forge.md.sha256.create();
    updateMdChunked(certMd, signerCertDer);
    certDigestBytes = derBinToU8(certMd.digest().getBytes());
  }

  // 3. Build DER-encoded CMS OIDs and AlgorithmIdentifiers
  const oidData = derWrap(0x06, derBinToU8(forge.asn1.oidToDer(forge.pki.oids.data).getBytes()));
  const oidSignedData = derWrap(
    0x06,
    derBinToU8(forge.asn1.oidToDer(forge.pki.oids.signedData).getBytes())
  );
  const oidSha256 = derWrap(
    0x06,
    derBinToU8(forge.asn1.oidToDer(forge.pki.oids.sha256).getBytes())
  );
  const oidContentType = derWrap(
    0x06,
    derBinToU8(forge.asn1.oidToDer(forge.pki.oids.contentType).getBytes())
  );
  const oidMessageDigest = derWrap(
    0x06,
    derBinToU8(forge.asn1.oidToDer(forge.pki.oids.messageDigest).getBytes())
  );
  const oidSigningCertV2 = derWrap(
    0x06,
    derBinToU8(forge.asn1.oidToDer('1.2.840.113549.1.9.16.2.47').getBytes())
  );
  const oidRsaEnc = derWrap(
    0x06,
    derBinToU8(forge.asn1.oidToDer(forge.pki.oids.rsaEncryption).getBytes())
  );
  const derNull = Uint8Array.from([0x05, 0x00]);
  const sha256AlgId = derWrap(0x30, derConcat(oidSha256, derNull));
  const rsaAlgId = derWrap(0x30, derConcat(oidRsaEnc, derNull));

  // 4. Construct PAdES-B-B signedAttrs (contentType, messageDigest, signingCertificateV2; no id-signingTime)
  const attrContentType = derWrap(0x30, derConcat(oidContentType, derWrap(0x31, oidData)));
  const attrMessageDigest = derWrap(
    0x30,
    derConcat(oidMessageDigest, derWrap(0x31, derWrap(0x04, contentDigestBytes)))
  );
  const essCertIdV2 = derWrap(0x30, derWrap(0x04, certDigestBytes));
  const signingCertificateV2 = derWrap(0x30, derWrap(0x30, essCertIdV2));
  const attrSigningCertV2 = derWrap(
    0x30,
    derConcat(oidSigningCertV2, derWrap(0x31, signingCertificateV2))
  );

  const sortedAttrs = [attrContentType, attrMessageDigest, attrSigningCertV2].sort(
    compareDerOctets
  );
  const attrsContent = derConcat(...sortedAttrs);

  // 5. Sign DER SET OF Attribute (0x31) ONCE with signer's RSA private key
  const attrsSetForSigning = derWrap(0x31, attrsContent);
  const sigMd = forge.md.sha256.create();
  updateMdChunked(sigMd, attrsSetForSigning);
  const signatureBytes = derBinToU8(identity.privateKeyForge.sign(sigMd));

  // 6. Slice exact TBSCertificate.issuer & TBSCertificate.serialNumber bytes per RFC 5652 §10.2.4
  const slicedIds = sliceTbsIssuerAndSerial(signerCertDer);
  const issuerTlv =
    slicedIds?.issuerTlv ||
    derBinToU8(
      forge.asn1
        .toDer(forge.pki.distinguishedNameToAsn1({ attributes: identity.signerCertForge.issuer.attributes }))
        .getBytes()
    );
  const expectedSerialBytes = derBinToU8(
    encodePositiveDerIntegerBytes(identity.signerCertForge.serialNumber)
  );
  const serialTlv = slicedIds?.serialTlv || derWrap(0x02, expectedSerialBytes);

  // 7. Assemble SignerInfo, SignedData (embedding verbatim raw cert DERs), and ContentInfo
  const versionOne = derWrap(0x02, Uint8Array.from([1]));
  const issuerAndSerial = derWrap(0x30, derConcat(issuerTlv, serialTlv));
  const signedAttrsImplicit = derWrap(0xa0, attrsContent);
  const signerInfo = derWrap(
    0x30,
    derConcat(
      versionOne,
      issuerAndSerial,
      sha256AlgId,
      signedAttrsImplicit,
      rsaAlgId,
      derWrap(0x04, signatureBytes)
    )
  );

  const certsField = derWrap(0xa0, derConcat(...uniqueCertDers));
  const signedData = derWrap(
    0x30,
    derConcat(
      versionOne,
      derWrap(0x31, sha256AlgId),
      derWrap(0x30, oidData),
      certsField,
      derWrap(0x31, signerInfo)
    )
  );
  const contentInfo = derWrap(0x30, derConcat(oidSignedData, derWrap(0xa0, signedData)));

  return u8ToUpperHex(contentInfo);
}
