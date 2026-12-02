# FirmarPDFCertificado.com 🇪🇸

<div align="center">

> **El firmador de PDF con certificado digital en el navegador más rápido, privado y gratuito de España.**  
> Firma tus documentos con certificado FNMT, DNIe o cualquier archivo `.p12` / `.pfx` sin instalar AutoFirma, sin Java y 100% en local.

[![Sitio Web](https://img.shields.io/badge/Sitio%20Oficial-firmarpdfcertificado.com-blue?style=for-the-badge&logo=cloudflarepages&logoColor=white)](https://firmarpdfcertificado.com)
[![Privacidad](https://img.shields.io/badge/Privacidad-100%25%20Local%20(RAM)-brightgreen?style=for-the-badge)](https://firmarpdfcertificado.com)
[![Estándar Legal](https://img.shields.io/badge/Estándar-eIDAS%20PAdES--B--B-orange?style=for-the-badge)](https://firmarpdfcertificado.com)
[![RGPD](https://img.shields.io/badge/Cumplimiento-RGPD%20%2F%20GDPR-purple?style=for-the-badge)](https://firmarpdfcertificado.com)

<br/>

👉 **Acceder a la Herramienta:** [**https://firmarpdfcertificado.com**](https://firmarpdfcertificado.com)

</div>

---

## ⚡ Arquitectura Estática y Flujo Local en el Navegador (Astro + Cloudflare Pages)

**Sin backend propio de procesamiento:** El sitio se compila de forma estática con **Astro** y se sirve desde **Cloudflare Pages** (sin APIs ni Workers de subida de archivos; el beacon automático de Cloudflare Web Analytics está desactivado). Al cargar cualquier página se realizan peticiones HTTP GET estándar para descargar HTML, CSS y scripts estáticos (donde Cloudflare Pages puede registrar metadatos de red como la IP); una vez cargado, el procesamiento ocurre **100% en local dentro del navegador** mediante Web Crypto API, `pdf-lib` y Web Workers:

```mermaid
flowchart LR
    A["📄 Documento PDF Original"] --> B["🔐 Motor Criptográfico en RAM<br/>(WebCrypto + node-forge + pako + pdf-lib)"]
    C["🪪 Certificado Digital<br/>(.p12 / .pfx / FNMT / DNIe)"] --> B
    B -->|"Digest SHA-256 + PKCS#7 Detached"| D["✍️ Estampado y Firma PAdES<br/>(Inyección /ByteRange en pdf-lib)"]
    D --> E["📥 PDF Firmado Descargado<br/>(Firma avanzada PAdES-B-B / eIDAS)"]

    style B fill:#eff6ff,stroke:#3b82f6,stroke-width:2px
    style D fill:#f0fdf4,stroke:#22c55e,stroke-width:2px
    style E fill:#fdf2f8,stroke:#ec4899,stroke-width:2px
```

---

## 🥊 Comparativa: ¿Por qué FirmarPDFCertificado?

| Característica | AutoFirma (Aplicación Oficial) | Firmadores en la Nube (SaaS) | FirmarPDFCertificado.com |
| :--- | :---: | :---: | :---: |
| **Privacidad de Documentos** | Local en tu PC | ❌ Sube tus PDFs a servidores externos | **✅ 100% local en navegador (Solo RAM, sin backend propio)** |
| **Protección Clave Privada** | Almacén del SO | ❌ Riesgo de filtración en la red | **✅ La clave privada no se sube (Web Worker local)** |
| **Instalación de Software** | ⚠️ Requiere Java y permisos de administrador | Ninguna | **✅ Cero instalación (Sitio estático Astro en el navegador)** |
| **Compatibilidad Móvil** | ❌ No compatible con iOS/Android | Sí | **✅ iPhone, Android, Mac, Windows, Linux** |
| **Validez Jurídica** | PAdES Oficial | Variable / Simple | **✅ PAdES-B-B (ETSI EN 319 142-1)** |
| **Precio / Límites** | Gratuito | Planes de pago / Límite de firmas | **✅ 100% Gratuito y sin límites de uso** |

---

## 🚀 Características Principales

- **Sitio estático Astro + Cloudflare Pages (Sin backend propio):** Sin servidores de procesamiento ni almacenamiento de documentos; al abrir la web únicamente se descargan recursos estáticos, y tras la carga la firma no realiza peticiones POST ni de subida.
- **100% en el Navegador (RAM & Web Workers):** El archivo PDF, el certificado `.p12/.pfx` y la contraseña se procesan localmente en tu dispositivo conforme al **RGPD** y al **Reglamento eIDAS (UE 910/2014)**.
- **Firma Electrónica Avanzada PAdES-B-B (eIDAS Art. 25 / Ley 6/2020):** Genera firmas criptográficas avanzadas **PAdES-B-B (ETSI EN 319 142-1)** con `signingCertificateV2` y huella SHA-256 compatibles con la mayoría de trámites administrativos y privados cuando se emplean certificados software `.p12/.pfx` (no sustituye a una firma cualificada en dispositivo QSCD como un DNIe físico ni añade sello TSA PAdES-B-T/LTV si un procedimiento específico lo exige).
- **Sin AutoFirma ni Java:** Olvídate de dependencias pesadas, bloqueos de puertos locales y errores típicos de configuración en macOS y Windows.
- **Validador Criptográfico Integrado:** Inspecciona y verifica firmas existentes en cualquier PDF con lectura de metadatos X.509 (NIF/NIE del emisor, fecha de firma, integridad de bytes, coincidencia `SID` y autoridad de certificación emisora).
- **Multiplataforma:** Compatible con todos los navegadores modernos (Chrome, Safari, Firefox, Edge en Windows, macOS, Linux, iOS y Android).

---

## 📁 Tipos de Certificados Compatibles

```text
┌────────────────────────────────────────────────────────────────────────┐
│                     CERTIFICADOS DIGITALES COMPATIBLES                 │
├────────────────────────────┬───────────────────────────────────────────┤
│ FNMT-RCM                   │ Personas Físicas, Representante, Empleado │
│ DNI Electrónico (DNIe)     │ Exportación PKCS#12 (.p12 / .pfx)         │
│ Camerfirma                 │ Certificados corporativos y cualificados  │
│ Izenpe / ACCV / CATCert    │ Autoridades de Certificación Autonómicas  │
│ Formatos Criptográficos    │ RSA 2048/4096-bit, ECDSA, RFC 9879 PBMAC1 │
└────────────────────────────┴───────────────────────────────────────────┘
```

---

## 🔒 Seguridad Verificable, CSP Estricta y Procedencia CI (Stage 1 + Stage 2)

1. **Aislamiento de herramientas (`ToolLayout.astro`):** Las 14 rutas de firma, validación, comprobación y desbloqueo de PDF cargan un layout dedicado **sin Google Analytics**, **sin cookies analíticas** ni telemetría de eventos (`trackEvent`).
2. **Cabecera HTTP `Content-Security-Policy` coercitiva:** Todas las rutas protegidas de herramientas aplican en `public/_headers` una CSP estricta (`default-src 'self'; script-src 'self' 'wasm-unsafe-eval'` + hashes SHA-256 explícitos, `object-src 'none'`, `base-uri 'self'`, `form-action 'none'`), sin `'unsafe-inline'`, sin `'unsafe-eval'` y sin dominios de terceros ni CDN externos.
3. **Compilación auditada en CI, higiene de cadena de suministro y SLSA Build Level 2:** El workflow [`.github/workflows/ci-build-and-attest.yml`](.github/workflows/ci-build-and-attest.yml) (acciones fijadas por commit SHA de 40 caracteres + actualizaciones semanales vía [`.github/dependabot.yml`](.github/dependabot.yml)) audita las 3 únicas dependencias de producción (`node-forge`, `pdf-lib`, `pako`; sin `PKI.js`) mediante `npm audit --omit=dev --audit-level=high`, genera un SBOM CycloneDX (`firmarpdfcertificado-sbom.cdx.json`), compila `dist/`, ejecuta suites deterministas (RFC 9879, `pyHanko` ETSI EN 319 102-1, OpenSSL CMS, verificación CSP 1:1 y prueba real en Chromium sin exfiltración ni red mediante `context.setOffline(true)` en [`scripts/test-network-exfiltration.cjs`](scripts/test-network-exfiltration.cjs)) y emite atestaciones **SLSA Build Level 2** (`actions/attest-build-provenance`).
4. **Manifiesto SHA-256, verificación en producción y endpoints para agentes/auditores:**
   - Manifiesto de compilación: [`https://firmarpdfcertificado.com/.well-known/runtime-manifest.json`](https://firmarpdfcertificado.com/.well-known/runtime-manifest.json) (`commitSha`, `ciBuilt`, `ciRunUrl` y SHA-256 de las 14 rutas, `/_astro/*` y `_headers`)
   - Verificador independiente post-despliegue: `node scripts/verify-live-deployment.cjs --require-ci`
   - Divulgación RFC 9116: [`https://firmarpdfcertificado.com/.well-known/security.txt`](https://firmarpdfcertificado.com/.well-known/security.txt)
   - Especificación para agentes IA: [`https://firmarpdfcertificado.com/llms.txt`](https://firmarpdfcertificado.com/llms.txt)
5. **Pruebas deterministas y validación cruzada:** Suite automatizada en CI que contrasta contenedores PKCS#12 frente a los vectores IETF RFC 9879, firmas PAdES frente a `pyHanko` (ETSI EN 319 102-1) y OpenSSL CMS, aislamiento en navegador Chromium (`scripts/test-network-exfiltration.cjs`) y aserciones de CSP y saneamiento DOM-XSS.

---

## 📄 Código Fuente Público

© [FirmarPDFCertificado.com](https://firmarpdfcertificado.com) — Código fuente público en GitHub para inspección técnica.
