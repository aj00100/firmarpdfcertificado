# AGENTS.md — Repository Engineering & Security Rules (`firmarpdfcertificado`)

## Security Boundary & Analytics Policy

- **Protected Tool Routes (14 pages):** All document, certificate, and credential tools (`/`, `/firmar-*`, `/cofirmar-*`, `/poner-sello-*`, `/validar-firma-*`, `/comprobar-validez-*`, `/quitar-firma-*`, `/verificador-qr-*`) MUST use `src/layouts/ToolLayout.astro` with zero Google Analytics, zero cookie banners, and zero telemetry event tracking (`trackEvent`).
- **Editorial / Help / Legal Routes:** Only blog posts, help guides, and static legal/info pages use `src/layouts/Layout.astro` with Google Consent Mode v2 Basic and `src/utils/telemetry.ts` (`affiliate_click`, `blog_tool_click`, `midni_matrix_select`). Never pass filenames, file sizes, certificate metadata, or raw error strings to telemetry.
- **Baselines & Raw Exports:** Never commit `baselines/`, CSV analytics dumps, credentials, or raw telemetry exports to this repository. Keep raw analytics exports in the private `micro-tools` workspace.

## Mandatory CSP Hash Maintenance

Whenever an inline JavaScript or CSS block used by protected tool routes changes:

1. Build the Astro site and extract the exact inline script/style content from the final `dist/` HTML. Never calculate hashes from the `.astro` source.
2. Calculate SHA-256 over the exact UTF-8 content and Base64-encode it to produce the CSP hash-source.
3. Update the enforced `Content-Security-Policy` `script-src` or `style-src` directive across the 8 protected tool route blocks (`/`, `/firmar-*`, `/cofirmar-*`, `/poner-sello-*`, `/validar-firma-*`, `/comprobar-validez-*`, `/quitar-firma-*`, `/verificador-qr-*`) in `public/_headers`. Never place `'unsafe-inline'` or `'unsafe-eval'` CSP rules on `/*` or any protected tool block (editorial CSP belongs only on explicit non-tool route blocks).
4. Remove stale hashes and update the CSP regression tests.
5. Rebuild and verify the actual emitted HTML and HTTP headers. Run Chromium tests and check for unexplained CSP violations.

Prefer moving inline scripts into external same-origin files rather than accumulating inline-script hashes. Never weaken the strict policy by adding `unsafe-inline` or `unsafe-eval` just to silence violations.
