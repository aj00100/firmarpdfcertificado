# AGENTS.md — Repository Engineering & Security Rules (`firmarpdfcertificado`)

## Security Boundary & Analytics Policy

- **Protected Tool Routes (14 pages):** All document, certificate, and credential tools (`/`, `/firmar-*`, `/cofirmar-*`, `/poner-sello-*`, `/validar-firma-*`, `/comprobar-validez-*`, `/quitar-firma-*`, `/verificador-qr-*`) MUST use `src/layouts/ToolLayout.astro` with zero Google Analytics, zero cookie banners, and zero telemetry event tracking (`trackEvent`).
- **Editorial / Help / Legal Routes:** Only blog posts, help guides, and static legal/info pages use `src/layouts/Layout.astro` with Google Consent Mode v2 Basic and `src/utils/telemetry.ts` (`affiliate_click`, `blog_tool_click`, `midni_matrix_select`). Never pass filenames, file sizes, certificate metadata, or raw error strings to telemetry.
- **Baselines & Raw Exports:** Never commit `baselines/`, CSV analytics dumps, credentials, or raw telemetry exports to this repository. Keep raw analytics exports in the private `micro-tools` workspace.

## Mandatory CSP Hash Maintenance

Whenever an inline JavaScript or CSS block used by protected tool routes changes:

1. Build the Astro site and extract the exact inline script/style content from the final `dist/` HTML. Never calculate hashes from the `.astro` source.
2. Calculate SHA-256 over the exact UTF-8 content and Base64-encode it to produce the CSP hash-source.
3. Update the enforced `Content-Security-Policy` `script-src` or `style-src` directive across the 8 protected tool route blocks (`/`, `/firmar-*`, `/cofirmar-*`, `/poner-sello-*`, `/validar-firma-*`, `/comprobar-validez-*`, `/quitar-firma-*`, `/verificador-qr-*`) in `public/_headers` (retaining `object-src 'none'; base-uri 'self'; form-action 'none';`). Never place `'unsafe-inline'` or `'unsafe-eval'` CSP rules on `/*` or any protected tool block (editorial CSP belongs only on explicit non-tool route blocks).
4. Remove stale hashes and update the CSP regression tests (`scripts/test-security-runtime.cjs`).
5. Rebuild and verify the actual emitted HTML and HTTP headers. Run Chromium tests (`scripts/test-network-exfiltration.cjs`) and check for unexplained CSP violations.

Prefer moving inline scripts into external same-origin files rather than accumulating inline-script hashes. Never weaken the strict policy by adding `unsafe-inline` or `unsafe-eval` just to silence violations.

## Mandatory Pre-Deploy Verification Gate (GitHub Actions, CSP Hashes & Runtime Digests)

Before **every** production deployment to Cloudflare Pages (`firmarpdfcertificado.com`):

1. **GitHub Actions CI, Supply-Chain Hygiene & SLSA Build Level 2 Provenance:** Never deploy an unattested local build directly to production (`--branch=main`). Push changes on a branch, open a PR, and verify `.github/workflows/ci-build-and-attest.yml` (with 40-char pinned action SHAs and weekly `.github/dependabot.yml` monitoring) passes on both the PR and `main`: `npm audit --omit=dev --audit-level=high`, CycloneDX SBOM generation (`firmarpdfcertificado-sbom.cdx.json`), `npm run build` + `npm test` (`test-security-runtime.cjs`, `test-pkcs12-universal.cjs`, `test-verifactu-qr.cjs`, `test-pades-e2e.cjs`, `test-validator-studio.cjs --ci-synthetic`, `test-browser-dom-banner.cjs --ci-synthetic`), real Chromium zero-exfiltration signing check (`network-exfiltration-check` / `scripts/test-network-exfiltration.cjs`), and SLSA Build Level 2 attestations for `firmarpdfcertificado-dist.tar.gz`, `firmarpdfcertificado-sbom.cdx.json`, and `dist/.well-known/runtime-manifest.json`.
2. **CSP Hash & Runtime Digest Verification:** Download the exact CI-attested artifact from GitHub Actions, verify SLSA attestations via GitHub Attestations API, confirm `dist/.well-known/runtime-manifest.json` reports `ciBuilt: true` and `commitSha` matching `main` `HEAD`, and run `node scripts/check-dist-hygiene.cjs` + `node scripts/test-security-runtime.cjs` to confirm exact 1:1 enforced CSP SHA-256 hashes (including `object-src 'none'`, `base-uri 'self'`, `form-action 'none'`) in `dist/_headers` and exact SHA-256 digests for `_headers`, all 14 protected HTML files, and `/_astro/*` bundles.
3. **Hardened Deploy, Live Check & Drive Backup:** Deploy only that verified CI artifact via `scripts/deploy-cloudflare.py` (which programmatically enforces the `ciBuilt`, `commitSha`, SHA-256 manifest digest, and CSP checks before calling `wrangler`), purge Cloudflare edge cache, run `node scripts/verify-live-deployment.cjs --require-ci` to verify live `/.well-known/runtime-manifest.json`, `/_astro/*` digests, and enforced CSP headers across all 14 protected routes, and run `/home/asus/termux_workspace/termux_home/micro-tools/scripts/drive-sync` to back up the updated workspace to Google Drive.
