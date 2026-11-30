#!/usr/bin/env node
/**
 * Generates deterministic SHA-256 runtime manifest at dist/.well-known/runtime-manifest.json
 * covering all 14 protected tool routes, their inline script CSP hashes, emitted _astro/ assets,
 * and dist/_headers so browsers, auditors, and CI build provenance can cross-verify live bytes.
 */
const fs = require('fs');
const path = require('path');
const crypto = require('crypto');
const { execSync } = require('child_process');

const repoRoot = path.resolve(__dirname, '..');
const distDir = path.join(repoRoot, 'dist');
const outPath = path.join(distDir, '.well-known', 'runtime-manifest.json');

const PROTECTED_ROUTES = [
  '/',
  '/firmar-pdf-sin-autofirma/',
  '/firmar-pdf-certificado-online-gratis/',
  '/firmar-pdf-certificado-mac-iphone/',
  '/firmar-pdf-certificado-android/',
  '/firmar-pdf-certificado-sin-adobe/',
  '/firmar-pdf-con-dnie/',
  '/firmar-factura-contrato-pdf-certificado/',
  '/cofirmar-pdf-dos-firmas/',
  '/poner-sello-firma-digital-pdf/',
  '/comprobar-validez-certificado-digital/',
  '/validar-firma-digital-pdf/',
  '/quitar-firma-digital-pdf/',
  '/verificador-qr-verifactu/',
];

function sha256Hex(bufOrStr) {
  return crypto.createHash('sha256').update(bufOrStr).digest('hex');
}

function sha256Csp(str) {
  return `'sha256-${crypto.createHash('sha256').update(str, 'utf8').digest('base64')}'`;
}

function resolveCommitSha() {
  const envSha = (process.env.CF_PAGES_COMMIT_SHA || process.env.GITHUB_SHA || '').trim();
  if (/^[0-9a-f]{7,40}$/i.test(envSha)) return envSha;
  try {
    return execSync('git rev-parse HEAD', { cwd: repoRoot, encoding: 'utf8' }).trim();
  } catch {
    return 'unknown';
  }
}

function routeToHtmlPath(route) {
  const clean = route.replace(/^\/+|\/+$/g, '');
  return clean ? path.join(distDir, clean, 'index.html') : path.join(distDir, 'index.html');
}

function main() {
  if (!fs.existsSync(distDir)) {
    console.error('❌ dist/ directory not found. Run astro build first.');
    process.exit(1);
  }

  const commitSha = resolveCommitSha();
  const headersPath = path.join(distDir, '_headers');
  const headersBytes = fs.readFileSync(headersPath);

  const protectedToolRoutes = PROTECTED_ROUTES.map((route) => {
    const htmlPath = routeToHtmlPath(route);
    if (!fs.existsSync(htmlPath)) {
      throw new Error(`Missing built HTML for protected route ${route}`);
    }
    const html = fs.readFileSync(htmlPath, 'utf8');
    const inlineScriptSha256Csp = [];
    const scriptSrcAssets = [];

    const sRe = /<script\b([^>]*)>([\s\S]*?)<\/script>/gi;
    let m;
    while ((m = sRe.exec(html)) !== null) {
      const attrs = m[1] || '';
      const body = m[2] || '';
      const srcMatch = attrs.match(/\bsrc\s*=\s*["']([^"']+)["']/i);
      if (srcMatch) {
        scriptSrcAssets.push(srcMatch[1]);
        continue;
      }
      if (/type\s*=\s*["']application\/ld\+json["']/i.test(attrs)) continue;
      inlineScriptSha256Csp.push(sha256Csp(body));
    }

    return {
      route,
      htmlSha256: sha256Hex(Buffer.from(html, 'utf8')),
      inlineScriptSha256Csp,
      scriptSrcAssets,
    };
  });

  const astroDir = path.join(distDir, '_astro');
  const bundleDigests = {
    '_headers': {
      sha256: sha256Hex(headersBytes),
      bytes: headersBytes.length,
    },
  };

  if (fs.existsSync(astroDir)) {
    const entries = fs.readdirSync(astroDir).sort();
    for (const file of entries) {
      const full = path.join(astroDir, file);
      if (!fs.statSync(full).isFile()) continue;
      const data = fs.readFileSync(full);
      bundleDigests[`/_astro/${file}`] = {
        sha256: sha256Hex(data),
        bytes: data.length,
      };
    }
  }

  const isGitHubCi = process.env.GITHUB_ACTIONS === 'true';
  const ciRunUrl = isGitHubCi && process.env.GITHUB_REPOSITORY && process.env.GITHUB_RUN_ID
    ? `https://github.com/${process.env.GITHUB_REPOSITORY}/actions/runs/${process.env.GITHUB_RUN_ID}`
    : null;

  const manifest = {
    schemaVersion: 1,
    site: 'https://firmarpdfcertificado.com',
    repository: 'https://github.com/aj00100/firmarpdfcertificado',
    commitSha,
    shortSha: commitSha.slice(0, 7),
    ciBuilt: isGitHubCi,
    ciRunUrl,
    protectedToolRoutes,
    bundleDigests,
  };

  fs.mkdirSync(path.dirname(outPath), { recursive: true });
  fs.writeFileSync(outPath, JSON.stringify(manifest, null, 2) + '\n', 'utf8');
  console.log(
    `✅ Runtime manifest generated: .well-known/runtime-manifest.json ` +
    `(${protectedToolRoutes.length} routes, ${Object.keys(bundleDigests).length} asset digests, commit ${manifest.shortSha}).`
  );
}

main();
