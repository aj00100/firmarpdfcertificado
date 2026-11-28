#!/usr/bin/env node
/**
 * Post-build dist/ hygiene & SEO schema verification guard for firmarpdfcertificado.com.
 * Fails the build on:
 *  - Any (href|src)="...null..." reference (prevents /blog/.../null 404 regressions)
 *  - Missing X-Robots-Tag: noindex, follow rules for /terms/* and /privacy/* in dist/_headers
 *  - Missing lang="es-ES" or unified @graph Organization/WebApplication JSON-LD
 *  - Unexpected FAQPage JSON-LD outside the 5 flagship tool pages
 *  - Affiliate /r/holded/ or /r/qonto/ links missing rel="...sponsored..."
 */
const fs = require('fs');
const path = require('path');

const DIST_DIR = path.join(__dirname, '../dist');
const FLAGSHIP_FAQ_PATHS = new Set([
  'index.html',
  'firmar-pdf-sin-autofirma/index.html',
  'firmar-pdf-certificado-mac-iphone/index.html',
  'comprobar-validez-certificado-digital/index.html',
  'validar-firma-digital-pdf/index.html',
]);

function walkHtml(dir, base = dir) {
  const results = [];
  for (const entry of fs.readdirSync(dir, { withFileTypes: true })) {
    const full = path.join(dir, entry.name);
    if (entry.isDirectory()) {
      results.push(...walkHtml(full, base));
    } else if (entry.name.endsWith('.html')) {
      results.push({ full, rel: path.relative(base, full).replace(/\\/g, '/') });
    }
  }
  return results;
}

function main() {
  if (!fs.existsSync(DIST_DIR)) {
    console.error('❌ dist/ directory not found.');
    process.exit(1);
  }

  const errors = [];
  const headersPath = path.join(DIST_DIR, '_headers');
  if (!fs.existsSync(headersPath)) {
    errors.push('Missing dist/_headers');
  } else {
    const headersText = fs.readFileSync(headersPath, 'utf8');
    if (!headersText.includes('/terms/*') || !headersText.includes('/privacy/*') || !headersText.includes('X-Robots-Tag: noindex, follow')) {
      errors.push('dist/_headers missing X-Robots-Tag: noindex, follow for /terms/* and /privacy/*');
    }
  }

  const htmlFiles = walkHtml(DIST_DIR);
  const nullAttrRegex = /\b(?:href|src)\s*=\s*["'][^"']*null[^"']*["']/gi;
  const faqFound = [];
  const affiliateRegex = /<a\b[^>]*href=["']\/r\/(?:holded|qonto)\/["'][^>]*>/gi;

  for (const { full, rel } of htmlFiles) {
    const html = fs.readFileSync(full, 'utf8');

    const nullMatches = html.match(nullAttrRegex);
    if (nullMatches) {
      errors.push(`${rel}: forbidden null attribute (${nullMatches.join(', ')})`);
    }

    if (!rel.startsWith('r/')) {
      if (!html.includes('<html lang="es-ES"')) {
        errors.push(`${rel}: missing <html lang="es-ES"`);
      }
      if (!html.includes('"@graph"') || !html.includes('"@type":"Organization"')) {
        errors.push(`${rel}: missing unified @graph Organization JSON-LD`);
      }
    }

    if (html.includes('"@type":"FAQPage"') || html.includes('"@type": "FAQPage"')) {
      faqFound.push(rel);
      if (!FLAGSHIP_FAQ_PATHS.has(rel)) {
        errors.push(`${rel}: unexpected FAQPage JSON-LD outside the 5 flagship pages`);
      }
    }

    const affTags = html.match(affiliateRegex) || [];
    for (const tag of affTags) {
      const relAttr = tag.match(/\brel=["']([^"']*)["']/i);
      const tokens = relAttr ? relAttr[1].split(/\s+/) : [];
      if (!tokens.includes('nofollow') || !tokens.includes('noopener') || !tokens.includes('sponsored')) {
        errors.push(`${rel}: affiliate link missing rel="nofollow noopener sponsored" -> ${tag}`);
      }
    }
  }

  for (const expected of FLAGSHIP_FAQ_PATHS) {
    if (!faqFound.includes(expected)) {
      errors.push(`Flagship page missing FAQPage JSON-LD: ${expected}`);
    }
  }

  if (errors.length > 0) {
    console.error(`❌ dist/ hygiene check FAILED (${errors.length} issue(s)):`);
    for (const err of errors) {
      console.error(`  - ${err}`);
    }
    process.exit(1);
  }

  console.log(
    `✅ dist/ hygiene check PASSED across ${htmlFiles.length} HTML files ` +
    `(0 null attrs, ${faqFound.length} flagship FAQPage schemas, es-ES + @graph + sponsored rels verified).`
  );
}

main();
