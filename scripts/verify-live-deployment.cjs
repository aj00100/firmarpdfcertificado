#!/usr/bin/env node
/**
 * Independent Post-Deploy Live Verification Script
 *
 * Fetches /.well-known/runtime-manifest.json from the live deployment, then:
 * 1. Downloads every protected tool route HTML and verifies its SHA-256 matches the manifest.
 * 2. Verifies live HTTP security headers (enforced CSP hashes, form-action 'none', object-src 'none',
 *    base-uri 'self', zero unsafe-inline/unsafe-eval, HSTS, nosniff, Permissions-Policy).
 * 3. Downloads every /_astro/* bundle listed in bundleDigests and verifies SHA-256 + byte length.
 *
 * Usage:
 *   node scripts/verify-live-deployment.cjs
 *   node scripts/verify-live-deployment.cjs --base-url https://firmarpdfcertificado.com --require-ci
 */

const crypto = require('node:crypto');

const CLOUDFLARE_AGENT_META_BUF = Buffer.from(
  '<meta name="agent:instructions" content="Use this search API to find relevant content across this site with keywords or natural-language queries, instead of crawling individual pages. Results are returned in Markdown.">' +
    '<meta name="agent:endpoint" content="https://firmarpdfcertificado.com/.well-known/search?q={query}">' +
    '<meta name="agent:method" content="GET">' +
    '<meta name="agent:documentation" content="https://developers.cloudflare.com/ai-search/how-to/search-for-agents/">',
  'utf8'
);

function parseArgs(argv) {
  let baseUrl = 'https://firmarpdfcertificado.com';
  let requireCi = false;
  for (let i = 0; i < argv.length; i++) {
    if (argv[i] === '--base-url' && argv[i + 1]) {
      baseUrl = argv[++i].replace(/\/+$/, '');
    } else if (argv[i] === '--require-ci') {
      requireCi = true;
    }
  }
  return { baseUrl, requireCi };
}

function sha256Hex(buf) {
  return crypto.createHash('sha256').update(buf).digest('hex');
}

function parseCspDirectives(cspHeader) {
  const directives = Object.create(null);
  for (const part of String(cspHeader || '').split(';')) {
    const trimmed = part.trim();
    if (!trimmed) continue;
    const tokens = trimmed.split(/\s+/);
    const name = tokens.shift().toLowerCase();
    directives[name] = tokens;
  }
  return directives;
}

async function fetchRaw(url) {
  const res = await fetch(url, {
    redirect: 'follow',
    cache: 'no-store',
    headers: { 'user-agent': 'firmarpdfcertificado-live-verifier/1.0' },
  });
  const buf = Buffer.from(await res.arrayBuffer());
  return { res, buf };
}

function verifyRouteHtmlIntegrity(buf, expectedSha) {
  const actualSha = sha256Hex(buf);
  if (actualSha === expectedSha) {
    return { ok: true, actualSha, mode: 'exact HTML SHA-256' };
  }
  const headEndIdx = buf.indexOf(Buffer.from('</head>', 'utf8'));
  const metaIdx = buf.indexOf(CLOUDFLARE_AGENT_META_BUF);
  const secondIdx =
    metaIdx >= 0 ? buf.indexOf(CLOUDFLARE_AGENT_META_BUF, metaIdx + CLOUDFLARE_AGENT_META_BUF.length) : -1;
  if (metaIdx >= 0 && headEndIdx > metaIdx && secondIdx === -1) {
    const stripped = Buffer.concat([
      buf.subarray(0, metaIdx),
      buf.subarray(metaIdx + CLOUDFLARE_AGENT_META_BUF.length),
    ]);
    if (sha256Hex(stripped) === expectedSha) {
      return {
        ok: true,
        actualSha,
        mode: 'HTML SHA-256 (+472B Cloudflare Search for Agents meta)',
      };
    }
  }
  return { ok: false, actualSha, mode: 'mismatch' };
}

function extractInlineScriptHashes(html) {
  const hashes = [];
  const sRe = /<script\b([^>]*)>([\s\S]*?)<\/script>/gi;
  let m;
  while ((m = sRe.exec(html)) !== null) {
    const attrs = m[1] || '';
    const body = m[2] || '';
    if (/\bsrc\s*=/i.test(attrs)) continue;
    if (/type\s*=\s*["']application\/ld\+json["']/i.test(attrs)) continue;
    const cspHash = `'sha256-${crypto.createHash('sha256').update(body, 'utf8').digest('base64')}'`;
    hashes.push(cspHash);
  }
  return hashes;
}

async function main() {
  const { baseUrl, requireCi } = parseArgs(process.argv.slice(2));
  const failures = [];
  const check = (cond, msg) => {
    if (!cond) {
      failures.push(msg);
      console.error(`  ❌ ${msg}`);
    }
  };

  console.log(`=== Verifying live deployment: ${baseUrl} ===`);
  const manifestUrl = `${baseUrl}/.well-known/runtime-manifest.json`;
  const { res: mRes, buf: mBuf } = await fetchRaw(manifestUrl);
  if (!mRes.ok) {
    console.error(`❌ Failed to fetch ${manifestUrl}: HTTP ${mRes.status}`);
    process.exit(1);
  }

  const manifest = JSON.parse(mBuf.toString('utf8'));
  console.log(`  Commit SHA : ${manifest.commitSha || 'unknown'}`);
  console.log(`  CI Built   : ${manifest.ciBuilt}`);
  console.log(`  CI Run URL : ${manifest.ciRunUrl || 'none'}`);
  console.log(`  Routes     : ${(manifest.protectedToolRoutes || []).length}`);

  check(manifest.schemaVersion === 1, `Expected manifest schemaVersion=1, got ${manifest.schemaVersion}`);
  if (requireCi) {
    check(manifest.ciBuilt === true, 'Live manifest ciBuilt is not true (--require-ci enabled)');
    check(
      typeof manifest.ciRunUrl === 'string' && manifest.ciRunUrl.startsWith('https://github.com/'),
      `Live manifest ciRunUrl is missing or invalid: ${manifest.ciRunUrl}`
    );
  }

  console.log('\n=== 1. Verifying Protected Tool Routes (Live HTML SHA-256 & HTTP Headers) ===');
  for (const entry of manifest.protectedToolRoutes || []) {
    const url = `${baseUrl}${entry.route}`;
    const { res, buf } = await fetchRaw(url);
    check(res.ok, `${entry.route}: HTTP ${res.status}`);
    if (!res.ok) continue;
    check(res.url === url, `${entry.route}: unexpected redirect to ${res.url}`);

    const htmlCheck = verifyRouteHtmlIntegrity(buf, entry.htmlSha256);
    check(
      htmlCheck.ok,
      `${entry.route}: HTML SHA-256 mismatch (live=${htmlCheck.actualSha}, manifest=${entry.htmlSha256})`
    );

    const liveInlineHashes = extractInlineScriptHashes(buf.toString('utf8'));
    const expectedInlineHashes = entry.inlineScriptSha256Csp || [];
    for (const h of liveInlineHashes) {
      check(
        expectedInlineHashes.includes(h),
        `${entry.route}: unexpected inline script hash in live HTML: ${h}`
      );
    }

    const csp = res.headers.get('content-security-policy') || '';
    const cspRo = res.headers.get('content-security-policy-report-only');
    check(Boolean(csp), `${entry.route}: missing enforced Content-Security-Policy header`);
    check(!cspRo, `${entry.route}: unexpected Content-Security-Policy-Report-Only header`);

    const dirs = parseCspDirectives(csp);
    const scriptSrc = dirs['script-src'] || [];
    const liveHeaderHashes = scriptSrc.filter((t) => t.startsWith("'sha256-"));
    check(
      liveHeaderHashes.length === expectedInlineHashes.length,
      `${entry.route}: CSP script-src hash count mismatch (live=${liveHeaderHashes.length}, manifest=${expectedInlineHashes.length})`
    );
    check(!scriptSrc.includes("'unsafe-inline'"), `${entry.route}: CSP script-src must NOT allow 'unsafe-inline'`);
    check(!scriptSrc.includes("'unsafe-eval'"), `${entry.route}: CSP script-src must NOT allow 'unsafe-eval'`);
    check(
      (dirs['worker-src'] || []).length === 1 && dirs['worker-src'][0] === "'self'",
      `${entry.route}: CSP must enforce worker-src 'self' (no blob: workers)`
    );
    check(
      (dirs['frame-ancestors'] || []).length === 1 && dirs['frame-ancestors'][0] === "'none'",
      `${entry.route}: CSP must enforce frame-ancestors 'none'`
    );
    check((dirs['object-src'] || []).includes("'none'"), `${entry.route}: CSP must set object-src 'none'`);
    check((dirs['base-uri'] || []).includes("'self'"), `${entry.route}: CSP must set base-uri 'self'`);
    check((dirs['form-action'] || []).includes("'none'"), `${entry.route}: CSP must set form-action 'none'`);

    for (const expectedHash of expectedInlineHashes) {
      check(
        scriptSrc.includes(expectedHash),
        `${entry.route}: live CSP script-src missing manifest hash ${expectedHash}`
      );
    }

    const xcto = (res.headers.get('x-content-type-options') || '').toLowerCase();
    check(xcto === 'nosniff', `${entry.route}: X-Content-Type-Options expected 'nosniff', got '${xcto}'`);

    const hsts = res.headers.get('strict-transport-security') || '';
    check(/max-age=\d+/i.test(hsts), `${entry.route}: missing Strict-Transport-Security max-age`);

    const perm = res.headers.get('permissions-policy') || '';
    check(Boolean(perm), `${entry.route}: missing Permissions-Policy header`);

    if (htmlCheck.ok && csp) {
      console.log(`  ✅ ${entry.route} (${htmlCheck.mode} + CSP headers verified)`);
    }
  }

  console.log('\n=== 2. Verifying Live Deployed JS/CSS Bundles Against Manifest ===');
  const digests = manifest.bundleDigests || {};
  let bundleCount = 0;
  for (const [assetPath, meta] of Object.entries(digests)) {
    if (assetPath === '_headers' || !assetPath.startsWith('/')) continue;
    bundleCount++;
    const url = `${baseUrl}${assetPath}`;
    const { res, buf } = await fetchRaw(url);
    check(res.ok, `${assetPath}: HTTP ${res.status}`);
    if (!res.ok) continue;

    const actualSha = sha256Hex(buf);
    check(
      actualSha === meta.sha256,
      `${assetPath}: SHA-256 mismatch (live=${actualSha}, manifest=${meta.sha256})`
    );
    check(
      buf.length === meta.bytes,
      `${assetPath}: byte length mismatch (live=${buf.length}, manifest=${meta.bytes})`
    );
    if (actualSha === meta.sha256 && buf.length === meta.bytes) {
      console.log(`  ✅ ${assetPath} (${buf.length} bytes)`);
    }
  }
  check(bundleCount > 0, 'Expected at least 1 public bundle in manifest.bundleDigests');

  console.log('\n===============================================================');
  if (failures.length > 0) {
    console.error(`❌ LIVE VERIFICATION FAILED (${failures.length} issue(s))`);
    process.exit(1);
  }
  console.log(`✅ LIVE VERIFICATION PASSED (${(manifest.protectedToolRoutes || []).length} routes, ${bundleCount} bundles verified)`);
}

main().catch((err) => {
  console.error('❌ Unexpected error during live verification:', err);
  process.exit(1);
});
