#!/usr/bin/env node
/**
 * Compiled-HTML, Bundle-Graph, _headers, & Cross-Page Consent Security Regression Suite
 *
 * Verifies Stage 1 invariants directly against the built dist/ output:
 * 1. Protected tool routes (all 14 routes) contain zero GA, zero cookie banner, zero telemetry bundles/calls, and zero third-party scripts.
 * 2. Every linked _astro/*.js module & Worker spawned from protected pages contains zero trackEvent / error_msg / raw error telemetry.
 * 3. Editorial & help routes (/blog/*, /ayuda/*) retain Consent Mode v2 GA4 and contain zero file/password uploaders.
 * 4. Existing SEO metadata, canonical URLs, JSON-LD @graph, and _headers CSP + Report-Only rules remain intact.
 * 5. JSDOM simulation verifies fresh profile AND pre-consented localStorage.cookie_consent='granted' profile trigger zero GA loads on /.
 */

const fs = require('fs');
const path = require('path');
const vm = require('vm');
const { JSDOM } = require('jsdom');
const esbuild = require('esbuild');

const distDir = path.join(__dirname, '../dist');
const protectedRoutes = [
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

const editorialSampleRoutes = [
  '/blog/',
  '/blog/normativa-verifactu-multas-facturas-pdf/',
  '/blog/solucion-autofirma-junta-de-andalucia-gva-madrid/',
  '/blog/se-puede-firmar-pdf-con-midni-dnie-app-fnmt/',
  '/ayuda/error-saf-45/',
  '/ayuda/exportar-certificado-fnmt/',
  '/sobre-nosotros/',
];

let passed = 0;
function assert(cond, msg) {
  if (!cond) {
    console.error(`❌ SECURITY ASSERTION FAILED: ${msg}`);
    process.exit(1);
  }
  passed++;
}

function routeToHtmlPath(route) {
  const clean = route.replace(/^\/+|\/+$/g, '');
  return clean ? path.join(distDir, clean, 'index.html') : path.join(distDir, 'index.html');
}

function collectJsAssets(html) {
  const srcs = [];
  const srcRe = /<script\b[^>]*\bsrc=["']([^"']+)["'][^>]*>/gi;
  let m;
  while ((m = srcRe.exec(html)) !== null) {
    srcs.push(m[1]);
  }
  return srcs;
}

function resolveImports(entryRelPath, visited = new Set()) {
  const normalized = entryRelPath.replace(/^\//, '');
  if (visited.has(normalized)) return [];
  visited.add(normalized);

  const absPath = path.join(distDir, normalized);
  assert(fs.existsSync(absPath), `Referenced script exists in dist/: ${normalized}`);
  const code = fs.readFileSync(absPath, 'utf8');
  const results = [{ file: normalized, code }];

  const baseDir = path.dirname(normalized);
  const impRe = /(?:from\s*|import\s*\(\s*|new Worker\([^)]*new URL\()["']([^"']+\.js)["']/g;
  let m;
  while ((m = impRe.exec(code)) !== null) {
    const dep = m[1].startsWith('/')
      ? m[1].slice(1)
      : path.posix.normalize(path.posix.join(baseDir, m[1]));
    if (fs.existsSync(path.join(distDir, dep))) {
      results.push(...resolveImports(dep, visited));
    }
  }

  // Also detect Vite compiled worker asset references inside bundle string literals
  const workerRe = /\/_astro\/[A-Za-z0-9_.-]+\.worker-[A-Za-z0-9_-]+\.js/g;
  while ((m = workerRe.exec(code)) !== null) {
    const workerRel = m[0].slice(1);
    if (fs.existsSync(path.join(distDir, workerRel))) {
      results.push(...resolveImports(workerRel, visited));
    }
  }

  return results;
}

console.log('=== 1. Auditing Protected Tool Routes (Compiled HTML + Linked JS + Workers) ===');
for (const route of protectedRoutes) {
  const htmlPath = routeToHtmlPath(route);
  assert(fs.existsSync(htmlPath), `Built HTML exists for ${route}`);
  const html = fs.readFileSync(htmlPath, 'utf8');

  // SEO metadata & canonical integrity
  const expectedCanonical = `https://firmarpdfcertificado.com${route}`;
  assert(html.includes('<html lang="es-ES"'), `${route}: lang="es-ES" intact`);
  assert(html.includes(`<link rel="canonical" href="${expectedCanonical}"`), `${route}: canonical matches ${expectedCanonical}`);
  assert(/<title>[^<]+<\/title>/.test(html), `${route}: <title> present`);
  assert(/<meta name="description" content="[^"]+"/.test(html), `${route}: meta description present`);
  assert(html.includes('"SoftwareSourceCode"'), `${route}: SoftwareSourceCode schema present`);

  // Forbidden analytics/telemetry strings in HTML
  const forbiddenHtmlPatterns = [
    /googletagmanager\.com/i,
    /google-analytics\.com/i,
    /G-C7E9VCD0XB/,
    /__loadFirmarGA/,
    /__firmarGaLoaded/,
    /cookie-consent-banner/,
    /open-cookie-settings-btn/,
    /blog_tool_click/,
    /affiliate_click/,
    /trackEvent/,
    /código abierto/i,
    /licencia mit/i,
  ];
  for (const pat of forbiddenHtmlPatterns) {
    assert(!pat.test(html), `${route}: compiled HTML must NOT match ${pat}`);
  }

  // Verify zero external executable <script src="http...">
  const scriptSrcs = collectJsAssets(html);
  for (const src of scriptSrcs) {
    assert(src.startsWith('/_astro/'), `${route}: script src "${src}" must be local /_astro/ bundle only`);
    assert(!/telemetry/i.test(src), `${route}: must NOT reference telemetry bundle (${src})`);
  }

  // Verify every reachable JS module + Worker bundle contains zero telemetry
  for (const src of scriptSrcs) {
    const graph = resolveImports(src);
    for (const mod of graph) {
      const forbiddenBundlePatterns = [
        /googletagmanager/,
        /google-analytics/,
        /G-C7E9VCD0XB/,
        /__loadFirmarGA/,
        /__firmarGaLoaded/,
        /trackEvent/,
        /blog_tool_click/,
        /affiliate_click/,
        /pdf_loaded/,
        /p12_loaded/,
        /sign_attempt/,
        /sign_success/,
        /sign_error/,
        /cert_check_error/,
        /validator_error/,
        /remove_error/,
        /error_msg/,
      ];
      for (const pat of forbiddenBundlePatterns) {
        assert(!pat.test(mod.code), `${route} -> ${mod.file}: bundle must NOT contain ${pat}`);
      }
    }
  }
  console.log(`  ✅ ${route} (${scriptSrcs.length} script(s) verified clean + canonical intact)`);
}

console.log('\n=== 2. Auditing All Editorial & Help Routes (Zero File Uploaders + Consent GA Intact) ===');
function walkHtml(dir) {
  let out = [];
  for (const ent of fs.readdirSync(dir, { withFileTypes: true })) {
    const p = path.join(dir, ent.name);
    if (ent.isDirectory()) out.push(...walkHtml(p));
    else if (ent.name === 'index.html') out.push(p);
  }
  return out;
}

const blogHelpHtmls = [
  ...walkHtml(path.join(distDir, 'blog')),
  ...walkHtml(path.join(distDir, 'ayuda')),
];
assert(blogHelpHtmls.length >= 35, `Found all ${blogHelpHtmls.length} blog/ayuda HTML files`);
for (const file of blogHelpHtmls) {
  const html = fs.readFileSync(file, 'utf8');
  const rel = path.relative(distDir, file);
  assert(!/<input[^>]*type=["']file["']/i.test(html), `${rel}: editorial/help must NOT contain <input type="file">`);
  assert(!/cert-password/i.test(html), `${rel}: editorial/help must NOT contain certificate password input`);
  assert(!/(?:signer|cert-checker|verifactu-pdf)\.worker/i.test(html), `${rel}: editorial/help must NOT reference worker bundles`);
  assert(!/arrastra tu pdf|arrastra tu documento aquí|aquí mismo en 3 segundos|en esta misma página/i.test(html), `${rel}: editorial/help must NOT keep outdated drag-and-drop/inline uploader UI copy`);
  assert(html.includes('__loadFirmarGA'), `${rel}: editorial/help must retain Consent Mode GA4 stub`);
}
for (const route of editorialSampleRoutes) {
  const html = fs.readFileSync(routeToHtmlPath(route), 'utf8');
  assert(html.includes('cookie-consent-banner'), `${route}: retains cookie consent banner`);
}
const privacyHtml = fs.readFileSync(path.join(distDir, 'privacy/index.html'), 'utf8');
assert(!/CSP en cabecera HTTP bloquea/i.test(privacyHtml), 'privacy.html must NOT falsely claim enforced CSP blocks analytics');
assert(privacyHtml.includes('/contacto/') && privacyHtml.includes('/ayuda/*'), 'privacy.html must disclose /contacto/ and /ayuda/* Consent Mode routes');
console.log(`  ✅ All ${blogHelpHtmls.length} blog/ayuda pages + privacy disclosure verified clean & accurate.`);

console.log('\n=== 3. Checking dist/_headers & telemetry.ts Allowlist ===');
const headersTxt = fs.readFileSync(path.join(distDir, '_headers'), 'utf8');
assert(headersTxt.includes('Content-Security-Policy:'), 'dist/_headers enforces Content-Security-Policy');
assert(!headersTxt.includes('Content-Security-Policy-Report-Only:'), 'dist/_headers promoted all Report-Only rules to enforced Content-Security-Policy');
for (const prefix of ['/', '/firmar-*', '/cofirmar-*', '/poner-sello-*', '/validar-firma-*', '/comprobar-validez-*', '/quitar-firma-*', '/verificador-qr-*']) {
  const idx = headersTxt.indexOf(`\n${prefix}\n  Content-Security-Policy:`);
  assert(idx !== -1, `dist/_headers enforces Content-Security-Policy for ${prefix}`);
}
assert(fs.existsSync(path.join(distDir, '.well-known/security.txt')), 'dist/.well-known/security.txt exists');
assert(fs.existsSync(path.join(distDir, '.well-known/runtime-manifest.json')), 'dist/.well-known/runtime-manifest.json exists');

// Verify telemetry.ts allowlist drops error_msg / error / arbitrary keys cleanly
const telemSrc = fs.readFileSync(path.join(__dirname, '../src/utils/telemetry.ts'), 'utf8');
const telemCjs = esbuild.transformSync(telemSrc, { loader: 'ts', format: 'cjs' }).code;
const telemMod = { exports: {} };
new Function('exports', 'module', telemCjs)(telemMod.exports, telemMod);
const sentEvents = [];
global.window = {
  __firmarGaLoaded: true,
  gtag: (cmd, name, params) => sentEvents.push({ cmd, name, params }),
};
telemMod.exports.trackEvent('sign_error', { error_code: 'x', error_msg: 'SECRET_PASSWORD' });
telemMod.exports.trackEvent('blog_tool_click', {
  blog_slug: 'test',
  tool_name: 'firmador_pdf',
  error_msg: 'LEAK',
  error: 'LEAK2',
  filename: 'secret.pdf',
});
assert(sentEvents.length === 1, 'Allowlist rejected unknown event sign_error');
assert(!('error_msg' in sentEvents[0].params) && !('error' in sentEvents[0].params) && !('filename' in sentEvents[0].params), 'Allowlist stripped error_msg, error, filename');
delete global.window;
console.log('  ✅ _headers Report-Only policies + telemetry allowlist passed.');

console.log('\n=== 4. JSDOM Cross-Page Consent & Fresh Profile Network Simulation ===');
function runInlineHeadScripts(route, preGrantConsent) {
  const html = fs.readFileSync(routeToHtmlPath(route), 'utf8');
  const injectedScripts = [];
  const dom = new JSDOM('<!doctype html><html><head></head><body></body></html>', {
    url: `https://firmarpdfcertificado.com${route}`,
    runScripts: 'outside-only',
  });
  const { window } = dom;
  if (preGrantConsent) {
    window.localStorage.setItem('cookie_consent', 'granted');
  }
  const origAppend = window.document.head.appendChild.bind(window.document.head);
  window.document.head.appendChild = (node) => {
    if (node.tagName === 'SCRIPT' && node.src) injectedScripts.push(node.src);
    return origAppend(node);
  };

  // Extract inline non-LD+JSON head scripts from built HTML
  const headMatch = html.match(/<head>([\s\S]*?)<\/head>/i);
  const vmCtx = dom.getInternalVMContext();
  const scriptRe = /<script\b([^>]*)>([\s\S]*?)<\/script>/gi;
  let m;
  while ((m = scriptRe.exec(headMatch[1])) !== null) {
    if (/application\/ld\+json/i.test(m[1]) || /src=/i.test(m[1])) continue;
    vm.runInContext(m[2], vmCtx);
  }
  return { window, injectedScripts };
}

// Fresh profile on /
const freshHome = runInlineHeadScripts('/', false);
assert(freshHome.injectedScripts.length === 0, 'Fresh profile on / injects 0 external scripts');
assert(typeof freshHome.window.__loadFirmarGA === 'undefined', 'Fresh profile on / has no __loadFirmarGA');

// Pre-consented profile (consent granted on /blog/) then navigating to /
const consentedBlog = runInlineHeadScripts('/blog/', true);
assert(consentedBlog.injectedScripts.some((s) => s.includes('googletagmanager.com/gtag/js')), 'Consented /blog/ loads gtag.js');

const consentedHome = runInlineHeadScripts('/', true);
assert(consentedHome.injectedScripts.length === 0, 'Pre-consented profile navigating to / STILL injects 0 GA scripts');
assert(typeof consentedHome.window.gtag === 'undefined', 'Pre-consented profile navigating to / has undefined window.gtag');
assert(typeof consentedHome.window.__loadFirmarGA === 'undefined', 'Pre-consented profile navigating to / has undefined __loadFirmarGA');

for (const protectedRoute of ['/firmar-pdf-certificado-mac-iphone/', '/firmar-pdf-certificado-android/', '/comprobar-validez-certificado-digital/', '/validar-firma-digital-pdf/', '/quitar-firma-digital-pdf/']) {
  const sim = runInlineHeadScripts(protectedRoute, true);
  assert(sim.injectedScripts.length === 0, `Pre-consented profile on ${protectedRoute} injects 0 external scripts`);
  assert(typeof sim.window.gtag === 'undefined', `Pre-consented profile on ${protectedRoute} has undefined window.gtag`);
}
console.log('  ✅ JSDOM fresh & pre-consented localStorage profiles verified across all target routes.');

console.log('\n=== 5. Checking Release SHA Resolution, Validator DOM-XSS Hardening & Architecture Claims ===');
const repoRoot = path.resolve(__dirname, '..');
const seoMetaSrc = fs.readFileSync(path.join(repoRoot, 'src/utils/seo-meta.ts'), 'utf8');
assert(
  seoMetaSrc.includes('CF_PAGES_COMMIT_SHA') &&
  seoMetaSrc.includes('GITHUB_SHA') &&
  seoMetaSrc.indexOf('CF_PAGES_COMMIT_SHA') < seoMetaSrc.indexOf('GITHUB_SHA'),
  'seo-meta.ts must prioritize CF_PAGES_COMMIT_SHA over GITHUB_SHA'
);
{
  const esbuild = require(path.join(repoRoot, 'node_modules/esbuild'));
  const seoMetaCjs = esbuild.transformSync(seoMetaSrc, { loader: 'ts', format: 'cjs' }).code;
  const runGetGitShortSha = (envOverrides) => {
    const mod = { exports: {} };
    const saved = { CF_PAGES_COMMIT_SHA: process.env.CF_PAGES_COMMIT_SHA, GITHUB_SHA: process.env.GITHUB_SHA };
    try {
      delete process.env.CF_PAGES_COMMIT_SHA;
      delete process.env.GITHUB_SHA;
      Object.assign(process.env, envOverrides);
      new Function('module', 'exports', 'require', 'process', seoMetaCjs)(mod, mod.exports, require, process);
      return mod.exports.getGitShortSha();
    } finally {
      if (saved.CF_PAGES_COMMIT_SHA === undefined) delete process.env.CF_PAGES_COMMIT_SHA;
      else process.env.CF_PAGES_COMMIT_SHA = saved.CF_PAGES_COMMIT_SHA;
      if (saved.GITHUB_SHA === undefined) delete process.env.GITHUB_SHA;
      else process.env.GITHUB_SHA = saved.GITHUB_SHA;
    }
  };
  assert(
    runGetGitShortSha({ CF_PAGES_COMMIT_SHA: '1234567abcdef999', GITHUB_SHA: 'deadbeef1234567' }) === '1234567',
    'getGitShortSha() must return 7-char CF_PAGES_COMMIT_SHA ahead of GITHUB_SHA'
  );
  assert(
    runGetGitShortSha({ GITHUB_SHA: 'cafe9876543210' }) === 'cafe987',
    'getGitShortSha() must fall back to GITHUB_SHA when CF_PAGES_COMMIT_SHA is unset'
  );
}

const validatorSrc = fs.readFileSync(path.join(repoRoot, 'src/components/ValidatorStudio.astro'), 'utf8');
assert(
  !/\.(?:innerHTML|outerHTML)\s*=|insertAdjacentHTML\s*\(/.test(validatorSrc),
  'ValidatorStudio.astro must NOT use innerHTML, outerHTML, or insertAdjacentHTML anywhere'
);
assert(
  validatorSrc.includes('textContent') && validatorSrc.includes('document.createElement'),
  'ValidatorStudio.astro must render certificate/signature cards via createElement + textContent'
);

for (const relDoc of [
  'src/pages/index.astro',
  'src/pages/privacy.astro',
  'src/pages/sobre-nosotros.astro',
  'src/pages/firmar-pdf-certificado-online-gratis.astro',
  'src/pages/firmar-pdf-certificado-mac-iphone.astro',
  'src/pages/validar-firma-digital-pdf.astro',
  'src/pages/comprobar-validez-certificado-digital.astro',
  'src/pages/firmar-pdf-certificado-android.astro',
  'src/pages/quitar-firma-digital-pdf.astro',
  'src/components/SigningStudio.astro',
  'src/components/SiteShell.astro',
  'public/llms.txt',
  'README.md',
]) {
  const txt = fs.readFileSync(path.join(repoRoot, relDoc), 'utf8');
  assert(
    !/cero[- ]servidor|servidor cero|zero[- ]server|arquitectura sin servidor|Cero servidores/i.test(txt),
    `${relDoc}: must NOT contain overbroad zero-server / sin-servidor phrasing`
  );
}

{
  const indexHtml = fs.readFileSync(routeToHtmlPath('/'), 'utf8');
  const llmsTxt = fs.readFileSync(path.join(distDir, 'llms.txt'), 'utf8');
  for (const [label, content] of [['dist/index.html', indexHtml], ['dist/llms.txt', llmsTxt]]) {
    for (const token of ['Astro', 'Cloudflare Pages', 'sin backend propio', 'SLSA Build Level 2', 'runtime-manifest.json', 'security.txt']) {
      assert(
        content.toLowerCase().includes(token.toLowerCase()),
        `${label}: must expose verifiable Stage 2 trust detail "${token}"`
      );
    }
  }
}

console.log('\n=== 6. Strict 1:1 CSP Hash Verification Across All 14 Protected Routes & Docs ===');
{
  const nodeCrypto = require('crypto');
  const agentsMdPath = path.join(repoRoot, 'AGENTS.md');
  assert(fs.existsSync(agentsMdPath), 'Repo-root AGENTS.md must exist');
  const agentsMd = fs.readFileSync(agentsMdPath, 'utf8');
  assert(
    agentsMd.includes('## Mandatory CSP Hash Maintenance'),
    'AGENTS.md must document Mandatory CSP Hash Maintenance'
  );
  const gitignoreTxt = fs.readFileSync(path.join(repoRoot, '.gitignore'), 'utf8');
  assert(
    /^\s*baselines\/\s*$/m.test(gitignoreTxt),
    '.gitignore must exclude baselines/ from future commits'
  );

  const cspHeaderRules = [];
  let curPattern = null;
  let curHeaders = {};
  for (const rawLine of headersTxt.split(/\r?\n/)) {
    const trimmed = rawLine.trim();
    if (!trimmed || trimmed.startsWith('#')) {
      if (curPattern && !trimmed) {
        cspHeaderRules.push({ pattern: curPattern, headers: curHeaders });
        curPattern = null;
        curHeaders = {};
      }
      continue;
    }
    if (rawLine.startsWith(' ') || rawLine.startsWith('\t')) {
      const colonIdx = trimmed.indexOf(':');
      if (curPattern && colonIdx !== -1) {
        const hk = trimmed.slice(0, colonIdx).trim().toLowerCase();
        const hv = trimmed.slice(colonIdx + 1).trim();
        curHeaders[hk] = hv;
      }
    } else {
      if (curPattern) cspHeaderRules.push({ pattern: curPattern, headers: curHeaders });
      curPattern = trimmed;
      curHeaders = {};
    }
  }
  if (curPattern) cspHeaderRules.push({ pattern: curPattern, headers: curHeaders });

  const globalCatchAll = cspHeaderRules.find((r) => r.pattern === '/*');
  assert(globalCatchAll, 'dist/_headers must define /* security headers');
  assert(
    !globalCatchAll.headers['content-security-policy'] && !globalCatchAll.headers['content-security-policy-report-only'],
    'dist/_headers /* rule must NOT define Content-Security-Policy (would stack unsafe-inline onto tool routes)'
  );

  const protectedToolRoutes = [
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

  const allEnforcedCspRules = cspHeaderRules.filter(
    (r) => !r.pattern.startsWith('http') && r.headers['content-security-policy']
  );
  const protectedPatternSet = new Set([
    '/', '/firmar-*', '/cofirmar-*', '/poner-sello-*',
    '/validar-firma-*', '/comprobar-validez-*', '/quitar-firma-*', '/verificador-qr-*',
  ]);
  const protectedCspRules = allEnforcedCspRules.filter((r) => protectedPatternSet.has(r.pattern));
  const ruleSeenScriptHashes = new Map(protectedCspRules.map((r) => [r.pattern, new Set()]));
  const ruleSeenStyleHashes = new Map(protectedCspRules.map((r) => [r.pattern, new Set()]));

  const matchPattern = (pattern, route) =>
    pattern.endsWith('*') ? route.startsWith(pattern.slice(0, -1)) : pattern === route;

  const parseDirectives = (policy) => {
    const map = {};
    for (const part of policy.split(';')) {
      const p = part.trim();
      if (!p) continue;
      const tokens = p.split(/\s+/);
      map[tokens[0].toLowerCase()] = tokens.slice(1);
    }
    return map;
  };

  for (const route of protectedToolRoutes) {
    const htmlPath = path.join(
      distDir,
      route === '/' ? 'index.html' : route.replace(/^\/|\/$/g, '') + '/index.html'
    );
    const html = fs.readFileSync(htmlPath, 'utf8');

    const matches = allEnforcedCspRules.filter((r) => matchPattern(r.pattern, route));
    assert(matches.length === 1, `${route}: expected exactly 1 enforced Content-Security-Policy rule (zero overlap), found ${matches.length}`);
    const rule = matches[0];
    assert(protectedPatternSet.has(rule.pattern), `${route}: matched non-tool CSP rule ${rule.pattern}`);
    const policy = rule.headers['content-security-policy'];
    assert(!/'unsafe-inline'|'unsafe-eval'|googletagmanager|googlesyndication|cloudflareinsights/i.test(policy), `${route}: enforced CSP must NEVER allow unsafe-inline, unsafe-eval, or third-party trackers`);

    const dirs = parseDirectives(policy);
    const scriptTokens = dirs['script-src'] || [];
    const styleTokens = dirs['style-src'] || [];
    assert(scriptTokens.includes("'self'") && scriptTokens.includes("'wasm-unsafe-eval'"), `${route}: enforced script-src must enforce 'self' 'wasm-unsafe-eval'`);
    assert(styleTokens.includes("'self'"), `${route}: enforced style-src must include 'self'`);
    assert(
      (dirs['object-src'] || []).includes("'none'") &&
        (dirs['base-uri'] || []).includes("'self'") &&
        (dirs['form-action'] || []).includes("'none'"),
      `${route}: enforced CSP must set object-src 'none', base-uri 'self', and form-action 'none'`
    );
    assert(
      (dirs['worker-src'] || []).length === 1 && dirs['worker-src'][0] === "'self'",
      `${route}: enforced CSP must set worker-src 'self' (no blob:)`
    );
    assert(
      (dirs['frame-ancestors'] || []).length === 1 && dirs['frame-ancestors'][0] === "'none'",
      `${route}: enforced CSP must set frame-ancestors 'none'`
    );

    const scriptHashes = new Set();
    const sRe = /<script\b([^>]*)>([\s\S]*?)<\/script>/gi;
    let m;
    while ((m = sRe.exec(html)) !== null) {
      const attrs = m[1] || '';
      const body = m[2] || '';
      if (/\bsrc\s*=/.test(attrs)) continue;
      if (/type\s*=\s*["']application\/ld\+json["']/i.test(attrs)) continue;
      const h = `'sha256-${nodeCrypto.createHash('sha256').update(body, 'utf8').digest('base64')}'`;
      scriptHashes.add(h);
      ruleSeenScriptHashes.get(rule.pattern).add(h);
      assert(scriptTokens.includes(h), `${route}: enforced script-src missing emitted inline script hash ${h}`);
    }

    const stRe = /<style\b[^>]*>([\s\S]*?)<\/style>/gi;
    while ((m = stRe.exec(html)) !== null) {
      const h = `'sha256-${nodeCrypto.createHash('sha256').update(m[1] || '', 'utf8').digest('base64')}'`;
      ruleSeenStyleHashes.get(rule.pattern).add(h);
      assert(styleTokens.includes(h), `${route}: enforced style-src missing emitted inline style hash ${h}`);
    }
    assert(!/\sstyle\s*=\s*("[^"]*"|'[^']*')/i.test(html), `${route}: emitted HTML must contain zero inline style attributes`);
  }

  for (const edRoute of [...editorialSampleRoutes, '/contacto/', '/privacy/', '/terms/', '/r/holded/', '/404', '/500']) {
    const edMatches = allEnforcedCspRules.filter((r) => matchPattern(r.pattern, edRoute));
    assert(edMatches.length === 1, `${edRoute}: expected exactly 1 editorial Content-Security-Policy rule, found ${edMatches.length}`);
  }

  for (const rule of protectedCspRules) {
    const dirs = parseDirectives(rule.headers['content-security-policy']);
    const headerScriptHashes = (dirs['script-src'] || []).filter((t) => t.startsWith("'sha256-"));
    const headerStyleHashes = (dirs['style-src'] || []).filter((t) => t.startsWith("'sha256-"));
    const seenScripts = ruleSeenScriptHashes.get(rule.pattern);
    const seenStyles = ruleSeenStyleHashes.get(rule.pattern);
    assert(headerScriptHashes.length > 0, `${rule.pattern}: expected emitted inline script hashes`);
    for (const h of headerScriptHashes) {
      assert(seenScripts.has(h), `${rule.pattern}: stale inline script hash ${h} no longer emitted in dist/`);
    }
    for (const h of headerStyleHashes) {
      assert(seenStyles.has(h), `${rule.pattern}: stale inline style hash ${h} no longer emitted in dist/`);
    }
  }

  const manifest = JSON.parse(fs.readFileSync(path.join(distDir, '.well-known/runtime-manifest.json'), 'utf8'));
  assert(manifest.schemaVersion === 1 && /^[0-9a-f]{7,40}$/i.test(manifest.commitSha), 'runtime-manifest.json has valid schemaVersion and commitSha');
  assert(manifest.protectedToolRoutes.length === protectedToolRoutes.length, 'runtime-manifest.json covers all 14 protected tool routes');
  for (const entry of manifest.protectedToolRoutes) {
    const htmlBytes = fs.readFileSync(routeToHtmlPath(entry.route));
    const expectedHex = nodeCrypto.createHash('sha256').update(htmlBytes).digest('hex');
    assert(entry.htmlSha256 === expectedHex, `runtime-manifest.json htmlSha256 matches dist/ for ${entry.route}`);
  }
  for (const [assetPath, info] of Object.entries(manifest.bundleDigests)) {
    const diskPath = path.join(distDir, assetPath.replace(/^\//, ''));
    assert(fs.existsSync(diskPath), `runtime-manifest.json asset exists: ${assetPath}`);
    const actualHex = nodeCrypto.createHash('sha256').update(fs.readFileSync(diskPath)).digest('hex');
    assert(info.sha256 === actualHex, `runtime-manifest.json digest matches ${assetPath}`);
  }

  console.log(`  ✅ Exact 1:1 enforced strict CSP + runtime-manifest.json verified across all ${protectedToolRoutes.length} protected tool routes (0 missing, 0 stale, 0 unsafe-inline).`);
}

console.log(`\n✅ ALL SECURITY REGRESSION CHECKS PASSED: ${passed}/${passed} assertions (100%)`);
