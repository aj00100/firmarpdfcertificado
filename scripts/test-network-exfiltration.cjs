#!/usr/bin/env node
/**
 * Real-Browser (Chromium / Playwright) Network Exfiltration & Storage Isolation Test
 *
 * Serves dist/ locally with the exact HTTP headers from dist/_headers, runs a full
 * client-side PDF signing flow using a freshly generated test PDF + PKCS#12 certificate,
 * and asserts:
 *   1. ZERO outbound network requests outside http://127.0.0.1:<port>, blob:, or data:.
 *   2. ZERO POST/PUT/PATCH/DELETE requests anywhere during signing.
 *   3. ZERO console.error or uncaught pageerror exceptions (including CSP violations).
 *   4. ZERO localStorage or sessionStorage keys written during signing.
 *   5. Signed PDF download button (#download-btn) becomes visible with a valid blob: URL.
 *
 * Usage:
 *   npm run build && node scripts/test-network-exfiltration.cjs
 */

const fs = require('node:fs');
const http = require('node:http');
const os = require('node:os');
const path = require('node:path');
const { execFileSync } = require('node:child_process');

const DIST_DIR = path.resolve(__dirname, '..', 'dist');
const HEADERS_FILE = path.join(DIST_DIR, '_headers');

const MIME_TYPES = {
  '.html': 'text/html; charset=utf-8',
  '.js': 'application/javascript; charset=utf-8',
  '.mjs': 'application/javascript; charset=utf-8',
  '.css': 'text/css; charset=utf-8',
  '.json': 'application/json; charset=utf-8',
  '.svg': 'image/svg+xml',
  '.png': 'image/png',
  '.ico': 'image/x-icon',
  '.woff2': 'font/woff2',
  '.wasm': 'application/wasm',
  '.txt': 'text/plain; charset=utf-8',
};

function parseCloudflareHeaders(filePath) {
  const rules = [];
  if (!fs.existsSync(filePath)) return rules;
  let current = null;
  for (const raw of fs.readFileSync(filePath, 'utf8').split(/\r?\n/)) {
    const trimmed = raw.trim();
    if (!trimmed || trimmed.startsWith('#')) continue;
    if (!raw.startsWith(' ') && !raw.startsWith('\t')) {
      current = { pattern: trimmed, headers: {} };
      rules.push(current);
    } else if (current) {
      const idx = trimmed.indexOf(':');
      if (idx > 0) {
        const k = trimmed.slice(0, idx).trim();
        const v = trimmed.slice(idx + 1).trim();
        current.headers[k] = v;
      }
    }
  }
  return rules;
}

function matchPattern(pattern, pathname) {
  if (pattern === '/*') return true;
  if (pattern.endsWith('*')) {
    return pathname.startsWith(pattern.slice(0, -1));
  }
  return pathname === pattern || pathname === `${pattern}/` || `${pathname}/` === pattern;
}

function startStaticServer() {
  const headerRules = parseCloudflareHeaders(HEADERS_FILE);
  const server = http.createServer((req, res) => {
    const urlObj = new URL(req.url || '/', 'http://127.0.0.1');
    let pathname = decodeURIComponent(urlObj.pathname);
    let filePath = path.join(DIST_DIR, pathname);
    if (fs.existsSync(filePath) && fs.statSync(filePath).isDirectory()) {
      filePath = path.join(filePath, 'index.html');
    }
    if (!fs.existsSync(filePath) || !filePath.startsWith(DIST_DIR)) {
      res.writeHead(404);
      res.end('Not found');
      return;
    }

    const ext = path.extname(filePath).toLowerCase();
    const outHeaders = { 'Content-Type': MIME_TYPES[ext] || 'application/octet-stream' };
    for (const rule of headerRules) {
      if (matchPattern(rule.pattern, pathname)) {
        Object.assign(outHeaders, rule.headers);
      }
    }
    // Strip HSTS on local HTTP loopback
    delete outHeaders['Strict-Transport-Security'];

    res.writeHead(200, outHeaders);
    fs.createReadStream(filePath).pipe(res);
  });

  return new Promise((resolve, reject) => {
    server.on('error', reject);
    server.listen(0, '127.0.0.1', () => {
      const { port } = server.address();
      resolve({ server, baseUrl: `http://127.0.0.1:${port}` });
    });
  });
}

function buildMinimalValidPdf() {
  const chunks = [];
  const offsets = [0];
  let pos = 0;
  const push = (str) => {
    const b = Buffer.from(str, 'ascii');
    chunks.push(b);
    pos += b.length;
  };
  push('%PDF-1.4\n');
  const objects = [
    '1 0 obj\n<< /Type /Catalog /Pages 2 0 R >>\nendobj\n',
    '2 0 obj\n<< /Type /Pages /Kids [3 0 R] /Count 1 >>\nendobj\n',
    '3 0 obj\n<< /Type /Page /Parent 2 0 R /MediaBox [0 0 595 842] /Contents 4 0 R >>\nendobj\n',
    '4 0 obj\n<< /Length 22 >>\nstream\nBT /F1 12 Tf ET\nendstream\nendobj\n',
  ];
  for (const obj of objects) {
    offsets.push(pos);
    push(obj);
  }
  const xrefPos = pos;
  push(`xref\n0 ${offsets.length}\n0000000000 65535 f \n`);
  for (let i = 1; i < offsets.length; i++) {
    push(`${String(offsets[i]).padStart(10, '0')} 00000 n \n`);
  }
  push(`trailer\n<< /Size ${offsets.length} /Root 1 0 R >>\nstartxref\n${xrefPos}\n%%EOF\n`);
  return Buffer.concat(chunks);
}

function createTempFixtures() {
  const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), 'fpc-net-test-'));
  const pdfPath = path.join(tmpDir, 'sample.pdf');
  const keyPath = path.join(tmpDir, 'key.pem');
  const certPath = path.join(tmpDir, 'cert.pem');
  const p12Path = path.join(tmpDir, 'test-cert.p12');
  const password = 'TestPassword123!';

  fs.writeFileSync(pdfPath, buildMinimalValidPdf());
  execFileSync('openssl', [
    'req', '-x509', '-newkey', 'rsa:2048', '-nodes',
    '-keyout', keyPath, '-out', certPath, '-days', '30',
    '-subj', '/CN=TEST SIGNER - 12345678Z/serialNumber=IDCES-12345678Z/C=ES',
  ], { stdio: 'pipe' });
  execFileSync('openssl', [
    'pkcs12', '-export', '-out', p12Path,
    '-inkey', keyPath, '-in', certPath,
    '-passout', `pass:${password}`,
  ], { stdio: 'pipe' });

  return { tmpDir, pdfPath, p12Path, password };
}

async function main() {
  if (!fs.existsSync(path.join(DIST_DIR, 'index.html'))) {
    console.error('❌ dist/index.html not found. Run `npm run build` first.');
    process.exit(1);
  }

  let playwright;
  try {
    playwright = require('playwright');
  } catch {
    console.error('❌ Playwright is not installed. Run: npm install --no-save playwright@1.65.2 && npx playwright install chromium');
    process.exit(1);
  }

  const fixtures = createTempFixtures();
  const { server, baseUrl } = await startStaticServer();
  const allowedOrigin = new URL(baseUrl).origin;

  const violations = [];
  const allRequests = [];
  const requestFailures = [];
  const consoleErrors = [];
  const pageErrors = [];

  let browser;
  try {
    browser = await playwright.chromium.launch({ headless: true });
    const context = await browser.newContext({ acceptDownloads: true });
    const page = await context.newPage();

    page.on('request', (req) => {
      const url = req.url();
      const method = req.method();
      allRequests.push({ method, url });

      const isAllowedScheme = url.startsWith('blob:') || url.startsWith('data:');
      const isSameOrigin = url.startsWith(allowedOrigin + '/') || url === allowedOrigin;
      if (!isAllowedScheme && !isSameOrigin) {
        violations.push(`External request blocked/detected: ${method} ${url}`);
      }
      if (!['GET', 'HEAD'].includes(method)) {
        violations.push(`Non-GET request detected: ${method} ${url}`);
      }
    });

    page.on('requestfailed', (req) => {
      requestFailures.push(`${req.method()} ${req.url()} (${req.failure()?.errorText || 'failed'})`);
    });

    page.on('console', (msg) => {
      if (msg.type() === 'error') consoleErrors.push(msg.text());
    });
    page.on('pageerror', (err) => {
      pageErrors.push(String(err));
    });

    console.log(`=== Navigating to ${baseUrl}/ ===`);
    const workerScriptPromise = page.waitForResponse(
      (res) =>
        /\/_astro\/signer\.worker-[^/]+\.js$/.test(new URL(res.url()).pathname) &&
        res.status() === 200,
      { timeout: 10000 }
    );
    await page.goto(`${baseUrl}/`, { waitUntil: 'networkidle' });
    await workerScriptPromise;
    await page.evaluate(
      () =>
        new Promise((resolve) => {
          if (typeof window.requestIdleCallback === 'function') {
            window.requestIdleCallback(() => resolve(true), { timeout: 200 });
          } else {
            setTimeout(() => resolve(true), 100);
          }
        })
    );

    const preOfflineCount = allRequests.length;
    console.log('=== Switching Chromium offline (Airplane Mode: context.setOffline(true)) ===');
    await context.setOffline(true);

    console.log('=== Uploading test PDF + PKCS#12 & running local signing offline ===');
    await page.setInputFiles('#pdf-input', fixtures.pdfPath);
    await page.setInputFiles('#p12-input', fixtures.p12Path);
    await page.fill('#cert-password', fixtures.password);
    await page.click('#sign-btn');

    await page.waitForSelector('#result-container:not(.hidden)', { timeout: 20000 });
    const postSignPreBlobCount = allRequests.length;
    const downloadHref = await page.getAttribute('#download-btn', 'href');
    if (!downloadHref || !downloadHref.startsWith('blob:')) {
      violations.push(`Expected #download-btn href to start with blob:, got: ${downloadHref}`);
    } else {
      const signedHeader = await page.evaluate(async (href) => {
        const res = await fetch(href);
        const bytes = new Uint8Array(await res.arrayBuffer());
        return {
          size: bytes.length,
          head: String.fromCharCode(...bytes.slice(0, 5)),
        };
      }, downloadHref);
      if (signedHeader.head !== '%PDF-' || signedHeader.size < 2000) {
        violations.push(`Invalid offline signed PDF blob: head=${signedHeader.head}, size=${signedHeader.size}`);
      }
    }

    if (postSignPreBlobCount !== preOfflineCount) {
      const preBlobReqs = allRequests.slice(preOfflineCount, postSignPreBlobCount).map((r) => `${r.method} ${r.url}`);
      violations.push(`Request(s) attempted during offline signing: ${preBlobReqs.join(', ')}`);
    }
    const postOfflineNetworkReqs = allRequests
      .slice(preOfflineCount)
      .filter((r) => !r.url.startsWith('blob:') && !r.url.startsWith('data:'));
    if (postOfflineNetworkReqs.length > 0) {
      const extraReqs = postOfflineNetworkReqs.map((r) => `${r.method} ${r.url}`);
      violations.push(`Network request(s) attempted after offline switch: ${extraReqs.join(', ')}`);
    }
    for (const rf of requestFailures) violations.push(`Failed request: ${rf}`);

    const storageState = await page.evaluate(() => ({
      localStorageKeys: Object.keys(window.localStorage),
      sessionStorageKeys: Object.keys(window.sessionStorage),
    }));
    if (storageState.localStorageKeys.length > 0) {
      violations.push(`localStorage written during signing: ${storageState.localStorageKeys.join(', ')}`);
    }
    if (storageState.sessionStorageKeys.length > 0) {
      violations.push(`sessionStorage written during signing: ${storageState.sessionStorageKeys.join(', ')}`);
    }

    // Smoke-check remaining 4 tool studio routes online under enforced strict CSP
    await context.setOffline(false);
    const studioRoutes = [
      '/validar-firma-digital-pdf/',
      '/comprobar-validez-certificado-digital/',
      '/quitar-firma-digital-pdf/',
      '/verificador-qr-verifactu/',
    ];
    for (const route of studioRoutes) {
      console.log(`=== Smoke-checking studio route online: ${baseUrl}${route} ===`);
      const resp = await page.goto(`${baseUrl}${route}`, { waitUntil: 'networkidle' });
      if (!resp || !resp.ok()) {
        violations.push(`${route}: HTTP ${resp ? resp.status() : 'no response'}`);
      }
      const routeStorage = await page.evaluate(() => ({
        localStorageKeys: Object.keys(window.localStorage),
        sessionStorageKeys: Object.keys(window.sessionStorage),
      }));
      if (routeStorage.localStorageKeys.length > 0) {
        violations.push(`${route}: localStorage written: ${routeStorage.localStorageKeys.join(', ')}`);
      }
      if (routeStorage.sessionStorageKeys.length > 0) {
        violations.push(`${route}: sessionStorage written: ${routeStorage.sessionStorageKeys.join(', ')}`);
      }
    }

    for (const ce of consoleErrors) violations.push(`Console error: ${ce}`);
    for (const pe of pageErrors) violations.push(`Page error: ${pe}`);

    console.log(`  Total requests observed : ${allRequests.length} (post-offline network: ${postOfflineNetworkReqs.length})`);
    console.log(`  Signed PDF blob URL     : ${downloadHref ? 'present' : 'missing'}`);
    console.log(`  localStorage keys       : ${storageState.localStorageKeys.length}`);
    console.log(`  sessionStorage keys     : ${storageState.sessionStorageKeys.length}`);

    if (violations.length > 0) {
      console.error('\n❌ NETWORK EXFILTRATION / OFFLINE ISOLATION TEST FAILED:');
      for (const v of violations) console.error(`  - ${v}`);
      process.exit(1);
    }

    console.log('\n✅ ZERO-EXFILTRATION & AIRPLANE-MODE SIGNING TEST PASSED (0 external requests, 0 post-offline network requests, 0 POSTs, 0 storage writes)');
  } finally {
    if (browser) await browser.close();
    server.close();
    fs.rmSync(fixtures.tmpDir, { recursive: true, force: true });
  }
}

main().catch((err) => {
  console.error('❌ Test runner error:', err);
  process.exit(1);
});
