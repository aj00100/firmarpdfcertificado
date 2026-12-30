import { defineConfig } from 'astro/config';
import tailwindcss from '@tailwindcss/vite';
import sitemap from '@astrojs/sitemap';
import { execFileSync } from 'node:child_process';
import fs from 'node:fs';
import path from 'node:path';

const SITE_ORIGIN = 'https://firmarpdfcertificado.com';
const PAGES_DIR = path.resolve('src/pages');

function getRouteLastmod(pageUrl) {
  try {
    const pathname = new URL(pageUrl).pathname;
    const rel = pathname === '/' ? 'index' : pathname.replace(/^\/|\/$/g, '');
    const candidates = [
      path.join(PAGES_DIR, `${rel}.astro`),
      path.join(PAGES_DIR, rel, 'index.astro'),
    ];
    const srcFile = candidates.find((p) => fs.existsSync(p));
    if (!srcFile) return undefined;
    const iso = execFileSync('git', ['log', '-1', '--format=%cI', '--', srcFile], {
      encoding: 'utf8',
    }).trim();
    return iso || undefined;
  } catch {
    return undefined;
  }
}

export default defineConfig({
  site: SITE_ORIGIN,
  trailingSlash: 'always',
  vite: {
    plugins: [tailwindcss()],
    server: {
      host: process.env.DEV_EXPOSE === '1',
      allowedHosts: process.env.DEV_EXPOSE === '1' ? true : ['localhost', '127.0.0.1'],
    },
    worker: {
      format: 'es',
    },
  },
  integrations: [
    sitemap({
      filter: (page) =>
        !page.includes('/r/holded/') &&
        !page.includes('/r/qonto/') &&
        !page.includes('/terms/') &&
        !page.includes('/privacy/') &&
        !page.endsWith('/404/') &&
        !page.endsWith('/500/'),
      serialize: (item) => {
        const lastmod = getRouteLastmod(item.url);
        return lastmod ? { ...item, lastmod } : item;
      },
    }),
  ],
});
