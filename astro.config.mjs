import { defineConfig } from 'astro/config';
import tailwindcss from '@tailwindcss/vite';
import sitemap from '@astrojs/sitemap';

export default defineConfig({
  site: 'https://firmarpdfcertificado.com',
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
    }),
  ],
});
