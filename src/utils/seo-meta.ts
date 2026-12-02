import { execSync } from 'node:child_process';

export const SITE_URL = 'https://firmarpdfcertificado.com';
export const REPO_URL = 'https://github.com/aj00100/firmarpdfcertificado';

let cachedGitShortSha: string | null = null;

/** Resolve the release/build git short SHA dynamically (Cloudflare Pages, GitHub Actions, or local HEAD) with safe fallback. */
export function getGitShortSha(): string {
  if (cachedGitShortSha) return cachedGitShortSha;
  const ciSha = process.env.CF_PAGES_COMMIT_SHA?.trim() || process.env.GITHUB_SHA?.trim();
  if (ciSha && /^[0-9a-f]{7,40}$/i.test(ciSha)) {
    cachedGitShortSha = ciSha.slice(0, 7);
    return cachedGitShortSha;
  }
  try {
    cachedGitShortSha = execSync('git rev-parse --short HEAD', { encoding: 'utf8' }).trim() || 'main';
  } catch {
    cachedGitShortSha = 'main';
  }
  return cachedGitShortSha;
}

export interface PageSeoInput {
  title: string;
  description: string;
  canonicalPath?: string;
  pathname: string;
  noindex?: boolean;
  isToolPage?: boolean;
}

export interface PageSeoResult {
  canonicalUrl: string;
  computedTitle: string;
  ogImageUrl: string;
  gitShortSha: string;
  commitUrl: string;
  schemaGraph: Record<string, unknown>[];
}

/** Build shared canonical, breadcrumb, and schema.org metadata for both layouts. */
export function buildPageSeoMeta(input: PageSeoInput): PageSeoResult {
  const { title, description, canonicalPath, pathname, noindex = false, isToolPage } = input;
  const rawPath = canonicalPath ?? pathname;
  const normalizedPath = rawPath.replace(/^\/+|\/+$/g, '');
  const canonicalUrl = `${SITE_URL}${normalizedPath ? `/${normalizedPath}/` : '/'}`;

  const computedTitle =
    title.includes('FirmarPDF') || title.length > 45
      ? title
      : `${title} — FirmarPDFCertificado`;

  const ogImageUrl = `${SITE_URL}/og-image.png`;
  const pathSegments = normalizedPath ? normalizedPath.split('/') : [];
  const pageCleanName = title.split('—')[0].trim();

  const nonToolPaths = ['blog', 'ayuda', 'contacto', 'sobre-nosotros', 'terms', 'privacy', 'r', '404', '500'];
  const isApp = isToolPage ?? (!noindex && (pathSegments.length === 0 || !nonToolPaths.includes(pathSegments[0])));

  const breadcrumbItems: { name: string; url: string }[] = [
    { name: 'Inicio', url: `${SITE_URL}/` },
  ];

  if (pathSegments.length > 0) {
    if (pathSegments[0] === 'blog') {
      breadcrumbItems.push({ name: 'Blog y Guías', url: `${SITE_URL}/blog/` });
      if (pathSegments.length > 1) {
        breadcrumbItems.push({ name: pageCleanName, url: canonicalUrl });
      }
    } else if (pathSegments[0] === 'ayuda') {
      const helpIndexUrl = `${SITE_URL}/ayuda/error-saf-45/`;
      breadcrumbItems.push({ name: 'Centro de Ayuda', url: helpIndexUrl });
      if (pathSegments.length > 1 && canonicalUrl !== helpIndexUrl) {
        breadcrumbItems.push({ name: pageCleanName, url: canonicalUrl });
      }
    } else {
      breadcrumbItems.push({ name: pageCleanName, url: canonicalUrl });
    }
  }

  const gitShortSha = getGitShortSha();
  const commitUrl = gitShortSha === 'main' ? `${REPO_URL}/commits/main` : `${REPO_URL}/commit/${gitShortSha}`;
  const orgId = `${SITE_URL}/#organization`;
  const schemaGraph: Record<string, unknown>[] = [
    {
      '@type': 'Organization',
      '@id': orgId,
      name: 'FirmarPDFCertificado',
      url: `${SITE_URL}/`,
      logo: `${SITE_URL}/android-chrome-512x512.png`,
      areaServed: 'ES',
      publishingPrinciples: `${SITE_URL}/sobre-nosotros/`,
      sameAs: [REPO_URL],
      contactPoint: {
        '@type': 'ContactPoint',
        contactType: 'customer support',
        email: 'contacto@firmarpdfcertificado.com',
        url: `${SITE_URL}/contacto/`,
        availableLanguage: ['es-ES', 'es'],
      },
    },
  ];

  if (isApp) {
    schemaGraph.push({
      '@type': 'WebApplication',
      '@id': `${canonicalUrl}#webapp`,
      name: 'FirmarPDFCertificado',
      url: canonicalUrl,
      applicationCategory: 'BusinessApplication',
      operatingSystem: 'Cualquier navegador moderno (Windows, macOS, Linux, iOS, Android)',
      browserRequirements: 'Requiere JavaScript y navegador con soporte Web Crypto',
      inLanguage: 'es-ES',
      description,
      softwareVersion: gitShortSha,
      releaseNotes: `${SITE_URL}/.well-known/runtime-manifest.json`,
      featureList: [
        'Sitio estático compilado con Astro y servido desde Cloudflare Pages sin backend propio de procesamiento',
        'Procesamiento 100% local en navegador (Web Crypto API, pdf-lib y Web Worker)',
        'Rutas de herramientas aisladas sin Google Analytics ni telemetría (ToolLayout)',
        'Cabecera HTTP Content-Security-Policy estricta (form-action none, object-src none, sin scripts inline arbitrarios ni CDN externos)',
        'Build verificado en GitHub Actions con SBOM CycloneDX, prueba Chromium sin exfiltración, atestación SLSA Build Level 2 y manifiesto SHA-256 público',
      ],
      isAccessibleForFree: true,
      offers: {
        '@type': 'Offer',
        price: '0',
        priceCurrency: 'EUR',
        areaServed: 'ES',
      },
      publisher: { '@id': orgId },
    });
  }

  if (isApp || pathSegments[0] === 'sobre-nosotros') {
    schemaGraph.push({
      '@type': 'SoftwareSourceCode',
      '@id': `${SITE_URL}/#source-code`,
      name: 'FirmarPDFCertificado — Código Fuente Cliente',
      codeRepository: REPO_URL,
      version: gitShortSha,
      programmingLanguage: ['TypeScript', 'Astro', 'JavaScript'],
      runtimePlatform: 'Static Astro on Cloudflare Pages; Client-Side Web Browser (Web Crypto API / Web Worker)',
      author: { '@id': orgId },
    });
  }

  if (breadcrumbItems.length > 1) {
    schemaGraph.push({
      '@type': 'BreadcrumbList',
      itemListElement: breadcrumbItems.map((item, idx) => ({
        '@type': 'ListItem',
        position: idx + 1,
        name: item.name,
        item: item.url,
      })),
    });
  }

  return {
    canonicalUrl,
    computedTitle,
    ogImageUrl,
    gitShortSha,
    commitUrl,
    schemaGraph,
  };
}
