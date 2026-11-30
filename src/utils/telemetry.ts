// src/utils/telemetry.ts
// Editorial-only strict allowlist telemetry helper (never imported by protected tool pages).
export type TelemetryEvent =
  | 'affiliate_click'
  | 'blog_tool_click'
  | 'midni_matrix_select';

export interface TelemetryProps {
  [key: string]: string | number | boolean | undefined;
}

const EVENT_ALLOWED_KEYS: Record<TelemetryEvent, readonly string[]> = {
  affiliate_click: ['partner', 'source_path', 'destination', 'transport_type'],
  blog_tool_click: ['blog_slug', 'tool_name', 'source_path', 'destination', 'transport_type'],
  midni_matrix_select: ['issue'],
};

/** Send strictly allowlisted editorial event metadata when Consent Mode GA4 is loaded. */
export function trackEvent(event: TelemetryEvent, props: TelemetryProps = {}): void {
  try {
    if (typeof window === 'undefined') return;
    const allowedKeys = EVENT_ALLOWED_KEYS[event];
    if (!allowedKeys) return;

    const safeProps: TelemetryProps = {};
    for (const key of allowedKeys) {
      const val = props[key];
      if (val !== undefined && (typeof val === 'string' || typeof val === 'number' || typeof val === 'boolean')) {
        safeProps[key] = typeof val === 'string' ? val.slice(0, 120) : val;
      }
    }

    const win = window as any;
    if (win.__firmarGaLoaded && typeof win.gtag === 'function') {
      win.gtag('event', event, safeProps);
    }
  } catch (_) {
    // Fail silently; never interrupt user interaction
  }
}
