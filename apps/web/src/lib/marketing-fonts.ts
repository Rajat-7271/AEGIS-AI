import localFont from 'next/font/local';

/**
 * VelvetEdge marketing fonts (T7.1).
 *
 * Loaded only by the marketing surfaces — the root `app/page.tsx` landing
 * and the `(marketing)/layout.tsx` route group. Importing these here from
 * one shared module guarantees both consumers get byte-identical
 * `next/font` instances and that the console chrome (which never imports
 * this module) stays on Inter / JetBrains Mono.
 *
 * The CSS variables exposed below resolve at runtime through the
 * `font-velvet-display` / `font-velvet-body` / `font-velvet-mono`
 * Tailwind utilities declared in `tailwind.config.ts`.
 */

export const velvetDisplay = localFont({
  src: [
    { path: '../fonts/dm-serif-display-latin-400-normal.woff2', weight: '400' },
    { path: '../fonts/dm-serif-display-latin-400-italic.woff2', weight: '400', style: 'italic' },
  ],
  adjustFontFallback: 'Times New Roman',
  variable: '--font-velvet-display',
  display: 'swap',
});

export const velvetBody = localFont({
  src: [
    { path: '../fonts/poppins-latin-300-normal.woff2', weight: '300' },
    { path: '../fonts/poppins-latin-400-normal.woff2', weight: '400' },
    { path: '../fonts/poppins-latin-500-normal.woff2', weight: '500' },
    { path: '../fonts/poppins-latin-600-normal.woff2', weight: '600' },
    { path: '../fonts/poppins-latin-700-normal.woff2', weight: '700' },
  ],
  variable: '--font-velvet-body',
  display: 'swap',
});

export const velvetMono = localFont({
  src: [
    { path: '../fonts/source-code-pro-latin-400-normal.woff2', weight: '400' },
    { path: '../fonts/source-code-pro-latin-500-normal.woff2', weight: '500' },
  ],
  adjustFontFallback: false,
  variable: '--font-velvet-mono',
  display: 'swap',
  preload: false,
});

export const velvetFontVariables = [
  velvetDisplay.variable,
  velvetBody.variable,
  velvetMono.variable,
].join(' ');
