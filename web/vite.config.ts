import { defineConfig } from 'vitest/config';

export default defineConfig({
  build: {
    target: 'es2022',
  },
  plugins: [
    {
      name: 'bearnet-development-csp',
      transformIndexHtml(html, context) {
        if (!context.server) return html;
        return html.replace(/<meta\s+http-equiv="Content-Security-Policy"[^>]*>\s*/, '');
      },
    },
  ],
  test: {
    environment: 'jsdom',
    include: ['src/**/*.test.{ts,tsx}'],
    setupFiles: ['./src/test/setup.ts'],
    clearMocks: true,
    restoreMocks: true,
    unstubGlobals: true,
  },
});
