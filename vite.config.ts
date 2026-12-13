import { defineConfig } from 'vitest/config';
import pyodideAssets from 'crypto-lab-hidden-bit/vite-pyodide';
import pythonKit from 'crypto-lab-hidden-bit/vite-python-kit';

export default defineConfig({
  base: '/crypto-lab-ascon/',
  plugins: [
    pyodideAssets(),
    pythonKit({ fileName: 'ascon-python-kit.zip', prefix: 'ascon-python-kit' }),
  ],
  build: {
    sourcemap: true,
    rollupOptions: { input: { index: 'index.html' } },
  },
  // Scope vitest to unit tests; e2e/*.spec.ts belongs to Playwright, which
  // would otherwise be swept up by vitest's default include glob.
  test: {
    include: ['test/**/*.test.ts', 'src/**/*.test.ts'],
  },
});
