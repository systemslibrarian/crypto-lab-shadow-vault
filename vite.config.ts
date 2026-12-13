/// <reference types="vitest/config" />
import { defineConfig } from 'vite';
import pyodideAssets from 'crypto-lab-hidden-bit/vite-pyodide';
import pythonKit from 'crypto-lab-hidden-bit/vite-python-kit';

const base = '/crypto-lab-shadow-vault/';

export default defineConfig({
  base,
  plugins: [
    pyodideAssets(),
    pythonKit({ fileName: 'shadow-vault-python-kit.zip', prefix: 'shadow-vault-python-kit' }),
  ],
  build: {
    outDir: 'dist',
    target: 'esnext',
  },
  test: {
    include: ['src/**/*.test.ts'],
    exclude: ['e2e/**', 'tests/browser/**', 'node_modules/**', 'dist/**'],
    environment: 'node',
    testTimeout: 30_000,
    hookTimeout: 30_000,
  },
});
