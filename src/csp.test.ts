import { createHash } from 'node:crypto';
import { readFileSync } from 'node:fs';
import { describe, expect, it } from 'vitest';

/**
 * Which scripts the page's Content Security Policy lets run. Every inline script is named by its
 * SHA-256 hash, the page's own two and the one in the frame of the Python runner,
 * so an edit to one of those scripts must come with its new hash, or the browser refuses to run it.
 */
const page = readFileSync('index.html', 'utf8');
const sha256 = (text: string): string => `'sha256-${createHash('sha256').update(text, 'utf8').digest('base64')}'`;

const scriptSrc = (): string[] => {
  const policy = /http-equiv="Content-Security-Policy"\s+content="([^"]*)"/.exec(page)?.[1] ?? '';
  const directive = policy.split(';').map((part) => part.trim()).find((part) => part.startsWith('script-src '));
  return directive?.split(/\s+/).slice(1) ?? [];
};
const inlineScripts = [...page.matchAll(/<script(?![^>]*\bsrc=)[^>]*>([\s\S]*?)<\/script>/g)].map((match) => match[1]!);
/** The hash that the pinned shared component publishes for the script of its runner's frame. */
const sandboxHash = `'${/PYTHON_SANDBOX_SCRIPT_HASH = '(sha256-[^']+)'/.exec(readFileSync('node_modules/crypto-lab-hidden-bit/src/student/python/sandbox.ts', 'utf8'))?.[1]}'`;

describe('Content Security Policy', () => {
  it('names every inline script by its hash and allows nothing unsafe for scripts', () => {
    expect(inlineScripts).toHaveLength(2);
    expect(scriptSrc()).toEqual(["'self'", ...inlineScripts.map(sha256), sandboxHash, "'wasm-unsafe-eval'", 'blob:']);
  });

  it('has no inline event handler, which a hash cannot allow', () => {
    expect(page).not.toMatch(/<[^>]+\son[a-z]+\s*=/i);
  });
});
