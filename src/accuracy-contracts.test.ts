import { readFileSync } from 'node:fs';
import { describe, expect, it } from 'vitest';
import { getMaxMessageLength } from './crypto/wasm';

describe('literature accuracy contracts', () => {
  it('keeps the JavaScript capacity formula aligned with the native 4 KiB format', () => {
    expect(getMaxMessageLength(4096)).toBe(1361);
    expect(getMaxMessageLength(8192)).toBe(2726);
  });

  it('scopes timing prose to a fixed valid-input derivation count', () => {
    const spec = readFileSync('SPEC.md', 'utf8');
    expect(spec).toContain('Fixed valid-input derivation count');
    expect(spec).toContain('does not establish constant-time execution');
    expect(spec).not.toContain('timing-safe decryption');
    expect(spec).not.toContain('Success and failure paths have identical Argon2id timing');
  });

  it('states exact file-shape invariants without claiming statistical indistinguishability', () => {
    const invariants = readFileSync('INVARIANTS.md', 'utf8');
    expect(invariants).toContain('Construction starts from full-length CSPRNG output');
    expect(invariants).toContain('do not prove statistical or forensic indistinguishability');
    expect(invariants).not.toContain('The container MUST be statistically indistinguishable');
  });

  it('labels the visible passphrase score as a heuristic rather than entropy', () => {
    const source = readFileSync('src/ui/encrypt.ts', 'utf8');
    const html = readFileSync('index.html', 'utf8');
    expect(source).toContain('Character-mix heuristic');
    expect(html).toContain('character-mix heuristic cannot measure entropy');
    expect(source).not.toContain('~${result.bits} bits');
  });
});
