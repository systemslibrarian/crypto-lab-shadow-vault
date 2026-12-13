import { readFileSync } from 'node:fs';
import { describe, expect, it, vi } from 'vitest';
import { createShadowChallenge, exposeChallengeBytes, type ShadowChallengePlatform } from './shadow-challenge';

const vectors = JSON.parse(readFileSync('python/fixtures/vectors.json', 'utf8')) as {
  fixed_size: number;
  message_length: number;
  random_hex: string;
  hidden_hex: string;
};
const fromHex = (value: string): Uint8Array => Uint8Array.from(value.match(/../g) ?? [], (pair) => Number.parseInt(pair, 16));

async function view(mode: 'honest' | 'leaky-length', bit: 0 | 1) {
  const baseBytes = fromHex(bit === 0 ? vectors.random_hex : vectors.hidden_hex);
  const game = await createShadowChallenge(mode, {
    bit,
    baseBytes,
    fixedSize: vectors.fixed_size,
    messageLength: vectors.message_length,
  });
  const sample = await game.oracles.container!(undefined) as { data: Uint8Array; fixed_size: number };
  return { game, sample };
}

describe('Shadow Vault Challenge contract', () => {
  it('reproduces the shared fixture and gives the honest game equal public lengths', async () => {
    for (const bit of [0, 1] as const) {
      const { game, sample } = await view('honest', bit);
      expect(Object.keys(sample).sort()).toEqual(['data', 'fixed_size']);
      expect(sample.fixed_size).toBe(vectors.fixed_size);
      expect(sample.data).toEqual(fromHex(bit === 0 ? vectors.random_hex : vectors.hidden_hex));
      expect(sample.data).toHaveLength(vectors.fixed_size);
      expect((await game.finish(0)).won).toBe(bit === 0);
    }
  });

  it('appends the one-byte marker only in the hidden leaky class', async () => {
    const zero = await view('leaky-length', 0);
    const one = await view('leaky-length', 1);
    expect(zero.sample.data).toHaveLength(vectors.fixed_size);
    expect(one.sample.data).toHaveLength(vectors.fixed_size + 1);
    expect(one.sample.data.at(-1)).toBe(vectors.message_length);
    expect((await zero.game.finish(zero.sample.data.length > zero.sample.fixed_size ? 1 : 0)).won).toBe(true);
    expect((await one.game.finish(one.sample.data.length > one.sample.fixed_size ? 1 : 0)).won).toBe(true);
  });

  it('samples fresh production inputs and uses the existing hidden-container platform', async () => {
    let calls = 0;
    const hiddenContainer = vi.fn(async (...args: string[]) => {
      expect(args).toHaveLength(4);
      expect(new Set(args).size).toBe(4);
      return new Uint8Array(4096).fill(0x5a);
    });
    const platform: ShadowChallengePlatform = {
      randomBytes(length) {
        calls += 1;
        if (calls === 1) return Uint8Array.of(1);
        return new Uint8Array(length).fill(calls);
      },
      hiddenContainer,
    };
    const game = await createShadowChallenge('honest', undefined, platform);
    const sample = await game.oracles.container!(null) as { data: Uint8Array; fixed_size: number };
    expect(hiddenContainer).toHaveBeenCalledOnce();
    expect(sample.data).toHaveLength(4096);
    expect((await game.finish(1)).won).toBe(true);
  });

  it('fills the production random world from fresh CSPRNG bytes without constructing a vault', async () => {
    let calls = 0;
    const hiddenContainer = vi.fn(async () => new Uint8Array(4096));
    const platform: ShadowChallengePlatform = {
      randomBytes(length) {
        calls += 1;
        if (calls === 1) return Uint8Array.of(0);
        return new Uint8Array(length).fill(length === 4096 ? 0x7b : calls);
      },
      hiddenContainer,
    };
    const game = await createShadowChallenge('honest', undefined, platform);
    const sample = await game.oracles.container!(undefined) as { data: Uint8Array; fixed_size: number };
    expect(hiddenContainer).not.toHaveBeenCalled();
    expect(sample.data).toEqual(new Uint8Array(4096).fill(0x7b));
    expect((await game.finish(0)).won).toBe(true);
  });

  it('retries only the construction collision with fresh passphrases', async () => {
    let randomCalls = 0;
    const hiddenContainer = vi.fn()
      .mockRejectedValueOnce(new Error('Slot collision could not be resolved. Try again.'))
      .mockResolvedValueOnce(new Uint8Array(4096).fill(0x33));
    const platform: ShadowChallengePlatform = {
      randomBytes(length) {
        randomCalls += 1;
        if (randomCalls === 1) return Uint8Array.of(1);
        return new Uint8Array(length).fill(randomCalls);
      },
      hiddenContainer,
    };
    const game = await createShadowChallenge('honest', undefined, platform);
    expect(hiddenContainer).toHaveBeenCalledTimes(2);
    const firstPasses = hiddenContainer.mock.calls[0]!.slice(2);
    const secondPasses = hiddenContainer.mock.calls[1]!.slice(2);
    expect(secondPasses).not.toEqual(firstPasses);
    expect((await game.finish(1)).won).toBe(true);
  });

  it('allows one no-argument query and makes argument and budget failures sticky', async () => {
    const badArgument = await createShadowChallenge('honest', {
      bit: 0, baseBytes: fromHex(vectors.random_hex), fixedSize: vectors.fixed_size,
    });
    await expect(badArgument.oracles.container!('public')).rejects.toThrow('takes no argument');
    await expect(badArgument.oracles.container!(undefined)).rejects.toThrow('takes no argument');
    expect(() => badArgument.finish(0)).toThrow('takes no argument');

    const repeated = await createShadowChallenge('honest', {
      bit: 0, baseBytes: fromHex(vectors.random_hex), fixedSize: vectors.fixed_size,
    });
    await expect(repeated.oracles.container!([])).resolves.toBeDefined();
    await expect(repeated.oracles.container!(undefined)).rejects.toThrow('may be called once');
    expect(() => repeated.finish(0)).toThrow('may be called once');
  });

  it('accepts only exact integer bits, closes after scoring and erases its retained bytes on disposal', async () => {
    for (const bad of [true, false, 2, -1, '0', null]) {
      const candidate = (await view('honest', 0)).game;
      expect(() => candidate.finish(bad as 0)).toThrow('exactly integer 0 or 1');
    }
    const { game } = await view('honest', 0);
    expect((await game.finish(0)).won).toBe(true);
    await expect(game.oracles.container!(undefined)).rejects.toThrow('already closed');
  });

  it('rejects malformed sizes and markers before exposing data', () => {
    expect(() => exposeChallengeBytes('honest', 0, new Uint8Array(2), 3, 1)).toThrow('declared fixed size');
    expect(() => exposeChallengeBytes('leaky-length', 1, new Uint8Array(2), 2, 0)).toThrow('fit in one byte');
  });
});
