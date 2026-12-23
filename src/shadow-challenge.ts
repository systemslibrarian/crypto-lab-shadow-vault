import type { StudentGame, StudentQuery, WireValue } from 'crypto-lab-hidden-bit/experiments';
import { createContainer, initCrypto } from './crypto/wasm.js';

export type ShadowChallengeMode = 'honest' | 'leaky-length';

export interface ShadowChallengePlatform {
  randomBytes(length: number): Uint8Array;
  hiddenContainer(realMessage: string, decoyMessage: string, realPassphrase: string, decoyPassphrase: string): Promise<Uint8Array>;
}

export interface ShadowChallengeFixture {
  readonly bit: 0 | 1;
  readonly baseBytes: Uint8Array;
  readonly fixedSize: number;
  readonly messageLength?: number;
}

const PRODUCTION_SIZE = 4096;

const webPlatform: ShadowChallengePlatform = {
  randomBytes: (length) => crypto.getRandomValues(new Uint8Array(length)),
  hiddenContainer: async (realMessage, decoyMessage, realPassphrase, decoyPassphrase) => {
    const selfTest = await initCrypto();
    if (!selfTest.passed) throw new Error('The Rust/WASM crypto self-test did not pass.');
    const result = await createContainer(realMessage, decoyMessage, realPassphrase, decoyPassphrase, {
      containerSize: PRODUCTION_SIZE,
      argon2Params: { memory: 16384, iterations: 2, parallelism: 1, hashLength: 64 },
    });
    return result.container.slice();
  },
};

function freshBit(platform: ShadowChallengePlatform): 0 | 1 {
  const sample = platform.randomBytes(1);
  if (!(sample instanceof Uint8Array) || sample.length !== 1) {
    throw new Error('Random source returned an invalid hidden-bit sample.');
  }
  return (sample[0]! & 1) as 0 | 1;
}

function randomLabel(platform: ShadowChallengePlatform, label: string): string {
  const bytes = platform.randomBytes(18);
  if (!(bytes instanceof Uint8Array) || bytes.length !== 18) {
    throw new Error('Random source returned invalid challenge material.');
  }
  return `${label}-${Array.from(bytes, (byte) => byte.toString(16).padStart(2, '0')).join('')}`;
}

function noArgument(raw: unknown): boolean {
  return raw === undefined || raw === null || (Array.isArray(raw) && raw.length === 0);
}

function checkedBase(bytes: Uint8Array, fixedSize: number): Uint8Array {
  if (!(bytes instanceof Uint8Array) || Object.getPrototypeOf(bytes) !== Uint8Array.prototype) {
    throw new TypeError('Challenge construction returned an invalid byte string.');
  }
  if (!Number.isInteger(fixedSize) || fixedSize < 1 || fixedSize > 16_384 || bytes.length !== fixedSize) {
    throw new Error('Challenge construction did not return its declared fixed size.');
  }
  return bytes.slice();
}

export function exposeChallengeBytes(
  mode: ShadowChallengeMode,
  bit: 0 | 1,
  baseBytes: Uint8Array,
  fixedSize: number,
  messageLength: number,
): Uint8Array {
  const base = checkedBase(baseBytes, fixedSize);
  if (mode === 'honest' || bit === 0) return base;
  if (!Number.isInteger(messageLength) || messageLength < 1 || messageLength > 255) {
    throw new Error('The leaky teaching marker must fit in one byte.');
  }
  const exposed = new Uint8Array(base.length + 1);
  exposed.set(base);
  exposed[base.length] = messageLength;
  return exposed;
}

async function hiddenContainerWithRetries(
  realMessage: string,
  decoyMessage: string,
  platform: ShadowChallengePlatform,
): Promise<Uint8Array> {
  let collision: Error | undefined;
  for (let attempt = 0; attempt < 8; attempt += 1) {
    const realPassphrase = randomLabel(platform, 'real-pass');
    const decoyPassphrase = randomLabel(platform, 'decoy-pass');
    try {
      return await platform.hiddenContainer(realMessage, decoyMessage, realPassphrase, decoyPassphrase);
    } catch (cause) {
      const error = cause instanceof Error ? cause : new Error('Hidden-container generation failed.');
      if (!error.message.includes('Slot collision could not be resolved')) throw error;
      collision = error;
    }
  }
  throw new Error(`Challenge generation exhausted fresh collision retries: ${collision?.message ?? 'unknown collision failure'}`);
}

/**
 * Both worlds draw the same random filler and build the same real container;
 * the hidden bit only chooses which of the two the program receives. A game
 * therefore takes the same work and time to prepare in either world, so a
 * program that measures the time between games learns nothing about the bit.
 */
async function productionBase(bit: 0 | 1, platform: ShadowChallengePlatform): Promise<{ bytes: Uint8Array; messageLength: number }> {
  const realMessage = randomLabel(platform, 'hidden');
  const decoyMessage = randomLabel(platform, 'cover');
  const messageLength = new TextEncoder().encode(realMessage).length;
  const filler = platform.randomBytes(PRODUCTION_SIZE);
  if (!(filler instanceof Uint8Array) || filler.length !== PRODUCTION_SIZE) {
    throw new Error('Random source returned invalid filler bytes.');
  }
  const container = await hiddenContainerWithRetries(realMessage, decoyMessage, platform);
  const bytes = bit === 0 ? filler : container;
  (bytes === filler ? container : filler).fill(0);
  return { bytes, messageLength };
}

export async function createShadowChallenge(
  mode: ShadowChallengeMode,
  fixture?: ShadowChallengeFixture,
  platform: ShadowChallengePlatform = webPlatform,
): Promise<StudentGame<0 | 1>> {
  const bit = fixture?.bit ?? freshBit(platform);
  const fixedSize = fixture?.fixedSize ?? PRODUCTION_SIZE;
  const generated = fixture
    ? { bytes: fixture.baseBytes, messageLength: fixture.messageLength ?? 32 }
    : await productionBase(bit, platform);
  const exposed = exposeChallengeBytes(mode, bit, generated.bytes, fixedSize, generated.messageLength);
  const transcript: StudentQuery[] = [];
  let calls = 0;
  let closed = false;
  let failure: Error | undefined;

  const fail = (cause: unknown): never => {
    failure ??= cause instanceof Error ? cause : new Error('The oracle failed.');
    throw failure;
  };
  const checkOpen = (): void => {
    if (failure) throw failure;
    if (closed) throw new Error('This game is already closed.');
  };
  const takeCall = (raw: unknown): void => {
    checkOpen();
    if (!noArgument(raw)) fail(new TypeError('container takes no argument.'));
    if (calls >= 1) fail(new RangeError('container may be called once.'));
    calls += 1;
  };
  const parseResult = (raw: unknown): 0 | 1 => {
    checkOpen();
    if (raw !== 0 && raw !== 1) return fail(new TypeError('Return exactly integer 0 or 1.'));
    return raw;
  };

  return {
    oracles: Object.freeze({
      container: async (raw: unknown): Promise<WireValue> => {
        takeCall(raw);
        transcript.push({
          method: 'container',
          input: 'none',
          output: `${exposed.length} copied bytes and public fixed size ${fixedSize}`,
        });
        return { data: exposed.slice(), fixed_size: fixedSize };
      },
    }),
    parseResult,
    finish: (answer: 0 | 1) => {
      const guess = parseResult(answer);
      closed = true;
      const won = guess === bit;
      return {
        won,
        title: won ? 'Correct class' : 'Incorrect class',
        detail: `Your guess was ${guess}; the hidden class was ${bit}.`,
        queries: transcript.map((entry) => ({ ...entry })),
        distinguishing: { bit, guess },
        record: { construction: 'Shadow Vault byte-only game', mode, fixedSize },
      };
    },
    dispose: () => {
      closed = true;
      exposed.fill(0);
    },
  };
}
