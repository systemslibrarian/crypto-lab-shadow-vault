import { mountStudentWorkspace, type StudentExercise } from 'crypto-lab-hidden-bit/experiments';
import { createShadowChallenge } from './shadow-challenge.js';
import { withReading } from './reading.js';

export const HONEST_STARTER = `def adversary(oracle) -> int:
    sample = oracle.container()
    data = sample["data"]
    fixed_size = sample["fixed_size"]
    # TODO: guess 0 for random filler or 1 for a hidden Shadow Vault container.
    _ = (data, fixed_size)
    return 0
`;

export const LEAKY_SOLUTION = `def adversary(oracle) -> int:
    sample = oracle.container()
    return 1 if len(sample["data"]) > sample["fixed_size"] else 0
`;

const jsHonest = `async function attack(oracle) {
  const sample = await oracle.container();
  void sample;
  return 0;
}`;

const jsLeaky = `async function attack(oracle) {
  const sample = await oracle.container();
  return sample.data.length > sample.fixed_size ? 1 : 0;
}`;

const exercises: StudentExercise<0 | 1>[] = [
  {
    id: 'honest',
    label: 'Fixed-size bytes: filler or hidden vault',
    description: 'Receive one fixed-size byte string and guess whether it is random filler or a freshly constructed hidden vault.',
    inputHint: 'Every trial samples a fair class. The hidden world uses fresh messages, passphrases, keys, nonces, offsets and random padding in the existing Rust/WASM construction.',
    apiHint: 'container() returns copied bytes and the public fixed size once. Return exactly 0 for filler or 1 for the hidden container.',
    metric: {
      kind: 'distinguishing',
      explanation: 'Success is the fraction of correct guesses; signed advantage is twice that rate minus one. The expected half baseline is computational and limited to this byte-only, single-snapshot game.',
    },
    card: withReading('challenge', {
      construction: 'Random filler or a fresh fixed-size Shadow Vault container built by the existing Rust/WASM implementation',
      game: 'Guess which fair hidden class produced the copied bytes, without passphrases, role domains, timing or filesystem evidence.',
      budget: 'One container() call. Arguments, repeated calls, invalid answers and calls after completion fail closed.',
      predict: 'A constant guess succeeds exactly one half under the fair prior. The literature supports only a model-scoped computational expectation for the honest byte-only game.',
    }),
    starter: jsHonest,
    python: {
      starter: HONEST_STARTER,
      apiHint: 'def adversary(oracle) -> int calls container() at most once and returns exact integer 0 or 1.',
    },
    worked: {
      source: jsHonest,
      pythonSource: HONEST_STARTER,
      title: 'Use the fair-prior baseline',
      prediction: 'Success exactly one half and signed advantage zero in expectation.',
      explanation: 'Fixed length and random-looking bytes alone do not prove storage deniability. This exercise intentionally withholds the evidence that stronger adversary models would use.',
    },
    createGame: () => createShadowChallenge('honest'),
  },
  {
    id: 'leaky-length',
    label: 'Leaky variant: spot the extra length byte',
    description: 'Repeat the game after the hidden world appends one explicit payload-length byte outside the authenticated container.',
    inputHint: 'The underlying filler or vault is still freshly sampled. Only the hidden class receives the deliberate one-byte external marker.',
    apiHint: 'container() returns copied bytes and the public fixed size once. Compare the observed length with fixed_size.',
    metric: {
      kind: 'distinguishing',
      explanation: 'The external marker makes the classes exactly distinguishable: the known program succeeds in every valid trial.',
    },
    card: withReading('challenge', {
      construction: 'The honest byte-only game plus an explicit one-byte payload-length marker in the hidden world',
      game: 'Guess whether the returned byte string has only the fixed-size body or the body plus the deliberately leaky marker.',
      budget: 'One container() call. The marker is outside the authenticated Shadow Vault format and exists only in this teaching variant.',
      predict: 'Comparing the returned length with the public fixed size succeeds on every valid trial.',
    }),
    starter: jsLeaky,
    python: {
      starter: HONEST_STARTER,
      apiHint: 'def adversary(oracle) -> int compares len(sample["data"]) with sample["fixed_size"].',
    },
    worked: {
      source: jsLeaky,
      pythonSource: LEAKY_SOLUTION,
      title: 'Compare the observed and declared lengths',
      prediction: 'Success exactly 1 and signed advantage 1.',
      explanation: 'A single structural marker defeats this deliberately weakened game without decrypting either slot or attacking ChaCha20-Poly1305.',
    },
    createGame: () => createShadowChallenge('leaky-length'),
  },
];

export function mountShadowChallenge(panel: HTMLElement): { dispose(): void } {
  const section = document.createElement('section');
  section.id = 'challenge';
  section.className = 'student-workspace';
  section.setAttribute('aria-label', 'Challenge');
  panel.append(section);
  return mountStudentWorkspace(section, {
    exercises,
    kind: 'Distinguish',
    level: 'Intermediate',
    heading: 'Challenge',
    kicker: 'STUDENT-WRITTEN PYTHON',
    goal: 'Measure when fixed-size encrypted storage looks like filler—and how one structural marker destroys that game.',
    intro: 'You receive only the bytes an observer would have in a narrow single-snapshot experiment. In the honest game, fixed length and fresh random-looking contents leave a computational classification problem. Then a deliberately exposed length marker turns the same question into an exact test, showing why storage deniability depends on the entire observation model rather than encryption alone.',
    rules: 'Every trial samples a fair hidden class and fresh construction state. Only copied public bytes and the declared fixed size cross the boundary. Timing, passphrase guesses, role classification, multiple snapshots and filesystem traces are outside this game.',
    worlds: [
      { label: 'b = 0', title: 'Random filler', description: 'A fresh fixed-size byte string comes directly from the browser CSPRNG.' },
      { label: 'b = 1', title: 'Hidden container', description: 'The existing Rust/WASM construction creates a fresh authenticated two-slot container; the leaky exercise then appends its explicit teaching marker.' },
    ],
    runtimeHint: 'Hidden-world trials call the real Rust/WASM constructor at its accepted teaching minimum, so even a small batch does real Argon2id and ChaCha20-Poly1305 work. Python itself runs in a separate worker with an external deadline.',
    traceHint: 'The trace records only the public query and byte count. It never stores passphrases, keys, nonces, offsets, messages or container bytes.',
    languages: ['python'],
    defaultTrials: 10,
    maxTrials: 20,
    pythonKit: { href: 'shadow-vault-python-kit.zip', label: 'Download the Python kit' },
    exportFilename: 'shadow-vault-byte-game.json',
  });
}
