import { mountStudentWorkspace, type StudentExercise } from 'crypto-lab-hidden-bit/experiments';
import { createShadowChallenge } from './shadow-challenge.js';
import { withReading } from './reading.js';

/** The starter of both exercises; python/starters/ holds the same text. */
export const HONEST_STARTER = `def adversary(oracle) -> int:
    sample = oracle.container()        # you may call this once
    data = sample["data"]              # bytes
    fixed_size = sample["fixed_size"]  # int: the public size, 4096
    print(fixed_size, data[:16].hex())
    # TODO: look at what you received and decide.
    # Return 0 for random filler or 1 for a hidden Shadow Vault container.
    return 0
`;

/** The worked program of the honest game; python/solutions/honest.py holds the same text. */
export const HONEST_SOLUTION = `def adversary(oracle) -> int:
    oracle.container()
    # Both worlds give 4096 bytes that look random. Without a passphrase
    # nothing in the bytes points to one world, so every rule is a coin flip.
    return 0
`;

/** The worked program of the leaky game; python/solutions/leaky_length.py holds the same text. */
export const LEAKY_SOLUTION = `def adversary(oracle) -> int:
    sample = oracle.container()
    # Random filler has exactly fixed_size bytes. The leaky container adds
    # one more byte (its message length) after them.
    if len(sample["data"]) > sample["fixed_size"]:
        return 1  # the extra byte is there: hidden container
    return 0      # exactly fixed_size bytes: random filler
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

const API_HINT = 'container() returns the bytes and the public size, once. Return 0 for random filler or 1 for a hidden container.';
const PYTHON_API_HINT = 'oracle.container() returns {"data": bytes, "fixed_size": 4096}. Call it once, with no argument. Return 0 (random filler) or 1 (hidden container).';
const BUDGET = 'One container() call with no argument. A second call, an argument, or an answer other than 0 or 1 ends the run with an error.';

const exercises: StudentExercise<0 | 1>[] = [
  {
    id: 'honest',
    label: 'Honest game: random filler or hidden container?',
    description: 'You get 4,096 bytes. Guess 0 if they are random filler or 1 if they are a hidden Shadow Vault container.',
    inputHint: 'Both worlds have exactly 4,096 bytes. The container is new in every game: new messages, passphrases, keys, nonces, slot positions and random padding.',
    apiHint: API_HINT,
    metric: {
      kind: 'distinguishing',
      explanation: 'Success rate: the share of games you guessed right. Advantage: 2 × success rate − 1. If the bytes show nothing, every program is right about half of the time, so its advantage is near 0.',
    },
    card: withReading('challenge', {
      construction: 'Random filler, or a new 4,096-byte Shadow Vault container made by this lab’s Rust/WASM code.',
      game: 'A fair coin picks the world. You see only the bytes: no passphrase, no timing, no second copy of the disk.',
      budget: BUDGET,
      predict: 'What success rate will a program that always returns 0 get? Can any program that reads only the bytes do much better?',
    }),
    starter: jsHonest,
    python: {
      starter: HONEST_STARTER,
      apiHint: PYTHON_API_HINT,
    },
    worked: {
      source: jsHonest,
      pythonSource: HONEST_SOLUTION,
      title: 'No attack: guessing is the best you can do',
      prediction: 'Success rate about 50% and advantage about 0. In 10 games the number of wins changes from batch to batch, often from 3 to 7.',
      explanation: 'Outside its two slots the container is random filler, like the other world. Each slot is ChaCha20-Poly1305 output under a key made from a passphrase that you do not have, so it also looks random. Without a passphrase, no test on the bytes tells the worlds apart. This is the fixed version of the leaky game: nothing is stored outside the fixed size. It shows only that the bytes of one copy look random. Real deniable storage must also hide timing, changes between copies of the disk and file-system traces.',
    },
    createGame: () => createShadowChallenge('honest'),
  },
  {
    id: 'leaky-length',
    label: 'Leaky game: an extra length byte',
    description: 'The same game, but the hidden container also writes its message length into one extra byte after the 4,096 bytes. This byte is outside the encrypted and authenticated slots.',
    inputHint: 'Random filler is still exactly 4,096 bytes. Only the hidden container gets the extra byte.',
    apiHint: API_HINT,
    metric: {
      kind: 'distinguishing',
      explanation: 'Success rate: the share of games you guessed right. Advantage: 2 × success rate − 1. Here a correct program wins every game: success rate 100% and advantage 1.',
    },
    card: withReading('challenge', {
      construction: 'The honest game, plus one byte with the message length after the hidden container.',
      game: 'A fair coin picks the world. You see only the bytes and the public size.',
      budget: BUDGET,
      predict: 'Which part of the data is different in the two worlds? What success rate can your program reach?',
    }),
    starter: jsLeaky,
    python: {
      starter: HONEST_STARTER,
      apiHint: PYTHON_API_HINT,
    },
    worked: {
      source: jsLeaky,
      pythonSource: LEAKY_SOLUTION,
      title: 'Compare the length with fixed_size',
      prediction: 'Success rate 100% and advantage 1.',
      explanation: 'Random filler always has exactly fixed_size bytes. The leaky container has one byte more, so the length alone gives the answer. You did not decrypt anything or attack ChaCha20-Poly1305: the leak is outside the encryption. The honest game is the fixed version: it writes nothing outside the fixed size.',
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
    goal: 'Tell random filler from a hidden Shadow Vault container: first from the bytes alone, then with one extra length byte.',
    intro: 'In every game your program gets one byte string. It is either random filler or a fresh Shadow Vault container, and you guess which one. In the honest game both are exactly 4,096 bytes and look random. In the leaky game the container also stores its message length in one extra byte at the end.',
    rules: 'A fair coin picks the world in every game, and every game builds a new container with new random messages and passphrases. Your program gets only the bytes and the public size. Both worlds take the same work to prepare, so the time between games tells you nothing. A real observer might also have passphrases, several copies of the disk or file-system traces; this game does not give you those.',
    worlds: [
      { label: 'b = 0', title: 'Random filler', description: '4,096 fresh bytes from the browser’s cryptographic random generator.' },
      { label: 'b = 1', title: 'Hidden container', description: 'A fresh 4,096-byte container from this lab’s Rust/WASM code, with a real and a decoy message, each encrypted with ChaCha20-Poly1305. In the leaky game, one length byte is added at the end.' },
    ],
    runtimeHint: 'Every game builds a real container with Argon2id and ChaCha20-Poly1305, in both worlds, so each game takes a moment to prepare (often under a second). Your Python program runs in a separate worker and has 4 seconds for each game.',
    traceHint: 'The record below shows only the query and the number of bytes. It never stores passphrases, keys, nonces, offsets, messages or container bytes.',
    languages: ['python'],
    defaultTrials: 10,
    maxTrials: 20,
    pythonKit: { href: 'shadow-vault-python-kit.zip', label: 'Download the Python kit' },
    exportFilename: 'shadow-vault-byte-game.json',
  });
}
