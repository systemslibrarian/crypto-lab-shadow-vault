/** Tier A Shadow Vault Challenge mutations; runs only in a temporary copy. */
import {
  cpSync,
  mkdirSync,
  mkdtempSync,
  readFileSync,
  readdirSync,
  rmSync,
  statSync,
  symlinkSync,
  writeFileSync,
} from 'node:fs';
import { createHash } from 'node:crypto';
import { tmpdir } from 'node:os';
import { dirname, join, resolve } from 'node:path';
import { fileURLToPath } from 'node:url';
import { spawnSync } from 'node:child_process';

const root = resolve(dirname(fileURLToPath(import.meta.url)), '..');
const temporary = mkdtempSync(join(tmpdir(), 'shadow-vault-challenge-mutations-'));
const challenge = 'src/shadow-challenge.ts';
const tests = ['src/shadow-challenge.test.ts'];
const files = [challenge];
const digest = (value) => createHash('sha256').update(value).digest('hex');
const originals = Object.fromEntries(files.map((file) => [file, readFileSync(join(root, file), 'utf8')]));
const lockedRunner = JSON.parse(readFileSync(join(root, 'package-lock.json'), 'utf8'))
  .packages['node_modules/crypto-lab-hidden-bit'];

const owners = {
  'inverted scorer': 'appends the one-byte marker only in the hidden leaky class',
  'fixed hidden bit': 'samples fresh production inputs and uses the existing hidden-container platform',
  'reversed production class': 'samples fresh production inputs and uses the existing hidden-container platform',
  'constant random filler': 'fills the production random world from fresh CSPRNG bytes, not from the container',
  'random world skips the construction': 'prepares both worlds with the same random draws and the same construction work',
  'hidden world skips the filler draw': 'prepares both worlds with the same random draws and the same construction work',
  'outcome titles swapped': 'reports the outcome words, the guess, the hidden class and only the public query',
  'collision retry disabled': 'retries only the construction collision with fresh passphrases',
  'marker added to random class': 'appends the one-byte marker only in the hidden leaky class',
  'marker byte omitted': 'appends the one-byte marker only in the hidden leaky class',
  'marker value erased': 'appends the one-byte marker only in the hidden leaky class',
  'mismatched size accepted': 'rejects malformed sizes and markers before exposing data',
  'zero marker accepted': 'rejects malformed sizes and markers before exposing data',
  'public argument accepted': 'allows one no-argument query and makes argument and budget failures sticky',
  'second query permitted': 'allows one no-argument query and makes argument and budget failures sticky',
  'forgotten sticky failure': 'allows one no-argument query and makes argument and budget failures sticky',
  'game remains open after scoring': 'accepts only exact integer bits, closes after scoring and erases its retained bytes on disposal',
  'invalid answer accepted': 'accepts only exact integer bits, closes after scoring and erases its retained bytes on disposal',
  'marker metadata exposed': 'reproduces the shared fixture and gives the honest game equal public lengths',
};

const mutations = [
  ['inverted scorer', [[challenge, 'const won = guess === bit;', 'const won = guess !== bit;']]],
  ['fixed hidden bit', [[challenge, "return (sample[0]! & 1) as 0 | 1;", 'return 0;']]],
  ['reversed production class', [[challenge, 'const bytes = bit === 0 ? filler : container;', 'const bytes = bit === 1 ? filler : container;']]],
  ['constant random filler', [[challenge, 'const filler = platform.randomBytes(PRODUCTION_SIZE);', 'const filler = new Uint8Array(PRODUCTION_SIZE);']]],
  ['random world skips the construction', [[challenge, 'const container = await hiddenContainerWithRetries(realMessage, decoyMessage, platform);', 'const container = bit === 1 ? await hiddenContainerWithRetries(realMessage, decoyMessage, platform) : new Uint8Array(PRODUCTION_SIZE);']]],
  ['hidden world skips the filler draw', [[challenge, 'const filler = platform.randomBytes(PRODUCTION_SIZE);', 'const filler = bit === 0 ? platform.randomBytes(PRODUCTION_SIZE) : new Uint8Array(PRODUCTION_SIZE);']]],
  ['outcome titles swapped', [[challenge, "title: won ? 'Correct class' : 'Incorrect class',", "title: won ? 'Incorrect class' : 'Correct class',"]]],
  ['collision retry disabled', [[challenge, 'attempt < 8', 'attempt < 1']]],
  ['marker added to random class', [[challenge, "if (mode === 'honest' || bit === 0) return base;", "if (mode === 'honest' || bit === 1) return base;"]]],
  ['marker byte omitted', [[challenge, 'const exposed = new Uint8Array(base.length + 1);', 'const exposed = new Uint8Array(base.length);']]],
  ['marker value erased', [[challenge, 'exposed[base.length] = messageLength;', 'exposed[base.length] = 0;']]],
  ['mismatched size accepted', [[challenge, '|| bytes.length !== fixedSize', '|| false']]],
  ['zero marker accepted', [[challenge, 'messageLength < 1', 'messageLength < 0']]],
  ['public argument accepted', [[challenge, 'if (!noArgument(raw)) fail', 'if (false && !noArgument(raw)) fail']]],
  ['second query permitted', [[challenge, 'if (calls >= 1) fail', 'if (calls >= 2) fail']]],
  ['forgotten sticky failure', [[challenge, 'if (failure) throw failure;', 'if (false) throw failure;']]],
  ['game remains open after scoring', [[challenge, '      closed = true;\n      const won', '      closed = false;\n      const won']]],
  ['invalid answer accepted', [
    [challenge, 'if (raw !== 0 && raw !== 1) return fail', 'if (raw !== 0 && raw !== 1 && raw !== 2) return fail'],
    [challenge, '    return raw;\n  };', '    return raw as 0 | 1;\n  };'],
  ]],
  ['marker metadata exposed', [[challenge, 'return { data: exposed.slice(), fixed_size: fixedSize };', 'return { data: exposed.slice(), fixed_size: fixedSize, message_length: generated.messageLength };']]],
];

const evidence = {
  recordedAt: new Date().toISOString(),
  baselinePassed: 0,
  baselineBuildPassed: false,
  baselineBundle: null,
  sourceSha256: Object.fromEntries(Object.entries(originals).map(([file, value]) => [file, digest(value)])),
  testsSha256: Object.fromEntries(tests.map((file) => [file, digest(readFileSync(join(root, file), 'utf8'))])),
  runnerSha256: digest(readFileSync(fileURLToPath(import.meta.url), 'utf8')),
  sharedRunner: { resolved: lockedRunner.resolved, integrity: lockedRunner.integrity },
  mutations: [],
  restoredPassed: 0,
  restored: false,
  allKilled: false,
};

function requireBuild(label) {
  const result = spawnSync('npm', ['run', 'build'], {
    cwd: temporary,
    encoding: 'utf8',
    timeout: 300_000,
    maxBuffer: 16 * 1024 * 1024,
  });
  if (result.error || result.status !== 0) {
    throw new Error(`${label} did not typecheck and build: ${result.error ?? result.stdout + result.stderr}`);
  }
}

function productionBundle() {
  const assets = join(temporary, 'dist', 'assets');
  const candidates = readdirSync(assets)
    .filter((name) => /^index-[A-Za-z0-9_-]+\.js$/.test(name))
    .map((name) => join(assets, name))
    .filter((file) => statSync(file).isFile());
  if (candidates.length !== 1) throw new Error(`Expected one index bundle; found ${candidates.length}.`);
  return { file: candidates[0].slice(temporary.length + 1), sha256: digest(readFileSync(candidates[0])) };
}

function runTests() {
  const reportPath = join(temporary, 'mutation-test-report.json');
  rmSync(reportPath, { force: true });
  const result = spawnSync(
    process.execPath,
    [join(root, 'node_modules/vitest/vitest.mjs'), 'run', ...tests, '--reporter=json', `--outputFile=${reportPath}`, '--maxWorkers=2'],
    { cwd: temporary, encoding: 'utf8', timeout: 600_000, maxBuffer: 16 * 1024 * 1024 },
  );
  if (result.error) throw result.error;
  const report = JSON.parse(readFileSync(reportPath, 'utf8'));
  const failedAssertions = report.testResults.flatMap((file) => file.assertionResults
    .filter((entry) => entry.status === 'failed')
    .map((entry) => ({ name: entry.fullName, messages: entry.failureMessages })));
  return { code: result.status, report, failedAssertions };
}

const restore = () => {
  for (const [file, value] of Object.entries(originals)) writeFileSync(join(temporary, file), value);
};
const skip = new Set(['node_modules', '.git', 'dist', 'test-results', 'playwright-report']);

try {
  cpSync(root, temporary, {
    recursive: true,
    filter: (source) => !skip.has(source.slice(root.length + 1).split(/[\\/]/)[0]),
  });
  symlinkSync(join(root, 'node_modules'), join(temporary, 'node_modules'), 'dir');
  requireBuild('Baseline');
  evidence.baselineBuildPassed = true;
  const baselineBundle = productionBundle();
  evidence.baselineBundle = baselineBundle;
  const baseline = runTests();
  if (baseline.code !== 0 || baseline.report.numPassedTests < 1) throw new Error('Baseline tests must pass first.');
  evidence.baselinePassed = baseline.report.numPassedTests;
  console.log(`Baseline: ${baseline.report.numPassedTests} tests passed.`);

  for (const [name, edits] of mutations) {
    restore();
    for (const [file, before, after] of edits) {
      const current = readFileSync(join(temporary, file), 'utf8');
      if (current.split(before).length !== 2) throw new Error(`Mutation anchor must occur exactly once: ${name}`);
      writeFileSync(join(temporary, file), current.replace(before, after));
    }
    requireBuild(`Mutation ${name}`);
    const mutatedBundle = productionBundle();
    if (mutatedBundle.sha256 === baselineBundle.sha256) throw new Error(`Mutation ${name} did not move the bundle.`);
    const result = runTests();
    if (result.code === 0) throw new Error(`SURVIVED: ${name}`);
    const owner = result.failedAssertions.find((entry) => entry.name.endsWith(owners[name]));
    if (!owner) {
      throw new Error(`Mutation ${name} did not fail ${owners[name]}; failures: ${result.failedAssertions.map((entry) => entry.name).join(' | ')}`);
    }
    evidence.mutations.push({
      name,
      owner: owner.name,
      failureMessages: owner.messages.map((message) => message.slice(0, 600)),
      otherFailures: result.failedAssertions.filter((entry) => entry !== owner).map((entry) => entry.name),
      buildPassed: true,
      baselineBundleSha256: baselineBundle.sha256,
      mutatedBundleSha256: mutatedBundle.sha256,
      mutatedSourceSha256: Object.fromEntries([...new Set(edits.map(([file]) => file))]
        .map((file) => [file, digest(readFileSync(join(temporary, file), 'utf8'))])),
      killed: true,
    });
    console.log(`KILLED: ${name} (${owner.name}).`);
  }

  restore();
  requireBuild('Restoration');
  const restoredBundle = productionBundle();
  const restored = runTests();
  evidence.restoredPassed = restored.report.numPassedTests;
  evidence.restoredBundle = restoredBundle;
  evidence.restoredBundleMatchesBaseline = restoredBundle.sha256 === baselineBundle.sha256;
  evidence.restored = restored.code === 0
    && evidence.restoredPassed === evidence.baselinePassed
    && evidence.restoredBundleMatchesBaseline
    && Object.entries(originals).every(([file, value]) =>
      digest(readFileSync(join(temporary, file), 'utf8')) === digest(value)
      && digest(readFileSync(join(root, file), 'utf8')) === digest(value));
  if (!evidence.restored) throw new Error('Restored source, bundle or tests did not return to baseline.');
  evidence.allKilled = evidence.mutations.length === mutations.length;
  console.log(`All ${mutations.length} Shadow Vault Challenge conditions were killed; restored source passes ${evidence.restoredPassed} tests.`);
} finally {
  mkdirSync(join(root, 'test-results'), { recursive: true });
  writeFileSync(join(root, 'test-results/student-challenge-mutations.json'), `${JSON.stringify(evidence, null, 2)}\n`);
  rmSync(temporary, { recursive: true, force: true });
}
