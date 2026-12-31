// Run only from a committed, clean baseline. Each source mutation must build,
// change the production artifact, fail its named assertion, restore exactly,
// and pass its owner again before the next case starts.
import { createHash } from 'node:crypto';
import { spawnSync } from 'node:child_process';
import { mkdirSync, readFileSync, readdirSync, rmSync, writeFileSync } from 'node:fs';
import { dirname, join, resolve } from 'node:path';
import { fileURLToPath } from 'node:url';

const root = resolve(dirname(fileURLToPath(import.meta.url)), '..');
process.chdir(root);
const build = ['npm', ['run', 'build']];
const unit = (title) => ['npx', ['vitest', 'run', '-t', title]];

function run([command, args]) {
  return spawnSync(command, args, { cwd: root, encoding: 'utf8', env: { ...process.env, CI: '1' } });
}

function pass(command, label) {
  if (command === build) rmSync('dist', { recursive: true, force: true });
  const result = run(command);
  if (result.status !== 0) throw new Error(`${label}\n${result.stdout}\n${result.stderr}`);
  return result;
}

function artifactHash() {
  const hash = createHash('sha256');
  function walk(directory) {
    for (const entry of readdirSync(directory, { withFileTypes: true }).sort((a, b) => a.name.localeCompare(b.name))) {
      const path = join(directory, entry.name);
      if (entry.isDirectory()) walk(path);
      else {
        hash.update(path);
        hash.update(readFileSync(path));
      }
    }
  }
  walk('dist');
  return hash.digest('hex');
}

const cases = [
  {
    name: 'target reuses the known plaintext',
    before: 'const targetPlaintext = fresh(platform, TARGET_BYTES);',
    after: 'const targetPlaintext = knownPlaintext.slice();',
    command: unit('reproduces the independent fixture'),
    owningTests: ['reproduces the independent fixture and recovers the exact target'],
  },
  {
    name: 'known ciphertext omits Ascon encryption',
    before: '  const targetCiphertext = asconEncrypt({',
    after: '  knownCiphertext.fill(0);\n  const targetCiphertext = asconEncrypt({',
    command: unit('reproduces the independent fixture'),
    owningTests: ['reproduces the independent fixture and recovers the exact target'],
  },
  {
    name: 'target ciphertext encrypts the known plaintext',
    before: '    plaintext: targetPlaintext,',
    after: '    plaintext: knownPlaintext,',
    command: unit('reproduces the independent fixture'),
    owningTests: ['reproduces the independent fixture and recovers the exact target'],
  },
  {
    name: 'capture accepts a numeric argument',
    before: "if (argument !== null) throw new TypeError('Call capture(None).');",
    after: "if (argument !== null && typeof argument !== 'number') throw new TypeError('Call capture(None).');",
    command: unit('rejects invalid calls'),
    owningTests: ['rejects invalid calls, wrong return schemas and a second capture by actual cause'],
  },
  {
    name: 'capture budget allows a second call',
    before: 'export const CAPTURE_BUDGET = 1;',
    after: 'export const CAPTURE_BUDGET = 2;',
    command: unit('rejects invalid calls'),
    owningTests: ['rejects invalid calls, wrong return schemas and a second capture by actual cause'],
  },
  {
    name: 'array results are accepted as Python bytes',
    before: 'if (!(raw instanceof Uint8Array)) {',
    after: 'if (!(raw instanceof Uint8Array) && !Array.isArray(raw)) {',
    command: unit('rejects invalid calls'),
    owningTests: ['rejects invalid calls, wrong return schemas and a second capture by actual cause'],
  },
  {
    name: 'checker requires fifteen bytes',
    before: "return readBytes(raw, 'recover(oracle)', { exact: TARGET_BYTES });",
    after: "return readBytes(raw, 'recover(oracle)', { exact: TARGET_BYTES - 1 });",
    command: unit('reproduces the independent fixture'),
    owningTests: ['reproduces the independent fixture and recovers the exact target'],
  },
  {
    name: 'complete captures are reported missing',
    before: 'if (!captured) {',
    after: 'if (captured) {',
    command: unit('reproduces the independent fixture'),
    owningTests: ['reproduces the independent fixture and recovers the exact target'],
  },
  {
    name: 'last target byte is ignored',
    before: 'candidate.every((byte, index) => byte === targetPlaintext[index]);',
    after: 'candidate.subarray(0, candidate.length - 1).every((byte, index) => byte === targetPlaintext[index]);',
    command: unit('does not award a missing capture'),
    owningTests: ['does not award a missing capture, random return or one-byte near miss'],
  },
  {
    name: 'capture accepts an empty argument list',
    before: "if (argument !== null) throw new TypeError('Call capture(None).');",
    after: "if (argument !== null && !Array.isArray(argument)) throw new TypeError('Call capture(None).');",
    command: unit('rejects invalid calls'),
    owningTests: ['rejects invalid calls, wrong return schemas and a second capture by actual cause'],
  },
  {
    name: 'checker accepts seventeen bytes',
    before: "return readBytes(raw, 'recover(oracle)', { exact: TARGET_BYTES });",
    after: "return readBytes(raw, 'recover(oracle)', raw.length === TARGET_BYTES + 1 ? {} : { exact: TARGET_BYTES }).subarray(0, TARGET_BYTES);",
    command: unit('rejects invalid calls'),
    owningTests: ['rejects invalid calls, wrong return schemas and a second capture by actual cause'],
  },
  {
    name: 'fresh-nonce game reuses the first nonce',
    before: "const targetNonce = mode === 'fresh' ? fresh(platform, 16) : nonce;",
    after: "const targetNonce = nonce;",
    command: unit('against fresh nonces'),
    owningTests: ['loses with the solution minus its idea and against fresh nonces'],
  },
  {
    name: 'fresh-nonce loss no longer names the nonce',
    before: "? 'The returned bytes do not match the hidden 16-byte target plaintext. Each message had its own nonce, so the known pair tells you nothing about the target.'",
    after: "? 'The returned bytes do not match the hidden 16-byte target plaintext.'",
    command: unit('against fresh nonces'),
    owningTests: ['loses with the solution minus its idea and against fresh nonces'],
  },
  {
    name: 'page secrets come from Math.random',
    before: 'randomBytes: (length) => crypto.getRandomValues(new Uint8Array(length)),',
    after: 'randomBytes: (length) => Uint8Array.from({ length }, () => Math.floor(Math.random() * 256)),',
    command: unit('draws page secrets with crypto.getRandomValues'),
    owningTests: ['draws page secrets with crypto.getRandomValues, fresh in every game'],
  },
  {
    name: 'fresh-nonce exercise plays the same-nonce game',
    file: 'src/student-challenge.ts',
    before: "createGame: () => createAsconChallenge(undefined, 'fresh'),",
    after: 'createGame: () => createAsconChallenge(),',
    command: unit('wins fresh page games'),
    owningTests: ['wins fresh page games with the solution idea and loses the fresh-nonce exercise'],
  },
];

const defaultSourceFile = 'src/ascon-challenge.ts';
if (spawnSync('git', ['diff', '--exit-code', 'HEAD', '--', defaultSourceFile, 'src', 'e2e', 'scripts'], { encoding: 'utf8' }).status !== 0) {
  throw new Error('Commit source before mutation checks.');
}

pass(build, 'baseline build');
const baseline = artifactHash();
const evidence = [];
mkdirSync('mutation-logs', { recursive: true });

for (const testCase of cases) {
  pass(testCase.command, `${testCase.name}: baseline test`);
  const sourceFile = testCase.file ?? defaultSourceFile;
  const original = readFileSync(sourceFile, 'utf8');
  let mutant;
  try {
    if (original.split(testCase.before).length !== 2) throw new Error(`${testCase.name}: expected one source anchor`);
    let changed = original.replace(testCase.before, testCase.after);
    if (testCase.suffixBefore) {
      if (changed.split(testCase.suffixBefore).length !== 2) throw new Error(`${testCase.name}: expected one suffix anchor`);
      changed = changed.replace(testCase.suffixBefore, testCase.suffixAfter);
    }
    writeFileSync(sourceFile, changed);
    const diff = spawnSync('git', ['diff', '--', sourceFile], { encoding: 'utf8' }).stdout;
    if (!diff.trim()) throw new Error(`${testCase.name}: empty mutation`);
    pass(build, `${testCase.name}: mutant build`);
    mutant = artifactHash();
    if (mutant === baseline) throw new Error(`${testCase.name}: production artifact did not change`);
    const result = run(testCase.command);
    const output = (result.stdout + result.stderr).replace(/\x1b\[[0-9;]*m/g, '');
    writeFileSync(`mutation-logs/${testCase.name.replaceAll(' ', '-')}.log`, output);
    if (result.status === 0 || !/(?:FAIL\s|AssertionError|Error:)/.test(output)) {
      throw new Error(`${testCase.name}: no assertion kill\n${output}`);
    }
    evidence.push({
      name: testCase.name,
      sourceDiff: diff,
      baseline,
      mutant,
      owningTests: testCase.owningTests,
      failedTests: output.split('\n').filter((line) => /^\s*(?:FAIL\s|[✘×]\s)/.test(line)),
      assertionFailure: true,
      retries: 0,
    });
  } finally {
    writeFileSync(sourceFile, original);
    pass(build, `${testCase.name}: restore build`);
    if (artifactHash() !== baseline) throw new Error(`${testCase.name}: restored artifact differs`);
    pass(testCase.command, `${testCase.name}: restored test`);
  }
  evidence.at(-1).restoredGreen = true;
  writeFileSync('mutation-evidence.json', JSON.stringify(evidence, null, 2) + '\n');
  console.log(`${testCase.name}: killed; exact artifact restored; owning test green`);
}

console.log(`${evidence.length} of ${cases.length} killed`);
