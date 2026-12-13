import 'crypto-lab-hidden-bit/experiments/style.css';
import { mountStudentWorkspace, type StudentExercise } from 'crypto-lab-hidden-bit/experiments';

import { createAsconChallenge } from './ascon-challenge';
import { withReading } from './reading';

export const PYTHON_STARTER = `def recover(oracle) -> bytes:
    capture = oracle.capture(None)
    known_plaintext = capture["known_plaintext"]
    known_ciphertext = capture["known_ciphertext"]
    target_ciphertext = capture["target_ciphertext"]
    # TODO: cancel the reused first-block mask and return 16 target bytes.
    _ = known_plaintext, known_ciphertext, target_ciphertext
    return bytes(16)
`;

export const PYTHON_REUSE_ATTACK = `def recover(oracle) -> bytes:
    capture = oracle.capture(None)
    mask = xor(capture["known_plaintext"], capture["known_ciphertext"])
    return xor(capture["target_ciphertext"], mask)
`;

const exercise: StudentExercise<Uint8Array> = {
  id: 'ascon-nonce-reuse',
  label: 'Recover a one-block plaintext',
  description: 'Recover a hidden 16-byte target after the challenger deliberately encrypts two one-block messages under the same Ascon-AEAD128 key and nonce.',
  inputHint: 'Return exactly 16 bytes. One capture(None) call reveals one known plaintext/ciphertext pair and the target ciphertext body.',
  apiHint: 'async function recover(oracle) returns Uint8Array(16); await oracle.capture(null) exactly once.',
  metric: {
    kind: 'recovery',
    explanation: 'Independent trials report exact 16-byte recoveries and a Wilson success interval.',
  },
  card: withReading('challenge', {
    construction: 'Ascon-AEAD128 with empty associated data and one complete 16-byte rate block per message',
    game: 'Recover the exact hidden target block from a known pair encrypted under the same fresh key and nonce.',
    budget: 'One capture call per trial; authentication tags are not exposed.',
    predict: 'The XOR cancellation program succeeds exactly in this restricted reuse game; a uniform random return succeeds with probability 2^−128.',
  }),
  starter: 'async function recover(_oracle) { return new Uint8Array(16); }',
  python: {
    starter: PYTHON_STARTER,
    apiHint: 'def recover(oracle) -> bytes returns exactly 16 bytes. capture(None) returns known_plaintext, known_ciphertext and target_ciphertext; call it exactly once.',
  },
  worked: {
    source: 'async function recover(_oracle) { return new Uint8Array(16); }',
    pythonSource: PYTHON_REUSE_ATTACK,
    title: 'Cancel the repeated first-block mask',
    prediction: 'Exact target recovery on every freshly sampled one-block trial.',
    explanation: 'For the first block, known plaintext XOR known ciphertext is the repeated rate mask. XORing it with the target ciphertext returns the target. This does not expose a tag, produce a forgery, or model later blocks after Ascon applies p8.',
  },
  createGame: () => createAsconChallenge(),
};

export function mountAsconChallenge(panel: HTMLElement): void {
  panel.classList.add('student-workspace');
  panel.setAttribute('aria-label', 'Challenge');
  mountStudentWorkspace(panel, {
    exercises: [exercise],
    kind: 'Recover',
    level: 'Intermediate',
    heading: 'Challenge',
    kicker: 'STUDENT-WRITTEN PYTHON',
    goal: 'Write a Python nonce-reuse attack and measure exact recovery of Ascon’s first plaintext block.',
    intro: 'Authenticated encryption needs a unique nonce for every message under one key. Your program receives one known capture and a second ciphertext made with the same nonce, then returns the hidden first block. Repeating the game with fresh keys, nonces and messages shows exactly what this restricted reuse reveals.',
    rules: 'Every trial samples a fresh key, nonce, known block and target block. Both messages have empty associated data and exactly one rate block; tags are withheld. A malformed call, second capture, wrong return type, exception or timeout fails closed. Success applies only to this deliberately reused one-block game and does not claim a general state-recovery or forgery attack.',
    runtimeHint: 'Every trial receives a fresh Python namespace and game. Python runs in an isolated worker with an external deadline; a timeout terminates it and a later Run starts clean.',
    traceHint: 'The transcript contains only the public known pair and target ciphertext. It never exports the sampled key, nonce, tags or hidden target plaintext.',
    languages: ['python'],
    classroom: {
      title: 'A classroom experiment',
      steps: [
        'Predict the repeated mask from the known plaintext and ciphertext.',
        'Recover the target with XOR and run independent fresh trials.',
        'Rerun unchanged code and compare fresh run identifiers and captures.',
        'Explain why the result is limited to the first block before p8 changes the state.',
      ],
      handIn: 'Submit your Python program, prediction, completed run identifier, successes and Wilson interval, plus one paragraph distinguishing confidentiality leakage from forgery.',
    },
    defaultTrials: 20,
    maxTrials: 100,
    pythonKit: { href: 'ascon-python-kit.zip', label: 'Download the Python kit' },
    exportFilename: 'ascon-nonce-reuse-experiment.json',
  });
}
