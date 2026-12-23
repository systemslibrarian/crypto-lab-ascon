import 'crypto-lab-hidden-bit/experiments/style.css';
import { mountStudentWorkspace, type StudentExercise } from 'crypto-lab-hidden-bit/experiments';

import { createAsconChallenge } from './ascon-challenge';
import { withReading } from './reading';

export const PYTHON_STARTER = `def recover(oracle) -> bytes:
    capture = oracle.capture(None)  # call it once: a dict of three 16-byte values
    known_plaintext = capture["known_plaintext"]
    known_ciphertext = capture["known_ciphertext"]
    target_ciphertext = capture["target_ciphertext"]
    # TODO: work out the hidden target plaintext from these three values.
    return bytes(16)  # 16 zero bytes: a guess that almost never wins
`;

export const PYTHON_REUSE_ATTACK = `def recover(oracle) -> bytes:
    capture = oracle.capture(None)
    # Same key and nonce: both first blocks were XORed with the same mask.
    mask = xor(capture["known_plaintext"], capture["known_ciphertext"])
    # Remove that mask from the target ciphertext to get the target plaintext.
    return xor(capture["target_ciphertext"], mask)
`;

const PYTHON_API_HINT = 'def recover(oracle) -> bytes: return exactly 16 bytes. Call oracle.capture(None) once. It returns a dict with the keys "known_plaintext", "known_ciphertext" and "target_ciphertext", 16 bytes each.';
const INPUT_HINT = 'Return exactly 16 bytes: the hidden target plaintext. One capture(None) call gives you the known plaintext, its ciphertext and the target ciphertext, 16 bytes each.';
const JS_STARTER = 'async function recover(_oracle) { return new Uint8Array(16); }';
const METRIC_EXPLANATION = 'A game is won only when the 16 returned bytes are exactly the hidden target plaintext. The page counts wins over independent games and shows a 95% Wilson interval: a range that very likely holds the true success rate.';

const reuseExercise: StudentExercise<Uint8Array> = {
  id: 'ascon-nonce-reuse',
  label: 'Same nonce: recover the target',
  description: 'The lab encrypts a 16-byte message that you know and a secret 16-byte target with the same key and the same nonce. Return the target.',
  inputHint: INPUT_HINT,
  apiHint: 'async function recover(oracle) returns Uint8Array(16); await oracle.capture(null) exactly once.',
  metric: { kind: 'recovery', explanation: METRIC_EXPLANATION },
  card: withReading('challenge', {
    construction: 'Ascon-AEAD128 (NIST SP 800-232). Two messages of exactly one 16-byte block each, with empty associated data, encrypted with the same key and the same nonce.',
    game: 'You know the first message and see both ciphertexts. Return the second message, the target.',
    budget: 'One capture(None) call per game. The tags are not shown.',
    predict: 'For the first block, the ciphertext is the plaintext XOR a 16-byte mask that depends only on the key, the nonce and the associated data. What does that tell you about the two masks in this game? What share of games do you expect to win?',
  }),
  starter: JS_STARTER,
  python: { starter: PYTHON_STARTER, apiHint: PYTHON_API_HINT },
  worked: {
    source: JS_STARTER,
    pythonSource: PYTHON_REUSE_ATTACK,
    title: 'Cancel the repeated mask with XOR',
    prediction: 'Every game is won: a success rate of 100%.',
    explanation: 'For the first block, Ascon-AEAD128 XORs the plaintext into the first 128 bits of its state (the rate). Before that, the state depends only on the key, the nonce and the associated data. So known plaintext XOR known ciphertext is the mask, and target ciphertext XOR mask is the target. In the fresh-nonce exercise each message has its own nonce, the two masks are different, and the same program fails. This program does not find the key and does not forge a tag. After the first block, the mask also depends on the earlier plaintext blocks, so it repeats only while the earlier blocks of the two messages are equal.',
  },
  createGame: () => createAsconChallenge(),
};

const freshExercise: StudentExercise<Uint8Array> = {
  id: 'ascon-fresh-nonce',
  label: 'Fresh nonce (the fix)',
  description: 'The same game, but now each message gets its own nonce, as the standard requires (here the lab picks each nonce at random). Run the program that won the first exercise and compare the results.',
  inputHint: INPUT_HINT,
  apiHint: 'async function recover(oracle) returns Uint8Array(16); await oracle.capture(null) exactly once.',
  metric: { kind: 'recovery', explanation: METRIC_EXPLANATION },
  card: withReading('challenge', {
    construction: 'Ascon-AEAD128 as in the first exercise, but the known message and the target are encrypted with two different random nonces under the same key.',
    game: 'The same as before: you know the first message and see both ciphertexts. Return the target.',
    budget: 'One capture(None) call per game. The tags and both nonces are not shown.',
    predict: 'With two different nonces, are the two masks still equal? What share of games will the XOR program win now?',
  }),
  starter: JS_STARTER,
  python: { starter: PYTHON_STARTER, apiHint: PYTHON_API_HINT },
  worked: {
    source: JS_STARTER,
    pythonSource: PYTHON_REUSE_ATTACK,
    title: 'The same XOR program, now with fresh nonces',
    prediction: 'No wins. Any 16-byte answer is right with a chance of only 1 in 2^128 per game.',
    explanation: 'With its own nonce, the target is XORed with a different mask, so known plaintext XOR known ciphertext no longer removes it. Without the key you cannot predict the target mask, so any answer is right with a chance of 1 in 2^128. A new nonce for every message under one key is exactly what Ascon-AEAD128 requires.',
  },
  createGame: () => createAsconChallenge(undefined, 'fresh'),
};

export const ASCON_EXERCISES = [reuseExercise, freshExercise] as const;

export function mountAsconChallenge(panel: HTMLElement): void {
  panel.classList.add('student-workspace');
  panel.setAttribute('aria-label', 'Challenge');
  mountStudentWorkspace(panel, {
    exercises: ASCON_EXERCISES,
    kind: 'Recover',
    level: 'Advanced',
    heading: 'Challenge',
    kicker: 'STUDENT-WRITTEN PYTHON',
    goal: 'Write a Python program that uses a repeated nonce to recover a hidden 16-byte block, then see a fresh nonce stop it.',
    intro: 'Ascon-AEAD128 needs a new nonce for every message that one key encrypts. In the first exercise the lab breaks that rule on purpose: it encrypts a message you know and a secret target with the same key and nonce. Your program gets the known message and both ciphertexts, and returns the target. The second exercise gives each message its own nonce, so you can see the fix stop the same program.',
    rules: 'Every game makes a new random key, nonce, known message and target. Each message is exactly one 16-byte block with empty associated data. You never see the key, the nonces or the tags. Call capture(None) exactly once. A second call, a wrong argument, a wrong return type, an error in your program or the 4-second time limit ends the game as an error, never as a win. A win shows only what this one-block game leaks: it is not a key recovery or a forgery.',
    runtimeHint: 'Each game runs your program from the start, with a new game. Python runs in a separate worker. If a game takes longer than 4 seconds, the worker is stopped, the game counts as an error, and the next Run starts clean.',
    traceHint: 'The record shows only what capture(None) returned: the known plaintext, its ciphertext and the target ciphertext. It never shows the key, the nonces, the tags or the hidden target.',
    languages: ['python'],
    classroom: {
      title: 'A classroom experiment',
      steps: [
        'Before you run anything, write down what known plaintext XOR known ciphertext should give, and your predicted success rate.',
        'Write recover(oracle) for the same-nonce exercise and run a batch of fresh games.',
        'Switch to the fresh-nonce exercise, run the same program, and compare the two success rates.',
        'Explain in your own words why this attack reads only the first block here, and why it does not forge a tag.',
      ],
      handIn: 'Hand in your program, your prediction, and the wins, games and Wilson interval of both exercises, with one paragraph on why a fresh nonce stops the attack.',
    },
    defaultTrials: 20,
    maxTrials: 100,
    pythonKit: { href: 'ascon-python-kit.zip', label: 'Download the Python kit' },
    exportFilename: 'ascon-nonce-reuse-experiment.json',
  });
}
