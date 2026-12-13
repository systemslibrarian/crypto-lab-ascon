import {
  createBudgetedGame,
  readBytes,
  type StudentGame,
} from 'crypto-lab-hidden-bit/experiments';

import { asconEncrypt } from './aead';

export const TARGET_BYTES = 16;
export const CAPTURE_BUDGET = 1;

export interface AsconChallengePlatform {
  randomBytes(length: number): Uint8Array;
}

const webPlatform: AsconChallengePlatform = {
  randomBytes: (length) => crypto.getRandomValues(new Uint8Array(length)),
};

function fresh(platform: AsconChallengePlatform, length: number): Uint8Array {
  const value = platform.randomBytes(length);
  if (!(value instanceof Uint8Array) || value.length !== length) {
    throw new Error('Random source returned an invalid byte string.');
  }
  return value.slice();
}

/**
 * One fresh, deliberately nonce-reused Ascon-AEAD128 recovery game. The two
 * messages are exactly one 16-byte rate block, so both first ciphertext
 * blocks use the same pre-p8 duplex mask. Tags and all secrets stay private.
 */
export function createAsconChallenge(
  platform: AsconChallengePlatform = webPlatform,
): StudentGame<Uint8Array> {
  const key = fresh(platform, 16);
  const nonce = fresh(platform, 16);
  const knownPlaintext = fresh(platform, TARGET_BYTES);
  const targetPlaintext = fresh(platform, TARGET_BYTES);
  const empty = new Uint8Array(0);
  const knownCiphertext = asconEncrypt({
    key,
    nonce,
    associatedData: empty,
    plaintext: knownPlaintext,
  }).ciphertext;
  const targetCiphertext = asconEncrypt({
    key,
    nonce,
    associatedData: empty,
    plaintext: targetPlaintext,
  }).ciphertext;
  let captured = false;

  return createBudgetedGame({
    budget: CAPTURE_BUDGET,
    methods: {
      capture: {
        counted: true,
        run(argument) {
          if (argument !== null) throw new TypeError('Call capture(None).');
          captured = true;
          return {
            known_plaintext: knownPlaintext.slice(),
            known_ciphertext: knownCiphertext.slice(),
            target_ciphertext: targetCiphertext.slice(),
          };
        },
      },
    },
    parseResult(raw) {
      if (!(raw instanceof Uint8Array)) {
        throw new TypeError('recover(oracle) must return bytes, not text, a number or a list.');
      }
      return readBytes(raw, 'recover(oracle)', { exact: TARGET_BYTES });
    },
    judge(candidate) {
      if (!captured) {
        return {
          won: false,
          title: 'Capture not requested',
          detail: 'Call capture(None) once before returning the target plaintext.',
          record: { captured: false },
        };
      }
      const won = candidate.length === targetPlaintext.length
        && candidate.every((byte, index) => byte === targetPlaintext[index]);
      return {
        won,
        title: won ? 'Target block recovered' : 'Recovered bytes rejected',
        detail: won
          ? 'The 16 returned bytes exactly match the hidden one-block plaintext encrypted under the reused nonce.'
          : 'The returned bytes do not match the hidden 16-byte target plaintext.',
        record: { captured: true },
      };
    },
  });
}
