import { readFileSync } from 'node:fs';
import { describe, expect, it, vi } from 'vitest';

import fixture from '../python/fixtures/capture.json';
import { bytesToHex, hexToBytes } from './bytes';
import { createAsconChallenge, type AsconChallengePlatform } from './ascon-challenge';
import { PYTHON_REUSE_ATTACK, PYTHON_STARTER } from './student-challenge';

function xor(left: Uint8Array, right: Uint8Array): Uint8Array {
  return left.map((byte, index) => byte ^ right[index]!);
}

function fixturePlatform(): AsconChallengePlatform {
  const values = [
    hexToBytes(fixture.key),
    hexToBytes(fixture.nonce),
    hexToBytes(fixture.known_plaintext),
    hexToBytes(fixture.target_plaintext),
  ];
  return {
    randomBytes(length) {
      const next = values.shift();
      if (!next || next.length !== length) throw new Error('Unexpected deterministic random request.');
      return next;
    },
  };
}

describe('Ascon nonce-reuse Challenge', () => {
  it('keeps the browser starter and solution identical to the downloadable kit', () => {
    expect(PYTHON_STARTER).toBe(readFileSync(new URL('../python/starters/recover.py', import.meta.url), 'utf8'));
    expect(PYTHON_REUSE_ATTACK).toBe(readFileSync(new URL('../python/solutions/recover_reuse.py', import.meta.url), 'utf8'));
  });

  it('reproduces the independent fixture and recovers the exact target', async () => {
    const game = createAsconChallenge(fixturePlatform());
    const capture = await game.oracles.capture!(null) as unknown as {
      known_plaintext: Uint8Array;
      known_ciphertext: Uint8Array;
      target_ciphertext: Uint8Array;
    };
    expect(bytesToHex(capture.known_ciphertext)).toBe(fixture.known_ciphertext);
    expect(bytesToHex(capture.target_ciphertext)).toBe(fixture.target_ciphertext);
    const recovered = xor(capture.target_ciphertext, xor(capture.known_plaintext, capture.known_ciphertext));
    const parsed = game.parseResult(recovered);
    await expect(game.finish(parsed)).resolves.toMatchObject({
      won: true,
      title: 'Target block recovered',
      record: { captured: true },
    });
  });

  it('rejects invalid calls, wrong return schemas and a second capture by actual cause', async () => {
    const invalidArgument = createAsconChallenge(fixturePlatform());
    await expect(invalidArgument.oracles.capture!(0)).rejects.toThrow('Call capture(None)');

    const duplicate = createAsconChallenge(fixturePlatform());
    await duplicate.oracles.capture!(null);
    await expect(duplicate.oracles.capture!(null)).rejects.toThrow('Over budget');

    const game = createAsconChallenge(fixturePlatform());
    expect(() => game.parseResult('text')).toThrow('must return bytes');
    expect(() => game.parseResult(new Uint8Array(15))).toThrow('exactly 16 bytes');
    expect(() => game.parseResult(Array(16).fill(0))).toThrow('must return bytes');
  });

  it('does not award a missing capture, random return or one-byte near miss', async () => {
    const missing = createAsconChallenge(fixturePlatform());
    await expect(missing.finish(new Uint8Array(16))).resolves.toMatchObject({ won: false, title: 'Capture not requested' });

    const random = createAsconChallenge(fixturePlatform());
    await random.oracles.capture!(null);
    await expect(random.finish(new Uint8Array(16))).resolves.toMatchObject({ won: false, title: 'Recovered bytes rejected' });

    const nearMiss = createAsconChallenge(fixturePlatform());
    const capture = await nearMiss.oracles.capture!(null) as unknown as {
      known_plaintext: Uint8Array;
      known_ciphertext: Uint8Array;
      target_ciphertext: Uint8Array;
    };
    const candidate = xor(capture.target_ciphertext, xor(capture.known_plaintext, capture.known_ciphertext));
    candidate[candidate.length - 1] ^= 1;
    await expect(nearMiss.finish(candidate)).resolves.toMatchObject({ won: false, title: 'Recovered bytes rejected' });
  });

  it('samples a key, nonce, known block and target block separately', () => {
    const sizes = [16, 16, 16, 16];
    const randomBytes = vi.fn((length: number) => {
      const expected = sizes[randomBytes.mock.calls.length - 1];
      expect(length).toBe(expected);
      return new Uint8Array(length);
    });
    createAsconChallenge({ randomBytes });
    expect(randomBytes.mock.calls.map(([length]) => length)).toEqual(sizes);
  });
});
