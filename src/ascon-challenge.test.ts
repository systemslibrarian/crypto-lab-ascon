import { readFileSync } from 'node:fs';
import { describe, expect, it, vi } from 'vitest';

import fixture from '../python/fixtures/capture.json';
import { asconEncrypt } from './aead';
import { bytesToHex, hexToBytes } from './bytes';
import { CAPTURE_BUDGET, TARGET_BYTES, createAsconChallenge, type AsconChallengePlatform } from './ascon-challenge';
import { ASCON_EXERCISES, PYTHON_REUSE_ATTACK, PYTHON_STARTER } from './student-challenge';

type Capture = {
  known_plaintext: Uint8Array;
  known_ciphertext: Uint8Array;
  target_ciphertext: Uint8Array;
};

const OTHER_NONCE = 'f0e1d2c3b4a5968778695a4b3c2d1e0f';

function xor(left: Uint8Array, right: Uint8Array): Uint8Array {
  return left.map((byte, index) => byte ^ right[index]!);
}

function fixturePlatform(targetNonce?: string): AsconChallengePlatform {
  const values = [
    hexToBytes(fixture.key),
    hexToBytes(fixture.nonce),
    hexToBytes(fixture.known_plaintext),
    hexToBytes(fixture.target_plaintext),
    ...(targetNonce ? [hexToBytes(targetNonce)] : []),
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
  it('keeps the browser starter, solution and helpers identical to the downloadable kit', () => {
    expect(PYTHON_STARTER).toBe(readFileSync(new URL('../python/starters/ascon_nonce_reuse.py', import.meta.url), 'utf8'));
    expect(PYTHON_REUSE_ATTACK).toBe(readFileSync(new URL('../python/solutions/ascon_nonce_reuse.py', import.meta.url), 'utf8'));
    // The page runs the shared component's helpers; the kit must offer exactly the same ones.
    expect(readFileSync(new URL('../python/labkit/helpers.py', import.meta.url), 'utf8')).toBe(
      readFileSync(new URL('../node_modules/crypto-lab-hidden-bit/python/labkit/helpers.py', import.meta.url), 'utf8'),
    );
    expect(PYTHON_STARTER).toContain('# TODO');
    expect(PYTHON_STARTER).not.toContain('xor(');
  });

  it('offers the same-nonce game and the fresh-nonce fix with the same program and the stated limits', () => {
    expect(TARGET_BYTES).toBe(16);
    expect(CAPTURE_BUDGET).toBe(1);
    expect(ASCON_EXERCISES.map((exercise) => exercise.id)).toEqual(['ascon-nonce-reuse', 'ascon-fresh-nonce']);
    for (const exercise of ASCON_EXERCISES) {
      expect(exercise.python?.starter).toBe(PYTHON_STARTER);
      expect(exercise.worked?.pythonSource).toBe(PYTHON_REUSE_ATTACK);
      expect(exercise.metric.kind).toBe('recovery');
    }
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
    expect(() => game.parseResult(new Uint8Array(17))).toThrow('exactly 16 bytes');
    expect(() => game.parseResult(Array(16).fill(0))).toThrow('must return bytes');

    // oracle.capture() with no argument arrives as [] and is refused like any other argument.
    const empty = createAsconChallenge(fixturePlatform());
    await expect(empty.oracles.capture!([])).rejects.toThrow('Call capture(None)');
    await expect(empty.oracles.capture!(null)).rejects.toThrow('This game has ended');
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

  it('loses with the solution minus its idea and against fresh nonces', async () => {
    // Control: the known plaintext is not used, so the mask is not removed.
    const control = createAsconChallenge(fixturePlatform());
    const seen = await control.oracles.capture!(null) as unknown as Capture;
    await expect(control.finish(xor(seen.target_ciphertext, seen.known_ciphertext))).resolves.toMatchObject({
      won: false,
      title: 'Recovered bytes rejected',
    });

    // The fix: the target has its own nonce, so the same XOR program fails.
    const fixed = createAsconChallenge(fixturePlatform(OTHER_NONCE), 'fresh');
    const capture = await fixed.oracles.capture!(null) as unknown as Capture;
    expect(bytesToHex(capture.known_ciphertext)).toBe(fixture.known_ciphertext);
    expect(bytesToHex(capture.target_ciphertext)).not.toBe(fixture.target_ciphertext);
    const expected = asconEncrypt({
      key: hexToBytes(fixture.key),
      nonce: hexToBytes(OTHER_NONCE),
      associatedData: new Uint8Array(0),
      plaintext: hexToBytes(fixture.target_plaintext),
    }).ciphertext;
    expect(bytesToHex(capture.target_ciphertext)).toBe(bytesToHex(expected));
    const outcome = await fixed.finish(xor(capture.target_ciphertext, xor(capture.known_plaintext, capture.known_ciphertext)));
    expect(outcome).toMatchObject({ won: false, title: 'Recovered bytes rejected' });
    expect(outcome.detail).toContain('Each message had its own nonce');

    // Given the same nonce twice, the fresh-nonce game is the reuse game again: only the nonce decides.
    const same = createAsconChallenge(fixturePlatform(fixture.nonce), 'fresh');
    const again = await same.oracles.capture!(null) as unknown as Capture;
    await expect(same.finish(xor(again.target_ciphertext, xor(again.known_plaintext, again.known_ciphertext)))).resolves.toMatchObject({ won: true });
  });

  it('wins fresh page games with the solution idea and loses the fresh-nonce exercise', async () => {
    for (const [exercise, wins] of [[ASCON_EXERCISES[0], true], [ASCON_EXERCISES[1], false]] as const) {
      for (let trial = 0; trial < 5; trial += 1) {
        const game = await exercise.createGame();
        const capture = await game.oracles.capture!(null) as unknown as Capture;
        const answer = game.parseResult(xor(capture.target_ciphertext, xor(capture.known_plaintext, capture.known_ciphertext)));
        expect((await game.finish(answer)).won).toBe(wins);
      }
    }
  });

  it('draws page secrets with crypto.getRandomValues, fresh in every game', async () => {
    const spy = vi.spyOn(crypto, 'getRandomValues');
    try {
      const first = createAsconChallenge();
      const second = createAsconChallenge();
      expect(spy).toHaveBeenCalledTimes(8);
      const a = await first.oracles.capture!(null) as unknown as Capture;
      const b = await second.oracles.capture!(null) as unknown as Capture;
      expect(bytesToHex(a.known_plaintext)).not.toBe(bytesToHex(b.known_plaintext));
      expect(bytesToHex(a.target_ciphertext)).not.toBe(bytesToHex(b.target_ciphertext));
    } finally {
      spy.mockRestore();
    }
  });

  it('draws a separate nonce for the target in the fresh-nonce game', () => {
    const randomBytes = vi.fn((length: number) => crypto.getRandomValues(new Uint8Array(length)));
    createAsconChallenge({ randomBytes }, 'fresh');
    expect(randomBytes.mock.calls.map(([length]) => length)).toEqual([16, 16, 16, 16, 16]);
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
