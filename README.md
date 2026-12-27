# crypto-lab-ascon

## What It Is
Browser-based demo of Ascon, the NIST Lightweight Cryptography Standard (NIST SP 800-232, 2025). It implements three of its four standardized algorithms — Ascon-AEAD128 authenticated encryption, Ascon-Hash256, and Ascon-XOF128 (the fourth, Ascon-CXOF128, is not covered) — from the specification using real bitwise arithmetic with no external crypto libraries. All 64-bit operations use BigInt for precision. The sponge construction, S-box, and linear diffusion layer are implemented directly from the spec and tested against the [Ascon design team’s reference vectors](https://github.com/ascon/ascon-c). The interactive sponge exhibit renders the actual 320 bits of live state — every square is a real bit — so you can watch the permutation diffuse the state toward ~50% density rather than trusting a decorative bar. The final Challenge runs your own Python program against fresh one-block games: with a repeated nonce it recovers a hidden block exactly, and with a fresh nonce for each message the same program fails.

## Exhibits
1. **The Sponge Construction** — the live 320-bit state, steppable per round *and per layer* (add-constant → S-box → linear diffusion) with the bits each step touched flashing gold; a four-step AEAD walkthrough driving the exact production functions, with ordering guardrails that teach instead of failing silently; and an **S-box microscope** — highlight any of the 64 bit-columns in the live grid and toggle the 5 inputs of the real bitsliced `sbox()` code (no lookup table exists to consult).
2. **The Avalanche** — two copies of the permutation whose inputs differ in exactly one bit, painting their XOR each round: one bit becomes ~160 of 320 in 3–4 rounds. Round constants cancel in the XOR, so every lit square traces back to the seed bit.
3. **AEAD Encryption — Live** — encrypt/decrypt/tamper with your own key, nonce, AD and plaintext, plus **shareable lesson links** that freeze a scenario into a URL for classrooms.
4. **Break It Yourself — Nonce Reuse** — encrypt two messages under the same nonce and recover their shared prefix from one known message with XOR alone, no key required. The duplex-sponge leak runs through the first differing block; later accidental byte matches are not counted as guaranteed recovery. Real authenticated decryption checks both honest packets, and separate one-bit ciphertext/tag controls show recipient rejection without plaintext release. These measured checks do not establish general forgery resistance under nonce reuse. Editing either message clears stale results; empty messages still have a tag to verify.
5. **Ascon-Hash256** — hashing plus a single-bit avalanche test over the digest.
6. **Ascon-XOF128** — change the positive output length and compare the resulting prefixes. An empty input message is valid: the first eight output bytes for the empty message are `47 3d 5e 61 64 f5 8b 39`. The standard requires a positive output length in bits. This byte-oriented helper accepts requests of one byte or more and rejects zero before processing the input. [NIST SP 800-232, §5.2, Algorithm 6](https://doi.org/10.6028/NIST.SP.800-232).
7. **Comparison table** — Ascon vs AES-GCM vs ChaCha20-Poly1305.
8. **Why Ascon for IoT?** — the constrained-device scenario that motivated the standard.
9. **Benchmark — honestly** — race this BigInt build against your browser's native `crypto.subtle` AES-GCM and SHA-256, and lose by ~2–3 orders of magnitude, which is exactly the point being taught.
10. **Check Yourself** — a five-question quiz where every answer is verifiable by doing something in the exhibits above.
11. **Challenge** — write `recover(oracle) -> bytes` in Python. Two exercises: *Same nonce* encrypts a known block and a secret target block with the same key and nonce, so one known plaintext/ciphertext pair is enough to recover the target with XOR; *Fresh nonce (the fix)* gives the target its own nonce, and the same program loses. See the Challenge section below.

## Challenge: recover a block from a repeated nonce

The panel at the end of the page runs your own Python program in the browser, in fresh games.

- **What your program gets:** `oracle.capture(None)`, allowed exactly once per game. It returns `known_plaintext`, `known_ciphertext` and `target_ciphertext`, 16 bytes each. Each game makes a new random key, nonce, known message and target; each message is one 16-byte block with empty associated data. The key, the nonces and the tags are never shown.
- **What it returns:** exactly 16 bytes, the hidden target plaintext.
- **How a game is won:** `capture(None)` was called, and the 16 returned bytes equal the target exactly. A second capture, a wrong argument, a wrong return type, an error or the 4-second limit ends the game as an error, never as a win.
- **Exercises:** `ascon-nonce-reuse` (same key and nonce for both messages) and `ascon-fresh-nonce` (the fix: the target gets its own random nonce).
- **Predicted results:** the worked XOR program wins every same-nonce game. In the fresh-nonce games it, like any program without the key, wins with a chance of only 1 in 2^128 per game, so it loses. The starter returns 16 zero bytes and loses.
- **Python kit:** `python/` (also offered as a download on the page) plays the same games on your own computer, with the same rules and messages, and needs nothing but Python 3.10 or newer: `python3 run_game.py starters/ascon_nonce_reuse.py`, then `python3 run_game.py solutions/ascon_nonce_reuse.py --exercise ascon-fresh-nonce`. Your program runs in a separate Python process, as on the page.

A win shows only what this one-block game leaks. It does not find the key and does not forge a tag. In longer messages, the mask of a later block also depends on the earlier plaintext blocks ([NIST SP 800-232, Algorithm 3](https://doi.org/10.6028/NIST.SP.800-232)).

## When to Use It
- Understanding why NIST needed a lightweight standard beyond AES.
- Teaching sponge-based cryptography vs block/stream ciphers.
- Comparing implementation choices for constrained devices. The bitsliced S-box avoids secret-indexed table lookups. Timing, power and electromagnetic leakage must be evaluated on the target device. [NIST SP 800-232](https://doi.org/10.6028/NIST.SP.800-232)
- Evaluating Ascon for IoT and embedded deployments.
- Not for high-throughput server encryption where AES-GCM hardware acceleration is available.
- Do NOT use this BigInt-based browser build as production crypto — it is a teaching demo, not a hardened native implementation.

## Live Demo

**[systemslibrarian.github.io/crypto-lab-ascon](https://systemslibrarian.github.io/crypto-lab-ascon/)**

Run Ascon-AEAD128 encryption and Ascon-Hash256 in the browser and watch the interactive sponge exhibit render all 320 bits of live state, where every square is a real bit diffusing toward ~50% density as the permutation runs.

## What Can Go Wrong
- 128-bit keys provide a smaller long-term margin than AES-256.
- BigInt in browsers is slower than native 64-bit C/Rust implementations.
- Ascon has less historical cryptanalysis depth than AES, even as a finalized NIST standard.
- Nonce reuse with Ascon-AEAD128 can disclose plaintext relationships even when honestly generated packets have valid tags. Keep nonces unique; acceptance of those packets does not establish general authenticity under nonce misuse.
- Committing security (research update, 15 November 2026): [*Generic Committing Attacks: Zero-Padded Ascon is Less Secure than Expected*, ePrint 2026/1160](https://eprint.iacr.org/2026/1160) gives generic committing attacks — one ciphertext decrypting under more than one (key, nonce, associated data) context — on sponge-based AEAD, including a counterexample to the earlier proof for zero-padded Ascon-like schemes (with 128-bit tags and 256-bit zero-padding, claimed 192-bit committing security falls to 130 bits), and states the attacks are applicable to the standardized Ascon (its §4.2 worked examples are for zero-padded configurations: for the NIST standard it supposes the tag truncated to 64 bits with 64-bit prefix zero-padding, where the generic committing-attack cost falls from 2^64 to 2^62.01 — not a result against Ascon-AEAD128's standard padding on its own). This concerns context commitment, not the 128-bit confidentiality and integrity strengths NIST SP 800-232 specifies for Ascon-AEAD128; the standard makes no committing-security claim (it notes the property "was also evaluated" in cited work and limits its nonce-masking option to uses where context commitment is not a concern). This exhibit runs Ascon-AEAD128 with the standard's pad-with-1-then-zeros rule, implements no zero-padding variant, and makes no commitment claim, so no measured result here depends on a ciphertext committing to its key or context.

## Real-World Usage
- NIST SP 800-232 was finalized in August 2025 after the Lightweight Cryptography competition.
- Ascon was selected in February 2023 from 57 original submissions.
- Early adoption targets include automotive in-vehicle networks, RFID authentication, and industrial IoT sensors.
- Further targets include smart-card communications and embedded firmware verification pipelines.

## How to Run Locally

```bash
git clone https://github.com/systemslibrarian/crypto-lab-ascon
cd crypto-lab-ascon
npm install
npm run dev
```

## Build & Verify
```bash
npm install
npm test          # 49 unit tests (incl. the bundled Ascon reference AEAD, Hash and XOF vectors), then 16 Python kit tests
npm run build
npm run test:a11y # 34 browser tests: claims, Challenge, reading + axe in both themes
npm run dev       # local dev server
```
Correctness is the headline: 49 unit tests run every vector in the Ascon reference files `LWC_AEAD_KAT_128_128.txt`, `LWC_HASH_KAT_128_256.txt`, and `LWC_XOF_KAT_128_512.txt` through the relevant implementation, with independent Challenge fixtures and reading-data checks. Sixteen Python tests (run by `npm test`) cover the kit: its games, rules and messages, its separate process, and its longer-than-one-block KAT. Thirty-four browser tests exercise the published claims, both Challenge exercises, the Challenge result lifecycle and fail-closed paths, the panel layout, Further reading, and axe scans in both palettes against the production build. The Pages workflow requires the unit tests, build and browser/accessibility suite before deployment; passing them is bounded evidence, not a security or accessibility certification.

The downloadable `python/` kit mirrors both browser games without dependencies. Run `python3 run_game.py solutions/ascon_nonce_reuse.py --trials 20` inside that directory, or start from `starters/ascon_nonce_reuse.py`. Its independent Ascon implementation is checked against published reference vectors, including a message longer than one rate block.

The nonce-reuse lesson cites Charlotte Lefevre and Bart Mennink, [*SoK: Security of the Ascon Modes*](https://doi.org/10.46586/tosc.v2025.i1.138-210), for the distinction between confidentiality, authenticity and misuse models. It does not implement the paper's security games or transfer ideal-permutation bounds to this browser build.

## Performance
This implementation optimizes for legibility, not throughput: all 64-bit operations use `BigInt`, which V8 boxes on the heap. Measured ~1.7 MB/s for AEAD and ~0.5 MB/s for hashing in Node — fine for an interactive demo, but native C/Rust Ascon (using machine 64-bit words) runs orders of magnitude faster, and `crypto.subtle` AES-GCM on AES-NI hardware reaches multiple GB/s. The point of Ascon is small code and state on constrained devices, not raw speed on a desktop CPU.

## Research scope review — November 2026

Alexander Maximov and Martin Hell, *Software Evaluation of Grain-128AEAD for Embedded Platforms* (2020), https://eprint.iacr.org/2020/659, with Cihangir Tezcan, Gregor Leander and Hosein Hadipour, *Cryptanalysis: Theory Versus Practice — Correcting Cryptanalysis Results on Ascon, ChaCha, and Serpent Using GPUs* (ToSC 2025), https://doi.org/10.46586/tosc.v2025.i3.729-754: a single-pair avalanche demonstrates diffusion, not a security proof or safe round count. The benchmark compares this BigInt build with native WebCrypto; a microcontroller ranking reversal requires target measurements. Grain embedded measurements (https://eprint.iacr.org/2020/659) are not Ascon performance results. No reduced-round attack was reproduced.

## Further Reading

<!-- BEGIN GENERATED FURTHER READING -->

The research papers and specifications behind this lab: where each construction comes from, the attacks and analyses that test it, and the standards it follows. Each note says what that source adds to this lab.

- **The Ascon standard.** Meltem Sönmez Turan, Kerry A McKay, Donghoon Chang, Jinkeon Kang and John Kelsey, “Ascon-Based Lightweight Cryptography Standards for Constrained Devices,” NIST Special Publication 800-232, 2025. [doi:10.6028/NIST.SP.800-232](https://doi.org/10.6028/NIST.SP.800-232). Exhibit 1 — sponge and permutation: Sections 3–5 specify the 320-bit permutation, mode parameters and algorithms driven by the live state walkthrough. Challenge: Algorithm 3 XORs each plaintext block into the rate and only then applies p8. With the same key, nonce and associated data, the first block of both messages gets the same mask, so this one-block recovery is exact.
- **Original Ascon design paper.** Christoph Dobraunig, Maria Eichlseder, Florian Mendel and Martin Schläffer, “Ascon v1.2: Lightweight Authenticated Encryption and Hashing,” Journal of Cryptology, 2021, vol. 34, article 33. [doi:10.1007/s00145-021-09398-9](https://doi.org/10.1007/s00145-021-09398-9). Exhibit 1 — sponge and permutation: The designers’ own specification of Ascon-128 and Ascon-128a, the CAESAR portfolio’s primary choice for lightweight authenticated encryption, and of Ascon-Hash and Ascon-Xof, with a survey of the cryptanalysis and implementation results known at the time; Ascon-128 is the version that came before the standard’s Ascon-AEAD128 run in this lab.
- **Security of the Ascon modes.** Charlotte Lefevre and Bart Mennink, “SoK: Security of the Ascon Modes,” IACR Transactions on Symmetric Cryptology, 2025, pp. 138–210. [doi:10.46586/tosc.v2025.i1.138-210](https://doi.org/10.46586/tosc.v2025.i1.138-210). Exhibit 1 — sponge and permutation: The mode survey separates ideal-permutation analyses from claims about the concrete permutation, the boundary stated beside the diffusion display. Exhibit 4 — nonce reuse: The misuse-model discussion distinguishes confidentiality leakage, authenticity and the limits of a single classroom trace.
- **Nonce-misuse attack on Ascon.** Jules Baudrin, Anne Canteaut and Léo Perrin, “Practical Cube Attack against Nonce-Misused Ascon,” IACR Transactions on Symmetric Cryptology, 2022, pp. 120–144. [doi:10.46586/tosc.v2022.i4.120-144](https://doi.org/10.46586/tosc.v2022.i4.120-144). Exhibit 4 — nonce reuse: The paper studies a chosen two-block nonce-misuse attack on the older Ascon-128 setting; compare that scope with this exhibit’s smaller reused-mask prefix. Challenge: The paper attacks Ascon-128, the version before the standard, with reused nonces: it recovers the hidden capacity part of the state with about 2^40 chosen messages and leaves key recovery and forgery open. This Challenge shows only the simpler first-block leak and never shows a tag.
- **Key recovery on 7-round Ascon.** Raghvendra Rohit, Kai Hu, Sumanta Sarkar and Siwei Sun, “Misuse-Free Key-Recovery and Distinguishing Attacks on 7-Round Ascon,” IACR Transactions on Symmetric Cryptology, 2021, pp. 130–155. [doi:10.46586/tosc.v2021.i1.130-155](https://doi.org/10.46586/tosc.v2021.i1.130-155). Exhibit 1 — sponge and permutation: Without reusing nonces and within the designers’ data limit, a cube attack recovers the 128-bit key of Ascon cut to 7 of its 12 rounds with about 2^123 permutation calls and 2^64 data; the authors state this is far from threatening the full 12 rounds, a margin the diffusion display alone cannot show.
- **Side-channel analysis of Ascon.** Léo Weissbart and Stjepan Picek, “Lightweight but Not Easy: Side-channel Analysis of the Ascon Authenticated Cipher on a 32-bit Microcontroller,” IACR Cryptology ePrint Archive, Report 2023/1598, 2023. [Official source (no DOI)](https://eprint.iacr.org/2023/1598). Exhibit 8 — constrained-device scope: The ARMv7-M and STM32F4 experiments show why a bitsliced design still needs implementation- and device-specific leakage evaluation.
- **Template attack on 32-bit Ascon.** Shih-Chun You, Markus G. Kuhn, Sumanta Sarkar and Feng Hao, “Low Trace-Count Template Attacks on 32-bit Implementations of ASCON AEAD,” IACR Transactions on Cryptographic Hardware and Embedded Systems, 2023, pp. 344–366. [doi:10.46586/tches.v2023.i4.344-366](https://doi.org/10.46586/tches.v2023.i4.344-366). Exhibit 8 — constrained-device scope: A template attack on power traces from an STM32 microcontroller running 32-bit Ascon-128 code recovers the key from one trace for an unmasked build compiled for size and succeeds over 90% of the time with 20 traces against a masked build, each after enumerating at most 2^24 key candidates, and programming style and compiler settings change the outcome, so leakage has to be measured on the target device, as this exhibit says.
- **Generic committing attacks.** Nilanjan Datta, Hrithik Nandi, Soumit Pal, Yu Sasaki, Patrick Struck and Maximiliane Weishäupl, “Generic Committing Attacks: Zero-Padded Ascon is Less Secure than Expected,” IACR Cryptology ePrint Archive, Report 2026/1160, 2026. [Official source (no DOI)](https://eprint.iacr.org/2026/1160). Exhibit 7 — what this does not show: Section 4 gives zero-padded committing-attack examples and the qualifications needed before transferring them to standardized Ascon.

<!-- END GENERATED FURTHER READING -->

## Related Demos

<!-- BEGIN GENERATED RELATED DEMOS -->

- [AES Modes](https://systemslibrarian.github.io/crypto-lab-aes-modes/)
- [AEGIS Gate](https://systemslibrarian.github.io/crypto-lab-aegis-gate/)
- [ChaCha20 Stream](https://systemslibrarian.github.io/crypto-lab-chacha20-stream/)
- [Babel Hash](https://systemslibrarian.github.io/crypto-lab-babel-hash/)
- [Hash Zoo](https://systemslibrarian.github.io/crypto-lab-hash-zoo/)

<!-- END GENERATED RELATED DEMOS -->

---

*Part of the [Crypto Lab](https://crypto-lab.systemslibrarian.dev/) suite.*

*"So whether you eat or drink or whatever you do, do it all for the glory of God." — 1 Corinthians 10:31*
