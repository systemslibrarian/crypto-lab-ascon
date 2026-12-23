import {
  renderReadingSection,
  withReadingNotes,
  type ReadingData,
  type StudentExerciseCard,
} from 'crypto-lab-hidden-bit/experiments';

/** Relevant sections were read from the catalog copies before these notes were
 * written. DOI metadata was verified with Crossref on 13 December 2026. */
export const READING_DATA = {
  papers: {
    standard: {
      doi: '10.6028/NIST.SP.800-232',
      cite: 'Meltem Sönmez Turan, Kerry A McKay, Donghoon Chang, Jinkeon Kang and John Kelsey, “Ascon-Based Lightweight Cryptography Standards for Constrained Devices,” NIST Special Publication 800-232, 2025',
      short: 'Turan et al. (2025)',
      library: 'CL18888',
      checkedUtc: '2026-12-13',
    },
    modes: {
      doi: '10.46586/tosc.v2025.i1.138-210',
      cite: 'Charlotte Lefevre and Bart Mennink, “SoK: Security of the Ascon Modes,” IACR Transactions on Symmetric Cryptology, 2025, pp. 138–210',
      short: 'Lefevre and Mennink (2025)',
      library: 'CL010',
      checkedUtc: '2026-12-13',
    },
    misuse: {
      doi: '10.46586/tosc.v2022.i4.120-144',
      cite: 'Jules Baudrin, Anne Canteaut and Léo Perrin, “Practical Cube Attack against Nonce-Misused Ascon,” IACR Transactions on Symmetric Cryptology, 2022, pp. 120–144',
      short: 'Baudrin, Canteaut and Perrin (2022)',
      library: 'CL1372',
      checkedUtc: '2026-12-13',
    },
    sideChannel: {
      url: 'https://eprint.iacr.org/2023/1598',
      cite: 'Léo Weissbart and Stjepan Picek, “Lightweight but Not Easy: Side-channel Analysis of the Ascon Authenticated Cipher on a 32-bit Microcontroller,” IACR Cryptology ePrint Archive, Report 2023/1598, 2023',
      short: 'Weissbart and Picek (2023)',
      library: 'CL3053',
      checkedUtc: '2026-12-13',
    },
    commitment: {
      url: 'https://eprint.iacr.org/2026/1160',
      cite: 'Nilanjan Datta, Hrithik Nandi, Soumit Pal, Yu Sasaki, Patrick Struck and Maximiliane Weishäupl, “Generic Committing Attacks: Zero-Padded Ascon is Less Secure than Expected,” IACR Cryptology ePrint Archive, Report 2026/1160, 2026',
      short: 'Datta et al. (2026)',
      library: 'CL088',
      checkedUtc: '2026-12-13',
    },
  },
  exhibits: {
    'exhibit-sponge': [
      { paper: 'standard', why: 'Sections 3–5 specify the 320-bit permutation, mode parameters and algorithms driven by the live state walkthrough.' },
      { paper: 'modes', why: 'The mode survey separates ideal-permutation analyses from claims about the concrete permutation, the boundary stated beside the diffusion display.' },
    ],
    'exhibit-nonce': [
      { paper: 'misuse', why: 'The paper studies a chosen two-block nonce-misuse attack on the older Ascon-128 setting; compare that scope with this exhibit’s smaller reused-mask prefix.' },
      { paper: 'modes', why: 'The misuse-model discussion distinguishes confidentiality leakage, authenticity and the limits of a single classroom trace.' },
    ],
    'exhibit-iot': [
      { paper: 'sideChannel', why: 'The ARMv7-M and STM32F4 experiments show why a bitsliced design still needs implementation- and device-specific leakage evaluation.' },
    ],
    challenge: [
      { paper: 'standard', why: 'Algorithm 3 XORs each plaintext block into the rate and only then applies p8. With the same key, nonce and associated data, the first block of both messages gets the same mask, so this one-block recovery is exact.' },
      { paper: 'misuse', why: 'The paper attacks Ascon-128, the version before the standard, with reused nonces: it recovers the hidden capacity part of the state with about 2^40 chosen messages and leaves key recovery and forgery open. This Challenge shows only the simpler first-block leak and never shows a tag.' },
    ],
    'exhibit-compare': [
      { paper: 'commitment', why: 'Section 4 gives zero-padded committing-attack examples and the qualifications needed before transferring them to standardized Ascon.' },
    ],
  },
  labels: {
    'exhibit-sponge': 'Exhibit 1 — sponge and permutation',
    'exhibit-nonce': 'Exhibit 4 — nonce reuse',
    'exhibit-iot': 'Exhibit 8 — constrained-device scope',
    challenge: 'Challenge',
    'exhibit-compare': 'Exhibit 7 — what this does not show',
  },
} as const satisfies ReadingData;

export function withReading(id: string, card: StudentExerciseCard): StudentExerciseCard {
  return withReadingNotes(READING_DATA, id, card);
}

export function readingSectionMarkup(): string {
  return renderReadingSection(READING_DATA);
}
