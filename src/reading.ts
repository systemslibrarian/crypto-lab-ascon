import {
  withReadingNotes,
  type ReadingData,
  type ReadingPaper,
  type StudentExerciseCard,
} from 'crypto-lab-hidden-bit/experiments';

import readingList from './reading.json';

/** One record of src/reading.json, the page's Further reading list.
 * scripts/reading-sync.mjs (npm run reading:write) writes that list into
 * index.html and README.md. */
export interface ReadingRecord {
  readonly label: string;
  readonly citation: string;
  readonly doi: string | null;
  readonly catalogId: string | null;
  readonly checkedUtc: string;
  readonly officialSource?: string;
  readonly linkLabel?: string;
  readonly noDoiReason?: string;
  readonly note: string;
}

export const READING_LIST: readonly ReadingRecord[] = readingList;

/** The Challenge card also names two sources inside its own panel: the Further
 * reading entries with these DOIs, under the short names the card's links show. */
const STANDARD = '10.6028/NIST.SP.800-232';
const MISUSE = '10.46586/tosc.v2022.i4.120-144';
const SHORT_NAMES: Readonly<Record<string, string>> = {
  [STANDARD]: 'Turan et al. (2025)',
  [MISUSE]: 'Baudrin, Canteaut and Perrin (2022)',
};

function paperFromList(doi: string, short: string): ReadingPaper {
  const record = READING_LIST.find((entry) => entry.doi === doi);
  if (!record) throw new Error(`The Challenge cites ${doi}, which is not in src/reading.json.`);
  return {
    doi,
    cite: record.citation.replace(/\.$/, ''),
    short,
    library: record.catalogId ?? doi,
    checkedUtc: record.checkedUtc,
  };
}

/** Element id on the page to the entries its card cites, with the card's own
 * sentences. The same sentences close those entries' notes in src/reading.json. */
export const EXHIBIT_NOTES = {
  challenge: [
    { paper: STANDARD, why: 'Algorithm 3 XORs each plaintext block into the rate and only then applies p8. With the same key, nonce and associated data, the first block of both messages gets the same mask, so this one-block recovery is exact.' },
    { paper: MISUSE, why: 'The paper attacks Ascon-128, the version before the standard, with reused nonces: it recovers the hidden capacity part of the state with about 2^40 chosen messages and leaves key recovery and forgery open. This Challenge shows only the simpler first-block leak and never shows a tag.' },
  ],
} as const;

const EXHIBIT_READING: ReadingData = {
  papers: Object.fromEntries(Object.entries(SHORT_NAMES).map(([doi, short]) => [doi, paperFromList(doi, short)])),
  exhibits: EXHIBIT_NOTES,
  labels: {},
};

export function withReading(id: keyof typeof EXHIBIT_NOTES, card: StudentExerciseCard): StudentExerciseCard {
  return withReadingNotes(EXHIBIT_READING, id, card);
}
