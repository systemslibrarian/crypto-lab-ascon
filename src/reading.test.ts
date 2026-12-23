import { readFileSync } from 'node:fs';
import { describe, expect, it } from 'vitest';

import { EXHIBIT_NOTES, READING_LIST } from './reading';

const expected = [
  ['CL18888', '10.6028/NIST.SP.800-232', '2026-12-13'],
  ['CL14401', '10.1007/s00145-021-09398-9', '2026-12-23'],
  ['CL010', '10.46586/tosc.v2025.i1.138-210', '2026-12-13'],
  ['CL1372', '10.46586/tosc.v2022.i4.120-144', '2026-12-13'],
  ['CL2217', '10.46586/tosc.v2021.i1.130-155', '2026-12-23'],
  ['CL3053', 'https://eprint.iacr.org/2023/1598', '2026-12-13'],
  ['CL1746', '10.46586/tches.v2023.i4.344-366', '2026-12-23'],
  ['CL088', 'https://eprint.iacr.org/2026/1160', '2026-12-13'],
] as const;

/** The exhibits the notes name, and the section each one is on the page. */
const exhibitIds: Readonly<Record<string, string>> = {
  'Exhibit 1 — sponge and permutation': 'exhibit-sponge',
  'Exhibit 4 — nonce reuse': 'exhibit-nonce',
  'Exhibit 7 — what this does not show': 'exhibit-compare',
  'Exhibit 8 — constrained-device scope': 'exhibit-iot',
  Challenge: 'challenge',
};

const page = readFileSync(new URL('../index.html', import.meta.url), 'utf8');
const generated = page.slice(
  page.indexOf('<!-- BEGIN GENERATED FURTHER READING -->'),
  page.indexOf('<!-- END GENERATED FURTHER READING -->'),
);

describe('Further reading data', () => {
  it('pins the eight reviewed sources, their verified identifiers and check dates in order', () => {
    expect(READING_LIST).toHaveLength(expected.length);
    expect(READING_LIST.map((record) => [record.catalogId, record.doi ?? record.officialSource, record.checkedUtc])).toEqual(expected);
  });

  it('names only existing exhibits and keeps DOI fractions out of card-note prose', () => {
    const source = [
      readFileSync(new URL('./main.ts', import.meta.url), 'utf8'),
      readFileSync(new URL('./ui/noncereuse.ts', import.meta.url), 'utf8'),
    ].join('\n');
    const named = new Set<string>();
    for (const record of READING_LIST) {
      expect(record.note).not.toMatch(/\d+\.\d+/);
      const labels = record.note.match(/Exhibit \d+ — [^:]+(?=: )|Challenge(?=: )/g) ?? [];
      expect(labels.length).toBeGreaterThan(0);
      for (const label of labels) {
        expect(Object.keys(exhibitIds)).toContain(label);
        expect(source).toContain(`id="${exhibitIds[label]}"`);
        named.add(label);
      }
    }
    expect([...named].sort()).toEqual(Object.keys(exhibitIds).sort());
    for (const [id, entries] of Object.entries(EXHIBIT_NOTES)) {
      expect(source).toContain(`id="${id}"`);
      for (const entry of entries) {
        expect(entry.why).not.toMatch(/\d+\.\d+/);
        // The Challenge card's sentence is the one that closes that source's note.
        expect(READING_LIST.find((record) => record.doi === entry.paper)?.note.endsWith(entry.why)).toBe(true);
      }
    }
  });

  it('renders visible DOI text that exactly matches each DOI href', () => {
    expect(generated).toContain('Further reading</h2>');
    for (const record of READING_LIST) {
      const attributes = 'target="_blank" rel="noopener noreferrer"';
      if (record.doi) expect(generated).toContain(`href="https://doi.org/${record.doi}" ${attributes}>doi:${record.doi}</a>`);
      else expect(generated).toContain(`href="${record.officialSource}" ${attributes}>Official source (no DOI)</a>`);
    }
  });
});
