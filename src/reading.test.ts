import { readFileSync } from 'node:fs';
import { describe, expect, it } from 'vitest';

import { READING_DATA, readingSectionMarkup } from './reading';

const expected = [
  ['CL18888', '10.6028/NIST.SP.800-232'],
  ['CL010', '10.46586/tosc.v2025.i1.138-210'],
  ['CL1372', '10.46586/tosc.v2022.i4.120-144'],
  ['CL3053', 'https://eprint.iacr.org/2023/1598'],
  ['CL088', 'https://eprint.iacr.org/2026/1160'],
] as const;

describe('Further reading data', () => {
  it('pins the five reviewed sources and their verified identifiers in order', () => {
    const papers = Object.values(READING_DATA.papers);
    expect(papers).toHaveLength(expected.length);
    expect(papers.map((paper) => [paper.library, 'doi' in paper ? paper.doi : paper.url])).toEqual(expected);
    expect(papers.every((paper) => paper.checkedUtc === '2026-12-13')).toBe(true);
  });

  it('names only existing exhibits and keeps DOI fractions out of card-note prose', () => {
    const source = [
      readFileSync(new URL('./main.ts', import.meta.url), 'utf8'),
      readFileSync(new URL('./ui/noncereuse.ts', import.meta.url), 'utf8'),
    ].join('\n');
    for (const [id, entries] of Object.entries(READING_DATA.exhibits)) {
      expect(source).toContain(`id="${id}"`);
      for (const entry of entries) expect(entry.why).not.toMatch(/\d+\.\d+/);
    }
  });

  it('renders visible DOI text that exactly matches each DOI href', () => {
    const markup = readingSectionMarkup();
    expect(markup).toContain('Further reading');
    for (const paper of Object.values(READING_DATA.papers)) {
      if ('doi' in paper) expect(markup).toContain(`href="https://doi.org/${paper.doi}">doi:${paper.doi}</a>`);
      else expect(markup).toContain(`href="${paper.url}">Official source (no DOI)</a>`);
    }
  });
});
