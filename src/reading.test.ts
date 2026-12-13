import { readFileSync } from 'node:fs';
import { describe, expect, it } from 'vitest';
import { READING_DATA, readingSectionMarkup, withReading } from './reading';

const expected = [
  null,
  '10.1515/popets-2017-0035',
  '10.2478/popets-2022-0039',
  '10.17487/rfc9106',
  '10.17487/rfc8439',
] as const;

describe('Further reading data', () => {
  it('pins the five selected sources, catalog ids and registry check date', () => {
    expect(Object.values(READING_DATA.papers).map((paper) => 'doi' in paper ? paper.doi : null)).toEqual(expected);
    expect(Object.values(READING_DATA.papers).map((paper) => paper.library)).toEqual([
      'CL12801', 'CL12384', 'CL9704', 'CL18599', 'CL18605',
    ]);
    expect(Object.values(READING_DATA.papers).every((paper) => paper.checkedUtc === '2026-12-12')).toBe(true);
    const markup = readingSectionMarkup();
    expect(markup).toContain('href="https://spectrum.library.concordia.ca/id/eprint/975074/"');
    expect(markup).toContain('>Official source (no DOI)</a>');
    for (const doi of expected.slice(1)) {
      expect(markup).toContain(`href="https://doi.org/${doi}"`);
      expect(markup).toContain(`>doi:${doi}</a>`);
    }
  });

  it('names only real exhibit ids and keeps card notes free of decimal fractions', () => {
    expect(Object.keys(READING_DATA.exhibits)).toEqual(['panel-encrypt', 'panel-decrypt', 'challenge']);
    const html = readFileSync('index.html', 'utf8');
    for (const id of ['panel-encrypt', 'panel-decrypt']) expect(html).toContain(`id="${id}"`);
    expect(readFileSync('src/student-challenge.ts', 'utf8')).toContain("section.id = 'challenge'");
    const card = withReading('challenge', { construction: 'c', game: 'g', budget: 'b', predict: 'p' });
    expect(card.notes?.join(' ')).not.toMatch(/\b\d+\.\d+\b/);
  });

  it('keeps the README source links synchronized', () => {
    const readme = readFileSync('README.md', 'utf8');
    for (const doi of expected.slice(1)) expect(readme).toContain(`doi:${doi}`);
    expect(readme).toContain('spectrum.library.concordia.ca/id/eprint/975074');
  });
});
