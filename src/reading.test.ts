import { readFileSync } from 'node:fs';
import { describe, expect, it } from 'vitest';
import { READING_LIST, withReading } from './reading';

const expected = [
  null,
  '10.1145/2660267.2660313',
  '10.1515/popets-2017-0035',
  '10.1145/3576915.3623126',
  '10.56553/popets-2024-0123',
  '10.2478/popets-2022-0039',
  '10.17487/rfc9106',
  '10.17487/rfc8439',
] as const;

/** The exhibit names the list uses, with the element id of each one's panel. */
const EXHIBIT_IDS: Readonly<Record<string, string>> = {
  'Encrypt exhibit': 'panel-encrypt',
  'Decrypt exhibit': 'panel-decrypt',
  Challenge: 'panel-challenge',
};

const page = readFileSync('index.html', 'utf8');
const between = (text: string, name: string): string =>
  text.slice(text.indexOf(`<!-- BEGIN GENERATED ${name} -->`), text.indexOf(`<!-- END GENERATED ${name} -->`));

describe('Further reading data', () => {
  it('pins the eight selected sources, catalog ids and check dates', () => {
    expect(READING_LIST.map((record) => record.doi)).toEqual(expected);
    expect(READING_LIST.map((record) => record.catalogId)).toEqual([
      'CL12801', 'CL4545', 'CL12384', 'CL8834', 'CL8740', 'CL9704', 'CL18599', 'CL18605',
    ]);
    expect(READING_LIST.map((record) => record.checkedUtc)).toEqual([
      '2026-12-12', '2026-12-24', '2026-12-12', '2026-12-24', '2026-12-24', '2026-12-12', '2026-12-12', '2026-12-12',
    ]);
    const markup = between(page, 'FURTHER READING');
    expect(markup).toContain('href="https://spectrum.library.concordia.ca/id/eprint/975074/"');
    expect(markup).toContain('>Official source (no DOI)</a>');
    for (const doi of expected.slice(1)) {
      expect(markup).toContain(`href="https://doi.org/${doi}"`);
      expect(markup).toContain(`>doi:${doi}</a>`);
    }
  });

  it('names only real exhibits and keeps the card notes free of decimal fractions', () => {
    const named = new Set<string>();
    for (const record of READING_LIST) {
      for (const label of record.label.split(', ')) {
        named.add(label);
        expect(Object.keys(EXHIBIT_IDS)).toContain(label);
        expect(page).toContain(`id="${EXHIBIT_IDS[label]}"`);
        expect(record.note).toContain(`${label}: `);
      }
    }
    expect([...named]).toEqual(['Encrypt exhibit', 'Challenge', 'Decrypt exhibit']);
    expect(readFileSync('src/student-challenge.ts', 'utf8')).toContain("section.id = 'challenge'");

    const card = withReading('challenge', { construction: 'c', game: 'g', budget: 'b', predict: 'p' });
    expect(card.notes?.join(' ')).not.toMatch(/\b\d+\.\d+\b/);
    // The card shows the same citations, sentences and links as before, now taken from the list.
    expect(card.notes).toEqual([
      'Read: Adam Skillen and Mohammad Mannan, “On Implementing Deniable Storage Encryption for Mobile Devices,” Network and Distributed System Security Symposium, 2013. It hides encrypted data inside random data on a mobile device. Compare what an observer of that storage can see with the bytes this game gives you.',
      'Read: Anrin Chakraborti, Chen Chen and Radu Sion, “DataLair: Efficient Block Storage with Plausible Deniability against Multi-Snapshot Adversaries,” Proceedings on Privacy Enhancing Technologies, 2017(3), 2017, pp. 179–197. An observer who sees the disk at several times can compare the copies. This game gives one copy only, so it cannot show that kind of leak.',
      'Read: Chen Chen, Xiao Liang, Bogdan Carbunar and Radu Sion, “SoK: Plausibly Deniable Storage,” Proceedings on Privacy Enhancing Technologies, 2022(2), 2022, pp. 132–151. It compares the models used to judge deniable storage. This game checks only the bytes of one container, which is much less than deniable storage.',
      'Read: A. Biryukov, D. Dinu, D. Khovratovich and S. Josefsson, “Argon2 Memory-Hard Function for Password Hashing and Proof-of-Work Applications,” RFC 9106, 2021. The sections on its inputs and on choosing parameters explain the Argon2id work that every game runs to build a container.',
      'Read: Y. Nir and A. Langley, “ChaCha20 and Poly1305 for IETF Protocols,” RFC 8439, 2018. The section on the AEAD construction shows what the tag protects: the encrypted slot, not the extra length byte outside the container.',
    ]);
    expect(card.links).toEqual([
      { href: 'https://spectrum.library.concordia.ca/id/eprint/975074/', label: 'Skillen and Mannan (2013), official source (no DOI)' },
      { href: 'https://doi.org/10.1515/popets-2017-0035', label: 'Chakraborti, Chen and Sion (2017), via its DOI' },
      { href: 'https://doi.org/10.2478/popets-2022-0039', label: 'Chen et al. (2022), via its DOI' },
      { href: 'https://doi.org/10.17487/rfc9106', label: 'Biryukov et al. (2021), via its DOI' },
      { href: 'https://doi.org/10.17487/rfc8439', label: 'Nir and Langley (2018), via its DOI' },
    ]);
  });

  it('keeps the README source links synchronized', () => {
    const readme = between(readFileSync('README.md', 'utf8'), 'FURTHER READING');
    for (const doi of expected.slice(1)) expect(readme).toContain(`doi:${doi}`);
    expect(readme).toContain('spectrum.library.concordia.ca/id/eprint/975074');
  });
});
