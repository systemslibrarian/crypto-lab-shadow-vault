import {
  withReadingNotes,
  type ReadingData,
  type ReadingPaper,
  type StudentExerciseCard,
} from 'crypto-lab-hidden-bit/experiments';
import readingList from './reading.json';

/** One record of src/reading.json, the page's Further reading list. That list is
 * written into index.html and README.md by scripts/reading-sync.mjs
 * (npm run reading:write). For the entries checked on 12 December 2026, relevant
 * sections were read before the notes were written and the metadata came from the
 * registry or official source; the later ones were checked against OpenAlex
 * (docs/doi-verification.json). */
export interface ReadingRecord {
  readonly label: string;
  readonly citation: string;
  /** Null for a source without a DOI, which then has `officialSource`. */
  readonly doi: string | null;
  readonly officialSource?: string;
  readonly linkLabel?: string;
  readonly noDoiReason?: string;
  readonly catalogId: string;
  readonly checkedUtc: string;
  readonly note: string;
}

export const READING_LIST: readonly ReadingRecord[] = readingList;

/** The entries the Challenge card also cites, by catalog id, with the short name each
 * card link shows. The card's own sentence is the one that closes that entry's note. */
const CHALLENGE_SOURCES = {
  CL12801: 'Skillen and Mannan (2013)',
  CL12384: 'Chakraborti, Chen and Sion (2017)',
  CL9704: 'Chen et al. (2022)',
  CL18599: 'Biryukov et al. (2021)',
  CL18605: 'Nir and Langley (2018)',
} as const;
const CHALLENGE_NOTE = 'Challenge: ';

function recordFor(catalogId: string): ReadingRecord {
  const record = READING_LIST.find((entry) => entry.catalogId === catalogId);
  if (!record) throw new Error(`The Challenge cites ${catalogId}, which is not in src/reading.json.`);
  return record;
}

function paperFromList(catalogId: string, short: string): ReadingPaper {
  const record = recordFor(catalogId);
  return {
    ...(record.doi === null ? { url: record.officialSource } : { doi: record.doi }),
    cite: record.citation.replace(/\.$/, ''),
    short,
    library: record.catalogId,
    checkedUtc: record.checkedUtc,
  };
}

function challengeNote(catalogId: string): string {
  const { note } = recordFor(catalogId);
  const start = note.indexOf(CHALLENGE_NOTE);
  if (start < 0) throw new Error(`${catalogId} has no Challenge note in src/reading.json.`);
  return note.slice(start + CHALLENGE_NOTE.length);
}

const CARD_READING: ReadingData = {
  papers: Object.fromEntries(Object.entries(CHALLENGE_SOURCES).map(([id, short]) => [id, paperFromList(id, short)])),
  exhibits: { challenge: Object.keys(CHALLENGE_SOURCES).map((id) => ({ paper: id, why: challengeNote(id) })) },
  labels: {},
};

export function withReading(id: 'challenge', card: StudentExerciseCard): StudentExerciseCard {
  return withReadingNotes(CARD_READING, id, card);
}
