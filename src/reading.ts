import {
  renderReadingSection,
  withReadingNotes,
  type ReadingData,
  type StudentExerciseCard,
} from 'crypto-lab-hidden-bit/experiments';

/** Relevant sections were read before these notes were written. Registry or
 * official-source metadata was checked on 12 December 2026. */
export const READING_DATA = {
  papers: {
    mobiflage: {
      url: 'https://spectrum.library.concordia.ca/id/eprint/975074/',
      cite: 'Adam Skillen and Mohammad Mannan, “On Implementing Deniable Storage Encryption for Mobile Devices,” Network and Distributed System Security Symposium, 2013',
      short: 'Skillen and Mannan (2013)',
      library: 'CL12801',
      checkedUtc: '2026-12-12',
    },
    datalair: {
      doi: '10.1515/popets-2017-0035',
      cite: 'Anrin Chakraborti, Chen Chen and Radu Sion, “DataLair: Efficient Block Storage with Plausible Deniability against Multi-Snapshot Adversaries,” Proceedings on Privacy Enhancing Technologies, 2017(3), 2017, pp. 179–197',
      short: 'Chakraborti, Chen and Sion (2017)',
      library: 'CL12384',
      checkedUtc: '2026-12-12',
    },
    sok: {
      doi: '10.2478/popets-2022-0039',
      cite: 'Chen Chen, Xiao Liang, Bogdan Carbunar and Radu Sion, “SoK: Plausibly Deniable Storage,” Proceedings on Privacy Enhancing Technologies, 2022(2), 2022, pp. 132–151',
      short: 'Chen et al. (2022)',
      library: 'CL9704',
      checkedUtc: '2026-12-12',
    },
    argon2: {
      doi: '10.17487/rfc9106',
      cite: 'A. Biryukov, D. Dinu, D. Khovratovich and S. Josefsson, “Argon2 Memory-Hard Function for Password Hashing and Proof-of-Work Applications,” RFC 9106, 2021',
      short: 'Biryukov et al. (2021)',
      library: 'CL18599',
      checkedUtc: '2026-12-12',
    },
    chacha: {
      doi: '10.17487/rfc8439',
      cite: 'Y. Nir and A. Langley, “ChaCha20 and Poly1305 for IETF Protocols,” RFC 8439, 2018',
      short: 'Nir and Langley (2018)',
      library: 'CL18605',
      checkedUtc: '2026-12-12',
    },
  },
  exhibits: {
    'panel-encrypt': [
      { paper: 'mobiflage', why: 'Section 2 states the single-snapshot threat model and operational assumptions that bound the coercion walkthrough.' },
      { paper: 'argon2', why: 'The input and recommended-profile sections explain the password-derivation parameters exposed by this exhibit.' },
      { paper: 'chacha', why: 'The block-function, AEAD nonce-rule and vector sections define the authenticated cipher used for each slot.' },
    ],
    'panel-decrypt': [
      { paper: 'datalair', why: 'The introduction and model show why a multi-snapshot adversary is stronger than this page’s single-container opening.' },
      { paper: 'sok', why: 'The unified model separates byte shape, access traces and coercion evidence instead of treating deniability as one unqualified property.' },
    ],
    challenge: [
      { paper: 'mobiflage', why: 'It hides encrypted data inside random data on a mobile device. Compare what an observer of that storage can see with the bytes this game gives you.' },
      { paper: 'datalair', why: 'An observer who sees the disk at several times can compare the copies. This game gives one copy only, so it cannot show that kind of leak.' },
      { paper: 'sok', why: 'It compares the models used to judge deniable storage. This game checks only the bytes of one container, which is much less than deniable storage.' },
      { paper: 'argon2', why: 'The sections on its inputs and on choosing parameters explain the Argon2id work that every game runs to build a container.' },
      { paper: 'chacha', why: 'The section on the AEAD construction shows what the tag protects: the encrypted slot, not the extra length byte outside the container.' },
    ],
  },
  labels: {
    'panel-encrypt': 'Encrypt exhibit',
    'panel-decrypt': 'Decrypt exhibit',
    challenge: 'Challenge',
  },
} as const satisfies ReadingData;

export function withReading(id: string, card: StudentExerciseCard): StudentExerciseCard {
  return withReadingNotes(READING_DATA, id, card);
}

export function readingSectionMarkup(): string {
  return renderReadingSection(READING_DATA);
}
