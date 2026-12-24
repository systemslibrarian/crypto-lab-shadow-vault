# crypto-lab-shadow-vault

## What It Is

Shadow Vault is a browser demonstration of deniable encryption that combines Argon2id key derivation, ChaCha20-Poly1305 AEAD encryption, and SHA-256 domain separation in a fixed-size random container. It demonstrates two independently encrypted slots in the same blob. Its Challenge lets students write a Python distinguisher against an honest fixed-size byte game and a deliberately leaky length-marker variant. A format-aware reader knows two slots are written and can classify a disclosed passphrase as the configured real or decoy role by authenticating the public role/counter candidates. This requires no knowledge of the other passphrase, but does not recover the unopened plaintext or establish the meaning or importance of either message. It provides no role privacy; hiding labels in the UI does not change this. The cryptographic core is symmetric encryption with password-based key derivation, executed in Rust/WASM through a Web Worker. It is not asymmetric, threshold, or zero-knowledge cryptography, and it is not positioned as production deniable storage.

## When to Use It

- Use it to teach deniable-encryption mechanics, because the UI exposes Argon2id memory/iteration/parallelism and shows how slot offsets are derived from passphrases.
- Use it for controlled demos of coercion scenarios, because one passphrase decrypts a plausible decoy while another decrypts the real payload.
- Use it to experiment with passphrase-cost tuning, because Argon2id settings directly change derivation cost and brute-force resistance.
- Do not use it for high-assurance operational secrecy, because browser runtime risks and JavaScript passphrase handling are explicitly called out in the threat model — it is a teaching demo, not production deniable storage.

## Live Demo

**[systemslibrarian.github.io/crypto-lab-shadow-vault](https://systemslibrarian.github.io/crypto-lab-shadow-vault/)**

The demo lets you encrypt and decrypt containers end-to-end in the browser. In encrypt mode, you enter real and decoy passphrases/messages, choose container size (4/8/16/32 KB), and tune Argon2id parameters (memory, iterations, parallelism). In decrypt mode, you upload a vault file, select the Argon2id settings used at creation (the headerless file cannot store them), and try a passphrase to open whichever message that passphrase maps to.

Several exhibits demonstrate the mechanics and their limits:

1. **Animated container lifecycle** — on encrypt, the container map paints all 512 cells as flickering random noise, animates the real and decoy slots writing in at their passphrase-derived offsets, then dissolves the slot colours back into noise-grey. A **"What an attacker sees"** toggle removes the legend so the map becomes uniform random cells, letting you compare the insider view against the adversary's view of the same bytes.
2. **Coercion-scenario walkthrough** — after creating a vault, one click re-decrypts the same container with the decoy passphrase (the plausible message an adversary can force out) and then the real passphrase, side by side, through the real Rust/WASM open path — showing that the disclosed password authenticates its decoy role while the second opening uses a separately supplied real password. It does not establish deniability against a format-aware adversary.
3. **Measured Argon2id cost** — the Worker times a dedicated single Argon2id role/counter derivation. One warm-up is excluded; the median of three samples is reported. It includes salt hashing and material zeroization, but excludes container/RNG/AEAD/collision retry work and main-thread queue time. The cost display is a hypothetical single-machine keyspace model, not measured attacker throughput or a deniability guarantee; shared precomputation remains a separate limitation. Invalid, incomplete or wrong-parameter samples produce “measurement unavailable” and no cost claim.
4. **Deliberate redaction** — the decrypt view shows the recovered slot offset as a filled bar with the number withheld, and returns an identical failure message for wrong passphrases and errors alike, as a presentation choice. The bar intentionally reveals approximate position, and an offline reader can authenticate a disclosed password's configured role regardless of UI redaction.
5. **Challenge** — students implement `def adversary(oracle) -> int:` in Python. The honest exercise gives only 4,096 copied bytes from random filler or a fresh real Rust/WASM container; the leaky exercise appends one explicit payload-length byte outside the authenticated format. The panel reports run-scoped success, signed distinguishing advantage and Wilson intervals.

## Challenge: filler or hidden container

In every game a fair coin picks a hidden bit. For 0 the program gets 4,096 fresh random bytes; for 1 it gets a fresh 4,096-byte container built by the lab's own Rust/WASM `create_container` with new random messages and passphrases. `oracle.container()` returns `{"data": bytes, "fixed_size": 4096}` once; the program returns 0 or 1, and a game is won when the answer equals the hidden bit. A second call, an argument, or another answer ends the run as an error, never as a loss.

- **Honest game.** Both worlds have exactly 4,096 bytes that look random, so every program is expected to win about half of the games (advantage about 0). Both worlds draw the filler and build a real container, and the bit only chooses which one is returned, so the time between games does not reveal the bit.
- **Leaky game.** The hidden container gets one extra byte, its message length, after the 4,096 bytes. Comparing `len(data)` with `fixed_size` wins every game (success rate 1, advantage 1). The honest game is the fixed version.

The take-home kit in `python/` plays the same games with the standard library only. Its hidden world is a stand-in container with the same layout (filler, two non-overlapping sealed slots); `run_game.py` runs the student's program in a separate process that sees only `container`.

## What Can Go Wrong

- Passphrase reuse across multiple containers can break deniability, because deterministic key/nonce/offset derivation enables cross-container analysis and two-time-pad style leakage.
- Guessing a passphrase exposes its own message, configured role and offset. It does not automatically yield the other independently chosen passphrase, key or plaintext. Knowing one slot and the nonoverlap rule can restrict possible positions for the other slot without decrypting it. Correlated passwords can make the second password easier to guess; reuse across containers adds the separate deterministic-key/nonce risks documented in the threat model.
- JavaScript string handling is an implementation pitfall, because passphrases enter the app as immutable JS strings that cannot be securely zeroized like WASM buffers.
- Unicode normalization mismatches can lock users out, because visually identical passphrases may encode to different UTF-8 byte sequences on different platforms.
- A non-plausible decoy undermines coercion resistance, because deniable encryption relies on the revealed message being believable to an adversary.

## Real-World Usage

- TLS (including TLS 1.3 and TLS 1.2 ChaCha20-Poly1305 suites) uses ChaCha20-Poly1305 as an authenticated encryption option for transport security.
- QUIC/HTTP-3 deployments commonly rely on TLS 1.3 cipher suites that include ChaCha20-Poly1305, especially on devices without AES acceleration.
- WireGuard uses ChaCha20-Poly1305 for packet encryption and authentication in its Noise-based protocol design.
- OpenSSH supports chacha20-poly1305@openssh.com to provide authenticated stream encryption for SSH sessions.
- libsodium exposes Argon2id via crypto_pwhash for password hashing and key derivation in real applications.

## How to Run Locally

```bash
git clone https://github.com/systemslibrarian/crypto-lab-shadow-vault
cd crypto-lab-shadow-vault
npm install
npm run dev
```

## Build & Verify

```bash
npm test                    # Rust, TypeScript, Python-kit and Tier A mutation gates
npm run test:browser        # production-build browser claims and Challenge checks
npm run test:a11y           # production-build accessibility drive at desktop and 380px
npm run build               # reading-list check, typecheck and Vite production bundle
```

The current gates cover 81 Rust tests, 18 colocated TypeScript tests, 25 Python-kit tests, 46 production-browser tests, 2 production accessibility configurations, and 19 Tier A source mutations of the Challenge win path. The mutation script works in a temporary copy and verifies both the changed bundle hash and surgical restoration.

The Challenge lazy-loads the exact shared runner release and Pyodide only on the first Run. `python/` contains the dependency-free take-home kit: `oracle.py`, `run_game.py`, starters, worked programs, a standard-library stand-in for the container, shared fixtures and tests. The browser remains authoritative for live Argon2id and ChaCha20-Poly1305 construction.

## Independent Role-Disclosure Check

With Node >=24.7, run `node verification/disclosed-role.mjs`. The shipped WASM creates a 4096-byte container at 16384 KiB / 2 iterations / 1 lane; Node's independent crypto implementation then receives only the container and one password and tests public role/counter candidates. The decoy-only attack, a bounded three-candidate dictionary recovering only the decoy, a separately supplied real-password control and a wrong-password negative control are asserted. The bounded dictionary is a counterexample to automatic two-message recovery, not an entropy or exhaustive password-search claim. Unsupported Node versions fail explicitly rather than pretending the check passed. This is artifact behavior evidence, not source-to-binary provenance or a timing/security audit. Browser regression coverage exercises the actual coercion flow at desktop, 380px and 320px and keeps the role limit visible.

## Further Reading

<!-- BEGIN GENERATED FURTHER READING -->

The research papers and specifications behind this lab: where each construction comes from, the attacks and analyses that test it, and the standards it follows. Each note says what that source adds to this lab.

- **Encrypt exhibit, Challenge.** Adam Skillen and Mohammad Mannan, “On Implementing Deniable Storage Encryption for Mobile Devices,” Network and Distributed System Security Symposium, 2013. [Official source (no DOI)](https://spectrum.library.concordia.ca/id/eprint/975074/). Encrypt exhibit: Section 2 states the single-snapshot threat model and operational assumptions that bound the coercion walkthrough. Challenge: It hides encrypted data inside random data on a mobile device. Compare what an observer of that storage can see with the bytes this game gives you.
- **Challenge.** Erik-Oliver Blass, Travis Mayberry, Guevara Noubir and Kaan Onarlioglu, “Toward Robust Hidden Volumes Using Write-Only Oblivious RAM,” Proceedings of the 2014 ACM SIGSAC Conference on Computer and Communications Security, 2014, pp. 203–214. [doi:10.1145/2660267.2660313](https://doi.org/10.1145/2660267.2660313). Challenge: Starts from the known failure of hidden-volume tools such as TrueCrypt against an adversary who observes the disk on several separate occasions, proposes the first security definitions for hidden volumes and builds HiVE on a write-only ORAM; that multi-snapshot adversary is the one this lab's single-snapshot Challenge leaves out.
- **Decrypt exhibit, Challenge.** Anrin Chakraborti, Chen Chen and Radu Sion, “DataLair: Efficient Block Storage with Plausible Deniability against Multi-Snapshot Adversaries,” Proceedings on Privacy Enhancing Technologies, 2017(3), 2017, pp. 179–197. [doi:10.1515/popets-2017-0035](https://doi.org/10.1515/popets-2017-0035). Decrypt exhibit: The introduction and model show why a multi-snapshot adversary is stronger than this page’s single-container opening. Challenge: An observer who sees the disk at several times can compare the copies. This game gives one copy only, so it cannot show that kind of leak.
- **Encrypt exhibit.** Elia Anzuoni and Tommaso Gagliardoni, “Shufflecake: Plausible Deniability for Multiple Hidden Filesystems on Linux,” Proceedings of the 2023 ACM SIGSAC Conference on Computer and Communications Security, 2023, pp. 3033–3047. [doi:10.1145/3576915.3623126](https://doi.org/10.1145/3576915.3623126). Encrypt exhibit: Presented as a successor to TrueCrypt and VeraCrypt, it manages multiple hidden volumes per device so that denying the existence of further hidden data stays plausible, in contrast to this lab's format, which always writes exactly two slots; the authors state that it does not natively protect against multi-snapshot adversaries.
- **Encrypt exhibit.** Daniel Hugenroth, Alberto Sonnino, Sam Cutler and Alastair R. Beresford, “Sloth: Key Stretching and Deniable Encryption using Secure Elements on Smartphones,” Proceedings on Privacy Enhancing Technologies, 2024(4), 2024, pp. 393–412. [doi:10.56553/popets-2024-0123](https://doi.org/10.56553/popets-2024-0123). Encrypt exhibit: Argues that password-based key stretching gives no strict time guarantee because attackers can guess passwords in parallel, rate-limits guessing with a smartphone Secure Element and builds HiddenSloth, a plausibly deniable encryption scheme with multi-snapshot resistance; read it beside the Argon2id cost exhibit, whose figure is a single-machine model rather than measured attacker throughput.
- **Decrypt exhibit, Challenge.** Chen Chen, Xiao Liang, Bogdan Carbunar and Radu Sion, “SoK: Plausibly Deniable Storage,” Proceedings on Privacy Enhancing Technologies, 2022(2), 2022, pp. 132–151. [doi:10.2478/popets-2022-0039](https://doi.org/10.2478/popets-2022-0039). Decrypt exhibit: The unified model separates byte shape, access traces and coercion evidence instead of treating deniability as one unqualified property. Challenge: It compares the models used to judge deniable storage. This game checks only the bytes of one container, which is much less than deniable storage.
- **Encrypt exhibit, Challenge.** A. Biryukov, D. Dinu, D. Khovratovich and S. Josefsson, “Argon2 Memory-Hard Function for Password Hashing and Proof-of-Work Applications,” RFC 9106, 2021. [doi:10.17487/rfc9106](https://doi.org/10.17487/rfc9106). Encrypt exhibit: The input and recommended-profile sections explain the password-derivation parameters exposed by this exhibit. Challenge: The sections on its inputs and on choosing parameters explain the Argon2id work that every game runs to build a container.
- **Encrypt exhibit, Challenge.** Y. Nir and A. Langley, “ChaCha20 and Poly1305 for IETF Protocols,” RFC 8439, 2018. [doi:10.17487/rfc8439](https://doi.org/10.17487/rfc8439). Encrypt exhibit: The block-function, AEAD nonce-rule and vector sections define the authenticated cipher used for each slot. Challenge: The section on the AEAD construction shows what the tag protects: the encrypted slot, not the extra length byte outside the container.

<!-- END GENERATED FURTHER READING -->

The list lives in `src/reading.json` and is written here and into the page by `npm run reading:write`; `npm run build` first runs `npm run reading:check`. `docs/doi-verification.json` holds one bibliographic record per DOI.

## Related Demos

<!-- BEGIN GENERATED RELATED DEMOS -->

- [ChaCha20 Stream](https://systemslibrarian.github.io/crypto-lab-chacha20-stream/)
- [KDF Arena](https://systemslibrarian.github.io/crypto-lab-kdf-arena/)
- [Phantom Vault](https://systemslibrarian.github.io/crypto-lab-phantom-vault/)
- [Corrupted Oracle](https://systemslibrarian.github.io/crypto-lab-corrupted-oracle/)
- [Iron Letter](https://systemslibrarian.github.io/crypto-lab-iron-letter/)

<!-- END GENERATED RELATED DEMOS -->

### How the related labs connect to this one

- [crypto-lab-chacha20-stream](https://systemslibrarian.github.io/crypto-lab-chacha20-stream/) — the ChaCha20 stream cipher that underlies this demo's ChaCha20-Poly1305 AEAD.
- [crypto-lab-kdf-arena](https://systemslibrarian.github.io/crypto-lab-kdf-arena/) — Argon2id, scrypt, PBKDF2, and HKDF side by side, the password-hashing family used here for key derivation.
- [crypto-lab-phantom-vault](https://systemslibrarian.github.io/crypto-lab-phantom-vault/) — Argon2id + HMAC-DRBG stateless password generation, a sibling vault demo.
- [crypto-lab-corrupted-oracle](https://systemslibrarian.github.io/crypto-lab-corrupted-oracle/) — ChaCha20-DRBG and the Dual_EC backdoor demonstration.
- [crypto-lab-iron-letter](https://systemslibrarian.github.io/crypto-lab-iron-letter/) — authenticated public-key encryption (ECIES, RSA-OAEP, AES-256-GCM).

## Documentation

| Document | Description |
|----------|-------------|
| [SPEC.md](SPEC.md) | Container format specification — derivation rules, slot layout, collision resolution, pinned test vectors |
| [THREAT_MODEL.md](THREAT_MODEL.md) | Security boundaries, trust model, deniability constraints, honest limitations |
| [SECURITY.md](SECURITY.md) | Security review checklist for auditors — zeroization, format integrity, failure indistinguishability |

---

*Part of the [Crypto Lab](https://crypto-lab.systemslibrarian.dev/) suite.*

*"So whether you eat or drink or whatever you do, do it all for the glory of God." — 1 Corinthians 10:31*
