# Shadow Vault Python kit

Write `def adversary(oracle) -> int:` and run it with:

```sh
python3 run_game.py solutions/spot_length_marker.py --exercise leaky-length --trials 20
python3 run_game.py starters/honest.py --exercise honest --trials 100
```

Both exercises offer `oracle.container()` once. It returns `data` as bytes and `fixed_size` as an integer. Return `0` for random filler or `1` for the hidden-container class. Calls after failure or completion are refused. The browser and kit also keep the shared `hex`, `bytes`, `xor`, `blocks`, `concat`, `equal`, `complement`, and `fill` byte helpers in scope.

The browser is the authoritative live construction: hidden-world trials invoke the existing Rust/WASM Argon2id and ChaCha20-Poly1305 container constructor with fresh messages and passphrases. This dependency-free kit uses the frozen adapter cases in `fixtures/vectors.json` so the public schema, length-marker variant, query budget and scoring remain reproducible without claiming to reimplement Shadow Vault cryptography. No production passphrase, key, nonce, message, offset or result is stored in the kit or in a shared URL.
