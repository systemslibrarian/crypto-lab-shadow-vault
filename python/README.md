# Shadow Vault Python kit

The same Challenge as on the page, on your own computer. You need Python 3.10 or newer and nothing else.

## Start here

```sh
python3 run_game.py starters/honest.py
python3 run_game.py solutions/leaky_length.py --trials 20
python3 run_game.py my_program.py --exercise honest --trials 200
```

`run_game.py` reads the exercise from the file name (`honest.py` or `leaky_length.py`). For any other file name, add `--exercise honest` or `--exercise leaky-length`. It plays fresh games (100 by default), prints every game when there are 20 or fewer, and then prints the success rate, the signed advantage `2 x success - 1` with its Wilson 95% interval, and your guesses in each world.

## The game

Write `def adversary(oracle) -> int:`. In every game a fair coin picks a hidden bit:

- **0, random filler:** 4,096 fresh random bytes.
- **1, hidden container:** a fresh 4,096-byte container with a real and a decoy message.

`oracle.container()` returns `{"data": bytes, "fixed_size": 4096}`. You may call it once, with no argument. Return `0` for random filler or `1` for a hidden container (`True` and `False` count as `1` and `0`, as on the page).

- **honest:** both worlds give exactly 4,096 bytes that look random.
- **leaky-length:** the hidden container also writes its message length into one extra byte after the 4,096 bytes. Random filler gets no extra byte.

A game ends as an error, and the whole batch stops, when your program calls `container()` a second time, calls it with an argument, returns anything other than 0 or 1, raises an error, or takes longer than 4 seconds. This happens even when your program catches the error. An error is never counted as a loss.

Both worlds take the same work to prepare, so the time between two games tells your program nothing. As on the page, the helpers `hex`, `xor`, `blocks`, `concat`, `equal`, `complement` and `fill` are already in scope.

## How the kit differs from the page

The page builds the hidden container with this lab's Rust/WASM code (Argon2id and ChaCha20-Poly1305). This kit uses only the Python standard library, so `labkit/game.py` builds a stand-in with the same layout: random filler, and two slots at random positions that do not overlap. Each slot holds a 4-byte length, the message and random padding (1,365 bytes), encrypted with a SHAKE-256 keystream under a fresh random key, and a 16-byte HMAC-SHA256 tag. The stand-in is for this classroom game only; it is not Shadow Vault's cryptography. Like the real container, it looks like random bytes to anyone without a key. The extra length byte of the leaky game is 43, the length of the real message, as on the page.

## What is in the kit

- `run_game.py`: plays the games. Your program runs in a separate Python process and gets an oracle with one method, `container`; the hidden bit stays in the other process.
- `oracle.py` and `labkit/game.py`: the game, its rules and its error messages, the same as on the page.
- `starters/`: the page's starter for each exercise. It runs and returns 0.
- `solutions/`: the worked programs. `leaky_length.py` wins every game. `honest.py` shows that guessing is the best you can do there.
- `fixtures/vectors.json`: small fixed inputs that the page's tests and the kit's tests both check.
- `tests/test_kit.py`: run `python3 -m unittest discover -s tests` in this folder.
