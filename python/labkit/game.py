"""The Shadow Vault byte game of this kit, for this classroom game only.

The page builds the hidden container with this lab's Rust/WASM code (Argon2id and
ChaCha20-Poly1305). This kit uses only the Python standard library, so it builds
a stand-in with the same layout:

* 4,096 random bytes of filler;
* two slots (a real one and a decoy) at random positions that do not overlap;
* each slot holds a 4-byte message length, the message and random padding
  (1,365 bytes), encrypted with a SHAKE-256 keystream under a fresh random key,
  followed by a 16-byte HMAC-SHA256 tag (1,381 bytes in all).

The stand-in is not Shadow Vault's cryptography. Like the real container, it
looks like random bytes to anyone without a key, which is what the honest game
is about.

Your program never gets this object: run_game.py keeps it in its own process
and gives your program an oracle with one method, container.
"""

import hashlib
import hmac
import secrets

EXERCISES = ("honest", "leaky-length")

FIXED_SIZE = 4096                        # the page's container size
SLOT_SIZE = FIXED_SIZE // 3              # 1365 bytes: length, message, padding
TAG_SIZE = 16
SEALED_SIZE = SLOT_SIZE + TAG_SIZE       # 1381 bytes written into the container
OFFSET_RANGE = FIXED_SIZE - SEALED_SIZE  # 2715 possible start positions
MAX_FIXED_SIZE = 16_384                  # the page's limit for one bytes value

# The same words as the page (src/shadow-challenge.ts).
NO_ARGUMENT = "container takes no argument."
ONCE = "container may be called once."
CLOSED = "This game is already closed."
ANSWER = "Return exactly integer 0 or 1."
MARKER = "The leaky teaching marker must fit in one byte."
SIZE = "Challenge construction did not return its declared fixed size."


class GameError(Exception):
    """The program broke a rule of the game. The game ends as an error, never as a win or a loss."""


class Outcome:
    """The result of one finished game, as the page shows it."""

    def __init__(self, bit, guess):
        self.bit = bit
        self.guess = guess
        self.won = guess == bit
        self.title = "Correct class" if self.won else "Incorrect class"
        self.detail = f"Your guess was {guess}; the hidden class was {bit}."


def _draw(random_bytes, size):
    value = random_bytes(size)
    if not isinstance(value, bytes) or len(value) != size:
        raise GameError("The random source returned the wrong number of bytes.")
    return value


def _below(limit, random_bytes):
    """A uniform number from 0 to limit - 1 (rejection sampling on 32-bit draws)."""
    accept = 2**32 - (2**32 % limit)
    while True:
        value = int.from_bytes(_draw(random_bytes, 4), "little")
        if value < accept:
            return value % limit


def random_label(label, random_bytes=secrets.token_bytes):
    """A message or passphrase as the page makes it: the label, a dash and 36 hex digits."""
    return f"{label}-{_draw(random_bytes, 18).hex()}"


def encode_slot(message, random_bytes=secrets.token_bytes):
    """4-byte little-endian length, the UTF-8 message, then random padding up to SLOT_SIZE."""
    raw = message.encode("utf-8")
    if len(raw) > SLOT_SIZE - 4:
        raise GameError("The message does not fit in one slot.")
    return len(raw).to_bytes(4, "little") + raw + _draw(random_bytes, SLOT_SIZE - 4 - len(raw))


def _keystream(key, length):
    return hashlib.shake_256(b"shadow-vault kit stand-in " + key).digest(length)


def seal(key, slot):
    """Encrypt one slot with the stand-in cipher and append its 16-byte tag."""
    body = bytes(a ^ b for a, b in zip(slot, _keystream(key, len(slot))))
    return body + hmac.new(key, body, hashlib.sha256).digest()[:TAG_SIZE]


def unseal(key, sealed):
    """Check the tag and decrypt one sealed slot (used by the tests)."""
    body, tag = sealed[:-TAG_SIZE], sealed[-TAG_SIZE:]
    if not hmac.compare_digest(tag, hmac.new(key, body, hashlib.sha256).digest()[:TAG_SIZE]):
        raise GameError("The slot tag does not match.")
    return bytes(a ^ b for a, b in zip(body, _keystream(key, len(body))))


def build_container(real_message, decoy_message, random_bytes=secrets.token_bytes):
    """Return the stand-in container and its layout [(offset, key), ...] (the layout is for the tests)."""
    container = bytearray(_draw(random_bytes, FIXED_SIZE))
    while True:
        offsets = (_below(OFFSET_RANGE, random_bytes), _below(OFFSET_RANGE, random_bytes))
        if abs(offsets[0] - offsets[1]) >= SEALED_SIZE:
            break
    layout = []
    for offset, message in zip(offsets, (real_message, decoy_message)):
        key = _draw(random_bytes, 32)
        container[offset:offset + SEALED_SIZE] = seal(key, encode_slot(message, random_bytes))
        layout.append((offset, key))
    return bytes(container), layout


def expose(exercise, bit, base, fixed_size, message_length):
    """What the program receives, with the page's checks: exposeChallengeBytes in src/shadow-challenge.ts."""
    if not isinstance(base, bytes):
        raise GameError("Challenge construction returned an invalid byte string.")
    if type(fixed_size) is not int or not 1 <= fixed_size <= MAX_FIXED_SIZE or len(base) != fixed_size:
        raise GameError(SIZE)
    if exercise == "honest" or bit == 0:
        return base
    if type(message_length) is not int or not 1 <= message_length <= 255:
        raise GameError(MARKER)
    return base + bytes([message_length])


class ShadowGame:
    """One game: a fresh fair bit, fresh random filler and a fresh stand-in container.

    Both worlds draw the filler and build the container; the bit only chooses
    which one the program receives. So both worlds take the same work to prepare.
    `fixture` (for the tests) gives bit, base_bytes, fixed_size and message_length.
    """

    def __init__(self, exercise="leaky-length", random_bytes=secrets.token_bytes, fixture=None):
        if exercise not in EXERCISES:
            raise GameError(f"Unknown exercise {exercise!r}. Choose one of: {', '.join(EXERCISES)}.")
        if fixture is not None:
            bit = fixture["bit"]
            base = fixture["base_bytes"]
            fixed_size = fixture["fixed_size"]
            message_length = fixture.get("message_length", 32)
        else:
            bit = _draw(random_bytes, 1)[0] & 1
            real_message = random_label("hidden", random_bytes)
            decoy_message = random_label("cover", random_bytes)
            message_length = len(real_message.encode("utf-8"))
            filler = _draw(random_bytes, FIXED_SIZE)
            container, _layout = build_container(real_message, decoy_message, random_bytes)
            base = filler if bit == 0 else container
            fixed_size = FIXED_SIZE
        self._exercise = exercise
        self._bit = bit
        self._data = expose(exercise, bit, base, fixed_size, message_length)
        self._fixed_size = fixed_size
        self._calls = 0
        self._closed = False
        self._failure = None

    def _check_open(self):
        if self._failure is not None:
            raise self._failure
        if self._closed:
            raise GameError(CLOSED)

    def _fail(self, message):
        self._failure = GameError(message)
        raise self._failure

    def container(self, argument=None):
        """Return {"data": bytes, "fixed_size": int}. You may call it once, with no argument."""
        self._check_open()
        # As on the page: no argument arrives as [] (or None); anything else is refused.
        if not (argument is None or (isinstance(argument, list) and not argument)):
            self._fail(NO_ARGUMENT)
        if self._calls >= 1:
            self._fail(ONCE)
        self._calls += 1
        return {"data": self._data, "fixed_size": self._fixed_size}

    def finish(self, answer):
        """Score the committed answer: exactly the integer 0 or 1."""
        self._check_open()
        if type(answer) is not int or answer not in (0, 1):
            self._fail(ANSWER)
        self._closed = True
        return Outcome(self._bit, answer)
