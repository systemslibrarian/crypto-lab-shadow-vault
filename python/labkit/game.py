import json
import secrets
from pathlib import Path


_VECTORS = json.loads((Path(__file__).parent.parent / "fixtures" / "vectors.json").read_text())


class ShadowGame:
    def __init__(self, exercise="leaky-length", bit=None):
        if exercise not in ("honest", "leaky-length"):
            raise ValueError("exercise must be honest or leaky-length")
        if bit is None:
            bit = secrets.randbelow(2)
        if type(bit) is not int or bit not in (0, 1):
            raise TypeError("bit must be exact integer 0 or 1")
        self.exercise = exercise
        self.bit = bit
        self.calls = 0
        self.closed = False
        self.failure = None

    def _check(self):
        if self.failure is not None:
            raise self.failure
        if self.closed:
            raise RuntimeError("This game is already closed.")

    def container(self):
        self._check()
        if self.calls >= 1:
            self.failure = RuntimeError("container may be called once.")
            raise self.failure
        self.calls += 1
        source = _VECTORS["random_hex" if self.bit == 0 else "hidden_hex"]
        data = bytes.fromhex(source)
        if self.exercise == "leaky-length" and self.bit == 1:
            data += bytes([_VECTORS["message_length"]])
        return {"data": data, "fixed_size": _VECTORS["fixed_size"]}

    def finish(self, answer):
        self._check()
        if type(answer) is not int or answer not in (0, 1):
            self.failure = TypeError("Return exactly integer 0 or 1.")
            raise self.failure
        self.closed = True
        return answer == self.bit
