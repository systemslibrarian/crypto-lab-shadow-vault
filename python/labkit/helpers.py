"""Byte helpers shared with the in-browser Challenge."""

from functools import reduce
from operator import xor as xor_int


def hex(text):
    return bytes.fromhex(text)


def xor(*parts):
    if len(parts) < 2 or len({len(part) for part in parts}) != 1:
        raise ValueError("xor expects at least two equal-length byte strings")
    return bytes(reduce(xor_int, (part[index] for part in parts)) for index in range(len(parts[0])))


def blocks(data, size=16):
    if size < 1 or len(data) % size:
        raise ValueError("blocks expects a positive exact divisor")
    return [bytes(data[index:index + size]) for index in range(0, len(data), size)]


def concat(*parts):
    return b"".join(bytes(part) for part in parts)


def equal(left, right):
    return bytes(left) == bytes(right)


def complement(data):
    return bytes(byte ^ 0xFF for byte in data)


def fill(length, value=0):
    return bytes([value]) * length
