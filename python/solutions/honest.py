def adversary(oracle) -> int:
    oracle.container()
    # Both worlds give 4096 bytes that look random. Without a passphrase
    # nothing in the bytes points to one world, so every rule is a coin flip.
    return 0
