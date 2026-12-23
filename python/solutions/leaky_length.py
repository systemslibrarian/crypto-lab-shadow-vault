def adversary(oracle) -> int:
    sample = oracle.container()
    # Random filler has exactly fixed_size bytes. The leaky container adds
    # one more byte (its message length) after them.
    if len(sample["data"]) > sample["fixed_size"]:
        return 1  # the extra byte is there: hidden container
    return 0      # exactly fixed_size bytes: random filler
