def adversary(oracle) -> int:
    sample = oracle.container()        # you may call this once
    data = sample["data"]              # bytes
    fixed_size = sample["fixed_size"]  # int: the public size, 4096
    print(fixed_size, data[:16].hex())
    # TODO: look at what you received and decide.
    # Return 0 for random filler or 1 for a hidden Shadow Vault container.
    return 0
