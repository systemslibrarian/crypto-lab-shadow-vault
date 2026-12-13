def adversary(oracle) -> int:
    sample = oracle.container()
    data = sample["data"]
    fixed_size = sample["fixed_size"]
    # TODO: guess 0 for random filler or 1 for a hidden container.
    _ = (data, fixed_size)
    return 0
