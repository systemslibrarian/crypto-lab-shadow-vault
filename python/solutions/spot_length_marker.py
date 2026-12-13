def adversary(oracle) -> int:
    sample = oracle.container()
    return 1 if len(sample["data"]) > sample["fixed_size"] else 0
