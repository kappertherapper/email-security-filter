def decide(scores: list[int]) -> str:
    highest = max(scores)
    if highest >= 7:
        return "quarantine"
    if highest >= 4:
        return "flag"
    return "deliver"
