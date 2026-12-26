"""Decode an election result for the handoff driver."""


def words(raw):
    return [int(raw[2 + 64 * i:2 + 64 * (i + 1)], 16) for i in range((len(raw) - 2) // 64)]
