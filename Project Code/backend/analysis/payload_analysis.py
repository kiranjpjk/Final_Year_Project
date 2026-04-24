import zlib

def ascii_ratio(data: bytes) -> float:
    """
    Computes the ratio of printable ASCII characters in a payload.
    Used to detect encoded/encrypted covert channels.
    """
    if not data:
        return 0.0

    printable = sum(32 <= b <= 126 for b in data)
    return printable / len(data)

def ascii_anomaly_score(ratio: float) -> float:
    """
    Converts ASCII ratio to an anomaly score (0.0 to 1.0).
    Low ASCII ratio -> suspicious encoded payload.
    """
    if ratio < 0.2:
        return 1.0
    elif ratio < 0.4:
        return 0.6
    else:
        return 0.0

def compression_ratio(data: bytes) -> float:
    """
    Computes the compression ratio of a payload.
    Encrypted/Random data compresses poorly (ratio near 1.0).
    Normal data compresses well (ratio ~ 0.3 - 0.7).
    """
    if not data:
        return 0.0

    compressed = zlib.compress(data)
    return len(compressed) / len(data)

def compression_anomaly_score(ratio: float) -> float:
    """
    Converts compression ratio to an anomaly score (0.0 to 1.0).
    High compression ratio -> Encrypted or random payload.
    """
    if ratio > 0.95:
        return 1.0
    elif ratio > 0.85:
        return 0.5
    else:
        return 0.0
