def estimate_covert_capacity(packet_rate: float, payload_size: int, efficiency: float = 0.5) -> float:
    """
    Estimates the potential capacity of a covert channel in bits per second.
    capacity = packet_rate * payload_size_in_bits * usability_efficiency
    """
    bits = payload_size * 8
    return packet_rate * bits * efficiency

def capacity_score(capacity: float) -> float:
    """
    Converts covert channel capacity to a suspicion score (0.0 to 1.0).
    High sustained capacity -> High probability of a covert channel.
    """
    if capacity > 1000:
        return 1.0
    elif capacity > 300:
        return 0.6
    else:
        return 0.0
