import numpy as np

def detect_periodicity(intervals: list) -> int:
    """
    Uses Fast Fourier Transform to find dominant periodic frequencies
    in inter-arrival times, overcoming simple jitter.
    """
    if len(intervals) < 6:
        return 0

    intervals = np.array(intervals)

    spectrum = np.fft.fft(intervals)
    power = np.abs(spectrum)

    # Ignore index 0 (DC component)
    dominant_freq_index = np.argmax(power[1:]) + 1

    return int(dominant_freq_index)

import math

def periodicity_score(intervals: list) -> float:
    """
    Robust periodicity detection with safety guards.
    Prevents NaN propagation and FFT instability.
    """

    if not intervals:
        return 0.0

    if len(intervals) < 6:
        return 0.0

    if any(math.isnan(x) for x in intervals):
        return 0.0

    if len(set(intervals)) == 1:
        return 0.0

    try:
        intervals = np.array(intervals, dtype=float)

        spectrum = np.fft.fft(intervals)
        power = np.abs(spectrum)

        if len(power) <= 1:
            return 0.0

        dominant = float(np.max(power[1:]))
        baseline = float(np.mean(power))

        if baseline <= 0:
            return 0.0

        strength = dominant / baseline

        if strength > 5:
            return 1.0

        if strength > 3:
            return 0.6

        return 0.0

    except Exception:
        return 0.0
