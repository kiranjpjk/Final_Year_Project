"""
baseline_engine.py
──────────────────
Adaptive Baseline Learning for the ICMP covert-channel detector.

Architecture
────────────
* Welford-style online EMA for mean AND variance (single pass, O(1) memory).
* Drift-protection cap:  prevents a real attack from slowly poisoning the
  baseline while still letting the network evolve legitimately.
* Warm-up guard:  no anomaly scores are returned until MIN_SAMPLES packets
  have been observed (prevents cold-start false alarms).
* JSON persistence:  call save_baseline() periodically; call load_baseline()
  at startup so learning survives a server restart.

Tracked metrics
───────────────
  entropy | ascii_ratio | compression_ratio | packet_rate |
  cv      | periodicity | capacity          | ttl_var
"""

import math
import json
import os
import threading
from collections import defaultdict

# ── Tuning constants ──────────────────────────────────────────────────────────

ALPHA        = 0.05   # EMA learning rate (0 = never forget, 1 = no memory)
MAX_SHIFT    = 0.20   # Maximum single-update mean shift (drift protection)
MIN_SAMPLES  = 10     # Warm-up: suppress anomaly scores below this count
Z_SCALE      = 3.0    # Z-score at which deviation_score → 1.0

SAVE_PATH    = os.path.join(os.path.dirname(__file__), "baseline.json")

# ── Storage ───────────────────────────────────────────────────────────────────

_lock = threading.RLock()

baseline: dict = defaultdict(lambda: {
    "mean":     0.0,
    "variance": 0.0,
    "count":    0
})

# ── Core API ──────────────────────────────────────────────────────────────────

def update_baseline(metric: str, value: float) -> None:
    """
    Incorporate a new observation into the running baseline for `metric`.

    Uses an EMA update with drift-protection capping so that a sustained
    attack cannot slowly shift the baseline to mask itself.
    """
    with _lock:
        b = baseline[metric]

        if b["count"] == 0:
            # Cold start: initialise directly from first observation
            b["mean"]     = value
            b["variance"] = 0.0
        else:
            delta = value - b["mean"]

            # ── Drift protection ────────────────────────────────────────────
            # If the observed shift is unusually large (possible attack), cap
            # the update so the baseline only drifts by at most MAX_SHIFT per
            # packet.  Legitimate slow network changes accumulate fine; a
            # sudden burst of anomalous traffic cannot poison the mean quickly.
            if abs(delta) > MAX_SHIFT:
                delta = math.copysign(MAX_SHIFT, delta)

            # ── EMA mean & variance (Welford-EMA) ───────────────────────────
            b["mean"]     += ALPHA * delta
            b["variance"]  = (1.0 - ALPHA) * b["variance"] + ALPHA * delta * delta

        b["count"] += 1


def deviation_score(metric: str, value: float) -> float:
    """
    Return a [0, 1] anomaly score for `value` relative to the learned baseline.

    Internally computes a Z-score and scales it so that:
        |z| ≤ 1  →  score ≈ 0   (normal)
        |z| ≈ 2  →  score ≈ 0.5 (suspicious)
        |z| ≥ 3  →  score  = 1  (anomaly)

    Returns 0.0 during the warm-up period to suppress cold-start false alarms.
    """
    with _lock:
        b = baseline[metric]

        # Warm-up guard
        if b["count"] < MIN_SAMPLES:
            return 0.0

        std = math.sqrt(max(b["variance"], 0.0))

        if std == 0.0:
            # No variance yet – anything non-zero is trivially anomalous,
            # but we return 0 to avoid false alarms on constant signals.
            return 0.0

        z = abs(value - b["mean"]) / std
        return min(z / Z_SCALE, 1.0)


def get_baseline_snapshot() -> dict:
    """
    Return a copy of the full baseline for dashboard display or persistence.
    Includes std_dev derived from variance for readability.
    """
    with _lock:
        snap = {}
        for metric, b in baseline.items():
            snap[metric] = {
                "mean":    round(b["mean"],     4),
                "std":     round(math.sqrt(max(b["variance"], 0.0)), 4),
                "count":   b["count"],
                "variance": round(b["variance"], 6)
            }
        return snap


# ── Persistence ───────────────────────────────────────────────────────────────

def save_baseline(path: str = SAVE_PATH) -> None:
    """Serialize the current baseline to JSON so it survives restarts."""
    with _lock:
        data = {k: dict(v) for k, v in baseline.items()}
    try:
        with open(path, "w") as f:
            json.dump(data, f, indent=2)
    except OSError as e:
        import logging
        logging.warning(f"[baseline] Could not save baseline: {e}")

def reset_baseline_state() -> None:
    """Reset the baseline back to an empty state."""
    with _lock:
        baseline.clear()
        save_baseline()


def load_baseline(path: str = SAVE_PATH) -> None:
    """Restore a previously saved baseline from JSON (called at startup)."""
    if not os.path.exists(path):
        return
    try:
        with open(path) as f:
            data = json.load(f)
        with _lock:
            for metric, values in data.items():
                baseline[metric].update(values)
        import logging
        logging.info(f"[baseline] Loaded {len(data)} metrics from {path}")
    except (OSError, json.JSONDecodeError) as e:
        import logging
        logging.warning(f"[baseline] Could not load baseline: {e}")


# ── Background persistence thread ─────────────────────────────────────────────

def _autosave_loop(interval_seconds: int = 30) -> None:
    import time
    while True:
        time.sleep(interval_seconds)
        save_baseline()


def start_autosave(interval_seconds: int = 30) -> None:
    """Spawn a daemon thread that persists the baseline every `interval_seconds`."""
    t = threading.Thread(
        target=_autosave_loop,
        args=(interval_seconds,),
        daemon=True,
        name="baseline-autosave"
    )
    t.start()
