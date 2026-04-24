from analysis.payload_analysis import ascii_anomaly_score, compression_anomaly_score
from analysis.timing_analysis import periodicity_score
from analysis.capacity_estimation import capacity_score
from baseline_engine import deviation_score

# ──────────────────────────────────────────────
# Thresholds kept for the decision stage in
# server.py.  The engine itself uses adaptive
# deviation scores + normalised static scores.
# ──────────────────────────────────────────────
config = {
    "entropy_threshold": 7.8,
    "cv_threshold": 0.6,
    "burst_threshold": 15,
    "flow_duration_threshold": 30,
    "risk_threshold": 0.7
}


# ──────────────────────────────────────────────
# Helpers
# ──────────────────────────────────────────────

def normalize(value: float, low: float, high: float) -> float:
    """
    Maps value ∈ [low, high] → [0, 1] linearly.
    Eliminates hard threshold jumps (no cliff-edge false spikes).
    """
    if high <= low:
        return 0.0
    if value <= low:
        return 0.0
    if value >= high:
        return 1.0
    return (value - low) / (high - low)


def _blend(static: float, adaptive: float, warmup_ready: bool) -> float:
    """
    Combine a static normalised score with a learned deviation score.

    During warm-up (< MIN_SAMPLES packets) the adaptive score is 0, so we
    rely purely on the static range.  Once the baseline is trained we
    up-weight the adaptive signal which is network-specific and has lower FP.

        warmup_ready=False  →  100 % static  (cold start safety)
        warmup_ready=True   →   40 % static, 60 % adaptive
    """
    if not warmup_ready or adaptive == 0.0:
        return static
    return 0.40 * static + 0.60 * adaptive


# ──────────────────────────────────────────────
# Risk fusion engine
# ──────────────────────────────────────────────

def compute_risk(
    *,
    entropy: float,
    ascii_ratio: float,
    compression_ratio: float,
    cv: float,
    periodicity: float,
    ttl_var: int,
    burst_rate: float,          # true packet rate  (pkts/sec) from caller
    flow_duration: float,
    capacity: float,
    previous_risk: float = 0.0,
    baseline_ready: bool = False   # True once baseline warm-up is complete
) -> float:
    """
    Hybrid static + adaptive weighted fusion model.

    Layers
    ──────
    1. Static normalisation   – known physical ranges, no training needed.
    2. Adaptive deviation      – learned per-network baseline (EMA Z-score).
    3. Blend                   – weighted combination; falls back to static
                                 during warm-up to avoid cold-start FP.
    4. Interaction rules       – corroboration amplifies; contradiction discounts.
    5. Weighted fusion          – weights tuned for ICMP covert-channel research.
    6. Temporal EMA smoothing  – suppresses transient noise spikes.
    """

    # ── 1. Static normalised risk components ──────────────────────────────────

    s_entropy      = normalize(entropy, 6.5, 8.5)
    s_ascii        = normalize(0.4 - ascii_ratio, 0.0, 0.4)
    s_compression  = normalize(compression_ratio, 0.75, 0.95)
    s_cv           = normalize(0.5 - cv, 0.0, 0.5)
    s_periodicity  = normalize(periodicity, 0.3, 0.7)
    s_ttl          = normalize(float(ttl_var), 2.0, 8.0)
    s_burst        = normalize(burst_rate, 5.0, 20.0)
    s_capacity     = normalize(capacity, 150.0, 600.0)

    # ── 2. Adaptive deviation scores (Z-score against learned baseline) ───────

    a_entropy     = deviation_score("entropy",     entropy)
    a_ascii       = deviation_score("ascii_ratio", ascii_ratio)
    a_compression = deviation_score("compression_ratio", compression_ratio)
    a_cv          = deviation_score("cv",          cv)
    a_periodicity = deviation_score("periodicity", periodicity)
    a_ttl         = deviation_score("ttl_var",     float(ttl_var))
    a_burst       = deviation_score("packet_rate", burst_rate)
    a_capacity    = deviation_score("capacity",    capacity)

    # ── 3. Blend static + adaptive ────────────────────────────────────────────

    entropy_risk     = _blend(s_entropy,     a_entropy,     baseline_ready)
    ascii_risk       = _blend(s_ascii,       a_ascii,       baseline_ready)
    compression_risk = _blend(s_compression, a_compression, baseline_ready)
    cv_risk          = _blend(s_cv,          a_cv,          baseline_ready)
    periodicity_risk = _blend(s_periodicity, a_periodicity, baseline_ready)
    ttl_risk         = _blend(s_ttl,         a_ttl,         baseline_ready)
    burst_risk       = _blend(s_burst,       a_burst,       baseline_ready)
    capacity_risk    = _blend(s_capacity,    a_capacity,    baseline_ready)

    # ── 3.5 Check Signal Agreement ────────────────────────────────────────────
    blended_scores = [entropy_risk, ascii_risk, compression_risk, cv_risk, periodicity_risk, ttl_risk, burst_risk, capacity_risk]
    triggered_signals = sum(1 for v in blended_scores if v > 0.5)

    # ── 4. Interaction rules ──────────────────────────────────────────────────

    # Entropy + periodicity together → strong C2 beacon evidence
    if entropy_risk > 0.6 and periodicity_risk > 0.6:
        periodicity_risk = min(periodicity_risk + 0.15, 1.0)

    # High timing variance contradicts covert-channel when entropy is low
    if cv_risk > 0.6 and entropy_risk < 0.3:
        cv_risk *= 0.5

    # TTL spoofing + high capacity → exfiltration cue
    if ttl_risk > 0.7 and capacity_risk > 0.6:
        capacity_risk = min(capacity_risk + 0.10, 1.0)

    # ── 5. Weighted fusion ────────────────────────────────────────────────────
    # Weights sum to 1.0.  Entropy and CV are primary indicators;
    # burst/TTL are corroborating signals.

    raw_risk = (
        0.15 * entropy_risk      +
        0.10 * ascii_risk        +
        0.10 * compression_risk  +
        0.20 * cv_risk           +
        0.20 * periodicity_risk  +
        0.15 * capacity_risk     +
        0.05 * ttl_risk          +
        0.05 * burst_risk
    )

    # ── 6. Temporal EMA smoothing (Gradual Risk Decay) ────────────────────────
    # α = 0.4 → current packet = 40 %, history = 60 %. (More responsive)
    alpha = 0.4
    
    # Cap single spike raw_risk if agreement is weak
    if triggered_signals < 2 and raw_risk > 0.4:
        raw_risk = 0.4
        
    decay_factor = 0.7 # Faster decay for old risk
    smoothed_risk = (previous_risk * decay_factor) + (alpha * raw_risk)

    return min(smoothed_risk, 1.0), triggered_signals

# ──────────────────────────────────────────────
# Alert Decision Function (Deterministic & Adaptive)
# ──────────────────────────────────────────────
import math
from baseline_engine import baseline

ALERT_THRESHOLD = 0.7
MULTI_TECHNIQUE_THRESHOLD = 3
K_FACTOR = 3.0
MIN_BASELINE_SAMPLES = 30
MAX_THRESHOLD_MULTIPLIER = 4.0

def baseline_ready(metric_stats):
    return metric_stats.get("count", 0) >= MIN_BASELINE_SAMPLES

def dynamic_threshold(metric_stats, k=K_FACTOR, max_cap=None, min_cap=None, inverse=False):
    mean = metric_stats.get("mean", 0.0)
    variance = metric_stats.get("variance", 0.0)
    std_dev = math.sqrt(max(variance, 0.0))
    
    if inverse:
        # e.g., ASCII ratio drops below mean - 3*std
        threshold = mean - k * std_dev
        if min_cap is not None:
            threshold = max(threshold, min_cap)
        if max_cap is not None:
            threshold = min(threshold, max_cap)
    else:
        threshold = mean + k * std_dev
        if mean > 0:
            threshold = min(threshold, mean * MAX_THRESHOLD_MULTIPLIER)
        if max_cap is not None:
            threshold = min(threshold, max_cap)
        if min_cap is not None:
            threshold = max(threshold, min_cap)
            
    return threshold
# Alert Decision Function (Deterministic)
# ──────────────────────────────────────────────

def compute_risk_score(metrics):
    is_ready = baseline_ready(baseline["entropy"])
    weight = 0.7 if is_ready else 0.3
    
    static_score = 0
    adaptive_score = 0
    
    # Static calculations (warmup)
    if metrics.get("capacity_bps", 0) > 600: static_score += 0.2
    if metrics.get("ascii_ratio", 1) < 0.3: static_score += 0.2
    if metrics.get("entropy", 0) > 7.0: static_score += 0.2
    if metrics.get("burst_rate", 0) > 10: static_score += 0.15
    if metrics.get("periodicity_score", 0) > 0.7: static_score += 0.15
    if metrics.get("ttl_variance", 0) > 5: static_score += 0.1
    
    # Adaptive calculations (learned)
    if is_ready:
        if metrics.get("capacity_bps", 0) > dynamic_threshold(baseline.get("capacity", {}), min_cap=150, max_cap=1000): adaptive_score += 0.2
        if metrics.get("ascii_ratio", 1) < dynamic_threshold(baseline.get("ascii_ratio", {}), inverse=True, min_cap=0.1, max_cap=0.4): adaptive_score += 0.2
        if metrics.get("entropy", 0) > dynamic_threshold(baseline.get("entropy", {}), min_cap=6.0, max_cap=8.0): adaptive_score += 0.2
        if metrics.get("burst_rate", 0) > dynamic_threshold(baseline.get("packet_rate", {}), min_cap=5.0, max_cap=25.0): adaptive_score += 0.15
        if metrics.get("periodicity_score", 0) > dynamic_threshold(baseline.get("periodicity", {}), min_cap=0.3, max_cap=0.8): adaptive_score += 0.15
        if metrics.get("ttl_variance", 0) > dynamic_threshold(baseline.get("ttl_var", {}), min_cap=2.0, max_cap=10.0): adaptive_score += 0.1
    
    final_score = (weight * adaptive_score) + ((1.0 - weight) * static_score)
    return round(final_score, 2)

def evaluate_alert_conditions(metrics):
    anomalies = []
    
    # Save the computed dynamic thresholds into metrics so the UI dashboard can display them
    metrics["thresholds"] = {
        "capacity": round(dynamic_threshold(baseline.get("capacity", {}), min_cap=150, max_cap=1000), 2) if baseline_ready(baseline.get("capacity", {})) else 600,
        "ascii_ratio": round(dynamic_threshold(baseline.get("ascii_ratio", {}), inverse=True, min_cap=0.1, max_cap=0.4), 2) if baseline_ready(baseline.get("ascii_ratio", {})) else 0.3,
        "entropy": round(dynamic_threshold(baseline.get("entropy", {}), min_cap=6.0, max_cap=8.0), 2) if baseline_ready(baseline.get("entropy", {})) else 7.0,
        "burst_rate": round(dynamic_threshold(baseline.get("packet_rate", {}), min_cap=5.0, max_cap=25.0), 2) if baseline_ready(baseline.get("packet_rate", {})) else 10.0,
        "periodicity": round(dynamic_threshold(baseline.get("periodicity", {}), min_cap=0.3, max_cap=0.8), 2) if baseline_ready(baseline.get("periodicity", {})) else 0.7,
        "ttl_variance": round(dynamic_threshold(baseline.get("ttl_var", {}), min_cap=2.0, max_cap=10.0), 2) if baseline_ready(baseline.get("ttl_var", {})) else 5.0
    }

    # ---- Capacity ----
    if metrics.get("capacity_bps", 0) > metrics["thresholds"]["capacity"]:
        anomalies.append("HIGH_COVERT_CAPACITY")
    # ---- ASCII Ratio ----
    if metrics.get("ascii_ratio", 1) < metrics["thresholds"]["ascii_ratio"]:
        anomalies.append("LOW_ASCII_RATIO")
    # ---- Entropy ----
    if metrics.get("entropy", 0) > metrics["thresholds"]["entropy"]:
        anomalies.append("HIGH_ENTROPY")
    # ---- Burst ----
    if metrics.get("burst_rate", 0) > metrics["thresholds"]["burst_rate"]:
        anomalies.append("BURST_ACTIVITY")
    # ---- Timing ----
    if metrics.get("periodicity_score", 0) > metrics["thresholds"]["periodicity"]:
        anomalies.append("PERIODIC_BEACON")
    # ---- TTL ----
    if metrics.get("ttl_variance", 0) > metrics["thresholds"]["ttl_variance"]:
        anomalies.append("TTL_VARIANCE")

    # ---- Risk Score ----
    risk_score = compute_risk_score(metrics)
    alert_required = False

    if risk_score >= ALERT_THRESHOLD:
        alert_required = True
    if len(anomalies) >= MULTI_TECHNIQUE_THRESHOLD:
        alert_required = True

    return alert_required, anomalies, risk_score
