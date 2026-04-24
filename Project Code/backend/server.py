import math
import time
import os
import json
import logging
import psutil
import socket
import threading
from collections import defaultdict, deque
import statistics

# ...existing code...

# ... (imports moved to top)
state_lock = threading.RLock()
conversation_lock = threading.RLock()
# Global packet counter
frame_number = 0

# Flow Tracking (Control-Plane Indicator State)
sniffer_thread = None
sniffing = False # Consolidated Flag
stop_event = threading.Event()

# Store outstanding requests
pending_requests = {}

stats = {
    "sent": 0,
    "received": 0,
    "lost": 0,
    "rtt_total": 0.0,
    "rtt_count": 0,
    "true_positives": 0,
    "false_positives": 0,
    "total_alerts": 0
}

# Window for sliding-scale accuracy (last 100 alerts)
score_window = deque(maxlen=100)

# Window for processing latencies (last 100 packets)
processing_latencies = deque(maxlen=100)

LOSS_TIMEOUT = 2.0
UNMATCHED_TIMEOUT = 3 # seconds
MAX_CONVERSATIONS = 5000

def build_conversation_key(src, dst, icmp_id, seq):
    """Generates a direction-independent key for request/reply matching."""
    return (
        min(src, dst),
        max(src, dst),
        icmp_id,
        seq
    )

from flask import Flask, send_from_directory
from semantic_validation import record_packet, validate_icmp_semantics
from flask_socketio import SocketIO
from alert_manager import create_alert
from scapy.all import sniff, IP, ICMP, Raw, AsyncSniffer, get_if_list, get_if_addr, conf

from analysis.payload_analysis import ascii_ratio, compression_ratio
from analysis.timing_analysis import detect_periodicity, periodicity_score
from analysis.capacity_estimation import estimate_covert_capacity
from risk_engine import compute_risk, _blend, normalize, MULTI_TECHNIQUE_THRESHOLD, ALERT_THRESHOLD, evaluate_alert_conditions
from baseline_engine import (
    update_baseline,
    deviation_score,
    get_baseline_snapshot,
    load_baseline,
    save_baseline,
    start_autosave,
    reset_baseline_state,
    MIN_SAMPLES,
    baseline
)

ICMP_TYPE_MAP = {
    0: "Echo Reply",
    3: "Destination Unreachable",
    5: "Redirect",
    8: "Echo Request",
    11: "Time Exceeded",
    12: "Parameter Problem",
    13: "Timestamp Request",
    14: "Timestamp Reply",
    17: "Address Mask Request",
    18: "Address Mask Reply"
}

# ============================
# Flask + Socket.IO Setup
# ============================
app = Flask(__name__, static_folder="../frontend")
socketio = SocketIO(app, cors_allowed_origins="*", async_mode='threading')

# ... (sniffing flag consolidated at top)
local_ip = None
sniffer = None

# ============================
# Flow Tracking (Control-Plane Indicator State)
# ============================
flow_stats = defaultdict(lambda: {
    "timestamps": deque(maxlen=100),
    "sizes": deque(maxlen=100),
    "ttls": deque(maxlen=100),
    "entropy": deque(maxlen=100),
    "ascii_ratio": deque(maxlen=100),
    "compression_ratio": deque(maxlen=100),
    "periodicity": deque(maxlen=100),
    "risk_history": deque(maxlen=100),
    "start_time": None,
    "last_type": 0,
    "capacity": 0.0,
    "packets": 0,
    "risk": 0.0,
    "pattern": "NORMAL",
    "label": "Benign",
    "lifecycle_stage": 1, 
    "lifecycle_label": "CAPTURE",
    "previous_payload": b"",
    "repetition_count": 0,
    "entropy_history_raw": deque(maxlen=100),
    "consecutive_periodic": 0,
    "burst_duration": 0,
    "valid_intervals": deque(maxlen=100),
    "burst_start_time": None,
    "total_data": 0,
    "capacity_history": deque(maxlen=5),
    "consecutive_high_capacity": 0,
    "semantic_violation_count": 0,
    "semantic_status": "VALID",
    "semantic_violations": [],
    "cumulative_risk": 0.0,
    "consecutive_high_risk": 0,
    "alert_state": False,
    "risk_trend": "Stable",
    "confidence_history": deque(maxlen=100),
    "ttl_values": deque(maxlen=100),
    "byte_count": 0
})

# --- HARDENING CONSTANTS ---
MIN_BASELINE_SAMPLES = 5
MIN_PACKETS_PER_FLOW = 5
UNMATCHED_TIMEOUT = 3

# frame_number = 0 is now at the top of the file
type3_count = 0
active_flows: dict[str, dict] = {}
FLOW_TIMEOUT = 120

last_emit_times = {
    "metrics_update": 0.0,
    "flow_update": 0.0,
    "new_packet": 0.0,
    "pipeline_status": 0.0,
    "stats_update": 0.0
}
pipeline_emit_times = defaultdict(float)
EMIT_INTERVAL = 0.2
PIPELINE_INTERVAL = 0.05

def should_emit(event_name, interval=EMIT_INTERVAL):
    """Throttles Socket.IO emissions to prevent UI congestion."""
    global last_emit_times
    now = time.time()
    if now - last_emit_times.get(event_name, 0.0) >= interval:
        last_emit_times[event_name] = now
        return True
    return False

def emit_stage_status(stage, ok, reason="OK"):
    """Standardized telemetry for pipeline stages."""
    if should_emit("pipeline_status", interval=PIPELINE_INTERVAL):
        state = "ok" if ok else "error"
        socketio.emit("pipeline_status", {
            "stage": stage,
            "state": state,
            "reason": reason,
            "timestamp": time.time()
        })

def cleanup_flows():
    while True:
        time.sleep(10)
        now = time.time()

        with state_lock:
            expired_keys = []

            for key in list(flow_stats.keys()):
                last_seen = flow_stats[key].get("last_seen", now)

                if now - last_seen > FLOW_TIMEOUT:
                    expired_keys.append(key)

            for key in expired_keys:
                active_flows.pop(key, None)
                flow_stats.pop(key, None)

threading.Thread(target=cleanup_flows, daemon=True).start()

def detect_packet_loss_loop():
    """Background thread to clean up stale ICMP requests."""
    while True:
        time.sleep(1)
        now = time.time()
        expired = []
        with conversation_lock:
            for key, data in pending_requests.items():
                if now - data["timestamp"] > LOSS_TIMEOUT:
                    expired.append(key)
            for key in expired:
                stats["lost"] += 1
                socketio.emit(
                    "packet_loss",
                    {
                        "sequence": key[3] if len(key) > 3 else "-",
                        "identifier": key[2] if len(key) > 2 else "-"
                    }
                )
                del pending_requests[key]

threading.Thread(target=detect_packet_loss_loop, daemon=True).start()

def emit_stats_loop():
    while True:
        time.sleep(1)
        with conversation_lock:
            sent = stats["sent"]
            received = stats["received"]
            lost = stats["lost"]
            loss_rate = ((lost / sent) * 100 if sent > 0 else 0)
            avg_rtt = (stats["rtt_total"] / stats["rtt_count"] if stats["rtt_count"] > 0 else 0)
        
        if should_emit("stats_update"):
            socketio.emit(
                "stats_update",
                {
                    "sent": sent,
                    "received": received,
                    "lost": lost,
                    "loss_rate": round(loss_rate, 2),
                    "avg_rtt": round(avg_rtt, 2)
                }
            )

threading.Thread(target=emit_stats_loop, daemon=True).start()

# ============================
# System Configuration
# ============================
config: dict[str, float] = {}
def load_config():
    global config
    try:
        config_path = os.path.join(os.path.dirname(__file__), "config.json")
        with open(config_path, "r") as f:
            config = json.load(f)
    except FileNotFoundError:
        config = {
            "entropy_threshold": 7.5,
            "cv_threshold": 0.5,
            "burst_threshold": 10,
            "flow_duration_threshold": 20,
            "risk_threshold": 0.6
        }

load_config()

# ============================
# Baseline Engine Startup
# ============================
load_baseline()          # Restore prior learning if server previously ran
start_autosave(30)       # Persist every 30 s in background

# ============================
# Utility Functions
# ============================

def is_port_available(port):
    """Checks if a local port is free for binding."""
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
        return s.connect_ex(('127.0.0.1', port)) != 0

def enforce_flow_limit():
    """
    Prevent unbounded memory growth from excessive flow creation.
    Removes oldest flows when capacity is exceeded.
    """
    with state_lock:
        while len(active_flows) > MAX_CONVERSATIONS:
            oldest_key = next(iter(active_flows))
            active_flows.pop(oldest_key, None)
            flow_stats.pop(oldest_key, None)

def should_emit(event_name: str, interval: float = EMIT_INTERVAL) -> bool:
    now = time.time()
    if now - last_emit_times[event_name] >= interval:
        last_emit_times[event_name] = now
        return True
    return False

def calculate_entropy(payload_bytes):
    if not payload_bytes:
        return 0.0

    byte_counts = {}
    for b in payload_bytes:
        byte_counts[b] = byte_counts.get(b, 0) + 1

    entropy = 0.0
    length = len(payload_bytes)

    for count in byte_counts.values():
        p = count / length
        entropy -= p * math.log2(p)

    return round(entropy, 2)

def check_payload_repetition(payload_bytes, flow):
    # Rule 3 — Repetition Pattern
    if flow["previous_payload"] == payload_bytes:
        flow["repetition_count"] = flow.get("repetition_count", 0) + 1
    else:
        flow["repetition_count"] = 0
    flow["previous_payload"] = payload_bytes
    return flow["repetition_count"]

def check_entropy_persistence(entropy, flow):
    # Rule 2 — Persistent High Entropy
    flow["entropy_history_raw"].append(entropy)
    if len(flow["entropy_history_raw"]) >= 3:
        last_3 = list(flow["entropy_history_raw"])[-3:]
        if all(e > 7.5 for e in last_3):
             return True
    return False

def refined_entropy_analysis(payload_bytes, flow):
    # Rule 1 & 2
    if payload_bytes is None:
        return None

    payload_length = len(payload_bytes)

    if payload_length < 8:
        return {
            "entropy": 0.0,
            "valid": False,
            "repetition": 0,
            "persistent": False
        }

    entropy = calculate_entropy(payload_bytes)
    
    repetition = check_payload_repetition(payload_bytes, flow)
    persistent = check_entropy_persistence(entropy, flow)

    return {
        "entropy": entropy,
        "valid": True,
        "repetition": repetition,
        "persistent": persistent
    }


def coefficient_of_variation(values):
    if len(values) < 2:
        return 0.0

    mean = sum(values) / len(values)
    variance = sum((x - mean) ** 2 for x in values) / len(values)
    std_dev = math.sqrt(variance)

    if mean == 0:
        return 0.0

    return round(std_dev / mean, 2)

import analysis.timing_analysis as ta

def refined_timing_analysis(flow, current_time):
    # Rule 1 — Insufficient Packets
    if flow["packets"] < 2:
        return {
            "valid": False,
            "mean_interval": 0.0,
            "cv": 0.0,
            "current_interval": 0.0,
            "periodicity": 0.0,
            "pattern": flow.get("pattern", "NORMAL")
        }

    timestamps = list(flow["timestamps"])
    current_interval = timestamps[-1] - timestamps[-2]

    # Calculate current valid mean
    if len(flow["valid_intervals"]) > 0:
        mean_interval = sum(flow["valid_intervals"]) / len(flow["valid_intervals"])
        # Rule 5 — Packet Loss (Ignore single outliers)
        if current_interval <= 2 * mean_interval:
            flow["valid_intervals"].append(current_interval)
    else:
        flow["valid_intervals"].append(current_interval)

    intervals = list(flow["valid_intervals"])
    if len(intervals) < 2:
        return {
            "valid": False,
            "mean_interval": 0.0,
            "cv": 0.0,
            "current_interval": current_interval,
            "periodicity": 0.0,
            "pattern": flow.get("pattern", "NORMAL")
        }

    mean_interval = sum(intervals) / len(intervals)
    cv = coefficient_of_variation(intervals)
    
    periodicity = ta.periodicity_score(intervals)

    pattern = flow.get("pattern", "NORMAL")

    # Rule 2 / Persistence Rule
    if periodicity > 0.6 and cv < 0.2:
        flow["consecutive_periodic"] += 1
    else:
        flow["consecutive_periodic"] = 0

    if flow["consecutive_periodic"] >= 3:
        pattern = "BEACON"

    flow_duration = current_time - flow["start_time"]
    packet_rate = flow["packets"] / flow_duration if flow_duration > 0 else 0

    # Rule 3 — Slow Covert Channel
    if periodicity > 0.6 and packet_rate < 0.1:
        pattern = "SLOW_BEACON"

    # Rule 4 — Burst Traffic
    if packet_rate > 15.0:
        if flow["burst_start_time"] is None:
            flow["burst_start_time"] = current_time
        elif current_time - flow["burst_start_time"] > 3.0:
            pattern = "SUSTAINED_BURST"
    else:
        flow["burst_start_time"] = None

    if flow.get("capacity", 0) > 500.0:
        pattern = "EXFILTRATION"

    return {
        "valid": True,
        "mean_interval": mean_interval,
        "cv": cv,
        "current_interval": current_interval,
        "periodicity": periodicity,
        "pattern": pattern
    }

def refined_capacity_analysis(payload_size, flow, current_time):
    flow["total_data"] += payload_size
    duration = current_time - flow["start_time"] if flow["start_time"] else 0

    # Rule 1 — Very Short Flow
    if flow["packets"] < 3 or duration < 2:
        return {
            "valid": False,
            "rate": 0.0,
            "total_data": flow["total_data"],
            "duration": duration,
            "exfiltration": False,
            "status": "NORMAL"
        }

    # Sliding Window Rate (Edge Case 5)
    timestamps = list(flow["timestamps"])
    inter_arrival = timestamps[-1] - timestamps[-2] if len(timestamps) >= 2 else 0.0
    current_rate = (payload_size * 8) / inter_arrival if inter_arrival > 0 else 0.0
    flow["capacity_history"].append(current_rate)
    
    avg_capacity = sum(flow["capacity_history"]) / len(flow["capacity_history"])
    
    # Rule 7 — Persistence Rule
    if avg_capacity > 500:
        flow["consecutive_high_capacity"] += 1
    else:
        flow["consecutive_high_capacity"] = 0

    exfiltration = False
    if flow["consecutive_high_capacity"] >= 3:
        exfiltration = True
        
    # Edge Case 3 — Slow Exfiltration
    if flow["total_data"] > 5000:
        exfiltration = True

    status = "NORMAL"
    if avg_capacity >= 500:
        status = "HIGH"
    elif avg_capacity >= 150:
        status = "SUSPICIOUS"
    else:
        status = "LOW"

    return {
        "valid": True,
        "rate": avg_capacity,
        "total_data": flow["total_data"],
        "duration": duration,
        "exfiltration": exfiltration,
        "status": status
    }

# ============================
# Pattern Fingerprint Model
# ============================

def classify_pattern(p_score, cv, burst_rate, capacity):
    """
    Deprecated in favor of 'refined_timing_analysis'
    """
    if p_score > 0.6 and cv < 0.2:
        return "BEACON"
    
    if burst_rate > 15.0:
        return "BURST"
        
    if capacity > 500.0:
        return "EXFILTRATION"
        
    return "NORMAL"

# ============================
# Causality Graph Logic
# ============================

def build_causal_chain(flow, triggered_reasons, final_risk):
    """
    Constructs the causal relationship graph for the current detection state.
    """
    nodes = [
        {"id": "packet", "label": "Packet Ingested", "type": "INGEST", "color": "#8b949e"},
        {"id": "features", "label": "Features Isolated", "type": "FEATURE", "color": "#3399ff"}
    ]
    edges = [
        {"from": "packet", "to": "features"}
    ]
    
    # Risk increase central node
    nodes.append({"id": "risk_inc", "label": f"Risk: {final_risk:.2f}", "type": "RISK", "color": "#ff9933"})

    # Add Signal Nodes based on triggers
    for i, reason in enumerate(triggered_reasons):
        node_id = f"signal_{i}"
        nodes.append({"id": node_id, "label": reason, "type": "SIGNAL", "color": "#ffcc00"})
        edges.append({"from": "features", "to": node_id})
        edges.append({"from": node_id, "to": "risk_inc"})

    # Add Pattern Node if not Normal
    pattern = flow.get("pattern", "NORMAL")
    if pattern != "NORMAL":
        nodes.append({"id": "pattern", "label": f"Pattern: {pattern}", "type": "PATTERN", "color": "#00ccff"})
        edges.append({"from": "features", "to": "pattern"})
        edges.append({"from": "pattern", "to": "risk_inc"})

    # Add Alert Node if risk is high
    if final_risk >= 0.6: # config["risk_threshold"]
        nodes.append({"id": "alert", "label": "ALERT EMITTED", "type": "ALERT", "color": "#ff3366"})
        edges.append({"from": "risk_inc", "to": "alert"})
    else:
        nodes.append({"id": "decision", "label": "Verdict: Normal", "type": "DECISION", "color": "#00cc66"})
        edges.append({"from": "risk_inc", "to": "decision"})

    return nodes, edges

# ============================
# Confidence Model
# ============================

def calculate_confidence(flow, triggered_count, risk_score, total_indicators=8):
    """
    Refined Confidence Model (Research-Grade)
    Returns: (confidence_score, factors)
    """
    
    # --- Step 3, Edge Case 1: Minimum Evidence ---
    if flow["packets"] < 5:
        return 0.2, {
            "baseline_readiness": 0.0,
            "consistency": 0.0,
            "agreement": 0.0,
            "data_volume": 0.0,
            "accuracy": 0.0
        }

    # 1. Baseline Readiness (25%)
    from baseline_engine import baseline, MIN_SAMPLES
    baseline_count = baseline["entropy"]["count"]
    baseline_readiness = min(1.0, baseline_count / MIN_SAMPLES)
    
    # 2. Signal Consistency (20%)
    # Inverse variance of recent risk history
    risk_history = list(flow["risk_history"])
    risk_variance = 0.0
    if len(risk_history) >= 3:
        mean_risk = sum(risk_history) / len(risk_history)
        risk_variance = sum((x - mean_risk) ** 2 for x in risk_history) / len(risk_history)
        consistency = max(0.0, 1.0 - (risk_variance * 4.0))
    else:
        consistency = 0.3
        
    # 3. Indicator Agreement (20%)
    agreement = triggered_count / total_indicators if total_indicators > 0 else 0
    
    # 4. Data Volume (15%)
    # Sufficient observation depth (20 packets threshold)
    data_volume = min(1.0, flow["packets"] / 20.0)
    
    # 5. Historical Accuracy (20%)
    if len(score_window) > 0:
        accuracy = sum(score_window) / len(score_window)
    else:
        accuracy = 0.85 
    
    # Base Confidence Calculation
    confidence = (
        0.25 * baseline_readiness +
        0.20 * consistency +
        0.20 * agreement +
        0.15 * data_volume +
        0.20 * accuracy
    )
    
    # --- Step 3 Edge Case 2: Low Agreement Penalty ---
    if agreement < 0.3:
        confidence *= 0.5
        
    # --- Step 3 Edge Case 3: Immature Baseline Penalty ---
    if baseline_count < MIN_SAMPLES:
        confidence *= 0.5
        
    # --- Step 3 Edge Case 4: Signal Instability Penalty ---
    if risk_variance > 0.1: # Threshold for "noisy"
        confidence = max(0.0, confidence - 0.2)
        
    # --- Step 3 Edge Case 5: Historical Accuracy Penalty ---
    if len(score_window) > 0:
        fpr = 1.0 - (sum(score_window) / len(score_window))
        if fpr > 0.3:
            confidence *= 0.6

    # --- Step 5: Confidence Smoothing ---
    previous_confidence = flow["confidence_history"][-1] if flow["confidence_history"] else confidence
    confidence = 0.7 * previous_confidence + 0.3 * confidence
    flow["confidence_history"].append(confidence)

    # --- Step 6: Risk-Confidence Consistency ---
    # Sanity Rule: Confidence should not exceed risk-justified certainty
    confidence = min(confidence, risk_score + 0.2)
    
    # if risk is very low, confidence cannot be very high (hides false negatives)
    if risk_score < 0.3:
        confidence = min(confidence, 0.5)
    
    factors = {
        "baseline_readiness": round(baseline_readiness, 2),
        "consistency": round(consistency, 2),
        "agreement": round(agreement, 2),
        "data_volume": round(data_volume, 2),
        "accuracy": round(accuracy, 2)
    }
    
    return round(max(0.0, min(1.0, confidence)), 2), factors

def update_lifecycle(flow, stage_num, stage_label):
    """Updates flow lifecycle if the new stage is higher than current."""
    if stage_num > flow.get("lifecycle_stage", 0):
        flow["lifecycle_stage"] = stage_num
        flow["lifecycle_label"] = stage_label
        return True
    return False

def calculate_stability():
    """
    Computes the System Stability Index (0-1) based on 5 reliability factors.
    """
    # 1. Detection Accuracy (30%)
    accuracy = 0.85 # Default
    if len(score_window) > 0:
        accuracy = sum(score_window) / len(score_window)
    
    # 2. Signal Noise Level (20%)
    avg_variance = 0.0
    flow_count = 0
    with state_lock:
        for flow in list(flow_stats.values()):
            history = list(flow["risk_history"])
            if len(history) > 3:
                mean = sum(history) / len(history)
                var = sum((x - mean)**2 for x in history) / len(history)
                avg_variance += var
                flow_count += 1
    
    noise_factor = 1.0
    if flow_count > 0:
        noise_factor = max(0.0, 1.0 - (avg_variance / flow_count) * 4)
    
    # 3. System Responsiveness (20%)
    resp_factor = 1.0
    if len(processing_latencies) > 0:
        avg_lat = sum(processing_latencies) / len(processing_latencies)
        resp_factor = max(0.0, 1.0 - (avg_lat / 1.0)) 
    
    # 4. Baseline Stability (15%)
    baseline_maturity = 0.0
    from baseline_engine import baseline, MIN_SAMPLES
    if baseline:
        counts = [b["count"] for b in baseline.values()]
        if counts:
            avg_count = sum(counts) / len(counts)
            baseline_maturity = min(1.0, avg_count / (MIN_SAMPLES * 2))
    
    # 5. Resource Health (15%)
    cpu_usage = psutil.cpu_percent() / 100.0
    resource_health = max(0.0, 1.0 - cpu_usage)
    
    # Final Formula
    stability = (
        0.30 * accuracy +
        0.20 * noise_factor +
        0.20 * resp_factor +
        0.15 * baseline_maturity +
        0.15 * resource_health
    )
    
    factors = {
        "accuracy": round(accuracy, 2),
        "noise": round(noise_factor, 2),
        "responsiveness": round(resp_factor, 2),
        "baseline": round(baseline_maturity, 2),
        "resources": round(resource_health, 2)
    }
    
    return round(max(0.0, min(1.0, stability)), 2), factors

# ============================
# Response Recommendation Engine
# ============================

RESPONSE_PLANS = {
    "MONITOR": [
        "Initializing Baseline Observation",
        "Logging Behavioral Metadata",
        "Updating Dashboard Telemetry",
        "Continuous Monitoring Active"
    ],
    "INVESTIGATE": [
        "Collecting Extended Payload Entropy",
        "Analyzing Temporal Periodicity",
        "Cross-Referencing Flow History",
        "Generating Forensic Report Draft"
    ],
    "CONTAIN": [
        "SIMULATE: Isolate Source IP",
        "SIMULATE: Restrict ICMP Type 8/0",
        "SIMULATE: Preserve Forensic Evidence",
        "SIMULATE: Flow Contained (Virtual)"
    ],
    "ESCALATE": [
        "SIMULATE: Notify Security Operations Center",
        "SIMULATE: Create High-Priority Incident Ticket",
        "SIMULATE: Trigger Response Workflow",
        "Reviewer Notification Sent"
    ],
    "RECOVER": [
        "SIMULATE: Reset Behavioral Baseline",
        "SIMULATE: Restart Health Monitoring",
        "SIMULATE: Validate System Integrity",
        "System Restored to Normal State"
    ]
}

def get_recommendation(risk, confidence):
    """
    Maps detection metrics to an operational recommendation.
    """
    if risk >= 0.8:
        return "CONTAIN", "CRITICAL"
    elif risk >= 0.6:
        return "ESCALATE", "HIGH"
    elif risk >= 0.4:
        return "INVESTIGATE", "MEDIUM"
    elif risk > 0.1:
        return "MONITOR", "LOW"
    else:
        return "MONITOR", "NORMAL"

def simulate_response_task(action, flow_key):
    """
    Background task to simulate a response plan execution.
    """
    plan = RESPONSE_PLANS.get(action, RESPONSE_PLANS["MONITOR"])
    total_steps = len(plan)
    
    socketio.emit("response_simulation", {
        "flow": flow_key,
        "action": action,
        "status": "PREPARING",
        "step": "Initializing Plan...",
        "progress": 0,
        "timestamp": time.time()
    })
    
    time.sleep(1.5) # Preparation delay
    
    for i, step in enumerate(plan):
        progress = int(((i + 1) / total_steps) * 100)
        
        socketio.emit("response_simulation", {
            "flow": flow_key,
            "action": action,
            "status": "EXECUTING",
            "step": step,
            "progress": progress,
            "timestamp": time.time()
        })
        
        time.sleep(2.0) # Step execution delay (Simulated)
        
    socketio.emit("response_simulation", {
        "flow": flow_key,
        "action": action,
        "status": "COMPLETED",
        "step": "Simulation Finished",
        "progress": 100,
        "timestamp": time.time()
    })

last_recommendations = {} # Track last rec per flow to avoid spam

def trigger_simulation(action, flow_key):
    """Triggers the simulation in a background thread."""
    global last_recommendations
    
    # Simple rate limiting per flow
    current_time = time.time()
    last_rec = last_recommendations.get(flow_key, {"action": None, "time": 0})
    
    if last_rec["action"] == action and (current_time - last_rec["time"] < 30):
        return # Skip if identical recommendation in last 30s
        
    last_recommendations[flow_key] = {"action": action, "time": current_time}
    
    thread = threading.Thread(target=simulate_response_task, args=(action, flow_key))
    thread.daemon = True
    thread.start()

def check_unmatched_requests():
    """Scans for ICMP requests that never received a reply."""
    current_time = time.time()
    with conversation_lock:
        for key, req in list(pending_requests.items()):
            if current_time - req["timestamp"] > UNMATCHED_TIMEOUT:
                anomalies = ["UNMATCHED_REQUEST"]
                risk_score = 0.85
                
                # key is (src, dst, icmp_id, sequence) per build_conversation_key
                alert = create_alert(
                    anomalies, 
                    risk_score, 
                    {
                        "source_ip": key[0],
                        "destination_ip": key[1]
                    }
                )
                
                pending_requests.pop(key)
                print(f"ALERT: Unmatched Request timeout for {key[0]} -> {key[1]}")

# ============================
# Packet Handler
# ============================

def handle_packet(pkt):
    """Entry point for all captured packets."""
    global total_packets, type3_count
    
    proc_start = time.time()

    with state_lock:
        if not sniffing:
            return  # Ignore packets if not sniffing

    proc_start = time.time()
    check_unmatched_requests()
    try:
        logging.debug(f"Packet received: {pkt.summary()}")
        print("ICMP packet received")
        global frame_number, type3_count

        with state_lock:
            if not sniffing:
                return

        if IP in pkt and ICMP in pkt:
            global frame_number, type3_count
            frame_number += 1
            
            ip = pkt[IP]
            icmp = pkt[ICMP]
            
            # Phase 1: Record to causal evidence store
            record_packet(pkt)
            
            avg_network_rtt = stats["rtt_total"] / stats["rtt_count"] if stats["rtt_count"] > 0 else 0.0
            semantic_verdict, semantic_violations = validate_icmp_semantics(pkt, avg_network_rtt)
            
            # Step 3 — Build the Correlation Key (Direction Independent)
            icmp_id = getattr(icmp, "id", 0)
            sequence = getattr(icmp, "seq", 0)
            key = build_conversation_key(ip.src, ip.dst, icmp_id, sequence)
            
            # Conversation Tracking (ICMP Request/Reply)
            status = "Pending"
            rtt = None
            reference = ""

            if icmp.type == 8:  # Echo Request
                with conversation_lock:
                    pending_requests[key] = {
                        "timestamp": time.time(),
                        "frame": frame_number
                    }
                stats["sent"] += 1
                status = "Pending"
                reference = ""
                rtt = None
                    
            elif icmp.type == 0:  # Echo Reply
                with conversation_lock:
                    if key in pending_requests:
                        request_data = pending_requests[key]
                        rtt = round((time.time() - request_data["timestamp"]) * 1000, 2)
                        request_frame = request_data["frame"]
                        status = "Matched"
                        reference = f"request in {request_frame}"
                        
                        stats["received"] += 1
                        stats["rtt_total"] += rtt
                        stats["rtt_count"] += 1
                        print(f"REPLY MATCHED: {key}")
                        del pending_requests[key]
                    else:
                        status = "Unmatched"
                        reference = ""
                        rtt = None

            # --- WIRESHARK CLICK-SYNC SCHEMA: 9-COLUMN DATA MODEL ---
            icmp_name = ICMP_TYPE_MAP.get(
                icmp.type,
                f"ICMP Type {icmp.type}"
            )

            if icmp.type == 0 and reference:

                info_label = f"{icmp_name} ({reference})"

            elif icmp.type == 0:

                info_label = f"{icmp_name} (Unmatched)"

            else:

                info_label = icmp_name

            packet_info = {
                "frame": frame_number,
                "time": time.strftime("%H:%M:%S"),
                "src": ip.src,
                "dst": ip.dst,
                "protocol": "ICMP",
                "length": len(pkt),
                "info": info_label,
                "status": status,
                "reference": reference,
                "rtt": f"{rtt} ms" if rtt is not None else "-",
                # Deep forensic fields (still stored for modal)
                "sequence": sequence,
                "ttl": ip.ttl,
                "id": icmp_id,
                "icmp_code": icmp.code,
                "payload": bytes(icmp.payload).hex() if icmp.payload else "",
                "checksum": icmp.chksum,
                "semantic_status": semantic_verdict,
                "violations": semantic_violations or 'None'
            }

            # ICMP Specific Detection
            if True:
                if frame_number % 50 == 0:
                    logging.debug(f"Captured: {frame_number} packets")
                    
                if icmp.type == 3:
                    type3_count += 1

                # Debug Parsed
                logging.debug(f"SRC={ip.src} DST={ip.dst} TYPE={icmp.type} TTL={ip.ttl} SIZE={len(pkt)}")

                icmp_type = icmp.type
                dst_ip = ip.dst
                src_ip = ip.src
                flow_key = f"{src_ip}-{dst_ip}-{icmp_type}"
                packet_size = len(pkt)
                ttl = ip.ttl
                payload_bytes = bytes(icmp.payload) if icmp.payload else b""
                current_time = time.time()
                
                # --- STAGE 1: CAPTURE ---
                capture_ok = (pkt is not None)
                capture_reason = "Packet captured" if capture_ok else "No packet received"
                
                if current_time - pipeline_emit_times["capture"] > PIPELINE_INTERVAL:
                    emit_stage_status("capture", capture_ok, capture_reason)
                    pipeline_emit_times["capture"] = current_time
                
                if not capture_ok: return

                with state_lock:
                    flow = flow_stats[flow_key]
                    update_lifecycle(flow, 1, "CAPTURE")
                    
                    # Initialize flow start time if this is the first packet
                    if flow["start_time"] is None:
                        flow["start_time"] = current_time

                    # Update stats
                    flow["packets"] += 1
                    flow["last_seen"] = current_time
                    flow["timestamps"].append(current_time)
                    flow["sizes"].append(packet_size)
                        
                    flow["semantic_status"] = semantic_verdict
                    flow["semantic_violations"] = semantic_violations or []
                    if semantic_verdict in ("INVALID", "MALFORMED"):
                        flow["semantic_violation_count"] += 1
                    else:
                        flow["semantic_violation_count"] = 0
                    flow["ttls"].append(ttl)
                    flow["ttl_values"].append(ttl)
                    flow["byte_count"] += packet_size
                    
                        # --- STAGE 2: FEATURES ---
                    features_ok = True
                    features_reason = "Features extracted"
                    if ttl is None:
                        features_ok = False
                        features_reason = "Missing TTL field"
                    elif Raw not in pkt and ICMP not in pkt:
                        features_ok = False
                        features_reason = "Payload/ICMP body missing"
                        
                    if current_time - pipeline_emit_times["features"] > PIPELINE_INTERVAL:
                        emit_stage_status("features", features_ok, features_reason)
                        pipeline_emit_times["features"] = current_time
                        
                    if not features_ok: return

                    # Extract Payload and compute basic features
                    entropy_result = refined_entropy_analysis(payload_bytes, flow)
                    if entropy_result and entropy_result["valid"]:
                        flow["entropy"].append(entropy_result["entropy"])
                        flow["entropy_repetition"] = entropy_result["repetition"]
                        flow["entropy_persistent"] = entropy_result["persistent"]
                        flow["entropy_valid"] = True
                    else:
                        flow["entropy"].append(0.0)
                        flow["entropy_repetition"] = 0
                        flow["entropy_persistent"] = False
                        flow["entropy_valid"] = False
                    flow["ascii_ratio"].append(ascii_ratio(payload_bytes))
                    flow["compression_ratio"].append(compression_ratio(payload_bytes))

                    # Refined Timing Analysis
                    timing_result = refined_timing_analysis(flow, current_time)
                    if timing_result["valid"]:
                        cv = timing_result["cv"]
                        p_score = timing_result["periodicity"]
                        flow["pattern"] = timing_result["pattern"]
                        flow["timing_valid"] = True
                        flow["mean_interval"] = timing_result["mean_interval"]
                        flow["current_interval"] = timing_result["current_interval"]
                    else:
                        cv = 0.0
                        p_score = 0.0
                        flow["timing_valid"] = False
                        flow["mean_interval"] = 0.0
                        flow["current_interval"] = 0.0
                        
                    inter_arrivals = list(flow["valid_intervals"])
                    
                    # Fix TTL Variance (Core Change)
                    if len(flow["ttl_values"]) > 1:
                        ttl_var = statistics.pvariance(flow["ttl_values"])
                    else:
                        ttl_var = 0

                    burst_rate = len(flow["timestamps"])
                    
                    # Fix Flow Duration (Core Change)
                    start_time = flow["start_time"]
                    if start_time is None:
                        start_time = current_time
                    flow_duration = current_time - start_time
                    packet_rate = burst_rate / flow_duration if flow_duration > 0 else 0
                    
                    avg_entropy = sum(flow["entropy"]) / max(len(flow["entropy"]), 1)
                    avg_ascii = sum(flow["ascii_ratio"]) / max(len(flow["ascii_ratio"]), 1)
                    avg_comp = sum(flow["compression_ratio"]) / max(len(flow["compression_ratio"]), 1)
                    
                    # --- STAGE 3: ANALYSIS (Multi-Layer) ---
                    analysis_ok = True
                    analysis_reason = "Analysis complete"
                    
                    # Semantic Check (Validation was done earlier for packet_info)
                    if semantic_verdict == "INVALID":
                        analysis_ok = False
                        analysis_reason = f"Protocol Violation: {', '.join(semantic_violations)}"
                    
                    # Periodicity & Capacity (Advanced Analysis)
                    frequency_index = ta.detect_periodicity(inter_arrivals)
                    # p_score already extracted from timing_result
                    
                    # Fix Covert Capacity (Core Change)
                    duration_adjusted = max(flow_duration, 0.1)
                    capacity = (flow["byte_count"] * 8) / duration_adjusted
                        
                    flow["capacity"] = capacity

                    # Integrity Checks
                    if math.isnan(avg_entropy):
                        analysis_ok = False
                        analysis_reason = "Entropy computation error (NaN)"
                    elif capacity > 10000: # adjusted arbitrary cap since bits/sec can naturally go above 1000 payload
                        analysis_ok = False
                        analysis_reason = f"Abnormal Capacity Spike: {capacity:.2f} bps"

                    if current_time - pipeline_emit_times["analysis"] > PIPELINE_INTERVAL:
                        emit_stage_status("analysis", analysis_ok, analysis_reason)
                        pipeline_emit_times["analysis"] = current_time

                    # Update lifecycle if deviation is significant
                    if analysis_ok and (p_score > 0.4 or ttl_var > 1):
                        update_lifecycle(flow, 3, "ANALYZE")

                    # --- STAGE 4: RISK FUSION ---

                    # ── Update adaptive baseline (called BEFORE risk so the
                    #    current packet doesn't inflate its own deviation score)
                    update_baseline("entropy",          avg_entropy)
                    update_baseline("ascii_ratio",      avg_ascii)
                    update_baseline("compression_ratio", avg_comp)
                    update_baseline("cv",               cv)
                    update_baseline("periodicity",      p_score)
                    update_baseline("ttl_var",          float(ttl_var))
                    update_baseline("packet_rate",      packet_rate)
                    update_baseline("capacity",         capacity)

                    # Warm-up flag: baseline is meaningful once MIN_SAMPLES
                    # observations have been collected for the primary metric
                    baseline_ready = (
                        baseline["entropy"]["count"] >= MIN_SAMPLES
                    )

                    previous_risk = (
                        flow["risk_history"][-1]
                        if flow["risk_history"]
                        else 0.0
                    )
                    
                    final_risk, triggered_signals_count = compute_risk(
                        entropy=avg_entropy,
                        ascii_ratio=avg_ascii,
                        compression_ratio=avg_comp,
                        cv=cv,
                        periodicity=p_score,
                        ttl_var=ttl_var,
                        burst_rate=packet_rate,   # true pkts/sec, not raw count
                        flow_duration=flow_duration,
                        capacity=capacity,
                        previous_risk=previous_risk,
                        baseline_ready=baseline_ready
                    )
                    
                        # Rule 8: Semantic violation increases risk
                    if semantic_verdict in ("INVALID", "MALFORMED"):
                        final_risk = min(1.0, final_risk + 0.3)
                            
                    update_lifecycle(flow, 4, "FUSE")
                        
                    # Override risk if analysis flagged a fatal violation
                    if not analysis_ok and semantic_verdict == "INVALID":
                        final_risk = 1.0

                    risk_ok = (0.0 <= final_risk <= 1.0)
                    risk_reason = "Risk score fused" if risk_ok else "Risk calculation anomaly"

                    if current_time - pipeline_emit_times["risk"] > PIPELINE_INTERVAL:
                        emit_stage_status("risk", risk_ok, risk_reason)
                        pipeline_emit_times["risk"] = current_time

                    # --- STAGE 5: DECISION ---
                    # --- STAGE 5: DECISION (Hardened Consensus Model) ---
                    # Baseline Warm-Up Gate (Mandatory)
                    is_alert = False
                    decision_reason = "NORMAL"

                    if baseline.get("entropy", {}).get("count", 0) < MIN_BASELINE_SAMPLES:
                        is_alert = False
                        decision_reason = "Baseline warming"
                    elif flow["packets"] < MIN_PACKETS_PER_FLOW:
                        is_alert = False
                        decision_reason = "Insufficient evidence"
                    else:
                        # Required Multi-Technique Consensus (Core Fix)
                        if triggered_signals_count >= 3:
                            is_alert = True
                        else:
                            is_alert = False

                        # Guard: Prevent Alerts from Single metric
                        if triggered_signals_count <= 1:
                            is_alert = False

                        # Protocol-Normal Allow Rule
                        if semantic_verdict == "VALID":
                            if triggered_signals_count < 3:
                                is_alert = False

                    # Overrides for specific forensic triggers (Safety Override)
                    # We keep a local triggered list for forensics, but is_alert is driven by consensus
                    triggered = []

                    
                    entropy_high = avg_entropy > config["entropy_threshold"]
                    periodicity_high = p_score > 0.5
                    capacity_high = capacity > 300
                    
                    # Rule: Entropy Correlation
                    if entropy_high and (periodicity_high or capacity_high): 
                        triggered.append("Correlated Covert Data")
                        
                    # Rule: Timing Correlation
                    if periodicity_high and (entropy_high or capacity_high):
                        triggered.append("Correlated Timing Protocol")
                    
                    # Rule 2: Persistent High Entropy
                    if flow.get("entropy_persistent", False): triggered.append("Persistent High Entropy")
                    
                    # Rule 3: Repetition Pattern
                    if flow.get("entropy_repetition", 0) > 10: triggered.append("Repeated Payload Pattern")
                    
                    if avg_ascii < 0.4: triggered.append("Low ASCII Ratio (Encoded)")
                    if avg_comp > 0.85: triggered.append("High Compression Resistance")
                    if cv < config["cv_threshold"] and len(inter_arrivals) > 3: triggered.append("Periodic Timing (CV)")
                    if p_score > 0.5: triggered.append("FFT Periodicity Detected")
                    if capacity > 300: triggered.append("High Covert Capacity")
                    if ttl_var > 2: triggered.append("TTL Type Variation")
                    if semantic_verdict == "INVALID": triggered.append("Protocol Violation")
                    
                    # Edge Case 4: Cumulative Risk tracking
                    flow["cumulative_risk"] += final_risk
                    if flow["cumulative_risk"] > 50.0:
                        triggered.append("Cumulative Risk Exhaustion")

                    # Step 4 Edge Case 1 & Step 7: Hysteresis + Persistence
                    # We maintain flow stats, but decision is now driven by Hardened Consensus Model above
                    if final_risk >= 0.7:
                        flow["consecutive_high_risk"] += 1
                    elif final_risk <= 0.5:
                        flow["consecutive_high_risk"] = 0
                        
                    # Note: is_alert is already determined in DECISION block above
                    
                    # Forensic Tags (Keep for UI metadata)
                    if triggered_signals_count >= 3 and "Multi-Technique Threshold Reached" not in triggered:
                        triggered.append("Multi-Technique Threshold Reached")
                    if flow.get("semantic_violation_count", 0) >= 2:
                        triggered.append("Repeated Semantic Violations")
                    if flow.get("capacity_exfiltration", False) and (p_score > 0.5 or avg_entropy > 7.0):
                        if "Data Exfiltration Tunnel" not in triggered: triggered.append("Data Exfiltration Tunnel")

                        
                        # Update historical accuracy tracking
                        if is_alert:
                            stats["total_alerts"] += 1
                            if final_risk > 0.8: # Consider high-risk as likely true positive for modeling
                                stats["true_positives"] += 1
                                score_window.append(1)
                            else:
                                stats["false_positives"] += 1
                                score_window.append(0)

                    confidence_score, conf_factors = calculate_confidence(flow, len(triggered), final_risk)
                        
                    # --- STAGE 5.6: PATTERN FINGERPRINT ---
                    # Pattern is already classified and stored in flow["pattern"] via refined_timing_analysis
                        
                    if is_alert:
                        update_lifecycle(flow, 5, "DECIDE")
                        
                    decision_reason = f"Verdict: {'ALERT' if is_alert else 'NORMAL'}"
                        
                    if current_time - pipeline_emit_times["decision"] > PIPELINE_INTERVAL:
                        emit_stage_status("decision", True, decision_reason)
                        pipeline_emit_times["decision"] = current_time

                    # Final Metadata & Emit
                    label = "C2 Channel" if final_risk > 0.8 else ("Suspicious" if final_risk > 0.5 else "Benign")
                        
                    dev_score = deviation_score("entropy", avg_entropy)
                    # Baseline visibility even during warmup
                    baseline_entropy = baseline["entropy"]["mean"]
                        
                    # Refined Entropy Logging
                    if flow.get("entropy_valid", False):
                        entropy_decision = "Suspicious" if avg_entropy >= 6.5 else "Normal"
                        if avg_entropy >= 7.5: entropy_decision = "Anomalous"
                        print(f"[{time.strftime('%H:%M:%S')}]\nFlow: {src_ip} -> {dst_ip}\nEntropy: {avg_entropy:.2f}\nPayload Size: {packet_size}\nDeviation: {dev_score:.2f}\nRepetition Count: {flow.get('entropy_repetition', 0)}\nDecision: {entropy_decision}\n")

                    # Refined Timing Logging
                    if len(flow["timestamps"]) > 1:
                        intervals = [flow["timestamps"][i] - flow["timestamps"][i-1] for i in range(1, len(flow["timestamps"]))]
                        avg_interval = sum(intervals) / len(intervals)
                    else:
                        avg_interval = 0

                    if flow.get("timing_valid", False):
                        timing_decision = "Suspicious" if p_score >= 0.3 else "Random"
                        if p_score >= 0.6: timing_decision = "Periodic"
                        print(f"[{time.strftime('%H:%M:%S')}]\nFlow: {src_ip} -> {dst_ip}\nMean Interval: {avg_interval:.2f} sec\nCurrent Interval: {timing_result['current_interval']:.2f} sec\nCV: {cv:.2f}\nPeriodicity Score: {p_score:.2f}\nPattern: {flow.get('pattern')}\nDecision: {timing_decision}\n")

                    # Refined Capacity Logging
                    if flow.get("capacity_valid", False) or True: # Always show for demo
                        persistence = flow.get("consecutive_high_capacity", 0)
                        decision = "Exfiltration Detected" if flow.get("capacity_exfiltration", False) else "Normal"
                        print(f"[{time.strftime('%H:%M:%S')}]\nFlow: {src_ip} -> {dst_ip}\nCapacity: {capacity:.2f} bits/sec\nTotal Data: {flow['byte_count']} bytes\nDuration: {flow_duration:.2f} sec\nPersistence: {persistence} packets\nDecision: {decision}\n")
                    # Refined Semantic Logging
                    if flow.get("semantic_status") != "VALID" and flow.get("semantic_status"):
                        s_status = flow["semantic_status"]
                        s_viol = flow["semantic_violations"]
                        trig = "Missing" if "Missing Trigger Packet" in s_viol or "Missing Trigger Packet (Outside Observation Window)" in s_viol else "Found"
                        temp = "Failed" if "Temporal Violation" in s_viol else "Passed"
                        integ = "Failed" if "Referential Integrity Violation" in s_viol else "Passed"
                        print(f"[{time.strftime('%H:%M:%S')}]\nFlow: {src_ip} -> {dst_ip}\nICMP Type: {icmp_name}\nTrigger Packet: {trig}\nTemporal Check: {temp}\nIntegrity Check: {integ}\nDecision: {s_status}\n")

                    # Refined Risk Logging
                    print(f"[{time.strftime('%H:%M:%S')}]\nFlow: {src_ip} -> {dst_ip}\nEntropy Risk: {_blend(normalize(avg_entropy, 6.5, 8.5), deviation_score('entropy', avg_entropy), baseline_ready):.2f}\nTiming Risk: {_blend(normalize(p_score, 0.3, 0.7), deviation_score('periodicity', p_score), baseline_ready):.2f}\nCapacity Risk: {_blend(normalize(capacity, 150.0, 600.0), deviation_score('capacity', capacity), baseline_ready):.2f}\nSemantic Status: {semantic_verdict}\nFinal Risk: {final_risk:.2f}\nDecision: {'ALERT' if is_alert else 'NORMAL'}\n")

                    if final_risk > previous_risk + 0.05:
                        flow["risk_trend"] = "Increasing"
                    elif final_risk < previous_risk - 0.05:
                        flow["risk_trend"] = "Decreasing"
                    else:
                        flow["risk_trend"] = "Stable"

                    # Refined Confidence Logging (Step 9)
                    conf_level = "LOW"
                    if confidence_score >= 0.8: conf_level = "VERY HIGH"
                    elif confidence_score >= 0.6: conf_level = "HIGH"
                    elif confidence_score >= 0.3: conf_level = "MODERATE"
                        
                    print(f"[{time.strftime('%H:%M:%S')}]\nFlow: {src_ip} -> {dst_ip}\nRisk: {final_risk:.2f}\nBaseline Readiness: {conf_factors['baseline_readiness']:.2f}\nConsistency: {conf_factors['consistency']:.2f}\nAgreement: {conf_factors['agreement']:.2f}\nData Volume: {conf_factors['data_volume']:.2f}\nAccuracy: {conf_factors['accuracy']:.2f}\nFinal Confidence: {confidence_score:.2f}\nDecision Reliability: {conf_level}\n")

                    metrics = {
                            "entropy": round(avg_entropy, 2),
                            "baseline_entropy": round(baseline_entropy, 2),
                            "entropy_deviation": round(dev_score, 2),
                            "ascii_ratio": round(avg_ascii, 2),
                            "compression_ratio": round(avg_comp, 2),
                            "cv": cv,
                            "ttl": ttl_var,
                            "burst": burst_rate,
                            "periodicity": p_score,
                            "avg_interval": round(avg_interval, 2),
                            "mean_interval": round(avg_interval, 2),
                            "current_interval": round(timing_result['current_interval'], 2),
                            "capacity": round(capacity, 2),
                            "baseline_capacity": round(baseline["capacity"]["mean"], 2),
                            "capacity_total_data": flow["byte_count"],
                            "capacity_duration": round(flow_duration, 2),
                            "capacity_status": flow.get("capacity_status", "NORMAL"),
                            "score": final_risk,
                            "previous_risk": previous_risk,
                            "triggered_signals_count": triggered_signals_count,
                            "risk_trend": flow["risk_trend"],
                            "confidence": confidence_score,
                            "confidence_factors": conf_factors,
                            "active_flows": len(flow_stats),
                            "size": packet_size,
                            "valid_entropy": flow.get("entropy_valid", False),
                            "repetition_count": flow.get("entropy_repetition", 0),
                            "entropy_persistent": flow.get("entropy_persistent", False),
                            "semantic_status": flow.get("semantic_status", "VALID"),
                            "semantic_violations": flow.get("semantic_violations", []),
                        "semantic_violation_count": flow.get("semantic_violation_count", 0)
                        }
                    
                    # Populate dynamic thresholds and additional anomalies for UI
                    evaluate_alert_conditions(metrics)

                        # --- STAGE 5.7: RESPONSE RECOMMENDATION ---
                    rec_action, rec_priority = get_recommendation(final_risk, confidence_score)
                    metrics["recommendation"] = {
                        "action": rec_action,
                        "priority": rec_priority
                    }
                        
                        # Trigger Simulation for significant threats or changes
                    # Always emit metrics (dashboard must stay live)

                    if rec_action != "MONITOR" or (final_risk > 0.2):
                        trigger_simulation(rec_action, flow_key)

                    stability_val, stability_factors = calculate_stability()
                    metrics["stability"] = stability_val
                    metrics["stability_factors"] = stability_factors

                    if should_emit("metrics_update"):
                        socketio.emit("metrics_update", metrics)

                        if is_alert:
                            alert_data = {
                                "timestamp": time.strftime("%H:%M:%S"),
                                "flow": flow_key,
                                "risk": final_risk,
                                "confidence": confidence_score,
                            "confidence_factors": conf_factors,
                            "attack_mapping": "Exfiltration Over ICMP (T1048)",
                                "label": label,
                            "reasons": triggered,
                            "semantic_status": semantic_verdict,
                            "semantic_violations": semantic_violations
                        }
                            socketio.emit("alert_event", alert_data)
                            update_lifecycle(flow, 6, "ALERT")
                            flow["status"] = "HIGH RISK"
                        else:
                            flow["status"] = "NORMAL"

                        # History & Active Flows Update
                        flow["risk_history"].append(final_risk)
                        active_flows[flow_key] = {
                            "flow": flow_key,
                            "risk": final_risk,
                            "packets": len(flow["timestamps"]),
                            "duration": round(flow_duration, 2),
                            "status": flow["status"],
                            "label": label,
                            "last_seen": current_time
                        }
                        enforce_flow_limit()
                        
                        # --- STAGE 6: DASHBOARD ---
                        dashboard_ok = (socketio is not None)
                        dashboard_reason = "Telemetry delivered to UI" if dashboard_ok else "UI disconnected"
                        if current_time - pipeline_emit_times["dashboard"] > PIPELINE_INTERVAL:
                            emit_stage_status("dashboard", dashboard_ok, dashboard_reason)
                            pipeline_emit_times["dashboard"] = current_time
                        
                        if should_emit("flow_update"):
                            # --- Update Top Talker ---
                            top_talker = max(active_flows.values(), key=lambda x: x["packets"], default=None)
                            if top_talker:
                                socketio.emit("top_talker_update", {"ip": top_talker["flow"].split("-")[0], "packets": top_talker["packets"]})
                                
                            # Include Lifecycle data in standard flow update
                            socketio.emit("flow_update", active_flows)
                            
                            # Dedicated Lifecycle update for the current highest threat
                            socketio.emit("lifecycle_update", {
                                "flow": flow_key,
                                "stage": flow["lifecycle_stage"],
                                "label": flow["lifecycle_label"],
                                "risk": final_risk,
                                "confidence": confidence_score,
                                "pattern": flow["pattern"],
                                "timestamps": list(flow["timestamps"])[-40:],  # Last 40 packets for visual sparkline
                                "timestamp": current_time
                            })
                            
                            last_emit_times["flow_update"] = current_time
                            
                            # --- STAGE 7: CAUSALITY ANALYSIS ---
                        c_nodes, c_edges = build_causal_chain(flow, triggered, final_risk)
                        socketio.emit("causality_update", {
                                "flow": flow_key,
                                "nodes": c_nodes,
                                "edges": c_edges,
                                "timestamp": current_time
                            })
                            
                            # Record final latency
                        processing_latencies.append(time.time() - proc_start)
                        


            # Emit to table (ALL packets - NO THROTTLING)
        print("EMITTING PACKET:", packet_info["info"])
        socketio.emit("new_packet", {"packet": packet_info})
    except Exception as e:
        logging.exception(f"Exception in handle_packet: {e}")

def get_active_interface():
    for iface in get_if_list():
        try:
            ip = get_if_addr(iface)
            if ip and not ip.startswith("127."):
                return iface
        except:
            continue
    return get_if_list()[0]

# ============================
# Sniffer Thread
# ============================

# ============================
# Socket Events
# ============================
import subprocess

attack_process = None

def run_attack():
    global attack_process
    try:
        attack_process = subprocess.Popen(
            ["ping", "8.8.8.8"],
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            text=True
        )
        for line in attack_process.stdout:
            if line.strip():
                socketio.emit("attack_log", line.strip())
    except Exception as e:
        socketio.emit("attack_log", f"ERROR: {str(e)}")

@socketio.on("start_attack")
def start_attack():
    socketio.emit("attack_log", "Launching ICMP attack...")
    thread = threading.Thread(target=run_attack)
    thread.daemon = True
    thread.start()

@socketio.on("stop_attack")
def stop_attack():
    global attack_process
    if attack_process:
        try:
            attack_process.terminate()
            attack_process.wait(timeout=3)
        except Exception:
            try:
                attack_process.kill()
            except:
                pass
        attack_process = None
        socketio.emit("attack_log", "Attack stopped successfully.")
    else:
        socketio.emit("attack_log", "No active attack process.")

@socketio.on("start_manual_simulation")
def start_manual_simulation(data):
    action = data.get("action", "INVESTIGATE")
    socketio.emit("attack_log", f"Manual Response Simulation Triggered: {action}")
    trigger_simulation(action, "MANUAL-SIM")

@socketio.on("reset_baseline")
def reset_system_baseline():
    global stats, score_window, processing_latencies, frame_number, type3_count
    with state_lock:
        reset_baseline_state()
        score_window.clear()
        processing_latencies.clear()
        stats["sent"] = 0
        stats["received"] = 0
        stats["lost"] = 0
        stats["rtt_total"] = 0.0
        stats["rtt_count"] = 0
        stats["true_positives"] = 0
        stats["false_positives"] = 0
        stats["total_alerts"] = 0
        
        frame_number = 0
        type3_count = 0
        active_flows.clear()
        flow_stats.clear()
        with conversation_lock:
            pending_requests.clear()
def sniff_packets(interface):
    """Background thread to handle Scapy sniffing with stop control."""
    print(f"Sniffer running on {interface}...")
    while not stop_event.is_set():
        try:
            sniff(
                iface=interface,
                filter="icmp",
                prn=handle_packet,
                store=False,
                timeout=1
            )
        except Exception as e:
            print(f"Sniffer cycle error: {e}")
            time.sleep(1) # Wait before retry
    
    print("Sniffer thread terminated.")

@socketio.on("get_sniffer_status")
def get_status():
    """Sync sniffer status with individual clients on refresh."""
    from flask_socketio import emit
    emit("sniffer_status", {"active": sniffing})

@socketio.on("start_sniffing")
def start_sniffing(data):
    global sniffer_thread, sniffing
    from flask_socketio import emit

    # Fix 4: Prevent multiple concurrent sniffers
    if sniffer_thread and sniffer_thread.is_alive():
        print("Sniffer already running")
        emit("sniffer_status", {"active": True})
        return
    
    interface = data.get("interface")
    if not interface:
        return

    print(f"Starting sniffing on {interface}")
    
    # Fix 2: Reset the stop event before starting
    stop_event.clear()
    
    sniffer_thread = threading.Thread(
        target=sniff_packets,
        args=(interface,),
        daemon=True
    )
    sniffer_thread.start()
    sniffing = True

    emit("sniffer_status", {"active": True}, broadcast=True)

@socketio.on("stop_sniffing")
def stop_sniffing():
    global sniffing
    from flask_socketio import emit

    if not sniffing:
        emit("sniffer_status", {"active": False})
        return

    print("Stopping sniffing...")
    
    # Fix 3: Set stop signal
    stop_event.set()
    sniffing = False

    emit("sniffer_status", {"active": False}, broadcast=True)

# ============================
# Serve Dashboard
# ============================

@app.route("/interfaces")
def list_interfaces():
    interfaces = []

    for name, addrs in psutil.net_if_addrs().items():
        interfaces.append(name)

    return {"interfaces": interfaces}

@app.route("/baseline")
def get_baseline():
    """
    Returns the current learned baseline for each metric.
    Used by the dashboard Baseline vs Current explainability panel.

    Response shape per metric:
        { mean, std, count, variance }
    """
    snap = get_baseline_snapshot()
    ready = baseline["entropy"]["count"] >= MIN_SAMPLES
    return {"ready": ready, "samples": baseline["entropy"]["count"], "metrics": snap}

@app.route("/")
def index():
    return send_from_directory("../frontend", "index.html")

@app.route("/js/<path:path>")
def send_js(path):
    return send_from_directory("../frontend/js", path)

@app.route("/css/<path:path>")
def send_css(path):
    return send_from_directory("../frontend/css", path)

# ============================
# Automation APIs (Standardized Testing)
# ============================

@app.route("/metrics")
def get_metrics():
    """Exposes system metrics for automated test evaluation."""
    return {
        "status": "online",
        "alerts": stats["total_alerts"],
        "sent": stats["sent"],
        "received": stats["received"],
        "lost": stats["lost"],
        "true_positives": stats["true_positives"],
        "false_positives": stats["false_positives"],
        "active_flows": len(active_flows)
    }

@app.route("/reset_stats")
def reset_system_stats():
    """Resets global counters and flow states for repeatability."""
    global stats, active_flows, score_window, processing_latencies
    
    # 1. Reset baseline (Thread-safe on its own lock)
    reset_baseline_state()
    
    # 2. Reset active analytics stats (Hold state_lock briefly)
    with state_lock:
        stats["sent"] = 0
        stats["received"] = 0
        stats["lost"] = 0
        stats["rtt_total"] = 0.0
        stats["rtt_count"] = 0
        stats["true_positives"] = 0
        stats["false_positives"] = 0
        stats["total_alerts"] = 0
        active_flows.clear()
        flow_stats.clear() # Ensure both storage dicts are cleared
        score_window.clear()
        processing_latencies.clear()
        
    return {"status": "reset_complete"}

@app.route("/start_sniffer")
def start_sniffer_api():
    """Starts the sniffer via API for automation."""
    global sniffer_thread, sniffing
    if not sniffer_thread or not sniffer_thread.is_alive():
        # On Windows, 'Loopback Pseudo-Interface 1' is typically 127.0.0.1
        # Scapy uses 'conf.loopback_interface'
        interface = conf.loopback_interface
        stop_event.clear()
        sniffer_thread = threading.Thread(target=sniff_packets, args=(interface,), daemon=True)
        sniffer_thread.start()
        sniffing = True
        return {"status": "sniffer_started", "interface": interface}
    return {"status": "already_running"}

@app.route("/stop_sniffer")
def stop_sniffer_api():
    """Stops the sniffer via API."""
    global sniffing
    stop_event.set()
    sniffing = False
    return {"status": "sniffer_stopped"}

# Run Server
# ============================

if __name__ == "__main__":
    # Finalized SOC Forensic Server Launch (Gold Standard)
    import sys
    
    # 1. Clean environment for Werkzeug compatibility
    os.environ.pop("WERKZEUG_RUN_MAIN", None)
    
    # 2. Advanced Port Search (Development Mode)
    def find_available_port(start=5000, end=5010):
        """Automatically select an available port if the default is occupied."""
        import socket
        for port in range(start, end):
            with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
                try:
                    s.bind(("127.0.0.1", port))
                    return port
                except OSError:
                    continue
        raise RuntimeError(f"No available ports found in range {start}-{end}")

    try:
        PORT = find_available_port()
    except RuntimeError as e:
        print(f"CRITICAL ERROR: {str(e)}")
        sys.exit(1)
        
    # 3. Launch Standardized SOC Server
    app.debug = True
    print(f"[*] Initializing SOC Forensic Intelligence Engine...")
    print(f"[*] Dashboard Access: http://127.0.0.1:{PORT}")
    
    # --- Fix Version Mismatch Conflict ---
    # SocketIO requires allow_unsafe_werkzeug=True, but older Flask versions don't recognize it.
    # We monkeypatch app.run to filter it out before it hits the Flask/Werkzeug layer.
    import flask
    original_run = app.run
    def patched_run(*args, **kwargs):
        kwargs.pop('allow_unsafe_werkzeug', None)
        return original_run(*args, **kwargs)
    app.run = patched_run

    socketio.run(
        app, 
        host="127.0.0.1", 
        port=PORT, 
        debug=True, 
        use_reloader=False,
        allow_unsafe_werkzeug=True
    )