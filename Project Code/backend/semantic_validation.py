import time
import hashlib
from collections import deque
from scapy.all import IP, TCP, UDP, ICMP

# Evidence memory window in seconds
EVIDENCE_WINDOW = 10
MONITORING_START_TIME = time.time()

# Store packets to remember recent network behavior
recent_packets = deque(maxlen=5000)
seen_signatures = set()

def record_packet(pkt):
    """
    Phase 1: Record evidence of real network events
    """
    if IP in pkt:
        entry = {
            "src": pkt[IP].src,
            "dst": pkt[IP].dst,
            "proto": pkt[IP].proto,
            "id": pkt[IP].id,
            "time": time.time()
        }
        recent_packets.append(entry)

def check_triggering_packet(quoted_ip):
    return get_trigger_time(quoted_ip) is not None

def get_adaptive_window(avg_rtt):
    """ Edge Case 2: Adaptive Timing Window """
    if avg_rtt and avg_rtt > 0:
        return max(3 * (avg_rtt / 1000.0), EVIDENCE_WINDOW)
    return EVIDENCE_WINDOW

def check_temporal_consistency(trigger_time, icmp_time, adaptive_window):
    """ SC-2: ICMP error must occur after the triggering packet and within adaptive window. """
    if icmp_time < trigger_time:
        return False
    if icmp_time - trigger_time > adaptive_window:
        return False
    return True

def get_trigger_time(quoted_ip):
    """ Helper to get the timestamp of the matching triggering packet. Implements Edge Case 3: Reordering """
    tolerance = 2
    for p in reversed(recent_packets):
        if (
            p["src"] == quoted_ip.src and
            p["dst"] == quoted_ip.dst and
            p["proto"] == quoted_ip.proto
        ):
            if hasattr(quoted_ip, 'id'):
                seq_diff = abs(p["id"] - quoted_ip.id)
                if seq_diff <= tolerance:
                    return p["time"]
            else:
                return p["time"]
    return None

def check_referential_integrity(quoted_ip, original_entry):
    if not original_entry:
        return False
    if quoted_ip.src != original_entry["src"]:
        return False
    if quoted_ip.dst != original_entry["dst"]:
        return False
    if quoted_ip.proto != original_entry["proto"]:
        return False
    return True

def validate_icmp_semantics(icmp_pkt, avg_rtt=None):
    global seen_signatures
    violations = []
    
    if ICMP not in icmp_pkt or icmp_pkt[ICMP].type != 3:
        return "VALID", []

    # Edge Case 4: ICMP Payload Truncation / Minimum Required Fields
    if not icmp_pkt[ICMP].payload or not isinstance(icmp_pkt[ICMP].payload, IP):
        violations.append("Malformed Quoted Packet")
        return "MALFORMED", violations
        
    quoted_ip = icmp_pkt[ICMP].payload
    current_time = time.time()
    
    # Edge Case 5: Duplicate errors
    packet_sig = hash(bytes(icmp_pkt[ICMP]))
    if packet_sig in seen_signatures:
        violations.append("Duplicate Error Packet")
    else:
        seen_signatures.add(packet_sig)
        if len(seen_signatures) > 1000:
            seen_signatures.clear()
    
    # Check SC-1: Triggering Packet Exists
    trigger_time = get_trigger_time(quoted_ip)
    
    if trigger_time is None:
        # Edge Case 1: Legitimate packet not recorded (start time)
        if current_time - MONITORING_START_TIME < EVIDENCE_WINDOW:
             return "UNKNOWN", ["Missing Trigger Packet (Outside Observation Window)"]
        else:
             violations.append("Missing Trigger Packet")
             return "INVALID", violations

    # Check SC-2: Temporal Causality
    adaptive_window = get_adaptive_window(avg_rtt)
    if not check_temporal_consistency(trigger_time, current_time, adaptive_window):
        violations.append("Temporal Violation")
        
    original_entry = next(
        (p for p in reversed(recent_packets) if p["time"] == trigger_time),
        None
    )

    if not check_referential_integrity(quoted_ip, original_entry):
        violations.append("Referential Integrity Violation")
                
    if icmp_pkt[ICMP].code == 3:
        if quoted_ip.proto not in (6, 17):
            violations.append("Port Unreachable for non-TCP/UDP")

    if violations:
        if len(violations) == 1 and ("Temporal Violation" in violations or "Duplicate Error Packet" in violations):
            return "INCONSISTENT", violations
        return "INVALID", violations

    return "VALID", []
