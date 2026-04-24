import time
import random
import os
from scapy.all import IP, ICMP, Raw, send, conf

# Target for testing - loopback is safest and always available
TARGET_IP = "127.0.0.1"

def generate_test_traffic(test_case):
    """Orchestrates traffic based on the test case requirement."""
    print(f"[*] Generating traffic for: {test_case}")
    
    if test_case == "baseline":
        run_baseline_training()
    elif test_case == "normal":
        run_normal_traffic()
    elif test_case == "covert":
        run_covert_channel()
    elif test_case == "burst":
        run_burst_attack()
    elif test_case == "slow_covert":
        run_slow_covert()
    elif test_case == "packet_loss":
        run_packet_loss()

def run_baseline_training():
    """Simulates 20 packets of low-entropy, irregular timing traffic."""
    print("[-] Scenario: Baseline Training (Low Entropy, High Variance)")
    payloads = [b"HEARTBEAT", b"STATUS_OK", b"NODE_ACTIVE", b"SYNC_DONE"]
    for i in range(20):
        pkt = IP(dst=TARGET_IP)/ICMP(type=8)/random.choice(payloads)
        send(pkt, verbose=False)
        time.sleep(random.uniform(0.1, 0.5))

def run_normal_traffic():
    """Simulates 10 normal packets."""
    print("[-] Scenario: Normal Traffic")
    for i in range(10):
        pkt = IP(dst=TARGET_IP)/ICMP(type=8)/b"NORMAL_PING_DATA"
        send(pkt, verbose=False)
        time.sleep(0.5)

def run_covert_channel():
    """Simulates a high-entropy, periodic C2 channel."""
    print("[-] Scenario: Covert C2 Channel (High Entropy + Periodic)")
    # High entropy payload (e.g. encrypted command)
    covert_data = b"XyZ9$1*Klh_92!mP[Q]R{S}T+U=V|W/X" 
    for i in range(15):
        pkt = IP(dst=TARGET_IP)/ICMP(type=8, id=999)/covert_data
        send(pkt, verbose=False)
        time.sleep(0.2) # High periodicity

def run_burst_attack():
    """High frequency burst to test capacity detectors."""
    print("[-] Scenario: Burst Attack (Volume Detection)")
    burst_data = b"A" * 800 # Large packets
    for i in range(50):
        pkt = IP(dst=TARGET_IP)/ICMP(type=8)/burst_data
        send(pkt, verbose=False)
        # No sleep between packets for burst effect

def run_slow_covert():
    """Detection of stealthy C2."""
    print("[-] Scenario: Slow Stealthy Covert")
    covert_data = b"S3CR3T_DATA_CHUNK_01"
    for i in range(5):
        pkt = IP(dst=TARGET_IP)/ICMP(type=8, id=777)/covert_data
        send(pkt, verbose=False)
        time.sleep(2.0) # Very slow

def run_packet_loss():
    """Test resilience under loss conditions (Sending only requests)."""
    print("[-] Scenario: Unmatched Request Simulation (Packet Loss)")
    for i in range(10):
        # We send requests but provide No replies, testing the loss/timeout logic
        pkt = IP(dst=TARGET_IP)/ICMP(type=8, id=555, seq=i)/b"LOSS_TEST"
        send(pkt, verbose=False)
        time.sleep(0.1)
