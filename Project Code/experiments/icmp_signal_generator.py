import time
import os
import random
import argparse
from scapy.all import send, IP, ICMP

def benign_echo(dst):
    """Simulates benign diagnostic ICMP (ping)."""
    send(IP(dst=dst, ttl=64)/ICMP(type=8)/b"ping", verbose=0)
    print(f"Sent: Benign Echo to {dst}")

def high_entropy_signal(dst):
    """Simulates covert ICMP with randomized/encrypted payload."""
    payload = os.urandom(256)
    ttl_varied = random.choice([64, 65, 128]) # Induce TTL jitter
    send(IP(dst=dst, ttl=ttl_varied)/ICMP(type=3)/payload, verbose=0)
    print(f"Sent: High Entropy Covert (TTL {ttl_varied}) to {dst}")

def periodic_signal(dst, interval=1):
    """Simulates periodic covert ICMP at a fixed interval."""
    payload = os.urandom(256)
    send(IP(dst=dst, ttl=64)/ICMP(type=3)/payload, verbose=0)
    print(f"Sent: Periodic Covert (Interval {interval}s) to {dst}")
    time.sleep(interval)

def burst_signal(dst, count=20):
    """Simulates high-speed burst-mode covert ICMP."""
    print(f"Sending: Burst Covert ({count} packets) to {dst}...")
    for _ in range(count):
        payload = os.urandom(256)
        ttl_varied = random.randint(60, 68)
        send(IP(dst=dst, ttl=ttl_varied)/ICMP(type=3)/payload, verbose=0)
    print("Burst complete.")

def experiment_mixed_mode(dst):
    """Runs a mixed scenario to validate transitions."""
    print(f"Starting Mixed-Mode Experiment targeting {dst}...")
    
    print("\nPhase 1: Benign Baseline (10s)")
    for _ in range(10):
        benign_echo(dst)
        time.sleep(1)

    print("\nPhase 2: Transition to Periodic Covert (10s)")
    for _ in range(10):
        periodic_signal(dst, interval=1)

    print("\nPhase 3: High Entropy Spike")
    for _ in range(5):
        high_entropy_signal(dst)
        time.sleep(0.5)

    print("\nPhase 4: Burst Mode Exfiltration")
    burst_signal(dst, count=50)
    
    print("\nPhase 5: Return to Benign (5s)")
    for _ in range(5):
        benign_echo(dst)
        time.sleep(1)
        
    print("\nExperiment Complete.")

def experiment_balanced_mode(dst):
    """Runs a balanced experiment modeling 300 benign, 300 covert."""
    print(f"Starting Balanced Statistical Experiment targeting {dst}...")
    
    print("\nInjecting 300 Benign...")
    for _ in range(300):
        benign_echo(dst)
        time.sleep(0.01)

    print("\nInjecting 300 Covert...")
    for _ in range(300):
        # Mix of covert styles
        sig_type = random.choice(["entropy", "burst", "periodic"])
        if sig_type == "entropy":
            high_entropy_signal(dst)
        else:
            burst_signal(dst, count=1)
        time.sleep(0.01)

    print("\nBalanced Experiment Complete.")

if __name__ == "__main__":
    parser = argparse.ArgumentParser(description="Controlled ICMP Covert Traffic Generator")
    parser.add_argument("--dst", type=str, default="8.8.8.8", help="Destination IP address")
    parser.add_argument("--mode", type=str, choices=["benign", "entropy", "periodic", "burst", "mixed", "balanced"], 
                        default="balanced", help="Traffic mode to generate")

    args = parser.parse_args()

    if args.mode == "benign":
        for _ in range(10):
            benign_echo(args.dst)
            time.sleep(1)
    elif args.mode == "entropy":
        for _ in range(10):
            high_entropy_signal(args.dst)
            time.sleep(0.5)
    elif args.mode == "periodic":
        for _ in range(10):
            periodic_signal(args.dst)
    elif args.mode == "burst":
        burst_signal(args.dst)
    elif args.mode == "mixed":
        experiment_mixed_mode(args.dst)
    elif args.mode == "balanced":
        experiment_balanced_mode(args.dst)
