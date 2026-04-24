import time
import random
import os
from scapy.all import IP, ICMP, Raw, send, UDP

TARGET_IP = "192.168.1.1" # Sending to localhost for safety, IDS should pick it up if sniffing on loopback

def log(msg):
    print(f"\n[VERIFICATION] {msg}")
    print("-" * 50)

def simulate_normal():
    log("Scenario 1: Normal ICMP Traffic (Baseline Stability)")
    payloads = [b"PING", b"HELLO", b"TESTING", b"SYSTEM", b"HEALTH"]
    for i in range(5):
        pkt = IP(dst=TARGET_IP)/ICMP(type=8)/payloads[i % len(payloads)]
        send(pkt, verbose=False)
        print(f"Sent Normal Pkt {i+1}/5")
        time.sleep(random.uniform(0.5, 1.5))

def simulate_covert_beacon():
    log("Scenario 2: Covert Beacon (High Entropy + Periodic Timing)")
    # High entropy strings (simulated encrypted commands)
    covert_payload = b"ZqT1$9xL_!vM0p*B(A>C]D{E}F+G=H#J@K!L%M^N&O"
    for i in range(10):
        # Strict timing (0.3s) and persistent High Entropy
        pkt = IP(dst=TARGET_IP)/ICMP(type=8, id=101)/covert_payload
        send(pkt, verbose=False)
        print(f"Sent Beacon Pkt {i+1}/10")
        time.sleep(0.3) 

def simulate_semantic_violation():
    log("Scenario 3: Semantic Violation (Protocol Mismatch)")
    # Create an ICMP Destination Unreachable (Type 3, Code 3)
    # The payload MUST include an IP header of the "offending" packet.
    # We will forge a quoted header for a packet that the IDS hasn't seen.
    forged_ip = IP(src="1.1.1.1", dst="2.2.2.2")
    pkt = IP(dst=TARGET_IP)/ICMP(type=3, code=3)/forged_ip
    send(pkt, verbose=False)
    print("Sent Malformed ICMP Error (Missing Trigger)")

def simulate_exfiltration():
    log("Scenario 4: High Capacity Exfiltration (Data Density)")
    large_payload = os.urandom(500) # 500 bytes of "encrypted" data
    for i in range(5):
        pkt = IP(dst=TARGET_IP)/ICMP(type=8, id=202)/large_payload
        send(pkt, verbose=False)
        print(f"Sent Heavy Payload {i+1}/5")
        time.sleep(0.1)

if __name__ == "__main__":
    print("=" * 60)
    print(" ANTI-GRAVITY IDS: SYSTEM-WIDE VERIFICATION SUITE")
    print("=" * 60)
    
    # 1. Start with normal traffic
    simulate_normal()
    time.sleep(2)
    
    # 2. Inject beacon
    simulate_covert_beacon()
    time.sleep(2)
    
    # 3. Inject semantic violation
    simulate_semantic_violation()
    time.sleep(2)
    
    # 4. Inject exfiltration
    simulate_exfiltration()
    
    print("\n" + "=" * 60)
    print(" VERIFICATION SEQUENCE COMPLETE")
    print(" Check the Anti-Gravity Logs and Dashboard for Forensic Traceability")
    print("=" * 60)
