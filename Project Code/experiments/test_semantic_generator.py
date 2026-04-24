import time
from scapy.all import IP, UDP, ICMP, send

print("--- Starting Semantic Validation Scenarios ---")

# Scenario 1: Legitimate Port Unreachable (Expected: VALID)
print("\n[Scenario 1] Generating legitimate UDP traffic -> ICMP Type 3 Code 3...")
p1_orig = IP(src="192.168.1.100", dst="10.0.0.1") / UDP(sport=12345, dport=5555)
send(p1_orig, verbose=False)

time.sleep(0.5)

p1_icmp = IP(src="10.0.0.1", dst="192.168.1.100") / ICMP(type=3, code=3) / p1_orig
send(p1_icmp, verbose=False)
print("Scenario 1 packets sent.")

# Scenario 2: Fake ICMP Injection (Expected: INVALID - Missing Trigger Packet)
print("\n[Scenario 2] Generating fake ICMP Type 3 without prior traffic...")
p2_fake_orig = IP(src="192.168.1.50", dst="10.0.0.5") / UDP(sport=2222, dport=3333)
p2_icmp = IP(src="10.0.0.5", dst="192.168.1.50") / ICMP(type=3, code=3) / p2_fake_orig
send(p2_icmp, verbose=False)
print("Scenario 2 packet sent.")

# Scenario 3: Temporal Violation (Expected: INCONSISTENT / Temporal Violation)
print("\n[Scenario 3] Generating UDP traffic, waiting >10s, then sending ICMP...")
p3_orig = IP(src="192.168.1.200", dst="10.0.0.2") / UDP(sport=4444, dport=8888)
send(p3_orig, verbose=False)

print("Waiting 11 seconds to exceed EVIDENCE_WINDOW...")
time.sleep(11)

p3_icmp = IP(src="10.0.0.2", dst="192.168.1.200") / ICMP(type=3, code=3) / p3_orig
send(p3_icmp, verbose=False)
print("Scenario 3 packet sent.")

print("\n--- Done ---")
