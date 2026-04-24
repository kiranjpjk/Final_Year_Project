import time
from scapy.all import IP, ICMP, send

print("Simulating Covert ICMP Traffic to 8.8.8.8...")

# High entropy payload 
covert_payload = b"ZqT1$9xL_!vM0p*B(A>C]D{E}F+G=H#J@K!L%M^N&O"

for i in range(15):
    # Burst rate timing
    pkt = IP(dst="8.8.8.8", ttl=128 + (i % 3))/ICMP(type=8, id=100)/covert_payload
    send(pkt, verbose=False)
    print(f"Sent packet {i+1}/15")
    time.sleep(0.1) # Fast burst, very periodic

print("Simulation complete. Check the cli_detector.py terminal!")
