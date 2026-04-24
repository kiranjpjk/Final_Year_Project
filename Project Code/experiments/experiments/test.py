#!/usr/bin/env python3

"""
STAR-C2 Interactive Scenario Selector

Allows manual selection of ICMP traffic behaviors
for live demonstration during viva.

Does NOT modify your existing sender/receiver logic.
"""

import random
import time
from scapy.all import IP, ICMP, Raw, send


TARGET_IP = "192.168.1.1"


# ==========================================
# UTILITIES
# ==========================================

def random_payload(size):

    return bytes(random.getrandbits(8) for _ in range(size))


def send_packet(payload, icmp_type=8, ttl=64):

    pkt = (
        IP(dst=TARGET_IP, ttl=ttl)
        / ICMP(type=icmp_type)
        / Raw(load=payload)
    )

    send(pkt, verbose=False)


def pause():

    input("\nPress ENTER to continue...")


# ==========================================
# SCENARIOS
# ==========================================

def normal_communication():

    print("\nRunning Normal Communication...")

    for _ in range(5):

        send_packet(b"hello")

        time.sleep(1)


def periodic_beacon():

    print("\nRunning Periodic Beacon (C2)...")

    for _ in range(10):

        send_packet(b"ping")

        time.sleep(1)


def burst_exfiltration():

    print("\nRunning Burst Exfiltration...")

    for _ in range(30):

        send_packet(b"burst")

        time.sleep(0.05)


def high_entropy_channel():

    print("\nRunning High Entropy Encrypted Channel...")

    for _ in range(15):

        payload = random_payload(128)

        send_packet(payload)

        time.sleep(0.2)


def low_entropy_channel():

    print("\nRunning Low Entropy Repetitive Channel...")

    payload = b"A" * 128

    for _ in range(15):

        send_packet(payload)

        time.sleep(0.2)


def large_payload_transfer():

    print("\nRunning Large Payload Transfer...")

    payload = random_payload(512)

    for _ in range(10):

        send_packet(payload)

        time.sleep(0.5)


def ttl_manipulation():

    print("\nRunning TTL Manipulation...")

    for ttl in [32, 64, 128, 255]:

        payload = random_payload(64)

        send_packet(payload, ttl=ttl)

        time.sleep(0.5)


def silent_type3_channel():

    print("\nRunning Silent Type 3 Channel...")

    for _ in range(10):

        payload = random_payload(100)

        send_packet(payload, icmp_type=3)

        time.sleep(0.3)


def slow_stealth_exfiltration():

    print("\nRunning Slow Stealth Exfiltration...")

    payload = random_payload(80)

    for _ in range(8):

        send_packet(payload)

        time.sleep(3)


def mixed_attack_campaign():

    print("\nRunning Mixed Attack Campaign...")

    burst_exfiltration()

    periodic_beacon()

    high_entropy_channel()


# ==========================================
# MENU
# ==========================================

def show_menu():

    print("""

==============================
 STAR-C2 Interactive Scenarios
==============================

1. Normal Communication (Baseline)

2. Periodic Beacon (Command & Control)

3. Burst Exfiltration

4. High Entropy Encrypted Channel

5. Low Entropy Repetitive Channel

6. Large Payload Transfer

7. TTL Manipulation

8. Silent Type 3 Channel

9. Slow Stealth Exfiltration

10. Mixed Attack Campaign

0. Exit
""")


# ==========================================
# MAIN LOOP
# ==========================================

def main():

    while True:

        show_menu()

        choice = input("Select scenario: ").strip()

        if choice == "1":

            normal_communication()

        elif choice == "2":

            periodic_beacon()

        elif choice == "3":

            burst_exfiltration()

        elif choice == "4":

            high_entropy_channel()

        elif choice == "5":

            low_entropy_channel()

        elif choice == "6":

            large_payload_transfer()

        elif choice == "7":

            ttl_manipulation()

        elif choice == "8":

            silent_type3_channel()

        elif choice == "9":

            slow_stealth_exfiltration()

        elif choice == "10":

            mixed_attack_campaign()

        elif choice == "0":

            print("\nExiting...")

            break

        else:

            print("Invalid selection")

        pause()


if __name__ == "__main__":

    main()