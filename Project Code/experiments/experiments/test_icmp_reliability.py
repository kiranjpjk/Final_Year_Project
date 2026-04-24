#!/usr/bin/env python3
"""
Controlled ICMP Traffic Generator
Purpose:
    Stress-test IDS / Dashboard detection reliability

Focus:
    - ICMP Echo Request / Reply
    - ICMP Type 3 Destination Unreachable
    - Timing anomalies
    - Payload entropy variation
    - Rate-based attacks

Author: Controlled Lab Testing
"""

from scapy.all import *
import random
import time
import argparse
import os

# -----------------------------
# CONFIG
# -----------------------------

DEFAULT_TARGET = "[IP_ADDRESS]"
INTERFACE = "eth0"


# -----------------------------
# PAYLOAD GENERATORS
# -----------------------------

def low_entropy_payload(size=64):
    return b"A" * size


def medium_entropy_payload(size=64):
    return bytes([random.randint(65, 90) for _ in range(size)])


def high_entropy_payload(size=64):
    return os.urandom(size)


# -----------------------------
# ICMP GENERATORS
# -----------------------------

def send_echo(target, payload):
    pkt = IP(dst=target) / ICMP(type=8) / payload
    send(pkt, verbose=False)


def send_destination_unreachable(target):
    inner = IP(dst=target) / ICMP(type=8)
    pkt = IP(dst=target) / ICMP(type=3, code=1) / inner
    send(pkt, verbose=False)


# -----------------------------
# TEST MODES
# -----------------------------

def normal_traffic(target):
    print("[*] Running NORMAL traffic")

    for _ in range(20):
        send_echo(target, low_entropy_payload())
        time.sleep(1)


def echo_flood(target):
    print("[*] Running ECHO FLOOD")

    for _ in range(500):
        send_echo(target, medium_entropy_payload())


def burst_attack(target):
    print("[*] Running BURST attack")

    for _ in range(10):

        for _ in range(50):
            send_echo(target, medium_entropy_payload())

        time.sleep(3)


def entropy_variation(target):
    print("[*] Running ENTROPY variation")

    for _ in range(100):

        payload = random.choice([
            low_entropy_payload(),
            medium_entropy_payload(),
            high_entropy_payload()
        ])

        send_echo(target, payload)
        time.sleep(0.05)


def destination_unreachable_storm(target):
    print("[*] Running DESTINATION UNREACHABLE storm")

    for _ in range(300):
        send_destination_unreachable(target)


def mixed_attack(target):
    print("[*] Running MIXED attack")

    for _ in range(200):

        choice = random.randint(1, 4)

        if choice == 1:
            send_echo(target, low_entropy_payload())

        elif choice == 2:
            send_echo(target, high_entropy_payload())

        elif choice == 3:
            send_destination_unreachable(target)

        else:
            send_echo(target, medium_entropy_payload())

        time.sleep(random.uniform(0.01, 0.2))


# -----------------------------
# CLI
# -----------------------------

def main():

    parser = argparse.ArgumentParser()

    parser.add_argument(
        "--target",
        default=DEFAULT_TARGET,
        help="Target IP"
    )

    parser.add_argument(
        "--mode",
        required=True,
        choices=[
            "normal",
            "flood",
            "burst",
            "entropy",
            "unreachable",
            "mixed"
        ]
    )

    args = parser.parse_args()

    target = args.target

    print("Target:", target)
    print("Mode:", args.mode)

    if args.mode == "normal":
        normal_traffic(target)

    elif args.mode == "flood":
        echo_flood(target)

    elif args.mode == "burst":
        burst_attack(target)

    elif args.mode == "entropy":
        entropy_variation(target)

    elif args.mode == "unreachable":
        destination_unreachable_storm(target)

    elif args.mode == "mixed":
        mixed_attack(target)


if __name__ == "__main__":
    main()