#!/usr/bin/env python3
"""
icmp_test_suite.py

Lab-only ICMP traffic generator for IDS dashboard testing.

Patterns included:
- normal
- periodic
- jittered_periodic
- burst
- large_payload
- low_entropy
- high_entropy
- ttl_sweep
- mixed_suite

Run as Administrator/root.
"""

import argparse
import ipaddress
import random
import secrets
import sys
import time
from typing import Callable, List

from scapy.all import IP, ICMP, Raw, send, conf

conf.verb = 0


def is_private_or_loopback(target: str) -> bool:
    try:
        ip = ipaddress.ip_address(target)
        return ip.is_private or ip.is_loopback or ip.is_link_local
    except ValueError:
        return False


def guard_target(target: str, allow_public: bool) -> None:
    if allow_public:
        return
    if not is_private_or_loopback(target):
        raise ValueError(
            f"Refusing to send to non-private target '{target}'. "
            f"Use a private IP, loopback, or add --allow-public in a controlled lab."
        )


def build_payload(kind: str, size: int) -> bytes:
    size = max(1, size)

    if kind == "low_entropy":
        return (b"A" * size)

    if kind == "high_entropy":
        return secrets.token_bytes(size)

    if kind == "periodic":
        pattern = b"ICMP-PERIODIC-TEST-"
        return (pattern * (size // len(pattern) + 1))[:size]

    if kind == "large_payload":
        # Safe-ish lab default; increase only in your own isolated network if needed.
        return secrets.token_bytes(size)

    return b"icmp-test"


def send_icmp_packet(
    target: str,
    seq: int,
    payload: bytes,
    ttl: int = 64,
    pkt_id: int = 0x1337
) -> None:
    pkt = (
        IP(dst=target, ttl=ttl)
        / ICMP(type=8, code=0, id=pkt_id, seq=seq)
        / Raw(load=payload)
    )
    send(pkt, verbose=False)


def run_normal(target: str, count: int, interval: float) -> None:
    for i in range(count):
        payload = b"ping-test"
        send_icmp_packet(target, i, payload, ttl=64)
        time.sleep(interval)


def run_periodic(target: str, count: int, interval: float, payload_size: int) -> None:
    payload = build_payload("periodic", payload_size)
    for i in range(count):
        send_icmp_packet(target, i, payload, ttl=64)
        time.sleep(interval)


def run_jittered_periodic(
    target: str,
    count: int,
    interval: float,
    jitter: float,
    payload_size: int
) -> None:
    payload = build_payload("periodic", payload_size)
    for i in range(count):
        send_icmp_packet(target, i, payload, ttl=64)
        sleep_time = max(0.0, interval + random.uniform(-jitter, jitter))
        time.sleep(sleep_time)


def run_burst(target: str, count: int, interval: float, payload_size: int) -> None:
    payload = b"B" * payload_size
    for i in range(count):
        send_icmp_packet(target, i, payload, ttl=64)
        time.sleep(interval)


def run_large_payload(target: str, count: int, interval: float, payload_size: int) -> None:
    payload_size = max(payload_size, 1)
    payload = build_payload("large_payload", payload_size)
    for i in range(count):
        ttl = 64
        send_icmp_packet(target, i, payload, ttl=ttl)
        time.sleep(interval)


def run_low_entropy(target: str, count: int, interval: float, payload_size: int) -> None:
    payload = build_payload("low_entropy", payload_size)
    for i in range(count):
        send_icmp_packet(target, i, payload, ttl=64)
        time.sleep(interval)


def run_high_entropy(target: str, count: int, interval: float, payload_size: int) -> None:
    for i in range(count):
        payload = build_payload("high_entropy", payload_size)
        send_icmp_packet(target, i, payload, ttl=64)
        time.sleep(interval)


def run_ttl_sweep(target: str, count: int, interval: float, payload_size: int) -> None:
    payload = b"ttl-sweep"
    ttl_values = [1, 2, 4, 8, 16, 32, 64, 128, 255]
    for i in range(count):
        ttl = ttl_values[i % len(ttl_values)]
        send_icmp_packet(target, i, payload[:payload_size], ttl=ttl)
        time.sleep(interval)


def run_mixed_suite(target: str, args: argparse.Namespace) -> None:
    print("[*] Running mixed suite...")

    print("  - normal")
    run_normal(target, max(5, args.count // 10), args.interval)

    print("  - periodic")
    run_periodic(target, max(5, args.count // 10), args.interval, args.payload_size)

    print("  - jittered periodic")
    run_jittered_periodic(
        target,
        max(5, args.count // 10),
        args.interval,
        args.jitter,
        args.payload_size,
    )

    print("  - burst")
    run_burst(target, max(10, args.count // 5), max(0.001, args.interval / 10), args.payload_size)

    print("  - low entropy")
    run_low_entropy(target, max(5, args.count // 10), args.interval, args.payload_size)

    print("  - high entropy")
    run_high_entropy(target, max(5, args.count // 10), args.interval, args.payload_size)

    print("  - ttl sweep")
    run_ttl_sweep(target, max(9, args.count // 10), args.interval, args.payload_size)

    print("  - large payload")
    run_large_payload(target, max(5, args.count // 10), args.interval, args.payload_size)


def parse_args() -> argparse.Namespace:
    parser = argparse.ArgumentParser(description="Lab-only ICMP IDS test traffic generator")
    parser.add_argument("--target", required=True, help="Target IP, preferably localhost or private lab IP")
    parser.add_argument(
        "--mode",
        required=True,
        choices=[
            "normal",
            "periodic",
            "jittered_periodic",
            "burst",
            "large_payload",
            "low_entropy",
            "high_entropy",
            "ttl_sweep",
            "mixed_suite",
        ],
        help="Traffic pattern to send",
    )
    parser.add_argument("--count", type=int, default=20, help="Number of packets to send")
    parser.add_argument("--interval", type=float, default=1.0, help="Base interval between packets in seconds")
    parser.add_argument("--jitter", type=float, default=0.25, help="Jitter range for jittered_periodic")
    parser.add_argument("--payload-size", type=int, default=64, help="Payload size in bytes")
    parser.add_argument("--allow-public", action="store_true", help="Allow non-private targets in a controlled lab")
    return parser.parse_args()


def main() -> int:
    args = parse_args()

    try:
        guard_target(args.target, args.allow_public)
    except ValueError as e:
        print(f"[ERROR] {e}")
        return 1

    if args.count <= 0:
        print("[ERROR] --count must be greater than 0")
        return 1

    print("==================================================")
    print(" ICMP IDS TEST TRAFFIC GENERATOR")
    print("==================================================")
    print(f"Target: {args.target}")
    print(f"Mode: {args.mode}")
    print(f"Count: {args.count}")
    print(f"Interval: {args.interval}")
    print(f"Payload size: {args.payload_size} bytes")
    print()

    if args.mode == "normal":
        run_normal(args.target, args.count, args.interval)

    elif args.mode == "periodic":
        run_periodic(args.target, args.count, args.interval, args.payload_size)

    elif args.mode == "jittered_periodic":
        run_jittered_periodic(
            args.target,
            args.count,
            args.interval,
            args.jitter,
            args.payload_size,
        )

    elif args.mode == "burst":
        # Very short interval, but still controlled.
        run_burst(args.target, args.count, max(0.001, args.interval), args.payload_size)

    elif args.mode == "large_payload":
        run_large_payload(args.target, args.count, args.interval, args.payload_size)

    elif args.mode == "low_entropy":
        run_low_entropy(args.target, args.count, args.interval, args.payload_size)

    elif args.mode == "high_entropy":
        run_high_entropy(args.target, args.count, args.interval, args.payload_size)

    elif args.mode == "ttl_sweep":
        run_ttl_sweep(args.target, args.count, args.interval, args.payload_size)

    elif args.mode == "mixed_suite":
        run_mixed_suite(args.target, args)

    print("\n[OK] Traffic generation completed.")
    return 0


if __name__ == "__main__":
    sys.exit(main())