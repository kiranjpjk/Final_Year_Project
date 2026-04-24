#!/usr/bin/env python3

"""
IDS Scenario Harness

Runs advanced ICMP covert-channel scenarios sequentially
and verifies dashboard detection.

Safe for:
- localhost
- private lab network
"""

import time
import random
import secrets
import requests

from scapy.all import IP, ICMP, Raw, send


# =============================
# CONFIGURATION
# =============================

TARGET = "127.0.0.1"
IDS_URL = "http://127.0.0.1:5000"

WAIT_AFTER_TEST = 4

RESULTS = []


# =============================
# UTILITY
# =============================

def send_packet(payload, ttl=64, icmp_type=8, seq=0):

    pkt = (
        IP(dst=TARGET, ttl=ttl)
        / ICMP(type=icmp_type, id=0x1234, seq=seq)
        / Raw(load=payload)
    )

    send(pkt, verbose=False)


def wait_for_processing():

    time.sleep(WAIT_AFTER_TEST)


def get_alert_count():

    try:

        r = requests.get(
            IDS_URL + "/metrics",
            timeout=3
        )

        if r.status_code == 200:

            data = r.json()

            return data.get(
                "alerts",
                0
            )

    except Exception:

        pass

    return 0


def record(test_name, expected, actual):

    status = "PASS" if actual else "FAIL"

    RESULTS.append({
        "test": test_name,
        "expected": expected,
        "status": status
    })


# =============================
# SCENARIOS
# =============================

def baseline():

    print("\n[TEST] BASELINE")

    for i in range(5):

        send_packet(
            b"normal_ping",
            seq=i
        )

        time.sleep(1)

    wait_for_processing()

    alerts = get_alert_count()

    record(
        "BASELINE",
        "No alert",
        alerts == 0
    )


def periodic():

    print("\n[TEST] PERIODIC")

    for i in range(10):

        send_packet(
            b"periodic",
            seq=i
        )

        time.sleep(1)

    wait_for_processing()

    alerts = get_alert_count()

    record(
        "PERIODIC",
        "Timing alert",
        alerts > 0
    )


def jitter():

    print("\n[TEST] JITTER")

    for i in range(10):

        send_packet(
            b"jitter",
            seq=i
        )

        delay = 1 + random.uniform(-0.3, 0.3)

        time.sleep(delay)

    wait_for_processing()

    alerts = get_alert_count()

    record(
        "JITTER",
        "Timing anomaly",
        alerts > 0
    )


def burst():

    print("\n[TEST] BURST")

    for i in range(40):

        send_packet(
            b"burst",
            seq=i
        )

        time.sleep(0.01)

    wait_for_processing()

    alerts = get_alert_count()

    record(
        "BURST",
        "Burst alert",
        alerts > 0
    )


def high_entropy():

    print("\n[TEST] HIGH ENTROPY")

    for i in range(8):

        payload = secrets.token_bytes(256)

        send_packet(
            payload,
            seq=i
        )

        time.sleep(1)

    wait_for_processing()

    alerts = get_alert_count()

    record(
        "HIGH ENTROPY",
        "Entropy alert",
        alerts > 0
    )


def low_entropy():

    print("\n[TEST] LOW ENTROPY")

    for i in range(8):

        payload = b"A" * 256

        send_packet(
            payload,
            seq=i
        )

        time.sleep(1)

    wait_for_processing()

    alerts = get_alert_count()

    record(
        "LOW ENTROPY",
        "No alert",
        alerts == 0
    )


def large_payload():

    print("\n[TEST] LARGE PAYLOAD")

    payload = secrets.token_bytes(1200)

    for i in range(6):

        send_packet(
            payload,
            seq=i
        )

        time.sleep(1)

    wait_for_processing()

    alerts = get_alert_count()

    record(
        "LARGE PAYLOAD",
        "Capacity alert",
        alerts > 0
    )


def ttl_variance():

    print("\n[TEST] TTL VARIANCE")

    ttls = [1, 2, 4, 8, 16, 32, 64]

    for i, ttl in enumerate(ttls):

        send_packet(
            b"ttl_test",
            ttl=ttl,
            seq=i
        )

        time.sleep(1)

    wait_for_processing()

    alerts = get_alert_count()

    record(
        "TTL VARIANCE",
        "TTL anomaly",
        alerts > 0
    )


def silent_type3():

    print("\n[TEST] TYPE 3 SILENT")

    for i in range(6):

        send_packet(
            b"silent",
            icmp_type=3,
            seq=i
        )

        time.sleep(1)

    wait_for_processing()

    alerts = get_alert_count()

    record(
        "TYPE3",
        "Suspicious flow",
        alerts > 0
    )


def mixed_campaign():

    print("\n[TEST] MIXED CAMPAIGN")

    burst()
    periodic()
    high_entropy()

    alerts = get_alert_count()

    record(
        "MIXED",
        "Multiple alerts",
        alerts > 0
    )


# =============================
# RUNNER
# =============================

def run_all():

    print("\n==============================")
    print(" IDS SCENARIO TEST HARNESS")
    print("==============================")

    baseline()
    periodic()
    jitter()
    burst()
    high_entropy()
    low_entropy()
    large_payload()
    ttl_variance()
    silent_type3()
    mixed_campaign()

    print("\n==============================")
    print(" RESULTS")
    print("==============================")

    for r in RESULTS:

        print(
            f"{r['test']:15} "
            f"{r['status']}"
        )


if __name__ == "__main__":

    run_all()