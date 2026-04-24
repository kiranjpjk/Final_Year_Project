import time
import csv
import os
from traffic_generator import generate_test_traffic
from metrics_collector import collect_metrics, start_monitoring
from evaluation_engine import evaluate_results

# Define exactly the recommended SOC test suite (Step 10)
TEST_SUITE = [
    "baseline",
    "normal",
    "covert",
    "burst",
    "slow_covert",
    "packet_loss"
]

LOG_FILE = "ids_automated_test_results.csv"

def initialize_log():
    """Created the CSV header if it doesn't exist."""
    if not os.path.exists(LOG_FILE):
        with open(LOG_FILE, 'w', newline='') as f:
            writer = csv.writer(f)
            writer.writerow(["Timestamp", "TestCase", "Result", "Alerts", "Sent", "Received", "Lost", "Note"])

def log_to_csv(test_case, result, metrics, note):
    """Appends test results to the local audit trail."""
    with open(LOG_FILE, 'a', newline='') as f:
        writer = csv.writer(f)
        writer.writerow([
            time.strftime("%Y-%m-%d %H:%M:%S"),
            test_case,
            result,
            metrics.get("alerts", 0),
            metrics.get("sent", 0),
            metrics.get("received", 0),
            metrics.get("lost", 0),
            note
        ])

def run_automated_suite():
    print("\n" + "="*50)
    print(" ANTI-GRAVITY IDS: AUTOMATED TEST CONTROLLER")
    print("="*50)
    
    initialize_log()
    
    for test_case in TEST_SUITE:
        print(f"\n[PHASE] Processing Test: {test_case.upper()}")
        
        # 1. Reset and Start Monitoring
        if not start_monitoring():
            print("[CRITICAL] Cannot contact IDS. Aborting suite.")
            return

        # 2. Inject Traffic
        generate_test_traffic(test_case)
        
        # 3. Wait for pipeline throughput
        print("[*] Waiting 5s for analytics pipeline completion...")
        time.sleep(5)
        
        # 4. Collect & Evaluate
        metrics = collect_metrics()
        status, note = evaluate_results(test_case, metrics)
        
        # 5. Output Result
        color = "\033[92m" if status == "PASS" else "\033[91m"
        reset = "\033[0m"
        print(f"[{color}{status}{reset}] {note}")
        
        # 6. Record to Audit Log
        log_to_csv(test_case, status, metrics, note)

    print("\n" + "="*50)
    print(f" TEST SUITE COMPLETE. Results saved to {LOG_FILE}")
    print("="*50 + "\n")

if __name__ == "__main__":
    run_automated_suite()
