import requests
import time

SERVER_URL = "http://127.0.0.1:5000"

def collect_metrics():
    """Fetches real-time metrics from the IDS server."""
    print("[*] Collecting runtime metrics from IDS server...")
    try:
        t_limit = 30
        response = requests.get(f"{SERVER_URL}/metrics", timeout=t_limit)
        if response.status_code == 200:
            return response.json()
        print(f"[!] Server returned status {response.status_code}")
    except requests.exceptions.RequestException as e:
        print(f"[!] Connection failed: {str(e)}")
        
    return {
        "alerts": 0,
        "sent": 0,
        "received": 0,
        "lost": 0,
        "true_positives": 0,
        "false_positives": 0
    }

def wait_for_server():
    """Retries connection to IDS server 10 times with 1s delays (Step 11)."""
    print("[*] Waiting for IDS server...")
    for i in range(10):
        try:
            response = requests.get(f"{SERVER_URL}/metrics", timeout=2)
            if response.status_code == 200:
                print("[OK] IDS server reachable and ready.")
                return True
            else:
                print(f"[!] Server responded with status: {response.status_code}")
        except:
            time.sleep(1)
            
    print("[!] Server not reachable after 10 attempts.")
    return False

def start_monitoring():
    """Ensures the IDS is ready and starts with a clean slate (Step 7)."""
    if not wait_for_server():
        return False
        
    print("[*] Preparing IDS environment for test session...")
    try:
        t_limit = 30
        # 1. Reset
        requests.get(f"{SERVER_URL}/reset_stats", timeout=t_limit)
        # 2. Start Sniffer (Loopback for automation)
        requests.get(f"{SERVER_URL}/start_sniffer", timeout=t_limit)
        print("[OK] IDS environment reset and sniffer active.")
        return True
    except Exception as e:
        print(f"[ERROR] Connection failed during monitoring start: {str(e)}")
        return False

