import socketio
import time
import subprocess
import threading
from scapy.all import get_if_list

sio = socketio.Client()

@sio.event
def connect():
    print("[INTEGRATION] Connected to server.")
    
    # We will pick the first interface (or None)
    interfaces = get_if_list()
    target_interface = None
    # Just try starting without explicit interface if needed, or use the loopback
    sio.emit('start_sniffing', {'interface': target_interface})
    print("[INTEGRATION] Emitted start_sniffing.")

@sio.event
def sniffer_status(data):
    print(f"[INTEGRATION] Sniffer status: {data}")
    if data.get('active'):
        print("[INTEGRATION] Sniffer is active! Sending ICMP Pings...")
        # Ping 8.8.8.8 to generate some ICMP traffic
        def ping_worker():
            try:
                subprocess.run(["ping", "-n", "4", "8.8.8.8"], stdout=subprocess.DEVNULL)
            except Exception as e:
                print(f"[INTEGRATION] Ping failed: {e}")
        threading.Thread(target=ping_worker).start()

if __name__ == '__main__':
    try:
        sio.connect('http://127.0.0.1:5000')
        print("[INTEGRATION] Waiting for 10 seconds for traffic to be parsed by server...")
        time.sleep(10)
        sio.emit('stop_sniffing')
        print("[INTEGRATION] Emitted stop_sniffing.")
        time.sleep(1)
        sio.disconnect()
    except Exception as e:
        print(f"[INTEGRATION] Connection failed: {e}")
