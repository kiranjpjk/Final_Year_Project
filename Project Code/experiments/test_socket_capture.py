import socketio
import time
import sys

sio = socketio.Client()
capture_status = False
packets = 0

@sio.event
def connect():
    print("[TEST] Connected to server")
    print("[TEST] Emitting start_sniffing...")
    # Let's use the loopback interface or None
    sio.emit('start_sniffing', {'interface': '\\Device\\NPF_Loopback'})

@sio.event
def sniffer_status(data):
    global capture_status
    capture_status = data.get('active', False)
    print(f"[TEST] Sniffer Status Update: {data}")

@sio.event
def new_packet(data):
    global packets
    packets += 1
    if packets % 10 == 0:
        print(f"[TEST] Received 10 packets. Total so far: {packets}")

@sio.event
def disconnect():
    print("[TEST] Disconnected from server")

if __name__ == '__main__':
    try:
        sio.connect('http://127.0.0.1:5000')
        print("[TEST] Waiting 3 seconds for packets...")
        time.sleep(3)
        print("[TEST] Emitting stop_sniffing...")
        sio.emit('stop_sniffing')
        print("[TEST] Waiting 2 seconds to verify it stopped...")
        
        # Let the sniffer stop and flush queues
        time.sleep(1)
        packets = 0 # reset counter 
        print(f"[TEST] Counter reset. Waiting 3 more seconds...")
        time.sleep(3)
        
        p_count_after = packets
        print(f"[TEST] Packets received during the deep sleep phase: {p_count_after}")
        if p_count_after == 0:
            print("[TEST] Success: Capture was stopped successfully.")
        else:
            print("[TEST] Failure: Captured packets continued after stop_sniffing.")
            
        sio.disconnect()
    except Exception as e:
        print(f"[TEST] Connection failed: {e}")
