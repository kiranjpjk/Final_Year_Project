
from flask import Flask, render_template, jsonify
from flask_socketio import SocketIO, emit
from scapy.all import sniff, IP, ICMP, conf
import threading
import time
import json
import logging

# Configure logging
logging.basicConfig(level=logging.INFO, format='%(asctime)s - %(levelname)s - %(message)s')
logger = logging.getLogger(__name__)

app = Flask(__name__, static_folder='.', static_url_path='')
app.config['SECRET_KEY'] = 'secret!'
socketio = SocketIO(app, cors_allowed_origins='*', async_mode='threading')

# Global control flags
is_sniffing = False
sniffer_thread = None
stop_sniffer = threading.Event()

def packet_callback(packet):
    """
    Callback function to process captured packets.
    Extracts relevant fields and emits them to the frontend.
    """
    if not stop_sniffer.is_set() and IP in packet and ICMP in packet:
        try:
            # Extract basic fields
            src_ip = packet[IP].src
            dst_ip = packet[IP].dst
            icmp_type = packet[ICMP].type
            icmp_code = packet[ICMP].code
            packet_size = len(packet)
            timestamp = time.strftime('%H:%M:%S', time.localtime())
            
            # Determine packet info/description
            type_desc = ""
            if icmp_type == 0:
                type_desc = "Echo Reply"
            elif icmp_type == 8:
                type_desc = "Echo Request"
            elif icmp_type == 3:
                type_desc = f"Dest Unreachable (Code {icmp_code})"
            else:
                type_desc = f"Type {icmp_type} Code {icmp_code}"

            packet_data = {
                'timestamp': timestamp,
                'src': src_ip,
                'dst': dst_ip,
                'type': icmp_type,
                'size': packet_size,
                'info': type_desc
            }

            # Emit to all connected clients
            socketio.emit('new_packet', packet_data)
            
        except Exception as e:
            logger.error(f"Error processing packet: {e}")

def start_sniffing():
    """
    Starts the Scapy sniffer in a loop.
    """
    global is_sniffing
    logger.info("Sniffer thread started.")
    
    # Use iface=None to let Scapy pick the default interface, or specify if needed.
    # On Windows, it might be tricky to get the right iface name automatically.
    # conf.iface = "Wi-Fi" # Uncomment and set if needed
    
    try:
        # filter="icmp" checks for ICMP packets at the kernel level if possible
        sniff(filter="icmp", prn=packet_callback, store=0, stop_filter=lambda x: stop_sniffer.is_set())
    except Exception as e:
        logger.error(f"Sniffer error: {e}")
        socketio.emit('sniffer_error', {'message': str(e)})
    finally:
        is_sniffing = False
        logger.info("Sniffer thread stopped.")
        socketio.emit('sniffer_status', {'active': False})

@app.route('/')
def index():
    return app.send_static_file('frontend/index.html')

@app.route('/js/<path:path>')
def serve_js(path):
    return app.send_static_file(f'frontend/js/{path}')

@app.route('/css/<path:path>')
def serve_css(path):
    return app.send_static_file(f'frontend/css/{path}')

@app.route('/interfaces')
def get_interfaces():
    try:
        from scapy.all import get_if_list
        interfaces = get_if_list()
        return jsonify({'interfaces': interfaces})
    except Exception as e:
        logger.error(f"Error getting interfaces: {e}")
        return jsonify({'interfaces': [], 'error': str(e)})

@socketio.on('start_sniffing')
def handle_start_sniffing(data=None):
    logger.info(f"START_SNIFFING event received with data: {data}")
    print(f"DEBUG: Start sniffing event received with data: {data}")
    global is_sniffing, sniffer_thread
    if not is_sniffing:
        logger.info("Starting sniffer thread...")
        is_sniffing = True
        stop_sniffer.clear()
        sniffer_thread = threading.Thread(target=start_sniffing)
        sniffer_thread.daemon = True
        sniffer_thread.start()
        emit('sniffer_status', {'active': True}, broadcast=True)
        logger.info("Sniffing started - thread launched.")
    else:
        logger.info("Sniffing already active, ignoring start request.")

@socketio.on('stop_sniffing')
def handle_stop_sniffing():
    logger.info("STOP_SNIFFING event received")
    print("DEBUG: Stop sniffing event received")
    global is_sniffing
    if is_sniffing:
        logger.info("Stopping sniffer...")
        stop_sniffer.set()
        is_sniffing = False
        emit('sniffer_status', {'active': False}, broadcast=True)
        logger.info("Sniffing stopped.")
    else:
        logger.info("Sniffing not active, ignoring stop request.")

if __name__ == '__main__':
    logger.info("Starting Flask-SocketIO server...")
    # host='0.0.0.0' allows access from other machines, but '127.0.0.1' is safer for logic
    app.run(host='127.0.0.1', port=5000, threaded=True)