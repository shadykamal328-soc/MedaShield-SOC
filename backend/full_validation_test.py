import asyncio
import websockets
import requests
import time
import json
import statistics
import threading

API_URL = "http://127.0.0.1:8000"
WS_URL = "ws://127.0.0.1:8000/ws/alerts?dash_session=qa-validation"

latencies_api = []
latencies_ws = []
dropped_events = 0
events_sent = {}
events_received = set()
stop_listener = False

async def ws_loop():
    try:
        async with websockets.connect(WS_URL, timeout=5) as ws:
            print("Connected to WebSocket for validation.")
            while not stop_listener:
                try:
                    msg = await asyncio.wait_for(ws.recv(), timeout=1.0)
                    data = json.loads(msg)
                    receive_time = time.time()
                    
                    if data.get('type') == 'snapshot' or 'events' in data:
                        events = data.get('events', [])
                        for e in events:
                            src_ip = e.get('src_ip')
                            if src_ip in events_sent and src_ip not in events_received:
                                send_time = events_sent[src_ip]
                                latency = receive_time - send_time
                                latencies_ws.append(latency)
                                events_received.add(src_ip)
                except asyncio.TimeoutError:
                    continue
    except Exception as e:
        print("WebSocket listener stopped:", e)

def listen_ws():
    asyncio.run(ws_loop())

def send_traffic():
    print("Starting Phase 1: Mixed Traffic Injection")
    for i in range(50):
        ip = f"192.168.10.{i}"
        payload = {
            "result": {
                "src_ip": ip,
                "dst_ip": "10.0.0.5",
                "proto": "TCP",
                "attack_type": "Brute Force" if i % 2 == 0 else "DDoS",
                "confidence_score": 0.95
            }
        }
        start_api = time.time()
        events_sent[ip] = start_api
        try:
            requests.post(f"{API_URL}/splunk-alert", json=payload, timeout=2)
            latencies_api.append(time.time() - start_api)
        except Exception:
            pass
        time.sleep(0.05)
        
    for i in range(20):
        ip = f"10.0.0.{i}"
        payload = {"result": {"user": "admin", "src_ip": ip, "host": "srv1"}}
        start_api = time.time()
        events_sent[ip] = start_api
        try:
            requests.post(f"{API_URL}/user_login", json=payload, timeout=2)
            latencies_api.append(time.time() - start_api)
        except Exception:
            pass
        time.sleep(0.05)
        
    print("Traffic injection complete. Waiting for WS sync...")

def main():
    global stop_listener
    t = threading.Thread(target=listen_ws)
    t.start()
    
    time.sleep(1) # wait for connect
    send_traffic()
    time.sleep(5) # wait for sync
    
    stop_listener = True
    t.join(timeout=2)
    
    print("\n--- VALIDATION RESULTS ---")
    print(f"Total API Requests Sent: {len(events_sent)}")
    if latencies_api:
        print(f"Average API Latency: {statistics.mean(latencies_api):.4f} sec")
        print(f"Max API Latency: {max(latencies_api):.4f} sec")
    
    print(f"Events Captured by WS: {len(events_received)}")
    if latencies_ws:
        print(f"Average WS Delivery Latency: {statistics.mean(latencies_ws):.4f} sec")
        print(f"Max WS Delivery Latency: {max(latencies_ws):.4f} sec")
    
    missing = len(events_sent) - len(events_received)
    print(f"Dropped/Unmatched Events: {missing}")

if __name__ == '__main__':
    main()
