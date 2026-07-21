import requests
import json
import asyncio
import websockets
import time

API_URL = "http://127.0.0.1:8000"
WS_URL = "ws://127.0.0.1:8000/ws/alerts?dash_session=validation"

def check_splunk_alert():
    payload = {
        "result": {
            "src_ip": "192.168.1.100",
            "dst_ip": "10.0.0.5",
            "proto": "TCP",
            "attack_type": "DDoS",
            "confidence_score": 0.95
        }
    }
    resp = requests.post(f"{API_URL}/splunk-alert", json=payload)
    print("Splunk Alert:", resp.status_code, resp.json() if resp.ok else resp.text)
    return resp.ok

def check_predict():
    payload = {
        "src_ip": "192.168.1.101",
        "dest_ip": "10.0.0.6",
        "proto": "UDP",
        "bytes_total": 500,
        "pkts_total": 5
    }
    resp = requests.post(f"{API_URL}/predict", json=payload)
    print("Predict:", resp.status_code, resp.json() if resp.ok else resp.text)
    return resp.ok

def check_predict_batch():
    payload = {
        "logs": [
            {"src_ip": "192.168.1.102"},
            {"src_ip": "192.168.1.103"}
        ]
    }
    resp = requests.post(f"{API_URL}/predict_batch", json=payload)
    print("Predict Batch:", resp.status_code, resp.json() if resp.ok else resp.text)
    return resp.ok

def check_user_login():
    payload = {"result": {"user": "admin", "src_ip": "10.0.0.1", "host": "srv1"}}
    resp = requests.post(f"{API_URL}/user_login", json=payload)
    print("User Login:", resp.status_code, resp.json() if resp.ok else resp.text)
    return resp.ok

def check_login_failure():
    payload = {"result": {"target_user": "admin", "src_ip": "10.0.0.2", "Failed_Logins": 5}}
    resp = requests.post(f"{API_URL}/login_failure", json=payload)
    print("Login Failure:", resp.status_code, resp.json() if resp.ok else resp.text)
    return resp.ok

async def check_websocket():
    try:
        async with websockets.connect(WS_URL, open_timeout=5, close_timeout=1) as ws:
            print("WebSocket Connected!")
            # Wait a bit to receive a message if available
            try:
                msg = await asyncio.wait_for(ws.recv(), timeout=2.0)
                print("WS Received msg length:", len(msg))
            except asyncio.TimeoutError:
                print("WS timeout, no msg received (normal if no traffic)")
            return True
    except Exception as e:
        print("WebSocket Error:", e)
        return False

def main():
    print("Waiting for API health...")
    for _ in range(30):
        try:
            if requests.get(f"{API_URL}/health/live").ok:
                break
        except:
            pass
        time.sleep(2)
        
    print("\n--- Validating Endpoints ---")
    check_splunk_alert()
    check_predict()
    check_predict_batch()
    check_user_login()
    check_login_failure()
    
    print("\n--- Validating WebSocket ---")
    asyncio.run(check_websocket())

if __name__ == "__main__":
    main()
