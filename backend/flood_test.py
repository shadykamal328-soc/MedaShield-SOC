import requests
import json
import time
import concurrent.futures

API_URL = "http://127.0.0.1:8000"

def send_attack(i):
    payload = {
        "result": {
            "src_ip": f"192.168.2.{i%255}",
            "dst_ip": "10.0.0.5",
            "proto": "TCP",
            "attack_type": "DDoS",
            "confidence_score": 0.95 + (i % 5)*0.01
        }
    }
    try:
        requests.post(f"{API_URL}/splunk-alert", json=payload, timeout=2)
    except:
        pass

def send_bruteforce(i):
    payload = {"result": {"target_user": f"admin{i}", "src_ip": f"10.0.0.{i%255}", "Failed_Logins": 5}}
    try:
        requests.post(f"{API_URL}/login_failure", json=payload, timeout=2)
    except:
        pass

def main():
    print("Starting REALTIME ATTACK FLOOD TEST")
    start = time.time()
    
    with concurrent.futures.ThreadPoolExecutor(max_workers=50) as executor:
        for i in range(1000):
            executor.submit(send_attack, i)
            if i % 10 == 0:
                executor.submit(send_bruteforce, i)
                
    end = time.time()
    print(f"Finished 1000 attacks in {end - start:.2f} seconds.")

if __name__ == '__main__':
    main()
