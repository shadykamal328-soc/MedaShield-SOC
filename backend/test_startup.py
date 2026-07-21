import subprocess
import time

def run_test():
    success_count = 0
    
    # First, make sure it's stopped
    subprocess.run(["python", "system_launcher.py", "stop"], check=False)
    time.sleep(2)
    
    for i in range(10):
        print(f"\n--- Startup Iteration {i+1}/10 ---")
        try:
            res = subprocess.run(["python", "system_launcher.py", "start"], capture_output=True, text=True, timeout=150)
            if "System ready:" in res.stdout:
                success_count += 1
                print("Iteration SUCCESS")
            else:
                print("Iteration FAILED. Output:")
                print(res.stdout[-500:])
        except subprocess.TimeoutExpired:
            print("Iteration TIMEOUT")
            
        subprocess.run(["python", "system_launcher.py", "stop"], check=False, capture_output=True)
        time.sleep(2)
        
    print(f"\nStartup Stability Test: {success_count}/10 successful starts.")

if __name__ == '__main__':
    run_test()
