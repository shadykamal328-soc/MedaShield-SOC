from pipeline.attack_engine import classify_attack

test_cases = [
    # 1. SYN Flood (High pps, small size, many packets)
    {"name": "SYN Flood", "features": {"proto_num": 1, "pkts_per_sec": 3000, "avg_pkt_size": 57.2, "pkts_total": 500, "tcp_syn": 1}},
    
    # 2. ICMP Flood (High pps, proto 3)
    {"name": "ICMP Flood", "features": {"proto_num": 3, "pkts_per_sec": 2000, "avg_pkt_size": 56.5}},
    
    # 3. TCP SYN Scan (High pps but few packets per flow)
    {"name": "TCP SYN Scan", "features": {"proto_num": 1, "pkts_per_sec": 2000, "avg_pkt_size": 57.0, "pkts_total": 2, "tcp_syn": 1}},
    
    # 4. TCP Connect Scan (Size 64, not port 80)
    {"name": "TCP Connect Scan", "features": {"proto_num": 1, "pkts_per_sec": 1500, "avg_pkt_size": 64.0, "pkts_total": 2, "dest_port": 22, "tcp_syn": 1}},
    
    # 5. NULL Flood (No flags, specific pps)
    {"name": "NULL Flood", "features": {"proto_num": 1, "pkts_per_sec": 1500, "avg_pkt_size": 57.1, "dest_port": 80, "flow_state_num": 3}},
    
    # 6. UDP Flood (High pps, proto 2)
    {"name": "UDP Flood", "features": {"proto_num": 2, "pkts_per_sec": 5000, "avg_pkt_size": 60.0}},
    
    # 8. HTTP GET Flood (High pps, port 80, size 64, many packets)
    {"name": "HTTP GET Flood", "features": {"proto_num": 1, "pkts_per_sec": 2000, "avg_pkt_size": 64.1, "pkts_total": 1000, "dest_port": 80, "tcp_syn": 1}},
    
    # 9. Service/OS Detection Scan (Size 58.2 or pkts > 2)
    {"name": "Service/OS Detection Scan", "features": {"proto_num": 1, "pkts_per_sec": 1500, "avg_pkt_size": 58.2, "pkts_total": 5, "tcp_syn": 1}},
    
    # 10. Slowloris (Low/Med pps, port 80, size 64, few packets)
    {"name": "Slowloris", "features": {"proto_num": 1, "pkts_per_sec": 500, "avg_pkt_size": 64.2, "pkts_total": 2, "dest_port": 80, "tcp_syn": 1}},
    
    # Abnormal Attack (Unknown pattern)
    {"name": "Abnormal Attack", "features": {"proto_num": 1, "pkts_per_sec": 2000, "avg_pkt_size": 120.0, "pkts_total": 100, "tcp_syn": 0}}
]

print(f"{'Test Case':<30} | {'Predicted':<30} | {'Conf':<6}")
print("-" * 75)
for tc in test_cases:
    pred, reasons, conf = classify_attack(tc["features"])
    print(f"{tc['name']:<30} | {pred:<30} | {conf:.3f}")
