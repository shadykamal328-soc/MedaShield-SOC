import pandas as pd

def classify_traffic(row):
    proto = row['proto_num']
    pps = row['pkts_per_sec']
    bps = row['bytes_per_sec']
    dest_p = row['dest_port']
    avg_pkt = row['avg_pkt_size']
    syn = row['tcp_syn']
    ack = row['tcp_ack']
    rst = row['tcp_rst']
    psh = row['tcp_psh']
    fin = row['tcp_fin']

    attack_type = "Unknown"
    reasons = []

    if proto == 3 and (pps >= 1000 or bps >= 100000):
        attack_type = "ICMP Flood"
    elif proto == 2 and dest_p == 123 and bps >= 100000:
        attack_type = "NTP Amplification"
    elif proto == 2 and dest_p == 53 and bps >= 50000:
        if avg_pkt >= 200:
            attack_type = "DNS Amplification"
        else:
            attack_type = "DNS Flood"
    elif proto == 2 and pps >= 1000:
        attack_type = "UDP Flood"
    elif syn == 1 and ack == 0 and rst == 1 and pps >= 1000:
        attack_type = "TCP SYN Scan"
    elif proto == 1 and syn >= 1 and pps >= 500:
        attack_type = "SYN Flood"
    elif ack == 1 and syn == 0 and pps >= 1000:
        attack_type = "ACK Flood"
    elif fin == 1 and syn == 0 and ack == 0 and pps >= 500:
        attack_type = "FIN Flood"
    elif dest_p in [80, 8080, 8000] and psh == 1 and ack == 1 and bps >= 50000:
        attack_type = "HTTP GET Flood"
    elif dest_p == 443 and psh == 1 and ack == 1 and bps >= 50000:
        attack_type = "HTTPS Flood"
    elif dest_p == 514 and pps >= 500:
        attack_type = "Syslog Flood"
    elif bps >= 100000:
        attack_type = "Volumetric Attack"
    elif pps >= 1000:
        attack_type = "Packet Flood"
    else:
        attack_type = "Anomalous Traffic"
    
    return attack_type

df = pd.read_csv(r"d:\Downloads\Final_Project (1)\Final_Project\data\dataset.csv")
df['predicted_attack'] = df.apply(classify_traffic, axis=1)

print("Actual Labels in Dataset:")
print(df['attack_type'].value_counts())
print("\nRule-based Classification Results:")
print(df['predicted_attack'].value_counts())

# Analysis of mismatches
print("\nExamples of Volumetric Attack according to rules but different in Dataset:")
volumetric = df[df['predicted_attack'] == "Volumetric Attack"]
print(volumetric[['attack_type', 'proto_num', 'pkts_per_sec', 'bytes_per_sec', 'dest_port', 'tcp_syn', 'tcp_ack', 'tcp_psh']].head(10))
