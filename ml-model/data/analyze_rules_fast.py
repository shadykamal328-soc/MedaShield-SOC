import pandas as pd
import numpy as np

df = pd.read_csv(r"d:\Downloads\Final_Project (1)\Final_Project\data\dataset.csv")

# Vectorized classification
df['predicted_attack'] = "Anomalous Traffic"

# Conditions
c_icmp = (df['proto_num'] == 3) & ((df['pkts_per_sec'] >= 1000) | (df['bytes_per_sec'] >= 100000))
c_ntp = (df['proto_num'] == 2) & (df['dest_port'] == 123) & (df['bytes_per_sec'] >= 100000)
c_dns_amp = (df['proto_num'] == 2) & (df['dest_port'] == 53) & (df['bytes_per_sec'] >= 50000) & (df['avg_pkt_size'] >= 200)
c_dns_flood = (df['proto_num'] == 2) & (df['dest_port'] == 53) & (df['bytes_per_sec'] >= 50000) & (df['avg_pkt_size'] < 200)
c_udp_flood = (df['proto_num'] == 2) & (df['pkts_per_sec'] >= 1000)
c_tcp_scan = (df['tcp_syn'] == 1) & (df['tcp_ack'] == 0) & (df['tcp_rst'] == 1) & (df['pkts_per_sec'] >= 1000)
c_syn_flood = (df['proto_num'] == 1) & (df['tcp_syn'] >= 1) & (df['pkts_per_sec'] >= 500)
c_ack_flood = (df['tcp_ack'] == 1) & (df['tcp_syn'] == 0) & (df['pkts_per_sec'] >= 1000)
c_fin_flood = (df['tcp_fin'] == 1) & (df['tcp_syn'] == 0) & (df['tcp_ack'] == 0) & (df['pkts_per_sec'] >= 500)
c_http_get = df['dest_port'].isin([80, 8080, 8000]) & (df['tcp_psh'] == 1) & (df['tcp_ack'] == 1) & (df['bytes_per_sec'] >= 50000)
c_https = (df['dest_port'] == 443) & (df['tcp_psh'] == 1) & (df['tcp_ack'] == 1) & (df['bytes_per_sec'] >= 50000)
c_syslog = (df['dest_port'] == 514) & (df['pkts_per_sec'] >= 500)
c_volumetric = (df['bytes_per_sec'] >= 100000)
c_packet_flood = (df['pkts_per_sec'] >= 1000)

# Apply in order of precedence (if-elif chain equivalent)
# We apply in REVERSE order and let earlier conditions overwrite? No, better to use np.select or apply in order.

# Correct way to mimic if-elif:
conditions = [
    c_icmp, c_ntp, c_dns_amp, c_dns_flood, c_udp_flood, c_tcp_scan, 
    c_syn_flood, c_ack_flood, c_fin_flood, c_http_get, c_https, 
    c_syslog, c_volumetric, c_packet_flood
]
choices = [
    "ICMP Flood", "NTP Amplification", "DNS Amplification", "DNS Flood", "UDP Flood", "TCP SYN Scan",
    "SYN Flood", "ACK Flood", "FIN Flood", "HTTP GET Flood", "HTTPS Flood",
    "Syslog Flood", "Volumetric Attack", "Packet Flood"
]

df['predicted_attack'] = np.select(conditions, choices, default="Anomalous Traffic")

print("Actual Labels in Dataset:")
print(df['attack_type'].value_counts())
print("\nRule-based Classification Results:")
print(df['predicted_attack'].value_counts())

print("\nExamples of traffic classified as Volumetric Attack by rules:")
volumetric = df[df['predicted_attack'] == "Volumetric Attack"]
print(volumetric[['attack_type', 'proto_num', 'pkts_per_sec', 'bytes_per_sec', 'dest_port', 'tcp_syn', 'tcp_ack', 'tcp_psh']].head(20))

# Find rows where attack_type is NOT Volumetric but predicted is
mismatch = df[(df['attack_type'] != "Volumetric Attack") & (df['predicted_attack'] == "Volumetric Attack")]
print("\nTop mismatched types being called 'Volumetric':")
print(mismatch['attack_type'].value_counts())
