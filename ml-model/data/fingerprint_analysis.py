import pandas as pd
import numpy as np

# Load a larger sample to be sure (500k rows)
df = pd.read_csv(r"d:\Downloads\Final_Project (1)\Final_Project\data\dataset.csv", nrows=500000)

attack_types = df['attack_type'].unique()
print(f"Unique Attack Types: {attack_types}\n")

analysis_results = []

for attack in attack_types:
    subset = df[df['attack_type'] == attack]
    
    # Statistical summary for each attack type
    stats = {
        'attack': attack,
        'count': len(subset),
        'proto_mode': subset['proto_num'].mode().iloc[0] if not subset.empty else None,
        'dest_port_mode': subset['dest_port'].mode().iloc[0] if not subset.empty else None,
        'avg_pps': subset['pkts_per_sec'].mean(),
        'min_pps': subset['pkts_per_sec'].min(),
        'avg_bps': subset['bytes_per_sec'].mean(),
        'min_bps': subset['bytes_per_sec'].min(),
        'avg_pkt_size': subset['avg_pkt_size'].mean(),
        'syn_rate': subset['tcp_syn'].mean(),
        'ack_rate': subset['tcp_ack'].mean(),
        'psh_rate': subset['tcp_psh'].mean(),
        'fin_rate': subset['tcp_fin'].mean(),
        'rst_rate': subset['tcp_rst'].mean(),
    }
    analysis_results.append(stats)

stats_df = pd.DataFrame(analysis_results)
print(stats_df.to_string())

# Also check for 'Normal' or 'Benign' traffic labels (like 'Y/N' or similar)
# Based on previous output, 'Y/N' seems to be the label for benign traffic.
