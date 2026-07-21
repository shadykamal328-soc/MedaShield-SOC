import pandas as pd
df = pd.read_csv(r"d:\Downloads\Final_Project (1)\Final_Project\data\dataset.csv", nrows=100000)
print("Flag counts in first 100k rows:")
for col in ['tcp_syn', 'tcp_ack', 'tcp_psh', 'tcp_fin', 'tcp_rst']:
    print(f"{col}: {df[col].value_counts().to_dict()}")

print("\nRows where attack_type is 'HTTP GET Flood':")
http = df[df['attack_type'] == 'HTTP GET Flood']
print(http[['tcp_psh', 'tcp_ack', 'bytes_per_sec']].head(5))
