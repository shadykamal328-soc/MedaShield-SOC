"""
Manual sample-log streaming client.
Run: python client/streaming_client.py --allow-sample-stream
"""

import argparse
import os
import sys
import time

import requests

API_URL = os.getenv("NIDS_API_URL", "http://localhost:8000/predict")
CSV_PATH = os.path.join(os.path.dirname(__file__), "..", "data", "logs.csv")
DELAY = 0.5
ENABLE_SAMPLE_STREAM = os.getenv("SENTRAIQ_ENABLE_SAMPLE_STREAM", "").strip().lower() in {"1", "true", "yes"}


def send_log(row: dict):
    payload = {
        "_time": str(row.get("_time", "")),
        "src_ip": str(row.get("src_ip", "0.0.0.0")),
        "dest_ip": str(row.get("dest_ip", "0.0.0.0")),
        "src_port": row.get("src_port", 0),
        "dest_port": row.get("dest_port", 0),
        "event_type_num": row.get("event_type_num", 0),
        "proto_num": row.get("proto_num", 0),
        "app_proto_num": row.get("app_proto_num", 0),
        "bytes_total": row.get("bytes_total", 0),
        "pkts_total": row.get("pkts_total", 0),
        "flow_age": row.get("flow_age", 0),
        "pkts_per_sec": row.get("pkts_per_sec", 0),
        "bytes_per_sec": row.get("bytes_per_sec", 0),
        "avg_pkt_size": row.get("avg_pkt_size", 0),
        "pkt_ratio": row.get("pkt_ratio", 0),
        "byte_ratio": row.get("byte_ratio", 0),
        "flow_state_num": row.get("flow_state_num", 0),
        "flow_reason_num": row.get("flow_reason_num", 0),
        "tcp_syn": row.get("tcp_syn", 0),
        "tcp_ack": row.get("tcp_ack", 0),
        "tcp_psh": row.get("tcp_psh", 0),
        "tcp_fin": row.get("tcp_fin", 0),
        "tcp_rst": row.get("tcp_rst", 0),
        "is_realtime_rule": row.get("is_realtime_rule", 0),
    }

    try:
        response = requests.post(API_URL, json=payload, timeout=5)
        result = response.json()
        is_attack = result.get("is_attack")
        if is_attack is None:
            is_attack = result.get("status") == "attack"
        confidence = result.get("confidence_score", result.get("confidence", 0.0))
        label = "ATTACK" if is_attack else "Normal"
        print(
            f"{label:<7} | {result.get('attack_type', 'Unknown'):<25} | "
            f"conf={confidence:.2f} | {payload['src_ip']} -> {payload['dest_ip']}"
        )
    except requests.exceptions.ConnectionError:
        print("API is not running. Start it with: uvicorn api.main:app --reload")
        sys.exit(1)
    except Exception as exc:
        print(f"Error: {exc}")


def main():
    parser = argparse.ArgumentParser(description="Stream sample SOC logs into the API for explicit local validation only.")
    parser.add_argument(
        "--allow-sample-stream",
        action="store_true",
        help="Explicitly allow this process to inject bundled sample logs into the configured API.",
    )
    args = parser.parse_args()

    if not (args.allow_sample_stream or ENABLE_SAMPLE_STREAM):
        print(
            "Sample streaming is disabled by default. "
            "Use --allow-sample-stream or SENTRAIQ_ENABLE_SAMPLE_STREAM=1 for local validation."
        )
        return

    import pandas as pd

    print(f"Loading: {CSV_PATH}")
    dataframe = pd.read_csv(CSV_PATH)

    for column in dataframe.columns:
        if column not in ("_time", "src_ip", "dest_ip"):
            dataframe[column] = pd.to_numeric(dataframe[column], errors="coerce").fillna(0)

    print(f"Loaded {len(dataframe):,} logs and sending them to the API...")
    print("-" * 65)

    while True:
        for _, row in dataframe.iterrows():
            send_log(row.to_dict())
            time.sleep(DELAY)
        print("\nLoop complete. Restarting...\n")


if __name__ == "__main__":
    main()
