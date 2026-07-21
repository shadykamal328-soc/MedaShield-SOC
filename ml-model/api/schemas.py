from typing import Dict, List, Optional

from pydantic import BaseModel, ConfigDict


class NetworkLog(BaseModel):
    _time: Optional[str] = None
    src_ip: str = "0.0.0.0"
    dest_ip: str = "0.0.0.0"
    src_port: Optional[float] = 0
    dest_port: Optional[float] = 0
    event_type_num: Optional[float] = 0
    proto_num: Optional[float] = 0
    app_proto_num: Optional[float] = 0
    bytes_total: Optional[float] = 0
    pkts_total: Optional[float] = 0
    flow_age: Optional[float] = 0
    pkts_per_sec: Optional[float] = 0
    bytes_per_sec: Optional[float] = 0
    avg_pkt_size: Optional[float] = 0
    pkt_ratio: Optional[float] = 0
    byte_ratio: Optional[float] = 0
    flow_state_num: Optional[float] = 0
    flow_reason_num: Optional[float] = 0
    tcp_syn: Optional[float] = 0
    tcp_ack: Optional[float] = 0
    tcp_psh: Optional[float] = 0
    tcp_fin: Optional[float] = 0
    tcp_rst: Optional[float] = 0
    is_realtime_rule: Optional[float] = 0
    alert_signature: Optional[str] = ""
    signature: Optional[str] = ""

    model_config = ConfigDict(extra="ignore")


class BatchRequest(BaseModel):
    logs: List[NetworkLog]


class SplunkWebhookRequest(BaseModel):
    sid: str
    search_name: str
    result: dict

    def to_network_log(self) -> dict:
        source = self.result
        return {
            "_time": source.get("_time"),
            "src_ip": source.get("src_ip", "0.0.0.0"),
            "dest_ip": source.get("dest_ip", "0.0.0.0"),
            "src_port": float(source.get("src_port", 0)),
            "dest_port": float(source.get("dest_port", 0)),
            "event_type_num": float(source.get("event_type_num", 0)),
            "proto_num": float(source.get("proto_num", 0)),
            "app_proto_num": float(source.get("app_proto_num", 0)),
            "bytes_total": float(source.get("bytes_total", 0)),
            "pkts_total": float(source.get("pkts_total", 0)),
            "flow_age": float(source.get("flow_age", 0)),
            "pkts_per_sec": float(source.get("pkts_per_sec", 0)),
            "bytes_per_sec": float(source.get("bytes_per_sec", 0)),
            "avg_pkt_size": float(source.get("avg_pkt_size", 0)),
            "pkt_ratio": float(source.get("pkt_ratio", 0)),
            "byte_ratio": float(source.get("byte_ratio", 0)),
            "flow_state_num": float(source.get("flow_state_num", 0)),
            "flow_reason_num": float(source.get("flow_reason_num", 0)),
            "tcp_syn": float(source.get("tcp_syn", 0)),
            "tcp_ack": float(source.get("tcp_ack", 0)),
            "tcp_psh": float(source.get("tcp_psh", 0)),
            "tcp_fin": float(source.get("tcp_fin", 0)),
            "tcp_rst": float(source.get("tcp_rst", 0)),
            "is_realtime_rule": float(source.get("is_realtime_rule", 0)),
            "alert_signature": source.get("alert_signature", source.get("signature", "")),
            "signature": source.get("signature", ""),
        }



class NetworkFeatures(BaseModel):
    pkts_per_sec: float
    bytes_per_sec: float
    avg_pkt_size: float
    tcp_syn: int
    tcp_ack: int


class PredictionResponse(BaseModel):
    status: str
    is_attack: bool
    attack_type: str
    confidence: float
    confidence_score: float
    attack_probability: Optional[float] = None
    normal_probability: Optional[float] = None
    timestamp: str
    request_id: str
    src_ip: str
    dest_ip: str
    network_features: NetworkFeatures
    features_used_by_model: Dict[str, float]
    reason: List[str]


class HealthResponse(BaseModel):
    status: str
    model_loaded: bool
    version: str = "1.1"
