import logging
import os
from typing import Any

import joblib
import numpy as np
import pandas as pd

from pipeline.attack_engine import classify_attack, get_normal_reasons

logger = logging.getLogger("nids.pipeline")

MODEL_PATH = os.path.join(os.path.dirname(__file__), "..", "model", "best_model.pkl")
FEATURE_PATH = os.path.join(os.path.dirname(__file__), "..", "model", "feature_cols.pkl")


class ModelNotReadyError(RuntimeError):
    pass


class PredictionPipelineError(RuntimeError):
    pass


try:
    MODEL = joblib.load(MODEL_PATH)
    FEATURE_COLS = joblib.load(FEATURE_PATH)
    MODEL_LOADED = True
    logger.info("Model loaded successfully from %s", MODEL_PATH)
except Exception:
    MODEL = None
    FEATURE_COLS = []
    MODEL_LOADED = False
    logger.exception("Model load failed from %s", MODEL_PATH)


def safe_float(val: Any, default: float = 0.0) -> float:
    try:
        return float(val)
    except (TypeError, ValueError):
        return default


def _normalize_label(value: Any) -> Any:
    return value.item() if hasattr(value, "item") else value


def _resolve_attack_class(classes: list[Any]) -> Any:
    for label in classes:
        normalized = _normalize_label(label)
        if normalized in (1, True):
            return label
        if isinstance(normalized, str) and normalized.strip().lower() in {
            "1",
            "attack",
            "anomaly",
            "anomalous",
            "intrusion",
            "malicious",
        }:
            return label
    return classes[-1] if classes else 1


def _label_is_attack(label: Any) -> bool:
    normalized = _normalize_label(label)
    if isinstance(normalized, str):
        return normalized.strip().lower() not in {"0", "allow", "benign", "false", "normal"}
    return bool(normalized)


def predict_single(log: dict) -> dict:
    if not MODEL_LOADED or MODEL is None:
        raise ModelNotReadyError("Model is not loaded.")

    try:
        model_features = {column: safe_float(log.get(column, 0.0)) for column in FEATURE_COLS}
        feature_frame = pd.DataFrame([model_features], columns=FEATURE_COLS)

        if not hasattr(MODEL, "predict_proba"):
            raise PredictionPipelineError("Loaded sklearn model does not expose predict_proba().")

        probabilities = np.asarray(MODEL.predict_proba(feature_frame)[0], dtype=float)
        raw_classes = getattr(MODEL, "classes_", np.arange(len(probabilities)))
        classes = [_normalize_label(label) for label in list(raw_classes)]

        if len(probabilities) != len(classes):
            raise PredictionPipelineError("Model classes and probabilities are misaligned.")

        predicted_index = int(np.argmax(probabilities))
        predicted_label = classes[predicted_index]
        attack_class = _normalize_label(_resolve_attack_class(list(raw_classes)))
        probability_map = {classes[index]: float(probabilities[index]) for index in range(len(classes))}

        is_attack = _label_is_attack(predicted_label)
        confidence_score = float(probabilities[predicted_index])
        attack_probability = probability_map.get(attack_class)
        normal_probability = None
        if attack_probability is not None and len(probabilities) == 2:
            normal_probability = max(0.0, 1.0 - attack_probability)

        # 1. First, check if any expert rules or signatures match
        rule_attack_type, rule_reasons, rule_confidence = classify_attack(log)
        
        # If the rule engine identifies a SPECIFIC attack (not just general anomaly), 
        # we consider it a rule match.
        is_rule_match = rule_attack_type not in ("Anomalous Traffic", "Unknown Attack", "Normal Traffic")

        # 2. Get ML model prediction
        is_model_attack = _label_is_attack(predicted_label)
        
        # 3. Final decision: It's an attack if EITHER the model OR a specific rule flags it
        # BUT, if the rule engine EXPLICITLY says it's normal (whitelist), we override
        if rule_attack_type == "Normal Traffic":
            is_attack = False
        else:
            is_attack = is_model_attack or is_rule_match
        
        if is_attack:
            attack_type = rule_attack_type
            reasons = rule_reasons
            
            # Use rule confidence if it's a rule match and higher than model confidence
            # or if it's a specific rule match.
            if is_rule_match and rule_confidence > 0:
                confidence_score = rule_confidence
            
            # If it was only the model that caught it (general anomaly), ensure we state that
            if not is_rule_match and attack_type == "Anomalous Traffic":
                if "Traffic flagged by AI model" not in "".join(reasons):
                    reasons.insert(0, "Traffic flagged by AI model as anomalous")
        else:
            attack_type = "Normal Traffic"
            reasons = rule_reasons if rule_attack_type == "Normal Traffic" else get_normal_reasons(log)


        return {
            "is_attack": is_attack,
            "attack_type": attack_type,
            "confidence": confidence_score,
            "confidence_score": confidence_score,
            "attack_probability": attack_probability,
            "normal_probability": normal_probability,
            "src_ip": str(log.get("src_ip", "0.0.0.0")),
            "dest_ip": str(log.get("dest_ip", "0.0.0.0")),
            "features_used_by_model": model_features,
            "network_features": {
                "pkts_per_sec": safe_float(log.get("pkts_per_sec")),
                "bytes_per_sec": safe_float(log.get("bytes_per_sec")),
                "avg_pkt_size": safe_float(log.get("avg_pkt_size")),
                "tcp_syn": int(safe_float(log.get("tcp_syn"))),
                "tcp_ack": int(safe_float(log.get("tcp_ack"))),
            },
            "reason": reasons,
        }

    except (ModelNotReadyError, PredictionPipelineError):
        raise
    except Exception as exc:
        logger.exception("Prediction error for src=%s dst=%s", log.get("src_ip"), log.get("dest_ip"))
        raise PredictionPipelineError(str(exc)) from exc


def predict_batch_logs(logs: list[dict]) -> list[dict]:
    if not MODEL_LOADED or MODEL is None:
        raise ModelNotReadyError("Model is not loaded.")
        
    try:
        model_features_list = []
        for log in logs:
            model_features_list.append({column: safe_float(log.get(column, 0.0)) for column in FEATURE_COLS})
            
        feature_frame = pd.DataFrame(model_features_list, columns=FEATURE_COLS)
        probabilities = np.asarray(MODEL.predict_proba(feature_frame), dtype=float)
        
        raw_classes = getattr(MODEL, "classes_", np.arange(probabilities.shape[1]))
        classes = [_normalize_label(label) for label in list(raw_classes)]
        
        results = []
        for i, log in enumerate(logs):
            probs = probabilities[i]
            predicted_index = int(np.argmax(probs))
            predicted_label = classes[predicted_index]
            attack_class = _normalize_label(_resolve_attack_class(list(raw_classes)))
            probability_map = {classes[idx]: float(probs[idx]) for idx in range(len(classes))}
            
            is_attack = _label_is_attack(predicted_label)
            confidence_score = float(probs[predicted_index])
            attack_probability = probability_map.get(attack_class)
            normal_probability = None
            if attack_probability is not None and len(probs) == 2:
                normal_probability = max(0.0, 1.0 - attack_probability)
                
            rule_attack_type, rule_reasons, rule_confidence = classify_attack(log)
            is_rule_match = rule_attack_type not in ("Anomalous Traffic", "Unknown Attack", "Normal Traffic")
            is_model_attack = _label_is_attack(predicted_label)
            
            if rule_attack_type == "Normal Traffic":
                is_attack = False
            else:
                is_attack = is_model_attack or is_rule_match
                
            if is_attack:
                attack_type = rule_attack_type
                reasons = list(rule_reasons)
                if is_rule_match and rule_confidence > 0:
                    confidence_score = rule_confidence
                if not is_rule_match and attack_type == "Anomalous Traffic":
                    if "Traffic flagged by AI model" not in "".join(reasons):
                        reasons.insert(0, "Traffic flagged by AI model as anomalous")
            else:
                attack_type = "Normal Traffic"
                reasons = list(rule_reasons) if rule_attack_type == "Normal Traffic" else get_normal_reasons(log)
                
            results.append({
                "is_attack": is_attack,
                "attack_type": attack_type,
                "confidence": confidence_score,
                "confidence_score": confidence_score,
                "attack_probability": attack_probability,
                "normal_probability": normal_probability,
                "src_ip": str(log.get("src_ip", "0.0.0.0")),
                "dest_ip": str(log.get("dest_ip", "0.0.0.0")),
                "features_used_by_model": model_features_list[i],
                "network_features": {
                    "pkts_per_sec": safe_float(log.get("pkts_per_sec")),
                    "bytes_per_sec": safe_float(log.get("bytes_per_sec")),
                    "avg_pkt_size": safe_float(log.get("avg_pkt_size")),
                    "tcp_syn": int(safe_float(log.get("tcp_syn"))),
                    "tcp_ack": int(safe_float(log.get("tcp_ack"))),
                },
                "reason": reasons,
            })
        return results
    except Exception as exc:
        logger.exception("Prediction batch error")
        raise PredictionPipelineError(str(exc)) from exc

