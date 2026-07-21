import logging
import os
import sys
import time
import uuid
from typing import Any, Iterable, List

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from fastapi import FastAPI, Request, status
from fastapi.exceptions import RequestValidationError
from fastapi.middleware.cors import CORSMiddleware
from fastapi.responses import JSONResponse

from api.schemas import BatchRequest, HealthResponse, NetworkLog, PredictionResponse, SplunkWebhookRequest
from pipeline.predict import (
    MODEL_LOADED,
    ModelNotReadyError,
    PredictionPipelineError,
    predict_single,
)
from utils.logger import (
    configure_application_logging,
    get_attack_logger,
    get_traffic_logger,
    parse_request_payload,
    sanitize_headers,
    sanitize_payload,
    utc_now_iso,
)

configure_application_logging()
logger = logging.getLogger("nids.api")
attack_logger = get_attack_logger()
traffic_logger = get_traffic_logger()

app = FastAPI(title="NIDS API", description="Network Intrusion Detection System", version="1.1")

app.add_middleware(
    CORSMiddleware,
    allow_origins=["*"],
    allow_methods=["*"],
    allow_headers=["*"],
)


def model_dump(model: Any) -> dict:
    if hasattr(model, "model_dump"):
        return model.model_dump()
    return model.dict()


def reduce_unique(values: Iterable[Any]) -> Any:
    filtered = [value for value in values if value not in (None, "", [])]
    unique = list(dict.fromkeys(filtered))
    if not unique:
        return ""
    if len(unique) == 1:
        return unique[0]
    return unique


def extract_ips_from_payload(payload: Any) -> tuple[Any, Any]:
    if not isinstance(payload, dict):
        return "", ""

    if "logs" in payload and isinstance(payload["logs"], list):
        source_ips = [str(item.get("src_ip", "")) for item in payload["logs"] if isinstance(item, dict)]
        destination_ips = [str(item.get("dest_ip", "")) for item in payload["logs"] if isinstance(item, dict)]
        return reduce_unique(source_ips), reduce_unique(destination_ips)

    container = payload.get("result") if isinstance(payload.get("result"), dict) else payload
    return str(container.get("src_ip", "")), str(container.get("dest_ip", ""))


def build_prediction_response(result: dict, src_ip: str, dest_ip: str, request_id: str) -> dict:
    confidence_score = result.get("confidence_score")
    response = {
        "status": "attack" if result.get("is_attack") else "normal",
        "is_attack": bool(result.get("is_attack")),
        "attack_type": result.get("attack_type", "Unknown"),
        "confidence": confidence_score,
        "confidence_score": confidence_score,
        "attack_probability": result.get("attack_probability"),
        "normal_probability": result.get("normal_probability"),
        "timestamp": utc_now_iso(),
        "request_id": request_id,
        "src_ip": src_ip,
        "dest_ip": dest_ip,
        "network_features": result.get("network_features", {}),
        "features_used_by_model": result.get("features_used_by_model", {}),
        "reason": result.get("reason", []),
    }
    return response


def log_terminal_prediction(prediction: dict, request_id: str, item_index: int | None = None) -> None:
    prefix = f"PREDICTION | request_id={request_id}"
    if item_index is not None:
        prefix = f"{prefix} | item={item_index}"

    if prediction.get("status") == "attack":
        logger.info(
            "%s | status=ATTACK | attack_type=%s | confidence=%.4f | src=%s | dst=%s",
            prefix,
            prediction.get("attack_type", "Unknown"),
            float(prediction.get("confidence_score", 0.0)),
            prediction.get("src_ip", ""),
            prediction.get("dest_ip", ""),
        )
        return

    logger.info(
        "%s | status=NORMAL | src=%s | dst=%s",
        prefix,
        prediction.get("src_ip", ""),
        prediction.get("dest_ip", ""),
    )


def log_attack_event(prediction: dict) -> None:
    if prediction.get("status") != "attack":
        return

    features_used_by_model = prediction.get("features_used_by_model", {})
    attack_entry = {
        "timestamp": prediction.get("timestamp", utc_now_iso()),
        "attack_type": prediction.get("attack_type", "Unknown"),
        "confidence_score": prediction.get("confidence_score", 0.0),
        "src_ip": prediction.get("src_ip", ""),
        "dst_ip": prediction.get("dest_ip", ""),
        "features_used_by_model": features_used_by_model,
        "attack_decision_features": {
            "dest_port": features_used_by_model.get("dest_port"),
            "proto_num": features_used_by_model.get("proto_num"),
            "bytes_total": features_used_by_model.get("bytes_total"),
            "pkts_per_sec": features_used_by_model.get("pkts_per_sec"),
            "bytes_per_sec": features_used_by_model.get("bytes_per_sec"),
            "avg_pkt_size": features_used_by_model.get("avg_pkt_size"),
            "tcp_syn": features_used_by_model.get("tcp_syn"),
            "tcp_ack": features_used_by_model.get("tcp_ack"),
            "tcp_psh": features_used_by_model.get("tcp_psh"),
            "tcp_fin": features_used_by_model.get("tcp_fin"),
            "tcp_rst": features_used_by_model.get("tcp_rst"),
            "is_realtime_rule": features_used_by_model.get("is_realtime_rule"),
        },
    }

    attack_logger.info(attack_entry)


def set_request_log_context(
    request: Request,
    prediction_responses: dict | list[dict] | None = None,
    raw_results: dict | list[dict] | None = None,
    error: str | None = None,
) -> None:
    context: dict[str, Any] = {}

    if prediction_responses is not None:
        items = prediction_responses if isinstance(prediction_responses, list) else [prediction_responses]
        context["source_ip"] = reduce_unique([item.get("src_ip", "") for item in items])
        context["destination_ip"] = reduce_unique([item.get("dest_ip", "") for item in items])
        context["prediction"] = reduce_unique([item.get("attack_type", "") for item in items])
        confidence_values = [item.get("confidence_score") for item in items]
        context["confidence_score"] = confidence_values[0] if len(confidence_values) == 1 else confidence_values

    if raw_results is not None:
        items = raw_results if isinstance(raw_results, list) else [raw_results]
        feature_sets = [item.get("features_used_by_model", {}) for item in items]
        context["features_used_by_model"] = feature_sets[0] if len(feature_sets) == 1 else feature_sets

    if error:
        context["error"] = error

    request.state.log_context = context


def build_error_response(
    request: Request,
    status_code: int,
    code: str,
    message: str,
) -> JSONResponse:
    set_request_log_context(request, error=message)
    return JSONResponse(
        status_code=status_code,
        content={
            "error": True,
            "code": code,
            "message": message,
            "request_id": getattr(request.state, "request_id", ""),
            "timestamp": utc_now_iso(),
        },
    )


@app.middleware("http")
async def traffic_logging_middleware(request: Request, call_next):
    request_id = request.headers.get("X-Request-ID") or str(uuid.uuid4())
    request.state.request_id = request_id
    request.state.log_context = {}

    started_at = time.perf_counter()
    raw_body = await request.body()
    request.state.raw_body = raw_body
    request.state.payload = parse_request_payload(raw_body, request.headers.get("content-type"))

    async def receive() -> dict[str, Any]:
        return {"type": "http.request", "body": raw_body, "more_body": False}

    request._receive = receive

    response = None
    try:
        response = await call_next(request)
        response.headers["X-Request-ID"] = request_id
        return response
    except Exception:
        logger.exception("Unhandled request failure | request_id=%s | path=%s", request_id, request.url.path)
        raise
    finally:
        payload = getattr(request.state, "payload", {})
        log_context = getattr(request.state, "log_context", {})
        source_ip, destination_ip = extract_ips_from_payload(payload)

        traffic_entry = {
            "timestamp": utc_now_iso(),
            "request_id": request_id,
            "source_ip": log_context.get("source_ip") or source_ip,
            "destination_ip": log_context.get("destination_ip") or destination_ip,
            "method": request.method,
            "endpoint": request.url.path,
            "headers": sanitize_headers(dict(request.headers)),
            "payload": sanitize_payload(payload),
            "features_used_by_model": log_context.get("features_used_by_model", {}),
            "prediction": log_context.get("prediction", ""),
            "confidence_score": log_context.get("confidence_score", ""),
            "response_status": getattr(response, "status_code", 500),
            "latency_ms": round((time.perf_counter() - started_at) * 1000, 3),
            "user_agent": request.headers.get("user-agent", ""),
            "raw_request_size": len(raw_body),
        }
        if log_context.get("error"):
            traffic_entry["error"] = log_context["error"]
        traffic_logger.info(traffic_entry)


@app.exception_handler(RequestValidationError)
async def validation_exception_handler(request: Request, exc: RequestValidationError):
    body = getattr(request.state, "payload", {})
    logger.error(
        "Validation error | request_id=%s | path=%s | errors=%s | payload=%s",
        getattr(request.state, "request_id", ""),
        request.url.path,
        exc.errors(),
        sanitize_payload(body),
    )
    return build_error_response(
        request,
        status.HTTP_422_UNPROCESSABLE_ENTITY,
        "VALIDATION_ERROR",
        "Request payload failed schema validation.",
    )


@app.get("/health", response_model=HealthResponse, tags=["Health"])
def health():
    return {"status": "ok", "model_loaded": MODEL_LOADED, "version": "1.1"}


@app.post("/predict", response_model=PredictionResponse, tags=["Prediction"])
def predict(request: Request, log: NetworkLog):
    payload = model_dump(log)
    request_id = getattr(request.state, "request_id", str(uuid.uuid4()))

    try:
        logger.info("Predict single | request_id=%s | src=%s | dst=%s", request_id, log.src_ip, log.dest_ip)
        result = predict_single(payload)
        final_response = build_prediction_response(result, log.src_ip, log.dest_ip, request_id)
        set_request_log_context(request, final_response, result)
        log_terminal_prediction(final_response, request_id)
        log_attack_event(final_response)
        return final_response
    except ModelNotReadyError as exc:
        logger.exception("Prediction failed because model is unavailable | request_id=%s", request_id)
        return build_error_response(request, status.HTTP_503_SERVICE_UNAVAILABLE, "MODEL_NOT_READY", str(exc))
    except PredictionPipelineError as exc:
        logger.exception("Prediction pipeline failed | request_id=%s", request_id)
        return build_error_response(request, status.HTTP_500_INTERNAL_SERVER_ERROR, "PREDICTION_ERROR", str(exc))


@app.post("/predict_batch", response_model=List[PredictionResponse], tags=["Prediction"])
def predict_batch(request: Request):
    request_id = getattr(request.state, "request_id", str(uuid.uuid4()))

    try:
        payload = getattr(request.state, "payload", {})
        data = payload if isinstance(payload, dict) else {}

        if "result" in data:
            logger.info("Batch request mapped from Splunk webhook | request_id=%s", request_id)
            splunk_request = SplunkWebhookRequest(**data)
            clean_log = splunk_request.to_network_log()
            result = predict_single(clean_log)
            final_response = build_prediction_response(
                result,
                clean_log.get("src_ip", "0.0.0.0"),
                clean_log.get("dest_ip", "0.0.0.0"),
                request_id,
            )
            set_request_log_context(request, [final_response], [result])
            log_terminal_prediction(final_response, request_id, item_index=1)
            log_attack_event(final_response)
            return [final_response]

        if "logs" in data:
            batch = BatchRequest(**data)
            results: list[dict] = []
            raw_results: list[dict] = []

            for item in batch.logs:
                item_payload = model_dump(item)
                result = predict_single(item_payload)
                raw_results.append(result)
                final_response = build_prediction_response(result, item.src_ip, item.dest_ip, request_id)
                results.append(final_response)
                log_terminal_prediction(final_response, request_id, item_index=len(results))
                log_attack_event(final_response)

            set_request_log_context(request, results, raw_results)
            logger.info("Batch prediction completed | request_id=%s | items=%s", request_id, len(results))
            return results

        logger.warning("Unsupported batch payload | request_id=%s | keys=%s", request_id, list(data.keys()))
        return build_error_response(
            request,
            status.HTTP_400_BAD_REQUEST,
            "INVALID_BATCH_PAYLOAD",
            "Unknown JSON structure. Expected either 'logs' or 'result'.",
        )
    except ModelNotReadyError as exc:
        logger.exception("Batch prediction failed because model is unavailable | request_id=%s", request_id)
        return build_error_response(request, status.HTTP_503_SERVICE_UNAVAILABLE, "MODEL_NOT_READY", str(exc))
    except PredictionPipelineError as exc:
        logger.exception("Batch prediction pipeline failed | request_id=%s", request_id)
        return build_error_response(request, status.HTTP_500_INTERNAL_SERVER_ERROR, "PREDICTION_ERROR", str(exc))
    except Exception as exc:
        logger.exception("Batch processing failed | request_id=%s", request_id)
        return build_error_response(request, status.HTTP_500_INTERNAL_SERVER_ERROR, "BATCH_ERROR", str(exc))


@app.exception_handler(Exception)
async def global_exception_handler(request: Request, exc: Exception):
    logger.exception("Unhandled application error | request_id=%s", getattr(request.state, "request_id", ""))
    return build_error_response(
        request,
        status.HTTP_500_INTERNAL_SERVER_ERROR,
        "INTERNAL_ERROR",
        str(exc),
    )
