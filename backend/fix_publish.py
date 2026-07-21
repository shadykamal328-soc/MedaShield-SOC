import re
with open('api.py', 'r', encoding='utf-8') as f:
    text = f.read()

# We replace the whole publish_event function since it's around 2290
start_idx = text.find('def publish_event(payload: Dict[str, Any]) -> None:')
end_idx = text.find('def send_to_splunk(ip_address: str, probability: float, attack_type: str, status: str) -> None:')

if start_idx != -1 and end_idx != -1:
    new_func = """def publish_event(payload: Dict[str, Any]) -> None:
    payload_text = orjson.dumps(normalize_ws_payload(payload)).decode("utf-8")
    local_event_broker.publish(payload_text)

    def _background_publish():
        if _FIREBASE_BRIDGE_LOADED and _FB_ENABLED:
            try:
                ev_type = payload.get('event_type', '')
                if ev_type == 'threat' and payload.get('alert'):
                    _fb_publish_attack(
                        alert_data=payload['alert'],
                        stats=payload.get('stats_delta', {}),
                    )
                elif ev_type == 'normal':
                    _fb_publish_normal(
                        stats=payload.get('stats_delta', {}),
                    )
            except Exception:
                pass
        if redis_client is not None:
            try:
                redis_client.publish(REDIS_CHANNEL, payload_text)
            except Exception as exc:
                audit_event(f"redis publish failed; continuing with local broker fallback: {exc}", level="warning")

    try:
        loop = asyncio.get_running_loop()
        loop.run_in_executor(_INFERENCE_EXECUTOR, _background_publish)
    except RuntimeError:
        _INFERENCE_EXECUTOR.submit(_background_publish)

@audit_performance()
"""
    # include the decorator for send_to_splunk that we might overwrite
    text = text[:start_idx] + new_func + text[end_idx:]
    with open('api.py', 'w', encoding='utf-8') as f:
        f.write(text)
    print("Replaced!")
else:
    print("Could not find indices", start_idx, end_idx)
