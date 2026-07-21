from __future__ import annotations

import asyncio
import base64
import hashlib
import hmac
import json
import os
import time
from typing import Any

import websockets


SECRET = os.getenv("AUTH_SECRET", "sentraiq-local-development-secret")
WS_URL = os.getenv("WS_URL", "ws://127.0.0.1:18000/ws/alerts")


def base64url(data: bytes) -> str:
    return base64.urlsafe_b64encode(data).decode("ascii").rstrip("=")


def token(username: str = "admin_sentra", role: str = "admin", expires_in: int = 300) -> str:
    payload = {
        "username": username,
        "role": role,
        "displayName": "System Admin",
        "exp": int(time.time()) + expires_in,
    }
    encoded_payload = base64url(json.dumps(payload, separators=(",", ":")).encode("utf-8"))
    signature = base64url(hmac.new(SECRET.encode("utf-8"), encoded_payload.encode("utf-8"), hashlib.sha256).digest())
    return f"{encoded_payload}.{signature}"


async def rejected(url: str) -> bool:
    try:
        async with websockets.connect(url, open_timeout=3) as ws:
            try:
                await asyncio.wait_for(ws.recv(), timeout=1)
                return False
            except websockets.ConnectionClosed:
                return True
            except TimeoutError:
                return False
    except Exception:
        return True


async def accepted(url: str) -> dict[str, Any]:
    async with websockets.connect(url, open_timeout=3) as ws:
        raw = await asyncio.wait_for(ws.recv(), timeout=5)
        try:
            payload = json.loads(raw)
        except Exception:
            payload = {"raw": raw}
        return {
            "received": True,
            "keys": sorted(payload.keys()) if isinstance(payload, dict) else [],
            "event": payload.get("event") if isinstance(payload, dict) else None,
        }


async def main() -> None:
    no_token_rejected = await rejected(f"{WS_URL}?dash_session=auth-test-no-token")
    bad_token_rejected = await rejected(f"{WS_URL}?dash_session=auth-test-bad&token=bad.token")
    valid_result = await accepted(f"{WS_URL}?dash_session=auth-test-valid&token={token()}")

    result = {
        "wsUrl": WS_URL,
        "noTokenRejected": no_token_rejected,
        "badTokenRejected": bad_token_rejected,
        "validAccepted": bool(valid_result.get("received")),
        "validMessage": valid_result,
    }
    print(json.dumps(result, indent=2))

    if not no_token_rejected or not bad_token_rejected or not result["validAccepted"]:
        raise SystemExit(1)


if __name__ == "__main__":
    asyncio.run(main())
