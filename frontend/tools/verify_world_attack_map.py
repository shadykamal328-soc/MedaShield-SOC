from __future__ import annotations

import json
import os
from pathlib import Path
from typing import Any
from urllib.parse import urlparse

from playwright.sync_api import Page, sync_playwright


BASE = os.getenv("NEXT_BASE", "http://127.0.0.1:18100")
ORIGIN = f"{urlparse(BASE).scheme}://{urlparse(BASE).netloc}"
OUT_DIR = Path(os.getenv("MAP_VERIFY_DIR", "artifacts/world-map"))


GLOBAL_ALERTS: list[dict[str, Any]] = [
    {
        "alert_id": "map-us-001",
        "time": "2026-06-15T10:00:00Z",
        "attack_type": "SSH Brute Force",
        "severity": "Critical",
        "src_ip": "198.51.100.41",
        "dest_ip": "10.10.4.10",
        "status": "Blocked by Splunk",
        "confidence_score": 0.96,
        "latitude": 40.7128,
        "longitude": -74.006,
        "city": "New York",
        "country": "United States",
    },
    {
        "alert_id": "map-br-001",
        "time": "2026-06-15T10:01:00Z",
        "attack_type": "UDP Flood",
        "severity": "High",
        "src_ip": "203.0.113.55",
        "dest_ip": "10.10.6.20",
        "status": "Pending Review",
        "confidence_score": 0.88,
        "latitude": -23.5505,
        "longitude": -46.6333,
        "city": "Sao Paulo",
        "country": "Brazil",
    },
    {
        "alert_id": "map-jp-001",
        "time": "2026-06-15T10:02:00Z",
        "attack_type": "Port Scan",
        "severity": "Medium",
        "src_ip": "192.0.2.88",
        "dest_ip": "10.10.5.12",
        "status": "Detected",
        "confidence_score": 0.77,
        "latitude": 35.6762,
        "longitude": 139.6503,
        "city": "Tokyo",
        "country": "Japan",
    },
]


def response_for(url: str) -> Any:
    path = urlparse(url).path
    if "/history/alerts" in path:
        return GLOBAL_ALERTS
    if "/history/splunk_alerts" in path or "/history/blocked_alerts" in path:
        return []
    if "/history/logs" in path or "/history/user_logins" in path or "/history/login_failures" in path:
        return []
    if "/mobile/stats" in path:
        return {
            "total": 3,
            "threats": 3,
            "normal": 0,
            "attack_breakdown": {"SSH Brute Force": 1, "UDP Flood": 1, "Port Scan": 1},
        }
    if "/network/devices" in path:
        return {"devices": []}
    if "/metrics/ws" in path:
        return {"clients": 1, "status": "test"}
    if "/health" in path:
        return {"status": "ok"}
    if "/mobile/reports" in path:
        return []
    return {}


def install_mocks(page: Page) -> None:
    page.route(
        "**/api/backend/**",
        lambda route: route.fulfill(
            status=200,
            content_type="application/json",
            body=json.dumps(response_for(route.request.url)),
        ),
    )
    page.route(
        "**/api/config",
        lambda route: route.fulfill(
            status=200,
            content_type="application/json",
            body=json.dumps({"wsUrl": "ws://127.0.0.1:65535/ws/alerts"}),
        ),
    )


def login(page: Page) -> None:
    page.goto(f"{BASE}/login", wait_until="domcontentloaded")
    page.get_by_label("Username").fill("admin_sentra")
    page.get_by_label("Password").fill(os.environ["MEDASHIELD_ADMIN_PASSWORD"])
    page.get_by_role("button", name="Sign in").click()
    page.wait_for_url("**/dashboard/**", timeout=10000)


def verify_map(page: Page, screenshot_name: str) -> dict[str, Any]:
    page.goto(f"{BASE}/dashboard/overview", wait_until="domcontentloaded")
    page.wait_for_selector("[data-testid='soc-ready']", timeout=15000)
    page.wait_for_selector("[data-testid='leaflet-threat-map'] .leaflet-tile", timeout=20000)
    page.wait_for_selector("[data-testid='dashboard-target-marker']", timeout=15000)
    page.wait_for_selector("[data-testid='attack-route-arrow']", timeout=15000)
    page.wait_for_timeout(1800)

    screenshot = OUT_DIR / screenshot_name
    page.locator("[data-testid='threat-map']").screenshot(path=str(screenshot))

    return {
        "tiles": page.locator("[data-testid='leaflet-threat-map'] .leaflet-tile").count(),
        "targetMarkers": page.locator("[data-testid='dashboard-target-marker']").count(),
        "routeArrows": page.locator("[data-testid='attack-route-arrow']").count(),
        "sourceMarkers": page.locator("path.attack-source-marker").count(),
        "targetText": page.locator("[data-testid='dashboard-location-source']").inner_text(timeout=3000),
        "screenshot": str(screenshot),
    }


def main() -> None:
    OUT_DIR.mkdir(parents=True, exist_ok=True)

    with sync_playwright() as p:
        browser = p.chromium.launch(headless=True)
        try:
            desktop_context = browser.new_context(
                viewport={"width": 1440, "height": 950},
                geolocation={"latitude": 30.0444, "longitude": 31.2357},
                permissions=["geolocation"],
            )
            desktop_context.grant_permissions(["geolocation"], origin=ORIGIN)
            desktop_page = desktop_context.new_page()
            install_mocks(desktop_page)
            login(desktop_page)
            desktop = verify_map(desktop_page, "world-attack-map-desktop.png")
            desktop_context.close()

            mobile_context = browser.new_context(
                viewport={"width": 390, "height": 844},
                device_scale_factor=2,
                is_mobile=True,
                geolocation={"latitude": 30.0444, "longitude": 31.2357},
                permissions=["geolocation"],
            )
            mobile_context.grant_permissions(["geolocation"], origin=ORIGIN)
            mobile_page = mobile_context.new_page()
            install_mocks(mobile_page)
            login(mobile_page)
            mobile = verify_map(mobile_page, "world-attack-map-mobile.png")
            mobile["scrollWidth"] = mobile_page.evaluate("document.documentElement.scrollWidth")
            mobile["viewport"] = mobile_page.evaluate("window.innerWidth")
            mobile_context.close()
        finally:
            browser.close()

    result = {"desktop": desktop, "mobile": mobile}
    print(json.dumps(result, indent=2))

    failures = (
        desktop["targetMarkers"] < 1
        or desktop["routeArrows"] < len(GLOBAL_ALERTS)
        or desktop["sourceMarkers"] < len(GLOBAL_ALERTS)
        or "browser" not in desktop["targetText"].lower()
        or mobile["scrollWidth"] != mobile["viewport"]
    )
    if failures:
        raise SystemExit(1)


if __name__ == "__main__":
    main()
