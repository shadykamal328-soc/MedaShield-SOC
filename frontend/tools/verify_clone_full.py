from __future__ import annotations

import json
import os
import time
from dataclasses import dataclass, field
from typing import Any

from playwright.sync_api import Page, sync_playwright


BASE = os.getenv("NEXT_BASE", "http://127.0.0.1:18100")


ROUTES = {
    "overview": ("/dashboard/overview", "[data-testid='soc-ready']"),
    "network": ("/dashboard/network", "[data-testid='network-ready']"),
    "alerts": ("/dashboard/alerts", "[data-testid='alerts-ready']"),
    "analytics": ("/dashboard/analytics", "[data-testid='analytics-ready']"),
    "data": ("/dashboard/data", "[data-testid='data-ready']"),
    "blocked": ("/dashboard/blocked", "[data-testid='blocked-ready']"),
    "reports": ("/dashboard/reports", "[data-testid='reports-ready']"),
    "auth": ("/dashboard/auth-events", "[data-testid='auth-ready']"),
    "splunk": ("/dashboard/splunk", "[data-testid='splunk-ready']"),
    "health": ("/dashboard/health", "[data-testid='health-ready']"),
    "settings": ("/dashboard/settings", "[data-testid='settings-ready']"),
    "profile": ("/dashboard/profile", "[data-testid='profile-ready']"),
}


@dataclass
class Probe:
    console_errors: list[str] = field(default_factory=list)
    page_errors: list[str] = field(default_factory=list)
    failed_requests: list[str] = field(default_factory=list)
    bad_statuses: list[str] = field(default_factory=list)
    websockets: list[str] = field(default_factory=list)

    def attach(self, page: Page) -> None:
        page.on("console", lambda msg: self.console_errors.append(msg.text) if msg.type == "error" else None)
        page.on("pageerror", lambda err: self.page_errors.append(str(err)))
        page.on(
            "requestfailed",
            lambda request: self.failed_requests.append(f"{request.failure or 'failed'} {request.url}")
            if "net::ERR_ABORTED" not in str(request.failure)
            else None,
        )
        page.on("response", lambda response: self.bad_statuses.append(f"{response.status} {response.url}") if response.status >= 400 and "favicon" not in response.url else None)
        page.on("websocket", lambda ws: self.websockets.append(ws.url))


def login(page: Page, username: str, password: str) -> None:
    page.goto(f"{BASE}/login", wait_until="domcontentloaded")
    page.get_by_label("Username").fill(username)
    page.get_by_label("Password").fill(password)
    page.get_by_role("button", name="Sign in").click()
    page.wait_for_url("**/dashboard/**", timeout=10000)


def body_text(page: Page) -> str:
    return page.locator("body").inner_text(timeout=3000)


def verify_admin_routes(page: Page) -> list[dict[str, Any]]:
    results: list[dict[str, Any]] = []
    for name, (route, selector) in ROUTES.items():
        started = time.perf_counter()
        page.goto(f"{BASE}{route}", wait_until="domcontentloaded")
        page.wait_for_selector(selector, timeout=15000)
        page.wait_for_timeout(500)
        text = body_text(page)
        results.append(
            {
                "name": name,
                "route": route,
                "readyMs": round((time.perf_counter() - started) * 1000),
                "cells": page.locator("td, .virtual-cell").count(),
                "hasContent": len(text) > 120,
            }
        )
    return results


def verify_mobile(browser) -> dict[str, Any]:
    context = browser.new_context(viewport={"width": 390, "height": 844}, device_scale_factor=2, is_mobile=True)
    page = context.new_page()
    probe = Probe()
    probe.attach(page)
    login(page, "admin_sentra", os.environ["MEDASHIELD_ADMIN_PASSWORD"])
    page.goto(f"{BASE}/dashboard/overview", wait_until="domcontentloaded")
    page.wait_for_selector("[data-testid='soc-ready']", timeout=15000)
    page.wait_for_selector("[data-testid='threat-map']", timeout=15000)
    page.wait_for_timeout(800)
    result = {
        "scrollWidth": page.evaluate("document.documentElement.scrollWidth"),
        "viewport": page.evaluate("window.innerWidth"),
        "consoleErrors": probe.console_errors,
        "badStatuses": probe.bad_statuses,
        "failedRequests": probe.failed_requests,
    }
    context.close()
    return result


def verify_viewer_rbac(browser) -> dict[str, Any]:
    context = browser.new_context(viewport={"width": 1280, "height": 820})
    page = context.new_page()
    login(page, "viewer_sentra", "viewer_sentra")
    page.goto(f"{BASE}/dashboard/settings", wait_until="domcontentloaded")
    page.wait_for_url("**/dashboard/overview**", timeout=10000)
    result = {"redirectedTo": page.url}
    context.close()
    return result


def main() -> None:
    with sync_playwright() as p:
        browser = p.chromium.launch(headless=True)
        try:
            context = browser.new_context(viewport={"width": 1440, "height": 950})
            page = context.new_page()
            probe = Probe()
            probe.attach(page)
            login(page, "admin_sentra", os.environ["MEDASHIELD_ADMIN_PASSWORD"])
            routes = verify_admin_routes(page)
            page.goto(f"{BASE}/dashboard/overview", wait_until="domcontentloaded")
            page.wait_for_selector("[data-testid='threat-map']", timeout=15000)
            page.wait_for_function("() => document.body.innerText.includes('WebSocket') && document.body.innerText.includes('open')", timeout=10000)
            page.wait_for_timeout(500)
            desktop = {
                "routes": routes,
                "websockets": probe.websockets,
                "consoleErrors": probe.console_errors,
                "pageErrors": probe.page_errors,
                "failedRequests": probe.failed_requests,
                "badStatuses": probe.bad_statuses,
            }
            context.close()
            result = {
                "desktop": desktop,
                "mobile": verify_mobile(browser),
                "viewerRbac": verify_viewer_rbac(browser),
            }
        finally:
            browser.close()

    print(json.dumps(result, indent=2))

    all_ws = result["desktop"]["websockets"]
    failures = (
        result["desktop"]["consoleErrors"]
        or result["desktop"]["pageErrors"]
        or result["desktop"]["failedRequests"]
        or result["desktop"]["badStatuses"]
        or result["mobile"]["consoleErrors"]
        or result["mobile"]["failedRequests"]
        or result["mobile"]["badStatuses"]
        or any(":8000" in url for url in all_ws)
        or not any("token=" in url for url in all_ws)
        or result["mobile"]["scrollWidth"] != result["mobile"]["viewport"]
    )
    if failures:
        raise SystemExit(1)


if __name__ == "__main__":
    main()
