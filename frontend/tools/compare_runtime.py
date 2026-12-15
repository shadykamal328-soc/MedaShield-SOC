from __future__ import annotations

import json
import os
import time
from dataclasses import dataclass, field
from typing import Any, Callable

from playwright.sync_api import Browser, Page, sync_playwright


CURRENT_BASE = "http://127.0.0.1:18050"
NEXT_BASE = "http://127.0.0.1:18100"


@dataclass
class PageProbe:
    console_errors: list[str] = field(default_factory=list)
    page_errors: list[str] = field(default_factory=list)
    failed_requests: list[str] = field(default_factory=list)
    bad_statuses: list[str] = field(default_factory=list)
    hardcoded_8000: list[str] = field(default_factory=list)
    active: bool = True

    def attach(self, page: Page) -> None:
        page.on(
            "console",
            lambda message: self.console_errors.append(message.text)
            if self.active and message.type in {"error"}
            else None,
        )
        page.on("pageerror", lambda error: self.page_errors.append(str(error)) if self.active else None)
        page.on(
            "requestfailed",
            lambda request: self.failed_requests.append(f"{request.failure or 'failed'} {request.url}")
            if self.active and "net::ERR_ABORTED" not in str(request.failure)
            else None,
        )
        page.on(
            "response",
            lambda response: self.bad_statuses.append(f"{response.status} {response.url}")
            if self.active and response.status >= 400 and "favicon" not in response.url
            else None,
        )
        page.on(
            "request",
            lambda request: self.hardcoded_8000.append(request.url)
            if self.active and ("127.0.0.1:8000" in request.url or "localhost:8000" in request.url)
            else None,
        )

    def clear(self) -> None:
        self.console_errors.clear()
        self.page_errors.clear()
        self.failed_requests.clear()
        self.bad_statuses.clear()
        self.hardcoded_8000.clear()


def wait_for_any_text(page: Page, patterns: list[str], timeout: int = 10000) -> None:
    page.wait_for_function(
        """patterns => {
            const text = document.body ? document.body.innerText : "";
            return patterns.some(pattern => text.includes(pattern));
        }""",
        arg=patterns,
        timeout=timeout,
    )


def cell_count(page: Page) -> int:
    return page.locator("td, .dash-cell, .virtual-cell").count()


def page_text(page: Page) -> str:
    return page.locator("body").inner_text(timeout=3000)


def current_ready(page: Page) -> None:
    page.wait_for_selector("#dashboard-page-root", timeout=15000)
    wait_for_any_text(page, ["34,920", "34920", "Total"], timeout=15000)


def next_login(page: Page) -> None:
    page.goto(f"{NEXT_BASE}/login", wait_until="domcontentloaded")
    page.get_by_label("Username").fill("admin_sentra")
    page.get_by_label("Password").fill(os.environ["MEDASHIELD_ADMIN_PASSWORD"])
    page.get_by_role("button", name="Sign in").click()
    page.wait_for_url("**/dashboard/overview", timeout=15000)


def next_ready(page: Page) -> None:
    page.wait_for_selector("[data-testid='soc-ready']", timeout=15000)
    wait_for_any_text(page, ["34.9K", "34,920", "34920", "Total events"], timeout=15000)


def measure_load(page: Page, url: str, ready: Callable[[Page], None]) -> dict[str, Any]:
    started = time.perf_counter()
    page.goto(url, wait_until="domcontentloaded")
    dom_ms = round((time.perf_counter() - started) * 1000)
    ready(page)
    ready_ms = round((time.perf_counter() - started) * 1000)
    return {"domMs": dom_ms, "readyMs": ready_ms, "cells": cell_count(page)}


def measure_routes(page: Page, base: str, routes: dict[str, str], ready_selector: str) -> list[dict[str, Any]]:
    results: list[dict[str, Any]] = []
    for name, route in routes.items():
        started = time.perf_counter()
        page.goto(f"{base}{route}", wait_until="domcontentloaded")
        page.wait_for_selector(ready_selector, state="attached", timeout=15000)
        page.wait_for_timeout(900)
        results.append(
            {
                "name": name,
                "route": route,
                "readyMs": round((time.perf_counter() - started) * 1000),
                "cells": cell_count(page),
                "textSample": page_text(page)[:180],
            }
        )
    return results


def measure_mobile(browser: Browser, base: str, start_path: str, login: bool, ready: Callable[[Page], None]) -> dict[str, Any]:
    context = browser.new_context(viewport={"width": 390, "height": 844}, device_scale_factor=2, is_mobile=True)
    page = context.new_page()
    probe = PageProbe()
    probe.attach(page)
    if login:
        next_login(page)
    page.goto(f"{base}{start_path}", wait_until="domcontentloaded")
    ready(page)
    page.wait_for_timeout(800)
    width = page.evaluate("document.documentElement.scrollWidth")
    viewport = page.evaluate("window.innerWidth")
    probe.active = False
    context.close()
    return {
        "scrollWidth": width,
        "viewport": viewport,
        "consoleErrors": probe.console_errors,
        "badStatuses": probe.bad_statuses,
        "failedRequests": probe.failed_requests,
        "hardcoded8000": probe.hardcoded_8000,
    }


def measure_current(browser: Browser) -> dict[str, Any]:
    context = browser.new_context(viewport={"width": 1440, "height": 950})
    page = context.new_page()
    probe = PageProbe()
    probe.attach(page)
    load = measure_load(page, f"{CURRENT_BASE}/", current_ready)
    probe.clear()
    routes = measure_routes(
        page,
        CURRENT_BASE,
        {
            "overview": "/",
            "alerts": "/alerts",
            "logs": "/activities",
            "data": "/data",
            "splunk": "/splunk-detection",
        },
        ".page-route-root",
    )
    probe.active = False
    context.close()
    return {
        "load": load,
        "routes": routes,
        "mobile": measure_mobile(browser, CURRENT_BASE, "/", False, current_ready),
        "consoleErrors": probe.console_errors,
        "pageErrors": probe.page_errors,
        "badStatuses": probe.bad_statuses,
        "failedRequests": probe.failed_requests,
        "hardcoded8000": probe.hardcoded_8000,
    }


def measure_next(browser: Browser) -> dict[str, Any]:
    context = browser.new_context(viewport={"width": 1440, "height": 950})
    page = context.new_page()
    probe = PageProbe()
    probe.attach(page)
    next_login(page)
    page.wait_for_timeout(900)
    probe.clear()
    load = measure_load(page, f"{NEXT_BASE}/dashboard/overview", next_ready)
    probe.clear()
    routes = measure_routes(
        page,
        NEXT_BASE,
        {
            "overview": "/dashboard/overview",
            "alerts": "/dashboard/alerts",
            "data": "/dashboard/data",
            "splunk": "/dashboard/splunk",
            "health": "/dashboard/health",
        },
        ".content",
    )
    probe.active = False
    context.close()
    return {
        "load": load,
        "routes": routes,
        "mobile": measure_mobile(browser, NEXT_BASE, "/dashboard/overview", True, next_ready),
        "consoleErrors": probe.console_errors,
        "pageErrors": probe.page_errors,
        "badStatuses": probe.bad_statuses,
        "failedRequests": probe.failed_requests,
        "hardcoded8000": probe.hardcoded_8000,
    }


def main() -> None:
    with sync_playwright() as p:
      browser = p.chromium.launch(headless=True)
      try:
          result = {
              "currentDash": measure_current(browser),
              "nextClone": measure_next(browser),
          }
      finally:
          browser.close()
    print(json.dumps(result, indent=2))


if __name__ == "__main__":
    main()
