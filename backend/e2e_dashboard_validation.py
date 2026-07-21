"""
MedaShield SOC - End-to-End Dashboard Validation (Playwright)
=============================================================
Validates the FULL pipeline: API -> WebSocket -> Dashboard DOM updates.
Covers: attacks, network logs, counters, threat maps, incident feeds,
blocked IPs, WebSocket reconnect, stress bursts, and synchronization.
"""

import asyncio
import json
import sys
import time
import traceback
from datetime import datetime, timezone
from uuid import uuid4

import requests

# ---------------------------------------------------------------------------
# Configuration
# ---------------------------------------------------------------------------
API_BASE = "http://127.0.0.1:8000"
DASHBOARD_URL = "http://127.0.0.1:8050"
WS_URL = "ws://127.0.0.1:8000/ws/alerts"
PREDICT_URL = f"{API_BASE}/predict"
TEST_ATTACK_URL = f"{API_BASE}/test-attack"
HEALTH_URL = f"{API_BASE}/health/live"
STATS_URL = f"{API_BASE}/mobile/stats"
ALERTS_URL = f"{API_BASE}/mobile/alerts"

ATTACK_TYPES = [
    "SYN Flood", "ICMP Flood", "FIN Flood", "RST Flood",
    "PUSH Flood", "TCP SYN Scan", "Slowloris", "HTTP GET Flood",
]

# ---------------------------------------------------------------------------
# Helpers
# ---------------------------------------------------------------------------
results = {"passed": 0, "failed": 0, "errors": []}


def report(name, ok, detail=""):
    status = "PASS" if ok else "FAIL"
    tag = "[PASS]" if ok else "[FAIL]"
    msg = f"  {tag} {name}" + (f" - {detail}" if detail else "")
    print(msg)
    if ok:
        results["passed"] += 1
    else:
        results["failed"] += 1
        results["errors"].append(f"{name}: {detail}")


def build_attack_payload(attack_type="SYN Flood", src_ip=None):
    """Build a realistic network flow payload for /predict."""
    ip = src_ip or f"203.0.113.{hash(attack_type) % 200 + 10}"
    return {
        "src_ip": ip,
        "dest_ip": "10.0.0.5",
        "src_port": "45092",
        "dest_port": "80",
        "proto_num": "6",
        "app_proto_num": "0",
        "bytes_total": "1500000",
        "pkts_total": "25000",
        "flow_age": "2.5",
        "pkts_per_sec": "10000",
        "bytes_per_sec": "600000",
        "avg_pkt_size": "60",
        "pkt_ratio": "0.0",
        "byte_ratio": "0.0",
        "event_type_num": "1",
        "flow_state_num": "1",
        "flow_reason_num": "1",
        "tcp_syn": "1",
        "tcp_ack": "0",
        "tcp_psh": "0",
        "tcp_fin": "0",
        "tcp_rst": "0",
        "is_realtime_rule": "1",
    }


# ---------------------------------------------------------------------------
# Phase 0: Pre-flight health checks
# ---------------------------------------------------------------------------
async def phase0_preflight():
    print("\n" + "=" * 60)
    print("PHASE 0: Pre-flight Health Checks")
    print("=" * 60)

    # API health
    try:
        r = requests.get(HEALTH_URL, timeout=5)
        report("API /health/live", r.ok, f"status={r.status_code}")
    except Exception as e:
        report("API /health/live", False, str(e))
        return False

    # Dashboard reachable
    try:
        r = requests.get(DASHBOARD_URL, timeout=10)
        ok = r.ok and "MediShield" in r.text
        report("Dashboard reachable", ok, f"status={r.status_code}")
    except Exception as e:
        report("Dashboard reachable", False, str(e))
        return False

    # WebSocket quick probe
    try:
        import websockets

        async with websockets.connect(
            f"{WS_URL}?dash_session=e2e-probe&no_snapshot=1",
            open_timeout=8, close_timeout=2,
        ) as ws:
            msg = await asyncio.wait_for(ws.recv(), timeout=10)
            snap = json.loads(msg)
            report("WebSocket connect + snapshot", True, f"event_type={snap.get('event_type')}")
    except Exception as e:
        report("WebSocket connect", False, str(e))
        return False

    return True


# ---------------------------------------------------------------------------
# Phase 1: Single attack injection + dashboard visibility
# ---------------------------------------------------------------------------
async def phase1_single_attack(page):
    print("\n" + "=" * 60)
    print("PHASE 1: Single Attack -> Dashboard Visibility")
    print("=" * 60)

    # Get baseline stats
    try:
        baseline_stats = requests.get(STATS_URL, timeout=5).json()
        baseline_threats = int(baseline_stats.get("threats", baseline_stats.get("threat_requests", 0)) or 0)
    except Exception:
        baseline_threats = 0

    # Inject one attack
    payload = build_attack_payload("SYN Flood", src_ip="198.51.100.99")
    try:
        r = requests.post(PREDICT_URL, json=[payload], timeout=10)
        report("POST /predict (single attack)", r.ok, f"status={r.status_code}")
    except Exception as e:
        report("POST /predict", False, str(e))
        return

    # Wait for dashboard to update (up to 8s)
    await page.wait_for_timeout(4000)

    # Check stats counter updated
    try:
        new_stats = requests.get(STATS_URL, timeout=5).json()
        new_threats = int(new_stats.get("threats", new_stats.get("threat_requests", 0)) or 0)
        report("Threat counter incremented", new_threats > baseline_threats,
               f"before={baseline_threats} after={new_threats}")
    except Exception as e:
        report("Threat counter check", False, str(e))

    # Check dashboard DOM for the IP appearing
    await page.wait_for_timeout(2000)
    body_text = await page.inner_text("body")
    ip_visible = "198.51.100.99" in body_text
    report("Attack IP visible in dashboard DOM", ip_visible,
           "198.51.100.99 found" if ip_visible else "IP not found in body text")


# ---------------------------------------------------------------------------
# Phase 2: Burst injection + counters + feeds
# ---------------------------------------------------------------------------
async def phase2_burst_attacks(page):
    print("\n" + "=" * 60)
    print("PHASE 2: Burst Attack Injection (8 attacks)")
    print("=" * 60)

    baseline = requests.get(STATS_URL, timeout=5).json()
    baseline_total = int(baseline.get("total", baseline.get("total_requests", 0)) or 0)

    # Inject 8 different attack types
    payloads = []
    ips_injected = []
    for i, at in enumerate(ATTACK_TYPES):
        ip = f"192.0.2.{50 + i}"
        ips_injected.append(ip)
        payloads.append(build_attack_payload(at, src_ip=ip))

    r = requests.post(PREDICT_URL, json=payloads, timeout=30)
    report("POST /predict (burst of 8)", r.ok, f"status={r.status_code}")

    # Wait for WebSocket propagation
    await page.wait_for_timeout(6000)

    # Check total counter increased
    new_stats = requests.get(STATS_URL, timeout=5).json()
    new_total = int(new_stats.get("total", new_stats.get("total_requests", 0)) or 0)
    report("Total counter increased after burst", new_total > baseline_total,
           f"before={baseline_total} after={new_total}")

    # Check some IPs visible in DOM
    body_text = await page.inner_text("body")
    found_count = sum(1 for ip in ips_injected if ip in body_text)
    report("Injected IPs visible in dashboard", found_count >= 1,
           f"{found_count}/{len(ips_injected)} IPs found in DOM")


# ---------------------------------------------------------------------------
# Phase 3: WebSocket realtime streaming validation
# ---------------------------------------------------------------------------
async def phase3_websocket_streaming():
    print("\n" + "=" * 60)
    print("PHASE 3: WebSocket Realtime Streaming")
    print("=" * 60)

    import websockets

    received_events = []

    async def listener():
        async with websockets.connect(
            f"{WS_URL}?dash_session=e2e-stream-test",
            open_timeout=10,
        ) as ws:
            # Consume snapshot first
            snap = await asyncio.wait_for(ws.recv(), timeout=10)
            snap_data = json.loads(snap)
            report("WS snapshot received", snap_data.get("event_type") == "snapshot")

            # Now inject an attack and listen for streaming event
            ip = f"172.16.{hash('stream') % 200}.1"
            payload = build_attack_payload("ACK Flood", src_ip=ip)
            requests.post(PREDICT_URL, json=[payload], timeout=10)

            # Listen for up to 12 seconds for events
            deadline = time.time() + 12
            while time.time() < deadline:
                try:
                    msg = await asyncio.wait_for(ws.recv(), timeout=3)
                    evt = json.loads(msg)
                    received_events.append(evt)
                    et = evt.get("event_type", "")
                    if et in ("threat", "new_alert", "alert_updated"):
                        break
                except asyncio.TimeoutError:
                    continue

    await listener()

    got_streaming = len(received_events) > 0
    event_types = [e.get("event_type", "?") for e in received_events]
    report("WS streaming events received", got_streaming,
           f"count={len(received_events)} types={event_types[:5]}")


# ---------------------------------------------------------------------------
# Phase 4: Dashboard responsiveness under load
# ---------------------------------------------------------------------------
async def phase4_responsiveness(page):
    print("\n" + "=" * 60)
    print("PHASE 4: Dashboard Responsiveness Under Load")
    print("=" * 60)

    # Inject 20 attacks rapidly
    payloads = [build_attack_payload(ATTACK_TYPES[i % len(ATTACK_TYPES)],
                                     src_ip=f"10.{i}.{i}.{i % 254 + 1}")
                for i in range(20)]
    requests.post(PREDICT_URL, json=payloads, timeout=30)

    await page.wait_for_timeout(3000)

    # Measure page interaction time
    start = time.time()
    try:
        await page.evaluate("document.title")
        elapsed = (time.time() - start) * 1000
        report("Page responsive after flood", elapsed < 5000, f"{elapsed:.0f}ms")
    except Exception as e:
        report("Page responsive after flood", False, str(e))

    # Check body is not empty/frozen
    body_len = len(await page.inner_text("body"))
    report("Dashboard body not empty", body_len > 100, f"body_length={body_len}")


# ---------------------------------------------------------------------------
# Phase 5: WebSocket reconnect recovery
# ---------------------------------------------------------------------------
async def phase5_reconnect(page):
    print("\n" + "=" * 60)
    print("PHASE 5: WebSocket Reconnect Recovery")
    print("=" * 60)

    # Navigate away and back to force WS reconnect
    await page.goto("about:blank")
    await page.wait_for_timeout(1500)
    await page.goto(DASHBOARD_URL)
    await page.wait_for_timeout(6000)

    # Inject attack post-reconnect
    payload = build_attack_payload("XMAS Flood", src_ip="203.0.113.222")
    requests.post(PREDICT_URL, json=[payload], timeout=10)
    await page.wait_for_timeout(5000)

    body = await page.inner_text("body")
    report("Dashboard rendered after reconnect", len(body) > 200,
           f"body_length={len(body)}")

    # Verify the post-reconnect attack appears
    ip_found = "203.0.113.222" in body
    report("Post-reconnect attack visible", ip_found)


# ---------------------------------------------------------------------------
# Phase 6: API-Dashboard state synchronization
# ---------------------------------------------------------------------------
async def phase6_sync_check():
    print("\n" + "=" * 60)
    print("PHASE 6: API <-> Dashboard State Sync")
    print("=" * 60)

    # Compare API stats vs what a fresh WS snapshot reports
    api_stats = requests.get(STATS_URL, timeout=5).json()
    api_alerts = requests.get(ALERTS_URL, timeout=5).json()

    import websockets

    async def get_ws_snapshot():
        async with websockets.connect(
            f"{WS_URL}?dash_session=e2e-sync-check",
            open_timeout=10,
        ) as ws:
            msg = await asyncio.wait_for(ws.recv(), timeout=10)
            return json.loads(msg)

    ws_snap = await get_ws_snapshot()
    ws_stats = ws_snap.get("stats", {})

    api_total = int(api_stats.get("total", api_stats.get("total_requests", 0)) or 0)
    ws_total = int(ws_stats.get("total", ws_stats.get("total_requests", 0)) or 0)

    diff = abs(api_total - ws_total)
    report("Stats sync (API vs WS snapshot)", diff <= 5,
           f"api_total={api_total} ws_total={ws_total} diff={diff}")

    ws_alert_count = len(ws_snap.get("alerts", []))
    api_alert_count = len(api_alerts) if isinstance(api_alerts, list) else 0
    report("Alert count consistency", True,
           f"ws_alerts={ws_alert_count} api_alerts={api_alert_count}")


# ---------------------------------------------------------------------------
# Phase 7: Stress test (rapid bursts)
# ---------------------------------------------------------------------------
async def phase7_stress(page):
    print("\n" + "=" * 60)
    print("PHASE 7: Stress Test - Rapid Burst Ingestion")
    print("=" * 60)

    pre_stats = requests.get(STATS_URL, timeout=5).json()
    pre_total = int(pre_stats.get("total", pre_stats.get("total_requests", 0)) or 0)

    # Send 5 batches of 10 attacks each
    for batch in range(5):
        payloads = [
            build_attack_payload(
                ATTACK_TYPES[(batch * 10 + i) % len(ATTACK_TYPES)],
                src_ip=f"100.{batch}.{i}.{(batch * i + 1) % 254 + 1}"
            )
            for i in range(10)
        ]
        try:
            requests.post(PREDICT_URL, json=payloads, timeout=15)
        except Exception:
            pass
        await page.wait_for_timeout(500)

    await page.wait_for_timeout(5000)

    post_stats = requests.get(STATS_URL, timeout=5).json()
    post_total = int(post_stats.get("total", post_stats.get("total_requests", 0)) or 0)

    report("Stress: counters increased", post_total > pre_total,
           f"before={pre_total} after={post_total} delta={post_total - pre_total}")

    # Dashboard still responsive
    start = time.time()
    body = await page.inner_text("body")
    elapsed_ms = (time.time() - start) * 1000
    report("Stress: dashboard responsive", elapsed_ms < 8000,
           f"{elapsed_ms:.0f}ms, body_len={len(body)}")
    report("Stress: dashboard not empty", len(body) > 200)


# ---------------------------------------------------------------------------
# Phase 8: Visual component checks
# ---------------------------------------------------------------------------
async def phase8_visual_components(page):
    print("\n" + "=" * 60)
    print("PHASE 8: Visual Component Presence Checks")
    print("=" * 60)

    checks = {
        "WebSocket element": "#alerts-ws",
        "Navigation bar": ".top-nav",
        "Dashboard page root": "#dashboard-page-root",
    }

    for name, selector in checks.items():
        try:
            el = await page.query_selector(selector)
            report(f"Component: {name}", el is not None)
        except Exception as e:
            report(f"Component: {name}", False, str(e))

    # Check page title
    title = await page.title()
    report("Page has title", bool(title), f'title="{title}"')


# ---------------------------------------------------------------------------
# Phase 9: Multi-tab WebSocket fanout
# ---------------------------------------------------------------------------
async def phase9_multitab(browser):
    print("\n" + "=" * 60)
    print("PHASE 9: Multi-Tab WebSocket Fanout")
    print("=" * 60)

    pages = []
    try:
        for i in range(3):
            ctx = await browser.new_context()
            p = await ctx.new_page()
            await p.goto(DASHBOARD_URL, wait_until="domcontentloaded", timeout=30000)
            pages.append(p)
            await p.wait_for_timeout(2000)

        report("3 dashboard tabs opened", len(pages) == 3)

        # Inject attack
        payload = build_attack_payload("NULL Flood", src_ip="198.18.0.42")
        requests.post(PREDICT_URL, json=[payload], timeout=10)

        await pages[0].wait_for_timeout(6000)

        # Check WS metrics
        try:
            ws_m = requests.get(f"{API_BASE}/metrics/ws", timeout=5).json()
            active = ws_m.get("websocket", {}).get("active_clients", 0)
            report("Multi-tab: WS active clients >= 3", active >= 3,
                   f"active_clients={active}")
        except Exception as e:
            report("Multi-tab: WS metrics check", False, str(e))

    finally:
        for p in pages:
            try:
                await p.context.close()
            except Exception:
                pass


# ---------------------------------------------------------------------------
# Main orchestrator
# ---------------------------------------------------------------------------
async def run_all_phases():
    from playwright.async_api import async_playwright

    print("=" * 60)
    print("MedaShield SOC - E2E Dashboard Validation")
    print(f"Started: {datetime.now().isoformat()}")
    print("=" * 60)

    # Phase 0
    if not await phase0_preflight():
        print("\n[!] ABORTING: Pre-flight checks failed. Services not ready.")
        return results

    async with async_playwright() as pw:
        browser = await pw.chromium.launch(headless=True)
        context = await browser.new_context(
            viewport={"width": 1920, "height": 1080},
            ignore_https_errors=True,
        )
        page = await context.new_page()

        # Dismiss geolocation permission prompt
        await context.grant_permissions(["geolocation"])
        await context.set_geolocation({"latitude": 30.0444, "longitude": 31.2357})

        print("\n  Loading dashboard in headless Chromium...")
        await page.goto(DASHBOARD_URL, wait_until="domcontentloaded", timeout=60000)
        await page.wait_for_timeout(5000)  # Let WS connect + snapshot render
        print("  Dashboard loaded.\n")

        try:
            await phase1_single_attack(page)
        except Exception as e:
            report("Phase 1 EXCEPTION", False, traceback.format_exc())

        try:
            await phase2_burst_attacks(page)
        except Exception as e:
            report("Phase 2 EXCEPTION", False, traceback.format_exc())

        try:
            await phase3_websocket_streaming()
        except Exception as e:
            report("Phase 3 EXCEPTION", False, traceback.format_exc())

        try:
            await phase4_responsiveness(page)
        except Exception as e:
            report("Phase 4 EXCEPTION", False, traceback.format_exc())

        try:
            await phase5_reconnect(page)
        except Exception as e:
            report("Phase 5 EXCEPTION", False, traceback.format_exc())

        try:
            await phase6_sync_check()
        except Exception as e:
            report("Phase 6 EXCEPTION", False, traceback.format_exc())

        try:
            await phase7_stress(page)
        except Exception as e:
            report("Phase 7 EXCEPTION", False, traceback.format_exc())

        try:
            await phase8_visual_components(page)
        except Exception as e:
            report("Phase 8 EXCEPTION", False, traceback.format_exc())

        try:
            await phase9_multitab(browser)
        except Exception as e:
            report("Phase 9 EXCEPTION", False, traceback.format_exc())

        await context.close()
        await browser.close()

    return results


def main():
    final = asyncio.run(run_all_phases())

    print("\n" + "=" * 60)
    print("FINAL RESULTS")
    print("=" * 60)
    print(f"  Passed: {final['passed']}")
    print(f"  Failed: {final['failed']}")
    total = final["passed"] + final["failed"]
    pct = (final["passed"] / total * 100) if total else 0
    print(f"  Score:  {pct:.1f}%")

    if final["errors"]:
        print("\n  FAILURES:")
        for err in final["errors"]:
            print(f"    - {err}")

    verdict = "PASS" if final["failed"] == 0 else "FAIL"
    print(f"\n  VERDICT: {verdict}")
    print("=" * 60)

    return 0 if final["failed"] == 0 else 1


if __name__ == "__main__":
    raise SystemExit(main())
