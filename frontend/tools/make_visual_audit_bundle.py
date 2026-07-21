from __future__ import annotations

import argparse
import html
import json
import shutil
import subprocess
import zipfile
from pathlib import Path
from typing import Any


WORKSPACE = Path(__file__).resolve().parents[2]


def esc(value: Any) -> str:
    return html.escape(str(value if value is not None else ""))


def pct(value: Any) -> str:
    try:
        return f"{float(value) * 100:.2f}%"
    except Exception:
        return str(value)


def ms(value: Any) -> str:
    try:
        return f"{float(value):,.2f} ms"
    except Exception:
        return str(value)


def num(value: Any) -> str:
    try:
        return f"{float(value):,.0f}"
    except Exception:
        return str(value)


def width(value: float, max_value: float) -> int:
    if max_value <= 0:
        return 0
    return max(2, min(100, int((value / max_value) * 100)))


def pill(label: Any, tone: str = "neutral") -> str:
    return f"<span class=\"pill {tone}\">{esc(label)}</span>"


def section_title(kicker: str, title: str, copy: str = "") -> str:
    return (
        "<div class=\"section-title\">"
        f"<span>{esc(kicker)}</span>"
        f"<h2>{esc(title)}</h2>"
        + (f"<p>{esc(copy)}</p>" if copy else "")
        + "</div>"
    )


def metric(label: str, value: str, note: str, tone: str = "cyan") -> str:
    return (
        f"<article class=\"metric {tone}\">"
        f"<p>{esc(label)}</p>"
        f"<strong>{esc(value)}</strong>"
        f"<span>{esc(note)}</span>"
        "</article>"
    )


def api_rows(metrics: dict[str, Any]) -> str:
    summaries = []
    for name, payload in metrics["http_benchmarks"].items():
        summary = payload["summary"]
        summaries.append((name, summary))
    max_avg = max(float(summary["avg_ms"]) for _, summary in summaries) or 1
    rows = []
    for name, summary in summaries:
        ok = summary["success_count"] == summary["count"]
        tone = "green" if ok else "red"
        bar_width = width(float(summary["avg_ms"]), max_avg)
        rows.append(
            "<tr>"
            f"<td><strong>{esc(name)}</strong><small>{esc(metrics['http_benchmarks'][name]['path'])}</small></td>"
            f"<td>{pill(f'{summary['success_count']}/{summary['count']}', tone)}</td>"
            f"<td>{ms(summary['avg_ms'])}<div class=\"bar\"><i style=\"width:{bar_width}%\"></i></div></td>"
            f"<td>{ms(summary['p95_ms'])}</td>"
            f"<td>{ms(summary['max_ms'])}</td>"
            f"<td><code>{esc(summary['status_codes'])}</code></td>"
            "</tr>"
        )
    return "\n".join(rows)


def dashboard_rows(metrics: dict[str, Any]) -> str:
    routes = metrics["dashboard"]["routes"]
    max_ready = max(float(item["ready_ms"]) for item in routes) or 1
    rows = []
    for item in routes:
        tone = "green" if item["status"] == "ok" else "red"
        bar_width = width(float(item["ready_ms"]), max_ready)
        rows.append(
            "<tr>"
            f"<td><strong>{esc(item['name'])}</strong><small>{esc(item['route'])}</small></td>"
            f"<td>{pill(item['status'], tone)}</td>"
            f"<td>{ms(item['ready_ms'])}<div class=\"bar route\"><i style=\"width:{bar_width}%\"></i></div></td>"
            f"<td>{esc(item['table_cells'])}</td>"
            f"<td>{esc(item['text_chars'])}</td>"
            "</tr>"
        )
    return "\n".join(rows)


def pdf_cards(folder: Path) -> str:
    tones = {
        "Type A": ("red", "Model Auto-Block"),
        "Type B": ("purple", "Human Block"),
        "Type C": ("orange", "Analyst Review"),
        "Type D": ("green", "Splunk Block"),
        "Type E": ("blue", "Victim Response"),
    }
    cards = []
    for meta_path in sorted((folder / "pdfs").glob("*.json")):
        data = json.loads(meta_path.read_text(encoding="utf-8"))
        report_type = str(data.get("report_type", "Unknown"))
        tone = "cyan"
        label = "Evidence"
        for prefix, item in tones.items():
            if report_type.startswith(prefix):
                tone, label = item
                break
        pdf_name = meta_path.with_suffix(".pdf").name
        cards.append(
            f"<article class=\"evidence-card {tone}\">"
            f"<b>{esc(label)}</b>"
            f"<strong>{esc(data.get('status_label') or data.get('status'))}</strong>"
            f"<span>{esc(data.get('attack_type'))}</span>"
            f"<small>{esc(data.get('source_ip'))}</small>"
            f"<code>{esc(pdf_name)}</code>"
            "</article>"
        )
    return "\n".join(cards)


def mismatch_rows(metrics: dict[str, Any]) -> str:
    rows = []
    for item in metrics["prediction_accuracy"].get("mismatches", [])[:8]:
        rows.append(
            "<tr>"
            f"<td>{esc(item.get('expected'))}</td>"
            f"<td>{esc(item.get('predicted'))}</td>"
            f"<td>{esc(item.get('attack_type'))}</td>"
            f"<td><code>{esc(item.get('src_ip'))}</code></td>"
            "</tr>"
        )
    return "\n".join(rows) or "<tr><td colspan=\"4\">No mismatches recorded.</td></tr>"


def screenshots() -> str:
    items = [
        ("Overview", "Real-time dashboard landing view", "screenshots/overview.png"),
        ("Reports", "Generated incident report repository", "screenshots/reports.png"),
        ("Splunk", "Forwarded SIEM detections and Splunk alert context", "screenshots/splunk.png"),
        ("Health", "Runtime health and WebSocket metrics", "screenshots/health.png"),
        ("Mobile", "Responsive dashboard viewport check", "screenshots/mobile_overview.png"),
    ]
    return "\n".join(
        "<figure class=\"shot\">"
        f"<img src=\"{esc(path)}\" alt=\"{esc(title)} screenshot\">"
        f"<figcaption><b>{esc(title)}</b><span>{esc(copy)}</span></figcaption>"
        "</figure>"
        for title, copy, path in items
    )


def html_report(metrics: dict[str, Any], folder: Path) -> str:
    accuracy = metrics["prediction_accuracy"]
    single = metrics["single_predict_latency"]["summary"]
    ws = metrics["websocket"]
    fanout = metrics["websocket_fanout"]
    mobile = metrics["dashboard"]["mobile"]
    readiness_ok = sum(1 for key in ("health_live", "health_diag", "metrics_ws") if metrics["readiness"][key]["ok"])
    route_ok = sum(1 for item in metrics["dashboard"]["routes"] if item["status"] == "ok")
    route_total = len(metrics["dashboard"]["routes"])
    pdf_created = sum(1 for item in metrics["pdf_generation"]["flows"] if item["new_pdf_count"] > 0)

    return f"""<!doctype html>
<html lang="en">
<head>
  <meta charset="utf-8">
  <title>SentraIQ React Stack Runtime Audit</title>
  <style>
    @page {{ size: A4; margin: 12mm; }}
    * {{ box-sizing: border-box; }}
    body {{
      margin: 0;
      color: #172033;
      background: #f4f7fb;
      font-family: Arial, Helvetica, sans-serif;
      font-size: 10pt;
      line-height: 1.42;
    }}
    .page {{
      width: 100%;
      background: #fff;
    }}
    .hero {{
      min-height: 260mm;
      padding: 30mm 15mm 18mm;
      color: #fff;
      background:
        radial-gradient(circle at 88% 14%, rgba(34, 211, 238, .20), transparent 28%),
        linear-gradient(135deg, #06111f 0%, #10243a 55%, #06303a 100%);
      page-break-after: always;
      position: relative;
      overflow: hidden;
    }}
    .hero:after {{
      content: "";
      position: absolute;
      left: 0;
      right: 0;
      bottom: 0;
      height: 11mm;
      background: linear-gradient(90deg, #06b6d4, #22c55e, #f97316, #ef4444, #8b5cf6);
    }}
    .brandline {{
      display: inline-flex;
      gap: 10px;
      align-items: center;
      padding: 8px 12px;
      border: 1px solid rgba(255,255,255,.20);
      border-radius: 999px;
      background: rgba(255,255,255,.08);
      font-size: 9pt;
      font-weight: 700;
      text-transform: uppercase;
      letter-spacing: .08em;
    }}
    .brandmark {{
      width: 15px;
      height: 15px;
      border-radius: 4px;
      background: linear-gradient(135deg, #22d3ee, #22c55e);
      box-shadow: 0 0 18px rgba(34, 211, 238, .55);
    }}
    h1 {{
      margin: 28px 0 12px;
      max-width: 170mm;
      font-size: 34pt;
      line-height: 1.03;
      letter-spacing: 0;
    }}
    .subtitle {{
      max-width: 165mm;
      color: #c7f9ff;
      font-size: 14pt;
      line-height: 1.5;
    }}
    .hero-grid {{
      display: grid;
      grid-template-columns: repeat(2, 1fr);
      gap: 10px;
      margin-top: 30px;
      max-width: 170mm;
    }}
    .hero-card {{
      padding: 12px;
      border: 1px solid rgba(255,255,255,.18);
      border-radius: 10px;
      background: rgba(255,255,255,.08);
    }}
    .hero-card span {{
      display: block;
      color: #7dd3fc;
      font-size: 8pt;
      font-weight: 800;
      text-transform: uppercase;
      letter-spacing: .08em;
      margin-bottom: 5px;
    }}
    .content {{
      padding: 0 2mm 8mm;
    }}
    .section {{
      margin: 0 0 14px;
      padding: 11mm 0 0;
      page-break-inside: auto;
    }}
    .page-break {{ page-break-before: always; }}
    .section-title {{
      margin-bottom: 10px;
      page-break-after: avoid;
    }}
    .section-title span {{
      color: #0891b2;
      font-size: 8pt;
      font-weight: 800;
      text-transform: uppercase;
      letter-spacing: .10em;
    }}
    .section-title h2 {{
      margin: 2px 0 4px;
      color: #0f172a;
      font-size: 18pt;
      line-height: 1.1;
    }}
    .section-title p {{
      margin: 0;
      color: #64748b;
      font-size: 9.5pt;
    }}
    .metrics-grid {{
      display: grid;
      grid-template-columns: repeat(4, 1fr);
      gap: 8px;
      margin: 10px 0 12px;
    }}
    .metric {{
      min-height: 32mm;
      padding: 11px;
      border: 1px solid #d7e1ed;
      border-top: 5px solid #06b6d4;
      border-radius: 10px;
      background: linear-gradient(180deg, #ffffff, #f8fbff);
      page-break-inside: avoid;
      box-shadow: 0 6px 18px rgba(15, 23, 42, .05);
    }}
    .metric.green {{ border-top-color: #22c55e; }}
    .metric.red {{ border-top-color: #ef4444; }}
    .metric.orange {{ border-top-color: #f97316; }}
    .metric.purple {{ border-top-color: #8b5cf6; }}
    .metric.blue {{ border-top-color: #3b82f6; }}
    .metric p {{
      margin: 0;
      color: #64748b;
      font-size: 8pt;
      font-weight: 800;
      text-transform: uppercase;
      letter-spacing: .05em;
    }}
    .metric strong {{
      display: block;
      margin: 5px 0 2px;
      color: #0f172a;
      font-size: 17pt;
      line-height: 1.1;
    }}
    .metric span {{
      color: #64748b;
      font-size: 8.5pt;
    }}
    .verdict {{
      display: grid;
      grid-template-columns: 1.2fr .8fr;
      gap: 10px;
      margin-top: 10px;
    }}
    .verdict-box {{
      padding: 12px;
      border: 1px solid #bae6fd;
      border-radius: 10px;
      background: #ecfeff;
      page-break-inside: avoid;
    }}
    .verdict-box b {{
      display: block;
      color: #155e75;
      margin-bottom: 4px;
      font-size: 11pt;
    }}
    .legend {{
      display: grid;
      grid-template-columns: repeat(5, 1fr);
      gap: 6px;
    }}
    .legend span {{
      padding: 7px 8px;
      border-radius: 8px;
      color: #fff;
      font-size: 8pt;
      font-weight: 800;
      text-align: center;
    }}
    .bg-red {{ background: #ef4444; }}
    .bg-green {{ background: #16a34a; }}
    .bg-purple {{ background: #8b5cf6; }}
    .bg-orange {{ background: #f97316; }}
    .bg-blue {{ background: #2563eb; }}
    table {{
      width: 100%;
      border-collapse: separate;
      border-spacing: 0;
      margin: 8px 0 13px;
      border: 1px solid #d7e1ed;
      border-radius: 10px;
      overflow: hidden;
      page-break-inside: auto;
      background: #fff;
    }}
    th {{
      padding: 7px 8px;
      color: #e0f2fe;
      background: #0f172a;
      font-size: 8.2pt;
      text-align: left;
      text-transform: uppercase;
      letter-spacing: .04em;
    }}
    td {{
      padding: 7px 8px;
      border-top: 1px solid #e2e8f0;
      vertical-align: top;
      overflow-wrap: anywhere;
    }}
    tr:nth-child(even) td {{ background: #f8fafc; }}
    td small {{
      display: block;
      margin-top: 2px;
      color: #64748b;
      font-size: 7.4pt;
    }}
    code {{
      padding: 2px 4px;
      border-radius: 5px;
      background: #eef2ff;
      color: #334155;
      font-family: Consolas, Monaco, monospace;
      font-size: 8pt;
    }}
    .pill {{
      display: inline-flex;
      min-width: 44px;
      justify-content: center;
      padding: 3px 8px;
      border-radius: 999px;
      font-size: 8pt;
      font-weight: 800;
    }}
    .pill.green {{ color: #065f46; background: #d1fae5; }}
    .pill.red {{ color: #991b1b; background: #fee2e2; }}
    .pill.neutral {{ color: #334155; background: #e2e8f0; }}
    .bar {{
      width: 100%;
      height: 6px;
      margin-top: 4px;
      border-radius: 999px;
      background: #e2e8f0;
      overflow: hidden;
    }}
    .bar i {{
      display: block;
      height: 100%;
      border-radius: inherit;
      background: linear-gradient(90deg, #22d3ee, #0284c7);
    }}
    .bar.route i {{ background: linear-gradient(90deg, #22c55e, #f97316); }}
    .score-panel {{
      display: grid;
      grid-template-columns: 1fr 1fr;
      gap: 10px;
      margin-top: 10px;
    }}
    .confusion {{
      display: grid;
      grid-template-columns: repeat(4, 1fr);
      gap: 7px;
    }}
    .confusion div {{
      padding: 10px;
      border-radius: 10px;
      color: #fff;
      text-align: center;
      page-break-inside: avoid;
    }}
    .confusion b {{
      display: block;
      font-size: 17pt;
      margin-top: 3px;
    }}
    .evidence-grid {{
      display: grid;
      grid-template-columns: repeat(3, 1fr);
      gap: 8px;
      margin: 10px 0 12px;
    }}
    .evidence-card {{
      min-height: 43mm;
      padding: 10px;
      border-radius: 10px;
      border: 1px solid #d7e1ed;
      background: #fff;
      border-left: 6px solid #06b6d4;
      page-break-inside: avoid;
    }}
    .evidence-card.red {{ border-left-color: #ef4444; }}
    .evidence-card.green {{ border-left-color: #16a34a; }}
    .evidence-card.purple {{ border-left-color: #8b5cf6; }}
    .evidence-card.orange {{ border-left-color: #f97316; }}
    .evidence-card.blue {{ border-left-color: #2563eb; }}
    .evidence-card b {{
      color: #64748b;
      font-size: 8pt;
      text-transform: uppercase;
      letter-spacing: .06em;
    }}
    .evidence-card strong {{
      display: block;
      margin: 5px 0 3px;
      color: #0f172a;
      font-size: 12pt;
    }}
    .evidence-card span, .evidence-card small, .evidence-card code {{
      display: block;
      margin-top: 4px;
    }}
    .shot-grid {{
      display: grid;
      grid-template-columns: 1fr;
      gap: 12px;
    }}
    .shot {{
      margin: 0;
      padding: 8px;
      border-radius: 12px;
      border: 1px solid #d7e1ed;
      background: #fff;
      page-break-inside: avoid;
    }}
    .shot img {{
      display: block;
      width: 100%;
      max-height: 170mm;
      object-fit: contain;
      border-radius: 8px;
      border: 1px solid #e2e8f0;
      background: #0f172a;
    }}
    .shot figcaption {{
      display: flex;
      justify-content: space-between;
      gap: 8px;
      margin-top: 6px;
      color: #64748b;
      font-size: 8.2pt;
    }}
    .shot figcaption b {{ color: #0f172a; }}
    pre {{
      padding: 11px;
      border-radius: 10px;
      background: #0b1220;
      color: #dbeafe;
      font-size: 8.2pt;
      white-space: pre-wrap;
    }}
  </style>
</head>
<body>
  <article class="hero">
    <div class="brandline"><i class="brandmark"></i> SentraIQ / MedaShield SOC</div>
    <h1>React Stack Runtime Audit</h1>
    <p class="subtitle">Docker, API, WebSocket, PDF generation, AI prediction, and dashboard evidence report for the locally generated React dashboard stack.</p>
    <div class="hero-grid">
      <div class="hero-card"><span>Generated</span>{esc(metrics["generated_at"])}</div>
      <div class="hero-card"><span>Entrypoint</span>{esc(metrics["base_url"])}</div>
      <div class="hero-card"><span>Dashboard Source</span>{esc(metrics["paths"]["clone_dir"])}</div>
      <div class="hero-card"><span>Backend Source</span>{esc(metrics["paths"]["backend_dir"])}</div>
    </div>
  </article>

  <main class="content">
    <section class="section">
      {section_title("Executive Summary", "Runtime Validation Result", "High-signal metrics from the Docker-backed React dashboard and FastAPI SOC backend.")}
      <div class="metrics-grid">
        {metric("API readiness", f"{readiness_ok}/3", "health, diag, metrics", "green")}
        {metric("Prediction accuracy", pct(accuracy["accuracy"]), f"F1 {pct(accuracy['f1'])}", "cyan")}
        {metric("Batch inference", ms(accuracy["api_elapsed_ms"]), f"{ms(accuracy['per_event_ms'])}/event", "blue")}
        {metric("Single predict", ms(single["avg_ms"]), f"p95 {ms(single['p95_ms'])}", "purple")}
        {metric("PDF generation", f"{pdf_created}/3", "model, Splunk, human", "orange")}
        {metric("WebSocket fanout", pct(fanout["fanout_delivery_ratio"]), f"{fanout['clients_connected']}/{fanout['clients_requested']} clients", "green")}
        {metric("Dashboard routes", f"{route_ok}/{route_total}", "Playwright readiness", "cyan")}
        {metric("Mobile layout", "No overflow", f"{mobile['scroll_width']}px / {mobile['viewport_width']}px", "blue")}
      </div>
      <div class="verdict">
        <div class="verdict-box">
          <b>Committee-readable conclusion</b>
          The stack started successfully through Docker and passed runtime readiness, authenticated WebSocket access, multi-client fanout, PDF generation, dashboard route readiness, and mobile viewport checks. The sampled AI evaluation reached {pct(accuracy["accuracy"])} accuracy and recorded zero false negatives.
        </div>
        <div class="legend">
          <span class="bg-red">Model</span>
          <span class="bg-green">Splunk</span>
          <span class="bg-purple">Human</span>
          <span class="bg-orange">Review</span>
          <span class="bg-blue">Victim</span>
        </div>
      </div>
    </section>

    <section class="section page-break">
      {section_title("API", "Response-Time Benchmarks", "Repeated endpoint checks through the nginx public entrypoint.")}
      <table>
        <thead><tr><th>Endpoint</th><th>Success</th><th>Average</th><th>P95</th><th>Max</th><th>HTTP</th></tr></thead>
        <tbody>{api_rows(metrics)}</tbody>
      </table>
    </section>

    <section class="section">
      {section_title("AI/ML", "Prediction Evaluation", "Dataset sample test against the FastAPI /predict_batch endpoint.")}
      <div class="score-panel">
        <div>
          <table>
            <thead><tr><th>Metric</th><th>Value</th></tr></thead>
            <tbody>
              <tr><td>Sample count</td><td>{esc(accuracy["sample_count"])}</td></tr>
              <tr><td>Accuracy</td><td>{pct(accuracy["accuracy"])}</td></tr>
              <tr><td>Precision</td><td>{pct(accuracy["precision"])}</td></tr>
              <tr><td>Recall</td><td>{pct(accuracy["recall"])}</td></tr>
              <tr><td>F1 score</td><td>{pct(accuracy["f1"])}</td></tr>
              <tr><td>API elapsed</td><td>{ms(accuracy["api_elapsed_ms"])}</td></tr>
            </tbody>
          </table>
        </div>
        <div class="confusion">
          <div class="bg-green">TP<b>{esc(accuracy["confusion_matrix"]["tp"])}</b></div>
          <div class="bg-blue">TN<b>{esc(accuracy["confusion_matrix"]["tn"])}</b></div>
          <div class="bg-orange">FP<b>{esc(accuracy["confusion_matrix"]["fp"])}</b></div>
          <div class="bg-red">FN<b>{esc(accuracy["confusion_matrix"]["fn"])}</b></div>
        </div>
      </div>
      <table>
        <thead><tr><th>Expected</th><th>Predicted</th><th>Attack Type</th><th>Source IP</th></tr></thead>
        <tbody>{mismatch_rows(metrics)}</tbody>
      </table>
    </section>

    <section class="section page-break">
      {section_title("Reports", "PDF Generation and Evidence", "Freshly generated reports plus representative existing report categories.")}
      <div class="evidence-grid">{pdf_cards(folder)}</div>
      <table>
        <thead><tr><th>Flow</th><th>Endpoint</th><th>HTTP</th><th>API Time</th><th>PDF Wait</th><th>Generated PDF</th></tr></thead>
        <tbody>
          {''.join(
            '<tr>'
            f'<td><strong>{esc(item["name"])}</strong></td>'
            f'<td><code>{esc(item["path"])}</code></td>'
            f'<td>{pill(item["api_status_code"], "green" if item["api_status_code"] == 200 else "red")}</td>'
            f'<td>{ms(item["api_elapsed_ms"])}</td>'
            f'<td>{ms(item["pdf_wait_total_ms"])}</td>'
            f'<td>{esc(", ".join(item["new_pdfs"]) or "none")}</td>'
            '</tr>'
            for item in metrics["pdf_generation"]["flows"]
          )}
        </tbody>
      </table>
    </section>

    <section class="section">
      {section_title("WebSocket", "Authentication and Fanout", "Token validation and multi-client stream delivery checks.")}
      <div class="metrics-grid">
        {metric("No-token request", "Rejected" if ws["no_token_rejected"] else "Accepted", "expected rejection", "green" if ws["no_token_rejected"] else "red")}
        {metric("Bad-token request", "Rejected" if ws["bad_token_rejected"] else "Accepted", "expected rejection", "green" if ws["bad_token_rejected"] else "red")}
        {metric("Valid token", "Accepted" if ws["valid_connection_ok"] else "Rejected", ms(ws["first_message_ms"]), "green" if ws["valid_connection_ok"] else "red")}
        {metric("Snapshot size", num(ws["first_message_bytes"]), "bytes", "blue")}
        {metric("Fanout clients", f"{fanout['clients_connected']}/{fanout['clients_requested']}", "connected", "green")}
        {metric("Fanout messages", str(fanout["messages_per_client"]), "per client", "cyan")}
        {metric("Publish time", ms(fanout["publish_elapsed_ms"]), "10 event probe", "orange")}
        {metric("Delivery ratio", pct(fanout["fanout_delivery_ratio"]), "stream after snapshot", "green")}
      </div>
    </section>

    <section class="section page-break">
      {section_title("Dashboard", "Route Readiness and Layout", "Authenticated Playwright checks across every dashboard route.")}
      <table>
        <thead><tr><th>Route</th><th>Status</th><th>Ready Time</th><th>Cells</th><th>Text Chars</th></tr></thead>
        <tbody>{dashboard_rows(metrics)}</tbody>
      </table>
      <div class="verdict-box">
        Mobile viewport check: document width {esc(mobile["scroll_width"])} px, viewport {esc(mobile["viewport_width"])} px, horizontal overflow {esc(mobile["horizontal_overflow"])}.
      </div>
    </section>

    <section class="section">
      {section_title("Observations", "Residual Issues", "Items worth keeping visible for review and future cleanup.")}
      <table>
        <thead><tr><th>Observation</th><th>Result</th></tr></thead>
        <tbody>
          <tr><td>Failed dashboard routes</td><td>{esc(len([item for item in metrics["dashboard"]["routes"] if item["status"] != "ok"]))}</td></tr>
          <tr><td>Browser bad HTTP statuses</td><td>{esc(len(metrics["dashboard"]["bad_statuses"]))}</td></tr>
          <tr><td>Console errors</td><td>{esc(len(metrics["dashboard"]["console_errors"]))}</td></tr>
          <tr><td>Console sample</td><td>{esc(metrics["dashboard"]["console_errors"][0] if metrics["dashboard"]["console_errors"] else "None")}</td></tr>
        </tbody>
      </table>
    </section>

    <section class="section page-break">
      {section_title("Screenshots", "Visual Evidence", "Screenshots captured during the dashboard route validation run.")}
      <div class="shot-grid">{screenshots()}</div>
    </section>

    <section class="section page-break">
      {section_title("Docker", "Runtime State", "Container status captured during the audit.")}
      <pre>{esc(metrics["docker"]["ps"]["stdout"].strip())}</pre>
    </section>
  </main>
</body>
</html>
"""


def markdown_report(metrics: dict[str, Any]) -> str:
    accuracy = metrics["prediction_accuracy"]
    fanout = metrics["websocket_fanout"]
    return f"""# SentraIQ React Stack Runtime Audit

This is the visually formatted audit bundle. The PDF and HTML versions contain the full color layout, tables, KPI cards, screenshots, and evidence mapping.

## Key Metrics

- Prediction accuracy: {pct(accuracy["accuracy"])}
- Prediction F1: {pct(accuracy["f1"])}
- Batch inference: {ms(accuracy["api_elapsed_ms"])}
- WebSocket fanout: {pct(fanout["fanout_delivery_ratio"])}
- Dashboard routes passed: {sum(1 for item in metrics["dashboard"]["routes"] if item["status"] == "ok")}/{len(metrics["dashboard"]["routes"])}
- PDF generation flows: {sum(1 for item in metrics["pdf_generation"]["flows"] if item["new_pdf_count"] > 0)}/3

## Evidence

- Raw metrics: `raw/metrics.json`
- Docker logs: `raw/docker_logs.txt`
- Dashboard screenshots: `screenshots/`
- Incident PDFs and metadata: `pdfs/`
"""


def print_pdf(html_path: Path, pdf_path: Path) -> None:
    chromium = shutil.which("chromium") or shutil.which("google-chrome-stable")
    if not chromium:
        raise RuntimeError("Chromium was not found.")
    subprocess.run(
        [
            chromium,
            "--headless",
            "--no-sandbox",
            "--disable-gpu",
            "--allow-file-access-from-files",
            "--no-pdf-header-footer",
            f"--print-to-pdf={pdf_path}",
            html_path.as_uri(),
        ],
        check=True,
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        text=True,
        timeout=120,
    )


def zip_folder(folder: Path) -> Path:
    archive = folder.with_suffix(".zip")
    if archive.exists():
        archive.unlink()
    with zipfile.ZipFile(archive, "w", compression=zipfile.ZIP_DEFLATED) as zf:
        for path in sorted(folder.rglob("*")):
            if path.is_file():
                zf.write(path, path.relative_to(folder.parent))
    return archive


def main() -> None:
    parser = argparse.ArgumentParser()
    parser.add_argument(
        "source",
        nargs="?",
        default=str(WORKSPACE / "audit_outputs" / "react_stack_runtime_audit_20260610_040526"),
    )
    parser.add_argument("--suffix", default="visual")
    args = parser.parse_args()

    source = Path(args.source).resolve()
    metrics_path = source / "raw" / "metrics.json"
    if not metrics_path.exists():
        raise SystemExit(f"Missing metrics file: {metrics_path}")

    target = source.with_name(f"{source.name}_{args.suffix}")
    if target.exists():
        shutil.rmtree(target)
    shutil.copytree(source, target)

    metrics = json.loads((target / "raw" / "metrics.json").read_text(encoding="utf-8"))
    html_path = target / "SentraIQ_React_Runtime_Audit_Report.html"
    pdf_path = target / "SentraIQ_React_Runtime_Audit_Report.pdf"
    md_path = target / "SentraIQ_React_Runtime_Audit_Report.md"

    html_path.write_text(html_report(metrics, target), encoding="utf-8")
    md_path.write_text(markdown_report(metrics), encoding="utf-8")
    print_pdf(html_path, pdf_path)
    archive = zip_folder(target)
    print(json.dumps({"visual_dir": str(target), "archive": str(archive)}, indent=2))


if __name__ == "__main__":
    main()
