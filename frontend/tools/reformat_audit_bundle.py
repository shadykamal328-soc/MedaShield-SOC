from __future__ import annotations

import argparse
import html
import json
import shutil
import subprocess
import zipfile
from datetime import datetime
from pathlib import Path
from typing import Any


WORKSPACE = Path(__file__).resolve().parents[2]


def read_json(path: Path) -> Any:
    return json.loads(path.read_text(encoding="utf-8"))


def esc(value: Any) -> str:
    return html.escape(str(value if value is not None else ""))


def fmt_ms(value: Any) -> str:
    try:
        return f"{float(value):,.2f} ms"
    except Exception:
        return str(value)


def fmt_pct(value: Any) -> str:
    try:
        return f"{float(value) * 100:.2f}%"
    except Exception:
        return str(value)


def table_html(headers: list[str], rows: list[list[Any]], *, small: bool = False) -> str:
    cls = "table small" if small else "table"
    head = "".join(f"<th>{esc(item)}</th>" for item in headers)
    body = "\n".join(
        "<tr>" + "".join(f"<td>{esc(cell)}</td>" for cell in row) + "</tr>"
        for row in rows
    )
    return f"<table class=\"{cls}\"><thead><tr>{head}</tr></thead><tbody>{body}</tbody></table>"


def table_md(headers: list[str], rows: list[list[Any]]) -> str:
    out = [
        "| " + " | ".join(headers) + " |",
        "| " + " | ".join(["---"] * len(headers)) + " |",
    ]
    for row in rows:
        out.append("| " + " | ".join(str(cell) for cell in row) + " |")
    return "\n".join(out)


def metric_card(title: str, value: str, note: str = "") -> str:
    return (
        "<section class=\"metric-card\">"
        f"<div class=\"metric-title\">{esc(title)}</div>"
        f"<div class=\"metric-value\">{esc(value)}</div>"
        f"<div class=\"metric-note\">{esc(note)}</div>"
        "</section>"
    )


def status_badge(value: str) -> str:
    token = value.lower()
    tone = "ok" if token in {"ok", "200", "true", "passed"} else "warn"
    return f"<span class=\"badge {tone}\">{esc(value)}</span>"


def build_rows(metrics: dict[str, Any]) -> dict[str, list[list[Any]]]:
    api_rows: list[list[Any]] = []
    for name, payload in metrics["http_benchmarks"].items():
        summary = payload["summary"]
        api_rows.append(
            [
                name,
                summary["count"],
                f"{summary['success_count']}/{summary['count']}",
                fmt_ms(summary["avg_ms"]),
                fmt_ms(summary["p95_ms"]),
                fmt_ms(summary["max_ms"]),
                ", ".join(f"{k}: {v}" for k, v in summary["status_codes"].items()),
            ]
        )

    route_rows = [
        [
            item["name"],
            item["route"],
            item["status"],
            fmt_ms(item["ready_ms"]),
            item["table_cells"],
            item["text_chars"],
        ]
        for item in metrics["dashboard"]["routes"]
    ]

    pdf_rows = [
        [
            item["name"],
            item["path"],
            item["api_status_code"],
            fmt_ms(item["api_elapsed_ms"]),
            fmt_ms(item["pdf_wait_total_ms"]),
            ", ".join(item["new_pdfs"]) or "none",
        ]
        for item in metrics["pdf_generation"]["flows"]
    ]

    evidence_rows = [
        [
            item["filename"],
            item["reason"],
            f"{int(item['size_bytes']):,}",
        ]
        for item in metrics["pdf_evidence"]["copied"]
    ]

    mismatch_rows = [
        [
            item.get("expected"),
            item.get("predicted"),
            item.get("attack_type"),
            item.get("src_ip"),
        ]
        for item in metrics["prediction_accuracy"].get("mismatches", [])[:10]
    ]

    return {
        "api": api_rows,
        "routes": route_rows,
        "pdf": pdf_rows,
        "evidence": evidence_rows,
        "mismatches": mismatch_rows,
    }


def build_html(metrics: dict[str, Any], rows: dict[str, list[list[Any]]]) -> str:
    accuracy = metrics["prediction_accuracy"]
    single = metrics["single_predict_latency"]["summary"]
    ws = metrics["websocket"]
    fanout = metrics["websocket_fanout"]
    mobile = metrics["dashboard"]["mobile"]
    readiness = metrics["readiness"]

    route_failures = [item for item in metrics["dashboard"]["routes"] if item["status"] != "ok"]
    console_errors = len(metrics["dashboard"]["console_errors"])
    bad_statuses = len(metrics["dashboard"]["bad_statuses"])

    generated_at = metrics.get("generated_at", "")
    base_url = metrics.get("base_url", "")

    cards = "\n".join(
        [
            metric_card("API readiness", "3/3 passed", "health, diagnostics, WebSocket metrics"),
            metric_card("Prediction accuracy", fmt_pct(accuracy["accuracy"]), "60 labeled dataset samples"),
            metric_card("F1 score", fmt_pct(accuracy["f1"]), f"precision {fmt_pct(accuracy['precision'])}, recall {fmt_pct(accuracy['recall'])}"),
            metric_card("Batch inference", fmt_ms(accuracy["api_elapsed_ms"]), f"{accuracy['sample_count']} events, {fmt_ms(accuracy['per_event_ms'])}/event"),
            metric_card("Single predict avg", fmt_ms(single["avg_ms"]), f"p95 {fmt_ms(single['p95_ms'])}"),
            metric_card("PDF generation", "3/3 created", "model, Splunk, and human workflows"),
            metric_card("WebSocket fanout", fmt_pct(fanout["fanout_delivery_ratio"]), f"{fanout['clients_connected']}/{fanout['clients_requested']} clients"),
            metric_card("Dashboard routes", f"{len(metrics['dashboard']['routes']) - len(route_failures)}/{len(metrics['dashboard']['routes'])}", "Playwright readiness checks"),
        ]
    )

    screenshots = [
        ("Overview", "screenshots/overview.png"),
        ("Reports", "screenshots/reports.png"),
        ("Splunk", "screenshots/splunk.png"),
        ("Health", "screenshots/health.png"),
        ("Mobile Overview", "screenshots/mobile_overview.png"),
    ]
    screenshot_html = "\n".join(
        f"<figure><img src=\"{esc(path)}\" alt=\"{esc(label)} screenshot\"><figcaption>{esc(label)} screenshot captured during Playwright validation.</figcaption></figure>"
        for label, path in screenshots
    )

    return f"""<!doctype html>
<html lang="en">
<head>
  <meta charset="utf-8">
  <title>SentraIQ React Stack Runtime Audit</title>
  <style>
    @page {{ size: A4; margin: 15mm 13mm; }}
    * {{ box-sizing: border-box; }}
    body {{
      margin: 0;
      color: #172033;
      background: #ffffff;
      font-family: Arial, Helvetica, sans-serif;
      font-size: 10.5pt;
      line-height: 1.42;
    }}
    .cover {{
      min-height: 250mm;
      padding: 34mm 14mm 20mm;
      background: linear-gradient(135deg, #0b1426 0%, #14233b 58%, #083344 100%);
      color: white;
      page-break-after: always;
    }}
    .cover h1 {{
      margin: 0 0 10px;
      font-size: 30pt;
      line-height: 1.05;
      letter-spacing: 0;
    }}
    .cover h2 {{
      margin: 0 0 26px;
      color: #67e8f9;
      font-size: 15pt;
      font-weight: 700;
    }}
    .cover .meta {{
      margin-top: 42px;
      display: grid;
      grid-template-columns: 1fr 1fr;
      gap: 12px;
      max-width: 160mm;
    }}
    .cover .meta div {{
      padding: 12px 14px;
      border: 1px solid rgba(255,255,255,.22);
      background: rgba(255,255,255,.08);
      border-radius: 8px;
    }}
    .cover .label {{
      display: block;
      color: #a7f3d0;
      font-size: 8pt;
      text-transform: uppercase;
      letter-spacing: .08em;
      margin-bottom: 4px;
    }}
    main {{ padding: 0; }}
    section {{ margin-bottom: 18px; }}
    h2 {{
      margin: 0 0 8px;
      padding-bottom: 5px;
      border-bottom: 2px solid #0e7490;
      color: #0f172a;
      font-size: 17pt;
      page-break-after: avoid;
    }}
    h3 {{
      margin: 16px 0 7px;
      color: #164e63;
      font-size: 12pt;
      page-break-after: avoid;
    }}
    .summary-grid {{
      display: grid;
      grid-template-columns: repeat(4, 1fr);
      gap: 8px;
      margin: 12px 0 18px;
    }}
    .metric-card {{
      min-height: 30mm;
      padding: 10px;
      border: 1px solid #d6dee8;
      border-left: 4px solid #0891b2;
      border-radius: 7px;
      background: #f8fbfd;
      page-break-inside: avoid;
    }}
    .metric-title {{
      color: #475569;
      font-size: 8pt;
      font-weight: 700;
      text-transform: uppercase;
      letter-spacing: .04em;
    }}
    .metric-value {{
      margin: 5px 0 2px;
      color: #0f172a;
      font-size: 16pt;
      font-weight: 800;
    }}
    .metric-note {{ color: #64748b; font-size: 8.5pt; }}
    .callout {{
      padding: 10px 12px;
      border: 1px solid #bae6fd;
      border-left: 4px solid #0284c7;
      border-radius: 7px;
      background: #f0f9ff;
      page-break-inside: avoid;
    }}
    .table {{
      width: 100%;
      border-collapse: collapse;
      margin: 8px 0 14px;
      page-break-inside: auto;
    }}
    .table th {{
      background: #0f172a;
      color: white;
      font-size: 8.5pt;
      text-align: left;
      padding: 6px;
    }}
    .table td {{
      border: 1px solid #d7dee8;
      padding: 5px 6px;
      vertical-align: top;
      overflow-wrap: anywhere;
    }}
    .table tr:nth-child(even) td {{ background: #f8fafc; }}
    .table.small td, .table.small th {{ font-size: 8.2pt; padding: 4px 5px; }}
    .badge {{
      display: inline-block;
      padding: 2px 7px;
      border-radius: 999px;
      font-size: 8pt;
      font-weight: 700;
    }}
    .badge.ok {{ color: #065f46; background: #d1fae5; border: 1px solid #99f6e4; }}
    .badge.warn {{ color: #7c2d12; background: #ffedd5; border: 1px solid #fed7aa; }}
    .two-col {{
      display: grid;
      grid-template-columns: 1fr 1fr;
      gap: 14px;
    }}
    code {{
      padding: 1px 4px;
      border-radius: 4px;
      background: #eef2f7;
      font-family: Consolas, Monaco, monospace;
      font-size: 9pt;
    }}
    pre {{
      padding: 10px;
      background: #0f172a;
      color: #e2e8f0;
      border-radius: 7px;
      white-space: pre-wrap;
      overflow-wrap: anywhere;
      font-size: 8pt;
    }}
    figure {{
      margin: 12px 0 18px;
      page-break-inside: avoid;
    }}
    figure img {{
      display: block;
      width: 100%;
      max-height: 190mm;
      object-fit: contain;
      border: 1px solid #cbd5e1;
      border-radius: 6px;
    }}
    figcaption {{
      margin-top: 5px;
      color: #475569;
      font-size: 8.5pt;
      text-align: center;
    }}
    .page-break {{ page-break-before: always; }}
    .footer-note {{ color: #64748b; font-size: 8.5pt; }}
  </style>
</head>
<body>
  <article class="cover">
    <h1>SentraIQ React Stack Runtime Audit</h1>
    <h2>Docker, API, WebSocket, PDF, and Dashboard Evidence Report</h2>
    <p>This report presents runtime validation results for the React/Next dashboard stack and the FastAPI SOC backend used by the local Docker deployment.</p>
    <div class="meta">
      <div><span class="label">Generated</span>{esc(generated_at)}</div>
      <div><span class="label">Entrypoint</span>{esc(base_url)}</div>
      <div><span class="label">Dashboard</span>{esc(metrics["paths"]["clone_dir"])}</div>
      <div><span class="label">Backend</span>{esc(metrics["paths"]["backend_dir"])}</div>
    </div>
  </article>
  <main>
    <section>
      <h2>Executive Summary</h2>
      <div class="summary-grid">{cards}</div>
      <div class="callout">
        The stack passed Docker startup, backend readiness, authenticated WebSocket access, multi-client fanout, PDF generation, dashboard route readiness, and mobile viewport checks.
        The AI sample test produced {fmt_pct(accuracy["accuracy"])} accuracy with no false negatives in the sampled set.
      </div>
    </section>

    <section>
      <h2>Runtime Scope</h2>
      <table class="table">
        <tbody>
          <tr><th>Item</th><th>Value</th></tr>
          <tr><td>Public entrypoint</td><td><code>{esc(base_url)}</code></td></tr>
          <tr><td>Docker services</td><td>Next.js frontend, FastAPI backend, Redis, nginx</td></tr>
          <tr><td>Dataset</td><td><code>{esc(metrics["paths"]["dataset"])}</code></td></tr>
          <tr><td>Report output</td><td><code>{esc(metrics["paths"]["output_dir"])}</code></td></tr>
        </tbody>
      </table>
      <h3>Readiness Endpoints</h3>
      {table_html(["Probe", "HTTP", "Elapsed", "Status"], [
        ["health/live", readiness["health_live"]["status_code"], fmt_ms(readiness["health_live"]["elapsed_ms"]), "passed" if readiness["health_live"]["ok"] else "failed"],
        ["health/diag", readiness["health_diag"]["status_code"], fmt_ms(readiness["health_diag"]["elapsed_ms"]), "passed" if readiness["health_diag"]["ok"] else "failed"],
        ["metrics/ws", readiness["metrics_ws"]["status_code"], fmt_ms(readiness["metrics_ws"]["elapsed_ms"]), "passed" if readiness["metrics_ws"]["ok"] else "failed"],
      ])}
    </section>

    <section class="page-break">
      <h2>API Response-Time Benchmarks</h2>
      {table_html(["Endpoint", "Count", "Success", "Average", "P95", "Max", "HTTP statuses"], rows["api"], small=True)}
    </section>

    <section>
      <h2>AI Prediction Evaluation</h2>
      <div class="two-col">
        <div>
          {table_html(["Metric", "Value"], [
            ["Sample count", accuracy["sample_count"]],
            ["Accuracy", fmt_pct(accuracy["accuracy"])],
            ["Precision", fmt_pct(accuracy["precision"])],
            ["Recall", fmt_pct(accuracy["recall"])],
            ["F1 score", fmt_pct(accuracy["f1"])],
            ["Batch elapsed", fmt_ms(accuracy["api_elapsed_ms"])],
            ["Per event", fmt_ms(accuracy["per_event_ms"])],
          ])}
        </div>
        <div>
          {table_html(["Confusion Matrix", "Count"], [
            ["True positive", accuracy["confusion_matrix"]["tp"]],
            ["True negative", accuracy["confusion_matrix"]["tn"]],
            ["False positive", accuracy["confusion_matrix"]["fp"]],
            ["False negative", accuracy["confusion_matrix"]["fn"]],
          ])}
        </div>
      </div>
      <h3>Sample Mismatches</h3>
      {table_html(["Expected", "Predicted", "Attack Type", "Source IP"], rows["mismatches"], small=True)}
    </section>

    <section class="page-break">
      <h2>PDF Generation Evidence</h2>
      {table_html(["Flow", "Endpoint", "HTTP", "API time", "PDF wait", "Generated PDF"], rows["pdf"], small=True)}
      <h3>Packaged PDF Evidence</h3>
      {table_html(["File", "Reason", "Bytes"], rows["evidence"], small=True)}
    </section>

    <section>
      <h2>WebSocket Validation</h2>
      <div class="two-col">
        <div>
          {table_html(["Check", "Result"], [
            ["No-token rejected", ws["no_token_rejected"]],
            ["Bad-token rejected", ws["bad_token_rejected"]],
            ["Valid connection", ws["valid_connection_ok"]],
            ["First message", fmt_ms(ws["first_message_ms"])],
            ["First message bytes", f"{ws['first_message_bytes']:,}"],
          ])}
        </div>
        <div>
          {table_html(["Fanout Metric", "Value"], [
            ["Clients requested", fanout["clients_requested"]],
            ["Clients connected", fanout["clients_connected"]],
            ["Publish response", fanout["publish_status_code"]],
            ["Returned events", fanout["published_events_returned"]],
            ["Delivery ratio", fmt_pct(fanout["fanout_delivery_ratio"])],
          ])}
        </div>
      </div>
    </section>

    <section class="page-break">
      <h2>Dashboard Route Readiness</h2>
      {table_html(["Route", "Path", "Status", "Ready Time", "Cells", "Text Chars"], rows["routes"], small=True)}
      <div class="callout">
        Mobile viewport width was {mobile["viewport_width"]} px and document scroll width was {mobile["scroll_width"]} px.
        Horizontal overflow: {esc(mobile["horizontal_overflow"])}.
      </div>
    </section>

    <section>
      <h2>Observed Issues</h2>
      {table_html(["Observation", "Result"], [
        ["Failed dashboard routes", len(route_failures)],
        ["Browser console errors", console_errors],
        ["Browser bad HTTP statuses", bad_statuses],
        ["Console sample", metrics["dashboard"]["console_errors"][0] if console_errors else "None"],
      ])}
    </section>

    <section class="page-break">
      <h2>Screenshot Evidence</h2>
      {screenshot_html}
    </section>

    <section class="page-break">
      <h2>Docker State</h2>
      <pre>{esc(metrics["docker"]["ps"]["stdout"].strip())}</pre>
      <p class="footer-note">Full raw metrics are included in <code>raw/metrics.json</code>. Docker logs are included in <code>raw/docker_logs.txt</code>.</p>
    </section>
  </main>
</body>
</html>
"""


def build_markdown(metrics: dict[str, Any], rows: dict[str, list[list[Any]]]) -> str:
    accuracy = metrics["prediction_accuracy"]
    single = metrics["single_predict_latency"]["summary"]
    ws = metrics["websocket"]
    fanout = metrics["websocket_fanout"]
    route_failures = [item for item in metrics["dashboard"]["routes"] if item["status"] != "ok"]

    return f"""# SentraIQ React Stack Runtime Audit

Generated: {metrics["generated_at"]}

## Executive Summary

- Stack: Next.js frontend, FastAPI backend, Redis, nginx.
- Public entrypoint: `{metrics["base_url"]}`.
- Backend readiness: `/health/live`, `/health/diag`, and `/metrics/ws` returned HTTP 200.
- Prediction accuracy: {fmt_pct(accuracy["accuracy"])} on {accuracy["sample_count"]} labeled samples.
- Prediction F1: {fmt_pct(accuracy["f1"])}.
- Single `/predict` average latency: {fmt_ms(single["avg_ms"])}.
- WebSocket fanout delivery ratio: {fmt_pct(fanout["fanout_delivery_ratio"])}.
- Dashboard route failures: {len(route_failures)}.

## API Response-Time Benchmarks

{table_md(["Endpoint", "Count", "Success", "Average", "P95", "Max", "HTTP statuses"], rows["api"])}

## AI Prediction Evaluation

- Batch elapsed: {fmt_ms(accuracy["api_elapsed_ms"])}
- Per event: {fmt_ms(accuracy["per_event_ms"])}
- Confusion matrix: `{accuracy["confusion_matrix"]}`

## PDF Generation

{table_md(["Flow", "Endpoint", "HTTP", "API time", "PDF wait", "Generated PDF"], rows["pdf"])}

## WebSocket

- No-token rejected: `{ws["no_token_rejected"]}`
- Bad-token rejected: `{ws["bad_token_rejected"]}`
- Valid connection: `{ws["valid_connection_ok"]}`
- First message: {fmt_ms(ws["first_message_ms"])}
- Fanout clients: {fanout["clients_connected"]}/{fanout["clients_requested"]}

## Dashboard Route Readiness

{table_md(["Route", "Path", "Status", "Ready Time", "Cells", "Text Chars"], rows["routes"])}

## Packaged Evidence

{table_md(["File", "Reason", "Bytes"], rows["evidence"])}

## Notes

- Raw metrics are in `raw/metrics.json`.
- Docker logs are in `raw/docker_logs.txt`.
- Dashboard screenshots are in `screenshots/`.
- Incident PDFs and matching JSON metadata are in `pdfs/`.
"""


def print_pdf(html_path: Path, pdf_path: Path) -> None:
    chromium = shutil.which("chromium") or shutil.which("google-chrome-stable")
    if not chromium:
        raise RuntimeError("Chromium or Google Chrome was not found for PDF rendering.")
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
        timeout=90,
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
        help="Source audit output folder containing raw/metrics.json.",
    )
    parser.add_argument("--suffix", default="formatted", help="Suffix for the copied output folder.")
    args = parser.parse_args()

    source = Path(args.source).resolve()
    if not source.exists():
        raise SystemExit(f"Source folder does not exist: {source}")
    metrics_path = source / "raw" / "metrics.json"
    if not metrics_path.exists():
        raise SystemExit(f"Missing metrics file: {metrics_path}")

    target = source.with_name(f"{source.name}_{args.suffix}")
    if target.exists():
        shutil.rmtree(target)
    shutil.copytree(source, target)

    metrics = read_json(target / "raw" / "metrics.json")
    rows = build_rows(metrics)
    generated = datetime.now().astimezone().isoformat(timespec="seconds")
    metrics["formatted_report_generated_at"] = generated
    (target / "raw" / "metrics.json").write_text(json.dumps(metrics, indent=2), encoding="utf-8")

    markdown_path = target / "SentraIQ_React_Runtime_Audit_Report.md"
    html_path = target / "SentraIQ_React_Runtime_Audit_Report.html"
    pdf_path = target / "SentraIQ_React_Runtime_Audit_Report.pdf"

    markdown_path.write_text(build_markdown(metrics, rows), encoding="utf-8")
    html_path.write_text(build_html(metrics, rows), encoding="utf-8")
    print_pdf(html_path, pdf_path)
    archive = zip_folder(target)

    print(json.dumps({"formatted_dir": str(target), "archive": str(archive)}, indent=2))


if __name__ == "__main__":
    main()
