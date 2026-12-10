"""JSON and HTML security report generation utilities."""

import html
import json
from pathlib import Path
from typing import Dict, Optional

from datasecure import __version__
from datasecure.core.exceptions import DataSecureError
from datasecure.core.models import Finding, ScanResult, Severity

_SEVERITY_STYLES: Dict[Severity, str] = {
    Severity.CRITICAL: "background:#4c1d95;color:#f5f3ff;border:1px solid #8b5cf6;",
    Severity.HIGH: "background:#7f1d1d;color:#fef2f2;border:1px solid #ef4444;",
    Severity.MEDIUM: "background:#78350f;color:#fffbeb;border:1px solid #f59e0b;",
    Severity.LOW: "background:#1e3a8a;color:#eff6ff;border:1px solid #3b82f6;",
    Severity.INFO: "background:#164e63;color:#ecfeff;border:1px solid #06b6d4;",
}


def generate_json_report(result: ScanResult) -> str:
    """Serialize a ScanResult into a formatted JSON security report."""
    payload = result.model_dump(mode="json")
    payload["tool"] = "DataSecure"
    payload["version"] = __version__
    return json.dumps(payload, indent=2)


def load_scan_result_from_json(json_path: Path) -> ScanResult:
    """Load and validate a ScanResult from a previously exported JSON report."""
    if not json_path.is_file():
        raise DataSecureError(f"Input report file does not exist: {json_path}")
    try:
        raw = json_path.read_text(encoding="utf-8")
        data = json.loads(raw)
        if not isinstance(data, dict):
            raise DataSecureError(f"Report file {json_path} must contain a JSON object.")
        return ScanResult.model_validate(data)
    except DataSecureError:
        raise
    except Exception as exc:
        raise DataSecureError(f"Invalid scan report JSON in {json_path}: {exc}") from exc


def _render_finding_card(finding: Finding) -> str:
    """Render a single escaped HTML finding card."""
    badge_style = _SEVERITY_STYLES.get(finding.severity, "")
    location = html.escape(finding.file_path)
    if finding.line_number is not None:
        location += f":{finding.line_number}"

    heuristic_badge = (
        '<span class="tag-heuristic">HEURISTIC</span>' if finding.is_heuristic else ""
    )
    evidence_html = ""
    if finding.evidence:
        evidence_html = (
            '<div class="field"><span class="label">Evidence:</span> '
            f'<code>{html.escape(finding.evidence)}</code></div>'
        )

    return f"""
    <article class="finding-card">
      <header class="finding-header">
        <div class="finding-title-group">
          <span class="sev-badge" style="{badge_style}">{html.escape(finding.severity.value)}</span>
          <h3>{html.escape(finding.name)}</h3>
          {heuristic_badge}
        </div>
        <span class="rule-id">{html.escape(finding.id)}</span>
      </header>
      <div class="finding-meta">
        <span><strong>Category:</strong> {html.escape(finding.category)}</span>
        <span><strong>Location:</strong> <code>{location}</code></span>
      </div>
      <div class="field"><span class="label">Explanation:</span> {html.escape(finding.explanation)}</div>
      {evidence_html}
      <div class="field remediation"><span class="label">Remediation:</span> {html.escape(finding.remediation)}</div>
    </article>
    """


def generate_html_report(result: ScanResult) -> str:
    """Generate a self-contained HTML5 security report for a ScanResult."""
    s = result.summary
    sorted_findings = sorted(
        result.findings,
        key=lambda f: (-f.severity.rank, f.category, f.file_path, f.line_number or 0),
    )

    if sorted_findings:
        findings_body = "\n".join(_render_finding_card(f) for f in sorted_findings)
    else:
        findings_body = (
            '<div class="empty-state">'
            "<h3>No Security Issues Detected</h3>"
            "<p>All scanned targets passed DataSecure checks with zero findings.</p>"
            "</div>"
        )

    timestamp_str = html.escape(result.timestamp.isoformat())
    target_str = html.escape(result.project_path)

    return f"""<!DOCTYPE html>
<html lang="en">
<head>
  <meta charset="UTF-8" />
  <meta name="viewport" content="width=device-width, initial-scale=1.0" />
  <title>DataSecure Security Report</title>
  <style>
    :root {{
      --bg: #0f172a;
      --surface: #1e293b;
      --border: #334155;
      --text: #f1f5f9;
      --muted: #94a3b8;
      --accent: #38bdf8;
      --ok: #22c55e;
    }}
    * {{ box-sizing: border-box; }}
    body {{
      margin: 0;
      padding: 2rem 1.25rem;
      font-family: -apple-system, BlinkMacSystemFont, "Segoe UI", Roboto, sans-serif;
      background: var(--bg);
      color: var(--text);
      line-height: 1.55;
    }}
    .container {{ max-width: 1080px; margin: 0 auto; }}
    .report-header {{
      border-bottom: 1px solid var(--border);
      padding-bottom: 1.25rem;
      margin-bottom: 1.5rem;
    }}
    .report-header h1 {{ margin: 0 0 0.4rem; font-size: 1.8rem; color: var(--accent); }}
    .meta-row {{ color: var(--muted); font-size: 0.92rem; display: flex; flex-wrap: wrap; gap: 1.5rem; }}
    .summary-grid {{
      display: grid;
      grid-template-columns: repeat(auto-fit, minmax(135px, 1fr));
      gap: 0.85rem;
      margin-bottom: 2rem;
    }}
    .stat-card {{
      background: var(--surface);
      border: 1px solid var(--border);
      border-radius: 10px;
      padding: 0.9rem 1rem;
    }}
    .stat-card .stat-label {{ font-size: 0.78rem; text-transform: uppercase; color: var(--muted); letter-spacing: 0.04em; }}
    .stat-card .stat-value {{ font-size: 1.6rem; font-weight: 700; margin-top: 0.25rem; }}
    .finding-card {{
      background: var(--surface);
      border: 1px solid var(--border);
      border-radius: 10px;
      padding: 1.15rem 1.25rem;
      margin-bottom: 1rem;
    }}
    .finding-header {{
      display: flex;
      justify-content: space-between;
      align-items: flex-start;
      gap: 1rem;
      margin-bottom: 0.6rem;
    }}
    .finding-title-group {{ display: flex; align-items: center; flex-wrap: wrap; gap: 0.6rem; }}
    .finding-title-group h3 {{ margin: 0; font-size: 1.05rem; }}
    .sev-badge {{
      padding: 0.15rem 0.55rem;
      border-radius: 6px;
      font-size: 0.75rem;
      font-weight: 700;
      letter-spacing: 0.04em;
    }}
    .tag-heuristic {{
      padding: 0.12rem 0.45rem;
      border-radius: 5px;
      font-size: 0.72rem;
      background: #422006;
      color: #fde68a;
      border: 1px solid #d97706;
    }}
    .rule-id {{ color: var(--muted); font-family: monospace; font-size: 0.85rem; }}
    .finding-meta {{
      display: flex;
      flex-wrap: wrap;
      gap: 1.25rem;
      font-size: 0.88rem;
      color: var(--muted);
      margin-bottom: 0.7rem;
    }}
    .field {{ margin-top: 0.45rem; font-size: 0.94rem; }}
    .label {{ font-weight: 600; color: #cbd5e1; }}
    .remediation {{ color: #86efac; }}
    code {{
      background: #0b1220;
      padding: 0.12rem 0.35rem;
      border-radius: 4px;
      font-size: 0.86rem;
      word-break: break-word;
    }}
    .empty-state {{
      background: var(--surface);
      border: 1px solid var(--ok);
      border-radius: 10px;
      padding: 2rem;
      text-align: center;
    }}
    .empty-state h3 {{ color: var(--ok); margin-top: 0; }}
    footer {{ margin-top: 2rem; text-align: center; color: var(--muted); font-size: 0.82rem; }}
  </style>
</head>
<body>
  <div class="container">
    <header class="report-header">
      <h1>DataSecure AI Security Report</h1>
      <div class="meta-row">
        <span><strong>Target:</strong> <code>{target_str}</code></span>
        <span><strong>Timestamp (UTC):</strong> {timestamp_str}</span>
        <span><strong>Duration:</strong> {s.scan_duration_seconds:.3f}s</span>
        <span><strong>Version:</strong> {html.escape(__version__)}</span>
      </div>
    </header>

    <section class="summary-grid">
      <div class="stat-card"><div class="stat-label">Scanned Targets</div><div class="stat-value">{s.scanned_targets}</div></div>
      <div class="stat-card"><div class="stat-label">Total Findings</div><div class="stat-value">{s.total_findings}</div></div>
      <div class="stat-card"><div class="stat-label">Critical</div><div class="stat-value" style="color:#c084fc">{s.critical_count}</div></div>
      <div class="stat-card"><div class="stat-label">High</div><div class="stat-value" style="color:#f87171">{s.high_count}</div></div>
      <div class="stat-card"><div class="stat-label">Medium</div><div class="stat-value" style="color:#fbbf24">{s.medium_count}</div></div>
      <div class="stat-card"><div class="stat-label">Low</div><div class="stat-value" style="color:#60a5fa">{s.low_count}</div></div>
      <div class="stat-card"><div class="stat-label">Info</div><div class="stat-value" style="color:#22d3ee">{s.info_count}</div></div>
    </section>

    <section>
      <h2>Findings ({s.total_findings})</h2>
      {findings_body}
    </section>

    <footer>
      Generated by DataSecure v{html.escape(__version__)} &mdash; Static &amp; Non-Destructive AI Security Scanner
    </footer>
  </div>
</body>
</html>
"""


def write_report(result: ScanResult, fmt: str, output_path: Optional[Path] = None) -> str:
    """Render a ScanResult in the requested format ('json' or 'html') and optionally save it."""
    fmt_lower = fmt.strip().lower()
    if fmt_lower == "json":
        rendered = generate_json_report(result)
    elif fmt_lower == "html":
        rendered = generate_html_report(result)
    else:
        raise ValueError(f"Unsupported report format: {fmt}")

    if output_path is not None:
        out = Path(output_path)
        out.parent.mkdir(parents=True, exist_ok=True)
        out.write_text(rendered, encoding="utf-8")

    return rendered
