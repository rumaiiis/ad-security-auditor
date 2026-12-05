"""HTML report generator with findings, charts, and remediation guidance."""

from __future__ import annotations

import math
from datetime import datetime

from ad_auditor.models import AuditResult, CheckCategory, Severity
from ad_auditor.scoring import calculate_domain_risk_score, risk_grade

SEVERITY_COLORS = {
    Severity.CRITICAL: "#dc2626",
    Severity.HIGH: "#ea580c",
    Severity.MEDIUM: "#d97706",
    Severity.LOW: "#2563eb",
    Severity.INFO: "#6b7280",
}

CATEGORY_LABELS = {
    CheckCategory.KERBEROS: "Kerberos",
    CheckCategory.DELEGATION: "Delegation",
    CheckCategory.PASSWORDS: "Passwords",
    CheckCategory.PRIVILEGES: "Privileges",
    CheckCategory.STALE: "Stale Objects",
    CheckCategory.ACL: "ACLs",
    CheckCategory.TRUSTS: "Trusts",
    CheckCategory.GPO: "GPOs",
    CheckCategory.CERTIFICATES: "Certificates",
    CheckCategory.DNS: "DNS",
}


def generate_html_report(result: AuditResult) -> str:
    now = datetime.now().strftime("%Y-%m-%d %H:%M")
    risk_score = calculate_domain_risk_score(result)
    grade = risk_grade(risk_score)
    grade_color = _grade_color(grade)
    by_cat = result.findings_by_category()

    findings_html = _render_all_findings(result)
    severity_pie = _render_severity_pie(result)
    category_bar = _render_category_bar(by_cat)

    html = f"""<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="UTF-8">
<meta name="viewport" content="width=device-width, initial-scale=1.0">
<title>AD Security Audit Report - {result.domain}</title>
<style>
* {{ margin: 0; padding: 0; box-sizing: border-box; }}
body {{ font-family: -apple-system, BlinkMacSystemFont, 'Segoe UI', Roboto, sans-serif;
       background: #0f172a; color: #e2e8f0; line-height: 1.6; }}
.container {{ max-width: 1200px; margin: 0 auto; padding: 20px; }}
.header {{ background: linear-gradient(135deg, #1e293b, #334155);
           border-radius: 12px; padding: 30px; margin-bottom: 24px;
           border: 1px solid #475569; }}
.header h1 {{ font-size: 28px; color: #f8fafc; margin-bottom: 8px; }}
.header .meta {{ color: #94a3b8; font-size: 14px; }}
.grade-badge {{ display: inline-flex; align-items: center; justify-content: center;
                width: 60px; height: 60px; border-radius: 50%; font-size: 28px;
                font-weight: 700; float: right; margin-top: -10px; }}
.summary-grid {{ display: grid; grid-template-columns: repeat(auto-fit, minmax(180px, 1fr));
                 gap: 16px; margin-bottom: 24px; }}
.summary-card {{ background: #1e293b; border-radius: 8px; padding: 20px;
                 border: 1px solid #334155; text-align: center; }}
.summary-card .number {{ font-size: 36px; font-weight: 700; }}
.summary-card .label {{ color: #94a3b8; font-size: 13px; text-transform: uppercase;
                        letter-spacing: 0.5px; margin-top: 4px; }}
.card {{ background: #1e293b; border-radius: 8px; padding: 24px;
         border: 1px solid #334155; margin-bottom: 24px; }}
.card h2 {{ font-size: 18px; color: #f8fafc; margin-bottom: 16px;
            padding-bottom: 8px; border-bottom: 1px solid #334155; }}
.finding {{ background: #0f172a; border-radius: 6px; padding: 16px;
            margin-bottom: 12px; border-left: 4px solid #475569; }}
.finding-header {{ display: flex; align-items: center; gap: 8px; margin-bottom: 8px; }}
.finding-title {{ font-weight: 600; color: #f8fafc; font-size: 15px; }}
.badge {{ display: inline-block; padding: 2px 8px; border-radius: 4px;
          font-size: 11px; font-weight: 600; text-transform: uppercase; }}
.badge-critical {{ background: #dc262633; color: #fca5a5; }}
.badge-high {{ background: #ea580c33; color: #fdba74; }}
.badge-medium {{ background: #d9770633; color: #fcd34d; }}
.badge-low {{ background: #2563eb33; color: #93c5fd; }}
.badge-info {{ background: #6b728033; color: #d1d5db; }}
.finding-desc {{ color: #94a3b8; font-size: 13px; margin-bottom: 8px; }}
.finding-remediation {{ color: #22d3ee; font-size: 13px; margin-bottom: 6px; }}
.finding-refs {{ display: flex; gap: 12px; flex-wrap: wrap; margin-top: 6px; }}
.finding-ref {{ font-size: 11px; color: #64748b; }}
.affected-list {{ font-size: 12px; color: #94a3b8; margin-top: 6px;
                  padding: 8px; background: #1e293b; border-radius: 4px;
                  font-family: monospace; }}
.chart-container {{ display: flex; justify-content: center; margin: 20px 0; }}
.charts-row {{ display: grid; grid-template-columns: 1fr 1fr; gap: 24px; margin-bottom: 24px; }}
.footer {{ text-align: center; color: #64748b; font-size: 12px; padding: 20px 0; }}
</style>
</head>
<body>
<div class="container">
  <div class="header">
    <div class="grade-badge" style="background: {grade_color}; color: #fff;">{grade}</div>
    <h1>AD Security Audit Report</h1>
    <div class="meta">
      Domain: {result.domain} | DC: {result.domain_controller} |
      Generated: {now} | Risk Score: {risk_score}/10.0
    </div>
  </div>

  <div class="summary-grid">
    <div class="summary-card">
      <div class="number">{result.total_findings}</div>
      <div class="label">Total Findings</div>
    </div>
    <div class="summary-card">
      <div class="number" style="color: #dc2626">{result.critical_count}</div>
      <div class="label">Critical</div>
    </div>
    <div class="summary-card">
      <div class="number" style="color: #ea580c">{result.high_count}</div>
      <div class="label">High</div>
    </div>
    <div class="summary-card">
      <div class="number" style="color: #d97706">{result.medium_count}</div>
      <div class="label">Medium</div>
    </div>
    <div class="summary-card">
      <div class="number" style="color: #2563eb">{result.low_count}</div>
      <div class="label">Low</div>
    </div>
    <div class="summary-card">
      <div class="number">{result.users_scanned}</div>
      <div class="label">Users Scanned</div>
    </div>
    <div class="summary-card">
      <div class="number">{result.computers_scanned}</div>
      <div class="label">Computers</div>
    </div>
    <div class="summary-card">
      <div class="number">{result.groups_scanned}</div>
      <div class="label">Groups</div>
    </div>
  </div>

  <div class="charts-row">
    <div class="card">
      <h2>Severity Distribution</h2>
      <div class="chart-container">{severity_pie}</div>
    </div>
    <div class="card">
      <h2>Findings by Category</h2>
      <div class="chart-container">{category_bar}</div>
    </div>
  </div>

  {findings_html}

  <div class="footer">
    Generated by ad-security-auditor v1.0.0
  </div>
</div>
</body>
</html>"""
    return html


def _render_all_findings(result: AuditResult) -> str:
    sections = []
    by_cat = result.findings_by_category()

    for category in CheckCategory:
        cat_findings = by_cat.get(category, [])
        if not cat_findings:
            continue

        label = CATEGORY_LABELS.get(category, category.value)
        findings_html = ""
        for f in cat_findings:
            badge_class = f"badge-{f.severity.value}"
            border_color = SEVERITY_COLORS.get(f.severity, "#475569")

            refs = ""
            if f.cis_reference or f.mitre_id:
                ref_parts = []
                if f.cis_reference:
                    ref_parts.append(f'<span class="finding-ref">{f.cis_reference}</span>')
                if f.mitre_id:
                    ref_parts.append(
                        f'<span class="finding-ref">MITRE: {f.mitre_id} - {f.mitre_technique}</span>'
                    )
                refs = f'<div class="finding-refs">{"".join(ref_parts)}</div>'

            affected = ""
            if f.affected_objects:
                items = "<br>".join(f.affected_objects[:10])
                if len(f.affected_objects) > 10:
                    items += f"<br>... and {len(f.affected_objects) - 10} more"
                affected = f'<div class="affected-list">{items}</div>'

            findings_html += f"""<div class="finding" style="border-left-color: {border_color};">
  <div class="finding-header">
    <span class="badge {badge_class}">{f.severity.value}</span>
    <span class="finding-title">{f.title}</span>
  </div>
  <div class="finding-desc">{f.description}</div>
  <div class="finding-remediation">Remediation: {f.remediation}</div>
  {refs}
  {affected}
</div>"""

        sections.append(f"""<div class="card">
  <h2>{label} ({len(cat_findings)} findings)</h2>
  {findings_html}
</div>""")

    return "\n".join(sections)


def _render_severity_pie(result: AuditResult) -> str:
    counts = {
        Severity.CRITICAL: result.critical_count,
        Severity.HIGH: result.high_count,
        Severity.MEDIUM: result.medium_count,
        Severity.LOW: result.low_count,
        Severity.INFO: result.info_count,
    }
    total = sum(counts.values())
    if total == 0:
        return (
            '<svg width="300" height="200"><text x="150" y="100" '
            'text-anchor="middle" fill="#94a3b8">No findings</text></svg>'
        )

    items = [
        (Severity.CRITICAL, "Critical"),
        (Severity.HIGH, "High"),
        (Severity.MEDIUM, "Medium"),
        (Severity.LOW, "Low"),
        (Severity.INFO, "Info"),
    ]

    svg = ['<svg width="380" height="220" viewBox="0 0 380 220">']
    cx, cy, r = 110, 110, 80
    start: float = 0

    for sev, label in items:
        count = counts.get(sev, 0)
        if count == 0:
            continue
        angle = (count / total) * 360
        end = start + angle
        large = 1 if angle > 180 else 0
        x1 = cx + r * math.cos(math.radians(start - 90))
        y1 = cy + r * math.sin(math.radians(start - 90))
        x2 = cx + r * math.cos(math.radians(end - 90))
        y2 = cy + r * math.sin(math.radians(end - 90))
        color = SEVERITY_COLORS[sev]

        if angle >= 359.9:
            svg.append(f'<circle cx="{cx}" cy="{cy}" r="{r}" fill="{color}" opacity="0.8"/>')
        else:
            svg.append(
                f'<path d="M{cx},{cy} L{x1:.1f},{y1:.1f} A{r},{r} 0 {large},1 '
                f'{x2:.1f},{y2:.1f} Z" fill="{color}" opacity="0.8"/>'
            )
        start = end

    ly = 40
    for sev, label in items:
        count = counts.get(sev, 0)
        if count == 0:
            continue
        color = SEVERITY_COLORS[sev]
        pct = (count / total) * 100
        svg.append(f'<rect x="220" y="{ly}" width="12" height="12" rx="2" fill="{color}" opacity="0.8"/>')
        svg.append(f'<text x="238" y="{ly + 10}" fill="#e2e8f0" font-size="12">{label}: {count} ({pct:.0f}%)</text>')
        ly += 24

    svg.append("</svg>")
    return "\n".join(svg)


def _render_category_bar(by_cat: dict) -> str:
    if not by_cat:
        return (
            '<svg width="400" height="200"><text x="200" y="100" '
            'text-anchor="middle" fill="#94a3b8">No findings</text></svg>'
        )

    colors = ["#dc2626", "#ea580c", "#d97706", "#2563eb", "#22c55e",
              "#7c3aed", "#ec4899", "#06b6d4", "#84cc16", "#f59e0b"]

    items = [(cat, len(findings)) for cat, findings in by_cat.items()]
    max_val = max(c for _, c in items) if items else 1
    bw = 36
    gap = 10
    tw = len(items) * (bw + gap)
    h = 220

    svg = [f'<svg width="{max(tw + 40, 400)}" height="{h}" viewBox="0 0 {max(tw + 40, 400)} {h}">']
    x = 25
    for i, (cat, count) in enumerate(items):
        bh = max(5, (count / max_val) * 140)
        y = 165 - bh
        color = colors[i % len(colors)]
        label = CATEGORY_LABELS.get(cat, cat.value)[:8]

        svg.append(
            f'<rect x="{x}" y="{y}" width="{bw}" height="{bh}"'
            f' rx="4" fill="{color}" opacity="0.8"/>'
        )
        cx = x + bw // 2
        svg.append(
            f'<text x="{cx}" y="{y - 5}" text-anchor="middle" '
            f'fill="#e2e8f0" font-size="11" font-weight="600">{count}</text>'
        )
        svg.append(
            f'<text x="{cx}" y="185" text-anchor="middle" fill="#94a3b8" '
            f'font-size="9" transform="rotate(-35,{cx},185)">{label}</text>'
        )
        x += bw + gap

    svg.append("</svg>")
    return "\n".join(svg)


def _grade_color(grade: str) -> str:
    return {
        "A": "#22c55e",
        "B": "#84cc16",
        "C": "#d97706",
        "D": "#ea580c",
        "F": "#dc2626",
    }.get(grade, "#6b7280")
