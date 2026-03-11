"""
Report Generator Module
Generates a styled HTML vulnerability scan report.
"""

import os
from datetime import datetime
from typing import Dict, List


SEVERITY_COLORS = {
    "CRITICAL": "#c0152a",
    "HIGH":     "#e05c00",
    "MEDIUM":   "#c9943a",
    "LOW":      "#4a9a6a",
    "INFO":     "#5a7a9a",
}


class ReportGenerator:

    def generate(self, target: str, target_ip: str, open_ports: List[int],
                 services: Dict, vulnerabilities: Dict, output_path: str):
        """Generate full HTML scan report."""
        os.makedirs(os.path.dirname(output_path), exist_ok=True)

        total_vulns = sum(len(v) for v in vulnerabilities.values())
        critical = sum(1 for vulns in vulnerabilities.values() for v in vulns if v["severity"] == "CRITICAL")
        high     = sum(1 for vulns in vulnerabilities.values() for v in vulns if v["severity"] == "HIGH")
        medium   = sum(1 for vulns in vulnerabilities.values() for v in vulns if v["severity"] == "MEDIUM")

        scan_time = datetime.now().strftime("%Y-%m-%d %H:%M:%S")

        html = f"""<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="UTF-8"/>
<meta name="viewport" content="width=device-width, initial-scale=1.0"/>
<title>VulnScan Report — {target}</title>
<style>
  :root {{
    --bg: #0f0408; --bg2: #140608; --bg3: #1a080c;
    --red: #c0152a; --gold: #c9943a; --bone: #e8dcc8; --bone-dim: #9a8f7e;
    --border: rgba(192,21,42,0.25);
  }}
  * {{ margin:0; padding:0; box-sizing:border-box; }}
  body {{ background:var(--bg); color:var(--bone-dim); font-family:'Courier New',monospace; font-size:14px; }}
  header {{ background:var(--bg2); border-bottom:2px solid var(--red); padding:32px 48px; }}
  header h1 {{ color:var(--bone); font-size:28px; letter-spacing:4px; margin-bottom:8px; }}
  header .meta {{ color:var(--bone-dim); font-size:12px; letter-spacing:2px; }}
  header .meta span {{ color:var(--gold); }}
  .container {{ padding:32px 48px; max-width:1200px; }}
  .summary-grid {{ display:grid; grid-template-columns:repeat(4,1fr); gap:16px; margin:32px 0; }}
  .summary-card {{ background:var(--bg2); border:1px solid var(--border); padding:24px; text-align:center; }}
  .summary-card .num {{ font-size:48px; font-weight:bold; line-height:1; }}
  .summary-card .label {{ font-size:10px; letter-spacing:3px; margin-top:6px; opacity:0.7; }}
  .critical {{ color:#c0152a; }} .high {{ color:#e05c00; }} .medium {{ color:#c9943a; }} .total {{ color:var(--bone); }}
  h2 {{ color:var(--bone); font-size:14px; letter-spacing:4px; border-bottom:1px solid var(--border); padding-bottom:12px; margin:32px 0 16px; }}
  table {{ width:100%; border-collapse:collapse; margin-bottom:32px; }}
  th {{ background:var(--bg3); color:var(--gold); font-size:10px; letter-spacing:3px; padding:10px 16px; text-align:left; border:1px solid var(--border); }}
  td {{ padding:10px 16px; border:1px solid rgba(192,21,42,0.1); vertical-align:top; font-size:13px; }}
  tr:hover td {{ background:rgba(192,21,42,0.04); }}
  .badge {{ display:inline-block; padding:2px 10px; font-size:10px; letter-spacing:2px; border:1px solid; font-weight:bold; }}
  .vuln-block {{ background:var(--bg2); border:1px solid var(--border); margin-bottom:12px; }}
  .vuln-header {{ padding:12px 16px; display:flex; justify-content:space-between; align-items:center; border-bottom:1px solid rgba(192,21,42,0.15); }}
  .vuln-cve {{ color:var(--gold); font-weight:bold; }}
  .vuln-body {{ padding:12px 16px; }}
  .vuln-desc {{ color:var(--bone-dim); margin-bottom:8px; }}
  .vuln-fix {{ color:#4a9a6a; font-size:12px; }}
  .vuln-fix::before {{ content:"FIX: "; color:var(--gold); }}
  .port-section {{ margin-bottom:32px; }}
  .port-title {{ color:var(--red); font-size:16px; margin-bottom:12px; }}
  footer {{ border-top:1px solid var(--border); padding:24px 48px; font-size:11px; color:rgba(154,143,126,0.4); letter-spacing:2px; }}
</style>
</head>
<body>
<header>
  <h1>VULNSCAN // SCAN REPORT</h1>
  <div class="meta">
    TARGET: <span>{target}</span> ({target_ip}) &nbsp;|&nbsp;
    SCAN DATE: <span>{scan_time}</span> &nbsp;|&nbsp;
    OPEN PORTS: <span>{len(open_ports)}</span> &nbsp;|&nbsp;
    VULNERABILITIES: <span>{total_vulns}</span>
  </div>
</header>

<div class="container">
  <div class="summary-grid">
    <div class="summary-card"><div class="num total">{total_vulns}</div><div class="label">TOTAL VULNS</div></div>
    <div class="summary-card"><div class="num critical">{critical}</div><div class="label">CRITICAL</div></div>
    <div class="summary-card"><div class="num high">{high}</div><div class="label">HIGH</div></div>
    <div class="summary-card"><div class="num medium">{medium}</div><div class="label">MEDIUM</div></div>
  </div>

  <h2>OPEN PORTS & SERVICES</h2>
  <table>
    <tr><th>PORT</th><th>SERVICE</th><th>VERSION / BANNER</th><th>VULNS</th></tr>
"""
        for port in open_ports:
            svc = services.get(port, {})
            vulns = vulnerabilities.get(port, [])
            vuln_count = len(vulns)
            max_sev = vulns[0]["severity"] if vulns else "NONE"
            color = SEVERITY_COLORS.get(max_sev, "#5a7a9a")
            html += f"""
    <tr>
      <td>{port}/tcp</td>
      <td>{svc.get('name','unknown')}</td>
      <td style="color:#7a8a7a">{svc.get('version','') or '—'}</td>
      <td><span class="badge" style="color:{color};border-color:{color}">{vuln_count} ({max_sev})</span></td>
    </tr>"""

        html += "\n  </table>\n  <h2>VULNERABILITY DETAILS</h2>\n"

        for port in open_ports:
            vulns = vulnerabilities.get(port, [])
            if not vulns:
                continue
            svc_name = services.get(port, {}).get("name", "unknown")
            html += f'  <div class="port-section">\n    <div class="port-title">PORT {port} — {svc_name}</div>\n'
            for v in vulns:
                color = SEVERITY_COLORS.get(v["severity"], "#5a7a9a")
                html += f"""    <div class="vuln-block">
      <div class="vuln-header">
        <span class="vuln-cve">{v['cve']}</span>
        <span class="badge" style="color:{color};border-color:{color}">{v['severity']} | CVSS {v.get('cvss','N/A')}</span>
      </div>
      <div class="vuln-body">
        <div class="vuln-desc">{v['description']}</div>
        <div class="vuln-fix">{v['remediation']}</div>
      </div>
    </div>\n"""
            html += "  </div>\n"

        html += """</div>
<footer>Generated by VulnScan &nbsp;|&nbsp; github.com/Toshi-hub834 &nbsp;|&nbsp; George Skhirtladze</footer>
</body>
</html>"""

        with open(output_path, "w") as f:
            f.write(html)
