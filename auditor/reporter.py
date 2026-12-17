"""Turns a ScanResult into text or JSON."""

import html
import json
from collections import Counter

from auditor.engine import ScanResult
from auditor.models import Severity


def to_console(result: ScanResult) -> str:
    lines = []
    for f in result.findings:
        lines.append(f"[{f.severity.name}] {f.rule_id} {f.resource}")
        lines.append(f"    {f.description}")
        lines.append(f"    Fix: {f.remediation}  ({f.cis_ref})")
    for e in result.errors:
        lines.append(f"[ERROR] {e.rule_id} could not run: {e.message}")

    counts = Counter(f.severity for f in result.findings)
    summary = ", ".join(f"{s.name}: {counts[s]}" for s in sorted(Severity, reverse=True))
    lines.append("")
    lines.append(f"{len(result.findings)} finding(s) - {summary}")
    return "\n".join(lines)


_SEVERITY_COLORS = {
    Severity.CRITICAL: "#b91c1c",
    Severity.HIGH: "#c2410c",
    Severity.MEDIUM: "#a16207",
    Severity.LOW: "#475569",
}


def to_html(result: ScanResult) -> str:
    counts = Counter(f.severity for f in result.findings)
    cards = "".join(
        f'<div class="card" style="border-top:4px solid {_SEVERITY_COLORS[s]}">'
        f'<div class="num">{counts[s]}</div><div>{s.name}</div></div>'
        for s in sorted(Severity, reverse=True)
    )
    rows = "".join(
        "<tr>"
        f'<td><span class="badge" style="background:{_SEVERITY_COLORS[f.severity]}">{f.severity.name}</span></td>'
        f"<td>{html.escape(f.rule_id)}</td>"
        f"<td>{html.escape(f.resource)}<br><small>{html.escape(f.region)}</small></td>"
        f"<td>{html.escape(f.description)}</td>"
        f"<td>{html.escape(f.remediation)}<br><small>{html.escape(f.cis_ref)}</small></td>"
        "</tr>"
        for f in result.findings
    )
    errors = "".join(
        f"<li><b>{html.escape(e.rule_id)}</b>: {html.escape(e.message)}</li>" for e in result.errors
    )
    errors_block = f"<h2>Rules that could not run</h2><ul>{errors}</ul>" if errors else ""
    return f"""<!doctype html>
<html lang="en"><head><meta charset="utf-8"><title>Cloud Config Audit Report</title>
<style>
body{{font-family:system-ui,sans-serif;margin:2rem auto;max-width:1100px;padding:0 1rem;color:#0f172a}}
.cards{{display:flex;gap:1rem;margin:1rem 0 2rem}}
.card{{flex:1;padding:1rem;background:#f8fafc;border-radius:6px;text-align:center}}
.num{{font-size:2rem;font-weight:700}}
table{{border-collapse:collapse;width:100%}}
th,td{{text-align:left;padding:.6rem;border-bottom:1px solid #e2e8f0;vertical-align:top}}
.badge{{color:#fff;padding:.15rem .5rem;border-radius:4px;font-size:.8rem;font-weight:600}}
small{{color:#64748b}}
</style></head><body>
<h1>Cloud Config Audit Report</h1>
<p>{len(result.findings)} finding(s)</p>
<div class="cards">{cards}</div>
<table><thead><tr><th>Severity</th><th>Rule</th><th>Resource</th><th>Problem</th><th>Fix</th></tr></thead>
<tbody>{rows}</tbody></table>
{errors_block}
</body></html>"""


def to_json(result: ScanResult) -> str:
    return json.dumps(
        {
            "findings": [f.to_dict() for f in result.findings],
            "errors": [{"rule_id": e.rule_id, "message": e.message} for e in result.errors],
        },
        indent=2,
    )
