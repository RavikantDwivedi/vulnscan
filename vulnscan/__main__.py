"""CLI: python -m vulnscan <path> [--json out.json] [--html out.html] [--fail-on HIGH] [--offline]"""
import argparse
import html
import json
import sys
from collections import Counter
from datetime import datetime
from pathlib import Path

from .scanners import SEVERITIES, scan_secrets, scan_code, scan_dependencies

MAJOR = ("CRITICAL", "HIGH")
COLORS = {"CRITICAL": "#8b0000", "HIGH": "#d9480f", "MEDIUM": "#e6a700", "LOW": "#5c7cfa"}


def scan(root: Path, offline: bool):
    findings = scan_secrets(root) + scan_code(root) + scan_dependencies(root, offline=offline)
    return sorted(findings, key=lambda f: (-SEVERITIES.index(f.severity), f.file, f.line))


def html_report(root, findings) -> str:
    counts = Counter(f.severity for f in findings)
    chips = "".join(f'<span style="background:{COLORS[s]}">{s}: {counts.get(s, 0)}</span>'
                    for s in reversed(SEVERITIES))
    major = [f for f in findings if f.severity in MAJOR]
    major_html = "".join(
        f'<li style="border-left:4px solid {COLORS[f.severity]};background:#fff4f0;padding:6px 10px;margin:4px 0">'
        f"<b>{f.severity}</b> {html.escape(f.rule)} in <code>{html.escape(f.file)}:{f.line}</code>: "
        f"{html.escape(f.message)}</li>" for f in major) or "<li>None</li>"
    rows = "".join(
        f'<tr><td style="color:{COLORS[f.severity]};font-weight:bold">{f.severity}</td>'
        f"<td>{html.escape(f.scanner)}</td><td>{html.escape(f.rule)}</td><td>{html.escape(f.cwe)}</td>"
        f"<td>{html.escape(f.file)}:{f.line}</td><td>{html.escape(f.message)}</td></tr>"
        for f in findings)
    return f"""<!DOCTYPE html><html><head><meta charset="utf-8"><title>vulnscan report</title>
<style>body{{font-family:Segoe UI,Arial,sans-serif;margin:24px}}table{{border-collapse:collapse;width:100%}}
td,th{{border:1px solid #ddd;padding:6px;font-size:13px;text-align:left}}th{{background:#f3f3f3}}
.chips span{{color:#fff;padding:4px 10px;border-radius:12px;margin-right:6px;font-size:13px}}</style></head>
<body><h1>vulnscan report</h1><p>Target: {html.escape(str(root))}<br>Generated: {datetime.now():%Y-%m-%d %H:%M}
<br>Total findings: {len(findings)}</p><p class="chips">{chips}</p>
<h2>Major findings ({len(major)})</h2><ul style="list-style:none;padding:0">{major_html}</ul>
<h2>All findings</h2><table><tr><th>Severity</th><th>Scanner</th><th>Rule</th><th>CWE</th><th>Location</th><th>Detail</th></tr>{rows}</table>
</body></html>"""


def main(argv=None) -> int:
    ap = argparse.ArgumentParser(prog="vulnscan", description="Scan a codebase for secrets, insecure code and vulnerable dependencies.")
    ap.add_argument("path", type=Path)
    ap.add_argument("--json", type=Path, help="write findings as JSON")
    ap.add_argument("--html", type=Path, help="write an HTML report")
    ap.add_argument("--fail-on", choices=SEVERITIES, default="HIGH",
                    help="exit 1 if any finding is at or above this severity (default HIGH)")
    ap.add_argument("--offline", action="store_true", help="skip the OSV.dev dependency lookup")
    a = ap.parse_args(argv)
    if not a.path.is_dir():
        ap.error(f"{a.path} is not a directory")

    try:
        findings = scan(a.path, a.offline)
    except OSError as e:  # e.g. no network for OSV.dev
        print(f"vulnscan: dependency lookup failed ({e}); rerun with --offline", file=sys.stderr)
        return 2

    major = [f for f in findings if f.severity in MAJOR]
    print(f"MAJOR FINDINGS ({len(major)}):")
    for f in major:
        print(f"  !! [{f.severity}] {f.file}:{f.line}  {f.rule}  {f.message}")
    print("\nALL FINDINGS:")
    for f in findings:
        print(f"[{f.severity:8}] {f.file}:{f.line}  {f.rule}  {f.message}")
    counts = Counter(f.severity for f in findings)
    print(f"\n{len(findings)} findings: " + ", ".join(f"{s} {counts.get(s, 0)}" for s in reversed(SEVERITIES)))

    if a.json:
        a.json.write_text(json.dumps([f.to_dict() for f in findings], indent=2), encoding="utf-8")
    if a.html:
        a.html.write_text(html_report(a.path, findings), encoding="utf-8")

    threshold = SEVERITIES.index(a.fail_on)
    return 1 if any(SEVERITIES.index(f.severity) >= threshold for f in findings) else 0


if __name__ == "__main__":
    sys.exit(main())
