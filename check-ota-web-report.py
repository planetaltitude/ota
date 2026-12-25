#!/usr/bin/env python3
"""Render a check-ota.sh run log into a self-contained HTML report."""
import sys
import html

src, report, url = sys.argv[1:4]
lines = open(src).read().splitlines()
rows = []
for l in lines:
    cls = "ok" if "[ OK ]" in l else "fail" if "[FAIL]" in l else "skip" if "[SKIP]" in l else "info"
    rows.append(f'<div class="{cls}">{html.escape(l)}</div>')
verdict = "ALL CHECKS PASSED" if any("ALL CHECKS PASSED" in l for l in lines) else "FAILED"
doc = f"""<!doctype html><html><head><meta charset="utf-8"><title>OTA check — {html.escape(url)}</title>
<style>
body{{font-family:system-ui,sans-serif;margin:2rem;max-width:60rem}}
div{{font-family:monospace;font-size:0.85rem;padding:2px 0}}
.ok{{color:#0a7d24}} .fail{{color:#c01212;font-weight:700}} .skip{{color:#888}} .info{{color:#444}}
h1{{font-size:1.2rem}} pre{{white-space:pre-wrap}}
</style></head><body>
<h1>OTA check — {html.escape(verdict)}</h1>
<p>{html.escape(url)}</p>
{''.join(rows)}
</body></html>"""
open(report, "w").write(doc)
print(f"[*] web report written: {report}")
