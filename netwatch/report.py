"""Create local JSON and a self-contained HTML report (no external resources)."""
import html
import json
from pathlib import Path


def escape(value):
    return html.escape(str(value), quote=True)


def table(headers, rows):
    row = lambda cells, tag: "<tr>" + "".join(f"<{tag}>{escape(cell)}</{tag}>" for cell in cells) + "</tr>"
    return "<table><thead>" + row(headers, "th") + "</thead><tbody>" + "".join(
        row(cells, "td") for cells in rows
    ) + "</tbody></table>"


def render(report):
    css = """
:root{color-scheme:light;--ink:#17324d;--paper:#f3f6fa;--accent:#0f766e}
*{box-sizing:border-box}body{margin:0;background:var(--paper);font:16px system-ui,sans-serif;color:var(--ink)}
main{max-width:1050px;margin:auto;padding:28px}header{background:#142d43;color:white;padding:30px;border-radius:18px}
h1{font-size:2.5rem;margin:0 0 8px}h2{font-size:1.35rem;margin:30px 0 12px}
.subtitle{margin:0;color:#c9e4e3}.cards{display:grid;grid-template-columns:repeat(auto-fit,minmax(170px,1fr));gap:12px;margin:20px 0}
.card{background:white;border:1px solid #dbe3eb;padding:18px;border-radius:12px}.value{font-size:1.65rem;font-weight:700}
.label{color:#4b6277}.chart-row{display:grid;grid-template-columns:125px 1fr 45px;gap:12px;align-items:center;margin:10px 0}
.bar-track{height:16px;background:#dfe7ee;border-radius:8px;overflow:hidden}.bar{height:100%;background:var(--accent)}
section{background:white;padding:20px;border-radius:12px;margin:16px 0;border:1px solid #dbe3eb}
section h2{margin-top:0}table{width:100%;border-collapse:collapse}th,td{text-align:left;border-bottom:1px solid #dbe3eb;padding:10px;overflow-wrap:anywhere}
th{background:#e7f1f1} .scroll{overflow:auto} .warning{border-left:4px solid #a16207;background:#fffbeb;padding:12px;border-radius:4px}
footer{font-size:.9rem;color:#4b6277;margin-top:24px} @media(max-width:500px){main{padding:12px}header{padding:18px}h1{font-size:2rem}.chart-row{grid-template-columns:95px 1fr 35px}}
"""
    metrics = [("Packets", report["packet_count"]), ("Wire bytes", report["wire_bytes"]),
               ("Duration (s)", report["duration_seconds"]), ("Indicators", len(report["indicators"]))]
    cards = "".join(f'<div class="card"><div class="label">{escape(k)}</div><div class="value">{escape(v)}</div></div>' for k, v in metrics)
    max_count = max(report["protocols"].values(), default=1)
    bars = "".join(
        f'<div class="chart-row"><span>{escape(protocol)}</span><div class="bar-track" role="img" aria-label="{escape(protocol)}: {count} packets"><div class="bar" style="width:{count/max_count*100:.1f}%"></div></div><strong>{count}</strong></div>'
        for protocol, count in report["protocols"].items()
    ) or "<p>No packets.</p>"
    rows = [(i["type"], i["source"], i.get("destination", "—"), i["count"], i["detail"]) for i in report["indicators"]]
    indicator_table = table(["Indicator", "Host", "Peer", "Count", "Explanation"], rows) if rows else "<p>No configured threshold reached.</p>"
    flow_table = table(["Source", "Src port", "Destination", "Dst port", "Protocol", "Packets"],
                       [(f["source"], f["source_port"], f["destination"], f["destination_port"], f["protocol"], f["count"])
                        for f in report["top_directional_flows"]])
    return f"""<!DOCTYPE html><html lang="en"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1">
<meta http-equiv="Content-Security-Policy" content="default-src 'none'; style-src 'unsafe-inline'"><title>NetWatch Report</title><style>{css}</style></head>
<body><main><header><h1>NetWatch</h1><p class="subtitle">Offline packet capture analysis · {escape(report['capture'])}</p></header>
<div class="cards">{cards}</div><p class="warning">Indicators suggest activity for investigation; they are not evidence of compromise. Capture contains {report['truncated_or_malformed_packets']} truncated/malformed packets.</p>
<section><h2>Protocol distribution</h2>{bars}</section>
<section><h2>DNS and TCP summary</h2>{table(["Metric","Value"], [(k,v) for k,v in report['tcp'].items()] + [(k,v) for k,v in report['dns_udp'].items()])}</section>
<section><h2>Heuristic indicators</h2><div class="scroll">{indicator_table}</div><p>Thresholds: {escape(report['thresholds'])}</p></section>
<section><h2>Top directional flows</h2><div class="scroll">{flow_table}</div></section>
<section><h2>Top source hosts</h2>{table(["Address","Packets"],[(x["address"],x["count"]) for x in report["top_sources"]])}<h2>Top destination hosts</h2>{table(["Address","Packets"],[(x["address"],x["count"]) for x in report["top_destinations"]])}</section>
<section><h2>Limitations</h2><ul>{"".join(f"<li>{escape(x)}</li>" for x in report["limitations"])}</ul></section>
<footer>NetWatch · Educational defensive analysis · Reports contain network metadata; handle them as sensitive.</footer></main></body></html>"""


def write_reports(report: dict, output: Path):
    output.mkdir(parents=True, exist_ok=True)
    targets = [output / "report.json", output / "report.html"]
    # Never replace existing files silently.
    if any(path.exists() or path.is_symlink() for path in targets):
        raise FileExistsError("Output report already exists; choose a new directory.")
    with targets[0].open("x", encoding="utf-8") as f:
        f.write(json.dumps(report, indent=2, ensure_ascii=False) + "\n")
    with targets[1].open("x", encoding="utf-8") as f:
        f.write(render(report))
    return targets
