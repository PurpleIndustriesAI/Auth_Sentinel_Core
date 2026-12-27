"""Build and audit the offline Auth Sentinel security guide."""

import argparse
import json
import re
from html import escape
from pathlib import Path

TOPIC = "docs/security_setup"
FILES = {
    TOPIC + ".md": "Security setup instructions",
    TOPIC + ".html": "Offline security setup guide",
    TOPIC + ".canvas": "Security workflow mind map",
    "docs/images/approval-window.png": "Native window screenshot",
    "approval/RULE.md": "Canonical instruction for AI tools",
    "docs/approval_window.md": "Native request protocol",
    "approval/Install.ps1": "AI rule inventory and setup",
    "approval/Request-Approval.ps1": "Native approval window",
    "auth_sentinel/app.py": "Tray preference and monitor",
    "SECURITY.md": "Vulnerability reporting",
    "tools/build_security_guide.py": "Guide generation and audit",
}
DIAGRAM = """<svg role="img" aria-label="Approval sequence: request, review, Windows consent" viewBox="0 0 720 98">
<title>Approval sequence</title><g fill="none" stroke="currentColor">
<rect x="10" y="30" width="180" height="40" rx="7"/><path d="M190 50h74l-10-6m10 6-10 6"/>
<rect x="264" y="30" width="190" height="40" rx="7"/><path d="M454 50h74l-10-6m10 6-10 6"/>
<rect x="528" y="30" width="182" height="40" rx="7"/></g>
<g fill="currentColor" text-anchor="middle" font-size="16"><text x="100" y="55">Agent requests</text>
<text x="359" y="55">Owner reviews script</text><text x="620" y="55">Windows asks</text></g></svg>"""


def generate(guide, paths):
    if not FILES.keys() <= paths:
        raise ValueError("Missing indexed paths: " + ", ".join(sorted(FILES.keys() - paths)))
    links = re.findall(r"\[[^]]+\]\(([^)#]+)(?:#[^)]*)?\)", guide)
    for link in links:
        if link.startswith("https://"):
            continue
        local = re.sub(r"^docs/\.\./", "", "docs/" + link)
        if local not in paths:
            raise ValueError("Broken link: " + link)

    def inline(s):
        s = re.sub(r"\*\*([^*]+)\*\*", r"<strong>\1</strong>", escape(s))
        return re.sub(r'\[([^]]+)\]\(([^)]+)\)', r'<a href="\2">\1</a>', s)

    sections = {label: line for label, line in enumerate(guide.splitlines()) if line.startswith("## ")}
    toc = ['<nav aria-label="Contents"><h2>Contents</h2><ul>']
    for line, heading in sections.items():
        toc.append(f'<li><a href="#section-{line}">{escape(heading[3:])}</a></li>')
    toc.append("</ul></nav>")
    body = []
    in_table = in_code = False
    for i, line in enumerate(guide.splitlines()[2:], 2):
        if line == "@powershell":
            body.append("<pre><code>")
            in_code = True
            continue
        if line == "@end":
            body.append("</code></pre>")
            in_code = False
            continue
        if in_code:
            body.append(escape(line) + "\n")
            continue
        if line.startswith("|"):
            cells = [s.strip() for s in line.strip("|").split("|")]
            if all(set(c) <= set("-:") for c in cells):
                continue
            tag = "td" if in_table else "th"
            if not in_table:
                body.append("<table>")
            body.append("<tr>"+"".join(f"<{tag}>{inline(c)}</{tag}>" for c in cells)+"</tr>")
            in_table = True
            continue
        if in_table:
            body.append("</table>")
            in_table = False
        if i in sections:
            body.append(f'<h2 id="section-{i}">{inline(line[3:])}</h2>')
        elif line:
            body.append("<p>"+inline(line)+"</p>")
    body.append('<section><h2>Project index</h2><p>Security setup audit passed on 2026 December 27. All eleven entries resolve.</p><ul>')
    for path, label in FILES.items():
        href = path[5:] if path.startswith("docs/") else "../" + path
        body.append(f'<li><a href="{href}">{label}</a> <small>security</small></li>')
    body.append("</ul></section>")
    offline = """<!doctype html><html lang="en"><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1">
<title>Auth Sentinel Core setup and security</title><style>:root{color-scheme:light dark}body{font:16px/1.55 system-ui;max-width:820px;margin:auto;padding:24px}
img{max-width:100%;width:360px;border-radius:10px;display:block}svg{width:100%}h2{margin-top:1.5em}table{width:100%;border-collapse:collapse}
td,th{text-align:left;vertical-align:top;border-bottom:1px solid #8887;padding:10px}pre{padding:12px;border:1px solid #8887;white-space:pre-wrap}
small{border:1px solid #8887;padding:2px 5px;border-radius:5px}nav li{margin-bottom:4px}</style>
<main><h1>Auth Sentinel Core setup and security</h1><p>Review the request before Windows asks for administrator rights.</p>
<img src="images/approval-window.png" alt="Cropped approval window with request description and decision buttons">"""
    offline += DIAGRAM+"\n".join(toc+body)+"</main></html>\n"
    nodes = [
        {"id": "auth", "type": "text", "text": "Auth Sentinel Core", "x": 0, "y": 0, "width": 200, "height": 56},
        *[{"id": key, "type": "text", "text": text, "x": 300, "y": i * 100, "width": 225, "height": 64}
          for i, (key, text) in enumerate([("setup", "Install and discover agent rules"), ("window", "Review script before Windows UAC"),
                                           ("tray", "Optional toast preferences"), ("audit", "Verify and report security concerns")])],
    ]
    edges = [{"id": "to-"+n["id"], "fromNode": "auth", "fromSide": "right",
              "toNode": n["id"], "toSide": "left"} for n in nodes[1:]]
    return offline, json.dumps({"nodes": nodes, "edges": edges}, indent=2)+"\n"


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--check", action="store_true")
    args = parser.parse_args()
    root = Path(__file__).resolve().parents[1]
    guide = (root / (TOPIC + ".md")).read_text(encoding="utf-8")
    fence = chr(96) * 3
    guide = guide.replace(fence + "powershell", "@powershell").replace(fence, "@end")
    outputs = [TOPIC + ".html", TOPIC + ".canvas"]
    known = {p for p in FILES if (root / p).is_file()} | set(outputs)
    for name, content in zip(outputs, generate(guide, known)):
        file = root / name
        if args.check:
            if not file.is_file() or file.read_text(encoding="utf-8") != content:
                raise SystemExit("Out of date: " + name)
        else:
            file.write_text(content, encoding="utf-8")
    print(f"Security guide audit passed: {len(FILES)} indexed items and all setup links.")


if __name__ == "__main__":
    main()
