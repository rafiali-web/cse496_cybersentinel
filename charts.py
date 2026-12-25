"""Charts drawn as SVG on the server, so they need no internet or extra library."""
import math

from markupsafe import Markup, escape


def score_line(points, cut, W=640):
    """points: list of (label, score). Draws the risk score after each analysis."""
    if len(points) < 2:
        return Markup("")
    H, L, B = 210, 34, 24
    x = lambda i: L + 12 + i * (W - L - 34) / (len(points) - 1)
    y = lambda v: 10 + (100 - v) * (H - B - 10) / 100
    grid = "".join(f'<line class="grid" x1="{L}" x2="{W}" y1="{y(v):.1f}" y2="{y(v):.1f}"/><text x="0" y="{y(v) + 4:.1f}">{v}</text>' for v in (0, 50, 100))
    path = " ".join(f"{x(i):.1f},{y(s):.1f}" for i, (_, s) in enumerate(points))
    dots = "".join(f'<circle class="dot" cx="{x(i):.1f}" cy="{y(s):.1f}" r="5"><title>{escape(n)}: {s}</title></circle>' for i, (n, s) in enumerate(points))
    ends = f'<text x="{x(0):.1f}" y="{y(points[0][1]) - 11:.1f}" text-anchor="middle" class="strong">{points[0][1]}</text><text x="{x(len(points) - 1):.1f}" y="{y(points[-1][1]) + (20 if points[-1][1] > 85 else -11):.1f}" text-anchor="middle" class="strong">{points[-1][1]}</text>'
    return Markup(f'<svg class="chart" viewBox="0 0 {W} {H}" role="img" aria-label="Risk score after each analysis">{grid}<line class="cut" x1="{L}" x2="{W}" y1="{y(cut):.1f}" y2="{y(cut):.1f}"/>'
                  f'<text x="{L + 4}" y="{y(cut) - 5:.1f}" class="cuttext">Urgent from {cut}</text><polyline class="line" points="{path}"/>{dots}{ends}<text x="{L}" y="{H - 4}">First analysis</text><text x="{W}" y="{H - 4}" text-anchor="end">Latest</text></svg>')


def columns(rows, series, label):
    """Stacked columns over time. rows: dicts with 'time'; series: list of (key, css class, name)."""
    if not rows:
        return Markup("<p>There are no usable times in this file.</p>")
    W, H, B = 1000, 190, 24
    top = max(1, *(sum(r[k] for k, _, _ in series) for r in rows))
    w, out = W / len(rows), ""
    for i, r in enumerate(rows):
        at = H - B
        tip = f"{r['time']} UTC: " + ", ".join(f"{r[k]:,} {n}" for k, _, n in series)
        for k, css, _ in series:
            h = r[k] / top * (H - B - 14)
            if h:
                at -= max(h, 1.5)
                out += f'<rect class="{css}" x="{i * w + 1:.1f}" y="{at:.1f}" width="{w - 2:.1f}" height="{max(h, 1.5):.1f}"/>'
        out += f'<rect class="hit" x="{i * w:.1f}" y="0" width="{w:.1f}" height="{H - B}"><title>{escape(tip)}</title></rect>'
    key = "" if len(series) < 2 else '<p class="key">' + " ".join(f'<span><i class="{css}"></i>{escape(n.capitalize())}</span>' for _, css, n in series) + "</p>"
    return Markup(f'<svg class="chart" viewBox="0 0 {W} {H}" role="img" aria-label="{escape(label)}"><line class="grid" x1="0" x2="{W}" y1="{H - B}" y2="{H - B}"/>{out}<text x="0" y="12">Peak {top:,}</text>'
                  f'<text x="0" y="{H - 5}">{escape(rows[0]["time"])} UTC</text><text x="{W}" y="{H - 5}" text-anchor="end">{escape(rows[-1]["time"])} UTC</text></svg>{key}')


def network_map(links, centre, flagged):
    """Devices around the monitored system. Thicker lines carried more data."""
    if not links:
        return Markup("")
    names = list(dict.fromkeys(n for x in links for n in (x["a"], x["b"])))
    if centre not in names:
        centre = max(names, key=lambda n: sum(n in (x["a"], x["b"]) for x in links))
    outer = [n for n in names if n != centre]
    W, H, top = 1000, 460, max(x["bytes"] for x in links)
    pos = {centre: (W / 2, H / 2)}
    for i, n in enumerate(outer):
        a = 2 * math.pi * i / len(outer) - math.pi / 2
        pos[n] = (W / 2 + 360 * math.cos(a), H / 2 + 185 * math.sin(a))
    out = ""
    for x in links:
        (x1, y1), (x2, y2) = pos[x["a"]], pos[x["b"]]
        bad = "bad" if x["a"] in flagged or x["b"] in flagged else ""
        out += f'<line class="wire {bad}" x1="{x1:.0f}" y1="{y1:.0f}" x2="{x2:.0f}" y2="{y2:.0f}" stroke-width="{1.5 + 9 * math.sqrt(x["bytes"] / top):.1f}"><title>{escape(x["a"])} and {escape(x["b"])}: {x["bytes"] / 1e6:.2f} MB</title></line>'
    for n, (px, py) in pos.items():
        kind = "centre" if n == centre else "bad" if n in flagged else ""
        dy = 38 if n == centre else -17 if py < H / 2 else 26
        out += f'<circle class="node {kind}" cx="{px:.0f}" cy="{py:.0f}" r="{20 if n == centre else 10}"/><text class="{"strong" if kind else ""}" x="{px:.0f}" y="{py + dy:.0f}" text-anchor="middle">{escape(n)}</text>'
    return Markup(f'<svg class="chart" viewBox="0 -10 {W} {H + 20}" role="img" aria-label="Map of the largest conversations. The same data is in the Conversations tab.">{out}</svg>')
