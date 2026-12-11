"""Charts a tools/bench.sh run: burrow's CPU per request as a share of ATS's.

    python3 tools/bench-chart.py WORK/results.tsv docs/benchmarks-cpu.svg \
        --subtitle "Medians of 5 rounds of tools/bench.sh, burrow REV against ATS 11"

One bar per scenario that both proxies ran, in bench.sh's order, against a
line at 1x. A ratio, not the two figures side by side: they run from about
5 to 150 us, and on one scale the small scenarios would be slivers; the
table in docs/benchmarks.md keeps the figures themselves.

The SVG is self-contained and follows the reader's dark mode. Its colours
pass contrast against both backgrounds.
"""
import argparse
import csv
import html

# Scenarios to note under the chart, with why their figures move.
NOTES = {
    "disk-256k": "disk-256k is bound by memory bandwidth and moves 20% or more between runs.",
}


def read(path):
    """Returns [(scenario, ats_us, burrow_us)] for scenarios both proxies ran."""
    cpu = {}
    order = []
    with open(path, newline="") as f:
        for row in csv.DictReader(f, delimiter="\t"):
            try:
                us = float(row["cpu-s/10k"]) * 100  # 10,000 requests: s/10k * 1e6/1e4
            except (KeyError, TypeError, ValueError):
                continue  # a FAILED row
            if row["scenario"] not in order:
                order.append(row["scenario"])
            cpu[(row["scenario"], row["proxy"])] = us
    return [(n, cpu[(n, "ats")], cpu[(n, "burrow")]) for n in order if (n, "ats") in cpu and (n, "burrow") in cpu]


def svg(rows, subtitle):
    title = "burrow's CPU per request, as a share of ATS's"
    W, left, right = 560, 118, 64
    top, bar_h, gap = 84, 22, 10
    notes = [NOTES[n] for n, _, _ in rows if n in NOTES]
    plot_w = W - left - right
    xmax = max(1.25, max(b / a for _, a, b in rows) * 1.1)
    ticks = [i * 0.25 for i in range(int(xmax / 0.25) + 1)]
    xmax = ticks[-1]

    def x(v):
        return left + v / xmax * plot_w

    axis_y = top + len(rows) * (bar_h + gap)  # the bottom of the plot
    H = axis_y + 28 + 18 * len(notes) + (8 if notes else 0)
    esc = lambda s: html.escape(s, quote=False)  # text only: no attribute takes these
    o = [
        f'<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 {W} {H}" width="{W}" height="{H}" '
        'font-family="system-ui, -apple-system, Segoe UI, sans-serif" role="img" aria-labelledby="t d">',
        f'<title id="t">{esc(title)}</title>',
        '<desc id="d">' + esc("; ".join(f"{n}: {b / a:.2f} times ({b:g} against {a:g} µs)" for n, a, b in rows)) + "</desc>",
        "<style>",
        ".bg{fill:#ffffff}.t1{fill:#191919}.t2{fill:#666666}.bar{fill:#257de0}.grid{stroke:#e6e6e6}.ref{stroke:#191919}"
        ".halo{stroke:#ffffff;stroke-width:4px;paint-order:stroke;stroke-linejoin:round}",
        "@media (prefers-color-scheme: dark){.bg{fill:#191919}.t1{fill:#efefef}.t2{fill:#9c9c9c}"
        ".bar{fill:#338ced}.grid{stroke:#383838}.ref{stroke:#efefef}.halo{stroke:#191919}}",
        "</style>",
        f'<rect class="bg" width="{W}" height="{H}"/>',
        f'<text class="t1" x="16" y="28" font-size="17" font-weight="600">{esc(title)}</text>',
        f'<text class="t2" x="16" y="48" font-size="12.5">{esc(subtitle)}</text>',
    ]
    for v in ticks:
        xx = x(v)
        if v != 1.0:
            o.append(f'<line class="grid" x1="{xx:.1f}" y1="{top - 6}" x2="{xx:.1f}" y2="{axis_y - 2}" stroke-width="1"/>')
        o.append(f'<text class="t2" x="{xx:.1f}" y="{axis_y + 14}" font-size="11.5" text-anchor="middle">{v:g}×</text>')
    # The 1x line goes under the bars, and the value labels wear a halo of
    # the background, so a ratio just under 1 stays readable across it.
    xr = x(1.0)
    o.append(
        f'<line class="ref" x1="{xr:.1f}" y1="{top - 8}" x2="{xr:.1f}" y2="{axis_y - 2}" '
        'stroke-width="1.5" stroke-dasharray="4 3"/>'
    )
    o.append(f'<text class="t2" x="{xr + 4:.1f}" y="{top - 10}" font-size="11.5">same CPU as ATS</text>')
    for i, (n, a, b) in enumerate(rows):
        r = b / a
        y = top + i * (bar_h + gap)
        x0, x1 = x(0), x(r)
        # Anchored at 0, its data end rounded 4px.
        o.append(
            f'<path class="bar" d="M{x0:.1f},{y} H{x1 - 4:.1f} Q{x1:.1f},{y} {x1:.1f},{y + 4} '
            f'V{y + bar_h - 4} Q{x1:.1f},{y + bar_h} {x1 - 4:.1f},{y + bar_h} H{x0:.1f} Z"/>'
        )
        o.append(f'<text class="t1" x="{left - 10}" y="{y + bar_h / 2 + 4.5}" font-size="13" text-anchor="end">{esc(n)}</text>')
        o.append(f'<text class="t1 halo" x="{x1 + 6:.1f}" y="{y + bar_h / 2 + 4.5}" font-size="12.5">{r:.2f}×</text>')
    for i, note in enumerate(notes):
        o.append(f'<text class="t2" x="16" y="{axis_y + 42 + 18 * i}" font-size="11.5">{esc(note)}</text>')
    o.append("</svg>")
    return "\n".join(o) + "\n"


def main():
    p = argparse.ArgumentParser(description=__doc__.split("\n\n")[0])
    p.add_argument("results", help="results.tsv from a tools/bench.sh work directory")
    p.add_argument("out", help="the SVG to write")
    p.add_argument("--subtitle", default="tools/bench.sh", help="the line under the title: the run, its rounds and revisions")
    a = p.parse_args()
    rows = read(a.results)
    if not rows:
        raise SystemExit(f"{a.results}: no scenario has figures for both ats and burrow")
    with open(a.out, "w") as f:
        f.write(svg(rows, a.subtitle))


if __name__ == "__main__":
    main()
