"""Reproducible, accessible SVG visualisation with no image-decoding dependency."""
from collections import Counter
from html import escape
from src.model import ROOT, load_data, detect, configuration_findings, summary

INK = "#E7EDF5"
MUTED = "#A9BBCD"
TEAL = "#34B5C4"
AMBER = "#F3A64C"
BG = "#101B2B"
PANEL = "#17283B"


def label(x, y, value, size=15, color=INK, weight="normal"):
    return f'<text x="{x}" y="{y}" fill="{color}" font-size="{size}" font-weight="{weight}">{escape(str(value))}</text>'


def chart(title, counts, color=TEAL, line=False):
    """Draw an SVG bar or line chart, including a clear empty-state message."""
    width, height = 600, 270
    parts = [f'<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 {width} {height}" width="{width}" height="{height}" role="img" aria-label="{escape(title)}" font-family="system-ui,sans-serif">',
             f'<rect width="{width}" height="{height}" rx="12" fill="{PANEL}"/>',
             label(24, 34, title, 18, INK, "bold")]
    if not counts:
        parts.append(label(24, 100, "Nenhum registro no recorte.", 16, MUTED))
    elif line:
        values = list(counts.values())
        top = max(1, max(values))
        points = [(48 + i * 504 / max(1, len(values) - 1), 210 - value / top * 140) for i, value in enumerate(values)]
        parts.append(f'<polyline fill="none" stroke="{color}" stroke-width="3" points="' +
                     " ".join(f"{x:.1f},{y:.1f}" for x, y in points) + '"/>')
        for (name, value), (x, y) in zip(counts.items(), points):
            parts.append(f'<circle cx="{x:.1f}" cy="{y:.1f}" r="4" fill="{color}"/>')
            parts.append(label(x - 7, y - 9, value, 12))
            parts.append(label(x - 12, 234, name[-5:], 12, MUTED))
    else:
        maximum = max(1, max(counts.values()))
        step = 190 / len(counts)
        for i, (name, value) in enumerate(counts.items()):
            y = 62 + i * step
            length = 270 * value / maximum
            parts.extend([label(24, y + 14, name, 12),
                          f'<rect x="244" y="{y:.1f}" width="{length:.1f}" height="20" rx="4" fill="{color}"/>',
                          label(250 + length, y + 15, value, 13)])
    parts.append("</svg>")
    return "".join(parts)


def daily(events):
    return dict(sorted(Counter(e["timestamp"][:10] for e in events).items()))


def main():
    d = load_data()
    alerts = detect(d)
    risks = configuration_findings(d["assets"])
    m = summary(d, alerts, risks)
    parts = ['<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 1280 800" role="img" aria-label="Secure DataOps Command Center" font-family="system-ui,sans-serif">',
             f'<rect width="1280" height="800" fill="{BG}"/>',
             label(32, 55, "Secure DataOps Command Center", 34, INK, "bold"),
             label(32, 86, "Laboratório defensivo • Hackers do Bem • 64 horas", 18, MUTED)]
    for i, (title, value) in enumerate(zip(("Ativos fictícios", "Eventos", "Alertas", "Riscos de configuração"),
                                           (m["assets"], m["events"], m["alerts"], m["configuration_findings"]))):
        x = 32 + i * 310
        parts.extend([label(x, 146, value, 38, TEAL if i < 2 else AMBER, "bold"), label(x, 173, title, 16, MUTED)])
    panels = (chart("Volume diário sintético", daily(d["events"]), line=True),
              chart("Alertas por regra", m["alerts_by_rule"]),
              chart("Severidade de alertas", m["alert_severity"], AMBER),
              chart("Criticidade dos riscos", m["risk_severity"], AMBER))
    for i, panel in enumerate(panels):
        x, y = 32 + (i % 2) * 620, 200 + (i // 2) * 280
        parts.append(f'<g transform="translate({x} {y})">{panel}</g>')
    parts.extend([label(32, 780, "Dados sintéticos · Triagem DRY RUN · Nenhuma ação remota", 15, MUTED), "</svg>"])
    (ROOT / "docs/assets/visao-executiva.svg").write_text("".join(parts), encoding="utf-8")
    print("PASS: preview SVG generated using validated synthetic event and risk counts.")


if __name__ == "__main__":
    main()
