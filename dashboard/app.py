"""Read-only FastAPI dashboard for synthetic laboratory data, without Pillow."""
from collections import Counter
from csv import DictWriter
from html import escape
from io import StringIO
from urllib.parse import urlencode

from fastapi import FastAPI, HTTPException, Query
from fastapi.responses import HTMLResponse, Response

from src.model import load_data, detect, configuration_findings, summary
from src.visual import chart, daily, AMBER

app = FastAPI(title="Secure DataOps Dashboard", docs_url=None, redoc_url=None, openapi_url=None)
SEVERITIES = ("CRITICAL", "HIGH", "MEDIUM", "LOW")
HEADERS = {"Content-Security-Policy": "default-src 'none'; style-src 'unsafe-inline'; form-action 'self'; base-uri 'none'; frame-ancestors 'none'",
           "X-Content-Type-Options": "nosniff", "Cache-Control": "no-store"}
CSS = """
body{margin:0;background:#101b2b;color:#e7edf5;font:15px system-ui,sans-serif}
main{max-width:1240px;margin:auto;padding:24px}h1{font-size:2rem;margin-bottom:4px}
h2{margin-top:36px;color:#34b5c4}h3{color:#bcd5e6}p,caption{color:#a9bbcd}
nav{display:flex;gap:12px;flex-wrap:wrap}a{color:#71e0ed}
form,.card,section{background:#17283b;border:1px solid #31485f;border-radius:12px;padding:18px}
form{display:flex;align-items:center;gap:16px;flex-wrap:wrap}
fieldset{border:0;padding:0;margin:0}legend{font-weight:bold;margin-bottom:5px}label{margin-right:10px}
input,select,button{font:inherit}select,button{background:#20374e;color:#e7edf5;border:1px solid #62879a;border-radius:5px;padding:8px}
button{background:#34b5c4;color:#101b2b;font-weight:bold;cursor:pointer}
.metrics{display:grid;grid-template-columns:repeat(auto-fit,minmax(195px,1fr));gap:12px;margin-top:16px}
.card b{display:block;font-size:2rem;color:#34b5c4}.chart-grid{display:grid;grid-template-columns:repeat(auto-fit,minmax(min(100%,500px),1fr));gap:12px}
svg{display:block;width:100%;height:auto}section{margin-top:18px}.scroll{overflow:auto;max-height:420px}
table{border-collapse:collapse;width:100%;font-size:13px}th,td{padding:9px;border-bottom:1px solid #334a5e;text-align:left;vertical-align:top}
th{position:sticky;top:0;background:#223b50}td{overflow-wrap:anywhere}caption{text-align:left;padding:8px}
a:focus,button:focus,select:focus,input:focus{outline:3px solid #f3a64c}
"""


def esc(value):
    return escape(str(value), quote=True)


def table(items, name):
    if not items:
        return f'<p role="status">Nenhum registro no recorte: {esc(name)}.</p>'
    columns = list(items[0])
    headings = "".join(f"<th scope='col'>{esc(col)}</th>" for col in columns)
    body = "".join("<tr>" + "".join(f"<td>{esc(row.get(col, ''))}</td>" for col in columns) + "</tr>" for row in items)
    return f'<div class="scroll"><table><caption>{esc(name)} — {len(items)} registros</caption><thead><tr>{headings}</tr></thead><tbody>{body}</tbody></table></div>'


def filter_view(asset, alert_severity, risk_severity):
    data = load_data()
    known = ["Todos"] + [a["asset_id"] for a in data["assets"]]
    if asset not in known:
        raise HTTPException(400, "Ativo desconhecido.")
    allowed = set(SEVERITIES) | {"NONE"}
    for values in (alert_severity, risk_severity):
        if values is not None and not set(values) <= allowed:
            raise HTTPException(400, "Severidade desconhecida.")
    selected_alert = set(SEVERITIES if alert_severity is None else alert_severity) - {"NONE"}
    selected_risk = set(SEVERITIES if risk_severity is None else risk_severity) - {"NONE"}
    full_alerts = detect(data)
    full_risks = configuration_findings(data["assets"])
    filtered = {k: [x for x in data[k] if asset == "Todos" or x["asset_id"] == asset] for k in ("assets", "events")}
    alerts = [a for a in full_alerts if asset == "Todos" or a["asset_id"] == asset]
    risks = [r for r in full_risks if asset == "Todos" or r["asset_id"] == asset]
    queue = [a for a in alerts if a["severity"] in selected_alert]
    risk_rows = [r for r in risks if r["severity"] in selected_risk]
    return known, filtered, alerts, risks, queue, risk_rows, selected_alert, selected_risk


def options(values, selected):
    return "".join(f'<option value="{esc(v)}"{" selected" if v == selected else ""}>{esc(v)}</option>' for v in values)


def checks(name, selected):
    return f'<input type="hidden" name="{name}" value="NONE">' + "".join(
        f'<label><input type="checkbox" name="{name}" value="{v}"{" checked" if v in selected else ""}>{v}</label>' for v in SEVERITIES)


def risk_matrix(risk_rows):
    counts = Counter((r["likelihood"], r["impact"]) for r in risk_rows)
    return [{"Probabilidade": i, **{f"Impacto {j}": counts[i, j] for j in range(1, 6)}} for i in range(1, 6)]


@app.get("/", response_class=HTMLResponse)
def dashboard(asset: str = "Todos", alert_severity: list[str] | None = Query(None),
              risk_severity: list[str] | None = Query(None), alert_id: str = ""):
    known, filtered, alerts, risks, queue, risk_rows, selected_alert, selected_risk = filter_view(asset, alert_severity, risk_severity)
    m = summary(filtered, alerts, risks)
    evidence = ""
    ids = [a["alert_id"] for a in queue]
    if queue:
        chosen = next((a for a in queue if a["alert_id"] == alert_id), queue[0])
        evidence = (f'<label for="alert-id">Evidências do alerta</label><select id="alert-id" name="alert_id" form="filters">{options(ids, chosen["alert_id"])}</select>'
                    f'<button type="submit" form="filters">Ver evidências</button><p>{esc(chosen["recommendation"])}</p>'
                    + table([e for e in filtered["events"] if e["event_id"] in chosen["event_ids"]], "Evidências"))
    query = urlencode({"asset": asset, "alert_severity": ["NONE"] + sorted(selected_alert)}, doseq=True)
    cards = "".join(f'<div class="card" data-metric="{key}"><b>{m[key]}</b>{title}</div>'
                    for key, title in (("assets", "Ativos"), ("events", "Eventos"), ("alerts", "Alertas"), ("configuration_findings", "Riscos de configuração")))
    form = (f'<form id="filters" method="get" action="/"><label>Ativo <select name="asset">{options(known, asset)}</select></label>'
            f'<fieldset><legend>Severidade dos alertas</legend>{checks("alert_severity", selected_alert)}</fieldset>'
            f'<fieldset><legend>Criticidade dos riscos</legend>{checks("risk_severity", selected_risk)}</fieldset><button>Aplicar filtros</button></form>')
    charts = (chart("Eventos por dia", daily(filtered["events"]), line=True) +
              chart("Alertas por regra", m["alerts_by_rule"]) +
              chart("Riscos por criticidade", m["risk_severity"], AMBER))
    body = f"""<!doctype html><html lang="pt-BR"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1"><title>Secure DataOps Command Center</title><style>{CSS}</style></head>
<body><main><h1>Secure DataOps Command Center</h1><p>Laboratório defensivo · Hackers do Bem (64h) · Dados 100% sintéticos</p>
<nav><a href="#overview">Visão executiva</a><a href="#security">Triagem de alertas</a><a href="#governance">GRC e controles</a><a href="#inventory">Inventário e logs</a></nav>
<p>Somente laboratório local. Sem ações remotas, credenciais reais ou varredura.</p>{form}<div class="metrics">{cards}</div>
<section id="overview"><h2>Visão executiva</h2><div class="chart-grid">{charts}</div><p>Alertas não são incidentes confirmados; o score de risco é uma escala distinta.</p></section>
<section id="security"><h2>Triagem investigativa • DRY RUN</h2>{table(queue, "Alertas filtrados")}{evidence}<p><a href="/alerts.csv?{esc(query)}">Exportar alertas filtrados (CSV)</a></p><p>Não bloqueia contas, não inspeciona destinos externos e não executa respostas.</p></section>
<section id="governance"><h2>Matriz de riscos</h2><p>Score ilustrativo = probabilidade (1–5) × impacto (1–5). Não é CVSS nem auditoria de compliance.</p>{table(risk_rows, "Riscos filtrados")}{table(risk_matrix(risk_rows), "Matriz de probabilidade × impacto")}</section>
<section id="inventory"><h2>Inventário de ativos fictícios</h2>{table(filtered["assets"], "Ativos")}<h3>Eventos validados</h3>{table(filtered["events"], "Eventos")}</section></main></body></html>"""
    return HTMLResponse(body, headers=HEADERS)


@app.get("/alerts.csv")
def export_alerts(asset: str = "Todos", alert_severity: list[str] | None = Query(None)):
    _, _, _, _, queue, _, _, _ = filter_view(asset, alert_severity, None)
    fields = ("alert_id", "rule", "severity", "asset_id", "timestamp", "actor", "event_ids", "message", "recommendation", "mode")
    out = StringIO()
    writer = DictWriter(out, fieldnames=fields)
    writer.writeheader()
    writer.writerows(queue)
    return Response(out.getvalue(), media_type="text/csv", headers={**HEADERS, "Content-Disposition": 'attachment; filename="alerts.csv"'})
