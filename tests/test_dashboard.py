import csv
from io import StringIO
from xml.etree import ElementTree

from fastapi.testclient import TestClient

from dashboard.app import app, table, risk_matrix
from src.model import ROOT, load_data, configuration_findings
from src.visual import main, chart

client = TestClient(app)


def test_render_dashboard():
    response = client.get("/")
    assert response.status_code == 200
    assert "Secure DataOps Command Center" in response.text
    assert 'data-metric="events"><b>500</b>' in response.text
    assert 'data-metric="alerts"><b>7</b>' in response.text
    assert "Riscos de configuração" in response.text
    assert "Content-Security-Policy" in response.headers
    assert "default-src 'none'" in response.headers["Content-Security-Policy"]
    assert response.text.count("<svg") == 3


def test_filter_asset():
    response = client.get("/", params={"asset": "A07"})
    assert response.status_code == 200
    assert 'data-metric="assets"><b>1</b>' in response.text
    assert 'data-metric="configuration_findings"><b>0</b>' in response.text
    assert "Nenhum registro no recorte" in response.text
    assert 'value="A07" selected' in response.text


def test_filter_alerts_and_export():
    response = client.get("/", params={"alert_severity": "HIGH", "risk_severity": "CRITICAL"})
    assert "Alertas filtrados — 4 registros" in response.text
    assert "Riscos filtrados — 6 registros" in response.text
    exported = client.get("/alerts.csv", params={"alert_severity": "HIGH"})
    rows = list(csv.DictReader(StringIO(exported.text)))
    assert len(rows) == 4 and {row["severity"] for row in rows} == {"HIGH"}
    assert "attachment" in exported.headers["Content-Disposition"]
    evidence = client.get("/", params={"alert_id": rows[-1]["alert_id"], "alert_severity": "HIGH"})
    assert f'value="{rows[-1]["alert_id"]}" selected' in evidence.text
    assert rows[-1]["recommendation"] in evidence.text


def test_empty_and_invalid_filters():
    response = client.get("/", params={"alert_severity": "NONE", "risk_severity": "NONE"})
    assert response.status_code == 200
    assert "Nenhum registro no recorte: Alertas filtrados" in response.text
    assert not list(csv.DictReader(StringIO(client.get("/alerts.csv?alert_severity=NONE").text)))
    assert client.get("/?asset=unknown").status_code == 400
    assert client.get("/?alert_severity=wrong").status_code == 400
    assert client.get("/?risk_severity=wrong").status_code == 400
    assert client.post("/").status_code == 405


def test_safe_html_and_svg():
    assert "&lt;script&gt;" in table([{"<script>": "<script>"}], "Local")
    svg = chart("<unsafe>", {"<x>": 2})
    root = ElementTree.fromstring(svg)
    assert root.attrib["aria-label"] == "<unsafe>"
    assert "&lt;x&gt;" in svg
    assert "Nenhum registro" in chart("vazio", {})


def test_matrix_and_preview():
    findings = configuration_findings(load_data()["assets"])
    matrix = risk_matrix(findings)
    assert len(matrix) == 5
    assert sum(row[f"Impacto {j}"] for j in range(1, 6) for row in matrix) == len(findings)
    main()
    path = ROOT / "docs/assets/visao-executiva.svg"
    assert ElementTree.parse(path).getroot().tag.endswith("svg")
    assert "Secure DataOps Command Center" in path.read_text(encoding="utf-8")
