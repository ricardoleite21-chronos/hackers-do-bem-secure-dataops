from pathlib import Path
from streamlit.testing.v1 import AppTest

APP=Path(__file__).resolve().parents[1]/"dashboard/app.py"


def test_render_dashboard():
    app=AppTest.from_file(str(APP),default_timeout=60).run()
    assert not app.exception
    assert app.title[0].value=="Secure DataOps Command Center"
    assert any(m.label=="Eventos" and m.value=="500" for m in app.metric)
    assert any(m.label=="Alertas" and m.value=="7" for m in app.metric)


def test_filter_asset():
    app=AppTest.from_file(str(APP),default_timeout=60).run()
    app.sidebar.selectbox[0].set_value("A07").run()
    assert not app.exception
    assert any(m.label=="Ativos" and m.value=="1" for m in app.metric)
    assert any(m.label=="Riscos de configuração" and m.value=="0" for m in app.metric)


def test_filter_alerts():
    app=AppTest.from_file(str(APP),default_timeout=60).run()
    app.multiselect[0].set_value(["HIGH"]).run()
    assert not app.exception
    queue=next(df.value for df in app.dataframe if "alert_id" in df.value.columns)
    assert len(queue)==4 and set(queue["severity"])=={"HIGH"}
