"""Local read-only security visualization; public only within the authorized lab."""
import sys
from pathlib import Path
ROOT=Path(__file__).resolve().parents[1]
sys.path.insert(0,str(ROOT))
import pandas as pd
import streamlit as st
from src.model import load_data,detect,configuration_findings,summary

st.set_page_config(page_title="Secure DataOps Command Center",page_icon="🛡️",layout="wide")
st.title("Secure DataOps Command Center")
st.caption("Laboratório defensivo · Hackers do Bem (64h) · Dados 100% sintéticos")
data=load_data()
alerts=detect(data)
risks=configuration_findings(data["assets"])
selected_asset=st.sidebar.selectbox("Ativo",["Todos"]+[a["asset_id"] for a in data["assets"]])
st.sidebar.caption("Ambiente de laboratório. Sem ações remotas, credenciais reais ou varredura de equipamentos.")
filtered={k:[x for x in data[k] if selected_asset=="Todos" or x["asset_id"]==selected_asset] for k in ("assets","events")}
a=[x for x in alerts if selected_asset=="Todos" or x["asset_id"]==selected_asset]
r=[x for x in risks if selected_asset=="Todos" or x["asset_id"]==selected_asset]
m=summary(filtered,a,r)
cols=st.columns(4)
cols[0].metric("Ativos",m["assets"])
cols[1].metric("Eventos",m["events"])
cols[2].metric("Alertas",m["alerts"])
cols[3].metric("Riscos de configuração",m["configuration_findings"])
overview,security,governance,inventory=st.tabs(["Visão executiva","Triagem de alertas","GRC e controles","Inventário e logs"])
with overview:
    left,right=st.columns(2)
    with left:
        st.subheader("Eventos por dia")
        event_df=pd.DataFrame(filtered["events"])
        if not event_df.empty:
            event_df["day"]=event_df["timestamp"].str[:10]
            st.line_chart(event_df.groupby("day").size().rename("Eventos"),color="#34B5C4")
    with right:
        st.subheader("Alertas por regra")
        if a:
            st.bar_chart(pd.DataFrame(list(m["alerts_by_rule"].items()),columns=["rule","count"]).set_index("rule"),color="#34B5C4")
        else:
            st.info("Nenhum alerta no recorte.")
    st.subheader("Riscos por criticidade")
    if r:
        st.bar_chart(pd.DataFrame(list(m["risk_severity"].items()),columns=["severity","count"]).set_index("severity"),color="#F3A64C")
    else:
        st.info("Nenhum achado no recorte.")
    st.caption("Severidade de alerta e score de risco são escalas distintas. Alertas não são incidentes confirmados.")
with security:
    st.subheader("Triagem investigativa • DRY RUN")
    sev=st.multiselect("Severidade dos alertas",["HIGH","MEDIUM","LOW","CRITICAL"],default=["HIGH","MEDIUM","LOW","CRITICAL"])
    queue=[x for x in a if x["severity"] in sev]
    st.dataframe(pd.DataFrame(queue),hide_index=True)
    if queue:
        alert_id=st.selectbox("Evidências do alerta",[x["alert_id"] for x in queue])
        selected=next(x for x in queue if x["alert_id"]==alert_id)
        st.write(selected["recommendation"])
        st.dataframe(pd.DataFrame([e for e in filtered["events"] if e["event_id"] in selected["event_ids"]]),hide_index=True)
        st.download_button("Exportar alertas filtrados",pd.DataFrame(queue).to_csv(index=False).encode("utf-8"),"alerts.csv","text/csv")
    st.info("Não bloqueia contas, não executa respostas, nem inspeciona destinos externos.")
with governance:
    st.subheader("Matriz de riscos")
    selected_risk=st.multiselect("Criticidade dos riscos",["CRITICAL","HIGH","MEDIUM","LOW"],default=["CRITICAL","HIGH","MEDIUM","LOW"])
    risk_rows=[x for x in r if x["severity"] in selected_risk]
    st.caption("Score ilustrativo = probabilidade (1–5) × impacto (1–5). Não é CVSS nem auditoria de compliance.")
    st.dataframe(pd.DataFrame(risk_rows),hide_index=True)
    if risk_rows:
        matrix=pd.DataFrame(0,index=range(1,6),columns=range(1,6))
        for x in risk_rows:
            matrix.loc[x["likelihood"],x["impact"]]+=1
        matrix.index.name="Probabilidade"
        matrix.columns=[f"Impacto {i}" for i in matrix.columns]
        st.dataframe(matrix,hide_index=False)
with inventory:
    st.subheader("Inventário de ativos fictícios")
    st.dataframe(pd.DataFrame(filtered["assets"]),hide_index=True)
    st.subheader("Eventos validados")
    st.dataframe(pd.DataFrame(filtered["events"]),hide_index=True)
