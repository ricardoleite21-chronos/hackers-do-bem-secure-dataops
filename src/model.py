"""Local validation, interpretable detection and illustrative risk scoring."""
from __future__ import annotations
import csv
from collections import Counter, defaultdict
from datetime import datetime, timedelta, timezone
from pathlib import Path
import re

ROOT=Path(__file__).resolve().parents[1]
BOOL_KEYS=("public_access","at_rest_encryption","tls_required","least_privilege","audit_logging","mfa_admin","backup_tested")
OUTCOMES={"AUTH":{"SUCCESS","FAILED"},"PIPELINE_RUN":{"SUCCESS","FAILED"},"DATA_EXPORT":{"SUCCESS","FAILED"},
          "INTEGRITY_CHECK":{"SUCCESS","FAILED"},"PRIV_CHANGE":{"SUCCESS","FAILED"},
          "ENDPOINT_ALERT":{"REPORTED"},"SOCIAL_REPORT":{"REPORTED"}}
ROLE={"admin","analyst","service"}
SEVERITIES={"CRITICAL","HIGH","MEDIUM","LOW"}


def require(condition,message):
    if not condition:
        raise ValueError(message)


def rows(path):
    with path.open(encoding="utf-8",newline="") as file:
        return list(csv.DictReader(file))


def timestamp(value):
    dt=datetime.fromisoformat(value.replace("Z","+00:00"))
    require(dt.tzinfo is not None and dt.utcoffset()==timedelta(0),"expected UTC timestamp")
    return dt


def load_data(directory=None):
    directory=Path(directory) if directory else ROOT/"data"
    assets=rows(directory/"assets.csv")
    events=rows(directory/"events.csv")
    asset_ids=set()
    for a in assets:
        require(a["asset_id"] not in asset_ids and re.fullmatch(r"A\d{2}",a["asset_id"]),"invalid/duplicate asset")
        asset_ids.add(a["asset_id"])
        require(a["classification"] in {"internal","restricted"},"invalid classification")
        require(a["service_model"] in {"IaaS","PaaS","SaaS"} and a["deployment_model"] in {"private","public","hybrid"},"invalid cloud model")
        a["impact"]=int(a["impact"])
        require(1<=a["impact"]<=5,"invalid impact")
        for key in BOOL_KEYS:
            require(a[key] in {"0","1"},"invalid boolean configuration")
            a[key]=int(a[key])
    event_ids=set()
    for e in events:
        require(re.fullmatch(r"E\d{4}",e["event_id"]) and e["event_id"] not in event_ids,"invalid/duplicate event")
        event_ids.add(e["event_id"])
        require(e["asset_id"] in asset_ids,"event has unknown asset")
        require(e["role"] in ROLE and e["zone"] in {"trusted","untrusted"},"invalid role/zone")
        require(re.fullmatch(r"lab-[a-z0-9-]+",e["actor"]),"actor must be synthetic")
        require(e["event_type"] in OUTCOMES and e["outcome"] in OUTCOMES[e["event_type"]],"inconsistent event outcome")
        timestamp(e["timestamp"])
    require(assets and events,"empty dataset")
    return {"assets":assets,"events":sorted(events,key=lambda x:(x["timestamp"],x["event_id"]))}


RISK_POLICIES=[
    ("CFG01","public_access",0,5,"Acesso público desnecessário","Restringir exposição e revisar permissões.","Protect"),
    ("CFG02","at_rest_encryption",1,4,"Criptografia em repouso ausente","Habilitar criptografia segundo política.","Protect"),
    ("CFG03","tls_required",1,4,"TLS não exigido","Exigir protocolo seguro e validação de certificados.","Protect"),
    ("CFG04","least_privilege",1,4,"Privilégios excessivos","Revisar escopo de permissões e segregação.","Govern"),
    ("CFG05","audit_logging",1,3,"Auditoria desabilitada","Habilitar trilha de auditoria com retenção definida.","Detect"),
    ("CFG06","mfa_admin",1,4,"MFA administrativa ausente","Exigir autenticação forte para administração.","Protect"),
    ("CFG07","backup_tested",1,3,"Restauração não testada","Planejar e testar restauração autorizada.","Recover"),
]


def risk_level(score):
    require(1<=score<=25,"invalid risk score")
    return "CRITICAL" if score>=20 else "HIGH" if score>=12 else "MEDIUM" if score>=6 else "LOW"


def configuration_findings(assets):
    findings=[]
    for a in assets:
        for code,field,expected,likelihood,title,action,csf in RISK_POLICIES:
            # Public-access prohibition applies to restricted assets only;
            # deployment model "public" is not equivalent to public data access.
            if field=="public_access" and a["classification"]!="restricted":
                continue
            if a[field]!=expected:
                score=likelihood*a["impact"]
                findings.append({"risk_id":f"{a['asset_id']}-{code}","asset_id":a["asset_id"],"control":code,"field":field,
                                 "title":title,"likelihood":likelihood,"impact":a["impact"],"score":score,
                                 "severity":risk_level(score),"action":action,"csf":csf,"status":"OPEN_SIMULATED"})
    return sorted(findings,key=lambda x:(-x["score"],x["risk_id"]))


def detect(data):
    assets={a["asset_id"]:a for a in data["assets"]}
    result=[]
    windows=defaultdict(list)
    active_burst={}
    def alert(rule,severity,events,message,action):
        first,last=events[0],events[-1]
        result.append({"alert_id":f"{rule}-{first['event_id']}","rule":rule,"severity":severity,
                       "asset_id":first["asset_id"],"timestamp":last["timestamp"],"actor":first["actor"],
                       "event_ids":[e["event_id"] for e in events],"message":message,
                       "recommendation":action,"mode":"DRY_RUN"})
        return result[-1]
    for e in data["events"]:
        kind,ok=e["event_type"],e["outcome"]
        if kind=="AUTH" and ok=="FAILED":
            key=(e["asset_id"],e["actor"])
            dt=timestamp(e["timestamp"])
            window=[x for x in windows[key] if dt-timestamp(x["timestamp"])<=timedelta(minutes=10)]
            window.append(e)
            windows[key]=window
            if len(window)>=5:
                previous=active_burst.get(key)
                if previous and dt-timestamp(previous["timestamp"])<=timedelta(minutes=10):
                    previous["event_ids"].append(e["event_id"])
                    previous["timestamp"]=e["timestamp"]
                else:
                    active_burst[key]=alert("AUTH_BURST","MEDIUM",window,
                                            "Múltiplas autenticações malsucedidas","Verificar origem e contexto; encaminhar para triagem.")
        elif kind=="PRIV_CHANGE" and ok=="SUCCESS" and e["role"]!="admin":
            alert("PRIVILEGE_CHANGE","HIGH",[e],"Alteração de privilégios fora do papel administrativo",
                  "Conferir autorização e trilha de mudança.")
        elif kind=="DATA_EXPORT" and ok=="SUCCESS" and assets[e["asset_id"]]["classification"]=="restricted" and (e["role"] not in {"admin","service"} or e["zone"]!="trusted"):
            alert("RESTRICTED_EXPORT","HIGH",[e],"Exportação restrita fora da política do laboratório",
                  "Validar escopo e autorização com responsável pelos dados.")
        elif kind=="INTEGRITY_CHECK" and ok=="FAILED":
            alert("INTEGRITY_FAILURE","HIGH",[e],"Verificação de integridade reportou falha","Comparar com referência confiável; preservar evidência.")
        elif kind=="ENDPOINT_ALERT":
            alert("ENDPOINT_WARNING","HIGH",[e],"Sensor sintético reportou alerta","Revisar sinal e encaminhar para equipe autorizada.")
        elif kind=="SOCIAL_REPORT":
            alert("SOCIAL_REPORT","MEDIUM",[e],"Relato fictício de engenharia social","Orientar registro, preservação e triagem sem abrir artefatos suspeitos.")
    return sorted(result,key=lambda a:(a["timestamp"],a["alert_id"]))


def summary(data,alerts,risks):
    events=data["events"]
    return {"data_origin":"synthetic and isolated","assets":len(data["assets"]),"events":len(events),
            "alerts":len(alerts),"configuration_findings":len(risks),
            "alert_severity":dict(sorted(Counter(a["severity"] for a in alerts).items())),
            "risk_severity":dict(sorted(Counter(r["severity"] for r in risks).items())),
            "event_outcomes":dict(sorted(Counter(e["outcome"] for e in events).items())),
            "alerts_by_rule":dict(sorted(Counter(a["rule"] for a in alerts).items()))}
