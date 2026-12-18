"""Generate an educational, isolated dataset; no network or real user information."""
import csv
import json
from datetime import datetime, timedelta, timezone
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
DATA = ROOT / "data"
ASSETS = [
    ("A01","Ingestion API","PaaS","private","restricted",5,0,1,0,0,1,1,1),
    ("A02","Object storage","IaaS","public","restricted",5,1,0,1,1,1,1,1),
    ("A03","Analytics warehouse","PaaS","private","restricted",5,0,1,1,1,0,1,1),
    ("A04","BI portal","SaaS","public","internal",3,0,1,1,1,1,0,1),
    ("A05","Orchestrator","PaaS","hybrid","internal",4,0,1,1,1,1,1,0),
    ("A06","Secrets service","PaaS","private","restricted",5,0,1,1,0,1,1,1),
    ("A07","Monitoring","IaaS","private","internal",4,0,1,1,1,1,1,1),
    ("A08","Backup repository","IaaS","private","restricted",5,0,0,1,1,1,1,0),
]
FIELDS = ["asset_id","asset_name","service_model","deployment_model","classification","impact",
          "public_access","at_rest_encryption","tls_required","least_privilege","audit_logging","mfa_admin","backup_tested"]
EVENT_FIELDS = ["event_id","timestamp","asset_id","actor","role","event_type","outcome","zone"]
BASE = datetime(2024,4,10,tzinfo=timezone.utc)


def write_csv(path,fields,rows):
    with path.open("w",encoding="utf-8",newline="") as file:
        writer=csv.writer(file)
        writer.writerow(fields)
        writer.writerows(rows)


def main():
    DATA.mkdir(exist_ok=True)
    write_csv(DATA/"assets.csv",FIELDS,ASSETS)
    rows=[]
    scenarios=[]
    def event(dt,asset,actor,role,kind,outcome,zone):
        event_id=f"E{len(rows)+1:04d}"
        rows.append((event_id,dt.isoformat().replace("+00:00","Z"),asset,actor,role,kind,outcome,zone))
        return event_id
    # 480 benign/single-failure baseline events, no payload, IP or personal identifiers.
    for day in range(10):
        for asset in ASSETS:
            aid=asset[0]
            for slot in range(6):
                dt=BASE+timedelta(days=day,hours=slot*3,minutes=int(aid[1:]))
                role="service" if slot in (2,3,5) else "analyst"
                kind,outcome=[("AUTH","SUCCESS"),("AUTH","FAILED"),("PIPELINE_RUN","SUCCESS"),
                              ("DATA_EXPORT","SUCCESS"),("AUTH","SUCCESS"),("INTEGRITY_CHECK","SUCCESS")][slot]
                if slot==1 and (day+int(aid[1:]))%4:
                    outcome="SUCCESS"
                event(dt,aid,f"lab-{role}-{aid.lower()}",role,kind,outcome,"trusted")
    def scenario(name,rule,events):
        scenarios.append({"scenario":name,"rule":rule,"event_ids":events})
    # Only synthetic observations, not attack instructions.
    for index,(asset,day,n) in enumerate([("A01",2,6),("A04",6,7)],1):
        ids=[event(BASE+timedelta(days=day,hours=10,minutes=j),asset,f"lab-burst-{index}","analyst","AUTH","FAILED","untrusted") for j in range(n)]
        scenario(f"Repeated failed authentication {index}","AUTH_BURST",ids)
    scenario("Non-admin successful privilege change","PRIVILEGE_CHANGE",
             [event(BASE+timedelta(days=4,hours=11),"A06","lab-analyst-change","analyst","PRIV_CHANGE","SUCCESS","trusted")])
    scenario("Restricted export outside role policy","RESTRICTED_EXPORT",
             [event(BASE+timedelta(days=5,hours=14),"A03","lab-analyst-export","analyst","DATA_EXPORT","SUCCESS","untrusted")])
    scenario("Reported integrity failure","INTEGRITY_FAILURE",
             [event(BASE+timedelta(days=6,hours=17),"A08","lab-service-check","service","INTEGRITY_CHECK","FAILED","trusted")])
    scenario("Synthetic endpoint warning","ENDPOINT_WARNING",
             [event(BASE+timedelta(days=8,hours=9),"A05","lab-service-sensor","service","ENDPOINT_ALERT","REPORTED","trusted")])
    scenario("Synthetic social engineering report","SOCIAL_REPORT",
             [event(BASE+timedelta(days=9,hours=13),"A04","lab-analyst-report","analyst","SOCIAL_REPORT","REPORTED","trusted")])
    # Two negative controls: approved privilege change and authorized restricted export.
    event(BASE+timedelta(days=4,hours=12),"A06","lab-admin-approved","admin","PRIV_CHANGE","SUCCESS","trusted")
    event(BASE+timedelta(days=5,hours=15),"A03","lab-service-approved","service","DATA_EXPORT","SUCCESS","trusted")
    rows.sort(key=lambda row:(row[1],row[0]))
    write_csv(DATA/"events.csv",EVENT_FIELDS,rows)
    (DATA/"scenario_labels.json").write_text(json.dumps(scenarios,ensure_ascii=False,indent=2)+"\n",encoding="utf-8")
    print(f"Generated {len(ASSETS)} fictional assets, {len(rows)} events and {len(scenarios)} labeled scenarios.")


if __name__=="__main__":
    main()
