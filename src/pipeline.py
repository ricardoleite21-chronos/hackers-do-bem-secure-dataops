"""Build local SQLite data and deterministic, read-only detection outputs."""
from __future__ import annotations
import json
import sqlite3
from pathlib import Path
import tempfile
import os
from src.model import ROOT,load_data,detect,configuration_findings,summary

OUTPUT=ROOT/"outputs"
DATABASE=OUTPUT/"security.sqlite"


def build_database(path,d,alerts,risks):
    path=Path(path)
    path.parent.mkdir(parents=True,exist_ok=True)
    fd,tmp=tempfile.mkstemp(prefix="security-",suffix=".sqlite",dir=path.parent)
    os.close(fd)
    temp=Path(tmp)
    try:
        with sqlite3.connect(temp) as conn:
            conn.executescript((ROOT/"sql/schema.sql").read_text())
            conn.executemany("""INSERT INTO assets VALUES (:asset_id,:asset_name,:service_model,:deployment_model,:classification,:impact,
                             :public_access,:at_rest_encryption,:tls_required,:least_privilege,:audit_logging,:mfa_admin,:backup_tested)""",d["assets"])
            conn.executemany("""INSERT INTO events VALUES (:event_id,:timestamp,:asset_id,:actor,:role,:event_type,:outcome,:zone)""",d["events"])
            conn.executemany("""INSERT INTO alerts VALUES (:alert_id,:rule,:severity,:asset_id,:timestamp,:actor,:message,:recommendation,:mode)""",alerts)
            conn.executemany("INSERT INTO alert_evidence VALUES (?,?)",[(a["alert_id"],eid) for a in alerts for eid in a["event_ids"]])
            conn.executemany("""INSERT INTO risks VALUES (:risk_id,:asset_id,:control,:field,:title,:likelihood,:impact,:score,:severity,:action,:csf,:status)""",risks)
            if conn.execute("PRAGMA foreign_key_check").fetchall() or conn.execute("PRAGMA integrity_check").fetchone()[0]!="ok":
                raise ValueError("SQLite integrity check failed")
        temp.replace(path)
    finally:
        temp.unlink(missing_ok=True)


def export_elastic(path,events,alerts):
    # NDJSON bulk import format; never calls a cluster or performs writes remotely.
    with Path(path).open("w",encoding="utf-8") as f:
        for index,items,key in [("secure-dataops-events-lab",events,"event_id"),("secure-dataops-alerts-lab",alerts,"alert_id")]:
            for item in items:
                action={"index":{"_index":index,"_id":item[key]}}
                doc={**item,"@timestamp":item["timestamp"],"data_origin":"synthetic"}
                f.write(json.dumps(action,ensure_ascii=False)+"\n"+json.dumps(doc,ensure_ascii=False)+"\n")


def scenario_check(alerts, labels):
    matches=[]
    for case in labels:
        candidates=[a for a in alerts if a["rule"]==case["rule"] and set(a["event_ids"])==set(case["event_ids"])]
        matches.append({"scenario":case["scenario"],"matched":len(candidates)==1,
                        "alert_id":candidates[0]["alert_id"] if len(candidates)==1 else None})
    unique={m["alert_id"] for m in matches if m["matched"]}
    return {"scenario_count":len(labels),"matched":sum(m["matched"] for m in matches),
            "unmatched_alerts":len(alerts)-len(unique),"cases":matches,
            "note":"Fixture coverage, not a real-world detection accuracy estimate."}


def main():
    d=load_data()
    alerts=detect(d)
    risks=configuration_findings(d["assets"])
    OUTPUT.mkdir(exist_ok=True)
    build_database(DATABASE,d,alerts,risks)
    checks=scenario_check(alerts,json.loads((ROOT/"data/scenario_labels.json").read_text()))
    result={"summary":summary(d,alerts,risks),"alerts":alerts,"risks":risks,"scenario_validation":checks}
    (OUTPUT/"report.json").write_text(json.dumps(result,indent=2,ensure_ascii=False)+"\n",encoding="utf-8")
    export_elastic(OUTPUT/"elastic-bulk.ndjson",d["events"],alerts)
    print(json.dumps({"summary":result["summary"],"scenario_validation":checks},ensure_ascii=False,indent=2))
    if checks["matched"]!=checks["scenario_count"] or checks["unmatched_alerts"]:
        raise SystemExit("Scenario fixture reconciliation failed")


if __name__=="__main__":
    main()
