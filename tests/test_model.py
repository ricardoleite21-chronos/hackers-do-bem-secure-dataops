import copy
import csv
import json
from pathlib import Path
import sqlite3
import pytest
from src.model import ROOT, load_data,detect,configuration_findings,summary,risk_level
from src.pipeline import build_database,export_elastic,scenario_check

@pytest.fixture
def data():
    return load_data()


def test_dataset_counts(data):
    assert len(data["assets"])==8 and len(data["events"])==500


def test_detection_expected_scenarios(data):
    alerts=detect(data)
    labels=json.loads((ROOT/"data/scenario_labels.json").read_text())
    result=scenario_check(alerts,labels)
    assert result["matched"]==result["scenario_count"]==7
    assert result["unmatched_alerts"]==0
    assert len({x["alert_id"] for x in alerts})==7


def test_burst_evidence_and_dedup(data):
    alerts=[a for a in detect(data) if a["rule"]=="AUTH_BURST"]
    assert sorted(len(a["event_ids"]) for a in alerts)==[6,7]
    assert all(len(a["event_ids"])==len(set(a["event_ids"])) for a in alerts)


def test_baseline_negative_controls(data):
    labels=json.loads((ROOT/"data/scenario_labels.json").read_text())
    ids={eid for label in labels for eid in label["event_ids"]}
    baseline={**data,"events":[e for e in data["events"] if e["event_id"] not in ids]}
    assert detect(baseline)==[]


@pytest.mark.parametrize("count,expected",[(4,0),(5,1)])
def test_auth_threshold(data,count,expected):
    sample=[e for e in data["events"] if e["actor"]=="lab-burst-1"][:count]
    assert len(detect({**data,"events":sample}))==expected


def test_failures_by_different_actor_not_merged(data):
    sample=copy.deepcopy([e for e in data["events"] if e["actor"]=="lab-burst-1"])
    for i,e in enumerate(sample):
        e["actor"]=f"lab-person-{i}"
    assert detect({**data,"events":sample})==[]


def test_rolling_window_expires(data):
    sample=copy.deepcopy([e for e in data["events"] if e["actor"]=="lab-burst-1"])
    for i,e in enumerate(sample):
        e["timestamp"]=f"2024-04-12T{i+1:02d}:00:00Z"
    assert detect({**data,"events":sample})==[]


def test_risks_exact(data):
    findings=configuration_findings(data["assets"])
    assert len(findings)==10
    assert sum(r["severity"]=="CRITICAL" for r in findings)==6
    assert sum(r["severity"]=="HIGH" for r in findings)==4
    assert all(r["score"]==r["likelihood"]*r["impact"] for r in findings)


def test_healthy_asset(data):
    assert [r for r in configuration_findings(data["assets"]) if r["asset_id"]=="A07"]==[]


def test_public_cloud_not_public_data_access(data):
    a=next(a for a in data["assets"] if a["asset_id"]=="A04")
    assert a["deployment_model"]=="public"
    assert all(r["control"]!="CFG01" for r in configuration_findings([a]))


@pytest.mark.parametrize("score,severity",[(1,"LOW"),(5,"LOW"),(6,"MEDIUM"),(11,"MEDIUM"),(12,"HIGH"),(19,"HIGH"),(20,"CRITICAL"),(25,"CRITICAL")])
def test_risk_buckets(score,severity):
    assert risk_level(score)==severity


def test_summary_counts(data):
    m=summary(data,detect(data),configuration_findings(data["assets"]))
    assert m["event_outcomes"]=={"FAILED":34,"REPORTED":2,"SUCCESS":464}


def change_fixture(tmp_path,file,mutator):
    for name in ("assets.csv","events.csv"):
        source=ROOT/"data"/name
        (tmp_path/name).write_bytes(source.read_bytes())
    path=tmp_path/file
    with path.open(encoding="utf-8",newline="") as f:
        reader=csv.DictReader(f)
        rows=list(reader)
        fields=reader.fieldnames
    mutator(rows)
    with path.open("w",encoding="utf-8",newline="") as f:
        w=csv.DictWriter(f,fieldnames=fields)
        w.writeheader()
        w.writerows(rows)


@pytest.mark.parametrize("field,value",[
    ("asset_id","A99"),("event_type","UNKNOWN"),("outcome","INVALID"),("actor","not-synthetic"),
    ("timestamp","2024-04-01T10:00:00"),("role","root")])
def test_invalid_events(tmp_path,field,value):
    change_fixture(tmp_path,"events.csv",lambda rows:rows[0].update({field:value}))
    with pytest.raises(ValueError):
        load_data(tmp_path)


def test_duplicate_event(tmp_path):
    change_fixture(tmp_path,"events.csv",lambda rows:rows.append(rows[0]))
    with pytest.raises(ValueError,match="duplicate"):
        load_data(tmp_path)


def test_invalid_config(tmp_path):
    change_fixture(tmp_path,"assets.csv",lambda rows:rows[0].update(public_access="2"))
    with pytest.raises(ValueError):
        load_data(tmp_path)


def test_sqlite_integrity(data,tmp_path):
    path=tmp_path/"db.sqlite"
    alerts=detect(data)
    risks=configuration_findings(data["assets"])
    build_database(path,data,alerts,risks)
    with sqlite3.connect(path) as conn:
        assert conn.execute("PRAGMA integrity_check").fetchone()[0]=="ok"
        assert conn.execute("PRAGMA foreign_key_check").fetchall()==[]
        assert [conn.execute("SELECT COUNT(*) FROM "+table).fetchone()[0] for table in ["assets","events","alerts","risks"]]==[8,500,7,10]
        assert conn.execute("SELECT COUNT(*) FROM alert_evidence").fetchone()[0]==18
        assert sum(r[1] for r in conn.execute("SELECT * FROM v_alerts_by_rule"))==7
        assert sum(r[1] for r in conn.execute("SELECT * FROM v_risks_by_asset"))==10


def test_database_rebuild(data,tmp_path):
    path=tmp_path/"db.sqlite"
    for _ in range(2):
        build_database(path,data,detect(data),configuration_findings(data["assets"]))
    with sqlite3.connect(path) as c:
        assert c.execute("SELECT COUNT(*) FROM events").fetchone()[0]==500


def test_elastic_ndjson(data,tmp_path):
    path=tmp_path/"bulk.ndjson"
    alerts=detect(data)
    export_elastic(path,data["events"],alerts)
    entries=[json.loads(line) for line in path.read_text().splitlines()]
    assert len(entries)==2*(500+7)
    assert all(entries[i]["index"]["_index"].endswith("-lab") for i in range(0,len(entries),2))
    assert all(entries[i]["data_origin"]=="synthetic" and "@timestamp" in entries[i] for i in range(1,len(entries),2))
    assert path.read_text().endswith("\n")


def test_recovery_local(data,tmp_path):
    from src.recovery import recovery_check
    path=tmp_path/"lab.sqlite"
    build_database(path,data,detect(data),configuration_findings(data["assets"]))
    before=path.read_bytes()
    result=recovery_check(path)
    assert result["logical_fingerprints_match"] and result["sqlite_integrity"] and result["foreign_keys_valid"]
    assert result["tables"]["events"]["rows"]==500
    assert path.read_bytes()==before


def test_recovery_missing(tmp_path):
    from src.recovery import recovery_check
    with pytest.raises(FileNotFoundError):
        recovery_check(tmp_path/"absent.sqlite")
