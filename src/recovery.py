"""Backup and restore of a synthetic database in an isolated temp directory."""
import hashlib
import json
import sqlite3
import tempfile
from pathlib import Path
from src.model import ROOT
from src.pipeline import DATABASE


def fingerprint(conn):
    """Deterministic logical fingerprint of all five tables; primary-key order."""
    queries={
        "assets":"SELECT * FROM assets ORDER BY asset_id",
        "events":"SELECT * FROM events ORDER BY event_id",
        "alerts":"SELECT * FROM alerts ORDER BY alert_id",
        "alert_evidence":"SELECT * FROM alert_evidence ORDER BY alert_id,event_id",
        "risks":"SELECT * FROM risks ORDER BY risk_id",
    }
    result={}
    for key,query in queries.items():
        rows=conn.execute(query).fetchall()
        result[key]={"rows":len(rows),"sha256":hashlib.sha256(json.dumps(rows,ensure_ascii=False,separators=(",",":")).encode()).hexdigest()}
    return result


def recovery_check(source=DATABASE):
    path=Path(source).resolve()
    if not path.is_file():
        raise FileNotFoundError("Build the lab database first.")
    with tempfile.TemporaryDirectory(prefix="restore-dataops-") as temp:
        backup=Path(temp)/"backup.sqlite"
        restored=Path(temp)/"restored.sqlite"
        with sqlite3.connect(path.as_uri()+"?mode=ro",uri=True) as original, sqlite3.connect(backup) as target:
            expected=fingerprint(original)
            original.backup(target)
        with sqlite3.connect(backup.as_uri()+"?mode=ro",uri=True) as archived,sqlite3.connect(restored) as target:
            archived.backup(target)
        with sqlite3.connect(restored.as_uri()+"?mode=ro",uri=True) as db:
            same=fingerprint(db)==expected
            integrity=db.execute("PRAGMA integrity_check").fetchone()[0]=="ok"
            fk=not db.execute("PRAGMA foreign_key_check").fetchall()
        return {"logical_fingerprints_match":same,"sqlite_integrity":integrity,"foreign_keys_valid":fk,"tables":expected,
                "source_read_only":True,"temporary_backup_removed":True,
                "note":"Local restore experiment, not a production RPO/RTO measurement."}


def main():
    report=recovery_check()
    if not all(report[k] for k in ("logical_fingerprints_match","sqlite_integrity","foreign_keys_valid")):
        raise SystemExit("Restore failed")
    (ROOT/"docs/evidence/recovery.json").write_text(json.dumps(report,indent=2)+"\n")
    print(json.dumps(report,indent=2))


if __name__=="__main__":
    main()
