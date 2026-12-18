"""Loopback-oriented read-only lab API. No external calls, no mutation routes."""
from __future__ import annotations
import os
import secrets
import sqlite3
from enum import StrEnum
from pathlib import Path
from fastapi import Depends, FastAPI, HTTPException, Query, Security
from fastapi.security import APIKeyHeader
from src.pipeline import DATABASE

header=APIKeyHeader(name="X-Lab-Token",auto_error=False)

class Severity(StrEnum):
    CRITICAL="CRITICAL"
    HIGH="HIGH"
    MEDIUM="MEDIUM"
    LOW="LOW"


def authorized(token:str|None=Security(header)):
    analyst=os.environ.get("LAB_ANALYST_TOKEN","")
    reviewer=os.environ.get("LAB_REVIEWER_TOKEN","")
    # Require both lab keys to be configured, distinct, and long. No defaults.
    if min(len(analyst),len(reviewer))<32 or secrets.compare_digest(analyst.encode(),reviewer.encode()):
        raise HTTPException(status_code=503,detail="Laboratory access not configured.")
    if not token:
        raise HTTPException(status_code=401,detail="Authorization required.")
    if secrets.compare_digest(token.encode(),reviewer.encode()):
        return "reviewer"
    if secrets.compare_digest(token.encode(),analyst.encode()):
        return "analyst"
    raise HTTPException(status_code=401,detail="Authorization required.")


def create_app(db_path=DATABASE):
    path=Path(db_path).resolve()
    api=FastAPI(title="Secure DataOps • Read-only lab",version="1.0.0",description="Synthetic events only.")

    def query(sql,params=()):
        try:
            with sqlite3.connect(path.as_uri()+"?mode=ro",uri=True) as con:
                con.row_factory=sqlite3.Row
                return [dict(x) for x in con.execute(sql,params)]
        except sqlite3.Error:
            raise HTTPException(status_code=503,detail="Laboratory database unavailable.") from None

    @api.get("/health")
    def health():
        return {"status":"ready" if path.is_file() else "database_not_built"}

    @api.get("/v1/summary")
    def report(_role:str=Depends(authorized)):
        return query("SELECT (SELECT COUNT(*) FROM assets) AS assets,(SELECT COUNT(*) FROM events) AS events,(SELECT COUNT(*) FROM alerts) AS alerts,(SELECT COUNT(*) FROM risks) AS risks")[0]

    @api.get("/v1/alerts")
    def alerts(severity:Severity|None=None,limit:int=Query(default=100,ge=1,le=100),_role:str=Depends(authorized)):
        if severity:
            return query("SELECT * FROM alerts WHERE severity=? ORDER BY timestamp,alert_id LIMIT ?",(severity.value,limit))
        return query("SELECT * FROM alerts ORDER BY timestamp,alert_id LIMIT ?",(limit,))

    @api.get("/v1/risks")
    def risks(limit:int=Query(default=100,ge=1,le=100),role:str=Depends(authorized)):
        if role!="reviewer":
            raise HTTPException(status_code=403,detail="Reviewer access required.")
        return query("SELECT * FROM risks ORDER BY score DESC,risk_id LIMIT ?",(limit,))

    return api


app=create_app()
