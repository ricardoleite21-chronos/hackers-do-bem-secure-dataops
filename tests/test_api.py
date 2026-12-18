import secrets
import pytest
from fastapi.testclient import TestClient
from src.model import load_data,detect,configuration_findings
from src.pipeline import build_database
from src.api import create_app


@pytest.fixture
def ctx(tmp_path,monkeypatch):
    d=load_data()
    p=tmp_path/"db.sqlite"
    build_database(p,d,detect(d),configuration_findings(d["assets"]))
    a,r=secrets.token_urlsafe(32),secrets.token_urlsafe(32)
    monkeypatch.setenv("LAB_ANALYST_TOKEN",a)
    monkeypatch.setenv("LAB_REVIEWER_TOKEN",r)
    return TestClient(create_app(p)),{"X-Lab-Token":a},{"X-Lab-Token":r}


def test_health(ctx):
    c,_,_=ctx
    assert c.get("/health").json()=={"status":"ready"}


def test_unauthorized(ctx):
    c,_,_=ctx
    assert c.get("/v1/summary").status_code==401
    assert c.get("/v1/alerts",headers={"X-Lab-Token":secrets.token_urlsafe(32)}).status_code==401


def test_summary(ctx):
    c,a,_=ctx
    assert c.get("/v1/summary",headers=a).json()=={"assets":8,"events":500,"alerts":7,"risks":10}


def test_roles(ctx):
    c,a,r=ctx
    assert c.get("/v1/risks",headers=a).status_code==403
    assert len(c.get("/v1/risks",headers=r).json())==10


def test_filter_and_limits(ctx):
    c,a,_=ctx
    response=c.get("/v1/alerts?severity=HIGH&limit=2",headers=a)
    assert response.status_code==200
    assert len(response.json())==2 and all(x["severity"]=="HIGH" for x in response.json())
    assert c.get("/v1/alerts?severity=INVALID",headers=a).status_code==422
    assert c.get("/v1/alerts?limit=1000",headers=a).status_code==422


def test_no_mutation(ctx):
    c,_,r=ctx
    assert c.post("/v1/alerts",headers=r,json={}).status_code==405


def test_no_default_secret(ctx,monkeypatch):
    c,a,_=ctx
    monkeypatch.delenv("LAB_REVIEWER_TOKEN")
    assert c.get("/v1/alerts",headers=a).status_code==503


def test_identical_secrets_rejected(ctx,monkeypatch):
    c,a,_=ctx
    monkeypatch.setenv("LAB_REVIEWER_TOKEN",a["X-Lab-Token"])
    assert c.get("/v1/summary",headers=a).status_code==503


def test_missing_database(tmp_path,ctx):
    _,a,_=ctx
    c=TestClient(create_app(tmp_path/"missing.sqlite"))
    assert c.get("/v1/summary",headers=a).status_code==503
    assert not (tmp_path/"missing.sqlite").exists()
