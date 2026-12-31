"""Additional defensive regression tests, operating only on synthetic fixtures."""
import copy
import json
import secrets
import shutil
import ssl
from datetime import datetime, timedelta, timezone
from pathlib import Path
from unittest.mock import Mock

import pytest
from cryptography import x509
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from cryptography.x509.oid import NameOID
from fastapi.testclient import TestClient

from src import crypto_lab, pipeline, recovery
from src.api import create_app
from src.model import ROOT, configuration_findings, detect, load_data


def test_alerts_without_filter(tmp_path, monkeypatch):
    d = load_data()
    target = tmp_path / "lab.sqlite"
    pipeline.build_database(target, d, detect(d), configuration_findings(d["assets"]))
    analyst = secrets.token_urlsafe(32)
    monkeypatch.setenv("LAB_ANALYST_TOKEN", analyst)
    monkeypatch.setenv("LAB_REVIEWER_TOKEN", secrets.token_urlsafe(32))
    with TestClient(create_app(target)) as client:
        response = client.get("/v1/alerts?limit=3", headers={"X-Lab-Token": analyst})
        assert response.status_code == 200
        assert len(response.json()) == 3
        assert response.json() == sorted(response.json(), key=lambda r: (r["timestamp"], r["alert_id"]))


def make_fixture_certificates(now, case):
    key = Ed25519PrivateKey.generate()
    leaf_key = Ed25519PrivateKey.generate()
    issuer = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "Synthetic root")])
    subject = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "dataops.invalid")])
    root = (x509.CertificateBuilder().subject_name(issuer).issuer_name(issuer)
            .public_key(key.public_key()).serial_number(x509.random_serial_number())
            .not_valid_before(now - timedelta(minutes=1)).not_valid_after(now + timedelta(days=1))
            .add_extension(x509.BasicConstraints(ca=case != "not_ca", path_length=None), critical=True)
            .add_extension(x509.KeyUsage(
                digital_signature=True, content_commitment=False, key_encipherment=False,
                data_encipherment=False, key_agreement=False, key_cert_sign=case != "bad_usage",
                crl_sign=False, encipher_only=False, decipher_only=False), critical=True)
            .sign(key, algorithm=None))
    leaf_issuer = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "Different synthetic issuer")]) if case == "bad_issuer" else issuer
    leaf = (x509.CertificateBuilder().subject_name(subject).issuer_name(leaf_issuer)
            .public_key(leaf_key.public_key()).serial_number(x509.random_serial_number())
            .not_valid_before(now - timedelta(minutes=1)).not_valid_after(now + timedelta(hours=1))
            .add_extension(x509.BasicConstraints(ca=case == "leaf_ca", path_length=None), critical=True)
            .add_extension(x509.SubjectAlternativeName([
                x509.DNSName("other.invalid" if case == "bad_name" else "dataops.invalid")
            ]), critical=False)
            .sign(Ed25519PrivateKey.generate() if case == "bad_signature" else key, algorithm=None))
    return root, leaf


@pytest.mark.parametrize("case", ["bad_issuer", "not_ca", "leaf_ca", "bad_usage", "bad_name", "bad_signature"])
def test_certificate_rejects_invalid_local_fixtures(case):
    now = datetime.now(timezone.utc)
    ca, leaf = make_fixture_certificates(now, case)
    assert crypto_lab.verify_lab_certificate(ca, leaf, now) is False


def test_memory_handshake_timeout_is_failure(monkeypatch):
    ca, leaf, key = crypto_lab.certificate_pair()
    blocked = Mock()
    blocked.do_handshake.side_effect = ssl.SSLWantReadError()
    server_context, client_context = Mock(), Mock()
    server_context.wrap_bio.return_value = blocked
    client_context.wrap_bio.return_value = blocked
    monkeypatch.setattr(crypto_lab.ssl, "SSLContext", lambda *_: server_context)
    monkeypatch.setattr(crypto_lab.ssl, "create_default_context", lambda *a, **k: client_context)
    with pytest.raises(RuntimeError, match="did not complete"):
        crypto_lab.tls_memory_handshake(ca, leaf, key)


def test_crypto_demo_detects_failed_defensive_checks(monkeypatch):
    # Isolate dependencies as doubles to verify that false-positive primitive
    # outcomes cannot be reported as successful checks.
    original_fernet = crypto_lab.Fernet
    original_keys = crypto_lab.Ed25519PrivateKey
    real_key = original_keys.generate()
    false_signer = Mock(wraps=real_key)
    false_signer.public_key.return_value = Mock()
    keys = iter([false_signer, original_keys.generate(), original_keys.generate()])
    monkeypatch.setattr(crypto_lab, "Ed25519PrivateKey", Mock(generate=lambda: next(keys)))
    fake_fernet = Mock(wraps=original_fernet(original_fernet.generate_key()))
    fake_fernet.decrypt.return_value = b"synthetic dataset record"
    monkeypatch.setattr(crypto_lab, "Fernet", Mock(return_value=fake_fernet, generate_key=original_fernet.generate_key))
    monkeypatch.setattr(crypto_lab, "tls_memory_handshake", lambda *a, **k: "TLSv1.3")
    result = crypto_lab.demo()
    assert not result["modified_ciphertext_rejected"]
    assert not result["modified_signature_input_rejected"]
    assert not result["wrong_hostname_rejected"]
    monkeypatch.setattr(crypto_lab, "demo", lambda: result)
    with pytest.raises(SystemExit, match="Crypto validation failed"):
        crypto_lab.main()


def test_invalid_integrity_preserves_previous_database(tmp_path, monkeypatch):
    d = load_data()
    alerts = detect(d)
    risks = configuration_findings(d["assets"])
    target = tmp_path / "lab.sqlite"
    pipeline.build_database(target, d, alerts, risks)
    original = target.read_bytes()
    sql = tmp_path / "sql"
    sql.mkdir()
    # Simulate an invalid schema deployment in a disposable directory; the
    # independent foreign-key check must refuse publication despite it.
    text = (ROOT / "sql/schema.sql").read_text()
    (sql / "schema.sql").write_text(text.replace("PRAGMA foreign_keys=ON", "PRAGMA foreign_keys=OFF"))
    broken = copy.deepcopy(alerts)
    broken[0]["event_ids"].append("E9999")
    monkeypatch.setattr(pipeline, "ROOT", tmp_path)
    with pytest.raises(ValueError, match="integrity check failed"):
        pipeline.build_database(target, d, broken, risks)
    assert target.read_bytes() == original


def test_pipeline_refuses_unreconciled_fixture(tmp_path, monkeypatch):
    shutil.copytree(ROOT / "sql", tmp_path / "sql")
    (tmp_path / "data").mkdir()
    (tmp_path / "data" / "scenario_labels.json").write_text("[]")
    output = tmp_path / "outputs"
    monkeypatch.setattr(pipeline, "ROOT", tmp_path)
    monkeypatch.setattr(pipeline, "OUTPUT", output)
    monkeypatch.setattr(pipeline, "DATABASE", output / "lab.sqlite")
    with pytest.raises(SystemExit, match="Scenario fixture reconciliation failed"):
        pipeline.main()


def test_recovery_failed_check_never_publishes_report(tmp_path, monkeypatch):
    monkeypatch.setattr(recovery, "ROOT", tmp_path)
    monkeypatch.setattr(recovery, "recovery_check", lambda: {
        "logical_fingerprints_match": False, "sqlite_integrity": True, "foreign_keys_valid": True,
    })
    with pytest.raises(SystemExit, match="Restore failed"):
        recovery.main()
    assert not (tmp_path / "docs/evidence/recovery.json").exists()
