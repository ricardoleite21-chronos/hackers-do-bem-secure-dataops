from datetime import datetime,timedelta,timezone
import ssl
import pytest
from src.crypto_lab import demo,digest,verify_digest,certificate_pair,verify_lab_certificate,tls_memory_handshake


def test_digest():
    assert verify_digest(b"fixture",digest(b"fixture"))
    assert not verify_digest(b"changed",digest(b"fixture"))


def test_crypto_demo():
    r=demo()
    checks=[v for k,v in r.items() if isinstance(v,bool) and k not in {"keys_persisted","tls_live_connection"}]
    assert len(checks)==10 and all(checks)
    assert r["keys_persisted"] is False and r["tls_live_connection"] is False


def test_certificate_wrong_issuer():
    now=datetime.now(timezone.utc)
    ca,leaf,_=certificate_pair(now)
    wrong,_,_=certificate_pair(now)
    assert verify_lab_certificate(ca,leaf,now)
    assert not verify_lab_certificate(wrong,leaf,now)
    assert not verify_lab_certificate(ca,leaf,now+timedelta(days=3))


def test_tls_hostname():
    ca,leaf,key=certificate_pair()
    assert tls_memory_handshake(ca,leaf,key) in {"TLSv1.2","TLSv1.3"}
    with pytest.raises(ssl.SSLCertVerificationError):
        tls_memory_handshake(ca,leaf,key,"wrong.invalid")
