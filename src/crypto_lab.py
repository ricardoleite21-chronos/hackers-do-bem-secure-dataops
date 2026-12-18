"""Ephemeral cryptography demonstrations; never persists keys or real secrets."""
from datetime import datetime,timedelta,timezone
from hashlib import sha256
import hmac
import json
import ssl
import tempfile
from pathlib import Path
from cryptography.fernet import Fernet,InvalidToken
from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from cryptography import x509
from cryptography.x509.oid import NameOID, ExtendedKeyUsageOID
from cryptography.hazmat.primitives import serialization
from src.model import ROOT


def digest(data:bytes)->str:
    return sha256(data).hexdigest()


def verify_digest(data,expected):
    # This detects change against a trusted reference; it does not authenticate origin.
    return hmac.compare_digest(digest(data),expected)


def certificate_pair(now=None):
    """Create an in-memory root and leaf signed with Ed25519 for a fictional hostname."""
    now=now or datetime.now(timezone.utc)
    ca_key=Ed25519PrivateKey.generate()
    leaf_key=Ed25519PrivateKey.generate()
    issuer=x509.Name([x509.NameAttribute(NameOID.COMMON_NAME,"Secure DataOps ephemeral lab root")])
    ca=(x509.CertificateBuilder().subject_name(issuer).issuer_name(issuer).public_key(ca_key.public_key())
        .serial_number(x509.random_serial_number()).not_valid_before(now-timedelta(minutes=1))
        .not_valid_after(now+timedelta(days=1))
        .add_extension(x509.BasicConstraints(ca=True,path_length=0),critical=True)
        .add_extension(x509.KeyUsage(digital_signature=True,content_commitment=False,key_encipherment=False,
                                    data_encipherment=False,key_agreement=False,key_cert_sign=True,crl_sign=True,
                                    encipher_only=False,decipher_only=False),critical=True)
        .sign(ca_key,algorithm=None))
    subject=x509.Name([x509.NameAttribute(NameOID.COMMON_NAME,"dataops.invalid")])
    leaf=(x509.CertificateBuilder().subject_name(subject).issuer_name(issuer).public_key(leaf_key.public_key())
          .serial_number(x509.random_serial_number()).not_valid_before(now-timedelta(minutes=1))
          .not_valid_after(now+timedelta(hours=1))
          .add_extension(x509.BasicConstraints(ca=False,path_length=None),critical=True)
          .add_extension(x509.SubjectAlternativeName([x509.DNSName("dataops.invalid")]),critical=False)
          .add_extension(x509.ExtendedKeyUsage([ExtendedKeyUsageOID.SERVER_AUTH]),critical=False)
          .sign(ca_key,algorithm=None))
    return ca,leaf,leaf_key


def verify_lab_certificate(ca,leaf,now=None):
    """Educational issuer, signature, validity and named-leaf checks, not full TLS/PKIX validation."""
    now=now or datetime.now(timezone.utc)
    if ca.subject!=ca.issuer or leaf.issuer!=ca.subject:
        return False
    if not ca.extensions.get_extension_for_class(x509.BasicConstraints).value.ca:
        return False
    if leaf.extensions.get_extension_for_class(x509.BasicConstraints).value.ca:
        return False
    if not ca.extensions.get_extension_for_class(x509.KeyUsage).value.key_cert_sign:
        return False
    for cert in (ca,leaf):
        if not cert.not_valid_before_utc<=now<=cert.not_valid_after_utc:
            return False
    if "dataops.invalid" not in leaf.extensions.get_extension_for_class(x509.SubjectAlternativeName).value.get_values_for_type(x509.DNSName):
        return False
    try:
        ca.public_key().verify(ca.signature,ca.tbs_certificate_bytes)
        ca.public_key().verify(leaf.signature,leaf.tbs_certificate_bytes)
    except (InvalidSignature,TypeError):
        return False
    return True


def tls_memory_handshake(ca,leaf,leaf_key,hostname="dataops.invalid"):
    """Perform an actual TLS handshake using OpenSSL MemoryBIO; no sockets."""
    with tempfile.TemporaryDirectory(prefix="secure-dataops-") as directory:
        path=Path(directory)
        cert_path=path/"leaf.pem"
        key_path=path/"key.pem"
        cert_path.write_bytes(leaf.public_bytes(serialization.Encoding.PEM))
        # Restricted temporary directory, key removed on exit. No key is versioned.
        with key_path.open("xb") as file:
            key_path.chmod(0o600)
            file.write(leaf_key.private_bytes(serialization.Encoding.PEM,
                       serialization.PrivateFormat.PKCS8,serialization.NoEncryption()))
        server=ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        server.minimum_version=ssl.TLSVersion.TLSv1_2
        server.load_cert_chain(cert_path,key_path)
        client=ssl.create_default_context(ssl.Purpose.SERVER_AUTH,cadata=ca.public_bytes(serialization.Encoding.PEM).decode())
        client.minimum_version=ssl.TLSVersion.TLSv1_2
        ci,co,si,so=[ssl.MemoryBIO() for _ in range(4)]
        c=client.wrap_bio(ci,co,server_hostname=hostname)
        s=server.wrap_bio(si,so,server_side=True)
        done=[False,False]
        for step in range(20):
            for i,obj in enumerate((c,s)):
                if not done[i]:
                    try:
                        obj.do_handshake()
                        done[i]=True
                    except (ssl.SSLWantReadError,ssl.SSLWantWriteError):
                        done[i]=False
            for source,target in ((co,si),(so,ci)):
                if source.pending:
                    target.write(source.read())
            if all(done):
                return c.version()
        raise RuntimeError("TLS memory handshake did not complete")


def demo():
    payload=b"synthetic dataset record"
    expected=digest(payload)
    fern=Fernet(Fernet.generate_key())
    encrypted=fern.encrypt(payload)
    sign_key=Ed25519PrivateKey.generate()
    signature=sign_key.sign(payload)
    sign_key.public_key().verify(signature,payload)
    try:
        fern.decrypt(encrypted[:-12]+b"AAAAAAAAAAAA")
        tamper_rejected=False
    except InvalidToken:
        tamper_rejected=True
    try:
        sign_key.public_key().verify(signature,payload+b"changed")
        invalid_signature=False
    except InvalidSignature:
        invalid_signature=True
    now=datetime.now(timezone.utc)
    ca,leaf,leaf_key=certificate_pair(now)
    version=tls_memory_handshake(ca,leaf,leaf_key)
    try:
        tls_memory_handshake(ca,leaf,leaf_key,hostname="wrong.invalid")
        wrong_host_rejected=False
    except ssl.SSLCertVerificationError:
        wrong_host_rejected=True
    return {"input":"synthetic bytes","sha256_verified":verify_digest(payload,expected),
            "modified_payload_detected":not verify_digest(payload+b"changed",expected),
            "fernet_roundtrip":fern.decrypt(encrypted)==payload,"modified_ciphertext_rejected":tamper_rejected,
            "ed25519_signature_verified":True,"modified_signature_input_rejected":invalid_signature,
            "certificate_issuer_signature_validity_name_checks":verify_lab_certificate(ca,leaf,now),
            "expired_certificate_rejected":not verify_lab_certificate(ca,leaf,now+timedelta(days=2)),
            "tls_memory_handshake_verified":version in {"TLSv1.2","TLSv1.3"},
            "tls_version":version,"wrong_hostname_rejected":wrong_host_rejected,
            "keys_persisted":False,"tls_live_connection":False,
            "note":"Ephemeral lab; real TLS handshake in memory, not a network deployment or production PKI."}


def main():
    result=demo()
    checks=[v for k,v in result.items() if isinstance(v,bool) and k not in {"keys_persisted","tls_live_connection"}]
    if not all(checks):
        raise SystemExit("Crypto validation failed")
    output=ROOT/"docs/evidence/crypto-lab.json"
    output.write_text(json.dumps(result,indent=2)+"\n")
    print(json.dumps(result,indent=2))


if __name__=="__main__":
    main()
