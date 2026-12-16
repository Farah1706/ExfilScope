"""Prepares the Docker volumes (keys, certificates, ledgers) inside the containers."""

import os
import secrets
from pathlib import Path
from datetime import UTC, datetime, timedelta

from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import rsa
from cryptography.x509.oid import NameOID
from mitmproxy.certs import CertStore

if not Path("/.dockerenv").exists() or os.name == "nt":
    raise SystemExit("CONTAINER_ONLY")

for target, owner in (("/ledger_a", 10001), ("/ledger_b", 10002), ("/proxy_state", 10002)):
    path = Path(target)
    path.mkdir(exist_ok=True)
    os.chown(path, owner, 10000)
    path.chmod(0o750)
key_root = Path("/key")
key_root.mkdir(exist_ok=True)
key_root.chmod(0o750)
os.chown(key_root, 0, 10000)
key_path = key_root / "hmac.key"
if not key_path.exists():
    key_path.write_bytes(secrets.token_bytes(32))
os.chown(key_path, 0, 10000)
key_path.chmod(0o440)

tls = Path("/receiver_tls")
tls.mkdir(exist_ok=True)
tls.chmod(0o755)
private = rsa.generate_private_key(public_exponent=65537, key_size=2048)
name = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "ExfilScope container lab")])
now = datetime.now(UTC)
cert = (
    x509.CertificateBuilder()
    .subject_name(name)
    .issuer_name(name)
    .public_key(private.public_key())
    .serial_number(x509.random_serial_number())
    .not_valid_before(now - timedelta(minutes=5))
    .not_valid_after(now + timedelta(days=7))
    .add_extension(x509.BasicConstraints(ca=True, path_length=0), critical=True)
    .add_extension(
        x509.SubjectAlternativeName(
            [x509.DNSName(n) for n in ("authorized", "unauthorized", "alternate")]
        ),
        critical=False,
    )
    .sign(private, hashes.SHA256())
)
(tls / "receiver.pem").write_bytes(cert.public_bytes(serialization.Encoding.PEM))
(tls / "receiver.key").write_bytes(
    private.private_bytes(
        serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8, serialization.NoEncryption()
    )
)
(tls / "receiver.key").chmod(0o444)
bad_key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
bad_name = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "untrusted")])
bad_cert = (
    x509.CertificateBuilder()
    .subject_name(bad_name)
    .issuer_name(bad_name)
    .public_key(bad_key.public_key())
    .serial_number(x509.random_serial_number())
    .not_valid_before(now - timedelta(minutes=5))
    .not_valid_after(now + timedelta(days=7))
    .add_extension(x509.SubjectAlternativeName([x509.DNSName("untrusted")]), critical=False)
    .sign(bad_key, hashes.SHA256())
)
(tls / "untrusted.pem").write_bytes(bad_cert.public_bytes(serialization.Encoding.PEM))
(tls / "untrusted.key").write_bytes(
    bad_key.private_bytes(
        serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8, serialization.NoEncryption()
    )
)
(tls / "untrusted.key").chmod(0o444)
public = Path("/public_tls")
public.mkdir(exist_ok=True)
public.chmod(0o755)
(public / "receiver.pem").write_bytes((tls / "receiver.pem").read_bytes())
CertStore.from_store("/proxy_state", "mitmproxy", 2048)
(public / "mitmproxy-ca-cert.pem").write_bytes(
    Path("/proxy_state/mitmproxy-ca-cert.pem").read_bytes()
)
for path in Path("/proxy_state").iterdir():
    os.chown(path, 10002, 10000)
