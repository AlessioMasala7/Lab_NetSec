from datetime import datetime, timedelta, timezone
from pathlib import Path

from cryptography import x509
from cryptography.x509.oid import NameOID
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import rsa

chiave = rsa.generate_private_key(
    public_exponent=65537,
    key_size=2048
)

nome = x509.Name([
    x509.NameAttribute(
        NameOID.COMMON_NAME,
        "server.netsec.lab"
    )
])

adesso = datetime.now(timezone.utc)

certificato = (
    x509.CertificateBuilder()
    .subject_name(nome)
    .issuer_name(nome)
    .public_key(chiave.public_key())
    .serial_number(x509.random_serial_number())
    .not_valid_before(adesso - timedelta(minutes=5))
    .not_valid_after(adesso + timedelta(days=365))
    .add_extension(
        x509.SubjectAlternativeName([
            x509.DNSName("server.netsec.lab")
        ]),
        critical=False
    )
    .add_extension(
        x509.BasicConstraints(ca=False, path_length=None),
        critical=True
    )
    .sign(chiave, hashes.SHA256())
)

Path("server.key").write_bytes(
    chiave.private_bytes(
        encoding=serialization.Encoding.PEM,
        format=serialization.PrivateFormat.TraditionalOpenSSL,
        encryption_algorithm=serialization.NoEncryption()
    )
)

Path("server.crt").write_bytes(
    certificato.public_bytes(serialization.Encoding.PEM)
)
