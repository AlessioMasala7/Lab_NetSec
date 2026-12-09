"""test per il server mtls dello step 3, genera il client cert e prova le connessioni"""

import http.client
import json
import os
import socket
import ssl
import subprocess
import sys
import tempfile
import time
import urllib.error
import urllib.request
from datetime import datetime, timedelta, timezone

from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import rsa
from cryptography.x509.oid import NameOID

HOST = "127.0.0.1"
NOME = "server.netsec.lab"
PORTA_TLS = 8443
PORTA_MTLS = 8444
SERVER = "server.py"
CARTELLA = os.path.dirname(os.path.abspath(__file__))

esiti = []
temporanei = []

def controlla(nome, condizione, dettaglio=""):
    esiti.append((nome, condizione))
    segno = "PASS" if condizione else "FAIL"
    print(f"[{segno}] {nome}" + (f"  -> {dettaglio}" if not condizione else ""))

def scrivi(nome, dati):
    percorso = os.path.join(CARTELLA, nome)
    with open(percorso, "wb") as f:
        f.write(dati)
    temporanei.append(percorso)
    return percorso

def crea_ca_estranea():
    """ca diversa da quella del corso, per provare il rifiuto"""
    chiave = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    nome = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "Evil CA")])
    adesso = datetime.now(timezone.utc)
    cert = (
        x509.CertificateBuilder()
        .subject_name(nome).issuer_name(nome)
        .public_key(chiave.public_key())
        .serial_number(x509.random_serial_number())
        .not_valid_before(adesso - timedelta(minutes=5))
        .not_valid_after(adesso + timedelta(days=30))
        .add_extension(x509.BasicConstraints(ca=True, path_length=None), critical=True)
        .add_extension(
            x509.KeyUsage(
                digital_signature=True, content_commitment=False,
                key_encipherment=False, data_encipherment=False,
                key_agreement=False, key_cert_sign=True, crl_sign=True,
                encipher_only=False, decipher_only=False,
            ),
            critical=True,
        )
        .sign(chiave, hashes.SHA256())
    )
    return chiave, cert

def crea_certificato_client(nome_file, cn, chiave_ca, cert_ca):
    """cert client firmato da una ca data"""
    chiave = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    adesso = datetime.now(timezone.utc)
    cert = (
        x509.CertificateBuilder()
        .subject_name(x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, cn)]))
        .issuer_name(cert_ca.subject)
        .public_key(chiave.public_key())
        .serial_number(x509.random_serial_number())
        .not_valid_before(adesso - timedelta(minutes=5))
        .not_valid_after(adesso + timedelta(days=30))
        .add_extension(x509.BasicConstraints(ca=False, path_length=None), critical=True)
        .add_extension(
            x509.KeyUsage(
                digital_signature=True, content_commitment=False,
                key_encipherment=True, data_encipherment=False,
                key_agreement=False, key_cert_sign=False, crl_sign=False,
                encipher_only=False, decipher_only=False,
            ),
            critical=True,
        )
        .add_extension(
            x509.ExtendedKeyUsage([x509.oid.ExtendedKeyUsageOID.CLIENT_AUTH]),
            critical=False,
        )
        .sign(chiave_ca, hashes.SHA256())
    )
    cert_pem = scrivi(f"{nome_file}.crt", cert.public_bytes(serialization.Encoding.PEM))
    chiave_pem = scrivi(
        f"{nome_file}.key",
        chiave.private_bytes(
            serialization.Encoding.PEM,
            serialization.PrivateFormat.TraditionalOpenSSL,
            serialization.NoEncryption(),
        ),
    )
    return cert_pem, chiave_pem

def attendi_porta(porta, timeout=10.0):
    limite = time.time() + timeout
    while time.time() < limite:
        try:
            with socket.create_connection((HOST, porta), timeout=0.5):
                return True
        except OSError:
            time.sleep(0.1)
    return False

def urlopen_custom(req, contesto, porta, server_hostname=NOME):
    """si collega a 127.0.0.1 ma valida il cert sul nome del server, senza hosts file"""
    class Connessione(http.client.HTTPSConnection):
        def __init__(self, *a, **kw):
            super().__init__(HOST, porta, context=contesto, **kw)

        def connect(self):
            grezzo = socket.create_connection((HOST, porta), self.timeout)
            self.sock = contesto.wrap_socket(grezzo, server_hostname=server_hostname)

    class ApriClasse(urllib.request.HTTPSHandler):
        def https_open(self, r):
            return self.do_open(Connessione, r)

    opener = urllib.request.build_opener(ApriClasse())
    return opener.open(req)

def chiama(porta, metodo, percorso, corpo=None, cookie=None,
           cafile=None, client_cert=None):
    """richiesta https con ca e client cert opzionale"""
    contesto = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
    contesto.load_verify_locations(cafile=cafile or "server.crt")
    contesto.check_hostname = True
    contesto.verify_mode = ssl.CERT_REQUIRED

    if client_cert:
        contesto.load_cert_chain(*client_cert)

    req = urllib.request.Request(
        f"https://{NOME}:{porta}{percorso}",
        data=corpo.encode() if isinstance(corpo, str) else corpo,
        method=metodo,
    )
    req.add_header("Content-Type", "application/json")

    if cookie:
        req.add_header("Cookie", cookie)

    try:
        with urlopen_custom(req, contesto, porta, server_hostname=NOME) as r:
            return r.status, dict(r.headers), r.read()
    except urllib.error.HTTPError as e:
        return e.code, dict(e.headers), e.read()

def test_certificato_server():
    with open("server.crt", "rb") as f:
        cert = x509.load_pem_x509_certificate(f.read())

    san = cert.extensions.get_extension_for_class(
        x509.SubjectAlternativeName).value
    nomi = san.get_values_for_type(x509.DNSName)
    controlla("certificato contiene server.netsec.lab nei SAN",
              "server.netsec.lab" in nomi, nomi)

    adesso = datetime.now(timezone.utc)
    controlla("certificato attualmente valido",
              cert.not_valid_before_utc <= adesso <= cert.not_valid_after_utc,
              (cert.not_valid_before_utc, cert.not_valid_after_utc))

    controlla("certificato e' self-signed",
              cert.subject == cert.issuer, cert.issuer.rfc4514_string())

    contesto = ssl.create_default_context(cafile="server.crt")
    with socket.create_connection((HOST, PORTA_TLS), timeout=5) as grezzo:
        with contesto.wrap_socket(grezzo, server_hostname="server.netsec.lab") as s:
            controlla("handshake TLS con SNI server.netsec.lab",
                      s.version() is not None, s.version())

def test_tls_base():
    s, _, _ = chiama(PORTA_TLS, "GET", "/")
    controlla("GET / su 8443 -> 200", s == 200, f"status={s}")

    s, _, _ = chiama(PORTA_TLS, "GET", "/nonesiste")
    controlla("GET percorso ignoto -> 404", s == 404, f"status={s}")

def test_login():
    s, h, b = chiama(PORTA_TLS, "POST", "/login",
                     json.dumps({"user": "alice", "password": "netsec"}))
    controlla("POST /login corretto -> 200", s == 200, f"status={s} {b}")

    set_cookie = h.get("Set-Cookie", "")
    controlla("il login imposta un cookie di sessione", "session=" in set_cookie, set_cookie)
    controlla("cookie con attributo Secure", "Secure" in set_cookie, set_cookie)
    controlla("cookie con attributo HttpOnly", "HttpOnly" in set_cookie, set_cookie)

    cookie = set_cookie.split(";")[0].strip()

    s, _, b = chiama(PORTA_TLS, "GET", "/me", cookie=cookie)
    controlla("GET /me con cookie -> 200", s == 200, f"status={s} {b}")
    controlla("GET /me restituisce l'utente",
              json.loads(b) == {"user": "alice"}, b)

    s, h, b = chiama(PORTA_TLS, "POST", "/login",
                     json.dumps({"user": "alice", "password": "sbagliata"}))
    controlla("password errata -> 401", s == 401, f"status={s}")
    controlla("password errata non imposta cookie",
              "Set-Cookie" not in h, h.get("Set-Cookie"))

    s, _, _ = chiama(PORTA_TLS, "GET", "/me")
    controlla("GET /me senza cookie -> 401", s == 401, f"status={s}")

    s, _, _ = chiama(PORTA_TLS, "GET", "/me", cookie="session=tokeninventato")
    controlla("GET /me con cookie inventato -> 401", s == 401, f"status={s}")

def test_mtls(cert_buono, cert_cattivo):
    s, _, b = chiama(PORTA_MTLS, "GET", "/whoami", client_cert=cert_buono)
    controlla("mTLS con cert della CA -> 200", s == 200, f"status={s} {b}")
    controlla("body contiene il CN del client",
              b.decode().strip() == "alice-client", b)

    try:
        s, _, b = chiama(PORTA_MTLS, "GET", "/whoami")
        controlla("mTLS senza certificato -> rifiutato", s >= 400, f"status={s}")
    except (ssl.SSLError, OSError, urllib.error.URLError) as e:
        controlla("mTLS senza certificato -> rifiutato", True, str(e))

    try:
        s, _, b = chiama(PORTA_MTLS, "GET", "/whoami", client_cert=cert_cattivo)
        controlla("mTLS con cert di altra CA -> rifiutato", s >= 400, f"status={s}")
    except (ssl.SSLError, OSError, urllib.error.URLError) as e:
        controlla("mTLS con cert di altra CA -> rifiutato", True, str(e))

def main():
    chiave_corso, cert_corso = crea_ca_estranea()
    cert_buono = crea_certificato_client("buono-client", "alice-client", chiave_corso, cert_corso)
    ca_test = scrivi("ca_test.crt", cert_corso.public_bytes(serialization.Encoding.PEM))

    chiave_ca, cert_ca = crea_ca_estranea()
    cert_cattivo = crea_certificato_client("cattivo-client", "alice-client", chiave_ca, cert_ca)

    ambiente = dict(os.environ, CA_CLIENT=ca_test)
    proc = subprocess.Popen([sys.executable, SERVER],
                            stdout=subprocess.DEVNULL,
                            stderr=subprocess.DEVNULL,
                            env=ambiente)
    try:
        if not (attendi_porta(PORTA_TLS) and attendi_porta(PORTA_MTLS)):
            print("Il server non risponde su 8443/8444")
            return 1

        test_certificato_server()
        test_tls_base()
        test_login()
        test_mtls(cert_buono, cert_cattivo)
    finally:
        proc.terminate()
        proc.wait(timeout=5)

    passati = sum(1 for _, ok in esiti if ok)
    print(f"\n{passati}/{len(esiti)} test superati")
    return 0 if passati == len(esiti) else 1

if __name__ == "__main__":
    sys.exit(main())
