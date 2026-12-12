import json
import os
import secrets
import ssl
from http.cookies import SimpleCookie
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import urlsplit

HOST = "0.0.0.0"
PORTA_TLS = 8443
PORTA_MTLS = 8444

DIR_BASE = os.path.dirname(os.path.abspath(__file__))
CERTIFICATO = os.path.join(DIR_BASE, "server.crt")
CHIAVE = os.path.join(DIR_BASE, "server.key")
CA_CLIENT = os.environ.get("CA_CLIENT", os.path.join(DIR_BASE, "ca.crt"))

PASSWORD = "netsec"

sessioni = {}

def crea_contesto_server():
    contesto = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    contesto.minimum_version = ssl.TLSVersion.TLSv1_2
    contesto.load_cert_chain(CERTIFICATO, CHIAVE)
    return contesto

class HandlerTLS(BaseHTTPRequestHandler):

    def rispondi(self, codice, dati=None, intestazioni=None):
        corpo = b""

        if dati is not None:
            corpo = json.dumps(dati).encode("utf-8")

        self.send_response(codice)

        if dati is not None:
            self.send_header("Content-Type", "application/json; charset=utf-8")

        self.send_header("Content-Length", str(len(corpo)))

        if intestazioni:
            for nome, valore in intestazioni:
                self.send_header(nome, valore)

        self.end_headers()

        if corpo:
            self.wfile.write(corpo)

    def leggi_json(self):
        try:
            lunghezza = int(self.headers.get("Content-Length", "0"))

            if lunghezza <= 0 or lunghezza > 100_000:
                return None

            corpo = self.rfile.read(lunghezza)
            dati = json.loads(corpo.decode("utf-8"))

            if isinstance(dati, dict):
                return dati

        except (ValueError, UnicodeDecodeError, json.JSONDecodeError):
            pass

        return None

    def leggi_sessione(self):
        try:
            cookie = SimpleCookie()
            cookie.load(self.headers.get("Cookie", ""))
            token = cookie.get("session")

            if token is None:
                return None

            return sessioni.get(token.value)

        except Exception:
            return None

    def do_GET(self):
        percorso = urlsplit(self.path).path
        if percorso == "/":
            self.rispondi(200, {"status": "ok"})
            return

        if percorso == "/me":
            utente = self.leggi_sessione()

            if utente is None:
                self.rispondi(401, {"error": "autenticazione richiesta"})
                return

            self.rispondi(200, {"user": utente})
            return

        self.rispondi(404, {"error": "pagina non trovata"})

    def do_POST(self):
        percorso = urlsplit(self.path).path
        if percorso != "/login":
            self.rispondi(404, {"error": "pagina non trovata"})
            return

        content_type = self.headers.get("Content-Type", "")
        if content_type.split(";")[0].strip().lower() != "application/json":
            self.rispondi(415, {"error": "serve application/json"})
            return

        dati = self.leggi_json()

        if dati is None:
            self.rispondi(400, {"error": "JSON non valido"})
            return

        utente = dati.get("user")
        password = dati.get("password")

        if not isinstance(utente, str) or not utente.strip():
            self.rispondi(400, {"error": "utente non valido"})
            return

        if password != PASSWORD:
            self.rispondi(401, {"error": "credenziali non valide"})
            return

        token = secrets.token_urlsafe(32)
        sessioni[token] = utente

        cookie = (
            f"session={token}; Path=/; Secure; HttpOnly; SameSite=Strict"
        )

        self.rispondi(
            200,
            {"message": "login effettuato", "user": utente},
            [("Set-Cookie", cookie)]
        )

    def log_message(self, formato, *argomenti):
        print(f"[tls] {self.address_string()} - {formato % argomenti}", flush=True)

class HandlerMTLS(BaseHTTPRequestHandler):

    def do_GET(self):
        percorso = urlsplit(self.path).path
        if percorso != "/whoami":
            self.send_error(404, "pagina non trovata")
            return

        certificato = self.connection.getpeercert()
        nome = None

        for gruppo in certificato.get("subject", ()):
            for chiave, valore in gruppo:
                if chiave == "commonName":
                    nome = valore
                    break
            if nome is not None:
                break

        if nome is None:
            self.send_error(400, "CN non presente nel certificato")
            return

        corpo = nome.encode("utf-8")

        self.send_response(200)
        self.send_header("Content-Type", "text/plain; charset=utf-8")
        self.send_header("Content-Length", str(len(corpo)))
        self.end_headers()
        self.wfile.write(corpo)

    def log_message(self, formato, *argomenti):
        print(f"[mtls] {self.address_string()} - {formato % argomenti}", flush=True)

class ServerTLSLazy(ThreadingHTTPServer):
    """server che fa l'handshake tls per connessione, non sul socket in ascolto"""

    def __init__(self, indirizzo, handler, contesto):
        super().__init__(indirizzo, handler)
        self.contesto = contesto

    def get_request(self):
        grezzo, indirizzo = super().get_request()
        grezzo.settimeout(10.0)
        sock_tls = self.contesto.wrap_socket(grezzo, server_side=True)
        sock_tls.settimeout(None)
        return sock_tls, indirizzo

def avvia_server(porta, handler, contesto):
    server = ServerTLSLazy((HOST, porta), handler, contesto)

    print(f"https su porta {porta}", flush=True)
    server.serve_forever()

def main():
    contesto_tls = crea_contesto_server()

    contesto_mtls = crea_contesto_server()
    contesto_mtls.load_verify_locations(cafile=CA_CLIENT)
    contesto_mtls.verify_mode = ssl.CERT_REQUIRED
    contesto_mtls.check_hostname = False

    import threading

    thread_tls = threading.Thread(
        target=avvia_server,
        args=(PORTA_TLS, HandlerTLS, contesto_tls),
        daemon=True
    )

    thread_mtls = threading.Thread(
        target=avvia_server,
        args=(PORTA_MTLS, HandlerMTLS, contesto_mtls),
        daemon=True
    )

    thread_tls.start()
    thread_mtls.start()

    print("parte tutto, ctrl+c per fermare")

    try:
        thread_tls.join()
        thread_mtls.join()
    except KeyboardInterrupt:
        print("\nspengo tutto")

if __name__ == "__main__":
    main()
