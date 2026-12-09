import asyncio
import hashlib
import os
import threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import urlsplit
import ssl

from aioquic.asyncio import QuicConnectionProtocol, serve
from aioquic.h3.connection import H3Connection, H3_ALPN
from aioquic.h3.events import HeadersReceived, DataReceived
from aioquic.quic.configuration import QuicConfiguration
from aioquic.quic.events import ProtocolNegotiated

HOST = "0.0.0.0"
PORT = 4433

DIR_BASE = os.path.dirname(os.path.abspath(__file__))
CERTIFICATO = os.path.join(DIR_BASE, "server.crt")
CHIAVE = os.path.join(DIR_BASE, "server.key")

MAX_BODY = 10 * 1024 * 1024

class HandlerHTTPS(BaseHTTPRequestHandler):

    protocol_version = "HTTP/1.1"

    def rispondi(self, codice, corpo=b"", extra_headers=None):
        self.send_response(codice)
        self.send_header("Content-Length", str(len(corpo)))
        self.send_header("Content-Type", "text/plain; charset=utf-8")

        if extra_headers:
            for nome, valore in extra_headers:
                self.send_header(nome, valore)

        self.end_headers()

        if corpo:
            self.wfile.write(corpo)

    def gestisci(self):
        percorso = urlsplit(self.path).path

        if percorso == "/":
            self.rispondi(
                200,
                b"OK",
                [("Alt-Svc", 'h3=":4433"')]
            )
            return

        if percorso == "/proto":
            self.rispondi(200, b"HTTP/1.1")
            return

        if percorso == "/hash":
            try:
                lunghezza = int(self.headers.get("Content-Length", "0"))
            except ValueError:
                self.rispondi(400, b"Invalid Content-Length")
                return

            if lunghezza < 0 or lunghezza > MAX_BODY:
                self.rispondi(413, b"Body too large")
                return

            corpo = self.rfile.read(lunghezza)
            digest = hashlib.sha256(corpo).hexdigest()
            self.rispondi(200, digest.encode("ascii"))
            return

        self.rispondi(404, b"Not found")

    def do_GET(self):
        self.gestisci()

    def do_POST(self):
        self.gestisci()

    def log_message(self, formato, *args):
        print("[tcp]", formato % args, flush=True)

class ServerTLSLazy(ThreadingHTTPServer):
    def __init__(self, indirizzo, handler, contesto):
        super().__init__(indirizzo, handler)
        self.contesto = contesto

    def get_request(self):
        grezzo, indirizzo = super().get_request()
        grezzo.settimeout(10.0)
        sock_tls = self.contesto.wrap_socket(grezzo, server_side=True)
        sock_tls.settimeout(None)
        return sock_tls, indirizzo

def avvia_https():
    contesto = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    contesto.minimum_version = ssl.TLSVersion.TLSv1_2
    contesto.set_alpn_protocols(["http/1.1"])
    contesto.load_cert_chain(CERTIFICATO, CHIAVE)

    server = ServerTLSLazy((HOST, PORT), HandlerHTTPS, contesto)

    print(f"https (tcp) su porta {PORT}", flush=True)
    server.serve_forever()

class HandlerHTTP3(QuicConnectionProtocol):

    def __init__(self, *args, **kwargs):
        super().__init__(*args, **kwargs)
        self.http = None
        self.richieste = {}

    def quic_event_received(self, evento):
        if isinstance(evento, ProtocolNegotiated):
            if evento.alpn_protocol in H3_ALPN:
                self.http = H3Connection(self._quic)
            return

        if self.http is None:
            return

        for evento_http in self.http.handle_event(evento):
            self.gestisci_evento_http(evento_http)

    def gestisci_evento_http(self, evento):
        if isinstance(evento, HeadersReceived):
            stream_id = evento.stream_id

            if stream_id in self.richieste and self.richieste[stream_id]["method"]:
                if evento.stream_ended:
                    self.completa_richiesta(stream_id)
                return

            richiesta = {
                "method": "",
                "path": "/",
                "body": bytearray()
            }

            for nome, valore in evento.headers:
                if nome == b":method":
                    richiesta["method"] = valore.decode("ascii")
                elif nome == b":path":
                    richiesta["path"] = urlsplit(
                        valore.decode("utf-8")
                    ).path

            self.richieste[stream_id] = richiesta

            if evento.stream_ended:
                self.completa_richiesta(stream_id)

        elif isinstance(evento, DataReceived):
            stream_id = evento.stream_id
            richiesta = self.richieste.get(stream_id)

            if richiesta is None:
                return

            richiesta["body"].extend(evento.data)

            if len(richiesta["body"]) > MAX_BODY:
                self.rispondi(stream_id, 413, b"Body too large")
                self.richieste.pop(stream_id, None)
                return

            if evento.stream_ended:
                self.completa_richiesta(stream_id)

    def completa_richiesta(self, stream_id):
        richiesta = self.richieste.pop(stream_id, None)

        if richiesta is None:
            return

        metodo = richiesta["method"]
        percorso = richiesta["path"]
        corpo = bytes(richiesta["body"])

        if metodo == "GET" and percorso == "/":
            self.rispondi(stream_id, 200, b"OK")

        elif metodo == "GET" and percorso == "/proto":
            self.rispondi(stream_id, 200, b"HTTP/3")

        elif metodo == "POST" and percorso == "/hash":
            digest = hashlib.sha256(corpo).hexdigest()
            self.rispondi(stream_id, 200, digest.encode("ascii"))

        else:
            self.rispondi(stream_id, 404, b"Not found")

    def rispondi(self, stream_id, codice, corpo):
        self.http.send_headers(
            stream_id=stream_id,
            headers=[
                (b":status", str(codice).encode("ascii")),
                (b"content-type", b"text/plain; charset=utf-8"),
                (b"content-length", str(len(corpo)).encode("ascii")),
            ],
        )

        self.http.send_data(
            stream_id=stream_id,
            data=corpo,
            end_stream=True,
        )

        self.transmit()

async def avvia_http3():
    configurazione = QuicConfiguration(
        is_client=False,
        alpn_protocols=H3_ALPN,
    )
    configurazione.max_data = 10 * 1024 * 1024
    configurazione.max_stream_data = 10 * 1024 * 1024

    configurazione.load_cert_chain(CERTIFICATO, CHIAVE)

    await serve(
        HOST,
        PORT,
        configuration=configurazione,
        create_protocol=HandlerHTTP3,
    )

    print(f"http/3 (quic udp) su porta {PORT}", flush=True)

    await asyncio.Future()

async def main():
    thread_https = threading.Thread(
        target=avvia_https,
        daemon=True,
    )
    thread_https.start()

    await avvia_http3()

if __name__ == "__main__":
    try:
        asyncio.run(main())
    except KeyboardInterrupt:
        print("spengo")
