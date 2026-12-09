"""test per http/3 e https tcp dello step 4"""

import asyncio
import hashlib
import http.client
import os
import socket
import ssl
import subprocess
import sys
import time
from datetime import datetime, timezone

from aioquic.asyncio.client import connect
from aioquic.asyncio.protocol import QuicConnectionProtocol
from aioquic.h3.connection import H3Connection, H3_ALPN
from aioquic.h3.events import HeadersReceived, DataReceived
from aioquic.quic.configuration import QuicConfiguration
from aioquic.quic.events import ProtocolNegotiated
from cryptography import x509

QUI = os.path.dirname(os.path.abspath(__file__))
SERVER_CRT = os.path.join(QUI, "server.crt")
PORT = 4433
NOME = "server.netsec.lab"

esiti = []

def controlla(nome, condizione, dettaglio=""):
    esiti.append((nome, condizione))
    segno = "PASS" if condizione else "FAIL"
    print(f"[{segno}] {nome}" + (f"  -> {dettaglio}" if not condizione else ""))

def test_certificato():
    with open(SERVER_CRT, "rb") as f:
        cert = x509.load_pem_x509_certificate(f.read())

    san = cert.extensions.get_extension_for_class(x509.SubjectAlternativeName).value
    nomi = san.get_values_for_type(x509.DNSName)
    controlla("certificato contiene server.netsec.lab nei SAN", NOME in nomi, nomi)

    adesso = datetime.now(timezone.utc)
    controlla("certificato attualmente valido",
              cert.not_valid_before_utc <= adesso <= cert.not_valid_after_utc,
              (cert.not_valid_before_utc, cert.not_valid_after_utc))

    controlla("certificato e' self-signed", cert.subject == cert.issuer, cert.issuer.rfc4514_string())

def test_tcp_https():
    ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
    ctx.load_verify_locations(SERVER_CRT)
    ctx.check_hostname = False

    conn = http.client.HTTPSConnection("127.0.0.1", PORT, context=ctx)
    conn.request("GET", "/")
    r = conn.getresponse()
    altsvc = r.headers.get("Alt-Svc", "")
    controlla("TCP GET / -> 200", r.status == 200, f"status={r.status}")
    controlla("TCP GET / header Alt-Svc: h3=\":4433\"", 'h3=":4433"' in altsvc, altsvc)

    conn = http.client.HTTPSConnection("127.0.0.1", PORT, context=ctx)
    conn.request("GET", "/proto")
    r = conn.getresponse()
    corpo = r.read().decode("utf-8").strip()
    controlla("TCP GET /proto -> HTTP/1.1", corpo == "HTTP/1.1", corpo)

    data = b"Testing TCP SHA-256 Hash"
    conn = http.client.HTTPSConnection("127.0.0.1", PORT, context=ctx)
    conn.request("POST", "/hash", body=data)
    r = conn.getresponse()
    digest = r.read().decode("utf-8").strip()
    exp = hashlib.sha256(data).hexdigest()
    controlla("TCP POST /hash -> digest corretto", digest == exp, f"{digest} != {exp}")

class H3ClientProtocol(QuicConnectionProtocol):
    def __init__(self, *args, **kwargs):
        super().__init__(*args, **kwargs)
        self.http = None
        self.responses = {}
        self.waiters = {}

    def quic_event_received(self, event):
        if isinstance(event, ProtocolNegotiated):
            self.http = H3Connection(self._quic)
        elif self.http is not None:
            for http_event in self.http.handle_event(event):
                stream_id = http_event.stream_id
                if isinstance(http_event, HeadersReceived):
                    status = dict(http_event.headers).get(b':status')
                    if stream_id not in self.responses:
                        self.responses[stream_id] = {'status': int(status), 'body': bytearray()}
                elif isinstance(http_event, DataReceived):
                    self.responses[stream_id]['body'].extend(http_event.data)

                if getattr(http_event, 'stream_ended', False) and stream_id in self.waiters:
                    self.waiters[stream_id].set_result(self.responses[stream_id])

    async def get(self, path):
        stream_id = self._quic.get_next_available_stream_id()
        fut = asyncio.get_event_loop().create_future()
        self.waiters[stream_id] = fut
        self.http.send_headers(
            stream_id=stream_id,
            headers=[
                (b':method', b'GET'),
                (b':scheme', b'https'),
                (b':authority', f'{NOME}:{PORT}'.encode()),
                (b':path', path.encode('utf-8')),
            ],
            end_stream=True,
        )
        self.transmit()
        return await fut

    async def post(self, path, data):
        stream_id = self._quic.get_next_available_stream_id()
        fut = asyncio.get_event_loop().create_future()
        self.waiters[stream_id] = fut
        self.http.send_headers(
            stream_id=stream_id,
            headers=[
                (b':method', b'POST'),
                (b':scheme', b'https'),
                (b':authority', f'{NOME}:{PORT}'.encode()),
                (b':path', path.encode('utf-8')),
                (b'content-length', str(len(data)).encode('ascii')),
            ],
            end_stream=False,
        )
        self.http.send_data(stream_id=stream_id, data=data, end_stream=True)
        self.transmit()
        return await fut

async def test_quic_h3():
    config = QuicConfiguration(is_client=True, alpn_protocols=H3_ALPN)
    config.load_verify_locations(SERVER_CRT)
    config.server_name = NOME
    config.max_data = 10 * 1024 * 1024
    config.max_stream_data = 10 * 1024 * 1024

    async with connect("127.0.0.1", PORT, configuration=config, create_protocol=H3ClientProtocol) as client:
        r = await client.get("/")
        controlla("H3 GET / -> 200", r["status"] == 200, f"status={r['status']}")

        r = await client.get("/proto")
        corpo = bytes(r["body"]).decode("utf-8").strip()
        controlla("H3 GET /proto -> HTTP/3", corpo == "HTTP/3", corpo)

        payload = b"Sample payload for HTTP3 hash"
        r = await client.post("/hash", payload)
        digest = bytes(r["body"]).decode("utf-8").strip()
        exp = hashlib.sha256(payload).hexdigest()
        controlla("H3 POST /hash singolo -> SHA-256", digest == exp, f"{digest} != {exp}")

        print("Testing concurrent QUIC streams (payloads da 256 KB)...")
        NUM_STREAMS = 5
        payloads = [os.urandom(256 * 1024) for _ in range(NUM_STREAMS)]
        expected = [hashlib.sha256(p).hexdigest() for p in payloads]
        tasks = [client.post("/hash", p) for p in payloads]
        results = await asyncio.gather(*tasks)

        corretti = sum(1 for res, exp in zip(results, expected)
                       if res["status"] == 200 and bytes(res["body"]).decode("utf-8").strip() == exp)
        controlla(f"H3 {NUM_STREAMS} stream paralleli da 256 KB -> tutti 200 con SHA-256 corretto",
                  corretti == NUM_STREAMS, f"{corretti}/{NUM_STREAMS} corretti")

def main():
    proc = subprocess.Popen([sys.executable, os.path.join(QUI, "server.py")],
                            cwd=QUI, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
    time.sleep(2.0)
    try:
        test_certificato()
        test_tcp_https()
        asyncio.run(test_quic_h3())
    finally:
        proc.terminate()
        proc.wait(timeout=5)

    totali = len(esiti)
    passati = sum(1 for _, ok in esiti if ok)
    print(f"\n{passati}/{totali} test superati.")
    return 0 if passati == totali else 1

if __name__ == "__main__":
    sys.exit(main())
