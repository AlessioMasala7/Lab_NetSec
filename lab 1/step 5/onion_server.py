import time
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from threading import Lock, Thread
from urllib.parse import urlsplit

last_token = ""
token_lock = Lock()

class Handler(BaseHTTPRequestHandler):
    def do_GET(self):
        global last_token
        percorso = urlsplit(self.path).path

        if percorso == "/claim":
            with token_lock:
                body = last_token.encode("utf-8")
            self.send_response(200)
            self.send_header("Content-Type", "text/plain; charset=utf-8")
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)
            return

        if percorso == "/":
            body = b"Onion service online"
            self.send_response(200)
            self.send_header("Content-Type", "text/plain; charset=utf-8")
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)
            return

        self.send_error(404)

    def do_POST(self):
        global last_token
        percorso = urlsplit(self.path).path

        if percorso != "/claim":
            self.send_error(404)
            return

        try:
            length = int(self.headers.get("Content-Length", "0"))
        except ValueError:
            self.send_error(400, "Invalid Content-Length")
            return

        body = self.rfile.read(length)

        with token_lock:
            last_token = body.decode("utf-8")

        response = b"Claim received"
        self.send_response(200)
        self.send_header("Content-Type", "text/plain; charset=utf-8")
        self.send_header("Content-Length", str(len(response)))
        self.end_headers()
        self.wfile.write(response)

    def log_message(self, format, *args):
        print("[%s:%s] %s" % (
            self.server.server_port,
            self.client_address[0],
            format % args
        ), flush=True)

servers = [
    ThreadingHTTPServer(("127.0.0.1", 8081), Handler),
    ThreadingHTTPServer(("0.0.0.0", 8090), Handler),
]

print("onion backend su http://127.0.0.1:8081", flush=True)
print("vpn su http://0.0.0.0:8090/claim", flush=True)

for server in servers:
    Thread(target=server.serve_forever, daemon=True).start()

print("in piedi, ctrl+c per spegnere", flush=True)

try:
    while True:
        time.sleep(1)
except KeyboardInterrupt:
    print("\nspengo i server", flush=True)
finally:
    for server in servers:
        server.shutdown()
        server.server_close()
