import json
from http.server import HTTPServer, BaseHTTPRequestHandler
from urllib.parse import parse_qs, urlparse

note = {}
prossimo_id = 1

class Handler(BaseHTTPRequestHandler):

    def rispondi(self, codice, dati=None):
        self.send_response(codice)

        corpo = b""
        if dati is not None:
            corpo = json.dumps(dati).encode("utf-8")
            self.send_header("Content-Type", "application/json")

        self.send_header("Content-Length", str(len(corpo)))
        self.end_headers()

        if corpo:
            self.wfile.write(corpo)

    def gestisci(self):
        url = urlparse(self.path)
        metodo = self.command

        if url.path == "/":
            if metodo == "GET":
                return self.rispondi(200)
            return self.rispondi(405, {"error": "metodo non permesso"})

        if url.path == "/echo":
            if metodo == "GET":
                msg = parse_qs(url.query).get("msg", [""])[0]
                return self.rispondi(200, {"msg": msg})
            return self.rispondi(405, {"error": "metodo non permesso"})

        if url.path == "/notes":
            if metodo != "POST":
                return self.rispondi(405, {"error": "metodo non permesso"})
            return self.crea()

        if url.path.startswith("/notes/"):
            numero = url.path[len("/notes/"):]

            if not numero.isdigit():
                return self.rispondi(404, {"error": "nota non trovata"})

            chiave = int(numero)

            if metodo == "GET":
                if chiave not in note:
                    return self.rispondi(404, {"error": "nota non trovata"})
                return self.rispondi(200, {"id": chiave, "text": note[chiave]})

            if metodo == "DELETE":
                if chiave not in note:
                    return self.rispondi(404, {"error": "nota non trovata"})
                del note[chiave]
                return self.rispondi(204)

            return self.rispondi(405, {"error": "metodo non permesso"})

        return self.rispondi(404, {"error": "pagina non trovata"})

    def crea(self):
        global prossimo_id

        content_type = self.headers.get("Content-Type", "")
        if content_type.split(";")[0].strip().lower() != "application/json":
            return self.rispondi(415, {"error": "serve application/json"})

        try:
            lunghezza = int(self.headers.get("Content-Length", 0))
            dati = json.loads(self.rfile.read(lunghezza).decode("utf-8"))
        except (ValueError, UnicodeDecodeError, json.JSONDecodeError):
            return self.rispondi(400, {"error": "JSON malformato"})

        if not isinstance(dati, dict) or not isinstance(dati.get("text"), str):
            return self.rispondi(400, {"error": "campo text non valido"})

        chiave = prossimo_id
        prossimo_id += 1
        note[chiave] = dati["text"]

        self.rispondi(201, {"id": chiave})

    def do_GET(self):
        self.gestisci()

    def do_POST(self):
        self.gestisci()

    def do_DELETE(self):
        self.gestisci()

    def do_PUT(self):
        self.gestisci()

    def log_message(self, formato, *argomenti):
        pass

if __name__ == "__main__":
    HTTPServer(("0.0.0.0", 8080), Handler).serve_forever()
