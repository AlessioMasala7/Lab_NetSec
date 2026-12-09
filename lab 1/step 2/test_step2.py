"""test per il server http dello step 2, fa partire il server e prova le richieste"""

import json
import subprocess
import sys
import time
import urllib.error
import urllib.request
from pathlib import Path

BASE = "http://127.0.0.1:8080"
SERVER = Path(__file__).with_name("server (6) final.py")

esiti = []

def chiama(metodo, percorso, corpo=None, content_type=None):
    """manda una richiesta e ritorna (status, headers, body)"""
    dati = None
    if corpo is not None:
        dati = corpo if isinstance(corpo, bytes) else corpo.encode("utf-8")

    req = urllib.request.Request(BASE + percorso, data=dati, method=metodo)
    if content_type:
        req.add_header("Content-Type", content_type)

    try:
        with urllib.request.urlopen(req) as r:
            return r.status, dict(r.headers), r.read()
    except urllib.error.HTTPError as e:
        return e.code, dict(e.headers), e.read()

def controlla(nome, condizione, dettaglio=""):
    esiti.append((nome, condizione, dettaglio))
    segno = "PASS" if condizione else "FAIL"
    print(f"[{segno}] {nome}" + (f"  -> {dettaglio}" if not condizione else ""))

def attendi_server(timeout=10.0):
    limite = time.time() + timeout
    while time.time() < limite:
        try:
            with urllib.request.urlopen(BASE + "/", timeout=0.5):
                return True
        except Exception:
            time.sleep(0.1)
    return False

def test_routing():
    s, _, _ = chiama("GET", "/")
    controlla("GET / -> 200", s == 200, f"status={s}")

    s, _, _ = chiama("GET", "/nonesiste")
    controlla("GET /nonesiste -> 404", s == 404, f"status={s}")

    s, _, _ = chiama("GET", "/note")
    controlla("GET /note -> 404", s == 404, f"status={s}")

def test_echo():
    s, h, b = chiama("GET", "/echo?msg=ciao")
    controlla("GET /echo?msg=ciao -> 200", s == 200, f"status={s}")
    controlla("echo Content-Type application/json",
              h.get("Content-Type", "").startswith("application/json"),
              h.get("Content-Type"))
    controlla("echo body corretto", json.loads(b) == {"msg": "ciao"}, b)

    s, _, b = chiama("GET", "/echo?msg=hello%20world%26more")
    controlla("echo decodifica percent-encoding",
              json.loads(b) == {"msg": "hello world&more"}, b)

    s, _, b = chiama("GET", "/echo?msg=a+b")
    controlla("echo decodifica '+' in spazio", json.loads(b) == {"msg": "a b"}, b)

    s, _, b = chiama("GET", "/echo")
    controlla("GET /echo senza msg -> 200 con msg vuoto",
              s == 200 and json.loads(b) == {"msg": ""}, (s, b))

def test_notes():
    s, h, b = chiama("POST", "/notes", '{"text": "prima"}', "application/json")
    controlla("POST /notes -> 201", s == 201, f"status={s}")
    controlla("POST /notes Content-Type json",
              h.get("Content-Type", "").startswith("application/json"), h.get("Content-Type"))
    primo = json.loads(b)["id"]
    controlla("POST /notes restituisce id intero", isinstance(primo, int), b)

    s, h, b = chiama("GET", f"/notes/{primo}")
    controlla("GET /notes/<id> -> 200", s == 200, f"status={s}")
    controlla("GET /notes/<id> body corretto",
              json.loads(b) == {"id": primo, "text": "prima"}, b)
    controlla("GET /notes/<id> Content-Type json",
              h.get("Content-Type", "").startswith("application/json"), h.get("Content-Type"))

    s, _, b = chiama("POST", "/notes", '{"text": "seconda"}', "application/json")
    secondo = json.loads(b)["id"]
    controlla("id incrementale", secondo != primo, f"{primo} vs {secondo}")

    s, _, _ = chiama("GET", "/notes/999999")
    controlla("GET nota inesistente -> 404", s == 404, f"status={s}")

    s, _, _ = chiama("GET", "/notes/abc")
    controlla("GET id non numerico -> 404", s == 404, f"status={s}")

    s, _, _ = chiama("DELETE", f"/notes/{primo}")
    controlla("DELETE /notes/<id> -> 204", s == 204, f"status={s}")

    s, _, _ = chiama("GET", f"/notes/{primo}")
    controlla("GET dopo DELETE -> 404", s == 404, f"status={s}")

    s, _, _ = chiama("DELETE", f"/notes/{primo}")
    controlla("DELETE nota gia' cancellata -> 404", s == 404, f"status={s}")

    s, _, _ = chiama("PUT", "/notes", '{"text": "x"}', "application/json")
    controlla("PUT /notes -> 405", s == 405, f"status={s}")

    s, _, _ = chiama("PUT", f"/notes/{secondo}", '{"text": "x"}', "application/json")
    controlla("PUT /notes/<id> -> 405", s == 405, f"status={s}")

def test_errori():
    s, _, _ = chiama("POST", "/notes", '{"text": "x"}', "text/plain")
    controlla("Content-Type text/plain -> 415", s == 415, f"status={s}")

    s, _, _ = chiama("POST", "/notes", '{"text": "x"}', None)
    controlla("Content-Type assente -> 415", s == 415, f"status={s}")

    s, _, _ = chiama("POST", "/notes", '{"text": "x"}', "application/json; charset=utf-8")
    controlla("application/json con charset -> 201", s == 201, f"status={s}")

    s, _, _ = chiama("POST", "/notes", '{"text": ', "application/json")
    controlla("JSON malformato -> 400", s == 400, f"status={s}")

    s, _, _ = chiama("POST", "/notes", '{"nota": "x"}', "application/json")
    controlla("campo text mancante -> 400", s == 400, f"status={s}")

    s, _, _ = chiama("POST", "/notes", '{"text": 42}', "application/json")
    controlla("text non stringa -> 400", s == 400, f"status={s}")

    s, _, _ = chiama("POST", "/notes", '["a"]', "application/json")
    controlla("body JSON non oggetto -> 400", s == 400, f"status={s}")

    s, _, _ = chiama("POST", "/notes", "", "application/json")
    controlla("body vuoto -> 400", s == 400, f"status={s}")

def test_speciale():
    s, _, b = chiama("POST", "/notes", '{"text": ""}', "application/json")
    controlla("text stringa vuota -> 201", s == 201, f"status={s} {b}")

    s, _, b = chiama("POST", "/notes",
                     json.dumps({"text": "unicode \u00e8 \u00e0 \u4e2d"}), "application/json")
    nid = json.loads(b)["id"]
    s2, _, b2 = chiama("GET", f"/notes/{nid}")
    controlla("round-trip unicode",
              json.loads(b2)["text"] == "unicode \u00e8 \u00e0 \u4e2d", b2)

    s, _, _ = chiama("DELETE", "/notes/0")
    controlla("DELETE id 0 -> 404", s == 404, f"status={s}")

def main():
    proc = subprocess.Popen([sys.executable, str(SERVER)],
                            stdout=subprocess.DEVNULL,
                            stderr=subprocess.DEVNULL)
    try:
        if not attendi_server():
            print("Il server non risponde su 8080")
            return 1

        test_routing()
        test_echo()
        test_notes()
        test_errori()
        test_speciale()
    finally:
        proc.terminate()
        proc.wait(timeout=5)

    passati = sum(1 for _, ok, _ in esiti if ok)
    print(f"\n{passati}/{len(esiti)} test superati")
    return 0 if passati == len(esiti) else 1

if __name__ == "__main__":
    sys.exit(main())
