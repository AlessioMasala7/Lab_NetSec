"""test del server tcp dello step 1, uso: python test_step1.py"""
import socket
import subprocess
import sys
import time
import os

HOST, PORT = "127.0.0.1", 9001

def wait_port(timeout=5.0):
    t0 = time.time()
    while time.time() - t0 < timeout:
        try:
            socket.create_connection((HOST, PORT), timeout=0.2).close()
            return True
        except OSError:
            time.sleep(0.05)
    return False

def conn():
    s = socket.create_connection((HOST, PORT), timeout=3)
    s.settimeout(3)
    return s

def read_lines(s, n):
    """legge n righe dal socket"""
    buf = b""
    while buf.count(b"\n") < n:
        d = s.recv(4096)
        if not d:
            break
        buf += d
    return buf.decode("ascii", "replace").split("\n")[:n]

def protocollo(cmds):
    """manda i comandi e ritorna le risposte"""
    s = conn()
    s.sendall("".join(c + "\n" for c in cmds).encode())
    out = read_lines(s, len(cmds))
    s.close()
    return out

results = []

def check(nome, atteso, ottenuto):
    ok = atteso == ottenuto
    results.append(ok)
    print("%-58s %s" % (nome, "PASS" if ok else "FAIL atteso=%r ottenuto=%r" % (atteso, ottenuto)))

def test_protocollo():
    cmds, attesi = [], []

    def caso(nome, cmd, atteso):
        cmds.append(cmd)
        attesi.append(atteso)
        return nome

    nomi = [
        caso("PING -> PONG", "PING", "PONG"),
        caso("ECHO testo semplice", "ECHO hello", "hello"),
        caso("ECHO con spazi interni", "ECHO a b  c", "a b  c"),
        caso("ECHO stringa vuota", "ECHO ", ""),
        caso("comando sconosciuto -> ERR", "FOO bar", "ERR"),
        caso("minuscolo -> ERR", "ping", "ERR"),
        caso("SET -> OK", "SET k1 v1", "OK"),
        caso("GET chiave esistente", "GET k1", "v1"),
        caso("GET chiave assente", "GET nope", "NOT_FOUND"),
        caso("SET sovrascrive", "SET k1 v2", "OK"),
        caso("GET dopo sovrascrittura", "GET k1", "v2"),
        caso("SET valore con spazi", "SET k2 a b c", "OK"),
        caso("GET valore con spazi", "GET k2", "a b c"),
        caso("SET senza valore -> ERR", "SET k3", "ERR"),
        caso("GET senza chiave -> ERR", "GET", "ERR"),
        caso("GET con due parole -> ERR", "GET a b", "ERR"),
        caso("riga vuota -> ERR", "", "ERR"),
    ]
    out = protocollo(cmds)
    for nome, a, o in zip(nomi, attesi, out):
        check(nome, a, o)

def test_framing():
    s = conn()
    s.sendall(b"PING\nECHO x\nGET k1\n")
    r = read_lines(s, 3)
    check("3 comandi in un segmento", ["PONG", "x", "v2"], r)
    s.close()

    s = conn()
    s.sendall(b"EC")
    time.sleep(0.1)
    s.sendall(b"HO ")
    time.sleep(0.1)
    s.sendall(b"split me\n")
    r = read_lines(s, 1)
    check("comando spezzato su 3 segmenti", ["split me"], r)
    s.close()

    s = conn()
    for ch in b"PING\n":
        s.sendall(bytes([ch]))
        time.sleep(0.01)
    r = read_lines(s, 1)
    check("comando inviato byte per byte", ["PONG"], r)
    s.close()

def test_condivisione():
    a = conn()
    b = conn()
    a.sendall(b"SET shared valore-condiviso\n")
    read_lines(a, 1)
    b.sendall(b"GET shared\n")
    r = read_lines(b, 1)
    check("store visibile da un'altra connessione", ["valore-condiviso"], r)
    a.close()
    b.close()

def test_concorrenza():
    import threading
    errori = []

    def worker(i):
        try:
            s = conn()
            s.sendall(("SET c%d v%d\nGET c%d\nPING\n" % (i, i, i)).encode())
            r = read_lines(s, 3)
            if r != ["OK", "v%d" % i, "PONG"]:
                errori.append((i, r))
            s.close()
        except OSError as e:
            errori.append((i, str(e)))

    ts = [threading.Thread(target=worker, args=(i,)) for i in range(30)]
    for t in ts:
        t.start()
    for t in ts:
        t.join()
    check("30 client simultanei", [], errori)

def test_persistenza():
    s = conn()
    s.sendall(b"SET keep alive\n")
    read_lines(s, 1)
    s.close()
    s = conn()
    s.sendall(b"GET keep\n")
    r = read_lines(s, 1)
    check("valore persistente dopo chiusura connessione", ["alive"], r)
    s.close()

if __name__ == "__main__":
    here = os.path.dirname(os.path.abspath(__file__))
    srv = subprocess.Popen([sys.executable, os.path.join(here, "tcp_server_9001.py")],
                           cwd=here, stdout=subprocess.DEVNULL, stderr=subprocess.PIPE)
    try:
        if not wait_port():
            print("il server non ha aperto la porta 9001")
            sys.exit(1)
        test_protocollo()
        test_framing()
        test_condivisione()
        test_concorrenza()
        test_persistenza()
    finally:
        srv.terminate()
    print("\n%d/%d PASS" % (sum(results), len(results)))
