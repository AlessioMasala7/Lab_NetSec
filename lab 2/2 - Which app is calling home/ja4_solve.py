"""lab 2 step 2: ja4 dei clienthello, anchor = sni che finisce in syncbridge.example"""
import csv
import os
import subprocess
import sys
from collections import Counter, defaultdict

TSHARK_CANDIDATES = [
    r"C:\Program Files\Wireshark\tshark.exe",
    r"C:\Program Files (x86)\Wireshark\tshark.exe",
    "tshark",
]

FIELDS = [
    "frame.number",
    "frame.time_epoch",
    "tcp.stream",
    "ip.src",
    "tls.handshake.extensions_server_name",
    "tls.handshake.ja4",
    "tls.handshake.ja4_r",
    "tls.handshake.ja3",
]

ANCHOR_DOMAIN = "syncbridge.example"
EXPECTED = 8

def find_tshark():
    for c in TSHARK_CANDIDATES:
        if c == "tshark" or os.path.isfile(c):
            try:
                subprocess.run([c, "-v"], capture_output=True, check=True)
                return c
            except (OSError, subprocess.CalledProcessError):
                continue
    sys.exit("tshark non trovato: installa Wireshark o aggiungi tshark al PATH")

def extract(path, tshark):
    """un record per ogni clienthello"""
    cmd = [tshark, "-r", path, "-Y", "tls.handshake.type == 1",
           "-T", "fields", "-E", "separator=\t", "-E", "occurrence=f"]
    for f in FIELDS:
        cmd += ["-e", f]
    out = subprocess.run(cmd, capture_output=True, text=True, check=True).stdout
    rows = []
    for line in out.splitlines():
        if not line.strip():
            continue
        cols = line.split("\t")
        cols += [""] * (len(FIELDS) - len(cols))
        rec = dict(zip(FIELDS, cols))
        if rec["frame.number"]:
            rows.append(rec)
    rows.sort(key=lambda r: float(r["frame.time_epoch"] or 0))
    return rows

def main():
    args = [a for a in sys.argv[1:] if not a.startswith("--")]
    pcap = args[0] if args else "capture-7 (1).pcap"
    tshark = find_tshark()
    rows = extract(pcap, tshark)
    print("clienthello estratti: %d" % len(rows))

    anchors = [r for r in rows
               if r["tls.handshake.extensions_server_name"] == ANCHOR_DOMAIN
               or r["tls.handshake.extensions_server_name"].endswith("." + ANCHOR_DOMAIN)]
    if len(anchors) != 1:
        sys.exit("attesi 1 anchor verso %s, trovati %d" % (ANCHOR_DOMAIN, len(anchors)))
    a = anchors[0]
    ja4 = a["tls.handshake.ja4"]
    print("anchor: frame %s, sni=%s, ja4=%s" % (
        a["frame.number"], a["tls.handshake.extensions_server_name"], ja4))

    hits = [r for r in rows if r["tls.handshake.ja4"] == ja4]
    print("connessioni con lo stesso ja4: %d (attese %d)" % (len(hits), EXPECTED))

    print("\ndistribuzione ja4 del capture:")
    for k, v in Counter(r["tls.handshake.ja4"] for r in rows).most_common():
        print("  %3d  %s%s" % (v, k, "   <- malware" if k == ja4 else ""))

    print("\nconnessioni del malware in ordine:")
    tokens = []
    for r in hits:
        sni = r["tls.handshake.extensions_server_name"]
        label = sni.split(".")[0]
        if len(label) != 6:
            sys.exit("label SNI non valido: %r" % sni)
        tokens.append(label)
        print("  frame %-6s t=%s  %-26s label=%s  src=%s" % (
            r["frame.number"], r["frame.time_epoch"], sni, label, r["ip.src"]))

    tok = "".join(tokens)
    print("\ntoken (%d cifre): %s" % (len(tok), tok))
    print("flag: netsec{%s}" % tok)

    print("\ncontrolli vari:")
    ja4r = sorted({r["tls.handshake.ja4_r"] for r in hits})
    print("ja4_r distinte nel gruppo: %d" % len(ja4r))
    for x in ja4r:
        print("  ", x)
    others = {r["tls.handshake.ja4"] for r in rows} - {ja4}
    shared = [o for o in others if o.split("_")[:2] == ja4.split("_")[:2]]
    print("altri JA4 che condividono le parti a e b: %s" % (shared or "nessuno"))
    print("host distinti del malware: %s" % sorted({r["ip.src"] for r in hits}))

    if "--dump-csv" in sys.argv:
        i = sys.argv.index("--dump-csv")
        with open(sys.argv[i + 1], "w", newline="", encoding="utf-8") as f:
            w = csv.DictWriter(f, fieldnames=FIELDS, delimiter="\t")
            w.writeheader()
            w.writerows(rows)
        print("CSV scritto in %s" % sys.argv[i + 1])

if __name__ == "__main__":
    main()
