import subprocess
import sys
from collections import Counter

TSHARK_CANDIDATES = [
    r"C:\Program Files\Wireshark\tshark.exe",
    r"C:\Program Files (x86)\Wireshark\tshark.exe",
    "tshark",
]
FIELDS = ["frame.number", "tcp.stream", "ip.src",
          "tls.handshake.extensions_server_name", "tls.handshake.ja4"]
ANCHOR_DOMAIN = "syncbridge.example"
EXPECTED = 8


def find_tshark():
    for c in TSHARK_CANDIDATES:
        try:
            subprocess.run([c, "-v"], capture_output=True, check=True)
            return c
        except (OSError, subprocess.CalledProcessError):
            continue
    sys.exit("tshark non trovato: installa Wireshark o aggiungi tshark al PATH")


def extract_clienthellos(path, tshark):
    cmd = [tshark, "-r", path, "-Y", "tls.handshake.type == 1",
           "-T", "fields", "-E", "separator=/t", "-E", "occurrence=f"]
    for f in FIELDS:
        cmd += ["-e", f]
    out = subprocess.run(cmd, capture_output=True, text=True, check=True).stdout
    rows = []
    for line in out.splitlines():
        if not line.strip():
            continue
        cols = (line.split("\t") + [""] * len(FIELDS))[:len(FIELDS)]
        if cols[0]:
            rows.append(dict(zip(FIELDS, cols)))
    return rows


def main():
    pcap = next((a for a in sys.argv[1:] if not a.startswith("-")),
                "capture-7 (1).pcap")
    rows = extract_clienthellos(pcap, find_tshark())
    print("%d ClientHello" % len(rows))

    anchors = [r for r in rows
               if r["tls.handshake.extensions_server_name"] == ANCHOR_DOMAIN
               or r["tls.handshake.extensions_server_name"].endswith("." + ANCHOR_DOMAIN)]
    if len(anchors) != 1:
        sys.exit("attesa 1 connessione verso %s, trovate %d" % (ANCHOR_DOMAIN, len(anchors)))
    a = anchors[0]
    ja4 = a["tls.handshake.ja4"]
    print("ancora: frame %s (stream %s), src=%s, sni=%s" % (
        a["frame.number"], a["tcp.stream"], a["ip.src"],
        a["tls.handshake.extensions_server_name"]))
    print("ja4 anchor: %s" % ja4)

    hits = [r for r in rows if r["tls.handshake.ja4"] == ja4]
    print("")
    print("%d connessioni con lo stesso ja4 (attese %d)" % (len(hits), EXPECTED))

    print("")
    for k, v in Counter(r["tls.handshake.ja4"] for r in rows).most_common():
        print("  %3d  %s%s" % (v, k, "   <- malware" if k == ja4 else ""))

    print("")
    tokens = []
    for r in hits:
        sni = r["tls.handshake.extensions_server_name"]
        label = sni.split(".")[0]
        if len(label) != 6:
            sys.exit("label SNI non valido: %r" % sni)
        tokens.append(label)
        print("  frame %-6s stream %-4s src=%-10s %-30s label=%s" % (
            r["frame.number"], r["tcp.stream"], r["ip.src"], sni, label))
    if len(hits) != EXPECTED:
        print("attenzione: trovate %d connessioni, attese %d" % (len(hits), EXPECTED))

    tok = "".join(tokens)
    print("FLAG: netsec{%s}" % tok)
    print("pc coinvolte: %s" % sorted({r["ip.src"] for r in hits}))


if __name__ == "__main__":
    main()
