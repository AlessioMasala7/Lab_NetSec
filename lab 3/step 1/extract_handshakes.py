import os, struct, sys

PCAP = os.path.join(os.path.dirname(os.path.abspath(__file__)), "capture-7.pcap")
if not os.path.exists(PCAP):
    sys.exit(f"PCAP non trovato: {PCAP}")
data = open(PCAP, "rb").read()

frames = {}
off, n = 24, 0
offsets = []
while off < len(data):
    _ts, _tu, incl, _orig = struct.unpack("<IIII", data[off:off + 16])
    off += 16
    n += 1
    offsets.append((n, off, incl))
    off += incl

def get(num):
    for k, o, l in offsets:
        if k == num:
            return data[o:o + l]
    return None

def find_eapol(pkt):
    i = pkt.find(bytes.fromhex("888e"))
    if i < 0:
        return None
    return pkt[i + 2:]

cands = [
    (165, 166, "001a1ec17650", "8c8590524dce", "Acme-WiFi", "hs1-8c85"),
    (187, 188, "001a1ec17650", "8c8590524dce", "Acme-WiFi", "hs1b-8c85"),
    (208, 209, "001a1ec17650", "8c8590524dce", "Acme-WiFi", "hs1c-8c85"),
    (488, 489, "001a1ec17650", "f018981c8892", "Acme-WiFi", "hs-8c85b-f018"),
    (978, 979, "74:83:c2:c1:88:7f", "a483e733c8a6", "Acme_WiFi", "hs2-f018"),
]

for m1, m2, ap, sta, ssid, label in cands:
    p2 = get(m2)
    if p2 is None:
        print(label, "frame mancante")
        continue
    E = find_eapol(p2)
    if E is None:
        print(label, "niente eapol")
        continue
    an = E[17:49]
    mic = E[81:97]
    line = f"WPA*02*{mic.hex()}*{ap.replace(':','')}*{sta.replace(':','')}*{ssid.encode().hex()}*{an.hex()}*{E.hex()}*00"
    open(f"h_{label}.hc22000", "w").write(line + "\n")
    print(label, "->", len(E), "bytes scritti")
