"""genera gli hc22000 dal pcap, radiotap 8 byte, frame eapol completo col mic azzerato"""
import struct
from pathlib import Path

PCAP = Path(__file__).with_name("capture-7.pcap")
E = bytes.fromhex("888e")

def frames(path):
    d = path.read_bytes()
    off, n = 24, 0
    while off + 16 <= len(d):
        _, _, size, _ = struct.unpack_from("<IIII", d, off)
        off += 16
        yield n, d[off:off + size]
        off += size
        n += 1

pkts = dict(frames(PCAP))

def eapol_frame(p):
    i = p.find(E)
    if i < 0:
        return None
    f = p[i:]
    ln = int.from_bytes(f[2:4], "big") + 4
    return f[:ln]

ssid_of = {}
for p in pkts.values():
    if len(p) < 40:
        continue
    fc = struct.unpack_from("<H", p, 8)[0]
    if (fc & 0xFF) in (0x80, 0x50):
        bssid = p[18:24].hex()
        i = 44
        while i + 2 <= min(len(p), 500):
            tag, ln = p[i], p[i + 1]
            if tag == 0:
                ssid_of[bssid] = p[i + 2:i + 2 + ln]
                break
            i += 2 + ln

rows = []
anonce_of = {}
for n, p in pkts.items():
    f = eapol_frame(p)
    if not f or len(f) < 95:
        continue
    ki = f[4:6]
    fc = struct.unpack_from("<H", p, 8)[0]
    if (fc & 0xFF) != 0x08:
        continue
    if ki == bytes.fromhex("005f"):
        ap = p[18:24].hex()
        anonce_of[ap] = f[15:47]
    elif ki == bytes.fromhex("0075"):
        ap = p[12:18].hex()
        sta = p[18:24].hex()
        mic = f[71:87]
        msg2 = bytearray(f)
        msg2[71:87] = b"\x00" * 16
        ssid = ssid_of.get(ap, b"")
        rows.append((ap, sta, ssid, mic, anonce_of.get(ap, b"\x00" * 32), msg2))
    else:
        continue

out_lines = []
for ap, sta, ssid, mic, anonce, msg2 in rows:
    out_lines.append(
        f"WPA*02*{mic.hex()}*{ap}*{sta}*{ssid.hex()}*{anonce.hex()}*{msg2.hex()}*00"
    )
    print(f"AP={ap} STA={sta} SSID={ssid.decode(errors='replace') or '<hidden>'} MIC={mic.hex()}")

out = Path(__file__).with_name("acme_fixed.hc22000")
out.write_text("\n".join(out_lines) + "\n")
print(f"{len(out_lines)} record scritti in {out.name}")
