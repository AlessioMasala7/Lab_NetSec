"""lab 2: ricostruisce il token, gruppo = firma SYN uguale all'anchor + stesso clock"""
import struct
import sys
from collections import defaultdict

from fingerprint import load, dmod, read_pcap

MOD = 1 << 32

def rtts(path):
    """rtt di handshake per stream"""
    syn, ack = {}, {}
    for t, pkt, lt in read_pcap(path):
        if lt != 1 or len(pkt) < 34 or pkt[12:14] != b"\x08\x00":
            continue
        ip = pkt[14:]
        if ip[9] != 6:
            continue
        l4 = ip[(ip[0] & 0x0F) * 4:]
        sp, dp = struct.unpack("!HH", l4[:4])
        fl = l4[13] & 0x17
        if fl == 0x02:
            syn[sp] = t
        elif fl == 0x12 and dp in syn and dp not in ack:
            ack[dp] = t - syn[dp]
    return ack

def main(path):
    ss = load(path)
    anchor = [k for k, s in ss.items() if s["req"] and "admin/login" in s["req"]][0]
    sig = ss[anchor]["sig"]

    grp = sorted([k for k, s in ss.items() if s.get("sig") == sig and s.get("tsval")],
                 key=lambda k: ss[k]["t"])
    hz = 250
    t0 = ss[grp[0]]["t"]
    off = [dmod(ss[k]["tsval"] - ss[grp[0]]["tsval"] - int(round((ss[k]["t"] - t0) * hz)))
           for k in grp]
    print("gruppo: %d stream con firma %s" % (len(grp), sig))
    print("residuo orologio (hz=%d): min=%d max=%d tick" % (hz, min(off), max(off)))

    rt = rtts(path)
    med = sorted(rt[p] for p in rt)[len(rt) // 2]
    print("rtt mediano globale = %.4f s (%d stream con handshake)" % (med, len(rt)))
    g = [rt[k[0]] for k in grp if k[0] in rt]
    o = [rt[p] for p in rt if p not in {k[0] for k in grp}]
    print("rtt del gruppo: mediana %.4f s (altri %.4f s)" % (
        sorted(g)[len(g) // 2], sorted(o)[len(o) // 2]))

    pieces = defaultdict(set)
    for k in grp:
        if ss[k]["x"]:
            n, h = ss[k]["x"].split("-")
            pieces[int(n)].add(h)
    for n in sorted(pieces):
        print("  n=%d -> %s" % (n, sorted(pieces[n])))

    ok = sorted(pieces) == list(range(1, 9)) and all(len(v) == 1 for v in pieces.values())
    if ok:
        tok = "".join(next(iter(pieces[n])) for n in range(1, 9))
        print("\ntoken (%d cifre): %s" % (len(tok), tok))
        print("flag: netsec{%s}" % tok)
    else:
        print("\npezzi mancanti o duplicati: %s" % {n: sorted(v) for n, v in pieces.items()})

if __name__ == "__main__":
    main(sys.argv[1] if len(sys.argv) > 1 else "capture-7.pcap")
