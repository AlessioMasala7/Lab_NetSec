import struct
import sys
from collections import defaultdict

MOD = 1 << 32


def read_pcap(path):
    with open(path, "rb") as f:
        data = f.read()
    magic = data[:4]
    endian = ">" if magic in (b"\xa1\xb2\xc3\xd4", b"\xa1\xb2\x3c\x4d") else "<"
    if magic not in (b"\xa1\xb2\xc3\xd4", b"\xa1\xb2\x3c\x4d",
                     b"\xd4\xc3\xb2\xa1", b"\x4d\x3c\xb2\xa1"):
        raise SystemExit("non e' un pcap classico (magic %r)" % magic)
    nano = magic in (b"\x4d\x3c\xb2\xa1", b"\xa1\xb2\x3c\x4d")
    linktype = struct.unpack(endian + "I", data[20:24])[0]
    off, n = 24, len(data)
    while off + 16 <= n:
        ts_s, ts_u, caplen, _ = struct.unpack(endian + "IIII", data[off:off + 16])
        off += 16
        yield ts_s + ts_u / (1e9 if nano else 1e6), data[off:off + caplen], linktype
        off += caplen


def parse_tcp_options(raw):
    vals, order, i = {}, [], 0
    while i < len(raw):
        kind = raw[i]
        if kind in (0, 1):          # EOL / NOP: non portano valore
            i += 1
            continue
        ln = raw[i + 1]
        vals[kind] = raw[i + 2:i + ln]
        order.append(kind)
        i += ln
    return vals, order


def load_connections(path):
    streams = {}
    for ts, pkt, lt in read_pcap(path):
        if lt != 1 or len(pkt) < 14 or struct.unpack("!H", pkt[12:14])[0] != 0x0800:
            continue
        ip = pkt[14:]
        if len(ip) < 20 or ip[9] != 6:
            continue
        ihl = (ip[0] & 0x0F) * 4
        l4 = ip[ihl:]
        if len(l4) < 20:
            continue
        sp, dp = struct.unpack("!HH", l4[:4])
        doff = (l4[12] >> 4) * 4
        flags = l4[13]
        s = streams.setdefault((sp, dp), {"t0": ts, "x": None, "req": None,
                                          "tsval": None, "sig": None})
        if flags & 0x02 and not flags & 0x10 and s["sig"] is None:
            vals, order = parse_tcp_options(l4[20:doff])
            s["tsval"] = struct.unpack("!I", vals[8][:4])[0] if 8 in vals else None
            s["sig"] = (
                ip[8],
                struct.unpack("!H", l4[14:16])[0],
                struct.unpack("!H", vals[2][:2])[0] if 2 in vals else None,
                vals[3][0] if 3 in vals else None,
                tuple(order),
            )
        payload = l4[doff:]
        if payload:
            low = payload.lower()
            if s["req"] is None and (low.startswith(b"get ") or low.startswith(b"post ")):
                s["req"] = payload.split(b"\r\n")[0].decode("latin-1")
            i = low.find(b"x-trace:")
            if i >= 0 and s["x"] is None:
                s["x"] = payload[i + 8:payload.find(b"\r\n", i)].strip().decode("latin-1")
        s.setdefault("pkts", []).append((ts, sp, dp, doff, l4))
    return streams


def dmod(a):
    a %= MOD
    return a - MOD if a > MOD // 2 else a


def fit_clock_keys(keys, streams):
    base = keys[0]
    t0, v0 = streams[base]["t0"], streams[base]["tsval"]
    pts = [(streams[k]["t0"] - t0, streams[k]["tsval"]) for k in keys]
    best = None
    for hz in (2000, 1000, 500, 250, 200, 125, 100, 50):
        off = v0 - int(round(pts[0][0] * hz))
        res = [abs(dmod(v - off - int(round(t * hz)))) for t, v in pts]
        score = (max(res), sum(res) / len(res))
        if best is None or score < best[0]:
            best = (score, hz, off, max(res))
    return best[1], best[2], best[3]


def median_ack_rtt(stream):
    client_sp = stream["sig_port"] if "sig_port" in stream else None
    rtts = []
    pkts = sorted(stream["pkts"], key=lambda p: p[0])
    for i, (ts, sp, dp, doff, l4) in enumerate(pkts):
        seq = struct.unpack("!I", l4[4:8])[0]
        seg_end = seq + len(l4) - doff
        if seg_end == seq:
            continue
        for ts2, sp2, dp2, doff2, l42 in pkts[i + 1:]:
            if dp2 == sp:
                continue
            if struct.unpack("!I", l42[8:12])[0] >= seg_end:
                rtts.append((ts2 - ts) * 1000.0)
                break
    return sorted(rtts)[len(rtts) // 2] if rtts else None


def main(path):
    streams = load_connections(path)
    for k, s in streams.items():
        s["sig_port"] = k

    anchor = [k for k, s in streams.items() if s["req"] and "admin/login" in s["req"]][0]
    a = streams[anchor]
    print("%d stream TCP" % len(streams))
    print("ancora (admin login): porte %s  x-trace=%s" % (anchor, a["x"]))
    print("firma syn anchor: ttl=%s win=%s mss=%s ws=%s opts=%s" % a["sig"])

    families = defaultdict(list)
    for k, s in streams.items():
        if s["sig"] and s["tsval"] is not None:
            families[s["sig"]].append(k)
    print("")
    for sig, ks in sorted(families.items(), key=lambda kv: -len(kv[1])):
        ks.sort(key=lambda k: streams[k]["t0"])
        hz, off, mx = fit_clock_keys(ks, streams)
        tag = "   <-- famiglia dell'ancora" if anchor in ks else ""
        print("firma %s: %d stream, clock %d tick/s, residuo max %d%s" %
              (sig, len(ks), hz, mx, tag))

    fam = families[a["sig"]]
    hz, _, _ = fit_clock_keys(fam, streams)
    buckets = defaultdict(list)
    for k in fam:
        off = dmod(streams[k]["tsval"] - int(round(streams[k]["t0"] * hz)))
        buckets[off].append(k)
    merged = []
    for off in sorted(buckets):
        if merged and off - merged[-1][0] <= 20:
            merged[-1][1].extend(buckets[off])
        else:
            merged.append([off, buckets[off]])
    print("")
    for off, ks in merged:
        tag = "  <-- PC anchor" if anchor in ks else ""
        print("offset=%-12d %2d stream  porte client=%s%s" % (off, len(ks),
              sorted({k[0] for k in ks}), tag))

    group = sorted(max(merged, key=lambda m: anchor in m[1])[1],
                   key=lambda k: streams[k]["t0"])

    print("")
    g_rtt, o_rtt = [], []
    for k, s in sorted(streams.items(), key=lambda kv: kv[1]["t0"]):
        med = median_ack_rtt(s)
        if med is None:
            continue
        (g_rtt if k in group else o_rtt).append(med)
    if g_rtt and o_rtt:
        med = lambda v: sorted(v)[len(v) // 2]
        print("rtt mediano: pc ancora %.1f ms, altri %.1f ms" %
              (med(g_rtt), med(o_rtt)))

    print("")
    pieces = defaultdict(set)
    for k in group:
        if streams[k]["x"]:
            n, h = streams[k]["x"].split("-")
            pieces[int(n)].add(h)
            print("  n=%s -> %s  (%s)" % (n, h, streams[k]["req"]))
    if sorted(pieces) == list(range(1, 9)) and all(len(v) == 1 for v in pieces.values()):
        token = "".join(next(iter(pieces[n])) for n in range(1, 9))
        print("FLAG: netsec{%s}" % token)
    else:
        print("pezzi mancanti o ambigui: %s" %
              {n: sorted(v) for n, v in sorted(pieces.items())})


if __name__ == "__main__":
    main(sys.argv[1] if len(sys.argv) > 1 else "capture-7.pcap")
