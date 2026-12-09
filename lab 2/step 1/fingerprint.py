"""lab 2: raggruppa gli stream per firma SYN e separa gli host per clock skew"""
import struct
import sys
from collections import defaultdict

MOD = 1 << 32

def read_pcap(path):
    with open(path, "rb") as f:
        data = f.read()
    endian = ">" if data[:4] in (b"\xa1\xb2\xc3\xd4", b"\xa1\xb2\x3c\x4d") else "<"
    lt = struct.unpack(endian + "I", data[20:24])[0]
    off, n = 24, len(data)
    while off + 16 <= n:
        s, u, cl, _ = struct.unpack(endian + "IIII", data[off:off + 16])
        off += 16
        yield s + u / 1e6, data[off:off + cl], lt
        off += cl

def load(path):
    ss = {}
    for t, pkt, lt in read_pcap(path):
        if lt != 1 or len(pkt) < 34 or pkt[12:14] != b"\x08\x00":
            continue
        ip = pkt[14:]
        if ip[9] != 6:
            continue
        l4 = ip[(ip[0] & 0x0F) * 4:]
        sp, dp = struct.unpack("!HH", l4[:4])
        doff = (l4[12] >> 4) * 4
        s = ss.setdefault((sp, dp), {"t": t, "x": None, "req": None, "tsval": None})
        if l4[13] & 0x02 and not l4[13] & 0x10:
            raw = l4[20:doff]
            order, o, k = [], {}, 0
            while k < len(raw):
                kind = raw[k]
                if kind in (0, 1):
                    k += 1
                    continue
                order.append(kind)
                o[kind] = raw[k + 2:k + raw[k + 1]]
                k += raw[k + 1]
            s.update(ttl=ip[8], win=struct.unpack("!H", l4[14:16])[0],
                     mss=struct.unpack("!H", o[2][:2])[0] if 2 in o else None,
                     ws=o[3][0] if 3 in o else None,
                     tsval=struct.unpack("!I", o[8][:4])[0] if 8 in o else None,
                     sig=(ip[8], struct.unpack("!H", l4[14:16])[0],
                          struct.unpack("!H", o[2][:2])[0] if 2 in o else None,
                          o[3][0] if 3 in o else None, tuple(order)))
        p = l4[doff:]
        if p:
            low = p.lower()
            if s["req"] is None and (low.startswith(b"get ") or low.startswith(b"post ")):
                s["req"] = p.split(b"\r\n")[0].decode()
            i = low.find(b"x-trace:")
            if i >= 0 and s["x"] is None:
                s["x"] = p[i + 8:p.find(b"\r\n", i)].strip().decode()
    return ss

def dmod(a):
    a %= MOD
    return a - MOD if a > MOD // 2 else a

def fit(keys, ss):
    """fit di tsval = hz*t + off, prova gli hz divisori di 1000 e tiene il piu' alto plausibile"""
    t0, v0 = ss[keys[0]]["t"], ss[keys[0]]["tsval"]
    pts = [(ss[k]["t"] - t0, ss[k]["tsval"]) for k in keys]
    out = []
    for hz in [2000, 1000, 500, 250, 200, 125, 100, 50]:
        off = v0 - int(round(pts[0][0] * hz)) if pts[0][0] else v0
        res = [abs(dmod(v - off - int(round(t * hz)))) for t, v in pts]
        out.append((sum(res) / len(res), hz, off % MOD, max(res)))
    for sc, hz, off, mx in out:
        if mx < 200:
            return (sc, hz, off, mx), out
    return min(out, key=lambda x: x[3]), out

def main(path):
    ss = load(path)
    anchor = [k for k, s in ss.items() if s["req"] and "admin/login" in s["req"]][0]
    a = ss[anchor]
    print("anchor su porta %d, X-Trace=%s, tsval=%d, t=%.3f" % (anchor[0], a["x"], a["tsval"], a["t"]))
    print("firma:", a["sig"])

    fams = defaultdict(list)
    for k, s in ss.items():
        if s.get("sig") and s.get("tsval"):
            fams[s["sig"]].append(k)

    print("\nfamiglie per firma SYN:")
    for sig, ks in sorted(fams.items(), key=lambda kv: -len(kv[1])):
        ks.sort(key=lambda k: ss[k]["t"])
        fitres, tab = fit(ks, ss)
        sc, hz, off, mx = fitres
        star = "  <- anchor" if anchor in ks else ""
        print("%3d stream sig=%s hz=%d off=%d res medio=%.0f max=%.0f%s" % (
            len(ks), sig, hz, off, sc, mx, star))
        if anchor in ks or len(ks) > 20:
            print("      ", "  ".join("hz=%d:max=%.0f" % (t[1], t[3]) for t in tab))

    sig_a = a["sig"]
    _, tab = fit(fams[sig_a], ss)
    hz_a = [t[1] for t in tab if t[3] < 200][0]
    print("\nhz della famiglia dell'anchor: %d tick/s" % hz_a)
    buckets = defaultdict(list)
    for k in fams[sig_a]:
        buckets[ss[k]["tsval"] - int(round(ss[k]["t"] * hz_a))].append(k)
    merged = []
    for off in sorted(buckets):
        if merged and off - merged[-1][0] <= 20:
            merged[-1][1].extend(buckets[off])
        else:
            merged.append([off, buckets[off]])
    print("sottogruppi per offset TSval (hz=%d):" % hz_a)
    for off, ks in merged:
        print("   off=%-12d n=%2d  porte=%s" % (off, len(ks), [k[0] for k in ks][:8]))

    fam_a = sorted(merged[0][1] if len(merged) == 1 else
                   max(merged, key=lambda m: anchor in m[1])[1],
                   key=lambda k: ss[k]["t"])
    print("\nfamiglia dell'anchor in ordine:")
    for k in fam_a:
        s = ss[k]
        print("  :%d t=%.3f tsval=%-10d dt=%7.3f dts=%11d %s" % (
            k[0], s["t"], s["tsval"], s["t"] - a["t"], dmod(s["tsval"] - a["tsval"]),
            (s["x"] or "") + " " + (s["req"] or "")))

if __name__ == "__main__":
    main(sys.argv[1] if len(sys.argv) > 1 else "capture-7.pcap")
