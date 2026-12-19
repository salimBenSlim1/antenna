"""
Wi-Fi Frame Lab: what a router REALLY sends, byte by byte.

It reads your own Wi-Fi scan (netsh on Windows), rebuilds a genuine 802.11 beacon frame for the
network you pick, decodes it field by field, and simulates the WPA2 4-way handshake to show
which "keys" cross the air (nonces, MIC) and which never do (the password, PMK, PTK).
Result: a self-contained HTML page that opens in your browser. Standard library only.

    python wifi_frame_lab.py                     # pick one of your scanned networks
    python wifi_frame_lab.py --demo              # no scan, made-up network
    python wifi_frame_lab.py --password "my-made-up-pass"   # use a MADE-UP password, never your real one
"""
import argparse, hashlib, hmac, html, os, re, struct, subprocess, sys, webbrowser, zlib
from pathlib import Path

OUI = b"\x00\x0f\xac"
CIPH = {1: "WEP-40", 2: "TKIP", 4: "CCMP (AES)", 5: "WEP-104", 8: "GCMP-128", 9: "GCMP-256", 10: "CCMP-256"}
AKM = {1: "802.1X (enterprise login)", 2: "PSK (shared password)", 3: "FT-802.1X", 4: "FT-PSK",
       5: "802.1X-SHA256", 6: "PSK-SHA256", 8: "SAE (WPA3 password)", 9: "FT-SAE"}
IE_NAMES = {0: "SSID", 1: "Supported rates", 3: "DS parameter set", 5: "TIM", 7: "Country", 11: "QBSS load",
            32: "Power constraint", 42: "ERP information", 45: "HT capabilities", 48: "RSN (security)",
            50: "Extended supported rates", 61: "HT operation", 127: "Extended capabilities",
            191: "VHT capabilities", 192: "VHT operation", 221: "Vendor specific", 255: "Extension (Wi-Fi 6/7)"}


# ====================== 1. scan your networks ======================
def scan_windows():
    try:
        out = subprocess.run(["netsh", "wlan", "show", "networks", "mode=bssid"], capture_output=True,
                             text=True, encoding="utf-8", errors="ignore").stdout
    except Exception:
        return []
    nets, cur, b = [], None, None
    for line in out.splitlines():
        m = re.match(r"\s*SSID\s+\d+\s*:\s*(.*)$", line)
        if m:
            cur, b = {"ssid": m.group(1).strip(), "auth": "", "enc": "", "bssids": []}, None
            nets.append(cur)
            continue
        if cur is None:
            continue
        m = re.match(r"\s*BSSID\s+\d+\s*:\s*([0-9A-Fa-f:]{17})", line)
        if m:
            b = {"mac": m.group(1).lower(), "signal": 0, "channel": 1}
            cur["bssids"].append(b)
            continue
        m = re.match(r"\s*([^:]+?)\s*:\s*(.+?)\s*$", line)       # works on English and French Windows
        if not m:
            continue
        k, v = m.group(1).lower(), m.group(2)
        digits = re.sub(r"\D", "", v)
        if b is None:
            if k.startswith("auth"):
                cur["auth"] = v
            elif k.startswith(("encr", "chiffr")):
                cur["enc"] = v
        elif k.startswith("signal") and digits:
            b["signal"] = int(digits)
        elif k.startswith(("channel", "canal")) and digits:
            b["channel"] = int(digits)
    return [n for n in nets if n["bssids"]]


def choose_network(demo):
    nets = [] if demo else scan_windows()
    if not nets:
        print("No scan data (or --demo): using a made-up network 'DemoNet'.")
        return {"ssid": "DemoNet", "auth": "WPA2-Personal", "enc": "CCMP",
                "bssids": [{"mac": "02:11:22:33:44:55", "signal": 80, "channel": 6}]}
    nets.sort(key=lambda n: -max(b["signal"] for b in n["bssids"]))
    print("Networks found:")
    for i, n in enumerate(nets):
        print(f"  [{i}] {n['ssid'] or '<hidden>'}   {n['auth']}   signal {max(b['signal'] for b in n['bssids'])}%")
    pick = 0
    if sys.stdin.isatty():
        s = input("Number to inspect [0 = strongest]: ").strip()
        pick = int(s) if s.isdigit() and int(s) < len(nets) else 0
    return nets[pick]


# ====================== 2. build a real beacon frame ======================
def ie(i, data):
    return bytes([i, len(data)]) + data


def build_beacon(net):
    b = max(net["bssids"], key=lambda x: x["signal"])
    bssid = bytes(int(x, 16) for x in b["mac"].split(":"))
    a, e = net["auth"].lower(), net["enc"].lower()
    if "wpa3" in a:
        akm = 8
    elif "enterprise" in a or "entreprise" in a:
        akm = 1
    elif "wpa" in a:
        akm = 2
    else:
        akm = 0
    cipher = 8 if "gcmp" in e else 4
    cap = 0x0411 if akm else 0x0401                       # ESS + (Privacy) + short slot time
    rates = bytes([0x82, 0x84, 0x8B, 0x96, 0x0C, 0x12, 0x18, 0x24])     # 1,2,5.5,11 basic; 6,9,12,18
    ext = bytes([0x30, 0x48, 0x60, 0x6C])                               # 24,36,48,54
    body = struct.pack("<QHH", 3 * 3600 * 10 ** 6 + 123456, 100, cap)   # timestamp, interval (100 TU), capabilities
    body += ie(0, net["ssid"].encode()) + ie(1, rates) + ie(3, bytes([b["channel"]])) + ie(5, b"\0\1\0\0")
    if b["channel"] <= 14:
        body += ie(42, b"\x04")
    body += ie(50, ext)
    if akm:
        rsn = (struct.pack("<H", 1) + OUI + bytes([cipher]) + struct.pack("<H", 1) + OUI + bytes([cipher]) +
               struct.pack("<H", 1) + OUI + bytes([akm]) + struct.pack("<H", 0x00C0 if akm == 8 else 0))
        body += ie(48, rsn)
    hdr = struct.pack("<BBH", 0x80, 0x00, 0) + b"\xff" * 6 + bssid + bssid + struct.pack("<H", 1234 << 4)
    frame = hdr + body
    return frame + struct.pack("<I", zlib.crc32(frame) & 0xFFFFFFFF), bssid


# ====================== 3. decode it back, field by field ======================
def mac(x):
    return ":".join(f"{c:02x}" for c in x)


def parse_rsn(d):
    ver, = struct.unpack_from("<H", d, 0)
    grp, o = d[5], 6
    n, = struct.unpack_from("<H", d, o); pw = [d[o + 2 + 4 * i + 3] for i in range(n)]; o += 2 + 4 * n
    n, = struct.unpack_from("<H", d, o); ak = [d[o + 2 + 4 * i + 3] for i in range(n)]; o += 2 + 4 * n
    caps, = struct.unpack_from("<H", d, o) if len(d) >= o + 2 else (0,)
    return (f"group cipher {CIPH.get(grp, grp)}; pairwise {', '.join(CIPH.get(x, str(x)) for x in pw)}; "
            f"login method {', '.join(AKM.get(x, str(x)) for x in ak)}; "
            f"protected management frames: {'required' if caps & 0x40 else 'supported' if caps & 0x80 else 'no'}")


def parse_beacon(f):
    fields = []

    def add(off, ln, group, name, value, desc):
        fields.append(dict(off=off, ln=ln, group=group, name=name, value=value, desc=desc))

    fcs_ok = struct.unpack("<I", f[-4:])[0] == zlib.crc32(f[:-4]) & 0xFFFFFFFF
    add(0, 2, "mac", "Frame control", f"type={(f[0] >> 2) & 3} subtype={f[0] >> 4}  -> Management / Beacon",
        "Says what kind of frame this is. Management frames run the network; subtype 8 = beacon.")
    add(2, 2, "mac", "Duration", str(struct.unpack_from("<H", f, 2)[0]), "How long (µs) other devices should stay quiet. 0 for beacons.")
    add(4, 6, "mac", "Receiver address", mac(f[4:10]), "ff:ff:ff:ff:ff:ff = broadcast: addressed to everyone in range.")
    add(10, 6, "mac", "Transmitter address", mac(f[10:16]), "The router's radio MAC address.")
    add(16, 6, "mac", "BSSID", mac(f[16:22]), "ID of this network cell (usually the same MAC).")
    seq, = struct.unpack_from("<H", f, 22)
    add(22, 2, "mac", "Sequence control", f"sequence {seq >> 4}, fragment {seq & 15}", "Counter so receivers can spot duplicates and lost frames.")
    ts, = struct.unpack_from("<Q", f, 24)
    add(24, 8, "fixed", "Timestamp", f"{ts / 1e6:.3f} s since router started", "The router's clock in µs. Devices use it to stay in sync.")
    bi, cap = struct.unpack_from("<HH", f, 32)
    add(32, 2, "fixed", "Beacon interval", f"{bi} TU = {bi * 1.024:.1f} ms", "Time between beacons (1 TU = 1024 µs). About 10 per second.")
    flags = [n for bit, n in ((0, "ESS (infrastructure)"), (4, "Privacy (encrypted)"), (10, "short slot time")) if cap >> bit & 1]
    add(34, 2, "fixed", "Capabilities", ", ".join(flags), "Bit flags describing the network. 'Privacy' = it uses encryption.")
    o, end = 36, len(f) - 4
    while o + 2 <= end:
        i, ln = f[o], f[o + 1]
        d = f[o + 2:o + 2 + ln]
        name = IE_NAMES.get(i, f"Element {i}")
        grp, val, desc = "ie", d.hex(" ")[:60] + ("…" if ln > 20 else ""), "Optional feature element (type, length, data)."
        if i == 0:
            grp, val, desc = "ssid", repr(d.decode("utf-8", "replace")) if d else "<hidden>", "The network NAME, in plain text. Anyone can read it."
        elif i in (1, 50):
            val = ", ".join(f"{(x & 127) / 2:g}{'*' if x & 128 else ''}" for x in d) + " Mbps"
            desc = "Speeds the router supports. * = mandatory (every device must handle these)."
        elif i == 3:
            val, desc = f"channel {d[0]}", "Which radio channel the router is using."
        elif i == 5:
            val, desc = f"DTIM count {d[0]}, period {d[1]}", "Tells sleeping devices when buffered data is waiting for them."
        elif i == 42:
            val, desc = f"0x{d[0]:02x}", "Compatibility flags for older 802.11b devices."
        elif i == 48:
            grp, val, desc = "rsn", parse_rsn(d), "Security menu: which ciphers and login methods the router accepts. NO key or password here."
        fields.append(dict(off=o, ln=2 + ln, group=grp, name=f"{name}", value=val, desc=desc, ie=True))
        o += 2 + ln
    add(len(f) - 4, 4, "fcs", "FCS (CRC-32)", ("valid" if fcs_ok else "INVALID") + f"  0x{struct.unpack('<I', f[-4:])[0]:08x}",
        "Checksum of every byte above. If one bit flipped on the way, the receiver drops the frame.")
    return fields, fcs_ok


# ====================== 4. WPA2 4-way handshake (simulated, standard algorithm) ======================
def prf(key, label, data, nbits):
    out, i = b"", 0
    while len(out) * 8 < nbits:
        out += hmac.new(key, label + b"\0" + data + bytes([i]), hashlib.sha1).digest()
        i += 1
    return out[:nbits // 8]


def derive_ptk(passphrase, ssid, aa, spa, an, sn):
    pmk = hashlib.pbkdf2_hmac("sha1", passphrase.encode(), ssid.encode(), 4096, 32)
    data = min(aa, spa) + max(aa, spa) + min(an, sn) + max(an, sn)
    ptk = prf(pmk, b"Pairwise key expansion", data, 384)
    return pmk, ptk[:16], ptk[16:32], ptk[32:48]          # PMK, KCK, KEK, TK


def eapol(info, replay, nonce, kck=None, keydata=b""):
    def make(mic):
        body = (bytes([2]) + struct.pack(">HHQ", info, 16, replay) + nonce + b"\0" * 32 + mic +
                struct.pack(">H", len(keydata)) + keydata)
        return bytes([2, 3]) + struct.pack(">H", len(body)) + body
    if kck is None:
        return make(b"\0" * 16), b"\0" * 16
    mic = hmac.new(kck, make(b"\0" * 16), hashlib.sha1).digest()[:16]
    return make(mic), mic


def handshake(net, bssid, passphrase):
    ssid = net["ssid"]
    sta = bytes.fromhex("02cafe000001")
    an, sn = os.urandom(32), os.urandom(32)
    pmk, kck, kek, tk = derive_ptk(passphrase, ssid, bssid, sta, an, sn)
    rsn = b"\x30\x14" + struct.pack("<H", 1) + OUI + b"\x04" + struct.pack("<H", 1) + OUI + b"\x04" + struct.pack("<H", 1) + OUI + b"\x02\0\0"
    m1, _ = eapol(0x008A, 1, an)
    m2, mic2 = eapol(0x010A, 1, sn, kck, rsn)
    m3, mic3 = eapol(0x13CA, 2, an, kck, os.urandom(48))
    m4, mic4 = eapol(0x030A, 2, b"\0" * 32, kck)
    wrong = derive_ptk(passphrase + "x", ssid, bssid, sta, an, sn)[1]
    _, bad_mic = eapol(0x010A, 1, sn, wrong, rsn)
    return dict(pmk=pmk, kck=kck, kek=kek, tk=tk, an=an, sn=sn, msgs=[m1, m2, m3, m4], mics=[None, mic2, mic3, mic4],
                bad_mic=bad_mic, sta=sta)


# ====================== 5. build the HTML page ======================
CSS = """
:root{--bg:#fff;--fg:#1d2330;--mut:#5b6475;--card:#f5f7fa;--bd:#d9dee7;--mac:#4f8df7;--fixed:#18a999;--ssid:#f08a24;--ie:#8e98a8;--rsn:#9b5de5;--fcs:#e5484d}
@media(prefers-color-scheme:dark){:root{--bg:#14171d;--fg:#e8ebf0;--mut:#9aa3b2;--card:#1d222b;--bd:#323a47}}
body{font:15px/1.55 system-ui,Segoe UI,sans-serif;background:var(--bg);color:var(--fg);max-width:1050px;margin:0 auto;padding:20px 16px 60px}
h1{margin:.2em 0}h2{margin-top:2em;border-bottom:2px solid var(--bd);padding-bottom:.2em}code,.mono{font-family:Consolas,monospace}
.card{background:var(--card);border:1px solid var(--bd);border-radius:10px;padding:12px 16px;margin:12px 0}.mut{color:var(--mut)}
.hex{font:13px/1.9 Consolas,monospace;overflow-x:auto}.row{white-space:nowrap}.off{color:var(--mut);margin-right:12px}
.b{padding:1px 3px;margin:0 1px;border-radius:3px;cursor:default}.b.h{border-bottom:2px solid currentColor}.asc{margin-left:14px;color:var(--mut)}
.g-mac{background:color-mix(in srgb,var(--mac) 30%,transparent)}.g-fixed{background:color-mix(in srgb,var(--fixed) 30%,transparent)}
.g-ssid{background:color-mix(in srgb,var(--ssid) 40%,transparent)}.g-ie{background:color-mix(in srgb,var(--ie) 28%,transparent)}
.g-rsn{background:color-mix(in srgb,var(--rsn) 35%,transparent)}.g-fcs{background:color-mix(in srgb,var(--fcs) 35%,transparent)}
.hl{outline:2px solid var(--fg);outline-offset:0}tr.hl{outline:none;background:color-mix(in srgb,var(--fg) 12%,transparent)}
table{border-collapse:collapse;width:100%}td,th{border-bottom:1px solid var(--bd);padding:5px 8px;text-align:left;vertical-align:top;font-size:14px}
.sw{display:inline-block;width:12px;height:12px;border-radius:3px;margin:0 4px 0 12px;vertical-align:-1px}
.tl{display:flex;gap:3px;margin:10px 0;flex-wrap:wrap}.tl div{padding:10px 8px;border-radius:6px;color:#fff;font-size:13px;text-align:center}
.bits span{display:inline-block;margin-right:14px}.bad{color:var(--fcs);font-weight:600}.good{color:var(--fixed);font-weight:600}
details{margin:6px 0}svg text{fill:var(--fg);font:13px system-ui}svg .l{stroke:var(--mut)}svg .a{stroke:var(--fg);fill:none;stroke-width:2}
"""
JS = """document.querySelectorAll('[data-f]').forEach(e=>{const on=v=>document.querySelectorAll('[data-f="'+e.dataset.f+'"]').forEach(x=>x.classList.toggle('hl',v));
e.addEventListener('mouseenter',()=>on(true));e.addEventListener('mouseleave',()=>on(false));});"""
GROUPS = [("mac", "MAC header"), ("fixed", "Fixed fields"), ("ssid", "SSID"), ("ie", "Feature elements"), ("rsn", "Security (RSN)"), ("fcs", "Checksum")]


def h(x):
    return html.escape(str(x))


def hexgrid(frame, fields):
    owner = {}
    for i, f in enumerate(fields):
        for k in range(f["off"], f["off"] + f["ln"]):
            owner[k] = (i, f, k - f["off"])
    rows = []
    for r in range(0, len(frame), 16):
        cells, asc = [], ""
        for k in range(r, min(r + 16, len(frame))):
            i, f, rel = owner[k]
            hd = " h" if f.get("ie") and rel < 2 else ""
            cells.append(f'<span class="b g-{f["group"]}{hd}" data-f="{i}" title="{h(f["name"])}">{frame[k]:02x}</span>')
            asc += h(chr(frame[k])) if 32 <= frame[k] < 127 else "."
        rows.append(f'<div class="row"><span class="off">{r:04x}</span>{"".join(cells)}<span class="asc">{asc}</span></div>')
    return "".join(rows)


def ladder(hs, ssid):
    labels = ["1  ANonce (a random number)", "2  SNonce (random) + MIC", "3  ANonce + MIC + encrypted group key", "4  MIC (final confirmation)"]
    s = ['<svg viewBox="0 0 760 340" width="100%"><text x="70" y="22" text-anchor="middle" font-weight="600">Router (AP)</text>'
         '<text x="690" y="22" text-anchor="middle" font-weight="600">Your PC</text>'
         '<line class="l" x1="70" y1="34" x2="70" y2="298"/><line class="l" x1="690" y1="34" x2="690" y2="298"/>'
         '<text x="70" y="322" text-anchor="middle" class="mut">knows the password</text>'
         '<text x="690" y="322" text-anchor="middle" class="mut">knows the password</text>']
    for i, lab in enumerate(labels):
        y, right = 75 + i * 62, i % 2 == 0
        x1, x2 = (70, 690) if right else (690, 70)
        tip = x2 - 10 if right else x2 + 10
        s.append(f'<line class="a" x1="{x1}" y1="{y}" x2="{x2}" y2="{y}"/>'
                 f'<polyline class="a" points="{tip},{y - 6} {x2},{y} {tip},{y + 6}"/>'
                 f'<text x="380" y="{y - 8}" text-anchor="middle">{lab}</text>')
    return "".join(s) + "</svg>"


def render(net, frame, fields, fcs_ok, hs, password):
    n = len(frame)
    secured = any(f["group"] == "rsn" for f in fields)
    legend = "".join(f'<span class="sw g-{g}"></span>{t}' for g, t in GROUPS)
    trs = "".join(f'<tr data-f="{i}"><td class="mono">{f["off"]}</td><td class="mono">{frame[f["off"]:f["off"] + min(f["ln"], 8)].hex(" ")}{"…" if f["ln"] > 8 else ""}</td>'
                  f'<td><b>{h(f["name"])}</b></td><td>{h(f["value"])}</td><td class="mut">{h(f["desc"])}</td></tr>' for i, f in enumerate(fields))
    air6 = 20 + -(-(16 + 8 * n + 6) // 24) * 4
    air1 = 192 + 8 * n
    hexs = lambda b: b.hex()
    cards = ""
    meaning = ["AP sends a fresh random number (ANonce). Nothing secret yet.",
               "PC sends its own random number (SNonce) and a MIC: a fingerprint that proves it knows the password.",
               "AP checks the MIC, then sends the group key (encrypted) and its own MIC.",
               "PC confirms. Both sides now install the same session key."]
    for i, m in enumerate(hs["msgs"]):
        mic = hexs(hs["mics"][i]) if hs["mics"][i] else "(none yet)"
        nonce = hexs(m[17:49]) if i < 3 else "(zeros: not used in message 4)"
        cards += (f'<div class="card"><b>Message {i + 1}</b> &mdash; {meaning[i]}<br><span class="mono" style="word-break:break-all">Nonce: {nonce}<br>MIC:&nbsp;&nbsp;&nbsp;{mic}</span>'
                  f'<details><summary>all {len(m)} bytes on the air</summary><div class="hex mono" style="word-break:break-all">{m.hex()}</div></details></div>')
    wrong = hs["bad_mic"].hex() != hs["mics"][1].hex()
    html_out = f"""<!doctype html><html><head><meta charset="utf-8"><title>Wi-Fi Frame Lab</title><style>{CSS}</style></head><body>
<h1>Wi-Fi Frame Lab</h1>
<p class="mut">Network: <b>{h(net['ssid'] or '&lt;hidden&gt;')}</b> &middot; {h(net['auth'] or 'Open')} &middot; {n}-byte beacon rebuilt from your scan data (same structure as the real thing; the timestamp and rate lists are typical values).</p>

<h2>1. How does the PC know a message is coming? The preamble</h2>
<div class="card">Your idea is right, but the real preamble is <b>not</b> 1010. Before every frame the radio sends a fixed, known waveform. The receiver never stops listening: it keeps comparing the incoming signal with that known pattern (and with a delayed copy of itself), and when they line up, it says "a frame is starting now".
<div class="tl"><div style="background:#4f8df7;flex:8">Short training (8 µs)<br>10 identical repeats</div><div style="background:#18a999;flex:8">Long training (8 µs)<br>channel measurement</div><div style="background:#f08a24;flex:4">SIGNAL (4 µs)<br>speed + length</div><div style="background:#8e98a8;flex:20">DATA: your {n} bytes (frame below)</div></div>
<ul><li><b>Short training:</b> the repeats are easy to spot, so the PC detects the frame, sets its amplifier gain, and gets a rough frequency match.</li>
<li><b>Long training:</b> the PC measures how the air and walls distorted the wave, so it can undo it.</li>
<li><b>SIGNAL:</b> tells the receiver which modulation speed is used and how long the frame is.</li>
<li>Older 802.11b used 128 sync bits plus a 16-bit start marker (<span class="mono">0xF3A0</span>), closer to your 1010 idea.</li></ul>
Airtime of this beacon: about <b>{air6} µs</b> at 6 Mbps, or <b>{air1} µs</b> at 1 Mbps. A beacon goes out roughly 10 times per second.</div>

<h2>2. The frame, byte by byte</h2>
<p class="mut">Hover over a byte or a table row to highlight its field.</p><div class="card">{legend}</div>
<div class="card hex">{hexgrid(frame, fields)}</div>
<div class="card" style="overflow-x:auto"><table><tr><th>Offset</th><th>Bytes</th><th>Field</th><th>Value</th><th>Meaning</th></tr>{trs}</table></div>
<p>Checksum check on this frame: <span class="{'good' if fcs_ok else 'bad'}">{'valid' if fcs_ok else 'INVALID'}</span>.
{"" if secured else "<b>This network is open</b>: no security element, and no handshake happens. Everything after the connection is readable by anyone in range."}</p>

<h2>3. From bytes to bits on the air</h2>
<div class="card">Bytes are sent <b>least-significant bit first</b>. The first bytes of your beacon:
<table><tr><th>Byte</th><th>As written</th><th>As sent (first to last)</th></tr>
{"".join(f'<tr><td class="mono">0x{frame[i]:02x}</td><td class="mono">{frame[i]:08b}</td><td class="mono"><b>{format(frame[i], "08b")[::-1]}</b></td></tr>' for i in range(6))}</table>
Then the radio scrambles the bits, adds error-correcting redundancy, groups them into symbols (BPSK, QPSK or QAM, like your ASK/FSK but with phase and amplitude together), spreads them over 52 sub-carriers (OFDM), and converts that into the wave your antenna radiates. That is the chain your pipeline viewer simplified.</div>

<h2>4. What is NOT in this frame: the key</h2>
<div class="card">The <b>SSID</b> is public text. The security element only lists <i>which</i> methods the router accepts. <b>The password is not here, and it is never transmitted by anyone</b>, not even later. The next section shows what is exchanged instead.</div>

<h2>5. The connection handshake (WPA2 four-way, simulated)</h2>
<p class="mut">Before this, the PC and router swap a few plain frames: probe request/response, authentication, association. Then the handshake proves both know the password without sending it. The password used below is the demo one: <b class="mono">{h(password)}</b>.</p>
<div class="card">{ladder(hs, net['ssid'])}</div>{cards}
<div class="card"><b>Computed separately by each side. Never on the air:</b>
<table><tr><td>PMK (from password + network name)</td><td class="mono" style="word-break:break-all">{hexs(hs['pmk'])}</td></tr>
<tr><td>KCK: signs messages (makes the MIC)</td><td class="mono">{hexs(hs['kck'])}</td></tr>
<tr><td>KEK: encrypts the group key</td><td class="mono">{hexs(hs['kek'])}</td></tr>
<tr><td>TK: encrypts your data from now on</td><td class="mono">{hexs(hs['tk'])}</td></tr></table>
They are derived from: password, SSID, both MAC addresses and both random numbers. An eavesdropper sees the random numbers and the MIC, but cannot produce the keys without the password.</div>
<div class="card"><b>What if the PC types the wrong password?</b><br>MIC the PC would send (wrong password): <span class="mono">{hexs(hs['bad_mic'])}</span><br>MIC the router expects: <span class="mono">{hexs(hs['mics'][1])}</span><br>
<span class="{'bad' if wrong else 'good'}">{'They differ: the router drops the connection. That is the whole "wrong password" check.' if wrong else 'They match?!'}</span></div>
<p class="mut">WPA3 replaces this handshake with SAE, which is designed so that even a recorded handshake does not let anyone test password guesses offline. Weak passwords are the real weakness of WPA2: use a long passphrase.</p>

<h2>6. How to see the real thing</h2>
<div class="card"><ul><li><b>Windows:</b> <span class="mono">netsh wlan show networks mode=bssid</span> shows these fields already decoded (that is what this page was built from).</li>
<li><b>Real frames:</b> Kali Linux with a USB adapter that supports monitor mode, then Wireshark with the filter <span class="mono">wlan.fc.type_subtype == 0x08</span> (beacons) or <span class="mono">eapol</span> (handshakes). Only capture on networks you own or have permission to test.</li></ul></div>
<script>{JS}</script></body></html>"""
    return html_out


def selftest():
    net = choose_network(True)
    frame, bssid = build_beacon(net)
    fields, ok = parse_beacon(frame)
    assert ok and sum(f["ln"] for f in fields) == len(frame)
    assert hashlib.pbkdf2_hmac("sha1", b"password", b"IEEE", 4096, 32).hex() == \
        "f42c6fc52df0ebef9ebb4b90b38a5f902e83fe1b135a70e23aed762e9710a12e"
    print("selftest ok:", len(frame), "bytes,", len(fields), "fields")
    open("/tmp/beacon.bin", "wb").write(frame)


if __name__ == "__main__":
    ap = argparse.ArgumentParser()
    ap.add_argument("--demo", action="store_true")
    ap.add_argument("--password", default="demo-password-123")
    ap.add_argument("--out", default="wifi_frame_lab.html")
    ap.add_argument("--no-open", action="store_true")
    ap.add_argument("--selftest", action="store_true")
    a = ap.parse_args()
    if a.selftest:
        selftest()
        sys.exit()
    net = choose_network(a.demo)
    frame, bssid = build_beacon(net)
    fields, ok = parse_beacon(frame)
    page = render(net, frame, fields, ok, handshake(net, bssid, a.password), a.password)
    out = Path(a.out).resolve()
    out.write_text(page, encoding="utf-8")
    print("Report written:", out)
    if not a.no_open:
        webbrowser.open(out.as_uri())