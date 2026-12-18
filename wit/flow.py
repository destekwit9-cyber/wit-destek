#!/usr/bin/env python3
"""WIT internet kullanim raporu.

FortiGate'in NetFlow ile gonderdigi kayitlari (nfcapd, /var/lib/wit-flow)
nfdump ile okuyup /var/lib/wit-report/trafik.html sayfasini uretir.
Cihaz isimleri ve hat hizlari: /etc/wit-report/cihazlar.conf
"""
import datetime as dt
import html
import ipaddress
import json
import os
import socket
import subprocess
import sys as _sys
_sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
try:
    from nav import header as nav_header
except Exception:  # nav.py yoksa eski basit baslik
    nav_header = None

FLOW_DIR = "/var/lib/wit-flow"
OUT_DIR = "/var/lib/wit-report"
CONF = "/etc/wit-report/cihazlar.conf"
CACHE = os.path.join(OUT_DIR, "flow-cache.json")
NOW = dt.datetime.now().replace(second=0, microsecond=0)

# Hangi ic ag hangi hattan cikiyor
import wsite  # noqa: E402
LINES = wsite.LINES
PRIVATE = ["10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16", "100.64.0.0/10", "169.254.0.0/16",
           "224.0.0.0/4", "255.255.255.255/32"]
LAN_NETS = [n for v in LINES.values() for n in v]
KNOWN = [  # kaba hedef isimleri (ters DNS yoksa)
    ("142.250.0.0/15", "Google"), ("172.217.0.0/16", "Google"), ("216.58.192.0/19", "Google"),
    ("172.253.0.0/16", "Google"), ("74.125.0.0/16", "Google"), ("209.85.128.0/17", "Google"),
    ("108.177.0.0/17", "Google"), ("173.194.0.0/16", "Google"), ("34.64.0.0/10", "Google Cloud"),
    ("35.184.0.0/13", "Google Cloud"), ("157.240.0.0/16", "Meta (Facebook/Instagram/WhatsApp)"),
    ("31.13.24.0/21", "Meta"), ("31.13.64.0/18", "Meta"), ("13.64.0.0/11", "Microsoft"),
    ("20.0.0.0/8", "Microsoft"), ("40.64.0.0/10", "Microsoft"), ("52.96.0.0/12", "Microsoft 365"),
    ("17.0.0.0/8", "Apple"), ("104.16.0.0/12", "Cloudflare"), ("162.158.0.0/15", "Cloudflare"),
    ("23.32.0.0/11", "Akamai"), ("2.16.0.0/13", "Akamai"), ("3.0.0.0/9", "Amazon AWS"),
    ("52.0.0.0/10", "Amazon AWS"), ("54.64.0.0/11", "Amazon AWS"), ("185.60.216.0/22", "Meta"),
]


def nets(lst):
    return [ipaddress.ip_network(x) for x in lst]


P_NETS, L_NETS = nets(PRIVATE), nets(LAN_NETS)
LINE_NETS = {k: nets(v) for k, v in LINES.items()}
K_NETS = [(ipaddress.ip_network(a), b) for a, b in KNOWN]


def esc(x):
    return html.escape(str(x if x is not None else ""))


def is_private(ip):
    try:
        a = ipaddress.ip_address(ip)
    except ValueError:
        return True
    return any(a in n for n in P_NETS)


def line_of(ip):
    try:
        a = ipaddress.ip_address(ip)
    except ValueError:
        return None
    for k, ns in LINE_NETS.items():
        if any(a in n for n in ns):
            return k
    return None


# ------------------------------------------------------------------ ayarlar
def load_conf():
    names, speeds = {}, {}
    try:
        for raw in open(CONF, encoding="utf-8"):
            line = raw.split("#", 1)[0].strip()
            if "=" not in line:
                continue
            k, v = [x.strip() for x in line.split("=", 1)]
            if k.lower().startswith("hat:"):
                # hat:Türk Telekom = 100/10  (indirme/yukleme Mbps)
                try:
                    d, u = v.split("/")
                    speeds[k[4:].strip()] = (float(d), float(u))
                except Exception:
                    pass
            else:
                names[k] = v
    except FileNotFoundError:
        pass
    return names, speeds


# ------------------------------------------------------------------ nfdump
def tw(a, b):
    f = "%Y/%m/%d.%H:%M:%S"
    return "%s-%s" % (a.strftime(f), b.strftime(f))


def nfdump(start, end, agg, filt, fields="%sa;%da;%ibyt;%obyt"):
    cmd = ["nfdump", "-R", FLOW_DIR, "-t", tw(start, end), "-q", "-N", "-o", "fmt:" + fields]
    if agg:
        cmd[1:1] = ["-a", "-A", agg]
    cmd.append(filt)
    try:
        out = subprocess.run(cmd, capture_output=True, text=True, timeout=120).stdout
    except Exception:
        return []
    if agg in ("srcip", "dstip") and "Can not use print format" in out:
        return nfdump_agg_default(start, end, agg, filt)
    rows = []
    for line in out.splitlines():
        parts = [p.strip() for p in line.split(";")]
        if len(parts) < 4 or not parts[2].replace(".", "").isdigit():
            continue
        try:
            rows.append((parts[0], parts[1], int(float(parts[2])), int(float(parts[3] or 0))))
        except ValueError:
            pass
    return rows


def nfdump_agg_default(start, end, agg, filt):
    """nfdump 1.7.5+: toplamada ozel bicim yok; varsayilan cikti '%ts %td <ip> %pkt %byt %bps %bpp %fl'."""
    cmd = ["nfdump", "-R", FLOW_DIR, "-t", tw(start, end), "-q", "-N", "-A", agg, filt]
    try:
        out = subprocess.run(cmd, capture_output=True, text=True, timeout=120).stdout
    except Exception:
        return []
    rows = []
    for line in out.splitlines():
        t = line.split()
        if len(t) < 9:
            continue
        try:
            ip, byt = t[3], int(float(t[5]))
            ipaddress.ip_address(ip)
        except ValueError:
            continue
        rows.append((ip, ip, byt, 0))
    return rows

# ozel olmayan ama bize ait ic aglar (ornek: kamera agi 11.11.11.0/24) da "internet" sayilmasin
PRIVATE = PRIVATE + [n for n in LAN_NETS if not ipaddress.ip_network(n, strict=False).is_private and n not in PRIVATE]


def lan_filter(side):
    nets_ = " or ".join("%s net %s" % (side, n) for n in LAN_NETS)
    other = "dst" if side == "src" else "src"
    priv = " or ".join("%s net %s" % (other, n) for n in PRIVATE)
    return "(%s) and not (%s)" % (nets_, priv)


def usage(start, end):
    """cihaz -> [upload_bytes, download_bytes]"""
    use = {}
    up_rows = nfdump(start, end, "srcip", lan_filter("src"))
    # FortiGate NetFlow tek yonlu; nfdump %obyt alanina ibyt ile ayni degeri
    # yazabiliyor (indirme=yukleme hatasi). Indirmeyi her zaman ayri sorguyla say.
    bidir = False
    for sa, _da, ib, ob in up_rows:
        u = use.setdefault(sa, [0, 0])
        u[0] += ib
        if bidir:
            u[1] += ob
    if not bidir:
        for _sa, da, ib, _ob in nfdump(start, end, "dstip", lan_filter("dst")):
            use.setdefault(da, [0, 0])[1] += ib
    return use, bidir


def per_line(use):
    tot = {k: [0, 0] for k in LINES}
    for ip, (u, d) in use.items():
        ln = line_of(ip)
        if ln:
            tot[ln][0] += u
            tot[ln][1] += d
    return tot


def top_dest(ip, start, end, bidir, n=6):
    res = {}
    for _sa, da, ib, ob in nfdump(start, end, "dstip", "src host %s and not (%s)" % (
            ip, " or ".join("dst net " + x for x in PRIVATE))):
        r = res.setdefault(da, [0, 0])
        r[0] += ib
        if bidir:
            r[1] += ob
    if not bidir:
        for sa, _da, ib, _ob in nfdump(start, end, "srcip", "dst host %s and not (%s)" % (
                ip, " or ".join("src net " + x for x in PRIVATE))):
            res.setdefault(sa, [0, 0])[1] += ib
    return sorted(res.items(), key=lambda kv: -(kv[1][0] + kv[1][1]))[:n]


# ------------------------------------------------------------------ isimler
_dns = {}


ASN_FILE = "/opt/wit-report/ip2asn-v4-u32.tsv"
ASN_URL = "https://iptoasn.com/data/ip2asn-v4-u32.tsv.gz"
ASN_NICE = [  # AS kisaltmasi -> anlasilir sirket adi
    ("GOOGLE", "Google"), ("AMAZON", "Amazon AWS"), ("APPLE", "Apple"), ("FACEBOOK", "Meta (Facebook/Instagram/WhatsApp)"),
    ("MICROSOFT", "Microsoft"), ("AKAMAI", "Akamai (içerik dağıtımı)"), ("CLOUDFLARE", "Cloudflare"),
    ("NETFLIX", "Netflix"), ("FASTLY", "Fastly (içerik dağıtımı)"), ("EDGECAST", "Edgio (içerik dağıtımı)"),
    ("TWITTER", "X (Twitter)"), ("BYTEDANCE", "TikTok"), ("TIKTOK", "TikTok"), ("VALVE", "Steam"),
    ("DROPBOX", "Dropbox"), ("ZOOM", "Zoom"), ("TTNET", "Türk Telekom"), ("TURKCELL", "Turkcell"),
    ("VODAFONE", "Vodafone"), ("TURKNET", "TurkNet"), ("SUPERONLINE", "Superonline"), ("HETZNER", "Hetzner"),
    ("OVH", "OVH"), ("DIGITALOCEAN", "DigitalOcean"), ("ORACLE", "Oracle Cloud"), ("YANDEX", "Yandex"),
    ("TELEGRAM", "Telegram"), ("SPOTIFY", "Spotify"), ("WHATSAPP", "WhatsApp"), ("LINKEDIN", "LinkedIn"),
]
_asn = None


def asn_db():
    """ip2asn verisini yukler; 35 gunden eskiyse (gunde bir deneme) yeniler."""
    global _asn
    if _asn is not None:
        return _asn
    try:
        age = dt.datetime.now().timestamp() - os.path.getmtime(ASN_FILE)
    except OSError:
        age = 10 ** 9
    flag = os.path.join(OUT_DIR, ".asn-deneme")
    if age > 35 * 86400 and not (os.path.exists(flag) and dt.datetime.now().timestamp() - os.path.getmtime(flag) < 86400):
        open(flag, "w").close()
        try:
            import gzip
            import urllib.request
            with urllib.request.urlopen(urllib.request.Request(ASN_URL, headers={"User-Agent": "Mozilla/5.0"}), timeout=60) as r:
                data = gzip.decompress(r.read())
            with open(ASN_FILE + ".tmp", "wb") as f:
                f.write(data)
            os.replace(ASN_FILE + ".tmp", ASN_FILE)
        except Exception:
            pass
    starts, ends, names = [], [], []
    try:
        for line in open(ASN_FILE, encoding="utf-8", errors="replace"):
            p = line.rstrip("\n").split("\t")
            if len(p) < 5 or p[2] == "0":
                continue
            starts.append(int(p[0]))
            ends.append(int(p[1]))
            names.append(p[4])
    except OSError:
        pass
    _asn = (starts, ends, names)
    return _asn


def company(ip):
    import bisect
    starts, ends, names = asn_db()
    if not starts:
        return ""
    try:
        v = int(ipaddress.ip_address(ip))
    except ValueError:
        return ""
    i = bisect.bisect_right(starts, v) - 1
    if i < 0 or v > ends[i]:
        return ""
    raw = names[i]
    up = raw.upper()
    for key, nice in ASN_NICE:
        if key in up:
            return nice
    return raw.split(" - ")[-1].strip()[:40]


def rdns(ip, cache):
    k = "r:" + ip
    if k not in cache:
        try:
            socket.setdefaulttimeout(1.5)
            cache[k] = socket.gethostbyaddr(ip)[0]
        except Exception:
            cache[k] = ""
    return cache[k]


def dest_name(ip, cache):
    if ip in cache:
        return cache[ip]
    name = company(ip)
    if not name:
        try:
            a = ipaddress.ip_address(ip)
            for n, lbl in K_NETS:
                if a in n:
                    name = lbl
                    break
        except ValueError:
            pass
    if not name:
        try:
            socket.setdefaulttimeout(1.5)
            h = socket.gethostbyaddr(ip)[0]
            parts = h.split(".")
            name = ".".join(parts[-3:]) if len(parts) > 2 else h
        except Exception:
            name = ""
    cache[ip] = name
    return name


# ------------------------------------------------------------------ yardimci
def fmt_b(b):
    for u, s in (("GB", 1e9), ("MB", 1e6), ("KB", 1e3)):
        if b >= s:
            return "%.1f %s" % (b / s, u)
    return "%d B" % b


def mbps(b, seconds):
    return b * 8 / seconds / 1e6 if seconds else 0


def speed_section():
    """wit-speed'in olctugu hat hizlari (speed.json)."""
    try:
        rows = json.load(open(os.path.join(OUT_DIR, "speed.json")))
    except Exception:
        return ""
    if not rows:
        return ""
    out = ['<h2 id="hiz">Hat hız testi (sağlayıcının verdiği gerçek hız)</h2>'
           '<div class="grid2">']
    for line in sorted({r["hat"] for r in rows}):
        allr = [r for r in rows if r["hat"] == line]
        rs = [r for r in allr if not r.get("hata")][-48:]
        err = allr[-1] if allr and allr[-1].get("hata") else None
        if not rs:
            out.append('<div class="card"><b>%s</b> <span class="mut">henüz başarılı ölçüm yok</span>%s</div>' % (
                esc(line), ('<p class="warn">Son deneme başarısız: %s</p>' % esc(err["hata"])) if err else ""))
            continue
        labels = [r["t"][5:16].replace("T", " ") for r in rs]
        dn = [r.get("down", 0) for r in rs]
        up = [r.get("up", 0) for r in rs]
        last = rs[-1]
        out.append('<div class="card"><b>%s</b> <span class="mut">son ölçüm %s: ↓%.1f ↑%.1f Mbps, ping %.0f ms</span>'
                   % (esc(line), esc(labels[-1]), last.get("down", 0), last.get("up", 0), last.get("ping", 0)))
        if err:
            out.append('<p class="mut" style="color:#b3261e">%s ölçümü yapılamadı: %s</p>' % (esc(err["t"][11:16]), esc(err["hata"])))
        out.append(svg_lines(labels, [dn, up], ["#5b8def", "#f5a300"], ["İndirme", "Yükleme"], h=160))
        out.append('<p class="mut">Ölçüm anında hat başkası tarafından doluysa sonuç düşük çıkar; o saatteki kullanım için yukarıdaki grafiğe bakın.</p></div>')
    out.append("</div>")
    return "".join(out)


def svg_lines(labels, series, colors, names, h=200, cap=None, unit="Mbps"):
    w = 860
    n = len(labels)
    mx = max([max(s) for s in series if s] + [cap or 0, 0.1])
    out = ['<svg viewBox="0 0 %d %d" class="chart">' % (w, h + 46)]
    for i in range(5):
        y = 10 + (h - 10) * i / 4
        v = mx * (4 - i) / 4
        out.append('<line x1="44" x2="%d" y1="%.1f" y2="%.1f" class="grid"/><text x="40" y="%.1f" class="ax" text-anchor="end">%.0f</text>' % (w, y, y, y + 4, v))
    if cap:
        y = 10 + (h - 10) * (1 - cap / mx)
        out.append('<line x1="44" x2="%d" y1="%.1f" y2="%.1f" stroke="#cf222e" stroke-dasharray="5 4"/><text x="%d" y="%.1f" class="ax" fill="#cf222e" text-anchor="end">hat kapasitesi %.0f %s</text>' % (w, y, y, w - 4, y - 4, cap, unit))
    step = (w - 50) / max(n - 1, 1)
    for s, c, nm in zip(series, colors, names):
        pts = " ".join("%.1f,%.1f" % (46 + i * step, 10 + (h - 10) * (1 - v / mx)) for i, v in enumerate(s))
        out.append('<polyline points="%s" fill="none" stroke="%s" stroke-width="2.2"/>' % (pts, c))
        for i, v in enumerate(s):
            out.append('<circle cx="%.1f" cy="%.1f" r="6" fill="transparent"><title>%s %s: %.1f %s</title></circle>' % (46 + i * step, 10 + (h - 10) * (1 - v / mx), labels[i], nm, v, unit))
    for i, l in enumerate(labels):
        if i % 4 == 0 or i == n - 1:
            out.append('<text x="%.1f" y="%d" class="ax" text-anchor="middle">%s</text>' % (46 + i * step, h + 18, l))
    lx = 50
    for c, nm in zip(colors, names):
        out.append('<rect x="%d" y="%d" width="14" height="4" fill="%s"/><text x="%d" y="%d" class="ax">%s</text>' % (lx, h + 32, c, lx + 18, h + 37, esc(nm)))
        lx += 30 + 7 * len(nm)
    out.append("</svg>")
    return "".join(out)


# ------------------------------------------------------------------ ana
def company_totals(start, end):
    """Tum ag icin sirket bazinda indirme/yukleme."""
    res = {}
    dns = {}
    for _sa, da, ib, _ob in nfdump(start, end, "dstip", lan_filter("src")):
        res.setdefault(company(da) or "bilinmiyor", [0, 0])[0] += ib
    for sa, _da, ib, _ob in nfdump(start, end, "srcip", lan_filter("dst")):
        res.setdefault(company(sa) or "bilinmiyor", [0, 0])[1] += ib
    return sorted(res.items(), key=lambda kv: -(kv[1][0] + kv[1][1]))


def _filt(side, nets_):
    other = "dst" if side == "src" else "src"
    own = " or ".join("%s net %s" % (side, n) for n in nets_)
    priv = " or ".join("%s net %s" % (other, n) for n in PRIVATE)
    return "(%s) and not (%s)" % (own, priv)


def _page_start(head, title, active, note=None):
    p = [head.replace("WIT – İnternet Kullanımı", "WIT – " + title)]
    if nav_header:
        p.append((nav_header(active, NOW.strftime("%d.%m.%Y %H:%M"), note) if note else
                  nav_header(active, NOW.strftime("%d.%m.%Y %H:%M"))) + "<main>")
    else:
        p.append("<main>")
    return p


def _write(name, p):
    tmp = os.path.join(OUT_DIR, "." + name + ".tmp")
    with open(tmp, "w", encoding="utf-8") as f:
        f.write("".join(p))
    os.replace(tmp, os.path.join(OUT_DIR, name))


def cam_page(head, names, tables, dns):
    """Kamera aglarinin trafigi (site.conf: kamera = ...)."""
    cams = [ipaddress.ip_network(n, strict=False) for n in wsite.KAMERA]

    def incam(ip):
        try:
            a = ipaddress.ip_address(ip)
        except ValueError:
            return False
        return any(a in n for n in cams)

    p = _page_start(head, "Kameralar", "kameralar.html")
    js_nets = json.dumps([[int(n.network_address), int(n.netmask)] for n in cams])
    p.append('<h2>Şu an (canlı)</h2><div class="card"><p class="mut" id="kdurum" style="margin-top:0">Yükleniyor…</p>'
             '<table><thead><tr><th>Kamera</th><th class="n">İndirme</th><th class="n">Yükleme</th><th>Şu an en çok konuştuğu</th></tr></thead>'
             '<tbody id="kliste"></tbody></table></div>')
    p.append("""<script>
var KN=%s;function ipn(s){var a=s.split('.');return ((+a[0]<<24)>>>0)+(+a[1]<<16)+(+a[2]<<8)+(+a[3]);}
function kam(ip){var v=ipn(ip);return KN.some(function(n){return ((v&n[1])>>>0)===n[0];});}
function e(s){return String(s).replace(/[&<>"]/g,function(c){return{"&":"&amp;","<":"&lt;",">":"&gt;",'"':"&quot;"}[c]})}
function m(v){return v>=10?v.toFixed(0):v.toFixed(1)}
function kyukle(){fetch("canli.json?"+Date.now()).then(function(r){return r.json()}).then(function(d){
 var l=(d.cihazlar||[]).filter(function(c){return kam(c.ip)}),td=0,tu=0,t="";
 l.forEach(function(c){td+=c.down;tu+=c.up;t+='<tr><td><b>'+e(c.ad)+'</b><br><span class="mut">'+e(c.ip)+'</span></td><td class="n">'+m(c.down)+' Mbps</td><td class="n">'+m(c.up)+' Mbps</td><td class="mut">'+
  (c.hedef||[]).map(function(x){return e(x.ad)+' ↓'+m(x.down)+' ↑'+m(x.up)}).join('<br>')+'</td></tr>';});
 document.getElementById("kliste").innerHTML=t||'<tr><td colspan="4" class="mut">Şu an internete veri gönderen/alan kamera yok.</td></tr>';
 document.getElementById("kdurum").innerHTML=(Date.now()/1000-d.t<40?'● Canlı · '+e(d.saat):'⏳ Ölçüm başlatılıyor…')+' — kameraların toplamı: ↓'+m(td)+' Mbps ↑'+m(tu)+' Mbps';
}).catch(function(){document.getElementById("kdurum").textContent="Canlı veri alınamadı.";});}
kyukle();setInterval(kyukle,5000);
</script>""" % js_nets)

    p.append('<h2>Toplam</h2><div class="grid2">')
    for title, st, use in tables:
        cu = {ip: v for ip, v in use.items() if incam(ip)}
        u = sum(v[0] for v in cu.values())
        d = sum(v[1] for v in cu.values())
        p.append('<div class="card"><b>%s</b><div style="font-size:22px;font-weight:800;margin-top:6px">↑ %s yükleme · ↓ %s indirme</div>'
                 '<span class="mut">%d kamera internete veri gönderdi/aldı</span></div>' % (esc(title), fmt_b(u), fmt_b(d), len(cu)))
    p.append("</div>")

    today = dict(tables[0][2]) if tables else {}
    rows = sorted(((ip, v) for ip, v in today.items() if incam(ip)), key=lambda kv: -(kv[1][0] + kv[1][1]))
    p.append('<h2>Kamera kamera (bugün)</h2><div class="card"><table><tr><th>Kamera</th><th class="n">Yükleme</th><th class="n">İndirme</th></tr>')
    for ip, (u, d) in rows[:60]:
        p.append('<tr><td><b>%s</b> <span class="mut">%s</span></td><td class="n">%s</td><td class="n">%s</td></tr>'
                 % (esc(names.get(ip, ip)), esc(ip if ip in names else ""), fmt_b(u), fmt_b(d)))
    if not rows:
        p.append('<tr><td colspan="3" class="mut">Bugün kameralardan internete trafik yok.</td></tr>')
    p.append("</table></div>")

    st = NOW.replace(hour=0, minute=0)
    res = {}
    for _sa, da, ib, _ob in nfdump(st, NOW, "dstip", _filt("src", wsite.KAMERA)):
        res.setdefault(company(da) or da, [0, 0])[0] += ib
    for sa, _da, ib, _ob in nfdump(st, NOW, "srcip", _filt("dst", wsite.KAMERA)):
        res.setdefault(company(sa) or sa, [0, 0])[1] += ib
    p.append('<h2>Kameralar nereye veri gönderiyor? (bugün)</h2><div class="card"><table><tr><th>Hedef</th><th class="n">Yükleme</th><th class="n">İndirme</th></tr>')
    for co, (u, d) in sorted(res.items(), key=lambda kv: -(kv[1][0] + kv[1][1]))[:15]:
        p.append('<tr><td>%s</td><td class="n">%s</td><td class="n">%s</td></tr>' % (esc(co), fmt_b(u), fmt_b(d)))
    if not res:
        p.append('<tr><td colspan="3" class="mut">Veri yok.</td></tr>')
    p.append('</table><p class="mut">Kameralar normalde görüntüyü sadece içerideki kayıt cihazına (NVR) gönderir. İnternete yüksek '
             '<b>yükleme</b> genelde bulut kaydı ya da telefondan canlı izleme demektir; bilinmeyen bir hedef görürseniz inceleyin.</p></div>')
    p.append('<p class="mut">Kamera ağları: %s</p></main></body></html>' % esc(", ".join(wsite.KAMERA)))
    _write("kameralar.html", p)


def destek_page(head):
    """Musteri kurulumunda 'Uzak destek' sekmesi: WIT Destek indirme."""
    base = "https://github.com/destekwit9-cyber/wit-destek/releases/latest/download/"
    p = _page_start(head, "Uzak destek", "index.html", "WIT Teknik Destek")
    p.append('<div class="card"><h2 style="margin-top:0">WIT Destek ile uzaktan yardım alın</h2>'
             '<p>Programı indirip açın, ekranda çıkan <b>ID</b> ve <b>şifreyi</b> WIT teknisyenine söyleyin. '
             'Kurulum gerekmez; bağlantıyı yalnızca siz onaylarsınız.</p><div style="display:flex;gap:10px;flex-wrap:wrap;margin:14px 0">')
    for f, ad in (("WIT-Destek-windows-x86_64.exe", "Windows"), ("WIT-Destek-macos-aarch64.dmg", "Mac (Apple M)"),
                  ("WIT-Destek-macos-x86_64.dmg", "Mac (Intel)"), ("WIT-Destek-windows-aarch64.exe", "Windows ARM")):
        p.append('<a href="%s%s" style="background:#f5c400;color:#202124;padding:10px 18px;border-radius:999px;font-weight:700;text-decoration:none">⬇ %s</a>' % (base, f, ad))
    p.append('</div><p class="mut">WIT Teknik Destek · +90 212 270 20 52 · info@wit.com.tr · '
             '<a href="https://www.wit.com.tr/uzak-destek.html">www.wit.com.tr/uzak-destek</a></p></div></main></body></html>')
    _write("destek.html", p)


def conn_page(head, names, today_use, bidir, dns):
    p = [head.replace("WIT – İnternet Kullanımı", "WIT – Kim nereye bağlanıyor")]
    if nav_header:
        p.append(nav_header("baglantilar.html", NOW.strftime("%d.%m.%Y %H:%M")) + "<main>")
    else:
        p.append("<main>")
    st = NOW.replace(hour=0, minute=0)

    p.append('<h2>Şirketlere göre toplam (bütün ofis)</h2><div class="grid2">')
    for title, start in (("Bugün", st), ("Son 7 gün", NOW - dt.timedelta(days=7))):
        rows = company_totals(start, NOW)
        tot = sum(u + d for _, (u, d) in rows) or 1
        p.append('<div class="card"><b>%s</b><table><tr><th>Şirket</th><th class="n">İndirme</th><th class="n">Yükleme</th><th>Pay</th></tr>' % title)
        for co, (u, d) in rows[:12]:
            pct = 100.0 * (u + d) / tot
            p.append('<tr><td>%s</td><td class="n">%s</td><td class="n">%s</td><td><span class="bar" style="width:%dpx"></span> %%%.0f</td></tr>'
                     % (esc(co), fmt_b(d), fmt_b(u), max(2, int(pct * 1.2)), pct))
        if not rows:
            p.append('<tr><td colspan=4 class="mut">Veri yok.</td></tr>')
        p.append("</table></div>")
    p.append("</div>")

    p.append('<h2>Cihaz cihaz: bugün nereye bağlandı?</h2><div class="card"><p class="mut" style="margin-top:0">Cihazın adına tıklayın. '
             'Sarı satırlar şirket toplamı, altındakiler tek tek adresler. Bir şirkete büyük <b>yükleme</b> genelde fotoğraf/video yedeği veya bulut eşitlemesidir.</p>')
    for k, (ip, (u, d)) in enumerate(sorted(today_use.items(), key=lambda kv: -(kv[1][0] + kv[1][1]))[:15]):
        dests_all = top_dest(ip, st, NOW, bidir, n=200)
        byco = {}
        for dip, (du, dd) in dests_all:
            c = byco.setdefault(dest_name(dip, dns) or "bilinmiyor", [0, 0])
            c[0] += du
            c[1] += dd
        p.append('<details%s><summary><b>%s</b> %s – %s indirme, %s yükleme</summary><table><tr><th>Hedef</th><th>Adres</th><th class="n">İndirme</th><th class="n">Yükleme</th></tr>'
                 % (" open" if k == 0 else "", esc(names.get(ip, ip)), esc("(" + ip + ")" if ip in names else ""), fmt_b(d), fmt_b(u)))
        for co, (cu, cd) in sorted(byco.items(), key=lambda kv: -(kv[1][0] + kv[1][1]))[:8]:
            p.append('<tr class="co"><td><b>%s</b></td><td class="mut">şirket toplamı</td><td class="n"><b>%s</b></td><td class="n"><b>%s</b></td></tr>' % (esc(co), fmt_b(cd), fmt_b(cu)))
        for dip, (du, dd) in dests_all[:10]:
            rn = rdns(dip, dns)
            p.append('<tr><td>%s</td><td class="mut">%s%s</td><td class="n">%s</td><td class="n">%s</td></tr>' % (
                esc(dest_name(dip, dns) or "bilinmiyor"), esc(dip), esc(" · " + rn) if rn else "", fmt_b(dd), fmt_b(du)))
        p.append("</table></details>")
    if not today_use:
        p.append('<p class="mut">Bugün için veri yok.</p>')
    p.append("</div>")
    p.append('<p class="mut">Şirket adları IP adresinin sahibinden (iptoasn.com listesi) bulunur; aynı şirketin farklı hizmetleri '
             '(ör. Google Fotoğraflar ve YouTube) ayrılamaz. Sayfa içerikleri ve ziyaret edilen adresler kaydedilmez.</p></main></body></html>')
    tmp = os.path.join(OUT_DIR, ".baglantilar.tmp")
    with open(tmp, "w", encoding="utf-8") as f:
        f.write("".join(p))
    os.replace(tmp, os.path.join(OUT_DIR, "baglantilar.html"))


def main():
    os.makedirs(OUT_DIR, exist_ok=True)
    names, speeds = load_conf()
    try:  # FortiGate DHCP isimleri (wit-fgt yazar); cihazlar.conf'taki isimler onceliklidir
        for ip, hn in json.load(open(os.path.join(OUT_DIR, "dhcp.json"))).items():
            names.setdefault(ip, hn)
    except Exception:
        pass
    try:
        cache = json.load(open(CACHE))
    except Exception:
        cache = {}
    hourly = cache.get("hourly", {})
    dns = cache.get("dns2", {})

    have_data = os.path.isdir(FLOW_DIR) and any(f.startswith("nfcapd.") and not f.endswith("current")
                                                for _r, _d, fs in os.walk(FLOW_DIR) for f in fs)

    # saatlik seriler (son 48 saat), gecmis saatler onbellekte
    hours = [NOW.replace(minute=0) - dt.timedelta(hours=i) for i in range(47, -1, -1)]
    bidir_any = False
    for hstart in hours:
        key = hstart.strftime("%Y-%m-%d %H")
        if key in hourly and hstart < NOW.replace(minute=0) - dt.timedelta(hours=1):
            continue
        if not have_data:
            continue
        use, bd = usage(hstart, hstart + dt.timedelta(hours=1))
        bidir_any |= bd
        pl = per_line(use)
        top = sorted(use.items(), key=lambda kv: -(kv[1][0] + kv[1][1]))[:5]
        hourly[key] = {"line": pl, "top": top}
    keep = {h.strftime("%Y-%m-%d %H") for h in hours} | {k for k in hourly if k >= (NOW - dt.timedelta(days=60)).strftime("%Y-%m-%d %H")}
    hourly = {k: v for k, v in hourly.items() if k in keep}

    periods = [
        ("Bugün", NOW.replace(hour=0, minute=0)),
        ("Son 7 gün", NOW - dt.timedelta(days=7)),
        ("Son 30 gün", NOW - dt.timedelta(days=30)),
    ]
    tables = []
    today_use = {}
    bidir = bidir_any
    if have_data:
        for title, st in periods:
            use, bd = usage(st, NOW)
            bidir |= bd
            if title == "Bugün":
                today_use = use
            tables.append((title, st, use))

    # ---- sayfa
    head = """<!DOCTYPE html><html lang="tr"><head><meta charset="utf-8">
<meta name="viewport" content="width=device-width,initial-scale=1"><meta http-equiv="refresh" content="300">
<title>WIT – İnternet Kullanımı</title><style>
:root{--bg:#f4f5f7;--card:#fff;--ink:#202124;--mut:#6b6f76;--line:#e3e5e8;--y:#f5c400}
@media(prefers-color-scheme:dark){:root{--bg:#141517;--card:#1e1f22;--ink:#e8e9eb;--mut:#9a9da3;--line:#2c2e32}}
*{box-sizing:border-box}body{margin:0;font:15px/1.45 system-ui,-apple-system,Segoe UI,Roboto,sans-serif;background:var(--bg);color:var(--ink)}
header{background:#202124;color:#fff;padding:18px 24px;display:flex;align-items:center;gap:14px;border-bottom:4px solid var(--y)}
header b{font-size:20px}header span{color:#bbb;font-size:13px;margin-left:auto}header a{color:var(--y)}
main{max-width:1100px;margin:0 auto;padding:20px}.card{background:var(--card);border:1px solid var(--line);border-radius:12px;padding:16px;margin-bottom:14px}
h2{font-size:17px;margin:24px 0 10px}table{width:100%;border-collapse:collapse;font-size:14px}th,td{text-align:left;padding:7px 8px;border-bottom:1px solid var(--line)}
th{color:var(--mut);font-weight:600}td.n{text-align:right;font-variant-numeric:tabular-nums}.mut{color:var(--mut);font-size:13px}
.chart{width:100%;height:auto}.grid{stroke:var(--line)}.ax{fill:var(--mut);font-size:11px}
.bar{height:8px;border-radius:4px;background:var(--y);display:inline-block;vertical-align:middle}
.tag{display:inline-block;font-size:12px;border:1px solid var(--line);border-radius:999px;padding:1px 8px;color:var(--mut)}
details summary{cursor:pointer}.warn{background:#fff4ce;color:#5c4400;border-radius:8px;padding:10px 12px}
.grid2{display:grid;grid-template-columns:1fr 1fr;gap:14px}@media(max-width:800px){.grid2{grid-template-columns:1fr}}
tr.co td{background:rgba(245,196,0,.14)}
</style></head><body>"""
    p = [head]
    if nav_header:
        p.append(nav_header("trafik.html", NOW.strftime("%d.%m.%Y %H:%M")) + "<main>")
    else:
        p.append('<header><b>WIT</b> İnternet kullanımı<span><a href="index.html">← WIT Destek raporu</a> · <a href="cihazlar.html">Ağdaki cihazlar</a> · Güncellendi: %s</span></header><main>' % NOW.strftime("%d.%m.%Y %H:%M"))

    if not have_data:
        p.append('<div class="warn">Henüz veri yok. FortiGate NetFlow gönderimi açıldıktan sonra ilk veriler 5–10 dakika içinde görünür.</div>')

    # hat grafikleri
    labels = [h.strftime("%H:00") for h in hours]
    p.append('<h2>Hatların saatlik ortalama kullanımı (son 48 saat)</h2><div class="grid2">')
    for ln in LINES:
        up = [mbps(hourly.get(h.strftime("%Y-%m-%d %H"), {}).get("line", {}).get(ln, [0, 0])[0], 3600) for h in hours]
        dn = [mbps(hourly.get(h.strftime("%Y-%m-%d %H"), {}).get("line", {}).get(ln, [0, 0])[1], 3600) for h in hours]
        sp = speeds.get(ln)
        p.append('<div class="card"><b>%s</b> <span class="tag">%s</span>%s' % (esc(ln), ", ".join(LINES[ln]),
                 (' <span class="tag">paket: %g/%g Mbps</span>' % sp) if sp else ' <span class="mut">(hat hızı tanımlı değil)</span>'))
        p.append(svg_lines(labels, [dn, up], ["#5b8def", "#f5a300"], ["İndirme", "Yükleme"], cap=(sp[1] if sp else None)))
        p.append('<div class="mut">Saatlik ortalama; anlık tepe değerler daha yüksek olabilir. Kırmızı çizgi: paketin yükleme kapasitesi.</div></div>')
    p.append("</div>")

    # en cok kullananlar
    for title, st, use in tables:
        rows = sorted(use.items(), key=lambda kv: -(kv[1][0] + kv[1][1]))[:15]
        total = sum(u + d for u, d in use.values()) or 1
        secs = (NOW - st).total_seconds()
        p.append('<h2>En çok kullananlar – %s</h2><div class="card"><table><tr><th>Cihaz</th><th>Hat</th><th class="n">İndirme</th><th class="n">Yükleme</th><th class="n">Toplam</th><th>Pay</th></tr>' % esc(title))
        for ip, (u, d) in rows:
            share = (u + d) / total * 100
            nm = names.get(ip, "")
            p.append('<tr><td><b>%s</b><br><span class="mut">%s</span></td><td>%s</td><td class="n">%s</td><td class="n">%s<br><span class="mut">ort. %.1f Mbps</span></td><td class="n">%s</td><td><span class="bar" style="width:%dpx"></span> %%%.0f</td></tr>'
                     % (esc(nm or ip), esc(ip if nm else ""), esc(line_of(ip) or ""), fmt_b(d), fmt_b(u), mbps(u, secs), fmt_b(u + d), max(2, int(share * 1.4)), share))
        if not rows:
            p.append('<tr><td colspan=6 class="mut">Veri yok.</td></tr>')
        p.append("</table></div>")

    p.append('<div class="card">Hangi cihazın hangi şirketlere bağlandığını görmek için üstteki <a href="baglantilar.html"><b>Bağlantılar</b></a> sekmesine bakın.</div>')

    # saat bazli en cok kullananlar (bugun)
    p.append('<h2>Saat saat en çok kullanan cihazlar (son 24 saat)</h2><div class="card"><table><tr><th>Saat</th><th>1.</th><th>2.</th><th>3.</th></tr>')
    for h in hours[-24:][::-1]:
        e = hourly.get(h.strftime("%Y-%m-%d %H"))
        if not e or not e.get("top"):
            continue
        cells = []
        for ip, (u, d) in e["top"][:3]:
            cells.append("<td><b>%s</b><br><span class='mut'>↓%s ↑%s</span></td>" % (esc(names.get(ip, ip)), fmt_b(d), fmt_b(u)))
        p.append("<tr><td>%s</td>%s</tr>" % (h.strftime("%d.%m %H:00"), "".join(cells)))
    p.append("</table></div>")

    p.append(speed_section())

    p.append('<p class="mut">Veri kaynağı: FortiGate NetFlow (cihaz, hedef ve bayt sayısı; sayfa içerikleri kaydedilmez). Cihaz isimleri: <code>%s</code>. '
             'Telefonlar her bağlanışta farklı IP alabilir; isimleri buna göre güncelleyin. Kayıtlar en fazla 60 gün ve 2 GB saklanır.</p></main></body></html>' % CONF)

    tmp = os.path.join(OUT_DIR, ".trafik.tmp")
    with open(tmp, "w", encoding="utf-8") as f:
        f.write("".join(p))
    os.replace(tmp, os.path.join(OUT_DIR, "trafik.html"))

    if have_data:
        conn_page(head, names, today_use, bidir, dns)
        if wsite.KAMERA:
            cam_page(head, names, tables, dns)
    if not wsite.DESTEK:
        destek_page(head)

    cache = {"hourly": hourly, "dns2": dict(list(dns.items())[-6000:])}
    with open(CACHE + ".tmp", "w") as f:
        json.dump(cache, f)
    os.replace(CACHE + ".tmp", CACHE)

    # 60 gunden eski / 2 GB'i asan kayitlari sil (gunde bir)
    stamp = os.path.join(OUT_DIR, ".expire")
    if not os.path.exists(stamp) or (dt.datetime.now().timestamp() - os.path.getmtime(stamp)) > 86400:
        subprocess.run(["nfexpire", "-e", FLOW_DIR, "-s", "2G", "-t", "60d"], capture_output=True, timeout=300)
        open(stamp, "w").close()


if __name__ == "__main__":
    main()
