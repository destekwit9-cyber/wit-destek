#!/usr/bin/env python3
"""WIT canli internet kullanimi.

FortiGate oturum tablosunu (salt okunur API) 10 saniyede bir okur, iki okuma
arasindaki bayt farkindan cihaz basina anlik indirme/yukleme hizini hesaplar.
Sonuc: /var/lib/wit-report/canli.json ; sayfa: canli.html (tarayici json'u yeniler).
FortiGate'i bosuna yormamak icin sadece biri sayfaya bakarken calisir.
"""
import datetime as dt
import html
import json
import os
import ssl
import sys
import time
import urllib.error
import urllib.request

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import flow  # noqa: E402  (isimler, sirket adi, hat tanimlari)
from notify import telegram  # noqa: E402

CONF = "/etc/wit-report/fortigate.conf"
OUT_DIR = "/var/lib/wit-report"
WATCH = "/var/lib/wit-istek/canli-izleniyor"  # web.py her canli.json isteginde dokunur
INTERVAL = 10
import wsite  # noqa: E402
HAT = wsite.WAN
CTX = ssl.create_default_context()
CTX.check_hostname = False
CTX.verify_mode = ssl.CERT_NONE


def conf():
    c = {}
    for raw in open(CONF, encoding="utf-8"):
        line = raw.split("#", 1)[0].strip()
        if "=" in line:
            k, v = [x.strip() for x in line.split("=", 1)]
            c[k] = v
    return c


_SESS = ["session", "sessions"]  # FortiOS 7.0: session, 7.6: sessions


def sessions(c):
    out, start = [], 0
    while start < 20000:
        req = urllib.request.Request("https://%s/api/v2/monitor/firewall/%s?count=1000&start=%d" % (c["host"], _SESS[0], start),
                                     headers={"Authorization": "Bearer " + c["token"]})
        try:
            r = urllib.request.urlopen(req, context=CTX, timeout=30)
        except urllib.error.HTTPError as ex:
            if ex.code == 404 and start == 0 and len(_SESS) > 1:
                _SESS.pop(0)  # bu surumde diger adres gecerli
                continue
            raise
        with r:
            res = json.loads(r.read().decode("utf-8", "replace")).get("results") or {}
        det = res.get("details", []) if isinstance(res, dict) else res
        out.extend(det)
        if len(det) < 1000:
            break
        start += 1000
    return out


def speeds():
    try:
        rows = json.load(open(os.path.join(OUT_DIR, "speed.json")))
    except Exception:
        return dict(wsite.CAP)
    last = {}
    for r in rows:
        if not r.get("hata"):
            last[r["hat"]] = r
    out = dict(wsite.CAP)
    out.update({k: (v["down"], v["up"]) for k, v in last.items()})
    return out


def write_json(data):
    tmp = os.path.join(OUT_DIR, ".canli.tmp")
    with open(tmp, "w", encoding="utf-8") as f:
        json.dump(data, f, ensure_ascii=False)
    os.replace(tmp, os.path.join(OUT_DIR, "canli.json"))


def page():
    upd = dt.datetime.now().strftime("%d.%m.%Y %H:%M")
    head = flow.nav_header("canli.html", upd, "10 saniyede bir yenilenir") if flow.nav_header else ""
    p = ["""<!DOCTYPE html><html lang="tr"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1">
<title>WIT – Canlı internet kullanımı</title><style>
:root{--bg:#f4f5f7;--card:#fff;--ink:#202124;--mut:#6b6f76;--line:#e3e5e8;--y:#f5c400}
@media(prefers-color-scheme:dark){:root{--bg:#141517;--card:#1e1f22;--ink:#e8e9eb;--mut:#9a9da3;--line:#2c2e32}}
*{box-sizing:border-box}body{margin:0;font:15px/1.45 system-ui,-apple-system,Segoe UI,Roboto,sans-serif;background:var(--bg);color:var(--ink)}
main{max-width:1180px;margin:0 auto;padding:20px}.card{background:var(--card);border:1px solid var(--line);border-radius:12px;padding:16px;margin-bottom:14px}
h2{font-size:17px;margin:20px 0 10px}table{width:100%;border-collapse:collapse;font-size:14px}th,td{text-align:left;padding:8px;border-bottom:1px solid var(--line);vertical-align:top}
th{color:var(--mut);font-weight:600}td.n{text-align:right;font-variant-numeric:tabular-nums;white-space:nowrap}.mut{color:var(--mut);font-size:13px}
.lines{display:grid;grid-template-columns:1fr 1fr;gap:14px}@media(max-width:800px){.lines{grid-template-columns:1fr}}
.big{font-size:26px;font-weight:800}.meter{height:10px;background:var(--line);border-radius:6px;overflow:hidden;margin:6px 0 2px}
.meter i{display:block;height:100%;background:#5b8def}.meter.up i{background:#f5a300}.hot{color:#b3261e}
.dot{display:inline-block;width:9px;height:9px;border-radius:50%;background:#1e8e3e;margin-right:6px;animation:b 1.6s infinite}
@keyframes b{50%{opacity:.25}}.bar{height:8px;border-radius:4px;display:inline-block;vertical-align:middle}
</style></head><body>""", head, """<main>
<p class="mut" id="durum"><span class="dot"></span>Bağlanıyor…</p>
<div class="lines" id="hatlar"></div>
<h2>Şu an internet kullanan cihazlar</h2>
<div class="card"><table><thead><tr><th>Cihaz</th><th>Hat</th><th class="n">İndirme</th><th class="n">Yükleme</th><th>Şu an en çok konuştuğu</th></tr></thead>
<tbody id="liste"><tr><td colspan="5" class="mut">Yükleniyor…</td></tr></tbody></table></div>
<h2>Son "hat doldu" uyarıları</h2>
<div class="card"><table><thead><tr><th>Zaman</th><th>Hat</th><th class="n">Ölçülen</th><th>O sırada en çok kullananlar</th></tr></thead>
<tbody id="alarm"><tr><td colspan="4" class="mut">Henüz uyarı yok.</td></tr></tbody></table>
<p class="mut" style="margin-bottom:0">Bir hattın indirmesi veya yüklemesi 5 dakika boyunca kapasitenin %85'ini aşarsa Telegram'a mesaj gider ve buraya yazılır.</p></div>
<p class="mut">Hızlar son 10 saniyenin ortalamasıdır (FortiGate oturum tablosundan). 0,05 Mbps altındaki cihazlar gösterilmez. Sayfa içerikleri kaydedilmez.</p>
</main><script>
function e(s){return String(s).replace(/[&<>"]/g,function(c){return{"&":"&amp;","<":"&lt;",">":"&gt;",'"':"&quot;"}[c]})}
function m(v){return v>=10?v.toFixed(0):v.toFixed(1)}
function yukle(){fetch("canli.json?"+Date.now()).then(function(r){return r.json()}).then(function(d){
 var yas=(Date.now()/1000-d.t);
 document.getElementById("durum").innerHTML=(yas<40?'<span class="dot"></span>Canlı · son ölçüm '+e(d.saat):'⏳ Ölçüm başlatılıyor, birkaç saniye bekleyin…');
 var h="";(d.hatlar||[]).forEach(function(l){
  var pd=l.kap_down?Math.min(100,100*l.down/l.kap_down):0, pu=l.kap_up?Math.min(100,100*l.up/l.kap_up):0;
  h+='<div class="card"><b>'+e(l.ad)+'</b> <span class="mut">'+(l.kap_down?'kapasite ≈ '+m(l.kap_down)+' / '+m(l.kap_up)+' Mbps (hız testi)':'')+'</span>'+
   '<div style="display:flex;gap:28px;margin-top:6px"><div style="flex:1"><span class="mut">İndirme</span><div class="big">'+m(l.down)+' <span class="mut">Mbps</span></div>'+
   (l.kap_down?'<div class="meter"><i style="width:'+pd+'%"></i></div><span class="mut '+(pd>85?'hot':'')+'">%'+pd.toFixed(0)+' dolu</span>':'')+'</div>'+
   '<div style="flex:1"><span class="mut">Yükleme</span><div class="big">'+m(l.up)+' <span class="mut">Mbps</span></div>'+
   (l.kap_up?'<div class="meter up"><i style="width:'+pu+'%"></i></div><span class="mut '+(pu>85?'hot':'')+'">%'+pu.toFixed(0)+' dolu</span>':'')+'</div></div></div>';});
 document.getElementById("hatlar").innerHTML=h;
 var mx=0;(d.cihazlar||[]).forEach(function(c){mx=Math.max(mx,c.down,c.up)});
 var t="";(d.cihazlar||[]).forEach(function(c){
  t+='<tr><td><b>'+e(c.ad)+'</b><br><span class="mut">'+e(c.ip)+' · '+c.oturum+' bağlantı</span></td><td>'+e(c.hat)+'</td>'+
   '<td class="n">'+m(c.down)+' Mbps<br><span class="bar" style="background:#5b8def;width:'+Math.max(2,90*c.down/(mx||1))+'px"></span></td>'+
   '<td class="n">'+m(c.up)+' Mbps<br><span class="bar" style="background:#f5a300;width:'+Math.max(2,90*c.up/(mx||1))+'px"></span></td>'+
   '<td class="mut">'+(c.hedef||[]).map(function(x){return e(x.ad)+' ↓'+m(x.down)+' ↑'+m(x.up)}).join('<br>')+'</td></tr>';});
 document.getElementById("liste").innerHTML=t||'<tr><td colspan="5" class="mut">Şu an kayda değer kullanım yok.</td></tr>';
}).catch(function(){document.getElementById("durum").textContent="Sunucuya ulaşılamadı, tekrar deneniyor…";});}
function alarm(){fetch("alarmlar.json?"+Date.now()).then(function(r){return r.ok?r.json():[]}).then(function(a){
 if(!a.length)return;var t="";a.slice(-10).reverse().forEach(function(x){
  t+='<tr><td>'+e(x.bas.replace("T"," ").slice(0,16))+'</td><td>'+e(x.hat)+' '+(x.yon=="up"?"yükleme":"indirme")+'</td><td class="n">'+m(x.mbps)+' / '+m(x.kap)+' Mbps</td><td class="mut">'+
   (x.cihazlar||[]).map(function(c){return e(c.ad)+' '+m(c.mbps)+' Mbps → '+e(c.hedef)}).join('<br>')+'</td></tr>';});
 document.getElementById("alarm").innerHTML=t;}).catch(function(){});}
yukle();alarm();setInterval(yukle,5000);setInterval(alarm,60000);
</script></body></html>"""]
    tmp = os.path.join(OUT_DIR, ".canli-sayfa.tmp")
    with open(tmp, "w", encoding="utf-8") as f:
        f.write("".join(p))
    os.replace(tmp, os.path.join(OUT_DIR, "canli.html"))


# ---- "hat doldu" uyarisi -------------------------------------------------
ORAN = 0.85          # kapasitenin %85'i
SURE = 300           # 5 dakika boyunca
SOGUMA = 1800        # duzeldikten sonra 30 dk ayni uyari tekrar gonderilmez
IFACE = {}
for _i, _h in wsite.WAN.items():
    IFACE.setdefault(_h, _i)
ALARM_LOG = os.path.join(OUT_DIR, "alarmlar.json")
_al = {"t": 0, "prev": None, "since": {}, "active": {}, "last_end": {}}


def capacity():
    """Son 7 gunun en yuksek basarili hiz testi (mesgul saatteki dusuk olcumler yaniltmasin)."""
    try:
        rows = json.load(open(os.path.join(OUT_DIR, "speed.json")))
    except Exception:
        rows = []
    lim = (dt.datetime.now() - dt.timedelta(days=7)).isoformat()
    cap = dict(wsite.CAP)  # site.conf'taki paket hizi; hiz testi varsa onunla guncellenir
    for r in rows:
        if r.get("hata") or r["t"] < lim:
            continue
        d, u = cap.get(r["hat"], (0, 0))
        cap[r["hat"]] = (max(d, r.get("down", 0)), max(u, r.get("up", 0)))
    return cap


def iface_bytes(c):
    req = urllib.request.Request("https://%s/api/v2/monitor/system/interface" % c["host"],
                                 headers={"Authorization": "Bearer " + c["token"]})
    with urllib.request.urlopen(req, context=CTX, timeout=20) as r:
        res = json.loads(r.read().decode("utf-8", "replace")).get("results") or {}
    if isinstance(res, list):
        res = {x.get("name"): x for x in res}
    return {k: (int(v.get("rx_bytes", 0)), int(v.get("tx_bytes", 0))) for k, v in res.items() if k in HAT}


def culprits(c, names, hat, yon):
    """10 sn arayla iki oturum okumasi -> o hatta o yonde en cok kullanan 3 cihaz."""
    def snap():
        return {(s.get("proto"), s.get("saddr"), s.get("sport"), s.get("daddr"), s.get("dport")):
                (int(s.get("sentbyte", 0)), int(s.get("rcvdbyte", 0)), s.get("daddr", ""))
                for s in sessions(c) if HAT.get(s.get("dstintf", "")) == hat}
    a = snap()
    t0 = time.time()
    time.sleep(10)
    b = snap()
    span = time.time() - t0
    dev = {}
    for k, (sb, rb, da) in b.items():
        o = a.get(k, (0, 0, ""))
        v = (sb - o[0]) if yon == "up" else (rb - o[1])
        if v <= 0:
            continue
        d = dev.setdefault(k[1], [0, {}])
        d[0] += v
        co = flow.company(da) or da
        d[1][co] = d[1].get(co, 0) + v
    top = sorted(dev.items(), key=lambda kv: -kv[1][0])[:3]
    return [(ip, names.get(ip, ip), v * 8 / span / 1e6, max(h, key=h.get) if h else "") for ip, (v, h) in top]


def log_alarm(rec):
    try:
        rows = json.load(open(ALARM_LOG))
    except Exception:
        rows = []
    rows.append(rec)
    with open(ALARM_LOG + ".tmp", "w", encoding="utf-8") as f:
        json.dump(rows[-500:], f, ensure_ascii=False)
    os.replace(ALARM_LOG + ".tmp", ALARM_LOG)


def check_alarm(names):
    now = time.time()
    if now - _al["t"] < 30:
        return
    _al["t"] = now
    try:
        c = conf()
        cur = iface_bytes(c)
    except Exception as ex:
        print("arayuz sayaclari okunamadi:", ex, file=sys.stderr)
        return
    prev, _al["prev"] = _al["prev"], (now, cur)
    if not prev:
        return
    span = now - prev[0]
    cap = capacity()
    for hat, ifc in IFACE.items():
        if ifc not in cur or ifc not in prev[1] or hat not in cap:
            continue
        rx = (cur[ifc][0] - prev[1][ifc][0]) * 8 / span / 1e6
        tx = (cur[ifc][1] - prev[1][ifc][1]) * 8 / span / 1e6
        for yon, val, kap in (("down", rx, cap[hat][0]), ("up", tx, cap[hat][1])):
            key = hat + "/" + yon
            if kap <= 0 or val < 0:
                continue
            ad = "indirmesi" if yon == "down" else "yüklemesi"
            if val >= ORAN * kap:
                _al["since"].setdefault(key, now)
                if key not in _al["active"] and now - _al["since"][key] >= SURE \
                        and now - _al["last_end"].get(key, -SOGUMA) >= SOGUMA:
                    _al["active"][key] = now
                    try:
                        top = culprits(c, names, hat, yon)
                    except Exception:
                        top = []
                    lines = ["⚠️ %s %s 5 dakikadır dolu: %.1f / %.0f Mbps (%%%d)" % (hat, ad, val, kap, 100 * val / kap)]
                    if top:
                        lines.append("Şu an en çok kullananlar:")
                        for ip, nm, mbps, co in top:
                            lines.append("• %s (%s) %.1f Mbps → %s" % (nm, ip, mbps, co))
                    lines.append("Canlı: %s/canli.html" % wsite.URL)
                    telegram("\n".join(lines))
                    log_alarm({"bas": dt.datetime.now().isoformat(timespec="seconds"), "hat": hat, "yon": yon,
                               "mbps": round(val, 1), "kap": kap, "cihazlar": [{"ip": t[0], "ad": t[1], "mbps": round(t[2], 1), "hedef": t[3]} for t in top]})
            else:
                _al["since"].pop(key, None)
                if val < 0.6 * kap and key in _al["active"]:
                    dk = int((now - _al["active"].pop(key)) / 60) + 5
                    _al["last_end"][key] = now
                    telegram("✅ %s %s normale döndü (yaklaşık %d dakika dolu kaldı)." % (hat, ad, dk))


def watched():
    try:
        return time.time() - os.path.getmtime(WATCH) < 120
    except OSError:
        return False


def main():
    page()
    names, _ = flow.load_conf()
    names_t = 0
    prev, prev_t = {}, 0
    while True:
        if time.time() - names_t > 300:  # isimleri 5 dakikada bir tazele
            names, _ = flow.load_conf()
            try:
                for ip, hn in json.load(open(os.path.join(OUT_DIR, "dhcp.json"))).items():
                    names.setdefault(ip, hn)
            except Exception:
                pass
            names_t = time.time()
            page()
        check_alarm(names)
        if not watched():
            prev, prev_t = {}, 0
            time.sleep(3)
            continue
        t0 = time.time()
        try:
            ss = sessions(conf())
        except Exception as ex:
            print("oturum tablosu okunamadi:", ex, file=sys.stderr)
            time.sleep(INTERVAL)
            continue
        now = time.time()
        had_prev = bool(prev) or prev_t > 0
        span = now - prev_t if prev_t else INTERVAL
        cur, dev, lines = {}, {}, {}
        for s in ss:
            hat = HAT.get(s.get("dstintf", ""))
            if not hat:
                continue
            key = (s.get("proto"), s.get("saddr"), s.get("sport"), s.get("daddr"), s.get("dport"))
            sb, rb = int(s.get("sentbyte", 0)), int(s.get("rcvdbyte", 0))
            cur[key] = (sb, rb)
            if not had_prev:
                continue
            if key in prev:
                du, dd = sb - prev[key][0], rb - prev[key][1]
            elif int(s.get("duration", 0)) <= span + 2:
                du, dd = sb, rb  # aradaki surede acilmis yeni oturum
            else:
                continue
            if du < 0 or dd < 0:
                continue
            ip = s.get("saddr", "")
            d = dev.setdefault(ip, {"ip": ip, "hat": hat, "up": 0, "down": 0, "oturum": 0, "h": {}})
            d["up"] += du
            d["down"] += dd
            d["oturum"] += 1
            co = flow.company(s.get("daddr", "")) or s.get("daddr", "")
            h = d["h"].setdefault(co, [0, 0])
            h[0] += du
            h[1] += dd
            ln = lines.setdefault(hat, [0, 0])
            ln[0] += du
            ln[1] += dd
        prev, prev_t = cur, now
        if had_prev and span > 0:
            mb = lambda b: round(b * 8 / span / 1e6, 2)  # noqa: E731
            sp = speeds()
            out_dev = []
            for d in dev.values():
                down, up = mb(d["down"]), mb(d["up"])
                if down < 0.05 and up < 0.05:
                    continue
                top = sorted(d["h"].items(), key=lambda kv: -(kv[1][0] + kv[1][1]))[:3]
                out_dev.append({"ip": d["ip"], "ad": names.get(d["ip"], d["ip"]), "hat": d["hat"], "down": down, "up": up,
                                "oturum": d["oturum"], "hedef": [{"ad": k, "up": mb(v[0]), "down": mb(v[1])} for k, v in top]})
            out_dev.sort(key=lambda x: -(x["down"] + x["up"]))
            hl = []
            for ad in wsite.LINES:
                u, dn = lines.get(ad, [0, 0])
                kap = sp.get(ad, (0, 0))
                hl.append({"ad": ad, "down": mb(dn), "up": mb(u), "kap_down": kap[0], "kap_up": kap[1]})
            write_json({"t": now, "saat": dt.datetime.now().strftime("%H:%M:%S"), "hatlar": hl, "cihazlar": out_dev[:40]})
        time.sleep(max(1, INTERVAL - (time.time() - t0)))


if __name__ == "__main__":
    main()
