#!/usr/bin/env python3
"""WIT Durum: cihaz ve internet erisilebilirlik takibi (dakikada bir, wit-izle.timer).

Ayar: /etc/wit-report/izle.conf  (yoksa ilk calismada FortiGate adres tanimlarindan olusturulur)
    NAS = 192.168.2.20
    SQL sunucusu = 192.168.2.10:1433      (ip:port -> TCP kontrolu; yoksa ping)
    kameralar = otomatik                   (site.conf'taki kamera aglarinda son 24 saatte gorulen cihazlar)
- 3 dakika yanit vermeyen cihaz icin Telegram uyarisi, geri gelince bilgi (kesinti suresiyle)
- Internet (1.1.1.1, 8.8.8.8, 9.9.9.9) 2 dakika erisilemezse kesinti sayilir; uyari hat geri gelince gonderilir
- FortiGate islemci/bellek/oturum ve lisans bitis tarihleri
Sayfa: /var/lib/wit-report/durum.html
"""
import concurrent.futures as cf
import datetime as dt
import html
import ipaddress
import json
import os
import re
import socket
import subprocess
import sys
import time

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import wsite  # noqa: E402
from notify import telegram  # noqa: E402

CONF = "/etc/wit-report/izle.conf"
OUT_DIR = os.environ.get("WIT_OUT_DIR", "/var/lib/wit-report")
STATE = os.environ.get("WIT_IZLE_STATE", "/var/lib/wit-backup/izle.json")
DEVSTATE = "/var/lib/wit-backup/cihaz-gecmisi.json"
INET = ["1.1.1.1", "8.8.8.8", "9.9.9.9"]
DOWN_AFTER = 3
NOW = time.time()


def esc(x):
    return html.escape(str(x if x is not None else ""))


def ping(ip):
    try:
        return subprocess.run(["ping", "-n", "-c", "2", "-W", "2", ip], stdout=subprocess.DEVNULL,
                              stderr=subprocess.DEVNULL, timeout=8).returncode == 0
    except Exception:
        return False


def tcp(ip, port):
    try:
        with socket.create_connection((ip, int(port)), timeout=3):
            return True
    except Exception:
        return False


def check(target):
    if ":" in target:
        ip, port = target.rsplit(":", 1)
        return tcp(ip, port)
    if target in INET:
        return ping(target) or tcp(target, 443)
    return ping(target)


def fgt():
    try:
        import fgt as f
        c = f.conf()
        if c.get("host") and c.get("token"):
            return f, c
    except Exception:
        pass
    return None, None


def make_conf():
    lines = ["# Izlenecek cihazlar:  ad = ip   ya da   ad = ip:port", "# Satir basina # koyarak izlemeyi kapatabilirsiniz.", ""]
    f, c = fgt()
    found = []
    if f:
        try:
            for a in f.api(c, "/api/v2/cmdb/firewall/address").get("results", []):
                sub = (a.get("subnet") or "").split()
                if len(sub) == 2 and sub[1] == "255.255.255.255" and re.search(
                        r"nas|sql|server|sunucu|nvr|dvr|rdp|kamera|camera|yazici|printer|ftp|erp|dc", a.get("name", ""), re.I):
                    found.append((a["name"], sub[0]))
        except Exception as ex:
            lines.append("# FortiGate adresleri okunamadi: %s" % ex)
    seen = set()
    for n, ip in found:
        if ip not in seen and not ip.startswith(("0.", "255.")):
            seen.add(ip)
            lines.append("%s = %s" % (n, ip))
    lines += ["", "kameralar = otomatik", ""]
    with open(CONF, "w", encoding="utf-8") as fh:
        fh.write("\n".join(lines))


def targets():
    if not os.path.exists(CONF):
        make_conf()
    t, auto = {}, False
    for raw in open(CONF, encoding="utf-8"):
        ln = raw.split("#", 1)[0].strip()
        if "=" not in ln:
            continue
        k, v = [x.strip() for x in ln.split("=", 1)]
        if k.lower() == "kameralar":
            auto = v.lower() in ("otomatik", "evet")
        elif v:
            t[v] = [k, "cihaz"]
    if auto and wsite.KAMERA:
        nets = [ipaddress.ip_network(n, strict=False) for n in wsite.KAMERA]
        try:
            st = json.load(open(DEVSTATE))
        except Exception:
            st = {}
        lim = (dt.datetime.now() - dt.timedelta(hours=24)).isoformat()
        for mac, d in st.items():
            ip = d.get("ip", "")
            try:
                if d.get("son", "") >= lim and any(ipaddress.ip_address(ip) in n for n in nets) and ip not in t:
                    t[ip] = [d.get("isim") or "Kamera", "kamera"]
            except ValueError:
                pass
    return t


def fmt_dur(sec):
    m = int(sec // 60)
    return "%d dk" % m if m < 60 else "%d sa %d dk" % (m // 60, m % 60)


def hm(ts):
    return time.strftime("%d.%m %H:%M", time.localtime(ts))


def main():
    try:
        st = json.load(open(STATE))
    except Exception:
        st = {}
    dev = st.setdefault("dev", {})
    log = st.setdefault("log", [])
    inet = st.setdefault("inet", {"up": True, "fails": 0, "since": NOW})
    tg = targets()
    with cf.ThreadPoolExecutor(32) as ex:
        res = dict(zip(list(tg) + INET, ex.map(check, list(tg) + INET)))
    online = any(res[i] for i in INET)

    # internet
    msgs = []
    if online:
        if not inet["up"]:
            dur = NOW - inet["since"]
            log.append([inet["since"], NOW, "İnternet", "internet"])
            msgs.append("🟢 İnternet geri geldi. Kesinti: %s – %s (%s)" % (hm(inet["since"]), time.strftime("%H:%M"), fmt_dur(dur)))
            inet.update(up=True, since=NOW)
        inet["fails"] = 0
    else:
        inet["fails"] = inet.get("fails", 0) + 1
        if inet["up"] and inet["fails"] >= 2:
            inet.update(up=False, since=NOW - 120)

    # cihazlar
    downs, ups = [], []
    for target, (name, kind) in tg.items():
        d = dev.setdefault(target, {"up": True, "fails": 0, "since": NOW})
        d.update(name=name, kind=kind, seen=NOW)
        if res.get(target):
            if not d["up"]:
                log.append([d["since"], NOW, name + " (" + target + ")", kind])
                ups.append("%s (%s) — %s kesinti" % (name, target, fmt_dur(NOW - d["since"])))
                d.update(up=True, since=NOW)
            d["fails"] = 0
        else:
            d["fails"] += 1
            if d["up"] and d["fails"] >= DOWN_AFTER:
                d.update(up=False, since=NOW - 60 * DOWN_AFTER)
                downs.append((name, target, kind))
    for k in [k for k, v in dev.items() if NOW - v.get("seen", 0) > 86400]:
        del dev[k]
    if not online:
        downs = []  # internet yokken telegram zaten gitmez; cihaz uyarilari sonra
    cams = [x for x in dev.values() if x.get("kind") == "kamera"]
    cam_down = [x for x in downs if x[2] == "kamera"]
    if downs:
        if len(cams) >= 4 and len(cam_down) >= max(3, len(cams) // 2):
            msgs.append("🔴 Kamera ağına erişilemiyor: %d kameradan %d tanesi yanıt vermiyor. Kamera switch'i / PoE / FortiGate 'b' portu kontrol edilmeli."
                        % (len(cams), len(cam_down)))
            downs = [x for x in downs if x[2] != "kamera"]
        for name, target, kind in downs:
            msgs.append("🔴 %s (%s) %d dakikadır yanıt vermiyor." % (name, target, DOWN_AFTER))
    if ups:
        msgs.append("🟢 Yeniden çevrimiçi: " + "; ".join(ups))
    if msgs and online:
        telegram("\n".join(msgs))

    st["log"] = [x for x in log if NOW - x[1] < 30 * 86400][-500:]
    # FortiGate kaynaklari ve lisanslar (5 dakikada bir)
    if NOW - st.get("fgt_t", 0) > 290:
        f, c = fgt()
        if f:
            st["fgt_t"] = NOW
            try:
                r = f.api(c, "/api/v2/monitor/system/resource/usage?resource=cpu|mem|session&interval=1-min").get("results", {})
                st["res"] = {k: (r.get(k) or [{}])[0].get("current") for k in ("cpu", "mem", "session")}
            except Exception:
                pass
            try:
                lic = f.api(c, "/api/v2/monitor/license/status").get("results", {})
                L = {}
                for k, v in lic.items():
                    if not isinstance(v, dict):
                        continue
                    if v.get("expires"):
                        L[k] = [v.get("status", ""), v["expires"]]
                    for sk, sv in (v.get("support") or {}).items():
                        if isinstance(sv, dict) and sv.get("expires"):
                            L["forticare"] = [sv.get("support_level") or sv.get("status", ""), sv["expires"]]
                st["lic"] = L
            except Exception:
                pass
            # lisans 30 gun kala uyari (gunde bir)
            soon = [(k, v[1]) for k, v in st.get("lic", {}).items() if 0 < v[1] - NOW < 30 * 86400]
            if soon and NOW - st.get("lic_warn", 0) > 86400 and online:
                st["lic_warn"] = NOW
                telegram("⏰ FortiGate lisansı yakında bitiyor: " + ", ".join(
                    "%s %s" % (k, time.strftime("%d.%m.%Y", time.localtime(t))) for k, t in soon))
    tmp = STATE + ".tmp"
    with open(tmp, "w") as fh:
        json.dump(st, fh)
    os.replace(tmp, STATE)
    page(st, online)


LIC_TR = {"forticare": "FortiCare destek", "antivirus": "Antivirüs", "ips": "IPS (saldırı önleme)",
          "appctrl": "Uygulama kontrolü", "web_filtering": "Web filtresi", "industrial_db": "Endüstriyel IPS",
          "botnet_ip": "Botnet IP", "botnet_domain": "Botnet alan adı", "blacklisted_certificates": "Kara liste sertifika",
          "mobile_malware": "Mobil zararlı", "security_rating": "Güvenlik puanı", "outbreak_prevention": "Salgın önleme",
          "sdwan_network_monitor": "SD-WAN izleme", "fortiguard_ai_based_sandbox": "AI sandbox"}


def page(st, online):
    from nav import header as nav_header
    css = """<!DOCTYPE html><html lang="tr"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1">
<meta http-equiv="refresh" content="60"><title>WIT – Durum</title><style>
:root{--bg:#f4f5f7;--card:#fff;--ink:#202124;--mut:#6b6f76;--line:#e3e5e8;--y:#f5c400}
@media(prefers-color-scheme:dark){:root{--bg:#141517;--card:#1e1f22;--ink:#e8e9eb;--mut:#9a9da3;--line:#2c2e32}}
*{box-sizing:border-box}body{margin:0;font:15px/1.45 system-ui,-apple-system,Segoe UI,Roboto,sans-serif;background:var(--bg);color:var(--ink)}
main{max-width:1180px;margin:0 auto;padding:20px}.card{background:var(--card);border:1px solid var(--line);border-radius:12px;padding:16px;margin-bottom:14px}
h2{font-size:17px;margin:22px 0 10px}table{width:100%;border-collapse:collapse;font-size:14px}th,td{text-align:left;padding:7px 8px;border-bottom:1px solid var(--line);vertical-align:top}
th{color:var(--mut);font-weight:600}td.n{text-align:right;font-variant-numeric:tabular-nums;white-space:nowrap}.mut{color:var(--mut);font-size:13px}
.bar{height:8px;border-radius:4px;background:var(--y);display:inline-block;vertical-align:middle}
.tag{display:inline-block;font-size:12px;border:1px solid var(--line);border-radius:999px;padding:1px 8px;color:var(--mut);white-space:nowrap}
details{border-bottom:1px solid var(--line);padding:6px 0}details summary{cursor:pointer;padding:4px 0}details table{margin:6px 0 10px}
.per{display:flex;gap:8px;margin:4px 0 14px;flex-wrap:wrap}.per a{padding:7px 14px;border-radius:999px;border:1px solid var(--line);text-decoration:none;color:var(--ink);font-weight:600;background:var(--card)}
.per a.on{background:#202124;color:#fff;border-color:#202124}.grid2{display:grid;grid-template-columns:1fr 1fr;gap:14px}@media(max-width:800px){.grid2{grid-template-columns:1fr}}
input.q{width:100%;padding:9px 12px;border:1px solid var(--line);border-radius:10px;font-size:15px;background:var(--card);color:var(--ink);margin-bottom:10px}
</style></head><body>"""
    p = [css, nav_header("durum.html", dt.datetime.now().strftime("%d.%m.%Y %H:%M"), "dakikada bir kontrol edilir"), "<main>"]
    inet = st.get("inet", {})
    rs = st.get("res", {})
    cards = [("İnternet", "Çalışıyor" if online else "KESİK", "%s beri" % hm(inet.get("since", NOW)), not online)]
    dv = st.get("dev", {})
    nd = sum(1 for d in dv.values() if not d.get("up"))
    cards.append(("İzlenen cihaz", "%d / %d açık" % (len(dv) - nd, len(dv)), "%d cihaz yanıt vermiyor" % nd if nd else "hepsi yanıt veriyor", nd > 0))
    if rs:
        cards.append(("FortiGate işlemci", "%%%s" % rs.get("cpu", "?"), "bellek %%%s · %s oturum" % (rs.get("mem", "?"), rs.get("session", "?")),
                      (rs.get("cpu") or 0) > 85))
    p.append('<div style="display:grid;grid-template-columns:repeat(auto-fit,minmax(200px,1fr));gap:12px;margin-bottom:14px">')
    for t, v, d, bad in cards:
        p.append('<div class="card" style="margin:0%s"><div class="mut">%s</div><div style="font-size:26px;font-weight:700%s">%s</div><div class="mut">%s</div></div>'
                 % (";border-color:#d93025" if bad else "", esc(t), ";color:#d93025" if bad else "", esc(v), esc(d)))
    p.append("</div>")
    p.append('<h2>İzlenen cihazlar</h2><div class="card"><table><tr><th>Cihaz</th><th>Adres</th><th>Tür</th><th>Durum</th><th>Ne zamandan beri</th></tr>')
    for target, d in sorted(dv.items(), key=lambda kv: (kv[1].get("up", True), kv[1].get("kind", ""), kv[1].get("name", ""))):
        up = d.get("up", True)
        p.append('<tr><td><b>%s</b></td><td class="mut">%s</td><td class="mut">%s</td><td>%s</td><td class="mut">%s</td></tr>'
                 % (esc(d.get("name")), esc(target), "Kamera" if d.get("kind") == "kamera" else "Cihaz",
                    "🟢 açık" if up else "<b style='color:#d93025'>🔴 yanıt vermiyor</b>", hm(d.get("since", NOW))))
    p.append('</table><p class="mut">Listeyi değiştirmek için: <code>sudo nano /etc/wit-report/izle.conf</code></p></div>')
    log = st.get("log", [])
    p.append('<h2>Son 30 gün kesintiler</h2><div class="card">')
    if not log:
        p.append('<p class="mut" style="margin:0">Kesinti kaydı yok.</p>')
    else:
        p.append('<table><tr><th>Ne</th><th>Başlangıç</th><th>Bitiş</th><th class="n">Süre</th></tr>')
        for a, b, name, kind in log[::-1][:200]:
            p.append('<tr><td><b>%s</b></td><td>%s</td><td>%s</td><td class="n">%s</td></tr>' % (esc(name), hm(a), hm(b), fmt_dur(b - a)))
        p.append("</table>")
    p.append("</div>")
    lic = st.get("lic", {})
    if lic:
        p.append('<h2>FortiGate lisansları</h2><div class="card"><table><tr><th>Hizmet</th><th>Durum</th><th>Bitiş</th></tr>')
        for k, (status, exp) in sorted(lic.items(), key=lambda kv: kv[1][1]):
            left = (exp - NOW) / 86400
            p.append('<tr><td>%s</td><td class="mut">%s</td><td%s>%s%s</td></tr>' % (
                esc(LIC_TR.get(k, k)), esc(status), " style='color:#d93025;font-weight:700'" if left < 30 else "",
                time.strftime("%d.%m.%Y", time.localtime(exp)), (" (%d gün kaldı)" % left) if 0 < left < 60 else (" (bitti)" if left <= 0 else "")))
        p.append("</table></div>")
    p.append('<p class="mut">Cihazlar dakikada bir kontrol edilir; 3 dakika yanıt vermeyen cihaz için Telegram uyarısı gider, geri gelince kesinti süresi bildirilir. '
             'İnternet 2 dakika erişilemezse kesinti sayılır; bildirim hat geri gelince gönderilir.</p></main></body></html>')
    tmp = os.path.join(OUT_DIR, ".durum.html.tmp")
    with open(tmp, "w", encoding="utf-8") as fh:
        fh.write("".join(p))
    os.replace(tmp, os.path.join(OUT_DIR, "durum.html"))


if __name__ == "__main__":
    main()
