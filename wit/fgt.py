#!/usr/bin/env python3
"""FortiGate yardimcisi (15 dakikada bir calisir).

1) Gunde bir kez yapilandirma yedegi: /var/lib/wit-backup/fortigate/fgt-YYYY-AA-GG.conf (30 gun)
2) DHCP + ARP tablosundan cihaz listesi:
   - /var/lib/wit-report/dhcp.json   (IP -> isim, trafik raporu kullanir)
   - /var/lib/wit-report/cihazlar.html (envanter sayfasi)
   - daha once gorulmemis cihaz aga baglaninca Telegram uyarisi

Ayar: /etc/wit-report/fortigate.conf (sadece root okuyabilir)
    host = 10.50.50.1:11443
    token = <api-user anahtari>
"""
import datetime as dt
import glob
import html
import json
import os
import ssl
import sys
import urllib.request

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from notify import telegram  # noqa: E402
import wsite  # noqa: E402,F401  (Turkce cihaz adlari icin "tr" kod cozme yedegi)

CONF = "/etc/wit-report/fortigate.conf"
BK_DIR = "/var/lib/wit-backup/fortigate"
OUT_DIR = "/var/lib/wit-report"
STATE = "/var/lib/wit-backup/cihaz-gecmisi.json"
NOW = dt.datetime.now().replace(microsecond=0)
CTX = ssl.create_default_context()
CTX.check_hostname = False
CTX.verify_mode = ssl.CERT_NONE  # FortiGate kendi imzali sertifika kullaniyor; sadece ic agda


def conf():
    c = {}
    try:
        for raw in open(CONF, encoding="utf-8"):
            line = raw.split("#", 1)[0].strip()
            if "=" in line:
                k, v = [x.strip() for x in line.split("=", 1)]
                c[k] = v
    except FileNotFoundError:
        pass
    return c


def api(c, path, raw=False):
    req = urllib.request.Request("https://%s%s" % (c["host"], path),
                                 headers={"Authorization": "Bearer " + c["token"]})
    with urllib.request.urlopen(req, context=CTX, timeout=60) as r:
        body = r.read()
    return body if raw else json.loads(body.decode("utf-8", "tr"))  # bazi cihaz adlari UTF-8 degil


def backup(c):
    os.makedirs(BK_DIR, mode=0o700, exist_ok=True)
    fn = os.path.join(BK_DIR, "fgt-%s.conf" % NOW.strftime("%Y-%m-%d"))
    if os.path.exists(fn):
        return
    try:
        body = api(c, "/api/v2/monitor/system/config/backup?scope=global", raw=True)
        if not body.startswith(b"#config-version"):
            raise ValueError("beklenmeyen cevap: %r" % body[:80])
        with open(fn + ".tmp", "wb") as f:
            f.write(body)
        os.chmod(fn + ".tmp", 0o600)
        os.replace(fn + ".tmp", fn)
    except Exception as e:
        flag = os.path.join(BK_DIR, ".hata-" + NOW.strftime("%Y-%m-%d"))
        if not os.path.exists(flag):  # gunde bir uyari yeter
            open(flag, "w").close()
            telegram("FortiGate yedeği alınamadı: %s" % e)
        print("yedek hatasi:", e, file=sys.stderr)
        return
    limit = (NOW - dt.timedelta(days=30)).strftime("%Y-%m-%d")
    for old in glob.glob(os.path.join(BK_DIR, "fgt-*.conf")) + glob.glob(os.path.join(BK_DIR, ".hata-*")):
        if os.path.basename(old).split("-", 1)[1][:10] < limit:
            os.remove(old)


def random_mac(mac):
    try:
        return bool(int(mac.split(":")[0], 16) & 2)
    except Exception:
        return False


def devices(c):
    seen = {}
    for e in api(c, "/api/v2/monitor/system/dhcp").get("results", []):
        if e.get("mac"):
            seen[e["mac"].lower()] = {"ip": e.get("ip", ""), "isim": e.get("hostname", ""), "arayuz": e.get("interface", "")}
    try:
        for e in api(c, "/api/v2/monitor/network/arp").get("results", []):
            mac = (e.get("mac") or "").lower()
            if mac and mac != "00:00:00:00:00:00" and mac not in seen:
                seen[mac] = {"ip": e.get("ip", ""), "isim": "", "arayuz": e.get("interface", "")}
    except Exception:
        pass

    try:
        state = json.load(open(STATE))
        first_run = False
        for v in state.values():  # eski surumde bozuk okunmus Turkce harfler (Ak\ufffdn -> Akın; en sik harf ı)
            if "\ufffd" in v.get("isim", ""):
                v["isim"] = v["isim"].replace("\ufffd", "ı")
    except Exception:
        state, first_run = {}, True
    yeni = []
    ts = NOW.isoformat()
    for mac, d in seen.items():
        s = state.get(mac)
        if not s:
            s = state[mac] = {"ilk": ts}
            if not first_run:
                yeni.append((mac, d))
        s.update({"son": ts, "ip": d["ip"], "arayuz": d["arayuz"]})
        if d["isim"]:
            s["isim"] = d["isim"]
    with open(STATE + ".tmp", "w") as f:
        json.dump(state, f)
    os.replace(STATE + ".tmp", STATE)

    for mac, d in yeni:
        telegram("Ağa yeni cihaz bağlandı: %s\nIP: %s (%s)\nMAC: %s%s" % (
            d["isim"] or "(isimsiz)", d["ip"], d["arayuz"], mac,
            "\nRastgele MAC: büyük ihtimalle telefon/tablet" if random_mac(mac) else ""))

    # IP -> isim (trafik raporu icin)
    names = {s["ip"]: s["isim"] for s in state.values() if s.get("isim") and s.get("ip") and s["son"] == ts}
    with open(os.path.join(OUT_DIR, "dhcp.json.tmp"), "w") as f:
        json.dump(names, f)
    os.replace(os.path.join(OUT_DIR, "dhcp.json.tmp"), os.path.join(OUT_DIR, "dhcp.json"))
    page(state, ts)


def page(state, ts):
    e = html.escape
    rows = sorted(state.items(), key=lambda kv: (kv[1].get("son") != ts, kv[1].get("arayuz", ""), kv[1].get("ip", "")))
    p = ["""<!DOCTYPE html><html lang="tr"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1">
<meta http-equiv="refresh" content="300"><title>WIT – Ağdaki cihazlar</title><style>
body{margin:0;font:14px/1.45 system-ui,-apple-system,Segoe UI,Roboto,sans-serif;background:#f4f5f7;color:#202124}
header{background:#202124;color:#fff;padding:14px 22px;border-bottom:4px solid #f5c400;display:flex;justify-content:space-between;flex-wrap:wrap;gap:8px}
header a{color:#f5c400}main{max-width:1100px;margin:0 auto;padding:18px}
table{width:100%;border-collapse:collapse;background:#fff;border-radius:10px;overflow:hidden}
th,td{padding:7px 10px;border-bottom:1px solid #e3e5e8;text-align:left}th{background:#fafafa;font-weight:600}
.off td{color:#9aa0a6}.mut{color:#6b6f76}.tag{font-size:12px;background:#eef;padding:1px 6px;border-radius:8px}
</style></head><body>"""]
    try:
        from nav import header as nav_header
        p.append(nav_header("cihazlar.html", NOW.strftime("%d.%m.%Y %H:%M")) + "<main>")
    except Exception:
        p.append('<header><b>WIT · Ağdaki cihazlar</b><span><a href="trafik.html">İnternet kullanımı</a> · <a href="index.html">Destek raporu</a> · Güncellendi: %s</span></header><main>' % e(NOW.strftime("%d.%m.%Y %H:%M")))
    online = sum(1 for _, s in rows if s.get("son") == ts)
    p.append('<p>Şu an bağlı: <b>%d</b> cihaz · Bugüne kadar görülen: <b>%d</b>. Gri satırlar şu an bağlı değil.</p>' % (online, len(rows)))
    p.append("<table><tr><th>Cihaz</th><th>IP</th><th>Ağ</th><th>MAC</th><th>İlk görülme</th><th>Son görülme</th></tr>")
    for mac, s in rows:
        p.append('<tr class="%s"><td>%s%s</td><td>%s</td><td>%s</td><td class="mut">%s</td><td>%s</td><td>%s</td></tr>' % (
            "" if s.get("son") == ts else "off", e(s.get("isim") or "(isimsiz)"),
            ' <span class="tag">rastgele MAC</span>' if random_mac(mac) else "",
            e(s.get("ip", "")), e(s.get("arayuz", "")), e(mac),
            e(s.get("ilk", "")[:16].replace("T", " ")), e(s.get("son", "")[:16].replace("T", " "))))
    p.append('</table><p class="mut">Kaynak: FortiGate DHCP ve ARP tabloları, 15 dakikada bir. Telefonlar "rastgele MAC" kullandığı için aynı telefon zaman zaman yeni cihaz gibi görünebilir.</p></main></body></html>')
    tmp = os.path.join(OUT_DIR, ".cihazlar.tmp")
    with open(tmp, "w", encoding="utf-8") as f:
        f.write("".join(p))
    os.replace(tmp, os.path.join(OUT_DIR, "cihazlar.html"))


def main():
    c = conf()
    if not c.get("host") or not c.get("token"):
        print("fortigate.conf bos: once API anahtarini girin", file=sys.stderr)
        return
    if c.get("yedek", "").lower() == "evet":  # yedek icin yazma izni gerekiyor; varsayilan kapali
        backup(c)
    try:
        devices(c)
    except Exception as e:
        print("cihaz listesi alinamadi:", e, file=sys.stderr)


if __name__ == "__main__":
    main()
