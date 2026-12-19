"""Site engelleme: musteri talep eder, WIT panelden uygular (FortiGate URL filtresi).

Dosyalar (/var/lib/wit-istek, web paneli yazar):
  talepler.jsonl     musteri talepleri ("Bu siteyi engelle")
  engel-istek.jsonl  WIT'in panelden verdigi komutlar: ekle / kaldir / reddet
  engel-durum.json   (bu modul yazar) engelli siteler, talep durumlari, son islem

FortiGate yazma ayari (sadece root okur): /etc/wit-report/fortigate-yazma.conf
    host = 192.168.2.254:11443
    token = <sadece web filtresi yetkili api-user anahtari>
    liste = 90                 (webfilter urlfilter tablo numarasi)
sitelog.py dinleyicisi tick() fonksiyonunu 10 saniyede bir cagirir.
"""
import hashlib
import json
import os
import re
import ssl
import time
import urllib.request

ISTEK = os.environ.get("WIT_ISTEK", "/var/lib/wit-istek")
DATA = os.environ.get("WIT_SITE_DIR", "/var/lib/wit-site")
CONF = "/etc/wit-report/fortigate-yazma.conf"
TALEP = os.path.join(ISTEK, "talepler.jsonl")
KOMUT = os.path.join(ISTEK, "engel-istek.jsonl")
DURUM = os.path.join(ISTEK, "engel-durum.json")
CTX = ssl.create_default_context()
CTX.check_hostname = False
CTX.verify_mode = ssl.CERT_NONE  # FortiGate kendi imzali sertifika; sadece ic ag
_last_refresh = [0]


def talep_id(t):
    return hashlib.sha1(("%s|%s|%s" % (t.get("zaman"), t.get("site"), t.get("kullanici"))).encode()).hexdigest()[:10]


def clean_domain(s):
    s = (s or "").strip().lower()
    s = re.sub(r"^[a-z]+://", "", s).split("/")[0].split(":")[0].lstrip("*.")
    if s.startswith("www."):
        s = s[4:]
    return s if re.fullmatch(r"[a-z0-9-]+(\.[a-z0-9-]+)+", s) and len(s) <= 120 else ""


def conf():
    c = {}
    try:
        for raw in open(CONF, encoding="utf-8"):
            line = raw.split("#", 1)[0].strip()
            if "=" in line:
                k, v = [x.strip() for x in line.split("=", 1)]
                c[k] = v
    except OSError:
        pass
    return c if c.get("host") and c.get("token") else None


def api(c, method, path, body=None):
    data = json.dumps(body).encode() if body is not None else None
    req = urllib.request.Request("https://%s%s" % (c["host"], path), data=data, method=method,
                                 headers={"Authorization": "Bearer " + c["token"], "Content-Type": "application/json"})
    with urllib.request.urlopen(req, context=CTX, timeout=30) as r:
        return json.loads(r.read().decode("utf-8", "replace") or "{}")


def entries(c):
    r = api(c, "GET", "/api/v2/cmdb/webfilter/urlfilter/%s" % c.get("liste", "90")).get("results") or [{}]
    return r[0].get("entries", [])


def load_durum():
    try:
        return json.load(open(DURUM, encoding="utf-8"))
    except Exception:
        return {"engelli": [], "karar": {}, "son": "", "kurulu": False}


def save_durum(d):
    tmp = DURUM + ".tmp"
    with open(tmp, "w", encoding="utf-8") as f:
        json.dump(d, f, ensure_ascii=False)
    os.chmod(tmp, 0o644)
    os.replace(tmp, DURUM)


def refresh(d, c):
    """Engelli siteleri FortiGate'ten okur (gercek durum)."""
    if not c:
        d["kurulu"] = False
        return
    try:
        sites = {}
        for e in entries(c):
            if e.get("action") == "block":
                u = clean_domain(e.get("url", ""))
                if u:
                    sites.setdefault(u, []).append(e.get("id"))
        old = {x["site"]: x for x in d.get("engelli", [])}
        d["engelli"] = [dict(old.get(s, {"site": s, "zaman": "", "kim": "FortiGate"}), site=s) for s in sorted(sites)]
        d["kurulu"] = True
        d["hata"] = ""
    except Exception as ex:
        d["hata"] = "FortiGate'e ulaşılamadı: %s" % ex


def tick(telegram=None):
    """Yeni komutlari uygular, durumu gunceller. Telegram mesajlarini dondurur."""
    msgs = []
    ofs_f = os.path.join(DATA, "engel-ofs")
    try:
        ofs = int(open(ofs_f).read())
    except Exception:
        ofs = 0
    try:
        size = os.path.getsize(KOMUT)
    except OSError:
        size = 0
    if size < ofs:
        ofs = 0
    d = load_durum()
    c = conf()
    changed = False
    if size > ofs:
        with open(KOMUT, encoding="utf-8") as f:
            f.seek(ofs)
            lines = f.read().splitlines()
            ofs = f.tell()
        open(ofs_f, "w").write(str(ofs))
        for ln in lines[-20:]:
            try:
                k = json.loads(ln)
            except Exception:
                continue
            site, islem, kim = clean_domain(k.get("site")), k.get("islem"), k.get("kullanici", "")
            tid = k.get("talep", "")
            try:
                if islem == "reddet":
                    d.setdefault("karar", {})[tid] = ["reddedildi", time.strftime("%d.%m %H:%M"), kim]
                    d["son"] = "Talep reddedildi: %s" % site
                    msgs.append("↩️ Engelleme talebi reddedildi: %s (%s)" % (site, kim))
                elif not site:
                    d["son"] = "Geçersiz site adı."
                elif not c:
                    d["son"] = "FortiGate yazma ayarı yok (/etc/wit-report/fortigate-yazma.conf)."
                elif islem == "ekle":
                    have = {e.get("url") for e in entries(c)}
                    lst = c.get("liste", "90")
                    for url, typ in ((site, "simple"), ("*." + site, "wildcard")):
                        if url not in have:
                            api(c, "POST", "/api/v2/cmdb/webfilter/urlfilter/%s/entries" % lst,
                                {"url": url, "type": typ, "action": "block", "status": "enable"})
                    if tid:
                        d.setdefault("karar", {})[tid] = ["engellendi", time.strftime("%d.%m %H:%M"), kim]
                    d.setdefault("engelli", []).append({"site": site, "zaman": time.strftime("%d.%m.%Y %H:%M"), "kim": kim})
                    d["son"] = "✅ %s engellendi." % site
                    msgs.append("✅ %s engellendi (%s, panelden)." % (site, kim))
                elif islem == "kaldir":
                    lst = c.get("liste", "90")
                    for e in entries(c):
                        if clean_domain(e.get("url", "")) == site:
                            api(c, "DELETE", "/api/v2/cmdb/webfilter/urlfilter/%s/entries/%s" % (lst, e.get("id")))
                    d["engelli"] = [x for x in d.get("engelli", []) if x.get("site") != site]
                    d["son"] = "🔓 %s engeli kaldırıldı." % site
                    msgs.append("🔓 %s engeli kaldırıldı (%s, panelden)." % (site, kim))
                changed = True
            except Exception as ex:
                d["son"] = "❌ İşlem yapılamadı (%s): %s" % (site, ex)
                msgs.append(d["son"])
    if changed or time.time() - _last_refresh[0] > 300:
        refresh(d, c)
        _last_refresh[0] = time.time()
        changed = True
    if changed:
        d["guncel"] = time.strftime("%d.%m.%Y %H:%M:%S")
        save_durum(d)
    if telegram:
        for m in msgs:
            telegram(m)
    return msgs
