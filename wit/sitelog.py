#!/usr/bin/env python3
"""WIT Siteler: hangi cihaz hangi siteyi / uygulamayi kullandi.

FortiGate ikinci syslog cikisi (config log syslogd2) bu makineye UDP ile gonderir.
- utm app-ctrl / webfilter kayitlari: oturum numarasi -> site adi (SNI, sifre cozulmez), uygulama, kategori
- traffic forward kayitlari: oturum numarasi -> gonderilen/alinan bayt
Gunluk ozetler: /var/lib/wit-site/gun-YYYY-MM-DD.json (site.conf: site_gun = 7 gun saklanir)

  sitelog.py           -> dinleyici (wit-site.service)
  sitelog.py --sayfa   -> siteler.html, siteler-dun.html, siteler-7.html (wit-site-sayfa.timer)
"""
import datetime as dt
import html
import ipaddress
import json
import os
import re
import socket
import sys
import time

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import wsite  # noqa: E402
import kisi  # noqa: E402

DATA = os.environ.get("WIT_SITE_DIR", "/var/lib/wit-site")
OUT_DIR = os.environ.get("WIT_OUT_DIR", "/var/lib/wit-report")
PORT = int(os.environ.get("WIT_SYSLOG_PORT", wsite.SYSLOG_PORT))

KV = re.compile(r'(\w+)=("([^"]*)"|\S+)')
GENERIC = {"SSL", "HTTPS.BROWSER", "HTTP.BROWSER", "QUIC", "TCP", "UDP", "HTTP", "HTTPS", "DNS", "SSL_TLSv1.3",
           "SSL_TLSv1.2", "HTTP2", "Web.Client", ""}
FINAL = {"close", "timeout", "server-rst", "client-rst", "deny", "ip-conn"}
SLD = {"com.tr", "net.tr", "org.tr", "gov.tr", "edu.tr", "k12.tr", "bel.tr", "gen.tr", "av.tr", "web.tr", "tv.tr",
       "biz.tr", "info.tr", "co.uk", "org.uk", "ac.uk", "com.au", "co.jp", "com.br", "co.za", "com.cn", "co.in"}
ALIAS = {
    "googlevideo.com": "youtube.com", "ytimg.com": "youtube.com", "youtu.be": "youtube.com", "ggpht.com": "youtube.com",
    "youtube-nocookie.com": "youtube.com", "cdninstagram.com": "instagram.com", "fbcdn.net": "facebook.com",
    "fbsbx.com": "facebook.com", "whatsapp.net": "whatsapp.com", "nflxvideo.net": "netflix.com",
    "nflxso.net": "netflix.com", "nflxext.com": "netflix.com", "tiktokcdn.com": "tiktok.com", "tiktokv.com": "tiktok.com",
    "tiktokcdn-eu.com": "tiktok.com", "ttwstatic.com": "tiktok.com", "byteoversea.com": "tiktok.com",
    "twimg.com": "x.com", "twitter.com": "x.com", "t.co": "x.com", "scdn.co": "spotify.com", "spotifycdn.com": "spotify.com",
    "1drv.com": "onedrive.com", "live.net": "onedrive.com", "gstatic.com": "google.com", "googleapis.com": "google.com",
    "googleusercontent.com": "google.com", "gvt1.com": "google.com", "gvt2.com": "google.com", "teams.microsoft.com": "teams", "skype.com": "teams",
    "icloud-content.com": "icloud.com", "aaplimg.com": "apple.com", "mzstatic.com": "apple.com", "cdn-apple.com": "apple.com",
}
ADS = set("""
doubleclick.net googlesyndication.com googleadservices.com google-analytics.com googletagmanager.com googletagservices.com
2mdn.net adservice.google.com app-measurement.com amazon-adsystem.com cookiebot.com cookielaw.org onetrust.com
rfihub.com sparteo.com lijit.com seedtag.com creativecdn.com bidswitch.net mediago.io pigeoon.com openx.net simpli.fi
sascdn.com smartadserver.com media.net rtb-stack.com smartytech.io smartytouch.co admixer.net connectad.io pem-teads.tv
teads.tv teads.com criteo.com criteo.net taboola.com outbrain.com adnxs.com pubmatic.com rubiconproject.com
casalemedia.com 3lift.com adsrvr.org adform.net moatads.com scorecardresearch.com quantserve.com quantcount.com
chartbeat.com chartbeat.net hotjar.com hotjar.io mc.yandex.ru adriver.ru gemius.pl gemius.com
effectivemeasure.net useinsider.com admatic.com.tr admatic.de adsafeprotected.com doubleverify.com iasds01.com
everesttech.net demdex.net omtrdc.net adobedtm.com sentry.io nr-data.net newrelic.com onesignal.com pushwoosh.com
facebook.net connect.facebook.net branch.io adjust.com appsflyer.com segment.io segment.com mixpanel.com
amplitude.com clarity.ms bat.bing.com adsymptotic.com sharethrough.com yieldmo.com gumgum.com
33across.com sonobi.com indexww.com richaudience.com smaato.net inmobi.com unrulymedia.com spotxchange.com
springserve.com stickyadstv.com tremorhub.com adkernel.com advertising.com ads.yahoo.com
id5-sync.com crwdcntrl.net bluekai.com exelator.com agkn.com tapad.com rlcdn.com liadm.com mathtag.com
contextweb.com districtm.io e-planning.net adition.com improvedigital.com 360yield.com smilewanted.com
admanmedia.com adtelligent.com betweendigital.com adhese.com adocean.pl gemius.com.tr refinery89.com
prebid.org a-mo.net adtrafficquality.google fundingchoicesmessages.google.com imasdk.googleapis.com
ezoic.net ezodn.com ampproject.org cdn.ampproject.org trustarc.com consensu.org quantcast.com usercentrics.eu
adbind.net rapidtag.net pmbmonetize.live vidban.com nextmillmedia.com sharethis.com ex.co mrf.io
didomi.io cookie-script.com iubenda.com tiqcdn.com tealiumiq.com permutive.com permutive.app piano.io tinypass.com
""".split())
SYS = set("""
microsoft.com windowsupdate.com windows.com windows.net msedge.net msftconnecttest.com msftncsi.com msn.com
azureedge.net azurefd.net trafficmanager.net digicert.com sectigo.com usertrust.com globalsign.com letsencrypt.org
lencr.org pki.goog entrust.net eset.com eset.systems esetsoftware.com kaspersky.com kaspersky-labs.com avast.com
avg.com bitdefender.com bitdefender.net sophos.com trendmicro.com symantec.com norton.com mcafee.com
apple.com icloud.com amazonaws.com cloudfront.net akamaihd.net akamaized.net akamai.net akamaiedge.net edgekey.net
edgesuite.net fastly.net fastly-edge.com b-cdn.net jsdelivr.net cloudflare.com cloudflare.net cloudflare-dns.com
ip-api.com ipify.org ifconfig.me ipinfo.io ntp.org pool.ntp.org gvt1.com gvt2.com
adobe.io adobe.com adobelogin.com sfx.ms mozilla.net mozilla.com secomtrust.net cloudflare-ech.com hpwolf.com hp.com
yimg.com media-amazon.com ssl-images-amazon.com px-cloud.net perimeterx.net github.com githubusercontent.com
gstatic.com googleapis.com googleusercontent.com dropboxapi.com office.net msauth.net msftauth.net microsoftonline.com""".split())
# app-name rules
APP_AD = re.compile(r"(^|\.)(Ads|Analytics|Advertising|DoubleClick|AdSense|AdMob)(\.|$)", re.I)
APP_SYS = re.compile(r"(^|\.)(Services|Messaging|Push|Push\.Notification|Notification|Authentication|Update|Windows\.Update|"
                     r"CloudFront|AWS|AWS_IoT|IoT|Store|Play|Telemetry|Login|Accounts|Sync|Certificate|OCSP|CDN|"
                     r"Weather|News)(\.|$)|^(NTP|Teredo|Traceroute|ICMP|SNMP|STUN|SSDP|mDNS|LLMNR|NetBIOS|SMTP|Kerberos|LDAP|"
                     r"Microsoft\.Windows\.Update)$", re.I)


PROXY = re.compile(r"psiphon|ultrasurf|tor\.browser|^tor$|hotspot.?shield|hola|windscribe|protonvpn|nordvpn|expressvpn|"
                   r"surfshark|tunnelbear|betternet|urban.?vpn|zenmate|cyberghost|lantern|freegate|softether|opera.?vpn|"
                   r"touch.?vpn|vpn.?proxy", re.I)


def generic_app(a):
    return a in GENERIC or a.upper().startswith(("SSL", "TLS", "HTTP", "QUIC", "DNS"))


def pretty(site):
    """Uygulama adlari (or. OpenAI.ChatGPT) okunur hale gelir; alan adlari aynen kalir."""
    site = plain(site)
    if site != site.lower():
        parts = site.replace("_", " ").split(".")
        if len(parts) == 2 and parts[1] in ("Web", "Desktop", "Mobile", "Messenger", "Business", "Music", "TV", "Video"):
            return " ".join(parts)
        return parts[-1] + (" (" + " ".join(parts[:-1]) + ")" if len(parts) > 1 else "") if len(parts) == 2 else " ".join(parts)
    return site


def is_sys(site, cat="", secs=0, byt=0):
    if cat == "Güncelleme" or generic_app(plain(site)):
        return True
    if secs > 1800 and byt < 100 * 1024:  # saatlerce acik bekleyen kucuk baglanti (AnyDesk/push bekleme)
        return True
    if site != site.lower():
        return bool(APP_SYS.search(plain(site)))
    p = plain(site).split(".")
    return any(".".join(p[i:]) in SYS for i in range(len(p) - 1))


SITE_NAMES = {
    "tmgrup.com.tr": "Sabah / ATV / A Haber (Turkuvaz)", "iha.com.tr": "İHA", "dha.com.tr": "DHA",
    "aa.com.tr": "Anadolu Ajansı",
}


AD_FILE = os.path.join(DATA, "reklam-listesi.txt")
TALEP = os.environ.get("WIT_TALEP", "/var/lib/wit-istek/talepler.jsonl")
AD_URLS = [  # haftada bir indirilir (sitelog.py --liste)
    ("StevenBlack", "https://raw.githubusercontent.com/StevenBlack/hosts/master/hosts"),
    ("HaGeZi Pro", "https://raw.githubusercontent.com/hagezi/dns-blocklists/main/wildcard/pro-onlydomains.txt"),
]
ADS_EXT = set()


def load_ads():
    global ADS_EXT
    try:
        ADS_EXT = set(x.strip() for x in open(AD_FILE) if x.strip())
    except OSError:
        ADS_EXT = set()


def update_ads():
    import urllib.request
    got = set()
    for name, url in AD_URLS:
        try:
            req = urllib.request.Request(url, headers={"User-Agent": "Mozilla/5.0 wit-izleme"})
            txt = urllib.request.urlopen(req, timeout=120).read().decode("utf-8", "replace")
        except Exception as ex:
            print("%s indirilemedi: %s" % (name, ex))
            continue
        n = 0
        for ln in txt.splitlines():
            ln = ln.split("#", 1)[0].strip().lower()
            if not ln:
                continue
            parts = ln.split()
            d = parts[1] if len(parts) > 1 and parts[0] in ("0.0.0.0", "127.0.0.1") else parts[0]
            d = d.lstrip("*.").rstrip(".")
            if "." in d and d not in ("localhost", "0.0.0.0", "broadcasthost", "local", "localhost.localdomain"):
                got.add(d)
                n += 1
        print("%s: %d adres" % (name, n))
    if len(got) < 1000:
        print("Liste cok kisa, eski liste korunuyor.")
        return
    os.makedirs(DATA, exist_ok=True)
    tmp = AD_FILE + ".tmp"
    with open(tmp, "w") as f:
        f.write("\n".join(sorted(got)))
    os.replace(tmp, AD_FILE)
    print("Toplam %d reklam/izleme adresi kaydedildi." % len(got))


def host_is_ad(h):
    if h != h.lower():  # uygulama adi (or. Google.Ads)
        return bool(APP_AD.search(h))
    p = h.split(".")
    return any(".".join(p[i:]) in ADS or ".".join(p[i:]) in ADS_EXT for i in range(len(p) - 1))


def is_ad(site):
    return site.startswith("ad:") or host_is_ad(site)


def plain(site):
    return site[3:] if site.startswith("ad:") else site


CAT_TR = {
    "Social.Media": "Sosyal medya", "Video/Audio": "Video / müzik", "Collaboration": "İş birliği", "Business": "İş",
    "Cloud.IT": "Bulut hizmeti", "Storage.Backup": "Depolama / yedek", "Web.Client": "Web", "Network.Service": "Ağ servisi",
    "Remote.Access": "Uzaktan erişim", "Email": "E-posta", "Game": "Oyun", "P2P": "P2P (dosya paylaşımı)",
    "Update": "Güncelleme", "General.Interest": "Genel", "Mobile": "Mobil", "Proxy": "Proxy / VPN", "VoIP": "Görüşme",
    "Industrial": "Endüstriyel", "Operational.Technology": "Endüstriyel", "unknown": "",
    "Network.Service": "",
}


def esc(x):
    return html.escape(str(x if x is not None else ""))


def base_domain(h):
    h = (h or "").strip().lower().rstrip(".")
    if not h or "." not in h:
        return ""
    h = h.split(":")[0]
    try:
        ipaddress.ip_address(h)
        return ""
    except ValueError:
        pass
    if h in ALIAS:
        return ALIAS[h]
    p = h.split(".")
    n = 3 if ".".join(p[-2:]) in SLD and len(p) >= 3 else 2
    b = ".".join(p[-n:])
    return ALIAS.get(b, b)


SELF_IP = wsite.URL.split("//")[-1].split(":")[0].split("/")[0]  # izleme makinesinin kendi trafigi sayilmaz
LAN = [ipaddress.ip_network(n, strict=False) for v in wsite.LINES.values() for n in v]
CAM = [ipaddress.ip_network(n, strict=False) for n in wsite.KAMERA]


def lan_ip(ip):
    try:
        a = ipaddress.ip_address(ip)
    except ValueError:
        return False
    return any(a in n for n in LAN) and not any(a in n for n in CAM)


def day_file(d):
    return os.path.join(DATA, "gun-%s.json" % d)


def load_day(d):
    try:
        j = json.load(open(day_file(d)))
    except Exception:
        return {}, {}, {}, []
    agg = {}
    for r in j.get("rows", []):
        agg[(r[0], r[1])] = r[2:]
    return agg, j.get("names", {}), j.get("ev", {}), j.get("vis", [])


def sec_file(d):
    return os.path.join(DATA, "guv-%s.json" % d)


def load_sec(d):
    try:
        j = json.load(open(sec_file(d)))
        return j.get("ev", []), j.get("cnt", {})
    except Exception:
        return [], {}


# ---------------------------------------------------------------- dinleyici
def listen():
    os.makedirs(DATA, exist_ok=True)
    s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    s.setsockopt(socket.SOL_SOCKET, socket.SO_RCVBUF, 4 << 20)
    s.bind(("", PORT))
    s.settimeout(1.0)
    sess = {}  # sid -> [site, app, cat, sent, rcvd, seen]
    today = dt.date.today().isoformat()
    agg, names, ev, vis = load_day(today)
    sec, seccnt = load_sec(today)
    sec_alert = {}
    admin_fail = {}

    def alert(key, text):
        t0 = time.time()
        if t0 - sec_alert.get(key, 0) < 3600:
            return
        sec_alert[key] = t0
        try:
            import threading
            from notify import telegram
            threading.Thread(target=telegram, args=(text,), daemon=True).start()
        except Exception:
            pass

    def devname(ip):
        n = dhcp.get(ip) or names.get(ip) or ""
        return ("%s (%s)" % (n, ip)) if n else ip

    def sec_event(kv):
        typ, sub = kv.get("type"), kv.get("subtype")
        src, dst = kv.get("srcip", ""), kv.get("dstip", "")
        act = kv.get("action", "")
        kind = name = extra = ""
        sev = kv.get("severity", kv.get("level", ""))
        country = ""
        if typ == "utm" and sub == "ips":
            name = kv.get("attack") or kv.get("msg", "")
            kind = "botnet" if kv.get("eventtype") == "botnet" or "botnet" in name.lower() else "saldiri"
            country = kv.get("srccountry", "") if not lan_ip(src) else kv.get("dstcountry", "")
            extra = kv.get("ref", "") if kind == "saldiri" else kv.get("hostname", "")
        elif typ == "utm" and sub == "virus":
            kind, name = "virus", kv.get("virus", "") or kv.get("msg", "")
            extra = kv.get("filename", "") or kv.get("url", "")
            country = kv.get("dstcountry", "")
        elif typ == "utm" and sub == "app-ctrl" and act in ("block", "reset", "dropped"):
            kind, name, extra = "uygulama", kv.get("app", ""), kv.get("hostname", "")
        elif typ == "utm" and sub == "webfilter" and act in ("blocked", "block"):
            kind, name, extra = "web", kv.get("catdesc", "") or kv.get("hostname", ""), kv.get("hostname", "")
        elif typ == "event" and sub == "vpn" and act in ("tunnel-up", "tunnel-down"):
            kind = "vpn"
            src = kv.get("remip", src)
            name = kv.get("xauthuser") or kv.get("user") or kv.get("vpntunnel", "")
            if name in ("N/A", ""):
                name = kv.get("vpntunnel", "")
            extra = kv.get("tunnelip", "") or kv.get("assignip", "")
        elif typ == "event" and sub == "system" and "login" in kv.get("logdesc", "").lower() \
                and "admin" in kv.get("logdesc", "").lower():
            kind, name, extra = "yonetici", kv.get("user", ""), kv.get("ui", "")
            act = kv.get("status", act)
        if not kind:
            return
        seccnt[kind] = seccnt.get(kind, 0) + 1
        sec.append([time.strftime("%H:%M:%S"), kind, src, dst, country, name[:120], sev, act, extra[:160]])
        if len(sec) > 5000:
            del sec[:len(sec) - 5000]
        if kind == "virus":
            alert("v" + src + name, "⚠️ Virüs %s: %s\nCihaz: %s\n%s" % ("engellendi" if act in ("blocked", "block") else "bulundu",
                                                                       name, devname(src), extra))
        elif kind == "botnet":
            alert("b" + src, "⚠️ Zararlı (botnet) bağlantı denemesi\nCihaz: %s → %s\n%s" % (devname(src), dst, name))
        elif kind == "saldiri" and lan_ip(src) and sev in ("high", "critical"):
            alert("i" + src + name, "⚠️ İç ağdan şüpheli trafik (%s)\nCihaz: %s → %s\n%s" % (sev, devname(src), dst, name))
        elif kind == "yonetici" and act == "failed":
            lst = [x for x in admin_fail.get(src, []) if time.time() - x < 600] + [time.time()]
            admin_fail[src] = lst
            if len(lst) >= 5:
                alert("a" + src, "⚠️ FortiGate yönetici girişi: 10 dakikada %d başarısız deneme\nKaynak: %s, kullanıcı: %s" % (len(lst), src, name))
    vis = [v for v in vis if len(v) < 7]  # onceki calismanin acik ziyaret anlik goruntuleri atilir
    last_ev = {}
    vis_open = {}  # (ip, site) -> [baslangic, son, bayt]
    GAP = 300  # 5 dk'dan uzun ara: yeni ziyaret

    def hm_of(ts):
        return time.strftime("%H:%M", time.localtime(ts))

    def close_visit(k, v):
        if v[2] >= 20000 or v[1] - v[0] >= 30:
            vis.append([k[0], hm_of(v[0]), hm_of(v[1]), k[1], v[2], int(v[1] - v[0])])
            if len(vis) > 20000:
                del vis[:len(vis) - 20000]  # (ip, site) -> [up, down, n, first, last, hours, cat, app]
    last_flush = time.time()
    seen_ips = set(ip for ip, _ in agg)
    if not os.path.exists(AD_FILE):
        try:
            update_ads()
        except Exception as ex:
            print("reklam listesi indirilemedi:", ex, flush=True)
    load_ads()
    ads_loaded = time.time()
    print("dinleniyor udp/%d, %d reklam adresi" % (PORT, len(ADS_EXT)), flush=True)

    def add(ip, site, cat, app, up, down, hm, hour, new):
        r = agg.get((ip, site))
        if r is None:
            r = agg[(ip, site)] = [0, 0, 0, hm, hm, 0, cat, app]
        r[0] += up
        r[1] += down
        r[2] += 1 if new else 0
        r[4] = hm
        r[5] |= 1 << hour
        if cat and not r[6]:
            r[6] = cat
        if app and not r[7]:
            r[7] = app
        if new and not site.startswith("ip:") and site != "?":
            k = (ip, site)
            t0 = time.time()
            if t0 - last_ev.get(k, 0) > 600:  # ayni siteye 10 dk icinde tekrar girisler tek satir
                lst = ev.setdefault(ip, [])
                lst.append([hm, site])
                if len(lst) > 300:
                    del lst[:len(lst) - 300]
            last_ev[k] = t0

    def flush():
        # cihaz basina en cok 250 site; kalan "(diger)" altinda toplanir
        per = {}
        for (ip, site), r in agg.items():
            per.setdefault(ip, []).append((site, r))
        for ip, lst in per.items():
            if len(lst) > 250:
                lst.sort(key=lambda x: -(x[1][0] + x[1][1]))
                o = agg.setdefault((ip, "(diğer)"), [0, 0, 0, "", "", 0, "", ""])
                for site, r in lst[250:]:
                    if site == "(diğer)":
                        continue
                    o[0] += r[0]; o[1] += r[1]; o[2] += r[2]; o[5] |= r[5]
                    del agg[(ip, site)]
        rows = [[ip, site] + r for (ip, site), r in agg.items()]
        nowt = time.time()
        for k in [k for k, v in vis_open.items() if v[1] < nowt - GAP]:
            close_visit(k, vis_open.pop(k))
        snap = vis + [[k[0], hm_of(v[0]), hm_of(v[1]), k[1], v[2], int(v[1] - v[0]), 1] for k, v in vis_open.items()
                      if v[2] >= 20000 or v[1] - v[0] >= 30]
        tmp = day_file(today) + ".tmp"
        with open(tmp, "w") as f:
            json.dump({"rows": rows, "names": names, "ev": ev, "vis": snap}, f, ensure_ascii=False, separators=(",", ":"))
        tmp2 = sec_file(today) + ".tmp"
        with open(tmp2, "w") as f:
            json.dump({"cnt": seccnt, "ev": sec}, f, ensure_ascii=False, separators=(",", ":"))
        os.replace(tmp2, sec_file(today))
        os.replace(tmp, day_file(today))
        cut = (dt.date.today() - dt.timedelta(days=wsite.SITE_GUN)).isoformat()
        for fn in os.listdir(DATA):
            if (fn.startswith("gun-") and fn[4:14] < cut) or \
                    (fn.startswith("guv-") and fn[4:14] < (dt.date.today() - dt.timedelta(days=30)).isoformat()):
                os.remove(os.path.join(DATA, fn))

    last_live = 0
    dhcp = {}
    talep_ofs = [0]
    try:
        talep_ofs[0] = int(open(os.path.join(DATA, "talep-ofs")).read())
    except Exception:
        try:
            talep_ofs[0] = os.path.getsize(TALEP)
        except OSError:
            pass

    def check_talep():
        try:
            size = os.path.getsize(TALEP)
        except OSError:
            return
        if size < talep_ofs[0]:
            talep_ofs[0] = 0
        if size == talep_ofs[0]:
            return
        with open(TALEP, encoding="utf-8") as f:
            f.seek(talep_ofs[0])
            lines = f.read().splitlines()
            talep_ofs[0] = f.tell()
        open(os.path.join(DATA, "talep-ofs"), "w").write(str(talep_ofs[0]))
        for ln in lines[-10:]:
            try:
                t = json.loads(ln)
            except Exception:
                continue
            try:
                import threading
                from notify import telegram
                threading.Thread(target=telegram, args=(
                    "🚫 Engelleme talebi (%s)\nSite: %s\nTalep eden: %s%s\nOnaylamak için: %s/engeller" % (
                        t.get("zaman", ""), t.get("site", ""), t.get("kullanici", ""),
                        ("\nNot: " + t["not"]) if t.get("not") else "", wsite.URL.rstrip("/")),), daemon=True).start()
            except Exception:
                pass

    engel_busy = [False]

    def engel_tick():
        if engel_busy[0]:
            return
        engel_busy[0] = True

        def run():
            try:
                import engel
                from notify import telegram
                engel.tick(telegram)
            except Exception as ex:
                print("engel hatasi:", ex, flush=True)
            finally:
                engel_busy[0] = False
        import threading
        threading.Thread(target=run, daemon=True).start()

    def write_live():
        nowt = time.time()
        snap = vis + [[k[0], hm_of(v[0]), hm_of(v[1]), k[1], v[2], int(v[1] - v[0]), 1] for k, v in vis_open.items()
                      if v[2] >= 20000 or v[1] - v[0] >= 30]
        snap.sort(key=lambda v: (v[1], v[2]), reverse=True)
        out = []
        for v in snap[:3000]:
            ip, site = v[0], v[3]
            if ip == SELF_IP:
                continue
            r = agg.get((ip, site))
            cat = r[6] if r and r[6] != "Ağ servisi" else ""
            nm = dhcp.get(ip) or ""
            if not nm or "\ufffd" in nm:
                nm = names.get(ip) or nm
            out.append([ip, nm.replace("\ufffd", "ı"), pretty(site), SITE_NAMES.get(site, ""), cat, v[1],
                        v[2], v[5], v[4], 1 if len(v) > 6 else 0, 1 if is_ad(site) else 0, 1 if is_sys(site, cat, v[5], v[4]) else 0])
        tmp = os.path.join(OUT_DIR, ".ziyaretler.json.tmp")
        with open(tmp, "w") as f:
            json.dump({"t": time.strftime("%d.%m.%Y %H:%M:%S", time.localtime(nowt)), "rows": out}, f,
                      ensure_ascii=False, separators=(",", ":"))
        os.replace(tmp, os.path.join(OUT_DIR, "ziyaretler.json"))

    while True:
        try:
            data = s.recv(16384)
        except socket.timeout:
            data = None
        except OSError:
            continue
        now = time.time()
        if data and (b'subtype="ips"' in data or b'subtype="virus"' in data or b'type="event"' in data):
            try:
                sec_event({m.group(1): (m.group(3) if m.group(3) is not None else m.group(2))
                           for m in KV.finditer(data.decode("utf-8", "tr"))})
            except Exception as ex:
                print("guvenlik kaydi hatasi:", ex, flush=True)
        if data and (b'type="traffic"' in data or b'subtype="app-ctrl"' in data or b'subtype="webfilter"' in data):
            try:
                kv = {m.group(1): (m.group(3) if m.group(3) is not None else m.group(2))
                      for m in KV.finditer(data.decode("utf-8", "tr"))}
            except Exception:
                kv = {}
            if kv.get("subtype") in ("app-ctrl", "webfilter") and kv.get("action") in ("block", "blocked", "reset", "dropped"):
                sec_event(kv)
            sid = kv.get("sessionid")
            src = kv.get("srcip", "")
            if sid and lan_ip(src) and src != SELF_IP and kv.get("dstintf") in wsite.WAN:
                e = sess.get(sid)
                if e is None:
                    e = sess[sid] = ["", "", "", None, None, now]
                e[5] = now
                host = kv.get("hostname", "")
                if host and not e[0]:
                    b = base_domain(host)
                    hl = host.lower().rstrip(".")
                    e[0] = ("ad:" + b) if b and not host_is_ad(b) and host_is_ad(hl) else b
                app = kv.get("app", "")
                if app and not generic_app(app) and not e[1]:
                    e[1] = app
                    if PROXY.search(app):
                        alert("p" + src + app, "🚨 Engel aşma / VPN programı kullanılıyor: %s\nCihaz: %s\nBu program firewall denetimini atlatır."
                              % (pretty(app), devname(src)))
                cat = kv.get("catdesc") or ("" if generic_app(app) else CAT_TR.get(kv.get("appcat", ""), kv.get("appcat", "")))
                if cat and not e[2]:
                    e[2] = cat
                if kv.get("srcname") and (src not in names or "\ufffd" in names[src]):
                    names[src] = kv["srcname"]
                if kv.get("type") == "traffic":
                    try:
                        sb, rb = int(kv.get("sentbyte", 0)), int(kv.get("rcvdbyte", 0))
                    except ValueError:
                        sb = rb = 0
                    new = e[3] is None
                    if new:
                        if "sentdelta" in kv:
                            up, down = int(kv.get("sentdelta", 0) or 0), int(kv.get("rcvddelta", 0) or 0)
                        else:
                            up, down = sb, rb
                    else:
                        up, down = sb - e[3], rb - e[4]
                        if up < 0 or down < 0:
                            up, down = sb, rb
                    e[3], e[4] = sb, rb
                    site = e[0] or e[1]
                    if not site:
                        dip = kv.get("dstip", "")
                        site = "ip:" + ".".join(dip.split(".")[:3]) + ".0" if dip.count(".") == 3 else "?"
                    t = dt.datetime.now()
                    if up or down or new:
                        add(src, site, e[2], e[1], up, down, t.strftime("%H:%M"), t.hour, new)
                    if not site.startswith("ip:") and site != "?":
                        try:
                            dur = int(kv.get("duration", 0) or 0)
                        except ValueError:
                            dur = 0
                        midnight = time.mktime(t.replace(hour=0, minute=0, second=0, microsecond=0).timetuple())
                        s0 = max(now - dur, midnight)
                        k = (src, site)
                        v = vis_open.get(k)
                        if v and s0 <= v[1] + GAP:
                            v[0] = min(v[0], s0)
                            v[1] = max(v[1], now)
                            v[2] += up + down
                        else:
                            if v:
                                close_visit(k, v)
                            vis_open[k] = [s0, now, up + down]
                    if kv.get("action") in FINAL:
                        sess.pop(sid, None)
        if now - last_live >= 10:
            try:
                if now - last_flush >= 60 or not dhcp:
                    try:
                        dhcp = json.load(open(os.path.join(OUT_DIR, "dhcp.json")))
                    except Exception:
                        dhcp = {"": ""}
                    kisi.apply(dhcp)
                    check_talep()
                write_live()
                engel_tick()
            except Exception as ex:
                print("canli yazma hatasi:", ex, flush=True)
            last_live = now
        if now - ads_loaded > 6 * 3600:
            load_ads()
            ads_loaded = now
        if now - last_flush >= 60:
            d = dt.date.today().isoformat()
            try:
                flush()
            except Exception as ex:
                print("yazma hatasi:", ex, flush=True)
            if d != today:  # gun degisti
                today, agg, ev, vis = d, {}, {}, []
                sec, seccnt = [], {}
                vis_open.clear()
                last_ev.clear()
            for k in [k for k, v in sess.items() if now - v[5] > 1800]:
                del sess[k]
            last_flush = now


# ---------------------------------------------------------------- sayfa
def fmt_b(b):
    for u in ("B", "KB", "MB", "GB", "TB"):
        if b < 1024 or u == "TB":
            return ("%.0f %s" if u in ("B", "KB") else "%.1f %s") % (b, u)
        b /= 1024.0


def hours_txt(mask):
    hs = [h for h in range(24) if mask >> h & 1]
    if not hs:
        return ""
    out, a = [], hs[0]
    prev = a
    for h in hs[1:] + [None]:
        if h is not None and h == prev + 1:
            prev = h
            continue
        out.append("%02d–%02d" % (a, prev + 1))
        if h is not None:
            a = prev = h
    return ", ".join(out)


def pages():
    load_ads()
    try:
        import flow
        company = flow.company
        head = flow.HEAD if hasattr(flow, "HEAD") else None
    except Exception:
        flow, company, head = None, (lambda ip: None), None
    from nav import header as nav_header
    names = {}
    try:
        names.update(json.load(open(os.path.join(OUT_DIR, "dhcp.json"))))
    except Exception:
        pass
    try:
        for ln in open("/etc/wit-report/cihazlar.conf", encoding="utf-8"):
            ln = ln.split("#", 1)[0]
            if "=" in ln:
                k, v = [x.strip() for x in ln.split("=", 1)]
                if k.count(".") == 3 and v:
                    names[k] = v
    except OSError:
        pass

    td = dt.date.today()
    days = {(td - dt.timedelta(days=i)).isoformat(): load_day((td - dt.timedelta(days=i)).isoformat())
            for i in range(wsite.SITE_GUN)}
    for _a, nm, _e, _v in days.values():
        for k, v in nm.items():
            names.setdefault(k, v)
    dept = kisi.apply(names)
    comp_cache = {}

    def label(site):
        if site.startswith("ip:"):
            ip = site[3:]
            if ip not in comp_cache:
                try:
                    comp_cache[ip] = company(ip) or ""
                except Exception:
                    comp_cache[ip] = ""
            c = comp_cache[ip]
            return (c + " " if c else "") + "(" + ip[:-1] + "x)", True
        if site in SITE_NAMES:
            return "%s (%s)" % (SITE_NAMES[site], site), False
        return site, False

    def dev(ip):
        n = names.get(ip)
        return ("<b>%s</b> <span class='mut'>%s</span>" % (esc(n), esc(ip))) if n else "<b>%s</b>" % esc(ip)

    css = """<!DOCTYPE html><html lang="tr"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1">
<meta http-equiv="refresh" content="300"><title>WIT – Siteler</title><style>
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
    upd = dt.datetime.now().strftime("%d.%m.%Y %H:%M")
    yest = (td - dt.timedelta(days=1)).isoformat()
    specs = [("siteler.html", "Bugün (%s)" % td.strftime("%d.%m"), [td.isoformat()]), ("siteler-dun.html", "Dün (%s.%s)" % (yest[8:10], yest[5:7]), [yest]),
             ("siteler-7.html", "Son %d gün (%s–%s)" % (wsite.SITE_GUN, (td - dt.timedelta(days=wsite.SITE_GUN - 1)).strftime("%d.%m"), td.strftime("%d.%m")), sorted(days))]
    for fname, title, dlist in specs:
        multi = len(dlist) > 1
        dev_site = {}   # ip -> site -> [up, down, n, first, last, hours, cat, app, daycount]
        for d in dlist:
            agg = days.get(d, ({}, {}, {}, []))[0]
            dd = d[8:10] + "." + d[5:7]
            for (ip, site), r in agg.items():
                if r[6] == "Ağ servisi":
                    r = list(r)
                    r[6] = ""
                if is_ad(site):
                    site = "Reklam ve izleme siteleri"
                    r = list(r)
                    r[6] = "Reklam / izleme"
                x = dev_site.setdefault(ip, {}).get(site)
                if x is None:
                    dev_site[ip][site] = list(r) + [1, (dd + " " + r[3]) if r[3] else dd, (dd + " " + r[4]) if r[4] else dd, [dd]]
                else:
                    x[0] += r[0]; x[1] += r[1]; x[2] += r[2]; x[5] |= r[5]; x[8] += 1
                    x[6] = x[6] or r[6]; x[7] = x[7] or r[7]
                    x[10] = (dd + " " + r[4]) if r[4] else dd
                    x[11].append(dd)
        site_tot, cat_tot, dev_tot = {}, {}, {}
        for ip, ss in dev_site.items():
            for site, r in ss.items():
                t = site_tot.setdefault(site, [0, 0, set(), r[6], r[7]])
                t[0] += r[0]; t[1] += r[1]; t[2].add(ip)
                t[3] = t[3] or r[6]; t[4] = t[4] or r[7]
                c = r[6] or "Diğer / bilinmiyor"
                cat_tot[c] = cat_tot.get(c, 0) + r[0] + r[1]
                dt_ = dev_tot.setdefault(ip, [0, 0])
                dt_[0] += r[0]; dt_[1] += r[1]

        p = [css, nav_header("siteler.html", upd, "5 dakikada bir yenilenir"), "<main>"]
        p.append('<div class="per">%s</div>' % "".join(
            '<a href="%s"%s>%s</a>' % (f, ' class="on"' if f == fname else "", esc(t)) for f, t, _ in specs))
        if not dev_site:
            p.append('<div class="card">Bu dönem için henüz kayıt yok. Veriler FortiGate kayıtları geldikçe birkaç dakika içinde görünür.</div>')
        else:
            tot = sum(cat_tot.values()) or 1
            p.append('<div class="grid2"><div class="card"><b>Kategoriler</b><table>')
            for c, b in sorted(cat_tot.items(), key=lambda kv: -kv[1])[:10]:
                pct = 100.0 * b / tot
                p.append('<tr><td>%s</td><td class="n">%s</td><td style="width:150px"><span class="bar" style="width:%dpx"></span> %%%.0f</td></tr>'
                         % (esc(c), fmt_b(b), max(2, int(pct * 1.2)), pct))
            p.append('</table></div><div class="card"><b>En çok kullanan cihazlar</b><table>')
            for ip, (u, d) in sorted(dev_tot.items(), key=lambda kv: -(kv[1][0] + kv[1][1]))[:10]:
                p.append('<tr><td>%s</td><td class="n">↓ %s</td><td class="n">↑ %s</td></tr>' % (dev(ip), fmt_b(d), fmt_b(u)))
            p.append('</table></div></div>')

            p.append('<h2>En çok kullanılan siteler ve uygulamalar</h2><div class="card">'
                     '<p class="mut" style="margin-top:0">Bir siteye tıklayınca onu kullanan cihazlar açılır.</p>')
            for k, (site, (u, d, ips, cat, app)) in enumerate(sorted(site_tot.items(), key=lambda kv: -(kv[1][0] + kv[1][1]))[:40]):
                lb, isip = label(site)
                tags = "".join(' <span class="tag">%s</span>' % esc(x) for x in (app if app and app.lower() not in site.lower() else "", cat) if x)
                p.append('<details><summary><b>%s</b>%s — ↓ %s · ↑ %s · %d cihaz</summary><table><tr><th>Cihaz</th><th>%s</th><th class="n">İndirme</th><th class="n">Yükleme</th></tr>'
                         % (esc(lb), tags, fmt_b(d), fmt_b(u), len(ips), "İlk → son giriş (günler)" if multi else "İlk–son giriş · saatler"))
                rows = sorted(((ip, dev_site[ip][site]) for ip in ips), key=lambda x: -(x[1][0] + x[1][1]))[:15]
                for ip, r in rows:
                    p.append('<tr><td>%s</td><td class="mut">%s</td><td class="n">%s</td><td class="n">%s</td></tr>'
                             % (dev(ip), esc(("%s → %s (%s)" % (r[9], r[10], ", ".join(r[11]))) if multi else "%s–%s · saat %s" % (r[3], r[4], hours_txt(r[5]))), fmt_b(r[1]), fmt_b(r[0])))
                p.append("</table></details>")
            p.append("</div>")

            p.append('<h2>Cihaz cihaz</h2><div class="card"><input class="q" placeholder="Cihaz adı veya IP ara…" '
                     'oninput="var q=this.value.toLowerCase();document.querySelectorAll(\'.dv\').forEach(function(e){e.style.display=e.dataset.k.indexOf(q)<0?\'none\':\'\'})">')
            for ip, (u, d) in sorted(dev_tot.items(), key=lambda kv: -(kv[1][0] + kv[1][1]))[:80]:
                ss = sorted(dev_site[ip].items(), key=lambda kv: -(kv[1][0] + kv[1][1]))
                p.append('<details class="dv" data-k="%s"><summary>%s — ↓ %s · ↑ %s · %d site</summary><table><tr><th>Site / uygulama</th><th>Kategori</th><th>%s</th><th class="n">İndirme</th><th class="n">Yükleme</th></tr>'
                         % (esc((names.get(ip, "") + " " + ip).lower()), dev(ip), fmt_b(d), fmt_b(u), len(ss), "İlk → son giriş (günler)" if multi else "İlk–son giriş · saatler"))
                for site, r in ss[:25]:
                    lb, _ = label(site)
                    when = ("%s → %s (%s)" % (r[9], r[10], ", ".join(r[11]))) if multi else ("%s–%s · saat %s" % (r[3], r[4], hours_txt(r[5])) if r[3] else "")
                    p.append('<tr><td>%s%s</td><td class="mut">%s</td><td class="mut">%s</td><td class="n">%s</td><td class="n">%s</td></tr>'
                             % (esc(lb), (' <span class="tag">%s</span>' % esc(r[7])) if r[7] and r[7].lower() not in site.lower() else "",
                                esc(r[6]), esc(when), fmt_b(r[1]), fmt_b(r[0])))
                p.append("</table>")
                evs = []
                for d in dlist:
                    for hm, site in days.get(d, ({}, {}, {}, []))[2].get(ip, []):
                        evs.append((d, hm, site))
                if evs:
                    evs = evs[-150:][::-1]
                    p.append('<details style="border:0"><summary class="mut">⏱ Zaman akışı: hangi saatte hangi siteye girdi (son %d giriş)</summary><table><tr><th>Tarih</th><th>Saat</th><th>Site</th></tr>' % len(evs))
                    for d, hm, site in evs:
                        p.append('<tr><td class="mut">%s</td><td>%s</td><td>%s</td></tr>' % (d[8:10] + "." + d[5:7] + "." + d[:4], esc(hm), esc(site)))
                    p.append("</table></details>")
                p.append("</details>")
            p.append("</div>")
        p.append('<p class="mut">Kaynak: FortiGate uygulama kontrolü kayıtları. Şifreli bağlantılarda yalnızca sitenin adı görülür; '
                 'açılan sayfalar, aramalar ve içerik görülmez ve kaydedilmez. Adı görülemeyen bağlantılar IP adresinin sahibi şirketle gösterilir. '
                 'Kayıtlar %d gün saklanır. Çalışanların bu izlemeden haberdar edilmesi (KVKK) işverenin sorumluluğundadır.</p></main></body></html>'
                 % wsite.SITE_GUN)
        tmp = os.path.join(OUT_DIR, "." + fname + ".tmp")
        with open(tmp, "w", encoding="utf-8") as f:
            f.write("".join(p))
        os.replace(tmp, os.path.join(OUT_DIR, fname))

    # ---- Ziyaretler: kim hangi siteye ne zaman girdi, ne kadar kaldi
    vspecs = [("ziyaretler.html", specs[0][1], specs[0][2]), ("ziyaretler-dun.html", specs[1][1], specs[1][2]),
              ("ziyaretler-7.html", specs[2][1], specs[2][2])]
    for fname, title, dlist in vspecs:
        if fname == "ziyaretler.html":
            p = [css.replace("WIT – Siteler", "WIT – Ziyaretler").replace('<meta http-equiv="refresh" content="300">', ""),
                 nav_header("ziyaretler.html", upd, "canlı · 10 saniyede bir"), "<main>"]
            p.append('<div class="per">%s</div>' % "".join(
                '<a href="%s"%s>%s</a>' % (f, ' class="on"' if f == fname else "", esc(t)) for f, t, _ in vspecs))
            p.append(LIVE_HTML)
            p.append('<p class="mut">%s</p></main>%s</body></html>' % (VIS_NOTE, LIVE_JS))
            tmp = os.path.join(OUT_DIR, "." + fname + ".tmp")
            with open(tmp, "w", encoding="utf-8") as f:
                f.write("".join(p))
            os.replace(tmp, os.path.join(OUT_DIR, fname))
            continue
        rows = []
        for d in dlist:
            agg, _n, _e, vis = days.get(d, ({}, {}, {}, []))
            for v in vis:
                cat = (agg.get((v[0], v[3])) or [""] * 8)[6]
                if cat == "Ağ servisi":
                    cat = ""
                rows.append((d, v, cat))
        rows.sort(key=lambda x: (x[0], x[1][1], x[1][2]), reverse=True)
        p = [css.replace("WIT – Siteler", "WIT – Ziyaretler"),
             nav_header("ziyaretler.html", upd, "5 dakikada bir yenilenir"), "<main>"]
        p.append('<div class="per">%s</div>' % "".join(
            '<a href="%s"%s>%s</a>' % (f, ' class="on"' if f == fname else "", esc(t)) for f, t, _ in vspecs))
        nad = sum(1 for _d, v, _c in rows if is_ad(v[3]))
        rows = [x for x in rows if x[1][0] != SELF_IP]
        nsy = sum(1 for _d, v, c in rows if not is_ad(v[3]) and is_sys(v[3], c, v[5], v[4]))
        p.append('<style>tr.ad{display:none}body.ads tr.ad{display:table-row}tr.ad td{opacity:.55}</style>'
                 '<div class="card"><input class="q" placeholder="Cihaz adı, IP veya site ara… (ör. instagram, 192.168.2.62)" '
                 'oninput="var q=this.value.toLowerCase();document.querySelectorAll(\'tr.zv\').forEach(function(e){e.style.display=e.dataset.k.indexOf(q)<0?\'none\':\'\'})">'
                 '<label class="mut" style="display:block;margin:0 0 8px"><input type="checkbox" onchange="document.body.classList.toggle(\'ads\',this.checked)"> '
                 'Reklam, izleme ve çerez bağlantılarını da göster (%d kayıt gizli)</label>'
                 '<style>tr.sy{display:none}body.sys tr.sy{display:table-row}tr.sy td{opacity:.55}</style>'
                 '<label class="mut" style="display:block;margin:0 0 8px"><input type="checkbox" onchange="document.body.classList.toggle(\'sys\',this.checked)"> '
                 'Arka plan bağlantılarını da göster: Windows güncelleme, antivirüs, sertifika, CDN (%d kayıt gizli)</label>' % (nad, nsy))
        if not rows:
            p.append('<p class="mut">Bu dönem için henüz ziyaret kaydı yok.</p>')
        else:
            p.append('<table><tr><th>Cihaz</th><th>Site</th><th>Tarih</th><th>Giriş – çıkış</th><th class="n">Kaldığı süre</th><th class="n">Veri</th></tr>')
            for d, v, cat in rows[:4000]:
                ip, st, en, site, byt, secs = v[:6]
                still = len(v) > 6
                m = int(round(secs / 60.0))
                dur = "1 dk'dan az" if secs < 60 else ("%d dk" % m if m < 60 else "%d sa %d dk" % (m // 60, m % 60))
                nm = names.get(ip, "")
                lb = ("%s <span class='mut'>(%s)</span>" % (esc(SITE_NAMES[site]), esc(site))) if site in SITE_NAMES else esc(pretty(site))
                p.append('<tr class="zv%s" data-k="%s"><td>%s</td><td><b>%s</b>%s</td><td class="mut">%s</td><td>%s – %s</td><td class="n"><b>%s</b></td><td class="n">%s</td></tr>'
                         % (" ad" if is_ad(site) else (" sy" if is_sys(site, cat, secs, byt) else ""), esc((nm + " " + ip + " " + site + " " + SITE_NAMES.get(site, "")).lower()),
                            ("<b>%s</b> <span class='mut'>(%s)</span>" % (esc(nm), esc(ip))) if nm else "<b>%s</b>" % esc(ip),
                            lb, (' <span class="tag">%s</span>' % esc(cat)) if cat else "",
                            d[8:10] + "." + d[5:7] + "." + d[:4], esc(st), "<i>hâlâ açık</i>" if still else esc(en), dur, fmt_b(byt)))
            p.append("</table>")
            if len(rows) > 4000:
                p.append('<p class="mut">En yeni 4000 ziyaret gösteriliyor (toplam %d).</p>' % len(rows))
        p.append('</div><p class="mut">%s</p></main></body></html>' % VIS_NOTE)
        tmp = os.path.join(OUT_DIR, "." + fname + ".tmp")
        with open(tmp, "w", encoding="utf-8") as f:
            f.write("".join(p))
        os.replace(tmp, os.path.join(OUT_DIR, fname))

    sec_pages(css, nav_header, names, company, upd)
    kisiler_page(css, nav_header, upd)
    zaman_pages(css, nav_header, names, dept, days, upd)


KIND_TR = {"saldiri": "Saldırı (IPS)", "botnet": "Botnet / zararlı bağlantı", "virus": "Virüs",
           "uygulama": "Engellenen uygulama", "web": "Engellenen site", "vpn": "VPN bağlantısı",
           "yonetici": "FortiGate yönetici girişi"}
ACT_TR = {"dropped": "engellendi", "reset": "engellendi", "blocked": "engellendi", "block": "engellendi",
          "detected": "tespit edildi", "pass": "geçti", "pass_session": "geçti", "tunnel-up": "bağlandı",
          "tunnel-down": "ayrıldı", "success": "başarılı", "failed": "BAŞARISIZ", "login": "giriş"}


def sec_pages(css, nav_header, names, company, upd):
    td = dt.date.today()
    specs = [("guvenlik.html", "Bugün (%s)" % td.strftime("%d.%m"), 1), ("guvenlik-7.html", "Son 7 gün", 7),
             ("guvenlik-30.html", "Son 30 gün", 30)]
    cache = {}

    def comp(ip):
        if ip not in cache:
            try:
                cache[ip] = company(ip) or ""
            except Exception:
                cache[ip] = ""
        return cache[ip]

    def who(ip):
        if lan_ip(ip) or ip.startswith(("192.168.", "10.", "172.")):
            n = names.get(ip)
            return ("<b>%s</b> <span class='mut'>(%s)</span>" % (esc(n), esc(ip))) if n else "<b>%s</b>" % esc(ip)
        c = comp(ip)
        return "%s%s" % (esc(ip), (" <span class='mut'>%s</span>" % esc(c)) if c else "")

    for fname, title, ndays in specs:
        evs, cnt = [], {}
        for i in range(ndays - 1, -1, -1):
            d = (td - dt.timedelta(days=i)).isoformat()
            e, c = load_sec(d)
            dd = d[8:10] + "." + d[5:7] + "." + d[:4]
            evs += [[dd] + x for x in e]
            for k, v in c.items():
                cnt[k] = cnt.get(k, 0) + v
        p = [css.replace("WIT – Siteler", "WIT – Güvenlik"), nav_header("guvenlik.html", upd, "5 dakikada bir yenilenir"), "<main>"]
        p.append('<div class="per">%s</div>' % "".join(
            '<a href="%s"%s>%s</a>' % (f, ' class="on"' if f == fname else "", esc(t)) for f, t, _ in specs))
        # kartlar
        att = [x for x in evs if x[2] == "saldiri"]
        blocked = sum(1 for x in att if x[8] in ("dropped", "reset", "blocked", "block"))
        adm_fail = sum(1 for x in evs if x[2] == "yonetici" and x[8] == "failed")
        cards = [("Engellenen saldırı", blocked, "İnternetten gelen saldırı denemeleri"),
                 ("Virüs", cnt.get("virus", 0), "İndirilen dosyalarda / e-postada"),
                 ("Botnet / zararlı", cnt.get("botnet", 0), "Zararlı sunuculara bağlanma denemesi"),
                 ("Engellenen uygulama / site", cnt.get("uygulama", 0) + cnt.get("web", 0), "Kurallara takılan"),
                 ("Başarısız yönetici girişi", adm_fail, "FortiGate şifre denemeleri"),
                 ("VPN bağlantısı", sum(1 for x in evs if x[2] == "vpn" and x[8] == "tunnel-up"), "Dışarıdan bağlananlar")]
        p.append('<div style="display:grid;grid-template-columns:repeat(auto-fit,minmax(170px,1fr));gap:12px;margin-bottom:14px">')
        for t, n, d in cards:
            warn = n and t in ("Virüs", "Botnet / zararlı", "Başarısız yönetici girişi")
            p.append('<div class="card" style="margin:0%s"><div class="mut">%s</div><div style="font-size:28px;font-weight:700">%d</div><div class="mut">%s</div></div>'
                     % (";border-color:#d93025" if warn else "", esc(t), n, esc(d)))
        p.append("</div>")
        # dikkat
        imp = [x for x in evs if x[2] in ("virus", "botnet") or (x[2] == "saldiri" and lan_ip(x[3]))
               or (x[2] == "yonetici" and x[8] == "failed")]
        p.append('<h2>Dikkat gerektirenler</h2><div class="card">')
        if not imp:
            p.append('<p class="mut" style="margin:0">✅ Bu dönemde virüs, zararlı bağlantı, iç ağdan saldırı ya da başarısız yönetici girişi yok.</p>')
        else:
            p.append('<table><tr><th>Tarih</th><th>Saat</th><th>Tür</th><th>Cihaz / kaynak</th><th>Ayrıntı</th><th>Sonuç</th></tr>')
            for x in imp[::-1][:200]:
                p.append('<tr><td class="mut">%s</td><td>%s</td><td>%s</td><td>%s</td><td>%s<br><span class="mut">%s</span></td><td>%s</td></tr>'
                         % (x[0], x[1][:5], esc(KIND_TR.get(x[2], x[2])), who(x[3]), esc(x[6]), esc(x[9]),
                            esc(ACT_TR.get(x[8], x[8]))))
            p.append("</table>")
        p.append("</div>")
        # saldirilar
        if att:
            by = {}
            for x in att:
                k = x[6] or "?"
                b = by.setdefault(k, [0, {}, {}, x[7]])
                b[0] += 1
                b[1][x[5] or "?"] = b[1].get(x[5] or "?", 0) + 1
                a = ACT_TR.get(x[8], x[8])
                b[2][a] = b[2].get(a, 0) + 1
            p.append('<h2>En sık saldırı türleri</h2><div class="card"><table><tr><th>Saldırı</th><th class="n">Sayı</th><th>Önem</th><th>Ülkeler</th><th>Sonuç</th></tr>')
            for k, (n, cs, acts, sev) in sorted(by.items(), key=lambda kv: -kv[1][0])[:25]:
                p.append('<tr><td>%s</td><td class="n">%d</td><td class="mut">%s</td><td class="mut">%s</td><td class="mut">%s</td></tr>'
                         % (esc(k), n, esc(sev), esc(", ".join("%s %d" % c for c in sorted(cs.items(), key=lambda c: -c[1])[:4])),
                            esc(", ".join("%s %d" % a for a in acts.items()))))
            p.append("</table></div>")
            ips = {}
            for x in att:
                if not lan_ip(x[3]):
                    ips[x[3]] = ips.get(x[3], [0, x[5]])
                    ips[x[3]][0] += 1
            if ips:
                p.append('<h2>En çok saldıran adresler</h2><div class="card"><table><tr><th>Adres</th><th>Ülke</th><th class="n">Deneme</th></tr>')
                for ip, (n, c) in sorted(ips.items(), key=lambda kv: -kv[1][0])[:20]:
                    p.append('<tr><td>%s</td><td class="mut">%s</td><td class="n">%d</td></tr>' % (who(ip), esc(c), n))
                p.append("</table></div>")
        for kind, baslik, cols in (("vpn", "VPN bağlantıları", "Kullanıcı / tünel"), ("yonetici", "FortiGate yönetici girişleri", "Kullanıcı"),
                                   ("uygulama", "Engellenen uygulamalar", "Uygulama"), ("web", "Engellenen siteler", "Kategori / site")):
            lst = [x for x in evs if x[2] == kind]
            if not lst:
                continue
            p.append('<h2>%s</h2><div class="card"><table><tr><th>Tarih</th><th>Saat</th><th>%s</th><th>Kaynak</th><th>Ayrıntı</th><th>Durum</th></tr>' % (baslik, cols))
            for x in lst[::-1][:150]:
                p.append('<tr><td class="mut">%s</td><td>%s</td><td><b>%s</b></td><td>%s</td><td class="mut">%s</td><td>%s</td></tr>'
                         % (x[0], x[1][:5], esc(x[6]), who(x[3]), esc(x[9]), esc(ACT_TR.get(x[8], x[8]))))
            p.append("</table></div>")
        p.append('<p class="mut">Kaynak: FortiGate saldırı önleme (IPS), virüs tarama, uygulama kontrolü ve sistem kayıtları. '
                 'İnternetten gelen otomatik tarama ve saldırı denemeleri her şirkette olağandır; "engellendi" olanlar FortiGate tarafından durdurulmuştur. '
                 'Virüs, botnet ve tekrarlanan başarısız yönetici girişleri Telegram ile bildirilir. Kayıtlar 30 gün saklanır.</p></main></body></html>')
        tmp = os.path.join(OUT_DIR, "." + fname + ".tmp")
        with open(tmp, "w", encoding="utf-8") as f:
            f.write("".join(p))
        os.replace(tmp, os.path.join(OUT_DIR, fname))
    sec_summary(css, nav_header, names, upd)


def sec_summary(css, nav_header, names, upd):
    """Musteri icin sade guvenlik ozeti (IP ve saldiri ayrintisi yok)."""
    td = dt.date.today()
    per = {}
    allev = []
    for i in range(29, -1, -1):
        d = (td - dt.timedelta(days=i)).isoformat()
        e, _c = load_sec(d)
        dd = d[8:10] + "." + d[5:7] + "." + d[:4]
        for x in e:
            allev.append([i, dd] + x)
    for label, days in (("Bugün", 1), ("Son 7 gün", 7), ("Son 30 gün", 30)):
        ev = [x for x in allev if x[0] < days]
        per[label] = {
            "saldiri": sum(1 for x in ev if x[3] == "saldiri" and x[9] in ("dropped", "reset", "blocked", "block")),
            "virus": sum(1 for x in ev if x[3] == "virus"),
            "botnet": sum(1 for x in ev if x[3] == "botnet"),
            "engel": sum(1 for x in ev if x[3] in ("uygulama", "web")),
        }
    p = [css.replace("WIT – Siteler", "WIT – Güvenlik"), nav_header("guvenlik-ozet.html", upd, "5 dakikada bir yenilenir"), "<main>"]
    m = per["Son 30 gün"]
    p.append('<div class="card" style="font-size:17px;line-height:1.6">🛡️ Son 30 günde firewall\'unuz internetten gelen <b>%d saldırı denemesini</b> engelledi'
             '%s. %s</div>' % (m["saldiri"],
                               (", <b>%d virüslü dosyayı</b> durdurdu" % m["virus"]) if m["virus"] else "",
                               "Zararlı sunuculara bağlanmaya çalışan bir bilgisayar görülmedi." if not m["botnet"]
                               else "<b>%d kez</b> bir bilgisayarın zararlı bir sunucuya bağlanma denemesi engellendi; WIT bu bilgisayarları kontrol ediyor." % m["botnet"]))
    p.append('<div class="card"><table><tr><th></th><th class="n">Engellenen saldırı</th><th class="n">Virüs</th><th class="n">Zararlı bağlantı</th><th class="n">Engellenen uygulama / site</th></tr>')
    for label, v in per.items():
        p.append('<tr><td><b>%s</b></td><td class="n">%d</td><td class="n">%d</td><td class="n">%d</td><td class="n">%d</td></tr>'
                 % (label, v["saldiri"], v["virus"], v["botnet"], v["engel"]))
    p.append("</table></div>")
    imp = [x for x in allev if x[3] in ("virus", "botnet")]
    if imp:
        p.append('<h2>Virüs ve zararlı bağlantı görülen bilgisayarlar</h2><div class="card"><table><tr><th>Tarih</th><th>Saat</th><th>Bilgisayar</th><th>Ne</th><th>Sonuç</th></tr>')
        for x in imp[::-1][:50]:
            n = names.get(x[4], "")
            p.append('<tr><td class="mut">%s</td><td>%s</td><td><b>%s</b>%s</td><td>%s<br><span class="mut">%s</span></td><td>%s</td></tr>'
                     % (x[1], x[2][:5], esc(n or x[4]), (" <span class='mut'>(%s)</span>" % esc(x[4])) if n else "",
                        esc(KIND_TR.get(x[3], x[3])), esc(x[7]), esc(ACT_TR.get(x[9], x[9]))))
        p.append("</table></div>")
    p.append('<p class="mut">İnternete açık her şirket her gün otomatik saldırı ve tarama denemeleriyle karşılaşır; bunlar FortiGate tarafından durdurulur. '
             'Önemli bir durumda (virüs, zararlı bağlantı) WIT anında bilgilendirilir ve sizinle iletişime geçer.</p></main></body></html>')
    tmp = os.path.join(OUT_DIR, ".guvenlik-ozet.html.tmp")
    with open(tmp, "w", encoding="utf-8") as f:
        f.write("".join(p))
    os.replace(tmp, os.path.join(OUT_DIR, "guvenlik-ozet.html"))


ZAMAN_KAT = ["Sosyal medya", "Video / müzik", "Alışveriş", "Haber", "Oyun / bahis", "Mesajlaşma"]
SITE_KAT = {}
for _k, _v in {
    "Sosyal medya": "instagram.com facebook.com tiktok.com x.com twitter.com snapchat.com reddit.com pinterest.com threads.net "
                    "eksisozluk.com tumblr.com vk.com quora.com Facebook Instagram TikTok Twitter Snapchat Reddit Pinterest",
    "Video / müzik": "youtube.com netflix.com twitch.tv dailymotion.com blutv.com exxen.com disneyplus.com primevideo.com "
                     "puhutv.com gain.tv tabii.com spotify.com music.apple.com deezer.com soundcloud.com mubi.com tod.tv "
                     "YouTube Netflix Spotify Twitch",
    "Alışveriş": "trendyol.com hepsiburada.com amazon.com.tr amazon.com n11.com sahibinden.com dolap.com temu.com "
                 "aliexpress.com letgo.com ciceksepeti.com shein.com teknosa.com vatanbilgisayar.com "
                 "mediamarkt.com.tr boyner.com.tr lcw.com koton.com defacto.com.tr getir.com yemeksepeti.com",
    "Haber": "sozcu.com.tr hurriyet.com.tr tmgrup.com.tr sabah.com.tr milliyet.com.tr haberturk.com ntv.com.tr cnnturk.com "
             "mynet.com.tr mynet.com onedio.com ensonhaber.com halktv.com.tr cumhuriyet.com.tr t24.com.tr bbc.com "
             "sondakika.com haberler.com aa.com.tr trthaber.com yenisafak.com posta.com.tr fotomac.com.tr fanatik.com.tr "
             "sporx.com ajansspor.com",
    "Oyun / bahis": "steampowered.com steamcommunity.com epicgames.com roblox.com ea.com riotgames.com nesine.com "
                    "bilyoner.com misli.com iddaa.com Steam Roblox",
    "Mesajlaşma": "whatsapp.com telegram.org discord.com WhatsApp Telegram Discord",
}.items():
    for _s in _v.split():
        SITE_KAT[_s] = _k
APPCAT_KAT = {"Sosyal medya": "Sosyal medya", "Video / müzik": "Video / müzik", "Oyun": "Oyun / bahis"}


def site_kat(site, cat=""):
    p = plain(site)
    if p in SITE_KAT:
        return SITE_KAT[p]
    if p != p.lower():  # uygulama adi: "WhatsApp.Web", "Facebook.Messenger" -> ilk parca
        first = p.split(".")[0]
        if first in SITE_KAT:
            return SITE_KAT[first]
    return APPCAT_KAT.get(cat, "")


def mesai():
    """site.conf: mesai = 08:30-18:00 (hafta ici). Hafta sonu tamamen mesai disi."""
    v = "08:30-18:00"
    try:
        for ln in open(wsite.CONF, encoding="utf-8"):
            k, _, val = ln.partition("=")
            if k.strip().lower() == "mesai" and "-" in val:
                v = val.strip()
    except OSError:
        pass
    a, b = v.split("-", 1)
    return a.strip(), b.strip()


def fmt_min(sec):
    m = int(round(sec / 60.0))
    if m == 0:
        return "—"
    return "%d dk" % m if m < 60 else "%d sa %02d dk" % (m // 60, m % 60)


def zaman_data(dlist, days, names, dept):
    ma, mb = mesai()
    per = {}
    for d in dlist:
        agg, _n, _e, vis = days.get(d, ({}, {}, {}, []))
        hafta_sonu = dt.date.fromisoformat(d).weekday() >= 5
        for v in vis:
            ip, st, en, site, byt, secs = v[:6]
            if ip == SELF_IP or is_ad(site) or secs < 60:
                continue
            cat = (agg.get((ip, site)) or [""] * 8)[6]
            k = site_kat(site, cat)
            if not k:
                continue
            who = names.get(ip) or ip
            x = per.setdefault(who, {"_dep": dept.get(ip, ""), "_disi": 0, "_site": {}, "_ip": set()})
            x[k] = x.get(k, 0) + secs
            x["_ip"].add(ip)
            lb = SITE_NAMES.get(site) or pretty(site)
            x["_site"][lb] = x["_site"].get(lb, 0) + secs
            if hafta_sonu or not (ma <= st < mb):
                x["_disi"] += secs
    return per


def zaman_pages(css, nav_header, names, dept, days, upd):
    td = dt.date.today()
    ma, mb = mesai()
    yest = (td - dt.timedelta(days=1)).isoformat()
    specs = [("zaman.html", "Bugün (%s)" % td.strftime("%d.%m"), [td.isoformat()]),
             ("zaman-dun.html", "Dün (%s.%s)" % (yest[8:10], yest[5:7]), [yest]),
             ("zaman-7.html", "Son %d gün" % wsite.SITE_GUN, sorted(days))]
    for fname, title, dlist in specs:
        per = zaman_data(dlist, days, names, dept)
        p = [css.replace("WIT – Siteler", "Zaman kullanımı"), nav_header("zaman.html", upd, "5 dakikada bir yenilenir"), "<main>"]
        p.append('<div class="per">%s</div>' % "".join(
            '<a href="%s"%s>%s</a>' % (f, ' class="on"' if f == fname else "", esc(t)) for f, t, _ in specs))
        p.append('<p class="mut" style="margin:-4px 0 12px">Kişi adlarını ve departmanları <a href="kisiler.html">Kişiler</a> sayfasından verebilirsiniz. '
                 'Mesai: hafta içi %s–%s.</p>' % (ma, mb))
        if not per:
            p.append('<div class="card">Bu dönem için kayıt yok.</div>')
        else:
            tot = lambda x: sum(x.get(k, 0) for k in ZAMAN_KAT)  # noqa: E731
            rows = sorted(per.items(), key=lambda kv: -tot(kv[1]))
            deps = {}
            for who, x in rows:
                dd = deps.setdefault(x["_dep"] or "—", {})
                for k in ZAMAN_KAT + ["_disi"]:
                    dd[k] = dd.get(k, 0) + x.get(k, 0)
                dd["_n"] = dd.get("_n", 0) + 1
            head = "".join('<th class="n">%s</th>' % esc(k) for k in ZAMAN_KAT)
            if len(deps) > 1 or "—" not in deps:
                p.append('<h2>Departmanlar</h2><div class="card"><table><tr><th>Departman</th><th class="n">Kişi</th>%s<th class="n">Mesai dışı</th></tr>' % head)
                for dname, dd in sorted(deps.items(), key=lambda kv: -sum(kv[1].get(k, 0) for k in ZAMAN_KAT)):
                    p.append('<tr><td><b>%s</b></td><td class="n">%d</td>%s<td class="n mut">%s</td></tr>' % (
                        esc(dname), dd["_n"], "".join('<td class="n">%s</td>' % fmt_min(dd.get(k, 0)) for k in ZAMAN_KAT), fmt_min(dd["_disi"])))
                p.append("</table></div>")
            p.append('<h2>Kişi kişi</h2><div class="card"><p class="mut" style="margin-top:0">Bir kişiye tıklayınca en çok zaman geçirdiği siteler açılır.</p>'
                     '<table><tr><th>Kişi / cihaz</th><th>Departman</th>%s<th class="n">Toplam</th><th class="n">Mesai dışı</th></tr>' % head)
            for who, x in rows:
                det = "".join('<div class="mut">%s — %s</div>' % (esc(sname), fmt_min(sec))
                              for sname, sec in sorted(x["_site"].items(), key=lambda kv: -kv[1])[:10])
                ipnote = ", ".join(sorted(x["_ip"])) if who not in x["_ip"] else ""
                p.append('<tr><td><details><summary><b>%s</b>%s</summary>%s</details></td><td class="mut">%s</td>%s<td class="n"><b>%s</b></td><td class="n mut">%s</td></tr>' % (
                    esc(who), (" <span class='mut'>(%s)</span>" % esc(ipnote)) if ipnote else "", det, esc(x["_dep"]),
                    "".join('<td class="n">%s</td>' % fmt_min(x.get(k, 0)) for k in ZAMAN_KAT), fmt_min(tot(x)), fmt_min(x["_disi"])))
            p.append("</table></div>")
        p.append('<p class="mut">Süreler, sitenin bağlantısının açık kaldığı süreye göre yaklaşık hesaplanır; arka planda açık bırakılan sekme ya da uygulama da sayılır, '
                 'aynı anda açık iki site ayrı ayrı sayılabilir. 1 dakikadan kısa bağlantılar ve reklamlar sayılmaz. Kategoriler bilinen sitelere göre belirlenir; '
                 'iş için kullanılan siteler (e-posta, Office, bankalar vb.) bu tabloya girmez. Çalışanların bu izlemeden haberdar edilmesi (KVKK) işverenin sorumluluğundadır.</p></main></body></html>')
        tmp = os.path.join(OUT_DIR, "." + fname + ".tmp")
        with open(tmp, "w", encoding="utf-8") as f:
            f.write("".join(p))
        os.replace(tmp, os.path.join(OUT_DIR, fname))


def kisiler_page(css, nav_header, upd):
    try:
        st = json.load(open(kisi.STATE))
    except Exception:
        st = {}
    k = kisi.raw()
    lim = (dt.datetime.now() - dt.timedelta(days=30)).isoformat()
    devs = []
    for mac, d in st.items():
        ip = d.get("ip", "")
        if d.get("son", "") < lim or not ip or not lan_ip(ip) or ip == SELF_IP:
            continue
        devs.append((ip, mac, d.get("isim", ""), d.get("son", "")[:16].replace("T", " ")))
    devs.sort(key=lambda x: tuple(int(q) for q in x[0].split(".")))
    deps = sorted({v[1] for v in k.values() if v[1]})
    p = [css.replace("WIT – Siteler", "Kişiler").replace('<meta http-equiv="refresh" content="300">', ""),
         nav_header("kisiler.html", upd, "son 30 günde görülen cihazlar"), "<main>"]
    p.append('<style>.ki{width:100%;padding:6px 8px;border:1px solid var(--line);border-radius:8px;font-size:14px;background:var(--card);color:var(--ink)}'
             '.kay{background:#f5c400;border:0;border-radius:999px;padding:10px 22px;font-weight:800;font-size:15px;cursor:pointer;color:#202124}'
             '.bar2{display:flex;gap:12px;align-items:center;flex-wrap:wrap;margin-bottom:12px}</style>')
    p.append('<div class="bar2"><button class="kay" onclick="kaydet()">💾 Kaydet</button><span id="km" class="mut">'
             'Cihazlara kişi ve departman adı verin; raporlar bu adlarla görünür (en geç 5 dakika içinde).</span>'
             '<input class="q" style="max-width:280px;margin:0" placeholder="Ara…" oninput="var q=this.value.toLowerCase();'
             'document.querySelectorAll(\'tr.kr\').forEach(function(e){e.style.display=e.dataset.k.indexOf(q)<0?\'none\':\'\'})"></div>')
    p.append('<datalist id="depl">%s</datalist>' % "".join('<option value="%s">' % esc(x) for x in deps))
    p.append('<div class="card"><table><tr><th>Cihaz adı (ağdaki)</th><th>IP</th><th>Son görülme</th><th style="width:28%">Kişi adı</th><th style="width:22%">Departman</th></tr>')
    for ip, mac, host, son in devs:
        ad, dep = k.get(mac) or k.get(ip) or ["", ""]
        p.append('<tr class="kr" data-k="%s" data-mac="%s"><td><b>%s</b><div class="mut">%s</div></td><td>%s</td><td class="mut">%s</td>'
                 '<td><input class="ki ad" maxlength="60" value="%s" placeholder="ör. Ahmet Yılmaz"></td>'
                 '<td><input class="ki dep" maxlength="40" list="depl" value="%s" placeholder="ör. Muhasebe"></td></tr>'
                 % (esc((host + " " + ip + " " + ad + " " + dep).lower()), esc(mac), esc(host or "(adsız cihaz)"), esc(mac),
                    esc(ip), esc(son), esc(ad), esc(dep)))
    p.append('</table></div><p class="mut">Ad, cihazın donanım adresine (MAC) bağlanır; cihazın IP adresi değişse de kişi adı onunla kalır. '
             'Telefonlar gizlilik için zaman zaman farklı adres kullanabilir; bu durumda aynı telefon listede yeni bir satır olarak görünür.</p></main>')
    p.append("""<script>
function kaydet(){var d={};document.querySelectorAll("tr.kr").forEach(function(r){var a=r.querySelector(".ad").value.trim(),
b=r.querySelector(".dep").value.trim();if(a||b)d[r.dataset.mac]=[a,b]});var m=document.getElementById("km");m.textContent="Kaydediliyor…";
fetch("kisiler",{method:"POST",headers:{"Content-Type":"application/json"},body:JSON.stringify(d)}).then(function(r){return r.text()})
.then(function(t){m.textContent=t}).catch(function(){m.textContent="Kaydedilemedi."})}
</script></body></html>""")
    tmp = os.path.join(OUT_DIR, ".kisiler.html.tmp")
    with open(tmp, "w", encoding="utf-8") as f:
        f.write("".join(p))
    os.replace(tmp, os.path.join(OUT_DIR, "kisiler.html"))


VIS_NOTE = ('Bir ziyaret: aynı cihazın aynı siteyle aralıksız bağlantısı; 5 dakikadan uzun ara verilirse yeni ziyaret sayılır. '
            '"Kaldığı süre" bağlantının açık kaldığı süredir; arka planda açık bırakılan sekme ya da uygulama da süreye dahildir. '
            'Bağlantı kapanınca ya da 2 dakikada bir (uzun bağlantılar) listeye düşer. '
            'Çok kısa ve küçük bağlantılar (30 sn ve 20 KB altı) listelenmez. Şifreli bağlantılarda yalnızca sitenin adı görülür; açılan sayfalar ve içerik kaydedilmez.')

LIVE_HTML = """<style>tr.ad td{opacity:.55}.eng{border:0;background:none;cursor:pointer;opacity:.35;font-size:13px;padding:0 4px}tr:hover .eng{opacity:1}.dot{display:inline-block;width:9px;height:9px;border-radius:50%;background:#1e8e3e;margin-right:6px;animation:b 1.6s infinite}@keyframes b{50%{opacity:.25}}</style>
<div class="card"><p class="mut" style="margin-top:0"><span class="dot"></span><span id="zd">Bağlanıyor…</span></p>
<input class="q" id="zq" placeholder="Cihaz adı, IP veya site ara… (ör. instagram, 192.168.2.62)">
<label class="mut" style="display:block;margin:0 0 8px"><input type="checkbox" id="za"> Reklam, izleme ve çerez bağlantılarını da göster (<span id="zn">0</span> kayıt gizli)</label>
<label class="mut" style="display:block;margin:0 0 8px"><input type="checkbox" id="zs"> Arka plan bağlantılarını da göster: Windows güncelleme, antivirüs, sertifika, CDN (<span id="zm">0</span> kayıt gizli)</label>
<table><thead><tr><th>Cihaz</th><th>Site</th><th>Tarih</th><th>Giriş – çıkış</th><th class="n">Kaldığı süre</th><th class="n">Veri</th></tr></thead><tbody id="zb"></tbody></table></div>"""

LIVE_JS = """<script>
var D=[],T="";
function e(x){return String(x==null?"":x).replace(/[&<>"]/g,function(c){return{"&":"&amp;","<":"&lt;",">":"&gt;",'"':"&quot;"}[c]})}
function fb(b){var u=["B","KB","MB","GB","TB"],i=0;while(b>=1024&&i<4){b/=1024;i++}return(i<2?b.toFixed(0):b.toFixed(1))+" "+u[i]}
function du(s){if(s<60)return"1 dk'dan az";var m=Math.round(s/60);return m<60?m+" dk":Math.floor(m/60)+" sa "+(m%60)+" dk"}
function draw(){var q=document.getElementById("zq").value.toLowerCase(),a=document.getElementById("za").checked,sy=document.getElementById("zs").checked,h=[],n=0,m=0;
var tar=T.slice(0,10);
D.forEach(function(r){if(r[10])n++;else if(r[11])m++;if(r[10]&&!a)return;if(r[11]&&!r[10]&&!sy)return;
var k=(r[1]+" "+r[0]+" "+r[2]+" "+r[3]).toLowerCase();if(q&&k.indexOf(q)<0)return;if(h.length>=1500)return;
h.push('<tr'+(r[10]||r[11]?' class="ad"':'')+'><td>'+(r[1]?'<b>'+e(r[1])+'</b> <span class="mut">('+e(r[0])+')</span>':'<b>'+e(r[0])+'</b>')+'</td><td><b>'+
(r[3]?e(r[3])+'</b> <span class="mut">('+e(r[2])+')</span>':e(r[2])+'</b>')+(r[4]?' <span class="tag">'+e(r[4])+'</span>':'')+
' <button class="eng" title="Bu siteyi engelleme talebi gönder" data-s="'+e(r[2])+'" onclick="engelle(this.dataset.s)">🚫</button></td><td class="mut">'+tar+'</td><td>'+e(r[5])+' – '+(r[9]?'<i>hâlâ açık</i>':e(r[6]))+'</td><td class="n"><b>'+du(r[7])+'</b></td><td class="n">'+fb(r[8])+'</td></tr>')});
document.getElementById("zn").textContent=n;document.getElementById("zm").textContent=m;
document.getElementById("zb").innerHTML=h.length?h.join(""):'<tr><td colspan=6 class="mut">Kayıt yok.</td></tr>'}
function yukle(){fetch("ziyaretler.json?"+Date.now()).then(function(r){return r.json()}).then(function(d){D=d.rows;T=d.t;
document.getElementById("zd").textContent="Canlı · son güncelleme "+d.t.slice(11)+" · "+d.rows.length+" ziyaret";draw()})
.catch(function(){document.getElementById("zd").textContent="Sunucuya ulaşılamadı, yeniden deneniyor…"})}
function engelle(site){var n=prompt(site+" sitesinin engellenmesi için WIT'e talep gönderilsin mi?\\nİsterseniz bir not yazın (zorunlu değil):","");
if(n===null)return;fetch("talep",{method:"POST",headers:{"Content-Type":"application/json"},body:JSON.stringify({site:site,not:n})})
.then(function(r){return r.text()}).then(function(t){alert(t)}).catch(function(){alert("Gönderilemedi.")})}
document.getElementById("zq").oninput=draw;document.getElementById("za").onchange=draw;document.getElementById("zs").onchange=draw;yukle();setInterval(yukle,10000);
</script>"""


if __name__ == "__main__":
    if "--sayfa" in sys.argv:
        pages()
    elif "--liste" in sys.argv:
        update_ads()
    else:
        listen()
