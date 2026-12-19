"""Kuruluma ozel ayarlar (/etc/wit-report/site.conf). Dosya yoksa WIT ofisinin degerleri kullanilir.

Ornek site.conf:
    ad = Baymatbaa
    adres = http://192.168.2.46:8080
    uzak_destek = hayir
    # hat: <gorunen ad> = <FortiGate arayuz(ler)i> | <bu hattan cikan ic aglar>
    hat: Ana hat = x2 | 192.168.2.0/24, 10.10.10.0/24, 10.10.50.0/24 | 100/100
    hiz_testi = hayir
    kamera = 11.11.11.0/24          (Kameralar sekmesi icin kamera aglari)
    siteler = evet                  (Siteler sekmesi: FortiGate syslogd2 -> bu makine udp/514)
    site_gun = 7                    (siteler kac gun saklansin)
(son kisim istege bagli: paket hizi indirme/yukleme Mbps; hiz testi yoksa "hat doldu" uyarisi bunu kullanir)
"""
import codecs


def _tr_fallback(e):
    # UTF-8 olmayan baytlar (FortiGate'teki Windows-1254 cihaz adlari, or. "Akın") Turkce olarak okunur
    return e.object[e.start:e.end].decode("cp1254", "replace"), e.end


codecs.register_error("tr", _tr_fallback)

CONF = "/etc/wit-report/site.conf"

NAME = "WIT·Ofis"
URL = "http://10.50.50.10:8080"
DESTEK = True
HIZ = True
CAP = {}
KAMERA = []
SITE = False
SITE_GUN = 7
SYSLOG_PORT = 514
LINES = {"TurkNet": ["192.168.2.0/24", "10.50.50.0/24"], "Türk Telekom": ["10.10.58.0/24"]}
WAN = {"wan1": "Türk Telekom", "ppp1": "Türk Telekom", "wan2": "TurkNet"}


def _load():
    global NAME, URL, DESTEK, LINES, WAN, HIZ, KAMERA, SITE, SITE_GUN, SYSLOG_PORT
    try:
        raw = open(CONF, encoding="utf-8").read().splitlines()
    except OSError:
        return
    lines, wan = {}, {}
    for r in raw:
        r = r.split("#", 1)[0].strip()
        if "=" not in r:
            continue
        k, v = [x.strip() for x in r.split("=", 1)]
        kl = k.lower()
        if kl == "ad":
            NAME = v
        elif kl == "adres":
            URL = v.rstrip("/")
        elif kl == "uzak_destek":
            DESTEK = v.lower() in ("evet", "1", "true", "yes")
        elif kl == "kamera":
            KAMERA = [n.strip() for n in v.split(",") if n.strip()]
        elif kl == "siteler":
            SITE = v.lower() in ("evet", "1", "true", "yes")
        elif kl in ("site_gun", "syslog_port"):
            try:
                if kl == "site_gun":
                    SITE_GUN = max(1, int(v))
                else:
                    SYSLOG_PORT = int(v)
            except ValueError:
                pass
        elif kl == "hiz_testi":
            HIZ = v.lower() in ("evet", "1", "true", "yes")
        elif kl.startswith("hat:"):
            name = k.split(":", 1)[1].strip()
            ifs, _, rest = v.partition("|")
            nets, _, cap = rest.partition("|")
            if "/" in cap:
                try:
                    d, u = cap.split("/")
                    CAP[name] = (float(d), float(u))
                except ValueError:
                    pass
            lines[name] = [n.strip() for n in nets.split(",") if n.strip()]
            for i in ifs.split(","):
                if i.strip():
                    wan[i.strip()] = name
    if lines:
        LINES, WAN = lines, wan


_load()
