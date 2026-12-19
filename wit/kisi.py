"""Cihaz -> kisi / departman eslemesi.

Musteri yoneticisi panelde "Kisiler" sayfasindan duzenler; web.py dosyayi yazar:
    /var/lib/wit-istek/kisiler.json   {"aa:bb:..": ["Ahmet Y.", "Muhasebe"], "192.168.2.222": ["Dosya sunucusu", "BT"]}
Anahtar MAC adresidir (IP degisse de ad kisiyle kalir); sabit IP'li cihazlar icin IP de olabilir.
"""
import json
import os

KISI = os.environ.get("WIT_KISI", "/var/lib/wit-istek/kisiler.json")
STATE = os.environ.get("WIT_DEVSTATE", "/var/lib/wit-backup/cihaz-gecmisi.json")


def raw():
    try:
        d = json.load(open(KISI, encoding="utf-8"))
        return {k: [str(v[0])[:60], str(v[1])[:40]] for k, v in d.items() if isinstance(v, list) and len(v) == 2}
    except Exception:
        return {}


def load():
    """IP -> (ad, departman). Bos ad/departman '' olarak gelir."""
    k = raw()
    try:
        st = json.load(open(STATE))
    except Exception:
        st = {}
    out = {}
    for mac, d in sorted(st.items(), key=lambda kv: kv[1].get("son", "")):  # en son goruleni kazanir
        if mac in k and d.get("ip"):
            out[d["ip"]] = tuple(k[mac])
    for key, v in k.items():
        if key.count(".") == 3:
            out[key] = tuple(v)
    return out


def apply(names):
    """names (ip -> ad) sozlugune kisi adlarini yazar; departmanlari dondurur."""
    dept = {}
    for ip, (ad, dep) in load().items():
        if ad:
            names[ip] = ad
        if dep:
            dept[ip] = dep
    return dept
