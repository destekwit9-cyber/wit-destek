#!/usr/bin/env python3
"""Telegram bildirimi. Ayar: /etc/wit-report/telegram.conf
    token = 123456:ABC...
    chat_id = -100123456789
    musteri_chat_id = -100987654321   (istege bagli: musteri yoneticisine sade haftalik ozet)
Dosya yoksa ya da bos ise sessizce hicbir sey gondermez.
Elle deneme:  sudo python3 /opt/wit-report/notify.py "deneme mesaji"
"""
import json
import os
import sys
import urllib.parse
import urllib.request

CONF = "/etc/wit-report/telegram.conf"


def _conf():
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


def _site():
    try:
        sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
        import wsite
        return "WIT sunucu" if wsite.NAME == "WIT·Ofis" else wsite.NAME
    except Exception:
        return "WIT sunucu"


def telegram(text, key="chat_id", prefix=True):
    """key: telegram.conf'taki hedef (chat_id = WIT grubu, musteri_chat_id = musteri yoneticisinin grubu)."""
    c = _conf()
    if not c.get("token") or not c.get(key):
        return False
    data = urllib.parse.urlencode({"chat_id": c[key], "text": ("[%s] " % _site() if prefix else "") + text}).encode()
    try:
        with urllib.request.urlopen("https://api.telegram.org/bot%s/sendMessage" % c["token"], data, timeout=20) as r:
            return json.load(r).get("ok", False)
    except Exception as e:
        print("telegram hatasi:", e, file=sys.stderr)
        return False


if __name__ == "__main__":
    ok = telegram(" ".join(sys.argv[1:]) or "Deneme mesajı")
    print("gonderildi" if ok else "GONDERILEMEDI (telegram.conf'u kontrol edin)")
