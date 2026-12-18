#!/usr/bin/env python3
"""WIT hat hiz testi.

/etc/wit-report/hiz.conf icindeki her hat icin Ookla speedtest calistirir,
sonucu /var/lib/wit-report/speed.json dosyasina ekler (60 gun saklanir).
Rapor sayfasi (flow.py) bu dosyadan grafik cizer.

hiz.conf ornegi:
    TurkNet = auto              # sunucunun normal cikisi (wan2)
    Türk Telekom = 876 @ 9,13,17,3   # wan1'e yonlendirilmis sunucu, sadece bu saatlerde
"""
import datetime as dt
import json
import os
import subprocess
import sys

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from notify import telegram  # noqa: E402

CONF = "/etc/wit-report/hiz.conf"
OUT = "/var/lib/wit-report/speed.json"
BIN = "/opt/wit-report/speedtest"


def lines():
    res = []
    try:
        for raw in open(CONF, encoding="utf-8"):
            line = raw.split("#", 1)[0].strip()
            if "=" in line:
                k, v = [x.strip() for x in line.split("=", 1)]
                res.append((k, v))
    except FileNotFoundError:
        try:
            import wsite
            res.append((next(iter(wsite.LINES)), "auto"))
        except Exception:
            res.append(("TurkNet", "auto"))
    return res


def run(server):
    cmd = [BIN, "--accept-license", "--accept-gdpr", "-f", "json", "-p", "no"]
    if server and server != "auto":
        cmd += ["-s", server]
    # systemd altinda HOME yok; speedtest lisans ayarini ~/.config altina yaziyor
    env = dict(os.environ, HOME=os.environ.get("HOME") or "/root")
    p = subprocess.run(cmd, capture_output=True, text=True, timeout=180, env=env)
    try:
        d = json.loads(p.stdout)
    except ValueError:
        raise RuntimeError((p.stderr or p.stdout or "speedtest cevap vermedi").strip()[:200])
    return {
        "down": round(d["download"]["bandwidth"] * 8 / 1e6, 1),
        "up": round(d["upload"]["bandwidth"] * 8 / 1e6, 1),
        "ping": round(d["ping"]["latency"], 1),
        "sunucu": "%s (%s)" % (d["server"].get("name", ""), d["server"].get("location", "")),
        "dis_ip": d.get("interface", {}).get("externalIp", ""),
        "isp": d.get("isp", ""),
    }


def main():
    try:
        rows = json.load(open(OUT))
    except Exception:
        rows = []
    now = dt.datetime.now().replace(microsecond=0)
    for hat, server in lines():
        # "876 @ 9,13,17,3" -> sadece bu saatlerde olc
        if "@" in server:
            server, hrs = [x.strip() for x in server.split("@", 1)]
            if "--hepsi" not in sys.argv and str(now.hour) not in [h.strip() for h in hrs.split(",")]:
                continue
        rec = {"t": now.isoformat(), "hat": hat}
        try:
            rec.update(run(server))
        except Exception as e:  # olcum basarisiz: grafikte 0 gorunur
            rec.update({"down": 0, "up": 0, "ping": 0, "hata": str(e)[:200]})
        rows.append(rec)
    limit = (now - dt.timedelta(days=60)).isoformat()
    rows = [r for r in rows if r["t"] >= limit]
    with open(OUT + ".tmp", "w") as f:
        json.dump(rows, f)
    os.replace(OUT + ".tmp", OUT)
    bad = [r for r in rows if r["t"] == now.isoformat() and r.get("hata")]
    if bad and now.hour in (9, 14):
        telegram("Hız testi yapılamadı: " + ", ".join(r["hat"] for r in bad))


if __name__ == "__main__":
    main()
