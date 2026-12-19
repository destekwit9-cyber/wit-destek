#!/usr/bin/env python3
"""Haftalik ozet: her pazartesi 08:40'ta Telegram grubuna tek mesaj (wit-haftalik.timer).

Kapsam: onceki 7 gun (pazartesi-pazar). Elle deneme (bugun dahil son 7 gun, sadece ekrana):
    sudo python3 /opt/wit-report/haftalik.py --simdi
Gondermek icin:  sudo python3 /opt/wit-report/haftalik.py --gonder
"""
import datetime as dt
import json
import os
import sys

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import sitelog  # noqa: E402
import wsite  # noqa: E402

REPORT = "/var/lib/wit-report"
IZLE = "/var/lib/wit-backup/izle.json"
DEVS = "/var/lib/wit-backup/cihaz-gecmisi.json"


def gb(b):
    return ("%.1f GB" % (b / 1e9)) if b >= 1e9 else ("%.0f MB" % (b / 1e6))


def fmt_dur(sec):
    m = int(sec // 60)
    return "%d dk" % m if m < 60 else "%d sa %d dk" % (m // 60, m % 60)


def build(days):
    sitelog.load_ads()
    names = {}
    try:
        names = json.load(open(os.path.join(REPORT, "dhcp.json")))
    except Exception:
        pass
    try:  # sabit IP'li cihazlar: izleme listesindeki adlar
        for t, d in json.load(open(IZLE)).get("dev", {}).items():
            names.setdefault(t.split(":")[0], d.get("name", ""))
    except Exception:
        pass
    d0, d1 = days[0], days[-1]
    span = "%s – %s" % (d0.strftime("%d.%m"), d1.strftime("%d.%m.%Y"))
    out = ["📊 Haftalık rapor (%s)" % span]

    # internet kullanimi (siteler verisinden; kamera agi haric)
    dev, site, total, proxy = {}, {}, 0, {}
    for d in days:
        agg, nm, _e, _v = sitelog.load_day(d.isoformat())
        for k, v in nm.items():
            names.setdefault(k, v)
        for (ip, s), r in agg.items():
            if ip == sitelog.SELF_IP:
                continue
            b = r[0] + r[1]
            if sitelog.PROXY.search(s):
                p = proxy.setdefault(sitelog.pretty(s), {})
                p[ip] = p.get(ip, 0) + b
            total += b
            dev[ip] = dev.get(ip, 0) + b
            if s.startswith(("ip:", "(")) or s == "?" or "(reklam)" in s or sitelog.is_ad(s) or sitelog.is_sys(s, r[6]):
                continue
            k = sitelog.SITE_NAMES.get(s) or sitelog.pretty(s)
            site[k] = site.get(k, 0) + b
    if total:
        out.append("\n🌐 İnternet: toplam %s kullanıldı." % gb(total))
        top = sorted(dev.items(), key=lambda kv: -kv[1])[:5]
        out.append("👥 En çok kullananlar:\n" + "\n".join(
            "  %d. %s — %s" % (i + 1, (names.get(ip) or ip) + ((" (%s)" % ip) if names.get(ip) else ""), gb(b))
            for i, (ip, b) in enumerate(top)))
        ts = sorted(site.items(), key=lambda kv: -kv[1])[:8]
        if ts:
            out.append("🔝 En çok kullanılan siteler:\n" + "\n".join("  • %s — %s" % (k, gb(b)) for k, b in ts))
    else:
        out.append("\n🌐 İnternet kullanım verisi yok.")

    if proxy:
        out.append("🚨 Engel aşma / VPN programı kullanımı (firewall denetimini atlatır):\n" + "\n".join(
            "  • %s: %s" % (app, ", ".join("%s (%s)" % (names.get(ip) or ip, gb(b)) for ip, b in sorted(u.items(), key=lambda kv: -kv[1])))
            for app, u in proxy.items()))

    # hiz testi
    try:
        sp = [x for x in json.load(open(os.path.join(REPORT, "speed.json")))
              if d0.isoformat() <= x.get("t", "")[:10] <= d1.isoformat()]
    except Exception:
        sp = []
    if sp:
        avg = lambda k: sum(x.get(k) or 0 for x in sp) / len(sp)  # noqa: E731
        low = min(sp, key=lambda x: x.get("down") or 0)
        out.append("\n⚡ Hız testi (%d ölçüm): ortalama ↓ %.0f / ↑ %.0f Mbps, en düşük ↓ %.0f Mbps (%s)"
                   % (len(sp), avg("down"), avg("up"), low.get("down") or 0, low["t"][8:10] + "." + low["t"][5:7] + " " + low["t"][11:16]))

    # kesintiler
    try:
        st = json.load(open(IZLE))
    except Exception:
        st = {}
    lo = dt.datetime.combine(d0, dt.time()).timestamp()
    hi = dt.datetime.combine(d1 + dt.timedelta(days=1), dt.time()).timestamp()
    log = [x for x in st.get("log", []) if lo <= x[0] < hi]
    inet = [x for x in log if x[3] == "internet"]
    devd = [x for x in log if x[3] != "internet"]
    if not log:
        out.append("\n✅ Kesinti: internet ve izlenen cihazlarda kesinti olmadı.")
    else:
        lines = []
        if inet:
            lines.append("  İnternet: %d kez, toplam %s" % (len(inet), fmt_dur(sum(b - a for a, b, _n, _k in inet))))
        per = {}
        for a, b, n, _k in devd:
            p = per.setdefault(n, [0, 0])
            p[0] += 1
            p[1] += b - a
        for n, (c, s) in sorted(per.items(), key=lambda kv: -kv[1][1])[:5]:
            lines.append("  %s: %d kez, toplam %s" % (n, c, fmt_dur(s)))
        out.append("\n⏱ Kesintiler:\n" + "\n".join(lines))

    # guvenlik
    ev = []
    for d in days:
        ev += sitelog.load_sec(d.isoformat())[0]
    att = sum(1 for x in ev if x[1] == "saldiri" and x[7] in ("dropped", "reset", "blocked", "block"))
    vir = [x for x in ev if x[1] == "virus"]
    bot = [x for x in ev if x[1] == "botnet"]
    adm = sum(1 for x in ev if x[1] == "yonetici" and x[7] == "failed")
    vpn = sum(1 for x in ev if x[1] == "vpn" and x[7] == "tunnel-up")
    g = ["\n🛡 Güvenlik: %d saldırı denemesi engellendi" % att]
    g.append(", %d virüs" % len(vir) if vir else ", virüs yok")
    g.append(", %d zararlı bağlantı" % len(bot) if bot else ", zararlı bağlantı yok")
    g.append(", %d VPN girişi." % vpn if vpn else ".")
    out.append("".join(g))
    if vir or bot:
        pcs = sorted({names.get(x[2]) or x[2] for x in vir + bot})
        out.append("  ⚠️ İlgili bilgisayarlar: " + ", ".join(pcs[:8]))
    if adm:
        out.append("  ⚠️ FortiGate'e %d başarısız yönetici girişi denemesi." % adm)

    # yeni cihazlar
    try:
        allv = list(json.load(open(DEVS)).values())
    except Exception:
        allv = []
    first = min((v.get("ilk", "")[:10] for v in allv if v.get("ilk")), default="")
    nd = [v for v in allv if d0.isoformat() <= v.get("ilk", "")[:10] <= d1.isoformat() and v.get("ilk", "")[:10] != first]
    if first and d0.isoformat() <= first <= d1.isoformat():
        out.append("\n📋 İzleme %s.%s'de başladı; kurulumda ağda %d cihaz kaydedildi."
                   % (first[8:10], first[5:7], sum(1 for v in allv if v.get("ilk", "")[:10] == first)))
    if nd:
        out.append("\n🆕 Ağa ilk kez bağlanan %d cihaz: %s" % (
            len(nd), ", ".join((v.get("isim") or v.get("ip", "?")) for v in nd[:10]) + (" …" if len(nd) > 10 else "")))
    out.append("\nAyrıntılar: %s" % wsite.URL)
    return "\n".join(out)


def build_musteri(days):
    """Musteri yoneticisi icin sade ozet: kisi adlari, zaman kullanimi; IP ve teknik ayrinti yok."""
    sitelog.load_ads()
    names = {}
    try:
        names = json.load(open(os.path.join(REPORT, "dhcp.json")))
    except Exception:
        pass
    dmap = {d.isoformat(): sitelog.load_day(d.isoformat()) for d in days}
    for agg, nm, _e, _v in dmap.values():
        for k, v in nm.items():
            names.setdefault(k, v)
    dept = sitelog.kisi.apply(names)
    d0, d1 = days[0], days[-1]
    out = ["📊 %s – haftalık özet (%s – %s)" % (wsite.NAME, d0.strftime("%d.%m"), d1.strftime("%d.%m.%Y"))]
    dev, total, proxy = {}, 0, {}
    for agg, _n, _e, _v in dmap.values():
        for (ip, s), r in agg.items():
            if ip == sitelog.SELF_IP:
                continue
            b = r[0] + r[1]
            total += b
            dev[ip] = dev.get(ip, 0) + b
            if sitelog.PROXY.search(s):
                proxy[ip] = proxy.get(ip, 0) + b
    if total:
        out.append("\n🌐 İnternet: toplam %s." % gb(total))
        out.append("En çok kullananlar: " + ", ".join("%s (%s)" % (names.get(ip) or ip, gb(b))
                                                      for ip, b in sorted(dev.items(), key=lambda kv: -kv[1])[:5]))
    per = sitelog.zaman_data(sorted(dmap), dmap, names, dept)
    if per:
        tot = lambda x: sum(x.get(k, 0) for k in sitelog.ZAMAN_KAT)  # noqa: E731
        rows = sorted(per.items(), key=lambda kv: -tot(kv[1]))[:7]
        out.append("\n⏱ Sosyal medya, video, alışveriş, haber ve mesajlaşmada en çok zaman geçirenler:")
        for who, x in rows:
            top = sorted(((k, x.get(k, 0)) for k in sitelog.ZAMAN_KAT if x.get(k)), key=lambda kv: -kv[1])[:2]
            out.append("  • %s%s — %s (%s)" % (who, (" / " + x["_dep"]) if x["_dep"] else "", sitelog.fmt_min(tot(x)),
                                               ", ".join("%s %s" % (k.lower(), sitelog.fmt_min(v)) for k, v in top)))
        deps = {}
        for who, x in per.items():
            if x["_dep"]:
                deps[x["_dep"]] = deps.get(x["_dep"], 0) + tot(x)
        if deps:
            out.append("Departmanlar: " + ", ".join("%s %s" % (k, sitelog.fmt_min(v)) for k, v in sorted(deps.items(), key=lambda kv: -kv[1])))
    if proxy:
        out.append("\n🚨 Firewall'u atlatan VPN/engel aşma programı kullanıldı: " + ", ".join(names.get(ip) or ip for ip in proxy))
    ev = []
    for d in days:
        ev += sitelog.load_sec(d.isoformat())[0]
    att = sum(1 for x in ev if x[1] == "saldiri" and x[7] in ("dropped", "reset", "blocked", "block"))
    vir = sum(1 for x in ev if x[1] == "virus")
    out.append("\n🛡 Firewall bu hafta %d saldırı denemesini engelledi%s." % (att, (", %d virüslü dosyayı durdurdu" % vir) if vir else ""))
    try:
        sp = [x for x in json.load(open(os.path.join(REPORT, "speed.json"))) if d0.isoformat() <= x.get("t", "")[:10] <= d1.isoformat()]
    except Exception:
        sp = []
    if sp:
        out.append("⚡ İnternet hızı ortalaması: ↓ %.0f / ↑ %.0f Mbps." % (sum(x.get("down") or 0 for x in sp) / len(sp),
                                                                   sum(x.get("up") or 0 for x in sp) / len(sp)))
    try:
        lo = dt.datetime.combine(d0, dt.time()).timestamp()
        hi = dt.datetime.combine(d1 + dt.timedelta(days=1), dt.time()).timestamp()
        inet = [x for x in json.load(open(IZLE)).get("log", []) if lo <= x[0] < hi and x[3] == "internet"]
    except Exception:
        inet = []
    out.append(("🔌 İnternet %d kez kesildi (toplam %s)." % (len(inet), fmt_dur(sum(b - a for a, b, _n, _k in inet))))
               if inet else "🔌 İnternet kesintisi olmadı.")
    out.append("\nAyrıntılar: %s" % wsite.URL)
    return "\n".join(out)


def main():
    today = dt.date.today()
    if "--simdi" in sys.argv:
        days = [today - dt.timedelta(days=i) for i in range(6, -1, -1)]
    else:
        days = [today - dt.timedelta(days=i) for i in range(7, 0, -1)]
    text = build(days)
    mtext = build_musteri(days)
    if "--simdi" in sys.argv and "--gonder" not in sys.argv:
        print(text)
        print("\n----- musteri yoneticisi surumu -----\n")
        print(mtext)
        return
    from notify import telegram, _conf
    print(text)
    print("WIT grubu:", "gonderildi" if telegram(text) else "GONDERILEMEDI (telegram.conf?)")
    if _conf().get("musteri_chat_id"):
        print("Musteri grubu:", "gonderildi" if telegram(mtext, key="musteri_chat_id", prefix=False) else "GONDERILEMEDI")


if __name__ == "__main__":
    main()
