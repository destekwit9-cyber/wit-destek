#!/usr/bin/env python3
"""WIT rapor sayfalari icin sifreli web sunucusu (port 8080).

/var/lib/wit-report klasorunu kullanici adi + sifre ile sunar.
Kullanici eklemek / sifre degistirmek:  sudo python3 /opt/wit-report/web.py --sifre
Kullanicilari listelemek:                sudo python3 /opt/wit-report/web.py --liste
Kullanici silmek:                        sudo python3 /opt/wit-report/web.py --sil AD
Rol degistirmek:                         sudo python3 /opt/wit-report/web.py --rol AD musteri
Sifreler /etc/wit-report/web.conf icinde PBKDF2 ozeti olarak saklanir (duz metin degil).

Iki rol var:
  tam     -> WIT teknisyeni: butun sayfalar
  musteri -> musteri yoneticisi: sade menu (Durum, Baglantilar, Agdaki cihazlar, Guvenlik ayrintisi yok)
"""
import functools
import getpass
import hashlib
import hmac
import json
import html
import http.server
import os
import re
import secrets
import sys
import time
import urllib.parse

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
try:
    import wsite  # noqa: E402
    SITE_NAME = wsite.NAME
except Exception:
    SITE_NAME = "WIT"

ROOT = "/var/lib/wit-report"
CONF = "/etc/wit-report/web.conf"
PORT = 8080
ITER = 200_000
ISTEK = "/var/lib/wit-istek"  # systemd StateDirectory (web servisi yazabilir)
ARALIK = 20 * 60  # elle hiz testi en fazla 20 dakikada bir


MUSTERI_SAYFA = {"canli.html", "canli.json", "trafik.html", "siteler.html", "siteler-dun.html", "siteler-7.html",
                 "ziyaretler.html", "ziyaretler-dun.html", "ziyaretler-7.html", "ziyaretler.json", "kameralar.html",
                 "destek.html", "guvenlik-ozet.html", "favicon.ico", "kisiler.html", "zaman.html", "zaman-dun.html",
                 "zaman-7.html"}
ROL_CSS = {"musteri": '[data-rol="tam"]{display:none!important}', "tam": '[data-rol="musteri"]{display:none!important}'}


def users(c=None):
    """{ad: (rol, salt, ozet)}. Eski tek kullanicili bicim (kullanici/salt/ozet) 'tam' rolu sayilir."""
    c = load() if c is None else c
    u = {}
    if c.get("kullanici") and c.get("ozet"):
        u[c["kullanici"]] = ("tam", c.get("salt", ""), c["ozet"])
    for k, v in c.items():
        if k.startswith("kullanici.") and len(v.split()) == 3:
            rol, salt, oz = v.split()
            u[k[len("kullanici."):]] = (rol, salt, oz)
    return u


def save(u):
    os.makedirs(os.path.dirname(CONF), exist_ok=True)
    with open(CONF, "w", encoding="utf-8") as f:
        f.write("# web.py --sifre ile duzenleyin. Bicim: kullanici.AD = rol salt ozet\n")
        for name, (rol, salt, oz) in sorted(u.items()):
            f.write("kullanici.%s = %s %s %s\n" % (name, rol, salt, oz))
    os.chmod(CONF, 0o600)


def load():
    # servis DynamicUser ile calisiyor; sifre dosyasini systemd LoadCredential ile okur
    path = os.path.join(os.environ["CREDENTIALS_DIRECTORY"], "web.conf") if os.environ.get("CREDENTIALS_DIRECTORY") else CONF
    c = {}
    try:
        for raw in open(path, encoding="utf-8"):
            if "=" in raw:
                k, v = [x.strip() for x in raw.split("=", 1)]
                c[k] = v
    except FileNotFoundError:
        pass
    return c


def digest(pw, salt):
    return hashlib.pbkdf2_hmac("sha256", pw.encode(), bytes.fromhex(salt), ITER).hex()


def set_password():
    u = users()
    if u:
        print("Mevcut kullanicilar: " + ", ".join("%s (%s)" % (n, r[0]) for n, r in sorted(u.items())))
    user = input("Kullanici adi [wit]: ").strip() or "wit"
    if not re.fullmatch(r"[A-Za-z0-9._-]{2,32}", user.encode("utf-8", "surrogateescape").decode("utf-8", "replace")):
        print("Kullanici adinda sadece Ingilizce harf, rakam, nokta, tire olabilir (Turkce harf yok). Ornek: wit, baycanli")
        return
    eski = u.get(user, (None,))[0]
    vars_rol = eski or ("tam" if user.lower() == "wit" or not u else "musteri")
    rol = (input("Rol: tam (WIT teknisyeni) / musteri (sade menu) [%s]: " % vars_rol).strip().lower() or vars_rol)
    if rol not in ("tam", "musteri"):
        print("Rol 'tam' ya da 'musteri' olmali.")
        return
    while True:
        p1 = getpass.getpass("Yeni sifre: ")
        if len(p1) < 8:
            print("En az 8 karakter olmali.")
            continue
        if p1 != getpass.getpass("Tekrar: "):
            print("Sifreler ayni degil.")
            continue
        break
    # terminal UTF-8 degilse (sudo, eksik LANG) Turkce harfler bozuk gelir: duzelt
    fix = lambda t: t.encode("utf-8", "surrogateescape").decode("utf-8", "replace")  # noqa: E731
    user, p1 = fix(user), fix(p1)
    salt = secrets.token_hex(16)
    u[user] = (rol, salt, digest(p1, salt))
    save(u)
    print("Kaydedildi: %s (%s). Web sunucusu yeniden baslatiliyor..." % (user, rol))
    os.system("systemctl restart wit-report-web.service")


def list_users():
    u = users()
    if not u:
        print("Kullanici yok. Eklemek icin: sudo python3 /opt/wit-report/web.py --sifre")
    for n, (rol, _s, _o) in sorted(u.items()):
        print("%-20s %s" % (n, "tam (WIT teknisyeni, butun sayfalar)" if rol == "tam" else "musteri (sade menu)"))


def set_role(name, rol):
    u = users()
    if name not in u or rol not in ("tam", "musteri"):
        print("Kullanim: web.py --rol AD tam|musteri   (kullanicilar: %s)" % ", ".join(sorted(u)))
        return
    u[name] = (rol,) + u[name][1:]
    if not any(r[0] == "tam" for r in u.values()):
        print("En az bir 'tam' kullanici kalmali; once WIT kullanicisi ekleyin (--sifre).")
        return
    save(u)
    print("%s artik: %s" % (name, rol))
    os.system("systemctl restart wit-report-web.service")


def del_user(name):
    u = users()
    if name not in u:
        print("Boyle bir kullanici yok:", name)
        return
    if u[name][0] == "tam" and sum(1 for r in u.values() if r[0] == "tam") == 1:
        print("Son 'tam' kullanici silinemez; once baska bir WIT kullanicisi ekleyin.")
        return
    del u[name]
    save(u)
    print("Silindi:", name)
    os.system("systemctl restart wit-report-web.service")


SESS = {}  # oturum anahtari -> (kullanici, rol, bitis)
TTL = 12 * 3600
COOKIE = "witoturum"

LOGIN = """<!DOCTYPE html><html lang="tr"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1">
<title>%(site)s-Monitoring</title><style>
*{box-sizing:border-box}body{margin:0;min-height:100vh;display:flex;align-items:center;justify-content:center;
font:15px/1.45 system-ui,-apple-system,Segoe UI,Roboto,sans-serif;background:#202124;color:#202124}
form{background:#fff;border-radius:16px;padding:32px 30px;width:min(360px,92vw);border-top:6px solid #f5c400;box-shadow:0 10px 40px rgba(0,0,0,.35)}
.l{font-weight:800;font-size:26px;letter-spacing:.5px}.l span{color:#f5c400}.s{color:#6b6f76;margin:2px 0 22px}
label{display:block;font-weight:600;margin:12px 0 6px}input{width:100%%;padding:11px 12px;border:1px solid #d0d3d8;border-radius:10px;font-size:16px}
input:focus{outline:2px solid #f5c400;border-color:#f5c400}button{margin-top:20px;width:100%%;padding:12px;border:0;border-radius:999px;
background:#f5c400;font-weight:800;font-size:16px;cursor:pointer}.e{background:#fde7e9;color:#b3261e;border-radius:10px;padding:9px 12px;margin-bottom:6px;font-weight:600}
.f{color:#9a9da3;font-size:12.5px;margin-top:16px;text-align:center}</style></head><body>
<form method="post" action="giris"><div class="l">%(site)s<span>-</span>Monitoring</div><div class="s">Giriş yapın</div>%(err)s
<input type="hidden" name="d" value="%(d)s"><label for="k">Kullanıcı adı</label><input id="k" name="kullanici" autocomplete="username" autofocus required>
<label for="p">Şifre</label><input id="p" name="sifre" type="password" autocomplete="current-password" required>
<button type="submit">Giriş yap</button></form></body></html>"""


class Handler(http.server.SimpleHTTPRequestHandler):
    fails = {}

    def log_message(self, fmt, *args):
        pass

    def _sess(self):
        for part in self.headers.get("Cookie", "").split(";"):
            k, _, v = part.strip().partition("=")
            if k == COOKIE and v in SESS:
                user, rol, exp = SESS[v]
                if exp > time.time() and user in users():
                    return v, user, rol
                SESS.pop(v, None)
        return None, None, None

    def _ok(self):
        """Gecerli oturumda rolu ('tam' / 'musteri'), yoksa None dondurur."""
        return self._sess()[2]

    def _login_page(self, err="", d=""):
        body = (LOGIN % {"site": html.escape(SITE_NAME), "d": html.escape(d, quote=True),
                         "err": ('<div class="e">%s</div>' % html.escape(err)) if err else ""}).encode()
        self.send_response(401 if err else 200)
        self.send_header("Content-Type", "text/html; charset=utf-8")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def _redirect(self, to, cookie=None):
        self.send_response(302)
        self.send_header("Location", to)
        if cookie is not None:
            self.send_header("Set-Cookie", cookie)
        self.end_headers()

    def _do_login(self):
        ip = self.client_address[0]
        n, t = self.fails.get(ip, (0, 0))
        if time.time() - t > 600:
            n = 0
        try:
            ln = min(int(self.headers.get("Content-Length", 0)), 4096)
            f = urllib.parse.parse_qs(self.rfile.read(ln).decode("utf-8", "replace"))
        except Exception:
            f = {}
        user, pw = (f.get("kullanici") or [""])[0].strip(), (f.get("sifre") or [""])[0]
        d = (f.get("d") or [""])[0]
        if not re.fullmatch(r"[A-Za-z0-9._-]+\.(html|json)(#\w+)?|", d):
            d = ""
        if n >= 5:
            time.sleep(3)  # 10 dakikada 5 yanlis denemeden sonra yavaslat
        u = users().get(user)
        if not (u and hmac.compare_digest(digest(pw, u[1]), u[2])):
            self.fails[ip] = (n + 1, time.time())
            return self._login_page("Kullanıcı adı ya da şifre yanlış." if users() else
                                    "Henüz kullanıcı yok: sudo python3 /opt/wit-report/web.py --sifre", d)
        self.fails.pop(ip, None)
        tok = secrets.token_urlsafe(32)
        for k in [k for k, v in SESS.items() if v[2] < time.time()]:
            SESS.pop(k, None)
        SESS[tok] = (user, u[0], time.time() + TTL)
        self._redirect(d or "/", "%s=%s; Path=/; Max-Age=%d; HttpOnly; SameSite=Strict" % (COOKIE, tok, TTL))

    def _page(self):
        return self.path.split("?", 1)[0].split("#", 1)[0].lstrip("/")

    def _serve(self, rol, head_only=False):
        page = self._page()
        if page == "":
            target = "index.html" if (rol == "tam" and os.path.exists(os.path.join(ROOT, "index.html"))) else "canli.html"
            self.send_response(302)
            self.send_header("Location", target)
            self.end_headers()
            return
        if "/" in page or page.startswith("."):
            return self._text(404, "Yok.")
        if rol == "musteri" and page not in MUSTERI_SAYFA:
            return self._text(403, "Bu sayfa WIT teknisyeni girişi gerektirir.")
        path = os.path.join(ROOT, page)
        if page.endswith(".html") and os.path.isfile(path):
            body = open(path, "rb").read().replace(b"</head>", ("<style>%s</style></head>" % ROL_CSS[rol]).encode(), 1)
            body = body.replace(b"<!--kullanici-->", html.escape(self._sess()[1] or "").encode(), 1)
            self.send_response(200)
            self.send_header("Content-Type", "text/html; charset=utf-8")
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            if not head_only:
                self.wfile.write(body)
            return
        if head_only:
            return super().do_HEAD()
        return super().do_GET()

    def list_directory(self, path):
        self.send_error(404, "Yok.")
        return None

    def _deny(self):
        page = self._page()
        if page == "" or page.endswith(".html"):
            return self._redirect("giris" + ("?d=" + urllib.parse.quote(page) if page else ""))
        return self._text(401, "Oturum kapalı; sayfayı yenileyip yeniden giriş yapın.")

    def do_GET(self):
        page = self._page()
        if page == "giris":
            d = urllib.parse.parse_qs(urllib.parse.urlsplit(self.path).query).get("d", [""])[0]
            return self._login_page(d=d if re.fullmatch(r"[A-Za-z0-9._-]+\.(html|json)", d or "x") else "")
        if page == "cikis":
            tok = self._sess()[0]
            SESS.pop(tok, None)
            return self._redirect("giris", "%s=; Path=/; Max-Age=0; HttpOnly; SameSite=Strict" % COOKIE)
        rol = self._ok()
        if not rol:
            return self._deny()
        if self.path.startswith("/canli"):  # canli sayfaya bakiliyor: olcumu calistir
            try:
                open(os.path.join(ISTEK, "canli-izleniyor"), "w").close()
            except OSError:
                pass
        self._serve(rol)

    def do_HEAD(self):
        rol = self._ok()
        if not rol:
            return self._deny()
        self._serve(rol, head_only=True)

    def do_POST(self):
        origin = self.headers.get("Origin")
        if origin and origin.split("://", 1)[-1] != self.headers.get("Host", ""):
            return self._text(403, "Izin verilmedi.")
        if self._page() == "giris":
            return self._do_login()
        if not self._ok():
            return self._deny()
        if self._page() in ("kisiler", "talep"):
            return self._post_json(self._page())
        if self.path != "/olc":
            return self._text(404, "Yok.")
        son = os.path.join(ISTEK, "son")
        try:
            gecen = time.time() - os.path.getmtime(son)
        except OSError:
            gecen = ARALIK + 1
        if gecen < ARALIK:
            kalan = int((ARALIK - gecen) // 60) + 1
            return self._text(429, "Son elle ölçüm %d dakika önce yapıldı. %d dakika sonra tekrar deneyebilirsiniz." % (int(gecen // 60), kalan))
        try:
            open(son, "w").close()
            open(os.path.join(ISTEK, "olc"), "w").close()
        except OSError as e:
            return self._text(500, "Ölçüm başlatılamadı: %s" % e)
        return self._text(200, "Ölçüm başladı. Hatlar yaklaşık 1 dakikada ölçülür, sayfa kendiliğinden yenilenecek.")

    def _post_json(self, what):
        try:
            ln = int(self.headers.get("Content-Length", 0))
            if ln > 300_000:
                return self._text(413, "Çok büyük.")
            d = json.loads(self.rfile.read(ln).decode("utf-8"))
        except Exception:
            return self._text(400, "Geçersiz istek.")
        user = self._sess()[1] or ""
        if what == "kisiler":
            if not isinstance(d, dict):
                return self._text(400, "Geçersiz istek.")
            out = {}
            for k, v in d.items():
                if not (re.fullmatch(r"([0-9a-f]{2}:){5}[0-9a-f]{2}", str(k)) or re.fullmatch(r"\d+\.\d+\.\d+\.\d+", str(k))):
                    continue
                if isinstance(v, list) and len(v) == 2:
                    a, b = str(v[0]).strip()[:60], str(v[1]).strip()[:40]
                    if a or b:
                        out[str(k)] = [a, b]
            tmp = os.path.join(ISTEK, ".kisiler.json.tmp")
            with open(tmp, "w", encoding="utf-8") as f:
                json.dump(out, f, ensure_ascii=False, indent=0)
            os.replace(tmp, os.path.join(ISTEK, "kisiler.json"))
            return self._text(200, "✅ Kaydedildi (%d cihaz). Raporlara en geç 5 dakika içinde yansır." % len(out))
        # talep
        site = str(d.get("site", "")).strip()[:120]
        note = str(d.get("not", "") or "").strip()[:300]
        if not site:
            return self._text(400, "Site belirtilmedi.")
        path = os.path.join(ISTEK, "talepler.jsonl")
        try:
            today = time.strftime("%Y-%m-%d")
            n = sum(1 for ln in open(path, encoding="utf-8") if today in ln[:40])
        except OSError:
            n = 0
        if n >= 30:
            return self._text(429, "Bugün için talep sınırına ulaşıldı.")
        with open(path, "a", encoding="utf-8") as f:
            f.write(json.dumps({"zaman": time.strftime("%Y-%m-%d %H:%M"), "site": site, "not": note,
                                "kullanici": user, "ip": self.client_address[0]}, ensure_ascii=False) + "\n")
        return self._text(200, "Talebiniz WIT'e iletildi: %s\nOnaylandıktan sonra uygulanacak." % site)

    def _text(self, code, msg):
        self.send_response(code)
        self.send_header("Content-Type", "text/plain; charset=utf-8")
        self.end_headers()
        self.wfile.write(msg.encode("utf-8"))

    def end_headers(self):
        self.send_header("Cache-Control", "no-cache")
        super().end_headers()


def main():
    if "--sifre" in sys.argv:
        return set_password()
    if "--liste" in sys.argv:
        return list_users()
    if "--rol" in sys.argv:
        i = sys.argv.index("--rol")
        return set_role(*(sys.argv[i + 1:i + 3] + ["", ""])[:2])
    if "--sil" in sys.argv:
        i = sys.argv.index("--sil")
        return del_user(sys.argv[i + 1] if len(sys.argv) > i + 1 else "")
    srv = http.server.ThreadingHTTPServer(("", PORT), functools.partial(Handler, directory=ROOT))
    srv.serve_forever()


if __name__ == "__main__":
    main()
