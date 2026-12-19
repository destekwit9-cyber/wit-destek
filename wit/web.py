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
import base64
import functools
import getpass
import hashlib
import hmac
import http.server
import os
import re
import secrets
import sys
import time

ROOT = "/var/lib/wit-report"
CONF = "/etc/wit-report/web.conf"
PORT = 8080
ITER = 200_000
ISTEK = "/var/lib/wit-istek"  # systemd StateDirectory (web servisi yazabilir)
ARALIK = 20 * 60  # elle hiz testi en fazla 20 dakikada bir


MUSTERI_SAYFA = {"canli.html", "canli.json", "trafik.html", "siteler.html", "siteler-dun.html", "siteler-7.html",
                 "ziyaretler.html", "ziyaretler-dun.html", "ziyaretler-7.html", "ziyaretler.json", "kameralar.html",
                 "destek.html", "guvenlik-ozet.html", "favicon.ico"}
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


class Handler(http.server.SimpleHTTPRequestHandler):
    fails = {}

    def log_message(self, fmt, *args):
        pass

    def _ok(self):
        """Dogru giriste rolu ('tam' / 'musteri'), yoksa None dondurur."""
        h = self.headers.get("Authorization", "")
        if not h.startswith("Basic "):
            return None
        try:
            user, pw = base64.b64decode(h[6:]).decode("utf-8").split(":", 1)
        except Exception:
            return None
        u = users().get(user)
        if u and hmac.compare_digest(digest(pw, u[1]), u[2]):
            return u[0]
        return None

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
        ip = self.client_address[0]
        n, t = self.fails.get(ip, (0, 0))
        if time.time() - t > 600:
            n = 0
        self.fails[ip] = (n + 1, time.time())
        if n >= 5:  # 10 dakikada 5 yanlis denemeden sonra yavaslat
            time.sleep(3)
        self.send_response(401)
        self.send_header("WWW-Authenticate", 'Basic realm="WIT rapor", charset="UTF-8"')
        self.send_header("Content-Type", "text/plain; charset=utf-8")
        self.end_headers()
        msg = "Sifre gerekli." if users() else "Sifre henuz belirlenmedi: sudo python3 /opt/wit-report/web.py --sifre"
        self.wfile.write(msg.encode())

    def do_GET(self):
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
        if not self._ok():
            return self._deny()
        origin = self.headers.get("Origin")
        if origin and origin.split("://", 1)[-1] != self.headers.get("Host", ""):
            return self._text(403, "Izin verilmedi.")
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
