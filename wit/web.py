#!/usr/bin/env python3
"""WIT rapor sayfalari icin sifreli web sunucusu (port 8080).

/var/lib/wit-report klasorunu kullanici adi + sifre ile sunar.
Sifre belirlemek / degistirmek:  sudo python3 /opt/wit-report/web.py --sifre
Sifre /etc/wit-report/web.conf icinde PBKDF2 ozeti olarak saklanir (duz metin degil).
"""
import base64
import functools
import getpass
import hashlib
import hmac
import http.server
import os
import secrets
import sys
import time

ROOT = "/var/lib/wit-report"
CONF = "/etc/wit-report/web.conf"
PORT = 8080
ITER = 200_000
ISTEK = "/var/lib/wit-istek"  # systemd StateDirectory (web servisi yazabilir)
ARALIK = 20 * 60  # elle hiz testi en fazla 20 dakikada bir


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
    user = input("Kullanici adi [wit]: ").strip() or "wit"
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
    os.makedirs(os.path.dirname(CONF), exist_ok=True)
    with open(CONF, "w", encoding="utf-8") as f:
        f.write("kullanici = %s\nsalt = %s\nozet = %s\n" % (user, salt, digest(p1, salt)))
    os.chmod(CONF, 0o600)
    print("Sifre kaydedildi. Web sunucusu yeniden baslatiliyor...")
    os.system("systemctl restart wit-report-web.service")


class Handler(http.server.SimpleHTTPRequestHandler):
    fails = {}

    def log_message(self, fmt, *args):
        pass

    def _ok(self):
        c = load()
        if not c.get("ozet"):
            return False
        h = self.headers.get("Authorization", "")
        if not h.startswith("Basic "):
            return False
        try:
            user, pw = base64.b64decode(h[6:]).decode("utf-8").split(":", 1)
        except Exception:
            return False
        return hmac.compare_digest(user, c.get("kullanici", "")) and \
            hmac.compare_digest(digest(pw, c["salt"]), c["ozet"])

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
        msg = "Sifre gerekli." if load().get("ozet") else "Sifre henuz belirlenmedi: sudo python3 /opt/wit-report/web.py --sifre"
        self.wfile.write(msg.encode())

    def do_GET(self):
        if not self._ok():
            return self._deny()
        if self.path.startswith("/canli"):  # canli sayfaya bakiliyor: olcumu calistir
            try:
                open(os.path.join(ISTEK, "canli-izleniyor"), "w").close()
            except OSError:
                pass
        super().do_GET()

    def do_HEAD(self):
        if not self._ok():
            return self._deny()
        super().do_HEAD()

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
    srv = http.server.ThreadingHTTPServer(("", PORT), functools.partial(Handler, directory=ROOT))
    srv.serve_forever()


if __name__ == "__main__":
    main()
