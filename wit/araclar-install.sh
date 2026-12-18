#!/bin/bash
# WIT sunucu araclari: hat hiz testi, FortiGate yedegi, yeni cihaz uyarisi, Telegram.
#   wget -q -O araclar-install.sh https://raw.githubusercontent.com/destekwit9-cyber/wit-destek/master/wit/araclar-install.sh
#   sudo bash araclar-install.sh
# Tekrar calistirmak guvenlidir: ayar dosyalarina dokunmaz, sadece programlari gunceller.
set -e
BASE="${BASE:-https://raw.githubusercontent.com/destekwit9-cyber/wit-destek/master/wit}"
mkdir -p /opt/wit-report /etc/wit-report /var/lib/wit-report
install -d -m 700 /var/lib/wit-backup

for f in wsite.py notify.py speed.py fgt.py flow.py web.py nav.py report.py canli.py; do
  curl -fsSL "$BASE/$f" -o "/opt/wit-report/$f"
done
chmod 755 /opt/wit-report/*.py

# Ookla speedtest (resmi, tek dosya)
if [ ! -x /opt/wit-report/speedtest ]; then
  tmp=$(mktemp -d)
  curl -fsSL https://install.speedtest.net/app/cli/ookla-speedtest-1.2.0-linux-x86_64.tgz -o "$tmp/st.tgz"
  tar -xzf "$tmp/st.tgz" -C "$tmp" speedtest
  install -m 755 "$tmp/speedtest" /opt/wit-report/speedtest
  rm -rf "$tmp"
fi

# Ayar dosyalari (varsa dokunma)
[ -f /etc/wit-report/hiz.conf ] || cat > /etc/wit-report/hiz.conf <<'EOF'
# Hiz testi yapilacak hatlar:  Hat adi = auto | speedtest sunucu numarasi
# Sunucu normalde TurkNet'ten cikar. Turk Telekom icin FortiGate'te bir
# speedtest sunucusunu wan1'e yonlendirip numarasini buraya yaziyoruz.
TurkNet = auto
EOF
if [ ! -f /etc/wit-report/fortigate.conf ]; then
  printf '# FortiGate API (sadece root okur)\nhost = 10.50.50.1:11443\ntoken = \n' > /etc/wit-report/fortigate.conf
fi
if [ ! -f /etc/wit-report/telegram.conf ]; then
  printf '# Telegram bildirimi\ntoken = \nchat_id = \n' > /etc/wit-report/telegram.conf
fi
chmod 600 /etc/wit-report/fortigate.conf /etc/wit-report/telegram.conf

cat > /etc/systemd/system/wit-speed.service <<'EOF'
[Unit]
Description=WIT hat hiz testi
After=network-online.target

[Service]
Type=oneshot
Nice=5
ExecStart=/usr/bin/python3 /opt/wit-report/speed.py
EOF
cat > /etc/systemd/system/wit-speed.timer <<'EOF'
[Unit]
Description=WIT hat hiz testi (mesai saatlerinde saat basi, gece bir kez)

[Timer]
OnCalendar=*-*-* 08..20:50:00
OnCalendar=*-*-* 03:50:00
Persistent=false

[Install]
WantedBy=timers.target
EOF

cat > /etc/systemd/system/wit-fgt.service <<'EOF'
[Unit]
Description=WIT FortiGate yedegi ve cihaz listesi
After=network-online.target

[Service]
Type=oneshot
ExecStart=/usr/bin/python3 /opt/wit-report/fgt.py
EOF
cat > /etc/systemd/system/wit-fgt.timer <<'EOF'
[Unit]
Description=WIT FortiGate yardimcisi 15 dakikada bir

[Timer]
OnBootSec=4min
OnUnitActiveSec=15min
Persistent=true

[Install]
WantedBy=timers.target
EOF

# Rapor sayfalari sifreli: eski http.server yerine web.py
mkdir -p /etc/systemd/system/wit-report-web.service.d
cat > /etc/systemd/system/wit-report-web.service.d/sifre.conf <<'EOF'
[Service]
ExecStart=
ExecStart=/usr/bin/python3 /opt/wit-report/web.py
LoadCredential=web.conf:/etc/wit-report/web.conf
StateDirectory=wit-istek
EOF

# "Simdi olc" dugmesi: web servisi istek dosyasi birakir, root servisi olcer
cat > /etc/systemd/system/wit-speed-now.path <<'EOF'
[Unit]
Description=WIT elle hiz testi istegi

[Path]
PathExists=/var/lib/wit-istek/olc

[Install]
WantedBy=multi-user.target
EOF
cat > /etc/systemd/system/wit-speed-now.service <<'EOF'
[Unit]
Description=WIT elle hiz testi

[Service]
Type=oneshot
ExecStartPre=/bin/rm -f /var/lib/wit-istek/olc
ExecStart=/usr/bin/python3 /opt/wit-report/speed.py --hepsi
ExecStartPost=/usr/bin/python3 /opt/wit-report/flow.py
EOF

cat > /etc/systemd/system/wit-canli.service <<'EOF'
[Unit]
Description=WIT canli internet kullanimi (sadece sayfaya bakilirken FortiGate'i okur)
After=network-online.target wit-report-web.service

[Service]
ExecStart=/usr/bin/python3 /opt/wit-report/canli.py
Restart=always
RestartSec=10
Nice=5

[Install]
WantedBy=multi-user.target
EOF

systemctl daemon-reload
systemctl enable --now wit-speed.timer wit-fgt.timer >/dev/null
systemctl restart wit-report-web.service
systemctl enable --now wit-speed-now.path >/dev/null
systemctl enable wit-canli.service >/dev/null; systemctl restart wit-canli.service
if [ ! -s /etc/wit-report/web.conf ]; then
  echo
  echo "== Rapor sayfalari icin kullanici adi ve sifre belirleyin =="
  /usr/bin/python3 /opt/wit-report/web.py --sifre < /dev/tty
fi
systemctl restart wit-report-web.service
echo "Ilk hiz testi yapiliyor (yaklasik 30 sn)..."
/usr/bin/python3 /opt/wit-report/speed.py || true
/usr/bin/python3 /opt/wit-report/fgt.py || true
/usr/bin/python3 /opt/wit-report/flow.py || true
python3 - <<'P'
import json
r = json.load(open("/var/lib/wit-report/speed.json"))[-1]
print("HIZ TESTI: %s  indirme %.1f Mbps, yukleme %.1f Mbps, ping %.0f ms  (%s, dis IP %s) %s" % (
    r["hat"], r["down"], r["up"], r["ping"], r.get("sunucu", ""), r.get("dis_ip", ""), r.get("hata", "")))
P
echo
echo "ARACLAR KURULDU. Sayfalar artik kullanici adi/sifre ister."
echo "  Sifre degistirmek: sudo python3 /opt/wit-report/web.py --sifre"
echo "  Hiz grafigi : http://10.50.50.10:8080/trafik.html (en altta)"
echo "  Cihazlar    : http://10.50.50.10:8080/cihazlar.html (FortiGate anahtari girilince)"
echo "  FortiGate anahtari: sudo nano /etc/wit-report/fortigate.conf"
echo "  Telegram          : sudo nano /etc/wit-report/telegram.conf"
