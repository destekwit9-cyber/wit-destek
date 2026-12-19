#!/bin/bash
# WIT ag izleme - musteri kurulumu (Debian/Ubuntu).
# Once /etc/wit-report/site.conf hazirlanir (ad, adres, hat, fortigate), sonra:
#   sudo BASE=<.../wit> bash site-install.sh
# Tekrar calistirmak guvenlidir: ayar dosyalarina dokunmaz, programlari gunceller.
set -e
BASE="${BASE:-https://raw.githubusercontent.com/destekwit9-cyber/wit-destek/master/wit}"
SC=/etc/wit-report/site.conf
[ -f "$SC" ] || { echo "HATA: once $SC olusturun"; exit 1; }
FGT=$(sed -n 's/^fortigate *= *//p' "$SC" | head -1)
[ -n "$FGT" ] || { echo "HATA: site.conf icinde 'fortigate = <ip:port>' satiri yok"; exit 1; }

echo "== Paketler =="
timedatectl set-timezone Europe/Istanbul || true
DEBIAN_FRONTEND=noninteractive apt-get update -q >/dev/null
DEBIAN_FRONTEND=noninteractive apt-get install -y -q nfdump python3 curl ca-certificates iputils-ping >/dev/null
systemctl disable --now nfdump.service 2>/dev/null || true

mkdir -p /opt/wit-report /etc/wit-report /var/lib/wit-report /var/lib/wit-flow
install -d -m 700 /var/lib/wit-backup
for f in wsite.py nav.py flow.py canli.py fgt.py notify.py speed.py web.py sitelog.py izle.py haftalik.py kisi.py engel.py; do
  curl -fsSL "$BASE/$f" -o "/opt/wit-report/$f"
done
chmod 755 /opt/wit-report/*.py

if [ ! -s /opt/wit-report/ip2asn-v4-u32.tsv ]; then
  echo "== Sirket adlari listesi indiriliyor =="
  curl -fsSL -A "Mozilla/5.0" https://iptoasn.com/data/ip2asn-v4-u32.tsv.gz | gunzip > /opt/wit-report/ip2asn-v4-u32.tsv || true
fi

[ -f /etc/wit-report/cihazlar.conf ] || printf '# IP = cihaz adi\n' > /etc/wit-report/cihazlar.conf
[ -f /etc/wit-report/fortigate.conf ] || printf '# FortiGate API (sadece root okur)\nhost = %s\ntoken = \n' "$FGT" > /etc/wit-report/fortigate.conf
[ -f /etc/wit-report/telegram.conf ] || printf '# Telegram bildirimi\ntoken = \nchat_id = \n' > /etc/wit-report/telegram.conf
chmod 600 /etc/wit-report/fortigate.conf /etc/wit-report/telegram.conf

echo "== Servisler =="
cat > /etc/systemd/system/wit-nfcapd.service <<'EOF'
[Unit]
Description=WIT NetFlow toplayici (FortiGate -> udp/2055)
After=network-online.target

[Service]
ExecStart=/usr/bin/nfcapd -w /var/lib/wit-flow -p 2055 -S 1 -t 300 -z -I fortigate
Restart=always

[Install]
WantedBy=multi-user.target
EOF

cat > /etc/systemd/system/wit-flow.service <<'EOF'
[Unit]
Description=WIT internet kullanim sayfalari

[Service]
Type=oneshot
Nice=10
ExecStart=/usr/bin/python3 /opt/wit-report/flow.py
EOF
cat > /etc/systemd/system/wit-flow.timer <<'EOF'
[Unit]
Description=WIT internet kullanim raporu 15 dakikada bir

[Timer]
OnBootSec=3min
OnUnitActiveSec=15min
Persistent=true

[Install]
WantedBy=timers.target
EOF

cat > /etc/systemd/system/wit-report-web.service <<'EOF'
[Unit]
Description=WIT rapor sayfalari (sifreli, port 8080)
After=network-online.target

[Service]
ExecStart=/usr/bin/python3 /opt/wit-report/web.py
LoadCredential=web.conf:/etc/wit-report/web.conf
StateDirectory=wit-istek
DynamicUser=yes
ReadOnlyPaths=/var/lib/wit-report
Restart=always

[Install]
WantedBy=multi-user.target
EOF

cat > /etc/systemd/system/wit-fgt.service <<'EOF'
[Unit]
Description=WIT FortiGate cihaz listesi
After=network-online.target

[Service]
Type=oneshot
ExecStart=/usr/bin/python3 /opt/wit-report/fgt.py
EOF
cat > /etc/systemd/system/wit-fgt.timer <<'EOF'
[Unit]
Description=WIT FortiGate cihaz listesi 15 dakikada bir

[Timer]
OnBootSec=4min
OnUnitActiveSec=15min
Persistent=true

[Install]
WantedBy=timers.target
EOF

cat > /etc/systemd/system/wit-canli.service <<'EOF'
[Unit]
Description=WIT canli kullanim ve hat doldu uyarisi
After=network-online.target wit-report-web.service

[Service]
ExecStart=/usr/bin/python3 /opt/wit-report/canli.py
Restart=always
RestartSec=10
Nice=5

[Install]
WantedBy=multi-user.target
EOF

if grep -qiE '^hiz_testi *= *evet' "$SC"; then
  echo "== Hiz testi =="
  if [ ! -x /opt/wit-report/speedtest ]; then
    tmp=$(mktemp -d)
    curl -fsSL https://install.speedtest.net/app/cli/ookla-speedtest-1.2.0-linux-x86_64.tgz -o "$tmp/st.tgz"
    tar -xzf "$tmp/st.tgz" -C "$tmp" speedtest && install -m 755 "$tmp/speedtest" /opt/wit-report/speedtest
    rm -rf "$tmp"
  fi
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
Description=WIT hat hiz testi

[Timer]
OnCalendar=*-*-* 09,13,17:50:00
OnCalendar=*-*-* 03:50:00

[Install]
WantedBy=timers.target
EOF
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
  HIZ=1
fi

if grep -qiE '^siteler *= *evet' "$SC"; then
  echo "== Siteler (FortiGate syslogd2 -> udp/514) =="
  install -d -m 700 /var/lib/wit-site
  cat > /etc/systemd/system/wit-site.service <<'EOF'
[Unit]
Description=WIT siteler: FortiGate syslog dinleyici (udp/514)
After=network-online.target

[Service]
ExecStart=/usr/bin/python3 /opt/wit-report/sitelog.py
Restart=always
RestartSec=5
Nice=5
MemoryMax=300M

[Install]
WantedBy=multi-user.target
EOF
  cat > /etc/systemd/system/wit-site-sayfa.service <<'EOF'
[Unit]
Description=WIT siteler sayfalari

[Service]
Type=oneshot
Nice=10
ExecStart=/usr/bin/python3 /opt/wit-report/sitelog.py --sayfa
EOF
  cat > /etc/systemd/system/wit-site-sayfa.timer <<'EOF'
[Unit]
Description=WIT siteler sayfalari 5 dakikada bir

[Timer]
OnBootSec=2min
OnUnitActiveSec=5min

[Install]
WantedBy=timers.target
EOF
  cat > /etc/systemd/system/wit-site-liste.service <<'EOF'
[Unit]
Description=WIT reklam/izleme adres listesi guncelleme
After=network-online.target

[Service]
Type=oneshot
Nice=10
ExecStart=/usr/bin/python3 /opt/wit-report/sitelog.py --liste
EOF
  cat > /etc/systemd/system/wit-site-liste.timer <<'EOF'
[Unit]
Description=WIT reklam listesi haftada bir

[Timer]
OnCalendar=Sun *-*-* 04:20:00
Persistent=true

[Install]
WantedBy=timers.target
EOF
  cat > /etc/systemd/system/wit-haftalik.service <<'EOF'
[Unit]
Description=WIT haftalik ozet raporu (Telegram)
After=network-online.target

[Service]
Type=oneshot
ExecStart=/usr/bin/python3 /opt/wit-report/haftalik.py
EOF
  cat > /etc/systemd/system/wit-haftalik.timer <<'EOF'
[Unit]
Description=WIT haftalik rapor: pazartesi 08:40

[Timer]
OnCalendar=Mon *-*-* 08:40:00
Persistent=true

[Install]
WantedBy=timers.target
EOF
  SITE=1
fi

systemctl daemon-reload
if [ ! -s /etc/wit-report/web.conf ]; then
  echo
  echo "== Rapor sayfalari icin kullanici adi ve sifre belirleyin =="
  /usr/bin/python3 /opt/wit-report/web.py --sifre < /dev/tty || true
fi
cat > /etc/systemd/system/wit-izle.service <<'EOF'
[Unit]
Description=WIT durum: cihaz ve internet erisilebilirligi

[Service]
Type=oneshot
Nice=5
TimeoutStartSec=50
ExecStart=/usr/bin/python3 /opt/wit-report/izle.py
EOF
cat > /etc/systemd/system/wit-izle.timer <<'EOF'
[Unit]
Description=WIT durum dakikada bir

[Timer]
OnBootSec=1min
OnUnitActiveSec=1min
AccuracySec=5s

[Install]
WantedBy=timers.target
EOF
systemctl daemon-reload
systemctl enable --now wit-nfcapd.service wit-flow.timer wit-fgt.timer >/dev/null
systemctl enable --now wit-izle.timer >/dev/null
systemctl enable wit-report-web.service wit-canli.service >/dev/null
systemctl restart wit-report-web.service wit-canli.service || echo "UYARI: web servisi baslamadi (sifre belirlendi mi?)"
if [ -n "$HIZ" ]; then
  systemctl enable --now wit-speed.timer wit-speed-now.path >/dev/null
  echo "Ilk hiz testi..."; /usr/bin/python3 /opt/wit-report/speed.py --hepsi || true
fi
if [ -n "$SITE" ]; then
  echo "Reklam/izleme listesi indiriliyor..."; /usr/bin/python3 /opt/wit-report/sitelog.py --liste || true
  systemctl enable wit-site.service wit-site-sayfa.timer wit-site-liste.timer wit-haftalik.timer >/dev/null
  systemctl start wit-haftalik.timer
  systemctl start wit-site-liste.timer
  systemctl restart wit-site.service
  systemctl start wit-site-sayfa.timer
fi
/usr/bin/python3 /opt/wit-report/fgt.py || true
/usr/bin/python3 /opt/wit-report/flow.py || true
[ -n "$SITE" ] && { /usr/bin/python3 /opt/wit-report/sitelog.py --sayfa || true; }

IP=$(hostname -I | awk '{print $1}')
echo
echo "KURULDU. Sayfa: http://$IP:8080/canli.html"
echo "  Simdi FortiGate'e NetFlow (udp/2055 -> $IP) ve API anahtari eklenmeli:"
echo "    sudo nano /etc/wit-report/fortigate.conf"
echo "  Telegram: sudo nano /etc/wit-report/telegram.conf"
