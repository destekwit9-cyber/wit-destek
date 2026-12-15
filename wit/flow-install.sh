#!/bin/bash
# WIT internet kullanim raporu kurulumu (RustDesk sunucusunda, root olarak).
#   wget -q -O flow-install.sh https://raw.githubusercontent.com/destekwit9-cyber/wit-destek/master/wit/flow-install.sh
#   sudo bash flow-install.sh
set -e
BASE="https://raw.githubusercontent.com/destekwit9-cyber/wit-destek/master/wit"

timedatectl set-timezone Europe/Istanbul || true
DEBIAN_FRONTEND=noninteractive apt-get install -y -q nfdump >/dev/null
# paketin kendi servisi varsa kapat (kendi servisimizi kullaniyoruz)
systemctl disable --now nfdump.service 2>/dev/null || true

mkdir -p /var/lib/wit-flow /opt/wit-report /etc/wit-report /var/lib/wit-report
curl -fsSL "$BASE/flow.py" -o /opt/wit-report/flow.py
chmod 755 /opt/wit-report/flow.py
# rapor sayfasini da guncelle (trafik linki icin)
curl -fsSL "$BASE/report.py" -o /opt/wit-report/report.py

if [ ! -f /etc/wit-report/cihazlar.conf ]; then
cat > /etc/wit-report/cihazlar.conf <<'EOF'
# Cihaz isimleri:  IP = isim
# Hat hizlari:     hat:<ad> = indirme/yukleme  (Mbps)
#
# hat:TurkNet = 100/100
# hat:Türk Telekom = 100/10
192.168.2.158 = WIT-LogoServ (muhasebe sunucusu)
192.168.2.47 = WIT-KAMERA
10.50.50.10 = WIT-RustDesk sunucusu (Destek + Kuma)
10.10.58.10 = FatihSeturklWIT (Mac)
10.10.58.15 = Müşteri NAS
10.10.58.32 = Teknik servis PC
EOF
fi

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
Description=WIT internet kullanim sayfasini uret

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

# NetFlow sadece FortiGate'in DMZ adresinden
ufw allow from 10.50.50.1 to any port 2055 proto udp comment 'FortiGate NetFlow' >/dev/null

systemctl daemon-reload
systemctl enable --now wit-nfcapd.service wit-flow.timer
/usr/bin/python3 /opt/wit-report/report.py || true
/usr/bin/python3 /opt/wit-report/flow.py || true
sleep 1
systemctl --no-pager --lines=0 status wit-nfcapd.service | head -3
echo
echo "TRAFIK RAPORU KURULDU: http://10.50.50.10:8080/trafik.html"
echo "Cihaz isimleri: sudo nano /etc/wit-report/cihazlar.conf"
