"""WIT rapor sayfalarinin ortak ust menusu (index.html, trafik.html, cihazlar.html)."""
import html
import os
import sys

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import wsite  # noqa: E402

PAGES = [
    ("index.html", "Uzak destek", "Bağlanan cihazlar, destek oturumları, indirme sayıları"),
    ("canli.html", "● Canlı", "Şu an internete bağlı cihazlar ve anlık hızları"),
    ("trafik.html", "İnternet kullanımı", "Hangi cihaz ne kadar indirip yüklüyor, hatların doluluğu"),
    ("baglantilar.html", "Bağlantılar", "Hangi cihaz hangi şirkete/hizmete ne kadar veri gönderip aldı"),
    ("siteler.html", "Siteler", "Hangi cihaz hangi siteye ve uygulamaya ne zaman girdi"),
    ("ziyaretler.html", "Ziyaretler", "Kim hangi siteye ne zaman girdi, ne kadar kaldı"),
    ("guvenlik.html", "Güvenlik", "Engellenen saldırılar, virüsler, VPN ve yönetici girişleri"),
    ("durum.html", "Durum", "Cihazlar açık mı, internet kesintileri, FortiGate sağlığı ve lisanslar"),
    ("kameralar.html", "Kameralar", "Kamera ağının internet trafiği: hangi kamera ne kadar, nereye veri gönderiyor"),
    ("trafik.html#hiz", "Hız testi", "Sağlayıcının saat saat verdiği gerçek hız"),
    ("cihazlar.html", "Ağdaki cihazlar", "Şu an bağlı olan ve daha önce görülen bütün cihazlar"),
]

CSS = """
.wn{background:#202124;border-bottom:4px solid #f5c400;position:sticky;top:0;z-index:10}
.wn-in{max-width:1280px;margin:0 auto;padding:10px 18px;display:flex;align-items:center;gap:14px;flex-wrap:wrap}
.wn-logo{color:#fff;font-weight:800;font-size:20px;letter-spacing:.5px;text-decoration:none}
.wn-logo span{color:#f5c400}
.wn-tabs{display:flex;gap:6px;flex:1;justify-content:center;flex-wrap:wrap}
.wn-tabs a{color:#e8eaed;text-decoration:none;padding:7px 12px;border-radius:999px;font-weight:600;font-size:13.5px;border:1px solid #3c4043;white-space:nowrap}
.wn-tabs a:hover{border-color:#f5c400;color:#fff}
.wn-tabs a.on{background:#f5c400;color:#202124;border-color:#f5c400}
.wn-time{color:#6b6f76;font-size:13px;text-align:right;line-height:1.35;margin-left:auto;white-space:nowrap}
.wn-olc{background:#f5c400;color:#202124;border:0;border-radius:999px;padding:8px 16px;font-weight:800;font-size:14px;cursor:pointer;white-space:nowrap}
.wn-olc:disabled{opacity:.6;cursor:wait}
.wn-msg{display:none;max-width:1180px;margin:10px auto 0;padding:10px 16px;border-radius:10px;background:#fff4ce;color:#5c4400;font-weight:600}
.wn-head{max-width:1180px;margin:18px auto 0;padding:0 18px;display:flex;align-items:flex-end;gap:16px;flex-wrap:wrap}
.wn-head h1{margin:0;font-size:24px}
.wn-head p{margin:4px 0 0;color:#6b6f76}
@media(max-width:760px){.wn-tabs{justify-content:flex-start;flex-wrap:nowrap;overflow-x:auto;flex:0 0 100%;order:3}.wn-olc{margin-left:auto}}
"""


JS = """<script>
function wnOlc(){var b=document.getElementById("wnolc"),m=document.getElementById("wnmsg");
b.disabled=true;m.style.display="block";m.textContent="Ölçüm isteği gönderiliyor…";
fetch("olc",{method:"POST"}).then(function(r){return r.text().then(function(t){m.textContent=t;
if(r.ok){var n=90,i=setInterval(function(){n--;m.textContent="Ölçülüyor… "+n+" sn sonra sonuçlar açılacak.";
if(n<=0){clearInterval(i);location.href="trafik.html?t="+Date.now()+"#hiz";}},1000);}else{b.disabled=false;}});})
.catch(function(){m.textContent="Sunucuya ulaşılamadı.";b.disabled=false;});}
</script>"""


OLC = '<button class="wn-olc" id="wnolc" onclick="wnOlc()" title="Hatların o anki hızını ölçer (en fazla 20 dakikada bir)">⚡ Şimdi ölç</button>'


def header(active, updated, note="15 dakikada bir yenilenir"):
    """active: PAGES icindeki href. updated: 'GG.AA.YYYY SS:DD'."""
    tabs = []
    title, desc = "", ""
    for href, name, d in PAGES:
        if (href.endswith("#hiz") and not wsite.HIZ) or (href == "kameralar.html" and not wsite.KAMERA) \
                or (href in ("siteler.html", "ziyaretler.html", "guvenlik.html") and not wsite.SITE) \
                or (href == "durum.html" and not os.path.exists("/etc/systemd/system/wit-izle.timer")):
            continue
        if href == "index.html" and not wsite.DESTEK:
            href = "destek.html"  # musteri kurulumu: WIT Destek indirme sayfasi
        on = href == active or (href == "destek.html" and active == "index.html")
        if on:
            title, desc = name.lstrip("● "), d
            if href == "destek.html":
                desc = "WIT Destek programını indirip WIT teknisyenine bağlanın"
        tabs.append('<a href="%s"%s>%s</a>' % (href, ' class="on"' if on else "", html.escape(name)))
    nm = wsite.NAME
    logo = html.escape(nm).replace("·", "<span>·</span>") if "·" in nm else html.escape(nm)
    return ('<style>%s</style><nav class="wn"><div class="wn-in"><a class="wn-logo" href="%s">%s</a>'
            '<div class="wn-tabs">%s</div>%s'
            '</div></nav><div class="wn-msg" id="wnmsg"></div>%s'
            '<div class="wn-head"><div><h1>%s</h1><p>%s</p></div><div class="wn-time">Güncellendi: <b>%s</b><br>%s</div></div>'
            % (CSS, "index.html" if wsite.DESTEK else "canli.html", logo, "".join(tabs), OLC if wsite.HIZ else "", JS, html.escape(title), html.escape(desc), html.escape(updated), html.escape(note)))
