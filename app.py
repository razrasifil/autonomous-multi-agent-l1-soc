import time
import pandas as pd
import streamlit as st
from workflow import build_soc_graph
from core.stream_feeder import StreamFeeder
from core.live_sniffer import LiveNetworkSniffer
from agents.state import AgentState

# Sayfa yapılandırması
st.set_page_config(
    page_title="AI-Powered Multi-Agent L1 SOC (3 Katman / 18 Ajan)",
    page_icon="🛡️",
    layout="wide"
)

# Özel koyu tema SOC kart stilleri
st.markdown("""
<style>
    .ticket-card {
        background-color: #161b22;
        border-left: 5px solid #ff4b4b;
        padding: 16px;
        border-radius: 8px;
        margin-bottom: 10px;
        color: #e6edf3;
    }
    .ticket-header {
        font-size: 1.1rem;
        font-weight: 700;
        color: #ff7b72;
        margin-bottom: 6px;
    }
    .mitre-badge {
        background-color: #21262d;
        color: #79c0ff;
        padding: 4px 10px;
        border-radius: 5px;
        font-family: monospace;
        font-size: 0.85rem;
    }
    .judge-box {
        background-color: #0d1117;
        border: 1px solid #30363d;
        padding: 10px 14px;
        border-radius: 6px;
        margin-bottom: 8px;
        font-size: 0.88rem;
    }
</style>
""", unsafe_allow_html=True)

st.title("🛡️ Otonom Multi-Agent L1 SOC Kontrol Paneli")
st.caption("Hiyerarşik 3 Katmanlı Mimari • 15 Uzman Ajan + 3 Judge (Hakem) • LangGraph & Groq")

# Oturum durumu (Session State) başlatma
if "log_gecmisi" not in st.session_state:
    st.session_state.log_gecmisi = []
if "biletler" not in st.session_state:
    st.session_state.biletler = []
if "istatistikler" not in st.session_state:
    st.session_state.istatistikler = {"toplam": 0, "temiz": 0, "tehdit": 0}

# Sol Kontrol Paneli (Sidebar)
with st.sidebar:
    st.header("⚙️ Simülasyon & Lab Kontrolleri")
    veri_kaynagi = st.radio(
        "Telemetri Kaynağı",
        ["📂 UNSW-NB15 Veri Seti", "🌐 Canlı Ağ Trafiği (Kali Lab)"]
    )
    arayuz_adi = st.text_input("Ağ Arayüzü (Örn: eth0 veya lo)", value="eth0") if veri_kaynagi == "🌐 Canlı Ağ Trafiği (Kali Lab)" else None

    olay_sayisi = st.slider("İşlenecek Telemetri / Pencere Sayısı", min_value=3, max_value=30, value=6, step=1)
    gecikme = st.slider("Akış Hızı (Saniye)", min_value=0.0, max_value=2.0, value=0.2, step=0.1)

    baslat_btn = st.button("▶️ Telemetri Akışını Başlat", width="stretch", type="primary")
    temizle_btn = st.button("🗑️ Paneli Temizle", width="stretch")

    st.divider()
    st.markdown("**Hiyerarşik Ajan Mimarisi (18 Ajan):**")
    st.markdown(
        "- **Katman 1 (Triage):** 5 Uzman + *Triage Judge*\n"
        "- **Katman 2 (Intel):** 5 Uzman + *Threat Intel Judge*\n"
        "- **Katman 3 (Response):** 5 Uzman + *Response Judge*"
    )

if temizle_btn:
    st.session_state.log_gecmisi = []
    st.session_state.biletler = []
    st.session_state.istatistikler = {"toplam": 0, "temiz": 0, "tehdit": 0}
    st.rerun()

# Üst Metrik Kartları
col1, col2, col3, col4 = st.columns(4)
m_toplam = col1.empty()
m_temiz = col2.empty()
m_tehdit = col3.empty()
m_oran = col4.empty()


def metrikleri_guncelle():
    stats = st.session_state.istatistikler
    m_toplam.metric("Toplam Analiz Edilen Olay", stats["toplam"])
    m_temiz.metric("Katman 1'de Elenen FP", stats["temiz"])
    m_tehdit.metric("Mühürlenen Bilet (3 Katman)", stats["tehdit"])
    oran = round((stats["temiz"] / stats["toplam"] * 100), 1) if stats["toplam"] > 0 else 0
    m_oran.metric("L1 Gürültü Azaltma Oranı", f"%{oran}")


metrikleri_guncelle()
st.divider()

# Ana İki Kolonlu Alan: Sol Canlı Log Tablosu | Sağ Olay Biletleri & Katman Denetimi
sol_kolon, sag_kolon = st.columns([1.0, 1.4])

with sol_kolon:
    st.subheader("📡 Canlı Telemetri & Katman 1 Akışı")
    tablo_alani = st.empty()

with sag_kolon:
    st.subheader("🎫 Mühürlenen Biletler & 18 Ajan Karar Matrisi")
    bilet_alani = st.empty()


def ekranlari_ciz():
    if st.session_state.log_gecmisi:
        df = pd.DataFrame(st.session_state.log_gecmisi)
        tablo_alani.dataframe(df, width="stretch", hide_index=True)
    else:
        tablo_alani.info("Akışı başlatmak için sol menüden 'Telemetri Akışını Başlat' butonuna basın.")

    with bilet_alani.container():
        if not st.session_state.biletler:
            st.info("Henüz 3 katmandan onay alıp mühürlenen bir güvenlik bileti bulunmuyor.")
        for kayit in reversed(st.session_state.biletler):
            b = kayit["bilet"]
            st.markdown(f"""
            <div class="ticket-card">
                <div class="ticket-header">🚨 {b['olay_id']} | {b['saldiri_turu']} (Öncelik: {b['oncelik']})</div>
                <div style="margin-bottom: 8px;"><span class="mitre-badge">{b['mitre_taktik_teknik']}</span></div>
                <div style="font-size: 0.9rem; margin-bottom: 6px;"><b>Kaynak:</b> <code>{b['kaynak_gostergeleri']}</code> ➡️ <b>Hedef:</b> <code>{b['etkilenen_hedef']}</code></div>
                <div style="font-size: 0.9rem; color: #c9d1d9;">{b['analiz_ozeti']}</div>
            </div>
            """, unsafe_allow_html=True)

            with st.expander(f"📋 {b['olay_id']} — Onaylı L1 Müdahale Adımları (Playbook)"):
                for aksiyon in b["onerilen_aksiyonlar"]:
                    st.markdown(f"- {aksiyon}")

            with st.expander(f"⚖️ {b['olay_id']} — 3 Katman (15 Ajan + 3 Judge) Denetim Raporu"):
                for katman_baslik, ajan_key, judge_key in [
                    ("1. Katman: Algılama & Triage", "k1_ajanlar", "k1_judge"),
                    ("2. Katman: Tehdit İstihbaratı", "k2_ajanlar", "k2_judge"),
                    ("3. Katman: Müdahale & Yönetişim", "k3_ajanlar", "k3_judge"),
                ]:
                    st.markdown(f"**{katman_baslik}**")
                    j = kayit.get(judge_key) or {}
                    if j:
                        st.markdown(
                            f"<div class='judge-box'>⚖️ <b>{j.get('judge_adi')}</b> — Durum: <code>{j.get('onay_durumu')}</code> "
                            f"(Skor: {j.get('nihai_skor')}/100)<br><i>{j.get('hakem_gerekcesi')}</i></div>",
                            unsafe_allow_html=True
                        )
                    ajan_listesi = kayit.get(ajan_key) or []
                    if ajan_listesi:
                        st.dataframe(pd.DataFrame(ajan_listesi)[["ajan_adi", "risk_skoru", "bulgu"]], width="stretch", hide_index=True)


ekranlari_ciz()

# Akış Başlatıldığında Çalışacak Döngü
if baslat_btn:
    soc_app = build_soc_graph()

    with st.spinner("3 Katmanlı Ajan Mimarisi (15 Ajan + 3 Judge) telemetriyi işliyor..."):
        if veri_kaynagi == "🌐 Canlı Ağ Trafiği (Kali Lab)":
            sniffer = LiveNetworkSniffer(arayuz=arayuz_adi, pencere_sn=3)
            akis = sniffer.canli_dinle(maks_pencere=olay_sayisi)
        else:
            feeder = StreamFeeder("unsw_test.csv")
            akis = feeder.ag_loglarini_akit(limit=olay_sayisi, gecikme_saniye=0)

        for sayac, alarm in enumerate(akis):
            if sayac >= olay_sayisi:
                break
            t = alarm["telemetri"]
            baslangic_durumu: AgentState = {
                "ham_alarm": alarm,
                "katman1_ajanlar": [],
                "katman1_judge": None,
                "triage_karari": None,
                "katman2_ajanlar": [],
                "katman2_judge": None,
                "threat_intel": None,
                "katman3_ajanlar": [],
                "katman3_judge": None,
                "bilet": None,
                "mesajlar": []
            }

            sonuc = soc_app.invoke(baslangic_durumu)
            triage = sonuc.get("triage_karari") or {}
            bilet = sonuc.get("bilet")

            st.session_state.istatistikler["toplam"] += 1

            if not triage.get("eskalasyon_gerekli_mi"):
                st.session_state.istatistikler["temiz"] += 1
                durum_etiketi = "✅ K1 Elendi (Temiz)"
            else:
                st.session_state.istatistikler["tehdit"] += 1
                durum_etiketi = f"🚨 {bilet['olay_id']}"
                st.session_state.biletler.append({
                    "bilet": bilet,
                    "k1_ajanlar": sonuc.get("katman1_ajanlar", []),
                    "k1_judge": sonuc.get("katman1_judge"),
                    "k2_ajanlar": sonuc.get("katman2_ajanlar", []),
                    "k2_judge": sonuc.get("katman2_judge"),
                    "k3_ajanlar": sonuc.get("katman3_ajanlar", []),
                    "k3_judge": sonuc.get("katman3_judge"),
                })

            st.session_state.log_gecmisi.insert(0, {
                "Durum": durum_etiketi,
                "Kaynak IP": f"{t['kaynak_ip']}:{t['kaynak_port']}",
                "Hedef": f"{t['hedef_ip']}:{t['hedef_port']}",
                "Kategori": t["saldiri_kategorisi"]
            })

            metrikleri_guncelle()
            ekranlari_ciz()
            if gecikme > 0:
                time.sleep(gecikme)

    st.success("Telemetri akışı tamamlandı!")