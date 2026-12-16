import os
import sys
import json
from typing import Dict, Any

# Proje ana dizinini Python yoluna ekliyoruz
sys.path.append(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from agents.state import AgentState

class TriageAgent:
    """
    L1 SOC Triage Ajanı:
    Gelen ham ağ ve host telemetrilerini inceler, gürültüyü/normal trafiği ayıklar
    ve şüpheli olaylar için öncelik/ciddiyet skoru belirler.
    """

    def __init__(self):
        # Bilinen kritik saldırı kategorileri
        self.kritik_kategoriler = ["exploits", "backdoors", "shellcode"]
        self.orta_kategoriler = ["dos", "reconnaissance", "fuzzers", "worms"]

    def analiz_et(self, state: AgentState) -> AgentState:
        """
        LangGraph düğümü (node) olarak çalışır.
        state['ham_alarm'] verisini okur ve state['triage_karari'] alanını günceller.
        """
        ham = state.get("ham_alarm", {})
        kaynak_turu = ham.get("kaynak_turu", "bilinmiyor")
        telemetri = ham.get("telemetri", {})
        
        mesajlar = state.get("mesajlar", [])
        
        # 1. Ağ Trafiği İçin Triage Değerlendirmesi
        if kaynak_turu == "ag_trafigi":
            saldiri_durumu = telemetri.get("saldiri_durumu", 0)
            saldiri_kategorisi = telemetri.get("saldiri_kategorisi", "Normal").strip().lower()
            toplam_bayt = telemetri.get("toplam_bayt", 0)
            
            # Normal / Zararsız Trafik Kontrolü
            if saldiri_durumu == 0 and saldiri_kategorisi in ["normal", "-", ""]:
                triage_sonucu = {
                    "durum": "TEMIZ",
                    "ciddiyet": "Dusuk",
                    "eskalasyon_gerekli_mi": False,
                    "gerekce": "Trafik normal protokol akışına uygun ve anomali barındırmıyor."
                }
                mesajlar.append("Triage: Olay normal trafik olarak sınıflandırıldı, eskalasyon yapılmadı.")
            
            # Saldırı / Şüpheli Trafik Kontrolü
            else:
                if any(kat in saldiri_kategorisi for kat in self.kritik_kategoriler):
                    ciddiyet = "Kritik"
                elif any(kat in saldiri_kategorisi for kat in self.orta_kategoriler):
                    ciddiyet = "Yuksek"
                else:
                    ciddiyet = "Orta"

                triage_sonucu = {
                    "durum": "SUPHELI_SALDIRI",
                    "ciddiyet": ciddiyet,
                    "eskalasyon_gerekli_mi": True,
                    "kategori": saldiri_kategorisi,
                    "gerekce": f"UNSW akışında {saldiri_kategorisi} imzası ve anormal paket transferi ({toplam_bayt} bayt) saptandı."
                }
                mesajlar.append(f"Triage: Tehdit saptandı ({ciddiyet} Öncelik). Threat Intel ajanına eskalasyon başlatıldı.")

        # 2. Host (Linux Uç Nokta) İçin Triage Değerlendirmesi
        elif kaynak_turu == "ucretsiz_sistem_host":
            komut = telemetri.get("komut_satiri", "").lower()
            kullanici = telemetri.get("kullanici", "")
            
            supheli_kaliplar = ["rm -rf", "audit", "chmod 777", "curl | bash", "wget", "ncat", "iptables -F"]
            eslesen = [kalip for kalip in supheli_kaliplar if kalip in komut]
            
            if eslesen or kullanici == "root":
                triage_sonucu = {
                    "durum": "SUPHELI_AKTIVITE",
                    "ciddiyet": "Yuksek" if eslesen else "Orta",
                    "eskalasyon_gerekli_mi": True,
                    "gerekce": f"Linux uç noktasında şüpheli işlem/komut yürütmesi: {', '.join(eslesen) if eslesen else 'Kritik kullanıcı işlemi'}"
                }
                mesajlar.append("Triage: Host üzerinde savunmadan kaçma/yetki anomalisi görüldü.")
            else:
                triage_sonucu = {
                    "durum": "NORMAL_ISLEM",
                    "ciddiyet": "Dusuk",
                    "eskalasyon_gerekli_mi": False,
                    "gerekce": "Rutin sistem süreci aktivitesi."
                }
                mesajlar.append("Triage: Rutin host aktivitesi, eskalasyon yapılmadı.")

        else:
            triage_sonucu = {
                "durum": "BELIRSIZ",
                "ciddiyet": "Orta",
                "eskalasyon_gerekli_mi": True,
                "gerekce": "Bilinmeyen telemetri formatı."
            }
            mesajlar.append("Triage: Bilinmeyen format analize gönderildi.")

        # Durumu güncelle ve döndür
        state["triage_karari"] = triage_sonucu
        state["mesajlar"] = mesajlar
        return state


if __name__ == "__main__":
    triage = TriageAgent()
    
    ornek_state: AgentState = {
        "ham_alarm": {
            "kaynak_turu": "ag_trafigi",
            "telemetri": {
                "kaynak_ip": "192.168.1.15",
                "hedef_ip": "10.0.0.10",
                "toplam_bayt": 85000,
                "saldiri_durumu": 1,
                "saldiri_kategorisi": "Exploits"
            }
        },
        "triage_karari": None,
        "threat_intel": None,
        "bilet": None,
        "mesajlar": []
    }
    
    sonuc_state = triage.analiz_et(ornek_state)
    print("--- Triage Kararı ---")
    print(json.dumps(sonuc_state["triage_karari"], indent=2, ensure_ascii=False))
    print("\n--- Ajan Mesajları ---")
    print(sonuc_state["mesajlar"])