import os
import sys
import json
from typing import Dict, Any
from pydantic import BaseModel, Field
from dotenv import load_dotenv

sys.path.append(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from agents.state import AgentState

load_dotenv()

try:
    from langchain_groq import ChatGroq
    from langchain_core.prompts import ChatPromptTemplate
except ImportError:
    ChatGroq = None


class MitreAnalizCiktisi(BaseModel):
    """LLM'in yapılandırılmış olarak döneceği MITRE ATT&CK analiz şeması."""
    tespit_edilen_aktor_profili: str = Field(description="Saldırgan veya aracın tahmini profili")
    mitre_taktik: str = Field(description="Örn: TA0003 - Kalıcılık (Persistence)")
    mitre_teknik_id: str = Field(description="Örn: T1543")
    mitre_teknik_adi: str = Field(description="MITRE tekniğinin Türkçe ve İngilizce adı")
    tehdit_aciklamasi: str = Field(description="Telemetri verilerine dayalı kısa teknik tehdit değerlendirmesi")


class ThreatIntelAgent:
    """
    L1 SOC Threat Intel Ajanı (LLM Destekli):
    Triage tarafından eskalasyon verilen olayları Llama-3.3-70B ile analiz eder,
    MITRE ATT&CK matrisiyle eşleştirir ve IoC çıkarımı yapar.
    """

    def __init__(self):
        api_key = os.getenv("GROQ_API_KEY")
        if ChatGroq and api_key:
            self.llm = ChatGroq(
        
                model="openai/gpt-oss-20b",
                temperature=0.1,
                api_key=api_key
            ).with_structured_output(MitreAnalizCiktisi)
        else:
            self.llm = None

        # Yedek (Fallback) Harita
        self.mitre_ag_haritasi = {
            "exploits": {
                "taktik": "TA0001 - İlk Erişim (Initial Access)",
                "teknik_id": "T1190",
                "teknik_adi": "Açıkta Kalan Uygulamadan Yararlanma (Exploit Public-Facing Application)",
                "aciklama": "Hedef servisteki bir güvenlik açığı istismar edilerek sistem içerisine sızılmaya çalışılıyor."
            },
            "reconnaissance": {
                "taktik": "TA0043 - Keşif (Reconnaissance)",
                "teknik_id": "T1046",
                "teknik_adi": "Ağ Servisi Keşfi (Network Service Discovery)",
                "aciklama": "Hedef ağda açık portları ve aktif servisleri tespit etmek amacıyla aktif tarama yürütülüyor."
            },
            "dos": {
                "taktik": "TA0040 - Etki (Impact)",
                "teknik_id": "T1498",
                "teknik_adi": "Ağ Hizmetini Engelleme (Network Denial of Service)",
                "aciklama": "Hedef kaynağın veya servisin yanıt veremez hale gelmesi için yüksek hacimli paket yükleniyor."
            },
            "backdoor": {
                "taktik": "TA0003 - Kalıcılık (Persistence)",
                "teknik_id": "T1543",
                "teknik_adi": "Kalıcı Arka Kapı Oluşturma (Create or Modify System Process)",
                "aciklama": "Sistemde izinsiz kalıcılık sağlamak amacıyla arka kapı iletişimi sürdürülüyor."
            },
            "brute_force": {
                "taktik": "TA0006 - Kimlik Bilgisi Erişimi (Credential Access)",
                "teknik_id": "T1110",
                "teknik_adi": "Kaba Kuvvet Saldırısı (Brute Force)",
                "aciklama": "Ardışık kimlik doğrulama denemeleri ile yetkisiz erişim sağlanmaya çalışılıyor."
            }
        }

    def analiz_et(self, state: AgentState) -> AgentState:
        triage_karari = state.get("triage_karari") or {}
        mesajlar = state.get("mesajlar", [])

        if not triage_karari.get("eskalasyon_gerekli_mi", False):
            mesajlar.append("Threat Intel: Eskalasyon kararı bulunmadığından analiz adımı atlandı.")
            state["mesajlar"] = mesajlar
            return state

        ham = state.get("ham_alarm", {})
        telemetri = ham.get("telemetri", {})
        intel_sonucu: Dict[str, Any] = {}

        # 1. LLM ile Dinamik MITRE ve Tehdit Analizi
        if self.llm:
            try:
                prompt = ChatPromptTemplate.from_messages([
                    ("system", "Sen kıdemli bir L1/L2 Siber Tehdit İstihbaratı (Threat Intel) analistisin. "
                               "Verilen ağ veya sistem telemetrisini analiz et ve en doğru MITRE ATT&CK taktik/tekniğini belirle. "
                               "Yanıtların Türkçe, teknik ve net olsun."),
                    ("human", "Alarm Telemetrisi:\n{telemetri}\n\nTriage Ön Değerlendirmesi:\n{triage}")
                ])
                zincir = prompt | self.llm
                llm_yaniti: MitreAnalizCiktisi = zincir.invoke({
                    "telemetri": json.dumps(telemetri, ensure_ascii=False),
                    "triage": json.dumps(triage_karari, ensure_ascii=False)
                })

                intel_sonucu = llm_yaniti.model_dump()
                intel_sonucu["analiz_kaynagi"] = "LLM (Llama-3.3-70B)"
                mesajlar.append(f"Threat Intel (LLM): MITRE {intel_sonucu['mitre_teknik_id']} ({intel_sonucu['mitre_teknik_adi']}) olarak analiz edildi.")
            except Exception as e:
                mesajlar.append(f"Threat Intel: LLM hatası ({str(e)[:40]}), yedek haritaya geçildi.")

        # 2. LLM kapalıysa veya hata verdiyse Yedek (Fallback) Harita
        if not intel_sonucu:
            kategori = telemetri.get("saldiri_kategorisi", "generic").lower().strip()
            eslesen = self.mitre_ag_haritasi.get(kategori, {
                "taktik": "TA0002 - Yürütme (Execution)",
                "teknik_id": "T1203",
                "teknik_adi": "Şüpheli Ağ Trafiği İstismarı",
                "aciklama": f"'{kategori}' kategorisinde anomali saptandı."
            })
            intel_sonucu = {
                "tespit_edilen_aktor_profili": "Otomatize Saldırı Aracı",
                "mitre_taktik": eslesen["taktik"],
                "mitre_teknik_id": eslesen["teknik_id"],
                "mitre_teknik_adi": eslesen["teknik_adi"],
                "tehdit_aciklamasi": eslesen["aciklama"],
                "analiz_kaynagi": "Kural Tabanlı Yedek"
            }
            mesajlar.append(f"Threat Intel (Yedek): MITRE {eslesen['teknik_id']} ile eşleştirildi.")

        # IoC Göstergelerini ekle
        intel_sonucu["ioc_gostergeleri"] = [
            f"Kaynak IP: {telemetri.get('kaynak_ip')}:{telemetri.get('kaynak_port')}",
            f"Hedef Servis: {telemetri.get('servis')} ({telemetri.get('hedef_port')})",
            f"Protokol: {telemetri.get('protokol')}",
            f"Trafik Hacmi: {telemetri.get('toplam_bayt')} bayt"
        ]

        state["threat_intel"] = intel_sonucu
        state["mesajlar"] = mesajlar
        return state