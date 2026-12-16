import os
import sys
import json
import uuid
from typing import Dict, Any, List
from pydantic import BaseModel, Field
from dotenv import load_dotenv

sys.path.append(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from agents.state import AgentState, IncidentTicket

load_dotenv()

try:
    from langchain_groq import ChatGroq
    from langchain_core.prompts import ChatPromptTemplate
except ImportError:
    ChatGroq = None


class LlmMudahalePlani(BaseModel):
    """Incident Commander için LLM tarafından üretilecek dinamik müdahale raporu."""
    analiz_ozeti: str = Field(description="Olayın teknik özeti ve neden kritik/önemli olduğunun açıklaması")
    onerilen_aksiyonlar: List[str] = Field(description="L1 SOC analistinin hemen uygulaması gereken 3 somut müdahale adımı")


class IncidentCommander:
    """
    L1 SOC Incident Commander Ajanı (LLM Destekli):
    Triage ve Threat Intel bulgularını birleştirir, Llama-3.3-70B ile
    olaya özel müdahale planı ve resmi IncidentTicket üretir.
    """

    def __init__(self):
        api_key = os.getenv("GROQ_API_KEY")
        if ChatGroq and api_key:
            self.llm = ChatGroq(
               model="openai/gpt-oss-20b",
                temperature=0.2,
                api_key=api_key
            ).with_structured_output(LlmMudahalePlani)
        else:
            self.llm = None

    def analiz_et(self, state: AgentState) -> AgentState:
        triage = state.get("triage_karari") or {}
        intel = state.get("threat_intel") or {}
        ham = state.get("ham_alarm") or {}
        telemetri = ham.get("telemetri", {})
        mesajlar = state.get("mesajlar", [])

        if not triage.get("eskalasyon_gerekli_mi", False):
            mesajlar.append("Incident Commander: Tehdit eskalasyonu olmadığı için olay bileti oluşturulmadı.")
            state["mesajlar"] = mesajlar
            return state

        olay_id = f"INC-{uuid.uuid4().hex[:8].upper()}"
        oncelik = triage.get("ciddiyet", "Orta")
        saldiri_turu = str(triage.get("kategori", telemetri.get("saldiri_kategorisi", "Bilinmeyen Tehdit"))).upper()

        teknik_id = intel.get("mitre_teknik_id", "T1203")
        teknik_adi = intel.get("mitre_teknik_adi", "Genel Tehdit")
        mitre_taktik_teknik = f"{teknik_id} - {teknik_adi} ({intel.get('mitre_taktik', '')})"

        kaynak = f"{telemetri.get('kaynak_ip', 'Bilinmiyor')}:{telemetri.get('kaynak_port', 0)}"
        hedef = f"{telemetri.get('hedef_ip', telemetri.get('cihaz_adi', 'Bilinmiyor'))}:{telemetri.get('hedef_port', '')}"

        analiz_ozeti = ""
        aksiyonlar = []

        # 1. LLM ile Dinamik Bilet Özeti ve Playbook Aksiyonları Üretme
        if self.llm:
            try:
                prompt = ChatPromptTemplate.from_messages([
                    ("system", "Sen bir SOC Olay Müdahale Komutanısın (Incident Commander). "
                               "Sana verilen ham telemetri, Triage kararı ve MITRE Threat Intel bulgularına dayanarak "
                               "L1 analisti için net bir olay özeti ve uygulanabilir 3 somut müdahale adımı (playbook) yaz. "
                               "IP adreslerini ve hedef portları aksiyonların içinde özellikle belirt."),
                    ("human", "Telemetri: {telemetri}\nTriage: {triage}\nThreat Intel: {intel}")
                ])
                zincir = prompt | self.llm
                plan: LlmMudahalePlani = zincir.invoke({
                    "telemetri": json.dumps(telemetri, ensure_ascii=False),
                    "triage": json.dumps(triage, ensure_ascii=False),
                    "intel": json.dumps(intel, ensure_ascii=False)
                })
                analiz_ozeti = plan.analiz_ozeti
                aksiyonlar = plan.onerilen_aksiyonlar
            except Exception as e:
                mesajlar.append(f"Incident Commander: LLM hatası ({str(e)[:40]}), standart şablona geçildi.")

        # 2. Yedek Şablon (Fallback)
        if not analiz_ozeti or not aksiyonlar:
            analiz_ozeti = (
                f"{kaynak} adresinden {hedef} hedefine yönelik {saldiri_turu} aktivitesi saptandı. "
                f"MITRE ATT&CK {teknik_id} kapsamında değerlendirildi: {intel.get('tehdit_aciklamasi', '')}"
            )
            aksiyonlar = [
                f"Kaynak IP ({telemetri.get('kaynak_ip')}) adresini güvenlik duvarında geçici olarak engelleyin.",
                f"Hedef {hedef} servisinin loglarını inceleme altına alın.",
                "L2 SOC analistine eskalasyon bildirimini iletin."
            ]

        bilet = IncidentTicket(
            olay_id=olay_id,
            oncelik=oncelik,
            saldiri_turu=saldiri_turu,
            mitre_taktik_teknik=mitre_taktik_teknik,
            kaynak_gostergeleri=kaynak,
            etkilenen_hedef=hedef,
            analiz_ozeti=analiz_ozeti,
            onerilen_aksiyonlar=aksiyonlar
        )

        state["bilet"] = bilet.model_dump()
        mesajlar.append(f"Incident Commander: {olay_id} numaralı AI destekli resmi L1 olay bileti kesildi.")
        state["mesajlar"] = mesajlar
        return state