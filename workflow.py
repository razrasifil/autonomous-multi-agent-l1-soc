import os
import sys
from typing import Literal

sys.path.append(os.path.dirname(os.path.abspath(__file__)))

from langgraph.graph import StateGraph, END
from agents.state import AgentState
from agents.layer1_triage import Layer1TriageOrchestrator
from agents.layer2_intel import Layer2IntelOrchestrator
from agents.layer3_response import Layer3ResponseOrchestrator
from core.stream_feeder import StreamFeeder

katman1 = Layer1TriageOrchestrator()
katman2 = Layer2IntelOrchestrator()
katman3 = Layer3ResponseOrchestrator()


def katman1_node(state: AgentState) -> AgentState:
    return katman1.calistir(state)


def katman2_node(state: AgentState) -> AgentState:
    return katman2.calistir(state)


def katman3_node(state: AgentState) -> AgentState:
    return katman3.calistir(state)


def eskalasyon_kontrolu(state: AgentState) -> Literal["katman2", "__end__"]:
    triage = state.get("triage_karari") or {}
    if triage.get("eskalasyon_gerekli_mi", False):
        return "katman2"
    return END


def build_soc_graph():
    graph = StateGraph(AgentState)

    graph.add_node("katman1", katman1_node)
    graph.add_node("katman2", katman2_node)
    graph.add_node("katman3", katman3_node)

    graph.set_entry_point("katman1")

    graph.add_conditional_edges(
        "katman1",
        eskalasyon_kontrolu,
        {
            "katman2": "katman2",
            END: END
        }
    )

    graph.add_edge("katman2", "katman3")
    graph.add_edge("katman3", END)

    return graph.compile()


if __name__ == "__main__":
    print("=" * 65)
    print("  3 KATMANLI (15 AJAN + 3 JUDGE) OTONOM L1 SOC DEVREDE")
    print("=" * 65)
    app = build_soc_graph()
    feeder = StreamFeeder()

    for no, alarm in enumerate(feeder.ag_loglarini_akit(limit=3, gecikme_saniye=0.3), start=1):
        baslangic: AgentState = {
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
        sonuc = app.invoke(baslangic)
        print(f"\n[OLAY #{no}] Akış Özeti: {' -> '.join(sonuc['mesajlar'])}")
        if sonuc.get("bilet"):
            print(f"  >> Mühürlenen Bilet: {sonuc['bilet']['olay_id']} | {sonuc['bilet']['mitre_taktik_teknik']}")