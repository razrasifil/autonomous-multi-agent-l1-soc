# Autonomous Multi-Agent L1 SOC Triage & Threat Analysis System

An autonomous, hierarchical **Tier-1 Security Operations Center (SOC)** incident response and threat triage system built with **LangGraph**, **Groq LLM inference**, **Scapy**, and **Streamlit**. The architecture orchestrates **18 specialized LLM agents (15 domain specialists + 3 layer judges)** across three decision layers to filter false positives, map anomalies to the **MITRE ATT&CK** framework, and generate actionable L1 containment playbooks in real time.

---

## System Architecture

The pipeline processes both offline benchmark telemetry (`UNSW-NB15`) and live sliding-window packet captures (`Scapy`) through a three-tier consensus workflow:

1. **Layer 1 — Telemetry Filtering & Anomaly Triage (5 Specialist Agents + 1 Triage Judge):**
   * Evaluates normalized network flow windows (packet counts, byte volume, TCP flags, destination port spread, and duration).
   * Filters benign background traffic early (`K1 Elendi / Clean`) to minimize false positives and LLM token overhead.
2. **Layer 2 — Threat Intelligence & MITRE ATT&CK Mapping (5 Specialist Agents + 1 Intel Judge):**
   * Correlates suspicious flow behavior against attack signatures and maps confirmed threats to MITRE ATT&CK techniques (`T1046`, `T1498`, `T1110.001`, etc.).
3. **Layer 3 — Incident Response & Playbook Sealing (5 Specialist Agents + 1 Response Judge):**
   * Synthesizes multi-agent findings, assigns severity priority, generates `iptables` / `tcpdump` containment commands, and seals verified alerts into structured incident tickets (`INC-XXXXXXXX`).

---

## Live Lab Validation (Kali Linux VirtualBox Environment)

The live network sniffer (`core/live_sniffer.py`) was validated against three distinct attack vectors using 3-second sliding telemetry windows:

| Attack Vector | Tool & Target | MITRE ATT&CK | Detection Behavior |
| :--- | :--- | :--- | :--- |
| **Network Service Scanning** | `Nmap -sS -p 1-200` (`eth0`) | `T1046` | Triggered multi-port reconnaissance alerts during active scan windows; immediately returned to `Clean` upon scan completion. |
| **Network Denial of Service** | `hping3 -S -p 80` (`eth0`) | `T1498` | Detected high-volume SYN flood packets (`~460–480 pkts / 3s`) and captured bidirectional `RST-ACK` backscatter anomalies. |
| **Brute-Force Credential Attack** | `Hydra` SSH (`lo:22`) | `T1110.001` | Isolated pre-attack idle windows as `Clean` and sealed high-priority `BRUTE_FORCE` tickets upon active authentication bursts. |

---

## Repository Structure

```text
autonomous-multi-agent-l1-soc/
├── agents/
│   ├── state.py                 # Shared LangGraph state definitions
│   ├── layer1_triage.py         # Layer 1 (5 Triage Agents + Judge)
│   ├── layer2_intel.py          # Layer 2 (5 Threat Intel Agents + Judge)
│   ├── layer3_response.py       # Layer 3 (5 Response Agents + Judge)
│   ├── triage_agent.py          # Base triage agent logic
│   ├── threat_intel_agent.py    # Base threat intelligence logic
│   └── incident_commander.py    # Ticket sealing & playbook formatter
├── core/
│   ├── live_sniffer.py          # Real-time Scapy sliding-window packet sniffer
│   ├── normalizer.py            # Telemetry feature normalization
│   └── stream_feeder.py         # UNSW-NB15 dataset stream simulator
├── workflow.py                  # LangGraph multi-layer state graph
├── app.py                       # Streamlit SOC Analyst Dashboard
└── .env.example                 # Environment variable template
