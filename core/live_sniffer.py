from collections import defaultdict
from datetime import datetime
from typing import Generator, Dict, Any

try:
    from scapy.all import sniff, IP, TCP, UDP, ICMP
except ImportError:
    sniff = None


class LiveNetworkSniffer:
    def __init__(self, arayuz: str = None, pencere_sn: int = 3):
        self.arayuz = arayuz
        self.pencere_sn = pencere_sn

    def _servis_adi(self, port: int) -> str:
        servisler = {
            21: "ftp", 22: "ssh", 23: "telnet", 25: "smtp",
            53: "dns", 80: "http", 443: "https", 445: "smb",
            3306: "mysql", 3389: "rdp", 8080: "http-alt"
        }
        return servisler.get(port, "TANIMSIZ")

    def canli_dinle(self, maks_pencere: int = 20) -> Generator[Dict[str, Any], None, None]:
        if sniff is None:
            raise ImportError("Scapy kurulu değil. Kurmak için: pip install scapy")

        for _ in range(maks_pencere):
            paketler = sniff(iface=self.arayuz, timeout=self.pencere_sn, store=True)
            if not paketler:
                continue

            akislar = defaultdict(lambda: {
                "paket_sayisi": 0,
                "toplam_bayt": 0,
                "hedef_portlar": set(),
                "syn_sayisi": 0,
                "son_hedef_ip": "0.0.0.0",
                "son_kaynak_port": 0,
                "son_hedef_port": 0,
                "protokol": "tcp"
            })

            for pkt in paketler:
                if IP not in pkt:
                    continue
                src_ip = pkt[IP].src
                dst_ip = pkt[IP].dst
                boyut = len(pkt)

                veri = akislar[src_ip]
                veri["paket_sayisi"] += 1
                veri["toplam_bayt"] += boyut
                veri["son_hedef_ip"] = dst_ip

                if TCP in pkt:
                    veri["protokol"] = "tcp"
                    veri["son_kaynak_port"] = pkt[TCP].sport
                    veri["son_hedef_port"] = pkt[TCP].dport
                    veri["hedef_portlar"].add(pkt[TCP].dport)
                    if pkt[TCP].flags == "S":
                        veri["syn_sayisi"] += 1
                elif UDP in pkt:
                    veri["protokol"] = "udp"
                    veri["son_kaynak_port"] = pkt[UDP].sport
                    veri["son_hedef_port"] = pkt[UDP].dport
                    veri["hedef_portlar"].add(pkt[UDP].dport)
                elif ICMP in pkt:
                    veri["protokol"] = "icmp"

            for src_ip, stats in akislar.items():
                farkli_port_sayisi = len(stats["hedef_portlar"])
                paket_sayisi = stats["paket_sayisi"]
                hedef_port = stats["son_hedef_port"]

                if farkli_port_sayisi >= 6:
                    kategori = "Reconnaissance"
                elif paket_sayisi >= 60 or stats["syn_sayisi"] >= 40:
                    kategori = "DoS"
                elif hedef_port in (21, 22, 23, 80, 443, 3389) and paket_sayisi >= 15:
                    kategori = "brute_force"
                else:
                    kategori = "Normal"

                yield {
                    "kaynak_turu": "ag_trafigi",
                    "zaman_damgasi": datetime.utcnow().isoformat(),
                    "telemetri": {
                        "kaynak_ip": src_ip,
                        "kaynak_port": stats["son_kaynak_port"],
                        "hedef_ip": stats["son_hedef_ip"],
                        "hedef_port": hedef_port,
                        "protokol": stats["protokol"],
                        "servis": self._servis_adi(hedef_port),
                        "toplam_bayt": stats["toplam_bayt"],
                        "paket_sayisi": paket_sayisi,
                        "farkli_port_sayisi": farkli_port_sayisi,
                        "saldiri_kategorisi": kategori
                    }
                }