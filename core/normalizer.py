import json
import pandas as pd
from typing import Dict, Any
from datetime import datetime


class LogNormalizer:
    """
    Farklı kaynaklardan gelen (UNSW-NB15 Ağ ve OTRF Linux Host) logları
    L1 SOC ajanlarının standart olarak işleyebileceği Türkçe formata dönüştürür.
    """

    @staticmethod
    def normalize_network_log(row: Dict[str, Any]) -> Dict[str, Any]:
        """UNSW-NB15 veri seti satırını standart Türkçe ağ alarmına dönüştürür."""
        satir_id = int(row.get("id", 1))
        servis = str(row.get("service", "-")).lower()
        protokol = str(row.get("proto", "tcp")).lower()

        port_haritasi = {
            "http": 80,
            "ftp": 21,
            "smtp": 25,
            "ssh": 22,
            "dns": 53,
            "snmp": 161,
            "ssl": 443
        }
        hedef_port = port_haritasi.get(servis, 443 if protokol == "tcp" else 53)
        kaynak_port = 10000 + (satir_id % 50000)

        kaynak_ip = f"192.168.1.{10 + (satir_id % 150)}"
        hedef_ip = f"10.0.0.{5 + (satir_id % 30)}"

        ham_kat = row.get("attack_cat", "Normal")
        saldiri_durumu = int(row.get("label", 0))
        if pd.isna(ham_kat) or str(ham_kat).strip().lower() in ("", "nan", "-"):
            saldiri_kategorisi = "Normal" if saldiri_durumu == 0 else "Genel Anomali"
        else:
            saldiri_kategorisi = str(ham_kat).strip()

        return {
            "zaman_damgasi": datetime.utcnow().isoformat() + "Z",
            "kaynak_turu": "ag_trafigi",
            "telemetri": {
                "kayit_id": satir_id,
                "kaynak_ip": kaynak_ip,
                "kaynak_port": kaynak_port,
                "hedef_ip": hedef_ip,
                "hedef_port": hedef_port,
                "protokol": protokol,
                "servis": servis if servis != "-" else "tanimsiz",
                "baglanti_suresi": float(row.get("dur", 0.0)),
                "kaynak_bayt": int(row.get("sbytes", 0)),
                "hedef_bayt": int(row.get("dbytes", 0)),
                "toplam_bayt": int(row.get("sbytes", 0)) + int(row.get("dbytes", 0)),
                "kaynak_paket": int(row.get("spkts", 0)),
                "hedef_paket": int(row.get("dpkts", 0)),
                "paket_orani": float(row.get("rate", 0.0)),
                "baglanti_durumu": str(row.get("state", "FIN")),
                "saldiri_durumu": saldiri_durumu,
                "saldiri_kategorisi": saldiri_kategorisi
            }
        }

    @staticmethod
    def normalize_host_log(event: Dict[str, Any]) -> Dict[str, Any]:
        """OTRF Linux Host JSON kaydını standart Türkçe sistem alarmına dönüştürür."""
        return {
            "zaman_damgasi": event.get("UtcTime", event.get("@timestamp", datetime.utcnow().isoformat() + "Z")),
            "kaynak_turu": "ucretsiz_sistem_host",
            "telemetri": {
                "cihaz_adi": event.get("HostName", "linux-sunucu-01"),
                "olay_id": event.get("EventID", 1),
                "islem_yolu": event.get("Image", event.get("process_path", "bilinmiyor")),
                "komut_satiri": event.get("CommandLine", event.get("cmdline", "")),
                "ust_islem_yolu": event.get("ParentImage", "bilinmiyor"),
                "ust_komut_satiri": event.get("ParentCommandLine", ""),
                "kullanici": event.get("User", "root"),
                "dosya_ozeti": event.get("Hashes", ""),
                "kural_adi": event.get("RuleName", "Savunmadan Kacma Tespiti")
            }
        }


if __name__ == "__main__":
    ornek_csv_satiri = {
        "id": 4,
        "dur": 1.681642,
        "proto": "tcp",
        "service": "ftp",
        "state": "FIN",
        "spkts": 12,
        "dpkts": 12,
        "sbytes": 628,
        "dbytes": 770,
        "rate": 13.677108,
        "attack_cat": "Normal",
        "label": 0
    }
    print("--- Güncellenmiş Ağ Alarmı Çıktısı ---")
    print(json.dumps(LogNormalizer.normalize_network_log(ornek_csv_satiri), indent=2, ensure_ascii=False))