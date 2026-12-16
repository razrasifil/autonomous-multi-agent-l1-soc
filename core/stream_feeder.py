import os
import sys
import time
import pandas as pd
from typing import Generator, Dict, Any

sys.path.append(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from core.normalizer import LogNormalizer


class StreamFeeder:
    """
    UNSW-NB15 veri setini okuyup gerçek bir SOC ortamındaki gibi
    hem normal trafiği (%65-70) hem de çeşitli saldırı türlerini (%30-35)
    dengeli ve karışık şekilde akıtan telemetri besleyicisi.
    """

    def __init__(self, csv_dosya_adi: str = "unsw_test.csv"):
        kok_dizin = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
        self.dosya_yolu = os.path.join(kok_dizin, "data", csv_dosya_adi)

        if not os.path.exists(self.dosya_yolu):
            alternatif_yol = os.path.join(kok_dizin, "data", "UNSW_NB15_testing-set.csv")
            if os.path.exists(alternatif_yol):
                self.dosya_yolu = alternatif_yol
            else:
                raise FileNotFoundError(
                    f"Veri seti bulunamadı! Aranan yer: 'data/{csv_dosya_adi}'"
                )

    def ag_loglarini_akit(self, limit: int = 10, gecikme_saniye: float = 0.2) -> Generator[Dict[str, Any], None, None]:
        df = pd.read_csv(self.dosya_yolu)

        normaller = df[df["label"] == 0]
        saldirilar = df[df["label"] == 1]

        # Her saldırı kategorisinden dengeli örneklem al (hep aynı saldırı gelmesin)
        secilen_saldirilar = (
            saldirilar.groupby("attack_cat", group_keys=False)
            .apply(lambda x: x.sample(n=min(len(x), max(1, limit // 3)), random_state=42))
        )

        hedef_saldiri_sayisi = max(1, int(limit * 0.35))
        hedef_normal_sayisi = limit - hedef_saldiri_sayisi

        saldiri_ornegi = secilen_saldirilar.sample(
            n=min(len(secilen_saldirilar), hedef_saldiri_sayisi), random_state=42
        ) if not secilen_saldirilar.empty else pd.DataFrame()

        normal_ornegi = normaller.sample(
            n=min(len(normaller), hedef_normal_sayisi), random_state=42
        ) if not normaller.empty else pd.DataFrame()

        # Normal ve saldırı kayıtlarını karıştırarak gerçekçi canlı akış oluştur
        karisik_akis = pd.concat([normal_ornegi, saldiri_ornegi]).sample(frac=1, random_state=42).head(limit)

        for _, satir in karisik_akis.iterrows():
            yield LogNormalizer.normalize_network_log(satir.to_dict())
            if gecikme_saniye > 0:
                time.sleep(gecikme_saniye)