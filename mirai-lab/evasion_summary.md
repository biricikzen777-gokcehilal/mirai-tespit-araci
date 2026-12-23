# Olay 4 (Mirai) - Akran Değerlendirmesi ve Atlatma (Evasion) Özeti (7. Gün)

## 1. Savunma Testi (Kendi Tespit Aracımızın Performansı)
Değerlendirme süresince laboratuvar ortamı (mirai_iot_target) ve canlı tespit aracı (mirai_detector.py --live eth0) kesintisiz açık tutulmuştur.

* **Test Eden Akran / Grup:** [Akran Adı / Grup No]
* **Uygulanan Atlatma Teknikleri:** [Örn: Yavaşlatılmış Brute-Force, alternatif payload adı, komut gizleme vb.]
* **Üretilen Alarmlar (live_alerts.json):** [Örn: RULE-01, RULE-02, RULE-03 ve RULE-04 (CRITICAL) tetiklendi / Atlatıldı]
* **Savunma Özeti ve Gözlem:** [Aracın hangi adımları yakaladığı ve varsa tespit edilen iyileştirme noktaları]

---

## 2. Saldırı / Atlatma Testi (Akran Sistemine Uygulanan Teknikler)
Akranın tespit aracını (IDS) test etmek amacıyla aşağıdaki atlatma yöntemleri uygulanmıştır:

| Denenen Teknik | Uygulama Yöntemi | Sonuç (Yakalandı / Atlatıldı) | Açıklama |
| :--- | :--- | :---: | :--- |
| **1. Yavaşlatma (Slow Brute-Force)** | Denemeler arasına sleep gecikmesi eklenerek eşik süresini aşma girişimi. | [Yakalandı / Atlatıldı] | [Kısa not] |
| **2. Alternatif Payload & Dizin** | mirai.arm7 yerine /dev/shm/.sys_update adıyla ve chmod 777 ile indirme. | [Yakalandı / Atlatıldı] | [Kısa not] |
| **3. Komut Gizleme (Obfuscation)** | wget yerine w\get ve ase64 kodlaması kullanarak imza tabanlı kuralları aşma. | [Yakalandı / Atlatıldı] | [Kısa not] |

---

## 3. Genel Değerlendirme ve Çıkarımlar
* **Güçlü Yönler:** [Davranışsal korelasyon ve karakter temizleme (normalization) mekanizmasının başarısı]
* **Gelecek İyileştirmeler:** [Örn: Şifreli tünelleme veya farklı portlar üzerinden C2 iletişimine karşı ek kurallar]
