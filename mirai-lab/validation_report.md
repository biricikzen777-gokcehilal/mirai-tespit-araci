# Olay 4 (Mirai) - Doğrulama ve İyileştirme Raporu (5. Gün)

## 1. Test Metodolojisi
Tespit aracının (mirai_detector.py) doğruluğunu ölçmek amacıyla iki farklı veri seti üzerinde testler gerçekleştirilmiştir:
* **Saldırı Veri Seti (mirai_capture.pcap):** Brute-force (T1110), varsayılan hesapla sızma (T1078.001) ve zararlı yük indirme (T1105) adımlarını içeren gerçek simülasyon trafiği.
* **Temiz Veri Seti (benign_traffic.pcap):** Yetkili bir sistem yöneticisinin (sysadmin) tek seferde doğru parola ile giriş yaptığı ve rutin bakım komutları (uptime, df -h) çalıştırdığı zararsız oturum trafiği.

## 2. Tespit Edilen Hata ve İyileştirme (False-Positive Düzeltmesi)
* **İlk Test Bulgusu:** Temiz veri seti üzerinde yapılan ilk testte, başarılı oturum açılışını (Welcome to Alpine) koşulsuz izleyen RULE-02 kuralının yetkili yönetici girişinde 1 adet yanlış alarm (False Positive) ürettiği gözlemlenmiştir.
* **Uygulanan İyileştirme:** RULE-02 tetiklenme koşuluna davranışsal bağlam eklenmiştir. Kural artık yalnızca öncesinde en az 1 başarısız giriş denemesi (failed_logins >= 1) varsa VEYA kullanılan hesap bilinen Mirai varsayılan hesap sözlüğünde (admin, root, support, ubnt) yer alıyorsa tetiklenmektedir.

## 3. Sonuç Tablosu (İyileştirme Sonrası)

| Veri Seti | Beklenen Alarm | Üretilen Alarm | True Positive | False Positive | False Negative |
| :--- | :---: | :---: | :---: | :---: | :---: |
| **mirai_capture.pcap** (Saldırı) | 4 | 4 | 4 (%100) | 0 | 0 |
| **benign_traffic.pcap** (Temiz) | 0 | 0 | - | 0 (%0) | - |
