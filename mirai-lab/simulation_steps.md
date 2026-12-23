# Olay 4 (Mirai) - İzole Lab ve Saldırı Simülasyonu (2. Gün)

## 1. Laboratuvar Mimarisi
Dış ağa kapalı izole Docker köprü ağı (172.28.0.0/24) üzerinde iki konteyner yapılandırılmıştır:
* **Hedef IoT Cihazı (mirai_iot_target - 172.28.0.10):** Zafiyetli Telnet servisi (Port 23) aktif, varsayılan parolalara (admin:admin, root:vizxv) sahip Alpine Linux konteyneri.
* **Saldırgan Makinesi (mirai_attacker - 172.28.0.20):** Brute-force betiğini çalıştıran ve sahte zararlı yükü (payload) sunan Python/Alpine konteyneri.

## 2. Simülasyon Adımları
1. **Trafik Kaydı:** Hedef cihaz üzerinde tcpdump ile Telnet (23) ve HTTP (80) portları dinlemeye alındı (mirai_capture.pcap).
2. **Brute-Force Saldırısı (T1110):** Saldırgan konteynerinden hedef cihaza ardışık başarısız Telnet giriş denemeleri (admin:123456, support:support) gerçekleştirildi.
3. **Varsayılan Hesap ile Sızma (T1078.001):** Bilinen IoT varsayılan kimlik bilgileri (admin:admin) kullanılarak hedef cihaza başarılı erişim sağlandı.
4. **Zararlı Yük İndirme (T1105):** Ele geçirilen cihaz üzerinden saldırganın HTTP sunucusundaki sahte ikili dosya (mirai.arm7) /tmp/.bot dizinine indirilip çalıştırılabilir (chmod +x) hale getirildi.
