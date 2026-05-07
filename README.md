# CryptoGuard LWC Suite: ASCON & Elephant Implementation 🔐

Bu proje, NIST Hafif Siklet Kriptografi (Lightweight Cryptography - LWC) standartlarının ve dosya bütünlüğü (integrity) koruma mekanizmalarının ileri seviye bir uygulamasıdır. Yazılım, kısıtlı donanım kaynaklarına sahip sistemlerde yüksek güvenlikli veri iletimi ve saklanması amacıyla tasarlanmıştır.

## 🌟 Proje Vizyonu

Günümüzün IoT ve gömülü sistemler ekosisteminde, geleneksel şifreleme yöntemleri (AES vb.) yüksek enerji ve bellek tüketimi nedeniyle her zaman uygulanabilir değildir. Bu proje, NIST LWC yarışmasında finale kalan algoritmaları bizzat (sıfırdan) implement ederek, modern siber güvenlik ihtiyaçlarına hafif ve etkili bir çözüm sunar.

## 🛠️ Teknik Mimari

### 1. Kriptografik Algoritmalar
Proje, iki ana LWC standardını çekirdek seviyesinde destekler:
* **ASCON:** Sünger (Sponge) fonksiyonu mimarisine dayanan, 128-bit anahtar yönetimi ile veri bloklarını karmaşık permütasyonlardan geçiren güvenli bir yapıdır.
* **Elephant:** LFSR (Linear-Feedback Shift Register) tabanlı maskeleme ve permütasyon mantığına sahip, "Encrypt-then-MAC" yaklaşımıyla veriyi hem gizleyen hem de yetkilendiren bir algoritmadır.

### 2. Şifreleme Çalışma Modları
Veri güvenliğini artırmak için endüstriyel standartlarda çalışma modları entegre edilmiştir:
* **CBC (Cipher Block Chaining):** Bloklar arası bağımlılık kurarak istatistiksel analizleri önler. Her işlem için benzersiz bir IV (Initialization Vector) üretilir.
* **OFB (Output Feedback):** Şifreleyiciyi bir anahtar akışı üreticisine dönüştürerek hata yayılımını (error propagation) kontrol altında tutar.

### 3. Gelişmiş Bütünlük (Integrity) Kontrolü
Yazılım, dosya manipülasyonlarını tespit etmek için özgün bir **"Seal and Verify"** mekanizması kullanır:
* **Mühürleme (EOF Sealing):** Kullanıcı kimliği şifrelenerek dosyanın binary (ikili) sonuna eklenir.
* **Doğrulama (Validation):** Dosya deşifre edilmeden önce mühür kontrol edilir. Dosyada meydana gelen tek bir bitlik değişim dahi sistemi tetikler ve işlem durdurulur.

## 🚀 Kurulum ve Başlangıç

### Gereksinimler
- Python 3.8+
- Standart kütüphaneler dışında bağımlılık yoktur (Pure Python Implementation).

### Çalıştırma
```bash
# Depoyu klonlayın
git clone [https://github.com/kullaniciadi/LWC-Secure-Integrity-Vault.git](https://github.com/kullaniciadi/LWC-Secure-Integrity-Vault.git)

# Proje dizinine gidin
cd LWC-Secure-Integrity-Vault

# Uygulamayı başlatın
python main.py
