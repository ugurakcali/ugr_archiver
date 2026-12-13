# UGR Arşivleyici v6

WinRAR tarzı tanıdık arayüze sahip, **%100 saf Rust** ile geliştirilmiş, tek `.exe` çalışan çoklu format Windows arşiv yöneticisi.

---

## Öne Çıkan Özellikler

* **Kendi `.ugr` v5 Motoru:**
  * **Akıllı Sıkıştırma:** Zstd 1.6 + PPMd8 (metin/kod) + LZMA2 (+ x86/x64 BCJ filtresi) + FastCDC veri tekilleştirme.
  * **Güvenlik ve Bütünlük:** Argon2id parola türetme + ChaCha20 şifreleme + BLAKE3-keyed AEAD blok doğrulama.
* **30+ Popüler Arşiv Formatı:**
  * **Oluşturma, Açma ve Sınama:** `.ugr`, `.zip` (AES-256 / Deflate / Store), `.7z` (LZMA2 + AES-256), `.tar.zst`, `.tar.gz`, `.tar.xz`, `.tar.bz2`, `.tar`.
  * **Açma, Listeleme ve Sınama:** `.rar` / `.rar5` (şifreli ve çok parçalı `.part1.rar` dahil), `.cab`, `.gz`, `.bz2`, `.xz`, `.zst`, `.arj`, `.lha`, `.ace`, `.jar`, `.zoo` ve daha fazlası (`unarc-rs` + `zip` + `sevenz-rust2` + `tar` + `flate2` + `bzip2`).
* **WinRAR Tarzı Arayüz (`eframe` / `egui`):**
  * Menü çubuğu (`Dosya | Komutlar | Araçlar | Seçenekler | Yardım`) ve büyük ikonlu araç çubuğu (`Ekle`, `Çıkart`, `Buraya Çıkar`, `Sına`, `Görüntüle`, `Bilgi`).
  * Adres çubuğu, sol klasör ağacı, canlı arama/filtreleme ve sıralanabilir çok sütunlu dosya tablosu (`Ad`, `Boyut`, `Sıkıştırılmış`, `Tür / Yöntem`, `Oran`, `Değiştirme`).
  * Normal klasörlerde gezinirken desteklenen bir arşive çift tıklayınca doğrudan içeriğine girme; içerideki dosyaya çift tıklayınca geçici çıkarıp varsayılan Windows uygulamasıyla açma.
  * Sürükle-bırak, `Ctrl+V` ile panodan dosya/klasör yapıştırma, çoklu seçim (`Ctrl+Tık`, `Shift+Tık`, `Ctrl+A`) ve satır sağ tık menüsü.
* **Windows Gezgini Basamaklı Sağ Tık Menüsü:**
  * Dosya ve klasörlerde **UGR Arşivleyici** alt menüsü (`Hızlı Paketle (.ugr)`, `Maksimum Sıkıştır (.ugr)`, `ZIP Olarak Paketle (.zip)`, `Arşive Ekle...`) — çoklu Explorer seçimini tek arşivde birleştirir.
  * `.ugr`, `.zip`, `.rar`, `.7z`, `.tar`, `.gz`, `.tgz`, `.bz2`, `.xz`, `.zst`, `.cab` dosyalarında sağ tık **UGR Arşivleyici** menüsü (`Buraya Çıkar`, `Klasöre Çıkar`, `UGR Arşivleyici ile Aç`, `Bütünlüğü Doğrula / Sına`).

---

## Klavye Kısayolları

| Kısayol | İşlev |
| :--- | :--- |
| `Alt + A` | Arşive Ekle |
| `Alt + E` | Belirtilen Klasöre Çıkart |
| `Alt + T` | Bütünlüğü Sına / Doğrula |
| `Alt + I` | Arşiv Bilgisi |
| `Ctrl + O` | Arşiv Aç |
| `Ctrl + T` | Sol Klasör Ağacını Aç / Kapat |
| `Ctrl + A` | Tümünü Seç |
| `Ctrl + V` | Panodan Dosya / Arşiv Ekle |
| `Backspace` | Üst Klasöre Çık |
| `Enter` | Seçili Öğeyi Aç / Onayla |
| `F5` | Yenile |
| `Esc` | Çalışan İşlemi veya Açık Pencereyi İptal Et |

---

## Kurulum ve Derleme

Proje `stable-x86_64-pc-windows-gnu` (Rust) ile harici C derleyicisi olmadan derlenir:

1. [kur.bat](kur.bat) dosyasını çalıştırın — otomatik olarak `llvm-tools` bileşenini kontrol eder, `cargo test --release` testlerini çalıştırır, gömülü ikonla release `.exe` derler, `%LOCALAPPDATA%\Programs\UGR\UGR.exe` konumuna kurar ve sağ tık/Başlat/Gönder kısayollarını kaydeder.
2. *(Windows 11 notu: Klasik basamaklı sağ tık menüsü için **Shift + Sağ Tık** veya **Diğer seçenekleri göster** kullanabilirsiniz.)*
