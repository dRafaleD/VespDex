<p align="center">
  <img src="assets/vespdex-readme-banner.png" alt="VespDex dinamik zararlı yazılım analizi banner’ı. Yeşil nokta matrisli maske, olay zaman çizelgesi ve süreç ağacı." width="100%">
</p>

# VespDex

**Rust ile yazılmış, yerel çalışan bir çalışma zamanı telemetrisi analiz aracı.** VespDex, Windows Sysmon kayıtlarını ve v1 JSON telemetrisini aranabilir bir olay zaman çizelgesine, süreç ağacına ve taşınabilir davranış raporuna dönüştürür.

[Windows x64 indir](https://github.com/dRafaleD/VespDex/releases/tag/v0.3.0-rc.1) · [English](README.md) · [Rapor biçimi v1](docs/BEHAVIOR_REPORT_V1.md) · [Güvenlik](SECURITY.md) · [Değişiklikler](CHANGELOG.md) · [ISC Lisansı](LICENSE)

## Neler yapabilirsin?

- **Kaydı incele.** Windows masaüstünde Sysmon EVTX veya JSON aç. Olay türü, süreç ve metne göre filtrele. Olay ayrıntılarını görüntüle ve kopyala.
- **Süreç ağacını izle.** Sysmon kaydında SHA-256 değeri bulunan bir süreç seçerek kendi olaylarını ve kayıttaki alt süreçlerini incele. Rapor, kayıt içinde eksik olan süreç başlangıçlarını ve üst süreçleri gösterir.
- **Davranış raporunu kaydet.** Masaüstünden, etkileşimli terminalden veya CLI’dan sürümlü JSON al. Uygulama mevcut raporu korur ve yeni bir dosya adı ister.

VespDex kaydedilmiş etkinliği okur. Mevcut yerel Sysmon günlüğünden bir zaman aralığı da toplayabilir. Örnekleri başlatmaz. Olay sayıları kaydın kapsamını gösterir ve rapor zararlı yazılım kararı vermez.

<p align="center">
  <img src="assets/vespdex-gui-demo.png" alt="VespDex Windows masaüstü arayüzünde davranış özeti, süreç ağacı ve olay kayıt kapsamı" width="100%">
</p>

## Kurulum

### Windows x64 taşınabilir paket

[Sürümler](https://github.com/dRafaleD/VespDex/releases) sayfasından ZIP’i ve `SHA256SUMS.txt` dosyasını indir. Arşivi çıkarmadan önce hesaplanan değeri sağlama dosyasındaki değerle karşılaştır:

```powershell
Get-FileHash -Algorithm SHA256 .\VespDex-0.3.0-rc.1-windows-x64.zip
```

ZIP’i çıkar, **Start-VespDex.cmd** dosyasını aç ve sentetik demoyu görmek için **Örnek kaydı aç** düğmesine tıkla.

Paket **imzasız bir ön sürümdür**. Windows 11 Pro x64 ve Windows Server 2025 x64 üzerinde doğrulandı. Masaüstü Direct3D 12 donanım veya Windows yazılım bağdaştırıcısı gerektirir. CLI ayrıca Linux’ta test edilir. Yeni masaüstü iyileştirmeleri ve Dark, Graphite, Midnight, High Contrast temaları `main` kaynak dalındadır.

### Kaynaktan derleme

Kararlı Rust araç zinciri kuruluysa:

```sh
git clone https://github.com/dRafaleD/VespDex.git
cd VespDex
cargo install --path . --locked
```

Windows’ta `vespdex --gui` ile aç. Üst menüden **Türkçe** veya **English** seçebilir ve temayı değiştirebilirsin. Dil ve tema tercihleri Windows hesabında yerel olarak saklanır.

## Kullanım

| İşlem | Komut |
| --- | --- |
| Masaüstü demosunu aç | `vespdex --gui --demo` |
| Etkileşimli terminali aç | `vespdex` |
| Sentetik raporu JSON olarak yazdır | `vespdex --demo` |
| Kaydı analiz et ve raporu kaydet | `vespdex capture.json --output behavior.json` |
| Birden çok kaydı kronolojik birleştir | `vespdex base.json --merge ek1.json --merge ek2.json --output merged.json` |
| Süreç alt ağacını JSONL / Tree / DOT dışa aktar | `vespdex capture.json --process <GUID> --subtree --format jsonl` |
| Kayıtları JSON, Markdown veya Özet karşılaştır | `vespdex base.json --compare other.json --format md` |
| Kaydedilen davranış raporunu yeniden aç | `vespdex behavior.json` |

Masaüstünde **Ctrl+O** kayıt açar, **Ctrl+F** aramaya odaklanır, **Ctrl+S** raporu kaydeder ve **Esc** süren içe aktarmayı iptal eder. Terminalde `help` ile komutları görebilir, `lang tr` veya `lang en` ile dili değiştirebilirsin.

Güncel kaynak derlemesi, kaydedilmiş v1 davranış raporlarını masaüstünde, terminalde ve CLI’da açar. Olay sayılarını, süreç ilişkilerini ve kapsam bilgisini kayıttaki olaylardan yeniden çıkarır.

Güncel Windows kaynak derlemesinde **Görünen olayları CSV kaydet** düğmesi zaman çizelgesi filtrelerine uyan olayları kaydeder. JSON dışa aktarma raporun tamamını kaydeder.
Olay ayrıntısında **İşaretle**, zaman çizelgesinde de **Yalnızca işaretliler** ile incelemek istediğin olayları ayırabilirsin. İşaretler açık kayda aittir. Başka kayıt açtığında veya uygulamayı kapattığında temizlenir.

Olay sayılarını, süreç kapsamını, gözlem aralıklarını ve dosya hash’lerini karşılaştırmak için **Karşılaştırma** ekranında ikinci bir JSON kaydı veya raporu seç.
Fark tablosundan bir olay türünü seçerek iki kayıttaki ilgili olayları inceleyebilirsin.
Karşılaştırma özetini CLI’dan almak için `vespdex base.json --compare other.json --output comparison.json` kullan.

Süreç ağacını ve beş olay türünü incelemek için [review-baseline.json](examples/review-baseline.json) dosyasını aç. İkinci kayıt olarak [review-followup.json](examples/review-followup.json) dosyasını seçtiğinde bir dosya yazma olayının arttığını, bir DNS sorgusunun ve bir ağ bağlantısının azaldığını görebilirsin. Her iki kayıt da sentetik veri içerir.

### Sysmon kayıtları

Dışa aktarılmış EVTX/XML dosyasını açmak için yerel Sysmon kurulumu gerekmez. Kayıt, seçilecek sürece ait Sysmon olay kimliği 1’i ve `Hashes` alanında SHA-256 değerini içermelidir. Nötr eşleme Sysmon olayları `1` (`CommandLine`/`RuleName`), `2`, `3`, `4`, `5`, `6`, `7`, `8`, `9`, `10`, `11`, `12..14`, `15`, `16`, `17/18`, `19..21`, `22`, `23/26`, `24`, `25` ve `27..29` olaylarını kapsar.

PowerShell bağdaştırıcısı, EVTX’i dönüştürür ve önceden yapılandırılmış yerel Sysmon günlüğünden sınırlı bir zaman aralığı okur. [Dışa aktarılmış kayıt ve canlı toplama komutları](README.md#sysmon-recordings) kaynak dizininden PowerShell 7+ ile çalıştırılır. Raporun kapsamını gözlem aralığı, günlüğün saklama süresi ve Sysmon ayarları belirler. [Microsoft Sysmon belgesi](https://learn.microsoft.com/en-us/sysinternals/downloads/sysmon)

## AsphDex ve Banshee

VespDex, v1 `asphdex-behavior-report` biçiminde rapor üretir. AsphDex entegrasyonu davranış raporunu analiz edilen dosyayla SHA-256 üzerinden eşleştirir. Banshee entegrasyonu DNS ve ağ olaylarından alan adı ve hedef IP adaylarını çıkarır. Uyum geliştirme derlemelerinde doğrulandı. Entegrasyon için içe aktarıcıyı veya `behavior` komutunu içeren derleme gerekir. Sentetik örnek yer tutucu hash kullanır.

Raporlar dosya yolları, alan adları, IP adresleri ve başka kayıt metinleri içerebilir. Paylaşmadan önce içeriği gözden geçir.

## Geliştirme ve lisans

`cargo fmt --all -- --check`, `cargo clippy --all-targets --locked -- -D warnings` ve `cargo test --locked` komutlarıyla kaynak kodunu kontrol edebilirsin. [Paket kılavuzu](packaging/windows/KULLANIM.md) ve [yayın doğrulama kaydı](docs/RELEASE_PLAN.tr.md) ek ayrıntıları içerir.

VespDex [ISC Lisansı](LICENSE) ile yayımlanır. AsphDex açılış animasyonunun atfı [NOTICE](NOTICE) dosyasındadır.
