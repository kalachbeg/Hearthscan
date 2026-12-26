<div align="center">

![Hearthscan. Ev ağınızda neler olduğunu görün.](docs/img/banner-tr.gif)

</div>

<p align="center">
  <b>Ev ağınızdaki cihazları bulur, sık görülen risklere karşı kontrol eder ve ne yapmanız gerektiğini sade bir dille anlatır.</b>
</p>

<p align="center">
  <a href="README.md">English</a> | <b>Türkçe</b>
</p>

<p align="center">
  <a href="https://github.com/kalachbeg/Hearthscan/actions/workflows/ci.yml"><img alt="CI" src="https://img.shields.io/github/actions/workflow/status/kalachbeg/Hearthscan/ci.yml?branch=main&amp;label=CI&amp;style=flat-square&amp;labelColor=121413"></a>
  <a href="https://github.com/kalachbeg/Hearthscan/releases/latest"><img alt="Son sürüm" src="https://img.shields.io/github/v/release/kalachbeg/Hearthscan?label=release&amp;style=flat-square&amp;labelColor=121413&amp;color=2a7f50"></a>
  <img alt="Windows, macOS ve Linux" src="https://img.shields.io/badge/runs%20on-Windows%20%7C%20macOS%20%7C%20Linux-2a7f50?style=flat-square&amp;labelColor=121413">
  <img alt="Python 3.10+" src="https://img.shields.io/badge/python-3.10%2B-2a7f50?style=flat-square&amp;labelColor=121413">
  <a href="LICENSE"><img alt="Lisans: MIT" src="https://img.shields.io/github/license/kalachbeg/Hearthscan?label=license&amp;style=flat-square&amp;labelColor=121413&amp;color=2a7f50"></a>
  <img alt="GitHub yıldızları" src="https://img.shields.io/github/stars/kalachbeg/Hearthscan?label=stars&amp;style=flat-square&amp;labelColor=121413&amp;color=2a7f50">
</p>

<p align="center">
  <a href="#kurulum"><kbd>&nbsp;Kurulum&nbsp;</kbd></a>&nbsp;
  <a href="#neler-sunar"><kbd>&nbsp;Neler&nbsp;sunar&nbsp;</kbd></a>&nbsp;
  <a href="#neleri-kontrol-eder"><kbd>&nbsp;Neleri&nbsp;kontrol&nbsp;eder&nbsp;</kbd></a>&nbsp;
  <a href="#kullanım"><kbd>&nbsp;Kullanım&nbsp;</kbd></a>&nbsp;
  <a href="#nasıl-çalışır"><kbd>&nbsp;Nasıl&nbsp;çalışır&nbsp;</kbd></a>&nbsp;
  <a href="#güvenlik-ve-gizlilik"><kbd>&nbsp;Güvenlik&nbsp;</kbd></a>
</p>

Hearthscan modeme, bilgisayarlara, telefonlara, televizyona, yazıcıya, kapıdaki kameraya ve
çoktan unuttuğunuz akıllı prize bakar. Ağdaki herkesin şifresiz izleyebildiği bir kamerayı ya
da her cihazın internetten içeri yol açmasına izin veren bir modemi bulup size söyler. Yalnızca
bakar: cihazlarınızda hiçbir şeyi değiştirmez ve hiçbir bilgi ağınızın dışına çıkmaz.

## Kurulum

Kurulacak bir şey yok, yönetici izni de gerekmez. Tek satır yapıştırın; Hearthscan küçük bir
menüyle, Türkçe ya da İngilizce açılır.

**Windows 10 ve 11**, PowerShell'de:

```powershell
irm https://raw.githubusercontent.com/kalachbeg/Hearthscan/main/launch/run.ps1 | iex
```

**macOS ve Linux**, terminalde:

```sh
curl -fsSL https://raw.githubusercontent.com/kalachbeg/Hearthscan/main/launch/run.sh | sh
```

Bu satır küçük bir betik getirir ([`run.ps1`](launch/run.ps1), [`run.sh`](launch/run.sh)).
Betik, bilgisayarınıza uygun son sürümü indirir, sürümdeki `SHA256SUMS` dosyasıyla karşılaştırır
ve uyuşmazsa çalıştırmaz. Program geçici bir klasörden çalışır; Hearthscan kapanınca klasör
silinir.

<details>
<summary><b>Satıra komut ya da seçenek eklemek</b></summary>

<br>

Örneğin Türkçe bir kontrol. macOS ve Linux'ta `sh -s --` kısmından sonra yazılır:

```sh
curl -fsSL https://raw.githubusercontent.com/kalachbeg/Hearthscan/main/launch/run.sh | sh -s -- scan --lang tr
```

PowerShell'de betik bloğundan sonra yazılır:

```powershell
& ([scriptblock]::Create((irm https://raw.githubusercontent.com/kalachbeg/Hearthscan/main/launch/run.ps1))) scan --lang tr
```

</details>

<details>
<summary><b>Dosyayı kendiniz indirin</b></summary>

<br>

Dosyalar `SHA256SUMS` ile birlikte [Releases sayfasında](https://github.com/kalachbeg/Hearthscan/releases):

| Bilgisayar | Dosya |
|---|---|
| Windows 10 veya 11 (ARM'de Windows 11) | `hearthscan-windows-x64.exe` |
| Apple çipli Mac (M1 ve sonrası) | `hearthscan-macos-arm64` |
| Intel işlemcili Mac | `hearthscan-macos-x64` |
| 64 bit bir PC'de Linux | `hearthscan-linux-x64` |
| ARM'de Linux, örneğin 64 bit sistemli Raspberry Pi 4 veya 5 | `hearthscan-linux-arm64` |

macOS ve Linux'ta önce dosyayı çalıştırılabilir yapın, sonra başlatın:

```sh
chmod +x hearthscan-linux-x64
./hearthscan-linux-x64
```

</details>

<details>
<summary><b>uv veya pipx ile</b></summary>

<br>

Hearthscan henüz PyPI'da yok; bu komutlar onu GitHub'dan alır. [uv](https://docs.astral.sh/uv/)
uygun Python sürümünü kendisi getirir, [pipx](https://pipx.pypa.io/) için Python 3.10 veya üstü
gerekir.

```sh
# Bir kez çalıştırın
uvx --from git+https://github.com/kalachbeg/Hearthscan hearthscan
pipx run --spec git+https://github.com/kalachbeg/Hearthscan hearthscan

# Bir kez, kendi penceresinde çalıştırın
uvx --from "hearthscan[window] @ git+https://github.com/kalachbeg/Hearthscan" hearthscan gui

# hearthscan komutunu kalıcı olarak kurun
uv tool install git+https://github.com/kalachbeg/Hearthscan
pipx install git+https://github.com/kalachbeg/Hearthscan
```

</details>

## Neler sunar

- **Ağdaki her cihaz**: adı, markası ve ne olduğuna dair bir tahminle.
- **Her risk sade bir dille**: ne olduğu, evde neden önemli olduğu ve neyi değiştireceğiniz.
- **100 üzerinden bir puan**: bütün ev için tek sayı, en ciddi riskler en üstte.
- **Modeminizin açtıkları**: dış IP adresi ve yönlendirdiği portlar, UPnP üzerinden okunur.
- **İzleme modu**: birkaç dakikada bir bakar, yeni bir cihaz gelince bip sesiyle haber verir.
- **Raporlar**: internetten hiçbir şey yüklemeyen tek bir HTML dosyası. `diff` son kontrolden
  beri nelerin değiştiğini gösterir.
- **Terminal görünümü ya da küçük bir pencere**, Türkçe veya İngilizce.

## Neleri kontrol eder

Her birinin bir önem derecesi olan 34 kontrol. Program her bulgunun daha uzun açıklamasını ve
çözüm adımlarını da gösterir.

| Önem | Kontrol | Ne anlama gelir |
|---|---|---|
| Kritik | Ekran paylaşımı şifresiz açık | Ağınızdaki herkes bu ekranı görüp yönetebilir (VNC). |
| Kritik | Android hata ayıklama herkese açık | Telefon, televizyon veya TV kutusu, onay istemeden geliştirici komutlarını kabul ediyor (ADB). |
| Kritik | Redis veritabanı şifresiz | Ağdaki herkes içeriğini okuyup değiştirebilir, çoğu zaman bilgisayarı da ele geçirebilir. |
| Kritik | Docker uzaktan yönetimi herkese açık | Docker API şifre sormadan yanıt veriyor; bu, bilgisayarın tam kontrolü demek. |
| Yüksek | Telnet açık | Şifreleri açık metin olarak gönderen eski bir uzaktan yönetim yolu. |
| Yüksek | Kamera görüntüsü şifresiz izlenebiliyor | Ağınızdaki herkes canlı yayını izleyebilir (RTSP). |
| Yüksek | Eski SMB1 dosya paylaşımı açık | WannaCry fidye yazılımının 2017'de yayılırken kullandığı, onlarca yıllık dosya paylaşımı. |
| Yüksek | Akıllı ev mesajları herkese açık | Herkesin sensörleri okuyup cihazları açıp kapatabildiği bir MQTT sunucusu. |
| Yüksek | Riskli bir port internete açık | Modem, internetten gelen bağlantıları uzak masaüstü, dosya paylaşımı, kamera veya veritabanı gibi bir servise yönlendiriyor. |
| Yüksek | Kayıt cihazı servisi açık | Ucuz kamera ve kayıt cihazlarının 34567 veya 37777 numaralı portu; açıklarla dolu bir geçmişi var. |
| Yüksek | Elasticsearch şifresiz | Bu arama veritabanındaki her şey okunabilir, değiştirilebilir veya silinebilir. |
| Yüksek | Memcached ağa açık | Şifresiz bir önbellek; başka sitelere saldırmak için de kötüye kullanılabilir. |
| Yüksek | Şifresiz açık proxy | Yabancılar trafiklerini sizin bağlantınızdan geçirebilir ve her şey sizden geliyormuş gibi görünür. |

<details>
<summary><b>Orta, düşük ve bilgi amaçlı</b> (21 kontrol daha)</summary>

<br>

| Önem | Kontrol | Ne anlama gelir |
|---|---|---|
| Orta | Cihazlar modemde kendi kendine port açabiliyor | UPnP, herhangi bir cihazın size sormadan internetten içeri bir yol açmasına izin verir. |
| Orta | Giriş sayfası şifrelemesiz | HTTPS kullanmayan bir sayfada şifre isteniyor; şifre ağda okunabilir hâlde gider. |
| Orta | Uzak Masaüstü açık | Güçlü şifrelerle sorun çıkarmaz, ama şifre deneme saldırılarının sık hedefidir. |
| Orta | Ekran paylaşımı açık | Şifreli VNC, ama eski girişler şifrenin yalnızca ilk sekiz karakterine bakar. |
| Orta | Android hata ayıklama açık | ADB komutlardan önce onay ister, ama yanlışlıkla verilen tek bir izin tam kontrol demektir. |
| Orta | FTP dosya paylaşımı açık | Şifreleri ve dosyaları açık metin olarak gönderen eski bir paylaşım yolu. |
| Orta | Veritabanı ağa açık | MySQL, PostgreSQL, SQL Server, MongoDB ya da başka bir veritabanı her cihazdan bağlantı kabul ediyor. |
| Orta | NFS dosya paylaşımı açık | Genellikle bağlanan her cihaza güvenen bir klasör paylaşımı. |
| Orta | rsync dosya paylaşımı açık | Yedekleme paylaşımları; bazen şifre bile sormaz. |
| Orta | Eski PPTP VPN açık | Şifrelemesi yıllar önce kırılmış bir VPN. |
| Orta | Webmin yönetim paneli açık | Bütün bir sunucuyu yöneten bir web sayfası, her cihaza açık. |
| Orta | MikroTik Winbox yönetimi açık | MikroTik cihazlarının yönetim aracı; eski sürümlerinde ciddi açıklar vardı. |
| Düşük | Eski şifreleme sürümü | 2021'de kullanımdan kaldırılan TLS 1.0 veya 1.1. |
| Düşük | Yazıcı her cihazdan baskı kabul ediyor | Ev yazıcılarında normaldir; bilmeniz için listelenir. |
| Düşük | Bir port internete açık | Oyun konsolu veya medya sunucusu gibi daha az riskli bir şeye yönlendirme. |
| Düşük | Sağlayıcının uzaktan yönetim servisi açık | Modemin TR-069 servisi ev ağınızın içinden de yanıt veriyor. |
| Bilgi | Dosya paylaşımı (SMB) açık | Hangi cihazların dosya paylaştığını gösterir. |
| Bilgi | SSH uzaktan girişi açık | Güçlü şifre ya da anahtarla sorun değildir. |
| Bilgi | Tanımlanamayan cihaz | Modemin cihaz listesiyle karşılaştırmakta fayda var. |
| Bilgi | Modeminiz başka bir modemin arkasında | Çift NAT: port yönlendirme ve bazı oyunlar çalışmayabilir. |
| Bilgi | İnternet adresiniz başka abonelerle ortak | CGNAT: internetten kimse size doğrudan ulaşamaz. |

</details>

## Kullanım

`hearthscan` komutunu tek başına çalıştırın ve numarayla seçin:

```text
╭────────────────────────────────────────╮
│  Hearthscan 2.0.2                      │
│  Ağ: 192.168.1.0/24 (Wi-Fi üzerinden)  │
╰────────────────────────────────────────╯
  1  Ağımı kontrol et
  2  Pencereyi aç
  3  Ağımı izle
  4  Cihazları listele
  5  Modemimi kontrol et
  6  Ağ bilgilerini göster
  q  Çıkış
Seçiminiz [1/2/3/4/5/6/q] (1):
```

Ya da doğrudan bir komut verin:

| Komut | Ne yapar |
|---|---|
| `hearthscan scan` | Tam kontrol: cihazlar, açık portlar, servisler, modem, riskler ve puan. |
| `hearthscan gui` | Pencereyi açar. Menüde 2 numara. |
| `hearthscan devices` | Portlarına bakmadan cihazları listeler. |
| `hearthscan router` | Modeme dış IP adresini ve yönlendirdiği portları sorar. Hiçbir şeyi değiştirmez. |
| `hearthscan net` | Bağlantınızı, adresinizi, ağınızı ve modeminizi gösterir. |
| `hearthscan watch` | Birkaç dakikada bir bakar; yeni gelen, geri dönen veya ayrılan cihazları haber verir. |
| `hearthscan known` | İzleme modunun hatırladığı cihazları listeler. Tanıdıklarınızı güvenilir olarak işaretleyebilirsiniz. |
| `hearthscan report SONUÇ.json` | Kaydedilmiş bir sonucu HTML rapora çevirir. |
| `hearthscan diff ESKİ.json YENİ.json` | Kaydedilmiş iki sonuç arasında nelerin değiştiğini gösterir. |
| `hearthscan ports HEDEFLER` | Seçtiğiniz adreslerde TCP portlarını kontrol eder; yalnızca kendi ağınızda. |

Her komut `--lang tr` veya `--lang en` alır; vermezseniz dil sisteminize göre seçilir. Geri
kalan seçenekleri `hearthscan KOMUT --help` listeler. `hearthscan`
komutunu elinizin altında tutmak için uv veya pipx ile kurun; tek satırla çalıştırıyorsanız
komutu satırın sonuna ekleyin. İkisi de [Kurulum](#kurulum) bölümünde.

```sh
# Ağı kontrol edin ve her tarayıcıda açılan bir rapor kaydedin
hearthscan scan -o rapor.html

# Bugünkü sonucu kaydedin, sonra daha yeni bir sonuçla karşılaştırın
hearthscan scan -o pazartesi.json
hearthscan diff pazartesi.json cuma.json

# Ağı on dakikada bir izleyin, her seferinde tam kontrolle
hearthscan watch --every 10 --full

# Yazıcının sizin olduğunu izleme moduna bildirin
hearthscan known --trust 192.168.1.21

# Tek bir cihazda seçtiğiniz portlara bakın
hearthscan ports 192.168.1.20 -p 22,80,443,8000-8100

# Betiklerde: yüksek ya da kritik bir şey çıkarsa 3 çıkış koduyla bitirin
hearthscan scan --fail-on high -o sonuc.json
```

<details>
<summary><b>Bütün seçenekler</b></summary>

<br>

| Komut | Seçenek | Ne yapar |
|---|---|---|
| hepsi | `--lang tr`, `--lang en` | Çıktının dili. Varsayılan: sisteminizin dili. |
| `hearthscan` | `--version` | Sürümü yazar. |
| `scan` | `-p`, `--ports LİSTE` | Her zamanki 56 ev portu yerine bakılacak portlar, örneğin `22,80,8000-8100`. |
| `scan` | `-t`, `--timeout SANİYE` | Her port için ne kadar bekleneceği, en fazla 60. Varsayılan 1. |
| `scan` | `--no-probe` | Yalnızca açık portları listeler. Şifre kontrollerini atladığı için bazı riskler gözden kaçar. |
| `scan` | `--json` | Sonucu JSON olarak yazar. |
| `scan` | `-o`, `--output DOSYA` | Sonucu ayrıca kaydeder: DOSYA `.html` ile bitiyorsa HTML rapor, değilse JSON. |
| `scan` | `--fail-on ÖNEM` | Bu derecede ya da daha ciddi bir şey çıkarsa 3 çıkış koduyla biter (`critical`, `high`, `medium`, `low`, `info`). |
| `devices`, `net`, `router`, `diff` | `--json` | Çıktıyı JSON olarak yazar. |
| `report` | `-o`, `--output DOSYA` | Raporun yazılacağı yer. Varsayılan: sonucun yanında, `.html` uzantısıyla. |
| `watch` | `--every DAKİKA` | Kontroller arasındaki dakika, en az 0.5. Varsayılan 5. |
| `watch` | `--full` | Her seferinde tam kontrol yapar ve yeni riskleri de bildirir. Daha yavaştır. |
| `known` | `--trust CİHAZ`, `--untrust CİHAZ` | Cihazı güvenilir olarak işaretler ya da işareti kaldırır. CİHAZ bir MAC ya da IP adresidir. |
| `known` | `--forget CİHAZ`, `--clear` | Bir cihazı ya da hepsini unutur. |
| `known` | `--json` | Listeyi JSON olarak yazar. |
| `ports` | `-p`, `--ports LİSTE`, `-t`, `--timeout SANİYE` | `scan` ile aynı. HEDEFLER bir adres, bir aralık ya da `192.168.1.0/24` gibi bir ağdır. |
| `gui` | `--browser` | Pencere yerine web tarayıcınızda açar. |

| Çıkış kodu | Anlamı |
|---|---|
| 0 | Tamamlandı. |
| 1 | Yerel ağ bulunamadı. |
| 2 | Hatalı seçenek ya da okunamayan veya kaydedilemeyen bir dosya. |
| 3 | `--fail-on` o derecede bir şey buldu. |
| 130 | Ctrl+C ile durduruldu. |

| Ortam değişkeni | Ne yapar |
|---|---|
| `HEARTHSCAN_LANG` | Dil: `tr` veya `en`. |
| `HEARTHSCAN_STATE_DIR` | İzleme modunun gördüğü cihazları sakladığı klasör. Varsayılan: Windows'ta `%LOCALAPPDATA%\Hearthscan`, macOS'ta `~/Library/Application Support/Hearthscan`, Linux'ta `~/.local/state/hearthscan`. |
| `HEARTHSCAN_VERSION` | Başlatıcıların son sürüm yerine belirli bir sürümü, örneğin `2.0.0`, çalıştırmasını sağlar. |

</details>

**Pencere** aynı kontrolü büyük bir başlat düğmesi, canlı ilerleme, kartlar hâlinde riskler ve
içinde arama yapabileceğiniz bir cihaz listesiyle gösterir. Sayfası yalnızca 127.0.0.1 üzerinde,
rastgele bir anahtarın arkasında sunulur. Pencere açılamayan yerlerde web tarayıcınızda açılır.

## Nasıl çalışır

1. **Cihazları bulur.** Bilgisayarınız ağdaki komşularının bir listesini zaten tutar. Hearthscan
   bu listenin dolmasını sağlar ve okur; adları mDNS, SSDP ve NetBIOS üzerinden toplar.
2. **Birbirinden ayırır**: marka, servisler, açık portlar ve adlardan yararlanır.
3. **56 porta bakar**; bunlar evlerde sık görülen portlardır.
4. **Yalnızca okuyarak yakından bakar**: hangi servis, şifre istiyor mu?
5. **Modeme sorar**: dış IP adresi ve port yönlendirmeleri.
6. **Puanlar.** Kritik bir bulgu 30 puan, yüksek 15, orta 6, düşük 2 düşürür.

<details>
<summary><b>Daha ayrıntılı anlatım</b></summary>

<br>

1. **Yönetici izni olmadan cihazları bulur.** Hearthscan ağınızdaki her adrese küçük bir
   NetBIOS ad sorgusu gönderir. Windows bilgisayarlar ve NAS cihazları adlarıyla yanıt
   verir; her sorgu ayrıca bilgisayarınızın o cihazın donanım (MAC) adresini öğrenmesini
   sağlar. Böylece sistemin komşu tablosu (ARP tablosu), güvenlik duvarı olsun olmasın
   açık olan her cihazı listeler.
   Hearthscan ham paket göndermek yerine bu tabloyu okur. Aynı anda mDNS (Bonjour) ve SSDP
   (UPnP) duyurularını dinler, modeme de dağıttığı adları sorar.
2. **Cihazları birbirinden ayırır.** Marka, her MAC adresinin ilk kısmından, Hearthscan ile
   birlikte gelen IEEE kaydına bakılarak bulunur. Her ipucu bir cihaz türüne ağırlık katar:
   yalnızca yazıcıların sunduğu bir servis, bir UPnP cihaz tipi, marka, açık portlar,
   `DESKTOP-...` veya `iPhone` gibi bir ad. En çok ağırlığı toplayan tür kazanır.
3. **Portları kontrol eder.** Evlerde sık görülen 56 port için bir TCP bağlantı taraması:
   uzaktan erişim, dosya paylaşımı, yazıcılar, kameralar, modem yönetimi, medya cihazları,
   bir de unutulup açık kalmış veritabanları. Filtreli görünen portlara ikinci bir şans
   tanınır, çünkü Wi-Fi'de tek bir paketin kaybolması sık olur.
4. **Yalnızca okuyarak yakından bakar.** Her açık port için hafif bir yoklama, servisin adını
   öğrenmeye ve şifre isteyip istemediğini görmeye yetecek kadar konuşur: bir SSH karşılaması,
   bir web sayfasının başlığı ve giriş formu, şifresiz bir RTSP isteği, yalnızca SMB1 öneren
   bir SMB el sıkışması. Hiçbir yoklama oturum açmaz, şifre göndermez veya bir şeyi
   değiştirmez. Yazıcılara tek bir bayt bile gönderilmez, çünkü yazıcı portuna ne giderse
   kâğıda basılır.
5. **Modeme sorar.** Modem UPnP konuşuyorsa Hearthscan ona yalnızca okuyan dört soru sorar:
   dış IP adresi, bağlantı durumu, bağlantı türü ve port yönlendirme listesi.
6. **Puanlar.** Her bulgu 100'den puan düşürür: kritik 30, yüksek 15, orta 6, düşük 2,
   bilgi amaçlılar hiç. Aynı sorun birden fazla cihazda varsa her tekrarı yarım sayılır ve
   toplamı ağırlığının üç katını geçmez; yani aynı açığı taşıyan beş kamera puanı tek
   başına dibe çekmez. 90 ve üstü İyi, 70 ile 89 arası Fena değil, 40 ile 69 arası
   İyileştirilmeli, 40'ın altı Risk altında demektir.

</details>

## Güvenlik ve gizlilik

> [!IMPORTANT]
> Yalnızca size ait olan ya da kontrol etmek için izin aldığınız ağları tarayın.

- **Yalnızca özel ağlar.** Hearthscan ev ağları ve diğer özel ağlarda (192.168.x.x,
  10.x.x.x, 172.16.x.x ile 172.31.x.x arası ve link-local adresler) çalışır, internetteki
  genel adresleri her komutta reddeder.
- **Yalnızca bakar.** Yoklamalar bir servisin kendiliğinden sunduğunu okur ve şifre isteyip
  istemediğini görmek için gereken el sıkışmayı yapar. Asla oturum açmaz, bir şey yazmaz
  veya değiştirmez, yazıcılara dokunmaz. Modeme yalnızca soru sorulur.
- **Hiçbir şey ağınızın dışına çıkmaz.** Hearthscan internete hiçbir şey göndermez:
  kullanım verisi toplamaz, hesap istemez, güncelleme kontrolü yapmaz. Pencerenin sayfası
  127.0.0.1 üzerinde sunulur ve dışarıdan hiçbir şey yüklemez. İnternete çıkan tek şey,
  Hearthscan'i GitHub'dan indiren tek satırlık başlatıcılardır.
- **Raporlar size özeldir.** Kaydedilen raporlar ve JSON sonuçları cihazlarınızın adlarını
  ve adreslerini içerir. Yalnızca güvendiğiniz kişilerle paylaşın; bir hata kaydına
  eklemeden önce de içine bir göz atın.
- **Neyi hatırlar.** İzleme modu gördüğü cihazları kullanıcı klasörünüzdeki küçük bir
  dosyada tutar. `hearthscan known --clear` bu listeyi boşaltır.

## Bilinen sınırlamalar

- **Cihazlar yalnızca IPv4 üzerinden bulunur.** Yalnızca IPv6 kullanan bir cihaz listede
  görünmez. `ports` komutu ise IPv6 adreslerini de kabul eder.
- **Sessiz cihazlar gözden kaçabilir.** Güvenlik duvarı her şeyi engelleyen bir cihaz hiç
  görünmeyebilir ya da yalnızca komşu tablosunda kaldıysa "yanıt vermedi" diye listelenir.
- **Windows'ta mDNS daha az duyar.** Ortak mDNS portunu dinlemek Windows Güvenlik Duvarı'nın
  Hearthscan'i engellemesine ya da size sormasına yol açacağı için bu adım atlanır; bazı
  cihazlar adı veya modeli olmadan görünebilir.
- **Ham ARP kullanılmaz.** Ham ARP paketi göndermek yönetici izni ister, bu yüzden
  Hearthscan sistemin komşu tablosunu okur. Bu tablo, ağdan ayrılan bir cihazı bir süre
  daha hatırlayabilir.
- **Linux'ta pencere** için pywebview'un GTK ya da Qt'ye ihtiyacı var. Bunlar kurulu
  değilse, hazır Linux indirmelerinde ise her durumda, Hearthscan web tarayıcınızda açılır.

> [!WARNING]
> Antivirüs programları, Hearthscan indirmeleri gibi tek dosyalık Python programlarını,
> kendilerini açma biçimleri yüzünden zaman zaman şüpheli bulabilir. Sizinki de öyle
> yaparsa dosyayı Releases sayfasındaki `SHA256SUMS` ile karşılaştırın ya da Hearthscan'i
> uv veya pipx ile çalıştırın. macOS indirmesi Apple tarafından onaylanmış (notarized)
> değildir. Başlatıcıyla çalışır, ama tarayıcıyla indirilen bir kopya ilk seferde
> engellenir: Sistem Ayarları, Gizlilik ve Güvenlik bölümünden izin verin.

## NetShark'tan Hearthscan'e

Hearthscan, benim yazdığım NetShark adlı genel bir tarayıcı olarak başladı: portlar, alt alan
adları, web sunucuları. nmap gibi araçlar bu işi uzun zamandır çok iyi yapıyor. Ben de onu daha
küçük ve eve daha yakın bir şeye çevirdim: port nedir bilmeden kendi ağını anlamak isteyen herkes
için bir araç. 2.0 sürümü bu yeniden yazımdır. 1.x sürümleri NetShark'tı ve artık bakımı
yapılmıyor. Neyin değiştiği [CHANGELOG.md](CHANGELOG.md) dosyasında.

## Katkıda bulunmak

Hata bildirimleri, cihaz tanıma düzeltmeleri, yeni kontroller, daha iyi Türkçe ve belgeler,
hepsi çok işe yarar. Önce [CONTRIBUTING.md](CONTRIBUTING.md) dosyasına bakın; küçük bir
düzeltmeden büyük işler için önce bir issue açın. Sorularınızı [Discussions](https://github.com/kalachbeg/Hearthscan/discussions)
bölümünde sorabilirsiniz. Nazik olalım: [CODE_OF_CONDUCT.md](CODE_OF_CONDUCT.md).

<details>
<summary><b>Kod üzerinde çalışmak</b></summary>

<br>

[uv](https://docs.astral.sh/uv/) gerekiyor; doğru Python sürümünü kendisi kurar.

```sh
git clone https://github.com/kalachbeg/Hearthscan.git
cd Hearthscan
uv sync
uv run hearthscan
uv run --extra window hearthscan gui
```

Pull request açmadan önce, CI'ın Windows, macOS ve Linux'ta çalıştırdıklarını çalıştırın:

```sh
uv run ruff check
uv run ruff format
uv run pytest
```

Üstteki resmi `uv run --with pillow python scripts/banner.py`, yıldız geçmişini
`python scripts/stars.py` çizer.

</details>

## Güvenlik açığı bildirimi

Hearthscan'deki güvenlik açıklarını lütfen herkese açık issue'larda bildirmeyin. GitHub'ın
[gizli açık bildirme](https://github.com/kalachbeg/Hearthscan/security/advisories/new) özelliğini
kullanın. Neyin açık sayıldığını ve sonrasında ne olacağını [SECURITY.md](SECURITY.md) anlatıyor.

## Lisans

[MIT](LICENSE)

## Yıldız geçmişi

<a href="https://github.com/kalachbeg/Hearthscan/stargazers"><img src="docs/img/stars.svg" alt="Hearthscan yıldızlarının artışı" width="100%"></a>
