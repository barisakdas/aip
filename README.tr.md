<div align="center">

# AIP — AI Implementation Protocol

**Her yazılım değişikliği için tek kural seti. Kodu kim yazarsa yazsın: bir insan, Claude, Codex, Copilot, Gemini ya da yarın çıkacak ajan.**

[![Durum: taslak](https://img.shields.io/badge/durum-taslak-orange)](#proje-durumu)
[![Lisans: Apache-2.0](https://img.shields.io/badge/lisans-Apache--2.0-blue)](LICENSE)
[![Go 1.27.5](https://img.shields.io/badge/go-1.27.5-00ADD8)](docs/cli/build.md)
[![Bağımlılıklar: depoda](https://img.shields.io/badge/ba%C4%9F%C4%B1ml%C4%B1l%C4%B1klar-depoda%2C%20%C3%A7evrimd%C4%B1%C5%9F%C4%B1-success)](THIRD_PARTY_NOTICES.md)

[English](README.md) · **Türkçe**

</div>

> Bu belge [README.md](README.md) dosyasının Türkçe karşılığıdır. İkisi ayrışırsa İngilizce metin geçerlidir. Komutlar, dosya adları ve alan adları çevrilmez.

---

## AIP neden var

Yapay zekâ kodlama ajanları çalışan kodu hızlı yazar. Aynı ajanlar analizi atlar, sorması gereken yerde tahmin yürütür, şirket standartlarını görmezden gelir ve kimse durdurmazsa kendi işini kendi onaylar. Her ajan aracının kendi talimat dosyası vardır; birine yazılan kuralı öteki bilmez.

AIP kuralları ajanın içinden çıkarıp depoya taşır:

- **Şirket tek bir politika yazar**: bir değişiklik hangi aşamalardan geçer, her rolü kim doldurabilir, hangi kaynaklar okunmalıdır, hangi kontroller geçmelidir, kim onay verebilir.
- **İşi herhangi bir ajan ya da insan yapar** ve bu politikaya uyar.
- **Birleştirme (merge) anında tek bir kapı** sonucu denetler. Kodu kimin yazdığına bakmaz. Kurallara uyulup uyulmadığına bakar; uyulmadıysa birleştirmeyi engeller.

Talimat dosyası ajandan uymasını rica eder. Kapı rica etmez.

## AIP nedir

AIP bir fikir ve o fikrin bir uygulamasıdır.

| Parça | Nedir | Nerede |
|---|---|---|
| **Protokol** | Kapının yazılı belirtimi: belgeler, özetler, kurallar ve reddedilmesi gereken durumlar. Koddan ayrı yazılmıştır; başka bir araç da uygulayabilir | [G1 belirtimi](protocol/governance/g1/README.md) |
| **Açık test vektörleri** | Beklenen hükmü belli sabit durumlar ile özet ve imzalar için bayt düzeyinde örnekler. Başka bir uygulama bizimkini çalıştırmadan kendi sonucunu karşılaştırabilir | [Vektörler](protocol/governance/g1/vectors/README.md), [uygulayıcı rehberi](docs/governance/g1-implementer-guide.md) |
| **Örnek uygulama** | `aip`: Go ile yazılmış bir komut satırı aracı. Tek dosya, bağımlılıkları depoda, çevrimdışı derlenir ve çalışır | [Derleme ve test](docs/cli/build.md) |
| **Şablonlar** | Kendi deponuza kopyalayacağınız örnek politika, ajan talimat dosyaları, persona belgeleri ve CI iş şablonları | [Kurulum listesi](templates/g1/README.md) |

AIP barındırılan bir hizmet değildir; bizim tarafımızda hiçbir şey çalışmaz. Aracı siz derler, kendi bilgisayarınızda ve kendi CI'ınızda çalıştırırsınız. Bu sayfadaki "G1", burada yayımlanan parçanın adıdır: yönetişimli değişiklik kapısı. Henüz ikinci, bağımsız bir uygulama yoktur.

## Bir değişiklik nasıl ilerler

```mermaid
flowchart LR
    A[Analiz] --> D[Tasarım] --> V[Geliştirme] --> R[İnceleme] --> Q[Test] --> S[Güvenlik] --> F{{Son insan onayı}}
    F --> M([Birleştirme])
    R -. gerekçeyle geri gönder .-> V
    R -. gerekçeyle geri gönder .-> D
    Q -. geri gönder .-> V
    S -. geri gönder .-> V
```

Her aşama her değişiklikte çalışır. Hiçbiri atlanamaz. Riske göre değişen tek şey **her aşamadan sonraki kapıyı kimin işlettiğidir**: makine kontrolü ya da insan.

| Risk seviyesi | Nasıl belirlenir | İnsanın işlettiği kapılar (örnek politika) |
|---|---|---|
| **Düşük** | Yalnızca politikanın düşük saydığı yollar (örneğin dokümantasyon) | İnceleme, son onay |
| **Orta** | Varsayılan | Analiz, tasarım, inceleme, son onay |
| **Yüksek** | Politikanın yüksek saydığı yollar (kimlik doğrulama, ödeme, politikanın kendisi) | Bütün kapılar, her birinde iki onaycı |

Risk seviyesi **değişikliğin dokunduğu dosyalardan hesaplanır**. Yazar seviyeyi yükseltebilir, düşüremez. Düşürmek için politikanın yetkilendirdiği birinin imzalı onayı gerekir.

## Kapının verdiği güvence

| Kapı şu durumda birleştirmeyi engeller | Neden önemli |
|---|---|
| bir aşama ya da çıktısı eksikse | Analiz ve tasarım olmadan kod olmaz |
| zorunlu bir kontrol başarısızsa ya da yoksa | Test, lint ve güvenlik taraması yalnızca tam bu kod üzerinde geçtiyse sayılır |
| insan onayı eksik, sahte, süresi dolmuş ya da başka içerik için imzalanmışsa | Onay, onaycının gördüğü şeyi kapsar; başkasını değil |
| bir onayın kapsadığı içerik imzadan sonra değiştiyse | Kodu kapsayan onaylar (geliştirme, inceleme, QA ve bir insan yürütüyorsa güvenlik ile son onay) onaylanan içeriğe bağlıdır. İçerik değişirse onay geçersiz olur ve yeniden verilmesi gerekir. Yalnızca onay dosyalarını ekleyen bir commit değişiklik sayılmaz ([§2.4](protocol/governance/g1/README.md#24-caller-supplied-inputs)). Analiz ve tasarım onayları ise kendi çıktısını, kararları, politikayı, riski ve o aşamanın olaylarını kapsar; sonradan yazılan kodu değil |
| katkıcıların oyları çıkarılınca yeterli oy kalmıyorsa veya inceleyen geliştirici kimliğini kullanıyorsa | Kimse kendi işini onaylayamaz: değişikliğe katkı vermiş bir hesabın onayı sayılmaz. CI, pull request sahibini, gönderen herkesi ve her commit'e bağlı hesapları bildirir. İnceleyen ile geliştirici beyan ettikleri kimliklerle karşılaştırılır |
| engelleyici bir soru hâlâ açıksa | Ajan sorar; önemli konuda tahmin yürütmez |
| değişiklik kendi denetimini zayıflatmaya çalışıyorsa | Politika korumalı hedef daldan okunur. Katmanlı pilotta ön denetim ayrıca sabitlenmiş bir üst politikayı ihlal eden öneriyi reddeder |
| geri gönderilen aşama yeniden yapılıp teslim edilmediyse | İnceleme dönüşü isteğe bağlı değildir |

Son insan onayı tabandır: hiçbir politika onu kaldıramaz.

## Yapı taşları

```mermaid
flowchart TB
    subgraph Company["Şirket (korumalı dal)"]
        P["Politika<br/>aşamalar · personalar · risk kuralları · onaycılar"]
        L["Üst katmanlar<br/>kurum → alan → proje"]
    end
    subgraph Work["Pull request"]
        C["Değişiklik kaydı<br/>çıktılar · kararlar · olaylar"]
        K["Kod"]
        AP["İmzalı onaylar"]
    end
    subgraph CI["Güvenilir CI"]
        SUB["Konu belgesi<br/>commit'ler · değişen yollar · yazar"]
        CH["Kontrol sonuçları"]
    end
    P --> G
    L --> G
    C --> G
    K --> SUB
    AP --> G
    SUB --> G
    CH --> G
    G{{"aip gate check"}} -->|çıkış 0| OK([Birleştirme serbest])
    G -->|çıkış 4| NO([Engellendi, gerekçeleriyle])
```

<details>
<summary><b>Personalar</b> — rol talimatından fazlası</summary>

Persona, şirketin kayıt defterindeki bir girdidir: amacı, onu insanın mı ajanın mı doldurabileceği, okumak zorunda olduğu kaynaklar, kullanabileceği araçlar ve kime danışacağı. Örnek politika altı persona ile gelir (teknik lider, mimar, geliştirici, inceleyici, test, güvenlik). Veritabanı yöneticisi ya da uyum sorumlusu gibi kendi personalarınızı koda dokunmadan eklersiniz.

</details>

<details>
<summary><b>Kaynaklar</b> — persona başına şirket bilgisi</summary>

Her persona başvurması gereken kaynakları listeler (örneğin Confluence'taki mühendislik standartları, Jira ya da Azure DevOps'taki iş kalemleri). Aşama hangi kaynağın hangi sürümünü kullandığını kaydeder. `templates/g1/mcp/` kaynakların MCP sunucularına nasıl eşleneceğini gösterir: salt okunur, depoda kimlik bilgisi olmadan.

</details>

<details>
<summary><b>Kararlar</b> — sorular ve varsayımlar kayıt altında</summary>

Emin olmayan ajan ya **engelleyici soru** kaydeder (açık olduğu sürece birleştirmeyi engeller; ona bağlı iş bir insanın yanıtını bekler, yanıt da o aşamanın kapısını bir insan onayladığında bağlayıcı olur) ya da **varsayım** kaydeder (iş sürer; varsayım son onaycıya gösterilir). İkisi de onaycıların imzaladığı içeriğe bağlanır.

</details>

<details>
<summary><b>Yaşam döngüsü</b> — iş kimde, nerede kaldı</summary>

Değişiklik kaydı zincirli bir olay günlüğü taşır: üstlen (claim), devret (handoff), bırak (release), teslim et (submit), geri gönder (return), yeniden aç (reopen). `aip gate status` her aşamanın durumunu, sahibini ve sıradaki geçerli adımları gösterir; yeni bir oturum ya da yeni bir kişi sohbet geçmişi olmadan kaldığı yerden devam eder.

</details>

<details>
<summary><b>İmzalı onaylar</b> — tam olarak onaylanan şeye bağlı</summary>

Onay; değişiklik, kapı, onaylanan içeriğin özeti, politika özeti, geçerlilik aralığı ve zorunlu gerekçe üzerine atılmış bir Ed25519 imzasıdır. `aip gate subject` onaycı için bir özet basar: hesaplanan risk, değişen yollar, kararlar, kontrol sonuçları.

</details>

## Hızlı başlangıç

Yaklaşık beş dakikada tek bir dosya derler, kapıyı eksiksiz bir örnek değişiklik üzerinde çalıştırır, neden engellediğini okur, sonra bir kuralı kendiniz bozup kapının bunu adıyla yakaladığını görürsünüz.

**Gerekenler:** Git ve Go 1.27.5. Hiçbir şey indirilmez: bütün bağımlılıklar depodadır. Hazır derlenmiş dosya henüz yoktur. Komutlar POSIX kabuğu içindir; Windows'ta Git Bash yeterlidir.

**1. CLI'ı derleyin**

```sh
git clone https://github.com/barisakdas/aip.git
cd aip
export GOTOOLCHAIN=local GOWORK=off GOPROXY=off GOSUMDB=off GOFLAGS= CGO_ENABLED=0
go build -mod=vendor -tags aip_verifier_only -o aip ./cmd/aip
./aip --help
```

`export` satırı yalnızca derlemeyi çevrimdışı ve tekrarlanabilir tutar: yerel Go araç zinciri, modül vekili yok, çalışma alanı yok. `aip_verifier_only` salt okunur doğrulayıcıyı derler: değişiklik kaydı yazan komutlar kapalıdır. Windows'ta dosyaya `aip.exe` adını verin (`-o aip.exe`) ve aşağıdaki komutlarda bu adı kullanın; PowerShell'de değişkenleri `$env:AD = 'değer'` biçiminde verin. Denetimli, tekrarlanabilir derleme [docs/cli/build.md](docs/cli/build.md) içinde anlatılır.

**2. Kapıyı hazır örnek üzerinde çalıştırın**

[examples/g1-walkthrough/](examples/g1-walkthrough/) eksiksiz bir değişikliktir: şirket politikası, farklı ajanların ve bir insanın yazdığı altı aşama çıktısı, olay günlüğü, kod ve CI'ın değişiklik hakkında bildirdikleri.

```sh
./aip gate check examples/g1-walkthrough/request.json
```

Komut 4 koduyla çıkar ve hükmü basar. Çıktıdan bir bölüm:

```text
aip gate check: blocked
risk: medium
gate g-analysis human blocked 0/1 GATE-APPROVALS-MISSING
gate g-design human blocked 0/1 GATE-APPROVALS-MISSING STG-DEPENDENCY-BLOCKED
gate g-develop auto blocked 0/0 STG-DEPENDENCY-BLOCKED
gate g-final human blocked 0/1 GATE-APPROVALS-MISSING
```

Nasıl okunur:

- `risk: medium` değişen yollardan hesaplanmıştır; yollar `path` satırlarındadır.
- Her `gate` satırı bir kapıdır: kimin işlettiği (`human` ya da `auto`), durumu, sayılan ve gereken onay sayısı ve gerekçe kodları.
- `GATE-APPROVALS-MISSING`: bu kapıyı bir insanın imzalaması gerekir ve kimse imzalamamıştır. `STG-DEPENDENCY-BLOCKED`: önceki aşama henüz geçmemiştir, bu aşama onu bekler.
- Her `finding` satırı bir gerekçeyi, ilgili aşama ya da dosyayla birlikte yineler.

Özel anahtarlar depoya konmadığı için örnek onay içermez. Dolayısıyla burada doğru yanıt `blocked` olur. Aynı dosyada `./aip gate status` her aşamanın nerede olduğunu ve sırada kimin ne yapabileceğini gösterir; `./aip gate subject` onaycının imzadan önce okuduğu özeti basar.

**3. Bir kuralı bozun, kapının yakaladığını görün**

Örnek bozulmasın diye bir kopya üzerinde çalışın.

```sh
cp -r examples/g1-walkthrough /tmp/aip-demo
echo "One more requirement." >> /tmp/aip-demo/head/.ai/changes/chg-0042/design.md
./aip gate check /tmp/aip-demo/request.json
```

Tasarım belgesi teslim edildikten sonra değiştirildi. Çıktıya bir satır eklenir:

```text
finding STG-DIGEST-MISMATCH stage=design ref=design.md
```

Şimdi analiz belgesini silin; analizi atlayan bir ajan depoyu böyle bırakırdı:

```sh
rm /tmp/aip-demo/head/.ai/changes/chg-0042/scope-and-impact.md
./aip gate check /tmp/aip-demo/request.json
```

```text
finding STG-DELIVERABLE-MISSING stage=analysis ref=scope-and-impact.md
```

**4. Geçen bir değişikliği ve öteki retleri görün**

Açık test vektörleri aynı örneği kapıdan defalarca geçirir; her seferinde tek bir şey değişmiştir:

```sh
go run -mod=vendor ./scripts/g1-vectors -aip ./aip
```

Her satır bir durumdur. `PASS`, kapının belirtimin beklediği hükmü verdiği anlamına gelir; çoğu durumda beklenen hüküm rettir. Bakılacak üç durum:

- `agent-contribution` ve `human-contribution` eksiksiz, onaylanmış değişikliklerdir. Kapı bunlara izin verir.
- `contributor-self-approval`: onaycı aynı zamanda değişikliğe katkı verenlerden biridir. Kapı bu onayı saymaz ve değişikliği engeller.
- `invalid-signature`: onayın imzası doğrulanmaz. Kapı değişikliği engeller.

Durumların neyi kapsadığı [vektör sayfasında](protocol/governance/g1/vectors/README.md) listelenir. Onayları kendiniz imzalayıp örneği `pass` sonucuna götürmek için [adım adım örneğin 5. adımını](examples/g1-walkthrough/README.md) izleyin. Bunun için geliştirme derlemesi (`-tags aip_verifier_only` olmadan) ve OpenSSL gerekir.

**5. Kendi deponuza kurun**

[templates/g1/README.md](templates/g1/README.md) içindeki listeyi izleyin. Kısaca:

1. Örnek politikayı `.ai/standards/aip-governance.yaml` olarak kopyalayın; personaları, risk kurallarını, kontrolleri ve onaycıları düzenleyin.
2. Gereken ajan adaptörlerini (`AGENTS.md`, `CLAUDE.md`, `.github/copilot-instructions.md`, `GEMINI.md`) ve persona belgelerini kopyalayın.
3. Zorlamayı kurun: dal koruması ve pull request yazarının değiştiremeyeceği bir CI işi. Bu iş kapıya kimlerin katkı verdiğini de bildirmelidir; bunu PR sahibini, tüm gönderenleri ve eşlenen yazar ile committer hesaplarını kapsayan [korumalı v2 toplayıcı](docs/governance/g1-enforcement.md#protected-identity-collectors) yapar. GitHub'ın paylaşılan Actions App'i tek başına desteklenmez. Korumalı workflow, GitLab ve Azure DevOps şablonları deneysel durumdadır. Bu kurulum şimdiye dek yalnızca sentetik bir pilotta denendi: [GitHub Free pilot sonuçları](docs/governance/g1-free-pilot.md).
4. İlk değişikliği bütün aşamalardan geçirin.

## Komutlar

Salt doğrulayıcı derlemesinde deneysel `change` yazma komutları kapalıdır. Salt okuma ve prova işlemleri kullanılabilir.

| Komut | Ne yapar |
|---|---|
| `aip change init` | Yeni değişiklik için değişiklik kaydını (`change.yaml`) başlatır |
| `aip change claim`, `submit`, `handoff`, `release`, `return`, `reopen` | Bir yaşam döngüsü olayını kaydeder; `submit` aşama girdisini ve çıktı özetini de yazar. Bir değişikliğe aynı anda tek yazıcı (kilit dosyası; `CHG-LOCKED` komutu yeniden çalıştırın demektir) |
| `aip change decision add`, `decision resolve` | Soruları, varsayımları ve kararları kaydeder ve yanıtlar |
| `aip change approve` | Bir insan onayı kendi anahtarıyla imzalar; dosya `approvals/` altına yazılır (politika katmanları için `--parent-policy`) |
| `aip change repin` | Hedef dala bir politika değişikliği birleştikten sonra kaydı yeni politikaya sabitler ve yeniden imzalanması gereken onayları listeler |
| `aip change convert --format json` | `change.yaml` dosyasına sığmayan bir kaydı (yaklaşık 100-120 olay ve karar) `change.json` dosyasına taşır; geri dönüşü yoktur |
| `aip change status`, `check` | İstek dosyası yazmadan değişiklik için `gate status` ve `gate check` çıktısı; `--change` verilmezse `.ai/changes/` altındaki tek değişikliği ya da `--subject` ile pull request'in eklediği değişikliği kullanır |
| `aip gate status <request.json>` | Değişiklik nerede: aşama durumları, sahipler, sıradaki geçerli adımlar |
| `aip gate event <event-request.json>` | Değişiklik kaydına eklenecek sıradaki yaşam döngüsü olayını üretir |
| `aip gate subject <request.json>` | Özetler ve imzadan önce okunacak onay özeti |
| `aip approval sign <sign-request.json>` | Onayı onaycının kendi anahtarıyla imzalar |
| `aip gate check <request.json>` | Hüküm: çıkış `0` geçti, çıkış `4` engellendi |
| `aip validate`, `aip resume check` | Proje ve oturum belgelerinin yapısal doğrulaması |

Makinece okunur çıktı için komuttan önce `--json` ekleyin. CLI ağa çıkmaz, alt süreç çalıştırmaz, dosya yazmaz; tek istisna `change` komutlarıdır (`gate`, `change status` ve `check` değil): yalnızca `.ai/changes/<changeId>/` altına yazarlar.

## Proje durumu

> [!IMPORTANT]
> AIP bir **taslaktır**. Buradaki hiçbir şey kararlı sürüm ya da uyumluluk iddiası değildir.

| Parça | Durum |
|---|---|
| Çekirdek sözleşme tasarımı (RFC ve mimari karar kayıtları; geliştirme deposunda durur) | Kabul edildi |
| Yönetişimli değişiklik kapısı, G1 ([belirtim](protocol/governance/g1/README.md)) | **Öneri aşamasında**: yazıldı ve yerelde test edildi, henüz sözleşme olarak kabul edilmedi |
| CLI'ın komut sözleşmesi (revizyon `ic02-cli-4`) | Önerilmiş revizyon, henüz kabul edilmedi |
| G1 deneysel önizleme ([kapsam](docs/governance/g1-preview.md), [komut ve platform matrisi](docs/governance/g1-support-matrix.md)) | Taslak; proje sahibinin kararını bekliyor. Matris önerilmiş ve deneysel |
| GitHub Free uygulama profili | Sentetik pilotta gerçek birleşme ve ret gözlendi. [Pilot kanıtı ve kapsamı](docs/governance/g1-free-pilot.md) |
| CI şablonları (GitHub, GitLab, Azure DevOps) | Yazıldı, **gerçek bir barındırma hizmetinde henüz çalıştırılmadı** |
| Çekirdek yaşam döngüsü komutları (`claim`, `transition`, `handoff`, `status`, `next`) | Ayrılmış, yazılmadı |
| Kurulum paketi, imzalı sürümler | Yok |

**Güvenmeden önce bilmeniz gereken sınırlar:**

- Kapı kurallara uyulduğunu denetler. Bir analizin ya da tasarımın iyi olup olmadığına karar vermez.
- Zorlama için dal koruması ve pull request yazarının değiştiremeyeceği bir CI işi gerekir. Bunlar yoksa kapı yalnızca tavsiyedir.
- İmza bir anahtara sahip olunduğunu kanıtlar, kişinin kimliğini değil. Anahtarın saklanması şirketin sorumluluğudur.
- Yaşam döngüsü olaylarını pull request'in yazarı beyan eder. Onaydan sonra değiştirilirse fark edilir; kimin yaptığının kanıtı değildir. Onları bağlayan onaylardan önce yazar bütün kaydı tutarlı biçimde yeniden yazabilir, örneğin her olayın tarihini geriye alabilir.
- Ajan kimlikleri beyandır. Tek ajan iki rolü de üstlenebilir. Hesap dışlamaları ve imzalar süreç yalıtımını kanıtlamaz.
- Kaynak atıfları beyan edilen kullanımı kaydeder. Kapı erişimi veya izinlerin uygulanmasını doğrulayamaz.
- Pilot entegrasyonu tek bir pilot depoya sabittir. Yeniden kullanılabilir bir GitHub entegrasyonu vaat edilmez.
- Pilot, GitHub web düzenleyicisinin `web-flow` adına yazdığı tek ebeveynli commit'leri reddeder. Yalnızca doğrulanmış iki ebeveynli web birleştirmesine izin verilir. Bkz. [G1 önizleme](docs/governance/g1-preview.md#known-limits-of-the-pilot-integration).

İster bazındaki doğrulama kayıtları iç kayıttır ve bu dağıtımda yer almaz; kanıtın neyi gösterip neyi göstermediğini [tehdit modeli](docs/governance/g1-threat-model.md) anlatır.

## Vizyon

Yazılım ekipleri ajan değiştirmeye devam edecek. Şirketler her seferinde mühendislik kurallarını yeniden yazmak ya da bir aracın talimat dosyasının okunduğuna güvenmek zorunda kalmamalı.

AIP değişmeyen katman olmayı hedefler:

- **Katmanlı standartlar**: kurum, alan, proje, depo. Alt katman bir kuralı sıkılaştırabilir, gevşetemez.
- **Açık persona kayıt defteri**: şirket gerçekte nasıl çalışıyorsa ona göre genişletir.
- **Her ajanın erişebildiği şirket bilgisi**: beyan edilmiş, salt okunur kaynaklar üzerinden.
- **Riskin düşük olduğu yerde hız, yüksek olduğu yerde insan**; hiçbir aşama kaldırılmadan.
- **Makinenin denetleyebildiği kanıt**, insanın vermesi gereken yargıdan ayrı tutulur.
- **Uygulamadan bağımsız belirtim** ve uyumluluk test paketi: başka araçlar da AIP'yi uygulayıp bunu kanıtlayabilsin.

Dağıtımın doğrulanması, bağımsız uygulamalar arası uyumluluk, kimliği doğrulanmış yaşam döngüsü olayları, canlı kaynak entegrasyonları ve imzalı sürümler açık.

## Belgeler

Aşağıdaki belgeler İngilizcedir.

| Belge | Amaç |
|---|---|
| [G1 belirtimi](protocol/governance/g1/README.md) | Kapının kuralları, belgeleri, özetleri ve senaryoları |
| [Kurulum listesi](templates/g1/README.md) | Şablonlar ve kurulum adımları |
| [Zorlama rehberi](docs/governance/g1-enforcement.md) | Güven sınırı, CI kurulumu, tehdit tablosu |
| [Hız ve risk](docs/governance/g1-speed-and-risk.md) | Seviyeler makine kontrolü ile insan kapısını nasıl dengeler |
| [Adım adım örnek](examples/g1-walkthrough/) | Baştan sona eksiksiz bir değişiklik |
| [Derleme ve test](docs/cli/build.md) | CLI'ın tekrarlanabilir derlemesi |
| [Değişiklik günlüğü](CHANGELOG.md) ve [sürümleme](docs/VERSIONING.md) | Neler değişti; bir sürüm numarası neyi vaat eder, neyi etmez |
| [Uygulayıcı rehberi](docs/governance/g1-implementer-guide.md) ve [test vektörleri](protocol/governance/g1/vectors/README.md) | Başka bir uygulama yazıp hükümlerini karşılaştırmak için |
| [Tehdit modeli](docs/governance/g1-threat-model.md) | Kapı neye karşı korur, neye karşı koruyamaz |
| [Önizleme kapsamı](docs/governance/g1-preview.md) ve [destek matrisi](docs/governance/g1-support-matrix.md) | Bu önizleme komut ve platform bazında neyi kapsar |
| [GitHub Free pilotu](docs/governance/g1-free-pilot.md) | Sentetik pilotun gösterdikleri |
| [Lisans kararı, ADR-024](docs/adrs/AIP-ADR-024.md) | Neden Apache-2.0 |

**Bu dağıtımda olmayanlar.** RFC taslağı, çekirdek sözleşme, öteki mimari karar kayıtları, yol haritası, iş listesi ve iç karar ile doğrulama kayıtları geliştirme deposunda kalır. Bu dağıtım G1 kapısını içerir: belirtimi, örnek CLI'ı, testleri, şablonları ve yukarıdaki belgeleri. Her dışlamanın gerekçesi [neyin seçildiği ve neden](scripts/release/snapshot-scope.md) belgesindedir. Daha geniş çekirdek protokol üzerindeki çalışma kendi planıyla sürer; burada G1 dışında hiçbir şey iddia edilmez.

## İlkeler

- Proje standartları tek kaynakta durur; ajandan ve sağlayıcıdan bağımsızdır.
- Gözlemlenebilir isterler uygulamadan önce tanımlanır.
- Nesnel kontroller için güncel ve kabul edilebilir araç kanıtı istenir.
- İnsan yetkilendirmesi teknik doğrulamadan ayrı tutulur.
- Görev durumu, kararlar ve kanıtlar oturumlar arasında korunur.
- Çekirdek taşınabilir ve yerel önceliklidir; zorunlu bulut hizmeti ya da yapay zekâ SDK'sı yoktur.

## Katkı ve güvenlik

Pull request açmadan önce [CONTRIBUTING.md](CONTRIBUTING.md) dosyasını okuyun. Güvenlik açıklarını [SECURITY.md](SECURITY.md) içinde anlatıldığı gibi özel olarak bildirin. Gizli anahtar, özel yazışma ya da üçüncü tarafa ait özel malzeme eklemeyin.

## Lisans

AIP, [Apache License 2.0](LICENSE) ile lisanslanmıştır. Telif satırı [NOTICE](NOTICE) dosyasında, bağımlılıkların lisansları [THIRD_PARTY_NOTICES.md](THIRD_PARTY_NOTICES.md) dosyasındadır. Lisansı [ADR-024](docs/adrs/AIP-ADR-024.md) seçmiştir; sahibin hak beyanı bir iç karar kaydıdır (IC-13) ve bu dağıtımda yer almaz. Proje adları ve "AIP uyumlu" iddiası lisans kapsamında değildir.

Lisans sürüm demek değildir: yönetişim, imzalama, sürümleme ve destek taahhüdü o kayıt altında açıktır; kararlı sürüm iddia edilmez.
