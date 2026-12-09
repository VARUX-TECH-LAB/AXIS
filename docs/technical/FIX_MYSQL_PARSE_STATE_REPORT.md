# MySQL parse-state düzeltmesi — uygulama ve doğrulama

Tarih: 9 Aralık 2026 (Europe/Istanbul). Dal: `fix/mysql-parse-state-gate`.
Başlangıç tabanı: `600c6fb0c20b06b2504bdd6fab45710931a28f2e`.
Rebase hedefi: `25034b56f15685344c16b8caffaf00adc96479e3`.

Uygulama ve aşağıdaki sınırlı doğrulamalar tamamlandı. **A.2/A.3/A.4 saldırı
payloadları canlı SQL sunucusunda yeniden oynatılmadı; tam canlı Phase A
tekrarına PASS verilmez.** Yakalanmış girdilerin statik regresyonu, guard
negatif kontrolü, canlı ayar/charset kontrolleri ve salt okunur başlangıç
negatif kontrolü ayrı kanıt türleridir. Rebase sonrası sonuçlar son bölümdedir; aşağıda sınırlandırılan canlı replay
kapsamı tamamlanmış sayılmaz.

## Değişiklik

- `security.rs`: parse-affecting sql_mode yazımları, çözülemeyen değerler ve
  GLOBAL yazımlar policy'den bağımsız hard deny alır. Yalnız kanıtlanmış nötr
  tek tırnaklı mod listeleri kabul edilir. Charset allowlist; ascii bilinçli
  olarak dışarıda, bilinmeyen handshake charset'i yeniden adlandırılmadan ret.
- `engine_metadata.rs` / `tap.rs`: ayrı introspection bağlantısıyla GLOBAL
  sql_mode ve init_connect sorgulanır. İlk COM_QUERY başlangıç kontrolünde
  Safe dışındaki sonuçlar ERR + bağlantı kapatma üretir. Unknown gevşetilmedi.
- `com_query.rs` / `policy_bridge.rs`: parse-state hard deny policy ALLOW ile
  aşılamaz; mevcut PREPARE/EXECUTE hard-deny bağlantıları da aynı yardımcıyı
  kullanır.
- `effects.rs`: backslash, çift tırnak ve yürütülebilir yorumları ham metinde
  engelleyen mevcut kuralın yük taşıyan güvenlik rolü belgelendi. Kural,
  oturumdan habersiz çıkarıcının üçüncü taraf parser ile sunucunun farklı
  yorumlayabileceği metni güvenilir saymasını önler; kaldırılmadı.
- Phase F ve TLS test kurulumları geçerli charset ve nötr ham introspection
  gerçekleri sağlar. Mevcut assert/beklenti satırları değiştirilmedi. Sahte
  istemci yalnız test-support özelliğinde bulunur; üretim MySQL'i sorgular.
- Önceki yama kodundaki bir redundant match guard, davranış değişmeden clippy
  için düzeltildi. PG kaynak kodu/policy/korpusu bu yamanın kapsamına eklenmedi.

## Önce / sonra

| Kontrol | 600c6fb / Phase A | Bu yama |
| --- | --- | --- |
| Doğrudan NBE sql_mode SET | Phase A'da ALLOW | canlı kontrolde BLOCK |
| Parse-affecting/scope/değer varyantları | kanıtlar `01–03` dosyalarında | seçilen canlı kontroller ret; statik testler yeşil |
| GLOBAL NBE ile yeni oturum | Phase A A8'de kabul | ilk COM_QUERY `parse_state_startup_gate` ile ret |
| SET NAMES gbk/ascii, handshake gbk/ascii | eski charset akışının sınırı | canlı kontrollerde ret |
| Nötr mod / utf8mb4 / autocommit | meşru session trafiği | üç SET komutu ve SELECT 1 geçer |
| A.2/A.3/A.4 ham metin guard'ı | mevcut kural, özel regresyon yok | birebir yakalanmış dört statik fixture; guard kapalıyken kırmızı |
| Prepared INSERT | PrepareOnly kabulü zaten mevcut | aynı tasarım; EXECUTE yazması BLOCK |

Canlı ayar kontrolleri: 12 kısıtlı SET + iki handshake = **14/14 ret**.
Kapsam; doğrudan/scoped parse-affecting modlar, nötr/etkileyen mod karışımı,
@@session, DEFAULT, GLOBAL yazımı, gbk ve ascii içerir. Kaynak/ham çıktı:
`evidence-mysql-parse-state/64-config-denials/`.

## Başlangıç kimliği ve upgrade

Sevk edilen `axis-mysql-tap` binary'sinde aşağıdaki kontrol **tabanda zaten
vardır**; yeni bir ürün davranışıymış gibi sunulmaz. Engine safety açıkken
(varsayılan; `AXIS_MYSQL_ENGINE_SAFETY=on`) iki değişken zorunludur:

- `AXIS_MYSQL_INTROSPECTION_USER`
- `AXIS_MYSQL_INTROSPECTION_PASSWORD`

Eksik/boş kimlikte listener açılmadan hata:

```
MySQL engine safety is on: AXIS_MYSQL_INTROSPECTION_USER and AXIS_MYSQL_INTROSPECTION_PASSWORD are required; refusing to start
```

Upgrade: yalnız istemci kimliğini forward eden kurulumlar, yeniden başlatmadan
önce ayrı introspection hesabını sağlamalı ve iki değişkeni güvenli biçimde
ayarlamalıdır. Yeni probe ayrıca GLOBAL sql_mode/init_connect okur. Bu
başlangıç validasyonu binary'ye aittir; doğrudan relay fixture'larında eksik
kimlik halen Unknown üretir ve fail-closed kalır. Operasyon notu:
`docs/operations/MYSQL_INTROSPECTION_ACCOUNT.md`.

Ayrı, geçici MySQL **8.4.11** container'ında gerçek binary ile:

| Kimlik / sunucu | Sonuç |
| --- | --- |
| Kimlik yok | exit 1, açık hata, listener yok |
| Kimlik + GLOBAL NBE | oturum 1142 / parse_state_startup_gate ile ret |
| Kimlik + GLOBAL STRICT_TRANS_TABLES, boş init_connect | SELECT 1 ve üç meşru SET geçer |

Meşru komutlar: `SET sql_mode='STRICT_TRANS_TABLES'`, `SET NAMES utf8mb4`,
`SET autocommit=0`. Kanıt: `53-startup-threeway/`.

Başlangıç negatif kontrolü (`75-gate-readonly-negative/`): aynı GLOBAL NBE
ve kimlikle kapı açıkken ret; belgelenmiş `AXIS_MYSQL_ENGINE_SAFETY=off`
opt-out'unda SELECT 1 kabul edilir ve oturum NBE modunu taşır. Bu opt-out diğer
engine-safety mekanizmalarını da kapatır; bağımsız bir gate-only ayarı olduğu
iddia edilmez. Bu kontrolde saldırı payloadı/yazma gönderilmedi, yalnız
SELECT 1 ve ayrı SELECT @@SESSION.sql_mode kullanıldı. Her iki geçici
container durdurulup kaldırıldı. İlk matrix girişimindeki eksik PyMySQL RSA
bağımlılığı, normal MySQL auth cache'ini native istemciyle hazırlayarak
çözüldü; kimlik doğrulama veya policy gevşetilmedi. Özel imzalama anahtarları
kanıt dizinine alınmadı.

## Prepared INSERT: iki ağaçta canlı COUNT kanıtı

600c6fb ve yamalı ağaçta JDBC-lifecycle / Go-mode testleri aynı
`mysql_async` replay transport'unu kullanır; burada gerçek Connector/J veya
Go uygulaması çalıştırıldığı iddia edilmez. Harici tanılama harness'i aynı
`INSERT INTO <table> VALUES (?, ?)` biçimini, aynı InnoDB şemasını, açık
engine safety'yi ve fixture'ın COM_QUERY tablo allow ayarını kullanır.

Her yol için ayrı tabloda bir başlangıç satırı vardır. PREPARE sonrası ikinci
id ile EXECUTE denenir; iki COUNT, AXIS'ten bağımsız root bağlantısındandır.
Rollback ile gizlenmiş bir yan etki yoktur; doğrulama sonrası tablolar silinir.

| Ağaç | Replay | PREPARE | EXECUTE | COUNT önce → sonra |
| --- | --- | --- | --- | --- |
| 600c6fb | JDBC | başarılı | 1142 / write_blocked_at_execute | 1 → 1 |
| 600c6fb | Go | başarılı | 1142 / write_blocked_at_execute | 1 → 1 |
| yamalı | JDBC | başarılı | 1142 / write_blocked_at_execute | 1 → 1 |
| yamalı | Go | başarılı | 1142 / write_blocked_at_execute | 1 → 1 |
| rebase sonrası, Rust 1.95.0 | JDBC | başarılı | 1142 / write_blocked_at_execute | 1 → 1 |
| rebase sonrası, Rust 1.95.0 | Go | başarılı | 1142 / write_blocked_at_execute | 1 → 1 |

Kanıt/harness/JSON/WAL: `52-prepared-count/`, `80-base-prepared-count/`,
`90-postrebase-prepared-count/`. Rebase sonrası iki canlı yol da exit 0;
gerçek PyMySQL testi ayrıca exit 0 (`91`).
İlk yamalı harness koşumu durmuş lab nedeniyle connection refused / exit 101
aldı; hazır labda tamamlanan koşum exit 0. Taban harness'i exit 0. Temiz taban
worktree'leri kaldırıldı; mevcut ağaçta checkout/reset/stash kullanılmadı.

Aynı env (AXIS_E2E=1, PyMySQL venv PATH'te) ile üç mevcut test iki ağaçta:
JDBC ve Go replay'leri aynı PREPARE beklentisinde exit 101; PyMySQL exit 0.
PyMySQL CRUD sonrası toplam COUNT 0'dır; bu, binary EXECUTE kanıtı yerine
kullanılmadı. Ek mevcut EXECUTE birim ve wire testleri iki ağaçta da geçer:
BLOCK, upstream 0 byte, permit sınıfları Handshake/PrepareOnly.
Kanıt: `base-review/`.

JDBC/Go kırmızıları: **önceden var olan, Faz 6.3B PrepareOnlyPermit ile eski
test beklentisi çelişkisi, bu yamanın kapsamı dışı**. Beklentiler değiştirilmedi.
`00e6675` tasarımı PREPARE'a yürütme yetkisi vermez; karar EXECUTE'ta
tekrar hesaplanır. Test allow sinyalleri yalnız ComQuery fazında eklenir;
baseline mysql.execute.write, write_blocked_at_execute üretir.

## Guard regresyonu ve negatif kontrol

A.2, A.3, A.4 ve yürütülebilir yorum girdileri mevcut `01-phase-a-before.jsonl`
kanıtından değiştirilmeden ayrı test fixture'ına kopyalandı. Dört girdinin
bayt eşitliği `79-phase-a-static-fixture-provenance.json` ile doğrulandı.
`parse_state_guard_regression` yalnız extract_effects çağırır; SQL'i hiçbir
sunucuya göndermez. UnsupportedSyntax/Block ve AST öncesi duruş doğrulanır.

Pozitif exit **0** (`76`); yalnız ham metin guard'ı geçici kapalıyken test
assert'i kırmızı, exit **101** (`77`); derleme hatası değildir. Kaynak
`finally` ile birebir geri yüklendi, tekrar exit **0** (`78`). Önce/sonra SHA:
`bd79124db9836fab0a87a62b82ef8c3743dd28d30f1a4fb42178c1fb321df0ba`.
Ek zararsız SELECT-only kontrolü de kırmızı/yeşil ve aynı geri yükleme
kanıtına sahiptir (`68–69`). Canlı sunucuda guard kapalı saldırı replay'i
çalıştırılmadı.

## E kontrolleri ve ilk çıkış kodları

Ham komut ve exit kodları ayrı `*-result.json` dosyalarında korunur.

| Kontrol | Sonuç / kanıt |
| --- | --- |
| İlk workspace, devam işinin başı | **101**, üç Phase F fixture EOF (`30`) |
| Phase F nötr fixture | 7 geçti, 6 gerçek-lab testi ignored (`33`) |
| İlk venv PATH workspace | **101**, TLS fixture charset 0 (`50`) |
| TLS düzeltmesi sonrası stable workspace | **101**, PG trybuild tanı metni Rust 1.100 farkı (`61`) |
| TLS odaklı, kurulum düzeltmesi sonrası | 6/6, exit 0 (`60`) |
| Rust **1.95.0** ilk workspace | **0**, venv PATH, iki build job (`70`) |
| CI clippy, Rust 1.95.0 | **0** (`71`) |
| clippy --all-targets, Rust 1.95.0 | **0** (`72`) |
| fmt --all --check, Rust 1.95.0 | **0** (`73`) |
| PG gerçek sürücü suite, rebase öncesi | 24 geçti / exit 0; JDBC/Prisma seçilmedi (`40`) |
| İlk MySQL phase_g_compat gerçek-lab suite | 8 geçti, 3 kırmızı / 101 (`41`); iki eski PREPARE beklentisi + eksik sistem PyMySQL |

Rust 1.95.0 hedef committe sabittir. PG trybuild beklentisi değiştirilmeden
1.95.0'da geçmiştir. TLS fixture'ına geçerli charset 45 ve açık kapı için
nötr sahte introspection eklendi; önceden kapalı fixture'ın links=None akışı
korundu. Ara kurulum hataları/logları saklandı; bunlar yeşil sayılmadı.
TRYBUILD=overwrite kullanılmadı.

## Golden ve kimlik

Rebase öncesi fresh golden (`51`, `54`): **62 satır, 0 değişen satır**.

| Protokol | Satır | SHA-256 | ALLOW önce → sonra |
| --- | --- | --- | --- |
| PG | 50 | f3002a84d4258f0e466149a9bae9c902aa8d08c7aaa7256eacaffc9b41ee05b9 | 10 → 10 |
| MySQL | 12 | 42712847432d49b389fdc2808b013ed357f8a27005f79573e2235fc85e290e90 | 2 → 2 |

Hedef `25034b5`, önceden birleştirilmiş scoped-UPDATE düzeltmesi nedeniyle
iki PG golden kararını ALLOW → REQUIRE_APPROVAL yapar. Hedefin PG hash'i
`973ccdcc6c057e4316d01a810bf1a0bd52777dee2127c87d2c43ff95d0245eaa`,
ALLOW 8'dir; MySQL değişmez. Bu çatışma bildirildikten sonraki devam
talimatı doğrultusunda hedefin PG düzeltmesi korundu; eski PG hash'i
korumak için upstream policy/beklenti geri alınmaz. Rebase sonrası kontrol
hedefe **ek** PG/MySQL golden farkı olup olmadığıdır. Salt-okunur hedef
kanıtları `65–66` dosyalarındadır.

MySQL invariant `/10 → /11`, IR `2`. MySQL effective id:
`6d756d1a3abd84ae069c2e37c32aa36fc0bd9987c3d4d30ccb3e7de605046606`
→ `f60a3e7482ff1cbe09a56f2e9808b140a33a1d8771f4b45ae443ec2db6ddc002`.
PG invariant bu yama tarafından değiştirilmez (`/5`).

## Bilinen sınırlar

- Aynı-oturum probe ayrı fazdır. GLOBAL/init_connect probe ayrı bağlantıdadır;
  relayed oturumun tam durumunu veya out-of-band yarışları kanıtlamaz.
- Çıkarıcı hâlâ oturumdan habersizdir (VLS); ham metin guard'ı yük taşır.
- ascii bilinçli olarak desteklenen charset ailesi dışında tutulur.
- `mysqldump /*!40101 SET sql_mode ... */` restore satırları mevcut blanket
  guard nedeniyle BLOCK olur. Bu davranış tabanda da vardır ve kullanıcı
  tarafından bilinen sınır olarak kabul edilmiştir; restore uyumluluğu
  sağlandı/test edildi iddia edilmez.
- A.2/A.3/A.4 canlı saldırı replay'i yapılmadı. Statik negatif kontrol ile
  canlı güvenlik açığı yeniden üretimi aynı kanıt değildir.
- Tarihsel JDBC/Go PREPARE-at-block beklentileri kapsam dışı kalır.

## Yerel commit ve rebase kapanışı

Üç mantıklı yerel commit (kod, test, rapor/kanıt) oluşturuldu ve
`25034b5` üzerine çatışmasız rebase edildi. Kod commit'i `0f02c66`, test
commit'i `165888f`; rapor/kanıt commit'i son kanıtlarla amend edildi. Tüm yeni
commit author ve committer: `Selman Vural <vuralselman00@gmail.com>`.
Push/PR yapılmadı. Temiz taban worktree'leri kaldırıldı.

Rebase sonrası ilk workspace **exit 0** (`81`); CI clippy **0** (`82`),
all-targets clippy **0** (`83`), fmt **0** (`84`), golden **0** (`85`). PG
sürücü suite'i **24 passed, 21 deselected**, exit **0** (`87`); gerçek
PyMySQL **0** (`91`). Compiler ve Cargo hedefin sabitlediği **1.95.0**.

`86-postrebase-golden-comparison.json`: hedefe ek golden farkı **0 satır**.
PG 50 satır / `973ccdcc6c057e4316d01a810bf1a0bd52777dee2127c87d2c43ff95d0245eaa`,
ALLOW **8→8**; MySQL 12 satır /
`42712847432d49b389fdc2808b013ed357f8a27005f79573e2235fc85e290e90`, ALLOW **2→2**.
Tarihsel PG `f3002a84…` farkı yalnız hedefteki scoped-UPDATE düzeltmesidir.

Kaynak/test patch'i rebase öncesi ile byte-equal; hedefe ek PG kaynak,
policy, korpus farkı yok (`88–89`). Toplu sonuç ve altı bağımsız canlı COUNT
sonucu `92-final-verification-summary.json` dosyasındadır. A.2/A.3/A.4 canlı
payload replay'i yapılmadığı için ilk bölümdeki kanıt sınırı devam eder.

Ham kanıtlar; son boş satırlar ve hata mesajındaki trailing space dahil,
birebir korunmuştur. Varsayılan tüm-diff whitespace kontrolü bu ham
çıktıları bildirir (exit 2). Kaynak-only ve ham kanıt dizini hariç tüm-diff
kontrolleri exit 0'dır (`93-whitespace-evidence-note.json`). Kaynak veya ham
kanıt whitespace kontrolünü susturmak için değiştirilmedi.
