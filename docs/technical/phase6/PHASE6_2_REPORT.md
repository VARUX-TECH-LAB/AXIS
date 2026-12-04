# AXIS Faz 6.2 — MySQL yapısal yürütme kapısı: DURDURULDU

2026-12-02 (Europe/Istanbul). Repo: `release-work/AXIS-public`.
Dal: `faz6/execution-gate`. İncelenen başlangıç HEAD'i: `8be899e`;
`main`: `3968c4d`. Başlangıç çalışma ağacı temizdi.

## Sonuç ve durdurma gerekçesi

**Faz 6.2 uygulanmadı. “MySQL'de yapısal yürütme kapısı” sağlandı iddiası yok.**
Kullanıcının “tasarım kararları uygulanamazsa DUR ve raporla” talimatı uyarınca,
üretim değişikliğinden ve A aşamasından önce duruldu. Mevcut yazıcı sahipliği,
M03/F-M01 ve F-M04 davranışları bu çalışmayla düzeltilmiş değildir.

Karar 10'un şu üç koşulu birlikte koşulsuz sağlanamıyor:

1. Gözlem yolu fail-open; WAL kalıcılaşmadan permit/gönderim mümkün.
2. Her tüketilen seq için zincirde karar/lifecycle olayı veya o seq'i kapsayan
   **imzalı** boşluk olayı bulunmalı; audit yazıcı kapalı hata vektöründe de
   sessiz forward olmamalı.
3. Ayrı permit-log/spool kurulmayacak; mevcut boşluk tamponu süreç belleğinde.

WAL yazıcısı kullanılamazken fail-open gönderim gerçekleşebilir. Aynı WAL'a
boşluk olayının yazılması da başarısız olur. Yazıcı düzelmeden süreç sonlanırsa
RAM'deki session/seq aralığı kaybolur. Sonraki süreç bu aralığı kesin olarak
bilemez; önceki kayıpları `unknown` diye belirtmek belirli bir seq aralığının
imzalı kanıtı değildir. Olaylara seq eklemek veya core writer sahipliği bu
kalıcılık çelişkisini tek başına çözmez. Sağlıklı kapatma sırasında bile disk
hatası sürüyorsa aynı problem vardır; process kill varsayımı gerekmiyor.

Bu, yalnız “asenkron kuyruk henüz boşalmadı” gözlemi değildir: aşağıdaki test
oturumun kapandığını, `flush` başarısızlığını, ayrı sürecin sonlandığını ve
sonraki süreçte WAL yeniden açılıp `flush` başarılı olduğunda bile kaydın geri
gelmediğini doğrular. Kararları kendiliğimden değiştirmedim. İddianın yalnız
aynı sürecin sağ kalıp yazıcının toparlandığı koşula bağlanması veya gönderim
öncesi kalıcı kayıt zorunluluğu getirilmesi verilen kararların değiştirilmesi
olurdu; bunlardan hiçbiri uygulanmadı.

## Tekrarlanabilir durdurma kanıtı

[Ham probe çıktısı](evidence-6.2/preflight-probe.txt),
[çalıştırılan test kaynağı](evidence-6.2/preflight_probe.rs.txt).
Gerçek TCP soketleri, gerçek `relay_session`, gerçek `MysqlSignedAudit`,
imzalı `AuditLogger` ve gerçek dosya izin hatası kullanıldı. Upstream **sentetik
MySQL protokol eşi**; gerçek MySQL 8.4 SQL yürütmesi veya permit sayımı değildir.
Greeting/HandshakeResponse/auth-OK tamamlandıktan sonra hata uygulanır;
greeting öncesi forward bulgusuna dayanmaz.

- Sağlıklı handshake olayları WAL'a yazılıp `flush` tamamlandı.
- Test WAL'ı `0400` yapıldı; append açılışının gerçekten hata verdiği assert edildi.
- İstemcinin `COM_QUERY SELECT 1` frame'i upstream soketinde **1 frame / 13 byte**
  olarak verbatim kaydedildi. Sentetik eşin OK cevabı istemciye döndü.
- `flush` hata verdi; snapshot: `lost_events=2`, `writer_failures=2`,
  `persisted_events=3`, `persisted_gaps=0`, `pending_gap=true`.
  Bunlar olay sayılarıdır; `2` kayıp olay, `2` statement/permit anlamına gelmez.
- Oturum kapatıldı; ikinci `flush` da hata verdi. WAL byte'ları başlangıçla aynı.
- Alt süreç normal sonlandı. Ana süreç WAL'ı tekrar yazılabilir yapıp yeni logger
  ve transport açtı. Yeni `flush` başarılı; `pending_gap=false`,
  `persisted_gaps=0`, `lost_events=0`. WAL hâlâ byte düzeyinde aynı; zincir
  doğrulayıcısı `ok=true`, fakat gönderilen sorgu ve onu kapsayan boşluk yok.

Korunan imzalı byte'lar:
[before-failure.wal](evidence-6.2/before-failure.wal),
[after-session.wal](evidence-6.2/after-session.wal),
[audit.wal](evidence-6.2/audit.wal),
[epoch kaydı](evidence-6.2/audit.epochs.log).
Geçici özel imzalama anahtarı kanıt dizinine alınmadı.

Kod dayanağı: `src/audit/mysql_transport.rs:20–35` boşluk bilgisini
`Mutex<Option<Gap>>` içinde tutar; `:176–187` flush/kapanış denemelerini yapar;
`:309–342` aynı logger yazamazsa boşluğu tekrar RAM'e koyar. `:333` zaten
`count_scope=process_local; prior_process_losses=unknown` sınırını beyan eder.
Bu sınır Faz 6.0 davranışını açıklıyor; istenen koşulsuz seq kapsaması kanıtı değil.

## A–E aşamalarının durumu

| Aşama | Durum | Yapılan / yapılmayan |
| --- | --- | --- |
| A — gate tipleri, mühürlü karar, trybuild | Başlanmadı | Mevcut evaluator/approval yerleşimi okundu; yeni API veya mühürleme yok. |
| B — core sahipliği, typestate, TLS | Başlanmadı | Mevcut split/unsplit, final drain ve TLS yolları okundu; writer taşınmadı. |
| C — komut permit'leri, M03/F-M04, byte conservation | Başlanmadı | Başlangıç parser ve kontrol davranışları ölçüldü; ret/gönderim kuralları değişmedi. |
| D — seq, olay alanları, boşluk, sayım | Durdurma engeli saptandı | Mevcut kalıcılık arızasının karşı örneği çalıştırıldı; seq eklenmedi. |
| E — fault matrisi, negatif kontrol, lint | Başlanmadı | Baseline clippy/fmt/deny çalıştırıldı; yeni bypass dedektörü kurulmadı. |

Tamamlanmış bir uygulama aşaması olmadığı için A/B/C/D/E tamamlandı commit'i
yoktur. Yalnız durdurma raporu ve kanıtlar commit kapsamındadır. Push yok.

## Tasarım kararlarından sapmalar

Üretim tasarımında sapma uygulanmadı. İstenen tam uygulama teslimi gerçekleşmedi;
karar 10 ile fault/sayım kapısının koşulsuz ifadesi arasındaki çelişki nedeniyle
durdurma talimatı işletildi. Fail-open gözlem ve fail-closed approval davranışı
aynen bırakıldı. Kalıcı onay olayı olmadan permit üretme yolu eklenmedi.

## Açık soru 1 — engine_safety üretimde kapatılabiliyor mu?

**Evet; yalnız test bayrağı değil.** `EngineSafetyConfig.enabled` public runtime
alanı; `cfg(test)` arkasında değil (`engine_metadata.rs:94–99`). Varsayılanı
`false` (`:125–128`). Mevcut `src/bin/axis-mysql-tap.rs:62–68` config'i yalnız
audit/TTY/log alanlarını verip `Default::default()` kullanıyor; bu binary
engine safety'yi ayrıca açmıyor. “Production integration enables it” kod yorumu,
bu binary'nin gerçek kurulumuyla doğrulanmıyor. Haricî deployment override'ları
bu repodan doğrulanamaz: **BELİRSİZ**. CLI/env üzerinden ayrı bir engine-safety
switch'i bu binary'de bulunmadı; kütüphane çağıranı runtime config'i ayarlayabilir.

[Probe](evidence-6.2/preflight-probe.txt) ALLOW-all policy ve varsayılan
`enabled=false` ile gerçek relay soketlerinden şunları ölçtü:

- Handshake'te `CLIENT_MULTI_STATEMENTS` anlaşılmışken `COM_SET_OPTION(0)`:
  **7 byte** upstream'e verbatim gitti.
- Sonraki `COM_QUERY SELECT 1; SELECT 2`: **23 byte** tek frame olarak upstream'e
  verbatim gitti. Engine-safety multi-statement hard-deny kapalı.
- Capability kapalıyken doğrudan aynı COM_QUERY karar ölçümü `BLOCK /
  mysql_effects_unknown`; capability açıkken `ALLOW / read_allowed`.

Bu wire ölçümü gerçek MySQL SQL sonucunu ispatlamaz. MySQL 8.4'te bu kapalı
config'in SQL yürütme sonucu bu çalışmada ölçülmedi: **BELİRSİZ**. Önceki
6.1.1 gerçek-server kanıtı engine safety açık sözleşmeye aittir; burada onun
sonucu kapalı config'e genellenmedi. Mevcut davranış değiştirilmedi.

## Açık soru 2 — permissive policy ile SQL KILL geçiyor mu?

**Ölçülen `KILL 42` geçmiyor.** ALLOW-all policy altında, capability açık ve kapalı
iki ölçümde de `BLOCK / mysql_effects_unknown`. Baseline policy sonucu
`BLOCK / admin_blocked`. `COM_PROCESS_KILL` ise engine safety açık/kapalı ve
permissive policy altında her zaman hard-deny; mevcut kontrol testleri bunu
upstream byte yokluğu ile doğruluyor.

[Probe çıktısı](evidence-6.2/preflight-probe.txt),
[mevcut 12 kontrol testinin çıktısı](evidence-6.2/open-questions-existing-controls.txt).
Ölçülen vektörde izin/ret tutarsızlığı yok; permissive SQL yolunun reason code'u
wire hard-deny reason code'undan farklı. SQL veya wire KILL davranışı değiştirilmedi;
bütün KILL varyantları için genelleme yapılmıyor.

## Byte conservation — kural eklenmeden önceki ölçüm

ALLOW-all policy; charset 45; her satır capability kapalı/açık olarak ölçüldü.
Tam girdiler ve kararlar [ham probe'da](evidence-6.2/preflight-probe.txt).

| Girdi | Multi kapalı | Multi açık |
| --- | --- | --- |
| `SELECT 1` | ALLOW | ALLOW |
| `SELECT 1 trailing garbage` | BLOCK | BLOCK |
| `SELECT 1 /*` (yarım yorum) | BLOCK | BLOCK |
| `SELECT 1` + NUL byte | BLOCK | BLOCK |
| `SELECT 1; SELECT 2` | BLOCK | ALLOW |
| `SHOW INDEX FROM t trailing garbage` | **ALLOW** | **ALLOW** |
| `SET TRANSACTION ISOLATION LEVEL READ COMMITTED trailing garbage` | BLOCK | BLOCK |

`SHOW INDEX` artığı için ALLOW mevcut başlangıç davranışıdır; parser/IR'ın bütün
payload'ı hesaba kattığı iddia edilmiyor. Yeni byte-conservation kontrolü yok;
O4 kapanmadı. Tam ayrıştırılmış SQL'in yanlış sınıflandırılması/O7 bu fazın
iddiası olamaz. SQL rewrite/split eklenmedi.

## Test ve lint kapıları

Bunlar **değişmemiş üretim kodunun baseline kontrolleridir**; gate kanıtı değildir.
Workspace komutu mevcut Python fixture'ları için `release-work/venv/bin` PATH'i
ile çalıştırıldı. Rakamlar `test result:` satırlarından alındı;
[test-counts.json](evidence-6.2/test-counts.json) sayım özetidir.

| Kontrol | Passed / failed / ignored | Exit | Ham çıktı |
| --- | --- | --- | --- |
| `cargo test --workspace --locked` | **766 / 0 / 92**, 55 sonuç satırı | 0 | [workspace-test.txt](evidence-6.2/workspace-test.txt) |
| PG golden | **7 / 0 / 0** | 0 | [baseline-golden-tests.txt](evidence-6.2/baseline-golden-tests.txt) |
| MySQL golden | **4 / 0 / 0** | 0 | [baseline-golden-tests.txt](evidence-6.2/baseline-golden-tests.txt) |
| Geçici başlangıç probe'u, ana test süreci | **3 / 0 / 0** | 0 | [preflight-probe.txt](evidence-6.2/preflight-probe.txt) |
| Probe'un yeniden başlatma alt süreci | **1 / 0 / 0** | 0 | Aynı dosya; ana testin alt çalışması, 4 bağımsız test diye toplanmaz. |
| Mevcut kontrol testleri | **12 / 0 / 0** | 0 | [open-questions-existing-controls.txt](evidence-6.2/open-questions-existing-controls.txt) |
| `cargo clippy --workspace -- -D warnings` | n/a | 0 | [clippy.txt](evidence-6.2/clippy.txt) |
| `cargo fmt --check` | n/a | 0 | [fmt.txt](evidence-6.2/fmt.txt) |
| `cargo deny check` | advisories, bans, licenses, sources ok | 0 | [deny.txt](evidence-6.2/deny.txt) |

Derleyicinin mevcut dependency future-incompat uyarısı ham loglarda durur.
Deny çıktısındaki mevcut config uyarıları da saklandı. Yeni `#[allow]` yok.
Ham deny/test stdout satırlarının sondaki boşlukları korunmuştur; tüm staged
dosyaları kapsayan `git diff --cached --check` bu ham satırlar için exit 2
verir. Ham `.txt` çıktıları dışındaki staged dosyalarda whitespace kontrolü
geçer; kanıt byte’ları değiştirilmedi.
İlk PG metadata çıkarma yardımcı script'i bazı validation satırlarında
`policy_snapshot=null` olduğu için `NoneType.get` hatası verdi; dict kontrolüyle
düzeltildi. Bu yardımcı script hatası test veya corpus sapması değildi.

### Uygulanmayan kanıt kapıları

- Trybuild compile-fail paketi: **çalıştırılmadı**, tipler henüz yok.
- Upstream bypass lint'i ve kasıtlı bypass negatif kontrolü:
  **kurulmadı/çalıştırılmadı**. “Bypass yok” iddiası yapılmıyor.
- Gerçek MySQL 8.4 e2e wire/permit/seq eşitliği: **ölçülmedi — BELİRSİZ**;
  permit ve seq henüz yok. Probe'un 1 frame'i bu eşitlik değildir.
- Tam fault-injection matrisi: **tamamlanmadı**. Yalnız başlangıçtaki audit
  arızası/oturum kapanışı/süreç yenilenmesi ile engine-off kontrol birleşimi
  yukarıdaki sınırlarda ölçüldü. Unknown COM, pipeline, decoder, TLS, CHANGE_USER,
  split frame, approval hold/disconnect/timeout ve yeni gate davranışları için
  6.2 geçti sonucu verilemez.

## PG/MySQL invariance ve sürüm

[Byte karşılaştırması ve kimlikler](evidence-6.2/invariance-before-after.txt),
[kaynak kontrol çıktısı](evidence-6.2/source-checks.txt).

| Ölçüm | Önce = sonra |
| --- | --- |
| PG corpus SHA-256 | `05100ff3f464263dd0757baa3f21f1fb17bc42295dde8e627b410053c7daca12` |
| PG effective_policy_id | `67c5c353263984e412b964cc7334c20bfbf4cb879abb2d9da85e120a8b31cfd9` |
| PG generator çıktı SHA-256 | `1b22044dcb5434a1f25ec245cb8ca7d4b37e226b2c6467f94a9b3e0fddc842df` |
| MySQL corpus SHA-256 | `cd3b01c630cdfabaf66b52a6bab7c60fb9882bae12d0f02dd472fcdfb80e0bd0` |

PG generator çıktıları da byte düzeyinde karşılaştırıldı. PG kaynakları,
policy dosyaları ve ortak karar korpusu değiştirilmedi. Başlangıç HEAD'ine göre
`crates/`, `src/`, `tests/`, Cargo manifest/lock farkı yok.

`AXIS_MYSQL_INVARIANT_VERSION` **/8'de kaldı**. İstenen /9 bump'ı gerçekleşmedi,
çünkü forward davranışı değişmedi ve Faz 6.2 tamamlanmadı. Engine **/1** ve PG
**/1** sabit. Tasarlanan MySQL transport/permit değişimi ortak evaluator'ın
rule matching/priority/karar semantiğini değiştirmeyeceği için engine bump'ı
gerektirmezdi; bu çalışmada evaluator koduna hiç dokunulmadı.

## Değişen test beklentileri ve teslim kapsamı

**Değiştirilen mevcut test beklentisi: yok.** Geçici
`tests/phase6_2_preflight_probe.rs` çalıştırıldıktan sonra kaldırıldı; çalıştırılan
kaynağı `.rs.txt` olarak kanıt dizininde durur. Test fixture'ı aktif adaptörde
bypass bırakmaz, üretim kodunu patch etmez. Yeni kalıcı Rust testi, manifest,
lockfile, policy, clippy config veya `#[allow]` eklenmedi.

## Beyan edilen sınırlar ve kapsam dışı

- Handshake byte sınıflandırmasının adaptöre güvenmesi, ilerideki kapının açık
  sınırı olmalı; bu çalışmada handshake typestate veya mesaj sayısı sınırı yok.
- Kötü niyetli in-process kodun ve parser doğruluğunun kanıtlandığı iddia edilemez.
- F-M02 açık; long-data EXECUTE öncesi gider. 6.3 işi değiştirilmedi.
- A01–A06 **kapsam dışı, ayrı writer sahipleri**. Katalog/introspection bağlantıları
  sarılmadı veya değiştirilmedi.
- PG/pgwire/cancel, prepared semantiği, policy dili, SQL rewrite/split, parametre
  interpolasyonu, karar cache'i, pooling, audit anchoring ve spool değiştirilmedi.
- Bu teslim yalnız ölçüm ve durdurma raporudur; kapı, permit veya seq güvencesi
  sağlamaz. İstenen koşulsuz kalıcı seq kapsaması netleştirilmeden tamamlanmış
  Faz 6.2 olarak değerlendirilemez.
