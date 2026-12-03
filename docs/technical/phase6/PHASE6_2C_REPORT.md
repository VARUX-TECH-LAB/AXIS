# AXIS Faz 6.2C — Receipt güven sınırında durdurma

2026-12-03, Europe/Istanbul. Depo: `~/Masaüstü/AXİS.OSS/release-work/AXIS-public`.
Dal: `faz6/execution-gate`; başlangıç HEAD:
`35e04035daa67236a526bfc3533adbb0ea3526d7` (6.2B).
İlk kontrolde çalışma ağacı temizdi. Kanıt dizini açıldıktan sonraki
[preflight](evidence-6.2c/preflight.txt) yalnız bu yeni dizini gösterir;
[HEAD](evidence-6.2c/initial-head.txt) ayrıca kaydedildi.

**Durum: C1 DURDURULDU; C2 ve C3 UYGULANMADI — NOT VERIFIED.**
MySQL yapısal kapısının kapandığı veya seq kapsamasının sağlandığı iddia edilmiyor.
Kullanıcının “Unforgeable bir receipt kuramazsan DUR” ve “Durursan uygulama
commit'i atma; yalnız rapor ve kanıt commit'i at” koşulları uygulandı.
Bu teslim yalnız bu rapor ve `evidence-6.2c/` içerir. C1/C2/C3 uygulama commit'i
yoktur. Author ve committer `Selman Vural <vuralselman00@gmail.com>`; push yok.

## Başlamadan: yeni workspace baseline'ı

B raporunun sayıları baseline olarak alınmadı. PyMySQL **1.1.2** kurulu,
depo dışındaki `/tmp/axis-phase6-2b-python` venv'i yeniden doğrulandı ve PATH'e
eklendi. [Python ortamı](evidence-6.2c/python-environment.txt).

```sh
PATH="/tmp/axis-phase6-2b-python/bin:$PATH" cargo test --workspace
```

**781 passed / 0 failed / 94 ignored**, exit 0; 59 sonuç satırı.
[Tam baseline](evidence-6.2c/workspace-baseline.txt),
[sayımlar](evidence-6.2c/test-counts.json).
Golden hash'leri, sürüm sabitleri ve PG üretici çıktısı da yeniden alındı:
[golden](evidence-6.2c/golden-before.json),
[sürümler](evidence-6.2c/versions-before.txt),
[PG stdout](evidence-6.2c/pg-before.jsonl),
[PG stderr](evidence-6.2c/pg-before-stderr.txt).

## Başlamadan: canlı MySQL baseline'ı

Başlangıçta Docker konteyneri yoktu. Yerel `mysql:8.4.11` imajıyla,
host-network ve tmpfs üzerinde 3307, 3311, 3312 fixture'ları açıldı.
6.1.2 fixture kurulum script'i kopyalanıp **yeniden çalıştırıldı**;
eski lab çıktıları kullanılmadı. Script'teki `axis-612-mysql-*` adları ve
`phase612` etiketi fixture harness'ından gelir; bunlar bu oturumda oluşturuldu.
[Kurulum script'i](evidence-6.2c/host-lab.sh),
[yeni kurulum çıktısı](evidence-6.2c/lab-start.txt),
[üç sunucunun sürüm/port kontrolü](evidence-6.2c/mysql-environment.txt).

```sh
PATH="/tmp/axis-phase6-2b-python/bin:$PATH" \
AXIS_E2E=1 AXIS_PHASE5A_MYSQL_PORT=3311 \
AXIS_PHASE5A1_MYSQL_PORT=3311 AXIS_PHASE5A2_MYSQL_PORT=3312 \
cargo test --locked -p protocol-mysql --features test-support --tests \
  --no-fail-fast -- --include-ignored --test-threads=1
```

**365 passed / 0 failed / 0 ignored**, exit 0; 26 sonuç satırı.
[Eksiksiz canlı matris](evidence-6.2c/mysql-baseline.txt).
Bu sayı normal workspace baseline'ından ayrı bir test seçimidir; iki toplam
birbirine eklenmez. Lab doğrulandı; fazın NOT VERIFIED olması lab arızasından
değil, receipt koşulunun sağlanamamasından kaynaklanır.

İstekteki önceki **345** sonucu bu koşumun sonucu değildir. Depodaki
`evidence-6.1.2/mysql84-matrix-initial.txt` ham dosyası yeniden sayıldığında
**361/0/0** verir. O dosyaya göre bu koşumdaki dört ek test, B'deki üç kanal
unit testi ve `upstream_transport_and_typestate_are_sealed` trybuild harness'ıdır.
[Ad farkı ve karşılaştırmanın sınırı](evidence-6.2c/mysql-reference-test-diff.json).
345 ile aynı test seçimi kanıtlanmadığından “C yirmi test ekledi” sonucu
çıkarılmadı. C değişiklikleri sonrası canlı matris yoktur; uygulama yapılmadı.

## Başlamadan: M02 envanteri ve 6.1 ile fark

Karşılaştırma üretim kodu değişmeden yapıldı ve fark çalışma sırasında bildirildi.
[Bütün should_forward atamaları](evidence-6.2c/m02-before.txt),
[karar ve yazma bağlamları](evidence-6.2c/m02-context-before.txt).
Satırlar başlangıç `35e0403` kaynağına aittir.

| Yol | M02'yi açan mevcut atama/koşul | 6.1'e göre durum |
| --- | --- | --- |
| COM_QUERY | :1769 `synthesized_err.is_none()`; policy, catalog, engine ve hold sonuçlarından sonra | Aynı yol ailesi; permit yok |
| PREPARE | :1904 `true` veya :1932 `hold.forward` | Aynı; permit yok |
| EXECUTE | :2071 `true` veya :2145 onay sonrası `true` | Aynı; permit yok |
| PING | :1292–1293 tam 1 byte ve policy Allow | Aynı |
| INIT_DB | :1354 policy Allow | Aynı |
| STMT_CLOSE | :2199 `true`, registry remove koşulundan bağımsız | Aynı |
| STMT_RESET | :2213 `true`, registry/şekil kontrolü forward şartı değil | Aynı |
| SEND_LONG_DATA | :2251 registry/kota uygun veya :2254 unknown stmt için `true` | F-M02 hâlâ açık |
| RESET_CONNECTION | :2272 `true`, pending reset kaydı | Aynı |
| FIELD_LIST | :2361–2362 effect değerlendirmesi Allow | **Fark:** 6.1'deki fallback yerine ayrı policy kolu var |
| SET_OPTION | :2337 `[0x1b, 0 veya 1, 0]` biçimi | **Fark:** ayrı şekil kontrolü var; karar mint'i yok |
| STATISTICS | :2376 tam 1 byte | **Fark:** ayrı kol var |
| QUIT | :2386 tam 1 byte | **Fark:** ayrı kol ve malformed event override var |
| PROCESS_KILL, DEBUG | :2314/:2326 false, hard-deny | **Fark:** eski fallback kapsamından çıkmış |
| Bilinmeyen/boş | :2402 false | **Fark:** 6.1'deki boş payload true yolu kapanmış |
| Handshake/auth/faz dışı | :2421 `true`; yalnız TLS deny ayrı false kolu | F-M04 hâlâ açık |
| Pending/continuation | :1252 false ve close | Aynı koruma |

Başlangıçta `Some(_) => true` **zaten yoktur**; enum'un tanınan komutları ayrı
kollarla ele alınır. Ancak bu, mevcut true kollarının permit'ten geçtiği anlamına
gelmez. M01 capability rewrite :2516–2522, M02 :2543–2545 ve decoder Err M03
:2617–2621 hâlâ geçici legacy API'sini çağırır. M02 sayacının yazmadan önce
artması gerçek başarılı wire-frame sayımı değildir.

### Kontrol komutları için gereken sınıflama — uygulanmadı

Bu tablo hedef sınıflamayı mevcut davranıştan ayırır. Bir istisna listesi
uygulandığı veya testle kapatıldığı iddia edilmez.

| Tanınan komut(lar) | C1'de gereken sınıf | Gerekçe / mevcut eksik |
| --- | --- | --- |
| Query, StmtPrepare, StmtExecute | (a) gerçek karar + ExecutionPermit | Mevcut karar semantiği ve approval korunmalı |
| InitDb | (a) karar + ExecutionPermit | Oturumun DB kapsamını değiştirir |
| FieldList | (a) karar + ExecutionPermit | Hedefe bağlı metadata okuması; mevcut policy kontrolü korunmalı |
| Ping | (a) karar + ExecutionPermit tercih edilir | Saf olabilir; mevcut policy deny yetkisini korumak için istisnaya taşınmadı |
| SetOption | (a) karar + ExecutionPermit veya (d) deny | Capability/oturum davranışını değiştirir; saf istisna olamaz |
| Quit | (b) LifecyclePermit + olay | Bağlantı ve transaction kapanışı; saf değil |
| StmtClose | (b) LifecyclePermit + olay | Prepared kaynaklarını kapatır |
| StmtReset | (b) LifecyclePermit + olay | Prepared çalışma/long-data durumunu değiştirir |
| ResetConnection | (b) LifecyclePermit + olay | Oturum ve transaction'ı sıfırlar; saf değil |
| Statistics | (c) yalnız tam şekil ve olayla olası saf istisna | Sunucu istatistiği okur; istisna kaçağı testi henüz yok |
| ProcessKill, Debug | (d) deny | Mevcut güvenlik hard-deny'leri |
| ChangeUser, StmtFetch | (d) deny | Desteklenmeyen auth/cursor akışları |
| BinlogDump, TableDump, ConnectOut, RegisterSlave, BinlogDumpGtid | (d) deny | Desteklenmeyen replication modu |
| Bilinmeyen veya boş | (d) deny | Başlangıç zaten deny; permit olmadan fallback açılmamalı |
| StmtSendLongData | Ayrı LongDataPermit | En az registry varlığı + izinli prepare kararı; unknown ID bugün açık |

Tablo 22 tanınan CommandCode varyantının tamamını kapsar. SEND_LONG_DATA'nın
asgari kontrolünün ötesindeki F-M02 ve PrepareOnly/değer/yapı belirsizliği
**6.3 kapsamındadır**; bu çalışmada asgari kontrol de uygulanmadı.

## C1: reddedilen ApprovalReceipt tasarımı ve durma nedeni

Mevcut üretim `MysqlSignedAudit::commit`, kuyruğa confirmation sender koyar;
writer `AuditLogger::log` döndükten sonra confirmation gönderir. Logger'ın
başarılı yolu WAL `sync_all` çağrısından sonradır. Gerçek uygulamanın bu
fail-closed sırası bozuk diye bir bulgu yoktur.
[Satırlı kaynak kanıtı](evidence-6.2c/receipt-boundary-source.txt).

Ancak protokol crate'inin gördüğü sınır `pub trait MysqlAuditSink` ve public
`AuditCommit<Output = Result<(), String>>` tipidir. `TapConfig`/session links
`Arc<dyn MysqlAuditSink>` kabul eder. Başka bir crate bu trait'i uygulayabilir
ve dosya açmadan `Box::pin(async { Ok(()) })` döndürebilir. Bu sonuç, ack'in
gerçek WAL sahibinden geldiğini tip düzeyinde taşımaz.

Geçici adayda receipt'in alanları özeldi, Clone/Copy/Deserialize veya
değerlerden public constructor yoktu. İhraç fonksiyonu approval-granted event'i
kontrol ediyor, **gerçek mevcut trait'in commit future'ını await ettikten sonra**
receipt üretiyordu. Buna rağmen dış adaptör kodunun sağladığı sahte sink ile
receipt üretildi. Bu aday reddedildi; üretime bağlanmadı.

| Deney | Sonuç |
| --- | --- |
| `failed_ack_never_produces_receipt` | Geçti; Err ack receipt üretmedi |
| `genuine_wal_ack_produces_bound_receipt` | Geçti; gerçek signed WAL'da 1 event doğrulandı, yanlış wire_hash eşleşmedi |
| `sealed_fields_do_not_solve_ack_provenance` | Geçti; private alan E0451, clone E0599; iki ayrı trybuild fixture |
| `forged_ack_must_not_produce_receipt` | **Kırmızı:** 1 commit çağrısı, **0 WAL yazması**, receipt üretildi |

Son stable koşum **3 passed / 1 failed**, exit 101.
Rust **1.95.0** koşumu da **3 passed / 1 failed**, exit 101; iki visibility
fixture'ı bu sürümde de beklenen derleme hatalarıyla geçti.
Bu kırmızılar bir başarı toplamının içine gömülmedi:

- [İlk koşumun tamamı](evidence-6.2c/receipt-candidate-initial.txt): 2/2; ikinci hata henüz alınmamış iki trybuild snapshot'ının oluşturulmasıdır.
- [Snapshot'lar alındıktan sonraki koşumun tamamı](evidence-6.2c/receipt-candidate-final.txt): 3/1; yalnız forged ack güvenlik assertion'ı kırmızı.
- [Rust 1.95 ham koşumu](evidence-6.2c/receipt-candidate-rust195.txt): 3/1; aynı assertion kırmızı.
- [Reddedilen aday kaynak](evidence-6.2c/receipt-candidate.rs.txt), [test kaynağı](evidence-6.2c/phase62c_receipt_probe.rs.txt).
- [Private alan fixture](evidence-6.2c/private_fields.rs.txt), [E0451](evidence-6.2c/private_fields.stderr.txt); [clone fixture](evidence-6.2c/clone.rs.txt), [E0599](evidence-6.2c/clone.stderr.txt).
- [Son gerçek ack kontrolünün WAL'ı](evidence-6.2c/receipt-genuine.wal), [yalnız public epoch verisi](evidence-6.2c/receipt-genuine.epochs.log), [doğrulama](evidence-6.2c/receipt-genuine-verify.txt).

Bu deney minimal receipt sınırını sınar; tam onay çözümleme/O8/forward uygulaması
değildir. Event evidence alanları sentetiktir; gerçek operatör onayı verildiği
veya üretimde çalışan binary'nin sahte sink kullandığı iddia edilmez. Test,
`commit` sonucuna güvenerek receipt üretmenin durable ack provenansını tek
başına mühürlemediğini gösterir. Private alan testi bu açığı kapatmaz.

Mevcut crate düzeninde WAL'ın somut sahibi root uygulamadadır; protocol-mysql
root'a yalnız dev-dependency üzerinden erişir. axis-policy ise ikisinin de
altındadır. Receipt'i yalnız policy core'a koyup root writer'ın kurmasını
istemek private constructor sınırına takılır; public `from_ack`, callback,
bool/digest veya dışarıdan uygulanabilen “committed” trait açmak aynı güven
boşluğunu geri getirir.

Devam için somut WAL append/fsync sahibi ile receipt ihraç yetkisi aynı güvenilir
crate sınırına alınmalı; adaptör yalnız bu somut sahibin commit API'sini
kullanabilmeli. Bu sahiplik değişimini uygulayıp kanıtlamadım. Bütün olası
tasarımların imkânsız olduğu iddia edilmiyor. **Bu çalışmada istenen unforgeable
receipt kurulamadı; başarısız adayı gevşeterek ilerlemek yerine duruldu.**
`mint` yalnız Allow kabul etmeye devam eder; RequireApproval'u Allow'a çeviren
bir yöntem veya alternatif execution permit constructor'ı eklenmedi.

Deneyi yeniden çalıştırmak için
`python3 docs/technical/phase6/evidence-6.2c/reproduce_receipt_probe.py stable`
veya son argüman `1.95.0` kullanılabilir. Script geçici testleri oluşturur,
çıktıları repo dışında tutar ve testleri finally ile kaldırır. Script'in exit
0 vermesi **reddedilen adayın yeniden üretildiği** anlamına gelir; C1'in geçtiği
anlamına gelmez. Private signing key kanıtlara kopyalanmaz.
Yeniden üretim script'i ayrıca çalıştırıldı: [script sonucu](evidence-6.2c/reproduction-check.txt),
[bağımsız tekrarın tam kırmızı çıktısı](evidence-6.2c/reproduction/receipt-candidate.txt).
Komut exit kodları [ayrı listede](evidence-6.2c/exit-statuses.json) korunur.

## C1: byte conservation yeniden ölçümü

ALLOW-all policy, charset 45, multi capability kapalı/açık; mevcut karar yoluna
14 çağrı yapıldı. [Ham çıktı](evidence-6.2c/byte-baseline.txt),
[geçici test kaynağı](evidence-6.2c/phase62c_byte_baseline.rs.txt).
Bu yalnız baseline ölçümüdür; uygulama sonrası tablo değildir.

| Girdi | Multi kapalı | Multi açık |
| --- | --- | --- |
| `SELECT 1` | ALLOW | ALLOW |
| `SELECT 1 trailing garbage` | BLOCK | BLOCK |
| `SELECT 1 /*` | BLOCK | BLOCK |
| `SELECT 1` + NUL | BLOCK | BLOCK |
| `SELECT 1; SELECT 2` | BLOCK | ALLOW |
| `SHOW INDEX FROM t trailing garbage` | **ALLOW** | **ALLOW** |
| `SET TRANSACTION ISOLATION LEVEL READ COMMITTED trailing garbage` | BLOCK | BLOCK |

SHOW INDEX açığı kapanmadı. Golden'a dokunulmadı; mevcut golden beklentileri
değiştirilmedi. `relay_transparent_bytes_unchanged` dahil hiçbir kalıcı testin
beklentisi değiştirilmedi. M03 ham relay, faz dışı handshake iletimi, auth OK
sonrası tur-sonu typestate senkronizasyonu ve legacy tipler hâlâ başlangıç
kodundadır; C1 kapanış koşulları sağlanmıyor.

## C1: panic envanteri

[İstenen rg'nin tam çıktısı](evidence-6.2c/panic-before.txt) alındı. Hiçbir çağrı
kaldırılmadı. Aşağıdaki gerekçeler mevcut kontrol akışını açıklar; “istemci hiçbir
panic tetikleyemez” kanıtı değildir. Özellikle state/race bağımlı olanlar açık
iş olarak bırakıldı; C1 panic kapısı **NOT VERIFIED**.

| Üretim çağrısı | Mevcut dayanak / eksik |
| --- | --- |
| tap:335 unreachable | Downstream'in Plain olması bekleniyor; tekrar TLS isteğinde hata dönüşüne çevrilmedi |
| tap:525 expect | create_bound sonrası pending_payload bekleniyor; cancellation/race için kapalı hata yolu kurulmadı |
| tap:794 expect | Outer loop client Option invariant'ı; bağlantı girdileriyle bütün geçişler kanıtlanmadı |
| tap:797 expect | Outer loop upstream Option invariant'ı; aynı eksik |
| tap:898 expect | Hemen önce Some atanıyor; akış sabitken yerel invariant |
| tap:914 expect | perform_tls_upgrade `ok=true` sözleşmesi; tuple yerine Result yapılmadı |
| tap:915 expect | Aynı sözleşmenin upstream kısmı |
| tap:1283 expect | Sabit `SELECT 1` sınıflandırması; istemci girdisi değil |
| tap:1345 expect | Sabit `USE db` sınıflandırması; istemci girdisi değil |
| tap:1448 expect | Mevcut derive Serialize statement-decision ağacı; istemciye ait custom serializer yok |
| tap:1909 expect | Approval kolu links varlığını varsayıyor; fail-closed Option ayrıştırmasına çevrilmedi |
| tap:1916 expect | RequireApproval için loaded policy varsayımı; kapı düzeyinde kanıtlanmadı |
| tap:2126 expect | Execute approval için aynı loaded-policy varsayımı |
| tap:2351 expect | Sabit `SELECT 1` metadata sınıflandırması; istemci girdisi değil |
| tap:2850 unwrap | Aynı task'ta queue nonempty ve front.is_some sonrası pop; arada queue mutasyonu yok |
| tap:2939 unreachable | Prepare üst match kolunda ele alınıyor; dış kaynaklı typestate için genel kanıt değil |
| upstream_channel:143 unreachable | TLS upgrade'in Plain transport alması varsayımı; Result'a çevrilmedi |
| upstream_channel:255 unreachable | Command'dan into_handshake panic'i; istenen düzeltme yapılmadı |

Diğer eşleşmeler yalnız cfg(test) modüllerindedir. tap'teki satırlar:
3245, 3246, 3248, 3249, 3319, 3334, 3338, 3348, 3370, 3382, 3392, 3405,
3466, 3467, 3480, 3514, 3540, 3541, 3543, 3545, 3548, 3549, 3552, 3553,
3557, 3558, 3561, 3564, 3565, 3569, 3570.
upstream_channel'daki satırlar: 318, 328, 340, 341, 343, 344, 363, 365,
367, 368, 373, 394, 396, 412, 414, 424, 431, 437, 439.
Her biri test kurulumunun, beklenen IO/kararın veya assertion'ın başarısızlığını
test hatasına çevirir; listener binary'sine derlenmez. Ham çıktı her birinin
ifadesini dosya/satır bazında korur.

## C2: run sınırları ve seq olayları — uygulanmadı

Session/permit seq alanları, RunStarted, PriorRunUnclean, RunClosedClean ve
seq aralıklı gap eklenmedi. Gözlem fail-open/onay fail-closed çalışma davranışı
değişmedi. SIGKILL sonrası seq kapsaması veya temiz kapanış ack'i iddiası yoktur.

Tarihsel fixture normal baseline ve final workspace testlerinde geçti. Ayrıca
mevcut verifier binary'siyle 24 event ve iki epoch içeren fixture yeniden
doğrulandı; [ham çıktı](evidence-6.2c/historical-final.txt):
`last_event_hash=b73d6b132968309e1ffb088da4e4e9a101c2fdeb07b9570fe02acfbb3f03b8e0`.
Fixture hash'leri ve verifier kaynakları başlangıçla aynı. Bu, değişiklik
olmadığı durumda devam eden tarihsel uyumluluktur; **yeni C2 doğrulayıcısıyla
eski doğrulayıcı karşılaştırması yapılmış sayılmaz**, çünkü C2 uygulanmadı.

## C3: kanıt kapıları — uygulanmadı

Wire frame/permit/istisna eşitliği; seq/karar/gap/unclean-run eşitliği; yedi
satırlı fault matrisi; ayrı süreçte SIGKILL testi; kapanış flush fault'u;
`forbid(unsafe_code)` ve socket kaçışını derleyicide yasaklayan clippy kuralları
eklenmedi. B'deki mevcut kanal trybuild testleri normal workspace içinde geçti;
bunlar C3'ün lint ve sayım kanıtlarının yerine konmadı.

Command permitsiz write, istisna listesine komut kaçırma, M03 relay'i geri
getirme, ack'siz RunClosedClean negatif kontrolleri **koşulmadı**. Gerekli C1/C2
uygulamaları yokken bunların beklenen şekilde kırmızı olduğu iddia edilemez.
Receipt deneyinin kırmızısı, bu dört negatif kontrolden biri olarak sayılmadı.
Yeni disallowed_methods/disallowed_types kuralı seçilmedi; compiler/lint ile
kanıtlanmış yeni bir socket yasağı yoktur. Grep sonucu böyle bir kanıt olarak
sunulmadı. Legacy tipleri ve çağrıları silinmedi; kapanıştaki sıfır eşleşme
şartı **sağlanmıyor**.

## Son workspace, clippy ve fmt

Geçici bütün `.rs` test/aday dosyaları ve trybuild wip çıktıları kaldırıldı.
Kaynak kopyaları yalnız kanıt dizininde `.rs.txt` olarak durur. Son normal
workspace **781 passed / 0 failed / 94 ignored**, exit 0;
baseline'a göre **+0 / +0 / +0**.
[Son ham çıktı](evidence-6.2c/workspace-final.txt),
[test adları farkı: eklenen/kaldırılan yok](evidence-6.2c/workspace-test-name-diff.json).
Receipt deneyinin 3/1 sonucu bu yeşil toplamdan ayrı tutulur; başarısız ürün
testi gizlenmedi veya assertion ters çevrilmedi, deney bütünüyle reddedildi.

| Kontrol | Sonuç | Kanıt |
| --- | --- | --- |
| `cargo clippy --workspace -- -D warnings` | exit 0 | [clippy.txt](evidence-6.2c/clippy.txt) |
| `cargo fmt --all --check` | exit 0 | [fmt.txt](evidence-6.2c/fmt.txt) |
| Stable compiler | rustc 1.100.0 | [versions-after.txt](evidence-6.2c/versions-after.txt) |
| CI compiler receipt deneyi | rustc 1.95.0; güvenlik assertion'ı kırmızı | [receipt-candidate-rust195.txt](evidence-6.2c/receipt-candidate-rust195.txt) |
| Rust 1.95 tüm workspace | Koşulmadı | C3 tamamlanma iddiası yok |

Mevcut test uyarıları ve `proc-macro-error2` future-incompat bildirimi ham
çıktılarda korunur. Yeni lint allow/bastırma eklenmedi.
Rapor ve `.py`/`.sh` yardımcılarında staged whitespace kontrolü geçti.
Ham kanıtlar dahil `git diff --cached --check` ise exit 2 verdi:
[çıktı](evidence-6.2c/raw-whitespace-check.txt). Kaynak dökümündeki boş
satırların satır numarası sonrası boşluğu ve Cargo stdout'unun boş son
satırları korunmuştur; ham kanıtlar biçimlendirilmedi.

## Sürüm, golden ve PG invariance

| Ölçüm | Başlangıç = son |
| --- | --- |
| MySQL invariant | `protocol-mysql-invariants/9` — **/10 yapılmadı**, davranış değişmedi |
| PG invariant | `protocol-pg-invariants/1` |
| Engine | `axis-decision-engine/1` |
| IR / PG IR | `2` / `0` |
| Ortak golden dosyası SHA-256 | `b2dc67db64e8e62610ab596f37e761d79687af34f2acf4fcd4ccb975f379673b` |
| MySQL golden 12 özgün satır SHA-256 | `cd3b01c630cdfabaf66b52a6bab7c60fb9882bae12d0f02dd472fcdfb80e0bd0` |
| PG golden 50 özgün satır SHA-256 | `05100ff3f464263dd0757baa3f21f1fb17bc42295dde8e627b410053c7daca12` |
| PG üretici stdout SHA-256 | `1b22044dcb5434a1f25ec245cb8ca7d4b37e226b2c6467f94a9b3e0fddc842df` |
| PG effective_policy_id | `67c5c353263984e412b964cc7334c20bfbf4cb879abb2d9da85e120a8b31cfd9` |

Golden dosyasında tek satır değiştirilmedi. PG üreticisi önce ve sonra gerçekten
çalıştırıldı: `cargo run --quiet --bin axis-generate-golden-pg`.
[Son stdout](evidence-6.2c/pg-after.jsonl),
[byte karşılaştırmaları](evidence-6.2c/invariance.json).
`git diff --exit-code 35e0403 -- crates src tests Cargo.toml Cargo.lock`
exit 0; [stdout boş](evidence-6.2c/production-diff.txt).
PG adaptörü, policy dili, SQL rewrite/split, pooling/cache/spool ve audit
anchoring değiştirilmedi.

## Teslim ve yeniden kontrol

Tek rapor bu dosyadır; ham koşumlar özetle değiştirilmeden ayrı dosyalarda
saklanmıştır. `evidence-6.2c/summarize.py` sayı, test adı, kaynak, golden, PG
ve fixture karşılaştırmalarını yeniden üretir;
[kontrol çıktısı](evidence-6.2c/summary-checks.txt).
[SHA256SUMS](evidence-6.2c/SHA256SUMS) diğer kanıt dosyalarını listeler.
Lab'ın bu oturumda açılan üç disposable konteyneri kanıt toplama sonrasında
kaldırılır; [temizlik çıktısı](evidence-6.2c/lab-cleanup.txt).

Bu teslim MySQL yürütme kapısı sağlamaz. Devam noktası receipt ihraç yetkisini
gerçek durable WAL sahibiyle birleştirmek ve sahte ack testini kapıyı
gevşetmeden yeşile çevirmektir. C1'in kalan uygulaması, C2 ve C3 bundan sonra
tamamlanmalıdır.
