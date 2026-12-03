# AXIS Faz 6.2C0 — Audit çekirdeği ve somut ApprovalReceipt

2026-12-03, Europe/Istanbul. Depo: `~/Masaüstü/AXİS.OSS/release-work/AXIS-public`.
Dal: `faz6/execution-gate`; başlangıç HEAD:
`36715785a1b5f50bc54484b4c56ce8f447ddce41`. İlk kontrolde ağaç temizdi.
[Preflight](evidence-6.2c0/preflight.txt) kanıt dizini açıldıktan sonraki durumu
ayrıca gösterir. Author ve committer: **Selman Vural <vuralselman00@gmail.com>**.
Push yok.

**C0 tamamlandı.** `axis-audit` somut WAL sahibidir; receipt yalnız onun onay
commit metodundan, WAL `sync_all` başarılı olduktan sonra çıkar. C1 yürütme
kapısı ve permit'lerin üretime bağlanması bu teslimin iddiası değildir.

## Güven kökü

Writer'ın hangi dosyaya ve hangi anahtarla yazacağını binary'nin kurulduğu yer
seçer. Bu yapılandırmadır. İddia şudur:
**“receipt varsa, o dosyaya fsync'lenmiş imzalı bir onay olayı vardır”.**
Yapılandırmanın doğruluğu bu iddiaya dahil değildir.
Bu sınır `crates/axis-audit/src/lib.rs` ve `ApprovalReceipt` kod belgelerinde de
yazılıdır. Receipt, operatör kimliği doğrulamasının yerine geçmez; mevcut MySQL
kimlik doğrulama ve hold davranışı korunur.

## Yeni workspace baseline'ı

6.2C'nin sayıları kopyalanmadı. PyMySQL **1.1.2** kurulu
`/tmp/axis-phase6-2b-python/bin` PATH'e eklendi;
[ortam](evidence-6.2c0/python-environment.txt).
`cargo test --workspace` yeniden koşuldu:
**781 passed / 0 failed / 94 ignored**, exit 0.
[Tam çıktı](evidence-6.2c0/workspace-baseline.txt).

## Yeni baseline: golden, sürüm, PG ve tarihsel fixture

[Golden hash'leri](evidence-6.2c0/golden-before.json),
[sürüm sabitleri](evidence-6.2c0/versions-before.txt),
[PG üretici stdout](evidence-6.2c0/pg-before.jsonl) ve
[stderr](evidence-6.2c0/pg-before-stderr.txt) yeniden alındı.
Mevcut verifier ile tarihsel fixture **24 event / 2 epoch** olarak doğrulandı:
[ham çıktı](evidence-6.2c0/historical-before.txt).
`last_event_hash=b73d6b132968309e1ffb088da4e4e9a101c2fdeb07b9570fe02acfbb3f03b8e0`.

## Başlangıç bağımlılık sınırı

[Satırlı kaynak envanteri](evidence-6.2c0/boundary-before.txt) ve
[ayrıntılı sınır analizi](evidence-6.2c0/boundary-analysis.txt) taşıma öncesinde
kaydedildi.

| Parça | Kök bağı / çözüm |
| --- | --- |
| `AuditEvent`, `AuditEventType`, `SqlEvidence` | `ActorType`, `PreparedStatementContext`, `Decision`, `DecisionClassification`, `RiskLevel`; hepsi zaten `axis-contract` tiplerinin re-export'uydu. Doğrudan contract import'u kullanıldı. |
| `compute_audit_event_hash` | Yalnız event + serde_json + sha2; ek kök bağı yok. |
| Logger'ın WAL/imza/projection kısmı | `record_result_evidence_commit_failure` içindeki `RequestContext` zaten `axis_contract::LegacyRequestContext` alias'ı; temsil değiştirilmedi. |
| Logger'ın checkpoint kısmı | Kök `CheckpointRuntime` ve `CheckpointConfig`; zamanlayıcı kökteki facade'da kaldı. |
| `signing.rs` | Kök domain bağı yok; yalnız crash hook ve dış kütüphaneler. Epoch ve imza kodu taşındı. |
| `checkpoint.rs` | `AuditLogger`, `checkpoint_anchor_failed_event`, signer yardımcıları; yalnız `SignedCheckpoint` ve imzalama primi core'a alındı. Anchor/retry/webhook runtime kökte kaldı. |
| `crash_test_hooks.rs` | Kök bağı yok; feature ile core'a taşındı, eski yol re-export edildi. |

`active_pg_effective_policy_id`, `ActivePolicyMetadata`, `EvaluationResult`,
`DecisionExplain`, sınıflandırıcı/normalizasyon yardımcıları,
`approval::store::FullSqlUnavailableMigrationEntry` ve `AXIS_GIT_COMMIT`
**olay kurucularına** aittir; kurucular ve verifier kökte kaldı.
Contract'a yeni domain tipi taşınması veya serde temsili dönüşümü gerekmedi.

## Projection ve checkpoint kontrolü

`with_projection` bir JSONL dosya kopyasıdır; `audit::index` bağı yoktur.
Projection mevcut best-effort uygulamasıyla core'da, WAL commit'inden sonra
kalır; hatası durable WAL başarısını geri almaz. Receipt için projection/index
başarısı gerekmez.

Checkpoint zamanlayıcısı, anchor'lar ve uyarı olayı kurucusu kökte kaldı.
Kök `AuditLogger` facade'ı normal `.log` çağrılarında eski checkpoint yolunu
korur. Somut MySQL transport'u, normal olay/gap commit'lerinden sonra köke
**yalnız olay verisi** gönderir; kök worker bu opsiyonel checkpoint bildirimini
işler. Bu kanalın ack'i yoktur, receipt üretemez ve receipt API'sine girdi
olamaz. Yeni `mysql_transport_preserves_optional_checkpoint_notifications`
testi signed checkpoint hash'inin gerçek WAL hash'iyle eşleştiğini doğrular.
Receipt'in `commit_approved` yolu checkpoint teyidi beklemez.

## Crate yönü

`axis-audit` yalnız `axis-contract` ve genel kütüphanelere normal bağımlılık
kurar. **Kök crate, axis-policy veya protocol-mysql bağı yoktur.**
[Audit tree](evidence-6.2c0/cargo-tree-audit.txt),
[policy tree](evidence-6.2c0/cargo-tree-policy.txt),
[protocol tree](evidence-6.2c0/cargo-tree-protocol.txt).
Yeni kabul edilen yön `axis-policy → axis-audit → axis-contract`'tır.
Lockfile'da dış bağımlılık yükseltmesi yoktur; yeni yerel crate ve bağlantıları
kaydedilmiştir. Başlangıçtan mevcut protocol testlerinin root dev-dependency'si,
audit core'a normal bağımlılık veya kaçınılmaz döngü oluşturmaz.

## WAL bayt eşitliği

Taşıma **öncesi gerçek root writer** ve taşıma sonrası core writer aynı dört
sabit historical olayı yazdı. Olay UUID/zamanları fixture'dan sabittir;
`recorded_at` yalnız unit-test thread'inde sabit saatle enjekte edildi.
Seed `[42;32]`, public epoch kimliği ve epoch tarihi aynı tutuldu.
Üretim saati değişmedi; public clock/receipt constructor eklenmedi.
[Taşıma öncesi test eki](evidence-6.2c0/fixed-before-test.rs.txt).

- [Önceki WAL](evidence-6.2c0/wal-before/fixed.wal) ve [sonraki WAL](evidence-6.2c0/wal-after/fixed.wal): **5618 bayt, byte byte eşit**, `cmp` exit 0.
- SHA-256: `369f24757a3c4c4c2b7447df30fcd175768af3c7c65eff324d4efc6ea68715f5`.
- Son event hash: `5c7ae85b4fc22023bc6b2dd489ce4bff2b7ee93b46bb49a98ba8c691bd90a2f9`.
- Satırlardaki hash, imza, key id ve zincir dahil bütün baytlar karşılaştırıldı; [ayrıntı](evidence-6.2c0/wal-comparison.json), [önce](evidence-6.2c0/wal-before.txt), [sonra](evidence-6.2c0/wal-after.txt), [cmp stdout](evidence-6.2c0/wal-cmp.txt).

`logger::fixed_wal_bytes` kalıcı testi ayrıca taşıma öncesi WAL'ın dondurulmuş
kopyasına `assert_eq!` uygular. Zarf/payload ayrımı yapılmadı. Ek [kaynak karşılaştırması](evidence-6.2c0/source-preservation.json), event şeması ve hash fonksiyonunun metin olarak da aynı kaldığını; signing kodundaki tek farkın fault-hook cfg genişlemesi olduğunu doğrular.

## Somut receipt ve MySQL onay yolu

`axis_audit::ApprovalReceipt` üç private alan taşır: onay olayının hash'i,
onaylanan isteğin wire hash'i ve session id. Clone, Copy, Default, Deserialize
ve dışarıdan çağrılabilir constructor yoktur.

Tek initializer `axis_audit::AuditLogger::commit_approval` içindedir. Metot
mevcut flattened MySQL `ApprovalGranted` biçimini, approved sonucunu,
operator/jti alanlarını, wire hash'ini ve session bağını kontrol eder; session
signed envelope'a dahildir. Ardından somut writer event'i zincirler, imzalar,
WAL'a append/flush/`sync_all` yapar. Ancak bu başarıdan sonra receipt oluşturur.
Dışarıdan uygulanabilen committed trait, ack callback'i veya bool/digest'ten
receipt üretme yolu yoktur.

`MysqlSignedAudit` protocol-mysql'e taşındı; kökte eski tip yolu re-export ve
binary-side `new_signed_audit` template kurulumu korundu. `MysqlAuditSink`
yalnız `observe` içerir. Tap config/session links'in onay writer'ı artık
`Arc<MysqlSignedAudit>` somut tipidir; üretimdeki mevcut `.commit` yolu bu
somut tipten geçer. Gözlem fail-open, onay fail-closed kalır. Receipt isteyen
yeni `.commit_approved` API'si aynı bounded queue üzerinden somut WAL sahibine
gider; kuyruk/timeout/writer hatasında **receipt dönmez**. Timeout bir geç
commit'in dosyada bulunamayacağı iddiası değildir; çağırana capability dönmez.

## Dört 6.2C receipt deneyi

| Kalıcı test | Sonuç / kanıt |
| --- | --- |
| `failed_ack_never_produces_receipt` | Gerçek writer'ın sync sınırındaki hata receipt döndürmez; başarısız WAL append'i boş dosyaya geri alınır. |
| `genuine_wal_ack_produces_bound_receipt` | Gerçek signed WAL 1 event olarak verifier'dan geçer; receipt hash'i WAL hash'i, wire/session bağları eşleşir. |
| `sealed_fields_do_not_solve_ack_provenance` | Private literal/alan erişimi, clone/copy/default/deserialize ve public constructor denemeleri trybuild ile reddedilir. |
| `forged_ack_must_not_produce_receipt` | Sahte sink somut `commit_approved` metoduna giremez: E0308. Eski `assert!(receipt.is_err(), "UNFORGEABLE_RECEIPT_REQUIRED: …")` dış-crate probe'da korunur; gevşetilmedi veya ters çevrilmedi. |

[Gerçek receipt testleri](evidence-6.2c0/receipt-final.txt),
[gerçek WAL](evidence-6.2c0/receipt-genuine.wal),
[public epochs](evidence-6.2c0/receipt-genuine.epochs.log),
[sahte sink ilk derleme çıktısı](evidence-6.2c0/forged-boundary-initial.txt).
Sahte sink'in Ok ack'i artık sisteme verilemez; test WAL yazmayan bir sink'e
receipt döndürüp assertion'ı değiştirmek yerine **derleme sınırını** sınar.

## Fsync, kuyruk ve timeout fault kontrolü

`set_fail_commits` / fail-after enjeksiyonu append/flush sonrasındaki sync
sınırında çalışır. Append/flush/sync hatası dosyayı append öncesi uzunluğa
truncate eder ve rollback'i sync eder; başarısızlıkta receipt yoktur.
`failed_ack_never_produces_receipt` hatadan hemen sonra WAL'ın tam boş olduğunu
assert eder. Kurtarma sonrası verifier, bir gap + bir başarılı onayı doğrular;
yarım satır veya gizli başarılı onay yoktur.

`queue_full_writer_stopped_and_timeout_return_no_receipt` gerçek bounded
kanallarla full, disconnected ve confirmation timeout durumlarını sınar;
ack veya receipt taklit etmez. `malformed_or_unbound_approval_never_produces_receipt`
geçersiz olay/boş session için receipt'i reddeder; transport'un gap kanıtını
korur. Ayrıca `cargo test -p axis-audit --features crash-test-hooks --lib`
**4/0**: sabit WAL testi ve taşınan üç crash-hook testi;
[ham çıktı](evidence-6.2c0/crash-hooks.txt). Bu, yeni bir SIGKILL matrisi iddiası değildir.

## mint_approved kontrolü

`mint_approved(EvaluatedDecision, ApprovalReceipt, bytes, PermitSession)`
receipt'i tüketir. Karar **RequireApproval** olmalıdır; Block/Allow reddedilir.
Wire hash permit byte'larının SHA-256'sıyla, session permit session'ıyla
eşleşmelidir. Mevcut epoch, digest ve sequence kontrolleri korunur;
başarısızlık sequence ilerletmez. Pozitif test sahip olunan byte buffer'ının
ve karar digest'inin korunduğunu da doğrular. Sahte receipt argümanı ayrı
policy trybuild fixture'ında E0308 ile reddedilir.
**Üretim çağıranı yoktur:** [çağrı envanteri](evidence-6.2c0/mint-callers.txt).
RequireApproval'u Allow'a dönüştüren API eklenmedi; normal `mint` yalnız Allow
kabul etmeye devam eder. Üretime bağlama C1'dir.

## Stable ve Rust 1.95 trybuild

Stable **rustc 1.100.0**, ek compiler **rustc 1.95.0**;
[sürümler](evidence-6.2c0/compilers.txt).
Yeni audit receipt, sahte policy receipt, sahte MySQL sink ve mevcut bütün
policy gate / protocol channel trybuild'ları iki compilerda da geçti.
Stable sonuçları [son workspace](evidence-6.2c0/workspace-final.txt) içindedir.
Rust 1.95: [audit](evidence-6.2c0/trybuild-rust195-axis-audit.txt),
[policy](evidence-6.2c0/trybuild-rust195-axis-policy.txt),
[protocol](evidence-6.2c0/trybuild-rust195-protocol-mysql.txt).
Yalnız constructor E0599'un compiler wording farkı için aynı probe'un 1.95
snapshot'ı seçilir; deserialize testi doğrudan trait bound'u sınar.
[Ek private literal deneyi](evidence-6.2c0/receipt-literal-rust195.txt).

## Public constructor negatif kontrolü — beklenen kırmızı

Receipt'e geçici `pub fn new(event_hash, wire_hash, session_id)` eklendi.
Trybuild, constructor probe'unun **başarıyla derlenmesini** hata saydı:
exit **101**, **1/7 fixture başarısız**, harness **0 passed / 1 failed**.
[Ham kırmızı](evidence-6.2c0/negative-public-constructor.txt),
[geçici ek](evidence-6.2c0/negative-public-constructor.patch.txt),
[geri alma ve kaynak hash'i](evidence-6.2c0/negative-public-constructor-status.json).
Yedi fixture içindeki constructor probe'u negatifi yakaladı. Önceki altı-fixture
koşumunun ham çıktısı da ayrı tutuldu. Constructor geri alındı; core
kaynağı SHA-256 ile byte düzeyinde geri doğrulandı. Kırmızı, yeşil test
toplamına eklenmedi.

## Diğer kırmızı geliştirme koşumları

Bu çıktılar saklandı; başarı toplamının içine gömülmedi:

- [receipt-initial.txt](evidence-6.2c0/receipt-initial.txt): **2/1**. Ek malformed testinin “bütün WAL boş olmalı” beklentisi, transport'un koruduğu gap kanıtı nedeniyle yanlıştı. Receipt'in Err assertion'ları korundu; WAL'da yalnız gap olayları bulunması doğrulandı.
- [Rust 1.95 ilk audit koşumu](evidence-6.2c0/trybuild-rust195-axis-audit-initial.txt): **0/1** harness, iki snapshot wording farkı. Her iki probe da doğru şekilde derlenmiyordu; compiler mesajları taşınabilir hale getirildi.
- [Erken kanıt özeti](evidence-6.2c0/summary-incomplete-workspace.txt): devam eden workspace log'unu tam sonuç olarak kabul etmeyen assertion. Workspace tamamlanınca yardımcı yeniden çalıştırıldı; ürün testi hatası değildir.
- [checkpoint notification ilk check](evidence-6.2c0/check-checkpoint-notification.txt) ve [ilk test derlemesi](evidence-6.2c0/receipt-checkpoint-initial.txt): E0061, yeni opsiyonel notification parametresinin root factory'ye eklenmemesi. Factory tamamlandı; dört receipt/checkpoint testi sonrasında geçti.

## Son workspace ve isim isim fark

**790 passed / 0 failed / 94 ignored**, exit 0. Baseline'a göre **+9 passed**;
silinen test ve yeni ignored yok.
[Ham çıktı](evidence-6.2c0/workspace-final.txt),
[isim farkı](evidence-6.2c0/workspace-test-name-diff.json),
[bütün ayrı koşumların sayımları](evidence-6.2c0/test-counts.json).

Eklenenler:

1. `logger::fixed_wal_bytes`
2. `sealed_fields_do_not_solve_ack_provenance`
3. `approved_mint_checks_wire_session_decision_and_epochs_without_advancing_on_failure`
4. `mysql_signed_audit::receipt_channel_tests::queue_full_writer_stopped_and_timeout_return_no_receipt`
5. `forged_ack_must_not_produce_receipt`
6. `malformed_or_unbound_approval_never_produces_receipt`
7. `genuine_wal_ack_produces_bound_receipt`
8. `failed_ack_never_produces_receipt`
9. `mysql_transport_preserves_optional_checkpoint_notifications`

## Clippy

`cargo clippy --workspace -- -D warnings`: exit **0**;
[ham çıktı](evidence-6.2c0/clippy.txt). Yeni lint allow/bastırma eklenmedi.
Var olan test uyarıları ve proc-macro-error2 future-incompat bildirimi ham
koşumlarda korunur; `--all-targets` clippy başarısı iddia edilmez.

## Fmt

`cargo fmt --all --check`: exit **0**;
[ham çıktı](evidence-6.2c0/fmt.txt).

## Canlı MySQL matrisi

Başlangıçta konteyner yoktu. Yerel **mysql:8.4.11** ile 3307, 3311 ve 3312
host-network/tmpfs fixture'ları bu oturumda yeniden kuruldu;
[script](evidence-6.2c0/host-lab.sh), [kurulum](evidence-6.2c0/lab-start.txt),
[sürüm/port kontrolü](evidence-6.2c0/mysql-environment.txt).

`PATH=/tmp/axis-phase6-2b-python/bin:$PATH`, `AXIS_E2E=1`, ilgili 3311/3312
port env'leriyle `cargo test --locked -p protocol-mysql --features test-support
--tests --no-fail-fast -- --include-ignored --test-threads=1`:

- Yeniden baseline: **365 passed / 0 failed / 0 ignored**; [ham çıktı](evidence-6.2c0/mysql-baseline.txt).
- Son: **367 passed / 0 failed / 0 ignored**; [ham çıktı](evidence-6.2c0/mysql-final.txt).
- Baseline'daki 365 testin tamamı korunur ve geçer. İki ek test queue/timeout unit testi ve forged receipt trybuild harness'ıdır; [isim farkı](evidence-6.2c0/mysql-test-name-diff.json). Yeni testler baseline sonucu gibi gösterilmedi; regresyon yok.

Ek olarak iki mevcut root gerçek-transport ignored testi açıkça çalıştırıldı:
**2/0/0**; [ham çıktı](evidence-6.2c0/live-transport-final.txt).
[Asimetri/hata-kurtarma WAL kanıtı](evidence-6.2c0/live-transport-final/audit.wal)
ve [üç onay sonucu WAL kanıtı](evidence-6.2c0/live-approval-fields-final/audit.wal)
korunur. Bu ek testler normal workspace veya protocol matrisi toplamına eklenmez.
Private signing key'ler kanıtlara kopyalanmadı; yalnız public epoch/WAL verisi vardır.

## Son tarihsel fixture ve invariance

[Son verifier](evidence-6.2c0/historical-after.txt) aynı **24 event / 2 epoch**
ve aynı `b73d6b132968309e1ffb088da4e4e9a101c2fdeb07b9570fe02acfbb3f03b8e0`
hash'ini verir. Dondurulmuş fixture ve SHA256SUMS baytları başlangıçla aynıdır.

| Ölçüm | Önce = sonra |
| --- | --- |
| MySQL / PG invariant | `protocol-mysql-invariants/9` / `protocol-pg-invariants/1` |
| Engine / IR / PG IR | `axis-decision-engine/1` / `2` / `0` |
| Golden dosyası SHA-256 | `b2dc67db64e8e62610ab596f37e761d79687af34f2acf4fcd4ccb975f379673b` |
| MySQL 12 satır SHA-256 | `cd3b01c630cdfabaf66b52a6bab7c60fb9882bae12d0f02dd472fcdfb80e0bd0` |
| PG 50 satır SHA-256 | `05100ff3f464263dd0757baa3f21f1fb17bc42295dde8e627b410053c7daca12` |
| PG üretici stdout SHA-256 | `1b22044dcb5434a1f25ec245cb8ca7d4b37e226b2c6467f94a9b3e0fddc842df` |
| PG effective_policy_id | `67c5c353263984e412b964cc7334c20bfbf4cb879abb2d9da85e120a8b31cfd9` |

[Golden sonrası](evidence-6.2c0/golden-after.json),
[PG sonrası](evidence-6.2c0/pg-after.jsonl),
[sürüm sonrası](evidence-6.2c0/versions-after.txt),
[byte karşılaştırmaları](evidence-6.2c0/invariance.json).
Golden, policy dili, PG adaptörü, sürüm sabitleri değişmedi. C1, C2 run olayları,
5b.2 zarf/payload ayrımı veya üretimde permit kullanımı uygulanmadı.

## Kanıtların yeniden kontrolü ve teslim

[run-final-checks.py](evidence-6.2c0/run-final-checks.py) komutları ve her adımın
ham çıktısını saklar; [exit kodları](evidence-6.2c0/final-exit-statuses.json).
[summarize.py](evidence-6.2c0/summarize.py) sayıları, test adlarını, başlangıç
commit'indeki frozen dosyaları, WAL/PG byte eşitliğini, dependency yönünü ve
constructor geri alımını yeniden doğrular;
[son kontrol](evidence-6.2c0/summary-checks.txt).
[SHA256SUMS](evidence-6.2c0/SHA256SUMS) kanıt dosyalarını listeler.
Bu oturumun disposable lab konteynerleri teslim öncesinde kaldırılır;
[temizlik](evidence-6.2c0/lab-cleanup.txt).

Kaynak, test, manifest ve rapor için staged whitespace kontrolü exit **0**;
[durumlar](evidence-6.2c0/staged-whitespace-status.json). Ham Cargo çıktıları
son boş satırlarıyla korunduğu için bütün raw dosyaları kapsayan kontrol exit
**2** verir; [ham çıktı](evidence-6.2c0/staged-raw-whitespace.txt). Ham kanıtlar
bu kontrolü yeşile çevirmek için biçimlendirilmedi.
