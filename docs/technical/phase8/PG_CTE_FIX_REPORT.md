# PG DML write-CTE düzeltme raporu

Tarih: 2026-12-06 (Europe/Istanbul). Taban: `origin/main` =
`5b39d47a5aa9aae4ea40571478c07459970c8028`, fetch ile doğrulandı.
Dal: `fix/pg-dml-write-cte`, temiz tabandan oluşturuldu. Push/PR yok.
Bu düzeltme Faz 8 uygulamasından ayrıdır. Üretim değişikliği yalnız PG classifier
ve PG invariant sabitidir; policy JSON, evaluator ve reason code'lar değişmedi.

## Kök neden ve tasarım

Tabandaki gerçek çıpalar:
`src/gate/classifier.rs:491` (`analyze_pg_insert`), `:539` (`analyze_pg_update`),
`:569` (`analyze_pg_delete`) WITH okumuyor. SELECT `:469` üzerinden
`:740` (`pg_select_has_write_cte`) taramasını çağırıyor; `:748` yardımcı kontrolü
CTE içindeki CTE'lere iniyor, fakat tarama yalnız SELECT'in kendi WITH'inden
başlıyor. `analyze_pg_node:221` yalnız fonksiyon taraması yapıyor.
8A'nın kök neden iddiası doğrulandı. Ham numaralı kaynak: `24-code-anchors.txt`.

Yeni tek yardımcı `src/gate/classifier.rs:755`, `pg_has_write_cte`, protobuf AST'nin
serde yapısal gösterimini açık bir yığınla özyinelemeli dolaşır. Her CTE'nin
`ctequery.node` alanındaki INSERT/UPDATE/DELETE/MERGE düğümünü saptar; alt alanlar
ve diziler de dolaşılır. Böylece WITH, CTE içi WITH, kaynak SELECT, scalar subquery,
FROM/USING, VALUES ve RETURNING alanları aynı taramadan geçer. SQL metninde arama
yapılmaz; literal/identifier değerleri AST düğümü oluşturamaz. Parser CTE içinde
DDL kabul etmez. Ek serde allocation maliyeti var; performans ölçümü yapılmadı.

SELECT/INSERT/UPDATE/DELETE ortak girişte `src/gate/classifier.rs:224–230` aynı
yardımcıyı bir kez çağırır. Dört ayrı yamaya gerek yok. Ortak sinyal/işlem uygulaması
`:350–358`: `cte_write`, WRITE + DML. Yalnız sinyal eklemek yeterli olmazdı:
`policies/prod_safety_baseline_v1.json:24–32` kuralı `operation=DML` ile eşleşir.
Bu, SELECT içindeki mevcut yazıcı CTE'nin aynısı olan BLOCK /
`cte_write_blocked` / `baseline.dml.cte_write_block` / HIGH yolunu sağlar.
SELECT INTO'nun mevcut DDL önceliği korunur. DML hedefi/kapsamı ve komut türü
korunur; yeni çok hedefli IR tasarlanmamıştır.

`pg_query::NodeEnum::nodes()` bazı alanları (VALUES ve RETURNING dahil) atlar;
bu yüzden tarama bu eksik gezgine bağlanmadı. Kütüphane değişmedi.

## Vaka tablosu: gerçek analyzer + evaluator

Tüm başarılı analizler gerçek `analyze_sql` + aktif baseline
`PolicyEvaluator::new_active(...).evaluate(..., Enforce)` kullanır.
Önce: `05-before-probe.txt`; sonra: `19-positive-probe.txt`.
Tam SQL, analiz, sinyaller ve evaluation JSON'ları bu ham dosyalardadır.
Regresyonlar reason, rule, karar, query/operation sınıfı ve risk düzeyini SELECT
referansıyla karşılaştırır. Normal scope/target farklılıkları eşit sayılmaz.

| Vaka | Önce | Sonra |
|---|---|---|
| `insert_top_with` | ALLOW / `write_allowed` | BLOCK / `cte_write_blocked` |
| `update_top_with` | ALLOW / `write_allowed` | BLOCK / `cte_write_blocked` |
| `delete_top_with` | REQUIRE_APPROVAL / `scoped_delete_requires_approval` | BLOCK / `cte_write_blocked` |
| `nested_cte` | ALLOW / `write_allowed` | BLOCK / `cte_write_blocked` |
| `recursive_cte` | ALLOW / `write_allowed` | BLOCK / `cte_write_blocked` |
| `select_subquery` | ALLOW / `read_allowed` | BLOCK / `cte_write_blocked` |
| `update_from` | ALLOW / `write_allowed` | BLOCK / `cte_write_blocked` |
| `delete_using` | REQUIRE_APPROVAL / `scoped_delete_requires_approval` | BLOCK / `cte_write_blocked` |
| `update_scalar` | ALLOW / `write_allowed` | BLOCK / `cte_write_blocked` |
| `insert_values_subquery` | ALLOW / `write_allowed` | BLOCK / `cte_write_blocked` |
| `update_returning` | ALLOW / `write_allowed` | BLOCK / `cte_write_blocked` |
| `select_insert_cte` | BLOCK / `cte_write_blocked` | BLOCK / `cte_write_blocked` |
| `select_update_cte` | BLOCK / `cte_write_blocked` | BLOCK / `cte_write_blocked` |
| `cte_dml_nested_with` | ALLOW / `write_allowed` | BLOCK / `cte_write_blocked` |
| `select_reference` | BLOCK / `cte_write_blocked` | BLOCK / `cte_write_blocked` |

Önemli doğruluk notu: üst düzey DELETE ve DELETE…USING önceden ALLOW değil,
REQUIRE_APPROVAL alıyordu; ham çıktıyı ALLOW olarak yeniden etiketlemedik.
SELECT içindeki doğrudan INSERT/UPDATE/DELETE CTE'leri önceden de BLOCK idi.
Okuyan WITH, okuyan recursive WITH, düz INSERT ve SQL benzeri literal kontrolleri
ALLOW kalır, `cte_write` üretmez (`19-positive-integration.txt`).

### INSERT…SELECT, MERGE ve EXPLAIN

`unsupported_sources_and_merge_stay_closed` testi, üç vaka için gerçek
`analyze_sql` hatasını ve `build_envelope` → `classification_explain` BLOCK
çıktısını kaydeder: önce `05-before-unsupported.txt`, sonra
`19-positive-integration.txt`. Başarısız analiz evaluator'a gönderilmez;
fail-closed gate yolu kullanılır.

- INSERT…SELECT kaynak SELECT'inin kendi WITH'i: önce/sonra
  `Unsupported("unsupported_insert_shape")`, BLOCK / `unsupported_sql_shape`.
  Taban `src/gate/classifier.rs:823–826`, yeni `:845–849`; önceden ALLOW değildir.
- MERGE: parser kabul ediyor, classifier taban `:322`, yeni `:331–335` üzerinden
  `Unsupported("merge_statement")`; BLOCK / `unsupported_sql_shape`. Bu davranış
  değiştirilmedi. MERGE desteği eklenmedi.
- EXPLAIN ANALYZE DML+CTE: önce/sonra unsupported ve BLOCK. Ayrı bir bypass
  bulunmadı; wrapper desteği eklenmedi.

### Extended protocol ve SQL PREPARE

`src/pgwire/session.rs:1864` Bind resolver'ını çağırır;
`src/pgwire/extended/resolver.rs:168` gerçek `analyze_sql` çağrısıdır.
`tests/pg_dml_write_cte.rs` gerçek Parse/Bind payload decode ve typed parametre
substitution yolunu, hem cache miss hem hit için çalıştırır; ikisi de
`cte_write_blocked` BLOCK üretir.

Ayrıca `src/pgwire/tests.rs:4681` konumundaki `pg_cte_bind_blocks_before_backend_dispatch`
testi gerçek session handler'ına P/B/E/S çerçeveleri verir; baseline evaluator
BLOCK üretir, istemci SQLSTATE 42501 alır. Backend kayıtları yalnız P + sentetik
abort E + S içerir, gerçek Bind/Execute yok; `AXIS_BACKEND_DISPATCHED` yok ve
block audit'inde forwarded=false, bytes=0. Ham kanıt: `19-positive-wire.txt`.
Bu kanıt yalnız statik çağrı grafiği değildir. Backend bu testte kayıt tutan test
taşıyıcısıdır; gerçek PostgreSQL ile proxy uçtan uca testi değildir.

`pg_cte_sql_prepare_execute_rechecks_inner_query` PREPARE'ı kaydeder, EXECUTE'da
iç DML+CTE'nin `cte_write_blocked` ile reddedildiğini ve backend'e sıfır bayt
iletildiğini doğrular. PREPARE'ın lifecycle ALLOW'u yürütme izni değildir.
İlgili mevcut yollar: `src/pgwire/sql_prepared.rs:39`,
`src/pgwire/session.rs:1233–1234` ve `:2324–2325` iç template'i analiz eder.

## Negatif kontrol

Ortak `&& pg_has_write_cte(node)?` çağrısı geçici olarak `&& false` ile değiştirildi.
Sonra classifier byte-for-byte geri yüklendi; bu mutasyon commit'e girmedi.
`final-checks.py` try/finally ile geri yükler ve aynı testleri pozitif olarak tekrar
çalıştırır. İlk kontrol `07-negative-control.txt`; son kontroller:

```text
18-negative-integration.txt:
test result: FAILED. 2 passed; 15 failed; 1 ignored; 0 measured; 0 filtered out; finished in 0.09s
EXIT_CODE=101
18-negative-wire.txt: 0 passed; 2 failed; EXIT_CODE=101
```

15 entegrasyon testi (Bind/cache testi dahil) ve iki session testi çağrı olmayınca
kırılır. Pozitif geri yükleme: 17 passed + 1 yalnız manuel probe ignored;
wire/session 2 passed. Gerçek süreler ve tam stdout yukarıdaki ham dosyalardadır.

## Sürüm ve policy identity

`crates/axis-policy/src/effective_policy.rs:26`: PG `/1` → `/2`.
`:23` ortak motor `axis-decision-engine/1`, `:29` MySQL
`protocol-mysql-invariants/10`, `:20` PG IR `0`: değişmedi.
`:57–64` PG kimliğine PG invariant sabitini verir; `:46–53` length-prefixed
bileşenleri hash'ler. Bu nedenle PG effective id bilinçli değişir.

8A'nın `4bd4ea7b…` değeri gerçek baseline bundle hash'i değil, kimlik testindeki
literal `"bundle"` girdisidir (`crates/axis-policy/tests/phase5a3_identity.rs:11–16`).
İki girdi için de beyan:

| Bundle girdisi | Eski PG id | Yeni PG id |
|---|---|---|
| `bundle` (8A/test) | `4bd4ea7b30669830f50a06c92dad67ed87f419f900c1821e473e77b4cfdca21b` | `b6c39c77d14767d93aa202ce501d968df161d856dec97cb7823bea89ebdc71e5` |
| Baseline `a2bd758d…b676e3c8` | `67c5c353263984e412b964cc7334c20bfbf4cb879abb2d9da85e120a8b31cfd9` | `66d3d7fd9b5ae0b462f8b9fb1c268df47a94c4b9de220d9359a1cdc73e3ca20a` |

Kanıt: `20-identity.txt`, önce/sonra probe evaluation'ları, `17-policy-identities.json`.
MySQL aynı `bundle` için `cb1602695afa60b5cb582b411200b7c3ec5338c6d26ab49cfedb1c9a0418cd48`
kalır; 8A ham identity çıktısındaki değerle aynıdır.
Kimlik testi PG bump'ını bekleyecek şekilde güncellendi. Golden testinin yalnız
historical policy snapshot kimlik doğrulaması generation-time `/1` girdilerine
sabitlendi (`tests/golden_decision_corpus.rs:409–420`); güncel evaluator kimliği
ayrı regresyonlarda doğrulanır. Fixture güncellenmedi.

## 8A kanonik yöntem ve golden/fixture koruması

Önceki durma raporumdaki hash uyuşmazlığı benim yöntem farkımdı; bu rapor onu
geçersiz kılar. 8A dokümanı ve gerçek script'i `f8865ec` içinden okundu.
8A `hash_golden.py`, `evidence-8a/invariants/golden-pg-50.txt` test stdout'unda
`GOLDEN_PG id=` içeren 50 satırı seçer, prefix öncesini atar, byte sırasıyla sıralar,
LF ile birleştirir; son newline yoktur. Fixture'ın JSONL satırlarını hash'lemez.
Script'in birebir kopyası `8a-hash-golden.py` içindedir.

Checkout yapılmadan `git show f78fa4e:tests/fixtures/golden-decision-corpus/decisions.jsonl`
ve aynı komutun `5b39d47` sürümü üzerinde önceki ham fixture yöntemi uygulanınca
ikisi de `c0ec99fbcb2a5f0881b4ba4c17a18ea8b55733e05860187651a49a7849381dd1`
üretir (`03-hash-investigation.txt`). İstenen
`git diff f78fa4e 5b39d47 -- tests/fixtures/golden-decision-corpus/decisions.jsonl`
çıktısı **boştur** (`03-golden-diff.txt`). PR #4 golden'ı değiştirmemiştir.
8A stdout artefaktı o iki tabanda bulunmaz; `f8865ec` içinden okunur. Birebir
script arşivlenmiş 8A stdout'unda ve yeni tabanın yeniden çalıştırılan test
stdout'unda aynı `f3002a84…` sonucunu verir (`04-canonical-*.txt`).

Son kontrol (`23-golden-verification.json`):

```text
count=50
before_sha256=f3002a84d4258f0e466149a9bae9c902aa8d08c7aaa7256eacaffc9b41ee05b9
after_sha256=f3002a84d4258f0e466149a9bae9c902aa8d08c7aaa7256eacaffc9b41ee05b9
byte_equal=true
changed_rows=[]
```

Kanonik önce/sonra dosyaları `23-golden-pg-canonical-{before,after}.txt`.
MySQL 12 fixture satırı (dosya sırası, LF, son newline yok) önce/sonra
`a2f18127a87eb9bfd785bc015f10a9cd1a76d30763d2868397b931320b66ffc5`.
MySQL golden testleri geçer (`21-golden-mysql-after.txt`).
`git diff origin/main -- tests/fixtures` boş (`15-fixture-diff.txt`).
Aşağıdaki dosya hash'leri önce/sonra aynıdır (`01-fixtures-before.json`,
`15-fixtures-after.json`); tarihsel audit ve serde dosyaları değiştirilmedi.
Bu iki manifestte eski `PG_CANONICAL_50` anahtarı ve `02-pg-baseline-canonical.jsonl`
dosya adı önceki yanlış yöntemin tarihsel adlarıdır: ham fixture PG satırlarını
ifade ederler. Gerçek 8A karar-çıktısı kanonik hash'i yalnız `23-*` kanıtıdır.

| Dosya | Önce = sonra SHA-256 |
|---|---|
| `tests/fixtures/audit-historical-v0/NOTICE` | `e8f16af78fa0f5581aaaba7e15be902bdfc6669a5b142bd6c0050918d19ea20b` |
| `tests/fixtures/audit-historical-v0/SHA256SUMS` | `53adf70ee2eaa9e8566eb42a94dc2971d7e7d2cf49e173e20834a3c1a945c280` |
| `tests/fixtures/audit-historical-v0/TEST-KEY-1.private.json` | `5f3c9abe9c8d1d40842227780f1f8a5ec4c126f8191275a865e42689f7ce9d24` |
| `tests/fixtures/audit-historical-v0/TEST-KEY-1.public.json` | `b8e9e39695546755d16eb7d3e953f470db5f3e1d1ea34a15ca8fa8df8a2de1fc` |
| `tests/fixtures/audit-historical-v0/TEST-KEY-2.private.json` | `da8e941ad37d51a8b705e60b1ec645bb614be1ba9f2e33feb4bcf20e9355557f` |
| `tests/fixtures/audit-historical-v0/TEST-KEY-2.public.json` | `a9e6f6c5f407e64330863f18af9021f6bf813b022c6a2d48037019868d2c52da` |
| `tests/fixtures/audit-historical-v0/audit.log` | `e89561222cf75a2cc1d71d86aa5baffa30ce85fa9cf51ee773efa77689182a8b` |
| `tests/fixtures/audit-historical-v0/epochs.log` | `958ade1e06b1b9535e3a334bd90a4b826a2dd1e59288e0a5f15e455d328068fe` |
| `tests/fixtures/audit-serde-v1/audit.log` | `c09c8c701a45226d0a79241ce053b4fdc625a337855cb73f573660687f0acc5e` |
| `tests/fixtures/audit-serde-v1/epochs.log` | `3926c4ae1044c10062d74db855253b36ea854c14fb529e89429561a7f7f7d664` |
| `tests/fixtures/golden-decision-corpus/decisions.jsonl` | `b2dc67db64e8e62610ab596f37e761d79687af34f2acf4fcd4ccb975f379673b` |

## Test koşumları (tüm kırmızı koşumlar korunmuştur)

İlk **workspace** komutu `cargo test --workspace`; exit 101.
PG kimlik testi hâlâ `/1` beklediğinden kırıldı. Ham özet:

```text
test result: ok. 1 passed; 0 failed; 0 ignored; 0 measured; 0 filtered out; finished in 0.00s
test result: ok. 1 passed; 0 failed; 0 ignored; 0 measured; 0 filtered out; finished in 1.09s
test result: ok. 6 passed; 0 failed; 0 ignored; 0 measured; 0 filtered out; finished in 0.00s
test result: ok. 2 passed; 0 failed; 0 ignored; 0 measured; 0 filtered out; finished in 0.00s
test result: ok. 21 passed; 0 failed; 0 ignored; 0 measured; 0 filtered out; finished in 0.00s
test result: ok. 7 passed; 0 failed; 0 ignored; 0 measured; 0 filtered out; finished in 0.00s
test result: ok. 1 passed; 0 failed; 0 ignored; 0 measured; 0 filtered out; finished in 3.05s
test result: FAILED. 0 passed; 1 failed; 0 ignored; 0 measured; 0 filtered out; finished in 0.00s
EXIT_CODE=101
```

İlk derleme taslağı ayrıca `00-draft-compile.txt` içinde exit 101 ile korunur:
test-only frame builder'lar integration test'e görünmüyordu, explain imzası
eksikti. Test payload'ları public decoder'a verilerek ve imza düzeltilerek giderildi;
üretim API'si açılmadı. `10-wire-tests.txt` ilk session testi 1/2: istemci çıktısının
ilk çerçevesi ParseComplete olduğundan ErrorResponse yanlış seçilmişti. Testte
E çerçevesi seçildi; `10-wire-tests-corrected.txt` 2/2 geçti. Bunlar workspace
koşumları olarak yeniden adlandırılmadı.

| Workspace koşumu | Ham dosya | Sonuç / neden |
|---|---|---|
| 1 | `08-workspace-first.txt` | 101; 39 passed, 1 failed; eski PG sürüm beklentisi |
| 2 | `11-workspace-final.txt` | 101; 305 passed, 1 failed; PyMySQL eksik |
| 3 | `14-workspace-third.txt` | 101; 806 passed, 2 failed; donmuş policy snapshot id'sinin yeni canlı id ile eşitliği |
| 4 (son) | `16-workspace-final.txt` | **0; 852 passed, 0 failed, 95 ignored; 71 test/doc-test özeti** |

Dosya adındaki eski `final` etiketi başarı iddiası değildir; her dosyada gerçek
exit kodu var. Tüm ham `test result:` satırları `24-workspace-summaries.txt` içinde.
Son workspace sonrasında negatif kontrol yapılmış, aynı classifier baytları geri
yüklenmiş ve odak testleri tekrar yeşil doğrulanmıştır. Kalıcı kod değişikliği yok.

Eksik PyMySQL, CI `.github/workflows/ci.yml` ile aynı `PyMySQL==1.1.2` sürümüyle
`/tmp/axis-cte-fix-python` venv'ine kuruldu; testlerde PATH bu ortama öneklendi.
Repo dependency/lockfile değişmedi. Ham kurulum: `13-python-dependency.txt`.

Son kontroller:

- `cargo fmt --all -- --check`: exit 0 (`22-fmt.txt`).
- CI komutu `cargo clippy --locked --workspace -- -D warnings`: exit 0
  (`22-clippy-final.txt`). Cargo'nun dependency future-incompatibility bildirimi
  var; Clippy warning/error yok.
- Üretim/test/rapor diff whitespace kontrolü temiz:
  `git diff --check origin/main -- src crates tests docs/technical/phase8/PG_CTE_FIX_REPORT.md`.
  Ham kanıtlarda psql tablo başlıklarının trailing space'leri ve test çıktılarının
  sondaki boş satırları korunmuştur; tüm kanıtları kapsayan whitespace denetimi
  bunları bildirir. Ham stdout bu bildirimi gizlemek için değiştirilmedi.
- Odak testleri, identity, PG ve MySQL golden: exit 0 (`19-*`, `20-*`, `21-*`).

## Gerçek PG motoru

Çalışan sistem PG sunucusu yoktu. Kurulu binary'lerle ayrı `/tmp` dizininde,
yalnız Unix socket dinleyen disposable PostgreSQL **18.7** başlatıldı. Yeni test
cluster'ındaki accounts/customer_feedback tablolarında her probe BEGIN/ROLLBACK
ile yürütüldü; sonunda sunucu kapatılıp dizin kaldırıldı.
`pg-engine-check.py` ve `09-pg-engine.txt` tam script/çıktıdır.

Üst düzey INSERT/UPDATE/DELETE WITH şekilleri motor tarafından kabul edilir.
INSERT vakasında üst sorgu CTE'ye referans vermemesine rağmen accounts sayısı 0,
feedback sayısı 1 olur: gizli DELETE gerçekten yürür. `cte_dml_nested_with` de
kabul edilir. İç içe SELECT içindeki yazıcı WITH, subquery/FROM/USING/VALUES/
RETURNING örnekleri PG'de `WITH clause containing a data-modifying statement must
be at the top level` hatasıyla reddedilir (psql exit 3). Gate bu parser-accepted
şekillerde konservatif BLOCK üretir; bunlar motor tarafından yürütülebilir canlı
bypass olarak sayılmamıştır. Özgün üst düzey açık motor tarafından doğrulanmıştır.

## FINDING ve NOT VERIFIED

Yeni, bağımsız bir canlı bypass doğrulanmadı. EXPLAIN ANALYZE fail-closed;
PREPARE→EXECUTE iç sorgusu ve Bind yetkili yolu testle kapalı doğrulandı.
8A'nın genel opaque function etkisi konusu bu düzeltmede araştırılmadı/değişmedi.

NOT VERIFIED:

- Gerçek PG backend ile ağ üzerinden AXIS proxy uçtan uca yürütmesi; session/wire
  kanıtı kayıt tutan backend ile, SQL yürütme kanıtı ayrı gerçek motorladır.
- PG 18.7 dışındaki sunucu sürümleri, performans/latency etkisi.
- Workspace'teki 95 ignored lab/E2E testi; PASS olarak sayılmadı.

## Kapsam ve commitler

İlk commit'in staged diff özeti:

```text
 crates/axis-policy/src/effective_policy.rs    |   2 +-
 crates/axis-policy/tests/phase5a3_identity.rs |  19 ++-
 src/gate/classifier.rs                        |  80 ++++++----
 src/pgwire/tests.rs                           | 102 ++++++++++++
 tests/golden_decision_corpus.rs               |  11 +-
 tests/pg_dml_write_cte.rs                     | 216 ++++++++++++++++++++++++++
 6 files changed, 393 insertions(+), 37 deletions(-)

```

Bu altı dosya PG classifier + PG testleri + sürüm sabitidir; ikinci commit yalnız
bu rapor ve `evidence-pg-cte-fix/` içerir. MySQL üretim kodu, politika/evaluator,
serde/audit/golden fixture'ları değişmedi. Son birleşik diff ve commit kimliği
kanıtları kapanışta aynı kanıt dizinine kaydedilir. Düzeltme commit'i `6e23cb1`.
İki commit de Selman Vural <vuralselman00@gmail.com> author **ve** committer
kimliğiyle yerel oluşturulur. Son `git log` ve temiz `git status` çıktısı ayrıca
kapanış yanıtında verilir; rapor commit'i kendi hash'ini içermez.
