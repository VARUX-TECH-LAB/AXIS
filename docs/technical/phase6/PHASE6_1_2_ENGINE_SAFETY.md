# Faz 6.1.2 — MySQL engine safety güvenli varsayılanı

2026-12-02 (Europe/Istanbul). Dal: `fix/mysql-engine-safety-default`.
Başlangıç: main `3968c4d`. Üretim düzeltmesi: `3812179`.
6.2 uygulanmadı; `6.2-run-draft` stash'i değiştirilmedi. Push/merge yok.

## Sonuç

`EngineSafetyConfig::default().enabled=true`; binary varsayılanı açık.
`AXIS_MYSQL_ENGINE_SAFETY` yalnız `on` / `off` kabul eder; eksik değer `on`,
yazım hatası startup hatasıdır. Açıkken introspection kullanıcı/parolası yoksa
veya boşsa listener açılmaz. `off` başlangıcında WARN ve imzalı
`EngineSafetyDisabled` olayı, listener'dan önce başarılı durable commit ister.
Kimlik bilgileri log/audit'e yazılmaz. Kapatma gözlemi mevcut signed transport'un
**commit** yolundan geçer; yeni log/spool/run mekanizması yoktur.

Kimlik bilgilerinin varlığı startup'ta denetlenir; bağlantı/grant doğruluğu
startup'ta kanıtlanmaz. Resolver lazy bağlanır; arıza/yetersiz görünürlük mevcut
fail-closed/onay davranışına tabidir. Binary startup denetimi, kütüphanenin her
çağıranı için otomatik bir startup denetimi değildir.

## Bayrağın bütün üretim okuma yolları

Yollar son kaynak satırlarına göredir; `tap.rs` değişikliği yalnız açıklamadır.
`enabled` alanının üretimdeki bütün okumaları: `tap.rs:654,1362,1506,1839,2006`
ve binary startup/config. Resolver içinde bu bayrağı okuyan bir dal yoktur.

| Koruma / yol | Bayrağa bağımlılık | Dosya:satır |
| --- | --- | --- |
| Otomatik session links / resolver / approval gate kurulması | `enabled OR review_channel OR iki introspection credential`; false tek başına links'i yasaklamaz | `crates/protocol-mysql/src/tap.rs:654` |
| QUERY multi-statement / Unsupported hard-deny | Doğrudan true gerekir; policy geçersiz kılamaz | `tap.rs:1362`; `engine_safety.rs:29` |
| PREPARE ve EXECUTE Unsupported hard-deny | Doğrudan true gerekir | `tap.rs:1839,2006` |
| COM_QUERY storage-engine risk değerlendirmesi: MyISAM/MEMORY/unknown | Links + true; write/DDL/aktif transaction implicit sınıfında | `tap.rs:1506,1517,1663`; `engine_safety.rs:158` |
| Mixed-engine tx takibi ve onay yükseltmesi | EngineTrack üretimi true bloğunda; tracker yalnız upstream OK'den sonra ilerler | `tap.rs:1680,2884`; `engine_safety.rs:74,95,158` |
| DDL/diğer generic implicit-commit risk yükseltmesi ve marker üretimi | Links + true; aktif transaction'da | `tap.rs:1506,1508,1663,1674` |
| BEGIN-in-tx ve SET autocommit=1 özel implicit marker'ları | Yalnız links/tx şartı; doğrudan enabled şartı yok | `tap.rs:1441,1451,1472,1478` |
| Implicit OK/ERR/ambiguous audit ve session-state uygulama | Önceden üretilen pending marker'a bağlı; tekrar enabled kontrolü yok | `tap.rs:2917,2993` |
| DDL engine cache invalidation | COM_QUERY engine bloğunda true gerekir | `tap.rs:1653` |
| Engine assessment O8 fresh fallback / memo | True bloğunda; önce statement catalog sonucu kullanılır, yoksa resolve_fresh | `tap.rs:1545,1551,1563` |
| Base-table teyidi, trigger yokluğu, FK transitif kapanışı | Bayraktan bağımsız catalog refinement; kullanılabilir resolver ve taze/yeterli evidence gerekir | `com_query.rs:76,92`; `catalog_effects.rs:33,104,114,167,178` |
| Katalog için O8 resolve_fresh (read/write her statement) | Resolver varsa false'ta da çalışır; true olmadan credentials/review/explicit links ile erişilebilir | `catalog_effects.rs:74`; `engine_metadata.rs:508` |
| PREPARE/EXECUTE catalog refinement | Links + temiz scope/charset; doğrudan enabled şartı yok. COM_QUERY storage assessment'ıyla aynı yol değildir | `tap.rs:1818,1985`; `prepared_enforce.rs:302` |
| Breaker, negatif/success cache, half-open, health audit | Resolver'dan bağımsız kapatılmaz; resolver çağrıldığında enabled okunmaz | `engine_metadata.rs:472,508,525,564` |
| INFORMATION_SCHEMA: engine/TABLE_TYPE/TRIGGERS/privileges/FK, init_connect/partial_revokes | Resolver sorgusu enabled okumaz; visibility koşulları ayrıca uygulanır | `engine_metadata.rs:786,799,826,827,899` |
| Policy/effect floor, charset/scope taint, file-I/O/LOAD DATA, kontrol-komut retleri | Bayraktan bağımsız; bunların kapanmış olduğu söylenemez | `tap.rs:1343,1735,1815,1982,2271`; `com_query.rs:76` |

`tap.rs`, `engine_safety.rs`, `catalog_effects.rs`, `engine_metadata.rs`,
`com_query.rs`, `prepared_enforce.rs` yukarıda `crates/protocol-mysql/src/`
altındadır. Otomatik link oluşmasının dolaylı etkisi ile açık boolean koşulları
ayrıldı. Önceki “production integration enables it” ve “E1–E4 yalnız true'da”
yorumları düzeltildi. Bayrak kapalıyken bütün katalog korumaları kapalı iddiası yok.

## Önce ölçülen korpuslar ve satır farkları

Meşru korpus bulundu: `tests/fixtures/legitimate-traffic-corpus/mysql_phase_g.jsonl`,
**117 satır**. Mevcut 5a.2 wire recorder/review harness'i bool parametresiyle
çalıştırıldı; credential, policy, trafik ve ret beklentileri korundu.
Üretim değişikliğinden önce [corpus-before.txt](evidence-6.1.2/corpus-before.txt),
sonra [corpus-after.txt](evidence-6.1.2/corpus-after.txt). Karar/sayım çıktıları eşit.

| Policy | enabled | ALLOW olmayan / toplam | legitimate_false_deny_rate | NOT_SENT |
| --- | --- | --- | --- | --- |
| permissive | false | 1 / 117 | 0.008547008547008548 | 0 |
| permissive | true | 1 / 117 | 0.008547008547008548 | 0 |
| baseline | false | 19 / 117 | 0.1623931623931624 | 0 |
| baseline | true | 19 / 117 | 0.1623931623931624 | 0 |

Tek wire karar farkı: **permissive `g1_batch/068`, REQUIRE_APPROVAL → BLOCK**.
Kapalıyken bir onay isteği, açıkken sıfır onay isteği vardır; hard-deny önce gelir.
Oran “ALLOW değil” ölçümüdür; her ret semantik bir false positive diye kanıtlanmaz.

MySQL golden'ın **12 satırı**, mevcut karar giriş noktası ve gerçek relay'in
kullandığı hard-deny helper'ıyla iki flag değerinde ölçüldü. Karar farkı **0/12**;
`mysql-unsupported-block` için yalnız reason değişir:
`mysql_effects_unknown` → `engine.unsupported_hard_deny` (BLOCK → BLOCK).
Saf golden evaluator flag veya session links sahibi değildir; bu ölçümde katalog
eklenmedi. Ayrıca golden satırları gerçek MySQL relay'inden false/true ile
ayrı bağlantılarda geçirildi; `GOLDEN_WIRE_DIFF` kayıtları gerçek cevapları ve
onay/retleri içerir. Bu wire ölçümünde resolver vardır; örneğin accounts SELECT
saf katalogsuz karar ölçümünün aksine ALLOW olabilir.

Bütün satırlar, değişmeyenler dahil:
[corpus-comparison.tsv](evidence-6.1.2/corpus-comparison.tsv),
[golden-wire.json](evidence-6.1.2/golden-wire.json).
Özet: [corpus-summary.json](evidence-6.1.2/corpus-summary.json).

## Gerçek MySQL 8.4.11 — eski binary varsayılanı

Üretim koduna dokunmadan binary build edildi; introspection/TTY eklenmedi.
Gerçek InnoDB/MyISAM tabloları root test hesabıyla hazırlandı; istemci testuser.
[Ham çıktı ve tekrar kaynağı](evidence-6.1.2/binary-before.txt),
[binary_baseline_probe.py](evidence-6.1.2/binary_baseline_probe.py).

| Somut deneme | Eski binary sonucu | Kanıtın sınırı |
| --- | --- | --- |
| Negotiated `SELECT 1; SELECT 2` | İki sonuç: 1 ve 2 | Multi-statement engine hard-deny fiilen kapalı |
| BEGIN ardından InnoDB UPDATE | `1142 write_blocked` | Policy durdurdu; engine assessment/takip olayı yok |
| Aynı tx'de MyISAM UPDATE | `1142 write_blocked` | Policy durdurdu; mixed-engine yoluna ulaşılmadı |
| Aktif tx'de CREATE TABLE | `1223 ddl_requires_approval` | Policy onayı yok; engine implicit-commit yolu çalışmadı |

28 imzalı kayıt, **0 engine protocol event**. Eski binary'nin sabit baseline
policy'si yazı/DDL'yi durdurduğu için bu binary üzerinde başarılı mixed-engine
write veya DDL implicit commit sonucu **BELİRSİZ / bu yolda ölçülmedi**; bunların
upstream gerçekleştiği iddia edilmiyor. Boolean koşulları kaynak tablosunda açık.
Permissive library testleriyle binary varsayılanı birbirine genellenmedi.

Yeni binary: credential yokken başlangıç reddi; credential varken gerçek base-table
SELECT ALLOW; varsayılan batch BLOCK (`engine.multi_statement_hard_deny`);
açık `off` batch ALLOW. [binary-after.txt](evidence-6.1.2/binary-after.txt).
MyISAM hold, mixed engine, implicit commit, O8 ve breaker canlı testleri de aşağıdaki
tam MySQL matrisinde geçti. Bunlar yeni default binary'nin policy'sini gevşetmez.

## Eski false varsayımı açıklaştırılan mevcut testler

Beklenti gevşetilmedi; assertion/ret/sıfır-byte şartı kaldırılmadı.

| Dosya | Test adı | Neden / açık false ayarı |
| --- | --- | --- |
| `crates/protocol-mysql/tests/phase5a_effects.rs` | `phase5a_closure_block_wire` | Engine floor yerine payroll policy rule'unu ve batch closure'ı ölçer; config'te false |
| aynı dosya | `phase5a_closure_approval_wire` | Policy/effect onay payload'ını izole eder; config'te false |
| `crates/protocol-mysql/tests/phase_h_tls.rs` | `tls_full_flow_and_classifier_block_over_tls` | Mock TLS upstream'de katalog/onay worker'ı yok; TLS içi classifier/1223 beklentisi korunur |
| `crates/protocol-mysql/tests/phase5a2_catalog.rs` | `phase5a2_live_wire_plain_writes_without_approval` | Catalog/policy izolasyonu; start_harness açık false |
| aynı dosya | `phase5a2_live_cascade_targets_are_written` | FK closure'ın wire etkisi; start_harness açık false |
| aynı dosya | `phase5a2_live_self_reference_checks_update_policy` | Self-FK policy kontrolü; start_harness açık false |
| aynı dosya | `phase5a2_live_legitimate_corpus` | Eski 117 satırlık ölçümün modu sabit false; yeni karşılaştırma ayrıca false/true çalışır |
| `tests/mysql_evidence_transport.rs` | `real_mysql_signed_transport_asymmetric_failure_and_recovery` | WAL/kuyruk arızasını engine breaker'dan izole eder; config'te false |

İlk workspace geçişindeki 2 assertion ve TLS timeout'u saklandı
(`workspace-initial.txt`, `workspace-diagnostic.txt`). Ek transport geçişinde
bir test gerekli evidence-dir env'i olmadan çalıştırılmıştı; diğerinde eski false
varsayımı nedeniyle breaker review'ü engelledi. Env ve explicit false düzeltilince
2/0/0 geçti; önceki çıktı `mysql-transport-initial.txt` içinde durur.

## Sürüm ve PG invariance

MySQL **/8 → /9**; engine **axis-decision-engine/1** ve PG
**protocol-pg-invariants/1** sabit. Varsayılan enforcement değiştiği için MySQL
kimliği bump edildi; ortak evaluator, policy, parser ve PG kaynakları değişmedi.

| PG ölçümü | Önce = sonra |
| --- | --- |
| effective_policy_id | `67c5c353263984e412b964cc7334c20bfbf4cb879abb2d9da85e120a8b31cfd9` |
| 50 satırlık PG golden fixture SHA-256 | `05100ff3f464263dd0757baa3f21f1fb17bc42295dde8e627b410053c7daca12` |
| PG generator çıktı SHA-256 | `1b22044dcb5434a1f25ec245cb8ca7d4b37e226b2c6467f94a9b3e0fddc842df` |

Fixture ve generator çıktıları bayt düzeyinde karşılaştırıldı.
[pg-invariance.json](evidence-6.1.2/pg-invariance.json),
[pg-fixture-invariance.json](evidence-6.1.2/pg-fixture-invariance.json).
Shared golden ve 117 satırlık meşru korpus dosyaları da değişmedi.

## Workspace testleri

`cargo test --workspace --locked`: **770 passed / 0 failed / 94 ignored**, exit 0.
[Ham çıktı](evidence-6.1.2/workspace-test.txt).
Önceki 766/0/92 tabanına 2 binary unit + 2 startup testi ve 2 ignored canlı test
(karşılaştırma, binary e2e) eklendi. Ölçüm helper'ı üretim değişiminden önce
eklendiğinden `workspace-before.txt` **766/0/93** sayar; artan bir ignored budur.

## Clippy

`cargo clippy --workspace --locked -- -D warnings`: exit 0.
[Ham çıktı](evidence-6.1.2/clippy.txt). Yeni `#[allow]` yok.

## Format

`cargo fmt --all --check`: exit 0. [Ham çıktı](evidence-6.1.2/fmt.txt).

## Cargo deny

`cargo deny check`: exit 0; advisories/bans/licenses/sources ok.
[Ham çıktı](evidence-6.1.2/deny.txt). Mevcut config/advisory uyarıları korundu;
manifest/lockfile veya deny istisnası değiştirilmedi.

## Gerçek MySQL 8.4 e2e

Tam protocol-mysql matrisi: **361/0/0**, 25 sonuç satırı, exit 0;
[mysql84-matrix-initial.txt](evidence-6.1.2/mysql84-matrix-initial.txt).
Ayrı binary startup/canlı testleri **3/0/0**;
audit transport **2/0/0**. Örtüşen tekrarlar bağımsız senaryo diye toplanmadı.
Golden wire genişletmesi sonrasında karşılaştırma hedefi ayrıca yeniden geçti.
Sayılar ham `test result:` satırlarından `summarize.py` ile çıkarıldı:
[test-counts.json](evidence-6.1.2/test-counts.json).

Standart Docker bridge lab kurulumu bu host'ta veth oluşturamadı. Aynı
`mysql:8.4.11` imajıyla host-network, tmpfs üzerinde 3307/3311/3312 fixture'ları
çalıştırıldı; gerçek sürüm/imaj/network [mysql-environment.txt](evidence-6.1.2/mysql-environment.txt).
Bu MySQL kapısı PostgreSQL canlı sertifika lab'ı çalıştırıldı iddiası değildir.

İmzalı opt-out byte'ları: [signed-optout.wal](evidence-6.1.2/signed-optout.wal),
[public epoch kaydı](evidence-6.1.2/signed-optout.epochs.log).
Bağımsız verifier **PASS, 1 event**: [optout-verify.txt](evidence-6.1.2/optout-verify.txt).
Gerçek epoch dosya adı `epochs.log`; artifact kopyasında açık farklı isim verildi.
İlk capture helper'ının yanlış `audit.epochs.log` varsayımı düzeltilip capture ve
verifier yeniden çalıştırıldı. Özel anahtarlar kanıt paketinde yoktur.

README, `.env.example`, MySQL runtime config dokümanı ve RELEASE_STATUS güncellendi.
UpstreamChannel/permit/run/byte conservation, 6.2 stash'i ve 6.3 değiştirilmedi.
