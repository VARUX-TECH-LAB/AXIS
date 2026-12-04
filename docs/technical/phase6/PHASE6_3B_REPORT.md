# AXIS Faz 6.3B — Prepared yürütme kapısı: PrepareOnly

Tarih: 4 Aralık 2026 (Europe/Istanbul). Dal: `faz6/prepared-gate`, taban
`af5055a` (6.3A raporu; o da `main @ 2134009` üzerinde). Push yok.
Dayanak: [PHASE6_3A_REPORT.md](PHASE6_3A_REPORT.md). Ham çıktılar:
[evidence-6.3b](evidence-6.3b/).

6.3A, PREPARE için ayrı bir yetki türünün 6.2 sınıflandırmasını değiştirmeyi
gerektirdiği için durmuştu. Bu model farkı kullanıcı tarafından karara bağlandı:
**PREPARE = PrepareOnly**. 6.3B bu kararın uygulamasıdır.

## Kapsam ve sonuç

| # | Kapsam maddesi | Durum |
|---|---|---|
| 1 | PREPARE → `PrepareOnly` permit; parse edilebilen ve hard-deny almayan sorgu kabul edilir, yazma yetkisi vermez | Uygulandı |
| 2 | Yetkili karar EXECUTE'ta yeniden hesaplanır | Değişmedi; zaten böyleydi (6.3A §3), yeni testle pinlendi |
| 3 | Prepared snapshot'a `sql_mode`; PREPARE→EXECUTE drift Block | Uygulandı |
| 4 | F-M02: long data EXECUTE kararından önce upstream'e gider; buffer yok, kota sınırıyla kabul edilmiş risk | Belgelendi (kod değişmedi) |

`effects.rs`, golden korpus ve baseline policy JSON'u değiştirilmedi.

## 1. PrepareOnly modeli

**Sınıflandırma.** `execution_gate.rs`: `CommandCode::StmtPrepare` artık
`CommandClass::Execution` değil, yeni `CommandClass::PrepareOnly`. Exhaustive
eşleşme korunuyor; yeni varyant her tüketicide açıkça ele alınmak zorunda.

**Kabul (`prepared_enforce::admit_prepare`).** PREPARE'da policy evaluator
çağrılmıyor. Yalnızca policy'den bağımsız değişmezler reddediyor:

| Kontrol | reason_code |
|---|---|
| decode / boş SQL / sınıflandırma hatası | `BLOCKED prepare: …` (önceki gibi) |
| `MysqlCategory::Unsupported` | `unsupported` |
| FileIo, Replication, sistem şeması `USE` (`mysql_security_hard_deny`) | `mysql_file_io_hard_deny` vb. |
| Effect set decision floor = Block (ör. `SELECT * FROM ?`) | `mysql_effects_unknown` |
| Engine safety hard-deny (tap içinde, önceki gibi) | engine safety nedeni |

Bunların dışında kalan her şey `Decision::Allow` + `reason_code =
prepare_only_admitted`, `matched_rule = mysql.invariant.prepare_only` alır.
Bu karar **yürütme yetkisi değildir**: `decide_prepare`/`decide_prepare_v2`
aynı kabul fonksiyonuna yönlenir; `decide_prepare_with_policy` kaldırıldı.

**Permit (`prepare_only.rs`).** Yeni, protokole ait iki tür:

- `PrepareAdmission` — Clone/Copy/Default/public kurucu yok; yalnızca
  `PrepareAdmission::admit(&PrepareDecision, frame)` üretir. Block kararı veya
  `0x16` olmayan frame reddedilir. Frame'in SHA-256'sını ve kabul özetini
  (`axis-mysql-prepare-only-v1` domain ayırıcısı + wire hash + reason +
  kategori + SQL) taşır.
- `PrepareOnlyPermit` — `mint_prepare_only(admission, bytes, permits)` admission'ı
  tüketir; byte'lar kabul edilen frame ile aynı değilse reddeder ve sequence
  ilerletmez. `ExecutionPermit`'ten bağımsız bir türdür; `decision_digest`
  taşımaz, EXECUTE'u yetkilendiremez.

`upstream_channel.rs`: `CommandPermit::PrepareOnly` + `send_prepare_only`
(oturum/sequence kontrolü, IO'dan önce tüketim; diğer protokol permit'leriyle
aynı kural). Audit: `PermitDecision.permit_class = "PrepareOnly"`,
`decision_digest` alanında kabul özeti.

**PREPARE'da onay yok.** `execution_gate::evaluate(StmtPrepare)` artık
"prepare has no execution decision" ile reddeder; tap PREPARE için approval
hold başlatmaz (`ApprovalScope::Prepare` artık üretilmiyor). Routine call /
DCL gibi önceden PREPARE'da onay isteyen sınıflar EXECUTE'ta
`mysql.execute.*` kuralına göre onaya düşer.

**Davranış değişikliği (bilinçli).**

- Baseline altında `INSERT/UPDATE/DELETE … ?` ve DDL PREPARE'ları artık
  upstream'e gider (önce `write_blocked_at_prepare`/`ddl_blocked_at_prepare`).
  Aynı ifadelerin EXECUTE'u baseline'da `write_blocked_at_execute` /
  `ddl_blocked_at_execute` ile Block kalır. Yazmaya izin veren bir policy
  artık ORM yazmalarını PREPARE'da kesmez; yazma kararı EXECUTE'a aittir.
- Katalog bağımlılığı olan prepared SELECT PREPARE'da onay istemez; onay
  EXECUTE'ta istenir (Faz G testi buna göre güncellendi).
- Policy dosyalarındaki `mysql.prepare` kuralları artık yetkilendirme için
  okunmuyor. Baseline JSON'u değiştirilmedi; bu kurallar etkisiz kaldı. Özel
  policy yazanlar yazma/DDL/onay kısıtlarını `mysql.execute` altında
  tanımlamalıdır.

## 2. EXECUTE'ta yeniden karar

Değişmedi: registry karar saklamıyor; her EXECUTE kanonik SQL'den effect set,
policy, katalog ve engine kontrollerini yeniden yapar ve kendi
`ExecutionPermit`'ini mint eder. PrepareOnly permit'i EXECUTE'a taşınamaz
(tür olarak da). Pin'ler:

- `mutation_write_prepare_only_cannot_skip_execute_policy`: DELETE PREPARE
  kabul edilir, EXECUTE Block / `write_blocked_at_execute`.
- `write_prepare_only_frame_forwarded_execute_denied_with_zero_bytes` (wire,
  SYNTHETIC mock upstream, imzalı WAL doğrulamalı): `INSERT INTO t VALUES (?)`
  PREPARE frame'i upstream'e byte-eşit gider; EXECUTE istemciye ERR
  (`write_blocked_at_execute`) döner; PREPARE sonrası upstream'e **0 byte**;
  permit sınıfları `["Handshake", "PrepareOnly"]` — Execution permit mint
  edilmedi. 5/5 tekrar koşumda geçti.

## 3. `sql_mode` snapshot ve drift

`SessionScopeSnapshot.sql_mode` eklendi; `create_entry_from_prepare` oturumun
`sql_mode` değerini kopyalar; `is_scope_drift` karşılaştırır. Drift varsa
mevcut yol `PreparedParameterDependent/Block` unknown ekler ve EXECUTE Block
olur. Testler: `sql_mode_change_is_scope_drift`,
`execute_blocks_on_sql_mode_drift_after_prepare` (aynı mod Allow; mod
değişince `drift_detected=true`, `scope_changed=false`, Block).

**Sınır:** Oturumun `sql_mode` değeri yalnızca AXIS'in upstream OK sonrası
uyguladığı `SET sql_mode='…'` biçiminden izlenir (`session::parse_sql_mode`).
Boş değer "sunucu varsayılanı, değiştiği gözlenmedi" demektir. İzlenmeyen
SET biçimleri effects tarafında SessionState olarak tanınmaz; bu çalışmada
her biçim için ayrı yarış testi koşturulmadı.

## 4. F-M02 — kabul edilmiş risk

6.3A §5 ölçümü geçerli: permitted (artık PrepareOnly) bir PREPARE'ın long
data frame'i EXECUTE kararından önce upstream'e gider. Karar: **buffer'lanmaz**.
Gerekçe ve sınırlar `tap.rs` içinde koda yazıldı:

- Yalnızca kabul edilmiş PREPARE + registry entry için mint edilir; unknown /
  reddedilmiş / kapatılmış ID reddedilir (6.3A'da ölçüldü).
- Statement başına `long_data_max` (16 MiB) kota; aşan frame forward edilmez.
- Sunucu long data için SQL yürütmez; long data içeren statement'ın her
  EXECUTE'u `PreparedParameterDependent/Block` ile reddedilir.
- Kalan risk: kota oturum başına değil statement başınadır (registry tavanı
  ile çarpılır) ve byte'lar EXECUTE reddinden sonra geri alınamaz.

## Test ve doğrulama

| Koşum | Exit | passed / failed / ignored |
|---|---:|---:|
| Baseline (`cargo test --workspace`, venv PATH) — değişiklik öncesi | 0 | 805 / 0 / 94 |
| Final (`cargo test --workspace`, venv PATH) | 0 | 814 / 0 / 94 (+9 yeni test) |
| `cargo fmt --all -- --check` | 0 | — |
| `cargo clippy --locked --workspace -- -D warnings` (CI komutu) | 0 | — |

Güncellenen mevcut testler (yalnızca PREPARE beklentisi değişen yerler):
`prepared_e2e::e2e_wire_block_zero_bytes` ve
`prepared_mutation::mutation_block_must_enforce_zero_bytes` PREPARE'da hard-deny
örneği olarak `INTO OUTFILE` kullanır (DELETE artık PrepareOnly);
`phase_g_compat` Prisma DDL ve Go interpolate=OFF testleri PREPARE PrepareOnly +
EXECUTE Block/RequireApproval pin'ler; `execution_evidence` dört sınıf
sayımında PREPARE `PrepareOnly` olarak sayılır. Snapshot literal'lerine
`sql_mode` alanı eklendi.

Gerçek MySQL / Go / JDBC lab koşumu yapılmadı; wire kanıtları SYNTHETIC mock
upstream'dir ve DB etki sonucu olarak sunulmaz.
