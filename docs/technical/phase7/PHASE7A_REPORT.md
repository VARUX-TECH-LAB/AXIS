# AXIS Faz 7A — Kanıt sınırı keşfi (maskeleme / normalizasyon)

Durum: **keşif tamam, kod değişmedi.** Durma koşulu **tetiklenmedi** (gerekçe §7).
Dal: `faz7/evidence-boundary` · Taban: `main` = `2134009219841c2e432b161de51343c9c56206ff`
Ham kanıt: [`evidence-7a/`](evidence-7a/) — bu rapordaki her iddia bir kanıt dosyasına veya `dosya:satır`a bağlıdır.

Bu aşamada üretim kodu, test beklentisi, golden, fixture ve sürüm sabiti değişmedi. Commit yalnızca bu raporu
ve `evidence-7a/` altındaki ham kanıtı içerir. Ölçüm araçları (lab script'i, PyMySQL probe'u, harici
normalizer probe crate'i) repo kodunu değiştirmeden çalıştırıldı ve yeniden üretilebilmeleri için kanıt
dizinine kopyalandı.

---

## 0. Başlangıç ve baseline

| Ölçüm | Sonuç | Kanıt |
|---|---|---|
| Başlangıç `git status` | temiz (`faz6/prepared-gate` üzerinde). Dal açılınca görünen tek satır `?? docs/technical/phase7/`, yani bu aşamanın kendi kanıt dizini | `00_baseline_git.txt` |
| HEAD | `2134009` = `origin/main` (Faz 6.2 merge'ü, #1) | `00_baseline_git.txt` |
| **Taban sapması** | `main` **Faz 6.3A/6.3B'yi içermiyor**: `af5055a`, `00e6675`, `84f11be` yalnızca `origin/faz6/prepared-gate` üzerinde (PR #2 açık). Prompt'taki "Faz 6 merge'ü dahil" ifadesi 6.2 için doğru, 6.3 için değil | `00_baseline_git.txt` |
| İlk koşum (venv PATH'te değil) | **EXIT 101**. `pymysql` bulunamadı, `g1_downstream_strip_preferred_sends_no_sslrequest` FAILED; cargo ilk kırmızı binary'de durdu (284 geçti / 1 kaldı / 72 atlandı, 32 binary) | `01_test_first_run_no_venv.txt`, `03_test_summary.txt` |
| `PATH=../venv/bin:$PATH cargo test --workspace` | **805 / 0 / 94**, EXIT 0 (67 test binary'si) | `02_test_workspace_venv.txt`, `03_test_summary.txt` |

**Beklenen 814/0/94 ile fark (−9):** 814, 6.3B dalının sayısıydı (bkz. `PHASE6_3B_REPORT.md`). `main` 6.3B'yi
içermediği için 805 doğru baseline. 7A bulgularını bu fark etkilemez: 6.3B'nin dokunduğu PREPARE/permit yolu,
aşağıdaki maskeleme sınırının dışında. Yine de 7B, PR #2 merge edildikten sonra açılmalı, çünkü iki iş de
`crates/protocol-mysql/src/tap.rs` dosyasına dokunuyor ve çakışma riski var.

---

## 1. Audit ve onay yolunda pg_query / normalize / redaksiyon çağrıları

### 1.1 Tek PG normalizasyon çekirdeği

| Katman | Yer | Ne yapıyor |
|---|---|---|
| Parser | `src/gate/ast_normalizer.rs:59-76` | `normalize_and_parse`: bidi/confusable reddi → NFC → `pg_query::parse` + `pg_query::normalize` (`catch_unwind`) |
| Güvenli maske | `src/gate/classifier.rs:1170-1187` | `normalize_sql_with_status`: boyut sınırı, tek statement, allowlist, aksi halde `<unparseable>` |
| Allowlist | `src/gate/classifier.rs:1189-1226` | `pg_normalization_parameterizes_literals`: Select/Insert/Update/Delete/Merge/VariableSet/CreateRole/AlterRole/CreateFunction/CreateSubscription/DeclareCursor/Explain |
| Placeholder | `src/gate/classifier.rs:1161` | `UNPARSEABLE_SQL_PLACEHOLDER = "<unparseable>"` |
| Sarmalayıcı | `src/gate/classifier.rs:1235` `normalize_sql`, `src/audit/logger.rs:104` `redact_sql_for_evidence`, `src/approval/store.rs:1290` `redact_sql` | Üçü de aynı fonksiyona çıkıyor |

### 1.2 Çağrı noktaları (ham grep: `21_code_excerpts.txt`)

| Yol | Çağrı | Protokol |
|---|---|---|
| **İmzalı audit olayı** | `src/audit/logger.rs:836-839` `create_audit_event` → `normalize_sql_with_status(&context.sql)` ve `sql.normalized = sql.raw = sonuç` (`:862-869`) | **PG ve MySQL** (MySQL için §2) |
| Sistem audit context'i | `src/audit/logger.rs:271` | — |
| Onay kaydı (SQLite) | `src/approval/store.rs:353` `redacted_context`, `:366` `raw_sql_redacted` | PG / HTTP |
| Onay listesi DTO | `src/gate/listener.rs:5012-5021` `ApprovalListItem::from` (`normalize_sql_with_status`) | PG / HTTP |
| HTTP `/query` | `src/gate/listener.rs:5527`, `:5596` | PG |
| pgwire simple | `src/pgwire/envelope.rs:78` | PG |
| pgwire extended | `src/pgwire/extended/resolver.rs:170` | PG |
| Policy dry-run | `src/policy/dry_run.rs:164, 414, 502, 552` | PG |
| Golden üretici | `src/bin/axis-generate-golden-pg.rs:172, 533, 581` | PG |

`crates/` altındaki hiçbir crate `pg_query` kullanmıyor. `protocol-mysql` bu bağımlılıktan bilinçli olarak
kaçınıyor (`crates/protocol-mysql/Cargo.toml:33`). MySQL'in PG normalizer'ına ulaştığı **tek** yer, kök
crate'teki `src/audit/mysql_transport.rs` içinden yapılan `create_audit_event` çağrısı.

---

## 2. MySQL olayları imzalı zincire hangi SQL biçimiyle giriyor? (gerçek ölçüm)

### 2.1 Kurulum

- Lab: yerel `mysql:8.4.11` imajı, host network, tmpfs, `--port=3307`, label `axis.test-lab=phase7a`
  (`lab.sh`, `10_lab_start.txt`). İlk hazırlık probu `--get-server-public-key` eksik olduğu için EXIT 1 verdi;
  sunucu bu sırada ayaktaydı. Prob düzeltildi, doğrulandı, ölçüm sonunda konteyner silindi (`10_lab_start.txt`).
- Tap: HEAD'den derlenen gerçek `target/debug/axis-mysql-tap 127.0.0.1:3308 127.0.0.1:3307 <wal> <key>`,
  `axis-evidence-keygen` ile üretilen tek kullanımlık anahtar. Private key commit'lenmedi, yalnız public key var.
- İstemci: gerçek PyMySQL 1.1.2, her sorgu için ayrı bağlantı (`mysql_probe_client.py`, `11_probe_client_output.txt`).
- WAL doğrulaması: `axis-audit-verify` → **PASS verified_events=194** (`14_mysql_run_verify.txt`).

### 2.2 Sorgular ve sonuçlar

| # | Sorgu (özet) | Sürücü sonucu | Düz metin WAL'da? |
|---|---|---|---|
| Q01 | `INSERT … VALUES (101,'LEAK_INSERT_7A')` | BLOCK `default.block_write` | hayır |
| Q02 | backtick'li `` INSERT INTO `t7a` (`id`,`secret`) … `` | BLOCK | hayır |
| Q03 | `'it\'s LEAK_ESCAPE_7A'` | BLOCK `mysql.invariant.effect_set` | hayır |
| Q04 | `WHERE secret = 0x4C45414B5F4845585F3741` | ALLOW | hayır |
| Q05 | `SELECT 1 -- LEAK_DASHCOMMENT_7A` | ALLOW | hayır |
| Q06 | `SELECT 1 # LEAK_HASHCOMMENT_7A` | ALLOW | hayır |
| Q07 | çok satırlı string `'LEAK_ML1_7A\nLEAK_ML2_7A'` | BLOCK | hayır |
| Q08 | `UPDATE … SET secret='…'` (WHERE yok) | BLOCK | hayır |
| Q09 | `ALTER TABLE … COMMENT='…'` | BLOCK | hayır |
| Q10 | `SELECT id FROM t7a WHERE id = 4711` | ALLOW | hayır (**ama digest'ten geri kazanıldı, §2.4**) |
| Q11 | `SELECT 1; SELECT 'LEAK_MULTI_7A'` | engine hard-deny | hayır |
| Q12 | `DELETE … WHERE secret='…'` | BLOCK | hayır |

Ham sayımlar (`LEAK_*`, hex gövdesi, `4711`): WAL, `epochs.log`, tap stdout ve tap stderr'de **0** eşleşme
(`16_literal_marker_counts.txt`).

### 2.3 Cevap: SQL hangi biçimde giriyor?

1. **Ham SQL girmiyor.** 194 olayın **tamamında** `sql` bloğu aynı sabit değer
   (`12_wal_by_session.txt`, "distinct sql evidence blocks"):
   `{"operation":"Read","classifier":"Read","fingerprint":"a75ed12b…","normalized":"<unparseable>","raw":"<unparseable>","params":null}`.
   `a75ed12b…` = `sha256("<unparseable>")` (`16_literal_marker_counts.txt`).
2. **Bu sabit PG normalizer'ından geçiyor, ama boş bir string olarak.** `src/audit/mysql_transport.rs:15-24`
   şablonu `create_audit_event(&transport_context(), …)` ile kuruyor. `transport_context().sql == ""` (`:50`),
   PG normalizer da boş girdiyi `<unparseable>` yapıyor. Her MySQL olayı bu şablonun kopyası
   (`crates/protocol-mysql/src/mysql_signed_audit.rs:356-385` `wrap`/`fresh_event`). Yani MySQL SQL'i PG
   normalizer'ına **hiç ulaşmıyor**. PG çağrısı yalnızca sabit bir yer tutucu üretiyor.
3. **Ayrı bir MySQL maskelemesi yok.** Statement bilgisi payload'a yalnızca hash olarak giriyor:
   - `statement_digest = sha256(raw_sql.trim())`, tuzsuz (`crates/protocol-mysql/src/prepared_enforce.rs:229-234`;
     kullanım `tap.rs:1703, 1968, 2025, 2129, 2204, 2327, 2404`).
   - `wire_hash = sha256(ham MySQL paketi)`, yani başlık + `0x03` + SQL (`tap.rs:3022`).
   - `ApprovalPayload.statement_digest = sha256(json(statements))` (`approval.rs:138`).
4. **MySQL sınıflandırıcısının `sql_normalized` alanı maske değil.** Ham SQL'in küçük harflisi
   (`crates/protocol-mysql/src/classifier.rs:498-500`). `policy_bridge.rs:501` ile `RequestContext.sql_normalized`
   içine giriyor; imzalı zincire girmiyor, ama MySQL golden'ında sabitlenmiş durumda (§5.3).

### 2.4 Literal sızıyor mu?

- **Düz metin olarak: hayır** (yukarıdaki sayımlar).
- **Sözlük saldırısıyla geri kazanılabilir biçimde: evet.** `13_digest_dictionary_probe.txt`:
  - Q04, Q05, Q06, Q10'un `wire_hash` değeri `sha256(header‖0x03‖sql)` ile **birebir** eşleşiyor.
  - `SELECT id FROM t7a WHERE id = <n>` için 0..99 999 taraması, imzalı WAL'dan
    **`n=4711`** değerini `wire_hash 2bb66b33…` üzerinden geri kazandı.
  - Yorumdaki ve hex'teki literal'ler de, şablon tahmin edilebiliyorsa, aynı yolla doğrulanabilir.
- **Ek bulgu (bütünlük):** Q11'in `EngineSafetyHardDeny.statement_digest` değeri (`e004ebd5…`) tam metnin değil,
  yalnız **ilk statement'ın** (`SELECT 1`) hash'i. `com_query.rs:184-189` `selected_sql` + `tap.rs:1703`.
  Aynı ilk statement'a sahip iki farklı multi-statement aynı digest'i üretiyor.
- **Ek bulgu (kapsam):** policy-BLOCK edilen yazmalar (Q01-03, 07-09, 12) imzalı WAL'da **hiçbir
  statement-düzeyi olay bırakmıyor**. Bu oturumlarda yalnız handshake, `SET autocommit` permit'i ve (varsa) QUIT
  görünüyor (`12_wal_by_session.txt`). BLOCK kararı yalnızca tracing'de `axis_mysql_policy_evidence` satırı olarak
  ve `wire_hash` ile kalıyor (`mysql-run/tap.stderr.txt`).
- **Ek risk (ölçümde tetiklenmedi):** tracing ham SQL basan satırlar içeriyor: `tap.rs:1975, 2141, 2338, 2477,
  3531, 3533` (`sql = %…`). Bu çalıştırmanın stderr'inde 0 eşleşme var (`16_literal_marker_counts.txt`); bu yollar (approval/LOCAL INFILE/PREPARE)
  probe kapsamına girmedi.

### 2.5 PG normalizer MySQL lehçesine verilirse ne olur? (harici probe, `15_normalizer_probe.txt`)

Bugün çalışma anında bu yol kullanılmıyor (§2.3-2). Faz 7'nin "MySQL'i PG normalizer'ından geçirmeyelim"
hedefi için ise belirleyici sonuç bu:

| Girdi | `normalize_sql_with_status` çıktısı | Literal sızdı mı? |
|---|---|---|
| `SELECT 1 # LEAK_HASHCOMMENT_7A` | `select $1 # leak_hashcomment_7a` | **EVET**: PG `#`'yi XOR operatörü, yorumu identifier sanıyor |
| `… WHERE secret = "LEAK_DQ_7A"` | `… = "leak_dq_7a"` | **EVET**: MySQL'de string, PG'de identifier |
| `` INSERT INTO `t7a` … `` | `<unparseable>` | hayır (fail-closed) |
| `'it\'s …'` | `<unparseable>` | hayır |
| `ALTER TABLE … COMMENT='…'` | `<unparseable>` | hayır |
| `0x4C45…`, `X'4C45414B'`, `b'1010'` | `$1` | hayır |
| `_utf8mb4'…'` | `select _utf8mb4$1` | hayır (introducer kalıyor) |
| `/*!40001 SQL_NO_CACHE */ … '…'` | `… = $1` | hayır, ama MySQL'de çalışan yorum düşüyor |

**Sonuç:** PG allowlist'i PG lehçesinde güvenli. Mevcut PG korpus testleri bunu sabitliyor (§6). MySQL
lehçesinde ise **"parse başarılı" olması güvenli maske anlamına gelmiyor**. PG normalizer'ı bir MySQL
maskeleyicisi olarak kullanılamaz. Faz 7 hedefinin gerekçesi ölçümle doğrulanmış oldu.

---

## 3. Onay akışındaki maskelenmiş DTO ve reveal endpoint'i: protokolden bağımsız mı?

**Hayır, ikisi de PG/HTTP yoluna bağlı. MySQL'in ayrı, süreç içi bir onay yolu var.**

| | PG / HTTP | MySQL |
|---|---|---|
| Kayıt | `ApprovalStore` (SQLite). Yalnız `src/gate/enforcer.rs:291-328` üretiyor | `ApprovalGate` (bellek içi), `crates/protocol-mysql/src/approval.rs` |
| Maskeli görünüm | `ApprovalListItem` (`listener.rs:5012-5021`) ve `raw_sql_redacted` (`store.rs:366`), ikisi de **PG normalizer** | `ApprovalPayload`: SQL metni yok. `effect_set`, `unknown_set` ve hash'ler var (`approval.rs:92-106`) |
| Tam SQL | `GET /approvals/:id/sql` (`main.rs:354-357`, `listener.rs:5078-5175`): operator token + identity proof, **önce** `approval_sql_revealed_event` audit commit'i, sonra `mark_sql_revealed` | `ApprovalReview.sql_evidence: Vec<String>` **ham SQL** (`approval.rs:182`). `Display` bunu basıyor (`:208-219`), `axis-mysql-tap` TTY'de `eprintln!("{review}")` ile gösteriyor (`src/bin/axis-mysql-tap.rs:105-106`) |
| Reveal audit'i | var (revealed / reveal_denied olayları, `logger.rs:523-575`) | **yok**: ham SQL inceleme sırasında audit'li bir reveal olayı olmadan gösteriliyor |

---

## 4. Ortak bir maskeleme / normalizasyon trait'i var mı?

**Yok.** `crates/axis-contract/src/lib.rs` ve `effects.rs` içinde `pub trait` bulunmuyor; tüm repoda maskeleme/normalizasyon adlı bir trait de yok (`24_contract_trait_grep.txt`).
Sözleşmede yalnızca tipsiz string alanlar var: `RequestContext { sql, sql_normalized, sql_fingerprint }`
(`axis-contract/src/lib.rs:266-300`). `sql_normalized` alanının anlamı protokole göre değişiyor: PG'de maskeli
(`$n` / `<unparseable>`), MySQL'de küçük harfli ham SQL.

**Bugünkü sınır:** maskeleme **audit yazıcısının içinde** ve **PG'ye özgü**
(`src/audit/logger.rs:836-839`: "Never trust a caller-provided normalized projection … Recompute it at the
evidence boundary"). Yani sınır protokol adaptöründe değil, audit katmanında duruyor. Adaptör maskeli metin
üretmiyor; audit katmanı her şeyi PG normalizer'ından geçiriyor. MySQL'in güvenli görünmesinin sebebi de
SQL'i hiç vermemesi.

---

## 5. Maskeleme çıktısı imzalı olayların serde temsiline giriyor mu? Tarihsel fixture etkilenir mi?

### 5.1 Hangi alanlar

Maskeleme çıktısı imzalı olayın **değerlerine** giriyor: `sql.normalized`, `sql.raw`, `sql.fingerprint` ve
üst düzey `sql_fingerprint` (`src/audit/logger.rs:862-871`). MySQL'de bunlar sabit `<unparseable>`.

### 5.2 Verifier neyi hash'liyor

`src/audit/verifier.rs:475-487`, satırı **tipli zarf** `AuditEvent<&RawValue>` olarak parse ediyor ve
`compute_audit_event_hash` (`crates/axis-audit/src/logger.rs:717-727`) ile **yeniden serialize ederek**
hash'liyor. `payload` RawValue olduğu için bayt bayt korunuyor. `SqlEvidence` ise tipli bir struct
(`logger.rs:195-202`) ve alan kümesi, sırası ve tipleri hash girdisinin parçası.

Sonuçlar:

- **Değer değişikliği güvenli.** Verifier normalizasyonu **yeniden hesaplamıyor** (normalize çağrısı
  verifier'da yalnızca `#[cfg(test)] test_support` içinde, `verifier.rs:1262`). Bunun canlı kanıtı:
  `audit-historical-v0` içindeki 24 olayın hepsi **eski normalizer çıktısını** taşıyor
  (`"normalized":"insert into accounts(id, name) values (?, ?)"`). Bugünkü normalizer `$1` üretiyor, ama fixture
  doğrulanmaya devam ediyor (`22_historical_fixture_sql_fields.txt`, `SHA256SUMS` Tamam; baseline'da
  `historical_v0_*` üç test ok, `23_masking_tests_baseline_results.txt`).
- **Şekil değişikliği kırar.** `SqlEvidence`'a `skip_serializing_if` olmadan bir alan eklemek, alan adını veya
  sırasını değiştirmek ya da `AuditEvent`'e yeni bir non-optional alan koymak, tarihsel satırların yeniden
  serialize edilmiş halini değiştirir ve hash doğrulamasını kırar. Bu, durma koşulunun tarif ettiği durum.
- **MySQL payload değişikliği tarihsel zinciri kırmaz** (RawValue verbatim). Ancak MySQL golden'ı ve
  testlerdeki şablon kullanımları etkilenebilir:
  `include_str!(…/audit-historical-v0/audit.log)` şablonu `crates/protocol-mysql/tests/execution_evidence.rs:43`,
  `run_boundaries.rs:13` ve `crates/axis-audit/src/logger.rs:1250` içinde kullanılıyor.

### 5.3 Golden'da sabitlenmiş MySQL değerleri

`tests/fixtures/golden-decision-corpus/decisions.jsonl` içindeki 12 MySQL vakası şunları sabitliyor:
`"sql_normalized":"update accounts set active = 1 where id = 7"` (**literal içeriyor**),
`"raw_sql_redacted":"<mysql-sql-redacted>"`, `"sql_fingerprint" = sha256(raw)`. Test tarafı:
`crates/protocol-mysql/tests/golden_decision_corpus.rs`. Sınıflandırıcının `sql_normalized` anlamını değiştirmek
**golden değişikliği** demek. Öneri bu alana dokunmuyor (§8).

---

## 6. Mevcut maskeleme testleri ve PG fail-closed davranışının sabitlendiği yerler

Baseline sonuçları `23_masking_tests_baseline_results.txt` dosyasında, envanter `20_masking_tests_inventory.txt`
dosyasında. Hepsi **ok**.

| Test | Yer | Sabitlediği şey |
|---|---|---|
| `privacy_normalization_corpus_never_returns_literals` | `src/gate/classifier.rs:2424` | malformed, `--`, `/* */`, dollar-quote, `''`/`E''`, `U&''`, çok uzun girdi, COPY STDIN, multi-statement: literal yok, başarısızlıkta tam `<unparseable>` |
| `test_unparseable_sql_is_unknown_and_fails_closed_with_distinct_tag` | `classifier.rs:2094` | parse edilemeyen girdi Unknown + fail-closed |
| `utility_fingerprint_compatibility_change_is_explicit` | `classifier.rs:2496` | utility/DDL için eski `pg_query::normalize` literal sızdırıyordu, yeni yol `<unparseable>`: **allowlist'in gerekçesi** |
| `utility_literal_privacy_corpus_is_fail_closed_in_all_three_evidence_sinks` | `src/approval/store.rs:1842` | PREPARE/EXECUTE/CTAS/VIEW/POLICY/CHECK/DEFAULT/partial index…: kayıt, `raw_sql_redacted` ve audit olayı (üç sink) `<unparseable>` |
| `fail_closed_fingerprint_collision_cannot_execute_different_exact_sql` + korpus yardımcıları | `store.rs:2011`, `:2097`, `:2124` | `<unparseable>` fingerprint çakışmasının farklı exact SQL'i yürütememesi; onaylı context `<unparseable>` |
| `approval_list_is_redacted_and_authorized_reveal_is_audited` / `approval_reject_succeeds_without_reveal_and_audit_has_no_reveal_event` | `src/gate/listener.rs:8466`, `:6732` | DTO maskeli; reveal yalnız proof + audit ile |
| `query_endpoint_rejects_oversized_sql_without_raw_sql_leak` | `listener.rs:8120` | boyut sınırı sızıntısız |
| `normalizer_rejects_bidi_controls_without_sql_leak`, confusable, NFC | `src/gate/ast_normalizer.rs:220-236` | Unicode ön filtresi |
| `golden_pg_*` (4) | `tests/golden_decision_corpus.rs:113` `replay_privacy_normalization` + `axis-generate-golden-pg.rs:533-557` | PG golden'ında `<unparseable>` ve fingerprint'i |
| `historical_v0_*` (3) | `tests/audit_historical_fixture.rs` | tarihsel zincir + tek bayt kurcalama reddi |
| `golden_mysql_*` (4) | `crates/protocol-mysql/tests/golden_decision_corpus.rs` | MySQL'in bugünkü `sql_normalized`/fingerprint anlamı |

**MySQL tarafında maskeleme testi yok.** `tokenizer::split_respects_string_literal` yalnız bölmeyi test ediyor.
`#` yorumu, `"…"`, `\'` ve `/*! */` için hiçbir korpus bulunmuyor.

---

## 7. Durma koşulu değerlendirmesi

Koşul: *önerilen değişiklik mevcut imzalı olayların serde temsilini değiştirmeyi gerektiriyor mu?*
**Hayır.** Aşağıdaki öneri:

- `SqlEvidence` ve `AuditEvent` alan kümesine, sırasına ve tiplerine **dokunmuyor**.
- Yalnızca **yeni** olaylardaki değerleri üreten fonksiyonu değiştiriyor. PG için çıktı bayt bayt aynı kalıyor
  (7B2 kabul kapısı). MySQL için boş girdi yine `<unparseable>` ve fingerprint yine `a75ed12b…`.
- MySQL payload şemasına (`audit.rs` enum'ları) dokunmuyor.

Bu yüzden öneri yazıldı. Açık kısıt olarak not edildi: ileride "hangi adaptör maskeledi" bilgisi olaya
eklenmek istenirse bu ancak `Option` + `skip_serializing_if = "Option::is_none"` ile yapılabilir. Aksi halde
durma koşulu tetiklenir.

---

## 8. Öneri (uygulama yok)

### 8.1 Trait'in şekli (`axis-contract`, pg_query bağımlılığı yok)

```rust
// crates/axis-contract/src/masking.rs (öneri)
pub const UNPARSEABLE_SQL_PLACEHOLDER: &str = "<unparseable>"; // classifier.rs:1161 buradan re-export eder

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SqlDialect { Postgres, Mysql }

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum MaskFailure { TooLarge, InvalidUtf8, Unicode, ParserRejected, MultiStatement,
                       UnsupportedForm, AmbiguousLexing /* ör. sql_mode bilinmiyor + backslash */ }

/// Kurucusu yalnız `masked()` / `fail_closed()`. Başarısızlıkta metin her zaman tam placeholder.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct MaskedSql { text: String, failure: Option<MaskFailure> }
impl MaskedSql {
    pub fn fail_closed(why: MaskFailure) -> Self { /* text = PLACEHOLDER */ }
    pub fn masked(text: String) -> Self { /* boşsa fail_closed(ParserRejected) */ }
    pub fn as_str(&self) -> &str;
    pub fn failed(&self) -> bool;
    pub fn fingerprint(&self) -> String; // sha256(text): bugünkü fingerprint_sql ile aynı
}

/// Her protokol adaptörünün ZORUNLU işi. Ham SQL'i yalnız adaptör görür.
pub trait SqlMasker: Send + Sync {
    fn dialect(&self) -> SqlDialect;
    /// Toplam fonksiyon: panik etmez, ağ/IO yapmaz, deterministiktir.
    fn mask(&self, sql: &str, ctx: &MaskContext) -> MaskedSql;
}

/// MySQL için sql_mode (ANSI_QUOTES, NO_BACKSLASH_ESCAPES) bilgisi; bilinmiyorsa en kötü durum varsayılır.
#[derive(Debug, Clone, Default)]
pub struct MaskContext { pub sql_mode: Option<String> }
```

Uygulamalar:

- `PgSqlMasker` (kök crate, `src/gate/`): mevcut `normalize_sql_with_status`'ı aynen sarar.
  **Davranış değişmez.**
- `MysqlSqlMasker` (`crates/protocol-mysql/src/masking.rs`, yeni): kendi lexer'ı var, pg_query kullanmaz.
  `'…'` ve `"…"` literal sayılır (sql_mode `ANSI_QUOTES` olduğu **kanıtlanmadıkça** `"…"` string kabul edilir,
  maskelemek güvenli tarafta kalmak demek). Backslash kaçışı `NO_BACKSLASH_ESCAPES` bilinmiyorsa, string
  içinde `\` görüldüğünde `AmbiguousLexing` ile fail-closed olur. `0x…`, `X'…'`, `b'…'`, `0b…`, sayılar
  (`1e5`, `.5`), `_charset'…'` introducer'ı: hepsi `?`. Yorumlar (`#`, boşlukla biten `-- `, `/* */`)
  atılır. `/*! … */` (çalışan yorum) ve multi-statement fail-closed. Boş girdi `<unparseable>` döner, böylece
  bugünkü MySQL şablon fingerprint'i korunur. Mevcut `tokenizer.rs` durum makinesi (`'`, `"`, `` ` ``, `-- `,
  `#`, `/* */`) başlangıç noktası olabilir.

Bağlantı noktaları:

- `src/audit/logger.rs:839`: `create_audit_event` artık `&dyn SqlMasker` alır. Mevcut imza PG maskeleyicisini
  geçen ince bir sarmalayıcı olarak kalır, böylece çağrı noktaları değişmez.
- `src/audit/mysql_transport.rs:15`: şablon `MysqlSqlMasker` ile kurulur.
- `src/approval/store.rs:1290` ve `src/gate/listener.rs:5014`: `PgSqlMasker` (PG'ye özgü yol, açıkça adlandırılmış).
- Mimari kapı: `src/audit/**` ve `src/approval/**` altında `normalize_sql*` veya `pg_query` doğrudan
  referansı kalmaz (grep tabanlı test). `normalize_sql_with_status` `pub(crate)` olur ve `gate` dışına
  yalnız `PgSqlMasker` üzerinden çıkar.

### 8.2 Conformance suite

- Ortak korpus: `tests/fixtures/masking-conformance/corpus.jsonl` (**yeni dosya**, mevcut fixture değişmez).
  Satır: `{id, dialects:["pg"|"mysql"], sql, secrets:[…], expect:"masked"|"fail_closed"|"either", sql_mode?}`.
- Ortak harness: `axis-contract` `test-support` feature'ında
  `pub fn run_masking_conformance(m: &dyn SqlMasker, corpus: &[Case])`. Her adaptör crate'i bunu tek testte çağırır.
- Değişmezler:
  1. **I1 Sızıntı yok:** hiçbir `secrets[]` öğesi çıktıda geçmez (büyük/küçük harf duyarsız, hex/ASCII çift kontrol).
  2. **I2 Fail-closed şekli:** `failed() ⇒ as_str() == "<unparseable>"`.
  3. **I3 Determinizm:** aynı girdi her zaman aynı çıktıyı verir.
  4. **I4 Literal bağımsızlığı:** yalnız literal'i farklı iki varyant (`id = 1` / `id = 4711`) aynı çıktı ve fingerprint'i verir.
  5. **I5 Sınırlar:** `MAX_NORMALIZATION_INPUT_BYTES` üstü, geçersiz UTF-8, bidi kontrolleri, NUL baytı fail-closed olur.
  6. **I6 Multi-statement fail-closed.**
  7. **I7 Boş girdi** `<unparseable>` döner.
  8. **I8 Panik yok** (`catch_unwind` ile sarılı korpus).
- Korpus içeriği (7A ölçümünden):
  - Q01-Q12 ve X01-X05: §2.2 ve §2.5'teki girdiler; özellikle `#` yorumu ve `"…"` (MySQL'de sızmamalı).
  - Mevcut PG gizlilik korpusu: `classifier.rs:2424` ve `store.rs:1842` vakaları `dialects:["pg"]` olarak, **kopyalanarak**.
  - MySQL'e özgü: `/*! */`, `--x` (boşluksuz; MySQL'de yorum değil), `\'` / `''` / `\\`, `N'…'`, `_binary'…'`,
    `LOAD DATA … '…'`, `SET PASSWORD = '…'`, `CREATE USER … IDENTIFIED BY '…'`, `COMMENT '…'`, `PARTITION … VALUES LESS THAN (…)`.
  - Çapraz lehçe tuzağı: PG maskeleyicisine MySQL korpusu **verilmez**; suite, `dialects` alanı ile adaptörü eşler.

### 8.3 Değişecek dosyalar ve golden/fixture riski

| Dosya | Değişim | Golden / fixture riski |
|---|---|---|
| `crates/axis-contract/src/{lib.rs, masking.rs}` | yeni trait/tipler | yok |
| `src/gate/classifier.rs` | `PgSqlMasker`, sabitin re-export'u, görünürlük daralması | yok (çıktı aynı) |
| `src/audit/logger.rs` | `create_audit_event` masker parametresi | **PG golden'ı ve audit-serde-v1**, eşitlik kapısıyla korunur |
| `src/audit/mysql_transport.rs` | MySQL masker'ı | WAL'daki sabit `sql` bloğu aynı kalmalı (`a75ed12b…`) |
| `src/approval/store.rs`, `src/gate/listener.rs` | `PgSqlMasker` üzerinden | yok |
| `crates/protocol-mysql/src/masking.rs`, `lib.rs` | yeni | yok |
| `tests/fixtures/masking-conformance/*`, yeni test dosyaları | yeni | yok |
| **Dokunulmayacak** | `SqlEvidence`/`AuditEvent` şekli, `protocol-mysql/src/audit.rs` enum'ları, `classifier.rs:498` (`sql_normalized` anlamı), `decisions.jsonl`, `audit-historical-v0`, `audit-serde-v1` | — |

### 8.4 7B için commit bölünmesi ve kabul kapıları

Ön koşul: PR #2 (6.3B) merge edilmiş olmalı ve `main` üzerinde baseline yeniden alınmalı (beklenen 814/0/94).

1. **7B1, sözleşme ve harness** (yalnız yeni kod): trait, `MaskedSql`, korpus, harness ve korpusun PG
   dilimi üzerinde koşan `PgSqlMasker` conformance testi.
   *Kapı:* workspace yeşil (önceki + N / 0 / 94), `git diff --stat main -- tests/fixtures/{golden-decision-corpus,audit-historical-v0,audit-serde-v1}` boş.
2. **7B2, PG yolunu trait'e bağlama:** `create_audit_event`, approval store ve DTO.
   *Kapı:* (a) mevcut PG gizlilik ve golden testleri **değişmeden** yeşil; (b) yeni eşitlik testi: golden
   korpusu ile iki gizlilik korpusunun tamamında `PgSqlMasker.mask(x) == normalize_sql_with_status(x)`;
   (c) `historical_v0_*` yeşil.
3. **7B3, MySQL maskeleyicisi:** `MysqlSqlMasker`, MySQL conformance'ı ve şablonun ona geçmesi.
   *Kapı:* conformance'ta I1-I8 yeşil (özellikle `#` ve `"…"`); `golden_mysql_*` **değişmeden** yeşil;
   7A lab probe'u tekrar koşulduğunda WAL'daki `sql` bloğu aynı (`a75ed12b…`) ve `axis-audit-verify` PASS.
4. **7B4, sınırın kilitlenmesi:** mimari grep testi, `normalize_sql_with_status` görünürlüğünün daralması, doküman.
   *Kapı:* audit/approval altında doğrudan PG normalizer referansı sıfır; workspace yeşil.

### 8.5 7B kapsamı dışında kalan ve karar gerektiren riskler (ayrı faz önerisi)

Bunlar MySQL payload **değerlerini** veya MySQL golden'ını değiştirir. Tarihsel zinciri kırmazlar, ama
davranış ve golden kararı gerektirirler:

- **R1**: `wire_hash` ve `statement_digest` tuzsuz SHA-256, düşük entropili literal'ler sözlükle geri
  kazanılıyor (§2.4, `4711`). `wire_hash` permit/onay bağlaması için tam baytları bağlamak zorunda; seçenek
  olarak HMAC (dağıtıma özgü anahtar) ya da "maskeli metin hash'i + ayrı bağlayıcı" düşünülebilir.
  `decisions.jsonl` içindeki `sql_fingerprint` etkilenir.
- **R2**: multi-statement `statement_digest` yalnız ilk statement'ı bağlıyor (§2.4).
- **R3**: policy-BLOCK kararları imzalı zincirde değil, yalnız tracing'de (§2.4).
- **R4**: MySQL TTY incelemesi ham SQL'i audit'li bir reveal olayı olmadan gösteriyor (§3); tracing'de
  ham SQL basan satırlar var (§2.4).

---

## Kanıt dizini

| Dosya | İçerik |
|---|---|
| `00_baseline_git.txt` | HEAD, dal, status, `main..faz6/prepared-gate`, toolchain |
| `01_test_first_run_no_venv.txt` / `02_test_workspace_venv.txt` / `03_test_summary.txt` | ilk koşum (EXIT 101), venv'li koşum (805/0/94), özet |
| `lab.sh`, `10_lab_start.txt` | lab kurulumu, imaj kimliği, ilk prob hatası, silme |
| `mysql_probe_client.py`, `11_probe_client_output.txt` | gerçek PyMySQL sorguları ve sürücü sonuçları |
| `mysql-run/` | imzalı WAL, epochs, public key, tap stdout/stderr, çıkış kodu |
| `12_wal_by_session.txt` | olay sayımları, sabit `sql` bloğu, oturum bazında olaylar |
| `16_literal_marker_counts.txt` | literal işaretçilerinin WAL/epochs/stdout/stderr sayımı, `sha256("<unparseable>")` |
| `digest_dictionary_probe.py`, `13_digest_dictionary_probe.txt` | digest yapısı ve PIN geri kazanımı |
| `14_mysql_run_verify.txt` | `axis-audit-verify` PASS 194 |
| `normalizer-probe/`, `15_normalizer_probe.txt` | aynı korpusun PG normalizer'ı ve MySQL sınıflandırıcısındaki çıktısı |
| `20_masking_tests_inventory.txt`, `23_masking_tests_baseline_results.txt` | test envanteri ve baseline sonuçları |
| `21_code_excerpts.txt` | raporda atıf yapılan satırlar (HEAD'den, numaralı) |
| `22_historical_fixture_sql_fields.txt` | tarihsel ve serde-v1 fixture'larındaki `sql` blokları, alan sırası, `SHA256SUMS` |
| `24_contract_trait_grep.txt` | `pub trait` envanteri, crate'lerde `pg_query`, sözleşmedeki `sql*` alanları |
