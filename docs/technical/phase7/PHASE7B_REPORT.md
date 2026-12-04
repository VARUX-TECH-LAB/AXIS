# AXIS Faz 7B — Adaptör maskeleme sözleşmesi ve conformance suite

Durum: **tamam.** Dal `faz7/adapter-masking`, `faz7/evidence-boundary` (7A, `b086b47`) üzerine açıldı.
Taban: `main` = `origin/main` = `f314fe2` (Faz 6.3, PR #2 merge'ü).
Ham kanıt: [`evidence-7b/`](evidence-7b/). Plan: [7A raporu §8](PHASE7A_REPORT.md).

Audit ve onay katmanı artık SQL'i PostgreSQL normalizer'ını doğrudan çağırarak değil, protokol adaptörünün
`SqlMasker` uygulaması üzerinden maskeliyor. PG ve MySQL iki ayrı maskeleyiciye sahip ve ikisi de aynı
conformance korpusuyla sınanıyor. İmzalı audit olaylarının serde temsili, golden ve tarihsel fixture'lar
**değişmedi**. Durma koşulu (§7) tetiklenmedi.

## 1. Commit'ler

| Commit | Kapsam |
|---|---|
| `d4f8c93` 7B1 | `axis-contract::masking` (trait, `MaskedSql`, `MaskContext`, conformance harness), korpus, `PgSqlMasker`, PG conformance ve eşdeğerlik testleri |
| `5ba1bd2` 7B2 | `create_audit_event` → `create_audit_event_with_masker`; onay kaydı, onay DTO'su ve sistem audit context'i `mask_pg_sql` üzerinden |
| `2edd549` 7B3 | `protocol_mysql::masking::MysqlSqlMasker`, MySQL conformance, MySQL audit şablonu MySQL masker'ı ile |
| 7B4 (bu commit) | `tests/masking_boundary.rs` mimari kapısı, bu rapor, `evidence-7b/` |

Commit listesi ve kimlikler: `00_branch_and_commits.txt`. Yazar ve committer Selman Vural. Push yapılmadı.

## 2. Sözleşme (`crates/axis-contract/src/masking.rs`)

- `UNPARSEABLE_SQL_PLACEHOLDER = "<unparseable>"`: tarihsel değerle bayt bayt aynı. `src/gate/classifier.rs`
  artık bu sabiti buradan alıyor.
- `trait SqlMasker { fn dialect(&self) -> SqlDialect; fn mask(&self, sql, &MaskContext) -> MaskedSql; }`
- `MaskedSql`: yalnızca `masked()` / `fail_closed()` ile kurulabiliyor. Başarısızlıkta metin her zaman tam
  olarak placeholder; boş metin de başarısızlık sayılıyor. Hata nedeni `MaskFailure` ile taşınıyor
  (`empty`, `too_large`, `unicode_rejected`, `parser_rejected`, `multi_statement`, `unsupported_form`,
  `ambiguous_lexing`).
- `MaskContext { sql_mode: Option<String> }`: bilinmeyen oturum bilgisi en tehlikeli yorum olarak ele alınıyor.
- `conformance::run(masker, corpus)`: korpustan masker'ın lehçesine ait vakalarla yerleşik vakaları birlikte
  koşuyor. Denetlenen değişmezler:
  - **I1** sızıntı yok (büyük/küçük harf duyarsız);
  - **I2** `failed()` ⇔ çıktı placeholder;
  - **I3** determinizm;
  - **I4** `same_as` (literal bağımsızlığı);
  - **I8** panik yok;
  - her vakanın kendi `expect` değeri.

  Yerleşik vakalar: boş girdi, yalnız boşluk, yalnız yorum, NUL baytı, bidi kontrolü, 256 KiB üstü girdi,
  kapanmamış string.

Korpus: `tests/fixtures/masking-conformance/corpus.jsonl` (**yeni** dosya, 69 vaka):
- PG gizlilik korpusu ve utility/DDL korpusu, mevcut testlerden (`classifier.rs`, `store.rs`) **birebir** kopyalandı;
- 7A MySQL probe girdileri (Q01–Q12, X01–X05);
- MySQL lexing tuzakları: `sql_mode` ile backslash davranışı, `ANSI_QUOTES`, `/*! */`, `/*+ */`, `--x`,
  `0b`/`b''`/`X''`/`N''`, `SET PASSWORD`, `CREATE USER`, `LOAD DATA`, partition sınırı, `@var`,
  kapanmamış token'lar.

## 3. PostgreSQL adaptörü (`src/gate/masking.rs`)

`PgSqlMasker`, mevcut allowlist'li `normalize_sql_with_status` fonksiyonunu **değiştirmeden** sarıyor.

| Kapı | Sonuç | Kanıt |
|---|---|---|
| Conformance | 37 vaka, 0 hata | `04_masking_tests_output.txt` (`dialect=pg`) |
| 7B2 eşdeğerlik: `mask_pg_sql(x) == normalize_sql_with_status(x)`, metin ve başarısızlık bayrağı | 138 girdinin hepsinde eşit (korpus + yerleşikler + `decisions.jsonl` girdileri) | `PG_MASKER_EQUIVALENCE inputs=138` |
| PG masker'ı MySQL lehçesinde | `#` yorumu ve `"…"` literal'i çıktıda kalıyor. 7A bulgusu regresyon gerçeği olarak sabitlendi: PG masker'ı MySQL için kullanılamaz | `PG_ON_MYSQL …` |

## 4. Audit ve onay sınırı (7B2)

- `src/audit/logger.rs`: `create_audit_event(...)` imzası değişmedi ve
  `create_audit_event_with_masker(&PG_SQL_MASKER, ...)` çağrısına devrediyor. Sınırda
  `masker.mask(&context.sql, …)` çalışıyor. `sql.normalized`, `sql.raw` ve fingerprint bu çıktıdan üretiliyor.
  Alan kümesi ve sırası aynı.
- `redact_sql_for_evidence`, sistem audit context'i, `src/approval/store.rs::redact_sql` ve
  `src/gate/listener.rs` içindeki `ApprovalListItem` artık `mask_pg_sql` kullanıyor. Onay DTO'su ve reveal
  endpoint'i 7A'da tespit edildiği gibi PG/HTTP'ye özgü kalıyor; artık bunu adıyla belirtiyorlar.
- Mevcut testler **beklenti değiştirilmeden** yeşil: PG gizlilik korpusu, utility korpusu, onay
  listesi/reveal, golden PG/MySQL, `audit_signing`, `historical_v0_*`.

## 5. MySQL adaptörü (`crates/protocol-mysql/src/masking.rs`, 7B3)

`pg_query` kullanmayan, kendi MySQL lexer'ı olan bir maskeleyici:

- **Maskelenen (`?`):** `'…'`, `"…"` (sql_mode'da `ANSI_QUOTES`/`ANSI` **bilinmedikçe**), `x''`, `b''`, `N''`,
  `0x…`, `0b…`, sayılar (`1e5`, `.5`, `1.5e-3`). `_charset` introducer'ından sonraki string de maskeleniyor.
- **Atılan:** `#`, `-- ` (yalnızca ardından boşluk/kontrol karakteri gelirse; `--x` MySQL'de yorum değil)
  ve `/* */` yorumları.
- **Korunan:** tanımlayıcılar, anahtar kelimeler (küçük harfe çevrilerek), backtick'li adlar.
- **Fail-closed:** `sql_mode` bilinmiyorken string içinde backslash (`ambiguous_lexing`); `/*! */`, `/*+ */`,
  `/*M! */` (`unsupported_form`); multi-statement; kapanmamış string/backtick/yorum; NUL; bidi; 256 KiB üstü;
  boş girdi.
- **Conformance:** 52 vaka, 0 hata. 7A'da PG normalizer'ının sızdırdığı iki vaka (`#` yorumu, `"…"` string)
  artık `select ?` ve `select * from t7a where secret = ?` üretiyor (`04_masking_tests_output.txt`).
- **Audit şablonu:** `src/audit/mysql_transport.rs` şablonu `create_audit_event_with_masker(&MYSQL_SQL_MASKER, …)`
  ile kuruyor. `mysql_template_sql_block_is_unchanged_by_adapter_masker` testi, imzalı `sql` bloğunu tarihsel
  değere (`<unparseable>` / `a75ed12b…`) sabitliyor ve bloğun PG yolu ile eşit olduğunu doğruluyor.

**Canlı tekrar (7A lab'ı, yeni tap):** gerçek MySQL 8.4.11 + yeni `axis-mysql-tap` + PyMySQL ile 12 sorgu
(`10_lab_start.txt`, `11_probe_client_output.txt`, `mysql-run/`).
- `axis-audit-verify` → **PASS verified_events=182**.
- WAL'daki tüm `sql` blokları ve fingerprint'leri 7A çalıştırmasıyla **aynı**: `SQL_BLOCK_IDENTICAL True`.
- Literal işaretçileri WAL, epochs ve stdout'ta 0. stderr'deki tek `4711` eşleşmesi bir zaman damgasının
  içinde (`18:42:30.247115Z`); SQL değil (`12_mysql_run_compare.txt`).
- Lab konteyneri ölçümden sonra silindi. Private key commit'lenmedi.

## 6. Sınır kilidi (7B4, `tests/masking_boundary.rs`)

- `src/audit/**` ve `src/approval/**` dosyalarının üretim kısmında (dosya sonundaki `#[cfg(test)] mod …` hariç)
  `pg_query`, `normalize_sql(`, `normalize_sql_with_status`, `normalize_and_parse` referansı **yasak**.
  Sonuç: 16 dosya, 0 ihlal.
- `protocol-mysql` ve `axis-contract`, `[dependencies]` içinde `pg_query` veya kök crate'i içermiyor;
  `masking.rs` dosyaları da bunlara referans vermiyor.
- **Negatif kanıt:** `store.rs`'e geçici olarak `crate::gate::classifier::normalize_sql(...)` çağıran bir satır
  eklendi. Test `violations=1` ile kırmızıya döndü, satır geri alındıktan sonra yeşile döndü
  (`05_boundary_negative_proof.txt`).

`normalize_sql_with_status` `pub` olarak kaldı. Golden üreticisi (bin) ve `tests/golden_decision_corpus.rs`
dışarıdan kullanıyor; görünürlüğü daraltmak mevcut testleri değiştirmeyi gerektirirdi. Sınırı bu yüzden
mimari test koruyor.

## 7. Kabul kapıları

| Kapı | Sonuç | Kanıt |
|---|---|---|
| `cargo fmt --all -- --check` | EXIT 0 | `01_fmt_clippy.txt` |
| `cargo clippy --locked --workspace -- -D warnings` (CI komutu) | EXIT 0 | `01_fmt_clippy.txt` |
| `cargo test --locked --workspace --no-fail-fast` (venv) | **827 / 0 / 94**, EXIT 0 (main'deki 814 + 13 yeni test) | `02_test_workspace.txt` |
| Golden / tarihsel / serde-v1 fixture | değişmedi; tek fixture değişikliği yeni `masking-conformance/corpus.jsonl`; `SHA256SUMS` Tamam | `03_fixture_and_shape_diff.txt` |
| `SqlEvidence` / `AuditEvent` / MySQL payload şekli | `crates/axis-audit` ve `protocol-mysql/src/audit.rs` diff'i boş | `03_fixture_and_shape_diff.txt` |
| PG çıktısı bayt bayt aynı | 138/138 | `04_masking_tests_output.txt` |
| MySQL WAL `sql` bloğu aynı + imza doğrulaması | `SQL_BLOCK_IDENTICAL True`, PASS 182 | `12_mysql_run_compare.txt` |

**Durma koşulu:** önerilen değişiklik imzalı olayların serde temsilini değiştirmedi. Yalnızca değer üreten
fonksiyonun bağlandığı yer değişti ve üretilen değerler aynı kaldı. Durma gerekmedi.

## 8. Açık kalanlar (karar gerektiriyor, bu fazda yapılmadı)

7A raporundaki R1–R4 bu fazın kapsamı dışında. Hepsi MySQL payload değerlerini veya golden'ı değiştirir:

- **R1** `wire_hash` ve `statement_digest` tuzsuz SHA-256 (sözlükle geri kazanım). 7B'nin MySQL masker'ı,
  ileride "maskeli metnin hash'i" yaklaşımının yapı taşı olarak kullanılabilir.
- **R2** multi-statement digest yalnızca ilk statement'ı bağlıyor.
- **R3** policy-BLOCK kararları imzalı zincirde değil.
- **R4** MySQL TTY incelemesi ham SQL'i audit'li bir reveal olayı olmadan gösteriyor; tracing'de ham SQL
  basan satırlar var.

Ayrıca: MySQL masker'ı bugün yalnızca audit şablonunu üretiyor, çünkü MySQL olayları henüz SQL metni
taşımıyor. MySQL olaylarına maskeli statement metni eklemek (ör. R3 için) payload değeri değişikliği olur;
tarihsel zinciri kırmaz (payload `RawValue` olarak verbatim hash'leniyor, 7A §5.2), ama ayrı bir karar gerektirir.
`MaskContext.sql_mode` bugün audit sınırında boş geçiliyor. Oturumun `sql_mode` bilgisi (6.3B prepared
snapshot'ında var) bağlanınca backslash içeren MySQL stringleri fail-closed yerine maskelenebilir.

## Kanıt dizini (`evidence-7b/`)

| Dosya | İçerik |
|---|---|
| `00_branch_and_commits.txt` | dal, commit'ler, kimlikler, main baseline |
| `01_fmt_clippy.txt` | fmt ve CI clippy |
| `02_test_workspace.txt` | tam workspace test çıktısı (827/0/94) |
| `03_fixture_and_shape_diff.txt` | fixture, golden ve şekil diff'leri, `SHA256SUMS` |
| `04_masking_tests_output.txt` | PG/MySQL conformance satırları, eşdeğerlik, şablon ve sınır testleri |
| `05_boundary_negative_proof.txt` | sınır testinin ihlali yakaladığının kanıtı |
| `10_lab_start.txt`, `11_probe_client_output.txt` | lab ve gerçek PyMySQL sonuçları |
| `12_mysql_run_compare.txt` | doğrulama, 7A/7B `sql` bloğu karşılaştırması, literal sayımları |
| `mysql-run/` | imzalı WAL, epochs, public key, tap stdout/stderr, çıkış kodu |
