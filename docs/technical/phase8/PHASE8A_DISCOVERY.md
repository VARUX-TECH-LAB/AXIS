# Faz 8A — PostgreSQL IR Keşfi (Discovery)

> Keşif raporu. Üretim kodu değiştirilmedi. Bu doküman yalnızca okuma + önceden
> derlenmiş test ikilileriyle yapılan çalıştırma kanıtına dayanır.

## 0. Künye

| Alan | Değer |
|---|---|
| Taban HEAD | `f78fa4ed65d4e4972ddcb6add40cd7323c7bfd7b` (`origin/main`, "Merge phase 7: adapter-owned SQL masking (#3)") |
| Dal | `faz8/pg-ir-discovery` (tabandan oluşturuldu) |
| Tarih | 2026-12-06 |
| Kapsam | Yalnızca keşif; `src/` ve `crates/` üretim farkı yok |
| Yöntem | Kod okuması + önceden derlenmiş `golden_decision_corpus` test ikilisiyle canlı sınıflandırma/politika koşusu |

### Neden taban `f78fa4e`?

PR #4 başlığı `fd0e5287bd302b2f7ee656b8e719301ec76d72e7` (`refs/pull/4/head`)
**merge edilmemiştir**; `origin/main` hâlâ `f78fa4e`'dir. Bu yüzden taban, merge
edilmiş son gerçek main'dir. (`git ls-remote origin 'refs/pull/*'` çıktısı:
`refs/pull/4/head = fd0e528…`, `origin/main = f78fa4e`.)

> **Düzeltme (6 Ara 2026):** Bu gözlem yerel `origin/main`in fetch edilmemiş olmasından kaynaklanıyordu. PR #4 aynı gün `5b39d47` ile merge edilmişti. 8A bulguları yalnız PG yolunu ilgilendirdiği ve PR #4 yalnız MySQL audit kodunu değiştirdiği için etkilenmedi. Dal sonradan main üzerine taşındı.

### Ortam sınırı

Bu ortamda Docker/Podman, `psql`/`postgres`/`initdb` ve C bağlayıcı (`cc`/`gcc`/`ld`)
yoktur. Bu nedenle **yeni Rust probe derlenemedi** ve **canlı PostgreSQL sunucusu
başlatılamadı**. PG motorunun gerçek yürütme semantiği bu raporda
`NOT VERIFIED — yalnız kod okuması` olarak işaretlenmiştir. Buna karşılık
`analyze_sql` + `PolicyEvaluator` yolu, mevcut fixture'a geçici probe satırları
eklenip önceden derlenmiş test ikilisi çalıştırılarak **gerçekten koşturuldu**
(fixture sha256 önce/sonra aynı; `git status` temiz).

---

## 1. Invariant kontrolleri (ham çıktı)

| Invariant | Beklenen | Ölçülen | Sonuç |
|---|---|---|---|
| PG `effective_policy_id` | `4bd4ea7b30669830f50a06c92dad67ed87f419f900c1821e473e77b4cfdca21b` | aynı | PASS |
| PG golden 50 satır sha256 | `f3002a84d4258f0e466149a9bae9c902aa8d08c7aaa7256eacaffc9b41ee05b9` | aynı | PASS |
| `src/` + `crates/` üretim farkı (f78fa4e'ye göre) | boş | boş | PASS |

Ham çıktılar:

- `evidence-8a/invariants/identity.txt` — `phase5a3_identity` önceden derlenmiş
  ikilisi: `pg_before=4bd4ea7b… pg_after=4bd4ea7b…`, `test result: ok`.
- `evidence-8a/invariants/golden-pg-50.txt` — üç PG bölümünün tam çıktısı.
- `evidence-8a/invariants/golden-pg-50-hash.txt` — `count=50`,
  `sha256=f3002a84…`, `result=PASS`.
- `evidence-8a/invariants/production-diff.txt` — `git diff --stat f78fa4e -- src crates`
  boş, `git status --short` yalnız `?? docs/technical/phase8/`.

`effective_policy_id` bileşenleri (`crates/axis-policy/src/effective_policy.rs`):
`PG_IR_VERSION = "0"` (satır 20), `AXIS_PG_INVARIANT_VERSION =
"protocol-pg-invariants/1"` (satır 26), `AXIS_DECISION_ENGINE_VERSION =
"axis-decision-engine/1"` (satır 23), `active_pg_effective_policy_id` (satır 57).

---

## 2. Kısa cevaplar (Q1–Q8)

### Q1 — PG politika karar yolu nereden geçiyor?

Basit (Simple Query) yol:

1. `src/pgwire/interceptor.rs:183` — `classify_frontend` çerçeveyi `Q` → `SimpleQuery` olarak sınıflar.
2. `src/pgwire/session.rs:340` — `handle_frontend_frame`; `src/pgwire/session.rs:391` — `handle_simple_query`.
3. `src/pgwire/session.rs:513` — `build_envelope`; `src/pgwire/envelope.rs:57` — `build_envelope`, `:82` — `analyze_sql`.
4. `src/gate/classifier.rs:113` — `analyze_sql` → `:185` `analyze_normalized_statement` → `:214` `analyze_pg_node`.
5. `src/pgwire/session.rs:609` — `PolicyEvaluator::new_active(&active_policy)`; `:633` — `match decision`.
6. `src/pgwire/session.rs:652` — Allow ise `forward_allowed_query` (tanım `:3203`).

Kritik şekil: `SqlAnalysis.target` **tek bir** `SqlTarget`'tir
(`src/gate/classifier.rs:30`, `:34`; tip `crates/axis-contract/src/lib.rs:52`,
`{db, schema, table}`). Çoklu statement batch'i ayrı ayrı değerlendirilir
(`src/pgwire/session.rs:720`; `SqlStatementBatch::needs_batch_policy_path`,
`src/gate/classifier.rs:63`), ancak **fonksiyon çağrısı içeren çoklu batch
reddedilir** (`src/pgwire/session.rs:756–776`). Yani IR'e giden karar girdisi
tek hedefli ve tek etkili bir yapıdır.

### Q2 — Çok hedefli şekiller canlı olarak ne yapıyor?

Probe, gerçek `analyze_sql` + `PolicyEvaluator` yolunu çalıştırır
(`evidence-8a/probe/`). Sonuçlar:

| SQL şekli | Karar | `matched_rule` | Risk sinyalleri | Yorum |
|---|---|---|---|---|
| `INSERT INTO a SELECT * FROM b` | BLOCK | `parser.unsupported_sql_shape` | `unsupported_sql_shape` | Fail-closed (`insert_values_row_count` `values_lists` boş → `Unsupported`, `classifier.rs:814`). |
| Veri değiştiren CTE + üst düzey `UPDATE` | **ALLOW** | `baseline.update.scoped_allow` | `prod_write,scope_has_id,scope_has_tenant_id` | **CANLI AÇIK** — CTE `DELETE` görünmez. |
| Veri değiştiren CTE + üst düzey `INSERT` | **ALLOW** | `baseline.insert.low_risk_allow` | `insert_values,low_risk_table,…` | **CANLI AÇIK** — CTE `DELETE` görünmez. |
| `WITH … UPDATE … RETURNING … SELECT * FROM d` | BLOCK | `baseline.dml.cte_write_block` | `cte_write,…` | Yalnız `SELECT` yolu CTE yazımını yakalar (`pg_select_has_write_cte`, `classifier.rs:739`). |
| `CREATE TABLE a AS SELECT * FROM b` | BLOCK | `parser.unsupported_sql_shape` | `unsupported_sql_shape` | `CreateTableAsStmt` `pg_ddl_kind`'da yok (`classifier.rs:1005`). |
| `COPY (SELECT * FROM b) TO STDOUT` | BLOCK | `parser.unsupported_sql_shape` | `unsupported_sql_shape` | `CopyStmt` kapsam dışı. |
| `SELECT f(...)` | **ALLOW** | `default.allow_read` | `function_call` | Etki boşluğu: yalnız `function_call` sinyali; gövde opak (`scan_function_calls`, `classifier.rs:1470`). |
| `DELETE FROM a USING b WHERE …` | BLOCK / APPROVAL | `baseline.delete.broad_where_block` / `baseline.delete.scoped_approval` | `broad_where,…` / `prod_write,scope_has_id,scope_has_tenant_id` | Okuma hedefi `b` değerlendirilmez; yalnız `a` (`analyze_pg_delete`, `classifier.rs:569`). |

**Neden CTE açığı canlı:** `analyze_pg_insert/update/delete` (`classifier.rs:491/539/569`)
`with_clause` alanını **hiç okumaz**; `with_clause` yalnız `classifier.rs:740`'ta
(`pg_select_has_write_cte`) geçer. `analyze_pg_node` da yalnız fonksiyon çağrısı
tarar (`scan_function_calls`), yazma CTE'sini taramaz. PostgreSQL belgelerine göre
veri değiştiren CTE'ler, üst düzey sorgu onlara başvurmasa bile **her zaman
yürütülür** (PG `WITH` belgesi; motor yürütmesi bu ortamda
`NOT VERIFIED — yalnız kod okuması`, fakat gate'in ALLOW ürettiği canlı doğrulandı).

### Q3 — Oturum durumu takibi

| Girdi | Gate davranışı | Kanıt |
|---|---|---|
| `SET search_path = public` | BLOCK | Canlı: `parser.disallowed_session_parameter`, reason `disallowed_session_parameter:search_path`; `allowed_session_guc` `classifier.rs:1450`. |
| `SELECT set_config('search_path',…)` | BLOCK | `scan_function_calls` → `set_config` adı denylist; `classifier.rs:1470` civarı. |
| `SET ROLE …` | BLOCK | `VarSetValue` → `Set{name="role"}` → denylist; `analyze_pg_variable_set` `classifier.rs:647`. |
| `SET SESSION AUTHORIZATION …` | BLOCK | `Set{name="session_authorization"}` → denylist. |
| `RESET ALL` | **ALLOW** | `SessionParameterControl::ResetAll` → `Ok(())` (`classifier.rs:1446`, `:1563`); canlı: `default.allow_read`, `session_parameter_reset_all`. Güvenlik, backend `ParameterStatus(search_path)` gözlemine dayanır. |
| `DISCARD ALL` | BLOCK | `DiscardStmt` kapsam dışı → `parser.unsupported_sql_shape`. |
| Startup `options` / `search_path` | Filtreli | `validate_startup_params` `session.rs:4596`, `ensure_startup_options_allowed` `:4612`; yalnız allowlist GUC. |
| Backend `ParameterStatus(search_path)` | Gözlem + fail-closed | `observe_backend_parameter_status` `session.rs:4401`; güvensiz → `search_path_unsafe` `:4407`, oturum kapatma `close_unsafe_search_path` `:4413`; kabul edilen değerler `public` veya `"$user",public` (`:4638`). |

`RESET ALL`'ın canlı PG'de `search_path`'i gerçekten varsayılana döndürüp
döndürmediği ve bunun `ParameterStatus` ile yakalanıp yakalanmadığı:
**NOT VERIFIED — yalnız kod okuması** (birim testleri `test_reset_all_is_always_allowed`
geçiyor, `evidence-8a/q3-unit-tests.txt`).

### Q4 — Parse / Bind / Execute / Describe / Close / Sync karar noktaları

| Mesaj | Satır | Politika kararı | Not |
|---|---|---|---|
| Parse (`P`) | `session.rs:1667` | **Yok** | Statement saklanır, çerçeve upstream'e yazılır. |
| Bind (`B`) | `session.rs:1719` | **Yetkili karar** | `PolicyEvaluator::new_active` `:1944`; deny → sentetik abort `:1959` civarı; allow → portal sakla `:2002`. SQL template + parametre hash/sayı değerlendirilir; literal yeniden kurulmaz. |
| Execute (`E`) | `session.rs:2418` | Yalnız portal kontrolü | `portal_allowed` `:2449`; taze değerlendirme yok. |
| Describe (`D`) | `session.rs:2474` | Yok | Yalnız hedef varlığı/reserved portal kontrolü. |
| Close (`C`) | `session.rs:2521` | Yok | Statement/portal kaldırılır. |
| Sync (`S`) | `session.rs:2583` | Yok | Drain + `reset_after_sync`. |

`PortalState.allowed_by_policy` (`src/pgwire/extended/portal.rs:12`),
`portal_allowed` (`src/pgwire/extended/state.rs:166`).

MySQL 6.3 ile karşılaştırma: MySQL'de `COM_STMT_PREPARE` **PrepareOnly**'dir ve
yetki vermez; her `COM_STMT_EXECUTE` taze değerlendirilip kendi
`ExecutionPermit`'ini basar (`crates/protocol-mysql/src/prepare_only.rs:1-7`,
`:60`; `execution_gate.rs:22`, `:35`; `upstream_channel.rs:275`). PG'de karar
**Bind**'de verilir, **Execute**'da yeniden değerlendirilmez. Yani PG'nin yetkili
noktası MySQL'in EXECUTE'ına değil, BIND'ine karşılık gelir; portal
`allowed_by_policy` bayrağı bir kez yazılır ve Execute yalnız onu okur.

### Q5 — `axis-contract` `Target`/`Effect`/`UnknownReason` PG'yi taşır mı?

Mevcut sözleşme (`crates/axis-contract/src/effects.rs`):

- `IR_VERSION = "2"` (satır 9; yorum: PG ayrı legacy IR v0 kullanır).
- `TargetKind` (satır 13): `Table, Schema, View, Routine, Collection, Role,
  Session, Server, File, Relation, SystemCatalog`.
- `Effect` (satır 68): `Read, Write, Ddl, FileIo, ProgramExec, Replication,
  Metadata, Privilege, SessionState, NoOp, Unknown`.
- `UnknownReason` (satır 91): `UnsupportedSyntax, DynamicSql, StoredRoutineBody,
  TriggerDependency, ViewResolutionRequired, CatalogUnavailable,
  DependencyClosureNotQueried, DeleteTargetAlias, PreparedParameterDependent,
  MultiStatementAmbiguity, PlannerNotApplicable, UnclassifiedStatement,
  Unrecognized`.

Taşıma değerlendirmesi:

| PG özelliği | Taşınır mı? | Eksik |
|---|---|---|
| Şema katmanı | Evet | `Schema` var; `Relation`/`Table` ile hedef. |
| RULE | Kısmen | `TriggerDependency`/`ViewResolutionRequired` yakın ama `RuleDependency` yok. |
| RLS | Kısmen | `Privilege`/`Write` ile ifade edilebilir; `RlsPolicyRequired` yok. |
| SECURITY DEFINER | Kısmen | `Privilege`/`ProgramExec`; ayrı `SecurityDefiner` yok. |
| Inheritance / Partition | Kısmen | `DependencyClosureNotQueried` var; `InheritanceClosure`/`PartitionClosure` yok. |
| LISTEN / NOTIFY | Kısmen | `Metadata`/`SessionState`; `Notify`/`Listen` yok. |
| DO bloğu | Kısmen | `ProgramExec`/`StoredRoutineBody`; gövde opak. |
| plpgsql `EXECUTE` | Kısmen | `DynamicSql` var; dinamik SQL hâlâ fail-closed. |

**IR_VERSION kararı:** 8B'de paylaşılan `IR_VERSION`'ı **artırmayın** ve
`PG_IR_VERSION = "0"`'ı **koruyun**; aksi hâlde PG `effective_policy_id` değişir
ve invariant kırılır. `effective_policy.rs:3-16` kuralına göre tek adaptöre özgü
katkı maddesi (additive variant) protokol-özgüdür; gerekiyorsa yalnız
`AXIS_PG_INVARIANT_VERSION` artırılır, paylaşılan motor sürümü artmaz. Eğer PG
paylaşılan IR'e geçerse `PG_IR_VERSION` değişeceği için kimlik değişir; bu ancak
bilinçli, ayrıca onaylanmış bir kimlik bump'ı ile yapılmalıdır. **Öneri:** 8B
boyunca `PG_IR_VERSION="0"` sabit kalsın; yeni PG varyantları internal kalsın.

### Q6 — PG katalog çözümleyici eşdeğerleri var mı?

**Yok.** `grep -rn 'pg_class|pg_trigger|pg_constraint|pg_rewrite|relkind' src crates`
→ eşleşme yok (`evidence-8a/q6/pg-catalog-absence.txt`). MySQL tarafında
`crates/protocol-mysql/src/catalog_effects.rs` (O8 tazelik) ve
`engine_metadata.rs` (O9 breaker) var; PG'de ikisi de yok.
`src/db/topology.rs` yalnız kontrol-düzlemi erişilebilirliğidir
(`information_schema`, satır 64–145), statement başına çözümleme değildir.

MySQL O8/O9 çıpaları: `catalog_effects.rs:44`, `:95` (`snapshot.fresh`);
`engine_metadata.rs:119` (`breaker_failure_threshold`), `:176`
(`BreakerState`), `:389` (`breaker_state`). PG için bunların karşılığı 8B'de
sıfırdan gerekir (veya kapsam dışı bırakılmalı).

### Q7 — PG golden 50 satırı IR çıkarımından geçirilebilir mi?

**Hayır (gerçek çıkarım olarak).** Üretim ağacında PG `extract_effects` yoktur;
tek çıkarıcı `crates/protocol-mysql/src/effects.rs:20` (`extract_effects`).
PG yolu tek bir `SqlTarget` üretir (`analyze_sql`), `tests/phase5a_pg_ir.rs` ise
`EffectSet`'i elle kurar (satır 50–168), gerçek çıkarım değildir. Bu yüzden
"eski / IR / fark" tablosu gerçek çıkarımla üretilemez.

Bunun yerine, fixture'da saklı sınıflandırıcı çıktısından (`request_context.
query_type/operation/target`) **açıkça "projeksiyon" etiketli** tablo üretildi:
`evidence-8a/q7/q7-projection.tsv` (script: `q7/projection.py`). Bu tablo gerçek
IR çıkarımı değildir; yalnız hangi satırların birden fazla etki gerektirdiğini
gösterir. Dikkat çeken iki satır (`pg-baseline-cte-write-block`,
`pg-e2e-cte-write-block`) eski hedefin CTE takma adı `public.d` olduğunu, gerçek
taban ilişkinin (`accounts`) hedefe girmediğini doğrular.

### Q8 — UpstreamChannel/permit (Faz 6.2 deseni) 8B'ye mi, ayrı faza mı?

PG yazma noktası envanteri (`docs/technical/phase6/PHASE6_1_INVENTORY.md`):
**15 istemci çağrı noktası / 13 fonksiyon**, yalnız startup sonrası **12/12**.
Ham `grep '.write_all('` sayısı `src/pgwire/` altında **34**'tür (28'i
`session.rs`); MySQL'de istemci paketleri **3 fiziksel `write_all` / 1 fonksiyon**
içinde birleşir. PG'de `UpstreamChannel`/`ExecutionPermit` **yoktur**
(`evidence-8a/q8/write-points.txt`).

**Öneri:** UpstreamChannel/permit, IR çıkarımından (8B-1) sonra **8B'nin kendi
alt-fazı (8B-2)** olarak ele alınmalı; ayrı numaralı faza taşınması ancak 8B
kapsamı şişerse düşünülmeli. Gerekçe: yazma noktası sayısı (12–15) tek başına
8B'yi aşacak büyüklükte ve IR çıkarımı tek başına write-point bypass'ını
kapatmaz; ikisi aynı fazın iki alt adımı olarak birlikte planlanmalı. Nihai karar
Selman'ındır.

---

## 3. CANLI AÇIK

### CANLI AÇIK — Veri değiştiren CTE, üst düzey DML tarafından gizleniyor

**Şekil:**

```sql
WITH d AS (DELETE FROM accounts RETURNING id)
UPDATE accounts SET status = 'active'
WHERE tenant_id = 'acme' AND id = 7;
```

**Canlı sonuç:** `ALLOW`, `matched_rule = baseline.update.scoped_allow`,
risk sinyalleri `prod_write,scope_has_id,scope_has_tenant_id` — **`cte_write`
yok**. Yani üst düzey `UPDATE` kapsamlı görünüp ALLOW alırken, aynı ifadedeki
`DELETE FROM accounts` hiç değerlendirilmez. PostgreSQL veri değiştiren CTE'leri
her zaman yürütür.

Aynı sınıf:

- `WITH d AS (DELETE FROM accounts RETURNING id) INSERT INTO customer_feedback(…)
  VALUES (…)` → **ALLOW**, `baseline.insert.low_risk_allow`, `cte_write` yok.
- `WITH d AS (INSERT INTO accounts(…) VALUES (…)) UPDATE customer_feedback …`
  → **ALLOW**, `baseline.update.scoped_allow`, `cte_write` yok.

**Kök neden:** `analyze_pg_insert/update/delete` (`src/gate/classifier.rs:491`,
`:539`, `:569`) `with_clause`'ı okumaz; `with_clause` yalnız
`pg_select_has_write_cte` içinde (`:740`) geçer. `analyze_pg_node` (`:214`)
yalnız `scan_function_calls` çağırır; yazma CTE taraması yoktur.

**Kapsam notu:** `WITH d AS (DELETE …) DELETE FROM orders …` üst düzey DELETE
olduğu için `REQUIRE_APPROVAL` alır; yine de gizli `accounts` silmesi
değerlendirilmez. En kritik alt küme, üst düzeyi ALLOW olan `UPDATE`/`INSERT`
varyantlarıdır.

### Ek bulgu — `SELECT f(...)` etki boşluğu

`SELECT pg_catalog.pg_read_file('/tmp/probe')` → **ALLOW**, yalnız
`function_call` sinyali. Gövde opak olduğu için fonksiyon yan etkileri (dosya
okuma, oturum durumu) IR'de temsil edilmiyor. Bu, çok hedefli bir açık değil ama
etki modeli boşluğudur; 8B'de `Effect`/`UnknownReason` ile ele alınmalı.

---

## 4. Kanıt dizini

```
docs/technical/phase8/evidence-8a/
├── code-anchors.txt                 # Q1–Q8 ham grep -n çıpaları
├── invariants/
│   ├── identity.txt                 # phase5a3_identity çıktısı
│   ├── golden-pg-50.txt             # üç PG bölümü tam çıktı
│   ├── golden-pg-50-hash.txt        # count=50, sha256=f3002a84… PASS
│   ├── hash_golden.py               # hash kanonikleştirme
│   └── production-diff.txt          # src/crates farkı boş
├── probe/
│   ├── make_probe_corpus.py         # fixture'a probe satırı ekler (geçici)
│   ├── run_probe.sh                 # yedekle → koş → geri yükle → sha256 doğrula
│   ├── probe-results.txt            # 24 probe satırı
│   └── probe2-raw.out              # ikinci tur (6 p8b satırı) ham çıktı
├── q3-unit-tests.txt                # SET/search_path birim testleri
├── q6/pg-catalog-absence.txt        # PG katalog çözümleyici yok
├── q7/projection.py                 # projeksiyon (gerçek extractor değil)
├── q7/q7-projection.tsv             # 50 satırlık etiketli projeksiyon
└── q8/write-points.txt              # 15/13, 12/12, 34 write_all
```

Probe harness notu: `make_probe_corpus.py` fixture'a `expected={}` satırları
ekler; `run_section` gerçek JSON'u yazdıktan sonra karşılaştırır ve test `101`
ile çıkar. Bu **beklenen** davranıştır; ürün hatası değildir. Fixture her koşudan
sonra geri yüklenir; önce/sonra sha256
`b2dc67db64e8e62610ab596f37e761d79687af34f2acf4fcd4ccb975f379673b` aynıdır.

---

## 5. Sonuç ve 8B için girdi

1. PG karar yolu tek hedefli `SqlTarget` + tek etkili karar üretir; IR çok etkili
   yapıya geçişte bu tekillik kırılmalıdır.
2. **CANLI AÇIK:** veri değiştiren CTE + üst düzey `UPDATE`/`INSERT` ALLOW alır;
   8B'den önce bile ayrı bir güvenlik düzeltmesi gerektirebilir (kapsam dışı,
   yalnız kayıt).
3. `INSERT..SELECT`, CTAS, COPY, DISCARD, DO, LISTEN/NOTIFY fail-closed; bunlar
   IR'e girmeden BLOCK'ta kalır.
4. Oturum durumu büyük ölçüde kapalı; tek istisna `RESET ALL`'ın PG motorundaki
   gerçek etkisinin bu ortamda doğrulanamaması.
5. Extended protokolde yetkili karar **Bind**'dedir; MySQL 6.3'ün
   PrepareOnly/EXECUTE ayrımı PG'ye birebir taşınmaz.
6. PG katalog çözümleyici ve PG IR extractor'ı yoktur; ikisi de 8B'de yeni iş.
7. UpstreamChannel/permit, IR çıkarımından sonra 8B alt-fazı olarak planlanmalı;
   nihai karar Selman'ın.

---

## 6. Commit

- Mesaj: `docs(phase8): PG IR keşfi (8A)`
- Kapsam: yalnız `docs/technical/phase8/` (üretim kodu yok)
- Push/PR: **yok**
