# AXIS — Faz 8B-1a: PG etki çıkarıcı (gölge modu) + CI önbelleği

Tarih: 2026-12-06, Europe/Istanbul. Taban `23a7eb7` (PR #6 merge, `origin/main`).
Dal: `faz8/pg-effects-shadow`. Push/PR yok.

## Sonuç

PG parse ağacından `axis_contract::EffectSet` üreten saf çıkarıcı
(`src/gate/pg_effects.rs`) ve gölge karşılaştırma harness'i
(`tests/pg_effects_shadow.rs`) eklendi. **Üretim karar yolu değişmedi**:
`analyze_sql`, evaluator, policy JSON'ları ve tüm sürüm sabitleri bayt bayt
aynı; çıkarıcı üretim isteği yolundan çağrılmıyor, yalnız test/harness
içinden erişiliyor.

Kapanış şartları:

| Şart | Sonuç |
|---|---|
| `ir_missing = 0` (monotonluk) | **0** — 434 satırlık korpus |
| CANLI AÇIK (eski ALLOW + IR Write/FileIo) | **0** |
| PG golden 50, kanonik hash | `f3002a84…ee05b9` önce = sonra |
| PG effective id (`"bundle"`) | `b99e86ac…2270d` önce = sonra |
| Sürüm sabitleri | değişmedi (aşağıda beyan) |
| MySQL golden / tarihsel audit / serde fixture | değişmedi (git diff boş, testler yeşil) |
| `cargo test --workspace` | run-1 exit 101 (ortamsal), run-2 exit 0 |
| fmt + CI clippy | temiz (`-D warnings`) |
| postgres-drivers (yerel) | 24 passed, exit 0 |

## Taban, dal ve kimlik

- `git fetch origin` exit 0 (not: ortamda AppImage `LD_LIBRARY_PATH` sızıntısı
  `git-remote-https`'i bozuyor; tüm git komutları `env -u LD_LIBRARY_PATH` ile
  koştu — ortamsal, kodla ilgisi yok).
- Taban doğrulandı: `origin/main` HEAD `23a7eb7` = beklenen. Ağaç temizdi.
- Commit author VE committer: `Selman Vural <vuralselman00@gmail.com>`
  (kapanış `git log` çıktısı aşağıda ve `evidence-8b1a/closure.txt`).

## Çıkarıcı tasarımı (file:line)

`src/gate/pg_effects.rs` (875 satır modül + birim testler):

| Konum | İş |
|---|---|
| `pg_effects.rs:33` `extract_effects` | giriş noktası: `EffectSet::from_parts(…, ParseTree)`; boş küme fallback'i (`Server:expression=Read`, MySQL effects.rs:20 emsali) |
| `pg_effects.rs:66` `run` | `normalize_and_parse` (üretimle aynı giriş hijyeni: bidi/confusable/parse reddi), tek-deyim zorunluluğu, üst düzey tag kapısı |
| `pg_effects.rs:128` `walk_value` | tam yapısal gezinme — `pg_has_write_cte` (classifier.rs:755) ve `scan_function_calls` (classifier.rs:1490) ile aynı yaklaşım: protobuf'un serde gösterimi üzerinden her object/array alanı ziyaret edilir. `node.nodes()` KULLANILMADI (VALUES/RETURNING atlar) |
| `pg_effects.rs:286` `walk_select` | FROM/JOIN/subquery/setop/VALUES/locking + `into_clause` (SELECT INTO → yeni tabloya Ddl) |
| `pg_effects.rs:306` `walk_dml` | INSERT/UPDATE/DELETE `relation` → Write; kalan tüm alanlar (select_stmt, from_clause, using_clause, target_list, where, returning_list, with_clause, on_conflict) genel gezinme |
| `pg_effects.rs:323` `walk_variable_set` | SET/RESET → Session SessionState; GUC allowlist paritesi (classifier'daki `allowed_session_guc` yeniden kullanıldı) |
| `pg_effects.rs:360` `walk_ddl` | CREATE/ALTER/TRUNCATE/DROP/CREATE SCHEMA/DATABASE/FUNCTION/ROLE aileleri |
| `pg_effects.rs:453` `walk_drop` | `remove_type` → TargetKind eşlemesi; çoklu nesne DROP'ta tümü (eski yol yalnız ilki) |
| `pg_effects.rs:543` `emit_relation` | RangeVar → (Target, Effect) + şema çözümleme + katalog Unknown'ları; CTE alias atlama |
| `pg_effects.rs:622` `handle_function` | `pg_functions::classify` yeniden kullanımı (ikinci liste YOK): Native→etki yok, SessionConfig→SessionState(+allowlist), Opaque→`StoredRoutineBody`, Red→aile etkisi |
| `pg_effects.rs:694` `red_function_effects` | Red ad→etki semantiği; üyelik `classify`'dan gelir, `RED_FUNCTIONS` ile pin testi var (`pg_effects.rs` birim testi `red_effect_semantics_cover_every_red_function_name`) |
| `pg_effects.rs:772/792` | bilinen üst düzey tag kümesi; bilinmeyen tag → `UnclassifiedStatement`/Block (asla boş küme dönmez) |
| `pg_effects.rs:813` `collect_cte_aliases` | CTE adları ön tarama: nitelenmemiş RangeVar bir CTE adıysa taban ilişki değil, CTE referansıdır |

CTE kapsamı: `with_clause` önce işlenir, tüm `ctename`'ler gövde yürüyüşünden
önce toplanır (recursive öz-referans ve kardeş referanslar doğru atlanır).
Veri değiştiren her CTE kendi Write çiftini üretir (8A Q7 düzeltmesi:
`pg-baseline-cte-write-block` satırında eski yol hedef olarak `public.d`
takma adını veriyordu; IR gerçek tablo `public.accounts=Write` üretir).

## Çıkarım kuralları tablosu

| Girdi şekli | (Target, Effect) | Ek Unknown |
|---|---|---|
| SELECT FROM/JOIN/subquery/USING/UPDATE…FROM/INSERT…SELECT kaynağı | (Relation, Read) her taban ilişki için | ViewResolutionRequired, DependencyClosureNotQueried (Approval) |
| INSERT/UPDATE/DELETE `relation` | (Relation, Write) | + TriggerDependency (Approval) |
| Veri değiştiren CTE (INSERT/UPDATE/DELETE/MERGE gövde) | her biri kendi (Relation, Write) | aynı Write unknown'ları |
| CTE takma adı referansı (nitelenmemiş) | çift YOK (gövde zaten üretir) | — |
| SELECT INTO (`into_clause.rel`) | (Relation, Ddl) yeni tablo; kaynak Read kalır | — |
| VALUES / RETURNING içi FuncCall | fonksiyon kuralları (aşağıda) | — |
| Native fonksiyon (`pg_functions` listesi) | etki yok | — |
| Opaque fonksiyon | çift yok | StoredRoutineBody (Approval) → floor RequireApproval (eski RequireApproval ile parite) |
| Red: pg_read_file/pg_read_binary_file/pg_ls_dir/pg_stat_file/lo_import/lo_export | (File, literal yol veya `server_file`, FileIo) | UnsupportedSyntax (Block) — her Red'de |
| Red: pg_rotate_logfile | (File `server_log`, FileIo) | aynı |
| Red: lo_* / lowrite | (File `large_object`, FileIo) | aynı |
| Red: pg_terminate_backend/pg_cancel_backend | (Server `backend_control`, ProgramExec) | aynı |
| Red: pg_reload_conf | (Server `configuration`, SessionState) | aynı |
| Red: setval | (Relation `<seq>`, Write; literal değilse DynamicSql/Block) | DependencyClosureNotQueried + Block |
| Red: dblink* | (Server `dblink_remote_sql`, ProgramExec) | DynamicSql + UnsupportedSyntax (Block) |
| set_config (SessionConfig, builtin ad) | (Session `<guc>`, SessionState); search_path ise (Schema `<değer>`, SessionState); allowlist dışı GUC → UnsupportedSyntax/Block (eski kapıyla parite) | literal değil GUC → DynamicSql/Block |
| Şema: niteliksiz ad | db=default_db, schema=`public` (bilinen search_path: public / `"$user",public`) | — |
| Şema: `s.t` / `db.s.t` | verilen şema/db | — |
| MERGE, COPY, EXPLAIN (ANALYZE dahil) | fail-closed: UnsupportedSyntax/Block; EXPLAIN/MERGE/COPY iç hedefleri bilgi amaçlı çift olarak ayrıca görünür | Block |
| DO | (Routine `anonymous_do`, ProgramExec) | DynamicSql/Block (5A kanonik şekli) |
| BEGIN/COMMIT/ROLLBACK/savepoint | (Session `transaction`, SessionState); meşru şekil `exact_session_control_sql`/`parse_transaction_action` ile doğrulanır, değilse Block | şekil bozuksa Block |
| SET/RESET/SHOW | (Session `<ad>`, SessionState); SET/RESET allowlist paritesi | allowlist dışı → Block |
| PREPARE/EXECUTE/DEALLOCATE | (Session `statement:<ad>` / `deallocate:<ad>`, SessionState); PREPARE iç sorgusu ayrıca yürür; EXECUTE → DynamicSql/Block | DEALLOCATE ALL şekil denetimi |
| DDL ailesi (CREATE/ALTER/TRUNCATE/DROP/…) | nesneye göre (Relation/Schema/Routine/Role, Ddl; role DDL → Privilege) | mevcut nesne DROP/ALTER → DependencyClosureNotQueried |
| Bilinmeyen üst düzey şekil (GRANT, CALL, COMMENT, LISTEN…) | UnclassifiedStatement/Block | Block |
| Çoklu deyim / boş / parse reddi | MultiStatementAmbiguity / UnclassifiedStatement / UnsupportedSyntax (Block) | Block |
| İlişkisiz skaler SELECT | (Server `expression`, Read) | — |

Katalog gerektiren hiçbir şey çözümlenmedi: view/relkind → ViewResolutionRequired,
trigger → TriggerDependency, FK/partition/inheritance → DependencyClosureNotQueried.
RULE/RLS/SECURITY DEFINER için axis-contract'ta tam karşılık yok (8A Q5); bu fazda
en yakın mevcut varyant olarak DependencyClosureNotQueried/ViewResolutionRequired
kullanıldı, yeni varyant EKLENMEDİ.

## 8B-1b için önerilen yeni varyantlar (karar 8B-1b'nin; bu fazda eklenmedi)

1. `TargetKind::Database` — CREATE/DROP/ALTER DATABASE bugün Schema kind ile
   temsil ediliyor (ad görünür kalıyor ama tür yanlış).
2. `UnknownReason::RuleRewrite`, `UnknownReason::RowSecurityPolicy`,
   `UnknownReason::SecurityDefinerShadowing` — RULE/RLS/SECURITY DEFINER
   gölgelemesi (8A Q5). Bugün DependencyClosureNotQueried ile yaklaşıldı.
3. `UnknownReason::RoutineShadowing` — Opaque fonksiyonlarda namespace/sahiplik
   gölgelemesi (8B-0: unqualified builtin'ler daha iyi overload ile
   gölgelenebilir). Bugün StoredRoutineBody.
4. `UnknownReason::GucNotAllowed` (veya şekil doğrulama için ayrı reason) —
   SET/set_config allowlist reddi bugün UnsupportedSyntax ile kodlanıyor;
   semantik olarak farklı.
5. Satır kilidi (SELECT … FOR UPDATE) ayrı etki değil; bugün Read. 8B-1b'de
   RowLock benzeri etki veya unknown değerlendirilebilir.
6. `nextval` FINDING'i aşağıda — Sequence hedefi/etkisi gerekebilir.

## Gölge harness: yöntem ve sonuçlar

Korpus (434 satır; tek tablo: `evidence-8b1a/shadow-final.txt`,
`SHADOW_ROW` satırları):

| Kaynak | Satır |
|---|---|
| PG golden 50 (`decisions.jsonl`, protocol=postgresql; 2 satır policy-JSON girdisi, SQL değil → both_unsupported) | 50 |
| `tests/pg_dml_write_cte.rs` vakaları | 22 |
| `tests/pg_function_gate.rs` vakaları (CASES + red ifadeler + native aileler + qualified + set_config + bind/scalar) | 69 |
| 8B-0 envanteri `sql-source-candidates-complete.json` (benzersiz SQL; PG test/fixture literalleri) | 293 |

Sınıflar (kapanış ölçütü `ir_missing = 0` **SAĞLANDI**):

| Sınıf | Adet |
|---|---|
| superset | 20 |
| ir_adds | 291 (89 satır ek hedef/etki çifti + 202 satır yalnız ek Unknown) |
| ir_missing | **0** |
| both_unsupported | 123 |
| CANLI AÇIK (eski ALLOW + IR Write/FileIo/Ddl/ProgramExec, op=Read) | **0** |

Yöntem notları:

- Eski hedef/işlem eşlemesi: Read→Read, Insert/Update/Delete/Dml→Write, Ddl→Ddl.
- Katalog Unknown'ları (View/Trigger/Dependency) bu fazda her ilişkili deyimde
  beklenir; satırları tek başına `ir_adds`'e taşır ama "ek çift" sayılmaz.
  89 satır gerçek ek hedef/etki içerir (CTE taban tabloları, JOIN/USING/FROM
  ilişkileri, subquery ilişkileri, çoklu DROP nesneleri, fonksiyon File/Server
  hedefleri, SELECT INTO yeni tablosu).
- İki belgelenmiş uzlaştırma:
  - `old_target_is_cte_alias` (16 satır): eski yol hedef olarak CTE takma adını
    verir (ör. `public.d`); IR takma adı çift yapmaz, taban ilişkiyi ekler
    (8A Q7). Bu satırlar `ir_missing` değil `ir_adds` sayılır.
    Satırlar: golden:pg-baseline-cte-write-block, golden:pg-e2e-cte-write-block,
    cte:select_reference, cte:select_insert_cte, cte:select_update_cte,
    cte:read_control_recursive, fn:cte, fixture:028/040/041/044/064/166/167/290/291.
  - `select_into_reshaped` (3 satır: golden:pg-baseline-select-into-block,
    fixture:164, fixture:165): eski yol SELECT INTO'da kaynak ilişkiyi Ddl
    işlemiyle raporlar; IR Ddl'i yeni tabloya verir, kaynağı Read yapar.
    Hedef ad IR'de mevcut + bir Ddl çifti mevcut ise kapsanmış sayıldı.
- Eski yolun fail-closed olup IR'nin çift çıkardığı 3 satır
  (`old_fail_closed_ir_open`): cte:unsupported_insert_select, fixture:015,
  fixture:047 — hepsi `INSERT … WITH … SELECT` (eski analizör INSERT'te yalnız
  VALUES destekler). IR floor RequireApproval < eski Block. CANLI AÇIK DEĞİL
  (üretim yolu eski blokta kalıyor); 8B-1c kesmesinde policy eşlemesinin
  bu şekli ayrıca bloklaması/onaya bağlaması gerekir. DIVERGENCE olarak
  listelendi.
- Prepared-lifecycle (PREPARE/EXECUTE/DEALLOCATE) bypass probundan dışlandı:
  eski yol PREPARE'ı lifecycle olarak ALLOW eder, gerçek analiz Bind/Execute'ta
  yeniden koşar (`analyze_bind_with_typed_parameters`); IR'nin iç sorgu Write
  çifti canlı bypass değildir.

Tam `ir_adds` satır listesi (291) Ek A'da ve makine okunur olarak
`shadow-final.txt` `SHADOW_IR_ADDS_IDS` satırındadır. Satır başına eklenen
hedef/etki/unknown ayrıntısı aynı dosyadaki `notes=adds:{…},unknowns:{…}`
alanlarındadır.

## Negatif kontrol

İki kontrol koştu, ikisi de geri alındı (kaynakta `NEGATIVE CONTROL` kalıntısı
yok, `grep -c` = 0; kontroller sonrası birim testler 19/19 ve harness yeşil):

- **Kontrol A — DELETE Write kaldırıldı** (`walk_dml`'de DeleteStmt→Read):
  harness **exit 101**, `ir_missing=36` (golden delete satırları + fixture).
  Kanıt: `evidence-8b1a/negative-control-A-delete-write.txt` (kırmızı koşum
  silinmedi). `ir_missing` kapanış şartının gerçekten ısırdığını gösterir.
- **Kontrol B — CTE Write kaldırıldı** (DML `ctequery` yürünmedi; spec örneği):
  harness YEŞİL kaldı (`ir_missing=0`), çünkü eski yol CTE taban tablosunu
  hiç görmüyordu (Q7) — monotonluk ölçütü yapısal olarak eski-görünür
  hedefleri korur. Kırılmayı **çıkarıcı birim testleri** yakaladı:
  `write_cte_targets_base_table_not_alias` ve
  `data_modifying_ctes_each_get_write_pairs` FAILED (exit 101). Tablo içeriği
  de bozuldu: cte:select_reference `ir=[Server:expression=Read] floor=Allow`.
  Kanıt: `evidence-8b1a/negative-control-B-cte-write.txt`.
  **8B-1c'ye ders:** CTE taban-tablo çıkarımı yalnız harness'e değil birim
  testlere de bağlı; kesme regresyon paketi ikisini birlikte koşmalı.

## Sürüm ve kimlik beyanı (değişmedi)

| Sabit | Değer | Durum |
|---|---|---|
| `AXIS_PG_INVARIANT_VERSION` | `protocol-pg-invariants/3` | değişmedi |
| `PG_IR_VERSION` | `0` | değişmedi |
| `axis_contract::IR_VERSION` | `2` | değişmedi |
| `AXIS_DECISION_ENGINE_VERSION` (ortak) | `axis-decision-engine/1` | değişmedi |
| `AXIS_MYSQL_INVARIANT_VERSION` | `protocol-mysql-invariants/10` | değişmedi |

PG effective policy id (`phase5a3_identity`, `"bundle"` girdisi):
önce = sonra = `pg_before b6c39c77d14767d93aa202ce501d968df161d856dec97cb7823bea89ebdc71e5`,
`pg_after b99e86aca20c7b3bd78e6565b60301c7a599277000e76fa6a994c9eeca62270d`
(`evidence-8b1a/identity-before.txt`, `identity-after.txt`; mysql_before/after
değerleri de aynı). axis-contract'ta HİÇBİR tip değişikliği yapılmadı
(yeni varyant eklenmedi); MySQL serde ve ortak sabit etkilenmedi.

## Golden ve fixture hash'leri

- PG golden 50 satır, 8A kanonik yöntemi (`GOLDEN_PG id=` satırları, sorted,
  sha256 — `evidence-8b0/hash_golden.py`): önce ve sonra
  `f3002a84d4258f0e466149a9bae9c902aa8d08c7aaa7256eacaffc9b41ee05b9`, count=50.
  Kanıt: `evidence-8b1a/golden-canonical-hashes.json`.
- `tests/fixtures/golden-decision-corpus/decisions.jsonl` sha256:
  `b2dc67db64e8e62610ab596f37e761d79687af34f2acf4fcd4ccb975f379673b`
  (dokunulmadı).
- `git diff --stat origin/main -- tests/ crates/ policies/` (izlenen dosyalar):
  **boş** — MySQL golden, tarihsel audit ve serde fixture'ları ile policy
  JSON'ları değişmedi. MySQL golden/audit/serde testleri workspace koşumunda
  yeşil (run-2). Kanıt: `protected-constants-and-hashes.txt`.

## Workspace koşumları

| Koşum | Komut | Exit | Özet |
|---|---|---|---|
| run-1 (İLK, ham) | `cargo test --locked --workspace --no-fail-fast` | **101** | 1 FAILED: `protocol-mysql g1_downstream_strip_preferred_sends_no_sslrequest` — testin `python` alt süreci AppImage `PYTHONHOME/PYTHONPATH` sızıntısı yüzünden başlayamadı (`ModuleNotFoundError: encodings`). Ortamsal; kod değişikliğiyle ilgisiz. Kırmızı koşum silinmedi: `workspace-test-run-1.txt` |
| run-2 | aynı komut + `env -u PYTHONHOME -u PYTHONPATH` ve venv PATH | **0** | 74 test hedefi ok, 0 failed; lib 444 passed. `workspace-test-run-2.txt` |
| fmt | `cargo fmt --all -- --check` | 0 | `fmt-check.txt` |
| clippy | `cargo clippy --locked --workspace -- -D warnings` (CI bayrakları) | 0 | `clippy.txt` |
| postgres-drivers (yerel) | `python -m pytest tests/integration/test_pgwire_real_drivers.py -k 'not jdbc and not prisma' -q` (venv, docker, postgres:16-alpine) | 0 | **24 passed**, 21 deselected, 21.78s. `postgres-drivers.txt` |
| birim (çıkarıcı) | `cargo test --lib gate::pg_effects` | 0 | 19/19 — her çıkarım kuralı en az bir vaka; VALUES/RETURNING içi dahil (`insert_values_and_returning_positions_are_walked`, `fnreddml:*`) |

## CANLI AÇIK / FINDING / NOT VERIFIED

- **CANLI AÇIK: YOK** (0 satır). Eski yol ALLOW iken IR'nin Write/FileIo/Ddl/
  ProgramExec gördüğü hiçbir veri-hedefli satır bulunamadı.
- **DIVERGENCE (canlı değil, 8B-1c girdisi):** 3 `INSERT … WITH … SELECT`
  satırı — eski yol Block, IR floor RequireApproval. Üretim değişmediği için
  risk yok; kesmede policy eşlemesi gerekli (yukarıda).
- **FINDING 1 — nextval:** `pg_functions` sınıflamasında Native (EXCEPTION
  notlu): sequence'i kalıcı ilerletir ama IR (ve eski yol) etki üretmez.
  8B-1b'de (Relation sequence, Write) veya özel reason değerlendirilmeli.
- **FINDING 2 — Red floor farkı (5A örneğine göre):** phase5a_pg_ir.rs tel
  örneği `pg_read_file`'ı unknown'sız (File, FileIo) gösterir; bu çıkarıcı
  eski kapıyla floor paritesi için her Red'e UnsupportedSyntax/Block ekler.
  Bilinçli tercih; 8B-1c policy eşlemesinde netleşir.
- **FINDING 3 — Opaque floor:** Effect::Unknown çifti `from_parts`'ta
  otomatik `Unrecognized/Block` ürettiğinden, Opaque çağrılar çiftli kodlansaydı
  floor Block olurdu (eski: RequireApproval). Bu yüzden Opaque çiftsiz,
  yalnız `StoredRoutineBody/Approval` ile kodlandı → floor RequireApproval
  (parite). 8B-1b routine hedefini katalogla ekleyebilir.
- **NOT VERIFIED — CI önbellek etkisi:** `Swatinem/rust-cache@v2` yerelde
  doğrulanamaz; etki PR CI süresinde görünecek (önceki offline koşuları
  10–16 dk).
- **NOT VERIFIED — jdbc/prisma sürücü testleri:** yerel koşum `-k 'not jdbc
  and not prisma'` (CI ile aynı filtre); jdbc/prisma alt kümeleri koşmadı.

## CI önbelleği (ayrı commit)

`.github/workflows/ci.yml`: `offline` ve `postgres-drivers` işlerine
checkout+toolchain'den sonra, ilk cargo komutundan önce
`- uses: Swatinem/rust-cache@v2` eklendi (2 satır; YAML doğrulandı). Başka
hiçbir adım değişmedi. `deny` işi yerel cargo adımı olmayan
`EmbarkStudios/cargo-deny-action@v2` kullanır → bilinçli olarak dokunulmadı.

## 8B-1b için girdiler (özet)

1. Katalog çözümleyici şu Unknown'ları temizlemeli: ViewResolutionRequired
   (424 satır görünümlü), DependencyClosureNotQueried (424), TriggerDependency
   (309), StoredRoutineBody (76).
2. Şekil denetimleri IR'ye taşınmalı/çözümlenmeli: transaction exact-spelling,
   GUC allowlist, INSERT…SELECT kapsamı — bu fazda üretim fonksiyonları
   yeniden kullanıldı (`exact_session_control_sql`, `parse_transaction_action`,
   `allowed_session_guc`), 8B-1c kesmesinde tek kaynak IR olmalı.
3. Yeni contract varyant önerileri (yukarıdaki liste) — axis-contract değişikliği
   MySQL serde + ortak sabit etkilediğinden karar 8B-1b'nin.
4. Negatif kontrol B dersi: kesme regresyon paketi harness + birim testleri
   birlikte koşmalı; `ir_missing` tek başına CTE taban-tablo kaybını yakalamaz.
5. relkind/trigger/rule/RLS/inheritance/partition ve fonksiyon
   namespace/sahiplik gölgeleme çözümlemesi (8B-0 envanteri:
   `function-inventory-complete.json`, `pg-live-final.txt`).

## Commit'ler ve kapanış

```
8a1a458 | Selman Vural <vuralselman00@gmail.com> | Selman Vural <vuralselman00@gmail.com> | ci: cache cargo builds in offline and postgres-drivers jobs
06fda8b | Selman Vural <vuralselman00@gmail.com> | Selman Vural <vuralselman00@gmail.com> | feat(pg): add shadow-mode effect extractor and comparison harness (8B-1a)
<bu raporun commit'i> | docs(phase8): record 8B-1a shadow extractor report and evidence
```

Kanıt dizini: `docs/technical/phase8/evidence-8b1a/`

| Dosya | İçerik |
|---|---|
| base-git-state.txt | taban HEAD/origin/main, temiz ağaç |
| golden-before-raw.txt / golden-after-raw.txt / golden-canonical-hashes.json | golden 50 kanonik hash önce/sonra |
| identity-before.txt / identity-after.txt | effective id beyanları |
| shadow-run-1.txt / shadow-run-2.txt / shadow-final.txt | harness tam tablo (final: 434 satır + özet) |
| negative-control-A-delete-write.txt | kırmızı harness koşumu (ir_missing=36) |
| negative-control-B-cte-write.txt | CTE Write kaldırma: harness yeşil + birim testler kırmızı |
| fmt-check.txt / clippy.txt | statik kontroller |
| workspace-test-run-1.txt / workspace-test-run-2.txt | ilk koşum (101, ortamsal) ve temiz koşum (0) |
| build-bins.txt / postgres-drivers.txt | sürücü işi yerel koşumu |
| protected-constants-and-hashes.txt | sürüm sabitleri + fixture hash + boş diff |
| closure.txt | sonda git log + status |

## Ek A — ir_adds satır kimlikleri (291)

- golden:pg-read-default-allow
- golden:pg-scoped-update-allow
- golden:pg-delete-without-where-block
- golden:pg-drop-block
- golden:pg-select-for-update-approval
- golden:pg-low-risk-insert-allow
- golden:pg-baseline-select-into-block
- golden:pg-baseline-cte-write-block
- golden:pg-baseline-critical-insert-block
- golden:pg-baseline-critical-update-block
- golden:pg-baseline-critical-delete-block
- golden:pg-baseline-ai-delete-block
- golden:pg-baseline-ai-insert-approval
- golden:pg-baseline-ai-update-approval
- golden:pg-baseline-insert-missing-scope-block
- golden:pg-baseline-update-without-where-block
- golden:pg-baseline-update-broad-where-block
- golden:pg-baseline-update-missing-scope-block
- golden:pg-baseline-delete-broad-where-block
- golden:pg-baseline-delete-scoped-approval
- golden:pg-security-baseline-low-risk-insert-wildcard-allow
- golden:pg-security-baseline-scoped-update-wildcard-allow
- golden:pg-default-write-branch
- golden:pg-e2e-drop-block
- golden:pg-security-e2e-insert-wildcard-allow
- golden:pg-security-e2e-update-wildcard-allow
- golden:pg-security-e2e-delete-wildcard-allow
- golden:pg-e2e-cte-write-block
- golden:pg-e2e-select-for-update-approval
- golden:pg-e2e-update-without-where-block
- golden:pg-e2e-delete-without-where-block
- golden:pg-prod-delete-without-where-block
- golden:pg-prod-bulk-update-approval
- golden:pg-prod-migration-cleanup-approval
- golden:pg-prod-bulk-delete-approval
- golden:pg-security-prod-webapp-update-wildcard-allow
- golden:pg-privacy-prepare-literal
- cte:select_reference
- cte:insert_top_with
- cte:update_top_with
- cte:delete_top_with
- cte:nested_cte
- cte:recursive_cte
- cte:select_subquery
- cte:update_from
- cte:delete_using
- cte:update_scalar
- cte:insert_values_subquery
- cte:update_returning
- cte:select_insert_cte
- cte:select_update_cte
- cte:cte_dml_nested_with
- cte:read_control_with_r
- cte:read_control_recursive
- cte:read_control_string_literal
- cte:read_control_plain_insert
- cte:unsupported_insert_select
- fn:opaque
- fn:from
- fn:where
- fn:join
- fn:subquery
- fn:values
- fn:update
- fn:returning
- fn:cte
- fn:order
- fn:group
- fn:public
- fn:quoted
- fn:quoted_case
- fn:count
- fn:now
- fn:coalesce
- fn:nextval
- fn:currval
- fn:lastval
- fn:catalog
- fn:introspection
- fnnative:0
- fnnative:1
- fnnative:2
- fnnative:3
- fnnative:4
- fnnative:5
- fnnative:6
- fnqualified:0
- fnqualified:1
- fnqualified:2
- fnqualified:3
- fnsetconfig:0
- fnsetconfig:1
- fnscalar:0
- fnbind:0
- fixture:000
- fixture:015
- fixture:016
- fixture:017
- fixture:021
- fixture:022
- fixture:023
- fixture:024
- fixture:025
- fixture:026
- fixture:027
- fixture:028
- fixture:029
- fixture:030
- fixture:031
- fixture:032
- fixture:033
- fixture:034
- fixture:035
- fixture:036
- fixture:037
- fixture:038
- fixture:039
- fixture:040
- fixture:041
- fixture:042
- fixture:043
- fixture:044
- fixture:045
- fixture:046
- fixture:047
- fixture:050
- fixture:056
- fixture:057
- fixture:058
- fixture:059
- fixture:060
- fixture:062
- fixture:063
- fixture:064
- fixture:065
- fixture:066
- fixture:067
- fixture:068
- fixture:069
- fixture:070
- fixture:071
- fixture:072
- fixture:073
- fixture:074
- fixture:075
- fixture:076
- fixture:077
- fixture:084
- fixture:085
- fixture:086
- fixture:087
- fixture:088
- fixture:089
- fixture:090
- fixture:091
- fixture:092
- fixture:093
- fixture:094
- fixture:095
- fixture:096
- fixture:097
- fixture:098
- fixture:099
- fixture:100
- fixture:102
- fixture:103
- fixture:104
- fixture:110
- fixture:111
- fixture:112
- fixture:116
- fixture:120
- fixture:121
- fixture:124
- fixture:125
- fixture:126
- fixture:127
- fixture:128
- fixture:129
- fixture:130
- fixture:131
- fixture:134
- fixture:135
- fixture:141
- fixture:142
- fixture:144
- fixture:145
- fixture:146
- fixture:147
- fixture:149
- fixture:150
- fixture:151
- fixture:152
- fixture:153
- fixture:154
- fixture:155
- fixture:156
- fixture:157
- fixture:158
- fixture:159
- fixture:160
- fixture:161
- fixture:162
- fixture:164
- fixture:165
- fixture:166
- fixture:167
- fixture:168
- fixture:169
- fixture:170
- fixture:171
- fixture:172
- fixture:173
- fixture:175
- fixture:176
- fixture:177
- fixture:178
- fixture:179
- fixture:180
- fixture:181
- fixture:182
- fixture:183
- fixture:184
- fixture:185
- fixture:186
- fixture:187
- fixture:188
- fixture:191
- fixture:192
- fixture:193
- fixture:194
- fixture:196
- fixture:197
- fixture:198
- fixture:199
- fixture:201
- fixture:202
- fixture:203
- fixture:204
- fixture:206
- fixture:207
- fixture:208
- fixture:209
- fixture:212
- fixture:213
- fixture:214
- fixture:215
- fixture:216
- fixture:218
- fixture:226
- fixture:229
- fixture:232
- fixture:233
- fixture:234
- fixture:235
- fixture:236
- fixture:237
- fixture:238
- fixture:241
- fixture:242
- fixture:243
- fixture:244
- fixture:245
- fixture:246
- fixture:247
- fixture:248
- fixture:249
- fixture:250
- fixture:251
- fixture:252
- fixture:253
- fixture:254
- fixture:260
- fixture:262
- fixture:263
- fixture:264
- fixture:277
- fixture:279
- fixture:280
- fixture:281
- fixture:282
- fixture:283
- fixture:284
- fixture:285
- fixture:286
- fixture:287
- fixture:288
- fixture:289
- fixture:290
- fixture:291
- fixture:292
