# Faz 8B-1b Raporu — PG Katalog Çözümleyici (gölge modu)

Taban: `origin/main @ 120634f`. Dal: `faz8/pg-catalog-shadow`.
Commit'ler: `c506611` (contract), `8490262` (resolver), `cd53d13` (canlı
fixture + harness), + bu rapor. Push yok, PR yok.
Not: `git fetch origin` bu makinede sistem libcurl/nghttp2 sembol hatasıyla
düşüyor (`git-remote-https: undefined symbol:
nghttp2_option_set_no_rfc9113_leading_and_trailing_ws_validation`); lokal
`origin/main` referansı `120634f` olarak doğrulandı ve taban budur.

## 0. Koda başlamadan önceki üç sorunun cevapları

**1. `extract_effects` imzası** (`src/gate/pg_effects.rs:33`):

```rust
/// Extract the shadow IR effect set for a single PostgreSQL statement.
/// Never returns an empty set: unparseable, multi-statement, and unrecognized
/// shapes fail closed with a blocking Unknown reason.
pub fn extract_effects(sql: &str, default_db: &str) -> EffectSet {
```

**2. `crates/axis-contract/src/effects.rs` varyantları** (eklemeden önce):
- `TargetKind` (:13): `Table, Schema, View, Routine, Collection, Role,
  Session, Server, File, Relation, SystemCatalog` — `#[serde(rename_all =
  "snake_case")]`.
- `UnknownReason` (:91): `UnsupportedSyntax, DynamicSql, StoredRoutineBody,
  TriggerDependency, ViewResolutionRequired, CatalogUnavailable,
  DependencyClosureNotQueried, DeleteTargetAlias, PreparedParameterDependent,
  MultiStatementAmbiguity, PlannerNotApplicable, UnclassifiedStatement,
  #[serde(other)] Unrecognized`.

**3. MySQL breaker'ının tetik koşulu ve kapsamı**
(`crates/protocol-mysql/src/engine_metadata.rs`):
- Tetik: kapalı durumda ardışık N başarısız RESOLUTION (varsayılan 3, :119,
  :135) → Open. Yalnız **ConnectionFailure** besler — taze bağlantı/kimlik
  hataları VE negatif önbellekten sunulanlar (:472–474); her başarı sayacı
  sıfırlar; `TableNotVisible` (0 satır) Unknown üretir ama BAŞARI girişidir,
  breaker'ı beslemez (:472–477).
- Kapsam: **resolver-global**, tablo başına değil (:313–314
  "resolver-global introspection circuit breaker"). Bir resolver = bir breaker.
- Açık/yarı-açık: Open'da taze SUCCESS cache girişi olan çözümler akmaya devam
  eder, cache'lenemeyenler backend'e dokunmadan `BreakerOpen` fail eder
  (:176–186). `breaker_cooldown_seconds: 30` (:122) sonunda HalfOpen: tek
  `SELECT 1` sağlık probe'u, tablodan bağımsız (:478–481); diğerleri fast-fail
  devam. `resolve_fresh` bypass'ı yalnız Closed'da geçerli (:496–510).

## 1. Resolver tasarımı (gölge; üretim yolundan çağrılmıyor)

Modül: `src/gate/pg_catalog.rs` (`src/gate/mod.rs:6`). Hiçbir üretim kodu
(`analyze_sql`, evaluator, pgwire session, policy JSON'ları) bu modülü
çağırmıyor; tek çağrı noktaları birim testleri ve gölge harness'idir.

| Parça | Konum |
|---|---|
| `CatalogSnapshot` (saf veri: relkind, trigger, rule, RLS, FK/inherit kenarları, gölgelenen adlar, secdef; `fresh`/`complete`/`error`) | pg_catalog.rs:84 |
| `scan_routine_candidates` (parse-treesi'nden nitelenmemiş Native/Opaque ad taraması — 8B-1a Native çağrıları EffectSet'te iz bırakmadığı için gerekli) | :121 |
| `CatalogConfig` (TTL, bütçe, breaker eşikleri, search_path, negatif-kontrol anahtarları) | :229, varsayılanlar :252 |
| `BreakerState` Closed/Open/HalfOpen | :268 |
| `CatalogResolver` (istemci + breaker + TTL cache; `resolve()` giriş noktası) | :321, :357 |
| `fetch_snapshot` (breaker kapılı taze fetch) | :425 |
| `sample_action` / `record_outcome` (O9 durum makinesi) | :485 / :521 |
| `apply_catalog` (saf fonksiyon: girdi EffectSet + snapshot + adaylar → Resolution) | :668 |
| `write_closure` (geçişli FK+inherit; MySQL 5a.2 (a) kararı) | :602 |
| `inherit_closure` (okuma tarafı; ebeveyn taraması çocuk satırlarını okur) | :640 |
| `PgIntrospectionClient` (tokio-postgres, çağrı-başına ayrı bağlantı, 9 sabit SQL) | :1008–:1121 |

Çözümleme kuralları (görev maddesi 1 birebir):
- **relkind** (:702–:744): `r/p → TargetKind::Table`; `v/m → View` (gövde bu
  fazda AÇILMAZ, `ViewResolutionRequired` kalır); `f → Relation` kalır
  (Unknown); katalogda yok → hiçbir şey silinmez, `not_in_catalog` kanıtı.
- **Trigger** (:762–:790): `pg_trigger`, `tgisinternal=false`, `tgenabled='O'`.
  Yazma hedefinde etkin trigger varsa `TriggerDependency` KALIR ve tetikleyici
  fonksiyon adı kanıta yazılır (`trigger public.audit_log: trg_audit
  fn=audit_fn`); hiç yoksa silinir.
- **RULE** (:793–:810): yazma hedefinde `_RETURN` dışı kural → yeni
  `UnknownReason::RewriteRule` (Approval) eklenir.
- **FK kapanışı** (:812–:866, :602): `confdeltype/confupdtype ∈ {c,n,d}` ile
  ulaşılan tablolar geçişli olarak Write çifti (kind=Table) eklenir;
  `a/r (NO ACTION/RESTRICT)` etki eklemez. Kanıt: live `cat:fk_cascade_delete`
  satırı `order_head→order_line→order_note` Write üçlüsü üretti
  (`shadow-live-run-2-final.txt`).
- **Inheritance/partition** (:602–:638, `pg_inherits`): yazma hedefinin alt
  tabloları Write çifti; okuma hedefinin inherit kapanışı DC silme koşuludur
  (:868–:886 — ebeveyn taraması çocuk satırlarını da okur).
- **RLS** (:746–:752): yalnız kanıt notu (`rls ... relforcerowsecurity=...
  (evidence only, no decision effect)`), karar etkisi yok — görev maddesi 1.
- **Gölgeleme** (:928–:952): nitelenmemiş + izin listesindeki native ad,
  search_path'te `pg_catalog` DIŞINDA aynı ada sahip en az bir fonksiyon
  (herhangi overload) taşıyorsa → `UnknownReason::RoutineShadowing`
  (Approval). 8B-0 riski yapısal kapandı (bkz. §5).
- **SECURITY DEFINER** (:955–:962): opaque çağrı secdef routine'a
  çözülüyorsa kanıt notu; taban zaten StoredRoutineBody ile Approval'da.

## 2. Tazelik / TTL / breaker

- **Yazma etkisi olan sorgular**: `resolve()` içinde `has_writes` ⇒ cache
  okuması ATLANIR, snapshot o sorguda sorgulanır (`fresh=true`) — MySQL
  O8-FRESH emsali. Ek savunma: `apply_catalog`'ta yazma-taraflı silme/ekleme
  `write_facts_usable = fresh || !has_writes` kapısından geçer (:687);
  cached snapshot yazma bilgisiyle gelirse hiçbir yazma-Unknown'ı silinmez
  (birim test `cached_snapshot_never_touches_write_facts`).
- **Okumalar**: TTL'li snapshot serbest; **varsayılan `read_cache_ttl=300s`**,
  MySQL `cache_ttl` varsayılanıyla aynı (engine_metadata.rs:133). Gerekçe:
  gölge modda hiçbir üretim kararı buna bağlı değil; tablo→view dönüşümü
  sahiplik isteyen nadir bir DDL; en kötü durum bir READ satırının gereksiz
  REQUIRE_APPROVAL'da KALMASIDIR çünkü yazmasız satırda hiçbir Unknown
  `fresh=false` snapshot ile silinemeyecek şekilde kapılandırılmıştır —
  VR silmesi `complete` + relkind kanıtı ister ve harness sonuçları iki
  ayrı koşumda bayt-aynı üretildi (run-1/run-2). Kalan staleness penceresi
  TTL ile sınırlı ve 8B-1c'ye girdi olarak yazıldı.
- **Başarısızlık**: fetch hatası/zaman aşımı/istemci yok/breaker reddi ⇒
  `CatalogSnapshot::unavailable(kind)` → `apply_catalog` YALNIZ
  `CatalogUnavailable` (Approval) ekler, hiçbir Unknown silmez, hiçbir çift
  değiştirmez (:692–:712). Asla ALLOW'a gevşemez; taban `RequireApproval`'dan
  aşağı inmez.
- **Breaker (yazılı tasarım)**: tetik = ardışık 3 başarısız fetch (eşik
  ayarlanabilir, :239); kapsam = **resolver-global, MySQL ile aynı**
  (:313–314 emsali). Gerekçe: korunan kaynak tablo değil, TEK katalog
  bağlantısıdır; hata bağlantı-düzeyidir. Tablo-başına breaker küresel
  arızayı yeni tablolara her seferinde yeniden denetirdi (backend'e çekiçleme
  + gecikme) ve HalfOpen kurtarmayı iş tablosu görünürlüğüne bağlardı —
  MySQL'in probe'u tablo-bağımsız `SELECT 1` seçmesinin sebebi de budur
  (:478–481). Bu yüzden MySQL kapsamıyla BİREBİR aynı, farklılık yok.
  Open: cooldown (30s) boyunca cache'lenemeyen tüm çözümlemeler
  `BreakerOpen`-fail-closed; HalfOpen: tek probe (`SELECT 1`), probe uçuşta
  iken diğerleri fast-fail; başarı ⇒ Closed + sayaç sıfır
  (:485–:545). Birim test: `breaker_trips_on_consecutive_failures_and_fast_fails`,
  `success_resets_consecutive_failures` — Open durumdayken backend'in
  hiç aranmadığı sayaçla doğrulandı.
- **Bütçe**: sorgu-başı 500ms (MySQL catalog_effects.rs:51 ile aynı); süre
  aşımında snapshot `complete=false` döner ve silmeler kapalı kalır.

## 3. Katalog sorguları (tam SQL, pg_catalog.rs:1008–:1078)

Sembolize bağımsız, tamamı `pg_*` üzerinde salt-okunur; kullanıcı veri
satırlarına hiçbir sorgu dokunmaz. Parametreler: hedef (schema,name) çiftleri,
kapanış OID'leri, native/opaque aday adları, search_path.

1. `SQL_SEED`: hedef ad→oid + relkind + RLS bayrakları
   (`pg_class ⨝ pg_namespace`, `unnest($1::text[],$2::text[])` zip-join)
2. `SQL_WALK`: `WITH RECURSIVE` — `pg_inherits` kenarları ∪ yazar FK
   kenarları (`contype='f' AND (confdeltype IN ('c','n','d') OR confupdtype
   IN ('c','n','d'))`) üzerinden geçişli kapanış
3. `SQL_CLASSES`: kapanıştaki her OID'nin relkind/RLS bilgisi
4. `SQL_INHERITS` / `SQL_FK`: kanıt ve kenar listeleri (kapanış içi)
5. `SQL_TRIGGERS`: `NOT tgisinternal AND tgenabled='O'` + `pg_proc` fonksiyon adı
6. `SQL_RULES`: `rulename <> '_RETURN'`
7. `SQL_SHADOWED`: search_path şemalarında `nspname <> 'pg_catalog'` aynı ad
   overload'ları
8. `SQL_SECDEF`: `prosecdef=true` rutinler
Bağlantı oturumu `SET statement_timeout` ile bütçeyi uygular
(:1188–:1196).

## 4. axis-contract varyantları ve bump gerekçesi

Eklendi (`crates/axis-contract/src/effects.rs`, YALNIZ ekleme, `#[serde(other)]
Unrecognized`'den ÖNCE — serde catch-all'in son varyant olması serde
gerekliliği; tüm mevcut varyantların adları, göreli sırası ve snake_case
temsilileri bayt-bayt aynı):
- `UnknownReason::RewriteRule`
- `UnknownReason::RoutineShadowing`

Önerilen ama EKLENMEYENLER (çözücü bunları üretmiyor; gereksiz yüzey
açılmadı): `TargetKind::Database` (extractor DROP DATABASE'i Schema'ya
katlıyor — pg_effects.rs:463, 8B-1c girdisi), `RLS`/`SECURITY DEFINER`
reason'ları (görev: karar etkisi yok, kanıt notu yeterli), `GucNotAllowed`
(GUC akışı üretim sınıflandırıcısında zaten block'lanıyor; gölge IR
Üretmiyor).

MySQL üretmez: bu iki varyant yalnız `src/gate/pg_catalog.rs`'te
inşa ediliyor; `crates/protocol-mysql`'de hiçbir referans yok (grep kanıtı
rapor eki). Kanıt — bayt-bayt değişmedi: `decisions.jsonl` sha256
`b2dc67db…673b` (önce=sonra), `audit_serde_fixture` 3/3, `audit_historical`
3/3, MySQL golden/canonical dosyaları `git diff origin/main -- tests/
crates/protocol-mysql policies/` içinde HİÇ görünmüyor
(`protected-constants-and-hashes.txt`).

**Bump gerekmez.** Kural (`crates/axis-policy/src/effective_policy.rs:10-12`):
"Yalnız bir adapter'ın ürettiği ekleyici varyant, diğer protokollerin
serileştirmesi değişmişse protokol-özele ait" ve `:13-14`: "paylaşılan
değer-yolları korunduğu sürece bump yapma". Burada: PG üretim karar yolu
değişmedi (çözücü üretimden çağrılmıyor), MySQL wire'i ve ortak serde akışı
değişmedi, `decision_floor` semantiği aynı kaldı; yeni varyantlar hiçbir
mevcut girdiyi farklı serileştirmiyor. Bu yüzden ortak
`axis-decision-engine/1`, `IR_VERSION/2`, `PG_IR_VERSION/0` ve
PG `protocol-pg-invariants/3` / MySQL `…/10` sabitlerinin hiçbiri
dokunmadı — kesme (8B-1c) PG karar yoluna bağlandığında PG invariant
bump'ı 8B-1c'nin işi olarak raporlandı.

## 5. Canlı fixture ve harness sonuçları

Ortam: geçici PostgreSQL **18.7** cluster, initdb/pg_ctl, yalnız Unix socket
(`listen_addresses=''`), trust auth (test-yerel; repoya kimlik bilgisi
yazılmadı). Kurulum betiği `evidence-8b1b/pg-live.sh`; şema
`evidence-8b1b/fixture-schema.sql` (düzenlenen fixture reload sonrası
`pg-fixture-load.log` exit 0). Katalog hesabı `axis_catalog`: yalnız CONNECT
grant'i — kullanıcı verisine erişimi RED ile kanıtlandı
(`pg-fixture-verify.txt`: `ERROR: permission denied for table accounts`).
Fixture: accounts(r), v_accounts(v), mv_accounts(m), audit_log(trigger
trg_audit→audit_fn), rule_target(rule r_ins DO INSTEAD), order_head→
order_line→order_note (c/c geçişli), restrict_parent→child (r/a),
setnull_parent→child (n/a), part_parent(p)+part_q1/q2, inherit_parent/child,
rls_table (RLS+FORCE), `public.lower(varchar)` gölge fonksiyonu,
`purge_accounts()` SECURITY DEFINER.

**Canlı harness** (`shadow-live-run-2-final.txt`, 446 satır = 8B-1a'nın 434
satırı + 12 yeni cat-vakası):

| Sınıf | Sayı |
|---|---|
| ir_missing | **0** |
| catalog_resolved | 62 |
| equal | 195 |
| ir_stricter | 35 |
| ir_looser | 154 |
| catalog_unavailable | 0 |
| Toplam cleared Unknown | VR=149, TriggerDependency=117, DependencyClosure=146 |

**ir_stricter (35)** — tam liste `looser-stricter-rows.md`:
- 30 satır 8B-1a'da da sıkıydı (katalog yeni bir şey eklemedi);
- **5 satır katalogdan YENİ sıkılaştı** (Allow→RequireApproval), dördünün
  kökü şemasal gölgelenme: `fn:quoted` (`SELECT "lower"('X')`),
  `fnnative:1` (aile sorgusu içindeki nitelenmemiş `lower`), `fixture:068`,
  `fixture:093`, `cat:shadowed_lower`. Bunlar 8B-1c'de uygulama kırma
  adayıdır ve 8B-0'ın canlı kanıtladığı riskin tam beklenen yönünde
  sıkılaştırmadır.

**ir_looser (154)** — her satır `looser-stricter-rows.md` tablolarında
tek tek açıklandı. Desen dağılımı (legacy, floor-no-cat, floor-cat):
- (Block, RequireApproval, Allow) ×64 ve (Block, RequireApproval,
  RequireApproval) ×49, (Block, Allow, Allow) ×2: legacy karar POLİTİKA
  katmanının hard-deny/risk kuralıdır (DELETE-without-WHERE, payments,
  scope eksikliği, DDL). `decision_floor` politika değil, "etki çıkarımı
  tamamlandı" sertifikasıdır; 8B-1c'de "ikisinin sıkısı" kuralı bu
  Block'ları aynen korur.
- (RequireApproval, RequireApproval, Allow) ×16: approval yalnız
  katalog-Unknown'larından geliyordu; katalog düz tablo + kapanış
  kanıtladı — 8B-1b'nin amaçladığı gevşeme tam olarak budur; politika
  onay kuralları bağımsız çalışmaya devam eder.
- (RequireApproval, Allow, Allow) ×20: katalog ilgisiz (floor zaten
  Allow'du); salt floor-vs-politika karşılaştırma deseni.
- (ERR, …) ×3: legacy sınıflandırıcı reddetti (fail-closed), IR+katalog
  etkileri tam biliyor; kesmede legacy red yine kazanır.
Katalogun GEVŞEKTİĞİ satır sayısı 82 (bilinen-Unknown temizliği);
tehlikeli etki çifti KAYBOLDUĞU tek satır yok; **CANLI AÇIK = 0**.

**Fixture vakaları** (`cat:*` satırları, ham çıktı aynı dosyada):
view'a okuma → VR+DC kalır, legacy Allow iken taban RequireApproval —
ir_stricter listesinde; trigger'lı tabloya yazma → `TriggerDependency` kalır
+ `fn=audit_fn` kanıtı; rule'lu tabloya yazma → `RewriteRule` (Approval);
FK cascade DELETE → head+line+note üç Write çifti, floor Allow; SET NULL
DELETE → parent+child Write; RESTRICT → çocuk eklenmez; partitioned UPDATE →
parent+q1+q2 Write; inherit DELETE → parent+child Write; RLS okuma → Allow +
kanıt notu (karar etkisi yok); gölgelenmiş `lower('x'::varchar)` →
`RoutineShadowing`; nitelenmiş `pg_catalog.lower` → gölgelenme yok
class=equal, Allow korundu; `purge_accounts()` → `security_definer public.purge_accounts`
kanıtı + StoredRoutineBody (Approval) — class=equal (taban zaten Approval).

## 6. Negatif kontroller (biri 3 ayrı #[ignore] test + tam korpus koşumu)

1. **Katalog bağlantısı kesik** (cluster gerçekten durduruldu,
   `negative-control-catalog-down.txt`): 446 satırlık tam koşumda 273
   katalog-bağımlı satırın hepsi `CatalogUnavailable`, **hiçbir Unknown
   silinmedi** (cleared=0), ir_missing=0, hiçbir taban ALLOW'a inmedi.
2. **Gölgeleme kapalı** (`negative_controls-2-3.txt`): aynı snapshot'ta
   `shadow_check=false` → `SELECT lower('x'::varchar)` satırının
   RoutineShadowing Unknown'ı kayboluyor (test bunu doğrulamayı assert
   ediyor; açıkken var, kapalıyken yok).
3. **FK kapanışı kapalı**: `DELETE FROM order_head` → çocuk Write çiftleri
   kaybolur, `DependencyClosureNotQueried` geri gelir (kapalı switch bilinçli
   kanıt boşluğu sayılır — pg_catalog.rs:841–:849). Birim test:
   `fk_closure_switch_off_breaks_cascade_pairs`.

## 7. Testler ve koşumlar (ham)

| Koşum | Komut | Exit | Özet |
|---|---|---|---|
| workspace run-1 (İLK, ham) | `cargo test --locked --workspace --no-fail-fast` | **101** | passed=905 failed=1 — `protocol-mysql g1_downstream_strip_preferred_sends_no_sslrequest`: testin `python` alt süreci AppImage `PYTHONHOME/PYTHONPATH` sızıntısıyla başlamıyor (`ModuleNotFoundError: encodings`). **Ortamsal**, 8B-1a run-1 ile aynı; kodla ilgisiz. Kırmızı silinmedi: `workspace-test-run-1.txt` |
| workspace run-2 | aynı + `env -u PYTHONHOME -u PYTHONPATH` + venv PATH | **0** | passed=906 failed=0 ignored=100, 67 hedef. `workspace-test-run-2.txt` |
| resolver birim | `cargo test --lib gate::pg_catalog` | 0 | 25/25 (sahte snapshot; bağlantısız) |
| 8B-1a harness yeniden | `cargo test --test pg_effects_shadow` (canlı olmayan) | 0 | 1 passed (434 satır, ir_missing=0 assert) |
| canlı harness | `-- --ignored pg_effects_shadow_harness_with_live_catalog` | 0 | §5 tablosu; `shadow-live-run-1.txt` + `shadow-live-run-2-final.txt` |
| negatif kontroller | `-- --ignored negative_control` ×2 + catalog-down | 0 | §6 |
| fmt | `cargo fmt --all -- --check` | 0 | `fmt-check.txt` |
| clippy (CI bayrakları) | `cargo clippy --locked --workspace -- -D warnings` | 0 | `clippy.txt` |
| postgres-drivers (yerel) | `python -m pytest tests/integration/test_pgwire_real_drivers.py -k 'not jdbc and not prisma' -q` (venv, docker) | 0 | **24 passed, 21 deselected**, 12.85s. `postgres-drivers.txt` |
| golden / serde / audit | koşu-2 içinde + ayrı `golden_decision_corpus` 7/7 | 0 | aşağıda hash beyanı |

CI koşumu: PG yok → canlı testler `#[ignore]` + dosyada yazılı gerekçe; CI
tanımlarına dokunulmadı.

## 8. Sürüm ve kimlik beyanı (değişmedi)

| Sabit | Değer | Durum |
|---|---|---|
| `AXIS_PG_INVARIANT_VERSION` | `protocol-pg-invariants/3` | değişmedi |
| `PG_IR_VERSION` | `0` | değişmedi |
| `axis_contract::IR_VERSION` | `2` | değişmedi |
| `AXIS_DECISION_ENGINE_VERSION` | `axis-decision-engine/1` | değişmedi |
| `AXIS_MYSQL_INVARIANT_VERSION` | `protocol-mysql-invariants/10` | değişmedi |

Effective id'ler (`identity-before.txt` / `identity-after.txt`,
`protected-constants-and-hashes.txt`):
- `"bundle"` girdisi: `pg_before b6c39c77…`, `pg_after b99e86ac…2270d` —
  önce = sonra (8B-1a ile aynı).
- Gerçek aktif baseline bundle (`b9040611…`): PG effective id
  `ded817ca9d6cb86e1e0e6c1646107e8e3ece4f0e01721bbc9b81b5784e069b0f` —
  sabitler ve bundle değişmediği için değişmez; kimlik testi her iki
  koşulda da aynı değerleri üretti (phase5a3_identity exit 0 ×2).

Golden/fixture hash'leri:
- PG golden 50, 8A kanonik yöntemi: önce VE sonra
  `f3002a84d4258f0e466149a9bae9c902aa8d08c7aaa7256eacaffc9b41ee05b9`,
  count=50 (`golden-canonical-hashes.json`).
- `decisions.jsonl`: `b2dc67db64e8e62610ab596f37e761d79687af34f2acf4fcd4ccb975f379673b` (dokunulmadı).
- `git diff --stat origin/main -- tests/ crates/protocol-mysql policies/`:
  yalnız `tests/pg_effects_shadow.rs +403` (gölge test dosyası; fixture
  JSON'ları ve MySQL kodu boş diff) — `protected-constants-and-hashes.txt`.

## 9. CANLI AÇIK / FINDING / NOT VERIFIED

- **CANLI AÇIK: 0 satır** (446 satırda; 8B-1a probe'u + katalog katmanı
  birlikte). Yeni bypass yok.
- **FINDING-1**: `pg_effects.rs:596–:600` nitelenmemiş ilişkileri sabit
  `schema="public"` varsayımına bağlıyor (yorumda "Known search_path
  assumption"). Çözümleyici de aynı adı sorguluyor; gerçek oturum
  search_path'i farklıysa (ör. `$user` önce) yanlış şemayı çözer. Gölge
  modda zararsız; **8B-1c kesmesinden önce extractor+resolver search_path
  senkronu zorunlu**.
- **FINDING-2**: `DROP DATABASE` (remove_type 10) hâlâ `TargetKind::Schema`
  (pg_effects.rs:463–464) ve `TargetKind::Database` eklenmedi; görev
  önerisiydi ama çözücü üretmiyor — 8B-1c'ye bırakıldı.
- **NOT VERIFIED-1**: `pg_temp` şemasındaki gölge fonksiyonlar — katalog
  hesabı başka oturumun temp şemasını göremez; SQL_SHADOWED bunu
  kapsayamaz. Canlı cluster'da test edilmedi.
- **NOT VERIFIED-2**: Foreign table (`relkind='f'`) canlı vakası fixture'da
  yok (fdw kurulumu gerekirdi); yalnız birim testle (sahte snapshot)
  doğrulandı: `foreign_table_and_missing_relations_keep_unknown`.
- **NOT VERIFIED-3**: Breaker'ın canlı cluster'a karşı HalfOpen davranışı
  (cooldown sonrası `SELECT 1` probe) yalnız sahte-istemci birim testiyle
  doğrulandı; gerçek socket'te zamanlamalı koşum yapılmadı.
- **NOT VERIFIED-4**: `tgenenabled='R'` (replika tetikleri) sayılmıyor
  ('O' filtresi) — replika oturumlarında tetik ateşlenebilir; gölge
  harness'ta REPLICA_IDENTITY trigger ile denenmedi.

## 10. 8B-1c'ye girdiler

1. View/matview gövdelerinin açılması (VR burada bilinçli korundu;
   `v_accounts` ve `mv_accounts` vakaları hazır).
2. DDL hedeflerinin bağımlılık kapanışı (DROP/TRUNCATE/ALTER DC'si
   korundu; `has_ddl` kapısı pg_catalog.rs:908).
3. 35 ir_stricter satırın (özellikle 5 gölgeleme kaynaklı) uygulama
   etkisi analizi; kural "ikisinin sıkısı" olacağı için legacy Block/
   Approval'lar korunur — ama 5 yeni sıkı satır Allow→Approval akışı
   kırabilir, karar Selman'ın.
4. search_path senkronu (FINDING-1) ve `TargetKind::Database` (FINDING-2).
5. Üretim bağlama noktası: resolver'ın pgwire session akışına takılması,
   katalog hesabı provisioning'i ve breaker konfigürasyonun exposure'ı.
6. `tgenabled='R'` ve `pg_temp` gölgeleme sınırlarının karara bağlanması
   (NOT VERIFIED-1/4).
7. Read-TTL'in production semantics'i: shadow'da cached snapshot
   yalnız okuma-Unknown temizliğinde kullanılıyor; üretimde O8-FRESH
   reads-bypass'ı (MySQL kararı, catalog_effects.rs:75–76) tartışılmalı.

## Kanıt dizini özeti (`docs/technical/phase8/evidence-8b1b/`)

`fixture-schema.sql`, `pg-live.sh`, `pg-initdb.log`, `pg-start.log`,
`pg-server.log`, `pg-createdb.log`, `pg-fixture-load.log`,
`pg-fixture-verify.txt`, `golden-before-raw.txt`, `golden-after-raw.txt`,
`golden-canonical-hashes.json`, `identity-before.txt`, `identity-after.txt`,
`protected-constants-and-hashes.txt`, `shadow-live-run-1.txt`,
`shadow-live-run-2-final.txt`, `catalog-classes-analysis.txt`,
`looser-stricter-rows.md`, `negative-control-catalog-down.txt`,
`negative-controls-2-3.txt`, `workspace-test-run-1.txt`,
`workspace-test-run-2.txt`, `postgres-drivers.txt`, `fmt-check.txt`,
`clippy.txt`.
