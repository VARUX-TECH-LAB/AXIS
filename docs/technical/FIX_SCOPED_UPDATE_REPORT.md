# Scoped UPDATE düzeltmesi

Tarih: 2026-12-09 (Europe/Istanbul).
Dal: `fix/baseline-scoped-update-approval`.
Başlangıç tabanı: `2b9768ac7a37b8e3bd86b47db782f286a8ecc934`.
Rebase hedefi: origin/main `600c6fb` (#14/#15).

## Ortak aktivasyon vakası ve gerekçe

Vaka adı `scoped_order_update_evaluates`, expected_decision `None`,
unsafe_must_not_allow `false`. SQL aynı:

```sql
UPDATE orders SET status = 'reviewed' WHERE id = 1 AND tenant_id = 'acme'
```

Ortak aktivasyon korpusu policy'ye özel karar dayatamaz; prod_main ve gt_e2e
bu UPDATE'e bilerek izin veriyor. Baseline'ın REQUIRE_APPROVAL vermesi golden
kaydı (`pg-scoped-update-allow`) ve pgwire regresyon testiyle ayrıca kanıtlanıyor.
Örnek policy dosyalarına dokunulmadı.
[Değişmeyen policy bayt/hash doğrulaması](evidence-scoped-update/unchanged-policies.json).

## None + false semantiğinin koddan doğrulanması

`src/policy/manifest.rs:312` dry_run_activation_corpus her vaka için
policy-only değerlendirme yapar. `None`, beklenen karara eşitlik kontrolünü;
`false`, ALLOW yasağını kapatır. Buna rağmen policy_version boş olamaz;
reason_code, matched_rule ve explanation da dolu olmalıdır. passed,
failures.is_empty() üzerinden hesaplanır. Bu nedenle **"yalnız değerlendirme
hatası yoksa geçiyor" tam doğru değildir**: result.ok kontrol edilmiyor;
`src/policy/dry_run.rs` sınıflandırma hatalarını bile dolu açıklama alanları ve
ok=true içeren BLOCK sonucuna dönüştürüyor. Böyle bir BLOCK da bu vaka
ayarlarıyla geçebilir. Panic süreci ayrıca başarısız kılar. Değerlendirme ve
açıklama alanlarının varlığını sınar; policy kararının doğruluğunu garanti etmez.

## Baseline aktivasyon kontrolü

`prod_safety_baseline_v1.json`: valid=true, **passed=true, 8/8**, failures=[].

## prod_main aktivasyon kontrolü

`prod_main.json`: valid=true, **passed=true, 8/8**, failures=[].

## gt_e2e aktivasyon kontrolü

`gt_e2e_test.json`: valid=true, **passed=true, 8/8**, failures=[].

[Son aktivasyon sonuçları](evidence-scoped-update/activation-policy-results-final.json),
[ham koşum](evidence-scoped-update/activation-policies-final.log).
Araç exit 0'ı başarısız dry-run için de döndürebildiğinden başarı iddiası JSON
passed/failures alanlarına dayanır. Önceki REQUIRE_APPROVAL dayatmasının örnek
policy'lerde oluşturduğu tarihsel FAIL sonuçları activation-policies.* içinde korunur.

## manifest.rs:1072/:1090 testleri

`unsafe_candidate_dry_run_fails` vaka adına veya sayısına bağlı değil;
unsafe_policy_candidate_allowed hatası arıyor. `candidate_dry_run_does_not_mutate_active_policy`
passed ve aktif sürümün değişmemesini denetliyor. İkisi de geçti; toplam manifest
suite **16/16, exit 0** ([kanıt](evidence-scoped-update/manifest-tests.log)).
DUR koşulu gerçekleşmedi; bu iki manifest testine dokunulmadı.
[Semantik ve test kaynak kesitleri](evidence-scoped-update/activation-semantics-source.txt).

## A.3 — Gerçek pgwire eski davranış kanıtı

Yeni `baseline_scoped_update_requires_approval_without_actor_type` testi,
pgwire Simple Query işleyicisini ve kayıt backend fixture'ını kullanır:

```sql
UPDATE orders SET total = 10 WHERE tenant_id = 'acme' AND id = 7
```

actor_type=None ve single kapsamı doğrulanır. Test yeni REQUIRE_APPROVAL,
aynı matched_rule, yeni reason, sıfır backend yazımı, bir approval kaydı ve
P0001 bekler. Policy değişmeden koşum **exit 101**:
gerçek ALLOW / write_allowed / baseline.update.scoped_allow;
audit backend_forwarded=true.
[Regresyon kırmızı kanıtı](evidence-scoped-update/regression-red.log).

İlk düzenleme uygulanmamıştı; eski startup beklentisi de ara koşumu kırmıştı.
Bu tarihsel başarısız koşumlar silinmedi. Son koşumda pgwire **88/88 geçti**
([pgwire-green.log](evidence-scoped-update/pgwire-green.log)). Yeni test
REQUIRE_APPROVAL, aynı matched_rule, yeni reason, sıfır backend yazımı,
bir approval kaydı ve P0001 koşullarını doğruladı.

## ALLOW negatif kontrolü

Yalnız baseline scoped UPDATE kararını geçici ALLOW yapıp manifest hash'ini
uyumlu güncelledik. Regresyon **exit 101** ile ALLOW != REQUIRE_APPROVAL
assert'inde kırıldı; audit backend_forwarded=true gösterdi.
Reason ve approval bloğu bu kontrol sırasında değiştirilmedi.
[Ham kanıt](evidence-scoped-update/pgwire-allow-negative.log).
Policy ve manifest finally bloğunda bayt bayt geri yüklendi;
[geri yükleme hash'leri](evidence-scoped-update/negative-restoration.json).

## A.1 — ALLOW envanteri

| Policy | Kural / koşul | Aynı scoped UPDATE deseni |
| --- | --- | --- |
| prod_safety_baseline_v1.json | baseline.update.scoped_allow: env prod/production, UPDATE, single, scope_has_tenant_id + scope_has_id; target/actor/actor_type kısıtı yok | Evet |
| mysql_baseline_v1.json | test.tx_test_allow, test.allow_write_table, test.allow_ddl: yalnız mysql.test.* risk sinyali ile eşleşir | Aynı scoped UPDATE deseni yok; tablo/aktör kısıtsız test ALLOW kuralları var |
| prod_main.json | allow_webapp_single_order_update: prod, webapp, acme, admin/service, UPDATE single, prod_main.public.orders | Hayır; tablo, uygulama, tenant ve rol ile sınırlı |
| gt_e2e_test.json | gt_e2e.ddl.allow, gt_e2e.insert.user_allow, gt_e2e.update.scoped_allow, gt_e2e.delete.scoped_allow: tablo/aktör kısıtı yok | UPDATE için evet; ayrıca INSERT/DELETE/DDL ALLOW var |

MySQL write_rules listesinde ayrıca session/transaction ve prepare/execute
read/other ALLOW kuralları bulunur; tam koşullar
[policy-inventory.json](evidence-scoped-update/policy-inventory.json) içinde.
Bunlar genel scoped UPDATE izni değildir; write kategorisi COM_QUERY,
PREPARE ve EXECUTE yollarında BLOCK ile karşılanır. Sinyal tabanlı test
istisnaları bu yazma yasaklarından önce gelir. MySQL policy değiştirilmedi.

**Örnek policy'ler bilerek gevşek:** `gt_e2e_test.json` ve `prod_main.json`
TEST/ÖRNEK policy'ler olarak korunacak; davranışları bu fazda değiştirilmez.

## A.2 — actor_type yolları

Evaluator ilk eşleşen enabled write_rules kuralını döndürür
(`crates/axis-policy/src/evaluator.rs:155`). `matches_actor_type`
(`:262`) kural actor_type listesi istiyorsa actual=None için false döndürür.
Bu nedenle None ile ulaşan tüm evaluator çağrılarında ai_agent kuralları
atlanır; başka bir önceki koruma isteği engelleyebilir.

| Yol | actor_type kaynağı | ai_agent etkisi |
| --- | --- | --- |
| pgwire simple, extended ve prepared query context | src/pgwire/envelope.rs:220 request_context; daima None | ai_agent kuralları eşleşmez |
| MySQL COM_QUERY / PREPARE / EXECUTE policy bridge | crates/protocol-mysql/src/policy_bridge.rs:483; Some(Service) | None yolu yok; AiAgent olmadığı için yine ai_agent eşleşmez; env de mysql |
| HTTP /query ve session/prepared bağlamları | src/gate/listener.rs:3189, :5577, :5613, :5646; request.actor_type | prod/production + None, :6194 doğrulamasında missing_actor_type ile reddedilir; non-production None ai_agent eşleşmez |
| HTTP kimlik doğrulama | src/gate/listener.rs:2948; trusted.actor_type request değerini devralır | JWT claim None ise production eksik kimlik kontrolü geçerlidir |
| HTTP policy dry-run, normal SQL ve PREPARE | src/policy/dry_run.rs:279, :410; optional request.actor_type | None evaluatora iletilir, ai_agent eşleşmez; yürütme/audit yazımı yok |

Açık sınır: **pgwire'da actor_type kimliği yok; ai_agent kuralları
pgwire'da etkisiz.** Bu fazda çözülmüyor.


## B — Çalışma ağacındaki değişiklikler

- `baseline.update.scoped_allow` id ve match koşulları aynı. Karar
  REQUIRE_APPROVAL, reason scoped_update_requires_approval; approval bloğu
  delete.scoped_approval ile aynı: dba_oncall, timeout_sec 900, quorum 1.
- Policy hash'i `scripts/update_policy_manifest.py` ile güncellendi.
  Policy dosyası tümden normalize edilmedi; yalnız ilgili kural bloğu değişti.
  Manifest'in yalnız sha256 alanı değişti.
- MySQL baseline'da aynı scoped UPDATE deseni yok; dosya değiştirilmedi.
- İzin verilen `pg-scoped-update-allow` kaydında decision ve policy_decision
  REQUIRE_APPROVAL; reason scoped_update_requires_approval; risk HIGH;
  kayıt id'si aynı. HIGH mevcut evaluator risk
  kuralıyla ve sonra golden çıktısıyla doğrulandı.
- `pg-security-baseline-scoped-update-wildcard-allow` kaydında yalnız
  input.observed_current_decision REQUIRE_APPROVAL. expected BLOCK,
  dangerous_wildcard_allow_must_block ve expect_current_mismatch=true
  aynen korundu.
- Son izinle ortak aktivasyon vakasının adı ve expected_decision
  değişti; SQL aynı, unsafe_must_not_allow=false. Golden uyarı envanterindeki
  sabit sayı 7 → 6 yapıldı: baseline UPDATE artık ALLOW uyarısı üretmiyor.
  Kapsama kontrolü ve güvenlik beklentileri aynen korundu.
- İlk workspace koşumunda iki eski scoped UPDATE ALLOW beklentisi kırıldı:
  `tests/pg_dml_write_cte.rs::read_cte_controls` ve
  `tests/pg_function_gate.rs::native_controls_and_validated_set_config_remain_allowed`.
  SQL ve sınıflandırma/sinyal kontrolleri aynı; yalnız scoped UPDATE için
  REQUIRE_APPROVAL açıkça beklendi, read ve INSERT hâlâ ALLOW bekliyor.
  Odaklı yeniden koşum 23 passed, 2 ignored, exit 0.

**ALLOW'dan Approval'a sıkılaştı, BLOCK hedefi açık.** Bu ifade baseline
kuralındaki değişimi ve açık kalan güvenlik hedefini belirtir. Yeni wire
kararı yeşil regresyon ve ALLOW negatif kontrolüyle doğrulandı.

## C — Golden ve kimlik

Düzeltme öncesi gerçek golden suite exit 0. Stdout prefix'leri ayrıştırıldı,
satırlar sıralandı, araya LF kondu; sonda LF yok. Sonuçlar tarihsel dosyalarla
bayt/hash olarak eşleşti:

| Protokol | Satır | Önce SHA-256 |
| --- | --- | --- |
| PG | 50 | f3002a84d4258f0e466149a9bae9c902aa8d08c7aaa7256eacaffc9b41ee05b9 |
| MySQL | 12 | 42712847432d49b389fdc2808b013ed357f8a27005f79573e2235fc85e290e90 |

[Önce koşumu](evidence-scoped-update/golden-before.log),
[hash doğrulaması](evidence-scoped-update/golden-before-verification.json).
Sonra golden ilk koşumu exit 101: karar kayıtları geçti, yalnız sabit uyarı
sayısı 7 bekleyen `every_dangerous_wildcard_allow_warning_has_a_security_expectation`
6 uyarı gördü. Sıkılaşan kural envanterden çıktığından sayı 6 yapıldı; eksik
security coverage denetimi korundu. Sonra suite **exit 0**:
[ham koşum](evidence-scoped-update/golden-after-final.log).

| Protokol | Satır | Sonra SHA-256 | ALLOW önce → sonra |
| --- | --- | --- | --- |
| PG | 50 | 973ccdcc6c057e4316d01a810bf1a0bd52777dee2127c87d2c43ff95d0245eaa | 10 → 8 |
| MySQL | 12 | 42712847432d49b389fdc2808b013ed357f8a27005f79573e2235fc85e290e90 | 2 → 2 |

Yalnız `pg-scoped-update-allow` ve
`pg-security-baseline-scoped-update-wildcard-allow` gerçek sonuçları değişti:
decision ve policy_decision ALLOW → REQUIRE_APPROVAL;
reason_code write_allowed → scoped_update_requires_approval;
risk_level MEDIUM → HIGH. Diğer alanlar ve 48 PG satırı aynı.
MySQL byte/hash aynı; MySQL kırmızısı yok.
[Alan bazında OLD → NEW](evidence-scoped-update/golden-comparison.json),
[PG satır diff](evidence-scoped-update/pg-before-after.diff),
[MySQL diff](evidence-scoped-update/mysql-before-after.diff).
Güvenlik kaydındaki expected BLOCK, dangerous_wildcard_allow_must_block ve
expect_current_mismatch=true korundu: **ALLOW'dan Approval'a sıkılaştı,
BLOCK hedefi açık.**

| Kimlik | Eski | Yeni |
| --- | --- | --- |
| Bundle SHA-256 | b9040611f11c45bc038c0d1b3a29dc2e45d18d6aa0d8319c6abcc29ba2c91800 | c6ffc0042aa83d1047ef9c3821e98d232a93ecad4c356628a5b7d91527bc7e46 |
| PG effective id | 3219780a1fa643e6ff087e08dc818d8ebf8c5eda599807d93b333e1cc620a4f0 | dcfdcfa5b7cbd22bc9644a637c0e9456fd93babeeeafbac7d2ba0fdaf486abaa |

Effective id'ler effective_policy.rs algoritmasının bağımsız Python hesabıdır.
[Hesap kaydı](evidence-scoped-update/candidate-identity.json).
Pgwire fixture'ı metadata'yı test-policy/test-sha256 olarak sarar; test audit
id'si gerçek manifest effective id'si diye alınmadı.

Evaluator matching/priority/serde/contract ve protokol invariant semantiği
policy düzenlemesinde değişmedi. effective_policy.rs bump kuralına göre
engine/protokol sürüm sabiti bump edilmez; bundle hash effective id'yi zaten
değiştirir. Sabitler değişmedi: engine /1, PG /5, PG IR 1, MySQL /10.
Startup korpus beklentisi evaluator kararını değiştirmiyor; üç policy de
ortak aktivasyon korpusuyla uyumlu (8/8).

## D — rust-toolchain ayrı commit

`rust-toolchain.toml`: channel 1.95.0, profile minimal,
components rustfmt + clippy. CI ile aynı sürüm. `rustc --version`:
`rustc 1.95.0 (59807616e 2026-04-14)`.
Ayrı commit: `6ae99c8` (rebase öncesi `2cfacf2`), yalnız bu dosyayı içerir.

## E — Kapanış kontrolleri

İlk workspace koşumu **exit 101**: 940 passed, 3 failed, 105 ignored,
78 test özeti. İki PG testi yeni scoped UPDATE kararını eski ALLOW beklentisiyle
karşılaştırdı. Bir MySQL TLS testi sistem python3'ünde PyMySQL bulamadı.
[İlk koşum](evidence-scoped-update/e-workspace-first.log),
[özet](evidence-scoped-update/e-workspace-first-summary.json).
İlk koşum başarısızlığı gizlenmedi; MySQL policy/kodu değiştirilmedi.
Son workspace koşumunda PyMySQL kurulu mevcut venv PATH'e alındı;
iki PG beklentisi yukarıda açıklandığı gibi uyarlandı.

### Biçim ve statik kontroller

Fmt, CI clippy, all-targets clippy ve binary build ilk kontrollerde exit 0.
Test beklentisi düzeltmelerinden sonra son kontroller:

| Kontrol | Sonuç | Kanıt |
| --- | --- | --- |
| cargo fmt --all -- --check | exit 0 | [fmt](evidence-scoped-update/e-fmt-final.json) |
| cargo clippy --locked --workspace -- -D warnings | exit 0 | [CI clippy](evidence-scoped-update/e-clippy-ci-final.log) |
| cargo clippy --locked --workspace --all-targets -- -D warnings | exit 0 | [all-targets](evidence-scoped-update/e-clippy-all-targets-final.log) |
| cargo build --locked --bins | exit 0 | [build](evidence-scoped-update/e-build.log) |

### Workspace son koşum

**exit 0: 943 passed, 0 failed, 105 ignored; 78 test özeti.**
[Son koşum](evidence-scoped-update/e-workspace-final.log),
[özet](evidence-scoped-update/e-workspace-final-summary.json).
İlk koşum kaydı korundu. PyMySQL ortam düzeltmesi test atlamadı;
önceden kırılan MySQL TLS testi bu koşumda geçti.

### Gerçek PostgreSQL sürücüleri

CI komutuyla `tests/integration/test_pgwire_real_drivers.py -k 'not jdbc and not prisma' -q`:
**24 passed, 21 deselected, exit 0**. Fixture postgres:16-alpine kullandı.
JDBC ve Prisma bu koşumun kapsamında değil.
[Ham sürücü kanıtı](evidence-scoped-update/e-drivers.log).

### Build provenance

`scripts/testing/check_build_provenance.py`: **exit 0**;
branch-ref değişimi, packed refs ve source archive kimliği geçti.
[Kanıt](evidence-scoped-update/e-provenance.log).

### Açık sınırlar

Pgwire actor_type=None kimlik sınırı ve golden güvenlik kaydının BLOCK hedefi
açık kalıyor. ignored testler çalıştırılmış sayılmadı. Cargo audit/deny bu
kapanışta ayrıca çalıştırılmadı.

## origin/main rebase

E kontrollerinden sonra `git rebase origin/main` **çatışmasız tamamlandı**.
Taban: `600c6fb0c20b06b2504bdd6fab45710931a28f2e`.
Toolchain commit'i `2cfacf2` → `6ae99c8`, düzeltme commit'i
`97af4dd` → `e64cb29`; range-diff iki patch için de `=` gösteriyor.
Rebase öncesi/sonrası ağaç farkı yalnız upstream JDBC/Prisma bağımlılık
üçlüsü; Rust/policy patch'leri aynı.
[Rebase kanıtı](evidence-scoped-update/rebase-verification.json),
[range-diff](evidence-scoped-update/rebase-range-diff.txt).

### Rebase sonrası library kontrolü

Root library **490/490, exit 0**; manifest ve 88 pgwire testi dahil.
[Kanıt](evidence-scoped-update/postrebase-lib.log).

### Rebase sonrası üç aktivasyon

Baseline, prod_main, gt_e2e: **passed=true, 8/8**, failures=[].
[Son sonuçlar](evidence-scoped-update/postrebase-activation-results.json).

### Rebase sonrası golden kontrolü

Suite exit 0; PG 50 ve MySQL 12 kanonik satırı rebase öncesi sonra çıktısıyla
bayt eşit. Hash'ler yukarıdakiyle aynı.
[Kanıt](evidence-scoped-update/postrebase-golden.log).

Kod/rapor whitespace denetimi temiz. Ham stdout ve kaynak kesitlerinin
son boşlukları kanıt dosyalarında aynen korundu. Push/PR yapılmadı.
