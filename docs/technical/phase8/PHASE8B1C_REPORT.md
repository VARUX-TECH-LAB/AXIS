# Faz 8B-1c — PG kararlarının IR’ye kesilmesi

**DURULDU / TAMAMLANMADI. Üretime hazır sürüm değildir.**
F golden kontrolünde izin verilen değişiklikler dışında dört sıkılaşma çıktı.
İstek gereği golden beklentileri değiştirilmedi ve G sürüm/kimlik adımına geçilmedi.
Son workspace testi de yeşil değildir; tüm sonuçlar §10’da görünür.

Depo: `~/Masaüstü/AXİS.OSS/release-work/AXIS-public`.
Taban: `origin/main @ 3a97575c9bcefedaf457b95c54475cca80b8da0f`.
Dal: `faz8/pg-ir-cutover`. Push yok, PR yok.
Yeni commit’lerin author ve committer’ı Selman Vural <vuralselman00@gmail.com>;
Co-Authored-By veya ajan kimliği yok.

| Adım | Commit / durum |
|---|---|
| A katalog düzeltmeleri | `3a6d609` |
| B çıkarıcı düzeltmeleri | `76a3443` |
| C oturum search_path resolver API + contract’a yalnız ekleme | `21eebed` |
| D tek köprü ve 10 istek yolunun kesilmesi | `b022154`; 2 ek dry-run noktası açık |
| E config, başlatma kapısı, minimum yetki dokümanı | `7413248` |
| F nihai karar harness’i ve golden farklarını görünür kılan test | `54ba246`; golden beklentileri onaylanmadı |
| G sürüm/kimlik | Yapılmadı; F durma koşulu |

## §0 Koda başlamadan cevaplar

### §0.1 Policy değerlendirme noktaları

Taban kaynakta istek yürütme yolunda 10, dry-run yolunda 2 olmak üzere **12** doğrudan değerlendirme vardır. Aşağıdaki satırlar tabana aittir;
ilk 10 satır `PolicyEvaluator::new_active` konumudur (evaluate hemen altında;
batch için :805). Son iki satır `PolicyEvaluator::new` kullanır. **İlk, kod
öncesi envanter yalnız gate/pgwire taramasıyla 10 demişti ve dry-run noktalarını
kaçırmıştı; son kaynak kontrolünde bulunan iki nokta burada açıkça düzeltildi.**
Sınıflandırma hatasıyla verilen sentetik Block sonuçları evaluator çağrısı değildir.

| Dosya:satır | Mesaj/faz | RequestContext kaynağı |
|---|---|---|
| src/pgwire/session.rs:609 | Simple Query, tek SQL | :513 `build_envelope(query.sql, metadata, transaction_state, default_db)` → envelope.rs:70 `build_envelope_for_mode` → `analyze_sql` → `request_context` |
| src/pgwire/session.rs:784 | Simple Query, batch içindeki her statement (:805) | :788 `build_envelope_from_analysis(statement.sql, metadata, transaction_state, default_db, "simple", statement.analysis)` |
| src/pgwire/session.rs:1124 | SQL PREPARE/DEALLOCATE lifecycle, Simple Query | :1106 `build_envelope(query.sql, …)`; `prepared_statement` lifecycle bilgisi eklenir |
| src/pgwire/session.rs:1261 | SQL EXECUTE, Simple Query | :1233 `build_envelope_for_mode(prepared.inner_sql_template, …, "sql_prepared_execute")`; `attach_sql_prepared_policy_context` |
| src/pgwire/session.rs:1944 | Extended Bind, normal statement | :1923 `build_envelope_from_analysis(statement.sql_template, …, "extended", resolved.analysis)`; typed bind çözümlemesi ve `attach_extended_policy_context` |
| src/pgwire/session.rs:2233 | Extended Bind, SQL PREPARE/DEALLOCATE lifecycle | :2179 `build_envelope_for_mode(statement.sql_template, …, "extended")`; lifecycle prepared context eklenir |
| src/pgwire/session.rs:2352 | Extended Bind, SQL EXECUTE | :2324 `build_envelope_for_mode(prepared.inner_sql_template, …, "sql_prepared_execute")`; `attach_sql_prepared_policy_context` |
| src/gate/listener.rs:3188 | HTTP POST /query, normal SQL | :3162 doğrudan `RequestContext`; SQL alanları `analyze_sql` sonucundan, actor/app/tenant/role/host/session/params/trust alanları QueryRequest’ten |
| src/gate/listener.rs:4052 | HTTP SQL PREPARE | :4043 `context_from_analysis(request_id, request, env, inner_sql, analysis, prepared_context)`; iç SQL `analyze_sql` ile sınıflanır |
| src/gate/listener.rs:4230 | HTTP SQL EXECUTE | :4221 `context_from_analysis(…, record.original_sql, analysis, prepared_context)`; kayıtlı SQL tekrar `analyze_sql` ile sınıflanır |
| src/policy/dry_run.rs:222 | Policy dry-run, normal SQL (`dry_run_policy`, :100) | :197 doğrudan RequestContext; PolicyDryRunSqlRequest kimliği + `analyze_sql(request.sql)` alanları; evaluator.evaluate :223 |
| src/policy/dry_run.rs:337 | Policy dry-run, SQL PREPARE (`dry_run_prepare`, :270) | :313 doğrudan RequestContext; iç SQL analizi + Prepare/session bilgisi; evaluator.evaluate :338 |

Pgwire builder’ları metadata içindeki claimed user/client adresi/application_name,
AXIS session_id ve bağlı veritabanını kullanır; SQL hedefi/operasyon/riskleri
`SqlAnalysis`ten gelir (`src/pgwire/envelope.rs:224 request_context`).
Extended Parse (:1667) statement kaydeder ve upstream’e yollar; policy değerlendirmez.
Extended Execute (:2418) Bind’de izin almış portalı kontrol edip yollar;
yeniden değerlendirme yapmaz. Bu davranış değiştirilmeyecek: 8B-2 sınırıdır.

### §0.2 MySQL emsali ve PG karşılığı

`crates/protocol-mysql/src/policy_bridge.rs:157 evaluate_effects_referential`:
önce EffectSet taşıyan context oluşturur; her (target,effect) çifti için ayrı
policy target, kategori, query_type ve operation projekte eder. FK kaynaklı
Write hedeflerinde ana SQL operasyonuna ek olarak Update ve Delete de
policy’den geçer. Çift/operasyon sonuçları arasında en yüksek severity seçilir.
Sonuç `EffectSet::decision_floor()` altındaysa floor uygulanır. En son
`mysql_security_hard_deny` çalışır; policy ALLOW bu invariant’ı aşamaz.

PG karşılığı tek köprüde aynı sırayı izleyecek: PG effect projeksiyonu →
her hedef/operasyon için aktif policy → strictest → IR decision_floor →
mevcut PG hard-deny/invariant ve mevcut 8B-0 fonksiyon modülü. Eski yolun da
invariant sonrası nihai sonucu hesaplanacak; kesme sonucu tek noktada
`max_severity(eski_nihai, ir_nihai)` olacak. FK Write’larında Update ve Delete
ayrıca değerlendirilecek. Mevcut contract varyantlarının anlamı değiştirilmeyecek.

### §0.3 Canlı PG 18.7 search_path ParameterStatus

**Evet.** Geçici, Unix socket üzerinden çalışan PG 18.7 fixture’ında ham
startup paketinden itibaren frontend/backend protokolü doğrudan okundu.
Başlangıçta `S search_path="$user", public`, `SET search_path=pg_catalog,public`
sonrasında `S search_path=pg_catalog, public`, `RESET search_path` sonrasında
tekrar başlangıç değeri geldi. Her değişim CommandComplete’ten sonra,
ReadyForQuery’den önce bildirildi. SELECT version() sunucuyu PG 18.7 olarak
doğruladı. Yalnız SHOW çıktısından çıkarım yapılmadı.

Kanıt: [ham wire dökümü](evidence-8b1c/pg18-search-path-wire.txt),
[binary wire](evidence-8b1c/pg18-search-path-wire.bin),
[initdb](evidence-8b1c/pg-initdb.txt), [fixture yükleme](evidence-8b1c/pg-fixture-load.txt).
§C oturumdan alınan ParameterStatus’ü izleyecek; introspection hesabının
search_path’i veya config’teki sabit liste etkin oturum değeri kabul edilmeyecek.
`$user`, schema USAGE ve pg_temp çözümü ayrıca kanıt gerektirir; sırf metin
ParameterStatus alınması bu ayrıntıların kanıtı değildir.

## §1 A düzeltmeleri

A1: SQL_TRIGGERS artık `tgenabled <> 'D'` kullanır; O/A/R dahil,
yalnız DISABLED dışarıda. A2: FK ve inheritance kapanışı trigger/rule
kontrolünden önce hesaplanır; kontroller doğrudan hedefler ile kapanışın
birleşiminde çalışır. Kapanışta kanıt boşluğu varsa TriggerDependency silinmez.
A3: read inherit_closure her düğümde yalnız r/p kabul eder; foreign child
DependencyClosureNotQueried nedenini korur.

Canlı fixture testleri: önce 0 passed / 4 failed (exit 101), sonra
4 passed / 0 failed (exit 0). Katalog birim testleri 25 passed (exit 0).
A1 geri alınınca 1 failed (exit 101), yalnız A2 child kapsamı geri alınınca
2 failed (exit 101). Üretim düzeltmeleri geri yüklendi. Ham dosyalar §10’da.


## §2 B düzeltmeleri

B1: global CTE isim kümesi kaldırıldı. Her Select/Insert/Update/Delete düğümü
kendi WITH kapsamını açar ve çıkışta dış kapsamı geri yükler. Nonrecursive
CTE yalnız önceki kardeşlerini görür; recursive CTE’ler birbirlerini görür.
DML hedefi CTE adıyla aynı olsa da gerçek Write hedefi korunur.
B2: nitelenmemiş RangeVar, DROP isim parçaları ve setval ilişki hedefinde
schema=None; sabit public varsayımı kaldırıldı. Şema çözümü §C’ye ait.
B3: AlterDatabaseSetStmt/AlterRoleSetStmt içindeki doğrudan setstmt,
walk_variable_set ile mevcut GUC izin kontrolünden geçer. search_path için
SessionState ve mevcut UnsupportedSyntax(Block) üretilir; Allow tabanı yoktur.
Yeni contract varyantı veya mevcut varyant anlam değişikliği yapılmadı.

Yeni regresyonlar önce 0 passed / 6 failed (exit 101), sonra 6 passed (exit 0).
İlk mevcut birim test koşumunda 17 passed / 2 failed (exit 101): setval ve
DROP hedeflerinin kalan public varsayımları görüldü ve B2 kapsamında düzeltildi.
Son birim koşumu 19 passed (exit 0). Global CTE toplaması geri getirildiğinde
B1’in dört testi de kırmızı (exit 101); düzeltme geri yüklendi.


## §3 search_path tasarımı ve kanıtı

`CatalogResolver::resolve_for_session` gerçek backend ParameterStatus metni ve
bağlanan rolü alır. Introspection hesabının varsayılanı oturum değeri yerine
kullanılmaz. `$user` bağlı role açılır; örtük pg_catalog, açıkça konumlandırılmış
pg_catalog yoksa ilk sıraya eklenir. Liste SQL parser’ıyla çözümlenir; quoted
şemalar, boşluklar, kaçırılmış çift tırnaklar ve sıralama testlidir. Birden fazla
statement veya bozuk liste kanıt sayılmaz.

Katalog katmanı nitelenmemiş ada ait adayları bu yoldan getirir; ilk eşleşen
şema seçilir. Bağlanan rolün `has_schema_privilege(role, oid, 'USAGE')` sonucu
kullanılır. `hidden,public` örneğinde app’ın USAGE’i olmayan hidden atlanır.
Şema çözülmezse schema=None ve katalog Unknown’ları korunur. Yol veya rol
kanıtlanamazsa yeni ekleyici `SearchPathUnknown(Approval)` kullanılır.
Native gölgeleme ve opaque SECURITY DEFINER sorguları aynı oturum yolunu alır.
Cache kimliği role + sıralı path + native/opaque adaylarını içerir; path’ler
arasında snapshot karışmaz. Breaker resolver-global kalır.

Canlı `axis_app` rolüne DB’ye özel `private,public` varsayılanı verildi.
`pg_db_role_setting` ham çıktısı [fixture-c-load.txt](evidence-8b1c/fixture-c-load.txt),
gerçek app rolünün startup/SET LOCAL/ROLLBACK/RESET ALL/DISCARD ALL/set_config
wire çıktısı [pg18-app-role-wire.txt](evidence-8b1c/pg18-app-role-wire.txt).
Başlangıç ParameterStatus rolün `private, public` değerini taşıyor; katalog
hesabının varsayılanı kullanılmıyor. Read resolver testleri iki farklı sıra,
USAGE filtresi, bilinmeyen yol, routine gölgelemesi ve quoted adları doğruladı:
**6 passed, exit 0**; mevcut katalog birim testleri **25 passed, exit 0**.

**Sınırlar:** açık `pg_temp`/`pg_temp_*` listesi kanıtlanmış sayılmaz, Approval
kalır. Örtük temp namespace’in başka bir backend’den tam eşleştirilmesi
**NOT VERIFIED**. Pgwire’ın önceden var olan public-assumption oturum kapatma
kontrolü bu çalışmada kaldırılmadı; non-public backend yolu yine oturumu
kapatabilir. Resolver’ın sıralı çözümü testlidir ama bu oturum kapısının
non-public yollarda gevşetilmesi tamamlanmış ilan edilmez. HTTP /query için
bağlantı affinity’si ve gerçek backend ParameterStatus yok: None geçirilir,
nitelenmemiş ilişki/rutin Approval kalır. Config’teki sabit public listesi
HTTP oturum gerçeği olarak kullanılmaz.

## §4 Köprü ve kesme

`src/gate/pg_policy_bridge.rs::evaluate_effects_referential` tek projeksiyon
köprüsüdür: çift başına target/query_type/operation → policy → strictest →
decision_floor → mevcut classifier üzerinden PG hard-deny. Mevcut classifier,
`pg_functions` modülünü kullanır; RED/native/opaque üyeliği kopyalanmadı.
FK/inheritance kapanışından eklenen Write’lar Update ve Delete policy
kontrolünden de geçer. İki yolun nihai kararları en son tek bir max noktasında
birleşir; eşit şiddette eski sonuç korunarak mevcut audit reason’ı korunur.
Kod yorumu max’ın neden invariant sonrasında olduğunu açıklar.

Yedi pgwire ve üç listener noktası köprüye yönlendirildi. Doğrudan eski
PolicyEvaluator bu iki üretim dosyasında kalmadığını ve 7+3 çağrıyı yapısal
test `all_ten_production_sites_use_the_bridge` zorlar. Hedef projeksiyonu,
referential Update/Delete, RED, INSERT…WITH…SELECT, iki yönlü max testleri
**5 passed, exit 0**. İlk test taslağının policy match alanları string yerine
array gerektirdiği için kırmızı koşum da §10’da saklandı.

**Ek kapsam bulgusu:** §0.1’de sonradan bulunan iki dry-run noktası henüz
köprüye alınmadı. Bunlar SQL forward etmez (`would_execute=false`) ama policy
önizlemesi kesme sonrası sonuçla farklılaşabilir. Dolayısıyla “bütün PG policy
noktaları kesildi” şartı tamamlanmış değildir; D için yalnız 10 istek noktası
kanıtlandı. F durma koşulundan sonra bu yollara yeni uygulama yapılmadı.

**Kullanıcının netleştirmesi uygulandı:** 8B-0 sınıflandırması korunur; özel
policy ALLOW, IR floor’u delemez. Önceki
`policy_without_opaque_rule_can_allow_opaque_calls` testi `SELECT purge_accounts()`
için Allow bekliyordu. Yeni `policy_allow_cannot_pierce_opaque_ir_floor` testi
eski yol=Allow, IR=Approval, kesme=Approval bekler ve geçer. Eski davranışın
ham kanıtı test-015, IR floor kanıtı test-016, yeni beklentinin ham kanıtı
test-021’dir. Opaque için özel bir floor istisnası veya ek izin listesi yazılmadı.

Bind’de verilen karar Execute’ta yeniden değerlendirilmez. Taban
`src/pgwire/session.rs:2418 handle_extended_execute` portal iznini kontrol edip
forward eder; bu davranış korunmuştur. UpstreamChannel/permit ve Execute
re-evaluation 8B-2’ye kalır.

## §5 Üretim katalog yapılandırması

`src/config/pg_catalog.rs` ayrı bağlantıyı `AXIS_PG_CATALOG_URL` secret alanından
alır. TTL=300s, bütçe=500ms, ardışık hata eşiği=3, cooldown=30s; hepsi config’ten
ayarlanır. `main` herhangi bir listener/pool oluşturmadan
`validate_startup` çağırır. Enforce ve eksik URL, neyin eksik olduğunu ve ayrı
catalog-only LOGIN hesabıyla nasıl verileceğini söyleyen açık hata üretir.
Gerçek binary ile negatif başlatma testi **1 passed, exit 0**; çocuk binary’nin
başlatma exit’i başarısızdır. [Ham kanıt](evidence-8b1c/test-027-e-startup-green-raw.txt).

[Minimum yetki ve örnek config](../../operations/PG_CATALOG_ACCOUNT.md).
Canlı fixture’daki axis_catalog LOGIN hesabının superuser/createdb/createrole/
replication/bypassrls yetkisi yoktur. pg_class SELECT başarılı; accounts için
SELECT/INSERT/UPDATE/DELETE yetkileri false; kullanıcı satırına SELECT gerçekten
permission denied (psql exit 1). Buna rağmen canlı resolver testleri 6/6 geçer.
[SQL ve ham sonuçlar](evidence-8b1c/catalog-minimum-privileges.txt).
Bağlantı kendi search_path’ini pg_catalog’a sabitler; kullanıcı verisi sorgulamaz.
Repoya kalıcı şifre yazılmadı; fixture yalnız geçici Unix socket ve test trust
kimlik doğrulaması kullandı. Katalog kesintisi CatalogUnavailable ekler ve
hiçbir Unknown temizlemez (§9). Fixture çalışma sonunda durduruldu.

## §6 Harness sonuçları

Karşılaştırma artık IR tabanı / eski nihai karar karşılaştırması değildir.
Her iki tarafta policy + invariant sonrası **nihai** karar karşılaştırılır.
Custom policy aktif baseline’ın yalnız `baseline.function.opaque_approval`
kuralı çıkarılmış halidir; opak READ eski yolda ALLOW alır. IR floor bu policy’de
de geçerlidir. Golden satırlarında saklı actor/actor_type/app/tenant bağlamı
korunur. Parse-red satırları da classifier invariant’ından geçer.

| Policy | Korpus | equal | ir_stricter | ir_looser | CatalogUnavailable | Temizlenen Unknown |
|---|---:|---:|---:|---:|---:|---:|
| baseline | 450 | 413 | 37 | 0 | 0 | 415 |
| opaque_allow | 450 | 374 | 76 | 0 | 0 | 415 |

**Her ir_looser satırı:** yok; her iki policy’de sayı 0. Hiçbir satır
filtrelenmedi; 450×2 satırın tamamı [ham harness çıktısında](evidence-8b1c/test-029-final-harness-raw.txt).
[Özet](evidence-8b1c/harness-summary.txt). Karşılaştırma sınıfları yalnız equal /
ir_stricter / ir_looser; catalog_failed ayrıca sayılır.

Kabul edilmiş gölgeleme Allow→Approval satırları: `fn:quoted`, `fnnative:1`, `fixture:068`, `fixture:093`, `cat:shadowed_lower`.
[Beş satırın tam çıktısı](evidence-8b1c/shadowing-allow-to-approval.txt).
Bunlar geniş harness’in satırlarıdır; 50 satırlık tarihsel PG golden’ın içinde
bu beş native fonksiyon sorgusu yoktur.

8B-1b’de legacy parse-red / IR floor ayrışan üç INSERT/WITH/SELECT satırı
`cte:unsupported_insert_select`, `fixture:015`, `fixture:047`: üçünün de
eski nihai=Block, IR nihai=Block, kesme=Block olduğu doğrulandı.
[Üç satırın tam çıktısı](evidence-8b1c/three-insert-with-select-final.txt).

## §7 Golden’lar

### Eski PG golden önce/sonra — DURMA KOŞULU

50 stdout satırıyla önce: `f3002a84d4258f0e466149a9bae9c902aa8d08c7aaa7256eacaffc9b41ee05b9`.
50 stdout satırıyla gözlenen sonra: `91ab07d325e7362f3e679e8ce73062ca0891c92bfae9f78df859a581a42a5b12`.
Sonraki hash **onaylanmış baseline değildir**. Testin kırmızı kalması,
beklenmeyen farkı görünür tutar; mevcut corpus veya observed_current_decision
beklentileri yeni çıktıya uydurulmadı. Karar şiddetinde gevşeme yok; fakat
izin verilenlerin dışında dört sıkılaşma vardır:

| Satır | Eski → yeni nihai karar | Sebep |
|---|---|---|
| `pg-security-e2e-delete-wildcard-allow` | ALLOW → REQUIRE_APPROVAL | Canlı fixture’da payments yok; relkind/trigger/kapanış ispatı yok. Unknown floor Approval; e2e özel policy ALLOW bunu aşamaz. |
| `pg-security-e2e-insert-wildcard-allow` | ALLOW → REQUIRE_APPROVAL | Canlı fixture’da payments yok; relkind/trigger/kapanış ispatı yok. Unknown floor Approval; e2e özel policy ALLOW bunu aşamaz. |
| `pg-security-e2e-update-wildcard-allow` | ALLOW → REQUIRE_APPROVAL | Canlı fixture’da payments yok; relkind/trigger/kapanış ispatı yok. Unknown floor Approval; e2e özel policy ALLOW bunu aşamaz. |
| `pg-security-prod-webapp-update-wildcard-allow` | ALLOW → BLOCK | Canlı fixture’da orders yok; şema None kalır. Şemaya bağlı ALLOW projeksiyonda eşleşmez; özel policy default.fail_closed → Block. Eski yol Allow olsa da max Block seçer. |

Canlı katalogda accounts/customer_feedback var, payments/orders yok:
[gerçek SQL sonucu](evidence-8b1c/unexpected-golden-fixture-relations.txt).
Bu fixture eksikliğinin onaylı davranış değişikliği gibi kaydedilmesi yapılmadı.
Tüm değişen stdout satırları, **OLD → NEW** olarak
[pg-golden-changed-lines.txt](evidence-8b1c/pg-golden-changed-lines.txt);
karar dışındaki reason_code, matched_rule, policy_decision ve risk_level
farkları dahil [yapısal tam fark](evidence-8b1c/pg-golden-changes.json).
Diğer 46 stdout satırı bayt aynıdır. G’ye geçilmedi.

Özel ALLOW+opak testinin eski Allow → yeni Approval beklentisi kullanıcının
netleştirmesiyle kabul edilmiş değişikliktir (§4). Bu test 50 satırlık eski PG
golden’da yoktur; o hash’te opaque kaynaklı değişen satır yoktur. IR custom
policy golden’ı bu sıkılaşmayı içerir. RED ve 67 native adın sınıflandırma
listesine dokunulmadı.

### IR’nin kendi golden’ı

Kanonik satırlar `PG_IR_FINAL policy=… id=… decision=…` biçiminde **IR yolunun
nihai** kararlarıdır; cutover veya salt floor değildir.

| Kapsam | Satır | SHA-256 |
|---|---:|---|
| baseline | 450 | `64f89a2c225724468c0fb1aca51fe4a01189dc6e3ad642e997c8e9745415b3aa` |
| opaque_allow | 450 | `8fabe8a35c7ea86d57e52b7d577d2ab67ab08aee369f3ecab87152b29064bff7` |
| iki policy birlikte | 900 | `efa15690b7a87fe1b11197e5f8461f2765637102193aad6884161c1b6a735cba` |

### MySQL golden önce=sonra

12 satır önce ve sonra **bayt bayt aynı**:
`42712847432d49b389fdc2808b013ed357f8a27005f79573e2235fc85e290e90`.
Önce test-018 ve sonra test-031 4/4 geçer, exit 0. Kanonik byte equality
`summarize-evidence.py` içinde assert edilir. MySQL kodu, MySQL policy’si ve
paylaşılan tarihi decisions.jsonl değiştirilmedi.

### Kanonikleştirme komutu

```sh
python3 docs/technical/phase8/evidence-8b1c/summarize-evidence.py
```

Script test stdout satırlarını prefix’le seçer, UTF-8 byte sırasıyla sıralar,
LF ile birleştirir, **son newline eklemez**, sonra SHA-256 alır. Kaynak komutları
§10’da; kaynak stdout ve kanonik dosyalar
[golden-hashes.json](evidence-8b1c/golden-hashes.json) içinde tek tek listelidir.
Canlı fixture yeniden üretimi için `fixture.py start`, `probe-wire.py`,
`run-test.py <koşum-adı> cargo test …`, sonra `fixture.py stop` kullanılır.

## §8 Sürüm/kimlik zinciri

**G uygulanmadı.** Golden durma koşulu çözülmeden sürüm/kimlik üretilmedi.
Mevcut PG_IR_VERSION hâlâ `0`, PG invariant `protocol-pg-invariants/3`;
istenen `1` ve `/4` bump’ları bekler. AXIS_DECISION_ENGINE_VERSION
`axis-decision-engine/1` aynıdır. MySQL invariant `/10` aynıdır.
Aktif baseline PG effective policy id zinciri henüz
`ded817ca9d6cb86e1e0e6c1646107e8e3ece4f0e01721bbc9b81b5784e069b0f → BEKLİYOR`.
Yeni davranışın eski kimlikle bulunduğu bu dal sürüm olarak yayınlanmamalıdır.
axis-contract’a yalnız SearchPathUnknown eklenmiştir; mevcut varyantların
anlamı değiştirilmemiştir. MySQL golden’ın bayt eşitliği §7’de kanıtlıdır.

## §9 Negatif kontroller

| Kontrol | Gerçek uygulama | Sonuç |
|---|---|---|
| A1 geri alma | SQL_TRIGGERS yeniden yalnız O alacak şekilde değiştirilip canlı test çalıştırıldı, sonra düzeltme geri yüklendi | test-005 exit 101; ALWAYS testi 0 passed / 1 failed |
| A2 geri alma | Closure child’ları trigger/rule kontrol kümesinden çıkarıldı; A1/A3 sabit tutuldu; sonra geri yüklendi | test-006 exit 101; CASCADE trigger ve rule 0 passed / 2 failed |
| B1 geri alma | Global CTE ad toplama tekrar eklendi; sonra geri yüklendi | test-011 exit 101; 4 kapsam testi failed |
| max yerine eski yol | Köprüde gerçek cutover seçimi geçici olarak `legacy.clone()` yapıldı; sonra geri yüklendi | test-033 exit 101; harness `cutover lost IR tightening` ile kırmızı |
| Katalog kapalı tam korpus | Ayrı catalog bağlantısı nonexistent socket’e yönlendirildi; iki policy ×450 satır | test-032 exit 0; her policy’de CatalogUnavailable=277, cleared=0 |
| Enforce eksik config | Gerçek binary yeni boş çalışma dizininde AXIS_PG_CATALOG_URL olmadan başlatıldı | test-027 exit 0; child startup başarısız ve açıklayıcı hata doğrulandı |

Katalog kapalı koşumda baseline equal=358 / ir_stricter=92 / ir_looser=0;
opaque_allow equal=319 / ir_stricter=131 / ir_looser=0.
[Ham negatif katalog koşumu](evidence-8b1c/test-032-catalog-down-full-corpus-raw.txt).
A1/A2/B1’in ilk kırmızı ve ilk yeşil koşumları da atlanmadan §10’dadır.

## §10 Test koşumları (ham)

### Workspace ve tüm cargo test exit kodları

İlk workspace koşumu **306 passed / 1 failed / 72 ignored**, exit **101**;
Cargo ilk başarısız binary’de durduğu için tüm workspace bu ilk koşumda
çalışmadı. Bilinen G1 ham çıktısı korunur; PyMySQL modülü bulunamadı.
Son `--no-fail-fast` workspace koşumu **897 passed / 23 failed / 105 ignored**,
exit **101**; üç hedef başarısız: MySQL phase_g1_fixes, PG lib, PG golden.
Toplamlar ham test-result satırlarının toplamıdır; compile-fail koşumlarda
0/0/0 testin çalışmadığını gösterir. Compile-fail exit kodları da aşağıdadır.

| Koşum | Komut | Exit | Passed | Failed | Ignored | Ham çıktı |
|---|---|---:|---:|---:|---:|---|
| test-001-workspace | `cargo test --workspace --locked` | 101 | 306 | 1 | 72 | [raw](evidence-8b1c/test-001-workspace-raw.txt) |
| test-002-a-red | `cargo test --locked --test pg_ir_cutover_catalog -- --ignored --nocapture` | 101 | 0 | 4 | 0 | [raw](evidence-8b1c/test-002-a-red-raw.txt) |
| test-003-a-green | `cargo test --locked --test pg_ir_cutover_catalog -- --ignored --nocapture` | 0 | 4 | 0 | 0 | [raw](evidence-8b1c/test-003-a-green-raw.txt) |
| test-004-a-unit | `cargo test --locked --lib gate::pg_catalog::tests -- --nocapture` | 0 | 25 | 0 | 0 | [raw](evidence-8b1c/test-004-a-unit-raw.txt) |
| test-005-negative-a1 | `cargo test --locked --test pg_ir_cutover_catalog a1_always -- --ignored --nocapture` | 101 | 0 | 1 | 0 | [raw](evidence-8b1c/test-005-negative-a1-raw.txt) |
| test-006-negative-a2 | `cargo test --locked --test pg_ir_cutover_catalog a2_cascade -- --ignored --nocapture` | 101 | 0 | 2 | 0 | [raw](evidence-8b1c/test-006-negative-a2-raw.txt) |
| test-007-b-red | `cargo test --locked --test pg_ir_cutover_effects -- --nocapture` | 101 | 0 | 6 | 0 | [raw](evidence-8b1c/test-007-b-red-raw.txt) |
| test-008-b-green | `cargo test --locked --test pg_ir_cutover_effects -- --nocapture` | 0 | 6 | 0 | 0 | [raw](evidence-8b1c/test-008-b-green-raw.txt) |
| test-009-b-unit | `cargo test --locked --lib gate::pg_effects::tests -- --nocapture` | 101 | 17 | 2 | 0 | [raw](evidence-8b1c/test-009-b-unit-raw.txt) |
| test-010-b-unit-green | `cargo test --locked --lib gate::pg_effects::tests -- --nocapture` | 0 | 19 | 0 | 0 | [raw](evidence-8b1c/test-010-b-unit-green-raw.txt) |
| test-011-negative-b1 | `cargo test --locked --test pg_ir_cutover_effects b1_ -- --nocapture` | 101 | 0 | 4 | 0 | [raw](evidence-8b1c/test-011-negative-b1-raw.txt) |
| test-012-c-build | `cargo test --locked --test pg_ir_cutover_catalog -- --ignored --nocapture` | 0 | 4 | 0 | 0 | [raw](evidence-8b1c/test-012-c-build-raw.txt) |
| test-013-c-session | `cargo test --locked --test pg_ir_cutover_catalog -- --include-ignored --nocapture` | 0 | 6 | 0 | 0 | [raw](evidence-8b1c/test-013-c-session-raw.txt) |
| test-014-c-unit | `cargo test --locked --lib gate::pg_catalog::tests -- --nocapture` | 0 | 25 | 0 | 0 | [raw](evidence-8b1c/test-014-c-unit-raw.txt) |
| test-015-d-preflight-legacy | `cargo test --locked --test pg_function_gate policy_without_opaque_rule_can_allow_opaque_calls -- --nocapture` | 0 | 1 | 0 | 0 | [raw](evidence-8b1c/test-015-d-preflight-legacy-raw.txt) |
| test-016-d-preflight-ir | `cargo test --locked --test pg_ir_cutover_effects d_preflight_opaque_ir_floor_is_approval -- --nocapture` | 0 | 1 | 0 | 0 | [raw](evidence-8b1c/test-016-d-preflight-ir-raw.txt) |
| test-017-pg-golden-before | `cargo test --locked --test golden_decision_corpus -- --nocapture` | 0 | 7 | 0 | 0 | [raw](evidence-8b1c/test-017-pg-golden-before-raw.txt) |
| test-018-mysql-golden-before | `cargo test --locked -p protocol-mysql --test golden_decision_corpus -- --nocapture` | 0 | 4 | 0 | 0 | [raw](evidence-8b1c/test-018-mysql-golden-before-raw.txt) |
| test-019-d-build | `cargo test --locked --lib gate::pg_catalog::tests -- --nocapture` | 101 | 0 | 0 | 0 | [raw](evidence-8b1c/test-019-d-build-raw.txt) |
| test-020-d-build-green | `cargo test --locked --lib gate::pg_catalog::tests -- --nocapture` | 0 | 25 | 0 | 0 | [raw](evidence-8b1c/test-020-d-build-green-raw.txt) |
| test-021-d-opaque | `cargo test --locked --test pg_function_gate policy_allow_cannot_pierce_opaque_ir_floor -- --nocapture` | 0 | 1 | 0 | 0 | [raw](evidence-8b1c/test-021-d-opaque-raw.txt) |
| test-022-d-bridge | `cargo test --locked --test pg_ir_cutover_bridge -- --nocapture` | 101 | 2 | 3 | 0 | [raw](evidence-8b1c/test-022-d-bridge-raw.txt) |
| test-023-d-bridge-green | `cargo test --locked --test pg_ir_cutover_bridge -- --nocapture` | 0 | 5 | 0 | 0 | [raw](evidence-8b1c/test-023-d-bridge-green-raw.txt) |
| test-024-e-build | `cargo test --locked --test pg_ir_cutover_bridge -- --nocapture` | 101 | 0 | 0 | 0 | [raw](evidence-8b1c/test-024-e-build-raw.txt) |
| test-025-e-startup | `cargo test --locked --test pg_ir_cutover_config -- --nocapture` | 101 | 0 | 0 | 0 | [raw](evidence-8b1c/test-025-e-startup-raw.txt) |
| test-026-e-live-minimum-role | `cargo test --locked --test pg_ir_cutover_catalog -- --include-ignored --nocapture` | 101 | 0 | 0 | 0 | [raw](evidence-8b1c/test-026-e-live-minimum-role-raw.txt) |
| test-027-e-startup-green | `cargo test --locked --test pg_ir_cutover_config -- --nocapture` | 0 | 1 | 0 | 0 | [raw](evidence-8b1c/test-027-e-startup-green-raw.txt) |
| test-028-e-live-green | `cargo test --locked --test pg_ir_cutover_catalog -- --include-ignored --nocapture` | 0 | 6 | 0 | 0 | [raw](evidence-8b1c/test-028-e-live-green-raw.txt) |
| test-029-final-harness | `cargo test --locked --test pg_effects_shadow pg_effects_shadow_harness_with_live_catalog -- --ignored --nocapture` | 0 | 1 | 0 | 0 | [raw](evidence-8b1c/test-029-final-harness-raw.txt) |
| test-030-pg-golden-after | `cargo test --locked --test golden_decision_corpus -- --nocapture` | 101 | 6 | 1 | 0 | [raw](evidence-8b1c/test-030-pg-golden-after-raw.txt) |
| test-031-mysql-golden-after | `cargo test --locked -p protocol-mysql --test golden_decision_corpus -- --nocapture` | 0 | 4 | 0 | 0 | [raw](evidence-8b1c/test-031-mysql-golden-after-raw.txt) |
| test-032-catalog-down-full-corpus | `cargo test --locked --test pg_effects_shadow pg_effects_shadow_harness_with_live_catalog -- --ignored --nocapture` | 0 | 1 | 0 | 0 | [raw](evidence-8b1c/test-032-catalog-down-full-corpus-raw.txt) |
| test-033-negative-legacy-only | `cargo test --locked --test pg_effects_shadow pg_effects_shadow_harness_with_live_catalog -- --ignored --nocapture` | 101 | 0 | 1 | 0 | [raw](evidence-8b1c/test-033-negative-legacy-only-raw.txt) |
| test-034-workspace-final | `cargo test --workspace --locked --no-fail-fast` | 101 | 897 | 23 | 105 | [raw](evidence-8b1c/test-034-workspace-final-raw.txt) |

Son workspace koşumundaki **23 başarısız testin tamamı**:

- `g1_downstream_strip_preferred_sends_no_sslrequest`
- `gate::listener::tests::query_api_returns_integrity_failure_after_confirmed_execution_if_result_evidence_fails`
- `gate::listener::tests::query_decision_appends_safe_runtime_log`
- `pgwire::tests::extended_execute_row_limit_keeps_portal_for_subsequent_execute`
- `pgwire::tests::extended_batch_size_bound_rejects_second_bind_when_limit_is_one`
- `pgwire::tests::extended_lifecycle_rejects_duplicate_portal_and_describe_unknown_portal`
- `pgwire::tests::extended_query_allow_forwards_parse_bind_execute_sync`
- `pgwire::tests::extended_batch_rejects_search_path_mixed_with_dml_and_preserves_item_indexing`
- `pgwire::tests::extended_batch_allows_whitelisted_set_mixed_with_dml_before_sync`
- `pgwire::tests::extended_query_allows_multiple_binds_before_sync`
- `pgwire::tests::extended_pipeline_last_item_deny_preserves_earlier_successes`
- `pgwire::tests::extended_query_allows_bind_execute_bind_execute_before_sync`
- `pgwire::tests::extended_query_allows_parse_bind_describe_execute_sync_cycle`
- `pgwire::tests::extended_query_oid_less_bind_inferred_text_allowed_and_audited`
- `pgwire::tests::extended_query_allows_second_parse_after_execute_before_sync`
- `pgwire::tests::extended_query_reuses_prepared_statement_across_sync_cycles`
- `pgwire::tests::pg_cte_sql_prepare_execute_rechecks_inner_query`
- `pgwire::tests::test_execute_prepared_uses_inner_sql_template_for_policy`
- `pgwire::tests::test_prepare_via_extended_query_has_zero_wire_parameters`
- `pgwire::tests::test_simple_query_multistatement_all_statements_classified_separately`
- `pgwire::tests::test_simple_query_multistatement_allow_all_executes_all`
- `pgwire::tests::cancel_error_is_relayed_to_client_and_session_recovers`
- `golden_pg_security_expectations`

21 HTTP/pgwire testinin eski Allow/forward veya audit beklentileri yeni
katalog/IR kararlarıyla uyumlu değildir. Test fixture’ları katalog ve backend
search_path kanıtıyla yeniden ele alınmadan beklentiler körlemesine
Approval’a çevrilmedi. Bunlar bilinen G1 hatası gibi çevresel sayılmadı;
çalışmanın açık regresyonlarıdır. Kırmızılar giderilmediğinden sürüm hazır değildir.

### Clippy

`cargo clippy --workspace --all-targets --locked -- -D warnings` temiz değil:
ilk exit 101, taban commit’inin geçici detached worktree kontrolü de exit 101,
son tekrar exit 101. MySQL test/lib lintleri ve önceden var olan PG test lintleri
ham dosyalarda. MySQL’e dokunulmadı. İlk bildirilen “11 hata” yalnız MySQL lib
hedefinin sayısıydı; tüm-target koşumunda ek test hedefleri de hata verdi.

[İlk çıktı](evidence-8b1c/clippy-raw.txt),
[3a97575 taban çıktısı](evidence-8b1c/clippy-baseline-raw.txt),
[son tekrar](evidence-8b1c/clippy-final-retry-raw.txt).
Taban worktree ve ana depo aynı target cache’ini kullandı. Aradaki son check
bir eski contract rmeta’sı nedeniyle SearchPathUnknown bulunamadı hatası verdi;
bu çıktı da saklandı. `cargo clean -p axis-contract` sonrası tekrar gerçek lint
sonuçlarına ulaştı. Bu cache olayı kaynak hatası veya yeşil clippy diye sunulmadı.

**Üretim kütüphaneleri kontrolü:**
`cargo clippy --workspace --lib --locked -- -D warnings` exit **0**;
[ham çıktı](evidence-8b1c/clippy-production-libraries-raw.txt).
Bu sonuç all-targets temizliği anlamına gelmez. Test lintleri genişletilerek
bastırılmadı ve kapsam dışı MySQL kodu değiştirilmedi.

## §11 CANLI AÇIK / FINDING / NOT VERIFIED

- **FINDING — durma nedeni:** §7’de dört izin dışı PG golden sıkılaşması.
  payments/orders fixture eksikliği ayrı gözden geçirilmelidir. Golden
  beklentileri değişmedi; kullanıcı kararı olmadan beklenen fark sayılmadı.
- **FINDING — eksik envanter/kesme:** §0’ın ilk taraması iki dry-run evaluator
  noktasını kaçırdı. Envanter 12’ye düzeltildi; iki dry-run henüz legacy yolda.
- **FINDING — test regresyonları:** son workspace’te 21 HTTP/pgwire testi ve
  golden kırmızı; bilinen G1 ayrıca kırmızı. Kanıt §10.
- **FINDING — clippy:** all-targets tabanda ve bu dalda kırmızı. Üretim
  kütüphaneleri yeşil; geniş kontrol şartı tamamlanmadı.
- **FINDING — kullanıcı kapsam dışı bıraktı:** operatörün gerekçeyle belirli
  fonksiyonu güvenli ilan edebilmesi için ek izin listesi mekanizması yoktur.
  Yazılmadı. Policy ALLOW opak routine IR floor’unu aşamaz.
- **NOT VERIFIED:** örtük pg_temp namespace, session’a özgü temp nesne
  gölgelemesinin katalog hesabından eksiksiz çözümü.
- **NOT VERIFIED / açık davranış:** non-public path’lerde eski session kapatma
  kontrolü durur; resolver API desteği oturum kabulü desteği gibi sunulmaz.
- **AÇIK:** G bump’ları/effective policy id zinciri üretilmedi. Dal deploy/merge
  için hazır değildir. Canlı fixture test süresince açıktı; çalışma sonunda
  pg_ctl stop exit 0 ile kapatıldı ([kanıt](evidence-8b1c/pg-stop.txt)).

## §12 Final sürüm notu için açık sınırlar

**Kapanan madde:** “özel policy’de opak fonksiyon ALLOW” sınırı IR floor ile
kapatıldı. Yeni test eski Allow’u karşılaştırmalı tutar, nihai Approval bekler.
Bu kullanıcı netleştirmesinin kabul edilen sıkılaşmasıdır.

Aşağıdakiler final sürüm notuna açık sınır olarak taşınmalıdır; bu rapor final
sürüm tamamlandı iddiası değildir:

- PG UpstreamChannel/permit ve Execute yeniden değerlendirmesi 8B-2’ye ait.
- View/matview gövdeleri açılmadı; view hedefi Unknown kalır.
- DDL bağımlılık kapanışı ve TargetKind::Database kapsam dışıdır.
- Operatörün gerekçeli güvenli fonksiyon listesi kapsam dışıdır.
- F’deki dört fark, 2 dry-run noktası, 21 test regresyonu, all-target clippy,
  temp namespace kanıtı ve G sürüm/kimlik adımı tamamlanmadan kesme yayınlanamaz.
