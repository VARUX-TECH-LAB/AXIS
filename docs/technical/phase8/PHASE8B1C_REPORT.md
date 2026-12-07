# Faz 8B-1c — PG kararlarının IR’ye kesilmesi

## 8B-1c — driver suite lokalde yeşil (§13.11); CI doğrulaması bekliyor

**CI takip durumu (§13.10):** katalog hesabı düzeltildi; gerçek driver suite’inde
13 kırmızı kaldı, beklentiler değiştirilmeden duruldu. §13.11 bu 13 kırmızının
kök nedenini (oturum search_path senkronu) düzeltti: lokal driver suite
**24 passed / 0 failed / 21 deselected**; uzak CI henüz koşulmadı (push yok).

**8B-1c CI doğrulaması bekliyor.** Son kapanış sonuçları **§13.9**'dadır. Onaylı PG kimlik
beklentisi `/4 + IR 1` olarak güncellendi; MySQL beklentileri, tarihsel
println satırları ve diğer test/fixture/beklentiler aynı kaldı.
Son workspace **927 passed / 1 failed / 105 ignored, exit 101**:
tek kırmızı beklenen çevresel `pymysql` eksikliğidir. Yeni kırmızı yok.
Birebir CI clippy exit **0**. PG golden **50/50**, MySQL golden **12/12**
eski byte'larla aynı. PG IR=1, invariant=/4; MySQL kimlikleri değişmedi.

**Sürüm notuna taşınacak açık sınırlar:**

- HTTP nitelenmemiş isimler Approval; bağlantıya ait search_path çözümü **8B-2**.
- UpstreamChannel/permit ve Execute yeniden değerlendirmesi **8B-2**.
- `pg_temp` / örtük temp namespace çözümü **NOT VERIFIED**.
- Non-public path'lerde mevcut oturum kapatma davranışı korunur.
- View/matview gövdeleri açılmadı; view hedefi Unknown kalır.
- DDL bağımlılık kapanışı kapsam dışıdır.
- Wildcard ALLOW açığı **FINDING** olarak açıktır; bu fazda düzeltilmedi.

§0–§13.8 önceki koşumların tarihsel kanıtıdır; oralardaki DURDU/güncel/son/açık
ifadelerini kapanış için **§13.9** geçersiz kılar. Kapanış bu sınırların
çözüldüğü veya çevresel workspace hatasının giderildiği iddiası değildir.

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
| G sürüm/kimlik | `12224c7`; onaylı kimlik beklentisi `619b37a`, kapanış §13.9 |
| §13.11 driver regresyonları: oturum search_path senkronu | `b1d09c2` + onaylı test `e2600d1` |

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

## §6 İlk çalışma harness sonuçları (fixture tamamlanmadan önce)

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

- **FINDING — wildcard ALLOW açığı (bu fazda düzeltilmedi):** korpusun
  `security_expectation / expect_current_mismatch=true` satırlarında beklenen
  güvenli sonuç BLOCK, gerçek sonuç ALLOW’dur. Tam fixture ile dört satır eski
  ALLOW ve eski matched_rule değerlerine döndü. Eksik payments/orders’dan gelen
  Approval/Block bir güvenlik iyileşmesi olarak kabul edilmedi. Golden hash
  eski değerine döndü; wildcard policy davranışına dokunulmadı (§13.1).
- **FINDING — DURMA NEDENİ:** sahte katalogla da üç PREPARE testi kırmızı.
  Kayıt anında iç Write etkileri policy’ye yansıtılıyor; legacy yaşam döngüsü
  Allow iken yeni sonuç iki Block, bir Approval. Beklentiler aynı; satır
  bazında eski/yeni/gerekçe §13.2’de. Kullanıcı kararını bekliyor.
- **FINDING — HTTP search_path:** backend bağlantısı `bb8` havuzundan,
  policy değerlendirmesinden sonra seçiliyor. tokio-postgres başlangıç
  ParameterStatus’ünü sunuyor; mevcut bb8 yöneticisi Connection’ı saklamıyor.
  RESET ALL classifier/IR tarafından kabul edilebildiğinden HTTP’den yolun
  değiştirilemezliği kanıtlanamadı. Havuzdaki tüm bağlantıların aynı yola sahip
  olduğu ve kararın yürütülecek bağlantıya ait olduğu da kanıtlanmadı. Üretim
  path/role=None, nitelenmemiş ilişki/rutin Approval kalır; çözüm yazılmadı.
  Kod kanıtı ve izin verilmeyen diğer komutların ayrımı §13.4’te.
- **AÇIK — dry-run:** iki evaluator hâlâ legacy yolda; yapısal test yalnız
  10 istek noktasını zorluyor. Kullanıcının 2. madde durma koşulu tetiklendiği
  için 12 noktaya kesme ve önizleme/istek eşitlik testi yapılmadı (§13.3).
- **FINDING — çevresel test:** MySQL G1 `pymysql` modülü eksikliğiyle kırmızı;
  MySQL kaynakları veya beklentileri değiştirilmedi.
- **KAPANDI — CI clippy kontrolü:** birebir
  `cargo clippy --locked --workspace -- -D warnings` exit 0. İlk 101 ve tekrarlar
  saklandı. Tarihsel all-targets hataları kapsam dışı; dokunulmadı (§13.5).
- **FINDING — kullanıcı kapsam dışı bıraktı:** operatörün gerekçeyle belirli
  fonksiyonu güvenli ilan edebilmesi için ek izin listesi mekanizması yoktur.
  Yazılmadı. Policy ALLOW opak routine IR floor’unu aşamaz.
- **NOT VERIFIED:** örtük pg_temp namespace, session’a özgü temp nesne
  gölgelemesinin katalog hesabından eksiksiz çözümü.
- **NOT VERIFIED / açık davranış:** non-public path’lerde eski session kapatma
  kontrolü durur; resolver API desteği oturum kabulü desteği gibi sunulmaz.
- **AÇIK — G:** PG_IR_VERSION=0, PG invariant=/3 korundu; yeni effective
  policy id zinciri üretilmedi. Dal deploy/merge için hazır değildir.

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
- Güncel durma nedenleri: üç PREPARE regresyonu, iki dry-run kesmesi,
  HTTP session search_path kanıtı, temp namespace ve G sürüm/kimlik adımı.
  Dört golden farkı kapandı, CI clippy yeşil; all-targets bu fazın işi değildir.

## §13 8d1e7fe üstündeki devam — güncel sonuçlar

Aynı dal, başlangıç HEAD `8d1e7fe7a13306bc141f310199ff36d25ba1bce3`;
çalışma kopyası başlangıçta temizdi. Verilen AXIS-main dizini Git deposu
olmadığı için salt okunur keşifle yukarıda belirtilen asıl depo bulundu
(ilk `git status` exit 128); dal değiştirilmedi. Push/PR yok.

### §13.1 Kontrol 1 — golden fixture ve hash

[50 satırın SQL envanteri](evidence-8b1c/golden-corpus-sql-inventory.txt)
tarandı. İlişkilerin tamamı: `public.accounts`, `customer_feedback`,
`payments`, `orders`, `archived_accounts`, `copied_accounts`,
`ai_created_records`, `review_queue`, `e2e_archive`, `unsafe_e2e`,
`prod_archive`, `secret_view`. Reddedilen CREATE/normalizasyon satırlarındaki
hedef adları da envantere dahil edildi; CTE `d` fiziksel ilişki değildir.

Canlı yeniden üretime [fixture-golden.sql](evidence-8b1c/fixture-golden.sql)
eklendi; accounts’a korpusun kullandığı user_id/name kolonları eklendi.
Diğer kolonlar payments(id, tenant_id, amount), orders(id, tenant_id, total)
ve korpusun varsaydığı DDL/read kolonlarıdır. Mevcut temel şemayla birlikte
12 tablonun hepsinde relkind=r, trigger=0, rule=0, FK=0 doğrulandı:
[canlı katalog envanteri](evidence-8b1c/golden-relation-inventory.txt).
Sahte golden kataloğu da aynı 12 ilişkiyi içeriyor. Başka nesneler otomatik
olarak var sayılmıyor. `fixture.py start`/`stop` exit 0; PG 18.7 fixture
çalışma sonunda kapatıldı ([stop](evidence-8b1c/repro-stop.txt)).

Canlı ve sahte katalogla ayrı koşumlar 7/7 geçti (test-035/test-042).
Her ikisi de tarihsel 50 stdout satırıyla **bayt bayt aynı**:
`f3002a84d4258f0e466149a9bae9c902aa8d08c7aaa7256eacaffc9b41ee05b9`.
[Kanonik çıktı](evidence-8b1c/pg-restored-canonical.txt),
[iki hash/eşitlik sonucu](evidence-8b1c/golden-restored-hashes.json).
Kanonik biçim aynı: GOLDEN_PG prefix, UTF-8 byte sırası, LF, son newline yok.
Tarihsel test-030 ve onun fark dosyaları silinmedi; o dört farkın kabul
edilmediği ve fixture eksikliği olduğu bu devamla kanıtlandı.

| Satır | Geri dönen karar | Geri dönen matched_rule |
|---|---|---|
| pg-security-e2e-insert-wildcard-allow | ALLOW | gt_e2e.insert.user_allow |
| pg-security-e2e-update-wildcard-allow | ALLOW | gt_e2e.update.scoped_allow |
| pg-security-e2e-delete-wildcard-allow | ALLOW | gt_e2e.delete.scoped_allow |
| pg-security-prod-webapp-update-wildcard-allow | ALLOW | allow_webapp_single_order_update |

Dördünde de section=security_expectation, expect_current_mismatch=true,
observed_current_decision=ALLOW, güvenlik beklentisi BLOCK’tur. Karar dışında
reason_code, risk_level, policy_decision ve diğer alanlar da eski byte’lara
döndü. Wildcard ALLOW açığı **FINDING** olarak §11’de duruyor. Policy veya
korpus beklenti byte’ları değiştirilmedi; yanlış sebeple sıkılaşma golden’a
“iyileşme” olarak kaydedilmedi.

### §13.2 Kontrol 2 — 21 HTTP/pgwire testi ve zorunlu DUR

`src/gate/test_catalog.rs` yalnız cfg(test) derlenir: accounts, orders,
customer_feedback, payments, users base table, trigger/rule/FK/inheritance yok;
fresh/complete snapshot. Pgwire fixture gerçek observer’a
`S search_path="\"$user\", public"` frame’i verir ve startup rolünü varux
olarak sağlar. TCP üzerinden koşan iki sahte backend de AuthenticationOk
sonrası aynı ParameterStatus’ü gönderir; istemci bu frame’i ayrıca tüketir.
HTTP AppState yalnız cfg(test) alanıyla sahte backend’in path/rol kanıtını
alır; üretim derlemesinde bu alan yoktur, helper (None,None) döndürür.
Katalog varlığı tek başına HTTP oturum kanıtı kabul edilmez.

**Eski 21 beklentiden 18’i geçti**, beklentiler değiştirilmedi.
[21 testin tek tek PASS/FAIL envanteri](evidence-8b1c/http-pgwire-regression-inventory.txt).
İlk sahte katalog koşumu 464/5 (exit 101): üç gerçek aday ve eklenen status
frame’ini tüketmeyen test istemcisinden iki harness hatası. İki status
okuması düzeltilince lib 467/3 (exit 101). Beklenti gevşetilmedi.

Sahte katalogla hâlâ kırmızı kalanların tamamı (tam adlar pgwire::tests::):

| Test | Eski beklenti | Yeni sonuç | Sebep |
|---|---|---|---|
| test_execute_prepared_uses_inner_sql_template_for_policy | PREPARE risky_delete ALLOW/forward ve kayıt; EXECUTE’ta iç DELETE policy ile BLOCK | PREPARE’te BLOCK; default.fail_closed / policy_default_deny; kayıt yok, backend_forwarded=false | PrepareStmt iç DELETE orders etkisini Write olarak çıkarıyor; bridge kayıt aşamasında bunu DML’e projekte ediyor; write default BLOCK |
| test_prepare_via_extended_query_has_zero_wire_parameters | Extended PREPARE risky_ext kayıt; parameter_count=1; wrapper wire parametresi=0 | Bind’de BLOCK; default.fail_closed / policy_default_deny; kayıt yok, backend_forwarded=false | Aynı iç DELETE/Write projeksiyonu lifecycle Bind aşamasında çalışıyor |
| pg_cte_sql_prepare_execute_rechecks_inner_query | PREPARE cte kayıt; EXECUTE’ta cte_write_blocked ve 42501 | PREPARE’te REQUIRE_APPROVAL; default.approval_required_write / write_requires_approval; kayıt yok, backend_forwarded=false | İç CTE DELETE/UPDATE accounts etkileri kayıt anında Write/DML’e projekte ediliyor; lifecycle context yalnız prepared_statement_lifecycle taşıdığı için execution’daki cte_write rule yerine write default çalışıyor |

[Karar/rule/reason/forward delilleri](evidence-8b1c/prepare-regressions.json),
[tam olaylar ve başarısız assert’ler](evidence-8b1c/test-037-http-pgwire-fixture-fixed-raw.txt).
Ortak kök: classifier PREPARE’i Read/Read lifecycle olarak tanımlarken
extractor PrepareStmt.query içine giriyor; bridge her iç etkiyi policy’den
geçiriyor. Bunlar katalogsuz Unknown kaynaklı değiller; yaşam döngüsünde
**gerçek davranış değişikliği adaylarıdır**. Kullanıcı talimatıyla burada
uygulama durduruldu; mevcut assert’ler aynen kaldı.

Ayrı fail-closed testleri:

- `pgwire::tests::missing_catalog_requires_approval_without_backend_forwarding`:
  bilinen status/rol + katalog=None + allow policy → REQUIRE_APPROVAL,
  pg_effects_unknown, SQLSTATE P0001, sıfır backend byte, dispatch yok; geçti.
- `gate::listener::tests::query_missing_catalog_or_session_path_requires_approval`:
  katalog yok/path biliniyor ve katalog var/path yok durumlarını ayrı çalıştırır;
  ikisinde de HTTP REQUIRE_APPROVAL / pg_effects_unknown ve dispatch yok; geçti.
  İlk yeni test denemesi (test-039 exit 101), visibility fixture’ının dönüşte
  düşürdüğü temp approval DB dizini yüzünden internal_error verdi. Yeni test
  kendi approval temp guard’ını istek boyunca tutunca test-040 exit 0 oldu.
  Üretim approval davranışı ve mevcut test beklentileri değiştirilmedi.

### §13.3 Kontrol 3 — dry-run: DUR nedeniyle uygulanmadı

İki dry-run değerlendirmesi legacy’de kalır; yapısal test hâlâ 7+3=10 istek
noktasını zorlar. 12 nokta ve önizleme/gerçek yol karar eşitliği henüz
kanıtlanmış değildir. 2. maddedeki üç kırmızıdan sonra bu kesmeye girilmedi.
Bu madde yeşil veya tamamlandı olarak raporlanmıyor.

### §13.4 Kontrol 4 — HTTP /query search_path, kod öncesi cevap

**Bağlantı havuzdan.** `src/db/postgres.rs::create_pool`, TLS/plain bb8
PostgresConnectionManager havuzu kurar (maksimum bağlantı config’ten).
`PostgresExecutor::execute` → `execute_query`: her yürütmede pool.get(),
sonra client.simple_query(sql). HTTP policy kararı havuzdan bağlantı
alınmadan verilir. HTTP session_id backend bağlantısına affinity sağlamaz.
HTTP PREPARE uygulama session store’una kayıt yapar; EXECUTE da saklanan iç
SQL’i aynı executor üzerinden yürütür.

**Değiştirme yolları:** `SET search_path`, `SET LOCAL search_path`,
`RESET search_path`, `SET ROLE` ve search_path/role kullanan set_config
classifier’ın GUC izin listesinde yoktur; reddedilir. Dynamic set_config
adı da reddedilir. DISCARD classifier’ın desteklediği bir statement değildir;
reddedilir. **RESET ALL ise kabul edilir:**
classifier.rs::ensure_session_parameter_control_allowed ResetAll için Ok
verir; `test_reset_all_is_always_allowed` bunu doğrular. IR walk_variable_set
kind=6’yı Block yapmaz, SessionState etkisi bridge’de Read/Read projekte edilir.
Read ALLOW veren policy altında HTTP isteği executor’a geçebilir. RESET ALL,
backend’in session GUC’lerini (search_path dahil) reset değerlerine döndürür.
Bu nedenle “HTTP’den search_path değiştirilemez” şartı sağlanmadı. Başlangıç
ile reset değerinin her bağlantıda sonsuza kadar eşit kalacağı varsayılmadı;
onayla yürüyebilen opak rutinlerin yan etkileri de böyle bir kanıt sağlamaz.

**tokio-postgres bunu veriyor mu? Evet, Connection üzerinden.** Kilitli sürüm
0.7.18; connect_raw.rs::read_info başlangıçtaki Message::ParameterStatus
name/value’larını HashMap’e ekler, Connection::new bu map’i alır.
Connection::parameter(name) → Option<&str> public API’si vardır; sonraki
status mesajları da Connection map’ini günceller. Dolayısıyla özel bir
connection manager startup sırasında `connection.parameter("search_path")`
ile gerçek backend değerini yakalayabilir. PG 18.7’nin gerçekten search_path
status gönderdiğinin ham wire delili §0.3’te. Bu, SHOW çıktısı varsayımı değildir.

**Mevcut havuz bunu dışarı vermiyor:** kilitli bb8-postgres 0.8.1 connect()
(client,connection) alır, Connection’ı tokio::spawn içinde await eder, yalnız
Client döndürür. Client’ta bu parameter API’si yoktur.
[Bağımlılık kaynak kesitleri, satırları ve kaynak SHA-256’ları](evidence-8b1c/http-driver-parameter-status-source.txt).

**Karar:** yakalanabilirlik mümkün; HTTP’den değiştirilemezlik kanıtlanmadı.
Ayrıca policy anında hangi pool bağlantısının yürütüleceği belli değil.
Bu yüzden üretimde path/role None ve nitelenmemiş ilişkilerde Approval
korundu; production için sabit public veya pool-geneli startup path
atanmadı. Test enjeksiyonu cfg(test) ile sınırlıdır. §11’e FINDING yazıldı;
kullanıcı kararı bekleniyor.

### §13.5 Kontrol 5 — CI’ın birebir clippy komutu

`.github/workflows/ci.yml` offline işiyle birebir komut:
`cargo clippy --locked --workspace -- -D warnings`.
İlk koşum exit **101**: eklediğim http_session_parameters(&state)
çağrılarının zaten referans olan iki handler’da needless_borrow oluşturduğu
4 hata. Bunlar düzeltilince exit **0**; son tekrar da exit **0**.
All-targets çalıştırılmadı; tabandan gelen all-targets lintlerine dokunulmadı.
Yerel rustc/cargo 1.100.0, CI toolchain tanımı 1.95.0’dır; komut aynıdır,
CI makinesinde çalıştırıldı iddiası yoktur. cargo fmt --all ve son
cargo fmt --all -- --check exit 0; git diff --check exit 0.

### §13.6 Kontrol 6 — workspace, tüm devam koşumları ve G

Son `cargo test --locked --workspace --no-fail-fast`:
**918 passed / 4 failed / 105 ignored, exit 101**.
Lib **468 passed / 3 failed**, PG golden **7 passed**, MySQL golden **4 passed**.
Başarısız hedefler yalnız varux-db-guard lib ve protocol-mysql phase_g1_fixes.
Dört kırmızı: §13.2’deki üç PREPARE testi ve
`g1_downstream_strip_preferred_sends_no_sslrequest` (Python
ModuleNotFoundError: No module named 'pymysql'). Paket kurulmadı, MySQL’e
dokunulmadı. MySQL golden kanonik byte’ları da eski 12 satırla aynı kaldı.

PG_IR_VERSION **0**, protocol-pg-invariants/**3** ve eski effective policy id
zinciri korundu (`crates/axis-policy/src/effective_policy.rs`). **G yapılmadı**:
üç gerçek davranış değişikliği adayı ve HTTP kanıt boşluğu var; ayrıca dry-run
adımı durma yüzünden bekliyor. DURDU başlığı kaldırılmadı.

İlk koşumlar, compile/lint/test kırmızıları dahil devamın tüm cargo koşumları:

| Koşum | Komut | Exit | Passed | Failed | Ignored | Ham çıktı |
|---|---|---:|---:|---:|---:|---|
| test-035-pg-golden-complete-fixture | `cargo test --locked --test golden_decision_corpus -- --nocapture` | 0 | 7 | 0 | 0 | [raw](evidence-8b1c/test-035-pg-golden-complete-fixture-raw.txt) |
| test-036-http-pgwire-fixture | `cargo test --locked --lib -- --nocapture` | 101 | 464 | 5 | 0 | [raw](evidence-8b1c/test-036-http-pgwire-fixture-raw.txt) |
| test-037-http-pgwire-fixture-fixed | `cargo test --locked --lib -- --nocapture` | 101 | 467 | 3 | 0 | [raw](evidence-8b1c/test-037-http-pgwire-fixture-fixed-raw.txt) |
| test-038-workspace-stop-state | `cargo test --locked --workspace --no-fail-fast` | 101 | 917 | 4 | 105 | [raw](evidence-8b1c/test-038-workspace-stop-state-raw.txt) |
| test-039-http-fail-closed | `cargo test --locked --lib query_missing_catalog_or_session_path_requires_approval -- --nocapture` | 101 | 0 | 1 | 0 | [raw](evidence-8b1c/test-039-http-fail-closed-raw.txt) |
| test-040-http-fail-closed-fixture-fixed | `cargo test --locked --lib query_missing_catalog_or_session_path_requires_approval -- --nocapture` | 0 | 1 | 0 | 0 | [raw](evidence-8b1c/test-040-http-fail-closed-fixture-fixed-raw.txt) |
| test-041-workspace-final | `cargo test --locked --workspace --no-fail-fast` | 101 | 918 | 4 | 105 | [raw](evidence-8b1c/test-041-workspace-final-raw.txt) |
| test-042-pg-golden-frozen-fixture | `env -u AXIS_PG_CATALOG_SOCKET cargo test --locked --test golden_decision_corpus -- --nocapture` | 0 | 7 | 0 | 0 | [raw](evidence-8b1c/test-042-pg-golden-frozen-fixture-raw.txt) |
| clippy-035-ci-exact | `cargo clippy --locked --workspace -- -D warnings` | 101 | 0 | 0 | 0 | [raw](evidence-8b1c/clippy-035-ci-exact-raw.txt) |
| clippy-036-ci-exact-fixed | `cargo clippy --locked --workspace -- -D warnings` | 0 | 0 | 0 | 0 | [raw](evidence-8b1c/clippy-036-ci-exact-fixed-raw.txt) |
| clippy-037-ci-exact-final | `cargo clippy --locked --workspace -- -D warnings` | 0 | 0 | 0 | 0 | [raw](evidence-8b1c/clippy-037-ci-exact-final-raw.txt) |
| test-043-mysql-golden-unchanged | `cargo test --locked -p protocol-mysql --test golden_decision_corpus -- --nocapture` | 0 | 4 | 0 | 0 | [raw](evidence-8b1c/test-043-mysql-golden-unchanged-raw.txt) |

MySQL devam hash’i de 12/12 byte eşit:
`42712847432d49b389fdc2808b013ed357f8a27005f79573e2235fc85e290e90`.
`summarize-evidence.py` artık eski test-030 farklarını tarihsel tutarken
pg_restored_live/pg_restored_fixture/mysql_continuation hash’lerini ayrıca
üretir ve eski byte’lara eşitliği assert eder; devamda exit 0 ile çalıştırıldı.

Kaynak/fixture commit’i: `41edf17` (author ve committer:
Selman Vural <vuralselman00@gmail.com>, Co-Authored-By yok).
Ham testler başlangıç HEAD üstündeki aynı kaynak ağacında çalıştırıldı;
commit yalnız bunları kaydetti. Kanıt ve rapor ayrı commit’te kaydedilir.

### §13.7 000aac2 üstündeki devam — yeni dry-run kırmızısında DUR

Başlangıç HEAD `000aac2d31e552e4db21422308b24f424d4f0b05`, dal
`faz8/pg-ir-cutover`, çalışma ağacı temizdi. 7 Aralık 2026 devamı; push/PR yok.
Kaynak commit'i **`1cc530c`** bir **WIP/kırmızı durum kaydıdır**; tamamlanmış
kesme veya üretime hazır sürüm değildir. Author/committer Selman Vural
<vuralselman00@gmail.com>, Co-Authored-By yok.

#### §13.7.1 Kontrol 1 — PREPARE lifecycle ve mevcut üç test

`evaluate_effects_referential` PREPARE wrapper'ını veya prepared command=Prepare
bağlamını Read/Read, yalnız db hedefi, Unknown scope ve
`prepared_statement_lifecycle` sinyaliyle değerlendirir. İç SQL'in effect
projeksiyonu ve IR floor'u kayıt aşamasında policy kararına katılmaz.
EXECUTE bağlamı bu ayrımın dışında kalır; session.rs'deki iki SQL EXECUTE
ve listener HTTP EXECUTE çağrıları köprüde kalmıştır. HTTP kayıt cevabının
mevcut davranışı (iç sınıflandırma başarılıysa kayıt/Allow) değiştirilmedi.

Mevcut üç testin assert'leri değiştirilmedi:

| Test (`pgwire::tests::`) | Son lib koşumu |
|---|---|
| `test_execute_prepared_uses_inner_sql_template_for_policy` | PASS; PREPARE kayıt, EXECUTE reddi/42501 |
| `test_prepare_via_extended_query_has_zero_wire_parameters` | PASS; kayıt ve wrapper parameter_count=0 |
| `pg_cte_sql_prepare_execute_rechecks_inner_query` | FAIL; PREPARE'e ulaşmadan baseline policy yüklemesi `PolicyDryRunFailed` |

Kayıt öncesi mevcut hard-deny korunur: pgwire
`PreparedSqlState::new` (`src/pgwire/sql_prepared.rs:39`) iç SQL'i
`analyze_sql` ile kontrol eder; HTTP `handle_prepare_command` ve dry-run
`dry_run_prepare` da iç SQL analiz hatasında kayıt yapmaz. RED vb. mevcut
classifier redleri kaldırılmadı; yeni kayıt invariant'ı/izin listesi eklenmedi.
Bridge'in classifier invariant'ı da yerinde durur. Bu paragraf kaynak
incelemesidir; kayıt hard-deny için yeni bir regresyon testi yazılmadı.

**Eksik zorunlu kanıtlar:** Üç yolun EXECUTE'ta IR+katalog aldığını gösteren
yeni test, PREPARE/EXECUTE çiftleri için ir_looser=0 harness'i ve EXECUTE
köprüsünü geçici legacy yapıp kırmızı veren negatif kontrol **yapılmadı**.
Eski risky_delete testinin geçmesi tek başına IR+katalog kanıtı sayılmıyor;
legacy write default'u da onu reddedebilir. Üç eski testin tamamı yeşil
ilan edilmedi. Önceki 450×2 harness'in ir_looser=0 sonucu yeni çiftler için
kanıt olarak kullanılmadı.

#### §13.7.2 Kontrol 2 — HTTP search_path sınırı

Bu konuda kod yazılmadı. Üretim path/role=None davranışı korundu.

**HTTP /query'de şema yazılmamış sorgular Approval'a düşer; çözüm (HTTP'de RESET ALL kapatma + bağlantı başına search_path yakalayan bb8 manager) 8B-2'ye ait.**

Buradaki Approval, policy veya invariant'ın daha sıkı Block verdiği
sorguları gevşetmez; eksik oturum kanıtının floor'unu ifade eder.

#### §13.7.3 Kontrol 3 — dry-run kesmesi, yeni kırmızı ve DUR nedeni

Önceki :222 ve :337 evaluator çağrıları artık
`evaluate_pg_with_evaluator` üzerinden aynı resolver/projeksiyon/floor/
invariant/max yoluna gider. Bu yardımcı evaluator alır; aktif istek yolu
`evaluate_pg` de aynı yardımcıyı çağırır. Önizlemenin katalog/path/rol
kanıtı yoktur; üçü None geçirilir. Yapısal test 7 session + 3 HTTP +
2 dry-run = **12** noktayı ve dry-run'da doğrudan evaluate kalmadığını
zorlayacak şekilde genişletildi; **5/5 geçti**.

İlk lib koşumu **457 passed / 14 failed, exit 101** oldu. Yeni gerçek
çakışma `src/policy/manifest.rs::dry_run_activation_corpus` üzerinden gelir:
`activation_cases()` içindeki `scoped_order_update_allowed` sorgusu
`UPDATE orders SET status = 'reviewed' WHERE id = 1 AND tenant_id = 'acme'`
için `Some(Allow)` ister. Aynı final dry-run artık katalog/path kanıtı olmadan
baseline'da **RequireApproval / pg_effects_unknown**, bazı test policy'lerinde
schema'sız IR target projeksiyonunda **Block / policy_default_deny** üretir.
Bu statik Allow kabulü yeni final önizleme kararıyla uyuşmaz.
`unsafe_candidate_dry_run_fails` da artık IR floor'unun maskelediği
ALLOW-all policy için `unsafe_policy_candidate_allowed` beklenen hatasını
bulamaz. Bu, yalnız test assert'i değil policy yükleme/aktivasyon davranışıdır.

Kullanıcının “beklenti değiştirmeyi gerektiren yeni bir kırmızı ... dur ve
raporla” talimatı uygulandı. Aktivasyon beklentisi, korpus SQL'i veya
fixture değiştirilmedi; fail-closed floor'a istisna yazılmadı; aktivasyon
kontrolünü legacy'ye ayıran yeni bir tasarım uygulanmadı. **Normal SQL +
PREPARE gerçek HTTP istek/önizleme karar eşitliği testi yazılmadı.**
Fonksiyonların ortak köprü kullanması bu entegrasyon testinin yerine geçmez.

#### §13.7.4 Kontrol 4 — workspace, CI clippy ve golden

| Koşum | Komut | Exit | Passed / failed / ignored |
|---|---|---:|---|
| test-044 | `cargo test --locked --lib -- --nocapture` | 101 | 457 / 14 / 0 |
| test-045 | `cargo test --locked --workspace --no-fail-fast` | 101 | **879 / 43 / 105** |
| test-046 | `cargo test --locked --test golden_decision_corpus --test pg_ir_cutover_bridge -- --nocapture` | 101 | 2 / 5 / 0; ilk hedef kırmızı, bridge bu komutta çalışmadı |
| test-047 | `cargo test --locked -p protocol-mysql --test golden_decision_corpus -- --nocapture` | 0 | 4 / 0 / 0 |
| test-048 | `cargo test --locked --test pg_ir_cutover_bridge -- --nocapture` | 0 | 5 / 0 / 0 |
| clippy-038 | **`cargo clippy --locked --workspace -- -D warnings`** | **0** | — |

Komut/exit/süre ve sayılar her koşumun `*-result.json` dosyasında,
stdout/stderr değiştirilmeden aynı adlı `*-raw.txt` dosyasındadır:
[test-044](evidence-8b1c/test-044-lifecycle-dryrun-lib-raw.txt),
[test-045 workspace](evidence-8b1c/test-045-workspace-stop-raw.txt),
[test-046 PG golden](evidence-8b1c/test-046-pg-golden-bridge-stop-raw.txt),
[test-047 MySQL golden](evidence-8b1c/test-047-mysql-golden-stop-raw.txt),
[test-048 bridge](evidence-8b1c/test-048-twelve-sites-stop-raw.txt),
[clippy-038](evidence-8b1c/clippy-038-ci-exact-stop-raw.txt).

Workspace'te 8 hedef kırmızı; [hedef envanteri](evidence-8b1c/workspace-stop-failed-targets.json).
43 test kırmızısının 42'si bu aktivasyon çakışmasıyla ilişkilidir
(lib 14, audit_serde_fixture 1, PG golden 5, pg_dml_write_cte 16,
pg_effects_shadow 1, pg_function_gate 4, policy_registry 1).
Kalan tek MySQL kırmızısı aynı `g1_downstream_strip_preferred_sends_no_sslrequest`:
`ModuleNotFoundError: No module named 'pymysql'`. Paket kurulmadı,
MySQL koduna/beklentilerine dokunulmadı.

Golden kanonik biçimi byte sort + LF + son newline yok olarak korundu:

- **Güncel MySQL:** 12/12 satır,
  `42712847432d49b389fdc2808b013ed357f8a27005f79573e2235fc85e290e90`, aynı.
- **Son doğrulanmış PG (`000aac2` öncesi test-042):** 50/50 satır,
  `f3002a84d4258f0e466149a9bae9c902aa8d08c7aaa7256eacaffc9b41ee05b9`.
- **Güncel PG:** 0/50 satır; policy yüklemesi başarısız olduğu için güncel
  hash **üretilemedi**. Boş çıktının SHA-256'sı golden hash diye verilmedi;
  eski hash'i bu WIP ağacında yeniden doğrulanmış saymak doğru değildir.
  Golden fixture/beklentileri değiştirilmedi.

[Satır sayıları ve hash doğrulama kaydı](evidence-8b1c/golden-stop-verification.json).
`cargo fmt --all -- --check` ve kaynak değişiklikleri için `git diff --check`
exit 0. Ham kanıtlar commit'e alındıktan sonra `git diff 000aac2 HEAD --check`
exit 2: test-045/test-046 stdout'unda üç trailing whitespace, test-047/test-048
stdout'unda iki EOF boş satırı. Ham çıktı değiştirilmediği için bunlar
korundu; kaynak whitespace/lint hatası değildir.
İlk `cargo check --locked -q` denemesinde evaluator wrapper türü ile
axis_policy evaluator türü karıştı (E0308); import düzeltilerek derleme
geçti. Bu derleme hatası beklenti değişikliğiyle giderilmedi.

#### §13.7.5 Kontrol 5 — G ve commit durumu

**G uygulanmadı.** `PG_IR_VERSION=0`, `protocol-pg-invariants/3`, shared
engine ve MySQL invariant kimlikleri aynı. Yeni effective policy id zinciri
üretilmedi; ilgili kaynak dosyası `000aac2` ile aynı. PREPARE kanıtları ve
dry-run eşitliği tamamlanmadığı, aktivasyon kırmızıları bulunduğu için
G kapısı yeşil değildir.

Kaynak WIP commit'i `1cc530c`; bu bölüm ve ham kanıtlar ayrı takip
commit'inde kayıtlıdır. Sonraki adım için açık karar alanı: aktivasyonun
katalogsuz policy-only güvenlik kontrolü ile gerçek final önizleme kararının
nasıl ayrılacağı/kanıtlanacağı; mevcut kabul beklentileri bu devamda
gevşetilmedi. Bu karar alınmadan tamamlandı/deploy hazır denemez.

### §13.8 cd75174 üstündeki devam — aktivasyon ayrımı, zorunlu kanıtlar ve G

Başlangıç HEAD `cd7517456d1f3670292518c9e65c44ca0b66ee95`, dal
`faz8/pg-ir-cutover`, çalışma ağacı temizdi. Depo aynı; 7 Aralık 2026.
Push/PR yok. Kaynak commit'leri **`e181686`** (aktivasyon/önizleme ayrımı ve
kanıt testleri), **`12224c7`** (G). Her ikisinin author/committer'ı
Selman Vural <vuralselman00@gmail.com>; Co-Authored-By yok.

#### §13.8.1 Kontrol 1 — aktivasyon POLICY-ONLY, önizleme nihai köprü

`dry_run_policy_only` ayrı giriş noktasıdır; `Evaluation::PolicyOnly`
seçimiyle yalnız legacy `PolicyEvaluator::evaluate` çalıştırır. Ortak parser,
classifier ve sonuç oluşturma kodu korunur; bu mod katalog resolver'ına,
IR karar tabanına veya Unknown floor'una girmez. Böylece `000aac2`'deki
legacy dry-run evaluator semantiği kullanılır. Kod yorumu nedeni açıklar:
aktivasyon policy'nin en gevşek halini ölçmelidir; yalnız sıkılaştıran,
backend kanıtına bağlı runtime floor'ları ALLOW-all policy'yi maskeleyemez.

`dry_run_activation_corpus` artık bu ayrı fonksiyonu çağırır. Dört aktivasyon
girişi (main.rs startup, manifest.rs yükleme, listener aktivasyon kontrolü,
axis-phase1-policy-report) aynı korpus fonksiyonunu kullanmaya devam eder.
`activation_cases` ve `unsafe_candidate_dry_run_fails` **değiştirilmedi**.
İlk ayrım koşumu test-049: **471/471 lib testi geçti**.

`dry_run_policy`/`dry_run_policy_with_catalog` önizlemesi
`evaluate_pg_with_evaluator` üzerinden nihai resolver/projeksiyon/floor/
invariant/max kararını kullanır. `PreviewCatalog` aynı resolver/path/rol
kanıtını taşır. `/policy/dry-run` current ve candidate dalları bunu AppState
üzerinden geçirir. Üretim HTTP path/role=None sınırı korunur; bağlantı
search_path'i için yeni üretim kanıtı veya havuz yöneticisi eklenmedi.

Yapısal test **7 session + 3 HTTP + 2 dry-run = 12** köprü noktasını zorlar.
Ek olarak aktivasyonun `dry_run_policy_only` çağırmasını, preview girişini
veya `evaluate_pg` çağırmamasını ve policy-only evaluator dalını zorlar.
Test-053 ve son workspace'te **5/5 bridge testi geçti**.

#### §13.8.2 Kontrol 2 — üç PREPARE yolunda EXECUTE IR+katalog kanıtı

Yeni testler:

- `pgwire::tests::prepared_execute_catalog_proof_simple`:
  SQL simple PREPARE → SQL simple EXECUTE.
- `pgwire::tests::prepared_execute_catalog_proof_extended`:
  Extended Parse/Bind/Execute/Sync ile PREPARE → Extended Parse/Bind üzerinden
  SQL EXECUTE; mevcut Bind değerlendirme noktası kullanılır.
- `gate::listener::tests::prepared_execute_catalog_proof_http`:
  gerçek `/query` router'ında PREPARE → HTTP SQL EXECUTE.

Yalnız yeni testlerin kullandığı katalog, `orders` → `payments`
ON DELETE/UPDATE CASCADE kenarı taşır. Policy tüm read/write/DDL default'larını
Allow yapar, yalnız `payments` hedefini `cascade_child_blocked` ile Block eder.
Doğrudan `DELETE FROM orders WHERE id=1` legacy evaluator'da **Allow**
olduğunu her test ayrıca assert eder. Katalog kapanışı `payments` Write
hedefini ekleyince EXECUTE **Block** olur; bu karar legacy'nin tek başına
verebileceği bir ret değildir. Sahte katalog diğer eski testlere yayılmaz.

Üçünde de PREPARE kaydı başarıyla tamamlanır. İki pgwire yolunda **42501**,
`cascade_child_blocked`, BLOCK policy olayı ve iletim sınırı assert edilir:
simple'da sıfır backend byte; extended'de Bind iletilmez (yalnız Parse ve
mevcut sentetik abort Execute/Sync trafiği). HTTP'de **403/BLOCK**, aynı
reason ve backend dispatch olayı bulunmaması assert edilir.

Mevcut üç PREPARE testinin beklentileri aynen korunarak üçü de geçti.
`pg_cte_sql_prepare_execute_rechecks_inner_query` özellikle **42501** ve
**cte_write_blocked** kontrolünü geçer. Kayıt öncesi iç SQL classifier
hard-deny kontrolü önceki gibi korunur (§13.7.1); bu devam onu değiştirmez.

[Restorasyon sonrası tam lib çıktısı](evidence-8b1c/test-055-restored-lib-raw.txt):
**476/476 passed**, yeni üç kanıt ve eski CTE dahil.
[Seçili test envanteri](evidence-8b1c/validation-13-8-summary.json).

#### §13.8.3 Kontrol 3 — PREPARE/EXECUTE çift harness'i

`gate::test_catalog::prepared_pairs_final_decision_harness` iki policy
(cascade-child Block ve ALLOW-all), üç katalog hali (bağımlılıksız, FK cascade,
yok), path var/yok ve dört iç SQL şeklini birleştirir. SQL'ler nitelenmemiş
DELETE, açık public DELETE, write CTE ve SELECT'tir. Her kombinasyon hem
Prepare lifecycle hem Execute/inner SQL context'iyle çalışır.

**48 çift / 96 nihai karar: equal=65, ir_stricter=31, ir_looser=0.**
Legacy ve IR tarafları policy/invariant sonrası karşılaştırılır; max sonucu
ayrıca yazılır. PREPARE iç etki/floor projeksiyonuna girmez. EXECUTE'ta
katalog yok/path yok floor'ları ve FK kapanışı karşılaştırmaya dahildir.
Ham satırlar `PREPARED_PAIR`, son satır `PREPARED_PAIR_SUMMARY` prefix'ini taşır;
hiçbir satır filtrelenmez. [Ham harness](evidence-8b1c/test-055-restored-lib-raw.txt).

#### §13.8.4 Kontrol 4 — gerçek legacy-only negatif kontrol ve geri yükleme

Geçici kaynak mutasyonunda yalnız üç EXECUTE değerlendirmesi legacy yapıldı:
session.rs `handle_simple_prepared_execute`,
`forward_extended_prepared_execute_bind` ve listener `handle_execute_command`.
PREPARE köprüsü ve test beklentileri değiştirilmedi. Mutasyonun gerçek diff'i
[execute-legacy-negative.patch.txt](evidence-8b1c/execute-legacy-negative.patch.txt).

`cargo test --locked --lib prepared_execute_catalog_proof -- --nocapture`
mutasyonla **0 passed / 3 failed, exit 101** verdi:

| Yol | Ham kırmızı |
|---|---|
| SQL simple | `backend.written.is_empty()` false; EXECUTE byte'ları backend'e gitti |
| Extended | frontend tags `[P,B,E,S]`, beklenen `[P,E,S]`; Bind iletildi |
| HTTP | status **200**, beklenen **403** |

[Değiştirilmemiş ham negatif çıktı](evidence-8b1c/test-054-execute-legacy-negative-raw.txt).
Bunlar beklenen kasıtlı negatif kontroldür; üretim regresyonu olarak saklanmadı.
Python `finally` her iki dosyayı byte'larıyla geri yükledi;
[SHA-256 ve restored=true kanıtı](evidence-8b1c/execute-negative-restoration.json).
Ardından test-055 lib **476/476** yeşil, bridge yapısal sayıları da tekrar
7+3+2 oldu. Mutasyon kaynak commit'lerinde bulunmaz.

#### §13.8.5 Kontrol 5 — `/policy/dry-run` / gerçek HTTP istek eşitliği

`preview_matches_http_final_with_identical_catalog_and_session`, aynı AppState
ve aynı router üzerinden iki endpoint'e istek gönderir. Aynı policy,
actor/app/tenant/env/session ve aynı katalog+path+rol kanıtı kullanılır.
`current` ve `candidate` modlarında üç SQL şekli sınanır:

| SQL | Önizleme = gerçek `/query` nihai kararı |
|---|---|
| `DELETE FROM orders WHERE id=1` | BLOCK / cascade_child_blocked (FK kapanışı) |
| `SELECT * FROM orders LIMIT 1` | ALLOW (katalog kanıtıyla Unknown temizlenir) |
| `PREPARE preview_delete AS DELETE FROM orders WHERE id=1` | ALLOW / prepared_statement_registered (kayıt lifecycle) |

**6/6 karşılaştırmada decision, reason_code ve matched_rule eşittir**.
Önizlemede would_execute=false, audit_written=false ayrıca assert edilir.
SELECT kontrolü, önizlemeye katalog verilmeden bırakılırsa Approval'a
düşeceğinden yalnız iki Block sonucunu karşılaştıran zayıf bir test değildir.
[PREVIEW_HTTP_EQUALITY ham satırları](evidence-8b1c/test-055-restored-lib-raw.txt).

Üretim sınırı değişmez: **HTTP /query'de şema yazılmamış sorgular Approval'a
düşer; çözüm (HTTP'de RESET ALL kapatma + bağlantı başına search_path yakalayan
bb8 manager) 8B-2'ye ait.** Bu, daha sıkı policy/invariant Block'unu gevşetmez.
Testlerdeki oturum kanıtı cfg(test) enjeksiyonudur; üretim desteği iddiası değildir.

#### §13.8.6 Kontrol 6 — golden hash'ler, workspace ve CI clippy

G sonrasında [test-058](evidence-8b1c/test-058-both-golden-final-raw.txt)
PG **7/7**, MySQL **4/4** geçti. 8A kanonik biçimi (UTF-8 byte sıralama,
LF, son newline yok) ile eski kanonik dosyalarla **bayt eşitlik** assert edildi:

| Protokol | Satır | SHA-256 |
|---|---:|---|
| PG | **50/50** | `f3002a84d4258f0e466149a9bae9c902aa8d08c7aaa7256eacaffc9b41ee05b9` |
| MySQL | **12/12** | `42712847432d49b389fdc2808b013ed357f8a27005f79573e2235fc85e290e90` |

[Hash/bayt eşitliği](evidence-8b1c/golden-13-8-verification.json),
[PG kanonik](evidence-8b1c/pg-13-8-canonical.txt),
[MySQL kanonik](evidence-8b1c/mysql-13-8-canonical.txt).

İlk test-052 golden koşumu **5 passed / 2 failed** idi: `run-test.py`, ignored
`fixture-runtime.json` içindeki önceki kapanmış `/tmp/axis-8b1c-04umd0sx/sock`
soketini hâlâ ortam değişkeni olarak veriyordu. Resolver frozen fixture
yerine kapalı canlı kataloğu seçti; 50 satırın hash'i
`a3ae5484123d54c98a669a78c8fa1e44d994d80f9ff7cb1eb1e65adc0050ea2a`
oldu. Bu çıktı golden olarak kabul edilmedi. Kod, fixture veya beklenti
byte'ı değiştirmeden `env -u AXIS_PG_CATALOG_SOCKET` ile **mevcut** frozen
fixture seçilince test-053 **12/12** (PG 7 + bridge 5), 50/50 satır eskiyle
bayt eşit oldu. G öncesi [hash kanıtı](evidence-8b1c/pg-before-g-verification.json).
Son workspace ve test-058 aynı açık ortam temizliğini kullanır. Canlı PG
bu devamda başlatılmadı; frozen fixture ile doğrulama yapıldı.

**Son workspace komutu:** ortam temizliğinden sonra
`cargo test --locked --workspace --no-fail-fast`.
**926 passed / 2 failed / 105 ignored, exit 101**.
[Ham çıktı](evidence-8b1c/test-057-workspace-final-raw.txt),
[komut/süre/sayım](evidence-8b1c/test-057-workspace-final-result.json).
Önceki 42 aktivasyon kırmızısı giderildi. Giderilmeyen/yeni kırmızıların
**tamamı tek tek** şunlardır:

1. `axis-policy --test phase5a3_identity`:
   `protocol_identity_tracks_mysql_history_and_pg_function_gate`.
   `crates/axis-policy/tests/phase5a3_identity.rs:9`, gerçek
   `protocol-pg-invariants/4`, beklenen **/3**. Aynı testin daha aşağıdaki
   PG effective identity beklentisi de `/3 + IR 0` değerine sabitlenmiştir.
   G'nin istenen `/4 + IR 1` değeriyle eski test beklentisi uyuşmaz.
   Kullanıcının **beklenti değiştirmeyi gerektiren yeni kırmızıda DUR**
   talimatı uygulandı; bu dosya/expectation değiştirilmedi ve sonraki kaynak
   uygulamasına geçilmedi. Bu test çevresel diye gizlenmedi.
2. `protocol-mysql --test phase_g1_fixes`:
   `g1_downstream_strip_preferred_sends_no_sslrequest`.
   Aynı **ModuleNotFoundError: No module named 'pymysql'**. Çevresel;
   paket kurulmadı, kaynak veya beklenti değiştirilmedi.

**CI'ın birebir clippy komutu:**
`cargo clippy --locked --workspace -- -D warnings`, **exit 0**.
[Son ham clippy](evidence-8b1c/clippy-040-ci-exact-final-raw.txt).
`cargo fmt --all -- --check` ve kaynak commit aralığı
`git diff cd75174 12224c7 --check` exit 0. Ham test stdout'ları boş satır ve
whitespace dahil değiştirilmeden saklanır.

#### §13.8.7 Kontrol 7 — G, effective policy id zinciri ve commit'ler

G **uygulandı**, fakat son eski identity testi nedeniyle tüm workspace
yalnız çevresel kırmızıya inmiş değildir; sürüm tamamlandı/üretime hazır
ilan edilmez. Değerler:

- PG_IR_VERSION **1**, `protocol-pg-invariants/4`.
- Shared engine **axis-decision-engine/1**, contract IR **2**, MySQL
  invariant **protocol-mysql-invariants/10**; değişmedi.

Gerçek aktif baseline bundle
`b9040611f11c45bc038c0d1b3a29dc2e45d18d6aa0d8319c6abcc29ba2c91800`
için yeni sabitlenmiş kimlik zinciri testi **geçer**:

| Kimlik | Değer |
|---|---|
| PG önce (/3, IR 0) | `ded817ca9d6cb86e1e0e6c1646107e8e3ece4f0e01721bbc9b81b5784e069b0f` |
| PG sonra (/4, IR 1) | `811597474a8ab87ff2b5e8c7518d84a0d7dc5a1dabcd525377432527c1d16f4a` |
| Aynı bundle için MySQL (/10, IR 2), değişmedi | `6d756d1a3abd84ae069c2e37c32aa36fc0bd9987c3d4d30ccb3e7de605046606` |

[Test-056 kimlik ham çıktısı](evidence-8b1c/test-056-identity-chain-raw.txt).
Yeni test eski PG hash'ini açık `/3 + 0` girdisiyle hesaplar, yeni aktif PG
hash'ini sabit beklenen değere bağlar ve MySQL hash'ini ayrıca sabitler.
Mevcut eski identity testinin beklentisi değiştirilmez. MySQL kaynak ağacı
ve golden korpusu `cd75174` ile aynıdır; yalnız ortak identity dosyasının
PG sabitleri ve eklenen kimlik testi değişti.

Devamın koşum envanteri (komutlar `*-result.json`, ham stdout/stderr
aynı adlı `*-raw.txt` dosyasındadır):

| Koşum | Sonuç |
|---|---|
| test-049-policy-only-lib | 471/0/0, exit 0 |
| test-050-pgwire-catalog-proof | 2/0/0, exit 0 |
| test-051-prepared-harness-equality | 476/0/0, exit 0 |
| test-052-pg-golden-before-g | 5/2/0, exit 101; kapalı canlı fixture soketi |
| test-053-pg-golden-frozen-before-g | 12/0/0, exit 0; aynı kaynak, frozen fixture |
| test-054-execute-legacy-negative | 0/3/0, exit 101; kasıtlı legacy mutasyonu |
| test-055-restored-lib | 476/0/0, exit 0; kaynak geri yüklendi |
| test-056-identity-chain | 1/0/0, exit 0 |
| test-057-workspace-final | 926/2/105, exit 101 |
| test-058-both-golden-final | 11/0/0, exit 0 |
| clippy-039-ci-exact | exit 0 |
| clippy-040-ci-exact-final | exit 0 |

Kaynak commit'leri `e181686` ve `12224c7`; §13.8 ve ham kanıtlar ayrı
dokümantasyon commit'ine kaydedilir. Commit'lerin tamamı istenen kimliktedir;
push/PR yok. [Makine okunur son özet](evidence-8b1c/validation-13-8-summary.json).

### §13.9 8B-1c kapanışı — onaylı kimlik beklentisi ve son doğrulamalar

Başlangıç HEAD **`4034537`**, dal `faz8/pg-ir-cutover`, çalışma ağacı temizdi.
7 Aralık 2026. Push/PR yok. Onaylı test değişikliği commit'i **`619b37a`**;
author ve committer Selman Vural <vuralselman00@gmail.com>, Co-Authored-By yok.
Bu bölüm ve son ham kanıtlar ayrı dokümantasyon commit'inde kaydedilir.

#### §13.9.1 Kontrol 1 — yalnız onaylı identity beklentisi

`crates/axis-policy/tests/phase5a3_identity.rs` dosyasında yalnız dört satır
değişti:

- `AXIS_PG_INVARIANT_VERSION` beklentisi `protocol-pg-invariants/4`.
- `pg_before` önceki kimlik olan `/3 + "0"` girdisini kullanır.
- `pg_after` beklentisi
  `compute_effective_policy_id("bundle", &["protocol-pg-invariants/4"], "axis-decision-engine/1", "1")`.
- `assert_ne!(pg_before, pg_after)` korunur.

MySQL beklentileri ve tüm tarihsel `println!` satırları byte olarak aynıdır.
Başka test, fixture veya beklenti değiştirilmedi; üretim kaynakları ve
G kimlik sabitleri de değişmedi. Aktivasyon korpusu ve PREPARE kanıtları
önceki haliyle korunur. [Dar kapsam doğrulaması](evidence-8b1c/scope-13-9-verification.json).

`protocol_identity_tracks_mysql_history_and_pg_function_gate` son workspace'te
**PASS**. Önceki §13.8 durma nedeni kullanıcı tarafından onaylanan bu
beklenti değişikliğiyle kapandı.

#### §13.9.2 Kontrol 2 — workspace --no-fail-fast

Komut:

```sh
env -u AXIS_PG_CATALOG_SOCKET cargo test --locked --workspace --no-fail-fast
```

`run-test.py` önceki kapalı fixture soketini yeniden ortam değişkeni olarak
atayabildiği için `env -u` doğrudan çalıştırılan komutun önündedir; böylece
cargo temizlenmiş ortamı alır ve mevcut frozen golden fixture kullanılır.
Canlı PG başlatılmadı; fixture veya beklenti değiştirilmedi.

**927 passed / 1 failed / 105 ignored, exit 101**.
Tek başarısız test:

`protocol-mysql --test phase_g1_fixes` →
`g1_downstream_strip_preferred_sends_no_sslrequest` →
**ModuleNotFoundError: No module named 'pymysql'**.

Bu bilinen çevresel hata kapsam dışında bırakıldı; paket kurulmadı,
MySQL'e dokunulmadı. **Yeni kırmızı yok.** Diğer tüm workspace hedefleri,
kimlik testi, mevcut PREPARE/CTE testleri, üç EXECUTE IR+katalog kanıtı,
çift harness'i, önizleme eşitliği ve 12 noktalı yapısal test geçti.
[Ham workspace](evidence-8b1c/test-059-workspace-close-raw.txt),
[komut/süre/sayım](evidence-8b1c/test-059-workspace-close-result.json).

#### §13.9.3 Kontrol 3 — CI'ın birebir clippy komutu

CI ile birebir cargo komutu:

```sh
cargo clippy --locked --workspace -- -D warnings
```

**Exit 0.** Koşumda aynı ortam temizliği için komutun önüne
`env -u AXIS_PG_CATALOG_SOCKET` eklendi; cargo argümanları değişmedi.
[Ham çıktı](evidence-8b1c/clippy-041-ci-exact-close-raw.txt),
[sonuç](evidence-8b1c/clippy-041-ci-exact-close-result.json).
`cargo fmt --all -- --check` ve kaynak diff whitespace kontrolü exit 0.
Ham test stdout/stderr dosyaları whitespace dahil değiştirilmeden korunur.

#### §13.9.4 Kontrol 4 — iki golden hash'i

Kapanışta iki protokol birlikte yeniden çalıştırıldı:

```sh
env -u AXIS_PG_CATALOG_SOCKET cargo test --locked -p varux-db-guard -p protocol-mysql --test golden_decision_corpus -- --nocapture
```

**11 passed / 0 failed** (PG 7, MySQL 4), **exit 0**.
Kanonik biçim UTF-8 byte sıralama + LF + son newline yok; yalnız hash
karşılaştırması değil eski kanonik dosyalarla **bayt eşitliği** de doğrulandı.

| Protokol | Satır | SHA-256 | Eşitlik |
|---|---:|---|---|
| PG | **50/50** | `f3002a84d4258f0e466149a9bae9c902aa8d08c7aaa7256eacaffc9b41ee05b9` | byte eşit |
| MySQL | **12/12** | `42712847432d49b389fdc2808b013ed357f8a27005f79573e2235fc85e290e90` | byte eşit |

[Ham golden](evidence-8b1c/test-060-both-golden-close-raw.txt),
[sonuç](evidence-8b1c/test-060-both-golden-close-result.json),
[hash ve eşitlik](evidence-8b1c/golden-13-9-verification.json),
[PG kanonik](evidence-8b1c/pg-13-9-canonical.txt),
[MySQL kanonik](evidence-8b1c/mysql-13-9-canonical.txt).

#### §13.9.5 Kapanış ve sürüm notuna taşınacak açık sınırlar

**8B-1c kapandı.** G, PG_IR_VERSION=1 ve protocol-pg-invariants/4 ile kalır;
§13.8.7'deki yeni effective policy id zinciri geçerlidir. MySQL kimlikleri,
contract IR ve shared engine aynı kalır. §13.8'deki zorunlu kanıtlar ve bu
bölümdeki kapanış kontrolleri kaydedildi. Yeni test/fixture beklentisi
gevşetilmedi; yalnız kullanıcının açıkça onayladığı identity değişikliği yapıldı.

Sürüm notu aşağıdaki sınırları açıkça taşımalıdır; kapanış bunları çözmez:

1. **HTTP nitelenmemiş isimler / 8B-2:** HTTP /query'de şema yazılmamış
   sorgular Approval'a düşer; çözüm (HTTP'de RESET ALL kapatma + bağlantı
   başına search_path yakalayan bb8 manager) **8B-2**'ye aittir. Daha sıkı
   policy veya invariant Block kararı korunur. Üretimde path/role=None.
2. **UpstreamChannel/permit ve Execute yeniden değerlendirmesi / 8B-2:**
   mevcut portal/Bind izin davranışı korunur; Execute'ta yeniden policy
   değerlendirmesi ve permit geçişi bu kapanışın kapsamında değildir.
3. **pg_temp NOT VERIFIED:** örtük temp namespace ve session'a özgü temp
   nesne gölgelemesinin katalog hesabından eksiksiz çözümü kanıtlanmadı.
4. **Non-public path oturum kapatma:** eski public-assumption kontrolü
   non-public backend yolunda oturumu kapatabilir; resolver API desteği bu
   oturumların kabul edildiği anlamına gelmez.
5. **View gövdeleri:** view/matview gövdeleri açılmadı; hedef Unknown kalır.
6. **DDL kapanışı:** DDL bağımlılık kapanışı ve TargetKind::Database kapsam
   dışıdır.
7. **Wildcard ALLOW FINDING:** golden'ın belgelediği wildcard ALLOW açığı
   bu fazda düzeltilmedi; byte eşit golden sonucu açığın kapanması değildir.

[Makine okunur kapanış özeti](evidence-8b1c/validation-13-9-summary.json).
Kaynak/test commit'i `619b37a`; rapor/kanıtlar ayrı takip commit'indedir.
Push/PR yok. Author/committer istenen kimliktedir, Co-Authored-By yok.

### §13.10 CI düzeltmesi — serde_json ve gerçek PG driver kataloğu

7 Aralık 2026. Dal `faz8/pg-ir-cutover`, başlangıç HEAD `c3851bf`, PR #10.
Başlangıç çalışma ağacı temizdi. Lockfile-only güvenlik commit’i `ee1ad54`.
Author/committer Selman Vural <vuralselman00@gmail.com>; Co-Authored-By yok.
Bu bölüm §13.9'un gerçek driver suite'ini
8B-1c üzerinde doğruladığı anlamına gelmediğini açıklar; aşağıdaki koşum
kesme sonrası ilk driver doğrulamasıdır. Push yapılmadı.

#### §13.10.1 CI kırmızısının nedenleri ve değişiklikler

- `serde_json` 1.0.154, RUSTSEC-2026-0649/0650 güvenlik duyurularına takılıyordu.
  `cargo update -p serde_json` ile 1.0.157 seçildi. Komutun mevcut bindgen
  bağımlılık kenarında yaptığı ilgisiz `syn 3.0.10 → 2.0.119` yeniden seçimi
  geri alındı; son Cargo.lock farkı yalnız serde_json sürüm/checksum satırlarıdır.
  Cargo.toml ve deny.toml değişmedi.
- `postgres-drivers` harness'i enforce başlangıcına `AXIS_PG_CATALOG_URL`
  vermiyordu. `src/config/pg_catalog.rs::validate_startup` bunu listener'lar
  açılmadan reddeder; lab modu muafiyeti yoktur. Harness artık Docker PG'de
  `axis_catalog LOGIN NOSUPERUSER NOCREATEDB NOCREATEROLE NOINHERIT
  NOREPLICATION NOBYPASSRLS` oluşturur ve yalnız database CONNECT verir.
  Varsayılan pg_catalog SELECT/EXECUTE yeterlidir; kullanıcı tablolarında
  SELECT/DML/DDL veya writer rol üyeliği verilmez. AXIS_PG_CATALOG_URL ayrı
  katalog hesabını, DATABASE_URL mevcut uygulama hesabını kullanır.
  Kaynak: [minimum katalog hesabı](../../operations/PG_CATALOG_ACCOUNT.md).
- Enforce başlangıç kapısı, lab davranışı, policy, fixture ve test beklentileri
  değiştirilmedi. RELEASE_STATUS.md'ye istenen upgrade notu eklendi.

Ham çıktılar [ci-13-10](evidence-8b1c/ci-13-10/) altında, komut/exit/süre
kayıtları [runs.json](evidence-8b1c/ci-13-10/runs.json) içindedir.
Rust CI ile aynı **1.95.0**; Python yerelde **3.14.10** (CI 3.12), pytest 9.2.0,
psycopg 3.3.9 ve asyncpg 0.32.0. Cargo komutları ve pytest argümanları workflow
ile aynıdır. Önceki koşumlardaki gibi `AXIS_PG_CATALOG_SOCKET` ortamdan kaldırıldı;
canlı olmayan workspace golden testleri mevcut frozen fixture'ı kullandı.
İlk fmt/clippy girişimleri eksik 1.95.0 bileşenleri yüzünden başlamadı; rustfmt
ve clippy kurulduktan sonraki final koşumları aşağıda ayrıca belirtilir.

#### §13.10.2 Kontrol — cargo audit ve cargo deny advisories

`cargo audit`: **exit 0**, serde_json açıkları yok. Mevcut chrono/proc-macro-error2,
lru ve iki yanked crate uyarısı ham çıktıda korunur; “temiz” burada vulnerability
hatası olmaması anlamındadır. [Ham audit](evidence-8b1c/ci-13-10/audit-raw.txt).

`cargo deny check advisories`: **exit 0**, `advisories ok`.
Üç `advisory-not-detected` ignore uyarısı ve yanked uyarıları korunur; ignore'lar
silinmedi veya değiştirilmedi. [Ham deny](evidence-8b1c/ci-13-10/deny-raw.txt).

#### §13.10.3 Kontrol — fmt

`cargo fmt --all -- --check`: **exit 0** (bileşen kurulumu sonrası).
[Final ham çıktı](evidence-8b1c/ci-13-10/fmt-final-raw.txt).

#### §13.10.4 Kontrol — CI'ın birebir clippy komutu

`cargo clippy --locked --workspace -- -D warnings`: **exit 0**.
[Final ham çıktı](evidence-8b1c/ci-13-10/clippy-final-raw.txt),
[final kontrol kaydı](evidence-8b1c/ci-13-10/final-checks.json).

#### §13.10.5 Kontrol — build ve provenance

`cargo build --locked --bins`: **exit 0**.
`python3 scripts/testing/check_build_provenance.py`: **exit 0**, üç PASS.
[Ham build](evidence-8b1c/ci-13-10/build-raw.txt),
[ham provenance](evidence-8b1c/ci-13-10/provenance-raw.txt).

#### §13.10.6 Kontrol — workspace --no-fail-fast

`cargo test --locked --workspace --no-fail-fast`:
**928 passed / 0 failed / 105 ignored**, **exit 0**.
Mevcut venv'de PyMySQL bulunduğu için önceki tek çevresel kırmızı da yoktur.
Beklenti/fixture değiştirilmedi. [Ham workspace](evidence-8b1c/ci-13-10/workspace-raw.txt).

#### §13.10.7 Kontrol — PG ve MySQL golden hash'leri

`cargo test --locked -p varux-db-guard -p protocol-mysql --test golden_decision_corpus -- --nocapture`:
**11 passed / 0 failed**, **exit 0**.
UTF-8 byte sıralama + LF + son newline yok; §13.9 kanonik dosyalarıyla bayt eşitliği:

| Protokol | Satır | SHA-256 | Bayt eşit |
|---|---:|---|---|
| PG | 50 | `f3002a84d4258f0e466149a9bae9c902aa8d08c7aaa7256eacaffc9b41ee05b9` | evet |
| MySQL | 12 | `42712847432d49b389fdc2808b013ed357f8a27005f79573e2235fc85e290e90` | evet |

[Ham golden](evidence-8b1c/ci-13-10/golden-raw.txt),
[hash/bayt doğrulaması](evidence-8b1c/ci-13-10/golden-verification.json).

#### §13.10.8 Kontrol — gerçek postgres-drivers ve zorunlu durma

CI ile birebir komut:

```sh
python -m pytest tests/integration/test_pgwire_real_drivers.py -k 'not jdbc and not prisma' -q
```

**13 failed / 11 passed / 21 deselected**, **exit 1**, 13.87 saniye.
AXIS katalog hesabıyla başladı; artık hata fixture startup kapısında değil,
sorgu kararlarındadır. JDBC/Prisma çalıştırılmadı.
[Ham suite](evidence-8b1c/ci-13-10/drivers-raw.txt),
[makine okunur karar listesi](evidence-8b1c/ci-13-10/driver-decision-stop.json).

Aşağıdaki “eski” sütunu değiştirilmemiş testin beklediği davranıştır; eski commit
üzerinde yeni bir karşılaştırma koşumu yapıldığı iddia edilmez. “Yeni” bu koşumun
ilk başarısız sorgusunun gözlenen kararıdır. Her test ayrı listelenmiştir:

| Test | Eski beklenti | Yeni karar | Sebep / ilk kırılma |
|---|---|---|---|
| `test_psycopg3_mid_query_cancel_reaches_backend_and_connection_recovers` | ALLOW → pg_sleep çalışır, cancel 57014, bağlantı toparlanır | REQUIRE_APPROVAL | pg_sleep çalıştırılmadan approval hatası geldi; QueryCanceled yerine RaiseException. Ham traceback DETAIL alanını kısaltıyor; kesin reason_code bu çıktıda görünmüyor. |
| `test_psycopg3_parameterized_insert_through_proxy` | ALLOW → INSERT ve commit | BLOCK | policy_default_deny: INSERT allow kuralı son karar yolunda eşleşmiyor; ilk yazmada 42501. |
| `test_psycopg3_parameterized_update_through_proxy` | ALLOW → UPDATE 1 ve commit | BLOCK | policy_default_deny: UPDATE allow kuralı son karar yolunda eşleşmiyor; ilk yazmada 42501. |
| `test_psycopg3_repeated_prepared_execution` | ALLOW → altı UPDATE, counter=7 | BLOCK | policy_default_deny: ilk prepared UPDATE 42501; tekrar yürütme aşaması doğrulanamadı. |
| `test_psycopg3_no_raw_parameter_leakage` | ALLOW SELECT/INSERT, DELETE BLOCK, audit gizliliği | BLOCK (INSERT) | policy_default_deny: INSERT aşamasında 42501; sonraki DELETE/audit assertion aşamasına ulaşılmadı. |
| `test_psycopg3_transaction_abort_semantics_after_policy_deny` | İlk UPDATE ALLOW; DELETE BLOCK; sonra 25P02/rollback | BLOCK (ilk UPDATE) | real_driver_batch_update_blocked: yalnız id=1 koşulu batch sınıflanıp mevcut batch deny kuralına takılıyor; transaction-abort senaryosuna ulaşılmadı. |
| `test_function_call_body_is_opaque_to_policy_documented_limitation` | ALLOW → fonksiyon bir satır siler | REQUIRE_APPROVAL | pg_effects_unknown: opaque routine gövdesi kanıtlanmıyor; eski test bu yan etkinin gerçekleşmesini bekliyor. |
| `test_psycopg3_savepoint_recovery_after_policy_deny` | İlk UPDATE ALLOW; DELETE BLOCK; savepoint ile toparlanma | BLOCK (ilk UPDATE) | real_driver_batch_update_blocked: yalnız id=1 koşullu başlangıç UPDATE batch deny alıyor; savepoint senaryosu başlamadı. |
| `test_asyncpg_fetch_with_parameters` | ALLOW → seed satırı [100] | BLOCK | pg_effects_unknown: ilişki okumasının IR/katalog kanıtı bilinmez kalıyor ve extended Bind 42501 veriyor. Ham çıktı alt Unknown listesini içermiyor. |
| `test_asyncpg_repeated_prepared_execution` | ALLOW → prepared UPDATE counter=2, sonra 3 | BLOCK | policy_default_deny: ilk prepared UPDATE allow eşleşmesi yok, 42501. |
| `test_asyncpg_no_raw_parameter_leakage` | ALLOW SELECT/INSERT, DELETE BLOCK, audit gizliliği | BLOCK (INSERT) | policy_default_deny: INSERT 42501; sonraki DELETE/audit assertion aşamasına ulaşılmadı. |
| `test_asyncpg_transaction_abort_semantics_after_policy_deny` | İlk UPDATE ALLOW; DELETE BLOCK; sonra 25P02/rollback | BLOCK (ilk UPDATE) | real_driver_batch_update_blocked: yalnız id=1 UPDATE batch deny alıyor; simple-query bağlantısı kapanınca driver ConnectionDoesNotExistError gösteriyor. |
| `test_asyncpg_savepoint_recovery_after_policy_deny` | İlk UPDATE ALLOW; DELETE BLOCK; savepoint ile toparlanma | BLOCK (ilk UPDATE) | real_driver_batch_update_blocked: yalnız id=1 UPDATE batch deny alıyor; simple-query bağlantısı kapanınca driver ConnectionDoesNotExistError gösteriyor. |

`policy_default_deny` ve `pg_effects_unknown` satırları için daha derin kök neden,
örneğin projeksiyonun hangi hedefte eşleşmediği veya kalan Unknown alt türü,
bu traceback'ten tek başına kanıtlanmaz. Sebep kodları gözlenen haliyle kaydedildi;
bir katalog yetki hatası olduğu varsayılıp ek yetki verilmedi.

**DURULDU:** Katalog kurulumundan sonra kalan 13 kırmızı için test beklentileri,
policy ve üretim karar yolu değiştirilmedi. CI bütünü yeşil değildir; önceki
“8B-1c kapandı” ifadesi gerçek-driver CI doğrulamasının geçtiği anlamına gelmez.
Yeni koşumla kararları kabul ettirme veya kapsamı genişletme yapılmadı.
Upgrade notu: enforce modunda AXIS_PG_CATALOG_URL zorunlu; yoksa AXIS başlamaz.
(§13.11 bu 13 kırmızının kök nedenini teşhis edip düzeltti; §13.10 DUR duruşu
teşhis aşamasının sonu olarak doğrudur ve ham kanıtlarıyla saklanır.)

### §13.11 8B-1c gerçek driver regresyonları — search_path senkronu ile kapandı

7 Aralık 2026. Dal `faz8/pg-ir-cutover`, başlangıç HEAD `2fd2a7e`.

**Başlangıç durumu (görev metninden sapma):** `git status --short` **boş** —
görev metnindeki “HEAD `76a34435`, kesme değişiklikleri commitsiz, dal
`rebase/8b1c-driver`” ifadesi bayattır. 8B-1c kesme işi `21eebed`…`619b37a`
zinciriyle commit edilmiş, `c3851bf` `origin/faz8/pg-ir-cutover`'a itilmiş,
üzerine `ee1ad54` (serde_json) ve `2fd2a7e` (§13.10) gelmiştir. Bu beklenen
diff'ten başka iş bekleyen değişiklik bulunmadığının doğrulamasıdır.
Beklenmeyen lokal commit yok; push yapılmadı.

#### §13.11.1 Teşhis yöntemi ve ilk bulgular

Kırmızılar traceback ile değil, kalıcı üretilmiş canlı ortamla teşhis edildi:
`ci-13-11/repro-persistent-env.py` pytest fixture'ının **birebir** kurulumunu
(aynı policy, aynı rol/GRANT'lar, aynı env, postgres:16-alpine) silinmeyen bir
dizin üzerinde ayağa kaldırıp her kırmızı senaryoyu tek tek koşturdu;
AXIS audit WAL'ından (`AXIS_POLICY_EVALUATED`) her başarısız istek için legacy
`target` ile karar verilen `classification` (IR projeksiyonu) yanına alındı.

Beş sorunun cevabı:

- **(a) `test_real_driver_batch_update_blocked` — tek satırlık WHERE id=1 UPDATE
  neden batch sayılıyor?** Protokol batch'i olduğu için değil. PG'de `scope`
  **satır kapsamıdır**: `analyze_pg_update` `is_scoped = has_where &&
  has_tenant_id && has_id && !broad` der; `orders`'ta tenant kolonu yok,
  `WHERE id = 1` bunu sağlayamaz → **legacy de scope=Batch üretir** (audit'te
  legacy `scope:"Batch"`, risk signal `bulk_operation`). Projeksiyon scope'u
  koruyor — `with_target` scope/predicate/risk_signals alanlarını aynen taşır.
  Kırmızının gerçek yolu: karar **IR tarafında** `deny_batch_update…` kuralıyla
  eşleşti, çünkü projeksiyonun `classification.target`'ında `schema: null`
  (audit kaydı) — allow kuralı `schema:["public"]` istediği için eşleşmedi ve
  sıradaki batch-deny kuralı (target koşulsuz) vurdu. Yani kök neden
  **schema=None'a düşen projeksiyon**, scope kaybı değil.
- **(b) policy_default_deny satırları:** INSERT/UPDATE allow kuralları
  legacy bağlamda `(db=axis_real_driver, schema=public, table=…)` ile
  eşleşiyor (aynı audit kaydının legacy `target` alanında `schema:"public"`
  duruyor). IR projeksiyon çiftinin `policy_target()` çıktısında `schema`
  **None** kaldığı için `matches_optional_string` eşleşmeyi reddediyor →
  kural düşüyor → varsayılan write BLOCK. Kök neden (a) ile aynı tek maddedir.
- **(c) asyncpg SELECT `pg_effects_unknown`:** alt tür **SearchPathUnknown**,
  CatalogUnavailable değil. Kanıt: §13.11.2 düzeltmesinden sonra aynı sorgu
  `rows=[100]` dönüyor — yani katalog fetch'i üretim yolunda çalışıyordu;
  eksik olan oturum yoluydu. Mekanizma: `resolve_for_session` yalnızca
  backend ParameterStatus + rol kanıtıyla `search_path_known=true` olur.
- **(d) pg_sleep:** native listesinde (üyelik `pg_functions`'ta, kopya liste
  yok). `scan_routine_candidates` nitelenmemiş native adları gölgeleme
  taraması için katalog **ve oturum yolu** ister; yol kanıtı yokken
  `SearchPathUnknown(Approval)` eklenir → `decision_floor()`=RequireApproval →
  `tighten` reason'ı `pg_effects_unknown` yapar. Sorgu çalıştırılmadı.
- **Kök nedenin kaynağı (yeni ham kanıt):** CI/harness imajı
  `postgres:16-alpine` (16.16) `search_path`'i **hiçbir zaman**
  ParameterStatus olarak bildirmez — startup paketi de `SET search_path` de
  bildirmez (kontroller `application_name`/`DateStyle` bildiriyor);
  `pg_settings`'te REPORT bayrağı sorgulanabilir değil, davranışsal ölçüm
  [pg16-search-path-no-report.txt](evidence-8b1c/ci-13-11/pg16-search-path-no-report.txt).
  §0.3'teki “Evet” PG **18.7**'ye aittir
  ([ham wire](evidence-8b1c/pg18-search-path-wire.txt)). Yani kesme, PG 18'de
  kanıtlanan oturum senkronunu PG ≤ 17'de kanıtsız bıraktı:
  `backend_search_path` hiç dolmuyor → her nitelenmemiş ilişki/rutin
  `SearchPathUnknown` + `schema=None`. 13 kırmızının 12'si tek satırda birleşir;
  13.sü (§4 onaylı opak routine floor'u) bilinçli sıkılaşmadır.

#### §13.11.2 Düzeltme — oturum search_path senkronu (FINDING-1 kapanışı)

Kural “kök neden projeksiyonun legacy alanları silmesi ise düzelt” maddedir;
ancak projeksiyon kodu doğru davranıyor — **kanıt kanalı eksikti**. Gevşetme
yapılmadı; kanıt eklendi (`src/pgwire/session.rs`):

- **Startup probe:** handshake'in son ReadyForQuery'sinden sonra (çalışan
  `run()` döngüsünün güvenli idle sınırında) AXIS, **aynı oturumun backend
  bağlantısı** üzerinden `SHOW search_path` çalıştırır; yanıt çerçeveleri
  içerde tüketilir, istemciye sızmaz. Bu, §C'nin reddettiği iki şeyden hiçbiri
  değildir: introspection hesabının yolu değil (uygulamanın kendi backend
  oturumu), config sabit listesi de değil — oturumun **etkin** değeridir.
  StartupMessage/`server_settings` ile gelen istemci override'larını da
  yakalar (canlı doğrulandı: `server_settings={"search_path":"evil"}` oturumu
  artık probe sonrası `session_search_path_unsafe` ile **kapanıyor** —
  eskiden PG16'da hiç fark edilmeden `public` varsayımıyla akıyordu;
  FINDING-1'in güvenlik yanı da kapandı).
- **Aynı-oturum kanıtı:** `AXIS_SEARCH_PATH_PROBED` audit olayı
  `axis_generated/policy_exempt` alanlarıyla değeri ve `proven` bayrağını
  yazar ([örnek](evidence-8b1c/ci-13-11/search-path-probe-audit.json)).
  Emsal: mevcut `apply_safety_rollback` proxy-üretimi simple-query deseniyle
  birebir aynıdır.
- **Drift analizi (senkronun sağlam kalması için zorunlu):** canlı proxy'de
  ölçüldü — `SET/RESET/SET LOCAL search_path`, `set_config('search_path',…)`,
  `DISCARD ALL` zaten **BLOCK** (`disallowed_session_parameter:search_path`);
  oturum içinden yolu yalnız **`RESET ALL`** değiştirebilir (izinli ve PG16'da
  bildirimsiz). Düzeltme bu yüzden `RESET ALL`'i parse-trepten tanır
  (yorum/büyük-küçük harf kaçamağına kapalı: `is_reset_all_sql`), simple
  yolda deklaratif-sonrası, extended yolda Sync-sonrası Z gözleminde
  **yeniden probe** eder (`pending_search_path_reprobe`).
- **Fail-closed korunur:** probe yapılamazsa (timeout/IO/hata) değer None
  kalır → `SearchPathUnknown(Approval)` davranışı aynen sürer; HTTP `/query`
  boundary'si (§3/§13.7.2) hiç değişmedi — bağlantı affinity'si yok, None
  geçiriliyor, nitelenmemiş isimler Approval kalır. Floor/fail-closed
  davranışında, policy dosyalarında ve test fixture'larında gevşetme yoktur.

#### §13.11.3 Onaylı tek beklenti değişikliği

`test_function_call_body_is_opaque_to_policy_documented_limitation`
→ **`test_opaque_function_body_hits_ir_approval_floor`**. Opak plpgsql
routine (`StoredRoutineBody`, Block-severite yol açmayan Approval floor)
artık REQUIRE_APPROVAL bekler: `P0001`, `requires approval`, satır silinmez,
bağlantı kullanılabilir kalır. Ad ve docstring §4 kararını (policy ALLOW
opak IR floor'unu delemez) belgeler. Başka test/fixture/policy değişikliği
yapılmadı.

#### §13.11.4 Doğrulama (ham kanıtlar `evidence-8b1c/ci-13-11/`)

| Koşum | Sonuç | Dosya |
|---|---|---|
| Driver suite (CI ile birebir `-k 'not jdbc and not prisma'`) | **24 passed / 0 failed / 21 deselected**, exit 0 (önce: 13 failed / 11 passed) | drivers-raw.txt |
| workspace --no-fail-fast (venv PATH) | **928 passed / 0 failed / 105 ignored**, exit 0 | workspace-raw.txt |
| workspace ilk deneme (sistem python) | exit 101; tek kırmızı çevresel `pymysql` — silinmedi, saklandı | workspace-first-run-system-python-raw.txt |
| CI'ın birebir clippy komutu (`--locked --workspace -- -D warnings`) | exit 0 | clippy-raw.txt |
| fmt --check | exit 0 | fmt-raw.txt |
| Golden PG/MySQL | 50 satır **f3002a84…**, 12 satır **42712847…**, kanonik dosyalarla bayt eşit | golden-raw.txt, golden-verification.json |
| Canlı harness (taze PG 18.7 initdb + fixture-a/c/golden) | **ir_looser=0**; equal=421, baseline ir_stricter=**29**, cleared=525, unavailable=0 | test-061-1311-harness-live-raw.txt, harness-summary.txt |
| Kalıcı repro ortamı + probe/unsafe-close denetimi | 12 probe olayı, 2 `session_search_path_unsafe` kapanışı | repro-persistent-env.py, search-path-probe-audit.json |

**ir_stricter neden 37→29 düştü:** §13.10'daki 37'lik tablo `test-029`
koşumundan gelir; o koşumdan **sonra** `41edf17` “complete catalog fixtures”
fixture-golden.sql'e `public.orders` ve `public.payments`'ı ekledi. Taze
fixture ile yeniden koşumda 8 satır (`fixture:129/130/141/203/204/288`,
`cutover:cte_lexical`, `golden:pg-security-prod-webapp-update-wildcard-allow`)
`cleared={view_resolution_required, dependency_closure_not_queried}` ile
**equal**'a geçti; tek satır bile stricter kazanmadı ve iki koşumun kod
farkı bu satırların bağlandığı `resolve()`/köprü yollarına dokunmaz (bu fazın
diff'i yalnız pgwire oturum katmanı + audit enum eklentisidir). Sayı düşüşü
kanıt boşluğunun **fixture tamamlanmasıyla** kapanmasındandır, floor
gevşetmesinden değil. Kalan 29 satırın tamamı `ir_reason=pg_effects_unknown`
(floor) sınıfındandır ve (a)/(b) kök nedenini **taşımaz**: harness
`resolver.resolve()` ile config-kanıtlı yolu kullanır, oturum senkronsuzluğu
üretim-transport kökenlidir. (e)'nin cevabı: 37 satırdan (a)/(b) ile aynı
kök nedene sahip satır **yoktur**; en yakın semptom grubu
`fixture:126/146/150/152` (driver-corpus ilişkileri fixture kataloğunda yok →
`not_in_catalog` → unknown korunur) — aynı *mekanizma* (çözülemeyen hedef →
floor) ama farklı ve bilinçli neden (kanıt yoksa Approval), 8B-1b
[looser-stricter-rows.md](evidence-8b1b/looser-stricter-rows.md) ekindedir.

#### §13.11.5 Değişiklik seti ve commit zinciri

`git diff --stat` (koddiff): `crates/axis-audit/src/logger.rs` +2
(yalnız yeni `AXIS_SEARCH_PATH_PROBED` olay türü; mevcut varyant anlamları
değişmedi), `src/pgwire/session.rs` (probe + drift re-probe + helper'lar),
`tests/integration/test_pgwire_real_drivers.py` (yalnız §13.11.3 onaylı test).
Contract'a, policy'ye, bridge'e, extractor/resolver'a, fixture'lara dokunulmadı.
Ayrıca `docs/technical/testing/known_limitations.md`'deki opak-gövde
regresyon-paragrafı yeni davranışa (REQUIRE_APPROVAL floor) güncellendi.
Commit zinciri: `b1d09c2` (pgwire search_path senkronu + audit olayı),
`e2600d1` (onaylı test beklentisi), bu docs commit'i (rapor + `ci-13-11/`
kanıtları). Hepsi author=committer Selman Vural; Co-Authored-By yok; push yok.

#### §13.11.6 Kalan sınırlar

- **CI uzak koşumu bekliyor:** push/PR güncellemesi yapılmadı (git ağ aracı
  bozuk, `git-remote-https` hatası); PR #10 eski head'i gösteriyor. Kapanış
  ifadesi uzak CI yeşil olana kadar **CI doğrulaması bekliyor**dur.
- HTTP `/query` search_path senkronu 8B-2 (bağlantı affinity'si yok; §3).
- `RESET ALL` aynı Sync **içinde** sonraki portal’larla pipeline'lanırsa
  kararlar bind-öncesi değerle verilir — §4'ün “Execute yeniden
  değerlendirmesi 8B-2” kapsamına giren tek bilinen etkileşimi budur;
  Sync sınırından sonraki her karar yeniden-probe edilmiş değeri görür.
- Non-public etkin yolda oturum kapatma davranışı korunur (§3 sınırı);
  PG16'da bu artık **fiilen çalışır durumdadır** (probe ile).
- `pg_temp`/örtük temp ve view gövde açma: değişmedi (8B-2).

#### §13.11.7 Kalıcı kapanış kontrolü

**Gerçek PG driver suite'i (`python -m pytest
tests/integration/test_pgwire_real_drivers.py -k 'not jdbc and not prisma' -q`,
CI ile birebir) bundan sonra her faz kapanışının zorunlu kontrolüdür**;
JDBC/Prisma seçilmediğinde ayrı koşulur ama driver suite'siz yeşil raporu
kapanış sayılmaz.
