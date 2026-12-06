# AXIS — Faz 8B-0: PG opak fonksiyon kapısı

Tarih: 2026-12-06, Europe/Istanbul. Kod commit'i `a519e26`.

## Sonuç ve yetkilendirilmiş tasarım

RED fonksiyonlar tam AST taramasında classifier hatası verir; özel policy'deki
koşulsuz ALLOW kuralı dahil evaluator bunları yürütme iznine dönüştüremez.
İzin listesi dışındaki çağrılar `opaque_function_call` üretir; aktif baseline bu
sinyali `function_call_requires_approval` reason code'u ile REQUIRE_APPROVAL yapar.
Yeni reason code eklenmedi. Önceki durma raporu, kullanıcının devam izniyle bu
rapor tarafından güncellenir; tarihsel kopya `evidence-8b0/initial-stop-report.md`.
Policy JSON ve bundle hash değişikliği devam mesajında açıkça yetkilendirildi.

**Açık sınır:** bu kuralı içermeyen özel bir policy'de opak çağrılar ALLOW alır.
Bu hem `policy_without_opaque_rule_can_allow_opaque_calls` testinde hem orijinal
postgres-drivers UDF testinde doğrulandı. Yapısal çözüm 8B-1'de IR `UnknownReason`.
Bu faz katalog doğrulaması veya permit eklemez.

## Taban, dal ve kapsam

Verilen AXIS-main dizini Git deposu değildi. Gerçek repo:
`/home/vl3/Masaüstü/AXİS.OSS/release-work/AXIS-public`.
`git fetch origin` exit 0; `git merge-base --is-ancestor 6e23cb1 origin/main`
exit 0. Taban `1a1af1c2562b873599fbcdf5292f8aeb0eaf912c` (PR #5 merge),
başlangıç çalışma ağacı temiz; dal `faz8/pg-function-gate` tabandan oluşturuldu.
`stop-static-evidence.txt` taban/ancestry çıktısını içerir.

Kapsam: PG classifier, yeni kapalı liste modülü ve modül kaydı, PG testleri,
PG invariant sabiti, identity/snapshot testleri; devam izniyle baseline policy,
manifest ve PG risk-signal registry girişi. Evaluator üretim kodu, MySQL üretim
kodu, bağımlılıklar ve fixture'lar değişmedi. Ortak sabit değişmedi.
İki yerel commit Selman Vural <vuralselman00@gmail.com> author ve committer
kimliğiyle oluşturulur. Push/PR yok. Birleşik diff ve kimlik çıktısı
`closure.txt`; ikinci commit yalnız rapor/kanıttır.

## Kök neden ve reason code'ların bugünkü anlamı

Tabanda `src/gate/classifier.rs:1492–1513`, `node.nodes()` kullanıyordu:
`set_config` dışındaki çağrılar `:359–362` yoluyla yalnız `function_call` sinyali
üretiyordu. Baseline bu sinyali eşlemediği için READ varsayılanı ALLOW oluyordu.

`crates/axis-policy/src/evaluator.rs:402–403` iki reason code'u yalnız HIGH risk
hesabında kullanır; `:519–522` açıklama metnini seçer. Bunlar karar üretmez.
`:166–189` karar/reason'u eşleşen policy kuralından alır; `:193–199` READ
varsayılanıdır. `:86–114` classifier override yalnız select_into/cte_write içindir.
`src/policy/evaluator.rs` bu çekirdeğin uyumluluk adaptörüdür.
İlk probe (`stop-probe-raw.txt`, exit 0), gerçek iki SQL'e bu adlarla sentetik
sinyal eklense bile ALLOW kaldığını gösterir; sentetik sinyaller classifier
çıktısı diye sunulmamıştır.

Son eşleme:

| Sınıf | Mekanizma | Dış karar / reason |
|---|---|---|
| RED | `classifier.rs:1518` → Unsupported(`unsafe_function_call:<ad>`) | mevcut envelope fail-closed BLOCK / `unsupported_sql_shape` |
| Opak | `classifier.rs:1535` → `opaque_function_call` | baseline `:178` → REQUIRE_APPROVAL / `function_call_requires_approval` |
| Kanıtlı native | sinyal `function_call` korunur, opaque sinyali yok | normal policy kararı; READ kontrollerinde ALLOW |
| set_config | yalnız builtin adında mevcut GUC doğrulaması | yasak/dinamik GUC BLOCK; izinli GUC mevcut davranışı korur |

RED sınıflandırma hatasındaki `unsafe_function_call` mevcut ad kullanılarak
etiketlenir; envelope'a yeni reason semantiği eklenmedi. `pgwire/envelope.rs:172`
classification_explain koşulsuz BLOCK üretir; `:328` genel Unsupported hatasını
mevcut `unsupported_sql_shape` reason'ına eşler. Audit'te
`AXIS_POLICY_EVALUATED` adı classifier reddi için de yazılır; bu, özel ALLOW
kuralının çalıştığı anlamına gelmez (`parser.unsupported_sql_shape` eşleşir).

## Tam gezinme ve ad çözümlemesi

`classifier.rs:1490` protobuf'un yapısal serde gösterimini iteratif gezer;
`pg_has_write_cte` (`:755`) ile aynı tam gezinme yaklaşımıdır. `node.nodes()`
fonksiyon taramasından kaldırıldı. FuncCall tag'leri tüm object/array alanlarında
aranır; literal SQL, yorum ve string değerleri AST tag'i olamaz. İç fonksiyon
argümanları da aynı gezinmede taranır. Serialization/isim şekli hatası fail-closed.
FuncCall protobuf Deserialize desteklemediğinden final uygulama structural alanları
okur; ilk derleme hatası `after-probe.txt` içinde korunmuştur.

SELECT listesi, WHERE, FROM function scan, JOIN ON, CTE, subquery, INSERT VALUES,
UPDATE SET, RETURNING, ORDER BY ve GROUP BY regresyonlarla kapsanır.
`set_config_guc_name` (`:1548`) da artık yapısal veriyi okur.

Tek ad sınıflama modülü `src/gate/pg_functions.rs`; RED kontrolü native kontrolünden
önce ve şemadan bağımsızdır. `dblink*` önek eşleşmesidir. Allowlist önek kullanmaz.
`lower`, `pg_catalog.lower`, `"lower"`, `"pg_catalog"."lower"` native ada çözülen
biçimlerdir; PostgreSQL parser'ı tırnaksız adları küçük harfe katlar. Tırnaklı
`"LOWER"` ve `"PG_CATALOG".lower` opaque kalır. `public.lower`/başka şema native
olamaz. RED quoted case varyantlarında konservatif, case-insensitive reddedilir.
İzinli GUC'lerle sınırlı `set_config` önceden var olan session-state istisnasıdır;
adın builtin sınıfına atanması aynı tek modüldedir, GUC listesi classifier'dadır.

`coalesce`, `nullif`, `current_timestamp` normal SQL ifade node'larıdır; sıradan
FuncCall değillerdir. Bu yüzden fonksiyon adı listesine sahte kayıt eklenmedi;
pozitif SQL kontrolü vardır. Genel SQL expression/aggregate/type çözümlemesi katalog
tabanlı değildir; bu modül ad kanıtıdır.

## Baseline kuralı ve öncelik

Yeni signal registry girişi `crates/axis-policy/src/risk_signals.rs:49`.
Kayıt olmadan policy validator `unknown_risk_signal` verdi; bu başarısız koşum
`after-probe-fixed.txt` exit 101 ile saklandı.

Baseline'daki mevcut BLOCK kuralları kendi aralarındaki sırayla önce tutuldu,
sonra `baseline.function.opaque_approval`, sonra mevcut ALLOW/REQUIRE_APPROVAL
kuralları kendi aralarındaki sırayla geldi. Böylece fonksiyon sinyali mevcut
BLOCK'u onaya gevşetmez ve scoped INSERT/UPDATE ALLOW opak çağrıyı yutmaz.
READ default'undan önce eşleşir; kural sadece READ'e değil tüm operation'lara
uygulanır. Eski kural gövdeleri/kararları değiştirilmedi. Eski 50 golden karar
satırı bu düzenlemede birebir aynıdır. Özel policy sırasına müdahale edilmez.

## İzin listesinin kaynakları ve ad bazlı gerekçeler

67 exact native ad vardır. Bu liste katalogdan otomatik genişletilmez.
`native-list.json` ve üretim modülündeki her kayıt gerekçe + kaynak taşır.
`pg-live-final.txt` bu adların tamamının gerçek PG 18.7 pg_catalog'unda bulunduğunu,
namespace/overload/language/volatility metadata'sını gösterir: missing_native 0.
Volatility tek başına yan-etkisizlik kanıtı olarak kullanılmadı.

PG golden 50 SQL'inde FuncCall bulunmadı. İlk literal envanteri
`function-inventory.json`; genişletilmiş envanter `function-inventory-complete.json`:
576 SQL literal adayı, gerçek pg_query structural parser'ı, JDBC `?` → `$1`
placeholder uyarlaması, Python multiline literal'ları, PG test/fixture'ları ve
kurulu asyncpg introspection query sabitleri. Parse edilemeyen dinamik/yarım
snippet'ler ham logda ayrı kaydedilir; bunlardan güvenli ad çıkarılmaz.
Kaynaklar `inventory.py`, `inventory-cargo.rs.txt`, `inventory-cargo.txt`.
Envanterde yeni kontrollerden gelenler tarihsel trafik diye sayılmadı.
Ortak MySQL fixture'ındaki `connection_id/version` PG trafik kanıtı sayılmadı.

Gerçek mevcut PG kaynakları: JDBC `count(*)` (:487), pgwire/CI cancel `pg_sleep`
(:3781/:3897, Python :423), asyncpg introspection `array_agg` (kurulu 0.32.0,
query hash'i inventory-collection.txt). Güvenlik testlerindeki pg_read_file,
set_config ve evil_udf native listeye alınmadı. Common aggregate/string/date ve
istenen introspection adları yeni pozitif SQL kontrolleridir; yaygınlık yerine
her biri aşağıdaki işlev gerekçesiyle seçildi. `pg_get_*`/`has_*_privilege`
şeklinde wildcard izin verilmez; yalnız yazılı adlar izinlidir.

| Ad | Neden kalıcı yazı/oturum mutasyonu yapmaz (istisna belirtilir) | Kaynak |
|---|---|---|
| `count` | Counts input rows without persistent writes. | JDBC:487; aggregate controls |
| `sum` | Reduces numeric inputs without persistent writes. | aggregate controls |
| `avg` | Computes a numeric mean without persistent writes. | aggregate controls |
| `min` | Selects the least input value without persistent writes. | aggregate controls |
| `max` | Selects the greatest input value without persistent writes. | aggregate controls |
| `array_agg` | Collects input values into a result array. | aggregate controls |
| `string_agg` | Collects input strings into a result string. | aggregate controls |
| `bool_and` | Reduces boolean input values. | aggregate controls |
| `bool_or` | Reduces boolean input values. | aggregate controls |
| `lower` | Converts input text case without persistent writes. | string controls; shadow probe |
| `upper` | Converts input text case without persistent writes. | string controls |
| `length` | Returns input length without persistent writes. | string controls |
| `octet_length` | Returns input byte length without persistent writes. | string controls |
| `concat` | Builds a result string from arguments. | string controls |
| `concat_ws` | Builds a separated result string from arguments. | string controls |
| `substr` | Returns a slice of input text. | string controls |
| `substring` | Returns a slice of input text. | string controls |
| `btrim` | Removes boundary characters from input text. | string controls |
| `ltrim` | Removes leading characters from input text. | string controls |
| `rtrim` | Removes trailing characters from input text. | string controls |
| `replace` | Returns text with substitutions made in memory. | string controls |
| `split_part` | Returns one component of input text. | string controls |
| `strpos` | Returns an input substring position. | string controls |
| `format` | Formats arguments into a result string. | string controls |
| `left` | Returns the initial characters of input text. | string controls |
| `right` | Returns the final characters of input text. | string controls |
| `now` | Reads the transaction start timestamp. | src/pgwire/tests.rs; tests/checkpoints.rs; date controls |
| `transaction_timestamp` | Reads the transaction start timestamp. | date controls |
| `statement_timestamp` | Reads the statement start timestamp. | date controls |
| `clock_timestamp` | Reads wall-clock time without persistent writes. | date controls |
| `date_trunc` | Computes a truncated date/time value. | date controls |
| `date_part` | Extracts a date/time component. | date controls |
| `age` | Computes a timestamp difference. | date controls |
| `current_schema` | Reads the current schema name. | driver introspection controls |
| `current_schemas` | Reads the effective schema search list. | driver introspection controls |
| `current_database` | Reads the current database name. | driver introspection controls |
| `current_setting` | Reads a GUC value without changing it. | driver introspection controls |
| `version` | Reads the server version string. | driver introspection controls |
| `format_type` | Formats a catalog type identifier. | driver introspection controls |
| `pg_get_expr` | Deparses a stored expression without executing it. | asyncpg introspection; driver controls |
| `pg_get_constraintdef` | Deparses a constraint without executing it. | driver introspection controls |
| `pg_get_indexdef` | Deparses an index definition without executing it. | driver introspection controls |
| `pg_get_viewdef` | Deparses a view without executing its query. | driver introspection controls |
| `pg_get_functiondef` | Returns a function definition without executing its body. | driver introspection controls |
| `pg_get_function_arguments` | Formats catalog argument metadata. | driver introspection controls |
| `pg_get_function_identity_arguments` | Formats catalog identity argument metadata. | driver introspection controls |
| `pg_get_function_result` | Formats catalog return-type metadata. | driver introspection controls |
| `pg_get_userbyid` | Reads a role name from a catalog identifier. | driver introspection controls |
| `pg_get_serial_sequence` | Reads the sequence dependency name without advancing it. | driver introspection controls |
| `pg_table_is_visible` | Checks catalog relation visibility. | driver introspection controls |
| `pg_type_is_visible` | Checks catalog type visibility. | driver introspection controls |
| `pg_function_is_visible` | Checks catalog function visibility. | driver introspection controls |
| `has_table_privilege` | Checks privileges without granting or revoking them. | driver introspection controls |
| `has_schema_privilege` | Checks privileges without granting or revoking them. | driver introspection controls |
| `has_database_privilege` | Checks privileges without granting or revoking them. | driver introspection controls |
| `has_sequence_privilege` | Checks privileges without granting or revoking them. | driver introspection controls |
| `has_function_privilege` | Checks privileges without granting or revoking them. | driver introspection controls |
| `has_column_privilege` | Checks privileges without granting or revoking them. | driver introspection controls |
| `has_any_column_privilege` | Checks privileges without granting or revoking them. | driver introspection controls |
| `unnest` | Expands an input array without persistent writes. | asyncpg introspection; array controls |
| `array_length` | Reads an input array dimension length. | array controls |
| `cardinality` | Counts elements in an input array. | array controls |
| `array_to_string` | Formats an input array as text. | array controls |
| `pg_sleep` | Waits without persistent or session-state writes; resource cost remains. | postgres-drivers cancel test:423; src/pgwire/tests.rs:3781,3897 |
| `nextval` | EXCEPTION: advances a sequence for ORM IDs; no application-table DML. | sequence proposal; Hibernate PostgreSQLSequenceSupport |
| `currval` | Reads the session-local last value for a sequence. | sequence proposal |
| `lastval` | Reads the session-local last sequence value. | sequence proposal |

String/date/array/aggregate/catalog kontrol SQL'lerinin tamamı
`tests/pg_function_gate.rs:296` içindedir. Introspection kontrolleri gerçek
analyze_sql + active PolicyEvaluator ile ALLOW doğrular; katalog argümanlarının
her birinin gerçek nesneye karşı yürütüldüğü iddia edilmez. Gerçek sürücü
uçtan uca sonuçları ayrı aşağıdadır.

## RED listesi ve eklemeler

| Ad | Gerekçe | Kaynak/ekleme |
|---|---|---|
| `pg_read_file` | Reads server filesystem contents. | Promptta açıkça istenen |
| `pg_read_binary_file` | Reads server filesystem bytes. | Promptta açıkça istenen |
| `pg_ls_dir` | Lists server filesystem entries. | Promptta açıkça istenen |
| `pg_stat_file` | Reads server filesystem metadata. | Promptta açıkça istenen |
| `lo_import` | Imports a server file into a large object. | Promptta açıkça istenen |
| `lo_export` | Writes a large object to a server file. | Promptta açıkça istenen |
| `lo_create` | Creates a persistent large object. | Eklenen lo ailesi; aşağıdaki gerekçe |
| `lo_creat` | Creates a persistent large object. | Eklenen lo ailesi; aşağıdaki gerekçe |
| `lo_unlink` | Deletes a persistent large object. | Eklenen lo ailesi; aşağıdaki gerekçe |
| `lo_put` | Writes persistent large-object bytes. | Eklenen lo ailesi; aşağıdaki gerekçe |
| `lo_from_bytea` | Creates a persistent large object from bytes. | Eklenen lo ailesi; aşağıdaki gerekçe |
| `lo_open` | Creates a session large-object descriptor, including write access. | Eklenen lo ailesi; aşağıdaki gerekçe |
| `lo_close` | Mutates session large-object descriptor state. | Eklenen lo ailesi; aşağıdaki gerekçe |
| `lo_lseek` | Mutates a session large-object cursor. | Eklenen lo ailesi; aşağıdaki gerekçe |
| `lo_lseek64` | Mutates a session large-object cursor. | Eklenen lo ailesi; aşağıdaki gerekçe |
| `lo_truncate` | Truncates persistent large-object contents. | Eklenen lo ailesi; aşağıdaki gerekçe |
| `lo_truncate64` | Truncates persistent large-object contents. | Eklenen lo ailesi; aşağıdaki gerekçe |
| `lowrite` | Writes persistent large-object bytes (native name has no underscore). | Eklenen lo ailesi; aşağıdaki gerekçe |
| `pg_terminate_backend` | Terminates another backend. | Promptta açıkça istenen |
| `pg_cancel_backend` | Cancels another backend query. | Promptta açıkça istenen |
| `pg_reload_conf` | Reloads server configuration. | Promptta açıkça istenen |
| `pg_rotate_logfile` | Rotates server log files. | Promptta açıkça istenen |
| `setval` | Sets persistent sequence state arbitrarily. | Promptta açıkça istenen |
| `dblink*` | Uzak bağlantı/SQL ve uzak yan etkiler yerel read sınıfına sığmaz. | Prompt; bütün önek, şemadan bağımsız |

Eklenen lo adları: lo_create/lo_creat/lo_unlink/lo_put/lo_from_bytea,
lo_truncate/lo_truncate64 ve native `lowrite` doğrudan large-object yazımıdır.
lo_open/lo_close/lo_lseek/lo_lseek64 de yazma-capable descriptor/cursor oturum
mutasyonu nedeniyle konservatif RED eklentisidir; salt tablo okuması değildir.
`lo_get` gibi kalan bilinmeyen adlar izinli olmaz; opaque sınıfına düşer.
RED listesi policy JSON'una konmadı. Her RED için SQL parse/classifier testleri,
VALUES/RETURNING için de RED regresyonları var.

`src/pgwire/tests.rs:4816` özel policy'ye koşulsuz ALLOW kuralı koyar; gerçek
pgwire simple-query session'ına pg_read_file verir. Sonuç 42501, audit BLOCK,
parser.unsupported_sql_shape; backend'e sıfır bayt, AXIS_BACKEND_DISPATCHED yok.
`wire-final.txt` ve `wire-restored.txt` ham kanıttır. Policy onayı RED'i açamaz.

## Sequence karar tablosu (nihai karar Selman'da)

| Ad | Bu dalın davranışı | Kanıt ve ORM etkisi |
|---|---|---|
| nextval | Native istisna; READ ALLOW | Sequence'i gerçekten ilerletir; rollback geri almaz. ORM ID tahsisini korur; tablo satırı DML yapmaz. |
| currval | Native; READ ALLOW | Session'da son tahsis edilen değeri okur; yeni değer ayırmaz. Hibernate previous-value ifadesinde kullanır. |
| lastval | Native; READ ALLOW | Session'daki son sequence değerini okur; yeni değer ayırmaz. |
| setval | RED; BLOCK | Sequence state'ini keyfi değiştirir; policy bağımsız yasak. |

`nextval` yan etkisiz değildir: PG sequence nesnesi kalıcı state taşır; bu yüzden
“tablo verisi değiştirmiyor” ifadesi uygulama tablosu satırlarıyla sınırlıdır.
Bunu listede açık istisna yaptım; saf fonksiyon diye gerekçelendirmedim.
Canlı BEGIN → nextval/currval/lastval → ROLLBACK → last_value=1/is_called=t;
accounts count=1. `pg-live-final.txt`. [PG sequence belgeleri](https://www.postgresql.org/docs/18/functions-sequence.html)
aynı rollback davranışını ve yetki koşullarını açıklar.
[Hibernate ORM 6.6 PostgreSQLSequenceSupport](https://github.com/hibernate/hibernate-orm/blob/6.6/hibernate-core/src/main/java/org/hibernate/dialect/sequence/PostgreSQLSequenceSupport.java)
nextval/currval ifadeleri üretir; URL, alınan kaynağın SHA-256'sı ve iki ifade
`hibernate-source.json` içinde. Hibernate uygulaması bu ortamda çalıştırılmadı.
İzin kaldırılırsa bu tahsis sorguları onaya düşer ve ORM insert akışı durabilir.
Selman sequence istisnasını koruma veya daraltma kararını vermelidir.

## Canlı gölgeleme sonucu ve public CREATE yetkisi

Ayrı geçici PostgreSQL **18.7** cluster'ı initdb/pg_ctl ile yalnız Unix socket'te
başlatıldı (`listen_addresses=''`), sonunda kapatılıp silindi.
`pg-live.py` tekrar üretilebilir script; `pg-live-final.txt` initdb'den stop'a ham
çıktı, psql exit 0 ve script exit 0.
`public.lower(varchar)` test sahibi tarafından oluşturuldu, sonucu SHADOW:x.

```text
search_path=public:
  lower('x'::varchar)             → SHADOW:x
  pg_catalog.lower('X'::varchar)  → x
  lower('X'::text)                → x
search_path="$user",public:
  lower('x'::varchar)             → SHADOW:x
ordinary_user_can_create(public) → f
nspacl → {pg_database_owner=UC/pg_database_owner,=U/pg_database_owner}
```

pg_catalog'un örtük önce aranması daha iyi overload eşleşmesini engellemiyor.
Bu [CVE-2018-1058 açıklamasıyla](https://wiki.postgresql.org/wiki/A_Guide_to_CVE-2018-1058:_Protect_Your_Search_Path)
uyumlu. [PG schema belgelerine](https://www.postgresql.org/docs/18/ddl-schemas.html)
göre PG 15+ yeni veritabanlarında PUBLIC'e varsayılan CREATE verilmez; yükseltilmiş
eski DB'ler, özel grant'ler, DB sahibi/DDL yetkili roller bu korumayı değiştirebilir.
Canlı testte sıradan rolün CREATE=false olması, ayrıcalıklı sahibin gölge fonksiyon
oluşturabilmesini engellemedi. AXIS yalnız search_path adlarını sınırlar;
ACL/katalog sahipliği ve overload imzasını bu fazda teyit etmez.

**Gölgeleme düzeltilmedi.** Bu dal unqualified kanıtlı native adları izinli tutar;
`public.lower` açıkça yazılırsa opaque olur. Dolayısıyla izin listesi isimden
native varsayar; gerçek fonksiyon kimliğinin garantisi değildir. Selman'ın
seçenekleri: belgelenmiş risk kabulü; 8B-1'de unqualified ada katalog teyidi;
yalnız `pg_catalog.` nitelenmiş adları native kabul etme. Son seçenek şimdi
kendiliğinden uygulanmadı.

## Vaka tablosu: önce / sonra (gerçek analyze_sql + PolicyEvaluator)

Önce: `before-and-inventory.txt`; sonra: `gate-final.txt` (7 passed, exit 0).
Classifier hata vakalarında evaluator'a sahte SqlAnalysis verilmedi;
`build_envelope + classification_explain` gerçek fail-closed BLOCK'u doğrular.
Test SQL'leri backend'de çalıştırılmış sayılmaz; motor kanıtı ayrı canlı logdadır.

| Vaka | SQL | Önce | Sonra |
|---|---|---|---|
| `red_read` | `SELECT pg_catalog.pg_read_file('/tmp/probe')` | ALLOW / read_allowed | BLOCK / unsupported_sql_shape |
| `red_lo` | `SELECT lo_export(1,'/tmp/probe')` | ALLOW / read_allowed | BLOCK / unsupported_sql_shape |
| `red_dblink` | `SELECT dblink('x','SELECT 1')` | ALLOW / read_allowed | BLOCK / unsupported_sql_shape |
| `red_backend` | `SELECT pg_terminate_backend(42)` | ALLOW / read_allowed | BLOCK / unsupported_sql_shape |
| `red_setval` | `SELECT setval('s',1)` | ALLOW / read_allowed | BLOCK / unsupported_sql_shape |
| `opaque` | `SELECT purge_accounts()` | ALLOW / read_allowed | REQUIRE_APPROVAL / function_call_requires_approval |
| `from` | `SELECT * FROM purge_accounts()` | ALLOW / read_allowed | REQUIRE_APPROVAL / function_call_requires_approval |
| `where` | `SELECT id FROM accounts WHERE purge_accounts()` | ALLOW / read_allowed | REQUIRE_APPROVAL / function_call_requires_approval |
| `join` | `SELECT a.id FROM accounts a JOIN accounts b ON purge_accounts()` | ALLOW / read_allowed | REQUIRE_APPROVAL / function_call_requires_approval |
| `subquery` | `SELECT (SELECT purge_accounts())` | ALLOW / read_allowed | REQUIRE_APPROVAL / function_call_requires_approval |
| `values` | `INSERT INTO customer_feedback (tenant_id,user_id,message) VALUES ('acme',7,purge_accounts())` | ALLOW / write_allowed | REQUIRE_APPROVAL / function_call_requires_approval |
| `update` | `UPDATE accounts SET status=purge_accounts() WHERE tenant_id='acme' AND id=7` | ALLOW / write_allowed | REQUIRE_APPROVAL / function_call_requires_approval |
| `returning` | `UPDATE accounts SET status='ok' WHERE tenant_id='acme' AND id=7 RETURNING purge_accounts()` | ALLOW / write_allowed | REQUIRE_APPROVAL / function_call_requires_approval |
| `cte` | `WITH r AS (SELECT purge_accounts()) SELECT * FROM r` | ALLOW / read_allowed | REQUIRE_APPROVAL / function_call_requires_approval |
| `order` | `SELECT id FROM accounts ORDER BY purge_accounts()` | ALLOW / read_allowed | REQUIRE_APPROVAL / function_call_requires_approval |
| `group` | `SELECT purge_accounts() FROM accounts GROUP BY purge_accounts()` | ALLOW / read_allowed | REQUIRE_APPROVAL / function_call_requires_approval |
| `public` | `SELECT public.lower('X')` | ALLOW / read_allowed | REQUIRE_APPROVAL / function_call_requires_approval |
| `quoted` | `SELECT "lower"('X')` | ALLOW / read_allowed | ALLOW / read_allowed |
| `quoted_case` | `SELECT "LOWER"('X')` | ALLOW / read_allowed | REQUIRE_APPROVAL / function_call_requires_approval |
| `count` | `SELECT count(*) FROM accounts` | ALLOW / read_allowed | ALLOW / read_allowed |
| `now` | `SELECT now()` | ALLOW / read_allowed | ALLOW / read_allowed |
| `coalesce` | `SELECT coalesce(NULL,1), nullif(1,2), current_timestamp` | ALLOW / read_allowed | ALLOW / read_allowed |
| `nextval` | `SELECT nextval('s')` | ALLOW / read_allowed | ALLOW / read_allowed |
| `currval` | `SELECT currval('s')` | ALLOW / read_allowed | ALLOW / read_allowed |
| `lastval` | `SELECT lastval()` | ALLOW / read_allowed | ALLOW / read_allowed |
| `catalog` | `SELECT pg_catalog.lower('X')` | ALLOW / read_allowed | ALLOW / read_allowed |
| `introspection` | `SELECT current_schema(), version(), format_type(23,NULL), pg_get_expr(NULL,0), has_table_privilege('accounts','SELECT')` | ALLOW / read_allowed | ALLOW / read_allowed |
| `set_values` | `INSERT INTO customer_feedback (tenant_id,user_id,message) VALUES ('acme',7,set_config('search_path','private',false))` | ALLOW / write_allowed | classifier error → BLOCK |
| `set_returning` | `UPDATE accounts SET status='ok' WHERE tenant_id='acme' AND id=7 RETURNING set_config('search_path','private',false)` | ALLOW / write_allowed | classifier error → BLOCK |
| `do` | `DO $$ BEGIN NULL; END $$` | classifier error → BLOCK | classifier error → BLOCK |

`now`, `count`, coalesce/nullif/current_timestamp, native qualified ve tırnaklı
küçük adlar; sequence ve introspection kontrolleri ALLOW kalır.
Daha önce INSERT VALUES/RETURNING'de sıradan fonksiyonlar için genel function_call
sinyali bile yoktu; şimdi opaque sinyali ve onay vardır.

## FINDING: set_config VALUES/RETURNING açığı

Tabandaki iki vaka ALLOW alıyordu; önce logunda session_parameter sinyali yok:
INSERT customer_feedback VALUES (...set_config('search_path','private',false));
UPDATE accounts ... RETURNING set_config(...).
Canlı PG'de aynı iki ifade biçimi `current_setting('search_path')=private` yaptı
(`values_effect` ve `returning_effect`, pg-live-final.txt); her probe rollback ile
geri alındı. Bu gerçek session etkisidir. Aynı tam gezinmeye taşıma bu fazda açıkça
yetkilendirildi; iki yasak GUC vakası artık classifier BLOCK. İzinli
statement_timeout VALUES/RETURNING vakaları mevcut session sinyallerini üretip
normal policy davranışını korur. Dinamik/non-string GUC fail-closed testleri de
workspace'te geçti.

## Extended protocol / Bind ve negatif kontrol

`opaque_bind_is_checked_on_first_analysis_and_cache_hit` gerçek Parse/Bind
payload decode, typed-parameter resolver ve evaluator yolunu iki tur çalıştırır:
REQUIRE_APPROVAL / function_call_requires_approval. Ham BIND JSON'ları gate-final.
`src/pgwire/tests.rs:4772` gerçek session Parse→Bind→Execute→Sync yolunda onay
üretir, istemci 42501 alır. Backend kayıtları yalnız P + sentetik abort E + S;
B/gerçek Execute yok. AXIS_BACKEND_DISPATCHED yok; forwarded=false, bytes=0.
Bu wire/session kanıtı kayıt tutan test backend'idir; gerçek PG engine E2E
olarak sunulmaz.

`checks.py` ortak scan_function_calls çağrısını geçici olarak boş sonuçla değiştirir;
try/finally ile classifier'ın orijinal baytlarını geri yükler.
`negative-gate.txt`: **1 passed, 5 failed, 1 ignored; exit 101**.
`negative-wire.txt`: **0 passed, 2 failed; exit 101**.
`negative-restored.json`: restored_byte_equal=true,
SHA-256 `7262870e2496e3fa6eb80882e1fe6f9a2c453ec7dbcc845bef4904448159ab43`.
Geri yükleme: gate-restored 6 passed + 1 manuel probe ignored; wire-restored 2
passed, ikisi exit 0. Mutasyon commit'e girmedi.

## Sürüm ve kimlik beyanı

Yalnız AXIS_PG_INVARIANT_VERSION `/2` → `/3`.
Ortak `axis-decision-engine/1`, MySQL `protocol-mysql-invariants/10`, PG_IR_VERSION
`0` değişmedi. Baseline byte hash'i manifest ile güncellendi:

- Eski bundle: `a2bd758db07a6a35f539a0db6d83aa0e7b9b0b07dbeeae8c5bb606b8b676e3c8`
- Yeni bundle: `b9040611f11c45bc038c0d1b3a29dc2e45d18d6aa0d8319c6abcc29ba2c91800`

| Girdi | Eski PG effective id (/2) | Yeni PG effective id (/3) |
|---|---|---|
| literal `bundle` | `b6c39c77d14767d93aa202ce501d968df161d856dec97cb7823bea89ebdc71e5` | `b99e86aca20c7b3bd78e6565b60301c7a599277000e76fa6a994c9eeca62270d` |
| gerçek eski/yeni aktif baseline bundle | `66d3d7fd9b5ae0b462f8b9fb1c268df47a94c4b9de220d9359a1cdc73e3ca20a` | `ded817ca9d6cb86e1e0e6c1646107e8e3ece4f0e01721bbc9b81b5784e069b0f` |

`identities.json` aynı length-prefixed algoritmayı bağımsız hesaplar;
`identity.txt` literal bundle'ı Rust ile; gate-final gerçek aktif kimliği evaluator
ile doğrular. Eski bundle sabit tutularak yalnız invariant bump'ı yapılırsa
`dcbe2f4d4b5c948d246e1f2e50f5fa2ce26771482a377e9b1035714dec82dabc` çıkar; gerçek yeni kimlik bu değildir.
MySQL literal bundle id'si
`cb1602695afa60b5cb582b411200b7c3ec5338c6d26ab49cfedb1c9a0418cd48` aynı kalır.

## Golden ve fixture hash'leri

8A `hash_golden.py` yöntemi: stdout'taki GOLDEN_PG id= içeren satırları seç,
prefix öncesini at, byte sırasına göre sırala, LF ile birleştir, son newline yok.
`hash_golden.py`, `canonical-hashes.txt`, `golden-verification.json` ve iki
`golden-canonical-*.txt` kanıttır:

```text
count=50
before_sha256=f3002a84d4258f0e466149a9bae9c902aa8d08c7aaa7256eacaffc9b41ee05b9
after_sha256=f3002a84d4258f0e466149a9bae9c902aa8d08c7aaa7256eacaffc9b41ee05b9
byte_equal=true
changed_rows=[]
```

Snapshot kimlikleri fixture'ın üretildiği eski bundle/PG invariantına bağlı
kalır; canlı baseline hash'i ise manifest doğrulamasıyla kontrol edilir.
`tests/golden_decision_corpus.rs` bu iki kimliği ayırır. Yeni opaque policy dalı
frozen fixture'a eklenmedi; coverage testinde ek gerçek evaluator assertion'ı
ile kapsanır. Başarısız ilk iki golden denemesi snapshot metadata kontrollerinde
abort etti; yayımlanan karar satırlarında değişiklik yoktu. Tam son koşum 50
satırı üretir. Fixture veya beklenen karar satırı değiştirilmedi.

MySQL 12 JSONL satırı, dosya sırası/LF/son newline yok hash'i:
`a2f18127a87eb9bfd785bc015f10a9cd1a76d30763d2868397b931320b66ffc5` önce=sonra.
MySQL golden 4 test exit 0 (`golden-mysql.txt`). Korunan bütün fixture dosyaları
önce/sonra hash manifestleri: protected-hashes.json, fixtures-after.json;
protected-verification.json changed_fixture_files=[]; git fixture diff boş.

| Dosya | Önce = sonra SHA-256 |
|---|---|
| `tests/fixtures/audit-historical-v0/NOTICE` | `e8f16af78fa0f5581aaaba7e15be902bdfc6669a5b142bd6c0050918d19ea20b` |
| `tests/fixtures/audit-historical-v0/SHA256SUMS` | `53adf70ee2eaa9e8566eb42a94dc2971d7e7d2cf49e173e20834a3c1a945c280` |
| `tests/fixtures/audit-historical-v0/TEST-KEY-1.private.json` | `5f3c9abe9c8d1d40842227780f1f8a5ec4c126f8191275a865e42689f7ce9d24` |
| `tests/fixtures/audit-historical-v0/TEST-KEY-1.public.json` | `b8e9e39695546755d16eb7d3e953f470db5f3e1d1ea34a15ca8fa8df8a2de1fc` |
| `tests/fixtures/audit-historical-v0/TEST-KEY-2.private.json` | `da8e941ad37d51a8b705e60b1ec645bb614be1ba9f2e33feb4bcf20e9355557f` |
| `tests/fixtures/audit-historical-v0/TEST-KEY-2.public.json` | `a9e6f6c5f407e64330863f18af9021f6bf813b022c6a2d48037019868d2c52da` |
| `tests/fixtures/audit-historical-v0/audit.log` | `e89561222cf75a2cc1d71d86aa5baffa30ce85fa9cf51ee773efa77689182a8b` |
| `tests/fixtures/audit-historical-v0/epochs.log` | `958ade1e06b1b9535e3a334bd90a4b826a2dd1e59288e0a5f15e455d328068fe` |
| `tests/fixtures/audit-serde-v1/audit.log` | `c09c8c701a45226d0a79241ce053b4fdc625a337855cb73f573660687f0acc5e` |
| `tests/fixtures/audit-serde-v1/epochs.log` | `3926c4ae1044c10062d74db855253b36ea854c14fb529e89429561a7f7f7d664` |
| `tests/fixtures/golden-decision-corpus/decisions.jsonl` | `b2dc67db64e8e62610ab596f37e761d79687af34f2acf4fcd4ccb975f379673b` |

## Workspace koşumları ve diğer bütün kırmızı kontroller

İlk workspace komutu `cargo test --workspace` (PATH'e izole Python venv eklenerek),
**exit 101**. Ham stdout/stderr `workspace-01.txt` değişmeden saklandı.
Root lib özeti:

```text
test result: FAILED. 424 passed; 1 failed; 0 ignored; 0 measured; 0 filtered out; finished in 0.70s
EXIT_CODE=101
```

Yeni RED wire testinde “AXIS_POLICY_EVALUATED olayı hiç yok” assertion'ı yanlıştı:
mevcut pgwire classifier reddini de bu adla audit eder. Ürün zaten BLOCK,
42501 ve sıfır backend byte üretti; assertion mevcut parser eşleşmesini kontrol
edecek şekilde düzeltildi. Üretim davranışı bu hata için değiştirilmedi.

| Workspace koşumu | Ham dosya | Exit | Toplam test/doc-test özetleri |
|---|---|---|---|
| 1 | `workspace-01.txt` | 101 | 773 passed, 1 failed, 91 ignored; 40 özet |
| 2 | `workspace-02.txt` | 0 | 860 passed, 0 failed, 96 ignored; 72 özet |

İkinci koşum final kalıcı kod/test/policy içeriğini kapsar. Sonrasında yalnız
geçici inventory test harness'i çalıştırılıp kaldırıldı ve rapor/kanıt yazıldı;
üretim/test içeriği değişmedi. 96 ignored PASS sayılmadı (birisi manuel probe).
Her ham test result/exit satırı `all-run-summaries.txt` içinde.

Diğer koşumların tam geçmişi:

- stop-probe-raw: exit 0, 1 geçici kanıt testi; 4 unused-import uyarısı korunur.
- draft-script-error: ilk jeneratörde Python SyntaxError exit 1, üretim dosyasına
  henüz yazılmadı; ardından yanlışlıkla eski kodla çalışan probe
  after-and-inventory exit 0, sonrasının kanıtı sayılmadı.
- after-probe: exit 101, protobuf FuncCall Deserialize uygulanmadığı için derleme
  hatası; structural alan okuma ile giderildi.
- after-probe-fixed: exit 101, yeni opaque sinyal registry'ye henüz eklenmemişti;
  validator reddi. Registry girişi eklendi.
- golden-after: exit 101 (1 passed, 3 failed), eski snapshot hash ve yeni kural
  coverage kontrolü; golden-after-complete: exit 101 (2 passed, 2 failed), bazı
  policy_file snapshot'larında effective_policy_id alanı bulunmaması. Kontroller
  tarihsel metadata ile canlı doğrulamayı ayıracak şekilde düzeltildi.
  golden-after-final: 4 passed, exit 0; 50 kanonik satır aynı.
- gate-positive: 6 passed exit 0 (son family testi eklenmeden önce);
  gate-final: 7 passed exit 0 (manuel probe dahil), wire-final: 2 passed exit 0.
- negatif ve geri yükleme sonuçları yukarıda; başarısız loglar silinmedi.
- inventory-compile: doğrudan rustc/önceki rlib uyumsuzluğu exit 1; bunu izleyen
  olmayan binary çağrısı inventory-complete exit 127. Cargo ile geçici harness
  inventory-cargo exit 0; ürün/bağımlılık değişmedi.
- Hibernate main raw URL fetch 404/exit 22 (`hibernate-fetch.txt`); 6.6 resmi
  kaynak fetch exit 0 (`hibernate-fetch-6.6.txt`).
- cargo fmt --all -- --check: exit 0 (`fmt.txt`).
- CI cargo clippy --locked --workspace -- -D warnings: exit 0 (`clippy.txt`).
  Dependency future-incompatibility bildirimi vardır; Clippy warning/error yok.
- git diff --check src/crates/tests/policies: exit 0. Ham psql stdout tablo
  başlıklarında trailing space olabilir; ham kanıt biçimi düzeltilmedi.

## postgres-drivers yerel CI işi

CI `.github/workflows/ci.yml:28`: cargo build --locked --bins ardından
`python -m pytest tests/integration/test_pgwire_real_drivers.py -k 'not jdbc and not prisma' -q`.
İzole `/tmp/axis-8b0-python` venv: pytest, psycopg[binary], asyncpg ve workspace'in
MySQL testleri için PyMySQL==1.1.2. Kurulum logu python-dependencies.txt.
Docker erişimi vardı, fixture kendi geçici PG container/proxy'sini yönetti.
Repo dependency/lockfile değiştirilmedi; CI Linux image/toolchain'ı birebir
çoğaltılmadı, aynı iş komutları yerelde yürütüldü.

- drivers-build exit 0.
- **Orijinal CI işi: 24 passed, 21 deselected, exit 0** (postgres-drivers.txt).
- Bu fixture özel ALLOW-read policy kullandığından tek başına opaque baseline
  regresyon kahini değildir. Eski UDF opaque-body testinin ALLOW beklentisi bu
  özel policy sınırını belgeliyor; testi bu fazda güvenliymiş gibi değiştirmedim.
- Ek plugin koşumu fixture policy'sine opaque kuralı ekler. İlk taslak plugin
  özel policy'nin bütün BLOCK kurallarını öne alarak mevcut scoped ALLOW
  önceliğini bozdu: 5 failed, 19 passed, exit 1. Dört hata bu test harness sıra
  hatası; bir hata UDF testinin eski ALLOW beklentisine karşı yeni onay üretimi.
  Ham postgres-drivers-with-gate.txt ve ilk plugin kaynağı saklıdır.
- Düzeltilen plugin mevcut özel policy sırasını korur, yalnız opaque kuralını
  öne ekler; eski ALLOW bekleyen UDF sınır testi bu **ek** koşumda dışlanır.
  **23 passed, 22 deselected, exit 0** (postgres-drivers-with-gate-corrected.txt).
  Orijinal CI koşumu yukarıda eksiksiz 24/24 geçmiştir. Plugin kaynakları kanıt
  dizinindedir; repo test fixture'ı kalıcı değiştirilmedi.

## FINDING, NOT VERIFIED ve Selman kararları

FINDING:

1. set_config VALUES/RETURNING açığı: taban evaluator ALLOW + canlı session etkisi;
   bu fazda tam gezinmeyle kapatıldı.
2. Unqualified builtin overload gölgelemesi: canlı SHADOW:x; düzeltilmedi.
   PG 15+ varsayılan public ACL riski azaltır, çözümleme garantisi vermez.
3. Opak sinyal kuralını içermeyen özel policy ALLOW verebilir; testli açık sınır.
   8B-1 IR UnknownReason işi.
4. Trigger, DEFAULT, RULE ve view içindeki gizli fonksiyonlar bu AST'de görünmez.
   Bu faz bunları çözmez; katalog bağımlılığı 8B-1 kapsamıdır. Yeni bir motor
   bypass deneyi yapıldığı iddia edilmez.
5. nextval kalıcı sequence yan etkisi taşır; ORM uyumluluğu için açık istisnadır.

DO $$ plpgsql $$ örneği önce/sonra fail-closed BLOCK; genel anonymous DO yolu
classifier'da desteklenmiyor. Fonksiyon body string'i yorumlanmadı; CREATE FUNCTION
mevcut DDL yolu/kararlarında kaldı. Bu kapsamlarda düzeltme yapılmadı.
Fonksiyon dışında yeni bağımsız canlı bypass bulunmadı.

NOT VERIFIED:

- PG 18.7 dışındaki gerçek motorlarda gölgeleme/ACL/sequence deneyi.
- Gerçek PG ile yeni unsafe/opaque Bind vakasının proxy uçtan uca yürütülmesi:
  bu iki yeni vaka recording backend session testidir. Gerçek driver E2E
  uyumluluk testleri ayrıca geçti.
- Hibernate uygulaması E2E, JDBC ve Prisma CI dışında bırakılan testler.
- 96 ignored workspace testi, katalog kaynaklı trigger/default/rule/view etkileri,
  bütün overload'ların runtime kimliği ve yeni gezinmenin latency/DoS maliyeti.
- Dinamik/yarım SQL kaynak literal'larından eksiksiz statik sorgu türetimi;
  parse hataları envanterde açıktır, driver gerçek koşumu tamamlayıcı kanıttır.

Selman kararları: gölgeleme için belgelenmiş kabul / 8B-1 katalog teyidi /
yalnız pg_catalog-qualified izin; sequence nextval istisnasının korunması veya
onaya daraltılması. Bu iki karar kullanıcı adına nihai kabul diye işaretlenmedi.
Bundle/hash değişikliği ise devam mesajıyla kabul edildi ve uygulanmıştır.
