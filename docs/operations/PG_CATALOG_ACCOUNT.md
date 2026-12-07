# PG IR katalog hesabı

Enforce modunda `AXIS_PG_CATALOG_URL` zorunludur. Bağlantı bilgisi ayrı bir
introspection hesabına ait olmalıdır; uygulamanın yazıcı hesabını kullanmayın.
Şifreyi deployment secret store’dan verin, repoya veya komut çıktısına yazmayın.
Örnek (değerler yer tutucudur):

```sh
export AXIS_PG_CATALOG_URL='host=db.internal port=5432 dbname=app user=axis_catalog connect_timeout=2'
# Şifre: libpq passfile/service veya deployment tarafından sağlanan secret.
export AXIS_PG_CATALOG_READ_TTL_SECONDS=300
export AXIS_PG_CATALOG_STATEMENT_BUDGET_MS=500
export AXIS_PG_CATALOG_BREAKER_FAILURE_THRESHOLD=3
export AXIS_PG_CATALOG_BREAKER_COOLDOWN_SECONDS=30
```

Hesabı database owner olarak oluşturun; üretim kimlik doğrulamasını deployment
politikasıyla yapılandırın. Kullanıcı tablosu SELECT, DML, DDL veya rol üyeliği
gerekmez. PostgreSQL’in varsayılan pg_catalog okuma ve fonksiyon EXECUTE
yetkileri yeterlidir. Sertleştirilmiş kurulumlar bu varsayılanları kaldırdıysa
resolver’ın sabit pg_catalog sorguları için gerekli SELECT/EXECUTE’i ayrıca verin.

```sql
CREATE ROLE axis_catalog LOGIN NOSUPERUSER NOCREATEDB NOCREATEROLE
  NOINHERIT NOREPLICATION NOBYPASSRLS;
GRANT CONNECT ON DATABASE app TO axis_catalog;
-- Kullanıcı tablolarında hiçbir yetki verilmez.
```

Sorgular pg_class, pg_namespace, pg_inherits, pg_constraint, pg_trigger, pg_proc,
pg_rewrite üzerinden salt okunur metadata alır. `has_schema_privilege` oturumda
bağlanan rolün USAGE yetkisini denetler. Introspection bağlantısı kendi
search_path’ini pg_catalog’a sabitler; çözümlemede bu hesabın search_path’i değil,
korunan backend oturumunun ParameterStatus değeri kullanılır.

HTTP /query havuzunda bağlantı affinity’si ve o bağlantıya ait doğrulanmış
ParameterStatus yoktur: nitelenmemiş hedefler SearchPathUnknown ile Approval
kalır. Pgwire’da gerçek backend oturumu takip edilir. Açık pg_temp yolunun başka
bir backend’in introspection bağlantısından çözümü kanıtlanmaz; Approval kalır.

Katalog çalışma sırasında düşerse breaker/timeout CatalogUnavailable üretir;
hiçbir mevcut Unknown temizlenmez. Yazmalar cache’i atlar; okumalar rol ve
sıralı search_path dahil cache kimliğiyle TTL kullanır.
