# AXIS Faz 7C — MySQL audit kalıntı riskleri

Taban HEAD: `f78fa4ed65d4e4972ddcb6add40cd7323c7bfd7b` (PR #3 merge).
Dal: `faz7/audit-residuals`. Ham taban kanıtı: `evidence-7c/00_base_head.txt`.
Durum: **tamamlandı**. R1–R4 ayrı commit; tüm commit kapıları EXIT=0. Dal push edildi; PR #4 (main'e) açık, merge Selman'da.
Yazar ve committer: Selman Vural <vuralselman00@gmail.com>.

## 7C1 — R1: per-run audit tuzu

Yeni MySQL audit hash'leri SHA-256(salt || bytes). Salt iki bağımsız OS-random UUIDv4'ten
üretilir (244 rastgele bit); tüm oturumlar imzalı yazıcının aynı run tuzunu kullanır.
Salt yalnız RunStarted payload'ına eklenir; mevcut zarf/SqlEvidence alanlarının adı,
sırası ve tipi değişmez. Debug salt'ı göstermez. Salt SQL'den türetilmez.

Onay token'ı ve imzalı makbuz tuzlu wire hash'ine bağlıdır; mint işlemi aynı tuz ve
orijinal frame ile yeniden doğrular. Yanlış bayt veya yanlış tuz yürütme izni vermez.
İç permit/registry hash'leri (audit dışı yürütme kontrolleri) değişmez.

**R1 daraltıldı. Tehdit sınırı:** per-run tuz WAL içinde açık metadata'dır; WAL'a
erişen biri tuzu da alır. Tuzsuz 7A sözlüğü artık eşleşmez; salt'a ve hash'e birlikte
erişen saldırgan salt'ı kullanarak eski sözlük saldırısını yeniden yapabilir. Tam WAL
sızıntısına karşı gizlilik garantisi değildir. Tam kapanış, anahtarı WAL dışında tutulan
HMAC gerektirir; bu sonraki faz işidir.

7C1 kapıları: `7c1-{fmt,clippy,workspace,historical,fixed-wal}.txt` dosyalarının
hepsi EXIT=0. Tarihsel 24 olay doğrulandı; fixed WAL bayt karşılaştırması geçti.
İlk koşumda tuzsuz hash bekleyen iki test kırıldı; yeni anlamla beklentileri güncellendi
(`7c1-workspace-initial.txt`). Golden ve tarihsel fixture dosyaları değişmedi.

## 7C2 — R2

Mevcut byte-conservation kapısı multi capability kapalıyken batch'i BLOCK eder.
Açıkken engine-safety ayrıca batch hard-deny uygular; engine-safety açık varsayılandır.
R2 bu varsayılan profilde teorik eksik bağlamadır; multi açık ve engine-safety kapalı
profillerde tam-frame digest yine gereklidir. Query/PREPARE/EXECUTE audit statement_digest
artık tam gelen MySQL frame'inin SHA-256(salt || frame) değeridir; onay payload'ı da aynıdır.
Aynı ilk statement ve farklı ikinci statement farklı commitment üretir.
Mevcut alanların adı/sırası/tipi değişmedi; yalnız değerlerin anlamı genişledi.
Kanıt: `7c2-byte-conservation.txt`; commit kapıları `7c2-*.txt` (hepsi EXIT=0).
Tarihsel 24 olay ve 5618 bayt fixed WAL değişmeden doğrulandı.

## 7C3 — R3

Yeni `StatementBlocked` varyantı Query/PREPARE/EXECUTE reddini session, komut,
BLOCK kararı, reason_code, tam-frame tuzlu wire_hash ve MySQL maskeli SQL ile gözlemler.
Olay ERR'den önce bounded observe yoluna verilir; await/durable commit zorunluluğu yoktur.
Yazılamadığında sorgu kararı değişmez; transport lost_events ve gap kaydı üretir.
Onay-granted'ın mevcut fail-closed durable yazma zorunluluğu korunur.

Mevcut event varyantları ve zarf serde alanları değişmedi; yalnız yeni varyant eklendi.
Mevcut decision golden korpusu signed-event dizisi içermez; bu yüzden korpus olduğu gibi
korundu. Yeni signed BLOCK davranışı için `tests/fixtures/mysql-blocked-events.jsonl`
eklendi (1 yeni olay); dinamik session/run/hash alanları testte açıkça yer tutucuya çevrilir.
Eski golden satırlarında silme/değiştirme yoktur. Ham diff: `evidence-7c/golden-diff.txt`;
şekil kanıtı: `evidence-7c/7c4-shape-proof.txt`.

Kuyruk dolu testi: lost=1, full_observations=1, critical_failures=0.
Gerçek WAL hata enjeksiyonunda istemci yine BLOCK ve upstream baytları 0;
kayıp sayılır, WAL düzelince gap yazılır. Normal yolda imzalı BLOCK olayı ve zincir doğrulanır.
Kanıt: `7c3-block-probes.txt`, `7c3-*.txt` (beş kapı EXIT=0).
Normal zincir: 7 doğrulanan olay, 1 yeni BLOCK. Arızalı zincir: 6 doğrulanan olay,
2 kayıp (paket gözlemi + BLOCK), 0 critical failure. `7c3-shape-proof.txt`: mevcut
serde bildirimleri ve 20 eski MySQL varyantı bayt düzeyinde aynı (sayım ham çıktıda).
İlk clippy derlemesindeki MaskContext tip hatası `7c3-clippy-initial.txt` içinde saklandı;
bilinmeyen sql_mode için güvenli default context kullanılarak düzeltildi.

## 7C4 — R4

ApprovalReview DTO/Display artık 7B MySQL masker'ını kullanır; raw SQL özel alanda tutulur.
Reveal: güncel bound token + pending onay nonce'una bağlı doğrulanmış operator identity
zorunlu; concrete WAL writer'ın imzalı ApprovalSqlRevealed commit ACK'sinden önce SQL dönmez.
Yanlış token/audience/identity ve çözülmüş/süresi geçmiş onay SQL açmaz; reddedilen
istekler ApprovalSqlRevealDenied ile kaydedilir. WAL arızası reveal'i fail-closed tutar.
TTY approve/reject yanında reveal kabul eder; her işlem taze JWT ister. Reveal sonrası
ham SQL yalnız açıkça audit'li olarak terminale yazılır; varsayılan görünüm maskelidir.

Tracing'den ham SQL alanları, sql_mode literal değerleri ve ham PREPARE içerebilen
pending Debug çıktısı kaldırıldı. Yeni reveal varyantları eklemelidir; mevcut serde
alanlarının adı, sırası ve tipi değişmedi. Bilinmeyen sql_mode güvenli default masking
context'iyle ele alınır. Golden değişikliği yalnız 7C3'teki yeni BLOCK fixture'ıdır.

`7c4-reveal-probes.txt`: yanlış token, audience, identity, çözülmüş onay ve WAL
arızasında reveal yok; başarılı reveal'in kaydı dönüşten önce WAL'da; zincir 15 olayla
doğrulandı. Capture edilen tracing'de literal marker 0. TTY ve gerçek MySQL kanıtı aşağıda.

## Tarihsel zincir ve fixed WAL

`7c4-shape-proof.txt`: mevcut `axis-audit::{AuditEvent, SqlEvidence, AuditEventType}`
bildirimleri, MySQL evidence struct'ları ve **20 eski MySQL event varyantının alanları
bayt düzeyinde aynı**. Eklenen varyantlar yalnız `StatementBlocked`,
`ApprovalSqlRevealed`, `ApprovalSqlRevealDenied`. RunStarted payload'ına yalnız yeni
salt/algoritma anahtarları eklendi; mevcut alan adı/tipi/sırası değişmedi.
Demir kuralın durma koşulu tetiklenmedi.

Her commit'te tarihsel fixture 24 olayı iki signing epoch ile doğruladı; tek bayt
hash/signature bozması reddedildi. Fixed WAL her seferinde **5618 bayt**, son hash
`5c7ae85b4fc22023bc6b2dd489ce4bff2b7ee93b46bb49a98ba8c691bd90a2f9`;
frozen `fixed-before.wal` ile tam bayt eşitliği testi geçti.
Fixture dosyaları değişmedi. R1/R2 digest anlamını değiştirdi; serde şeklini değiştirmedi.

## Digest anlamı ve sürüm sabiti kararı

7C'de `wire_hash` ve `statement_digest` anlamı değişti: R1 per-run tuz ekledi,
R2 statement digest'ini tüm orijinal frame'e bağladı. `git diff f78fa4e..e4c1ce4`
içinde sürüm sabiti değişikliği yoktur; `AXIS_MYSQL_INVARIANT_VERSION`
`protocol-mysql-invariants/10` olarak kaldı.

**Sabit bump edilmedi; ayırt edici: `RunStarted.payload.mysql_digest_salt` ve
`RunStarted.payload.mysql_digest_algorithm`, `crates/axis-audit/src/logger.rs:1176–1183`;
alanların üretimi `crates/protocol-mysql/src/mysql_signed_audit.rs:197`.** Audit
okuyucusu aynı run'ın imzalı RunStarted olay baytlarından eski anlamı 7C anlamından
ayırt edebilir. Canlı kanıt `evidence-7c/mysql-run/audit.wal:1`: iki alan da mevcut,
algoritma `sha256(salt||bytes)`. Taban `f78fa4e` içindeki
`docs/technical/phase7/evidence-7b/mysql-run/audit.wal:1` RunStarted payload'ında
yalnız `run_id` vardır; iki digest metadata alanı yoktur.

Sabit kuralı: `crates/axis-policy/src/effective_policy.rs:3–16`. Ortak sabit evaluator
semantiği içindir; protokol sabiti classifier/invariant/hard-deny semantiği içindir.
Digest bu değişiklikte audit kanıt alanıdır; bu nedenle sabit bump edilmedi.

## Açık sınırlar / sonraki faza not

- R1 daraltıldı; per-run tuz WAL içinde açıktır ve WAL'a erişen biri tuzu da alır.
  Tam kapanış, anahtarı WAL dışında tutulan HMAC gerektirir; sonraki faz işidir.
- Reveal çıktısı tracing ile aynı stderr'i paylaşır; yetkili reveal'in ham SQL'i bu
  ortak stderr akışında bulunur.

## Golden diff

`git diff f78fa4e -- tests/fixtures crates/axis-audit/tests/fixtures` yalnız 7C3'ün
**1 satırlık yeni** `mysql-blocked-events.jsonl` dosyasını gösterir. Mevcut decision
korpusu, audit-historical-v0, audit-serde-v1 ve fixed WAL diff'i boş.
Bu golden imzalı WAL'ın tamamı değildir: tek yeni BLOCK payload'ının beklenen şeklini
sabitler; dinamik run/session/hash değerleri açıkça yer tutucudur. Eski olayların şekli
ayrı kaynak bayt karşılaştırması ve frozen WAL testleriyle korunur.

## Canlı MySQL lab

MySQL **8.4.11**, yerel imaj; imaj kimliği `lab-image.txt`. Yeni binary:
`cargo build --locked --bins` EXIT=0 (`7c4-build-bins.txt`). Gerçek PyMySQL + signed
`axis-mysql-tap` + TTY stdin/proof akışı: `live_probe.py`, `live-probe.txt`.

- `mysql-run/`: **PASS verified_events=310**, 11 imzalı BLOCK olayı; policy write BLOCK
  mevcut. Multi kapalı `SELECT 1; DROP TABLE t7a` BLOCK. Multi açık batch engine hard-deny;
  olayın digest'i **tüm orijinal frame** ile eşleşiyor, ilk statement hash'iyle eşleşmiyor.
- 7A'nın değişmemiş tuzsuz sözlük script'i yeni WAL'da tekrar koştu: **100000 aday,
  RECOVERED yok** (`evidence-7c/live-probe.txt:25`: `candidates=100000 recovered=false`). Beklenen tuzlu PIN frame hash'i
  WAL'da bulundu; dolayısıyla başarısızlık olayın yokluğundan kaynaklanmıyor.
- İki run aynı `SELECT id FROM t7a WHERE id = 4711` sorgusunu çalıştırdı; run tuzları ve
  wire hash'leri farklı. Her WAL'da tuz yalnız bir RunStarted olayında.
- TTY'de literal'li CREATE TABLE varsayılan olarak maskeli; kimlik proof'u ile reject
  edildi. Başarılı/başarısız gerçek COM_STMT_PREPARE ve FileIo block yolları çalıştırıldı.
  WAL/epochs/stdout/tracing'de tüm `LEAK_*` marker'ları ve `4711` token'ları 0.
- `mysql-reveal-run/`: **PASS verified_events=42**; başlangıç görünümünde marker 0.
  Taze JWT ile reveal → imzalı ApprovalSqlRevealed WAL'da → ham SQL terminalde görünür.
  İkinci taze JWT ile approve → sorgu gerçek MySQL'de başarıyla çalıştı; tuzlu makbuzun
  exact-frame bağı da canlı olarak doğrulandı.
- Açıkça istenmiş reveal SQL'i `mysql-reveal-run/tap.stderr` içinde **bilerek vardır**;
  TTY ve tracing aynı stderr'i paylaşır. Tracing sayımında yalnız bu yetkili terminal
  JSON bloğu çıkarıldı; tracing marker sayısı 0. "Stderr dosyasının tamamında raw yok"
  iddiası yapılmıyor. WAL, epochs ve stdout reveal'den sonra da literal içermez.
- Salt öğrenildiğinde aynı PIN hash'inin hesaplanabildiği de doğrulandı:
  `R1_SALT_DISCLOSED known_salt_recovers_4711=true`. Bu açık kalan tehdit yukarıdaki R1
  sınırıdır; tam WAL sızıntısına karşı korunma iddiası yoktur.
- İki tap temiz run_closed_clean ile kapandı, exit 0. Lab konteyneri kaldırıldı
  (`lab-cleanup.txt`); geçici private signing key'ler silindi, yalnız public key saklandı.

## Commit kapıları ve kimlik

| Commit | fmt | CI clippy | Tam workspace (geçti / hata / ignored) | Tarihsel / fixed WAL |
|---|---|---|---|---|
| `dff7e0c` 7C1 | 0 | 0 | 829 / 0 / 94, exit 0 | exit 0 / 0 |
| `a08e818` 7C2 | 0 | 0 | 830 / 0 / 94, exit 0 | exit 0 / 0 |
| `88a90a8` 7C3 | 0 | 0 | 832 / 0 / 94, exit 0 | exit 0 / 0 |
| 7C4 (bu commit) | 0 | 0 | 833 / 0 / 94, exit 0 | exit 0 / 0 |

Komutlar:
`cargo fmt --all -- --check`, `cargo clippy --locked --workspace -- -D warnings`,
`cargo test --locked --workspace --no-fail-fast` (release-work/venv PATH'te),
`cargo test --locked --test audit_historical_fixture -- --nocapture`,
`cargo test --locked -p axis-audit fixed_wal_bytes -- --nocapture`.
Ham çıktılar: `evidence-7c/7c{1,2,3,4}-{fmt,clippy,workspace,historical,fixed-wal}.txt`.
94 ignored test default workspace kapsamının dışında kaldı; tüm ignored lab testlerinin
çalıştırıldığı iddia edilmiyor. Yukarıdaki canlı probe ayrıca çalıştırıldı.
Clippy exit 0; Cargo'nun mevcut proc-macro-error2 future-incompatibility notu devam ediyor.

Toplu sayım/çıkış doğrulaması: `final-gates-summary.txt`; serde/frozen dosyalar:
`shape_proof.py`, `7c4-shape-proof.txt`; gerçek WAL imzaları: her run'ın `verify.txt` dosyası.
İlk başarısız geliştirme denemeleri silinmedi (`7c1-workspace-initial.txt`,
`7c3-clippy-initial.txt`); commit edilen son kapıların hepsi yeşildir.

Dört commit'in author+committer ham kaydı `commit-identities.txt`; hepsi
Selman Vural <vuralselman00@gmail.com>. Dal push edildi (PR #4).
