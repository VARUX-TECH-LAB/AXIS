# AXIS Faz 7C — MySQL audit kalıntı riskleri

Taban HEAD: `f78fa4ed65d4e4972ddcb6add40cd7323c7bfd7b` (PR #3 merge).
Dal: `faz7/audit-residuals`. Ham taban kanıtı: `evidence-7c/00_base_head.txt`.
Çalışma sürüyor; tamamlanmamış kapılar için başarı iddiası yok. Push yapılmayacak.

## 7C1 — R1: per-run audit tuzu

Yeni MySQL audit hash'leri SHA-256(salt || bytes). Salt iki bağımsız OS-random UUIDv4'ten
üretilir (244 rastgele bit); tüm oturumlar imzalı yazıcının aynı run tuzunu kullanır.
Salt yalnız RunStarted payload'ına eklenir; mevcut zarf/SqlEvidence alanlarının adı,
sırası ve tipi değişmez. Debug salt'ı göstermez. Salt SQL'den türetilmez.

Onay token'ı ve imzalı makbuz tuzlu wire hash'ine bağlıdır; mint işlemi aynı tuz ve
orijinal frame ile yeniden doğrular. Yanlış bayt veya yanlış tuz yürütme izni vermez.
İç permit/registry hash'leri (audit dışı yürütme kontrolleri) değişmez.

**Tehdit sınırı:** salt WAL içinde açık metadata'dır. Tuzsuz 7A sözlüğü artık eşleşmez;
salt'a ve hash'e birlikte erişen saldırgan salt'ı kullanarak eski sözlük saldırısını
yeniden yapabilir. Tam WAL sızıntısına karşı gizlilik garantisi değildir. WAL/salt erişim
kontrolü gerekir; kalıcı gizli anahtarlı HMAC bu fazın istenen salt yaklaşımından farklıdır.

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
Eski golden satırlarında silme/değiştirme yoktur. Ham diff ve eski serde şekli kanıtı kapanışta.

Kuyruk dolu testi: lost=1, full_observations=1, critical_failures=0.
Gerçek WAL hata enjeksiyonunda istemci yine BLOCK ve upstream baytları 0;
kayıp sayılır, WAL düzelince gap yazılır. Normal yolda imzalı BLOCK olayı ve zincir doğrulanır.
Kanıt: `7c3-block-probes.txt`, `7c3-*.txt` (beş kapı EXIT=0).
Normal zincir: 7 doğrulanan olay, 1 yeni BLOCK. Arızalı zincir: 6 doğrulanan olay,
2 kayıp (paket gözlemi + BLOCK), 0 critical failure. `7c3-shape-proof.txt`: mevcut
serde bildirimleri ve 24 eski MySQL varyantı bayt düzeyinde aynı (sayım ham çıktıda).
İlk clippy derlemesindeki MaskContext tip hatası `7c3-clippy-initial.txt` içinde saklandı;
bilinmeyen sql_mode için güvenli default context kullanılarak düzeltildi.

## 7C4 — R4

Bekliyor.

## Tarihsel zincir ve fixed WAL

Mevcut serde struct alanları değiştirilmeyecek. Her commit için fmt, CI clippy,
tam workspace, tarihsel fixture ve fixed WAL ham çıktıları evidence-7c altında tutulur.
