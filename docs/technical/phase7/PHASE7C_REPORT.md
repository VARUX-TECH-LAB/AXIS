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

Bekliyor.

## 7C3 — R3

Bekliyor.

## 7C4 — R4

Bekliyor.

## Tarihsel zincir ve fixed WAL

Mevcut serde struct alanları değiştirilmeyecek. Her commit için fmt, CI clippy,
tam workspace, tarihsel fixture ve fixed WAL ham çıktıları evidence-7c altında tutulur.
