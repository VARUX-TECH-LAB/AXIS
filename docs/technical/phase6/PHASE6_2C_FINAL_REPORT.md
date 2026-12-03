# AXIS Faz 6.2C — Devam: MySQL yapısal yürütme kapısı

2026-12-03, Europe/Istanbul. Rapor tercihi: bu ayrı final dosyasıdır;
`PHASE6_2C_REPORT.md` içindeki durdurma raporu korunmuştur.
Ham çıktılar: [evidence-6.2c-final](evidence-6.2c-final/).

## Başlangıç doğrulaması

İlk araç çağrısında dal `faz6/execution-gate`, HEAD
`ee34c7de0a8373d0fb2afa6192d65fd84654bbaa`, `git status --short` çıktısı boştu.
Kanıt dizini bundan sonra açıldı. Author ve committer için istenen kimlik:
Selman Vural <vuralselman00@gmail.com>. Push yapılmayacak.

Güven kökü aynen korunur: **receipt varsa, o dosyaya fsync'lenmiş imzalı bir
onay olayı vardır; yapılandırmanın doğruluğu bu iddiaya dahil değil.**

## Yeniden alınan baseline

| Kontrol | Sonuç | Ham çıktı |
| --- | --- | --- |
| Workspace | 790 passed / 0 failed / 94 ignored | [workspace-baseline.txt](evidence-6.2c-final/workspace-baseline.txt) |
| Canlı MySQL matrisi | 367 passed / 0 failed / 0 ignored | [mysql-baseline.txt](evidence-6.2c-final/mysql-baseline.txt) |
| Tarihsel fixture | 24 event / 2 epoch; değişmeyen last_event_hash | [historical-before.txt](evidence-6.2c-final/historical-before.txt) |
| fixed_wal_bytes | Geçti | [fixed-wal-before.txt](evidence-6.2c-final/fixed-wal-before.txt) |
| PyMySQL | 1.1.2, `/tmp/axis-phase6-2b-python/bin/python3` | [python-environment.txt](evidence-6.2c-final/python-environment.txt) |
| Golden dosyası ve fixture baytları | Başlangıç SHA-256 envanteri | [frozen-before.json](evidence-6.2c-final/frozen-before.json) |
| MySQL golden | 12 gerçek karar satırı | [golden-mysql-before.txt](evidence-6.2c-final/golden-mysql-before.txt) |
| PG golden | Geçti | [golden-pg-before.txt](evidence-6.2c-final/golden-pg-before.txt) |
| PG üretici | Gerçek stdout alındı | [pg-before.jsonl](evidence-6.2c-final/pg-before.jsonl) |
| Sürüm sabitleri | MySQL /9, PG /1, engine /1, IR 2, PG IR 0 | [versions-before.txt](evidence-6.2c-final/versions-before.txt) |

Tarihsel last_event_hash:
`b73d6b132968309e1ffb088da4e4e9a101c2fdeb07b9570fe02acfbb3f03b8e0`.
C0 `host-lab.sh` bu oturumda üç disposable MySQL 8.4.11 konteynerini kurdu:
[lab-start.txt](evidence-6.2c-final/lab-start.txt).
İlk ortam dökümündeki Python komutunda quoting hatası vardır; sürümün geçerli
ölçümü ayrı `python-environment.txt` dosyasındadır. Bu hata gizlenmedi.

## C1 — Adayın sınırları ve doğrulama durumu

**C1 tamamlandı.** C2 ve C3 tamamlanma beyanı değildir.
Üretim adayı şu değişiklikleri içerir:

- Command fazında tek yazma API'si `send_permitted`; Execution, Lifecycle ve LongData kategorileri ayrı capability taşır. İstisna listesi boştur.
- Allow yalnız gerçek evaluator'dan mühürlenen kararla `mint` kullanır. Approved hold somut `commit_approved` → receipt → `mint_approved` yolunu kullanır. Receipt'siz alternatif yoktur.
- Onay sonrası katalog ve engine bilgisi `resolve_fresh` ile yeniden değerlendirilir. Daha sıkı karar forward edilmez.
- Kullanılmayan receipt cancellation guard ile açıklanır. Geç commit sonrası acknowledgement alıcısı yoksa somut writer ayrıca `approval_execution_failed` yazar; çalıştırıldığı iddia edilmez.
- Handshake yalnız beklenen istemci turunda ve şekli uygun paketle iletilir. Auth OK işlenirken channel typestate'i değişir.
- Decoder Err ham relay yapmaz; bağlantıyı kapatır. Bilinmeyen long-data statement id iletilmez; registry yalnız izinli prepare sonrası authorization kaydeder.
- Generic SHOW identifier fallback'i effect çıkarımında desteklenmez. Böylece parser'ın `SHOW INDEX FROM t trailing garbage` girdisini generic SHOW olarak kabul etmesi ALLOW üretemez.

### Komut sınıflaması

| Sınıf | Komutlar |
| --- | --- |
| Karar + ExecutionPermit | Query, StmtPrepare, StmtExecute, InitDb, FieldList, Ping, Statistics, SetOption |
| LifecyclePermit + olay | Quit, StmtClose, StmtReset, ResetConnection |
| LongDataPermit | StmtSendLongData: registry varlığı ve izinli prepare kaydı gerekir |
| Deny | ProcessKill, Debug, ChangeUser, StmtFetch, BinlogDump, TableDump, ConnectOut, RegisterSlave, BinlogDumpGtid, bilinmeyen ve boş komut |
| İstisna | Yok |

SetOption için ilk aday deny seçeneğini kullandı. Canlı matristeki iki kırmızı,
eski forward beklentisinin bu izinli davranış farkına takılmasıydı;
[mysql-c1-option-deny.txt](evidence-6.2c-final/mysql-c1-option-deny.txt).
Bu çıktılar başarıya sayılmadı. Sonraki adayda SetOption için SessionState
kararı ve ExecutionPermit yolu kuruldu; eski forward davranışı gerçek gate'e
bağlanarak korundu. Bu adayın tam matrisi geçti; önceki iki kırmızı sonuç ayrıca korunur.

### Beklenti değişiklikleri

`relay_transparent_bytes_unchanged` ve
`vector_relay_transparent_integration` greeting göndermeyen bir mock'a
handshake öncesi COM_QUERY yolluyordu. F-M04 gereği artık upstream'e **0 bayt**
ve istemciye EOF beklerler; upstream task'i ayrıca await edilerek sıfır bayt
kanıtı testin sonucu olur. Golden beklentileri değiştirilmedi.

İlk workspace kırmızıları ayrı tutulur: /9 sürüm beklentisi, geçiş dönemi
SetOption beklentileri, F-M04 transparent testleri ve bir ortam koşumunda
PATH'e venv eklenmemesi. Bunlar final yeşil sonucu gibi sunulmaz.

## C2 — Henüz uygulanmadı

RunStarted, PriorRunUnclean, RunClosedClean ve seq aralıklı gap kapanış
kapıları için tamamlanma iddiası yoktur.

## C3 — Henüz uygulanmadı

Sayım eşitlikleri, fault matrisi, SIGKILL, socket lint negatif kontrolleri ve
stable + 1.95 final trybuild için tamamlanma iddiası yoktur.

## C1 doğrulama kapanışı

| Kontrol | Sonuç | Kanıt |
| --- | --- | --- |
| Workspace | 791 passed / 0 failed / 94 ignored | [workspace-c1.txt](evidence-6.2c-final/workspace-c1.txt) |
| Canlı matris | 368 passed / 0 failed / 0 ignored | [mysql-c1.txt](evidence-6.2c-final/mysql-c1.txt) |
| Golden MySQL | 12 gerçek karar satırı başlangıçla aynı, fixture dosyası değişmedi | [golden-mysql-c1-final.txt](evidence-6.2c-final/golden-mysql-c1-final.txt) |
| Byte conservation | 14 karar çağrısı / 7 satır / iki multi modu | [byte-c1.txt](evidence-6.2c-final/byte-c1.txt) |
| Clippy | `cargo clippy --workspace -- -D warnings`, exit 0 | [clippy-c1.txt](evidence-6.2c-final/clippy-c1.txt) |
| Legacy kaynak envanteri | Güncel Rust kaynaklarında 0 eşleşme | [legacy-source-c1.txt](evidence-6.2c-final/legacy-source-c1.txt) |

Tarihsel durdurma raporu ve onun ham kaynak dökümleri korunmuştur; bütün depo
üzerinde tarihsel belgeleri de tarayan bir rg'nin 0 vermesi iddia edilmez.
Sıfır eşleşme güncel `crates/`, `src/`, `tests/` Rust kaynakları içindir.

[Workspace test adı farkı](evidence-6.2c-final/workspace-c1-name-diff.json) ve
[canlı matris test adı farkı](evidence-6.2c-final/mysql-c1-name-diff.json) saklanır.
Eski doğrudan legacy API testi, kaldırılan API'yi çağırdığı için çıkarıldı;
onun yerine tam relay'de pre-greeting ve M03 sıfır-bayt assertion'ları vardır.
İlk red koşumlar final yeşil toplamlarına eklenmedi.

### Byte conservation tablosu

| Girdi | Multi kapalı | Multi açık |
| --- | --- | --- |
| `SELECT 1` | ALLOW | ALLOW |
| `SELECT 1 trailing garbage` | BLOCK | BLOCK |
| `SELECT 1 /*` | BLOCK | BLOCK |
| `SELECT 1` + NUL | BLOCK | BLOCK |
| `SELECT 1; SELECT 2` | BLOCK | ALLOW |
| `SHOW INDEX FROM t trailing garbage` | BLOCK | BLOCK |
| `SET TRANSACTION ISOLATION LEVEL READ COMMITTED trailing garbage` | BLOCK | BLOCK |

### Panic envanteri

[Her çağrının güncel dosya/satır kanıtı](evidence-6.2c-final/panic-c1.txt).
İstenen upstream TLS/typestate unreachable'ları, downstream çift TLS durumu,
TLS başarı tuple ayrıştırması ve approval links/policy expect'leri hata veya
kapalı dönüş yollarına çevrildi. `pending_payload` cancellation yarışı da
fail-closed ayrıştırılır.

Kalan üretim çağrıları tek tek:

| Çağrı | Gerekçe |
| --- | --- |
| client stream loop invariant expect | İlk tur Some; yeni tur yalnız iki TLS stream'i başarıyla ayrıştırıp Some atayan koldan başlar. Eksik stream ile devam kolu yoktur. |
| upstream stream loop invariant expect | Aynı sahiplik geçişi; başarısız TLS kolları yeni tura girmeden çıkar. |
| just restored client stream expect | Aynı blokta hemen önce `Some(client_read.unsplit(client_write))` atanır; arada stream'i değiştiren işlem yoktur. |
| constant valid health query expect | Sabit `SELECT 1`; istemci SQL'i değildir. |
| constant valid session query expect | Sabit `USE db`; istemci SQL'i değildir. |
| constant valid metadata query expect | Sabit `SELECT 1`; istemci SQL'i değildir. |
| serialize statement decisions expect | Yalnız derive Serialize ve BTree koleksiyonlarından oluşan somut ağaç; istemci custom serializer sağlayamaz. |
| pending pop_front unwrap | Aynı task'ta front.is_some sonrası; arada await veya queue mutasyonu yoktur. |
| nested Prepare unreachable | Dış match aynı değişmeyen popped değerin Prepare varyantını ayrı ele almıştır. |

Diğer bütün eşleşmeler `cfg(test)` içindedir; ilgili assertion/kurulum hatasını
test hatasına dönüştürür, listener binary'sine derlenmez.
