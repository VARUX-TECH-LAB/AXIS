# AXIS Faz 6.2C — Devam: MySQL yapısal yürütme kapısı

Ham kanıtlarda yerel yollar (`/home/vl3`, `/tmp/...`) değiştirilmeden korunmuştur; sır veya anahtar içermez.

2026-12-03–04, Europe/Istanbul. Rapor tercihi: bu ayrı final dosyasıdır;
`PHASE6_2C_REPORT.md` içindeki durdurma raporu korunmuştur.
Ham çıktılar: [evidence-6.2c-final](evidence-6.2c-final/).

## Başlangıç doğrulaması

İlk araç çağrısında dal `faz6/execution-gate`, HEAD
`ee34c7de0a8373d0fb2afa6192d65fd84654bbaa`, `git status --short` çıktısı boştu.
Kanıt dizini bundan sonra açıldı. Author ve committer için istenen kimlik:
Selman Vural <vuralselman00@gmail.com>. Push yapılmadı.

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

**C1 tamamlandı.**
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

## C2 — Run sınırları ve seq olayları

C2 uygulandı; ayrıntılı kapanış ve kanıtlar aşağıdadır.

## C3 — Kanıt kapıları

**C3 tamamlandı.** Son kaynak üzerinde bütün zorunlu kapılar yeşildir.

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

## C2 doğrulama kapanışı

C1 commit'i: `29a1dd452fb87390f0e2a3d9d27ed82abdd6bdec`.
C2 workspace **796 passed / 0 failed / 94 ignored**;
[ham çıktı](evidence-6.2c-final/workspace-c2-final.txt).
C1'e göre beş yeni kalıcı test vardır; silinen test yoktur.

- `RunStarted`: binary dinlemeye başlamadan somut writer commit ack'i bekler. Hata veya timeout'ta listener açılmaz.
- `PriorRunUnclean`: önceki RunStarted için temiz kapanış yoksa yeni run başlamadan yazılır. Önceden PriorRunUnclean ile açıklanan run tekrar tekrar bildirilmez. Kaybın kapsamı ve sayısı `unknown` olarak belirtilir.
- `RunClosedClean`: listener yeni kabulü durdurur, session task'lerini sonlandırıp bekler; sonra bounded writer kuyruğunda flush/sync receipt'i alınır. Receipt ack'i çağırana geçmeden Close mesajı oluşturulamaz. Somut writer yalnız aynı writer'a ait receipt'i tüketerek temiz kapanışı yazar.

Genel `commit_event`/`log` API'si bu üç run olayını reddeder. `RunFlushReceipt`
private alanlıdır; public constructor, Clone, Copy veya Deserialize yolu yoktur.
Bu, C0 ApprovalReceipt'in güven kökünü değiştirmez ve receipt ihraç yetkisini
bir trait'e veya callback'e vermez.

Her mint edilen seq için ağ yazısından önce tek yetkili karar olayı kaydedilir:
SQL/handshake/diğer lifecycle yollarında `PermitDecision`, mevcut control
komutlarında seq/class/wire hash ile genişletilmiş `ControlCommandDecision`.
Kontrol komutu için ikinci bir PermitDecision yazılarak sayım şişirilmez.
Ağ yazısından sonraki `PermitConsumed.forwarded`, IO sonucudur; upstream SQL'in
başarıyla çalıştığı iddiası değildir. Ret kararları permit tüketmez ve seq alanı
boştur; 0 verilmez. Execution kararında evaluator digest'i de korunur.

Gap, run id ile session başına **tam** seq aralıkları taşır. Ayrık kayıplar bir
aralığa yuvarlanmaz. Metadata en çok 4096 kayıp seq tutar; sınır aşılırsa veya
ack sonucu belirsizse kapsam `unknown` olur. Olay kayıp sayısı da güvenilir
olmayan durumda `unknown` yazılır. Ayrı spool eklenmedi.

### Run ve gap testleri

[Beş testin ilk tam çıktısı](evidence-6.2c-final/run-boundaries-c2-initial.txt):
**5 passed / 0 failed**. Son workspace aynı testleri yeniden geçti.
Başlangıç commit hatası, generic API'den clean-close sahtesi, temiz run sonrası
yanlış unclean üretmeme, kapanışsız run'ın açıklanması, flush hatasında clean
marker olmaması ve a:1–2/a:4/b:9 ayrık gap aralıkları gerçek WAL ile sınandı.

Son workspace koşumunun public WAL/epoch dosyaları
[manifest](evidence-6.2c-final/run-wals-c2/manifest.json) altında korunur.
Dolu WAL'lar ayrı verifier binary'siyle yeniden doğrulanmıştır; başlangıç hata
WAL'ı boştur. Anahtar seed'i test fixture'ının sabit sentetik seed'idir;
private key dosyası üretilmedi veya kanıtlara kopyalanmadı.

### Tarihsel fixture

[historical-c2.txt](evidence-6.2c-final/historical-c2.txt): **24 event / 2 epoch**,
aynı `b73d6b132968309e1ffb088da4e4e9a101c2fdeb07b9570fe02acfbb3f03b8e0`.
Workspace içindeki tarihsel test de geçti.

### fixed_wal_bytes

[fixed-wal-c2.txt](evidence-6.2c-final/fixed-wal-c2.txt): **5618 bayt**,
aynı `5c7ae85b4fc22023bc6b2dd489ce4bff2b7ee93b46bb49a98ba8c691bd90a2f9`
son event hash'i. Dondurulmuş WAL'a byte byte assertion geçer.

### Clippy

[clippy-c2-final.txt](evidence-6.2c-final/clippy-c2-final.txt): exit **0**.
İlk koşumdaki redundant closure kırmızısı
[clippy-c2.txt](evidence-6.2c-final/clippy-c2.txt) dosyasında korunur; düzeltildi.

### Fmt

`cargo fmt --all` uygulandı; önceki check
[fmt-c2.txt](evidence-6.2c-final/fmt-c2.txt) içindedir. Commit öncesi tekrar
kontrol edilir. Yeni protocol event'leri dışındaki tarihsel serde temsili
ve hash fonksiyonu değiştirilmedi; MySQL /10 dışında yeni sürüm bump'ı yoktur.

## C3 kanıtları

C2 commit'i: `71fe56f5c32cca057dabf0bd0e1fc4ebd04f0f72`.
C3'ün iddiası **MySQL adaptöründe yapısal yürütme kapısıdır**.
PG adaptörü, PG IR, policy dili, SQL rewrite/split, cache/pooling/spool,
anchoring, 6.3 PrepareOnly/değer-yapı belirsizliği ve 5b.2 zarf/payload ayrımı
bu teslimin iddiasına eklenmedi.

### Sayım eşitliği

`real_frames_equal_all_four_permit_classes_and_consumed_sequences` gerçek TCP
mock upstream'inin okuduğu **5 tam MySQL classic frame**'i signed WAL'daki kararlarla
karşılaştırır. Header ve payload dahil her frame'in SHA-256'sı permit olayının
wire_hash'iyle aynıdır. Sonuç:

`5 frame = 1 Execution + 1 Handshake + 2 Lifecycle + 1 LongData; istisna = 0`.

Mint/tüketim seq'leri **1,2,3,4,5**, karar seq'leri de **1,2,3,4,5**'tir.
Aynı kontrol komutu için iki karar kaydı sayılmaz. Handshake, gerçek PREPARE_OK
sonrası long data, statement close ve quit aynı session'da çalıştırılmıştır.
Üç writer fault penceresinde ayrıca birer gerçek TCP frame okunur;
her birinde tüketilen seq **{1}**, karar olayları ∪ gap kapsamı da **{1}** olur.

Ağ yazısı başarısızsa tüketilen permit/seq ile başarılı frame sayısı ayrılır.
Gerçek TCP RST testinde **1 tüketilmiş seq, 0 başarılı tam frame ve 1 başarısız
permit gönderimi** vardır; seq tekrar kullanılamaz. Genel write_all hatasında
bir prefix gitmiş olabileceği için SQL sonucu bilinmiyor olarak açıklanır.
IO başarısı, MySQL'in SQL'i başarıyla çalıştırdığı iddiası değildir.

SIGKILL sonrası kayıp sayısı ölçülemeyen run için sayı uydurulmaz:
PriorRunUnclean bütün önceki run'ın belirsiz kapsamını belirtir;
`permit_sequence_coverage=unknown`, `lost_events=unknown`.
Bu, kayıp sayısının 0 olduğu şeklinde bir eşitlik değildir.

### Fault matrisi

| Durum | Enjeksiyon / kalıcı assertion |
| --- | --- |
| Writer mint öncesi düşüyor | Somut writer'ın gerçek WAL sync hatası; Allow frame'i yine gider; seq karar veya gap ile kapsanır. |
| Writer mint–send arasında düşüyor | Permit elde edildikten sonra aynı sync hatası; gerçek frame eşitliği ve seq kapsamı korunur. |
| Writer send–olay arasında düşüyor | Send sonrası outcome gözleminden önce sync hatası; önceden kuyruğa verilen karar veya gap seq'yi kapsar. |
| Permit tüketimi sonrası upstream write hatası | Kernel TCP RST; gerçek send_permitted Err; last_seq=1, yeniden kullanım yok. |
| Onay commit hatası | Gerçek somut commit Err; receipt yok, execution permit yok. |
| Onay commit timeout'u | Somut writer 120 ms geciktirilir, çağıran 20 ms timeout alır; geç ApprovalGranted WAL'a girer ve acknowledgement alıcısı yokluğu writer tarafından approval_execution_failed ile açıklanır. |
| Receipt sonrası session task iptali | Gerçek fsync receipt'i tutan task abort edilir; Drop guard `execution not attempted` olayını yazar; permit/forward yok. |
| Ayrı alt süreçte SIGKILL | Gerçek `kill -KILL`, exit signal **9**; yeni somut writer PriorRunUnclean'i eski run id'sine bağlar. |
| Kapanışta flush hatası | Gerçek writer flush fault'u; RunClosedClean yoktur. |

Writer'ın üç pencere fault'u fsync sınırında IO hata enjeksiyonudur; writer
thread'inin üç kez öldürüldüğü iddia edilmez. Süreç ölümü ayrı SIGKILL
deneyidir. Test affordance'ları yalnız `cfg(test)` / `test-support` içindedir;
normal production binary'de aktif değildir. Sahte sink ack'i veya sahte
ApprovalReceipt üretimi kullanılmaz.

İlk somut kanıtlar: [fault windows](evidence-6.2c-final/fault-windows-initial.txt),
[TCP RST](evidence-6.2c-final/upstream-write-fault.txt),
[wire/SIGKILL/timeout](evidence-6.2c-final/execution-evidence-initial.txt),
[task iptali](evidence-6.2c-final/unused-approval-cancel.txt).
Son koşumun tamamı [fault-final.txt](evidence-6.2c-final/fault-final.txt) içindedir.

Son incelemede dispatch açıklaması sıkılaştırıldı:
permit mint edilmiş ama pre-send kapanış kontrolü nedeniyle yazma denenmemişse
`permit minted; execution not attempted` kalır. `dispatch started` yalnız
send_permitted çağrısından hemen önce atanır.
[Dar düzeltme](evidence-6.2c-final/dispatch-reporting-correction.patch.txt).
Önceki adayın bütün yeşil kapıları `pre-dispatch-reporting/` altında korunur;
son kapılar bu düzeltmeden sonra yeniden çalıştırılır.

### Unsafe yasağı

`#![forbid(unsafe_code)]` protocol-mysql, axis-policy ve axis-audit crate
köklerinde vardır. Policy ve audit'teki mevcut yasak korunmuş, protocol'e
eklenmiştir. Yeni kodda unsafe blok yoktur.

### Socket escape lint'leri

[clippy.toml](../../../clippy.toml) doğrudan socket try_write/vectored write,
into_std, into_split, try_clone, fd çıkarma, raw copy/copy_bidirectional ve
OwnedWriteHalf/std::net::TcpStream/socket2 tiplerini yasaklar. Protocol kökü
`disallowed_methods` ve `disallowed_types` lint'lerini deny eder.

Genel `AsyncWriteExt::write_all` yasağı seçilmedi: hem izinli tek upstream
sahibinin hem downstream ERR/TLS yanıtının meşru yazısı aynı trait metodudur;
clippy alıcının iş anlamına göre ayıramaz. Bunun yerine upstream transport
private alanda ve read half read-only tutulur; dış crate raw yazı trait'ine,
unsplit'e veya socket'e erişemez. Bu sınır trybuild ile sınanır. İlk bağlantı
kurma (`TcpStream::connect`) da yasaklanmadı: transport sahipliği alınmadan
önceki meşru kurulumdur; PG'nin kapsam dışı kurulumunu değiştirmek için bir
lint istisnası açılmadı. Lint, uygulamanın kendi başına başka bir DB bağlantısı
kuramayacağı iddiası değildir.

Yeni production socket-lint bastırması yoktur. TCP RST testinin dar deprecated
allow'u yalnız testte SO_LINGER=0 çağrısı içindir; socket escape allow'u değildir.

### Beş zorunlu negatif kontrol

Her kontrol geçici olarak uygulandı, beklenen kırmızı alındı, kaynak baytları
finally bloğunda geri yüklendi ve SHA-256 kaydedildi.
[Son durumlar](evidence-6.2c-final/negative-status.json),
[çalıştırıcı](evidence-6.2c-final/negative-controls.py).

| Negatif | Kırmızı |
| --- | --- |
| (a) Command fazında permitsiz Vec yazısı | E0308; CommandPermit gerekir |
| (b) Ping'i sınıflamadan çıkarmak | E0004; exhaustive match kırılır |
| (c) M03 decoder Err koluna raw Vec relay'i koymak | E0308; raw bytes upstream API'sine giremez |
| (d) RunClosedClean'i genel event API'sinden ack'siz yazmak | Gerçek WAL testi kırılır: `logger.commit_event(forged).is_err()` assertion'ı başarısız olur |
| (e) mint_approved'a receipt yerine () vermek | E0308; somut ApprovalReceipt gerekir |

Ek iki kontrol `TcpStream::try_write` ve `std::net::TcpStream` ekleyerek
clippy disallowed_methods/types yasaklarının gerçekten kırmızı verdiğini
kanıtlar. Bütün negatifler exit **101**; başarısız ürün testi yeşile çevrilmedi.
Raw çıktı ve patch'ler `negative-a-…` → `negative-g-…` dosyalarındadır.
Önceki adayın aynı kontrolleri `negative-pre-reporting/` altında saklanmıştır.

### Stable trybuild

Son workspace mevcut receipt, gate ve channel trybuild suite'lerini çalıştırır.
Yeni `RunFlushReceipt` private literal probe'u E0451 ile reddedilir.
Snapshot üretim koşumu ayrı tutulur:
[trybuild-flush-snapshot.txt](evidence-6.2c-final/trybuild-flush-snapshot.txt).
Final workspace overwrite modu kullanmaz.

### Rust 1.95 trybuild

[Audit](evidence-6.2c-final/trybuild-rust195-audit.txt),
[policy](evidence-6.2c-final/trybuild-rust195-policy.txt),
[protocol](evidence-6.2c-final/trybuild-rust195-protocol.txt).
Aynı receipt/permit/transport sınırları 1.95.0 ile sınanır; C0'daki
compiler-specific constructor snapshot seçimi korunur.

### Ortamın yeniden kurulması

Çalışma 3–4 Aralık'a yayıldı. İkinci gün /tmp venv'i silinmiş ve bu çalışmanın
phase612 etiketli üç lab konteyneri stopped durumdaydı. İlk son-workspace
koşumu bu nedenle `ModuleNotFoundError: pymysql` ile kırmızıdır;
[ham çıktı](evidence-6.2c-final/workspace-final-environment.txt).
Bu sonuç ürün regresyonu veya başarı olarak sunulmaz.

PyMySQL **1.1.2** yeniden kuruldu; stopped, bu işe ait disposable konteynerler
kaldırılıp **aynı C0 host-lab.sh** ile yeni MySQL **8.4.11** fixture'ları açıldı.
[Python kurulumu](evidence-6.2c-final/python-reinstall.txt),
[sürüm](evidence-6.2c-final/python-final-environment.txt),
[lab envanteri](evidence-6.2c-final/stopped-lab-inventory.txt),
[yeniden kurulum](evidence-6.2c-final/lab-restart.txt).
İsim çakışmalı ilk restart girişimi de ayrı ham dosyada korunur.

### Son workspace

**805 passed / 0 failed / 94 ignored**, exit 0.
[Ham çıktı](evidence-6.2c-final/workspace-final.txt). Baseline 790/0/94 idi;
net +15 passed, ignored artışı yok.
[İsim farkı](evidence-6.2c-final/workspace-final-name-diff.json): 16 eklenen ve
1 kaldırılan legacy-API testi. `killed_run_child` normal koşumda alt süreç
yardımcısıdır; SIGKILL güvenlik assertion'ı parent testte yapılır. Bu yardımcı
ayrı bir güvenlik senaryosu olarak sayılmaz.

### Son canlı matris

**382 passed / 0 failed / 0 ignored**, exit 0.
[Ham çıktı](evidence-6.2c-final/mysql-final.txt). Baseline 367/0/0 idi; net +15.
[İsim farkı](evidence-6.2c-final/mysql-final-name-diff.json) aynı legacy testi
çıkarma ve yeni kanıt testlerini açıkça listeler. Eski canlı senaryoların
hepsi geçer. Greeting öncesi relay beklentileri F-M04 gereği değişmiştir;
SetOption son kaynakta karar + permit ile baseline forward davranışını korur.
SHOW INDEX suffix testi C1'in kapattığı açıktır. Golden kararları ve diğer
canlı senaryolarda regresyon görülmedi.

İki ek root gerçek-transport testi **2/0/0**:
[live-transport-final.txt](evidence-6.2c-final/live-transport-final.txt).
Gerçek MySQL/PyMySQL, imzalı WAL, queue/disk kaybı, onay alanları ve tek-bayt
tamper retleri bu ek koşumdadır; normal workspace/matris toplamına eklenmez.

### Son clippy

`cargo clippy --workspace -- -D warnings`:
[clippy-final.txt](evidence-6.2c-final/clippy-final.txt).
Bu komutun kapsamı all-targets olarak genişletilmedi. Var olan test uyarıları
ve proc-macro-error2 future-incompat bildirimi ham dosyalarda korunur.

### Son fmt

`cargo fmt --all --check`:
[fmt-final.txt](evidence-6.2c-final/fmt-final.txt).

### Son tarihsel fixture ve sabit WAL

[historical-final.txt](evidence-6.2c-final/historical-final.txt) ve
[fixed-wal-final.txt](evidence-6.2c-final/fixed-wal-final.txt).
Fixture baytları ve last_event_hash değişmez; fixed_wal_bytes dondurulmuş WAL'a
byte byte eşittir. Son bağımsız invariance özeti aşağıda tamamlanır.

### Son golden ve PG

[MySQL golden](evidence-6.2c-final/golden-mysql-final.txt),
[PG golden](evidence-6.2c-final/golden-pg-final.txt),
[gerçek PG üretici stdout](evidence-6.2c-final/pg-final.jsonl).
Golden dosyasında tek satır değiştirilmez; MySQL 12 gerçek karar satırı ve PG
üretici stdout'u başlangıçla karşılaştırılır.

### Mint yetkisinin son mühürlenmesi

Son kaynak incelemesinde Handshake/LongData mint yetkisi doğrudan kendi
somut sahiplerine taşındı. `axis-policy` içinde bunları ham bytes'tan üreten
public fonksiyon kalmadı. Oradaki Stage A uyumluluk placeholder'ları
mint edilemez ve upstream API'si bunları kabul etmez.

- Aktif `connection_state::HandshakePermit` private alanlıdır; constructor yalnız ConnectionState metodudur. Tam tek frame, decoder limiti, beklenen wire seq, client turn ve paket şekli doğrulandıktan sonra mint edilir. Mint, FSM istemci olayını tüketmeden önce yapılır. Caching SHA2 fast-auth-success (01 03) sonrasında istemci reply turn'ü açılmaz.
- Aktif `prepared_registry::LongDataPermit` private alanlıdır; constructor registry'nin kendi metodudur. Registry kaydı **ve** izinli prepare authorization kaydı yoksa permit üretilemez. Eksik/yanlış frame de reddedilir; başarısızlık seq ilerletmez.

[İki authority testi](evidence-6.2c-final/authority-mint-tests.txt),
[gerçek wire tekrar kontrolü](evidence-6.2c-final/owned-authority-wire.txt) ve
[iki private literal snapshot'ı](evidence-6.2c-final/trybuild-authority-snapshots.txt)
korunur. Son stable ve 1.95 trybuild bu aktif tiplerin E0451 retlerini de içerir.
Önceki tamamı yeşil aday `pre-owned-authority/` altında saklanmıştır;
**son bütün kapılar sahiplik değişiminden sonra yeniden çalıştırıldı**.

### Bağımsız son invariance

[Özet kontrolü](evidence-6.2c-final/summary-final.txt),
[makine-okunur invariance](evidence-6.2c-final/invariance-final.json),
[bütün son sayımlar](evidence-6.2c-final/test-counts-final.json).
İlk özet denemesi rg dosya çıktı sırasına takıldı; değer değişikliği değildi.
Satırlar sıralanarak aynı beş sürüm deklarasyonu karşılaştırıldı;
[ilk ham assertion](evidence-6.2c-final/summary-initial-order.txt) korunur.

| Değişmez | Sonuç |
| --- | --- |
| Ortak golden dosyası SHA-256 | `b2dc67db64e8e62610ab596f37e761d79687af34f2acf4fcd4ccb975f379673b` — aynı |
| PG üretici stdout SHA-256 | `1b22044dcb5434a1f25ec245cb8ca7d4b37e226b2c6467f94a9b3e0fddc842df` — byte byte aynı |
| Tarihsel last_event_hash | `b73d6b132968309e1ffb088da4e4e9a101c2fdeb07b9570fe02acfbb3f03b8e0` — aynı |
| Fixed WAL | 5618 bayt; SHA-256 `369f24757a3c4c4c2b7447df30fcd175768af3c7c65eff324d4efc6ea68715f5` — byte byte aynı |
| Sürüm | Yalnız C1 MySQL `/9 → /10`; engine `/1`, PG `/1`, IR `2`, PG IR `0` aynı |
| PG kaynak farkı | Boş; [ham diff](evidence-6.2c-final/pg-source-diff.txt) |
| Receipt issuer | C0 `commit_approval` fonksiyon gövdesi byte byte aynı |
| Approved mint | C0 `mint_approved` fonksiyon gövdesi byte byte aynı |
| Legacy güncel Rust kaynakları | 0 eşleşme; [ham çıktı](evidence-6.2c-final/legacy-source-final.txt) |

[Son mint/receipt çağrı envanteri](evidence-6.2c-final/mint-callers-final.txt) ve
[son panic dökümü](evidence-6.2c-final/panic-final.txt) kaydedildi.
Kalan üretim panic gerekçeleri C1 tablosundaki yerel invariants'tır;
yeni eşleşmeler authority/fault testlerinin cfg(test) assertion'larıdır.

[Son fault WAL manifest'i](evidence-6.2c-final/fault-wals-final/manifest.json)
7 geçerli public WAL/epoch çiftini içerir; bağımsız verifier her birinde
exit 0 verir. Frame hash eşitliği, SIGKILL, late timeout, üç writer penceresi
ve task iptali ham imzalı veriden yeniden incelenebilir. Private signing key
kanıtlara kopyalanmadı.

### Teslim

C1 `29a1dd4` → C2 `71fe56f` → C3 teslim sırası korunur.
Author ve committer **Selman Vural <vuralselman00@gmail.com>**.
Son run statüleri [final-status.json](evidence-6.2c-final/final-status.json)
içindedir; hepsi 0. Beklenen negatifler bu yeşil toplamdan ayrıdır.
[Final çalıştırıcı](evidence-6.2c-final/run-final-checks.py) ham son kanıtların
üstüne yazmayı reddeder; yeniden koşum için yeni çıktı dizini seçilmelidir.
Golden, fixture veya sabit WAL durma koşulu tetiklenmedi. Push yok.

Son source whitespace ve fmt kontrolleri de temizdir:
[source-whitespace-final.txt](evidence-6.2c-final/source-whitespace-final.txt),
[fmt-precommit.txt](evidence-6.2c-final/fmt-precommit.txt).
Bu çalışmanın phase612 etiketli üç disposable lab konteyneri kanıt toplama
sonrasında kaldırıldı; [temizlik](evidence-6.2c-final/lab-cleanup-final.txt).
Kanıt dosyalarının SHA-256 envanteri `evidence-6.2c-final/SHA256SUMS` içindedir.

Handshake mint öne alındığında seq gözlemi de doğrudan mint'in yanına taşındı:
pre-send kapanış kontrolü permit'i düşürse bile mint edilmiş seq kayıtsız kalmaz.
Arada await yoktur. Önceki yeşil aday `pre-handshake-seq-observation/` altında
korunur; bütün final kapıları bu son gözlem sırasıyla tekrar geçti.

Kaynakların staged whitespace kontrolü exit 0'dır. Ham Cargo/rustc/patch
çıktılarının trailing whitespace'i değiştirilmediğinden bütün ham kanıtları
kapsayan check exit 2 verir; sonuç
[staged-whitespace-status.json](evidence-6.2c-final/staged-whitespace-status.json)
içindedir. Bu, source/fmt veya test hatası olarak gizlenmez.
