# AXIS Faz 6.2B — UpstreamChannel sahipliği ve typestate

2026-12-03, Europe/Istanbul. Depo: `~/Masaüstü/AXİS.OSS/release-work/AXIS-public`.
Dal: `faz6/execution-gate`; başlangıç HEAD: `5dd60c2f84e5e443485bb13fd422333db7915cb9`.
Başlangıç çalışma ağacı temizdi. [Önkontrol](evidence-6.2b/preflight.txt),
[HEAD](evidence-6.2b/initial-head.txt), [yerel yönerge araması](evidence-6.2b/instructions.txt).
`initial-status.txt`, kanıt dizini oluşturulduktan sonraki kontroldür ve yalnız
bu yeni dizini gösterir. Uygulama ve bütün kanıtlar aynı commit'e dahil edilir;
author ve committer: `Selman Vural <vuralselman00@gmail.com>`. Push yapılmadı.

## Başlamadan kontrol: upstream yazma envanteri

Başlangıç `tap.rs` fiziksel noktaları:

| Nokta | write_all | flush | Veri |
| --- | --- | --- | --- |
| M01 | 2477 | 2482 | Yeniden yazılmış HandshakeResponse |
| M02 | 2492 | 2497 | Ham istemci paketi |
| M03 | 2563 | 2564 | Decoder Err ham relay |

Diğer yollar da tarandı: `perform_tls_upgrade` :403 connector çağrısı,
Plain upstream TcpStream'i rustls'a move eder; bu, 6.1 envanterindeki **MT01**'dir.
`tls_stream.rs` `delegate_rw!(UpstreamStream)` Plain/Tls write/flush/shutdown
delegasyonu **MT02**'dir; yeni semantik yazma noktası değildir.
Üretimde `tap.rs:758,893` upstream split; `:838,847` unsplit;
`:3201` test kurulumundaki split idi. Başka upstream fiziksel yazma noktası yok.
`tap.rs` içindeki diğer write/flush'lar downstream veya test peer'lerine aittir.
Ayrı `mysql_async` metadata bağlantıları bu relay soketinin sahibi değildir.

[Başlangıç satırlı ham arama](evidence-6.2b/upstream-before.txt),
[başlangıç Git nesnesindeki tüm kaynak araması](evidence-6.2b/upstream-baseline-all.txt).
Envanter dışında bir nokta bulunmadı; dur koşulu oluşmadı.

## Başlamadan kontrol: digest ağacı

`content_digest`, `serde_json::to_vec(&(&EvaluationResult, PermitEpochs))`
çıktısını `axis-gate-evaluated-decision-v1\0` ayırıcısıyla SHA-256'ya verir.
Geçişli ağacın tamamı incelendi:

| Tip | Geçişli alanlar / temsil |
| --- | --- |
| EvaluationResult | Decision ×2, String, Option<String>, RiskLevel, DecisionClassification, Vec<String>, Option<ApprovalPolicy>, OperatingMode |
| DecisionClassification | Operation, QueryType, ScopeEstimate, String, Option<ActorType>, SqlTarget, Vec<String> |
| SqlTarget | Üç Option<String> |
| ApprovalPolicy | String, u64, u8 |
| PermitEpochs | İki u64 |
| Decision, RiskLevel, Operation, QueryType, ScopeEstimate, ActorType, OperatingMode | Alan taşımayan enum; derive Serialize ve sabit serde rename/alias |

HashMap/HashSet, float, özel Serialize impl'i veya serialize_with/with yok.
`axis-policy::types` içindeki classification/risk/decision tipleri axis-contract
re-export'larıdır. String/Vec/Option ve alan sırası serde derive ile belirlenir.
[Başlangıç kaynak dökümü](evidence-6.2b/digest-tree-before.txt),
[ham yasaklı yapı araması](evidence-6.2b/digest-forbidden-scan.txt): stdout boş,
`rg exit=1` eşleşme yok demektir.

## Başlamadan kontrol: ilk kırmızı baseline

**İlk `cargo test --workspace`: exit 101.**
`g1_downstream_strip_preferred_sends_no_sslrequest`, `ModuleNotFoundError: pymysql`
nedeniyle başarısız oldu. Kırmızı koşum tam workspace'i bitirmedi:
264 passed / 1 failed / 72 ignored; 26 sonuç satırı. Bu kısmi toplam,
tam baseline ile karşılaştırılmaz. [Eksiksiz ilk çıktı](evidence-6.2b/workspace-baseline.txt).

Kaynak değiştirilmeden, CI ve önceki A raporundaki `PyMySQL==1.1.2`, depo dışındaki
`/tmp/axis-phase6-2b-python` venv'ine kuruldu. [Kurulum çıktısı](evidence-6.2b/python-prerequisite.txt).
Ardından:

```sh
PATH="/tmp/axis-phase6-2b-python/bin:$PATH" cargo test --workspace
```

**Baseline: exit 0; 776 passed / 0 failed / 94 ignored; 58 sonuç satırı.**
[Ham çıktı](evidence-6.2b/workspace-baseline-ready.txt).
MySQL golden 4/0/0 ve PG golden 7/0/0 bunun içindedir.
Başlangıç golden hash'leri [dosya](evidence-6.2b/golden-before.txt),
[protokol bazında](evidence-6.2b/golden-protocol-hashes.txt);
[sürüm sabitleri](evidence-6.2b/versions-before.txt),
[PG üretici çıktısı](evidence-6.2b/pg-before.jsonl).

## Uygulama: sahiplik, TLS ve typestate

`upstream_channel.rs` gerçek stream'in tek sahibidir. `UpstreamStream` ve
`UpstreamWriteHalf` modüle özeldir. Kanal bağlı TcpStream'i by-value alır;
relay girişleri ilk await'ten önce kanalı kurar. Dışarı yalnız opak
`UpstreamReadHalf` çıkar. Read half ham Tokio half'ını, unsplit veya stream
çıkarma API'sini açmaz. Kanalda into_inner/get_mut/Deref/AsRef/AsFd/AsRawFd,
try_clone veya stream döndüren bir API yoktur. Relay kanalı AsyncWrite değildir.

`UpstreamChannel<Handshake>::upgrade_tls`, read half'ı by-value alır,
modül içinde unsplit → rustls connect → split yapar; yeni kanal ve read half
döndürür. TLS audit metadata'sı split öncesi alınır ve read half üzerinde yalnız
String olarak saklanır. Başarısız connect soketi tüketir/düşürür. Downstream
başarısızlığı veya residual plaintext kontrolünde, upstream rustls'a verilmez;
önceki Option/drop ve drain davranışı korunur. Downstream TLS/audit mantığı tap'te
kalır; upstream connector artık yalnız kanal modülündedir.

Auth tamamlanınca relay enum'u Handshake → Command geçişini by-value yapar.
State machine'de CommandReady → AuthInProgress geçişi vardır; enum bunun için
Command → Handshake geçişini de destekler. Ancak üretim tap'i **COM_CHANGE_USER'ı
reddeder**, event'i override ederek auth'a dönüşü engeller. COM_RESET_CONNECTION
yeniden auth başlatmaz. AuthFailed/Closed durumlarında yeni bir iletim kuralı
uygulanmadı; B aşamasının legacy davranışı korunur.
[Durum makinesi ve tap araması](evidence-6.2b/ownership-after.txt).

`send_permitted(ExecutionPermit)` yalnız Command impl'indedir. Session farklıysa
veya seq son başarılı write_all'ın seq'inden büyük değilse yazmadan InvalidInput
döner. Byte'lar yalnız tüketilen permit'in `into_bytes()` metodundan alınır.
Başarılı write_all sonrası seq kaydedilir; flush hatası bu kaydı geri almaz.
Üretimde permit mint veya send_permitted çağrısı eklenmedi.

## Uygulama: geçici legacy yolu

`LegacyForward` ve `LegacySite` crate içi tiplerdir. İstenen
“C aşamasının kapanış şartı: bu tip depodan silinir.” yorumu tipin üstündedir.
Üretim `tap.rs` çağrı sayıları:

| Site | send_legacy çağrısı |
| --- | --- |
| M01HandshakeRewrite | 1 |
| M02Forward | 1 |
| M03DecodeErrRelay | 1 |
| Toplam | 3 |

Kanal enum'unda ayrıca iki dispatch çağrısı vardır; bunlar yeni iletim noktaları
değildir. Kanal unit testinde her site için bir çağrı daha vardır.
[Sayımlar](evidence-6.2b/legacy-sites.txt).

M01/M02 sayaç artışları yazmadan önce aynı yerlerde kaldı; M03'e sayaç eklenmedi.
M01/M02 write hatasında flush yapılmaz, buffer drain ve break aynıdır; flush
hatası yalnız loglanır. M03 write hatasında da flush denenir ve çağıran `let _ =`
ile hatayı yutmaya devam eder. M03 kapatılmadı; F-M02/F-M03/F-M04 kapsamına
girilmedi.

## Kontrol: modül dışı sahiplik aramaları

[Komutlarıyla birlikte eksiksiz rg çıktısı](evidence-6.2b/ownership-after.txt).
İlk üç arama `crates/protocol-mysql/src` içinde `upstream_channel.rs` hariç çalışır:

- `UpstreamStream|UpstreamWriteHalf`: **0 eşleşme**.
- Upstream split/unsplit ve dış connector yolu: **0 eşleşme**.
- Dış upstream write/flush/shutdown ve socket kaçış yolları: **0 eşleşme**.

Her birinde stdout boş, `rg exit=1`. Ayrıca tüm kalan split/unsplit ve write
çağrıları dosya/satırlarıyla kaydedildi. Tap'te kalan tokio split/unsplit'ler
downstream ClientStream içindir. Compile-fail fixture'ları, kasıtlı olarak özel
tip adlarını kullanır; bunlar üretim kaynak aramasının kapsamı dışındadır.

## Kontrol: digest sabitleme

Sabit, bütün alanları dolu EvaluationResult (approval ve classification alt
ağacı dahil), epoch 7/11 ile pinlendi:
`42989dbdc0c051731c0799e9d2a3583b1416dfcf45fe039316205d48cc5035c4`.
Beklenen değer bağımsız Python JSON/SHA-256 hesabıyla üretildi;
[exact JSON fixture](evidence-6.2b/digest-fixture.json),
[digest](evidence-6.2b/digest-fixture-sha256.txt).
Test evaluator çıktısındaki gelecekteki içerik değişiminden bağımsız bir sabit
EvaluationResult kullanır. `content_digest` üzerine istenen süreç-yerelliği ve
hash koleksiyonu yasağı doc yorumu eklendi; digest algoritması değişmedi.

## Kontrol: trybuild compile-fail

A aşamasındaki gate_ui düzeni kullanıldı. Dokuz olumsuz fixture:
private stream, private write half, Handshake'te send_permitted, Command'da
upgrade_tls, into_inner, get_mut, deref, doğrudan write_all ve read half unsplit.
Bir olumlu fixture TLS + iki yönlü typestate geçişi + permit iletimini derler.
Trybuild harness'ı workspace sayımında **bir** Rust testidir.
[Snapshot üretimi](evidence-6.2b/trybuild-generate.txt); normal doğrulama tam
workspace çıktısında, overwrite kapalıdır.

CI'ın Rust 1.95 sürümüyle ayrıca çalıştırıldı. İlk koşumda iki E0599
snapshot'ı, derleyicinin “method was found for” notunun liste/satır biçimi
farkından dolayı kırmızıydı; kaynak API'si iki sürümde de reddedildi.
[İlk ham çıktı](evidence-6.2b/trybuild-rust195-initial.txt).
İki fixture'da yalnız test tarafında şeffaf Deref/DerefMut Adapter kullanıldı;
aynı yasak yöntem çağrıları ve E0599 beklentisi korunarak sürüme bağlı aday notu
kaldırıldı. [Yeni snapshot üretimi](evidence-6.2b/trybuild-portable-generate.txt),
[Rust 1.95 son doğrulama](evidence-6.2b/trybuild-rust195.txt).
Bu wrapper üretim kanalına bir Deref uygulaması eklemez.

İlk geliştirme `cargo check` koşumu, Tokio ReadHalf'ta `get_ref` bulunmadığı için
kırmızıydı. Metadata split öncesi alınacak şekilde düzeltildi; stream'e erişim
API'si eklenmedi. [İlk derleme çıktısı](evidence-6.2b/check-initial.txt).

## Kontrol: kasıtlı dış yazma negatif kontrolü

Geçici, ayrı crate fixture'ında `channel.write_all(...)` eklendi ve trybuild'e
**pass** olması gerektiği söylendi. Derleyici E0599 (AsyncWrite sınırı sağlanmıyor)
verdi; trybuild **0 passed / 1 failed; exit 101** ile kapıyı kırmızıya düşürdü.
Bu beklenen başarısızlıktır. Geçici harness ve fixture ardından kaldırıldı;
kaynaklarının `.txt` kopyaları ve [ham çıktı](evidence-6.2b/trybuild-negative-control.txt)
kanıtta duruyor. Kalıcı dış yazma compile-fail fixture'ı ayrıca korunuyor.

## Kontrol: workspace ve test sayısı farkı

İlk değişiklik sonrası tam koşum: **781 passed / 0 failed / 94 ignored**, exit 0.
[Ham çıktı](evidence-6.2b/workspace-final-initial.txt).
Geçici negatif kontrol kaldırıldıktan ve taşınabilir UI fixture düzeltmesinden
sonraki son tam koşum da **781 passed / 0 failed / 94 ignored**, exit 0;
59 sonuç satırı: [workspace-final.txt](evidence-6.2b/workspace-final.txt).

Baseline'a göre **+5 passed / +0 failed / +0 ignored**:

1. `gate::digest_tests::content_digest_fixed_complete_evaluation_fixture`.
2. `upstream_channel::tests::permitted_bytes_are_verbatim_and_reader_is_read_only`.
3. `upstream_channel::tests::wrong_session_equal_and_decreasing_sequences_write_nothing`.
4. `upstream_channel::tests::legacy_sites_preserve_bytes_in_both_states_and_phase_transitions`.
5. `upstream_transport_and_typestate_are_sealed` trybuild harness'ı.

Seq eşit/azalan ve farklı session reddinde gerçek TCP peer'inde sıfır byte
kontrol edilir; geçişler seq geçmişini korur. Verbatim bytes ve read yönü de gerçek
TCP çiftinde sınanır. Mevcut mock TLS, handshake, auth, relay ve golden testleri
tam workspace'in parçasıdır. Ignored testler zorla açılmadı.
[Sayımlar](evidence-6.2b/test-counts.json),
[test adları ve sonuçları farkı](evidence-6.2b/test-name-diff.json): kaldırılan/değişen test yok.

## Kontrol: clippy

`cargo clippy --workspace -- -D warnings`: **exit 0**.
[Ham çıktı](evidence-6.2b/clippy-initial.txt).
Yeni lint bastırma eklenmedi. Cargo'nun mevcut `proc-macro-error2` future-incompat
bildirimi sürüyor; workspace testlerindeki mevcut test uyarıları değiştirilmedi.

## Kontrol: fmt

`cargo fmt --all --check`: **exit 0**. [Ham çıktı](evidence-6.2b/fmt.txt).
Kaynak diff kontrolü temizdir. Bütün yeni ham kanıtlar dahil Git whitespace
kontrolü ise iki kanıt satırını bildirir: kaynak dökümündeki son boş satır ve
ilk baseline testinin stdout mesajındaki sondaki boşluk. Ham çıktıyı korumak
için bu kanıtlar yeniden biçimlendirilmedi.
[Tüm commit whitespace çıktısı](evidence-6.2b/diff-check-including-raw-evidence.txt).

## Kontrol: golden, sürüm sabitleri ve PG effective_policy_id

| Ölçüm | Önce = sonra |
| --- | --- |
| MySQL golden, 12 özgün JSONL satırı SHA-256 | `cd3b01c630cdfabaf66b52a6bab7c60fb9882bae12d0f02dd472fcdfb80e0bd0` |
| PG golden, 50 özgün JSONL satırı SHA-256 | `05100ff3f464263dd0757baa3f21f1fb17bc42295dde8e627b410053c7daca12` |
| Ortak corpus dosyası SHA-256 | `b2dc67db64e8e62610ab596f37e761d79687af34f2acf4fcd4ccb975f379673b` |
| PG üretici stdout SHA-256 | `1b22044dcb5434a1f25ec245cb8ca7d4b37e226b2c6467f94a9b3e0fddc842df` |
| MySQL invariant | `protocol-mysql-invariants/9` |
| PG invariant | `protocol-pg-invariants/1` |
| Engine | `axis-decision-engine/1` |
| IR / PG IR | `2` / `0` |
| Aktif PG effective_policy_id | `67c5c353263984e412b964cc7334c20bfbf4cb879abb2d9da85e120a8b31cfd9` |

Golden protokol hash'leri ortak dosyadan protokole göre özgün byte'lar seçilerek
hesaplandı. Kimlik/sürüm kaynakları, ortak golden ve meşru trafik corpus'u
başlangıç Git nesnesiyle byte düzeyinde eşit. PG üretici çıktısı önce/sonra
byte düzeyinde eşit; effective_policy_id burada da doğrulanır.
[Karşılaştırma](evidence-6.2b/invariance.txt),
[protokol hash'leri](evidence-6.2b/golden-protocol-hashes.txt),
[PG önce](evidence-6.2b/pg-before.jsonl), [PG sonra](evidence-6.2b/pg-after.jsonl).
PG adaptöründe, sürümlerde veya golden'da değişiklik yok.

## Kontrol: canlı MySQL matrisi

**Koşulmadı.** Docker'da çalışan konteyner yok;
`127.0.0.1:3307` bağlantısı `Connection refused` dönüyor.
[Ortam kontrolü](evidence-6.2b/mysql-environment.txt).
Canlı lab baseline veya değişiklik sonrası matris sonucu iddia edilmiyor.

## Teslim kapsamı

B aşaması stream sahipliği, typestate, geçici legacy etiketleri, digest koruması
ve derleme kapılarıyla sınırlıdır. Komutlara permit mint'i, RunStarted/seq olayı,
fault matrisi, clippy disallowed listesi, M03 düzeltmesi, F-M02/F-M03/F-M04,
PG adaptörü, version bump ve golden değişimi yapılmadı. Cargo.lock'taki tek fark
protocol-mysql dev bağımlılık listesine mevcut trybuild sürümünün eklenmesidir.
Denetim tekrar kaynağı: [audit_sources.py](evidence-6.2b/audit_sources.py).
