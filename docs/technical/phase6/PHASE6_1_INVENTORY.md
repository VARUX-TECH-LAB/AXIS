# AXIS Faz 6.1 — Upstream yazma noktaları envanteri

## Sonuç ve kapsam

İnceleme: 2026-12-02 (Europe/Istanbul). Dal: `faz6/execution-gate`.
`origin/main` fetch edildi; yerel `main` ile aynı olan
`2026b97e4d2eeadca55a5a2d83dbf3c7600f192d` üzerinden dal açıldı.
Bu çalışma salt kod okuma ve mevcut yerel testlerle ölçümdür. Üretim kodu,
Cargo manifest/lock ve hiçbir `.rs` dosyası değiştirilmedi. Bulgu düzeltmesi yok.

**PG önerisi: “yalnız ölçüm, 6.2'de PG sarılmaz”.** 6.2 iddiası
**“MySQL'de yapısal kapı”** olarak daraltılmalı. PG'nin ortak transport metodu
var; bütün trafik için tek giriş yok. Aşağıdaki P tablosunda istemci kaynaklı
**15 çağrı noktası / 13 fonksiyon**, yalnız startup sonrasında bile
**12 nokta / 12 fonksiyon** var. Üstelik CancelRequest farklı socket/sink kullanıyor.
MySQL'de istemci paketleri **3 fiziksel `write_all` / 1 fonksiyon** içinde birleşiyor;
üçüncüsü karar kontrolü dışındaki decoder hata yoludur. Bu sayılar kapının bugün
var olduğunu göstermez; 6.2'de kapsanacak yüzeyi gösterir.

### Sayım birimi

- **Çağrı noktası:** byte kaynağı ve önceki kararı belli bir dispatch satırı.
  `flush` aynı satır grubunda belirtilir, ikinci payload noktası sayılmaz.
- **Sink:** `write_all` işlemini gerçek stream'e uygulayan alt katman.
  PG `backend.write_all` çağrıları ile `forwarder.rs:55` tekrar toplanmaz.
- **Kaynak (a):** istemci byte'ları; capability rewrite sonrası paket de (a)'dır.
  **Kaynak (b):** AXIS'in ürettiği byte'lar. Cancel paketi istemci tarafından
  tetiklenir fakat gerçek backend anahtarıyla yeniden üretilir; (b) sayılır.
- `HANDSHAKE`, SQL izninden önceki bağlantı/auth trafiğidir; politika kararı yokluğu
  ayrıca yazılır. `FORWARD_AFTER_DECISION`, runtime dal kontrolünü anlatır;
  `ExecutionPermit` veya tip düzeyinde sahiplik güvencesi anlamına gelmez.
- `RELAY`, politika kararı almayan şeffaf aktarımdır. Aynı fiziksel sink farklı
  yollarda birden fazla sınıfa hizmet edebilir; bunlar benzersiz nokta toplamında
  bir kez sayılır. TLS handshake/close kayıtları payload sayısından ayrı tutulur.
- Sayılar statik kaynak noktası sayısıdır; çalışırken gönderilen byte hacmi veya
  bağlantı sayısı değildir. Driver'ın içeride ürettiği paket adedi **BELİRSİZ**;
  burada repo içindeki driver çağrıları listelenir, dependency kaynakları incelenmedi.

## 1. Aday tarama ve her eşleşmenin ayrıştırılması

İstenen komutun stdout/stderr ve exit code'u [01-write-candidates.txt](evidence/01-write-candidates.txt)
içinde, bağlamlı tekrar taraması [04-candidate-context.txt](evidence/04-candidate-context.txt)
içinde saklıdır. Driver API'leri/bağlantı/sahiplik ve özel yollar için ek ham
`rg` çıktıları [02-driver-ownership.txt](evidence/02-driver-ownership.txt) ve
[03-special-paths.txt](evidence/03-special-paths.txt) dosyalarındadır.
Grep sonucu tek başına upstream kabul edilmedi: her başlangıç eşleşmesi bağlamıyla
okundu ve [08-candidate-disposition.tsv](evidence/08-candidate-disposition.tsv)
içinde dosya:satır bazında ayrıştırıldı.

| Başlangıç rg satırlarının ayrımı | Adet | Açıklama |
|---|---:|---|
| UPSTREAM_CALL | 25 | PG dispatch/cancel/SSL ve MySQL write/flush; benzersiz payload toplamı değildir |
| UPSTREAM_SINK | 2 | PG forwarder gerçek yazmaları; dispatch ile çift sayılmaz |
| DOWNSTREAM | 40 | 20 payload write + 20 flush |
| DOWNSTREAM_WRAPPER | 10 | PG client enum poll/get_mut; upstream değil |
| BIDIRECTIONAL_WRAPPER | 10 | MySQL makrosu hem client hem upstream için açılır |
| OWNERSHIP | 8 | MySQL split/unsplit; yazma değil |
| INTERFACE | 2 | PG trait imzası ve implementasyon imzası |
| TEST | 131 | Fixture/test IO, bellek ve kanal eşleşmeleri |
| FILESYSTEM | 19 | WAL, JSON, PDF, ZIP, marker dosyası |
| OTHER_NETWORK | 1 | `src/audit/checkpoint.rs:158` HTTP webhook; DB upstream değil |
| NON_IO | 116 | Kilit, koleksiyon, lexer flush, string split, metin/fixture tanımları, kanal |
| **Toplam** | **364** | TSV'nin 364 veri satırından sayıldı |

Test/fixture ve NON_IO kategorileri üretimdeki yazma sayısına girmez. Örneğin
`phase_h_tls.rs:706` içindeki `copy_bidirectional` test köprüsüdür;
`phase5a2_catalog.rs:288` test wire recorder'ıdır. Üretimde PG/MySQL için
`copy_bidirectional`, `io::copy`, `BufWriter`, `try_clone`, `AsRawFd`, vectored
write veya raw-fd kaçışına bu taramalarda rastlanmadı. `evidence_package.rs:1262`
dosya→ZIP kopyasıdır. İddia taranan `crates/` ve `src/` Rust kaynaklarıyla sınırlıdır.

### Downstream ayrı sayımı (upstream tablosuna dahil değil)

| Dosya | Payload `write_all` satırları | Payload adet | Flush adet |
|---|---|---:|---:|
| `src/pgwire/session.rs` | 937, 943, 2719, 2728, 2735, 2783, 2797, 2922, 2939, 2943, 3327, 3338 | 12 | 13 |
| `src/pgwire/responder.rs` | 40, 53 | 2 | 1 |
| `crates/protocol-mysql/src/tap.rs` (üretim bölümü) | 466, 2378, 2564, 2925, 2935, 2984 | 6 | 6 |
| **Toplam** | Error/Ready/auth/sonuç/relay byte'ları istemciye gider | **20** | **20** |

`PgwireClientStream::poll_write` (`session.rs:140–141`) yalnız downstream'dir.
MySQL `delegate_rw!(ClientStream)` aynı makronun downstream açılımıdır.
Responder'ın generic writer'ına incelenen PG çağıranları client writer verir.

## 2. PG upstream dispatch tablosu

Kısaltma **B**: `&mut B: BackendTransport`; üretimde `PgwireSession::run` task'ının
sahip olduğu `BackendForwarder`, onun özel `BoxedBackendStream` alanı.
TCP veya `tokio_rustls::client::TlsStream<TcpStream>`; upstream split edilmez.
Aşağıdaki **P01–P15'in tamamı (a)**; P16–P18 (b)'dir.

| ID | Dosya:satır — fonksiyon | Stream / sahibi | Byte kaynağı | Önceki karar ve kararsız erişim | Sınıf |
|---|---|---|---|---|---|
| P01 | `src/pgwire/session.rs:379` — `handle_frontend_frame` | B / session task | (a) `X` Terminate, `frame.raw` | `classify_frontend` Terminate; policy değerlendirmesi yok. Yazma hatası yutulur, Close döner. | TEARDOWN |
| P02 | `src/pgwire/session.rs:915` — `forward_empty_simple_query` | B / session task | (a) boş/yalnız yorum Simple Query, `query.original_frame` | `handle_simple_query:496` boş statement listesinde evaluator'dan önce döner; aktif politika okunmuş olması Allow değildir. Batch'in boş allowed listesi de bu helper'a gider (:887). | FORWARD_NO_DECISION |
| P03 | `src/pgwire/session.rs:1715` — `handle_extended_parse` | B / session task | (a) `P`, SQL template dahil `frame.raw` | Decode ve pipeline durum kontrolü var; SQL/policy değerlendirmesi yok. İlk veya sonraki Parse, Bind kararından önce gider. | FORWARD_NO_DECISION |
| P04 | `src/pgwire/session.rs:2007` — `handle_extended_bind` | B / session task | (a) normal `B` ve parametre byte'ları | `PolicyEvaluator::evaluate`, `evaluation.decision != Allow` ise synthetic abort + return; Allow audit ve portal kaydından sonra write. Decode/resolution/policy/audit hataları bu raw write'a ulaşmaz. | FORWARD_AFTER_DECISION |
| P05 | `src/pgwire/session.rs:2294` — `forward_extended_prepared_lifecycle_bind` | B / session task | (a) SQL PREPARE/DEALLOCATE içeren `B`, `frame_raw` | `evaluation.decision == Allow` şartı; diğer kararlar abort'a döner. Pending prepared action portalda tutulur. | FORWARD_AFTER_DECISION |
| P06 | `src/pgwire/session.rs:2414` — `forward_extended_prepared_execute_bind` | B / session task | (a) SQL EXECUTE içeren `B`, `frame_raw` | Çözülmüş prepared inner template için `evaluation.decision == Allow`; ret dalları return. | FORWARD_AFTER_DECISION |
| P07 | `src/pgwire/session.rs:2462` — `handle_extended_execute` | B / session task | (a) `E`, portal/max_rows | Yeni evaluator çağrısı yok; `extended.portal_allowed(name)` → portalın `allowed_by_policy` alanı. Alan yalnız Allow Bind yollarında oluşturulur. Bilinmeyen/reserved portal abort'a gider. Önceki karara bağlı, her Execute için yeni permit yok. | FORWARD_AFTER_DECISION |
| P08 | `src/pgwire/session.rs:2515` — `handle_extended_describe` | B / session task | (a) `D` | Decode, reserved portal ve `describe_target_exists` kontrolü; Statement Parse ile var olabilir, Bind/Allow gerekmiyor. | FORWARD_NO_DECISION |
| P09 | `src/pgwire/session.rs:2555` — `handle_extended_close` | B / session task | (a) `C` statement/portal Close | Decode/reserved kontrolü ve yerel remove; policy yok, hedefin var olması da şart değil. | TEARDOWN |
| P10 | `src/pgwire/session.rs:2571` — `handle_extended_flush` | B / session task | (a) `H` protokol frame'i | Policy yok. Discard modunda dispatcher bunu yutar; normal durumda direkt write, sonra response drain. Bu bir stream `flush()` çağrısı değil. | FORWARD_NO_DECISION |
| P11 | `src/pgwire/session.rs:2593` — `handle_extended_sync` | B / session task | (a) `S` protokol frame'i | Policy yok. Discard modunda da write edilir, ReadyForQuery'ye kadar drain, sonra state reset. | FORWARD_NO_DECISION |
| P12 | `src/pgwire/session.rs:2911` — `startup_passthrough` | BackendForwarder / startup→run | (a) `startup.raw` → `write_startup_packet` | TLS/startup parametre doğrulaması ve audit var; SQL kararı yok. Replication/options retleri bağlantı yazmasından önce. | HANDSHAKE |
| P13 | `src/pgwire/session.rs:2964` — `startup_passthrough` | B / startup task | (a) `p` Password/SASL `frame.raw` | Yalnız tag ve audit; evaluator yok. Auth loop'ta tekrarlanabilir. | HANDSHAKE |
| P14 | `src/pgwire/session.rs:2966` — `startup_passthrough` | B / startup task | (a) auth sırasında `X` | Karar yok; best effort write ardından bail. | TEARDOWN |
| P15 | `src/pgwire/session.rs:3238` — `forward_allowed_query` | B / session task | (a) Simple Query'nin tam original frame'i; SQL prepared lifecycle/execute dahil | Çağıranlar `evaluation.decision == Allow` dalında; batch bütün statement'ları değerlendirir, biri ret/approval ise forward'a gelmez. Helper kendi başına Allow doğrulamaz; `evaluation` referansı ve dispatch-intent audit var. Mevcut okunan çağrı grafiğinde kararsız çağıranı yok. | FORWARD_AFTER_DECISION |
| P16 | `src/pgwire/session.rs:2641` — `start_extended_synthetic_abort` | B / session task | (b) `build_execute_frame(fake_portal, 0)` | Bind deny/approval, unresolved statement/portal, batch sınırı vb. için üretilir. Allow gerektirmez; bilinmeyen hedef hata yolundan da upstream'e gider. | AXIS_ORIGINATED |
| P17 | `src/pgwire/session.rs:3719` — `attempt_safety_rollback` | B / session task | (b) `build_simple_query_frame("ROLLBACK")` | `emit_policy_reject` güvenli devam edilemeyen transaction'da çağırır; önceki karar Block/RequireApproval olabilir. Ayrı Allow yok; `policy_exempt` audit'i başarılı olmalı. | AXIS_ORIGINATED |
| P18 | `src/pgwire/cancel.rs:379` — `forward_cancel_to_backend` | Yeni BoxedBackendStream / bu fonksiyon | (b) `build_cancel_request(target.backend_key)`, 16 byte | `handle_cancel_request` → registry `CancelResolution::Forward(target)`, audit ve tekrar `is_active` kontrolü. Yetki cancel-key possession; SQL Allow/ExecutionPermit yok. Ayrı bağlantı, B sink'ini atlar. | AXIS_ORIGINATED |

**Ham tablodan sayım:** P01–P18 = 18 semantik dispatch noktası; 15 istemci,
3 AXIS üretimi. İstemci sınıfları: 5 FORWARD_AFTER_DECISION (P04–P07, P15),
5 FORWARD_NO_DECISION (P02, P03, P08, P10, P11), 2 HANDSHAKE (P12, P13),
3 TEARDOWN (P01, P09, P14). Toplam: 5 + 5 + 2 + 3 = **15**.

### PG gerçek sink, TLS ve transport teardown (P tablosuna eklenmez)

| ID | Dosya:satır — fonksiyon | Stream / sahibi | Byte / karar | Sınıf |
|---|---|---|---|---|
| G01 | `src/pgwire/forwarder.rs:46` — `write_startup_packet` | `self.stream: BoxedBackendStream` / BackendForwarder | P12 byte'ları; karar/permit parametresi yok; startup'a özel ikinci public yazma metodu | HANDSHAKE |
| G02 | `src/pgwire/forwarder.rs:55` — `BackendTransport::write_all` | Aynı stream / BackendForwarder | P01–P11, P13–P17 byte'ları; `&[u8]` yeterli, karar tipi yok. Alt sink tek başına yetki uygulamaz. | P satırından miras |
| G03 | `src/pgwire/upstream.rs:115`, flush :116 — `PgwireUpstreamConnector::connect` | Yerel TcpStream / connector future | (b) 8 byte `00 00 00 08 04 d2 16 2f` SSLRequest; TLS Require config kararı, SQL kararı yok. Normal ve cancel bağlantıları kullanır. | HANDSHAKE |
| G04 | `src/pgwire/upstream.rs:147–149` — `connect` | TcpStream TLS connector'a move edilir | (b) rustls TLS handshake kayıtları; server `S` cevabı/config doğrulamasından sonra; tam kayıt boyları BELİRSİZ | HANDSHAKE |
| G05 | `src/pgwire/forwarder.rs:88` → `upstream.rs:33/41` — `shutdown_and_drain` / `shutdown_write` | Normal backend stream / BackendForwarder | (b) TLS close_notify (TLS) / TCP FIN; önce bounded read-drain, policy yok. `run:267,330` çağırır. FIN uygulama payload byte'ı değildir. | TEARDOWN |
| G06 | `src/pgwire/cancel.rs:399` → `upstream.rs:33/41` — `forward_cancel_to_backend` | Ayrı cancel stream / fonksiyon | (b) aynı shutdown, önce bounded drain; policy yok | TEARDOWN |

G02 ve G01 dahil **2** normal bağlantı fiziksel payload sink'i;
P18 cancel sink'iyle **3**, G03 SSLRequest ile **4** repo içi doğrudan stream
`write_all` noktası. TLS handshake/shutdown bunlara ilave transport işlemleridir.
Bu alt sayı, 15 semantik dispatch noktasının yerine konulamaz.

## 3. MySQL upstream yazma tablosu

Üç satırın fonksiyonu `drain_client_buffer_active`; stream
`&mut UpstreamWriteHalf = WriteHalf<UpstreamStream>`.
Sahibi `relay_session_linked` task'ı; `DrainClientCtx` yalnız mutable borrow taşır.

| ID | Dosya:satır — fonksiyon | Byte kaynağı | Önceki karar / karar olmadan erişim | Sınıf |
|---|---|---|---|---|
| M01 | `crates/protocol-mysql/src/tap.rs:2351`, flush :2356 — `drain_client_buffer_active` | (a) istemci HandshakeResponse'un `CLIENT_LOCAL_FILES` temizlenmiş, yeniden çerçevelenmiş hali, `rewritten_forward` | `should_forward` ve Some(rewritten); TLS enforcement deny yoksa auth aşamasında true. SQL politika kararı yok. Rewrite :1105–1177. | HANDSHAKE |
| M02 | `crates/protocol-mysql/src/tap.rs:2366`, flush :2371 — `drain_client_buffer_active` | (a) `&buf[..consumed]`, header/sequence/payload aynen | `if should_forward` tek kontrol; aşağıdaki yol matrisi hangi atamanın karardan geldiğini gösterir. Aynı satıra handshake, izinli SQL, izinsiz kontrol/long-data ve phase-violation trafiği gelebilir. | HANDSHAKE / FORWARD_AFTER_DECISION / FORWARD_NO_DECISION / TEARDOWN / RELAY |
| M03 | `crates/protocol-mysql/src/tap.rs:2437`, flush :2438 — `drain_client_buffer_active` | (a) decoder Err sonrasında header uzunluğuna göre `buf[..total]` kopyası | `should_forward`, komut hard-deny, approval, policy ve phase kontrolleri dışında. Tam frame bulunması yeterli. Limit küçültülürse erişilebilir; varsayılan limitte erişilebilirliği aşağıda sınırlandırıldı (F-M01). | RELAY |

### M02'nin karar/yol matrisi (ilave fiziksel write sayılmaz)

| Yol / atama satırı (`tap.rs`) | Karar değişkeni ve fonksiyon | Kararsız veya hata/pipeline davranışı |
|---|---|---|
| COM_QUERY :1318–1781 | `decide_com_query_with_catalog` → `decision.decision`; packet aggregation; `should_forward = synthesized_err.is_none()` (:1706) | SQL classify Err, Block, breaker-open veya reddedilmiş hold → false. Allow veya başarılı approval → M02. Aynı paket içindeki statement'lar `com_query::evaluate_batch` ile tek karara indirgenir. |
| COM_STMT_PREPARE :1782–1947 | `decide_prepare_with_policy` → `dec.decision`, isteğe bağlı `evaluate_prepared_catalog`, engine hard deny; `hold.forward` | Allow veya approved hold → M02; Err/Block/approval yokluğu/ret → false. |
| COM_STMT_EXECUTE :1948–2125 | `decide_execute_with_policy` → `dec.decision`, catalog/engine kontrolleri, `hold.forward` | Unknown statement/decode Err → false. Long-data bulunan kayıt `PreparedParameterDependent` Block unknown üretir (`prepared_enforce.rs:162–166`); daha önce gönderilmiş long-data byte'larını geri almaz. |
| COM_PING :1222–1230 | `mysql_policy.evaluate_effects` → `result.decision == Allow` ve tam 1 byte payload | Karar var. |
| COM_INIT_DB :1278–1291 | DB hard-deny + `evaluate_effects` → `result.decision == Allow` | Decode/DB/policy ret → false. |
| COM_STMT_CLOSE :2126–2136 | `should_forward = true`, yerel registry remove | Politika kararı yok; TEARDOWN. |
| COM_STMT_RESET :2138–2150 | `should_forward = true`, long-data temizliği | Politika kararı yok; malformed/unknown ID bile bu dalda true olabilir. |
| COM_STMT_SEND_LONG_DATA :2153–2192 | Registry/uzunluk kontrolü; :2188 veya :2191 true | SQL/ExecutionPermit yok; bilinmeyen ID de iletilir. Byte'lar Execute'dan önce gider (F-M02). |
| COM_RESET_CONNECTION :2206–2210 | pending reset + `should_forward = true` | Politika kararı yok; reset sonucu upstream OK sonrasında state'e uygulanır. |
| Diğer tanınan komutlar :2246–2247 | `Some(_) => true` | Quit, FieldList, Statistics, ProcessKill, Debug, SetOption; enum ve önceki özel kollar karşılaştırıldı. Quit TEARDOWN, kalanlar FORWARD_NO_DECISION (F-M03). |
| Bilinmeyen/boş komut :2249–2260 | unknown ise false; boş payload'da unknown=false ve true | Normal bilinmeyen nonempty komut ERR alır. Sıfır uzunluklu frame politika olmadan M02'ye gider (F-M03). |
| Handshake/auth/komut dışı :2264–2270 | TLS deny varsa false, aksi halde true | SSLRequest (TLS configured), HandshakeResponse, auth-switch yanıtları; ayrıca geçersiz faz paketleri de aynı true dalında (F-M04). |
| Pending/continuation :1184–1191 | `is_command_phase && (packet.is_continuation || !pending_queue.is_empty())` → false + close | Bu koşulu sağlayan ikinci paket gönderilmez. Pending kuyruğu her Query için dolmaz; ikinci paketler döngüde yeniden değerlendirilir veya yukarıdaki kontrol komutu kollarına girer. |

### MySQL TLS / alt delegasyon

| ID | Dosya:satır — fonksiyon | Stream / sahibi, byte ve karar | Sınıf |
|---|---|---|---|
| MT01 | `crates/protocol-mysql/src/tap.rs:403` — `perform_tls_upgrade` | Upstream Plain TcpStream connector'a move; AXIS rustls client handshake kayıtları (b). Öncesinde istemci SSLRequest'u M02'den geçmiştir. TLS config + residual kontrolü var, SQL kararı yok. | HANDSHAKE |
| MT02 | `crates/protocol-mysql/src/tls_stream.rs:55–56`, flush :62–63 — `delegate_rw!(UpstreamStream)` | Aynı upstream enum Plain/Tls delegasyonu. M01–M03'ün byte'ları; bağımsız karar yok; yeni semantik nokta sayılmaz. | Çağırandan miras |

Explicit MySQL upstream COM_QUIT üretimi veya `.shutdown()` çağrısı `tap.rs`
üretim yolunda yok; istemcinin Quit'i M02'den geçer, session sonunda split half'lar
bırakılır (:931–933). TLS drop'unun close_notify gönderdiği **iddia edilmiyor**;
bağımlılığın drop davranışı incelenmedi (**BELİRSİZ**). MT01 TLS failure'da
stream tüketilip None döner; plaintext'e geri dönüş yok. İstemciye verilen
upstream-TLS-failure ERR'i :466 downstream'dir.

## 4. Huni ve sahiplik

### PG çağrı grafiği

```text
run_listener (:73 spawn) → PgwireSession::run
  → startup_passthrough
      → BackendForwarder::connect → connector.connect
          → TCP connect → SSLRequest [G03] → TLS handshake [G04]
      → write_startup_packet [P12 → G01]
      → auth p / startup X [P13/P14 → G02]
  → client stream split (yalnız downstream)
  → read_frontend_frame → handle_frontend_frame
      Q → handle_simple_query
          → empty [P02]
          → batch / SQL PREPARE / SQL EXECUTE / lifecycle
              → PolicyEvaluator → Allow → forward_allowed_query [P15]
              → Block/RequireApproval → emit_policy_reject
                  → gerekirse safety ROLLBACK [P17]
      P → handle_extended_parse [P03]
      B → normal / prepared-lifecycle / prepared-execute
          → PolicyEvaluator → Allow [P04/P05/P06]
          → ret/hata → synthetic fake Execute [P16]
      E → portal_allowed → handle_extended_execute [P07]
      D / C / H / S → ayrı handler'lar [P08/P09/P10/P11]
      X → [P01]
      COPY/F/unknown → downstream ret + Close
  P01–P11, P13–P17 → BackendTransport::write_all → G02
  bağlantı sonu → shutdown_and_drain [G05]

AYRI startup CancelRequest session'ı
  → handle_cancel_request → CancelRegistry::resolve → Forward
  → forward_cancel_to_backend → connector.connect [G03/G04 gerekebilir]
  → yeni stream.write_all [P18] → drain/shutdown [G06]
```

İstemci kaynaklı yazmalar **13 ayrı fonksiyondadır**: P01–P11'in 11 fonksiyonu,
P12–P14'ün ortak `startup_passthrough` fonksiyonu ve P15'in
`forward_allowed_query` fonksiyonu. Startup sonrası P01–P11 + P15 = 12 fonksiyon.
G02 çoğu trafik için ortak byte hunisidir; G01 ve cancel'ın ayrı sink'i onu atlar.
Karar üreten tek huni yoktur; G02'nin `&[u8]` imzası karar gerektirmez.

Upstream `connector.connect`te (:110) oluşturulur. TLS açıkken TcpStream
connector'a move olur ve BoxedBackendStream olarak döner. BackendForwarder'ın
`stream` alanı private'dır; `startup_passthrough` tamamlanınca forwarder `run`a
move edilir. `run`, aynı task'ta mutable borrow'larla handler'ları çağırır;
upstream split/clone veya ikinci bir writer task yoktur. Birçok fonksiyon aynı
stream'e sırayla yazar. Listener task'ının paylaşılan `Arc<connector>`'ı stream
paylaşımı değildir. Cancel registry stream tutmaz; anahtar/hedef bilgisi tutar.
Cancel bağlantısı ayrı kabul edilmiş session task'ında açılır.

### MySQL çağrı grafiği

```text
MySqlTapListener::run (:3023 spawn)
  → TcpStream::connect (:3024)
  → relay_session → resolver/gate links → relay_session_linked
      → upstream_stream = Some(UpstreamStream::Plain(upstream))
      → split upstream/client (:756–757)
      → select read client
          → drain_client_buffer_active(&mut upstream_write)
              decode OK → command/handshake branches
                → policy / hold / unconditional true → M01 veya M02
              decode Err → ham frame relay M03 (karar kontrolü dışı)
      → select read upstream → drain_server_buffer_active
          (yalnız client_writer, upstream writer verilmez)
      → SSLRequest flag → unsplit (:845–846)
          → perform_tls_upgrade [MT01] → Plain yerine Tls
          → yeniden split → aynı drain fonksiyonu
      → session kapanışı, close_requested değilse final drain
          → drain_client_buffer_active → aynı M01/M02/M03
      → half'lar drop
```

İstemci payload'ı için **tek fonksiyon hunisi**, içinde **3 write + 3 flush** var.
Başarılı normal yol iki alternatif write'tır; Err relay üçüncü alternatiftir.
`relay_once:3049` mevcut iki TcpStream'i aynı relay'e yeni task içinde taşır.
`DrainClientCtx.upstream_writer:948` public mutable borrow olduğundan 6.2'de
core sahipliği yalnız son satırı sarmakla kurulmaz; ctx'nin writer erişimi de kalkmalı.
Split'ler `tokio::io::split`, owned TcpStream half clone'u değil. TLS öncesi/sonrası
half'lar birlikte unsplit edilir; upgrade aynı TCP bağlantısını tüketir, yeni TCP
bağlantısı açmaz. Read/write farklı task'lara dağıtılmıyor; tek session task'ı
`select!` ile sırayla çalıştırıyor. Approval beklenirken aynı task bloke olduğundan
sonraki buffer komutları henüz drain edilmez. Core'un elinde tutulması gereken
half bugün adaptörün local değişkeni ve mutable ctx alanıdır.

## 5. Katalog, introspection ve ayrı driver bağlantıları

Bu bölüm istemci wire relay sayılarından ayrıdır. Bu API'ler driver'ın kendi
stream'ine yazar; tap half'ını veya PG BackendForwarder'ı kullanmaz.

| ID | Dosya:satır — fonksiyon | Stream/sahip, kaynak ve SQL/byte | Önceki karar / sınıf |
|---|---|---|---|
| A01 | `crates/protocol-mysql/src/engine_metadata.rs:799` — `introspect` | mysql_async pooled Conn / EngineMetadataResolver pool'u; (b) sabit WITH/SELECT: TABLES, TRIGGERS, TABLE/SCHEMA/USER_PRIVILEGES, REFERENTIAL_CONSTRAINTS, init_connect/partial_revokes; `(schema, table)` bound parametreler | Servis user/password şartı; 500 ms timeout, breaker/cache tarafından çağrılır. İstemci Allow'dan önce katalog çözümünde çağrılabilir. AXIS_ORIGINATED |
| A02 | `crates/protocol-mysql/src/engine_metadata.rs:899` — `health_probe` | Aynı ayrı servis pool'undan Conn; (b) `SELECT 1` | HalfOpen recovery probe; SQL policy kararı yok; AXIS_ORIGINATED |
| A03 | `src/db/topology.rs:173` — `pg_query_texts` | tokio_postgres Client → ayrı Connection task'ı; (b) `probe_postgres`in 7 sabit sorgusu: version, database list, current context, current db, db size, table count, activity | `/db/topology` tanı akışı; adapter kararından bağımsız; AXIS_ORIGINATED |
| A04 | `src/db/topology.rs:298` — `probe_mysql` | Ayrı mysql_async Conn; (b) `SELECT VERSION()` | Opt-in topology URL, SQL policy yok; AXIS_ORIGINATED |
| A05 | `src/db/topology.rs:301` — `probe_mysql` | Aynı topology Conn; (b) information_schema.schemata SELECT | Aynı; AXIS_ORIGINATED |
| A06 | `src/db/topology.rs:309` — `probe_mysql` | Aynı topology Conn; (b) information_schema.tables engine/count SELECT | Aynı; AXIS_ORIGINATED |

A01–A06 = **6 repo içi query-dispatch API noktası / 4 fonksiyon**; A03 aynı helper
üzerinden 7 sorgu üretir, 7 write satırı değildir. A01 için server-side prepare,
execute ve cleanup paketlerinin tam sırası/sayısı **BELİRSİZ** (mysql_async içi
okunmadı). Bunlar sorgu metninin ve parametrelerin kaynağını gösterir.

Bağlantı/auth/cleanup için de kapsam dışı görünmez writer bırakılmamalı:

| Yer / fonksiyon | Sahiplik ve upstream byte kaynağı | Sınıf / sınır |
|---|---|---|
| `engine_metadata.rs:789`, `:898` — `introspect`, `health_probe`; pool kurulumu :906–919 | `get_pool` cached `Mutex<Option<mysql_async::Pool>>`, host/port + introspection user/password; `pool.get_conn()` gerekirse ayrı TCP/auth üretir (b). Resolver `relay_session:663` tarafından session başına kuruluyor; açık links ile paylaşılabilir. | HANDSHAKE; pool acquire/reuse/reset/teardown byte ayrıntısı BELİRSİZ; relay socket'inin user'ı kullanılmaz. |
| `src/db/topology.rs:91`, `:104` — `probe_postgres` | DATABASE_URL/DB_* ile tokio_postgres TLS/NoTls connect; `(client, connection)` → :93/:108 task spawn; auth/startup ve varsa SSL/TLS byte'ları (b) | HANDSHAKE; bu bağlantı PG wire connector'ını kullanmaz. Client bırakılması sonrası driver teardown ayrıntısı BELİRSİZ. |
| `src/db/topology.rs:296` — `probe_mysql` | URL credentials ile ayrı pool.get_conn; driver auth/startup byte'ları (b) | HANDSHAKE; tap TLS enum'undan bağımsız. |
| `src/db/topology.rs:321` — `probe_mysql` | `pool.disconnect()`; (b) driver kapatma trafiği | TEARDOWN; kesin wire paketi/sayısı BELİRSİZ. |

Ek sınır: `src/db/postgres.rs:241` ve `:266`, `execute_query`nin Plain/Tls
`client.simple_query(sql)` kollarıdır. Bunlar **HTTP/gate QueryExecutor** yoludur,
pgwire adaptörü değildir; (a) SQL'i driver yeniden encode eder. Bu helper'da
karar parametresi yoktur. Görülen `gate/enforcer.rs:112` ve
`gate/listener.rs:3659` çağrı bağlamları gate'e aittir; bu faz bunların tüm yetki
akışını denetlemediğinden bütün API yollarının kararlı olduğu iddia edilmez
(**BELİRSİZ**, PG wrap sayımına dahil değil). `create_pool:151–178`,
`check_pool_connection:203/209` bb8 manager'a bağlantı/validation yetkisi verir;
config credentials ile (b) handshake/driver health byte'ları oluşabilir.
Faz 6'nın bütün DB bağlantılarını kapsayan iddiası bunları ayrıca ele almalı.

## 6. Özel yolların sonuçları

### PG CancelRequest

Evet, **ayrı upstream bağlantı açıyor** (`cancel.rs:377`), normal forwarder'ın
stream'ini paylaşmıyor. Gerçek backend anahtarı istemciye verilmez;
`intercept_backend_key_data` proxy anahtarı üretir. `parse_cancel_request`
16-byte/code kontrolü yapar. Registry resolution, IP rate-limit, aktif/TTL ve
duplicate suppression kontrolünden sonra `Forward(target)` döner
(`cancel.rs:192–235`); anahtar sahipliği yetki sayılır. Audit başarısızsa write
öncesi return edilir; tekrar aktiflik kontrolü de var (`session.rs:3130`).
Forward fonksiyonu hedefin anahtarını kullanır, bağlantı adresi kendisine verilen
connector'ın config adresidir; `target.backend_addr` ile yeni connector üretmez.
SQL Allow/ExecutionPermit yok. Require TLS modunda ayrı bağlantıda da SSLRequest
ve TLS handshake gider. İptal tesliminin çalışmakta olan sorguyu gerçekten
kestiği bu statik envanterle kanıtlanmış değildir.

### PG extended pipeline

`extended/mod.rs:15`: `PIPELINING_SUPPORT = true`. Dolayısıyla
`parse_would_pipeline`, `bind_would_pipeline`, `execute_would_pipeline` içindeki
`!self.pipelining_support` koşulu normal varsayılan durumda engel değildir.
İkinci Parse P03'e karar almadan gider. **Her Bind** P04/P05/P06 yollarından
birinde yeniden değerlendirilir; birinci Bind'in Allow'u ikinci Bind için
otomatik Allow değildir. Execute yalnız önceden allowed portalı kullanır
(P07); aynı portalda tekrar Execute yeni policy değerlendirmesi yapmaz.

Ret gelince P16 fake Execute gönderilir, `frontend_discard_until_sync = true`
olur. Sonraki P/B/D/E/C/H decode edilmeden yutulur; S P11'den upstream'e gider.
Normal D/C/H/S'nin her birinin ayrı write satırı vardır. Backend hata drain'i
`forward_extended_backend_frame:2728–2732` üzerinden discard modunu kurar.
Mevcut pipeline testinin beklentisi `P,E,S`: reddedilen Bind parametresi
upstream'e çıkmaz, Parse SQL'i çıkmıştır. Bu, SQL'in Execute edildiği anlamına gelmez.

### PG COPY / replikasyon

`interceptor.rs:215–226` CopyData/CopyDone/CopyFail'i unsupported sayar;
`handle_unsupported_frontend` downstream hata + Close döner, upstream relay yok.
SQL COPY Simple Query'de classifier'ın desteklenmeyen AST dalına düşer
(`gate/classifier.rs:337`); extended Parse COPY metnini P03'ten gönderebilir,
Bind aşamasında analiz ret yolu vardır. `replication` startup parametresi false/0
dışında `validate_startup_params:4596–4603` ile bağlantı kurulmadan reddedilir.
Taranan üretim kodunda COPY data veya replication için ayrı upstream kopyalama
loop'u bulunmadı. Backend cevabının downstream'e geçirilmesi upstream write sayılmaz.

### MySQL long-data, auth switch, replication ve TLS

Long-data **buffer'a kaydetmenin yanında hemen upstream'e iletiliyor**; Execute
kararını beklemiyor. Bilinmeyen statement ID de true (:2191). Bilinen kayıtta
büyüklük sınırı var, parameter ID için bu dalda aralık kontrolü yok. Execute'daki
long-data unknown/block kontrolü geçmiş yazmayı engellemez.

COM_CHANGE_USER komut aşamasında crate hard-deny ile ERR alır (:1194–1214),
state auth'a dönmesin diye event override edilir; normal M02 write'ı yok.
Başlangıç auth-switch / AuthMoreData yanıtları `AuthInProgress` durumunda SQL
kararı olmadan M02'den geçer. Komut fazı dışındaki phase ihlallerinin de aynı
dala girmesi ayrı bulgudur. Replication komut ailesi :2212–2244'te hard-deny;
StmtFetch :2195'te deny edilir. Decoder Err yolu bu kolları çalıştırmaz.

TLS yapılandırılmışsa SSLRequest **istemci kaynaklı** M02'den aynen upstream'e
gider; flag drain'i durdurur. :845–875 unsplit/upgrade sonrası yeni TLS enum
oluşur ve tekrar split edilir. Pipelined downstream TLS kayıtları rustls'e
prefeed edilir; upstream residual varsa kapanır. Kayıt üretimi MT01'dedir.
TLS yoksa SSLRequest deny + close; `require_client_cert` plaintext HandshakeResponse
ret kontrolüdür. Transport typestate geçişi, auth tamamlandı geçişiyle aynı şey değildir.

### Approval hold sonrası forward

MySQL `run_approval_hold:489–642`: bound payload/gate kaydı, operatör kimliği,
`commit_approval_audit` ve Approved sonucundan sonra `HoldOutcome.forward = true`.
Query yolu `hold.err` ve `hold.close` alıp `synthesized_err.is_none()` ile forward
kararı kurar; Prepare/Execute `hold.forward` kullanır. Başarılı hold **aynı M02**
satırına döner; yeni writer task'ı/sink yok. Ret, reviewer unavailable, audit
commit failure ve timeout forward üretmez. Timeout close_requested ile final
drain'i de atlar. Approval token/payload bağının ayrıntıları bu fazın kapsamı dışında.

PG `apply_approval_required:3392–3498` ticket üretir ve `emit_policy_reject` çağırır;
bekleyen wire frame'i sonradan yeniden forward eden hold loop'u yoktur. Açık
transaction'da safety rollback P17 üretilebilir. Extended RequireApproval
Allow dışı dal olarak synthetic abort'a gider. HTTP approval/execute akışını
pgwire hold'u gibi saymak doğru olmaz.

## 7. FINDING listesi (düzeltme yapılmadı)

Şiddetler tahmindir: “yüksek” Faz 6 byte-gate hedefi açısından önceliği belirtir;
DB sunucusunda yetkisiz sorgunun kesin çalıştığı iddiası değildir. Tabloda **7 FINDING**
var (4 MySQL, 3 PG). Statik
ulaşılabilirlik zinciri ile mevcut test çalıştırması ayrı belirtilir.

| FINDING | Dosya:satır | Kararsız upstream yazma yolu ve ulaşılabilirlik | Şiddet tahmini |
|---|---|---|---|
| F-M01 | `crates/protocol-mysql/src/tap.rs:2437` | `FrameDecoder::decode` Err → tam frame varsa raw write+flush; policy, hard-deny, hold çalışmaz. **Koşullu statik ispat:** `TapConfig.max_logical_message_size = 8`, 9-byte payload içeren tam seq=0 `COM_QUERY` frame'i (örn. `\x03SELECT 1`) → `framing.rs:91–95` MaxLogicalMessageExceeded → :2435 true → write. Düzeltme yok. **Varsayılan 16 MiB için bu tetikleyici yok:** 3-byte length ≤ 0xffffff < limit; decoder'a beklenen seq actual olarak atanıyor (:1008), bu yüzden sequence Err de bu çağıranda oluşmaz. 64-bit uzunluk overflow'u da bu sınırla oluşmaz. Default binary ayarı (`axis-mysql-tap.rs:63–68`) limiti küçültmez. Default deployment'ta bu dalın erişilebilir olduğu iddia edilmez. | Yüksek, düşük limitli kullanımda; default için latent |
| F-M02 | `crates/protocol-mysql/src/tap.rs:2366` (atamalar :2188/:2191) | Auth tamam, pending_queue boş, continuation değil; payload `0x18 + stmt_id(4 LE) + param_id(2 LE) + data` → StmtSendLongData → yeterli boy/kota (veya unknown ID) → true → M02. Policy evaluator yok; Execute henüz gelmeden client data upstream'de. Statik akış; bu özel vektör çalıştırılmadı. | Yüksek (byte-gate); DB etki sonucu BELİRSİZ |
| F-M03 | `crates/protocol-mysql/src/tap.rs:2366` (atamalar :2136/:2150/:2209/:2247/:2260) | CommandReady, pending boş: StmtClose/StmtReset/ResetConnection, fallback FieldList/Statistics/ProcessKill/Debug/SetOption/Quit ya da boş payload → true → M02. Özellikle ProcessKill ID byte'ları için evaluator çağrısı yok. Unknown **nonempty** komut normal yolda reddedilir. Statik enum/match analizi; örneklerin DB etkisi test edilmedi. | Yüksek (ProcessKill ve kapı); cleanup için düşük |
| F-M04 | `crates/protocol-mysql/src/tap.rs:2366` (atama :2270; gözlem :2281–2283) | `is_command_phase == false` ve TLS deny yok → true; `phase_violation` yalnız gözleme eklenir, forward'ı değiştirmez. Örn. henüz greeting gelmemiş TcpAccepted durumunda seq=0 COM_QUERY → M02, policy yok. `relay_transparent_bytes_unchanged` mevcut testi tam bu greeting'siz relay davranışını kullanır. AuthInProgress'te arbitrary payload da auth yanıtı olarak taşınabilir; bu byte'ların server'da sorgu olarak yürütülmesi BELİRSİZ. | Yüksek (faz/byte kapısı); execution bypass kanıtlanmadı |
| F-P01 | `src/pgwire/session.rs:1715` | `P` → decode → statement store → queue → write; Bind kararı henüz yok. Policy'nin sonra reddettiği DELETE SQL'i bile Parse içinde upstream'e gider. Pipeline'ın ikinci Parse'ında da support=true nedeniyle aynı yol açık. Mevcut deny-first pipeline testi `P,E,S` bekliyor; E AXIS abort'u, S kararsız Sync. | Yüksek (byte kapısı); Parse tek başına Execute değildir |
| F-P02 | `src/pgwire/session.rs:915`, `:2515`, `:2555`, `:2571`, `:2593`, `:379` | Boş Simple Query; Parse edilmiş ama hiç Bind edilmemiş statement'a Describe; Close/Flush/Sync ve Terminate, evaluator Allow olmadan write eder. Sync discard modunda da gider. Statik kontrol akışı; mevcut controls testi D/C/H aktarımını doğrulamak üzere seçildi. | Orta (gate kapsamı); X/Close için düşük |
| F-P03 | `src/pgwire/cancel.rs:379` | Registry Forward + aktiflik/audit → **yeni bağlantı** → gerçek anahtarla AXIS üretimi CancelRequest. BackendForwarder/normal write hunisini atlar; SQL Allow ve ExecutionPermit yok. Statik ispat. Anahtar possession yetkisi mevcut; “yetkisiz cancel” sonucu çıkarılmaz. | Orta (ayrı kapı gereksinimi) |

Startup/auth ve AXIS recovery yazmaları tabloda açıkça karar muafı gösterildi;
her birine ayrı güvenlik açığı etiketi yapıştırılmadı. G02 ve M sink'lerinde
permit gerektiren tip bulunmaması yapısal tasarım eksikliğidir; mevcut Allow
kollarında ayrıca gözlenmemiş execution bypass uydurulmadı.

## 8. PG için 6.2 karar kuralının uygulanması

| P tablosundan sayılan küme | Nokta | Farklı fonksiyon |
|---|---:|---:|
| Client (a), tüm P01–P15 | 15 | 13 |
| Client (a), startup dışı P01–P11 + P15 | 12 | 12 |
| Client FORWARD_AFTER_DECISION | 5 | 5 |
| Client FORWARD_NO_DECISION | 5 | 5 |
| Client HANDSHAKE | 2 | 1 |
| Client TEARDOWN | 3 | 3 |
| AXIS (b), P16–P18 | 3 | 3 |

Normal client payload'ı alt seviyede 2 sink'e indirgemek mümkün; cancel dahil
3 sink olur. Fakat bunlar bugün tek boğazda birleşmiyor, ayrıca karar kontrolü
15 dispatch satırına dağılmış. Daraltılmış “yalnız startup sonrası, yalnız client”
sayımı bile 12 > 3. Karar kuralındaki iki şart birlikte sağlanmadığından
**“yalnız ölçüm, 6.2'de PG sarılmaz”** önerilir. Bu rapor “PG'de ExecutionPermit
garantisi sağlandı/6.2'de sağlanacak” iddiasını desteklemez. İleride sarılacaksa
legacy mint'in P03/P08/P10/P11 gibi kontrol byte'larını ve P16/P17 recovery,
P18 cancel, G03/G04 handshake'i açık scope'larla kapsaması gerekir; bu fazda
mint yolu veya core tipi eklenmedi.

## 9. MySQL için 6.2 ön notu

1. **UpstreamChannel yerleşimi:** `relay_session_linked`te :757 split sonrası
   oluşturulmalı; **UpstreamWriteHalf'ın sahibi core channel olmalı**. Adaptörün
   `DrainClientCtx.upstream_writer` alanı :948 çıkarılarak yalnız core yetkili
   gönderme arabirimi verilmesi gerekir. M01/M02/M03 ve flush'ların tümü aynı
   sınırdan geçmeli. Enum/stream/half'a `get_mut`, `into_inner`, raw-fd veya public
   AsyncWrite dönüşü verilirse kapı tekrar aşılabilir.
2. **Handshake typestate:** Plain/Tls transport tipi ile auth state ayrılmalı.
   Bağlantı açılınca `Handshake` yetkisi sadece izin verilen greeting-response,
   SSLRequest ve auth-response byte türlerini kabul etmeli. M02'de SSLRequest
   tamamlanınca channel'ın iki half'ı kontrollü biçimde birleşip TLS upgrade
   edilmeli, sonra yeni TLS write half tekrar core'a geçmeli. Bu geçiş SQL
   komut yetkisi vermez. `drain_server_buffer_active` upstream auth success'i
   gözleyip `ConnectionState` **CommandReady** olduğunda (connection_state.rs:212–219)
   `Handshake → Ready` geçişi yapılmalı; auth failure ve phase violation bir
   Ready geçişi oluşturmamalı. İkinci bir socket/half kaçış yolu bırakılmamalı.
3. **M02'yi gerçek permit'e bağlama:** Query/Prepare/Execute/Ping/InitDb Allow
   sonuçlarından core permit üretimi; byte/payload kapsamı permit'e bağlanmalı.
   Approval başarılı olduğunda aynı tam paket için mint yapılmalı. Bugünkü
   `should_forward: bool` ve `synthesized_err.is_none()` tipi garantinin yerini
   tutmaz. Hold sırasında ve ret/timeout/final drain'de mint olmamalı.
4. **Yeniden düzenlenecek noktalar:** M01 handshake rewrite sonrasında yetkili
   handshake API'sine taşınmalı; M03 hata relay'i kapıyı atlayamaz. Long-data,
   StmtReset/Close/ResetConnection ve `Some(_)` kontrol komutları için açık core
   karar/izin türleri gerekir; SQL Execute izninin geriye dönük kapsamına
   güvenilemez. `phase_violation` ve sequence ihlalleri yalnız log olarak
   kalmamalı; typestate yazma erişimini belirlemeli. Normal ve kapanış drain'i
   aynı channel'ı kullanmalı; writer drop/upgrade sahipliği de tasarıma dahil.
5. **İddianın kapsamı:** MySQL tap'te core write-half sahipliği ve permit zorunluluğu
   hedeflenebilir. A01/A02 servis pool'ları ve topology driver bağlantıları ayrı
   writer sahipleridir; bunlara açık AXIS-originated yetki scope'u veya açık
   kapsam istisnası gerekir. “Bütün upstream byte'ları” deniyorsa TLS handshake ve
   recovery/cleanup da scope kapsamına alınmalı. Bu envanter bunları otomatik
   olarak kapılanmış saymaz.

## 10. Doğrulama ve kanıt sınırları

Başlangıç adayları 364 satırdır; ledger aynı dosya:satır kümesini kapsar.
P tablosu, MySQL M tablosu, driver tablosu ve downstream satır sayıları ayrı
sayılır; alt wrapper/flush satırlarıyla şişirilmez.

### Mevcut MySQL observer testi

`cargo test --locked --offline -p protocol-mysql --lib tap::tests::relay_transparent_bytes_unchanged -- --exact --nocapture`
çıktısı [05-test-mysql-observer.txt](evidence/05-test-mysql-observer.txt) içindedir.
Bu test greeting'siz client frame relay'ine ilişkindir; gerçek MySQL SQL execution
kanıtı değildir. Yeni test yazılmadı.

### Mevcut PG pipeline testi

`cargo test --locked --offline -p varux-db-guard --lib pgwire::tests::extended_pipeline_first_item_deny_discards_remaining_and_malformed_until_sync -- --exact --nocapture`
çıktısı [06-test-pg-pipeline.txt](evidence/06-test-pg-pipeline.txt) içindedir.
RecordingBackend sınırında P/E/S gözlemlerini kontrol eder; gerçek TCP/TLS wire capture değildir.

### Mevcut PG kontrol mesajları testi

`cargo test --locked --offline -p varux-db-guard --lib pgwire::tests::extended_query_describe_close_and_flush_are_forwarded_when_not_discarding -- --exact --nocapture`
çıktısı [07-test-pg-controls.txt](evidence/07-test-pg-controls.txt) içindedir.
Her üç komut da exit code **0** ile tamamlandı; her birinde **1 passed, 0 failed**.
Toplam **3 mevcut test geçti**. Build çıktısında mevcut dead-code/future-incompat
uyarıları var; test başarısızlığı yok. Yeni test veya gerçek DB entegrasyon testi
çalıştırılmadı; diğer FINDING erişilebilirlikleri statik akıl yürütmeye dayanır.

### Üretim kodu farkı ve commit sınırı

Commit'e yalnız bu rapor ve `docs/technical/phase6/evidence/` alınır.
Kapanışta `git diff --stat main -- crates/ src/ Cargo.toml Cargo.lock` boş olmalı;
ayrıca tüm repo `.rs` farkı ve staged dosya whitelist'i kontrol edilir.
Tablo/ledger sayımı ve kaynak satırları mekanik olarak doğrulandı; üç mevcut test
geçti. Pre-commit baseline/fark kaydı [09-precommit-verification.txt](evidence/09-precommit-verification.txt)
içindedir. Commit sonrası kimlik ve diff çıktıları kullanıcıya ayrıca gösterilir.
Author ve committer `GIT_AUTHOR_*` / `GIT_COMMITTER_*` ile
`Selman Vural <vuralselman00@gmail.com>`; push yok.
