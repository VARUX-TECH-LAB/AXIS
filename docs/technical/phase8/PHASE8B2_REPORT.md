# Faz 8B-2 — PG UpstreamChannel/permit + Execute anında yeniden karar

Dal: `faz8/pg-upstream-permit`. Taban: `main @ e565bd7` (v0.2.0-preview).
Tarih: 2026-12-08 (Europe/Istanbul). Push yok, PR yok.
Yazar: Selman Vural.

## Görevin hedefi

MySQL'de Faz 6.2/6.3 ile kurulan yapısal kapı PostgreSQL'e taşınır:

1. Upstream'e yazan tek bir tip vardır ve yazma yalnız yenen (consumed) bir
   permit ile mümkündür (B).
2. Parse/Bind birer lifecycle adımıdır; **yetkili karar Execute'ta** IR +
   katalog + köprü üzerinden yeniden verilir. Bind kararı ile Execute kararı
   farklıysa sıkı olan kazanır (C).
3. Aynı Sync içindeki `RESET ALL` pipeline penceresi kapatılır (D).
4. HTTP `/query`'de bağlantı başına search_path yakalanabilirliği araştırılır
   (E; DUR koşullu).

Referans desen: `crates/protocol-mysql/src/upstream_channel.rs`,
`crates/protocol-mysql/src/tap.rs` (mint çağrıları),
`crates/axis-policy/src/gate.rs`. MySQL davranışı değiştirilmez.

## Kalıcı ilkeler

- **Asla gevşeme:** hiçbir satırın nihai kararı daha serbest olamaz;
  nihai = max(eski, yeni).
- **TOCTOU:** forward anında yeniden karar.
- **Byte conservation:** ayrıştırılmamış artık = ALLOW yok.
- **Exempt listesi boş:** hiçbir çağrı noktası permit dışı bırakılmaz.
- Kanıt = clippy yasakları + tip düzeyinde mühürleme + compile-fail (trybuild)
  + sayım eşitliği + negatif kontrol. Ham grep tek başına kanıt değildir.

---

## A — Güncel upstream yazma envanteri (kod değişikliği yok)

Komutlar ve ham çıktı:
[01-write-candidates.txt](evidence-8b2/01-write-candidates.txt),
fonksiyon ataması: [02-function-attribution.txt](evidence-8b2/02-function-attribution.txt).
Taban commit `e565bd78` (tam hash `evidence-8b2/03-base-commit.txt`).

Sayım birimi Faz 6.1 ile aynıdır: **çağrı noktası** = byte kaynağı ve önceki
kararı belli bir dispatch satırı; fiziksel sink (`forwarder.rs`) ayrı sayılır.
`client.write_all` satırları downstream'dür ve tabloya girmez
(`session.rs:937/943/2717/2726/2733/2781/2795/2920/2937/2941/3334/3345`,
`responder.rs:40/53`, `session.rs:134-141` `PgwireClientStream::poll_write`).

### A.1 PG semantik dispatch noktaları

| ID | Dosya:satır — fonksiyon | Kaynak | Önceki karar | Sınıf (6.1) |
|---|---|---|---|---|
| Q01 | `src/pgwire/session.rs:381` — `handle_frontend_frame` | (a) `X` Terminate | policy yok | TEARDOWN |
| Q02 | `src/pgwire/session.rs:915` — `forward_empty_simple_query` | (a) boş `Q` | evaluator'dan önce döner | FORWARD_NO_DECISION |
| Q03 | `src/pgwire/session.rs:1713` — `handle_extended_parse` | (a) `P` (SQL şablonu taşır) | SQL/policy değerlendirmesi yok | FORWARD_NO_DECISION |
| Q04 | `src/pgwire/session.rs:2004` — `handle_extended_bind` | (a) `B` | `evaluate_pg_context` == Allow | FORWARD_AFTER_DECISION |
| Q05 | `src/pgwire/session.rs:2290` — `forward_extended_prepared_lifecycle_bind` | (a) `B` | lifecycle Allow | FORWARD_AFTER_DECISION |
| Q06 | `src/pgwire/session.rs:2409` — `forward_extended_prepared_execute_bind` | (a) `B` | iç SQL Allow | FORWARD_AFTER_DECISION |
| Q07 | `src/pgwire/session.rs:2457` — `handle_extended_execute` | (a) `E` | **yeni değerlendirme yok**; `portal_allowed` | FORWARD_AFTER_DECISION (bind-izni) |
| Q08 | `src/pgwire/session.rs:2510` — `handle_extended_describe` | (a) `D` | policy yok | FORWARD_NO_DECISION |
| Q09 | `src/pgwire/session.rs:2550` — `handle_extended_close` | (a) `C` | policy yok | TEARDOWN |
| Q10 | `src/pgwire/session.rs:2566` — `handle_extended_flush` | (a) `H` | policy yok | FORWARD_NO_DECISION |
| Q11 | `src/pgwire/session.rs:2588` — `handle_extended_sync` | (a) `S` | policy yok | FORWARD_NO_DECISION |
| Q12 | `src/pgwire/session.rs:2909` — `startup_passthrough` (`write_startup_packet`) | (a) StartupMessage | auth öncesi | HANDSHAKE |
| Q13 | `src/pgwire/session.rs:2962` — `startup_passthrough` | (a) `p`/`d` auth | auth öncesi | HANDSHAKE |
| Q14 | `src/pgwire/session.rs:2964` — `startup_passthrough` | (a) `X` auth sırasında | yok | TEARDOWN |
| Q15 | `src/pgwire/session.rs:3245` — `forward_allowed_query` | (a) `Q` orijinal frame | çağıran `decision == Allow` | FORWARD_AFTER_DECISION |
| Q16 | `src/pgwire/session.rs:2636` — `start_extended_synthetic_abort` | (b) sahte portal `E` | Allow gerektirmez | AXIS_ORIGINATED |
| Q17 | `src/pgwire/session.rs:3732` — `attempt_safety_rollback` | (b) `Q("ROLLBACK")` | önceki karar Block/Approval | AXIS_ORIGINATED |
| Q18 | `src/pgwire/session.rs:4454` — `probe_backend_search_path` | (b) `Q("SHOW search_path")` | proxy üretimi, oturum içi | **YENİ (8B-1c `b1d09c2`)** |
| Q19 | `src/pgwire/cancel.rs:379` — `forward_cancel_to_backend` | (b) 16 byte CancelRequest | cancel-key possession; ayrı socket | AXIS_ORIGINATED |

### A.2 Fiziksel sink / transport (semantik nokta sayılmaz)

| ID | Dosya:satır — fonksiyon | Not |
|---|---|---|
| S01 | `src/pgwire/forwarder.rs:46` — `BackendForwarder::write_startup_packet` | `stream.write_all` (Q12 byte'ları) |
| S02 | `src/pgwire/forwarder.rs:55` — `BackendTransport::write_all` | Q01–Q11, Q13–Q18'in hunisi; imzası `&[u8]`, karar tipi yok |
| S03 | `src/pgwire/upstream.rs:115` — `PgwireUpstreamConnector::connect` | 8 byte SSLRequest; config kararı, SQL kararı yok |
| S04 | `src/pgwire/forwarder.rs:88` → `upstream.rs:33/41` — `shutdown_and_drain`/`shutdown_write` | TLS close_notify / TCP FIN |
| S05 | `src/pgwire/cancel.rs:399` — `forward_cancel_to_backend` shutdown | ayrı cancel socket'i |

### A.3 Faz 6.1 ile karşılaştırma

| Ölçüm | 6.1 (`main @ 2026b97`, 2026-12-02) | 8B-2 A (`main @ e565bd7`) | Fark |
|---|---:|---:|---|
| İstemci kaynaklı semantik nokta | 15 (P01–P15) | 15 (Q01–Q15) | 0 |
| AXIS üretimi semantik nokta | 3 (P16–P18) | 4 (Q16–Q19) | **+1** |
| Toplam semantik dispatch noktası | 18 | 19 | **+1** |
| İstemci kaynaklı yazan ayrı fonksiyon | 13 | 13 | 0 |
| Startup sonrası istemci fonksiyonu | 12 | 12 | 0 |
| Fiziksel payload sink (normal bağlantı) | 2 (G01, G02) | 2 (S01, S02) | 0 |
| Repo içi doğrudan stream `write_all` | 4 | 4 (S01, S02, S03, Q19) | 0 |

Farkın tamamı tek bir satırdır: `probe_backend_search_path`
(`session.rs:4454`). 8B-1c §13.11.2'de (FINDING-1 kapanışı, commit `b1d09c2`)
PG ≤ 17 `search_path`'i ParameterStatus olarak bildirmediği için oturum-ici
`SHOW search_path` probe'u eklendi; bu probe mevcut `BackendTransport::write_all`
hunisini kullandığından **yeni bir fiziksel sink doğurmaz**, yalnız yeni bir
semantik (b)-kaynaklı dispatch noktası doğurur. 6.1 tablosu bu noktayı
içermezdi çünkü probe o tarihte yoktu.

Bunun dışındaki tüm sapmalar satır kaymasıdır (−2 … +7) ve 8A/8B0/8B1a/8B1b/
8B1c birleşmelerinden gelir; sınıf dağılımı (5 FORWARD_AFTER_DECISION,
5 FORWARD_NO_DECISION, 2 HANDSHAKE, 3 TEARDOWN) aynen korunmuştur.

**Ayrıca kapsam dışı (6.1'in A01–A06 satırlarının güncel karşılığı):**
`src/gate/pg_catalog.rs` (katalog hesabı, kendi `tokio_postgres` bağlantısı) ve
`src/db/postgres.rs` (HTTP `/query` bb8 havuzu) pgwire oturumunun backend
socket'ini kullanmaz; `Client::simple_query` üzerinden ayrı driver
bağlantılarına yazarlar. Bunlar `UpstreamChannel` kapsamına girmez; E adımında
HTTP tarafı ayrıca ele alınır.

### A.4 DUR değerlendirmesi

Fark +1 semantik nokta, ±3 eşiğinin altında, sınıf dağılımı bozulmamış,
fiziksel sink sayısı aynı. **A sonrası durma gerekçesi yok** — B'ye geçilir.

---

## B — PG UpstreamChannel ve permit

### B.1 Kurulan tipler

**`src/pgwire/upstream_permit.rs`** (yeni): `UpstreamPermit`, `PermitGrant`,
`PermitKind`, `ChannelPhase`, `PermitError` ve on dört `mint_*` fonksiyonu.

- `UpstreamPermit` move-only ve `#[must_use]`: `Clone`/`Copy`/`Default`/
  `Deserialize` yok; alanlar modül-özel; baytlar **yalnız `into_grant` ile
  tüketilerek** alınabiliyor (`into_grant` `pub(in crate::pgwire)`).
- `PermitGrant`'ın tek üreticisi `into_grant` olduğu için izin dışı bayt
  kaynağı yok. `BackendStream::write_grant` bu tipten başkasını kabul etmez.
- `Debug` elle yazıldı ve **payload'u basmaz** (permit client SQL'i taşır).
- Her mint kendi sınıfını doğrular: tek-frame uzunluk kontrolü, doğru tag,
  StartupMessage'ta protokol sürümü 196608 (CancelRequest/GSSENC burada
  reddedilir), Query'de **bayt↔karar bağ** (frame'in cstring'i köprüye
  giden metnin aynısı), Bind/Execute'te portal/statement adlarının
  baytlardan tekrar okunması.
- Karar taşıyan türler (`Bind`, `Query`, `Execute`) yalnız
  `SealedPgDecision` ile yenilir. `SealedPgDecision`'ın alanları
  `src/gate/pg_policy_bridge.rs` içinde privatizedir; tek üreticisi
  `evaluate_pg_sealed`dir. Yani **köprüyü çalıştırmadan Allow taşıyan bir
  nesne elde edilemez**, ve `EvaluationResult` elle kurularak geçilemez.
- Proxy üretimi üç tür (`SyntheticAbort`, `SafetyRollback`,
  `SearchPathProbe`) baytları **içerde kurar**; çağıran bayt veremez.
  `SyntheticAbort` yalnız `_*axis_policy_deny*` önekli portalı kabul eder.
- `Exempt listesi boş`: hiçbir dispatch noktası permitsiz bırakılmadı;
  A tablosundaki 19 noktanın 19'u permit taşır (Q01–Q19).

**`src/pgwire/forwarder.rs`**: `BackendForwarder` → **`UpstreamChannel`**.
`write_all(&[u8])` ve `write_startup_packet(&[u8])` silindi; yerine
`send(permit)` ve `permits() -> &mut PermitSession` geldi. Kanal ayrıca
`session_id` (izin bağlama), `last_seq` (monoton tek kullanım),
`phase` (typestate muadili koşum-zamanı kapısı) ve `sent: Vec<SentFrame>`
tutar; `SentFrame` her gönderimin `kind`/`seq`/`bytes`/`decision_digest`
kayıtıdır. Sıra **IO'dan önce** yakılır, kısmi yazma permit'i geri vermez.

`PermitSession`/`PermitEpochs` MySQL ile aynı `axis_policy::gate` tipi;
epoch'lar MySQL'de olduğu gibi kanal başına sabit — anti-TOCTOU garantisi
epoch tazeliğinden değil, C adımındaki forward-anı yeniden kararından gelir.

**`src/pgwire/upstream.rs`**: `BackendStream` supertrait'i artık
`AsyncWrite` **taşımıyor**; tek yazma yüzeyi `write_grant(PermitGrant)`.
`PgwireUpstreamConnector::connect` hâlâ `pub`, ama döndürdüğü kutu dışarıya
yazma kabiliyeti vermez. SSLRequest yazımı argümansız `send_ssl_request`
içine hapsedildi (sabit 8 bayt; çağıran bayt veremez).

**`src/pgwire/cancel.rs`**: iptal bağlantısı da aynı `UpstreamChannel`
tipini kullanır ve `mint_cancel` ile **içerde kurulan** 16 baytlık
CancelRequest'i gönderir. Depoda PostgreSQL backend soketine yazan tek tip
`UpstreamChannel`dır.

MySQL kodu ve davranışı değişmedi (`crates/protocol-mysql` diff'i yok).

### B.2 Faz A envanteriyle nokta eşleşmesi

| A noktası | Permit türü | Doğrulanan şey |
|---|---|---|
| Q01, Q14 Terminate | `mint_terminate` | `X` tag + tek frame |
| Q02 boş `Q` | `mint_empty_query` | bayt↔SQL + classifier'la sıfır statement kanıtı |
| Q03 `P` | `mint_parse` | `P` tag + statement adı |
| Q04–Q06 `B` | `mint_bind` | Allow mührü + portal ve statement adları |
| Q07 `E` | `mint_execute` | portal adı (B aşamasında Bind izni; C'de yeniden karar) |
| Q08–Q11 `D`/`C`/`H`/`S` | `mint_describe/close/flush/sync` | tag + tek frame |
| Q12 StartupMessage | `mint_startup` | uzunluk + protokol sürümü 196608 |
| Q13 `p`/`d` | `mint_auth` | auth tag + tek frame |
| Q15 `Q` | `mint_query` | bayt↔SQL + tüm statement mührü Allow |
| Q16 sahte Execute | `mint_synthetic_abort` | bayt içeride kurulur, portal AXIS önekli |
| Q17 ROLLBACK | `mint_safety_rollback` | bayt içeride kurulur |
| Q18 SHOW search_path | `mint_search_path_probe` | bayt içeride kurulur |
| Q19 CancelRequest | `mint_cancel` | bayt içeride kurulur |
| S01/S02 fiziksel sink | — | `write_startup_packet` silindi, ikisi de `write_grant`'a indi |
| S03 SSLRequest | argümansız `send_ssl_request` | sabit 8 bayt |
| S04/S05 teardown | `shutdown_write` | bayt yüzeyi yok |

Fiziksel `stream.write_all` sayıları: **önce 4** (S01, S02, S03, Q19) →
**sonra 1** (`send_ssl_request` içindeki sabit yazım). `UpstreamChannel`
üzerinden geçen izinli yazma yüzeyi tektir.

### B.3 Kanıtlar

- **Compile-fail (trybuild)** — `tests/pg_upstream_channel.rs`,
  `tests/ui_pg/channel/*.rs`: `UpstreamChannel: AsyncWrite` değil,
  `&mut UpstreamChannel` üzerinden de yazılamıyor, `BoxedBackendStream`
  üzerinde `write_all` yok, `PermitGrant` üretilemiyor,
  `UpstreamPermit::from_bytes` diye bir kurucu yok, `mint_*` fonksiyonları
  `crate::pgwire` dışından görünmüyor.
  `tests/ui_pg/channel_pass/*.rs` okuma ve teardown yollarının **hâlâ
  çalıştığını** doğrular (kısıt hedefli, topyekün değil).
  Ham çıktı: [trybuild.txt](evidence-8b2/trybuild.txt).
- **Koşum-zamanı koşum eşitliği** —
  `extended_cycle_forwards_every_stage_through_its_own_permit`: Parse/Bind/
  Describe/Execute/Flush/Sync turunda backend'e giden baytlar
  `split_frames == istemcinin gönderdiği altı frame` olarak birebir doğrulanır;
  başka hiçbir bayt gitmez.
- **Kanal güvenlik koşumları**: `channel_forwards_permit_bytes_verbatim_…`
  (gerkle TCP loopback üzerinde bayt birebirliği), `channel_rejects_stale_
  and_foreign_permits_without_writing_bytes` (reddedilen permit sıfır bayt),
  `channel_phase_rejects_startup_permit_after_authentication`,
  `channel_sends_are_recorded_per_kind_with_decision_digest`.
- **Negatif kontroller** ([evidence-8b2/negative-controls/](evidence-8b2/),
  betik: [run-negative-controls.sh](evidence-8b2/run-negative-controls.sh)):

| Kontrol | Kırılan şey | Sonuç |
|---|---|---|
| nc-b1 | `mint_*` içindeki `require_allow` kaldırıldı | `non_allow_bridge_decisions…` + `mints_refuse…` KIRMIZI |
| nc-b2 | `admit` içindeki monoton sıra kontrolü kaldırıldı | `channel_rejects_stale…` KIRMIZI |
| nc-b3 | `admit` içindeki faz kontrolü kaldırıldı | `channel_phase_rejects…` KIRMIZI |
| nc-b4 | `BackendStream` süpertrait'ine `AsyncWrite` geri eklendi | trybuild KIRMIZI (mühür gerçekten yük taşıyor) |
| nc-b5 | Bind'in permit+send bloğu kaldırıldı | koşum eşitliği testi KIRMIZI |

- **Clippy**: `clippy.toml` genişletildi (`copy_buf`, `write_vectored`,
  `TcpStream::writable/readable/from_std`, `FromRawFd::from_raw_fd`).
  `tokio::net::tcp::OwnedReadHalf` denendi ve **geri alındı**: mevcut
  `protocol-mysql` testini (`phase5a2_catalog.rs:223`) kırıyor, yazma
  mührüyle (`OwnedWriteHalf`) ilgisi yok.
  CI'ın birebir komutu ve `--all-targets` koşumu exit 0:
  [clippy-ci-exact.txt](evidence-8b2/clippy-ci-exact.txt),
  [clippy-all-targets.txt](evidence-8b2/clippy-all-targets.txt).
- **Golden'lar**: PG `f3002a84…ee05b9` 50 satır, MySQL `42712847…90e90`
  12 satır — 8B-1c kanonik dosyalarıyla **bayt eşit**
  ([golden-hash-comparison.json](evidence-8b2/golden-hash-comparison.json)).
- **Testler**: `cargo test --lib` 483/0 ([test-lib-stage-b.txt](evidence-8b2/test-lib-stage-b.txt));
  PG entegrasyon koşumları (`golden_decision_corpus`, `mtls`, `pg_effects_shadow`,
  `pg_function_gate`, `pg_ir_cutover_*`, `evasion_corpus`,
  `masking_conformance_pg`, `pg_dml_write_cte`, `phase5a_pg_ir`,
  `pg_hba_drift_audit`, `approval_receipt`) 0 başarısız.
- `cargo fmt --all -- --check` exit 0 ([fmt-check.txt](evidence-8b2/fmt-check.txt)).

### B.4 Bilinçli tasarım farkları (MySQL'e göre)

1. MySQL derleme-zamanı typestate (`UpstreamChannel<Handshake>` /
   `<Command>`) kullanıyor, çünkü TLS yükseltmesi soketi unsplit/renk
   değiştirme gerektiriyor. PG'de backend akışı hiç split edilmiyor ve
   kanal bir kez kuruluyor; faz **koşum-zamanında** ve tek noktada
   (`admit`) doğrulanıyor. typestate yerine permit türünün faz matrisi
   konulması, test dublünün (`RecordingBackend`) aynı sözleşmeyi
   uygulayabilmesini de sağlıyor.
2. PG'nin oturum task'ı handler'ları generic (`B: BackendTransport`)
   çağırdığı için `permits()` trait üzerinde dışa açık. MySQL'de
   `DrainClientCtx` benzer bir borrow taşır; her iki durumda da mint
   doğrulama yapar ve yabancı permit `send`'de reddedilir.
3. `PermitEpochs` sabit — 8B-1c'nin effective-policy-id zinciriyle
   eşleştirme 8B-2'nin kapsamı dışı; sıkılaştırma C adımındadır.

---

## C — Extended protokolde Execute anında yeniden karar

### C.1 Davranış

Parse ve Bind lifecycle adımıdır; **nihai karar Execute'ta** verilir:

1. `PortalState` artık iki alan taşıyor: `policy_context: Option<RequestContext>`
  (Bind'in karar verdiği tam bağlam) ve `admitted: Option<Decision>`. Üç Bind
  yolu da kanıtı `with_execution_proof` ile portaşa iliştirir; kanıtsız portal
  izin **yenileyemez**.
2. `handle_extended_execute` taze `active_policy` okur, portaşí kanıtı
  `evaluate_pg_context` ile **yeniden** köprüye sokar (IR + katalog + köprü,
  o anki `backend_search_path` ve o anki katalog ile) ve sıkıyı seçer:
  `final = max(severity(bind), severity(execute))`.
3. `mint_execute(revalidated, final, portal, frame, session)` yalnız
   **revalidated == Allow ve final == Allow** ise yenilir; aksi halde portal
   izin alamaz, AXIS synthetic abort'a gider. Yani `nihai = max(eski, yeni)`
  kuralı tip düzeyinde uygulanır, gevşeme yolu yoktur.

### C.2 Asla gevşeme incelemesi

- Bind Allow + Execute Allow → eskisi gibi forward (davranış aynı).
- Bind Allow + Execute Block/Approval → **eskisinde forward vardı, şimdi yok**
  (sıkılaşma; 8A bulgusunun kapandığı satır).
- Bind Block/Approval → portal hiç oluşmuyor (değişmedi).
- Kanıtsız portal (ör. eski bir çağıran) → eskisinde `portal_allowed`
  yeterliydi, şimdi abort (sıkılaşma; `portal_without_admission_proof…` testi).
- Basit sorgu yolu (`forward_allowed_query`) izin noktalarını korur;
  `mint_query` baytları köprüye giden SQL'e bağlar, batch'te **her**
  statement'ın mührü Allow olmak zorundadır.

### C.3 Kanıtlar

- `execute_redecides_after_policy_change_and_blocks_the_frame`: Bind Allow,
  sonra aktif politika yazmayı reddedecek şekilde değişiyor, Execute
  kararında `DELETE` içeren `E` frame'i backend'e **gitmiyor**; giden tek
  `E` frame'i `_*axis_policy_deny*` portalının sentetik abortu. Audit
  `query_mode=extended_execute_revalidation`, `bind_decision=ALLOW`,
  `execute_decision=BLOCK`, `backend_forwarded=false`.
- `execute_keeps_allow_when_nothing_changed_between_bind_and_execute`:
  değişim yoksa `P,B,E` birebir forward edilir ve **yeni audit satırı
  üretilmez** (mevcut karar izleri bayt düzeyinde korunur).
- `portal_without_admission_proof_cannot_execute`: kanıtsız portaş yalnız
  sentetik abort üretir.
- `mints_refuse_bytes…`: Execute izni portal adına bağlıdır; `admitted`
  Allow'dan sıkıysa `NotAllowed` veriyor (sıkı olan kazanır, testte
  `RequireApproval` reddediliyor).
- Negatif kontroller ([negative-controls/](evidence-8b2/negative-controls/),
  [run-negative-controls-c.sh](evidence-8b2/run-negative-controls-c.sh)):

| Kontrol | Kırılan şey | Sonuç |
|---|---|---|
| nc-c1 | `require_allow(revalidated)` + `final = max(...)` birlikte devre dışı (Execute yeniden karar vermiyor) | `execute_redecides…` **KIRMIZI** |
| nc-c2 | yalnız Bind tabanı (`admitted != Allow`) kontrolü düşürülüyor | `mints_refuse…` **KIRMIZI** |
| nc-c3 | Execute portal bayt bağları kaldırılıyor | `mints_refuse…` **KIRMIZI** |

  nc-c1 notu: tek başına `require_allow(revalidated)` kaldırmak testi
  **kırmızıya çevirmedi** — `final_decision` hâlâ Execute kararını seçiyordu.
  Yani sıkılaştırma iki bağımsız kapıdan yürüyor; kontrol ancak ikisi
  birlikte kaldırılınca kırılıyor. Bu savunma derinliği olarak kaydedildi.

- Koşum: `cargo test --lib` 486/0
  ([test-lib-stage-c.txt](evidence-8b2/test-lib-stage-c.txt)),
  `--all-targets` clippy exit 0
  ([clippy-all-targets-stage-c.txt](evidence-8b2/clippy-all-targets-stage-c.txt)),
  fmt exit 0, `cargo test --workspace` kapanışta (F).
- Golden'lar: PG 50/50 `f3002a84…ee05b9`, MySQL 12/12 `42712847…90e90`,
  8B-1c kanonikleriyle bayt eşit
  ([golden-hash-comparison.json](evidence-8b2/golden-hash-comparison.json)).

---

## D — Aynı Sync içindeki RESET ALL penceresi

### D.1 Pencere ve kapanış

8B-1c §13.11.6 kalıcı sınır: bir pipeline'da `RESET ALL` Bind'inden sonra
gelen ifadeler bind-öncesi `search_path` ile değerlendiriliyordu; yeniden
probe yalnız ReadyForQuery'de oluyordu. C adımından sonra bu pencere
Execute kararına da taşınmıştı, çünkü Execute portaşın bağlamını
yeniden köprüye sokarken **aynı bayat değeri** okuyordu.

Kapanış fail-closed yönünden yapıldı (probe enjekte etmek pipeline
sırasını bozardı):

- `effective_search_path()` tek okuma noktasıdır.
  `pending_search_path_reprobe == true` iken **`None`** döner; `None`
  katalog çözümleyicide SearchPathUnknown üretir ve karar tabanı
  `pg_effects_unknown` ile **REQUIRE_APPROVAL**'a çeker.
- Bayrak üç yerde kurulur: portaş `RESET ALL` Bind'i (`store_allowed_
  extended_portal`, mevcut 8B-1c davranışı — C için genişletildi),
  **aynı Simple Query frame'i içindeki** `RESET ALL` statement'ı
  (batch döngüsü; 6.1/8B-1c'de hiç ele alınmamış ikinci pencere) ve
  koruma olarak RFQ dalı.
- Bayrak yalnız başarılı probe ile temizlenir
  (`probe_backend_search_path` sonunda `false`). Yani "probe tamamlanana
  kadar" şartı tip düzeyinde değil, tek yazım noktasiyla kurulur: bayat
  değeri okuyan tek fonksiyon bayrağı kendisi düşürür.
- Simple Query RFQ dalındaki koşul `is_reset_all_sql(&context.sql) ||
  pending_search_path_reprobe` oldu. `context.sql` batch'te **ilk**
  statement olduğu için eski tek başına koşul `RESET ALL; SELECT …`
  turunda pencereyi sonsuza kadar açık bırakırdı; bayrak ikinci kapıdır.

`RESET ALL`'ın kendi kararı etkilenmez: bayrak portaş **karar verildikten
sonra** kurulur, dolayısıyla `RESET ALL`'ın kendisi eskisi gibi Allow
yürür ve hiçbir mevcut beklenti gevşetilmez. Sadece sıkılaşma vardır.

### D.2 Kanıtlar

- `reset_all_in_same_sync_cycle_fails_closed_for_later_portals`:
  `RESET ALL` Bind'inden sonra aynı Sync içindeki ikinci Bind backend'e
  **gitmiyor**; giden tek frame `_*axis_policy_deny*` sentetik abortu;
  karar `REQUIRE_APPROVAL` / `pg_effects_unknown`; `session
  .pending_search_path_reprobe_for_tests()` portaş sonrası true.
- `reset_all_inside_a_batch_fails_closed_for_later_statements`:
  `RESET ALL; SELECT * FROM accounts` tek Q frame'inde **hiç bayt**
  gitmiyor (ikinci statement şema kanıtını kaybediyor).
- `execute_keeps_allow_when_nothing_changed_between_bind_and_execute`
  bayrağın boş yere kurulmadığını da kanıtlıyor: normal turda ek karar
  izi yok.
- Negatif kontroller:

| Kontrol | Kırılan şey | Sonuç |
|---|---|---|
| nc-d1 | `effective_search_path` bayata bakmıyor (bayat değer güveniliyor) | `reset_all` testleri **KIRMIZI** |
| nc-d2 | Bind bayrağı kurmuyor | extended pencere testi **KIRMIZI** |
| nc-d3 | batch kancası yok | batch testi **KIRMIZI** |

- Koşum: `cargo test --lib` 488/0
  ([test-lib-stage-d.txt](evidence-8b2/test-lib-stage-d.txt)), `--all-targets`
  clippy exit 0 ([clippy-all-targets-stage-d.txt](evidence-8b2/clippy-all-targets-stage-d.txt)),
  fmt exit 0 ([fmt-check-stage-d.txt](evidence-8b2/fmt-check-stage-d.txt)),
  PG golden 50/50 ve MySQL 12/12 bayt eşit
  ([golden-stage-d-raw.txt](evidence-8b2/golden-stage-d-raw.txt)).

### D.3 Kapanmayan sınır

`PIPELINING_SUPPORT = true` olduğu için AXIS, aynı Sync içinde `RESET ALL`
 Execute'undan sonra probe enjekte edemiyor (backend sırasını bozardı).
Sonuç: pencere **fail-closed** ile kapalı, probe ile değil. `RESET ALL`'dan
sonra aynı Sync içinde nitelenmemiş isim kullanan bir ifade onay ister;
Sync sınırını geçtikten sonra herkes yeniden-probe edilmiş değeri görür.
Sürüm notuna bu şekilde yazılmalı.

---

## E — HTTP `/query` search_path (DUR: araştırma, uygulama yok)

Görev kuralı: "Çözüm, havuz yönetimini ya da HTTP API sözleşmesini
değiştiriyorsa uygulamadan önce dur, seçenekleri raporla." Kod
değiştirilmedi. Kaynak kanıtları:
[http-search-path-source-check.txt](evidence-8b2/http-search-path-source-check.txt).

### E.1 Bağlantı başına search_path yakalanabilir mi? Evet — ama mevcut havuzla değil

| Soru | Cevap | Kanıt |
|---|---|---|
| `tokio-postgres` değeri veriyor mu? | Evet, `Connection::parameter(&self, name) -> Option<&str>` | `tokio-postgres-0.7.18/src/connection.rs:297` |
| `Client` veriyor mu? | **Hayır** — `Client` üzerinde `parameter` yok | `grep "pub fn parameter" src/client.rs` → boş (kanıt dosyasında "YOK") |
| bb8 havuzu dışarı veriyor mu? | **Hayır** — `type Connection = Client`; `connect()` `Connection` future'ını `tokio::spawn` içine atıp **yalnız `Client` döndürüyor** | `bb8-postgres-0.8.1/src/lib.rs:56-63` |
| AXIS HTTP bunu kullanıyor mu? | Evet, aynı havuz: `DbPool::Plain/Tls(Pool<PostgresConnectionManager<…>>)`, `pool.get()` → `client.simple_query(sql)` | `src/db/postgres.rs:17-19`, `:228-241` |
| Üretimde karar ne görüyor? | `path=None, role=None` → nitelenmemiş ilişkiler SearchPathUnknown → Approval | `src/gate/listener.rs:3049-3055` (`http_session_parameters`, enjeksiyon yalnız `cfg(test)`), çağrılar `:3216`, `:4087`, `:4272` |

Sonuç: yakalamak mümkün, ama ancak **kendi `bb8::ManageConnection`
implementasyonuyla** (`connect` içinde `Client` + `Connection` birlikte
tutulur, `parameter("search_path")` connect anında okunur, `is_valid` /
`has_broken` yeniden yazılır). Bu doğrudan havuz yönetimi değişikliğidir.

### E.2 HTTP'den search_path değiştirilebilir mi? Evet — tek bir izinli cümleyle

`src/gate/classifier.rs:1468`:
`SessionParameterControl::ResetAll | Show { .. } => Ok(())`.
`SET/RESET search_path`, `SET ROLE`, dinamik `set_config` ve `DISCARD`
`allowed_session_guc` listesinde **yok** (`disallowed_session_parameter:*`
ile reddediliyor; liste: application_name, client_encoding,
client_min_messages, datestyle, extra_float_digits, timezone,
standard_conforming_strings, statement_timeout, lock_timeout,
idle_in_transaction_session_timeout).

Ama `RESET ALL` izinli ve backend'in session GUC'larını (search_path dahil)
reset değerine döndürür. Yani "HTTP'den search_path değişmez" şartı
**sağlanmıyor** — 8B-1c §13.4'ün bulgusu güncel kaynakta da doğru.

Ek sorun: HTTP kararı `pool.get()`'ten **önce** veriliyor ve `session_id`
havuz bağlantıya affinity sağlamıyor. Bu yüzden bağlantı başına yakalanan
değer, karar anında hangi bağlantının yürütüleceği bilinmediği için tek
başına doğru olmaz; ya karar acquire sonrasına taşınmalı ya da bağlantı
oturuma sabitlenmeli. İkisi de HTTP API sözleşmesini değiştirir.

### E.3 Seçenekler (karar bekliyor)

| # | Çözüm | Etki alanı | Risk / maliyet |
|---|---|---|---|
| E-1 | **Mevcut fail-closed korunur** (üretimde path=None → Approval) | kod değişikliği yok | HTTP'de nitelenmemiş isimler hep onay ister; iş yükü, güvenlik değil. Sürüm notunda kalır. |
| E-2 | Özel `ManageConnection` + connect-anı `parameter("search_path")` + **kararı acquire sonrası verme** | `src/db/postgres.rs` (havuz) **ve** `src/gate/listener.rs` (HTTP akış sırası) | Havuz yönetimi + HTTP sözleşmesi değişikliği → DUR. Ayrıca her oturum-sonrası değer değişimi (RESET ALL) yeniden-probe gerektirir. |
| E-3 | HTTP'de `RESET ALL` reddedilir (kaynak-bazlı classifier kuralı) | `src/gate/classifier.rs`, invariant/version sabitleri | Yalnızca **değiştirilemezlik** kanıtı sağlanır, yakalama sağlanmaz; path yine None kalır. Hard-deny yüzeyi değiştiği için `protocol-pg-invariants` bump'ı ve beyanı şart. Davranışsal kırılma riski: `RESET ALL` kullanan HTTP istemcileri. |
| E-4 | HTTP'yi pgwire gibi tek bağlantıya bağlamak (session affinity / bağlantı başına kanal) | havuz + HTTP API + ölçekleme | En büyük değişiklik; E-2'nin tam çözümü ama faz kapsamı dışı. |

**DUR gerekçesi:** E-2 ve E-4 havuz yönetimini, E-3 classifier/hard-deny
yüzeyini ve dolayısıyla `protocol-pg-invariants` kimliğini değiştiriyor.
Görev kuralı gereği uygulamadan durdum; kullanıcı kararı bekleniyor.
Bugünkü davranış (E-1) 8B-1c ile bayt bayt aynı; bu fazda gevşetilmedi.

---

## F — Kapanış doğrulamaları

Tüm ham çıktılar `evidence-8b2/` altında, komut satırları dosyaların
başındadır. Fixtures: `git status` bu bölümün sonunda verilmiştir.

| # | Komut | Sonuç | Kanıt |
|---|---|---|---|
| F1 | `cargo fmt --all -- --check` | **exit 0** | [f01-fmt.txt](evidence-8b2/f01-fmt.txt) |
| F2 | `cargo clippy --locked --workspace -- -D warnings` (`.github/workflows/ci.yml:23` birebir) | **exit 0** | [f02-clippy-ci.txt](evidence-8b2/f02-clippy-ci.txt) |
| F3 | `cargo clippy --workspace --all-targets -- -D warnings` | **exit 0** | [f03-clippy-all-targets.txt](evidence-8b2/f03-clippy-all-targets.txt) |
| F4 | `cargo test --workspace --no-fail-fast` | **İLK KOŞUM exit 0** — 78 koşum, **942 passed / 0 failed / 105 ignored** | [f09-workspace-test.txt](evidence-8b2/f09-workspace-test.txt), [özet](evidence-8b2/f09-workspace-summary.json) |
| F5 | Driver suite PG 16 (`postgres:16-alpine`) | **24 passed / 0 failed**, exit 0 | [f06-driver-suite-pg16.txt](evidence-8b2/f06-driver-suite-pg16.txt) |
| F6 | Driver suite PG 18 (`postgres:18-alpine`, 18.7) | **24 passed / 0 failed**, exit 0 | [f07-driver-suite-pg18.txt](evidence-8b2/f07-driver-suite-pg18.txt) |
| F7 | Canlı katalog harness'i (`pg_effects_shadow_harness_with_live_catalog`, geçici PG 18.7 kümesi, yalnız Unix socket) | **exit 0**, 900 satır: equal=803, **ir_stricter=97**, **ir_looser=0**, `unavailable=true` satırı=0, CANLI AÇIK=0 | [raw](evidence-8b2/f08-live-harness-raw.txt), [özet](evidence-8b2/f08-live-harness-summary.json) |
| F8 | Golden'lar | PG **50/50** `f3002a84d4258f0e466149a9bae9c902aa8d08c7aaa7256eacaffc9b41ee05b9`, MySQL **12/12** `42712847432d49b389fdc2808b013ed357f8a27005f79573e2235fc85e290e90`; 8B-1c kanonikleriyle **bayt eşit** | [comparison](evidence-8b2/golden-hash-comparison.json), stage B/C/D raw dosyaları |
| F9 | Sürüm sabitleri | `protocol-pg-invariants/4` → **`/5`** (bump VAR, aşağıda) | [identity-chain-8b2.json](evidence-8b2/identity-chain-8b2.json), [f05-identity-chain.txt](evidence-8b2/f05-identity-chain.txt) |

Notlar:

- **F4 pymysql kırmızısı yok:** `cargo test --workspace` içindeki PyMySQL ve
  geçici MySQL 8.4 fixture'ı isteyen koşumlar **failure değil `ignored`**
  (message: "requires disposable MySQL fixture and PyMySQL on PYTHONPATH").
  Bu ortamdaki 105 ignored satırının bir kısmı bu koşumlardır; kırmıza
  dönüşmediler. Harness'in kendisi (F5–F7) Docker + geçici initdb kümesiyle
  ayrıca ve tam koşuldu.
- **ir_stricter 29 → 97:** 8B-1c kapanışındaki baseline'a göre artış gevşeme
  değil, C ve D adımlarının beklenen sıkılaştırması + harness'in iki politika
  (baseline, opaque_allow) üzerinden 450+450 satır üretmesi. `ir_looser=0`
  şartı her iki politika için de sağlanıyor.
- Driver suite 8B-1c §13.11.7 kuralı gereği her adım kapanışında değil, faz
  kapanışında ve her iki sürümde koşuldu; B/C/D ara koşumlarında `cargo test
  --lib` + PG entegrasyon koşumları + golden'lar kullanıldı.

**F8 kapanış doğrulaması (bump sonrası):** bump yalnız kimlik metnini
değiştirdiği için golden'lar sonra bir kez daha birlikte koşuldu:
`cargo test --locked -p varux-db-guard -p protocol-mysql --test
golden_decision_corpus -- --nocapture` → PG **50/50** `f3002a84…ee05b9`,
MySQL **12/12** `42712847…90e90`, her ikisi de 8B-1c kanonik dosyalarıyla
**bayt eşit** ([raw](evidence-8b2/golden-closing-raw.txt),
[karşılaştırma](evidence-8b2/golden-hash-comparison.json)). Yani karar
matrisi `protocol-pg-invariants/5` altında da değişmedi — sıkılaşmalar
A/B/C/D senaryolarında (policy swap, session context change) ortaya çıkıyor,
golden corpus'un statik envelope/classifier sıralarında değil.

### F.9 Sürüm sabitleri ve effective id — BUMP VAR

Kural: classifier, invariant veya hard-deny davranışı değişirse
`AXIS_PG_INVARIANT_VERSION` bump edilir ve beyan edilir. 8B-2'de PG karar
davranışı iki yerde değişti:

1. **C:** Yetkili karar Bind'den Execute'a taşındı; Bind izni tek başına
   upstream yazma yetkisi vermiyor.
2. **D:** Aynı Sync / aynı frame içinde `RESET ALL`'dan sonraki ifadeler bayat
   `search_path` ile karar veremiyor — SearchPathUnknown tabanı
   REQUIRE_APPROVAL'a çekiyor.

İkisi de sıkılaştırma; hiçbir satırın nihai kararı daha serbest olmadı
(F7 `ir_looser=0`, F8 golden'lar bayt eşit). Kimliği sabit tutmak gerçek bir
karar davranışı değişikliğini gizlemek olurdu, dolayısıyla **bump uygulandı**.

| Sabit | Değer | Durum |
|---|---|---|
| `AXIS_PG_INVARIANT_VERSION` | `protocol-pg-invariants/4` → **`/5`** | **bump** |
| `AXIS_DECISION_ENGINE_VERSION` | `axis-decision-engine/1` | değişmedi (paylaşılan semantik aynı) |
| `PG_IR_VERSION` | `1` | değişmedi (IR üretimi/serde aynı) |
| `axis_contract::IR_VERSION` | `2` | değişmedi |
| `AXIS_MYSQL_INVARIANT_VERSION` | `protocol-mysql-invariants/10` | değişmedi (MySQL koduna dokunulmadı) |

Effective id (bundle fixture `b9040611…1800`):

- önce: `811597474a8ab87ff2b5e8c7518d84a0d7dc5a1dabcd525377432527c1d16f4a`
- sonra: `3219780a1fa643e6ff087e08dc818d8ebf8c5eda599807d93b333e1cc620a4f0`

Effective id (`policies/prod_main.json` sha256 = `bb52a538…4d2b2` bundle
hash'i ile):

- önce: `69bfeffa5b0bb225256949718a80622caca86bb7afb75bc073b24a981a19f265`
- sonra: `69a5ec32a31607c513819a0dc5ecb80d9de029bce1897d77f0734f350a51c001`

Tarih: hesap makinesi, repodaki iki mevcut fixture'ı (`/3 → ded817ca…`,
`/4 → 811597474a…`) bayt bayt yeniden ürettikten sonra `/5` değerlerini
verdi; yani türetme algoritmanın kendisi doğrulandı.

**Onaylı beklenti değişikliği (8B-2 C+D karar davranışı):** bump yalnız şu
dört satırın beklentisini taşıdı —
`crates/axis-policy/src/effective_policy.rs` (assert + aynı kimliğin fixture
hash'i) ve `crates/axis-policy/tests/phase5a3_identity.rs` (assert +
`pg_after` eşdeğerlik girdisi). Tarihsel `/3` fixture'ı ve tüm MySQL
kimlikleri değişmedi. Başka hiçbir test beklentisi değiştirilmedi.

### F.10 Kalıcı doğrulama: mühürlü yapı bozulursa testler kızarılır

| Adım | Negatif kontrol | Kırmızıya dönen test |
|---|---|---|
| B | nc-b1 mint Allow kapısı, nc-b2 sıra kapısı, nc-b3 faz kapısı | `non_allow_bridge_decisions…`, `channel_rejects_stale…`, `channel_phase_rejects…` |
| B | nc-b4 `AsyncWrite` geri eklendi | trybuild `pg_upstream_transport_is_sealed` |
| B | nc-b5 Bind permit'i kaldırıldı | `extended_cycle_forwards_every_stage…` |
| C | **nc-c1 yalnız Execute kapısı kaldırıldı** (Bind kontrolü, `portal_allowed` ve bayt bağları yerinde) | `execute_blocks_when_only_the_session_context_changed_after_bind` + `execute_redecides…` |
| C | nc-c2 yalnız Bind admission kapısı kaldırıldı | `mints_refuse_bytes…` |
| C | nc-c3 Execute portal bayt bağı kaldırıldı | `mints_refuse_bytes…` |
| D | nc-d1 bayat yola güveniliyor | her iki `reset_all…` testi |
| D | nc-d2 Bind bayrağı kurmuyor | `reset_all_in_same_sync_cycle…` |
| D | nc-d3 batch kancası yok | `reset_all_inside_a_batch…` |

Ham çıktılar: [negative-controls/](evidence-8b2/negative-controls/),
betikler: `run-negative-controls.sh`, `run-negative-controls-c.sh`,
`run-negative-controls-d.sh`.

---

### F.11 Kapsam denetimi (diff kanıtı)

`git diff --name-only main..HEAD`: 92 dosya, kod tarafı 29 dosya.
**`crates/protocol-mysql` altında hiç dosya yok** (0) — MySQL kodu ve
davranışı değişmedi; F3/F4/F5/F6/F8 bunu ayrıca doğruluyor.
Kod tarafında dokunulanlar: `src/pgwire/` (upstream_permit yeni,
forwarder, session, upstream, cancel, mod, tests, extended/portal),
`src/gate/pg_policy_bridge.rs` (SealedPgDecision), `clippy.toml`,
`Cargo.toml`/`Cargo.lock` (yalnız `trybuild` dev-dependency),
`tests/pg_upstream_channel.rs` + `tests/ui_pg/**`,
`crates/axis-policy/` (onaylı kimlik bump'ı ve onun iki beklenti satırı).

## C adımı için ek izole kontrol (kullanıcı isteği üzerine)

İlk C koşumunda `mint_execute` tek kapı gibi davranıyordu: handler
`final_decision = max(bind, execute)` değerini minto "admitted" argümanı olarak
geçiyordu, dolayısıyla taze Execute sonucunu **iki** yer aynı anda
engelliyordu ve "yalnız Execute kapısı kaldırıldığında" izole edilemiyordu.
Bu fazda kapılar ayrıldı:

- `mint_execute(&sealed, admitted, …)` artık **Bind admission'ını**
  (`admitted`) ve **taze köprü sonucunu** (`sealed`) ayrı ayrı kontrol eder.
  İkisi de Allow olmadan permit yok; bu, `max(bind, execute) == Allow`
  şartının birebir karşılığıdır (küme teorisinde sıkının Allow olması).
- `final_decision` yalnız audit kaydında (`effective_decision` alanı)
  kullanılır, kapıyı gevşetmez.

Böylece **"Bind kontrolü yerinde dururken yalnız Execute-anı yeniden karar
kaldırıldığında"** kırmızıya dönen bir koşum kurulabildi:

- Test: `execute_blocks_when_only_the_session_context_changed_after_bind`.
  Senaryo protokolde **kurulabilir**: Bind ile Execute arasında politika,
  katalog ya da oturum durumu değişebiliyor. TestteBind Allow veriyor
  (`admitted == Allow`, `policy_context` portaşta duruyor), sonra aynı Sync
  içinde bir `RESET ALL` portaşı admit ediliyor ve bu, oturum bağlamını
  (search_path kanıtı) Bayındır-Execute arasında bozuyor. Politika kuralları,
  katalog ve `portal_allowed` kontrolü hiç değişmiyor — engelleyen tek şey
  Execute'ta yeniden çalışan köprü.
- Negatif kontrol **nc-c1** (yalnız `require_allow(revalidated)` kaldırıldı,
  `admitted` kontrolü, `portal_allowed` ve bayt bağları yerinde):
  `execute_blocks_when_only_the_session_context_changed_after_bind` ve
  `execute_redecides_after_policy_change_and_blocks_the_frame` **KIRMIZI**
  (`test result: FAILED. 0 passed; 2 failed`, exit 101).
  Ham çıktı: [nc-c1-execute-gate-only-removed.txt](evidence-8b2/negative-controls/nc-c1-execute-gate-only-removed.txt).

## Yapılanlar

1. **A** — Güncel PG upstream yazma envanteri çıkarıldı, 6.1 ile karşılaştırıldı
   (+1 AXIS üretimi nokta: search_path probe'u; istemci tarafı 15 nokta /
   13 fonksiyon sabit). DUR eşiği aşılmadı.
2. **B** — `UpstreamChannel` + `UpstreamPermit`: upstream'e yazan tek tip,
   yazma yalnız tüketilen permit ile. 19 dispatch noktasının 19'u sarıldı,
   iptal soketi de aynı tipi kullanıyor, `BackendStream` artık `AsyncWrite`
   taşımıyor, SSLRequest argümansız sabite indi. Clippy yasakları genişletildi,
   6 trybuild compile-fail + 2 compile-pass eklendi.
3. **C** — Yetkili karar Execute'a taşındı: portaş Bind bağlamını ve
   admission kararını taşıyor, Execute köprüyü taze politika/katalog/oturum
   durumuyla yeniden çalıştırıyor, sıkı olan kazanıyor.
4. **D** — Aynı Sync ve aynı frame içindeki `RESET ALL` penceresi fail-closed
   ile kapatıldı; probe tamamlanana kadar yol kanıtı yok sayılıyor.
5. **E** — HTTP `/query` araştırıldı ve **DUR** edildi (havuz yönetimi / HTTP
   sözleşmesi değişimi gerekiyor); E-1..E-4 seçenekleri raporlandı.
6. **F** — fmt, iki clippy koşumu, workspace (ilk koşum exit 0), driver suite
   PG 16 + PG 18, canlı harness `ir_looser=0`, iki golden bayt eşit,
   `protocol-pg-invariants/4 → /5` bump'ı ve effective id kaydı.
7. 13 yeni test (B: 6, C: 4, D: 2 + izolasyon) ve 11 negatif kontrol.

## Açık kalanlar (final sürüm notuna girecek sınırlar)

1. **HTTP `/query` search_path:** üretimde `path=None, role=None`
   (`http_session_parameters`, enjeksiyon yalnız `cfg(test)`) — HTTP'de
   nitelenmemiş ilişkiler onay ister. Değiştirilemezlik şartı **sağlanmıyor**:
   `RESET ALL` classifier'da izinli. Çözüm havuz/HTTP sözleşmesi değişikliği
   gerektirdiği için uygulanmadı (E.3).
2. **Aynı Sync RESET ALL penceresi probe ile değil fail-closed ile kapalı:**
   `PIPELINING_SUPPORT = true` olduğu için AXIS, pipeline içinde `RESET ALL`
   Execute'undan sonra probe enjekte edemiyor. Sonuç: `RESET ALL`'dan sonra
   aynı Sync içindeki nitelenmemiş isimler onay ister; Sync sınırını geçince
   herkes yeniden-probe edilmiş değeri görür.
3. **`PermitEpochs` sabit:** permitler politika sürüm bağlamına değil
   yalnız oturum + monoton sıraya bağlı (MySQL ile aynı durum). Politika
   değişimi C adımındaki taze okumayla yakalanıyor; epoch tazeliği ayrı iş.
4. **Faz dışı kalan 8B-1c sınırları değişmedi:** `pg_temp`/örtük temp
   gölgelemesi NOT VERIFIED, view/matview gövdeleri açılmadı,
   `TargetKind::Database` (DROP DATABASE) ve DDL bağımlılık kapanışı yok,
   golden'ın belgelediği wildcard ALLOW açığı kapanmadı, non-public etkin
   yolda oturum kapatma davranışı korundu.
5. **Uzak CI:** push yapılmadı (`git-remote-https` bu makinede bozuk), dolayısıyla
   tüm doğrulama lokal. Kapanış ifadesi **uzak CI doğrulanmadı**.
6. **JDBC/Prisma driver'ları** `-k 'not jdbc and not prisma'` ile seçilmedi
   (8B-1c kapanışıyla aynı koşul); bunlar ayrı koşulur.

## git log --oneline

```
41361c9 docs(phase8): close 8B-2 with verification evidence and open limits
6e2fbf3 chore(policy): bump protocol-pg-invariants to 5 for the 8B-2 decision changes
3ef7cf8 docs(phase8): record the HTTP search_path investigation and stop on the DUR rule
a337d1d fix(pg): fail closed on the same-Sync RESET ALL search_path window
50a7578 feat(pg): take the authoritative decision at Execute and keep the stricter one
f1719d5 feat(pg): route every upstream write through a sealed permit channel
2ad52d9 docs(phase8): open 8B-2 with the current PG upstream write inventory
<bu bölümü içeren kapanış commit'i>   docs(phase8): close 8B-2 with verification evidence and open limits
```

## git status

Kapanış commit'inden sonra çalışma ağacı temiz:

```
## faz8/pg-upstream-permit
