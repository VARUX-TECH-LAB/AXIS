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
