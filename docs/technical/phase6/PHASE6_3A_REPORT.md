# AXIS Faz 6.3A — Prepared yolu keşfi

Tarih: 4 Aralık 2026 (Europe/Istanbul). Taban: `main @ 2134009219841c2e432b161de51343c9c56206ff`.
Dal: `faz6/prepared-gate`. Yalnızca rapor ve ham kanıt; push yok.

## Sonuç ve durma koşulu

**DUR: PREPARE = PrepareOnly (SQL yürütme yetkisi olmayan ayrı permit) modeli mevcut 6.2 gate/permit sınıflandırmasını değiştirmeyi gerektiriyor.** Bugün PREPARE de EXECUTE da `CommandClass::Execution`; ikisinin de başarılı forward yolu `ExecutionPermit` mint ediyor. `PrepareOnly` türü bulunmuyor. Bu nedenle istenen durma koşulu uygulandı: bu rapor uygulama önerisi, değiştirilecek dosya planı, 6.3B commit bölünmesi veya uygulama kabul kapıları vermiyor. Keşif soruları aşağıda cevaplandı; hiçbir üretim kodu veya mevcut test beklentisi değiştirilmedi.

Dayanak: `crates/protocol-mysql/src/execution_gate.rs:32`, `crates/protocol-mysql/src/tap.rs:3025`, `:3085`, `:3104`, `crates/protocol-mysql/src/upstream_channel.rs:262`; ham kanıt `02-source-numbered.txt`, `03-tap-inventory.txt`, `10-golden-and-reason-search.txt`. Buradaki “değişiklik gerekiyor” tespiti ayrı bir yetki türü istenmesine ilişkindir; evaluator'a bypass ekleme veya sealed karar sözleşmesini gevşetme önerisi değildir.

## Başlangıç ve workspace baseline

`00a-initial-tool-transcript.txt`: evidence dosyaları oluşturulmadan önceki ilk tool çıktısı; başlangıç `git status --porcelain=v1` çıktısı boş, dal `main`, tam HEAD yukarıdaki taban. Yeni dal bundan sonra açıldı. `00-start.txt` ise evidence dosyası açıldıktan sonra alındığından kendi evidence dizinini untracked gösterir; bu ikinci çıktı başlangıç temizliği kanıtı sayılmadı ve olduğu gibi korundu.

| Koşum | Komut / ortam | Exit | passed / failed / ignored |
|---|---|---:|---:|
| İlk baseline | `cargo test --workspace` | **101** | **284 / 1 / 72**, tamamlanan harness'lerin kısmi toplamı |
| Ortam düzeltilmiş tekrar | aynı komut, PATH başında `/home/vl3/Masaüstü/AXİS.OSS/release-work/venv/bin` | **0** | **805 / 0 / 94** |

İlk koşum `g1_downstream_strip_preferred_sends_no_sslrequest` testinde `ModuleNotFoundError: No module named 'pymysql'` nedeniyle durdu. Beklenen 805/0/94 ilk koşuma mal edilmedi. Mevcut venv kullanıldı; paket kurulmadı, kod/test değiştirilmedi. Ham loglar `01-workspace-baseline.txt`, `04-workspace-venv.txt`; exit kodları ayrı `.exit` dosyalarında. Toplama yöntemi, ortam ve sonuç `09-baseline-summary.txt` içinde. İhmal edilen 94 test PASS sayılmadı; gerçek MySQL lab testleri bu çalışmada çalıştırılmadı.

## 1. PREPARE ve EXECUTE karar yolu / permit mint

- PREPARE: `tap.rs:2157` → `decide_prepare_with_policy` → charset decode + classifier → `policy.evaluate(... Prepare ...)` (`prepared_enforce.rs:67–95`). Bu ayrı bir yerel izin algoritması değil; `policy_bridge.rs:157` üzerinden ortak `axis_policy::evaluator::PolicyEvaluator` çağrılır (`:167`, `:213`). Katalog varsa `tap.rs:2172` çevresinde `evaluate_prepared_catalog`; engine hard-deny sonucu kararı sıkılaştırabilir. Block olmayan sonuç `tap.rs:2215` ile `seal_sql`'a gider.
- EXECUTE: `tap.rs:2356` → `decide_execute_with_policy` → ID lookup + binary param decode/hash + scope drift → canonical SQL'den yeniden sınıflandırma/etki çıkarımı → `evaluate_effects(... Execute ...)` (`prepared_enforce.rs:117–181`). Ardından mevcut katalog ve engine kontrolleri; Block olmayan sonuç `tap.rs:2415` ile seal edilir.
- Seal: `execution_gate.rs:283` çevresindeki `seal_sql`/`seal` → `policy_bridge.rs:250`, `:308` → `PolicyEvaluator::evaluate_for_gate`; yalnızca adapter enum'una güvenilmez. Unknown floor ve hard-deny sealed sonucu sıkılaştırır (`policy_bridge.rs:312–325`).
- Her ikisi `execution_gate.rs:32–35` nedeniyle Execution sınıfıdır. Normal Allow: `tap.rs:3104` `mint`; onaylı hold: fresh evaluation (`:3031`) ardından `:3085` `mint_approved`. Sonuç `CommandPermit::Execution` (`:3106`) ve permit tüketen kanal dispatch'idir. Block yolunda ExecutionPermit mint edilmez. PREPARE için mint edilen permit yalnızca PREPARE frame byte'larını taşır; sonraki EXECUTE aynı permit'i kullanmaz.

Ham dayanak: `02-source-numbered.txt`, `03-tap-inventory.txt`. Gate çekirdeği: `crates/axis-policy/src/gate.rs:291` `mint` Allow ister; `:272` `mint_approved` RequireApproval ve receipt ister. Permit mint, SQL'in DB'de çalıştığının kanıtı değildir (`gate.rs:1–3`).

## 2. `?` placeholder ve gerçek effect çıktıları

`effects.rs:633–636` `Expr::Value(Value::Placeholder(_))` için unknown eklemez: değer placeholder'ı SQL hedefini değiştirmez. DML hedefleri `effects.rs:224`, `:232`, relation bağımlılıkları `:562–576` üzerinden çıkarılır.

Doğrudan mevcut public fonksiyonlar ölçüldü (`probe.rs`, `run-probe.py`); authoritative çıktı **`07-probe-current-build.txt`**, satır indeksi `11-probe-index.txt`. `cargo +1.95.0 build --locked -p protocol-mysql --lib --message-format=json` çıktısından alınan rlib kullanıldı; build/compile/run exit 0. Harness repo testine eklenmedi; yalnızca evidence altında duran ölçüm kaynağıdır. İlk doğrudan rustc denemelerindeki uyumsuz toolchain hataları `05-probe.txt`, `05b-probe.txt` içinde korundu; `05c-probe.txt` ilk başarılı ölçümdür. Sonuçlar güncel build ile tekrar doğrulandı.

| SQL (`database=testdb`) | Görünür etkiler | Unknown | Baseline PREPARE |
|---|---|---|---|
| `UPDATE t SET x=? WHERE id=?` | Relation `testdb.t`: Read + Write | TriggerDependency, ViewResolutionRequired, DependencyClosureNotQueried; hepsi Approval | Block / `write_blocked_at_prepare` |
| `INSERT INTO t VALUES (?, ?)` | Relation `testdb.t`: Write | aynı üç Approval unknown | Block / `write_blocked_at_prepare` |

Bunlar opak/boş effect set değildir: görünür hedef ve DML etkisi çıkarılıyor. **Tam etki kapanışı da değildir**: trigger, view ve bağımlılık kapanışı katalog kanıtı bekliyor. Literal eşdeğerleri (`x=1 WHERE id=2`, `VALUES (1, 2)`) aynı effect/unknown kümelerini üretti; bu belirsizlikler `?` yüzünden çıkmıyor. `SELECT ?` unknown olmadan Read/Allow; yapı konumundaki `SELECT * FROM ?` UnsupportedSyntax/Block üretti. DB parser kabulü veya gerçek DB etkisi ölçülmedi.

## 3. Registry içeriği, EXECUTE yeniden değerlendirmesi ve TOCTOU

`prepared_registry.rs:140–149`: entry statement ID, canonical SQL metni, parameter_count/types, column_count, prepared_at, session_scope_snapshot ve long_data saklıyor. **EffectSet veya policy kararı saklamıyor.** `prepared_enforce.rs:205–227` SQL'i entry'ye koyar; canonical alanı isimlendirmesi SQL'in parametrelerle genişletildiği anlamına gelmez. `tap.rs:3510–3530` upstream PREPARE_OK sonrası entry'yi oluşturur ve `insert_authorized` çağırır. Registry'nin ayrı `authorized` ID kümesi geçmiş permitted PREPARE bilgisidir (`prepared_registry.rs:181–184`, `:246–257`), EXECUTE için saklanmış Allow kararı değildir.

EXECUTE ID'yi bulur (`prepared_enforce.rs:135–138`), parametreleri çözer ve hash'ler (`:141–153`), snapshot/current karşılaştırır (`:156`, `:193–205`), orijinal DB kapsamında SQL'den yeni effect set üretir (`:161`). Parametre değerleri SQL metnine ikame edilmez. DB/charset drift veya long_data varsa Block unknown eklenir (`:162–167`). Katalog yine `evaluate_prepared_catalog` ile çözülür (`:294–317`; `tap.rs:2370` çevresi). `catalog_effects.rs:34–107` sadece bu statement için fresh introspection kanıtını kullanır; cached cevaplar katalog unknown'ını kaldıracak otoriter kanıt sayılmaz.

**“Saklanan PREPARE kararı EXECUTE'ta yeniden kullanılıyor” türü TOCTOU yok**, çünkü o karar saklanmıyor. PREPARE–EXECUTE arasındaki DB/charset değişimi sessizce eski Allow'a dayanmaz. Probe'da `SELECT ?`: aynı oturum Allow; DB drift Block (`drift_detected=true`, `scope_changed=true`); charset drift Block (`scope_changed=false`). Bunlar doğrudan fonksiyon ölçümleridir, DB yarışı testi değildir.

**Bütün TOCTOU'ların kapalı olduğu iddia edilemez.** Snapshot yalnızca active_database, charset_client ve character_set_client_str karşılaştırıyor (`prepared_enforce.rs:193–205`; `prepared_registry.rs:120–125`); sql_mode karşılaştırması yok. Katalog çözümlemesi ile DB yürütmesini atomik bağlayan server kilidi/version pin'i bu yolda görünmüyor. Eşzamanlı dış DDL için bu çalışmada bir yarış vektörü koşturulmadı; DB etki sonucu BELİRSİZ. Onay bekleyişinden sonra fresh evaluator yolu `execution_gate.rs:117–169`/`tap.rs:3031` içinde mevcut. Bu statik sınır, exploit veya tüm oturum durumlarının desteklendiği kanıtı olarak sunulmuyor.

Ham dayanak: `02-source-numbered.txt`, `03-tap-inventory.txt`, `07-probe-current-build.txt`.

## 4. Değer-belirsizliği / yapı-belirsizliği ve prepared_parameter_dependent

Bugün **davranışsal ayrım var**, fakat tek başına adıyla ayrılmış kapsamlı bir value/structure belirsizlik modeli yok: AST value placeholder'ı kabul ediliyor; hedef konumundaki geçersiz placeholder UnsupportedSyntax üretiyor. Katalog bağımlılığı ayrıca unknown olarak kalıyor. `PreparedParameterDependent` ise yalnızca değer placeholder'ı var diye üretilmiyor; **scope drift veya long_data** için ortak etiket (`prepared_enforce.rs:162–167`). Üretici aramasında bu runtime üretim noktası ve contract enum tanımı bulunuyor (`10-golden-and-reason-search.txt`).

`axis-contract/src/effects.rs:101` enum varyantı; `:210–229` Block severity unknown için decision floor Block. `policy_bridge.rs:220` çevresinde policy sonucu ile floor karşılaştırılır; sealed gate de `:314` ile deny'a sıkılaştırır. Probe'da `SELECT ?` için long_data eklendiğinde `PreparedParameterDependent/Block`, `mysql_effects_unknown`, drift=false elde edildi. UPDATE/INSERT normal durumda baseline write rule nedeniyle zaten Block; drift/long_data eklendiğinde unknown da Block olur, görünen reason_code yine `write_blocked_at_execute` kalabilir. Dolayısıyla yalnızca reason_code okuyarak bu unknown'ın bulunmadığı sonucuna varılamaz.

Ham dayanak: `02-source-numbered.txt`, `07-probe-current-build.txt`, `10-golden-and-reason-search.txt`, `11-probe-index.txt`.

## 5. F-M02 — aynen alıntı ve bugünkü ölçüm

`docs/technical/phase6/PHASE6_1_INVENTORY.md:395` satırı, aynen:

| F-M02 | `crates/protocol-mysql/src/tap.rs:2366` (atamalar :2188/:2191) | Auth tamam, pending_queue boş, continuation değil; payload `0x18 + stmt_id(4 LE) + param_id(2 LE) + data` → StmtSendLongData → yeterli boy/kota (veya unknown ID) → true → M02. Policy evaluator yok; Execute henüz gelmeden client data upstream'de. Statik akış; bu özel vektör çalıştırılmadı. | Yüksek (byte-gate); DB etki sonucu BELİRSİZ |

Bugün **ana bulgu hâlâ açık**, fakat envanterdeki unknown ID alt yolu artık aynı değil:

- `tap.rs:2608–2637`: yalnızca permitted PREPARE + registry entry ve kota uygunluğunda long_data buffer'a alınır ve forward edilir; unknown ID artık reddedilir.
- `prepared_registry.rs:194–225`: `mint_long_data` frame ve authorization kontrol eder; EXECUTE kararı istemez. `tap.rs:3114` bu permit'i tüketilecek envelope'a koyar.
- Mevcut `execution_evidence.rs:82–219` testi SYNTHETIC TCP mock upstream kullanır. PREPARE `SELECT 1`; mock PREPARE_OK param_count=1 döner; sonra `0x18 + id42 + param0 + x`, CLOSE ve QUIT gönderilir, **EXECUTE gönderilmez**. Upstream alınan frame sayısı 5; sınıflar Handshake=1, Execution=1 (PREPARE), LongData=1, Lifecycle=2; sequence ve byte/hash eşitliği assertion'ları geçti. Ham sonuç `06-wire-long-data.txt`, exit 0; `wire-*/wire-frames.json`, `audit.wal`, `epochs.log` korundu. Testin parametrik metadata'sı mock'tur; gerçek MySQL kabul/DB etki sonucu olarak sunulmaz.
- Unknown ID / unapproved PREPARE / yanlış command / silinmiş ID mint reddi mevcut unit testinde ölçüldü: `08-focused-tests.txt` içindeki `LONG_DATA_AUTHORITY ...` satırı; permitted PREPARE permit üretebiliyor. Bu kısmın daraltılmış olması “EXECUTE öncesi client data upstream'de” kısmını kapatmıyor.

Wire testi SQL yürütme veya zarar kanıtlamaz; **EXECUTE yetkili kararı öncesi long-data byte geçişini** kanıtlar. Ayrı probe'da long_data içeren entry'nin EXECUTE kararı Block olur; önceki upstream byte'ları geri alabilecek bir yol değildir (`prepared_enforce.rs:162`).

## 6. Faz G prepared-INSERT PREPARE BLOCK sürtünmesi

**Evet, baseline policy altında sürüyor.** `policies/mysql_baseline_v1.json:115–118`: `mysql.prepare` + write → Block / `write_blocked_at_prepare`. `phase_g_compat.rs:565–605` içindeki mevcut Go interpolate/PREPARE unit testi yeniden çalıştırıldı (`08-focused-tests.txt`, exit 0): `G RAW go interpolate=OFF (PREPARE binary) => PREPARE BLOCK ...`. İstenen `INSERT INTO t VALUES (?, ?)` de probe'da aynı kararı üretti (`07-probe-current-build.txt`). Bu baseline ölçümüdür; her özel policy'nin mutlaka aynı davranacağı iddia edilmez. Gerçek Go/JDBC driver veya MySQL lab koşumu yapılmadı.

## Öneri bölümü — durma koşuluyla sınırlandırıldı

Ayrı PrepareOnly permit ile bugünkü sınıflandırma arasında sözleşme farkı var. Gözlenen bağlı yüzeyler `execution_gate.rs:32`, `tap.rs:3025–3116`, `upstream_channel.rs:261–265`, `prepared_registry.rs:197` ve `axis-policy/src/gate.rs:259` içindedir. Bu liste bir değiştirme talimatı değil, durma kararının dayanağıdır. Yetkili EXECUTE kararı zaten yeniden hesaplanıyor; PREPARE henüz ayrı bir yetki kategorisi değil. 6.3B kapsamı için önce bu model farkı karara bağlanmalı; bu rapor tasarım/commit planı önermiyor.

**effects.rs:** İki istenen DML için placeholder'ı opak sayan veya PreparedParameterDependent üreten bir davranış yok; sırf value `?` desteği için effects.rs değişikliği gerektiğine kanıt bulunmadı. Long-data/drift etiketlerinin ayrıştırılması farklı bir kapsam kararıdır; bu rapor çözüm önermiyor.

**Golden:** Mevcut MySQL golden harness'ı `golden_decision_corpus.rs:50–53` içinde `0x03` ve `decide_com_query` kullanıyor; prepared davranışını doğrudan pinlemiyor (`10-golden-and-reason-search.txt`). Bu keşif golden değişimini gerektirmiyor; ileride shared effects/policy değişirse etkisi ayrıca ölçülmeli. Mevcut Faz G prepared BLOCK beklentileri ise açıkça pinli; PrepareOnly ile davranış değişimi o beklentiler için kapsam kararı gerektirir. Bu aşamada golden, fixture ve test beklentisi değiştirilmedi.

## Kanıt sınırı ve teslim doğrulaması

Bütün ham kanıtlar bu raporun yanındaki `evidence-6.3a/` altında. `02-source-numbered.txt` ve `03-tap-inventory.txt` taban kodunun dosya:satır çıktılarıdır; aralıklar referans kolaylığı içindir. Ölçüm kaynağı yalnızca evidence kapsamındadır ve workspace/test target'ına eklenmemiştir. İlk başarısız derleme ve baseline kayıtları korunmuştur. SHA-256 listesi `SHA256SUMS`; git kapsam kontrolü `12-scope-check.txt`. Commit yalnızca bu rapor ve evidence dosyalarından oluşur; author/committer Selman Vural <vuralselman00@gmail.com>.

`13-diff-check.txt`: tüm staged ham çıktılarda trailing whitespace/EOF blank line uyarıları var (exit 2); kanıtın byte içeriği korunarak bırakıldı. Rapor için ayrı diff-check exit 0.
