# AXIS — Faz 8B-0: DURMA RAPORU

Tarih: 2026-12-06 (Europe/Istanbul). Uygulama tamamlanmadı. Tasarım ilkesi 5'teki
“Policy JSON'unu değiştirmek gerekirse DUR ve raporla” koşulunda duruldu.
Kapı, izin/RED listesi, sürüm bump'ı ve commit oluşturulmadı; push/PR yapılmadı.

## Taban ve çalışma alanı

İlk verilen `/home/vl3/Masaüstü/AXIS-main` bir Git deposu değil.
Gerçek depo `/home/vl3/Masaüstü/AXİS.OSS/release-work/AXIS-public`.
`git fetch origin` exit 0. `git merge-base --is-ancestor 6e23cb1 origin/main`
exit 0. Taban `1a1af1c` (PR #5 merge), başlangıç çalışma ağacı temiz.
Dal `faz8/pg-function-gate`, `origin/main` üzerinden oluşturuldu.

## Kök neden ve mevcut karar semantiği

- `src/gate/classifier.rs:1492–1513`: `node.nodes()` ile fonksiyon taraması;
  `set_config` dışındaki çağrılar yalnız genel sinyal üretir.
- `src/gate/classifier.rs:359–362`: `function_call` risk sinyali eklenir.
- `crates/axis-policy/src/evaluator.rs:402–403`: belirtilen iki reason code,
  `risk_level_for_context` içinde HIGH risk sınıflamasında kullanılır.
  Bunlar BLOCK veya REQUIRE_APPROVAL kararı veren dallar değildir.
- Aynı dosya `:519–522`: bu kodlar yalnız açıklama metnine eşlenir.
- Aynı dosya `:166–189`: eşleşen policy kuralının `decision` ve `reason_code`
  alanları aynen kullanılır. `:193–199`: READ varsayılanı `read_allowed` /
  `default.allow_read`; aktif baseline `policies/prod_safety_baseline_v1.json:8`
  READ için ALLOW tanımlar.
- `:86–114`: classifier override yalnız `select_into` ve `cte_write` içindir.
  `src/policy/evaluator.rs` uyumluluk adaptörü de yeni karar eşlemesi yapmaz.
- Aktif policy JSON'larında iki function reason code'u ve bunlara bağlı
  fonksiyon kuralları yoktur (rg exit 1, ham kanıtta).

Dolayısıyla “mevcut reason code → mevcut karar” öncülü sağlanmıyor. Bu adlar
kararı belirlemiyor; önceden belirlenen karara açıklama/risk ekliyor.
Classifier'dan bu adlarla sinyal üretmek de kapıyı kapatmıyor.
İstenen RED → BLOCK ve opak → REQUIRE_APPROVAL eşlemesini gerçek policy yoluyla
sağlamak için baseline'a yeni kurallar gerekir. Bu policy JSON bundle hash'ini
ve dolayısıyla effective policy identity'yi değiştirir. Alternatif evaluator
hard-code'u yeni karar mantığı ve kapsam dışı dosya değişikliği olur.
`cte_write`, DDL veya başka ilgisiz bir sinyal taklit edilmedi.

## Gerçek analyze_sql + PolicyEvaluator kanıtı

`evidence-8b0/stop-probe.rs.txt`, mevcut PG CTE testinin gerçek active-policy
harness'inden türetilen geçici entegrasyon probe kaynağıdır. Geçici
`tests/phase8b0_stop_probe.rs` çalıştırıldı ve kaldırıldı. SQL backend'de
çalıştırılmadı; bu sınıflandırıcı + evaluator kanıtıdır.

| SQL | Girdi | Karar / reason / kural |
|---|---|---|
| `SELECT pg_catalog.pg_read_file('/tmp/probe')` | gerçek analiz | ALLOW / read_allowed / default.allow_read |
| Aynı SQL | analize ek `function_call_requires_approval` sinyali | ALLOW / read_allowed / default.allow_read |
| Aynı SQL | analize ek `unsafe_function_call` sinyali | ALLOW / read_allowed / default.allow_read |
| `SELECT purge_accounts()` | gerçek analiz | ALLOW / read_allowed / default.allow_read |
| Aynı SQL | analize ek `function_call_requires_approval` sinyali | ALLOW / read_allowed / default.allow_read |
| Aynı SQL | analize ek `unsafe_function_call` sinyali | ALLOW / read_allowed / default.allow_read |

Ek sinyalli satırlar sentetik kontrol olarak açıkça işaretlidir; classifier'ın
bunları bugün ürettiği iddia edilmiyor. Ham çıktı `stop-probe-raw.txt`, makine
özeti `stop-probe-summary.json`. Komut:
`cargo test --test phase8b0_stop_probe -- --nocapture`, exit 0;
`1 passed; 0 failed; 0 ignored`. Bu bir kapı regresyon testi başarısı değildir.
Geçici harness'te dört unused-import uyarısı ham çıktıda korunmuştur.

## Sürüm, kimlik ve korunan dosyalar

Hiçbir üretim, policy, sürüm, fixture veya kalıcı test dosyası değiştirilmedi.
PG invariant `/2` olarak kaldı; ortak/MySQL/PG_IR sabitleri değişmedi.
Gerçek aktif bundle `a2bd758db07a6a35f539a0db6d83aa0e7b9b0b07dbeeae8c5bb606b8b676e3c8`;
probe effective PG id `66d3d7fd9b5ae0b462f8b9fb1c268df47a94c4b9de220d9359a1cdc73e3ca20a`.
Yeni identity hesaplanmadı; yeni uygulama/sürüm yok.
Policy ve tüm tests/fixtures dosyalarının SHA-256 manifesti
`protected-hashes.json`; sonraki karşılaştırma `protected-verification.json`:
`all_byte_hashes_equal=true`, `changed_files=[]`.
PG golden kanonik stdout hash'i yeniden üretilmedi; istenen
`f3002a84d4258f0e466149a9bae9c902aa8d08c7aaa7256eacaffc9b41ee05b9`
için yeni doğrulama iddiası yok. Fixture baytlarının değişmediği doğrulandı.

## FINDING ve NOT VERIFIED

FINDING: iki reason code'un mevcut olması karar kapısının mevcut olduğu anlamına
gelmiyor; opak/dosya okuma çağrısı aktif baseline ile halen ALLOW.

Durma koşulu nedeniyle aşağıdakiler çalışılmadı / NOT VERIFIED:
izin listesi trafik çıkarımı ve ad bazlı gerekçeler; RED listesi eklemeleri;
sequence ve ORM karar tablosu; canlı PG 18 gölgelemesi ve public CREATE yetkisi;
tüm konum vaka matrisi; Bind; negatif kontrol; DO/plpgsql doğrulaması;
trigger/DEFAULT/RULE/view araştırması; postgres-drivers; cargo test --workspace;
fmt ve CI clippy. Workspace koşumu yapılmadı, ilk workspace exit kodu yok.
Gölgeleme veya sequence konusunda nihai karar verilmedi.

## Selman'ın karar vermesi gereken engel

Baseline policy JSON'una, açık tehlikeli fonksiyonları BLOCK ve izin listesi dışı
opak çağrıları REQUIRE_APPROVAL yapacak, mevcut genel READ varsayılanından önce
çalışan kurallar eklenmesine ve bundle hash'inin değişmesine izin gerekiyor.
Bu izin olmadan istenen karar semantiği mevcut yetkili yolda kurulamıyor.
Alternatif evaluator değişikliği seçilecekse kapsam ve karar semantiği açıkça
revize edilmeli. İlk kapı commit'i tamamlanamadığı için istenen iki commit
oluşturulmadı; rapor/kanıt çalışma ağacında incelemeye bırakıldı.
