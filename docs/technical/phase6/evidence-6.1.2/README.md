# Faz 6.1.2 kanıtları

`PHASE6_1_2_ENGINE_SAFETY.md` kapsam/sınırları açıklar. `.txt` dosyaları ham
çıktıdır; tarih, UUID ve geçici dizin isimleri tekrarlar arasında değişir.
`test-counts.json`, `corpus-comparison.tsv`, `corpus-summary.json` ve
`golden-wire.json` ham loglardan `python3 .../summarize.py` ile türetilir.
Özel imzalama anahtarı saklanmaz.

## Lab

Önce standart `scripts/testing/post-format-test-lab.sh up` ve
`scripts/testing/catalog-test-lab.sh up` denendi; bridge veth hataları
`lab-up.txt` / `catalog-up.txt` içindedir. Bu host'ta aynı MySQL 8.4.11 imajı
host-network ve tmpfs ile çalıştırıldı (3307, 3311, 3312).
`host-lab.sh` bu fallback'in tekrar kurulumudur; aynı container isimleri önceden
bulunmamalı, portlar boş olmalıdır. Testler yalnız disposable sentetik veriye yönelir.
`host-lab.txt` ilk kurulum container kimlikleri; `mysql-environment.txt` başarılı
sonraki sürüm/fixture/network doğrulamasıdır. İlk readiness komutuna
`--get-server-public-key` eklenmesi gerekti; TCP auth sonrasında doğrulandı.

## Komutlar

Repo kökünde, PyMySQL 1.1.2 bulunan venv PATH'e eklenerek:

```sh
cargo test --workspace --locked
cargo clippy --workspace --locked -- -D warnings
cargo fmt --all --check
cargo deny check
AXIS_E2E=1 AXIS_PHASE5A_MYSQL_PORT=3311 AXIS_PHASE5A1_MYSQL_PORT=3311 AXIS_PHASE5A2_MYSQL_PORT=3312 \
  cargo test --locked -p protocol-mysql --features test-support --tests --no-fail-fast -- --include-ignored --test-threads=1
AXIS_PHASE5A2_MYSQL_PORT=3312 cargo test --locked -p protocol-mysql --test phase5a2_catalog phase612_live_flag_corpus_comparison -- --ignored --nocapture --test-threads=1
cargo test --locked --test mysql_engine_safety_startup -- --include-ignored --nocapture --test-threads=1
AXIS_PHASE5B3_EVIDENCE_DIR=<yeni-ve-henüz-olmayan-geçici-dizin> AXIS_E2E=1 \
  cargo test --locked --test mysql_evidence_transport -- --include-ignored --nocapture --test-threads=1
cargo run --locked --quiet --bin axis-generate-golden-pg
cargo run --locked --quiet --bin axis-audit-verify -- \
  --epochs docs/technical/phase6/evidence-6.1.2/signed-optout.epochs.log \
  docs/technical/phase6/evidence-6.1.2/signed-optout.wal
```

`binary_baseline_probe.py` yalnız değişiklik **öncesindeki** main `3968c4d`
binary build'iyle çalıştırıldı; güncel binary'nin varsayılanı eksik credential
ile başlamaz. Probe çıktısı `binary-before.txt` içindedir.
`capture_optout.py` güncel binary'den gerçek startup opt-out kaydı üretir;
`optout-startup.txt` ve `optout-verify.txt` bu çalıştırmanın çıktısıdır.

`pg-before.jsonl` / `pg-after.jsonl` byte karşılaştırması yapıldı. PG fixture'ın
main ve çalışma ağacındaki satır byte'ları ayrıca karşılaştırıldı.
Önceki/sonraki hash ve policy identity dosyaları bu sonucu kaydeder.
`mysql84-matrix-initial.txt` tam matrisin **başarılı** çalıştırmasıdır;
sonrasında eklenen golden wire karşılaştırması `corpus-after.txt` içinde ayrıca geçti.
Başarısız ilk workspace/transport denemeleri gizlenmeden ayrı dosyalarda saklandı.

Geçici MySQL lab container'ları kanıtlar toplandıktan sonra kaldırıldı.
