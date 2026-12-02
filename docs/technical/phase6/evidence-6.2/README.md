# Faz 6.2 durdurma kanıtları

Bu dizin tamamlanmış execution gate kanıtı değildir. `PHASE6_2_REPORT.md`
karar 10'daki kalıcılık çelişkisini, durdurulan aşamaları ve baseline sonuçlarını
anlatır. `preflight-probe.txt` gerçek TCP + relay + signed WAL kullanır;
upstream sentetiktir, gerçek MySQL değildir. Kalıcı özel anahtar içermez.

## Probe'u yeniden çalıştırma

Repo kökünde, mevcut test dosyasının üzerine yazmadan:

```sh
test ! -e tests/phase6_2_preflight_probe.rs &&
  cp docs/technical/phase6/evidence-6.2/preflight_probe.rs.txt tests/phase6_2_preflight_probe.rs
cargo test --locked --test phase6_2_preflight_probe -- --nocapture --test-threads=1
rm tests/phase6_2_preflight_probe.rs
```

`AXIS_PREFLIGHT_ARTIFACTS` verilmezse imzalı WAL kopyaları repo'ya yazılmaz;
verilirse önceden oluşturulmuş, ayrı bir geçici çıktı dizini seçilmelidir.
Test geçici anahtar/dosya dizinini kendisi oluşturur. Dosya izin hatası gerçekten
oluşmazsa (örneğin root olarak çalıştırılırsa) assertion başarısız olur.

`test-counts.json` ham test sonuçlarının özetidir. Parent probe'un üç testinden
biri aynı test executable'ını bir child süreçte tek test için yeniden başlatır;
çıktıdaki child sonucu bağımsız dördüncü senaryo diye sayılmaz.
`source-checks.txt`, geçici test kaldırıldıktan sonra kaynak farklarının boş
olduğunu kaydeder. `invariance-before-after.txt` corpus ve PG kimliklerini içerir.

`before-failure.wal`, `after-session.wal` ve `audit.wal` byte düzeyinde aynıdır;
`audit.epochs.log` ilgili imza epoch kaydıdır. Bunlar yalnız başarılı başlangıç
handshake gözlemlerini içerir. Audit arızasından sonra forward edilen sorgu ve
onu kapsayan imzalı boşluk bulunmaz; bu eksiklik durdurma kanıtının konusudur.
