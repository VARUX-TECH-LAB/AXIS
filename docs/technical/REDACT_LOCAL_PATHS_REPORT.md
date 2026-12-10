# Yerel yol temizliği raporu

Tarih: 2026-12-10 (Europe/Istanbul). Dal: `chore/redact-local-paths`.
Depo: `~/Masaüstü/AXİS.OSS/release-work/AXIS-public` (Türkçe büyük İ).
Taban: `main`, `f5d2ada821930541935621508e21ed5d9f31f14a`. Başlangıç çalışma ağacı temizdi. Push yapılmadı.

## A. Salt okunur envanter

Envanter ve sınıflandırma, depo içeriği değiştirilmeden tamamlandı. Desen aşağıda shell bitiştirmesiyle yazılır; grep aynı yerel yol desenini arar:
```sh
git grep -l -I "/home/"'vl3'
git grep -n -I "vl3"
git grep -c -a "/home/"'vl3'
```

| Alt klasör | Yol içeren dosya | Yol eşleşen satır | Yol geçişi | vl3 içeren dosya | vl3 eşleşen satır | vl3 geçişi | DÜZ | Korunan |
|---|---:|---:|---:|---:|---:|---:|---:|---:|
| docs/technical/evidence-mysql-parse-state | 0 | 0 | 0 | 27 | 36 | 36 | 0 | 0 |
| docs/technical/evidence-scoped-update | 27 | 90 | 96 | 27 | 90 | 96 | 26 | 1 |
| docs/technical/phase6 | 265 | 1436 | 2211 | 265 | 1436 | 2211 | 34 | 231 |
| docs/technical/phase7 | 25 | 127 | 129 | 26 | 128 | 130 | 24 | 1 |
| docs/technical/phase8 | 168 | 533 | 535 | 176 | 541 | 543 | 130 | 38 |
| **Toplam** | 485 | 2186 | 2971 | 521 | 2231 | 3016 | 214 | 271 |

485 dosya: beklenen 465–505 aralığında. `git grep -l -a` ve `git grep -l -I` dosya kümeleri aynı; İKİLİ sınıfında ek dosya **0**. Satır sayıları grep eşleşen satırlarını, geçiş sayıları aynı satırdaki tekrarları da sayar.

## B. Temizleme yöntemi ve kapsamı

DÜZ listesi 214 dosyadır; buna C bölümündeki açık manifest istisnasıyla serbest bırakılan 3 metin dahildir. Diğer 271 dosya korunur. Python/shell kaynak betikleri, hash/imza kapsamına girmese bile sert kod-koruma kuralı gereği KAPSAMLI/korunan listesine alınmıştır; bu 6 dosya için manifest varmış gibi bir iddia yoktur.

Python `read_bytes` / `write_bytes` ile yalnız izin verilen alt dizeler değiştirilir. Repo kökü ve AXIS-* worktree kökleri `<repo>` olur, kalan ev dizini öneki `~` olur. JSON Unicode kaçışlı ve Python byte-repr biçimindeki aynı repo kökü de kendi bayt yazımıyla tanınır. Yeniden kodlama, JSON serileştirmesi, satır sonu veya boşluk normalleştirmesi yapılmaz. Her dosyada ana dal baytlarına yalnız bu dönüşüm uygulanarak sonuçla tam bayt eşitliği doğrulanır. `vl3@host` prompt eşleşmesi yoktur; kullanıcı, hostname, tenant ve diğer yol dışı `vl3` geçişleri değiştirilmez.

Raporda eski kişisel yolu tekrar üretmemek için örnek diff içindeki başlangıç `/` baytı `\x2f` olarak gösterilir; bu yalnız rapor gösterimidir. Envanter dosya adları ve kalan grep sayıları gerçek dosyalara aittir.

Dönüşüm sayıları: repo kökü 736, kalan ev öneki 55, prompt 0.

İlk tek dosya denemesi: `docs/technical/evidence-scoped-update/activation-policies-final.log`. Bayt doğrulaması geçti; devamında aynı dönüşüm diğer DÜZ dosyalara uygulandı.
```text
 docs/technical/evidence-scoped-update/activation-policies-final.log | 2 +-
 1 file changed, 1 insertion(+), 1 deletion(-)
```
```diff
diff --git a/docs/technical/evidence-scoped-update/activation-policies-final.log b/docs/technical/evidence-scoped-update/activation-policies-final.log
index 5879018..6f25ac5 100644
--- a/docs/technical/evidence-scoped-update/activation-policies-final.log
+++ b/docs/technical/evidence-scoped-update/activation-policies-final.log
@@ -1,4 +1,4 @@
-   Compiling varux-db-guard v0.1.0 (\x2fhome/vl3/Masaüstü/AXİS.OSS/release-work/AXIS-public)
+   Compiling varux-db-guard v0.1.0 (<repo>)
     Finished `dev` profile [unoptimized + debuginfo] target(s) in 3.38s
      Running `target/debug/axis-phase1-policy-report`
 [
```

### DÜZ dosyaların tam listesi

- `docs/technical/evidence-scoped-update/activation-policies-final.log`
- `docs/technical/evidence-scoped-update/activation-policies.log`
- `docs/technical/evidence-scoped-update/e-build.log`
- `docs/technical/evidence-scoped-update/e-clippy-all-targets-final.json`
- `docs/technical/evidence-scoped-update/e-clippy-all-targets-final.log`
- `docs/technical/evidence-scoped-update/e-clippy-all-targets.log`
- `docs/technical/evidence-scoped-update/e-clippy-ci-final.json`
- `docs/technical/evidence-scoped-update/e-clippy-ci-final.log`
- `docs/technical/evidence-scoped-update/e-clippy-ci.log`
- `docs/technical/evidence-scoped-update/e-drivers.json`
- `docs/technical/evidence-scoped-update/e-pg-controls-final.log`
- `docs/technical/evidence-scoped-update/e-provenance.json`
- `docs/technical/evidence-scoped-update/e-workspace-final.json`
- `docs/technical/evidence-scoped-update/e-workspace-final.log`
- `docs/technical/evidence-scoped-update/e-workspace-first.log`
- `docs/technical/evidence-scoped-update/environment.json`
- `docs/technical/evidence-scoped-update/golden-after-final.log`
- `docs/technical/evidence-scoped-update/golden-after.log`
- `docs/technical/evidence-scoped-update/golden-before.log`
- `docs/technical/evidence-scoped-update/manifest-tests.log`
- `docs/technical/evidence-scoped-update/postrebase-activation.json`
- `docs/technical/evidence-scoped-update/postrebase-activation.log`
- `docs/technical/evidence-scoped-update/postrebase-golden.json`
- `docs/technical/evidence-scoped-update/postrebase-golden.log`
- `docs/technical/evidence-scoped-update/postrebase-lib.json`
- `docs/technical/evidence-scoped-update/postrebase-lib.log`
- `docs/technical/phase6/evidence-6.1.1/clippy.txt`
- `docs/technical/phase6/evidence-6.1.1/deny.txt`
- `docs/technical/phase6/evidence-6.1.1/mysql84-initial.txt`
- `docs/technical/phase6/evidence-6.1.1/mysql84.txt`
- `docs/technical/phase6/evidence-6.1.1/pg-before-test.txt`
- `docs/technical/phase6/evidence-6.1.1/unit.txt`
- `docs/technical/phase6/evidence-6.1.1/workspace-test-initial.txt`
- `docs/technical/phase6/evidence-6.1.1/workspace-test.txt`
- `docs/technical/phase6/evidence-6.2a/clippy-core-all-targets.txt`
- `docs/technical/phase6/evidence-6.2a/clippy.txt`
- `docs/technical/phase6/evidence-6.2a/deny.txt`
- `docs/technical/phase6/evidence-6.2a/identity-after.txt`
- `docs/technical/phase6/evidence-6.2a/identity-before.txt`
- `docs/technical/phase6/evidence-6.2a/scope-checks.txt`
- `docs/technical/phase6/evidence-6.2a/trybuild-rust195-initial.txt`
- `docs/technical/phase6/evidence-6.2a/workspace-test-initial.txt`
- `docs/technical/phase6/evidence-6.2a/workspace-test.txt`
- `docs/technical/phase6/evidence-6.2b/check-initial.txt`
- `docs/technical/phase6/evidence-6.2b/clippy-initial.txt`
- `docs/technical/phase6/evidence-6.2b/instructions.txt`
- `docs/technical/phase6/evidence-6.2b/trybuild-generate.txt`
- `docs/technical/phase6/evidence-6.2b/trybuild-negative-control.txt`
- `docs/technical/phase6/evidence-6.2b/trybuild-portable-generate.txt`
- `docs/technical/phase6/evidence-6.2b/trybuild-rust195-initial.txt`
- `docs/technical/phase6/evidence-6.2b/trybuild-rust195.txt`
- `docs/technical/phase6/evidence-6.2b/workspace-baseline-ready.txt`
- `docs/technical/phase6/evidence-6.2b/workspace-baseline.txt`
- `docs/technical/phase6/evidence-6.2b/workspace-final-initial.txt`
- `docs/technical/phase6/evidence-6.2b/workspace-final.txt`
- `docs/technical/phase6/evidence-6.3b/01-workspace-baseline.txt`
- `docs/technical/phase6/evidence-6.3b/03-clippy.txt`
- `docs/technical/phase6/evidence-6.3b/04-workspace-final.txt`
- `docs/technical/phase6/evidence/05-test-mysql-observer.txt`
- `docs/technical/phase6/evidence/06-test-pg-pipeline.txt`
- `docs/technical/phase7/evidence-7a/01_test_first_run_no_venv.txt`
- `docs/technical/phase7/evidence-7a/02_test_workspace_venv.txt`
- `docs/technical/phase7/evidence-7a/11_probe_client_output.txt`
- `docs/technical/phase7/evidence-7b/02_test_workspace.txt`
- `docs/technical/phase7/evidence-7c/7c1-fixed-wal.txt`
- `docs/technical/phase7/evidence-7c/7c1-historical.txt`
- `docs/technical/phase7/evidence-7c/7c1-workspace-initial.txt`
- `docs/technical/phase7/evidence-7c/7c1-workspace.txt`
- `docs/technical/phase7/evidence-7c/7c2-byte-conservation.txt`
- `docs/technical/phase7/evidence-7c/7c2-clippy.txt`
- `docs/technical/phase7/evidence-7c/7c2-historical.txt`
- `docs/technical/phase7/evidence-7c/7c2-workspace.txt`
- `docs/technical/phase7/evidence-7c/7c3-clippy-initial.txt`
- `docs/technical/phase7/evidence-7c/7c3-clippy.txt`
- `docs/technical/phase7/evidence-7c/7c3-historical.txt`
- `docs/technical/phase7/evidence-7c/7c3-workspace.txt`
- `docs/technical/phase7/evidence-7c/7c4-build-bins.txt`
- `docs/technical/phase7/evidence-7c/7c4-clippy.txt`
- `docs/technical/phase7/evidence-7c/7c4-historical.txt`
- `docs/technical/phase7/evidence-7c/7c4-workspace.txt`
- `docs/technical/phase7/evidence-7c/final-gates-summary.txt`
- `docs/technical/phase7/evidence-7c/live-probe.txt`
- `docs/technical/phase7/evidence-7c/mysql-reveal-run/verify.txt`
- `docs/technical/phase7/evidence-7c/mysql-run/verify.txt`
- `docs/technical/phase8/evidence-8b0/after-and-inventory.txt`
- `docs/technical/phase8/evidence-8b0/after-probe-fixed.txt`
- `docs/technical/phase8/evidence-8b0/after-probe.txt`
- `docs/technical/phase8/evidence-8b0/before-and-inventory.txt`
- `docs/technical/phase8/evidence-8b0/clippy.txt`
- `docs/technical/phase8/evidence-8b0/drivers-build.txt`
- `docs/technical/phase8/evidence-8b0/gate-final.txt`
- `docs/technical/phase8/evidence-8b0/gate-positive.txt`
- `docs/technical/phase8/evidence-8b0/gate-restored.txt`
- `docs/technical/phase8/evidence-8b0/golden-after-complete.txt`
- `docs/technical/phase8/evidence-8b0/golden-after-final.txt`
- `docs/technical/phase8/evidence-8b0/golden-after.txt`
- `docs/technical/phase8/evidence-8b0/golden-before.txt`
- `docs/technical/phase8/evidence-8b0/golden-mysql.txt`
- `docs/technical/phase8/evidence-8b0/identity.txt`
- `docs/technical/phase8/evidence-8b0/inventory-cargo.txt`
- `docs/technical/phase8/evidence-8b0/inventory-compile.txt`
- `docs/technical/phase8/evidence-8b0/negative-gate.txt`
- `docs/technical/phase8/evidence-8b0/negative-wire.txt`
- `docs/technical/phase8/evidence-8b0/stop-probe-raw.txt`
- `docs/technical/phase8/evidence-8b0/workspace-02.txt`
- `docs/technical/phase8/evidence-8b1a/build-bins.txt`
- `docs/technical/phase8/evidence-8b1a/clippy.txt`
- `docs/technical/phase8/evidence-8b1a/golden-after-raw.txt`
- `docs/technical/phase8/evidence-8b1a/golden-before-raw.txt`
- `docs/technical/phase8/evidence-8b1a/identity-before.txt`
- `docs/technical/phase8/evidence-8b1a/negative-control-A-delete-write.txt`
- `docs/technical/phase8/evidence-8b1a/shadow-final.txt`
- `docs/technical/phase8/evidence-8b1a/shadow-run-1.txt`
- `docs/technical/phase8/evidence-8b1a/shadow-run-2.txt`
- `docs/technical/phase8/evidence-8b1a/workspace-test-run-1.txt`
- `docs/technical/phase8/evidence-8b1a/workspace-test-run-2.txt`
- `docs/technical/phase8/evidence-8b1b/golden-after-raw.txt`
- `docs/technical/phase8/evidence-8b1b/golden-before-raw.txt`
- `docs/technical/phase8/evidence-8b1b/identity-after.txt`
- `docs/technical/phase8/evidence-8b1b/workspace-test-run-1.txt`
- `docs/technical/phase8/evidence-8b1b/workspace-test-run-2.txt`
- `docs/technical/phase8/evidence-8b1c/ci-13-10/audit-raw.txt`
- `docs/technical/phase8/evidence-8b1c/ci-13-10/build-raw.txt`
- `docs/technical/phase8/evidence-8b1c/ci-13-10/clippy-final-raw.txt`
- `docs/technical/phase8/evidence-8b1c/ci-13-10/deny-raw.txt`
- `docs/technical/phase8/evidence-8b1c/ci-13-10/drivers-raw.txt`
- `docs/technical/phase8/evidence-8b1c/ci-13-10/workspace-raw.txt`
- `docs/technical/phase8/evidence-8b1c/ci-13-11/clippy-raw.txt`
- `docs/technical/phase8/evidence-8b1c/ci-13-11/drivers-raw.txt`
- `docs/technical/phase8/evidence-8b1c/ci-13-11/test-061-1311-harness-live-raw.txt`
- `docs/technical/phase8/evidence-8b1c/ci-13-11/workspace-first-run-system-python-raw.txt`
- `docs/technical/phase8/evidence-8b1c/ci-13-11/workspace-raw.txt`
- `docs/technical/phase8/evidence-8b1c/clippy-035-ci-exact-raw.txt`
- `docs/technical/phase8/evidence-8b1c/clippy-036-ci-exact-fixed-raw.txt`
- `docs/technical/phase8/evidence-8b1c/clippy-037-ci-exact-final-raw.txt`
- `docs/technical/phase8/evidence-8b1c/clippy-038-ci-exact-stop-raw.txt`
- `docs/technical/phase8/evidence-8b1c/clippy-039-ci-exact-raw.txt`
- `docs/technical/phase8/evidence-8b1c/clippy-040-ci-exact-final-raw.txt`
- `docs/technical/phase8/evidence-8b1c/clippy-041-ci-exact-close-raw.txt`
- `docs/technical/phase8/evidence-8b1c/clippy-final-raw.txt`
- `docs/technical/phase8/evidence-8b1c/clippy-final-retry-raw.txt`
- `docs/technical/phase8/evidence-8b1c/clippy-production-libraries-raw.txt`
- `docs/technical/phase8/evidence-8b1c/clippy-raw.txt`
- `docs/technical/phase8/evidence-8b1c/test-001-workspace-raw.txt`
- `docs/technical/phase8/evidence-8b1c/test-002-a-red-raw.txt`
- `docs/technical/phase8/evidence-8b1c/test-003-a-green-raw.txt`
- `docs/technical/phase8/evidence-8b1c/test-004-a-unit-raw.txt`
- `docs/technical/phase8/evidence-8b1c/test-005-negative-a1-raw.txt`
- `docs/technical/phase8/evidence-8b1c/test-006-negative-a2-raw.txt`
- `docs/technical/phase8/evidence-8b1c/test-007-b-red-raw.txt`
- `docs/technical/phase8/evidence-8b1c/test-008-b-green-raw.txt`
- `docs/technical/phase8/evidence-8b1c/test-009-b-unit-raw.txt`
- `docs/technical/phase8/evidence-8b1c/test-010-b-unit-green-raw.txt`
- `docs/technical/phase8/evidence-8b1c/test-011-negative-b1-raw.txt`
- `docs/technical/phase8/evidence-8b1c/test-012-c-build-raw.txt`
- `docs/technical/phase8/evidence-8b1c/test-013-c-session-raw.txt`
- `docs/technical/phase8/evidence-8b1c/test-014-c-unit-raw.txt`
- `docs/technical/phase8/evidence-8b1c/test-015-d-preflight-legacy-raw.txt`
- `docs/technical/phase8/evidence-8b1c/test-016-d-preflight-ir-raw.txt`
- `docs/technical/phase8/evidence-8b1c/test-017-pg-golden-before-raw.txt`
- `docs/technical/phase8/evidence-8b1c/test-018-mysql-golden-before-raw.txt`
- `docs/technical/phase8/evidence-8b1c/test-019-d-build-raw.txt`
- `docs/technical/phase8/evidence-8b1c/test-020-d-build-green-raw.txt`
- `docs/technical/phase8/evidence-8b1c/test-021-d-opaque-raw.txt`
- `docs/technical/phase8/evidence-8b1c/test-022-d-bridge-raw.txt`
- `docs/technical/phase8/evidence-8b1c/test-023-d-bridge-green-raw.txt`
- `docs/technical/phase8/evidence-8b1c/test-024-e-build-raw.txt`
- `docs/technical/phase8/evidence-8b1c/test-025-e-startup-raw.txt`
- `docs/technical/phase8/evidence-8b1c/test-026-e-live-minimum-role-raw.txt`
- `docs/technical/phase8/evidence-8b1c/test-027-e-startup-green-raw.txt`
- `docs/technical/phase8/evidence-8b1c/test-028-e-live-green-raw.txt`
- `docs/technical/phase8/evidence-8b1c/test-029-final-harness-raw.txt`
- `docs/technical/phase8/evidence-8b1c/test-030-pg-golden-after-raw.txt`
- `docs/technical/phase8/evidence-8b1c/test-031-mysql-golden-after-raw.txt`
- `docs/technical/phase8/evidence-8b1c/test-032-catalog-down-full-corpus-raw.txt`
- `docs/technical/phase8/evidence-8b1c/test-033-negative-legacy-only-raw.txt`
- `docs/technical/phase8/evidence-8b1c/test-034-workspace-final-raw.txt`
- `docs/technical/phase8/evidence-8b1c/test-035-pg-golden-complete-fixture-raw.txt`
- `docs/technical/phase8/evidence-8b1c/test-039-http-fail-closed-raw.txt`
- `docs/technical/phase8/evidence-8b1c/test-040-http-fail-closed-fixture-fixed-raw.txt`
- `docs/technical/phase8/evidence-8b1c/test-042-pg-golden-frozen-fixture-raw.txt`
- `docs/technical/phase8/evidence-8b1c/test-043-mysql-golden-unchanged-raw.txt`
- `docs/technical/phase8/evidence-8b1c/test-045-workspace-stop-raw.txt`
- `docs/technical/phase8/evidence-8b1c/test-046-pg-golden-bridge-stop-raw.txt`
- `docs/technical/phase8/evidence-8b1c/test-047-mysql-golden-stop-raw.txt`
- `docs/technical/phase8/evidence-8b1c/test-052-pg-golden-before-g-raw.txt`
- `docs/technical/phase8/evidence-8b1c/test-054-execute-legacy-negative-raw.txt`
- `docs/technical/phase8/evidence-8b1c/test-056-identity-chain-raw.txt`
- `docs/technical/phase8/evidence-8b1c/test-057-workspace-final-raw.txt`
- `docs/technical/phase8/evidence-8b1c/test-059-workspace-close-raw.txt`
- `docs/technical/phase8/evidence-8b1c/test-060-both-golden-close-raw.txt`
- `docs/technical/phase8/evidence-8b2/clippy-all-targets-stage-d.txt`
- `docs/technical/phase8/evidence-8b2/clippy-all-targets.txt`
- `docs/technical/phase8/evidence-8b2/clippy-ci-exact.txt`
- `docs/technical/phase8/evidence-8b2/f02-clippy-ci.txt`
- `docs/technical/phase8/evidence-8b2/f03-clippy-all-targets.txt`
- `docs/technical/phase8/evidence-8b2/f04-workspace-test.txt`
- `docs/technical/phase8/evidence-8b2/f08-live-harness-raw.txt`
- `docs/technical/phase8/evidence-8b2/f09-workspace-test.txt`
- `docs/technical/phase8/evidence-8b2/golden-stage-d-raw.txt`
- `docs/technical/phase8/evidence-8b2/http-search-path-source-check.txt`
- `docs/technical/phase8/evidence-8b2/negative-controls/nc-b1-mint-ignores-allow.txt`
- `docs/technical/phase8/evidence-8b2/negative-controls/nc-b2-no-sequence-guard.txt`
- `docs/technical/phase8/evidence-8b2/negative-controls/nc-b3-no-phase-guard.txt`
- `docs/technical/phase8/evidence-8b2/negative-controls/nc-b4-stream-regains-asyncwrite.txt`
- `docs/technical/phase8/evidence-8b2/negative-controls/nc-b5-unbounded-bind.txt`
- `docs/technical/phase8/evidence-8b2/negative-controls/nc-c1-execute-gate-only-removed.txt`
- `docs/technical/phase8/evidence-8b2/negative-controls/nc-c1-execute-reevaluation-not-enforced.txt`
- `docs/technical/phase8/evidence-8b2/negative-controls/nc-c2-admitted-floor-dropped.txt`
- `docs/technical/phase8/evidence-8b2/negative-controls/nc-c3-portal-byte-binding-removed.txt`
- `docs/technical/phase8/evidence-8b2/negative-controls/nc-d1-stale-path-trusted.txt`
- `docs/technical/phase8/evidence-8b2/negative-controls/nc-d2-no-arm-on-bind.txt`
- `docs/technical/phase8/evidence-8b2/negative-controls/nc-d3-batch-hook-removed.txt`
- `docs/technical/phase8/evidence-8b2/trybuild.txt`

## C. Korunan dosyalar ve manifest istisnası

Aşağıdaki dosyalara dokunulmadı. Tüm SHA256SUMS girdileri en yakın mevcut göreli dosya yolu üzerinden çözüldü; başlangıçta toplam 741 girdi hash ile eşleşiyordu. Ayrıca tüm izlenen dosyalarda 64 haneli içerik SHA-256 referansları tarandı; testlerin `docs/technical` okumaları ve include_str/include_bytes kullanımları incelendi. `tests/pg_effects_shadow.rs:245` tarafından okunan `sql-source-candidates-complete.json` yol eşleşmesi içermediği için değişmedi. İmzalı/zincirli audit, WAL ve checkpoint içerikleri korunur; bu kayıtları içeren logların bütünü de ihtiyatlı biçimde korunur.

| Dosya | Sınıf / koruma nedeni |
|---|---|
| `docs/technical/evidence-scoped-update/regression-red.log` | KAPSAMLI / Dosya içinde imzalı/zincirli audit kayıtları (signature/previous_hash/event_hash alanları); tamamı korunur |
| `docs/technical/phase6/evidence-6.1.2/baseline-build.txt` | KAPSAMLI / SHA256SUMS: docs/technical/phase6/evidence-6.1.2/SHA256SUMS; İçerik SHA-256 referansı: docs/technical/phase6/evidence-6.1.2/SHA256SUMS |
| `docs/technical/phase6/evidence-6.1.2/binary-after.txt` | KAPSAMLI / SHA256SUMS: docs/technical/phase6/evidence-6.1.2/SHA256SUMS; İçerik SHA-256 referansı: docs/technical/phase6/evidence-6.1.2/SHA256SUMS |
| `docs/technical/phase6/evidence-6.1.2/clippy.txt` | KAPSAMLI / SHA256SUMS: docs/technical/phase6/evidence-6.1.2/SHA256SUMS; İçerik SHA-256 referansı: docs/technical/phase6/evidence-6.1.2/SHA256SUMS |
| `docs/technical/phase6/evidence-6.1.2/corpus-after.txt` | KAPSAMLI / SHA256SUMS: docs/technical/phase6/evidence-6.1.2/SHA256SUMS; İçerik SHA-256 referansı: docs/technical/phase6/evidence-6.1.2/SHA256SUMS |
| `docs/technical/phase6/evidence-6.1.2/corpus-before.txt` | KAPSAMLI / SHA256SUMS: docs/technical/phase6/evidence-6.1.2/SHA256SUMS; İçerik SHA-256 referansı: docs/technical/phase6/evidence-6.1.2/SHA256SUMS |
| `docs/technical/phase6/evidence-6.1.2/deny.txt` | KAPSAMLI / SHA256SUMS: docs/technical/phase6/evidence-6.1.2/SHA256SUMS; İçerik SHA-256 referansı: docs/technical/phase6/evidence-6.1.2/SHA256SUMS |
| `docs/technical/phase6/evidence-6.1.2/mysql-transport-initial.txt` | KAPSAMLI / SHA256SUMS: docs/technical/phase6/evidence-6.1.2/SHA256SUMS; İçerik SHA-256 referansı: docs/technical/phase6/evidence-6.1.2/SHA256SUMS |
| `docs/technical/phase6/evidence-6.1.2/mysql-transport.txt` | KAPSAMLI / Dosya içinde imzalı/zincirli audit kayıtları (signature/previous_hash/event_hash alanları); tamamı korunur; SHA256SUMS: docs/technical/phase6/evidence-6.1.2/SHA256SUMS; İçerik SHA-256 referansı: docs/technical/phase6/evidence-6.1.2/SHA256SUMS |
| `docs/technical/phase6/evidence-6.1.2/mysql84-matrix-initial.txt` | KAPSAMLI / SHA256SUMS: docs/technical/phase6/evidence-6.1.2/SHA256SUMS; İçerik SHA-256 referansı: docs/technical/phase6/evidence-6.1.2/SHA256SUMS |
| `docs/technical/phase6/evidence-6.1.2/startup-tests.txt` | KAPSAMLI / SHA256SUMS: docs/technical/phase6/evidence-6.1.2/SHA256SUMS; İçerik SHA-256 referansı: docs/technical/phase6/evidence-6.1.2/SHA256SUMS |
| `docs/technical/phase6/evidence-6.1.2/workspace-before.txt` | KAPSAMLI / SHA256SUMS: docs/technical/phase6/evidence-6.1.2/SHA256SUMS; İçerik SHA-256 referansı: docs/technical/phase6/evidence-6.1.2/SHA256SUMS |
| `docs/technical/phase6/evidence-6.1.2/workspace-diagnostic.txt` | KAPSAMLI / SHA256SUMS: docs/technical/phase6/evidence-6.1.2/SHA256SUMS; İçerik SHA-256 referansı: docs/technical/phase6/evidence-6.1.2/SHA256SUMS |
| `docs/technical/phase6/evidence-6.1.2/workspace-initial.txt` | KAPSAMLI / SHA256SUMS: docs/technical/phase6/evidence-6.1.2/SHA256SUMS; İçerik SHA-256 referansı: docs/technical/phase6/evidence-6.1.2/SHA256SUMS |
| `docs/technical/phase6/evidence-6.1.2/workspace-test.txt` | KAPSAMLI / SHA256SUMS: docs/technical/phase6/evidence-6.1.2/SHA256SUMS; İçerik SHA-256 referansı: docs/technical/phase6/evidence-6.1.2/SHA256SUMS |
| `docs/technical/phase6/evidence-6.2/baseline-golden-tests.txt` | KAPSAMLI / SHA256SUMS: docs/technical/phase6/evidence-6.2/SHA256SUMS; İçerik SHA-256 referansı: docs/technical/phase6/evidence-6.2/SHA256SUMS |
| `docs/technical/phase6/evidence-6.2/clippy.txt` | KAPSAMLI / SHA256SUMS: docs/technical/phase6/evidence-6.2/SHA256SUMS; İçerik SHA-256 referansı: docs/technical/phase6/evidence-6.2/SHA256SUMS |
| `docs/technical/phase6/evidence-6.2/deny.txt` | KAPSAMLI / SHA256SUMS: docs/technical/phase6/evidence-6.2/SHA256SUMS; İçerik SHA-256 referansı: docs/technical/phase6/evidence-6.2/SHA256SUMS |
| `docs/technical/phase6/evidence-6.2/open-questions-existing-controls.txt` | KAPSAMLI / SHA256SUMS: docs/technical/phase6/evidence-6.2/SHA256SUMS; İçerik SHA-256 referansı: docs/technical/phase6/evidence-6.2/SHA256SUMS |
| `docs/technical/phase6/evidence-6.2/preflight-probe.txt` | KAPSAMLI / SHA256SUMS: docs/technical/phase6/evidence-6.2/SHA256SUMS; İçerik SHA-256 referansı: docs/technical/phase6/evidence-6.2/SHA256SUMS |
| `docs/technical/phase6/evidence-6.2/workspace-test.txt` | KAPSAMLI / SHA256SUMS: docs/technical/phase6/evidence-6.2/SHA256SUMS; İçerik SHA-256 referansı: docs/technical/phase6/evidence-6.2/SHA256SUMS |
| `docs/technical/phase6/evidence-6.2c-final/authority-mint-tests.txt` | KAPSAMLI / SHA256SUMS: docs/technical/phase6/evidence-6.2c-final/SHA256SUMS; İçerik SHA-256 referansı: docs/technical/phase6/evidence-6.2c-final/SHA256SUMS |
| `docs/technical/phase6/evidence-6.2c-final/byte-before.txt` | KAPSAMLI / SHA256SUMS: docs/technical/phase6/evidence-6.2c-final/SHA256SUMS; İçerik SHA-256 referansı: docs/technical/phase6/evidence-6.2c-final/SHA256SUMS |
| `docs/technical/phase6/evidence-6.2c-final/byte-c1.txt` | KAPSAMLI / SHA256SUMS: docs/technical/phase6/evidence-6.2c-final/SHA256SUMS; İçerik SHA-256 referansı: docs/technical/phase6/evidence-6.2c-final/SHA256SUMS |
| `docs/technical/phase6/evidence-6.2c-final/check-c1-capture.txt` | KAPSAMLI / SHA256SUMS: docs/technical/phase6/evidence-6.2c-final/SHA256SUMS; İçerik SHA-256 referansı: docs/technical/phase6/evidence-6.2c-final/SHA256SUMS |
| `docs/technical/phase6/evidence-6.2c-final/check-c1-conditional.txt` | KAPSAMLI / SHA256SUMS: docs/technical/phase6/evidence-6.2c-final/SHA256SUMS; İçerik SHA-256 referansı: docs/technical/phase6/evidence-6.2c-final/SHA256SUMS |
| `docs/technical/phase6/evidence-6.2c-final/check-c1-fourth.txt` | KAPSAMLI / SHA256SUMS: docs/technical/phase6/evidence-6.2c-final/SHA256SUMS; İçerik SHA-256 referansı: docs/technical/phase6/evidence-6.2c-final/SHA256SUMS |
| `docs/technical/phase6/evidence-6.2c-final/check-c1-guard.txt` | KAPSAMLI / SHA256SUMS: docs/technical/phase6/evidence-6.2c-final/SHA256SUMS; İçerik SHA-256 referansı: docs/technical/phase6/evidence-6.2c-final/SHA256SUMS |
| `docs/technical/phase6/evidence-6.2c-final/check-c1-initial.txt` | KAPSAMLI / SHA256SUMS: docs/technical/phase6/evidence-6.2c-final/SHA256SUMS; İçerik SHA-256 referansı: docs/technical/phase6/evidence-6.2c-final/SHA256SUMS |
| `docs/technical/phase6/evidence-6.2c-final/check-c1-pumps.txt` | KAPSAMLI / SHA256SUMS: docs/technical/phase6/evidence-6.2c-final/SHA256SUMS; İçerik SHA-256 referansı: docs/technical/phase6/evidence-6.2c-final/SHA256SUMS |
| `docs/technical/phase6/evidence-6.2c-final/check-c1-reader.txt` | KAPSAMLI / SHA256SUMS: docs/technical/phase6/evidence-6.2c-final/SHA256SUMS; İçerik SHA-256 referansı: docs/technical/phase6/evidence-6.2c-final/SHA256SUMS |
| `docs/technical/phase6/evidence-6.2c-final/check-c1-second.txt` | KAPSAMLI / SHA256SUMS: docs/technical/phase6/evidence-6.2c-final/SHA256SUMS; İçerik SHA-256 referansı: docs/technical/phase6/evidence-6.2c-final/SHA256SUMS |
| `docs/technical/phase6/evidence-6.2c-final/check-c1-set-option.txt` | KAPSAMLI / SHA256SUMS: docs/technical/phase6/evidence-6.2c-final/SHA256SUMS; İçerik SHA-256 referansı: docs/technical/phase6/evidence-6.2c-final/SHA256SUMS |
| `docs/technical/phase6/evidence-6.2c-final/check-c1-third.txt` | KAPSAMLI / SHA256SUMS: docs/technical/phase6/evidence-6.2c-final/SHA256SUMS; İçerik SHA-256 referansı: docs/technical/phase6/evidence-6.2c-final/SHA256SUMS |
| `docs/technical/phase6/evidence-6.2c-final/check-c2-ack.txt` | KAPSAMLI / SHA256SUMS: docs/technical/phase6/evidence-6.2c-final/SHA256SUMS; İçerik SHA-256 referansı: docs/technical/phase6/evidence-6.2c-final/SHA256SUMS |
| `docs/technical/phase6/evidence-6.2c-final/check-c2-control.txt` | KAPSAMLI / SHA256SUMS: docs/technical/phase6/evidence-6.2c-final/SHA256SUMS; İçerik SHA-256 referansı: docs/technical/phase6/evidence-6.2c-final/SHA256SUMS |
| `docs/technical/phase6/evidence-6.2c-final/check-c2-run-initial.txt` | KAPSAMLI / SHA256SUMS: docs/technical/phase6/evidence-6.2c-final/SHA256SUMS; İçerik SHA-256 referansı: docs/technical/phase6/evidence-6.2c-final/SHA256SUMS |
| `docs/technical/phase6/evidence-6.2c-final/check-c2-seq.txt` | KAPSAMLI / SHA256SUMS: docs/technical/phase6/evidence-6.2c-final/SHA256SUMS; İçerik SHA-256 referansı: docs/technical/phase6/evidence-6.2c-final/SHA256SUMS |
| `docs/technical/phase6/evidence-6.2c-final/check-owned-mint-initial.txt` | KAPSAMLI / SHA256SUMS: docs/technical/phase6/evidence-6.2c-final/SHA256SUMS; İçerik SHA-256 referansı: docs/technical/phase6/evidence-6.2c-final/SHA256SUMS |
| `docs/technical/phase6/evidence-6.2c-final/clippy-c1-initial.txt` | KAPSAMLI / SHA256SUMS: docs/technical/phase6/evidence-6.2c-final/SHA256SUMS; İçerik SHA-256 referansı: docs/technical/phase6/evidence-6.2c-final/SHA256SUMS |
| `docs/technical/phase6/evidence-6.2c-final/clippy-c1.txt` | KAPSAMLI / SHA256SUMS: docs/technical/phase6/evidence-6.2c-final/SHA256SUMS; İçerik SHA-256 referansı: docs/technical/phase6/evidence-6.2c-final/SHA256SUMS |
| `docs/technical/phase6/evidence-6.2c-final/clippy-c2-final.txt` | KAPSAMLI / SHA256SUMS: docs/technical/phase6/evidence-6.2c-final/SHA256SUMS; İçerik SHA-256 referansı: docs/technical/phase6/evidence-6.2c-final/SHA256SUMS |
| `docs/technical/phase6/evidence-6.2c-final/clippy-c2.txt` | KAPSAMLI / SHA256SUMS: docs/technical/phase6/evidence-6.2c-final/SHA256SUMS; İçerik SHA-256 referansı: docs/technical/phase6/evidence-6.2c-final/SHA256SUMS |
| `docs/technical/phase6/evidence-6.2c-final/clippy-c3-pre-negative.txt` | KAPSAMLI / SHA256SUMS: docs/technical/phase6/evidence-6.2c-final/SHA256SUMS; İçerik SHA-256 referansı: docs/technical/phase6/evidence-6.2c-final/SHA256SUMS |
| `docs/technical/phase6/evidence-6.2c-final/clippy-c3-rules-initial.txt` | KAPSAMLI / SHA256SUMS: docs/technical/phase6/evidence-6.2c-final/SHA256SUMS; İçerik SHA-256 referansı: docs/technical/phase6/evidence-6.2c-final/SHA256SUMS |
| `docs/technical/phase6/evidence-6.2c-final/clippy-final.txt` | KAPSAMLI / SHA256SUMS: docs/technical/phase6/evidence-6.2c-final/SHA256SUMS; İçerik SHA-256 referansı: docs/technical/phase6/evidence-6.2c-final/SHA256SUMS |
| `docs/technical/phase6/evidence-6.2c-final/execution-evidence-initial.txt` | KAPSAMLI / SHA256SUMS: docs/technical/phase6/evidence-6.2c-final/SHA256SUMS; İçerik SHA-256 referansı: docs/technical/phase6/evidence-6.2c-final/SHA256SUMS |
| `docs/technical/phase6/evidence-6.2c-final/fault-final.txt` | KAPSAMLI / Dosya içinde imzalı/zincirli audit kayıtları (signature/previous_hash/event_hash alanları); tamamı korunur; SHA256SUMS: docs/technical/phase6/evidence-6.2c-final/SHA256SUMS; İçerik SHA-256 referansı: docs/technical/phase6/evidence-6.2c-final/SHA256SUMS |
| `docs/technical/phase6/evidence-6.2c-final/fault-wals-final/approval-timeout-0041ac77-4321-4278-96c4-84b5215021c6/verify.txt` | KAPSAMLI / SHA256SUMS: docs/technical/phase6/evidence-6.2c-final/SHA256SUMS; İçerik SHA-256 referansı: docs/technical/phase6/evidence-6.2c-final/SHA256SUMS |
| `docs/technical/phase6/evidence-6.2c-final/fault-wals-final/sigkill-733694ce-eeb3-4f6a-ab1f-a68f088a8e5d/verify.txt` | KAPSAMLI / SHA256SUMS: docs/technical/phase6/evidence-6.2c-final/SHA256SUMS; İçerik SHA-256 referansı: docs/technical/phase6/evidence-6.2c-final/SHA256SUMS |
| `docs/technical/phase6/evidence-6.2c-final/fault-wals-final/windows/BeforeMint/verify.txt` | KAPSAMLI / SHA256SUMS: docs/technical/phase6/evidence-6.2c-final/SHA256SUMS; İçerik SHA-256 referansı: docs/technical/phase6/evidence-6.2c-final/SHA256SUMS |
| `docs/technical/phase6/evidence-6.2c-final/fault-wals-final/windows/MintToSend/verify.txt` | KAPSAMLI / SHA256SUMS: docs/technical/phase6/evidence-6.2c-final/SHA256SUMS; İçerik SHA-256 referansı: docs/technical/phase6/evidence-6.2c-final/SHA256SUMS |
| `docs/technical/phase6/evidence-6.2c-final/fault-wals-final/windows/SendToOutcome/verify.txt` | KAPSAMLI / SHA256SUMS: docs/technical/phase6/evidence-6.2c-final/SHA256SUMS; İçerik SHA-256 referansı: docs/technical/phase6/evidence-6.2c-final/SHA256SUMS |
| `docs/technical/phase6/evidence-6.2c-final/fault-wals-final/windows/UNUSED_APPROVAL/verify.txt` | KAPSAMLI / SHA256SUMS: docs/technical/phase6/evidence-6.2c-final/SHA256SUMS; İçerik SHA-256 referansı: docs/technical/phase6/evidence-6.2c-final/SHA256SUMS |
| `docs/technical/phase6/evidence-6.2c-final/fault-wals-final/wire-817eda1f-5069-488e-bb52-8647f04e7447/verify.txt` | KAPSAMLI / SHA256SUMS: docs/technical/phase6/evidence-6.2c-final/SHA256SUMS; İçerik SHA-256 referansı: docs/technical/phase6/evidence-6.2c-final/SHA256SUMS |
| `docs/technical/phase6/evidence-6.2c-final/fault-windows-initial.txt` | KAPSAMLI / SHA256SUMS: docs/technical/phase6/evidence-6.2c-final/SHA256SUMS; İçerik SHA-256 referansı: docs/technical/phase6/evidence-6.2c-final/SHA256SUMS |
| `docs/technical/phase6/evidence-6.2c-final/fixed-wal-before.txt` | KAPSAMLI / SHA256SUMS: docs/technical/phase6/evidence-6.2c-final/SHA256SUMS; İçerik SHA-256 referansı: docs/technical/phase6/evidence-6.2c-final/SHA256SUMS |
| `docs/technical/phase6/evidence-6.2c-final/fixed-wal-c2.txt` | KAPSAMLI / SHA256SUMS: docs/technical/phase6/evidence-6.2c-final/SHA256SUMS; İçerik SHA-256 referansı: docs/technical/phase6/evidence-6.2c-final/SHA256SUMS |
| `docs/technical/phase6/evidence-6.2c-final/fixed-wal-final.txt` | KAPSAMLI / SHA256SUMS: docs/technical/phase6/evidence-6.2c-final/SHA256SUMS; İçerik SHA-256 referansı: docs/technical/phase6/evidence-6.2c-final/SHA256SUMS |
| `docs/technical/phase6/evidence-6.2c-final/golden-mysql-before.txt` | KAPSAMLI / SHA256SUMS: docs/technical/phase6/evidence-6.2c-final/SHA256SUMS; İçerik SHA-256 referansı: docs/technical/phase6/evidence-6.2c-final/SHA256SUMS |
| `docs/technical/phase6/evidence-6.2c-final/golden-mysql-c1-final.txt` | KAPSAMLI / SHA256SUMS: docs/technical/phase6/evidence-6.2c-final/SHA256SUMS; İçerik SHA-256 referansı: docs/technical/phase6/evidence-6.2c-final/SHA256SUMS |
| `docs/technical/phase6/evidence-6.2c-final/golden-mysql-c1.txt` | KAPSAMLI / SHA256SUMS: docs/technical/phase6/evidence-6.2c-final/SHA256SUMS; İçerik SHA-256 referansı: docs/technical/phase6/evidence-6.2c-final/SHA256SUMS |
| `docs/technical/phase6/evidence-6.2c-final/golden-mysql-final.txt` | KAPSAMLI / SHA256SUMS: docs/technical/phase6/evidence-6.2c-final/SHA256SUMS; İçerik SHA-256 referansı: docs/technical/phase6/evidence-6.2c-final/SHA256SUMS |
| `docs/technical/phase6/evidence-6.2c-final/golden-pg-before.txt` | KAPSAMLI / SHA256SUMS: docs/technical/phase6/evidence-6.2c-final/SHA256SUMS; İçerik SHA-256 referansı: docs/technical/phase6/evidence-6.2c-final/SHA256SUMS |
| `docs/technical/phase6/evidence-6.2c-final/golden-pg-final.txt` | KAPSAMLI / SHA256SUMS: docs/technical/phase6/evidence-6.2c-final/SHA256SUMS; İçerik SHA-256 referansı: docs/technical/phase6/evidence-6.2c-final/SHA256SUMS |
| `docs/technical/phase6/evidence-6.2c-final/historical-before.txt` | KAPSAMLI / SHA256SUMS: docs/technical/phase6/evidence-6.2c-final/SHA256SUMS; İçerik SHA-256 referansı: docs/technical/phase6/evidence-6.2c-final/SHA256SUMS |
| `docs/technical/phase6/evidence-6.2c-final/historical-c2.txt` | KAPSAMLI / SHA256SUMS: docs/technical/phase6/evidence-6.2c-final/SHA256SUMS; İçerik SHA-256 referansı: docs/technical/phase6/evidence-6.2c-final/SHA256SUMS |
| `docs/technical/phase6/evidence-6.2c-final/historical-final.txt` | KAPSAMLI / SHA256SUMS: docs/technical/phase6/evidence-6.2c-final/SHA256SUMS; İçerik SHA-256 referansı: docs/technical/phase6/evidence-6.2c-final/SHA256SUMS |
| `docs/technical/phase6/evidence-6.2c-final/live-transport-final.txt` | KAPSAMLI / Dosya içinde imzalı/zincirli audit kayıtları (signature/previous_hash/event_hash alanları); tamamı korunur; SHA256SUMS: docs/technical/phase6/evidence-6.2c-final/SHA256SUMS; İçerik SHA-256 referansı: docs/technical/phase6/evidence-6.2c-final/SHA256SUMS |
| `docs/technical/phase6/evidence-6.2c-final/mysql-baseline.txt` | KAPSAMLI / SHA256SUMS: docs/technical/phase6/evidence-6.2c-final/SHA256SUMS; İçerik SHA-256 referansı: docs/technical/phase6/evidence-6.2c-final/SHA256SUMS |
| `docs/technical/phase6/evidence-6.2c-final/mysql-c1-option-deny.txt` | KAPSAMLI / SHA256SUMS: docs/technical/phase6/evidence-6.2c-final/SHA256SUMS; İçerik SHA-256 referansı: docs/technical/phase6/evidence-6.2c-final/SHA256SUMS |
| `docs/technical/phase6/evidence-6.2c-final/mysql-c1.txt` | KAPSAMLI / SHA256SUMS: docs/technical/phase6/evidence-6.2c-final/SHA256SUMS; İçerik SHA-256 referansı: docs/technical/phase6/evidence-6.2c-final/SHA256SUMS |
| `docs/technical/phase6/evidence-6.2c-final/mysql-final.txt` | KAPSAMLI / SHA256SUMS: docs/technical/phase6/evidence-6.2c-final/SHA256SUMS; İçerik SHA-256 referansı: docs/technical/phase6/evidence-6.2c-final/SHA256SUMS |
| `docs/technical/phase6/evidence-6.2c-final/negative-a-command-without-permit.txt` | KAPSAMLI / SHA256SUMS: docs/technical/phase6/evidence-6.2c-final/SHA256SUMS; İçerik SHA-256 referansı: docs/technical/phase6/evidence-6.2c-final/SHA256SUMS |
| `docs/technical/phase6/evidence-6.2c-final/negative-b-unclassified-command.txt` | KAPSAMLI / SHA256SUMS: docs/technical/phase6/evidence-6.2c-final/SHA256SUMS; İçerik SHA-256 referansı: docs/technical/phase6/evidence-6.2c-final/SHA256SUMS |
| `docs/technical/phase6/evidence-6.2c-final/negative-c-decoder-raw-relay.txt` | KAPSAMLI / SHA256SUMS: docs/technical/phase6/evidence-6.2c-final/SHA256SUMS; İçerik SHA-256 referansı: docs/technical/phase6/evidence-6.2c-final/SHA256SUMS |
| `docs/technical/phase6/evidence-6.2c-final/negative-d-clean-close-without-ack.txt` | KAPSAMLI / SHA256SUMS: docs/technical/phase6/evidence-6.2c-final/SHA256SUMS; İçerik SHA-256 referansı: docs/technical/phase6/evidence-6.2c-final/SHA256SUMS |
| `docs/technical/phase6/evidence-6.2c-final/negative-e-approved-mint-without-receipt.txt` | KAPSAMLI / SHA256SUMS: docs/technical/phase6/evidence-6.2c-final/SHA256SUMS; İçerik SHA-256 referansı: docs/technical/phase6/evidence-6.2c-final/SHA256SUMS |
| `docs/technical/phase6/evidence-6.2c-final/negative-f-socket-method-lint.txt` | KAPSAMLI / SHA256SUMS: docs/technical/phase6/evidence-6.2c-final/SHA256SUMS; İçerik SHA-256 referansı: docs/technical/phase6/evidence-6.2c-final/SHA256SUMS |
| `docs/technical/phase6/evidence-6.2c-final/negative-g-socket-type-lint.txt` | KAPSAMLI / SHA256SUMS: docs/technical/phase6/evidence-6.2c-final/SHA256SUMS; İçerik SHA-256 referansı: docs/technical/phase6/evidence-6.2c-final/SHA256SUMS |
| `docs/technical/phase6/evidence-6.2c-final/negative-pre-handshake-observation/negative-a-command-without-permit.txt` | KAPSAMLI / SHA256SUMS: docs/technical/phase6/evidence-6.2c-final/SHA256SUMS; İçerik SHA-256 referansı: docs/technical/phase6/evidence-6.2c-final/SHA256SUMS |
| `docs/technical/phase6/evidence-6.2c-final/negative-pre-handshake-observation/negative-b-unclassified-command.txt` | KAPSAMLI / SHA256SUMS: docs/technical/phase6/evidence-6.2c-final/SHA256SUMS; İçerik SHA-256 referansı: docs/technical/phase6/evidence-6.2c-final/SHA256SUMS |
| `docs/technical/phase6/evidence-6.2c-final/negative-pre-handshake-observation/negative-c-decoder-raw-relay.txt` | KAPSAMLI / SHA256SUMS: docs/technical/phase6/evidence-6.2c-final/SHA256SUMS; İçerik SHA-256 referansı: docs/technical/phase6/evidence-6.2c-final/SHA256SUMS |
| `docs/technical/phase6/evidence-6.2c-final/negative-pre-handshake-observation/negative-d-clean-close-without-ack.txt` | KAPSAMLI / SHA256SUMS: docs/technical/phase6/evidence-6.2c-final/SHA256SUMS; İçerik SHA-256 referansı: docs/technical/phase6/evidence-6.2c-final/SHA256SUMS |
| `docs/technical/phase6/evidence-6.2c-final/negative-pre-handshake-observation/negative-e-approved-mint-without-receipt.txt` | KAPSAMLI / SHA256SUMS: docs/technical/phase6/evidence-6.2c-final/SHA256SUMS; İçerik SHA-256 referansı: docs/technical/phase6/evidence-6.2c-final/SHA256SUMS |
| `docs/technical/phase6/evidence-6.2c-final/negative-pre-handshake-observation/negative-f-socket-method-lint.txt` | KAPSAMLI / SHA256SUMS: docs/technical/phase6/evidence-6.2c-final/SHA256SUMS; İçerik SHA-256 referansı: docs/technical/phase6/evidence-6.2c-final/SHA256SUMS |
| `docs/technical/phase6/evidence-6.2c-final/negative-pre-handshake-observation/negative-g-socket-type-lint.txt` | KAPSAMLI / SHA256SUMS: docs/technical/phase6/evidence-6.2c-final/SHA256SUMS; İçerik SHA-256 referansı: docs/technical/phase6/evidence-6.2c-final/SHA256SUMS |
| `docs/technical/phase6/evidence-6.2c-final/negative-pre-owned-authority/negative-a-command-without-permit.txt` | KAPSAMLI / SHA256SUMS: docs/technical/phase6/evidence-6.2c-final/SHA256SUMS; İçerik SHA-256 referansı: docs/technical/phase6/evidence-6.2c-final/SHA256SUMS |
| `docs/technical/phase6/evidence-6.2c-final/negative-pre-owned-authority/negative-b-unclassified-command.txt` | KAPSAMLI / SHA256SUMS: docs/technical/phase6/evidence-6.2c-final/SHA256SUMS; İçerik SHA-256 referansı: docs/technical/phase6/evidence-6.2c-final/SHA256SUMS |
| `docs/technical/phase6/evidence-6.2c-final/negative-pre-owned-authority/negative-c-decoder-raw-relay.txt` | KAPSAMLI / SHA256SUMS: docs/technical/phase6/evidence-6.2c-final/SHA256SUMS; İçerik SHA-256 referansı: docs/technical/phase6/evidence-6.2c-final/SHA256SUMS |
| `docs/technical/phase6/evidence-6.2c-final/negative-pre-owned-authority/negative-d-clean-close-without-ack.txt` | KAPSAMLI / SHA256SUMS: docs/technical/phase6/evidence-6.2c-final/SHA256SUMS; İçerik SHA-256 referansı: docs/technical/phase6/evidence-6.2c-final/SHA256SUMS |
| `docs/technical/phase6/evidence-6.2c-final/negative-pre-owned-authority/negative-e-approved-mint-without-receipt.txt` | KAPSAMLI / SHA256SUMS: docs/technical/phase6/evidence-6.2c-final/SHA256SUMS; İçerik SHA-256 referansı: docs/technical/phase6/evidence-6.2c-final/SHA256SUMS |
| `docs/technical/phase6/evidence-6.2c-final/negative-pre-owned-authority/negative-f-socket-method-lint.txt` | KAPSAMLI / SHA256SUMS: docs/technical/phase6/evidence-6.2c-final/SHA256SUMS; İçerik SHA-256 referansı: docs/technical/phase6/evidence-6.2c-final/SHA256SUMS |
| `docs/technical/phase6/evidence-6.2c-final/negative-pre-owned-authority/negative-g-socket-type-lint.txt` | KAPSAMLI / SHA256SUMS: docs/technical/phase6/evidence-6.2c-final/SHA256SUMS; İçerik SHA-256 referansı: docs/technical/phase6/evidence-6.2c-final/SHA256SUMS |
| `docs/technical/phase6/evidence-6.2c-final/negative-pre-reporting/negative-a-command-without-permit.txt` | KAPSAMLI / SHA256SUMS: docs/technical/phase6/evidence-6.2c-final/SHA256SUMS; İçerik SHA-256 referansı: docs/technical/phase6/evidence-6.2c-final/SHA256SUMS |
| `docs/technical/phase6/evidence-6.2c-final/negative-pre-reporting/negative-b-unclassified-command.txt` | KAPSAMLI / SHA256SUMS: docs/technical/phase6/evidence-6.2c-final/SHA256SUMS; İçerik SHA-256 referansı: docs/technical/phase6/evidence-6.2c-final/SHA256SUMS |
| `docs/technical/phase6/evidence-6.2c-final/negative-pre-reporting/negative-c-decoder-raw-relay.txt` | KAPSAMLI / SHA256SUMS: docs/technical/phase6/evidence-6.2c-final/SHA256SUMS; İçerik SHA-256 referansı: docs/technical/phase6/evidence-6.2c-final/SHA256SUMS |
| `docs/technical/phase6/evidence-6.2c-final/negative-pre-reporting/negative-d-clean-close-without-ack.txt` | KAPSAMLI / SHA256SUMS: docs/technical/phase6/evidence-6.2c-final/SHA256SUMS; İçerik SHA-256 referansı: docs/technical/phase6/evidence-6.2c-final/SHA256SUMS |
| `docs/technical/phase6/evidence-6.2c-final/negative-pre-reporting/negative-e-approved-mint-without-receipt.txt` | KAPSAMLI / SHA256SUMS: docs/technical/phase6/evidence-6.2c-final/SHA256SUMS; İçerik SHA-256 referansı: docs/technical/phase6/evidence-6.2c-final/SHA256SUMS |
| `docs/technical/phase6/evidence-6.2c-final/negative-pre-reporting/negative-f-socket-method-lint.txt` | KAPSAMLI / SHA256SUMS: docs/technical/phase6/evidence-6.2c-final/SHA256SUMS; İçerik SHA-256 referansı: docs/technical/phase6/evidence-6.2c-final/SHA256SUMS |
| `docs/technical/phase6/evidence-6.2c-final/negative-pre-reporting/negative-g-socket-type-lint.txt` | KAPSAMLI / SHA256SUMS: docs/technical/phase6/evidence-6.2c-final/SHA256SUMS; İçerik SHA-256 referansı: docs/technical/phase6/evidence-6.2c-final/SHA256SUMS |
| `docs/technical/phase6/evidence-6.2c-final/owned-authority-wire.txt` | KAPSAMLI / SHA256SUMS: docs/technical/phase6/evidence-6.2c-final/SHA256SUMS; İçerik SHA-256 referansı: docs/technical/phase6/evidence-6.2c-final/SHA256SUMS |
| `docs/technical/phase6/evidence-6.2c-final/pre-dispatch-reporting/clippy-final.txt` | KAPSAMLI / SHA256SUMS: docs/technical/phase6/evidence-6.2c-final/SHA256SUMS; İçerik SHA-256 referansı: docs/technical/phase6/evidence-6.2c-final/SHA256SUMS |
| `docs/technical/phase6/evidence-6.2c-final/pre-dispatch-reporting/fault-final.txt` | KAPSAMLI / Dosya içinde imzalı/zincirli audit kayıtları (signature/previous_hash/event_hash alanları); tamamı korunur; SHA256SUMS: docs/technical/phase6/evidence-6.2c-final/SHA256SUMS; İçerik SHA-256 referansı: docs/technical/phase6/evidence-6.2c-final/SHA256SUMS |
| `docs/technical/phase6/evidence-6.2c-final/pre-dispatch-reporting/fixed-wal-final.txt` | KAPSAMLI / SHA256SUMS: docs/technical/phase6/evidence-6.2c-final/SHA256SUMS; İçerik SHA-256 referansı: docs/technical/phase6/evidence-6.2c-final/SHA256SUMS |
| `docs/technical/phase6/evidence-6.2c-final/pre-dispatch-reporting/golden-mysql-final.txt` | KAPSAMLI / SHA256SUMS: docs/technical/phase6/evidence-6.2c-final/SHA256SUMS; İçerik SHA-256 referansı: docs/technical/phase6/evidence-6.2c-final/SHA256SUMS |
| `docs/technical/phase6/evidence-6.2c-final/pre-dispatch-reporting/golden-pg-final.txt` | KAPSAMLI / SHA256SUMS: docs/technical/phase6/evidence-6.2c-final/SHA256SUMS; İçerik SHA-256 referansı: docs/technical/phase6/evidence-6.2c-final/SHA256SUMS |
| `docs/technical/phase6/evidence-6.2c-final/pre-dispatch-reporting/historical-final.txt` | KAPSAMLI / SHA256SUMS: docs/technical/phase6/evidence-6.2c-final/SHA256SUMS; İçerik SHA-256 referansı: docs/technical/phase6/evidence-6.2c-final/SHA256SUMS |
| `docs/technical/phase6/evidence-6.2c-final/pre-dispatch-reporting/live-transport-final.txt` | KAPSAMLI / Dosya içinde imzalı/zincirli audit kayıtları (signature/previous_hash/event_hash alanları); tamamı korunur; SHA256SUMS: docs/technical/phase6/evidence-6.2c-final/SHA256SUMS; İçerik SHA-256 referansı: docs/technical/phase6/evidence-6.2c-final/SHA256SUMS |
| `docs/technical/phase6/evidence-6.2c-final/pre-dispatch-reporting/mysql-final.txt` | KAPSAMLI / SHA256SUMS: docs/technical/phase6/evidence-6.2c-final/SHA256SUMS; İçerik SHA-256 referansı: docs/technical/phase6/evidence-6.2c-final/SHA256SUMS |
| `docs/technical/phase6/evidence-6.2c-final/pre-dispatch-reporting/trybuild-rust195-audit.txt` | KAPSAMLI / SHA256SUMS: docs/technical/phase6/evidence-6.2c-final/SHA256SUMS; İçerik SHA-256 referansı: docs/technical/phase6/evidence-6.2c-final/SHA256SUMS |
| `docs/technical/phase6/evidence-6.2c-final/pre-dispatch-reporting/trybuild-rust195-policy.txt` | KAPSAMLI / SHA256SUMS: docs/technical/phase6/evidence-6.2c-final/SHA256SUMS; İçerik SHA-256 referansı: docs/technical/phase6/evidence-6.2c-final/SHA256SUMS |
| `docs/technical/phase6/evidence-6.2c-final/pre-dispatch-reporting/trybuild-rust195-protocol.txt` | KAPSAMLI / SHA256SUMS: docs/technical/phase6/evidence-6.2c-final/SHA256SUMS; İçerik SHA-256 referansı: docs/technical/phase6/evidence-6.2c-final/SHA256SUMS |
| `docs/technical/phase6/evidence-6.2c-final/pre-dispatch-reporting/workspace-final.txt` | KAPSAMLI / SHA256SUMS: docs/technical/phase6/evidence-6.2c-final/SHA256SUMS; İçerik SHA-256 referansı: docs/technical/phase6/evidence-6.2c-final/SHA256SUMS |
| `docs/technical/phase6/evidence-6.2c-final/pre-handshake-seq-observation/clippy-final.txt` | KAPSAMLI / SHA256SUMS: docs/technical/phase6/evidence-6.2c-final/SHA256SUMS; İçerik SHA-256 referansı: docs/technical/phase6/evidence-6.2c-final/SHA256SUMS |
| `docs/technical/phase6/evidence-6.2c-final/pre-handshake-seq-observation/fault-final.txt` | KAPSAMLI / Dosya içinde imzalı/zincirli audit kayıtları (signature/previous_hash/event_hash alanları); tamamı korunur; SHA256SUMS: docs/technical/phase6/evidence-6.2c-final/SHA256SUMS; İçerik SHA-256 referansı: docs/technical/phase6/evidence-6.2c-final/SHA256SUMS |
| `docs/technical/phase6/evidence-6.2c-final/pre-handshake-seq-observation/fault-wals-final/approval-timeout-5c25d999-f17a-4f13-8f3f-d64d84557641/verify.txt` | KAPSAMLI / SHA256SUMS: docs/technical/phase6/evidence-6.2c-final/SHA256SUMS; İçerik SHA-256 referansı: docs/technical/phase6/evidence-6.2c-final/SHA256SUMS |
| `docs/technical/phase6/evidence-6.2c-final/pre-handshake-seq-observation/fault-wals-final/sigkill-9c3a2ac4-badf-4108-a27f-d27b2ab7b7ae/verify.txt` | KAPSAMLI / SHA256SUMS: docs/technical/phase6/evidence-6.2c-final/SHA256SUMS; İçerik SHA-256 referansı: docs/technical/phase6/evidence-6.2c-final/SHA256SUMS |
| `docs/technical/phase6/evidence-6.2c-final/pre-handshake-seq-observation/fault-wals-final/windows/BeforeMint/verify.txt` | KAPSAMLI / SHA256SUMS: docs/technical/phase6/evidence-6.2c-final/SHA256SUMS; İçerik SHA-256 referansı: docs/technical/phase6/evidence-6.2c-final/SHA256SUMS |
| `docs/technical/phase6/evidence-6.2c-final/pre-handshake-seq-observation/fault-wals-final/windows/MintToSend/verify.txt` | KAPSAMLI / SHA256SUMS: docs/technical/phase6/evidence-6.2c-final/SHA256SUMS; İçerik SHA-256 referansı: docs/technical/phase6/evidence-6.2c-final/SHA256SUMS |
| `docs/technical/phase6/evidence-6.2c-final/pre-handshake-seq-observation/fault-wals-final/windows/SendToOutcome/verify.txt` | KAPSAMLI / SHA256SUMS: docs/technical/phase6/evidence-6.2c-final/SHA256SUMS; İçerik SHA-256 referansı: docs/technical/phase6/evidence-6.2c-final/SHA256SUMS |
| `docs/technical/phase6/evidence-6.2c-final/pre-handshake-seq-observation/fault-wals-final/windows/UNUSED_APPROVAL/verify.txt` | KAPSAMLI / SHA256SUMS: docs/technical/phase6/evidence-6.2c-final/SHA256SUMS; İçerik SHA-256 referansı: docs/technical/phase6/evidence-6.2c-final/SHA256SUMS |
| `docs/technical/phase6/evidence-6.2c-final/pre-handshake-seq-observation/fault-wals-final/wire-d9bb4ae8-4ae4-4815-bebf-b679d5db48c6/verify.txt` | KAPSAMLI / SHA256SUMS: docs/technical/phase6/evidence-6.2c-final/SHA256SUMS; İçerik SHA-256 referansı: docs/technical/phase6/evidence-6.2c-final/SHA256SUMS |
| `docs/technical/phase6/evidence-6.2c-final/pre-handshake-seq-observation/fixed-wal-final.txt` | KAPSAMLI / SHA256SUMS: docs/technical/phase6/evidence-6.2c-final/SHA256SUMS; İçerik SHA-256 referansı: docs/technical/phase6/evidence-6.2c-final/SHA256SUMS |
| `docs/technical/phase6/evidence-6.2c-final/pre-handshake-seq-observation/golden-mysql-final.txt` | KAPSAMLI / SHA256SUMS: docs/technical/phase6/evidence-6.2c-final/SHA256SUMS; İçerik SHA-256 referansı: docs/technical/phase6/evidence-6.2c-final/SHA256SUMS |
| `docs/technical/phase6/evidence-6.2c-final/pre-handshake-seq-observation/golden-pg-final.txt` | KAPSAMLI / SHA256SUMS: docs/technical/phase6/evidence-6.2c-final/SHA256SUMS; İçerik SHA-256 referansı: docs/technical/phase6/evidence-6.2c-final/SHA256SUMS |
| `docs/technical/phase6/evidence-6.2c-final/pre-handshake-seq-observation/historical-final.txt` | KAPSAMLI / SHA256SUMS: docs/technical/phase6/evidence-6.2c-final/SHA256SUMS; İçerik SHA-256 referansı: docs/technical/phase6/evidence-6.2c-final/SHA256SUMS |
| `docs/technical/phase6/evidence-6.2c-final/pre-handshake-seq-observation/live-transport-final.txt` | KAPSAMLI / Dosya içinde imzalı/zincirli audit kayıtları (signature/previous_hash/event_hash alanları); tamamı korunur; SHA256SUMS: docs/technical/phase6/evidence-6.2c-final/SHA256SUMS; İçerik SHA-256 referansı: docs/technical/phase6/evidence-6.2c-final/SHA256SUMS |
| `docs/technical/phase6/evidence-6.2c-final/pre-handshake-seq-observation/mysql-final.txt` | KAPSAMLI / SHA256SUMS: docs/technical/phase6/evidence-6.2c-final/SHA256SUMS; İçerik SHA-256 referansı: docs/technical/phase6/evidence-6.2c-final/SHA256SUMS |
| `docs/technical/phase6/evidence-6.2c-final/pre-handshake-seq-observation/trybuild-rust195-audit.txt` | KAPSAMLI / SHA256SUMS: docs/technical/phase6/evidence-6.2c-final/SHA256SUMS; İçerik SHA-256 referansı: docs/technical/phase6/evidence-6.2c-final/SHA256SUMS |
| `docs/technical/phase6/evidence-6.2c-final/pre-handshake-seq-observation/trybuild-rust195-policy.txt` | KAPSAMLI / SHA256SUMS: docs/technical/phase6/evidence-6.2c-final/SHA256SUMS; İçerik SHA-256 referansı: docs/technical/phase6/evidence-6.2c-final/SHA256SUMS |
| `docs/technical/phase6/evidence-6.2c-final/pre-handshake-seq-observation/trybuild-rust195-protocol.txt` | KAPSAMLI / SHA256SUMS: docs/technical/phase6/evidence-6.2c-final/SHA256SUMS; İçerik SHA-256 referansı: docs/technical/phase6/evidence-6.2c-final/SHA256SUMS |
| `docs/technical/phase6/evidence-6.2c-final/pre-handshake-seq-observation/workspace-final.txt` | KAPSAMLI / SHA256SUMS: docs/technical/phase6/evidence-6.2c-final/SHA256SUMS; İçerik SHA-256 referansı: docs/technical/phase6/evidence-6.2c-final/SHA256SUMS |
| `docs/technical/phase6/evidence-6.2c-final/pre-owned-authority/clippy-final.txt` | KAPSAMLI / SHA256SUMS: docs/technical/phase6/evidence-6.2c-final/SHA256SUMS; İçerik SHA-256 referansı: docs/technical/phase6/evidence-6.2c-final/SHA256SUMS |
| `docs/technical/phase6/evidence-6.2c-final/pre-owned-authority/fault-final.txt` | KAPSAMLI / Dosya içinde imzalı/zincirli audit kayıtları (signature/previous_hash/event_hash alanları); tamamı korunur; SHA256SUMS: docs/technical/phase6/evidence-6.2c-final/SHA256SUMS; İçerik SHA-256 referansı: docs/technical/phase6/evidence-6.2c-final/SHA256SUMS |
| `docs/technical/phase6/evidence-6.2c-final/pre-owned-authority/fixed-wal-final.txt` | KAPSAMLI / SHA256SUMS: docs/technical/phase6/evidence-6.2c-final/SHA256SUMS; İçerik SHA-256 referansı: docs/technical/phase6/evidence-6.2c-final/SHA256SUMS |
| `docs/technical/phase6/evidence-6.2c-final/pre-owned-authority/golden-mysql-final.txt` | KAPSAMLI / SHA256SUMS: docs/technical/phase6/evidence-6.2c-final/SHA256SUMS; İçerik SHA-256 referansı: docs/technical/phase6/evidence-6.2c-final/SHA256SUMS |
| `docs/technical/phase6/evidence-6.2c-final/pre-owned-authority/golden-pg-final.txt` | KAPSAMLI / SHA256SUMS: docs/technical/phase6/evidence-6.2c-final/SHA256SUMS; İçerik SHA-256 referansı: docs/technical/phase6/evidence-6.2c-final/SHA256SUMS |
| `docs/technical/phase6/evidence-6.2c-final/pre-owned-authority/historical-final.txt` | KAPSAMLI / SHA256SUMS: docs/technical/phase6/evidence-6.2c-final/SHA256SUMS; İçerik SHA-256 referansı: docs/technical/phase6/evidence-6.2c-final/SHA256SUMS |
| `docs/technical/phase6/evidence-6.2c-final/pre-owned-authority/live-transport-final.txt` | KAPSAMLI / Dosya içinde imzalı/zincirli audit kayıtları (signature/previous_hash/event_hash alanları); tamamı korunur; SHA256SUMS: docs/technical/phase6/evidence-6.2c-final/SHA256SUMS; İçerik SHA-256 referansı: docs/technical/phase6/evidence-6.2c-final/SHA256SUMS |
| `docs/technical/phase6/evidence-6.2c-final/pre-owned-authority/mysql-final.txt` | KAPSAMLI / SHA256SUMS: docs/technical/phase6/evidence-6.2c-final/SHA256SUMS; İçerik SHA-256 referansı: docs/technical/phase6/evidence-6.2c-final/SHA256SUMS |
| `docs/technical/phase6/evidence-6.2c-final/pre-owned-authority/trybuild-rust195-audit.txt` | KAPSAMLI / SHA256SUMS: docs/technical/phase6/evidence-6.2c-final/SHA256SUMS; İçerik SHA-256 referansı: docs/technical/phase6/evidence-6.2c-final/SHA256SUMS |
| `docs/technical/phase6/evidence-6.2c-final/pre-owned-authority/trybuild-rust195-policy.txt` | KAPSAMLI / SHA256SUMS: docs/technical/phase6/evidence-6.2c-final/SHA256SUMS; İçerik SHA-256 referansı: docs/technical/phase6/evidence-6.2c-final/SHA256SUMS |
| `docs/technical/phase6/evidence-6.2c-final/pre-owned-authority/trybuild-rust195-protocol.txt` | KAPSAMLI / SHA256SUMS: docs/technical/phase6/evidence-6.2c-final/SHA256SUMS; İçerik SHA-256 referansı: docs/technical/phase6/evidence-6.2c-final/SHA256SUMS |
| `docs/technical/phase6/evidence-6.2c-final/pre-owned-authority/workspace-final.txt` | KAPSAMLI / SHA256SUMS: docs/technical/phase6/evidence-6.2c-final/SHA256SUMS; İçerik SHA-256 referansı: docs/technical/phase6/evidence-6.2c-final/SHA256SUMS |
| `docs/technical/phase6/evidence-6.2c-final/protocol-c1-targeted.txt` | KAPSAMLI / SHA256SUMS: docs/technical/phase6/evidence-6.2c-final/SHA256SUMS; İçerik SHA-256 referansı: docs/technical/phase6/evidence-6.2c-final/SHA256SUMS |
| `docs/technical/phase6/evidence-6.2c-final/run-boundaries-c2-initial.txt` | KAPSAMLI / Dosya içinde imzalı/zincirli audit kayıtları (signature/previous_hash/event_hash alanları); tamamı korunur; SHA256SUMS: docs/technical/phase6/evidence-6.2c-final/SHA256SUMS; İçerik SHA-256 referansı: docs/technical/phase6/evidence-6.2c-final/SHA256SUMS |
| `docs/technical/phase6/evidence-6.2c-final/summary-initial-order.txt` | KAPSAMLI / SHA256SUMS: docs/technical/phase6/evidence-6.2c-final/SHA256SUMS; İçerik SHA-256 referansı: docs/technical/phase6/evidence-6.2c-final/SHA256SUMS |
| `docs/technical/phase6/evidence-6.2c-final/trybuild-authority-snapshots.txt` | KAPSAMLI / SHA256SUMS: docs/technical/phase6/evidence-6.2c-final/SHA256SUMS; İçerik SHA-256 referansı: docs/technical/phase6/evidence-6.2c-final/SHA256SUMS |
| `docs/technical/phase6/evidence-6.2c-final/trybuild-flush-snapshot.txt` | KAPSAMLI / SHA256SUMS: docs/technical/phase6/evidence-6.2c-final/SHA256SUMS; İçerik SHA-256 referansı: docs/technical/phase6/evidence-6.2c-final/SHA256SUMS |
| `docs/technical/phase6/evidence-6.2c-final/trybuild-rust195-audit.txt` | KAPSAMLI / SHA256SUMS: docs/technical/phase6/evidence-6.2c-final/SHA256SUMS; İçerik SHA-256 referansı: docs/technical/phase6/evidence-6.2c-final/SHA256SUMS |
| `docs/technical/phase6/evidence-6.2c-final/trybuild-rust195-policy.txt` | KAPSAMLI / SHA256SUMS: docs/technical/phase6/evidence-6.2c-final/SHA256SUMS; İçerik SHA-256 referansı: docs/technical/phase6/evidence-6.2c-final/SHA256SUMS |
| `docs/technical/phase6/evidence-6.2c-final/trybuild-rust195-protocol.txt` | KAPSAMLI / SHA256SUMS: docs/technical/phase6/evidence-6.2c-final/SHA256SUMS; İçerik SHA-256 referansı: docs/technical/phase6/evidence-6.2c-final/SHA256SUMS |
| `docs/technical/phase6/evidence-6.2c-final/unused-approval-cancel.txt` | KAPSAMLI / SHA256SUMS: docs/technical/phase6/evidence-6.2c-final/SHA256SUMS; İçerik SHA-256 referansı: docs/technical/phase6/evidence-6.2c-final/SHA256SUMS |
| `docs/technical/phase6/evidence-6.2c-final/upstream-write-fault.txt` | KAPSAMLI / SHA256SUMS: docs/technical/phase6/evidence-6.2c-final/SHA256SUMS; İçerik SHA-256 referansı: docs/technical/phase6/evidence-6.2c-final/SHA256SUMS |
| `docs/technical/phase6/evidence-6.2c-final/workspace-baseline.txt` | KAPSAMLI / SHA256SUMS: docs/technical/phase6/evidence-6.2c-final/SHA256SUMS; İçerik SHA-256 referansı: docs/technical/phase6/evidence-6.2c-final/SHA256SUMS |
| `docs/technical/phase6/evidence-6.2c-final/workspace-c1-before-option-path.txt` | KAPSAMLI / SHA256SUMS: docs/technical/phase6/evidence-6.2c-final/SHA256SUMS; İçerik SHA-256 referansı: docs/technical/phase6/evidence-6.2c-final/SHA256SUMS |
| `docs/technical/phase6/evidence-6.2c-final/workspace-c1-fifth.txt` | KAPSAMLI / SHA256SUMS: docs/technical/phase6/evidence-6.2c-final/SHA256SUMS; İçerik SHA-256 referansı: docs/technical/phase6/evidence-6.2c-final/SHA256SUMS |
| `docs/technical/phase6/evidence-6.2c-final/workspace-c1-fourth.txt` | KAPSAMLI / SHA256SUMS: docs/technical/phase6/evidence-6.2c-final/SHA256SUMS; İçerik SHA-256 referansı: docs/technical/phase6/evidence-6.2c-final/SHA256SUMS |
| `docs/technical/phase6/evidence-6.2c-final/workspace-c1-initial.txt` | KAPSAMLI / SHA256SUMS: docs/technical/phase6/evidence-6.2c-final/SHA256SUMS; İçerik SHA-256 referansı: docs/technical/phase6/evidence-6.2c-final/SHA256SUMS |
| `docs/technical/phase6/evidence-6.2c-final/workspace-c1-second.txt` | KAPSAMLI / SHA256SUMS: docs/technical/phase6/evidence-6.2c-final/SHA256SUMS; İçerik SHA-256 referansı: docs/technical/phase6/evidence-6.2c-final/SHA256SUMS |
| `docs/technical/phase6/evidence-6.2c-final/workspace-c1-third.txt` | KAPSAMLI / SHA256SUMS: docs/technical/phase6/evidence-6.2c-final/SHA256SUMS; İçerik SHA-256 referansı: docs/technical/phase6/evidence-6.2c-final/SHA256SUMS |
| `docs/technical/phase6/evidence-6.2c-final/workspace-c1.txt` | KAPSAMLI / SHA256SUMS: docs/technical/phase6/evidence-6.2c-final/SHA256SUMS; İçerik SHA-256 referansı: docs/technical/phase6/evidence-6.2c-final/SHA256SUMS |
| `docs/technical/phase6/evidence-6.2c-final/workspace-c2-final.txt` | KAPSAMLI / SHA256SUMS: docs/technical/phase6/evidence-6.2c-final/SHA256SUMS; İçerik SHA-256 referansı: docs/technical/phase6/evidence-6.2c-final/SHA256SUMS |
| `docs/technical/phase6/evidence-6.2c-final/workspace-c2-initial.txt` | KAPSAMLI / SHA256SUMS: docs/technical/phase6/evidence-6.2c-final/SHA256SUMS; İçerik SHA-256 referansı: docs/technical/phase6/evidence-6.2c-final/SHA256SUMS |
| `docs/technical/phase6/evidence-6.2c-final/workspace-c2.txt` | KAPSAMLI / SHA256SUMS: docs/technical/phase6/evidence-6.2c-final/SHA256SUMS; İçerik SHA-256 referansı: docs/technical/phase6/evidence-6.2c-final/SHA256SUMS |
| `docs/technical/phase6/evidence-6.2c-final/workspace-final-environment.txt` | KAPSAMLI / SHA256SUMS: docs/technical/phase6/evidence-6.2c-final/SHA256SUMS; İçerik SHA-256 referansı: docs/technical/phase6/evidence-6.2c-final/SHA256SUMS |
| `docs/technical/phase6/evidence-6.2c-final/workspace-final.txt` | KAPSAMLI / SHA256SUMS: docs/technical/phase6/evidence-6.2c-final/SHA256SUMS; İçerik SHA-256 referansı: docs/technical/phase6/evidence-6.2c-final/SHA256SUMS |
| `docs/technical/phase6/evidence-6.2c/byte-baseline.txt` | KAPSAMLI / SHA256SUMS: docs/technical/phase6/evidence-6.2c/SHA256SUMS; İçerik SHA-256 referansı: docs/technical/phase6/evidence-6.2c/SHA256SUMS |
| `docs/technical/phase6/evidence-6.2c/clippy.txt` | KAPSAMLI / SHA256SUMS: docs/technical/phase6/evidence-6.2c/SHA256SUMS; İçerik SHA-256 referansı: docs/technical/phase6/evidence-6.2c/SHA256SUMS |
| `docs/technical/phase6/evidence-6.2c/mysql-baseline.txt` | KAPSAMLI / SHA256SUMS: docs/technical/phase6/evidence-6.2c/SHA256SUMS; İçerik SHA-256 referansı: docs/technical/phase6/evidence-6.2c/SHA256SUMS |
| `docs/technical/phase6/evidence-6.2c/private-key-scan.txt` | KAPSAMLI / SHA256SUMS: docs/technical/phase6/evidence-6.2c/SHA256SUMS; İçerik SHA-256 referansı: docs/technical/phase6/evidence-6.2c/SHA256SUMS |
| `docs/technical/phase6/evidence-6.2c/receipt-candidate-final.txt` | KAPSAMLI / SHA256SUMS: docs/technical/phase6/evidence-6.2c/SHA256SUMS; İçerik SHA-256 referansı: docs/technical/phase6/evidence-6.2c/SHA256SUMS |
| `docs/technical/phase6/evidence-6.2c/receipt-candidate-initial.txt` | KAPSAMLI / SHA256SUMS: docs/technical/phase6/evidence-6.2c/SHA256SUMS; İçerik SHA-256 referansı: docs/technical/phase6/evidence-6.2c/SHA256SUMS |
| `docs/technical/phase6/evidence-6.2c/receipt-candidate-rust195.txt` | KAPSAMLI / SHA256SUMS: docs/technical/phase6/evidence-6.2c/SHA256SUMS; İçerik SHA-256 referansı: docs/technical/phase6/evidence-6.2c/SHA256SUMS |
| `docs/technical/phase6/evidence-6.2c/reproduction/receipt-candidate.txt` | KAPSAMLI / SHA256SUMS: docs/technical/phase6/evidence-6.2c/SHA256SUMS; İçerik SHA-256 referansı: docs/technical/phase6/evidence-6.2c/SHA256SUMS |
| `docs/technical/phase6/evidence-6.2c/workspace-baseline.txt` | KAPSAMLI / SHA256SUMS: docs/technical/phase6/evidence-6.2c/SHA256SUMS; İçerik SHA-256 referansı: docs/technical/phase6/evidence-6.2c/SHA256SUMS |
| `docs/technical/phase6/evidence-6.2c/workspace-final.txt` | KAPSAMLI / SHA256SUMS: docs/technical/phase6/evidence-6.2c/SHA256SUMS; İçerik SHA-256 referansı: docs/technical/phase6/evidence-6.2c/SHA256SUMS |
| `docs/technical/phase6/evidence-6.2c0/cargo-tree-audit.txt` | KAPSAMLI / SHA256SUMS: docs/technical/phase6/evidence-6.2c0/SHA256SUMS; İçerik SHA-256 referansı: docs/technical/phase6/evidence-6.2c0/SHA256SUMS |
| `docs/technical/phase6/evidence-6.2c0/cargo-tree-policy.txt` | KAPSAMLI / SHA256SUMS: docs/technical/phase6/evidence-6.2c0/SHA256SUMS; İçerik SHA-256 referansı: docs/technical/phase6/evidence-6.2c0/SHA256SUMS |
| `docs/technical/phase6/evidence-6.2c0/cargo-tree-protocol.txt` | KAPSAMLI / SHA256SUMS: docs/technical/phase6/evidence-6.2c0/SHA256SUMS; İçerik SHA-256 referansı: docs/technical/phase6/evidence-6.2c0/SHA256SUMS |
| `docs/technical/phase6/evidence-6.2c0/check-checkpoint-notification.txt` | KAPSAMLI / SHA256SUMS: docs/technical/phase6/evidence-6.2c0/SHA256SUMS; İçerik SHA-256 referansı: docs/technical/phase6/evidence-6.2c0/SHA256SUMS |
| `docs/technical/phase6/evidence-6.2c0/check-final.txt` | KAPSAMLI / SHA256SUMS: docs/technical/phase6/evidence-6.2c0/SHA256SUMS; İçerik SHA-256 referansı: docs/technical/phase6/evidence-6.2c0/SHA256SUMS |
| `docs/technical/phase6/evidence-6.2c0/check-initial.txt` | KAPSAMLI / SHA256SUMS: docs/technical/phase6/evidence-6.2c0/SHA256SUMS; İçerik SHA-256 referansı: docs/technical/phase6/evidence-6.2c0/SHA256SUMS |
| `docs/technical/phase6/evidence-6.2c0/clippy-before-checkpoint-hook.txt` | KAPSAMLI / SHA256SUMS: docs/technical/phase6/evidence-6.2c0/SHA256SUMS; İçerik SHA-256 referansı: docs/technical/phase6/evidence-6.2c0/SHA256SUMS |
| `docs/technical/phase6/evidence-6.2c0/clippy.txt` | KAPSAMLI / SHA256SUMS: docs/technical/phase6/evidence-6.2c0/SHA256SUMS; İçerik SHA-256 referansı: docs/technical/phase6/evidence-6.2c0/SHA256SUMS |
| `docs/technical/phase6/evidence-6.2c0/core-tests-initial.txt` | KAPSAMLI / SHA256SUMS: docs/technical/phase6/evidence-6.2c0/SHA256SUMS; İçerik SHA-256 referansı: docs/technical/phase6/evidence-6.2c0/SHA256SUMS |
| `docs/technical/phase6/evidence-6.2c0/crash-hooks.txt` | KAPSAMLI / SHA256SUMS: docs/technical/phase6/evidence-6.2c0/SHA256SUMS; İçerik SHA-256 referansı: docs/technical/phase6/evidence-6.2c0/SHA256SUMS |
| `docs/technical/phase6/evidence-6.2c0/forged-boundary-initial.txt` | KAPSAMLI / SHA256SUMS: docs/technical/phase6/evidence-6.2c0/SHA256SUMS; İçerik SHA-256 referansı: docs/technical/phase6/evidence-6.2c0/SHA256SUMS |
| `docs/technical/phase6/evidence-6.2c0/live-transport-final.txt` | KAPSAMLI / Dosya içinde imzalı/zincirli audit kayıtları (signature/previous_hash/event_hash alanları); tamamı korunur; SHA256SUMS: docs/technical/phase6/evidence-6.2c0/SHA256SUMS; İçerik SHA-256 referansı: docs/technical/phase6/evidence-6.2c0/SHA256SUMS |
| `docs/technical/phase6/evidence-6.2c0/live-transport-tests.txt` | KAPSAMLI / Dosya içinde imzalı/zincirli audit kayıtları (signature/previous_hash/event_hash alanları); tamamı korunur; SHA256SUMS: docs/technical/phase6/evidence-6.2c0/SHA256SUMS; İçerik SHA-256 referansı: docs/technical/phase6/evidence-6.2c0/SHA256SUMS |
| `docs/technical/phase6/evidence-6.2c0/mysql-baseline.txt` | KAPSAMLI / SHA256SUMS: docs/technical/phase6/evidence-6.2c0/SHA256SUMS; İçerik SHA-256 referansı: docs/technical/phase6/evidence-6.2c0/SHA256SUMS |
| `docs/technical/phase6/evidence-6.2c0/mysql-final-before-checkpoint-hook.txt` | KAPSAMLI / SHA256SUMS: docs/technical/phase6/evidence-6.2c0/SHA256SUMS; İçerik SHA-256 referansı: docs/technical/phase6/evidence-6.2c0/SHA256SUMS |
| `docs/technical/phase6/evidence-6.2c0/mysql-final.txt` | KAPSAMLI / SHA256SUMS: docs/technical/phase6/evidence-6.2c0/SHA256SUMS; İçerik SHA-256 referansı: docs/technical/phase6/evidence-6.2c0/SHA256SUMS |
| `docs/technical/phase6/evidence-6.2c0/negative-public-constructor-six-fixtures.txt` | KAPSAMLI / SHA256SUMS: docs/technical/phase6/evidence-6.2c0/SHA256SUMS; İçerik SHA-256 referansı: docs/technical/phase6/evidence-6.2c0/SHA256SUMS |
| `docs/technical/phase6/evidence-6.2c0/negative-public-constructor.txt` | KAPSAMLI / SHA256SUMS: docs/technical/phase6/evidence-6.2c0/SHA256SUMS; İçerik SHA-256 referansı: docs/technical/phase6/evidence-6.2c0/SHA256SUMS |
| `docs/technical/phase6/evidence-6.2c0/policy-trybuild-initial.txt` | KAPSAMLI / SHA256SUMS: docs/technical/phase6/evidence-6.2c0/SHA256SUMS; İçerik SHA-256 referansı: docs/technical/phase6/evidence-6.2c0/SHA256SUMS |
| `docs/technical/phase6/evidence-6.2c0/receipt-checkpoint-initial.txt` | KAPSAMLI / SHA256SUMS: docs/technical/phase6/evidence-6.2c0/SHA256SUMS; İçerik SHA-256 referansı: docs/technical/phase6/evidence-6.2c0/SHA256SUMS |
| `docs/technical/phase6/evidence-6.2c0/receipt-final.txt` | KAPSAMLI / SHA256SUMS: docs/technical/phase6/evidence-6.2c0/SHA256SUMS; İçerik SHA-256 referansı: docs/technical/phase6/evidence-6.2c0/SHA256SUMS |
| `docs/technical/phase6/evidence-6.2c0/receipt-initial.txt` | KAPSAMLI / SHA256SUMS: docs/technical/phase6/evidence-6.2c0/SHA256SUMS; İçerik SHA-256 referansı: docs/technical/phase6/evidence-6.2c0/SHA256SUMS |
| `docs/technical/phase6/evidence-6.2c0/receipt-literal-rust195.txt` | KAPSAMLI / SHA256SUMS: docs/technical/phase6/evidence-6.2c0/SHA256SUMS; İçerik SHA-256 referansı: docs/technical/phase6/evidence-6.2c0/SHA256SUMS |
| `docs/technical/phase6/evidence-6.2c0/receipt-literal-snapshot.txt` | KAPSAMLI / SHA256SUMS: docs/technical/phase6/evidence-6.2c0/SHA256SUMS; İçerik SHA-256 referansı: docs/technical/phase6/evidence-6.2c0/SHA256SUMS |
| `docs/technical/phase6/evidence-6.2c0/receipt-trybuild-portable-snapshots.txt` | KAPSAMLI / SHA256SUMS: docs/technical/phase6/evidence-6.2c0/SHA256SUMS; İçerik SHA-256 referansı: docs/technical/phase6/evidence-6.2c0/SHA256SUMS |
| `docs/technical/phase6/evidence-6.2c0/receipt-trybuild-rust195-snapshots.txt` | KAPSAMLI / SHA256SUMS: docs/technical/phase6/evidence-6.2c0/SHA256SUMS; İçerik SHA-256 referansı: docs/technical/phase6/evidence-6.2c0/SHA256SUMS |
| `docs/technical/phase6/evidence-6.2c0/receipt-trybuild-stable-final.txt` | KAPSAMLI / SHA256SUMS: docs/technical/phase6/evidence-6.2c0/SHA256SUMS; İçerik SHA-256 referansı: docs/technical/phase6/evidence-6.2c0/SHA256SUMS |
| `docs/technical/phase6/evidence-6.2c0/receipt-trybuild-stable.txt` | KAPSAMLI / SHA256SUMS: docs/technical/phase6/evidence-6.2c0/SHA256SUMS; İçerik SHA-256 referansı: docs/technical/phase6/evidence-6.2c0/SHA256SUMS |
| `docs/technical/phase6/evidence-6.2c0/summary-incomplete-workspace.txt` | KAPSAMLI / SHA256SUMS: docs/technical/phase6/evidence-6.2c0/SHA256SUMS; İçerik SHA-256 referansı: docs/technical/phase6/evidence-6.2c0/SHA256SUMS |
| `docs/technical/phase6/evidence-6.2c0/trybuild-rust195-axis-audit-before-checkpoint-hook.txt` | KAPSAMLI / SHA256SUMS: docs/technical/phase6/evidence-6.2c0/SHA256SUMS; İçerik SHA-256 referansı: docs/technical/phase6/evidence-6.2c0/SHA256SUMS |
| `docs/technical/phase6/evidence-6.2c0/trybuild-rust195-axis-audit-before-literal.txt` | KAPSAMLI / SHA256SUMS: docs/technical/phase6/evidence-6.2c0/SHA256SUMS; İçerik SHA-256 referansı: docs/technical/phase6/evidence-6.2c0/SHA256SUMS |
| `docs/technical/phase6/evidence-6.2c0/trybuild-rust195-axis-audit-initial.txt` | KAPSAMLI / SHA256SUMS: docs/technical/phase6/evidence-6.2c0/SHA256SUMS; İçerik SHA-256 referansı: docs/technical/phase6/evidence-6.2c0/SHA256SUMS |
| `docs/technical/phase6/evidence-6.2c0/trybuild-rust195-axis-audit.txt` | KAPSAMLI / SHA256SUMS: docs/technical/phase6/evidence-6.2c0/SHA256SUMS; İçerik SHA-256 referansı: docs/technical/phase6/evidence-6.2c0/SHA256SUMS |
| `docs/technical/phase6/evidence-6.2c0/trybuild-rust195-axis-policy-before-checkpoint-hook.txt` | KAPSAMLI / SHA256SUMS: docs/technical/phase6/evidence-6.2c0/SHA256SUMS; İçerik SHA-256 referansı: docs/technical/phase6/evidence-6.2c0/SHA256SUMS |
| `docs/technical/phase6/evidence-6.2c0/trybuild-rust195-axis-policy.txt` | KAPSAMLI / SHA256SUMS: docs/technical/phase6/evidence-6.2c0/SHA256SUMS; İçerik SHA-256 referansı: docs/technical/phase6/evidence-6.2c0/SHA256SUMS |
| `docs/technical/phase6/evidence-6.2c0/trybuild-rust195-protocol-mysql-before-checkpoint-hook.txt` | KAPSAMLI / SHA256SUMS: docs/technical/phase6/evidence-6.2c0/SHA256SUMS; İçerik SHA-256 referansı: docs/technical/phase6/evidence-6.2c0/SHA256SUMS |
| `docs/technical/phase6/evidence-6.2c0/trybuild-rust195-protocol-mysql.txt` | KAPSAMLI / SHA256SUMS: docs/technical/phase6/evidence-6.2c0/SHA256SUMS; İçerik SHA-256 referansı: docs/technical/phase6/evidence-6.2c0/SHA256SUMS |
| `docs/technical/phase6/evidence-6.2c0/wal-after.txt` | KAPSAMLI / SHA256SUMS: docs/technical/phase6/evidence-6.2c0/SHA256SUMS; İçerik SHA-256 referansı: docs/technical/phase6/evidence-6.2c0/SHA256SUMS |
| `docs/technical/phase6/evidence-6.2c0/wal-before.txt` | KAPSAMLI / SHA256SUMS: docs/technical/phase6/evidence-6.2c0/SHA256SUMS; İçerik SHA-256 referansı: docs/technical/phase6/evidence-6.2c0/SHA256SUMS |
| `docs/technical/phase6/evidence-6.2c0/workspace-baseline.txt` | KAPSAMLI / SHA256SUMS: docs/technical/phase6/evidence-6.2c0/SHA256SUMS; İçerik SHA-256 referansı: docs/technical/phase6/evidence-6.2c0/SHA256SUMS |
| `docs/technical/phase6/evidence-6.2c0/workspace-before-portable-snapshots.txt` | KAPSAMLI / SHA256SUMS: docs/technical/phase6/evidence-6.2c0/SHA256SUMS; İçerik SHA-256 referansı: docs/technical/phase6/evidence-6.2c0/SHA256SUMS |
| `docs/technical/phase6/evidence-6.2c0/workspace-final-before-checkpoint-hook.txt` | KAPSAMLI / SHA256SUMS: docs/technical/phase6/evidence-6.2c0/SHA256SUMS; İçerik SHA-256 referansı: docs/technical/phase6/evidence-6.2c0/SHA256SUMS |
| `docs/technical/phase6/evidence-6.2c0/workspace-final-before-literal.txt` | KAPSAMLI / SHA256SUMS: docs/technical/phase6/evidence-6.2c0/SHA256SUMS; İçerik SHA-256 referansı: docs/technical/phase6/evidence-6.2c0/SHA256SUMS |
| `docs/technical/phase6/evidence-6.2c0/workspace-final.txt` | KAPSAMLI / SHA256SUMS: docs/technical/phase6/evidence-6.2c0/SHA256SUMS; İçerik SHA-256 referansı: docs/technical/phase6/evidence-6.2c0/SHA256SUMS |
| `docs/technical/phase6/evidence-6.3a/00-start.txt` | KAPSAMLI / SHA256SUMS: docs/technical/phase6/evidence-6.3a/SHA256SUMS; İçerik SHA-256 referansı: docs/technical/phase6/evidence-6.3a/SHA256SUMS |
| `docs/technical/phase6/evidence-6.3a/00a-initial-tool-transcript.txt` | KAPSAMLI / SHA256SUMS: docs/technical/phase6/evidence-6.3a/SHA256SUMS; İçerik SHA-256 referansı: docs/technical/phase6/evidence-6.3a/SHA256SUMS |
| `docs/technical/phase6/evidence-6.3a/01-workspace-baseline.txt` | KAPSAMLI / SHA256SUMS: docs/technical/phase6/evidence-6.3a/SHA256SUMS; İçerik SHA-256 referansı: docs/technical/phase6/evidence-6.3a/SHA256SUMS |
| `docs/technical/phase6/evidence-6.3a/04-workspace-venv.txt` | KAPSAMLI / SHA256SUMS: docs/technical/phase6/evidence-6.3a/SHA256SUMS; İçerik SHA-256 referansı: docs/technical/phase6/evidence-6.3a/SHA256SUMS |
| `docs/technical/phase6/evidence-6.3a/05-probe.txt` | KAPSAMLI / SHA256SUMS: docs/technical/phase6/evidence-6.3a/SHA256SUMS; İçerik SHA-256 referansı: docs/technical/phase6/evidence-6.3a/SHA256SUMS |
| `docs/technical/phase6/evidence-6.3a/05b-probe.txt` | KAPSAMLI / SHA256SUMS: docs/technical/phase6/evidence-6.3a/SHA256SUMS; İçerik SHA-256 referansı: docs/technical/phase6/evidence-6.3a/SHA256SUMS |
| `docs/technical/phase6/evidence-6.3a/06-wire-long-data.txt` | KAPSAMLI / SHA256SUMS: docs/technical/phase6/evidence-6.3a/SHA256SUMS; İçerik SHA-256 referansı: docs/technical/phase6/evidence-6.3a/SHA256SUMS |
| `docs/technical/phase6/evidence-6.3a/07-probe-current-build.txt` | KAPSAMLI / SHA256SUMS: docs/technical/phase6/evidence-6.3a/SHA256SUMS; İçerik SHA-256 referansı: docs/technical/phase6/evidence-6.3a/SHA256SUMS |
| `docs/technical/phase6/evidence-6.3a/08-focused-tests.txt` | KAPSAMLI / SHA256SUMS: docs/technical/phase6/evidence-6.3a/SHA256SUMS; İçerik SHA-256 referansı: docs/technical/phase6/evidence-6.3a/SHA256SUMS |
| `docs/technical/phase6/evidence-6.3a/09-baseline-summary.txt` | KAPSAMLI / SHA256SUMS: docs/technical/phase6/evidence-6.3a/SHA256SUMS; İçerik SHA-256 referansı: docs/technical/phase6/evidence-6.3a/SHA256SUMS |
| `docs/technical/phase7/evidence-7c/checks.py` | KAPSAMLI / Sert dur kuralı: çalıştırılabilir Python/shell kaynak betiği; kod korunur |
| `docs/technical/phase8/evidence-8b0/wire-final.txt` | KAPSAMLI / Dosya içinde imzalı/zincirli audit kayıtları (signature/previous_hash/event_hash alanları); tamamı korunur |
| `docs/technical/phase8/evidence-8b0/wire-restored.txt` | KAPSAMLI / Dosya içinde imzalı/zincirli audit kayıtları (signature/previous_hash/event_hash alanları); tamamı korunur |
| `docs/technical/phase8/evidence-8b0/workspace-01.txt` | KAPSAMLI / Dosya içinde imzalı/zincirli audit kayıtları (signature/previous_hash/event_hash alanları); tamamı korunur |
| `docs/technical/phase8/evidence-8b1b/clippy.txt` | KAPSAMLI / İçerik SHA-256 referansı: docs/technical/phase6/evidence-6.2c/SHA256SUMS |
| `docs/technical/phase8/evidence-8b1c/ci-13-11/repro-persistent-env.py` | KAPSAMLI / Sert dur kuralı: çalıştırılabilir Python/shell kaynak betiği; kod korunur |
| `docs/technical/phase8/evidence-8b1c/test-036-http-pgwire-fixture-raw.txt` | KAPSAMLI / Dosya içinde imzalı/zincirli audit kayıtları (signature/previous_hash/event_hash alanları); tamamı korunur |
| `docs/technical/phase8/evidence-8b1c/test-037-http-pgwire-fixture-fixed-raw.txt` | KAPSAMLI / Dosya içinde imzalı/zincirli audit kayıtları (signature/previous_hash/event_hash alanları); tamamı korunur |
| `docs/technical/phase8/evidence-8b1c/test-038-workspace-stop-state-raw.txt` | KAPSAMLI / Dosya içinde imzalı/zincirli audit kayıtları (signature/previous_hash/event_hash alanları); tamamı korunur |
| `docs/technical/phase8/evidence-8b1c/test-041-workspace-final-raw.txt` | KAPSAMLI / Dosya içinde imzalı/zincirli audit kayıtları (signature/previous_hash/event_hash alanları); tamamı korunur |
| `docs/technical/phase8/evidence-8b1c/test-044-lifecycle-dryrun-lib-raw.txt` | KAPSAMLI / Dosya içinde imzalı/zincirli audit kayıtları (signature/previous_hash/event_hash alanları); tamamı korunur |
| `docs/technical/phase8/evidence-8b1c/test-049-policy-only-lib-raw.txt` | KAPSAMLI / Dosya içinde imzalı/zincirli audit kayıtları (signature/previous_hash/event_hash alanları); tamamı korunur |
| `docs/technical/phase8/evidence-8b1c/test-050-pgwire-catalog-proof-raw.txt` | KAPSAMLI / Dosya içinde imzalı/zincirli audit kayıtları (signature/previous_hash/event_hash alanları); tamamı korunur |
| `docs/technical/phase8/evidence-8b1c/test-051-prepared-harness-equality-raw.txt` | KAPSAMLI / Dosya içinde imzalı/zincirli audit kayıtları (signature/previous_hash/event_hash alanları); tamamı korunur |
| `docs/technical/phase8/evidence-8b1c/test-055-restored-lib-raw.txt` | KAPSAMLI / Dosya içinde imzalı/zincirli audit kayıtları (signature/previous_hash/event_hash alanları); tamamı korunur |
| `docs/technical/phase8/evidence-8b2/fixture.py` | KAPSAMLI / Sert dur kuralı: çalıştırılabilir Python/shell kaynak betiği; kod korunur |
| `docs/technical/phase8/evidence-8b2/run-negative-controls-c.sh` | KAPSAMLI / Sert dur kuralı: çalıştırılabilir Python/shell kaynak betiği; kod korunur |
| `docs/technical/phase8/evidence-8b2/run-negative-controls-d.sh` | KAPSAMLI / Sert dur kuralı: çalıştırılabilir Python/shell kaynak betiği; kod korunur |
| `docs/technical/phase8/evidence-8b2/run-negative-controls.sh` | KAPSAMLI / Sert dur kuralı: çalıştırılabilir Python/shell kaynak betiği; kod korunur |
| `docs/technical/phase8/evidence-pg-cte-fix/00-draft-compile.txt` | KAPSAMLI / SHA256SUMS: docs/technical/phase8/evidence-pg-cte-fix/SHA256SUMS; İçerik SHA-256 referansı: docs/technical/phase8/evidence-pg-cte-fix/SHA256SUMS |
| `docs/technical/phase8/evidence-pg-cte-fix/04-golden-before.txt` | KAPSAMLI / SHA256SUMS: docs/technical/phase8/evidence-pg-cte-fix/SHA256SUMS; İçerik SHA-256 referansı: docs/technical/phase8/evidence-pg-cte-fix/SHA256SUMS |
| `docs/technical/phase8/evidence-pg-cte-fix/05-before-probe.txt` | KAPSAMLI / SHA256SUMS: docs/technical/phase8/evidence-pg-cte-fix/SHA256SUMS; İçerik SHA-256 referansı: docs/technical/phase8/evidence-pg-cte-fix/SHA256SUMS |
| `docs/technical/phase8/evidence-pg-cte-fix/06-after-regression.txt` | KAPSAMLI / SHA256SUMS: docs/technical/phase8/evidence-pg-cte-fix/SHA256SUMS; İçerik SHA-256 referansı: docs/technical/phase8/evidence-pg-cte-fix/SHA256SUMS |
| `docs/technical/phase8/evidence-pg-cte-fix/07-negative-control.txt` | KAPSAMLI / SHA256SUMS: docs/technical/phase8/evidence-pg-cte-fix/SHA256SUMS; İçerik SHA-256 referansı: docs/technical/phase8/evidence-pg-cte-fix/SHA256SUMS |
| `docs/technical/phase8/evidence-pg-cte-fix/08-workspace-first.txt` | KAPSAMLI / SHA256SUMS: docs/technical/phase8/evidence-pg-cte-fix/SHA256SUMS; İçerik SHA-256 referansı: docs/technical/phase8/evidence-pg-cte-fix/SHA256SUMS |
| `docs/technical/phase8/evidence-pg-cte-fix/10-wire-tests-corrected.txt` | KAPSAMLI / Dosya içinde imzalı/zincirli audit kayıtları (signature/previous_hash/event_hash alanları); tamamı korunur; SHA256SUMS: docs/technical/phase8/evidence-pg-cte-fix/SHA256SUMS; İçerik SHA-256 referansı: docs/technical/phase8/evidence-pg-cte-fix/SHA256SUMS |
| `docs/technical/phase8/evidence-pg-cte-fix/10-wire-tests.txt` | KAPSAMLI / Dosya içinde imzalı/zincirli audit kayıtları (signature/previous_hash/event_hash alanları); tamamı korunur; SHA256SUMS: docs/technical/phase8/evidence-pg-cte-fix/SHA256SUMS; İçerik SHA-256 referansı: docs/technical/phase8/evidence-pg-cte-fix/SHA256SUMS |
| `docs/technical/phase8/evidence-pg-cte-fix/11-workspace-final.txt` | KAPSAMLI / SHA256SUMS: docs/technical/phase8/evidence-pg-cte-fix/SHA256SUMS; İçerik SHA-256 referansı: docs/technical/phase8/evidence-pg-cte-fix/SHA256SUMS |
| `docs/technical/phase8/evidence-pg-cte-fix/12-clippy.txt` | KAPSAMLI / SHA256SUMS: docs/technical/phase8/evidence-pg-cte-fix/SHA256SUMS; İçerik SHA-256 referansı: docs/technical/phase8/evidence-pg-cte-fix/SHA256SUMS |
| `docs/technical/phase8/evidence-pg-cte-fix/14-workspace-third.txt` | KAPSAMLI / SHA256SUMS: docs/technical/phase8/evidence-pg-cte-fix/SHA256SUMS; İçerik SHA-256 referansı: docs/technical/phase8/evidence-pg-cte-fix/SHA256SUMS |
| `docs/technical/phase8/evidence-pg-cte-fix/16-workspace-final.txt` | KAPSAMLI / SHA256SUMS: docs/technical/phase8/evidence-pg-cte-fix/SHA256SUMS; İçerik SHA-256 referansı: docs/technical/phase8/evidence-pg-cte-fix/SHA256SUMS |
| `docs/technical/phase8/evidence-pg-cte-fix/18-negative-integration.txt` | KAPSAMLI / SHA256SUMS: docs/technical/phase8/evidence-pg-cte-fix/SHA256SUMS; İçerik SHA-256 referansı: docs/technical/phase8/evidence-pg-cte-fix/SHA256SUMS |
| `docs/technical/phase8/evidence-pg-cte-fix/18-negative-wire.txt` | KAPSAMLI / SHA256SUMS: docs/technical/phase8/evidence-pg-cte-fix/SHA256SUMS; İçerik SHA-256 referansı: docs/technical/phase8/evidence-pg-cte-fix/SHA256SUMS |
| `docs/technical/phase8/evidence-pg-cte-fix/19-positive-integration.txt` | KAPSAMLI / SHA256SUMS: docs/technical/phase8/evidence-pg-cte-fix/SHA256SUMS; İçerik SHA-256 referansı: docs/technical/phase8/evidence-pg-cte-fix/SHA256SUMS |
| `docs/technical/phase8/evidence-pg-cte-fix/19-positive-wire.txt` | KAPSAMLI / Dosya içinde imzalı/zincirli audit kayıtları (signature/previous_hash/event_hash alanları); tamamı korunur; SHA256SUMS: docs/technical/phase8/evidence-pg-cte-fix/SHA256SUMS; İçerik SHA-256 referansı: docs/technical/phase8/evidence-pg-cte-fix/SHA256SUMS |
| `docs/technical/phase8/evidence-pg-cte-fix/20-identity.txt` | KAPSAMLI / SHA256SUMS: docs/technical/phase8/evidence-pg-cte-fix/SHA256SUMS; İçerik SHA-256 referansı: docs/technical/phase8/evidence-pg-cte-fix/SHA256SUMS |
| `docs/technical/phase8/evidence-pg-cte-fix/21-golden-mysql-after.txt` | KAPSAMLI / SHA256SUMS: docs/technical/phase8/evidence-pg-cte-fix/SHA256SUMS; İçerik SHA-256 referansı: docs/technical/phase8/evidence-pg-cte-fix/SHA256SUMS |
| `docs/technical/phase8/evidence-pg-cte-fix/21-golden-pg-after.txt` | KAPSAMLI / SHA256SUMS: docs/technical/phase8/evidence-pg-cte-fix/SHA256SUMS; İçerik SHA-256 referansı: docs/technical/phase8/evidence-pg-cte-fix/SHA256SUMS |
| `docs/technical/phase8/evidence-pg-cte-fix/22-clippy-final.txt` | KAPSAMLI / SHA256SUMS: docs/technical/phase8/evidence-pg-cte-fix/SHA256SUMS; İçerik SHA-256 referansı: docs/technical/phase8/evidence-pg-cte-fix/SHA256SUMS |

### Yeniden üretilebilen tek manifest

`docs/technical/phase6/evidence-6.3b/SHA256SUMS` yalnız aynı klasördeki 10 imzasız düz metin/exit kaydını hash eder. WAL, zincir, kaynak betik, fixture veya alt klasör içermez; başka bir hash/imza manifestine bağlı değildir. Bu açık istisna dışındaki manifestler ve kapsamları değiştirilmez.
Aynı SHA-256 aracı (`sha256sum`) ile, mevcut girdi sırası ve dosya adları korunarak yeniden üretildi. İlk satıra `# regenerated after local-path redaction` eklendi; `sha256sum -c` bu yorumu kabul eder. 10 girdiden yalnız aşağıdaki 3 hash değişti; kalan 7 hash aynıdır.

| Dosya | Eski SHA-256 | Yeni SHA-256 |
|---|---|---|
| `docs/technical/phase6/evidence-6.3b/01-workspace-baseline.txt` | `d68a5e4f0799c848eaf36ccbb5019e5b7fcf0b4e67a957543a50938b8402d6a9` | `b611eb0eba1e0138ed83df309aa90203a70d7b1ffaa68f9b0658c8c19582bdd8` |
| `docs/technical/phase6/evidence-6.3b/03-clippy.txt` | `3f7341fe5ac8b546bc7f914f2c13dc7a9f03377f9c3a289d38179926a49d43cd` | `d63db092ac0ff34b886780900b91db5db1e521c76a66a89ea824d34369c987e7` |
| `docs/technical/phase6/evidence-6.3b/04-workspace-final.txt` | `1b8322a099f08a06a21ef0b8fab057d19ccea74893a170e6425ef9376c865950` | `17914151bd83c0396c1666c90296eb88fe502d9faec674db2717f993ac7cb623` |

### Yol olmayan vl3 geçişleri (dokunulmadı)

Ev dizini eşleşmeleri maskelendikten sonra kalan her geçiş aşağıdadır; aynı satırdaki yol dışı geçişler de kapsanır. Prompt istisnası B uyarınca aranmış, eşleşme bulunmamıştır. İKİLİ dosya listesi boştur.

| Dosya:satır | Bağlam |
|---|---|
| `docs/technical/evidence-mysql-parse-state/40-pg-real-drivers-result.json:1` | nts/Codex/2026-12-09/devam-i-i-worktree-home-vl3/work/driver-venv/bin/python", "-m", "pytest", "tests/integration |
| `docs/technical/evidence-mysql-parse-state/52-prepared-count/result-ready.json:1` | nts/Codex/2026-12-09/devam-i-i-worktree-home-vl3/work/prepared-count-evidence"], "exit_code": 0} |
| `docs/technical/evidence-mysql-parse-state/52-prepared-count/result.json:1` | nts/Codex/2026-12-09/devam-i-i-worktree-home-vl3/work/prepared-count-evidence"], "exit_code": 101} |
| `docs/technical/evidence-mysql-parse-state/52-prepared-count/run-ready.log:2` | nts/Codex/2026-12-09/devam-i-i-worktree-home-vl3/work/prepared-count-check) |
| `docs/technical/evidence-mysql-parse-state/52-prepared-count/run-ready.log:6` | nts/Codex/2026-12-09/devam-i-i-worktree-home-vl3/work/prepared-count-evidence&#96; |
| `docs/technical/evidence-mysql-parse-state/52-prepared-count/run.log:22` | nts/Codex/2026-12-09/devam-i-i-worktree-home-vl3/work/prepared-count-check) |
| `docs/technical/evidence-mysql-parse-state/52-prepared-count/run.log:26` | nts/Codex/2026-12-09/devam-i-i-worktree-home-vl3/work/prepared-count-evidence&#96; |
| `docs/technical/evidence-mysql-parse-state/53-startup-threeway/startup-threeway-first-environment-failure.log:3` | nts/Codex/2026-12-09/devam-i-i-worktree-home-vl3/work/startup-threeway.py", line 52, in <module> |
| `docs/technical/evidence-mysql-parse-state/53-startup-threeway/startup-threeway-first-environment-failure.log:5` | nts/Codex/2026-12-09/devam-i-i-worktree-home-vl3/work/driver-venv/lib/python3.14/site-packages/pymysql/connection |
| `docs/technical/evidence-mysql-parse-state/53-startup-threeway/startup-threeway-first-environment-failure.log:8` | nts/Codex/2026-12-09/devam-i-i-worktree-home-vl3/work/driver-venv/lib/python3.14/site-packages/pymysql/connection |
| `docs/technical/evidence-mysql-parse-state/53-startup-threeway/startup-threeway-first-environment-failure.log:11` | nts/Codex/2026-12-09/devam-i-i-worktree-home-vl3/work/driver-venv/lib/python3.14/site-packages/pymysql/connection |
| `docs/technical/evidence-mysql-parse-state/53-startup-threeway/startup-threeway-first-environment-failure.log:13` | nts/Codex/2026-12-09/devam-i-i-worktree-home-vl3/work/driver-venv/lib/python3.14/site-packages/pymysql/_auth.py", |
| `docs/technical/evidence-mysql-parse-state/53-startup-threeway/startup-threeway-first-environment-failure.log:15` | nts/Codex/2026-12-09/devam-i-i-worktree-home-vl3/work/driver-venv/lib/python3.14/site-packages/pymysql/_auth.py", |
| `docs/technical/evidence-mysql-parse-state/80-base-prepared-count/result.json:10` | nts/Codex/2026-12-09/devam-i-i-worktree-home-vl3/work/prepared-count-base-evidence" |
| `docs/technical/evidence-mysql-parse-state/80-base-prepared-count/run.log:7` | nts/Codex/2026-12-09/devam-i-i-worktree-home-vl3/work/prepared-count-base-check) |
| `docs/technical/evidence-mysql-parse-state/80-base-prepared-count/run.log:11` | nts/Codex/2026-12-09/devam-i-i-worktree-home-vl3/work/prepared-count-base-evidence&#96; |
| `docs/technical/evidence-mysql-parse-state/87-postrebase-pg-drivers-result.json:3` | nts/Codex/2026-12-09/devam-i-i-worktree-home-vl3/work/driver-venv/bin/python", |
| `docs/technical/evidence-mysql-parse-state/90-postrebase-prepared-count/result.json:11` | nts/Codex/2026-12-09/devam-i-i-worktree-home-vl3/work/postrebase-prepared-count-evidence" |
| `docs/technical/evidence-mysql-parse-state/90-postrebase-prepared-count/run.log:20` | nts/Codex/2026-12-09/devam-i-i-worktree-home-vl3/work/prepared-count-check) |
| `docs/technical/evidence-mysql-parse-state/90-postrebase-prepared-count/run.log:22` | nts/Codex/2026-12-09/devam-i-i-worktree-home-vl3/work/postrebase-prepared-count-evidence&#96; |
| `docs/technical/evidence-mysql-parse-state/base-review/base-g1_jdbc_lifecycle_replay_e2e.json:22` | nts/Codex/2026-12-09/devam-i-i-worktree-home-vl3/work/base-check-target" |
| `docs/technical/evidence-mysql-parse-state/base-review/base-g1_jdbc_lifecycle_replay_e2e.log:352` | nts/Codex/2026-12-09/devam-i-i-worktree-home-vl3/work/base-check-target/debug/build/protocol-mysql/15d374f434978e |
| `docs/technical/evidence-mysql-parse-state/base-review/base-g3_go_modes_replay_e2e.json:22` | nts/Codex/2026-12-09/devam-i-i-worktree-home-vl3/work/base-check-target" |
| `docs/technical/evidence-mysql-parse-state/base-review/base-g3_go_modes_replay_e2e.log:4` | nts/Codex/2026-12-09/devam-i-i-worktree-home-vl3/work/base-check-target/debug/build/protocol-mysql/15d374f434978e |
| `docs/technical/evidence-mysql-parse-state/base-review/base-g3_pymysql_real_e2e.json:22` | nts/Codex/2026-12-09/devam-i-i-worktree-home-vl3/work/base-check-target" |
| `docs/technical/evidence-mysql-parse-state/base-review/base-g3_pymysql_real_e2e.log:4` | nts/Codex/2026-12-09/devam-i-i-worktree-home-vl3/work/base-check-target/debug/build/protocol-mysql/15d374f434978e |
| `docs/technical/evidence-mysql-parse-state/base-review/base-mutation_write_prepare_only_cannot_skip_execute_policy.log:6` | nts/Codex/2026-12-09/devam-i-i-worktree-home-vl3/work/base-check-target/debug/build/protocol-mysql/c41aa3accda415 |
| `docs/technical/evidence-mysql-parse-state/base-review/base-write_prepare_only_frame_forwarded_execute_denied_with_zero_bytes.log:8` | nts/Codex/2026-12-09/devam-i-i-worktree-home-vl3/work/base-check-target/debug/build/protocol-mysql/fd145d0e2661cf |
| `docs/technical/evidence-mysql-parse-state/base-review/patched-g1_jdbc_lifecycle_replay_e2e.json:22` | nts/Codex/2026-12-09/devam-i-i-worktree-home-vl3/work/base-check-target" |
| `docs/technical/evidence-mysql-parse-state/base-review/patched-g1_jdbc_lifecycle_replay_e2e.log:6` | nts/Codex/2026-12-09/devam-i-i-worktree-home-vl3/work/base-check-target/debug/build/protocol-mysql/f05f8b1e6b271c |
| `docs/technical/evidence-mysql-parse-state/base-review/patched-g3_go_modes_replay_e2e.json:22` | nts/Codex/2026-12-09/devam-i-i-worktree-home-vl3/work/base-check-target" |
| `docs/technical/evidence-mysql-parse-state/base-review/patched-g3_go_modes_replay_e2e.log:8` | nts/Codex/2026-12-09/devam-i-i-worktree-home-vl3/work/base-check-target/debug/build/protocol-mysql/f05f8b1e6b271c |
| `docs/technical/evidence-mysql-parse-state/base-review/patched-g3_pymysql_real_e2e.json:22` | nts/Codex/2026-12-09/devam-i-i-worktree-home-vl3/work/base-check-target" |
| `docs/technical/evidence-mysql-parse-state/base-review/patched-g3_pymysql_real_e2e.log:6` | nts/Codex/2026-12-09/devam-i-i-worktree-home-vl3/work/base-check-target/debug/build/protocol-mysql/f05f8b1e6b271c |
| `docs/technical/evidence-mysql-parse-state/base-review/patched-mutation_write_prepare_only_cannot_skip_execute_policy.log:6` | nts/Codex/2026-12-09/devam-i-i-worktree-home-vl3/work/base-check-target/debug/build/protocol-mysql/8a433554aa0131 |
| `docs/technical/evidence-mysql-parse-state/base-review/patched-write_prepare_only_frame_forwarded_execute_denied_with_zero_bytes.log:5` | nts/Codex/2026-12-09/devam-i-i-worktree-home-vl3/work/base-check-target/debug/build/protocol-mysql/f9d727a8d9feb3 |
| `docs/technical/phase7/evidence-7b/mysql-run/audit.wal:92` | t3kqqFEOHm8Zj2t8AVgAXMbqBnFMKSiq5vjBxLxnGsRWSvl3T+JQ9+q9UdCg==","previous_hash":"739b3e598e6c6fcdc66b66c343289569 |
| `docs/technical/phase8/evidence-8b0/pg-live-catalog.txt:1` |  this database system will be owned by user "vl3". |
| `docs/technical/phase8/evidence-8b0/pg-live-final.txt:1` |  this database system will be owned by user "vl3". |
| `docs/technical/phase8/evidence-8b0/pg-live.txt:1` |  this database system will be owned by user "vl3". |
| `docs/technical/phase8/evidence-8b1c/ci-13-11/repro-initdb.txt:1` | banı sistemine ait olan dosyaların sahibi "vl3" kullanıcısı olacaktır. |
| `docs/technical/phase8/evidence-8b1c/pg-initdb.txt:1` |  this database system will be owned by user "vl3". |
| `docs/technical/phase8/evidence-8b1c/repro-initdb.txt:1` |  this database system will be owned by user "vl3". |
| `docs/technical/phase8/evidence-8b2/harness-initdb.txt:1` | banı sistemine ait olan dosyaların sahibi "vl3" kullanıcısı olacaktır. |
| `docs/technical/phase8/evidence-pg-cte-fix/09-pg-engine.txt:1` |  this database system will be owned by user "vl3". |

Yalnız yol dışı vl3 içeren ilave dosyaların sınıfları (hiçbiri değiştirilmedi):
- `docs/technical/evidence-mysql-parse-state/40-pg-real-drivers-result.json`: DÜZ — yol dışı kullanıcı/çalışma klasörü metni
- `docs/technical/evidence-mysql-parse-state/52-prepared-count/result-ready.json`: DÜZ — yol dışı kullanıcı/çalışma klasörü metni
- `docs/technical/evidence-mysql-parse-state/52-prepared-count/result.json`: DÜZ — yol dışı kullanıcı/çalışma klasörü metni
- `docs/technical/evidence-mysql-parse-state/52-prepared-count/run-ready.log`: DÜZ — yol dışı kullanıcı/çalışma klasörü metni
- `docs/technical/evidence-mysql-parse-state/52-prepared-count/run.log`: DÜZ — yol dışı kullanıcı/çalışma klasörü metni
- `docs/technical/evidence-mysql-parse-state/53-startup-threeway/startup-threeway-first-environment-failure.log`: DÜZ — yol dışı kullanıcı/çalışma klasörü metni
- `docs/technical/evidence-mysql-parse-state/80-base-prepared-count/result.json`: DÜZ — yol dışı kullanıcı/çalışma klasörü metni
- `docs/technical/evidence-mysql-parse-state/80-base-prepared-count/run.log`: DÜZ — yol dışı kullanıcı/çalışma klasörü metni
- `docs/technical/evidence-mysql-parse-state/87-postrebase-pg-drivers-result.json`: DÜZ — yol dışı kullanıcı/çalışma klasörü metni
- `docs/technical/evidence-mysql-parse-state/90-postrebase-prepared-count/result.json`: DÜZ — yol dışı kullanıcı/çalışma klasörü metni
- `docs/technical/evidence-mysql-parse-state/90-postrebase-prepared-count/run.log`: DÜZ — yol dışı kullanıcı/çalışma klasörü metni
- `docs/technical/evidence-mysql-parse-state/base-review/base-g1_jdbc_lifecycle_replay_e2e.json`: DÜZ — yol dışı kullanıcı/çalışma klasörü metni
- `docs/technical/evidence-mysql-parse-state/base-review/base-g1_jdbc_lifecycle_replay_e2e.log`: DÜZ — yol dışı kullanıcı/çalışma klasörü metni
- `docs/technical/evidence-mysql-parse-state/base-review/base-g3_go_modes_replay_e2e.json`: DÜZ — yol dışı kullanıcı/çalışma klasörü metni
- `docs/technical/evidence-mysql-parse-state/base-review/base-g3_go_modes_replay_e2e.log`: DÜZ — yol dışı kullanıcı/çalışma klasörü metni
- `docs/technical/evidence-mysql-parse-state/base-review/base-g3_pymysql_real_e2e.json`: DÜZ — yol dışı kullanıcı/çalışma klasörü metni
- `docs/technical/evidence-mysql-parse-state/base-review/base-g3_pymysql_real_e2e.log`: DÜZ — yol dışı kullanıcı/çalışma klasörü metni
- `docs/technical/evidence-mysql-parse-state/base-review/base-mutation_write_prepare_only_cannot_skip_execute_policy.log`: DÜZ — yol dışı kullanıcı/çalışma klasörü metni
- `docs/technical/evidence-mysql-parse-state/base-review/base-write_prepare_only_frame_forwarded_execute_denied_with_zero_bytes.log`: DÜZ — yol dışı kullanıcı/çalışma klasörü metni
- `docs/technical/evidence-mysql-parse-state/base-review/patched-g1_jdbc_lifecycle_replay_e2e.json`: DÜZ — yol dışı kullanıcı/çalışma klasörü metni
- `docs/technical/evidence-mysql-parse-state/base-review/patched-g1_jdbc_lifecycle_replay_e2e.log`: DÜZ — yol dışı kullanıcı/çalışma klasörü metni
- `docs/technical/evidence-mysql-parse-state/base-review/patched-g3_go_modes_replay_e2e.json`: DÜZ — yol dışı kullanıcı/çalışma klasörü metni
- `docs/technical/evidence-mysql-parse-state/base-review/patched-g3_go_modes_replay_e2e.log`: DÜZ — yol dışı kullanıcı/çalışma klasörü metni
- `docs/technical/evidence-mysql-parse-state/base-review/patched-g3_pymysql_real_e2e.json`: DÜZ — yol dışı kullanıcı/çalışma klasörü metni
- `docs/technical/evidence-mysql-parse-state/base-review/patched-g3_pymysql_real_e2e.log`: DÜZ — yol dışı kullanıcı/çalışma klasörü metni
- `docs/technical/evidence-mysql-parse-state/base-review/patched-mutation_write_prepare_only_cannot_skip_execute_policy.log`: DÜZ — yol dışı kullanıcı/çalışma klasörü metni
- `docs/technical/evidence-mysql-parse-state/base-review/patched-write_prepare_only_frame_forwarded_execute_denied_with_zero_bytes.log`: DÜZ — yol dışı kullanıcı/çalışma klasörü metni
- `docs/technical/phase7/evidence-7b/mysql-run/audit.wal`: KAPSAMLI — audit WAL zinciri
- `docs/technical/phase8/evidence-8b0/pg-live-catalog.txt`: DÜZ — yol dışı kullanıcı/çalışma klasörü metni
- `docs/technical/phase8/evidence-8b0/pg-live-final.txt`: DÜZ — yol dışı kullanıcı/çalışma klasörü metni
- `docs/technical/phase8/evidence-8b0/pg-live.txt`: DÜZ — yol dışı kullanıcı/çalışma klasörü metni
- `docs/technical/phase8/evidence-8b1c/ci-13-11/repro-initdb.txt`: DÜZ — yol dışı kullanıcı/çalışma klasörü metni
- `docs/technical/phase8/evidence-8b1c/pg-initdb.txt`: DÜZ — yol dışı kullanıcı/çalışma klasörü metni
- `docs/technical/phase8/evidence-8b1c/repro-initdb.txt`: DÜZ — yol dışı kullanıcı/çalışma klasörü metni
- `docs/technical/phase8/evidence-8b2/harness-initdb.txt`: DÜZ — yol dışı kullanıcı/çalışma klasörü metni
- `docs/technical/phase8/evidence-pg-cte-fix/09-pg-engine.txt`: KAPSAMLI — docs/technical/phase8/evidence-pg-cte-fix/SHA256SUMS

## D. Doğrulama

### Kalan yerel yollar ve bayt koruması

`git grep -c -I "/home/"'vl3'`: 271 dosya, 1405 eşleşen satır, 2180 geçiş. Küme C listesindeki 271 dosyayla tam eşittir; raporun kendisinde kişisel ev öneki eşleşmesi yoktur.
Tüm DÜZ dosyalar izinli dönüşümle bayt eşit; korunan dosyaların SHA-256 değerleri main ile aynı. İzinli değişiklikler dışındaki bütün izlenen dosyalar main ile bayt eşit. Yol dışı vl3 geçişleri aynı dosya, satır ve bağlamda korunur. Manifestlerin tüm mevcut hash girdileri doğrulandı.

### Golden doğrulaması — 8A yöntemi

Canlı çıktı için `cargo test --workspace --test golden_decision_corpus -- --nocapture` çalıştırıldı (exit 0). Her protokolde ilk `GOLDEN_PG id=` / `GOLDEN_MYSQL id=` baytından itibaren alınan satırlar sıralandı, LF ile birleştirildi; sonda LF yok. Tarihsel kayıtların hash değerleri yerine mevcut test çıktısı kullanıldı.

- PG: 50 satır, `973ccdcc6c057e4316d01a810bf1a0bd52777dee2127c87d2c43ff95d0245eaa`; istenen hash ile aynı. Main golden fixture baytları korunuyor.
- MYSQL: 12 satır, `42712847432d49b389fdc2808b013ed357f8a27005f79573e2235fc85e290e90`; istenen hash ile aynı. Main golden fixture baytları korunuyor.

### fmt — ilk koşum

`cargo fmt --check`: main exit 0, temizlik dalı ilk koşum exit 0.

### clippy — ilk koşum

`cargo clippy --workspace -- -D warnings`: main exit 0, temizlik dalı ilk koşum exit 0.

### workspace testleri — ilk koşum

`cargo test --workspace`: main exit 101, temizlik dalı ilk koşum exit 101. Sonuçlar main ile aynı; test beklentisi, golden veya kaynak kod düzeltmesi yapılmadı.
Her iki ilk koşumda aynı test başarısız: `protocol-mysql::phase_g1_fixes::g1_downstream_strip_preferred_sends_no_sslrequest`. Neden: testin çağırdığı Python için `ModuleNotFoundError: No module named pymysql`. Her iki koşum da aynı noktada durduğundan sonraki workspace testlerinin tamamlandığı iddia edilmez. Bağımlılık yüklenmedi ve başarısızlık gizlemek için yeniden koşulmadı. Bu, temizlik öncesi main üzerinde ölçülen ortam eksikliğidir.

### Değişen yollar — main karşılaştırması

`git diff --stat main` aşağıdadır (rapor dahil). Bütün değişiklikler `docs/technical/` altındadır. Stat bloğu raporla birlikte tekrar hesaplanarak son dosya sayılarıyla eşleştiği doğrulandı.
```text
 docs/technical/REDACT_LOCAL_PATHS_REPORT.md        | 903 +++++++++++++++++++++
 .../activation-policies-final.log                  |   2 +-
 .../evidence-scoped-update/activation-policies.log |   8 +-
 docs/technical/evidence-scoped-update/e-build.log  |   2 +-
 .../e-clippy-all-targets-final.json                |   2 +-
 .../e-clippy-all-targets-final.log                 |   4 +-
 .../e-clippy-all-targets.log                       |  12 +-
 .../evidence-scoped-update/e-clippy-ci-final.json  |   2 +-
 .../evidence-scoped-update/e-clippy-ci-final.log   |   2 +-
 .../evidence-scoped-update/e-clippy-ci.log         |  12 +-
 .../evidence-scoped-update/e-drivers.json          |   2 +-
 .../evidence-scoped-update/e-pg-controls-final.log |   2 +-
 .../evidence-scoped-update/e-provenance.json       |   2 +-
 .../evidence-scoped-update/e-workspace-final.json  |   2 +-
 .../evidence-scoped-update/e-workspace-final.log   |  32 +-
 .../evidence-scoped-update/e-workspace-first.log   |  56 +-
 .../evidence-scoped-update/environment.json        |   2 +-
 .../evidence-scoped-update/golden-after-final.log  |   2 +-
 .../evidence-scoped-update/golden-after.log        |   4 +-
 .../evidence-scoped-update/golden-before.log       |  10 +-
 .../evidence-scoped-update/manifest-tests.log      |   2 +-
 .../postrebase-activation.json                     |   2 +-
 .../postrebase-activation.log                      |   2 +-
 .../evidence-scoped-update/postrebase-golden.json  |   2 +-
 .../evidence-scoped-update/postrebase-golden.log   |   4 +-
 .../evidence-scoped-update/postrebase-lib.json     |   2 +-
 .../evidence-scoped-update/postrebase-lib.log      |   2 +-
 docs/technical/phase6/evidence-6.1.1/clippy.txt    |  10 +-
 docs/technical/phase6/evidence-6.1.1/deny.txt      |   6 +-
 .../phase6/evidence-6.1.1/mysql84-initial.txt      |  60 +-
 docs/technical/phase6/evidence-6.1.1/mysql84.txt   |   2 +-
 .../phase6/evidence-6.1.1/pg-before-test.txt       |   2 +-
 docs/technical/phase6/evidence-6.1.1/unit.txt      |   4 +-
 .../evidence-6.1.1/workspace-test-initial.txt      |  10 +-
 .../phase6/evidence-6.1.1/workspace-test.txt       |   4 +-
 .../evidence-6.2a/clippy-core-all-targets.txt      |   4 +-
 docs/technical/phase6/evidence-6.2a/clippy.txt     |   6 +-
 docs/technical/phase6/evidence-6.2a/deny.txt       |   8 +-
 .../phase6/evidence-6.2a/identity-after.txt        |   2 +-
 .../phase6/evidence-6.2a/identity-before.txt       |   4 +-
 .../phase6/evidence-6.2a/scope-checks.txt          |   4 +-
 .../evidence-6.2a/trybuild-rust195-initial.txt     |  10 +-
 .../evidence-6.2a/workspace-test-initial.txt       |   8 +-
 .../phase6/evidence-6.2a/workspace-test.txt        |   2 +-
 .../phase6/evidence-6.2b/check-initial.txt         |   8 +-
 .../phase6/evidence-6.2b/clippy-initial.txt        |   6 +-
 .../phase6/evidence-6.2b/instructions.txt          |  10 +-
 .../phase6/evidence-6.2b/trybuild-generate.txt     |  18 +-
 .../evidence-6.2b/trybuild-negative-control.txt    |   8 +-
 .../evidence-6.2b/trybuild-portable-generate.txt   |   4 +-
 .../evidence-6.2b/trybuild-rust195-initial.txt     |  24 +-
 .../phase6/evidence-6.2b/trybuild-rust195.txt      |   2 +-
 .../evidence-6.2b/workspace-baseline-ready.txt     |   2 +-
 .../phase6/evidence-6.2b/workspace-baseline.txt    |   6 +-
 .../evidence-6.2b/workspace-final-initial.txt      |  16 +-
 .../phase6/evidence-6.2b/workspace-final.txt       |   4 +-
 .../phase6/evidence-6.3b/01-workspace-baseline.txt |  16 +-
 docs/technical/phase6/evidence-6.3b/03-clippy.txt  |   4 +-
 .../phase6/evidence-6.3b/04-workspace-final.txt    |  12 +-
 docs/technical/phase6/evidence-6.3b/SHA256SUMS     |   7 +-
 .../phase6/evidence/05-test-mysql-observer.txt     |   6 +-
 .../phase6/evidence/06-test-pg-pipeline.txt        |   4 +-
 .../evidence-7a/01_test_first_run_no_venv.txt      |  20 +-
 .../phase7/evidence-7a/02_test_workspace_venv.txt  |  10 +-
 .../phase7/evidence-7a/11_probe_client_output.txt  |   4 +-
 .../phase7/evidence-7b/02_test_workspace.txt       |  48 +-
 .../technical/phase7/evidence-7c/7c1-fixed-wal.txt |   4 +-
 .../phase7/evidence-7c/7c1-historical.txt          |   4 +-
 .../phase7/evidence-7c/7c1-workspace-initial.txt   |  38 +-
 .../technical/phase7/evidence-7c/7c1-workspace.txt |  12 +-
 .../phase7/evidence-7c/7c2-byte-conservation.txt   |   4 +-
 docs/technical/phase7/evidence-7c/7c2-clippy.txt   |   4 +-
 .../phase7/evidence-7c/7c2-historical.txt          |   4 +-
 .../technical/phase7/evidence-7c/7c2-workspace.txt |  20 +-
 .../phase7/evidence-7c/7c3-clippy-initial.txt      |   4 +-
 docs/technical/phase7/evidence-7c/7c3-clippy.txt   |   4 +-
 .../phase7/evidence-7c/7c3-historical.txt          |   4 +-
 .../technical/phase7/evidence-7c/7c3-workspace.txt |  20 +-
 .../phase7/evidence-7c/7c4-build-bins.txt          |   8 +-
 docs/technical/phase7/evidence-7c/7c4-clippy.txt   |   4 +-
 .../phase7/evidence-7c/7c4-historical.txt          |   4 +-
 .../technical/phase7/evidence-7c/7c4-workspace.txt |  20 +-
 .../phase7/evidence-7c/final-gates-summary.txt     |   4 +-
 docs/technical/phase7/evidence-7c/live-probe.txt   |   4 +-
 .../phase7/evidence-7c/mysql-reveal-run/verify.txt |   2 +-
 .../phase7/evidence-7c/mysql-run/verify.txt        |   2 +-
 .../phase8/evidence-8b0/after-and-inventory.txt    |   2 +-
 .../phase8/evidence-8b0/after-probe-fixed.txt      |   2 +-
 docs/technical/phase8/evidence-8b0/after-probe.txt |   8 +-
 .../phase8/evidence-8b0/before-and-inventory.txt   |   2 +-
 docs/technical/phase8/evidence-8b0/clippy.txt      |   8 +-
 .../phase8/evidence-8b0/drivers-build.txt          |   8 +-
 docs/technical/phase8/evidence-8b0/gate-final.txt  |   2 +-
 .../phase8/evidence-8b0/gate-positive.txt          |   4 +-
 .../phase8/evidence-8b0/gate-restored.txt          |   2 +-
 .../phase8/evidence-8b0/golden-after-complete.txt  |   2 +-
 .../phase8/evidence-8b0/golden-after-final.txt     |   2 +-
 .../technical/phase8/evidence-8b0/golden-after.txt |   2 +-
 .../phase8/evidence-8b0/golden-before.txt          |   2 +-
 .../technical/phase8/evidence-8b0/golden-mysql.txt |   4 +-
 docs/technical/phase8/evidence-8b0/identity.txt    |   4 +-
 .../phase8/evidence-8b0/inventory-cargo.txt        |   2 +-
 .../phase8/evidence-8b0/inventory-compile.txt      |   2 +-
 .../phase8/evidence-8b0/negative-gate.txt          |   2 +-
 .../phase8/evidence-8b0/negative-wire.txt          |   2 +-
 .../phase8/evidence-8b0/stop-probe-raw.txt         |   8 +-
 .../technical/phase8/evidence-8b0/workspace-02.txt |  16 +-
 docs/technical/phase8/evidence-8b1a/build-bins.txt |   6 +-
 docs/technical/phase8/evidence-8b1a/clippy.txt     |   6 +-
 .../phase8/evidence-8b1a/golden-after-raw.txt      |   2 +-
 .../phase8/evidence-8b1a/golden-before-raw.txt     |   2 +-
 .../phase8/evidence-8b1a/identity-before.txt       |   2 +-
 .../negative-control-A-delete-write.txt            |   2 +-
 .../phase8/evidence-8b1a/shadow-final.txt          |   2 +-
 .../phase8/evidence-8b1a/shadow-run-1.txt          |   2 +-
 .../phase8/evidence-8b1a/shadow-run-2.txt          |   2 +-
 .../phase8/evidence-8b1a/workspace-test-run-1.txt  |  30 +-
 .../phase8/evidence-8b1a/workspace-test-run-2.txt  |   8 +-
 .../phase8/evidence-8b1b/golden-after-raw.txt      |   2 +-
 .../phase8/evidence-8b1b/golden-before-raw.txt     |   2 +-
 .../phase8/evidence-8b1b/identity-after.txt        |   6 +-
 .../phase8/evidence-8b1b/workspace-test-run-1.txt  |  34 +-
 .../phase8/evidence-8b1b/workspace-test-run-2.txt  |   8 +-
 .../phase8/evidence-8b1c/ci-13-10/audit-raw.txt    |   2 +-
 .../phase8/evidence-8b1c/ci-13-10/build-raw.txt    |  12 +-
 .../evidence-8b1c/ci-13-10/clippy-final-raw.txt    |  12 +-
 .../phase8/evidence-8b1c/ci-13-10/deny-raw.txt     |  10 +-
 .../phase8/evidence-8b1c/ci-13-10/drivers-raw.txt  |   4 +-
 .../evidence-8b1c/ci-13-10/workspace-raw.txt       |  54 +-
 .../phase8/evidence-8b1c/ci-13-11/clippy-raw.txt   |  12 +-
 .../phase8/evidence-8b1c/ci-13-11/drivers-raw.txt  |   4 +-
 .../ci-13-11/test-061-1311-harness-live-raw.txt    |   6 +-
 .../workspace-first-run-system-python-raw.txt      |  54 +-
 .../evidence-8b1c/ci-13-11/workspace-raw.txt       |   8 +-
 .../evidence-8b1c/clippy-035-ci-exact-raw.txt      |   4 +-
 .../clippy-036-ci-exact-fixed-raw.txt              |   2 +-
 .../clippy-037-ci-exact-final-raw.txt              |   2 +-
 .../evidence-8b1c/clippy-038-ci-exact-stop-raw.txt |   2 +-
 .../evidence-8b1c/clippy-039-ci-exact-raw.txt      |   2 +-
 .../clippy-040-ci-exact-final-raw.txt              |   6 +-
 .../clippy-041-ci-exact-close-raw.txt              |   2 +-
 .../phase8/evidence-8b1c/clippy-final-raw.txt      |   2 +-
 .../evidence-8b1c/clippy-final-retry-raw.txt       |  10 +-
 .../clippy-production-libraries-raw.txt            |   8 +-
 docs/technical/phase8/evidence-8b1c/clippy-raw.txt |  10 +-
 .../evidence-8b1c/test-001-workspace-raw.txt       |  48 +-
 .../phase8/evidence-8b1c/test-002-a-red-raw.txt    |   4 +-
 .../phase8/evidence-8b1c/test-003-a-green-raw.txt  |   2 +-
 .../phase8/evidence-8b1c/test-004-a-unit-raw.txt   |   2 +-
 .../evidence-8b1c/test-005-negative-a1-raw.txt     |   2 +-
 .../evidence-8b1c/test-006-negative-a2-raw.txt     |   2 +-
 .../phase8/evidence-8b1c/test-007-b-red-raw.txt    |   2 +-
 .../phase8/evidence-8b1c/test-008-b-green-raw.txt  |   2 +-
 .../phase8/evidence-8b1c/test-009-b-unit-raw.txt   |   2 +-
 .../evidence-8b1c/test-010-b-unit-green-raw.txt    |   2 +-
 .../evidence-8b1c/test-011-negative-b1-raw.txt     |   2 +-
 .../phase8/evidence-8b1c/test-012-c-build-raw.txt  |  10 +-
 .../evidence-8b1c/test-013-c-session-raw.txt       |   2 +-
 .../phase8/evidence-8b1c/test-014-c-unit-raw.txt   |   2 +-
 .../test-015-d-preflight-legacy-raw.txt            |   2 +-
 .../evidence-8b1c/test-016-d-preflight-ir-raw.txt  |   2 +-
 .../test-017-pg-golden-before-raw.txt              |   2 +-
 .../test-018-mysql-golden-before-raw.txt           |   4 +-
 .../phase8/evidence-8b1c/test-019-d-build-raw.txt  |   4 +-
 .../evidence-8b1c/test-020-d-build-green-raw.txt   |   2 +-
 .../phase8/evidence-8b1c/test-021-d-opaque-raw.txt |   2 +-
 .../phase8/evidence-8b1c/test-022-d-bridge-raw.txt |   2 +-
 .../evidence-8b1c/test-023-d-bridge-green-raw.txt  |   2 +-
 .../phase8/evidence-8b1c/test-024-e-build-raw.txt  |   2 +-
 .../evidence-8b1c/test-025-e-startup-raw.txt       |   2 +-
 .../test-026-e-live-minimum-role-raw.txt           |   2 +-
 .../evidence-8b1c/test-027-e-startup-green-raw.txt |   2 +-
 .../evidence-8b1c/test-028-e-live-green-raw.txt    |   2 +-
 .../evidence-8b1c/test-029-final-harness-raw.txt   |   2 +-
 .../evidence-8b1c/test-030-pg-golden-after-raw.txt |   2 +-
 .../test-031-mysql-golden-after-raw.txt            |   4 +-
 .../test-032-catalog-down-full-corpus-raw.txt      |   2 +-
 .../test-033-negative-legacy-only-raw.txt          |   2 +-
 .../evidence-8b1c/test-034-workspace-final-raw.txt |  48 +-
 .../test-035-pg-golden-complete-fixture-raw.txt    |  10 +-
 .../test-039-http-fail-closed-raw.txt              |   2 +-
 ...test-040-http-fail-closed-fixture-fixed-raw.txt |   2 +-
 .../test-042-pg-golden-frozen-fixture-raw.txt      |   2 +-
 .../test-043-mysql-golden-unchanged-raw.txt        |   4 +-
 .../evidence-8b1c/test-045-workspace-stop-raw.txt  |  16 +-
 .../test-046-pg-golden-bridge-stop-raw.txt         |   2 +-
 .../test-047-mysql-golden-stop-raw.txt             |   4 +-
 .../test-052-pg-golden-before-g-raw.txt            |   2 +-
 .../test-054-execute-legacy-negative-raw.txt       |   2 +-
 .../evidence-8b1c/test-056-identity-chain-raw.txt  |   6 +-
 .../evidence-8b1c/test-057-workspace-final-raw.txt |  28 +-
 .../evidence-8b1c/test-059-workspace-close-raw.txt |  18 +-
 .../test-060-both-golden-close-raw.txt             |   4 +-
 .../evidence-8b2/clippy-all-targets-stage-d.txt    |   4 +-
 .../phase8/evidence-8b2/clippy-all-targets.txt     |   8 +-
 .../phase8/evidence-8b2/clippy-ci-exact.txt        |  10 +-
 .../phase8/evidence-8b2/f02-clippy-ci.txt          |   2 +-
 .../phase8/evidence-8b2/f03-clippy-all-targets.txt |   4 +-
 .../phase8/evidence-8b2/f04-workspace-test.txt     |   8 +-
 .../phase8/evidence-8b2/f08-live-harness-raw.txt   |   2 +-
 .../phase8/evidence-8b2/f09-workspace-test.txt     |  46 +-
 .../phase8/evidence-8b2/golden-stage-d-raw.txt     |   4 +-
 .../evidence-8b2/http-search-path-source-check.txt |   6 +-
 .../negative-controls/nc-b1-mint-ignores-allow.txt |   2 +-
 .../negative-controls/nc-b2-no-sequence-guard.txt  |   2 +-
 .../negative-controls/nc-b3-no-phase-guard.txt     |   2 +-
 .../nc-b4-stream-regains-asyncwrite.txt            |   8 +-
 .../negative-controls/nc-b5-unbounded-bind.txt     |   2 +-
 .../nc-c1-execute-gate-only-removed.txt            |   2 +-
 .../nc-c1-execute-reevaluation-not-enforced.txt    |   2 +-
 .../nc-c2-admitted-floor-dropped.txt               |   2 +-
 .../nc-c3-portal-byte-binding-removed.txt          |   2 +-
 .../negative-controls/nc-d1-stale-path-trusted.txt |   2 +-
 .../negative-controls/nc-d2-no-arm-on-bind.txt     |   2 +-
 .../negative-controls/nc-d3-batch-hook-removed.txt |   2 +-
 docs/technical/phase8/evidence-8b2/trybuild.txt    |   6 +-
 216 files changed, 1688 insertions(+), 784 deletions(-)
```

## E. Commit teslimi

İki ayrı commit: `docs: redact local filesystem paths in evidence` ve `docs: report local filesystem path redaction`. Her ikisinde author ve committer `Selman Vural <vuralselman00@gmail.com>`. Rapor temizlik commitinden ayrıdır. Push yapılmaz.
