# AXIS Faz 6.2 — Aşama A: mühürlü gate tipleri

Tarih: 2026-12-02 (Europe/Istanbul). **Yalnız Aşama A tamamlandı; burada DUR.**
Adaptör entegrasyonu, upstream writer sarmalama ve sonraki aşamalar uygulanmadı.

## Başlangıç ve kapsam

- Repo: `~/Masaüstü/AXİS.OSS/release-work/AXIS-public`.
- Dal: `faz6/execution-gate`; başlangıç HEAD:
  `c1a8af77b652e10a530acb24bb20e8473e91c465`.
- `main` / ortak ata: `276a7048007d0be21ecdeee8753a559cacd84837`.
  Aradaki iki mevcut dokümantasyon commit'i korundu; çalışma ağacı temizdi.
- `6.2-run-draft` stash'i `git stash drop 'stash@{0}'` ile silindi
  (`0182f07dece74deb96fe9efffa0ff580c2442481`); içeriği kullanılmadı.
- Üretim kodu eklemesi `axis-policy::gate` ile sınırlı. `lib.rs` modülü açar;
  mevcut `EvaluationResult` yalnız içerik digest'i için ek `Serialize` derive'ı
  alır. Eski `evaluate` metodu ve karar kuralları aynıdır.
- `src/`, `crates/protocol-mysql/`, `crates/axis-contract/`, policy dosyaları
  değişmedi. `trybuild` yalnız `axis-policy` dev-dependency'sidir; lockfile'a
  kendisi ve dört yeni transitif paket eklendi, mevcut paketler güncellenmedi.
- Yeni Rust kaynaklarında `#[allow]` yok; mevcut lint istisnaları değiştirilmedi.

[Kaynak kapsamı kontrolü](evidence-6.2a/scope-checks.txt).

## Tipler ve API

`EvaluatedDecision` alanları ve constructor'ı private'dır. Tek üretim noktası
`PolicyEvaluator::evaluate_for_gate(context, mode, epochs)` metodudur: mevcut
evaluator'ı çalıştırır, sonucu ve epoch snapshot'ını mühürler. Metot, constructor'ı
başka core modüllerine bile açmamak için `gate` modülündeki evaluator impl'inde
tanımlıdır. Public `EvaluationResult` üzerinden `From`/`Into`, mutable erişim,
`Default`, `Deserialize`, `Clone` veya `Copy` yolu yoktur. `result()` salt okunur.

`tighten_to_deny(reason)` önceki kararı tüketir; her başlangıç kararını `Block`a
çevirir, ret nedenini kaydeder ve approval bilgisini kaldırır. Orijinal
`policy_decision` ve epoch'lar korunur. Gevşetme metodu yoktur.

`mint(decision, bytes, &mut session) -> Result<ExecutionPermit, MintError>`
mühürlü kararı tüketir. Yalnız son karar `Allow` ve evaluator/session epoch
snapshot'ları eşitse permit üretir; `Block` ve `RequireApproval` hata döndürür.
Başarısız mint seq'i ilerletmez. Seq, `PermitSession` başına 1'den başlar;
`checked_add` ile taşma reddedilir.

`ExecutionPermit` constructor'ı ve alanları private'dır. Permit; sahip olduğu
verbatim `Vec<u8>`, session id, seq, karar içerik digest'i ve policy/session-state
epoch'larını taşır. Digest, bütün `EvaluationResult` alanları ile epoch
snapshot'ının JSON gösteriminin domain ayrımlı SHA-256 özetidir; adaptör digest
veremez. Metadata salt okunur; `into_bytes(self)` permit'i tüketerek orijinal
buffer'ı verir. Permit'te `Clone`, `Copy`, `Default`, `Deserialize` yoktur.

`LifecyclePermit { kind }`, `LongDataPermit`, `HandshakePermit` iskeletleri
vardır. Alanları private'dır; bu aşamada üretim/mint yolları yoktur.
`LifecycleKind`: `Quit`, `StatementClose`, `StatementReset`, `ResetConnection`.

Bu teslim tip düzeyindedir. `PermitSession` bellek içindeki bir seq sahibidir;
aynı gerçek session için tek sahip kullanılması çağıranın sorumluluğudur.
Epoch'lar çağıranın verdiği snapshot'lardır; canlı state/registry doğrulaması
yapılmaz. Karar ile byte'ların doğru isteğe eşlenmesi, transport'un permit
tüketmesini zorunlu kılmak, gerçek wire gönderiminin tekilliği ve audit
kalıcılığı bu aşamada sağlanmış değildir. Önceki 6.2 kalıcılık durdurma raporu
bu tip eklemesiyle çözülmüş sayılmaz.

## Compile-fail testleri

`crates/axis-policy/tests/gate_ui.rs`, her fixture'ı `axis-policy`ye bağımlı
ayrı bir crate olarak derletir. Böylece fixture'lar adaptörle aynı public API
ve görünürlük sınırındadır; gerçek adaptör crate'inin kaynak/manifest'i değişmez.

| Girişim | Fixture sayısı | Beklenen hata |
| --- | ---: | --- |
| EvaluatedDecision / ExecutionPermit private constructor çağrısı | 2 | E0624 |
| Karar / execution permit / üç iskeleti struct literal ile oluşturma | 3 | E0451 |
| Kararı / permit'i clone etme | 2 | E0599 |
| Salt okunur sonuçtan kararı Allow'a değiştirme | 1 | E0594 |
| Aynı karardan iki mint / aynı permit'i iki kez tüketme | 2 | E0382 |
| Public EvaluationResult'u mühürlü karara dönüştürme | 1 | E0277 |

**11 compile-fail ve 1 compile-pass kontrolü geçti.** Pozitif kontrol yalnız
public evaluator → mint → permit tüketim API'sini derler. `.stderr` beklentileri
version control altındadır; son workspace ve Rust 1.95 çalıştırmalarında
`TRYBUILD=overwrite` kullanılmadı.

Beş davranış testi; Allow dışı sonuçların reddini, tek yönlü sıkılaştırmayı,
verbatim buffer ve allocation korunmasını, session/seq/digest/epoch aktarımını,
iki epoch'un ayrı ayrı uyuşmazlığını, digest kararlılığını ve dört çalışma
modunda mevcut evaluator sonucunun aynen mühürlenmesini doğrular.

CI'ın Rust 1.95 sürümünde ilk çift tüketim örneğinin yalnız diagnostic metnindeki
metot adı farklı çıktı. Fixture, permit'i değer olarak alan bir tüketiciye iki
kez geçecek biçimde düzeltildi; aynı move ihlali korunarak iki toolchain'de de
aynı beklenti doğrulandı. [İlk çıktı](evidence-6.2a/trybuild-rust195-initial.txt),
[son Rust 1.95 sonucu](evidence-6.2a/trybuild-rust195.txt).

## Kapı: cargo test --workspace

`cargo test --workspace --locked`: **exit 0; 776 passed / 0 failed / 94 ignored**,
58 sonuç satırı. Bu sayı trybuild harness'ını tek Rust testi sayar; onun
11 olumsuz ve 1 olumlu örneği toplama tekrar eklenmez. PG golden **7/0/0**,
MySQL golden **4/0/0** bu çalıştırmanın içindedir. Ignored testler zorla açılmadı;
bu teslim gerçek DB lab/e2e sonucu iddia etmez.

İlk çalıştırma mevcut `g1_downstream_strip_preferred_sends_no_sslrequest` testinde
`ModuleNotFoundError: pymysql` nedeniyle durdu. CI'daki `PyMySQL==1.1.2`, repo
dışındaki geçici venv'e kuruldu; adaptör/test kaynağı değiştirilmeden tam
workspace tekrar çalıştırılıp geçti:

```sh
python3 -m venv /tmp/axis-phase6-2a-python
/tmp/axis-phase6-2a-python/bin/python -m pip install PyMySQL==1.1.2
PATH="/tmp/axis-phase6-2a-python/bin:$PATH" cargo test --workspace --locked
```

[İlk test çıktısı](evidence-6.2a/workspace-test-initial.txt),
[son tam çıktı](evidence-6.2a/workspace-test.txt),
[sayım](evidence-6.2a/test-counts.json),
[ortam bağımlılığı](evidence-6.2a/python-prerequisite.txt).

## Kapı: clippy -D warnings

`cargo clippy --workspace --locked -- -D warnings`: **exit 0**.
Yeni core testleri için ayrıca
`cargo clippy --locked -p axis-policy --all-targets -- -D warnings`: **exit 0**.
Workspace çıktısındaki mevcut `proc-macro-error2` future-incompatibility bildirimi
Cargo'ya aittir; herhangi bir lint bastırma eklenmedi.

[Workspace clippy](evidence-6.2a/clippy.txt),
[core bütün target'lar](evidence-6.2a/clippy-core-all-targets.txt).

## Kapı: fmt

`cargo fmt --all -- --check`: **exit 0**.
[Çıktı](evidence-6.2a/fmt.txt).

## Kapı: deny

`cargo deny check`: **exit 0**; advisories, bans, licenses, sources başarılı.
Mevcut `sha2 0.11.2` için yanked uyarısı ve üç mevcut ignore girdisi için
`advisory-not-detected` uyarısı var. Yeni istisna veya deny ayarı eklenmedi;
bu aşamanın dışında bağımlılık güncellemesi yapılmadı.
[Çıktı](evidence-6.2a/deny.txt).

## Sürüm sabitleri ve PG kimliği: önce / sonra

| Değer | Önce | Sonra |
| --- | --- | --- |
| Engine | `axis-decision-engine/1` | `axis-decision-engine/1` |
| PG invariant | `protocol-pg-invariants/1` | `protocol-pg-invariants/1` |
| MySQL invariant | `protocol-mysql-invariants/9` | `protocol-mysql-invariants/9` |
| IR | `2` | `2` |
| PG IR | `0` | `0` |

MySQL `/9` başlangıç dalında zaten vardı; geçmiş durdurma raporundaki `/8`
bu teslimin başlangıç değeri değildir. Sürüm bump'ı yapılmadı.

Aktif PG policy bundle hash'i:
`a2bd758db07a6a35f539a0db6d83aa0e7b9b0b07dbeeae8c5bb606b8b676e3c8`.

| Ölçüm | Önce | Sonra |
| --- | --- | --- |
| Aktif PG effective_policy_id | `67c5c353263984e412b964cc7334c20bfbf4cb879abb2d9da85e120a8b31cfd9` | `67c5c353263984e412b964cc7334c20bfbf4cb879abb2d9da85e120a8b31cfd9` |
| PG üretici çıktısı SHA-256 | `1b22044dcb5434a1f25ec245cb8ca7d4b37e226b2c6467f94a9b3e0fddc842df` | `1b22044dcb5434a1f25ec245cb8ca7d4b37e226b2c6467f94a9b3e0fddc842df` |
| PG corpus dosyası SHA-256 | `b2dc67db64e8e62610ab596f37e761d79687af34f2acf4fcd4ccb975f379673b` | `b2dc67db64e8e62610ab596f37e761d79687af34f2acf4fcd4ccb975f379673b` |

`cargo run --locked --quiet --bin axis-generate-golden-pg` çıktısı değişiklikten
önce ve sonra üretildi: **byte_equal=true**. Kimlik sabitlerinin kaynak dosyası,
IR kaynağı ve PG corpus dosyası da başlangıç HEAD'iyle byte düzeyinde aynıdır.

[Önce](evidence-6.2a/before.txt), [sonra](evidence-6.2a/after.txt),
[karşılaştırma](evidence-6.2a/invariance.txt),
[önce PG çıktısı](evidence-6.2a/pg-before.jsonl),
[sonra PG çıktısı](evidence-6.2a/pg-after.jsonl),
[önce kimlik testi](evidence-6.2a/identity-before.txt),
[sonra kimlik testi](evidence-6.2a/identity-after.txt).

## Teslim sınırı

Ana doğrulama toolchain'i `rustc 1.100.0`; compile-fail suite ayrıca
`rustc 1.95.0` ile geçti. `cargo-deny 0.22.2` kullanıldı.
Kanıt `.txt` loglarında yalnız satır sonu boşlukları ve fazladan son boş satırlar
temizlendi; JSONL öncesi/sonrası çıktılarının byte'larına dokunulmadı.
Commit author ve committer: **Selman Vural <vuralselman00@gmail.com>**.
Push yapılmadı. Aşama B veya sonraki entegrasyonlara geçilmedi.
