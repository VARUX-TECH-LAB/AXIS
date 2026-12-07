use std::process::Command;
#[test]
fn enforce_startup_without_catalog_configuration_fails_before_connecting() {
    let dir = std::env::temp_dir().join(format!("axis-no-catalog-{}", std::process::id()));
    std::fs::create_dir_all(&dir).unwrap();
    let output = Command::new(env!("CARGO_BIN_EXE_varux-db-guard"))
        .current_dir(&dir)
        .env_remove("AXIS_PG_CATALOG_URL")
        .env("OPERATING_MODE", "enforce")
        .env("AXIS_RUNTIME_PROFILE", "local")
        .output()
        .unwrap();
    println!(
        "STARTUP exit={} stdout={} stderr={}",
        output.status,
        String::from_utf8_lossy(&output.stdout),
        String::from_utf8_lossy(&output.stderr)
    );
    assert!(!output.status.success());
    let error = String::from_utf8_lossy(&output.stderr);
    assert!(error.contains("AXIS_PG_CATALOG_URL"));
    assert!(error.contains("dedicated catalog-only LOGIN account"));
    std::fs::remove_dir_all(&dir).unwrap();
}
