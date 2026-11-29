pub async fn require_mysql(address: &str) {
    assert_eq!(
        std::env::var("AXIS_E2E").as_deref(),
        Ok("1"),
        "explicit opt-in required: set AXIS_E2E=1 for the MySQL lab"
    );
    tokio::net::TcpStream::connect(address)
        .await
        .unwrap_or_else(|error| panic!("MySQL lab at {address} is unavailable: {error}"));
}
