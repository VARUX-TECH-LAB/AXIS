use std::ffi::OsStr;
use std::fs::{self, OpenOptions};
use std::io::Write;
use std::path::Path;
use std::thread;
use std::time::Duration;

use anyhow::{bail, Context};

const SELECTOR_ENV: &str = "AXIS_CRASH_TEST_BOUNDARY";
const DIRECTORY_ENV: &str = "AXIS_CRASH_TEST_DIRECTORY";
const POLL_INTERVAL: Duration = Duration::from_millis(10);

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum CrashBoundary {
    C01,
    C02,
    C03,
    C04,
    C05,
    C06,
    C07,
}

impl CrashBoundary {
    fn token(self) -> &'static str {
        match self {
            Self::C01 => "C01",
            Self::C02 => "C02",
            Self::C03 => "C03",
            Self::C04 => "C04",
            Self::C05 => "C05",
            Self::C06 => "C06",
            Self::C07 => "C07",
        }
    }
}

pub(crate) fn pause_if_armed(boundary: CrashBoundary) -> anyhow::Result<()> {
    let selected = std::env::var_os(SELECTOR_ENV);
    if !is_selected(boundary, selected.as_deref()) {
        return Ok(());
    }
    let directory = std::env::var_os(DIRECTORY_ENV).ok_or_else(|| {
        anyhow::anyhow!("{DIRECTORY_ENV} is required when {SELECTOR_ENV} is armed")
    })?;
    pause_in_directory(boundary, Path::new(&directory))
}

fn is_selected(boundary: CrashBoundary, selected: Option<&OsStr>) -> bool {
    selected.is_some_and(|value| value == OsStr::new(boundary.token()))
}

fn pause_in_directory(boundary: CrashBoundary, directory: &Path) -> anyhow::Result<()> {
    fs::create_dir_all(directory)
        .with_context(|| format!("failed to create hook directory {}", directory.display()))?;
    let reached = directory.join(format!("{}.reached", boundary.token()));
    let release = directory.join(format!("{}.release", boundary.token()));
    if release.exists() {
        bail!(
            "stale hook release marker exists before {} was reached: {}",
            boundary.token(),
            release.display()
        );
    }

    let mut marker = OpenOptions::new()
        .create(true)
        .truncate(true)
        .write(true)
        .open(&reached)
        .with_context(|| format!("failed to create hook marker {}", reached.display()))?;
    writeln!(
        marker,
        "boundary={}\npid={}",
        boundary.token(),
        std::process::id()
    )
    .with_context(|| format!("failed to write hook marker {}", reached.display()))?;
    marker
        .sync_all()
        .with_context(|| format!("failed to sync hook marker {}", reached.display()))?;

    while !release.exists() {
        thread::sleep(POLL_INTERVAL);
    }
    // Consume the release marker so the next boundary hit parks cleanly instead
    // of bailing on a stale marker. The stale-marker bail above still catches a
    // driver that writes a release while no pause is active.
    let _ = fs::remove_file(&release);
    Ok(())
}

#[cfg(test)]
mod tests {
    use std::sync::mpsc;
    use std::time::{Duration, Instant};

    use uuid::Uuid;

    use super::*;

    #[test]
    fn boundary_selector_is_exact_and_covers_all_live_crash_cases() {
        let cases = [
            CrashBoundary::C01,
            CrashBoundary::C02,
            CrashBoundary::C03,
            CrashBoundary::C04,
            CrashBoundary::C05,
            CrashBoundary::C06,
            CrashBoundary::C07,
        ];
        for boundary in cases {
            assert!(is_selected(boundary, Some(OsStr::new(boundary.token()))));
            assert!(!is_selected(boundary, None));
            assert!(!is_selected(boundary, Some(OsStr::new("C99"))));
        }
    }

    #[test]
    fn armed_boundary_publishes_marker_and_waits_for_release() {
        let directory = std::env::temp_dir().join(format!("axis-crash-hook-{}", Uuid::new_v4()));
        let reached = directory.join("C03.reached");
        let release = directory.join("C03.release");
        let (done_tx, done_rx) = mpsc::channel();
        let worker_directory = directory.clone();
        let worker = thread::spawn(move || {
            let result = pause_in_directory(CrashBoundary::C03, &worker_directory);
            done_tx.send(result).unwrap();
        });

        let deadline = Instant::now() + Duration::from_secs(5);
        while !reached.exists() && Instant::now() < deadline {
            thread::sleep(Duration::from_millis(10));
        }
        assert!(reached.exists(), "hook never published its reached marker");
        assert!(
            done_rx.recv_timeout(Duration::from_millis(100)).is_err(),
            "hook returned before the external release marker appeared"
        );

        fs::write(&release, b"release\n").expect("write release marker");
        done_rx
            .recv_timeout(Duration::from_secs(5))
            .expect("hook did not observe release marker")
            .expect("hook failed");
        worker.join().expect("join hook worker");
        fs::remove_dir_all(directory).expect("remove hook directory");
    }

    #[test]
    fn stale_release_marker_fails_instead_of_skipping_pause() {
        let directory = std::env::temp_dir().join(format!("axis-crash-hook-{}", Uuid::new_v4()));
        fs::create_dir_all(&directory).expect("create hook directory");
        fs::write(directory.join("C06.release"), b"stale\n").expect("write stale release");

        let error = pause_in_directory(CrashBoundary::C06, &directory)
            .expect_err("stale release marker must be rejected");
        assert!(error.to_string().contains("stale hook release marker"));
        assert!(!directory.join("C06.reached").exists());
        fs::remove_dir_all(directory).expect("remove hook directory");
    }
}
