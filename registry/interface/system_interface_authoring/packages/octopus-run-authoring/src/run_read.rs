// Retry only the typed unstable-open observation, never an authoring effect.
// The caller must still validate the resulting snapshot and its chain.
use octopus_interfaces::InterfaceArtifactFileError as Error;
use std::path::Path;

pub fn read_current_run(path: &Path, limit: u64) -> Result<Vec<u8>, Error> {
    retry(|| octopus_interfaces::read_artifact_carrier_file_bounded(path, limit))
}

fn retry(mut read: impl FnMut() -> Result<Vec<u8>, Error>) -> Result<Vec<u8>, Error> {
    for delay in [1, 2, 4, 8] {
        match read() {
            Err(Error::ChangedDuringRead { .. }) => {
                std::thread::sleep(std::time::Duration::from_millis(delay))
            }
            other => return other,
        }
    }
    read()
}

#[test]
fn concurrent_replacement_reopens_and_bounds_instability() {
    let tmp = tempfile::tempdir().unwrap();
    let path = tmp.path().join("run.json");
    std::fs::write(&path, b"old").unwrap();
    let changed = || Error::ChangedDuringRead {
        surface: "payload",
        path: path.display().to_string(),
    };
    let mut count = 0;
    let bytes = retry(|| {
        count += 1;
        if count == 1 {
            let replacement = tmp.path().join("new");
            std::fs::write(&replacement, b"new").unwrap();
            std::thread::scope(|s| {
                s.spawn(|| std::fs::rename(&replacement, &path).unwrap());
            });
            return Err(changed());
        }
        octopus_interfaces::read_artifact_carrier_file_bounded(&path, 4)
    })
    .unwrap();
    assert_eq!((count, bytes), (2, b"new".to_vec()));
    let mut attempts = 0;
    assert!(
        retry(|| {
            attempts += 1;
            Err(changed())
        })
        .is_err()
    );
    assert_eq!(attempts, 5);
    let mut failures = 0;
    assert!(
        retry(|| {
            failures += 1;
            octopus_interfaces::read_artifact_carrier_file_bounded(&path, 1)
        })
        .is_err()
    );
    assert_eq!(failures, 1);
}
