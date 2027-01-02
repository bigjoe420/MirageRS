use std::path::{Path, PathBuf};
use std::process::{Command, Output};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::Arc;

use mirage_core::checkpoint::sha256_row_checksum;
use mirage_core::store::EventStore;
use mirage_core::EventKind;
use mirage_pq::{
    verify_root_cert, OfflineRootKeypair, OnlineSigningKeys, OnlineVerifyingKeys, SignedCheckpoint,
    SignedRootCert,
};
use mirage_server::checkpoint::{CheckpointConfig, CheckpointStep, CheckpointWorker};
use mirage_witness::server::serve_listener;
use mirage_witness::WitnessState;
use serde_json::json;

const PUSH_TOKEN: &str = "cli-e2e-push-token-0123456789abcdef";

struct TempDir(PathBuf);

impl TempDir {
    fn new() -> Self {
        static N: AtomicU64 = AtomicU64::new(1);
        let id = N.fetch_add(1, Ordering::Relaxed);
        let dir =
            std::env::temp_dir().join(format!("mirage-cli-cp-test-{}-{id}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).expect("create temp dir");
        Self(dir)
    }

    fn path(&self, name: &str) -> PathBuf {
        self.0.join(name)
    }
}

impl Drop for TempDir {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

fn run_cli(args: &[&str]) -> Output {
    Command::new(env!("CARGO_BIN_EXE_mirage-cli"))
        .args(args)
        .output()
        .expect("spawn mirage-cli")
}

fn run_cli_owned(args: Vec<String>) -> Output {
    Command::new(env!("CARGO_BIN_EXE_mirage-cli"))
        .args(args)
        .output()
        .expect("spawn mirage-cli")
}

fn epoch2_rotation_args(root_dir: &Path, pubs_dir: &Path, out: &Path) -> Vec<String> {
    vec![
        "checkpoint-cert-issue".to_string(),
        "--root-sk".to_string(),
        root_dir.join("root-secret.hex").display().to_string(),
        "--online-pubs".to_string(),
        pubs_dir.join("online-pubs.json").display().to_string(),
        "--out".to_string(),
        out.display().to_string(),
        "--epoch".to_string(),
        "2".to_string(),
        "--rotate".to_string(),
    ]
}

fn hex_decode(input: &str) -> Vec<u8> {
    input
        .as_bytes()
        .as_chunks::<2>()
        .0
        .iter()
        .map(|p| {
            (char::from(p[0]).to_digit(16).expect("hex hi") << 4
                | char::from(p[1]).to_digit(16).expect("hex lo")) as u8
        })
        .collect()
}

fn assert_contains_secrets(output: &Output, secrets: &[String]) {
    let stdout = String::from_utf8_lossy(&output.stdout);
    let stderr = String::from_utf8_lossy(&output.stderr);
    for secret in secrets {
        assert!(!stdout.contains(secret), "secret leaked in stdout");
        assert!(!stderr.contains(secret), "secret leaked in stderr");
    }
}

fn write_legacy_cert(root_dir: &Path, pubs_dir: &Path, out: &Path, label: &str) {
    let root = OfflineRootKeypair::from_secret_bytes(hex_decode(
        std::fs::read_to_string(root_dir.join("root-secret.hex"))
            .expect("root secret")
            .trim(),
    ))
    .expect("root key");
    let pubs: serde_json::Value = serde_json::from_str(
        &std::fs::read_to_string(pubs_dir.join("online-pubs.json")).expect("public keys"),
    )
    .expect("public JSON");
    let online = OnlineVerifyingKeys::from_hex(
        pubs["ed25519_pub"].as_str().expect("ed"),
        pubs["ml_dsa_65_pub"].as_str().expect("ml"),
    )
    .expect("online verifying keys");
    let cert = root
        .issue_root_cert(&online, 1, 1_700_000_000, 1_950_000_000, label)
        .expect("legacy cert");
    std::fs::write(out, serde_json::to_vec_pretty(&cert).expect("cert JSON"))
        .expect("write legacy cert");
}

fn run_legacy_import(root_dir: &Path, cert: &Path, active: bool) -> Output {
    let mut args = vec![
        "checkpoint-cert-import".to_string(),
        "--root-sk".to_string(),
        root_dir.join("root-secret.hex").display().to_string(),
        "--cert".to_string(),
        cert.display().to_string(),
    ];
    if active {
        args.push("--active".to_string());
    }
    run_cli_owned(args)
}

fn run_recovery(root_dir: &Path, cert: &Path, minimum_epoch: Option<u64>) -> Output {
    let mut args = vec![
        "checkpoint-cert-recover".to_string(),
        "--root-sk".to_string(),
        root_dir.join("root-secret.hex").display().to_string(),
        "--cert".to_string(),
        cert.display().to_string(),
    ];
    if let Some(epoch) = minimum_epoch {
        args.push("--min-epoch".to_string());
        args.push(epoch.to_string());
    }
    run_cli_owned(args)
}

fn run_legacy_import_with_floor(
    root_dir: &Path,
    cert: &Path,
    active: bool,
    minimum_epoch: Option<u64>,
) -> Output {
    let mut args = vec![
        "checkpoint-cert-import".to_string(),
        "--root-sk".to_string(),
        root_dir.join("root-secret.hex").display().to_string(),
        "--cert".to_string(),
        cert.display().to_string(),
    ];
    if active {
        args.push("--active".to_string());
    }
    if let Some(epoch) = minimum_epoch {
        args.push("--min-epoch".to_string());
        args.push(epoch.to_string());
    }
    run_cli_owned(args)
}

fn issue_cert(root_dir: &Path, pubs_dir: &Path, out: &Path, epoch: u64, rotate: bool) -> Output {
    let mut args = vec![
        "checkpoint-cert-issue".to_string(),
        "--root-sk".to_string(),
        root_dir.join("root-secret.hex").display().to_string(),
        "--online-pubs".to_string(),
        pubs_dir.join("online-pubs.json").display().to_string(),
        "--out".to_string(),
        out.display().to_string(),
        "--epoch".to_string(),
        epoch.to_string(),
    ];
    if rotate {
        args.push("--rotate".to_string());
    }
    run_cli_owned(args)
}

fn read_issuer_state(root_dir: &Path) -> serde_json::Value {
    serde_json::from_str(
        &std::fs::read_to_string(root_dir.join("root-issuer-state.json")).expect("issuer state"),
    )
    .expect("issuer state JSON")
}

fn preserve_issuer_state(dir: &Path, root_dir: &Path) {
    std::fs::create_dir(dir).expect("evidence dir");
    for name in [
        "root-issuer-state.json",
        "root-issuer-state.tmp",
        "root-issuer-state.previous.json",
        "root-issuer-state.invalid.json",
    ] {
        let source = root_dir.join(name);
        if source.exists() {
            std::fs::rename(&source, dir.join(name)).expect("preserve issuer state artifact");
        }
    }
}

#[test]
fn recovery_import_restores_latest_then_older_history() {
    let dir = TempDir::new();
    let root_dir = dir.path("root");
    let second_keys = dir.path("second");
    let third_keys = dir.path("third");
    for (command, out_dir) in [
        ("checkpoint-keygen", &root_dir),
        ("checkpoint-online-keygen", &second_keys),
        ("checkpoint-online-keygen", &third_keys),
    ] {
        let output = run_cli(&[command, "--out-dir", out_dir.to_str().expect("temp path")]);
        assert!(output.status.success());
    }
    let epoch1_cert = root_dir.join("root-cert.json");
    let epoch2_cert = dir.path("epoch2.json");
    assert!(issue_cert(&root_dir, &second_keys, &epoch2_cert, 2, true)
        .status
        .success());
    preserve_issuer_state(&dir.path("evidence"), &root_dir);

    assert!(run_recovery(&root_dir, &epoch2_cert, Some(2))
        .status
        .success());
    assert!(run_recovery(&root_dir, &epoch1_cert, None).status.success());
    let state = read_issuer_state(&root_dir);
    assert_eq!(state["minimum_epoch"], 2);
    assert_eq!(state["active_legacy_epoch1"], serde_json::Value::Null);
    let records = state["records"].as_array().expect("records");
    assert_eq!(records.len(), 2);
    let epoch1 = records
        .iter()
        .find(|record| record["epoch"] == 1)
        .expect("epoch 1");
    assert_eq!(epoch1["legacy"], true);

    let before_retry = std::fs::read_to_string(root_dir.join("root-issuer-state.json"))
        .expect("state before exact retry");
    assert!(run_recovery(&root_dir, &epoch1_cert, None).status.success());
    let after_retry = read_issuer_state(&root_dir);
    assert_eq!(after_retry["records"].as_array().expect("records").len(), 2);
    assert_eq!(after_retry["active_legacy_epoch1"], serde_json::Value::Null);
    assert_eq!(
        std::fs::read_to_string(root_dir.join("root-issuer-state.json"))
            .expect("state after exact retry"),
        before_retry
    );

    assert!(issue_cert(
        &root_dir,
        &second_keys,
        &dir.path("epoch2-renewal.json"),
        2,
        false
    )
    .status
    .success());
    assert!(
        !issue_cert(&root_dir, &root_dir, &dir.path("retired.json"), 1, false)
            .status
            .success()
    );
    let before_conflict = std::fs::read(root_dir.join("root-issuer-state.json"))
        .expect("state before same-epoch conflict");
    assert!(!issue_cert(
        &root_dir,
        &third_keys,
        &dir.path("same-epoch-rebind.json"),
        2,
        true
    )
    .status
    .success());
    assert_eq!(
        std::fs::read(root_dir.join("root-issuer-state.json"))
            .expect("state after same-epoch conflict"),
        before_conflict
    );
}

#[test]
fn recovery_import_epoch1_requires_floor_and_never_selects_active() {
    let dir = TempDir::new();
    let root_dir = dir.path("root");
    let second_keys = dir.path("second");
    for (command, out_dir) in [
        ("checkpoint-keygen", &root_dir),
        ("checkpoint-online-keygen", &second_keys),
    ] {
        let output = run_cli(&[command, "--out-dir", out_dir.to_str().expect("temp path")]);
        assert!(output.status.success());
    }
    let cert = root_dir.join("root-cert.json");
    preserve_issuer_state(&dir.path("evidence"), &root_dir);
    let missing_floor = run_recovery(&root_dir, &cert, None);
    assert!(!missing_floor.status.success());
    assert!(String::from_utf8_lossy(&missing_floor.stderr).contains("--min-epoch"));
    assert!(!root_dir.join("root-issuer-state.json").exists());

    assert!(run_recovery(&root_dir, &cert, Some(3)).status.success());
    let state = read_issuer_state(&root_dir);
    assert_eq!(state["minimum_epoch"], 3);
    assert_eq!(state["records"][0]["legacy"], true);
    assert_eq!(state["active_legacy_epoch1"], serde_json::Value::Null);
    assert!(!issue_cert(
        &root_dir,
        &root_dir,
        &dir.path("epoch1-renewal.json"),
        1,
        false
    )
    .status
    .success());
    assert!(
        !issue_cert(&root_dir, &second_keys, &dir.path("epoch2.json"), 2, true)
            .status
            .success()
    );
    assert!(
        issue_cert(&root_dir, &second_keys, &dir.path("epoch3.json"), 3, true)
            .status
            .success()
    );

    let rejected_active = run_cli(&[
        "checkpoint-cert-recover",
        "--root-sk",
        root_dir.join("root-secret.hex").to_str().expect("root"),
        "--cert",
        cert.to_str().expect("cert"),
        "--active",
    ]);
    assert!(!rejected_active.status.success());
    assert!(String::from_utf8_lossy(&rejected_active.stderr).contains("unknown or unexpected"));
}

#[test]
fn recovery_import_preserves_keygen_origin_and_raises_only_floor() {
    let dir = TempDir::new();
    let root_dir = dir.path("root");
    let other_keys = dir.path("other");
    for (command, out_dir) in [
        ("checkpoint-keygen", &root_dir),
        ("checkpoint-online-keygen", &other_keys),
    ] {
        let output = run_cli(&[command, "--out-dir", out_dir.to_str().expect("temp path")]);
        assert!(output.status.success());
    }
    let initial_cert = root_dir.join("root-cert.json");
    assert!(run_recovery(&root_dir, &initial_cert, None)
        .status
        .success());
    let state = read_issuer_state(&root_dir);
    assert_eq!(state["minimum_epoch"], 1);
    assert_eq!(state["records"][0]["legacy"], false);
    let renewal = dir.path("renewal.json");
    assert!(issue_cert(&root_dir, &root_dir, &renewal, 1, false)
        .status
        .success());
    assert!(run_recovery(&root_dir, &initial_cert, Some(2))
        .status
        .success());
    assert_eq!(read_issuer_state(&root_dir)["minimum_epoch"], 2);

    let before_lower = std::fs::read(root_dir.join("root-issuer-state.json"))
        .expect("state before floor lowering");
    let lowered = run_recovery(&root_dir, &initial_cert, Some(1));
    assert!(!lowered.status.success());
    assert!(String::from_utf8_lossy(&lowered.stderr).contains("cannot lower"));
    assert_eq!(
        std::fs::read(root_dir.join("root-issuer-state.json")).expect("state after floor lowering"),
        before_lower
    );

    let other_cert = dir.path("legacy-other.json");
    write_legacy_cert(&root_dir, &other_keys, &other_cert, "legacy-other");
    let before_takeover = std::fs::read(root_dir.join("root-issuer-state.json"))
        .expect("state before recovery takeover");
    assert!(!run_recovery(&root_dir, &other_cert, None).status.success());
    assert!(!run_legacy_import(&root_dir, &other_cert, true)
        .status
        .success());
    assert_eq!(
        std::fs::read(root_dir.join("root-issuer-state.json"))
            .expect("state after recovery takeover"),
        before_takeover
    );
}

#[test]
fn recovery_import_rejects_conflicts_and_invalid_evidence() {
    let dir = TempDir::new();
    let root_dir = dir.path("root");
    let second_keys = dir.path("second");
    let third_keys = dir.path("third");
    for (command, out_dir) in [
        ("checkpoint-keygen", &root_dir),
        ("checkpoint-online-keygen", &second_keys),
        ("checkpoint-online-keygen", &third_keys),
    ] {
        let output = run_cli(&[command, "--out-dir", out_dir.to_str().expect("temp path")]);
        assert!(output.status.success());
    }
    let epoch2_cert = dir.path("epoch2.json");
    assert!(issue_cert(&root_dir, &second_keys, &epoch2_cert, 2, true)
        .status
        .success());
    let state_path = root_dir.join("root-issuer-state.json");

    let second: serde_json::Value = serde_json::from_str(
        &std::fs::read_to_string(second_keys.join("online-pubs.json")).expect("second pubs"),
    )
    .expect("second JSON");
    let third: serde_json::Value = serde_json::from_str(
        &std::fs::read_to_string(third_keys.join("online-pubs.json")).expect("third pubs"),
    )
    .expect("third JSON");
    let root = OfflineRootKeypair::from_secret_bytes(hex_decode(
        std::fs::read_to_string(root_dir.join("root-secret.hex"))
            .expect("root secret")
            .trim(),
    ))
    .expect("root key");
    for (name, epoch, ed, ml) in [
        (
            "same-epoch-rebind",
            2,
            third["ed25519_pub"].clone(),
            third["ml_dsa_65_pub"].clone(),
        ),
        (
            "cross-epoch-component",
            3,
            second["ed25519_pub"].clone(),
            third["ml_dsa_65_pub"].clone(),
        ),
    ] {
        let online =
            OnlineVerifyingKeys::from_hex(ed.as_str().expect("ed"), ml.as_str().expect("ml"))
                .expect("conflict keys");
        let cert = root
            .issue_root_cert(&online, epoch, 1_700_000_000, 1_950_000_000, name)
            .expect("conflict cert");
        let path = dir.path(&format!("{name}.json"));
        std::fs::write(&path, serde_json::to_vec_pretty(&cert).expect("cert JSON"))
            .expect("write conflict cert");
        let before = std::fs::read(&state_path).expect("state before conflict");
        assert!(!run_recovery(&root_dir, &path, None).status.success());
        assert_eq!(
            std::fs::read(&state_path).expect("state after conflict"),
            before
        );
    }

    let malformed = dir.path("malformed.json");
    std::fs::write(&malformed, b"not a certificate").expect("malformed evidence");
    let before = std::fs::read(&state_path).expect("state before malformed");
    assert!(!run_recovery(&root_dir, &malformed, None).status.success());
    assert_eq!(
        std::fs::read(&state_path).expect("state after malformed"),
        before
    );

    let other_root = dir.path("other-root");
    assert!(run_cli(&[
        "checkpoint-keygen",
        "--out-dir",
        other_root.to_str().expect("other root"),
    ])
    .status
    .success());
    assert!(!run_recovery(&other_root, &epoch2_cert, Some(2))
        .status
        .success());

    let mut duplicated = read_issuer_state(&root_dir);
    let first_record = duplicated["records"][0].clone();
    duplicated["records"]
        .as_array_mut()
        .expect("records")
        .push(first_record);
    std::fs::write(
        &state_path,
        serde_json::to_vec_pretty(&duplicated).expect("duplicate state JSON"),
    )
    .expect("write duplicate history");
    assert!(
        run_recovery(&root_dir, &root_dir.join("root-cert.json"), None)
            .status
            .success()
    );
    assert_eq!(
        read_issuer_state(&root_dir)["records"]
            .as_array()
            .expect("records")
            .len(),
        3
    );

    let root_sk = root_dir.join("root-secret.hex");
    let cert = root_dir.join("root-cert.json");
    for extra in [["--min-epoch", "0"], ["--unknown", "value"]] {
        let rejected = run_cli(&[
            "checkpoint-cert-recover",
            "--root-sk",
            root_sk.to_str().expect("root"),
            "--cert",
            cert.to_str().expect("cert"),
            extra[0],
            extra[1],
        ]);
        assert!(!rejected.status.success());
    }
}

#[test]
fn legacy_import_missing_state_requires_explicit_floor() {
    let dir = TempDir::new();
    let root_dir = dir.path("root");
    assert!(run_cli(&[
        "checkpoint-keygen",
        "--out-dir",
        root_dir.to_str().expect("root path"),
    ])
    .status
    .success());
    let cert = root_dir.join("root-cert.json");
    preserve_issuer_state(&dir.path("evidence"), &root_dir);
    let missing_floor = run_legacy_import_with_floor(&root_dir, &cert, true, None);
    assert!(!missing_floor.status.success());
    assert!(String::from_utf8_lossy(&missing_floor.stderr).contains("--min-epoch"));
    assert!(!root_dir.join("root-issuer-state.json").exists());
    assert!(
        run_legacy_import_with_floor(&root_dir, &cert, true, Some(3))
            .status
            .success()
    );
    let state = read_issuer_state(&root_dir);
    assert_eq!(state["minimum_epoch"], 3);
    assert!(!issue_cert(
        &root_dir,
        &root_dir,
        &dir.path("forbidden-renewal.json"),
        1,
        false
    )
    .status
    .success());
}

fn directory_snapshot(dir: &Path) -> std::collections::BTreeMap<String, Vec<u8>> {
    std::fs::read_dir(dir)
        .expect("read snapshot dir")
        .map(|entry| {
            let entry = entry.expect("snapshot entry");
            let name = entry.file_name().to_string_lossy().into_owned();
            let file_type = entry.file_type().expect("snapshot file type");
            let contents = if file_type.is_dir() {
                b"<directory>".to_vec()
            } else {
                std::fs::read(entry.path()).expect("snapshot file bytes")
            };
            (name, contents)
        })
        .collect()
}

#[test]
fn output_collision_rotation_preserves_state() {
    let dir = TempDir::new();
    let root_dir = dir.path("root");
    let second_keys = dir.path("second");
    for (command, out_dir) in [
        ("checkpoint-keygen", &root_dir),
        ("checkpoint-online-keygen", &second_keys),
    ] {
        let output = run_cli(&[command, "--out-dir", out_dir.to_str().expect("temp path")]);
        assert!(output.status.success());
    }
    let state_path = root_dir.join("root-issuer-state.json");
    let before = std::fs::read(&state_path).expect("state before collision");
    let out = dir.path("existing-cert.json");
    std::fs::write(&out, b"existing certificate").expect("existing output");
    let output = issue_cert(&root_dir, &second_keys, &out, 2, true);
    assert!(!output.status.success());
    assert!(String::from_utf8_lossy(&output.stderr).contains("refusing to overwrite"));
    assert_eq!(
        std::fs::read(&state_path).expect("state after collision"),
        before
    );
    assert_eq!(
        std::fs::read(&out).expect("existing output"),
        b"existing certificate"
    );
}

#[test]
fn output_failure_after_commit_explains_same_binding_retry() {
    for rotate in [false, true] {
        let dir = TempDir::new();
        let root_dir = dir.path("root");
        let second_keys = dir.path("second");
        for (command, out_dir) in [
            ("checkpoint-keygen", &root_dir),
            ("checkpoint-online-keygen", &second_keys),
        ] {
            let output = run_cli(&[command, "--out-dir", out_dir.to_str().expect("temp path")]);
            assert!(output.status.success());
        }
        let epoch = if rotate { 2 } else { 1 };
        let pubs = if rotate { &second_keys } else { &root_dir };
        let out = dir.path("missing-parent").join("cert.json");
        let output = issue_cert(&root_dir, pubs, &out, epoch, rotate);
        assert!(!output.status.success());
        let stderr = String::from_utf8_lossy(&output.stderr);
        assert!(
            stderr.contains("rerunning the same keys and epoch without --rotate"),
            "{stderr}"
        );
        assert!(!out.exists());
        let state = read_issuer_state(&root_dir);
        assert!(state["records"]
            .as_array()
            .expect("records")
            .iter()
            .any(|record| record["epoch"] == epoch));
    }
}

#[test]
fn keygen_refuses_existing_issuer_artifacts() {
    for artifact in [
        "root-issuer-state.json",
        "root-issuer-state.tmp",
        "root-issuer-state.previous.json",
        "root-issuer-state.invalid.json",
        "root-issuer-state.lock",
    ] {
        let dir = TempDir::new();
        let state = serde_json::to_vec_pretty(&json!({
            "version": 1,
            "root_key_id": "root",
            "minimum_epoch": 1,
            "active_legacy_epoch1": null,
            "records": [
                {
                    "epoch": 1,
                    "ed25519_pub": "a",
                    "ml_dsa_65_pub": "a",
                    "not_before_unix": 0,
                    "not_after_unix": 100,
                    "cert_digest": "cert-1",
                    "legacy": false
                },
                {
                    "epoch": 2,
                    "ed25519_pub": "b",
                    "ml_dsa_65_pub": "b",
                    "not_before_unix": 101,
                    "not_after_unix": 200,
                    "cert_digest": "cert-2",
                    "legacy": false
                }
            ]
        }))
        .expect("state JSON");
        if artifact.ends_with(".lock") {
            std::fs::create_dir(dir.path(artifact)).expect("existing lock");
        } else {
            std::fs::write(dir.path(artifact), state).expect("existing state artifact");
        }
        let before = directory_snapshot(&dir.0);
        let output = run_cli(&[
            "checkpoint-keygen",
            "--out-dir",
            dir.0.to_str().expect("output path"),
        ]);
        assert!(
            !output.status.success(),
            "keygen accepted existing {artifact}"
        );
        let stderr = String::from_utf8_lossy(&output.stderr);
        if artifact.ends_with(".lock") {
            assert!(stderr.contains("issuer state is locked"), "{stderr}");
        } else {
            assert!(
                stderr.contains("issuer state already exists"),
                "{artifact}: {stderr}"
            );
        }
        assert_eq!(
            directory_snapshot(&dir.0),
            before,
            "keygen modified directory containing {artifact}"
        );
    }
}

#[test]
fn online_only_keygen_writes_no_root_material() {
    let dir = TempDir::new();
    let out = run_cli(&[
        "checkpoint-online-keygen",
        "--out-dir",
        dir.0.to_str().expect("temp path"),
    ]);
    assert!(
        out.status.success(),
        "{}",
        String::from_utf8_lossy(&out.stderr)
    );
    let keys = dir.path("online-keys.json");
    let pubs = dir.path("online-pubs.json");
    assert!(keys.is_file());
    assert!(pubs.is_file());
    assert!(!dir.path("root-secret.hex").exists());
    assert!(!dir.path("root-cert.json").exists());
    let raw = std::fs::read_to_string(pubs).expect("public keys");
    let value: serde_json::Value = serde_json::from_str(&raw).expect("public JSON");
    assert_eq!(value["ed25519_pub"].as_str().expect("ed").len(), 64);
    assert_eq!(
        value["ml_dsa_65_pub"].as_str().expect("ml").len(),
        1_952 * 2
    );
}

#[test]
fn cert_issue_requires_explicit_epoch_and_rotate() {
    let dir = TempDir::new();
    let root_dir = dir.path("root");
    let initial = run_cli(&[
        "checkpoint-keygen",
        "--out-dir",
        root_dir.to_str().expect("root path"),
    ]);
    assert!(
        initial.status.success(),
        "{}",
        String::from_utf8_lossy(&initial.stderr)
    );
    let rotated_dir = dir.path("rotated");
    assert!(run_cli(&[
        "checkpoint-online-keygen",
        "--out-dir",
        rotated_dir.to_str().expect("rotated path"),
    ])
    .status
    .success());
    let root_sk = root_dir.join("root-secret.hex");
    let pubs = rotated_dir.join("online-pubs.json");
    let cert_out = dir.path("epoch2.json");
    let common = [
        "checkpoint-cert-issue",
        "--root-sk",
        root_sk.to_str().expect("root sk"),
        "--online-pubs",
        pubs.to_str().expect("pubs"),
        "--out",
        cert_out.to_str().expect("cert out"),
        "--epoch",
        "2",
    ];
    let refused = run_cli(&common);
    assert!(!refused.status.success());
    assert!(!cert_out.exists());
    let mut rotated_args = common.to_vec();
    rotated_args.push("--rotate");
    let rotated = run_cli(&rotated_args);
    assert!(
        rotated.status.success(),
        "{}",
        String::from_utf8_lossy(&rotated.stderr)
    );
    let cert: SignedRootCert =
        serde_json::from_str(&std::fs::read_to_string(&cert_out).expect("read rotated cert"))
            .expect("rotated cert JSON");
    assert_eq!(cert.cert.key_epoch, 2);
    let state: serde_json::Value = serde_json::from_str(
        &std::fs::read_to_string(root_dir.join("root-issuer-state.json")).expect("state"),
    )
    .expect("state JSON");
    assert_eq!(state["records"].as_array().expect("records").len(), 2);
}

#[test]
fn retired_epoch_cannot_be_renewed() {
    let dir = TempDir::new();
    let root_dir = dir.path("root");
    let rotated_dir = dir.path("rotated");
    for (command, out_dir) in [
        ("checkpoint-keygen", &root_dir),
        ("checkpoint-online-keygen", &rotated_dir),
    ] {
        let output = run_cli(&[command, "--out-dir", out_dir.to_str().expect("temp path")]);
        assert!(
            output.status.success(),
            "{}",
            String::from_utf8_lossy(&output.stderr)
        );
    }
    let rotated = run_cli_owned(epoch2_rotation_args(
        &root_dir,
        &rotated_dir,
        &dir.path("epoch2.json"),
    ));
    assert!(
        rotated.status.success(),
        "{}",
        String::from_utf8_lossy(&rotated.stderr)
    );

    let state_path = root_dir.join("root-issuer-state.json");
    let state_before = std::fs::read(&state_path).expect("state before retired renewal");
    let retired_out = dir.path("retired-renewal.json");
    let retired = run_cli(&[
        "checkpoint-cert-issue",
        "--root-sk",
        root_dir.join("root-secret.hex").to_str().expect("root sk"),
        "--online-pubs",
        root_dir
            .join("online-pubs.json")
            .to_str()
            .expect("old pubs"),
        "--out",
        retired_out.to_str().expect("retired out"),
        "--epoch",
        "1",
    ]);
    assert!(!retired.status.success());
    assert!(String::from_utf8_lossy(&retired.stderr).contains("highest recorded epoch"));
    assert!(!retired_out.exists());
    assert_eq!(
        std::fs::read(&state_path).expect("state after retired renewal"),
        state_before
    );
}

#[test]
fn issuer_floor_rejects_rotation_below_minimum() {
    let dir = TempDir::new();
    let root_dir = dir.path("root");
    let rotated_dir = dir.path("rotated");
    for (command, out_dir) in [
        ("checkpoint-keygen", &root_dir),
        ("checkpoint-online-keygen", &rotated_dir),
    ] {
        let output = run_cli(&[command, "--out-dir", out_dir.to_str().expect("temp path")]);
        assert!(
            output.status.success(),
            "{}",
            String::from_utf8_lossy(&output.stderr)
        );
    }
    let state_path = root_dir.join("root-issuer-state.json");
    let mut state: serde_json::Value =
        serde_json::from_str(&std::fs::read_to_string(&state_path).expect("state JSON"))
            .expect("state value");
    state["minimum_epoch"] = json!(3);
    std::fs::write(
        &state_path,
        serde_json::to_vec_pretty(&state).expect("state bytes"),
    )
    .expect("write state floor");
    let state_before = std::fs::read(&state_path).expect("state before floor rotation");
    let out = dir.path("below-floor.json");
    let output = run_cli_owned(epoch2_rotation_args(&root_dir, &rotated_dir, &out));
    assert!(!output.status.success());
    assert!(String::from_utf8_lossy(&output.stderr).contains("operator floor 3"));
    assert!(!out.exists());
    assert_eq!(
        std::fs::read(&state_path).expect("state after floor rotation"),
        state_before
    );
}

#[test]
fn concurrent_issuers_allocate_only_one_epoch_binding() {
    let dir = TempDir::new();
    let root_dir = dir.path("root");
    let first_keys = dir.path("first-keys");
    let second_keys = dir.path("second-keys");
    for (command, out_dir) in [
        ("checkpoint-keygen", &root_dir),
        ("checkpoint-online-keygen", &first_keys),
        ("checkpoint-online-keygen", &second_keys),
    ] {
        let output = run_cli(&[command, "--out-dir", out_dir.to_str().expect("temp path")]);
        assert!(
            output.status.success(),
            "{}",
            String::from_utf8_lossy(&output.stderr)
        );
    }
    let first_out = dir.path("first.json");
    let second_out = dir.path("second.json");
    let first_args = epoch2_rotation_args(&root_dir, &first_keys, &first_out);
    let second_args = epoch2_rotation_args(&root_dir, &second_keys, &second_out);
    let first = std::thread::spawn(move || run_cli_owned(first_args));
    let second = std::thread::spawn(move || run_cli_owned(second_args));
    let results = [
        first.join().expect("first issuer"),
        second.join().expect("second issuer"),
    ];

    assert_eq!(results.iter().filter(|out| out.status.success()).count(), 1);
    assert_eq!(
        results.iter().filter(|out| !out.status.success()).count(),
        1
    );
    assert_eq!(
        usize::from(first_out.is_file()) + usize::from(second_out.is_file()),
        1
    );
    let state: serde_json::Value = serde_json::from_str(
        &std::fs::read_to_string(root_dir.join("root-issuer-state.json")).expect("state"),
    )
    .expect("state JSON");
    let epoch2_records: Vec<_> = state["records"]
        .as_array()
        .expect("records")
        .iter()
        .filter(|record| record["epoch"] == 2)
        .collect();
    assert_eq!(epoch2_records.len(), 1);
}

#[test]
fn crash_recovery_rejects_rebinding_the_recovered_epoch() {
    let dir = TempDir::new();
    let root_dir = dir.path("root");
    let original_keys = dir.path("original-keys");
    let attacker_keys = dir.path("attacker-keys");
    for (command, out_dir) in [
        ("checkpoint-keygen", &root_dir),
        ("checkpoint-online-keygen", &original_keys),
        ("checkpoint-online-keygen", &attacker_keys),
    ] {
        let output = run_cli(&[command, "--out-dir", out_dir.to_str().expect("temp path")]);
        assert!(
            output.status.success(),
            "{}",
            String::from_utf8_lossy(&output.stderr)
        );
    }
    let first_out = dir.path("first.json");
    let first = run_cli_owned(epoch2_rotation_args(&root_dir, &original_keys, &first_out));
    assert!(
        first.status.success(),
        "{}",
        String::from_utf8_lossy(&first.stderr)
    );
    let state_path = root_dir.join("root-issuer-state.json");
    std::fs::rename(&state_path, root_dir.join("root-issuer-state.tmp"))
        .expect("simulate crash before activating new state");

    let retry_out = dir.path("retry.json");
    let retry = run_cli_owned(epoch2_rotation_args(&root_dir, &attacker_keys, &retry_out));
    assert!(!retry.status.success());
    assert!(!retry_out.exists());
    let state: serde_json::Value =
        serde_json::from_str(&std::fs::read_to_string(state_path).expect("recovered state"))
            .expect("state JSON");
    let epoch2_records: Vec<_> = state["records"]
        .as_array()
        .expect("records")
        .iter()
        .filter(|record| record["epoch"] == 2)
        .collect();
    assert_eq!(epoch2_records.len(), 1);
    let pubs: serde_json::Value = serde_json::from_str(
        &std::fs::read_to_string(original_keys.join("online-pubs.json")).expect("public keys"),
    )
    .expect("public JSON");
    assert_eq!(epoch2_records[0]["ed25519_pub"], pubs["ed25519_pub"]);
    assert_eq!(epoch2_records[0]["ml_dsa_65_pub"], pubs["ml_dsa_65_pub"]);
}

#[test]
fn legacy_import_rejects_rebinding_and_keygen_takeover() {
    let dir = TempDir::new();
    let root_dir = dir.path("root");
    let second_keys = dir.path("second");
    for (command, out_dir) in [
        ("checkpoint-keygen", &root_dir),
        ("checkpoint-online-keygen", &second_keys),
    ] {
        let output = run_cli(&[command, "--out-dir", out_dir.to_str().expect("temp path")]);
        assert!(output.status.success());
    }
    let legacy_cert = dir.path("legacy-second.json");
    write_legacy_cert(&root_dir, &second_keys, &legacy_cert, "legacy-second");

    let state_path = root_dir.join("root-issuer-state.json");
    let initial_state = std::fs::read(&state_path).expect("initial state");
    let takeover = run_legacy_import(&root_dir, &legacy_cert, true);
    assert!(!takeover.status.success());
    assert_eq!(std::fs::read(&state_path).expect("state"), initial_state);

    let renewal_out = dir.path("keygen-renewal.json");
    let renewal = run_cli(&[
        "checkpoint-cert-issue",
        "--root-sk",
        root_dir.join("root-secret.hex").to_str().expect("root sk"),
        "--online-pubs",
        root_dir
            .join("online-pubs.json")
            .to_str()
            .expect("root pubs"),
        "--out",
        renewal_out.to_str().expect("renewal out"),
        "--epoch",
        "1",
    ]);
    assert!(renewal.status.success());
    let same_key_import = run_legacy_import(&root_dir, &renewal_out, true);
    assert!(same_key_import.status.success());
    let takeover_after_same_key = run_legacy_import(&root_dir, &legacy_cert, true);
    assert!(!takeover_after_same_key.status.success());

    let rotated = run_cli_owned(epoch2_rotation_args(
        &root_dir,
        &second_keys,
        &dir.path("epoch2.json"),
    ));
    assert!(rotated.status.success());
    let state_before = std::fs::read(&state_path).expect("state before rebinding");
    let rebinding = run_legacy_import(&root_dir, &legacy_cert, true);
    assert!(!rebinding.status.success());
    assert!(!dir.path("forbidden-legacy-cert.json").exists());
    assert_eq!(std::fs::read(&state_path).expect("state"), state_before);
}

#[test]
fn legacy_import_rejects_component_collisions() {
    let dir = TempDir::new();
    let root_dir = dir.path("root");
    let second_keys = dir.path("second");
    let third_keys = dir.path("third");
    for (command, out_dir) in [
        ("checkpoint-keygen", &root_dir),
        ("checkpoint-online-keygen", &second_keys),
        ("checkpoint-online-keygen", &third_keys),
    ] {
        let output = run_cli(&[command, "--out-dir", out_dir.to_str().expect("temp path")]);
        assert!(output.status.success());
    }
    let rotated = run_cli_owned(epoch2_rotation_args(
        &root_dir,
        &second_keys,
        &dir.path("epoch2.json"),
    ));
    assert!(rotated.status.success());
    let second: serde_json::Value = serde_json::from_str(
        &std::fs::read_to_string(second_keys.join("online-pubs.json")).expect("second pubs"),
    )
    .expect("second JSON");
    let third: serde_json::Value = serde_json::from_str(
        &std::fs::read_to_string(third_keys.join("online-pubs.json")).expect("third pubs"),
    )
    .expect("third JSON");
    let root = OfflineRootKeypair::from_secret_bytes(hex_decode(
        std::fs::read_to_string(root_dir.join("root-secret.hex"))
            .expect("root secret")
            .trim(),
    ))
    .expect("root key");
    for (name, ed, ml) in [
        (
            "reused-ed",
            second["ed25519_pub"].clone(),
            third["ml_dsa_65_pub"].clone(),
        ),
        (
            "reused-ml",
            third["ed25519_pub"].clone(),
            second["ml_dsa_65_pub"].clone(),
        ),
    ] {
        let online =
            OnlineVerifyingKeys::from_hex(ed.as_str().expect("ed"), ml.as_str().expect("ml"))
                .expect("collision keys");
        let cert = root
            .issue_root_cert(&online, 1, 1_700_000_000, 1_950_000_000, name)
            .expect("collision cert");
        let path = dir.path(&format!("{name}.json"));
        std::fs::write(&path, serde_json::to_vec_pretty(&cert).expect("cert JSON"))
            .expect("write collision cert");
        let state_path = root_dir.join("root-issuer-state.json");
        let before = std::fs::read(&state_path).expect("state before collision");
        let output = run_legacy_import(&root_dir, &path, true);
        assert!(!output.status.success(), "{name} imported");
        assert_eq!(std::fs::read(&state_path).expect("state"), before);
    }
}

#[test]
fn legacy_exact_retry_cannot_change_active_after_rotation() {
    let dir = TempDir::new();
    let root_dir = dir.path("root");
    let second_keys = dir.path("second");
    for (command, out_dir) in [
        ("checkpoint-keygen", &root_dir),
        ("checkpoint-online-keygen", &second_keys),
    ] {
        let output = run_cli(&[command, "--out-dir", out_dir.to_str().expect("temp path")]);
        assert!(output.status.success());
    }
    let initial_cert = root_dir.join("root-cert.json");
    let imported = run_legacy_import(&root_dir, &initial_cert, true);
    assert!(imported.status.success());
    let rotated = run_cli_owned(epoch2_rotation_args(
        &root_dir,
        &second_keys,
        &dir.path("epoch2.json"),
    ));
    assert!(rotated.status.success());
    let state_path = root_dir.join("root-issuer-state.json");
    let before = std::fs::read(&state_path).expect("state before exact retry");
    let retry = run_legacy_import(&root_dir, &initial_cert, true);
    assert!(!retry.status.success());
    assert_eq!(std::fs::read(&state_path).expect("state"), before);
}

#[test]
fn legacy_import_allows_history_after_new_tool_renewal() {
    let dir = TempDir::new();
    let root_dir = dir.path("root");
    let other_keys = dir.path("other");
    for (command, out_dir) in [
        ("checkpoint-keygen", &root_dir),
        ("checkpoint-online-keygen", &other_keys),
    ] {
        let output = run_cli(&[command, "--out-dir", out_dir.to_str().expect("temp path")]);
        assert!(output.status.success());
    }
    let state_path = root_dir.join("root-issuer-state.json");
    let evidence = dir.path("evidence");
    std::fs::create_dir(&evidence).expect("evidence dir");
    std::fs::rename(&state_path, evidence.join("root-issuer-state.json"))
        .expect("preserve initial state");
    let initial_cert = root_dir.join("root-cert.json");
    assert!(
        run_legacy_import_with_floor(&root_dir, &initial_cert, true, Some(1))
            .status
            .success()
    );
    let renewal = run_cli(&[
        "checkpoint-cert-issue",
        "--root-sk",
        root_dir.join("root-secret.hex").to_str().expect("root sk"),
        "--online-pubs",
        root_dir
            .join("online-pubs.json")
            .to_str()
            .expect("root pubs"),
        "--out",
        dir.path("renewal.json").to_str().expect("renewal out"),
        "--epoch",
        "1",
    ]);
    assert!(renewal.status.success());
    let other_cert = dir.path("legacy-other.json");
    write_legacy_cert(&root_dir, &other_keys, &other_cert, "legacy-other");
    let imported = run_legacy_import(&root_dir, &other_cert, false);
    assert!(
        imported.status.success(),
        "{}",
        String::from_utf8_lossy(&imported.stderr)
    );

    let reloaded_renewal = issue_cert(
        &root_dir,
        &root_dir,
        &dir.path("second-renewal.json"),
        1,
        false,
    );
    assert!(
        reloaded_renewal.status.success(),
        "{}",
        String::from_utf8_lossy(&reloaded_renewal.stderr)
    );
    let state = read_issuer_state(&root_dir);
    assert!(state["records"]
        .as_array()
        .expect("records")
        .iter()
        .all(|record| record["legacy"] == true));
}

#[test]
fn lone_previous_state_fails_closed_without_certificate_output() {
    let dir = TempDir::new();
    let root_dir = dir.path("root");
    let second_keys = dir.path("second");
    let third_keys = dir.path("third");
    for (command, out_dir) in [
        ("checkpoint-keygen", &root_dir),
        ("checkpoint-online-keygen", &second_keys),
        ("checkpoint-online-keygen", &third_keys),
    ] {
        let output = run_cli(&[command, "--out-dir", out_dir.to_str().expect("temp path")]);
        assert!(output.status.success());
    }
    assert!(
        issue_cert(&root_dir, &second_keys, &dir.path("epoch2.json"), 2, true)
            .status
            .success()
    );

    let state_path = root_dir.join("root-issuer-state.json");
    let previous_path = root_dir.join("root-issuer-state.previous.json");
    let evidence = dir.path("evidence");
    std::fs::create_dir(&evidence).expect("evidence dir");
    std::fs::rename(&state_path, evidence.join("root-issuer-state.json"))
        .expect("preserve current state");
    let current_before = std::fs::read(evidence.join("root-issuer-state.json"))
        .expect("current state before rollback attempt");
    let previous_before = std::fs::read(&previous_path).expect("previous state before");
    let forbidden_out = dir.path("rollback-epoch2.json");

    let rejected = issue_cert(&root_dir, &third_keys, &forbidden_out, 2, true);
    assert!(!rejected.status.success());
    assert!(String::from_utf8_lossy(&rejected.stderr).contains("previous issuer state"));
    assert!(!forbidden_out.exists());
    assert!(!state_path.exists());
    assert_eq!(
        std::fs::read(&previous_path).expect("previous state after"),
        previous_before
    );
    assert_eq!(
        std::fs::read(evidence.join("root-issuer-state.json"))
            .expect("current state after rollback attempt"),
        current_before
    );
}

#[test]
fn recovery_exact_retry_succeeds_with_multiple_legacy_bindings() {
    let dir = TempDir::new();
    let root_dir = dir.path("root");
    let other_keys = dir.path("other");
    for (command, out_dir) in [
        ("checkpoint-keygen", &root_dir),
        ("checkpoint-online-keygen", &other_keys),
    ] {
        let output = run_cli(&[command, "--out-dir", out_dir.to_str().expect("temp path")]);
        assert!(output.status.success());
    }
    let initial_cert = root_dir.join("root-cert.json");
    preserve_issuer_state(&dir.path("evidence"), &root_dir);
    assert!(
        run_legacy_import_with_floor(&root_dir, &initial_cert, true, Some(1))
            .status
            .success()
    );
    let other_cert = dir.path("legacy-other.json");
    write_legacy_cert(&root_dir, &other_keys, &other_cert, "legacy-other");
    assert!(run_legacy_import(&root_dir, &other_cert, false)
        .status
        .success());

    let state_path = root_dir.join("root-issuer-state.json");
    let before = std::fs::read(&state_path).expect("state before exact recovery retry");
    let retry = run_recovery(&root_dir, &initial_cert, None);
    assert!(
        retry.status.success(),
        "{}",
        String::from_utf8_lossy(&retry.stderr)
    );
    assert_eq!(
        std::fs::read(&state_path).expect("state after retry"),
        before
    );
}

#[test]
fn legacy_import_requires_an_explicit_active_binding() {
    let dir = TempDir::new();
    let root_dir = dir.path("root");
    assert!(run_cli(&[
        "checkpoint-keygen",
        "--out-dir",
        root_dir.to_str().expect("root path"),
    ])
    .status
    .success());
    let other_dir = dir.path("other");
    assert!(run_cli(&[
        "checkpoint-online-keygen",
        "--out-dir",
        other_dir.to_str().expect("other path"),
    ])
    .status
    .success());
    let root_sk = root_dir.join("root-secret.hex");
    let root = OfflineRootKeypair::from_secret_bytes(hex_decode(
        std::fs::read_to_string(&root_sk)
            .expect("root secret")
            .trim(),
    ))
    .expect("root key");
    let pubs: serde_json::Value = serde_json::from_str(
        &std::fs::read_to_string(other_dir.join("online-pubs.json")).expect("pubs"),
    )
    .expect("pubs JSON");
    let online = OnlineVerifyingKeys::from_hex(
        pubs["ed25519_pub"].as_str().expect("ed"),
        pubs["ml_dsa_65_pub"].as_str().expect("ml"),
    )
    .expect("online verifying keys");
    let other_cert = root
        .issue_root_cert(&online, 1, 1_700_000_000, 1_950_000_000, "legacy-other")
        .expect("other legacy cert");
    let other_cert_path = dir.path("legacy-other.json");
    std::fs::write(
        &other_cert_path,
        serde_json::to_vec_pretty(&other_cert).expect("cert JSON"),
    )
    .expect("write other cert");
    preserve_issuer_state(&dir.path("legacy-evidence"), &root_dir);
    let initial_cert = root_dir.join("root-cert.json");
    let refused = run_legacy_import_with_floor(&root_dir, &initial_cert, false, Some(1));
    assert!(!refused.status.success());
    let imported = run_legacy_import_with_floor(&root_dir, &initial_cert, true, Some(1));
    assert!(
        imported.status.success(),
        "{}",
        String::from_utf8_lossy(&imported.stderr)
    );
    assert!(run_cli(&[
        "checkpoint-cert-import",
        "--root-sk",
        root_sk.to_str().expect("root sk"),
        "--cert",
        other_cert_path.to_str().expect("other cert"),
    ])
    .status
    .success());
    let non_active_renewal = run_cli(&[
        "checkpoint-cert-issue",
        "--root-sk",
        root_sk.to_str().expect("root sk"),
        "--online-pubs",
        other_dir
            .join("online-pubs.json")
            .to_str()
            .expect("other pubs"),
        "--out",
        dir.path("forbidden.json").to_str().expect("forbidden"),
        "--epoch",
        "1",
    ]);
    assert!(!non_active_renewal.status.success());
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn cli_keygen_cert_audit_rewrite_rollback_and_hygiene() {
    let dir = TempDir::new();
    let keys_dir = dir.path("keys");
    let keys_dir_str = keys_dir.to_str().expect("utf8 path").to_string();
    let all_outputs: std::cell::RefCell<Vec<Output>> = std::cell::RefCell::new(Vec::new());
    let run_tracked = |args: &[&str]| -> Output {
        let out = run_cli(args);
        all_outputs.borrow_mut().push(Output {
            status: out.status,
            stdout: out.stdout.clone(),
            stderr: out.stderr.clone(),
        });
        out
    };

    // 1. Keygen and create-new / 0600 guarantees.
    let kg = run_tracked(&[
        "checkpoint-keygen",
        "--out-dir",
        &keys_dir_str,
        "--days",
        "30",
    ]);
    assert!(
        kg.status.success(),
        "keygen failed: {}",
        String::from_utf8_lossy(&kg.stderr)
    );
    let rerun = run_tracked(&["checkpoint-keygen", "--out-dir", &keys_dir_str]);
    assert!(
        !rerun.status.success(),
        "keygen must never overwrite existing key files"
    );
    for name in [
        "root-secret.hex",
        "root-pub.hex",
        "online-keys.json",
        "online-pubs.json",
        "root-cert.json",
    ] {
        assert!(keys_dir.join(name).is_file(), "missing {name}");
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        for name in ["root-secret.hex", "online-keys.json"] {
            let mode = std::fs::metadata(keys_dir.join(name))
                .expect("meta")
                .permissions()
                .mode();
            assert_eq!(mode & 0o777, 0o600, "{name} must be 0600");
        }
    }

    let root_pub = std::fs::read_to_string(keys_dir.join("root-pub.hex"))
        .expect("read root pub")
        .trim()
        .to_string();
    let root_sk_hex = std::fs::read_to_string(keys_dir.join("root-secret.hex"))
        .expect("read root sk")
        .trim()
        .to_string();
    let keys_json: serde_json::Value = serde_json::from_str(
        &std::fs::read_to_string(keys_dir.join("online-keys.json")).expect("read online keys"),
    )
    .expect("parse online keys json");
    let ed_seed_hex = keys_json["ed25519_seed"]
        .as_str()
        .expect("ed seed")
        .to_string();
    let ml_seed_hex = keys_json["ml_dsa_65_seed"]
        .as_str()
        .expect("ml seed")
        .to_string();

    // 2. Cert issuance from public keys only (online private keys not passed).
    let cert2_path = dir.path("reissued-cert.json");
    let ci = run_tracked(&[
        "checkpoint-cert-issue",
        "--root-sk",
        keys_dir.join("root-secret.hex").to_str().expect("path"),
        "--online-pubs",
        keys_dir.join("online-pubs.json").to_str().expect("path"),
        "--out",
        cert2_path.to_str().expect("path"),
        "--epoch",
        "1",
        "--days",
        "15",
        "--label",
        "offline-rotation",
    ]);
    assert!(
        ci.status.success(),
        "cert-issue failed: {}",
        String::from_utf8_lossy(&ci.stderr)
    );
    let reissued: SignedRootCert =
        serde_json::from_str(&std::fs::read_to_string(&cert2_path).expect("read cert2"))
            .expect("parse cert2");
    verify_root_cert(&root_pub, &reissued, None).expect("reissued cert verifies");
    assert_eq!(reissued.cert.operator_label, "offline-rotation");

    // 3. Start a real loopback witness with these keys and cert.
    let initial_cert: SignedRootCert = serde_json::from_str(
        &std::fs::read_to_string(keys_dir.join("root-cert.json")).expect("read cert"),
    )
    .expect("parse initial cert");
    let online_keys =
        OnlineSigningKeys::from_seeds(&hex_decode(&ed_seed_hex), &hex_decode(&ml_seed_hex))
            .expect("online keys from exported seeds");
    let witness_db = dir.path("witness-ledger.db");
    let state = Arc::new(
        WitnessState::open(
            &witness_db,
            online_keys,
            initial_cert,
            PUSH_TOKEN,
            &root_pub,
            1,
        )
        .expect("open witness"),
    );
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0")
        .await
        .expect("bind");
    let witness_addr = listener.local_addr().expect("addr");
    let witness_url = format!("http://{witness_addr}");
    let witness_task = tokio::spawn(serve_listener(listener, state));

    // 4. Populate a decoy store and push two checkpoints through the worker.
    let decoy_db = dir.path("decoy.db");
    let mut store = EventStore::open(&decoy_db).expect("open decoy db");
    for i in 0..15 {
        store
            .append(
                "audit-session",
                EventKind::ToolCalled,
                json!({"tool": "read_runbook", "n": i}),
            )
            .expect("append");
    }
    let cfg = CheckpointConfig::parse_config(
        Some("5"),
        Some(&format!("{witness_url}/v1/checkpoints")),
        None,
        Some(PUSH_TOKEN),
        Some(&root_pub),
        None,
    )
    .expect("cfg")
    .expect("enabled");
    let mut worker = CheckpointWorker::new(cfg).expect("worker");
    let s1 = worker
        .step(store.checkpoint_snapshot().expect("snap1"), &decoy_db)
        .await;
    assert_eq!(
        s1,
        CheckpointStep::Witnessed {
            checkpoint_seq: 1,
            head_rowid: 15
        }
    );

    // Backup at checkpoint 1 for rollback proof later.
    let backup_db = dir.path("backup-at-cp1.db");
    std::fs::copy(&decoy_db, &backup_db).expect("backup copy");

    for i in 15..25 {
        store
            .append(
                "audit-session",
                EventKind::ToolCalled,
                json!({"tool": "read_runbook", "n": i}),
            )
            .expect("append more");
    }
    let s2 = worker
        .step(store.checkpoint_snapshot().expect("snap2"), &decoy_db)
        .await;
    assert_eq!(
        s2,
        CheckpointStep::Witnessed {
            checkpoint_seq: 2,
            head_rowid: 25
        }
    );
    drop(store);

    // Fetch export envelopes from the witness directly for export-file mode.
    let client = reqwest::Client::builder()
        .no_proxy()
        .build()
        .expect("http client");
    let envelopes: Vec<SignedCheckpoint> = client
        .get(format!("{witness_url}/v1/checkpoints"))
        .send()
        .await
        .expect("list resp")
        .json()
        .await
        .expect("list json");
    assert_eq!(envelopes.len(), 2);
    let export_json_path = dir.path("export.json");
    std::fs::write(
        &export_json_path,
        serde_json::to_vec_pretty(&envelopes).expect("ser"),
    )
    .expect("write export");
    let export_jsonl_path = dir.path("export.jsonl");
    let jsonl = envelopes
        .iter()
        .map(|e| serde_json::to_string(e).expect("line"))
        .collect::<Vec<_>>()
        .join("\n");
    std::fs::write(&export_jsonl_path, jsonl).expect("write jsonl");

    let stale_epoch = run_tracked(&[
        "verify-witness",
        "--db",
        decoy_db.to_str().expect("path"),
        "--root-pub",
        &root_pub,
        "--export",
        export_json_path.to_str().expect("path"),
        "--min-epoch",
        "2",
    ]);
    assert!(!stale_epoch.status.success());
    assert!(String::from_utf8_lossy(&stale_epoch.stderr).contains("epoch_below_minimum"));
    assert!(!String::from_utf8_lossy(&stale_epoch.stdout).contains("verify-witness: PASS"));
    for invalid in ["0", "-1", "abc", "9223372036854775808"] {
        let output = run_tracked(&[
            "verify-witness",
            "--db",
            decoy_db.to_str().expect("path"),
            "--root-pub",
            &root_pub,
            "--export",
            export_json_path.to_str().expect("path"),
            "--min-epoch",
            invalid,
        ]);
        assert!(!output.status.success());
        assert!(String::from_utf8_lossy(&output.stderr)
            .contains("--min-epoch must be an integer in 1..=i64::MAX"));
        assert!(!String::from_utf8_lossy(&output.stdout).contains("verify-witness: PASS"));
    }

    // 5. verify-witness PASS: URL pull, root-pub file, JSON array export, JSONL export.
    let expected_final_digest = mirage_core::checkpoint::checkpoint_digest_hex(
        &envelopes.last().expect("last envelope").checkpoint,
    )
    .expect("final digest");
    let decoy_str = decoy_db.to_str().expect("path");
    let before_bytes = std::fs::read(&decoy_db).expect("read original before");
    for args in [
        vec![
            "verify-witness",
            "--db",
            decoy_str,
            "--root-pub",
            &root_pub,
            "--witness-url",
            &witness_url,
        ],
        vec![
            "verify-witness",
            "--db",
            decoy_str,
            "--root-pub",
            keys_dir.join("root-pub.hex").to_str().expect("p"),
            "--export",
            export_json_path.to_str().expect("p"),
        ],
        vec![
            "verify-witness",
            "--db",
            decoy_str,
            "--root-pub",
            &root_pub,
            "--export",
            export_jsonl_path.to_str().expect("p"),
        ],
    ] {
        let out = run_tracked(&args);
        assert!(
            out.status.success(),
            "verify-witness failed: {}",
            String::from_utf8_lossy(&out.stderr)
        );
        assert!(String::from_utf8_lossy(&out.stdout).contains("verify-witness: PASS"));
        assert!(String::from_utf8_lossy(&out.stdout)
            .contains(&format!("final_checkpoint_digest={expected_final_digest}")));
    }
    assert_eq!(
        std::fs::read(&decoy_db).expect("read original after"),
        before_bytes,
        "verify-witness modified the original evidence database"
    );

    // 6. Core attack: rewrite an early row AND recompute its SHA-256 row checksum.
    //    Naive per-row session_events passes; verify-witness MUST fail.
    let tampered_db = dir.path("tampered.db");
    std::fs::copy(&decoy_db, &tampered_db).expect("copy tampered");
    let target_rowid: i64 = {
        let conn = rusqlite::Connection::open(&tampered_db).expect("open tampered sqlite");
        let (rowid, canonical): (i64, Vec<u8>) = conn
            .query_row(
                "SELECT rowid, canonical FROM events WHERE rowid = 5",
                [],
                |r| Ok((r.get(0)?, r.get(1)?)),
            )
            .expect("read row 5");
        let mut value: serde_json::Value =
            serde_json::from_slice(&canonical).expect("canonical json");
        value["payload"]["forged_by_attacker"] = json!("rewritten with valid checksum");
        let new_canonical = serde_json::to_vec(&value).expect("encode mutated canonical");
        let new_sum = sha256_row_checksum(&new_canonical);
        conn.execute(
            "UPDATE events SET canonical = ?1, checksum = ?2, hash_alg = 'sha256' WHERE rowid = ?3",
            rusqlite::params![new_canonical, new_sum, rowid],
        )
        .expect("update tampered row");
        rowid
    };
    assert_eq!(target_rowid, 5);
    {
        let check_store = EventStore::open(&tampered_db).expect("open tampered via EventStore");
        let naive = check_store.session_events("audit-session");
        assert!(
            naive.is_ok(),
            "naive per-row verification should pass after checksum rebuild"
        );
        assert_eq!(naive.expect("events").len(), 25);
    }
    let tamper_out = run_tracked(&[
        "verify-witness",
        "--db",
        tampered_db.to_str().expect("p"),
        "--root-pub",
        &root_pub,
        "--witness-url",
        &witness_url,
    ]);
    assert!(
        !tamper_out.status.success(),
        "rewritten row with rebuilt checksum must fail audit"
    );
    let tamper_err = String::from_utf8_lossy(&tamper_out.stderr);
    assert!(
        tamper_err.contains("chain_head mismatch"),
        "unexpected stderr: {tamper_err}"
    );
    assert!(
        tamper_err.contains("checkpoint_seq"),
        "stderr lacks checkpoint_seq: {tamper_err}"
    );

    // 7. Rollback: DB backup shorter than last witnessed head_rowid fails clearly.
    let rb_out = run_tracked(&[
        "verify-witness",
        "--db",
        backup_db.to_str().expect("p"),
        "--root-pub",
        &root_pub,
        "--witness-url",
        &witness_url,
    ]);
    assert!(!rb_out.status.success(), "rolled-back DB must fail audit");
    let rb_err = String::from_utf8_lossy(&rb_out.stderr);
    assert!(
        rb_err.contains("rollback proven"),
        "unexpected rollback stderr: {rb_err}"
    );

    // 8. Anti-downgrade: strip ML-DSA-65 signature in an export file.
    let mut stripped = envelopes.clone();
    stripped[0].signature.ml_dsa_65_sig = "00".repeat(3309);
    let stripped_path = dir.path("stripped.json");
    std::fs::write(
        &stripped_path,
        serde_json::to_vec(&stripped).expect("ser stripped"),
    )
    .expect("write stripped");
    let strip_out = run_tracked(&[
        "verify-witness",
        "--db",
        decoy_str,
        "--root-pub",
        &root_pub,
        "--export",
        stripped_path.to_str().expect("p"),
    ]);
    assert!(
        !strip_out.status.success(),
        "stripped ML-DSA signature must fail audit"
    );

    // 9. Wrong pinned root key fails (never trust envelope-supplied cert root id alone).
    let wrong_root = format!("bb{}", &root_pub[2..]);
    let wrong_root_out = run_tracked(&[
        "verify-witness",
        "--db",
        decoy_str,
        "--root-pub",
        &wrong_root,
        "--export",
        export_json_path.to_str().expect("p"),
    ]);
    assert!(
        !wrong_root_out.status.success(),
        "wrong root public key must fail"
    );

    // 10. Secret hygiene across every CLI stdout/stderr and on-disk stores.
    let secrets = vec![
        PUSH_TOKEN.to_string(),
        ed_seed_hex,
        ml_seed_hex,
        root_sk_hex,
    ];
    for out in &*all_outputs.borrow() {
        assert_contains_secrets(out, &secrets);
    }
    for path in [&decoy_db, &witness_db] {
        let bytes = std::fs::read(path).expect("read db file bytes");
        for secret in [&secrets[0], &secrets[1], &secrets[2]] {
            assert!(
                bytes.windows(secret.len()).all(|w| w != secret.as_bytes()),
                "secret persisted in {}",
                path.display()
            );
        }
    }
    witness_task.abort();
}

mod audit_policy_regression {
    use super::*;
    use mirage_core::checkpoint::{
        checkpoint_digest_hex, genesis_checkpoint_digest, CheckpointHead,
        ALG_SUITE_ED25519_ML_DSA_65, CHECKPOINT_VERSION,
    };
    use mirage_core::store::CheckpointSnapshot;

    fn checkpoint(
        snapshot: &CheckpointSnapshot,
        checkpoint_seq: u64,
        previous: Option<&CheckpointHead>,
    ) -> CheckpointHead {
        CheckpointHead {
            checkpoint_version: CHECKPOINT_VERSION,
            alg_suite: ALG_SUITE_ED25519_ML_DSA_65.to_string(),
            store_id: snapshot.store_id.clone(),
            checkpoint_seq,
            head_rowid: snapshot.head_rowid,
            chain_head: snapshot.chain_head.clone(),
            prev_checkpoint_digest: match previous {
                Some(previous) => checkpoint_digest_hex(previous).expect("previous digest"),
                None => genesis_checkpoint_digest(&snapshot.store_id),
            },
            interval_secs: 5,
            created_at_unix: 1_800_000_000 + checkpoint_seq as i64,
        }
    }

    fn certificate(
        root: &OfflineRootKeypair,
        online: &OnlineSigningKeys,
        epoch: u64,
        label: &str,
    ) -> SignedRootCert {
        root.issue_root_cert(
            &online.verifying_keys(),
            epoch,
            1_700_000_000,
            1_950_000_000,
            label,
        )
        .expect("audit certificate")
    }

    fn run_export_audit(
        dir: &TempDir,
        name: &str,
        db_path: &Path,
        root_pub: &str,
        envelopes: &[SignedCheckpoint],
    ) -> Output {
        let export = dir.path(&format!("{name}.json"));
        std::fs::write(
            &export,
            serde_json::to_vec(envelopes).expect("audit export JSON"),
        )
        .expect("write audit export");
        run_cli(&[
            "verify-witness",
            "--db",
            db_path.to_str().expect("database path"),
            "--root-pub",
            root_pub,
            "--export",
            export.to_str().expect("export path"),
            "--min-epoch",
            "1",
        ])
    }

    fn assert_failed_audit(
        dir: &TempDir,
        name: &str,
        evidence_dir: &Path,
        db_path: &Path,
        root_pub: &str,
        envelopes: &[SignedCheckpoint],
        expected_error: &str,
    ) {
        let before = directory_snapshot(evidence_dir);
        let output = run_export_audit(dir, name, db_path, root_pub, envelopes);
        assert!(
            !output.status.success(),
            "{name} unexpectedly passed: {}",
            String::from_utf8_lossy(&output.stdout)
        );
        let stderr = String::from_utf8_lossy(&output.stderr);
        assert!(stderr.contains(expected_error), "{name}: {stderr}");
        let stdout = String::from_utf8_lossy(&output.stdout);
        assert!(!stdout.contains("verify-witness: PASS"), "{name}: {stdout}");
        assert!(
            !stdout.contains("final_checkpoint_digest="),
            "{name}: {stdout}"
        );
        assert_eq!(
            directory_snapshot(evidence_dir),
            before,
            "{name} modified source evidence"
        );
    }

    fn assert_successful_audit(
        dir: &TempDir,
        name: &str,
        evidence_dir: &Path,
        db_path: &Path,
        root_pub: &str,
        envelopes: &[SignedCheckpoint],
    ) {
        let before = directory_snapshot(evidence_dir);
        let output = run_export_audit(dir, name, db_path, root_pub, envelopes);
        assert!(
            output.status.success(),
            "{name} failed: {}",
            String::from_utf8_lossy(&output.stderr)
        );
        let stdout = String::from_utf8_lossy(&output.stdout);
        let expected_digest = checkpoint_digest_hex(
            &envelopes
                .last()
                .expect("successful audit envelope")
                .checkpoint,
        )
        .expect("expected final digest");
        assert!(stdout.contains("verify-witness: PASS"), "{name}: {stdout}");
        assert!(
            stdout.contains(&format!("final_checkpoint_digest={expected_digest}")),
            "{name}: {stdout}"
        );
        assert_eq!(
            directory_snapshot(evidence_dir),
            before,
            "{name} modified source evidence"
        );
    }

    #[test]
    fn cli_audit_certificate_history_regression_matrix() {
        let dir = TempDir::new();
        let evidence_dir = dir.path("evidence");
        std::fs::create_dir(&evidence_dir).expect("create audit evidence dir");
        let db_path = evidence_dir.join("decoy.db");
        let mut store = EventStore::open(&db_path).expect("open audit policy store");
        for index in 0..2 {
            store
                .append(
                    "audit-policy",
                    EventKind::ToolCalled,
                    json!({"tool": "read_runbook", "index": index}),
                )
                .expect("append first audit rows");
        }
        let first_snapshot = store.checkpoint_snapshot().expect("first audit snapshot");
        for index in 2..4 {
            store
                .append(
                    "audit-policy",
                    EventKind::ToolCalled,
                    json!({"tool": "read_runbook", "index": index}),
                )
                .expect("append second audit rows");
        }
        let second_snapshot = store.checkpoint_snapshot().expect("second audit snapshot");
        drop(store);

        let first_head = checkpoint(&first_snapshot, 1, None);
        let second_head = checkpoint(&second_snapshot, 2, Some(&first_head));
        let root = OfflineRootKeypair::generate().expect("audit policy root");
        let root_pub = root.verifying_key_hex();
        let first = OnlineSigningKeys::generate().expect("first audit keys");
        let second = OnlineSigningKeys::generate().expect("second audit keys");
        let first_seeds = first.export_seeds();
        let second_seeds = second.export_seeds();
        let reused_ed = OnlineSigningKeys::from_seeds(&first_seeds.0, &second_seeds.1)
            .expect("audit reused Ed25519 component");
        let reused_ml = OnlineSigningKeys::from_seeds(&second_seeds.0, &first_seeds.1)
            .expect("audit reused ML-DSA component");
        let first_epoch1 = certificate(&root, &first, 1, "audit-first-epoch1");
        let first_epoch1_renewal = certificate(&root, &first, 1, "audit-first-renewal");
        let second_epoch1 = certificate(&root, &second, 1, "audit-second-epoch1");
        let second_epoch2 = certificate(&root, &second, 2, "audit-second-epoch2");
        let reused_ed_epoch2 = certificate(&root, &reused_ed, 2, "audit-reused-ed");
        let reused_ml_epoch2 = certificate(&root, &reused_ml, 2, "audit-reused-ml");

        let signed = |keys: &OnlineSigningKeys, cert: &SignedRootCert, head: &CheckpointHead| {
            keys.sign_checkpoint(head.clone(), cert.clone())
                .expect("signed audit checkpoint")
        };
        let first_epoch2_envelope = signed(&second, &second_epoch2, &first_head);
        let second_epoch1_envelope = signed(&first, &first_epoch1, &second_head);
        assert_failed_audit(
            &dir,
            "epoch-regression",
            &evidence_dir,
            &db_path,
            &root_pub,
            &[first_epoch2_envelope, second_epoch1_envelope.clone()],
            "epoch_regression",
        );

        let first_epoch1_envelope = signed(&first, &first_epoch1, &first_head);
        let conflicting_second = signed(&second, &second_epoch1, &second_head);
        assert_failed_audit(
            &dir,
            "same-epoch-conflict",
            &evidence_dir,
            &db_path,
            &root_pub,
            &[first_epoch1_envelope.clone(), conflicting_second],
            "same_epoch_key_conflict",
        );

        let reused_ed_second = signed(&reused_ed, &reused_ed_epoch2, &second_head);
        assert_failed_audit(
            &dir,
            "reused-ed25519",
            &evidence_dir,
            &db_path,
            &root_pub,
            &[first_epoch1_envelope.clone(), reused_ed_second],
            "cross_epoch_key_reuse",
        );

        let reused_ml_second = signed(&reused_ml, &reused_ml_epoch2, &second_head);
        assert_failed_audit(
            &dir,
            "reused-ml-dsa",
            &evidence_dir,
            &db_path,
            &root_pub,
            &[first_epoch1_envelope.clone(), reused_ml_second],
            "cross_epoch_key_reuse",
        );

        let renewed_second = signed(&first, &first_epoch1_renewal, &second_head);
        assert_successful_audit(
            &dir,
            "valid-renewal",
            &evidence_dir,
            &db_path,
            &root_pub,
            &[first_epoch1_envelope.clone(), renewed_second],
        );

        let rotated_second = signed(&second, &second_epoch2, &second_head);
        assert_successful_audit(
            &dir,
            "valid-rotation",
            &evidence_dir,
            &db_path,
            &root_pub,
            &[first_epoch1_envelope.clone(), rotated_second],
        );

        let same_policy_second = signed(&first, &first_epoch1, &second_head);
        assert_failed_audit(
            &dir,
            "reversed-order",
            &evidence_dir,
            &db_path,
            &root_pub,
            &[same_policy_second, first_epoch1_envelope.clone()],
            "chain transition invalid",
        );

        let duplicate_export = dir.path("duplicate-floor.json");
        std::fs::write(
            &duplicate_export,
            serde_json::to_vec(&vec![first_epoch1_envelope]).expect("duplicate export JSON"),
        )
        .expect("write duplicate export");
        let before = directory_snapshot(&evidence_dir);
        let duplicate = run_cli(&[
            "verify-witness",
            "--db",
            db_path.to_str().expect("database path"),
            "--root-pub",
            &root_pub,
            "--export",
            duplicate_export.to_str().expect("export path"),
            "--min-epoch",
            "1",
            "--min-epoch",
            "1",
        ]);
        assert!(!duplicate.status.success());
        assert!(
            String::from_utf8_lossy(&duplicate.stderr).contains("duplicate argument '--min-epoch'")
        );
        assert!(!String::from_utf8_lossy(&duplicate.stdout).contains("verify-witness: PASS"));
        assert_eq!(directory_snapshot(&evidence_dir), before);
    }
}

mod operator_runbook {
    use super::*;

    const RECOVERY_PUSH_TOKEN: &str = "cli-e2e-recovery-token-0123456789abcdef";

    fn run_ok(args: Vec<String>) -> Output {
        let output = run_cli_owned(args);
        assert!(
            output.status.success(),
            "command failed: {}",
            String::from_utf8_lossy(&output.stderr)
        );
        output
    }

    fn load_keys(dir: &Path) -> OnlineSigningKeys {
        let value: serde_json::Value = serde_json::from_str(
            &std::fs::read_to_string(dir.join("online-keys.json")).expect("online key JSON"),
        )
        .expect("parse online keys");
        OnlineSigningKeys::from_seeds(
            &hex_decode(value["ed25519_seed"].as_str().expect("Ed25519 seed")),
            &hex_decode(value["ml_dsa_65_seed"].as_str().expect("ML-DSA seed")),
        )
        .expect("load online signing keys")
    }

    fn load_cert(path: &Path) -> SignedRootCert {
        serde_json::from_str(&std::fs::read_to_string(path).expect("certificate JSON"))
            .expect("parse certificate")
    }

    fn issue_cert(root: &Path, pubs: &Path, out: &Path, epoch: u64, rotate: bool) {
        let mut args = vec![
            "checkpoint-cert-issue".to_string(),
            "--root-sk".to_string(),
            root.join("root-secret.hex").display().to_string(),
            "--online-pubs".to_string(),
            pubs.join("online-pubs.json").display().to_string(),
            "--out".to_string(),
            out.display().to_string(),
            "--epoch".to_string(),
            epoch.to_string(),
        ];
        if rotate {
            args.push("--rotate".to_string());
        }
        run_ok(args);
    }

    async fn start_witness(
        db: &Path,
        keys: OnlineSigningKeys,
        cert: SignedRootCert,
        push_token: &str,
        root_pub: &str,
        min_epoch: u64,
    ) -> (String, tokio::task::JoinHandle<Result<(), String>>) {
        let state = WitnessState::open(db, keys, cert, push_token, root_pub, min_epoch)
            .expect("start runbook witness");
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0")
            .await
            .expect("bind runbook witness");
        let url = format!("http://{}", listener.local_addr().expect("witness address"));
        let task = tokio::spawn(serve_listener(listener, Arc::new(state)));
        (url, task)
    }

    async fn stop_witness(task: tokio::task::JoinHandle<Result<(), String>>) {
        task.abort();
        let _ = task.await;
    }

    fn worker(url: &str, root_pub: &str, min_epoch: u64, push_token: &str) -> CheckpointWorker {
        let floor = min_epoch.to_string();
        let config = CheckpointConfig::parse_config(
            Some("5"),
            Some(&format!("{url}/v1/checkpoints")),
            None,
            Some(push_token),
            Some(root_pub),
            Some(&floor),
        )
        .expect("runbook worker config")
        .expect("enabled runbook worker");
        CheckpointWorker::new(config).expect("runbook worker")
    }

    async fn export_pages(url: &str, store_id: &str, limit: usize) -> Vec<SignedCheckpoint> {
        assert!(limit > 0, "page limit must be positive");
        let client = reqwest::Client::builder()
            .no_proxy()
            .build()
            .expect("runbook audit client");
        let mut out = Vec::new();
        let mut after_seq = 0;
        loop {
            let response = client
                .get(format!("{url}/v1/checkpoints"))
                .query(&[
                    ("store_id", store_id),
                    ("after_seq", after_seq.to_string().as_str()),
                    ("limit", limit.to_string().as_str()),
                ])
                .send()
                .await
                .expect("runbook export response");
            assert_eq!(response.status(), reqwest::StatusCode::OK);
            let page: Vec<SignedCheckpoint> = response.json().await.expect("runbook export JSON");
            assert!(page.len() <= limit, "witness exceeded requested page limit");
            if page.is_empty() {
                break;
            }
            for envelope in page {
                assert_eq!(envelope.checkpoint.store_id, store_id);
                assert_eq!(envelope.checkpoint.checkpoint_seq, after_seq + 1);
                after_seq = envelope.checkpoint.checkpoint_seq;
                out.push(envelope);
            }
        }
        out
    }

    fn write_export(path: &Path, envelopes: &[SignedCheckpoint]) {
        let file = std::fs::OpenOptions::new()
            .write(true)
            .create_new(true)
            .open(path)
            .expect("create-new export");
        serde_json::to_writer_pretty(file, envelopes).expect("write export JSON");
    }

    fn audit(db: &Path, root_pub: &str, export: &Path, min_epoch: u64) -> Output {
        run_cli_owned(vec![
            "verify-witness".to_string(),
            "--db".to_string(),
            db.display().to_string(),
            "--root-pub".to_string(),
            root_pub.to_string(),
            "--export".to_string(),
            export.display().to_string(),
            "--min-epoch".to_string(),
            min_epoch.to_string(),
        ])
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn planned_rotation_restore_and_floor_cutover() {
        let dir = TempDir::new();
        let root_dir = dir.path("root");
        run_ok(vec![
            "checkpoint-keygen".to_string(),
            "--out-dir".to_string(),
            root_dir.display().to_string(),
            "--days".to_string(),
            "30".to_string(),
        ]);
        let root_pub = std::fs::read_to_string(root_dir.join("root-pub.hex"))
            .expect("root public key")
            .trim()
            .to_string();
        let initial_cert = load_cert(&root_dir.join("root-cert.json"));
        let witness_db = dir.path("witness.db");
        let (old_url, old_task) = start_witness(
            &witness_db,
            load_keys(&root_dir),
            initial_cert.clone(),
            PUSH_TOKEN,
            &root_pub,
            1,
        )
        .await;

        let decoy_db = dir.path("decoy.db");
        let mut store = EventStore::open(&decoy_db).expect("open planned decoy");
        let store_id = store
            .checkpoint_snapshot()
            .expect("planned store identity")
            .store_id;
        store
            .append(
                "planned-runbook",
                EventKind::ToolCalled,
                json!({"tool": "read_runbook", "n": 0}),
            )
            .expect("append initial planned row");
        let mut initial_worker = worker(&old_url, &root_pub, 1, PUSH_TOKEN);
        assert!(matches!(
            initial_worker
                .step(
                    store.checkpoint_snapshot().expect("initial snapshot"),
                    &decoy_db
                )
                .await,
            CheckpointStep::Witnessed {
                checkpoint_seq: 1,
                head_rowid: 1,
            }
        ));
        stop_witness(old_task).await;

        let renewed_cert_path = dir.path("renewed.json");
        issue_cert(&root_dir, &root_dir, &renewed_cert_path, 1, false);
        let renewed_cert = load_cert(&renewed_cert_path);
        let (renewed_url, renewed_task) = start_witness(
            &witness_db,
            load_keys(&root_dir),
            renewed_cert.clone(),
            PUSH_TOKEN,
            &root_pub,
            1,
        )
        .await;
        store
            .append(
                "planned-runbook",
                EventKind::ToolCalled,
                json!({"tool": "read_runbook", "n": 1}),
            )
            .expect("append renewal row");
        let mut renewed_worker = worker(&renewed_url, &root_pub, 1, PUSH_TOKEN);
        assert!(matches!(
            renewed_worker
                .step(
                    store.checkpoint_snapshot().expect("renewal snapshot"),
                    &decoy_db
                )
                .await,
            CheckpointStep::Witnessed {
                checkpoint_seq: 2,
                head_rowid: 2,
            }
        ));
        let renewed_envelopes = export_pages(&renewed_url, &store_id, 1).await;
        assert_eq!(renewed_envelopes.len(), 2);
        assert_eq!(renewed_envelopes[1].root_cert, renewed_cert);
        assert_eq!(renewed_envelopes[1].root_cert.cert.key_epoch, 1);
        assert_eq!(
            renewed_envelopes[1].root_cert.cert.ed25519_pub,
            initial_cert.cert.ed25519_pub
        );
        assert_eq!(
            renewed_envelopes[1].root_cert.cert.ml_dsa_65_pub,
            initial_cert.cert.ml_dsa_65_pub
        );
        stop_witness(renewed_task).await;

        drop(store);
        let backup_decoy_db = dir.path("pre-rotation-decoy-backup.db");
        std::fs::copy(&decoy_db, &backup_decoy_db).expect("preserve pre-rotation decoy");
        let mut store = EventStore::open(&decoy_db).expect("reopen planned decoy");
        let backup_db = dir.path("pre-rotation-backup.db");
        std::fs::copy(&witness_db, &backup_db).expect("preserve pre-rotation ledger");
        let backup_before = std::fs::read(&backup_db).expect("backup bytes before restore");

        let next_keys = dir.path("next-keys");
        run_ok(vec![
            "checkpoint-online-keygen".to_string(),
            "--out-dir".to_string(),
            next_keys.display().to_string(),
        ]);
        let rotated_cert_path = dir.path("epoch2.json");
        issue_cert(&root_dir, &next_keys, &rotated_cert_path, 2, true);
        let rotated_cert = load_cert(&rotated_cert_path);

        let (_no_receipt_url, no_receipt_task) = start_witness(
            &witness_db,
            load_keys(&next_keys),
            rotated_cert.clone(),
            PUSH_TOKEN,
            &root_pub,
            1,
        )
        .await;
        stop_witness(no_receipt_task).await;
        let old_restart = WitnessState::open(
            &witness_db,
            load_keys(&root_dir),
            initial_cert.clone(),
            PUSH_TOKEN,
            &root_pub,
            1,
        );
        let old_restart_error = match old_restart {
            Err(error) => error,
            Ok(_) => panic!("old signer restarted after epoch-2 startup"),
        };
        assert!(
            old_restart_error.contains("epoch_regression"),
            "unexpected old-signer failure: {old_restart_error}"
        );

        let (rotated_url, rotated_task) = start_witness(
            &witness_db,
            load_keys(&next_keys),
            rotated_cert.clone(),
            PUSH_TOKEN,
            &root_pub,
            1,
        )
        .await;
        store
            .append(
                "planned-runbook",
                EventKind::ToolCalled,
                json!({"tool": "read_runbook", "n": 2}),
            )
            .expect("append rotated row");
        let mut rotated_worker = worker(&rotated_url, &root_pub, 1, PUSH_TOKEN);
        assert!(matches!(
            rotated_worker
                .step(
                    store.checkpoint_snapshot().expect("rotated snapshot"),
                    &decoy_db
                )
                .await,
            CheckpointStep::Witnessed {
                checkpoint_seq: 3,
                head_rowid: 3,
            }
        ));
        stop_witness(rotated_task).await;

        let (floor_url, floor_task) = start_witness(
            &witness_db,
            load_keys(&next_keys),
            rotated_cert.clone(),
            PUSH_TOKEN,
            &root_pub,
            2,
        )
        .await;
        let mut floor_worker = worker(&floor_url, &root_pub, 2, PUSH_TOKEN);
        assert_eq!(
            floor_worker
                .step(
                    store.checkpoint_snapshot().expect("floor snapshot"),
                    &decoy_db
                )
                .await,
            CheckpointStep::Unchanged { head_rowid: 3 }
        );
        let envelopes = export_pages(&floor_url, &store_id, 1).await;
        assert_eq!(envelopes.len(), 3);
        let independent_tip = envelopes.last().expect("rotated head").clone();
        assert_eq!(independent_tip.checkpoint.checkpoint_seq, 3);
        assert_eq!(independent_tip.root_cert.cert.key_epoch, 2);
        assert_eq!(
            independent_tip.root_cert.cert.ed25519_pub,
            rotated_cert.cert.ed25519_pub
        );
        assert_eq!(
            independent_tip.root_cert.cert.ml_dsa_65_pub,
            rotated_cert.cert.ml_dsa_65_pub
        );
        stop_witness(floor_task).await;
        drop(store);

        let mixed_export = dir.path("mixed-history.json");
        write_export(&mixed_export, &envelopes);
        let expected_digest =
            mirage_core::checkpoint::checkpoint_digest_hex(&independent_tip.checkpoint)
                .expect("expected digest");
        let mixed_audit = audit(&decoy_db, &root_pub, &mixed_export, 1);
        assert!(mixed_audit.status.success());
        assert!(String::from_utf8_lossy(&mixed_audit.stdout)
            .contains(&format!("final_checkpoint_digest={expected_digest}")));
        let raised_floor = audit(&decoy_db, &root_pub, &mixed_export, 2);
        assert!(!raised_floor.status.success());
        assert!(String::from_utf8_lossy(&raised_floor.stderr).contains("epoch_below_minimum"));
        assert!(!String::from_utf8_lossy(&raised_floor.stdout).contains("verify-witness: PASS"));

        let old_cert_restore_db = dir.path("restored-old-cert.db");
        std::fs::copy(&backup_db, &old_cert_restore_db).expect("copy backup for old-cert test");
        let old_cert_restore = WitnessState::open(
            &old_cert_restore_db,
            load_keys(&root_dir),
            initial_cert,
            PUSH_TOKEN,
            &root_pub,
            2,
        );
        let old_cert_error = match old_cert_restore {
            Err(error) => error,
            Ok(_) => panic!("restored state bypassed external floor"),
        };
        assert!(
            old_cert_error.contains("epoch_below_minimum"),
            "restore test did not exercise the preserved backup: {old_cert_error}"
        );

        let restored_db = dir.path("restored-behind.db");
        std::fs::copy(&backup_db, &restored_db).expect("copy backup for isolated tip comparison");
        let (restored_url, restored_task) = start_witness(
            &restored_db,
            load_keys(&next_keys),
            rotated_cert.clone(),
            PUSH_TOKEN,
            &root_pub,
            2,
        )
        .await;
        let restored_before_reconnect = export_pages(&restored_url, &store_id, 1).await;
        assert_eq!(restored_before_reconnect.len(), 2);
        let restored_tip = restored_before_reconnect
            .last()
            .expect("restored tip")
            .clone();
        assert_eq!(restored_tip.checkpoint.store_id, store_id);
        assert!(
            restored_tip.checkpoint.checkpoint_seq < independent_tip.checkpoint.checkpoint_seq,
            "drill must reject the behind restored tip before reconnecting a decoy"
        );

        // Negative control only: a disposable restarted decoy proves why the
        // independent-tip gate is mandatory. Operators must not reconnect one.
        let restored_decoy_db = dir.path("restored-decoy-negative-control.db");
        std::fs::copy(&backup_decoy_db, &restored_decoy_db).expect("copy pre-rotation decoy");
        let mut restored_store = EventStore::open(&restored_decoy_db).expect("open restored decoy");
        restored_store
            .append(
                "planned-runbook",
                EventKind::ToolCalled,
                json!({"tool": "unsafe_restored_ledger_negative_control", "n": 2}),
            )
            .expect("append negative-control row");
        // Keep the restarted decoy at floor 1 until its head is new-epoch.
        let mut restarted_worker = worker(&restored_url, &root_pub, 1, PUSH_TOKEN);
        assert!(matches!(
            restarted_worker
                .step(
                    restored_store
                        .checkpoint_snapshot()
                        .expect("restored decoy snapshot"),
                    &restored_decoy_db,
                )
                .await,
            CheckpointStep::Witnessed {
                checkpoint_seq: 3,
                head_rowid: 3,
            }
        ));
        let forked_history = export_pages(&restored_url, &store_id, 1).await;
        assert_eq!(forked_history.len(), 3);
        let fork_digest = mirage_core::checkpoint::checkpoint_digest_hex(
            &forked_history.last().expect("forked head").checkpoint,
        )
        .expect("fork digest");
        assert_ne!(fork_digest, expected_digest);
        stop_witness(restored_task).await;
        drop(restored_store);

        let replacement_witness_db = dir.path("replacement-after-rejected-restore.db");
        let (replacement_url, replacement_task) = start_witness(
            &replacement_witness_db,
            load_keys(&next_keys),
            rotated_cert,
            PUSH_TOKEN,
            &root_pub,
            2,
        )
        .await;
        let replacement_decoy_db = dir.path("replacement-after-rejected-restore-decoy.db");
        let mut replacement_store =
            EventStore::open(&replacement_decoy_db).expect("open replacement decoy");
        let replacement_store_id = replacement_store
            .checkpoint_snapshot()
            .expect("replacement store identity")
            .store_id;
        assert_ne!(replacement_store_id, store_id);
        replacement_store
            .append(
                "planned-runbook",
                EventKind::ToolCalled,
                json!({"tool": "fresh_store_after_rejected_restore", "n": 0}),
            )
            .expect("append replacement row");
        let mut replacement_worker = worker(&replacement_url, &root_pub, 2, PUSH_TOKEN);
        assert!(matches!(
            replacement_worker
                .step(
                    replacement_store
                        .checkpoint_snapshot()
                        .expect("replacement snapshot"),
                    &replacement_decoy_db,
                )
                .await,
            CheckpointStep::Witnessed {
                checkpoint_seq: 1,
                head_rowid: 1,
            }
        ));
        assert_eq!(
            export_pages(&replacement_url, &replacement_store_id, 1)
                .await
                .len(),
            1
        );
        stop_witness(replacement_task).await;
        drop(replacement_store);
        assert_eq!(
            std::fs::read(&backup_db).expect("preserved backup after restore tests"),
            backup_before
        );
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn compromise_anchor_new_store_and_evidence_preservation() {
        let dir = TempDir::new();
        let root_dir = dir.path("root");
        run_ok(vec![
            "checkpoint-keygen".to_string(),
            "--out-dir".to_string(),
            root_dir.display().to_string(),
            "--days".to_string(),
            "30".to_string(),
        ]);
        let root_pub = std::fs::read_to_string(root_dir.join("root-pub.hex"))
            .expect("root public key")
            .trim()
            .to_string();
        let initial_cert = load_cert(&root_dir.join("root-cert.json"));
        let old_witness_db = dir.path("old-witness.db");
        let (old_url, old_task) = start_witness(
            &old_witness_db,
            load_keys(&root_dir),
            initial_cert,
            PUSH_TOKEN,
            &root_pub,
            1,
        )
        .await;
        let old_decoy_db = dir.path("old-decoy.db");
        let mut old_store = EventStore::open(&old_decoy_db).expect("open old decoy");
        let old_store_id = old_store
            .checkpoint_snapshot()
            .expect("old store identity")
            .store_id;
        old_store
            .append(
                "compromise-runbook",
                EventKind::ToolCalled,
                json!({"tool": "read_runbook", "n": 0}),
            )
            .expect("append anchor row");
        let mut old_worker = worker(&old_url, &root_pub, 1, PUSH_TOKEN);
        assert!(matches!(
            old_worker
                .step(
                    old_store.checkpoint_snapshot().expect("anchor snapshot"),
                    &old_decoy_db,
                )
                .await,
            CheckpointStep::Witnessed {
                checkpoint_seq: 1,
                head_rowid: 1,
            }
        ));

        let retained_history = export_pages(&old_url, &old_store_id, 1).await;
        assert_eq!(retained_history.len(), 1);
        let retained_anchor = retained_history[0].clone();
        let anchor_seq = retained_anchor.checkpoint.checkpoint_seq;
        let anchor_digest =
            mirage_core::checkpoint::checkpoint_digest_hex(&retained_anchor.checkpoint)
                .expect("anchor digest");
        old_store
            .append(
                "compromise-runbook",
                EventKind::ToolCalled,
                json!({"tool": "read_runbook", "n": 1}),
            )
            .expect("append post-anchor row");
        assert!(matches!(
            old_worker
                .step(
                    old_store
                        .checkpoint_snapshot()
                        .expect("post-anchor snapshot"),
                    &old_decoy_db,
                )
                .await,
            CheckpointStep::Witnessed {
                checkpoint_seq: 2,
                head_rowid: 2,
            }
        ));
        let full_old = export_pages(&old_url, &old_store_id, 1).await;
        assert_eq!(full_old.len(), 2);
        let prefix: Vec<SignedCheckpoint> = full_old
            .iter()
            .filter(|envelope| envelope.checkpoint.checkpoint_seq <= anchor_seq)
            .cloned()
            .collect();
        assert_eq!(prefix.len(), 1);
        assert_eq!(prefix.last(), Some(&retained_anchor));
        assert_eq!(
            prefix.last().expect("prefix tip").checkpoint.checkpoint_seq,
            anchor_seq
        );
        stop_witness(old_task).await;
        drop(old_store);

        let evidence_dir = dir.path("evidence");
        std::fs::create_dir(&evidence_dir).expect("create compromise evidence");
        std::fs::copy(&old_decoy_db, evidence_dir.join("old-decoy.db"))
            .expect("preserve old decoy database");
        std::fs::copy(&old_witness_db, evidence_dir.join("old-witness.db"))
            .expect("preserve old witness ledger");
        write_export(&evidence_dir.join("old-prefix.json"), &prefix);
        write_export(&evidence_dir.join("old-full.json"), &full_old);
        std::fs::write(
            evidence_dir.join("anchor.json"),
            serde_json::to_vec_pretty(&json!({
                "store_id": old_store_id.clone(),
                "checkpoint_seq": anchor_seq,
                "final_checkpoint_digest": anchor_digest.clone(),
                "minimum_epoch": 2,
            }))
            .expect("anchor record JSON"),
        )
        .expect("write independent anchor record");
        let evidence_before = directory_snapshot(&evidence_dir);

        assert_ne!(PUSH_TOKEN, RECOVERY_PUSH_TOKEN);
        assert!(RECOVERY_PUSH_TOKEN.len() >= 32);
        assert!(RECOVERY_PUSH_TOKEN.bytes().all(|b| b.is_ascii_graphic()));
        let new_keys = dir.path("new-keys");
        run_ok(vec![
            "checkpoint-online-keygen".to_string(),
            "--out-dir".to_string(),
            new_keys.display().to_string(),
        ]);
        let new_cert_path = dir.path("new-epoch2.json");
        issue_cert(&root_dir, &new_keys, &new_cert_path, 2, true);
        let new_witness_db = dir.path("new-witness.db");
        let (new_url, new_task) = start_witness(
            &new_witness_db,
            load_keys(&new_keys),
            load_cert(&new_cert_path),
            RECOVERY_PUSH_TOKEN,
            &root_pub,
            2,
        )
        .await;
        let new_decoy_db = dir.path("new-decoy.db");
        let mut new_store = EventStore::open(&new_decoy_db).expect("open new decoy");
        let new_store_id = new_store
            .checkpoint_snapshot()
            .expect("new store identity")
            .store_id;
        assert_ne!(old_store_id, new_store_id);
        new_store
            .append(
                "compromise-runbook",
                EventKind::ToolCalled,
                json!({"tool": "read_runbook", "n": 0}),
            )
            .expect("append new-store row");
        let mut new_worker = worker(&new_url, &root_pub, 2, RECOVERY_PUSH_TOKEN);
        assert!(matches!(
            new_worker
                .step(
                    new_store.checkpoint_snapshot().expect("new store snapshot"),
                    &new_decoy_db,
                )
                .await,
            CheckpointStep::Witnessed {
                checkpoint_seq: 1,
                head_rowid: 1,
            }
        ));
        let new_envelopes = export_pages(&new_url, &new_store_id, 1).await;
        assert_eq!(new_envelopes.len(), 1);
        stop_witness(new_task).await;
        drop(new_store);

        let new_export = dir.path("new-store.json");
        write_export(&new_export, &new_envelopes);
        let new_audit = audit(&new_decoy_db, &root_pub, &new_export, 2);
        assert!(
            new_audit.status.success(),
            "new-store audit failed: {}",
            String::from_utf8_lossy(&new_audit.stderr)
        );
        let prefix_audit = audit(
            &evidence_dir.join("old-decoy.db"),
            &root_pub,
            &evidence_dir.join("old-prefix.json"),
            1,
        );
        assert!(prefix_audit.status.success());
        let prefix_stdout = String::from_utf8_lossy(&prefix_audit.stdout);
        assert!(prefix_stdout.contains(&format!("through checkpoint_seq {anchor_seq}")));
        assert!(prefix_stdout.contains(&format!("final_checkpoint_digest={anchor_digest}")));
        let old_full_audit = audit(
            &evidence_dir.join("old-decoy.db"),
            &root_pub,
            &evidence_dir.join("old-full.json"),
            1,
        );
        assert!(old_full_audit.status.success());
        let old_full_raised_floor = audit(
            &evidence_dir.join("old-decoy.db"),
            &root_pub,
            &evidence_dir.join("old-full.json"),
            2,
        );
        assert!(!old_full_raised_floor.status.success());
        assert!(
            String::from_utf8_lossy(&old_full_raised_floor.stderr).contains("epoch_below_minimum")
        );
        assert!(!String::from_utf8_lossy(&old_full_raised_floor.stdout)
            .contains("verify-witness: PASS"));
        assert_eq!(directory_snapshot(&evidence_dir), evidence_before);
    }
}
