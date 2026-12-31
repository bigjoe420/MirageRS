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
    let state = root_dir.join("root-issuer-state.json");
    std::fs::remove_file(&state).expect("simulate legacy state absence");
    let initial_cert = root_dir.join("root-cert.json");
    let refused = run_cli(&[
        "checkpoint-cert-import",
        "--root-sk",
        root_sk.to_str().expect("root sk"),
        "--cert",
        initial_cert.to_str().expect("initial cert"),
    ]);
    assert!(!refused.status.success());
    let imported = run_cli(&[
        "checkpoint-cert-import",
        "--root-sk",
        root_sk.to_str().expect("root sk"),
        "--cert",
        initial_cert.to_str().expect("initial cert"),
        "--active",
    ]);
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

    // 5. verify-witness PASS: URL pull, root-pub file, JSON array export, JSONL export.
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
