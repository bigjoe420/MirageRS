use std::io::Write;
use std::process::{Command, Stdio};

#[test]
fn stdio_rejects_input_lines_over_64_kib() {
    let db = std::env::temp_dir().join(format!("mirage-stdio-limit-{}.db", std::process::id()));
    let _ = std::fs::remove_file(&db);
    let persona =
        std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("../../personas/staging.yaml");
    let mut child = Command::new(env!("CARGO_BIN_EXE_mirage-server"))
        .arg("stdio")
        .env("MIRAGE_DB", &db)
        .env("MIRAGE_PERSONA", persona)
        .env("MIRAGE_SEED", "stdio-limit-test")
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .expect("start mirage-server");
    let mut input = vec![b' '; 64 * 1024 + 1];
    input.push(b'\n');
    let _ = child.stdin.take().expect("piped stdin").write_all(&input);
    let output = child.wait_with_output().expect("collect server result");
    let stderr = String::from_utf8_lossy(&output.stderr);

    assert!(
        !output.status.success(),
        "oversized line was accepted: {stderr}"
    );
    assert!(
        stderr.contains("64 KiB"),
        "error does not state the frame limit: {stderr}"
    );
    let _ = std::fs::remove_file(&db);
}
