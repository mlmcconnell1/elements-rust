use std::{
    io::Write,
    process::{Command, Stdio},
};

#[test]
fn malformed_transport_never_writes_diagnostics_to_stdout() {
    let mut child = Command::new(env!("CARGO_BIN_EXE_elements-session"))
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();
    child
        .stdin
        .take()
        .unwrap()
        .write_all(b"Broken\r\n\r\n")
        .unwrap();
    let output = child.wait_with_output().unwrap();
    assert!(!output.status.success());
    assert!(
        output.stdout.is_empty(),
        "stdout was corrupted: {:?}",
        output.stdout
    );
    assert!(String::from_utf8_lossy(&output.stderr).contains("session:"));
}
