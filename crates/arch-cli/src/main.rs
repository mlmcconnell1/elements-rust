use std::{io, process::ExitCode};

use arch_app::ExitStatus;

/// Runs the command while keeping machine output and diagnostics on separate
/// streams. Subcommands write successful payloads only through `stdout` and
/// failures/logging only through `stderr`.
fn run(_stdout: &mut impl io::Write, _stderr: &mut impl io::Write) -> ExitStatus {
    let _ = arch_app::schema_crate_name();
    ExitStatus::Success
}

fn main() -> ExitCode {
    let status = run(&mut io::stdout().lock(), &mut io::stderr().lock());
    ExitCode::from(u8::try_from(status.code()).expect("exit status is in the u8 range"))
}

#[cfg(test)]
mod tests {
    use arch_app::ExitStatus;

    use super::run;

    #[test]
    fn empty_invocation_does_not_pollute_machine_output() {
        let mut stdout = Vec::new();
        let mut stderr = Vec::new();

        let status = run(&mut stdout, &mut stderr);

        assert_eq!(status, ExitStatus::Success);
        assert!(stdout.is_empty());
        assert!(stderr.is_empty());
    }
}
