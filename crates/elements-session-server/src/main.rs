use std::{
    io::{self, BufReader},
    process::ExitCode,
};

fn main() -> ExitCode {
    let stdin = io::stdin();
    let stdout = io::stdout();
    let working_directory = match std::env::current_dir() {
        Ok(path) => path,
        Err(error) => {
            eprintln!("session: {error}");
            return ExitCode::FAILURE;
        }
    };
    let result = if std::env::var_os("ELEMENTS_SESSION_PROFILE").is_some() {
        let stderr = io::stderr();
        elements_session_server::Server::with_performance_writer(
            stdout.lock(),
            working_directory,
            stderr.lock(),
        )
        .run(&mut BufReader::new(stdin))
    } else {
        elements_session_server::Server::new(stdout.lock(), working_directory)
            .run(&mut BufReader::new(stdin))
    };
    match result {
        Ok(()) => ExitCode::SUCCESS,
        Err(error) => {
            eprintln!("session: {error}");
            ExitCode::FAILURE
        }
    }
}
