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
    let mut server = arch_session_server::Server::new(stdout.lock(), working_directory);
    match server.run(&mut BufReader::new(stdin.lock())) {
        Ok(()) => ExitCode::SUCCESS,
        Err(error) => {
            eprintln!("session: {error}");
            ExitCode::FAILURE
        }
    }
}
