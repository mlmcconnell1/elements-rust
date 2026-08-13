#![recursion_limit = "256"]

#[path = "main.rs"]
mod elements_rust;

fn main() -> std::process::ExitCode {
    elements_rust::main()
}
