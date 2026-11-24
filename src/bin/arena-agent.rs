use std::process::exit;

fn main() {
    if let Err(err) = arena::agent::listen_vsock() {
        eprintln!("arena-agent: {err}");
        exit(1);
    }
}
