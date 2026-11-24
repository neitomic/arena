use std::process::exit;

use arena::daemon::{self, Command};
use arena::error::ApiError;
use arena::forward;
use arena::reclaim;

fn main() {
    let args: Vec<String> = std::env::args().skip(1).collect();
    let command = match daemon::parse_args(&args) {
        Ok(command) => command,
        Err(err) => {
            eprintln!("arenad: {err}");
            exit(2);
        }
    };
    let result = match command {
        Command::Serve { config, degraded } => {
            let config = match daemon::load_config(config.as_ref()) {
                Ok(config) => config,
                Err(err) => {
                    eprintln!("arenad: {err}");
                    exit(1);
                }
            };
            daemon::run(config, degraded)
        }
        Command::Reclaim { config } => {
            let config = match daemon::load_config(config.as_ref()) {
                Ok(config) => config,
                Err(err) => {
                    eprintln!("arenad: {err}");
                    exit(1);
                }
            };
            reclaim::reclaim(&config, false)
                .map_err(|err| ApiError::bad_request(format!("reclaim: {err}")))
        }
        Command::Fwd { netns, guest_port } => {
            if let Err(err) = forward::run_helper(&netns, guest_port) {
                eprintln!("arenad fwd: {err}");
                exit(1);
            }
            return;
        }
    };
    if let Err(err) = result {
        eprintln!("arenad: {err}");
        exit(1);
    }
}
