use std::path::PathBuf;
use std::process::exit;
use std::time::SystemTime;

use arena::gc::{self, GcOptions};

fn main() {
    let args: Vec<String> = std::env::args().skip(1).collect();
    let mut opts = GcOptions::default();
    opts.now = SystemTime::now();
    let mut i = 0;
    while i < args.len() {
        match args[i].as_str() {
            "--state-dir" => {
                i += 1;
                opts.state_dir = PathBuf::from(required(&args, i, "--state-dir"));
            }
            "--no-systemd" => opts.manage_systemd = false,
            "--ensure-init" => {
                i += 1;
                opts.ensure_init = Some(PathBuf::from(required(&args, i, "--ensure-init")));
            }
            other => {
                eprintln!("arena-gc: unknown argument {other}");
                exit(2);
            }
        }
        i += 1;
    }
    match gc::execute(&opts) {
        Ok(removed) => {
            for path in removed {
                println!("removed {}", path.display());
            }
        }
        Err(err) => {
            eprintln!("arena-gc: {err}");
            exit(1);
        }
    }
}

fn required(args: &[String], index: usize, flag: &str) -> String {
    match args.get(index) {
        Some(value) => value.clone(),
        None => {
            eprintln!("arena-gc: {flag} needs a value");
            exit(2);
        }
    }
}
