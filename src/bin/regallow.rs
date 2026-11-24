use std::net::TcpListener;
use std::path::PathBuf;
use std::process::exit;
use std::sync::atomic::AtomicBool;
use std::sync::Arc;

use arena::regallow::{self, ProxyConfig};

fn main() {
    let args: Vec<String> = std::env::args().skip(1).collect();
    let listen = flag(&args, "--listen").unwrap_or_else(|| "172.16.0.1:5000".into());
    let upstream = flag(&args, "--upstream").unwrap_or_else(|| "127.0.0.1:5001".into());
    let allowlist = flag(&args, "--allowlist")
        .unwrap_or_else(|| "/var/lib/arena/registry/allowlist".into());
    let readonly = flag(&args, "--readonly-flag")
        .unwrap_or_else(|| "/run/arena/registry.readonly".into());
    let counters = flag(&args, "--counters")
        .unwrap_or_else(|| "/run/arena/registry.counters".into());
    let inflight = flag(&args, "--inflight")
        .unwrap_or_else(|| "/run/arena/registry.inflight".into());
    let listener = match TcpListener::bind(&listen) {
        Ok(listener) => listener,
        Err(err) => {
            eprintln!("regallow: bind {listen}: {err}");
            exit(1);
        }
    };
    let upstream = match upstream.parse() {
        Ok(addr) => addr,
        Err(err) => {
            eprintln!("regallow: upstream {upstream}: {err}");
            exit(1);
        }
    };
    let cfg = ProxyConfig {
        upstream,
        allowlist: PathBuf::from(allowlist),
        readonly_flag: PathBuf::from(readonly),
        counters: PathBuf::from(counters),
        inflight_path: PathBuf::from(inflight),
    };
    let stop = Arc::new(AtomicBool::new(false));
    if let Err(err) = regallow::serve(listener, cfg, stop) {
        eprintln!("regallow: {err}");
        exit(1);
    }
}

fn flag(args: &[String], name: &str) -> Option<String> {
    args.windows(2)
        .find(|pair| pair[0] == name)
        .map(|pair| pair[1].clone())
}
