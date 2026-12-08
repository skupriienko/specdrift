use std::env;
use std::time::Instant;

use specdrift_rs::{compute_route_drift, normalize_route_path, splitmix64_fingerprint};

fn main() {
    let args: Vec<String> = env::args().collect();
    if args.len() < 2 {
        eprintln!("Usage: specdrift-rs <normalize|fingerprint|bench> [arg]");
        std::process::exit(2);
    }

    match args[1].as_str() {
        "normalize" => {
            let input = args.get(2).map(String::as_str).unwrap_or("/");
            println!("{}", normalize_route_path(input));
        }
        "fingerprint" => {
            let input = args.get(2).map(String::as_str).unwrap_or("");
            println!("{:016x}", splitmix64_fingerprint(input));
        }
        "bench" => {
            let samples: usize = args.get(2).and_then(|s| s.parse().ok()).unwrap_or(10_000);
            let start = Instant::now();
            let mut acc = 0.0_f64;
            for _ in 0..samples {
                let diff = compute_route_drift(
                    &["/health", "/v1/items/{item_id}", "/v1/orders/{order_id}"],
                    &["/health", "/v1/items/:id", "/legacy/v0"],
                );
                acc += diff.drift_score;
            }
            let elapsed_ms = start.elapsed().as_secs_f64() * 1000.0;
            println!(
                "{{\"samples\":{},\"elapsed_ms\":{:.3},\"acc\":{:.1}}}",
                samples, elapsed_ms, acc
            );
        }
        other => {
            eprintln!("Unknown subcommand: {other}");
            std::process::exit(2);
        }
    }
}
