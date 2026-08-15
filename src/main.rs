mod config;
mod detector;
mod logger;
mod rpc;

use clap::Parser;
use detector::Detector;
use logger::is_debug;
use rpc::RpcManager;

/// Discord Rich Presence for IDA Pro/Free.
#[derive(Parser)]
#[command(name = "ida-rpc", version, about = "Discord Rich Presence for IDA Pro/Free")]
struct Cli {
    /// Enable verbose debug logging.
    #[arg(long)]
    debug: bool,
}

#[tokio::main]
async fn main() {
    let cli = Cli::parse();
    logger::init(cli.debug);
    println!("ida-rpc v{} pid {}", env!("CARGO_PKG_VERSION"), std::process::id());

    let mut detector = Detector::new();
    let mut rpc = RpcManager::new();
    let mut ida_present = false;
    let mut last_binary_name: Option<String> = None;
    let mut ticker = tokio::time::interval(config::POLL_INTERVAL);

    loop {
        tokio::select! {
            _ = ticker.tick() => {
                match detector.scan() {
                    Some(session) => {
                        if !ida_present {
                            ida_present = true;
                            if is_debug() {
                                println!("pid {}", session.pid);
                            }
                        }
                        if let Some(name) = &session.binary_name
                            && session.binary_name != last_binary_name
                        {
                            println!("{name}");
                            last_binary_name = session.binary_name.clone();
                        }
                        rpc.update(&session);
                    }
                    None => {
                        if ida_present {
                            println!("closed");
                            rpc.clear();
                            ida_present = false;
                            last_binary_name = None;
                        }
                    }
                }
            }
            result = tokio::signal::ctrl_c() => {
                if let Err(err) = result {
                    eprintln!("{err}");
                }
                rpc.clear();
                break;
            }
        }
    }
}
