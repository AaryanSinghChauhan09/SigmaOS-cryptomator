#![forbid(unsafe_code)]
use clap::{Parser, Subcommand};
#[derive(Parser)]
#[command(name = "sigmaos-cryptomator", about = "SigmaOS Cryptomator vault manager")]
struct Cli { #[command(subcommand)] cmd: Commands }
#[derive(Subcommand)]
enum Commands { List, Status }
fn main() {
    let cli = Cli::parse();
    match cli.cmd {
        Commands::List => println!("SigmaOS Cryptomator: no vaults configured."),
        Commands::Status => println!("No vaults unlocked."),
    }
}
