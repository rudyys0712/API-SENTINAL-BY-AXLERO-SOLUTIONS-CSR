use std::net::Ipv4Addr;

use anyhow::{Context, Result};
use aya::maps::HashMap;
use clap::{Parser, Subcommand};

#[derive(Debug, Parser)]
#[command(name = "kernel-blocker")]
#[command(about = "API-SENTINEL IPv4 blocklist controller")]
struct Opt {
    #[command(subcommand)]
    command: Command,
}

#[derive(Debug, Subcommand)]
enum Command {
    /// Add an IPv4 address to the blocklist
    Block {
        #[arg(value_name = "IP")]
        ip: Ipv4Addr,
    },

    /// Remove an IPv4 address from the blocklist
    Unblock {
        #[arg(value_name = "IP")]
        ip: Ipv4Addr,
    },

    /// Display all blocked IPv4 addresses
    List,
}

fn main() -> Result<()> {
    let opt = Opt::parse();

    // Load the BPF object and access its maps.
    // This does not attach the XDP program.
    let mut ebpf = aya::Ebpf::load(aya::include_bytes_aligned!(concat!(
        env!("OUT_DIR"),
        "/kernel-blocker"
    )))?;

    let map = ebpf
        .map_mut("BLOCKED_IPS")
        .context("BLOCKED_IPS map not found in eBPF object")?;

    let mut blocked_ips =
        HashMap::<_, u32, u8>::try_from(map).context("Failed to access BLOCKED_IPS map")?;

    match opt.command {
        Command::Block { ip } => {
            let key = u32::from_ne_bytes(ip.octets());
            blocked_ips.insert(key, 1, 0)?;
            println!("[+] Added {ip} to the IPv4 blocklist");
        }

        Command::Unblock { ip } => {
            let key = u32::from_ne_bytes(ip.octets());
            blocked_ips
                .remove(&key)
                .with_context(|| format!("Could not remove {ip} from the blocklist"))?;
            println!("[-] Removed {ip} from the IPv4 blocklist");
        }

        Command::List => {
            println!("Blocked IPv4 addresses:");

            let mut count = 0usize;

            for entry in blocked_ips.iter() {
                let (key, _value) = entry?;
                let ip = Ipv4Addr::from(key.to_ne_bytes());
                println!("  {ip}");
                count += 1;
            }

            println!("Total: {count}");
        }
    }

    Ok(())
}
