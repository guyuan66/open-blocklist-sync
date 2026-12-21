//! CLI entry point for `blocklist-sync`.

use anyhow::Result;
use clap::{Parser, Subcommand};
use open_blocklist_sync::generators::Format;
use open_blocklist_sync::pipeline::{self, Selection};
use std::path::PathBuf;

#[derive(Parser)]
#[command(
    name = "blocklist-sync",
    version,
    about = "Sync publicly documented AI crawler User-Agents, IP ranges and ASNs into deployable rules.",
    long_about = None
)]
struct Cli {
    #[command(subcommand)]
    command: Command,
}

#[derive(Subcommand)]
enum Command {
    /// Download vendor IP feeds into local snapshots.
    Fetch {
        /// Comma-separated vendor ids (default: enabled vendors).
        #[arg(long, value_delimiter = ',')]
        vendors: Option<Vec<String>>,
        /// Vendor configuration file.
        #[arg(long, default_value = "config/vendors.toml")]
        config: PathBuf,
        /// Snapshot directory.
        #[arg(long, default_value = "data/snapshots")]
        snapshots: PathBuf,
    },
    /// Generate rule files from feeds (or snapshots with --offline).
    Build {
        /// Comma-separated vendor ids (overrides `enabled`).
        #[arg(long, value_delimiter = ',', conflicts_with = "all")]
        vendors: Option<Vec<String>>,
        /// Include every vendor, even disabled ones.
        #[arg(long)]
        all: bool,
        /// Output formats to generate.
        #[arg(
            long,
            value_delimiter = ',',
            default_value = "nftables,cloudflare,nginx,caddy,robots"
        )]
        formats: Vec<Format>,
        /// Output directory.
        #[arg(long, default_value = "dist")]
        out: PathBuf,
        /// Read only local snapshots; never touch the network.
        #[arg(long)]
        offline: bool,
        /// Vendor configuration file.
        #[arg(long, default_value = "config/vendors.toml")]
        config: PathBuf,
        /// Snapshot directory.
        #[arg(long, default_value = "data/snapshots")]
        snapshots: PathBuf,
    },
    /// Validate the vendor configuration file.
    Validate {
        /// Vendor configuration file.
        #[arg(long, default_value = "config/vendors.toml")]
        config: PathBuf,
    },
}

fn main() -> Result<()> {
    match Cli::parse().command {
        Command::Fetch {
            vendors,
            config,
            snapshots,
        } => pipeline::run_fetch(&config, &snapshots, vendors.as_deref()),
        Command::Build {
            vendors,
            all,
            formats,
            out,
            offline,
            config,
            snapshots,
        } => {
            let selection = if all {
                Selection::All
            } else if let Some(v) = vendors {
                Selection::Vendors(v)
            } else {
                Selection::Enabled
            };
            pipeline::run_build(&config, &snapshots, &out, &selection, &formats, offline)?;
            Ok(())
        }
        Command::Validate { config } => pipeline::run_validate(&config),
    }
}
