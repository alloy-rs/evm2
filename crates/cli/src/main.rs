//! User-facing `evm2` command-line tool.

mod args;
mod capture;
mod error;
mod ethereum;
mod fixture;
mod fuzzer;
mod list;
mod replay;
#[cfg(feature = "jit")]
mod run;
mod style;
mod t8n;
mod utils;

use crate::{args::Args, error::Result};
use clap::Parser;
use std::{error::Error as _, process::ExitCode};
use tracing_subscriber::EnvFilter;

#[global_allocator]
static ALLOC: utils::Allocator = utils::new_allocator();

fn main() -> ExitCode {
    if std::env::var_os("RUST_MIN_STACK").is_none() {
        unsafe { std::env::set_var("RUST_MIN_STACK", "8388608") };
    }

    init_tracing();
    if let Err(error) = run() {
        let style = style::ERROR;
        eprintln!("{style}error{style:#}: {error}");
        let mut source = error.source();
        while let Some(error) = source {
            let muted = style::MUTED;
            eprintln!("{muted}caused by{muted:#}: {error}");
            source = error.source();
        }
        return ExitCode::FAILURE;
    }
    ExitCode::SUCCESS
}

fn run() -> Result<()> {
    #[cfg(feature = "jit")]
    if let std::ops::ControlFlow::Break(()) = evm2_jit_runtime::runtime::maybe_run_jit_helper()
        .map_err(|source| error::Error::JitHelper { source })?
    {
        return Ok(());
    }

    match Args::parse().command {
        args::Command::Capture(command) => capture::run(command),
        args::Command::Fuzzer(command) => fuzzer::run(command).map_err(error::Error::Fuzzer),
        args::Command::List(command) => list::run(command),
        args::Command::Replay(command) => replay::run(command),
        args::Command::T8n(command) => t8n::run(&command).map_err(error::Error::T8n),
        #[cfg(feature = "jit")]
        args::Command::Run(command) => command.run().map_err(|source| error::Error::Run { source }),
    }
}

/// Logs to stderr, filtered by `RUST_LOG`.
fn init_tracing() {
    let _ = tracing_subscriber::fmt()
        .with_env_filter(EnvFilter::from_default_env())
        .with_writer(std::io::stderr)
        .try_init();
}
