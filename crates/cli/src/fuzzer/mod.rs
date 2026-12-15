//! Differential fuzzing for the evm2 interpreter, revm and the optional LLVM JIT.
//!
//! This is intentionally a structured, deterministic generator rather than a
//! property-test harness. Run it with, for example:
//!
//! `cargo run -p evm2-cli -- fuzzer --seed 1 --cases 1000`
//!
//! or by duration:
//!
//! `cargo run -p evm2-cli -- fuzzer --seed 1 --duration 30s`
//!
//! Re-run saved cases with:
//!
//! `cargo run -p evm2-cli -- fuzzer replay crates/cli/fuzzer/corpus/failures/case-....json`
//!
//! or run a directory of cases with:
//!
//! `cargo run -p evm2-cli -- fuzzer corpus crates/cli/fuzzer/corpus/failures`

mod backend;
mod case;
mod cli;
mod coverage;
mod features;
mod io;
mod minimize;
mod normalize;
mod precompile;
mod program;
mod rng;

use self::{
    backend::{Backend, Backends, Failure},
    case::{CaseGenerator, EvmCase},
    cli::FuzzCommand,
    coverage::Coverage,
    io::{case_paths, read_case, write_failure_case, write_minimized_case},
    minimize::minimize_case,
    rng::Gen,
};
use std::{
    fmt,
    path::Path,
    sync::{
        Arc,
        atomic::{AtomicBool, AtomicU64, Ordering},
    },
    thread,
    time::Instant,
};

pub(crate) use cli::Options;

pub(crate) fn run(opts: Options) -> Result<(), String> {
    if !opts.backends.contains(&Backend::Evm2)
        || opts.backends.iter().enumerate().any(|(i, b)| opts.backends[..i].contains(b))
    {
        return Err("--backends requires evm2 and no duplicates".into());
    }
    let command = opts.command.clone().unwrap_or(FuzzCommand::Generate);
    if matches!(command, FuzzCommand::Generate) {
        return run_generated(&opts);
    }
    if opts.backends.len() == 1 {
        return Err("select a second backend for replay or minimization".into());
    }
    let mut backends = Backends::new(&opts.backends)?;
    let mut coverage = Coverage::default();
    let mut paths = match command {
        FuzzCommand::Generate => unreachable!(),
        FuzzCommand::Replay { path } => vec![path],
        FuzzCommand::Corpus { path } => case_paths(&path)?,
        FuzzCommand::Minimize { path } => {
            let case = read_case(&path)?;
            let backend = match backends.compare(&case) {
                Err(Failure::Mismatch { backend, .. }) => backend,
                #[cfg(feature = "jit")]
                Err(_) => return Err(format!("{}: not compiled", path.display())),
                Ok(_) => return Err(format!("{} does not reproduce a mismatch", path.display())),
            };
            let minimized = minimize_case(&mut Backends::new(&[Backend::Evm2, backend])?, case);
            let path = write_minimized_case(&minimized)?;
            println!("ok: wrote minimized case to {}", path.display());
            return Ok(());
        }
    };
    paths.sort();
    for path in &paths {
        let case = read_case(path)?;
        compare_case(&mut backends, &case, FuzzCaseContext::Path(path), &mut coverage)?;
    }
    coverage.print();
    if coverage.skipped() > 0 {
        return Err(format!("{} cases not compiled", coverage.skipped()));
    }
    println!("ok: replayed {} cases", paths.len());
    Ok(())
}

fn run_generated(opts: &Options) -> Result<(), String> {
    let seed = opts.seed.unwrap_or_else(rand::random);
    let control_flow_weight = opts.control_flow_weight;
    println!("seed: {seed}, --control-flow-weight {control_flow_weight}");
    let workers = resolve_threads(opts.threads);
    if workers != 1 {
        println!("workers: {workers}");
    }

    let started = Instant::now();
    let cases = opts.cases.or_else(|| opts.duration.is_none().then_some(256));
    let next_case = Arc::new(AtomicU64::new(0));
    let stop = Arc::new(AtomicBool::new(false));

    let mut coverage = Coverage::default();
    let mut executed = 0;
    thread::scope(|scope| {
        let mut handles = Vec::with_capacity(workers);
        for _ in 0..workers {
            let next_case = Arc::clone(&next_case);
            let stop = Arc::clone(&stop);
            handles.push(scope.spawn(move || {
                let mut backends = Backends::new(&opts.backends)?;
                let mut coverage = Coverage::default();
                let mut executed = 0;
                let mut generator = CaseGenerator::default();
                while !stop.load(Ordering::Relaxed)
                    && opts.duration.is_none_or(|duration| started.elapsed() < duration)
                {
                    let case_index = next_case.fetch_add(1, Ordering::Relaxed);
                    if cases.is_some_and(|cases| case_index >= cases) {
                        break;
                    }

                    let mut rng = Gen::new(seed ^ case_index.wrapping_mul(0x9e37_79b9_7f4a_7c15));
                    let case = generator.generate(&mut rng, control_flow_weight);
                    let context =
                        FuzzCaseContext::Generated { seed, case_index, control_flow_weight };
                    compare_case(&mut backends, case, context, &mut coverage).inspect_err(
                        |_| {
                            stop.store(true, Ordering::Relaxed);
                        },
                    )?;
                    executed += 1;
                }
                Ok::<_, String>((executed, coverage))
            }));
        }

        for handle in handles {
            let (worker_executed, worker_coverage) =
                handle.join().map_err(|_| "fuzzer worker thread panicked".to_string())??;
            executed += worker_executed;
            coverage.merge(worker_coverage);
        }
        Ok::<_, String>(())
    })?;

    let elapsed = started.elapsed().as_secs_f64();
    let completed = executed - coverage.skipped();
    println!(
        "{executed} generated, {completed} completed in {elapsed:.3}s ({:.2} completed cases/s)",
        completed as f64 / elapsed
    );
    coverage.print();
    if coverage.fallbacks > 0 || (executed > 0 && completed == 0) {
        return Err(format!("{} cases not compiled", coverage.skipped()));
    }
    Ok(())
}

fn resolve_threads(threads: usize) -> usize {
    if threads == 0 {
        thread::available_parallelism().map_or(1, std::num::NonZeroUsize::get)
    } else {
        threads
    }
}

#[derive(Clone, Copy, Debug)]
enum FuzzCaseContext<'a> {
    Generated { seed: u64, case_index: u64, control_flow_weight: u8 },
    Path(&'a Path),
}

impl fmt::Display for FuzzCaseContext<'_> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Generated { seed, case_index, control_flow_weight } => {
                write!(
                    f,
                    "generated case {case_index}, seed {seed}, --control-flow-weight {control_flow_weight}"
                )
            }
            Self::Path(path) => write!(f, "{}", path.display()),
        }
    }
}

fn compare_case(
    backends: &mut Backends,
    case: &EvmCase,
    context: FuzzCaseContext<'_>,
    coverage: &mut Coverage,
) -> Result<(), String> {
    coverage.record_case(case);
    match backends.compare(case) {
        Ok(outcome) => coverage.record_outcome(&outcome),
        #[cfg(feature = "jit")]
        Err(Failure::Fallback) => {
            eprintln!("{context}: not compiled (interpreter fallback)");
            coverage.fallbacks += 1;
        }
        #[cfg(feature = "jit")]
        Err(Failure::NoFrame) => {
            if matches!(context, FuzzCaseContext::Path(_)) {
                eprintln!("{context}: not compiled (no frame)");
            }
            coverage.no_frame += 1;
        }
        Err(Failure::Mismatch { backend, details }) => {
            eprintln!("differential mismatch at {context}\ncase: {case:#?}\n{details}");
            if let FuzzCaseContext::Generated { seed, case_index, .. } = context {
                let path = write_failure_case(seed, case_index, case)?;
                eprintln!("wrote failing case to {}", path.display());
                // Shrink only against the backend that failed, even in a three-way run.
                let mut pair = Backends::new(&[Backend::Evm2, backend])?;
                let minimized = minimize_case(&mut pair, case.clone());
                if minimized != *case {
                    let path = write_minimized_case(&minimized)?;
                    eprintln!("wrote minimized failing case to {}", path.display());
                }
            }
            return Err("differential mismatch".into());
        }
    }
    Ok(())
}
