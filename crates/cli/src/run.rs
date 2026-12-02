use alloy_consensus::{TxLegacy, transaction::Recovered};
use alloy_primitives::{Address, B256, Bytes, TxKind, U256, hex, keccak256, map::B256Map};
use clap::ValueEnum;
use evm2::{
    BaseEvmTypes, Evm, InterpreterRunner, Precompiles, SpecId, Version,
    bytecode::Bytecode,
    env::{BlockEnv, BlockEnvExt},
    ethereum::{RecoveredTxEnvelope, TxEnvelope, ethereum_tx_registry},
    evm::{AccountInfo, InMemoryDB},
    interpreter::{InstrStop, Interpreter},
};
use evm2_cli::evm_bench;
use evm2_eest::{StateTestPost, StateTestSuite, StateTestUnit};
use evm2_jit_context::{EvmCompilerFn, can_run_compiled};
use evm2_jit_llvm::EvmLlvmBackend;
use evm2_jit_runtime::{
    EvmCompiler, Linker, OptimizationLevel, eyre, eyre::OptionExt, parse_asm, shared_library_path,
};
use std::{
    borrow::Cow,
    hint::black_box,
    io::{Read, Write},
    path::{Component, Path, PathBuf},
    sync::Arc,
};

#[cfg(unix)]
use std::os::unix::fs::{DirBuilderExt, MetadataExt, OpenOptionsExt, PermissionsExt};

const BENCH_CALLER: Address = Address::repeat_byte(0x11);
const BENCH_TARGET: Address = Address::repeat_byte(0xcc);

#[derive(Debug, clap::Args)]
pub(crate) struct RunArgs {
    /// Benchmark name, path to a file or dump dir, raw hex bytecode, or EVM assembly.
    bench_name: Option<String>,
    #[arg(default_value = "1")]
    n_iters: u64,

    /// List available benchmarks and exit, as `<name>\t<fixture path>` lines.
    #[arg(long)]
    list: bool,

    #[arg(long)]
    calldata: Option<String>,

    /// Load a shared object file instead of JIT compiling.
    ///
    /// Use with `--aot` to also run the compiled library.
    #[arg(long, num_args = 0..=1, require_equals = true)]
    load: Option<Option<PathBuf>>,

    /// Parse the bytecode only.
    #[arg(long)]
    parse_only: bool,

    /// Print the parsed bytecode IR.
    #[arg(long)]
    display: bool,

    /// Parse the bytecode and render the CFG as a DOT graph.
    #[arg(long, default_missing_value = "svg", num_args = 0..=1)]
    dot: Option<DotFormat>,

    /// Don't open URLs in the browser.
    #[arg(long)]
    no_open: bool,

    /// Compile and link to a shared library.
    #[arg(long)]
    aot: bool,

    /// Interpret the code instead of compiling.
    #[arg(long, conflicts_with = "aot")]
    interpret: bool,

    /// Run JIT only.
    #[arg(long, conflicts_with = "interpret")]
    jit_only: bool,

    /// Compile only, do not link.
    #[arg(long, requires = "aot")]
    no_link: bool,

    #[arg(short = 'o', long)]
    out_dir: Option<PathBuf>,
    #[arg(short = 'O', long, default_value = "2")]
    opt_level: OptimizationLevel,
    /// Spec to run: a fork name such as `osaka`, or `latest` for the newest one.
    #[arg(long, value_parser = parse_spec_id, default_value = SpecId::DEFAULT.name())]
    spec_id: SpecId,
    #[arg(long)]
    debug_assertions: bool,
    #[arg(long)]
    no_gas: bool,
    #[arg(long)]
    no_len_checks: bool,
    /// Preserve distinct failure results instead of yielding a single `OutOfGas`.
    #[arg(long)]
    no_single_error: bool,
    /// Inspect the stack after the function has been executed.
    #[arg(long)]
    inspect_stack: bool,
    /// Disable frame pointers in the compiled function.
    #[arg(long)]
    no_frame_pointers: bool,
    /// Transaction gas limit. Defaults to the fixture's, or the Osaka cap for bytecode.
    #[arg(long)]
    gas_limit: Option<u64>,
}

impl RunArgs {
    pub(crate) fn run(self) -> eyre::Result<()> {
        if self.list {
            for bench in get_benches() {
                if let BenchSource::Fixture(fixture_path) = bench.source {
                    println!("{}\t{fixture_path}", bench.name);
                }
            }
            return Ok(());
        }

        let Some(bench_name) = self.bench_name.clone() else {
            eyre::bail!("missing <BENCH_NAME>; use `--list` to see available benchmarks");
        };
        let spec_id = self.spec_id;
        let calldata = self
            .calldata
            .as_deref()
            .map(|calldata| read_code_string(calldata.trim().as_bytes(), Some("hex")))
            .transpose()?;

        let bench_entry = if let Some(mut bench) =
            get_benches().into_iter().find(|bench| bench.name == bench_name)
        {
            bench.calldata = calldata;
            bench.gas_limit = self.gas_limit;
            bench
        } else if Path::new(&bench_name).exists() {
            let path = Path::new(&bench_name);
            let (name, bytecode_path) = if path.is_dir() {
                let bin = path.join("bytecode.bin");
                eyre::ensure!(bin.is_file(), "{} not found in directory", bin.display());
                let name = path
                    .file_name()
                    .and_then(|name| name.to_str())
                    .ok_or_else(|| eyre::eyre!("invalid directory name: {}", path.display()))?
                    .to_owned();
                (name, bin)
            } else {
                let name = path
                    .file_stem()
                    .and_then(|name| name.to_str())
                    .ok_or_else(|| eyre::eyre!("invalid file name: {}", path.display()))?
                    .to_owned();
                (name, path.to_path_buf())
            };
            fixture_from_bytecode(
                name,
                read_code_path(&bytecode_path)?,
                spec_id,
                calldata,
                self.gas_limit,
            )
        } else {
            let bytecode = read_code_string(bench_name.trim().as_bytes(), None).map_err(|err| {
                eyre::eyre!(
                    "{bench_name:?} is not a known benchmark, an existing path, \
                     or valid EVM hex/asm: {err}"
                )
            })?;
            fixture_from_bytecode("custom", bytecode, spec_id, calldata, self.gas_limit)
        };

        let name = bench_entry.name.as_ref();
        let default_aot_dir = || -> eyre::Result<_> {
            Ok(default_out_dir(&std::env::temp_dir())?.join(relative_path(&bench_name)?))
        };
        let mut aot_dir = None;
        let mut pending_jit = None;
        let entry_bytecode = bench_entry.entry_bytecode()?;

        {
            let compile_spec_id = bench_entry.spec_id;

            let mut compiler = EvmCompiler::new_llvm(self.aot)?;
            compiler.set_opt_level(self.opt_level);
            let out_dir = if self.out_dir.is_some() {
                self.out_dir.clone()
            } else if self.dot.is_some() || self.display || self.parse_only {
                Some(default_out_dir(&std::env::temp_dir())?)
            } else {
                None
            };
            compiler.set_dump_to(out_dir);
            compiler.set_gas_metering(!self.no_gas);
            unsafe { compiler.set_stack_bound_checks(!self.no_len_checks) };
            compiler.set_debug_assertions(self.debug_assertions);
            compiler.set_single_error(!self.no_single_error);

            compiler.set_module_name(name);
            if let Some(dump_dir) = compiler.dump_dir() {
                eprintln!("Dump directory: {}", dump_dir.display());
            }

            compiler.set_inspect_stack(self.inspect_stack);
            if self.no_frame_pointers {
                compiler.set_frame_pointers(false);
            }

            let parsed = compiler.parse(entry_bytecode.as_slice(), compile_spec_id)?;
            if self.display || self.parse_only {
                println!("{name}()\n{parsed:#}");
            }
            if let Some(fmt) = self.dot {
                let dump_dir =
                    compiler.dump_dir().expect("dump_dir should be set when --dot is used");
                open_dot(&dump_dir.join("bytecode.dot"), fmt, !self.no_open)?;
            }
            if self.parse_only {
                return Ok(());
            }

            let f_id = compiler.translate_inner(name, &parsed)?;

            if self.aot {
                let out_dir = if let Some(out_dir) = &self.out_dir {
                    out_dir.join(&bench_name)
                } else {
                    let dir = default_aot_dir()?;
                    std::fs::create_dir_all(&dir)?;
                    dir
                };

                let obj = out_dir.join("a.o");
                compiler.write_object_to_file(&obj)?;
                eyre::ensure!(obj.exists(), "failed to write object file");
                eprintln!("Compiled object file to {}", obj.display());

                if !self.no_link {
                    let shared_lib = shared_library_path(&out_dir, "a");
                    let linker = Linker::new();
                    linker.link(&shared_lib, [obj.as_os_str()])?;
                    eyre::ensure!(shared_lib.exists(), "failed to link object file");
                    eprintln!("Linked shared object file to {}", shared_lib.display());
                }

                aot_dir = Some(out_dir);
                if self.load.is_none() {
                    return Ok(());
                }
            } else if self.load.is_none() {
                let func = unsafe { compiler.jit_function(f_id)? };
                let mut functions = B256Map::default();
                functions.insert(keccak256(&entry_bytecode), func);
                compiler.clear_ir()?;
                pending_jit = Some((compiler, functions));
            }
        }

        let load_path = match &self.load {
            Some(Some(path)) => Some(path.clone()),
            Some(None) => {
                let out_dir = match aot_dir {
                    Some(dir) => dir,
                    None => default_aot_dir()?,
                };
                Some(shared_library_path(&out_dir, "a"))
            }
            None => None,
        };
        let (prepared, _compiler, _lib);
        if let Some(ref load_path) = load_path {
            let lib;
            (prepared, lib) =
                PreparedBench::load_from_library(&bench_entry, load_path, name, &entry_bytecode)?;
            _compiler = None;
            _lib = Some(lib);
        } else if let Some((mut compiler, functions)) = pending_jit {
            // Keep the entry contract's dump; other fixture contracts would overwrite it.
            compiler.set_dump_to(None);
            prepared = PreparedBench::load_with_functions(&bench_entry, &mut compiler, functions)?;
            _compiler = Some(compiler);
            _lib = None;
        } else {
            let compiler;
            (prepared, compiler) = PreparedBench::load(&bench_entry)?;
            _compiler = Some(compiler);
            _lib = None;
        };

        match self.n_iters {
            0 => {}
            1 if !self.interpret || self.jit_only => prepared.sanity_check(!self.no_gas)?,
            _ => {
                if self.interpret || !self.jit_only {
                    bench(self.n_iters, &format!("{name}/interpreter"), || {
                        prepared.run_interpreter()
                    });
                }
                if !self.interpret {
                    bench(self.n_iters, &format!("{name}/jit"), || prepared.run_jit());
                }
            }
        }

        Ok(())
    }
}

fn open_dot(dot_path: &Path, fmt: DotFormat, open: bool) -> eyre::Result<()> {
    let ext = fmt.extension();
    let out_path = dot_path.with_extension(ext);
    match std::process::Command::new("dot")
        .arg(format!("-T{ext}"))
        .arg("-o")
        .arg(&out_path)
        .arg(dot_path)
        .status()
    {
        Ok(status) if status.success() => {
            eprintln!("DOT graph: {}", out_path.display());
            if open {
                let _ = open::that(out_path.as_os_str());
            }
            return Ok(());
        }
        Ok(status) => eprintln!("warning: dot command failed with {status}, falling back to HTML"),
        Err(err) => eprintln!("warning: dot command not found ({err}), falling back to HTML"),
    }

    let dot_source = std::fs::read_to_string(dot_path)?;
    let dot_escaped = dot_source.replace('\\', "\\\\").replace('`', "\\`").replace("${", "\\${");
    let html_path = dot_path.with_extension("html");
    std::fs::write(
        &html_path,
        format!(
            r#"<!DOCTYPE html>
<html><head>
<meta charset="utf-8">
<title>evm2 CFG</title>
<style>
html,body{{margin:0;height:100%;overflow:hidden;background:#1a1a2e}}
#graph{{width:100%;height:100%}}
</style>
</head><body>
<div id="graph"></div>
<script type="module">
import {{ instance }} from "https://cdn.jsdelivr.net/npm/@viz-js/viz@3/+esm";
import svgPanZoom from "https://cdn.jsdelivr.net/npm/svg-pan-zoom@3/+esm";
const viz = await instance();
const svg = viz.renderSVGElement(`{dot_escaped}`);
svg.setAttribute("width", "100%");
svg.setAttribute("height", "100%");
document.getElementById("graph").appendChild(svg);
svgPanZoom(svg, {{zoomScaleSensitivity:0.3, minZoom:0.1, maxZoom:50, controlIconsEnabled:true}});
</script>
</body></html>"#
        ),
    )?;
    eprintln!("DOT graph: {}", html_path.display());
    if open {
        let _ = open::that(html_path.as_os_str());
    }
    Ok(())
}

#[derive(Clone, Copy, Debug, ValueEnum)]
enum DotFormat {
    Svg,
    Png,
}

impl DotFormat {
    const fn extension(self) -> &'static str {
        match self {
            Self::Svg => "svg",
            Self::Png => "png",
        }
    }
}

fn bench<T>(n_iters: u64, name: &str, mut f: impl FnMut() -> eyre::Result<T>) {
    let warmup = (n_iters / 10).max(10);
    for _ in 0..warmup {
        black_box(f().expect("warmup execution failed"));
    }

    let counting = perf_control("enable");
    let t = std::time::Instant::now();
    for _ in 0..n_iters {
        black_box(f().expect("benchmark execution failed"));
    }
    let d = t.elapsed();
    perf_control("disable");
    if counting {
        perf_report(n_iters);
    }
    eprintln!("{name}: {:>9?} ({d:>12?} / {n_iters})", d / n_iters as u32);
}

/// Sends `command` to the `perf stat --control` wrapper named by `EVM2_PERF_CONTROL`, if any,
/// so its counters cover the benchmark loop and not compilation.
///
/// The variable holds the file descriptors of the control pipe to write and of the pipe that
/// acknowledges commands, separated by a comma.
///
/// Returns whether a wrapper received the command.
fn perf_control(command: &str) -> bool {
    let Ok(fds) = std::env::var("EVM2_PERF_CONTROL") else { return false };
    let (ctl, ack) = fds.split_once(',').expect("invalid EVM2_PERF_CONTROL");
    let mut ctl = std::fs::File::options()
        .write(true)
        .open(format!("/proc/self/fd/{ctl}"))
        .expect("failed to open the perf control pipe");
    let mut ack = std::fs::File::open(format!("/proc/self/fd/{ack}"))
        .expect("failed to open the perf acknowledgement pipe");
    ctl.write_all(format!("{command}\n").as_bytes()).expect("failed to write to perf");
    // `perf` answers `ack\n` and a NUL.
    ack.read_exact(&mut [0; 5]).expect("failed to read the perf acknowledgement");
    true
}

/// Tells the `perf stat` wrapper's owner how many iterations its counters covered, by writing
/// the count to the pipe whose file descriptor `EVM2_PERF_REPORT` holds, if any.
///
/// The pipe carries nothing else, so the report cannot be forged by text the CLI prints, such as a
/// benchmark name.
fn perf_report(n_iters: u64) {
    let Ok(fd) = std::env::var("EVM2_PERF_REPORT") else { return };
    let mut report = std::fs::File::options()
        .write(true)
        .open(format!("/proc/self/fd/{fd}"))
        .expect("failed to open the perf report pipe");
    writeln!(report, "{n_iters}").expect("failed to write the perf report");
}

fn parse_spec_id(name: &str) -> Result<SpecId, String> {
    if name.eq_ignore_ascii_case("latest") {
        return Ok(SpecId::NEXT);
    }
    name.parse().map_err(|_| format!("unknown spec id {name:?}"))
}

#[derive(Clone, Debug)]
struct Bench {
    name: Cow<'static, str>,
    source: BenchSource,
    spec_id: SpecId,
    calldata: Option<Vec<u8>>,
    gas_limit: Option<u64>,
    assert_success: bool,
}

#[derive(Clone, Debug)]
enum BenchSource {
    Fixture(&'static str),
    Bytecode(Vec<u8>),
}

impl Bench {
    const fn from_catalog(bench: &evm_bench::Bench) -> Option<Self> {
        let evm_bench::BenchKind::Transaction { spec } = bench.kind else {
            return None;
        };
        Some(Self {
            name: Cow::Borrowed(bench.name),
            source: BenchSource::Fixture(bench.fixture_path),
            spec_id: spec,
            calldata: None,
            gas_limit: None,
            assert_success: true,
        })
    }

    fn entry_bytecode(&self) -> eyre::Result<Vec<u8>> {
        match &self.source {
            BenchSource::Fixture(fixture_path) => {
                let fixture_json = read_workspace_text(fixture_path)?;
                let suite = parse_suite(&fixture_json)?;
                let (_, unit, _) = select_case(&suite, &self.name, self.spec_id)?;
                let Some(target) = unit.transaction.to else {
                    eyre::bail!("fixture transaction creates a contract");
                };
                let account = unit
                    .pre
                    .get(&target)
                    .ok_or_else(|| eyre::eyre!("fixture missing entry-point account {target}"))?;
                Ok(account.code.to_vec())
            }
            BenchSource::Bytecode(bytecode) => Ok(bytecode.clone()),
        }
    }
}

fn fixture_from_bytecode(
    name: impl Into<Cow<'static, str>>,
    bytecode: Vec<u8>,
    spec_id: SpecId,
    calldata: Option<Vec<u8>>,
    gas_limit: Option<u64>,
) -> Bench {
    Bench {
        name: name.into(),
        source: BenchSource::Bytecode(bytecode),
        spec_id,
        calldata,
        gas_limit,
        assert_success: false,
    }
}

fn get_benches() -> Vec<Bench> {
    evm_bench::BENCHES.iter().filter_map(Bench::from_catalog).collect()
}

#[derive(Clone, Debug)]
struct PreparedBench {
    name: Cow<'static, str>,
    spec_id: SpecId,
    block: BlockEnv,
    db: InMemoryDB,
    tx: RecoveredTxEnvelope,
    functions: Arc<B256Map<EvmCompilerFn>>,
    assert_success: bool,
}

type LlvmCompiler = EvmCompiler<EvmLlvmBackend>;

impl PreparedBench {
    fn load(bench: &Bench) -> eyre::Result<(Self, LlvmCompiler)> {
        let mut compiler = EvmCompiler::new_llvm(false)?;
        let prepared = Self::load_with_functions(bench, &mut compiler, B256Map::default())?;
        Ok((prepared, compiler))
    }

    fn load_with_functions(
        bench: &Bench,
        compiler: &mut LlvmCompiler,
        mut functions: B256Map<EvmCompilerFn>,
    ) -> eyre::Result<Self> {
        let PreparedBenchParts { name, accounts, block, db, tx } = parse_bench(bench)?;
        for account in &accounts {
            if account.bytecode.is_empty() || functions.contains_key(&account.code_hash) {
                continue;
            }
            let name = format!("contract_{:x}", account.code_hash);
            let func = unsafe {
                compiler.jit(&name, account.bytecode.original_byte_slice(), bench.spec_id)?
            };
            functions.insert(account.code_hash, func);
            compiler.clear_ir()?;
        }

        Ok(Self {
            name,
            spec_id: bench.spec_id,
            block,
            db,
            tx,
            functions: Arc::new(functions),
            assert_success: bench.assert_success,
        })
    }

    fn load_from_library(
        bench: &Bench,
        lib_path: &Path,
        symbol_name: &str,
        entry_bytecode: &[u8],
    ) -> eyre::Result<(Self, libloading::Library)> {
        let PreparedBenchParts { name, block, db, tx, .. } = parse_bench(bench)?;
        let lib = unsafe { libloading::Library::new(lib_path) }?;
        // The library holds only the entry contract; other contracts run on the interpreter.
        let func = unsafe {
            let sym: libloading::Symbol<'_, EvmCompilerFn> = lib.get(symbol_name.as_bytes())?;
            *sym
        };
        let functions = B256Map::from_iter([(keccak256(entry_bytecode), func)]);

        Ok((
            Self {
                name,
                spec_id: bench.spec_id,
                block,
                db,
                tx,
                functions: Arc::new(functions),
                assert_success: bench.assert_success,
            },
            lib,
        ))
    }

    fn run_interpreter(&self) -> eyre::Result<evm2::TxResult> {
        let mut evm = self.new_evm();
        evm.transact(&self.tx).map(evm2::ExecutedTx::commit).map_err(Into::into)
    }

    fn run_jit(&self) -> eyre::Result<evm2::TxResult> {
        let mut evm = self.new_evm();
        evm.set_interpreter_runner(FixedJitRunner { functions: Arc::clone(&self.functions) });
        evm.transact(&self.tx).map(evm2::ExecutedTx::commit).map_err(Into::into)
    }

    fn sanity_check(&self, compare_gas: bool) -> eyre::Result<()> {
        let interpreter = self.run_interpreter()?;
        let jit = self.run_jit()?;
        if self.assert_success {
            eyre::ensure!(
                interpreter.is_success(),
                "{} benchmark transaction failed:\n  interpreter: {:?}\n  JIT: {:?}",
                self.name,
                interpreter,
                jit
            );
        }
        eyre::ensure!(
            interpreter.is_success() == jit.is_success()
                && (!compare_gas
                    || (interpreter.output == jit.output
                        && interpreter.total_gas_spent == jit.total_gas_spent)),
            "interpreter and JIT results differ:\n  interpreter: {:?}\n  JIT: {:?}",
            interpreter,
            jit
        );
        Ok(())
    }

    fn new_evm(&self) -> Evm<'static, BaseEvmTypes> {
        Evm::new(
            self.spec_id,
            self.block,
            ethereum_tx_registry(self.spec_id),
            self.db.clone(),
            Precompiles::base(self.spec_id),
        )
    }
}

#[derive(Clone, Debug)]
struct FixedJitRunner {
    functions: Arc<B256Map<EvmCompilerFn>>,
}

impl InterpreterRunner<BaseEvmTypes> for FixedJitRunner {
    fn run<'frame, 'host>(
        &self,
        interpreter: &mut Interpreter<'frame, 'host, BaseEvmTypes>,
        host: &mut Evm<'host, BaseEvmTypes>,
    ) -> Option<InstrStop> {
        if !can_run_compiled(interpreter) {
            return None;
        }
        let func = *self.functions.get(&interpreter.original_bytecode_hash())?;
        interpreter.prepare_run(host);
        Some(unsafe { func.call_with_interpreter(interpreter) })
    }
}

#[derive(Clone, Debug)]
struct ParsedAccount {
    bytecode: Bytecode,
    code_hash: B256,
}

struct PreparedBenchParts {
    name: Cow<'static, str>,
    accounts: Vec<ParsedAccount>,
    block: BlockEnv,
    db: InMemoryDB,
    tx: RecoveredTxEnvelope,
}

fn parse_bench(bench: &Bench) -> eyre::Result<PreparedBenchParts> {
    match &bench.source {
        BenchSource::Fixture(fixture_path) => parse_fixture_bench(bench, fixture_path),
        BenchSource::Bytecode(bytecode) => parse_bytecode_bench(bench, bytecode),
    }
}

fn parse_fixture_bench(bench: &Bench, fixture_path: &str) -> eyre::Result<PreparedBenchParts> {
    let fixture_json = read_workspace_text(fixture_path)?;
    let suite = parse_suite(&fixture_json)?;
    let (case_name, unit, post) = select_case(&suite, &bench.name, bench.spec_id)?;
    let block = parse_block(&unit.env);
    let mut db = InMemoryDB::default();
    let mut accounts = Vec::with_capacity(unit.pre.len());
    for (address, account) in &unit.pre {
        let bytecode = Bytecode::from_stored(account.code.clone());
        let code_hash = bytecode.hash_slow();
        let info = AccountInfo::default()
            .with_balance(account.balance)
            .with_nonce(account.nonce)
            .with_code(bytecode.clone());
        db.insert_account_info(address, info);
        for (key, value) in &account.storage {
            db.insert_account_storage(address, key, value);
        }
        accounts.push(ParsedAccount { bytecode, code_hash });
    }
    let tx = build_fixture_tx(unit, post, bench)?;
    Ok(PreparedBenchParts { name: Cow::Owned(case_name.to_owned()), accounts, block, db, tx })
}

fn parse_bytecode_bench(bench: &Bench, bytecode: &[u8]) -> eyre::Result<PreparedBenchParts> {
    let mut db = InMemoryDB::default();
    db.insert_account_info(
        &BENCH_CALLER,
        AccountInfo::default().with_balance(U256::from_limbs([u64::MAX, u64::MAX, u64::MAX, 0])),
    );
    let bytecode = Bytecode::new_legacy(Bytes::copy_from_slice(bytecode));
    let code_hash = bytecode.hash_slow();
    db.insert_account_info(&BENCH_TARGET, AccountInfo::default().with_code(bytecode.clone()));
    let gas_limit =
        bench.gas_limit.unwrap_or_else(|| Version::base(SpecId::OSAKA).tx_gas_limit_cap);
    let tx = TxLegacy {
        chain_id: None,
        nonce: 0,
        gas_price: 0,
        gas_limit,
        to: TxKind::Call(BENCH_TARGET),
        value: U256::ZERO,
        input: bench.calldata.clone().map(Bytes::from).unwrap_or_default(),
    };
    Ok(PreparedBenchParts {
        name: bench.name.clone(),
        accounts: vec![ParsedAccount { bytecode, code_hash }],
        block: BlockEnvExt::default(),
        db,
        tx: Recovered::new_unchecked(TxEnvelope::Legacy(tx), BENCH_CALLER),
    })
}

fn parse_suite(fixture_json: &str) -> eyre::Result<StateTestSuite> {
    serde_json::from_str(fixture_json).map_err(Into::into)
}

fn select_case<'a>(
    suite: &'a StateTestSuite,
    name: &str,
    spec_id: SpecId,
) -> eyre::Result<(&'a str, &'a StateTestUnit, &'a StateTestPost)> {
    let (case_name, unit) = if let Some((case_name, unit)) = suite.0.get_key_value(name) {
        (case_name.as_str(), unit)
    } else if suite.0.len() == 1 {
        let (case_name, unit) =
            suite.0.iter().next().expect("single-entry suite must contain a case");
        (case_name.as_str(), unit)
    } else {
        eyre::bail!("fixture suite does not contain benchmark case {name}");
    };
    let post = unit
        .post
        .iter()
        .filter(|(spec_name, _)| spec_name.to_state_spec_id() == Some(spec_id))
        .flat_map(|(_, posts)| posts)
        .next()
        .ok_or_else(|| {
            eyre::eyre!("fixture suite does not contain {case_name} post for {spec_id:?}")
        })?;
    Ok((case_name, unit, post))
}

fn parse_block(env: &evm2_eest::StateTestEnv) -> BlockEnv {
    BlockEnvExt {
        number: env.current_number,
        beneficiary: env.current_coinbase,
        timestamp: env.current_timestamp,
        gas_limit: env.current_gas_limit,
        basefee: env.current_base_fee.unwrap_or_default(),
        difficulty: env.current_difficulty,
        prevrandao: env.current_random.map_or(U256::ZERO, |value| value.into()),
        slot_num: env.slot_number.unwrap_or_default(),
        ..BlockEnvExt::default()
    }
}

fn build_fixture_tx(
    unit: &StateTestUnit,
    post: &StateTestPost,
    bench: &Bench,
) -> eyre::Result<RecoveredTxEnvelope> {
    let raw = &unit.transaction;
    let indexes = post.indexes;
    let data = if let Some(calldata) = &bench.calldata {
        Bytes::copy_from_slice(calldata)
    } else {
        raw.data
            .get(indexes.data)
            .cloned()
            .ok_or_else(|| eyre::eyre!("fixture data index {} does not exist", indexes.data))?
    };
    let gas_limit = *raw
        .gas_limit
        .get(indexes.gas)
        .ok_or_else(|| eyre::eyre!("fixture gas index {} does not exist", indexes.gas))?;
    let gas_limit = match bench.gas_limit {
        Some(gas_limit) => gas_limit,
        None => u64_value(gas_limit)?,
    };
    let value = *raw
        .value
        .get(indexes.value)
        .ok_or_else(|| eyre::eyre!("fixture value index {} does not exist", indexes.value))?;
    let caller = raw.sender.ok_or_eyre("benchmark transaction sender is required")?;
    let tx = TxLegacy {
        chain_id: None,
        nonce: u64_value(raw.nonce)?,
        gas_price: u128_value(raw.gas_price.unwrap_or_default())?,
        gas_limit,
        to: raw.to.map_or(TxKind::Create, TxKind::Call),
        value,
        input: data,
    };
    Ok(Recovered::new_unchecked(TxEnvelope::Legacy(tx), caller))
}

fn u128_value(value: U256) -> eyre::Result<u128> {
    value.try_into().map_err(|_| eyre::eyre!("fixture value overflows u128"))
}

fn u64_value(value: U256) -> eyre::Result<u64> {
    value.try_into().map_err(|_| eyre::eyre!("fixture value overflows u64"))
}

fn read_code_path(path: &Path) -> eyre::Result<Vec<u8>> {
    let contents = std::fs::read(path)?;
    let ext = path.extension().and_then(|s| s.to_str());
    read_code_string(&contents, ext)
}

fn read_workspace_text(path: &str) -> eyre::Result<String> {
    let path = workspace_path(path);
    std::fs::read_to_string(&path)
        .map_err(|err| eyre::eyre!("failed to read {}: {err}", path.display()))
}

fn workspace_path(path: &str) -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../..").join(path)
}

fn read_code_string(contents: &[u8], ext: Option<&str>) -> eyre::Result<Vec<u8>> {
    let has_prefix = contents.starts_with(b"0x") || contents.starts_with(b"0X");
    let is_hex = ext != Some("bin") && (ext == Some("hex") || has_prefix);
    let utf8 = || {
        std::str::from_utf8(contents)
            .map(str::trim)
            .map_err(|err| eyre::eyre!("given code is not valid UTF-8: {err}"))
    };
    if is_hex {
        let input = utf8()?;
        let mut lines = input.lines().map(str::trim);
        let first_line = lines.next().unwrap_or_default();
        hex::decode(first_line).map_err(|err| eyre::eyre!("given code is not valid hex: {err}"))
    } else if ext == Some("bin") || !contents.is_ascii() {
        Ok(contents.to_vec())
    } else if ext == Some("evm") {
        parse_asm(utf8()?)
    } else if contents.is_ascii() {
        let s = utf8()?;
        parse_asm(s).or_else(|err1| match hex::decode(s) {
            Ok(bytes) => Ok(bytes),
            Err(err2) => {
                Err(eyre::eyre!("input is not valid EVM bytecode or hex:\n1. {err1}\n2. {err2}"))
            }
        })
    } else {
        eyre::bail!("could not determine bytecode type");
    }
}

/// Returns the `evm2-cli` directory in `temp_dir`, creating it if needed.
///
/// A bare `--load` runs the library found here, so on Unix the directory must be a real directory
/// owned by the current user and not writable by anyone else. An existing directory that others
/// can still read is restricted to `0700`, which also covers the directories beneath it. The
/// checks run on the opened directory, so a swapped path cannot change what they see; later uses
/// rely on `temp_dir` being sticky or private, as `/tmp` is.
fn default_out_dir(temp_dir: &Path) -> eyre::Result<PathBuf> {
    let dir = temp_dir.join("evm2-cli");
    #[cfg(unix)]
    {
        std::fs::DirBuilder::new().recursive(true).mode(0o700).create(&dir)?;
        let handle = std::fs::File::options()
            .read(true)
            .custom_flags(libc::O_DIRECTORY | libc::O_NOFOLLOW)
            .open(&dir)
            .map_err(|err| {
                eyre::eyre!("cannot open {}, which must be a real directory: {err}", dir.display())
            })?;
        let metadata = handle.metadata()?;
        // SAFETY: `geteuid` has no preconditions and cannot fail.
        let uid = unsafe { libc::geteuid() };
        eyre::ensure!(
            metadata.uid() == uid && metadata.mode() & 0o022 == 0,
            "{} must be owned by the current user and not writable by others; \
             remove it, set `TMPDIR`, or pass `--load=<path>`",
            dir.display(),
        );
        if metadata.mode() & 0o077 != 0 {
            handle.set_permissions(std::fs::Permissions::from_mode(0o700))?;
        }
    }
    #[cfg(not(unix))]
    std::fs::create_dir_all(&dir)?;
    Ok(dir)
}

/// Returns the normal components of `path`, so that joining it to a directory stays inside it.
///
/// An existing path is resolved first, so that different spellings of one path share a directory.
/// Fails on a `..` that remains, which would make distinct paths share a directory.
fn relative_path(path: &str) -> eyre::Result<PathBuf> {
    let path = Path::new(path);
    let path = path.canonicalize().unwrap_or_else(|_| path.to_path_buf());
    eyre::ensure!(
        !path.components().any(|c| c == Component::ParentDir),
        "{} must not contain `..`",
        path.display(),
    );
    let relative =
        path.components().filter(|c| matches!(c, Component::Normal(_))).collect::<PathBuf>();
    // On Windows, an interior component such as `C:x` re-parses as a drive prefix.
    eyre::ensure!(
        relative.components().all(|c| matches!(c, Component::Normal(_))),
        "{} must not contain a drive prefix",
        path.display(),
    );
    Ok(relative)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::args::{Args, Command};
    use clap::Parser;

    #[cfg(unix)]
    use std::os::unix::fs::symlink;

    #[test]
    fn read_code_string_accepts_prefixed_hex() {
        assert_eq!(read_code_string(b"0x6000", None).unwrap(), [0x60, 0x00]);
    }

    #[test]
    fn spec_id_parser_accepts_names_and_latest() {
        assert_eq!(parse_spec_id("osaka"), Ok(SpecId::OSAKA));
        assert_eq!(parse_spec_id("LATEST"), Ok(SpecId::NEXT));
        assert!(parse_spec_id("constantinople").is_err());
    }

    #[test]
    fn load_without_value_does_not_consume_bench_name() {
        let args = Args::try_parse_from(["evm2", "run", "--aot", "--load", "STOP", "1"]).unwrap();
        let Command::Run(command) = args.command else {
            panic!("expected run command");
        };

        assert_eq!(command.load, Some(None));
        assert_eq!(command.bench_name.as_deref(), Some("STOP"));
        assert_eq!(command.n_iters, 1);
    }

    #[test]
    fn relative_path_drops_root_and_rejects_parent_components() {
        assert_eq!(relative_path("/no/such/./b").unwrap(), Path::new("no/such/b"));
        assert_eq!(relative_path("0x6000").unwrap(), Path::new("0x6000"));
        assert!(relative_path("/no/such/../b").is_err());
        assert!(relative_path("../no/such").is_err());
    }

    #[test]
    fn relative_path_resolves_existing_paths() {
        let temp_dir = tempfile::tempdir().unwrap();
        let bench = temp_dir.path().join("bench");
        std::fs::create_dir(&bench).unwrap();
        let spelled = bench.join("..").join("bench");
        assert_eq!(
            relative_path(spelled.to_str().unwrap()).unwrap(),
            relative_path(bench.to_str().unwrap()).unwrap(),
        );
    }

    #[cfg(unix)]
    #[test]
    fn default_out_dir_is_private_to_the_current_user() {
        let temp_dir = tempfile::tempdir().unwrap();
        let dir = default_out_dir(temp_dir.path()).unwrap();
        assert_eq!(dir, temp_dir.path().join("evm2-cli"));
        assert_eq!(std::fs::metadata(&dir).unwrap().mode() & 0o777, 0o700);
        assert_eq!(default_out_dir(temp_dir.path()).unwrap(), dir);

        std::fs::set_permissions(&dir, std::fs::Permissions::from_mode(0o777)).unwrap();
        assert!(default_out_dir(temp_dir.path()).is_err());
    }

    #[cfg(unix)]
    #[test]
    fn default_out_dir_restricts_readable_directory() {
        let temp_dir = tempfile::tempdir().unwrap();
        let dir = temp_dir.path().join("evm2-cli");
        std::fs::create_dir(&dir).unwrap();
        std::fs::set_permissions(&dir, std::fs::Permissions::from_mode(0o755)).unwrap();
        assert_eq!(default_out_dir(temp_dir.path()).unwrap(), dir);
        assert_eq!(std::fs::metadata(&dir).unwrap().mode() & 0o777, 0o700);
    }

    #[cfg(unix)]
    #[test]
    fn default_out_dir_rejects_symlink() {
        let temp_dir = tempfile::tempdir().unwrap();
        let target = temp_dir.path().join("target");
        std::fs::create_dir(&target).unwrap();
        symlink(&target, temp_dir.path().join("evm2-cli")).unwrap();
        assert!(default_out_dir(temp_dir.path()).is_err());
    }
}
