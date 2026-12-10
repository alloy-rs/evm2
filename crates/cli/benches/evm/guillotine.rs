use crate::fixture::workspace_path;
use criterion::{BenchmarkGroup, measurement::WallTime};
use evm2_cli::evm_bench::BenchCase;
use std::{
    ffi::OsStr,
    io::Write,
    process::{Command, Stdio},
    time::Duration,
};

/// The child measures the SDK transaction call. Sending expected output on stdin
/// also handles fixtures which return more data than fits in a command argument.
pub(crate) fn bench(
    group: &mut BenchmarkGroup<'_, WallTime>,
    bench: &BenchCase,
    sdk: &OsStr,
    expected: &evm2::TxResult,
) {
    use evm2::SpecId;
    let spec = bench.transaction_spec().expect("transaction case");
    // These are the explicit fork handles currently exposed by the native SDK.
    if !matches!(spec, SpecId::SHANGHAI | SpecId::CANCUN | SpecId::PRAGUE | SpecId::OSAKA) {
        return;
    }
    let script = workspace_path("scripts/bench_guillotine.mjs");
    let fixture = workspace_path(bench.fixture_path);
    let spec = format!("{spec:?}");
    let expected = serde_json::to_vec(&serde_json::json!({
        "gas_used": expected.tx_gas_used().to_string(),
        "output": expected.output,
    }))
    .expect("serialize reference transaction result");

    group.bench_function(format!("{}/guillotine-sdk", bench.name), |b| {
        b.iter_custom(|iterations| {
            let mut child = Command::new("bun")
                .arg(&script)
                .arg(sdk)
                .arg(&fixture)
                .args([bench.name.as_ref(), &spec, &iterations.to_string()])
                .stdin(Stdio::piped())
                .stdout(Stdio::piped())
                .spawn()
                .expect("start Bun for EVM2_BENCH_GUILLOTINE");
            child.stdin.take().expect("piped stdin").write_all(&expected).expect("send reference");
            let output = child.wait_with_output().expect("wait for Guillotine");
            assert!(output.status.success(), "{} Guillotine benchmark failed", bench.name);
            let ns = std::str::from_utf8(&output.stdout).expect("UTF-8 duration").trim();
            Duration::from_nanos(ns.parse().expect("Guillotine elapsed nanoseconds"))
        });
    });
}
