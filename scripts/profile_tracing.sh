#!/usr/bin/env bash
# Run from the workspace root. Requires the active Rust toolchain's llvm-tools component.
# The resulting profile and binary are specific to the toolchain, dependencies and target.
set -euo pipefail

output=$(realpath -m "${1:?usage: scripts/profile_tracing.sh NEW_OUTPUT_DIR}")
mkdir -p "$(dirname "$output")"
mkdir "$output"
export CARGO_TARGET_DIR="$output/target"
export TRACE_PROFILE_DIR="$output/profile"
mkdir "$TRACE_PROFILE_DIR"
libdir=$(rustc --print target-libdir)
profdata="$(dirname "$libdir")/bin/llvm-profdata"
[[ -x $profdata ]] || { echo "Install the llvm-tools component for the active Rust toolchain" >&2; exit 1; }
export RUSTC_WRAPPER="$output/rustc-wrapper"
cat > "$RUSTC_WRAPPER" <<'WRAPPER'
#!/usr/bin/env bash
set -eu
compiler=$1
shift
args=("$@")
for ((i=0; i+1<${#args[@]}; i++)); do
    if [[ ${args[i]} == --crate-name ]]; then
        case ${args[i+1]} in
            boa_engine|evm2|evm2_inspectors|trace_probe)
                if [[ $TRACE_PROFILE_STAGE == train ]]; then
                    args+=("-Cprofile-generate=$TRACE_PROFILE_DIR")
                else
                    args+=("-Cprofile-use=$TRACE_PROFILE_DIR/tracing.profdata")
                fi ;;
        esac
        break
    fi
done
exec "$compiler" "${args[@]}"
WRAPPER
chmod +x "$RUSTC_WRAPPER"
build=(--release --locked -p evm2-inspectors --features serde,js-tracer --example trace_probe)
export TRACE_PROFILE_STAGE=train
cargo build "${build[@]}"
export TRACE_OPTIONS="$output/train-options.json"
cat > "$TRACE_OPTIONS" <<'JSON'
{"tracer":"{n:0,step:function(log){this.n+=log.getDepth();if((this.n&31)==0 && log.stack.length())this.last=log.stack.peek(0).toString(16)},fault:function(){},result:function(){return [this.n,this.last]}}"}
JSON
for input in fiat_token uniswap_v2_pair univ2_router curve_3pool uniswap_v4_pool_manager entry_point_v0_7; do
    for tracer in parity geth raw js-step js-call probe; do
        "$CARGO_TARGET_DIR/release/examples/trace_probe" "$input" "$tracer" 2
    done
done
"$profdata" merge -o "$TRACE_PROFILE_DIR/tracing.profdata" "$TRACE_PROFILE_DIR"/*.profraw
export TRACE_PROFILE_STAGE=use
# Cargo does not fingerprint flags supplied by the wrapper.
cargo clean --release -p evm2 -p evm2-inspectors -p boa_engine
cargo build "${build[@]}"
cp "$CARGO_TARGET_DIR/release/examples/trace_probe" "$output/trace_probe"
