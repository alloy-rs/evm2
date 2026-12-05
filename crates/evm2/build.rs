//! Selects the interpreter dispatch backend.

use std::{ffi::OsString, process::Command};

fn main() {
    for cfg in
        ["cranelift", "dispatch_match", "dispatch_packed", "dispatch_unpacked", "tco", "tco_asm"]
    {
        println!("cargo:rustc-check-cfg=cfg({cfg})");
    }
    println!("cargo:rerun-if-changed=build.rs");

    let clif = is_cranelift_backend();
    if clif {
        println!("cargo:rustc-cfg=cranelift");
    }

    // Select interpreter backend.
    let is_wasm = target_is_wasm();
    let target_pointer_width = target_pointer_width();
    let no_tco = env("CARGO_FEATURE_NO_TCO").is_some() || clif;
    // Cranelift compiles the 256 inlined handlers per spec slowly, and without optimization the
    // loop reserves a native stack slot for each of them, about 158 KB per frame.
    let optimized = env("OPT_LEVEL").is_some_and(|level| level != "0");
    let use_match = !clif && optimized && target_prefers_match();
    match DispatchBackend::load().resolve(is_wasm, target_pointer_width, no_tco, use_match) {
        DispatchBackend::Auto => unreachable!("auto backend must resolve to a concrete backend"),
        DispatchBackend::Tco => {
            println!("cargo:rustc-cfg=tco");
            // Hand-written handlers that keep the top stack word in registers. They assume the
            // argument registers `rust-preserve-none` uses on System V targets.
            if env("CARGO_CFG_TARGET_ARCH").is_some_and(|arch| arch == "x86_64")
                && env("CARGO_CFG_WINDOWS").is_none()
                && !clif
            {
                println!("cargo:rustc-cfg=tco_asm");
            }
        }
        DispatchBackend::Match => println!("cargo:rustc-cfg=dispatch_match"),
        DispatchBackend::Packed => println!("cargo:rustc-cfg=dispatch_packed"),
        DispatchBackend::Unpacked => println!("cargo:rustc-cfg=dispatch_unpacked"),
    }
}

enum DispatchBackend {
    Auto,
    Tco,
    Match,
    Packed,
    Unpacked,
}

impl DispatchBackend {
    fn load() -> Self {
        let Some(value) = env("EVM2_DISPATCH_BACKEND") else {
            return Self::Auto;
        };
        let value = value.to_str().expect("EVM2_DISPATCH_BACKEND must be valid UTF-8");
        match value {
            "" | "auto" => Self::Auto,
            "tco" => Self::Tco,
            "match" => Self::Match,
            "packed" => Self::Packed,
            "unpacked" => Self::Unpacked,
            _ => panic!(
                "invalid EVM2_DISPATCH_BACKEND={value:?}; expected auto, tco, match, packed, or unpacked"
            ),
        }
    }

    fn resolve(
        self,
        is_wasm: bool,
        target_pointer_width: Option<u32>,
        no_tco: bool,
        use_match: bool,
    ) -> Self {
        match self {
            // `rust-preserve-none` passes arguments on the stack on 32-bit targets.
            Self::Auto if !is_wasm && target_pointer_width == Some(64) => {
                if !no_tco && rustc_is_nightly() {
                    Self::Tco
                } else if use_match {
                    Self::Match
                } else {
                    Self::Packed
                }
            }
            Self::Auto => Self::Unpacked,
            concrete => concrete,
        }
    }
}

fn target_is_wasm() -> bool {
    let target_arch =
        env("CARGO_CFG_TARGET_ARCH").and_then(|value| value.into_string().ok()).unwrap_or_default();
    let target_family = env("CARGO_CFG_TARGET_FAMILY")
        .and_then(|value| value.into_string().ok())
        .unwrap_or_default();
    target_arch.starts_with("wasm") || target_family.split(',').any(|family| family == "wasm")
}

/// Whether the stable `auto` backend is `match`: the architectures where it measured faster than
/// `packed` overall.
fn target_prefers_match() -> bool {
    let target_arch =
        env("CARGO_CFG_TARGET_ARCH").and_then(|value| value.into_string().ok()).unwrap_or_default();
    matches!(target_arch.as_str(), "x86_64" | "aarch64")
}

fn target_pointer_width() -> Option<u32> {
    env("CARGO_CFG_TARGET_POINTER_WIDTH")?.to_str()?.parse().ok()
}

fn rustc_is_nightly() -> bool {
    let output = Command::new(rustc()).arg("-Vv").output();
    let Ok(output) = output else { return false };
    let stdout = String::from_utf8_lossy(&output.stdout);
    output.status.success()
        && stdout.lines().any(|line| {
            line.strip_prefix("release: ").is_some_and(|release| release.contains("nightly"))
        })
}

fn rustc() -> OsString {
    env("RUSTC").unwrap_or_else(|| OsString::from("rustc"))
}

// Cranelift does not implement `rust-preserve-none`.
// Taken from https://github.com/rust-lang/rustc_codegen_cranelift/blob/9cac33b3d15c9eaf38525ee191ab470b1e26453c/src/abi/mod.rs#L60-L85.
fn is_cranelift_backend() -> bool {
    env("CARGO_ENCODED_RUSTFLAGS").is_some_and(|rustflags| {
        rustflags
            .to_string_lossy()
            .split('\x1f')
            .any(|flag| flag.contains("codegen-backend") && flag.contains("cranelift"))
    })
}

fn env(key: &str) -> Option<OsString> {
    println!("cargo:rerun-if-env-changed={key}");
    std::env::var_os(key)
}
