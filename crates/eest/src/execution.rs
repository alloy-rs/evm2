use evm2::{BaseEvmTypes, Evm, ExecutionConfig, SpecId, Version, tier::TierConfig};
#[cfg(feature = "jit")]
use evm2_jit_runtime::runtime::JitBackend;
use std::{error::Error, fmt};

/// EEST execution backend.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub enum ExecutionMode {
    /// Run through the evm2 interpreter.
    #[default]
    Interpreter,
    /// Run through the interpreter on the copy with superinstructions of every bytecode from its
    /// first entry.
    Superinstructions,
    /// Run through the evm2 JIT runtime, falling back to the interpreter for unsupported code.
    #[cfg(feature = "jit")]
    Jit,
    /// Run through the evm2 AOT runtime, falling back to the interpreter for unsupported code.
    #[cfg(feature = "jit")]
    Aot,
}

#[cfg(feature = "jit")]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum CompiledMode {
    Jit,
    Aot,
}

#[cfg(feature = "jit")]
impl CompiledMode {
    #[inline]
    pub(crate) const fn execution_mode(self) -> ExecutionMode {
        match self {
            Self::Jit => ExecutionMode::Jit,
            Self::Aot => ExecutionMode::Aot,
        }
    }

    #[inline]
    pub(crate) const fn suffix(self) -> &'static str {
        match self {
            Self::Jit => "jit",
            Self::Aot => "aot",
        }
    }
}

#[derive(Clone, Debug)]
pub(crate) struct ExecutionResourceError(String);

impl fmt::Display for ExecutionResourceError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "jit runtime error: {}", self.0)
    }
}

impl Error for ExecutionResourceError {}

#[derive(Clone, Debug)]
pub(crate) struct ExecutionResources {
    mode: ExecutionMode,
    #[cfg(feature = "jit")]
    backend: Option<JitBackend>,
}

impl ExecutionResources {
    #[cfg(feature = "jit")]
    pub(crate) fn new(mode: ExecutionMode) -> Result<Self, ExecutionResourceError> {
        let backend = match mode {
            ExecutionMode::Interpreter | ExecutionMode::Superinstructions => None,
            ExecutionMode::Jit | ExecutionMode::Aot => {
                let aot = mode == ExecutionMode::Aot;
                Some(crate::jit::make_backend(aot).map_err(ExecutionResourceError)?)
            }
        };
        Ok(Self { mode, backend })
    }

    #[cfg(not(feature = "jit"))]
    pub(crate) const fn new(mode: ExecutionMode) -> Result<Self, ExecutionResourceError> {
        Ok(Self { mode })
    }

    #[cfg(feature = "jit")]
    #[inline]
    pub(crate) fn configure_evm(&self, evm: &mut Evm<'_, BaseEvmTypes>) {
        if let Some(backend) = &self.backend {
            evm.set_interpreter_runner(backend.runner());
        }
    }

    /// Fails if a compilation failed or a frame fell back to the interpreter, since the test
    /// would then pass without exercising compiled code.
    #[cfg(feature = "jit")]
    pub(crate) fn check_compilations(&self) -> Result<(), ExecutionResourceError> {
        let Some(backend) = &self.backend else { return Ok(()) };
        let stats = backend.stats();
        let (failed, fallbacks) = (stats.compilations_failed, stats.interpreter_fallbacks);
        if failed == 0 && fallbacks == 0 {
            return Ok(());
        }
        Err(ExecutionResourceError(format!(
            "{failed} compilation(s) failed and {fallbacks} frame(s) fell back to the interpreter \
             in this run; rerun with RUST_LOG=warn for the cause"
        )))
    }

    #[cfg(not(feature = "jit"))]
    #[inline]
    pub(crate) const fn check_compilations(&self) -> Result<(), ExecutionResourceError> {
        let _ = self;
        Ok(())
    }

    #[cfg(feature = "jit")]
    pub(crate) fn print_runtime_stats(&self) {
        if let Some(backend) = &self.backend {
            let stats = backend.stats();
            println!(
                "Runtime backend: {} compiled runs, {} interpreter fallbacks, {} resident",
                stats.compiled_runs, stats.interpreter_fallbacks, stats.resident_entries,
            );
        }
    }

    #[cfg(not(feature = "jit"))]
    #[inline]
    pub(crate) const fn configure_evm(&self, _evm: &mut Evm<'_, BaseEvmTypes>) {}
}

impl ExecutionResources {
    /// Returns the execution config of `spec` with the tier config of this mode.
    pub(crate) fn execution_config(&self, spec: SpecId) -> ExecutionConfig<BaseEvmTypes> {
        ExecutionConfig::for_spec_and_version(spec, Version::new(spec)).with_tier(self.tier())
    }

    const fn tier(&self) -> TierConfig {
        match self.mode {
            ExecutionMode::Interpreter => {
                TierConfig { superinstructions: false, compile: false, ..TierConfig::reth() }
            }
            ExecutionMode::Superinstructions => TierConfig {
                superinstructions_threshold: 0,
                superinstructions_per_byte: 0,
                ..TierConfig::reth()
            },
            #[cfg(feature = "jit")]
            ExecutionMode::Jit | ExecutionMode::Aot => crate::jit::tier_config(),
        }
    }
}
