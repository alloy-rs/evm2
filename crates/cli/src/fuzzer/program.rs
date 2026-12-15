use crate::fuzzer::{features::FuzzFeatures, precompile, rng::Gen};
use alloy_primitives::{Address, B256, Bytes, U256};
use evm2::{BaseEvmTypes, OpcodeConfig, SpecId, interpreter::op};

#[derive(Default)]
pub(crate) struct Program {
    code: Vec<u8>,
    stack_height: usize,
    features: FuzzFeatures,
    spec: SpecId,
}

impl Program {
    pub(crate) fn generate(
        &mut self,
        rng: &mut Gen,
        spec: SpecId,
        addresses: &[Address],
        call_addresses: &[Address],
        control_flow: bool,
    ) -> (Bytes, FuzzFeatures) {
        self.code.clear();
        self.stack_height = 0;
        self.features = FuzzFeatures::default();
        self.spec = spec;
        if control_flow {
            self.control_flow(rng, spec);
            return (Bytes::copy_from_slice(&self.code), self.features);
        }
        let statements = rng.range_inclusive(1, 48);
        for _ in 0..statements {
            match rng.range(100) {
                0..=24 => self.arithmetic(rng, spec),
                25..=39 => self.memory(rng, spec),
                40..=55 => self.storage(rng),
                56..=68 => self.environment(rng, spec),
                69..=73 => self.calldata(rng),
                74..=79 => self.external_account(rng, spec, addresses),
                80..=83 => self.log(rng),
                84..=86 => self.precompile_call(rng, spec),
                87..=89 => self.generic_call(rng, spec, call_addresses),
                90..=91 => self.returndata(rng, spec, call_addresses),
                92..=93 => self.create(rng, spec),
                94..=95 => self.cancun(rng, spec),
                96 => self.jump(rng),
                97 if rng.one_in(3) => self.stack_shuffle(rng, spec),
                97 if rng.one_in(2) => self.selfdestruct(rng, addresses),
                97 => self.stack_cleanup(),
                98 => self.raw_invalidish(rng),
                _ => self.literal(rng, spec),
            }
            while self.stack_height > 16 {
                self.emit(op::POP, 1, 0);
            }
        }
        match rng.range(10) {
            0 => self.finish_return(false),
            1 if self.allow_opcodes(rng, spec, &[op::REVERT]) => self.finish_return(true),
            _ => self.emit(op::STOP, 0, 0),
        }
        (Bytes::copy_from_slice(&self.code), self.features)
    }

    /// Returns whether a snippet using `opcodes` may be emitted for `spec`.
    ///
    /// Opcodes the fork does not define are emitted once in 20 to cover their invalid-opcode
    /// behavior.
    fn allow_opcodes(&self, rng: &mut Gen, spec: SpecId, opcodes: &[u8]) -> bool {
        let config = OpcodeConfig::<BaseEvmTypes>::base_for_spec(spec);
        if opcodes.iter().all(|&opcode| config.is_defined(opcode)) {
            return true;
        }
        rng.one_in(20)
    }

    fn mark(&mut self, feature: FuzzFeatures) {
        self.features.insert(feature);
    }

    fn arithmetic(&mut self, rng: &mut Gen, spec: SpecId) {
        match rng.range(24) {
            0..=16 => {
                self.push_word(rng.biased_word());
                self.push_word(rng.biased_word());
                let mut ops = vec![
                    op::ADD,
                    op::MUL,
                    op::SUB,
                    op::DIV,
                    op::SDIV,
                    op::MOD,
                    op::SMOD,
                    op::EXP,
                    op::SIGNEXTEND,
                    op::LT,
                    op::GT,
                    op::SLT,
                    op::SGT,
                    op::EQ,
                    op::AND,
                    op::OR,
                    op::XOR,
                    op::BYTE,
                ];
                if self.allow_opcodes(rng, spec, &[op::SHL, op::SHR, op::SAR]) {
                    ops.extend([op::SHL, op::SHR, op::SAR]);
                }
                self.emit(rng.pick(&ops), 2, 1);
            }
            17..=18 => {
                self.push_word(rng.biased_word());
                let opcode = if self.allow_opcodes(rng, spec, &[op::CLZ]) {
                    rng.pick(&[op::ISZERO, op::NOT, op::CLZ])
                } else if rng.one_in(2) {
                    op::ISZERO
                } else {
                    op::NOT
                };
                self.emit(opcode, 1, 1);
            }
            _ => {
                self.push_word(rng.biased_word());
                self.push_word(rng.biased_word());
                self.push_word(rng.biased_word());
                self.emit(if rng.one_in(2) { op::ADDMOD } else { op::MULMOD }, 3, 1);
            }
        }
    }

    fn memory(&mut self, rng: &mut Gen, spec: SpecId) {
        let offset = rng.pick(&[0, 1, 31, 32, 33, 64, 96, 128]);
        match rng.range(8) {
            0 => {
                self.push_word(rng.biased_word());
                self.push_u64(offset);
                self.emit(op::MSTORE, 2, 0);
            }
            1 => {
                self.push_u64(offset);
                self.emit(op::MLOAD, 1, 1);
            }
            2 => {
                self.push_word(rng.biased_word());
                self.push_u64(offset);
                self.emit(op::MSTORE8, 2, 0);
            }
            3 => self.emit(op::MSIZE, 0, 1),
            4 => {
                self.push_word(rng.biased_word());
                self.push_u64(offset);
                self.emit(op::MSTORE, 2, 0);
                self.push_u64(rng.pick(&[0, 1, 31, 32, 64]));
                self.push_u64(offset);
                self.emit(op::KECCAK256, 2, 1);
            }
            5 => {
                self.push_u64(rng.pick(&[0, 1, 4, 31, 32, 64]));
                self.push_u64(rng.pick(&[0, 1, 31, 32, 64]));
                self.push_u64(offset);
                self.emit(op::CODECOPY, 3, 0);
            }
            6 if self.allow_opcodes(rng, spec, &[op::MCOPY]) => {
                self.push_u64(rng.pick(&[0, 1, 31, 32, 64]));
                self.push_u64(rng.pick(&[0, 32, 64, 96]));
                self.push_u64(offset);
                self.emit(op::MCOPY, 3, 0);
            }
            _ => self.emit(op::PC, 0, 1),
        }
    }

    fn storage(&mut self, rng: &mut Gen) {
        let key = rng.biased_word();
        if rng.one_in(2) {
            self.push_word(rng.biased_word());
            self.push_word(key);
            self.emit(op::SSTORE, 2, 0);
        } else {
            self.push_word(key);
            self.emit(op::SLOAD, 1, 1);
        }
    }

    fn environment(&mut self, rng: &mut Gen, spec: SpecId) {
        match rng.range(8) {
            0..=4 => {
                let mut ops = vec![
                    op::ADDRESS,
                    op::ORIGIN,
                    op::CALLER,
                    op::CALLVALUE,
                    op::CALLDATASIZE,
                    op::CODESIZE,
                    op::GASPRICE,
                    op::COINBASE,
                    op::TIMESTAMP,
                    op::NUMBER,
                    op::DIFFICULTY,
                    op::GASLIMIT,
                    op::GAS,
                ];
                if self.allow_opcodes(rng, spec, &[op::CHAINID]) {
                    ops.push(op::CHAINID);
                }
                if self.allow_opcodes(rng, spec, &[op::BASEFEE]) {
                    ops.push(op::BASEFEE);
                }
                if self.allow_opcodes(rng, spec, &[op::SLOTNUM]) {
                    ops.push(op::SLOTNUM);
                }
                self.emit(rng.pick(&ops), 0, 1);
            }
            _ => {
                self.push_word(rng.small_word(1_000_000));
                self.emit(op::BLOCKHASH, 1, 1);
            }
        }
    }

    fn calldata(&mut self, rng: &mut Gen) {
        match rng.range(3) {
            0 => {
                self.push_u64(rng.pick(&[0, 1, 4, 31, 32, 64]));
                self.emit(op::CALLDATALOAD, 1, 1);
            }
            1 => self.emit(op::CALLDATASIZE, 0, 1),
            _ => {
                self.push_u64(rng.pick(&[0, 32, 64]));
                self.push_u64(rng.pick(&[0, 1, 4, 31, 32]));
                self.push_u64(rng.pick(&[0, 1, 4, 31, 32]));
                self.emit(op::CALLDATACOPY, 3, 0);
            }
        }
    }

    fn external_account(&mut self, rng: &mut Gen, spec: SpecId, addresses: &[Address]) {
        let address = rng.pick(addresses);
        match rng.range(5) {
            0 => {
                self.push_address(address);
                self.emit(op::BALANCE, 1, 1);
            }
            1 => {
                self.push_address(address);
                self.emit(op::EXTCODESIZE, 1, 1);
            }
            2 if self.allow_opcodes(rng, spec, &[op::EXTCODEHASH]) => {
                self.push_address(address);
                self.emit(op::EXTCODEHASH, 1, 1);
            }
            3 => {
                self.push_u64(rng.pick(&[0, 1, 4, 31, 32, 33, 64]));
                self.push_u64(rng.pick(&[0, 1, 31, 32]));
                self.push_u64(rng.pick(&[0, 1, 31, 32, 64]));
                self.push_address(address);
                self.emit(op::EXTCODECOPY, 4, 0);
            }
            _ if self.allow_opcodes(rng, spec, &[op::SELFBALANCE]) => {
                self.emit(op::SELFBALANCE, 0, 1)
            }
            _ => {
                self.push_address(address);
                self.emit(op::BALANCE, 1, 1);
            }
        }
    }

    fn log(&mut self, rng: &mut Gen) {
        if rng.one_in(2) {
            self.push_word(rng.biased_word());
            self.push_u64(rng.pick(&[0, 1, 31, 32, 33, 64, 96]));
            self.emit(op::MSTORE, 2, 0);
        }
        let topics = rng.range(5);
        let topic_values = (0..topics).map(|_| rng.biased_word()).collect::<Vec<_>>();
        for topic in topic_values.into_iter().rev() {
            self.push_word(topic);
        }
        self.push_u64(rng.pick(&[0, 1, 2, 31, 32, 33, 64]));
        self.push_u64(rng.pick(&[0, 1, 30, 31, 32, 64, 96]));
        self.emit(op::LOG0 + topics as u8, 2 + topics, 0);
    }

    fn precompile_call(&mut self, rng: &mut Gen, spec: SpecId) {
        let precompile = precompile::random_target(rng, spec);
        let input = precompile::input(rng, precompile);
        self.mark(FuzzFeatures::PRECOMPILE_CALL);
        self.mark(precompile.feature());
        self.mark(input.shape);
        if !precompile.is_enabled(spec) {
            self.mark(FuzzFeatures::PRECOMPILE_FUTURE_ADDRESS);
        }

        let input_offset: u64 = rng.pick(&[0, 32, 64, 96]);
        self.write_memory(input_offset, &input.bytes);

        let return_offset: u64 = rng.pick(&[0, 32, 64, 128]);
        let return_len: u64 = rng.pick(&[0, 1, 20, 32, 64, 96, 128, 256]);
        let gas: u64 = rng.pick(&[0, 1, 3_000, 10_000, 50_000, 200_000, 2_000_000]);
        if self.allow_opcodes(rng, spec, &[op::STATICCALL]) && rng.one_in(2) {
            self.mark(FuzzFeatures::PRECOMPILE_STATICCALL);
            self.push_u64(return_len);
            self.push_u64(return_offset);
            self.push_u64(input.bytes.len() as u64);
            self.push_u64(input_offset);
            self.push_address(precompile.address());
            self.push_u64(gas);
            self.emit(op::STATICCALL, 6, 1);
        } else {
            self.mark(FuzzFeatures::PRECOMPILE_CALL_OP);
            self.push_u64(return_len);
            self.push_u64(return_offset);
            self.push_u64(input.bytes.len() as u64);
            self.push_u64(input_offset);
            self.push_u64(0);
            self.push_address(precompile.address());
            self.push_u64(gas);
            self.emit(op::CALL, 7, 1);
        }
    }

    fn generic_call(&mut self, rng: &mut Gen, spec: SpecId, addresses: &[Address]) {
        let address = rng.pick(addresses);
        let input_offset: u64 = rng.pick(&[0, 32, 64, 96]);
        let input_len: u64 = rng.pick(&[0, 1, 4, 31, 32, 64]);
        let words = input_len.div_ceil(32);
        for word in 0..words {
            self.push_word(rng.biased_word());
            self.push_u64(input_offset + word * 32);
            self.emit(op::MSTORE, 2, 0);
        }
        let return_offset: u64 = rng.pick(&[0, 32, 64, 128]);
        let return_len: u64 = rng.pick(&[0, 1, 4, 32, 64]);
        let gas: u64 = rng.pick(&[0, 1, 2_300, 10_000, 50_000, 200_000]);
        match rng.range(4) {
            0 if self.allow_opcodes(rng, spec, &[op::STATICCALL]) => {
                self.push_u64(return_len);
                self.push_u64(return_offset);
                self.push_u64(input_len);
                self.push_u64(input_offset);
                self.push_address(address);
                self.push_u64(gas);
                self.emit(op::STATICCALL, 6, 1);
            }
            1 if self.allow_opcodes(rng, spec, &[op::DELEGATECALL]) => {
                self.push_u64(return_len);
                self.push_u64(return_offset);
                self.push_u64(input_len);
                self.push_u64(input_offset);
                self.push_address(address);
                self.push_u64(gas);
                self.emit(op::DELEGATECALL, 6, 1);
            }
            2 => {
                self.push_u64(return_len);
                self.push_u64(return_offset);
                self.push_u64(input_len);
                self.push_u64(input_offset);
                self.push_u64(rng.pick(&[0, 0, 0, 1, 2]));
                self.push_address(address);
                self.push_u64(gas);
                self.emit(op::CALLCODE, 7, 1);
            }
            _ => {
                self.push_u64(return_len);
                self.push_u64(return_offset);
                self.push_u64(input_len);
                self.push_u64(input_offset);
                self.push_u64(rng.pick(&[0, 0, 0, 1, 2]));
                self.push_address(address);
                self.push_u64(gas);
                self.emit(op::CALL, 7, 1);
            }
        }
    }

    fn returndata(&mut self, rng: &mut Gen, spec: SpecId, call_addresses: &[Address]) {
        if !self.allow_opcodes(rng, spec, &[op::RETURNDATASIZE, op::RETURNDATACOPY]) {
            self.literal(rng, spec);
            return;
        }
        if rng.one_in(2) {
            self.generic_call(rng, spec, call_addresses);
        }
        match rng.range(3) {
            0 => self.emit(op::RETURNDATASIZE, 0, 1),
            _ => {
                self.push_u64(rng.pick(&[0, 1, 4, 31, 32, 64]));
                self.push_u64(rng.pick(&[0, 1, 4, 31, 32, 64]));
                self.push_u64(rng.pick(&[0, 1, 31, 32, 64, 128]));
                self.emit(op::RETURNDATACOPY, 3, 0);
            }
        }
    }

    fn cancun(&mut self, rng: &mut Gen, spec: SpecId) {
        if !self.allow_opcodes(rng, spec, &[op::TLOAD, op::TSTORE, op::BLOBHASH, op::BLOBBASEFEE]) {
            self.literal(rng, spec);
            return;
        }
        match rng.range(4) {
            0 => {
                self.push_word(rng.biased_word());
                self.emit(op::TLOAD, 1, 1);
            }
            1 => {
                self.push_word(rng.biased_word());
                self.push_word(rng.biased_word());
                self.emit(op::TSTORE, 2, 0);
            }
            2 => {
                self.push_u64(rng.pick(&[0, 1, 2, 255]));
                self.emit(op::BLOBHASH, 1, 1);
            }
            _ => self.emit(op::BLOBBASEFEE, 0, 1),
        }
    }

    fn create(&mut self, rng: &mut Gen, spec: SpecId) {
        let initcode = match rng.range(5) {
            0 => Vec::new(),
            1 => vec![op::STOP],
            2 => vec![op::PUSH1, 0, op::PUSH1, 0, op::RETURN],
            3 if self.allow_opcodes(rng, spec, &[op::REVERT]) => {
                self.mark_opcode(op::REVERT);
                vec![op::PUSH1, 0, op::PUSH1, 0, op::REVERT]
            }
            _ => vec![
                op::PUSH1,
                0,
                op::PUSH1,
                0,
                op::MSTORE,
                op::PUSH1,
                1,
                op::PUSH1,
                31,
                op::RETURN,
            ],
        };
        let offset: u64 = rng.pick(&[0, 32, 64]);
        if !initcode.is_empty() {
            self.push_bytes_word(&initcode);
            self.push_u64(offset);
            self.emit(op::MSTORE, 2, 0);
        }
        if rng.one_in(2) || !self.allow_opcodes(rng, spec, &[op::CREATE2]) {
            self.push_u64(initcode.len() as u64);
            self.push_u64(offset);
            self.push_u64(rng.pick(&[0, 0, 0, 1]));
            self.emit(op::CREATE, 3, 1);
        } else {
            self.push_word(rng.biased_word());
            self.push_u64(initcode.len() as u64);
            self.push_u64(offset);
            self.push_u64(rng.pick(&[0, 0, 0, 1]));
            self.emit(op::CREATE2, 4, 1);
        }
    }

    fn control_flow(&mut self, rng: &mut Gen, spec: SpecId) {
        if spec == SpecId::AMSTERDAM && rng.one_in(4) {
            self.memory_join(rng);
            return;
        }
        let relative = spec == SpecId::AMSTERDAM && rng.one_in(2);
        if relative && rng.one_in(3) {
            // An invalid immediate must halt before the following stack underflow.
            self.edge_shuffle(rng);
            self.emit(op::ADD, 2, 1);
            return;
        }
        // Include the deepest sampled SWAPN (index 235) as well as shallow stacks.
        let depth = if relative && rng.one_in(2) { 236 } else { rng.range_inclusive(18, 40) };
        for _ in 0..depth {
            let byte = rng.range(256) as u8;
            if relative {
                // Keep the same random draw while exercising every limb of the shuffled word.
                self.push_word(U256::from_be_bytes([byte; 32]));
            } else {
                self.push_u64(u64::from(byte));
            }
        }
        for _ in 0..rng.range_inclusive(1, 3) {
            if rng.one_in(2) {
                self.diamond(rng);
            } else {
                self.memory_loop(rng);
            }
        }
        if relative {
            self.edge_shuffle(rng);
            // Preserve word order so exchanging two non-top words changes the output.
            while self.stack_height > 0 {
                self.emit(op::MSIZE, 0, 1);
                self.emit(op::MSTORE, 2, 0);
            }
        } else {
            self.emit(op::DUP16, 0, 1);
            self.emit(op::XOR, 2, 1);
            self.emit(op::MSIZE, 0, 1);
            self.emit(op::MSTORE, 2, 0);
        }
        if rng.one_in(8) {
            self.emit(op::STOP, 0, 0);
        } else {
            self.emit(op::MSIZE, 0, 1);
            self.push_u64(0);
            self.emit(op::RETURN, 2, 0);
        }
        self.skipped_block(rng);
    }

    // Exercise the memory analysis around its former 16-word limit (#810).
    // One incoming path invalidates a word before the join. The other preserves it.
    fn memory_join(&mut self, rng: &mut Gen) {
        let words = rng.pick(&[15, 16, 17]);
        let stride = rng.pick(&[32, 64, 96]);
        self.push_u64(rng.pick(&[0, 16, 32]));
        self.emit(op::CALLDATALOAD, 1, 1);
        let live = self.conditional_jump();
        for word in 1..=words {
            self.push_u64(0);
            self.push_u64(word * stride);
            self.emit(op::MSTORE, 2, 0);
        }
        self.push_u64(0);
        self.emit(op::CALLDATALOAD, 1, 1);
        let invalidate = self.conditional_jump();
        let direct = self.push_jump_placeholder();
        self.emit(op::JUMP, 1, 0);

        let join = self.code.len();
        self.patch_jump(direct);
        self.emit(op::JUMPDEST, 0, 0);
        self.push_u64(1);
        self.push_u64(0);
        self.emit(op::MSTORE, 2, 0);
        self.push_u64(words * stride);
        self.emit(op::MLOAD, 1, 1);
        let high = self.conditional_jump();
        self.push_u64(2 * stride);
        self.emit(op::MLOAD, 1, 1);
        let low = self.conditional_jump();
        // The dead POP and its successors match the live tail byte for byte.
        self.emit(op::POP, 1, 0);
        self.patch_jump(low);
        self.emit(op::JUMPDEST, 0, 0);
        self.patch_jump(high);
        self.emit(op::JUMPDEST, 0, 0);
        self.emit(op::STOP, 0, 0);

        self.patch_jump(invalidate);
        self.emit(op::JUMPDEST, 0, 0);
        self.push_u64(1);
        self.push_u64(stride);
        self.emit(op::MSTORE8, 2, 0);
        self.push_u64(join as u64);
        self.emit(op::JUMP, 1, 0);

        self.patch_jump(live);
        self.emit(op::JUMPDEST, 0, 0);
        self.push_word(rng.biased_word());
        self.push_u64(48);
        self.emit(op::CALLDATALOAD, 1, 1);
        let skip = self.conditional_jump();
        self.emit(op::POP, 1, 0);
        self.emit(op::JUMPDEST, 0, 0);
        self.emit(op::JUMPDEST, 0, 0);
        self.emit(op::STOP, 0, 0);
        self.patch_jump(skip);
        self.emit(op::JUMPDEST, 0, 0);
        self.emit(op::STOP, 0, 0);
    }

    fn conditional_jump(&mut self) -> usize {
        let dest = self.push_jump_placeholder();
        self.emit(op::JUMPI, 2, 0);
        dest
    }

    fn edge_shuffle(&mut self, rng: &mut Gen) {
        let opcode = rng.pick(&[op::DUPN, op::SWAPN, op::EXCHANGE]);
        let immediate = rng.pick(&[0, 81, 82, 90, 91, 127, 128, 129, 255]);
        self.emit_with_immediate(opcode, immediate, 0, usize::from(opcode == op::DUPN));
    }

    fn memory_loop(&mut self, rng: &mut Gen) {
        self.push_u64(rng.range_inclusive(2, 8) as u64);
        let head = self.code.len();
        self.emit(op::JUMPDEST, 0, 0);
        // Keep the counter below the operands. Append one word per iteration.
        self.wide_arithmetic(rng);
        self.emit(op::MSIZE, 0, 1);
        self.emit(op::MSTORE, 2, 0);
        self.push_u64(1);
        self.emit(op::SWAP1, 0, 0);
        self.emit(op::SUB, 2, 1);
        self.emit(op::DUP1, 0, 1);
        self.push_u64(head as u64);
        self.emit(op::JUMPI, 2, 0);
        self.emit(op::POP, 1, 0);
    }

    fn wide_arithmetic(&mut self, rng: &mut Gen) {
        let sign_bit = U256::ONE << 255;
        let edge = rng.biased_word();
        self.push_word(rng.pick(&[
            U256::ZERO,
            U256::ONE,
            U256::from(3),
            sign_bit,
            U256::MAX,
            edge,
        ]));
        self.push_word(rng.pick(&[U256::MAX, sign_bit, edge]));
        if rng.one_in(2) {
            self.emit(op::DUP3, 0, 1);
            self.emit(op::XOR, 2, 1);
        }
        self.emit(rng.pick(&[op::EXP, op::DIV, op::SDIV, op::MOD]), 2, 1);
    }

    fn diamond(&mut self, rng: &mut Gen) {
        self.emit(op::CALLDATASIZE, 0, 1);
        self.push_u64(1);
        self.emit(op::AND, 2, 1);
        let other = self.conditional_jump();
        self.forward_jump(rng);
        let first = self.code.len() - 1;
        self.wide_arithmetic(rng);
        let join = self.push_jump_placeholder();
        self.emit(op::JUMP, 1, 0);
        let end = self.code.len();
        self.skipped_block(rng);
        self.patch_jump(other);
        // Both arms have the same stack effect and jump to the same continuation.
        if rng.one_in(2) {
            let duplicate_join = self.code.len() + (join - first);
            self.code.extend_from_within(first..end);
            self.patch_jump(duplicate_join);
        } else {
            self.stack_height -= 1;
            self.emit(op::JUMPDEST, 0, 0);
            self.wide_arithmetic(rng);
        }
        self.patch_jump(join);
        self.emit(op::JUMPDEST, 0, 0);
        self.emit(op::SWAP16, 0, 0);
        self.emit(op::MSIZE, 0, 1);
        self.emit(op::MSTORE, 2, 0);
    }

    fn jump(&mut self, rng: &mut Gen) {
        match rng.range(10) {
            0 => self.invalid_jump(rng),
            1 => self.invalid_jumpi(rng),
            2..=5 => self.forward_jump(rng),
            _ => self.forward_jumpi(rng),
        }
    }

    fn invalid_jump(&mut self, rng: &mut Gen) {
        self.push_word(rng.biased_invalid_jumpdest());
        self.emit(op::JUMP, 1, 0);
    }

    fn invalid_jumpi(&mut self, rng: &mut Gen) {
        self.push_u64(u64::from(!rng.one_in(3)));
        self.push_word(rng.biased_invalid_jumpdest());
        self.emit(op::JUMPI, 2, 0);
    }

    fn forward_jump(&mut self, rng: &mut Gen) {
        let dest = self.push_jump_placeholder();
        self.emit(op::JUMP, 1, 0);
        self.skipped_block(rng);
        self.patch_jump(dest);
        self.emit(op::JUMPDEST, 0, 0);
    }

    fn forward_jumpi(&mut self, rng: &mut Gen) {
        self.push_u64(u64::from(!rng.one_in(2)));
        let dest = self.conditional_jump();
        self.skipped_block(rng);
        self.patch_jump(dest);
        self.emit(op::JUMPDEST, 0, 0);
    }

    fn skipped_block(&mut self, rng: &mut Gen) {
        for _ in 0..rng.range_inclusive(1, 4) {
            self.stack_neutral_statement(rng);
        }
    }

    fn stack_neutral_statement(&mut self, rng: &mut Gen) {
        match rng.range(4) {
            0 => {
                self.push_word(rng.biased_word());
                self.emit(op::POP, 1, 0);
            }
            1 => {
                self.push_word(rng.biased_word());
                self.push_u64(rng.pick(&[0, 1, 31, 32, 33, 64, 96, 128]));
                self.emit(op::MSTORE, 2, 0);
            }
            2 => {
                self.push_word(rng.biased_word());
                self.push_word(rng.biased_word());
                self.emit(op::SSTORE, 2, 0);
            }
            _ => self.emit(op::JUMPDEST, 0, 0),
        }
    }

    fn stack_shuffle(&mut self, rng: &mut Gen, spec: SpecId) {
        while self.stack_height < 2 {
            self.push_word(rng.biased_word());
        }
        if self.allow_opcodes(rng, spec, &[op::DUPN, op::SWAPN, op::EXCHANGE]) && rng.one_in(3) {
            self.relative_stack_shuffle(rng);
        } else if rng.one_in(2) {
            let n = rng.range_inclusive(1, self.stack_height.min(16));
            self.emit(op::DUP1 + n as u8 - 1, 0, 1);
        } else {
            let n = rng.range_inclusive(1, (self.stack_height - 1).min(16));
            self.emit(op::SWAP1 + n as u8 - 1, 0, 0);
        }
    }

    fn relative_stack_shuffle(&mut self, rng: &mut Gen) {
        match rng.range(3) {
            0 => {
                while self.stack_height < 18 {
                    self.push_word(rng.biased_word());
                }
                self.emit_with_immediate(op::DUPN, 0x80, 0, 1);
            }
            1 => {
                while self.stack_height < 18 {
                    self.push_word(rng.biased_word());
                }
                self.emit_with_immediate(op::SWAPN, 0x80, 0, 0);
            }
            _ => {
                while self.stack_height < 3 {
                    self.push_word(rng.biased_word());
                }
                self.emit_with_immediate(op::EXCHANGE, 0x8e, 0, 0);
            }
        }
    }

    fn selfdestruct(&mut self, rng: &mut Gen, addresses: &[Address]) {
        self.push_address(rng.pick(addresses));
        self.emit(op::SELFDESTRUCT, 1, 0);
    }

    fn stack_cleanup(&mut self) {
        if self.stack_height == 0 {
            self.push_u64(0);
        }
        self.emit(op::POP, 1, 0);
    }

    fn raw_invalidish(&mut self, rng: &mut Gen) {
        if rng.one_in(3) {
            self.mark(FuzzFeatures::TRUNCATED_PUSH);
            self.code.push(op::PUSH4);
            let immediate_len = rng.range_inclusive(0, 3);
            self.code.extend(rng.bytes(immediate_len));
            self.stack_height += 1;
        } else {
            self.emit(0xfe, 0, 0);
        }
    }

    fn write_memory(&mut self, offset: u64, bytes: &[u8]) {
        for (index, chunk) in bytes.chunks(32).enumerate() {
            self.push_bytes_word(chunk);
            self.push_u64(offset + (index as u64) * 32);
            self.emit(op::MSTORE, 2, 0);
        }
    }

    fn literal(&mut self, rng: &mut Gen, spec: SpecId) {
        if self.allow_opcodes(rng, spec, &[op::PUSH0]) && rng.one_in(8) {
            self.emit(op::PUSH0, 0, 1);
        } else if rng.one_in(8) {
            self.push_random_width_word(rng);
        } else {
            self.push_word(rng.biased_word());
        }
    }

    fn finish_return(&mut self, revert: bool) {
        self.push_u64(0);
        self.push_u64(0);
        self.emit(if revert { op::REVERT } else { op::RETURN }, 2, 0);
    }

    fn push_random_width_word(&mut self, rng: &mut Gen) {
        let len = rng.range_inclusive(1, 32);
        let mut bytes = [0; 32];
        rng.fill_bytes(&mut bytes[..len]);
        self.mark(FuzzFeatures::WIDE_PUSH);
        self.push_immediate(&bytes[..len]);
    }

    fn push_address(&mut self, address: Address) {
        self.push_word(address.into_word().into());
    }

    fn push_bytes_word(&mut self, bytes: &[u8]) {
        self.push_word(B256::right_padding_from(bytes).into());
    }

    fn push_word(&mut self, value: U256) {
        let len = value.byte_len().max(1);
        let len = if len > 8 { 32 } else { len };
        self.push_immediate(&value.to_be_bytes::<32>()[32 - len..]);
    }

    fn push_u64(&mut self, value: u64) {
        self.push_word(U256::from(value));
    }

    fn push_immediate(&mut self, bytes: &[u8]) {
        self.mark(FuzzFeatures::PUSH);
        self.code.push(op::PUSH1 + bytes.len() as u8 - 1);
        self.code.extend_from_slice(bytes);
        self.stack_height += 1;
    }

    fn push_jump_placeholder(&mut self) -> usize {
        self.push_immediate(&[0; 2]);
        self.code.len() - 2
    }

    fn patch_jump(&mut self, immediate: usize) {
        let dest = self.code.len() as u16;
        self.code[immediate..immediate + 2].copy_from_slice(&dest.to_be_bytes());
    }

    fn emit(&mut self, opcode: u8, pops: usize, pushes: usize) {
        self.mark_opcode(opcode);
        self.code.push(opcode);
        self.stack_height = self.stack_height.saturating_sub(pops) + pushes;
    }

    fn emit_with_immediate(&mut self, opcode: u8, immediate: u8, pops: usize, pushes: usize) {
        self.mark_opcode(opcode);
        self.code.extend([opcode, immediate]);
        self.stack_height = self.stack_height.saturating_sub(pops) + pushes;
    }

    fn mark_opcode(&mut self, opcode: u8) {
        match opcode {
            op::SDIV | op::SMOD | op::SLT | op::SGT | op::SIGNEXTEND => {
                self.mark(FuzzFeatures::SIGNED_ARITHMETIC)
            }
            op::SAR => {
                self.mark(FuzzFeatures::SIGNED_ARITHMETIC);
                self.mark(FuzzFeatures::SHIFT);
            }
            op::CLZ => self.mark(FuzzFeatures::CLZ),
            op::ADDMOD | op::MULMOD => self.mark(FuzzFeatures::MODULAR_ARITHMETIC),
            op::SHL | op::SHR => self.mark(FuzzFeatures::SHIFT),
            op::KECCAK256 => self.mark(FuzzFeatures::KECCAK256),
            op::MLOAD | op::MSTORE | op::MSTORE8 | op::MSIZE => self.mark(FuzzFeatures::MEMORY),
            op::CODECOPY | op::CALLDATACOPY | op::EXTCODECOPY | op::MCOPY => {
                self.mark(FuzzFeatures::COPY)
            }
            op::SLOAD | op::SSTORE => self.mark(FuzzFeatures::STORAGE),
            op::BLOCKHASH | op::ORIGIN | op::DIFFICULTY | op::CHAINID | op::BASEFEE => {
                self.mark(FuzzFeatures::ENVIRONMENT)
            }
            op::SLOTNUM => self.mark(FuzzFeatures::SLOTNUM),
            op::BALANCE | op::EXTCODESIZE | op::EXTCODEHASH | op::SELFBALANCE => {
                self.mark(FuzzFeatures::EXTERNAL_ACCOUNT)
            }
            op::LOG0..=op::LOG4 => self.mark(FuzzFeatures::LOG),
            op::CALL => self.mark(FuzzFeatures::CALL),
            op::STATICCALL => self.mark(FuzzFeatures::STATICCALL),
            op::DELEGATECALL => self.mark(FuzzFeatures::DELEGATECALL),
            op::CALLCODE => self.mark(FuzzFeatures::CALLCODE),
            op::CREATE => self.mark(FuzzFeatures::CREATE),
            op::CREATE2 => self.mark(FuzzFeatures::CREATE2),
            op::RETURNDATASIZE | op::RETURNDATACOPY => self.mark(FuzzFeatures::RETURNDATA),
            op::TLOAD | op::TSTORE => self.mark(FuzzFeatures::TRANSIENT_STORAGE),
            op::BLOBHASH | op::BLOBBASEFEE => self.mark(FuzzFeatures::BLOB),
            op::JUMP | op::JUMPI | op::JUMPDEST => self.mark(FuzzFeatures::JUMP),
            op::DUP1..=op::DUP16 | op::SWAP1..=op::SWAP16 => self.mark(FuzzFeatures::DUP_SWAP),
            op::DUPN | op::SWAPN | op::EXCHANGE => self.mark(FuzzFeatures::RELATIVE_STACK),
            op::PUSH0 => {
                self.mark(FuzzFeatures::PUSH);
                self.mark(FuzzFeatures::PUSH0);
            }
            op::REVERT => self.mark(FuzzFeatures::REVERT),
            op::RETURN => self.mark(FuzzFeatures::RETURN),
            op::INVALID => self.mark(FuzzFeatures::INVALID),
            op::SELFDESTRUCT => self.mark(FuzzFeatures::SELFDESTRUCT),
            _ => {}
        }
        if opcode != op::INVALID
            && !OpcodeConfig::<BaseEvmTypes>::base_for_spec(self.spec).is_defined(opcode)
        {
            self.mark(FuzzFeatures::FORK_INVALID_OPCODE);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::fuzzer::{
        backend::{Backend, Backends},
        case::{CaseGenerator, EvmCase},
    };

    #[test]
    fn memory_join_reaches_both_live_exits() {
        let mut case: EvmCase =
            serde_json::from_str(include_str!("../../fuzzer/corpus/failures/jit-913.json"))
                .unwrap();
        let mut program = Program { spec: case.spec, ..Default::default() };
        program.memory_join(&mut Gen::new(1));
        // Make the skip exit distinguishable from the fallthrough STOP.
        *program.code.last_mut().unwrap() = op::INVALID;
        case.accounts[1].code = program.code.into();
        let mut backends = Backends::new(&[Backend::Evm2, Backend::Revm]).unwrap();
        for len in [48, 49] {
            case.tx.input = vec![1; len].into();
            let outcome = backends.compare(&case).unwrap();
            assert_eq!(outcome.output.is_some(), len == 48);
        }
    }

    #[test]
    fn populated_shuffles_change_the_returned_words() {
        let mut case: EvmCase =
            serde_json::from_str(include_str!("../../fuzzer/corpus/failures/jit-913.json"))
                .unwrap();
        let mut backends = Backends::new(&[Backend::Evm2, Backend::Revm]).unwrap();
        // Each seed produces a populated shuffle with immediate zero.
        for (seed, opcode) in [(32, op::DUPN), (85, op::EXCHANGE), (168, op::SWAPN)] {
            let mut program = Program { spec: case.spec, ..Default::default() };
            program.control_flow(&mut Gen::new(seed), case.spec);
            let pc = program
                .code
                .windows(4)
                .position(|w| w == [opcode, 0, op::MSIZE, op::MSTORE])
                .unwrap();
            case.accounts[1].code = program.code.clone().into();
            let output = backends.compare(&case).unwrap().output.unwrap();
            // Replace the shuffle with the same stack effect and instruction width.
            program.code[pc..pc + 2].copy_from_slice(&[
                if opcode == op::DUPN { op::DUP1 } else { op::JUMPDEST },
                op::JUMPDEST,
            ]);
            case.accounts[1].code = program.code.into();
            let replaced = backends.compare(&case).unwrap().output.unwrap();
            assert_eq!(output.len(), replaced.len());
            assert!(
                output
                    .chunks_exact(32)
                    .zip(replaced.chunks_exact(32))
                    .any(|(a, b)| a[..8] != b[..8]),
                "seed {seed}"
            );
        }
    }

    #[test]
    fn memory_loop_returns_one_word_per_iteration() {
        let mut backends = Backends::new(&[Backend::Evm2, Backend::Revm]).unwrap();
        let mut generator = CaseGenerator::default();
        for seed in 0..32 {
            let mut case = generator.generate(&mut Gen::new(seed), 100).clone();
            case.extra_txs.clear();
            let mut program = Program { spec: case.spec, ..Default::default() };
            program.memory_loop(&mut Gen::new(seed));
            assert_eq!(program.stack_height, 0);
            let count = usize::from(program.code[1]);
            assert!((2..=8).contains(&count));
            program.emit(op::MSIZE, 0, 1);
            program.push_u64(0);
            program.emit(op::RETURN, 2, 0);
            case.accounts[1].code = program.code.into();
            let outcome = backends.compare(&case).unwrap();
            assert_eq!(outcome.output.unwrap().len(), count * 32, "seed {seed}");
        }
    }

    #[test]
    fn random_push_encoding() {
        let mut rng = Gen::new(1);
        let mut reference = Gen::new(1);
        for _ in 0..1024 {
            let mut program = Program::default();
            program.push_random_width_word(&mut rng);
            let len = reference.range_inclusive(1, 32);
            let bytes = reference.bytes(len);
            assert_eq!(program.code[0], op::PUSH1 + len as u8 - 1);
            assert_eq!(&program.code[1..], bytes);
            assert_eq!(program.stack_height, 1);
            assert_eq!(program.features, FuzzFeatures::PUSH | FuzzFeatures::WIDE_PUSH);
        }
        assert_eq!(rng.bytes(32), reference.bytes(32));
    }

    #[test]
    fn push_word_encoding() {
        let mut values = vec![U256::ZERO, U256::MAX];
        for bit in 0..256 {
            let value = U256::ONE << bit;
            values.extend([value - U256::ONE, value, value + U256::ONE]);
        }
        for value in values {
            let mut program = Program::default();
            program.push_word(value);
            let width = if value <= U256::from(u64::MAX) { value.byte_len().max(1) } else { 32 };
            let bytes = value.to_be_bytes::<32>();
            assert_eq!(program.code[0], op::PUSH1 + width as u8 - 1);
            assert_eq!(&program.code[1..], &bytes[32 - width..]);
            assert_eq!(program.stack_height, 1);
            assert_eq!(program.features, FuzzFeatures::PUSH);
        }
    }

    #[test]
    fn pre_spurious_dragon_programs_use_frontier_opcodes() {
        let addresses = [Address::with_last_byte(1)];
        let mut rng = Gen::new(1);
        let mut program = Program::default();
        let wanted = FuzzFeatures::CALL | FuzzFeatures::CREATE | FuzzFeatures::INVALID;
        let mut seen = FuzzFeatures::default();
        for _ in 0..256 {
            let (_, features) =
                program.generate(&mut rng, SpecId::FRONTIER, &addresses, &addresses, false);
            if !features.contains(FuzzFeatures::FORK_INVALID_OPCODE) {
                seen |= features;
            }
        }
        assert!(seen.contains(wanted), "{seen:?}");
    }

    #[test]
    fn initcode_with_undefined_opcode_is_tagged() {
        let revert_initcode = [op::PUSH1, 0, op::PUSH1, 0, op::REVERT];
        let mut rng = Gen::new(1);
        let mut found = false;
        for _ in 0..1024 {
            let mut program = Program { spec: SpecId::FRONTIER, ..Default::default() };
            program.create(&mut rng, SpecId::FRONTIER);
            if program.code.windows(revert_initcode.len()).any(|code| code == revert_initcode) {
                found = true;
                assert!(program.features.contains(FuzzFeatures::FORK_INVALID_OPCODE));
            }
        }
        assert!(found);
    }
}
