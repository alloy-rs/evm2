use crate::fuzzer::{
    backend::{Backends, Failure, Mismatch},
    case::{EvmCase, TARGET},
};
use evm2::interpreter::op;

pub(super) fn minimize_case(
    backends: &mut Backends,
    mut case: EvmCase,
    required: Mismatch,
) -> EvmCase {
    let mut differs = |candidate: &EvmCase| {
        let Err(Failure::Mismatch { kinds, .. }) = backends.compare(candidate) else {
            return false;
        };
        kinds.contains(required)
    };
    // Remove trailing transactions first so a failure in the target can stand alone.
    while let Some(tx) = case.extra_txs.pop() {
        if !differs(&case) {
            case.extra_txs.push(tx);
            break;
        }
    }
    minimize_accounts(&mut differs, &mut case);
    minimize_storage(&mut differs, &mut case);
    minimize_calldata(&mut differs, &mut case);
    minimize_target_code(&mut differs, &mut case);
    case
}

fn minimize_accounts(differs: &mut impl FnMut(&EvmCase) -> bool, case: &mut EvmCase) {
    let mut index = 2;
    while index < case.accounts.len() {
        let mut candidate = case.clone();
        candidate.accounts.remove(index);
        if differs(&candidate) {
            *case = candidate;
        } else {
            index += 1;
        }
    }
}

fn minimize_storage(differs: &mut impl FnMut(&EvmCase) -> bool, case: &mut EvmCase) {
    for account_index in 0..case.accounts.len() {
        while let Some(key) = case.accounts[account_index].storage.keys().min().copied() {
            let mut candidate = case.clone();
            candidate.accounts[account_index].storage.shift_remove(&key);
            if differs(&candidate) {
                *case = candidate;
            } else {
                break;
            }
        }
    }
}

fn minimize_calldata(differs: &mut impl FnMut(&EvmCase) -> bool, case: &mut EvmCase) {
    let mut len = case.tx.input.len();
    while len > 0 {
        let next = len / 2;
        let mut candidate = case.clone();
        candidate.tx.input = candidate.tx.input.slice(..next);
        if differs(&candidate) {
            *case = candidate;
            len = next;
        } else {
            break;
        }
    }
}

fn minimize_target_code(differs: &mut impl FnMut(&EvmCase) -> bool, case: &mut EvmCase) {
    let Some(target_index) = case.accounts.iter().position(|account| account.address == TARGET)
    else {
        return;
    };
    let mut len = case.accounts[target_index].code.len();
    while len > 1 {
        let next = len / 2;
        // The candidate is `next` bytes plus an appended STOP, so it only shrinks the code when
        // `next + 1 < len`. Without this guard a two-byte code (`next == 1`, `next + 1 == len`)
        // would loop forever, re-testing an identical candidate and never making progress.
        if next + 1 >= len {
            break;
        }
        let mut candidate = case.clone();
        let mut code = candidate.accounts[target_index].code.slice(..next).to_vec();
        code.push(op::STOP);
        candidate.accounts[target_index].code = code.into();
        if differs(&candidate) {
            *case = candidate;
            len = next + 1;
        } else {
            break;
        }
    }
}
