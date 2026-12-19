//! Signed 256-bit arithmetic helpers.

use crate::interpreter::Word;
use core::cmp::Ordering;

/// Compares two EVM words as signed 256-bit integers.
#[inline]
pub fn i256_cmp(first: &Word, second: &Word) -> Ordering {
    flip_sign(first).cmp(&flip_sign(second))
}

/// Returns whether `first < second` as signed 256-bit integers.
#[inline]
pub(super) fn i256_lt(first: &Word, second: &Word) -> bool {
    flip_sign(first) < flip_sign(second)
}

/// Flips the sign bit, which maps two's complement order onto unsigned order. Unsigned comparisons
/// compile to a branchless subtraction chain.
#[inline]
const fn flip_sign(value: &Word) -> Word {
    let mut limbs = *value.as_limbs();
    limbs[3] ^= 1 << 63;
    Word::from_limbs(limbs)
}

/// Divides two EVM words as signed 256-bit integers.
#[inline]
pub fn i256_div(first: Word, second: Word) -> Word {
    // `checked_div` fails on a zero divisor and on `MIN / -1`, whose EVM result does not fit.
    if let Some(a) = to_i64(&first)
        && let Some(b) = to_i64(&second)
        && let Some(quotient) = a.checked_div(b)
    {
        return from_i128(quotient as i128);
    }
    if let Some(a) = to_i128(&first)
        && let Some(b) = to_i128(&second)
        && let Some(quotient) = a.checked_div(b)
    {
        return from_i128(quotient);
    }
    i256_div_wide(first, second)
}

/// Divides two EVM words as signed 256-bit integers with full-width unsigned division.
#[inline]
fn i256_div_wide(first: Word, second: Word) -> Word {
    if second.is_zero() {
        return Word::ZERO;
    }
    let (first_sign, second_sign) = (sign_mask(&first), sign_mask(&second));
    // `MIN / -1` and `MIN / 1` need no special case: the unsigned quotient `2^255` is `MIN`.
    let quotient = negate_if(first, first_sign) / negate_if(second, second_sign);
    negate_if(quotient, first_sign ^ second_sign)
}

/// Computes signed 256-bit remainder.
#[inline]
pub fn i256_mod(first: Word, second: Word) -> Word {
    if second.is_zero() {
        return Word::ZERO;
    }
    let (first_sign, second_sign) = (sign_mask(&first), sign_mask(&second));
    let remainder = negate_if(first, first_sign) % negate_if(second, second_sign);
    negate_if(remainder, first_sign)
}

/// Returns all ones if `value` is negative and zero otherwise.
#[inline]
const fn sign_mask(value: &Word) -> u64 {
    ((value.as_limbs()[3] as i64) >> 63) as u64
}

/// Negates `value` if `mask` is all ones, without branching: `(value ^ mask) - mask`.
#[inline]
const fn negate_if(value: Word, mask: u64) -> Word {
    let [l0, l1, l2, l3] = value.into_limbs();
    Word::from_limbs([l0 ^ mask, l1 ^ mask, l2 ^ mask, l3 ^ mask])
        .wrapping_sub(Word::from_limbs([mask; 4]))
}

/// Returns `value` as an `i64` if it is the sign extension of its low 64 bits.
#[inline]
const fn to_i64(value: &Word) -> Option<i64> {
    let [l0, l1, l2, l3] = *value.as_limbs();
    let sign = ((l0 as i64) >> 63) as u64;
    if l1 == sign && l2 == sign && l3 == sign { Some(l0 as i64) } else { None }
}

/// Returns `value` as an `i128` if it is the sign extension of its low 128 bits.
#[inline]
const fn to_i128(value: &Word) -> Option<i128> {
    let [l0, l1, l2, l3] = *value.as_limbs();
    let sign = ((l1 as i64) >> 63) as u64;
    if l2 == sign && l3 == sign { Some(((l1 as u128) << 64 | l0 as u128) as i128) } else { None }
}

/// Sign-extends `value` to an EVM word.
#[inline]
const fn from_i128(value: i128) -> Word {
    let sign = (value >> 127) as u64;
    Word::from_limbs([value as u64, (value >> 64) as u64, sign, sign])
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn div_matches_wide_at_sign_boundaries() {
        let bit127 = Word::ONE << 127usize;
        let bit255 = Word::ONE << 255usize;
        let values = [
            Word::ZERO,
            Word::ONE,
            Word::MAX,
            Word::from(3),
            Word::from(3).wrapping_neg(),
            Word::from(i64::MAX),
            Word::from(i64::MAX as u64 + 1),
            Word::from(i64::MAX as u64 + 1).wrapping_neg(),
            Word::from(i64::MAX as u64 + 2).wrapping_neg(),
            bit127 - Word::ONE,
            bit127,
            bit127 + Word::ONE,
            bit127.wrapping_neg() - Word::ONE,
            bit127.wrapping_neg(),
            bit127.wrapping_neg() + Word::ONE,
            Word::ONE << 128usize,
            Word::ONE << 192usize,
            bit255 - Word::ONE,
            bit255,
            bit255 + Word::ONE,
        ];
        for a in values {
            for b in values {
                assert_eq!(i256_div(a, b), i256_div_wide(a, b), "{a} / {b}");
            }
        }
    }
}
