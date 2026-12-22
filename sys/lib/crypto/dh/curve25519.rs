/* <LICENSES> */
/*
 * Copyright (c) 2026 Emilio Navarrete Lineros <enavarre@outlook.com>
 *
 * Permission to use, copy, modify, and distribute this software for any
 * purpose with or without fee is hereby granted, provided that the above
 * copyright notice and this permission notice appear in all copies.
 *
 * THE SOFTWARE IS PROVIDED "AS IS" AND THE AUTHOR DISCLAIMS ALL WARRANTIES
 * WITH REGARD TO THIS SOFTWARE INCLUDING ALL IMPLIED WARRANTIES OF
 * MERCHANTABILITY AND FITNESS. IN NO EVENT SHALL THE AUTHOR BE LIABLE FOR
 * ANY SPECIAL, DIRECT, INDIRECT, OR CONSEQUENTIAL DAMAGES OR ANY DAMAGES
 * WHATSOEVER RESULTING FROM LOSS OF USE, DATA OR PROFITS, WHETHER IN AN
 * ACTION OF CONTRACT, NEGLIGENCE OR OTHER TORTIOUS ACTION, ARISING OUT OF
 * OR IN CONNECTION WITH THE USE OR PERFORMANCE OF THIS SOFTWARE.
 */

/*
 * Copyright (C) 2019-2020 Matt Dunwoodie <ncon@noconroy.net>
 *
 * Permission to use, copy, modify, and distribute this software for any
 * purpose with or without fee is hereby granted, provided that the above
 * copyright notice and this permission notice appear in all copies.
 *
 * THE SOFTWARE IS PROVIDED "AS IS" AND THE AUTHOR DISCLAIMS ALL WARRANTIES
 * WITH REGARD TO THIS SOFTWARE INCLUDING ALL IMPLIED WARRANTIES OF
 * MERCHANTABILITY AND FITNESS. IN NO EVENT SHALL THE AUTHOR BE LIABLE FOR
 * ANY SPECIAL, DIRECT, INDIRECT, OR CONSEQUENTIAL DAMAGES OR ANY DAMAGES
 * WHATSOEVER RESULTING FROM LOSS OF USE, DATA OR PROFITS, WHETHER IN AN
 * ACTION OF CONTRACT, NEGLIGENCE OR OTHER TORTIOUS ACTION, ARISING OUT OF
 * OR IN CONNECTION WITH THE USE OR PERFORMANCE OF THIS SOFTWARE.
 */

/*
 * Copyright (C) 2018-2020 Jason A. Donenfeld <Jason@zx2c4.com>. All Rights Reserved.
 * Copyright (C) 2015-2016 The fiat-crypto Authors.
 *
 * Permission to use, copy, modify, and distribute this software for any
 * purpose with or without fee is hereby granted, provided that the above
 * copyright notice and this permission notice appear in all copies.
 *
 * THE SOFTWARE IS PROVIDED "AS IS" AND THE AUTHOR DISCLAIMS ALL WARRANTIES
 * WITH REGARD TO THIS SOFTWARE INCLUDING ALL IMPLIED WARRANTIES OF
 * MERCHANTABILITY AND FITNESS. IN NO EVENT SHALL THE AUTHOR BE LIABLE FOR
 * ANY SPECIAL, DIRECT, INDIRECT, OR CONSEQUENTIAL DAMAGES OR ANY DAMAGES
 * WHATSOEVER RESULTING FROM LOSS OF USE, DATA OR PROFITS, WHETHER IN AN
 * ACTION OF CONTRACT, NEGLIGENCE OR OTHER TORTIOUS ACTION, ARISING OUT OF
 * OR IN CONNECTION WITH THE USE OR PERFORMANCE OF THIS SOFTWARE.
 *
 * This contains two implementation: a machine-generated formally verified
 * implementation of Curve25519 ECDH from:
 * <https://github.com/mit-plv/fiat-crypto>. Though originally machine
 * generated, it has been tweaked to be suitable for use in the kernel.  It is
 * optimized for 32-bit machines and machines that cannot work efficiently with
 * 128-bit integer types.
 */
/* </LICENSES> */

/* <CODE> */
//! Curve25519 (X25519, RFC 7748): the Diffie-Hellman function of WireGuard's handshake. The
//! 32-bit implementation: field elements of ten limbs of alternating 26 and 25 bits, products
//! summed in 64 bits, a Montgomery ladder over the 255 scalar bits with a constant-time swap.
//!
//! Upstream: sys/crypto/curve25519.h @ 3ce1f3f79392, sys/crypto/curve25519.c @ 3ce1f3f79392
//! LZ: sys/crypto/curve25519.rs@f5985f1d055a
//!
//! ## Deviations
//! - The header and the file share this module.
//! - The C's field multiplication, squaring and `* 121666` are fiat-crypto output: straight-line
//!   code with one variable per partial product. Here the ten sums are ten instances of one
//!   loop over the limb pairs, [`limb_sum`] (a product of two odd-indexed limbs counts twice, a
//!   product past limb 9 wraps with the factor 19, both from the radix 2^25.5), and then the
//!   same carry chain, so every limb of the product is the one the C returns.
//!   `fe_sqr_impl` is that multiplication with both operands equal (fiat's squaring forms the
//!   identical sums with the symmetry folded in). `fe_mul_121666_impl` is the multiplication by
//!   the element `(121666, 0, ..., 0)`, which is how the C's copy was derived.
//! - `fe_freeze`, `fe_tobytes` and `fe_frombytes` are loops over the limb widths instead of
//!   unrolled steps; `addcarryx_*`/`subborrow_*` are one function each, parameterised by the
//!   limb width.
//! - `curve25519` and `curve25519_generate_public` return `bool`, `true` where the C returns
//!   nonzero (the result is not the all-zero point); keys are `[u8; 32]`.
//! - `explicit_bzero` of the field-element temporaries is `hal::mem::explicit_bzero_pod` of
//!   their limbs (`v`).
//! - Everything the C leaves on the stack in an array is wiped too, once per call
//!   (OPENBSD_BUGS 661): the ladder step's `tmp0`, `tmp1`, `tmp0l` and `tmp1l`, the sums of a
//!   product ([`Wide`], the C's `x1`, `x2`, ... of `fe_mul_impl`), `fe_invert`'s `l` and
//!   `fe_tobytes`'s `h`, which is the shared secret itself.
//!
//! ## Redesign
//! - Every field operation writes its element where the caller keeps it, as the C's do
//!   (N8.1b; LZ, and this module until then, returned most by value: the compiler made the
//!   last product, the shared secret, in a slot of its own and copied it to the `x2` that is
//!   wiped). The C's calls alias their output with an input (`fe_mul_ttt(&t0, &t0, &t1)`),
//!   which a `&mut` and a `&` of one object cannot say, so a product is two steps: the sums
//!   are formed in the caller's [`Wide`], which ends the borrow of the operands, and
//!   [`Sums::carry`] writes the limbs, over an operand if need be. The functions that work on
//!   limbs are never inlined, nor the ten [`limb_sum`]s of a product into one: in a longer
//!   function the release image kept limbs in registers and spill slots, which no wipe of the
//!   elements reached. `addcarryx`/`subborrow`
//!   return the pair (limb, carry), and `fe_freeze` works in its output. The truncations to
//!   a limb or a byte take the low bytes of the wider value ([`low32`], `to_le_bytes`) instead
//!   of `as` casts; all of them follow a mask or a shift that leaves nothing above, so the
//!   values are the same.
//! - The public functions keep their shape: `curve25519` and `curve25519_generate_public`
//!   still write the point through `out`/`pub_` and return `bool`, because WireGuard keeps the
//!   output whatever the result (the C stores `l_public` from `curve25519_generate_public`
//!   either way) and `curve25519_generate_public` leaves `pub_` untouched for the all-zero
//!   secret, which a returned value could not say. Both are now `#[must_use]`.
//! - Constant time: the ladder, the conditional swap (`fe_cswap`, a mask from the scalar bit),
//!   `cmovznz32` and the field arithmetic are unchanged; the loops run over the 255 scalar
//!   bits and the ten limbs, whose positions are public, as in the C; the null-point checks
//!   are `timingsafe_bcmp`.
//! - N8.1 (decision 59): moved into the `crypto` leaf crate (`sys/lib/crypto/dh/`), which
//!   holds no state and allocates nothing; the module's paths are the crate's own
//!   (`crate::dh::..`, `sysdefs`, `libkern`), and of `hal` nothing but the guaranteed
//!   wipes (`cargo xtask hal-check`, C1).
//! - The wipes are guaranteed (N8.1): every word or array of words the C `explicit_bzero`s
//!   goes through `hal::mem::explicit_bzero_pod`, every byte buffer through
//!   `hal::mem::explicit_bzero`, and a nested context through its own `zeroize`, where
//!   `kernel::crypto::wipe` (an assignment of the default value, a best-effort wipe) did it
//!   before. No context is made `Copy` to be wiped whole.
//! - `curve25519_generate_secret` takes the generator as `random: impl FnOnce(&mut [u8])`
//!   (LZ: it called `bsd`'s `arc4random_buf` itself): the leaf crate names no kernel
//!   service, and the fill and the clamp stay one function so no caller can skip the clamp;
//!   `wg_noise` passes `arc4random_buf`.
//! - `Fe` and `FeLoose` are neither `Copy` nor `Clone`, `Debug` or `PartialEq` (N8.1b; LZ has
//!   them so): a secret element is not copied by an assignment, printed, or compared but by
//!   its bytes; the temporaries are wiped through their limbs.

use hal::mem::{explicit_bzero, explicit_bzero_pod};
use libkern::mem::timingsafe_bcmp::timingsafe_bcmp;

/// `CURVE25519_KEY_SIZE`.
pub const CURVE25519_KEY_SIZE: usize = 32;

/// `null_point`.
const NULL_POINT: [u8; CURVE25519_KEY_SIZE] = [0; CURVE25519_KEY_SIZE];

/// `base_point`: the generator, `u = 9`.
const BASE_POINT: [u8; CURVE25519_KEY_SIZE] = {
    let mut p = [0u8; CURVE25519_KEY_SIZE];
    p[0] = 9;
    p
};

/// The width in bits of each of the ten limbs.
const LIMB_BITS: [u32; 10] = [26, 25, 26, 25, 26, 25, 26, 25, 26, 25];

/// The limbs of `p = 2^255 - 19`.
const P_LIMBS: [u32; 10] = [
    0x3ffffed, 0x1ffffff, 0x3ffffff, 0x1ffffff, 0x3ffffff, 0x1ffffff, 0x3ffffff, 0x1ffffff,
    0x3ffffff, 0x1ffffff,
];

/// The limbs of `2p`, plus a little slack, that `fe_sub` adds so no limb goes negative.
const SUB_BIAS: [u32; 10] = [
    0x7ffffda, 0x3fffffe, 0x7fffffe, 0x3fffffe, 0x7fffffe, 0x3fffffe, 0x7fffffe, 0x3fffffe,
    0x7fffffe, 0x3fffffe,
];

/// `fe` means field element. Here the field is Z/(2^255-19). An element t, entries
/// t[0]...t[9], represents the integer t[0]+2^26 t[1]+2^51 t[2]+2^77 t[3]+2^102 t[4]+...+2^230
/// t[9]. fe limbs are bounded by 1.125*2^26,1.125*2^25,1.125*2^26,1.125*2^25,etc.
/// Multiplication and carrying produce fe from fe_loose.
#[derive(Default)]
pub struct Fe {
    /// `v`: the limbs.
    pub v: [u32; 10],
}

/// `fe_loose`: limbs are bounded by 3.375*2^26,3.375*2^25,3.375*2^26,3.375*2^25,etc. Addition
/// and subtraction produce fe_loose from (fe, fe).
#[derive(Default)]
pub struct FeLoose {
    /// `v`: the limbs.
    pub v: [u32; 10],
}

/// `curve25519_generate_public`: the public key of `secret` (the multiple of the base point);
/// `false` for the all-zero secret and, as for any other, a zero result.
#[must_use = "false means there is no usable public key"]
pub fn curve25519_generate_public(
    pub_: &mut [u8; CURVE25519_KEY_SIZE],
    secret: &[u8; CURVE25519_KEY_SIZE],
) -> bool {
    if !timingsafe_bcmp(secret, &NULL_POINT) {
        return false;
    }
    curve25519(pub_, secret, &BASE_POINT)
}

/// `curve25519_clamp_secret`: clears the three low bits, clears bit 255 and sets bit 254.
pub fn curve25519_clamp_secret(secret: &mut [u8; CURVE25519_KEY_SIZE]) {
    secret[0] &= 248;
    secret[31] = (secret[31] & 127) | 64;
}

/// `curve25519_generate_secret`: a random clamped secret key, its bytes filled by `random`
/// (the kernel's `arc4random_buf`) and then clamped, in one function so no caller can skip the
/// clamp.
pub fn curve25519_generate_secret(
    secret: &mut [u8; CURVE25519_KEY_SIZE],
    random: impl FnOnce(&mut [u8]),
) {
    random(secret);
    curve25519_clamp_secret(secret);
}

/// The low 32 bits of `x` (what an `as u32` keeps).
fn low32(x: u64) -> u32 {
    let [a, b, c, d, ..] = x.to_le_bytes();
    u32::from_le_bytes([a, b, c, d])
}

/// `fe_frombytes_impl`: the limbs of `s`, ignoring its top bit. `s` is a peer's public key.
fn fe_frombytes_impl(h: &mut [u32; 10], s: &[u8; 32]) {
    let mut t = [0u8; 40];
    let mut pos = 0usize;

    t[..32].copy_from_slice(s);
    for (limb, bits) in h.iter_mut().zip(LIMB_BITS) {
        let mut w = [0u8; 8];
        w.copy_from_slice(&t[pos / 8..pos / 8 + 8]);
        *limb = low32((u64::from_le_bytes(w) >> (pos % 8)) & ((1u64 << bits) - 1));
        pos += usize::from(bits.to_le_bytes()[0]);
    }
}

/// `fe_frombytes`.
fn fe_frombytes(h: &mut Fe, s: &[u8; 32]) {
    fe_frombytes_impl(&mut h.v, s);
}

/// `addcarryx_u25` and `addcarryx_u26`: `a + b + c` reduced to `bits` bits, and the carry out.
/// The sum extracts `bits` bits of result and one bit of carry, so 32 bits are enough.
fn addcarryx(bits: u32, c: u32, a: u32, b: u32) -> (u32, u32) {
    let x = a.wrapping_add(b).wrapping_add(c);
    (x & ((1 << bits) - 1), (x >> bits) & 1)
}

/// `subborrow_u25` and `subborrow_u26`: `a - b - c` reduced to `bits` bits, and the borrow.
fn subborrow(bits: u32, c: u32, a: u32, b: u32) -> (u32, u32) {
    let x = a.wrapping_sub(b).wrapping_sub(c);
    (x & ((1 << bits) - 1), x >> 31)
}

/// `cmovznz32`: `z` when `t` is zero, `nz` otherwise, without a branch.
fn cmovznz32(t: u32, z: u32, nz: u32) -> u32 {
    let t = 0u32.wrapping_sub(u32::from(t != 0)); // all set if nonzero, 0 if 0
    (t & nz) | (!t & z)
}

/// `fe_freeze`: the fully reduced limbs of `in1`: subtract `p`, and add it back when that
/// borrowed.
#[inline(never)]
fn fe_freeze(out: &mut [u32; 10], in1: &[u32; 10]) {
    let mut borrow = 0u32;
    for i in 0..10 {
        (out[i], borrow) = subborrow(LIMB_BITS[i], borrow, in1[i], P_LIMBS[i]);
    }
    let x49 = cmovznz32(borrow, 0x0, 0xffffffff);
    let mut carry = 0u32;
    for i in 0..10 {
        (out[i], carry) = addcarryx(LIMB_BITS[i], carry, out[i], x49 & P_LIMBS[i]);
    }
}

/// `fe_tobytes`: `s` gets the canonical 32-byte little-endian encoding.
fn fe_tobytes(s: &mut [u8; 32], f: &Fe) {
    let mut acc = 0u64;
    let mut bits = 0u32;
    let mut idx = 0usize;
    let mut h = [0u32; 10];

    fe_freeze(&mut h, &f.v);
    for (limb, width) in h.iter().zip(LIMB_BITS) {
        acc |= u64::from(*limb) << bits;
        bits += width;
        while bits >= 8 {
            s[idx] = acc.to_le_bytes()[0];
            acc >>= 8;
            bits -= 8;
            idx += 1;
        }
    }
    // 255 bits: seven are left for the last byte.
    s[idx] = acc.to_le_bytes()[0];
    explicit_bzero_pod(&mut h);
}

/// `fe_0`: h = 0.
fn fe_0() -> Fe {
    Fe::default()
}

/// `fe_1`: h = 1.
fn fe_1() -> Fe {
    let mut h = Fe::default();
    h.v[0] = 1;
    h
}

/// `fe_add_impl`.
#[inline(never)]
fn fe_add_impl(out: &mut [u32; 10], in1: &[u32; 10], in2: &[u32; 10]) {
    for i in 0..10 {
        out[i] = in1[i].wrapping_add(in2[i]);
    }
}

/// `fe_add`: h = f + g.
fn fe_add(h: &mut FeLoose, f: &Fe, g: &Fe) {
    fe_add_impl(&mut h.v, &f.v, &g.v);
}

/// `fe_sub_impl`.
#[inline(never)]
fn fe_sub_impl(out: &mut [u32; 10], in1: &[u32; 10], in2: &[u32; 10]) {
    for i in 0..10 {
        out[i] = SUB_BIAS[i].wrapping_add(in1[i]).wrapping_sub(in2[i]);
    }
}

/// `fe_sub`: h = f - g.
fn fe_sub(h: &mut FeLoose, f: &Fe, g: &Fe) {
    fe_sub_impl(&mut h.v, &f.v, &g.v);
}

/// The ten sums of a product before their carry chain (limb `k` at weight `2^ceil(25.5 k)`):
/// the variables of the C's `fe_mul_impl`, in one place for the whole of a `curve25519`,
/// which wipes it.
#[derive(Default)]
struct Wide([u64; 10]);

/// The sums of a product that has read its operands and is not yet an element: it borrows
/// [`Wide`] alone, so [`Sums::carry`] may write over an operand, as the C's calls that alias
/// their output do.
#[must_use = "a product is an element once it is carried"]
struct Sums<'a>(&'a Wide);

impl Sums<'_> {
    /// Carries the sums into `h`.
    fn carry(self, h: &mut Fe) {
        fe_carry(&mut h.v, &self.0.0);
    }
}

/// Carries the ten sums `d` (limb `k` at weight `2^ceil(25.5 k)`) down to limbs of
/// [`LIMB_BITS`] width, the top carry going back in times 19, as `fe_mul_impl` does.
#[inline(never)]
fn fe_carry(r: &mut [u32; 10], d: &[u64; 10]) {
    let mut carry = 0u64;

    for k in 0..10 {
        let t = d[k] + carry;
        r[k] = low32(t & ((1u64 << LIMB_BITS[k]) - 1));
        carry = t >> LIMB_BITS[k];
    }
    // `carry` is the part above 2^255: it is worth 19 times itself at limb 0.
    let t = u64::from(r[0]) + 19 * carry;
    let c0 = low32(t >> 26);
    r[0] = low32(t & 0x3ffffff);
    let t1 = c0.wrapping_add(r[1]);
    r[1] = t1 & 0x1ffffff;
    r[2] = r[2].wrapping_add(t1 >> 25);
}

/// The sum of the partial products of `in1` and `in2` that land on limb `K` of `fe_mul_impl`'s
/// result: those of limb `K`, and those of limb `K + 10`, which wraps around 2^255 = 19.
///
/// One function a limb, out of line. With `K` a constant and the count of the loop too, the ten
/// steps are straight-line code, as the C's are; and with the hundred products in one function
/// the release image spilled operands and sums, of the last product the shared secret.
#[inline(never)]
fn limb_sum<const K: usize>(in1: &[u32; 10], in2: &[u32; 10]) -> u64 {
    // The products of two odd-indexed limbs are worth two: 2^ceil(25.5 i) * 2^ceil(25.5 j) is
    // 2^(25.5 (i+j) + 1).
    let product = |i: usize, j: usize| (u64::from(in1[i]) * u64::from(in2[j])) << (i & j & 1);

    let (mut low, mut high) = (0u64, 0u64);
    for i in 0..10 {
        if i <= K {
            low += product(i, K - i);
        } else {
            high += product(i, K + 10 - i);
        }
    }
    low + 19 * high
}

/// `fe_mul_impl`: the sums of the product of `in1` and `in2`.
#[inline(never)]
fn fe_mul_impl<'a>(w: &'a mut Wide, in1: &[u32; 10], in2: &[u32; 10]) -> Sums<'a> {
    w.0[0] = limb_sum::<0>(in1, in2);
    w.0[1] = limb_sum::<1>(in1, in2);
    w.0[2] = limb_sum::<2>(in1, in2);
    w.0[3] = limb_sum::<3>(in1, in2);
    w.0[4] = limb_sum::<4>(in1, in2);
    w.0[5] = limb_sum::<5>(in1, in2);
    w.0[6] = limb_sum::<6>(in1, in2);
    w.0[7] = limb_sum::<7>(in1, in2);
    w.0[8] = limb_sum::<8>(in1, in2);
    w.0[9] = limb_sum::<9>(in1, in2);
    Sums(w)
}

/// `fe_mul_ttt`: fe = fe * fe.
fn fe_mul_ttt<'a>(w: &'a mut Wide, f: &Fe, g: &Fe) -> Sums<'a> {
    fe_mul_impl(w, &f.v, &g.v)
}

/// `fe_mul_tlt`: fe = fe_loose * fe.
fn fe_mul_tlt<'a>(w: &'a mut Wide, f: &FeLoose, g: &Fe) -> Sums<'a> {
    fe_mul_impl(w, &f.v, &g.v)
}

/// `fe_mul_tll`: fe = fe_loose * fe_loose.
fn fe_mul_tll<'a>(w: &'a mut Wide, f: &FeLoose, g: &FeLoose) -> Sums<'a> {
    fe_mul_impl(w, &f.v, &g.v)
}

/// `fe_sqr_impl`: the sums of the square of `in1`.
fn fe_sqr_impl<'a>(w: &'a mut Wide, in1: &[u32; 10]) -> Sums<'a> {
    fe_mul_impl(w, in1, in1)
}

/// `fe_sq_tl`: fe = fe_loose ^ 2.
fn fe_sq_tl<'a>(w: &'a mut Wide, f: &FeLoose) -> Sums<'a> {
    fe_sqr_impl(w, &f.v)
}

/// `fe_sq_tt`: fe = fe ^ 2.
fn fe_sq_tt<'a>(w: &'a mut Wide, f: &Fe) -> Sums<'a> {
    fe_sqr_impl(w, &f.v)
}

/// `fe_loose_invert`: `z^(p-2)`, by the addition chain for 2^255 - 21.
fn fe_loose_invert(w: &mut Wide, out: &mut Fe, z: &FeLoose) {
    let mut t0 = Fe::default();
    let mut t1 = Fe::default();
    let mut t2 = Fe::default();
    let mut t3 = Fe::default();

    fe_sq_tl(w, z).carry(&mut t0);
    fe_sq_tt(w, &t0).carry(&mut t1);
    for _ in 1..2 {
        fe_sq_tt(w, &t1).carry(&mut t1);
    }
    fe_mul_tlt(w, z, &t1).carry(&mut t1);
    fe_mul_ttt(w, &t0, &t1).carry(&mut t0);
    fe_sq_tt(w, &t0).carry(&mut t2);
    fe_mul_ttt(w, &t1, &t2).carry(&mut t1);
    fe_sq_tt(w, &t1).carry(&mut t2);
    for _ in 1..5 {
        fe_sq_tt(w, &t2).carry(&mut t2);
    }
    fe_mul_ttt(w, &t2, &t1).carry(&mut t1);
    fe_sq_tt(w, &t1).carry(&mut t2);
    for _ in 1..10 {
        fe_sq_tt(w, &t2).carry(&mut t2);
    }
    fe_mul_ttt(w, &t2, &t1).carry(&mut t2);
    fe_sq_tt(w, &t2).carry(&mut t3);
    for _ in 1..20 {
        fe_sq_tt(w, &t3).carry(&mut t3);
    }
    fe_mul_ttt(w, &t3, &t2).carry(&mut t2);
    fe_sq_tt(w, &t2).carry(&mut t2);
    for _ in 1..10 {
        fe_sq_tt(w, &t2).carry(&mut t2);
    }
    fe_mul_ttt(w, &t2, &t1).carry(&mut t1);
    fe_sq_tt(w, &t1).carry(&mut t2);
    for _ in 1..50 {
        fe_sq_tt(w, &t2).carry(&mut t2);
    }
    fe_mul_ttt(w, &t2, &t1).carry(&mut t2);
    fe_sq_tt(w, &t2).carry(&mut t3);
    for _ in 1..100 {
        fe_sq_tt(w, &t3).carry(&mut t3);
    }
    fe_mul_ttt(w, &t3, &t2).carry(&mut t2);
    fe_sq_tt(w, &t2).carry(&mut t2);
    for _ in 1..50 {
        fe_sq_tt(w, &t2).carry(&mut t2);
    }
    fe_mul_ttt(w, &t2, &t1).carry(&mut t1);
    fe_sq_tt(w, &t1).carry(&mut t1);
    for _ in 1..5 {
        fe_sq_tt(w, &t1).carry(&mut t1);
    }
    fe_mul_ttt(w, &t1, &t0).carry(out);

    explicit_bzero_pod(&mut t0.v);
    explicit_bzero_pod(&mut t1.v);
    explicit_bzero_pod(&mut t2.v);
    explicit_bzero_pod(&mut t3.v);
}

/// `fe_invert`: `z` becomes its inverse.
fn fe_invert(w: &mut Wide, z: &mut Fe) {
    let mut l = FeLoose::default();

    l.v.copy_from_slice(&z.v);
    fe_loose_invert(w, z, &l);
    explicit_bzero_pod(&mut l.v);
}

/// Replace (f,g) with (g,f) if b == 1; replace (f,g) with (f,g) if b == 0.
///
/// Preconditions: b in {0,1}
#[inline(never)]
fn fe_cswap(f: &mut Fe, g: &mut Fe, b: u32) {
    let b = 0u32.wrapping_sub(b);
    for i in 0..10 {
        let mut x = f.v[i] ^ g.v[i];
        x &= b;
        f.v[i] ^= x;
        g.v[i] ^= x;
    }
}

/// `fe_mul_121666_impl`: the sums of `in1 * 121666` (`fe_mul_impl` with `in2 = (121666, 0,
/// ...)`).
#[inline(never)]
fn fe_mul_121666_impl<'a>(w: &'a mut Wide, in1: &[u32; 10]) -> Sums<'a> {
    for (d, x) in w.0.iter_mut().zip(in1) {
        *d = u64::from(*x) * 121666;
    }
    Sums(w)
}

/// `fe_mul121666`: fe = fe_loose * 121666.
fn fe_mul121666<'a>(w: &'a mut Wide, f: &FeLoose) -> Sums<'a> {
    fe_mul_121666_impl(w, &f.v)
}

/// `curve25519`: the X25519 function: `out = scalar * point`, `scalar` clamped first. `false`
/// when `out` is the all-zero point (`point` of low order).
#[must_use = "false means the shared point is the all-zero point"]
pub fn curve25519(
    out: &mut [u8; CURVE25519_KEY_SIZE],
    scalar: &[u8; CURVE25519_KEY_SIZE],
    point: &[u8; CURVE25519_KEY_SIZE],
) -> bool {
    let mut swap = 0u32;
    let mut e = [0u8; CURVE25519_KEY_SIZE];

    e.copy_from_slice(scalar);
    curve25519_clamp_secret(&mut e);

    // The C's comment: this implementation was transcribed to Coq and proven to correspond to
    // unary scalar multiplication in affine coordinates given that x1 != 0 is the x coordinate
    // of some point on the curve, and it was checked that doing a ladderstep with x1 = x3 = 0
    // gives z2' = z3' = 0, and z2 = z3 = 0 gives z2' = z3' = 0 (fiat-crypto,
    // src/Curves/Montgomery/XZ.v and XZProofs.v). preconditions: 0 <= e < 2^255 (not
    // necessarily e < order), fe_invert(0) = 0
    let mut x1 = Fe::default();
    fe_frombytes(&mut x1, point);
    let mut x2 = fe_1();
    let mut z2 = fe_0();
    let mut x3 = Fe::default();
    x3.v.copy_from_slice(&x1.v);
    let mut z3 = fe_1();
    let mut x2l = FeLoose::default();
    let mut z2l = FeLoose::default();
    let mut x3l = FeLoose::default();
    // The C declares these four in the loop.
    let mut tmp0 = Fe::default();
    let mut tmp1 = Fe::default();
    let mut tmp0l = FeLoose::default();
    let mut tmp1l = FeLoose::default();
    let w = &mut Wide::default();

    for pos in (0..=254usize).rev() {
        // loop invariant as of right before the test, for the case where x1 != 0:
        //   pos >= -1; if z2 = 0 then x2 is nonzero; if z3 = 0 then x3 is nonzero
        //   let r := e >> (pos+1) in the following equalities of projective points:
        //   to_xz (r*P)     === if swap then (x3, z3) else (x2, z2)
        //   to_xz ((r+1)*P) === if swap then (x2, z2) else (x3, z3)
        //   x1 is the nonzero x coordinate of the nonzero point (r*P-(r+1)*P)
        let b = 1 & u32::from(e[pos / 8] >> (pos & 7));
        swap ^= b;
        fe_cswap(&mut x2, &mut x3, swap);
        fe_cswap(&mut z2, &mut z3, swap);
        swap = b;
        // ladderstep formula
        fe_sub(&mut tmp0l, &x3, &z3);
        fe_sub(&mut tmp1l, &x2, &z2);
        fe_add(&mut x2l, &x2, &z2);
        fe_add(&mut z2l, &x3, &z3);
        fe_mul_tll(w, &tmp0l, &x2l).carry(&mut z3);
        fe_mul_tll(w, &z2l, &tmp1l).carry(&mut z2);
        fe_sq_tl(w, &tmp1l).carry(&mut tmp0);
        fe_sq_tl(w, &x2l).carry(&mut tmp1);
        fe_add(&mut x3l, &z3, &z2);
        fe_sub(&mut z2l, &z3, &z2);
        fe_mul_ttt(w, &tmp1, &tmp0).carry(&mut x2);
        fe_sub(&mut tmp1l, &tmp1, &tmp0);
        fe_sq_tl(w, &z2l).carry(&mut z2);
        fe_mul121666(w, &tmp1l).carry(&mut z3);
        fe_sq_tl(w, &x3l).carry(&mut x3);
        fe_add(&mut tmp0l, &tmp0, &z3);
        fe_mul_ttt(w, &x1, &z2).carry(&mut z3);
        fe_mul_tll(w, &tmp1l, &tmp0l).carry(&mut z2);
    }
    // here pos=-1, so r=e, so to_xz (e*P) === if swap then (x3, z3) else (x2, z2)
    fe_cswap(&mut x2, &mut x3, swap);
    fe_cswap(&mut z2, &mut z3, swap);

    fe_invert(w, &mut z2);
    fe_mul_ttt(w, &x2, &z2).carry(&mut x2);
    fe_tobytes(out, &x2);

    explicit_bzero_pod(&mut x1.v);
    explicit_bzero_pod(&mut x2.v);
    explicit_bzero_pod(&mut z2.v);
    explicit_bzero_pod(&mut x3.v);
    explicit_bzero_pod(&mut z3.v);
    explicit_bzero_pod(&mut x2l.v);
    explicit_bzero_pod(&mut z2l.v);
    explicit_bzero_pod(&mut x3l.v);
    explicit_bzero_pod(&mut tmp0.v);
    explicit_bzero_pod(&mut tmp1.v);
    explicit_bzero_pod(&mut tmp0l.v);
    explicit_bzero_pod(&mut tmp1l.v);
    explicit_bzero_pod(&mut w.0);
    explicit_bzero(&mut e);
    timingsafe_bcmp(out, &NULL_POINT)
}
/* </CODE> */

/* <TESTS> */
#[cfg(test)]
mod tests {
    // Known-answer tests for X25519: RFC 7748 section 5.2 (two vectors and the iterated test, 1
    // and 1000 iterations; the million-iteration one is left out for its running time) and
    // section 6.1 (the Diffie-Hellman example), plus the properties of the field code.

    use super::*;
    use crate::base::testutil::{hex, hexn};

    /// `fe_frombytes`.
    fn frombytes(s: &[u8; 32]) -> Fe {
        let mut h = Fe::default();
        fe_frombytes(&mut h, s);
        h
    }

    /// `fe_tobytes` over whatever the place held.
    fn tobytes(f: &Fe) -> [u8; 32] {
        let mut s = [0xa5u8; 32];
        fe_tobytes(&mut s, f);
        s
    }

    fn x25519(scalar: &[u8; 32], point: &[u8; 32]) -> [u8; 32] {
        let mut out = [0u8; 32];
        assert!(curve25519(&mut out, scalar, point));
        out
    }

    #[test]
    fn rfc7748_5_2_vectors() {
        let out = x25519(
            &hexn("a546e36bf0527c9d3b16154b82465edd62144c0ac1fc5a18506a2244ba449ac4"),
            &hexn("e6db6867583030db3594c1a424b15f7c726624ec26b3353b10a903a6d0ab1c4c"),
        );
        assert_eq!(
            out.to_vec(),
            hex("c3da55379de9c6908e94ea4df28d084f32eccf03491c71f754b4075577a28552")
        );
        let out = x25519(
            &hexn("4b66e9d4d1b4673c5ad22691957d6af5c11b6421e0ea01d42ca4169e7918ba0d"),
            &hexn("e5210f12786811d3f4b7959d0538ae2c31dbe7106fc03c3efc4cd549c715a493"),
        );
        assert_eq!(
            out.to_vec(),
            hex("95cbde9476e8907d7aade45cb4b873f88b595a68799fa152e6f8f7647aac7957")
        );
    }

    /// The iterated test: `k = u = 9`, then `(k, u) = (X25519(k, u), k)` the given number of times.
    fn iterate(times: usize) -> [u8; 32] {
        let mut k = [0u8; 32];
        k[0] = 9;
        let mut u = k;
        for _ in 0..times {
            let next = x25519(&k, &u);
            u = k;
            k = next;
        }
        k
    }

    #[test]
    fn rfc7748_5_2_iterated_1() {
        assert_eq!(
            iterate(1).to_vec(),
            hex("422c8e7a6227d7bca1350b3e2bb7279f7897b87bb6854b783c60e80311ae3079")
        );
    }

    #[test]
    fn rfc7748_5_2_iterated_1000() {
        assert_eq!(
            iterate(1000).to_vec(),
            hex("684cf59ba83309552800ef566f2f4d3c1c3887c49360e3875f2eb94d99532c51")
        );
    }

    #[test]
    fn rfc7748_6_1_diffie_hellman() {
        let alice_priv: [u8; 32] =
            hexn("77076d0a7318a57d3c16c17251b26645df4c2f87ebc0992ab177fba51db92c2a");
        let bob_priv: [u8; 32] =
            hexn("5dab087e624a8a4b79e17f8b83800ee66f3bb1292618b6fd1c2f8b27ff88e0eb");

        let mut alice_pub = [0u8; 32];
        let mut bob_pub = [0u8; 32];
        assert!(curve25519_generate_public(&mut alice_pub, &alice_priv));
        assert!(curve25519_generate_public(&mut bob_pub, &bob_priv));
        assert_eq!(
            alice_pub.to_vec(),
            hex("8520f0098930a754748b7ddcb43ef75a0dbf3a0d26381af4eba4a98eaa9b4e6a")
        );
        assert_eq!(
            bob_pub.to_vec(),
            hex("de9edb7d7b7dc1b4d35b61c2ece435373f8343c85b78674dadfc7e146f882b4f")
        );

        let shared_a = x25519(&alice_priv, &bob_pub);
        let shared_b = x25519(&bob_priv, &alice_pub);
        assert_eq!(shared_a, shared_b);
        assert_eq!(
            shared_a.to_vec(),
            hex("4a5d9d5ba4ce2de1728e3bf480350f25e07e21c947d19e3376f09b3c1e161742")
        );
    }

    #[test]
    fn low_order_points_give_the_zero_result() {
        let scalar: [u8; 32] =
            hexn("77076d0a7318a57d3c16c17251b26645df4c2f87ebc0992ab177fba51db92c2a");
        let mut out = [0xaa; 32];
        // u = 0 (order 1) and u = 1 (order 4)
        assert!(!curve25519(&mut out, &scalar, &[0; 32]));
        assert_eq!(out, [0; 32]);
        let mut one = [0u8; 32];
        one[0] = 1;
        assert!(!curve25519(&mut out, &scalar, &one));
        assert_eq!(out, [0; 32]);
        // The all-zero secret has no public key.
        assert!(!curve25519_generate_public(&mut out, &[0; 32]));
    }

    #[test]
    fn the_scalar_is_clamped_and_the_top_bit_of_u_ignored() {
        let scalar: [u8; 32] =
            hexn("a546e36bf0527c9d3b16154b82465edd62144c0ac1fc5a18506a2244ba449ac4");
        let point: [u8; 32] =
            hexn("e6db6867583030db3594c1a424b15f7c726624ec26b3353b10a903a6d0ab1c4c");
        let want = x25519(&scalar, &point);

        // The low three bits and the top two do not matter: they are overwritten.
        let mut other = scalar;
        other[0] ^= 7;
        other[31] ^= 0xc0;
        assert_eq!(x25519(&other, &point), want);
        // Bit 255 of the point is ignored.
        let mut high = point;
        high[31] ^= 0x80;
        assert_eq!(x25519(&scalar, &high), want);

        let mut s = [0xffu8; 32];
        curve25519_clamp_secret(&mut s);
        assert_eq!((s[0], s[31]), (248, 127));
        let mut s = [0u8; 32];
        curve25519_clamp_secret(&mut s);
        assert_eq!((s[0], s[31]), (0, 64));
    }

    #[test]
    fn field_encoding_round_trips_and_freezes() {
        // p - 1 and p + 1 (as unreduced 255-bit patterns) come back as p - 1 and 1: bit 255 is
        // dropped on the way in, and the encoding is the reduced one.
        let mut pm1 = [0xffu8; 32];
        pm1[0] = 0xec;
        pm1[31] = 0x7f;
        assert_eq!(tobytes(&frombytes(&pm1)), pm1);

        let mut p = pm1;
        p[0] = 0xed; // p itself is 0
        assert_eq!(tobytes(&frombytes(&p)), [0; 32]);

        let mut pp1 = pm1;
        pp1[0] = 0xee; // p + 1 is 1
        let mut one = [0u8; 32];
        one[0] = 1;
        assert_eq!(tobytes(&frombytes(&pp1)), one);
    }

    #[test]
    fn field_inverse() {
        let w = &mut Wide::default();
        let x = frombytes(&hexn(
            "e6db6867583030db3594c1a424b15f7c726624ec26b3353b10a903a6d0ab1c4c",
        ));
        let mut inv = Fe { v: x.v };
        fe_invert(w, &mut inv);
        let mut prod = Fe::default();
        fe_mul_ttt(w, &x, &inv).carry(&mut prod);
        let mut one = [0u8; 32];
        one[0] = 1;
        assert_eq!(tobytes(&prod), one);
        // fe_invert(0) = 0, which the ladder relies on.
        let mut zero = fe_0();
        fe_invert(w, &mut zero);
        assert_eq!(tobytes(&zero), [0; 32]);
    }

    #[test]
    fn mul121666_matches_the_general_product() {
        let w = &mut Wide::default();
        let x = frombytes(&hexn(
            "a546e36bf0527c9d3b16154b82465edd62144c0ac1fc5a18506a2244ba449ac4",
        ));
        let loose = FeLoose { v: x.v };
        let mut c = Fe::default();
        c.v[0] = 121666;
        let (mut short, mut general) = (Fe::default(), Fe::default());
        fe_mul121666(w, &loose).carry(&mut short);
        fe_mul_ttt(w, &x, &c).carry(&mut general);
        assert_eq!(short.v, general.v);
    }

    #[test]
    fn a_product_may_be_carried_over_an_operand() {
        // The sums are the schoolbook ones whatever `Wide` held, and the C's aliased calls
        // (`fe_mul_ttt(&t0, &t0, &t1)`, `fe_sq_tt(&t1, &t1)`) give the same limbs.
        let mut st = 0x9e37_79b9_7f4a_7c15u64;
        let w = &mut Wide([u64::MAX; 10]);
        for _ in 0..200 {
            let limbs = |st: &mut u64| {
                // Up to the loose bound, 3.375 * 2^26 and 2^25.
                core::array::from_fn(|i| (next(st) % (27 << (LIMB_BITS[i] - 3))) as u32)
            };
            let (mut f, mut g) = (Fe { v: limbs(&mut st) }, Fe { v: limbs(&mut st) });

            let mut c = [0u64; 19];
            for i in 0..10 {
                for j in 0..10 {
                    let t = u64::from(f.v[i]) * u64::from(g.v[j]);
                    c[i + j] += if i % 2 == 1 && j % 2 == 1 { 2 * t } else { t };
                }
            }
            let want: [u64; 10] =
                core::array::from_fn(|k| c[k] + 19 * c.get(k + 10).copied().unwrap_or(0));
            let mut h = Fe::default();
            fe_mul_ttt(w, &f, &g).carry(&mut h);
            assert_eq!(w.0, want);

            let mut sq = Fe::default();
            fe_sq_tt(w, &g).carry(&mut sq);
            fe_mul_ttt(w, &f, &g).carry(&mut f);
            fe_sq_tt(w, &g).carry(&mut g);
            assert_eq!((f.v, g.v), (h.v, sq.v));
        }
    }

    /// xorshift64: the property tests' generator.
    fn next(state: &mut u64) -> u64 {
        *state ^= *state << 13;
        *state ^= *state >> 7;
        *state ^= *state << 17;
        *state
    }

    #[test]
    fn random_diffie_hellman_agrees_and_carries_are_exact() {
        // Two random secrets agree on the shared point (scalar multiplication commutes), and
        // the reworked carry helpers match their definitions on random limbs.
        let mut st = 0x2545_f491_4f6c_dd1du64;
        for _ in 0..20 {
            let mut a = [0u8; 32];
            let mut b = [0u8; 32];
            a.iter_mut().for_each(|x| *x = next(&mut st) as u8);
            b.iter_mut().for_each(|x| *x = next(&mut st) as u8);
            let (mut pa, mut pb) = ([0u8; 32], [0u8; 32]);
            assert!(curve25519_generate_public(&mut pa, &a));
            assert!(curve25519_generate_public(&mut pb, &b));
            let (mut sa, mut sb) = ([0u8; 32], [0u8; 32]);
            assert!(curve25519(&mut sa, &a, &pb));
            assert!(curve25519(&mut sb, &b, &pa));
            assert_eq!(sa, sb);
        }
        for _ in 0..1000 {
            let r = next(&mut st);
            let (x, y, c) = (
                r as u32 & 0x7ffffff,
                (r >> 32) as u32 & 0x7ffffff,
                (r >> 63) as u32,
            );
            for bits in [25u32, 26] {
                let sum = u64::from(x) + u64::from(y) + u64::from(c);
                assert_eq!(
                    addcarryx(bits, c, x, y),
                    ((sum as u32) & ((1 << bits) - 1), ((sum >> bits) & 1) as u32)
                );
                let d = x.wrapping_sub(y).wrapping_sub(c);
                assert_eq!(subborrow(bits, c, x, y), (d & ((1 << bits) - 1), d >> 31));
            }
            assert_eq!(low32(r), r as u32);
        }
    }

    #[test]
    fn generate_secret_fills_through_the_generator_then_clamps() {
        // N8.1: the caller's generator fills the bytes once, and the clamp follows.
        let mut secret = [0u8; CURVE25519_KEY_SIZE];
        let mut calls = 0;
        curve25519_generate_secret(&mut secret, |b| {
            calls += 1;
            assert_eq!(b.len(), CURVE25519_KEY_SIZE);
            b.fill(0xff);
        });
        assert_eq!(calls, 1);
        let mut want = [0xffu8; CURVE25519_KEY_SIZE];
        want[0] = 0xf8;
        want[31] = 0x7f;
        assert_eq!(secret, want);
    }
}
/* </TESTS> */
