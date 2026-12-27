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
/* </LICENSES> */

/* <CODE> */
//! What the generated files of `crate::check` are written with (N9.0.6): the assertions that
//! hold this crate's constants and types to the C headers' values and layouts, evaluated in
//! every build. `cargo xtask abi-headers` writes the numbers; `crate::base::cabi` is the
//! binding of the names.
//!
//! The headers' numbers are compared as `i128`, which holds every value of every C integer type
//! with its sign: `-1` and `~0UL` differ. Each constant and each type is an item of its own, so
//! one build reports every difference, not the first alone.

use core::sync::atomic::{
    AtomicI8, AtomicI16, AtomicI32, AtomicI64, AtomicU8, AtomicU16, AtomicU32, AtomicU64,
};

/// Holds constants to their headers: `NAME = value;`.
macro_rules! c_value {
    ($($n:path = $v:literal;)*) => {
        $(const _: () = assert!(
            $n as i128 == $v,
            concat!("the C header has ", stringify!($n), " = ", stringify!($v))
        );)*
    };
}

/// Holds the members of a structure constant to the C initializer's: `NAME.member => value;`.
#[allow(unused_macros, reason = "a set of headers may have nothing for it")]
macro_rules! c_member {
    ($($e:expr => $v:literal;)*) => {
        $(const _: () = assert!(
            $e as i128 == $v,
            concat!("the C header has ", stringify!($e), " = ", stringify!($v))
        );)*
    };
}

/// Holds a constant whose type is of the other sign than the C's to the header's bits:
/// `NAME = value;`. The value fits the constant's width, has its bits, and is not the same
/// number (that would be a plain `c_value`).
#[allow(unused_macros, reason = "a set of headers may have nothing for it")]
macro_rules! c_same_bits {
    ($($n:path = $v:literal;)*) => {
        $(const _: () = assert!(
            $n as i128 != $v
                && ($v as i128) >> (8 * size_of_val(&$n)) == 0
                && $n == ($v as i128) as _,
            concat!("the C header has ", stringify!($n), " = ", stringify!($v))
        );)*
    };
}

/// Holds byte strings to their headers: `NAME => b"text";`, the C's bytes without its NUL.
macro_rules! c_string {
    ($($n:expr => $v:literal;)*) => {
        $(const _: () = assert!(
            $crate::check::assert::same_text($n, $v),
            concat!("the C header has ", stringify!($n), " = ", stringify!($v))
        );)*
    };
}

/// Holds integer types to the sign of their C typedefs: `Type: signed;`, `unsigned`, or `char`
/// for a plain `char` the machine has signed: a byte, of either sign.
#[allow(unused_macros, reason = "a set of headers may have nothing for it")]
macro_rules! c_sign {
    ($($t:ident: $sign:ident;)*) => {
        $(const _: () = assert!(
            c_sign!(@ $sign $t),
            concat!("the C typedef of ", stringify!($t), " is ", stringify!($sign))
        );)*
    };
    (@ signed $t:ident) => { $t::MIN != 0 };
    (@ unsigned $t:ident) => { $t::MIN == 0 };
    (@ char $t:ident) => { $t::BITS == 8 };
}

/// Keeps a deliberate difference honest: `NAME: not value;`, or `align Type: not
/// value;`.
#[allow(unused_macros, reason = "a set of headers may have nothing for it")]
macro_rules! c_differs {
    () => {};
    (size $t:ident: not $v:literal; $($rest:tt)*) => {
        const _: () = assert!(
            size_of::<$t>() != $v,
            concat!(stringify!($t), " has the C's size: its `differs size` row is stale")
        );
        c_differs! { $($rest)* }
    };
    (sign $t:ident: not signed; $($rest:tt)*) => {
        const _: () = assert!(
            $t::MIN == 0,
            concat!(stringify!($t), " has the C's sign: its `differs sign` row is stale")
        );
        c_differs! { $($rest)* }
    };
    (sign $t:ident: not unsigned; $($rest:tt)*) => {
        const _: () = assert!(
            $t::MIN != 0,
            concat!(stringify!($t), " has the C's sign: its `differs sign` row is stale")
        );
        c_differs! { $($rest)* }
    };
    (align $t:ident: not $v:literal; $($rest:tt)*) => {
        const _: () = assert!(
            align_of::<$t>() != $v,
            concat!(stringify!($t), " has the C's alignment: its `differs align` row is stale")
        );
        c_differs! { $($rest)* }
    };
    ($n:path: not $v:literal; $($rest:tt)*) => {
        const _: () = assert!(
            $n as i128 != $v,
            concat!(stringify!($n), " has the C header's value: its `differs` row is stale")
        );
        c_differs! { $($rest)* }
    };
}

/// Holds a type to its C declaration: `Type: size, alignment { field: offset, size; }`; the
/// alignment is `_` where a `differs align` row says so.
macro_rules! c_layout {
    ($t:ident: $size:tt, $align:tt { $($f:ident: $off:literal, $fsize:literal;)* }) => {
        const _: () = {
            c_layout!(@size $t $size);
            c_layout!(@align $t $align);
            $(
                assert!(
                    ::core::mem::offset_of!($t, $f) == $off,
                    concat!(
                        "the C member of ", stringify!($t), ".", stringify!($f),
                        " is at offset ", stringify!($off)
                    )
                );
                assert!(
                    $crate::check::assert::field_size(|v: &$t| &raw const v.$f) == $fsize,
                    concat!(
                        "the C member of ", stringify!($t), ".", stringify!($f),
                        " has size ", stringify!($fsize)
                    )
                );
            )*
        };
    };
    (@size $t:ident _) => {};
    (@size $t:ident $size:literal) => {
        assert!(
            size_of::<$t>() == $size,
            concat!("the C type of ", stringify!($t), " has size ", stringify!($size))
        );
    };
    (@align $t:ident _) => {};
    (@align $t:ident $align:literal) => {
        assert!(
            align_of::<$t>() == $align,
            concat!("the C type of ", stringify!($t), " has alignment ", stringify!($align))
        );
    };
}

/// Whether an integer is signed, of a field or of what it points to or is an array of; and
/// whether the field is a pointer.
pub(super) trait Sign {
    const SIGNED: bool;
    const POINTER: bool = false;
}

macro_rules! sign_is {
    ($signed:literal: $($t:ty),*) => {
        $(impl Sign for $t {
            const SIGNED: bool = $signed;
        })*
    };
}
sign_is!(true: i8, i16, i32, i64, i128, isize, AtomicI8, AtomicI16, AtomicI32, AtomicI64);
sign_is!(false: u8, u16, u32, u64, u128, usize, AtomicU8, AtomicU16, AtomicU32, AtomicU64);

impl<T: Sign, const N: usize> Sign for [T; N] {
    const SIGNED: bool = T::SIGNED;
    const POINTER: bool = T::POINTER;
}

impl<T: Sign> Sign for *const T {
    const SIGNED: bool = T::SIGNED;
    const POINTER: bool = true;
}

impl<T: Sign> Sign for *mut T {
    const SIGNED: bool = T::SIGNED;
    const POINTER: bool = true;
}

/// Whether the field `f` projects to is a pointer, and its sign.
#[allow(dead_code, reason = "a set of headers may have no integer member")]
pub(super) const fn field_sign<T, F: Sign>(_f: fn(&T) -> *const F) -> (bool, bool) {
    (F::POINTER, F::SIGNED)
}

/// Holds an integer member to the C member's sign: `Type.field: signed;`, `unsigned`, or
/// `pointer signed` and `pointer unsigned` for a pointer to an integer, which ours holds as a
/// pointer of that sign or as an address in an unsigned integer. `char` and `pointer char` are a
/// plain `char` where the machine has it signed: one type of ours is both machines' byte, so it
/// is held to be an integer (its size is `c_layout`'s) or a pointer to one, of either sign. `not`
/// before it: a `differs
/// sign Type.field` row, asserted to differ still.
#[allow(unused_macros, reason = "a set of headers may have nothing for it")]
macro_rules! c_field_sign {
    () => {};
    ($t:ident . $f:ident : not $($kind:ident)+; $($rest:tt)*) => {
        const _: () = assert!(
            !c_field_sign!(@ $t $f $($kind)+),
            concat!(
                stringify!($t), ".", stringify!($f),
                " has the C's sign: its `differs sign` row is stale"
            )
        );
        c_field_sign! { $($rest)* }
    };
    ($t:ident . $f:ident : $($kind:ident)+; $($rest:tt)*) => {
        const _: () = assert!(
            c_field_sign!(@ $t $f $($kind)+),
            concat!(
                "the C member of ", stringify!($t), ".", stringify!($f), " is ",
                stringify!($($kind)+)
            )
        );
        c_field_sign! { $($rest)* }
    };
    (@ $t:ident $f:ident signed) => {
        matches!(c_field_sign!(@of $t $f), (false, true))
    };
    (@ $t:ident $f:ident unsigned) => {
        matches!(c_field_sign!(@of $t $f), (false, false))
    };
    (@ $t:ident $f:ident pointer signed) => {
        matches!(c_field_sign!(@of $t $f), (true, true) | (false, false))
    };
    (@ $t:ident $f:ident pointer unsigned) => {
        matches!(c_field_sign!(@of $t $f), (_, false))
    };
    (@ $t:ident $f:ident char) => {
        matches!(c_field_sign!(@of $t $f), (false, _))
    };
    (@ $t:ident $f:ident pointer char) => {
        matches!(c_field_sign!(@of $t $f), (true, _) | (false, false))
    };
    (@of $t:ident $f:ident) => {
        $crate::check::assert::field_sign(|v: &$t| &raw const v.$f)
    };
}

/// Holds the element of a flexible array member, ours `[T; 0]`, to the C's size:
/// `Type.field = size;`.
#[allow(unused_macros, reason = "a set of headers may have nothing for it")]
macro_rules! c_element {
    ($($t:ident . $f:ident = $n:literal;)*) => {
        $(const _: () = assert!(
            $crate::check::assert::element_size(|v: &$t| &raw const v.$f) == $n,
            concat!(
                "the C element of ", stringify!($t), ".", stringify!($f), " has size ",
                stringify!($n)
            )
        );)*
    };
}

/// The size of one element of the array `f` projects to.
#[allow(
    dead_code,
    reason = "a set of headers may have no flexible array member"
)]
pub(super) const fn element_size<T, E, const N: usize>(_f: fn(&T) -> *const [E; N]) -> usize {
    size_of::<E>()
}

/// The size of the field `f` projects to. Only its type is read: a raw pointer to a member of a
/// packed structure is fine, and nothing is ever called.
pub(super) const fn field_size<T, F>(_f: fn(&T) -> *const F) -> usize {
    size_of::<F>()
}

/// Whether `rust` is the C string `c` (given without its NUL), with or without the NUL.
pub(super) const fn same_text(rust: &[u8], c: &[u8]) -> bool {
    let nul = rust.len() == c.len() + 1 && rust[c.len()] == 0;
    if rust.len() != c.len() && !nul {
        return false;
    }
    let mut i = 0;
    while i < c.len() {
        if rust[i] != c[i] {
            return false;
        }
        i += 1;
    }
    true
}
/* </CODE> */

/* <TESTS> */
#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_c_string_is_the_same_with_or_without_its_nul() {
        for (rust, c, same) in [
            (&b"all"[..], &b"all"[..], true),
            (b"all\0", b"all", true),
            (b"all\0\0", b"all", false),
            (b"alls", b"all", false),
            (b"al", b"all", false),
            (b"alL", b"all", false),
            (b"", b"", true),
            (b"\0", b"", true),
        ] {
            assert_eq!(same_text(rust, c), same, "{rust:?} {c:?}");
        }
    }

    #[test]
    fn the_size_of_a_field_is_its_types_even_in_a_packed_structure() {
        #[repr(C, packed)]
        struct Packed {
            a: u8,
            b: [u32; 3],
        }
        assert_eq!(field_size(|v: &Packed| &raw const v.a), 1);
        assert_eq!(field_size(|v: &Packed| &raw const v.b), 12);
    }
}
/* </TESTS> */
