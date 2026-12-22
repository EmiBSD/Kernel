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
//! Host test helpers for `sys/crypto`: the known-answer vectors are written as hex strings,
//! and the reference-backed tests read the constant tables of the C files.
//!
//! N8.1: the one copy (the kernel's and `bsd`'s byte-identical copies merged here). The
//! crate's own tests reach it as `crate::base::testutil`; `kernel`'s and `bsd`'s through the
//! feature `testutil` of their `[dev-dependencies]`, so the helpers are `pub` and
//! `assert_not_copy!` is exported (`::crypto::assert_not_copy!`, also named here).
//! `openbsd_src` is the reference tree for `c_table` and the `#[ignore]` tests (it was the
//! crates' `reftest::openbsd_src`).

extern crate std;

use std::vec::Vec;

/// The bytes of a hex string; spaces and line breaks are ignored.
pub fn hex(s: &str) -> Vec<u8> {
    let digits: Vec<u8> = s
        .bytes()
        .filter(|b| !b.is_ascii_whitespace())
        .map(|b| match b {
            b'0'..=b'9' => b - b'0',
            b'a'..=b'f' => b - b'a' + 10,
            b'A'..=b'F' => b - b'A' + 10,
            _ => panic!("not a hex digit: {}", b as char),
        })
        .collect();
    assert!(digits.len().is_multiple_of(2), "odd number of hex digits");
    digits.chunks(2).map(|p| p[0] << 4 | p[1]).collect()
}

/// The bytes of a hex string as a fixed-size array.
pub fn hexn<const N: usize>(s: &str) -> [u8; N] {
    let v = hex(s);
    let mut a = [0u8; N];
    a.copy_from_slice(&v);
    a
}

/// A xorshift64* generator for the property tests: deterministic from its seed, so a failure
/// reproduces, and no crate dependency.
pub struct XorShift(u64);

impl XorShift {
    /// A generator started at `seed` (a zero state would stay zero, so the low bit is set).
    pub fn new(seed: u64) -> Self {
        Self(seed | 1)
    }

    /// The next 64 random bits.
    pub fn next_u64(&mut self) -> u64 {
        let mut x = self.0;
        x ^= x >> 12;
        x ^= x << 25;
        x ^= x >> 27;
        self.0 = x;
        x.wrapping_mul(0x2545_f491_4f6c_dd1d)
    }

    /// A value in `0..n`; `n` is not zero.
    pub fn below(&mut self, n: usize) -> usize {
        (self.next_u64() % n as u64) as usize
    }

    /// `n` random bytes.
    pub fn bytes(&mut self, n: usize) -> Vec<u8> {
        (0..n).map(|_| self.next_u64() as u8).collect()
    }

    /// `msg` cut at random points into consecutive pieces, some of them empty; their
    /// concatenation is `msg`.
    pub fn split<'a>(&mut self, msg: &'a [u8]) -> Vec<&'a [u8]> {
        let mut pieces = Vec::new();
        let mut rest = msg;
        while !rest.is_empty() {
            let n = self.below(rest.len().min(150) + 1);
            let (piece, tail) = rest.split_at(n);
            pieces.push(piece);
            rest = tail;
        }
        pieces
    }
}

/// `$OPENBSD_SRC`, set by `just test-ref`. A relative path is taken from the workspace root,
/// not from the package directory `cargo test` runs in.
pub fn openbsd_src() -> std::path::PathBuf {
    let dir = match std::env::var_os("OPENBSD_SRC") {
        Some(dir) => std::path::PathBuf::from(dir),
        None => panic!("OPENBSD_SRC is not set; run `just test-ref`"),
    };
    if dir.is_absolute() {
        dir
    } else {
        std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
            .join("../../..")
            .join(dir)
    }
}

/// The initialiser of the table `name` of the C file `rel` (below `$OPENBSD_SRC`): what is
/// between the `{` that follows `name[` and the closing `};`, comments dropped.
fn c_initialiser(rel: &str, name: &str) -> std::string::String {
    let path = openbsd_src().join(rel);
    let text = std::fs::read_to_string(&path).unwrap_or_else(|e| panic!("{}: {e}", path.display()));

    // Drop the comments.
    let mut clean = std::string::String::new();
    let mut rest = text.as_str();
    while let Some(i) = rest.find("/*") {
        clean.push_str(&rest[..i]);
        match rest[i..].find("*/") {
            Some(j) => rest = &rest[i + j + 2..],
            None => rest = "",
        }
    }
    clean.push_str(rest);

    let start = clean
        .find(&std::format!("{name}["))
        .unwrap_or_else(|| panic!("{name}: not in {rel}"));
    let open = start + clean[start..].find('{').expect("no table body");
    let close = open + clean[open..].find("};").expect("no end of table");
    clean[open + 1..close].into()
}

/// The integers of the table `name` of the C file `rel` ([`c_initialiser`]), in order. For the
/// reference-backed tests (`just test-ref`).
pub fn c_table(rel: &str, name: &str) -> Vec<u64> {
    c_initialiser(rel, name)
        .split(|c: char| !c.is_ascii_alphanumeric())
        .filter(|t| !t.is_empty())
        .map(|t| {
            let t = t.trim_end_matches(['U', 'L', 'u', 'l']);
            match t.strip_prefix("0x") {
                Some(h) => u64::from_str_radix(h, 16),
                None => t.parse(),
            }
            .unwrap_or_else(|_| panic!("{name}: cannot parse `{t}`"))
        })
        .collect()
}

/// The `char *` fields of the table `name` of the C file `rel` ([`c_initialiser`]), in order:
/// each a run of adjacent string literals, joined, or `None` for a `NULL`. No literal of the
/// tables read this way holds a comma, a brace or an escape.
pub fn c_strings(rel: &str, name: &str) -> Vec<Option<std::string::String>> {
    c_initialiser(rel, name)
        .split([',', '{', '}'])
        .map(str::trim)
        .filter(|f| !f.is_empty())
        .map(|f| (f != "NULL").then(|| f.split('"').skip(1).step_by(2).collect()))
        .collect()
}

/// Fails to compile when one of the types is `Copy`: a hash or keyed context wipes itself when
/// dropped, and a `Copy` derive would let a by-value pass leave a copy nobody wipes
/// (`docs/IDIOMS.md`, "a hash context"). Stable Rust has no negative bound, so the check is an
/// ambiguous impl: every type implements `AmbiguousIfCopy<()>`, a `Copy` type also
/// `AmbiguousIfCopy<IsCopy>`, and naming the trait's item with its parameter left to inference
/// compiles only when exactly one of the two applies.
#[macro_export]
macro_rules! assert_not_copy {
    ($($t:ty),+ $(,)?) => {{
        trait AmbiguousIfCopy<A> {
            fn some_item() {}
        }
        impl<T: ?Sized> AmbiguousIfCopy<()> for T {}
        enum IsCopy {}
        impl<T: ?Sized + Copy> AmbiguousIfCopy<IsCopy> for T {}
        $(let _ = <$t as AmbiguousIfCopy<_>>::some_item;)+
    }};
}
pub use crate::assert_not_copy;
/* </CODE> */
