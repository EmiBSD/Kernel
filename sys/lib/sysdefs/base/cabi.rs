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
//! `c_abi!`: the C name of what a module of this crate defines, and the macros that hold each
//! definition to its header (N9.0.6).
//!
//! Every fact of the ABI has two texts: the C header, which userland compiles, and the module
//! here, which the kernel compiles. A module's one `c_abi!` block says which C name each of its
//! public items has; `cargo xtask abi-headers` (`tools/xtask/src/abiheaders.rs`) reads the
//! blocks, asks a C compiler for the headers' values and layouts, and writes them as the
//! assertions of `crate::check`, which every build of this crate evaluates. The block itself
//! expands to compile-time checks that the names it uses exist, and to nothing else.
//!
//! ## The block
//! What has a default is not written:
//! - the module's headers are its `//! Upstream: sys/...h` lines, included in that order;
//! - a public `const` is the C name of the same spelling;
//! - a public field is the C member of the same name (`type_` is `type`: a Rust keyword with
//!   `_` behind it); a field named `_pad`, `_pad0`, ... is a hole, where the C must have
//!   no member (one of that name is bound by naming the field: `{ _pad }`);
//! - an `enum`'s variant is the C enumerator of the same spelling, or of its snake case
//!   (`AhsHdrops` is `ahs_hdrops`).
//!
//! A type always needs its row. The rows, each ended by `;`:
//!
//! | Row | Meaning |
//! |---|---|
//! | `after "sys/types.h", ...` | included before the module's headers |
//! | `amd64 after "sys/stdint.h"` | `after`, in that machine's run alone (`arm64 after` too) |
//! | `libc` | the headers are libc's own (`#error` without `_LIBC`): ask as libc does |
//! | `defines "DKTYPENAMES"` | defined before the headers: they show some names only then |
//! | `through "netinet6/in6.h"` | that header of the module's refuses a direct include: `after` names the one that brings it |
//! | `struct ifreq = Ifreq` | size, alignment, and every member's offset and size |
//! | `struct pf_rule.divert = PfRuleDivert` | the same, for the anonymous type of a member |
//! | `struct audio_mixer_set.member[] = AudioMixerSetMember` | the same, for the elements of a member that is an array |
//! | `union pf_addr = PfAddr`, `typedef sigset_t = Sigset` | the same; an integer `type` has its sign checked too |
//! | `enum ahstat_counters = AhstatCounters` | the value of each enumerator, and the size; of a Rust `type`, the size and the sign |
//! | `enum _ = Errno` | the enumerators alone, of an unnamed `enum` or of macros |
//! | `... { a = "u.b", c: bits "x y", d: rust "reason" }` | after the type: `a` is the member `u.b`; `c` holds the bit-fields `x` and `y`; `d` is no member of the C's |
//! | `... { e: flex "m" }` | `m` is the C's flexible array member: `e` is `[T; 0]`, at its offset, `T` of its element's size |
//! | `const _FP_CLASS_BITS = FP_CLASS_BITS` | the C name of a constant that is spelled otherwise here |
//! | `kernel A, B`, `kernel const ...`, `kernel struct ...`, `kernel unchecked ...` | the header has it under `_KERNEL` |
//! | `kernel_value A, B` | the header has two values: ours is the one under `_KERNEL`; userland's must be another |
//! | `kernel after "sys/param.h", ...` | `after`, for those (default: `after`'s) |
//! | `rust A, B` | ours: the headers define no such name |
//! | `unchecked A "reason"`, `unchecked struct a = A "reason"` | the C has it, but not as a value or a layout that can be compared |
//! | `differs A "reason"` | deliberately not the header's value: asserted to differ |
//! | `pointer A, B` | the C's is a pointer, ours that address as an integer: compared |
//! | `compound A = "T" "m n[8]"` | the C's is the initializer of a `T`: its members are compared, all of ours |
//! | `kernel compound A = "T" "m n[8]"` | the same, of an initializer the header has under `_KERNEL` |
//! | `samebits A "reason"` | the header's bits in a type of the other sign (a flag at bit 31 of an `int`): asserted |
//! | `differs sign T.f "reason"` | the member `f` is deliberately not of the C member's sign |
//! | `differs size T "reason"`, `differs align ...`, `differs sign ...` | deliberately not the C type's, likewise |
//!
//! Held beyond the rows: the sign of every integer member (of an array's elements, of a
//! pointer's target; a C pointer may be an address in an unsigned integer here); a `pub type X
//! = Y` of a `Y` bound in the module to the C type of `Y`'s row; every `[]` member of a C type
//! by a `flex` row; a `kernel` type's absence from userland; and a `defines` text, one
//! identifier, never `_KERNEL`.
//! In a module with `_KERNEL` questions, or one of a network header, a plain constant must have
//! the same value under `_KERNEL` (else it wants a `kernel_value` row); what those headers
//! cannot be asked is printed as not compared.
//!
//! A module whose `Upstream:` lines all name one machine's headers (`sys/arch/amd64/include/`) is
//! that machine's alone, and so is a constant of an inline module of the machine's name
//! (`amd64::CPU_BIOS`): the other machine's run does not ask for them. Every other row is held to
//! both machines' headers. Plain `char`, unsigned on arm64 and signed on amd64, is a byte of
//! ours: arm64's run holds it to its sign, amd64's takes either.
//!
//! A type that a macro of the module makes is not seen by the tool's scanner: its row lists
//! its fields or variants, every one: rustc refuses the generated file when
//! one is left out. A constant of an `impl` or of an inline module is named `Errno::ELAST`; its C
//! name is the last part. Every run of the tool prints the rows that leave something unchecked.
//!
//! ```text
//! crate::c_abi! {
//!     after "sys/types.h";
//!     struct ip = Ip { ip_vhl: bits "ip_hl ip_v" };
//!     rust CMSG_DATA_OFFSET;
//! }
//! ```

/// Binds the public items of a module to their C names (see the module's text).
macro_rules! c_abi {
    () => {};
    (libc; $($rest:tt)*) => {
        $crate::c_abi! { $($rest)* }
    };
    (defines $($d:literal),+ $(,)?; $($rest:tt)*) => {
        $crate::c_abi! { $($rest)* }
    };
    (through $($h:literal),+ $(,)?; $($rest:tt)*) => {
        $crate::c_abi! { $($rest)* }
    };
    (after $($h:literal),+ $(,)?; $($rest:tt)*) => {
        $crate::c_abi! { $($rest)* }
    };
    (amd64 after $($h:literal),+ $(,)?; $($rest:tt)*) => {
        $crate::c_abi! { $($rest)* }
    };
    (arm64 after $($h:literal),+ $(,)?; $($rest:tt)*) => {
        $crate::c_abi! { $($rest)* }
    };
    (kernel after $($h:literal),+ $(,)?; $($rest:tt)*) => {
        $crate::c_abi! { $($rest)* }
    };
    (kernel compound $($rest:tt)*) => { $crate::c_abi! { compound $($rest)* } };
    (kernel unchecked $($rest:tt)*) => { $crate::c_abi! { unchecked $($rest)* } };
    (kernel struct $($rest:tt)*) => { $crate::c_abi! { struct $($rest)* } };
    (kernel union $($rest:tt)*) => { $crate::c_abi! { union $($rest)* } };
    (kernel enum $($rest:tt)*) => { $crate::c_abi! { enum $($rest)* } };
    (kernel const $($rest:tt)*) => { $crate::c_abi! { const $($rest)* } };
    (kernel typedef $($rest:tt)*) => { $crate::c_abi! { typedef $($rest)* } };
    (kernel $($n:ident $(:: $m:ident)*),+ $(,)?; $($rest:tt)*) => {
        $($crate::c_abi! { @name $n $(:: $m)* })+
        $crate::c_abi! { $($rest)* }
    };
    (rust $($n:ident $(:: $m:ident)*),+ $(,)?; $($rest:tt)*) => {
        $($crate::c_abi! { @name $n $(:: $m)* })+
        $crate::c_abi! { $($rest)* }
    };
    (const $c:ident = $n:ident $(:: $m:ident)*; $($rest:tt)*) => {
        $crate::c_abi! { @name $n $(:: $m)* }
        $crate::c_abi! { $($rest)* }
    };
    (unchecked $tag:ident $c:ident $(. $member:ident)* = $t:ident $why:literal; $($rest:tt)*) => {
        $crate::c_abi! { @name $t }
        $crate::c_abi! { $($rest)* }
    };
    (unchecked $n:ident $(:: $m:ident)* $why:literal; $($rest:tt)*) => {
        $crate::c_abi! { @name $n $(:: $m)* }
        $crate::c_abi! { $($rest)* }
    };
    (kernel_value $($n:ident $(:: $m:ident)*),+ $(,)?; $($rest:tt)*) => {
        $($crate::c_abi! { @name $n $(:: $m)* })+
        $crate::c_abi! { $($rest)* }
    };
    (pointer $($n:ident $(:: $m:ident)*),+ $(,)?; $($rest:tt)*) => {
        $($crate::c_abi! { @name $n $(:: $m)* })+
        $crate::c_abi! { $($rest)* }
    };
    (compound $n:ident = $c:literal $members:literal; $($rest:tt)*) => {
        $crate::c_abi! { @name $n }
        $crate::c_abi! { $($rest)* }
    };
    (samebits $n:ident $(:: $m:ident)* $why:literal; $($rest:tt)*) => {
        $crate::c_abi! { @name $n $(:: $m)* }
        $crate::c_abi! { $($rest)* }
    };
    (differs sign $t:ident . $f:ident $why:literal; $($rest:tt)*) => {
        $crate::c_abi! { @name $t }
        const _: usize = ::core::mem::offset_of!($t, $f);
        $crate::c_abi! { $($rest)* }
    };
    (differs $aspect:ident $t:ident $why:literal; $($rest:tt)*) => {
        $crate::c_abi! { @name $t }
        $crate::c_abi! { $($rest)* }
    };
    (differs $n:ident $(:: $m:ident)* $why:literal; $($rest:tt)*) => {
        $crate::c_abi! { @name $n $(:: $m)* }
        $crate::c_abi! { $($rest)* }
    };
    (enum $c:tt = $t:ident $({ $($v:ident $(= $enumerator:literal)?),* $(,)? })?; $($rest:tt)*) => {
        $crate::c_abi! { @name $t }
        $($(const _: $t = $t::$v;)*)?
        $crate::c_abi! { $($rest)* }
    };
    (struct $($rest:tt)*) => { $crate::c_abi! { @type $($rest)* } };
    (union $($rest:tt)*) => { $crate::c_abi! { @type $($rest)* } };
    (typedef $($rest:tt)*) => { $crate::c_abi! { @type $($rest)* } };
    (@type $c:ident $(. $member:ident $([$($index:tt)?])?)* = $t:ident
        $({ $($f:ident $(: $mark:ident $why:literal)? $(= $path:literal)?),* $(,)? })?; $($rest:tt)*) => {
        const _: usize = ::core::mem::size_of::<$t>();
        $($(const _: usize = ::core::mem::offset_of!($t, $f);)*)?
        $crate::c_abi! { $($rest)* }
    };
    (@name $n:ident) => {
        #[allow(unused_imports, reason = "the import is the check that the name exists")]
        const _: () = {
            use self::$n as _;
        };
    };
    // A constant of an inline module, or of an `impl`, which no `use` reaches.
    (@name $n:ident :: $m:ident) => {
        const _: () = {
            let _ = &$n::$m;
        };
    };
}
pub(crate) use c_abi;
/* </CODE> */
