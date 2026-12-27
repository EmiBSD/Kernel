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

/*-
 * Copyright (c) 1998 The NetBSD Foundation, Inc.
 * All rights reserved.
 *
 * This code is derived from software contributed to The NetBSD Foundation
 * by Charles M. Hannum.
 *
 * Redistribution and use in source and binary forms, with or without
 * modification, are permitted provided that the following conditions
 * are met:
 * 1. Redistributions of source code must retain the above copyright
 *    notice, this list of conditions and the following disclaimer.
 * 2. Redistributions in binary form must reproduce the above copyright
 *    notice, this list of conditions and the following disclaimer in the
 *    documentation and/or other materials provided with the distribution.
 *
 * THIS SOFTWARE IS PROVIDED BY THE NETBSD FOUNDATION, INC. AND CONTRIBUTORS
 * ``AS IS'' AND ANY EXPRESS OR IMPLIED WARRANTIES, INCLUDING, BUT NOT LIMITED
 * TO, THE IMPLIED WARRANTIES OF MERCHANTABILITY AND FITNESS FOR A PARTICULAR
 * PURPOSE ARE DISCLAIMED.  IN NO EVENT SHALL THE FOUNDATION OR CONTRIBUTORS
 * BE LIABLE FOR ANY DIRECT, INDIRECT, INCIDENTAL, SPECIAL, EXEMPLARY, OR
 * CONSEQUENTIAL DAMAGES (INCLUDING, BUT NOT LIMITED TO, PROCUREMENT OF
 * SUBSTITUTE GOODS OR SERVICES; LOSS OF USE, DATA, OR PROFITS; OR BUSINESS
 * INTERRUPTION) HOWEVER CAUSED AND ON ANY THEORY OF LIABILITY, WHETHER IN
 * CONTRACT, STRICT LIABILITY, OR TORT (INCLUDING NEGLIGENCE OR OTHERWISE)
 * ARISING IN ANY WAY OUT OF THE USE OF THIS SOFTWARE, EVEN IF ADVISED OF THE
 * POSSIBILITY OF SUCH DAMAGE.
 */
/* </LICENSES> */

/* <CODE> */
//! Programmed I/O: the x86 `in` and `out` instructions, `<machine/pio.h>`, behind the typed
//! ranges of ports (`hal::dev::pio`).
//!
//! Upstream: sys/arch/amd64/include/pio.h @ 3ce1f3f79392
//! LZ: sys/arch/amd64/include/pio.rs@e8249449d905
//!
//! ## Deviations
//! - The immediate-port variants (`__inbc`, `__outbc`, ...) exist so GCC can emit the short
//!   `in al, imm8` encoding when the port is a constant below 256. The port here is always in
//!   `dx`, so there is one function per width: one byte of code and one register more.
//! - The string forms take slices instead of a pointer and a count.
//! - No access says `nomem` (LZ's did): an access to memory that something else can reach (a
//!   DMA buffer) stays on its side of a port access, so what a driver wrote for its device is
//!   written before the port that tells it so. The C relies on GCC keeping an `asm volatile` in
//!   order with the volatile accesses around it; with `nomem` Rust promises no order. The CPU
//!   itself keeps an `in` and an `out` in program order.
//!
//! ## Redesign
//! - LZ's functions were `pub unsafe fn`, their contract "the caller knows the device at the
//!   port", repeated at each of their users. Here they are safe and `hal`'s own: what they can
//!   do to Rust's memory is nothing but the slice they are given, and what they can do to the
//!   machine is what a store to a device's register can, the trust of `sys/hal/mem/trust.rs`.
//!   The one way to them from outside `hal` is a range of ports,
//!   [`PortIo`](crate::dev::pio::PortIo), which only the one
//!   [`PortSpace`](crate::dev::pio::PortSpace) makes.

use core::arch::asm;

/// `inb`: reads a byte from `port`.
#[inline(always)]
pub(crate) fn inb(port: u16) -> u8 {
    let data: u8;
    // SAFETY: `in` writes `al` alone, the output named: no stack, no flag, no memory of its own.
    // Any byte is a `u8`. What reading the port does to its device is the device's contract
    // with the driver that holds the range (`sys/hal/mem/trust.rs`), as for the volatile load
    // of a device's register; it cannot reach memory Rust knows of, but by the DMA that same
    // contract covers. The kernel runs at ring 0, so the instruction does not fault.
    unsafe {
        asm!("in al, dx", in("dx") port, out("al") data, options(nostack, preserves_flags));
    }
    data
}

/// `inw`: reads a 16-bit word from `port`.
#[inline(always)]
pub(crate) fn inw(port: u16) -> u16 {
    let data: u16;
    // SAFETY: as for [`inb`], with `ax`: any 16-bit pattern is a `u16`.
    unsafe {
        asm!("in ax, dx", in("dx") port, out("ax") data, options(nostack, preserves_flags));
    }
    data
}

/// `inl`: reads a 32-bit word from `port`.
#[inline(always)]
pub(crate) fn inl(port: u16) -> u32 {
    let data: u32;
    // SAFETY: as for [`inb`], with `eax`: any 32-bit pattern is a `u32`.
    unsafe {
        asm!("in eax, dx", in("dx") port, out("eax") data, options(nostack, preserves_flags));
    }
    data
}

/// `insb`: reads `buf.len()` bytes from `port` into `buf`.
#[inline(always)]
pub(crate) fn insb(port: u16, buf: &mut [u8]) {
    // SAFETY: `rep insb` stores `rcx` bytes at `rdi` upwards, the direction flag being clear at
    // the entry of every `asm!`: exactly `buf`, which is borrowed mutably for the call, so no
    // other reference sees the stores (none at all when it is empty). Any byte is a `u8`.
    // `rdi` and `rcx`, which it moves, are named as clobbered; it uses no stack and changes no
    // flag. The port's side is as for [`inb`].
    unsafe {
        asm!(
            "rep insb",
            in("dx") port,
            inout("rdi") buf.as_mut_ptr() => _,
            inout("rcx") buf.len() => _,
            options(nostack, preserves_flags)
        );
    }
}

/// `insw`: reads `buf.len()` 16-bit words from `port` into `buf`.
#[inline(always)]
pub(crate) fn insw(port: u16, buf: &mut [u16]) {
    // SAFETY: as for [`insb`]: `rcx` elements of 16 bits, which are `buf`'s.
    unsafe {
        asm!(
            "rep insw",
            in("dx") port,
            inout("rdi") buf.as_mut_ptr() => _,
            inout("rcx") buf.len() => _,
            options(nostack, preserves_flags)
        );
    }
}

/// `insl`: reads `buf.len()` 32-bit words from `port` into `buf`.
#[inline(always)]
pub(crate) fn insl(port: u16, buf: &mut [u32]) {
    // SAFETY: as for [`insb`]: `rcx` elements of 32 bits, which are `buf`'s.
    unsafe {
        asm!(
            "rep insd",
            in("dx") port,
            inout("rdi") buf.as_mut_ptr() => _,
            inout("rcx") buf.len() => _,
            options(nostack, preserves_flags)
        );
    }
}

/// `outb`: writes a byte to `port`.
#[inline(always)]
pub(crate) fn outb(port: u16, data: u8) {
    // SAFETY: `out` reads `dx` and `al`, the inputs named, and writes no register, memory, stack
    // or flag. What the store does to the device is the contract of the driver that holds the
    // range (`sys/hal/mem/trust.rs`), as for the volatile store to a device's register. The
    // kernel runs at ring 0, so the instruction does not fault.
    unsafe {
        asm!("out dx, al", in("dx") port, in("al") data, options(nostack, preserves_flags));
    }
}

/// `outw`: writes a 16-bit word to `port`.
#[inline(always)]
pub(crate) fn outw(port: u16, data: u16) {
    // SAFETY: as for [`outb`], with `ax`.
    unsafe {
        asm!("out dx, ax", in("dx") port, in("ax") data, options(nostack, preserves_flags));
    }
}

/// `outl`: writes a 32-bit word to `port`.
#[inline(always)]
pub(crate) fn outl(port: u16, data: u32) {
    // SAFETY: as for [`outb`], with `eax`.
    unsafe {
        asm!("out dx, eax", in("dx") port, in("eax") data, options(nostack, preserves_flags));
    }
}

/// `outsb`: writes the bytes of `buf` to `port`.
#[inline(always)]
pub(crate) fn outsb(port: u16, buf: &[u8]) {
    // SAFETY: `rep outsb` loads `rcx` bytes from `rsi` upwards, the direction flag being clear
    // at the entry of every `asm!`: exactly `buf`, which is borrowed for the call, and it
    // stores nothing in memory (`readonly`). `rsi` and `rcx`, which it moves, are named as
    // clobbered; it uses no stack and changes no flag. The port's side is as for [`outb`].
    unsafe {
        asm!(
            "rep outsb",
            in("dx") port,
            inout("rsi") buf.as_ptr() => _,
            inout("rcx") buf.len() => _,
            options(nostack, preserves_flags, readonly)
        );
    }
}

/// `outsw`: writes the 16-bit words of `buf` to `port`.
#[inline(always)]
pub(crate) fn outsw(port: u16, buf: &[u16]) {
    // SAFETY: as for [`outsb`]: `rcx` elements of 16 bits, which are `buf`'s.
    unsafe {
        asm!(
            "rep outsw",
            in("dx") port,
            inout("rsi") buf.as_ptr() => _,
            inout("rcx") buf.len() => _,
            options(nostack, preserves_flags, readonly)
        );
    }
}

/// `outsl`: writes the 32-bit words of `buf` to `port`.
#[inline(always)]
pub(crate) fn outsl(port: u16, buf: &[u32]) {
    // SAFETY: as for [`outsb`]: `rcx` elements of 32 bits, which are `buf`'s.
    unsafe {
        asm!(
            "rep outsd",
            in("dx") port,
            inout("rsi") buf.as_ptr() => _,
            inout("rcx") buf.len() => _,
            options(nostack, preserves_flags, readonly)
        );
    }
}
/* </CODE> */
