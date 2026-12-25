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
 * Copyright (c) 1982, 1986, 1993
 *	The Regents of the University of California.  All rights reserved.
 * (c) UNIX System Laboratories, Inc.
 * All or some portions of this file are derived from material licensed
 * to the University of California by American Telephone and Telegraph
 * Co. or Unix System Laboratories, Inc. and are reproduced herein with
 * the permission of UNIX System Laboratories, Inc.
 *
 * Redistribution and use in source and binary forms, with or without
 * modification, are permitted provided that the following conditions
 * are met:
 * 1. Redistributions of source code must retain the above copyright
 *    notice, this list of conditions and the following disclaimer.
 * 2. Redistributions in binary form must reproduce the above copyright
 *    notice, this list of conditions and the following disclaimer in the
 *    documentation and/or other materials provided with the distribution.
 * 3. Neither the name of the University nor the names of its contributors
 *    may be used to endorse or promote products derived from this software
 *    without specific prior written permission.
 *
 * THIS SOFTWARE IS PROVIDED BY THE REGENTS AND CONTRIBUTORS ``AS IS'' AND
 * ANY EXPRESS OR IMPLIED WARRANTIES, INCLUDING, BUT NOT LIMITED TO, THE
 * IMPLIED WARRANTIES OF MERCHANTABILITY AND FITNESS FOR A PARTICULAR PURPOSE
 * ARE DISCLAIMED.  IN NO EVENT SHALL THE REGENTS OR CONTRIBUTORS BE LIABLE
 * FOR ANY DIRECT, INDIRECT, INCIDENTAL, SPECIAL, EXEMPLARY, OR CONSEQUENTIAL
 * DAMAGES (INCLUDING, BUT NOT LIMITED TO, PROCUREMENT OF SUBSTITUTE GOODS
 * OR SERVICES; LOSS OF USE, DATA, OR PROFITS; OR BUSINESS INTERRUPTION)
 * HOWEVER CAUSED AND ON ANY THEORY OF LIABILITY, WHETHER IN CONTRACT, STRICT
 * LIABILITY, OR TORT (INCLUDING NEGLIGENCE OR OTHERWISE) ARISING IN ANY WAY
 * OUT OF THE USE OF THIS SOFTWARE, EVEN IF ADVISED OF THE POSSIBILITY OF
 * SUCH DAMAGE.
 *
 *	@(#)tty.h	8.6 (Berkeley) 1/21/94
 */
/* </LICENSES> */

/* <CODE> */
//! `<sys/tty.h>`'s interface to userland: the `kern.tty` MIBs, `/dev/ptm`'s `PTMGET` and its
//! `struct ptmget`, the `struct itty` that `KERN_TTY_INFO` hands out with the `t_state` bits,
//! the character classes and the modem and input flags the header shows every program.
//!
//! Upstream: sys/sys/tty.h @ 3ce1f3f79392
//! LZ: sys/sys/tty.rs@3c62ede68802
//!
//! ## Deviations
//! - `struct tty`, `struct clist`, `struct speedtab`, the `_KERNEL` water marks and every
//!   prototype are the kernel's (`kernel::tty`): the header shows the first two to userland
//!   too, but they describe this kernel's insides, not OpenBSD's layout.
//! - `TTY_ERRORMASK` is an `i32`, the `int` that `ttyinput` takes; the C's literal is
//!   unsigned, so `c_abi!` compares its bits (`samebits`).
//!
//! ## Redesign
//! - N9.0.10a: moved from `kernel::tty` into `sysdefs` (decision 54); `c_abi!` binds every
//!   public item to its C name and `crate::check` holds it to the header's in every build.
//!   The kernel and `bsd` name this module.
//! - `struct ptmget` and `struct itty` are `crate::abi_pod!` types with the C compiler's
//!   holes named, so a copy-out sends zeros there.

use crate::base::ioccom::_ior;
use crate::base::types::{Dev, Pid};

crate::c_abi! {
    after "sys/types.h", "sys/ioctl.h";
    struct ptmget = Ptmget;
    struct itty = Itty;
    samebits TTY_ERRORMASK "a mask of the int that ttyinput takes; the C literal is unsigned";
}

/// Quad: input chars.
pub const KERN_TTY_TKNIN: i32 = 1;

/// Quad: output chars.
pub const KERN_TTY_TKNOUT: i32 = 2;

/// Quad: input chars, raw mode.
pub const KERN_TTY_TKRAWCC: i32 = 3;

/// Quad: input char, cooked mode.
pub const KERN_TTY_TKCANCC: i32 = 4;

/// Struct: tty stats.
pub const KERN_TTY_INFO: i32 = 5;

/// Number of `kern.tty` names.
pub const KERN_TTY_MAXID: usize = 8;

/// `struct ptmget`, for `/dev/ptm`'s pty getting ioctl `PTMGET`.
#[repr(C)]
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Ptmget {
    /// The controlling (master) side's descriptor.
    pub cfd: i32,
    /// The slave side's descriptor.
    pub sfd: i32,
    /// The master's path, NUL-terminated.
    pub cn: [u8; 16],
    /// The slave's path, NUL-terminated.
    pub sn: [u8; 16],
}

crate::abi_pod!(Ptmget {
    cfd: i32,
    sfd: i32,
    cn: [u8; 16],
    sn: [u8; 16],
});

/// Get ptys (`PTMGET`, `/dev/ptm`'s ioctl).
pub const PTMGET: u64 = _ior::<Ptmget>(b't', 1);

/// The cloning pty device.
pub const PATH_PTMDEV: &[u8] = b"/dev/ptm";

/// XXX evil hardcoding of tty gid.
pub const TTY_GID: u32 = 4;

/// `struct itty`: small version of `struct tty` exported via sysctl `KERN_TTY_INFO`. The C
/// compiler's padding is named, so the copy-out sends zeros there.
#[repr(C)]
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Itty {
    /// `t_dev`.
    pub t_dev: Dev,
    /// `t_rawq_c_cc`.
    pub t_rawq_c_cc: i32,
    /// `t_canq_c_cc`.
    pub t_canq_c_cc: i32,
    /// `t_outq_c_cc`.
    pub t_outq_c_cc: i32,
    /// `t_hiwat`.
    pub t_hiwat: i16,
    /// `t_lowat`.
    pub t_lowat: i16,
    /// `t_column`.
    pub t_column: i16,
    /// The padding before `t_state`.
    pub _pad0: i16,
    /// `t_state`.
    pub t_state: i32,
    /// `t_session_id`.
    pub t_session_id: Pid,
    /// `t_pgrp_pg_id`.
    pub t_pgrp_pg_id: Pid,
    /// `t_line`.
    pub t_line: u8,
    /// The tail padding.
    pub _pad1: [u8; 3],
}

crate::abi_pod!(Itty {
    t_dev: Dev,
    t_rawq_c_cc: i32,
    t_canq_c_cc: i32,
    t_outq_c_cc: i32,
    t_hiwat: i16,
    t_lowat: i16,
    t_column: i16,
    _pad0: i16,
    t_state: i32,
    t_session_id: Pid,
    t_pgrp_pg_id: Pid,
    t_line: u8,
    _pad1: [u8; 3],
});

/// Sleep priority for tty reads.
pub const TTIPRI: i32 = 25;

/// Sleep priority for tty writes.
pub const TTOPRI: i32 = 26;

/// `OBUFSIZ`.
pub const OBUFSIZ: usize = 512;

/// Process waiting for tty.
pub const TS_ASLEEP: i32 = 0x00001;

/// Tty in async I/O mode.
pub const TS_ASYNC: i32 = 0x00002;

/// Draining output.
pub const TS_BUSY: i32 = 0x00004;

/// Carrier is present.
pub const TS_CARR_ON: i32 = 0x00008;

/// Outq has been flushed during DMA.
pub const TS_FLUSH: i32 = 0x00010;

/// Open has completed.
pub const TS_ISOPEN: i32 = 0x00020;

/// Further input blocked.
pub const TS_TBLOCK: i32 = 0x00040;

/// Wait for output char processing.
pub const TS_TIMEOUT: i32 = 0x00080;

/// Output paused.
pub const TS_TTSTOP: i32 = 0x00100;

/// Open in progress.
pub const TS_WOPEN: i32 = 0x00200;

/// Tty requires exclusivity.
pub const TS_XCLUDE: i32 = 0x00400;

/// State for lowercase \ work.
pub const TS_BKSL: i32 = 0x00800;

/// Counting tab width, ignore FLUSHO.
pub const TS_CNTTB: i32 = 0x01000;

/// Within a \.../ for PRTRUB.
pub const TS_ERASE: i32 = 0x02000;

/// Next character is literal.
pub const TS_LNCH: i32 = 0x04000;

/// Retyping suspended input (PENDIN).
pub const TS_TYPEN: i32 = 0x08000;

/// The editing state.
pub const TS_LOCAL: i32 = TS_BKSL | TS_CNTTB | TS_ERASE | TS_LNCH | TS_TYPEN;

/// Update timestamp on DCD set.
pub const TS_TSTAMPDCDSET: i32 = 0x10000;

/// Update timestamp on DCD clr.
pub const TS_TSTAMPDCDCLR: i32 = 0x20000;

/// Update timestamp on CTS set.
pub const TS_TSTAMPCTSSET: i32 = 0x40000;

/// Update timestamp on CTS clr.
pub const TS_TSTAMPCTSCLR: i32 = 0x80000;

/// Ordinary character.
pub const ORDINARY: u8 = 0;

/// Control character.
pub const CONTROL: u8 = 1;

/// Backspace.
pub const BACKSPACE: u8 = 2;

/// Newline.
pub const NEWLINE: u8 = 3;

/// Horizontal tab.
pub const TAB: u8 = 4;

/// Vertical tab.
pub const VTAB: u8 = 5;

/// Carriage return.
pub const RETURN: u8 = 6;

/// Set the modem lines.
pub const DMSET: i32 = 0;

/// Set bits.
pub const DMBIS: i32 = 1;

/// Clear bits.
pub const DMBIC: i32 = 2;

/// Get the modem lines.
pub const DMGET: i32 = 3;

/// Character mask.
pub const TTY_CHARMASK: i32 = 0x0000_00ff;

/// `TTY_QUOTE` (`<sys/tty.h>`): character quoted.
pub const TTY_QUOTE: i32 = 0x0000_0100;

/// Error mask.
pub const TTY_ERRORMASK: i32 = 0xff00_0000_u32 as i32;

/// Framing error or BREAK condition.
pub const TTY_FE: i32 = 0x0100_0000;

/// Parity error.
pub const TTY_PE: i32 = 0x0200_0000;
/* </CODE> */

/* <TESTS> */
#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn layouts_and_commands() {
        assert_eq!(core::mem::size_of::<Ptmget>(), 40);
        assert_eq!(core::mem::size_of::<Itty>(), 36);
        assert_eq!(PTMGET, 0x4028_7401);
        assert_eq!(TS_LOCAL, 0x0f800);
    }
}
/* </TESTS> */
