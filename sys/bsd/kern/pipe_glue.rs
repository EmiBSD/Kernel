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
 * Copyright (c) 1996 John S. Dyson
 * All rights reserved.
 *
 * Redistribution and use in source and binary forms, with or without
 * modification, are permitted provided that the following conditions
 * are met:
 * 1. Redistributions of source code must retain the above copyright
 *    notice immediately at the beginning of the file, without modification,
 *    this list of conditions, and the following disclaimer.
 * 2. Redistributions in binary form must reproduce the above copyright
 *    notice, this list of conditions and the following disclaimer in the
 *    documentation and/or other materials provided with the distribution.
 * 3. Absolutely no warranty of function or purpose is made by the author
 *    John S. Dyson.
 * 4. Modifications may be freely made to this file if the above conditions
 *    are met.
 */
/* </LICENSES> */

/* <CODE> */
//! `bsd`'s pipes: the one instance of `kernel::file::pipe`'s tables, the `sysent[]` rows of
//! `pipe(2)` and `pipe2(2)` over it, and `pipe_init`, with 0 `unsafe`.
//!
//! Upstream: sys/kern/sys_pipe.c @ 3ce1f3f79392
//! LZ: sys/kern/sys_pipe.rs@3c62ede68802
//!
//! ## Redesign
//! - A call-site adapter, listed as such (docs/ROADMAP.md N2): LZ's `sys_pipe.rs` minus every
//!   decision, which moved to `sys/kernel/file/pipe.rs` (N2.6; the filters, the clock and
//!   `dopipe` at N5.0).
//! - N9.7: `pipeops` and its seven functions are the kernel's too
//!   (`kernel::file::pipe::PIPEOPS`); a pipe's file holds its end as `kernel::file::FileData`.

use hal::user::UserPtr;
use kernel::file::pipe::Pipes;

use crate::kern::proc_glue::BsdProcGlue;
use crate::kern::subr_prf::panic;
use crate::machine::intr::IPL_MPFLOOR;
use crate::sys::errno::Errno;
use crate::sys::proc::Proc;
use crate::sys::syscallargs::{SysPipe2Args, SysPipeArgs};
use crate::sys::systm::{SysArgs, sysargs};
use crate::sys::types::Register;

/// The pipe buffers' pages: the kernel's `km_alloc` (`kernel::vm::km`, `kv_any` with
/// `kp_pageable`).
#[cfg(not(test))]
const PIPE_PAGES: &dyn hal::mem::kmbuf::PageMemory = kernel::vm::km::page_memory();
/// The host tests' pages: the kernel crate's double (the host has no MMU, so `km_alloc`
/// refuses pageable memory there, as LZ's did).
#[cfg(test)]
const PIPE_PAGES: &dyn hal::mem::kmbuf::PageMemory = kernel::testutil::page_memory();

/// The pipes: `pipe_pair_pool`, `nbigpipe`, `amountpipekva`, over this glue.
pub static PIPES: Pipes<BsdProcGlue> = Pipes::new(PIPE_PAGES);

/// The pipe system call for the `DTYPE_PIPE` type of pipes (`sysent[]`'s entry).
pub fn sys_pipe(p: &Proc, v: &SysArgs, _retval: &mut [Register; 2]) -> Result<(), Errno> {
    let uap: &SysPipeArgs = sysargs(v);

    PIPES.sys_pipe(p, UserPtr::new(uap.fdp.get() as usize))
}

/// `pipe2(2)`: `pipe(2)` with `O_CLOEXEC`, `O_CLOFORK` and `O_NONBLOCK` (`sysent[]`'s
/// entry).
pub fn sys_pipe2(p: &Proc, v: &SysArgs, _retval: &mut [Register; 2]) -> Result<(), Errno> {
    let uap: &SysPipe2Args = sysargs(v);

    PIPES.sys_pipe2(p, UserPtr::new(uap.fdp.get() as usize), uap.flags.get())
}

/// `pipe_init`: the pool of pipe pairs (`pipepl`, `IPL_MPFLOOR`, `PR_WAITOK`).
pub fn pipe_init() {
    if let Err(error) = PIPES.init(IPL_MPFLOOR) {
        panic(format_args!("pipe_init: {:?}", error));
    }
}
/* </CODE> */
