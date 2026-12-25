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
 * Copyright (c) 1980, 1986, 1989 Regents of the University of California.
 * All rights reserved.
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
 *	@(#)param.c	7.20 (Berkeley) 6/27/91
 */
/* </LICENSES> */

/* <CODE> */
//! Tunable kernel parameters that `config(8)` lets a kernel configuration override:
//! `sys/conf/param.c`.
//!
//! Upstream: sys/conf/param.c @ 3ce1f3f79392
//! LZ: sys/conf/param.rs@3c62ede68802
//!
//! Status: `wip`. The System V IPC limits and `utsname` arrive with the subsystems that read
//! them.
//!
//! ## Redesign
//! - A variable is where it is used (N5.1 to N9.6): `maxprocess` and `maxthread` in
//!   `kernel::proc`, `maxfiles` in `kernel::file`, `utc_offset` in `kernel::time`, `fscale` in
//!   `kernel::base::sysctl`, `bufcachepercent` and `bufpages` in `kernel::fs::bio`. Left here:
//!   `hz`, `tick` and `tick_nsec`, which `main` hands to `timeout_startup` (N9.14; the
//!   selftests read `hz`, N9.13), `nmbclust` and `initialvnodes`, which it hands to `mbinit`
//!   and `vfsinit` (N9.14).
//!
//! ## Deviations
//! - The `int` and `long` globals are atomics: `sysctl(8)` writes them at runtime in OpenBSD
//!   too. `bufcachepercent` and `bufpages` keep their lowercase names beside the
//!   `BUFCACHEPERCENT`/`BUFPAGES` defaults.

use core::sync::atomic::{AtomicI32, AtomicI64};

use crate::sys::kernel::HZ as DEFAULT_HZ;
use crate::sys::param::NMBCLUSTERS;

/// `hz`: the system clock's frequency, in ticks per second.
pub static HZ: AtomicI32 = AtomicI32::new(DEFAULT_HZ);
/// `tick`: microseconds per tick.
pub static TICK: AtomicI32 = AtomicI32::new(1_000_000 / DEFAULT_HZ);
/// `tick_nsec`: nanoseconds per tick.
pub static TICK_NSEC: AtomicI32 = AtomicI32::new(1_000_000_000 / DEFAULT_HZ);

/// `MAXUSERS` and `NPROCESS`: the kernel's, beside `maxprocess` and `maxthread`.
pub use kernel::proc::{MAXUSERS, NPROCESS};
/// `NTEXT`: actually the object cache.
pub const NTEXT: i32 = 80 + NPROCESS / 8;
/// `NVNODE`.
pub const NVNODE: i32 = NPROCESS * 2 + NTEXT + 100;

/// `initialvnodes`: XXX number of vnodes to start (the vnode and name cache sizes).
pub static INITIALVNODES: AtomicI32 = AtomicI32::new(NVNODE);
/// \[a\] `maxfiles`: the kernel's word, whose value at boot is this file's.
pub use kernel::file::MAXFILES;
const _: () = assert!(kernel::file::MAXFILES_DEFAULT == 5 * (NPROCESS + MAXUSERS) + 80);
/// \[a\] `nmbclust`: the limit on the number of mbuf clusters.
pub static NMBCLUST: AtomicI64 = AtomicI64::new(NMBCLUSTERS as i64);

/// `BUFCACHEPERCENT`: the default share of memory for the buffer cache.
pub const BUFCACHEPERCENT: i32 = 20;
/// `BUFPAGES`: the default buffer cache size in pages (0: `bufinit` decides).
pub const BUFPAGES: i64 = 0;

// `bufcachepercent` and `bufpages` are the buffer cache's (N5.1), which starts them at the
// defaults above (the checks below).
pub use kernel::fs::bio::{BUFCACHEPERCENT as bufcachepercent, BUFPAGES as bufpages};

const _: () = assert!(BUFCACHEPERCENT == kernel::fs::bio::BUFCACHEPERCENT_DEFAULT);
const _: () = assert!(BUFPAGES == 0);
/* </CODE> */
