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
//! `conf/param.c`: the parameters of the system that `config(8)` lets a kernel configuration
//! override, those that `main` hands to what uses them.
//!
//! Upstream: sys/conf/param.c @ 3ce1f3f79392
//! LZ: sys/conf/param.rs@3c62ede68802
//!
//! ## Redesign
//! - A variable is where it is used (N5.1 to N9.6): `maxprocess` and `maxthread` in
//!   `kernel::proc`, `maxfiles` in `kernel::file`, `utc_offset` in `kernel::time`, `fscale` in
//!   `kernel::base::sysctl`, `bufcachepercent` and `bufpages` in `kernel::fs::bio`. Here are the
//!   values `main` starts the rest with.
//! - `hz`, `tick`, `tick_nsec` and `initialvnodes` are constants: nothing writes them, and what
//!   runs reads the copies `timeout(9)` and the name cache keep. `nmbclust` is a word, which
//!   `kern.maxclusters` raises (`kernel::net::mbuf::nmbclust_update`).
//!
//! ## Deviations
//! - The System V IPC limits and `utsname` have no reader: that IPC is not configured.

use core::sync::atomic::AtomicI64;

use hal::arch::current::param::NMBCLUSTERS;
use sysdefs::base::kernel::HZ as DEFAULT_HZ;

use crate::proc::{MAXUSERS, NPROCESS};

/// `hz`: the system clock's frequency, in ticks per second.
pub(crate) const HZ: i32 = DEFAULT_HZ;
/// `tick`: microseconds per tick.
pub(crate) const TICK: i32 = 1_000_000 / HZ;
/// `tick_nsec`: nanoseconds per tick.
pub(crate) const TICK_NSEC: i32 = 1_000_000_000 / HZ;

/// `NTEXT`: actually the object cache.
const NTEXT: i32 = 80 + NPROCESS / 8;
/// `NVNODE`.
const NVNODE: i32 = NPROCESS * 2 + NTEXT + 100;
/// `initialvnodes`: the number of vnodes to start with (the vnode and name cache sizes).
pub(crate) const INITIALVNODES: i32 = NVNODE;

/// \[a\] `nmbclust`: the limit on the number of mbuf clusters.
pub(crate) static NMBCLUST: AtomicI64 = AtomicI64::new(NMBCLUSTERS as i64);

// `maxfiles` starts at the C's value, computed from this file's two.
const _: () = assert!(crate::file::MAXFILES_DEFAULT == 5 * (NPROCESS + MAXUSERS) + 80);
/* </CODE> */
