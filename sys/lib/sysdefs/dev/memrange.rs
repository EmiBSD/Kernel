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
 * Copyright (c) 1999 Michael Smith <msmith@freebsd.org>
 * All rights reserved.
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
 * THIS SOFTWARE IS PROVIDED BY THE AUTHOR AND CONTRIBUTORS ``AS IS'' AND
 * ANY EXPRESS OR IMPLIED WARRANTIES, INCLUDING, BUT NOT LIMITED TO, THE
 * IMPLIED WARRANTIES OF MERCHANTABILITY AND FITNESS FOR A PARTICULAR PURPOSE
 * ARE DISCLAIMED.  IN NO EVENT SHALL THE AUTHOR OR CONTRIBUTORS BE LIABLE
 * FOR ANY DIRECT, INDIRECT, INCIDENTAL, SPECIAL, EXEMPLARY, OR CONSEQUENTIAL
 * DAMAGES (INCLUDING, BUT NOT LIMITED TO, PROCUREMENT OF SUBSTITUTE GOODS
 * OR SERVICES; LOSS OF USE, DATA, OR PROFITS; OR BUSINESS INTERRUPTION)
 * HOWEVER CAUSED AND ON ANY THEORY OF LIABILITY, WHETHER IN CONTRACT, STRICT
 * LIABILITY, OR TORT (INCLUDING NEGLIGENCE OR OTHERWISE) ARISING IN ANY WAY
 * OUT OF THE USE OF THIS SOFTWARE, EVEN IF ADVISED OF THE POSSIBILITY OF
 * SUCH DAMAGE.
 */
/*
 * Memory range attribute operations, performed on /dev/mem
 */

/* Memory range attributes */
/* </LICENSES> */

/* <CODE> */
//! `<sys/memrange.h>`: the memory range attribute operations, performed on `/dev/mem`, and the
//! offset by which `mmap(2)` asks it for a write combining mapping.
//!
//! Upstream: sys/sys/memrange.h @ 3ce1f3f79392
//!
//! ## Deviations
//! - `struct mem_range_desc` and the `MDF_*` flags, which nothing reads before the kernel knows
//!   the memory type registers, arrive with them; `mem_range_op`'s pointer to them is a user
//!   address, `usize`, as in the other `ioctl(2)` structures.
//!
//! ## Redesign
//! - N10.4.4: written from the header, which LZ never ported, for amd64's mem(4).

use crate::base::ioccom::{_iow, _iowr};

crate::c_abi! {
    after "sys/types.h", "sys/ioccom.h";
    struct mem_range_op = MemRangeOp;
}

/// `struct mem_range_op`: the argument of the two operations.
#[repr(C)]
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct MemRangeOp {
    /// `mo_desc`: the user address of the `struct mem_range_desc`s.
    pub mo_desc: usize,
    /// `mo_arg`: how many there are, and for a set what to do with them.
    pub mo_arg: [i32; 2],
}

crate::abi_pod!(MemRangeOp {
    mo_desc: usize,
    mo_arg: [i32; 2],
});

/// `MEMRANGE_GET`: `_IOWR('m', 50, struct mem_range_op)`.
pub const MEMRANGE_GET: u64 = _iowr::<MemRangeOp>(b'm', 50);
/// `MEMRANGE_SET`: `_IOW('m', 51, struct mem_range_op)`.
pub const MEMRANGE_SET: u64 = _iow::<MemRangeOp>(b'm', 51);

/// `MEMRANGE_WC_RANGE`: the offset indicating that a write combining mapping is requested.
pub const MEMRANGE_WC_RANGE: u64 = 0x4000_0000_0000_0000;
/* </CODE> */
