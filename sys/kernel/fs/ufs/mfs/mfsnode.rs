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
 * Copyright (c) 1989, 1993
 *	The Regents of the University of California.  All rights reserved.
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
 *	@(#)mfsnode.h	8.2 (Berkeley) 8/11/93
 */
/* </LICENSES> */

/* <CODE> */
//! `<ufs/mfs/mfsnode.h>`: the control data of the memory based file system (`struct
//! mfsnode`), the node of the block device vnode `mfs_mount` makes for the file system's
//! "disk", whose blocks live in the memory of the process that called `mount(2)`.
//!
//! Upstream: sys/ufs/mfs/mfsnode.h @ 3ce1f3f79392
//! LZ: sys/ufs/mfs/mfsnode.rs@3c62ede68802
//!
//! ## Deviations
//! - `mfs_buflist` ("list of I/O requests") is gone: nothing in the C reads or writes it.
//! - `mfs_baseoff` is a user address (`usize`) of the process that mounted the file system,
//!   which `mfs_doio` reaches with `copyin`/`copyout`; `mfs_size` is the C's `long` (`i64`).
//! - `VTOMFS` ([`vtomfs`]) checks the vnode's tag and that its node is an mfsnode (LZ's
//!   check) and answers a counted handle ([`MfsnodeRef`]).
//!
//! ## Redesign
//! - LZ's `Cell` members, `malloc(M_MFSNODE)` written with `ptr::write` into `v_data` and cast
//!   back by `vtomfs` (an `unsafe` deref giving every caller a `&'static Mfsnode`) -> an
//!   [`Mfsnode`] built whole by `mfs_mount` (its members are written once, before the vnode
//!   is used, as the C fills them before `ffs_mountfs`) in a counted `malloc(M_MFSNODE)` block
//!   ([`MfsnodeRef`], `hal::mem::malloc::MArc`) erased into the device vnode's typed slot
//!   (`Vnode::set_node`) where the C sets `v_data`; `mfs_reclaim` takes it back
//!   (`Vnode::take_node`) where the C frees it, and the last handle frees the block (the
//!   vnode's, or `mfs_start`'s, which the file system's process holds until it returns).
//!   `mfs_shutdown` is atomic: `mfs_close` sets it (any process), `mfs_start` reads it.
//! - Cost against the C: `VTOMFS` is one read of the slot and a count pair where the C loads
//!   `v_data` (`mfs_strategy` per request, `mfs_close`, `mfs_inactive`, `mfs_reclaim`,
//!   `mfs_start` once); the queue's mutex is the C's `bufq_mtx` (one section per queue and
//!   dequeue, as `bufq_queue`/`bufq_dequeue`).
//! - `mfs_bufq` is a counted disk queue of the registry `bufqs` (N7.4p, closing D-N5.5b-3):
//!   `bufq_init(BUFQ_FIFO)` when the node is made and `bufq_destroy` at `mfs_reclaim`, as the
//!   C's. From N5.5b3 to N7.4p it was the fifo discipline alone under the node's own mutex,
//!   since a queue on `bufqs` had to outlive every buffer's `&'static` back link and the node
//!   dies at reclaim: `bufq_quiesce` did not stop it and `bwrite` did not throttle a writer on
//!   it (`bufq_wait`). Now the node holds a handle ([`BufqRef`]) and each queued buffer
//!   another, so the queue lives until its last I/O is done whatever the node's end; the cost
//!   is the kernel queue's (two atomic operations per queued buffer, no lock more).

use core::sync::atomic::{AtomicI32, Ordering};

use hal::mem::malloc::{M_WAITOK, MArc};
use sysdefs::base::types::Pid;

use crate::assert::kpanic;
use crate::fs::buf::{BUFQ_FIFO, BufRef};
use crate::fs::bufq::{BufqRef, bufq_dequeue, bufq_destroy, bufq_init, bufq_peek, bufq_queue};
use crate::fs::vnode::{VT_MFS, Vnode};
use crate::proc::ProcGlue;

/// `M_MFSNODE`: the malloc type of the mfsnodes (`<sys/malloc.h>`; `vmstat -m`'s `MFS node`).
pub use sysdefs::base::malloc::M_MFSNODE;

/// `struct mfsnode`: this structure defines the control data for the memory based file system.
pub struct Mfsnode<G: ProcGlue> {
    /// `mfs_vnode`: vnode associated with this mfsnode.
    pub mfs_vnode: &'static Vnode<G>,
    /// `mfs_bufq`: the queue of I/O requests for the file system's process, a fifo of the
    /// registry, held (the redesign).
    queue: BufqRef,
    /// `mfs_baseoff`: base of file system in memory (a user address of the process that
    /// mounted it).
    pub mfs_baseoff: usize,
    /// `mfs_size`: size of memory file system.
    pub mfs_size: i64,
    /// `mfs_tid`: supporting thread's tid.
    pub mfs_tid: Pid,
    /// `mfs_shutdown`: shutdown request.
    pub mfs_shutdown: AtomicI32,
}

/// `struct mfsnode *` held: a counted handle to a device vnode's node, in a block of
/// `malloc(M_MFSNODE)` that the last handle frees. The device vnode's typed slot holds one
/// until reclaim, `mfs_start` one while it serves, each operation reached from the vnode one
/// ([`vtomfs`]).
pub type MfsnodeRef<G> = MArc<Mfsnode<G>>;

impl<G: ProcGlue> Mfsnode<G> {
    /// `mfsp = malloc(sizeof *mfsp, M_MFSNODE, M_WAITOK | M_ZERO)` and its members set
    /// (`mfs_mount`): the node of the device vnode `vp` over the `size` bytes at the user
    /// address `base` of the thread `tid`, its queue empty (`bufq_init(BUFQ_FIFO)`), in its
    /// counted block, one handle. `M_WAITOK` sleeps for the memory and never fails, as the
    /// C's; no `M_ZERO`: the block is written whole.
    pub fn new(vp: &'static Vnode<G>, base: usize, size: i64, tid: Pid) -> MfsnodeRef<G> {
        let node = Self {
            mfs_vnode: vp,
            queue: bufq_init(BUFQ_FIFO),
            mfs_baseoff: base,
            mfs_size: size,
            mfs_tid: tid,
            mfs_shutdown: AtomicI32::new(0),
        };
        match MArc::new(M_MFSNODE, M_WAITOK, node) {
            Some(n) => n,
            None => kpanic(format_args!("mfs_mount: malloc(M_MFSNODE) failed")),
        }
    }

    /// `bufq_queue(&mfsp->mfs_bufq, bp)`: the request's token parked in its buffer, the buffer
    /// at the queue's tail, its `b_bq` a handle on the queue until `biodone`.
    pub fn queue(&self, t: BufRef) {
        bufq_queue(&self.queue, t);
    }

    /// `bufq_dequeue(&mfsp->mfs_bufq)`: the request at the queue's head, its token taken back.
    pub fn dequeue(&self) -> Option<BufRef> {
        bufq_dequeue(&self.queue)
    }

    /// `bufq_peek(&mfsp->mfs_bufq)`: whether a request is queued.
    pub fn queued(&self) -> bool {
        bufq_peek(&self.queue)
    }

    /// `bufq_destroy(&mfsp->mfs_bufq)` (`mfs_reclaim`): every request still queued fails with
    /// `ENXIO` (`biodone` at `splbio`, as an interrupt would call it) and the queue leaves the
    /// registry; the node's handle goes with the node.
    pub fn destroy(&self) {
        bufq_destroy(&self.queue);
    }

    /// `mfsp->mfs_shutdown == 1`.
    pub fn shutdown(&self) -> bool {
        self.mfs_shutdown.load(Ordering::Relaxed) == 1
    }
}

/// `VTOMFS(vp)`: convert a vnode pointer to an mfsnode pointer, held. `panic(9)` when the
/// vnode is not an mfs device vnode with its node (LZ's check).
pub fn vtomfs<G: ProcGlue>(vp: &Vnode<G>) -> MfsnodeRef<G> {
    match vp.node_arc::<Mfsnode<G>>() {
        Some(n) if vp.tag() == VT_MFS => n,
        _ => kpanic(format_args!("VTOMFS: vnode {vp:p} is not an mfs node")),
    }
}

/// `MFSTOV(mfsp)`: convert an mfsnode pointer to a vnode pointer.
pub fn mfstov<G: ProcGlue>(mfsp: &Mfsnode<G>) -> &'static Vnode<G> {
    mfsp.mfs_vnode
}
/* </CODE> */
