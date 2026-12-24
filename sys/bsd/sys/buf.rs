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
 * Copyright (c) 1982, 1986, 1989, 1993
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
 *	@(#)buf.h	8.7 (Berkeley) 1/21/94
 */
/* </LICENSES> */

/* <CODE> */
//! `<sys/buf.h>`: the buffer header that describes an I/O operation in the kernel (`struct
//! buf`), its `B_*` flags, the disk queues (`struct bufq`) and the interface of the buffer
//! cache (`vfs_bio.c`, `vfs_biomem.c`, `kern_bufq.c`, `kern_physio.c`), as `bsd` names them.
//!
//! Upstream: sys/sys/buf.h @ 3ce1f3f79392
//!
//! Since N5.1 the header, its owner's token, the cache, the disk queues and physio are the
//! kernel crate's (`kernel::fs::{buf, bio, biomem, bufq, physio}`); this module is their face
//! for the `bsd` modules that still name a busy buffer by address (`&'static Buf`, the C's
//! `struct buf *`): the drivers and the file systems, until N7 and N5.2 give them tokens.
//! The legacy protocol: a busy buffer `bsd` code holds by address has its token
//! (`kernel::fs::buf::BufRef`) parked in it. Every function here that hands a busy buffer out
//! (a strategy routine's argument, ...) parks the
//! token and lends the buffer ([`lend`]); every one that takes a buffer back ([`brelse`],
//! [`bwrite`], ...) takes the token out ([`token_of`]): the
//! parked one, else (a driver's own buffer) a new one. The lent `&'static Buf` is valid until
//! the token is consumed (the C's rule: a `struct buf *` is the `B_BUSY` owner's until
//! `brelse` or `biodone`). The busiest of them keep the token parked through the kernel's own
//! lock sections instead of a take and a park ([`brelse`]: the kernel's `*_parked`
//! functions). The C's rule is the one `unsafe` this boundary keeps ([`legacy_ref`]),
//! with LZ's `unsafe fn data()` (the drivers' and file systems' view of `b_data`), both paid
//! at N7 (D-N5.1-1, the user's decision of 2026-10-28: option (a)).
//!
//! ## Deviations
//! - `b_error` is `Option<Errno>`: `None` is the C's 0. `b_iodone` is the kernel's `Iodone`
//!   (no `bsd` driver sets one since `bsd`'s softraid went, N7.7f part D). `b_flags` is an
//!   `i64` (the C's `volatile long`), the `B_*` flags `i64` constants.
//! - `bufinit` takes the machine's `physmem` from `sys/systm.rs`.

use core::ffi::c_void;
use core::ptr;
use core::sync::atomic::Ordering;

use kernel::fs::bio;

use crate::sys::errno::Errno;
use crate::sys::systm::PHYSMEM;

pub use kernel::fs::bio::{
    BCSTATS, BUFHIGHPAGES, BUFKVM, BUFLOWPAGES, Bcstats, bufadjust, unclean_pages,
};
pub use kernel::fs::buf::{
    B_AGE, B_ASYNC, B_BAD, B_BC, B_BITS, B_BUSY, B_CACHE, B_CALL, B_CLRBUF, B_COLD, B_DEFERRED,
    B_DELWRI, B_DONE, B_EINTR, B_ERROR, B_INVAL, B_NEEDCOMMIT, B_NOCACHE, B_PDAEMON, B_PHYS, B_RAW,
    B_READ, B_RELEASED, B_SCANNED, B_SYNC, B_WANTED, B_WARM, B_WRITE, B_WRITEINPROG, B_XXX,
    BCACHE_MIN, BUFPL, BUFQ_DEFAULT, BUFQ_FIFO, BUFQ_HI, BUFQ_HOWMANY, BUFQ_LOW, BUFQ_NSCAN,
    BUFQ_NSCAN_N, Buf, BufRef, ByBufhead, ByFreelist, ClusterInfo, Iodone, RESERVE_PAGES,
    RESERVE_SLOTS,
};
pub use kernel::fs::bufq::{Bufq, BufqRef, bufq_done, bufq_quiesce, bufq_restart};
pub use kernel::fs::physio::minphys;

/// The members `bsd`'s drivers and file systems reach as the C's pointers (`b_data`,
/// `b_saveaddr`, `b_proc`) or as `bsd`'s vnode (`b_vp`), over the kernel's buffer header,
/// whose words they are.
pub trait BufLegacy {
    /// `bp->b_data`: the address of the buffer's bytes, NULL when it is not mapped.
    fn data_ptr(&self) -> *mut u8;
    /// The buffer's data: `b_bcount` bytes at `b_data`.
    ///
    /// # Safety
    ///
    /// The caller owns the buffer (it is `B_BUSY` for the caller, as [`bread`], [`getblk`] and
    /// [`geteblk`] return it, its token parked in it), the buffer is mapped (`b_data` is not
    /// NULL) and no other slice of it is alive.
    #[allow(clippy::mut_from_ref)] // the B_BUSY owner's view, as the C's b_data
    unsafe fn data(&self) -> &mut [u8];
}

impl BufLegacy for Buf {
    fn data_ptr(&self) -> *mut u8 {
        ptr::with_exposed_provenance_mut(self.data_addr())
    }

    unsafe fn data(&self) -> &mut [u8] {
        let len = usize::try_from(self.bcount()).unwrap_or(0);
        // SAFETY: this is the legacy hole N7 closes (D-N5.1-1), not a proof. What holds: for
        // a cache buffer, `b_data` is the address of the view its token holds
        // (`BufRef::set_view` exposed it), `b_bufsize >= b_bcount` bytes the parked token
        // keeps mapped until it is consumed, and the caller, the `B_BUSY` owner by the C's
        // rule, takes no other slice of it meanwhile. What does not: for any other buffer
        // `b_data` is whatever its owner set (`set_data_ptr`: a driver's DMA buffer, or
        // physio's window or bounce), and physio's window is user memory shared with the
        // process by design (the C's semantics), which may write it while a driver holds
        // this `&mut [u8]` (`vnd.rs`'s copy through it, `svnd`): an aliasing Rust cannot
        // rule out here; the C has the same race. Until N7 gives the drivers the token's view
        // (and physio's window no slice at all), the callers keep the C's protocol.
        unsafe { core::slice::from_raw_parts_mut(self.data_ptr(), len) }
    }
}

/// The busy buffer `bp` as the C's `struct buf *`: valid until its token is consumed
/// (`brelse`, `bwrite`, `biodone`), the `B_BUSY` owner's rule `bsd`'s callers keep
/// (D-N5.1-1). The caller holds the token or it is parked in `bp`. Private: [`lend`] (the
/// token in hand, parked next) is its only user.
fn legacy_ref(bp: &Buf) -> &'static Buf {
    let p: *const Buf = bp;
    // SAFETY: `bp` is busy and its token is the caller's or parked in it (each caller's own
    // state, above). Either `bp` is a `bufpl` item an owning list keeps (`bufhead`,
    // physio's own, or the kernel softraid's: a discipline's list of its ccbs' headers and
    // `sr_rw`'s own) and that token holds a counted link to it: the
    // owner refuses to free a counted element (`hal::ds::owned`'s I4) and a pool item never
    // moves, so the item stays at this address, initialised, while the token lives, parked
    // or held. Or no list owns it, and then it is a buffer a driver embeds, which is
    // `'static` already: only `BufRef::foreign` makes a token of a buffer no list owns and
    // only `Member::of_static` queues one, and both take a `&'static Buf`. The reference is
    // shared, and every member is an atomic or a lock (`Buf` is `Sync`). Its `'static`
    // outlives the token: the bound is the legacy protocol's, the C's rule that a `struct buf
    // *` is used by the `B_BUSY` owner only, until it gives the buffer back (`brelse`,
    // `biodone`), which every caller in `bsd` keeps as LZ's and the C's code did; a use after
    // that is the C's use-after-release, which this boundary does not make impossible
    // (D-N5.1-1, option (a), paid at N7 when the drivers hold tokens).
    unsafe { &*p }
}

/// Lends the buffer of `t` to legacy code: the token is parked in the buffer and the buffer
/// given as `&'static Buf` ([`legacy_ref`]; a driver's own buffer is `'static` already).
pub fn lend(t: BufRef) -> &'static Buf {
    let bp = match t.foreign_buf() {
        Some(bp) => bp,
        None => legacy_ref(t.buf()),
    };
    Buf::park(t);
    bp
}

/// The token of the busy buffer legacy code gives back: the one parked in it, else (a
/// driver's own buffer, idle) a new one, which makes it busy.
pub fn token_of(bp: &'static Buf) -> BufRef {
    match bp.take_parked() {
        Some(t) => t,
        None => BufRef::foreign(bp),
    }
}

/// `bufinit()`: the cache over the machine's memory (`physmem`).
pub fn bufinit() {
    bio::bufinit(PHYSMEM.load(Ordering::Relaxed));
}

/// `bwrite(bp)`: writes the busy buffer; a synchronous write waits and releases it.
pub fn bwrite(bp: &'static Buf) -> Result<(), Errno> {
    bio::bwrite(token_of(bp))
}

/// `brelse(bp)`: releases the busy buffer to the cache (its parked token taken back in the
/// cache's own section, [`token_of`]'s fast path).
pub fn brelse(bp: &'static Buf) {
    if !bio::brelse_parked(bp) {
        bio::brelse(BufRef::foreign(bp));
    }
}

/// `geteblk(size)`: an empty, disassociated busy buffer.
pub fn geteblk(size: usize) -> &'static Buf {
    lend(bio::geteblk(size))
}

/// `buf_daemon(arg)`: the cleaner kthread's body.
pub fn buf_daemon(_arg: *mut c_void) {
    bio::buf_daemon()
}

/// `biowait(bp)`: waits for the I/O of the busy buffer (its token parked in it by the
/// driver's `biodone`) and gives its error value.
pub fn biowait(bp: &'static Buf) -> Result<(), Errno> {
    bio::biowait_buf(bp)
}

/* </CODE> */

/* <TESTS> */
#[cfg(test)]
mod tests {
    use std::boxed::Box;

    use super::*;

    /// A driver's own buffer goes through the legacy protocol: made busy by its first
    /// `token_of`, parked by `lend`, taken back and idle again.
    #[test]
    fn a_drivers_buffer_is_lent_and_taken_back() {
        let bp: &'static Buf = Box::leak(Box::new(Buf::new()));
        assert!(!bp.is_held());
        let t = token_of(bp);
        assert!(bp.is_held() && !bp.is_parked());
        let again = lend(t);
        assert!(core::ptr::eq(again, bp));
        assert!(bp.is_parked());
        let t = token_of(bp);
        assert!(!bp.is_parked());
        t.release_unlocked();
        assert!(!bp.is_held());
    }
}
/* </TESTS> */
