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
 *
 * Copyright (c) 1997 Charles D. Cranor and Washington University.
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
 * 3. All advertising materials mentioning features or use of this software
 *    must display the following acknowledgement:
 *      This product includes software developed by Charles D. Cranor and
 *      Washington University.
 * 4. The name of the author may not be used to endorse or promote products
 *    derived from this software without specific prior written permission.
 *
 * THIS SOFTWARE IS PROVIDED BY THE AUTHOR ``AS IS'' AND ANY EXPRESS OR
 * IMPLIED WARRANTIES, INCLUDING, BUT NOT LIMITED TO, THE IMPLIED WARRANTIES
 * OF MERCHANTABILITY AND FITNESS FOR A PARTICULAR PURPOSE ARE DISCLAIMED.
 * IN NO EVENT SHALL THE AUTHOR BE LIABLE FOR ANY DIRECT, INDIRECT,
 * INCIDENTAL, SPECIAL, EXEMPLARY, OR CONSEQUENTIAL DAMAGES (INCLUDING, BUT
 * NOT LIMITED TO, PROCUREMENT OF SUBSTITUTE GOODS OR SERVICES; LOSS OF USE,
 * DATA, OR PROFITS; OR BUSINESS INTERRUPTION) HOWEVER CAUSED AND ON ANY
 * THEORY OF LIABILITY, WHETHER IN CONTRACT, STRICT LIABILITY, OR TORT
 * (INCLUDING NEGLIGENCE OR OTHERWISE) ARISING IN ANY WAY OUT OF THE USE OF
 * THIS SOFTWARE, EVEN IF ADVISED OF THE POSSIBILITY OF SUCH DAMAGE.
 *
 * from: Id: uvm_vnode.h,v 1.1.2.4 1997/10/03 21:18:24 chuck Exp
 */
/*
 * Copyright (c) 1997 Charles D. Cranor and Washington University.
 * Copyright (c) 1991, 1993
 *      The Regents of the University of California.
 * Copyright (c) 1990 University of Utah.
 *
 * All rights reserved.
 *
 * This code is derived from software contributed to Berkeley by
 * the Systems Programming Group of the University of Utah Computer
 * Science Department.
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
 *      @(#)vnode_pager.c       8.8 (Berkeley) 2/13/94
 * from: Id: uvm_vnode.c,v 1.1.2.26 1998/02/02 20:38:07 chuck Exp
 */
/* </LICENSES> */

/* <CODE> */
//! The vnode pager, the `uvm_object` behind a mapped file: `struct uvm_vnode` of
//! `<uvm/uvm_vnode.h>` and `uvm/uvm_vnode.c`. Its pages are read and written through the
//! vnode layer (`VOP_READ`/`VOP_WRITE`, so through the file system and the buffer cache), one
//! page at a time on the way in and a cluster at a time on the way out; an object whose last
//! mapping goes away persists with its pages until the vnode is recycled
//! ([`uvm_vnp_terminate`]).
//!
//! Upstream: sys/uvm/uvm_vnode.h @ 3ce1f3f79392
//! Upstream: sys/uvm/uvm_vnode.c @ 3ce1f3f79392
//! LZ: sys/uvm/uvm_vnode.rs@3c62ede68802
//!
//! NOTE: currently we have to use VOP_READ/VOP_WRITE because they go through the buffer
//! cache and allow I/O in any size. These VOPs use synchronous i/o. [vs. VOP_STRATEGY which
//! can be async, but doesn't go through the buffer cache or allow I/O sizes larger than a
//! block]. we will eventually want to change this. (The C's comment goes on to sketch an
//! async aiodesc interface that was never written.)
//!
//! ## Deviations
//! - `uvn_attach` of a block device needs the device switch (`bdevsw[].d_type`, `DIOCGPART`
//!   through `d_ioctl`, `conf.c`): reported, and the attach fails (NULL) as for a device that
//!   is not a disk.
//! - `uvm_vnp_sync(NULL)` is `uvm_vnp_sync(None)`, a mount named by its identity
//!   ([`VnodeOps::mount_id`]); `uvm_vnp_uncache` returns `bool`.
//! - A page that a raw transfer may have written to while it was on its way to the file stays
//!   dirty (`VmPage::writeback_begins`, `VmPage::writeback_ends`); the C takes it for clean
//!   (docs/OPENBSD_BUGS.md row 1057).
//! - `UVM_PAGE_OWN` is not configured; the `DEBUG` printfs are compiled out as in C.
//! - A thread that holds a vnode lock across a user copy (`fs::vnops::CopyBackout`) never
//!   waits here: a get with `PGO_NOWAIT`, which only its faults pass, answers
//!   `VM_PAGER_AGAIN` for a page another thread has busy and for an object whose I/O is being
//!   waited for (`UVM_VNODE_IOSYNC`). The C sleeps on both (uvm_vnode.c:1047, :1154): the page
//!   may be msync(2)'s, on its way to a vnode whose lock is held by a third thread that wants
//!   this one's (row 1028 of docs/OPENBSD_BUGS.md). Nor does it read a page that a process
//!   serves (FUSE, NFS): `VM_PAGER_SERVED`, before anything is allocated (row 1080).
//! - A get that finds no free page waits for one with the object's lock let go of, as the
//!   aobj's does, and looks for the page again; the C's sleeps with the lock held
//!   (uvm_vnode.c:1031-1035; row 1081 of docs/OPENBSD_BUGS.md). With `PGO_NOWAIT` it answers
//!   `VM_PAGER_AGAIN`, as for a busy page: the pages there are may be dirty ones of the vnode
//!   that the caller holds locked, which the page daemon cannot write until it lets go.
//! - A put does not wait for the vnode's lock with its pages busy. The C's does
//!   (uvm_vnode.c:705, :1226), while ftruncate(2) of the same file holds that lock and waits
//!   for those pages (:672): a process that truncates a file while another msync(2)s it hangs
//!   both for ever (row 1050 of docs/OPENBSD_BUGS.md). [`uvn_flush`] asks for the lock with
//!   `PGO_NOWAIT`; when it is another's the pages are let go, dirty as they were, and the
//!   flush waits for the lock holding nothing (`VnodeHold`) and, with it, looks at the same
//!   offset again: the page may be gone by then, or past the file's end. The lock is kept for
//!   the next put, so a put is made again once at most, however many others want the vnode.
//!   A caller that holds the vnode locked says so (`PGO_VNLOCKED`,
//!   [`uvm_vnp_terminate`]) and takes no lock at all, as in the C. So a busy page may come
//!   back still dirty, and a flush with `PGO_SYNCIO` waits for the page itself and looks
//!   again, where the C waits for the object's I/O count; a page being read in (`PG_FAKE`) is
//!   still the C's.
//!
//!   The order that gives: the vnode's lock, then the object's, then a busy page. A flush
//!   waits for the vnode's lock with neither of the others, no page of another object, and no
//!   map lock: `uvm_map_clean`, the only caller with a map, has marked it busy and unlocked
//!   it, as the C's, so the process's faults go on but for those that have to change the map
//!   (the first write to private memory, a stack that grows), which wait with its other
//!   changes; one made with a vnode's lock held backs out instead (row 1064). With the
//!   vnode's lock a flush may wait for a busy page, since who has one never waits for the
//!   vnode: a get and a put both ask with `LK_NOWAIT`. The lock is given back when the put it
//!   was taken for is over, well or not, and at the end of the range, which is where a flush
//!   comes whose pages went away meanwhile (`VnodeHold::end`). Of two flushes of one file the
//!   second to reach a page finds it busy and waits for it (`PGO_SYNCIO`, `PGO_FREE`) or
//!   leaves it to the first; one that reaches another page finds the vnode's lock taken, lets
//!   its page go and waits its turn.
//! - A put that finds its vnode being recycled (`VM_PAGER_AGAIN` of a synchronous one) lets its
//!   pages go, dirty, and the flush waits with nothing held until the recycling is over, which
//!   writes and frees them (`vclean`, [`uvm_vnp_terminate`]): it answers when what was dirty is
//!   in the file. A write of the recycling's that fails is reported by it on the console, as in
//!   the C, not by this flush. The C asserts there, or without `DIAGNOSTIC` puts the page again
//!   for ever with the object locked, which the recycling waits for (uvm_vnode.c:723-727; row
//!   1062 of docs/OPENBSD_BUGS.md).
//! - A get of an object that [`uvm_vnp_terminate`] is emptying (`umount -f` of a file still
//!   mapped) answers `VM_PAGER_AGAIN` and is made again when that is over; the C's reads the
//!   vnode without its lock, on the word of `UVM_VNODE_VNISLOCKED`, which is the terminating
//!   thread's. So when its flush ends there is no page left, and it waits for none. The C sets
//!   `UVM_VNODE_IOSYNC` and sleeps until the pages are gone (uvm_vnode.c:474-497): a fault
//!   that brought a page in behind the flush does not free it, so the unmount sleeps for ever,
//!   or, when that page's read failed, leaves the flag set, and the next fault sleeps for ever
//!   with its page busy (row 1063 of docs/OPENBSD_BUGS.md).
//! - What a flush may do because the object is being taken down (write with no lock asked for,
//!   drop a page that cannot be written) it is told by its caller (`PGO_VNLOCKED`, `PGO_LAST`).
//!   The C reads it from the object (`UVM_VNODE_DYING`, `UVM_VNODE_VNISLOCKED`;
//!   uvm_vnode.c:885, :1178), where it is true for everybody: an msync(2), a sync(2) or the
//!   page daemon that is in the middle of its own puts when `umount -f` or revoke(2) gets there
//!   goes on without the vnode's lock, beside the unmount's own writes to the same inode (row
//!   1096 of docs/OPENBSD_BUGS.md). Here it finds the vnode being recycled, and waits for that.
//! - A write that ends before all of it is written has failed. The C asks only whether anything
//!   was, and takes the rest for clean: past the writer's `RLIMIT_FSIZE`, which cuts the write
//!   of a cluster in the middle (`vn_fsizechk`), it is lost without a word (uvm_vnode.c:1255;
//!   row 1097). Here it stays dirty while the object lives.
//! - A page that could not be written stays dirty, and the flush says so: msync(2) answers
//!   `EIO` (`uvm_map_clean`), an `MS_INVALIDATE` frees no such page, and the next flush, the
//!   page daemon or the next sync(2) writes it when the file system can ([`uvm_vnp_sync`] keeps
//!   the object on its list). The C takes every page of a put for clean whatever came of it,
//!   and answers `TRUE`: the data is lost without a word (uvm_vnode.c:760-769, :796; row 1065
//!   of docs/OPENBSD_BUGS.md). One page fails the put of its whole cluster, so the pages of one
//!   that failed are written one by one; the flush says that it failed though each of them is
//!   written then, since NFS tells of a write that its server refused at the next one, whatever
//!   that is of, and once. Only at the object's end ([`uvn_detach`] of one that
//!   may not persist, [`uvm_vnp_terminate`]) is a page that cannot be written dropped, with the
//!   C's message: nobody is left who could ask for it, and an unmount ends whatever the disk
//!   answers.
//!
//!   "Written" is what `VOP_WRITE` answers, no more. A file system that leaves the block in the
//!   buffer cache (ffs, but for an `IO_SYNC` write) or with its server (NFS) has answered by the
//!   time that a disk or the server refuses it; the page is clean by then, and the error is told
//!   on the console or at another write of the file, or by nobody, as in the C and as for
//!   write(2).
//! - That last flush alone (`PGO_LAST`) is under nobody's `RLIMIT_FSIZE` (`IO_NOLIMIT`) and
//!   raises no `SIGXFSZ`: who lets go of the object last need not be who stored in it, and there
//!   is no later flush for what his limit leaves out, which the C loses (uvm_vnode.c:1237; row
//!   1098). It makes no file longer: a put ends where the object does, whose size is the file's
//!   while its pages are busy ([`uvn_io`]); it may give a hole of the file its blocks. A flush
//!   for write(2), msync(2), sync(2) or the page daemon keeps the limit, as in the C.
//! - A put says that it is one (`IO_PAGER`): its credential is whoever flushes', and `nfs_write`
//!   sends the pages in the name of who opened the file to write it, where the C makes the
//!   flusher's the file's (uvm_vnode.c:1237, nfs_bio.c:296; row 1099).
//! - The page daemon may drop a page that could not be written, when there are too many of
//!   them (`vm::pdaemon`; row 1086); who has the file mapped is told by a `SIGBUS` or an `EIO`
//!   ([`uvn_give_up`]). The C keeps them until the machine has no memory left. A mapping made
//!   with `__MAP_NOFAULT` asked for no `SIGBUS`: it reads zeroes there from then on, as where its
//!   file has ended.
//! - A write that fails while the machine is going down answers so. The C's sleeps for ever
//!   ("uvndead"), so that no process sees an error of a disk that is gone; but the thread that
//!   writes then is the one that syncs the disks to reboot (uvm_vnode.c:1278-1284; row 1091). A
//!   read, which is a process's fault, still does.
//! - An object counts the references whose holder may store in its pages, for `mount -ur`, which
//!   the C does not refuse for a file that is only mapped to be written ([`uvm_vnp_writable`];
//!   row 1281).
//! - An `EBUSY` that `VOP_WRITE` itself answers is an I/O error; the C takes it for the lock's
//!   (its `KASSERT` says it cannot be) and writes the page again for ever.
//! - `uvn_io` lets go of the net lock only when `NET_LOCK()` took it (a detached holding,
//!   `hal::sync::netlock::held_detached`): one held through a witness cannot be released behind its
//!   owner, so it is `panic(9)`; the C releases the lock whatever holds it. No kernel code
//!   copies to or from a process with such a holding, as `hal::user` asserts in every copy
//!   under `diagnostic`: what is copied is copied in before the lock and out after it.
//! - A flush costs the pages its range has, not the range's length (docs/OPENBSD_BUGS.md, row
//!   999; the redesign below).
//!
//! ## Redesign
//! - The vnode (`struct vnode *u_vnode`, `vp->v_uvm`, and the `VOP_*`, `vget`, `vref`,
//!   `vrele`, `vn_lock` calls on it) -> `&'static dyn VnodeOps`: a trait the vnode implements
//!   (`bsd`'s until N5.2, a bridge; since then `kernel::fs::vnode::Vnode<G>`'s, in
//!   `kernel::fs::subr`: decision 39, the trait stays as API), each method one call;
//!   `VOP_READ`/`VOP_WRITE` take the pager window's bytes as a slice and the offset (a
//!   `UIO_SYSSPACE` uio over them with `curproc`'s credentials). The sequence of `uvn_io` (the net lock let go, the kernel lock, `vn_lock`,
//!   the VOP, the unlocks) is composed here from those one-call methods, the kernel lock
//!   (`hal::sync::klock`, `hal`'s own since N4.5c) and the net lock (`hal::sync::netlock`, `hal`'s own
//!   static since N6.0: the `NetLock` bridge is gone).
//!   `ratecheck`'s clock is `kernel::time::tc`'s `getmicrouptime`, and `rebooting` and its wait
//!   channel `&rebooting` are `kernel::base::reboot`'s (N5.0: the `SysInfo` bridge that read them
//!   through `bsd` is gone; the channel is the same static's address it gave).
//! - `ratecheck(9)` (`kern_time.c`): the pager keeps its own copy for [`uvn_flush`]'s
//!   rate-limited error message, over `getmicrouptime`. The C's
//!   `ratecheck` serializes every caller's `lasttime` under one `ratecheck_mtx` at
//!   `IPL_HIGH` (`kern_time.c` 824-850); here the one call site's `lasttime` (the C's
//!   function-local `static`) sits in a mutex of its own at `IPL_HIGH`, so the same update is
//!   made under a lock, per call site rather than shared.
//! - A `struct uvm_vnode` is a `uvm_vnode_pool` item that is never freed (the vnode keeps it
//!   in `v_uvm` across recycling, as in C): a `hal::mem::pool::PoolArc` of `"uvmvnodes"` leaked
//!   once made (`PoolArc::leak`), so a true `&'static Uvn`, which the map's handle
//!   (`kernel::vm::object::ObjRef::Vnode`) and the vnode hold; no `#[repr(C)]` first-member
//!   cast: the pager functions take the [`Uvn`].
//! - `u_flags`, `u_nio`, `u_size` (\[v\]) are relaxed atomics whose setters assert the
//!   object's lock; `u_wlist` (\[K\]) and `u_syncq` (\[S\]) are `hal::ds::list` entries, the write
//!   list a static list under the kernel lock (asserted where the C asserts it), the sync queue
//!   inside the `hal::sync::rwlock::Rwlocked` that is `uvn_sync_lock` (its `RWL_IS_VNODE` flag is a
//!   witness(4) class, nothing here): the C's `SIMPLEQ_INIT` of the queue becomes taking each
//!   uvn off it as it is synced.
//! - `uvn_get` is two functions: [`uvn_get_locked`] (`PGO_LOCKED`: a witness of either mode,
//!   kept) and [`uvn_get_sync`] (the write witness, consumed: the C returns unlocked).
//!   [`uvn_io`], [`uvn_put`] and [`uvn_flush`] borrow the write witness mutably: the lock let
//!   go and taken again inside (`WriteWitness::unlocked` around the I/O, `sleep` for the
//!   waits).
//! - The pager window of `uvn_io` is a `kernel::vm::pager::PagerWindow`: the tail past what the
//!   read returned is zeroed through its slice, and its drop is `uvm_pagermapout`.
//! - [`uvn_flush`] walks the pages the object has in the range, in the order of their offsets
//!   (`vm::page`'s `uvm_page_first`, one search, then `uvm_page_next`), and searches again,
//!   from the next offset, after what lets go of the object's lock (a page written out, a
//!   wait on a busy one) (docs/OPENBSD_BUGS.md, row 999). The C looks up every page offset of
//!   the range, twice with `PGO_CLEANIT` and the second time under the page queues' mutex:
//!   the length of a file with nothing resident, which its owner chooses. The pages visited,
//!   their order and what is done to each are the C's.
//! - `uvm_vnp_sync` counts the uvns it takes with an atomic increment of `uo_refs`, where the
//!   C changes the count under the kernel lock alone (the other changes of a vnode object's
//!   count are under its lock).

use core::ptr;
use core::sync::atomic::{AtomicI32, AtomicI64, Ordering};

use hal::arch::current::param::{PAGE_SHIFT, PAGE_SIZE};
use hal::cpu::intr::{IPL_HIGH, IPL_NONE};
use hal::ds::list::{List, ListEntry};
use hal::mem::pool::{PR_WAITOK, PoolArc, TypedPool};
use hal::sync::klock::{kernel_assert_locked, kernel_lock, kernel_unlock};
use hal::sync::mutex::Mutexed;
use hal::sync::rwlock::{RW_NOSLEEP, RW_WRITE, Rwlocked, Witness, WriteWitness};
use hal::sync::sleep::{INFSLP, PVM, sched_pause, tsleep_nsec, wakeup};
use hal::vm::param::{round_page, trunc_page};
use sysdefs::base::errno::Errno;
use sysdefs::base::param::MAXBSIZE;
use sysdefs::vm::mman::{PROT_NONE, PROT_READ, PROT_WRITE};

use super::object::{ObjKind, ObjRef, Object, pagewait_relock, slot_page};
use super::page::{
    Owner, PG_BUSY, PG_CLEAN, PG_CLEANCHK, PG_FAKE, PG_WANTED, PQ_ACTIVE, PQ_INACTIVE, VmPage,
    uvm_lock_pageq, uvm_page_first, uvm_page_next, uvm_pagealloc, uvm_pagedeactivate,
    uvm_pagedequeue, uvm_pagefree, uvm_pagelookup, uvm_pagewait,
};
use super::pager::{
    PGO_ALLPAGES, PGO_CLEANIT, PGO_DEACTIVATE, PGO_DOACTCLUST, PGO_FREE, PGO_LOCKED, PGO_NOWAIT,
    PGO_PDFREECLUST, PGO_SYNCIO, PageSlot, UVMPAGER_MAPIN_READ, UVMPAGER_MAPIN_WAITOK,
    UVMPAGER_MAPIN_WRITE, VM_PAGER_AGAIN, VM_PAGER_BAD, VM_PAGER_ERROR, VM_PAGER_OK, VM_PAGER_PEND,
    VM_PAGER_UNLOCK, uvm_pager_put, uvm_pagermapin, uvm_pagermapout,
};
use super::pdaemon::uvm_wait;
use super::types::{VmProt, Voff};
use crate::assert::{kassert, kpanic};
use crate::base::prf::{printf, unported};
use crate::fs::vnode::{IO_NOLIMIT, IO_PAGER};

// u_flags values

/// `UVM_VNODE_VALID`: we are attached to the vnode.
pub const UVM_VNODE_VALID: i32 = 0x001;
/// `UVM_VNODE_CANPERSIST`: we can persist after ref == 0.
pub const UVM_VNODE_CANPERSIST: i32 = 0x002;
/// `UVM_VNODE_DYING`: final detach/terminate in progress.
pub const UVM_VNODE_DYING: i32 = 0x008;
/// `UVM_VNODE_RELKILL`: uvn should be killed by releasepg when final i/o is done.
pub const UVM_VNODE_RELKILL: i32 = 0x010;
/// `UVM_VNODE_WANTED`: someone is waiting for alock, dying, or relkill to clear.
pub const UVM_VNODE_WANTED: i32 = 0x020;
/// `UVM_VNODE_VNISLOCKED`: underlying vnode struct is locked (valid when DYING is true).
pub const UVM_VNODE_VNISLOCKED: i32 = 0x040;
/// `UVM_VNODE_IOSYNC`: I/O sync in progress ... setter sleeps on `&uvn->u_nio`.
pub const UVM_VNODE_IOSYNC: i32 = 0x080;
/// `UVM_VNODE_IOSYNCWANTED`: a process is waiting for the i/o sync to clear so it can do i/o.
pub const UVM_VNODE_IOSYNCWANTED: i32 = 0x100;
/// `UVM_VNODE_WRITEABLE`: uvn has pages that are writeable.
pub const UVM_VNODE_WRITEABLE: i32 = 0x200;

/// Not the C's: changes to the file made in memory were dropped, there being no way to write
/// them and no memory to keep them ([`uvn_give_up`]); until the last mapping goes.
const UVM_VNODE_LOST: i32 = 0x400;

/// `UVM_VNODE_BLOCKED`: any condition that should new processes from touching the vnode
/// \[set WANTED and sleep to wait for it to clear\].
pub const UVM_VNODE_BLOCKED: i32 = UVM_VNODE_DYING | UVM_VNODE_RELKILL;

/// `LK_EXCLUSIVE` (`<sys/lock.h>`): exclusive lock.
pub const LK_EXCLUSIVE: i32 = RW_WRITE;
/// `LK_NOWAIT`: do not sleep to await lock.
pub const LK_NOWAIT: i32 = RW_NOSLEEP;
/// `LK_RECURSEFAIL` (`RW_RECURSEFAIL`): fail if recursive.
pub const LK_RECURSEFAIL: i32 = 0x0080;
/// `LK_RETRY`: vn_lock: retry until locked.
pub const LK_RETRY: i32 = 0x2000;

/// Not the C's, and never seen out of this file: a put with `PGO_NOWAIT` found the vnode's
/// lock another's, and wrote nothing. (`VM_PAGER_AGAIN` is a put of a vnode being recycled.)
const VM_PAGER_VNBUSY: i32 = 100;

/// Not the C's: a put that failed for a reason of its own pages' (no room for their blocks on
/// the file system, or in a quota), which says nothing of other pages.
pub(super) const VM_PAGER_NOSPC: i32 = 101;

/// Not the C's: a get with `PGO_NOWAIT` of a page that a process has to bring
/// ([`VnodeOps::served_by_process`]). Asking again is of no use while the caller has what it
/// may not wait with.
pub(super) const VM_PAGER_SERVED: i32 = 102;

/// Not the C's: a put that failed for a reason that is nobody's but the writer's, or that passes
/// ([`is_the_writers`]): the same pages may be written by another thread, or later, unless this
/// was their object's last flush (`PGO_LAST`), which drops them as after any other error.
const VM_PAGER_WRITER: i32 = 103;

/// Not the C's, and never seen out of this file: the caller of the put has the vnode locked,
/// and referenced ([`VnodeHold`], [`uvm_vnp_terminate`]).
const PGO_VNLOCKED: i32 = 0x1000;

/// Not the C's, and never seen out of this file: the caller is the one that takes the object down
/// ([`uvn_detach`], [`uvm_vnp_terminate`]). It has a reference to the vnode, or keeps it from
/// being used again; and a page that it cannot write goes. The object's own marks
/// (`UVM_VNODE_DYING`) say that somebody does, not who.
const PGO_LAST: i32 = 0x2000;

/// `IO_NOCACHE` (`<sys/vnode.h>`): don't cache the data in the buffer cache.
pub const IO_NOCACHE: i32 = 0x40;

/// `struct uvm_vnode`: the vnode's handle into the VM system.
///
/// Locks: \[I\] immutable after creation, \[K\] kernel lock, \[S\] `uvn_sync_lock`, \[v\]
/// the object's lock.
pub struct Uvn {
    /// `u_obj`: the actual VM object.
    obj: Object,
    /// \[I\] `u_vnode`: pointer back to vnode.
    vnode: &'static dyn VnodeOps,
    /// \[v\] `u_flags`: flags.
    flags: AtomicI32,
    /// \[v\] `u_nio`: number of running I/O requests.
    nio: AtomicI32,
    /// \[v\] The references whose holder may store in the pages ([`ObjRef::Vnode`]).
    writers: AtomicI32,
    /// \[v\] `u_size`: size of object.
    size: AtomicI64,
    /// \[K\] `u_wlist`: list of writeable vnode objs.
    wlist: ListEntry<Uvn>,
    /// \[S\] `u_syncq`: vnode objs due for a "sync".
    syncq: ListEntry<Uvn>,
}

hal::list_adapter!(
    /// `LIST_HEAD(, uvm_vnode) uvn_wlist`, through `u_wlist`.
    UvnWlist: Uvn, wlist
);

hal::list_adapter!(
    /// `SIMPLEQ_HEAD(, uvm_vnode) uvn_sync_q`, through `u_syncq`.
    UvnSyncq: Uvn, syncq
);

impl Uvn {
    /// A new `uvm_vnode` of `vp` (`pool_get(PR_ZERO)`, then `uvm_obj_init(&uvn->u_obj,
    /// &uvm_vnodeops, 0)` and `uvn->u_vnode = vp`): no references, a lock of its own.
    fn new(vp: &'static dyn VnodeOps) -> Self {
        Self {
            obj: Object::new(ObjKind::Vnode, 0),
            vnode: vp,
            flags: AtomicI32::new(0),
            nio: AtomicI32::new(0),
            writers: AtomicI32::new(0),
            size: AtomicI64::new(0),
            wlist: ListEntry::new(),
            syncq: ListEntry::new(),
        }
    }

    /// `u_obj`.
    pub fn object(&self) -> &Object {
        &self.obj
    }

    /// `u_vnode`.
    pub fn vnode(&self) -> &'static dyn VnodeOps {
        self.vnode
    }

    /// `u_flags`.
    pub fn flags(&self) -> i32 {
        self.flags.load(Ordering::Relaxed)
    }

    /// `u_flags = f`, under the object's lock held for writing.
    fn set_flags(&self, f: i32) {
        kassert!(self.obj.write_held());
        self.flags.store(f, Ordering::Relaxed);
    }

    /// `u_flags |= f`, under the lock.
    fn or_flags(&self, f: i32) {
        self.set_flags(self.flags() | f);
    }

    /// `u_flags &= ~f`, under the lock.
    fn clear_flags(&self, f: i32) {
        self.set_flags(self.flags() & !f);
    }

    /// `u_nio`.
    pub fn nio(&self) -> i32 {
        self.nio.load(Ordering::Relaxed)
    }

    /// `u_nio += delta`, under the lock.
    fn add_nio(&self, delta: i32) {
        kassert!(self.obj.write_held());
        self.nio.fetch_add(delta, Ordering::Relaxed);
    }

    /// `u_size`.
    pub fn size(&self) -> Voff {
        self.size.load(Ordering::Relaxed)
    }

    /// `u_size = size`, under the lock.
    fn set_size(&self, size: Voff) {
        kassert!(self.obj.write_held());
        self.size.store(size, Ordering::Relaxed);
    }

    /// The object ends at `size`, its pages past it as they are. Host tests only.
    #[cfg(test)]
    pub(super) fn resize_test(&self, size: Voff) {
        let _w = self.obj.lock().write();
        self.set_size(size);
    }

    /// The object has the marks of [`uvm_vnp_terminate`] at work on it, or not any more. Host
    /// tests only.
    #[cfg(test)]
    pub(super) fn terminating_test(&self, on: bool) {
        let _w = self.obj.lock().write();
        let marks = UVM_VNODE_DYING | UVM_VNODE_VNISLOCKED;
        if on {
            self.or_flags(marks);
        } else {
            self.clear_flags(marks);
        }
    }

    /// How many references may store in the pages.
    fn writers(&self) -> i32 {
        self.writers.load(Ordering::Relaxed)
    }

    /// `writers += delta`.
    fn add_writers(&self, delta: i32) {
        kassert!(self.obj.write_held());
        let n = self.writers() + delta;
        kassert!(n >= 0);
        self.writers.store(n, Ordering::Relaxed);
    }

    /// One of the references that may store in the pages may not any more.
    pub(super) fn stores_no_more(&self) {
        let _w = self.obj.lock().write();
        self.add_writers(-1);
    }

    /// The wait channel of `UVM_VNODE_WANTED` (the uvn's address).
    fn chan(&self) -> *const () {
        ptr::from_ref(self).cast()
    }

    /// The wait channel of `UVM_VNODE_IOSYNC` (`&uvn->u_nio`).
    fn nio_chan(&self) -> *const () {
        ptr::from_ref(&self.nio).cast()
    }

    /// The wait channel of `UVM_VNODE_IOSYNCWANTED` (`&uvn->u_flags`).
    fn flags_chan(&self) -> *const () {
        ptr::from_ref(&self.flags).cast()
    }
}

/// Which way `uvn_io` moves the bytes (`UIO_READ`, `UIO_WRITE`).
#[derive(Clone, Copy, PartialEq, Eq)]
enum UioRw {
    /// `UIO_READ`: from the vnode into the pages.
    Read,
    /// `UIO_WRITE`: from the pages to the vnode.
    Write,
}

/// `enum vtype` (`<sys/vnode.h>`), as `mmap(2)` asks it of a vnode ([`VnodeOps::vtype`]):
/// the vnode's own type (`kernel::fs::vnode`, N5.2).
pub use crate::fs::vnode::Vtype as VType;

/// `uvm_vnode_pool`.
static UVN_POOL: TypedPool<Uvn> = TypedPool::new();
/// `uvn_wlist`: \[K\] writeable uvns.
static UVN_WLIST: List<UvnWlist> = List::new();
/// `uvn_sync_q` inside `uvn_sync_lock`: \[S\] sync'ing uvns.
static UVN_SYNC: Rwlocked<List<UvnSyncq>> = Rwlocked::new("uvnsync", List::new());
/// `lasttime` of `uvn_flush`'s pageout error message (see the module's deviations).
static FLUSH_LASTTIME: Mutexed<(i64, i64)> = Mutexed::new(IPL_HIGH, (0, 0));
/// The same for [`uvn_give_up`]'s.
static GIVEUP_LASTTIME: Mutexed<(i64, i64)> = Mutexed::new(IPL_HIGH, (0, 0));

/// A vnode as the pager needs it (`struct vnode`): implemented by the kernel's vnode
/// (`kernel::fs::vnode::Vnode<G>`, since N5.2; `bsd`'s before), passed as `&'static dyn
/// VnodeOps` (vnodes are never freed) and kept by the [`Uvn`]; each method is one call into
/// the vnode layer. The methods that reach the vnode layer take `&'static self`: its functions
/// take `&'static Vnode`, and the pager only ever holds a vnode so.
pub trait VnodeOps: Sync {
    /// `vp->v_uvm`: the vnode's object, once attached.
    fn uvn(&self) -> Option<&'static Uvn>;
    /// `vp->v_uvm = uvn`.
    fn set_uvn(&self, uvn: &'static Uvn);
    /// `VOP_GETATTR(vp, &vattr, p->p_ucred, p)` for `curproc`: `va_size`.
    fn attr_size(&'static self) -> Result<u64, Errno>;
    /// `vp->v_type == VBLK`.
    fn is_blk(&self) -> bool;
    /// `vp->v_flag & VTEXT`: a running text.
    fn vtext(&self) -> bool;
    /// `vp->v_flag &= ~VTEXT`.
    fn clear_vtext(&self);
    /// `vp->v_mount`'s identity (its address as a number, compared and never followed; 0 for
    /// none).
    fn mount_id(&self) -> usize;
    /// `vref(vp)`.
    fn vref(&'static self);
    /// `vrele(vp)`.
    fn vrele(&'static self);
    /// `vget(vp, flags)`: a reference to the vnode. While it is being recycled, with
    /// `LK_NOWAIT` an error at once; without, one (`ENOENT`) when that is over.
    fn vget(&'static self, flags: i32) -> Result<(), Errno>;
    /// `vn_lock(vp, flags)`.
    fn lock(&'static self, flags: i32) -> Result<(), Errno>;
    /// `VOP_UNLOCK(vp)`.
    fn unlock(&'static self);
    /// `VOP_READ(vp, &uio, ioflag, curproc's cred)` of `buf.len()` bytes at `off` into `buf`
    /// (`UIO_SYSSPACE`): the bytes read (`len - uio_resid`). The vnode is locked.
    fn read(&'static self, off: Voff, buf: &mut [u8], ioflag: i32) -> Result<usize, Errno>;
    /// `VOP_WRITE(vp, &uio, ioflag, curproc's cred)` of `buf` at `off`: the bytes written. The
    /// vnode is locked.
    fn write(&'static self, off: Voff, buf: &[u8], ioflag: i32) -> Result<usize, Errno>;
    /// `vp->v_type` (`mmap(2)`'s checks, `uvm_mmapfile`).
    fn vtype(&self) -> VType;
    /// `iszerodev(vp->v_rdev)`: the device is `/dev/zero` (meaningful for a `VCHR` vnode).
    fn is_zero_device(&self) -> bool;
    /// `VOP_GETATTR(vp, &vattr, p->p_ucred, p)` for `curproc`: `va_flags` (`mmap(2)`'s
    /// `IMMUTABLE | APPEND` check).
    fn attr_flags(&'static self) -> Result<u64, Errno>;
    /// Not the C's: whether a read of the file is answered by a process, which may need a
    /// vnode that the reader has locked: FUSE's daemon, or an NFS server, for all that is
    /// known one of this machine.
    fn served_by_process(&self) -> bool;
}

/// `getmicrouptime()` as `(tv_sec, tv_usec)`.
fn uptime() -> (i64, i64) {
    let tv = crate::time::tc::getmicrouptime();
    (tv.tv_sec, tv.tv_usec)
}

/// `ratecheck(lasttime, mininterval)` (`kern_time.c`): true, and `lasttime` set to now, when
/// at least `mininterval` has passed since `lasttime` or `lasttime` is (0, 0) (so the message
/// is seen at least once, even if interval is huge). The times are `(tv_sec, tv_usec)`.
pub(super) fn ratecheck(lasttime: &Mutexed<(i64, i64)>, mininterval: (i64, i64)) -> bool {
    let tv = uptime();

    let mut last = lasttime.lock();
    // timersub(&tv, lasttime, &delta)
    let mut delta = (tv.0 - last.0, tv.1 - last.1);
    if delta.1 < 0 {
        delta = (delta.0 - 1, delta.1 + 1_000_000);
    }

    // check for 0,0 is so that the message will be seen at least once, even if interval is
    // huge.
    if delta >= mininterval || *last == (0, 0) {
        *last = tv;
        return true;
    }
    false
}

/// `uvn_init`: init pager private data structures: the pool `"uvmvnodes"` (`IPL_NONE`,
/// `PR_WAITOK`). `ENOMEM` when the pool cannot be made, `EBUSY` when it was. The write list
/// and the sync queue need nothing (`uvn_sync_q` is init'd in `uvm_vnp_sync()`).
pub fn uvn_init() -> Result<(), Errno> {
    UVN_POOL.init(IPL_NONE, PR_WAITOK, "uvmvnodes")
}

/// uvn_attach
///
/// attach a vnode structure to a VM object. if the vnode is already attached, then just bump
/// the reference count by one and return the VM object. if not already attached, attach and
/// return the new VM obj. the "accessprot" tells the max access the attaching thread wants to
/// our pages.
///
/// => in fact, nothing should be locked so that we can sleep here.
pub fn uvn_attach(vp: &'static dyn VnodeOps, accessprot: VmProt) -> Option<ObjRef> {
    // if we're mapping a BLK device, make sure it is a disk.
    if vp.is_blk() {
        // bdevsw[major(vp->v_rdev)].d_type != D_DISK, then the size from DIOCGPART through
        // d_ioctl (the disk label's d_secsize * DL_GETPSIZE): the device switch (conf.c).
        let _ = unported!("uvn_attach: bdevsw[].d_type, DIOCGPART (conf.c)");
        return None;
    }

    let used_vnode_size = vp.attr_size().ok()?;

    // make sure that the newsize fits within a vaddr_t
    // XXX: need to revise addressing data types

    if vp.uvn().is_none() {
        let Some(uvn) = UVN_POOL.get_shared(PR_WAITOK, || Uvn::new(vp)) else {
            // PR_WAITOK sleeps for an item; none means the pool was never made.
            return None;
        };
        kernel_assert_locked();
        if vp.uvn().is_none() {
            // The vnode keeps it for good.
            vp.set_uvn(PoolArc::leak(uvn));
        } // else the item goes back to the pool with the handle.
    }

    let uvn = vp.uvn()?;
    let lock = uvn.obj.lock();
    let mut w = lock.write();
    while uvn.flags() & UVM_VNODE_BLOCKED != 0 {
        uvn.or_flags(UVM_VNODE_WANTED);
        let _ = w.sleep(uvn.chan(), PVM, "uvn_attach");
    }

    // now uvn must not be in a blocked state. first check to see if it is already active, in
    // which case we can bump the reference count.
    if uvn.flags() & UVM_VNODE_VALID != 0 {
        // already active?
        // regain vref if we were persisting
        if uvn.obj.refs() == 0 {
            vp.vref();
        }
        uvn.obj.set_refs(uvn.obj.refs() + 1); // bump uvn ref!
    } else {
        // now set up the uvn.
        kassert!(uvn.obj.refs() == 0);
        uvn.obj.set_refs(uvn.obj.refs() + 1);
        uvn.set_flags(UVM_VNODE_VALID | UVM_VNODE_CANPERSIST);
        uvn.nio.store(0, Ordering::Relaxed);
        uvn.set_size(used_vnode_size as Voff);

        // this reference will stay as long as there is a valid mapping of the vnode. dropped
        // when the reference count goes to zero [and we either free or persist].
        vp.vref();
    }

    // if write access, we need to add it to the wlist
    let stores = accessprot & PROT_WRITE != 0;
    if stores {
        uvn.add_writers(1);
    }
    if stores && uvn.flags() & UVM_VNODE_WRITEABLE == 0 {
        uvn.or_flags(UVM_VNODE_WRITEABLE); // we are on wlist!
        kernel_assert_locked();
        UVN_WLIST.insert_head(uvn);
    }

    if uvn.flags() & UVM_VNODE_WANTED != 0 {
        wakeup(uvn.chan());
    }
    drop(w);

    Some(ObjRef::Vnode(uvn, stores))
}

/// uvn_reference
///
/// duplicate a reference to a VM object. Note that the reference count must already be at
/// least one (the passed in reference) so there is no chance of the uvn being killed out
/// here.
///
/// => caller must be using the same accessprot as was used at attach time (`stores`:
///    `PROT_WRITE`)
pub fn uvn_reference(uvn: &Uvn, stores: bool) {
    let _w = uvn.obj.lock().write();
    // DEBUG: the UVM_VNODE_VALID check.
    uvn.obj.set_refs(uvn.obj.refs() + 1);
    uvn.add_writers(stores.into());
}

/// uvn_detach
///
/// remove a reference to a VM object.
///
/// => caller must call with map locked.
/// => this starts the detach process, but doesn't have to finish it (async i/o could still be
///    pending).
/// => `stores`: whether the reference was one that may store in the pages.
pub fn uvn_detach(uvn: &'static Uvn, stores: bool) {
    let uobj = &uvn.obj;
    let lock = uobj.lock();
    let mut w = lock.write();
    uobj.set_refs(uobj.refs() - 1); // drop ref!
    uvn.add_writers(-i32::from(stores));
    if uobj.refs() != 0 {
        // still more refs
        return;
    }
    // nobody is left to be told; who maps the file next has it as it is
    uvn.clear_flags(UVM_VNODE_LOST);

    kernel_lock();
    // get other pointers ...
    let vp = uvn.vnode;

    // clear VTEXT flag now that there are no mappings left (VTEXT is used to keep an active
    // text file from being overwritten).
    vp.clear_vtext();

    'out: {
        // we just dropped the last reference to the uvn. see if we can let it "stick
        // around".
        if uvn.flags() & UVM_VNODE_CANPERSIST != 0 {
            // won't block
            let _ = uvn_flush(uvn, &mut w, 0, 0, PGO_DEACTIVATE | PGO_ALLPAGES);
            break 'out;
        }

        // its a goner!
        uvn.or_flags(UVM_VNODE_DYING);

        // even though we may unlock in flush, no one can gain a reference to us until we
        // clear the "dying" flag [because it blocks attaches]. we will not do that until
        // after we've disposed of all the pages with uvn_flush(). note that before the flush
        // the only pages that could be marked PG_BUSY are ones that are in async pageout by
        // the daemon. (there can't be any pending "get"'s because there are no references to
        // the object).
        let all = PGO_CLEANIT | PGO_FREE | PGO_ALLPAGES;
        let _ = uvn_flush(uvn, &mut w, 0, 0, all | PGO_LAST);

        // given the structure of this pager, the above flush request will create the
        // following state: all the pages that were in the object have either been free'd or
        // they are marked PG_BUSY and in the middle of an async io. If we still have pages
        // we set the "relkill" state, so that in the case the vnode gets terminated we know
        // to leave it alone. Otherwise we'll kill the vnode when it's empty.
        uvn.or_flags(UVM_VNODE_RELKILL);
        // wait on any outstanding io
        while uobj.npages() != 0 && uvn.flags() & UVM_VNODE_RELKILL != 0 {
            uvn.or_flags(UVM_VNODE_IOSYNC);
            let _ = w.sleep(uvn.nio_chan(), PVM, "uvn_term");
        }

        if uvn.flags() & UVM_VNODE_RELKILL == 0 {
            drop(w);
            kernel_unlock();
            return;
        }

        // kill object now. note that we can't be on the sync q because all references are
        // gone.
        if uvn.flags() & UVM_VNODE_WRITEABLE != 0 {
            UVN_WLIST.remove(uvn);
        }
        kassert!(uobj.pages().is_empty());
        let oldflags = uvn.flags();
        uvn.set_flags(0);

        // wake up any sleepers
        if oldflags & UVM_VNODE_WANTED != 0 {
            wakeup(uvn.chan());
        }
    }
    // out:
    drop(w);

    // drop our reference to the vnode.
    vp.vrele();
    kernel_unlock();
}

/// uvm_vnp_terminate: external hook to clear out a vnode's VM
///
/// called in two cases:
///  \[1\] when a persisting vnode vm object (i.e. one with a zero reference count) needs to
///      be freed so that a vnode can be reused. this happens under "getnewvnode" in
///      vfs_subr.c. if the vnode from the free list is still attached (i.e. not VBAD) then
///      vgone is called. as part of the vgone trace this should get called to free the vm
///      object. this is the common case.
///  \[2\] when a filesystem is being unmounted by force (MNT_FORCE, "umount -f") the vgone()
///      function is called on active vnodes on the mounted file systems to kill their data
///      (the vnodes become "dead" ones [see src/sys/miscfs/deadfs/...]). that results in a
///      call here (even if the uvn is still in use -- i.e. has a non-zero reference count).
///      this case happens at "umount -f" and during a "reboot/halt" operation.
///
/// => the caller must XLOCK and VOP_LOCK the vnode before calling us \[protects us from
///    getting a vnode that is already in the DYING state...\]
/// => in case \[2\] the uvn is still alive after this call, but all I/O ops will fail (due to
///    the backing vnode now being "dead"). this will prob. kill any process using the uvn due
///    to pgo_get failing.
pub fn uvm_vnp_terminate(vp: &'static dyn VnodeOps) {
    let Some(uvn) = vp.uvn() else {
        return;
    };
    let uobj = &uvn.obj;
    let lock = uobj.lock();
    let mut w = lock.write();
    if uvn.flags() & UVM_VNODE_VALID == 0 {
        return;
    }

    // must be a valid uvn that is not already dying (because XLOCK protects us from that).
    // DEBUG: the "terminating active vnode" printf.

    // it is possible that the uvn was detached and is in the relkill state [i.e. waiting for
    // async i/o to finish]. we take over the vnode now and cancel the relkill. we want to know
    // when the i/o is done so we can recycle right away. note that a uvn can only be in the
    // RELKILL state if it has a zero reference count.
    if uvn.flags() & UVM_VNODE_RELKILL != 0 {
        uvn.clear_flags(UVM_VNODE_RELKILL); // cancel RELKILL
    }

    // block the uvn by setting the dying flag, and then flush the pages.
    //
    // also, note that we tell I/O that we are already VOP_LOCK'd so that uvn_io doesn't
    // attempt to VOP_LOCK again: through a pager-defined PGO_ constant, as the C's XXXCDC here
    // would have it. the C tells everybody (VNISLOCKED), and others put pages of an active uvn
    // meanwhile (`## Deviations`); here that mark only sends their gets away.
    uvn.or_flags(UVM_VNODE_DYING | UVM_VNODE_VNISLOCKED);

    let all = PGO_CLEANIT | PGO_FREE | PGO_ALLPAGES;
    let _ = uvn_flush(uvn, &mut w, 0, 0, all | PGO_LAST | PGO_VNLOCKED);

    // the flush has written and freed every page, having waited for those that others had busy,
    // and no fault has brought another in behind it (uvn_io). so there is nothing to wait for
    // with an iosync, as the C does, and none is left set (`## Deviations`).
    kassert!(uobj.npages() == 0);

    // done. now we free the uvn if its reference count is zero (true if we are zapping a
    // persisting uvn). however, if we are terminating a uvn with active mappings we let it
    // live ... future calls down to the vnode layer will fail.
    let oldflags = uvn.flags();
    if uobj.refs() != 0 {
        // uvn must live on it is dead-vnode state until all references are gone. restore
        // flags. clear CANPERSIST state.
        uvn.clear_flags(
            UVM_VNODE_DYING | UVM_VNODE_VNISLOCKED | UVM_VNODE_WANTED | UVM_VNODE_CANPERSIST,
        );
    } else {
        // free the uvn now. note that the vref reference is already gone [it is dropped when
        // we enter the persist state].
        if uvn.flags() & UVM_VNODE_IOSYNCWANTED != 0 {
            kpanic(format_args!("uvm_vnp_terminate: io sync wanted bit set"));
        }

        if uvn.flags() & UVM_VNODE_WRITEABLE != 0 {
            UVN_WLIST.remove(uvn);
        }
        uvn.set_flags(0); // uvn is history, clear all bits
    }

    if oldflags & UVM_VNODE_WANTED != 0 {
        wakeup(uvn.chan());
    }
}

/// The number of slots in `uvn_flush`'s cluster array (`MAXBSIZE >> PAGE_SHIFT`).
const FLUSH_PPS: usize = MAXBSIZE >> PAGE_SHIFT;

/// uvn_flush: flush pages out of a uvm object.
///
/// => object locked for writing (`w`), held across (let go and taken again for I/O and
///    waits)
/// => if PGO_CLEANIT is set, we may block (due to I/O). thus, a caller might want to unlock
///    higher level resources (e.g. vm_map) before calling flush.
/// => if PGO_CLEANIT is not set, then we will not block
/// => if PGO_ALLPAGE is set, then all pages in the object are valid targets for flushing.
/// => NOTE: we are allowed to lock the page queues, so the caller must not be holding the
///    lock on them [e.g. pagedaemon had better not call us with the queues locked]
/// => we return TRUE unless we encountered some sort of I/O error: a page that could not be
///    written stays, dirty, unless the object is going (`## Deviations`)
///
/// comment on "cleaning" object and PG_BUSY pages: this routine is holding the lock on the
/// object. the only time that it can run into a PG_BUSY page that it does not own is if some
/// other process has started I/O on the page (e.g. either a pagein, or a pageout). if the
/// PG_BUSY page is being paged in, then it can not be dirty (!PG_CLEAN) because no one has had
/// a chance to modify it yet. if the PG_BUSY page is being paged out then it means that
/// someone else has already started cleaning the page for us (how nice!). in this case, if we
/// have syncio specified, then after we make our pass through the object we need to wait for
/// the other PG_BUSY pages to clear off (i.e. we need to do an iosync). also note that once a
/// page is PG_BUSY it must stay in its object until it is un-busyed.
pub fn uvn_flush(
    uvn: &'static Uvn,
    w: &mut WriteWitness<'_>,
    start: Voff,
    stop: Voff,
    flags: i32,
) -> bool {
    let uobj = &uvn.obj;
    let handle = ObjRef::Vnode(uvn, false);
    let mut flags = flags;
    let mut pps = [PageSlot::Empty; FLUSH_PPS];
    let ps = PAGE_SIZE as Voff;

    kassert!(uobj.write_held());

    // get init vals and determine how we are going to traverse object
    let mut need_iosync = false;
    let mut retval = true; // return value
    let end = round_page(uvn.size() as usize) as Voff;
    let (start, stop) = if flags & PGO_ALLPAGES != 0 {
        (0, end)
    } else {
        (
            trunc_page(start as usize) as Voff,
            (round_page(stop as usize) as Voff).min(end),
        )
    };

    // PG_CLEANCHK: this bit is used by the pgo_mk_pcluster function as a _hint_ as to how up
    // to date the PG_CLEAN bit is. if the hint is wrong it will only prevent us from
    // clustering... it won't break anything. we clear all PG_CLEANCHK bits here, and
    // pgo_mk_pcluster will set them as it syncs PG_CLEAN. This is only an issue if we are
    // looking at non-inactive pages (because inactive page's PG_CLEAN bit is always up to date
    // since there are no mappings). [borrowed PG_CLEANCHK idea from FreeBSD VM]
    //
    // Both loops visit the pages the range has, by offset (the module's Redesign).
    let mut next = uvm_page_first(uobj, start, stop);
    if flags & PGO_CLEANIT != 0 {
        let mut at = next;
        while let Some(pp) = at {
            pp.clear_bits(PG_CLEANCHK);
            at = uvm_page_next(pp, stop);
        }
    }

    let mut hold = VnodeHold::new(uvn.vnode);
    // the pages of a cluster that could not be written are tried one by one, up to this offset.
    let mut alone = 0;
    // the device fails whatever it is asked: the last put did, for no reason of its page's.
    let mut failing = false;
    // locked: both page queues (the guard; dropping it is uvm_unlock_pageq)
    let mut q = uvm_lock_pageq();
    let owner = Owner::Object(uobj);
    while let Some(pp) = next {
        let curoff = pp.offset();
        // handle case where we do not need to clean page (either because we are not clean or
        // because page is not dirty or is busy):
        //
        // NOTE: we are allowed to deactivate a non-wired active PG_BUSY page, but once a
        // PG_BUSY page is on the inactive queue it must stay put until it is !PG_BUSY (so as
        // not to confuse pagedaemon).
        let needs_clean = if flags & PGO_CLEANIT == 0 || pp.flags() & PG_BUSY != 0 {
            if pp.flags() & PG_BUSY != 0
                && flags & (PGO_CLEANIT | PGO_SYNCIO) == (PGO_CLEANIT | PGO_SYNCIO)
            {
                if pp.flags() & PG_FAKE == 0 {
                    // whoever has it may let it go still dirty (`## Deviations`)
                    drop(q);
                    pagewait_relock(pp, uobj, w, "uvn_flsh");
                    q = uvm_lock_pageq();
                    // The same offset again: the object was let go.
                    next = uvm_page_first(uobj, curoff, stop);
                    continue;
                }
                need_iosync = true;
            }
            false
        } else {
            // freeing: nuke all mappings so we can sync PG_CLEAN bit with no race
            if pp.flags() & PG_CLEAN != 0 && flags & PGO_FREE != 0 && pp.flags() & PQ_ACTIVE != 0 {
                hal::vm::pmap::page_protect(&pp.mdpage, PROT_NONE);
            }
            if pp.flags() & PG_CLEAN != 0 && hal::vm::pmap::is_modified(&pp.mdpage) {
                pp.clear_bits(PG_CLEAN);
            }
            pp.set_bits(PG_CLEANCHK);

            pp.flags() & PG_CLEAN == 0
        };

        // if we don't need a clean, deactivate/free pages then cont.
        if !needs_clean {
            if flags & PGO_DEACTIVATE != 0 {
                drop(q);
                uvm_pagedeactivate(pp, owner);
                q = uvm_lock_pageq();
            } else if flags & PGO_FREE != 0 {
                if pp.flags() & PG_BUSY != 0 {
                    drop(q);
                    pagewait_relock(pp, uobj, w, "uvn_flsh");
                    q = uvm_lock_pageq();
                    // The same offset again: the object was let go.
                    next = uvm_page_first(uobj, curoff, stop);
                    continue;
                }
                next = uvm_page_next(pp, stop);
                hal::vm::pmap::page_protect(&pp.mdpage, PROT_NONE);
                // dequeue to prevent lock recursion
                if pp.flags() & (PQ_ACTIVE | PQ_INACTIVE) != 0 {
                    uvm_pagedequeue(&mut q, pp, owner);
                }
                uvm_pagefree(pp, owner);
                continue;
            }
            next = uvm_page_next(pp, stop);
            continue;
        }

        // pp points to a page in the object that we are working on. if it is
        // !PG_CLEAN,!PG_BUSY and we asked for cleaning (PGO_CLEANIT). we clean it now.
        //
        // let uvm_pager_put attempted a clustered page out. note: locked: page queues.
        let mut ppsp = 0;
        let mut npages;
        let result = loop {
            // ReTry:
            pp.set_bits(PG_BUSY);
            // UVM_PAGE_OWN(pp, "uvn_flush"): not configured.
            pp.writeback_begins();
            hal::vm::pmap::page_protect(&pp.mdpage, PROT_READ);
            // no cluster is built where there is room for one page
            npages = if curoff < alone { 1 } else { FLUSH_PPS as i32 };

            let result = uvm_pager_put(
                &handle,
                w,
                pp,
                &mut pps,
                &mut ppsp,
                &mut npages,
                flags | PGO_DOACTCLUST | PGO_NOWAIT | hold.put_flag(),
                start,
                stop,
                q,
            );

            // if we did an async I/O it is remotely possible for the async i/o to complete
            // and the page "pp" be freed or what not before we get a chance to relock the
            // object. Therefore, we only touch it when it won't be freed, RELEASED took care
            // of the rest.
            q = uvm_lock_pageq();

            // VM_PAGER_AGAIN: we are doing async I/O and can't map the pages into kernel memory
            // (pager_map) due to lack of vm space: we drop back to sync I/O. or the vnode is
            // being recycled, which sync I/O finds again.
            if result == VM_PAGER_AGAIN && flags & PGO_SYNCIO == 0 {
                flags |= PGO_SYNCIO;
                continue;
            }
            break result;
        };

        // the vnode is another's, who may be waiting for these pages: they are not busy any
        // more, and as dirty as they were. wait for its lock with nothing held, and keep it
        // for the put that follows. or it is being recycled: when that is over the pages have
        // been written and are gone.
        if result == VM_PAGER_VNBUSY || result == VM_PAGER_AGAIN {
            drop(q);
            hold.lock(w);
            q = uvm_lock_pageq();
            // The same offset again: the object was let go.
            next = uvm_page_first(uobj, curoff, stop);
            continue;
        }

        // the pages could not be written, and uvm_pager_put has let them go, dirty as they were.
        // one page fails its whole cluster, so the cluster's are tried again one by one; not when
        // the device fails them all, which it may take its time to say, unless this is their last
        // chance. a page that fails alone stays dirty, for the next flush; only an object that is
        // going has nowhere to keep it (below).
        //
        // this flush says so though each page is written in the end: the failure may be of a
        // write before these, whose pages are clean by now, and it is told of once (NFS).
        if put_failed(result) {
            retval = false;
            let tried = Voff::from(npages) * ps;
            let last = flags & PGO_LAST != 0;
            let split = npages > 1 && (result != VM_PAGER_ERROR || !failing || last);
            if split {
                alone = curoff + tried;
            } else {
                failing = result == VM_PAGER_ERROR;
            }
            if split || !last {
                drop(q);
                hold.unlock(w);
                w.unlocked(sched_pause); // a put that fails at once never sleeps
                q = uvm_lock_pageq();
                let done = if split { 0 } else { tried };
                next = uvm_page_first(uobj, curoff + done, stop);
                continue;
            }
        } else {
            failing = false;
        }

        // the cleaning operation is now done. finish up. note that on error (!OK, !PEND)
        // uvm_pager_put drops the cluster for us. if success (OK, PEND) then uvm_pager_put
        // returns the cluster to us in ppsp/npages.

        // for pending async i/o if we are not deactivating we can move on to the next page.
        // aiodoned deals with the freeing case for us.
        if result == VM_PAGER_PEND && flags & PGO_DEACTIVATE == 0 {
            next = uvm_page_first(uobj, curoff + ps, stop);
            continue;
        }

        // need to look at each page of the I/O operation, and do what we gotta do.
        for lcv in 0..npages as usize {
            let ptmp = slot_page(pps[ppsp + lcv], "uvn_flush");
            // verify the page didn't get moved
            if result == VM_PAGER_PEND && !ptmp.owned_by_object(uobj) {
                continue;
            }

            // unbusy the page if I/O is done. note that for pending I/O it is possible that
            // the I/O op finished (in which case the page is no longer busy).
            if result != VM_PAGER_PEND {
                if ptmp.flags() & PG_WANTED != 0 {
                    wakeup(ptmp.chan());
                }

                ptmp.clear_bits(PG_WANTED | PG_BUSY);
                // UVM_PAGE_OWN(ptmp, NULL): not configured.
                ptmp.set_bits(PG_CLEANCHK);
                ptmp.writeback_ends();
                if flags & PGO_FREE == 0 {
                    let _ = hal::vm::pmap::clear_modify(&ptmp.mdpage);
                }
            }

            // dispose of page
            if flags & PGO_DEACTIVATE != 0 {
                drop(q);
                uvm_pagedeactivate(ptmp, owner);
                q = uvm_lock_pageq();
            } else if flags & PGO_FREE != 0 && result != VM_PAGER_PEND {
                if result != VM_PAGER_OK {
                    if ratecheck(&FLUSH_LASTTIME, (5, 0)) {
                        printf(format_args!(
                            "uvn_flush: obj={:p}, offset={:#x}.  error during pageout.\n",
                            ptr::from_ref(uobj),
                            pp.offset()
                        ));
                        printf(format_args!(
                            "uvn_flush: WARNING: changes to page may be lost!\n"
                        ));
                    }
                    retval = false;
                }
                hal::vm::pmap::page_protect(&ptmp.mdpage, PROT_NONE);
                // dequeue first to prevent lock recursion
                if ptmp.flags() & (PQ_ACTIVE | PQ_INACTIVE) != 0 {
                    uvm_pagedequeue(&mut q, ptmp, owner);
                }
                uvm_pagefree(ptmp, owner);
            }
        } // end of "lcv" for loop

        // the put that the vnode was locked for is done.
        if hold.locked {
            drop(q);
            hold.unlock(w);
            q = uvm_lock_pageq();
        }

        // The put let go of the object, and the loop above may have freed the pages after pp.
        next = uvm_page_first(uobj, curoff + ps, stop);
    } // end of "pp" for loop

    // done with pagequeues: unlock
    drop(q);
    hold.end(w);

    // now wait for all I/O if required.
    if need_iosync {
        while uvn.nio() != 0 {
            uvn.or_flags(UVM_VNODE_IOSYNC);
            let _ = w.sleep(uvn.nio_chan(), PVM, "uvn_flush");
        }
        if uvn.flags() & UVM_VNODE_IOSYNCWANTED != 0 {
            wakeup(uvn.flags_chan());
        }
        uvn.clear_flags(UVM_VNODE_IOSYNC | UVM_VNODE_IOSYNCWANTED);
    }

    // what the page daemon had to give up is in no file
    retval && (flags & PGO_CLEANIT == 0 || uvn.flags() & UVM_VNODE_LOST == 0)
}

/// uvn_cluster
///
/// we are about to do I/O in an object at offset. this function is called to establish a
/// range of offsets around "offset" in which we can cluster I/O. The object is locked (the
/// caller's witness, `kernel::vm::object::ObjRef::cluster`).
pub fn uvn_cluster(uvn: &Uvn, offset: Voff) -> (Voff, Voff) {
    let loffset = offset;

    kassert!(uvn.obj.write_held());

    if loffset >= uvn.size() {
        kpanic(format_args!("uvn_cluster: offset out of range"));
    }

    // XXX: old pager claims we could use VOP_BMAP to get maxcontig value.
    let end = round_page(uvn.size() as usize) as Voff;
    // past end?
    let hoffset = (loffset + MAXBSIZE as Voff).min(end);
    (loffset, hoffset)
}

/// Not the C's: the lock of a vnode, waited for and kept by a flush for one put, with a
/// reference to the vnode from the first wait to the flush's end. The vnode's lock is before
/// a busy page, as everywhere: while this has it, the flush may wait for one.
struct VnodeHold {
    vn: &'static dyn VnodeOps,
    referenced: bool,
    locked: bool,
}

impl VnodeHold {
    fn new(vn: &'static dyn VnodeOps) -> Self {
        Self {
            vn,
            referenced: false,
            locked: false,
        }
    }

    /// Waits for the lock with nothing held and no page busy: the object's lock (`w`) is let
    /// go meanwhile. A vnode that is being recycled is waited for until that is over, and is
    /// not locked then: `vclean` has had [`uvm_vnp_terminate`] write and free its pages.
    fn lock(&mut self, w: &mut WriteWitness<'_>) {
        kassert!(!self.locked);
        w.unlocked(|| {
            if !self.referenced && self.vn.vget(0).is_err() {
                return;
            }
            self.referenced = true;
            self.locked = with_kernel_lock(|| self.vn.lock(LK_EXCLUSIVE | LK_RECURSEFAIL).is_ok());
        });
    }

    /// What tells a put of the lock.
    fn put_flag(&self) -> i32 {
        if self.locked { PGO_VNLOCKED } else { 0 }
    }

    /// Lets the vnode's lock go, and the object's (`w`) meanwhile.
    fn unlock(&mut self, w: &mut WriteWitness<'_>) {
        if self.locked {
            self.locked = false;
            w.unlocked(|| with_kernel_lock(|| self.vn.unlock()));
        }
    }

    /// The flush is over: the lock, if no put took it, and the reference.
    fn end(mut self, w: &mut WriteWitness<'_>) {
        self.unlock(w);
        if self.referenced {
            w.unlocked(|| self.vn.vrele());
        }
    }
}

/// Whether a put's answer is that its pages could not be written (not that somebody was in the
/// way, nor that they are past the end of the file, where there is nothing to write).
fn put_failed(result: i32) -> bool {
    cannot_write(result) || result == VM_PAGER_WRITER
}

/// [`put_failed`], and for a reason of the pages' or of where they go: nobody can write them.
pub(super) fn cannot_write(result: i32) -> bool {
    matches!(result, VM_PAGER_ERROR | VM_PAGER_NOSPC)
}

/// Whether a write that answered `e` says nothing of its pages nor of the disk (or the server)
/// that they go to: it was the writer's limit on the size of a file (`EFBIG`: a page is within
/// its file, so no file system's own), a signal for him, or a lock that he has already; or there
/// was no memory just then. What a server says of who may write (`EACCES`, `EPERM`) is not among
/// them: whoever flushes, it is asked in the name of who opened the file (`IO_PAGER`).
fn is_the_writers(e: Errno) -> bool {
    use Errno::{EAGAIN, EDEADLK, EFBIG, EINTR, ENOBUFS, ENOMEM, ERESTART};
    matches!(
        e,
        EFBIG | EINTR | ERESTART | EDEADLK | ENOMEM | ENOBUFS | EAGAIN
    )
}

/// Not the C's: frees `pages` of `uvn`, dirty and not busy, which could not be written, and
/// with them what was stored in them. For the page daemon, when such pages take more memory
/// than there is to spare (`vm::pdaemon`, row 1086 of docs/OPENBSD_BUGS.md); the pages freed.
///
/// Who has the file mapped hears of it: the file is not what they left there, so from now on,
/// until the last mapping goes, a page that is not in memory cannot be had (the fault's `EIO`,
/// a process's `SIGBUS`), and msync(2) answers `EIO`.
pub(super) fn uvn_give_up(
    uvn: &Uvn,
    w: &WriteWitness<'_>,
    pages: impl Iterator<Item = &'static VmPage>,
) -> i64 {
    uvn.obj.check_witness(w.lock_id(), "uvn_give_up");
    let mut freed = 0;
    for pg in pages {
        kassert!(pg.flags() & (PG_BUSY | PG_CLEAN) == 0);
        if pg.is_held() {
            continue; // wired meanwhile, or a transfer's: it stays, dirty
        }
        hal::vm::pmap::page_protect(&pg.mdpage, PROT_NONE);
        uvm_pagefree(pg, Owner::Object(&uvn.obj));
        freed += 1;
    }
    if freed == 0 {
        return 0;
    }
    if uvn.obj.refs() != 0 {
        uvn.or_flags(UVM_VNODE_LOST);
    }
    if ratecheck(&GIVEUP_LASTTIME, (5, 0)) {
        printf(format_args!(
            "pagedaemon: obj={:p}: no room for its pages in the file, nor in memory; changes lost\n",
            ptr::from_ref(&uvn.obj)
        ));
    }
    freed
}

/// uvn_put: flush page data to backing store.
///
/// => object locked for writing (`w`), let go around the I/O
/// => prefer map unlocked (not required)
/// => flags: PGO_SYNCIO -- use sync. I/O; PGO_NOWAIT -- VM_PAGER_VNBUSY rather than wait for
///    the vnode's lock (not the C's)
/// => note: caller must set PG_CLEAN and pmap_clear_modify (if needed)
/// => XXX: currently we use VOP_READ/VOP_WRITE which are only sync. [thus we never do async
///    i/o! see iodone comment]
pub fn uvn_put(
    uvn: &Uvn,
    w: &mut WriteWitness<'_>,
    pps: &[PageSlot],
    npages: i32,
    flags: i32,
) -> i32 {
    kassert!(uvn.obj.write_held());

    // Unless we're recycling this vnode, grab a reference to it to prevent it from being
    // recycled from under our feet. This also makes sure we can don't panic if we end up in
    // uvn_vnp_uncache() as a result of the I/O operation as that function assumes we hold a
    // reference.
    //
    // If the vnode is in the process of being recycled by someone else, grabbing a reference
    // will fail. In that case the pages will already be written out by whoever is cleaning
    // the vnode, so simply return VM_PAGER_AGAIN such that we skip these pages.
    //
    // A flush that kept the vnode's lock has its own (`PGO_VNLOCKED`): whoever recycles the
    // vnode waits for that lock. So has the thread that takes the object down (`PGO_LAST`); the
    // C asks whether anybody does.
    let referenced = flags & (PGO_LAST | PGO_VNLOCKED) != 0;
    if !referenced && uvn.vnode.vget(LK_NOWAIT).is_err() {
        return VM_PAGER_AGAIN;
    }

    let retval = uvn_io(uvn, w, &pps[..npages as usize], flags, UioRw::Write);

    // what is known of the pages now. of a cluster without room for some page nothing is, until
    // each has been tried.
    if cannot_write(retval) && (npages == 1 || retval == VM_PAGER_ERROR) {
        for &slot in &pps[..npages as usize] {
            slot_page(slot, "uvn_put").writeback_failed();
        }
    }

    if !referenced {
        uvn.vnode.vrele();
    }

    retval
}

/// uvn_get with PGO_LOCKED: get the pages that are already resident and unbusy; the object
/// is locked in either mode (`w`) and stays locked.
///
/// => NOTE: offset is the offset of pps[0], _NOT_ pps[centeridx]
/// => NOTE: caller must check for released pages!!
#[allow(clippy::too_many_arguments, reason = "the C's signature")]
pub fn uvn_get_locked(
    uvn: &Uvn,
    w: &impl Witness,
    offset: Voff,
    pps: &mut [PageSlot],
    npagesp: &mut i32,
    centeridx: i32,
    _advice: i32,
    flags: i32,
) -> i32 {
    let uobj = &uvn.obj;
    let ps = PAGE_SIZE as Voff;
    uobj.check_witness(w.lock_id(), "uvn_get");
    kassert!(flags & PGO_LOCKED != 0);

    // step 1: handled the case where fault data structures are locked.
    //
    // gotpages is the current number of pages we've gotten (which we pass back up to caller
    // via *npagesp.
    let mut gotpages = 0;

    // step 1a: get pages that are already resident. only do this if the data structures are
    // locked (i.e. the first time through).
    let mut done = true; // be optimistic

    kassert!(pps.len() >= *npagesp as usize);
    for (lcv, slot) in pps.iter_mut().enumerate().take(*npagesp as usize) {
        let off = offset.wrapping_add(lcv as Voff * ps);
        // do we care about this page? if not, skip it
        if slot.is_dontcare() {
            continue;
        }

        // lookup page; to be useful must get a non-busy page
        let Some(ptmp) = uvm_pagelookup(uobj, off).filter(|p| p.flags() & PG_BUSY == 0) else {
            if lcv as i32 == centeridx {
                // need to do a wait or I/O!
                done = false;
            }
            if flags & PGO_ALLPAGES != 0 {
                done = false;
                break;
            }
            continue;
        };

        // useful page: busy it and plug it in our result array
        *slot = PageSlot::Page(ptmp);
        gotpages += 1;
    }

    // XXX: given the "advice", should we consider async read-ahead? XXX: fault current does
    // deactivate of pages behind us. is this good (other callers might now).
    //
    // XXX: read-ahead currently handled by buffer cache (bread) level. XXX: no async i/o
    // available. XXX: so we don't do anything now.

    // step 1c: now we've either done everything needed or we to unlock and do some waiting
    // or I/O.
    *npagesp = gotpages; // let caller know
    if done { VM_PAGER_OK } else { VM_PAGER_UNLOCK }
}

/// uvn_get without PGO_LOCKED: get pages (synchronously) from backing store. The object is
/// locked for writing (`w`) and comes back unlocked.
///
/// => prefer map unlocked (not required)
/// => flags: PGO_ALLPAGES: get all of the pages; PGO_NOWAIT: VM_PAGER_AGAIN rather than wait
///    for another thread, VM_PAGER_SERVED rather than ask a process for a page (not the C's:
///    `## Deviations`)
/// => NOTE: offset is the offset of pps[0], _NOT_ pps[centeridx]
/// => NOTE: caller must check for released pages!!
#[allow(clippy::too_many_arguments, reason = "the C's signature")]
pub fn uvn_get_sync(
    uvn: &'static Uvn,
    w: WriteWitness<'_>,
    offset: Voff,
    pps: &mut [PageSlot],
    npagesp: &mut i32,
    centeridx: i32,
    _access_type: VmProt,
    _advice: i32,
    flags: i32,
) -> i32 {
    let uobj = &uvn.obj;
    let lock = uobj.lock();
    let ps = PAGE_SIZE as Voff;
    uobj.check_witness(w.lock_id(), "uvn_get");
    kassert!(uobj.write_held());
    kassert!(flags & PGO_LOCKED == 0);

    let owner = Owner::Object(uobj);
    let mut w = w;
    // step 2: get non-resident or busy pages. data structures are unlocked.
    //
    // XXX: because we can't do async I/O at this level we get things page at a time
    // (otherwise we'd chunk). the VOP_READ() will do async-read-ahead for us at a lower level.
    kassert!(pps.len() >= *npagesp as usize);
    for (lcv, slot) in pps.iter_mut().enumerate().take(*npagesp as usize) {
        let off = offset.wrapping_add(lcv as Voff * ps);

        // skip over pages we've already gotten or don't want
        // skip over pages we don't _have_ to get
        if !slot.is_empty() || (lcv as i32 != centeridx && flags & PGO_ALLPAGES == 0) {
            continue;
        }

        // we have yet to locate the current page (pps[lcv]). we first look for a page that is
        // already at the current offset. if we fine a page, we check to see if it is busy or
        // released. if that is the case, then we sleep on the page until it is no longer busy
        // or released and repeat the lookup. if the page we found is neither busy nor
        // released, then we busy it (so we own it) and plug it into pps[lcv]. this breaks the
        // following while loop and indicates we are ready to move on to the next page in the
        // "lcv" loop above.
        //
        // if we exit the while loop with pps[lcv] still empty, then it means that we allocated
        // a new busy/fake/clean page ptmp in the object and we need to do I/O to fill in the
        // data.
        let ptmp: &'static VmPage = loop {
            // top of "pps" while loop
            // look for a current page
            let Some(ptmp) = uvm_pagelookup(uobj, off) else {
                // the file may not have what was stored there (`uvn_give_up`)
                if uvn.flags() & UVM_VNODE_LOST != 0 {
                    return VM_PAGER_ERROR;
                }

                // the read would wait for a process, and the process maybe for the caller
                if flags & PGO_NOWAIT != 0 && uvn.vnode.served_by_process() {
                    return VM_PAGER_SERVED;
                }

                // nope? allocate one now (if we can)
                let Some(ptmp) = uvm_pagealloc(owner, off, 0) else {
                    // out of RAM?
                    if flags & PGO_NOWAIT != 0 {
                        return VM_PAGER_AGAIN; // as for a busy page
                    }
                    // The daemon may need this object to free any (`## Deviations`).
                    drop(w);
                    uvm_wait("uvn_getpage");
                    w = lock.write();
                    // goto top of pps while loop
                    continue;
                };
                ptmp.set_vnode_object(uvn);
                // got new page ready for I/O. break pps while loop. pps[lcv] is still empty.
                break ptmp;
            };

            // page is there, see if we need to wait on it
            if ptmp.flags() & PG_BUSY != 0 {
                if flags & PGO_NOWAIT != 0 {
                    return VM_PAGER_AGAIN; // the caller waits once it holds no vnode lock
                }
                uvm_pagewait(ptmp, owner, w, "uvn_get");
                w = lock.write();
                continue; // goto top of pps while loop
            }

            // if we get here then the page has become resident and unbusy between steps 1 and
            // 2. we busy it now (so we own it) and set pps[lcv] (so that we exit the while
            // loop).
            ptmp.set_bits(PG_BUSY);
            // UVM_PAGE_OWN(ptmp, "uvn_get2"): not configured.
            *slot = PageSlot::Page(ptmp);
            break ptmp;
        };

        // if we own the a valid page at the correct offset, pps[lcv] will point to it.
        // nothing more to do except go to the next page.
        if !slot.is_empty() {
            continue; // next lcv
        }

        // we have a "fake/busy/clean" page that we just allocated. do I/O to fill it with
        // valid data. the vnode's lock is never waited for (LK_NOWAIT); a caller that may not
        // wait at all does not wait for the object's other I/O or a pager window either.
        let ioflags = if flags & PGO_NOWAIT != 0 {
            PGO_NOWAIT
        } else {
            PGO_SYNCIO | PGO_NOWAIT
        };
        let result = uvn_io(uvn, &mut w, &[PageSlot::Page(ptmp)], ioflags, UioRw::Read);

        // I/O done. AGAIN is the vnode's lock, another's (or, with PGO_NOWAIT, any wait).
        if result != VM_PAGER_OK {
            if ptmp.flags() & PG_WANTED != 0 {
                wakeup(ptmp.chan());
            }

            ptmp.clear_bits(PG_WANTED | PG_BUSY);
            // UVM_PAGE_OWN(ptmp, NULL): not configured.
            uvm_pagefree(ptmp, owner);
            drop(w);
            return result;
        }

        // we got the page! clear the fake flag (indicates valid data now in page) and plug
        // into our result array. note that page is still busy.
        //
        // it is the callers job to:
        // => check if the page is released
        // => unbusy the page
        // => activate the page

        // data is valid ...
        ptmp.clear_bits(PG_FAKE);
        let _ = hal::vm::pmap::clear_modify(&ptmp.mdpage); // ... and clean
        *slot = PageSlot::Page(ptmp);
    }

    drop(w);
    VM_PAGER_OK
}

/// `f` with the kernel lock held and the net lock let go of: this process may already have
/// the NET_LOCK(), if we faulted in copyin() or copyout() in the network stack (a detached
/// holding: `NET_LOCK()`'s, which `NET_UNLOCK()` may release; a witness's is never let go
/// behind it).
fn with_kernel_lock<R>(f: impl FnOnce() -> R) -> R {
    let netunlocked = hal::sync::netlock::held_detached();
    if netunlocked {
        hal::sync::netlock::unlock();
    } else if hal::sync::netlock::write_held() {
        // Held through a witness, which cannot be let go behind its owner (the C releases it
        // whatever holds it). No user copy is made with such a holding, as `hal::user`
        // asserts: a panic here rather than a silent deadlock with the vnode lock.
        kpanic(format_args!(
            "uvn_io: the net lock held through a witness across a page fault"
        ));
    }
    kernel_lock();
    let r = f();
    kernel_unlock();
    if netunlocked {
        hal::sync::netlock::lock();
    }
    r
}

/// uvn_io: do I/O to a vnode
///
/// => object locked for writing (`w`); let go during the I/O, taken again before returning
/// => prefer map unlocked (not required)
/// => flags: PGO_SYNCIO -- use sync. I/O
/// => XXX: currently we use VOP_READ/VOP_WRITE which are only sync. [thus we never do async
///    i/o! see iodone comment]
fn uvn_io(uvn: &Uvn, w: &mut WriteWitness<'_>, pps: &[PageSlot], flags: i32, rw: UioRw) -> i32 {
    let lkflags = if flags & PGO_NOWAIT != 0 {
        LK_NOWAIT
    } else {
        0
    };
    let npages = pps.len();

    kassert!(uvn.obj.write_held());

    // init values
    let waitok = flags & PGO_SYNCIO != 0;
    let vn = uvn.vnode;
    let file_offset = slot_page(pps[0], "uvn_io").offset();

    // check for sync'ing I/O.
    loop {
        // the vnode is being recycled by the thread that has it locked: a get is made again
        // when that is over, as one that finds the lock taken (`## Deviations`).
        if rw == UioRw::Read && uvn.flags() & UVM_VNODE_VNISLOCKED != 0 {
            return VM_PAGER_AGAIN;
        }
        if uvn.flags() & UVM_VNODE_IOSYNC == 0 {
            break;
        }
        if !waitok {
            return VM_PAGER_AGAIN;
        }
        uvn.or_flags(UVM_VNODE_IOSYNCWANTED);
        let _ = w.sleep(uvn.flags_chan(), PVM, "uvn_iosync");
    }

    // check size
    if file_offset >= uvn.size() {
        return VM_PAGER_BAD;
    }

    // first try and map the pages in (without waiting)
    let mapinflags = if rw == UioRw::Read {
        UVMPAGER_MAPIN_READ
    } else {
        UVMPAGER_MAPIN_WRITE
    };

    let kva = uvm_pagermapin(pps, mapinflags);
    if kva.is_none() && !waitok {
        return VM_PAGER_AGAIN;
    }

    // ok, now bump u_nio up. at this point we are done with uvn and can unlock it. if we
    // still don't have a kva, try again (this time with sleep ok).
    uvn.add_nio(1); // we have an I/O in progress!
    let vnlocked = flags & PGO_VNLOCKED != 0;
    let uvnsize = uvn.size();
    let mut vnbusy = false;
    let result = w.unlocked(|| {
        let mut kva = match kva {
            Some(k) => k,
            None => match uvm_pagermapin(pps, mapinflags | UVMPAGER_MAPIN_WAITOK) {
                Some(k) => k,
                None => kpanic(format_args!("uvn_io: no pager window")),
            },
        };

        // ok, mapped in. our pages are PG_BUSY so they are not going to get touched (so we
        // can look at "offset" without having to lock the object). set up for I/O. nor does the
        // object get shorter than they are: whoever cuts the file has the vnode locked and waits
        // for them (uvm_vnp_setsize), so with that lock a write below is within the file.
        let mut wanted = npages << PAGE_SHIFT;
        if file_offset.wrapping_add(wanted as Voff) > uvnsize {
            wanted = (uvnsize - file_offset) as usize; // XXX: needed?
        }

        // do the I/O! (XXX: curproc?)
        //
        // This process may already have this vnode locked, if we faulted in copyin() or
        // copyout() on a region backed by this vnode while doing I/O to the vnode. If this is
        // the case, don't panic.. instead, return the error to the user.
        //
        // XXX this is a stopgap to prevent a panic. Ideally, this kind of operation *should*
        // work.
        let result = with_kernel_lock(|| {
            if !vnlocked && let Err(e) = vn.lock(LK_EXCLUSIVE | LK_RECURSEFAIL | lkflags) {
                vnbusy = e == Errno::EBUSY;
                return Err(e);
            }
            // NOTE: vnode now locked!
            let result = if rw == UioRw::Read {
                vn.read(file_offset, &mut kva.as_slice_mut()[..wanted], 0)
            } else {
                let mut ioflag = IO_PAGER;
                if flags & PGO_PDFREECLUST != 0 {
                    ioflag |= IO_NOCACHE;
                }
                // the pages' last chance, whoever flushes them: his RLIMIT_FSIZE says nothing of
                // them (`## Deviations`). `wanted` is within the file.
                if flags & PGO_LAST != 0 {
                    ioflag |= IO_NOLIMIT;
                }
                vn.write(file_offset, &kva.as_slice()[..wanted], ioflag)
            };

            if !vnlocked {
                vn.unlock();
            }
            result
        });

        // NOTE: vnode now unlocked (unless vnislocked)
        //
        // result == unix style errno (0 == OK!)
        //
        // zero out rest of buffer (if needed)
        let result = result.and_then(|got| {
            if wanted != 0 && got == 0 {
                Err(Errno::EIO) // XXX: error?
            } else if got < wanted && rw == UioRw::Write {
                // it ended at the writer's limit (`vn_fsizechk`), where the next one fails
                Err(Errno::EFBIG)
            } else {
                if got < PAGE_SIZE * npages && rw == UioRw::Read {
                    kva.as_slice_mut()[got..].fill(0);
                }
                Ok(())
            }
        });

        // now remove pager mapping
        uvm_pagermapout(kva);
        result
    });

    // now clean up the object (i.e. drop I/O count)
    uvn.add_nio(-1); // I/O DONE!
    if uvn.flags() & UVM_VNODE_IOSYNC != 0 && uvn.nio() == 0 {
        wakeup(uvn.nio_chan());
    }

    match result {
        Ok(()) => VM_PAGER_OK,
        Err(_) if vnbusy && rw == UioRw::Write => {
            kassert!(flags & PGO_NOWAIT != 0);
            VM_PAGER_VNBUSY
        }
        Err(Errno::EBUSY) if rw == UioRw::Read => {
            kassert!(flags & PGO_NOWAIT != 0);
            VM_PAGER_AGAIN
        }
        // whoever writes is told, also when the machine is going down: it may be the thread that
        // takes it down (`## Deviations`).
        Err(Errno::ENOSPC | Errno::EDQUOT) if rw == UioRw::Write => VM_PAGER_NOSPC,
        Err(e) if rw == UioRw::Write && is_the_writers(e) => VM_PAGER_WRITER,
        Err(_) if rw == UioRw::Write => VM_PAGER_ERROR,
        Err(_) => {
            if crate::base::reboot::rebooting() {
                kernel_lock();
                while crate::base::reboot::rebooting() {
                    // tsleep_nsec(&rebooting, ...): the address of the flag itself.
                    let chan: *const () = ptr::from_ref(&crate::base::reboot::REBOOTING).cast();
                    let _ = tsleep_nsec(chan, PVM, "uvndead", INFSLP);
                }
                kernel_unlock();
            }
            VM_PAGER_ERROR
        }
    }
}

/// uvm_vnp_uncache: disable "persisting" in a vnode... when last reference is gone we will
/// kill the object (flushing dirty pages back to the vnode if needed).
///
/// => returns TRUE if there was no uvm_object attached or if there was one and we killed it
///    [i.e. if there is no active uvn]
/// => called with the vnode VOP_LOCK'd [we will unlock it for I/O, if needed]
///
/// => XXX: given that we now kill uvn's when a vnode is recycled (without having to hold a
///    reference on the vnode) and given a working uvm_vnp_sync(), how does that effect the
///    need for this function? [XXXCDC: seems like it can die?]
///
/// => XXX: this function should DIE once we merge the VM and buffer cache.
///
/// research shows that this is called in the following places: ext2fs_truncate,
/// ffs_truncate, detrunc[msdosfs]: called when vnode changes sizes; ext2fs_write, WRITE
/// [ufs_readwrite], msdosfs_write: called when we are written to; ex2fs_chmod, ufs_chmod:
/// called if VTEXT vnode and the sticky bit is off; ffs_realloccg: when we can't extend the
/// current block and have to allocate a new one we call this [XXX: why?]; nfsrv_rename,
/// rename_files: called when the target filename is there and we want to remove it;
/// nfsrv_remove, sys_unlink: called on file we are removing; nfsrv_access: if VTEXT and we
/// want WRITE access and we don't uncache then return "text busy"; nfs_open: seems to uncache
/// any file opened with nfs; vn_writechk: if VTEXT vnode and can't uncache return "text
/// busy"; fusefs_open: uncaches any file that is opened; fusefs_write: uncaches on every
/// write.
pub fn uvm_vnp_uncache(vp: &'static dyn VnodeOps) -> bool {
    let Some(uvn) = vp.uvn() else {
        return true;
    };
    let uobj = &uvn.obj;
    let w = uobj.lock().write();
    if uvn.flags() & UVM_VNODE_VALID == 0 || uvn.flags() & UVM_VNODE_BLOCKED != 0 {
        return true;
    }

    // we have a valid, non-blocked uvn. clear persist flag. if uvn is currently active we can
    // return now.
    uvn.clear_flags(UVM_VNODE_CANPERSIST);
    if uobj.refs() != 0 {
        return false;
    }

    // uvn is currently persisting! we have to gain a reference to it so that we can call
    // uvn_detach to kill the uvn.
    vp.vref(); // seems ok, even with VOP_LOCK
    uobj.set_refs(uobj.refs() + 1); // value is now 1
    drop(w);

    // VFSLCKDEBUG: the "vnode not locked" check is not configured.

    // now drop our reference to the vnode. if we have the sole reference to the vnode then
    // this will cause it to die [as we just cleared the persist flag]. we have to unlock the
    // vnode while we are doing this as it may trigger I/O.
    //
    // XXX: it might be possible for uvn to get reclaimed while we are unlocked causing us to
    // return TRUE when we should not. we ignore this as a false-positive return value doesn't
    // hurt us.
    vp.unlock();
    uvn_detach(uvn, false);
    let _ = vp.lock(LK_EXCLUSIVE | LK_RETRY);

    true
}

/// uvm_vnp_setsize: grow or shrink a vnode uvn
///
/// grow   => just update size value
/// shrink => toss un-needed pages
///
/// => we assume that the caller has a reference of some sort to the vnode in question so that
///    it will not be yanked out from under us.
///
/// called from:
///  => truncate fns (ext2fs_truncate, ffs_truncate, detrunc[msdos], fusefs_setattr)
///  => "write" fns (ext2fs_write, WRITE [ufs/ufs], msdosfs_write, nfs_write fusefs_write)
///  => ffs_balloc [XXX: why? doesn't WRITE handle?]
///  => NFS: nfs_loadattrcache, nfs_getattrcache, nfs_setattr
///  => union fs: union_newsize
pub fn uvm_vnp_setsize(vp: &'static dyn VnodeOps, newsize: Voff) {
    kernel_assert_locked();
    let Some(uvn) = vp.uvn() else {
        return;
    };
    let mut w = uvn.obj.lock().write();
    if uvn.flags() & UVM_VNODE_VALID != 0 {
        // now check if the size has changed: if we shrink we had better toss some pages...
        if uvn.size() > newsize {
            let _ = uvn_flush(uvn, &mut w, newsize, uvn.size(), PGO_FREE);
        }
        uvn.set_size(newsize);
    }
}

/// Whether something stored in a mapping of `vp` may still have to go to its file: it is mapped
/// shared by who may write to it, now or after an `mprotect(2)`, or a page of it was not written
/// yet. A private mapping stores in a copy, and one of a descriptor open only for reading can
/// never be made writable: neither counts.
pub fn uvm_vnp_writable(vp: &dyn VnodeOps) -> bool {
    let Some(uvn) = vp.uvn() else {
        return false;
    };
    let _w = uvn.obj.lock().write();
    if uvn.writers() != 0 {
        return true;
    }
    if uvn.flags() & UVM_VNODE_WRITEABLE == 0 {
        return false;
    }
    let mut at = uvm_page_first(&uvn.obj, 0, Voff::MAX);
    while let Some(pp) = at {
        if pp.flags() & PG_CLEAN == 0 || hal::vm::pmap::is_modified(&pp.mdpage) {
            return true;
        }
        at = uvm_page_next(pp, Voff::MAX);
    }
    false
}

/// uvm_vnp_sync: flush all dirty VM pages back to their backing vnodes.
///
/// => called from sys_sync with no VM structures locked
/// => only one process can do a sync at a time (because the uvn structure only has one queue
///    for sync'ing). we ensure this by holding the uvn_sync_lock while the sync is in
///    progress. other processes attempting a sync will sleep on this lock until we are done.
pub fn uvm_vnp_sync(mp: Option<usize>) {
    // step 1: ensure we are only ones using the uvn_sync_q by locking our lock...
    let syncq = UVN_SYNC.write();

    // step 2: build up a simpleq of uvns of interest based on the write list. we gain a
    // reference to uvns of interest.
    for uvn in &UVN_WLIST {
        let vp = uvn.vnode;
        if let Some(mp) = mp
            && vp.mount_id() != mp
        {
            continue;
        }

        // If the vnode is "blocked" it means it must be dying, which in turn means its in the
        // process of being flushed out so we can safely skip it.
        if uvn.flags() & UVM_VNODE_BLOCKED != 0 {
            continue;
        }

        // gain reference. watch out for persisting uvns (need to regain vnode REF).
        if uvn.obj.refs() == 0 {
            vp.vref();
        }
        uvn.obj.refs_inc();

        syncq.insert_head(uvn);
    }

    // step 3: we now have a list of uvn's that may need cleaning.
    while let Some(uvn) = syncq.first() {
        syncq.remove(uvn);
        let mut w = uvn.obj.lock().write();
        // DEBUG: the "dying vnode on sync list" printf.
        let flushed = uvn_flush(
            uvn,
            &mut w,
            0,
            0,
            PGO_CLEANIT | PGO_ALLPAGES | PGO_DOACTCLUST,
        );

        // if we have the only reference and we just cleaned the uvn, then we can pull it out
        // of the UVM_VNODE_WRITEABLE state thus allowing us to avoid thinking about flushing
        // it again on later sync ops. not if a page is still dirty, or may be: one that the
        // flush passed because another thread is writing it.
        let clean = flushed && uvn.nio() == 0;
        if clean && uvn.obj.refs() == 1 && uvn.flags() & UVM_VNODE_WRITEABLE != 0 {
            UVN_WLIST.remove(uvn);
            uvn.clear_flags(UVM_VNODE_WRITEABLE);
        }
        drop(w);

        // now drop our reference to the uvn
        uvn_detach(uvn, false);
    }

    drop(syncq);
}

/// Forgets the files that earlier tests left on the pager's lists: their dirty pages are of a
/// memory that is no more, and a sync of every file would write them.
#[cfg(any(test, feature = "doubles"))]
pub fn uvn_test_reset() {
    let syncq = UVN_SYNC.write();
    while let Some(uvn) = syncq.first() {
        syncq.remove(uvn);
    }
    while let Some(uvn) = UVN_WLIST.first() {
        UVN_WLIST.remove(uvn);
    }
}
/* </CODE> */

/* <TESTS> */
#[cfg(test)]
pub(crate) mod tests {
    // Host tests for the vnode pager over a vnode double whose reads and writes work on an
    // in-memory file (`testutil::MemVnode`): attaching, paging in (with the tail of the last
    // page zeroed), cleaning a dirty page back to the file through `uvm_vnp_sync`, persisting
    // after the last detach, shrinking with `uvm_vnp_setsize`, `uvm_vnp_uncache` and
    // `uvm_vnp_terminate`; the three of LZ's `uvm_vnode.rs` with equal assertions, then the
    // locks `uvn_io` lets go of and an I/O error.

    use std::sync::MutexGuard;
    use std::vec::Vec;

    use super::super::page::page_steps;
    use super::super::pdaemon::testpd;
    use super::super::pmemrange::uvm_pmr_freepageq;
    use super::*;
    use crate::testutil::{self, MemVnode};

    /// Memory, the lock objects, the pager pools, the kernel lock held, a file of `len` bytes
    /// (`i % 251`) and its vnode.
    fn setup(len: usize) -> (MutexGuard<'static, ()>, &'static MemVnode) {
        let g = testutil::pages_install(256 * 4096);
        crate::testutil::init_shared_once();
        let _ = uvn_init();
        kernel_lock();
        let vp = testutil::mem_vnode((0..len).map(|i| (i % 251) as u8).collect());
        (g, vp)
    }

    fn teardown() {
        kernel_unlock();
    }

    /// The vnode object of `obj`.
    fn uvn(obj: &ObjRef) -> &'static Uvn {
        obj.uvn().expect("a vnode object")
    }

    /// The page's bytes, copied out through a view of it (the page is busy).
    fn bytes(pg: &VmPage) -> Vec<u8> {
        let view = super::super::km::mapper().map_direct(pg.phys_addr());
        view.as_slice().to_vec()
    }

    /// Writes `data` at the start of the busy page.
    fn write_bytes(pg: &VmPage, data: &[u8]) {
        let mut view = super::super::km::mapper().map_direct(pg.phys_addr());
        view.as_slice_mut()[..data.len()].copy_from_slice(data);
    }

    /// `pgo_get` of the page at `off` without the fault's locks: busy, resident.
    fn get(obj: &ObjRef, off: Voff) -> &'static VmPage {
        let mut pps = [PageSlot::Empty; 1];
        let mut npages = 1;
        let w = obj.lock().write();
        let r = obj.get_sync(w, off, &mut pps, &mut npages, 0, PROT_READ, 0, 0);
        assert_eq!(r, VM_PAGER_OK);
        pps[0].page().expect("a page")
    }

    /// Row 1081: with no free page a get wakes the page daemon and waits with the object
    /// unlocked, so that the daemon may take the object's pages; one that may not wait says so.
    #[test]
    fn a_get_waits_for_memory_with_the_object_unlocked() {
        let (_g, vp) = setup(2 * PAGE_SIZE);
        let uobj = uvn_attach(vp, PROT_READ).expect("attached");
        let uvn = uvn(&uobj);
        let taken = testpd::take_all_memory();

        let mut pps = [PageSlot::Empty; 1];
        let mut npages = 1;
        let w = uobj.lock().write();
        let r = uobj.get_sync(w, 0, &mut pps, &mut npages, 0, PROT_READ, 0, PGO_NOWAIT);
        assert_eq!(r, VM_PAGER_AGAIN);
        assert_eq!((uvn.obj.lock().status(), uobj.npages()), (0, 0));

        let mut status = -1;
        let (pg, woken) = testpd::with_a_daemon(
            || {
                testpd::somebody_waits();
                status = uvn.obj.lock().status();
                uvm_pmr_freepageq(&taken);
            },
            || get(&uobj, 0),
        );
        assert!(woken, "the page daemon was not woken");
        assert_eq!(status, 0, "the object is locked while its get waits");
        assert_eq!(bytes(pg)[..4], [0, 1, 2, 3]);
        assert_eq!(uobj.npages(), 1);
        pg.clear_bits(PG_BUSY);
        uobj.detach();
        teardown();
    }

    #[test]
    fn attach_get_dirty_sync_and_persist() {
        let (_g, vp) = setup(PAGE_SIZE + 100);
        let use0 = vp.usecount();

        let uobj = uvn_attach(vp, PROT_READ | PROT_WRITE).expect("attached");
        let uvn = uvn(&uobj);
        assert!(vp.uvn().is_some_and(|u| ptr::eq(u, uvn)));
        assert_eq!(uobj.refs(), 1);
        assert_eq!(uvn.size(), (PAGE_SIZE + 100) as Voff);
        assert!(uvn.flags() & UVM_VNODE_VALID != 0);
        assert!(uvn.flags() & UVM_VNODE_WRITEABLE != 0);
        assert_eq!(vp.usecount(), use0 + 1);
        // A second attach shares the object.
        let again = uvn_attach(vp, PROT_READ).expect("attached");
        assert!(ObjRef::ptr_eq(&again, &uobj));
        assert_eq!(uobj.refs(), 2);
        again.detach();

        // With the fault's locks nothing is resident yet.
        let mut pps = [PageSlot::Empty; 2];
        let mut npages = 2;
        let w = uobj.lock().write();
        let r = uobj.get(&w, 0, &mut pps, &mut npages, 0, PROT_READ, 0, PGO_LOCKED);
        drop(w);
        assert_eq!((r, npages), (VM_PAGER_UNLOCK, 0));

        // Paging in reads the file; the second page holds 100 bytes and zeroes.
        let pg0 = get(&uobj, 0);
        assert!(pg0.flags() & PG_BUSY != 0 && pg0.flags() & PG_FAKE == 0);
        assert_eq!(bytes(pg0)[..8], [0, 1, 2, 3, 4, 5, 6, 7]);
        let pg1 = get(&uobj, PAGE_SIZE as Voff);
        let b1 = bytes(pg1);
        assert_eq!(b1[99], ((PAGE_SIZE + 99) % 251) as u8);
        assert!(b1[100..].iter().all(|&b| b == 0));
        assert_eq!(uobj.npages(), 2);

        // Dirty the first page and let the sync write it back.
        write_bytes(pg0, b"EMI!");
        pg0.clear_bits(PG_CLEAN | PG_BUSY);
        pg1.clear_bits(PG_BUSY);
        uvm_vnp_sync(None);
        assert_eq!(vp.contents()[..4], *b"EMI!");
        assert_eq!(vp.contents().len(), PAGE_SIZE + 100);
        assert!(pg0.flags() & PG_CLEAN != 0 && pg0.flags() & PG_BUSY == 0);
        assert_eq!(uobj.refs(), 1);

        // The last detach keeps the object (it persists) and drops the vnode reference.
        uobj.detach();
        assert_eq!(uobj.refs(), 0);
        assert!(uvn.flags() & UVM_VNODE_VALID != 0);
        assert_eq!(uobj.npages(), 2);
        assert_eq!(vp.usecount(), use0);

        // Re-attaching finds the cached pages.
        let uobj = uvn_attach(vp, PROT_READ).expect("attached");
        assert_eq!(uobj.refs(), 1);
        assert!(uvm_pagelookup(&*uobj, 0).is_some_and(|p| ptr::eq(p, pg0)));

        // Shrinking tosses the pages from the one holding the new end (the C truncates the
        // start to a page).
        uvm_vnp_setsize(vp, PAGE_SIZE as Voff + 10);
        assert_eq!(uobj.npages(), 1);
        assert!(uvm_pagelookup(&*uobj, PAGE_SIZE as Voff).is_none());
        assert_eq!(uvn.size(), PAGE_SIZE as Voff + 10);

        // Uncaching an active object only stops it persisting.
        assert!(!uvm_vnp_uncache(vp));
        assert!(uvn.flags() & UVM_VNODE_CANPERSIST == 0);
        uobj.detach();
        // Without CANPERSIST the last detach kills the object and frees its pages.
        assert_eq!(uvn.flags(), 0);
        assert_eq!(uobj.npages(), 0);
        assert_eq!(vp.usecount(), use0);
        teardown();
    }

    #[test]
    fn terminate_frees_a_persisting_object() {
        let (_g, vp) = setup(3 * PAGE_SIZE);
        let uobj = uvn_attach(vp, PROT_READ).expect("attached");
        let pg = get(&uobj, PAGE_SIZE as Voff);
        pg.clear_bits(PG_BUSY);
        uobj.detach();
        let uvn = uvn(&uobj);
        assert!(uvn.flags() & UVM_VNODE_VALID != 0);
        assert_eq!(uobj.npages(), 1);

        uvm_vnp_terminate(vp);
        assert_eq!(uvn.flags(), 0);
        assert_eq!(uobj.npages(), 0);
        // A dead object is not synced and cannot be uncached.
        uvm_vnp_sync(None);
        assert!(uvm_vnp_uncache(vp));
        teardown();
    }

    #[test]
    fn a_page_past_the_end_is_bad() {
        let (_g, vp) = setup(100);
        let uobj = uvn_attach(vp, PROT_READ).expect("attached");
        let mut pps = [PageSlot::Empty; 1];
        let mut npages = 1;
        let w = uobj.lock().write();
        let r = uobj.get_sync(
            w,
            PAGE_SIZE as Voff,
            &mut pps,
            &mut npages,
            0,
            PROT_READ,
            0,
            0,
        );
        // uvn_io refuses an offset past the end; uvn_get freed the page and dropped the lock.
        assert_eq!(r, VM_PAGER_BAD);
        assert_eq!(uobj.npages(), 0);
        assert!(!uobj.lock_held());
        let w = uobj.lock().write();
        let (lo, hi) = uobj.cluster(&w, 0);
        drop(w);
        assert_eq!((lo, hi), (0, PAGE_SIZE as Voff));
        uobj.detach();
        teardown();
    }

    #[test]
    fn a_read_lets_go_of_the_object_and_net_locks_and_holds_the_kernel_lock() {
        let (_g, vp) = setup(10);
        let uobj = uvn_attach(vp, PROT_READ).expect("attached");
        hal::sync::netlock::lock(); // the net lock (hal's one static), held by this thread
        let pg = get(&uobj, 0);
        let seen = vp.last_read().expect("a VOP_READ");
        assert!(
            !seen.object_locked,
            "the object's lock is let go for the VOP"
        );
        assert!(!seen.net_locked, "the net lock is let go for the VOP");
        assert!(seen.kernel_locked && seen.vnode_locked);
        assert!(hal::sync::netlock::write_held(), "and taken again");
        assert_eq!(vp.nlocked(), 0, "the vnode is unlocked after");
        let b = bytes(pg);
        assert_eq!(b[..10], [0, 1, 2, 3, 4, 5, 6, 7, 8, 9]);
        assert!(b[10..].iter().all(|&x| x == 0), "the tail is zeroed");
        assert_eq!(uvn(&uobj).nio(), 0);
        hal::sync::netlock::unlock();
        let w = uobj.lock().write();
        super::super::page::uvm_page_unbusy(&[Some(pg)], Owner::Object(&*uobj));
        drop(w);
        uobj.detach();
        teardown();
    }

    #[test]
    fn a_read_error_frees_the_page_and_is_a_pager_error() {
        let (_g, vp) = setup(2 * PAGE_SIZE);
        let uobj = uvn_attach(vp, PROT_READ).expect("attached");
        vp.fail_io(true);
        let mut pps = [PageSlot::Empty; 1];
        let mut npages = 1;
        let w = uobj.lock().write();
        let r = uobj.get_sync(w, 0, &mut pps, &mut npages, 0, PROT_READ, 0, 0);
        assert_eq!(r, VM_PAGER_ERROR);
        assert!(pps[0].is_empty());
        assert_eq!(uobj.npages(), 0);
        vp.fail_io(false);
        uobj.detach();
        teardown();
    }

    /// The pages at the offsets `idx` (in pages) of `obj`, resident, clean and not busy.
    fn resident(obj: &ObjRef, idx: &[usize]) -> Vec<&'static VmPage> {
        idx.iter()
            .map(|&i| {
                let pg = get(obj, (i * PAGE_SIZE) as Voff);
                pg.clear_bits(PG_BUSY);
                pg
            })
            .collect()
    }

    /// Writes `bytes` to the resident page `pg`, as its owner would: busy meanwhile.
    fn write_page(pg: &VmPage, bytes: &[u8]) {
        pg.set_bits(PG_BUSY);
        write_bytes(pg, bytes);
        pg.clear_bits(PG_BUSY);
    }

    /// Stores `bytes` at the start of page `i` of `obj`, as a mapping does.
    pub(crate) fn store(obj: &ObjRef, i: usize, bytes: &[u8]) {
        super::super::pager::tests::seed_segments();
        let pg = resident(obj, &[i])[0];
        write_page(pg, bytes);
        pg.clear_bits(PG_CLEAN);
    }

    /// Whether page 0 of `obj` cannot be had: its file is gone from under it.
    pub(crate) fn gone(obj: &ObjRef) -> bool {
        let mut pps = [PageSlot::Empty; 1];
        let mut npages = 1;
        let w = obj.lock().write();
        obj.get_sync(w, 0, &mut pps, &mut npages, 0, PROT_READ, 0, 0) != VM_PAGER_OK
    }

    /// Row 1281: who can still write to a file that nobody has open.
    #[test]
    fn a_file_is_written_as_long_as_somebody_can_store_in_it() {
        let (_g, vp) = setup(2 * PAGE_SIZE);
        assert!(!uvm_vnp_writable(vp), "never mapped");
        let reads = uvn_attach(vp, PROT_READ).expect("attached");
        assert!(!uvm_vnp_writable(vp), "read");
        let mut stores = uvn_attach(vp, PROT_READ | PROT_WRITE).expect("attached");
        assert!(uvm_vnp_writable(vp));
        // A second mapping of the same, as a clip or a shared fork makes; and one that becomes
        // a copy.
        let again = ObjRef::Vnode(uvn(&stores), true);
        again.reference();
        again.detach();
        assert!(uvm_vnp_writable(vp));
        store(&stores, 1, b"dirty");
        stores.stores_no_more();
        stores.stores_no_more();
        assert!(uvm_vnp_writable(vp), "a page is still to be written");
        uvm_vnp_sync(None);
        assert_eq!(vp.contents()[PAGE_SIZE..][..5], *b"dirty");
        assert!(!uvm_vnp_writable(vp));
        reads.reference();
        reads.detach();
        stores.detach();
        assert!(!uvm_vnp_writable(vp));
        reads.detach();
        assert_eq!(uvn(&reads).writers(), 0);
        assert!(!uvm_vnp_writable(vp), "its object is gone");
        teardown();
    }

    /// The offsets (in pages) of the pages `obj` has.
    fn offsets(obj: &ObjRef) -> Vec<usize> {
        let ps = PAGE_SIZE as Voff;
        let pages = obj.pages();
        pages.iter().map(|p| (p.offset() / ps) as usize).collect()
    }

    /// What a flush of `[start, stop)` costs: its answer, and its searches and steps in the
    /// object's tree.
    fn flush(obj: &ObjRef, start: Voff, stop: Voff, flags: i32) -> (bool, usize) {
        let mut w = obj.lock().write();
        let before = page_steps::get();
        let r = uvn_flush(uvn(obj), &mut w, start, stop, flags);
        (r, page_steps::get() - before)
    }

    #[test]
    fn a_flush_costs_the_pages_there_are_not_the_length_of_the_file() {
        let ps = PAGE_SIZE as Voff;
        let (_g, vp) = setup(40 * PAGE_SIZE);
        let uobj = uvn_attach(vp, PROT_READ | PROT_WRITE).expect("attached");
        // A file of 4 GiB (ftruncate) with three of its pages here.
        let size: Voff = 1 << 32;
        let pages = resident(&uobj, &[2, 7, 39]);
        uvm_vnp_setsize(vp, size);
        let clean = PGO_CLEANIT | PGO_SYNCIO;

        // Each loop: the first page, then one step a page.
        assert_eq!(flush(&uobj, 0, 0, clean | PGO_ALLPAGES), (true, 7));
        assert!(pages.iter().all(|p| p.flags() & PG_CLEANCHK != 0));
        assert_eq!(flush(&uobj, 0, size, PGO_DEACTIVATE), (true, 4));
        assert!(pages.iter().all(|p| p.flags() & PQ_INACTIVE != 0));
        // A range of nothing, wherever it is, is one search; a page, one more at most.
        assert_eq!(flush(&uobj, 40 * ps, size, clean | PGO_FREE), (true, 1));
        assert_eq!(flush(&uobj, 3 * ps, 7 * ps, clean | PGO_FREE), (true, 1));
        assert_eq!(flush(&uobj, 7 * ps, 8 * ps, PGO_DEACTIVATE), (true, 1));
        assert_eq!(flush(&uobj, 7 * ps, 7 * ps, PGO_FREE), (true, 0));
        assert_eq!(offsets(&uobj), [2, 7, 39]);

        // Two of them written: a cluster's neighbours are looked up around each.
        write_page(pages[0], b"two");
        write_page(pages[2], b"last");
        pages[0].clear_bits(PG_CLEAN);
        pages[2].clear_bits(PG_CLEAN);
        let (r, steps) = flush(&uobj, 0, 0, clean | PGO_ALLPAGES);
        assert!(r && steps < 100, "{steps} steps");
        assert!(pages.iter().all(|p| p.flags() & PG_CLEAN != 0));
        assert_eq!(vp.contents()[2 * PAGE_SIZE..][..3], *b"two");
        assert_eq!(vp.contents()[39 * PAGE_SIZE..][..4], *b"last");

        // The shrink back frees what is past the new end, at the same cost.
        let before = page_steps::get();
        uvm_vnp_setsize(vp, 7 * ps);
        assert_eq!(page_steps::get() - before, 3);
        assert_eq!(offsets(&uobj), [2]);
        uobj.detach();
        teardown();
    }

    #[test]
    fn a_flush_writes_and_frees_the_pages_of_its_range_alone() {
        let ps = PAGE_SIZE as Voff;
        let (_g, vp) = setup(8 * PAGE_SIZE);
        let uobj = uvn_attach(vp, PROT_READ | PROT_WRITE).expect("attached");
        // Pages 1 and 2 are written together, and the host maps no window: their frames follow
        // each other. The allocator hands frames out in one direction, which 0 and 3 tell.
        super::super::pager::tests::seed_segments();
        let ends = resident(&uobj, &[0, 3]);
        let up = ends[0].phys_addr() < ends[1].phys_addr();
        let _ = resident(&uobj, if up { &[1, 2] } else { &[2, 1] });
        let pages = resident(&uobj, &[0, 1, 2, 3, 4, 6, 7]);
        assert_eq!(
            pages[2].phys_addr().as_usize(),
            pages[1].phys_addr().as_usize() + PAGE_SIZE,
            "the frames of pages 1 and 2"
        );
        let was = vp.contents();
        for (i, pg) in pages.iter().enumerate() {
            write_page(pg, &[b'A' + i as u8; 4]);
        }
        // Dirty: all but 3, whose change the pager is not told of.
        for i in [0, 1, 2, 4, 5, 6] {
            pages[i].clear_bits(PG_CLEAN);
        }
        // From inside page 1 to inside page 6: 1, 2, 3, 4 and 6, written in clusters whose
        // pages are freed together.
        let flags = PGO_CLEANIT | PGO_FREE | PGO_SYNCIO;
        assert!(flush(&uobj, ps + 8, 6 * ps + 1, flags).0);
        assert_eq!(offsets(&uobj), [0, 7]);
        let now = vp.contents();
        for (i, name) in [
            (0, None),
            (1, Some(b"BBBB")),
            (2, Some(b"CCCC")),
            (3, None),
            (4, Some(b"EEEE")),
            (5, None),
            (6, Some(b"FFFF")),
            (7, None),
        ] {
            let at = i * PAGE_SIZE;
            let want = name.map_or(&was[at..at + 4], |n| &n[..]);
            assert_eq!(&now[at..at + 4], want, "page {i}");
        }
        assert!(pages[0].flags() & PG_CLEAN == 0, "out of the range, dirty");

        // A failed write says so and loses nothing (row 1065).
        vp.fail_io(true);
        assert!(!flush(&uobj, 0, 0, flags | PGO_ALLPAGES).0);
        assert_eq!(offsets(&uobj), [0, 7], "MS_INVALIDATE too");
        vp.fail_io(false);
        assert!(flush(&uobj, 0, 0, flags | PGO_ALLPAGES).0);
        assert_eq!(uobj.npages(), 0);
        assert_eq!(vp.contents()[..4], *b"AAAA");
        assert_eq!(vp.contents()[7 * PAGE_SIZE..][..4], *b"GGGG");
        uobj.detach();
        teardown();
    }

    #[test]
    fn a_flush_that_waited_looks_for_the_pages_again() {
        let (_g, vp) = setup(8 * PAGE_SIZE);
        let uobj = uvn_attach(vp, PROT_READ | PROT_WRITE).expect("attached");
        let pages = resident(&uobj, &[0, 1, 2, 4, 5]);
        pages[1].set_bits(PG_BUSY);
        let other = uobj.clone();
        let t = std::thread::spawn(move || {
            flush(&other, 0, 5 * PAGE_SIZE as Voff, PGO_FREE) // sleeps on page 1
        });
        while pages[1].flags() & PG_WANTED == 0 {
            std::thread::yield_now();
        }
        {
            // The one who has page 1 frees it, and page 2 with it, before the flush runs.
            let _w = uobj.lock().write();
            assert_eq!(offsets(&uobj), [1, 2, 4, 5]);
            let owner = Owner::Object(&*uobj);
            super::super::page::uvm_page_unbusy(&[Some(pages[1])], owner);
            uvm_pagefree(pages[1], owner);
            uvm_pagefree(pages[2], owner);
        }
        assert!(t.join().expect("the flush").0);
        assert_eq!(offsets(&uobj), [5], "page 4 freed, page 5 out of the range");
        uobj.detach();
        teardown();
    }

    /// Row 1028: a get that may not wait (`PGO_NOWAIT`, a fault made with a vnode lock held)
    /// answers `VM_PAGER_AGAIN`, with nothing held and nothing left behind, for a busy page,
    /// for an object whose I/O is being waited for and for a vnode that is locked; the C's
    /// get waits for the page.
    #[test]
    fn a_get_that_may_not_wait_answers_again() {
        let (_g, vp) = setup(2 * PAGE_SIZE);
        let uobj = uvn_attach(vp, PROT_READ).expect("attached");
        let u = uvn(&uobj);
        let pg = get(&uobj, 0); // busy, as a page on its way to the file
        let sync_get = |off: usize, flags: i32| {
            let mut pps = [PageSlot::Empty; 1];
            let w = u.object().lock().write();
            let r = uvn_get_sync(u, w, off as Voff, &mut pps, &mut 1, 0, PROT_READ, 0, flags);
            assert!(!u.object().lock_held());
            (r, pps[0].page().is_some())
        };
        let nowait = PGO_SYNCIO | PGO_NOWAIT;
        // The get would sleep on the page for ever: on another thread, with a limit.
        let (tx, rx) = std::sync::mpsc::channel();
        std::thread::scope(|s| {
            s.spawn(|| tx.send(sync_get(0, nowait)));
            let r = rx.recv_timeout(std::time::Duration::from_secs(10));
            let slept = pg.flags() & PG_WANTED != 0;
            if r.is_err() {
                unbusy(&uobj, pg);
            }
            assert_eq!(r, Ok((VM_PAGER_AGAIN, false)), "slept on the page: {slept}");
        });
        assert!(pg.flags() & PG_BUSY != 0, "still its owner's");

        // Another thread waits for the object's I/O to end (`uvn_flush`'s IOSYNC).
        let iosync = |on: bool| {
            let _w = uobj.lock().write();
            if on {
                u.or_flags(UVM_VNODE_IOSYNC);
            } else {
                u.clear_flags(UVM_VNODE_IOSYNC);
            }
        };
        iosync(true);
        assert_eq!(sync_get(PAGE_SIZE, nowait), (VM_PAGER_AGAIN, false));
        iosync(false);
        assert_eq!(uobj.npages(), 1, "the page made for the read is gone");
        // The vnode is another's, whichever get it is.
        vp.refuse_lock(2);
        assert_eq!(sync_get(PAGE_SIZE, nowait), (VM_PAGER_AGAIN, false));
        assert_eq!(sync_get(PAGE_SIZE, PGO_SYNCIO), (VM_PAGER_AGAIN, false));
        assert_eq!((uobj.npages(), u.nio(), vp.refusals()), (1, 0, 0));
        // Nothing to wait for.
        assert_eq!(sync_get(PAGE_SIZE, nowait), (VM_PAGER_OK, true));

        // The C's get waits for the page and has it.
        std::thread::scope(|s| {
            let t = s.spawn(|| sync_get(0, PGO_SYNCIO));
            while pg.flags() & PG_WANTED == 0 {
                assert!(!t.is_finished(), "it did not wait");
                std::thread::yield_now();
            }
            unbusy(&uobj, pg);
            assert_eq!(t.join().unwrap(), (VM_PAGER_OK, true));
        });
        for pg in uobj.pages().iter() {
            pg.clear_bits(PG_BUSY);
        }
        uobj.detach();
        teardown();
    }

    /// The page's owner lets it go, waking who waits for it.
    fn unbusy(obj: &ObjRef, pg: &'static VmPage) {
        let _w = obj.lock().write();
        super::super::page::uvm_page_unbusy(&[Some(pg)], Owner::Object(&**obj));
    }

    /// Pages 0 and 2 of `obj` (no cluster of two, for which the host maps no window), written
    /// and dirty.
    fn two_dirty(obj: &ObjRef) -> [&'static VmPage; 2] {
        [(0, b"zero"), (2, b"two!")].map(|(i, data)| {
            let pg = get(obj, (i * PAGE_SIZE) as Voff);
            write_bytes(pg, data);
            pg.clear_bits(PG_CLEAN | PG_BUSY);
            pg
        })
    }

    /// `msync(MS_SYNC)`'s flush of all of `obj`, `extra` flags too.
    fn msync(obj: &ObjRef, extra: i32) -> bool {
        let mut w = obj.lock().write();
        let flags = PGO_CLEANIT | PGO_SYNCIO | PGO_ALLPAGES | extra;
        uvn_flush(uvn(obj), &mut w, 0, 0, flags)
    }

    /// `n` pages from the first page of `obj` on, written (each its own letter) and dirty, whose
    /// frames follow each other, so that they are put together (the host maps no window).
    fn dirty_run(obj: &ObjRef, n: usize) -> Vec<&'static VmPage> {
        super::super::pager::tests::seed_segments();
        let ends = resident(obj, &[n, n + 1]);
        let up = ends[0].phys_addr() < ends[1].phys_addr();
        let order: Vec<usize> = if up {
            (0..n).collect()
        } else {
            (0..n).rev().collect()
        };
        let mut pages = resident(obj, &order);
        if !up {
            pages.reverse();
        }
        for (i, pg) in pages.iter().enumerate() {
            let next = pages[0].phys_addr().as_usize() + i * PAGE_SIZE;
            assert_eq!(pg.phys_addr().as_usize(), next, "the frame of page {i}");
            write_page(pg, &[b'A' + i as u8; 4]);
            pg.clear_bits(PG_CLEAN);
        }
        pages
    }

    /// Which of `pages` are dirty.
    fn dirty(pages: &[&'static VmPage]) -> Vec<usize> {
        let is = |i: &usize| pages[*i].flags() & (PG_CLEAN | PG_BUSY) == 0;
        (0..pages.len()).filter(is).collect()
    }

    /// Whether page `i` of the file has what [`dirty_run`] wrote to it.
    fn written(vp: &MemVnode, i: usize) -> bool {
        vp.contents()[i * PAGE_SIZE..][..4] == [b'A' + i as u8; 4]
    }

    /// Row 1065: the pages that the file system has no room for stay dirty, and the flush says
    /// so, this time and the next; those put together with them are written. When there is room
    /// the next flush writes them.
    #[test]
    fn a_page_there_is_no_room_for_stays_dirty_and_the_flush_says_so() {
        for e in [Errno::ENOSPC, Errno::EDQUOT, Errno::EFBIG, Errno::EIO] {
            let (_g, vp) = setup(10 * PAGE_SIZE);
            let uobj = uvn_attach(vp, PROT_READ | PROT_WRITE).expect("attached");
            let use0 = vp.usecount();
            let pages = dirty_run(&uobj, 8);
            vp.refuse_pages(&[2, 3, 6], e);
            for _ in 0..2 {
                let paused = testutil::sched_pauses();
                assert!(!msync(&uobj, 0), "{e:?}");
                assert_eq!(dirty(&pages), [2, 3, 6], "{e:?}");
                assert!(testutil::sched_pauses() > paused);
            }
            for i in 0..8 {
                assert_eq!(written(vp, i), ![2, 3, 6].contains(&i), "page {i}, {e:?}");
            }
            // A flush of the good ones alone has nothing to say.
            let mut w = uobj.lock().write();
            let clean = PGO_CLEANIT | PGO_SYNCIO;
            assert!(uvn_flush(
                uvn(&uobj),
                &mut w,
                0,
                2 * PAGE_SIZE as Voff,
                clean
            ));
            drop(w);
            vp.refuse_pages(&[], e);
            assert!(msync(&uobj, 0));
            assert_eq!(dirty(&pages), [0; 0]);
            assert!((0..8).all(|i| written(vp, i)));
            assert_eq!((vp.nlocked(), vp.usecount()), (0, use0));
            uobj.detach();
            teardown();
        }
    }

    /// A device that fails everything is asked for each page of the first cluster, and from
    /// then on once a cluster, as by the C: it may take seconds to answer each. One that has
    /// no room is asked for each page, which costs it nothing.
    #[test]
    fn a_device_that_fails_everything_is_not_asked_page_by_page() {
        const MOST: usize = 2 * FLUSH_PPS + 1;
        let all: Vec<usize> = (0..MOST).collect();
        for (e, asked) in [(Errno::EIO, 1 + FLUSH_PPS + 2), (Errno::ENOSPC, 2 + MOST)] {
            let (_g, vp) = setup((MOST + 2) * PAGE_SIZE);
            let uobj = uvn_attach(vp, PROT_READ | PROT_WRITE).expect("attached");
            let pages = dirty_run(&uobj, MOST);
            vp.refuse_pages(&all, e);
            let _ = vp.take_asked();
            assert!(!msync(&uobj, 0));
            assert_eq!(vp.take_asked() as usize, asked, "{e:?}");
            assert_eq!(dirty(&pages), all);
            vp.refuse_pages(&[], e);
            assert!(msync(&uobj, 0));
            uobj.detach();
            teardown();
        }
    }

    /// Which pages of a cluster stay is asked again of each cluster: a device that has written a
    /// page since it failed is not one that fails everything, and one that says that it has no
    /// room answers at once, whatever it said of the cluster before.
    #[test]
    fn a_bad_page_does_not_keep_the_next_cluster_from_the_file() {
        let second = FLUSH_PPS + 1;
        let first: Vec<usize> = (0..FLUSH_PPS).collect();
        for (bad, e) in [(Vec::from([1]), Errno::EIO), (first, Errno::ENOSPC)] {
            let (_g, vp) = setup((2 * FLUSH_PPS + 2) * PAGE_SIZE);
            let uobj = uvn_attach(vp, PROT_READ | PROT_WRITE).expect("attached");
            let pages = dirty_run(&uobj, 2 * FLUSH_PPS);
            vp.refuse_pages(&bad, Errno::EIO);
            vp.refuse_pages_too(&[second], e);
            assert!(!msync(&uobj, 0));
            let stay: Vec<usize> = bad.iter().copied().chain([second]).collect();
            assert_eq!(dirty(&pages), stay, "{e:?}");
            vp.refuse_pages(&[], e);
            assert!(msync(&uobj, 0));
            uobj.detach();
            teardown();
        }
    }

    /// A put that fails is told of though each of its pages is written when it is tried again: the
    /// failure may be of an earlier write, which NFS tells of at the next, and once. The next
    /// flush has nothing to say.
    #[test]
    fn a_flush_tells_of_an_error_that_does_not_come_again() {
        for e in [Errno::EIO, Errno::ENOSPC, Errno::EINTR] {
            let (_g, vp) = setup(6 * PAGE_SIZE);
            let uobj = uvn_attach(vp, PROT_READ | PROT_WRITE).expect("attached");
            let pages = dirty_run(&uobj, 4);
            vp.during_write(move || {
                vp.refuse_pages(&[0], e);
                vp.during_write(move || vp.refuse_pages(&[], e));
            });
            assert!(!msync(&uobj, 0), "{e:?}");
            assert_eq!(dirty(&pages), [0; 0], "{e:?}");
            assert!((0..4).all(|i| written(vp, i)));
            assert!(msync(&uobj, 0), "{e:?}");
            uobj.detach();
            teardown();
        }
    }

    /// Row 1097: a write that ends at the writer's limit on the size of a file (`RLIMIT_FSIZE`)
    /// has not written the rest, which stays dirty, and the flush says so. The next writer may
    /// have no limit.
    #[test]
    fn what_a_write_cut_short_leaves_out_stays_dirty() {
        let (_g, vp) = setup(6 * PAGE_SIZE);
        let uobj = uvn_attach(vp, PROT_READ | PROT_WRITE).expect("attached");
        let pages = dirty_run(&uobj, 4);
        vp.cut_writes(2 * PAGE_SIZE + 2);
        for _ in 0..2 {
            assert!(!msync(&uobj, 0));
            assert_eq!(dirty(&pages), [2, 3]);
        }
        assert!(written(vp, 0) && written(vp, 1) && !written(vp, 3));
        assert_eq!(super::super::page::unwritten_pages(), 0);
        vp.cut_writes(usize::MAX);
        assert!(msync(&uobj, 0));
        assert!((0..4).all(|i| written(vp, i)));
        uobj.detach();
        teardown();
    }

    /// The object's end is its pages' last chance: each of a cluster that failed is tried alone,
    /// though the one before it failed too.
    #[test]
    fn the_end_of_an_object_tries_each_page() {
        let (_g, vp) = setup((2 * FLUSH_PPS + 2) * PAGE_SIZE);
        let uobj = uvn_attach(vp, PROT_READ | PROT_WRITE).expect("attached");
        let _ = dirty_run(&uobj, 2 * FLUSH_PPS);
        let bad = [FLUSH_PPS - 1, FLUSH_PPS + 2];
        vp.refuse_pages(&bad, Errno::EIO);
        uvm_vnp_terminate(vp);
        for i in 0..2 * FLUSH_PPS {
            assert_eq!(written(vp, i), !bad.contains(&i), "page {i}");
        }
        assert_eq!(uobj.npages(), 0);
        uobj.detach();
        teardown();
    }

    /// At the object's end a page that cannot be written is dropped, and only that one: those
    /// put together with it are written. Whoever waits for the end (an unmount) has it.
    #[test]
    fn the_end_of_an_object_drops_what_cannot_be_written() {
        for unmount in [true, false] {
            let (_g, vp) = setup(6 * PAGE_SIZE);
            let uobj = uvn_attach(vp, PROT_READ | PROT_WRITE).expect("attached");
            let _ = dirty_run(&uobj, 4);
            vp.refuse_pages(&[1], Errno::ENOSPC);
            let (u, use0) = (uvn(&uobj), vp.usecount());
            if unmount {
                uvm_vnp_terminate(vp);
            } else {
                assert!(!uvm_vnp_uncache(vp), "mapped");
                uobj.detach();
                assert_eq!((vp.usecount(), u.flags()), (use0 - 1, 0));
            }
            assert_eq!(u.object().npages(), 0);
            let there: Vec<bool> = (0..4).map(|i| written(vp, i)).collect();
            assert_eq!(there, [true, false, true, true]);
            if unmount {
                ObjRef::Vnode(u, true).detach();
            }
            teardown();
        }
    }

    /// Row 1098: the last flush of an object is under nobody's `RLIMIT_FSIZE`, whether it is the
    /// last to let go that makes it or an unmount: what every flush before it left dirty for that
    /// limit is in the file, and none of it was dropped.
    #[test]
    fn the_last_flush_of_an_object_is_under_nobody_s_limit() {
        for unmount in [true, false] {
            for limit in [0, PAGE_SIZE + 2] {
                let (_g, vp) = setup(6 * PAGE_SIZE);
                let uobj = uvn_attach(vp, PROT_READ | PROT_WRITE).expect("attached");
                let pages = dirty_run(&uobj, 4);
                vp.cut_writes(limit);
                let past: Vec<usize> = (limit / PAGE_SIZE..4).collect();
                assert!(!msync(&uobj, 0));
                assert_eq!(vp.last_ioflag(), IO_PAGER, "msync(2)");
                assert_eq!(dirty(&pages), past);
                uvm_vnp_sync(None);
                assert_eq!(vp.last_ioflag(), IO_PAGER, "sync(2)");
                assert_eq!(dirty(&pages), past);

                let u = uvn(&uobj);
                if unmount {
                    uvm_vnp_terminate(vp);
                } else {
                    assert!(!uvm_vnp_uncache(vp), "mapped");
                    uobj.detach();
                }
                assert_eq!(vp.last_ioflag(), IO_PAGER | IO_NOLIMIT);
                assert!((0..4).all(|i| written(vp, i)), "limit {limit}");
                assert_eq!(vp.contents().len(), 6 * PAGE_SIZE);
                assert_eq!(u.object().npages(), 0);
                if unmount {
                    ObjRef::Vnode(u, true).detach();
                }
                teardown();
            }
        }
    }

    /// Row 1098: with no limit the last flush still writes nothing past the end of the file: the
    /// page where it ends is written up to there, and one past the end is not.
    #[test]
    fn the_last_flush_makes_no_file_longer() {
        let (_g, vp) = setup(6 * PAGE_SIZE);
        let was = vp.contents();
        let uobj = uvn_attach(vp, PROT_READ | PROT_WRITE).expect("attached");
        let pages = dirty_run(&uobj, 3);
        write_page(pages[2], &[b'Z'; PAGE_SIZE]);
        // What is past them goes with the end of the file, as uvm_vnp_setsize has it.
        assert!(
            flush(
                &uobj,
                3 * PAGE_SIZE as Voff,
                6 * PAGE_SIZE as Voff,
                PGO_FREE
            )
            .0
        );
        vp.cut_writes(0);
        let u = uvn(&uobj);
        // The file was cut before page 1, whose put comes all the same.
        u.resize_test(PAGE_SIZE as Voff);
        {
            let mut w = uobj.lock().write();
            pages[1].set_bits(PG_BUSY);
            let slot = [PageSlot::Page(pages[1])];
            let put = uvn_put(u, &mut w, &slot, 1, PGO_SYNCIO | PGO_NOWAIT | PGO_LAST);
            assert_eq!(put, VM_PAGER_BAD);
            pages[1].clear_bits(PG_BUSY);
        }
        assert_eq!(vp.take_asked(), 0);
        // It ends in page 2.
        let len = 2 * PAGE_SIZE + 100;
        u.resize_test(len as Voff);
        uvm_vnp_terminate(vp);
        let file = vp.contents();
        assert!((0..2).all(|i| written(vp, i)));
        assert!(file[2 * PAGE_SIZE..len].iter().all(|&b| b == b'Z'));
        assert_eq!(file[len..], was[len..], "past the end");
        uobj.detach();
        teardown();
    }

    /// Row 1065, sync(2): the object of a page that could not be written, or that another
    /// thread was writing just then, stays on the list of those to sync, mapped or not.
    #[test]
    fn sync_comes_back_to_what_it_could_not_write() {
        for busy in [false, true] {
            let (_g, vp) = setup(3 * PAGE_SIZE);
            let uobj = uvn_attach(vp, PROT_READ | PROT_WRITE).expect("attached");
            let u = uvn(&uobj);
            let pages = two_dirty(&uobj);
            uobj.detach(); // it persists
            if busy {
                // Page 0 is on its way to the file, and will come back dirty.
                pages[0].set_bits(PG_BUSY);
                let _w = u.object().lock().write();
                u.add_nio(1);
            } else {
                vp.refuse_pages(&[0], Errno::ENOSPC);
            }
            uvm_vnp_sync(None);
            assert_eq!(vp.contents()[2 * PAGE_SIZE..][..4], *b"two!");
            assert!(u.flags() & UVM_VNODE_WRITEABLE != 0, "busy: {busy}");
            if busy {
                let _w = u.object().lock().write();
                u.add_nio(-1);
                pages[0].clear_bits(PG_BUSY);
            } else {
                vp.refuse_pages(&[], Errno::ENOSPC);
            }
            uvm_vnp_sync(None);
            assert_eq!(vp.contents()[..4], *b"zero");
            assert!(
                u.flags() & UVM_VNODE_WRITEABLE == 0,
                "nothing is left to write"
            );
            uvm_vnp_terminate(vp);
            teardown();
        }
    }

    /// Row 1091: the thread that takes the machine down syncs the disks, and a page that cannot
    /// be written does not stop it.
    #[test]
    fn a_failed_write_does_not_stop_a_reboot() {
        use crate::base::reboot::REBOOTING;
        let (_g, vp) = setup(3 * PAGE_SIZE);
        let uobj = uvn_attach(vp, PROT_READ | PROT_WRITE).expect("attached");
        let pages = two_dirty(&uobj);
        vp.refuse_pages(&[0], Errno::EIO);
        REBOOTING.store(true, Ordering::Relaxed);
        let (tx, rx) = std::sync::mpsc::channel();
        std::thread::spawn(move || {
            kernel_lock();
            uvm_vnp_sync(None);
            kernel_unlock();
            let _ = tx.send(());
        });
        let end = rx.recv_timeout(std::time::Duration::from_secs(10));
        REBOOTING.store(false, Ordering::Relaxed);
        if end.is_err() {
            // Let it go before the test fails.
            wakeup(ptr::from_ref(&REBOOTING));
            let _ = rx.recv_timeout(std::time::Duration::from_secs(10));
        }
        assert_eq!(end, Ok(()));
        assert_eq!(dirty(&pages), [0]);
        uobj.detach();
        uvm_vnp_terminate(vp);
        teardown();
    }

    /// Waits until `done`, ten seconds at most.
    fn until(what: &str, done: impl Fn() -> bool) {
        let end = std::time::Instant::now() + std::time::Duration::from_secs(10);
        while !done() {
            assert!(std::time::Instant::now() < end, "never: {what}");
            std::thread::yield_now();
        }
    }

    /// Row 1050, the file's truncation first: it has the vnode's lock when another process
    /// msync(2)s the file. The msync waits for the lock with no page busy, so the truncation
    /// gets the pages past the new end; then the page that is left is written, and nothing
    /// is past the end.
    #[test]
    fn a_flush_lets_its_pages_go_while_another_has_the_vnode() {
        let (_g, vp) = setup(3 * PAGE_SIZE);
        vp.lock_for_real();
        let uobj = uvn_attach(vp, PROT_READ | PROT_WRITE).expect("attached");
        let pages = two_dirty(&uobj);
        let was = vp.contents();
        let u = uvn(&uobj);
        let use0 = vp.usecount();
        std::thread::scope(|s| {
            VnodeOps::lock(vp, LK_EXCLUSIVE).unwrap(); // ftruncate(2)
            let t = s.spawn(|| msync(&uobj, 0));
            until("the flush waits for the vnode", || vp.lock_waits() == 1);
            let busy = pages.map(|p| p.flags() & (PG_BUSY | PG_CLEAN));
            let held = uobj.lock().status();
            if busy != [0, 0] {
                VnodeOps::unlock(vp); // let the test end
            }
            assert_eq!(busy, [0, 0], "not busy, and dirty");
            assert_eq!((held, u.nio()), (0, 0), "nothing held");
            assert_eq!(vp.usecount(), use0 + 1, "the vnode is referenced");
            uvm_vnp_setsize(vp, PAGE_SIZE as Voff);
            assert_eq!(uobj.npages(), 1, "page 2 is tossed");
            VnodeOps::unlock(vp);
            assert!(t.join().unwrap());
        });
        assert_eq!(vp.contents()[..4], *b"zero");
        assert_eq!(vp.contents()[PAGE_SIZE..], was[PAGE_SIZE..], "not written");
        assert!(pages[0].flags() & (PG_CLEAN | PG_BUSY) == PG_CLEAN);
        assert_eq!((vp.lock_waits(), vp.usecount()), (1, use0), "one wait");
        assert_eq!(vp.nlocked(), 0);
        uobj.detach();
        teardown();
    }

    /// The truncation takes the very page that the flush waited for: with nothing left to put,
    /// the flush gives back the vnode's lock and its reference.
    #[test]
    fn a_flush_gives_the_vnode_back_when_its_page_is_gone() {
        let (_g, vp) = setup(3 * PAGE_SIZE);
        vp.lock_for_real();
        let uobj = uvn_attach(vp, PROT_READ | PROT_WRITE).expect("attached");
        let _ = two_dirty(&uobj);
        let was = vp.contents();
        let use0 = vp.usecount();
        std::thread::scope(|s| {
            VnodeOps::lock(vp, LK_EXCLUSIVE).unwrap(); // ftruncate(2)
            let t = s.spawn(|| msync(&uobj, 0));
            until("the flush waits for the vnode", || vp.lock_waits() == 1);
            uvm_vnp_setsize(vp, 0);
            VnodeOps::unlock(vp);
            assert!(t.join().unwrap());
        });
        assert_eq!(vp.contents(), was, "nothing written");
        assert_eq!((vp.nlocked(), vp.usecount(), uobj.npages()), (0, use0, 0));
        VnodeOps::lock(vp, LK_EXCLUSIVE | LK_NOWAIT).unwrap();
        VnodeOps::unlock(vp);
        uobj.detach();
        teardown();
    }

    /// The other order: the flush has the vnode, its page busy in the VOP_WRITE, when the
    /// truncation asks for the lock. The truncation waits for the lock and then for nothing.
    #[test]
    fn a_truncation_waits_for_a_flush_under_way() {
        let (_g, vp) = setup(3 * PAGE_SIZE);
        vp.lock_for_real();
        let uobj = uvn_attach(vp, PROT_READ | PROT_WRITE).expect("attached");
        let pages = two_dirty(&uobj);
        std::thread::scope(|s| {
            let (tx, rx) = std::sync::mpsc::channel();
            vp.during_write(move || {
                tx.send(()).unwrap();
                until("the truncation waits for the vnode", || {
                    vp.lock_waits() == 1
                });
                assert!(pages[0].flags() & PG_BUSY != 0);
            });
            let t = s.spawn(move || {
                rx.recv().unwrap();
                kernel_lock();
                VnodeOps::lock(vp, LK_EXCLUSIVE).unwrap();
                uvm_vnp_setsize(vp, 0);
                VnodeOps::unlock(vp);
                kernel_unlock();
            });
            assert!(msync(&uobj, 0));
            t.join().unwrap();
        });
        assert_eq!(vp.contents()[..4], *b"zero");
        assert_eq!(uobj.npages(), 0);
        uobj.detach();
        teardown();
    }

    /// Truncations and msyncs of one file, crossing as they fall: both ends come, and what the
    /// last msync found dirty is written.
    #[test]
    fn truncations_and_msyncs_of_one_file_cross_and_end() {
        const ROUNDS: usize = 300;
        let (_g, vp) = setup(3 * PAGE_SIZE);
        vp.lock_for_real();
        let uobj = uvn_attach(vp, PROT_READ | PROT_WRITE).expect("attached");
        let use0 = vp.usecount();
        // A page of the file, dirty with `n` in it, unless the truncation has the vnode or the
        // page is past the end just now.
        let dirty = |obj: &ObjRef, i: usize, n: usize| {
            let mut pps = [PageSlot::Empty; 1];
            let w = obj.lock().write();
            let off = (i * PAGE_SIZE) as Voff;
            let r = uvn_get_sync(
                uvn(obj),
                w,
                off,
                &mut pps,
                &mut 1,
                0,
                PROT_READ,
                0,
                PGO_SYNCIO,
            );
            if r == VM_PAGER_OK {
                let pg = pps[0].page().unwrap();
                write_bytes(pg, &n.to_le_bytes());
                pg.clear_bits(PG_CLEAN);
                unbusy(obj, pg);
            }
            r == VM_PAGER_OK
        };
        let (tx, rx) = std::sync::mpsc::channel();
        let end = std::sync::Arc::new(core::sync::atomic::AtomicUsize::new(0));
        // Two that msync, each a page of its own dirty at each round, and one that truncates.
        for page in [0, 2] {
            let (obj, tx, end) = (uobj.clone(), tx.clone(), end.clone());
            std::thread::spawn(move || {
                for n in 1..=ROUNDS {
                    while !dirty(&obj, page, n) {
                        std::thread::yield_now();
                    }
                    assert!(msync(&obj, 0));
                }
                end.fetch_add(1, Ordering::SeqCst);
                drop(obj);
                tx.send(page).unwrap();
            });
        }
        std::thread::spawn(move || {
            kernel_lock();
            while end.load(Ordering::SeqCst) != 2 {
                VnodeOps::lock(vp, LK_EXCLUSIVE).unwrap();
                uvm_vnp_setsize(vp, PAGE_SIZE as Voff);
                uvm_vnp_setsize(vp, 3 * PAGE_SIZE as Voff);
                VnodeOps::unlock(vp);
                std::thread::yield_now();
            }
            kernel_unlock();
            tx.send(1).unwrap();
        });
        for _ in 0..3 {
            let r = rx.recv_timeout(std::time::Duration::from_secs(60));
            assert!(r.is_ok(), "they wait for each other");
        }
        assert_eq!((vp.nlocked(), vp.usecount()), (0, use0));
        assert_eq!(vp.contents()[..8], ROUNDS.to_le_bytes());
        assert!(
            uobj.pages()
                .iter()
                .all(|p| p.flags() & (PG_BUSY | PG_CLEAN) == PG_CLEAN)
        );
        uobj.detach();
        teardown();
    }

    /// A page another flush had busy may come back dirty (its vnode was another's), so
    /// `MS_SYNC` waits for the page and writes it itself; it never answers with the page dirty.
    #[test]
    fn a_synchronous_flush_waits_for_a_busy_dirty_page() {
        for extra in [0, PGO_FREE] {
            let (_g, vp) = setup(3 * PAGE_SIZE);
            let uobj = uvn_attach(vp, PROT_READ | PROT_WRITE).expect("attached");
            let pages = two_dirty(&uobj);
            pages[1].set_bits(PG_BUSY); // the other flush's
            std::thread::scope(|s| {
                let t = s.spawn(|| msync(&uobj, extra));
                until("the flush waits for page 2, or ends", || {
                    pages[1].flags() & PG_WANTED != 0 || t.is_finished()
                });
                assert!(!t.is_finished(), "it answered with page 2 dirty");
                unbusy(&uobj, pages[1]);
                assert!(t.join().unwrap());
            });
            assert_eq!(vp.contents()[2 * PAGE_SIZE..][..4], *b"two!");
            assert_eq!(uobj.npages(), if extra == 0 { 2 } else { 0 });
            uobj.detach();
            teardown();
        }
    }

    /// Who wants a page while a put tries for the vnode's lock is woken when the put lets the
    /// page go; the flush then finds it that thread's, waits its turn and writes it.
    #[test]
    fn a_put_that_gives_up_wakes_who_waits_for_its_page() {
        let (_g, vp) = setup(3 * PAGE_SIZE);
        let uobj = uvn_attach(vp, PROT_READ | PROT_WRITE).expect("attached");
        let pages = two_dirty(&uobj);
        let (tx, rx) = std::sync::mpsc::channel();
        let other = uobj.clone();
        vp.refuse_lock(1);
        vp.during_refusal(move || {
            let t = std::thread::spawn(move || {
                let pg = get(&other, 0); // sleeps on the busy page
                unbusy(&other, pg);
            });
            until("the page is wanted", || pages[0].flags() & PG_WANTED != 0);
            tx.send(t).unwrap();
        });
        assert!(msync(&uobj, 0));
        let t = rx.recv().unwrap();
        until("the waiter has had the page", || t.is_finished());
        t.join().unwrap();
        assert_eq!(vp.refusals(), 0);
        assert_eq!(vp.contents()[..4], *b"zero");
        assert_eq!(vp.contents()[2 * PAGE_SIZE..][..4], *b"two!");
        assert!(pages.iter().all(|p| p.flags() & PG_CLEAN != 0));
        uobj.detach();
        teardown();
    }

    /// A put that gave up is made again once: the flush keeps the vnode's lock that it waited
    /// for, and does not ask for it, however often others would have it. The next page's put
    /// asks as the first did.
    #[test]
    fn a_put_is_made_again_once_with_the_lock_kept() {
        let (_g, vp) = setup(3 * PAGE_SIZE);
        let uobj = uvn_attach(vp, PROT_READ | PROT_WRITE).expect("attached");
        let pages = two_dirty(&uobj);
        let use0 = vp.usecount();
        vp.refuse_lock(2);
        vp.during_write(move || {
            assert_eq!(
                (vp.refusals(), vp.nlocked()),
                (1, 1),
                "one more refusal ready"
            );
            assert!(pages[0].flags() & PG_BUSY != 0);
        });
        assert!(msync(&uobj, 0));
        assert_eq!(vp.refusals(), 0, "page 2's put was refused once too");
        assert_eq!(
            (vp.nlocked(), vp.usecount(), uvn(&uobj).nio()),
            (0, use0, 0)
        );
        assert_eq!(vp.contents()[..4], *b"zero");
        assert_eq!(vp.contents()[2 * PAGE_SIZE..][..4], *b"two!");
        uobj.detach();
        teardown();
    }

    /// `uvm_vnp_terminate` of `vp`'s object on a thread of its own, since it may never end.
    fn terminate(vp: &'static testutil::MemVnode) -> std::sync::mpsc::Receiver<()> {
        let (tx, rx) = std::sync::mpsc::channel();
        std::thread::spawn(move || {
            uvm_vnp_terminate(vp);
            let _ = tx.send(());
        });
        rx
    }

    /// A get of the page at `off` that waits for all but the vnode's lock.
    fn ask(u: &'static Uvn, off: usize) -> (i32, Option<&'static VmPage>) {
        let mut pps = [PageSlot::Empty; 1];
        let w = u.object().lock().write();
        let r = uvn_get_sync(
            u,
            w,
            off as Voff,
            &mut pps,
            &mut 1,
            0,
            PROT_READ,
            0,
            PGO_SYNCIO,
        );
        (r, pps[0].page())
    }

    /// Row 1063, `umount -f` against a fault on a page that its flush has gone past: while the
    /// flush writes page 2, a get asks for page 0. It is to be made again; the page does not
    /// stay behind the flush, so the unmount ends, and the object is as any other after it.
    #[test]
    fn terminate_ends_though_a_fault_comes_in_behind_its_flush() {
        let (_g, vp) = setup(3 * PAGE_SIZE);
        let uobj = uvn_attach(vp, PROT_READ | PROT_WRITE).expect("attached");
        let pages = two_dirty(&uobj);
        pages[0].set_bits(PG_CLEAN);
        let u = uvn(&uobj);
        let (tx, behind) = std::sync::mpsc::channel();
        vp.during_write(move || {
            let (r, pg) = ask(u, 0);
            if let Some(pg) = pg {
                pg.clear_bits(PG_BUSY); // the fault is served
            }
            let _ = tx.send(r);
        });
        let end = terminate(vp).recv_timeout(std::time::Duration::from_secs(10));
        assert_eq!(
            behind.recv(),
            Ok(VM_PAGER_AGAIN),
            "the get behind the flush"
        );
        assert_eq!((end, uobj.npages()), (Ok(()), 0));
        assert_eq!(vp.contents()[2 * PAGE_SIZE..][..4], *b"two!");
        let left = UVM_VNODE_DYING | UVM_VNODE_VNISLOCKED | UVM_VNODE_IOSYNC;
        assert_eq!(u.flags() & left, 0);
        // The fault again: it waits for nobody.
        let (r, pg) = ask(u, 0);
        assert_eq!(r, VM_PAGER_OK);
        pg.expect("the page").clear_bits(PG_BUSY);
        uobj.detach();
        teardown();
    }

    /// The same with a get that has its page and waits for the object's I/O to end when the
    /// recycling begins: awake, it finds the vnode another's and gives the page back, for
    /// which the unmount waits.
    #[test]
    fn terminate_ends_though_a_fault_waits_for_an_iosync() {
        let (_g, vp) = setup(2 * PAGE_SIZE);
        let uobj = uvn_attach(vp, PROT_READ).expect("attached");
        let u = uvn(&uobj);
        let iosync = |on: bool| {
            let _w = uobj.lock().write();
            if on {
                u.or_flags(UVM_VNODE_IOSYNC);
            } else {
                // as uvn_flush's end
                u.clear_flags(UVM_VNODE_IOSYNC | UVM_VNODE_IOSYNCWANTED);
                wakeup(u.flags_chan());
            }
        };
        iosync(true);
        let t = std::thread::spawn(move || ask(u, 0).0);
        until("the get waits for the I/O", || {
            u.flags() & UVM_VNODE_IOSYNCWANTED != 0
        });
        let end = terminate(vp);
        until("the unmount waits for the page", || {
            let _w = uobj.lock().read();
            uobj.pages().iter().any(|p| p.flags() & PG_WANTED != 0)
        });
        iosync(false);
        assert_eq!(t.join().unwrap(), VM_PAGER_AGAIN);
        assert_eq!(end.recv_timeout(std::time::Duration::from_secs(10)), Ok(()));
        assert_eq!((uobj.npages(), u.nio()), (0, 0));
        uobj.detach();
        teardown();
    }

    /// Row 1062: a put finds the vnode being recycled (`umount -f`, a revoke). The flush lets
    /// the page go, dirty, and waits with nothing held; the recycling writes the pages and
    /// frees them, and only then does the flush answer. (The C's asserts, or goes round for
    /// ever with the object locked, which the recycling waits for.)
    #[test]
    fn a_flush_leaves_its_pages_to_the_vnode_s_recycling() {
        for sync in [PGO_SYNCIO, 0] {
            let (_g, vp) = setup(3 * PAGE_SIZE);
            vp.lock_for_real();
            let uobj = uvn_attach(vp, PROT_READ | PROT_WRITE).expect("attached");
            let u = uvn(&uobj);
            let pages = two_dirty(&uobj);
            let was = vp.contents();
            let use0 = vp.usecount();
            let (tx, rx) = std::sync::mpsc::channel();
            let obj = uobj.clone();
            vp.recycle(true); // vclean sets VXLOCK
            std::thread::spawn(move || {
                let mut w = obj.lock().write();
                let r = uvn_flush(uvn(&obj), &mut w, 0, 0, PGO_CLEANIT | PGO_ALLPAGES | sync);
                drop(w);
                tx.send(r).unwrap();
            });
            until("the flush waits for the recycling", || {
                vp.recycle_waits() == 1
            });
            let state = pages.map(|p| p.flags() & (PG_BUSY | PG_CLEAN));
            assert_eq!(state, [0, 0], "not busy, and dirty");
            assert_eq!((uobj.lock().status(), u.nio()), (0, 0), "nothing held");
            assert_eq!(vp.contents(), was);

            // vclean goes on: its own flush, under the vnode's lock.
            VnodeOps::lock(vp, LK_EXCLUSIVE).unwrap();
            uvm_vnp_terminate(vp);
            VnodeOps::unlock(vp);
            assert_eq!(vp.contents()[..4], *b"zero", "written by the recycling");
            assert_eq!(vp.contents()[2 * PAGE_SIZE..][..4], *b"two!");
            assert_eq!(uobj.npages(), 0);
            assert!(
                rx.try_recv().is_err(),
                "it answers when the recycling is over"
            );
            vp.recycle(false);
            let r = rx.recv_timeout(std::time::Duration::from_secs(10));
            assert_eq!(r, Ok(true));
            assert_eq!((vp.usecount(), vp.nlocked()), (use0, 0));
            uobj.detach();
            teardown();
        }
    }

    /// Row 1096: the recycling begins while a flush of another thread's writes page 0. The marks
    /// that it puts on the object are not that thread's: it does not write page 2 without the
    /// vnode's lock, but waits; nor does it let go of page 0, whose write failed, which the
    /// recycling then writes.
    #[test]
    fn a_flush_does_not_take_the_recycling_s_marks_for_its_own() {
        let (_g, vp) = setup(3 * PAGE_SIZE);
        vp.lock_for_real();
        let uobj = uvn_attach(vp, PROT_READ | PROT_WRITE).expect("attached");
        let u = uvn(&uobj);
        let pages = two_dirty(&uobj);
        let was = vp.contents();
        vp.refuse_pages(&[0], Errno::EIO);
        vp.during_write(move || {
            vp.recycle(true);
            u.terminating_test(true);
        });
        std::thread::scope(|s| {
            let t = s.spawn(|| msync(&uobj, 0));
            until("the flush waits for the recycling", || {
                t.is_finished() || vp.recycle_waits() != 0
            });
            assert!(!t.is_finished(), "it went on");
            assert_eq!(vp.contents(), was, "written without the lock");
            assert_eq!(dirty(&pages), [0, 1]);
            vp.refuse_pages(&[], Errno::EIO);
            VnodeOps::lock(vp, LK_EXCLUSIVE).unwrap();
            uvm_vnp_terminate(vp);
            VnodeOps::unlock(vp);
            vp.recycle(false);
            assert!(!t.join().unwrap(), "page 0's write failed");
        });
        assert_eq!(vp.contents()[..4], *b"zero");
        assert_eq!(vp.contents()[2 * PAGE_SIZE..][..4], *b"two!");
        assert_eq!((uobj.npages(), vp.nlocked()), (0, 0));
        uobj.detach();
        teardown();
    }

    /// The recycling of the vnode begins once the flush has its lock: the put under that lock
    /// asks the vnode for nothing, since the recycling waits for the lock, and is done.
    #[test]
    fn a_put_under_the_kept_lock_asks_the_vnode_for_nothing() {
        let (_g, vp) = setup(3 * PAGE_SIZE);
        vp.lock_for_real();
        let uobj = uvn_attach(vp, PROT_READ | PROT_WRITE).expect("attached");
        let _ = two_dirty(&uobj);
        let use0 = vp.usecount();
        // The second page is put with no lock kept, once the recycling is over.
        vp.during_write(|| vp.recycle(false));
        std::thread::scope(|s| {
            VnodeOps::lock(vp, LK_EXCLUSIVE).unwrap();
            let t = s.spawn(|| msync(&uobj, 0));
            until("the flush waits for the vnode", || vp.lock_waits() == 1);
            vp.recycle(true);
            VnodeOps::unlock(vp);
            until("the flush ends", || {
                t.is_finished() || vp.recycle_waits() != 0
            });
            vp.recycle(false);
            assert!(t.join().unwrap());
        });
        assert_eq!(vp.contents()[..4], *b"zero");
        assert_eq!(vp.contents()[2 * PAGE_SIZE..][..4], *b"two!");
        assert_eq!(vp.recycle_waits(), 0, "it asked");
        assert_eq!((vp.usecount(), vp.nlocked()), (use0, 0));
        uobj.detach();
        teardown();
    }

    /// What a transfer writes to a page that a put has let go reaches the file: the page's
    /// next writeback begins after it (`VmPage::writeback_begins`).
    #[test]
    fn a_transfer_to_a_page_that_a_put_let_go_is_written() {
        let (_g, vp) = setup(3 * PAGE_SIZE);
        vp.lock_for_real();
        let uobj = uvn_attach(vp, PROT_READ | PROT_WRITE).expect("attached");
        let pages = two_dirty(&uobj);
        // A read(2) of a raw disk to the page, begun before the flush and ended while the
        // flush waits for the vnode.
        pages[0].pin(true);
        std::thread::scope(|s| {
            VnodeOps::lock(vp, LK_EXCLUSIVE).unwrap();
            let t = s.spawn(|| msync(&uobj, 0));
            until("the flush waits for the vnode", || vp.lock_waits() == 1);
            pages[0].set_bits(PG_BUSY); // the test's view of it asks for that
            write_bytes(pages[0], b"disk");
            pages[0].clear_bits(PG_BUSY);
            super::super::page::uvm_page_unpin(pages[0]);
            VnodeOps::unlock(vp);
            assert!(t.join().unwrap());
        });
        assert_eq!(vp.contents()[..4], *b"disk");
        assert!(pages[0].flags() & PG_CLEAN != 0);
        uobj.detach();
        teardown();
    }

    /// Terminating an object whose vnode the caller has locked writes its pages under that
    /// lock, asking for none (`PGO_VNLOCKED`), and frees them.
    #[test]
    fn terminate_flushes_under_its_callers_vnode_lock() {
        let (_g, vp) = setup(3 * PAGE_SIZE);
        vp.lock_for_real();
        let uobj = uvn_attach(vp, PROT_READ | PROT_WRITE).expect("attached");
        let _ = two_dirty(&uobj);
        uobj.detach();
        VnodeOps::lock(vp, LK_EXCLUSIVE).unwrap();
        vp.refuse_lock(1);
        uvm_vnp_terminate(vp);
        assert_eq!((vp.refusals(), vp.nlocked()), (1, 1), "no lock asked for");
        vp.refuse_lock(0);
        VnodeOps::unlock(vp);
        assert_eq!(uobj.npages(), 0);
        assert_eq!(vp.contents()[2 * PAGE_SIZE..][..4], *b"two!");
        teardown();
    }

    #[test]
    fn ratecheck_lets_one_message_through_per_interval() {
        testutil::install();
        // The coarse uptime moves only when the timehands are wound up: one windup, so the
        // clock no longer reads (0, 0), the C's "never checked" mark.
        crate::time::tc::tc_ticktock();
        static LAST: Mutexed<(i64, i64)> = Mutexed::new(IPL_HIGH, (0, 0));
        // (0, 0) passes at once, whatever the clock says.
        assert!(ratecheck(&LAST, (5, 0)));
        // A second check within the interval does not.
        assert!(!ratecheck(&LAST, (3600, 0)));
        assert!(ratecheck(&LAST, (0, 0)));
    }

    #[test]
    fn a_flush_deactivating_a_page_under_read_keeps_the_pagers_view() {
        let (_g, vp) = setup(PAGE_SIZE);
        let uobj = uvn_attach(vp, PROT_READ).expect("attached");
        let u = uvn(&uobj);
        let flushed = std::sync::Arc::new(core::sync::atomic::AtomicBool::new(false));
        let seen = std::sync::Arc::clone(&flushed);
        // Inside VOP_READ (the page busy, held by the pager's view, the object unlocked),
        // another process deactivates the range (madvise(MADV_DONTNEED), the fault's
        // MADV_SEQUENTIAL flush): uvn_flush deactivates the busy page, whose page_protect
        // spares the view (the C deactivates it harmlessly).
        vp.during_read(move || {
            let mut w = u.object().lock().write();
            let _ = uvn_flush(u, &mut w, 0, PAGE_SIZE as Voff, PGO_DEACTIVATE);
            drop(w);
            seen.store(true, core::sync::atomic::Ordering::Relaxed);
        });
        let pg = get(&uobj, 0);
        assert!(flushed.load(core::sync::atomic::Ordering::Relaxed));
        assert!(pg.flags() & PQ_INACTIVE != 0, "deactivated while busy");
        // The read went on through the view.
        assert_eq!(bytes(pg)[..4], [0, 1, 2, 3]);
        let w = uobj.lock().write();
        pg.clear_bits(PG_BUSY);
        drop(w);
        uobj.detach();
        teardown();
    }
}
/* </TESTS> */
