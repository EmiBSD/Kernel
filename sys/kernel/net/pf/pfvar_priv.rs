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
 * Copyright (c) 2001 Daniel Hartmeier
 * Copyright (c) 2002 - 2013 Henning Brauer <henning@openbsd.org>
 * Copyright (c) 2016 Alexander Bluhm <bluhm@openbsd.org>
 * All rights reserved.
 *
 * Redistribution and use in source and binary forms, with or without
 * modification, are permitted provided that the following conditions
 * are met:
 *
 *    - Redistributions of source code must retain the above copyright
 *      notice, this list of conditions and the following disclaimer.
 *    - Redistributions in binary form must reproduce the above
 *      copyright notice, this list of conditions and the following
 *      disclaimer in the documentation and/or other materials provided
 *      with the distribution.
 *
 * THIS SOFTWARE IS PROVIDED BY THE COPYRIGHT HOLDERS AND CONTRIBUTORS
 * "AS IS" AND ANY EXPRESS OR IMPLIED WARRANTIES, INCLUDING, BUT NOT
 * LIMITED TO, THE IMPLIED WARRANTIES OF MERCHANTABILITY AND FITNESS
 * FOR A PARTICULAR PURPOSE ARE DISCLAIMED. IN NO EVENT SHALL THE
 * COPYRIGHT HOLDERS OR CONTRIBUTORS BE LIABLE FOR ANY DIRECT, INDIRECT,
 * INCIDENTAL, SPECIAL, EXEMPLARY, OR CONSEQUENTIAL DAMAGES (INCLUDING,
 * BUT NOT LIMITED TO, PROCUREMENT OF SUBSTITUTE GOODS OR SERVICES;
 * LOSS OF USE, DATA, OR PROFITS; OR BUSINESS INTERRUPTION) HOWEVER
 * CAUSED AND ON ANY THEORY OF LIABILITY, WHETHER IN CONTRACT, STRICT
 * LIABILITY, OR TORT (INCLUDING NEGLIGENCE OR OTHERWISE) ARISING IN
 * ANY WAY OUT OF THE USE OF THIS SOFTWARE, EVEN IF ADVISED OF THE
 * POSSIBILITY OF SUCH DAMAGE.
 *
 */
/* </LICENSES> */
/* <CODE> */
//! `<net/pfvar_priv.h>`: pf's kernel-private objects. This part (N8.5a): the locks of pf's
//! data and the witnesses that open it.
//!
//! Upstream: sys/net/pfvar_priv.h @ 3ce1f3f79392
//! LZ: sys/net/pfvar_priv.rs@e8249449d905
//!
//! The lock order is the C's (`pfvar_priv.h`, above `struct pf_state_list`): `KERNEL_LOCK`,
//! `NET_LOCK`, the state list's links ([`PF_STATE_LIST_RWL`]), [`PF_LOCK`], [`PF_STATE_LOCK`],
//! the state list's ends ([`PF_STATE_LIST_MTX`]). Every member of pf's objects lives in a cell
//! keyed to the lock the C names for it, and opens with that lock's witness; the legend, member
//! by member, is the `## Redesign` of each object's type.
//!
//! ## Deviations
//! - The `kstat(4)` members of the limiters (`pfstlim_ks`, `pfsrlim_ks`) are left out: kstat is
//!   not configured (`NKSTAT` 0), so they would always be NULL (LZ's deviation, kept).
//!
//! ## Redesign
//! - `PF_LOCK()`/`PF_UNLOCK()` are [`pf_lock`], which returns the witness [`PfWrite`]; its drop
//!   is the unlock. `PF_STATE_ENTER_WRITE()` is [`PfWrite::state_write`], so the state lock is
//!   taken exclusively only under `PF_LOCK` (every C site does: `pf.c:1315, 2203, 2345`,
//!   `pf_ioctl.c:1853-1854`), and `PF_STATE_ENTER_READ()` is [`pf_state_read`]. The
//!   `PF_ASSERT_LOCKED()` family are the witnesses' types: a function that needs a lock takes
//!   its witness, and the compiler makes the C's run-time assertion (`rw_status`) a type check.
//! - LZ's `PfGlobal<T>` (a newtype with a blanket `Sync`, one per static) has no equivalent:
//!   each of pf's statics is a cell on its lock (`hal`'s `Guarded`, `ExclGuarded`, `Mutexed`).
//! - The state list's two locks are statics of their own here (LZ: members of `PfStateList`), so
//!   the cells and the queue (`hal`'s `PinQueue`, bound to both at its first use) name them.

use core::marker::PhantomData;
use core::ops::{Deref, DerefMut};

use hal::cpu::intr::{IPL_NONE, IPL_SOFTNET};
use hal::sync::mutex::Mutexed;
use hal::sync::rwlock::{RawRwlock, ReadWitness, WriteWitness};

/// The witness of `PF_LOCK()`: [`PF_LOCK`] held exclusively, as at every C site. Made by
/// [`pf_lock`]; its drop is `PF_UNLOCK()`. Opens the cells of every member the C guards with
/// `pf_lock` (it derefs to `hal`'s witness, which the cells check).
pub struct PfWrite<'a>(WriteWitness<'a>);

impl PfWrite<'_> {
    /// `PF_STATE_ENTER_WRITE()`: the state lock, exclusive, under this `PF_LOCK`. The C takes
    /// it exclusively only with `PF_LOCK` held; the borrow makes that the type's order.
    pub fn state_write(&self) -> StWrite<'_> {
        StWrite {
            w: PF_STATE_LOCK.write(),
            _pf: PhantomData,
        }
    }
}

impl<'a> Deref for PfWrite<'a> {
    type Target = WriteWitness<'a>;

    fn deref(&self) -> &WriteWitness<'a> {
        &self.0
    }
}

impl<'a> DerefMut for PfWrite<'a> {
    fn deref_mut(&mut self) -> &mut WriteWitness<'a> {
        &mut self.0
    }
}

/// The witness of `PF_STATE_ENTER_WRITE()`, made only by [`PfWrite::state_write`] and living no
/// longer than the `PfWrite` it borrows; its drop is `PF_STATE_EXIT_WRITE()`.
pub struct StWrite<'p> {
    w: WriteWitness<'static>,
    _pf: PhantomData<&'p ()>,
}

impl Deref for StWrite<'_> {
    type Target = WriteWitness<'static>;

    fn deref(&self) -> &WriteWitness<'static> {
        &self.w
    }
}

impl DerefMut for StWrite<'_> {
    fn deref_mut(&mut self) -> &mut WriteWitness<'static> {
        &mut self.w
    }
}

/// The witness of `PF_STATE_ENTER_READ()`, made by [`pf_state_read`]; its drop is
/// `PF_STATE_EXIT_READ()`.
pub struct StRead(ReadWitness<'static>);

impl Deref for StRead {
    type Target = ReadWitness<'static>;

    fn deref(&self) -> &ReadWitness<'static> {
        &self.0
    }
}

/// `pf_lock`: the rule sets, the tables, the interfaces, the source nodes, the limiters and
/// most of a rule's run state (`pf_ioctl.c`'s `RWLOCK_INITIALIZER("pf_lock")`).
pub static PF_LOCK: RawRwlock = RawRwlock::new("pf_lock");

/// `pf_state_lock`: the state table (the keys' tree, `tree_id`, every key's states).
pub static PF_STATE_LOCK: RawRwlock = RawRwlock::new("pf_state_lock");

/// `pf_state_list.pfs_rwl`: the links between the states of the state list (`"pfstates"`).
pub static PF_STATE_LIST_RWL: RawRwlock = RawRwlock::new("pfstates");

/// `pf_state_list.pfs_mtx`: the state list's head and tail (`IPL_SOFTNET`).
pub static PF_STATE_LIST_MTX: Mutexed<()> = Mutexed::new(IPL_SOFTNET, ());

/// `pf_inp_mtx`: a state key's and a pcb's links to each other (`IPL_SOFTNET`, `pf.c:107`).
pub static PF_INP: Mutexed<()> = Mutexed::new(IPL_SOFTNET, ());

/// The purge's lock: the C's `static cur` of `pf_purge_expired_states` (`pf.c:2274`) has none,
/// since one task runs the purge; here the cursor is a cell on it (one uncontended pair per
/// purge call, not per state; `IPL_NONE`: taken in a task only).
pub static PF_PURGE: Mutexed<()> = Mutexed::new(IPL_NONE, ());

/// `PF_LOCK()`.
pub fn pf_lock() -> PfWrite<'static> {
    PfWrite(PF_LOCK.write())
}

/// `PF_STATE_ENTER_READ()`.
pub fn pf_state_read() -> StRead {
    StRead(PF_STATE_LOCK.read())
}
/* </CODE> */

/* <TESTS> */
#[cfg(test)]
mod tests {
    use hal::sync::rwlock::{ExclGuarded, Guarded, Witness};

    use super::*;

    #[test]
    fn the_witnesses_open_their_own_locks_cells() {
        let pf = pf_lock();
        assert_eq!(pf.lock_id(), PF_LOCK.id());
        let cell = ExclGuarded::new_keyed(&PF_LOCK, 7u32);
        assert_eq!(*cell.get(&*pf), 7);
        {
            let mut st = pf.state_write();
            assert_eq!(st.lock_id(), PF_STATE_LOCK.id());
            let st_cell = Guarded::new_keyed(&PF_STATE_LOCK, 1u32);
            *st_cell.get_mut(&mut *st) = 2;
            assert_eq!(*st_cell.get(&*st), 2);
        }
        drop(pf);
        let r = pf_state_read();
        assert_eq!(r.lock_id(), PF_STATE_LOCK.id());
    }

    #[test]
    #[should_panic]
    fn a_state_witness_does_not_open_a_pf_cell() {
        let pf = pf_lock();
        let cell = ExclGuarded::new_keyed(&PF_LOCK, 7u32);
        let st = pf.state_write();
        let _ = cell.get(&*st);
    }
}
/* </TESTS> */
