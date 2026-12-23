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
 * Copyright (c) 2002 - 2018 Henning Brauer <henning@openbsd.org>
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
 * Effort sponsored in part by the Defense Advanced Research Projects
 * Agency (DARPA) and Air Force Research Laboratory, Air Force
 * Materiel Command, USAF, under agreement number F30602-01-2-0537.
 *
 */
/* </LICENSES> */

/* <CODE> */
//! pf's queues on the interfaces' send queues (`pf_ioctl.c`, N8.5h): the queues of a
//! transaction made the active ones, with a conditioner (HFSC or FQ-CoDel) for each interface
//! that has a root queue, and the default one back on each that lost its own.
//!
//! A queue on a list has one parked reference (`PoolArc::park`) and a rule's count on its kif;
//! [`pf_queue_insert`] takes both, [`pf_free_queues`] gives them back.
//!
//! Upstream: sys/net/pf_ioctl.c @ 3ce1f3f79392
//! LZ: sys/net/pf_ioctl.rs@e8249449d905
//!
//! ## Deviations
//! - A second root queue on an interface is refused, `EINVAL` (`docs/OPENBSD_BUGS.md` 523). The
//!   C makes a conditioner for each and leaves the one that was never configured attached.
//! - A queue under a parent on an interface with no root queue is refused, `EINVAL`, and
//!   nothing is attached (`docs/OPENBSD_BUGS.md` 833). The C asserts it, or reads a null
//!   pointer without `DIAGNOSTIC`.
//!
//! ## Redesign
//! - `struct pf_queue_if`'s operations and state words are a value, [`Conditioner`], owned by
//!   the array of a call until it is attached: an error drops the array, the C's walk with
//!   `pfq_free`. The C's list grows by one `malloc(9)` a root queue; the array is one, after a
//!   walk that counts them.
//! - The lists do not trade names (`pf_queues_active`, `pf_queues_inactive`, two pointers to an
//!   array of two): their elements change place, a few pointer writes (`PinList::concat`).
//! - The search for another root queue on the same kif ([`pf_queue_insert`]) walks the
//!   transaction's queues, once for each root queue there is: the C has no such check. A rule
//!   set has one root queue for each interface.
//! - `pf_queue_manager` is `net::hfsc`'s: the flow queue of an HFSC class.

use hal::ds::pinlist::PinList;
use hal::mem::malloc::{M_WAITOK, MArray, MBox};
use hal::mem::pool::PoolArc;
use sysdefs::base::errno::Errno;
use sysdefs::net::pfvar::{PFI_KIF_REF_RULE, PFQS_ROOTCLASS, PfQueuespecWire};

use crate::assert::kpanic;
use crate::net::fq_codel::Fqcodel;
use crate::net::hfsc::HfscIf;
use crate::net::if_var::Ifnet;
use crate::net::ifq::{Discipline, ifq_attach_disc, ifq_attach_priq};
use crate::net::pf::pf_if::{pfi_kif_ref, pfi_kif_unref};
use crate::net::pf::pfvar::{
    M_PF, PF_QUEUES_ACTIVE, PF_QUEUES_INACTIVE, PfQueueEntries, PfQueuespec,
};
use crate::net::pf::pfvar_priv::PfWrite;

/// The interface of `q`, if it is there.
fn queue_ifp(w: &PfWrite, q: &PfQueuespec) -> Option<&'static Ifnet> {
    q.kif.as_ref().and_then(|kif| *kif.pfik_ifp.get(&**w))
}

/// The interface `q` is the root queue of, if it is there.
fn root_ifp(w: &PfWrite, q: &PfQueuespec) -> Option<&'static Ifnet> {
    if q.wire.parent_qid != 0 {
        return None;
    }
    queue_ifp(w, q)
}

/// The end of `DIOCADDQUEUE`: `q` is the last queue of the transaction, and counts as a rule on
/// its interface's kif. `EINVAL` for a root queue where the transaction has one already.
pub fn pf_queue_insert(w: &mut PfWrite, q: PoolArc<PfQueuespec>) -> Result<(), Errno> {
    let Some(kif) = &q.kif else {
        kpanic(format_args!("pf: a queue on no interface"));
    };
    if q.wire.parent_qid == 0 {
        let there = |o: &PfQueuespec| {
            let same = o.kif.as_ref().is_some_and(|k| PoolArc::ptr_eq(k, kif));
            same && o.wire.parent_qid == 0
        };
        if PF_QUEUES_INACTIVE.iter(&**w).any(there) {
            return Err(Errno::EINVAL);
        }
    }
    pfi_kif_ref(w, kif, PFI_KIF_REF_RULE);
    PF_QUEUES_INACTIVE.insert_tail(&mut **w, q.as_pin());
    PoolArc::park(&q);
    Ok(())
}

/// `pf_free_queues`: the queues of `from`, one of pf's two lists, are forgotten.
pub fn pf_free_queues(w: &mut PfWrite, from: &PinList<PfQueueEntries>) {
    while let Some(q) = from.first(&**w).and_then(PoolArc::from_ref) {
        from.remove(&mut **w, &q);
        if let Some(kif) = &q.kif {
            pfi_kif_unref(w, kif, PFI_KIF_REF_RULE);
        }
        drop(PoolArc::drop_parked(&*q));
    }
}

/// `pf_remove_queues` (`DIOCSTOP`): the default conditioner back on the interfaces with a root
/// queue. The kernel lock is held, as for [`pf_create_queues`].
pub fn pf_remove_queues(w: &PfWrite) {
    for ifp in PF_QUEUES_ACTIVE.iter(&**w).filter_map(|q| root_ifp(w, q)) {
        ifq_attach_priq(ifp.if_snd());
    }
}

/// `struct pf_queue_if`'s `pfqops` and `disc`: what an interface's queues are made in before the
/// interface has it.
enum Conditioner {
    /// `pfq_hfsc_ops`.
    Hfsc(HfscIf),
    /// `pfq_fqcodel_ops`.
    FqCodel(MBox<Fqcodel>),
}

impl Conditioner {
    /// `pfq_alloc` of what the root queue `q` of `ifp` asks for.
    fn new(q: &PfQueuespecWire, ifp: &'static Ifnet) -> Self {
        if q.flags & PFQS_ROOTCLASS != 0 {
            Self::Hfsc(HfscIf::new(ifp))
        } else {
            Self::FqCodel(Fqcodel::new())
        }
    }

    /// `pfq_addqueue`.
    fn addqueue(&mut self, q: &PfQueuespecWire, ifp: &'static Ifnet) -> Result<(), Errno> {
        match self {
            Self::Hfsc(hif) => hif.addqueue(q, Some(ifp)),
            Self::FqCodel(fqc) => fqc.addqueue(q, Some(ifp)),
        }
    }
}

impl From<Conditioner> for Discipline {
    fn from(c: Conditioner) -> Self {
        match c {
            Conditioner::Hfsc(hif) => Self::Hfsc(hif),
            Conditioner::FqCodel(fqc) => Self::FqCodel(fqc),
        }
    }
}

/// `struct pf_queue_if`: an interface with a root queue, and its conditioner until it is
/// attached.
struct PfQueueIf {
    ifp: &'static Ifnet,
    disc: Option<Conditioner>,
}

/// `pf_ifp2q`.
fn pf_ifp2q<'a>(list: &'a mut [PfQueueIf], ifp: &Ifnet) -> Option<&'a mut PfQueueIf> {
    list.iter_mut().find(|qif| core::ptr::eq(qif.ifp, ifp))
}

/// `pf_create_queues` (`DIOCSTART`, and a commit): the conditioners of the active queues made,
/// configured and attached, and the default one on each interface whose root queue is of the
/// other list alone. On an error nothing was attached. The kernel lock is held: an HFSC
/// conditioner is freed under it.
pub fn pf_create_queues(w: &PfWrite) -> Result<(), Errno> {
    let roots = || {
        let q = PF_QUEUES_ACTIVE.iter(&**w);
        q.filter_map(|q| root_ifp(w, q).map(|ifp| (q, ifp)))
    };
    // The root queues, each with the private data of its interface's conditioner.
    let mut left = roots();
    let list = MArray::new(M_PF, M_WAITOK, roots().count(), |_| match left.next() {
        Some((q, ifp)) => PfQueueIf {
            ifp,
            disc: Some(Conditioner::new(&q.wire, ifp)),
        },
        None => kpanic(format_args!("pf_create_queues: a queue went under PF_LOCK")),
    });
    let mut list = list.ok_or(Errno::ENOMEM)?;

    // And now everything.
    for q in PF_QUEUES_ACTIVE.iter(&**w) {
        let Some(ifp) = queue_ifp(w, q) else {
            continue;
        };
        let disc = pf_ifp2q(&mut list, ifp).and_then(|qif| qif.disc.as_mut());
        disc.ok_or(Errno::EINVAL)?.addqueue(&q.wire, ifp)?;
    }

    // The root queues of the old list that have to go.
    for ifp in PF_QUEUES_INACTIVE.iter(&**w).filter_map(|q| root_ifp(w, q)) {
        if pf_ifp2q(&mut list, ifp).is_none() {
            ifq_attach_priq(ifp.if_snd());
        }
    }

    for qif in list.iter_mut() {
        if let Some(disc) = qif.disc.take() {
            ifq_attach_disc(qif.ifp.if_snd(), disc.into());
        }
    }
    Ok(())
}

/// The two lists' queues change place.
fn swap_queues(w: &mut PfWrite) {
    let active = PinList::<PfQueueEntries>::new();
    active.concat(&mut **w, &PF_QUEUES_ACTIVE);
    PF_QUEUES_ACTIVE.concat(&mut **w, &PF_QUEUES_INACTIVE);
    PF_QUEUES_INACTIVE.concat(&mut **w, &active);
}

/// `pf_commit_queues` (`DIOCXCOMMIT`): the transaction's queues are the active ones and the old
/// ones are forgotten. On an error both stay as they were.
pub fn pf_commit_queues(w: &mut PfWrite) -> Result<(), Errno> {
    swap_queues(w);
    if let Err(e) = pf_create_queues(w) {
        swap_queues(w);
        return Err(e);
    }
    pf_free_queues(w, &PF_QUEUES_INACTIVE);
    Ok(())
}
/* </CODE> */

/* <TESTS> */
#[cfg(test)]
mod tests {
    use std::sync::{MutexGuard, PoisonError};
    use std::vec::Vec;

    use hal::mem::pool::PR_NOWAIT;
    use hal::sync::klock::{kernel_lock, kernel_unlock};
    use hal::sync::netlock::{NETLOCK, NetHeld};
    use sysdefs::net::pfvar::{PFQS_DEFAULT, PFQS_FLOWQUEUE};

    use super::*;
    use crate::net::fq_codel::fqcodel_pf_qstats;
    use crate::net::hfsc::{hfsc_initialize, hfsc_pf_qstats};
    use crate::net::if_::test_ifnet;
    use crate::net::pf::ioctl_rule::pf_begin_rules;
    use crate::net::pf::pf_ruleset::pf_init_ruleset;
    use crate::net::pf::pfvar::PF_QUEUE_PL;
    use crate::net::pf::pfvar_priv::{pf_lock, testpf};
    use crate::time::timeout;

    /// The timeouts' turn (HFSC has one), pf's and the network's, and the kernel lock, which
    /// the ioctls hold.
    struct Fix {
        nout: u64,
        ifs: Vec<(&'static Ifnet, testpf::TreeKif)>,
        _g: [MutexGuard<'static, ()>; 3],
    }

    fn setup() -> Fix {
        let t = timeout::tests::LOCK
            .lock()
            .unwrap_or_else(PoisonError::into_inner);
        timeout::startup(100, 10_000, 10_000_000);
        let turn = testpf::setup();
        let g = crate::net::if_::tests::setup();
        timeout::timeout_test_reset();
        let _ = hfsc_initialize();
        let ifs = ["tpq0", "tpq1"].map(|n| {
            let (ifp, _) = test_ifnet(n.as_bytes());
            let kif = testpf::TreeKif::new(n);
            *kif.pfik_ifp.get_mut(&mut *pf_lock()) = Some(ifp);
            (ifp, kif)
        });
        kernel_lock();
        Fix {
            nout: PF_QUEUE_PL.nout(),
            ifs: ifs.into(),
            _g: [t, turn, g],
        }
    }

    impl Drop for Fix {
        fn drop(&mut self) {
            if !std::thread::panicking() {
                let mut w = pf_lock();
                assert!(PF_QUEUES_ACTIVE.is_empty(&*w) && PF_QUEUES_INACTIVE.is_empty(&*w));
                assert_eq!(PF_QUEUE_PL.nout(), self.nout);
                for (_, kif) in &self.ifs {
                    let n = kif.run.get(&*w).pfik_rules.get();
                    assert_eq!(n, 0);
                    *kif.pfik_ifp.get_mut(&mut *w) = None;
                }
            }
            kernel_unlock();
        }
    }

    /// `DIOCXBEGIN` on the main ruleset.
    fn begin() {
        pf_init_ruleset().unwrap();
        let guard = NETLOCK.write();
        let net = NetHeld::of(&guard).unwrap();
        pf_begin_rules(&mut pf_lock(), &net, b"").unwrap();
    }

    impl Fix {
        /// The conditioner on each interface.
        fn conditioners(&self) -> Vec<&'static str> {
            let name = |ifp: &'static Ifnet| {
                if crate::net::ifq::ifq_is_priq(ifp.if_snd()) {
                    "priq"
                } else if fqcodel_pf_qstats(Some(ifp), -1).is_ok() {
                    "fqcodel"
                } else {
                    // Of an HFSC queue the error is that it has no such class.
                    assert_eq!(
                        hfsc_pf_qstats(Some(ifp), 999, -1).err(),
                        Some(Errno::EINVAL)
                    );
                    "hfsc"
                }
            };
            self.ifs.iter().map(|(ifp, _)| name(ifp)).collect()
        }

        /// The queue `wire` on the interface `i`, in the transaction.
        fn add(&self, i: usize, wire: PfQueuespecWire) -> Result<(), Errno> {
            let kif = (*self.ifs[i].1).clone();
            let q = PF_QUEUE_PL.get_homed(PR_NOWAIT, || PfQueuespec::new(wire, Some(kif)));
            pf_queue_insert(&mut pf_lock(), q.unwrap())
        }
    }

    /// Queue `qid` under `parent`, with a link-share curve.
    fn class(qid: u32, parent: u32, flags: u32) -> PfQueuespecWire {
        let mut q = PfQueuespecWire::zeroed();
        (q.qid, q.parent_qid, q.flags) = (qid, parent, flags);
        q.linkshare.m2.absolute = 1_000_000;
        q
    }

    /// A flow queue `qid` with `flows`.
    fn flows(qid: u32, flows: u32) -> PfQueuespecWire {
        let mut q = PfQueuespecWire::zeroed();
        (q.qid, q.flags) = (qid, PFQS_FLOWQUEUE | PFQS_DEFAULT);
        q.flowqueue.flows = flows;
        q
    }

    fn commit() -> Result<(), Errno> {
        pf_commit_queues(&mut pf_lock())
    }

    /// The queue ids of the active queues and of the transaction's.
    fn qids() -> [Vec<u32>; 2] {
        let w = pf_lock();
        [&PF_QUEUES_ACTIVE, &PF_QUEUES_INACTIVE].map(|l| l.iter(&*w).map(|q| q.wire.qid).collect())
    }

    /// Each interface has what its root queue says after a commit, and the default conditioner
    /// after one with no queue on it.
    #[test]
    fn a_commit_gives_each_interface_its_conditioner() {
        let f = setup();
        assert_eq!(f.conditioners(), ["priq", "priq"]);
        f.add(0, class(1, 0, PFQS_ROOTCLASS)).unwrap();
        f.add(0, class(2, 1, PFQS_DEFAULT)).unwrap();
        f.add(1, flows(3, 64)).unwrap();
        assert_eq!(f.conditioners(), ["priq", "priq"]);
        assert_eq!(commit(), Ok(()));
        assert_eq!(f.conditioners(), ["hfsc", "fqcodel"]);
        assert_eq!(qids(), [std::vec![1, 2, 3], std::vec![]]);
        assert!(hfsc_pf_qstats(Some(f.ifs[0].0), 2, -1).is_ok());

        // The other way round.
        f.add(0, flows(7, 64)).unwrap();
        assert_eq!(commit(), Ok(()));
        assert_eq!(f.conditioners(), ["fqcodel", "priq"]);
        assert_eq!(qids(), [std::vec![7], std::vec![]]);

        // `pfctl -d` and `-e`.
        pf_remove_queues(&pf_lock());
        assert_eq!(f.conditioners(), ["priq", "priq"]);
        assert_eq!(pf_create_queues(&pf_lock()), Ok(()));
        assert_eq!(f.conditioners(), ["fqcodel", "priq"]);

        assert_eq!(commit(), Ok(()));
        assert_eq!(f.conditioners(), ["priq", "priq"]);
    }

    /// A transaction that fails changes no interface and keeps both lists.
    #[test]
    fn a_failed_commit_changes_nothing() {
        let f = setup();
        f.add(0, class(1, 0, PFQS_ROOTCLASS)).unwrap();
        f.add(0, class(2, 1, PFQS_DEFAULT)).unwrap();
        commit().unwrap();

        // A flow queue of no flows; a parent that is no class; a child of no root queue on its
        // interface (`docs/OPENBSD_BUGS.md` 833). Each after a root queue that is right.
        let bad = [flows(5, 0), class(5, 9, 0), class(5, 1, 0)];
        for (n, wire) in bad.into_iter().enumerate() {
            f.add(0, class(1, 0, PFQS_ROOTCLASS)).unwrap();
            let on = usize::from(n != 1);
            f.add(on, wire).unwrap();
            assert_eq!(commit(), Err(Errno::EINVAL), "{n}");
            assert_eq!(qids(), [std::vec![1, 2], std::vec![1, 5]]);
            assert_eq!(f.conditioners(), ["hfsc", "priq"]);
            assert!(hfsc_pf_qstats(Some(f.ifs[0].0), 2, -1).is_ok());
            // Decision 68 (`docs/OPENBSD_BUGS.md` 836): the next transaction starts without
            // what the failed one, or one nobody ended, leaves there.
            begin();
            assert_eq!(qids(), [std::vec![1, 2], std::vec![]]);
        }
        commit().unwrap();
    }

    /// `docs/OPENBSD_BUGS.md` 523.
    #[test]
    fn an_interface_has_one_root_queue() {
        let f = setup();
        f.add(0, flows(1, 64)).unwrap();
        assert_eq!(f.add(0, flows(2, 64)), Err(Errno::EINVAL));
        assert_eq!(f.add(0, class(2, 0, PFQS_ROOTCLASS)), Err(Errno::EINVAL));
        f.add(1, flows(3, 64)).unwrap();
        commit().unwrap();
        // The active one is another transaction's.
        f.add(0, flows(4, 64)).unwrap();
        commit().unwrap();
        assert_eq!(f.conditioners(), ["fqcodel", "priq"]);
        commit().unwrap();
    }

    /// The queues of an interface that is not there wait for it.
    #[test]
    fn a_queue_waits_for_its_interface() {
        let f = setup();
        let ifp = f.ifs[1].1.pfik_ifp.get_mut(&mut *pf_lock()).take();
        f.add(1, flows(1, 64)).unwrap();
        commit().unwrap();
        assert_eq!(f.conditioners(), ["priq", "priq"]);
        *f.ifs[1].1.pfik_ifp.get_mut(&mut *pf_lock()) = ifp;
        assert_eq!(pf_create_queues(&pf_lock()), Ok(()));
        assert_eq!(f.conditioners(), ["priq", "fqcodel"]);
        commit().unwrap();
        assert_eq!(f.conditioners(), ["priq", "priq"]);
    }
}
/* </TESTS> */
