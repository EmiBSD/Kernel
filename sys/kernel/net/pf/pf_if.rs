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
 * Copyright 2005 Henning Brauer <henning@openbsd.org>
 * Copyright 2005 Ryan McBride <mcbride@openbsd.org>
 * Copyright (c) 2001 Daniel Hartmeier
 * Copyright (c) 2003 Cedric Berger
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
 */
/* </LICENSES> */

/* <CODE> */
//! pf's interface records, the kifs: one for every interface and group pf knows and for every
//! name a rule, state, route, source node or `set skip` refers to, attached or not, for the
//! kernel's pf.
//!
//! Upstream: sys/net/pf_if.c @ 3ce1f3f79392
//! LZ: sys/net/pf_if.rs@e8249449d905
//!
//! A kif is a counted item of `PFI_KIF_PL`, on `PFI_IFS` by name, under `PF_LOCK`. Its users
//! count themselves by kind ([`pfi_kif_ref`]); the [`pfi_kif_unref`] that leaves a kif with no
//! count, no interface and no group takes it off the tree, and its memory goes with the last
//! handle. A user holds both: its handle keeps the memory, its count keeps the kif known.
//!
//! What is here is the life of one kif. N8.5c adds the rest of `pf_if.c`: `pfi_initialize`
//! (which makes `PFI_KIF_PL` and `PFI_ALL`), the attach and detach of interfaces and groups,
//! `pfi_kif_match`, the dynamic addresses, the flags and the `DIOCI*` copies; N8.5e adds
//! `pfi_dynaddr_remove`. Until N8.7 `bsd`'s file runs.
//!
//! ## Redesign
//! - `pfi_kif_alloc` answers a [`PfiKifNew`], a kif nobody shares: the only thing
//!   [`pfi_kif_free`] frees and [`pfi_kif_insert`] puts on the tree. The C's
//!   `panic("kif is still alive")` in `pfi_kif_free` is that type: a kif is counted by its
//!   handle, and a `PfiKifNew` lends none.
//! - The C's `pfi_kif_get(name, &prealloc)` is two functions: [`pfi_kif_get`] by name, and
//!   [`pfi_kif_insert`], which takes the kif made beforehand. The C's one caller with a
//!   `prealloc` (`pf_kif_setup`) passes that kif's own name, so the name is not asked again.
//! - A name is bytes, read to its first NUL, to its end, or to `IFNAMSIZ - 1` bytes, whichever
//!   comes first. The C's `strlcpy` reads its source to a NUL that a wire `ifname` need not
//!   have (`docs/OPENBSD_BUGS.md`). A lookup compares the name itself; the C and LZ build a
//!   key on the stack (`struct pfi_kif_cmp`).
//! - The five counts of [`pfi_kif_ref`] and [`pfi_kif_unref`] are one `match` that gives the
//!   count and the name its log line prints.
//!
//! ## Deviations
//! - `pfi_kif_unref(NULL)` does nothing in the C; here the caller has a kif or does not call.

use core::cell::Cell;

use hal::mem::pool::{PR_NOWAIT, PoolArc};
use sysdefs::net::if_::IFNAMSIZ;
use sysdefs::net::pfvar::{
    PFI_IFLAG_ANY, PFI_KIF_REF_FLAG, PFI_KIF_REF_NONE, PFI_KIF_REF_ROUTE, PFI_KIF_REF_RULE,
    PFI_KIF_REF_SRCNODE, PFI_KIF_REF_STATE, PfiKifRefs,
};

use crate::assert::kpanic;
use crate::base::log::LOG_ERR;
use crate::base::prf::Str;
use crate::net::pf::pf_ruleset::dpfprintf;
use crate::net::pf::pfvar::{PFI_ALL, PFI_IFS, PFI_KIF_PL, PfiKif, PfiKifRef, PfiKifRun, cstr};
use crate::net::pf::pfvar_priv::PfWrite;
use crate::time::tc::gettime;

/// A kif [`pfi_kif_alloc`] made and nothing shares yet: no count, on no tree.
pub struct PfiKifNew(PfiKifRef);

/// What `strlcpy` into a `char[IFNAMSIZ]` keeps of `name`.
fn cut(name: &[u8]) -> &[u8] {
    let name = cstr(name);
    &name[..name.len().min(IFNAMSIZ - 1)]
}

/// `pfi_kif_alloc`: a kif named `name`, its counters zero from now on. `flags` are the pool's
/// (`PR_WAITOK` or `PR_NOWAIT`, the C's `mflags`); `None` when there is no memory.
pub fn pfi_kif_alloc(name: &[u8], flags: i32) -> Option<PfiKifNew> {
    let name = cut(name);
    let kif = PFI_KIF_PL.get_homed(flags, || {
        let mut n = [0; IFNAMSIZ];
        n[..name.len()].copy_from_slice(name);
        let mut kif = PfiKif::new(n);
        let any = name == b"any";
        let run = kif.run.get_mut_owned();
        run.pfik_tzero.set(gettime());
        if any {
            // Both, so that it works in the ioctl (`pfi_xcommit` copies the new ones) and
            // without one.
            run.pfik_flags_new.set(PFI_IFLAG_ANY);
            kif.pfik_flags.set(PFI_IFLAG_ANY);
        }
        kif
    })?;
    Some(PfiKifNew(kif))
}

/// `pfi_kif_free`: gives back a kif [`pfi_kif_insert`] did not take.
pub fn pfi_kif_free(kif: Option<PfiKifNew>) {
    drop(kif);
}

/// `pfi_kif_find`: the kif named `name`, lent under `PF_LOCK`.
pub fn pfi_kif_find<'a>(w: &'a PfWrite, name: &[u8]) -> Option<&'a PfiKif> {
    let name = cut(name);
    PFI_IFS.find_by(&**w, |k| name.cmp(cstr(&k.pfik_name)))
}

/// `pfi_kif_get` with no `prealloc`: the kif named `name`, made without sleeping and put on
/// the tree when there is none; `None` when there is no memory. The kif has no count of the
/// caller's: without a [`pfi_kif_ref`] it goes at the next unref.
pub fn pfi_kif_get(w: &mut PfWrite, name: &[u8]) -> Option<PfiKifRef> {
    if let Some(kif) = pfi_kif_find(w, name) {
        // Every kif of the tree is an item of `PFI_KIF_PL`, which is recorded.
        return PoolArc::from_ref(kif);
    }
    Some(pfi_kif_insert(w, pfi_kif_alloc(name, PR_NOWAIT)?))
}

/// `pfi_kif_get` with a `prealloc`, as `pf_kif_setup` calls it: `kif` on the tree, or, when
/// the tree has one of its name, that one, and `kif` is given back. No count, as
/// [`pfi_kif_get`].
pub fn pfi_kif_insert(w: &mut PfWrite, kif: PfiKifNew) -> PfiKifRef {
    let PfiKifNew(kif) = kif;
    if let Some((_, there)) = PFI_IFS.insert(&mut **w, kif.as_pin()) {
        let Some(there) = PoolArc::from_ref(there) else {
            kpanic(format_args!("pfi_kif_insert: a kif not in its pool"));
        };
        return there;
    }
    // The tree's reference; the caller's is its own.
    PoolArc::park(&kif);
    kif
}

/// The count of kind `what` with the name a log line gives it; `None` for no such kind.
fn kif_count(run: &PfiKifRun, what: PfiKifRefs) -> Option<(&Cell<i32>, &'static str)> {
    Some(match what {
        PFI_KIF_REF_RULE => (&run.pfik_rules, "rules"),
        PFI_KIF_REF_STATE => (&run.pfik_states, "state"),
        PFI_KIF_REF_ROUTE => (&run.pfik_routes, "route"),
        PFI_KIF_REF_SRCNODE => (&run.pfik_srcnodes, "src-node"),
        PFI_KIF_REF_FLAG => (&run.pfik_flagrefs, "flags"),
        _ => return None,
    })
}

/// `pfi_kif_ref`: one more user of kind `what`. `panic(9)` for no such kind, and for
/// `PFI_KIF_REF_NONE`, as in the C.
pub fn pfi_kif_ref(w: &mut PfWrite, kif: &PfiKif, what: PfiKifRefs) {
    let Some((n, _)) = kif_count(kif.run.get(&**w), what) else {
        kpanic(format_args!("pfi_kif_ref with unknown type"));
    };
    n.set(n.get().wrapping_add(1));
}

/// `pfi_kif_unref`: one user of kind `what` less (none for `PFI_KIF_REF_NONE`), and the kif
/// off the tree when nothing is left that needs it: no count, no interface, no group, and not
/// `PFI_ALL`. A kind that has no user is logged and changes nothing.
pub fn pfi_kif_unref(w: &mut PfWrite, kif: &PfiKifRef, what: PfiKifRefs) {
    let run = kif.run.get(&**w);
    if what != PFI_KIF_REF_NONE {
        let Some((n, kind)) = kif_count(run, what) else {
            kpanic(format_args!(
                "pfi_kif_unref ({}) with unknown type",
                Str(&kif.pfik_name)
            ));
        };
        if n.get() <= 0 {
            dpfprintf(
                LOG_ERR,
                format_args!(
                    "pfi_kif_unref ({}): {kind} refcount <= 0",
                    Str(&kif.pfik_name)
                ),
            );
            return;
        }
        n.set(n.get() - 1);
    }

    if kif.pfik_ifp.get(&**w).is_some()
        || kif.pfik_group.get(&**w).is_some()
        || PFI_ALL.get().is_some_and(|all| PoolArc::ptr_eq(all, kif))
    {
        return;
    }
    let counts = [
        &run.pfik_rules,
        &run.pfik_states,
        &run.pfik_routes,
        &run.pfik_srcnodes,
        &run.pfik_flagrefs,
    ];
    if counts.iter().any(|n| n.get() != 0) {
        return;
    }

    PFI_IFS.remove(&mut **w, kif);
    // The tree's reference: never the last, the caller holds `kif`.
    drop(PoolArc::drop_parked(&**kif));
}
/* </CODE> */

/* <TESTS> */
#[cfg(test)]
mod tests {
    // Carried from `bsd`'s pf_if.rs (`kifs_are_created_once_and_found_by_name`,
    // `references_keep_a_kif_until_the_last_is_dropped`), and the unterminated name, the
    // refused unref's line, the kifs that stay and the unknown kinds.

    use core::sync::atomic::AtomicU32;
    use std::boxed::Box;
    use std::sync::MutexGuard;

    use hal::ds::link::PtrWord;
    use hal::mem::malloc::{M_NOWAIT, MArc};
    use hal::mem::pool::{ArcSlot, PR_WAITOK};
    use hal::sync::slot::ReadMostly;
    use sysdefs::net::if_::IFG_ALL;

    use super::*;
    use crate::net::if_::{TestDriver, test_ifnet_fresh};
    use crate::net::if_var::{AtomicCell, IfgGroup, IfgMembers};
    use crate::net::pf::pfvar::PF_STATUS;
    use crate::net::pf::pfvar_priv::pf_lock;
    use crate::net::pf::pfvar_priv::testpf;

    /// `M_IFGROUP`: the `malloc(9)` type of the interface groups (a copy).
    const M_IFGROUP: i32 = 10;

    /// The five kinds of user.
    const KINDS: [(PfiKifRefs, &str); 5] = [
        (PFI_KIF_REF_STATE, "state"),
        (PFI_KIF_REF_RULE, "rules"),
        (PFI_KIF_REF_ROUTE, "route"),
        (PFI_KIF_REF_SRCNODE, "src-node"),
        (PFI_KIF_REF_FLAG, "flags"),
    ];

    /// The pf tests' turn; every test leaves the tree empty.
    fn setup() -> MutexGuard<'static, ()> {
        let turn = testpf::setup();
        assert!(PFI_IFS.is_empty(&*pf_lock()), "an earlier test's");
        turn
    }

    /// `pfi_kif_get`, with memory.
    fn get(w: &mut PfWrite, name: &[u8]) -> PfiKifRef {
        pfi_kif_get(w, name).unwrap()
    }

    /// The five counts, in [`KINDS`]' order.
    fn counts(w: &PfWrite, kif: &PfiKif) -> [i32; 5] {
        KINDS.map(|(what, _)| kif_count(kif.run.get(&**w), what).unwrap().0.get())
    }

    #[test]
    fn kifs_are_created_once_and_found_by_name() {
        let _turn = setup();
        let nout = PFI_KIF_PL.nout();
        let mut w = pf_lock();
        let w = &mut w;

        assert!(pfi_kif_find(w, b"tkif0").is_none());
        let k = get(w, b"tkif0");
        assert_eq!(cstr(&k.pfik_name), b"tkif0");
        assert_eq!(counts(w, &k), [0; 5]);
        assert_eq!(PoolArc::count(&k), 2, "the tree's and the test's");
        assert!(PoolArc::ptr_eq(&get(w, b"tkif0\0junk"), &k));
        let found = pfi_kif_find(w, b"tkif0").and_then(PoolArc::from_ref);
        assert!(PoolArc::ptr_eq(&found.unwrap(), &k));

        // A kif made beforehand goes on the tree when its name is new...
        let new = pfi_kif_alloc(b"tkif1", PR_WAITOK).unwrap();
        assert!(pfi_kif_find(w, b"tkif1").is_none());
        assert_eq!(PFI_KIF_PL.nout(), nout + 2);
        let k1 = pfi_kif_insert(w, new);
        assert_eq!(PoolArc::count(&k1), 2);
        assert!(PoolArc::ptr_eq(&get(w, b"tkif1"), &k1));
        // ... and back to the pool when it is not: the tree's answers.
        let new = pfi_kif_alloc(b"tkif1", PR_WAITOK).unwrap();
        assert_eq!(PFI_KIF_PL.nout(), nout + 3);
        let again = pfi_kif_insert(w, new);
        assert!(PoolArc::ptr_eq(&again, &k1));
        assert_eq!(PFI_KIF_PL.nout(), nout + 2);
        // One never put on the tree is freed.
        pfi_kif_free(pfi_kif_alloc(b"tkif2", PR_WAITOK));
        pfi_kif_free(None);
        assert_eq!(PFI_KIF_PL.nout(), nout + 2);

        // With no user, interface or group, a kif goes at the next unref.
        pfi_kif_unref(w, &k, PFI_KIF_REF_NONE);
        pfi_kif_unref(w, &k1, PFI_KIF_REF_NONE);
        assert!(PFI_IFS.is_empty(&**w));
        drop((k, k1, again));
        assert_eq!(PFI_KIF_PL.nout(), nout);
    }

    /// `any` matches every interface but loopbacks: its flag is in both sets from the start.
    #[test]
    fn a_new_kif_is_dated_and_any_is_flagged() {
        let _turn = setup();
        let w = pf_lock();
        for (name, flags) in [
            (&b"any"[..], PFI_IFLAG_ANY),
            (b"any\0x", PFI_IFLAG_ANY),
            (b"any0", 0),
            (b"an", 0),
            (b"", 0),
        ] {
            let before = gettime();
            let PfiKifNew(k) = pfi_kif_alloc(name, PR_WAITOK).unwrap();
            let run = k.run.get(&*w);
            assert_eq!(
                (k.pfik_flags.get(), run.pfik_flags_new.get()),
                (flags, flags)
            );
            assert!((before..=gettime()).contains(&run.pfik_tzero.get()));
            assert_eq!(PoolArc::count(&k), 1);
        }
    }

    /// The 16 bytes of a wire `ifname` with no NUL in them name the first 15, whole, and
    /// nothing after them is read (`docs/OPENBSD_BUGS.md`).
    #[test]
    fn a_name_with_no_nul_is_cut_as_strlcpy_cuts() {
        let _turn = setup();
        let mut w = pf_lock();
        let w = &mut w;
        let wire = *b"0123456789abcdefSECRET";
        let k = get(w, &wire[..IFNAMSIZ]);
        assert_eq!(k.pfik_name, *b"0123456789abcde\0");
        for name in [&wire[..], &wire[..IFNAMSIZ], &wire[..IFNAMSIZ - 1]] {
            assert!(PoolArc::ptr_eq(&get(w, name), &k));
        }
        assert!(pfi_kif_find(w, &wire[..IFNAMSIZ - 2]).is_none());
        pfi_kif_unref(w, &k, PFI_KIF_REF_NONE);
        assert!(PFI_IFS.is_empty(&**w));
    }

    #[test]
    fn references_keep_a_kif_until_the_last_is_dropped() {
        let _turn = setup();
        let nout = PFI_KIF_PL.nout();
        let mut w = pf_lock();
        let w = &mut w;
        for (i, (what, _)) in KINDS.into_iter().enumerate() {
            let k = get(w, b"tref0");
            pfi_kif_ref(w, &k, what);
            pfi_kif_ref(w, &k, what);
            let mut want = [0; 5];
            want[i] = 2;
            assert_eq!(counts(w, &k), want);
            // Another kind's unref is refused; NONE takes nothing.
            pfi_kif_unref(w, &k, KINDS[(i + 1) % 5].0);
            pfi_kif_unref(w, &k, PFI_KIF_REF_NONE);
            pfi_kif_unref(w, &k, what);
            want[i] = 1;
            assert_eq!(counts(w, &k), want);
            assert!(pfi_kif_find(w, b"tref0").is_some());
            pfi_kif_unref(w, &k, what);
            assert!(pfi_kif_find(w, b"tref0").is_none());
            // The memory is the last handle's, and the name is free for another kif.
            assert_eq!((PoolArc::count(&k), PFI_KIF_PL.nout()), (1, nout + 1));
            let other = get(w, b"tref0");
            assert!(!PoolArc::ptr_eq(&other, &k));
            pfi_kif_unref(w, &other, PFI_KIF_REF_NONE);
        }
        assert_eq!(PFI_KIF_PL.nout(), nout);
    }

    #[test]
    fn an_unref_of_no_reference_is_logged() {
        let _turn = setup();
        let debug = PF_STATUS.debug.get();
        PF_STATUS.debug.set(LOG_ERR as u32);
        let mut w = pf_lock();
        let w = &mut w;
        let k = get(w, b"tlog0");
        for (what, _) in KINDS {
            pfi_kif_unref(w, &k, what);
        }
        PF_STATUS.debug.set(debug);
        assert_eq!(counts(w, &k), [0; 5]);
        assert!(pfi_kif_find(w, b"tlog0").is_some(), "refused: it stays");
        for (_, kind) in KINDS {
            let line = std::format!("<3>pf: pfi_kif_unref (tlog0): {kind} refcount <= 0\n");
            assert_eq!(crate::testutil::printf_count_here(&line), 1, "{line}");
        }
        pfi_kif_unref(w, &k, PFI_KIF_REF_NONE);
        assert!(PFI_IFS.is_empty(&**w));
    }

    /// An interface or a group keeps its kif with no count, and so does being `PFI_ALL`.
    #[test]
    fn attached_kifs_and_all_stay() {
        let _turn = setup();
        let ifp = test_ifnet_fresh(b"tatt0", Box::leak(Box::new(TestDriver::new())));
        let mut w = pf_lock();
        let w = &mut w;
        let k = get(w, b"tatt0");
        *k.pfik_ifp.get_mut(&mut **w) = Some(ifp);
        pfi_kif_ref(w, &k, PFI_KIF_REF_STATE);
        pfi_kif_unref(w, &k, PFI_KIF_REF_STATE);
        pfi_kif_unref(w, &k, PFI_KIF_REF_NONE);
        assert!(pfi_kif_find(w, b"tatt0").is_some());
        *k.pfik_ifp.get_mut(&mut **w) = None;
        pfi_kif_unref(w, &k, PFI_KIF_REF_NONE);
        assert!(pfi_kif_find(w, b"tatt0").is_none());

        // So does a group.
        let group = MArc::new(
            M_IFGROUP,
            M_NOWAIT,
            IfgGroup {
                ifg_group: *b"tgrp\0\0\0\0\0\0\0\0\0\0\0\0",
                ifg_refcnt: AtomicU32::new(1),
                ifg_pf_kif: PtrWord::new(),
                ifg_pf_kif_n: ArcSlot::new(),
                ifg_carp_demoted: AtomicCell::new(),
                ifg_members: ReadMostly::new(IfgMembers::new()),
            },
        );
        let k = get(w, b"tgrp");
        *k.pfik_group.get_mut(&mut **w) = Some(group.unwrap());
        pfi_kif_unref(w, &k, PFI_KIF_REF_NONE);
        assert!(pfi_kif_find(w, b"tgrp").is_some());
        drop(k.pfik_group.get_mut(&mut **w).take());
        pfi_kif_unref(w, &k, PFI_KIF_REF_NONE);
        assert!(pfi_kif_find(w, b"tgrp").is_none());

        // `PFI_ALL` is set once for the process, as `pfi_initialize` sets it.
        let all = PFI_ALL.get().cloned().unwrap_or_else(|| {
            let PfiKifNew(all) = pfi_kif_alloc(IFG_ALL, PR_WAITOK).unwrap();
            assert!(PFI_ALL.set(all.clone()).is_ok());
            all
        });
        assert!(PFI_IFS.insert(&mut **w, all.as_pin()).is_none());
        pfi_kif_ref(w, &all, PFI_KIF_REF_RULE);
        pfi_kif_unref(w, &all, PFI_KIF_REF_RULE);
        assert!(PoolArc::ptr_eq(&get(w, IFG_ALL), &all));
        PFI_IFS.remove(&mut **w, &all);
    }

    #[test]
    #[should_panic(expected = "pfi_kif_ref with unknown type")]
    fn a_ref_of_no_kind_panics() {
        let _turn = setup();
        let k = testpf::kif("tnone0");
        pfi_kif_ref(&mut pf_lock(), &k, PFI_KIF_REF_NONE);
    }

    #[test]
    #[should_panic(expected = "pfi_kif_unref (tnone1) with unknown type")]
    fn an_unref_of_an_unknown_kind_panics() {
        let _turn = setup();
        let k = testpf::kif("tnone1");
        pfi_kif_unref(&mut pf_lock(), &k, 6);
    }
}
/* </TESTS> */
