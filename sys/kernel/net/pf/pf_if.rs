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
//! An interface and a group attach to pf when they are made and detach when they go, their
//! kif known both ways meanwhile. What a rule names `(em0)` or `(egress:network)` is a
//! *dynamic address*: a table of the anchor `_pf` that holds the addresses the interface, or
//! the members of the group, have now, on the kif's list. Whatever changes them (an interface
//! or a group that comes or goes, a member, an address: the hook each interface's kif has
//! there) ends in [`pfi_kif_update`], which fills the tables of that kif and of its groups
//! again; a table two operands share is filled once per change.
//!
//! A dynamic address is on its kif's list with a reference of the list's own, parked
//! (`PoolArc::park`) by who puts it there (`pfi_dynaddr_setup`), beside the handle the rule
//! keeps: [`pfi_dynaddr_remove`] gives the list's back.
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
//! - The kif of an interface or a group is a typed slot, the C's `caddr_t` cast at each use:
//!   a group's under `PF_LOCK` (`ifg_pf_kif`), an interface's a cell of the net lock
//!   (`if_pf_kif`), since `pf_test` reads it for every packet before it takes `PF_LOCK`.
//!   So [`pfi_update_status`], which reads those of a group's members, takes the net lock's
//!   proof too: its callers hold it (`DIOCCLRSTATUS`, `pf_status_read`).
//! - `pfi_update_status` walks the group's members where they are; the C copies the list's
//!   head to its stack, or builds there a list of one for an interface.
//! - [`pfi_get_ifaces`] fills a slice and answers how many it filled, the C's `*size` both
//!   ways. Each image is made field by field: the C's `memcpy` of a kif carries its pointers
//!   (`docs/OPENBSD_BUGS.md` 485). They are zero here, but `pfik_ifp`, which base's snmpd
//!   compares with NULL: [`PFIK_IFP_PRESENT`] for a kif with an interface.
//! - The kif of an interface or a group and its owner hold each other, through the two slots
//!   and, for an interface, through the task of its address hook, whose argument is the kif:
//!   the detach takes all of them apart.
//! - Every function that reads an interface's addresses takes the proof of the net lock; the
//!   address hook, which its caller gives none, is lent one (`with_net_held`).
//! - [`pfi_kif_update`] is two levels, the kif's tables and then its groups', where the C
//!   calls itself: a group's name never ends in a digit (`if_addgroup`) and an interface's
//!   always does, so a group's kif has no interface and no groups of its own. It holds a
//!   handle to the dynamic address it updates, and keeps the list of groups by its snapshot.
//! - The address buffer is out of its cell, by value, while a table is filled from it.
//! - [`pfi_clear_flags`] holds a handle to the next kif while it clears one, the C's
//!   `RB_FOREACH_SAFE`.
//! - [`pfi_dynaddr_remove`] takes the operand's handle and leaves it in the rule, whose drop
//!   gives it back; the C clears the pointers one by one and frees the record there.
//! - [`pfi_dynaddr_copyout`] writes the count into the operand's wire image, given the handle
//!   the rule keeps beside it; the C finds the pointer in the copy and overwrites it.
//!
//! ## Deviations
//! - A kif is an item of the pool `pfikif`, `malloc(9)`ed as `M_PF` in the C: `vmstat -m` has
//!   one more row, and `M_PF` counts fewer bytes.
//! - A packet's kif with no interface matches no group and no `any` rule, where the C reads
//!   through the null pointer (`docs/OPENBSD_BUGS.md` 476); an interface with no kif adds
//!   nothing to a status and has nothing to clear (478); a group with none has no table to
//!   fill (477); an IPv6 address with no destination gives a `peer` table nothing (480).
//! - [`pfi_detach_ifnet`] and [`pfi_detach_ifgroup`] of what pf does not know take `PF_LOCK`
//!   to see it, where the C looks first.
//! - `pfi_set_flags` and `pfi_clear_flags` take any bits userland gives, `PFI_IFLAG_ANY`
//!   among them, as the C (`docs/OPENBSD_BUGS.md`).
//! - [`pfi_set_flags`] takes `pfik_flagrefs`' count for `PFI_IFLAG_SKIP` when the kif has none,
//!   so there is one or none of them. The C takes it when neither word of the flags has the
//!   bit, which can take a second one, and can take none (`docs/OPENBSD_BUGS.md` 909).
//! - [`pfi_set_flags`] answers `ENOMEM` when there is no memory for a new kif; the C panics
//!   (`docs/OPENBSD_BUGS.md` 996). [`pfi_attach_ifnet`], [`pfi_attach_ifgroup`] and
//!   [`pfi_group_change`] panic as the C's do: they have no error to give.
//! - `pfi_kif_unref(NULL)` does nothing in the C; here the caller has a kif or does not call.
//! - A kif that lost its last count stays with whoever holds it, off the tree, and may be
//!   counted on again; `pfi_kif_unref` does not take it off twice. The C has freed it
//!   (`docs/OPENBSD_BUGS.md` 650).

use core::cell::Cell;
use core::sync::atomic::{AtomicI64, Ordering};

use hal::cpu::intr::IPL_SOFTNET;
use hal::mem::malloc::{M_NOWAIT, M_WAITOK, MArray, MBox};
use hal::mem::pool::{AnyArc, ArcSlot, PR_LIMITFAIL, PR_NOWAIT, PR_WAITOK, PoolArc};
use hal::sync::netlock::NetHeld;
use hal::sync::once::OnceStatic;
use hal::sync::rwlock::ExclGuarded;
use libkern::string::strlcat::strlcat;
use sysdefs::base::errno::Errno;
use sysdefs::net::if_::{IFF_BROADCAST, IFF_LOOPBACK, IFF_POINTOPOINT, IFG_ALL, IFNAMSIZ};
use sysdefs::net::pfvar::{
    PF_ADDR_DYNIFTL, PF_RESERVED_ANCHOR, PF_TABLE_NAME_SIZE, PFI_AFLAG_BROADCAST,
    PFI_AFLAG_NETWORK, PFI_AFLAG_NOALIAS, PFI_AFLAG_PEER, PFI_IFLAG_ANY, PFI_IFLAG_SKIP,
    PFI_KIF_REF_FLAG, PFI_KIF_REF_NONE, PFI_KIF_REF_ROUTE, PFI_KIF_REF_RULE, PFI_KIF_REF_SRCNODE,
    PFI_KIF_REF_STATE, PFR_TFLAG_ACTIVE, PfAddr, PfAddrWrapWire, PfStatusWire, PfiKifRefs,
    PfiKifWire, PfrAddr,
};
use sysdefs::net::socket::{AF_INET, AF_INET6};
use sysdefs::netinet6::in6::{in6_is_addr_linklocal, in6_is_scope_embed};

use crate::assert::{kassert, kpanic};
use crate::base::log::{LOG_ERR, snprintf};
use crate::base::prf::Str;
use crate::base::task::Task;
use crate::net::if_::{if_addrhook_add, if_addrhook_del, with_net_held};
use crate::net::if_var::{AtomicCell, IfaddrRef, IfgGroup, IfgRef, IfgSet, Ifnet};
use crate::net::pf::pf_ruleset::{
    dpfprintf, pf_find_or_create_ruleset, pf_remove_if_empty_ruleset,
};
use crate::net::pf::pf_table::{pfr_dynaddr_update, pfr_match_addr};
use crate::net::pf::pf_table_ioctl::{
    PfrBuf, pfr_attach_table, pfr_detach_table, pfr_set_table_addrs,
};
use crate::net::pf::pfvar::{
    M_PF, PF_PART_RUN, PFI_ADDR_PL, PFI_ALL, PFI_IFS, PFI_KIF_PL, PfAddrHandle, PfiDynaddr,
    PfiDynaddrRef, PfiKif, PfiKifRef, PfiKifRun, PfrKtable, cstr, made, pf_match_addr,
};
use crate::net::pf::pfvar_priv::{PF_LOCK, PfWrite, pf_lock};
use crate::time::tc::gettime;

/// What `pfik_ifp` holds in the image of a kif that has an interface: a mark, never an address.
/// `snmpd_metrics(8)` tells an interface from a group by `pfik_ifp == NULL`
/// (`libexec/snmpd/snmpd_metrics/mib.c:1579`, `pfIfType`), and base reads the word nowhere else.
const PFIK_IFP_PRESENT: u64 = 1;
/// `pfi_buffer_max`'s first value.
const PFI_BUFFER_MIN: usize = 64;
/// `PFI_BUFFER_MAX`: the most addresses a dynamic table takes.
const PFI_BUFFER_MAX: usize = 0x10000;

/// A kif [`pfi_kif_alloc`] made and nothing shares yet: no count, on no tree.
pub struct PfiKifNew(PfiKifRef);

/// `pfi_buffer`, `pfi_buffer_cnt` and `pfi_buffer_max` (the array's length): the addresses of
/// a dynamic table while they are gathered ([`pfi_table_update`]).
pub struct PfiBuffer {
    /// `pfi_buffer`.
    pub addrs: MArray<PfrAddr>,
    /// `pfi_buffer_cnt`.
    pub cnt: usize,
}

impl PfiBuffer {
    /// Room for `max` addresses, none there; `None` when there is no memory (`flags` without
    /// `M_WAITOK`).
    pub fn new(max: usize, flags: i32) -> Option<Self> {
        let addrs = MArray::new(M_PF, flags, max, |_| PfrAddr::default())?;
        Some(Self { addrs, cnt: 0 })
    }

    /// Twice the room, the addresses kept, without sleeping; `false`, logged, past
    /// [`PFI_BUFFER_MAX`] or when there is no memory.
    fn grow(&mut self) -> bool {
        let max = self.addrs.len() * 2;
        if max > PFI_BUFFER_MAX {
            dpfprintf(
                LOG_ERR,
                format_args!(
                    "pfi_address_add: address buffer full ({}/{PFI_BUFFER_MAX})",
                    self.cnt
                ),
            );
            return false;
        }
        let Some(mut new) = Self::new(max, M_NOWAIT) else {
            dpfprintf(
                LOG_ERR,
                format_args!(
                    "pfi_address_add: no memory to grow buffer ({}/{PFI_BUFFER_MAX})",
                    self.cnt
                ),
            );
            return false;
        };
        new.addrs[..self.cnt].copy_from_slice(&self.addrs[..self.cnt]);
        self.addrs = new.addrs;
        true
    }
}

/// `pfi_buffer` (PF), made by [`pfi_initialize`]; empty only while [`pfi_table_update`] has it.
static PFI_BUFFER: OnceStatic<ExclGuarded<Option<PfiBuffer>>> = OnceStatic::new();

/// `pfi_update`: how many changes of interfaces, groups and addresses pf was told of (PF). A
/// dynamic table filled at this count (`pfrkt_larg`, 0 in a new one) holds what it is to.
static PFI_UPDATE: AtomicI64 = AtomicI64::new(1);

/// `pfi_update++`.
fn pfi_changed(_w: &PfWrite) {
    PFI_UPDATE.fetch_add(1, Ordering::Relaxed);
}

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

/// `pfi_initialize`: the kifs' pool, the address buffer and the kif of `all`, once.
///
/// It takes `PF_LOCK` itself, for the tree, the first time, and nothing later, so it is
/// called before the lock is taken. The C's takes none: `pfattach` calls it without
/// (`pf_ioctl.c:237`), `pfi_attach_ifnet` and `pfi_attach_ifgroup` with `PF_LOCK` held
/// (`pf_if.c:308-310`, `:355-357`), so two first calls of theirs wait for each other. Here
/// two at once would both go on past the pool (the second's `EBUSY` is accepted) and set the
/// buffer and the kif of `all` twice, a `panic(9)`. That cannot happen
/// while the first call is made at boot, on the one thread that attaches the first
/// interface or group and runs `pfattach`; a caller that could be the first elsewhere may
/// not be added.
pub fn pfi_initialize() {
    if PFI_ALL.is_set() {
        return;
    }

    // Under `M_WAITOK` neither comes back empty: `malloc(9)` panics first.
    let buffer = PfiBuffer::new(PFI_BUFFER_MIN, M_WAITOK);
    let made = made(PFI_KIF_PL.init_recorded(IPL_SOFTNET, 0, "pfikif"));
    if made.is_err() || buffer.is_none() {
        kpanic(format_args!("pfi_initialize: out of memory"));
    }
    let buffer = PFI_BUFFER.set(ExclGuarded::keyed(PF_LOCK.id(), PF_PART_RUN, buffer));
    let Some(PfiKifNew(all)) = pfi_kif_alloc(IFG_ALL, PR_WAITOK) else {
        kpanic(format_args!("pfi_initialize: out of memory"));
    };

    let mut w = pf_lock();
    if buffer.is_err()
        || PFI_ALL.set(all.clone()).is_err()
        || PFI_IFS.insert(&mut *w, all.as_pin()).is_some()
    {
        kpanic(format_args!("IFG_ALL kif found already"));
    }
    // The tree's reference.
    PoolArc::park(&all);
}

/// The host tests' reset, with the memory's lock held (`testutil::memory`): the kifs of an earlier
/// test's interfaces and groups off the tree, forgotten and never given back, and `all`, made here
/// for the process, a kif of no group. What still names such a kif keeps it.
#[cfg(any(test, feature = "doubles"))]
pub fn pfi_test_reset() {
    pfi_initialize();
    let mut pf = pf_lock();
    let w = &mut pf;
    let all = PFI_ALL.get();
    loop {
        let earlier = PFI_IFS
            .iter(&**w)
            .find(|k| !all.is_some_and(|a| core::ptr::eq(&raw const **a, *k)))
            .map(held);
        let Some(kif) = earlier else {
            break;
        };
        PFI_IFS.remove(&mut **w, &kif);
        core::mem::forget(kif);
    }
    if let Some(all) = all {
        core::mem::forget(all.pfik_group.get_mut(&mut **w).take());
        core::mem::forget(all.pfik_ah_cookie.get_mut(&mut **w).take());
        *all.pfik_ifp.get_mut(&mut **w) = None;
    }
}

/// A handle of its own to a kif the tree lends: every kif is an item of `PFI_KIF_PL`, which
/// is recorded.
fn held(kif: &PfiKif) -> PfiKifRef {
    let Some(kif) = PoolArc::from_ref(kif) else {
        kpanic(format_args!("pf: a kif not in its pool"));
    };
    kif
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
        return Some(held(kif));
    }
    Some(pfi_kif_insert(w, pfi_kif_alloc(name, PR_NOWAIT)?))
}

/// `pfi_kif_get` with a `prealloc`, as `pf_kif_setup` calls it: `kif` on the tree, or, when
/// the tree has one of its name, that one, and `kif` is given back. No count, as
/// [`pfi_kif_get`].
pub fn pfi_kif_insert(w: &mut PfWrite, kif: PfiKifNew) -> PfiKifRef {
    let PfiKifNew(kif) = kif;
    if let Some((_, there)) = PFI_IFS.insert(&mut **w, kif.as_pin()) {
        return held(there);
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
/// `PFI_ALL`. A kind that has no user is logged and changes nothing. One that is off the tree
/// already is left as it is (Deviations).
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
    if counts.iter().any(|n| n.get() != 0) || !kif.pfik_tree.is_linked() {
        return;
    }

    PFI_IFS.remove(&mut **w, kif);
    // The tree's reference: never the last, the caller holds `kif`.
    drop(PoolArc::drop_parked(&**kif));
}

/// `pfi_kif_match`: whether a rule on `rule_kif` (none: on any interface) applies to a packet
/// on `packet_kif`: the same kif, a group the packet's interface is in, or `any` and an
/// interface that is no loopback.
pub fn pfi_kif_match(w: &PfWrite, rule_kif: Option<&PfiKif>, packet_kif: &PfiKif) -> bool {
    let Some(rule_kif) = rule_kif else {
        return true;
    };
    if core::ptr::eq(rule_kif, packet_kif) {
        return true;
    }
    let Some(ifp) = *packet_kif.pfik_ifp.get(&**w) else {
        return false;
    };
    if let Some(group) = rule_kif.pfik_group.get(&**w).as_deref()
        && ifp.groups().iter().any(|g| core::ptr::eq(g, group))
    {
        return true;
    }
    rule_kif.pfik_flags.get() & PFI_IFLAG_ANY != 0 && ifp.if_flags.get() & IFF_LOOPBACK == 0
}

/// `ifp->if_pf_kif = kif`: what it had. The caller holds the net lock exclusively, with no
/// reader of its cells out.
fn set_if_kif(net: &NetHeld<'_>, ifp: &Ifnet, kif: Option<PfiKifRef>) -> Option<PfiKifRef> {
    core::mem::replace(ifp.rt().if_pf_kif.get_mut(&mut net.writer()), kif)
}

/// `*slot = kif`: a slot of `PF_LOCK`, what it had let go.
fn set_kif(w: &mut PfWrite, slot: &ArcSlot<PfiKif>, kif: &PfiKifRef) {
    drop(slot.take(&mut **w));
    if slot.set_if_none(&**w, kif.clone()).is_err() {
        kpanic(format_args!("pf: a kif's slot set twice"));
    }
}

/// `pfi_attach_ifnet`: pf knows the interface `ifp` from now on: its kif, made when nothing
/// had named it, and the address hook that keeps the dynamic addresses on it current. Under
/// the net lock, `PF_LOCK` not held.
pub fn pfi_attach_ifnet(net: &NetHeld<'_>, ifp: &'static Ifnet) {
    pfi_initialize();

    let mut pf = pf_lock();
    let w = &mut pf;
    pfi_changed(w);
    let Some(kif) = pfi_kif_get(w, &ifp.if_xname.get()) else {
        kpanic(format_args!("pfi_attach_ifnet: pfi_kif_get failed"));
    };
    *kif.pfik_ifp.get_mut(&mut **w) = Some(ifp);
    set_if_kif(net, ifp, Some(kif.clone()));

    // Never empty under `M_WAITOK`.
    let Some(t) = MBox::new(M_PF, M_WAITOK, Task::unset()) else {
        kpanic(format_args!("pfi_attach_ifnet: out of memory"));
    };
    t.set_shared(pfi_kifaddr_update, PoolArc::erase(kif.clone()));
    if_addrhook_add(ifp, t.as_pin());
    *kif.pfik_ah_cookie.get_mut(&mut **w) = Some(t);

    pfi_kif_update(w, net, &kif);
}

/// `pfi_detach_ifnet`: the interface `ifp` goes. The dynamic addresses on it and on its groups
/// are filled without it while the kif still names it (its addresses are gone already, its
/// groups are not); then the kif goes too unless something else uses it. An interface pf does
/// not know changes nothing. Under the net lock, `PF_LOCK` not held.
pub fn pfi_detach_ifnet(net: &NetHeld<'_>, ifp: &Ifnet) {
    let mut pf = pf_lock();
    let w = &mut pf;
    let Some(kif) = set_if_kif(net, ifp, None) else {
        return;
    };
    pfi_changed(w);
    if let Some(t) = kif.pfik_ah_cookie.get_mut(&mut **w).take() {
        if_addrhook_del(ifp, &t);
        // And with it its handle to the kif.
        drop(t);
    }

    pfi_kif_update(w, net, &kif);

    *kif.pfik_ifp.get_mut(&mut **w) = None;
    pfi_kif_unref(w, &kif, PFI_KIF_REF_NONE);
}

/// `pfi_attach_ifgroup`: pf knows the group `ifg`, which has no member yet, from now on.
/// `PF_LOCK` not held.
pub fn pfi_attach_ifgroup(ifg: &IfgRef) {
    pfi_initialize();

    let mut pf = pf_lock();
    let w = &mut pf;
    pfi_changed(w);
    let Some(kif) = pfi_kif_get(w, &ifg.ifg_group) else {
        kpanic(format_args!("pfi_attach_ifgroup: pfi_kif_get failed"));
    };
    *kif.pfik_group.get_mut(&mut **w) = Some(ifg.clone());
    set_kif(w, &ifg.ifg_pf_kif, &kif);
}

/// `pfi_detach_ifgroup`: the group `ifg`, whose last member left it, goes, and its kif unless
/// something else uses it. A group pf does not know changes nothing. `PF_LOCK` not held.
pub fn pfi_detach_ifgroup(ifg: &IfgGroup) {
    let mut pf = pf_lock();
    let w = &mut pf;
    let Some(kif) = ifg.ifg_pf_kif.take(&mut **w) else {
        return;
    };
    pfi_changed(w);
    *kif.pfik_group.get_mut(&mut **w) = None;
    pfi_kif_unref(w, &kif, PFI_KIF_REF_NONE);
}

/// `pfi_group_change`: the members of the group `group` changed: the dynamic addresses on it
/// are filled again.
fn pfi_group_change(w: &mut PfWrite, net: &NetHeld<'_>, group: &[u8]) {
    pfi_changed(w);
    let Some(kif) = pfi_kif_get(w, group) else {
        kpanic(format_args!("pfi_group_change: pfi_kif_get failed"));
    };
    pfi_kif_update(w, net, &kif);
}

/// `pfi_group_delmember`: an interface left the group `group`: its addresses, and the flags it
/// had of the group's (`set skip on` a group), go. Under the net lock, `PF_LOCK` not held.
pub fn pfi_group_delmember(net: &NetHeld<'_>, group: &[u8]) {
    let mut pf = pf_lock();
    pfi_group_change(&mut pf, net, group);
    pfi_xcommit(&pf);
}

/// `pfi_group_addmember`: an interface joined the group `group`, as [`pfi_group_delmember`].
pub fn pfi_group_addmember(net: &NetHeld<'_>, group: &[u8]) {
    let mut pf = pf_lock();
    pfi_group_change(&mut pf, net, group);
    pfi_xcommit(&pf);
}

/// `pfi_match_addr`: whether `a`, of the family `af`, is one of the addresses `d` stands for:
/// there may be none, one, kept beside its count, or a table of them.
pub fn pfi_match_addr(w: &PfWrite, d: &PfiDynaddr, a: &PfAddr, af: u8) -> bool {
    let run = d.run.get(&**w);
    let (cnt, addr, mask) = match af {
        AF_INET => (&run.pfid_acnt4, &run.pfid_addr4, &run.pfid_mask4),
        AF_INET6 => (&run.pfid_acnt6, &run.pfid_addr6, &run.pfid_mask6),
        _ => return false,
    };
    match cnt.get() {
        0 => false,
        1 => pf_match_addr(false, &addr.get(), &mask.get(), a, af),
        _ => pfr_match_addr(&d.pfid_kt, a, af),
    }
}

/// `pfi_dynaddr_setup`: what the operand `aw` of a rule for the family `af` names, a dynamic
/// address on the interface or the group of its name (`self`: on every interface), its table
/// attached, made when no other operand is the same, and filled with what there is now; no
/// object for an operand of another kind. `wait` is `PR_WAITOK` or `PR_NOWAIT`. `None`, with
/// nothing left behind, when there is no memory (the C's 1, which its callers make `EINVAL`).
/// Under the net lock.
#[must_use = "a rule takes the dynamic address, or `pfi_dynaddr_remove` ends it"]
pub fn pfi_dynaddr_setup(
    w: &mut PfWrite,
    net: &NetHeld<'_>,
    aw: &PfAddrWrapWire,
    af: u8,
    wait: i32,
) -> Option<PfAddrHandle> {
    if aw.type_ != PF_ADDR_DYNIFTL {
        return Some(PfAddrHandle::None);
    }
    // The same bytes for the kif and for the table.
    let name = cut(aw.v.ifname());
    let kif = pfi_kif_get(w, if name == b"self" { IFG_ALL } else { name })?;
    pfi_kif_ref(w, &kif, PFI_KIF_REF_RULE);
    let Some(d) = pfi_dynaddr_make(w, &kif, name, aw, af, wait) else {
        pfi_kif_unref(w, &kif, PFI_KIF_REF_RULE);
        return None;
    };
    // The list's reference; the caller's is its own.
    PoolArc::park(&d);
    kif.pfik_dynaddrs.insert_tail(&mut **w, d.as_pin());
    pfi_kif_update(w, net, &kif);
    Some(PfAddrHandle::Dyn(d))
}

/// [`pfi_dynaddr_setup`]'s record, on no list yet, and its table, active; `None` without
/// memory, the table given back.
fn pfi_dynaddr_make(
    w: &mut PfWrite,
    kif: &PfiKifRef,
    name: &[u8],
    aw: &PfAddrWrapWire,
    af: u8,
    wait: i32,
) -> Option<PfiDynaddrRef> {
    // An IPv4 mask keeps 32 bits at most: a whole address is 128 for both families.
    let net = match pfi_unmask(&aw.v.mask()) {
        32 if af == AF_INET => 128,
        net => net,
    };
    let tblname = pfi_dynaddr_tblname(name, aw.iflags, net);
    let ruleset = pf_find_or_create_ruleset(w, PF_RESERVED_ANCHOR)?;
    let Some(kt) = pfr_attach_table(w, &ruleset, &tblname, wait) else {
        pf_remove_if_empty_ruleset(w, ruleset);
        return None;
    };
    let d = PFI_ADDR_PL.get_homed(wait | PR_LIMITFAIL, || {
        PfiDynaddr::new(kt.clone(), kif.clone(), net, af, aw.iflags)
    });
    if d.is_some() {
        kt.pfrkt_flags.set(kt.pfrkt_flags.get() | PFR_TFLAG_ACTIVE);
    } else {
        // The anchor goes with its last table.
        pfr_detach_table(w, &kt);
    }
    d
}

/// The name of the table of a dynamic address on `name`: the name and what the operand asks of
/// it, as pf.conf writes them (`em0:network:0/24`), cut as `strlcat` cuts. Two operands whose
/// names are the same once cut share one table (`docs/OPENBSD_BUGS.md` 535).
fn pfi_dynaddr_tblname(name: &[u8], iflags: u8, net: i32) -> [u8; PF_TABLE_NAME_SIZE] {
    let mut tblname = [0; PF_TABLE_NAME_SIZE];
    strlcat(&mut tblname, name);
    for (flag, suffix) in [
        (PFI_AFLAG_NETWORK, &b":network"[..]),
        (PFI_AFLAG_BROADCAST, b":broadcast"),
        (PFI_AFLAG_PEER, b":peer"),
        (PFI_AFLAG_NOALIAS, b":0"),
    ] {
        if iflags & flag != 0 {
            strlcat(&mut tblname, suffix);
        }
    }
    if net != 128 {
        let n = cstr(&tblname).len();
        snprintf(&mut tblname[n..], format_args!("/{net}"));
    }
    tblname
}

/// `pfi_kif_update`: the dynamic addresses on `kif`, and on every group its interface is in,
/// brought up to date.
fn pfi_kif_update(w: &mut PfWrite, net: &NetHeld<'_>, kif: &PfiKif) {
    pfi_update_dynaddrs(w, net, kif);

    // A copy of the list's handle: the interface's own cell is not held meanwhile.
    let groups = (*kif.pfik_ifp.get(&**w)).map(|ifp| ifp.groups().snapshot());
    for g in groups.iter().flat_map(IfgSet::iter) {
        if let Some(gkif) = g.ifg_pf_kif.get(&**w).map(held) {
            pfi_update_dynaddrs(w, net, &gkif);
        }
    }
}

/// The dynamic addresses on `kif` itself brought up to date.
fn pfi_update_dynaddrs(w: &mut PfWrite, net: &NetHeld<'_>, kif: &PfiKif) {
    let mut next = kif.pfik_dynaddrs.first(&**w).and_then(PoolArc::from_ref);
    while let Some(d) = next {
        pfi_dynaddr_update(w, net, &d);
        next = kif.pfik_dynaddrs.next(&**w, &d).and_then(PoolArc::from_ref);
    }
}

/// `pfi_dynaddr_update`: `d`'s table filled again when something changed since it was, by
/// another operand's update even, and `d`'s first address and counts taken from it.
pub fn pfi_dynaddr_update(w: &mut PfWrite, net: &NetHeld<'_>, d: &PfiDynaddr) {
    let kt = &*d.pfid_kt;
    let now = PFI_UPDATE.load(Ordering::Relaxed);
    if kt.run.get(&**w).pfrkt_larg.get() != now {
        // 128 at most.
        pfi_table_update(w, net, kt, &d.pfid_kif, d.pfid_net as u8, d.pfid_iflags);
        kt.run.get(&**w).pfrkt_larg.set(now);
    }
    pfr_dynaddr_update(w, kt, d);
}

/// `pfi_table_update`: `kt` holds the addresses of `kif`'s interface, or of the members of its
/// group, that `bits` and `flags` select ([`pfi_instance_add`]), and no others. When the table
/// cannot be changed, which is logged, it stays as it was.
pub fn pfi_table_update(
    w: &mut PfWrite,
    net: &NetHeld<'_>,
    kt: &PfrKtable,
    kif: &PfiKif,
    bits: u8,
    flags: u8,
) {
    // Out of its cell while `pfr_set_addrs` reads it and has the lock's witness; back below.
    let cell = PFI_BUFFER.get();
    let Some((cell, mut buf)) = cell.and_then(|c| Some((c, c.get_mut(&mut **w).take()?))) else {
        kpanic(format_args!("pfi_table_update: no address buffer"));
    };
    buf.cnt = 0;

    if let Some(ifp) = *kif.pfik_ifp.get(&**w) {
        pfi_instance_add(net, &mut buf, ifp, bits, flags);
    } else if let Some(group) = kif.pfik_group.get(&**w) {
        for ifp in group.members().iter() {
            pfi_instance_add(net, &mut buf, ifp, bits, flags);
        }
    }

    let n = buf.cnt;
    let addrs = &mut PfrBuf::Kernel(&mut buf.addrs[..n]);
    // The table's own name, lent, in form since it was made: all that `pfr_validate_table`
    // could refuse is one that is empty, which a raw ioctl's operand gives.
    let set = if kt.name().is_empty() {
        Err(Errno::EINVAL)
    } else {
        pfr_set_table_addrs(w, &kt.pfrkt_t, addrs, n as i32, &mut 0, 0)
    };
    if let Err(e) = set {
        dpfprintf(
            LOG_ERR,
            format_args!(
                "pfi_table_update: cannot set {n} new addresses into table {}: {}",
                Str(kt.name()),
                e as i32
            ),
        );
    }
    *cell.get_mut(&mut **w) = Some(buf);
}

/// `pfi_instance_add`: the addresses of `ifp` that `flags` select, into `buf` as prefixes of
/// `bits` bits (128 for a whole address of either family): the address itself, with
/// `PFI_AFLAG_BROADCAST` the broadcast one and with `PFI_AFLAG_PEER` the other end's of a point
/// to point link; with `PFI_AFLAG_NETWORK` a whole address is its network, and link-local ones
/// are left out; with `PFI_AFLAG_NOALIAS` the first of each family alone.
fn pfi_instance_add(net: &NetHeld<'_>, buf: &mut PfiBuffer, ifp: &Ifnet, bits: u8, flags: u8) {
    let on = |flag: u8| flags & flag != 0;
    let is = |flag: i32| ifp.if_flags.get() & flag != 0;
    if on(PFI_AFLAG_PEER) && !is(IFF_POINTOPOINT) || on(PFI_AFLAG_BROADCAST) && !is(IFF_BROADCAST) {
        return;
    }
    // The length of a network's prefix, as its mask gives it.
    let of_mask = bits == 128 && on(PFI_AFLAG_NETWORK);
    let far = on(PFI_AFLAG_BROADCAST | PFI_AFLAG_PEER);

    let (mut got4, mut got6) = (false, false);
    let r = net.reader();
    for ifa in ifp.if_addrlist().iter(&r) {
        match ifa {
            IfaddrRef::In(ia) if ia.ia_addr.family() == AF_INET => {
                if on(PFI_AFLAG_NOALIAS) && got4 {
                    continue;
                }
                got4 = true;
                let mut len = i32::from(bits);
                if of_mask {
                    len = pfi_unmask(&PfAddr::from_v4(ia.ia_sockmask.addr()));
                }
                let sin = if far { &ia.ia_dstaddr } else { &ia.ia_addr };
                // 32 at most.
                pfi_address_add(buf, PfAddr::from_v4(sin.addr()), AF_INET, len.min(32) as u8);
            }
            IfaddrRef::In6(ia6) if ia6.ia_addr.family() == AF_INET6 => {
                if on(PFI_AFLAG_BROADCAST)
                    || on(PFI_AFLAG_NETWORK) && in6_is_addr_linklocal(&ia6.ia_addr.addr())
                    || on(PFI_AFLAG_NOALIAS) && got6
                {
                    continue;
                }
                got6 = true;
                let mut len = i32::from(bits);
                if of_mask {
                    len = pfi_unmask(&PfAddr::from_v6(ia6.ia_prefixmask.addr()));
                }
                let sin6 = match far {
                    true if !ia6.ia_dstaddr_linked => continue,
                    true => &ia6.ia_dstaddr,
                    false => &ia6.ia_addr,
                };
                // 128 at most.
                pfi_address_add(buf, PfAddr::from_v6(sin6.addr()), AF_INET6, len as u8);
            }
            _ => {}
        }
    }
}

/// `pfi_address_add`: the prefix `addr/net` of the family `af` added to `buf`, its host bits
/// and the scope an IPv6 address has embedded cleared; left out, logged, when `buf` cannot
/// grow.
fn pfi_address_add(buf: &mut PfiBuffer, mut addr: PfAddr, af: u8, net: u8) {
    if buf.cnt >= buf.addrs.len() && !buf.grow() {
        return;
    }
    let net = if af == AF_INET && net > 32 { 128 } else { net };
    if af == AF_INET6 && in6_is_scope_embed(&addr.v6()) {
        addr.set_addr16(1, 0);
    }
    let host = 128 - u32::from(net.min(128));
    let mask = u128::MAX.checked_shl(host).unwrap_or(0);
    addr.addr8 = (u128::from_be_bytes(addr.addr8) & mask).to_be_bytes();
    buf.addrs[buf.cnt] = PfrAddr {
        pfra_u: addr,
        pfra_af: af,
        pfra_net: net,
        ..PfrAddr::default()
    };
    buf.cnt += 1;
}

/// `pfi_dynaddr_remove`: ends the dynamic address the operand `h` of a rule names, if it
/// names one: off its kif's list, the kif's count of a rule and the table's given back. Once
/// for each `pfi_dynaddr_setup` (a second panics: it is on no list then); the memory goes with
/// the rule's handle.
pub fn pfi_dynaddr_remove(w: &mut PfWrite, h: &PfAddrHandle) {
    let PfAddrHandle::Dyn(d) = h else {
        return;
    };
    d.pfid_kif.pfik_dynaddrs.remove(&mut **w, d);
    // The list's reference: never the last, the rule holds `d`.
    drop(PoolArc::drop_parked(&**d));
    pfi_kif_unref(w, &d.pfid_kif, PFI_KIF_REF_RULE);
    pfr_detach_table(w, &d.pfid_kt);
}

/// `pfi_dynaddr_copyout`: the addresses `h` stands for now, counted into the image `aw` of
/// its operand (`p.dyncnt`); an operand of another kind is left as it is.
pub fn pfi_dynaddr_copyout(w: &PfWrite, h: &PfAddrHandle, aw: &mut PfAddrWrapWire) {
    if let PfAddrHandle::Dyn(d) = h {
        let run = d.run.get(&**w);
        aw.set_cnt(run.pfid_acnt4.get().wrapping_add(run.pfid_acnt6.get()));
    }
}

/// `pfi_kifaddr_update`: the address hook of the interface whose kif is `kif`: its addresses
/// changed. Under the net lock, as every caller of the hooks is.
fn pfi_kifaddr_update(kif: &AnyArc) {
    let Some(kif) = kif.downcast_ref::<PfiKif>() else {
        kpanic(format_args!("pfi_kifaddr_update: not a kif"));
    };
    with_net_held(|net| {
        let mut pf = pf_lock();
        pfi_changed(&pf);
        pfi_kif_update(&mut pf, net, kif);
    });
}

/// `kif`'s counters back to zero, counting from now.
fn clear_counters(w: &PfWrite, kif: &PfiKif) {
    let counters = kif.pfik_packets.iter().chain(&kif.pfik_bytes);
    counters.flatten().flatten().for_each(|c| c.set(0));
    kif.run.get(&**w).pfik_tzero.set(gettime());
}

/// `pfi_update_status`: `pfs`'s packet and byte counters from the interface `name`, or summed
/// over the members of the group `name`; without `pfs` theirs are cleared, and everybody's
/// when `name` is empty too. A name no kif has changes nothing.
pub fn pfi_update_status(
    w: &PfWrite,
    net: &NetHeld<'_>,
    name: &[u8],
    mut pfs: Option<&mut PfStatusWire>,
) {
    if cstr(name).is_empty() && pfs.is_none() {
        PFI_IFS.iter(&**w).for_each(|p| clear_counters(w, p));
        return;
    }
    let Some(p) = pfi_kif_find(w, name) else {
        return;
    };
    if let Some(pfs) = pfs.as_deref_mut() {
        pfs.pcounters = Default::default();
        pfs.bcounters = Default::default();
    }

    let nr = net.reader();
    let mut visit = |ifp: &Ifnet| {
        let Some(p) = ifp.pf_kif(&nr) else {
            return;
        };
        let Some(pfs) = pfs.as_deref_mut() else {
            clear_counters(w, p);
            return;
        };
        for (i, j, k) in (0..8).map(|n| (n >> 2, n >> 1 & 1, n & 1)) {
            let packets = &mut pfs.pcounters[i][j][k];
            *packets = packets.wrapping_add(p.pfik_packets[i][j][k].get());
            let bytes = &mut pfs.bcounters[i][j];
            *bytes = bytes.wrapping_add(p.pfik_bytes[i][j][k].get());
        }
    };
    if let Some(group) = p.pfik_group.get(&**w) {
        group.members().iter().for_each(visit);
    } else if let Some(ifp) = *p.pfik_ifp.get(&**w) {
        visit(ifp);
    }
}

/// `kif` as `DIOCIGETIFACES` copies it out: no address in the words that are the kernel's
/// pointers, zero but for `pfik_ifp`'s mark ([`PFIK_IFP_PRESENT`]).
fn kif_wire(w: &PfWrite, kif: &PfiKif) -> PfiKifWire {
    let run = kif.run.get(&**w);
    let image = |c: &[[[AtomicCell<u64>; 2]; 2]; 2]| {
        c.each_ref()
            .map(|c| c.each_ref().map(|c| c.each_ref().map(AtomicCell::get)))
    };
    PfiKifWire {
        pfik_name: kif.pfik_name,
        pfik_tree: [0; 4],
        pfik_packets: image(&kif.pfik_packets),
        pfik_bytes: image(&kif.pfik_bytes),
        pfik_tzero: run.pfik_tzero.get(),
        pfik_flags: kif.pfik_flags.get(),
        pfik_flags_new: run.pfik_flags_new.get(),
        pfik_ah_cookie: 0,
        pfik_ifp: if kif.pfik_ifp.get(&**w).is_some() {
            PFIK_IFP_PRESENT
        } else {
            0
        },
        pfik_group: 0,
        pfik_states: run.pfik_states.get(),
        pfik_rules: run.pfik_rules.get(),
        pfik_routes: run.pfik_routes.get(),
        pfik_srcnodes: run.pfik_srcnodes.get(),
        pfik_flagrefs: run.pfik_flagrefs.get(),
        _pad: [0; 4],
        pfik_dynaddrs: [0; 2],
    }
}

/// `pfi_get_ifaces`: the kifs `name` selects ([`pfi_skip_if`]), in the order of their names,
/// into `buf` until it is full; how many.
pub fn pfi_get_ifaces(w: &PfWrite, name: &[u8], buf: &mut [PfiKifWire]) -> usize {
    let mut slots = buf.iter_mut();
    let mut n = 0;
    for p in PFI_IFS.iter(&**w).filter(|p| !pfi_skip_if(w, name, p)) {
        let Some(slot) = slots.next() else {
            break;
        };
        let tzero = &p.run.get(&**w).pfik_tzero;
        if tzero.get() == 0 {
            tzero.set(gettime());
        }
        *slot = kif_wire(w, p);
        n += 1;
    }
    n
}

/// `pfi_skip_if`: whether the interface or group name `filter` leaves `p` out: it is not its
/// name, nor a group its interface is in. An empty filter leaves nothing out.
fn pfi_skip_if(w: &PfWrite, filter: &[u8], p: &PfiKif) -> bool {
    let filter = cstr(filter);
    let Some(last) = filter.last() else {
        return false;
    };
    if cstr(&p.pfik_name) == filter {
        return false;
    }
    // A group's name fits, and does not end in a digit.
    if filter.len() >= IFNAMSIZ || last.is_ascii_digit() {
        return true;
    }
    !p.pfik_ifp
        .get(&**w)
        .is_some_and(|ifp| ifp.groups().iter().any(|g| cstr(&g.ifg_group) == filter))
}

/// `pfi_set_flags`: `flags` added to those of the kif `name`, made if there is none, or of
/// every kif when `name` is empty, from the next [`pfi_xcommit`] on. `EINVAL` when a kif would
/// have to be made for a name that is too long or does not begin with a letter, `ENOMEM` when
/// there is no memory for it (the C panics; Deviations, `docs/OPENBSD_BUGS.md` 996).
///
/// `pfik_flagrefs` keeps a kif skipped by name: one count, however often `set skip` names it
/// (pf.conf may, twice), since [`pfi_clear_flags`] gives back one. It is taken when there is
/// none, whatever the flags say: the C asks the flags (Deviations, `docs/OPENBSD_BUGS.md` 909).
pub fn pfi_set_flags(w: &mut PfWrite, name: &[u8], flags: i32) -> Result<(), Errno> {
    let name = cstr(name);
    let pending = |w: &PfWrite, p: &PfiKif| {
        let new = p.pfik_flags.get() | flags;
        p.run.get(&**w).pfik_flags_new.set(new);
        new
    };
    let Some(first) = name.first() else {
        for p in PFI_IFS.iter(&**w) {
            pending(w, p);
        }
        return Ok(());
    };

    if let Some(p) = pfi_kif_find(w, name).map(held) {
        if flags & PFI_IFLAG_SKIP != 0 && p.run.get(&**w).pfik_flagrefs.get() == 0 {
            pfi_kif_ref(w, &p, PFI_KIF_REF_FLAG);
        }
        pending(w, &p);
        return Ok(());
    }

    if name.len() >= IFNAMSIZ || !first.is_ascii_alphabetic() {
        return Err(Errno::EINVAL);
    }
    let p = pfi_kif_get(w, name).ok_or(Errno::ENOMEM)?;
    let new = pending(w, &p);
    kassert!(p.run.get(&**w).pfik_flagrefs.get() == 0);
    if new & PFI_IFLAG_SKIP != 0 {
        pfi_kif_ref(w, &p, PFI_KIF_REF_FLAG);
    }
    Ok(())
}

/// `pfi_clear_flags`: `flags` taken from those of the kif `name` (`ESRCH` when there is none),
/// or of every kif when `name` is empty, from the next [`pfi_xcommit`] on. A kif no longer
/// skipped gives back the count [`pfi_set_flags`] took, and goes if that was all it had.
pub fn pfi_clear_flags(w: &mut PfWrite, name: &[u8], flags: i32) -> Result<(), Errno> {
    let clear = |w: &mut PfWrite, p: &PfiKifRef| {
        let run = p.run.get(&**w);
        let new = p.pfik_flags.get() & !flags;
        run.pfik_flags_new.set(new);
        let refs = run.pfik_flagrefs.get();
        kassert!(refs == 0 || refs == 1);
        if new & PFI_IFLAG_SKIP == 0 && refs == 1 {
            pfi_kif_unref(w, p, PFI_KIF_REF_FLAG);
        }
    };

    if !cstr(name).is_empty() {
        let p = pfi_kif_find(w, name).map(held).ok_or(Errno::ESRCH)?;
        clear(w, &p);
        return Ok(());
    }
    let mut next = PFI_IFS.min(&**w).map(held);
    while let Some(p) = next {
        // Before `clear`, which may take `p` off the tree.
        next = PFI_IFS.next(&**w, &p).map(held);
        clear(w, &p);
    }
    Ok(())
}

/// `pfi_xcommit`: the flags set and cleared since the last one take effect. An interface has
/// its groups' too, read from their new ones: the tree is walked once, and a group may come
/// after its interface.
pub fn pfi_xcommit(w: &PfWrite) {
    for p in PFI_IFS.iter(&**w) {
        let mut flags = p.run.get(&**w).pfik_flags_new.get();
        if let Some(ifp) = p.pfik_ifp.get(&**w) {
            for g in ifp.groups().iter() {
                let gkif = g.ifg_pf_kif.get(&**w);
                kassert!(gkif.is_some());
                flags |= gkif.map_or(0, |k| k.run.get(&**w).pfik_flags_new.get());
            }
        }
        p.pfik_flags.set(flags);
    }
}

/// `pfi_unmask`: the length of the prefix the mask `addr` keeps, its leading ones.
fn pfi_unmask(addr: &PfAddr) -> i32 {
    let ones = u128::from_be_bytes(addr.addr8).leading_ones();
    ones.cast_signed()
}
/* </CODE> */

/* <TESTS> */
#[cfg(test)]
mod tests {
    // Carried from `bsd`'s pf_if.rs (`kifs_are_created_once_and_found_by_name`,
    // `references_keep_a_kif_until_the_last_is_dropped`), and the unterminated name, the
    // refused unref's line, the kifs that stay and the unknown kinds; the flags, the status,
    // the listing and the match, over interfaces and groups that are on no list but their own.
    // Then the attach and the detach over attached interfaces with addresses, with `bsd`'s
    // `instance_add_lists_an_interface_s_addresses_as_the_c` and
    // `addresses_are_masked_into_the_buffer`.

    use core::sync::atomic::AtomicU32;
    use std::boxed::Box;
    use std::sync::MutexGuard;
    use std::vec::Vec;

    use hal::mem::malloc::MArc;
    use hal::sync::netlock;
    use hal::sync::slot::ReadMostly;
    use sysdefs::net::pfvar::{
        PF_ADDR_ADDRMASK, PF_ADDR_NOROUTE, PF_ADDR_RANGE, PF_ADDR_TABLE, PfrTable,
    };
    use sysdefs::net::socket::{AF_LINK, AF_UNSPEC};
    use sysdefs::netinet::in_::InAddr;
    use sysdefs::netinet6::in6::SockaddrIn6;

    use super::*;
    use crate::net::if_::{
        TestDriver, if_addgroup, if_addrhooks_run, if_delgroup, ifa_add, ifa_del, test_ifnet,
        test_ifnet_fresh,
    };
    use crate::net::if_var::IfgMembers;
    use crate::net::pf::pd::testpd::Rng;
    use crate::net::pf::pf_ruleset::pf_find_ruleset;
    use crate::net::pf::pf_table::{pfr_copyout_addr, pfr_entries, pfr_tree};
    use crate::net::pf::pf_table_ioctl::testtable::{self, pf4, pf6};
    use crate::net::pf::pfvar::{PF_ANCHOR_PL, PF_STATUS, PFR_KTABLE_PL};
    use crate::net::pf::pfvar_priv::pf_lock;
    use crate::net::pf::pfvar_priv::testpf;
    use crate::net::route::tests::testroutes_setup;
    use crate::netinet::in_var::test_in_ifaddr;
    use crate::netinet6::in6_var::in6_ifaddr_alloc;
    use crate::testutil::{fail_pool, fail_pool_after, malloc_out, printf_count_here};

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

    /// The pf tests' turn; every test leaves the tree with `all` alone.
    fn setup() -> MutexGuard<'static, ()> {
        let turn = testpf::setup();
        assert_eq!(names(&pf_lock()), [IFG_ALL], "an earlier test's");
        turn
    }

    /// Whether the tree has no kif but `all`'s.
    fn alone(w: &PfWrite) -> bool {
        names(w) == [IFG_ALL]
    }

    /// The names on the tree, in order.
    fn names(w: &PfWrite) -> Vec<&[u8]> {
        PFI_IFS.iter(&**w).map(|k| cstr(&k.pfik_name)).collect()
    }

    /// An interface on no list, known to its kif as [`pfi_attach_ifnet`] leaves it, but with
    /// neither the kif in its cell nor the address hook.
    fn attached(w: &mut PfWrite, name: &[u8]) -> (&'static Ifnet, PfiKifRef) {
        let ifp = test_ifnet_fresh(name, Box::leak(Box::new(TestDriver::new())));
        let k = get(w, name);
        *k.pfik_ifp.get_mut(&mut **w) = Some(ifp);
        (ifp, k)
    }

    /// The group `name` of `members`, on each one's list and on no other, attached to pf.
    fn grouped(w: &mut PfWrite, name: &[u8], members: &[&'static Ifnet]) -> (IfgRef, PfiKifRef) {
        let array = MArray::new(M_IFGROUP, M_NOWAIT, members.len(), |i| members[i]).unwrap();
        let mut n = [0; IFNAMSIZ];
        n[..name.len()].copy_from_slice(name);
        let group = IfgGroup {
            ifg_group: n,
            ifg_refcnt: AtomicU32::new(1),
            ifg_pf_kif: ArcSlot::new(),
            ifg_carp_demoted: AtomicCell::new(),
            ifg_members: ReadMostly::new(IfgMembers(MArc::new(M_IFGROUP, M_NOWAIT, array))),
        };
        let group = MArc::new(M_IFGROUP, M_NOWAIT, group).unwrap();
        for ifp in members {
            let mut on = ifp.groups().refs().to_vec();
            on.push(group.clone());
            let on = MArray::new(M_IFGROUP, M_NOWAIT, on.len(), |i| on[i].clone()).unwrap();
            drop(
                ifp.if_groups
                    .replace(IfgSet(MArc::new(M_IFGROUP, M_NOWAIT, on))),
            );
        }
        let k = get(w, name);
        *k.pfik_group.get_mut(&mut **w) = Some(group.clone());
        assert!(group.ifg_pf_kif.set_if_none(&**w, k.clone()).is_ok());
        (group, k)
    }

    /// The end of [`attached`] and of [`grouped`]: the interface and the group forgotten, the
    /// kif with them.
    fn detach(w: &mut PfWrite, k: &PfiKifRef) {
        if let Some(ifp) = k.pfik_ifp.get_mut(&mut **w).take() {
            drop(ifp.if_groups.replace(IfgSet::new()));
        }
        if let Some(group) = k.pfik_group.get_mut(&mut **w).take() {
            drop(group.ifg_pf_kif.take(&mut **w));
        }
        pfi_kif_unref(w, k, PFI_KIF_REF_NONE);
    }

    /// The flags of `k`: now, and from the next commit on.
    fn flags(w: &PfWrite, k: &PfiKif) -> (i32, i32) {
        (k.pfik_flags.get(), k.run.get(&**w).pfik_flags_new.get())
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
        assert!(alone(w));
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
        assert!(alone(w));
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
            // Counted on again, the first one is left alone, and so is the other.
            pfi_kif_ref(w, &k, what);
            pfi_kif_unref(w, &k, what);
            assert!(pfi_kif_find(w, b"tref0").is_some_and(|f| core::ptr::eq(f, &*other)));
            assert_eq!((counts(w, &k), PoolArc::count(&k)), ([0; 5], 1));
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
        assert!(alone(w));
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
        let (group, k) = grouped(w, b"tgrp", &[]);
        pfi_kif_unref(w, &k, PFI_KIF_REF_NONE);
        assert!(pfi_kif_find(w, b"tgrp").is_some());
        detach(w, &k);
        assert!(pfi_kif_find(w, b"tgrp").is_none());
        drop(group);

        let all = PFI_ALL.get().unwrap();
        pfi_kif_ref(w, all, PFI_KIF_REF_RULE);
        pfi_kif_unref(w, all, PFI_KIF_REF_RULE);
        assert!(PoolArc::ptr_eq(&get(w, IFG_ALL), all));
    }

    /// A second `pfi_initialize` (`pfi_attach_ifnet` calls it for every interface) changes
    /// nothing.
    #[test]
    fn all_and_the_buffer_are_made_once() {
        let _turn = setup();
        // Its size and place; how many addresses it holds is the last table's.
        let buffer = || {
            let w = pf_lock();
            let b = PFI_BUFFER.get().unwrap().get(&*w).as_ref().unwrap();
            (b.addrs.len(), b.addrs.as_ptr())
        };
        let (nout, was) = (PFI_KIF_PL.nout(), buffer());
        assert_eq!(was.0, 64);
        pfi_initialize();
        assert_eq!((PFI_KIF_PL.nout(), buffer()), (nout, was));
        assert!(pfi_kif_find(&pf_lock(), b"all").is_some());
    }

    #[test]
    fn a_rule_matches_its_kif_its_group_and_any() {
        let _turn = setup();
        let mut w = pf_lock();
        let w = &mut w;
        let (em, em0) = attached(w, b"em0");
        let (lo, lo0) = attached(w, b"lo0");
        lo.if_flags.set(IFF_LOOPBACK);
        let (_, wan) = grouped(w, b"wan", &[em]);
        let (_, lan) = grouped(w, b"lan", &[lo, em]);
        let any = get(w, b"any");
        // Known to pf, not attached.
        let gone = get(w, b"gone0");
        for (rule, on_em0, on_lo0, on_gone0) in [
            (None, true, true, true),
            (Some(&em0), true, false, false),
            (Some(&lo0), false, true, false),
            (Some(&wan), true, false, false),
            (Some(&lan), true, true, false),
            (Some(&any), true, false, false),
            (Some(&gone), false, false, true),
            (PFI_ALL.get(), false, false, false),
        ] {
            let on = |k: &PfiKifRef| pfi_kif_match(w, rule.map(|r| &**r), k);
            let name = rule.map(|r| r.pfik_name);
            assert_eq!(
                (on(&em0), on(&lo0), on(&gone)),
                (on_em0, on_lo0, on_gone0),
                "{name:?}"
            );
        }
        for k in [&em0, &lo0, &wan, &lan, &any, &gone] {
            detach(w, k);
        }
        assert!(alone(w));
    }

    #[test]
    fn a_filter_is_a_name_or_a_group() {
        let _turn = setup();
        let mut w = pf_lock();
        let w = &mut w;
        let (em, em0) = attached(w, b"em0");
        let (_, wan) = grouped(w, b"wan", &[em]);
        // A group pf would not find by a filter: it ends in a digit.
        let (_, odd) = grouped(w, b"odd1", &[em]);
        for (filter, skipped) in [
            (&b""[..], false),
            (b"\0em0", false),
            (b"em0", false),
            (b"em0\0x", false),
            (b"em", true),
            (b"em1", true),
            (b"wan", false),
            (b"wa", true),
            (b"odd1", true),
            (b"0123456789abcde", true),
            (b"0123456789abcdef", true),
            (b"abcdefghijklmnopqrst", true),
        ] {
            assert_eq!(pfi_skip_if(w, filter, &em0), skipped, "{filter:?}");
        }
        // A group's kif has its own name only.
        assert!(!pfi_skip_if(w, b"wan", &wan) && !pfi_skip_if(w, b"odd1", &odd));
        assert!(pfi_skip_if(w, b"em0", &wan));
        for k in [&em0, &wan, &odd] {
            detach(w, k);
        }
    }

    #[test]
    fn a_kif_is_skipped_from_the_commit_on() {
        let _turn = setup();
        let nout = PFI_KIF_PL.nout();
        let mut w = pf_lock();
        let w = &mut w;
        for name in [&b"0123456789abcdef"[..], b"abcdefghijklmnop", b"0em", b"_x"] {
            assert_eq!(
                pfi_set_flags(w, name, PFI_IFLAG_SKIP),
                Err(Errno::EINVAL),
                "{name:?}"
            );
        }
        assert!(alone(w));

        // `set skip`, twice over: one count.
        for _ in 0..2 {
            assert_eq!(pfi_set_flags(w, b"lo", PFI_IFLAG_SKIP), Ok(()));
            let k = pfi_kif_find(w, b"lo").unwrap();
            assert_eq!(flags(w, k), (0, PFI_IFLAG_SKIP));
            assert_eq!(counts(w, k), [0, 0, 0, 0, 1]);
        }
        pfi_xcommit(w);
        let k = held(pfi_kif_find(w, b"lo").unwrap());
        assert_eq!(flags(w, &k), (PFI_IFLAG_SKIP, PFI_IFLAG_SKIP));
        // Once more, committed already.
        assert_eq!(pfi_set_flags(w, b"lo", PFI_IFLAG_SKIP), Ok(()));
        assert_eq!(counts(w, &k), [0, 0, 0, 0, 1]);

        // Another bit's clear keeps the count, SKIP's gives it back, and the kif goes.
        assert_eq!(pfi_clear_flags(w, b"lo", 1), Ok(()));
        assert_eq!(counts(w, &k), [0, 0, 0, 0, 1]);
        assert_eq!(pfi_clear_flags(w, b"lo", PFI_IFLAG_SKIP), Ok(()));
        assert_eq!((flags(w, &k), counts(w, &k)), ((PFI_IFLAG_SKIP, 0), [0; 5]));
        assert_eq!(pfi_clear_flags(w, b"lo", PFI_IFLAG_SKIP), Err(Errno::ESRCH));

        // Any bits go in, and a kif made for others than SKIP has no count (as the C).
        assert_eq!(pfi_set_flags(w, b"tany", PFI_IFLAG_ANY | 7), Ok(()));
        let t = held(pfi_kif_find(w, b"tany").unwrap());
        assert_eq!(flags(w, &t), (0, PFI_IFLAG_ANY | 7));
        assert_eq!(counts(w, &t), [0; 5]);
        pfi_kif_unref(w, &t, PFI_KIF_REF_NONE);
        drop((k, t));
        assert!(alone(w));
        assert_eq!(PFI_KIF_PL.nout(), nout);
    }

    /// The count of `set skip` is one or none, whatever became of the bit before the commit
    /// (`docs/OPENBSD_BUGS.md` 909).
    #[test]
    fn a_skipped_kif_has_one_count_whatever_the_flags_say() {
        let _turn = setup();
        let nout = PFI_KIF_PL.nout();
        let mut w = pf_lock();
        let w = &mut w;
        // Another flag set before the commit undoes `skip`, and leaves its count: `skip` again
        // takes no second one, on which the clear's assertion would panic.
        for (flag, new) in [
            (PFI_IFLAG_SKIP, PFI_IFLAG_SKIP),
            (1, 1),
            (PFI_IFLAG_SKIP, PFI_IFLAG_SKIP),
        ] {
            assert_eq!(pfi_set_flags(w, b"tskip", flag), Ok(()));
            let k = pfi_kif_find(w, b"tskip").unwrap();
            assert_eq!((flags(w, k), counts(w, k)), ((0, new), [0, 0, 0, 0, 1]));
        }
        assert_eq!(pfi_clear_flags(w, b"tskip", PFI_IFLAG_SKIP), Ok(()));
        assert!(alone(w));

        // As a load of pf.conf does it, on a kif a rule of the one before names: cleared, and
        // set again before the commit. It outlives the rule, skipped as it was told.
        let k = get(w, b"tskip");
        pfi_kif_ref(w, &k, PFI_KIF_REF_RULE);
        assert_eq!(pfi_set_flags(w, b"tskip", PFI_IFLAG_SKIP), Ok(()));
        pfi_xcommit(w);
        assert_eq!(pfi_clear_flags(w, b"", PFI_IFLAG_SKIP), Ok(()));
        assert_eq!(flags(w, &k), (PFI_IFLAG_SKIP, 0));
        assert_eq!(pfi_set_flags(w, b"tskip", PFI_IFLAG_SKIP), Ok(()));
        assert_eq!(counts(w, &k), [0, 1, 0, 0, 1]);
        pfi_kif_unref(w, &k, PFI_KIF_REF_RULE);
        pfi_xcommit(w);
        assert_eq!(names(w), [&b"all"[..], b"tskip"]);
        assert_eq!(flags(w, &k), (PFI_IFLAG_SKIP, PFI_IFLAG_SKIP));
        assert_eq!(pfi_clear_flags(w, b"tskip", PFI_IFLAG_SKIP), Ok(()));
        pfi_xcommit(w);
        drop(k);
        assert!(alone(w));
        assert_eq!(PFI_KIF_PL.nout(), nout);
    }

    /// Without memory for its kif a name is not skipped, and nothing is left of it; the next
    /// request makes it. The C panics (`docs/OPENBSD_BUGS.md` 996).
    #[test]
    fn a_skip_without_memory_is_refused() {
        let _turn = setup();
        let nout = PFI_KIF_PL.nout();
        let mut w = pf_lock();
        let w = &mut w;
        fail_pool("pfikif", 1);
        let without = pfi_set_flags(w, b"tskip", PFI_IFLAG_SKIP);
        fail_pool("pfikif", 0);
        assert_eq!(without, Err(Errno::ENOMEM));
        assert!(alone(w));
        assert_eq!(PFI_KIF_PL.nout(), nout);

        assert_eq!(pfi_set_flags(w, b"tskip", PFI_IFLAG_SKIP), Ok(()));
        assert_eq!(names(w), [&b"all"[..], b"tskip"]);
        // One that is there needs no memory.
        fail_pool("pfikif", 1);
        let there = pfi_set_flags(w, b"tskip", PFI_IFLAG_SKIP);
        fail_pool("pfikif", 0);
        assert_eq!(there, Ok(()));
        assert_eq!(pfi_clear_flags(w, b"tskip", PFI_IFLAG_SKIP), Ok(()));
        assert!(alone(w));
        assert_eq!(PFI_KIF_PL.nout(), nout);
    }

    /// With no name every kif is set, with no count taken, and cleared, the ones `set skip`
    /// made freed under the walk.
    #[test]
    fn no_name_is_every_kif() {
        let _turn = setup();
        let nout = PFI_KIF_PL.nout();
        let mut w = pf_lock();
        let w = &mut w;
        let (_, em0) = attached(w, b"em0");
        for name in [&b"aa"[..], b"bb", b"zz"] {
            assert_eq!(pfi_set_flags(w, name, PFI_IFLAG_SKIP), Ok(()));
        }
        assert_eq!(names(w), [&b"aa"[..], b"all", b"bb", b"em0", b"zz"]);
        assert_eq!(pfi_set_flags(w, b"", PFI_IFLAG_SKIP), Ok(()));
        assert_eq!(counts(w, &em0), [0; 5]);
        pfi_xcommit(w);
        assert!(PFI_IFS.iter(&**w).all(|k| flags(w, k).0 == PFI_IFLAG_SKIP));

        assert_eq!(pfi_clear_flags(w, b"\0junk", PFI_IFLAG_SKIP), Ok(()));
        assert_eq!(names(w), [&b"all"[..], b"em0"]);
        pfi_xcommit(w);
        assert!(PFI_IFS.iter(&**w).all(|k| flags(w, k) == (0, 0)));
        detach(w, &em0);
        drop(em0);
        assert!(alone(w));
        assert_eq!(PFI_KIF_PL.nout(), nout);
    }

    /// An interface takes its groups' new flags, whether a group's kif comes before its own
    /// (`aaa`) or after (`zzz`); its own new flags stay its own.
    #[test]
    fn a_commit_gives_an_interface_its_groups_flags() {
        let _turn = setup();
        let mut w = pf_lock();
        let w = &mut w;
        let (em, em0) = attached(w, b"em0");
        let (other, em1) = attached(w, b"em1");
        let (_, aaa) = grouped(w, b"aaa", &[em, other]);
        let (_, zzz) = grouped(w, b"zzz", &[em]);
        assert_eq!(pfi_set_flags(w, b"em0", 1), Ok(()));
        assert_eq!(pfi_set_flags(w, b"aaa", 2), Ok(()));
        assert_eq!(pfi_set_flags(w, b"zzz", PFI_IFLAG_SKIP), Ok(()));
        pfi_xcommit(w);
        assert_eq!(flags(w, &em0), (PFI_IFLAG_SKIP | 3, 1));
        assert_eq!(flags(w, &em1), (2, 0));
        assert_eq!(flags(w, &aaa), (2, 2));
        assert_eq!(pfi_clear_flags(w, b"zzz", PFI_IFLAG_SKIP), Ok(()));
        pfi_xcommit(w);
        assert_eq!(flags(w, &em0), (3, 1));
        for k in [&em0, &em1, &aaa, &zzz] {
            detach(w, k);
        }
        assert!(alone(w));
    }

    #[test]
    fn a_status_sums_a_group_and_clears_it() {
        let _t = net_setup();
        // The second one is in the group with no kif of its own yet: it adds nothing.
        let ifs = [&b"tif0"[..], b"tif2", b"tif1"].map(|n| test_ifnet(n).0);
        let [em, _, other] = ifs;
        let wan = netted(|net| {
            for ifp in [em, other] {
                pfi_attach_ifnet(net, ifp);
            }
            ifs.map(|ifp| join(net, ifp, b"wan")).into_iter().next()
        });
        netted(status_sums);
        netted(|net| {
            for ifp in ifs {
                leave(net, ifp, wan.as_ref().unwrap());
            }
            for ifp in [em, other] {
                pfi_detach_ifnet(net, ifp);
            }
        });
        assert!(alone(&pf_lock()));
    }

    /// The body of the test above, under the net lock: `wan` is the group of `tif0`, `tif2`,
    /// which has no kif, and `tif1`.
    fn status_sums(net: &NetHeld<'_>) {
        let mut w = pf_lock();
        let w = &mut w;
        let [em0, em1, gone] = [&b"tif0"[..], b"tif1", b"gone0"].map(|n| get(w, n));
        let fill = |k: &PfiKif, by: u64| {
            for n in 0..8 {
                let v = n as u64 + 1;
                k.pfik_packets[n >> 2][n >> 1 & 1][n & 1].set(v * by);
                k.pfik_bytes[n >> 2][n >> 1 & 1][n & 1].set(v * by * 100);
            }
        };
        let empty = |k: &PfiKif| {
            let mut c = k
                .pfik_packets
                .iter()
                .chain(&k.pfik_bytes)
                .flatten()
                .flatten();
            c.all(|c| c.get() == 0)
        };
        fill(&em0, 1);
        fill(&em1, 10);
        fill(&gone, 1);
        let tzero = |w: &PfWrite, k: &PfiKif| k.run.get(&**w).pfik_tzero.get();
        em0.run.get(&**w).pfik_tzero.set(-1);
        em1.run.get(&**w).pfik_tzero.set(-1);

        for (name, by) in [
            (&b"tif0"[..], 1),
            (b"tif1", 10),
            (b"wan", 11),
            (b"gone0", 0),
        ] {
            let mut pfs = PfStatusWire::zeroed();
            pfs.pcounters = [[[7; 3]; 2]; 2];
            pfs.bcounters = [[7; 2]; 2];
            pfs.stateid = 9;
            pfi_update_status(w, net, name, Some(&mut pfs));
            let p = |a: u64, b: u64| [a * by, b * by, 0];
            assert_eq!(pfs.pcounters, [[p(1, 2), p(3, 4)], [p(5, 6), p(7, 8)]]);
            let b = |sum: u64| sum * by * 100;
            assert_eq!(pfs.bcounters, [[b(3), b(7)], [b(11), b(15)]]);
            assert_eq!(pfs.stateid, 9);
        }
        // No such kif, and no name: the status is left as it was.
        for name in [&b"none0"[..], b""] {
            let mut pfs = PfStatusWire::zeroed();
            pfs.bcounters = [[7; 2]; 2];
            pfi_update_status(w, net, name, Some(&mut pfs));
            assert_eq!(pfs.bcounters, [[7; 2]; 2]);
        }

        pfi_update_status(w, net, b"tif1", None);
        assert!(empty(&em1) && !empty(&em0));
        assert_eq!(tzero(w, &em0), -1);
        assert!((0..=gettime()).contains(&tzero(w, &em1)));
        pfi_update_status(w, net, b"wan", None);
        assert!(empty(&em0) && !empty(&gone));
        assert!((0..=gettime()).contains(&tzero(w, &em0)));
        // Everybody's, attached or not.
        pfi_update_status(w, net, b"", None);
        assert!(empty(&gone));
        pfi_kif_unref(w, &gone, PFI_KIF_REF_NONE);
    }

    #[test]
    fn kifs_are_listed_by_name_into_what_there_is() {
        let _turn = setup();
        let mut w = pf_lock();
        let w = &mut w;
        let (em, em0) = attached(w, b"em0");
        let (_, wan) = grouped(w, b"wan", &[em]);
        pfi_kif_ref(w, &em0, PFI_KIF_REF_RULE);
        assert_eq!(pfi_set_flags(w, b"em0", PFI_IFLAG_SKIP), Ok(()));
        em0.pfik_packets[1][0][1].set(5);
        em0.pfik_bytes[0][1][0].set(6);
        em0.run.get(&**w).pfik_tzero.set(0);
        let before = gettime();

        let list = |w: &PfWrite, name: &[u8], slots: usize| {
            let mut buf = std::vec![kif_wire(w, PFI_ALL.get().unwrap()); slots];
            for b in &mut buf {
                b.pfik_name = *b"untouched\0\0\0\0\0\0\0";
            }
            let n = pfi_get_ifaces(w, name, &mut buf);
            assert!(buf[n..].iter().all(|b| cstr(&b.pfik_name) == b"untouched"));
            buf.truncate(n);
            buf
        };
        let of = |l: &[PfiKifWire]| -> Vec<Vec<u8>> {
            l.iter().map(|b| cstr(&b.pfik_name).to_vec()).collect()
        };
        assert!(list(w, b"", 0).is_empty());
        assert_eq!(of(&list(w, b"", 1)), [b"all"]);
        assert_eq!(of(&list(w, b"", 9)), [&b"all"[..], b"em0", b"wan"]);
        assert_eq!(of(&list(w, b"wan", 9)), [&b"em0"[..], b"wan"]);
        assert!(list(w, b"none", 9).is_empty());

        let e = list(w, b"em0", 1)[0];
        // A kif with no date is given one, and keeps it.
        assert_eq!(e.pfik_tzero, em0.run.get(&**w).pfik_tzero.get());
        assert!((before..=gettime()).contains(&e.pfik_tzero));
        em0.run.get(&**w).pfik_tzero.set(-7);
        assert_eq!(list(w, b"em0", 1)[0].pfik_tzero, -7);
        assert_eq!(e.pfik_packets, [[[0, 0], [0, 0]], [[0, 5], [0, 0]]]);
        assert_eq!(e.pfik_bytes, [[[0, 0], [6, 0]], [[0, 0], [0, 0]]]);
        assert_eq!((e.pfik_flags, e.pfik_flags_new), (0, PFI_IFLAG_SKIP));
        assert_eq!((e.pfik_rules, e.pfik_flagrefs), (1, 1));
        assert_eq!((e.pfik_states, e.pfik_routes, e.pfik_srcnodes), (0, 0, 0));
        // No address of the kernel's; `pfik_ifp` tells an interface from a group, and from
        // a name nothing is attached to (`all`).
        for (name, ifp) in [(&b"em0"[..], 1), (b"wan", 0), (b"all", 0)] {
            let l = list(w, name, 9);
            let e = l.iter().find(|b| cstr(&b.pfik_name) == name).unwrap();
            assert_eq!((e.pfik_tree, e.pfik_dynaddrs), ([0; 4], [0; 2]));
            assert_eq!((e.pfik_ah_cookie, e.pfik_ifp, e.pfik_group), (0, ifp, 0));
        }

        assert_eq!(pfi_clear_flags(w, b"em0", PFI_IFLAG_SKIP), Ok(()));
        pfi_kif_unref(w, &em0, PFI_KIF_REF_RULE);
        detach(w, &em0);
        detach(w, &wan);
        assert!(alone(w));
    }

    #[test]
    fn a_mask_is_its_leading_ones() {
        for n in 0..=128 {
            let mask = u128::MAX.checked_shl(128 - n).unwrap_or(0);
            let addr8 = mask.to_be_bytes();
            assert_eq!(pfi_unmask(&PfAddr { addr8 }), n as i32);
        }
        // What follows the first zero does not count.
        let mut addr = PfAddr { addr8: [0xff; 16] };
        addr.addr8[5] = 0b1101_1111;
        assert_eq!(pfi_unmask(&addr), 42);
    }

    /// A dynamic operand's image carries its count; any other's word is left.
    #[test]
    fn a_dynamic_operand_is_copied_out_as_a_count() {
        let _turn = setup();
        let kt = PFR_KTABLE_PL.get_homed(PR_NOWAIT, || PfrKtable::new(&PfrTable::zeroed()));
        let d = PFI_ADDR_PL.get_homed(PR_NOWAIT, || {
            PfiDynaddr::new(kt.unwrap(), testpf::kif("tdyn0"), 128, 0, 0)
        });
        let d = d.unwrap();
        let w = pf_lock();
        d.run.get(&*w).pfid_acnt4.set(2);
        d.run.get(&*w).pfid_acnt6.set(3);
        let mut aw = PfAddrWrapWire {
            p: 77 << 32,
            ..PfAddrWrapWire::default()
        };
        pfi_dynaddr_copyout(&w, &PfAddrHandle::None, &mut aw);
        assert_eq!(aw.p, 77 << 32);
        pfi_dynaddr_copyout(&w, &PfAddrHandle::Dyn(d), &mut aw);
        assert_eq!((aw.p, aw.cnt()), (5, 5));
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

    /// The pf tests' turn, no table, and then the interfaces', the addresses' and the routes'
    /// fixture, in the order every pf test takes the two.
    fn net_setup() -> [MutexGuard<'static, ()>; 2] {
        let turn = testtable::setup();
        assert_eq!(names(&pf_lock()), [IFG_ALL], "an earlier test's");
        [turn, testroutes_setup()]
    }

    /// `f` under the net lock, taken as a request takes it, with its proof; the address hooks
    /// that run meanwhile are lent theirs of the same holding.
    fn netted<R>(f: impl FnOnce(&NetHeld<'_>) -> R) -> R {
        struct Held;
        impl Drop for Held {
            fn drop(&mut self) {
                netlock::unlock();
            }
        }
        netlock::lock();
        let _held = Held;
        netlock::lend_detached(f)
    }

    /// `pfi_update`.
    fn changes() -> i64 {
        PFI_UPDATE.load(Ordering::Relaxed)
    }

    /// `ifp` in the group `name`, pf told as `if_addgroup` tells it (the tests' pf legs do
    /// nothing).
    fn join(net: &NetHeld<'_>, ifp: &'static Ifnet, name: &[u8]) -> IfgRef {
        if_addgroup(ifp, name, net).unwrap();
        let ifg = ifp.groups().refs().last().unwrap().clone();
        if ifg.refcnt() == 1 {
            pfi_attach_ifgroup(&ifg);
        }
        pfi_group_addmember(net, name);
        ifg
    }

    /// `ifp` out of the group `ifg`, as [`join`].
    fn leave(net: &NetHeld<'_>, ifp: &Ifnet, ifg: &IfgRef) {
        if_delgroup(ifp, &ifg.ifg_group, net).unwrap();
        pfi_group_delmember(net, &ifg.ifg_group);
        if ifg.refcnt() == 0 {
            pfi_detach_ifgroup(ifg);
        }
    }

    /// The Internet address `a` with the mask `m` and the broadcast or far address `d`, added
    /// to `ifp`.
    fn inet(net: &NetHeld<'_>, ifp: &'static Ifnet, a: [u8; 4], m: [u8; 4], d: [u8; 4]) {
        let ifa = test_in_ifaddr(ifp, a, Some(m), Some(d));
        ifa_add(ifp, ifa, net);
    }

    /// The IPv6 address `a` with the mask `m` and the far address `d`, each a whole address
    /// whose `sin6_len` is 16, added to `ifp`.
    fn inet6(net: &NetHeld<'_>, ifp: &'static Ifnet, a: PfAddr, m: PfAddr, d: PfAddr) {
        let sin6 = |a: PfAddr| SockaddrIn6 {
            sin6_len: 16,
            sin6_family: AF_INET6,
            sin6_addr: a.v6(),
            ..SockaddrIn6::default()
        };
        let ia6 = in6_ifaddr_alloc(ifp, 0);
        ia6.ia_addr.set(sin6(a));
        ia6.ia_prefixmask.set(sin6(m));
        ia6.ia_dstaddr.set(sin6(d));
        ifa_add(ifp, IfaddrRef::In6(ia6), net);
    }

    /// Every address of `ifp` taken off it.
    fn take_addresses(net: &NetHeld<'_>, ifp: &Ifnet) {
        loop {
            // The reader gone before the list is changed.
            let first = ifp.if_addrlist().first(&net.reader()).cloned();
            let Some(ifa) = first else {
                return;
            };
            drop(ifa_del(ifp, &ifa, net));
        }
    }

    /// The mask of `n` leading ones.
    fn mask(n: u32) -> PfAddr {
        PfAddr {
            addr8: u128::MAX.checked_shl(128 - n).unwrap_or(0).to_be_bytes(),
        }
    }

    /// `pfik_ifp` in the image `DIOCIGETIFACES` gives of the kif `name`.
    fn listed_ifp(name: &[u8]) -> u64 {
        let w = pf_lock();
        let mut buf = [kif_wire(&w, PFI_ALL.get().unwrap())];
        assert_eq!(pfi_get_ifaces(&w, name, &mut buf), 1);
        assert_eq!(cstr(&buf[0].pfik_name), name);
        buf[0].pfik_ifp
    }

    /// From its attach to its detach an interface has a kif, the one a rule had named before
    /// it came, and its address hook tells pf; a kif that something still uses then stays,
    /// with no interface, for the next one of its name.
    #[test]
    fn an_interface_is_known_to_pf_from_its_attach_to_its_detach() {
        let _t = net_setup();
        let nout = PFI_KIF_PL.nout();
        let (ifp, _) = test_ifnet(b"tif0");
        let (stranger, _) = test_ifnet(b"tif1");
        let blocks = malloc_out(M_PF);
        let k = get(&mut pf_lock(), b"tif0");
        pfi_kif_ref(&mut pf_lock(), &k, PFI_KIF_REF_RULE);
        assert_eq!(listed_ifp(b"tif0"), 0);

        for _ in 0..2 {
            let n = changes();
            netted(|net| pfi_attach_ifnet(net, ifp));
            assert_eq!(changes(), n + 1);
            netted(|net| {
                assert!(core::ptr::eq(ifp.pf_kif(&net.reader()).unwrap(), &*k));
            });
            {
                let w = pf_lock();
                assert!(core::ptr::eq(k.pfik_ifp.get(&*w).unwrap(), ifp));
                assert!(k.pfik_ah_cookie.get(&*w).as_ref().unwrap().pending());
            }
            assert_eq!(PoolArc::count(&k), 4, "the tree, this, the slot, the hook");
            assert_eq!(malloc_out(M_PF), blocks + size_of::<Task>() as i64);
            assert_eq!(listed_ifp(b"tif0"), 1);
            netted(|_| if_addrhooks_run(ifp));
            assert_eq!(changes(), n + 2);

            // One pf was not told of.
            netted(|net| pfi_detach_ifnet(net, stranger));
            assert_eq!(changes(), n + 2);

            netted(|net| pfi_detach_ifnet(net, ifp));
            assert_eq!(changes(), n + 3);
            netted(|_| if_addrhooks_run(ifp));
            assert_eq!(changes(), n + 3, "no hook");
            netted(|net| assert!(ifp.pf_kif(&net.reader()).is_none()));
            {
                let w = pf_lock();
                assert!(k.pfik_ifp.get(&*w).is_none());
                assert!(k.pfik_ah_cookie.get(&*w).is_none());
            }
            // The rule's kif stays, and is listed as one with no interface.
            assert_eq!(listed_ifp(b"tif0"), 0);
            assert_eq!((PoolArc::count(&k), malloc_out(M_PF)), (2, blocks));
        }

        // With an interface it stays without the rule, and goes with the interface.
        netted(|net| pfi_attach_ifnet(net, ifp));
        pfi_kif_unref(&mut pf_lock(), &k, PFI_KIF_REF_RULE);
        assert_eq!(listed_ifp(b"tif0"), 1);
        netted(|net| pfi_detach_ifnet(net, ifp));
        assert!(alone(&pf_lock()));
        assert_eq!(PoolArc::count(&k), 1);
        drop(k);
        assert_eq!((PFI_KIF_PL.nout(), malloc_out(M_PF)), (nout, blocks));
    }

    /// A group has a kif from its first member to its last; an interface takes the group's
    /// flags as it joins and leaves them as it goes, with no commit of pfctl's.
    #[test]
    fn a_group_is_known_to_pf_and_its_members_take_its_flags() {
        let _t = net_setup();
        let nout = PFI_KIF_PL.nout();
        let [a, b] = [&b"tif0"[..], b"tif1"].map(|n| test_ifnet(n).0);
        netted(|net| [a, b].map(|ifp| pfi_attach_ifnet(net, ifp)));
        let [ka, kb] = [&b"tif0"[..], b"tif1"].map(|n| get(&mut pf_lock(), n));

        let ifg = netted(|net| join(net, a, b"tgrp"));
        let kg = get(&mut pf_lock(), b"tgrp");
        {
            let mut w = pf_lock();
            let w = &mut w;
            assert!(core::ptr::eq(ifg.ifg_pf_kif.get(&**w).unwrap(), &*kg));
            let of = kg.pfik_group.get(&**w).as_ref();
            assert!(core::ptr::eq(&**of.unwrap(), &*ifg));
            assert_eq!(pfi_set_flags(w, b"tgrp", PFI_IFLAG_SKIP), Ok(()));
            assert_eq!(flags(w, &ka), (0, 0));
            pfi_xcommit(w);
            assert_eq!(flags(w, &ka), (PFI_IFLAG_SKIP, 0));
        }
        assert_eq!(listed_ifp(b"tif0"), 1);

        let n = changes();
        netted(|net| join(net, b, b"tgrp"));
        assert_eq!(changes(), n + 1, "the group was there");
        assert_eq!(flags(&pf_lock(), &kb), (PFI_IFLAG_SKIP, 0));
        netted(|net| leave(net, a, &ifg));
        assert_eq!(flags(&pf_lock(), &ka), (0, 0));
        assert_eq!(flags(&pf_lock(), &kb), (PFI_IFLAG_SKIP, 0));

        // The last member: `set skip` keeps the kif, of no group; it goes with the flag.
        netted(|net| leave(net, b, &ifg));
        {
            let mut w = pf_lock();
            let w = &mut w;
            assert!(ifg.ifg_pf_kif.get(&**w).is_none());
            assert!(kg.pfik_group.get(&**w).is_none());
            assert_eq!(MArc::count(&ifg), 1, "this test's");
            assert_eq!(pfi_clear_flags(w, b"tgrp", PFI_IFLAG_SKIP), Ok(()));
            assert!(pfi_kif_find(w, b"tgrp").is_none());
        }
        let n = changes();
        pfi_detach_ifgroup(&ifg);
        assert_eq!(changes(), n, "pf knows no such group");

        netted(|net| [a, b].map(|ifp| pfi_detach_ifnet(net, ifp)));
        assert!(alone(&pf_lock()));
        drop((ka, kb, kg));
        assert_eq!(PFI_KIF_PL.nout(), nout);
    }

    /// `bsd`'s, whose expected values are the C's: the family filters, the link-local addresses
    /// left out of `:network`, `:0`'s first address of each family, the prefix of the mask, the
    /// broadcast and far addresses. The second IPv6 mask is /65 and the far IPv6 address has
    /// all its bits though `sin6_len` stops at 16: both are read whole. Then an IPv6 address
    /// with no far one (`docs/OPENBSD_BUGS.md` 480) and prefixes of the operand's own.
    #[test]
    fn an_interface_s_addresses_are_selected_as_the_c_selects() {
        let _t = net_setup();
        let [lan, p2p] = [&b"tpia0"[..], b"tpia1"].map(|n| test_ifnet(n).0);
        lan.if_flags.set(IFF_BROADCAST);
        let none = PfAddr::zeroed();
        let ll = pf6([0xfe80, 7, 0, 0, 0, 0, 0, 1]);
        let ll_out = pf6([0xfe80, 0, 0, 0, 0, 0, 0, 1]);
        let db8 = |subnet: u16, host: u16| pf6([0x2001, 0xdb8, subnet, 0, 0, 0, 0, host]);
        netted(|net| {
            inet(net, lan, [10, 1, 2, 3], [255, 255, 255, 0], [10, 1, 2, 255]);
            inet(net, lan, [10, 9, 9, 9], [255, 255, 0, 0], [10, 9, 255, 255]);
            inet6(net, lan, ll, mask(64), none);
            inet6(net, lan, db8(0, 1), mask(64), none);
            inet6(net, lan, db8(1, 1), mask(65), none);
            // Not a loopback nor point to point when the IPv6 address was made.
            inet6(net, p2p, db8(3, 1), mask(64), none);
            p2p.if_flags.set(IFF_POINTOPOINT);
            inet(net, p2p, [10, 5, 5, 1], [255, 255, 255, 252], [10, 5, 5, 2]);
            inet6(net, p2p, db8(2, 1), mask(64), db8(2, 2));

            let mut buf = PfiBuffer::new(PFI_BUFFER_MIN, M_WAITOK).unwrap();
            let mut run = |ifp: &Ifnet, bits: u8, flags: u8| -> Vec<(u8, u8, PfAddr)> {
                buf.cnt = 0;
                pfi_instance_add(net, &mut buf, ifp, bits, flags);
                let got = buf.addrs[..buf.cnt].iter();
                got.map(|p| (p.pfra_af, p.pfra_net, p.pfra_u)).collect()
            };
            let v4 = |a: [u8; 4], n: u8| (AF_INET, n, pf4(a));
            let v6 = |a: PfAddr, n: u8| (AF_INET6, n, a);
            let (net4, bcast, peer, first) = (
                PFI_AFLAG_NETWORK,
                PFI_AFLAG_BROADCAST,
                PFI_AFLAG_PEER,
                PFI_AFLAG_NOALIAS,
            );
            assert_eq!(
                run(lan, 128, 0),
                [
                    v4([10, 1, 2, 3], 32),
                    v4([10, 9, 9, 9], 32),
                    v6(ll_out, 128),
                    v6(db8(0, 1), 128),
                    v6(db8(1, 1), 128),
                ]
            );
            assert_eq!(
                run(lan, 128, net4),
                [
                    v4([10, 1, 2, 0], 24),
                    v4([10, 9, 0, 0], 16),
                    v6(db8(0, 0), 64),
                    v6(db8(1, 0), 65),
                ]
            );
            let far = [v4([10, 1, 2, 255], 32), v4([10, 9, 255, 255], 32)];
            assert_eq!(run(lan, 128, bcast), far);
            // The union of the C: both name `ifa_dstaddr`, and each asks for its own flag.
            assert_eq!(run(lan, 128, bcast | peer), []);
            assert_eq!(run(lan, 128, peer), []);
            assert_eq!(run(p2p, 128, bcast), []);
            assert_eq!(
                run(p2p, 128, peer),
                [v4([10, 5, 5, 2], 32), v6(db8(2, 2), 128)]
            );
            // The first of each family, counted before the missing far address is seen.
            assert_eq!(run(p2p, 128, peer | first), [v4([10, 5, 5, 2], 32)]);
            assert_eq!(
                run(lan, 128, first),
                [v4([10, 1, 2, 3], 32), v6(ll_out, 128)]
            );
            assert_eq!(
                run(lan, 128, first | net4),
                [v4([10, 1, 2, 0], 24), v6(db8(0, 0), 64)]
            );
            // A length of the operand's own is every address's, `:network` or not, 32 bits of
            // an IPv4 one at most.
            for flags in [0, net4] {
                let got = run(lan, 20, flags);
                assert_eq!(got[..2], [v4([10, 1, 0, 0], 20), v4([10, 9, 0, 0], 20)]);
                assert!(
                    got[2..]
                        .iter()
                        .all(|a| a.1 == 20 && a.2.addr8[3..] == [0; 13])
                );
                let got = run(lan, 64, flags);
                assert_eq!(got[..2], [v4([10, 1, 2, 3], 32), v4([10, 9, 9, 9], 32)]);
            }
            assert_eq!(run(lan, 0, 0)[1], v4([0; 4], 0));
        });
    }

    /// `bsd`'s, and seeded prefixes of both families against the plain meaning of a mask; the
    /// scope an IPv6 address has embedded goes, where one may be.
    #[test]
    fn addresses_are_masked_into_the_buffer() {
        let _turn = testpf::setup();
        let mut buf = PfiBuffer::new(PFI_BUFFER_MIN, M_WAITOK).unwrap();
        let mut add = |a: PfAddr, af: u8, net: u8| {
            pfi_address_add(&mut buf, a, af, net);
            buf.addrs[buf.cnt - 1]
        };
        let host = pf4([10, 1, 2, 3]);
        for (net, kept, want) in [
            (24, 24, [10, 1, 2, 0]),
            (20, 20, [10, 1, 0, 0]),
            (32, 32, [10, 1, 2, 3]),
            // More than an IPv4 address has: a host.
            (33, 128, [10, 1, 2, 3]),
            (0, 0, [0; 4]),
        ] {
            let p = add(host, AF_INET, net);
            assert_eq!((p.pfra_af, p.pfra_net), (AF_INET, kept));
            assert_eq!(p.pfra_u, pf4(want), "/{net}");
            assert_eq!((p.pfra_not, p.pfra_type, p.pfra_weight), (0, 0, 0));
            assert_eq!(p.pfra_ifname, [0; IFNAMSIZ]);
        }
        for (g0, scoped) in [
            (0xfe80, true),
            (0xff02, true),
            (0xff05, false),
            (0x2001, false),
        ] {
            let p = add(pf6([g0, 7, 0, 0, 0, 0, 0, 1]), AF_INET6, 128);
            let kept = if scoped { 0 } else { 7 };
            assert_eq!(p.pfra_u, pf6([g0, kept, 0, 0, 0, 0, 0, 1]), "{g0:x}");
        }

        let mut r = Rng(3);
        for _ in 0..5_000 {
            let mut a = PfAddr::zeroed();
            // Of no scope.
            a.addr8.copy_from_slice(&r.bytes(16));
            a.addr8[0] = 0x20;
            let net = r.below(129);
            let p = add(a, AF_INET6, net as u8);
            for bit in 0..128 {
                let of = |x: &PfAddr| x.addr8[bit / 8] >> (7 - bit % 8) & 1;
                let want = if bit < net { of(&a) } else { 0 };
                assert_eq!(of(&p.pfra_u), want, "bit {bit} of /{net}");
            }
        }
    }

    /// The buffer doubles as it fills, what it had kept, up to 65,536 addresses; one more is
    /// left out, with the C's line.
    #[test]
    fn the_buffer_grows_to_its_cap() {
        let _turn = testpf::setup();
        let debug = PF_STATUS.debug.get();
        PF_STATUS.debug.set(LOG_ERR as u32);
        let mut buf = PfiBuffer::new(PFI_BUFFER_MIN, M_WAITOK).unwrap();
        let nth = |i: u32| PfAddr::from_v4(InAddr { s_addr: i });
        for i in 0..PFI_BUFFER_MAX as u32 {
            pfi_address_add(&mut buf, nth(i), AF_INET, 32);
            let room = (i + 1).next_power_of_two().max(64) as usize;
            assert_eq!((buf.cnt, buf.addrs.len()), (i as usize + 1, room));
        }
        let line = "<3>pf: pfi_address_add: address buffer full (65536/65536)\n";
        let logged = printf_count_here(line);
        pfi_address_add(&mut buf, nth(7), AF_INET, 32);
        PF_STATUS.debug.set(debug);
        assert_eq!(printf_count_here(line), logged + 1);
        assert_eq!((buf.cnt, buf.addrs.len()), (PFI_BUFFER_MAX, PFI_BUFFER_MAX));
        for (i, p) in buf.addrs.iter().enumerate() {
            assert_eq!((p.pfra_u, p.pfra_net), (nth(i as u32), 32));
        }
    }

    /// The operand `(name)` of `iflags`, as pfctl fills it in: a whole mask of `bits` bits.
    fn operand(name: &[u8], iflags: u8, bits: u32) -> PfAddrWrapWire {
        let mut aw = PfAddrWrapWire {
            type_: PF_ADDR_DYNIFTL,
            iflags,
            ..PfAddrWrapWire::default()
        };
        aw.v.ifname_mut()[..name.len()].copy_from_slice(name);
        aw.v.set_mask(&mask(bits));
        aw
    }

    /// [`pfi_dynaddr_setup`] of a dynamic operand, there being memory.
    fn dynaddr(net: &NetHeld<'_>, aw: &PfAddrWrapWire, af: u8) -> PfiDynaddrRef {
        match pfi_dynaddr_setup(&mut pf_lock(), net, aw, af, PR_NOWAIT) {
            Some(PfAddrHandle::Dyn(d)) => d,
            _ => panic!("no dynamic address"),
        }
    }

    /// The end of a [`dynaddr`], as a rule ends its operand.
    fn end(d: PfiDynaddrRef) {
        let h = PfAddrHandle::Dyn(d.clone());
        pfi_dynaddr_remove(&mut pf_lock(), &h);
        drop(h);
        assert_eq!(PoolArc::count(&d), 1, "the operand's was the last but this");
    }

    /// The addresses of `d`'s table, IPv4 first, each family in its order.
    fn held_by(d: &PfiDynaddr) -> Vec<(PfAddr, u8)> {
        let w = pf_lock();
        let mut all = Vec::new();
        for af in [AF_INET, AF_INET6] {
            let t = pfr_tree(&d.pfid_kt, af).read();
            all.extend(pfr_entries(&t).map(|ke| {
                let ad = pfr_copyout_addr(&w, Some(ke));
                assert_eq!((ad.pfra_af, ad.pfra_not), (af, 0));
                (ad.pfra_u, ad.pfra_net)
            }));
        }
        all
    }

    /// `d`'s counts of the two families.
    fn acnts(d: &PfiDynaddr) -> (i32, i32) {
        let w = pf_lock();
        let run = d.run.get(&*w);
        (run.pfid_acnt4.get(), run.pfid_acnt6.get())
    }

    /// Whether `d` stands for `a`.
    fn stands_for(d: &PfiDynaddr, a: PfAddr, af: u8) -> bool {
        pfi_match_addr(&pf_lock(), d, &a, af)
    }

    /// Whether the anchor `_pf` is there.
    fn reserved() -> bool {
        pf_find_ruleset(&pf_lock(), PF_RESERVED_ANCHOR).is_some()
    }

    /// What the pools of an operand have out: kifs, dynamic addresses, tables, anchors.
    fn out() -> [u64; 4] {
        [
            PFI_KIF_PL.nout(),
            PFI_ADDR_PL.nout(),
            PFR_KTABLE_PL.nout(),
            PF_ANCHOR_PL.nout(),
        ]
    }

    /// `(tif0)`: the addresses the interface has now, of the operand's family, through the
    /// address hook; the interface may come after the rule, and go before it.
    #[test]
    fn a_dynamic_address_follows_its_interface() {
        let _t = net_setup();
        let nout = out();
        let (ifp, _) = test_ifnet(b"tif0");
        let db8 = |host: u16| pf6([0x2001, 0xdb8, 0, 0, 0, 0, 0, host]);
        let (a1, a2) = (pf4([10, 1, 2, 3]), pf4([10, 1, 9, 9]));

        // A rule on an interface there is not: no address, and nothing matches.
        let whole = operand(b"tif0", 0, 128);
        let v4 = netted(|net| dynaddr(net, &whole, AF_INET));
        assert_eq!((v4.pfid_net, v4.pfid_af), (128, AF_INET));
        {
            let w = pf_lock();
            assert_eq!(v4.pfid_kt.name(), b"tif0");
            assert_eq!(v4.pfid_kt.anchor(), PF_RESERVED_ANCHOR);
            assert_eq!(v4.pfid_kif.run.get(&*w).pfik_rules.get(), 1);
            assert_ne!(v4.pfid_kt.pfrkt_flags.get() & PFR_TFLAG_ACTIVE, 0);
        }
        assert_eq!((held_by(&v4), acnts(&v4)), (Vec::new(), (0, 0)));
        assert!(!stands_for(&v4, a1, AF_INET));

        // It comes with an address, and gets others.
        netted(|net| {
            inet(net, ifp, [10, 1, 2, 3], [255, 255, 255, 0], [10, 1, 2, 255]);
            inet6(net, ifp, db8(1), mask(64), PfAddr::zeroed());
            pfi_attach_ifnet(net, ifp);
        });
        assert_eq!(held_by(&v4), [(a1, 32), (db8(1), 128)]);
        assert_eq!(acnts(&v4), (1, 0), "the rule's family");
        assert!(stands_for(&v4, a1, AF_INET));
        assert!(!stands_for(&v4, a2, AF_INET));
        assert!(!stands_for(&v4, db8(1), AF_INET6), "not the rule's family");

        // The same operand for both families shares the table and, nothing having changed,
        // finds it as it is.
        let any = netted(|net| dynaddr(net, &whole, AF_UNSPEC));
        assert!(PoolArc::ptr_eq(&any.pfid_kt, &v4.pfid_kt));
        assert_eq!(acnts(&any), (1, 1));
        assert!(stands_for(&any, db8(1), AF_INET6));
        assert!(!stands_for(&any, db8(2), AF_INET6));
        // A family that is neither, which a rule cannot have.
        assert!(!stands_for(&any, db8(1), AF_LINK));

        let added = netted(|net| {
            let ifa = test_in_ifaddr(ifp, [10, 1, 9, 9], Some([255; 4]), None);
            ifa_add(ifp, ifa.clone(), net);
            ifa
        });
        assert_eq!(acnts(&any), (1, 1), "pf is not told");
        let n = changes();
        netted(|_| if_addrhooks_run(ifp));
        assert_eq!(changes(), n + 1);
        assert_eq!(held_by(&v4), [(a1, 32), (a2, 32), (db8(1), 128)]);
        // The table's update for the first operand serves the second.
        assert_eq!((acnts(&v4), acnts(&any)), ((2, 0), (2, 1)));
        let run = pf_lock();
        assert_eq!(v4.pfid_kt.run.get(&*run).pfrkt_larg.get(), n + 1);
        drop(run);
        // Two of the family: the table is asked.
        assert!(stands_for(&v4, a1, AF_INET) && stands_for(&v4, a2, AF_INET));
        assert!(!stands_for(&v4, pf4([10, 1, 2, 4]), AF_INET));

        // One goes, then the interface with the rest of them, as `if_detach` ends one.
        netted(|net| {
            drop(ifa_del(ifp, &added, net));
            if_addrhooks_run(ifp);
        });
        assert_eq!(held_by(&v4), [(a1, 32), (db8(1), 128)]);
        netted(|net| {
            take_addresses(net, ifp);
            pfi_detach_ifnet(net, ifp);
        });
        assert_eq!((held_by(&any), acnts(&any)), (Vec::new(), (0, 0)));
        assert_eq!(listed_ifp(b"tif0"), 0, "the rules' kif");

        // The rules' end: the table goes with the last of them, and so do its anchor and kif.
        end(v4);
        assert!(reserved());
        assert_eq!(rules_on(&any.pfid_kif), 1);
        end(any);
        assert!(!reserved() && alone(&pf_lock()));
        assert_eq!(out(), nout);
    }

    /// `pfik_rules` of `kif`.
    fn rules_on(kif: &PfiKif) -> i32 {
        kif.run.get(&*pf_lock()).pfik_rules.get()
    }

    /// `(tgrp)` and `(self)`: the addresses of every member, as members and their addresses
    /// come and go; an interface tells the groups it is in.
    #[test]
    fn a_dynamic_address_follows_its_group() {
        let _t = net_setup();
        let nout = out();
        let [a, b] = [&b"tif0"[..], b"tif1"].map(|n| test_ifnet(n).0);
        let (all, ifg) = netted(|net| {
            for (ifp, host) in [(a, 1), (b, 2)] {
                inet(
                    net,
                    ifp,
                    [10, host, 0, 7],
                    [255, 255, 0, 0],
                    [10, host, 255, 255],
                );
                pfi_attach_ifnet(net, ifp);
            }
            (
                [a, b].map(|ifp| join(net, ifp, IFG_ALL))[0].clone(),
                join(net, a, b"tgrp"),
            )
        });
        let one = |n: u8| (pf4([10, n, 0, 7]), 32);
        let net16 = |n: u8| (pf4([10, n, 0, 0]), 16);

        let [grp, nets, me] = netted(|net| {
            [
                operand(b"tgrp", 0, 128),
                operand(b"tgrp", PFI_AFLAG_NETWORK, 128),
                operand(b"self", 0, 128),
            ]
            .map(|aw| dynaddr(net, &aw, AF_INET))
        });
        // Every interface's, on the kif of the group `all`, in a table of the name given.
        assert!(PoolArc::ptr_eq(&me.pfid_kif, PFI_ALL.get().unwrap()));
        assert_eq!(me.pfid_kt.name(), b"self");
        assert_eq!(nets.pfid_kt.name(), b"tgrp:network");
        assert_eq!(held_by(&me), [one(1), one(2)]);
        assert_eq!(
            (held_by(&grp), held_by(&nets)),
            ([one(1)].into(), [net16(1)].into())
        );
        // One address, a network: matched beside its count, under its mask.
        assert!(stands_for(&nets, pf4([10, 1, 200, 9]), AF_INET));
        assert!(!stands_for(&nets, pf4([10, 2, 0, 7]), AF_INET));

        netted(|net| join(net, b, b"tgrp"));
        assert_eq!(held_by(&grp), [one(1), one(2)]);
        assert_eq!(held_by(&nets), [net16(1), net16(2)]);
        assert!(stands_for(&nets, pf4([10, 2, 200, 9]), AF_INET));
        assert!(!stands_for(&nets, pf4([10, 3, 0, 7]), AF_INET));

        // A member's address reaches both groups by its interface's hook.
        netted(|net| {
            inet(net, b, [10, 3, 0, 7], [255, 255, 0, 0], [10, 3, 255, 255]);
            if_addrhooks_run(b);
        });
        for d in [&grp, &me] {
            assert_eq!(held_by(d), [one(1), one(2), one(3)]);
            assert_eq!(acnts(d), (3, 0));
        }

        netted(|net| leave(net, b, &ifg));
        assert_eq!((held_by(&grp), acnts(&grp)), ([one(1)].into(), (1, 0)));
        netted(|net| leave(net, a, &ifg));
        assert_eq!((held_by(&grp), acnts(&grp)), (Vec::new(), (0, 0)));
        assert_eq!(held_by(&me).len(), 3);

        [grp, nets].into_iter().for_each(end);
        assert_eq!(names(&pf_lock()), [IFG_ALL, b"tif0", b"tif1"]);
        netted(|net| {
            for ifp in [a, b] {
                leave(net, ifp, &all);
                pfi_detach_ifnet(net, ifp);
            }
        });
        end(me);
        assert!(!reserved() && alone(&pf_lock()));
        assert_eq!(out(), nout);
    }

    /// The table's name says all that the operand asks, but what 31 bytes cut (`strlcat`); two
    /// operands that are the same once cut share the table (`docs/OPENBSD_BUGS.md` 535).
    #[test]
    fn a_dynamic_table_is_named_after_its_operand() {
        let _t = net_setup();
        let long = b"tifabcdefghij10";
        let [n, b, p, z] = [
            PFI_AFLAG_NETWORK,
            PFI_AFLAG_BROADCAST,
            PFI_AFLAG_PEER,
            PFI_AFLAG_NOALIAS,
        ];
        for (name, iflags, net, want) in [
            (&b"em0"[..], 0, 128, &b"em0"[..]),
            (b"em0", n, 128, b"em0:network"),
            (b"em0", b, 128, b"em0:broadcast"),
            (b"em0", p | z, 128, b"em0:peer:0"),
            (b"em0", z, 24, b"em0:0/24"),
            (b"em0", 0, 0, b"em0/0"),
            (
                b"em0",
                n | b | p | z,
                24,
                b"em0:network:broadcast:peer:0/24",
            ),
            // pfctl's longest: it fits.
            (long, b | z, 128, b"tifabcdefghij10:broadcast:0"),
            (long, n | z, 128, b"tifabcdefghij10:network:0"),
            (long, b | z, 100, b"tifabcdefghij10:broadcast:0/100"),
            // More than one of the three, which only an ioctl of one's own asks.
            (long, n | b, 24, b"tifabcdefghij10:network:broadca"),
            (long, n | b | p | z, 25, b"tifabcdefghij10:network:broadca"),
            (
                b"tifabcdefghi10",
                b | p,
                100,
                b"tifabcdefghi10:broadcast:peer/1",
            ),
        ] {
            let got = pfi_dynaddr_tblname(name, iflags, net);
            assert_eq!(cstr(&got), want);
            assert!(want.len() < PF_TABLE_NAME_SIZE);
        }

        // The prefix: a whole address is 128 of either family, an IPv4 mask of 32 bits too.
        let nout = out();
        for (af, bits, net, want) in [
            (AF_INET, 128, 128, &b"tif0"[..]),
            (AF_INET, 32, 128, b"tif0"),
            (AF_INET, 24, 24, b"tif0/24"),
            (AF_INET, 0, 0, b"tif0/0"),
            (AF_INET6, 128, 128, b"tif0"),
            (AF_INET6, 32, 32, b"tif0/32"),
            (AF_UNSPEC, 32, 32, b"tif0/32"),
        ] {
            let d = netted(|net| dynaddr(net, &operand(b"tif0", 0, bits), af));
            assert_eq!((d.pfid_net, d.pfid_kt.name()), (net, want));
            end(d);
        }

        // Two that differ only past the cut: one table, filled as the first one asks.
        let (ifp, _) = test_ifnet(long);
        ifp.if_flags.set(IFF_BROADCAST);
        netted(|net| {
            inet(net, ifp, [10, 1, 2, 3], [255, 255, 255, 0], [10, 1, 2, 255]);
            pfi_attach_ifnet(net, ifp);
            let [x, y] = [n | b, n | b | z].map(|f| dynaddr(net, &operand(long, f, 128), AF_INET));
            assert!(PoolArc::ptr_eq(&x.pfid_kt, &y.pfid_kt));
            assert_eq!((acnts(&x), acnts(&y)), ((1, 0), (1, 0)));
            [x, y].into_iter().for_each(end);
            pfi_detach_ifnet(net, ifp);
        });
        assert_eq!(out(), nout);
    }

    /// An interface name of the wire is 16 bytes and need not end: 15 are the name, of the kif
    /// and of the table both, and the mask that follows it is not read as one
    /// (`docs/OPENBSD_BUGS.md` 496). An operand of another kind has no object.
    #[test]
    fn an_operand_s_name_ends_where_its_field_does() {
        let _t = net_setup();
        let nout = out();
        let d = netted(|net| dynaddr(net, &operand(b"tifabcdefghijklm", 0, 24), AF_INET));
        assert_eq!(cstr(&d.pfid_kif.pfik_name), b"tifabcdefghijkl");
        assert_eq!(d.pfid_kt.name(), b"tifabcdefghijkl/24");
        end(d);

        for kind in [
            PF_ADDR_ADDRMASK,
            PF_ADDR_NOROUTE,
            PF_ADDR_TABLE,
            PF_ADDR_RANGE,
        ] {
            let mut aw = operand(b"tif0", PFI_AFLAG_NETWORK, 24);
            aw.type_ = kind;
            let h = netted(|net| pfi_dynaddr_setup(&mut pf_lock(), net, &aw, AF_INET, PR_NOWAIT));
            assert!(matches!(h, Some(PfAddrHandle::None)), "{kind}");
        }
        assert!(alone(&pf_lock()));
        assert_eq!(out(), nout);
    }

    /// An operand with no name, which only a raw ioctl gives, has a table with none: pf refuses
    /// to fill it, in a line, as `pfr_validate_table` refuses a request's, and it matches
    /// nothing.
    #[test]
    fn a_table_with_no_name_is_not_filled() {
        let _t = net_setup();
        let nout = out();
        let debug = PF_STATUS.debug.get();
        PF_STATUS.debug.set(LOG_ERR as u32);
        let line = "<3>pf: pfi_table_update: cannot set 0 new addresses into table : 22\n";
        let logged = printf_count_here(line);
        let d = netted(|net| dynaddr(net, &operand(b"", 0, 32), AF_INET));
        PF_STATUS.debug.set(debug);
        assert_eq!(printf_count_here(line), logged + 1);
        assert_eq!((d.pfid_kif.pfik_name[0], d.pfid_kt.name()), (0, &b""[..]));
        assert_eq!(held_by(&d), []);
        assert!(!pfi_match_addr(
            &pf_lock(),
            &d,
            &pf4([10, 0, 0, 1]),
            AF_INET
        ));
        end(d);
        assert!(alone(&pf_lock()));
        assert_eq!(out(), nout);
    }

    /// Whichever of its objects there is no memory for, an operand leaves nothing: neither its
    /// kif, nor its table, nor the anchor; and beside another of the same name, that one's
    /// stay as they are.
    #[test]
    fn a_dynamic_address_without_memory_leaves_nothing() {
        let _t = net_setup();
        let nout = out();
        let setup = |name: &[u8]| {
            let aw = operand(name, 0, 24);
            netted(|net| pfi_dynaddr_setup(&mut pf_lock(), net, &aw, AF_INET, PR_NOWAIT))
        };
        // The kif; the anchor; the table and its root; the record.
        for (pool, skip) in [
            ("pfikif", 0),
            ("pfanchor", 0),
            ("pfrktable", 0),
            ("pfrktable", 1),
            ("pfiaddrpl", 0),
        ] {
            fail_pool_after(pool, skip, 1);
            assert!(setup(b"tif0").is_none(), "{pool} {skip}");
            fail_pool(pool, 0);
            assert!(!reserved() && alone(&pf_lock()), "{pool} {skip}");
            assert_eq!(out(), nout, "{pool} {skip}");
        }

        let first = netted(|net| dynaddr(net, &operand(b"tif0", 0, 24), AF_INET));
        let one = out();
        fail_pool("pfiaddrpl", 1);
        assert!(setup(b"tif0").is_none());
        fail_pool("pfiaddrpl", 0);
        assert_eq!((out(), rules_on(&first.pfid_kif)), (one, 1));
        // Another table's failure leaves the anchor to the first.
        fail_pool("pfrktable", 1);
        assert!(setup(b"tif1").is_none());
        fail_pool("pfrktable", 0);
        assert_eq!(out(), one);
        assert!(reserved());
        end(first);
        assert!(!reserved() && alone(&pf_lock()));
        assert_eq!(out(), nout);
    }

    /// Seeded: whatever addresses an interface has and an operand asks for, the operand stands
    /// for exactly the prefixes [`pfi_instance_add`] lists, one, many or none.
    #[test]
    fn a_dynamic_address_stands_for_the_addresses_it_lists() {
        let _t = net_setup();
        let nout = out();
        let (ifp, _) = test_ifnet(b"tif0");
        ifp.if_flags.set(IFF_BROADCAST);
        netted(|net| pfi_attach_ifnet(net, ifp));
        let mut r = Rng(11);
        // How often an answer came of no address, of one and of a table; yes and no.
        let (mut by, mut said) = ([0; 3], [0; 2]);
        let mut buf = PfiBuffer::new(PFI_BUFFER_MIN, M_WAITOK).unwrap();
        for _ in 0..150 {
            // Few enough bits that prefixes meet.
            let near = |r: &mut Rng, v6: bool| {
                let mut a = PfAddr::zeroed();
                let n = [r.below(2) as u8, r.below(4) as u8, r.below(256) as u8];
                if v6 {
                    a = pf6([0x2001, 0xdb8, 0, 0, 0, 0, 0, 0]);
                    (a.addr8[7], a.addr8[8], a.addr8[15]) = (n[0], n[1] << 6, n[2]);
                } else {
                    a.addr8[..4].copy_from_slice(&[10, n[0], n[1], n[2]]);
                }
                a
            };
            let aw = operand(
                b"tif0",
                [0, PFI_AFLAG_NETWORK, PFI_AFLAG_NOALIAS, PFI_AFLAG_BROADCAST][r.below(4)],
                [128, 128, 20, 60][r.below(4)],
            );
            let af = [AF_INET, AF_INET6][r.below(2)];
            let have = r.below(6);
            netted(|net| {
                for _ in 0..have {
                    let v6 = r.below(2) == 1;
                    let a = near(&mut r, v6);
                    if v6 {
                        inet6(net, ifp, a, mask(56 + r.below(10) as u32), PfAddr::zeroed());
                    } else {
                        let len = 16 + r.below(12) as u32;
                        let m = u32::MAX << (32 - len);
                        let v4 = u32::from_be_bytes(a.addr8[..4].try_into().unwrap());
                        let brd = (v4 | !m).to_be_bytes();
                        inet(net, ifp, v4.to_be_bytes(), m.to_be_bytes(), brd);
                    }
                }
                if_addrhooks_run(ifp);
                buf.cnt = 0;
            });

            let d = netted(|net| {
                let d = dynaddr(net, &aw, af);
                pfi_instance_add(net, &mut buf, ifp, d.pfid_net as u8, aw.iflags);
                d
            });
            let listed: Vec<_> = buf.addrs[..buf.cnt]
                .iter()
                .filter(|p| p.pfra_af == af)
                .map(|p| (p.pfra_u, u32::from(p.pfra_net)))
                .collect();
            let (c4, c6) = acnts(&d);
            let n = if af == AF_INET { c4 } else { c6 };
            for _ in 0..40 {
                let a = near(&mut r, af == AF_INET6);
                let bits = |a: &PfAddr| u128::from_be_bytes(a.addr8);
                let want = listed
                    .iter()
                    .any(|(u, len)| (bits(u) ^ bits(&a)) & bits(&mask(*len)) == 0);
                assert_eq!(stands_for(&d, a, af), want, "{a:?} of {listed:?}");
                by[n.min(2) as usize] += 1;
                said[usize::from(want)] += 1;
            }
            end(d);
            netted(|net| {
                take_addresses(net, ifp);
            });
        }
        assert!(by.iter().chain(&said).all(|n| *n > 500), "{by:?} {said:?}");
        netted(|net| pfi_detach_ifnet(net, ifp));
        assert_eq!(out(), nout);
    }
}
/* </TESTS> */
