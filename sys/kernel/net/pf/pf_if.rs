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
//! What is here is the life of one kif, what a rule asks of one ([`pfi_kif_match`]), its flags,
//! its counters and its copies for user space, and the end of a dynamic address
//! ([`pfi_dynaddr_remove`]) with its copy out ([`pfi_dynaddr_copyout`]). The attach and detach
//! of interfaces and groups and the rest of the dynamic addresses are N8.5c's run B. Until
//! N8.7 `bsd`'s file runs.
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
//! - The kif of an interface or a group is a typed slot under `PF_LOCK` (`if_pf_kif_n`,
//!   `ifg_pf_kif_n`), the C's `caddr_t if_pf_kif` cast at each use.
//! - `pfi_update_status` walks the group's members where they are; the C copies the list's
//!   head to its stack, or builds there a list of one for an interface.
//! - [`pfi_get_ifaces`] fills a slice and answers how many it filled, the C's `*size` both
//!   ways. Each image is made field by field: the C's `memcpy` of a kif carries its pointers
//!   (`docs/OPENBSD_BUGS.md` 485). They are zero here, but `pfik_ifp`, which base's snmpd
//!   compares with NULL: [`PFIK_IFP_PRESENT`] for a kif with an interface.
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
//!   nothing to a status and has nothing to clear (478).
//! - `pfi_set_flags` and `pfi_clear_flags` take any bits userland gives, `PFI_IFLAG_ANY`
//!   among them, as the C (`docs/OPENBSD_BUGS.md`).
//! - `pfi_kif_unref(NULL)` does nothing in the C; here the caller has a kif or does not call.
//! - A kif that lost its last count stays with whoever holds it, off the tree, and may be
//!   counted on again; `pfi_kif_unref` does not take it off twice. The C has freed it
//!   (`docs/OPENBSD_BUGS.md` 650).

use core::cell::Cell;

use hal::cpu::intr::IPL_SOFTNET;
use hal::mem::malloc::{M_WAITOK, MArray};
use hal::mem::pool::{PR_NOWAIT, PR_WAITOK, PoolArc};
use hal::sync::once::OnceStatic;
use hal::sync::rwlock::ExclGuarded;
use sysdefs::base::errno::Errno;
use sysdefs::net::if_::{IFF_LOOPBACK, IFG_ALL, IFNAMSIZ};
use sysdefs::net::pfvar::{
    PFI_IFLAG_ANY, PFI_IFLAG_SKIP, PFI_KIF_REF_FLAG, PFI_KIF_REF_NONE, PFI_KIF_REF_ROUTE,
    PFI_KIF_REF_RULE, PFI_KIF_REF_SRCNODE, PFI_KIF_REF_STATE, PfAddr, PfAddrWrapWire, PfStatusWire,
    PfiKifRefs, PfiKifWire, PfrAddr,
};

use crate::assert::{kassert, kpanic};
use crate::base::log::LOG_ERR;
use crate::base::prf::Str;
use crate::net::if_var::{AtomicCell, Ifnet};
use crate::net::pf::pf_ruleset::dpfprintf;
use crate::net::pf::pf_table_ioctl::pfr_detach_table;
use crate::net::pf::pfvar::{
    M_PF, PF_PART_RUN, PFI_ALL, PFI_IFS, PFI_KIF_PL, PfAddrHandle, PfiKif, PfiKifRef, PfiKifRun,
    cstr, made,
};
use crate::net::pf::pfvar_priv::{PF_LOCK, PfWrite, pf_lock};
use crate::time::tc::gettime;

/// What `pfik_ifp` holds in the image of a kif that has an interface: a mark, never an address.
/// `snmpd_metrics(8)` tells an interface from a group by `pfik_ifp == NULL`
/// (`libexec/snmpd/snmpd_metrics/mib.c:1579`, `pfIfType`), and base reads the word nowhere else.
const PFIK_IFP_PRESENT: u64 = 1;
/// `pfi_buffer_max`'s first value.
const PFI_BUFFER_MIN: usize = 64;

/// A kif [`pfi_kif_alloc`] made and nothing shares yet: no count, on no tree.
pub struct PfiKifNew(PfiKifRef);

/// `pfi_buffer`, `pfi_buffer_cnt` and `pfi_buffer_max` (the array's length): the addresses of
/// a dynamic table while they are gathered (N8.5c's run B).
pub struct PfiBuffer {
    /// `pfi_buffer`.
    pub addrs: MArray<PfrAddr>,
    /// `pfi_buffer_cnt`.
    pub cnt: usize,
}

/// `pfi_buffer` (PF), made by [`pfi_initialize`].
pub static PFI_BUFFER: OnceStatic<ExclGuarded<PfiBuffer>> = OnceStatic::new();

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
    let buffer = MArray::new(M_PF, M_WAITOK, PFI_BUFFER_MIN, |_| PfrAddr::default());
    let (Ok(()), Some(addrs)) = (
        made(PFI_KIF_PL.init_recorded(IPL_SOFTNET, 0, "pfikif")),
        buffer,
    ) else {
        kpanic(format_args!("pfi_initialize: out of memory"));
    };
    let buffer = PfiBuffer { addrs, cnt: 0 };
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

/// `kif`'s counters back to zero, counting from now.
fn clear_counters(w: &PfWrite, kif: &PfiKif) {
    let counters = kif.pfik_packets.iter().chain(&kif.pfik_bytes);
    counters.flatten().flatten().for_each(|c| c.set(0));
    kif.run.get(&**w).pfik_tzero.set(gettime());
}

/// `pfi_update_status`: `pfs`'s packet and byte counters from the interface `name`, or summed
/// over the members of the group `name`; without `pfs` theirs are cleared, and everybody's
/// when `name` is empty too. A name no kif has changes nothing.
pub fn pfi_update_status(w: &PfWrite, name: &[u8], mut pfs: Option<&mut PfStatusWire>) {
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

    let mut visit = |ifp: &Ifnet| {
        let Some(p) = ifp.if_pf_kif_n.get(&**w) else {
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
pub fn pfi_skip_if(w: &PfWrite, filter: &[u8], p: &PfiKif) -> bool {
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
/// have to be made for a name that is too long or does not begin with a letter.
///
/// `pfik_flagrefs` keeps a kif skipped by name: one count, however often `set skip` names it
/// (pf.conf may, twice), since [`pfi_clear_flags`] gives back one.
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
        let skipped = p.pfik_flags.get() | p.run.get(&**w).pfik_flags_new.get();
        if flags & PFI_IFLAG_SKIP != 0 && skipped & PFI_IFLAG_SKIP == 0 {
            pfi_kif_ref(w, &p, PFI_KIF_REF_FLAG);
        }
        pending(w, &p);
        return Ok(());
    }

    if name.len() >= IFNAMSIZ || !first.is_ascii_alphabetic() {
        return Err(Errno::EINVAL);
    }
    let Some(p) = pfi_kif_get(w, name) else {
        kpanic(format_args!("pfi_set_flags pfi_kif_get() returned NULL\n"));
    };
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
                let gkif = g.ifg_pf_kif_n.get(&**w);
                kassert!(gkif.is_some());
                flags |= gkif.map_or(0, |k| k.run.get(&**w).pfik_flags_new.get());
            }
        }
        p.pfik_flags.set(flags);
    }
}

/// `pfi_unmask`: the length of the prefix the mask `addr` keeps, its leading ones.
pub fn pfi_unmask(addr: &PfAddr) -> i32 {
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

    use core::sync::atomic::AtomicU32;
    use std::boxed::Box;
    use std::sync::MutexGuard;
    use std::vec::Vec;

    use hal::ds::link::PtrWord;
    use hal::mem::malloc::{M_NOWAIT, MArc};
    use hal::mem::pool::ArcSlot;
    use hal::sync::slot::ReadMostly;
    use sysdefs::net::pfvar::PfrTable;

    use super::*;
    use crate::net::if_::{TestDriver, test_ifnet_fresh};
    use crate::net::if_var::{IfgGroup, IfgMembers, IfgRef, IfgSet};
    use crate::net::pf::pfvar::{PF_STATUS, PFI_ADDR_PL, PFR_KTABLE_PL, PfiDynaddr, PfrKtable};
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

    /// The pf tests' turn; every test leaves the tree with `all` alone.
    fn setup() -> MutexGuard<'static, ()> {
        let turn = testpf::setup();
        assert!(alone(&pf_lock()), "an earlier test's");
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

    /// An interface on no list, as pf's attach leaves it (N8.5c's run B): its kif knows it and
    /// its slot has the kif.
    fn attached(w: &mut PfWrite, name: &[u8]) -> (&'static Ifnet, PfiKifRef) {
        let ifp = test_ifnet_fresh(name, Box::leak(Box::new(TestDriver::new())));
        let k = get(w, name);
        *k.pfik_ifp.get_mut(&mut **w) = Some(ifp);
        assert!(ifp.if_pf_kif_n.set_if_none(&**w, k.clone()).is_ok());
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
            ifg_pf_kif: PtrWord::new(),
            ifg_pf_kif_n: ArcSlot::new(),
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
        assert!(group.ifg_pf_kif_n.set_if_none(&**w, k.clone()).is_ok());
        (group, k)
    }

    /// What pf's detach does: the interface and the group forgotten, the kif with them.
    fn detach(w: &mut PfWrite, k: &PfiKifRef) {
        if let Some(ifp) = k.pfik_ifp.get_mut(&mut **w).take() {
            drop(ifp.if_pf_kif_n.take(&mut **w));
            drop(ifp.if_groups.replace(IfgSet::new()));
        }
        if let Some(group) = k.pfik_group.get_mut(&mut **w).take() {
            drop(group.ifg_pf_kif_n.take(&mut **w));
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
        let nout = PFI_KIF_PL.nout();
        pfi_initialize();
        assert_eq!(PFI_KIF_PL.nout(), nout);
        let w = pf_lock();
        let buffer = PFI_BUFFER.get().unwrap().get(&*w);
        assert_eq!((buffer.addrs.len(), buffer.cnt), (64, 0));
        assert!(pfi_kif_find(&w, b"all").is_some());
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
        let _turn = setup();
        let mut w = pf_lock();
        let w = &mut w;
        let (em, em0) = attached(w, b"em0");
        let (other, em1) = attached(w, b"em1");
        // In the group, with no kif of its own yet: it adds nothing.
        let bare = test_ifnet_fresh(b"em2", Box::leak(Box::new(TestDriver::new())));
        let (_, wan) = grouped(w, b"wan", &[em, bare, other]);
        let gone = get(w, b"gone0");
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

        for (name, by) in [(&b"em0"[..], 1), (b"em1", 10), (b"wan", 11), (b"gone0", 0)] {
            let mut pfs = PfStatusWire::zeroed();
            pfs.pcounters = [[[7; 3]; 2]; 2];
            pfs.bcounters = [[7; 2]; 2];
            pfs.stateid = 9;
            pfi_update_status(w, name, Some(&mut pfs));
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
            pfi_update_status(w, name, Some(&mut pfs));
            assert_eq!(pfs.bcounters, [[7; 2]; 2]);
        }

        pfi_update_status(w, b"em1", None);
        assert!(empty(&em1) && !empty(&em0));
        assert_eq!(tzero(w, &em0), -1);
        assert!((0..=gettime()).contains(&tzero(w, &em1)));
        pfi_update_status(w, b"wan", None);
        assert!(empty(&em0) && !empty(&gone));
        assert!((0..=gettime()).contains(&tzero(w, &em0)));
        // Everybody's, attached or not.
        pfi_update_status(w, b"", None);
        assert!(empty(&gone));
        for k in [&em0, &em1, &wan, &gone] {
            detach(w, k);
        }
        assert!(alone(w));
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
}
/* </TESTS> */
