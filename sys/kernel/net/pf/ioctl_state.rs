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
//! The arms of `/dev/pf` for what pf keeps while it runs (`pf_ioctl.c`, N8.5h): its states
//! listed, killed and looked up behind a translation (`DIOCNATLOOK`), its source nodes, its
//! queues, the address tables' sixteen `DIOCR*` and its interfaces. `net::pf::pf_ioctl` gives
//! each its argument; `net::pf::{pf_table_ioctl, ioctl_queue, pf_if}` do the work of the last
//! three.
//!
//! Lock order: `pfioctl_rw`, which every ioctl holds, the net lock, the state list's `pfs_rwl`,
//! `PF_LOCK`, the state lock. A state or a node that is changed is held by a counted handle of
//! its own; one that is only read stays where its lock keeps it.
//!
//! Upstream: sys/net/pf_ioctl.c @ 3ce1f3f79392
//! LZ: sys/net/pf_ioctl.rs@e8249449d905
//!
//! ## Deviations
//! - `DIOCKILLSTATES` of one connection answers `EAFNOSUPPORT` for a family that is neither
//!   IPv4 nor IPv6. The C panics (`docs/OPENBSD_BUGS.md` 902).
//! - `DIOCGETQUEUE` and `DIOCGETQSTATS` give 0 for a queue's `entries` and `kif`. The C copies
//!   out the two kernel pointers (`docs/OPENBSD_BUGS.md` 905).
//! - `DIOCGETSRCNODES` computes what is left of a source's rate in 64 bits, as the rate itself
//!   is (`net::pf::src_node`; `docs/OPENBSD_BUGS.md` 499).
//! - `DIOCIGETIFACES` allocates for the interfaces there are, at most as many as the caller has
//!   room for. The C allocates for as many as the caller says, and refuses a number too large
//!   for its allocator, `EINVAL`, which here is only a negative one.
//! - `DIOCNATLOOK` and `DIOCKILLSTATES` of one connection find its states: the key they look for
//!   has its hash, which the C leaves unset (`docs/OPENBSD_BUGS.md` 900, decision 68).
//!   `DIOCNATLOOK` answers `E2BIG` for two states, where the C's count of them begins after the
//!   first and that one answers (901, decision 68).
//! - `DIOCADDSTATE` refuses, `EINVAL`, what pfsync(4) refuses of a peer; the C asks for the
//!   timeout alone (903, decision 68).
//! - `DIOCKILLSTATES` says how many it killed, 0 too, in its three forms, and the one of a
//!   connection looks at the label. The C leaves the caller's number there when it killed none,
//!   but in the third, and takes the connection's states whatever the label (904, decision 68).
//! - `DIOCKILLSRCNODES` takes the nodes of the family it is given, or of either for 0; the C
//!   never looks at it (907, decision 68).
//! - Kept as the C (decision 68), marked where it is: a queue's id is never given back (906).
//! - No memory of a process is read or written with the locks held. The C copies each element of
//!   an array under them, and its pager lets go of the net lock when a copy faults on a page of
//!   a file. Here an array is copied in before and the answer out after, through pages of the
//!   kernel's ([`Staged`]), which can be seen in this:
//!   - `ENOMEM`, before the locks and any change, for an array of more than half of the free
//!     pages, or when there are no pages for it; the C needs no memory. A table of 200,000
//!     addresses, pf's default limit, is listed with 20 MB free (52 bytes each), replaced by
//!     another with 40, and answered with its statistics (`pfctl -T show -v`, `-T expire`; 160
//!     bytes each, 32 MB) with 62. Where the memory is in the pages of files, the page daemon
//!     frees them first (`vm::km`'s `make_room`): a wait of 5 seconds at most, with `/dev/pf`'s
//!     own lock and none of the network's.
//!   - `EFAULT` comes at the same element as in the C, and after the same changes: the array ends
//!     at the first that cannot be read. When the request answers in the array it ends too at the
//!     first that cannot be written, so that one is `EFAULT` where the C might find it invalid.
//!   - The C writes every answer before the change it tells of, so its `EFAULT` means that
//!     nothing changed. So does this one, whose places are written before the locks; but it can
//!     come after the change when another thread takes the memory away between the two.
//!   - The places of `DIOCRGETASTATS`'s answer, when it clears too, are written with zeros before
//!     the clearing: where that then fails (the table is gone, or has more addresses than there
//!     is room for now), the caller has zeros in an array that the C had not touched.
//!   - `DIOCRSETADDRS` with `PFR_FLAG_FEEDBACK` reads the elements past `pfrio_size` where the
//!     deleted addresses may go, as many as there may be (1,260 at first), and writes all those
//!     it read back as they were; the C writes only the ones that it deleted. What another
//!     thread writes there meanwhile is lost.
//!
//! ## Redesign
//! - Each arm of `pfioctl` is a function of its argument. The three forms of `DIOCKILLSTATES`
//!   are three functions, and what a state must be to be killed is a predicate.
//! - The states of one key are killed one at a time, each found from the front of the key's
//!   list: a removal walks that list to find the state's item in the C too.
//! - The next state or node of a walk that removes is found, and held, before the removal; the
//!   C's `_SAFE` walks keep a pointer to it.
//! - The commands on tables are in groups by what their array is: names, addresses, or the
//!   answer's place, each copied once around one hold of the locks. A replace first asks how many
//!   addresses it can delete, to have room for them, and `DIOCRGETASTATS` that clears, how many
//!   it will answer.
//! - `DIOCGETSRCNODES` builds a node's image from its fields; the C copies the node and clears
//!   its pointers.
//! - A queue's item is taken before the locks, as in the C, and what is in it is set once, under
//!   them, when its ids and its interface are known.
//! - The sixteen table commands share their checks and their locks, which the C repeats.

use hal::mem::malloc::{M_WAITOK, MArray};
use hal::mem::pool::{PR_LIMITFAIL, PR_WAITOK, PoolArc};
use hal::sync::netlock::{NETLOCK, NetHeld};
use hal::sync::rwlock::RW_INTR;
use hal::user::{UserPtr, zeroed};
use sysdefs::base::errno::Errno;
use sysdefs::base::pod::AbiPod;
use sysdefs::base::types::SaFamily;
use sysdefs::net::fq_codel::FqcodelStats;
use sysdefs::net::hfsc::HfscClassStats;
#[allow(
    clippy::wildcard_imports,
    reason = "pfvar.h's constants and structures, named as the C names them"
)]
use sysdefs::net::pfvar::*;
use sysdefs::net::socket::{AF_INET, AF_INET6, RT_TABLEID_MAX};
use sysdefs::netinet::in_::{IPPROTO_TCP, IPPROTO_UDP};

use crate::assert::kpanic;
use crate::net::fq_codel::fqcodel_pf_qstats;
use crate::net::hfsc::hfsc_pf_qstats;
use crate::net::if_pfsync::pfsync_clear_states;
use crate::net::if_var::AtomicCell;
use crate::net::pf::export::pf_state_export;
use crate::net::pf::export::{PFSYNC_SI_IOCTL, pf_state_image_ok, pf_state_import};
use crate::net::pf::ioctl_limit::{main_ruleset, main_ticket};
use crate::net::pf::ioctl_queue::pf_queue_insert;
use crate::net::pf::pd::pf_pkt_hash;
use crate::net::pf::pf_if::{pfi_clear_flags, pfi_get_ifaces, pfi_kif_get, pfi_set_flags};
use crate::net::pf::pf_ioctl::{Staged, UserArray, answer_array, first_room, named, under_net};
use crate::net::pf::pf_table::pf_azero;
use crate::net::pf::pf_table_ioctl::{
    PfrArray, PfrBuf, pfr_add_addrs, pfr_add_tables, pfr_addrs_there, pfr_clr_addrs,
    pfr_clr_astats, pfr_clr_tables, pfr_clr_tstats, pfr_del_addrs, pfr_del_tables, pfr_get_addrs,
    pfr_get_astats, pfr_get_tables, pfr_get_tstats, pfr_ina_define, pfr_set_addrs, pfr_set_tflags,
    pfr_tst_addrs,
};
use crate::net::pf::pfvar::{
    M_PF, PF_QUEUE_PL, PF_QUEUES_ACTIVE, PF_STATUS, PFI_ALL, PFI_IFS, PfQueuespec, PfSrcNode,
    PfSrcNodeRef, TREE_SRC_TRACKING, cstr, pf_addrcpy, pf_match_addr,
};
use crate::net::pf::pfvar_priv::{
    PF_STATE_LIST, PF_STATE_LIST_MTX, PF_STATE_LIST_RWL, PF_STATETBL, PfState, PfStateKeyRef,
    PfStateRef, PfWrite, StWrite, TREE_ID, pf_lock, pf_state_read,
};
use crate::net::pf::purge::pf_remove_state;
use crate::net::pf::rule::pf_match_port;
use crate::net::pf::src_node::{
    pf_purge_expired_src_nodes, pf_src_tree_remove_state, pf_threshold_decayed,
};
use crate::net::pf::state::{PfStateKeyCmp, pf_find_state_all, pf_find_state_byid};
use crate::net::pf::tag::pf_qname2qid;
use crate::time::tc::getuptime;

/// Whether `st` is a state still, and not one the purge has yet to release.
fn is_linked(st: &PfState) -> bool {
    usize::from(st.timeout()) != PFTM_UNLINKED
}

/// Whether `st` is on the interface `ifname`, or that is empty.
fn is_on(st: &PfState, ifname: &[u8]) -> bool {
    ifname.is_empty() || cstr(&st.kif.pfik_name) == ifname
}

/// Whether the rule that made `st` has the label `label`, or that is empty.
fn is_labelled(st: &PfState, label: &[u8]) -> bool {
    label.is_empty() || cstr(&st.rule.wire.label) == label
}

/// `pf_states_clr` (`DIOCCLRSTATES`): every state goes, or every one on the interface
/// `psk_ifname`. `EINTR` when a signal comes while it waits for the state list.
pub(super) fn states_clear(psk: &mut PfiocStateKill) -> Result<(), Errno> {
    let ifname = named(&psk.psk_ifname)?;
    named(&psk.psk_label)?;

    let net = NETLOCK.write();
    let Some(net) = NetHeld::of(&net) else {
        kpanic(format_args!("pf: the net lock is not the net lock"));
    };
    // The purge takes no state off the list meanwhile; new ones go past the end seen here.
    let links = PF_STATE_LIST_RWL.read_flags(RW_INTR)?;
    let states = {
        let mut ends = PF_STATE_LIST_MTX.lock();
        PF_STATE_LIST.span(&links, &mut ends)
    };
    let mut killed = 0;
    {
        let mut pf = pf_lock();
        let mut w = pf.state_write();
        for st in states {
            if !is_linked(&st) || !is_on(&st, ifname) {
                continue;
            }
            // pfsync tells its peers of all of them at once, below.
            st.or_state_flags(&w, PFSTATE_NOSYNC);
            pf_remove_state(&mut w, &held(&st));
            killed += 1;
        }
    }
    drop(links);
    psk.psk_killed = killed;
    pfsync_clear_states(PF_STATUS.hostid.get(), ifname, &net);
    Ok(())
}

/// A reference to `st`, which one of pf's indexes holds.
fn held(st: &PfState) -> PfStateRef {
    match PoolArc::from_ref(st) {
        Some(st) => st,
        None => kpanic(format_args!("pf: a state of no pool")),
    }
}

/// `pf_states_get` (`DIOCGETSTATES`): the states' images, as many as `ps_len` bytes hold, and
/// the bytes they take; what all of them would take, for no room at all.
pub(super) fn states_get(ps: &mut PfiocStates) -> Result<(), Errno> {
    const SIZE: usize = size_of::<PfsyncState>();
    if ps.ps_len == 0 {
        ps.ps_len = SIZE * PF_STATUS.states() as usize;
        return Ok(());
    }
    let to = UserPtr::<PfsyncState>::new(ps.ps_buf);

    let links = PF_STATE_LIST_RWL.read_flags(RW_INTR)?;
    let states = {
        let mut ends = PF_STATE_LIST_MTX.lock();
        PF_STATE_LIST.span(&links, &mut ends)
    };
    let mut image = PfsyncState::default();
    let mut nr = 0;
    for st in states {
        if !is_linked(&st) {
            continue;
        }
        if nr == ps.ps_len / SIZE {
            break;
        }
        pf_state_export(&mut image, &st);
        let at = to.checked_add(nr).ok_or(Errno::EFAULT)?;
        at.copyout(&image)?;
        nr += 1;
    }
    ps.ps_len = SIZE * nr;
    Ok(())
}

/// `DIOCGETSTATE`: the state of the id and the creator given; `ENOENT` when there is none.
pub(super) fn state_get(ps: &mut PfiocState) -> Result<(), Errno> {
    let st = {
        let _net = NETLOCK.write();
        let r = pf_state_read();
        pf_find_state_byid(&*r, ps.state.id, ps.state.creatorid).map(held)
    };
    pf_state_export(&mut ps.state, &*st.ok_or(Errno::ENOENT)?);
    Ok(())
}

/// `DIOCADDSTATE`: a state made of its image, as `pfctl -L` loads them. `EINVAL` for one that
/// pfsync(4) would not take of a peer.
pub(super) fn state_add(ps: &PfiocState) -> Result<(), Errno> {
    if !pf_state_image_ok(&ps.state) {
        return Err(Errno::EINVAL);
    }
    under_net(|w, _| pf_state_import(w, &ps.state, PFSYNC_SI_IOCTL))
}

/// The key a connection of `af` and `proto` in `rdomain` is looked up by, its two ends in the
/// order of the key's.
fn lookup_key(af: SaFamily, proto: u8, rdomain: u16, ends: [(&PfAddr, u16); 2]) -> PfStateKeyCmp {
    let mut key = PfStateKeyCmp {
        port: ends.map(|(_, port)| port),
        rdomain,
        af,
        proto,
        ..PfStateKeyCmp::default()
    };
    for (to, (addr, _)) in key.addr.iter_mut().zip(ends) {
        pf_addrcpy(to, addr, af);
    }
    // The state table compares it first.
    let ([a, b], [pa, pb]) = (&key.addr, key.port);
    key.hash = pf_pkt_hash(af, proto, a, b, pa, pb);
    key
}

/// `DIOCKILLSTATES`: the state of an id goes, or those of a connection, or those that match.
pub(super) fn states_kill(psk: &mut PfiocStateKill) -> Result<(), Errno> {
    named(&psk.psk_ifname)?;
    named(&psk.psk_label)?;
    if psk.psk_pfcmp.id != 0 {
        kill_by_id(psk);
        return Ok(());
    }
    let one_port = |a: &PfRuleAddrWire| a.port_op == PF_OP_EQ;
    if psk.psk_af != 0 && psk.psk_proto != 0 && one_port(&psk.psk_src) && one_port(&psk.psk_dst) {
        return kill_connection(psk);
    }
    kill_matching(psk);
    Ok(())
}

/// `DIOCKILLSTATES` of a state's id; the creator 0 is this system.
fn kill_by_id(psk: &mut PfiocStateKill) {
    let id = &mut psk.psk_pfcmp;
    if id.creatorid == 0 {
        id.creatorid = PF_STATUS.hostid.get();
    }
    under_net(|pf, _| {
        let mut w = pf.state_write();
        let st = pf_find_state_byid(&*w, id.id, id.creatorid).map(held);
        if let Some(st) = &st {
            pf_remove_state(&mut w, st);
        }
        psk.psk_killed = u32::from(st.is_some());
    });
}

/// `DIOCKILLSTATES` of one connection: the states of the key its two ends make, in either
/// direction, on the interface and of the label that `psk` may give.
fn kill_connection(psk: &mut PfiocStateKill) -> Result<(), Errno> {
    if !matches!(psk.psk_af, AF_INET | AF_INET6) {
        return Err(Errno::EAFNOSUPPORT);
    }
    let (ifname, label) = (cstr(&psk.psk_ifname), cstr(&psk.psk_label));
    let ends = [&psk.psk_src, &psk.psk_dst].map(|a| (a.addr.v.addr(), a.port[0]));
    let [src, dst] = ends.each_ref().map(|(addr, port)| (addr, *port));
    let mut killed = 0;
    under_net(|pf, _| {
        let mut w = pf.state_write();
        for (dir, ends) in [(PF_IN, [src, dst]), (PF_OUT, [dst, src])] {
            // The C's protocol is the low byte of the caller's.
            let key = lookup_key(psk.psk_af, psk.psk_proto as u8, psk.psk_rdomain, ends);
            let sk = PF_STATETBL.find_by(&*w, |e| key.order(e));
            let Some(sk) = sk.and_then(PoolArc::from_ref) else {
                continue;
            };
            while let Some(st) = first_of_key(&w, &sk, dir, ifname, label) {
                pf_remove_state(&mut w, &st);
                killed += 1;
            }
        }
    });
    psk.psk_killed = killed;
    Ok(())
}

/// The first state of the key `sk` that [`kill_connection`] takes in the direction `dir`: on
/// the interface `ifname`, which a state bound to none is not, or on any when that is empty, and
/// of a rule labelled `label`, or of any. One that is no state any more is left to whoever ends
/// it: its removal would leave it here.
fn first_of_key(
    w: &StWrite<'_>,
    sk: &PfStateKeyRef,
    dir: u8,
    ifname: &[u8],
    label: &[u8],
) -> Option<PfStateRef> {
    let floating = |st: &PfState| {
        let all = PFI_ALL.get();
        all.is_some_and(|all| PoolArc::ptr_eq(all, &st.kif))
    };
    let mut states = sk.sk_states.get(&**w).iter().map(|si| &*si.si_st);
    let st = states.find(|st| {
        is_linked(st)
            && is_seen_by(st, sk, dir)
            && (ifname.is_empty() || !floating(st) && is_on(st, ifname))
            && is_labelled(st, label)
    });
    st.map(held)
}

/// Whether `sk` is `st`'s key on the side the direction `dir` looks from; for a state that
/// translates between families, which has a key of each, either is, looked at once (`PF_IN`).
fn is_seen_by(st: &PfState, sk: &PfStateKeyRef, dir: u8) -> bool {
    let (Some(wire), Some(stack)) = (st.key[PF_SK_WIRE].get(), st.key[PF_SK_STACK].get()) else {
        return false;
    };
    let is = |k: &PfStateKeyRef| PoolArc::ptr_eq(k, sk);
    if wire.af != stack.af {
        return dir == PF_IN && (is(stack) || is(wire));
    }
    is(if dir == PF_IN { wire } else { stack })
}

/// `DIOCKILLSTATES` of every state that is what `psk` says.
fn kill_matching(psk: &mut PfiocStateKill) {
    let killed = under_net(|pf, _| {
        let mut w = pf.state_write();
        let mut killed = 0;
        let mut next = first_matching(&w, TREE_ID.min(&*w), psk);
        while let Some(st) = next {
            next = first_matching(&w, TREE_ID.next(&*w, &st), psk);
            pf_remove_state(&mut w, &st);
            killed += 1;
        }
        killed
    });
    psk.psk_killed = killed;
}

/// The first state from `st` on, in the order of their ids, that is what `psk` says.
fn first_matching(
    w: &StWrite<'_>,
    st: Option<&PfState>,
    psk: &PfiocStateKill,
) -> Option<PfStateRef> {
    let mut st = st;
    while let Some(s) = st {
        if is_what(s, psk) {
            return Some(held(s));
        }
        st = TREE_ID.next(&**w, s);
    }
    None
}

/// Whether `st` has the family, the protocol, the routing domain, the two ends, the label of
/// its rule and the interface that `psk` asks for; all but the domain may be left out. The
/// ends are who began the connection and who it was for, as this system sees them.
fn is_what(st: &PfState, psk: &PfiocStateKill) -> bool {
    let (side, src, dst) = if st.conf.direction == PF_OUT {
        (PF_SK_STACK, 1, 0)
    } else {
        (PF_SK_WIRE, 0, 1)
    };
    let Some(sk) = st.key[side].get() else {
        return false;
    };
    let end = |a: &PfRuleAddrWire, i: usize| {
        is_addr(a, &sk.addr[i], sk.af)
            && (a.port_op == 0 || pf_match_port(a.port_op, a.port[0], a.port[1], sk.port[i]))
    };
    (psk.psk_af == 0 || sk.af == psk.psk_af)
        && (psk.psk_proto == 0 || psk.psk_proto == i32::from(sk.proto))
        && psk.psk_rdomain == sk.rdomain
        && end(&psk.psk_src, src)
        && end(&psk.psk_dst, dst)
        && is_labelled(st, cstr(&psk.psk_label))
        && is_on(st, cstr(&psk.psk_ifname))
}

/// Whether `b`, of the family `af`, is one of the addresses of `a`.
fn is_addr(a: &PfRuleAddrWire, b: &PfAddr, af: SaFamily) -> bool {
    pf_match_addr(a.neg != 0, &a.addr.v.addr(), &a.addr.v.mask(), b, af)
}

/// `DIOCNATLOOK`: what a translated connection, seen from one side, is on the other: a proxy
/// asks who its client was after. `ENOENT` when pf has no state of it, `E2BIG` when it has more
/// than one.
pub(super) fn natlook(pnl: &mut PfiocNatlook) -> Result<(), Errno> {
    let af = pnl.af;
    if !matches!(af, AF_INET | AF_INET6) {
        return Err(Errno::EAFNOSUPPORT);
    }
    let ported = [IPPROTO_TCP, IPPROTO_UDP].contains(&i32::from(pnl.proto));
    if pnl.proto == 0
        || pf_azero(&pnl.saddr, af)
        || pf_azero(&pnl.daddr, af)
        || ported && (pnl.dport == 0 || pnl.sport == 0)
        || u32::from(pnl.rdomain) > RT_TABLEID_MAX
    {
        return Err(Errno::EINVAL);
    }

    // The caller's source is the state's destination.
    let (src, dst) = ((&pnl.saddr, pnl.sport), (&pnl.daddr, pnl.dport));
    let (sidx, didx, ends) = if pnl.direction == PF_IN {
        (1, 0, [dst, src])
    } else {
        (0, 1, [src, dst])
    };
    let key = lookup_key(af, pnl.proto, pnl.rdomain, ends);

    let mut more = 0;
    let st = {
        let _net = NETLOCK.write();
        let r = pf_state_read();
        pf_find_state_all(&*r, &key, pnl.direction, Some(&mut more)).map(held)
    };
    // Those past the first.
    if more > 0 {
        return Err(Errno::E2BIG);
    }
    let sk = st.as_ref().and_then(|st| st.key[sidx].get());
    let sk = sk.ok_or(Errno::ENOENT)?;
    pf_addrcpy(&mut pnl.rsaddr, &sk.addr[sidx], sk.af);
    pf_addrcpy(&mut pnl.rdaddr, &sk.addr[didx], sk.af);
    (pnl.rsport, pnl.rdport) = (sk.port[sidx], sk.port[didx]);
    pnl.rrdomain = sk.rdomain;
    Ok(())
}

/// The image of the source node `sn` at `now`: its times as ages, its rate as it is now, and
/// its rule by number.
fn src_node_image(w: &PfWrite, now: i64, sn: &PfSrcNode) -> PfSrcNodeWire {
    let now = now as i32;
    let run = sn.run.get(&**w);
    let rate = &sn.conn_rate;
    let (seconds, last) = (rate.seconds.get(), rate.last.get());
    PfSrcNodeWire {
        entry: [0; 4],
        addr: sn.addr,
        raddr: run.raddr.get(),
        rule: u64::from(sn.rule.nr.get()),
        kif: 0,
        bytes: sn.bytes.each_ref().map(AtomicCell::get),
        packets: sn.packets.each_ref().map(AtomicCell::get),
        states: run.states.get(),
        conn: sn.conn.load(core::sync::atomic::Ordering::Relaxed),
        conn_rate: PfThreshold {
            limit: rate.limit.get(),
            seconds,
            count: pf_threshold_decayed(seconds, rate.count.get(), last, now as u32),
            last,
        },
        creation: now.wrapping_sub(sn.creation),
        expire: run.expire.get().saturating_sub(now).max(0),
        af: sn.af,
        naf: sn.naf,
        type_: sn.type_,
        _pad: [0; 5],
    }
}

/// `DIOCGETSRCNODES`: the source nodes' images, as many as `psn_len` bytes hold, and the bytes
/// they take; what all of them would take, for no room at all.
pub(super) fn src_nodes_get(psn: &mut PfiocSrcNodes) -> Result<(), Errno> {
    const SIZE: usize = size_of::<PfSrcNodeWire>();
    let n = if psn.psn_len == 0 {
        under_net(|w, _| TREE_SRC_TRACKING.iter(&**w).count())
    } else {
        let room = psn.psn_len / SIZE;
        answer_array(psn.psn_buf, room, false, |w, v| {
            let mut n = 0;
            for sn in TREE_SRC_TRACKING.iter(&**w).take(room) {
                v.set(n, &src_node_image(w, getuptime(), sn));
                n += 1;
            }
            Ok(n)
        })?
    };
    psn.psn_len = SIZE * n;
    Ok(())
}

/// `DIOCCLRSRCNODES`: every source node goes, and no state counts in one any more.
pub(super) fn src_nodes_clear() {
    under_net(|pf, _| {
        {
            let w = pf.state_write();
            for st in TREE_ID.iter(&*w) {
                pf_src_tree_remove_state(w.pf(), st);
            }
        }
        for sn in TREE_SRC_TRACKING.iter(&**pf) {
            sn.run.get(&**pf).expire.set(1);
        }
        pf_purge_expired_src_nodes(pf);
    });
}

/// `DIOCKILLSRCNODES`: the nodes whose source is one of `psnk_src` and whose translation is one
/// of `psnk_dst` go, of the family `psnk_af` or, for 0, of either, and no state counts in them
/// any more.
pub(super) fn src_nodes_kill(psnk: &mut PfiocSrcNodeKill) {
    let killed = under_net(|pf, _| {
        let matches = |w: &PfWrite, sn: &PfSrcNode| {
            (psnk.psnk_af == 0 || psnk.psnk_af == sn.af)
                && is_addr(&psnk.psnk_src, &sn.addr, sn.af)
                && is_addr(&psnk.psnk_dst, &sn.run.get(&**w).raddr.get(), sn.af)
        };
        let from = |w: &PfWrite, sn: Option<&PfSrcNode>| -> Option<PfSrcNodeRef> {
            let mut sn = sn;
            while let Some(s) = sn {
                if matches(w, s) {
                    // Every node of the tree is an item of its pool, which is recorded.
                    return PoolArc::from_ref(s);
                }
                sn = TREE_SRC_TRACKING.next(&**w, s);
            }
            None
        };
        let mut killed = 0;
        let mut next = from(pf, TREE_SRC_TRACKING.min(&**pf));
        while let Some(sn) = next {
            if sn.run.get(&**pf).states.get() != 0 {
                let w = pf.state_write();
                for st in TREE_ID.iter(&*w) {
                    st.rm_src_node(w.pf(), &sn);
                }
            }
            sn.run.get(&**pf).expire.set(1);
            killed += 1;
            next = from(pf, TREE_SRC_TRACKING.next(&**pf, &sn));
        }
        if killed > 0 {
            pf_purge_expired_src_nodes(pf);
        }
        killed
    });
    psnk.psnk_killed = killed;
}

/// `pf_main_ruleset.rules.active.version`: the ticket of the queues in force.
fn active_ticket(w: &PfWrite) -> u32 {
    main_ruleset().ruleset.rules.get(&**w).active.version.get()
}

/// The `nr`th of the queues of `ticket`; `EBUSY` when it is not the one in force any more, or
/// when there are not so many.
fn active_queue(w: &PfWrite, ticket: u32, nr: u32) -> Result<&PfQueuespec, Errno> {
    if ticket != active_ticket(w) {
        return Err(Errno::EBUSY);
    }
    PF_QUEUES_ACTIVE
        .iter(&**w)
        .nth(nr as usize)
        .ok_or(Errno::EBUSY)
}

/// `DIOCGETQUEUES`: how many queues there are, and the ticket [`queue_get`] and
/// [`queue_stats`] take.
pub(super) fn queues_get(pq: &mut PfiocQueue) {
    let w = pf_lock();
    pq.ticket = active_ticket(&w);
    pq.nr = PF_QUEUES_ACTIVE.iter(&*w).count() as u32;
}

/// `DIOCGETQUEUE`.
pub(super) fn queue_get(pq: &mut PfiocQueue) -> Result<(), Errno> {
    let w = pf_lock();
    pq.queue = *active_queue(&w, pq.ticket, pq.nr)?.wire();
    Ok(())
}

/// `DIOCGETQSTATS`: a queue with the statistics of its class, or of its flows when it is a root
/// queue of flows with no class.
pub(super) fn queue_stats(pq: &mut PfiocQstats) -> Result<(), Errno> {
    enum Stats {
        Flows(FqcodelStats),
        Class(HfscClassStats),
    }
    let stats = under_net(|w, _| {
        let q = active_queue(w, pq.ticket, pq.nr)?;
        let (wire, ifp) = (q.wire(), *q.kif().pfik_ifp.get(&**w));
        pq.queue = *wire;
        let flags = wire.flags & (PFQS_FLOWQUEUE | PFQS_ROOTCLASS);
        if flags == PFQS_FLOWQUEUE && wire.parent_qid == 0 {
            fqcodel_pf_qstats(ifp, pq.nbytes).map(Stats::Flows)
        } else {
            hfsc_pf_qstats(ifp, wire.qid, pq.nbytes).map(Stats::Class)
        }
    })?;
    pq.nbytes = match stats {
        Stats::Flows(stats) => {
            UserPtr::new(pq.buf).copyout(&stats)?;
            size_of::<FqcodelStats>()
        }
        Stats::Class(stats) => {
            UserPtr::new(pq.buf).copyout(&stats)?;
            size_of::<HfscClassStats>()
        }
    } as i32;
    Ok(())
}

/// `DIOCADDQUEUE`: a queue at the end of the transaction `ticket`. `EBUSY` when that is not the
/// open one or when there is no id for the queue's name, `ESRCH` for a parent nobody named.
/// Sleeps for the queue, before the locks.
pub(super) fn queue_add(pq: &PfiocQueue) -> Result<(), Errno> {
    named(&pq.queue.qname)?;
    named(&pq.queue.parent)?;
    let ifname = named(&pq.queue.ifname)?;
    let q = PF_QUEUE_PL
        .get_homed(PR_WAITOK | PR_LIMITFAIL, PfQueuespec::new)
        .ok_or(Errno::ENOMEM)?;

    under_net(|w, _| {
        if pq.ticket != main_ticket(w) {
            return Err(Errno::EBUSY);
        }
        // The queue's own list and interface are not the caller's to give.
        let mut wire = PfQueuespecWire {
            entries: [0; 2],
            kif: 0,
            ..pq.queue
        };
        // Kept as the C: nothing gives the id back (docs/OPENBSD_BUGS.md 906).
        wire.qid = u32::from(pf_qname2qid(&wire.qname, true));
        if wire.qid == 0 {
            return Err(Errno::EBUSY);
        }
        if wire.parent[0] != 0 {
            wire.parent_qid = u32::from(pf_qname2qid(&wire.parent, false));
            if wire.parent_qid == 0 {
                return Err(Errno::ESRCH);
            }
        }
        let kif = pfi_kif_get(w, ifname).ok_or(Errno::ESRCH)?;
        q.set(wire, kif);
        pf_queue_insert(w, q)
    })
}

/// The size `pfrio_esize` has for the table command `cmd`.
fn table_esize(cmd: u64) -> usize {
    match cmd {
        DIOCRCLRTABLES | DIOCRCLRADDRS => 0,
        DIOCRADDTABLES | DIOCRDELTABLES | DIOCRGETTABLES | DIOCRCLRTSTATS | DIOCRSETTFLAGS => {
            size_of::<PfrTable>()
        }
        DIOCRGETTSTATS => size_of::<PfrTstats>(),
        DIOCRGETASTATS => size_of::<PfrAstats>(),
        _ => size_of::<PfrAddr>(),
    }
}

/// The `DIOCR*` command `cmd`. `ENODEV` when the elements of the caller's array are not the
/// size of ours. The counts are the caller's until it succeeds.
pub(super) fn table_ioctl(cmd: u64, io: &mut PfiocTable) -> Result<(), Errno> {
    if usize::try_from(io.pfrio_esize) != Ok(table_esize(cmd)) {
        return Err(Errno::ENODEV);
    }
    let flags = io.pfrio_flags | PFR_FLAG_USERIOCTL;
    let (at, size) = (io.pfrio_buffer, io.pfrio_size);
    let tbl = &mut io.pfrio_table;

    match cmd {
        // These two allocate before they take the locks.
        DIOCRADDTABLES => {
            let tables = PfrBuf::User(UserPtr::new(at));
            io.pfrio_nadd = pfr_add_tables(&tables, size, flags)?;
        }
        DIOCRADDADDRS => {
            let mut addrs = PfrBuf::User(UserPtr::new(at));
            io.pfrio_nadd = pfr_add_addrs(tbl, &mut addrs, size, flags)?;
        }
        DIOCRCLRTABLES => {
            io.pfrio_ndel = under_net(|w, _| pfr_clr_tables(w, tbl, flags))?;
        }
        DIOCRCLRADDRS => io.pfrio_ndel = under_net(|w, _| pfr_clr_addrs(w, tbl, flags))?,
        DIOCRGETTABLES => {
            io.pfrio_size = table_list(at, size, false, |w, v, n| {
                pfr_get_tables(w, tbl, v, n, flags)
            })?;
        }
        DIOCRGETTSTATS => {
            io.pfrio_size = table_list(at, size, false, |w, v, n| {
                pfr_get_tstats(w, tbl, v, n, flags)
            })?;
        }
        DIOCRGETADDRS => {
            io.pfrio_size = table_list(at, size, false, |w, v, n| {
                pfr_get_addrs(w, tbl, v, n, flags)
            })?;
        }
        DIOCRGETASTATS => {
            let clears = flags & PFR_FLAG_CLSTATS != 0;
            io.pfrio_size = table_list(at, size, clears, |w, v, n| {
                pfr_get_astats(w, tbl, v, n, flags)
            })?;
        }
        DIOCRDELTABLES | DIOCRCLRTSTATS | DIOCRSETTFLAGS => table_tables(cmd, io, flags)?,
        DIOCRDELADDRS | DIOCRCLRASTATS | DIOCRTSTADDRS | DIOCRINADEFINE => {
            table_addrs(cmd, io, flags)?;
        }
        DIOCRSETADDRS => table_set(io, flags)?,
        _ => return Err(Errno::ENODEV),
    }
    Ok(())
}

/// The elements of a request's array: none for a negative count.
fn elements(size: i32) -> usize {
    usize::try_from(size).unwrap_or(0)
}

/// A command that lists what there is into the caller's `size` elements at `at`
/// ([`answer_array`]): `get` as [`pfr_get_addrs`], given an array and its length; `clears` when
/// it also changes something.
fn table_list<T: AbiPod>(
    at: usize,
    size: i32,
    clears: bool,
    mut get: impl FnMut(&mut PfWrite, &mut Staged<T>, i32) -> Result<i32, Errno>,
) -> Result<i32, Errno> {
    let n = answer_array(at, elements(size), clears, |w, v| {
        // No longer than `size`.
        let room = v.len() as i32;
        get(w, v, room).map(elements)
    })?;
    Ok(n as i32)
}

/// The commands on the tables an array names.
fn table_tables(cmd: u64, io: &mut PfiocTable, flags: i32) -> Result<(), Errno> {
    let size = io.pfrio_size;
    let mut tables = UserArray::<PfrTable>::copyin(io.pfrio_buffer, elements(size), false)?;
    let v = &mut tables.v;
    under_net(|w, _| {
        match cmd {
            DIOCRDELTABLES => io.pfrio_ndel = pfr_del_tables(w, v, size, flags)?,
            // `pfrio_nzero`.
            DIOCRCLRTSTATS => io.pfrio_nadd = pfr_clr_tstats(w, v, size, flags)?,
            // DIOCRSETTFLAGS: `pfrio_setflag` and `pfrio_clrflag`.
            _ => {
                let (set, clear) = (io.pfrio_size2 as u32, io.pfrio_nadd as u32);
                (io.pfrio_nchange, io.pfrio_ndel) = pfr_set_tflags(w, v, size, set, clear, flags)?;
            }
        }
        Ok(())
    })
}

/// The commands on the addresses of an array, but the replace.
fn table_addrs(cmd: u64, io: &mut PfiocTable, flags: i32) -> Result<(), Errno> {
    let (size, n) = (io.pfrio_size, elements(io.pfrio_size));
    let tbl = &mut io.pfrio_table;
    let back = match cmd {
        DIOCRTSTADDRS => true,
        DIOCRINADEFINE => false,
        _ => flags & PFR_FLAG_FEEDBACK != 0,
    };
    let mut addrs = UserArray::<PfrAddr>::copyin(io.pfrio_buffer, n, back)?;
    let v = &mut addrs.v;
    let done = under_net(|w, _| {
        match cmd {
            DIOCRDELADDRS => io.pfrio_ndel = pfr_del_addrs(w, tbl, v, size, flags)?,
            // `pfrio_nzero`.
            DIOCRCLRASTATS => io.pfrio_nadd = pfr_clr_astats(w, tbl, v, size, flags)?,
            // `pfrio_nmatch`.
            DIOCRTSTADDRS => io.pfrio_nadd = pfr_tst_addrs(w, tbl, v, size, flags)?,
            // DIOCRINADEFINE: `pfrio_naddr` is the second.
            _ => {
                (io.pfrio_nadd, io.pfrio_size2) =
                    pfr_ina_define(w, tbl, v, size, io.pfrio_ticket, flags)?;
            }
        }
        Ok(())
    });
    answered(&addrs, back, n, done)
}

/// The end of a request that answers in its array, when `back`: `n` elements go back to the
/// process whatever `done` says, and one that failed says why it did, as the C, whose copies
/// come before.
fn answered<R>(
    addrs: &UserArray<PfrAddr>,
    back: bool,
    n: usize,
    done: Result<R, Errno>,
) -> Result<R, Errno> {
    let out = if back { addrs.copyout(n) } else { Ok(()) };
    let done = done?;
    out.map(|()| done)
}

/// `DIOCRSETADDRS`. The addresses that go follow the caller's own in its array, when it says
/// (`pfrio_size2`) that there is room: the kernel's has room for as many as the table has.
fn table_set(io: &mut PfiocTable, flags: i32) -> Result<(), Errno> {
    let (at, size, n) = (io.pfrio_buffer, io.pfrio_size, elements(io.pfrio_size));
    let (tbl, given) = (&mut io.pfrio_table, io.pfrio_size2);
    let back = flags & PFR_FLAG_FEEDBACK != 0;
    let room = if back {
        elements(given.saturating_sub(size.max(0)))
    } else {
        0
    };
    let mut more = room.min(first_room::<PfrAddr>());
    loop {
        let mut addrs = UserArray::<PfrAddr>::copyin(at, n + more, back)?;
        let set = under_net(|w, _| {
            let there = if room > more {
                pfr_addrs_there(w, tbl)
            } else {
                0
            };
            if there.min(room) > more {
                more = there.min(room);
                return None;
            }
            let size2 = &mut io.pfrio_size2;
            Some(pfr_set_addrs(w, tbl, &mut addrs.v, size, size2, flags, 0))
        });
        let Some(set) = set else { continue };
        let deleted = match set {
            Ok(Some(d)) if given != 0 => elements(d.ndel),
            _ => 0,
        };
        if let Some(d) = answered(&addrs, back, n + deleted, set)? {
            (io.pfrio_nadd, io.pfrio_ndel, io.pfrio_nchange) = (d.nadd, d.ndel, d.nchange);
        }
        return Ok(());
    }
}

/// `DIOCIGETIFACES`: the interfaces and groups that `pfiio_name` selects, as many as
/// `pfiio_size` allows, and how many.
pub(super) fn ifaces_get(io: &mut PfiocIface) -> Result<(), Errno> {
    let name = named(&io.pfiio_name)?;
    if usize::try_from(io.pfiio_esize) != Ok(size_of::<PfiKifWire>()) {
        return Err(Errno::ENODEV);
    }
    let room = usize::try_from(io.pfiio_size).map_err(|_| Errno::EINVAL)?;

    // Room for those there are, made without the locks: again if more came meanwhile.
    let mut kifs = MArray::<PfiKifWire>::new(M_PF, M_WAITOK, 0, |_| zeroed());
    let (kifs, n) = loop {
        let mut have = kifs.ok_or(Errno::ENOMEM)?;
        let there = {
            let _net = NETLOCK.read();
            let w = pf_lock();
            let there = PFI_IFS.iter(&*w).count().min(room);
            if there <= have.len() {
                let n = pfi_get_ifaces(&w, name, &mut have);
                break (have, n);
            }
            there
        };
        kifs = MArray::new(M_PF, M_WAITOK, there, |_| zeroed());
    };
    UserPtr::new(io.pfiio_buffer)
        .copyout_slice(&kifs[..n])
        .map_err(|_| Errno::EFAULT)?;
    io.pfiio_size = n as i32;
    Ok(())
}

/// `DIOCSETIFFLAG`: `pfiio_flags` on the interface named, or on all, from the next commit on.
pub(super) fn iface_set_flags(io: &PfiocIface) -> Result<(), Errno> {
    let name = named(&io.pfiio_name)?;
    pfi_set_flags(&mut pf_lock(), name, io.pfiio_flags)
}

/// `DIOCCLRIFFLAG`: the same, off.
pub(super) fn iface_clear_flags(io: &PfiocIface) -> Result<(), Errno> {
    let name = named(&io.pfiio_name)?;
    pfi_clear_flags(&mut pf_lock(), name, io.pfiio_flags)
}
/* </CODE> */

/* <TESTS> */
#[cfg(test)]
mod tests {
    // Everything here goes through the device's dispatch, with the argument's bytes, as
    // `sys_ioctl` gives them.

    use core::slice::{from_mut, from_ref};
    use core::sync::atomic::Ordering;
    use std::string::String;
    use std::sync::{MutexGuard, PoisonError};
    use std::vec::Vec;

    use hal::arch::host::copy::{USER_BASE, USER_LEN, user_bytes};
    use hal::ds::owned::OwnedList;
    use hal::mem::pool::PR_NOWAIT;
    use hal::sync::klock::{kernel_lock, kernel_unlock};
    use hal::user::{bytes_of, bytes_of_mut};
    use sysdefs::base::pod::AbiPod;
    use sysdefs::netinet::in_::IPPROTO_ICMP;

    use super::*;
    use crate::net::hfsc::hfsc_initialize;
    use crate::net::if_::test_ifnet;
    use crate::net::if_var::Ifnet;
    use crate::net::pf::ioctl_limit::{pf_sourcelim_rollback, pf_statelim_rollback};
    use crate::net::pf::ioctl_queue::{pf_commit_queues, pf_free_queues};
    use crate::net::pf::ioctl_rule::PF_IOCTL;
    use crate::net::pf::pd::testpd::Rng;
    use crate::net::pf::pf_ioctl::{PfCaller, pfioctl_locked};
    use crate::net::pf::pf_osfp::{pf_osfp_initialize, pf_osfp_test_reset};
    use crate::net::pf::pf_table::{PFR_KENTRY_PL, pfr_update_stats};
    use crate::net::pf::pf_table_ioctl::testtable::{self, addr4, main_tables, pf4, pf6, table};
    use crate::net::pf::pf_table_ioctl::{pfr_ina_begin, pfr_ina_rollback};
    use crate::net::pf::pfvar::{
        PF_QUEUES_INACTIVE, PF_RULE_PL, PF_SN_ITEM_PL, PF_SRC_TREE_PL, PFI_KIF_PL, PFR_KTABLE_PL,
        PfRuleRef, PfSnItem, PfiKifRef,
    };
    use crate::net::pf::pfvar_priv::{
        PF_STATE_KEY_PL, PF_STATE_PL, PfStateConf, PfStateHandles, PfStateKey, testpf,
    };
    use crate::net::pf::purge::teststate;
    use crate::net::pf::rule::pf_default_rule_init;
    use crate::net::pf::rule_eval::testrules;
    use crate::net::pf::src_node::pf_insert_src_node;
    use crate::net::pf::state::{pf_detach_state, pf_test_reset};
    use crate::net::pf::tag::pf_tag_test_setup;
    use crate::time::{tc, timeout};

    /// The user addresses of these tests, under the memory lock.
    const USER: usize = USER_BASE + 0x2_8000;
    const USER_END: usize = USER_BASE + USER_LEN;

    const TCP: u8 = IPPROTO_TCP as u8;
    const UDP: u8 = IPPROTO_UDP as u8;
    /// The client, the address it asked for, and where that was translated to.
    const C: [u8; 4] = [10, 0, 0, 1];
    const P: [u8; 4] = [192, 0, 2, 80];
    const L: [u8; 4] = [127, 0, 0, 1];

    /// The table commands with the size of an element of each.
    const TABLES: [(u64, usize); 16] = [
        (DIOCRCLRTABLES, 0),
        (DIOCRADDTABLES, size_of::<PfrTable>()),
        (DIOCRDELTABLES, size_of::<PfrTable>()),
        (DIOCRGETTABLES, size_of::<PfrTable>()),
        (DIOCRGETTSTATS, size_of::<PfrTstats>()),
        (DIOCRCLRTSTATS, size_of::<PfrTable>()),
        (DIOCRSETTFLAGS, size_of::<PfrTable>()),
        (DIOCRCLRADDRS, 0),
        (DIOCRADDADDRS, size_of::<PfrAddr>()),
        (DIOCRDELADDRS, size_of::<PfrAddr>()),
        (DIOCRSETADDRS, size_of::<PfrAddr>()),
        (DIOCRGETADDRS, size_of::<PfrAddr>()),
        (DIOCRGETASTATS, size_of::<PfrAstats>()),
        (DIOCRCLRASTATS, size_of::<PfrAddr>()),
        (DIOCRTSTADDRS, size_of::<PfrAddr>()),
        (DIOCRINADEFINE, size_of::<PfrAddr>()),
    ];

    /// The turns of what an ioctl of these reaches (the clock's, the timeouts for HFSC's, the
    /// queue ids', pf's and the network's with the user memory), two interfaces, no state, node,
    /// table or queue, and the kernel lock, which an ioctl has. What a test takes from the pools
    /// it gives back.
    struct Fix {
        out: [u64; 7],
        ifs: [(&'static Ifnet, testpf::TreeKif); 2],
        _g: [MutexGuard<'static, ()>; 5],
    }

    fn nout() -> [u64; 7] {
        [
            PF_STATE_PL.nout(),
            PF_STATE_KEY_PL.nout(),
            PF_SRC_TREE_PL.nout(),
            PF_RULE_PL.nout(),
            PFI_KIF_PL.nout(),
            PFR_KTABLE_PL.nout(),
            PFR_KENTRY_PL.iter().map(|p| p.nout()).sum(),
        ]
        .map(|n| u64::try_from(n).unwrap())
    }

    fn setup() -> Fix {
        crate::testutil::stoeplitz_key();
        // A machine that runs has an uptime: a node of `expire` 1 has expired.
        let clock = tc::tests::LOCK
            .lock()
            .unwrap_or_else(PoisonError::into_inner);
        tc::TIME_UPTIME.fetch_max(1000, Ordering::Relaxed);
        let t = timeout::tests::LOCK
            .lock()
            .unwrap_or_else(PoisonError::into_inner);
        timeout::startup(100, 10_000, 10_000_000);
        let tags = pf_tag_test_setup();
        let turn = testtable::setup();
        pf_test_reset();
        teststate::none();
        {
            // As `DIOCSTART` does: a state of id 0 is of no number.
            let w = pf_lock();
            if PF_STATUS.stateid() == 0 {
                PF_STATUS.set_stateid(&w, 1 << 32);
            }
        }
        let g = crate::net::if_::tests::setup();
        timeout::timeout_test_reset();
        let _ = hfsc_initialize();
        pf_osfp_initialize().unwrap();
        pf_osfp_test_reset();
        pf_default_rule_init(&mut pf_lock()).unwrap();
        {
            // A ticket that no zeroed argument has.
            let w = pf_lock();
            let rules = main_ruleset().ruleset.rules.get(&*w);
            rules.active.version.set(100);
            rules.inactive.version.set(100);
        }
        let ifs = ["tst0", "tst1"].map(|n| {
            let (ifp, _) = test_ifnet(n.as_bytes());
            let kif = testpf::TreeKif::new(n);
            *kif.pfik_ifp.get_mut(&mut *pf_lock()) = Some(ifp);
            (ifp, kif)
        });
        kernel_lock();
        Fix {
            out: nout(),
            ifs,
            _g: [clock, t, tags, turn, g],
        }
    }

    impl Drop for Fix {
        fn drop(&mut self) {
            if !std::thread::panicking() {
                teststate::none();
                assert_eq!(main_tables(), 0);
                assert_eq!(nout(), self.out);
                let mut w = pf_lock();
                assert!(PF_QUEUES_ACTIVE.is_empty(&*w) && PF_QUEUES_INACTIVE.is_empty(&*w));
                assert!(TREE_SRC_TRACKING.is_empty(&*w));
                for (_, kif) in &self.ifs {
                    *kif.pfik_ifp.get_mut(&mut *w) = None;
                }
            }
            kernel_unlock();
        }
    }

    impl Fix {
        fn kif(&self, i: usize) -> &PfiKifRef {
            &self.ifs[i].1
        }
    }

    /// The ioctl `cmd` of `io`.
    fn run<T: AbiPod>(cmd: u64, io: &mut T) -> Result<(), Errno> {
        let who = PfCaller { uid: 0, pid: 1 };
        let data = bytes_of_mut(from_mut(io));
        pfioctl_locked(&mut PF_IOCTL.write(), 7, cmd, data, &who)
    }

    /// The `i`th `T` of the user memory.
    fn at<T: AbiPod>(i: usize) -> T {
        let p = UserPtr::<T>::new(USER).checked_add(i).unwrap();
        p.copyin().unwrap()
    }

    fn put<T: AbiPod>(objs: &[T]) {
        UserPtr::<T>::new(USER).copyout_slice(objs).unwrap();
    }

    fn name<const N: usize>(s: &str) -> [u8; N] {
        let mut n = [0; N];
        n[..s.len()].copy_from_slice(s.as_bytes());
        n
    }

    /// A key of `proto` between the two ends of `ends`, with the hash a packet's has.
    fn key(proto: u8, rdomain: u16, ends: [(PfAddr, u16); 2], af: SaFamily) -> PfStateKeyRef {
        let (addr, port) = (ends.map(|e| e.0), ends.map(|e| e.1.to_be()));
        let hash = pf_pkt_hash(af, proto, &addr[0], &addr[1], port[0], port[1]);
        PF_STATE_KEY_PL
            .get_homed(PR_NOWAIT, || {
                PfStateKey::new(addr, port, rdomain, hash, af, proto)
            })
            .unwrap()
    }

    fn tcp(a: [u8; 4], pa: u16, b: [u8; 4], pb: u16) -> PfStateKeyRef {
        key(TCP, 0, [(pf4(a), pa), (pf4(b), pb)], AF_INET)
    }

    /// A state in the table: its number.
    fn add(
        kif: &PfiKifRef,
        rule: &PfRuleRef,
        dir: u8,
        [wire, stack]: [PfStateKeyRef; 2],
        nodes: &[&PfSrcNodeRef],
    ) -> u64 {
        let mut src_nodes = OwnedList::new();
        for sn in nodes {
            let w = pf_lock();
            let states = &sn.run.get(&*w).states;
            states.set(states.get() + 1);
            let item = PF_SN_ITEM_PL.get(PR_NOWAIT, || PfSnItem::new((*sn).clone()));
            src_nodes.push(item.unwrap());
        }
        let conf = PfStateConf {
            direction: dir,
            ..PfStateConf::default()
        };
        let h = PfStateHandles {
            rule: rule.clone(),
            anchor: None,
            natrule: None,
            kif: kif.clone(),
            match_rules: OwnedList::new(),
        };
        let st = PF_STATE_PL.get_homed(PR_NOWAIT, || PfState::new(conf, h, 0, 0));
        let st = st.unwrap();
        st.set_src_nodes(src_nodes);
        teststate::due(&st, 100);
        teststate::insert(&st, wire, stack).unwrap();
        st.id.get()
    }

    /// The same with one key and no node.
    fn plain(kif: &PfiKifRef, rule: &PfRuleRef, dir: u8, k: PfStateKeyRef) -> u64 {
        add(kif, rule, dir, [k.clone(), k], &[])
    }

    /// The states there are, by their numbers, in the order they came.
    fn ids() -> Vec<u64> {
        let states = teststate::listed();
        let linked = states.iter().filter(|st| is_linked(st));
        linked.map(|st| st.id.get()).collect()
    }

    /// One address, and one port when that is not 0.
    fn host(addr: PfAddr, port: u16) -> PfRuleAddrWire {
        let mut a = zeroed::<PfRuleAddrWire>();
        let mut mask = PfAddr::zeroed();
        mask.addr8.fill(0xff);
        a.addr.v.set_addr(&addr);
        a.addr.v.set_mask(&mask);
        if port != 0 {
            (a.port_op, a.port) = (PF_OP_EQ, [port.to_be(), 0]);
        }
        a
    }

    fn kill() -> PfiocStateKill {
        zeroed()
    }

    /// Each command of this file, of nothing: it gets to its arm, which says what the C says.
    #[test]
    fn each_command_reaches_its_arm() {
        let _f = setup();
        let mut data = zeroed::<PfiocTable>();
        let mut try_ = |cmd: u64| {
            data = zeroed();
            run(cmd, &mut data)
        };
        for (cmd, want) in [
            (DIOCCLRSTATES, Ok(())),
            (DIOCKILLSTATES, Ok(())),
            (DIOCGETSTATE, Err(Errno::ENOENT)),
            (DIOCGETSTATES, Ok(())),
            (DIOCNATLOOK, Err(Errno::EAFNOSUPPORT)),
            (DIOCGETSRCNODES, Ok(())),
            (DIOCCLRSRCNODES, Ok(())),
            (DIOCKILLSRCNODES, Ok(())),
            (DIOCADDSTATELIM, Err(Errno::EINVAL)),
            (DIOCGETSTATELIM, Err(Errno::ENOENT)),
            (DIOCGETNSTATELIM, Err(Errno::ENOENT)),
            (DIOCADDSOURCELIM, Err(Errno::EINVAL)),
            (DIOCGETSOURCELIM, Err(Errno::ESRCH)),
            (DIOCGETNSOURCELIM, Err(Errno::ESRCH)),
            (DIOCGETSOURCE, Err(Errno::EINVAL)),
            (DIOCGETNSOURCE, Err(Errno::EINVAL)),
            (DIOCCLRSOURCE, Err(Errno::ESRCH)),
            (DIOCADDQUEUE, Err(Errno::EBUSY)),
            (DIOCGETQUEUES, Ok(())),
            (DIOCGETQUEUE, Err(Errno::EBUSY)),
            (DIOCGETQSTATS, Err(Errno::EBUSY)),
            (DIOCOSFPFLUSH, Ok(())),
            (DIOCOSFPGET, Err(Errno::EBUSY)),
            (DIOCIGETIFACES, Err(Errno::ENODEV)),
            (DIOCSETIFFLAG, Ok(())),
            (DIOCCLRIFFLAG, Ok(())),
        ] {
            assert_eq!(try_(cmd), want, "{cmd:#x}");
        }
        // An image of nobody is refused.
        assert_eq!(try_(DIOCADDSTATE), Err(Errno::EINVAL));
        // A short argument is no argument.
        assert_eq!(run(DIOCNATLOOK, &mut 0u32), Err(Errno::EINVAL));
    }

    #[test]
    fn the_states_are_listed_as_far_as_there_is_room() {
        const ONE: usize = size_of::<PfsyncState>();
        let f = setup();
        let r = testpf::rule();
        let ids: Vec<u64> = (1..=3)
            .map(|n| plain(f.kif(0), &r, PF_IN, tcp(C, n, P, 80)))
            .collect();
        // One the purge has yet to release is counted (`pf_free_state` does that), not listed.
        let gone = plain(f.kif(0), &r, PF_IN, tcp(C, 9, P, 80));
        let states = teststate::listed();
        teststate::remove(states.iter().find(|st| st.id.get() == gone).unwrap());
        drop(states);

        let run_ = |ps_len, ps_buf| {
            let mut ps = PfiocStates { ps_len, ps_buf };
            run(DIOCGETSTATES, &mut ps).map(|()| ps.ps_len)
        };
        assert_eq!(run_(0, 0), Ok(4 * ONE));
        for (room, n) in [
            (1, 0),
            (ONE - 1, 0),
            (ONE, 1),
            (3 * ONE - 1, 2),
            (3 * ONE, 3),
        ] {
            put(&[0x5au8; 4 * ONE]);
            assert_eq!(run_(room, USER), Ok(n * ONE), "{room}");
            for (i, &id) in ids[..n].iter().enumerate() {
                assert_eq!({ at::<PfsyncState>(i).id }, id);
            }
            // Nothing past them.
            let past = user_bytes(USER + n * ONE, ONE).unwrap();
            assert_eq!(past, [0x5a; ONE]);
        }
        assert_eq!(run_(9 * ONE, USER), Ok(3 * ONE));
        assert_eq!(run_(usize::MAX, USER), Ok(3 * ONE));
        for at in [0, USER_END - ONE + 1, USER_END - 2 * ONE, usize::MAX - ONE] {
            assert_eq!(run_(3 * ONE, at), Err(Errno::EFAULT), "{at:#x}");
        }

        // One by its number and its maker's.
        let mut ps = zeroed::<PfiocState>();
        ps.state.id = ids[1];
        ps.state.creatorid = PF_STATUS.hostid.get();
        let mut other = ps;
        other.state.creatorid ^= 1;
        assert_eq!(run(DIOCGETSTATE, &mut other), Err(Errno::ENOENT));
        assert_eq!(run(DIOCGETSTATE, &mut ps), Ok(()));
        assert_eq!(run_(3 * ONE, USER), Ok(3 * ONE));
        assert_eq!(
            bytes_of(from_ref(&ps.state)),
            user_bytes(USER + ONE, ONE).unwrap()
        );
        let keys = ps.state.key;
        assert_eq!(
            (keys[0].port, keys[0].addr),
            ([2u16, 80].map(u16::to_be), [pf4(C), pf4(P)])
        );
        teststate::end_all();
    }

    #[test]
    fn the_states_go_all_or_those_of_an_interface() {
        let f = setup();
        let r = testpf::rule();
        let there = || {
            [0, 1, 0].map(|i| {
                let n = ids().len() as u16;
                plain(f.kif(i), &r, PF_IN, tcp(C, n + 1, P, 80))
            })
        };
        let mut psk = kill();
        psk.psk_ifname.fill(b'x');
        psk.psk_label.fill(b'x');
        for cmd in [DIOCCLRSTATES, DIOCKILLSTATES] {
            assert_eq!(run(cmd, &mut psk), Err(Errno::ENAMETOOLONG));
        }
        psk.psk_ifname = name("");
        for cmd in [DIOCCLRSTATES, DIOCKILLSTATES] {
            assert_eq!(run(cmd, &mut psk), Err(Errno::ENAMETOOLONG));
        }
        let clear = |ifname| {
            let mut psk = kill();
            (psk.psk_ifname, psk.psk_killed) = (name(ifname), 77);
            run(DIOCCLRSTATES, &mut psk).map(|()| psk.psk_killed)
        };
        let [a, b, c] = there();
        assert_eq!(clear("tst"), Ok(0));
        assert_eq!(ids(), [a, b, c]);
        assert_eq!(clear("tst0"), Ok(2));
        assert_eq!(ids(), [b]);
        assert_eq!(clear("tst0"), Ok(0));
        assert_eq!(clear(""), Ok(1));
        assert_eq!(ids(), []);
        teststate::end_all();
    }

    #[test]
    fn a_state_is_killed_by_its_number() {
        let f = setup();
        let r = testpf::rule();
        let (a, b) = (
            plain(f.kif(0), &r, PF_IN, tcp(C, 1, P, 80)),
            plain(f.kif(0), &r, PF_IN, tcp(C, 2, P, 80)),
        );
        let by_id = |id, creatorid| {
            let mut psk = kill();
            (psk.psk_pfcmp.id, psk.psk_pfcmp.creatorid) = (id, creatorid);
            // What there is of a connection is not looked at.
            (psk.psk_af, psk.psk_proto, psk.psk_killed) = (99, 6, 77);
            assert_eq!(run(DIOCKILLSTATES, &mut psk), Ok(()));
            psk.psk_killed
        };
        let me = PF_STATUS.hostid.get();
        // None is 0, not the caller's number (`docs/OPENBSD_BUGS.md` 904).
        assert_eq!(by_id(a, me ^ 1), 0);
        assert_eq!(by_id(a ^ b ^ 0xff, 0), 0);
        assert_eq!(ids(), [a, b]);
        assert_eq!(by_id(a, 0), 1);
        assert_eq!(by_id(a, me), 0);
        assert_eq!(by_id(b, me), 1);
        teststate::end_all();
    }

    /// Both ends with their ports, and the family, which `pfctl -k key` does not give: that one is
    /// a walk.
    #[test]
    fn the_states_of_a_connection_are_killed() {
        let f = setup();
        let r = testpf::rule();
        let of = |src: ([u8; 4], u16), dst: ([u8; 4], u16)| {
            let mut psk = kill();
            (psk.psk_af, psk.psk_proto) = (AF_INET, i32::from(TCP));
            psk.psk_src = host(pf4(src.0), src.1);
            psk.psk_dst = host(pf4(dst.0), dst.1);
            psk
        };
        let kill_ = |psk: &PfiocStateKill| {
            let mut psk = *psk;
            psk.psk_killed = 77;
            run(DIOCKILLSTATES, &mut psk).map(|()| psk.psk_killed)
        };
        let conn = of((C, 1), (P, 80));

        // One that comes in, one that goes out, on either interface; and another connection.
        let all = |k: &dyn Fn() -> PfStateKeyRef| [0, 1].map(|i| plain(f.kif(i), &r, PF_IN, k()));
        let other = plain(f.kif(0), &r, PF_IN, tcp(C, 2, P, 80));
        // The two ends are the same connection either way round.
        let reversed = of((P, 80), (C, 1));
        for psk in [&conn, &reversed] {
            all(&|| tcp(C, 1, P, 80));
            plain(f.kif(0), &r, PF_OUT, tcp(P, 80, C, 1));
            assert_eq!(kill_(&of((C, 3), (P, 80))), Ok(0));
            assert_eq!(kill_(psk), Ok(3));
            assert_eq!(ids(), [other]);
        }
        // But for one that translates: each of its keys is seen from its own side.
        let nat = [tcp(C, 1, P, 80), tcp(P, 9, P, 80)];
        add(f.kif(0), &r, PF_IN, nat, &[]);
        assert_eq!(kill_(&reversed), Ok(0));
        assert_eq!(kill_(&conn), Ok(1));

        // On an interface; a routing domain is not left out.
        let [a, _] = all(&|| tcp(C, 1, P, 80));
        let mut psk = conn;
        psk.psk_ifname = name("tst1");
        assert_eq!(kill_(&psk), Ok(1));
        assert_eq!(ids(), [other, a]);
        assert_eq!(kill_(&psk), Ok(0));
        psk = conn;
        psk.psk_rdomain = 1;
        assert_eq!(kill_(&psk), Ok(0));

        // Of a label (`docs/OPENBSD_BUGS.md` 904), which the rule of the one there has not.
        let mut wire = PfRuleWire::zeroed();
        wire.label = name("web");
        let web = testpf::rule_of(wire, |_| {});
        let labelled = plain(f.kif(1), &web, PF_IN, tcp(C, 1, P, 80));
        for (label, n) in [("we", 0), ("webs", 0), ("web", 1), ("web", 0)] {
            psk = conn;
            psk.psk_label = name(label);
            assert_eq!(kill_(&psk), Ok(n), "{label}");
            assert_eq!(ids().contains(&labelled), label != "web");
        }
        assert_eq!(ids(), [other, a]);
        // One bound to no interface is on none that is named.
        let any = plain(PFI_ALL.get().unwrap(), &r, PF_IN, tcp(C, 1, P, 80));
        for (ifname, n) in [("all", 0), ("tst0", 1), ("tst0", 0)] {
            psk = conn;
            psk.psk_ifname = name(ifname);
            assert_eq!(kill_(&psk), Ok(n), "{ifname}");
        }
        assert_eq!(ids(), [other, any]);
        assert_eq!(kill_(&conn), Ok(1));

        // One that translates between the families is of the key of either, once.
        let v6 = [1, 2].map(|n| pf6([0xfd00, 0, 0, 0, 0, 0, 0, n]));
        let mut of6 = conn;
        of6.psk_af = AF_INET6;
        (of6.psk_src, of6.psk_dst) = (host(v6[0], 7), host(v6[1], 80));
        for psk in [&of6, &conn] {
            let wire = key(TCP, 0, [(v6[0], 7), (v6[1], 80)], AF_INET6);
            add(f.kif(0), &r, PF_IN, [wire, tcp(C, 1, P, 80)], &[]);
            assert_eq!(kill_(psk), Ok(1));
        }

        // The protocol's low byte.
        let icmp = |ends| key(IPPROTO_ICMP as u8, 0, ends, AF_INET);
        plain(f.kif(0), &r, PF_IN, icmp([(pf4(C), 1), (pf4(P), 80)]));
        psk = conn;
        psk.psk_proto = 0x100 + IPPROTO_ICMP;
        assert_eq!(kill_(&psk), Ok(1));

        // Every port operator but `=` is a walk, which finds even a key whose hash is not its own.
        plain(f.kif(0), &r, PF_IN, testpf::key(1, 1, 2, 2, 0x1234));
        psk = conn;
        (psk.psk_src, psk.psk_dst) = (host(PfAddr::zeroed(), 1), host(PfAddr::zeroed(), 2));
        for a in [&mut psk.psk_src, &mut psk.psk_dst] {
            a.addr.v.set_mask(&PfAddr::zeroed());
            a.port[0] = u16::from_be(a.port[0]);
        }
        assert_eq!(kill_(&psk), Ok(0));
        psk.psk_dst.port_op = PF_OP_GE;
        psk.psk_dst.port[0] = 2;
        assert_eq!(kill_(&psk), Ok(1));
        assert_eq!(ids(), [other]);
        teststate::end_all();
    }

    /// One that another ends has its mark before it leaves its keys: it is not ours to end, nor to
    /// wait for.
    #[test]
    fn a_state_that_is_going_is_not_killed_twice() {
        let f = setup();
        plain(f.kif(0), &testpf::rule(), PF_IN, tcp(C, 1, P, 80));
        let st = teststate::listed().pop().unwrap();
        assert!(st.mtx_enter().set_unlinked());
        let mut psk = kill();
        (psk.psk_af, psk.psk_proto, psk.psk_killed) = (AF_INET, 6, 77);
        (psk.psk_src, psk.psk_dst) = (host(pf4(C), 1), host(pf4(P), 80));
        assert_eq!(run(DIOCKILLSTATES, &mut psk), Ok(()));
        assert_eq!(psk.psk_killed, 0);
        {
            let mut pf = pf_lock();
            let mut w = pf.state_write();
            TREE_ID.remove(&mut *w, &st);
            drop(pf_detach_state(&mut w, &st));
        }
        drop(st);
        teststate::end_all();
    }

    /// `docs/OPENBSD_BUGS.md` 902: the C's `PF_ACPY` of such a family is a panic.
    #[test]
    fn a_connection_of_no_family_is_refused() {
        let f = setup();
        let r = testpf::rule();
        let id = plain(f.kif(0), &r, PF_IN, tcp(C, 1, P, 80));
        let mut psk = kill();
        (psk.psk_proto, psk.psk_killed) = (6, 77);
        (psk.psk_src, psk.psk_dst) = (host(pf4(C), 1), host(pf4(P), 80));
        for af in (1..=u8::MAX).filter(|af| ![AF_INET, AF_INET6].contains(af)) {
            psk.psk_af = af;
            assert_eq!(run(DIOCKILLSTATES, &mut psk), Err(Errno::EAFNOSUPPORT));
        }
        assert_eq!((psk.psk_killed, ids()), (77, std::vec![id]));
        // No family at all is a walk.
        psk.psk_af = 0;
        assert_eq!(run(DIOCKILLSTATES, &mut psk), Ok(()));
        assert_eq!(psk.psk_killed, 1);
        teststate::end_all();
    }

    /// `pfctl -k host [-k host]`, `-k label` and `-i`: each part leaves out what it does not say.
    #[test]
    fn the_states_that_match_are_killed() {
        let f = setup();
        let mut wire = PfRuleWire::zeroed();
        wire.label = name("web");
        let (web, plain_rule) = (testpf::rule_of(wire, |_| {}), testpf::rule());
        let v6 = |n| pf6([0xfd00, 0, 0, 0, 0, 0, 0, n]);
        let there = || {
            [
                plain(f.kif(0), &web, PF_IN, tcp(C, 1, P, 80)),
                // One that goes out has its ends the other way round.
                plain(f.kif(1), &plain_rule, PF_OUT, tcp(P, 443, C, 2)),
                plain(
                    f.kif(0),
                    &plain_rule,
                    PF_IN,
                    key(UDP, 0, [(pf4(L), 5), (pf4(P), 53)], AF_INET),
                ),
                plain(
                    f.kif(0),
                    &web,
                    PF_IN,
                    key(TCP, 0, [(v6(1), 1), (v6(2), 80)], AF_INET6),
                ),
                plain(
                    f.kif(0),
                    &web,
                    PF_IN,
                    key(TCP, 3, [(pf4(C), 1), (pf4(P), 80)], AF_INET),
                ),
            ]
        };
        let net = |a: [u8; 4], mask: [u8; 4], neg| {
            let mut w = host(pf4(a), 0);
            w.addr.v.set_mask(&pf4(mask));
            w.neg = neg;
            w
        };
        let port = |op, a: u16, b: u16| {
            let mut w = zeroed::<PfRuleAddrWire>();
            (w.port_op, w.port) = (op, [a.to_be(), b.to_be()]);
            w
        };
        type Set<'a> = &'a dyn Fn(&mut PfiocStateKill);
        let cases: [(Set<'_>, &[usize]); 22] = [
            (&|_| (), &[0, 1, 2, 3]),
            (&|k| k.psk_rdomain = 3, &[4]),
            (&|k| k.psk_rdomain = 4, &[]),
            (&|k| k.psk_af = AF_INET, &[0, 1, 2]),
            (&|k| k.psk_af = AF_INET6, &[3]),
            (&|k| k.psk_af = 77, &[]),
            (&|k| k.psk_proto = i32::from(UDP), &[2]),
            (&|k| k.psk_proto = 256 + i32::from(UDP), &[]),
            (&|k| k.psk_src = host(pf4(C), 0), &[0, 1]),
            (&|k| k.psk_dst = host(pf4(C), 0), &[]),
            (&|k| k.psk_dst = host(pf4(P), 0), &[0, 1, 2]),
            (&|k| k.psk_src = host(v6(1), 0), &[3]),
            (
                &|k| k.psk_src = net([10, 9, 9, 9], [255, 0, 0, 0], 0),
                &[0, 1],
            ),
            // Not that network: IPv6 is not either.
            (
                &|k| k.psk_src = net([10, 0, 0, 0], [255, 0, 0, 0], 1),
                &[2, 3],
            ),
            (&|k| k.psk_dst = port(PF_OP_EQ, 443, 0), &[1]),
            (&|k| k.psk_dst = port(PF_OP_RRG, 53, 80), &[0, 2, 3]),
            (&|k| k.psk_src = port(PF_OP_NE, 1, 0), &[1, 2]),
            (&|k| k.psk_label = name("web"), &[0, 3]),
            (&|k| k.psk_label = name("we"), &[]),
            (&|k| k.psk_ifname = name("tst1"), &[1]),
            (&|k| k.psk_ifname = name("all"), &[]),
            (&|k| (k.psk_label, k.psk_af) = (name("web"), AF_INET), &[0]),
        ];
        for (n, (set, want)) in cases.into_iter().enumerate() {
            let all = there();
            let mut psk = kill();
            psk.psk_killed = 77;
            set(&mut psk);
            assert_eq!(run(DIOCKILLSTATES, &mut psk), Ok(()), "{n}");
            assert_eq!(psk.psk_killed as usize, want.len(), "{n}");
            let left = ids();
            let gone: Vec<usize> = (0..5).filter(|&i| !left.contains(&all[i])).collect();
            assert_eq!(gone, want, "{n}");
            teststate::end_all();
        }
    }

    fn look(af: SaFamily, proto: u8, s: (PfAddr, u16), d: (PfAddr, u16), dir: u8) -> PfiocNatlook {
        let mut pnl = zeroed::<PfiocNatlook>();
        (pnl.af, pnl.proto, pnl.direction) = (af, proto, dir);
        (pnl.saddr, pnl.sport) = (s.0, s.1.to_be());
        (pnl.daddr, pnl.dport) = (d.0, d.1.to_be());
        pnl
    }

    #[test]
    fn a_proxy_learns_who_its_client_was_after() {
        let f = setup();
        let r = testpf::rule();
        let keys = || [tcp(C, 1000, P, 80), tcp(C, 1000, L, 8080)];
        add(f.kif(0), &r, PF_IN, keys(), &[]);
        let ask = look(AF_INET, TCP, (pf4(C), 1000), (pf4(L), 8080), PF_OUT);
        let mut pnl = ask;
        pnl.rrdomain = 9;
        assert_eq!(run(DIOCNATLOOK, &mut pnl), Ok(()));
        assert_eq!((pnl.rsaddr, pnl.rdaddr), (pf4(C), pf4(P)));
        assert_eq!([pnl.rsport, pnl.rdport], [1000u16, 80].map(u16::to_be));
        assert_eq!(pnl.rrdomain, 0);
        // What was asked stays.
        assert_eq!((pnl.saddr, pnl.daddr), (ask.saddr, ask.daddr));

        // From the wire's side, whose key has the ends the other way round.
        let mut pnl = look(AF_INET, TCP, (pf4(P), 80), (pf4(C), 1000), PF_IN);
        assert_eq!(run(DIOCNATLOOK, &mut pnl), Ok(()));
        assert_eq!((pnl.rsaddr, pnl.rdaddr), (pf4(L), pf4(C)));
        assert_eq!([pnl.rsport, pnl.rdport], [8080u16, 1000].map(u16::to_be));

        type Set<'a> = &'a dyn Fn(&mut PfiocNatlook);
        let v6 = pf6([0xfd00, 0, 0, 0, 0, 0, 0, 1]);
        let cases: [(Set<'_>, Errno); 13] = [
            (&|p| (p.af, p.proto) = (0, 0), Errno::EAFNOSUPPORT),
            (&|p| p.af = 25, Errno::EAFNOSUPPORT),
            (&|p| p.proto = 0, Errno::EINVAL),
            (&|p| p.saddr = PfAddr::zeroed(), Errno::EINVAL),
            (&|p| p.daddr = PfAddr::zeroed(), Errno::EINVAL),
            (&|p| p.sport = 0, Errno::EINVAL),
            (&|p| p.dport = 0, Errno::EINVAL),
            (&|p| p.rdomain = RT_TABLEID_MAX as u16 + 1, Errno::EINVAL),
            (&|p| p.rdomain = 1, Errno::ENOENT),
            (&|p| p.sport ^= 1, Errno::ENOENT),
            (&|p| p.direction = PF_IN, Errno::ENOENT),
            // A protocol with no ports needs none.
            (
                &|p| (p.proto, p.sport, p.dport) = (IPPROTO_ICMP as u8, 0, 0),
                Errno::ENOENT,
            ),
            (
                &|p| (p.af, p.saddr, p.daddr) = (AF_INET6, v6, v6),
                Errno::ENOENT,
            ),
        ];
        for (n, (set, want)) in cases.iter().enumerate() {
            let mut pnl = ask;
            set(&mut pnl);
            let before = pnl;
            assert_eq!(run(DIOCNATLOOK, &mut pnl), Err(*want), "{n}");
            assert_eq!(bytes_of(from_ref(&pnl)), bytes_of(from_ref(&before)), "{n}");
        }

        // Another client, by way of another interface, is the same from this side: nobody can say
        // which of two it is (`docs/OPENBSD_BUGS.md` 901), nor of three.
        for (kif, port) in [(f.kif(1), 81), (PFI_ALL.get().unwrap(), 82)] {
            let keys = [tcp(C, 1000, P, port), tcp(C, 1000, L, 8080)];
            add(kif, &r, PF_IN, keys, &[]);
            let mut pnl = ask;
            assert_eq!(run(DIOCNATLOOK, &mut pnl), Err(Errno::E2BIG), "{port}");
            assert_eq!(bytes_of(from_ref(&pnl)), bytes_of(from_ref(&ask)));
            // From the wire's side each has a key of its own.
            let mut pnl = look(AF_INET, TCP, (pf4(P), port), (pf4(C), 1000), PF_IN);
            assert_eq!(run(DIOCNATLOOK, &mut pnl), Ok(()));
            assert_eq!(pnl.rsport, 8080u16.to_be());
        }
        teststate::end_all();
    }

    /// `docs/OPENBSD_BUGS.md` 900: the state table has its keys by the hash of a packet of theirs,
    /// and a connection is found whatever that is.
    #[test]
    fn a_connection_is_found_by_its_ends() {
        let f = setup();
        let r = testpf::rule();
        let mut rng = Rng(0x5a900);
        let mut hashes = 0;
        for n in 0..200 {
            let af = [AF_INET, AF_INET6][n % 2];
            let proto = [TCP, UDP, IPPROTO_ICMP as u8][n % 3];
            let mut end = || {
                let words = [0; 8].map(|_| rng.next() as u16 | 1);
                let addr = match af {
                    AF_INET6 => pf6(words),
                    _ => pf4((u32::from(words[0]) << 16 | u32::from(words[1])).to_be_bytes()),
                };
                (addr, words[7])
            };
            let (a, b) = (end(), end());
            let k = key(proto, 0, [a, b], af);
            hashes += u32::from(k.hash != 0);
            plain(f.kif(0), &r, PF_OUT, k);
            let mut pnl = look(af, proto, a, b, PF_OUT);
            assert_eq!(run(DIOCNATLOOK, &mut pnl), Ok(()), "{n}");
            assert_eq!((pnl.rsaddr, pnl.rdaddr), (a.0, b.0));
            // The other way round it is no connection of pf's.
            let mut pnl = look(af, proto, b, a, PF_OUT);
            assert_eq!(run(DIOCNATLOOK, &mut pnl), Err(Errno::ENOENT));

            // One that goes out has who began it as its second end.
            let mut psk = kill();
            (psk.psk_af, psk.psk_proto) = (af, i32::from(proto));
            (psk.psk_src, psk.psk_dst) = (host(b.0, b.1), host(a.0, a.1));
            assert_eq!(run(DIOCKILLSTATES, &mut psk), Ok(()));
            assert_eq!((psk.psk_killed, ids().len()), (1, 0), "{n}");
            teststate::end_all();
        }
        assert!(hashes > 190);
    }

    /// `pfctl -S` and `-L`: a state is what its image was.
    #[test]
    fn a_state_is_loaded_from_its_image() {
        let f = setup();
        let r = testpf::rule();
        add(
            f.kif(1),
            &r,
            PF_IN,
            [tcp(C, 1000, P, 80), tcp(C, 1000, L, 8080)],
            &[],
        );
        const ONE: usize = size_of::<PfsyncState>();
        let get = || {
            let mut ps = PfiocStates {
                ps_len: 2 * ONE,
                ps_buf: USER,
            };
            run(DIOCGETSTATES, &mut ps).unwrap();
            assert_eq!(ps.ps_len, ONE);
            at::<PfsyncState>(0)
        };
        let mut image = PfiocState { state: get() };
        image.state.creatorid = 7;
        assert_eq!(state_add(&image), Err(Errno::EEXIST));
        teststate::end_all();

        assert_eq!(state_add(&image), Ok(()));
        let mut back = get();
        // Its rule is the default one, since the main ruleset has none of that number, and its
        // time is counted from now.
        let state = &image.state;
        assert_eq!([back.rule, state.rule], [u32::MAX, 0]);
        (back.rule, back.expire, back.creation) = (state.rule, state.expire, state.creation);
        assert_eq!(bytes_of(from_ref(&back)), bytes_of(from_ref(state)));
        teststate::end_all();

        type Set<'a> = &'a dyn Fn(&mut PfsyncState);
        let keys = |s: &mut PfsyncState, af: [SaFamily; 2]| {
            let mut keys = s.key;
            (keys[0].af, keys[1].af) = (af[0], af[1]);
            s.key = keys;
        };
        // What pfsync(4) refuses of a peer (`docs/OPENBSD_BUGS.md` 903), and no creator.
        let cases: [Set<'_>; 12] = [
            &|s| s.timeout = PFTM_MAX as u8,
            &|s| s.timeout = PFTM_UNLINKED as u8,
            &|s| s.creatorid = 0,
            &|s| s.src.state = PF_TCPS_PROXY_DST + 1,
            &|s| s.dst.state = u8::MAX,
            &|s| s.direction = PF_OUT + 1,
            &|s| s.af = 0,
            &|s| s.af = 77,
            &|s| keys(s, [AF_INET, 77]),
            &|s| keys(s, [77, AF_INET]),
            &|s| keys(s, [0, AF_INET]),
            &|s| keys(s, [AF_INET6, 0]),
        ];
        for (n, set) in cases.iter().enumerate() {
            let mut bad = image;
            set(&mut bad.state);
            assert_eq!(state_add(&bad), Err(Errno::EINVAL), "{n}");
        }
        teststate::none();

        // The last of each that is good; keys of no family are of the state's.
        let good: [Set<'_>; 4] = [
            &|s| (s.src.state, s.dst.state) = (PF_TCPS_PROXY_DST, PF_TCPS_PROXY_DST),
            &|s| s.direction = PF_OUT,
            &|s| s.timeout = PFTM_MAX as u8 - 1,
            &|s| keys(s, [0, 0]),
        ];
        for (n, set) in good.iter().enumerate() {
            let mut ok = image;
            set(&mut ok.state);
            assert_eq!(state_add(&ok), Ok(()), "{n}");
            teststate::end_all();
        }
        // The end of a proxied connection sends its peer a reset.
        assert_eq!(testrules::sent().len(), 1);
    }

    /// The node of `src`, translated to `to`, for `rule`.
    fn node(
        rule: &PfRuleRef,
        af: SaFamily,
        src: PfAddr,
        to: PfAddr,
        kif: &PfiKifRef,
    ) -> PfSrcNodeRef {
        let mut sn = None;
        let mut w = pf_lock();
        let sn_ = &mut sn;
        assert!(pf_insert_src_node(
            &mut w,
            sn_,
            rule,
            PF_SN_NAT,
            af,
            &src,
            Some(&to),
            Some(kif)
        ));
        sn.unwrap()
    }

    #[test]
    fn the_source_nodes_are_read() {
        const ONE: usize = size_of::<PfSrcNodeWire>();
        let f = setup();
        let mut wire = PfRuleWire::zeroed();
        (wire.max_src_conn_rate.limit, wire.max_src_conn_rate.seconds) = (300, 86_400);
        let r = testpf::rule_of(wire, |_| {});
        r.nr.set(42);
        let nodes = [1, 2, 3].map(|n| {
            node(
                &r,
                AF_INET,
                pf4([10, 0, 0, n]),
                pf4([192, 0, 2, n]),
                f.kif(0),
            )
        });
        let get = |psn_len, psn_buf| {
            let mut psn = PfiocSrcNodes { psn_len, psn_buf };
            run(DIOCGETSRCNODES, &mut psn).map(|()| psn.psn_len)
        };
        assert_eq!(get(0, 0), Ok(3 * ONE));
        for (room, n) in [(ONE - 1, 0), (ONE, 1), (3 * ONE - 1, 2), (usize::MAX, 3)] {
            put(&[0x5au8; 4 * ONE]);
            assert_eq!(get(room, USER), Ok(n * ONE), "{room}");
            let past = user_bytes(USER + n * ONE, ONE).unwrap();
            assert_eq!(past, [0x5a; ONE]);
        }
        for at in [0, USER_END - ONE + 1, USER_END - 2 * ONE, usize::MAX - ONE] {
            assert_eq!(get(3 * ONE, at), Err(Errno::EFAULT), "{at:#x}");
        }
        assert_eq!(get(0, 0), Ok(3 * ONE));

        // The first, member by member. Half of the day of its rate has gone by: the C's 32 bits
        // do not hold the product (`docs/OPENBSD_BUGS.md` 499).
        let now = getuptime() as i32;
        let (rate, sn) = (&nodes[0].conn_rate, &nodes[0]);
        (
            rate.count.set(100_000),
            rate.last.set((now - 43_200) as u32),
        );
        sn.bytes[1].set(u64::MAX);
        sn.packets[0].set(5);
        sn.conn.store(6, Ordering::Relaxed);
        for (expire, want) in [(now + 1000, 900..=1000), (now - 1000, 0..=0), (0, 0..=0)] {
            sn.run.get(&*pf_lock()).expire.set(expire);
            assert_eq!(get(ONE, USER), Ok(ONE));
            assert!(want.contains(&at::<PfSrcNodeWire>(0).expire));
        }
        let got = at::<PfSrcNodeWire>(0);
        assert!((49_000..=50_000).contains(&got.conn_rate.count));
        assert!((0..100).contains(&got.creation));
        let want = PfSrcNodeWire {
            addr: pf4([10, 0, 0, 1]),
            raddr: pf4([192, 0, 2, 1]),
            rule: 42,
            bytes: [0, u64::MAX],
            packets: [5, 0],
            conn: 6,
            conn_rate: PfThreshold {
                limit: 300_000,
                seconds: 86_400,
                count: got.conn_rate.count,
                last: rate.last.get(),
            },
            creation: got.creation,
            af: AF_INET,
            type_: PF_SN_NAT as u8,
            ..zeroed()
        };
        // Its links and its interface are not userland's to read.
        assert_eq!(bytes_of(from_ref(&got)), bytes_of(from_ref(&want)));
        drop(nodes);
        run(DIOCCLRSRCNODES, &mut 0u64).unwrap();
        assert_eq!(get(0, 0), Ok(0));
    }

    #[test]
    fn the_source_nodes_go_and_their_states_stay() {
        let f = setup();
        let r = testpf::rule();
        let v6 = |n| pf6([0xfd00, 0, 0, 0, 0, 0, 0, n]);
        let there = |port| {
            let [a, b] = [1, 2].map(|n| {
                node(
                    &r,
                    AF_INET,
                    pf4([10, 0, 0, n]),
                    pf4([192, 0, 2, n]),
                    f.kif(0),
                )
            });
            let c = node(&r, AF_INET6, v6(1), v6(9), f.kif(0));
            // Of no state, and not yet over: a purge leaves it.
            c.run.get(&*pf_lock()).expire.set(i32::MAX);
            let k = tcp(C, port, P, 80);
            add(f.kif(0), &r, PF_IN, [k.clone(), k], &[&a, &b]);
            [a, b, c]
        };
        let left = || {
            let w = pf_lock();
            let nodes = TREE_SRC_TRACKING.iter(&*w);
            nodes
                .map(|sn| (sn.addr, sn.run.get(&*w).states.get()))
                .collect::<Vec<_>>()
        };
        let one = |n| pf4([10, 0, 0, n]);
        let kill_ = |src, dst, af| {
            let mut psnk = zeroed::<PfiocSrcNodeKill>();
            (psnk.psnk_src, psnk.psnk_dst, psnk.psnk_af) = (src, dst, af);
            psnk.psnk_killed = 77;
            assert_eq!(run(DIOCKILLSRCNODES, &mut psnk), Ok(()));
            psnk.psnk_killed
        };
        let any = zeroed::<PfRuleAddrWire>();

        drop(there(1));
        assert_eq!(left(), [(one(1), 1), (one(2), 1), (v6(1), 0)]);
        assert_eq!(kill_(host(pf4([10, 0, 0, 3]), 0), any, AF_INET), 0);
        assert_eq!(
            kill_(host(one(1), 0), host(pf4([192, 0, 2, 2]), 0), AF_INET),
            0
        );
        assert_eq!(
            kill_(host(one(1), 0), host(pf4([192, 0, 2, 1]), 0), AF_INET),
            1
        );
        assert_eq!(left(), [(one(2), 1), (v6(1), 0)]);
        // Not that one: every other, of the family alone (`docs/OPENBSD_BUGS.md` 907).
        let mut not = host(one(2), 0);
        not.neg = 1;
        for (af, n) in [(AF_INET, 0), (77, 0), (AF_INET6, 1)] {
            assert_eq!(kill_(not, any, af), n, "{af}");
        }
        assert_eq!(left(), [(one(2), 1)]);
        // The state is there, and counts itself in one.
        let st = &teststate::listed()[0];
        assert!(is_linked(st));
        assert_eq!(st.src_nodes().count(), 1);

        // `pfctl -K 0.0.0.0/0` leaves the IPv6 nodes; no family is either.
        drop(there(2));
        assert_eq!(kill_(any, any, AF_INET), 2);
        assert_eq!(left(), [(v6(1), 0)]);
        assert_eq!(kill_(any, any, 0), 1);
        assert_eq!(left(), []);
        drop(there(3));
        assert_eq!(run(DIOCCLRSRCNODES, &mut 0u64), Ok(()));
        assert_eq!(left(), []);
        let states = teststate::listed();
        assert!(
            states
                .iter()
                .all(|st| is_linked(st) && st.src_nodes().count() == 0)
        );
        assert_eq!(states.len(), 3);
        drop(states);
        assert_eq!(kill_(any, any, 0), 0);
        teststate::end_all();
    }

    /// A queue `qname` under `parent` on the first interface, in the open transaction.
    fn queue(qname: &str, parent: &str) -> PfiocQueue {
        let mut pq = zeroed::<PfiocQueue>();
        pq.ticket = main_ticket(&pf_lock());
        pq.queue.qname = name(qname);
        pq.queue.parent = name(parent);
        pq.queue.ifname = name("tst0");
        pq.queue.linkshare.m2.absolute = 1_000_000;
        pq
    }

    fn commit() {
        pf_commit_queues(&mut pf_lock()).unwrap();
    }

    #[test]
    fn a_queue_is_added_to_the_open_transaction() {
        let _f = setup();
        type Set<'a> = &'a dyn Fn(&mut PfiocQueue);
        let long = |b: &mut [u8]| b.fill(b'q');
        let cases: [(Set<'_>, Errno); 5] = [
            (
                &|q| (long(&mut q.queue.qname), q.ticket = 0).0,
                Errno::ENAMETOOLONG,
            ),
            (&|q| long(&mut q.queue.parent), Errno::ENAMETOOLONG),
            (&|q| long(&mut q.queue.ifname), Errno::ENAMETOOLONG),
            (
                &|q| (q.ticket += 1, q.queue.parent = name("nobody")).0,
                Errno::EBUSY,
            ),
            (&|q| q.queue.parent = name("nobody"), Errno::ESRCH),
        ];
        for (n, (set, want)) in cases.iter().enumerate() {
            let mut pq = queue("rootq", "");
            set(&mut pq);
            assert_eq!(run(DIOCADDQUEUE, &mut pq), Err(*want), "{n}");
        }
        assert!(PF_QUEUES_INACTIVE.is_empty(&*pf_lock()));

        // None in force until the commit; then in their order, for its ticket alone.
        let mut pq = queue("rootq", "");
        pq.queue.flags = PFQS_ROOTCLASS;
        assert_eq!(run(DIOCADDQUEUE, &mut pq), Ok(()));
        let mut pq = queue("std", "rootq");
        pq.queue.flags = PFQS_DEFAULT;
        assert_eq!(run(DIOCADDQUEUE, &mut pq), Ok(()));
        let queues = || {
            let mut pq = zeroed::<PfiocQueue>();
            pq.nr = 77;
            assert_eq!(run(DIOCGETQUEUES, &mut pq), Ok(()));
            (pq.ticket, pq.nr)
        };
        assert_eq!(queues(), (100, 0));
        commit();
        assert_eq!(queues(), (100, 2));
        let get = |ticket, nr| {
            let mut pq = zeroed::<PfiocQueue>();
            (pq.ticket, pq.nr) = (ticket, nr);
            run(DIOCGETQUEUE, &mut pq).map(|()| pq.queue)
        };
        for (ticket, nr) in [(99, 0), (100, 2), (100, u32::MAX)] {
            assert_eq!(get(ticket, nr).err(), Some(Errno::EBUSY));
        }
        let [root, std_] = [0, 1].map(|nr| get(100, nr).unwrap());
        assert_eq!((root.qname, std_.qname), (name("rootq"), name("std")));
        assert_eq!((root.parent_qid, std_.parent_qid), (0, root.qid));
        assert_ne!(root.qid, std_.qid);

        // An interface has one root queue (`docs/OPENBSD_BUGS.md` 523).
        let out = PF_QUEUE_PL.nout();
        let mut one = queue("one", "");
        one.queue.flags = PFQS_ROOTCLASS;
        assert_eq!(run(DIOCADDQUEUE, &mut one), Ok(()));
        let mut two = queue("two", "");
        two.queue.flags = PFQS_ROOTCLASS;
        assert_eq!(run(DIOCADDQUEUE, &mut two), Err(Errno::EINVAL));
        assert_eq!(PF_QUEUE_PL.nout(), out + 1);
        pf_free_queues(&mut pf_lock(), &PF_QUEUES_INACTIVE);

        // `docs/OPENBSD_BUGS.md` 906: a name has its number for ever.
        commit();
        assert_ne!(pf_qname2qid(&name("std"), false), 0);
        assert_eq!(queues(), (100, 0));
    }

    /// `docs/OPENBSD_BUGS.md` 905.
    #[test]
    fn a_queue_reads_back_without_the_kernel_s_pointers() {
        let _f = setup();
        let mut pq = queue("rootq", "");
        pq.queue.flags = PFQS_FLOWQUEUE | PFQS_DEFAULT;
        pq.queue.flowqueue.flows = 64;
        // Nor the caller's own, nor numbers of its making.
        (pq.queue.entries, pq.queue.kif) = ([0xdead_beef; 2], 0xdead_beef);
        (pq.queue.qid, pq.queue.parent_qid) = (9999, 0);
        assert_eq!(run(DIOCADDQUEUE, &mut pq), Ok(()));
        commit();
        let mut got = zeroed::<PfiocQueue>();
        got.ticket = 100;
        (got.queue.entries, got.queue.kif) = ([1; 2], 1);
        assert_eq!(run(DIOCGETQUEUE, &mut got), Ok(()));
        let qid = u32::from(pf_qname2qid(&name("rootq"), false));
        let want = PfQueuespecWire {
            entries: [0; 2],
            kif: 0,
            qid,
            ..pq.queue
        };
        assert_eq!(bytes_of(from_ref(&got.queue)), bytes_of(from_ref(&want)));

        let mut st = zeroed::<PfiocQstats>();
        (st.ticket, st.buf, st.nbytes) = (100, USER, 4096);
        (st.queue.entries, st.queue.kif) = ([1; 2], 1);
        assert_eq!(run(DIOCGETQSTATS, &mut st), Ok(()));
        assert_eq!(bytes_of(from_ref(&st.queue)), bytes_of(from_ref(&want)));
        commit();
    }

    #[test]
    fn a_queue_s_statistics_are_its_class_s_or_its_flows() {
        let f = setup();
        const HFSC: usize = size_of::<HfscClassStats>();
        const FLOWS: usize = size_of::<FqcodelStats>();
        let mut root = queue("rootq", "");
        root.queue.flags = PFQS_ROOTCLASS;
        let mut leaf = queue("std", "rootq");
        leaf.queue.flags = PFQS_DEFAULT;
        let mut flows = queue("flows", "");
        flows.queue.ifname = name("tst1");
        flows.queue.flags = PFQS_FLOWQUEUE | PFQS_DEFAULT;
        flows.queue.flowqueue.flows = 64;
        for pq in [&mut root, &mut leaf, &mut flows] {
            assert_eq!(run(DIOCADDQUEUE, pq), Ok(()));
        }
        commit();
        let stats = |ticket, nr, buf, nbytes| {
            let mut pq = zeroed::<PfiocQstats>();
            (pq.ticket, pq.nr, pq.buf, pq.nbytes) = (ticket, nr, buf, nbytes);
            run(DIOCGETQSTATS, &mut pq).map(|()| pq.nbytes as usize)
        };
        for (nr, size) in [(0, HFSC), (1, HFSC), (2, FLOWS)] {
            let room = size as i32;
            put(&[0x5au8; 1024]);
            assert_eq!(stats(100, nr, USER, room), Ok(size));
            assert_eq!(stats(100, nr, USER, 1 << 20), Ok(size));
            assert_eq!(user_bytes(USER + size, 8).unwrap(), [0x5a; 8]);
            for (ticket, buf, nbytes, want) in [
                (99, USER, room, Errno::EBUSY),
                (100, USER, room - 1, Errno::EINVAL),
                (100, USER_END - size + 1, room, Errno::EFAULT),
                (100, 0, room, Errno::EFAULT),
            ] {
                assert_eq!(stats(ticket, nr, buf, nbytes), Err(want), "{nr}");
            }
        }
        assert_eq!(stats(100, 3, USER, 4096), Err(Errno::EBUSY));
        // The class's own.
        let qid = u32::from(pf_qname2qid(&name("std"), false));
        stats(100, 1, USER, 4096).unwrap();
        assert_eq!(at::<HfscClassStats>(0).class_handle, qid);
        // Of an interface that is not there.
        let ifp = f.kif(1).pfik_ifp.get_mut(&mut *pf_lock()).take();
        assert_eq!(stats(100, 2, USER, 4096), Err(Errno::EBADF));
        *f.kif(1).pfik_ifp.get_mut(&mut *pf_lock()) = ifp;
        commit();
    }

    /// The argument of a table command on `tbl`, `size` elements at [`USER`].
    fn table_io(cmd: u64, tbl: PfrTable, size: usize) -> PfiocTable {
        let mut io = zeroed::<PfiocTable>();
        io.pfrio_table = tbl;
        io.pfrio_buffer = USER;
        let (_, esize) = TABLES.iter().find(|t| t.0 == cmd).unwrap();
        (io.pfrio_esize, io.pfrio_size) = (*esize as i32, size as i32);
        io
    }

    /// `size, size2, nadd, ndel, nchange` of a table command that went well.
    fn table_run(cmd: u64, io: &mut PfiocTable) -> [i32; 5] {
        assert_eq!(run(cmd, io), Ok(()), "{cmd:#x}");
        let counts = [io.pfrio_nadd, io.pfrio_ndel, io.pfrio_nchange];
        [
            io.pfrio_size,
            io.pfrio_size2,
            counts[0],
            counts[1],
            counts[2],
        ]
    }

    #[test]
    fn a_table_command_knows_the_size_of_its_elements() {
        let _f = setup();
        for (cmd, size) in TABLES {
            for esize in [size as i32 + 8, size as i32 - 1, -1, i32::MIN] {
                let mut io = table_io(cmd, table("t", "", 0), 3);
                io.pfrio_esize = esize;
                // First of all.
                (io.pfrio_flags, io.pfrio_buffer) = (-1, 0);
                let before = io;
                assert_eq!(run(cmd, &mut io), Err(Errno::ENODEV), "{cmd:#x}");
                assert_eq!(bytes_of(from_ref(&io)), bytes_of(from_ref(&before)));
            }
            // The right one gets to the command, which refuses such flags; one takes them all,
            // and has no such table.
            let mut io = table_io(cmd, table("t", "", 0), 0);
            io.pfrio_flags = !PFR_FLAG_USERIOCTL;
            let want = if cmd == DIOCRGETASTATS {
                Errno::ESRCH
            } else {
                Errno::EINVAL
            };
            assert_eq!(run(cmd, &mut io), Err(want), "{cmd:#x}");
        }
    }

    /// What `pfctl -t` does, with the counts where each command has them.
    #[test]
    fn the_table_commands_count_where_the_c_s_macros_say() {
        let _f = setup();
        let none = zeroed::<PfrTable>();
        let t = table("t", "", 0);
        put(&[
            table("t", "", PFR_TFLAG_PERSIST),
            table("u", "", PFR_TFLAG_PERSIST),
        ]);
        let run_ = |cmd, tbl, size, flags| {
            let mut io = table_io(cmd, tbl, size);
            io.pfrio_flags = flags;
            table_run(cmd, &mut io)
        };
        assert_eq!(run_(DIOCRADDTABLES, none, 2, 0), [2, 0, 2, 0, 0]);
        assert_eq!(run_(DIOCRADDTABLES, none, 2, 0), [2, 0, 0, 0, 0]);
        // How many there are, and all of them when there is room.
        assert_eq!(run_(DIOCRGETTABLES, none, 1, 0), [2, 0, 0, 0, 0]);
        assert_eq!(run_(DIOCRGETTABLES, none, 5, 0), [2, 0, 0, 0, 0]);
        assert_eq!(at::<PfrTable>(1).pfrt_name, name("u"));
        assert_eq!(run_(DIOCRGETTSTATS, none, 5, 0), [2, 0, 0, 0, 0]);
        assert_eq!(at::<PfrTstats>(1).pfrts_t.pfrt_name, name("u"));

        let hosts = [1, 2, 3].map(|n| addr4([10, 0, 0, n], 32, false));
        put(&hosts);
        assert_eq!(run_(DIOCRADDADDRS, t, 3, 0), [3, 0, 3, 0, 0]);
        assert_eq!(run_(DIOCRTSTADDRS, t, 3, 0), [3, 0, 3, 0, 0]);
        put(&hosts[2..]);
        assert_eq!(run_(DIOCRDELADDRS, t, 1, 0), [1, 0, 0, 1, 0]);
        put(&hosts);
        assert_eq!(run_(DIOCRTSTADDRS, t, 3, 0), [3, 0, 2, 0, 0]);
        // Those and no others: one more, one less, one the other way round.
        let mut set = [hosts[0], hosts[2]];
        set[0].pfra_not = 1;
        put(&set);
        assert_eq!(run_(DIOCRSETADDRS, t, 2, 0), [2, 0, 1, 1, 1]);
        // With its answers, for which there is no room: the room they need, and nothing done.
        put(&hosts[..1]);
        let mut io = table_io(DIOCRSETADDRS, t, 1);
        (io.pfrio_size2, io.pfrio_flags) = (1, PFR_FLAG_FEEDBACK);
        (io.pfrio_nadd, io.pfrio_ndel, io.pfrio_nchange) = (7, 8, 9);
        assert_eq!(table_run(DIOCRSETADDRS, &mut io), [1, 2, 7, 8, 9]);

        assert_eq!(run_(DIOCRGETADDRS, t, 1, 0), [2, 0, 0, 0, 0]);
        assert_eq!(run_(DIOCRGETADDRS, t, 9, 0), [2, 0, 0, 0, 0]);
        assert_eq!(at::<PfrAddr>(1).pfra_u, pf4([10, 0, 0, 3]));
        assert_eq!(run_(DIOCRGETASTATS, t, 9, 0), [2, 0, 0, 0, 0]);
        assert_eq!(at::<PfrAstats>(1).pfras_a.pfra_u, pf4([10, 0, 0, 3]));
        put(&hosts);
        assert_eq!(run_(DIOCRCLRASTATS, t, 3, 0), [3, 0, 2, 0, 0]);
        assert_eq!(run_(DIOCRCLRADDRS, t, 0, 0), [0, 0, 0, 2, 0]);

        put(&[t, table("u", "", 0), table("v", "", 0)]);
        assert_eq!(run_(DIOCRCLRTSTATS, none, 3, 0), [3, 0, 2, 0, 0]);
        // `pfrio_setflag` is the second size, `pfrio_clrflag` the first count.
        let mut io = table_io(DIOCRSETTFLAGS, none, 2);
        (io.pfrio_size2, io.pfrio_nadd) = (PFR_TFLAG_CONST as i32, 0);
        let set = table_run(DIOCRSETTFLAGS, &mut io);
        assert_eq!(set, [2, PFR_TFLAG_CONST as i32, 0, 0, 2]);
        let mut io = table_io(DIOCRSETTFLAGS, none, 1);
        (io.pfrio_size2, io.pfrio_nadd) = (0, PFR_TFLAG_PERSIST as i32);
        let set = table_run(DIOCRSETTFLAGS, &mut io);
        assert_eq!(set, [1, 0, PFR_TFLAG_PERSIST as i32, 1, 0]);

        // A transaction's: `pfrio_naddr` is the second size.
        let ticket = under_net(|w, _| pfr_ina_begin(w, &none, 0))
            .unwrap()
            .0
            .unwrap();
        put(&hosts);
        let mut io = table_io(DIOCRINADEFINE, table("w", "", 0), 3);
        (io.pfrio_flags, io.pfrio_ticket) = (PFR_FLAG_ADDRSTOO, ticket + 1);
        assert_eq!(run(DIOCRINADEFINE, &mut io), Err(Errno::EBUSY));
        io.pfrio_ticket = ticket;
        assert_eq!(table_run(DIOCRINADEFINE, &mut io), [3, 3, 1, 0, 0]);
        under_net(|w, _| pfr_ina_rollback(w, &none, ticket, 0)).unwrap();

        put(&[t, table("u", "", 0)]);
        assert_eq!(run_(DIOCRDELTABLES, none, 2, 0), [2, 0, 0, 1, 0]);
        put(&[table("t", "", PFR_TFLAG_PERSIST)]);
        assert_eq!(run_(DIOCRADDTABLES, none, 1, 0), [1, 0, 1, 0, 0]);
        assert_eq!(run_(DIOCRCLRTABLES, none, 0, 0), [0, 0, 0, 1, 0]);
    }

    /// A user address that is none stops each command that reads or writes one, with its counts
    /// the caller's still.
    #[test]
    fn a_table_command_of_a_bad_address_is_efault() {
        let _f = setup();
        testtable::add_tables(&[table("t", "", PFR_TFLAG_PERSIST)]);
        testtable::add_addrs(&table("t", "", 0), &[addr4(C, 32, false)]).unwrap();
        for (cmd, esize) in TABLES.into_iter().filter(|t| t.1 != 0) {
            if cmd == DIOCRINADEFINE {
                continue;
            }
            for at in [0, USER_END - esize + 1, usize::MAX - esize] {
                let of = match cmd {
                    DIOCRGETTABLES | DIOCRGETTSTATS => "",
                    _ => "t",
                };
                let mut io = table_io(cmd, table(of, "", 0), 1);
                io.pfrio_buffer = at;
                let before = io;
                assert_eq!(run(cmd, &mut io), Err(Errno::EFAULT), "{cmd:#x} {at:#x}");
                assert_eq!(bytes_of(from_ref(&io)), bytes_of(from_ref(&before)));
            }
        }
        let mut io = table_io(DIOCRCLRTABLES, zeroed(), 0);
        assert_eq!(table_run(DIOCRCLRTABLES, &mut io), [0, 0, 0, 1, 0]);
    }

    /// Three elements of which the process has two: each command stops at the third, `EFAULT`,
    /// with nothing changed. A test, which answers as it goes, has answered for the two.
    #[test]
    fn an_array_that_ends_too_soon_changes_nothing() {
        let _f = setup();
        let t = table("t", "", 0);
        let kept = PFR_TFLAG_PERSIST | PFR_TFLAG_COUNTERS;
        testtable::add_tables(&[table("t", "", kept), table("u", "", PFR_TFLAG_PERSIST)]);
        let hosts = [1, 2, 3].map(|n| addr4([10, 0, 0, n], 32, false));
        testtable::add_addrs(&t, &hosts).unwrap();
        let there = |tbl| {
            testtable::lookup(&tbl)
                .unwrap()
                .pfrkt_cnt
                .load(Ordering::Relaxed)
        };
        let ask = |cmd, tbl, esize: usize, flags| {
            let mut io = table_io(cmd, tbl, 3);
            io.pfrio_buffer = USER_END - 2 * esize - 1;
            (io.pfrio_flags, io.pfrio_ticket) = (flags, 1);
            let before = io;
            assert_eq!(run(cmd, &mut io), Err(Errno::EFAULT), "{cmd:#x}");
            assert_eq!(bytes_of(from_ref(&io)), bytes_of(from_ref(&before)));
        };
        const ADDR: usize = size_of::<PfrAddr>();
        let two = UserPtr::<PfrAddr>::new(USER_END - 2 * ADDR - 1);
        for flags in [0, PFR_FLAG_FEEDBACK] {
            for cmd in [DIOCRDELADDRS, DIOCRSETADDRS, DIOCRCLRASTATS] {
                two.copyout_slice(&hosts[..2]).unwrap();
                ask(cmd, t, ADDR, flags);
                assert_eq!(there(t), 3, "{cmd:#x}");
            }
        }
        two.copyout_slice(&hosts[1..]).unwrap();
        ask(DIOCRTSTADDRS, t, ADDR, 0);
        let mut got = [hosts[0]; 2];
        two.copyin_slice(&mut got).unwrap();
        let fb = got.map(|a| (a.pfra_u.addr8[3], a.pfra_fback));
        assert_eq!(fb, [(2, PFR_FB_MATCH), (3, PFR_FB_MATCH)]);

        let none = zeroed::<PfrTable>();
        const TABLE: usize = size_of::<PfrTable>();
        let names = UserPtr::<PfrTable>::new(USER_END - 2 * TABLE - 1);
        names.copyout_slice(&[t, table("u", "", 0)]).unwrap();
        for cmd in [DIOCRDELTABLES, DIOCRCLRTSTATS, DIOCRSETTFLAGS] {
            ask(cmd, none, TABLE, 0);
            assert!(testtable::lookup(&table("u", "", 0)).is_some());
        }
        // An answer that has no place clears nothing either.
        ask(DIOCRGETADDRS, t, ADDR, 0);
        let kt = testtable::lookup(&t).unwrap();
        let ad = pf4([10, 0, 0, 1]);
        pfr_update_stats(&kt, &[(&ad, AF_INET)], false, 64, PF_PASS, false);
        let packets = || {
            put(&[0u8; 3 * size_of::<PfrAstats>()]);
            assert_eq!(
                table_run(DIOCRGETASTATS, &mut table_io(DIOCRGETASTATS, t, 3))[0],
                3
            );
            at::<PfrAstats>(0).pfras_packets[0][PFR_OP_PASS]
        };
        assert_eq!(packets(), 1);
        ask(DIOCRGETASTATS, t, size_of::<PfrAstats>(), PFR_FLAG_CLSTATS);
        assert_eq!(packets(), 1);
        let mut io = table_io(DIOCRGETASTATS, t, 3);
        io.pfrio_flags = PFR_FLAG_CLSTATS;
        assert_eq!(table_run(DIOCRGETASTATS, &mut io)[0], 3);
        assert_eq!(at::<PfrAstats>(0).pfras_packets[0][PFR_OP_PASS], 1);
        assert_eq!(packets(), 0);
        drop(kt);
        assert_eq!(
            table_run(DIOCRCLRTABLES, &mut table_io(DIOCRCLRTABLES, none, 0))[3],
            2
        );
    }

    /// A table with more addresses than the first room for an answer: listed whole, replaced with
    /// every deleted address told, and the memory given back; without it, `ENOMEM` and nothing
    /// changed.
    #[test]
    fn a_long_table_is_listed_and_replaced_whole() {
        let _f = setup();
        const N: usize = first_room::<PfrAddr>() + 40;
        let t = table("t", "", 0);
        testtable::add_tables(&[table("t", "", PFR_TFLAG_PERSIST)]);
        let hosts: Vec<_> = (0..N)
            .map(|n| addr4([10, 9, (n >> 8) as u8, n as u8], 32, false))
            .collect();
        testtable::add_addrs(&t, &hosts).unwrap();
        let pages = crate::testutil::pages_out();
        let there = || {
            testtable::lookup(&t)
                .unwrap()
                .pfrkt_cnt
                .load(Ordering::Relaxed)
        };
        let get = |cmd| {
            let mut io = table_io(cmd, t, N + 7);
            run(cmd, &mut io).map(|()| io.pfrio_size as usize)
        };
        for skip in [0, 1] {
            crate::testutil::fail_pages(skip, 1);
            assert_eq!(get(DIOCRGETADDRS), Err(Errno::ENOMEM), "{skip}");
            crate::testutil::fail_pages(skip, 1);
            assert_eq!(get(DIOCRGETASTATS), Err(Errno::ENOMEM), "{skip}");
        }
        assert_eq!(get(DIOCRGETADDRS), Ok(N));
        assert!((0..N).all(|i| at::<PfrAddr>(i).pfra_u == hosts[i].pfra_u));

        // One of them stays, one is new, and the others are told after the two.
        let set = [hosts[5], addr4([10, 8, 0, 1], 32, false)];
        let replace = |size2: usize| {
            put(&set);
            let mut io = table_io(DIOCRSETADDRS, t, 2);
            (io.pfrio_size2, io.pfrio_flags) = (size2 as i32, PFR_FLAG_FEEDBACK);
            run(DIOCRSETADDRS, &mut io).map(|()| io)
        };
        for skip in [0, 1] {
            crate::testutil::fail_pages(skip, 1);
            assert_eq!(replace(N + 1).err(), Some(Errno::ENOMEM), "{skip}");
            assert_eq!(there(), N as i32);
        }
        // Room for one less: how many it takes, and nothing done.
        assert_eq!(replace(N).map(|io| io.pfrio_size2), Ok(N as i32 + 1));
        assert_eq!(there(), N as i32);
        put(&[0x5au8; (N + 2) * size_of::<PfrAddr>()]);
        let told = |io: PfiocTable| (io.pfrio_nadd, io.pfrio_ndel, io.pfrio_size2);
        let all = (1, N as i32 - 1, N as i32 + 1);
        assert_eq!(replace(N + 1).map(told), Ok(all));
        assert_eq!(there(), 2);
        let fb = |i| at::<PfrAddr>(i).pfra_fback;
        assert_eq!([fb(0), fb(1)], [PFR_FB_NONE, PFR_FB_ADDED]);
        assert!((2..=N).all(|i| fb(i) == PFR_FB_DELETED));
        let mut gone: Vec<_> = (2..=N).map(|i| at::<PfrAddr>(i).pfra_u.addr8).collect();
        gone.sort_unstable();
        let mut want = hosts.clone();
        want.remove(5);
        assert!(gone.into_iter().eq(want.iter().map(|a| a.pfra_u.addr8)));
        assert_eq!(fb(N + 1), 0x5a, "past the last");
        assert_eq!(crate::testutil::pages_out(), pages);
        assert_eq!(
            table_run(DIOCRCLRTABLES, &mut table_io(DIOCRCLRTABLES, zeroed(), 0))[3],
            1
        );
    }

    /// Without the memory for its array no command changes anything.
    #[test]
    fn a_command_without_memory_for_its_array_is_enomem() {
        let _f = setup();
        testtable::add_tables(&[table("t", "", PFR_TFLAG_PERSIST)]);
        testtable::add_addrs(&table("t", "", 0), &[addr4(C, 32, false)]).unwrap();
        for (cmd, _) in TABLES.into_iter().filter(|t| t.1 != 0) {
            if [DIOCRADDTABLES, DIOCRADDADDRS].contains(&cmd) {
                continue;
            }
            put(&[0u8; 1024]);
            for size in [1, i32::MAX as usize] {
                crate::testutil::fail_pages(0, 1);
                let mut io = table_io(cmd, table("t", "", 0), size);
                let before = io;
                assert_eq!(run(cmd, &mut io), Err(Errno::ENOMEM), "{cmd:#x}");
                assert_eq!(bytes_of(from_ref(&io)), bytes_of(from_ref(&before)));
            }
            crate::testutil::fail_pages(0, 0);
        }
        let mut io = table_io(DIOCRCLRTABLES, zeroed(), 0);
        assert_eq!(table_run(DIOCRCLRTABLES, &mut io), [0, 0, 0, 1, 0]);
    }

    fn ifaces(ifname: &str, size: i32) -> PfiocIface {
        let mut io = zeroed::<PfiocIface>();
        (io.pfiio_name, io.pfiio_buffer) = (name(ifname), USER);
        (io.pfiio_esize, io.pfiio_size) = (size_of::<PfiKifWire>() as i32, size);
        io
    }

    #[test]
    fn the_interfaces_are_listed_as_far_as_there_is_room() {
        const ONE: usize = size_of::<PfiKifWire>();
        let _f = setup();
        let get = |mut io: PfiocIface| run(DIOCIGETIFACES, &mut io).map(|()| io.pfiio_size);
        let mut bad = ifaces("tst0", -1);
        bad.pfiio_esize -= 1;
        assert_eq!(get(bad), Err(Errno::ENODEV));
        bad.pfiio_name.fill(b'x');
        assert_eq!(get(bad), Err(Errno::ENAMETOOLONG));
        assert_eq!(get(ifaces("tst0", -1)), Err(Errno::EINVAL));
        for size in [1, 2, i32::MAX] {
            assert_eq!(get(ifaces("tst0", size)), Ok(1));
        }
        assert_eq!(at::<PfiKifWire>(0).pfik_name, name("tst0"));
        assert_eq!(get(ifaces("tst9", 5)), Ok(0));

        // All of them, in their order: at least `all` and the two here.
        let all = get(ifaces("", i32::MAX)).unwrap();
        assert!(all >= 3);
        let names: Vec<_> = (0..all as usize)
            .map(|i| at::<PfiKifWire>(i).pfik_name)
            .collect();
        assert!(names.is_sorted() && names.contains(&name("tst1")) && names.contains(&name("all")));
        for size in 0..=all {
            put(&std::vec![0x5au8; (all as usize + 1) * ONE]);
            assert_eq!(get(ifaces("", size)), Ok(size));
            let past = user_bytes(USER + size as usize * ONE, ONE).unwrap();
            assert_eq!(past, [0x5a; ONE]);
        }
        for buffer in [0, USER_END - ONE + 1, usize::MAX - ONE] {
            let mut io = ifaces("", all);
            io.pfiio_buffer = buffer;
            assert_eq!(run(DIOCIGETIFACES, &mut io), Err(Errno::EFAULT));
            assert_eq!(io.pfiio_size, all);
        }
    }

    /// `set skip on`.
    #[test]
    fn an_interface_s_flags_wait_for_the_commit() {
        let f = setup();
        let flags = |i: usize| {
            let kif = f.kif(i);
            (
                kif.pfik_flags.get(),
                kif.run.get(&*pf_lock()).pfik_flags_new.get(),
            )
        };
        let set = |cmd, ifname| {
            let mut io = ifaces(ifname, 0);
            io.pfiio_flags = PFI_IFLAG_SKIP;
            run(cmd, &mut io)
        };
        for cmd in [DIOCSETIFFLAG, DIOCCLRIFFLAG] {
            let mut io = ifaces("", 0);
            io.pfiio_name.fill(b'x');
            assert_eq!(run(cmd, &mut io), Err(Errno::ENAMETOOLONG));
        }
        assert_eq!(set(DIOCSETIFFLAG, "0tst"), Err(Errno::EINVAL));
        assert_eq!(set(DIOCCLRIFFLAG, "tst9"), Err(Errno::ESRCH));
        assert_eq!(set(DIOCSETIFFLAG, "tst0"), Ok(()));
        assert_eq!((flags(0), flags(1)), ((0, PFI_IFLAG_SKIP), (0, 0)));
        assert_eq!(set(DIOCCLRIFFLAG, "tst0"), Ok(()));
        assert_eq!(flags(0), (0, 0));
        // One that is not there yet is made for it, and goes with it.
        let n = PFI_KIF_PL.nout();
        assert_eq!(set(DIOCSETIFFLAG, "tst9"), Ok(()));
        assert_eq!(PFI_KIF_PL.nout(), n + 1);
        assert_eq!(set(DIOCCLRIFFLAG, "tst9"), Ok(()));
        assert_eq!(PFI_KIF_PL.nout(), n);
    }

    #[test]
    fn the_fingerprints_are_loaded_read_and_flushed() {
        let _f = setup();
        let get = |n| {
            let mut io = zeroed::<PfOsfpIoctl>();
            io.fp_getnum = n;
            run(DIOCOSFPGET, &mut io).map(|()| (io.fp_os.fp_class_nm, io.fp_wsize))
        };
        let mut io = zeroed::<PfOsfpIoctl>();
        io.fp_os.fp_class_nm.fill(b'x');
        assert_eq!(run(DIOCOSFPADD, &mut io), Err(Errno::ENAMETOOLONG));
        for (class, wsize) in [("OpenBSD", 16384), ("Linux", 5840)] {
            (io.fp_os.fp_class_nm, io.fp_wsize) = (name(class), wsize);
            assert_eq!(run(DIOCOSFPADD, &mut io), Ok(()));
        }
        assert_eq!(get(1), Ok((name("Linux"), 5840)));
        assert_eq!(get(2), Err(Errno::EBUSY));
        assert_eq!(run(DIOCOSFPFLUSH, &mut 0u32), Ok(()));
        assert_eq!(get(0), Err(Errno::EBUSY));
    }

    /// Any bytes at all, of any of these commands or as a state's image: an answer, never a
    /// panic, and nowhere in what a caller may read afterwards the address of a rule, an
    /// interface, a node, a state, a key or a list's head.
    #[test]
    fn no_argument_makes_the_kernel_panic() {
        let f = setup();
        let r = testpf::rule();
        let cmds = [
            DIOCCLRSTATES,
            DIOCKILLSTATES,
            DIOCGETSTATE,
            DIOCGETSTATES,
            DIOCNATLOOK,
            DIOCGETSRCNODES,
            DIOCCLRSRCNODES,
            DIOCKILLSRCNODES,
            DIOCADDSTATELIM,
            DIOCGETSTATELIM,
            DIOCGETNSTATELIM,
            DIOCADDSOURCELIM,
            DIOCGETSOURCELIM,
            DIOCGETNSOURCELIM,
            DIOCGETSOURCE,
            DIOCGETNSOURCE,
            DIOCCLRSOURCE,
            DIOCADDQUEUE,
            DIOCGETQUEUES,
            DIOCGETQUEUE,
            DIOCGETQSTATS,
            DIOCOSFPADD,
            DIOCOSFPGET,
            DIOCIGETIFACES,
            DIOCSETIFFLAG,
            DIOCCLRIFFLAG,
        ];
        let half = PF_STATUS.states_halfopen.load(Ordering::Relaxed);
        // The pages of the objects there are, by which an address of any part of them is known.
        fn page<T: ?Sized>(p: &T) -> u64 {
            (core::ptr::from_ref(p).addr() >> 14) as u64
        }
        let fixed = [
            page(&*r),
            page(&**f.kif(0)),
            page(&**f.kif(1)),
            page(f.ifs[0].0),
            page(f.ifs[1].0),
            page(&PF_QUEUES_ACTIVE),
            page(&PF_QUEUES_INACTIVE),
            page(&TREE_SRC_TRACKING),
            page(&TREE_ID),
            page(&PFI_IFS),
        ];
        let mut ours = Vec::new();
        let leaks = |ours: &[u64], bytes: &[u8]| {
            let words = bytes.chunks_exact(8);
            let mut pages = words.map(|w| u64::from_ne_bytes(w.try_into().unwrap()) >> 14);
            pages.any(|p| p != 0 && (fixed.contains(&p) || ours.contains(&p)))
        };
        assert!(leaks(
            &ours,
            &(core::ptr::from_ref(&*r).addr() + 8).to_ne_bytes()
        ));
        let mut rng = Rng(5);
        let (mut ok, mut answers, mut loaded) = (0, Vec::new(), [0; 2]);
        for step in 0..20_000 {
            if step % 50 == 0 {
                teststate::end_all();
                let sn = node(&r, AF_INET, pf4(C), pf4(P), f.kif(0));
                for (i, port) in [(0, 1), (1, 2)] {
                    let k = tcp(C, port, P, 80);
                    add(f.kif(i), &r, PF_IN, [k.clone(), k], &[&sn]);
                }
                ours = Vec::from([page(&*sn)]);
                for st in teststate::listed() {
                    let key = st.key[PF_SK_WIRE].get().unwrap();
                    ours.extend([page(&*st), page(&**key)]);
                }
            }
            if rng.below(8) == 0 {
                // A state's image with a few bytes of it anything, as `DIOCADDSTATE` has it.
                let Some(st) = teststate::listed().into_iter().find(|st| is_linked(st)) else {
                    continue;
                };
                let mut ps = zeroed::<PfiocState>();
                pf_state_export(&mut ps.state, &st);
                (ps.state.id, ps.state.creatorid) = (rng.next(), 1 + rng.below(3) as u32);
                let mut keys = ps.state.key;
                keys[0].port = [rng.next() as u16, 80];
                keys[1] = keys[0];
                ps.state.key = keys;
                for _ in 0..rng.below(24) {
                    let at = rng.below(size_of::<PfsyncState>());
                    bytes_of_mut(from_mut(&mut ps.state))[at] = rng.next() as u8;
                }
                // The end of one a proxy has yet to finish sends a reset, which is another's test.
                if ps.state.src.state == PF_TCPS_PROXY_DST {
                    ps.state.src.state = PF_TCPS_PROXY_SRC;
                }
                let r = state_add(&ps);
                loaded[usize::from(r.is_ok())] += 1;
                assert!(r.is_err() || pf_state_image_ok(&ps.state));
                continue;
            }
            let mut io = zeroed::<PfiocTable>();
            // Mostly nothing, small numbers, the memory there is, and anything.
            for word in bytes_of_mut(from_mut(&mut io)).chunks_exact_mut(8) {
                let v = match rng.below(16) {
                    0..=9 => 0,
                    10 | 11 => rng.below(8) as u64,
                    12 => 100,
                    13 => rng.next() & 0xff_0000_00ff,
                    14 => (USER + rng.below(0x100) * 8) as u64,
                    _ => rng.next(),
                };
                word.copy_from_slice(&v.to_ne_bytes());
            }
            let n = rng.below(cmds.len() + TABLES.len());
            let cmd = match cmds.get(n) {
                Some(&cmd) => cmd,
                None => {
                    let (cmd, esize) = TABLES[n - cmds.len()];
                    if rng.below(8) != 0 {
                        io.pfrio_esize = esize as i32;
                        io.pfrio_flags &= !PFR_FLAG_USERIOCTL;
                    }
                    if rng.below(2) == 0 {
                        io.pfrio_table = table(["", "t", "u"][rng.below(3)], "", 0);
                    }
                    cmd
                }
            };
            let r = run(cmd, &mut io);
            ok += u32::from(r.is_ok());
            let read = user_bytes(USER, 0x4000).unwrap();
            assert!(
                !leaks(&ours, bytes_of(from_ref(&io))) && !leaks(&ours, &read),
                "{cmd:#x}"
            );
            let answer = std::format!("{cmd:#x} {r:?}");
            if !answers.contains(&answer) {
                answers.push(answer);
            }
        }
        let all: String = answers.join("\n");
        assert!(ok > 2000 && answers.len() > 60, "{ok}\n{all}");
        assert!(loaded.iter().all(|&n| n > 100), "{loaded:?}");

        teststate::end_all();
        run(DIOCCLRSRCNODES, &mut 0u64).unwrap();
        run(DIOCOSFPFLUSH, &mut 0u64).unwrap();
        let mut io = table_io(DIOCRCLRTABLES, zeroed(), 0);
        io.pfrio_flags = PFR_FLAG_ALLRSETS;
        run(DIOCRCLRTABLES, &mut io).unwrap();
        assert_eq!(PF_STATUS.states_halfopen.load(Ordering::Relaxed), half);
        under_net(|w, net| {
            pf_statelim_rollback(w, net);
            pf_sourcelim_rollback(w, net);
            pf_free_queues(w, &PF_QUEUES_INACTIVE);
        });
        testpf::end_flags(&["tst0", "tst1"]);
    }
}
/* </TESTS> */
