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
//! - Kept as the C, each marked where it is: `DIOCNATLOOK` and `DIOCKILLSTATES` of one
//!   connection look for a key with no hash and so find almost none (900); `DIOCNATLOOK`
//!   answers for the first of two states (901); `DIOCADDSTATE` checks less than pfsync(4) does
//!   (903); `psk_killed` keeps the caller's number when nothing was killed (904); a queue's id
//!   is never given back (906); `DIOCKILLSRCNODES` takes nodes of either family (907).
//!
//! ## Redesign
//! - Each arm of `pfioctl` is a function of its argument. The three forms of `DIOCKILLSTATES`
//!   are three functions, and what a state must be to be killed is a predicate.
//! - The states of one key are killed one at a time, each found from the front of the key's
//!   list: a removal walks that list to find the state's item in the C too.
//! - The next state or node of a walk that removes is found, and held, before the removal; the
//!   C's `_SAFE` walks keep a pointer to it.
//! - `DIOCGETSRCNODES` builds a node's image from its fields; the C copies the node and clears
//!   its pointers.
//! - A queue is made whole, once its ids and its interface are known, with the locks held, as a
//!   rule is (`net::pf::ioctl_rule`). The C makes it before it takes them, for a pool that may
//!   sleep; this one has no limit either, so neither fails for want of memory.
//! - The sixteen table commands share their checks and their locks, which the C repeats.

use hal::mem::malloc::{M_WAITOK, MArray};
use hal::mem::pool::{PR_LIMITFAIL, PR_WAITOK, PoolArc};
use hal::sync::netlock::NETLOCK;
use hal::sync::rwlock::RW_INTR;
use hal::user::{UserPtr, zeroed};
use sysdefs::base::errno::Errno;
use sysdefs::base::types::SaFamily;
use sysdefs::net::fq_codel::FqcodelStats;
use sysdefs::net::hfsc::HfscClassStats;
use sysdefs::net::pfvar::*;
use sysdefs::net::socket::{AF_INET, AF_INET6, RT_TABLEID_MAX};
use sysdefs::netinet::in_::{IPPROTO_TCP, IPPROTO_UDP};

use crate::assert::kpanic;
use crate::net::fq_codel::fqcodel_pf_qstats;
use crate::net::hfsc::hfsc_pf_qstats;
#[cfg(feature = "pfsync")]
use crate::net::if_pfsync::pfsync_clear_states;
use crate::net::pf::export::pf_state_export;
#[cfg(any(feature = "pfsync", test))]
use crate::net::pf::export::{PFSYNC_SI_IOCTL, pf_state_import};
use crate::net::pf::ioctl_limit::{main_ruleset, main_ticket};
use crate::net::pf::ioctl_queue::pf_queue_insert;
use crate::net::pf::pf_if::{pfi_clear_flags, pfi_get_ifaces, pfi_kif_get, pfi_set_flags};
use crate::net::pf::pf_ioctl::{named, under_net};
use crate::net::pf::pf_table::pf_azero;
use crate::net::pf::pf_table_ioctl::{
    PfrBuf, pfr_add_addrs, pfr_add_tables, pfr_clr_addrs, pfr_clr_astats, pfr_clr_tables,
    pfr_clr_tstats, pfr_del_addrs, pfr_del_tables, pfr_get_addrs, pfr_get_astats, pfr_get_tables,
    pfr_get_tstats, pfr_ina_define, pfr_set_addrs, pfr_set_tflags, pfr_tst_addrs,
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

/// `pf_states_clr` (`DIOCCLRSTATES`): every state goes, or every one on the interface
/// `psk_ifname`. `EINTR` when a signal comes while it waits for the state list.
pub(super) fn states_clear(psk: &mut PfiocStateKill) -> Result<(), Errno> {
    let ifname = named(&psk.psk_ifname)?;
    named(&psk.psk_label)?;

    let _net = NETLOCK.write();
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
            #[cfg(feature = "pfsync")]
            st.or_state_flags(&w, PFSTATE_NOSYNC);
            pf_remove_state(&mut w, &held(&st));
            killed += 1;
        }
    }
    drop(links);
    psk.psk_killed = killed;
    #[cfg(feature = "pfsync")]
    pfsync_clear_states(PF_STATUS.hostid.get(), ifname);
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

/// `DIOCADDSTATE`: a state made of its image, as `pfctl -L` loads them. `EINVAL` for a timeout
/// there is not.
#[cfg(any(feature = "pfsync", test))]
pub(super) fn state_add(ps: &PfiocState) -> Result<(), Errno> {
    if usize::from(ps.state.timeout) >= PFTM_MAX {
        return Err(Errno::EINVAL);
    }
    // Kept as the C (docs/OPENBSD_BUGS.md 903): pfsync(4) also refuses, of a peer, a TCP state
    // past PF_TCPS_PROXY_DST at either end and a direction past PF_OUT.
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
        // Kept as the C (docs/OPENBSD_BUGS.md 900), which never sets it: it is `pf_pkt_hash` of
        // the rest in the state table, so this finds a key only where that is 0.
        hash: 0,
        ..PfStateKeyCmp::default()
    };
    for (to, (addr, _)) in key.addr.iter_mut().zip(ends) {
        pf_addrcpy(to, addr, af);
    }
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
        // Without one `psk_killed` stays the caller's (docs/OPENBSD_BUGS.md 904).
        if let Some(st) = st {
            pf_remove_state(&mut w, &st);
            psk.psk_killed = 1;
        }
    });
}

/// `DIOCKILLSTATES` of one connection: the states of the key its two ends make, in either
/// direction. The label is not looked at, and `psk_killed` stays the caller's when none goes
/// (docs/OPENBSD_BUGS.md 904).
fn kill_connection(psk: &mut PfiocStateKill) -> Result<(), Errno> {
    if !matches!(psk.psk_af, AF_INET | AF_INET6) {
        return Err(Errno::EAFNOSUPPORT);
    }
    let ifname = cstr(&psk.psk_ifname);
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
            while let Some(st) = first_of_key(&w, &sk, dir, ifname) {
                pf_remove_state(&mut w, &st);
                killed += 1;
            }
        }
    });
    if killed != 0 {
        psk.psk_killed = killed;
    }
    Ok(())
}

/// The first state of the key `sk` that [`kill_connection`] takes in the direction `dir`: on
/// the interface `ifname`, which a state bound to none is not, or on any when that is empty.
fn first_of_key(w: &StWrite<'_>, sk: &PfStateKeyRef, dir: u8, ifname: &[u8]) -> Option<PfStateRef> {
    let floating = |st: &PfState| {
        let all = PFI_ALL.get();
        all.is_some_and(|all| PoolArc::ptr_eq(all, &st.kif))
    };
    let mut states = sk.sk_states.get(&**w).iter().map(|si| &*si.si_st);
    let st = states.find(|st| {
        is_seen_by(st, sk, dir) && (ifname.is_empty() || !floating(st) && is_on(st, ifname))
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
    let label = cstr(&psk.psk_label);
    (psk.psk_af == 0 || sk.af == psk.psk_af)
        && (psk.psk_proto == 0 || psk.psk_proto == i32::from(sk.proto))
        && psk.psk_rdomain == sk.rdomain
        && end(&psk.psk_src, src)
        && end(&psk.psk_dst, dst)
        && (label.is_empty() || label == cstr(&st.rule.wire.label))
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
    // Kept as the C (docs/OPENBSD_BUGS.md 901): `more` leaves out the first, so of two states
    // the first answers.
    if more > 1 {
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
        bytes: sn.bytes.each_ref().map(|n| n.get()),
        packets: sn.packets.each_ref().map(|n| n.get()),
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
    under_net(|w, _| {
        let nodes = TREE_SRC_TRACKING.iter(&**w);
        if psn.psn_len == 0 {
            psn.psn_len = SIZE * nodes.count();
            return Ok(());
        }
        let to = UserPtr::<PfSrcNodeWire>::new(psn.psn_buf);
        let mut nr = 0;
        for sn in nodes.take(psn.psn_len / SIZE) {
            let image = src_node_image(w, getuptime(), sn);
            let at = to.checked_add(nr).ok_or(Errno::EFAULT)?;
            at.copyout(&image)?;
            nr += 1;
        }
        psn.psn_len = SIZE * nr;
        Ok(())
    })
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
/// of `psnk_dst` go, and no state counts in them any more. `psnk_af` is not looked at, as in the
/// C (docs/OPENBSD_BUGS.md 907).
pub(super) fn src_nodes_kill(psnk: &mut PfiocSrcNodeKill) {
    let killed = under_net(|pf, _| {
        let matches = |w: &PfWrite, sn: &PfSrcNode| {
            is_addr(&psnk.psnk_src, &sn.addr, sn.af)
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
    pq.queue = active_queue(&w, pq.ticket, pq.nr)?.wire;
    Ok(())
}

/// `DIOCGETQSTATS`: a queue with the statistics of its class, or of its flows when it is a root
/// queue of flows with no class.
pub(super) fn queue_stats(pq: &mut PfiocQstats) -> Result<(), Errno> {
    under_net(|w, _| {
        let q = active_queue(w, pq.ticket, pq.nr)?;
        pq.queue = q.wire;
        let ifp = q.kif.as_ref().and_then(|kif| *kif.pfik_ifp.get(&**w));
        let flags = q.wire.flags & (PFQS_FLOWQUEUE | PFQS_ROOTCLASS);
        pq.nbytes = if flags == PFQS_FLOWQUEUE && q.wire.parent_qid == 0 {
            let stats = fqcodel_pf_qstats(ifp, pq.nbytes)?;
            UserPtr::new(pq.buf).copyout(&stats)?;
            size_of::<FqcodelStats>()
        } else {
            let stats = hfsc_pf_qstats(ifp, q.wire.qid, pq.nbytes)?;
            UserPtr::new(pq.buf).copyout(&stats)?;
            size_of::<HfscClassStats>()
        } as i32;
        Ok(())
    })
}

/// `DIOCADDQUEUE`: a queue at the end of the transaction `ticket`. `EBUSY` when that is not the
/// open one or when there is no id for the queue's name, `ESRCH` for a parent nobody named.
pub(super) fn queue_add(pq: &PfiocQueue) -> Result<(), Errno> {
    named(&pq.queue.qname)?;
    named(&pq.queue.parent)?;
    let ifname = named(&pq.queue.ifname)?;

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
        let q = PF_QUEUE_PL.get_homed(PR_WAITOK | PR_LIMITFAIL, || {
            PfQueuespec::new(wire, Some(kif))
        });
        pf_queue_insert(w, q.ok_or(Errno::ENOMEM)?)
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
    let tables = || PfrBuf::<PfrTable>::User(UserPtr::new(at));
    let mut addrs = PfrBuf::<PfrAddr>::User(UserPtr::new(at));
    let tbl = &mut io.pfrio_table;

    // These two allocate before they take the locks.
    match cmd {
        DIOCRADDTABLES => {
            io.pfrio_nadd = pfr_add_tables(&tables(), size, flags)?;
            return Ok(());
        }
        DIOCRADDADDRS => {
            io.pfrio_nadd = pfr_add_addrs(tbl, &mut addrs, size, flags)?;
            return Ok(());
        }
        _ => {}
    }

    under_net(|w, _| {
        match cmd {
            DIOCRCLRTABLES => io.pfrio_ndel = pfr_clr_tables(w, tbl, flags)?,
            DIOCRDELTABLES => io.pfrio_ndel = pfr_del_tables(w, &tables(), size, flags)?,
            DIOCRGETTABLES => {
                io.pfrio_size = pfr_get_tables(w, tbl, &mut tables(), size, flags)?;
            }
            DIOCRGETTSTATS => {
                let mut stats = PfrBuf::User(UserPtr::new(at));
                io.pfrio_size = pfr_get_tstats(w, tbl, &mut stats, size, flags)?;
            }
            // `pfrio_nzero`.
            DIOCRCLRTSTATS => io.pfrio_nadd = pfr_clr_tstats(w, &tables(), size, flags)?,
            DIOCRSETTFLAGS => {
                // `pfrio_setflag` and `pfrio_clrflag`.
                let (set, clear) = (io.pfrio_size2 as u32, io.pfrio_nadd as u32);
                (io.pfrio_nchange, io.pfrio_ndel) =
                    pfr_set_tflags(w, &tables(), size, set, clear, flags)?;
            }
            DIOCRCLRADDRS => io.pfrio_ndel = pfr_clr_addrs(w, tbl, flags)?,
            DIOCRDELADDRS => io.pfrio_ndel = pfr_del_addrs(w, tbl, &mut addrs, size, flags)?,
            DIOCRSETADDRS => {
                let size2 = &mut io.pfrio_size2;
                let done = pfr_set_addrs(w, tbl, &mut addrs, size, size2, flags, 0)?;
                if let Some(n) = done {
                    (io.pfrio_nadd, io.pfrio_ndel, io.pfrio_nchange) = (n.nadd, n.ndel, n.nchange);
                }
            }
            DIOCRGETADDRS => {
                io.pfrio_size = pfr_get_addrs(w, tbl, UserPtr::new(at), size, flags)?;
            }
            DIOCRGETASTATS => {
                let mut stats = PfrBuf::User(UserPtr::new(at));
                io.pfrio_size = pfr_get_astats(w, tbl, &mut stats, size, flags)?;
            }
            // `pfrio_nzero`.
            DIOCRCLRASTATS => io.pfrio_nadd = pfr_clr_astats(w, tbl, &mut addrs, size, flags)?,
            // `pfrio_nmatch`.
            DIOCRTSTADDRS => io.pfrio_nadd = pfr_tst_addrs(w, tbl, &mut addrs, size, flags)?,
            DIOCRINADEFINE => {
                // `pfrio_naddr` is the second.
                (io.pfrio_nadd, io.pfrio_size2) =
                    pfr_ina_define(w, tbl, &addrs, size, io.pfrio_ticket, flags)?;
            }
            _ => return Err(Errno::ENODEV),
        }
        Ok(())
    })
}

/// `DIOCIGETIFACES`: the interfaces and groups that `pfiio_name` selects, as many as
/// `pfiio_size` allows, and how many.
pub(super) fn ifaces_get(io: &mut PfiocIface) -> Result<(), Errno> {
    let name = named(&io.pfiio_name)?;
    if usize::try_from(io.pfiio_esize) != Ok(size_of::<PfiKifWire>()) {
        return Err(Errno::ENODEV);
    }
    let room = usize::try_from(io.pfiio_size).map_err(|_| Errno::EINVAL)?;

    let (kifs, n) = {
        let _net = NETLOCK.read();
        let w = pf_lock();
        let n = PFI_IFS.iter(&*w).count().min(room);
        let mut kifs = MArray::new(M_PF, M_WAITOK, n, |_| zeroed()).ok_or(Errno::ENOMEM)?;
        let n = pfi_get_ifaces(&w, name, &mut kifs);
        (kifs, n)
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
