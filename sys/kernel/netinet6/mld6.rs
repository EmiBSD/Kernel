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

/*-
 * Copyright (c) 2009 Bruce Simpson.
 *
 * Redistribution and use in source and binary forms, with or without
 * modification, are permitted provided that the following conditions
 * are met:
 * 1. Redistributions of source code must retain the above copyright
 *    notice, this list of conditions and the following disclaimer.
 * 2. Redistributions in binary form must reproduce the above copyright
 *    notice, this list of conditions and the following disclaimer in the
 *    documentation and/or other materials provided with the distribution.
 * 3. The name of the author may not be used to endorse or promote
 *    products derived from this software without specific prior written
 *    permission.
 *
 * THIS SOFTWARE IS PROVIDED BY THE AUTHOR AND CONTRIBUTORS ``AS IS'' AND
 * ANY EXPRESS OR IMPLIED WARRANTIES, INCLUDING, BUT NOT LIMITED TO, THE
 * IMPLIED WARRANTIES OF MERCHANTABILITY AND FITNESS FOR A PARTICULAR PURPOSE
 * ARE DISCLAIMED.  IN NO EVENT SHALL THE AUTHOR OR CONTRIBUTORS BE LIABLE
 * FOR ANY DIRECT, INDIRECT, INCIDENTAL, SPECIAL, EXEMPLARY, OR CONSEQUENTIAL
 * DAMAGES (INCLUDING, BUT NOT LIMITED TO, PROCUREMENT OF SUBSTITUTE GOODS
 * OR SERVICES; LOSS OF USE, DATA, OR PROFITS; OR BUSINESS INTERRUPTION)
 * HOWEVER CAUSED AND ON ANY THEORY OF LIABILITY, WHETHER IN CONTRACT, STRICT
 * LIABILITY, OR TORT (INCLUDING NEGLIGENCE OR OTHERWISE) ARISING IN ANY WAY
 * OUT OF THE USE OF THIS SOFTWARE, EVEN IF ADVISED OF THE POSSIBILITY OF
 * SUCH DAMAGE.
 *
 */

/*
 * Copyright (C) 1998 WIDE Project.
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
 * 3. Neither the name of the project nor the names of its contributors
 *    may be used to endorse or promote products derived from this software
 *    without specific prior written permission.
 *
 * THIS SOFTWARE IS PROVIDED BY THE PROJECT AND CONTRIBUTORS ``AS IS'' AND
 * ANY EXPRESS OR IMPLIED WARRANTIES, INCLUDING, BUT NOT LIMITED TO, THE
 * IMPLIED WARRANTIES OF MERCHANTABILITY AND FITNESS FOR A PARTICULAR PURPOSE
 * ARE DISCLAIMED.  IN NO EVENT SHALL THE PROJECT OR CONTRIBUTORS BE LIABLE
 * FOR ANY DIRECT, INDIRECT, INCIDENTAL, SPECIAL, EXEMPLARY, OR CONSEQUENTIAL
 * DAMAGES (INCLUDING, BUT NOT LIMITED TO, PROCUREMENT OF SUBSTITUTE GOODS
 * OR SERVICES; LOSS OF USE, DATA, OR PROFITS; OR BUSINESS INTERRUPTION)
 * HOWEVER CAUSED AND ON ANY THEORY OF LIABILITY, WHETHER IN CONTRACT, STRICT
 * LIABILITY, OR TORT (INCLUDING NEGLIGENCE OR OTHERWISE) ARISING IN ANY WAY
 * OUT OF THE USE OF THIS SOFTWARE, EVEN IF ADVISED OF THE POSSIBILITY OF
 * SUCH DAMAGE.
 */

/*
 * Copyright (c) 1988 Stephen Deering.
 * Copyright (c) 1992, 1993
 *	The Regents of the University of California.  All rights reserved.
 *
 * This code is derived from software contributed to Berkeley by
 * Stephen Deering of Stanford University.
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
 *	@(#)igmp.c	8.1 (Berkeley) 7/19/93
 */
/* </LICENSES> */

/* <CODE> */
//! Multicast Listener Discovery, `netinet6/mld6.c`: the MLDv1 host side (joining and leaving
//! groups, answering queries, the fast timeout's reports). The message formats are
//! `sysdefs::netinet6::mld6` and `sysdefs::netinet::icmp6`'s `struct mld_hdr`.
//!
//! Upstream: sys/netinet6/mld6.h @ 3ce1f3f79392
//! Upstream: sys/netinet6/mld6.c @ 3ce1f3f79392
//! LZ: sys/netinet6/mld6.rs@3c62ede68802
//!
//! ## Deviations
//! - `MROUTING` (`ip6_mrouter_active`, loopback of reports to the routing daemon) is not
//!   configured.
//! - `mld6_input` clears and sets `mld_addr`'s embedded scope in a copy of the header, not in
//!   the packet (which it frees at the end anyway; LZ's).
//! - A Done names the group that is left (RFC 2710, section 4); the C puts the address it
//!   sends the Done to there, the all-routers group (docs/OPENBSD_BUGS.md, row 1090).
//!
//! ## Redesign
//! - `ip6_opts` (`static struct ip6_pktopts` pointing at `hbh_buf`, which `mld6_init`
//!   fills): LZ's `StaticCell<[u8; 8]>` written at init (one `unsafe`) and an `Ip6Pktopts`
//!   rebuilt per message -> [`MLD6_HBH`], the router-alert hop-by-hop header as a `const`
//!   image (`kernel::netinet::igmp`'s `ROUTER_ALERT` shape, N6.4a's R16: no allocation per
//!   report), which the output leg points at when MLD asks for the router alert.
//! - The lists of reports (`struct mld6_pktlist`, a `STAILQ` of `malloc(M_MRTABLE,
//!   M_NOWAIT)` entries; LZ: `Vec`s) -> an `MBox` chain of [`PktNode`]s built at its head and
//!   reversed before sending (`kernel::netinet::igmp`'s shape): an entry the allocator
//!   refuses skips its group, as the C's does.
//! - `mld6_input` takes the packet by value (`MbufBox`) and reads the header by copy
//!   (`m_copydata`, the C's `ip6_exthdr_get` plus LZ's copy), no `unsafe`; the packet is
//!   freed by its drop at the end.
//! - The IPv6 and MLD headers of a report are written into the two mbufs by `hal::mem::pod::put`
//!   (LZ: `mtod_ip6_store` and an unaligned write, one `unsafe`).
//!
//! **Lock and spl transitions** against the C: `mld6_input` takes `if_maddrlock` write once
//! per query or report; `mld6_fasttimo` the net lock shared once and `if_maddrlock` write
//! once per interface; the reports are sent once every interface's `if_maddrlock` is let go,
//! still under the shared net lock, as the C's (`mld6.c`'s `mld6_fasttimo`, which sends
//! before `NET_UNLOCK_SHARED()`). None above the C.

use core::mem::size_of;
use core::sync::atomic::{AtomicI32, Ordering};

use hal::mem::malloc::{M_NOWAIT, MBox};
use hal::mem::pod;
use hal::sync::netlock::{NETLOCK, NetHeld};
use hal::sync::rwlock::{Witness, WriteWitness};
use sysdefs::base::endian::{htons, ntohs};
use sysdefs::net::if_::IFF_LOOPBACK;
use sysdefs::net::mbuf::{M_DONTWAIT, M_ICMP_CSUM_OUT, M_LOOP, MT_DATA, MT_HEADER};
use sysdefs::netinet::icmp6::{
    Icmp6Hdr, Icmp6statCounters, MLD_LISTENER_DONE, MLD_LISTENER_QUERY, MLD_LISTENER_REPORT, MldHdr,
};
use sysdefs::netinet::in_::IPPROTO_ICMPV6;
use sysdefs::netinet::ip6::{
    IP6OPT_PADN, IP6OPT_ROUTER_ALERT, IP6OPT_RTALERT_LEN, IP6OPT_RTALERT_MLD, IPV6_VERSION, Ip6Hdr,
};
use sysdefs::netinet6::in6::{
    __IPV6_ADDR_SCOPE_INTFACELOCAL, __IPV6_ADDR_SCOPE_LINKLOCAL, __ipv6_addr_mc_scope, IN6ADDR_ANY,
    IN6ADDR_LINKLOCAL_ALLNODES, IN6ADDR_LINKLOCAL_ALLROUTERS, In6Addr, in6_are_addr_equal,
    in6_is_addr_linklocal, in6_is_addr_mc_linklocal, in6_is_addr_multicast,
    in6_is_addr_unspecified,
};
use sysdefs::netinet6::in6_var::{IN6_IFF_ANYCAST, IN6_IFF_DUPLICATED, IN6_IFF_TENTATIVE};
use sysdefs::netinet6::mld6::{MLD_TIMER_SCALE, MLD_V1_MAX_RI};

use crate::assert::{kassert, kpanic};
use crate::net::if_::{IFNETLIST, IfRef};
use crate::net::if_var::Ifnet;
use crate::net::mbuf::{Mbuf, MbufBox, m_align, m_copydata, m_get, m_gethdr};
use crate::net::proto::PR_FASTHZ;
use crate::netinet::igmp::M_MRTABLE;
use crate::netinet6::in6::{in6_lookupmulti, in6ifa_ifpforlinklocal};
use crate::netinet6::in6_var::{In6Multi, ia6_in6, ifatoia6};
use crate::netinet6::ip6_output::ip6_output;
use crate::netinet6::ip6_var::{
    IPV6_UNSPECSRC, Ip6Moptions, Ip6OutOpts, icmp6stat_inc, icmp6stat_inc_hist, ip6_exthdr_whole,
};
use crate::netinet6::mld6_var::{
    MLD_IREPORTEDLAST, MLD_OTHERLISTENER, Mld6Pktinfo, mld_random_delay,
};

/// The size of the IPv6 header.
const IP6_HDR_LEN: usize = size_of::<Ip6Hdr>();
/// The size of the MLD header.
const MLD_HDR_LEN: usize = size_of::<MldHdr>();

/// `hbh_buf`: the hop-by-hop options header of every MLD message (`ip6_opts.ip6po_hbh`):
/// `ip6h_nxt` filled in by `ip6_output`, `ip6h_len` 0 ((8 >> 3) - 1), a 2-byte PadN, the
/// Router Alert option (`IP6OPT_RTALERT_LEN - 2` bytes of value) for MLD. "XXX: grotty hard
/// coding...", the C's `mld6_init`, made once at compile time.
pub const MLD6_HBH: [u8; 8] = {
    let rtalert_code = htons(IP6OPT_RTALERT_MLD).to_ne_bytes();
    [
        0,
        0,
        IP6OPT_PADN,
        0,
        IP6OPT_ROUTER_ALERT,
        (IP6OPT_RTALERT_LEN - 2) as u8,
        rtalert_code[0],
        rtalert_code[1],
    ]
};

/// A report `mld6_input` or `mld6_fasttimo` queued (`struct mld6_pktinfo` on its
/// `mpi_list`).
struct PktNode {
    /// The report.
    pkt: Mld6Pktinfo,
    /// `mpi_list`.
    next: Option<MBox<PktNode>>,
}

/// \[a\] `mld6_timers_are_running`: shortcut for fast timer.
pub static MLD6_TIMERS_ARE_RUNNING: AtomicI32 = AtomicI32::new(0);

/// `mld6_init`: initializes the MLD timers (the router alert option is [`MLD6_HBH`]).
pub fn mld6_init() {
    MLD6_TIMERS_ARE_RUNNING.store(0, Ordering::Relaxed);
}

/// `mld6_start_listening(in6m, ifp, pkt)`: starts listening to group `in6m` on `ifp`; the
/// report to send (if any) is stored in `pkt` for `mld6_sendpkt` after the locks are
/// released. Called holding `if_maddrlock` for writing: `w` is its witness
/// (`rw_assert_wrlock`).
pub fn mld6_start_listening(
    in6m: &In6Multi,
    ifp: &Ifnet,
    w: &WriteWitness<'_>,
    pkt: &mut Mld6Pktinfo,
) {
    // XXX: These are necessary for KAME's link-local hack
    let mut all_nodes = IN6ADDR_LINKLOCAL_ALLNODES;
    let mut running = false;

    kassert!(w.lock_id() == ifp.rt().if_maddrlock.id());

    // RFC2710 page 10:
    // The node never sends a Report or Done for the link-scope all-nodes address.
    // MLD messages are never sent for multicast addresses whose scope is 0 (reserved) or 1
    // (node-local).
    all_nodes.set_s6_addr16(1, htons(in6m.in6m_ifidx().get() as u16));
    let addr = in6m.in6m_addr();
    if in6_are_addr_equal(&addr, &all_nodes)
        || __ipv6_addr_mc_scope(&addr) < __IPV6_ADDR_SCOPE_LINKLOCAL
    {
        in6m.in6m_state.set(MLD_OTHERLISTENER);
        in6m.in6m_timer.set(0);
    } else {
        in6m.in6m_state.set(MLD_IREPORTEDLAST);
        in6m.in6m_timer
            .set(mld_random_delay(MLD_V1_MAX_RI * PR_FASTHZ as u32));
        pkt.mpi_addr = addr;
        pkt.mpi_dst = addr;
        pkt.mpi_rdomain = ifp.if_rdomain.get();
        pkt.mpi_ifidx = in6m.in6m_ifidx().get();
        pkt.mpi_type = i32::from(MLD_LISTENER_REPORT);
        running = true;
    }

    if running {
        MLD6_TIMERS_ARE_RUNNING.store(1, Ordering::Relaxed);
    }
}

/// `mld6_stop_listening(in6m, ifp, pkt)`: stops listening to group `in6m` on `ifp`; the
/// done message to send (if any) is stored in `pkt`. Called holding `if_maddrlock` in either
/// mode: `w` is its witness (`rw_assert_anylock`).
pub fn mld6_stop_listening<W: Witness + ?Sized>(
    in6m: &In6Multi,
    ifp: &Ifnet,
    w: &W,
    pkt: &mut Mld6Pktinfo,
) {
    // XXX: These are necessary for KAME's link-local hack
    let mut all_nodes = IN6ADDR_LINKLOCAL_ALLNODES;
    let mut all_routers = IN6ADDR_LINKLOCAL_ALLROUTERS;

    kassert!(w.lock_id() == ifp.rt().if_maddrlock.id()); // rw_assert_anylock

    all_nodes.set_s6_addr16(1, htons(in6m.in6m_ifidx().get() as u16));
    // XXX: necessary when mrouting
    all_routers.set_s6_addr16(1, htons(in6m.in6m_ifidx().get() as u16));

    let addr = in6m.in6m_addr();
    if in6m.in6m_state.get() == MLD_IREPORTEDLAST
        && !in6_are_addr_equal(&addr, &all_nodes)
        && __ipv6_addr_mc_scope(&addr) > __IPV6_ADDR_SCOPE_INTFACELOCAL
    {
        pkt.mpi_addr = addr;
        pkt.mpi_dst = all_routers;
        pkt.mpi_rdomain = ifp.if_rdomain.get();
        pkt.mpi_ifidx = in6m.in6m_ifidx().get();
        pkt.mpi_type = i32::from(MLD_LISTENER_DONE);
    }
}

/// The report of `in6m` on `ifp` queued at the head of `pktlist`; nothing when the allocator
/// refuses the entry (the C's `malloc(M_NOWAIT)` failure skips the group).
fn queue_report(pktlist: &mut Option<MBox<PktNode>>, ifp: &Ifnet, in6m: &In6Multi) {
    let pkt = Mld6Pktinfo {
        mpi_addr: in6m.in6m_addr(),
        mpi_dst: in6m.in6m_addr(),
        mpi_rdomain: ifp.if_rdomain.get(),
        mpi_ifidx: in6m.in6m_ifidx().get(),
        mpi_type: i32::from(MLD_LISTENER_REPORT),
    };
    if let Some(mut node) = MBox::new(M_MRTABLE, M_NOWAIT, PktNode { pkt, next: None }) {
        node.next = pktlist.take();
        *pktlist = Some(node);
    }
}

/// The reports of `pktlist` sent in the order they were queued (`STAILQ_INSERT_TAIL`'s:
/// the chain was built at its head), each entry freed after its report.
fn send_pktlist(mut pktlist: Option<MBox<PktNode>>, net: &NetHeld<'_>) {
    let mut ordered: Option<MBox<PktNode>> = None;
    while let Some(mut n) = pktlist.take() {
        pktlist = n.next.take();
        n.next = ordered.take();
        ordered = Some(n);
    }
    while let Some(mut n) = ordered.take() {
        ordered = n.next.take();
        mld6_sendpkt(&n.pkt, net);
        // free(pkt, M_MRTABLE): the box's drop.
    }
}

/// The data bytes `m`'s chain holds, mbuf after mbuf (what `m_pulldown` can reach).
fn chain_bytes(m: &Mbuf) -> usize {
    let mut n = 0;
    let mut c = Some(m);
    while let Some(mm) = c {
        n += mm.data().len();
        c = mm.m_next.get();
    }
    n
}

/// `mld6_input(m, off)`: a received MLD message at offset `off` of `m` (consumed): a query
/// starts the timers of our groups (or answers at once), a report from another listener stops
/// the timer of its group. Under the net lock (`net`, for the immediate reports).
pub fn mld6_input(m: MbufBox, off: i32, net: &NetHeld<'_>) {
    let mut running = false;
    // XXX: These are necessary for KAME's link-local hack
    let mut all_nodes = IN6ADDR_LINKLOCAL_ALLNODES;

    // ip6_exthdr_get(&m, off, sizeof(*mldh)): the header copied out of the chain. The C's
    // m_pulldown walks the chain itself and fails (NULL, the packet freed) when it does not
    // hold the header, whatever m_pkthdr.len claims: the chain's own bytes are what count, so
    // a packet whose header overstates its chain is counted too short, never copied past
    // its end.
    let mut hdr = [0u8; MLD_HDR_LEN];
    let fits = usize::try_from(off).is_ok_and(|o| o + MLD_HDR_LEN <= chain_bytes(&m));
    if !fits {
        icmp6stat_inc(Icmp6statCounters::Icp6sTooshort);
        return; // m freed, as m_pulldown frees it
    }
    m_copydata(&m, off, &mut hdr);
    let Some(mldh) = pod::at::<MldHdr>(&hdr, 0) else {
        return;
    };
    let mut mld_addr = mldh.mld_addr;

    // source address validation
    let Some(src) = pod::at::<In6Addr>(m.data(), 8) else {
        return; // the caller's packet holds its IPv6 header in its first mbuf
    };
    if !in6_is_addr_linklocal(&src) {
        // spec (RFC2710) does not explicitly specify to discard the packet from a non
        // link-local source address. But we believe it's expected to do so.
        return; // m_freem(m)
    }

    let Some(ifp) = IfRef::get(m.m_pkthdr().ph_ifidx.get()) else {
        return; // m_freem(m)
    };

    // In the MLD6 specification, there are 3 states and a flag.
    //
    // In Non-Listener state, we simply don't have a membership record.
    // In Delaying Listener state, our timer is running (in6m->in6m_timer)
    // In Idle Listener state, our timer is not running (in6m->in6m_timer==0)
    //
    // The flag is in6m->in6m_state, it is set to MLD_OTHERLISTENER if we have heard a report
    // from another member, or MLD_IREPORTEDLAST if we sent the last report.
    match mldh.mld_type() {
        MLD_LISTENER_QUERY => 'query: {
            if ifp.if_flags.get() & IFF_LOOPBACK != 0 {
                break 'query;
            }

            if !in6_is_addr_unspecified(&mld_addr) && !in6_is_addr_multicast(&mld_addr) {
                break 'query; // print error or log stat?
            }
            if in6_is_addr_mc_linklocal(&mld_addr) {
                mld_addr.set_s6_addr16(1, htons(ifp.if_index.get() as u16)); // XXX
            }

            // - Start the timers in all of our membership records that the query applies to
            //   for the interface on which the query arrived excl. those that belong to the
            //   "all-nodes" group (ff02::1).
            // - Restart any timer that is already running but has A value longer than the
            //   requested timeout.
            // - Use the value specified in the query message as the maximum timeout.
            //
            // XXX: System timer resolution is too low to handle Max Response Delay, so set 1
            // to the internal timer even if the calculated value equals to zero when Max
            // Response Delay is positive.
            let mut timer =
                u32::from(ntohs(mldh.mld_maxdelay())) * PR_FASTHZ as u32 / MLD_TIMER_SCALE;
            if timer == 0 && mldh.mld_maxdelay() != 0 {
                timer = 1;
            }
            all_nodes.set_s6_addr16(1, htons(ifp.if_index.get() as u16));

            let mut pktlist: Option<MBox<PktNode>> = None;
            let w = ifp.rt().if_maddrlock.write();
            for in6m in ifp.if_maddrlist().iter(&w).filter_map(In6Multi::of) {
                let addr = in6m.in6m_addr();
                if in6_are_addr_equal(&addr, &all_nodes)
                    || __ipv6_addr_mc_scope(&addr) < __IPV6_ADDR_SCOPE_LINKLOCAL
                {
                    continue;
                }

                if in6_is_addr_unspecified(&mld_addr) || in6_are_addr_equal(&mld_addr, &addr) {
                    if timer == 0 {
                        // send a report immediately
                        in6m.in6m_state.set(MLD_IREPORTEDLAST);
                        in6m.in6m_timer.set(0); // reset timer
                        queue_report(&mut pktlist, &ifp, in6m);
                    } else if in6m.in6m_timer.get() == 0 /* idle */
                        || in6m.in6m_timer.get() > timer
                    {
                        in6m.in6m_timer.set(mld_random_delay(timer));
                        running = true;
                    }
                }
            }
            drop(w);

            send_pktlist(pktlist, net);
        }
        MLD_LISTENER_REPORT => 'report: {
            // For fast leave to work, we have to know that we are the last person to send a
            // report for this group. Reports can potentially get looped back if we are a
            // multicast router, so discard reports sourced by me. Note that it is impossible
            // to check IFF_LOOPBACK flag of ifp for this purpose, since ip6_mloopback pass
            // the physical interface to if_input_local().
            if m.flags() & M_LOOP != 0 {
                // XXX: grotty flag, but efficient
                break 'report;
            }

            if !in6_is_addr_multicast(&mld_addr) {
                break 'report;
            }

            if in6_is_addr_mc_linklocal(&mld_addr) {
                mld_addr.set_s6_addr16(1, htons(ifp.if_index.get() as u16)); // XXX
            }
            // If we belong to the group being reported, stop our timer for that group.
            let w = ifp.rt().if_maddrlock.write();
            if let Some(in6m) = in6_lookupmulti(&mld_addr, &ifp, &w) {
                in6m.in6m_state.set(MLD_OTHERLISTENER); // clear flag
                in6m.in6m_timer.set(0); // transit to idle state
            }
            drop(w);
        }
        // this is impossible: icmp6_input() only passes queries and reports.
        _ => {}
    }

    if running {
        MLD6_TIMERS_ARE_RUNNING.store(1, Ordering::Relaxed);
    }

    drop(ifp); // if_put(ifp)
    drop(m); // m_freem(m)
}

/// `mld6_fasttimo()`: the MLD fast timeout: counts the membership timers down and sends the
/// reports of those that expire.
pub fn mld6_fasttimo() {
    let mut running = false;

    // Quick check to see if any work needs to be done, in order to minimize the overhead of
    // fasttimo processing. Variable mld6_timers_are_running is read atomically, but without
    // lock intentionally. In case it is not set due to MP races, we may miss to check the
    // timers. Then run the loop at next fast timeout.
    if MLD6_TIMERS_ARE_RUNNING.load(Ordering::Relaxed) == 0 {
        return;
    }
    MLD6_TIMERS_ARE_RUNNING.store(0, Ordering::Relaxed);

    let w = NETLOCK.read();
    let Some(net) = NetHeld::of(&w) else {
        return;
    };

    let mut pktlist: Option<MBox<PktNode>> = None;
    for ifp in &IFNETLIST {
        if mld6_checktimer(ifp, &mut pktlist) {
            running = true;
        }
    }

    send_pktlist(pktlist, &net);

    // NET_UNLOCK_SHARED()
    drop(w);

    if running {
        MLD6_TIMERS_ARE_RUNNING.store(1, Ordering::Relaxed);
    }
}

/// `mld6_checktimer(ifp, pktlist)`: one tick of the timers of `ifp`'s groups; the reports of
/// those that expire queued on `pktlist`. `true` while some still run.
fn mld6_checktimer(ifp: &Ifnet, pktlist: &mut Option<MBox<PktNode>>) -> bool {
    let mut running = false;

    let w = ifp.rt().if_maddrlock.write();
    for in6m in ifp.if_maddrlist().iter(&w).filter_map(In6Multi::of) {
        let timer = in6m.in6m_timer.get();
        if timer == 0 {
            // do nothing
        } else if timer == 1 {
            in6m.in6m_timer.set(0);
            in6m.in6m_state.set(MLD_IREPORTEDLAST);
            queue_report(pktlist, ifp, in6m);
        } else {
            in6m.in6m_timer.set(timer - 1);
            running = true;
        }
    }
    drop(w);

    running
}

/// `mld6_sendpkt(pkt)`: sends the MLD message `pkt` describes: a hop limit 1 packet from a
/// link-local address of the interface (the unspecified one while it is tentative), with the
/// Router Alert option. Under the net lock (`net`).
pub fn mld6_sendpkt(pkt: &Mld6Pktinfo, net: &NetHeld<'_>) {
    let Some(ifp) = IfRef::get(pkt.mpi_ifidx) else {
        return;
    };

    // At first, find a link local address on the outgoing interface to use as the source
    // address of the MLD packet. We do not reject tentative addresses for MLD report to deal
    // with the case where we first join a link-local address.
    let ignflags = IN6_IFF_DUPLICATED | IN6_IFF_ANYCAST;
    let r = net.reader();
    let Some(ia6) = in6ifa_ifpforlinklocal(&r, ifp.ifp(), ignflags).map(ifatoia6) else {
        return; // if_put(ifp)
    };
    let ia6 = (ia6.ia6_flags.get() & IN6_IFF_TENTATIVE == 0).then_some(ia6);

    // Allocate mbufs to store ip6 header and MLD header. We allocate 2 mbufs and make chain
    // in advance because it is more convenient when inserting the hop-by-hop option later.
    let Some(mut mh) = m_gethdr(M_DONTWAIT, MT_HEADER) else {
        return;
    };
    let Some(mut md) = m_get(M_DONTWAIT, MT_DATA) else {
        return; // m_free(mh): the drop
    };

    mh.m_pkthdr().ph_rtableid.set(pkt.mpi_rdomain);
    mh.m_pkthdr().len.set((IP6_HDR_LEN + MLD_HDR_LEN) as i32);
    mh.m_len().set(IP6_HDR_LEN as u32);
    m_align(&mh, IP6_HDR_LEN as i32);

    // fill in the ip6 header
    let mut ip6 = Ip6Hdr {
        ip6_flow: 0,
        // ip6_plen will be set later
        ip6_nxt: IPPROTO_ICMPV6 as u8,
        // ip6_hlim will be set by im6o.im6o_hlim
        ip6_src: ia6.map_or(IN6ADDR_ANY, ia6_in6),
        ip6_dst: pkt.mpi_dst,
        ..Ip6Hdr::default()
    };
    ip6.set_ip6_vfc(IPV6_VERSION);
    // Fresh mbufs: written in place; without the room, nothing is sent.
    if !mh.data_mut().is_some_and(|d| pod::put(d, 0, &ip6)) {
        return;
    }

    // fill in the MLD header
    md.m_len().set(MLD_HDR_LEN as u32);
    let mut mldh = MldHdr {
        mld_icmp6_hdr: Icmp6Hdr::zeroed(),
        mld_addr: pkt.mpi_addr,
    };
    mldh.set_mld_type(pkt.mpi_type as u8);
    mldh.set_mld_code(0);
    mldh.set_mld_cksum(0);
    // XXX: we assume the function will not be called for query messages
    mldh.set_mld_maxdelay(0);
    mldh.set_mld_reserved(0);
    if in6_is_addr_mc_linklocal(&mldh.mld_addr) {
        mldh.mld_addr.set_s6_addr16(1, 0); // XXX
    }
    if !md.data_mut().is_some_and(|d| pod::put(d, 0, &mldh)) {
        return;
    }
    drop(mh.m_next.set(md));
    mh.m_pkthdr()
        .csum_flags
        .set(mh.m_pkthdr().csum_flags.get() | M_ICMP_CSUM_OUT);

    // construct multicast option: the interface, hop limit 1. Request loopback of the report
    // if we are acting as a multicast router, so that the process-level routing daemon can
    // hear it. MROUTING: ip6_mrouter_active; not configured: im6o_loop 0.
    let ifidx = pkt.mpi_ifidx as u16;
    drop(ifp); // if_put(ifp)

    icmp6stat_inc_hist(Icmp6statCounters::Icp6sOuthist, pkt.mpi_type as u8);
    let flags = if ia6.is_some() { 0 } else { IPV6_UNSPECSRC };
    // ip6_output(mh, &ip6_opts, NULL, flags, &im6o, NULL): `ip6_opts` the router alert,
    // MLD6_HBH, lent as the view of options `ip6_initpktopts` made; `im6o` the interface, hop
    // limit 1, no loopback.
    let Some(opts) = Ip6OutOpts::new().with_exthdrs(Some(&MLD6_HBH), None, None) else {
        kpanic(format_args!("mld6_sendpkt: the router alert is not whole"));
    };
    let im6o = Ip6Moptions::output(ifidx, 1, 0);
    let _ = ip6_output(mh, Some(opts), None, flags, Some(&im6o), None, net);
}

// MLD's router alert is a whole extension header (`Ip6OutOpts::with_exthdrs`' check, made at
// compile time).
const _: () = assert!(ip6_exthdr_whole(&MLD6_HBH));
/* </CODE> */

/* <TESTS> */
#[cfg(test)]
mod tests {
    // Host tests of MLD over the kernel's interfaces: the reports and the Done messages on
    // the wire, the fast timeout, the timers a query starts and another listener's report
    // stops; and mld6_input's bounds: a header the packet does not hold, or that its header
    // claims and its chain does not; a source that is not link-local; a query and a report
    // about a unicast address; and, beside them, the query and the report that do act.

    use std::vec::Vec;

    use hal::mem::malloc::MArc;
    use sysdefs::base::errno::Errno;
    use sysdefs::net::if_::{IFF_MULTICAST, IFF_RUNNING, IFF_UP, IFT_ETHER};

    use super::*;
    use crate::net::if_::{if_alloc_sadl, test_ifnet_with};
    use crate::net::if_var::NetDriver;
    use crate::net::proto::SockaddrView;
    use crate::net::route::Rtentry;
    use crate::netinet::ip_input::tests::{bytes, cksum, packet};
    use crate::netinet6::in6::tests::{a6, iface, setup, test_ia6, zoned};
    use crate::netinet6::in6::{in6_addmulti, in6_delmulti};
    use crate::netinet6::ip6_var::ICMP6COUNTERS;

    /// The bytes of an MLD message `type_` about `addr` from `src` to ff02::1, its maximum
    /// response delay `maxdelay` milliseconds: the IPv6 header, then the 24-byte MLD header.
    fn message(src: In6Addr, type_: u8, maxdelay: u16, addr: In6Addr) -> Vec<u8> {
        let mut p = std::vec![0x60, 0, 0, 0, 0, MLD_HDR_LEN as u8, 58, 1];
        p.extend_from_slice(&src.s6_addr);
        p.extend_from_slice(&IN6ADDR_LINKLOCAL_ALLNODES.s6_addr);
        let mut mldh = [0u8; MLD_HDR_LEN];
        mldh[0] = type_;
        mldh[4..6].copy_from_slice(&maxdelay.to_be_bytes());
        mldh[8..].copy_from_slice(&addr.s6_addr);
        p.extend_from_slice(&mldh);
        p
    }

    /// `mld6_input` of `bytes` received on `ifp`, its packet header claiming `claimed` bytes
    /// when given, under the net lock as `icmp6_input` calls it.
    fn input(bytes: &[u8], ifp: &Ifnet, claimed: Option<i32>) {
        let m = packet(bytes, 40);
        m.m_pkthdr().ph_ifidx.set(ifp.if_index.get());
        if let Some(len) = claimed {
            m.m_pkthdr().len.set(len);
        }
        let w = NETLOCK.write();
        let net = NetHeld::of(&w).expect("the net lock");
        mld6_input(m, 40, &net);
        drop(w);
    }

    fn tooshort() -> u64 {
        ICMP6COUNTERS.read()[Icmp6statCounters::Icp6sTooshort as usize]
    }

    /// RFC 2710, section 4 (docs/OPENBSD_BUGS.md, row 1090): a report goes to the group it
    /// names, a Done to the all-routers group, and it names the group that is left, without
    /// the zone this kernel keeps in the address.
    #[test]
    fn a_done_names_the_group_that_is_left() {
        use crate::net::if_::test_ifnet_with;
        use crate::net::proto::SockaddrView;
        use crate::netinet::ip_input::tests::bytes;
        use sysdefs::base::errno::Errno;
        use sysdefs::net::if_::{IFF_MULTICAST, IFF_RUNNING, IFF_UP, IFT_ETHER};

        /// A driver that keeps what it is given to send.
        #[derive(Default)]
        struct Sent(std::sync::Mutex<Vec<Vec<u8>>>);
        impl crate::net::if_var::NetDriver for Sent {
            fn ioctl(&self, _: &'static Ifnet, _: u64, _: &mut [u8]) -> Result<(), Errno> {
                Ok(())
            }
            fn output(
                &self,
                _ifp: &'static Ifnet,
                m: MbufBox,
                _dst: SockaddrView<'_>,
                _rt: Option<&crate::net::route::Rtentry>,
                _net: &NetHeld<'_>,
            ) -> Result<(), Errno> {
                self.0.lock().expect("sent").push(bytes(&m));
                Ok(())
            }
        }

        let _g = setup();
        let d: &'static Sent = std::boxed::Box::leak(std::boxed::Box::default());
        let ifp = test_ifnet_with(b"tmld9", d);
        ifp.if_type.set(IFT_ETHER);
        ifp.if_flags.set(IFF_UP | IFF_RUNNING | IFF_MULTICAST);
        ifp.if_mtu.set(1500);
        {
            let _w = NETLOCK.write();
            IFNETLIST.insert_tail(ifp);
        }
        let idx = ifp.if_index.get();
        let _ = crate::netinet6::in6::tests::test_ia6(ifp, zoned(a6("fe80::9"), idx), 0);
        for (g, wire) in [
            (zoned(a6("ff02::1234"), idx), a6("ff02::1234")),
            (a6("ff05::7"), a6("ff05::7")),
        ] {
            {
                let w = NETLOCK.write();
                let net = NetHeld::of(&w).expect("the net lock");
                let in6m = in6_addmulti(&g, ifp, &net).expect("the join");
                in6_delmulti(in6m, &net);
            }
            // (destination, type, group): the MLD header follows an 8-byte hop-by-hop one.
            let at = |p: &[u8], o| pod::at::<In6Addr>(p, o).expect("an address");
            let sent: Vec<_> = (d.0.lock().expect("sent").drain(..))
                .map(|p| (at(&p, 24), p[48], at(&p, 48 + 8)))
                .collect();
            assert_eq!(
                sent,
                [
                    (wire, MLD_LISTENER_REPORT, wire),
                    (a6("ff02::2"), MLD_LISTENER_DONE, wire)
                ]
            );
        }
    }

    #[test]
    fn input_keeps_the_c_bounds() {
        let _g = setup();
        let (ifp, _) = iface(b"tmld0", [0x52, 0x54, 0, 0, 6, 1]);
        let idx = ifp.if_index.get();
        let g = zoned(a6("ff02::1234"), idx);
        let in6m = {
            let w = NETLOCK.write();
            let net = NetHeld::of(&w).expect("the net lock");
            in6_addmulti(&g, ifp, &net).expect("the join")
        };
        let peer = zoned(a6("fe80::5054:ff:fe00:602"), idx);
        let global = a6("fd00:77::2");
        let unicast = a6("fd00:77::5");
        let any = In6Addr::default();

        // (case, bytes, claimed length, counted too short, the group's (timer running, state)
        // afterwards), the group idle and MLD_IREPORTEDLAST before each.
        let query = |src, addr| message(src, MLD_LISTENER_QUERY, 10_000, addr);
        let report = |src, addr| message(src, MLD_LISTENER_REPORT, 0, addr);
        let whole = query(peer, any);
        let cases: [(&str, Vec<u8>, Option<i32>, bool, (bool, u32)); 7] = [
            (
                "a header the packet does not hold",
                whole[..40 + 10].to_vec(),
                None,
                true,
                (false, MLD_IREPORTEDLAST),
            ),
            (
                "a header the packet header claims but the chain lacks",
                whole[..40 + 10].to_vec(),
                Some(40 + MLD_HDR_LEN as i32),
                true,
                (false, MLD_IREPORTEDLAST),
            ),
            (
                "a general query from a source that is not link-local",
                query(global, any),
                None,
                false,
                (false, MLD_IREPORTEDLAST),
            ),
            (
                "a query about a unicast address",
                query(peer, unicast),
                None,
                false,
                (false, MLD_IREPORTEDLAST),
            ),
            (
                "a report about a unicast address",
                report(peer, unicast),
                None,
                false,
                (false, MLD_IREPORTEDLAST),
            ),
            (
                "a general query from a link-local source starts the timer",
                whole.clone(),
                None,
                false,
                (true, MLD_IREPORTEDLAST),
            ),
            (
                "another listener's report of the group: idle, not the last reporter",
                report(peer, a6("ff02::1234")),
                None,
                false,
                (false, MLD_OTHERLISTENER),
            ),
        ];
        for (case, bytes, claimed, short, (running, state)) in cases {
            in6m.in6m_timer.set(0);
            in6m.in6m_state.set(MLD_IREPORTEDLAST);
            let before = tooshort();
            input(&bytes, ifp, claimed);
            if short {
                assert!(tooshort() > before, "{case}: counted too short");
            }
            assert_eq!(
                (in6m.in6m_timer.get() != 0, in6m.in6m_state.get()),
                (running, state),
                "{case}"
            );
        }

        let w = NETLOCK.write();
        let net = NetHeld::of(&w).expect("the net lock");
        in6_delmulti(in6m, &net);
        drop(w);
    }

    /// A driver that keeps the packets it is given to send.
    #[derive(Default)]
    struct Wire(std::sync::Mutex<Vec<Vec<u8>>>);

    impl NetDriver for Wire {
        fn ioctl(&self, _ifp: &'static Ifnet, _cmd: u64, _data: &mut [u8]) -> Result<(), Errno> {
            Ok(())
        }
        fn output(
            &self,
            _ifp: &'static Ifnet,
            m: MbufBox,
            _dst: SockaddrView<'_>,
            _rt: Option<&Rtentry>,
            _net: &NetHeld<'_>,
        ) -> Result<(), Errno> {
            self.0.lock().expect("the packets").push(bytes(&m));
            Ok(())
        }
    }

    /// The link-local address of the tests' interface, and a neighbour's.
    const OURS: &str = "fe80::5054:ff:fe00:603";
    const PEER: &str = "fe80::5054:ff:fe00:602";
    const G: &str = "ff02::1234";

    impl Wire {
        /// The MLD messages sent since the last call, `(destination, type, group)`, each
        /// checked as RFC 2710 wants it on the wire: from our link-local address, with a hop
        /// limit of 1, the Router Alert option in a hop-by-hop header, no zone left in an
        /// address, and the checksum right.
        fn sent(&self) -> Vec<(In6Addr, u8, In6Addr)> {
            let sent = core::mem::take(&mut *self.0.lock().expect("the packets"));
            let addr = |b: &[u8]| pod::at::<In6Addr>(b, 0).expect("an address");
            sent.iter()
                .map(|p| {
                    assert_eq!(p.len(), 40 + 8 + MLD_HDR_LEN);
                    assert_eq!((p[0] >> 4, p[4], p[5]), (6, 0, 32), "the payload's length");
                    assert_eq!((p[6], p[7]), (0, 1), "a hop-by-hop header, hop limit 1");
                    assert_eq!(addr(&p[8..]), a6(OURS));
                    // ICMPv6 next, 8 bytes; PadN of 2; Router Alert, 2 bytes, 0: MLD.
                    assert_eq!(p[40..48], [58, 0, 1, 0, 5, 2, 0, 0]);
                    let mut sum = p[8..40].to_vec();
                    sum.extend_from_slice(&[0, 0, 0, MLD_HDR_LEN as u8, 0, 0, 0, 58]);
                    sum.extend_from_slice(&p[48..]);
                    assert_eq!(cksum(&sum), 0, "the checksum");
                    assert_eq!((p[49], &p[52..56]), (0, &[0u8; 4][..]), "no code, no delay");
                    (addr(&p[24..]), p[48], addr(&p[56..]))
                })
                .collect()
        }
    }

    /// An interface with the link-local address [`OURS`], and what it is given to send.
    fn mld_if() -> (&'static Ifnet, &'static Wire) {
        let d: &'static Wire = std::boxed::Box::leak(std::boxed::Box::default());
        let ifp = test_ifnet_with(b"tmld1", d);
        ifp.if_type.set(IFT_ETHER);
        ifp.if_addrlen.set(6);
        ifp.if_flags.set(IFF_UP | IFF_RUNNING | IFF_MULTICAST);
        ifp.if_mtu.set(1500);
        if_alloc_sadl(ifp);
        {
            let _w = NETLOCK.write();
            IFNETLIST.insert_tail(ifp);
        }
        let _ = test_ia6(ifp, zoned(a6(OURS), ifp.if_index.get()), 0);
        MLD6_TIMERS_ARE_RUNNING.store(0, Ordering::Relaxed);
        (ifp, d)
    }

    /// The group `g` as `ifp`'s records have it: with its zone when its scope is the link.
    fn group(ifp: &Ifnet, g: &str) -> In6Addr {
        let a = a6(g);
        if in6_is_addr_mc_linklocal(&a) {
            zoned(a, ifp.if_index.get())
        } else {
            a
        }
    }

    /// `ifp` joins `g`.
    fn join(ifp: &'static Ifnet, g: &str) -> MArc<In6Multi> {
        let w = NETLOCK.write();
        let net = NetHeld::of(&w).expect("the net lock");
        in6_addmulti(&group(ifp, g), ifp, &net).expect("the join")
    }

    /// The membership `in6m` left.
    fn leave(in6m: MArc<In6Multi>) {
        let w = NETLOCK.write();
        let net = NetHeld::of(&w).expect("the net lock");
        in6_delmulti(in6m, &net);
    }

    /// The timers and the states of `ms`.
    fn members<const N: usize>(ms: [&In6Multi; N]) -> [(u32, u32); N] {
        ms.map(|m| (m.in6m_timer.get(), m.in6m_state.get()))
    }

    fn running() -> bool {
        MLD6_TIMERS_ARE_RUNNING.load(Ordering::Relaxed) != 0
    }

    /// The longest delay of a report, in fast timeouts.
    const MAX_DELAY: u32 = MLD_V1_MAX_RI * PR_FASTHZ as u32;

    #[test]
    fn a_join_is_reported_at_once_and_again_later() {
        let _g = setup();
        let (ifp, d) = mld_if();
        let in6m = join(ifp, G);
        assert_eq!(d.sent(), [(a6(G), MLD_LISTENER_REPORT, a6(G))]);
        let [(timer, state)] = members([&in6m]);
        assert_eq!(state, MLD_IREPORTEDLAST);
        assert!((1..=MAX_DELAY).contains(&timer), "{timer} ticks");
        assert!(running());

        // The all-nodes group, and those that do not leave the node, are never reported.
        MLD6_TIMERS_ARE_RUNNING.store(0, Ordering::Relaxed);
        for g in ["ff02::1", "ff01::5", "ff01::1"] {
            let in6m = join(ifp, g);
            assert_eq!(members([&in6m]), [(0, MLD_OTHERLISTENER)], "{g}");
            leave(in6m);
        }
        assert_eq!(d.sent(), []);
        assert!(!running());
        // One of the site is, its address as it is.
        let site = join(ifp, "ff05::7");
        assert_eq!(
            d.sent(),
            [(a6("ff05::7"), MLD_LISTENER_REPORT, a6("ff05::7"))]
        );
        leave(site);
        leave(in6m);
    }

    #[test]
    fn a_leave_is_told_to_the_routers_if_we_reported_last() {
        let _g = setup();
        let (ifp, d) = mld_if();
        // We reported last: a Done to the all-routers group, which names the group that is left
        // (docs/OPENBSD_BUGS.md, row 1090).
        let in6m = join(ifp, G);
        let _ = d.sent();
        leave(in6m);
        assert_eq!(d.sent(), [(a6("ff02::2"), MLD_LISTENER_DONE, a6(G))]);

        // (the group, who reported it last) of the leaves nobody is told of: another
        // listener reported since; the all-nodes group and a group of the node, whatever
        // their state says.
        for (g, state) in [
            (G, MLD_OTHERLISTENER),
            ("ff02::1", MLD_IREPORTEDLAST),
            ("ff01::5", MLD_IREPORTEDLAST),
        ] {
            let in6m = join(ifp, g);
            let _ = d.sent();
            in6m.in6m_state.set(state);
            leave(in6m);
            assert_eq!(d.sent(), [], "{g}");
        }
    }

    #[test]
    fn the_fast_timeout_counts_down_and_reports() {
        let _g = setup();
        let (ifp, d) = mld_if();
        let in6m = join(ifp, G);
        let _ = d.sent();
        in6m.in6m_timer.set(2);
        in6m.in6m_state.set(MLD_OTHERLISTENER);

        // The shortcut says that no timer runs: none is looked at.
        MLD6_TIMERS_ARE_RUNNING.store(0, Ordering::Relaxed);
        mld6_fasttimo();
        assert_eq!(members([&in6m]), [(2, MLD_OTHERLISTENER)]);

        MLD6_TIMERS_ARE_RUNNING.store(1, Ordering::Relaxed);
        mld6_fasttimo();
        assert_eq!(members([&in6m]), [(1, MLD_OTHERLISTENER)]);
        assert!(running(), "one still runs");
        assert_eq!(d.sent(), []);
        mld6_fasttimo();
        assert_eq!(members([&in6m]), [(0, MLD_IREPORTEDLAST)]);
        assert!(!running(), "none runs");
        assert_eq!(d.sent(), [(a6(G), MLD_LISTENER_REPORT, a6(G))]);
        leave(in6m);
    }

    #[test]
    fn a_query_starts_the_timers_of_the_groups_it_asks_about() {
        let _g = setup();
        let (ifp, d) = mld_if();
        let (a, b) = (join(ifp, G), join(ifp, "ff02::5678"));
        let all = join(ifp, "ff02::1");
        let peer = zoned(a6(PEER), ifp.if_index.get());
        let idle = || {
            for m in [&a, &b] {
                m.in6m_timer.set(0);
                m.in6m_state.set(MLD_OTHERLISTENER);
            }
            MLD6_TIMERS_ARE_RUNNING.store(0, Ordering::Relaxed);
            let _ = d.sent();
        };
        // The group as it is on the wire: without its zone.
        let query = |maxdelay: u16, g: In6Addr| {
            input(&message(peer, MLD_LISTENER_QUERY, maxdelay, g), ifp, None);
        };

        // Of every group, ten seconds to answer in: 50 ticks at most.
        idle();
        query(10_000, In6Addr::default());
        for (timer, state) in members([&a, &b]) {
            assert!((1..=50).contains(&timer), "{timer} ticks");
            assert_eq!(state, MLD_OTHERLISTENER, "nothing is reported yet");
        }
        assert_eq!(all.in6m_timer.get(), 0, "never the all-nodes group's");
        assert!(running());

        // One second: a timer that would run longer starts again, a shorter one goes on.
        a.in6m_timer.set(40);
        b.in6m_timer.set(1);
        query(1_000, In6Addr::default());
        assert!((1..=5).contains(&a.in6m_timer.get()));
        assert_eq!(b.in6m_timer.get(), 1);

        // Of one group; a tenth of a second is less than a tick, and is one.
        idle();
        query(100, a6("ff02::5678"));
        assert_eq!((a.in6m_timer.get(), b.in6m_timer.get()), (0, 1));

        // No time at all: the reports go out now, and no timer runs.
        idle();
        query(0, In6Addr::default());
        assert_eq!(members([&a, &b]), [(0, MLD_IREPORTEDLAST); 2]);
        assert_eq!(all.in6m_state.get(), MLD_OTHERLISTENER);
        assert!(!running());
        let mut to: Vec<_> = d.sent().iter().map(|r| (r.0.s6_addr, r.1)).collect();
        to.sort_unstable();
        assert_eq!(
            to,
            [G, "ff02::5678"].map(|g| (a6(g).s6_addr, MLD_LISTENER_REPORT))
        );
        for m in [a, b, all] {
            leave(m);
        }
    }

    #[test]
    fn a_report_stops_the_timer_of_its_group_unless_it_is_our_own() {
        let _g = setup();
        let (ifp, _) = mld_if();
        let in6m = join(ifp, G);
        let peer = zoned(a6(PEER), ifp.if_index.get());
        let report = |g: &str| message(peer, MLD_LISTENER_REPORT, 0, a6(g));

        // Of another group: ours goes on.
        in6m.in6m_timer.set(30);
        input(&report("ff02::9999"), ifp, None);
        assert_eq!(members([&in6m]), [(30, MLD_IREPORTEDLAST)]);

        // Of ours, but looped back from this host (M_LOOP): still ours.
        let m = packet(&report(G), 40);
        m.m_pkthdr().ph_ifidx.set(ifp.if_index.get());
        m.m_flags().set(m.m_flags().get() | M_LOOP);
        {
            let w = NETLOCK.write();
            let net = NetHeld::of(&w).expect("the net lock");
            mld6_input(m, 40, &net);
        }
        assert_eq!(members([&in6m]), [(30, MLD_IREPORTEDLAST)]);

        // Of ours, from another listener: it reported last.
        input(&report(G), ifp, None);
        assert_eq!(members([&in6m]), [(0, MLD_OTHERLISTENER)]);
        leave(in6m);
    }
}
/* </TESTS> */
