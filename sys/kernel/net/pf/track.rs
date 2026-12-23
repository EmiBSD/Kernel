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
//! A packet against the state it belongs to (`pf.c`, N8.5g2): the state found by the packet's
//! key (`pf_find_state`), the TCP connection tracked by its sequence numbers or loosely
//! (`pf_tcp_track_full`, `pf_tcp_track_sloppy`), the handshake pf makes for a server
//! (`pf_synproxy`), and the packet translated as its state says (`pf_test_state`).
//!
//! Upstream: sys/net/pf.c @ 3ce1f3f79392
//! LZ: sys/net/pf.rs@e8249449d905
//!
//! ## Deviations
//! - The state key that a socket's pcb is linked to is taken for a packet of the socket only if it
//!   is the packet's; else the pcb forgets it and the key is looked up. The C does not compare
//!   (`pf.c:1440-1450`), so that a socket linked to an old connection's key passed by its state to
//!   any other peer, and no rule saw it (docs/OPENBSD_BUGS.md, 865).
//! - A header is written into a copy of the packet's own when another mbuf shares its cluster;
//!   the C changes the shared bytes. So a packet to translate, or whose sequence numbers move,
//!   can want an mbuf that there is not, and is then dropped, counted as `memory`: the C's
//!   `m_copyback` over bytes that were just read cannot fail (`pf.c:6252`).
//! - The segments that `synproxy state` sends to the far side of an af-to state are of that
//!   side's family, from and to its key's addresses, and pf lets those for the server through
//!   as it does the packets it translates (`pf.c:8734`), since no state of the way out knows
//!   them. The C gives them the family of the packet it has, over the other's addresses
//!   (`pf.c:6022, 6048`), and takes the server's answer for the client's, so such a
//!   connection never begins (docs/OPENBSD_BUGS.md, 856; decision 68).
//! - Both sides of an af-to state come in, so the way of a packet of one is told by its family
//!   too ([`forward`]). The C asks for the direction alone but in `pf_tcp_track_full`
//!   (`pf.c:5898, 6121`): the replies of a UDP state were its client's, those of a sloppy
//!   connection established it alone, and a challenge ACK had the two ends' numbers in each
//!   other's place (857; decision 68).
//! - So the replies of an af-to state do not count in its rule's `max-pkt-rate`, of which
//!   pf.conf(5) says that "requests are counted and replies are not"; the C counts them
//!   (`pf.c:1521`; 863; decision 69).
//! - The RST that answers a mismatch in the handshake of a modulated connection carries the ACK
//!   as its receiver sent it; the C reads it from the header after it moved it (`pf.c:5863`,
//!   where `th` points into `pd->hdr`), and so sends a number that only the other end knows
//!   (docs/OPENBSD_BUGS.md, 862; decision 68).
//!
//! ## Redesign
//! - `pf_find_state` gives back a counted handle, taken where the C's callers take theirs
//!   (`pf_state_ref`, `pf.c:8518`), or none for the C's `PF_DROP`: the packet then goes to the
//!   rules. It takes the packet beside its descriptor (a quoted packet's has none) and the
//!   state lock shared as its witness; the packet's own key and pcb are taken out of its header
//!   at the start, and put back only when the packet matches no key. It is generic over the pcb
//!   ([`PfInp`]), which the mbuf names erased.
//! - The state of a packet that a socket sends is found in the pcb's key while that key is lent
//!   ([`pf_inp_with_key`]), so its handle is taken before the two last tests of
//!   `pf_find_state`: a state refused there costs a count that the C does not take.
//! - The first packet of a connection that goes out counts its key once more than the C's
//!   while the two keys are linked (`pf_state_key_link_reverse` takes handles).
//! - The tracking runs with none of pf's locks, as the C's: the peers are relaxed words
//!   ([`PfStatePeer`]). Its functions borrow the state and its two peers ([`Peers`]), where the
//!   C passes a `struct pf_state **`; only `pf_test_state` may give the state up.
//! - `pf_tcp_track_full` is its paragraphs: the first segment of a peer
//!   ([`first_segment`]), the window test ([`Seg::fits`]), what a segment moves
//!   ([`Seg::slide`]). The tests of the window are bits, so the debug line that says which one
//!   failed prints them instead of computing them again. The C computes in `int` and
//!   `u_int32_t`; here in wrapping arithmetic on the same widths.
//! - The timeout of a TCP state by its peers' states is one function of the two trackers
//!   ([`tcp_expiry`]); so is the tracking of UDP and of the other protocols
//!   ([`track_simple`]), whose states have the same three values.

use core::fmt;
use core::mem::offset_of;

use hal::mem::pool::{PoolArc, ThinArc};
use sysdefs::base::endian::{htonl, ntohl, ntohs};
use sysdefs::net::pfvar::{
    FCNT_STATE_SEARCH, PF_AFRT, PF_DROP, PF_IN, PF_OUT, PF_PASS, PF_PEER_BOTH, PF_PEER_DST,
    PF_PEER_SRC, PF_SK_STACK, PF_SK_WIRE, PF_SYNPROXY_DROP, PF_TCPS_PROXY_DST, PF_TCPS_PROXY_SRC,
    PF_WSCALE_FLAG, PF_WSCALE_MASK, PFOTHERS_MULTIPLE, PFOTHERS_SINGLE, PFRES_BADSTATE,
    PFRES_MEMORY, PFRES_SRCLIMIT, PFRES_SYNPROXY, PFSTATE_INP_UNLINKED, PFSTATE_SCRUB_TCP,
    PFSTATE_SLOPPY, PFTM_OTHER_MULTIPLE, PFTM_OTHER_SINGLE, PFTM_PURGE, PFTM_TCP_CLOSED,
    PFTM_TCP_CLOSING, PFTM_TCP_ESTABLISHED, PFTM_TCP_FIN_WAIT, PFTM_TCP_OPENING, PFTM_UDP_MULTIPLE,
    PFTM_UDP_SINGLE, PFUDPS_MULTIPLE, PFUDPS_SINGLE,
};
use sysdefs::netinet::in_::{IPPROTO_TCP, IPPROTO_UDP};
use sysdefs::netinet::tcp::{TCP_MAXWIN, TH_ACK, TH_FIN, TH_RST, TH_SYN, Tcphdr};
use sysdefs::netinet::tcp_fsm::{
    TCPS_CLOSING, TCPS_ESTABLISHED, TCPS_FIN_WAIT_2, TCPS_SYN_SENT, TCPS_TIME_WAIT,
};

use crate::base::log::{LOG_DEBUG, LOG_ERR, LOG_NOTICE};
use crate::dev::rnd::arc4random;
use crate::net::mbuf::{M_DONTWAIT, Mbuf, m_copyback};
use crate::net::pf::cksum::{pf_patch_16, pf_patch_32};
use crate::net::pf::link::{PfInp, pf_inp_with_key, pf_pkt_addr_changed, pf_state_key_link_inpcb};
use crate::net::pf::pd::{PfLoc, PfPdesc, pf_aneq, reason_set};
use crate::net::pf::pf_norm::{pf_normalize_tcp_init, pf_normalize_tcp_stateful};
use crate::net::pf::pf_ruleset::dpfprintf;
use crate::net::pf::pfvar::{PF_STATUS, PFI_ALL, PfStatePeer, PfiKif, pf_addrcpy};
use crate::net::pf::pfvar_priv::{
    PF_STATETBL, PfState, PfStateKey, PfStateKeyRef, PfStateRef, StRead,
};
use crate::net::pf::rule::PfTcpFlags;
use crate::net::pf::rule_aux::pf_get_wscale;
use crate::net::pf::src_node::{pf_add_threshold, pf_check_threshold, pf_src_connlimit};
use crate::net::pf::state::{
    PfHost, PfIfName, PfStateKeyCmp, pf_print_state, pf_set_protostate, pf_state_key_isvalid,
    pf_state_key_link_reverse, pf_update_state_timeout,
};
use crate::net::pf::translate::{
    PfTcpSeg, pf_modulate_sack, pf_send_challenge_ack, pf_send_tcp, pf_translate_a,
};
use crate::netinet::tcp_seq::{seq_geq, seq_gt, seq_leq};
use crate::time::tc::getuptime;

/// `MAXACKWINDOW`: 1500 is an arbitrary fudge factor.
const MAXACKWINDOW: i32 = 0xffff + 1500;

/// The TCP header's fields in [`PfPdescHdr::Tcp`](crate::net::pf::pd::PfPdescHdr::Tcp).
pub(super) const TH_SEQ: PfLoc = PfLoc::Hdr(offset_of!(Tcphdr, th_seq) as u8);
/// `th_ack`.
const TH_ACKNO: PfLoc = PfLoc::Hdr(offset_of!(Tcphdr, th_ack) as u8);

/// The name of a direction as pf's debug lines print it.
fn dir_name(dir: u8) -> &'static str {
    if dir == PF_OUT { "out" } else { "in" }
}

/// `pf_compare_state_keys`: whether `a`, a packet's key on its way in, and `b`, the key of the
/// same packet going out of `kif`, are not the exact opposites that they must be, which is
/// logged.
pub fn pf_compare_state_keys(
    a: &PfStateKey,
    b: &PfStateKey,
    kif: Option<&PfiKif>,
    dir: u8,
) -> bool {
    if a.af == b.af
        && a.proto == b.proto
        && !pf_aneq(&a.addr[0], &b.addr[1], a.af)
        && !pf_aneq(&a.addr[1], &b.addr[0], a.af)
        && a.port[0] == b.port[1]
        && a.port[1] == b.port[0]
        && a.rdomain == b.rdomain
    {
        return false;
    }
    // mismatch. must not happen.
    dpfprintf(
        LOG_ERR,
        format_args!(
            "state key linking mismatch! dir={}, if={}, stored af={}, a0: {}, a1: {}, proto={}, \
             found af={}, a0: {}, a1: {}, proto={}",
            if dir == PF_OUT { "OUT" } else { "IN" },
            PfIfName(kif.map_or(&[], |k| &k.pfik_name)),
            a.af,
            PfHost(&a.addr[0], a.port[0], a.af),
            PfHost(&a.addr[1], a.port[1], a.af),
            a.proto,
            b.af,
            PfHost(&b.addr[0], b.port[0], b.af),
            PfHost(&b.addr[1], b.port[1], b.af),
            b.proto,
        ),
    );
    true
}

/// `pf_find_state`: the state that the packet `m`, described by `pd`, belongs to by its key
/// `key`, under the state lock held shared (`rd`); its handle is the caller's. A packet going
/// out finds its key by the one it matched on its way in, if it did, and names neither key nor
/// pcb afterwards; one that matches no key keeps what it names.
///
/// `None` also for a state whose socket pf was told to forget, and for a packet over the
/// `max-pkt-rate` of its state's rule: like a packet without a state it is then for the rules
/// to judge, of which that one no longer matches (pf.conf(5)).
pub fn pf_find_state<I: PfInp>(
    rd: &StRead,
    m: &Mbuf,
    pd: &PfPdesc<'_>,
    key: &PfStateKeyCmp,
) -> Option<PfStateRef> {
    PF_STATUS.fcounters.inc(FCNT_STATE_SEARCH);
    dpfprintf(
        LOG_DEBUG,
        format_args!(
            "key search, {} on {}: {key}",
            dir_name(pd.dir),
            PfIfName(pd.kif.map_or(&[], |k| &k.pfik_name)),
        ),
    );

    let out = pd.dir == PF_OUT;
    let hdr = &m.m_pkthdr().pf;
    // The key an outbound forwarded packet matched on its way in, unless it left the tree
    // since; and the pcb a local one leaves from.
    let (mut pkt_sk, mut inp) = (None, None);
    if out {
        pkt_sk = hdr
            .take_statekey()
            .filter(|k| pf_state_key_isvalid(Some(k)));
        inp = match hdr.take_inp().map(ThinArc::downcast::<I>) {
            Some(Ok(inp)) => Some(inp),
            Some(Err(other)) => {
                hdr.put_inp(other);
                None
            }
            None => None,
        };
    }
    let by_inp = match &inp {
        Some(inp) if pkt_sk.is_none() => {
            pf_inp_with_key(inp.inp_pf_sk(), key, |sk| state_of(rd, sk, pd).cloned())
        }
        _ => None,
    };
    let st = match by_inp {
        Some(st) => st,
        None => {
            let reverse = pkt_sk
                .as_ref()
                .and_then(|k| k.sk_reverse.get(&**rd))
                .filter(|k| pf_state_key_isvalid(Some(k)));
            let sk = match reverse {
                Some(sk) => sk,
                None => {
                    let Some(sk) = PF_STATETBL.find_by(&**rd, |e| key.order(e)) else {
                        if let Some(k) = pkt_sk {
                            hdr.put_statekey(k);
                        }
                        if let Some(inp) = inp {
                            hdr.put_inp(ThinArc::new(inp));
                        }
                        return None;
                    };
                    if let Some(pkt_sk) = &pkt_sk
                        && !pf_compare_state_keys(pkt_sk, sk, pd.kif, pd.dir)
                        && let Some(sk) = PoolArc::from_ref(sk)
                    {
                        pf_state_key_link_reverse(&**rd, &sk, pkt_sk);
                    } else if let Some(inp) = &inp {
                        pf_state_key_link_inpcb(sk, &**inp);
                    }
                    sk
                }
            };
            state_of(rd, sk, pd).cloned()
        }
    };

    // remove firewall data from outbound packet
    if out {
        pf_pkt_addr_changed(hdr);
    }

    let st = st?;
    if st.state_flags() & PFSTATE_INP_UNLINKED != 0 {
        return None;
    }

    // The requests count, the replies do not.
    let rate = &st.rule.pktrate;
    if rate.limit.get() != 0 && forward(&st, pd) {
        pf_add_threshold(rate);
        if pf_check_threshold(rate) {
            return None;
        }
    }
    Some(st)
}

/// The state of the key `sk` that the packet described by `pd` belongs to, by the side of the
/// stack it is on and its interface (`pf_find_state`'s walk of `sk_states`).
fn state_of<'a>(rd: &'a StRead, sk: &'a PfStateKey, pd: &PfPdesc<'_>) -> Option<&'a PfStateRef> {
    let side = if pd.dir == PF_IN {
        PF_SK_WIRE
    } else {
        PF_SK_STACK
    };
    let here = |st: &PfStateRef| {
        PFI_ALL
            .get()
            .is_some_and(|all| PoolArc::ptr_eq(all, &st.kif))
            || pd.kif.is_some_and(|k| core::ptr::eq(&raw const *st.kif, k))
    };
    // The list is sorted, if-bound states before floating ones.
    sk.sk_states
        .get(&**rd)
        .iter()
        .map(|si| &si.si_st)
        .find(|st| {
            if usize::from(st.timeout()) == PFTM_PURGE || !here(st) {
                return false;
            }
            let k = |i: usize| st.key[i].get();
            if k(PF_SK_WIRE).map(|k| k.af) == k(PF_SK_STACK).map(|k| k.af) {
                k(side).is_some_and(|k| core::ptr::eq(&raw const **k, sk))
            } else {
                // af-to creates a state for an incoming connection and then forces the
                // forwarding without creating an outgoing one: the one state covers both
                // sides of the stack, and only on the way in.
                pd.dir == PF_IN
            }
        })
}

/// `PF_REVERSED_KEY(st->key, af)`: a packet of family `af` comes from the stack side of the
/// af-to state `st`.
pub(super) fn pf_reversed_key(st: &PfState, af: u8) -> bool {
    let k = |i: usize| st.key[i].get().map(|k| k.af);
    k(PF_SK_WIRE) != k(PF_SK_STACK) && k(PF_SK_WIRE) != Some(af)
}

/// Whether the packet `pd` of `st` goes the way of the state's first. The stack side of an
/// af-to state comes in as the wire side does: its family tells it.
pub(super) fn forward(st: &PfState, pd: &PfPdesc<'_>) -> bool {
    (pd.dir == st.conf.direction) != pf_reversed_key(st, pd.af)
}

/// The two peers of a state as one of its packets has them: the one that sent it and the one
/// it goes to, with the names `pf_set_protostate` knows them by.
struct Peers<'a> {
    src: &'a PfStatePeer,
    dst: &'a PfStatePeer,
    psrc: i32,
    pdst: i32,
}

impl<'a> Peers<'a> {
    /// The peers of a packet that goes the way of the state's first (`fwd`), or the other way.
    fn of(st: &'a PfState, fwd: bool) -> Self {
        if fwd {
            Self {
                src: &st.src,
                dst: &st.dst,
                psrc: PF_PEER_SRC,
                pdst: PF_PEER_DST,
            }
        } else {
            Self {
                src: &st.dst,
                dst: &st.src,
                psrc: PF_PEER_DST,
                pdst: PF_PEER_SRC,
            }
        }
    }

    /// The TCP states of the two, the sender's first (`TCPS_*`).
    fn tcp(&self) -> (i32, i32) {
        let s = |p: &PfStatePeer| i32::from(p.state.get());
        (s(self.src), s(self.dst))
    }
}

/// `pf_set_protostate` of a `TCPS_*`.
fn set_tcp(st: &PfState, which: i32, state: i32) {
    pf_set_protostate(st, which, state as u8);
}

/// The timeout a TCP state has by what its peers have sent (its `PFTM_TCP_*`).
fn tcp_expiry(st: &PfState, p: &Peers<'_>) {
    st.expire.set(getuptime() as i32);
    let (src, dst) = p.tcp();
    let both = |s: i32| src >= s && dst >= s;
    let to = if both(TCPS_FIN_WAIT_2) {
        PFTM_TCP_CLOSED
    } else if both(TCPS_CLOSING) {
        PFTM_TCP_FIN_WAIT
    } else if !both(TCPS_ESTABLISHED) {
        PFTM_TCP_OPENING
    } else if src >= TCPS_CLOSING || dst >= TCPS_CLOSING {
        PFTM_TCP_CLOSING
    } else {
        PFTM_TCP_ESTABLISHED
    };
    pf_update_state_timeout(st, to as u8);
}

/// The verdict `a`, for the reason `x`.
pub(super) fn refuse(reason: &mut u16, x: u16, a: u8) -> u8 {
    reason_set(Some(reason), x);
    a
}

/// A TCP segment as the window test reads it: its numbers in host order, moved back by the
/// peers' modulation, and eased for the segments that carry no data or no valid ACK.
struct Seg {
    /// `th_flags`.
    flags: u8,
    /// `win`, without the scale in a SYN that offers one.
    win: u16,
    /// `sws`: the sender's window scale.
    sws: u8,
    /// `dws`: the receiver's.
    dws: u8,
    /// `seq`.
    seq: u32,
    /// `orig_seq`: as sent.
    orig_seq: u32,
    /// `end`: the number after the segment.
    end: u32,
    /// `data_end`: after its data, its FIN not counted.
    data_end: u32,
    /// `ack`.
    ack: u32,
    /// `orig_ack`: before it is eased.
    orig_ack: u32,
    /// The ACK as its sender has it, moved back by nothing.
    sent_ack: u32,
    /// `ackskew`: how far the ACK is behind what the receiver has sent.
    ackskew: i32,
}

impl Seg {
    /// `seq`'s lower bound: not more than one of the receiver's windows back.
    fn window_back(&self, p: &Peers<'_>) -> u32 {
        let win = u32::from(p.dst.max_win.get()) << self.dws;
        p.src.seqlo.get().wrapping_sub(win)
    }

    /// Whether the segment is inside the connection's window: bit 0, its last octet inside the
    /// other's window space; bit 1, a retransmission of not more than one window back; bit 2,
    /// an ACK of not more than one reassembled fragment backwards; bit 3, of not more than one
    /// window forward. All four are needed.
    fn window(&self, p: &Peers<'_>) -> u8 {
        u8::from(seq_geq(p.src.seqhi.get(), self.data_end))
            | u8::from(seq_geq(self.seq, self.window_back(p))) << 1
            | u8::from(self.ackskew >= -MAXACKWINDOW) << 2
            // The C's `int` shift, whose bits these are.
            | u8::from(self.ackskew <= MAXACKWINDOW << self.sws) << 3
    }

    /// Whether the segment is no RST, or one whose sequence number is the expected one or next
    /// to it, or in the window when its ACK is a perfect match.
    fn rst_is_exact(&self, p: &Peers<'_>) -> bool {
        let (seq, lo) = (self.orig_seq, p.src.seqlo.get());
        self.flags & TH_RST == 0
            || seq == lo
            || seq == lo.wrapping_add(1)
            || seq.wrapping_add(1) == lo
            || (seq_geq(seq, self.window_back(p))
                && seq_leq(seq, lo.wrapping_add(1))
                && self.orig_ack == p.dst.seqlo.get()
                && self.flags & (TH_ACK | TH_RST) == TH_ACK | TH_RST)
    }

    /// The window test.
    fn fits(&self, p: &Peers<'_>) -> bool {
        self.window(p) == 0b1111 && self.rst_is_exact(p)
    }

    /// The looser test of a connection that is not established yet or is over: within
    /// `MAXACKWINDOW` forward of the packet that began it (bit 0) and backward (bit 1).
    fn near(&self, p: &Peers<'_>) -> u8 {
        let max = MAXACKWINDOW as u32;
        u8::from(seq_geq(p.src.seqhi.get().wrapping_add(max), self.data_end))
            | u8::from(seq_geq(self.seq, p.src.seqlo.get().wrapping_sub(max))) << 1
    }

    /// The peers after a segment that passed: the sender's largest window, its sequence
    /// number, and how far the other end can send.
    fn slide(&self, p: &Peers<'_>) {
        // update max window
        if p.src.max_win.get() < self.win {
            p.src.max_win.set(self.win);
        }
        // synchronize sequencing
        if seq_gt(self.end, p.src.seqlo.get()) {
            p.src.seqlo.set(self.end);
        }
        // slide the window of what the other end can send
        let win = u32::from(self.win) << self.sws;
        if seq_geq(self.ack.wrapping_add(win), p.dst.seqhi.get()) {
            p.dst.seqhi.set(self.ack.wrapping_add(win.max(1)));
        }
    }
}

/// What pf's debug lines say of a segment that did not pass the window test.
struct SegLine<'a>(&'a Seg, &'a PfState, &'a PfPdesc<'a>);

impl fmt::Display for SegLine<'_> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let Self(s, st, pd) = self;
        write!(
            f,
            "{}{} seq={} ({}) ack={} len={} ackskew={} pkts={}:{} dir={},{}",
            pf_print_state(st),
            PfTcpFlags(s.flags),
            s.seq,
            s.orig_seq,
            s.ack,
            pd.p_len,
            s.ackskew,
            st.packets[0].get(),
            st.packets[1].get(),
            if pd.dir == PF_IN { "in" } else { "out" },
            if pd.dir == st.conf.direction {
                "fwd"
            } else {
                "rev"
            },
        )
    }
}

/// The first segment of its peer: the peer's numbers begin at it. `s` has the segment's own,
/// and is given its ACK moved back by the other's modulation, its ends and, from a SYN that
/// offers a window scale, the scales. `None` without memory for the peer's scrub record.
fn first_segment(
    pd: &mut PfPdesc<'_>,
    st: &PfState,
    p: &Peers<'_>,
    s: &mut Seg,
    copyback: &mut bool,
) -> Option<()> {
    let (src, dst) = (p.src, p.dst);
    if (st.state_flags() & PFSTATE_SCRUB_TCP != 0 || dst.scrub.is_set()) && !src.scrub.is_set() {
        pf_normalize_tcp_init(pd, src).ok()?;
    }

    // Deferred generation of sequence number modulator
    if dst.seqdiff.get() != 0 && src.seqdiff.get() == 0 {
        // use random iss for the TCP server
        let diff = loop {
            match arc4random().wrapping_sub(s.seq) {
                0 => {}
                d => break d,
            }
        };
        src.seqdiff.set(diff);
        s.ack = s.ack.wrapping_sub(dst.seqdiff.get());
        modulate(pd, s, diff, copyback);
    }

    s.end = s.seq.wrapping_add(pd.p_len);
    if s.flags & TH_SYN != 0 {
        s.end = s.end.wrapping_add(1);
        let dscale = dst.wscale.get();
        if dscale & PF_WSCALE_FLAG != 0 {
            let scale = pf_get_wscale(pd);
            src.wscale.set(scale);
            if scale & PF_WSCALE_FLAG != 0 {
                // Remove scale factor from initial window
                s.sws = scale & PF_WSCALE_MASK;
                s.win = ((u32::from(s.win) + (1 << s.sws) - 1) >> s.sws) as u16;
                s.dws = dscale & PF_WSCALE_MASK;
            } else {
                // fixup other window
                let win = u32::from(dst.max_win.get()) << (dscale & PF_WSCALE_MASK);
                // At most `TCP_MAXWIN`: it fits.
                dst.max_win.set(win.min(TCP_MAXWIN) as u16);
                // in case of a retrans SYN|ACK
                dst.wscale.set(0);
            }
        }
    }
    s.data_end = s.end;
    if s.flags & TH_FIN != 0 {
        s.end = s.end.wrapping_add(1);
    }

    src.seqlo.set(s.seq);
    if i32::from(src.state.get()) < TCPS_SYN_SENT {
        set_tcp(st, p.psrc, TCPS_SYN_SENT);
    }

    // May need to slide the window (seqhi may have been set by the crappy stack check or if we
    // picked up the connection after establishment).
    let win = u32::from(dst.max_win.get()) << s.dws;
    let hi = s.end.wrapping_add(win.max(1));
    if src.seqhi.get() == 1 || seq_geq(hi, src.seqhi.get()) {
        src.seqhi.set(hi);
    }
    if s.win > src.max_win.get() {
        src.max_win.set(s.win);
    }
    Some(())
}

/// The segment's numbers moved in its header: the sequence number by its sender's `diff`, the
/// ACK to `s.ack`, which is already moved back.
fn modulate(pd: &mut PfPdesc<'_>, s: &Seg, diff: u32, copyback: &mut bool) {
    pf_patch_32(pd, TH_SEQ, htonl(s.seq.wrapping_add(diff)));
    pf_patch_32(pd, TH_ACKNO, htonl(s.ack));
    *copyback = true;
}

/// `pf_tcp_track_full`: the TCP segment `pd` against the sequence numbers and windows of its
/// connection `st`, which it moves on (Guido van Rooij's algorithm:
/// <http://www.madison-gurkha.com/publications/tcp_filtering/tcp_filtering.ps>). `reverse`: it
/// comes from the stack side of an af-to state. `copyback` is set when the header must go back
/// into the packet. `PF_DROP`, with the reason, for a segment outside the window, and for one
/// that establishes a connection too many of its source.
pub fn pf_tcp_track_full(
    pd: &mut PfPdesc<'_>,
    st: &PfState,
    reason: &mut u16,
    copyback: &mut bool,
    reverse: bool,
) -> u8 {
    let th = *pd.tcp();
    let flags = th.th_flags;
    let p = Peers::of(st, (pd.dir == st.conf.direction) != reverse);
    let (src, dst) = (p.src, p.dst);

    let (sws, dws) = match (src.wscale.get(), dst.wscale.get()) {
        (s, d) if s != 0 && d != 0 && flags & TH_SYN == 0 => {
            (s & PF_WSCALE_MASK, d & PF_WSCALE_MASK)
        }
        _ => (0, 0),
    };
    let seq = ntohl(th.th_seq);
    let mut s = Seg {
        flags,
        win: ntohs(th.th_win),
        sws,
        dws,
        seq,
        orig_seq: seq,
        end: seq,
        data_end: seq,
        ack: ntohl(th.th_ack),
        orig_ack: 0,
        sent_ack: ntohl(th.th_ack),
        ackskew: 0,
    };

    if src.seqlo.get() == 0 {
        // First packet from this end. Set its state
        if first_segment(pd, st, &p, &mut s, copyback).is_none() {
            return refuse(reason, PFRES_MEMORY, PF_DROP);
        }
    } else {
        s.ack = s.ack.wrapping_sub(dst.seqdiff.get());
        let diff = src.seqdiff.get();
        if diff != 0 {
            // Modulate sequence numbers
            modulate(pd, &s, diff, copyback);
        }
        s.data_end = seq
            .wrapping_add(pd.p_len)
            .wrapping_add(u32::from(flags & TH_SYN != 0));
        s.end = s.data_end.wrapping_add(u32::from(flags & TH_FIN != 0));
    }
    s.orig_ack = s.ack;

    // Without an ACK it passes the ack skew check. Many stacks (ours included) set the ACK
    // number in a FIN|ACK if the SYN times out (no sequence to ACK), and broken ones do not
    // set it.
    if flags & TH_ACK == 0
        || (s.ack == 0 && flags & TH_RST != 0)
        || i32::from(dst.state.get()) < TCPS_SYN_SENT
    {
        s.ack = dst.seqlo.get();
    }
    if s.seq == s.end {
        // Ease sequencing restrictions on no data packets
        s.seq = src.seqlo.get();
        (s.end, s.data_end) = (s.seq, s.seq);
    }
    s.ackskew = dst.seqlo.get().wrapping_sub(s.ack) as i32;

    // The sequence numbers in any SACK options are demodulated, never validated: a stack that
    // checks the option's length has nothing to fear from a bad SACK, and nobody who spoofs
    // into a connection needs one.
    if dst.seqdiff.get() != 0
        && usize::from(th.th_off()) << 2 > size_of::<Tcphdr>()
        && pf_modulate_sack(pd, dst)
    {
        *copyback = true;
    }

    let over = |s: i32| s >= TCPS_FIN_WAIT_2;
    let (sstate, dstate) = p.tcp();
    if s.fits(&p) {
        if (dst.scrub.is_set() || src.scrub.is_set())
            && pf_normalize_tcp_stateful(pd, reason, st, src, dst, copyback) != PF_PASS
        {
            return PF_DROP;
        }
        s.slide(&p);
        if !establish(st, &p, flags) {
            return refuse(reason, PFRES_SRCLIMIT, PF_DROP);
        }
        tcp_expiry(st, &p);
        PF_PASS
    } else if (dstate < TCPS_SYN_SENT || over(dstate) || over(sstate)) && s.near(&p) == 0b11 {
        // This handles three situations: stupid stacks shotgun SYNs before their peer replies;
        // pf catches an already established stream (the firewall rebooted, the state table was
        // flushed, routes changed...); packets get funky immediately after the connection
        // closes (Solaris' spurious ACK|FINs that web servers like to spew after a close).
        //
        // Packet floods are caught here too, so the timeout is not updated, which mitigates
        // their damage and lets the same code handle awkward establishment and a loosened
        // connection close. In the establishment case, a correct peer response validates the
        // connection, goes through the normal state code and keeps updating the timeout.
        dpfprintf(
            LOG_NOTICE,
            format_args!("loose state match: {}", SegLine(&s, st, pd)),
        );
        if (dst.scrub.is_set() || src.scrub.is_set())
            && pf_normalize_tcp_stateful(pd, reason, st, src, dst, copyback) != PF_PASS
        {
            return PF_DROP;
        }
        s.slide(&p);

        // `dst`'s state cannot be set here: this could be a shotgunned SYN and not an already
        // established connection.
        if flags & TH_FIN != 0 && i32::from(src.state.get()) < TCPS_CLOSING {
            set_tcp(st, p.psrc, TCPS_CLOSING);
        }
        if flags & TH_RST != 0 {
            set_tcp(st, PF_PEER_BOTH, TCPS_TIME_WAIT);
        }
        PF_PASS
    } else {
        bad_segment(pd, st, reason, &p, &s);
        refuse(reason, PFRES_BADSTATE, PF_DROP)
    }
}

/// The peers' TCP states after a segment of `flags` in the window; `false` when the connection
/// that it establishes is over a limit of its source ([`pf_src_connlimit`]).
fn establish(st: &PfState, p: &Peers<'_>, flags: u8) -> bool {
    begin_or_close(st, p, flags);
    if flags & TH_ACK != 0 {
        let (src, dst) = p.tcp();
        if dst == TCPS_SYN_SENT {
            set_tcp(st, p.pdst, TCPS_ESTABLISHED);
            if src == TCPS_ESTABLISHED && pf_src_connlimit(st) {
                return false;
            }
        } else if dst == TCPS_CLOSING {
            set_tcp(st, p.pdst, TCPS_FIN_WAIT_2);
        }
    }
    if flags & TH_RST != 0 {
        set_tcp(st, PF_PEER_BOTH, TCPS_TIME_WAIT);
    }
    true
}

/// The sender's TCP state after a SYN or a FIN.
fn begin_or_close(st: &PfState, p: &Peers<'_>, flags: u8) {
    if flags & TH_SYN != 0 && i32::from(p.src.state.get()) < TCPS_SYN_SENT {
        set_tcp(st, p.psrc, TCPS_SYN_SENT);
    }
    if flags & TH_FIN != 0 && i32::from(p.src.state.get()) < TCPS_CLOSING {
        set_tcp(st, p.psrc, TCPS_CLOSING);
    }
}

/// A segment out of its connection's window: during the handshake it is answered with a RST,
/// and its sender's numbers begin again.
fn bad_segment(pd: &PfPdesc<'_>, st: &PfState, reason: &mut u16, p: &Peers<'_>, s: &Seg) {
    if p.tcp() == (TCPS_SYN_SENT, TCPS_SYN_SENT) {
        // Send RST for state mismatches during handshake
        if s.flags & TH_RST == 0 {
            let t = PfTcpSeg {
                seq: s.sent_ack,
                flags: TH_RST,
                ttl: st.rule.wire.return_ttl,
                tag: true,
                ..answer(pd)
            };
            pf_send_tcp(Some(&st.rule), &t, Some(reason));
        }
        p.src.seqlo.set(0);
        p.src.seqhi.set(1);
        p.src.max_win.set(1);
        return;
    }
    let (window, near) = (s.window(p), s.near(p));
    let fail = |bits: u8, bit: u8, c: char| if bits & 1 << bit != 0 { ' ' } else { c };
    dpfprintf(
        LOG_NOTICE,
        format_args!(
            "BAD state: {}\npf: State failure on: {} {} {} {} | {} {}",
            SegLine(s, st, pd),
            fail(window, 0, '1'),
            fail(window, 1, '2'),
            fail(window, 2, '3'),
            fail(window, 3, '4'),
            fail(near, 0, '5'),
            fail(near, 1, '6'),
        ),
    );
}

/// The addresses, ports and routing domain of an answer to the segment `pd`.
fn answer(pd: &PfPdesc<'_>) -> PfTcpSeg {
    let th = pd.tcp();
    PfTcpSeg {
        af: pd.af,
        saddr: pd.ld_addr(pd.dst),
        daddr: pd.ld_addr(pd.src),
        sport: th.th_dport,
        dport: th.th_sport,
        rdom: u32::from(pd.rdomain),
        ..PfTcpSeg::default()
    }
}

/// `pf_tcp_track_sloppy`: the TCP segment `pd` moves its connection `st` on by its flags
/// alone. `PF_DROP`, with the reason, when it establishes a connection too many of its source.
pub fn pf_tcp_track_sloppy(pd: &PfPdesc<'_>, st: &PfState, reason: &mut u16) -> u8 {
    let flags = pd.tcp().th_flags;
    let p = Peers::of(st, forward(st, pd));

    begin_or_close(st, &p, flags);
    if flags & TH_ACK != 0 {
        let (src, dst) = p.tcp();
        let mut over = false;
        if dst == TCPS_SYN_SENT {
            set_tcp(st, p.pdst, TCPS_ESTABLISHED);
            over = src == TCPS_ESTABLISHED && pf_src_connlimit(st);
        } else if dst == TCPS_CLOSING {
            set_tcp(st, p.pdst, TCPS_FIN_WAIT_2);
        } else if src == TCPS_SYN_SENT && dst < TCPS_SYN_SENT {
            // Only one half of the connection is seen: an ACK after the initial SYN, without
            // ever a packet from the destination, establishes it.
            set_tcp(st, PF_PEER_BOTH, TCPS_ESTABLISHED);
            over = pf_src_connlimit(st);
        } else if src == TCPS_CLOSING && dst == TCPS_ESTABLISHED && p.dst.seqlo.get() == 0 {
            // The closing of half connections, whose full bidirectional FIN/ACK+ACK handshake
            // is not seen.
            set_tcp(st, p.pdst, TCPS_CLOSING);
        }
        if over {
            return refuse(reason, PFRES_SRCLIMIT, PF_DROP);
        }
    }
    if flags & TH_RST != 0 {
        set_tcp(st, PF_PEER_BOTH, TCPS_TIME_WAIT);
    }
    tcp_expiry(st, &p);
    PF_PASS
}

/// `pf_synproxy`: the handshake of the connection `st` that pf makes for its server: the
/// client's first (`PF_TCPS_PROXY_SRC`), then its own with the server (`PF_TCPS_PROXY_DST`).
/// `PF_SYNPROXY_DROP` for a segment that this uses up, `PF_DROP` for one that has no place in
/// it, both with the reason; `PF_PASS` once the connection is the two hosts' own.
pub fn pf_synproxy(pd: &PfPdesc<'_>, st: &PfState, reason: &mut u16) -> u8 {
    if !matches!(st.src.state.get(), PF_TCPS_PROXY_SRC | PF_TCPS_PROXY_DST) {
        return PF_PASS;
    }
    let th = pd.tcp();
    let (flags, seq, ack) = (th.th_flags, ntohl(th.th_seq), ntohl(th.th_ack));
    let fwd = forward(st, pd);
    let (src, dst) = (&st.src, &st.dst);
    let rule = Some(&*st.rule);
    // The client's ACK of pf's SYN|ACK, with exactly the numbers of the two SYNs.
    let completes =
        ack == src.seqhi.get().wrapping_add(1) && seq == src.seqlo.get().wrapping_add(1);

    if st.src.state.get() == PF_TCPS_PROXY_SRC {
        if !fwd {
            return refuse(reason, PFRES_SYNPROXY, PF_SYNPROXY_DROP);
        }
        if flags & TH_SYN != 0 {
            if seq != src.seqlo.get() {
                return refuse(reason, PFRES_SYNPROXY, PF_DROP);
            }
            let t = PfTcpSeg {
                seq: src.seqhi.get(),
                ack: seq.wrapping_add(1),
                flags: TH_SYN | TH_ACK,
                mss: src.mss.get(),
                tag: true,
                ..answer(pd)
            };
            pf_send_tcp(rule, &t, Some(reason));
            return refuse(reason, PFRES_SYNPROXY, PF_SYNPROXY_DROP);
        }
        if flags & (TH_ACK | TH_RST | TH_FIN) != TH_ACK || !completes {
            return refuse(reason, PFRES_SYNPROXY, PF_DROP);
        }
        if pf_src_connlimit(st) {
            return refuse(reason, PFRES_SRCLIMIT, PF_DROP);
        }
        pf_set_protostate(st, PF_PEER_SRC, PF_TCPS_PROXY_DST);
    }

    if fwd {
        if flags & (TH_SYN | TH_ACK) != TH_ACK || !completes {
            return refuse(reason, PFRES_SYNPROXY, PF_DROP);
        }
        src.max_win.set(ntohs(th.th_win).max(1));
        if dst.seqhi.get() == 1 {
            dst.seqhi.set(arc4random());
        }
        if let Some(t) = to_far_side(pd, st) {
            let t = PfTcpSeg {
                seq: dst.seqhi.get(),
                flags: TH_SYN,
                mss: src.mss.get(),
                rtag: st.conf.tag,
                ..t
            };
            pf_send_tcp(rule, &t, Some(reason));
        }
        return refuse(reason, PFRES_SYNPROXY, PF_SYNPROXY_DROP);
    }

    // The server's SYN|ACK.
    if flags & (TH_SYN | TH_ACK) != TH_SYN | TH_ACK || ack != dst.seqhi.get().wrapping_add(1) {
        return refuse(reason, PFRES_SYNPROXY, PF_DROP);
    }
    dst.max_win.set(ntohs(th.th_win).max(1));
    dst.seqlo.set(seq);
    let t = PfTcpSeg {
        seq: ack,
        ack: seq.wrapping_add(1),
        flags: TH_ACK,
        win: src.max_win.get(),
        // The state's other side, of the other family, came in: nothing goes out by it.
        tag: pf_reversed_key(st, pd.af),
        rtag: st.conf.tag,
        ..answer(pd)
    };
    pf_send_tcp(rule, &t, Some(reason));
    if let Some(t) = to_far_side(pd, st) {
        let t = PfTcpSeg {
            seq: src.seqhi.get().wrapping_add(1),
            ack: src.seqlo.get().wrapping_add(1),
            flags: TH_ACK,
            win: dst.max_win.get(),
            tag: true,
            ..t
        };
        pf_send_tcp(rule, &t, Some(reason));
    }
    // From here each side's numbers are moved by what pf chose for the other.
    src.seqdiff
        .set(dst.seqhi.get().wrapping_sub(src.seqlo.get()));
    dst.seqdiff
        .set(src.seqhi.get().wrapping_sub(dst.seqlo.get()));
    src.seqhi
        .set(src.seqlo.get().wrapping_add(u32::from(dst.max_win.get())));
    dst.seqhi
        .set(dst.seqlo.get().wrapping_add(u32::from(src.max_win.get())));
    src.wscale.set(0);
    dst.wscale.set(0);
    set_tcp(st, PF_PEER_BOTH, TCPS_ESTABLISHED);
    refuse(reason, PFRES_SYNPROXY, PF_SYNPROXY_DROP)
}

/// The key of `st` on the far side of the packet `pd`, and which of its addresses and ports the
/// packet goes on from and to: the other two in a key of the other family, which is that of a
/// packet that comes in on that side.
pub(super) fn far_key<'a>(
    pd: &PfPdesc<'_>,
    st: &'a PfState,
) -> Option<(&'a PfStateKeyRef, usize, usize)> {
    let (sidx, didx) = (usize::from(pd.sidx), usize::from(pd.didx));
    let side = if pf_reversed_key(st, pd.af) {
        sidx
    } else {
        didx
    };
    let nk = st.key.get(side)?.get()?;
    Some(if pd.af == nk.af {
        (nk, sidx, didx)
    } else {
        (nk, didx, sidx)
    })
}

/// The family, addresses, ports and routing domain of a segment that pf sends on the way of the
/// packet `pd`, as the key of `st` on the packet's far side has them; one that goes on in the
/// other family is marked as pf's own.
fn to_far_side(pd: &PfPdesc<'_>, st: &PfState) -> Option<PfTcpSeg> {
    let (sk, sidx, didx) = far_key(pd, st)?;
    Some(PfTcpSeg {
        af: sk.af,
        saddr: sk.addr[sidx],
        daddr: sk.addr[didx],
        sport: sk.port[sidx],
        dport: sk.port[didx],
        rdom: u32::from(sk.rdomain),
        tag: pd.af != sk.af,
        ..PfTcpSeg::default()
    })
}

/// A packet of UDP, or of a protocol without a state of its own: the sender has sent one
/// (`single`), and a receiver that had sent one is answered (`multiple`); the timeouts are
/// those of a connection with one of them, or with both answered.
fn track_simple(st: &PfState, p: &Peers<'_>, single: u8, multiple: u8, timeouts: [usize; 2]) {
    // update states
    if p.src.state.get() < single {
        pf_set_protostate(st, p.psrc, single);
    }
    if p.dst.state.get() == single {
        pf_set_protostate(st, p.pdst, multiple);
    }

    // update expire time
    st.expire.set(getuptime() as i32);
    let answered = p.src.state.get() == multiple && p.dst.state.get() == multiple;
    pf_update_state_timeout(st, timeouts[usize::from(answered)] as u8);
}

/// The packet `pd`'s addresses, ports and routing domain as `st` translates them: written in
/// it, or, for a state of two families, left in the descriptor for `pf_translate_af`; whether
/// the family changes. Nothing for a state with one key.
fn translate(pd: &mut PfPdesc<'_>, st: &PfState, copyback: &mut bool) -> Option<bool> {
    let keys = [st.key[0].get()?, st.key[1].get()?];
    if PoolArc::ptr_eq(keys[PF_SK_WIRE], keys[PF_SK_STACK]) {
        return Some(false);
    }
    let (nk, sidx, didx) = far_key(pd, st)?;
    let afto = pd.af != nk.af;
    let (src, dst) = (pd.src, pd.dst);
    if afto {
        pf_addrcpy(&mut pd.nsaddr, &nk.addr[sidx], nk.af);
        pf_addrcpy(&mut pd.ndaddr, &nk.addr[didx], nk.af);
        pd.naf = nk.af;
    } else {
        pd.make_writable().ok()?;
        pf_translate_a(pd, src, &nk.addr[sidx]);
    }
    if pd.sport != PfLoc::None {
        pf_patch_16(pd, pd.sport, nk.port[sidx]);
    }
    if afto || pf_aneq(&pd.ld_addr(dst), &nk.addr[didx], pd.af) || pd.rdomain != nk.rdomain {
        pd.destchg = 1;
    }
    if !afto {
        pf_translate_a(pd, dst, &nk.addr[didx]);
    }
    if pd.dport != PfLoc::None {
        pf_patch_16(pd, pd.dport, nk.port[didx]);
    }
    if let Some(m) = &pd.m {
        m.m_pkthdr().ph_rtableid.set(u32::from(nk.rdomain));
    }
    *copyback = true;
    Some(afto)
}

/// `pf_test_state`: the packet `pd` of the state `*stp` moves it on and is translated as the
/// state says. `PF_AFRT` when it goes on in the other family; `PF_DROP` for a segment its
/// connection has no place for, and, `*stp` then given up, for a SYN of a connection that is
/// over: the rules may make another state for it. Called with none of pf's locks held.
pub fn pf_test_state(pd: &mut PfPdesc<'_>, stp: &mut Option<PfStateRef>, reason: &mut u16) -> u8 {
    let Some(st) = stp.as_ref() else {
        return PF_DROP;
    };
    let p = Peers::of(st, forward(st, pd));
    let mut copyback = false;

    match i32::from(pd.virtual_proto) {
        IPPROTO_TCP => {
            let action = pf_synproxy(pd, st, reason);
            if action != PF_PASS {
                return action;
            }
            let flags = pd.tcp().th_flags;
            if flags & (TH_SYN | TH_ACK) == TH_SYN {
                let (src, dst) = p.tcp();
                if dst >= TCPS_FIN_WAIT_2 && src >= TCPS_FIN_WAIT_2 {
                    dpfprintf(
                        LOG_NOTICE,
                        format_args!("state reuse {}{}", pf_print_state(st), PfTcpFlags(flags)),
                    );
                    // XXX make sure it's the same direction ??
                    pf_update_state_timeout(st, PFTM_PURGE as u8);
                    *stp = None;
                    return PF_DROP;
                }
                if dst >= TCPS_ESTABLISHED && src >= TCPS_ESTABLISHED {
                    // A SYN that matches an existing state: typically the sender boots up after
                    // a sudden panic, and certain protocols (NFSv3) always use the same ports.
                    // A challenge ACK lets all parties (firewall and peers) get in sync again.
                    pf_send_challenge_ack(pd, st, p.src, p.dst, Some(reason));
                    return PF_DROP;
                }
            }
            let action = if st.state_flags() & PFSTATE_SLOPPY != 0 {
                pf_tcp_track_sloppy(pd, st, reason)
            } else {
                let reverse = pf_reversed_key(st, pd.af);
                pf_tcp_track_full(pd, st, reason, &mut copyback, reverse)
            };
            if action == PF_DROP {
                return PF_DROP;
            }
        }
        IPPROTO_UDP => track_simple(
            st,
            &p,
            PFUDPS_SINGLE,
            PFUDPS_MULTIPLE,
            [PFTM_UDP_SINGLE, PFTM_UDP_MULTIPLE],
        ),
        _ => track_simple(
            st,
            &p,
            PFOTHERS_SINGLE,
            PFOTHERS_MULTIPLE,
            [PFTM_OTHER_SINGLE, PFTM_OTHER_MULTIPLE],
        ),
    }

    // translate source/destination address, if necessary
    let Some(afto) = translate(pd, st, &mut copyback) else {
        return refuse(reason, PFRES_MEMORY, PF_DROP);
    };
    if copyback && write_back(pd).is_none() {
        return refuse(reason, PFRES_MEMORY, PF_DROP);
    }
    if afto { PF_AFRT } else { PF_PASS }
}

/// The protocol header of `pd` written back into the packet; `None` without an mbuf for it.
pub(super) fn write_back(pd: &mut PfPdesc<'_>) -> Option<()> {
    if pd.hdrlen == 0 {
        return Some(());
    }
    let hdr = pd.hdr.bytes().get(..pd.hdrlen as usize)?;
    m_copyback(pd.m.as_mut()?, pd.off as i32, hdr, M_DONTWAIT).ok()
}
/* </CODE> */

/* <TESTS> */
#[cfg(test)]
mod tests {
    use std::vec::Vec;

    use hal::ds::owned::OwnedList;
    use hal::mem::pool::PR_NOWAIT;
    use sysdefs::net::pfvar::{PF_SN_NONE, PFRES_TS, PFTM_TCP_FIRST_PACKET, PfAddr, PfRuleWire};
    use sysdefs::net::socket::{AF_INET, AF_INET6};
    use sysdefs::netinet::tcp::TH_PUSH;
    use sysdefs::netinet::tcp_fsm::TCPS_CLOSED;

    use super::*;
    use crate::net::mbuf::{M_COPYALL, MbufBox, PF_TAG_GENERATED, m_copym, ml_dequeue};
    use crate::net::pf::hdr::pf_setup_pdesc;
    use crate::net::pf::link::testinp::{self, TestInp};
    use crate::net::pf::link::{pf_mbuf_link_inpcb, pf_mbuf_link_state_key};
    use crate::net::pf::pd::testpd::{self, TCP, UDP, cksum, contents, ip, mbuf, port};
    use crate::net::pf::pfvar::{
        PF_SN_ITEM_PL, PF_STATE_SCRUB_PL, PfRuleRef, PfSnHead, PfSnItem, PfiKifRef,
    };
    use crate::net::pf::pfvar_priv::{
        PF_INP, PF_STATE_PL, PfStateConf, PfStateHandles, pf_lock, pf_state_read, testpf,
    };
    use crate::net::pf::purge::teststate::{self, end_all, insert, none, remove};
    use crate::net::pf::src_node::{pf_insert_src_node, pf_remove_src_node};
    use crate::net::pf::state::{pf_alloc_state_key, pf_test_reset};
    use crate::netinet::in_pcb::testinet;
    use crate::netinet::ip_input::ip_send_test_take;
    use crate::netinet6::ip6_input::ip6_send_test_take;
    use crate::testutil::fail_pool;

    const A4: [u8; 16] = [192, 168, 1, 5, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0];
    const B4: [u8; 16] = [10, 0, 0, 1, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0];
    const N4: [u8; 16] = [203, 0, 113, 5, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0];
    const A6: [u8; 16] = [0x20, 1, 0xd, 0xb8, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 5];
    const B6: [u8; 16] = [0x20, 1, 0xd, 0xb8, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1];
    /// The client's port and the server's.
    const PA: u16 = 40000;
    const PB: u16 = 80;

    /// The pf tests' turn, with no state anywhere and nothing sent.
    fn setup() -> testpd::Setup {
        let s = testpd::setup();
        pf_test_reset();
        none();
        drop((ip_send_test_take(), ip6_send_test_take()));
        s
    }

    /// The packets pf sent.
    fn sent() -> Vec<MbufBox> {
        let mut v = Vec::new();
        for mut ml in [ip_send_test_take(), ip6_send_test_take()] {
            v.extend(core::iter::from_fn(|| ml_dequeue(&mut ml)));
        }
        v
    }

    fn addr(b: &[u8; 16]) -> PfAddr {
        PfAddr { addr8: *b }
    }

    /// The key from `a`:`pa` to `b`:`pb`.
    fn key(af: u8, proto: u8, a: &[u8; 16], pa: u16, b: &[u8; 16], pb: u16) -> PfStateKeyCmp {
        PfStateKeyCmp {
            addr: [addr(a), addr(b)],
            port: [port(pa), port(pb)],
            af,
            proto,
            ..PfStateKeyCmp::default()
        }
    }

    fn made(k: &PfStateKeyCmp) -> PfStateKeyRef {
        pf_alloc_state_key(PR_NOWAIT, k).unwrap()
    }

    /// A segment's fields; its options and data are bytes.
    #[derive(Clone, Copy, Default)]
    struct T {
        seq: u32,
        ack: u32,
        flags: u8,
        win: u16,
        opts: &'static [u8],
        data: &'static [u8],
    }

    fn tcp(pa: u16, pb: u16, t: T) -> Vec<u8> {
        let mut b = Vec::new();
        b.extend(pa.to_be_bytes());
        b.extend(pb.to_be_bytes());
        b.extend(t.seq.to_be_bytes());
        b.extend(t.ack.to_be_bytes());
        b.extend([((20 + t.opts.len()) as u8) << 2, t.flags]);
        b.extend(t.win.to_be_bytes());
        b.extend([0; 4]);
        b.extend(t.opts);
        b.extend(t.data);
        b
    }

    fn describe(dir: u8, b: &[u8]) -> PfPdesc<'static> {
        let af = if b[0] >> 4 == 4 { AF_INET } else { AF_INET6 };
        let (v, pd) = pf_setup_pdesc(af, dir, None, mbuf(b, true), &mut 0);
        assert_eq!(v, PF_PASS);
        pd
    }

    /// Whether the transport checksum of the packet in `pd` is right.
    fn sum_is_right(pd: &PfPdesc<'_>) -> bool {
        cksum(pd.m.as_ref().unwrap(), pd.af, pd.proto, pd.off as usize) == 0
    }

    fn state_of(
        dir: u8,
        rule: PfRuleRef,
        kif: &PfiKifRef,
        flags: u16,
        nodes: OwnedList<PfSnHead>,
    ) -> PfStateRef {
        let conf = PfStateConf {
            direction: dir,
            tag: 9,
            ..PfStateConf::default()
        };
        let h = PfStateHandles {
            rule,
            anchor: None,
            natrule: None,
            kif: kif.clone(),
            match_rules: OwnedList::new(),
        };
        let first = PFTM_TCP_FIRST_PACKET as u8;
        let st = PF_STATE_PL
            .get_homed(PR_NOWAIT, || PfState::new(conf, h, first, flags))
            .unwrap();
        st.set_src_nodes(nodes);
        st
    }

    /// A connection from A to B through pf, which sees A's segments come in and B's go out, in
    /// a state of no table; as `pf_create_state` leaves it after A's SYN of sequence 1,000 and
    /// window 500.
    struct Conn {
        st: PfStateRef,
        af: u8,
    }

    impl Conn {
        fn new(af: u8, flags: u16) -> Self {
            Self::of(af, flags, PfRuleWire::zeroed())
        }

        fn of(af: u8, flags: u16, mut wire: PfRuleWire) -> Self {
            wire.return_ttl = 33;
            let rule = testpf::rule_of(wire, |_| {});
            let st = state_of(PF_IN, rule, &testpf::kif("em0"), flags, OwnedList::new());
            let (a, b) = hosts(af);
            let k = made(&key(af, TCP, a, PA, b, PB));
            assert!(st.key[PF_SK_WIRE].set(k.clone()).is_ok());
            assert!(st.key[PF_SK_STACK].set(k).is_ok());
            st.src.seqlo.set(1000);
            st.src.seqhi.set(1001);
            st.src.max_win.set(500);
            st.src.state.set(TCPS_SYN_SENT as u8);
            (st.dst.seqhi.set(1), st.dst.max_win.set(1));
            Self { st, af }
        }

        /// The same after the handshake: B's SYN|ACK of 5,000 and window 600, and A's ACK.
        fn established(af: u8, flags: u16) -> Self {
            let c = Self::new(af, flags);
            c.pass(false, syn_ack());
            c.pass(true, ack(1001, 5001));
            assert_eq!(c.tcp(), (TCPS_ESTABLISHED, TCPS_ESTABLISHED));
            c
        }

        /// The segment `t` of A (`a`) or of B, described.
        fn pd(&self, a: bool, t: T) -> PfPdesc<'static> {
            let (x, y) = hosts(self.af);
            if a {
                describe(PF_IN, &ip(self.af, TCP, x, y, &tcp(PA, PB, t)))
            } else {
                describe(PF_OUT, &ip(self.af, TCP, y, x, &tcp(PB, PA, t)))
            }
        }

        /// The verdict on a segment and its reason, no translation wanted.
        fn track(&self, a: bool, t: T) -> (u8, u16) {
            let mut pd = self.pd(a, t);
            let mut why = 0;
            let v = pf_test_state(&mut pd, &mut Some(self.st.clone()), &mut why);
            (v, why)
        }

        fn pass(&self, a: bool, t: T) {
            assert_eq!(self.track(a, t), (PF_PASS, 0));
        }

        fn bad(&self, a: bool, t: T) {
            assert_eq!(self.track(a, t), (PF_DROP, PFRES_BADSTATE));
        }

        fn tcp(&self) -> (i32, i32) {
            Peers::of(&self.st, true).tcp()
        }

        fn set(&self, src: i32, dst: i32) {
            self.st.src.state.set(src as u8);
            self.st.dst.state.set(dst as u8);
        }

        /// The numbers of the two peers: `seqlo`, `seqhi`, `max_win`.
        fn peers(&self) -> [(u32, u32, u16); 2] {
            [&self.st.src, &self.st.dst].map(|p| (p.seqlo.get(), p.seqhi.get(), p.max_win.get()))
        }

        fn timeout(&self) -> usize {
            usize::from(self.st.timeout())
        }
    }

    fn hosts(af: u8) -> (&'static [u8; 16], &'static [u8; 16]) {
        if af == AF_INET {
            (&A4, &B4)
        } else {
            (&A6, &B6)
        }
    }

    fn syn_ack() -> T {
        T {
            seq: 5000,
            ack: 1001,
            flags: TH_SYN | TH_ACK,
            win: 600,
            ..T::default()
        }
    }

    fn ack(seq: u32, ack: u32) -> T {
        T {
            seq,
            ack,
            flags: TH_ACK,
            win: 500,
            ..T::default()
        }
    }

    /// A lookup of the state of a packet on `kif`, under the state lock.
    fn find(pd: &mut PfPdesc<'_>, key: &PfStateKeyCmp) -> Option<PfStateRef> {
        let r = pf_state_read();
        let m = pd.m.take().unwrap();
        let st = pf_find_state::<TestInp>(&r, &m, pd, key);
        pd.m = Some(m);
        st
    }

    fn is(found: Option<&PfStateRef>, st: &PfStateRef) -> bool {
        found.is_some_and(|f| PoolArc::ptr_eq(f, st))
    }

    #[test]
    fn a_forwarded_packet_s_two_keys_are_opposites() {
        let _s = setup();
        let a = key(AF_INET, TCP, &A4, PA, &B4, PB);
        let b = key(AF_INET, TCP, &B4, PB, &A4, PA);
        let kif = testpf::kif("em0");
        let differ =
            |b: &PfStateKeyCmp| pf_compare_state_keys(&made(&a), &made(b), Some(&kif), PF_OUT);
        assert!(!differ(&b));
        assert!(differ(&a));
        for f in [
            |k: &mut PfStateKeyCmp| k.addr[0].addr8[0] ^= 1,
            |k: &mut PfStateKeyCmp| k.addr[1].addr8[3] ^= 1,
            |k: &mut PfStateKeyCmp| k.port[0] ^= 1,
            |k: &mut PfStateKeyCmp| k.port[1] ^= 1,
            |k: &mut PfStateKeyCmp| k.rdomain = 1,
            |k: &mut PfStateKeyCmp| k.proto = UDP,
            |k: &mut PfStateKeyCmp| k.af = AF_INET6,
        ] {
            let mut k = b;
            f(&mut k);
            assert!(differ(&k));
        }
        // An IPv4 address is its first word.
        let mut k = b;
        k.addr[0].addr8[9] = 7;
        assert!(!differ(&k));
    }

    /// A state is found on its key, by the side the packet is on, on its own interface or
    /// floating, and not once it is for the purge.
    #[test]
    fn a_packet_finds_its_state_by_its_side_and_its_interface() {
        let _s = setup();
        let (em0, em1) = (testpf::TreeKif::new("em0"), testpf::TreeKif::new("em1"));
        let wire = key(AF_INET, TCP, &A4, PA, &B4, PB);
        let stack = key(AF_INET, TCP, &N4, PA, &B4, PB);
        let bound = state_of(PF_IN, testpf::rule(), &em0, 0, OwnedList::new());
        insert(&bound, made(&wire), made(&stack)).unwrap();
        let bytes = ip(AF_INET, TCP, &A4, &B4, &tcp(PA, PB, T::default()));
        let look = |dir: u8, kif: &PfiKif, k: &PfStateKeyCmp| {
            let (v, mut pd) = pf_setup_pdesc(AF_INET, dir, Some(kif), mbuf(&bytes, true), &mut 0);
            assert_eq!(v, PF_PASS);
            find(&mut pd, k)
        };
        let searches = PF_STATUS.fcounters.read()[FCNT_STATE_SEARCH];
        assert!(is(look(PF_IN, &em0, &wire).as_ref(), &bound));
        assert!(is(look(PF_OUT, &em0, &stack).as_ref(), &bound));
        assert_eq!(PF_STATUS.fcounters.read()[FCNT_STATE_SEARCH], searches + 2);
        assert!(look(PF_IN, &em0, &stack).is_none(), "the other side's key");
        assert!(look(PF_OUT, &em0, &wire).is_none());
        assert!(look(PF_IN, &em1, &wire).is_none(), "another interface");
        assert!(look(PF_IN, &em0, &key(AF_INET, TCP, &A4, PA, &B4, 81)).is_none());

        // A floating state of the same keys is every interface's, after the bound one.
        let all = PFI_ALL.get().unwrap().clone();
        let floating = state_of(PF_IN, testpf::rule(), &all, 0, OwnedList::new());
        insert(&floating, made(&wire), made(&stack)).unwrap();
        assert!(is(look(PF_IN, &em0, &wire).as_ref(), &bound));
        assert!(is(look(PF_IN, &em1, &wire).as_ref(), &floating));
        pf_update_state_timeout(&bound, PFTM_PURGE as u8);
        assert!(is(look(PF_IN, &em0, &wire).as_ref(), &floating));
        pf_update_state_timeout(&floating, PFTM_PURGE as u8);
        assert!(look(PF_IN, &em0, &wire).is_none());
        assert_eq!((PoolArc::count(&bound), PoolArc::count(&floating)), (4, 4));
        end_all();
    }

    /// An af-to state is found by either of its keys, and only on the way in.
    #[test]
    fn a_state_of_two_families_is_found_on_the_way_in() {
        let _s = setup();
        let em0 = testpf::TreeKif::new("em0");
        let wire = key(AF_INET6, TCP, &A6, PA, &B6, PB);
        let stack = key(AF_INET, TCP, &B4, PB, &N4, PA);
        let st = state_of(PF_IN, testpf::rule(), &em0, 0, OwnedList::new());
        insert(&st, made(&wire), made(&stack)).unwrap();
        let p6 = ip(AF_INET6, TCP, &A6, &B6, &tcp(PA, PB, T::default()));
        let p4 = ip(AF_INET, TCP, &B4, &N4, &tcp(PB, PA, T::default()));
        for (af, b, k) in [(AF_INET6, &p6, &wire), (AF_INET, &p4, &stack)] {
            for (dir, there) in [(PF_IN, true), (PF_OUT, false)] {
                let (_, mut pd) = pf_setup_pdesc(af, dir, Some(&em0), mbuf(b, true), &mut 0);
                assert_eq!(is(find(&mut pd, k).as_ref(), &st), there, "{af} {dir}");
            }
        }
        assert!(!pf_reversed_key(&st, AF_INET6) && pf_reversed_key(&st, AF_INET));
        end_all();
    }

    /// F5: a packet whose state's socket is gone, or over its rule's `max-pkt-rate`, has no
    /// state: its caller asks the rules.
    #[test]
    fn a_state_does_not_answer_for_its_rule_s_packet_rate() {
        let _s = setup();
        let em0 = testpf::TreeKif::new("em0");
        let k = key(AF_INET, TCP, &A4, PA, &B4, PB);
        let mut wire = PfRuleWire::zeroed();
        (wire.pktrate.limit, wire.pktrate.seconds) = (3, 1_000_000);
        let rule = testpf::rule_of(wire, |_| {});
        assert_eq!(
            (rule.pktrate.limit.get(), rule.pktrate.count.get()),
            (3000, 0)
        );
        let st = state_of(PF_IN, rule.clone(), &em0, 0, OwnedList::new());
        let sk = made(&k);
        insert(&st, sk.clone(), sk).unwrap();
        let bytes = ip(AF_INET, TCP, &A4, &B4, &tcp(PA, PB, T::default()));
        let look = |dir| {
            let (_, mut pd) = pf_setup_pdesc(AF_INET, dir, Some(&em0), mbuf(&bytes, true), &mut 0);
            find(&mut pd, &k).is_some()
        };
        // Its state's own direction counts, three packets in the time.
        assert_eq!([look(PF_IN), look(PF_IN), look(PF_IN)], [true; 3]);
        assert_eq!(
            [look(PF_IN), look(PF_OUT), look(PF_IN)],
            [false, true, false]
        );
        assert_eq!(rule.pktrate.count.get(), 5000);
        remove(&st);
        end_all();

        let st = state_of(
            PF_IN,
            testpf::rule(),
            &em0,
            PFSTATE_INP_UNLINKED,
            OwnedList::new(),
        );
        let sk = made(&k);
        insert(&st, sk.clone(), sk).unwrap();
        assert!(!look(PF_IN) && !look(PF_OUT));
        end_all();
    }

    /// The replies of an af-to state, which come in as its requests do, do not count in the
    /// `max-pkt-rate` of its rule (docs/OPENBSD_BUGS.md, 863).
    #[test]
    fn the_replies_of_two_families_are_not_in_the_packet_rate() {
        let _s = setup();
        let em0 = testpf::TreeKif::new("em0");
        let wire = key(AF_INET6, UDP, &A6, PA, &B6, PB);
        let stack = key(AF_INET, UDP, &B4, PB, &N4, PA);
        let mut limit = PfRuleWire::zeroed();
        (limit.pktrate.limit, limit.pktrate.seconds) = (3, 1_000_000);
        let rule = testpf::rule_of(limit, |_| {});
        let st = state_of(PF_IN, rule.clone(), &em0, 0, OwnedList::new());
        insert(&st, made(&wire), made(&stack)).unwrap();
        let udp = |from: u16, to: u16| [from.to_be_bytes(), to.to_be_bytes(), [0, 8], [0, 0]];
        let request = ip(AF_INET6, UDP, &A6, &B6, &udp(PA, PB).concat());
        let reply = ip(AF_INET, UDP, &B4, &N4, &udp(PB, PA).concat());
        let look = |af, b: &[u8], k: &PfStateKeyCmp| {
            let (_, mut pd) = pf_setup_pdesc(af, PF_IN, Some(&em0), mbuf(b, true), &mut 0);
            find(&mut pd, k).is_some()
        };
        for (requests, there) in [(1, true), (2, true), (3, true), (4, false)] {
            assert_eq!(look(AF_INET6, &request, &wire), there);
            assert!(look(AF_INET, &reply, &stack) && look(AF_INET, &reply, &stack));
            assert_eq!(rule.pktrate.count.get(), requests * 1000);
        }
        end_all();
    }

    /// A socket's packet: the first finds its key in the table and links the pcb to it, the next
    /// ones look nothing up; a pcb linked to a key that left the table is linked anew. A state that
    /// does not answer (its socket is gone) answers no more by the pcb than by the key.
    #[test]
    fn a_socket_s_packet_finds_its_key_by_its_pcb() {
        let _s = teststate::setup();
        let _g = crate::net::mbuf::tests::setup();
        let em0 = testpf::TreeKif::new("em0");
        let out = key(AF_INET, TCP, &B4, PB, &A4, PA);
        let nowhere = key(AF_INET, TCP, &B4, PB, &A4, 7);
        let bytes = ip(AF_INET, TCP, &A4, &B4, &tcp(PA, PB, T::default()));
        let inp = testinp::inp();
        let new = |flags| {
            let st = state_of(PF_OUT, testpf::rule(), &em0, flags, OwnedList::new());
            let sk = made(&out);
            insert(&st, sk.clone(), sk).unwrap();
            st
        };
        // What a packet of the socket finds by `k`, and whether it still names its pcb.
        let sent = |k: &PfStateKeyCmp| {
            let m = mbuf(&bytes, true);
            pf_mbuf_link_inpcb(&m.m_pkthdr().pf, ThinArc::new(inp.clone()));
            let mut pd = pf_setup_pdesc(AF_INET, PF_OUT, Some(&em0), m, &mut 0).1;
            let st = find(&mut pd, k);
            let named = pd.m.as_ref().unwrap().m_pkthdr().pf.take_inp();
            (st, named.is_some())
        };
        let linked = |st: &PfStateRef| {
            let sk = st.key[0].get().unwrap();
            inp.inp_pf_sk()
                .get(&PF_INP.lock())
                .is_some_and(|k| core::ptr::eq(k, &raw const **sk))
        };

        let st = new(0);
        let (none, named) = sent(&nowhere);
        assert!(none.is_none() && named && !linked(&st), "for the rules");
        let (found, named) = sent(&out);
        assert!(is(found.as_ref(), &st) && !named && linked(&st));
        drop(found);
        let count = PoolArc::count(&inp);
        let (found, named) = sent(&out);
        assert!(is(found.as_ref(), &st) && !named && linked(&st));
        assert_eq!(PoolArc::count(&inp), count);
        drop(found);
        // To another peer than the key's (docs/OPENBSD_BUGS.md, 865): the rules judge it, and the
        // key is forgotten.
        let (none, named) = sent(&nowhere);
        assert!(none.is_none() && named && !linked(&st));
        assert_eq!(PoolArc::count(&inp), count - 1);
        assert!(sent(&out).0.is_some() && linked(&st));

        // Its state ends and another takes the key's place.
        end_all();
        assert_eq!(PoolArc::count(&inp), 1);
        let st = new(PFSTATE_INP_UNLINKED);
        assert!(sent(&nowhere).0.is_none() && !linked(&st));
        assert!(sent(&out).0.is_none() && linked(&st));
        assert!(sent(&out).0.is_none() && linked(&st), "by the pcb");
        end_all();
        assert_eq!(PoolArc::count(&inp), 1);
    }

    /// The key a forwarded packet matched on its way in: its first packet links the two, the
    /// next ones look nothing up; a key off the tree is forgotten; what the header names is
    /// gone once a key is found, and stays when none is.
    #[test]
    fn a_forwarded_packet_finds_its_key_by_the_one_it_came_in_by() {
        // The network's fixture brings the mbufs' memory, which `setup` would hold too.
        let _s = teststate::setup();
        let (_g, _p) = testinet::setup();
        let (em0, em1) = (testpf::TreeKif::new("em0"), testpf::TreeKif::new("em1"));
        let there = key(AF_INET, TCP, &A4, PA, &B4, PB);
        let out = key(AF_INET, TCP, &B4, PB, &A4, PA);
        let nowhere = key(AF_INET, TCP, &B4, PB, &A4, 7);
        let i = state_of(PF_IN, testpf::rule(), &em0, 0, OwnedList::new());
        let o = state_of(PF_OUT, testpf::rule(), &em1, 0, OwnedList::new());
        for (st, k) in [(&i, &there), (&o, &out)] {
            let k = made(k);
            insert(st, k.clone(), k).unwrap();
        }
        let (ik, ok) = (i.key[0].get().unwrap(), o.key[0].get().unwrap());
        let (so, inp) = testinet::pcb(testinet::table(16));
        let inps = PoolArc::count(&inp);
        let bytes = ip(AF_INET, TCP, &A4, &B4, &tcp(PA, PB, T::default()));
        let packet = |sk: Option<&PfStateKeyRef>| {
            let m = mbuf(&bytes, true);
            let hdr = &m.m_pkthdr().pf;
            if let Some(sk) = sk {
                pf_mbuf_link_state_key(hdr, sk.clone());
            }
            pf_mbuf_link_inpcb(hdr, hal::mem::pool::ThinArc::new(inp.clone()));
            pf_setup_pdesc(AF_INET, PF_OUT, Some(&em1), m, &mut 0).1
        };
        let names = |pd: &PfPdesc<'_>| {
            let hdr = &pd.m.as_ref().unwrap().m_pkthdr().pf;
            let (sk, inp) = (hdr.take_statekey(), hdr.take_inp());
            (sk.is_some(), inp.is_some())
        };
        let counts = || (PoolArc::count(ik), PoolArc::count(ok));
        let (k0, k1) = counts();
        let linked = || {
            let r = pf_state_read();
            ik.sk_reverse
                .get(&*r)
                .is_some_and(|k| core::ptr::eq(k, &raw const **ok))
        };

        // No key found: the rules get the packet with what it names.
        let mut pd = packet(Some(ik));
        assert!(find(&mut pd, &nowhere).is_none());
        assert_eq!(names(&pd), (true, true));
        assert!(!linked());
        // A packet of ours names no key: it is looked up.
        let mut pd = packet(None);
        assert!(is(find(&mut pd, &out).as_ref(), &o));
        assert_eq!(names(&pd), (false, false));
        assert!(!linked());
        // The first forwarded packet links the keys, a count each.
        let mut pd = packet(Some(ik));
        assert!(is(find(&mut pd, &out).as_ref(), &o));
        assert_eq!(names(&pd), (false, false));
        assert!(linked());
        assert_eq!(counts(), (k0 + 1, k1 + 1));
        // The next ones are not looked up: any key will do.
        let mut pd = packet(Some(ik));
        assert!(is(find(&mut pd, &nowhere).as_ref(), &o));
        assert_eq!(names(&pd), (false, false));
        assert_eq!(counts(), (k0 + 1, k1 + 1));
        // On the way in the header's key says nothing, and stays.
        let mut pd = packet(Some(ik));
        (pd.dir, pd.kif) = (PF_IN, Some(&**em0));
        assert!(is(find(&mut pd, &there).as_ref(), &i));
        assert_eq!(names(&pd), (true, true));

        // A key that is not the packet's opposite is not linked.
        let other = made(&nowhere);
        other
            .sk_removed
            .store(false, core::sync::atomic::Ordering::Relaxed);
        let mut pd = packet(Some(&other));
        assert!(is(find(&mut pd, &out).as_ref(), &o));
        let r = pf_state_read();
        assert!(other.sk_reverse.get(&*r).is_none());
        drop(r);

        // Once the way in's state is gone its key is off the tree: the packet that still names
        // it is looked up, and does not name it any more even without a state.
        let gone = ik.clone();
        remove(&i);
        for (k, found) in [(&nowhere, false), (&out, true)] {
            let mut pd = packet(Some(&gone));
            assert_eq!(is(find(&mut pd, k).as_ref(), &o), found);
            assert_eq!(names(&pd), (false, !found));
        }
        end_all();
        assert_eq!(PoolArc::count(&inp), inps);
        testinet::release(so, inp);
    }

    /// The life of a connection, both families: for each segment the peers' TCP states, their
    /// numbers and the timeout.
    #[test]
    fn a_connection_is_tracked_from_its_syn_to_its_last_ack() {
        let _s = setup();
        const S: i32 = TCPS_SYN_SENT;
        const E: i32 = TCPS_ESTABLISHED;
        const C: i32 = TCPS_CLOSING;
        const F: i32 = TCPS_FIN_WAIT_2;
        let data = |t: T, data| T {
            data,
            flags: TH_ACK | TH_PUSH,
            ..t
        };
        let fin = |t: T| T {
            flags: TH_ACK | TH_FIN,
            ..t
        };
        let b = |seq, n| T {
            win: 600,
            ..ack(seq, n)
        };
        let table = [
            // B's SYN|ACK acknowledges A's SYN: A is established.
            (
                false,
                syn_ack(),
                (E, S),
                PFTM_TCP_OPENING,
                [(1000, 1601, 500), (5001, 5501, 600)],
            ),
            (
                true,
                ack(1001, 5001),
                (E, E),
                PFTM_TCP_ESTABLISHED,
                [(1000, 1601, 500), (5001, 5501, 600)],
            ),
            // Ten bytes of A's.
            (
                true,
                data(ack(1001, 5001), &[1; 10]),
                (E, E),
                PFTM_TCP_ESTABLISHED,
                [(1011, 1601, 500), (5001, 5501, 600)],
            ),
            (
                false,
                b(5001, 1011),
                (E, E),
                PFTM_TCP_ESTABLISHED,
                [(1011, 1611, 500), (5001, 5501, 600)],
            ),
            // B sends six and closes.
            (
                false,
                T {
                    data: &[2; 6],
                    ..fin(b(5001, 1011))
                },
                (E, C),
                PFTM_TCP_CLOSING,
                [(1011, 1611, 500), (5008, 5501, 600)],
            ),
            (
                true,
                ack(1011, 5008),
                (E, F),
                PFTM_TCP_CLOSING,
                [(1011, 1611, 500), (5008, 5508, 600)],
            ),
            // A closes, and B's ACK of it ends the connection.
            (
                true,
                fin(ack(1011, 5008)),
                (C, F),
                PFTM_TCP_FIN_WAIT,
                [(1012, 1611, 500), (5008, 5508, 600)],
            ),
            (
                false,
                b(5008, 1012),
                (F, F),
                PFTM_TCP_CLOSED,
                [(1012, 1612, 500), (5008, 5508, 600)],
            ),
        ];
        for af in [AF_INET, AF_INET6] {
            let c = Conn::new(af, 0);
            assert_eq!(c.tcp(), (S, TCPS_CLOSED));
            c.st.expire.set(-9);
            for (n, (a, t, states, timeout, peers)) in table.iter().enumerate() {
                c.pass(*a, *t);
                assert_eq!(c.tcp(), *states, "segment {n}");
                assert_eq!(c.timeout(), *timeout, "segment {n}");
                assert_eq!(c.peers(), *peers, "segment {n}");
                assert_eq!(c.st.expire.get(), getuptime() as i32);
            }
            // Both close at once.
            let c = Conn::established(af, 0);
            c.pass(true, fin(ack(1001, 5001)));
            c.pass(false, fin(b(5001, 1001)));
            // Any ACK is the one of the other's FIN: what it acknowledges is not looked at.
            assert_eq!((c.tcp(), c.timeout()), ((F, C), PFTM_TCP_FIN_WAIT));
            c.pass(true, ack(1002, 5002));
            assert_eq!((c.tcp(), c.timeout()), ((F, F), PFTM_TCP_CLOSED));
            assert!(sent().is_empty());
        }
    }

    /// The window: each edge of the four tests, and an RST's own.
    #[test]
    fn a_segment_out_of_the_window_is_dropped() {
        let _s = setup();
        let c = Conn::established(AF_INET, 0);
        // A may send from 1,000 up to 1,601, and B's window of 600 is what may be sent again;
        // B is at 5,001.
        assert_eq!(c.peers(), [(1000, 1601, 500), (5001, 5501, 600)]);
        let one = |seq, n| T {
            data: &[7],
            ..ack(seq, n)
        };
        let rst = |seq, n, more| T {
            flags: TH_RST | more,
            ..ack(seq, n)
        };
        let max = MAXACKWINDOW as u32;
        let again = |good, t| {
            for (p, (lo, hi, win)) in [&c.st.src, &c.st.dst]
                .into_iter()
                .zip([(1000, 1601, 500), (5001, 5501, 600)])
            {
                (p.seqlo.set(lo), p.seqhi.set(hi), p.max_win.set(win));
            }
            c.set(TCPS_ESTABLISHED, TCPS_ESTABLISHED);
            if good {
                c.pass(true, t);
            } else {
                c.bad(true, t);
                assert_eq!(c.tcp(), (TCPS_ESTABLISHED, TCPS_ESTABLISHED));
                assert_eq!(c.peers(), [(1000, 1601, 500), (5001, 5501, 600)]);
            }
        };
        again(true, one(1600, 5001));
        again(false, one(1601, 5001));
        again(true, one(400, 5001));
        again(false, one(399, 5001));
        again(true, one(1001, 5001u32.wrapping_sub(max)));
        again(false, one(1001, 5000u32.wrapping_sub(max)));
        again(true, one(1001, 5001 + max));
        again(false, one(1001, 5002 + max));

        // An RST is next to the expected number, or in the window with the exact ACK.
        for (good, seq, n, more) in [
            (true, 1000, 1, TH_ACK),
            (true, 1001, 1, TH_ACK),
            (true, 999, 1, TH_ACK),
            (false, 998, 1, TH_ACK),
            (false, 1002, 5001, TH_ACK),
            (true, 998, 5001, TH_ACK),
            (true, 400, 5001, TH_ACK),
            (false, 399, 5001, TH_ACK),
            (false, 998, 5001, 0),
            (true, 1000, 0, TH_ACK),
            (true, 1000, 0, 0),
        ] {
            again(good, rst(seq, n, more));
            if good {
                assert_eq!(c.tcp(), (TCPS_TIME_WAIT, TCPS_TIME_WAIT));
                assert_eq!(c.timeout(), PFTM_TCP_CLOSED);
            }
        }
        assert!(sent().is_empty());
    }

    /// The window scales: a SYN's own window has no scale, and the scales count only when both
    /// SYNs offered one.
    #[test]
    fn the_window_scales_are_the_two_syns() {
        let _s = setup();
        let ws = |t: T, opts| T { opts, ..t };
        let scale = |c: &Conn, n: u8| c.st.src.wscale.set(n | PF_WSCALE_FLAG);
        // A offered 3; B answers with 7 and a window of 1,000: 8 of its units.
        let c = Conn::new(AF_INET, 0);
        scale(&c, 3);
        let t = T {
            win: 1000,
            ..ws(syn_ack(), &[1, 3, 3, 7])
        };
        c.pass(false, t);
        assert_eq!(c.st.dst.wscale.get(), 7 | PF_WSCALE_FLAG);
        // The segment is a SYN: `win << sws` is what B may be sent, 1,024.
        assert_eq!(
            c.peers(),
            [(1000, 1001 + 1024, 500), (5001, 5001 + (500 << 3), 8)]
        );
        c.pass(
            true,
            T {
                win: 100,
                ..ack(1001, 5001)
            },
        );
        assert_eq!(c.peers()[1].1, 5001 + (500 << 3));
        c.pass(
            false,
            T {
                win: 200,
                ..ack(5001, 1001)
            },
        );
        assert_eq!(c.peers()[0].1, 1001 + (200 << 7));

        // B offers none: A's window counts whole, 64 KB at most, and its scale is off.
        for (win, want) in [(500, 4000), (u16::MAX, u16::MAX)] {
            let c = Conn::new(AF_INET, 0);
            scale(&c, 3);
            c.st.src.max_win.set(win);
            c.pass(false, syn_ack());
            assert_eq!((c.st.src.wscale.get(), c.st.dst.wscale.get()), (0, 0));
            assert_eq!(c.peers()[0].2, want);
        }
    }

    /// Outside the window, but near: a connection picked up half way, or one that is over. Its
    /// timeout is not renewed.
    #[test]
    fn a_connection_seen_from_the_middle_is_let_through() {
        let _s = setup();
        let far = |seq| T {
            data: &[1; 5],
            ..ack(seq, 700_000)
        };
        for (src, dst, good) in [
            (TCPS_ESTABLISHED, TCPS_CLOSED, true),
            (TCPS_ESTABLISHED, TCPS_FIN_WAIT_2, true),
            (TCPS_TIME_WAIT, TCPS_ESTABLISHED, true),
            (TCPS_ESTABLISHED, TCPS_ESTABLISHED, false),
        ] {
            let c = Conn::established(AF_INET, 0);
            c.set(src, dst);
            pf_update_state_timeout(&c.st, PFTM_TCP_FIRST_PACKET as u8);
            c.st.expire.set(-9);
            // Its last octet is `MAXACKWINDOW` past what A may send, and one more.
            let seq = 1601 + MAXACKWINDOW as u32 - 5;
            c.bad(true, far(seq + 1));
            if !good {
                c.bad(true, far(seq));
                continue;
            }
            c.pass(true, far(seq));
            assert_eq!(c.peers()[0].0, seq + 5);
            assert_eq!(c.tcp(), (src, dst), "an ACK moves nothing");
            assert_eq!(
                (c.timeout(), c.st.expire.get()),
                (PFTM_TCP_FIRST_PACKET, -9)
            );
            c.set(TCPS_ESTABLISHED, TCPS_CLOSED);
            let t = T {
                flags: TH_FIN | TH_ACK,
                ..far(seq)
            };
            c.pass(true, t);
            assert_eq!(c.tcp(), (TCPS_CLOSING, TCPS_CLOSED));
        }
    }

    /// A segment that does not fit while both have only sent their SYN is answered with an RST
    /// on the other's behalf, and its sender starts again; an RST is not answered.
    #[test]
    fn a_mismatch_in_the_handshake_is_reset() {
        let _s = setup();
        for af in [AF_INET, AF_INET6] {
            for rst in [false, true] {
                let c = Conn::established(af, 0);
                c.set(TCPS_SYN_SENT, TCPS_SYN_SENT);
                let t = T {
                    flags: if rst { TH_RST } else { TH_ACK },
                    ..ack(900_000, 0x0102_0304)
                };
                c.bad(true, t);
                assert_eq!(c.peers()[0], (0, 1, 1));
                assert_eq!(c.peers()[1], (5001, 5501, 600));
                let sent = sent();
                assert_eq!(sent.len(), usize::from(!rst));
                let Some(m) = sent.first() else { continue };
                assert_ne!(m.m_pkthdr().pf.flags.get() & PF_TAG_GENERATED, 0);
                let b = contents(m);
                let (n, off) = if af == AF_INET { (4, 20) } else { (16, 40) };
                let (x, y) = hosts(af);
                assert_eq!(
                    (&b[off - 2 * n..off - n], &b[off - n..off]),
                    (&y[..n], &x[..n])
                );
                assert_eq!(b[off..off + 2], PB.to_be_bytes());
                assert_eq!(
                    b[off + 4..off + 8],
                    [1, 2, 3, 4],
                    "its ACK is the RST's number"
                );
                assert_eq!(b[off + 13], TH_RST);
                let ttl = b[if af == AF_INET { 8 } else { 7 }];
                assert_eq!(ttl, 33, "the rule's return-rst ttl");
            }
        }
    }

    /// The same with modulated numbers: the RST has the number its receiver acknowledged, not
    /// what the other end calls it (docs/OPENBSD_BUGS.md, 862).
    #[test]
    fn a_mismatch_of_modulated_numbers_is_reset_with_the_sender_s() {
        let _s = setup();
        const A_MOD: u32 = 0x1000;
        const B_MOD: u32 = 0x0100_0000;
        for af in [AF_INET, AF_INET6] {
            let c = Conn::established(af, 0);
            c.set(TCPS_SYN_SENT, TCPS_SYN_SENT);
            c.st.src.seqdiff.set(A_MOD);
            c.st.dst.seqdiff.set(B_MOD);
            c.bad(true, ack(900_000, 0x0102_0304));
            let sent = sent();
            assert_eq!(sent.len(), 1);
            let b = contents(&sent[0]);
            let off = if af == AF_INET { 20 } else { 40 };
            assert_eq!(b[off + 4..off + 8], [1, 2, 3, 4]);
            assert_eq!(b[off + 13], TH_RST);
        }
    }

    /// Modulated sequence numbers: each side sees the other's moved, in the segment and in its
    /// SACK options, the checksum right; the server's is chosen at its first segment.
    #[test]
    fn a_modulated_connection_s_numbers_are_moved() {
        let _s = setup();
        const MOD: u32 = 0xffff_f000;
        for af in [AF_INET, AF_INET6] {
            let c = Conn::new(af, 0);
            c.st.src.seqdiff.set(MOD);
            let numbers = |pd: &PfPdesc<'_>| {
                assert!(sum_is_right(pd));
                let b = contents(pd.m.as_ref().unwrap());
                let at =
                    |i: usize| u32::from_be_bytes(*b[pd.off as usize + i..].first_chunk().unwrap());
                (
                    at(4),
                    at(8),
                    if b.len() > pd.off as usize + 32 {
                        at(24)
                    } else {
                        0
                    },
                )
            };
            let go = |a, t| {
                let mut pd = c.pd(a, t);
                let mut why = 0;
                let v = pf_test_state(&mut pd, &mut Some(c.st.clone()), &mut why);
                assert_eq!((v, why), (PF_PASS, 0));
                pd
            };
            // B acknowledges the number it saw.
            let t = T {
                ack: 1001u32.wrapping_add(MOD),
                ..syn_ack()
            };
            let pd = go(false, t);
            let diff = c.st.dst.seqdiff.get();
            assert_ne!(diff, 0);
            assert_eq!(numbers(&pd), (5000u32.wrapping_add(diff), 1001, 0));
            let pd = go(true, ack(1001, 5001u32.wrapping_add(diff)));
            assert_eq!(numbers(&pd), (1001u32.wrapping_add(MOD), 5001, 0));
            assert_eq!(c.tcp(), (TCPS_ESTABLISHED, TCPS_ESTABLISHED));
            assert_eq!(c.st.dst.seqdiff.get(), diff, "chosen once");
            // A SACK of B's names A's data by the numbers B saw.
            const SACK: [u8; 12] = {
                let (l, r) = (1301u32.wrapping_add(MOD), 1401u32.wrapping_add(MOD));
                let (l, r) = (l.to_be_bytes(), r.to_be_bytes());
                [1, 1, 5, 10, l[0], l[1], l[2], l[3], r[0], r[1], r[2], r[3]]
            };
            let t = T {
                opts: &SACK,
                data: &[1],
                ..ack(5001, 1001u32.wrapping_add(MOD))
            };
            let pd = go(false, t);
            assert_eq!(numbers(&pd), (5001u32.wrapping_add(diff), 1001, 1301));
        }
    }

    /// A state that scrubs TCP keeps a record of each peer from its first segment, and what the
    /// normaliser refuses is dropped in and out of the window; without memory for a record the
    /// segment is dropped and the peer has not begun.
    #[test]
    fn a_scrubbed_connection_has_its_peers_records() {
        let _s = setup();
        let nout = PF_STATE_SCRUB_PL.nout();
        let c = Conn::new(AF_INET, PFSTATE_SCRUB_TCP);
        fail_pool("pfstscr", 1);
        assert_eq!(c.track(false, syn_ack()), (PF_DROP, PFRES_MEMORY));
        fail_pool("pfstscr", 0);
        assert!(!c.st.dst.scrub.is_set());
        assert_eq!(
            (c.st.dst.seqlo.get(), c.tcp()),
            (0, (TCPS_SYN_SENT, TCPS_CLOSED))
        );

        // `pf_create_state` makes the first peer's.
        pf_normalize_tcp_init(
            &c.pd(
                true,
                T {
                    flags: TH_SYN,
                    ..ack(1000, 0)
                },
            ),
            &c.st.src,
        )
        .unwrap();
        // B's timestamp, moved by its record from the next segment on.
        const TS: [u8; 12] = [1, 1, 8, 10, 0, 0, 1, 0, 0, 0, 0, 0];
        c.pass(
            false,
            T {
                opts: &TS,
                ..syn_ack()
            },
        );
        let scrub = c.st.dst.scrub.get().unwrap();
        assert_eq!((scrub.pfss_ttl.get(), scrub.pfss_tsval0.get()), (64, 256));
        c.pass(true, ack(1001, 5001));
        assert_eq!(PF_STATE_SCRUB_PL.nout(), nout + 2);

        // Two timestamps in one segment are refused by the normaliser alone: in the window, and
        // by the looser test.
        const TWO: [u8; 20] = [8, 10, 0, 0, 1, 1, 0, 0, 0, 0, 8, 10, 0, 0, 1, 1, 0, 0, 0, 0];
        let two = T {
            opts: &TWO,
            win: 600,
            ..ack(5001, 1001)
        };
        let peers = c.peers();
        assert_eq!(c.track(false, two), (PF_DROP, PFRES_TS));
        c.set(TCPS_FIN_WAIT_2, TCPS_ESTABLISHED);
        let far = T {
            seq: 5001 + 60_000,
            data: &[1],
            ..two
        };
        assert_eq!(c.track(false, far), (PF_DROP, PFRES_TS));
        assert_eq!(c.peers(), peers, "a segment refused moves nothing");
        drop(c);
        assert_eq!(PF_STATE_SCRUB_PL.nout(), nout);
    }

    /// Sloppy tracking moves the states by the flags, whatever the numbers, and copes with
    /// seeing one side only.
    #[test]
    fn a_sloppy_connection_is_tracked_by_its_flags() {
        let _s = setup();
        const S: i32 = TCPS_SYN_SENT;
        const E: i32 = TCPS_ESTABLISHED;
        const C: i32 = TCPS_CLOSING;
        const F: i32 = TCPS_FIN_WAIT_2;
        const FIN: u8 = TH_FIN | TH_ACK;
        let run = |steps: &[(bool, u8, (i32, i32), usize)]| {
            let c = Conn::new(AF_INET, PFSTATE_SLOPPY);
            let before = c.peers();
            for (n, &(a, flags, states, timeout)) in steps.iter().enumerate() {
                let t = T {
                    seq: 0x5555_0000,
                    ack: 0x7777_0000,
                    flags,
                    ..T::default()
                };
                c.pass(a, t);
                assert_eq!((c.tcp(), c.timeout()), (states, timeout), "segment {n}");
            }
            assert_eq!(c.peers(), before, "no number is looked at");
        };
        // A FIN of A's closes both sides: B's numbers are never kept, as if it were not seen
        // (`pf.c:5949-5956`). One of B's closes its own alone, since A's first are the state's.
        run(&[
            (false, TH_SYN | TH_ACK, (E, S), PFTM_TCP_OPENING),
            (true, TH_ACK, (E, E), PFTM_TCP_ESTABLISHED),
            (true, FIN, (C, C), PFTM_TCP_FIN_WAIT),
            (false, TH_ACK, (F, C), PFTM_TCP_FIN_WAIT),
            (true, TH_ACK, (F, F), PFTM_TCP_CLOSED),
        ]);
        run(&[
            (false, TH_SYN | TH_ACK, (E, S), PFTM_TCP_OPENING),
            (true, TH_ACK, (E, E), PFTM_TCP_ESTABLISHED),
            (false, FIN, (E, C), PFTM_TCP_CLOSING),
            (true, TH_ACK, (E, F), PFTM_TCP_CLOSING),
            (true, FIN, (C, F), PFTM_TCP_FIN_WAIT),
            (false, TH_ACK, (F, F), PFTM_TCP_CLOSED),
        ]);
        // Only A's side is seen.
        run(&[
            (true, TH_SYN, (S, TCPS_CLOSED), PFTM_TCP_OPENING),
            (true, TH_ACK, (E, E), PFTM_TCP_ESTABLISHED),
            (true, FIN, (C, C), PFTM_TCP_FIN_WAIT),
            (true, TH_ACK, (C, F), PFTM_TCP_FIN_WAIT),
        ]);
        run(&[(
            true,
            TH_RST,
            (TCPS_TIME_WAIT, TCPS_TIME_WAIT),
            PFTM_TCP_CLOSED,
        )]);
    }

    /// The connection that is one too many of its source is dropped as it is established, by
    /// either tracker and behind synproxy.
    #[test]
    fn a_connection_over_its_source_s_limit_is_dropped() {
        let _s = setup();
        let mut wire = PfRuleWire::zeroed();
        wire.max_src_conn = 1;
        let rule = testpf::rule_of(wire, |_| {});
        for (flags, proxied) in [(0, false), (PFSTATE_SLOPPY, false), (0, true)] {
            let mut node = None;
            let src = addr(&A4);
            assert!(pf_insert_src_node(
                &mut pf_lock(),
                &mut node,
                &rule,
                PF_SN_NONE,
                AF_INET,
                &src,
                None,
                None
            ));
            let node = node.unwrap();
            for over in [false, true] {
                let mut nodes = OwnedList::new();
                let item = PF_SN_ITEM_PL.get(PR_NOWAIT, || PfSnItem::new(node.clone()));
                nodes.push(item.unwrap());
                let mut c = Conn::new(AF_INET, flags);
                let st = state_of(PF_IN, rule.clone(), &testpf::kif("em0"), flags, nodes);
                for i in [PF_SK_WIRE, PF_SK_STACK] {
                    assert!(st.key[i].set(c.st.key[i].get().unwrap().clone()).is_ok());
                }
                for (to, from) in [(&st.src, &c.st.src), (&st.dst, &c.st.dst)] {
                    to.seqlo.set(from.seqlo.get());
                    to.seqhi.set(from.seqhi.get());
                    to.max_win.set(from.max_win.get());
                    to.state.set(from.state.get());
                }
                c.st = st;
                if proxied {
                    c.st.src.state.set(PF_TCPS_PROXY_SRC);
                    c.st.src.seqhi.set(5000);
                } else {
                    c.pass(false, syn_ack());
                }
                let want = match (over, proxied) {
                    (true, _) => (PF_DROP, PFRES_SRCLIMIT),
                    (false, true) => (PF_SYNPROXY_DROP, PFRES_SYNPROXY),
                    (false, false) => (PF_PASS, 0),
                };
                assert_eq!(c.track(true, ack(1001, 5001)), want, "{flags} {proxied}");
            }
            drop(sent());
            let mut w = pf_lock();
            let run = node.run.get(&*w);
            run.states.set(0);
            run.expire.set(getuptime() as i32);
            pf_remove_src_node(&mut w, &node);
        }
    }

    /// synproxy's three legs: the client's SYN answered again, its ACK, which starts the
    /// server's handshake, and the server's SYN|ACK, after which the two ends are joined.
    #[test]
    fn a_proxied_handshake_is_made_with_both_ends() {
        let _s = setup();
        const PROXY: (u8, u16) = (PF_SYNPROXY_DROP, PFRES_SYNPROXY);
        const BAD: (u8, u16) = (PF_DROP, PFRES_SYNPROXY);
        /// What a segment of pf's says, its marks last.
        type Said = ([u16; 2], u32, u32, u8, u16, usize, bool, u16);
        for af in [AF_INET, AF_INET6] {
            let said = || -> Vec<Said> {
                sent()
                    .iter()
                    .map(|m| {
                        let b = contents(m);
                        let t = &b[if af == AF_INET { 20 } else { 40 }..];
                        let w = |i: usize| u16::from_be_bytes([t[i], t[i + 1]]);
                        let l = |i: usize| u32::from(w(i)) << 16 | u32::from(w(i + 2));
                        let h = m.m_pkthdr();
                        (
                            [w(0), w(2)],
                            l(4),
                            l(8),
                            t[13],
                            w(14),
                            t.len(),
                            h.pf.flags.get() & PF_TAG_GENERATED != 0,
                            h.pf.tag.get(),
                        )
                    })
                    .collect()
            };
            // As `pf_synproxy_ack` leaves the state: pf's number for the client is 7,000.
            let c = Conn::new(af, 0);
            c.st.src.state.set(PF_TCPS_PROXY_SRC);
            c.st.src.seqhi.set(7000);
            c.st.src.mss.set(1400);
            let syn = |seq| T {
                flags: TH_SYN,
                ..ack(seq, 0)
            };
            // Nothing for the server yet.
            assert_eq!(c.track(false, syn_ack()), PROXY);
            assert_eq!(c.track(true, syn(1001)), BAD);
            assert!(said().is_empty());
            assert_eq!(c.track(true, syn(1000)), PROXY);
            let syn_ack_out = ([PB, PA], 7000, 1001, TH_SYN | TH_ACK, 0, 24, true, 0);
            assert_eq!(said(), [syn_ack_out]);
            for t in [
                ack(1001, 7000),
                ack(1002, 7001),
                T {
                    flags: TH_ACK | TH_FIN,
                    ..ack(1001, 7001)
                },
                T {
                    flags: TH_ACK | TH_RST,
                    ..ack(1001, 7001)
                },
                T {
                    flags: 0,
                    ..ack(1001, 7001)
                },
            ] {
                assert_eq!(c.track(true, t), BAD);
            }
            assert_eq!(c.st.src.state.get(), PF_TCPS_PROXY_SRC);
            assert!(said().is_empty());

            // The client's ACK: pf's SYN to the server, with a number of its own, the same one
            // when the client says it again.
            assert_eq!(c.track(true, ack(1001, 7001)), PROXY);
            assert_eq!(c.st.src.state.get(), PF_TCPS_PROXY_DST);
            assert_eq!(c.st.src.max_win.get(), 500);
            let iss = c.st.dst.seqhi.get();
            let syn_out = ([PA, PB], iss, 0, TH_SYN, 0, 24, false, 9);
            assert_eq!(said(), [syn_out]);
            assert_eq!(
                c.track(
                    true,
                    T {
                        win: 0,
                        ..ack(1001, 7001)
                    }
                ),
                PROXY
            );
            assert_eq!(c.st.src.max_win.get(), 1, "a window of 0 is 1");
            assert_eq!(said(), [syn_out]);
            assert_eq!(c.track(true, ack(1002, 7001)), BAD);
            assert_eq!(c.track(true, syn(1000)), BAD);
            c.st.src.max_win.set(500);

            // The server's answer.
            let good = T {
                ack: iss.wrapping_add(1),
                ..syn_ack()
            };
            assert_eq!(c.track(false, T { ack: iss, ..good }), BAD);
            assert_eq!(
                c.track(
                    false,
                    T {
                        flags: TH_ACK,
                        ..good
                    }
                ),
                BAD
            );
            assert!(said().is_empty());
            assert_eq!(c.track(false, good), PROXY);
            assert_eq!(
                said(),
                [
                    (
                        [PA, PB],
                        iss.wrapping_add(1),
                        5001,
                        TH_ACK,
                        500,
                        20,
                        false,
                        9
                    ),
                    ([PB, PA], 7001, 1001, TH_ACK, 600, 20, true, 0),
                ]
            );
            assert_eq!(c.tcp(), (TCPS_ESTABLISHED, TCPS_ESTABLISHED));
            assert_eq!(c.peers(), [(1000, 1600, 500), (5000, 5500, 600)]);
            let diffs = (c.st.src.seqdiff.get(), c.st.dst.seqdiff.get());
            assert_eq!(diffs, (iss.wrapping_sub(1000), 2000));

            // From here the two ends speak, each with the numbers pf gave it.
            let mut pd = c.pd(
                true,
                T {
                    data: b"hi",
                    ..ack(1001, 7001)
                },
            );
            let v = pf_test_state(&mut pd, &mut Some(c.st.clone()), &mut 0);
            assert_eq!(v, PF_PASS);
            assert!(sum_is_right(&pd));
            assert_eq!(ntohl(pd.tcp().th_seq), iss.wrapping_add(1));
            assert_eq!(ntohl(pd.tcp().th_ack), 5001);
        }
    }

    /// A SYN of a connection that is over gives its state up (F5); one of a live connection is
    /// challenged.
    #[test]
    fn a_syn_of_an_old_connection_is_the_rules_or_is_challenged() {
        let _s = setup();
        let syn = T {
            flags: TH_SYN,
            ..ack(77, 0)
        };
        let c = Conn::established(AF_INET, 0);
        c.set(TCPS_FIN_WAIT_2, TCPS_TIME_WAIT);
        let (mut st, mut why) = (Some(c.st.clone()), 0);
        let count = PoolArc::count(&c.st);
        let mut pd = c.pd(true, syn);
        assert_eq!(pf_test_state(&mut pd, &mut st, &mut why), PF_DROP);
        assert!(st.is_none() && why == 0);
        assert_eq!(
            (c.timeout(), PoolArc::count(&c.st)),
            (PFTM_PURGE, count - 1)
        );
        assert!(sent().is_empty());
        assert_eq!(pf_test_state(&mut pd, &mut st, &mut why), PF_DROP);

        for (a, seq, n) in [(true, 5001, 1000), (false, 1000, 5001)] {
            let c = Conn::established(AF_INET, 0);
            let mut st = Some(c.st.clone());
            assert_eq!(pf_test_state(&mut c.pd(a, syn), &mut st, &mut why), PF_DROP);
            assert!(st.is_some() && why == 0);
            let sent = sent();
            assert_eq!(sent.len(), 1);
            let b = contents(&sent[0]);
            assert_eq!(b[24..28], u32::to_be_bytes(seq));
            assert_eq!(b[28..32], u32::to_be_bytes(n));
            assert_eq!((b[33], b[8]), (TH_ACK, 33));
        }
        // One closed side only: the SYN is tracked, and is no part of it.
        let c = Conn::established(AF_INET, 0);
        c.set(TCPS_FIN_WAIT_2, TCPS_SYN_SENT);
        c.bad(
            true,
            T {
                seq: 900_000,
                ..syn
            },
        );
    }

    /// UDP and the other protocols: one packet, then an answered one, each with its timeout.
    #[test]
    fn a_datagram_and_its_answer_have_their_timeouts() {
        let _s = setup();
        const ESP: u8 = 50;
        for (proto, single, multiple) in [
            (UDP, PFTM_UDP_SINGLE, PFTM_UDP_MULTIPLE),
            (ESP, PFTM_OTHER_SINGLE, PFTM_OTHER_MULTIPLE),
        ] {
            let st = state_of(
                PF_OUT,
                testpf::rule(),
                &testpf::kif("em0"),
                0,
                OwnedList::new(),
            );
            let k = made(&key(AF_INET, proto, &B4, 0, &A4, 0));
            for i in [PF_SK_WIRE, PF_SK_STACK] {
                assert!(st.key[i].set(k.clone()).is_ok());
            }
            st.src.state.set(1);
            for (dir, states, timeout) in [
                (PF_OUT, (1, 0), single),
                (PF_IN, (2, 1), single),
                (PF_IN, (2, 1), single),
                (PF_OUT, (2, 2), multiple),
                (PF_IN, (2, 2), multiple),
            ] {
                let pay = [0, 7, 0, 9, 0, 8, 0, 0];
                let b = if proto == UDP {
                    ip(AF_INET, UDP, &A4, &B4, &pay)
                } else {
                    let mut b = ip(AF_INET, UDP, &A4, &B4, &pay);
                    b[9] = ESP;
                    b
                };
                let mut pd = describe(dir, &b);
                let v = pf_test_state(&mut pd, &mut Some(st.clone()), &mut 0);
                assert_eq!(v, PF_PASS);
                assert_eq!(
                    (st.src.state.get(), st.dst.state.get()),
                    states,
                    "{proto} {dir}"
                );
                assert_eq!(usize::from(st.timeout()), timeout);
            }
        }
    }

    /// A translated state: the packet takes the far key's addresses, ports and routing domain,
    /// each way, in a cluster of its own; without an mbuf for that it is dropped.
    #[test]
    fn a_packet_is_translated_by_its_state_s_far_key() {
        let _s = setup();
        // Out through nat: A (the stack's) appears as N, port 5,000 (the wire's).
        let c = Conn::established(AF_INET, 0);
        let st = state_of(
            PF_OUT,
            testpf::rule(),
            &testpf::kif("em0"),
            0,
            OwnedList::new(),
        );
        let mut wire = key(AF_INET, UDP, &B4, 53, &N4, 5000);
        wire.rdomain = 4;
        let stack = key(AF_INET, UDP, &B4, 53, &A4, 1000);
        assert!(st.key[PF_SK_WIRE].set(made(&wire)).is_ok());
        assert!(st.key[PF_SK_STACK].set(made(&stack)).is_ok());
        drop(c);
        let udp = |a: u16, b: u16| [a.to_be_bytes(), b.to_be_bytes(), [0, 8], [0, 0]].concat();
        let out = ip(AF_INET, UDP, &A4, &B4, &udp(1000, 53));
        let back = ip(AF_INET, UDP, &B4, &N4, &udp(53, 5000));
        for (dir, b, (src, dst), ports, domain, destchg) in [
            (PF_OUT, &out, (N4, B4), [5000u16, 53], 4, 1),
            (PF_IN, &back, (B4, A4), [53, 1000], 0, 1),
        ] {
            let mut pd = describe(dir, b);
            if dir == PF_IN {
                pd.rdomain = 4;
            }
            // Another mbuf has the same cluster, which keeps its bytes.
            let copy = m_copym(pd.m.as_mut().unwrap(), 0, M_COPYALL, M_DONTWAIT).unwrap();
            assert_eq!(
                pf_test_state(&mut pd, &mut Some(st.clone()), &mut 0),
                PF_PASS
            );
            assert_eq!(contents(&copy), *b);
            let got = contents(pd.m.as_ref().unwrap());
            assert_eq!((&got[12..16], &got[16..20]), (&src[..4], &dst[..4]));
            assert_eq!(
                got[20..24],
                [ports[0].to_be_bytes(), ports[1].to_be_bytes()].concat()
            );
            assert!(sum_is_right(&pd));
            assert_eq!(pd.m.as_ref().unwrap().m_pkthdr().ph_rtableid.get(), domain);
            assert_eq!(pd.destchg, destchg);
        }
        let mut pd = describe(PF_OUT, &out);
        let copy = m_copym(pd.m.as_mut().unwrap(), 0, M_COPYALL, M_DONTWAIT).unwrap();
        let mut why = 0;
        fail_pool("mcl2k", 1);
        let v = pf_test_state(&mut pd, &mut Some(st.clone()), &mut why);
        fail_pool("mcl2k", 0);
        assert_eq!((v, why), (PF_DROP, PFRES_MEMORY));
        assert_eq!(contents(&copy), out);
    }

    /// A state that came in over IPv6, from A to B, and goes on over IPv4, from N's port 5,000 to
    /// B's 8,080; no peer has sent anything.
    fn nat64(proto: u8, flags: u16) -> PfStateRef {
        let wire = PfRuleWire {
            return_ttl: 33,
            ..PfRuleWire::zeroed()
        };
        let rule = testpf::rule_of(wire, |_| {});
        let st = state_of(PF_IN, rule, &testpf::kif("em0"), flags, OwnedList::new());
        let wire = key(AF_INET6, proto, &A6, PA, &B6, PB);
        let stack = key(AF_INET, proto, &B4, 8080, &N4, 5000);
        assert!(st.key[PF_SK_WIRE].set(made(&wire)).is_ok());
        assert!(st.key[PF_SK_STACK].set(made(&stack)).is_ok());
        st
    }

    /// The packet of [`nat64`] with the payload `pay` that its client (`a`) or its server sent.
    fn nat64_pd(proto: u8, a: bool, pay: &[u8]) -> PfPdesc<'static> {
        // `ip` knows where TCP's checksum is, and UDP's.
        let sums = if proto == TCP { TCP } else { UDP };
        let mut b = if a {
            ip(AF_INET6, sums, &A6, &B6, pay)
        } else {
            ip(AF_INET, sums, &B4, &N4, pay)
        };
        b[if a { 6 } else { 9 }] = proto;
        describe(PF_IN, &b)
    }

    /// The two sides of an af-to state both come in: a reply is told by its family
    /// (docs/OPENBSD_BUGS.md, 857).
    #[test]
    fn the_replies_of_two_families_are_replies() {
        let _s = setup();
        const ESP: u8 = 50;
        let go = |st: &PfStateRef, mut pd: PfPdesc<'_>| {
            pf_test_state(&mut pd, &mut Some(st.clone()), &mut 0)
        };
        let states = |st: &PfStateRef| (st.src.state.get(), st.dst.state.get());
        for (proto, single, multiple) in [
            (UDP, PFTM_UDP_SINGLE, PFTM_UDP_MULTIPLE),
            (ESP, PFTM_OTHER_SINGLE, PFTM_OTHER_MULTIPLE),
        ] {
            let st = nat64(proto, 0);
            for (a, want, timeout) in [
                (true, (1, 0), single),
                (true, (1, 0), single),
                (false, (2, 1), single),
                (true, (2, 2), multiple),
                (false, (2, 2), multiple),
            ] {
                let pay = [0, 7, 0, 9, 0, 8, 0, 0];
                assert_eq!(go(&st, nat64_pd(proto, a, &pay)), PF_AFRT);
                assert_eq!((states(&st), usize::from(st.timeout())), (want, timeout));
            }
        }

        // A sloppy connection is established by both ends' ACKs, not by the server's alone.
        const S: u8 = TCPS_SYN_SENT as u8;
        const E: u8 = TCPS_ESTABLISHED as u8;
        const C: u8 = TCPS_CLOSING as u8;
        let st = nat64(TCP, PFSTATE_SLOPPY);
        // The client's number, which the state begins with: both its ends are seen.
        st.src.seqlo.set(1000);
        for (a, flags, want) in [
            (true, TH_SYN, (S, 0)),
            (false, TH_SYN | TH_ACK, (E, S)),
            (true, TH_ACK, (E, E)),
            (false, TH_FIN | TH_ACK, (E, C)),
        ] {
            let t = T { flags, ..ack(1, 2) };
            let (from, to) = if a { (PA, PB) } else { (8080, 5000) };
            assert_eq!(go(&st, nat64_pd(TCP, a, &tcp(from, to, t))), PF_AFRT);
            assert_eq!(states(&st), want);
        }

        // The challenge ACK has the number its receiver expects, and acknowledges its own.
        let st = nat64(TCP, 0);
        (st.src.state.set(E), st.dst.state.set(E));
        (st.src.seqlo.set(1000), st.dst.seqlo.set(5000));
        for (a, seq, n) in [(true, 5000u32, 1000u32), (false, 1000, 5000)] {
            let t = T {
                flags: TH_SYN,
                ..ack(77, 0)
            };
            let (from, to) = if a { (PA, PB) } else { (8080, 5000) };
            assert_eq!(go(&st, nat64_pd(TCP, a, &tcp(from, to, t))), PF_DROP);
            let sent = sent();
            assert_eq!(sent.len(), 1);
            let b = contents(&sent[0]);
            let off = if a { 40 } else { 20 };
            assert_eq!(b[off + 4..off + 8], seq.to_be_bytes());
            assert_eq!(b[off + 8..off + 12], n.to_be_bytes());
        }
    }

    /// synproxy between two families: the server's side of the handshake is of its own family,
    /// from and to the stack key's addresses, and no rule judges it (docs/OPENBSD_BUGS.md, 856).
    #[test]
    fn a_proxied_handshake_crosses_the_families() {
        let _s = setup();
        const PROXY: (u8, u16) = (PF_SYNPROXY_DROP, PFRES_SYNPROXY);
        /// Its addresses, ports, numbers and flags; whether it is marked as pf's; its tag.
        type Said = (Vec<u8>, [u16; 2], [u32; 2], u8, bool, u16);
        let said = || -> Vec<Said> {
            let sent = sent();
            let one = |m: &MbufBox| {
                let b = contents(m);
                let (ads, th) = if b[0] >> 4 == 4 {
                    (&b[12..20], &b[20..])
                } else {
                    (&b[8..40], &b[40..])
                };
                let w = |i: usize| u16::from_be_bytes([th[i], th[i + 1]]);
                let l = |i: usize| u32::from(w(i)) << 16 | u32::from(w(i + 2));
                let pf = &m.m_pkthdr().pf;
                (
                    ads.to_vec(),
                    [w(0), w(2)],
                    [l(4), l(8)],
                    th[13],
                    pf.flags.get() & PF_TAG_GENERATED != 0,
                    pf.tag.get(),
                )
            };
            sent.iter().map(one).collect()
        };
        let st = nat64(TCP, 0);
        st.src.state.set(PF_TCPS_PROXY_SRC);
        (st.src.seqlo.set(1000), st.src.seqhi.set(7000));
        (st.src.mss.set(1400), st.dst.seqhi.set(1));
        let go = |a: bool, t: T| {
            let (from, to) = if a { (PA, PB) } else { (8080, 5000) };
            let mut pd = nat64_pd(TCP, a, &tcp(from, to, t));
            let mut why = 0;
            let v = pf_test_state(&mut pd, &mut Some(st.clone()), &mut why);
            ((v, why), pd)
        };
        // The server has nothing to say yet.
        assert_eq!(go(false, syn_ack()).0, PROXY);
        assert!(said().is_empty());

        let to_server = [&N4[..4], &B4[..4]].concat();
        assert_eq!(go(true, ack(1001, 7001)).0, PROXY);
        let iss = st.dst.seqhi.get();
        assert_eq!(
            said(),
            [(to_server.clone(), [5000, 8080], [iss, 0], TH_SYN, true, 9)]
        );
        let good = T {
            ack: iss.wrapping_add(1),
            ..syn_ack()
        };
        assert_eq!(go(false, good).0, PROXY);
        let (iss1, both) = (iss.wrapping_add(1), [&B6[..], &A6[..]].concat());
        assert_eq!(
            said(),
            [
                (to_server, [5000, 8080], [iss1, 5001], TH_ACK, true, 9),
                (both, [PB, PA], [7001, 1001], TH_ACK, true, 0),
            ]
        );
        let states = [&st.src, &st.dst].map(|p| i32::from(p.state.get()));
        assert_eq!(states, [TCPS_ESTABLISHED; 2]);

        // From here the two speak, each with the numbers and in the family that it knows.
        for (a, t, want) in [
            (true, ack(1001, 7001), [iss1, 5001]),
            (false, ack(5001, iss1), [7001, 1001]),
        ] {
            let (v, pd) = go(a, t);
            assert_eq!(v, (PF_AFRT, 0));
            assert_eq!([ntohl(pd.tcp().th_seq), ntohl(pd.tcp().th_ack)], want);
        }
    }

    /// af-to: the packet's new addresses are left for `pf_translate_af`, its ports written; one
    /// from the stack side comes back by the wire key.
    #[test]
    fn a_packet_of_two_families_leaves_with_the_other_s_addresses() {
        let _s = setup();
        let st = nat64(TCP, 0);
        st.src.seqlo.set(1000);
        (st.src.seqhi.set(1001), st.src.max_win.set(500));
        st.src.state.set(TCPS_SYN_SENT as u8);
        (st.dst.seqhi.set(1), st.dst.max_win.set(1));

        let b = ip(AF_INET, TCP, &B4, &N4, &tcp(8080, 5000, syn_ack()));
        let mut pd = describe(PF_IN, &b);
        assert_eq!(
            pf_test_state(&mut pd, &mut Some(st.clone()), &mut 0),
            PF_AFRT
        );
        // The server's, though it came in as the client's do.
        assert_eq!(st.dst.state.get(), TCPS_SYN_SENT as u8);
        assert_eq!(
            (pd.naf, pd.nsaddr, pd.ndaddr),
            (AF_INET6, addr(&B6), addr(&A6))
        );
        assert_eq!((pd.tcp().th_sport, pd.tcp().th_dport), (port(PB), port(PA)));
        assert_eq!(pd.destchg, 1);
        assert_eq!(contents(pd.m.as_ref().unwrap())[..20], b[..20]);

        let b = ip(AF_INET6, TCP, &A6, &B6, &tcp(PA, PB, ack(1001, 5001)));
        let mut pd = describe(PF_IN, &b);
        assert_eq!(
            pf_test_state(&mut pd, &mut Some(st.clone()), &mut 0),
            PF_AFRT
        );
        let four = |a: &PfAddr| a.addr32(0);
        assert_eq!(
            (pd.naf, four(&pd.nsaddr), four(&pd.ndaddr)),
            (AF_INET, four(&addr(&N4)), four(&addr(&B4)))
        );
        assert_eq!(
            (pd.tcp().th_sport, pd.tcp().th_dport),
            (port(5000), port(8080))
        );
        assert_eq!(st.dst.state.get(), TCPS_ESTABLISHED as u8);
    }
}
/* </TESTS> */
