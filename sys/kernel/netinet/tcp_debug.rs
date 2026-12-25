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
 * Copyright (c) 1982, 1986, 1993
 *	The Regents of the University of California.  All rights reserved.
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
 *	@(#)tcp_debug.h	8.1 (Berkeley) 6/10/93
 */

/*
 * Copyright (c) 1982, 1986, 1993
 *	The Regents of the University of California.  All rights reserved.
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
 *	@(#)COPYRIGHT	1.1 (NRL) 17 January 1995
 *
 * NRL grants permission for redistribution and use in source and binary
 * forms, with or without modification, of the software and documentation
 * created at NRL provided that the following conditions are met:
 *
 * 1. Redistributions of source code must retain the above copyright
 *    notice, this list of conditions and the following disclaimer.
 * 2. Redistributions in binary form must reproduce the above copyright
 *    notice, this list of conditions and the following disclaimer in the
 *    documentation and/or other materials provided with the distribution.
 * 3. All advertising materials mentioning features or use of this software
 *    must display the following acknowledgements:
 *	This product includes software developed by the University of
 *	California, Berkeley and its contributors.
 *	This product includes software developed at the Information
 *	Technology Division, US Naval Research Laboratory.
 * 4. Neither the name of the NRL nor the names of its contributors
 *    may be used to endorse or promote products derived from this software
 *    without specific prior written permission.
 *
 * THE SOFTWARE PROVIDED BY NRL IS PROVIDED BY NRL AND CONTRIBUTORS ``AS
 * IS'' AND ANY EXPRESS OR IMPLIED WARRANTIES, INCLUDING, BUT NOT LIMITED
 * TO, THE IMPLIED WARRANTIES OF MERCHANTABILITY AND FITNESS FOR A
 * PARTICULAR PURPOSE ARE DISCLAIMED.  IN NO EVENT SHALL NRL OR
 * CONTRIBUTORS BE LIABLE FOR ANY DIRECT, INDIRECT, INCIDENTAL, SPECIAL,
 * EXEMPLARY, OR CONSEQUENTIAL DAMAGES (INCLUDING, BUT NOT LIMITED TO,
 * PROCUREMENT OF SUBSTITUTE GOODS OR SERVICES; LOSS OF USE, DATA, OR
 * PROFITS; OR BUSINESS INTERRUPTION) HOWEVER CAUSED AND ON ANY THEORY OF
 * LIABILITY, WHETHER IN CONTRACT, STRICT LIABILITY, OR TORT (INCLUDING
 * NEGLIGENCE OR OTHERWISE) ARISING IN ANY WAY OUT OF THE USE OF THIS
 * SOFTWARE, EVEN IF ADVISED OF THE POSSIBILITY OF SUCH DAMAGE.
 *
 * The views and conclusions contained in the software and documentation
 * are those of the authors and should not be interpreted as representing
 * official policies, either expressed or implied, of the US Naval
 * Research Laboratory (NRL).
 */
/* </LICENSES> */

/* <CODE> */
//! TCP debugging: `<netinet/tcp_debug.h>` (the trace record and the header overlays) and
//! `netinet/tcp_debug.c` (`tcp_trace`).
//!
//! Upstream: sys/netinet/tcp_debug.h @ 3ce1f3f79392
//! Upstream: sys/netinet/tcp_debug.c @ 3ce1f3f79392
//! LZ: sys/netinet/tcp_debug.rs@3c62ede68802
//!
//! With `SO_DEBUG` on a socket, the TCP input, output, user-request and timer paths call
//! [`tcp_trace`], which records the action, the state before it, the control block and the
//! segment's headers in the `tcp_debug[]` ring of `TCP_NDEBUG` entries. With `TCPDEBUG` the
//! record is also printed.
//!
//! Locks used to protect struct members in this file: \[D\] `tcp_debug_mtx`.
//!
//! ## Deviations
//! - The ring is LZ's record, not the C's `struct tcp_debug` (D-6, kept visible): `td_cb`,
//!   the C's copy of the whole `struct tcpcb`, is [`TcpDebugCb`] (the connection's state and
//!   sequence space, its timers' flags, its window and timing variables, copied member by
//!   member; the queues, timeouts and pointers are not copied), and the kernel exports no
//!   `_tcp_debug` or `_tcp_debx` symbol, so trpt(8), which reads both through kvm(3),
//!   finds nothing: as before the redesign (`bsd`'s `sys/netinet/tcp_debug.rs`). Closing
//!   the gap is a feature LZ never had (a `#[repr(C)]` replica of `struct tcpcb` and two
//!   exported symbols).
//! - `TCPDEBUG` is not configured (as in GENERIC): the ring is filled, the console printout
//!   (`tcpconsdebug`, `tanames[]`, `tcptimers[]`, `prurequests[]`) is not compiled. The
//!   module is compiled because `SMALL_KERNEL` is not set (`conf/files`: `!small_kernel`).
//! - `td_tcb` (`caddr_t`) is the address of the control block as a `usize`: callers pass the
//!   one they traced before a `tcp_close`, whose address alone is recorded. `headers` is
//!   `Option<&[u8]>`, the IP and TCP header bytes (`struct tcpiphdr` for IPv4, `struct
//!   tcpipv6hdr` for IPv6); `ostate` is an `i32`, the type of `t_state` here, and the record
//!   keeps the C's `short`.
//!
//! - The header sniffing of a record without a family (`PF_UNSPEC`, no control block's)
//!   compares the version nibble masked out of the first byte with `IPVERSION << 4`, LZ's
//!   choice: the C's `case IPVERSION` (4) against `ip6_vfc & IPV6_VERSION_MASK` (0x40 for
//!   IPv4) never matches, so the C leaves such an IPv4 record's headers zeroed where this
//!   module copies them. Inherited from LZ; the ring is read by no one (trpt(8) finds no
//!   symbol, above), so nothing sees the difference.
//!
//! ## Redesign
//! - The ring and `tcp_debx` are the data of a `hal::sync::mutex::Mutexed` (`tcp_debug_mtx`,
//!   `IPL_SOFTNET`), where LZ had a `StaticCell` changed under a separate mutex by an
//!   `unsafe` access; the headers are read with `hal::mem::pod::at` (LZ: two unaligned raw reads).
//!   The snapshot is taken from the kernel's [`TcpState`] (the members `struct tcpcb` keeps
//!   under the socket lock).

use core::mem::size_of;

use hal::cpu::intr::IPL_SOFTNET;
use hal::mem::pod;
use hal::sync::mutex::Mutexed;
use sysdefs::net::socket::{PF_INET, PF_INET6, PF_UNSPEC};
use sysdefs::netinet::in_::InAddr;
use sysdefs::netinet::ip::IPVERSION;
use sysdefs::netinet::ip_var::Ipovly;
use sysdefs::netinet::ip6::{IPV6_VERSION, IPV6_VERSION_MASK, Ip6Hdr};
use sysdefs::netinet::tcp::{TcpSeq, Tcphdr};

use crate::netinet::ip_icmp::iptime;
use crate::netinet::tcp_var::TcpState;

/// `TA_INPUT`.
pub const TA_INPUT: i16 = 0;
/// `TA_OUTPUT`.
pub const TA_OUTPUT: i16 = 1;
/// `TA_USER`.
pub const TA_USER: i16 = 2;
/// `TA_RESPOND`.
pub const TA_RESPOND: i16 = 3;
/// `TA_DROP`.
pub const TA_DROP: i16 = 4;
/// `TA_TIMER`.
pub const TA_TIMER: i16 = 5;

/// `TCP_NDEBUG`: the size of the ring.
pub const TCP_NDEBUG: usize = 100;

/// `struct tcpipv6hdr`: tcp+ip6 header.
#[repr(C)]
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Tcpipv6hdr {
    /// `ti6_i`: the IPv6 header.
    pub ti6_i: Ip6Hdr,
    /// `ti6_t`: the TCP header.
    pub ti6_t: Tcphdr,
}

sysdefs::abi_pod!(Tcpipv6hdr {
    ti6_i: Ip6Hdr,
    ti6_t: Tcphdr,
});

impl Tcpipv6hdr {
    /// An all-zero header pair.
    pub const fn zeroed() -> Self {
        Self {
            ti6_i: Ip6Hdr::zeroed(),
            ti6_t: ZERO_TH,
        }
    }
}

/// `struct tcpiphdr`: tcp+ip header, after ip options removed.
#[repr(C)]
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Tcpiphdr {
    /// Overlaid ip structure.
    pub ti_i: Ipovly,
    /// Tcp header.
    pub ti_t: Tcphdr,
}

sysdefs::abi_pod!(Tcpiphdr {
    ti_i: Ipovly,
    ti_t: Tcphdr,
});

impl Tcpiphdr {
    /// An all-zero header pair.
    pub const fn zeroed() -> Self {
        Self {
            ti_i: Ipovly {
                ih_x1: [0; 9],
                ih_pr: 0,
                ih_len: 0,
                ih_src: InAddr { s_addr: 0 },
                ih_dst: InAddr { s_addr: 0 },
            },
            ti_t: ZERO_TH,
        }
    }
}

/// The part of `struct tcpcb` a trace record keeps (see the deviations).
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct TcpDebugCb {
    /// `t_state`.
    pub t_state: i32,
    /// `t_rxtshift`.
    pub t_rxtshift: i16,
    /// `t_rxtcur`.
    pub t_rxtcur: i32,
    /// `t_dupacks`.
    pub t_dupacks: i16,
    /// `t_maxseg`.
    pub t_maxseg: u16,
    /// `t_force`.
    pub t_force: bool,
    /// `t_flags`.
    pub t_flags: u32,
    /// `snd_una`.
    pub snd_una: TcpSeq,
    /// `snd_nxt`.
    pub snd_nxt: TcpSeq,
    /// `snd_up`.
    pub snd_up: TcpSeq,
    /// `snd_wl1`.
    pub snd_wl1: TcpSeq,
    /// `snd_wl2`.
    pub snd_wl2: TcpSeq,
    /// `iss`.
    pub iss: TcpSeq,
    /// `snd_wnd`.
    pub snd_wnd: u64,
    /// `rcv_wnd`.
    pub rcv_wnd: u64,
    /// `rcv_nxt`.
    pub rcv_nxt: TcpSeq,
    /// `rcv_up`.
    pub rcv_up: TcpSeq,
    /// `irs`.
    pub irs: TcpSeq,
    /// `rcv_adv`.
    pub rcv_adv: TcpSeq,
    /// `snd_max`.
    pub snd_max: TcpSeq,
    /// `snd_cwnd`.
    pub snd_cwnd: u64,
    /// `snd_ssthresh`.
    pub snd_ssthresh: u64,
    /// `t_srtt`.
    pub t_srtt: i32,
    /// `t_rttvar`.
    pub t_rttvar: i32,
    /// `max_sndwnd`.
    pub max_sndwnd: u64,
    /// `snd_scale`.
    pub snd_scale: u8,
    /// `rcv_scale`.
    pub rcv_scale: u8,
    /// `pf`.
    pub pf: i32,
}

impl TcpDebugCb {
    /// An all-zero snapshot (the C's `bzero` of `td_cb`).
    pub const fn zeroed() -> Self {
        Self {
            t_state: 0,
            t_rxtshift: 0,
            t_rxtcur: 0,
            t_dupacks: 0,
            t_maxseg: 0,
            t_force: false,
            t_flags: 0,
            snd_una: 0,
            snd_nxt: 0,
            snd_up: 0,
            snd_wl1: 0,
            snd_wl2: 0,
            iss: 0,
            snd_wnd: 0,
            rcv_wnd: 0,
            rcv_nxt: 0,
            rcv_up: 0,
            irs: 0,
            rcv_adv: 0,
            snd_max: 0,
            snd_cwnd: 0,
            snd_ssthresh: 0,
            t_srtt: 0,
            t_rttvar: 0,
            max_sndwnd: 0,
            snd_scale: 0,
            rcv_scale: 0,
            pf: 0,
        }
    }

    /// The snapshot of `tp` (`td->td_cb = *tp`).
    pub fn of(tp: &TcpState) -> Self {
        Self {
            t_state: tp.t_state,
            t_rxtshift: tp.t_rxtshift,
            t_rxtcur: tp.t_rxtcur,
            t_dupacks: tp.t_dupacks,
            t_maxseg: tp.t_maxseg,
            t_force: tp.t_force,
            t_flags: tp.t_flags,
            snd_una: tp.snd_una,
            snd_nxt: tp.snd_nxt,
            snd_up: tp.snd_up,
            snd_wl1: tp.snd_wl1,
            snd_wl2: tp.snd_wl2,
            iss: tp.iss,
            snd_wnd: tp.snd_wnd,
            rcv_wnd: tp.rcv_wnd,
            rcv_nxt: tp.rcv_nxt,
            rcv_up: tp.rcv_up,
            irs: tp.irs,
            rcv_adv: tp.rcv_adv,
            snd_max: tp.snd_max,
            snd_cwnd: tp.snd_cwnd,
            snd_ssthresh: tp.snd_ssthresh,
            t_srtt: tp.t_srtt,
            t_rttvar: tp.t_rttvar,
            max_sndwnd: tp.max_sndwnd,
            snd_scale: tp.snd_scale,
            rcv_scale: tp.rcv_scale,
            pf: tp.pf,
        }
    }
}

/// `struct tcp_debug`: one trace record.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct TcpDebug {
    /// `td_time`.
    pub td_time: u32,
    /// `td_act` (`TA_*`).
    pub td_act: i16,
    /// `td_ostate`.
    pub td_ostate: i16,
    /// `td_tcb`: the address of the control block (see the deviations).
    pub td_tcb: usize,
    /// `td_ti`.
    pub td_ti: Tcpiphdr,
    /// `td_ti6`.
    pub td_ti6: Tcpipv6hdr,
    /// `td_req`.
    pub td_req: i16,
    /// `td_cb`.
    pub td_cb: TcpDebugCb,
}

impl TcpDebug {
    /// An all-zero record.
    pub const fn zeroed() -> Self {
        Self {
            td_time: 0,
            td_act: 0,
            td_ostate: 0,
            td_tcb: 0,
            td_ti: Tcpiphdr::zeroed(),
            td_ti6: Tcpipv6hdr::zeroed(),
            td_req: 0,
            td_cb: TcpDebugCb::zeroed(),
        }
    }
}

/// `tcp_debug[]` and `tcp_debx`, \[D\].
pub struct TcpDebugRing {
    /// `tcp_debug[TCP_NDEBUG]`.
    pub tcp_debug: [TcpDebug; TCP_NDEBUG],
    /// `tcp_debx`: the next record to write.
    pub tcp_debx: usize,
}

/// An all-zero TCP header, for the `const` initialisers.
const ZERO_TH: Tcphdr = Tcphdr {
    th_sport: 0,
    th_dport: 0,
    th_seq: 0,
    th_ack: 0,
    th_x2_off: 0,
    th_flags: 0,
    th_win: 0,
    th_sum: 0,
    th_urp: 0,
};

/// `tcp_debug_mtx` (TCP debug global mutex) and what it keeps: `tcp_debug[]`, `tcp_debx`.
pub static TCP_DEBUG: Mutexed<TcpDebugRing> = Mutexed::new(
    IPL_SOFTNET,
    TcpDebugRing {
        tcp_debug: [const { TcpDebug::zeroed() }; TCP_NDEBUG],
        tcp_debx: 0,
    },
);

/// `tcp_trace`: tcp debug routine: records action `act` on the control block whose state is
/// `tp` (state `ostate` before it, address `otp`) with the segment's `headers`.
pub fn tcp_trace(
    act: i16,
    ostate: i32,
    tp: Option<&TcpState>,
    otp: usize,
    headers: Option<&[u8]>,
    req: i32,
    len: i32,
) {
    let mut pf = i32::from(PF_UNSPEC);

    let mut ring = TCP_DEBUG.lock();
    let x = ring.tcp_debx;
    ring.tcp_debx += 1;
    if ring.tcp_debx == TCP_NDEBUG {
        ring.tcp_debx = 0;
    }
    let td = &mut ring.tcp_debug[x];
    td.td_time = iptime();
    td.td_act = act;
    td.td_ostate = ostate as i16;
    td.td_tcb = otp;
    match tp {
        Some(tp) => {
            pf = tp.pf;
            td.td_cb = TcpDebugCb::of(tp);
        }
        None => td.td_cb = TcpDebugCb::zeroed(),
    }

    td.td_ti6 = Tcpipv6hdr::zeroed();
    td.td_ti = Tcpiphdr::zeroed();
    if let Some(h) = headers {
        // The address family may be in tcpcb or ip header.
        if pf == i32::from(PF_UNSPEC) {
            match h.first().map(|b| b & IPV6_VERSION_MASK) {
                Some(IPV6_VERSION) => pf = i32::from(PF_INET6),
                Some(v) if v == IPVERSION << 4 => pf = i32::from(PF_INET),
                _ => {}
            }
        }
        if pf == i32::from(PF_INET6)
            && let Some(ti6) = pod::at::<Tcpipv6hdr>(h, 0)
        {
            td.td_ti6 = ti6;
            td.td_ti6.ti6_i.ip6_plen = len as u16;
        }
        if pf == i32::from(PF_INET)
            && let Some(ti) = pod::at::<Tcpiphdr>(h, 0)
        {
            td.td_ti = ti;
            td.td_ti.ti_i.ih_len = len as u16;
        }
    }

    td.td_req = req as i16;
    // TCPDEBUG: the console printout of the record; not configured.
}

/// The host tests that read the ring take this first, so another's records do not land in
/// the middle of theirs (the ring is one global).
#[cfg(any(test, feature = "doubles"))]
pub(crate) static RING_TEST: std::sync::Mutex<()> = std::sync::Mutex::new(());

const _: () = assert!(size_of::<Tcpiphdr>() == 40);
const _: () = assert!(size_of::<Tcpipv6hdr>() == 60);
/* </CODE> */

/* <TESTS> */
#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn trace_fills_the_ring_and_wraps_by_family() {
        let _ring = RING_TEST.lock().unwrap_or_else(|e| e.into_inner());
        let mut st = TcpState::new();
        st.t_state = 4;
        st.snd_una = 77;
        let mut hdr = [0u8; 40];
        hdr[0] = 0x45;
        let start = TCP_DEBUG.lock().tcp_debx;
        for _ in 0..TCP_NDEBUG {
            tcp_trace(TA_INPUT, 3, Some(&st), 0x1234, Some(&hdr), 0, 12);
        }
        let ring = TCP_DEBUG.lock();
        // Other tests may trace too, but none does: a whole turn comes back to the start.
        let wrapped = ring.tcp_debx == start;
        let td = ring.tcp_debug[(ring.tcp_debx + TCP_NDEBUG - 1) % TCP_NDEBUG];
        drop(ring);
        assert!(wrapped);
        assert_eq!(td.td_cb.snd_una, 77);
        assert_eq!(td.td_ostate, 3);
        assert_eq!(td.td_tcb, 0x1234);
        // IPv4 by the header's version nibble: the length replaces ih_len.
        assert_eq!(td.td_ti.ti_i.ih_len, 12);
        assert_eq!(td.td_ti6, Tcpipv6hdr::zeroed());

        // One test for the ring: parallel tests would interleave their records. A header
        // shorter than struct tcpiphdr is not copied (the C's sizes are its callers'; LZ
        // checked the length).
        tcp_trace(TA_OUTPUT, 1, None, 0, Some(&[0x45u8; 39]), 2, 7);
        let td = {
            let ring = TCP_DEBUG.lock();
            ring.tcp_debug[(ring.tcp_debx + TCP_NDEBUG - 1) % TCP_NDEBUG]
        };
        assert_eq!(td.td_ti, Tcpiphdr::zeroed());
        assert_eq!(td.td_cb, TcpDebugCb::zeroed());
        assert_eq!(td.td_req, 2);
        // The family from the control block wins over the header.
        st.pf = i32::from(PF_INET6);
        let mut hdr = [0u8; 60];
        hdr[0] = 0x60;
        hdr[59] = 0xaa;
        tcp_trace(TA_TIMER, 4, Some(&st), 0, Some(&hdr), 0, 99);
        let td = {
            let ring = TCP_DEBUG.lock();
            ring.tcp_debug[(ring.tcp_debx + TCP_NDEBUG - 1) % TCP_NDEBUG]
        };
        assert_eq!({ td.td_ti6.ti6_i.ip6_plen }, 99);
        assert_eq!(td.td_ti6.ti6_t.th_urp.to_ne_bytes()[1], 0xaa);
        assert_eq!(td.td_ti, Tcpiphdr::zeroed());
    }
}
/* </TESTS> */
