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
 *	@(#)igmp_var.h	8.1 (Berkeley) 7/19/93
 */
/* </LICENSES> */

/* <CODE> */
//! Internet Group Management Protocol (IGMP), implementation-specific definitions, the
//! kernel's half of `<netinet/igmp_var.h>`: the counters' indices, the report a membership
//! change asks for and the random delay. The userland half (`struct igmpstat`, the sysctl
//! names) is `sysdefs::netinet::igmp_var`. Written by Steve Deering, Stanford, May 1988.
//! Modified by Rosen Sharma, Stanford, Aug 1994. Modified by Bill Fenner, Xerox PARC, Feb
//! 1995. MULTICAST 1.3.
//!
//! Upstream: sys/netinet/igmp_var.h @ 3ce1f3f79392
//! LZ: sys/netinet/igmp_var.rs@3c62ede68802
//!
//! ## Redesign
//! - `igmpstat_inc` bumps `kernel::netinet::igmp`'s `IGMPCOUNTERS`, a `hal::sync::percpu::Counters`
//!   (the C's `cpumem`; LZ: a static array of atomics), `#[inline]`.
//! - `struct igmp_pktinfo`'s `ipi_list` is the list node `igmp_fasttimo` makes of each report
//!   (`kernel::netinet::igmp`), not a member: the other callers keep the record on their
//!   stack.

use hal::random::arc4random_uniform;
use sysdefs::netinet::in_::InAddr;

use crate::netinet::igmp::IGMPCOUNTERS;

/// `enum igmpstat_counters`: the indices of `IGMPCOUNTERS`, one per field of `struct
/// igmpstat` in the same order.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[repr(u32)]
pub enum IgmpstatCounters {
    /// `igps_rcv_total`: total IGMP messages received.
    IgpsRcvTotal,
    /// `igps_rcv_tooshort`: received with too few bytes.
    IgpsRcvTooshort,
    /// `igps_rcv_badsum`: received with bad checksum.
    IgpsRcvBadsum,
    /// `igps_rcv_queries`: received membership queries.
    IgpsRcvQueries,
    /// `igps_rcv_badqueries`: received invalid queries.
    IgpsRcvBadqueries,
    /// `igps_rcv_reports`: received membership reports.
    IgpsRcvReports,
    /// `igps_rcv_badreports`: received invalid reports.
    IgpsRcvBadreports,
    /// `igps_rcv_ourreports`: received reports for our groups.
    IgpsRcvOurreports,
    /// `igps_snd_reports`: sent membership reports.
    IgpsSndReports,
    /// `igps_ncounters`.
    IgpsNcounters,
}

/// The number of counters (`igps_ncounters`).
pub const IGPS_NCOUNTERS: usize = IgmpstatCounters::IgpsNcounters as usize;

/// `struct igmp_pktinfo`: the report or leave message a membership change asks
/// `igmp_sendpkt` to send (`ipi_ifidx` 0: none).
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct IgmpPktinfo {
    /// `ipi_addr`: the group the message is about.
    pub ipi_addr: InAddr,
    /// Where the message goes: a report to its group, a leave to the all-routers group. The C
    /// has one address for both (docs/OPENBSD_BUGS.md, row 1090).
    pub ipi_dst: InAddr,
    /// `ipi_rdomain`.
    pub ipi_rdomain: u32,
    /// `ipi_ifidx`: the interface the message leaves on.
    pub ipi_ifidx: u32,
    /// `ipi_type`: the IGMP message type.
    pub ipi_type: i32,
}

/// `igmpstat_inc(c)`.
#[inline]
pub fn igmpstat_inc(c: IgmpstatCounters) {
    IGMPCOUNTERS.inc(c as usize);
}

/// `IGMP_RANDOM_DELAY(X)`: a random timer value between 1 and `x` (`IGMP_MAX_REPORTING_DELAY`
/// times the countdown frequency).
#[inline]
pub fn igmp_random_delay(x: u32) -> u32 {
    arc4random_uniform(x) + 1
}

// The counters are the structure's words (`CTASSERT` in `igmp_sysctl_igmpstat`).
const _: () =
    assert!(size_of::<sysdefs::netinet::igmp_var::Igmpstat>() == IGPS_NCOUNTERS * size_of::<u64>());
/* </CODE> */
