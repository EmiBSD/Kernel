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
 * The authors of this code are John Ioannidis (ji@tla.org),
 * Angelos D. Keromytis (kermit@csd.uch.gr) and
 * Niels Provos (provos@physnet.uni-hamburg.de).
 *
 * The original version of this code was written by John Ioannidis
 * for BSD/OS in Athens, Greece, in November 1995.
 *
 * Ported to OpenBSD and NetBSD, with additional transforms, in December 1996,
 * by Angelos D. Keromytis.
 *
 * Additional transforms and features in 1997 and 1998 by Angelos D. Keromytis
 * and Niels Provos.
 *
 * Additional features in 1999 by Angelos D. Keromytis.
 *
 * Copyright (C) 1995, 1996, 1997, 1998, 1999 by John Ioannidis,
 * Angelos D. Keromytis and Niels Provos.
 * Copyright (c) 2001, Angelos D. Keromytis.
 *
 * Permission to use, copy, and modify this software with or without fee
 * is hereby granted, provided that this entire notice is included in
 * all copies of any software which is or includes a copy or
 * modification of this software.
 * You may use this code under the GNU public license if you so wish. Please
 * contribute changes back to the authors under this freer than GPL license
 * so that we may further the use of strong encryption without limitations to
 * all.
 *
 * THIS SOFTWARE IS BEING PROVIDED "AS IS", WITHOUT ANY EXPRESS OR
 * IMPLIED WARRANTY. IN PARTICULAR, NONE OF THE AUTHORS MAKES ANY
 * REPRESENTATION OR WARRANTY OF ANY KIND CONCERNING THE
 * MERCHANTABILITY OF THIS SOFTWARE OR ITS FITNESS FOR ANY PARTICULAR
 * PURPOSE.
 */

/*
 * The authors of this code are John Ioannidis (ji@tla.org),
 * Angelos D. Keromytis (kermit@csd.uch.gr) and
 * Niels Provos (provos@physnet.uni-hamburg.de).
 *
 * The original version of this code was written by John Ioannidis
 * for BSD/OS in Athens, Greece, in November 1995.
 *
 * Ported to OpenBSD and NetBSD, with additional transforms, in December 1996,
 * by Angelos D. Keromytis.
 *
 * Additional transforms and features in 1997 and 1998 by Angelos D. Keromytis
 * and Niels Provos.
 *
 * Additional features in 1999 by Angelos D. Keromytis.
 *
 * Copyright (C) 1995, 1996, 1997, 1998, 1999 by John Ioannidis,
 * Angelos D. Keromytis and Niels Provos.
 * Copyright (c) 2001, Angelos D. Keromytis.
 *
 * Permission to use, copy, and modify this software with or without fee
 * is hereby granted, provided that this entire notice is included in
 * all copies of any software which is or includes a copy or
 * modification of this software.
 * You may use this code under the GNU public license if you so wish. Please
 * contribute changes back to the authors under this freer than GPL license
 * so that we may further the use of strong encryption without limitations to
 * all.
 *
 * THIS SOFTWARE IS BEING PROVIDED "AS IS", WITHOUT ANY EXPRESS OR
 * IMPLIED WARRANTY. IN PARTICULAR, NONE OF THE AUTHORS MAKES ANY
 * REPRESENTATION OR WARRANTY OF ANY KIND CONCERNING THE
 * MERCHANTABILITY OF THIS SOFTWARE OR ITS FITNESS FOR ANY PARTICULAR
 * PURPOSE.
 */
/* </LICENSES> */

/* <CODE> */
//! `<netinet/ip_ipip.h>`'s statistics: the IP-in-IP counters as `net.inet.ipip.stats` returns them
//! (`struct ipipstat`), the counter indices the kernel's per-CPU counters use (`enum
//! ipipstat_counters`, under `_KERNEL` in the C), and the sysctl names of the protocol.
//!
//! Upstream: sys/netinet/ip_ipip.h @ 3ce1f3f79392
//! Upstream: sys/netinet/ip_ipip.c @ 3ce1f3f79392
//! LZ: sys/netinet/ip_ipip.rs@e8249449d905
//!
//! ## Redesign
//! - N8.0d: `struct ipipstat` and the indices of its per-CPU counters (`enum ipipstat_counters`),
//!   and the sysctl names `IPIPCTL_*` moved here from `bsd`'s `sys/bsd/netinet/ip_ipip.rs`, gone
//!   since N8.7. Nothing was renamed and no size, offset or value changed.
//! - The statistics are `abi_pod!` (LZ had no `AbiPod` impl), with compile-time checks of the
//!   size, alignment and every field offset, the literals the C header gives on LP64.
//! - N9.0.7: `c_abi!` binds every public item to its C name, and `crate::check` holds its value
//!   or layout to the header's in every build.

crate::c_abi! {
    after "sys/types.h", "sys/socket.h", "netinet/in.h";
    struct ipipstat = Ipipstat;
    kernel enum ipipstat_counters = IpipstatCounters;
}

/// `struct ipipstat`: the IP-in-IP statistics as `net.inet.ipip.stats` returns them.
#[repr(C)]
#[derive(Clone, Copy, Debug, Default)]
pub struct Ipipstat {
    /// Total input packets.
    pub ipips_ipackets: u64,
    /// Total output packets.
    pub ipips_opackets: u64,
    /// Packet shorter than header shows.
    pub ipips_hdrops: u64,
    /// `ipips_qfull`.
    pub ipips_qfull: u64,
    /// `ipips_ibytes`.
    pub ipips_ibytes: u64,
    /// `ipips_obytes`.
    pub ipips_obytes: u64,
    /// Packet dropped due to policy.
    pub ipips_pdrops: u64,
    /// IP spoofing attempts.
    pub ipips_spoof: u64,
    /// Protocol family mismatch.
    pub ipips_family: u64,
    /// Missing tunnel endpoint address.
    pub ipips_unspec: u64,
}

crate::abi_pod!(Ipipstat {
    ipips_ipackets: u64,
    ipips_opackets: u64,
    ipips_hdrops: u64,
    ipips_qfull: u64,
    ipips_ibytes: u64,
    ipips_obytes: u64,
    ipips_pdrops: u64,
    ipips_spoof: u64,
    ipips_family: u64,
    ipips_unspec: u64,
});

// Names for IPIP sysctl objects

/// `IPIPCTL_ALLOW`: accept incoming IP4 packets.
pub const IPIPCTL_ALLOW: i32 = 1;
/// `IPIPCTL_STATS`: IPIP stats.
pub const IPIPCTL_STATS: i32 = 2;
/// `IPIPCTL_MAXID`.
pub const IPIPCTL_MAXID: i32 = 3;

/// `enum ipipstat_counters`: one per field of [`Ipipstat`], in the same order.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[repr(u32)]
pub enum IpipstatCounters {
    /// `ipips_ipackets`.
    IpipsIpackets,
    /// `ipips_opackets`.
    IpipsOpackets,
    /// `ipips_hdrops`.
    IpipsHdrops,
    /// `ipips_qfull`.
    IpipsQfull,
    /// `ipips_ibytes`.
    IpipsIbytes,
    /// `ipips_obytes`.
    IpipsObytes,
    /// `ipips_pdrops`.
    IpipsPdrops,
    /// `ipips_spoof`.
    IpipsSpoof,
    /// `ipips_family`.
    IpipsFamily,
    /// `ipips_unspec`.
    IpipsUnspec,
    /// `ipips_ncounters`.
    IpipsNcounters,
}

// The layout of `struct ipipstat` on LP64 (amd64 and arm64 alike).
const _: () = {
    use core::mem::{align_of, offset_of, size_of};

    assert!(size_of::<Ipipstat>() == 80 && align_of::<Ipipstat>() == 8);
    assert!(offset_of!(Ipipstat, ipips_ipackets) == 0);
    assert!(offset_of!(Ipipstat, ipips_opackets) == 8);
    assert!(offset_of!(Ipipstat, ipips_hdrops) == 16);
    assert!(offset_of!(Ipipstat, ipips_qfull) == 24);
    assert!(offset_of!(Ipipstat, ipips_ibytes) == 32);
    assert!(offset_of!(Ipipstat, ipips_obytes) == 40);
    assert!(offset_of!(Ipipstat, ipips_pdrops) == 48);
    assert!(offset_of!(Ipipstat, ipips_spoof) == 56);
    assert!(offset_of!(Ipipstat, ipips_family) == 64);
    assert!(offset_of!(Ipipstat, ipips_unspec) == 72);
};
/* </CODE> */
