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
 * Copyright (c) 2001 Jean-Jacques Bernard-Gundol (jj@wabbitt.org)
 *
 * Redistribution and use in source and binary forms, with or without
 * modification, are permitted provided that the following conditions
 * are met:
 *
 * 1. Redistributions of source code must retain the above copyright
 *   notice, this list of conditions and the following disclaimer.
 * 2. Redistributions in binary form must reproduce the above copyright
 *   notice, this list of conditions and the following disclaimer in the
 *   documentation and/or other materials provided with the distribution.
 * 3. The name of the author may not be used to endorse or promote products
 *   derived from this software without specific prior written permission.
 *
 * THIS SOFTWARE IS PROVIDED BY THE AUTHOR ``AS IS'' AND ANY EXPRESS OR
 * IMPLIED WARRANTIES, INCLUDING, BUT NOT LIMITED TO, THE IMPLIED WARRANTIES
 * OF MERCHANTABILITY AND FITNESS FOR A PARTICULAR PURPOSE ARE DISCLAIMED.
 * IN NO EVENT SHALL THE AUTHOR BE LIABLE FOR ANY DIRECT, INDIRECT,
 * INCIDENTAL, SPECIAL, EXEMPLARY, OR CONSEQUENTIAL DAMAGES (INCLUDING, BUT
 * NOT LIMITED TO, PROCUREMENT OF SUBSTITUTE GOODS OR SERVICES; LOSS OF USE,
 * DATA, OR PROFITS; OR BUSINESS INTERRUPTION) HOWEVER CAUSED AND ON ANY
 * THEORY OF LIABILITY, WHETHER IN CONTRACT, STRICT LIABILITY, OR TORT
 * (INCLUDING NEGLIGENCE OR OTHERWISE) ARISING IN ANY WAY OUT OF THE USE OF
 * THIS SOFTWARE, EVEN IF ADVISED OF THE POSSIBILITY OF SUCH DAMAGE.
 */
/* </LICENSES> */

/* <CODE> */
//! `<netinet/ip_ipcomp.h>`'s header length and statistics: the IPComp counters as `net.inet.ipcomp.stats` returns
//! them (`struct ipcompstat`), the counter indices the kernel's per-CPU counters use (`enum
//! ipcomp_counters`, under `_KERNEL` in the C), and the sysctl names of the protocol.
//!
//! Upstream: sys/netinet/ip_ipcomp.h @ 3ce1f3f79392
//! Upstream: sys/netinet/ip_ipcomp.c @ 3ce1f3f79392
//! LZ: sys/netinet/ip_ipcomp.rs@e8249449d905
//!
//! ## Redesign
//! - N8.0d: `struct ipcompstat` and the indices of its per-CPU counters (`enum ipcomp_counters`),
//!   and the sysctl names `IPCOMPCTL_*` moved here from `bsd`'s `sys/bsd/netinet/ip_ipcomp.rs`,
//!   gone since N8.7. Nothing was renamed and no size, offset or value changed.
//! - N8.6c1a: `IPCOMP_HLENGTH` moved here too, for the kernel's transform.
//! - The statistics are `abi_pod!` (LZ had no `AbiPod` impl), with compile-time checks of the
//!   size, alignment and every field offset, the literals the C header gives on LP64.
//! - N9.0.7: `c_abi!` binds every public item to its C name, and `crate::check` holds its value
//!   or layout to the header's in every build.

crate::c_abi! {
    after "sys/types.h", "sys/socket.h", "netinet/in.h";
    struct ipcompstat = Ipcompstat;
    kernel enum ipcomp_counters = IpcompCounters;
}

/// `IPCOMP_HLENGTH`: the length of the IPComp header.
pub const IPCOMP_HLENGTH: usize = 4;

/// `struct ipcompstat`: the IPComp statistics as `net.inet.ipcomp.stats` returns them.
#[repr(C)]
#[derive(Clone, Copy, Debug, Default)]
pub struct Ipcompstat {
    /// Packet shorter than header shows.
    pub ipcomps_hdrops: u64,
    /// Protocol family not supported.
    pub ipcomps_nopf: u64,
    /// `ipcomps_notdb`.
    pub ipcomps_notdb: u64,
    /// `ipcomps_badkcr`.
    pub ipcomps_badkcr: u64,
    /// `ipcomps_qfull`.
    pub ipcomps_qfull: u64,
    /// `ipcomps_noxform`.
    pub ipcomps_noxform: u64,
    /// `ipcomps_wrap`.
    pub ipcomps_wrap: u64,
    /// Input IPcomp packets.
    pub ipcomps_input: u64,
    /// Output IPcomp packets.
    pub ipcomps_output: u64,
    /// Trying to use an invalid TDB.
    pub ipcomps_invalid: u64,
    /// Input bytes.
    pub ipcomps_ibytes: u64,
    /// Output bytes.
    pub ipcomps_obytes: u64,
    /// Packet got larger than `IP_MAXPACKET`.
    pub ipcomps_toobig: u64,
    /// Packet blocked due to policy.
    pub ipcomps_pdrops: u64,
    /// "Crypto" processing failure.
    pub ipcomps_crypto: u64,
    /// Packets too short for compress.
    pub ipcomps_minlen: u64,
    /// Packet output failure.
    pub ipcomps_outfail: u64,
}

crate::abi_pod!(Ipcompstat {
    ipcomps_hdrops: u64,
    ipcomps_nopf: u64,
    ipcomps_notdb: u64,
    ipcomps_badkcr: u64,
    ipcomps_qfull: u64,
    ipcomps_noxform: u64,
    ipcomps_wrap: u64,
    ipcomps_input: u64,
    ipcomps_output: u64,
    ipcomps_invalid: u64,
    ipcomps_ibytes: u64,
    ipcomps_obytes: u64,
    ipcomps_toobig: u64,
    ipcomps_pdrops: u64,
    ipcomps_crypto: u64,
    ipcomps_minlen: u64,
    ipcomps_outfail: u64,
});

// Names for IPCOMP sysctl objects

/// `IPCOMPCTL_ENABLE`: enable COMP processing.
pub const IPCOMPCTL_ENABLE: i32 = 1;
/// `IPCOMPCTL_STATS`: COMP stats.
pub const IPCOMPCTL_STATS: i32 = 2;
/// `IPCOMPCTL_MAXID`.
pub const IPCOMPCTL_MAXID: i32 = 3;

/// `enum ipcomp_counters`: one per field of [`Ipcompstat`], in the same order.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[repr(u32)]
pub enum IpcompCounters {
    /// Packet shorter than header shows.
    IpcompsHdrops,
    /// Protocol family not supported.
    IpcompsNopf,
    /// `ipcomps_notdb`.
    IpcompsNotdb,
    /// `ipcomps_badkcr`.
    IpcompsBadkcr,
    /// `ipcomps_qfull`.
    IpcompsQfull,
    /// `ipcomps_noxform`.
    IpcompsNoxform,
    /// `ipcomps_wrap`.
    IpcompsWrap,
    /// Input IPcomp packets.
    IpcompsInput,
    /// Output IPcomp packets.
    IpcompsOutput,
    /// Trying to use an invalid TDB.
    IpcompsInvalid,
    /// Input bytes.
    IpcompsIbytes,
    /// Output bytes.
    IpcompsObytes,
    /// Packet got larger than `IP_MAXPACKET`.
    IpcompsToobig,
    /// Packet blocked due to policy.
    IpcompsPdrops,
    /// "Crypto" processing failure.
    IpcompsCrypto,
    /// Packets too short for compress.
    IpcompsMinlen,
    /// Packet output failure.
    IpcompsOutfail,
    /// `ipcomps_ncounters`.
    IpcompsNcounters,
}

// The layout of `struct ipcompstat` on LP64 (amd64 and arm64 alike).
const _: () = {
    use core::mem::{align_of, offset_of, size_of};

    assert!(size_of::<Ipcompstat>() == 136 && align_of::<Ipcompstat>() == 8);
    assert!(offset_of!(Ipcompstat, ipcomps_hdrops) == 0);
    assert!(offset_of!(Ipcompstat, ipcomps_nopf) == 8);
    assert!(offset_of!(Ipcompstat, ipcomps_notdb) == 16);
    assert!(offset_of!(Ipcompstat, ipcomps_badkcr) == 24);
    assert!(offset_of!(Ipcompstat, ipcomps_qfull) == 32);
    assert!(offset_of!(Ipcompstat, ipcomps_noxform) == 40);
    assert!(offset_of!(Ipcompstat, ipcomps_wrap) == 48);
    assert!(offset_of!(Ipcompstat, ipcomps_input) == 56);
    assert!(offset_of!(Ipcompstat, ipcomps_output) == 64);
    assert!(offset_of!(Ipcompstat, ipcomps_invalid) == 72);
    assert!(offset_of!(Ipcompstat, ipcomps_ibytes) == 80);
    assert!(offset_of!(Ipcompstat, ipcomps_obytes) == 88);
    assert!(offset_of!(Ipcompstat, ipcomps_toobig) == 96);
    assert!(offset_of!(Ipcompstat, ipcomps_pdrops) == 104);
    assert!(offset_of!(Ipcompstat, ipcomps_crypto) == 112);
    assert!(offset_of!(Ipcompstat, ipcomps_minlen) == 120);
    assert!(offset_of!(Ipcompstat, ipcomps_outfail) == 128);
};
/* </CODE> */
