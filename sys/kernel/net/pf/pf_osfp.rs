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
 * Copyright (c) 2003 Mike Frantzen <frantzen@w4g.org>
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
 *
 */
/* </LICENSES> */

/* <CODE> */
//! Passive operating system fingerprinting, for the kernel's pf: the fingerprints `pfctl(8)`
//! loads from `pf.os(5)`, matched against the TCP SYNs of the rules with `os "name"`.
//!
//! Upstream: sys/net/pf_osfp.c @ 3ce1f3f79392
//! LZ: sys/net/pf_osfp.rs@e8249449d905
//!
//! A fingerprint is what a SYN shows of its sender: window, TTL, DF, packet size, the order
//! of the TCP options, MSS, window scale, a zero timestamp ([`PfOsfpKey`]). The list
//! (`PF_OSFP`, `pf_osfp_list`) keeps them in the order they were added, each with the
//! operating systems it identifies, the last added first. [`pf_osfp_fingerprint`] answers the
//! systems of the first fingerprint a packet's SYN matches, its TTL allowed to have dropped by
//! `PF_OSFP_MAXTTL_OFFSET` hops, and [`pf_osfp_match`] compares a rule's packed OS id with
//! them. All of it is under `PF_LOCK`; the three functions of the ioctls take it themselves.
//!
//! The C file is also compiled into `tcpdump(8)`: what it has outside `_KERNEL` (its pools
//! over `malloc`, `getnameinfo`) is userland's.
//!
//! ## Redesign
//! - The members a lookup compares are one value, [`PfOsfpKey`]: a SYN's, an ioctl's and a
//!   listed fingerprint's are the same type. The C and LZ use a whole `struct
//!   pf_os_fingerprint` on the stack, its lists unused; its `find_exact` is the type's `==`.
//! - Both lists are `OwnedSlist`s of pool boxes. A fingerprint owns its systems, so taking it
//!   off the list frees both, and one that is not used goes back by its drop, after the lock
//!   as in the C.
//! - The outer list and the systems of each fingerprint are cells of `PF_LOCK` of two parts
//!   ([`PART_LIST`], [`PART_OSES`]): `pf_osfp_add` puts a system on a fingerprint the list is
//!   lending. `pf_osfp_insert`'s walk to the tail is the list's `push_tail`.
//! - The list pf lends its evaluation is [`PfOsfpEnlist`], borrowed from the witness of
//!   `PF_LOCK`: it cannot outlive the hold, where the C's pointer dangles after a flush.
//! - The TCP header comes as bytes, options included, and the options are walked by slices:
//!   no length read from the packet is used as an index before it is checked against them.
//!
//! ## Deviations
//! - [`pf_osfp_get`] answers 0 in `fp_os.fp_entry`, a list link: the C copies the kernel
//!   address of the next entry to userland (`docs/OPENBSD_BUGS.md`).
//! - A header shorter than `th_off` says has no fingerprint; the C's caller always copies
//!   `th_off << 2` bytes.
//! - The bytes of the header that a `th_off` under 5 leaves out are 0, where the C's array is
//!   not initialised. No packet shows it: `pf_setup_pdesc` drops such a segment before any
//!   rule sees it (`docs/OPENBSD_BUGS.md` 680, withdrawn).
//! - `PFDEBUG` is not configured, so nothing calls `pf_osfp_validate`, as in the C: it is
//!   compiled for the tests alone.

use core::fmt;

use hal::cpu::intr::IPL_NONE;
use hal::ds::owned::{OwnedSlist, SlistLink};
use hal::mem::pod;
use hal::mem::pool::{BoxPool, PR_LIMITFAIL, PR_WAITOK, Pooled};
use hal::sync::once::OnceStatic;
use hal::sync::rwlock::{Divisible, ExclGuarded};
use sysdefs::base::errno::Errno;
use sysdefs::base::syslog::{LOG_DEBUG, LOG_INFO};
use sysdefs::net::pfvar::{
    FP_CLASS_BITS, FP_SUBTYPE_BITS, FP_VERSION_BITS, PF_OSFP_ANY, PF_OSFP_DF, PF_OSFP_INET6,
    PF_OSFP_LEN, PF_OSFP_MAXTTL_OFFSET, PF_OSFP_MSS_DC, PF_OSFP_MSS_MOD, PF_OSFP_PSIZE_DC,
    PF_OSFP_PSIZE_MOD, PF_OSFP_TCPOPT_BITS, PF_OSFP_TCPOPT_MSS, PF_OSFP_TCPOPT_NOP,
    PF_OSFP_TCPOPT_SACK, PF_OSFP_TCPOPT_TS, PF_OSFP_TCPOPT_WSCALE, PF_OSFP_TS0, PF_OSFP_UNKNOWN,
    PF_OSFP_WSCALE_DC, PF_OSFP_WSCALE_MOD, PF_OSFP_WSIZE_DC, PF_OSFP_WSIZE_MOD, PF_OSFP_WSIZE_MSS,
    PF_OSFP_WSIZE_MTU, PfOsfp, PfOsfpIoctl, PfOsfpIoctlEntry, PfTcpopts,
};
use sysdefs::net::socket::{AF_INET, AF_INET6};
use sysdefs::netinet::in_::IPPROTO_TCP;
use sysdefs::netinet::ip::{IP_DF, IP_OFFMASK, Ip};
use sysdefs::netinet::ip6::Ip6Hdr;
use sysdefs::netinet::tcp::{
    TCPOLEN_TIMESTAMP, TCPOPT_EOL, TCPOPT_MAXSEG, TCPOPT_NOP, TCPOPT_SACK_PERMITTED,
    TCPOPT_TIMESTAMP, TCPOPT_WINDOW, TH_ACK, TH_SYN, Tcphdr,
};

use crate::base::prf::Str;
use crate::net::pf::pd::{PfPdesc, PfPdescHdr, pf_pull_hdr};
use crate::net::pf::pf_ruleset::dpfprintf;
use crate::net::pf::pfvar::made;
use crate::net::pf::pfvar_priv::{PF_LOCK, PfWrite, pf_lock};
use crate::netinet::if_ether::InAddrFmt;
use crate::netinet6::nd6::In6Ntop;
#[cfg(test)]
use sysdefs::base::syslog::LOG_NOTICE;

/// `SMART_MSS`: the MSS some NAT devices and DSL routers put in place of the sender's, whose
/// window stays a multiple of its own.
const SMART_MSS: u32 = 1460;
/// `MTUOFF`: the IPv4 and TCP headers, without options.
const MTUOFF: u32 = (size_of::<Ip>() + size_of::<Tcphdr>()) as u32;
/// `SMART_MTU`.
const SMART_MTU: u32 = SMART_MSS + MTUOFF;

/// The part of `PF_LOCK` that opens the list of fingerprints.
const PART_LIST: u8 = 0;
/// The part of `PF_LOCK` that opens the systems of a fingerprint.
const PART_OSES: u8 = 1;

/// What identifies a fingerprint: the members of `struct pf_os_fingerprint` that come from a
/// SYN or from the ioctl.
#[derive(Clone, Copy, Default, PartialEq, Eq, Debug)]
#[allow(
    clippy::struct_field_names,
    reason = "the fields keep the C struct pf_os_fingerprint's fp_* names so the C can be grepped"
)]
pub(crate) struct PfOsfpKey {
    /// `fp_tcpopts`: the kinds of the TCP options, `PF_OSFP_TCPOPT_BITS` each, the last one
    /// lowest; past 21 options the first ones are shifted out.
    pub fp_tcpopts: PfTcpopts,
    /// `fp_wsize`: the TCP window, or what `PF_OSFP_WSIZE_*` makes of it.
    pub fp_wsize: u16,
    /// `fp_psize`: the length of the IP packet.
    pub fp_psize: u16,
    /// `fp_mss`: the TCP MSS.
    pub fp_mss: u16,
    /// `fp_flags`: `PF_OSFP_*`.
    pub fp_flags: u16,
    /// `fp_optcnt`: the number of TCP options.
    pub fp_optcnt: u8,
    /// `fp_wscale`: the TCP window scale.
    pub fp_wscale: u8,
    /// `fp_ttl`: the TTL the system sends with.
    pub fp_ttl: u8,
}

impl PfOsfpKey {
    /// The fingerprint an ioctl carries.
    fn of_ioctl(io: &PfOsfpIoctl) -> Self {
        Self {
            fp_tcpopts: io.fp_tcpopts,
            fp_wsize: io.fp_wsize,
            fp_psize: io.fp_psize,
            fp_mss: io.fp_mss,
            fp_flags: io.fp_flags,
            fp_optcnt: io.fp_optcnt,
            fp_wscale: io.fp_wscale,
            fp_ttl: io.fp_ttl,
        }
    }

    /// The fingerprint of the SYN `th` with the options `opts`, sent in the packet of `ip`
    /// or, without one, of `ip6`. `None` for a fragment, for no IP header and for options
    /// that are malformed or that no fingerprint has.
    fn of_syn(ip: Option<&Ip>, ip6: Option<&Ip6Hdr>, th: &Tcphdr, opts: &[u8]) -> Option<Self> {
        let mut fp = Self {
            fp_wsize: u16::from_be(th.th_win),
            ..Self::default()
        };
        if let Some(ip) = ip {
            let off = u16::from_be(ip.ip_off);
            if off & IP_OFFMASK != 0 {
                return None;
            }
            fp.fp_psize = u16::from_be(ip.ip_len);
            fp.fp_ttl = ip.ip_ttl;
            if off & IP_DF != 0 {
                fp.fp_flags |= PF_OSFP_DF;
            }
        } else {
            let ip6 = ip6?;
            // A jumbo payload has a length of 0 here, as in the C.
            fp.fp_psize = u16::from_be(ip6.ip6_plen).wrapping_add(size_of::<Ip6Hdr>() as u16);
            fp.fp_ttl = ip6.ip6_hlim;
            fp.fp_flags |= PF_OSFP_DF | PF_OSFP_INET6;
        }
        fp.add_options(opts)?;
        Some(fp)
    }

    /// Reads the TCP options `opts` into the fingerprint. `None` for an option of a kind that
    /// is not counted here, or whose length is under 2 or past the end.
    fn add_options(&mut self, opts: &[u8]) -> Option<()> {
        let mut left = opts;
        while let Some((&kind, rest)) = left.split_first() {
            if kind == TCPOPT_EOL {
                break;
            }
            let packed = if kind == TCPOPT_NOP {
                left = rest;
                PF_OSFP_TCPOPT_NOP
            } else {
                let len = usize::from(*rest.first()?);
                if len < 2 {
                    return None;
                }
                let (opt, after) = left.split_at_checked(len)?;
                left = after;
                match kind {
                    TCPOPT_MAXSEG => {
                        if let [_, _, a, b, ..] = *opt {
                            self.fp_mss = u16::from_ne_bytes([a, b]);
                        }
                        // Also when the option is too short to have set it, as the C: an MSS
                        // of an earlier option is swapped back (`docs/OPENBSD_BUGS.md`).
                        self.fp_mss = u16::from_be(self.fp_mss);
                        PF_OSFP_TCPOPT_MSS
                    }
                    TCPOPT_WINDOW => {
                        if let [_, _, scale, ..] = *opt {
                            self.fp_wscale = scale;
                        }
                        PF_OSFP_TCPOPT_WSCALE
                    }
                    TCPOPT_SACK_PERMITTED => PF_OSFP_TCPOPT_SACK,
                    TCPOPT_TIMESTAMP => {
                        if len >= usize::from(TCPOLEN_TIMESTAMP) && opt[2..6] == [0; 4] {
                            self.fp_flags |= PF_OSFP_TS0;
                        }
                        PF_OSFP_TCPOPT_TS
                    }
                    _ => return None,
                }
            };
            self.fp_optcnt = self.fp_optcnt.wrapping_add(1);
            self.fp_tcpopts = (self.fp_tcpopts << PF_OSFP_TCPOPT_BITS) | packed;
        }
        Some(())
    }

    /// Whether this fingerprint, a listed one, is `syn`'s: the TTL at most `ttldiff` above
    /// it, the options, DF and the zero timestamp the same, and each number equal, a multiple
    /// or not looked at, as the flags say.
    fn matches(&self, syn: &Self, ttldiff: u8) -> bool {
        const SAME: u16 = PF_OSFP_DF | PF_OSFP_TS0;
        let number = |modulus: u16, any: u16, listed: u16, seen: u16| {
            if self.fp_flags & any != 0 {
                true
            } else if self.fp_flags & modulus != 0 {
                listed != 0 && seen.is_multiple_of(listed)
            } else {
                listed == seen
            }
        };
        self.fp_tcpopts == syn.fp_tcpopts
            && self.fp_optcnt == syn.fp_optcnt
            && self
                .fp_ttl
                .checked_sub(syn.fp_ttl)
                .is_some_and(|hops| hops <= ttldiff)
            && self.fp_flags & SAME == syn.fp_flags & SAME
            && number(
                PF_OSFP_PSIZE_MOD,
                PF_OSFP_PSIZE_DC,
                self.fp_psize,
                syn.fp_psize,
            )
            && number(PF_OSFP_MSS_MOD, PF_OSFP_MSS_DC, self.fp_mss, syn.fp_mss)
            && number(
                PF_OSFP_WSCALE_MOD,
                PF_OSFP_WSCALE_DC,
                u16::from(self.fp_wscale),
                u16::from(syn.fp_wscale),
            )
            && self.matches_window(syn)
    }

    /// The window's part of [`PfOsfpKey::matches`]: a number of the SYN's MSS or MTU, or of
    /// the usual ones when a router rewrote the MSS; a multiple; or the window itself.
    fn matches_window(&self, syn: &Self) -> bool {
        let (listed, window) = (u32::from(self.fp_wsize), u32::from(syn.fp_wsize));
        let mss = u32::from(syn.fp_mss);
        let times = |unit: u32| window.is_multiple_of(unit) && window / unit == listed;
        if self.fp_flags & PF_OSFP_WSIZE_DC != 0 {
            true
        } else if self.fp_flags & PF_OSFP_WSIZE_MSS != 0 {
            mss != 0 && (times(mss) || times(SMART_MSS))
        } else if self.fp_flags & PF_OSFP_WSIZE_MTU != 0 {
            mss != 0 && (times(mss + MTUOFF) || times(SMART_MTU))
        } else if self.fp_flags & PF_OSFP_WSIZE_MOD != 0 {
            listed != 0 && window.is_multiple_of(listed)
        } else {
            listed == window
        }
    }
}

/// `struct pf_osfp_entry`: an operating system a fingerprint identifies.
pub struct PfOsfpEntry {
    /// `fp_entry`.
    link: SlistLink<PfOsfpEntry>,
    /// `fp_os`: the packed id.
    os: PfOsfp,
    /// `fp_enflags`: `PF_OSFP_EXPANDED`, `_GENERIC`, `_NODETAIL`.
    enflags: i32,
    /// `fp_class_nm`.
    class_nm: [u8; PF_OSFP_LEN],
    /// `fp_version_nm`.
    version_nm: [u8; PF_OSFP_LEN],
    /// `fp_subtype_nm`.
    subtype_nm: [u8; PF_OSFP_LEN],
}

impl PfOsfpEntry {
    /// The system an ioctl carries; the link in it is not looked at.
    fn of_ioctl(os: &PfOsfpIoctlEntry) -> Self {
        Self {
            link: SlistLink::new(),
            os: os.fp_os,
            enflags: os.fp_enflags,
            class_nm: os.fp_class_nm,
            version_nm: os.fp_version_nm,
            subtype_nm: os.fp_subtype_nm,
        }
    }

    /// The system as an ioctl carries it, its link 0.
    fn to_ioctl(&self) -> PfOsfpIoctlEntry {
        PfOsfpIoctlEntry {
            fp_entry: 0,
            fp_os: self.os,
            fp_enflags: self.enflags,
            fp_class_nm: self.class_nm,
            fp_version_nm: self.version_nm,
            fp_subtype_nm: self.subtype_nm,
        }
    }
}

hal::slist_adapter!(
    /// `struct pf_osfp_enlist`: the systems of a fingerprint.
    pub PfOsfpEntries: PfOsfpEntry, link
);

/// `struct pf_os_fingerprint`: a listed fingerprint.
pub struct PfOsFingerprint {
    /// What identifies it, set before it is listed.
    key: PfOsfpKey,
    /// `fp_oses`: the systems it identifies, the last added first ([`PART_OSES`]).
    fp_oses: ExclGuarded<OwnedSlist<PfOsfpEntries>>,
    /// `fp_next`.
    fp_next: SlistLink<PfOsFingerprint>,
}

impl PfOsFingerprint {
    /// The names of its first system, for the log lines.
    #[cfg(test)]
    fn first_names<'a>(&'a self, w: &'a PfWrite) -> [Str<'a>; 3] {
        match self.fp_oses.get(&**w).first() {
            Some(e) => [Str(&e.class_nm), Str(&e.version_nm), Str(&e.subtype_nm)],
            None => [Str(b""), Str(b""), Str(b"")],
        }
    }
}

hal::slist_adapter!(
    /// `struct pf_osfp_list`: the fingerprints.
    pub PfOsfpList: PfOsFingerprint, fp_next
);

/// The systems a SYN's fingerprint identifies (`&fpresult->fp_oses`), lent under `PF_LOCK`.
#[derive(Clone, Copy)]
pub(crate) struct PfOsfpEnlist<'a>(&'a OwnedSlist<PfOsfpEntries>);

/// `pf_osfp_entry_pl`.
static PF_OSFP_ENTRY_PL: BoxPool<PfOsfpEntry> = BoxPool::new();
/// `pf_osfp_pl`.
static PF_OSFP_PL: BoxPool<PfOsFingerprint> = BoxPool::new();
/// `pf_osfp_list`: the fingerprints ([`PART_LIST`]), made by [`pf_osfp_initialize`]; there
/// are none before.
static PF_OSFP: OnceStatic<ExclGuarded<OwnedSlist<PfOsfpList>>> = OnceStatic::new();

impl Pooled for PfOsfpEntry {
    const POOL: &'static BoxPool<Self> = &PF_OSFP_ENTRY_PL;
}

impl Pooled for PfOsFingerprint {
    const POOL: &'static BoxPool<Self> = &PF_OSFP_PL;
}

/// `PF_OSFP_UNPACK`: the class, version and subtype of a packed id.
const fn pf_osfp_unpack(os: PfOsfp) -> (u32, u32, u32) {
    (
        (os >> (FP_VERSION_BITS + FP_SUBTYPE_BITS)) & ((1 << FP_CLASS_BITS) - 1),
        (os >> FP_SUBTYPE_BITS) & ((1 << FP_VERSION_BITS) - 1),
        os & ((1 << FP_SUBTYPE_BITS) - 1),
    )
}

/// `PF_OSFP_ENTRY_EQ`: the same id and the same names, the bytes after their NULs too.
fn pf_osfp_entry_eq(a: &PfOsfpEntry, b: &PfOsfpEntry) -> bool {
    a.os == b.os
        && a.class_nm == b.class_nm
        && a.version_nm == b.version_nm
        && a.subtype_nm == b.subtype_nm
}

/// The mark a log line puts before a number of a fingerprint: `%` for a modulus, `*` for one
/// that is not looked at.
fn mark(flags: u16, modulus: u16, any: u16) -> &'static str {
    if flags & modulus != 0 {
        "%"
    } else if flags & any != 0 {
        "*"
    } else {
        ""
    }
}

/// The end both log lines of a fingerprint share: `(TS=,M=,W=)`.
struct Tail<'a>(&'a PfOsfpKey);

impl fmt::Display for Tail<'_> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let fp = self.0;
        write!(
            f,
            "(TS={},M={}{},W={}{})",
            if fp.fp_flags & PF_OSFP_TS0 != 0 {
                "0"
            } else {
                ""
            },
            mark(fp.fp_flags, PF_OSFP_MSS_MOD, PF_OSFP_MSS_DC),
            fp.fp_mss,
            mark(fp.fp_flags, PF_OSFP_WSCALE_MOD, PF_OSFP_WSCALE_DC),
            fp.fp_wscale,
        )
    }
}

/// `pf_osfp_fingerprint`: the systems whose fingerprint the TCP SYN of `pd` matches, its header
/// read again from the packet, options and all. `None` for any other packet, and for one that
/// ends before its options do.
pub(crate) fn pf_osfp_fingerprint<'a>(
    w: &'a PfWrite,
    pd: &PfPdesc<'_>,
) -> Option<PfOsfpEnlist<'a>> {
    if i32::from(pd.proto) != IPPROTO_TCP {
        return None;
    }
    let (PfPdescHdr::Tcp(th), Some(m)) = (&pd.hdr, &pd.m) else {
        return None;
    };
    let (mut ip, mut ip6) = (None, None);
    match pd.af {
        AF_INET => ip = Some(pod::at::<Ip>(m.data(), 0)?),
        AF_INET6 => ip6 = Some(pod::at::<Ip6Hdr>(m.data(), 0)?),
        _ => {}
    }

    // The longest header, and at least a header without options, its missing bytes 0.
    let mut hdr = [0; 60];
    let hlen = usize::from(th.th_off()) << 2;
    if !pf_pull_hdr(m, pd.off as i32, &mut hdr[..hlen], None, pd.af) {
        return None;
    }
    let tcp = &hdr[..hlen.max(size_of::<Tcphdr>())];
    pf_osfp_fingerprint_hdr(w, ip.as_ref(), ip6.as_ref(), tcp)
}

/// `pf_osfp_fingerprint_hdr`: the systems whose fingerprint the SYN matches, sent in the
/// packet of `ip` or, without one, of `ip6`; `tcp` is its TCP header, options included
/// (`th_off << 2` bytes). `None` for a segment that is no plain SYN and for one that matches
/// no fingerprint.
fn pf_osfp_fingerprint_hdr<'a>(
    w: &'a PfWrite,
    ip: Option<&Ip>,
    ip6: Option<&Ip6Hdr>,
    tcp: &[u8],
) -> Option<PfOsfpEnlist<'a>> {
    let th: Tcphdr = pod::at(tcp, 0)?;
    if th.th_flags & (TH_SYN | TH_ACK) != TH_SYN {
        return None;
    }
    let hlen = (usize::from(th.th_off()) << 2).max(size_of::<Tcphdr>());
    let fp = PfOsfpKey::of_syn(ip, ip6, &th, tcp.get(size_of::<Tcphdr>()..hlen)?)?;

    let (v4, v6);
    let src: &dyn fmt::Display = match (ip, ip6) {
        (Some(ip), _) => {
            v4 = InAddrFmt(ip.ip_src);
            &v4
        }
        (None, Some(ip6)) => {
            v6 = In6Ntop(ip6.ip6_src);
            &v6
        }
        (None, None) => return None,
    };
    dpfprintf(
        LOG_INFO,
        format_args!(
            "fingerprinted {src}:{}  {}:{}:{}:{}:{:x} ({}) {}",
            u16::from_be(th.th_sport),
            fp.fp_wsize,
            fp.fp_ttl,
            u8::from(fp.fp_flags & PF_OSFP_DF != 0),
            fp.fp_psize,
            fp.fp_tcpopts,
            fp.fp_optcnt,
            Tail(&fp),
        ),
    );

    let found = pf_osfp_find(w, &fp, PF_OSFP_MAXTTL_OFFSET)?;
    Some(PfOsfpEnlist(found.fp_oses.get(&**w)))
}

/// `pf_osfp_match`: whether the packed id `os`, a rule's, is one of the systems of `list`, a
/// part that is `PF_OSFP_ANY` matching any. Without a list only `PF_OSFP_UNKNOWN` matches.
pub(crate) fn pf_osfp_match(list: Option<PfOsfpEnlist<'_>>, os: PfOsfp) -> bool {
    if os == PF_OSFP_ANY {
        return true;
    }
    let Some(PfOsfpEnlist(list)) = list else {
        dpfprintf(LOG_INFO, format_args!("osfp no match against {os:x}"));
        return os == PF_OSFP_UNKNOWN;
    };
    let (class, version, subtype) = pf_osfp_unpack(os);
    let part = |wanted: u32, entry: u32| wanted == PF_OSFP_ANY || wanted == entry;
    let found = list.iter().find(|e| {
        let (en_class, en_version, en_subtype) = pf_osfp_unpack(e.os);
        part(class, en_class) && part(version, en_version) && part(subtype, en_subtype)
    });
    match found {
        Some(e) => dpfprintf(
            LOG_INFO,
            format_args!(
                "osfp matched {} {} {}  {os:x}=={:x}",
                Str(&e.class_nm),
                Str(&e.version_nm),
                Str(&e.subtype_nm),
                e.os,
            ),
        ),
        None => dpfprintf(LOG_INFO, format_args!("fingerprint 0x{os:x} didn't match")),
    }
    found.is_some()
}

/// `pf_osfp_initialize`: the two pools and the empty list, once (a second call, a test's,
/// changes nothing). `ENOMEM` when a pool cannot be made.
pub(crate) fn pf_osfp_initialize() -> Result<(), Errno> {
    made(PF_OSFP_ENTRY_PL.init(IPL_NONE, PR_WAITOK, "pfosfpen"))?;
    made(PF_OSFP_PL.init(IPL_NONE, PR_WAITOK, "pfosfp"))?;
    // Refused when it was set before: the list stays.
    let empty = ExclGuarded::keyed(PF_LOCK.id(), PART_LIST, OwnedSlist::new());
    drop(PF_OSFP.set(empty));
    Ok(())
}

/// `pf_osfp_flush` (`DIOCOSFPFLUSH`): frees every fingerprint, with its systems.
pub(crate) fn pf_osfp_flush() {
    let Some(list) = PF_OSFP.get() else {
        return;
    };
    let mut w = pf_lock();
    while let Some(fp) = list.get_mut(&mut *w).pop_head() {
        drop(fp);
    }
}

/// `pf_osfp_add` (`DIOCOSFPADD`): the system `fpioc` carries put on its fingerprint, which is
/// listed last when it is new. `ENAMETOOLONG` for a name without a NUL, `ENOMEM` at a pool's
/// limit, `EEXIST` when the fingerprint has the system already. May sleep, before the lock.
pub(crate) fn pf_osfp_add(fpioc: &PfOsfpIoctl) -> Result<(), Errno> {
    let os = &fpioc.fp_os;
    for name in [&os.fp_class_nm, &os.fp_version_nm, &os.fp_subtype_nm] {
        if !name.contains(&0) {
            return Err(Errno::ENAMETOOLONG);
        }
    }
    let fpadd = PfOsfpKey::of_ioctl(fpioc);
    dpfprintf(
        LOG_DEBUG,
        format_args!(
            "adding osfp {} {} {} = {}{}:{}:{}:{}{}:0x{:x} {} {} {:x}",
            Str(&os.fp_class_nm),
            Str(&os.fp_version_nm),
            Str(&os.fp_subtype_nm),
            match fpadd.fp_flags {
                f if f & PF_OSFP_WSIZE_MOD != 0 => "%",
                f if f & PF_OSFP_WSIZE_MSS != 0 => "S",
                f if f & PF_OSFP_WSIZE_MTU != 0 => "T",
                f if f & PF_OSFP_WSIZE_DC != 0 => "*",
                _ => "",
            },
            fpadd.fp_wsize,
            fpadd.fp_ttl,
            u8::from(fpadd.fp_flags & PF_OSFP_DF != 0),
            mark(fpadd.fp_flags, PF_OSFP_PSIZE_MOD, PF_OSFP_PSIZE_DC),
            fpadd.fp_psize,
            fpadd.fp_tcpopts,
            fpadd.fp_optcnt,
            Tail(&fpadd),
            os.fp_os,
        ),
    );

    let flags = PR_WAITOK | PR_LIMITFAIL;
    let entry = PF_OSFP_ENTRY_PL
        .get(flags, || PfOsfpEntry::of_ioctl(os))
        .ok_or(Errno::ENOMEM)?;
    let mut prealloc = PF_OSFP_PL
        .get(flags, || PfOsFingerprint {
            key: fpadd,
            fp_oses: ExclGuarded::keyed(PF_LOCK.id(), PART_OSES, OwnedSlist::new()),
            fp_next: SlistLink::new(),
        })
        .ok_or(Errno::ENOMEM)?;
    let list = PF_OSFP.get().ok_or(Errno::ENOMEM)?;

    // Released before `entry` and `prealloc` go back to their pools, when they do.
    let mut w = pf_lock();
    let [mut list_part, mut oses_part] = w.split::<2>();
    let list = list.get_mut(&mut list_part);
    if let Some(fp) = pf_osfp_find_exact(list, &fpadd) {
        let oses = fp.fp_oses.get_mut(&mut oses_part);
        if oses.iter().any(|there| pf_osfp_entry_eq(there, &entry)) {
            return Err(Errno::EEXIST);
        }
        oses.push_head(entry);
    } else {
        prealloc.fp_oses.get_mut_owned().push_head(entry);
        list.push_tail(prealloc);
    }
    Ok(())
}

/// `pf_osfp_find`: the first listed fingerprint `syn` matches, its TTL at most `ttldiff`
/// above `syn`'s.
fn pf_osfp_find<'a>(w: &'a PfWrite, syn: &PfOsfpKey, ttldiff: u8) -> Option<&'a PfOsFingerprint> {
    PF_OSFP
        .get()?
        .get(&**w)
        .iter()
        .find(|f| f.key.matches(syn, ttldiff))
}

/// `pf_osfp_find_exact`: the fingerprint of `list` that is `key`.
fn pf_osfp_find_exact<'a>(
    list: &'a OwnedSlist<PfOsfpList>,
    key: &PfOsfpKey,
) -> Option<&'a PfOsFingerprint> {
    list.iter().find(|f| f.key == *key)
}

/// `pf_osfp_get` (`DIOCOSFPGET`): the system of number `fp_getnum`, counted over every
/// fingerprint in the list's order, with its fingerprint; `EBUSY` for a number past the last
/// or below 0. The options and their count stay 0, as in the C (`docs/OPENBSD_BUGS.md`).
pub(crate) fn pf_osfp_get(fpioc: &mut PfOsfpIoctl) -> Result<(), Errno> {
    let num = fpioc.fp_getnum;
    *fpioc = PfOsfpIoctl::default();
    let nth = usize::try_from(num).map_err(|_| Errno::EBUSY)?;
    let list = PF_OSFP.get().ok_or(Errno::EBUSY)?;
    let w = pf_lock();
    let (fp, entry) = list
        .get(&*w)
        .iter()
        .flat_map(|fp| fp.fp_oses.get(&*w).iter().map(move |e| (&fp.key, e)))
        .nth(nth)
        .ok_or(Errno::EBUSY)?;
    *fpioc = PfOsfpIoctl {
        fp_os: entry.to_ioctl(),
        fp_wsize: fp.fp_wsize,
        fp_psize: fp.fp_psize,
        fp_mss: fp.fp_mss,
        fp_flags: fp.fp_flags,
        fp_wscale: fp.fp_wscale,
        fp_ttl: fp.fp_ttl,
        fp_getnum: num,
        ..PfOsfpIoctl::default()
    };
    Ok(())
}

/// `pf_osfp_validate`: the first fingerprint that no SYN reaches, because one listed before
/// it matches what it would; its line logged. O(n^2), for `PFDEBUG`.
#[cfg(test)]
pub(crate) fn pf_osfp_validate(w: &PfWrite) -> Option<&PfOsFingerprint> {
    for f in PF_OSFP.get()?.get(&**w) {
        // A SYN of this fingerprint, with a window that is what the flags make of it.
        let mut find = f.key;
        if find.fp_mss == 0 {
            find.fp_mss = 128;
        }
        let by = if f.key.fp_flags & PF_OSFP_WSIZE_MSS != 0 {
            u32::from(find.fp_mss)
        } else if f.key.fp_flags & PF_OSFP_WSIZE_MTU != 0 {
            u32::from(find.fp_mss) + MTUOFF
        } else if f.key.fp_flags & PF_OSFP_WSIZE_MOD != 0 {
            2
        } else {
            1
        };
        // The low 16 bits, as the C's `u_int16_t` keeps.
        find.fp_wsize = u32::from(find.fp_wsize).wrapping_mul(by) as u16;

        let found = pf_osfp_find(w, &find, 0);
        if found.is_some_and(|f2| core::ptr::eq(f, f2)) {
            continue;
        }
        let [class, version, subtype] = f.first_names(w);
        if let Some(f2) = found {
            let [class2, version2, subtype2] = f2.first_names(w);
            dpfprintf(
                LOG_NOTICE,
                format_args!(
                    "Found \"{class2} {version2} {subtype2}\" instead of \"{class} {version} \
                     {subtype}\"\n"
                ),
            );
        } else {
            dpfprintf(
                LOG_NOTICE,
                format_args!("Couldn't find \"{class} {version} {subtype}\"\n"),
            );
        }
        return Some(f);
    }
    None
}

/// The list empty again, its fingerprints forgotten, never given back (`testing.md`'s reset
/// rule: they are an earlier test's memory).
#[cfg(test)]
pub(crate) fn pf_osfp_test_reset() {
    if let Some(list) = PF_OSFP.get() {
        core::mem::forget(core::mem::take(list.get_mut(&mut *pf_lock())));
    }
}
/* </CODE> */

/* <TESTS> */
#[cfg(test)]
mod tests {
    // Carried from `bsd`'s pf_osfp.rs (`syns_match_the_fingerprints_added`,
    // `a_packet_descriptor_is_fingerprinted_from_its_mbuf`,
    // `fingerprints_are_read_back_by_number_and_flushed`), and lines of `etc/pf.os` loaded as
    // `pfctl` loads them, the bounds of each comparison, the options against a plain model, and
    // the lines.

    use std::string::String;
    use std::sync::MutexGuard;
    use std::vec::Vec;

    use sysdefs::net::pfvar::PF_OSFP_MAX_OPTS;
    use sysdefs::netinet::in_::InAddr;

    use super::*;
    use crate::net::mbuf::{MChainBuilder, MbufBox, m_get, m_gethdr};
    use crate::net::pf::pd::testpd;
    use crate::net::pf::pfvar::{PF_STATUS, cstr};
    use crate::net::pf::pfvar_priv::testpf;
    use sysdefs::net::mbuf::{M_DONTWAIT, MT_DATA};

    /// The pf tests' turn, the list empty.
    fn setup() -> MutexGuard<'static, ()> {
        let turn = testpf::setup();
        pf_osfp_initialize().unwrap();
        pf_osfp_test_reset();
        turn
    }

    /// `PF_OSFP_PACK`.
    fn pack(class: u32, version: u32, subtype: u32) -> PfOsfp {
        class << 20 | version << 10 | subtype
    }

    fn name(s: &str) -> [u8; PF_OSFP_LEN] {
        let mut n = [0; PF_OSFP_LEN];
        n[..s.len()].copy_from_slice(s.as_bytes());
        n
    }

    /// A number of a line of pf.os and what is before it: `*`, `%`, `S`, `T` or nothing.
    fn number(s: &str) -> (char, u16) {
        match s.chars().next().unwrap() {
            '*' => ('*', 0),
            c if c.is_ascii_digit() => (' ', s.parse().unwrap()),
            c => (c, s[1..].parse().unwrap()),
        }
    }

    /// The ioctl `pfctl` makes of `window:ttl:df:size:options:class:version:subtype`
    /// (`pfctl_file_fingerprints`, `get_tcpopts`), with the id `os`.
    fn line(text: &str, os: PfOsfp) -> PfOsfpIoctl {
        let f: Vec<&str> = text.split(':').collect();
        let mut io = PfOsfpIoctl::default();
        let (how, window) = number(f[0]);
        io.fp_wsize = window;
        io.fp_flags |= match how {
            '*' => PF_OSFP_WSIZE_DC,
            '%' => PF_OSFP_WSIZE_MOD,
            'S' => PF_OSFP_WSIZE_MSS,
            'T' => PF_OSFP_WSIZE_MTU,
            _ => 0,
        };
        io.fp_ttl = f[1].parse().unwrap();
        if f[2] == "1" {
            io.fp_flags |= PF_OSFP_DF;
        }
        let (how, size) = number(f[3]);
        io.fp_psize = size;
        io.fp_flags |= match how {
            '*' => PF_OSFP_PSIZE_DC,
            '%' => PF_OSFP_PSIZE_MOD,
            _ => 0,
        };
        // Without the option, neither the MSS nor the scale is looked at.
        let (mut mss, mut scale) = (PF_OSFP_MSS_DC, PF_OSFP_WSCALE_DC);
        for opt in f[4].split(',').filter(|&o| o != ".") {
            let packed = match opt.split_at(1) {
                ("N", "") => PF_OSFP_TCPOPT_NOP,
                ("S", "") => PF_OSFP_TCPOPT_SACK,
                ("T", ts) => {
                    if ts == "0" {
                        io.fp_flags |= PF_OSFP_TS0;
                    }
                    PF_OSFP_TCPOPT_TS
                }
                ("M", v) => {
                    let (how, v) = number(v);
                    io.fp_mss = v;
                    mss = [0, PF_OSFP_MSS_MOD, PF_OSFP_MSS_DC][" %*".find(how).unwrap()];
                    PF_OSFP_TCPOPT_MSS
                }
                ("W", v) => {
                    let (how, v) = number(v);
                    io.fp_wscale = v as u8;
                    scale = [0, PF_OSFP_WSCALE_MOD, PF_OSFP_WSCALE_DC][" %*".find(how).unwrap()];
                    PF_OSFP_TCPOPT_WSCALE
                }
                _ => panic!("{opt}"),
            };
            io.fp_tcpopts = io.fp_tcpopts << 3 | packed;
            io.fp_optcnt += 1;
        }
        io.fp_flags |= mss | scale;
        io.fp_os.fp_os = os;
        io.fp_os.fp_class_nm = name(f[5]);
        io.fp_os.fp_version_nm = name(f[6]);
        io.fp_os.fp_subtype_nm = name(f[7]);
        io
    }

    fn add(text: &str, os: PfOsfp) {
        assert_eq!(pf_osfp_add(&line(text, os)), Ok(()), "{text}");
    }

    /// An IPv4 header of a packet of `len` bytes from 192.0.2.7.
    fn ip(ttl: u8, df: bool, len: usize) -> Ip {
        Ip {
            ip_vhl: 0x45,
            ip_len: (len as u16).to_be(),
            ip_off: if df { IP_DF.to_be() } else { 0 },
            ip_ttl: ttl,
            ip_p: 6,
            ip_src: InAddr {
                s_addr: u32::from_ne_bytes([192, 0, 2, 7]),
            },
            ..Ip::default()
        }
    }

    /// The TCP header, from port 40000, of a segment of window `win` with `opts`.
    fn tcp(win: u16, flags: u8, opts: &[u8]) -> Vec<u8> {
        assert!(opts.len().is_multiple_of(4) && opts.len() <= 40);
        let mut b = std::vec![0; 20];
        b[..2].copy_from_slice(&40000u16.to_be_bytes());
        b[12] = ((5 + opts.len() / 4) as u8) << 4;
        b[13] = flags;
        b[14..16].copy_from_slice(&win.to_be_bytes());
        b.extend_from_slice(opts);
        b
    }

    /// The ids of the systems a SYN of `ttl`, `df` and `win` with `opts` matches.
    fn seen(ttl: u8, df: bool, win: u16, opts: &[u8]) -> Vec<PfOsfp> {
        let w = pf_lock();
        let ip = ip(ttl, df, 40 + opts.len());
        match pf_osfp_fingerprint_hdr(&w, Some(&ip), None, &tcp(win, TH_SYN, opts)) {
            Some(PfOsfpEnlist(l)) => l.iter().map(|e| e.os).collect(),
            None => Vec::new(),
        }
    }

    /// `M1460,S,T,N,W7`: a Linux SYN's options.
    const LINUX: [u8; 20] = [
        2, 4, 0x05, 0xb4, 4, 2, 8, 10, 0, 0, 0, 1, 0, 0, 0, 0, 1, 3, 3, 7,
    ];

    /// `M1460,N,N,S,N,W0,N,N,T`: an OpenBSD one's.
    const OPENBSD: [u8; 24] = [
        2, 4, 0x05, 0xb4, 1, 1, 4, 2, 1, 3, 3, 0, 1, 1, 8, 10, 0, 0, 0, 1, 0, 0, 0, 0,
    ];

    /// `M1460,N,W0,N,N,T0,N,N,S`: Windows 95's.
    const WIN95: [u8; 24] = [
        2, 4, 0x05, 0xb4, 1, 3, 3, 0, 1, 1, 8, 10, 0, 0, 0, 0, 0, 0, 0, 0, 1, 1, 4, 2,
    ];

    /// `M536,N,N,S`: Windows 98's.
    const WIN98: [u8; 8] = [2, 4, 0x02, 0x18, 1, 1, 4, 2];

    /// Lines of `reference/openbsd-src/etc/pf.os`, their numbers there, and for each a SYN of
    /// the system (TTL, DF, window, options).
    type Vector = (u32, &'static str, (u8, bool, u16, &'static [u8]));
    const PF_OS: [Vector; 8] = [
        (
            231,
            "S4:64:1:60:M*,S,T,N,W7:Linux:2.6:",
            (64, true, 4 * 1460, &LINUX),
        ),
        (
            232,
            "T4:64:1:60:M*,S,T,N,W7:Linux:2.6:",
            (52, true, 4 * 1500, &LINUX),
        ),
        (
            307,
            "16384:64:1:64:M*,N,N,S,N,W0,N,N,T:OpenBSD:3.0-4.8:",
            (64, true, 16384, &OPENBSD),
        ),
        (
            308,
            "16384:64:0:64:M*,N,N,S,N,W0,N,N,T:OpenBSD:3.0-4.8:no-df",
            (60, false, 16384, &OPENBSD),
        ),
        (
            383,
            "S44:64:1:64:M*,N,W0,N,N,T0,N,N,S:Windows:95:",
            (64, true, 44 * 1460, &WIN95),
        ),
        (
            394,
            "%8192:128:1:48:M536,N,N,S:Windows:98:",
            (120, true, 24576, &WIN98),
        ),
        (
            331,
            "4096:64:0:44:M1460:SunOS:4.1:",
            (33, false, 4096, &[2, 4, 0x05, 0xb4]),
        ),
        (
            448,
            "2048:255:0:40:.:Windows:.NET:",
            (255, false, 2048, &[]),
        ),
    ];

    #[test]
    fn lines_of_pf_os_match_their_systems_syns() {
        let _turn = setup();
        for (os, text, _) in PF_OS {
            add(text, os);
        }
        // The packing, once by hand: M, S, T, N, W are 2, 3, 4, 0, 1.
        let linux = PfOsfpKey::of_ioctl(&line(PF_OS[0].1, 0));
        assert_eq!((linux.fp_tcpopts, linux.fp_optcnt), (0o23401, 5));

        for (os, text, (ttl, df, win, opts)) in PF_OS {
            assert_eq!(seen(ttl, df, win, opts), [os], "{text}");
            // The other DF, a window one more, and one hop beyond the list's TTL.
            let other_df = seen(ttl, !df, win, opts);
            assert!(!other_df.contains(&os), "{text}");
            assert_eq!(seen(ttl, df, win + 1, opts), [], "{text}");
            let listed = line(text, 0).fp_ttl;
            assert_eq!(seen(listed, df, win, opts), [os], "{text}");
            assert_eq!(seen(listed.wrapping_add(1), df, win, opts), [], "{text}");
            assert_eq!(seen(listed - 40, df, win, opts), [os], "{text}");
            assert_eq!(seen(listed - 41, df, win, opts), [], "{text}");
        }
        let w = pf_lock();
        assert!(pf_osfp_validate(&w).is_none(), "every line is reachable");
        drop(w);
        pf_osfp_flush();
    }

    /// Each number of a fingerprint: equal, a multiple (of 0 never), or not looked at.
    #[test]
    fn the_flags_say_how_a_number_is_compared() {
        let any = PfOsfpKey {
            fp_flags: PF_OSFP_WSIZE_DC | PF_OSFP_PSIZE_DC | PF_OSFP_MSS_DC | PF_OSFP_WSCALE_DC,
            ..PfOsfpKey::default()
        };
        type Set = fn(&mut PfOsfpKey, u8);
        let numbers: [(u16, u16, Set); 4] = [
            (PF_OSFP_WSIZE_MOD, PF_OSFP_WSIZE_DC, |k, v| {
                k.fp_wsize = v.into();
            }),
            (PF_OSFP_PSIZE_MOD, PF_OSFP_PSIZE_DC, |k, v| {
                k.fp_psize = v.into();
            }),
            (PF_OSFP_MSS_MOD, PF_OSFP_MSS_DC, |k, v| k.fp_mss = v.into()),
            (PF_OSFP_WSCALE_MOD, PF_OSFP_WSCALE_DC, |k, v| {
                k.fp_wscale = v;
            }),
        ];
        for (modulus, dc, set) in numbers {
            for (listed, value, equal, multiple) in [
                (6, 6, true, true),
                (6, 12, false, true),
                (6, 9, false, false),
                (6, 0, false, true),
                (0, 0, true, false),
                (0, 6, false, false),
            ] {
                let (mut f, mut syn) = (any, PfOsfpKey::default());
                set(&mut f, listed);
                set(&mut syn, value);
                assert!(f.matches(&syn, 0));
                f.fp_flags &= !dc;
                assert_eq!(f.matches(&syn, 0), equal, "{listed} {value}");
                f.fp_flags |= modulus;
                assert_eq!(f.matches(&syn, 0), multiple, "%{listed} {value}");
                // Not looked at wins over the modulus.
                f.fp_flags |= dc;
                assert!(f.matches(&syn, 0));
            }
        }
    }

    /// `S` and `T` windows: of the SYN's MSS, or of 1460 when a router rewrote it, and no
    /// 16-bit sum (an MSS of 65535 and 40 more are 65575, not 39).
    #[test]
    fn windows_are_multiples_of_the_mss_or_the_mtu() {
        for (how, listed, window, mss, matches) in [
            (PF_OSFP_WSIZE_MSS, 4, 4 * 536, 536, true),
            (PF_OSFP_WSIZE_MSS, 4, 4 * 536 + 1, 536, false),
            (PF_OSFP_WSIZE_MSS, 4, 3 * 536, 536, false),
            (PF_OSFP_WSIZE_MSS, 4, 5840, 1400, true),
            (PF_OSFP_WSIZE_MSS, 3, 5840, 1400, false),
            (PF_OSFP_WSIZE_MSS, 4, 5840, 0, false),
            (PF_OSFP_WSIZE_MSS, 1, 65535, 65535, true),
            (PF_OSFP_WSIZE_MSS, 0, 0, 1460, true),
            (PF_OSFP_WSIZE_MTU, 4, 4 * 576, 536, true),
            (PF_OSFP_WSIZE_MTU, 4, 4 * 536, 536, false),
            (PF_OSFP_WSIZE_MTU, 4, 6000, 1400, true),
            (PF_OSFP_WSIZE_MTU, 4, 6000, 0, false),
            (PF_OSFP_WSIZE_MTU, 1, 39, 65535, false),
            (PF_OSFP_WSIZE_MTU, 0, 0, 65535, true),
            // The MSS wins over the MTU, and both over the modulus.
            (PF_OSFP_WSIZE_MSS | PF_OSFP_WSIZE_MTU, 4, 6000, 1460, false),
            (PF_OSFP_WSIZE_MTU | PF_OSFP_WSIZE_MOD, 4, 8, 1460, false),
        ] {
            let f = PfOsfpKey {
                fp_wsize: listed,
                fp_flags: how | PF_OSFP_MSS_DC,
                ..PfOsfpKey::default()
            };
            let syn = PfOsfpKey {
                fp_wsize: window,
                fp_mss: mss,
                ..PfOsfpKey::default()
            };
            assert_eq!(
                f.matches(&syn, 0),
                matches,
                "{how:x} {listed} {window} {mss}"
            );
        }
    }

    /// The TTL never wraps: a listed 10 is not `10 - 250` away from 250.
    #[test]
    fn hops_are_counted_down_from_the_listed_ttl() {
        for (listed, seen, matches) in [
            (64, 64, true),
            (64, 24, true),
            (64, 23, false),
            (64, 65, false),
            (10, 0, true),
            (10, 250, false),
            (255, 215, true),
            (255, 0, false),
        ] {
            let key = |fp_ttl| PfOsfpKey {
                fp_ttl,
                ..PfOsfpKey::default()
            };
            assert_eq!(
                key(listed).matches(&key(seen), PF_OSFP_MAXTTL_OFFSET),
                matches,
                "{listed} {seen}"
            );
        }
    }

    /// What is no plain SYN has no fingerprint, before any of it is compared.
    #[test]
    fn only_whole_syns_are_fingerprinted() {
        let _turn = setup();
        add("*:64:1:*:M*,S,T,N,W*:Any:1:", 7);
        let w = pf_lock();
        let hdr = tcp(1, TH_SYN, &LINUX);
        let is = |ip: Option<&Ip>, ip6: Option<&Ip6Hdr>, tcp: &[u8]| {
            pf_osfp_fingerprint_hdr(&w, ip, ip6, tcp).is_some()
        };
        let good = ip(64, true, 60);
        assert!(is(Some(&good), None, &hdr));
        for flags in [0, TH_ACK, TH_SYN | TH_ACK] {
            assert!(!is(Some(&good), None, &tcp(1, flags, &LINUX)));
        }
        // More flags than SYN are as in the C: only an ACK beside it is refused.
        assert!(is(Some(&good), None, &tcp(1, TH_SYN | 0xc0, &LINUX)));
        // A later fragment, and a first one, whose offset is 0.
        let mut frag = good;
        frag.ip_off = (IP_DF | 1).to_be();
        assert!(!is(Some(&frag), None, &hdr));
        frag.ip_off = (IP_DF | 0x2000).to_be();
        assert!(is(Some(&frag), None, &hdr));
        // No IP header, and a header cut short of `th_off` or of a TCP header.
        assert!(!is(None, None, &hdr));
        for n in 0..hdr.len() {
            assert!(!is(Some(&good), None, &hdr[..n]), "{n} bytes");
        }
        // A data offset under 5 is a header without options.
        let mut short = tcp(1, TH_SYN, &[]);
        short[12] = 4 << 4;
        assert!(!is(Some(&good), None, &short));
        // IPv6: DF is implied, the length is the payload's and the header's.
        let ip6 = Ip6Hdr {
            ip6_plen: 40u16.to_be(),
            ip6_hlim: 60,
            ..Ip6Hdr::default()
        };
        assert!(is(None, Some(&ip6), &hdr));
        let th = pod::at(&hdr, 0).unwrap();
        let key = PfOsfpKey::of_syn(None, Some(&ip6), &th, &LINUX).unwrap();
        assert_eq!((key.fp_psize, key.fp_ttl), (80, 60));
        assert_eq!(key.fp_flags, PF_OSFP_DF | PF_OSFP_INET6);
        drop(w);
        pf_osfp_flush();
    }

    /// The packet `b` in a chain cut at `cuts`, the first one past its IP header.
    fn chain(b: &[u8], cuts: &[usize]) -> MbufBox {
        let mut c = MChainBuilder::new();
        let mut at = 0;
        for &end in cuts.iter().chain([&b.len()]) {
            let mut m = if at == 0 {
                m_gethdr(M_DONTWAIT, MT_DATA).unwrap()
            } else {
                m_get(M_DONTWAIT, MT_DATA).unwrap()
            };
            m.m_len().set((end - at) as u32);
            m.data_mut().unwrap().copy_from_slice(&b[at..end]);
            if at == 0 {
                m.m_pkthdr().len.set(b.len() as i32);
            }
            c.push(m);
            at = end;
        }
        c.into_head().unwrap()
    }

    /// The SYN is the one in the packet, its options wherever the chain has them, behind either
    /// IP header; what the descriptor says is no TCP, what is no SYN and a packet that ends
    /// before its header does have no fingerprint.
    #[test]
    fn a_packet_descriptor_is_fingerprinted_from_its_mbuf() {
        const LINUX4: PfOsfp = 1 << 20;
        const LINUX6: PfOsfp = 2 << 20;
        const BARE: PfOsfp = 3 << 20;

        let _turn = testpd::setup();
        pf_osfp_initialize().unwrap();
        pf_osfp_test_reset();
        add("65535:64:0:60:M1460,S,T,N,W7:Linux:2.6:", LINUX4);
        add("65535:64:1:80:M1460,S,T,N,W7:Linux:3.0:", LINUX6);
        // The header alone, as a data offset of 4 or 5 words leaves it.
        add("65535:64:0:60:.:Bare:1:", BARE);
        // The systems a rule with `os` says yes to, as the evaluation asks.
        let of = |pd: &PfPdesc<'_>| -> Vec<PfOsfp> {
            let w = pf_lock();
            let is = |os: PfOsfp| pf_osfp_match(pf_osfp_fingerprint(&w, pd), os);
            let os: Vec<_> = [LINUX4, LINUX6, BARE]
                .into_iter()
                .filter(|&o| is(o))
                .collect();
            assert_eq!(is(PF_OSFP_UNKNOWN), os.is_empty());
            os
        };
        let packet = |af: u8, th: &[u8]| testpd::ip(af, testpd::TCP, &[10; 16], &[11; 16], th);

        let syn = tcp(65535, TH_SYN, &LINUX);
        for (af, os) in [(AF_INET, LINUX4), (AF_INET6, LINUX6)] {
            let b = packet(af, &syn);
            let off = b.len() - syn.len();
            let mut pd = testpd::desc(&b);
            assert_eq!(of(&pd), [os]);
            // In more than one mbuf: a cut in the header, one in the options, both.
            for cuts in [
                &[off][..],
                &[off + 7],
                &[off + 25],
                &[off, off + 13, off + 39],
            ] {
                pd.m = Some(chain(&b, cuts));
                assert_eq!(of(&pd), [os], "{cuts:?}");
            }
            // The packet is read, not the descriptor's copy, but for the length to read.
            let PfPdescHdr::Tcp(th) = &mut pd.hdr else {
                unreachable!()
            };
            (th.th_win, th.th_flags) = (1, TH_ACK);
            assert_eq!(of(&pd), [os]);

            pd.proto = testpd::UDP;
            assert_eq!(of(&pd), []);
            pd.proto = testpd::TCP;
            pd.hdr = PfPdescHdr::None;
            assert_eq!(of(&pd), []);
            let mut pd = testpd::desc(&b);
            pd.m = None;
            assert_eq!(of(&pd), []);
            assert_eq!(
                of(&testpd::desc(&packet(af, &tcp(65535, TH_ACK, &LINUX)))),
                []
            );
        }

        // The packet, or its IP header's length, ends inside the options.
        let whole = packet(AF_INET, &syn);
        for n in 40..60 {
            assert_eq!(of(&testpd::desc(&whole[..n])), [], "{n} bytes");
            let mut b = whole.clone();
            b[2..4].copy_from_slice(&(n as u16).to_be_bytes());
            assert_eq!(of(&testpd::desc(&b)), [], "a length of {n}");
        }

        // A data offset too small for a header, which `pf_setup_pdesc` lets no packet have: at
        // 4 words the flags are still copied and there are no options; under that all is 0.
        for (words, want) in [(5, &[BARE][..]), (4, &[BARE]), (3, &[]), (1, &[]), (0, &[])] {
            let mut th = syn.clone();
            th[12] = words << 4;
            assert_eq!(
                of(&testpd::desc(&packet(AF_INET, &th))),
                want,
                "{words} words"
            );
        }
        pf_osfp_flush();
    }

    /// The options read into a key; `None` when they are refused.
    fn options(opts: &[u8]) -> Option<PfOsfpKey> {
        let mut key = PfOsfpKey::default();
        key.add_options(opts).map(|()| key)
    }

    #[test]
    fn options_are_bounded_and_counted_as_the_c() {
        // A length past the end, of 0, of 1, and a kind with no length.
        for bad in [&[2, 5, 0, 0][..], &[2, 0], &[2, 1], &[4], &[5, 2], &[1, 9]] {
            assert!(options(bad).is_none(), "{bad:?}");
        }
        // What is after an end of options is not read.
        let key = options(&[1, 0, 2, 0]).unwrap();
        assert_eq!((key.fp_optcnt, key.fp_tcpopts), (1, 0));
        // An option too short for its value is counted, and sets none.
        let key = options(&[3, 2, 8, 9, 0, 0, 0, 0, 0, 0, 0]).unwrap();
        assert_eq!((key.fp_optcnt, key.fp_tcpopts), (2, 0o14));
        assert_eq!((key.fp_wscale, key.fp_flags), (0, 0));
        // A short MSS after a whole one swaps its bytes back, as in the C.
        assert_eq!(options(&[2, 4, 0x05, 0xb4]).unwrap().fp_mss, 1460);
        let twice = options(&[2, 4, 0x05, 0xb4, 2, 2]).unwrap();
        assert_eq!(twice.fp_mss, u16::from_be(1460));
        // 40 options: the first ones leave the 64 bits.
        let key = options(&[&[4, 2][..], &[1; 38]].concat()).unwrap();
        assert_eq!((key.fp_optcnt, key.fp_tcpopts), (39, 0));
        let mut last = std::vec![1; PF_OSFP_MAX_OPTS];
        last.splice(..1, [4, 2]);
        assert_eq!(options(&last).unwrap().fp_tcpopts, 3 << 60);
    }

    /// The options one at a time, as RFC 9293 lays them out: the kinds and their data first,
    /// then what the fingerprint keeps of them.
    fn model(opts: &[u8]) -> Option<PfOsfpKey> {
        let mut parsed: Vec<(u8, Vec<u8>)> = Vec::new();
        let mut at = 0;
        while at < opts.len() && opts[at] != 0 {
            if opts[at] == 1 {
                parsed.push((1, Vec::new()));
                at += 1;
                continue;
            }
            if at + 1 >= opts.len() {
                return None;
            }
            let end = at + usize::from(opts[at + 1]);
            if end < at + 2 || end > opts.len() || ![2, 3, 4, 8].contains(&opts[at]) {
                return None;
            }
            parsed.push((opts[at], opts[at + 2..end].to_vec()));
            at = end;
        }
        let mut key = PfOsfpKey::default();
        key.fp_optcnt = parsed.len() as u8;
        for (kind, data) in parsed {
            let code = [9, 0, 2, 1, 3, 9, 9, 9, 4][usize::from(kind)];
            key.fp_tcpopts = key.fp_tcpopts.wrapping_mul(8) + code;
            match kind {
                2 if data.len() >= 2 => key.fp_mss = u16::from(data[0]) << 8 | u16::from(data[1]),
                2 => key.fp_mss = u16::from_be(key.fp_mss),
                3 if !data.is_empty() => key.fp_wscale = data[0],
                8 if data.len() >= 8 && data[..4].iter().all(|&b| b == 0) => {
                    key.fp_flags |= PF_OSFP_TS0;
                }
                _ => {}
            }
        }
        Some(key)
    }

    #[test]
    fn any_options_are_read_as_the_model_reads_them() {
        let mut seed = 0x5eed_u64;
        let mut next = |below: u64| {
            seed ^= seed << 13;
            seed ^= seed >> 7;
            seed ^= seed << 17;
            seed % below
        };
        let (mut read, mut refused) = (0, 0);
        for _ in 0..100_000 {
            let mut opts = Vec::new();
            while opts.len() < 40 && next(12) != 0 {
                // Mostly whole options, some of any length, some of any kind.
                let kind = [1, 1, 2, 3, 4, 8, 0, 5][next(8) as usize];
                match (kind, next(16)) {
                    (_, 0) => opts.push(next(256) as u8),
                    (0 | 1, _) => opts.push(kind),
                    (_, n) => {
                        let whole = [0, 0, 4, 3, 2, 10, 0, 0, 10][usize::from(kind)];
                        let len = if n < 3 { next(12) as u8 } else { whole };
                        opts.extend([kind, len]);
                        for _ in 2..len {
                            opts.push(if next(2) == 0 { 0 } else { next(256) as u8 });
                        }
                    }
                }
            }
            opts.truncate(40);
            let key = options(&opts);
            assert_eq!(key, model(&opts), "{opts:?}");
            if key.is_some() {
                read += 1;
            } else {
                refused += 1;
            }
        }
        assert!(read > 10_000 && refused > 10_000, "{read} {refused}");
    }

    #[test]
    fn a_rule_matches_by_class_version_and_subtype() {
        let _turn = setup();
        let (linux, other) = (pack(1, 2, 3), pack(4, 5, 6));
        add("S4:64:1:60:M*,S,T,N,W7:Linux:2.6:x", linux);
        // Another system of the same fingerprint, and the same one twice.
        add("S4:64:1:60:M*,S,T,N,W7:Other:1:", other);
        let again = line("S4:64:1:60:M*,S,T,N,W7:Linux:2.6:x", linux);
        assert_eq!(pf_osfp_add(&again), Err(Errno::EEXIST));
        assert_eq!(seen(60, true, 5840, &LINUX), [other, linux]);

        let w = pf_lock();
        let list = pf_osfp_fingerprint_hdr(
            &w,
            Some(&ip(60, true, 60)),
            None,
            &tcp(5840, TH_SYN, &LINUX),
        );
        assert!(list.is_some());
        for (os, matches) in [
            (linux, true),
            (other, true),
            (pack(1, 0, 0), true),
            (pack(1, 2, 0), true),
            (pack(1, 0, 3), true),
            (pack(1, 3, 0), false),
            (pack(1, 5, 6), false),
            (pack(2, 0, 0), false),
            (PF_OSFP_ANY, true),
            (PF_OSFP_UNKNOWN, false),
        ] {
            assert_eq!(pf_osfp_match(list, os), matches, "{os:x}");
            // Without a fingerprint only an unknown system, or any, matches.
            let unknown = os == PF_OSFP_ANY || os == PF_OSFP_UNKNOWN;
            assert_eq!(pf_osfp_match(None, os), unknown, "{os:x}");
        }
        drop(w);
        pf_osfp_flush();
    }

    #[test]
    fn fingerprints_are_read_back_by_number_and_flushed() {
        let _turn = setup();
        let nout = (PF_OSFP_PL.nout(), PF_OSFP_ENTRY_PL.nout());
        let held = || (PF_OSFP_PL.nout() - nout.0, PF_OSFP_ENTRY_PL.nout() - nout.1);
        add("S4:64:1:60:M1460,S,T,N,W7:A:1:", 1);
        add("200:64:1:%60:M*,S,T0,N,W7:B:2:s", 2);
        add("S4:64:1:60:M1460,S,T,N,W7:C:3:", 3);
        assert_eq!(held(), (2, 3));
        // One refused leaves both of its items behind it.
        let again = line("S4:64:1:60:M1460,S,T,N,W7:C:3:", 3);
        assert_eq!(pf_osfp_add(&again), Err(Errno::EEXIST));
        assert_eq!(held(), (2, 3));

        let read = |num: i32| {
            let mut io = line("1:1:1:1:M1,W1:junk:junk:junk", 99);
            io.fp_os.fp_entry = usize::MAX;
            io.fp_getnum = num;
            pf_osfp_get(&mut io).map(|()| io)
        };
        // By fingerprint, and in one the last added system first.
        for (num, os, class) in [(0, 3, "C"), (1, 1, "A"), (2, 2, "B")] {
            let io = read(num).unwrap();
            assert_eq!((io.fp_getnum, io.fp_os.fp_os), (num, os));
            assert_eq!(io.fp_os.fp_class_nm, name(class));
            assert_eq!(
                (io.fp_tcpopts, io.fp_optcnt),
                (0, 0),
                "never told, as the C"
            );
            assert_eq!(io.fp_os.fp_entry, 0, "no kernel address");
        }
        let io = read(2).unwrap();
        let flags = PF_OSFP_DF | PF_OSFP_TS0 | PF_OSFP_PSIZE_MOD | PF_OSFP_MSS_DC;
        assert_eq!(
            (io.fp_wsize, io.fp_psize, io.fp_flags, io.fp_ttl),
            (200, 60, flags, 64)
        );
        let io = read(0).unwrap();
        assert_eq!((io.fp_mss, io.fp_wscale), (1460, 7));
        assert_eq!(cstr(&io.fp_os.fp_version_nm), b"3");
        for num in [3, i32::MAX, -1, i32::MIN] {
            assert_eq!(read(num).err(), Some(Errno::EBUSY), "{num}");
        }

        pf_osfp_flush();
        assert_eq!(held(), (0, 0));
        assert_eq!(read(0).err(), Some(Errno::EBUSY));
        assert_eq!(seen(64, true, 5840, &LINUX), []);
        pf_osfp_flush();
    }

    /// A name of 32 bytes with no NUL is refused, in each place, and takes nothing.
    #[test]
    fn names_end_in_a_nul() {
        let _turn = setup();
        let nout = (PF_OSFP_PL.nout(), PF_OSFP_ENTRY_PL.nout());
        type Field = fn(&mut PfOsfpIoctlEntry) -> &mut [u8; PF_OSFP_LEN];
        let fields: [Field; 3] = [
            |e| &mut e.fp_class_nm,
            |e| &mut e.fp_version_nm,
            |e| &mut e.fp_subtype_nm,
        ];
        for field in fields {
            let mut io = line("1:64:1:40:.:a:b:c", 1);
            *field(&mut io.fp_os) = [b'x'; PF_OSFP_LEN];
            assert_eq!(pf_osfp_add(&io), Err(Errno::ENAMETOOLONG));
            assert_eq!((PF_OSFP_PL.nout(), PF_OSFP_ENTRY_PL.nout()), nout);
            field(&mut io.fp_os)[PF_OSFP_LEN - 1] = 0;
            assert_eq!(pf_osfp_add(&io), Ok(()));
            pf_osfp_flush();
        }
    }

    /// As many as a large pf.os: all found, all given back, with no recursion.
    #[test]
    fn ten_thousand_fingerprints_are_added_and_flushed() {
        const N: u16 = 10_000;
        let _turn = setup();
        let nout = (PF_OSFP_PL.nout(), PF_OSFP_ENTRY_PL.nout());
        let mut io = line("0:64:1:60:M*,S,T,N,W7:Many:1:", 0);
        for i in 0..N {
            io.fp_wsize = i;
            io.fp_os.fp_os = u32::from(i) + 1;
            assert_eq!(pf_osfp_add(&io), Ok(()));
        }
        assert_eq!(PF_OSFP_PL.nout(), nout.0 + u64::from(N));
        for i in [0, 1, N / 2, N - 1] {
            assert_eq!(seen(64, true, i, &LINUX), [u32::from(i) + 1]);
        }
        assert_eq!(seen(64, true, N, &LINUX), []);
        pf_osfp_flush();
        assert_eq!((PF_OSFP_PL.nout(), PF_OSFP_ENTRY_PL.nout()), nout);
    }

    /// The text of every line, as `pfctl -x` shows them.
    #[test]
    fn the_log_lines_are_the_cs() {
        let _turn = setup();
        let debug = PF_STATUS.debug.get();
        PF_STATUS.debug.set(LOG_DEBUG as u32);
        add("%8192:128:1:*:M%536,N,N,S:LogWin:98:", pack(1, 1, 0));
        add("T4:64:0:%60:M*,S,T0,N,W%2:LogNix:2.6:x", pack(2, 1, 1));
        // Listed after one that matches all it would.
        add("8192:128:1:*:M%536,N,N,S:LogLate:1:", pack(3, 1, 0));
        let w = pf_lock();
        let list = pf_osfp_fingerprint_hdr(
            &w,
            Some(&ip(125, true, 48)),
            None,
            &tcp(16384, TH_SYN, &WIN98),
        );
        assert!(pf_osfp_match(list, pack(1, 0, 0)));
        assert!(!pf_osfp_match(list, pack(2, 0, 0)));
        assert!(!pf_osfp_match(None, pack(2, 0, 0)));
        let ip6 = Ip6Hdr {
            ip6_plen: 44u16.to_be(),
            ip6_hlim: 1,
            ..Ip6Hdr::default()
        };
        let hdr = tcp(9, TH_SYN, &WIN95);
        assert!(pf_osfp_fingerprint_hdr(&w, None, Some(&ip6), &hdr).is_none());
        let late = pf_osfp_validate(&w).unwrap();
        assert_eq!(late.key.fp_wsize, 8192);
        drop(w);
        pf_osfp_flush();
        // One no window reaches: 4 times 65535 and 40 is not 4 times anything in 16 bits.
        add("T4:64:1:60:M65535:LogLost:1:", pack(4, 1, 0));
        let w = pf_lock();
        assert!(pf_osfp_validate(&w).is_some());
        drop(w);
        PF_STATUS.debug.set(debug);
        pf_osfp_flush();

        for (level, line) in [
            (
                7,
                "adding osfp LogWin 98  = %8192:128:1:*0:0x403 4 (TS=,M=%536,W=*0) 100400",
            ),
            (
                7,
                "adding osfp LogNix 2.6 x = T4:64:0:%60:0x2701 5 (TS=0,M=*0,W=%2) 200401",
            ),
            (
                6,
                "fingerprinted 192.0.2.7:40000  16384:125:1:48:403 (4) (TS=,M=536,W=0)",
            ),
            (6, "osfp matched LogWin 98   100000==100400"),
            (6, "fingerprint 0x200000 didn't match"),
            (6, "osfp no match against 200000"),
            (
                6,
                "fingerprinted :::40000  9:1:1:84:2040803 (9) (TS=0,M=1460,W=0)",
            ),
            (5, "Found \"LogWin 98 \" instead of \"LogLate 1 \"\n"),
            (5, "Couldn't find \"LogLost 1 \"\n"),
        ] {
            let line: String = std::format!("<{level}>pf: {line}\n");
            assert_eq!(crate::testutil::printf_count_here(&line), 1, "{line}");
        }
    }

    /// `PF_OSFP_UNPACK` undoes `PF_OSFP_PACK`: ten bits each of class, version and subtype,
    /// and nothing of the bits above them. A SYN's options are kept up to 21.
    #[test]
    fn a_packed_id_unpacks_into_its_parts() {
        for (os, parts) in [
            (0, (0, 0, 0)),
            (0x0050_1807, (5, 6, 7)),
            (0x3fff_ffff, (1023, 1023, 1023)),
        ] {
            assert_eq!(pf_osfp_unpack(os), parts, "{os:#x}");
            assert_eq!(pack(parts.0, parts.1, parts.2), os);
        }
        assert_eq!(pf_osfp_unpack(0xc050_1807), (5, 6, 7));
        assert_eq!(PF_OSFP_MAX_OPTS, 21);
    }
}
/* </TESTS> */
