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
 * Copyright (C) 1995, 1996, 1997, 1998, 1999 John Ioannidis,
 * Angelos D. Keromytis and Niels Provos.
 * Copyright (c) 2001 Angelos D. Keromytis.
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
 * Additional features in 1999 by Angelos D. Keromytis and Niklas Hallqvist.
 *
 * Copyright (c) 1995, 1996, 1997, 1998, 1999 by John Ioannidis,
 * Angelos D. Keromytis and Niels Provos.
 * Copyright (c) 1999 Niklas Hallqvist.
 * Copyright (c) 2001 Angelos D. Keromytis.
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
//! `<netinet/ip_ah.h>`'s statistics: the AH counters as `net.inet.ah.stats` returns them (`struct
//! ahstat`), the counter indices the kernel's per-CPU counters use (`enum ahstat_counters`, under
//! `_KERNEL` in the C), and the sysctl names of the protocol.
//!
//! Upstream: sys/netinet/ip_ah.h @ 3ce1f3f79392
//! Upstream: sys/netinet/ip_ah.c @ 3ce1f3f79392
//! LZ: sys/netinet/ip_ah.rs@e8249449d905
//!
//! ## Redesign
//! - N8.0d: `struct ahstat` and the indices of its per-CPU counters (`enum ahstat_counters`), and
//!   the sysctl names `AHCTL_*` moved here from `bsd`'s `sys/bsd/netinet/ip_ah.rs`, gone
//!   since N8.7. Nothing was renamed and no size, offset or value changed.
//! - N8.6c2c: `AH_FLENGTH` too, which `ipsec_hdrsz` and the transform read.
//! - The statistics are `abi_pod!` (LZ had no `AbiPod` impl), with compile-time checks of the
//!   size, alignment and every field offset, the literals the C header gives on LP64.
//! - N9.0.7: `c_abi!` binds every public item to its C name, and `crate::check` holds its value
//!   or layout to the header's in every build.

crate::c_abi! {
    after "sys/types.h", "sys/socket.h", "netinet/in.h";
    struct ahstat = Ahstat;
    kernel enum ahstat_counters = AhstatCounters;
}

/// `struct ahstat`: the AH statistics as `net.inet.ah.stats` returns them.
#[repr(C)]
#[derive(Clone, Copy, Debug, Default)]
pub struct Ahstat {
    /// Packet shorter than header shows.
    pub ahs_hdrops: u64,
    /// Protocol family not supported.
    pub ahs_nopf: u64,
    /// `ahs_notdb`.
    pub ahs_notdb: u64,
    /// `ahs_badkcr`.
    pub ahs_badkcr: u64,
    /// `ahs_badauth`.
    pub ahs_badauth: u64,
    /// `ahs_noxform`.
    pub ahs_noxform: u64,
    /// `ahs_qfull`.
    pub ahs_qfull: u64,
    /// `ahs_wrap`.
    pub ahs_wrap: u64,
    /// `ahs_replay`.
    pub ahs_replay: u64,
    /// Bad authenticator length.
    pub ahs_badauthl: u64,
    /// Input AH packets.
    pub ahs_input: u64,
    /// Output AH packets.
    pub ahs_output: u64,
    /// Trying to use an invalid TDB.
    pub ahs_invalid: u64,
    /// Input bytes.
    pub ahs_ibytes: u64,
    /// Output bytes.
    pub ahs_obytes: u64,
    /// Packet got larger than `IP_MAXPACKET`.
    pub ahs_toobig: u64,
    /// Packet blocked due to policy.
    pub ahs_pdrops: u64,
    /// Crypto processing failure.
    pub ahs_crypto: u64,
    /// Packet output failure.
    pub ahs_outfail: u64,
}

crate::abi_pod!(Ahstat {
    ahs_hdrops: u64,
    ahs_nopf: u64,
    ahs_notdb: u64,
    ahs_badkcr: u64,
    ahs_badauth: u64,
    ahs_noxform: u64,
    ahs_qfull: u64,
    ahs_wrap: u64,
    ahs_replay: u64,
    ahs_badauthl: u64,
    ahs_input: u64,
    ahs_output: u64,
    ahs_invalid: u64,
    ahs_ibytes: u64,
    ahs_obytes: u64,
    ahs_toobig: u64,
    ahs_pdrops: u64,
    ahs_crypto: u64,
    ahs_outfail: u64,
});

/// `AH_FLENGTH`: length of the base AH header, up to and with its SPI.
pub const AH_FLENGTH: usize = 8;

// Names for AH sysctl objects

/// `AHCTL_ENABLE`: enable AH processing.
pub const AHCTL_ENABLE: i32 = 1;
/// `AHCTL_STATS`: AH stats.
pub const AHCTL_STATS: i32 = 2;
/// `AHCTL_MAXID`.
pub const AHCTL_MAXID: i32 = 3;

/// `enum ahstat_counters`: one per field of [`Ahstat`], in the same order.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[repr(u32)]
pub enum AhstatCounters {
    /// Packet shorter than header shows.
    AhsHdrops,
    /// Protocol family not supported.
    AhsNopf,
    /// `ahs_notdb`.
    AhsNotdb,
    /// `ahs_badkcr`.
    AhsBadkcr,
    /// `ahs_badauth`.
    AhsBadauth,
    /// `ahs_noxform`.
    AhsNoxform,
    /// `ahs_qfull`.
    AhsQfull,
    /// `ahs_wrap`.
    AhsWrap,
    /// `ahs_replay`.
    AhsReplay,
    /// Bad authenticator length.
    AhsBadauthl,
    /// Input AH packets.
    AhsInput,
    /// Output AH packets.
    AhsOutput,
    /// Trying to use an invalid TDB.
    AhsInvalid,
    /// Input bytes.
    AhsIbytes,
    /// Output bytes.
    AhsObytes,
    /// Packet got larger than `IP_MAXPACKET`.
    AhsToobig,
    /// Packet blocked due to policy.
    AhsPdrops,
    /// Crypto processing failure.
    AhsCrypto,
    /// Packet output failure.
    AhsOutfail,
    /// `ahs_ncounters`.
    AhsNcounters,
}

// The layout of `struct ahstat` on LP64 (amd64 and arm64 alike).
const _: () = {
    use core::mem::{align_of, offset_of, size_of};

    assert!(size_of::<Ahstat>() == 152 && align_of::<Ahstat>() == 8);
    assert!(offset_of!(Ahstat, ahs_hdrops) == 0);
    assert!(offset_of!(Ahstat, ahs_nopf) == 8);
    assert!(offset_of!(Ahstat, ahs_notdb) == 16);
    assert!(offset_of!(Ahstat, ahs_badkcr) == 24);
    assert!(offset_of!(Ahstat, ahs_badauth) == 32);
    assert!(offset_of!(Ahstat, ahs_noxform) == 40);
    assert!(offset_of!(Ahstat, ahs_qfull) == 48);
    assert!(offset_of!(Ahstat, ahs_wrap) == 56);
    assert!(offset_of!(Ahstat, ahs_replay) == 64);
    assert!(offset_of!(Ahstat, ahs_badauthl) == 72);
    assert!(offset_of!(Ahstat, ahs_input) == 80);
    assert!(offset_of!(Ahstat, ahs_output) == 88);
    assert!(offset_of!(Ahstat, ahs_invalid) == 96);
    assert!(offset_of!(Ahstat, ahs_ibytes) == 104);
    assert!(offset_of!(Ahstat, ahs_obytes) == 112);
    assert!(offset_of!(Ahstat, ahs_toobig) == 120);
    assert!(offset_of!(Ahstat, ahs_pdrops) == 128);
    assert!(offset_of!(Ahstat, ahs_crypto) == 136);
    assert!(offset_of!(Ahstat, ahs_outfail) == 144);
};
/* </CODE> */
