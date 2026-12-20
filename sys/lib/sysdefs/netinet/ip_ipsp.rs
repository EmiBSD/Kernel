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
 * Angelos D. Keromytis (kermit@csd.uch.gr),
 * Niels Provos (provos@physnet.uni-hamburg.de) and
 * Niklas Hallqvist (niklas@appli.se).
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
 * Angelos D. Keromytis (kermit@csd.uch.gr),
 * Niels Provos (provos@physnet.uni-hamburg.de) and
 * Niklas Hallqvist (niklas@appli.se).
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
//! `<netinet/ip_ipsp.h>`'s statistics: the IPsec counters as `net.inet.ip.ipsec-stats` returns
//! them (`struct ipsecstat`), the counter indices the kernel's per-CPU counters use (`enum
//! ipsec_counters`, under `_KERNEL` in the C).
//!
//! Upstream: sys/netinet/ip_ipsp.h @ 3ce1f3f79392
//! Upstream: sys/netinet/ip_ipsp.c @ 3ce1f3f79392
//! LZ: sys/netinet/ip_ipsp.rs@e8249449d905
//!
//! ## Redesign
//! - N8.0d: `struct ipsecstat` and the indices of its per-CPU counters (`enum ipsec_counters`)
//!   moved here from `bsd`'s `sys/bsd/netinet/ip_ipsp.rs`, which re-exports them under LZ's path,
//!   so that the kernel's IPsec (N8.6) and `bsd`'s speak one ABI. Nothing was renamed and no size,
//!   offset or value changed; the rest of the header stays in `bsd`'s file.
//! - The statistics are `abi_pod!` (LZ had no `AbiPod` impl), with compile-time checks of the
//!   size, alignment and every field offset, the literals the C header gives on LP64.

/// `struct ipsecstat`: the IPsec statistics as `net.inet.ip.ipsec-stats` returns them.
#[repr(C)]
#[derive(Clone, Copy, Debug, Default)]
pub struct Ipsecstat {
    /// Number of active tunnels.
    pub ipsec_tunnels: u64,
    /// Past number of tunnels.
    pub ipsec_prevtunnels: u64,
    /// Input IPsec packets.
    pub ipsec_ipackets: u64,
    /// Output IPsec packets.
    pub ipsec_opackets: u64,
    /// Input bytes.
    pub ipsec_ibytes: u64,
    /// Output bytes.
    pub ipsec_obytes: u64,
    /// Input bytes, decompressed.
    pub ipsec_idecompbytes: u64,
    /// Output bytes, uncompressed.
    pub ipsec_ouncompbytes: u64,
    /// Dropped on input.
    pub ipsec_idrops: u64,
    /// Dropped on output.
    pub ipsec_odrops: u64,
    /// Crypto processing failure.
    pub ipsec_crypto: u64,
    /// No TDB was found.
    pub ipsec_notdb: u64,
    /// Crypto error.
    pub ipsec_noxform: u64,
    /// TDBs with hardlimit excess.
    pub ipsec_exctdb: u64,
}

crate::abi_pod!(Ipsecstat {
    ipsec_tunnels: u64,
    ipsec_prevtunnels: u64,
    ipsec_ipackets: u64,
    ipsec_opackets: u64,
    ipsec_ibytes: u64,
    ipsec_obytes: u64,
    ipsec_idecompbytes: u64,
    ipsec_ouncompbytes: u64,
    ipsec_idrops: u64,
    ipsec_odrops: u64,
    ipsec_crypto: u64,
    ipsec_notdb: u64,
    ipsec_noxform: u64,
    ipsec_exctdb: u64,
});

/// `enum ipsec_counters`: one per field of [`Ipsecstat`], in the same order.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[repr(u32)]
pub enum IpsecCounters {
    /// `ipsec_tunnels`.
    IpsecTunnels,
    /// `ipsec_prevtunnels`.
    IpsecPrevtunnels,
    /// `ipsec_ipackets`.
    IpsecIpackets,
    /// `ipsec_opackets`.
    IpsecOpackets,
    /// `ipsec_ibytes`.
    IpsecIbytes,
    /// `ipsec_obytes`.
    IpsecObytes,
    /// `ipsec_idecompbytes`.
    IpsecIdecompbytes,
    /// `ipsec_ouncompbytes`.
    IpsecOuncompbytes,
    /// `ipsec_idrops`.
    IpsecIdrops,
    /// `ipsec_odrops`.
    IpsecOdrops,
    /// `ipsec_crypto`.
    IpsecCrypto,
    /// `ipsec_notdb`.
    IpsecNotdb,
    /// `ipsec_noxform`.
    IpsecNoxform,
    /// `ipsec_exctdb`.
    IpsecExctdb,
    /// `ipsec_ncounters`.
    IpsecNcounters,
}

// The layout of `struct ipsecstat` on LP64 (amd64 and arm64 alike).
const _: () = {
    use core::mem::{align_of, offset_of, size_of};

    assert!(size_of::<Ipsecstat>() == 112 && align_of::<Ipsecstat>() == 8);
    assert!(offset_of!(Ipsecstat, ipsec_tunnels) == 0);
    assert!(offset_of!(Ipsecstat, ipsec_prevtunnels) == 8);
    assert!(offset_of!(Ipsecstat, ipsec_ipackets) == 16);
    assert!(offset_of!(Ipsecstat, ipsec_opackets) == 24);
    assert!(offset_of!(Ipsecstat, ipsec_ibytes) == 32);
    assert!(offset_of!(Ipsecstat, ipsec_obytes) == 40);
    assert!(offset_of!(Ipsecstat, ipsec_idecompbytes) == 48);
    assert!(offset_of!(Ipsecstat, ipsec_ouncompbytes) == 56);
    assert!(offset_of!(Ipsecstat, ipsec_idrops) == 64);
    assert!(offset_of!(Ipsecstat, ipsec_odrops) == 72);
    assert!(offset_of!(Ipsecstat, ipsec_crypto) == 80);
    assert!(offset_of!(Ipsecstat, ipsec_notdb) == 88);
    assert!(offset_of!(Ipsecstat, ipsec_noxform) == 96);
    assert!(offset_of!(Ipsecstat, ipsec_exctdb) == 104);
};
/* </CODE> */
