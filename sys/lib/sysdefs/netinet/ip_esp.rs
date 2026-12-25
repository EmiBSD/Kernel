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
 * Additional features in 1999 by Angelos D. Keromytis.
 *
 * Copyright (C) 1995, 1996, 1997, 1998, 1999 by John Ioannidis,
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
/* </LICENSES> */

/* <CODE> */
//! `<netinet/ip_esp.h>`'s statistics: the ESP (`esp(4)`) counters as `net.inet.esp.stats` returns
//! them (`struct espstat`), the counter indices the kernel's per-CPU counters use (`enum
//! espstat_counters`, under `_KERNEL` in the C), and the sysctl names of the protocol.
//!
//! Upstream: sys/netinet/ip_esp.h @ 3ce1f3f79392
//! Upstream: sys/netinet/ip_esp.c @ 3ce1f3f79392
//! LZ: sys/netinet/ip_esp.rs@e8249449d905
//!
//! ## Redesign
//! - N8.0d: `struct espstat` and the indices of its per-CPU counters (`enum espstat_counters`),
//!   and the sysctl names `ESPCTL_*` moved here from `bsd`'s `sys/bsd/netinet/ip_esp.rs`, gone
//!   since N8.7. Nothing was renamed and no size, offset or value changed.
//! - The statistics are `abi_pod!` (LZ had no `AbiPod` impl), with compile-time checks of the
//!   size, alignment and every field offset, the literals the C header gives on LP64.
//! - N9.0.7: `c_abi!` binds every public item to its C name, and `crate::check` holds its value
//!   or layout to the header's in every build.

crate::c_abi! {
    after "sys/types.h", "sys/socket.h", "netinet/in.h";
    struct espstat = Espstat;
    kernel enum espstat_counters = EspstatCounters;
}

/// `struct espstat`: the ESP statistics as `net.inet.esp.stats` returns them.
#[repr(C)]
#[derive(Clone, Copy, Debug, Default)]
pub struct Espstat {
    /// Packet shorter than header shows.
    pub esps_hdrops: u64,
    /// Protocol family not supported.
    pub esps_nopf: u64,
    /// `esps_notdb`.
    pub esps_notdb: u64,
    /// `esps_badkcr`.
    pub esps_badkcr: u64,
    /// `esps_qfull`.
    pub esps_qfull: u64,
    /// `esps_noxform`.
    pub esps_noxform: u64,
    /// `esps_badilen`.
    pub esps_badilen: u64,
    /// Replay counter wrapped around.
    pub esps_wrap: u64,
    /// Bad encryption detected.
    pub esps_badenc: u64,
    /// Only valid for transforms with auth.
    pub esps_badauth: u64,
    /// Possible packet replay detected.
    pub esps_replay: u64,
    /// Input ESP packets.
    pub esps_input: u64,
    /// Output ESP packets.
    pub esps_output: u64,
    /// Trying to use an invalid TDB.
    pub esps_invalid: u64,
    /// Input bytes.
    pub esps_ibytes: u64,
    /// Output bytes.
    pub esps_obytes: u64,
    /// Packet got larger than `IP_MAXPACKET`.
    pub esps_toobig: u64,
    /// Packet blocked due to policy.
    pub esps_pdrops: u64,
    /// Crypto processing failure.
    pub esps_crypto: u64,
    /// Input ESP-in-UDP packets.
    pub esps_udpencin: u64,
    /// Output ESP-in-UDP packets.
    pub esps_udpencout: u64,
    /// Invalid input ESP-in-UDP packets.
    pub esps_udpinval: u64,
    /// Trying to use a ESP-in-UDP TDB.
    pub esps_udpneeded: u64,
    /// Packet output failure.
    pub esps_outfail: u64,
}

crate::abi_pod!(Espstat {
    esps_hdrops: u64,
    esps_nopf: u64,
    esps_notdb: u64,
    esps_badkcr: u64,
    esps_qfull: u64,
    esps_noxform: u64,
    esps_badilen: u64,
    esps_wrap: u64,
    esps_badenc: u64,
    esps_badauth: u64,
    esps_replay: u64,
    esps_input: u64,
    esps_output: u64,
    esps_invalid: u64,
    esps_ibytes: u64,
    esps_obytes: u64,
    esps_toobig: u64,
    esps_pdrops: u64,
    esps_crypto: u64,
    esps_udpencin: u64,
    esps_udpencout: u64,
    esps_udpinval: u64,
    esps_udpneeded: u64,
    esps_outfail: u64,
});

// Names for ESP sysctl objects

/// `ESPCTL_ENABLE`: enable ESP processing.
pub const ESPCTL_ENABLE: i32 = 1;
/// `ESPCTL_UDPENCAP_ENABLE`: enable ESP over UDP.
pub const ESPCTL_UDPENCAP_ENABLE: i32 = 2;
/// `ESPCTL_UDPENCAP_PORT`: UDP port for encapsulation.
pub const ESPCTL_UDPENCAP_PORT: i32 = 3;
/// `ESPCTL_STATS`: ESP stats.
pub const ESPCTL_STATS: i32 = 4;
/// `ESPCTL_MAXID`.
pub const ESPCTL_MAXID: i32 = 5;

/// `enum espstat_counters`: one per field of [`Espstat`], in the same order.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[repr(u32)]
pub enum EspstatCounters {
    /// Packet shorter than header shows.
    EspsHdrops,
    /// Protocol family not supported.
    EspsNopf,
    /// `esps_notdb`.
    EspsNotdb,
    /// `esps_badkcr`.
    EspsBadkcr,
    /// `esps_qfull`.
    EspsQfull,
    /// `esps_noxform`.
    EspsNoxform,
    /// `esps_badilen`.
    EspsBadilen,
    /// Replay counter wrapped around.
    EspsWrap,
    /// Bad encryption detected.
    EspsBadenc,
    /// Only valid for transforms with auth.
    EspsBadauth,
    /// Possible packet replay detected.
    EspsReplay,
    /// Input ESP packets.
    EspsInput,
    /// Output ESP packets.
    EspsOutput,
    /// Trying to use an invalid TDB.
    EspsInvalid,
    /// Input bytes.
    EspsIbytes,
    /// Output bytes.
    EspsObytes,
    /// Packet got larger than `IP_MAXPACKET`.
    EspsToobig,
    /// Packet blocked due to policy.
    EspsPdrops,
    /// Crypto processing failure.
    EspsCrypto,
    /// Input ESP-in-UDP packets.
    EspsUdpencin,
    /// Output ESP-in-UDP packets.
    EspsUdpencout,
    /// Invalid input ESP-in-UDP packets.
    EspsUdpinval,
    /// Trying to use a ESP-in-UDP TDB.
    EspsUdpneeded,
    /// Packet output failure.
    EspsOutfail,
    /// `esps_ncounters`.
    EspsNcounters,
}

// The layout of `struct espstat` on LP64 (amd64 and arm64 alike).
const _: () = {
    use core::mem::{align_of, offset_of, size_of};

    assert!(size_of::<Espstat>() == 192 && align_of::<Espstat>() == 8);
    assert!(offset_of!(Espstat, esps_hdrops) == 0);
    assert!(offset_of!(Espstat, esps_nopf) == 8);
    assert!(offset_of!(Espstat, esps_notdb) == 16);
    assert!(offset_of!(Espstat, esps_badkcr) == 24);
    assert!(offset_of!(Espstat, esps_qfull) == 32);
    assert!(offset_of!(Espstat, esps_noxform) == 40);
    assert!(offset_of!(Espstat, esps_badilen) == 48);
    assert!(offset_of!(Espstat, esps_wrap) == 56);
    assert!(offset_of!(Espstat, esps_badenc) == 64);
    assert!(offset_of!(Espstat, esps_badauth) == 72);
    assert!(offset_of!(Espstat, esps_replay) == 80);
    assert!(offset_of!(Espstat, esps_input) == 88);
    assert!(offset_of!(Espstat, esps_output) == 96);
    assert!(offset_of!(Espstat, esps_invalid) == 104);
    assert!(offset_of!(Espstat, esps_ibytes) == 112);
    assert!(offset_of!(Espstat, esps_obytes) == 120);
    assert!(offset_of!(Espstat, esps_toobig) == 128);
    assert!(offset_of!(Espstat, esps_pdrops) == 136);
    assert!(offset_of!(Espstat, esps_crypto) == 144);
    assert!(offset_of!(Espstat, esps_udpencin) == 152);
    assert!(offset_of!(Espstat, esps_udpencout) == 160);
    assert!(offset_of!(Espstat, esps_udpinval) == 168);
    assert!(offset_of!(Espstat, esps_udpneeded) == 176);
    assert!(offset_of!(Espstat, esps_outfail) == 184);
};
/* </CODE> */
