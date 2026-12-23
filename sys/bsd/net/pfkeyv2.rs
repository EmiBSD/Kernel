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
 *	@(#)COPYRIGHT	1.1 (NRL) January 1998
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

/*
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

/*
 * Copyright (c) 1995, 1996, 1997, 1998, 1999 Craig Metz. All rights reserved.
 *
 * Redistribution and use in source and binary forms, with or without
 * modification, are permitted provided that the following conditions
 * are met:
 * 1. Redistributions of source code must retain the above copyright
 *    notice, this list of conditions and the following disclaimer.
 * 2. Redistributions in binary form must reproduce the above copyright
 *    notice, this list of conditions and the following disclaimer in the
 *    documentation and/or other materials provided with the distribution.
 * 3. Neither the name of the author nor the names of any contributors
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
 */
/* </LICENSES> */

/* <CODE> */
//! `PF_KEY` version 2 (RFC 2367 with OpenBSD's extensions): `<net/pfkeyv2.h>` (the message
//! and extension structures, the constants) and `net/pfkeyv2.c` (the `pfkeydomain` socket
//! domain, the message handler `pfkeyv2_dosend` that adds, updates, deletes and dumps SAs and
//! flows, and the messages the kernel sends on its own: `SADB_ACQUIRE`, `SADB_EXPIRE`).
//! `ipsecctl(8)` and `isakmpd(8)` talk to the kernel through it.
//!
//! Upstream: sys/net/pfkeyv2.h @ 3ce1f3f79392
//! Upstream: sys/net/pfkeyv2.c @ 3ce1f3f79392
//!
//! A message is a `struct sadb_msg` followed by extensions, each a multiple of 8 bytes whose
//! first two fields are its length (in 8-byte units) and type. The handler and the export
//! functions keep the C's `void *headers[SADB_EXT_MAX + 1]`: a pointer per extension type
//! into the message or into buffers the kernel builds, NULL when absent.
//!
//! Status: `ported` (M9c).
//!
//! ## Deviations
//! - The ABI structures are `#[repr(C)]` with the C's layout (pinned below); they are read
//!   and written in message buffers with unaligned copies ([`sadb_get`], [`sadb_put`]), so a
//!   message needs no alignment.
//! - `void *headers[]` is [`SadbHeaders`], raw pointers; the functions that read or write
//!   through them (and the `void **p` cursors of the exports) are `unsafe fn`s whose
//!   contract is the C's: every non-NULL header points at a whole extension, and a cursor at
//!   enough room.
//! - The message buffers (`malloc(M_PFKEY)` in C) are `Vec<u8>`s allocated with
//!   `try_reserve` (the C's `M_NOWAIT` failure is the same `ENOMEM`) and wiped before they
//!   are dropped where the C wipes them. The temporary TDB of `SADB_GETSPI` (`malloc(M_ZERO)`)
//!   is a local `Tdb`.
//! - `union sockaddr_union *` pointers into a message become [`SockaddrUnion`] copies of the
//!   address's `sa_len` bytes (the C's `bcopy` of the whole union may read past a 16-byte
//!   `sockaddr_in`; the bytes after `sa_len` are never compared).
//! - `struct pkpcb` is a `pkpcb_pool` item reached from `so_pcb`; `pkptable`'s list is a
//!   `TailqHead` under its rwlock; `pfkeyv2_seq`, `nregistered` and `npromisc` are atomics
//!   changed under `pfkeyv2_mtx`, as in C.
//! - The walkers' `void *` state (`struct dump_state`, `struct pfkeyv2_sysctl_walk`, the
//!   satype of `pfkeyv2_sa_flush`) is what the closures given to `tdb_walk` and
//!   `spd_table_walk` capture; `w_where` is a user address.
//! - `pfkeyv2_sysctl` follows `pr_sysctl`'s calling convention; the process it checks and
//!   whose routing table it uses is `curproc`, as in C.
//! - `NPF` (pf(4)) is configured: the `SADB_X_EXT_TAG`/`TAP` extensions.
//! - `INET6` is configured (feature `inet6`): the `SENT_IP6` flows and `AF_INET6` addresses
//!   of `pfkeyv2_policy`, `pfkeyv2_get` and `pfkeyv2_dump_policy`. Not configured, each a
//!   comment at its site: `IPSEC` and `TCP_SIGNATURE`
//!   (`SADB_X_SATYPE_TCPSIGNATURE`, `XF_TCPSIGNATURE`; M9+) are.

use alloc::vec::Vec;
use core::cell::Cell;
use core::mem::{offset_of, size_of};
use core::ptr::{self, NonNull};
use core::sync::atomic::{AtomicI32, AtomicU32, Ordering};

use crate::crypto::blf::BLF_MAXKEYLEN;
use crate::kassert;
use crate::kern::kern_lock::{mtx_enter, mtx_leave};
use crate::kern::kern_prot::suser;
use crate::kern::kern_rwlock::{rw_enter_read, rw_enter_write, rw_exit_read, rw_exit_write};
use crate::kern::kern_synch::refcnt_init;
use crate::kern::subr_pool::{pool_get, pool_init, pool_put};
use crate::kern::subr_prf::panic;
use crate::kern::uipc_mbuf::{m_copydata, m_devget, m_dup_pkt, m_freem};
use crate::kern::uipc_socket::sorwakeup;
use crate::kern::uipc_socket2::{
    sbappendaddr, soassertlocked, socantsendmore, soisconnected, soisdisconnected, solock,
    soreserve, sounlock,
};
use crate::machine::copy::copyout;
use crate::machine::cpu::curproc;
use crate::machine::intr::{IPL_MPFLOOR, IPL_SOFTNET};
use crate::net::pfkeyv2_convert::{
    export_address, export_counter, export_flow, export_identities, export_iface, export_key,
    export_lifetime, export_mtu, export_rdomain, export_replay, export_sa, export_satype,
    export_tag, export_tap, export_udpencap, import_address, import_flow, import_identities,
    import_iface, import_key, import_lifetime, import_rdomain, import_sa, import_tag, import_tap,
    import_udpencap,
};
use crate::net::pfkeyv2_parsemessage::{
    SADB_EXTS_ALLOWED_OUT, SADB_EXTS_REQUIRED_OUT, pfkeyv2_parsemessage,
};
use crate::net::pfvar::PF_TAG_NAME_SIZE;
use crate::net::rtable::{rtable_exists, rtable_l2};
use crate::netinet::in_::{IPPROTO_AH, IPPROTO_ESP, IPPROTO_IPCOMP, IPPROTO_IPIP, SockaddrIn};
#[cfg(feature = "inet6")]
use crate::netinet::ip_ipsp::SENT_IP6;
use crate::netinet::ip_ipsp::{
    IPSEC_AUTH_HMAC_RIPEMD160, IPSEC_AUTH_HMAC_SHA1, IPSEC_AUTH_MD5, IPSEC_AUTH_SHA2_256,
    IPSEC_AUTH_SHA2_384, IPSEC_AUTH_SHA2_512, IPSEC_COMP_DEFLATE, IPSEC_ENC_3DES, IPSEC_ENC_AES,
    IPSEC_ENC_AESCTR, IPSEC_ENC_BLOWFISH, IPSEC_ENC_CAST128, IPSEC_IN_USE, IPSEC_POLICY_HEAD,
    IPSP_DENY, IPSP_DIRECTION_IN, IPSP_DIRECTION_OUT, IPSP_IPSEC_ACQUIRE, IPSP_IPSEC_DONTACQ,
    IPSP_IPSEC_REQUIRE, IPSP_IPSEC_USE, IPSP_IPSEC_USE as IPSP_IPSEC_USE_FLOW, IPSP_PERMIT,
    IPSP_POLICY_STATIC, IpsecAcquire, IpsecInit, IpsecPolicy, SENT_IP4, SockaddrEncap,
    SockaddrUnion, TDB_SADB_MTX, TDBF_IFACE, TDBF_INVALID, Tdb, XF_AH, XF_ESP, XF_IP4, XF_IPCOMP,
    XF_TCPSIGNATURE, gettdb, ipsp_ids_free, puttdb, puttdb_locked, reserve_spi, tdb_addtimeouts,
    tdb_alloc, tdb_delete, tdb_init, tdb_unlink_locked, tdb_unref, tdb_walk,
};
use crate::netinet::ip_spd::{
    IPO_TDB_MTX, IPSEC_ACQUIRE_POOL, IPSEC_POLICY_POOL, ipsec_delete_policy, ipsec_get_acquire,
    ipsec_unref_acquire, spd_table_add, spd_table_mut, spd_table_walk,
};
use crate::netinet::ipsec_input::{
    AH_ENABLE, ESP_ENABLE, IPCOMP_ENABLE, IPSEC_DEF_AUTH, IPSEC_DEF_COMP, IPSEC_DEF_ENC,
    IPSEC_EXP_ALLOCATIONS, IPSEC_EXP_BYTES, IPSEC_EXP_FIRST_USE, IPSEC_EXP_TIMEOUT,
    IPSEC_REQUIRE_PFS, IPSEC_SOFT_ALLOCATIONS, IPSEC_SOFT_BYTES, IPSEC_SOFT_FIRST_USE,
    IPSEC_SOFT_TIMEOUT,
};
use crate::netinet::ipsec_output::UDPENCAP_ENABLE;
#[cfg(feature = "inet6")]
use crate::netinet6::in6::{In6Addr, SockaddrIn6};
use crate::queue_adapter;
use crate::sys::domain::Domain;
use crate::sys::errno::Errno;
use crate::sys::mbuf::{M_PKTHDR, M_WAIT, M_ZEROIZE, Mbuf, mtod};
use crate::sys::mutex::Mutex;
use crate::sys::pool::{PR_NOWAIT, PR_WAITOK, PR_ZERO, Pool};
use crate::sys::proc::Proc;
use crate::sys::protosw::{PR_ADDR, PR_ATOMIC, PrUsrreqs, Protosw};
use crate::sys::queue::{TailqEntry, TailqHead};
use crate::sys::rwlock::Rwlock;
#[cfg(feature = "inet6")]
use crate::sys::socket::AF_INET6;
use crate::sys::socket::{
    AF_INET, NET_KEY_SADB_DUMP, NET_KEY_SPD_DUMP, PF_KEY, SO_USELOOPBACK, SOCK_RAW,
};
use crate::sys::socketvar::{SS_NOFDREF, SS_PRIV, Socket};
use crate::sys::systm::{
    net_assert_locked, net_lock, net_lock_shared, net_unlock, net_unlock_shared,
};
use crate::sys::types::Pid;
use hal::mem::explicit_bzero;

/// `<net/pfkeyv2.h>`'s structures and constants, `sysdefs`'s since N8.0d: one definition for
/// `bsd`'s PF_KEY and the kernel's (N8.6a).
pub use sysdefs::net::pfkeyv2::{
    _OPENBSD_IPSEC_API_VERSION, PF_KEY_V2, PFKEYV2_REVISION, SADB_AALG_MAX, SADB_AALG_MD5HMAC,
    SADB_AALG_NONE, SADB_AALG_SHA1HMAC, SADB_ACQUIRE, SADB_ADD, SADB_DELETE, SADB_DUMP,
    SADB_EALG_3DESCBC, SADB_EALG_MAX, SADB_EALG_NONE, SADB_EALG_NULL, SADB_EXPIRE,
    SADB_EXT_ADDRESS_DST, SADB_EXT_ADDRESS_PROXY, SADB_EXT_ADDRESS_SRC, SADB_EXT_IDENTITY_DST,
    SADB_EXT_IDENTITY_SRC, SADB_EXT_KEY_AUTH, SADB_EXT_KEY_ENCRYPT, SADB_EXT_LIFETIME_CURRENT,
    SADB_EXT_LIFETIME_HARD, SADB_EXT_LIFETIME_SOFT, SADB_EXT_MAX, SADB_EXT_PROPOSAL,
    SADB_EXT_RESERVED, SADB_EXT_SA, SADB_EXT_SENSITIVITY, SADB_EXT_SPIRANGE,
    SADB_EXT_SUPPORTED_AUTH, SADB_EXT_SUPPORTED_ENCRYPT, SADB_FLUSH, SADB_GET, SADB_GETSPI,
    SADB_IDENTTYPE_ASN1_DN, SADB_IDENTTYPE_FQDN, SADB_IDENTTYPE_MAX, SADB_IDENTTYPE_PREFIX,
    SADB_IDENTTYPE_RESERVED, SADB_IDENTTYPE_USERFQDN, SADB_KEY_FLAGS_MAX, SADB_MAX, SADB_REGISTER,
    SADB_RESERVED, SADB_SAFLAGS_PFS, SADB_SASTATE_DEAD, SADB_SASTATE_DYING, SADB_SASTATE_LARVAL,
    SADB_SASTATE_MATURE, SADB_SASTATE_MAX, SADB_SATYPE_AH, SADB_SATYPE_ESP, SADB_SATYPE_MAX,
    SADB_SATYPE_MIP, SADB_SATYPE_OSPFV2, SADB_SATYPE_RIPV2, SADB_SATYPE_RSVP, SADB_SATYPE_UNSPEC,
    SADB_UPDATE, SADB_X_AALG_AES128GMAC, SADB_X_AALG_AES192GMAC, SADB_X_AALG_AES256GMAC,
    SADB_X_AALG_CHACHA20POLY1305, SADB_X_AALG_RIPEMD160HMAC, SADB_X_AALG_SHA2_256,
    SADB_X_AALG_SHA2_384, SADB_X_AALG_SHA2_512, SADB_X_ADDFLOW, SADB_X_ASKPOLICY,
    SADB_X_CALG_DEFLATE, SADB_X_CALG_MAX, SADB_X_CALG_NONE, SADB_X_CALG_OUI, SADB_X_DELFLOW,
    SADB_X_EALG_AES, SADB_X_EALG_AESCTR, SADB_X_EALG_AESGCM8, SADB_X_EALG_AESGCM12,
    SADB_X_EALG_AESGCM16, SADB_X_EALG_AESGMAC, SADB_X_EALG_BLF, SADB_X_EALG_CAST,
    SADB_X_EALG_CHACHA20POLY1305, SADB_X_EXT_COUNTER, SADB_X_EXT_DST_FLOW, SADB_X_EXT_DST_MASK,
    SADB_X_EXT_DST2, SADB_X_EXT_FLOW_TYPE, SADB_X_EXT_IFACE, SADB_X_EXT_LIFETIME_LASTUSE,
    SADB_X_EXT_LOCAL_AUTH, SADB_X_EXT_LOCAL_CREDENTIALS, SADB_X_EXT_MTU, SADB_X_EXT_POLICY,
    SADB_X_EXT_PROTOCOL, SADB_X_EXT_RDOMAIN, SADB_X_EXT_REMOTE_AUTH, SADB_X_EXT_REMOTE_CREDENTIALS,
    SADB_X_EXT_REPLAY, SADB_X_EXT_SA2, SADB_X_EXT_SATYPE2, SADB_X_EXT_SRC_FLOW,
    SADB_X_EXT_SRC_MASK, SADB_X_EXT_SUPPORTED_COMP, SADB_X_EXT_TAG, SADB_X_EXT_TAP,
    SADB_X_EXT_UDPENCAP, SADB_X_FLOW_TYPE_ACQUIRE, SADB_X_FLOW_TYPE_BYPASS, SADB_X_FLOW_TYPE_DENY,
    SADB_X_FLOW_TYPE_DONTACQ, SADB_X_FLOW_TYPE_REQUIRE, SADB_X_FLOW_TYPE_USE, SADB_X_GRPSPIS,
    SADB_X_POLICYFLAGS_POLICY, SADB_X_PROMISC, SADB_X_SAFLAGS_CHAINDEL, SADB_X_SAFLAGS_ESN,
    SADB_X_SAFLAGS_TUNNEL, SADB_X_SAFLAGS_UDPENCAP, SADB_X_SATYPE_IPCOMP, SADB_X_SATYPE_IPIP,
    SADB_X_SATYPE_TCPSIGNATURE, SADB_X_SPDDUMP, SadbAddress, SadbAlg, SadbComb, SadbExt, SadbIdent,
    SadbKey, SadbLifetime, SadbMsg, SadbProp, SadbProtocol, SadbSa, SadbSens, SadbSpirange,
    SadbSupported, SadbXCounter, SadbXIface, SadbXMtu, SadbXPolicy, SadbXRdomain, SadbXReplay,
    SadbXTag, SadbXTap, SadbXUdpencap,
};

/// `SADB_X_GETSPROTO(x)`: the IPsec protocol of SA type `x`.
#[allow(non_snake_case)] // the C macro's name
pub const fn SADB_X_GETSPROTO(x: u8) -> u8 {
    (match x {
        SADB_SATYPE_AH => IPPROTO_AH,
        SADB_SATYPE_ESP => IPPROTO_ESP,
        SADB_X_SATYPE_TCPSIGNATURE => crate::netinet::in_::IPPROTO_TCP,
        SADB_X_SATYPE_IPCOMP => IPPROTO_IPCOMP,
        _ => IPPROTO_IPIP,
    }) as u8
}

/// `PFKEYV2_LIFETIME_HARD`.
pub const PFKEYV2_LIFETIME_HARD: i32 = 0;
/// `PFKEYV2_LIFETIME_SOFT`.
pub const PFKEYV2_LIFETIME_SOFT: i32 = 1;
/// `PFKEYV2_LIFETIME_CURRENT`.
pub const PFKEYV2_LIFETIME_CURRENT: i32 = 2;
/// `PFKEYV2_LIFETIME_LASTUSE`.
pub const PFKEYV2_LIFETIME_LASTUSE: i32 = 3;

/// `PFKEYV2_IDENTITY_SRC`.
pub const PFKEYV2_IDENTITY_SRC: i32 = 0;
/// `PFKEYV2_IDENTITY_DST`.
pub const PFKEYV2_IDENTITY_DST: i32 = 1;

/// `PFKEYV2_ENCRYPTION_KEY`.
pub const PFKEYV2_ENCRYPTION_KEY: i32 = 0;
/// `PFKEYV2_AUTHENTICATION_KEY`.
pub const PFKEYV2_AUTHENTICATION_KEY: i32 = 1;

/// `PFKEYV2_SOCKETFLAGS_REGISTERED`.
pub const PFKEYV2_SOCKETFLAGS_REGISTERED: i32 = 1;
/// `PFKEYV2_SOCKETFLAGS_PROMISC`.
pub const PFKEYV2_SOCKETFLAGS_PROMISC: i32 = 2;

/// `PFKEYV2_SENDMESSAGE_UNICAST`.
pub const PFKEYV2_SENDMESSAGE_UNICAST: i32 = 1;
/// `PFKEYV2_SENDMESSAGE_REGISTERED`.
pub const PFKEYV2_SENDMESSAGE_REGISTERED: i32 = 2;
/// `PFKEYV2_SENDMESSAGE_BROADCAST`.
pub const PFKEYV2_SENDMESSAGE_BROADCAST: i32 = 3;

/// `void *headers[SADB_EXT_MAX + 1]`: the message header (index 0) and each extension, by
/// type; null when absent.
pub type SadbHeaders = [*mut u8; SADB_EXT_MAX + 1];

/// An empty `headers[]` (`bzero(headers, sizeof(headers))`).
pub const fn sadb_headers_new() -> SadbHeaders {
    [ptr::null_mut(); SADB_EXT_MAX + 1]
}

/// `PADUP(x)`: `x` rounded up to a multiple of 8.
pub const fn padup(x: usize) -> usize {
    (x + size_of::<u64>() - 1) & !(size_of::<u64>() - 1)
}

/// Reads a `T` at `p` in a message buffer.
///
/// # Safety
///
/// `p` points at `size_of::<T>()` readable bytes, and `T` is a `#[repr(C)]` structure of
/// integers (valid for any bytes).
pub unsafe fn sadb_get<T: Copy>(p: *const u8) -> T {
    // SAFETY: the caller's contract.
    unsafe { ptr::read_unaligned(p.cast::<T>()) }
}

/// Writes `v` at `p` in a message buffer.
///
/// # Safety
///
/// `p` points at `size_of::<T>()` writable bytes, and `T` has no padding.
pub unsafe fn sadb_put<T>(p: *mut u8, v: T) {
    // SAFETY: the caller's contract.
    unsafe { ptr::write_unaligned(p.cast::<T>(), v) };
}

/// `EXTLEN(x)`: the length in bytes of the extension at `x`.
///
/// # Safety
///
/// `x` points at an extension header.
pub unsafe fn extlen(x: *const u8) -> usize {
    // SAFETY: the caller's contract.
    usize::from(unsafe { sadb_get::<SadbExt>(x) }.sadb_ext_len) * size_of::<u64>()
}

/// The extension `headers[i]` as a `T`, `None` when absent.
///
/// # Safety
///
/// A non-null `headers[i]` points at an extension of at least `size_of::<T>()` bytes.
pub unsafe fn sadb_ext<T: Copy>(headers: &SadbHeaders, i: u16) -> Option<T> {
    let p = headers[usize::from(i)];
    // SAFETY: the caller's contract.
    (!p.is_null()).then(|| unsafe { sadb_get::<T>(p) })
}

/// The socket address after the `struct sadb_address` at `p`, as a union (its `sa_len`
/// bytes, at most the union's and the extension's).
///
/// # Safety
///
/// `p` points at a whole address extension.
pub unsafe fn sadb_address_sunion(p: *const u8) -> SockaddrUnion {
    let mut su = SockaddrUnion::new();
    // SAFETY: the caller's contract: an extension of `extlen` bytes.
    unsafe {
        let avail = extlen(p).saturating_sub(size_of::<SadbAddress>());
        let sa = p.add(size_of::<SadbAddress>());
        let len = if avail > 0 { usize::from(*sa) } else { 0 };
        let n = len.min(avail).min(su.as_bytes().len());
        ptr::copy_nonoverlapping(sa, su.as_bytes_mut().as_mut_ptr(), n);
    }
    su
}

/// A zeroed message buffer of `n` bytes (`malloc(n, M_PFKEY, M_NOWAIT | M_ZERO)`).
pub fn pfkey_alloc(n: usize) -> Result<Vec<u8>, Errno> {
    let mut v = Vec::new();
    v.try_reserve_exact(n).map_err(|_| Errno::ENOMEM)?;
    v.resize(n, 0);
    Ok(v)
}

/// Wipes and frees a message buffer (`explicit_bzero` then `free`).
pub fn pfkey_free(mut v: Vec<u8>) {
    explicit_bzero(&mut v);
    drop(v);
}

/// `PFKEYSNDQ`.
const PFKEYSNDQ: u64 = 8192;
/// `PFKEYRCVQ`.
const PFKEYRCVQ: u64 = 8192;

/// `SadbAlg` constructor for the static tables.
const fn alg(id: u8, ivlen: u8, minbits: u16, maxbits: u16) -> SadbAlg {
    SadbAlg {
        sadb_alg_id: id,
        sadb_alg_ivlen: ivlen,
        sadb_alg_minbits: minbits,
        sadb_alg_maxbits: maxbits,
        sadb_alg_reserved: 0,
    }
}

/// `ealgs[]`: the ciphers `SADB_REGISTER` advertises.
static EALGS: [SadbAlg; 9] = [
    alg(SADB_EALG_NULL, 0, 0, 0),
    alg(SADB_EALG_3DESCBC, 64, 192, 192),
    alg(SADB_X_EALG_BLF, 64, 40, (BLF_MAXKEYLEN * 8) as u16),
    alg(SADB_X_EALG_CAST, 64, 40, 128),
    alg(SADB_X_EALG_AES, 128, 128, 256),
    alg(SADB_X_EALG_AESCTR, 128, 128 + 32, 256 + 32),
    alg(SADB_X_EALG_AESGCM16, 64, 128 + 32, 256 + 32),
    alg(SADB_X_EALG_AESGMAC, 64, 128 + 32, 256 + 32),
    alg(SADB_X_EALG_CHACHA20POLY1305, 64, 256 + 32, 256 + 32),
];

/// `aalgs[]`: the authenticators.
static AALGS: [SadbAlg; 6] = [
    alg(SADB_AALG_SHA1HMAC, 0, 160, 160),
    alg(SADB_AALG_MD5HMAC, 0, 128, 128),
    alg(SADB_X_AALG_RIPEMD160HMAC, 0, 160, 160),
    alg(SADB_X_AALG_SHA2_256, 0, 256, 256),
    alg(SADB_X_AALG_SHA2_384, 0, 384, 384),
    alg(SADB_X_AALG_SHA2_512, 0, 512, 512),
];

/// `calgs[]`: the compressors.
static CALGS: [SadbAlg; 1] = [alg(SADB_X_CALG_DEFLATE, 0, 0, 0)];

/// `pkpcb_pool`.
static PKPCB_POOL: Pool = Pool::new();
/// `PFKEY_MSG_MAXSZ`.
const PFKEY_MSG_MAXSZ: i32 = 4096;
/// `pfkey_addr`: `{ 2, PF_KEY, }`.
static PFKEY_ADDR: [u8; 2] = [2, PF_KEY];

/// `struct pkpcb`: the pfkey PCB.
///
/// Locks used to protect struct members: I immutable after creation; l `pkptable`'s lock;
/// s socket lock.
pub struct Pkpcb {
    /// \[I\] `kcb_socket`: associated socket.
    pub kcb_socket: &'static Socket,
    /// \[l\] `kcb_list`.
    pub kcb_list: TailqEntry<Pkpcb>,
    /// \[s\] `kcb_flags`.
    pub kcb_flags: AtomicI32,
    /// \[s\] `kcb_reg`: inc if `SATYPE_MAX > 31`.
    pub kcb_reg: AtomicU32,
    /// \[I\] `kcb_pid`.
    pub kcb_pid: Pid,
    /// \[I\] `kcb_rdomain`: routing domain.
    pub kcb_rdomain: u32,
}

// SAFETY: the members change under the locks their docs name, or are atomic.
unsafe impl Sync for Pkpcb {}

queue_adapter!(
    /// `TAILQ_HEAD(, pkpcb)` through `kcb_list`.
    pub PkpcbList: Pkpcb, kcb_list => TailqEntry<Pkpcb>
);

/// `struct pkptable`.
pub struct Pkptable {
    /// `pkp_list`.
    pub pkp_list: TailqHead<PkpcbList>,
    /// `pkp_lk`.
    pub pkp_lk: Rwlock,
}

// SAFETY: the list changes under `pkp_lk`.
unsafe impl Sync for Pkptable {}

/// `pkptable`.
static PKPTABLE: Pkptable = Pkptable {
    pkp_list: TailqHead::new(),
    pkp_lk: Rwlock::new("pfkey"),
};

/// `pfkeyv2_mtx`.
static PFKEYV2_MTX: Mutex = Mutex::new(IPL_MPFLOOR);
/// `pfkeyv2_seq`.
static PFKEYV2_SEQ: AtomicU32 = AtomicU32::new(1);
/// `nregistered`.
static NREGISTERED: AtomicI32 = AtomicI32::new(0);
/// `npromisc`.
static NPROMISC: AtomicI32 = AtomicI32::new(0);

/// `sotokeycb(so)`: the PCB of a pfkey socket, `None` once detached.
fn sotokeycb(so: &Socket) -> Option<&'static Pkpcb> {
    // SAFETY: a pfkey socket's `so_pcb` is NULL or the `pkpcb_pool` item `pfkeyv2_attach`
    // wrote, which stays allocated until `pfkeyv2_detach` clears the pointer.
    unsafe { crate::sys::socketvar::so_pcb(so).cast::<Pkpcb>().as_ref() }
}

/// `keylock(kp)`.
fn keylock(kp: &Pkpcb) {
    solock(kp.kcb_socket);
}

/// `keyunlock(kp)`.
fn keyunlock(kp: &Pkpcb) {
    sounlock(kp.kcb_socket);
}

/// `curproc`, which the requests and the sysctl run as.
fn curproc_or_panic(func: &str) -> &'static Proc {
    match curproc() {
        Some(p) => p,
        None => panic(format_args!("{}: no curproc", func)),
    }
}

/// `pfdatatopacket`: wrapper around `m_devget()`; copy data from contiguous buffer to mbuf
/// chain.
pub fn pfdatatopacket(data: &[u8]) -> Result<&'static Mbuf, Errno> {
    let packet = m_devget(data, 0).ok_or(Errno::ENOMEM)?;

    // Make sure, all data gets zeroized on free
    packet.m_flags().set(packet.m_flags().get() | M_ZEROIZE);

    Ok(packet)
}

/// `pfkeyv2_usrreqs`.
pub static PFKEYV2_USRREQS: PrUsrreqs = PrUsrreqs {
    pru_attach: Some(pfkeyv2_attach),
    pru_detach: Some(pfkeyv2_detach),
    pru_disconnect: Some(pfkeyv2_disconnect),
    pru_shutdown: Some(pfkeyv2_shutdown),
    pru_send: Some(pfkeyv2_send),
    pru_sockaddr: Some(pfkeyv2_sockaddr),
    pru_peeraddr: Some(pfkeyv2_peeraddr),
    ..PrUsrreqs::NONE
};

/// `pfkeysw[]`.
pub static PFKEYSW: [Protosw; 1] = [Protosw {
    pr_type: SOCK_RAW as i16,
    pr_protocol: PF_KEY_V2 as i16,
    pr_flags: PR_ATOMIC | PR_ADDR,
    pr_usrreqs: Some(&PFKEYV2_USRREQS),
    pr_sysctl: Some(pfkeyv2_sysctl),
    ..Protosw::new(&PFKEYDOMAIN)
}];

/// `pfkeydomain`.
pub static PFKEYDOMAIN: Domain = Domain {
    dom_family: PF_KEY as i32,
    dom_name: b"pfkey",
    dom_init: Some(pfkey_init),
    dom_externalize: None,
    dom_dispose: None,
    dom_protosw: &PFKEYSW,
    dom_sasize: 0,
    dom_rtoffset: 0,
    dom_maxplen: 0,
};

/// `pfkey_init`: the pools. The C's `rn_init(sizeof(struct sockaddr_encap))` is each SPD
/// tree's own key length (`ip_spd`'s `SpdTree`, N6.7b1).
pub fn pfkey_init() {
    PKPTABLE.pkp_list.init();
    pool_init(
        &PKPCB_POOL,
        size_of::<Pkpcb>(),
        0,
        IPL_SOFTNET,
        PR_WAITOK,
        "pkpcb",
        None,
    );
    pool_init(
        &IPSEC_POLICY_POOL,
        size_of::<IpsecPolicy>(),
        0,
        IPL_SOFTNET,
        0,
        "ipsec policy",
        None,
    );
    pool_init(
        &IPSEC_ACQUIRE_POOL,
        size_of::<IpsecAcquire>(),
        0,
        IPL_SOFTNET,
        0,
        "ipsec acquire",
        None,
    );
}

/// `pfkeyv2_attach`: attach a new PF_KEYv2 socket.
pub fn pfkeyv2_attach(so: &'static Socket, _proto: i32, wait: i32) -> Result<(), Errno> {
    if !so.has_state(SS_PRIV) {
        return Err(Errno::EACCES);
    }

    soreserve(so, PFKEYSNDQ, PFKEYRCVQ)?;

    let Some(mem) = pool_get(
        &PKPCB_POOL,
        (if wait == M_WAIT { PR_WAITOK } else { PR_NOWAIT }) | PR_ZERO,
    ) else {
        return Err(Errno::ENOBUFS);
    };
    let p = curproc_or_panic("pfkeyv2_attach");
    let raw = mem.cast::<Pkpcb>().as_ptr();
    // SAFETY: a fresh, suitably aligned `pkpcb_pool` item, written once before anything else
    // sees it; it stays allocated until `pfkeyv2_detach` gives it back.
    unsafe {
        raw.write(Pkpcb {
            kcb_socket: so,
            kcb_list: TailqEntry::new(),
            kcb_flags: AtomicI32::new(0),
            kcb_reg: AtomicU32::new(0),
            kcb_pid: p.process().ps_pid,
            kcb_rdomain: rtable_l2(p.process().ps_rtableid.load(Ordering::Relaxed)),
        })
    };
    // SAFETY: as above.
    let kp: &'static Pkpcb = unsafe { &*raw };
    crate::sys::socketvar::set_so_pcb(so, raw.cast());

    so.set_options_legacy(SO_USELOOPBACK, true);
    soisconnected(so);

    rw_enter_write(&PKPTABLE.pkp_lk);
    // SAFETY: `pkp_lk` is held; the PCB is new and stays in place until `pfkeyv2_detach`.
    unsafe { PKPTABLE.pkp_list.insert_tail(kp) };
    rw_exit_write(&PKPTABLE.pkp_lk);

    Ok(())
}

/// `pfkeyv2_detach`: close a PF_KEYv2 socket.
pub fn pfkeyv2_detach(so: &'static Socket) -> Result<(), Errno> {
    soassertlocked(so);

    let Some(kp) = sotokeycb(so) else {
        return Err(Errno::ENOTCONN);
    };

    let flags = kp.kcb_flags.load(Ordering::Relaxed);
    if flags & (PFKEYV2_SOCKETFLAGS_REGISTERED | PFKEYV2_SOCKETFLAGS_PROMISC) != 0 {
        mtx_enter(&PFKEYV2_MTX);
        if flags & PFKEYV2_SOCKETFLAGS_REGISTERED != 0 {
            NREGISTERED.fetch_sub(1, Ordering::Relaxed);
        }

        if flags & PFKEYV2_SOCKETFLAGS_PROMISC != 0 {
            NPROMISC.fetch_sub(1, Ordering::Relaxed);
        }
        mtx_leave(&PFKEYV2_MTX);
    }

    rw_enter_write(&PKPTABLE.pkp_lk);
    // SAFETY: `pkp_lk` is held; `pfkeyv2_attach` linked the PCB.
    unsafe { PKPTABLE.pkp_list.remove(kp) };
    rw_exit_write(&PKPTABLE.pkp_lk);

    crate::sys::socketvar::set_so_pcb(so, ptr::null_mut());
    kassert!(!so.has_state(SS_NOFDREF));
    pool_put(&PKPCB_POOL, NonNull::from(kp).cast());

    Ok(())
}

/// `pfkeyv2_disconnect`.
pub fn pfkeyv2_disconnect(so: &'static Socket) -> Result<(), Errno> {
    soisdisconnected(so);
    Ok(())
}

/// `pfkeyv2_shutdown`.
pub fn pfkeyv2_shutdown(so: &'static Socket) -> Result<(), Errno> {
    socantsendmore(so);
    Ok(())
}

/// `pfkeyv2_send`: a message from userland.
pub fn pfkeyv2_send(
    so: &'static Socket,
    m: Option<&'static Mbuf>,
    nam: Option<&'static Mbuf>,
    control: Option<&'static Mbuf>,
) -> Result<(), Errno> {
    soassertlocked(so);

    let error = 'out: {
        if control.is_some_and(|c| c.m_len().get() != 0) {
            break 'out Err(Errno::EOPNOTSUPP);
        }

        if nam.is_some() {
            break 'out Err(Errno::EISCONN);
        }

        let Some(m) = m else {
            break 'out Err(Errno::EINVAL);
        };
        m_freem(control);
        return pfkeyv2_output(m, so);
    };

    // out:
    m_freem(control);
    m_freem(m);

    error
}

/// `pfkeyv2_sockaddr`.
pub fn pfkeyv2_sockaddr(_so: &'static Socket, _nam: &'static Mbuf) -> Result<(), Errno> {
    Err(Errno::EINVAL)
}

/// `pfkeyv2_peeraddr`: minimal support, just implement a fake peer address.
pub fn pfkeyv2_peeraddr(_so: &'static Socket, nam: &'static Mbuf) -> Result<(), Errno> {
    // SAFETY: `nam` is an address mbuf of `MLEN` bytes, more than the two of `pfkey_addr`.
    unsafe { ptr::copy_nonoverlapping(PFKEY_ADDR.as_ptr(), mtod::<u8>(nam), PFKEY_ADDR.len()) };
    nam.m_len().set(PFKEY_ADDR.len() as u32);
    Ok(())
}

/// `pfkeyv2_output`: copies the message out of the packet and handles it without the socket
/// lock.
fn pfkeyv2_output(mbuf: &'static Mbuf, so: &'static Socket) -> Result<(), Errno> {
    let error = 'ret: {
        #[cfg(feature = "diagnostic")]
        if mbuf.m_flags().get() & M_PKTHDR == 0 {
            break 'ret Err(Errno::EINVAL);
        }
        let _ = M_PKTHDR;

        let len = mbuf.m_pkthdr().len.get();
        if len > PFKEY_MSG_MAXSZ {
            break 'ret Err(Errno::EMSGSIZE);
        }

        let mut message = match pfkey_alloc(len as usize) {
            Ok(v) => v,
            Err(e) => break 'ret Err(e),
        };

        m_copydata(mbuf, 0, &mut message);

        // The socket can't be closed concurrently because the file descriptor reference is
        // still held.

        sounlock(so);
        let error = pfkeyv2_dosend(so, message);
        solock(so);
        error
    };

    // ret:
    m_freem(mbuf);
    error
}

/// `pfkey_sendup`: queues `m0` (a copy of it with `more`) on the PCB's socket.
fn pfkey_sendup(kp: &Pkpcb, m0: &'static Mbuf, more: bool) -> Result<(), Errno> {
    let so = kp.kcb_socket;

    let m = if more {
        m_dup_pkt(m0, 0, crate::sys::mbuf::M_DONTWAIT).ok_or(Errno::ENOMEM)?
    } else {
        m0
    };

    let mut g_rcv = so.so_rcv.lock();
    let ret = sbappendaddr(&mut g_rcv, &PFKEY_ADDR, Some(m), None);
    drop(g_rcv);

    if !ret {
        m_freem(m);
        return Err(Errno::ENOBUFS);
    }

    sorwakeup(so);
    Ok(())
}

/// Writes a PF_KEY message header at the start of `buf` (an encapsulating `SADB_X_PROMISC`
/// header around a message of `len` bytes after it).
fn promisc_header(buf: &mut [u8], len: usize, seq: u32) {
    buf[..size_of::<SadbMsg>()].fill(0);
    let smsg = SadbMsg {
        sadb_msg_version: PF_KEY_V2,
        sadb_msg_type: SADB_X_PROMISC,
        sadb_msg_len: ((size_of::<SadbMsg>() + len) / size_of::<u64>()) as u16,
        sadb_msg_seq: seq,
        ..SadbMsg::default()
    };
    // SAFETY: `buf` holds at least a message header (the callers allocate it with one).
    unsafe { sadb_put(buf.as_mut_ptr(), smsg) };
}

/// `pfkeyv2_sendmessage`: send a PFKEYv2 message, possibly to many receivers, based on the
/// satype of the socket (which is set by the REGISTER message), and the third argument.
///
/// # Safety
///
/// `headers[0]` points at a message header and every other non-null header at a whole
/// extension (`EXTLEN` bytes); the extensions' type fields are written.
pub unsafe fn pfkeyv2_sendmessage(
    headers: &SadbHeaders,
    mode: i32,
    so: Option<&'static Socket>,
    satype: u8,
    _count: i32,
    rdomain: u32,
) -> Result<(), Errno> {
    let msz = size_of::<SadbMsg>();

    // Find out how much space we'll need...
    let mut j = msz;

    for &h in &headers[1..] {
        if !h.is_null() {
            // SAFETY: the caller's contract.
            j += unsafe { extlen(h) };
        }
    }

    // ...and allocate it
    let mut buffer = pfkey_alloc(j + msz)?;

    let rval = 'ret: {
        // SAFETY: the caller's contract: `headers[0]` is a message header.
        let mut smsg: SadbMsg = unsafe { sadb_get(headers[0]) };
        smsg.sadb_msg_len = (j / size_of::<u64>()) as u16;
        // SAFETY: the buffer holds two headers and the extensions.
        unsafe { sadb_put(buffer.as_mut_ptr().add(msz), smsg) };
        let mut p = 2 * msz;

        // Copy payloads in the packet
        for (i, &h) in headers.iter().enumerate().skip(1) {
            if !h.is_null() {
                // SAFETY: the caller's contract: a whole extension, its type field writable.
                unsafe {
                    let mut e: SadbExt = sadb_get(h);
                    e.sadb_ext_type = i as u16;
                    sadb_put(h, e);
                    let n = extlen(h);
                    ptr::copy_nonoverlapping(h, buffer.as_mut_ptr().add(p), n);
                    p += n;
                }
            }
        }

        let packet = match pfdatatopacket(&buffer[msz..msz + j]) {
            Ok(p) => p,
            Err(e) => break 'ret Err(e),
        };

        match mode {
            PFKEYV2_SENDMESSAGE_UNICAST => {
                // Send message to the specified socket, plus all promiscuous listeners.
                if let Some(kp) = so.and_then(sotokeycb) {
                    let _ = pfkey_sendup(kp, packet, false);
                } else {
                    m_freem(packet);
                }

                // Promiscuous messages contain the original message encapsulated in another
                // sadb_msg header.
                promisc_header(&mut buffer, j, 0);

                // Copy to mbuf chain
                let packet = match pfdatatopacket(&buffer[..msz + j]) {
                    Ok(p) => p,
                    Err(e) => break 'ret Err(e),
                };

                // Search for promiscuous listeners, skipping the original destination.
                rw_enter_read(&PKPTABLE.pkp_lk);
                for kp in PKPTABLE.pkp_list.iter() {
                    if so.is_some_and(|s| ptr::eq(kp.kcb_socket, s)) || kp.kcb_rdomain != rdomain {
                        continue;
                    }

                    if kp.kcb_flags.load(Ordering::Relaxed) & PFKEYV2_SOCKETFLAGS_PROMISC != 0 {
                        let _ = pfkey_sendup(kp, packet, true);
                    }
                }
                rw_exit_read(&PKPTABLE.pkp_lk);
                m_freem(packet);
            }

            PFKEYV2_SENDMESSAGE_REGISTERED => {
                // Send the message to all registered sockets that match the specified satype
                // (e.g., all IPSEC-ESP negotiators)
                rw_enter_read(&PKPTABLE.pkp_lk);
                for kp in PKPTABLE.pkp_list.iter() {
                    if kp.kcb_rdomain != rdomain {
                        continue;
                    }

                    if kp.kcb_flags.load(Ordering::Relaxed) & PFKEYV2_SOCKETFLAGS_REGISTERED != 0 {
                        if satype == 0 {
                            // Just send to everyone registered
                            let _ = pfkey_sendup(kp, packet, true);
                        } else {
                            let kcb_reg = kp.kcb_reg.load(Ordering::Relaxed);
                            // Check for specified satype, modulo 32 as the machines shift
                            // (OPENBSD_BUGS row 618)
                            if 1u32.wrapping_shl(u32::from(satype)) & kcb_reg != 0 {
                                let _ = pfkey_sendup(kp, packet, true);
                            }
                        }
                    }
                }
                rw_exit_read(&PKPTABLE.pkp_lk);
                // Free last/original copy of the packet
                m_freem(packet);

                // Encapsulate the original message "inside" an sadb_msg header
                promisc_header(&mut buffer, j, 0);

                // Convert to mbuf chain
                let packet = match pfdatatopacket(&buffer[..msz + j]) {
                    Ok(p) => p,
                    Err(e) => break 'ret Err(e),
                };

                // Send to all registered promiscuous listeners
                rw_enter_read(&PKPTABLE.pkp_lk);
                for kp in PKPTABLE.pkp_list.iter() {
                    let flags = kp.kcb_flags.load(Ordering::Relaxed);

                    if kp.kcb_rdomain != rdomain {
                        continue;
                    }

                    if flags & PFKEYV2_SOCKETFLAGS_PROMISC != 0
                        && flags & PFKEYV2_SOCKETFLAGS_REGISTERED == 0
                    {
                        let _ = pfkey_sendup(kp, packet, true);
                    }
                }
                rw_exit_read(&PKPTABLE.pkp_lk);
                m_freem(packet);
            }

            PFKEYV2_SENDMESSAGE_BROADCAST => {
                // Send message to all sockets
                rw_enter_read(&PKPTABLE.pkp_lk);
                for kp in PKPTABLE.pkp_list.iter() {
                    if kp.kcb_rdomain != rdomain {
                        continue;
                    }

                    let _ = pfkey_sendup(kp, packet, true);
                }
                rw_exit_read(&PKPTABLE.pkp_lk);
                m_freem(packet);
            }
            _ => {
                m_freem(packet);
            }
        }
        Ok(())
    };

    // ret:
    pfkey_free(buffer);

    rval
}

/// A `sockaddr_in` union of `addr`/`port` (the cases of `pfkeyv2_policy`).
fn sunion_in(addr: crate::netinet::in_::InAddr, port: u16) -> SockaddrUnion {
    SockaddrUnion::from_sin(&SockaddrIn {
        sin_len: size_of::<SockaddrIn>() as u8,
        sin_family: AF_INET,
        sin_port: port,
        sin_addr: addr,
        ..SockaddrIn::default()
    })
}

/// A `sockaddr_in6` union of `addr`/`port` (the `SENT_IP6` cases of `pfkeyv2_policy`).
#[cfg(feature = "inet6")]
fn sunion_in6(addr: In6Addr, port: u16) -> SockaddrUnion {
    SockaddrUnion::from_sin6(&SockaddrIn6 {
        sin6_len: size_of::<SockaddrIn6>() as u8,
        sin6_family: AF_INET6,
        sin6_port: port,
        sin6_addr: addr,
        ..SockaddrIn6::default()
    })
}

/// The union `pfkeyv2_policy` exports for one half of a flow: the source (`src`) or
/// destination address and port of `e`, as a `sockaddr_in6` for an `SENT_IP6` flow (`v6`).
fn policy_sunion(e: &SockaddrEncap, v6: bool, src: bool) -> SockaddrUnion {
    #[cfg(feature = "inet6")]
    if v6 {
        return if src {
            sunion_in6(e.sen_ip6_src(), e.sen_ip6_sport())
        } else {
            sunion_in6(e.sen_ip6_dst(), e.sen_ip6_dport())
        };
    }
    let _ = v6;
    if src {
        sunion_in(e.sen_ip_src(), e.sen_sport())
    } else {
        sunion_in(e.sen_ip_dst(), e.sen_dport())
    }
}

/// `pfkeyv2_policy`: get SPD information for an ACQUIRE. We setup the message such that the
/// SRC/DST payloads are relative to us (regardless of whether the SPD rule was for incoming
/// or outgoing packets). The extensions are written in the returned buffer.
///
/// # Safety
///
/// `headers` is the message's header array; the new headers point into the returned buffer,
/// which the caller keeps until the message is sent.
pub unsafe fn pfkeyv2_policy(
    ipa: &IpsecAcquire,
    headers: &mut SadbHeaders,
) -> Result<Vec<u8>, Errno> {
    // Find out how big a buffer we need
    let mut i = 4 * size_of::<SadbAddress>() + size_of::<SadbProtocol>();

    let (dir, v6) = match ipa.ipa_info.sen_type() {
        SENT_IP4 => {
            i += 4 * padup(size_of::<SockaddrIn>());
            (ipa.ipa_info.sen_direction(), false)
        }
        #[cfg(feature = "inet6")]
        SENT_IP6 => {
            i += 4 * padup(size_of::<SockaddrIn6>());
            (ipa.ipa_info.sen_ip6_direction(), true)
        }
        _ => return Err(Errno::EINVAL),
    };

    let mut buffer = pfkey_alloc(i)?;
    let mut p = buffer.as_mut_ptr();

    let (a, b) = if dir == IPSP_DIRECTION_OUT {
        (SADB_X_EXT_SRC_FLOW, SADB_X_EXT_DST_FLOW)
    } else {
        (SADB_X_EXT_DST_FLOW, SADB_X_EXT_SRC_FLOW)
    };
    let (am, bm) = if dir == IPSP_DIRECTION_OUT {
        (SADB_X_EXT_SRC_MASK, SADB_X_EXT_DST_MASK)
    } else {
        (SADB_X_EXT_DST_MASK, SADB_X_EXT_SRC_MASK)
    };

    // SAFETY: the buffer was sized for these four addresses and the flow type.
    unsafe {
        headers[usize::from(a)] = p;
        let su = policy_sunion(&ipa.ipa_info, v6, true);
        export_address(&mut p, &su);

        headers[usize::from(am)] = p;
        let su = policy_sunion(&ipa.ipa_mask, v6, true);
        export_address(&mut p, &su);

        headers[usize::from(b)] = p;
        let su = policy_sunion(&ipa.ipa_info, v6, false);
        export_address(&mut p, &su);

        headers[usize::from(bm)] = p;
        let su = policy_sunion(&ipa.ipa_mask, v6, false);
        export_address(&mut p, &su);

        headers[usize::from(SADB_X_EXT_FLOW_TYPE)] = p;
        let mut sp = SadbProtocol {
            sadb_protocol_len: (size_of::<SadbProtocol>() / size_of::<u64>()) as u16,
            ..SadbProtocol::default()
        };
        #[cfg(feature = "inet6")]
        if v6 {
            if ipa.ipa_mask.sen_ip6_proto() != 0 {
                sp.sadb_protocol_proto = ipa.ipa_info.sen_ip6_proto();
            }
            sp.sadb_protocol_direction = ipa.ipa_info.sen_ip6_direction();
        } else {
            if ipa.ipa_mask.sen_proto() != 0 {
                sp.sadb_protocol_proto = ipa.ipa_info.sen_proto();
            }
            sp.sadb_protocol_direction = ipa.ipa_info.sen_direction();
        }
        #[cfg(not(feature = "inet6"))]
        {
            if ipa.ipa_mask.sen_proto() != 0 {
                sp.sadb_protocol_proto = ipa.ipa_info.sen_proto();
            }
            sp.sadb_protocol_direction = ipa.ipa_info.sen_direction();
        }
        sadb_put(p, sp);
    }

    Ok(buffer)
}

/// `pfkeyv2_get`: get all the information contained in an SA to a PFKEYV2 message. With
/// `buffer` `None` only the length is computed (`*lenp`); otherwise the extensions are written
/// in a new buffer, `headers` point into it, and `*lenused` is what was written.
///
/// # Safety
///
/// `headers` is the message's header array; the new headers point into `*buffer`, which the
/// caller keeps until the message is sent.
pub unsafe fn pfkeyv2_get(
    tdb: &Tdb,
    headers: &mut SadbHeaders,
    buffer: Option<&mut Vec<u8>>,
    lenp: Option<&mut usize>,
    lenused: Option<&mut usize>,
) -> Result<(), Errno> {
    net_assert_locked("pfkeyv2_get");

    // Find how much space we need
    let mut i = size_of::<SadbSa>() + size_of::<SadbLifetime>() + size_of::<SadbXCounter>();

    if tdb.tdb_soft_allocations.get() != 0
        || tdb.tdb_soft_bytes.get() != 0
        || tdb.tdb_soft_timeout.get() != 0
        || tdb.tdb_soft_first_use.get() != 0
    {
        i += size_of::<SadbLifetime>();
    }

    if tdb.tdb_exp_allocations.get() != 0
        || tdb.tdb_exp_bytes.get() != 0
        || tdb.tdb_exp_timeout.get() != 0
        || tdb.tdb_exp_first_use.get() != 0
    {
        i += size_of::<SadbLifetime>();
    }

    if tdb.tdb_last_used.get() != 0 {
        i += size_of::<SadbLifetime>();
    }

    i += size_of::<SadbAddress>() + padup(usize::from(tdb.tdb_src.get().sa_len()));
    i += size_of::<SadbAddress>() + padup(usize::from(tdb.tdb_dst.get().sa_len()));

    if let Some(ids) = tdb.tdb_ids.get() {
        i += size_of::<SadbIdent>() + padup(ids.id_local().len as usize);
        i += size_of::<SadbIdent>() + padup(ids.id_remote().len as usize);
    }

    if !tdb.tdb_amxkey.get().is_null() {
        i += size_of::<SadbKey>() + padup(usize::from(tdb.tdb_amxkeylen.get()));
    }

    if !tdb.tdb_emxkey.get().is_null() {
        i += size_of::<SadbKey>() + padup(usize::from(tdb.tdb_emxkeylen.get()));
    }

    let filter = tdb.tdb_filter.get();
    if filter.sen_type() != 0 {
        i += 2 * size_of::<SadbProtocol>();

        // We'll need four of them: src, src mask, dst, dst mask.
        match filter.sen_type() {
            SENT_IP4 => {
                i += 4 * padup(size_of::<SockaddrIn>());
                i += 4 * size_of::<SadbAddress>();
            }
            #[cfg(feature = "inet6")]
            SENT_IP6 => {
                i += 4 * padup(size_of::<SockaddrIn6>());
                i += 4 * size_of::<SadbAddress>();
            }
            _ => return Err(Errno::EINVAL),
        }
    }

    if let Some(onext) = tdb.tdb_onext.get() {
        i += size_of::<SadbSa>();
        i += size_of::<SadbAddress>() + padup(usize::from(onext.tdb_dst.get().sa_len()));
        i += size_of::<SadbProtocol>();
    }

    if tdb.tdb_udpencap_port.get() != 0 {
        i += size_of::<SadbXUdpencap>();
    }

    i += size_of::<SadbXReplay>();

    if tdb.tdb_mtu.get() > 0 {
        i += size_of::<SadbXMtu>();
    }

    if tdb.tdb_rdomain.get() != tdb.tdb_rdomain_post.get() {
        i += size_of::<SadbXRdomain>();
    }

    if tdb.tdb_tag.get() != 0 {
        i += size_of::<SadbXTag>() + padup(PF_TAG_NAME_SIZE);
    }
    if tdb.tdb_tap.get() != 0 {
        i += size_of::<SadbXTap>();
    }

    if tdb.has_flags(TDBF_IFACE) {
        i += size_of::<SadbXIface>();
    }

    if let Some(lenp) = lenp {
        *lenp = i;
    }

    let Some(buffer) = buffer else {
        return Ok(());
    };

    *buffer = pfkey_alloc(i)?;
    let start = buffer.as_mut_ptr();
    let mut p = start;

    // SAFETY: the buffer was sized above for exactly these extensions.
    unsafe {
        headers[usize::from(SADB_EXT_SA)] = p;

        export_sa(&mut p, tdb); // Export SA information (mostly flags)

        // Export lifetimes where applicable
        headers[usize::from(SADB_EXT_LIFETIME_CURRENT)] = p;
        export_lifetime(&mut p, tdb, PFKEYV2_LIFETIME_CURRENT);

        if tdb.tdb_soft_allocations.get() != 0
            || tdb.tdb_soft_bytes.get() != 0
            || tdb.tdb_soft_first_use.get() != 0
            || tdb.tdb_soft_timeout.get() != 0
        {
            headers[usize::from(SADB_EXT_LIFETIME_SOFT)] = p;
            export_lifetime(&mut p, tdb, PFKEYV2_LIFETIME_SOFT);
        }

        if tdb.tdb_exp_allocations.get() != 0
            || tdb.tdb_exp_bytes.get() != 0
            || tdb.tdb_exp_first_use.get() != 0
            || tdb.tdb_exp_timeout.get() != 0
        {
            headers[usize::from(SADB_EXT_LIFETIME_HARD)] = p;
            export_lifetime(&mut p, tdb, PFKEYV2_LIFETIME_HARD);
        }

        if tdb.tdb_last_used.get() != 0 {
            headers[usize::from(SADB_X_EXT_LIFETIME_LASTUSE)] = p;
            export_lifetime(&mut p, tdb, PFKEYV2_LIFETIME_LASTUSE);
        }

        // Export TDB source address
        headers[usize::from(SADB_EXT_ADDRESS_SRC)] = p;
        export_address(&mut p, &tdb.tdb_src.get());

        // Export TDB destination address
        headers[usize::from(SADB_EXT_ADDRESS_DST)] = p;
        export_address(&mut p, &tdb.tdb_dst.get());

        // Export source/destination identities, if present
        if let Some(ids) = tdb.tdb_ids.get() {
            export_identities(&mut p, ids, tdb.tdb_ids_swapped.get() != 0, headers);
        }

        // Export authentication key, if present
        if !tdb.tdb_amxkey.get().is_null() {
            headers[usize::from(SADB_EXT_KEY_AUTH)] = p;
            export_key(&mut p, tdb, PFKEYV2_AUTHENTICATION_KEY);
        }

        // Export encryption key, if present
        if !tdb.tdb_emxkey.get().is_null() {
            headers[usize::from(SADB_EXT_KEY_ENCRYPT)] = p;
            export_key(&mut p, tdb, PFKEYV2_ENCRYPTION_KEY);
        }

        // Export flow/filter, if present
        if filter.sen_type() != 0 {
            export_flow(
                &mut p,
                IPSP_IPSEC_USE_FLOW,
                &filter,
                &tdb.tdb_filtermask.get(),
                headers,
            );
        }

        if let Some(onext) = tdb.tdb_onext.get() {
            headers[usize::from(SADB_X_EXT_SA2)] = p;
            export_sa(&mut p, onext);
            headers[usize::from(SADB_X_EXT_DST2)] = p;
            export_address(&mut p, &onext.tdb_dst.get());
            headers[usize::from(SADB_X_EXT_SATYPE2)] = p;
            export_satype(&mut p, onext);
        }

        // Export UDP encapsulation port, if present
        if tdb.tdb_udpencap_port.get() != 0 {
            headers[usize::from(SADB_X_EXT_UDPENCAP)] = p;
            export_udpencap(&mut p, tdb);
        }

        headers[usize::from(SADB_X_EXT_REPLAY)] = p;
        export_replay(&mut p, tdb);

        if tdb.tdb_mtu.get() > 0 {
            headers[usize::from(SADB_X_EXT_MTU)] = p;
            export_mtu(&mut p, tdb);
        }

        // Export rdomain switch, if present
        if tdb.tdb_rdomain.get() != tdb.tdb_rdomain_post.get() {
            headers[usize::from(SADB_X_EXT_RDOMAIN)] = p;
            export_rdomain(&mut p, tdb);
        }

        // Export tag information, if present
        if tdb.tdb_tag.get() != 0 {
            headers[usize::from(SADB_X_EXT_TAG)] = p;
            export_tag(&mut p, tdb);
        }

        // Export tap enc(4) device information, if present
        if tdb.tdb_tap.get() != 0 {
            headers[usize::from(SADB_X_EXT_TAP)] = p;
            export_tap(&mut p, tdb);
        }

        // Export sec(4) interface information, if present
        if tdb.has_flags(TDBF_IFACE) {
            headers[usize::from(SADB_X_EXT_IFACE)] = p;
            export_iface(&mut p, tdb);
        }

        headers[usize::from(SADB_X_EXT_COUNTER)] = p;
        export_counter(&mut p, tdb);

        if let Some(lenused) = lenused {
            *lenused = p.offset_from(start) as usize;
        }
    }

    Ok(())
}

/// `pfkeyv2_dump_walker`: dump a TDB to `so` (`struct dump_state`: the request `smsg` and the
/// socket).
fn pfkeyv2_dump_walker(
    tdb: &Tdb,
    smsg_p: *mut u8,
    so: &'static Socket,
    last: bool,
) -> Result<(), Errno> {
    // SAFETY: `smsg_p` is the request's message header (`pfkeyv2_dosend`).
    let mut smsg: SadbMsg = unsafe { sadb_get(smsg_p) };

    // If not satype was specified, dump all TDBs
    if smsg.sadb_msg_satype == 0 || tdb.tdb_satype.get() == smsg.sadb_msg_satype {
        let mut headers = sadb_headers_new();
        headers[0] = smsg_p;

        let mut buffer = Vec::new();
        let mut buflen = 0;
        // Get the information from the TDB to a PFKEYv2 message
        // SAFETY: the headers point into the request and into `buffer`, kept until sent.
        unsafe {
            pfkeyv2_get(
                tdb,
                &mut headers,
                Some(&mut buffer),
                Some(&mut buflen),
                None,
            )
        }?;

        if last {
            smsg.sadb_msg_seq = 0;
            // SAFETY: as above.
            unsafe { sadb_put(smsg_p, smsg) };
        }

        // Send the message to the specified socket
        // SAFETY: every header points at a whole extension.
        let rval = unsafe {
            pfkeyv2_sendmessage(
                &headers,
                PFKEYV2_SENDMESSAGE_UNICAST,
                Some(so),
                0,
                0,
                tdb.tdb_rdomain.get(),
            )
        };

        pfkey_free(buffer);
        rval?;
    }

    Ok(())
}

/// `pfkeyv2_sa_flush`: delete an SA of `satype` (any for 0).
fn pfkeyv2_sa_flush(tdb: &Tdb, satype: u8, _last: bool) -> Result<(), Errno> {
    if satype == 0 || tdb.tdb_satype.get() == satype {
        tdb_delete(tdb);
    }
    Ok(())
}

/// `pfkeyv2_get_proto_alg`: convert between SATYPEs and IPsec protocols, taking into
/// consideration sysctl variables enabling/disabling ESP/AH and the presence of the old IPsec
/// transforms. Returns the protocol and, with `alg`, the transform.
pub fn pfkeyv2_get_proto_alg(satype: u8, alg: Option<&mut u16>) -> Result<u8, Errno> {
    let (sproto, xf) = match satype {
        SADB_SATYPE_AH => {
            if AH_ENABLE.load(Ordering::Relaxed) == 0 {
                return Err(Errno::EOPNOTSUPP);
            }
            (IPPROTO_AH, XF_AH)
        }
        SADB_SATYPE_ESP => {
            if ESP_ENABLE.load(Ordering::Relaxed) == 0 {
                return Err(Errno::EOPNOTSUPP);
            }
            (IPPROTO_ESP, XF_ESP)
        }
        SADB_X_SATYPE_IPIP => (IPPROTO_IPIP, XF_IP4),
        SADB_X_SATYPE_IPCOMP => {
            if IPCOMP_ENABLE.load(Ordering::Relaxed) == 0 {
                return Err(Errno::EOPNOTSUPP);
            }
            (IPPROTO_IPCOMP, XF_IPCOMP)
        }
        // TCP_SIGNATURE
        SADB_X_SATYPE_TCPSIGNATURE => (crate::netinet::in_::IPPROTO_TCP, XF_TCPSIGNATURE),
        _ => return Err(Errno::EOPNOTSUPP), // Nothing else supported
    };

    if let Some(alg) = alg {
        *alg = xf;
    }

    Ok(sproto as u8)
}

/// Whether all or none of the flow extensions are present ("either all or none of the flow
/// must be included").
fn flow_all_or_none(headers: &SadbHeaders) -> bool {
    let f = [
        SADB_X_EXT_SRC_FLOW,
        SADB_X_EXT_PROTOCOL,
        SADB_X_EXT_FLOW_TYPE,
        SADB_X_EXT_DST_FLOW,
        SADB_X_EXT_SRC_MASK,
        SADB_X_EXT_DST_MASK,
    ];
    let any = f.iter().any(|&i| !headers[usize::from(i)].is_null());
    let all = f.iter().all(|&i| !headers[usize::from(i)].is_null());
    !any || all
}

/// The import part of `SADB_ADD` and `SADB_UPDATE` of a reserved SA: a new TDB set up from the
/// message.
///
/// # Safety
///
/// `headers` is a parsed message (`pfkeyv2_parsemessage`).
unsafe fn pfkeyv2_newsa(
    headers: &mut SadbHeaders,
    smsg: &SadbMsg,
    rdomain: u32,
    swapped: bool,
) -> Result<&'static Tdb, Errno> {
    // Create new TDB
    let newsa = tdb_alloc(rdomain);
    newsa.tdb_satype.set(smsg.sadb_msg_satype);

    let mut alg = 0u16;
    match pfkeyv2_get_proto_alg(newsa.tdb_satype.get(), Some(&mut alg)) {
        Ok(sproto) => newsa.tdb_sproto.set(sproto),
        Err(e) => {
            tdb_unref(Some(newsa));
            return Err(e);
        }
    }

    // Initialize SA
    let mut ii = IpsecInit::default();
    // SAFETY: the caller's contract: the headers are whole, checked extensions.
    unsafe {
        import_sa(
            newsa,
            sadb_ext::<SadbSa>(headers, SADB_EXT_SA),
            Some(&mut ii),
        );
        let mut su = newsa.tdb_src.get();
        import_address(&mut su, headers[usize::from(SADB_EXT_ADDRESS_SRC)]);
        newsa.tdb_src.set(su);
        let mut su = newsa.tdb_dst.get();
        import_address(&mut su, headers[usize::from(SADB_EXT_ADDRESS_DST)]);
        newsa.tdb_dst.set(su);

        import_lifetime(
            newsa,
            sadb_ext::<SadbLifetime>(headers, SADB_EXT_LIFETIME_CURRENT),
            PFKEYV2_LIFETIME_CURRENT,
        );
        import_lifetime(
            newsa,
            sadb_ext::<SadbLifetime>(headers, SADB_EXT_LIFETIME_SOFT),
            PFKEYV2_LIFETIME_SOFT,
        );
        import_lifetime(
            newsa,
            sadb_ext::<SadbLifetime>(headers, SADB_EXT_LIFETIME_HARD),
            PFKEYV2_LIFETIME_HARD,
        );

        import_key(
            &mut ii,
            headers[usize::from(SADB_EXT_KEY_AUTH)],
            PFKEYV2_AUTHENTICATION_KEY,
        );
        import_key(
            &mut ii,
            headers[usize::from(SADB_EXT_KEY_ENCRYPT)],
            PFKEYV2_ENCRYPTION_KEY,
        );

        if swapped {
            newsa.tdb_ids_swapped.set(1); // only on TDB_UPDATE
        }
        newsa.tdb_ids.set(import_identities(
            newsa.tdb_ids_swapped.get() != 0,
            headers[usize::from(SADB_EXT_IDENTITY_SRC)],
            headers[usize::from(SADB_EXT_IDENTITY_DST)],
        ));

        let mut filter = newsa.tdb_filter.get();
        let mut filtermask = newsa.tdb_filtermask.get();
        let r = import_flow(
            &mut filter,
            &mut filtermask,
            headers[usize::from(SADB_X_EXT_SRC_FLOW)],
            headers[usize::from(SADB_X_EXT_SRC_MASK)],
            headers[usize::from(SADB_X_EXT_DST_FLOW)],
            headers[usize::from(SADB_X_EXT_DST_MASK)],
            sadb_ext::<SadbProtocol>(headers, SADB_X_EXT_PROTOCOL),
            sadb_ext::<SadbProtocol>(headers, SADB_X_EXT_FLOW_TYPE),
        );
        newsa.tdb_filter.set(filter);
        newsa.tdb_filtermask.set(filtermask);
        if let Err(e) = r {
            tdb_unref(Some(newsa));
            return Err(e);
        }
        import_udpencap(
            newsa,
            sadb_ext::<SadbXUdpencap>(headers, SADB_X_EXT_UDPENCAP),
        );
        import_rdomain(newsa, sadb_ext::<SadbXRdomain>(headers, SADB_X_EXT_RDOMAIN));
        import_tag(newsa, headers[usize::from(SADB_X_EXT_TAG)]);
        import_tap(newsa, sadb_ext::<SadbXTap>(headers, SADB_X_EXT_TAP));
        import_iface(newsa, sadb_ext::<SadbXIface>(headers, SADB_X_EXT_IFACE));
    }

    // Exclude sensitive data from reply message.
    headers[usize::from(SADB_EXT_KEY_AUTH)] = ptr::null_mut();
    headers[usize::from(SADB_EXT_KEY_ENCRYPT)] = ptr::null_mut();
    headers[usize::from(SADB_X_EXT_LOCAL_AUTH)] = ptr::null_mut();
    headers[usize::from(SADB_X_EXT_REMOTE_AUTH)] = ptr::null_mut();

    newsa.tdb_seq.set(smsg.sadb_msg_seq);

    if tdb_init(newsa, alg, &mut ii).is_err() {
        tdb_unref(Some(newsa));
        return Err(Errno::EINVAL);
    }

    Ok(newsa)
}

/// The buffers `pfkeyv2_dosend` keeps until the reply is sent (`freeme`, `freeme2`,
/// `freeme3`).
#[derive(Default)]
struct Freeme {
    /// `freeme`: wiped before it is freed.
    freeme: Option<Vec<u8>>,
    /// `freeme2`.
    freeme2: Option<Vec<u8>>,
    /// `freeme3`.
    freeme3: Option<Vec<u8>>,
}

/// A `struct sadb_supported` and the algorithm table after it (`SADB_REGISTER`).
fn supported(algs: &[SadbAlg]) -> Result<Vec<u8>, Errno> {
    let sz = size_of::<SadbSupported>() + size_of_val(algs);
    let mut v = pfkey_alloc(sz)?;
    let ssup = SadbSupported {
        sadb_supported_len: (sz / size_of::<u64>()) as u16,
        ..SadbSupported::default()
    };
    // SAFETY: the buffer holds the header and the table.
    unsafe {
        sadb_put(v.as_mut_ptr(), ssup);
        for (i, a) in algs.iter().enumerate() {
            sadb_put(
                v.as_mut_ptr()
                    .add(size_of::<SadbSupported>() + i * size_of::<SadbAlg>()),
                *a,
            );
        }
    }
    Ok(v)
}

/// `pfkeyv2_dosend`: handle all messages from userland to kernel. `message` is the copy of
/// the user's message; it is wiped and freed here.
pub fn pfkeyv2_dosend(so: &'static Socket, mut message: Vec<u8>) -> Result<(), Errno> {
    let len = message.len();
    let mut mode = PFKEYV2_SENDMESSAGE_BROADCAST;
    let mut headers = sadb_headers_new();
    let mut fm = Freeme::default();
    let mut sa2: Option<&'static Tdb> = None;
    let mut smsg_p: *mut u8 = ptr::null_mut();

    mtx_enter(&PFKEYV2_MTX);
    let promisc = NPROMISC.load(Ordering::Relaxed);
    mtx_leave(&PFKEYV2_MTX);

    // `ret:` decides between `realret` (no reply) and the reply.
    let (rval, reply) = 'ret: {
        // Verify that we received this over a legitimate pfkeyv2 socket
        let Some(kp) = sotokeycb(so) else {
            break 'ret (Err(Errno::EINVAL), None);
        };

        let mut rdomain = kp.kcb_rdomain;

        // Validate message format
        if let Err(e) = pfkeyv2_parsemessage(&mut message, &mut headers) {
            break 'ret (Err(e), Some(kp));
        }
        smsg_p = headers[0];

        // If we have any promiscuous listeners, send them a copy of the message
        if promisc != 0 {
            let freeme_sz = size_of::<SadbMsg>() + len;
            let mut freeme = match pfkey_alloc(freeme_sz) {
                Ok(v) => v,
                Err(e) => break 'ret (Err(e), Some(kp)),
            };

            // Initialize encapsulating header
            let pid = curproc_or_panic("pfkeyv2_dosend").process().ps_pid;
            promisc_header(&mut freeme, len, pid as u32);

            freeme[size_of::<SadbMsg>()..].copy_from_slice(&message);

            // Convert to mbuf chain
            let packet = match pfdatatopacket(&freeme) {
                Ok(p) => p,
                Err(e) => {
                    pfkey_free(freeme);
                    break 'ret (Err(e), Some(kp));
                }
            };

            // Send to all promiscuous listeners
            rw_enter_read(&PKPTABLE.pkp_lk);
            for bkp in PKPTABLE.pkp_list.iter() {
                if bkp.kcb_rdomain != kp.kcb_rdomain {
                    continue;
                }

                if bkp.kcb_flags.load(Ordering::Relaxed) & PFKEYV2_SOCKETFLAGS_PROMISC != 0 {
                    let _ = pfkey_sendup(bkp, packet, true);
                }
            }
            rw_exit_read(&PKPTABLE.pkp_lk);

            m_freem(packet);

            // Paranoid
            pfkey_free(freeme);
        }

        // use specified rdomain
        // SAFETY: the headers are whole, checked extensions.
        let srdomain = unsafe { sadb_ext::<SadbXRdomain>(&headers, SADB_X_EXT_RDOMAIN) };
        if let Some(sr) = srdomain {
            if !rtable_exists(u32::from(sr.sadb_x_rdomain_dom1))
                || !rtable_exists(u32::from(sr.sadb_x_rdomain_dom2))
            {
                break 'ret (Err(Errno::EINVAL), Some(kp));
            }
            rdomain = u32::from(sr.sadb_x_rdomain_dom1);
        }

        // SAFETY: `headers[0]` is the message header.
        let mut smsg: SadbMsg = unsafe { sadb_get(smsg_p) };
        // SAFETY: (for the whole match) the headers are whole extensions of the parsed
        // message, of the types `pfkeyv2_parsemessage` checked; the buffers the reply points
        // into are kept in `fm` until it is sent.
        let r: Result<(), Errno> = unsafe {
            match smsg.sadb_msg_type {
                SADB_GETSPI => 'c: {
                    // Reserve an SPI
                    let sa1 = Tdb::new();

                    sa1.tdb_satype.set(smsg.sadb_msg_satype);
                    match pfkeyv2_get_proto_alg(sa1.tdb_satype.get(), None) {
                        Ok(p) => sa1.tdb_sproto.set(p),
                        Err(e) => break 'c Err(e),
                    }

                    let mut su = SockaddrUnion::new();
                    import_address(&mut su, headers[usize::from(SADB_EXT_ADDRESS_SRC)]);
                    sa1.tdb_src.set(su);
                    let mut su = SockaddrUnion::new();
                    import_address(&mut su, headers[usize::from(SADB_EXT_ADDRESS_DST)]);
                    sa1.tdb_dst.set(su);

                    // Find an unused SA identifier
                    let Some(sprng) = sadb_ext::<SadbSpirange>(&headers, SADB_EXT_SPIRANGE) else {
                        break 'c Err(Errno::EINVAL);
                    };
                    net_lock();
                    match reserve_spi(
                        rdomain,
                        sprng.sadb_spirange_min,
                        sprng.sadb_spirange_max,
                        &sa1.tdb_src.get(),
                        &sa1.tdb_dst.get(),
                        sa1.tdb_sproto.get(),
                    ) {
                        Ok(spi) => sa1.tdb_spi.set(spi),
                        Err(e) => {
                            net_unlock();
                            break 'c Err(e);
                        }
                    }

                    // Send a message back telling what the SA (the SPI really) is
                    let mut freeme = match pfkey_alloc(size_of::<SadbSa>()) {
                        Ok(v) => v,
                        Err(e) => {
                            net_unlock();
                            break 'c Err(e);
                        }
                    };

                    headers[usize::from(SADB_EXT_SPIRANGE)] = ptr::null_mut();
                    headers[usize::from(SADB_EXT_SA)] = freeme.as_mut_ptr();
                    let mut bckptr = freeme.as_mut_ptr();

                    // We really only care about the SPI, but we'll export the SA
                    export_sa(&mut bckptr, &sa1);
                    fm.freeme = Some(freeme);
                    net_unlock();
                    Ok(())
                }

                SADB_UPDATE => 'c: {
                    let Some(ssa) = sadb_ext::<SadbSa>(&headers, SADB_EXT_SA) else {
                        break 'c Err(Errno::EINVAL);
                    };
                    let sunionp = sadb_address_sunion(headers[usize::from(SADB_EXT_ADDRESS_DST)]);

                    // Either all or none of the flow must be included
                    if !flow_all_or_none(&headers) {
                        break 'c Err(Errno::EINVAL);
                    }
                    // UDP encap has to be enabled and is only supported for ESP
                    if !headers[usize::from(SADB_X_EXT_UDPENCAP)].is_null()
                        && (UDPENCAP_ENABLE.load(Ordering::Relaxed) == 0
                            || smsg.sadb_msg_satype != SADB_SATYPE_ESP)
                    {
                        break 'c Err(Errno::EINVAL);
                    }

                    // Find TDB
                    net_lock();
                    sa2 = gettdb(
                        rdomain,
                        ssa.sadb_sa_spi,
                        &sunionp,
                        SADB_X_GETSPROTO(smsg.sadb_msg_satype),
                    );

                    // If there's no such SA, we're done
                    let Some(s2) = sa2 else {
                        net_unlock();
                        break 'c Err(Errno::ESRCH);
                    };

                    // If this is a reserved SA
                    if s2.has_flags(TDBF_INVALID) {
                        let newsa = match pfkeyv2_newsa(&mut headers, &smsg, rdomain, true) {
                            Ok(t) => t,
                            Err(e) => {
                                net_unlock();
                                break 'c Err(e);
                            }
                        };

                        newsa.tdb_cur_allocations.set(s2.tdb_cur_allocations.get());

                        // Delete old version of the SA, insert new one
                        tdb_delete(s2);

                        tdb_addtimeouts(newsa);

                        puttdb(newsa);
                    } else {
                        // The SA is already initialized, so we're only allowed to change
                        // lifetimes and some other information; we're not allowed to change
                        // keys, addresses or identities.
                        if !headers[usize::from(SADB_EXT_KEY_AUTH)].is_null()
                            || !headers[usize::from(SADB_EXT_KEY_ENCRYPT)].is_null()
                            || !headers[usize::from(SADB_EXT_IDENTITY_SRC)].is_null()
                            || !headers[usize::from(SADB_EXT_IDENTITY_DST)].is_null()
                            || !headers[usize::from(SADB_EXT_SENSITIVITY)].is_null()
                        {
                            net_unlock();
                            break 'c Err(Errno::EINVAL);
                        }

                        import_sa(s2, sadb_ext::<SadbSa>(&headers, SADB_EXT_SA), None);
                        import_lifetime(
                            s2,
                            sadb_ext::<SadbLifetime>(&headers, SADB_EXT_LIFETIME_CURRENT),
                            PFKEYV2_LIFETIME_CURRENT,
                        );
                        import_lifetime(
                            s2,
                            sadb_ext::<SadbLifetime>(&headers, SADB_EXT_LIFETIME_SOFT),
                            PFKEYV2_LIFETIME_SOFT,
                        );
                        import_lifetime(
                            s2,
                            sadb_ext::<SadbLifetime>(&headers, SADB_EXT_LIFETIME_HARD),
                            PFKEYV2_LIFETIME_HARD,
                        );
                        import_udpencap(
                            s2,
                            sadb_ext::<SadbXUdpencap>(&headers, SADB_X_EXT_UDPENCAP),
                        );
                        import_tag(s2, headers[usize::from(SADB_X_EXT_TAG)]);
                        import_tap(s2, sadb_ext::<SadbXTap>(&headers, SADB_X_EXT_TAP));
                        import_iface(s2, sadb_ext::<SadbXIface>(&headers, SADB_X_EXT_IFACE));

                        tdb_addtimeouts(s2);

                        if !headers[usize::from(SADB_EXT_ADDRESS_SRC)].is_null()
                            || !headers[usize::from(SADB_EXT_ADDRESS_PROXY)].is_null()
                        {
                            mtx_enter(&TDB_SADB_MTX);
                            tdb_unlink_locked(s2);
                            let mut su = s2.tdb_src.get();
                            import_address(&mut su, headers[usize::from(SADB_EXT_ADDRESS_SRC)]);
                            s2.tdb_src.set(su);
                            let mut su = s2.tdb_dst.get();
                            import_address(&mut su, headers[usize::from(SADB_EXT_ADDRESS_PROXY)]);
                            s2.tdb_dst.set(su);
                            puttdb_locked(s2);
                            mtx_leave(&TDB_SADB_MTX);
                        }
                    }
                    net_unlock();
                    Ok(())
                }

                SADB_ADD => 'c: {
                    let Some(ssa) = sadb_ext::<SadbSa>(&headers, SADB_EXT_SA) else {
                        break 'c Err(Errno::EINVAL);
                    };
                    let sunionp = sadb_address_sunion(headers[usize::from(SADB_EXT_ADDRESS_DST)]);

                    // Either all or none of the flow must be included
                    if !flow_all_or_none(&headers) {
                        break 'c Err(Errno::EINVAL);
                    }
                    // UDP encap has to be enabled and is only supported for ESP
                    if !headers[usize::from(SADB_X_EXT_UDPENCAP)].is_null()
                        && (UDPENCAP_ENABLE.load(Ordering::Relaxed) == 0
                            || smsg.sadb_msg_satype != SADB_SATYPE_ESP)
                    {
                        break 'c Err(Errno::EINVAL);
                    }

                    net_lock();
                    sa2 = gettdb(
                        rdomain,
                        ssa.sadb_sa_spi,
                        &sunionp,
                        SADB_X_GETSPROTO(smsg.sadb_msg_satype),
                    );

                    // We can't add an existing SA!
                    if sa2.is_some() {
                        net_unlock();
                        break 'c Err(Errno::EEXIST);
                    }

                    // We can only add "mature" SAs
                    if ssa.sadb_sa_state != SADB_SASTATE_MATURE {
                        net_unlock();
                        break 'c Err(Errno::EINVAL);
                    }

                    let newsa = match pfkeyv2_newsa(&mut headers, &smsg, rdomain, false) {
                        Ok(t) => t,
                        Err(e) => {
                            net_unlock();
                            break 'c Err(e);
                        }
                    };

                    tdb_addtimeouts(newsa);

                    // Add TDB in table
                    puttdb(newsa);
                    net_unlock();
                    Ok(())
                }

                SADB_DELETE => 'c: {
                    let Some(ssa) = sadb_ext::<SadbSa>(&headers, SADB_EXT_SA) else {
                        break 'c Err(Errno::EINVAL);
                    };
                    let sunionp = sadb_address_sunion(headers[usize::from(SADB_EXT_ADDRESS_DST)]);

                    net_lock();
                    sa2 = gettdb(
                        rdomain,
                        ssa.sadb_sa_spi,
                        &sunionp,
                        SADB_X_GETSPROTO(smsg.sadb_msg_satype),
                    );
                    let Some(s2) = sa2 else {
                        net_unlock();
                        break 'c Err(Errno::ESRCH);
                    };

                    tdb_delete(s2);
                    net_unlock();
                    Ok(())
                }

                SADB_X_ASKPOLICY => 'c: {
                    // Get the relevant policy
                    let Some(pol) = sadb_ext::<SadbXPolicy>(&headers, SADB_X_EXT_POLICY) else {
                        break 'c Err(Errno::EINVAL);
                    };
                    net_lock();
                    let Some(ipa) = ipsec_get_acquire(pol.sadb_x_policy_seq) else {
                        net_unlock();
                        break 'c Err(Errno::ESRCH);
                    };

                    let r = pfkeyv2_policy(ipa, &mut headers);
                    net_unlock();
                    ipsec_unref_acquire(ipa);
                    match r {
                        Ok(v) => {
                            fm.freeme = Some(v);
                            Ok(())
                        }
                        Err(e) => {
                            mode = PFKEYV2_SENDMESSAGE_UNICAST;
                            Err(e)
                        }
                    }
                }

                SADB_GET => 'c: {
                    let Some(ssa) = sadb_ext::<SadbSa>(&headers, SADB_EXT_SA) else {
                        break 'c Err(Errno::EINVAL);
                    };
                    let sunionp = sadb_address_sunion(headers[usize::from(SADB_EXT_ADDRESS_DST)]);

                    net_lock();
                    sa2 = gettdb(
                        rdomain,
                        ssa.sadb_sa_spi,
                        &sunionp,
                        SADB_X_GETSPROTO(smsg.sadb_msg_satype),
                    );
                    let Some(s2) = sa2 else {
                        net_unlock();
                        break 'c Err(Errno::ESRCH);
                    };

                    let mut buffer = Vec::new();
                    let r = pfkeyv2_get(s2, &mut headers, Some(&mut buffer), None, None);
                    net_unlock();
                    fm.freeme = Some(buffer);
                    if r.is_err() {
                        mode = PFKEYV2_SENDMESSAGE_UNICAST;
                    }
                    r
                }

                SADB_REGISTER => 'c: {
                    keylock(kp);
                    if kp.kcb_flags.load(Ordering::Relaxed) & PFKEYV2_SOCKETFLAGS_REGISTERED == 0 {
                        kp.kcb_flags
                            .fetch_or(PFKEYV2_SOCKETFLAGS_REGISTERED, Ordering::Relaxed);
                        mtx_enter(&PFKEYV2_MTX);
                        NREGISTERED.fetch_add(1, Ordering::Relaxed);
                        mtx_leave(&PFKEYV2_MTX);
                    }
                    keyunlock(kp);

                    let mut freeme = match supported(&EALGS) {
                        Ok(v) => v,
                        Err(e) => break 'c Err(e),
                    };
                    headers[usize::from(SADB_EXT_SUPPORTED_ENCRYPT)] = freeme.as_mut_ptr();
                    fm.freeme = Some(freeme);

                    let mut freeme2 = match supported(&AALGS) {
                        Ok(v) => v,
                        Err(e) => break 'c Err(e),
                    };

                    // Keep track what this socket has registered for (the SA type modulo 32,
                    // OPENBSD_BUGS row 618)
                    keylock(kp);
                    kp.kcb_reg.fetch_or(
                        1u32.wrapping_shl(u32::from(smsg.sadb_msg_satype)),
                        Ordering::Relaxed,
                    );
                    keyunlock(kp);

                    headers[usize::from(SADB_EXT_SUPPORTED_AUTH)] = freeme2.as_mut_ptr();
                    fm.freeme2 = Some(freeme2);

                    let mut freeme3 = match supported(&CALGS) {
                        Ok(v) => v,
                        Err(e) => break 'c Err(e),
                    };
                    headers[usize::from(SADB_X_EXT_SUPPORTED_COMP)] = freeme3.as_mut_ptr();
                    fm.freeme3 = Some(freeme3);
                    Ok(())
                }

                // Nothing to handle
                SADB_ACQUIRE | SADB_EXPIRE => Ok(()),

                SADB_FLUSH => {
                    let mut r = Ok(());

                    net_lock();
                    let satype = smsg.sadb_msg_satype;
                    match satype {
                        SADB_SATYPE_UNSPEC
                        | SADB_SATYPE_AH
                        | SADB_SATYPE_ESP
                        | SADB_X_SATYPE_IPIP
                        | SADB_X_SATYPE_IPCOMP
                        | SADB_X_SATYPE_TCPSIGNATURE => {
                            if satype == SADB_SATYPE_UNSPEC {
                                let _ = spd_table_walk(rdomain, pfkeyv2_policy_flush);
                                // FALLTHROUGH
                            }
                            let _ =
                                tdb_walk(rdomain, |tdb, last| pfkeyv2_sa_flush(tdb, satype, last));
                        }
                        _ => r = Err(Errno::EINVAL), // Unknown/unsupported type
                    }
                    net_unlock();
                    r
                }

                SADB_DUMP => {
                    net_lock();
                    let r = tdb_walk(rdomain, |tdb, last| {
                        pfkeyv2_dump_walker(tdb, smsg_p, so, last)
                    });
                    net_unlock();
                    match r {
                        Ok(()) => break 'ret (Ok(()), None),
                        Err(Errno::ENOMEM | Errno::ENOBUFS) => Ok(()),
                        Err(e) => Err(e),
                    }
                }

                SADB_X_GRPSPIS => 'c: {
                    let (Some(ssa), Some(ssa2), Some(sa_proto)) = (
                        sadb_ext::<SadbSa>(&headers, SADB_EXT_SA),
                        sadb_ext::<SadbSa>(&headers, SADB_X_EXT_SA2),
                        sadb_ext::<SadbProtocol>(&headers, SADB_X_EXT_SATYPE2),
                    ) else {
                        break 'c Err(Errno::EINVAL);
                    };
                    let sunionp = sadb_address_sunion(headers[usize::from(SADB_EXT_ADDRESS_DST)]);

                    net_lock();
                    let Some(tdb1) = gettdb(
                        rdomain,
                        ssa.sadb_sa_spi,
                        &sunionp,
                        SADB_X_GETSPROTO(smsg.sadb_msg_satype),
                    ) else {
                        net_unlock();
                        break 'c Err(Errno::ESRCH);
                    };

                    let sunionp2 = sadb_address_sunion(headers[usize::from(SADB_X_EXT_DST2)]);

                    // optionally fetch tdb2 from rdomain2
                    let Some(tdb2) = gettdb(
                        srdomain.map_or(rdomain, |s| u32::from(s.sadb_x_rdomain_dom2)),
                        ssa2.sadb_sa_spi,
                        &sunionp2,
                        SADB_X_GETSPROTO(sa_proto.sadb_protocol_proto),
                    ) else {
                        tdb_unref(Some(tdb1));
                        net_unlock();
                        break 'c Err(Errno::ESRCH);
                    };

                    // Detect cycles
                    let mut tdb3 = Some(tdb2);
                    while let Some(t3) = tdb3 {
                        if ptr::eq(t3, tdb1) {
                            tdb_unref(Some(tdb1));
                            tdb_unref(Some(tdb2));
                            net_unlock();
                            break 'c Err(Errno::ESRCH);
                        }
                        tdb3 = t3.tdb_onext.get();
                    }

                    // Maintenance
                    if let Some(on) = tdb1.tdb_onext.get()
                        && on.tdb_inext.get().is_some_and(|i| ptr::eq(i, tdb1))
                    {
                        tdb_unref(on.tdb_inext.get());
                        on.tdb_inext.set(None);
                    }

                    if let Some(inx) = tdb2.tdb_inext.get()
                        && inx.tdb_onext.get().is_some_and(|o| ptr::eq(o, tdb2))
                    {
                        tdb_unref(inx.tdb_onext.get());
                        inx.tdb_onext.set(None);
                    }

                    // Link them
                    tdb1.tdb_onext.set(Some(tdb2));
                    tdb2.tdb_inext.set(Some(tdb1));
                    net_unlock();
                    Ok(())
                }

                SADB_X_DELFLOW | SADB_X_ADDFLOW => {
                    let delflag = smsg.sadb_msg_type == SADB_X_DELFLOW;
                    pfkeyv2_flow(&mut headers, &mut smsg, smsg_p, rdomain, delflag)
                }

                SADB_X_PROMISC => 'c: {
                    if len >= 2 * size_of::<SadbMsg>() {
                        let packet = match pfdatatopacket(&message) {
                            Ok(p) => p,
                            Err(e) => break 'c Err(e),
                        };

                        rw_enter_read(&PKPTABLE.pkp_lk);
                        for bkp in PKPTABLE.pkp_list.iter() {
                            if ptr::eq(bkp, kp) || bkp.kcb_rdomain != kp.kcb_rdomain {
                                continue;
                            }

                            if smsg.sadb_msg_seq == 0 || smsg.sadb_msg_seq == kp.kcb_pid as u32 {
                                let _ = pfkey_sendup(bkp, packet, true);
                            }
                        }
                        rw_exit_read(&PKPTABLE.pkp_lk);

                        m_freem(packet);
                    } else {
                        if len != size_of::<SadbMsg>() {
                            break 'c Err(Errno::EINVAL);
                        }

                        keylock(kp);
                        let i =
                            kp.kcb_flags.load(Ordering::Relaxed) & PFKEYV2_SOCKETFLAGS_PROMISC != 0;
                        let j = smsg.sadb_msg_satype != 0;

                        if i != j {
                            if j {
                                kp.kcb_flags
                                    .fetch_or(PFKEYV2_SOCKETFLAGS_PROMISC, Ordering::Relaxed);
                                mtx_enter(&PFKEYV2_MTX);
                                NPROMISC.fetch_add(1, Ordering::Relaxed);
                                mtx_leave(&PFKEYV2_MTX);
                            } else {
                                kp.kcb_flags
                                    .fetch_and(!PFKEYV2_SOCKETFLAGS_PROMISC, Ordering::Relaxed);
                                mtx_enter(&PFKEYV2_MTX);
                                NPROMISC.fetch_sub(1, Ordering::Relaxed);
                                mtx_leave(&PFKEYV2_MTX);
                            }
                        }
                        keyunlock(kp);
                    }
                    Ok(())
                }

                _ => Err(Errno::EINVAL),
            }
        };
        let _ = &mut smsg;
        (r, Some(kp))
    };

    // ret:
    let rval = 'realret: {
        let Some(kp) = reply else {
            break 'realret rval;
        };
        if smsg_p.is_null() {
            break 'realret rval;
        }
        // SAFETY: `smsg_p` is the parsed message's header.
        let mut smsg: SadbMsg = unsafe { sadb_get(smsg_p) };
        match rval {
            Err(Errno::EINVAL | Errno::ENOMEM | Errno::ENOBUFS) => break 'realret rval,
            Err(e) => {
                for h in &mut headers[1..] {
                    *h = ptr::null_mut();
                }

                smsg.sadb_msg_errno = (e as i32).unsigned_abs() as u8;
                // SAFETY: as above.
                unsafe { sadb_put(smsg_p, smsg) };
            }
            Ok(()) => {
                let mut seen: u64 = 0;

                for (i, h) in headers.iter().enumerate().skip(1) {
                    if !h.is_null() {
                        seen |= 1u64 << i;
                    }
                }

                let t = usize::from(smsg.sadb_msg_type);
                if seen & SADB_EXTS_ALLOWED_OUT[t] != seen {
                    break 'realret Err(Errno::EPERM);
                }

                if seen & SADB_EXTS_REQUIRED_OUT[t] != SADB_EXTS_REQUIRED_OUT[t] {
                    break 'realret Err(Errno::EPERM);
                }
            }
        }

        // SAFETY: the headers point into the message and the kept buffers.
        unsafe { pfkeyv2_sendmessage(&headers, mode, Some(so), 0, 0, kp.kcb_rdomain) }
    };

    // realret:
    if let Some(v) = fm.freeme.take() {
        pfkey_free(v);
    }
    drop(fm.freeme2.take());
    drop(fm.freeme3.take());

    pfkey_free(message);

    net_lock();
    tdb_unref(sa2);
    net_unlock();

    rval
}

/// The `SADB_X_ADDFLOW`/`SADB_X_DELFLOW` case of `pfkeyv2_dosend`: adds, updates or deletes
/// an SPD entry.
///
/// # Safety
///
/// `headers` is a parsed message whose header is at `smsg_p`.
unsafe fn pfkeyv2_flow(
    headers: &mut SadbHeaders,
    smsg: &mut SadbMsg,
    smsg_p: *mut u8,
    rdomain: u32,
    delflag: bool,
) -> Result<(), Errno> {
    let mut encapdst = SockaddrEncap::new();
    let mut encapnetmask = SockaddrEncap::new();
    let mut exists = false;

    net_lock();
    let Some(rnh) = spd_table_add(rdomain) else {
        net_unlock();
        return Err(Errno::ENOMEM);
    };

    // SAFETY: (for the function) the caller's contract.
    let Some(sab) = (unsafe { sadb_ext::<SadbProtocol>(headers, SADB_X_EXT_FLOW_TYPE) }) else {
        net_unlock();
        return Err(Errno::EINVAL);
    };

    if sab.sadb_protocol_direction != IPSP_DIRECTION_IN
        && sab.sadb_protocol_direction != IPSP_DIRECTION_OUT
    {
        net_unlock();
        return Err(Errno::EINVAL);
    }

    // If the security protocol wasn't specified, pretend it was ESP
    if smsg.sadb_msg_satype == 0 {
        smsg.sadb_msg_satype = SADB_SATYPE_ESP;
        // SAFETY: the message header.
        unsafe { sadb_put(smsg_p, *smsg) };
    }

    let dstp = headers[usize::from(SADB_EXT_ADDRESS_DST)];
    // SAFETY: a whole address extension.
    let sunionp = (!dstp.is_null()).then(|| unsafe { sadb_address_sunion(dstp) });

    let srcp = headers[usize::from(SADB_EXT_ADDRESS_SRC)];
    // SAFETY: a whole address extension.
    let ssrc = (!srcp.is_null()).then(|| unsafe { sadb_address_sunion(srcp) });

    // SAFETY: whole, checked extensions.
    if let Err(e) = unsafe {
        import_flow(
            &mut encapdst,
            &mut encapnetmask,
            headers[usize::from(SADB_X_EXT_SRC_FLOW)],
            headers[usize::from(SADB_X_EXT_SRC_MASK)],
            headers[usize::from(SADB_X_EXT_DST_FLOW)],
            headers[usize::from(SADB_X_EXT_DST_MASK)],
            sadb_ext::<SadbProtocol>(headers, SADB_X_EXT_PROTOCOL),
            sadb_ext::<SadbProtocol>(headers, SADB_X_EXT_FLOW_TYPE),
        )
    } {
        net_unlock();
        return Err(e);
    }

    // Determine whether the exact same SPD entry already exists. The tree `spd_table_add`
    // lent is not used after this lookup.
    let mut ipo_ptr: *mut IpsecPolicy = ptr::null_mut();
    if let Some(&ipo) = rnh.matches(encapdst.as_bytes()) {
        let p = ptr::from_ref(ipo).cast_mut();

        // Verify that the entry is identical
        if ipo.ipo_addr.get() == encapdst && ipo.ipo_mask.get() == encapnetmask {
            exists = true;
            ipo_ptr = p;
        }
    }

    // If the existing policy is static, only delete or update it if the new one is also
    // static.
    if exists {
        // SAFETY: as above.
        let ipo = unsafe { &*ipo_ptr };
        if ipo.ipo_flags.get() & IPSP_POLICY_STATIC != 0
            && sab.sadb_protocol_flags & SADB_X_POLICYFLAGS_POLICY == 0
        {
            net_unlock();
            return Ok(());
        }
    }

    // Delete ?
    if delflag {
        if exists {
            // SAFETY: as above.
            let r = ipsec_delete_policy(unsafe { &*ipo_ptr });
            net_unlock();
            return r;
        }

        // If we were asked to delete something non-existent, error.
        net_unlock();
        return Err(Errno::ESRCH);
    }

    if !exists {
        // Allocate policy entry
        let Some(mem) = pool_get(&IPSEC_POLICY_POOL, PR_NOWAIT | PR_ZERO) else {
            net_unlock();
            return Err(Errno::ENOMEM);
        };
        ipo_ptr = mem.cast::<IpsecPolicy>().as_ptr();
        // SAFETY: a fresh, suitably aligned `ipsec_policy_pool` item, written once before
        // anything else sees it; it stays allocated until `ipsec_delete_policy`.
        unsafe { ipo_ptr.write(IpsecPolicy::new()) };
    }
    // SAFETY: a live policy (new, or found in the tree).
    let ipo: &'static IpsecPolicy = unsafe { &*ipo_ptr };

    let ipo_type = match sab.sadb_protocol_proto {
        SADB_X_FLOW_TYPE_USE => IPSP_IPSEC_USE,
        SADB_X_FLOW_TYPE_ACQUIRE => IPSP_IPSEC_ACQUIRE,
        SADB_X_FLOW_TYPE_REQUIRE => IPSP_IPSEC_REQUIRE,
        SADB_X_FLOW_TYPE_DENY => IPSP_DENY,
        SADB_X_FLOW_TYPE_BYPASS => IPSP_PERMIT,
        SADB_X_FLOW_TYPE_DONTACQ => IPSP_IPSEC_DONTACQ,
        _ => {
            if !exists {
                pool_put(&IPSEC_POLICY_POOL, NonNull::from(ipo).cast());
            } else {
                let _ = ipsec_delete_policy(ipo);
            }

            net_unlock();
            return Err(Errno::EINVAL);
        }
    };
    ipo.ipo_type.set(ipo_type);

    if sab.sadb_protocol_flags & SADB_X_POLICYFLAGS_POLICY != 0 {
        ipo.ipo_flags.set(ipo.ipo_flags.get() | IPSP_POLICY_STATIC);
    }

    ipo.ipo_dst.set(sunionp.unwrap_or_default());
    ipo.ipo_src.set(ssrc.unwrap_or_default());

    ipo.ipo_sproto.set(SADB_X_GETSPROTO(smsg.sadb_msg_satype));

    if let Some(ids) = ipo.ipo_ids.get() {
        ipsp_ids_free(Some(ids));
        ipo.ipo_ids.set(None);
    }

    let sid = headers[usize::from(SADB_EXT_IDENTITY_SRC)];
    let did = headers[usize::from(SADB_EXT_IDENTITY_DST)];
    if !sid.is_null() && !did.is_null() {
        // SAFETY: whole identity extensions.
        ipo.ipo_ids
            .set(unsafe { import_identities(false, sid, did) });
        if ipo.ipo_ids.get().is_none() {
            if exists {
                let _ = ipsec_delete_policy(ipo);
            } else {
                pool_put(&IPSEC_POLICY_POOL, NonNull::from(ipo).cast());
            }
            net_unlock();
            return Err(Errno::ENOBUFS);
        }
    }

    // Flow type
    if !exists {
        // Initialize policy entry
        ipo.ipo_addr.set(encapdst);
        ipo.ipo_mask.set(encapnetmask);

        ipo.ipo_acquires.init();
        ipo.ipo_rdomain.set(rdomain);
        refcnt_init(&ipo.ipo_refcnt);

        // Add SPD entry
        let added = spd_table_mut(rdomain).is_some_and(|rnh| {
            rnh.add(&ipo.ipo_addr_key(), Some(&ipo.ipo_mask_key()), ipo)
                .is_ok()
        });
        if !added {
            // Remove from linked list of policies on TDB
            mtx_enter(&IPO_TDB_MTX);
            if let Some(t) = ipo.ipo_tdb.get() {
                // SAFETY: `ipo_tdb_mtx` is held; the policy is on that TDB's list.
                unsafe { t.tdb_policy_head.remove(ipo) };
                tdb_unref(Some(t));
                ipo.ipo_tdb.set(None);
            }
            mtx_leave(&IPO_TDB_MTX);
            if let Some(ids) = ipo.ipo_ids.get() {
                ipsp_ids_free(Some(ids));
            }
            pool_put(&IPSEC_POLICY_POOL, NonNull::from(ipo).cast());
            net_unlock();
            return Ok(());
        }
        // SAFETY: the exclusive net lock is held; the policy is new, on no list.
        unsafe { IPSEC_POLICY_HEAD.0.insert_head(ipo) };
        IPSEC_IN_USE.fetch_add(1, Ordering::Relaxed);
    } else {
        ipo.ipo_last_searched.set(0);
        ipo.ipo_flags.set(0);
    }
    net_unlock();

    Ok(())
}

/// `pfkeyv2_acquire`: send an ACQUIRE message to key management, to get a new SA. `seq`
/// gets the message's sequence number.
pub fn pfkeyv2_acquire(
    ipo: &IpsecPolicy,
    gw: &SockaddrUnion,
    laddr: Option<&SockaddrUnion>,
    seq: &Cell<u32>,
    _ddst: &SockaddrEncap,
) -> Result<(), Errno> {
    let require_pfs_local = IPSEC_REQUIRE_PFS.load(Ordering::Relaxed);

    let def_enc_local = IPSEC_DEF_ENC.load(Ordering::Relaxed);
    let def_comp_local = IPSEC_DEF_COMP.load(Ordering::Relaxed);
    let def_auth_local = IPSEC_DEF_AUTH.load(Ordering::Relaxed);

    let soft_allocations_local = IPSEC_SOFT_ALLOCATIONS.load(Ordering::Relaxed);
    let exp_allocations_local = IPSEC_EXP_ALLOCATIONS.load(Ordering::Relaxed);

    let soft_bytes_local = IPSEC_SOFT_BYTES.load(Ordering::Relaxed);
    let exp_bytes_local = IPSEC_EXP_BYTES.load(Ordering::Relaxed);

    let soft_timeout_local = IPSEC_SOFT_TIMEOUT.load(Ordering::Relaxed);
    let exp_timeout_local = IPSEC_EXP_TIMEOUT.load(Ordering::Relaxed);

    let soft_first_use_local = IPSEC_SOFT_FIRST_USE.load(Ordering::Relaxed);
    let exp_first_use_local = IPSEC_EXP_FIRST_USE.load(Ordering::Relaxed);

    mtx_enter(&PFKEYV2_MTX);
    seq.set(PFKEYV2_SEQ.fetch_add(1, Ordering::Relaxed));

    let registered = NREGISTERED.load(Ordering::Relaxed);
    mtx_leave(&PFKEYV2_MTX);

    if registered == 0 {
        return Err(Errno::ESRCH);
    }

    // How large a buffer do we need... XXX we only do one proposal for now
    let mut i = size_of::<SadbMsg>()
        + laddr.map_or(0, |_| {
            size_of::<SadbAddress>() + padup(usize::from(ipo.ipo_src.get().sa_len()))
        })
        + size_of::<SadbAddress>()
        + padup(usize::from(gw.sa_len()))
        + size_of::<SadbProp>()
        + size_of::<SadbComb>();

    if let Some(ids) = ipo.ipo_ids.get() {
        i += size_of::<SadbIdent>() + padup(ids.id_local().len as usize);
        i += size_of::<SadbIdent>() + padup(ids.id_remote().len as usize);
    }

    // Allocate
    let mut buffer = pfkey_alloc(i)?;
    let mut headers = sadb_headers_new();

    let base = buffer.as_mut_ptr();
    headers[0] = base;

    let mut smsg = SadbMsg {
        sadb_msg_version: PF_KEY_V2,
        sadb_msg_type: SADB_ACQUIRE,
        sadb_msg_len: (i / size_of::<u64>()) as u16,
        sadb_msg_seq: seq.get(),
        ..SadbMsg::default()
    };

    let sproto = i32::from(ipo.ipo_sproto.get());
    if sproto == IPPROTO_ESP {
        smsg.sadb_msg_satype = SADB_SATYPE_ESP;
    } else if sproto == IPPROTO_AH {
        smsg.sadb_msg_satype = SADB_SATYPE_AH;
    } else if sproto == IPPROTO_IPCOMP {
        smsg.sadb_msg_satype = SADB_X_SATYPE_IPCOMP;
    }

    // SAFETY: the buffer was sized above for every extension written.
    let rval = unsafe {
        sadb_put(base, smsg);
        let mut p = base.add(size_of::<SadbMsg>());

        let mut addr = |p: &mut *mut u8, which: u16, su: &SockaddrUnion| {
            headers[usize::from(which)] = *p;
            let sadd = SadbAddress {
                sadb_address_len: (size_of::<SadbAddress>() + usize::from(su.sa_len()))
                    .div_ceil(size_of::<u64>()) as u16,
                ..SadbAddress::default()
            };
            sadb_put(*p, sadd);
            ptr::copy_nonoverlapping(
                su.as_bytes().as_ptr(),
                p.add(size_of::<SadbAddress>()),
                su.sa_bytes().len(),
            );
            *p = p.add(size_of::<SadbAddress>() + padup(usize::from(su.sa_len())));
        };

        if let Some(laddr) = laddr {
            addr(&mut p, SADB_EXT_ADDRESS_SRC, laddr);
        }

        addr(&mut p, SADB_EXT_ADDRESS_DST, gw);

        if let Some(ids) = ipo.ipo_ids.get() {
            export_identities(&mut p, ids, false, &mut headers);
        }

        headers[usize::from(SADB_EXT_PROPOSAL)] = p;
        let sa_prop = SadbProp {
            sadb_prop_num: 1, // XXX One proposal only
            sadb_prop_len: ((size_of::<SadbProp>() + size_of::<SadbComb>()) / size_of::<u64>())
                as u16,
            ..SadbProp::default()
        };
        sadb_put(p, sa_prop);
        p = p.add(size_of::<SadbProp>());

        // XXX Should actually ask the crypto layer what's supported
        for _ in 0..sa_prop.sadb_prop_num {
            let mut comb = SadbComb::default();
            if require_pfs_local != 0 {
                comb.sadb_comb_flags |= SADB_SAFLAGS_PFS as u16;
            }

            if sproto == IPPROTO_ESP {
                // Set the encryption algorithm
                let (e, min, max) = match def_enc_local {
                    IPSEC_ENC_AES => (SADB_X_EALG_AES, 128, 256),
                    IPSEC_ENC_AESCTR => (SADB_X_EALG_AESCTR, 128 + 32, 256 + 32),
                    IPSEC_ENC_3DES => (SADB_EALG_3DESCBC, 192, 192),
                    IPSEC_ENC_BLOWFISH => (SADB_X_EALG_BLF, 40, (BLF_MAXKEYLEN * 8) as u16),
                    IPSEC_ENC_CAST128 => (SADB_X_EALG_CAST, 40, 128),
                    _ => (0, 0, 0),
                };
                if e != 0 {
                    comb.sadb_comb_encrypt = e;
                    comb.sadb_comb_encrypt_minbits = min;
                    comb.sadb_comb_encrypt_maxbits = max;
                }
            } else if sproto == IPPROTO_IPCOMP {
                // Set the compression algorithm
                if def_comp_local == IPSEC_COMP_DEFLATE {
                    comb.sadb_comb_encrypt = SADB_X_CALG_DEFLATE;
                    comb.sadb_comb_encrypt_minbits = 0;
                    comb.sadb_comb_encrypt_maxbits = 0;
                }
            }

            // Set the authentication algorithm
            let (a, min, max) = match def_auth_local {
                IPSEC_AUTH_HMAC_SHA1 => (SADB_AALG_SHA1HMAC, 160, 160),
                IPSEC_AUTH_HMAC_RIPEMD160 => (SADB_X_AALG_RIPEMD160HMAC, 160, 160),
                IPSEC_AUTH_MD5 => (SADB_AALG_MD5HMAC, 128, 128),
                IPSEC_AUTH_SHA2_256 => (SADB_X_AALG_SHA2_256, 256, 256),
                IPSEC_AUTH_SHA2_384 => (SADB_X_AALG_SHA2_384, 384, 384),
                IPSEC_AUTH_SHA2_512 => (SADB_X_AALG_SHA2_512, 512, 512),
                _ => (0, 0, 0),
            };
            if a != 0 {
                comb.sadb_comb_auth = a;
                comb.sadb_comb_auth_minbits = min;
                comb.sadb_comb_auth_maxbits = max;
            }

            comb.sadb_comb_soft_allocations = soft_allocations_local as u32;
            comb.sadb_comb_hard_allocations = exp_allocations_local as u32;

            comb.sadb_comb_soft_bytes = soft_bytes_local as u64;
            comb.sadb_comb_hard_bytes = exp_bytes_local as u64;

            comb.sadb_comb_soft_addtime = soft_timeout_local as u64;
            comb.sadb_comb_hard_addtime = exp_timeout_local as u64;

            comb.sadb_comb_soft_usetime = soft_first_use_local as u64;
            comb.sadb_comb_hard_usetime = exp_first_use_local as u64;
            sadb_put(p, comb);
            p = p.add(size_of::<SadbComb>());
        }

        // Send the ACQUIRE message to all compliant registered listeners.
        pfkeyv2_sendmessage(
            &headers,
            PFKEYV2_SENDMESSAGE_REGISTERED,
            None,
            smsg.sadb_msg_satype,
            0,
            ipo.ipo_rdomain.get(),
        )
    };

    pfkey_free(buffer);

    rval
}

/// `pfkeyv2_expire`: notify key management that an expiration went off. `type_` specifies
/// the type of expiration (`SADB_EXT_LIFETIME_SOFT` or `_HARD`).
pub fn pfkeyv2_expire(tdb: &Tdb, type_: u16) -> Result<(), Errno> {
    net_assert_locked("pfkeyv2_expire");

    match i32::from(tdb.tdb_sproto.get()) {
        // TCP_SIGNATURE: IPPROTO_TCP
        IPPROTO_AH
        | IPPROTO_ESP
        | IPPROTO_IPIP
        | IPPROTO_IPCOMP
        | crate::netinet::in_::IPPROTO_TCP => {}
        _ => return Err(Errno::EOPNOTSUPP),
    }

    let i = size_of::<SadbMsg>()
        + size_of::<SadbSa>()
        + 2 * size_of::<SadbLifetime>()
        + size_of::<SadbAddress>()
        + padup(usize::from(tdb.tdb_src.get().sa_len()))
        + size_of::<SadbAddress>()
        + padup(usize::from(tdb.tdb_dst.get().sa_len()));

    let mut buffer = pfkey_alloc(i)?;
    let mut headers = sadb_headers_new();

    let base = buffer.as_mut_ptr();
    headers[0] = base;

    mtx_enter(&PFKEYV2_MTX);
    let seq = PFKEYV2_SEQ.fetch_add(1, Ordering::Relaxed);
    mtx_leave(&PFKEYV2_MTX);

    let smsg = SadbMsg {
        sadb_msg_version: PF_KEY_V2,
        sadb_msg_type: SADB_EXPIRE,
        sadb_msg_satype: tdb.tdb_satype.get(),
        sadb_msg_len: (i / size_of::<u64>()) as u16,
        sadb_msg_seq: seq,
        ..SadbMsg::default()
    };

    // SAFETY: the buffer was sized above for every extension written.
    let rval = unsafe {
        sadb_put(base, smsg);
        let mut p = base.add(size_of::<SadbMsg>());

        headers[usize::from(SADB_EXT_SA)] = p;
        export_sa(&mut p, tdb);

        headers[usize::from(SADB_EXT_LIFETIME_CURRENT)] = p;
        export_lifetime(&mut p, tdb, PFKEYV2_LIFETIME_CURRENT);

        headers[usize::from(type_)] = p;
        export_lifetime(
            &mut p,
            tdb,
            if type_ == SADB_EXT_LIFETIME_SOFT {
                PFKEYV2_LIFETIME_SOFT
            } else {
                PFKEYV2_LIFETIME_HARD
            },
        );

        headers[usize::from(SADB_EXT_ADDRESS_SRC)] = p;
        export_address(&mut p, &tdb.tdb_src.get());

        headers[usize::from(SADB_EXT_ADDRESS_DST)] = p;
        export_address(&mut p, &tdb.tdb_dst.get());

        let mut r = pfkeyv2_sendmessage(
            &headers,
            PFKEYV2_SENDMESSAGE_BROADCAST,
            None,
            0,
            0,
            tdb.tdb_rdomain.get(),
        );
        // XXX
        if r.is_ok() && tdb.tdb_rdomain.get() != tdb.tdb_rdomain_post.get() {
            r = pfkeyv2_sendmessage(
                &headers,
                PFKEYV2_SENDMESSAGE_BROADCAST,
                None,
                0,
                0,
                tdb.tdb_rdomain_post.get(),
            );
        }
        r
    };

    pfkey_free(buffer);

    rval
}

/// `struct pfkeyv2_sysctl_walk`.
struct Pfkeyv2SysctlWalk {
    /// `w_where`: the user address written to, 0 to only count.
    w_where: usize,
    /// `w_len`.
    w_len: usize,
    /// `w_op`.
    w_op: i32,
    /// `w_satype`.
    w_satype: u8,
}

/// Copies out a message header of `type_`/`satype` for `len` bytes of extensions, then the
/// extensions (with their types set), as the sysctl walkers do.
///
/// # Safety
///
/// `headers` point into `buffer`, at whole extensions.
unsafe fn sysctl_copyout(
    w: &mut Pfkeyv2SysctlWalk,
    type_: u8,
    satype: u8,
    headers: &SadbHeaders,
    buffer: &[u8],
) -> Result<(), Errno> {
    // prepend header
    let msg = SadbMsg {
        sadb_msg_version: PF_KEY_V2,
        sadb_msg_satype: satype,
        sadb_msg_type: type_,
        sadb_msg_len: ((size_of::<SadbMsg>() + buffer.len()) / size_of::<u64>()) as u16,
        ..SadbMsg::default()
    };
    let mut mb = [0u8; size_of::<SadbMsg>()];
    // SAFETY: `mb` is a message header's size.
    unsafe { sadb_put(mb.as_mut_ptr(), msg) };
    copyout(&mb, w.w_where)?;
    w.w_where += size_of::<SadbMsg>();
    // The policies' walk checks the room for the body alone, so this may wrap, as the C's
    // size_t does (OPENBSD_BUGS row 790).
    w.w_len = w.w_len.wrapping_sub(size_of::<SadbMsg>());
    // set extension type
    for (i, &h) in headers.iter().enumerate().skip(1) {
        if !h.is_null() {
            // SAFETY: the caller's contract.
            unsafe {
                let mut e: SadbExt = sadb_get(h);
                e.sadb_ext_type = i as u16;
                sadb_put(h, e);
            }
        }
    }
    copyout(buffer, w.w_where)?;
    w.w_where += buffer.len();
    w.w_len = w.w_len.wrapping_sub(buffer.len());
    Ok(())
}

/// `pfkeyv2_sysctl_walker`: one SA of `net.key.sadb_dump`.
fn pfkeyv2_sysctl_walker(tdb: &Tdb, w: &mut Pfkeyv2SysctlWalk, _last: bool) -> Result<(), Errno> {
    if w.w_satype != SADB_SATYPE_UNSPEC && w.w_satype != tdb.tdb_satype.get() {
        return Ok(());
    }

    let mut headers = sadb_headers_new();
    if w.w_where != 0 {
        let mut buffer = Vec::new();
        let mut usedlen = 0;
        // SAFETY: the headers point into `buffer`, which lives until the end.
        let r = unsafe {
            pfkeyv2_get(
                tdb,
                &mut headers,
                Some(&mut buffer),
                None,
                Some(&mut usedlen),
            )
        };
        let r = r.and_then(|()| {
            if w.w_len < size_of::<SadbMsg>() + usedlen {
                return Err(Errno::ENOMEM);
            }
            // SAFETY: as above.
            unsafe {
                sysctl_copyout(
                    w,
                    SADB_DUMP,
                    tdb.tdb_satype.get(),
                    &headers,
                    &buffer[..usedlen],
                )
            }
        });
        pfkey_free(buffer);
        r
    } else {
        let mut buflen = 0;
        // SAFETY: no buffer: only the length is computed.
        unsafe { pfkeyv2_get(tdb, &mut headers, None, Some(&mut buflen), None) }?;
        w.w_len += buflen;
        w.w_len += size_of::<SadbMsg>();
        Ok(())
    }
}

/// `pfkeyv2_dump_policy`: a flow as PF_KEY extensions; with `buffer` `None` only the length
/// (`*lenp`).
///
/// # Safety
///
/// As for [`pfkeyv2_get`].
pub unsafe fn pfkeyv2_dump_policy(
    ipo: &IpsecPolicy,
    headers: &mut SadbHeaders,
    buffer: Option<&mut Vec<u8>>,
    lenp: Option<&mut usize>,
) -> Result<(), Errno> {
    // Find how much space we need.
    let mut i = 2 * size_of::<SadbProtocol>();

    // We'll need four of them: src, src mask, dst, dst mask.
    match ipo.ipo_addr.get().sen_type() {
        SENT_IP4 => {
            i += 4 * padup(size_of::<SockaddrIn>());
            i += 4 * size_of::<SadbAddress>();
        }
        #[cfg(feature = "inet6")]
        SENT_IP6 => {
            i += 4 * padup(size_of::<SockaddrIn6>());
            i += 4 * size_of::<SadbAddress>();
        }
        _ => return Err(Errno::EINVAL),
    }

    // Local address, might be zeroed.
    match ipo.ipo_src.get().sa_family() {
        0 => {}
        AF_INET => {
            i += padup(size_of::<SockaddrIn>());
            i += size_of::<SadbAddress>();
        }
        #[cfg(feature = "inet6")]
        AF_INET6 => {
            i += padup(size_of::<SockaddrIn6>());
            i += size_of::<SadbAddress>();
        }
        _ => return Err(Errno::EINVAL),
    }

    // Remote address, might be zeroed. XXX ???
    match ipo.ipo_dst.get().sa_family() {
        0 => {}
        AF_INET => {
            i += padup(size_of::<SockaddrIn>());
            i += size_of::<SadbAddress>();
        }
        #[cfg(feature = "inet6")]
        AF_INET6 => {
            i += padup(size_of::<SockaddrIn6>());
            i += size_of::<SadbAddress>();
        }
        _ => return Err(Errno::EINVAL),
    }

    if let Some(ids) = ipo.ipo_ids.get() {
        i += size_of::<SadbIdent>() + padup(ids.id_local().len as usize);
        i += size_of::<SadbIdent>() + padup(ids.id_remote().len as usize);
    }

    if let Some(lenp) = lenp {
        *lenp = i;
    }

    let Some(buffer) = buffer else {
        return Ok(());
    };

    *buffer = pfkey_alloc(i)?;
    let mut p = buffer.as_mut_ptr();

    // SAFETY: the buffer was sized above for every extension written.
    unsafe {
        // Local address.
        if ipo.ipo_src.get().sa_family() != 0 {
            headers[usize::from(SADB_EXT_ADDRESS_SRC)] = p;
            export_address(&mut p, &ipo.ipo_src.get());
        }

        // Remote address.
        if ipo.ipo_dst.get().sa_family() != 0 {
            headers[usize::from(SADB_EXT_ADDRESS_DST)] = p;
            export_address(&mut p, &ipo.ipo_dst.get());
        }

        // Get actual flow.
        export_flow(
            &mut p,
            ipo.ipo_type.get(),
            &ipo.ipo_addr.get(),
            &ipo.ipo_mask.get(),
            headers,
        );

        // Add ids only when we are root.
        let perm = suser(curproc_or_panic("pfkeyv2_dump_policy"));
        if perm.is_ok()
            && let Some(ids) = ipo.ipo_ids.get()
        {
            export_identities(&mut p, ids, false, headers);
        }
    }

    Ok(())
}

/// `pfkeyv2_sysctl_policydumper`: one flow of `net.key.spd_dump`.
fn pfkeyv2_sysctl_policydumper(
    ipo: &IpsecPolicy,
    w: &mut Pfkeyv2SysctlWalk,
    _tableid: u32,
) -> Result<(), Errno> {
    let mut headers = sadb_headers_new();
    if w.w_where != 0 {
        let mut buffer = Vec::new();
        let mut buflen = 0;
        // SAFETY: the headers point into `buffer`, which lives until the end.
        let r =
            unsafe { pfkeyv2_dump_policy(ipo, &mut headers, Some(&mut buffer), Some(&mut buflen)) };
        let r = r.and_then(|()| {
            if w.w_len < buflen {
                return Err(Errno::ENOMEM);
            }
            let sproto = i32::from(ipo.ipo_sproto.get());
            let satype = if sproto == IPPROTO_ESP {
                SADB_SATYPE_ESP
            } else if sproto == IPPROTO_AH {
                SADB_SATYPE_AH
            } else if sproto == IPPROTO_IPCOMP {
                SADB_X_SATYPE_IPCOMP
            } else if sproto == IPPROTO_IPIP {
                SADB_X_SATYPE_IPIP
            } else {
                0
            };
            // SAFETY: as above.
            unsafe { sysctl_copyout(w, SADB_X_SPDDUMP, satype, &headers, &buffer[..buflen]) }
        });
        drop(buffer);
        r
    } else {
        let mut buflen = 0;
        // SAFETY: no buffer: only the length is computed.
        unsafe { pfkeyv2_dump_policy(ipo, &mut headers, None, Some(&mut buflen)) }?;
        w.w_len += buflen;
        w.w_len += size_of::<SadbMsg>();
        Ok(())
    }
}

/// `pfkeyv2_policy_flush`: deletes a flow; `EAGAIN` makes the walk start over (the tree
/// changed).
fn pfkeyv2_policy_flush(ipo: &'static IpsecPolicy, _tableid: u32) -> Result<(), Errno> {
    ipsec_delete_policy(ipo)?;
    Err(Errno::EAGAIN)
}

/// `pfkeyv2_sysctl`: `net.key`: `NET_KEY_SADB_DUMP` (root only) and `NET_KEY_SPD_DUMP`.
pub fn pfkeyv2_sysctl(
    name: &[i32],
    oldp: usize,
    oldlenp: &mut usize,
    newp: usize,
    _newlen: usize,
) -> Result<(), Errno> {
    if newp != 0 {
        return Err(Errno::EPERM);
    }
    let Some(&op) = name.first() else {
        return Err(Errno::EINVAL);
    };
    let mut w = Pfkeyv2SysctlWalk {
        w_op: op,
        w_satype: if name.len() >= 2 {
            name[1] as u8
        } else {
            SADB_SATYPE_UNSPEC
        },
        w_where: oldp,
        w_len: if oldp != 0 { *oldlenp } else { 0 },
    };

    let p = curproc_or_panic("pfkeyv2_sysctl");
    let tableid = if name.len() == 3 {
        let t = name[2] as u32;
        if !rtable_exists(t) {
            return Err(Errno::ENOENT);
        }
        t
    } else {
        p.process().ps_rtableid.load(Ordering::Relaxed)
    };
    let rdomain = rtable_l2(tableid);

    let mut error = Err(Errno::EINVAL);
    match w.w_op {
        NET_KEY_SADB_DUMP => {
            suser(p)?;
            net_lock();
            error = tdb_walk(rdomain, |tdb, last| {
                pfkeyv2_sysctl_walker(tdb, &mut w, last)
            });
            net_unlock();
            *oldlenp = if oldp != 0 { w.w_where - oldp } else { w.w_len };
        }

        NET_KEY_SPD_DUMP => {
            net_lock_shared();
            error = spd_table_walk(rdomain, |ipo, tableid| {
                pfkeyv2_sysctl_policydumper(ipo, &mut w, tableid)
            });
            net_unlock_shared();
            *oldlenp = if oldp != 0 { w.w_where - oldp } else { w.w_len };
        }
        _ => {}
    }

    error
}

/// Forgets every pfkey socket and counter: the host tests start from an empty table.
#[cfg(test)]
pub(crate) fn pfkey_reset() {
    PKPTABLE.pkp_list.init();
    NREGISTERED.store(0, Ordering::Relaxed);
    NPROMISC.store(0, Ordering::Relaxed);
}

// LP64 sizes of the ABI structures.
const _: () = {
    assert!(size_of::<SadbMsg>() == 16);
    assert!(size_of::<SadbExt>() == 4);
    assert!(size_of::<SadbSa>() == 16);
    assert!(size_of::<SadbLifetime>() == 32);
    assert!(size_of::<SadbAddress>() == 8);
    assert!(size_of::<SadbKey>() == 8);
    assert!(size_of::<SadbIdent>() == 16);
    assert!(size_of::<SadbSens>() == 16);
    assert!(size_of::<SadbProp>() == 8);
    assert!(size_of::<SadbComb>() == 72);
    assert!(size_of::<SadbSupported>() == 8);
    assert!(size_of::<SadbAlg>() == 8);
    assert!(size_of::<SadbSpirange>() == 16);
    assert!(size_of::<SadbProtocol>() == 8);
    assert!(size_of::<SadbXPolicy>() == 8);
    assert!(size_of::<SadbXUdpencap>() == 8);
    assert!(size_of::<SadbXTag>() == 8);
    assert!(size_of::<SadbXReplay>() == 16);
    assert!(size_of::<SadbXRdomain>() == 8);
    assert!(size_of::<SadbXTap>() == 8);
    assert!(size_of::<SadbXCounter>() == 72);
    assert!(size_of::<SadbXMtu>() == 8);
    assert!(size_of::<SadbXIface>() == 16);
    assert!(offset_of!(SadbMsg, sadb_msg_seq) == 8);
};
/* </CODE> */

/* <TESTS> */
#[cfg(test)]
mod tests {
    // Host tests for PF_KEY: `pfkeyv2_parsemessage` and the conversions of `SADB_ADD` and
    // `SADB_X_ADDFLOW` messages as `ipsecctl(8)` writes them, and a PF_KEY socket end to end
    // (`SADB_REGISTER`, `SADB_ADD`, `SADB_X_ADDFLOW` and the SPD lookup it enables,
    // `SADB_GET`, the `net.key` dumps, `SADB_DELETE`, `SADB_FLUSH`), over IPv6 too (the address
    // checks of `pfkeyv2_parsemessage`, `import_flow` and `export_flow` with `SENT_IP6`, and
    // an IPv6 SA and flow through a PF_KEY socket and the SPD lookup).
    //
    // The tests run as a thread with root credentials made `curproc` (`socket(PF_KEY)` needs
    // `SS_PRIV`, and the messages carry the process's pid); they clear `curproc` before they
    // return.

    use std::sync::MutexGuard;
    use std::vec;
    use std::vec::Vec;

    use super::*;
    use crate::crypto::crypto::crypto_test_reset;
    use crate::crypto::cryptosoft::swcr_init;
    use crate::kern::kern_prot::crget;
    use crate::kern::proc_glue::procinit;
    use crate::kern::uipc_socket::{soclose, socreate, soinit, soreceive, sosend};
    use crate::machine::Machine;
    use crate::machine::cpu::Cpu;
    use crate::net::pfkeyv2_convert::import_lifetime;
    use crate::netinet::in_::IPPROTO_ESP;
    use crate::netinet::in_::IPSEC_LEVEL_BYPASS;
    use crate::netinet::ip_input::tests::sin;
    use crate::netinet::ip_ipsp::IpsecLevel;
    use crate::netinet::ip_ipsp::{
        IPSP_DIRECTION_OUT, TDBF_ALLOCATIONS, TDBF_BYTES, TDBF_TIMER, TDBF_TUNNELING, XF_ESP,
        gettdb, ipsp_reset, tdb_unref,
    };
    use crate::netinet::ip_spd::{SpdError, ipsp_spd_lookup, spd_reset};
    use crate::sys::endian::htonl;

    use crate::sys::socket::{MSG_DONTWAIT, PF_KEY as PFK};
    use crate::sys::uio::{Iovec, Uio, UioRw, UioSeg};

    type Guards = (
        (MutexGuard<'static, ()>, MutexGuard<'static, ()>),
        MutexGuard<'static, ()>,
    );

    /// The pid the test thread's process has.
    const PID: i32 = 42;

    /// The network setup, the socket layer, empty IPsec tables, the software crypto driver,
    /// `pfkey_init`, and a root thread as `curproc`.
    fn setup() -> Guards {
        let g = crate::netinet::ip_input::tests::setup();
        let s = kernel::testutil::crypto_serial();
        crypto_test_reset();
        hal::sync::klock::kernel_lock();
        swcr_init();
        hal::sync::klock::kernel_unlock();
        kernel::net::if_::ifnet_test_reset();
        procinit();
        soinit();
        crate::kern::uipc_domain::net_tables_for_tests();
        spd_reset();
        ipsp_reset();
        pfkey_reset();
        pfkey_init();

        let p = crate::kern::proc_glue::test_proc(PID, crget());
        Machine::set_curproc(Machine::curcpu(), Some(p));
        (g, s)
    }

    /// Undoes what outlives the reset memory: `curproc`.
    fn teardown() {
        Machine::set_curproc(Machine::curcpu(), None);
    }

    /// The bytes of a `T` (an ABI structure without padding).
    fn bytes_of<T>(v: &T) -> &[u8] {
        // SAFETY: the callers pass `#[repr(C)]` PF_KEY structures and socket addresses, which
        // have no padding.
        unsafe { core::slice::from_raw_parts(ptr::from_ref(v).cast::<u8>(), size_of::<T>()) }
    }

    /// A PF_KEY message under construction: the header, then extensions.
    struct Msg(Vec<u8>);

    impl Msg {
        fn new(type_: u8, satype: u8, seq: u32) -> Self {
            let h = SadbMsg {
                sadb_msg_version: PF_KEY_V2,
                sadb_msg_type: type_,
                sadb_msg_satype: satype,
                sadb_msg_seq: seq,
                sadb_msg_pid: PID as u32,
                ..SadbMsg::default()
            };
            Msg(bytes_of(&h).to_vec())
        }

        /// Appends an extension of `type_`: `hdr` (its first four bytes are the length and type,
        /// set here) and `data`, padded to 8 bytes.
        fn ext<T>(mut self, type_: u16, hdr: T, data: &[u8]) -> Self {
            let start = self.0.len();
            self.0.extend_from_slice(bytes_of(&hdr));
            self.0.extend_from_slice(data);
            self.0.resize(start + padup(self.0.len() - start), 0);
            let words = ((self.0.len() - start) / 8) as u16;
            self.0[start..start + 2].copy_from_slice(&words.to_ne_bytes());
            self.0[start + 2..start + 4].copy_from_slice(&type_.to_ne_bytes());
            self
        }

        fn address(self, type_: u16, a: [u8; 4], port: u16) -> Self {
            let mut s = sin(a);
            s.sin_port = port.to_be();
            self.ext(type_, SadbAddress::default(), bytes_of(&s))
        }

        fn done(mut self) -> Vec<u8> {
            let words = (self.0.len() / 8) as u16;
            self.0[4..6].copy_from_slice(&words.to_ne_bytes());
            self.0
        }
    }

    const SPI: u32 = 0x4242;
    const ENCKEY: [u8; 16] = [7; 16];
    const AUTHKEY: [u8; 32] = [9; 32];
    const LOCAL: [u8; 4] = [192, 168, 77, 1];
    const PEER: [u8; 4] = [192, 168, 77, 2];

    /// `ipsecctl -f` of `esp tunnel from 10.77.1.0/24 to 10.77.2.0/24 peer 192.168.77.2 spi
    /// 0x4242 auth hmac-sha2-256 enc aes`: the `SADB_ADD` of the SA.
    fn sadb_add() -> Vec<u8> {
        let sa = SadbSa {
            sadb_sa_spi: htonl(SPI),
            sadb_sa_replay: 64,
            sadb_sa_state: SADB_SASTATE_MATURE,
            sadb_sa_auth: SADB_X_AALG_SHA2_256,
            sadb_sa_encrypt: SADB_X_EALG_AES,
            sadb_sa_flags: SADB_X_SAFLAGS_TUNNEL,
            ..SadbSa::default()
        };
        Msg::new(SADB_ADD, SADB_SATYPE_ESP, 1)
            .ext(SADB_EXT_SA, sa, &[])
            .address(SADB_EXT_ADDRESS_SRC, LOCAL, 0)
            .address(SADB_EXT_ADDRESS_DST, PEER, 0)
            .ext(
                SADB_EXT_KEY_AUTH,
                SadbKey {
                    sadb_key_bits: 256,
                    ..SadbKey::default()
                },
                &AUTHKEY,
            )
            .ext(
                SADB_EXT_KEY_ENCRYPT,
                SadbKey {
                    sadb_key_bits: 128,
                    ..SadbKey::default()
                },
                &ENCKEY,
            )
            .done()
    }

    /// The `SADB_X_ADDFLOW` of the same rule: 10.77.1.0/24 to 10.77.2.0/24 out, through the
    /// peer.
    fn sadb_x_addflow() -> Vec<u8> {
        Msg::new(SADB_X_ADDFLOW, SADB_SATYPE_ESP, 2)
            .address(SADB_EXT_ADDRESS_DST, PEER, 0)
            .address(SADB_X_EXT_SRC_FLOW, [10, 77, 1, 0], 0)
            .address(SADB_X_EXT_SRC_MASK, [255, 255, 255, 0], 0)
            .address(SADB_X_EXT_DST_FLOW, [10, 77, 2, 0], 0)
            .address(SADB_X_EXT_DST_MASK, [255, 255, 255, 0], 0)
            .ext(SADB_X_EXT_PROTOCOL, SadbProtocol::default(), &[])
            .ext(
                SADB_X_EXT_FLOW_TYPE,
                SadbProtocol {
                    sadb_protocol_proto: SADB_X_FLOW_TYPE_REQUIRE,
                    sadb_protocol_direction: IPSP_DIRECTION_OUT,
                    sadb_protocol_flags: SADB_X_POLICYFLAGS_POLICY,
                    ..SadbProtocol::default()
                },
                &[],
            )
            .done()
    }

    #[test]
    fn sadb_add_parses_and_imports_into_a_tdb() {
        let _g = setup();
        let mut msg = sadb_add();
        let mut headers = sadb_headers_new();
        pfkeyv2_parsemessage(&mut msg, &mut headers).expect("a valid SADB_ADD");

        let base = msg.as_ptr() as usize;
        assert_eq!(headers[0] as usize, base);
        assert_eq!(headers[usize::from(SADB_EXT_SA)] as usize, base + 16);
        assert_eq!(
            headers[usize::from(SADB_EXT_ADDRESS_SRC)] as usize,
            base + 32
        );
        assert_eq!(
            headers[usize::from(SADB_EXT_ADDRESS_DST)] as usize,
            base + 56
        );
        assert_eq!(headers[usize::from(SADB_EXT_KEY_AUTH)] as usize, base + 80);
        assert_eq!(
            headers[usize::from(SADB_EXT_KEY_ENCRYPT)] as usize,
            base + 120
        );
        assert!(headers[usize::from(SADB_EXT_LIFETIME_HARD)].is_null());

        // import_sa, import_address, import_key, as SADB_ADD does.
        let t = Tdb::new();
        let mut ii = IpsecInit::default();
        // SAFETY: the headers are the parsed message's.
        unsafe {
            import_sa(&t, sadb_ext::<SadbSa>(&headers, SADB_EXT_SA), Some(&mut ii));
            let mut su = SockaddrUnion::new();
            import_address(&mut su, headers[usize::from(SADB_EXT_ADDRESS_DST)]);
            t.tdb_dst.set(su);
            import_key(
                &mut ii,
                headers[usize::from(SADB_EXT_KEY_AUTH)],
                PFKEYV2_AUTHENTICATION_KEY,
            );
            import_key(
                &mut ii,
                headers[usize::from(SADB_EXT_KEY_ENCRYPT)],
                PFKEYV2_ENCRYPTION_KEY,
            );
        }
        assert_eq!(t.tdb_spi.get(), htonl(SPI));
        assert_eq!(t.tdb_wnd.get(), 64);
        assert!(t.has_flags(TDBF_TUNNELING));
        assert!(!t.has_flags(TDBF_INVALID), "a mature SA");
        assert_eq!(t.tdb_dst.get().sa_family(), AF_INET);
        assert_eq!(t.tdb_dst.get().sin_addr(), sin(PEER).sin_addr);
        assert_eq!(ii.ii_encalg, SADB_X_EALG_AES);
        assert_eq!(ii.ii_authalg, SADB_X_AALG_SHA2_256);
        assert_eq!((ii.ii_enckeylen, ii.ii_enckey), (16, &ENCKEY[..]));
        assert_eq!((ii.ii_authkeylen, ii.ii_authkey), (32, &AUTHKEY[..]));

        // Lifetimes set their flags; a hard byte limit is a TDBF_BYTES.
        import_lifetime(
            &t,
            Some(SadbLifetime {
                sadb_lifetime_bytes: 1 << 20,
                sadb_lifetime_addtime: 3600,
                ..SadbLifetime::default()
            }),
            PFKEYV2_LIFETIME_HARD,
        );
        assert!(t.has_flags(TDBF_BYTES) && t.has_flags(TDBF_TIMER));
        assert!(!t.has_flags(TDBF_ALLOCATIONS));
        assert_eq!(t.tdb_exp_timeout.get(), 3600);

        // export_sa writes back what import_sa read (and the transform's algorithms once set).
        let mut out = [0u8; 16];
        let mut p = out.as_mut_ptr();
        // SAFETY: room for a `struct sadb_sa`.
        unsafe { export_sa(&mut p, &t) };
        // SAFETY: as above.
        let back: SadbSa = unsafe { sadb_get(out.as_ptr()) };
        assert_eq!(back.sadb_sa_len, 2);
        assert_eq!(back.sadb_sa_spi, htonl(SPI));
        assert_eq!(back.sadb_sa_state, SADB_SASTATE_MATURE);
        assert_eq!(back.sadb_sa_flags, SADB_X_SAFLAGS_TUNNEL);
        teardown();
    }

    #[test]
    fn malformed_messages_are_rejected() {
        let _g = setup();
        let mut headers = sadb_headers_new();
        let reject = |mut m: Vec<u8>, headers: &mut SadbHeaders| {
            assert_eq!(pfkeyv2_parsemessage(&mut m, headers), Err(Errno::EINVAL));
        };

        reject(vec![0; 8], &mut headers);
        let mut m = sadb_add();
        m[12] = 7; // another pid
        reject(m, &mut headers);
        let mut m = sadb_add();
        m[4] += 1; // the length
        reject(m, &mut headers);
        // SADB_ADD without its destination.
        let sa = SadbSa {
            sadb_sa_state: SADB_SASTATE_MATURE,
            ..SadbSa::default()
        };
        reject(
            Msg::new(SADB_ADD, SADB_SATYPE_ESP, 1)
                .ext(SADB_EXT_SA, sa, &[])
                .done(),
            &mut headers,
        );
        // A larval SA cannot be added.
        let larval = SadbSa {
            sadb_sa_state: SADB_SASTATE_LARVAL,
            ..SadbSa::default()
        };
        reject(
            Msg::new(SADB_ADD, SADB_SATYPE_ESP, 1)
                .ext(SADB_EXT_SA, larval, &[])
                .address(SADB_EXT_ADDRESS_DST, PEER, 0)
                .done(),
            &mut headers,
        );
        // A port on an SA address.
        reject(
            Msg::new(SADB_ADD, SADB_SATYPE_ESP, 1)
                .ext(SADB_EXT_SA, sa, &[])
                .address(SADB_EXT_ADDRESS_DST, PEER, 500)
                .done(),
            &mut headers,
        );
        // An extension the message type does not take.
        reject(
            Msg::new(SADB_DELETE, SADB_SATYPE_ESP, 1)
                .ext(SADB_EXT_SA, sa, &[])
                .address(SADB_EXT_ADDRESS_DST, PEER, 0)
                .ext(
                    SADB_EXT_KEY_AUTH,
                    SadbKey {
                        sadb_key_bits: 64,
                        ..SadbKey::default()
                    },
                    &[0; 8],
                )
                .done(),
            &mut headers,
        );
        teardown();
    }

    #[test]
    fn sadb_x_addflow_imports_the_flow_and_its_mask() {
        let _g = setup();
        let mut msg = sadb_x_addflow();
        let mut headers = sadb_headers_new();
        pfkeyv2_parsemessage(&mut msg, &mut headers).expect("a valid SADB_X_ADDFLOW");

        let mut flow = SockaddrEncap::new();
        let mut mask = SockaddrEncap::new();
        // SAFETY: the headers are the parsed message's.
        unsafe {
            import_flow(
                &mut flow,
                &mut mask,
                headers[usize::from(SADB_X_EXT_SRC_FLOW)],
                headers[usize::from(SADB_X_EXT_SRC_MASK)],
                headers[usize::from(SADB_X_EXT_DST_FLOW)],
                headers[usize::from(SADB_X_EXT_DST_MASK)],
                sadb_ext::<SadbProtocol>(&headers, SADB_X_EXT_PROTOCOL),
                sadb_ext::<SadbProtocol>(&headers, SADB_X_EXT_FLOW_TYPE),
            )
        }
        .expect("import_flow");

        assert_eq!(usize::from(flow.sen_len()), size_of::<SockaddrEncap>());
        assert_eq!(flow.sen_family(), PFK);
        assert_eq!(flow.sen_type(), SENT_IP4);
        assert_eq!(flow.sen_direction(), IPSP_DIRECTION_OUT);
        assert_eq!(flow.sen_ip_src(), sin([10, 77, 1, 0]).sin_addr);
        assert_eq!(flow.sen_ip_dst(), sin([10, 77, 2, 0]).sin_addr);
        assert_eq!(flow.sen_proto(), 0);
        assert_eq!(mask.sen_direction(), 0xff);
        assert_eq!(mask.sen_ip_src(), sin([255, 255, 255, 0]).sin_addr);
        assert_eq!(mask.sen_ip_dst(), sin([255, 255, 255, 0]).sin_addr);
        assert_eq!(mask.sen_proto(), 0, "any protocol");

        // export_flow gives the extensions back.
        let mut buf = vec![0u8; 2 * 8 + 4 * 24];
        let mut out = sadb_headers_new();
        let mut p = buf.as_mut_ptr();
        // SAFETY: room for two protocol and four address extensions.
        unsafe { export_flow(&mut p, IPSP_IPSEC_REQUIRE, &flow, &mask, &mut out) };
        assert_eq!(p as usize - buf.as_ptr() as usize, buf.len());
        // SAFETY: the headers point into `buf`.
        let ft: SadbProtocol = unsafe { sadb_get(out[usize::from(SADB_X_EXT_FLOW_TYPE)]) };
        assert_eq!(ft.sadb_protocol_proto, SADB_X_FLOW_TYPE_REQUIRE);
        assert_eq!(ft.sadb_protocol_direction, IPSP_DIRECTION_OUT);
        // SAFETY: as above.
        let dst = unsafe { sadb_address_sunion(out[usize::from(SADB_X_EXT_DST_FLOW)]) };
        assert_eq!(dst.sin_addr(), sin([10, 77, 2, 0]).sin_addr);
        teardown();
    }

    /// `sosend` of `bytes` from kernel space.
    fn send(so: &Socket, bytes: &[u8]) -> Result<(), Errno> {
        let mut iov = [Iovec {
            iov_base: bytes.as_ptr().cast_mut().cast(),
            iov_len: bytes.len(),
        }];
        let mut uio = Uio {
            uio_iov: &mut iov,
            uio_offset: 0,
            uio_resid: bytes.len(),
            uio_segflg: UioSeg::UIO_SYSSPACE,
            uio_rw: UioRw::UIO_WRITE,
            uio_procp: None,
        };
        sosend(so, None, Some(&mut uio), None, None, 0)
    }

    /// One message read without waiting, `EWOULDBLOCK` when there is none.
    fn recv(so: &Socket) -> Result<Vec<u8>, Errno> {
        let mut buf = vec![0u8; 8192];
        let len = buf.len();
        let mut iov = [Iovec {
            iov_base: buf.as_mut_ptr().cast(),
            iov_len: len,
        }];
        let mut uio = Uio {
            uio_iov: &mut iov,
            uio_offset: 0,
            uio_resid: len,
            uio_segflg: UioSeg::UIO_SYSSPACE,
            uio_rw: UioRw::UIO_READ,
            uio_procp: None,
        };
        let mut flags = MSG_DONTWAIT;
        soreceive(so, None, &mut uio, None, None, Some(&mut flags), 0)?;
        let n = len - uio.uio_resid;
        buf.truncate(n);
        Ok(buf)
    }

    /// The header of a message.
    fn header(m: &[u8]) -> SadbMsg {
        assert!(m.len() >= size_of::<SadbMsg>());
        // SAFETY: the message holds a header.
        unsafe { sadb_get(m.as_ptr()) }
    }

    /// The extension types of a reply, in order.
    fn ext_types(m: &[u8]) -> Vec<u16> {
        let mut v = Vec::new();
        let mut off = size_of::<SadbMsg>();
        while off < m.len() {
            // SAFETY: inside the message.
            let e: SadbExt = unsafe { sadb_get(m.as_ptr().add(off)) };
            v.push(e.sadb_ext_type);
            off += usize::from(e.sadb_ext_len) * 8;
        }
        assert_eq!(off, m.len());
        v
    }

    /// An IPv4 UDP packet from `src` to `dst`, as `ip_output` sees it.
    fn udp_packet(src: [u8; 4], dst: [u8; 4]) -> &'static Mbuf {
        let mut p = vec![0u8; 28];
        p[0] = 0x45;
        p[2..4].copy_from_slice(&28u16.to_be_bytes());
        p[9] = 17;
        p[12..16].copy_from_slice(&src);
        p[16..20].copy_from_slice(&dst);
        p[20..22].copy_from_slice(&1234u16.to_be_bytes());
        p[22..24].copy_from_slice(&53u16.to_be_bytes());
        crate::net::if_::tests::test_packet(&p)
    }

    #[test]
    fn a_pfkey_socket_registers_adds_an_sa_and_a_flow() {
        let _g = setup();

        let so =
            socreate(i32::from(PF_KEY), SOCK_RAW, i32::from(PF_KEY_V2)).expect("socket(PF_KEY)");

        // SADB_REGISTER: the reply lists the supported algorithms.
        send(so, &Msg::new(SADB_REGISTER, SADB_SATYPE_ESP, 7).done()).expect("register");
        let r = recv(so).expect("the reply");
        let h = header(&r);
        assert_eq!(h.sadb_msg_type, SADB_REGISTER);
        assert_eq!(h.sadb_msg_errno, 0);
        assert_eq!(h.sadb_msg_seq, 7);
        assert_eq!(h.sadb_msg_pid, PID as u32);
        assert_eq!(usize::from(h.sadb_msg_len) * 8, r.len());
        assert_eq!(
            ext_types(&r),
            [
                SADB_EXT_SUPPORTED_AUTH,
                SADB_EXT_SUPPORTED_ENCRYPT,
                SADB_X_EXT_SUPPORTED_COMP
            ]
        );
        assert_eq!(NREGISTERED.load(Ordering::Relaxed), 1);

        // SADB_ADD: the SA is in the database, set up by the ESP transform.
        send(so, &sadb_add()).expect("add");
        let r = recv(so).expect("the reply");
        assert_eq!(header(&r).sadb_msg_errno, 0);
        let types = ext_types(&r);
        assert!(types.contains(&SADB_EXT_SA) && types.contains(&SADB_EXT_ADDRESS_DST));
        assert!(
            !types.contains(&SADB_EXT_KEY_ENCRYPT),
            "keys are not echoed"
        );
        let peer = SockaddrUnion::from_sin(&sin(PEER));
        let t = gettdb(0, htonl(SPI), &peer, IPPROTO_ESP as u8).expect("the SA");
        assert_eq!(t.tdb_xform.get().map(|x| x.xf_type), Some(XF_ESP));
        assert_eq!(t.tdb_satype.get(), SADB_SATYPE_ESP);
        assert!(t.tdb_encalgxform.get().is_some() && t.tdb_authalgxform.get().is_some());
        assert!(t.has_flags(TDBF_TUNNELING));
        tdb_unref(Some(t));

        // The same SA again: EEXIST in the reply.
        send(so, &sadb_add()).expect("add again");
        let r = recv(so).expect("the reply");
        assert_eq!(header(&r).sadb_msg_errno, Errno::EEXIST as u8);

        // SADB_X_ADDFLOW: the SPD sends 10.77.1.0/24 -> 10.77.2.0/24 through the SA.
        send(so, &sadb_x_addflow()).expect("addflow");
        let r = recv(so).expect("the reply");
        assert_eq!(header(&r).sadb_msg_errno, 0);
        assert_eq!(IPSEC_IN_USE.load(Ordering::Relaxed), 1);
        // The policy has the peer's address alone, nothing of the extension after it in the
        // message (OPENBSD_BUGS row 619).
        let mut peers = Vec::new();
        net_lock();
        let walked = spd_table_walk(0, |ipo, _| {
            peers.push(ipo.ipo_dst.get());
            Ok(())
        });
        net_unlock();
        assert_eq!((walked, peers.len()), (Ok(()), 1));
        let gateway = peers[0].as_bytes();
        assert_eq!(gateway[..2], [16, AF_INET]);
        assert_eq!(gateway[4..8], PEER);
        assert_eq!(gateway[8..], [0; 20]);

        let m = udp_packet([10, 77, 1, 5], [10, 77, 2, 9]);
        let mut tdb = None;
        ipsp_spd_lookup(
            m,
            i32::from(AF_INET),
            20,
            IPSP_DIRECTION_OUT,
            None,
            None,
            Some(&mut tdb),
            None,
        )
        .expect("IPsec required");
        let t = tdb.expect("the flow's SA");
        assert_eq!(t.tdb_spi.get(), htonl(SPI));
        tdb_unref(Some(t));
        crate::kern::uipc_mbuf::m_freem(m);
        // Other traffic does not match.
        let m = udp_packet([10, 77, 3, 5], [10, 77, 2, 9]);
        let mut tdb = None;
        ipsp_spd_lookup(
            m,
            i32::from(AF_INET),
            20,
            IPSP_DIRECTION_OUT,
            None,
            None,
            Some(&mut tdb),
            None,
        )
        .expect("no policy");
        assert!(tdb.is_none());
        crate::kern::uipc_mbuf::m_freem(m);
        // SADB_GET gives the SA back with its keys.
        let sa = SadbSa {
            sadb_sa_spi: htonl(SPI),
            ..SadbSa::default()
        };
        let get = Msg::new(SADB_GET, SADB_SATYPE_ESP, 3)
            .ext(SADB_EXT_SA, sa, &[])
            .address(SADB_EXT_ADDRESS_DST, PEER, 0)
            .done();
        send(so, &get).expect("get");
        let r = recv(so).expect("the reply");
        assert_eq!(header(&r).sadb_msg_errno, 0);
        let types = ext_types(&r);
        assert!(types.contains(&SADB_EXT_KEY_ENCRYPT) && types.contains(&SADB_X_EXT_COUNTER));

        // The sysctls ipsecctl -sa reads: the SA dump and the flow dump.
        for (op, type_) in [
            (NET_KEY_SADB_DUMP, SADB_DUMP),
            (NET_KEY_SPD_DUMP, SADB_X_SPDDUMP),
        ] {
            let mut size = 0;
            pfkeyv2_sysctl(&[op], 0, &mut size, 0, 0).expect("size");
            assert!(size > size_of::<SadbMsg>());
            let mut buf = vec![0u8; size];
            let mut len = size;
            pfkeyv2_sysctl(&[op], buf.as_mut_ptr() as usize, &mut len, 0, 0).expect("dump");
            assert_eq!(len, size);
            let h = header(&buf);
            assert_eq!(h.sadb_msg_type, type_);
            assert_eq!(usize::from(h.sadb_msg_len) * 8, len, "one message");
        }

        // Room for a flow's body but not for its header too: the C answers 0 and gives the
        // whole message (OPENBSD_BUGS row 790).
        let mut size = 0;
        pfkeyv2_sysctl(&[NET_KEY_SPD_DUMP], 0, &mut size, 0, 0).expect("size");
        let body = size - size_of::<SadbMsg>();
        for (room, want) in [
            (size - 1, Ok(())),
            (body, Ok(())),
            (body - 1, Err(Errno::ENOMEM)),
        ] {
            let mut buf = vec![0u8; size];
            let mut len = room;
            let at = buf.as_mut_ptr() as usize;
            let r = pfkeyv2_sysctl(&[NET_KEY_SPD_DUMP], at, &mut len, 0, 0);
            assert_eq!(r, want, "{room}");
            assert_eq!(len, if want.is_ok() { size } else { 0 }, "{room}");
        }

        // SADB_DELETE, then SADB_FLUSH takes the flow.
        let del = Msg::new(SADB_DELETE, SADB_SATYPE_ESP, 4)
            .ext(SADB_EXT_SA, sa, &[])
            .address(SADB_EXT_ADDRESS_DST, PEER, 0)
            .done();
        send(so, &del).expect("delete");
        assert_eq!(header(&recv(so).expect("the reply")).sadb_msg_errno, 0);
        assert!(gettdb(0, htonl(SPI), &peer, IPPROTO_ESP as u8).is_none());

        send(so, &Msg::new(SADB_FLUSH, SADB_SATYPE_UNSPEC, 5).done()).expect("flush");
        assert_eq!(header(&recv(so).expect("the reply")).sadb_msg_errno, 0);
        assert_eq!(IPSEC_IN_USE.load(Ordering::Relaxed), 0, "the flow went too");

        soclose(so, 0).expect("close");
        assert_eq!(NREGISTERED.load(Ordering::Relaxed), 0);
        teardown();
    }

    /// OPENBSD_BUGS row 490 through a socket: a TCP signature's family-0 addresses of the
    /// union's 28 bytes reach a TDB through `SADB_GETSPI` and come back from `SADB_GET` as they
    /// were sent; one byte more, in either address, is `EINVAL` and reserves nothing.
    #[test]
    fn family_zero_addresses_are_held_to_the_union() {
        let _g = setup();
        let so =
            socreate(i32::from(PF_KEY), SOCK_RAW, i32::from(PF_KEY_V2)).expect("socket(PF_KEY)");
        let zero = |fill: u8, sa_len: u8| {
            let mut a = vec![fill; usize::from(sa_len)];
            a[0] = sa_len;
            a[1] = 0;
            a
        };
        let getspi = |src: &[u8], dst: &[u8]| {
            let range = SadbSpirange {
                sadb_spirange_min: SPI,
                sadb_spirange_max: SPI,
                ..SadbSpirange::default()
            };
            Msg::new(SADB_GETSPI, SADB_X_SATYPE_TCPSIGNATURE, 1)
                .ext(SADB_EXT_ADDRESS_SRC, SadbAddress::default(), src)
                .ext(SADB_EXT_ADDRESS_DST, SadbAddress::default(), dst)
                .ext(SADB_EXT_SPIRANGE, range, &[])
                .done()
        };
        let (src, dst) = (zero(0x51, 28), zero(0xd5, 28));
        for long in [29, 56, 200, u8::MAX] {
            let bad = zero(0x99, long);
            assert_eq!(send(so, &getspi(&bad, &dst)), Err(Errno::EINVAL), "{long}");
            assert_eq!(send(so, &getspi(&src, &bad)), Err(Errno::EINVAL), "{long}");
        }

        // The SPI asked for is still free, so the refused messages reserved nothing.
        send(so, &getspi(&src, &dst)).expect("getspi");
        assert_eq!(header(&recv(so).expect("the reply")).sadb_msg_errno, 0);

        let sa = SadbSa {
            sadb_sa_spi: htonl(SPI),
            ..SadbSa::default()
        };
        let one = |type_: u8, seq: u32| {
            Msg::new(type_, SADB_X_SATYPE_TCPSIGNATURE, seq)
                .ext(SADB_EXT_SA, sa, &[])
                .ext(SADB_EXT_ADDRESS_DST, SadbAddress::default(), &dst)
                .done()
        };
        send(so, &one(SADB_GET, 2)).expect("get");
        let r = recv(so).expect("the reply");
        assert_eq!(header(&r).sadb_msg_errno, 0);
        let mut off = size_of::<SadbMsg>();
        let mut seen = 0;
        while off < r.len() {
            // SAFETY: inside the message.
            let e: SadbExt = unsafe { sadb_get(r.as_ptr().add(off)) };
            let len = usize::from(e.sadb_ext_len) * 8;
            let want = match e.sadb_ext_type {
                SADB_EXT_ADDRESS_SRC => Some(&src),
                SADB_EXT_ADDRESS_DST => Some(&dst),
                _ => None,
            };
            if let Some(want) = want {
                assert_eq!(len, 8 + 32);
                assert_eq!(r[off + 8..off + 36], want[..]);
                assert_eq!(r[off + 36..off + 40], [0; 4]);
                seen += 1;
            }
            off += len;
        }
        assert_eq!(seen, 2, "both addresses");

        send(so, &one(SADB_DELETE, 3)).expect("delete");
        assert_eq!(header(&recv(so).expect("the reply")).sadb_msg_errno, 0);
        soclose(so, 0).expect("close");
        teardown();
    }

    /// An `SADB_ADD` of an ESP tunnel SA from `src` to `dst`, as ipsecctl(8) sends a static one
    /// (no replay window).
    fn sa_msg(spi: u32, src: [u8; 4], dst: [u8; 4], seq: u32) -> Vec<u8> {
        let sa = SadbSa {
            sadb_sa_spi: htonl(spi),
            sadb_sa_state: SADB_SASTATE_MATURE,
            sadb_sa_auth: SADB_X_AALG_SHA2_256,
            sadb_sa_encrypt: SADB_X_EALG_AES,
            sadb_sa_flags: SADB_X_SAFLAGS_TUNNEL,
            ..SadbSa::default()
        };
        Msg::new(SADB_ADD, SADB_SATYPE_ESP, seq)
            .ext(SADB_EXT_SA, sa, &[])
            .address(SADB_EXT_ADDRESS_SRC, src, 0)
            .address(SADB_EXT_ADDRESS_DST, dst, 0)
            .ext(
                SADB_EXT_KEY_AUTH,
                SadbKey {
                    sadb_key_bits: 256,
                    ..SadbKey::default()
                },
                &AUTHKEY,
            )
            .ext(
                SADB_EXT_KEY_ENCRYPT,
                SadbKey {
                    sadb_key_bits: 128,
                    ..SadbKey::default()
                },
                &ENCKEY,
            )
            .done()
    }

    /// An `SADB_X_ADDFLOW` requiring ESP through `peer` for `src`/`smask` to `dst`/`dmask`.
    fn flow_msg(dir: u8, src: [[u8; 4]; 2], dst: [[u8; 4]; 2], peer: [u8; 4], seq: u32) -> Vec<u8> {
        Msg::new(SADB_X_ADDFLOW, SADB_SATYPE_ESP, seq)
            .address(SADB_EXT_ADDRESS_DST, peer, 0)
            .address(SADB_X_EXT_SRC_FLOW, src[0], 0)
            .address(SADB_X_EXT_SRC_MASK, src[1], 0)
            .address(SADB_X_EXT_DST_FLOW, dst[0], 0)
            .address(SADB_X_EXT_DST_MASK, dst[1], 0)
            .ext(SADB_X_EXT_PROTOCOL, SadbProtocol::default(), &[])
            .ext(
                SADB_X_EXT_FLOW_TYPE,
                SadbProtocol {
                    sadb_protocol_proto: SADB_X_FLOW_TYPE_REQUIRE,
                    sadb_protocol_direction: dir,
                    ..SadbProtocol::default()
                },
                &[],
            )
            .done()
    }

    /// RFC 1071 over `b`.
    fn cksum(b: &[u8]) -> u16 {
        let mut sum: u32 = b
            .chunks(2)
            .map(|w| u32::from(u16::from_be_bytes([w[0], *w.get(1).unwrap_or(&0)])))
            .sum();
        while sum >> 16 != 0 {
            sum = (sum & 0xffff) + (sum >> 16);
        }
        !(sum as u16)
    }

    /// The far end of a tunnel (`smoke-esp`'s B, here the host under test at 10.0.2.15 with
    /// 10.77.2.1 on lo0 and a default route through 10.0.2.2): an echo request from 10.77.1.1
    /// comes in through ESP from the peer 10.0.2.2 (SPI 0x1001), is decapsulated, moved to
    /// enc0 (`NBPFILTER` > 0), passes the inbound policy and is answered through the reverse SA
    /// (SPI 0x1002), on a plain host as on a forwarding gateway.
    #[test]
    fn an_esp_tunnel_echo_request_is_answered_through_the_reverse_sa() {
        use crate::net::route::{
            RTAX_DST, RTAX_GATEWAY, RTAX_NETMASK, RTF_GATEWAY, RTF_STATIC, RTM_ADD, RtAddrinfo,
            rtfree, rtrequest,
        };
        use crate::netinet::in_::sintosa;
        use crate::netinet::ip_input::ip_forwarding;
        use crate::netinet::ip_input::tests::{ADDR, GATEWAY, configure, test_ether};
        use crate::netinet::ip_ipsp::{IPSP_DF_INHERIT, IPSP_DIRECTION_IN, TdbCounters};
        use crate::netinet::ip_var::IPCOUNTERS;
        use crate::netinet::ip_var::IpstatCounters;
        use crate::netinet::ipsec_output::ipsp_process_packet;

        let _g = setup();
        let ifp = test_ether();
        configure(ifp, ADDR, [255, 255, 255, 0]);
        // The C holds the kernel lock across an attach (bpf_ifattach asserts it).
        hal::sync::klock::kernel_lock();
        crate::net::if_loop::loop_clone_create(&crate::net::if_loop::LOOP_CLONER, 0).expect("lo0");
        hal::sync::klock::kernel_unlock();
        // enc0: ip_output_ipsec_send runs pf_test on it, and drops the packet without it.
        crate::net::if_enc::enc_reset();
        // The C holds the kernel lock across an attach (bpf_ifattach asserts it).
        hal::sync::klock::kernel_lock();
        crate::net::if_enc::enc_clone_create(&crate::net::if_enc::ENC_CLONER, 0).expect("enc0");
        hal::sync::klock::kernel_unlock();
        let lo = crate::net::if_::if_get(crate::net::rtable::rtable_loindex(0)).expect("lo0");
        configure(lo, [10, 77, 2, 1], [255, 255, 255, 255]);
        // route add default 10.0.2.2
        let dst = sin([0; 4]);
        let mask = sin([0; 4]);
        let mut gw = sin(GATEWAY);
        let gw_copy = gw;
        let mut info = RtAddrinfo::new();
        info.rti_info[RTAX_DST] = Some(crate::net::route::sa_view(crate::net::route::sa_of(&dst)));
        info.rti_info[RTAX_NETMASK] =
            Some(crate::net::route::sa_view(crate::net::route::sa_of(&mask)));
        info.rti_info[RTAX_GATEWAY] = Some(crate::net::route::sa_view(crate::net::route::sa_of(
            &gw_copy,
        )));
        info.rti_flags = RTF_GATEWAY | RTF_STATIC;
        // route(8)'s rtm_getifa and rtrequest, both under the net lock (ifaof_ifpforaddr reads
        // the interface's addresses).
        net_lock();
        // SAFETY: a local `sockaddr_in`.
        let ifa = unsafe { crate::net::if_::ifaof_ifpforaddr(sintosa(&mut gw), ifp) };
        info.rti_ifa = ifa.as_ref();
        let mut rt = None;
        rtrequest(RTM_ADD, &mut info, 0, Some(&mut rt), 0).expect("default route");
        rtfree(rt);
        net_unlock();
        let so =
            socreate(i32::from(PF_KEY), SOCK_RAW, i32::from(PF_KEY_V2)).expect("socket(PF_KEY)");

        let net = [[10, 77, 1, 0], [255, 255, 255, 0]];
        let us = [[10, 77, 2, 0], [255, 255, 255, 0]];
        for msg in [
            sa_msg(0x1001, GATEWAY, ADDR, 1),
            sa_msg(0x1002, ADDR, GATEWAY, 2),
            flow_msg(IPSP_DIRECTION_OUT, us, net, GATEWAY, 3),
            flow_msg(IPSP_DIRECTION_IN, net, us, GATEWAY, 4),
        ] {
            send(so, &msg).expect("send");
            assert_eq!(header(&recv(so).expect("the reply")).sadb_msg_errno, 0);
        }

        // The peer's echo request, encrypted with SPI 0x1001: ip_output loops it to lo0, and it
        // is handed in from the peer on the Ethernet instead.
        let peer = SockaddrUnion::from_sin(&sin(ADDR));
        let ta = gettdb(0, htonl(0x1001), &peer, IPPROTO_ESP as u8).expect("SPI 0x1001");
        let esp_in = |seq: u8| {
            let mut p = vec![0u8; 20 + 8 + 16];
            p[0] = 0x45;
            p[2..4].copy_from_slice(&44u16.to_be_bytes());
            p[8] = 64;
            p[9] = 1;
            p[12..16].copy_from_slice(&[10, 77, 1, 1]);
            p[16..20].copy_from_slice(&[10, 77, 2, 1]);
            let s = cksum(&p[..20]);
            p[10..12].copy_from_slice(&s.to_be_bytes());
            p[20] = 8;
            p[24..28].copy_from_slice(&[0x12, 0x34, 0, seq]);
            p[28..].copy_from_slice(b"through the tun!");
            let s = cksum(&p[20..]);
            p[22..24].copy_from_slice(&s.to_be_bytes());
            // Under the net lock and the kernel lock, as ip_output calls it (ipsp_process_packet's
            // NET_ASSERT_LOCKED, the route lookups' proof, and crypto(9)'s
            // KERNEL_ASSERT_LOCKED).
            net_lock();
            hal::sync::klock::kernel_lock();
            ipsp_process_packet(
                crate::net::if_::tests::test_packet(&p),
                ta,
                i32::from(AF_INET),
                false,
                IPSP_DF_INHERIT,
            )
            .expect("encrypted");
            hal::sync::klock::kernel_unlock();
            net_unlock();
            let ml = crate::sys::mbuf::MbufList::new();
            let mut taken = kernel::net::ifq::ifiq_test_take(lo.ifiq(0));
            ml.change(|l| kernel::net::mbuf::ml_enlist(l, &mut taken));
            let m = crate::kern::uipc_mbuf::ml_dequeue(&ml).expect("the ESP packet");
            let mut esp = crate::netinet::ip_input::tests::bytes(m);
            m_freem(m);
            assert_eq!(esp[9], IPPROTO_ESP as u8);
            // The loopback left the header checksum to its (offloaded) output.
            esp[10..12].fill(0);
            let s = cksum(&esp[..20]);
            esp[10..12].copy_from_slice(&s.to_be_bytes());
            let f = crate::netinet::ip_input::tests::frame(
                ifp,
                crate::netinet::ip_input::tests::OURS,
                crate::net::ethertypes::ETHERTYPE_IP,
                &esp,
            );
            // ether_input and ipintr under the net lock, as if_input_process and if_netisr run
            // them.
            net_lock();
            crate::net::if_ethersubr::ether_input(ifp, f, None);
            crate::netinet::ip_input::ipintr();
            net_unlock();
        };
        let c = |t: &Tdb, k: TdbCounters| t.tdb_counters[k as usize].load(Ordering::Relaxed);
        let wrongif = || IPCOUNTERS.read()[IpstatCounters::IpsWrongif as usize];

        // A host: the decapsulated packet comes in on enc0 (NBPFILTER > 0), which is not
        // vio's, so 10.77.2.1 on lo0 is not "the wrong interface"; the host answers, and the
        // reply leaves through the reverse SA. enc0 counts both directions.
        let enc0 = crate::net::if_enc::enc_getif(0, 0).expect("enc0");
        let w = wrongif();
        esp_in(1);
        assert_eq!(c(ta, TdbCounters::TdbIpackets), 1, "decrypted");
        assert_eq!(wrongif(), w, "not received on the wrong interface");
        assert_eq!(
            enc0.if_ipackets().get(),
            1,
            "enc0 took the decapsulated packet"
        );
        crate::netinet::ip_input::tests::run_ip_send();
        let gw = SockaddrUnion::from_sin(&sin(GATEWAY));
        let tb = gettdb(0, htonl(0x1002), &gw, IPPROTO_ESP as u8).expect("SPI 0x1002");
        assert_eq!(
            c(tb, TdbCounters::TdbOpackets),
            1,
            "the reply went through ESP"
        );
        // esp_output counted the reply on enc0, and the request the test encrypted before.
        assert_eq!(enc0.if_opackets().get(), 2, "esp_output counts on enc0");

        // A gateway (net.inet.ip.forwarding=1) does the same.
        ip_forwarding.store(1, Ordering::Relaxed);
        esp_in(2);
        ip_forwarding.store(0, Ordering::Relaxed);
        assert_eq!(c(ta, TdbCounters::TdbIpackets), 2, "decrypted");
        crate::netinet::ip_input::tests::run_ip_send();
        assert_eq!(
            c(tb, TdbCounters::TdbOpackets),
            2,
            "the reply went through ESP"
        );
        tdb_unref(Some(ta));
        tdb_unref(Some(tb));

        soclose(so, 0).expect("close");
        teardown();
    }

    /// pf(4)'s extensions: an SA added with a pf tag and an enc(4) tap unit keeps them, and
    /// SADB_GET exports both.
    #[test]
    fn an_sa_keeps_its_pf_tag_and_enc_tap() {
        let _g = setup();
        crate::net::pf_ioctl::pfattach(1);
        let so =
            socreate(i32::from(PF_KEY), SOCK_RAW, i32::from(PF_KEY_V2)).expect("socket(PF_KEY)");

        let mut add = sadb_add();
        let ext = Msg(Vec::new())
            .ext(
                SADB_X_EXT_TAG,
                SadbXTag {
                    sadb_x_tag_taglen: 10,
                    ..SadbXTag::default()
                },
                b"ipsec-tag\0",
            )
            .ext(
                SADB_X_EXT_TAP,
                SadbXTap {
                    sadb_x_tap_unit: 3,
                    ..SadbXTap::default()
                },
                &[],
            )
            .0;
        add.extend_from_slice(&ext);
        let words = (add.len() / 8) as u16;
        add[4..6].copy_from_slice(&words.to_ne_bytes());
        send(so, &add).expect("add");
        assert_eq!(header(&recv(so).expect("the reply")).sadb_msg_errno, 0);

        let peer = SockaddrUnion::from_sin(&sin(PEER));
        let t = gettdb(0, htonl(SPI), &peer, IPPROTO_ESP as u8).expect("the SA");
        assert_ne!(t.tdb_tag.get(), 0);
        assert_eq!(t.tdb_tap.get(), 3);
        tdb_unref(Some(t));

        let sa = SadbSa {
            sadb_sa_spi: htonl(SPI),
            ..SadbSa::default()
        };
        let get = Msg::new(SADB_GET, SADB_SATYPE_ESP, 3)
            .ext(SADB_EXT_SA, sa, &[])
            .address(SADB_EXT_ADDRESS_DST, PEER, 0)
            .done();
        send(so, &get).expect("get");
        let r = recv(so).expect("the reply");
        assert_eq!(header(&r).sadb_msg_errno, 0);
        let types = ext_types(&r);
        assert!(types.contains(&SADB_X_EXT_TAG) && types.contains(&SADB_X_EXT_TAP));
        assert!(r.windows(10).any(|w| w == b"ipsec-tag\0"), "the tag's name");

        soclose(so, 0).expect("close");
        teardown();
    }

    /// An IPv6 address from its eight 16-bit words.
    #[cfg(feature = "inet6")]
    fn a6(w: [u16; 8]) -> In6Addr {
        let mut a = [0u8; 16];
        for (i, w) in w.iter().enumerate() {
            a[2 * i..2 * i + 2].copy_from_slice(&w.to_be_bytes());
        }
        In6Addr::new(a)
    }

    /// A `sockaddr_in6` of `a`:`port`.
    #[cfg(feature = "inet6")]
    fn sin6(a: In6Addr, port: u16) -> SockaddrIn6 {
        SockaddrIn6 {
            sin6_len: size_of::<SockaddrIn6>() as u8,
            sin6_family: AF_INET6,
            sin6_port: port.to_be(),
            sin6_addr: a,
            ..SockaddrIn6::default()
        }
    }

    #[cfg(feature = "inet6")]
    impl Msg {
        /// An address extension of a `sockaddr_in6`.
        fn address6(self, type_: u16, a: In6Addr, port: u16) -> Self {
            self.ext(type_, SadbAddress::default(), bytes_of(&sin6(a, port)))
        }
    }

    #[cfg(feature = "inet6")]
    const LOCAL6: [u16; 8] = [0xfd00, 0, 0, 0, 0, 0, 0, 1];
    #[cfg(feature = "inet6")]
    const PEER6: [u16; 8] = [0xfd00, 0, 0, 0, 0, 0, 0, 2];
    /// A /64 mask.
    #[cfg(feature = "inet6")]
    const MASK64: [u16; 8] = [0xffff, 0xffff, 0xffff, 0xffff, 0, 0, 0, 0];
    /// `esp tunnel from fd77:1::/64 to fd77:2::/64 peer fd00::2 spi 0x4242 auth hmac-sha2-256
    /// enc aes`: the `SADB_ADD` of the SA.
    #[cfg(feature = "inet6")]
    fn sadb_add6() -> Vec<u8> {
        let sa = SadbSa {
            sadb_sa_spi: htonl(SPI),
            sadb_sa_replay: 64,
            sadb_sa_state: SADB_SASTATE_MATURE,
            sadb_sa_auth: SADB_X_AALG_SHA2_256,
            sadb_sa_encrypt: SADB_X_EALG_AES,
            sadb_sa_flags: SADB_X_SAFLAGS_TUNNEL,
            ..SadbSa::default()
        };
        Msg::new(SADB_ADD, SADB_SATYPE_ESP, 1)
            .ext(SADB_EXT_SA, sa, &[])
            .address6(SADB_EXT_ADDRESS_SRC, a6(LOCAL6), 0)
            .address6(SADB_EXT_ADDRESS_DST, a6(PEER6), 0)
            .ext(
                SADB_EXT_KEY_AUTH,
                SadbKey {
                    sadb_key_bits: 256,
                    ..SadbKey::default()
                },
                &AUTHKEY,
            )
            .ext(
                SADB_EXT_KEY_ENCRYPT,
                SadbKey {
                    sadb_key_bits: 128,
                    ..SadbKey::default()
                },
                &ENCKEY,
            )
            .done()
    }

    /// The `SADB_X_ADDFLOW` of the same rule: fd77:1::/64 to fd77:2::/64 out, through the peer.
    #[cfg(feature = "inet6")]
    fn sadb_x_addflow6() -> Vec<u8> {
        Msg::new(SADB_X_ADDFLOW, SADB_SATYPE_ESP, 2)
            .address6(SADB_EXT_ADDRESS_DST, a6(PEER6), 0)
            .address6(SADB_X_EXT_SRC_FLOW, a6([0xfd77, 1, 0, 0, 0, 0, 0, 0]), 0)
            .address6(SADB_X_EXT_SRC_MASK, a6(MASK64), 0)
            .address6(SADB_X_EXT_DST_FLOW, a6([0xfd77, 2, 0, 0, 0, 0, 0, 0]), 0)
            .address6(SADB_X_EXT_DST_MASK, a6(MASK64), 0)
            .ext(SADB_X_EXT_PROTOCOL, SadbProtocol::default(), &[])
            .ext(
                SADB_X_EXT_FLOW_TYPE,
                SadbProtocol {
                    sadb_protocol_proto: SADB_X_FLOW_TYPE_REQUIRE,
                    sadb_protocol_direction: IPSP_DIRECTION_OUT,
                    sadb_protocol_flags: SADB_X_POLICYFLAGS_POLICY,
                    ..SadbProtocol::default()
                },
                &[],
            )
            .done()
    }

    #[cfg(feature = "inet6")]
    #[test]
    fn ipv6_addresses_are_checked_by_parsemessage() {
        let _g = setup();
        let mut headers = sadb_headers_new();
        let mut msg = sadb_add6();
        pfkeyv2_parsemessage(&mut msg, &mut headers).expect("a valid IPv6 SADB_ADD");
        assert!(!headers[usize::from(SADB_EXT_ADDRESS_SRC)].is_null());
        assert!(!headers[usize::from(SADB_EXT_ADDRESS_DST)].is_null());

        // import_address reads a sockaddr_in6 into the union.
        let mut su = SockaddrUnion::new();
        // SAFETY: the headers are the parsed message's.
        unsafe { import_address(&mut su, headers[usize::from(SADB_EXT_ADDRESS_DST)]) };
        assert_eq!(su.sa_family(), AF_INET6);
        assert_eq!(usize::from(su.sa_len()), size_of::<SockaddrIn6>());
        assert_eq!(su.sin6_addr(), a6(PEER6));

        let sa = SadbSa {
            sadb_sa_state: SADB_SASTATE_MATURE,
            ..SadbSa::default()
        };
        let add = |dst: SockaddrIn6| {
            Msg::new(SADB_ADD, SADB_SATYPE_ESP, 1)
                .ext(SADB_EXT_SA, sa, &[])
                .ext(SADB_EXT_ADDRESS_DST, SadbAddress::default(), bytes_of(&dst))
                .done()
        };
        let reject = |mut m: Vec<u8>, headers: &mut SadbHeaders| {
            assert_eq!(pfkeyv2_parsemessage(&mut m, headers), Err(Errno::EINVAL));
        };
        // A port on an SA address, a flow label, a wrong length: each refused.
        reject(add(sin6(a6(PEER6), 500)), &mut headers);
        let mut s = sin6(a6(PEER6), 0);
        s.sin6_flowinfo = 1;
        reject(add(s), &mut headers);
        let mut s = sin6(a6(PEER6), 0);
        s.sin6_len = 16;
        reject(add(s), &mut headers);
        // A flow address may carry a port.
        let flow = Msg::new(SADB_X_ADDFLOW, SADB_SATYPE_ESP, 2)
            .address6(SADB_EXT_ADDRESS_DST, a6(PEER6), 0)
            .address6(SADB_X_EXT_SRC_FLOW, a6([0xfd77, 1, 0, 0, 0, 0, 0, 0]), 4500)
            .address6(SADB_X_EXT_SRC_MASK, a6(MASK64), 0)
            .address6(SADB_X_EXT_DST_FLOW, a6([0xfd77, 2, 0, 0, 0, 0, 0, 0]), 0)
            .address6(SADB_X_EXT_DST_MASK, a6(MASK64), 0)
            .ext(SADB_X_EXT_PROTOCOL, SadbProtocol::default(), &[])
            .ext(
                SADB_X_EXT_FLOW_TYPE,
                SadbProtocol {
                    sadb_protocol_proto: SADB_X_FLOW_TYPE_REQUIRE,
                    sadb_protocol_direction: IPSP_DIRECTION_OUT,
                    ..SadbProtocol::default()
                },
                &[],
            )
            .done();
        let mut flow = flow;
        pfkeyv2_parsemessage(&mut flow, &mut headers).expect("a port on a flow address");
        teardown();
    }

    #[cfg(feature = "inet6")]
    #[test]
    fn sadb_x_addflow_imports_an_ipv6_flow_and_exports_it_again() {
        let _g = setup();
        let mut msg = sadb_x_addflow6();
        let mut headers = sadb_headers_new();
        pfkeyv2_parsemessage(&mut msg, &mut headers).expect("a valid IPv6 SADB_X_ADDFLOW");

        let mut flow = SockaddrEncap::new();
        let mut mask = SockaddrEncap::new();
        // SAFETY: the headers are the parsed message's.
        unsafe {
            import_flow(
                &mut flow,
                &mut mask,
                headers[usize::from(SADB_X_EXT_SRC_FLOW)],
                headers[usize::from(SADB_X_EXT_SRC_MASK)],
                headers[usize::from(SADB_X_EXT_DST_FLOW)],
                headers[usize::from(SADB_X_EXT_DST_MASK)],
                sadb_ext::<SadbProtocol>(&headers, SADB_X_EXT_PROTOCOL),
                sadb_ext::<SadbProtocol>(&headers, SADB_X_EXT_FLOW_TYPE),
            )
        }
        .expect("import_flow");

        assert_eq!(usize::from(flow.sen_len()), size_of::<SockaddrEncap>());
        assert_eq!(flow.sen_family(), PFK);
        assert_eq!(flow.sen_type(), SENT_IP6);
        assert_eq!(flow.sen_ip6_direction(), IPSP_DIRECTION_OUT);
        assert_eq!(flow.sen_ip6_src(), a6([0xfd77, 1, 0, 0, 0, 0, 0, 0]));
        assert_eq!(flow.sen_ip6_dst(), a6([0xfd77, 2, 0, 0, 0, 0, 0, 0]));
        assert_eq!(flow.sen_ip6_proto(), 0);
        assert_eq!(mask.sen_ip6_direction(), 0xff);
        assert_eq!(mask.sen_ip6_src(), a6(MASK64));
        assert_eq!(mask.sen_ip6_dst(), a6(MASK64));
        assert_eq!(mask.sen_ip6_proto(), 0, "any protocol");

        // export_flow gives the extensions back: two protocols and four sockaddr_in6 addresses.
        let addr = padup(size_of::<SadbAddress>() + padup(size_of::<SockaddrIn6>()));
        let mut buf = vec![0u8; 2 * 8 + 4 * addr];
        let mut out = sadb_headers_new();
        let mut p = buf.as_mut_ptr();
        // SAFETY: room for two protocol and four address extensions.
        unsafe { export_flow(&mut p, IPSP_IPSEC_REQUIRE, &flow, &mask, &mut out) };
        assert_eq!(p as usize - buf.as_ptr() as usize, buf.len());
        // SAFETY: the headers point into `buf`.
        let ft: SadbProtocol = unsafe { sadb_get(out[usize::from(SADB_X_EXT_FLOW_TYPE)]) };
        assert_eq!(ft.sadb_protocol_proto, SADB_X_FLOW_TYPE_REQUIRE);
        assert_eq!(ft.sadb_protocol_direction, IPSP_DIRECTION_OUT);
        // SAFETY: as above.
        let dst = unsafe { sadb_address_sunion(out[usize::from(SADB_X_EXT_DST_FLOW)]) };
        assert_eq!(dst.sin6_addr(), a6([0xfd77, 2, 0, 0, 0, 0, 0, 0]));
        // SAFETY: as above.
        let smask = unsafe { sadb_address_sunion(out[usize::from(SADB_X_EXT_SRC_MASK)]) };
        assert_eq!(smask.sin6_addr(), a6(MASK64));
        assert_eq!(smask.sa_family(), AF_INET6);

        // A flow of mixed families is refused.
        let mut mixed = Msg::new(SADB_X_ADDFLOW, SADB_SATYPE_ESP, 2)
            .address6(SADB_EXT_ADDRESS_DST, a6(PEER6), 0)
            .address6(SADB_X_EXT_SRC_FLOW, a6([0xfd77, 1, 0, 0, 0, 0, 0, 0]), 0)
            .address6(SADB_X_EXT_SRC_MASK, a6(MASK64), 0)
            .address(SADB_X_EXT_DST_FLOW, [10, 77, 2, 0], 0)
            .address(SADB_X_EXT_DST_MASK, [255, 255, 255, 0], 0)
            .ext(SADB_X_EXT_PROTOCOL, SadbProtocol::default(), &[])
            .ext(
                SADB_X_EXT_FLOW_TYPE,
                SadbProtocol {
                    sadb_protocol_proto: SADB_X_FLOW_TYPE_REQUIRE,
                    sadb_protocol_direction: IPSP_DIRECTION_OUT,
                    ..SadbProtocol::default()
                },
                &[],
            )
            .done();
        let mut headers = sadb_headers_new();
        pfkeyv2_parsemessage(&mut mixed, &mut headers).expect("each address is valid");
        let mut flow = SockaddrEncap::new();
        let mut mask = SockaddrEncap::new();
        // SAFETY: the headers are the parsed message's.
        let r = unsafe {
            import_flow(
                &mut flow,
                &mut mask,
                headers[usize::from(SADB_X_EXT_SRC_FLOW)],
                headers[usize::from(SADB_X_EXT_SRC_MASK)],
                headers[usize::from(SADB_X_EXT_DST_FLOW)],
                headers[usize::from(SADB_X_EXT_DST_MASK)],
                sadb_ext::<SadbProtocol>(&headers, SADB_X_EXT_PROTOCOL),
                sadb_ext::<SadbProtocol>(&headers, SADB_X_EXT_FLOW_TYPE),
            )
        };
        assert_eq!(r, Err(Errno::EINVAL));
        teardown();
    }

    /// An IPv6 UDP packet from `src` to `dst`, as `ip6_output` sees it.
    #[cfg(feature = "inet6")]
    fn udp6_packet(src: In6Addr, dst: In6Addr) -> &'static Mbuf {
        let mut p = vec![0u8; 48];
        p[0] = 0x60;
        p[4..6].copy_from_slice(&8u16.to_be_bytes());
        p[6] = 17;
        p[7] = 64;
        p[8..24].copy_from_slice(&src.s6_addr);
        p[24..40].copy_from_slice(&dst.s6_addr);
        p[40..42].copy_from_slice(&1234u16.to_be_bytes());
        p[42..44].copy_from_slice(&53u16.to_be_bytes());
        p[44..46].copy_from_slice(&8u16.to_be_bytes());
        crate::net::if_::tests::test_packet(&p)
    }

    #[cfg(feature = "inet6")]
    #[test]
    fn a_pfkey_socket_adds_an_ipv6_sa_and_flow() {
        let _g = setup();

        let so =
            socreate(i32::from(PF_KEY), SOCK_RAW, i32::from(PF_KEY_V2)).expect("socket(PF_KEY)");

        // SADB_ADD: the SA is in the database under its IPv6 destination.
        send(so, &sadb_add6()).expect("add");
        let r = recv(so).expect("the reply");
        assert_eq!(header(&r).sadb_msg_errno, 0);
        let types = ext_types(&r);
        assert!(types.contains(&SADB_EXT_SA) && types.contains(&SADB_EXT_ADDRESS_DST));
        let peer = SockaddrUnion::from_sin6(&sin6(a6(PEER6), 0));
        let t = gettdb(0, htonl(SPI), &peer, IPPROTO_ESP as u8).expect("the SA");
        assert_eq!(t.tdb_xform.get().map(|x| x.xf_type), Some(XF_ESP));
        assert_eq!(t.tdb_dst.get().sa_family(), AF_INET6);
        assert_eq!(t.tdb_dst.get().sin6_addr(), a6(PEER6));
        assert_eq!(t.tdb_src.get().sin6_addr(), a6(LOCAL6));
        assert!(t.has_flags(TDBF_TUNNELING));
        tdb_unref(Some(t));

        // SADB_X_ADDFLOW: the SPD sends fd77:1::/64 -> fd77:2::/64 through the SA.
        send(so, &sadb_x_addflow6()).expect("addflow");
        let r = recv(so).expect("the reply");
        assert_eq!(header(&r).sadb_msg_errno, 0);
        assert_eq!(IPSEC_IN_USE.load(Ordering::Relaxed), 1);

        let m = udp6_packet(
            a6([0xfd77, 1, 0, 0, 0, 0, 0, 5]),
            a6([0xfd77, 2, 0, 0, 0, 0, 0, 9]),
        );
        let mut tdb = None;
        ipsp_spd_lookup(
            m,
            i32::from(AF_INET6),
            40,
            IPSP_DIRECTION_OUT,
            None,
            None,
            Some(&mut tdb),
            None,
        )
        .expect("IPsec required");
        let t = tdb.expect("the flow's SA");
        assert_eq!(t.tdb_spi.get(), htonl(SPI));
        tdb_unref(Some(t));
        crate::kern::uipc_mbuf::m_freem(m);

        // Other traffic does not match, and neither does an IPv4 packet.
        let m = udp6_packet(
            a6([0xfd77, 3, 0, 0, 0, 0, 0, 5]),
            a6([0xfd77, 2, 0, 0, 0, 0, 0, 9]),
        );
        let mut tdb = None;
        ipsp_spd_lookup(
            m,
            i32::from(AF_INET6),
            40,
            IPSP_DIRECTION_OUT,
            None,
            None,
            Some(&mut tdb),
            None,
        )
        .expect("no policy");
        assert!(tdb.is_none());
        crate::kern::uipc_mbuf::m_freem(m);
        let m = udp_packet([10, 77, 1, 5], [10, 77, 2, 9]);
        let mut tdb = None;
        ipsp_spd_lookup(
            m,
            i32::from(AF_INET),
            20,
            IPSP_DIRECTION_OUT,
            None,
            None,
            Some(&mut tdb),
            None,
        )
        .expect("no policy");
        assert!(tdb.is_none());
        crate::kern::uipc_mbuf::m_freem(m);

        // SADB_GET gives the SA back with an IPv6 address.
        let sa = SadbSa {
            sadb_sa_spi: htonl(SPI),
            ..SadbSa::default()
        };
        let get = Msg::new(SADB_GET, SADB_SATYPE_ESP, 3)
            .ext(SADB_EXT_SA, sa, &[])
            .address6(SADB_EXT_ADDRESS_DST, a6(PEER6), 0)
            .done();
        send(so, &get).expect("get");
        let r = recv(so).expect("the reply");
        assert_eq!(header(&r).sadb_msg_errno, 0);
        assert!(ext_types(&r).contains(&SADB_EXT_KEY_ENCRYPT));

        // The dumps ipsecctl -sa reads, with IPv6 addresses and flows.
        for (op, type_) in [
            (NET_KEY_SADB_DUMP, SADB_DUMP),
            (NET_KEY_SPD_DUMP, SADB_X_SPDDUMP),
        ] {
            let mut size = 0;
            pfkeyv2_sysctl(&[op], 0, &mut size, 0, 0).expect("size");
            assert!(size > size_of::<SadbMsg>());
            let mut buf = vec![0u8; size];
            let mut len = size;
            pfkeyv2_sysctl(&[op], buf.as_mut_ptr() as usize, &mut len, 0, 0).expect("dump");
            assert_eq!(len, size);
            let h = header(&buf);
            assert_eq!(h.sadb_msg_type, type_);
            assert_eq!(usize::from(h.sadb_msg_len) * 8, len, "one message");
        }

        // SADB_DELETE, then SADB_FLUSH takes the flow.
        let del = Msg::new(SADB_DELETE, SADB_SATYPE_ESP, 4)
            .ext(SADB_EXT_SA, sa, &[])
            .address6(SADB_EXT_ADDRESS_DST, a6(PEER6), 0)
            .done();
        send(so, &del).expect("delete");
        assert_eq!(header(&recv(so).expect("the reply")).sadb_msg_errno, 0);
        assert!(gettdb(0, htonl(SPI), &peer, IPPROTO_ESP as u8).is_none());

        send(so, &Msg::new(SADB_FLUSH, SADB_SATYPE_UNSPEC, 5).done()).expect("flush");
        assert_eq!(header(&recv(so).expect("the reply")).sadb_msg_errno, 0);
        assert_eq!(IPSEC_IN_USE.load(Ordering::Relaxed), 0, "the flow went too");

        soclose(so, 0).expect("close");
        teardown();
    }
    /// An `SADB_X_ADDFLOW` through `PEER` (or an `SADB_X_DELFLOW`, `type_`, which carries no
    /// address) of flow type `ftype` and direction `dir` for `src`/`smask` to `dst`/`dmask`.
    fn flow(
        type_: u8,
        ftype: u8,
        dir: u8,
        src: [[u8; 4]; 2],
        dst: [[u8; 4]; 2],
        seq: u32,
    ) -> Vec<u8> {
        let mut m = Msg::new(type_, SADB_SATYPE_ESP, seq);
        if type_ == SADB_X_ADDFLOW {
            m = m.address(SADB_EXT_ADDRESS_DST, PEER, 0);
        }
        m.address(SADB_X_EXT_SRC_FLOW, src[0], 0)
            .address(SADB_X_EXT_SRC_MASK, src[1], 0)
            .address(SADB_X_EXT_DST_FLOW, dst[0], 0)
            .address(SADB_X_EXT_DST_MASK, dst[1], 0)
            .ext(SADB_X_EXT_PROTOCOL, SadbProtocol::default(), &[])
            .ext(
                SADB_X_EXT_FLOW_TYPE,
                SadbProtocol {
                    sadb_protocol_proto: ftype,
                    sadb_protocol_direction: dir,
                    ..SadbProtocol::default()
                },
                &[],
            )
            .done()
    }

    /// `ipsp_spd_lookup` of a UDP packet from `src` to `dst` in direction `dir`, with the
    /// socket's levels `sl`: the error, or the SA the policy gives (none here).
    fn spd(dir: u8, src: [u8; 4], dst: [u8; 4], sl: Option<&IpsecLevel>) -> Result<bool, SpdError> {
        let m = udp_packet(src, dst);
        let mut tdb = None;
        let r = ipsp_spd_lookup(
            m,
            i32::from(AF_INET),
            20,
            dir,
            None,
            sl,
            Some(&mut tdb),
            None,
        );
        crate::kern::uipc_mbuf::m_freem(m);
        let had = tdb.is_some();
        tdb_unref(tdb);
        r.map(|()| had)
    }

    /// The messages of a `net.key` SPD dump: their count.
    fn spd_dump_len() -> usize {
        let mut size = 0;
        pfkeyv2_sysctl(&[NET_KEY_SPD_DUMP], 0, &mut size, 0, 0).expect("size");
        if size == 0 {
            return 0;
        }
        let mut buf = vec![0u8; size];
        let mut len = size;
        pfkeyv2_sysctl(
            &[NET_KEY_SPD_DUMP],
            buf.as_mut_ptr() as usize,
            &mut len,
            0,
            0,
        )
        .expect("dump");
        let (mut n, mut off) = (0, 0);
        while off < len {
            let h = header(&buf[off..]);
            assert_eq!(h.sadb_msg_type, SADB_X_SPDDUMP);
            off += usize::from(h.sadb_msg_len) * 8;
            n += 1;
        }
        n
    }

    /// N6.7b1: the SPD's answers over the radix tree it lives in. A flow matches packets of
    /// its direction only; the more specific of two overlapping flows wins; a deny refuses
    /// (`EHOSTUNREACH`), a bypass passes without an SA; a socket that bypasses IPsec passes an
    /// incoming packet a deny would refuse; a deleted flow no longer matches and a second
    /// delete is `ESRCH`; the dump walks every flow, and the flush's walk deletes them all; of
    /// two flows of one key, a delete names the more specific first.
    #[test]
    fn the_spd_answers_by_direction_and_the_most_specific_flow() {
        let _g = setup();
        let so =
            socreate(i32::from(PF_KEY), SOCK_RAW, i32::from(PF_KEY_V2)).expect("socket(PF_KEY)");
        let (deny, bypass) = (SADB_X_FLOW_TYPE_DENY, SADB_X_FLOW_TYPE_BYPASS);
        let (out, inb) = (IPSP_DIRECTION_OUT, IPSP_DIRECTION_IN);
        let m24 = [255, 255, 255, 0];
        let flows = [
            (deny, out, [[10, 77, 1, 0], m24], [[10, 77, 2, 0], m24]),
            (bypass, out, [[10, 77, 3, 0], m24], [[10, 77, 2, 0], m24]),
            (deny, inb, [[10, 77, 2, 0], m24], [[10, 77, 5, 0], m24]),
            (deny, out, [[10, 77, 4, 0], m24], [[10, 77, 2, 0], m24]),
            (
                bypass,
                out,
                [[10, 77, 4, 7], [255; 4]],
                [[10, 77, 2, 0], m24],
            ),
        ];
        for (seq, &(ftype, dir, src, dst)) in flows.iter().enumerate() {
            send(so, &flow(SADB_X_ADDFLOW, ftype, dir, src, dst, seq as u32)).expect("addflow");
            assert_eq!(header(&recv(so).expect("the reply")).sadb_msg_errno, 0);
        }
        assert_eq!(IPSEC_IN_USE.load(Ordering::Relaxed), 5);
        assert_eq!(spd_dump_len(), 5, "the dump walks every flow");

        let unreach = Err(SpdError::Errno(Errno::EHOSTUNREACH));
        assert_eq!(spd(out, [10, 77, 1, 5], [10, 77, 2, 9], None), unreach);
        assert_eq!(spd(out, [10, 77, 3, 5], [10, 77, 2, 9], None), Ok(false));
        assert_eq!(spd(inb, [10, 77, 2, 9], [10, 77, 5, 1], None), unreach);
        // Each flow has its direction.
        assert_eq!(spd(out, [10, 77, 2, 9], [10, 77, 5, 1], None), Ok(false));
        assert_eq!(spd(inb, [10, 77, 1, 5], [10, 77, 2, 9], None), Ok(false));
        // The host's bypass inside the network's deny.
        assert_eq!(spd(out, [10, 77, 4, 7], [10, 77, 2, 9], None), Ok(false));
        assert_eq!(spd(out, [10, 77, 4, 8], [10, 77, 2, 9], None), unreach);
        assert_eq!(spd(out, [10, 77, 6, 1], [10, 77, 2, 9], None), Ok(false));
        // A socket that bypasses IPsec takes the incoming packet the deny refuses.
        let bypass_all = IpsecLevel {
            sl_auth: IPSEC_LEVEL_BYPASS as u8,
            sl_esp_trans: IPSEC_LEVEL_BYPASS as u8,
            sl_esp_network: IPSEC_LEVEL_BYPASS as u8,
            sl_ipcomp: IPSEC_LEVEL_BYPASS as u8,
        };
        assert_eq!(
            spd(inb, [10, 77, 2, 9], [10, 77, 5, 1], Some(&bypass_all)),
            Ok(false)
        );

        // SADB_X_DELFLOW of the first: its packets pass; again, ESRCH.
        let (ftype, dir, src, dst) = flows[0];
        send(so, &flow(SADB_X_DELFLOW, ftype, dir, src, dst, 9)).expect("delflow");
        assert_eq!(header(&recv(so).expect("the reply")).sadb_msg_errno, 0);
        assert_eq!(spd(out, [10, 77, 1, 5], [10, 77, 2, 9], None), Ok(false));
        send(so, &flow(SADB_X_DELFLOW, ftype, dir, src, dst, 10)).expect("delflow");
        assert_eq!(
            header(&recv(so).expect("the reply")).sadb_msg_errno,
            Errno::ESRCH as u8
        );
        assert_eq!(IPSEC_IN_USE.load(Ordering::Relaxed), 4);
        assert_eq!(spd_dump_len(), 4);

        // SADB_FLUSH: the walk deletes every flow (restarting after each, EAGAIN).
        send(so, &Msg::new(SADB_FLUSH, SADB_SATYPE_UNSPEC, 11).done()).expect("flush");
        assert_eq!(header(&recv(so).expect("the reply")).sadb_msg_errno, 0);
        assert_eq!(IPSEC_IN_USE.load(Ordering::Relaxed), 0);
        assert_eq!(spd_dump_len(), 0);
        assert_eq!(spd(inb, [10, 77, 2, 9], [10, 77, 5, 1], None), Ok(false));
        assert_eq!(spd(out, [10, 77, 4, 8], [10, 77, 2, 9], None), Ok(false));

        // A flow added again after the flush is found again.
        let (ftype, dir, src, dst) = flows[3];
        send(so, &flow(SADB_X_ADDFLOW, ftype, dir, src, dst, 12)).expect("addflow");
        assert_eq!(header(&recv(so).expect("the reply")).sadb_msg_errno, 0);
        assert_eq!(spd(out, [10, 77, 4, 8], [10, 77, 2, 9], None), unreach);

        // Two flows of one key and two masks (10.77.8.0 under /24 and /25), the /25 the more
        // specific. A delete names the flow `rn_match` finds for the key (pfkeyv2_flow's
        // "exact same SPD entry" test), the /25 that heads the key's chain: the /24 cannot be
        // deleted before it (ESRCH, as the C), and can after.
        let pair = [
            (deny, out, [[10, 77, 8, 0], m24], [[10, 77, 2, 0], m24]),
            (
                bypass,
                out,
                [[10, 77, 8, 0], [255, 255, 255, 128]],
                [[10, 77, 2, 0], m24],
            ),
        ];
        let del = |i: usize, seq: u32| {
            let (ftype, dir, src, dst) = pair[i];
            send(so, &flow(SADB_X_DELFLOW, ftype, dir, src, dst, seq)).expect("delflow");
            header(&recv(so).expect("the reply")).sadb_msg_errno
        };
        for (seq, &(ftype, dir, src, dst)) in pair.iter().enumerate() {
            send(
                so,
                &flow(SADB_X_ADDFLOW, ftype, dir, src, dst, 13 + seq as u32),
            )
            .expect("addflow");
            assert_eq!(header(&recv(so).expect("the reply")).sadb_msg_errno, 0);
        }
        assert_eq!(spd(out, [10, 77, 8, 5], [10, 77, 2, 9], None), Ok(false));
        assert_eq!(spd(out, [10, 77, 8, 200], [10, 77, 2, 9], None), unreach);
        assert_eq!(del(0, 15), Errno::ESRCH as u8);
        assert_eq!(del(1, 16), 0);
        assert_eq!(spd(out, [10, 77, 8, 5], [10, 77, 2, 9], None), unreach);
        assert_eq!(del(0, 17), 0);
        assert_eq!(spd(out, [10, 77, 8, 200], [10, 77, 2, 9], None), Ok(false));
        assert_eq!(spd_dump_len(), 1, "the flow added after the flush");

        soclose(so, 0).expect("close");
        teardown();
    }

    /// N8.6d's differential test: this socket (LZ's port, the running one until N8.7) and the
    /// kernel's (`kernel::net::pfkeyv2`) given the same messages, four sockets a side: the same
    /// answer of `write(2)` and the same bytes on every socket. A difference is the C's to
    /// decide. Where the C's bug is mended in the kernel the difference has its own test
    /// ([`two_flows_of_one_address`], [`the_same_dumps`]), which says what each side does;
    /// rows 625, 627 and 628 are about packets, not messages, and are `ip_spd.rs`'s tests'.
    /// Deleted with this file at N8.7.
    mod pfkey_diff {
        use core::cell::RefCell;
        use std::collections::BTreeSet;

        use hal::sync::netlock::{NETLOCK, NetHeld};
        use kernel::net::domain::Domain as _;
        use kernel::net::pf::tag as ktag;
        use kernel::net::pfkeyv2 as native;
        use kernel::net::pfkeyv2_convert as native_convert;
        use kernel::net::pfkeyv2_parsemessage as parser;
        use kernel::net::pfkeyv2_parsemessage::testmsg::{self, Builder, Rng};
        use kernel::net::socket as nsock;
        use kernel::netinet::ip_ipsp as ki;
        use kernel::netinet::ip_ipsp::TDB_POOL;
        use kernel::netinet::ip_spd as kspd;
        use kernel::testutil;
        use sysdefs::net::pfkeyv2::{
            SADB_X_EXT_COUNTER, SADB_X_EXT_DST2, SADB_X_EXT_LIFETIME_LASTUSE, SADB_X_EXT_RDOMAIN,
            SADB_X_EXT_REPLAY, SADB_X_EXT_SA2, SADB_X_EXT_SATYPE2, SADB_X_EXT_TAG,
            SADB_X_EXT_UDPENCAP, SADB_X_SPDDUMP, SadbXRdomain, SadbXReplay, SadbXTag,
        };
        use sysdefs::netinet::in_::IPPROTO_TCP;

        use super::*;
        use crate::kern::proc_glue::BsdProcGlue as G;
        use crate::net::pf_ioctl::{PF_TAG_PL, PF_TAGS};
        use crate::net::pfvar::{PfTagname, pf_pool_init};
        use crate::netinet::ip_ipsp::{tdb_delete, tdb_walk};
        use crate::netinet::ip_spd::ipsp_acquire_sa;

        const TCP: u8 = SADB_X_SATYPE_TCPSIGNATURE;
        const IPIP: u8 = SADB_X_SATYPE_IPIP;

        /// The routing table of each of a side's sockets, each table its own domain.
        const TABLES: [u32; 4] = [0, 0, 0, 1];

        /// What a message comes to: `write(2)`'s answer and what each socket then holds.
        type Outcome = (Result<(), Errno>, [Vec<Vec<u8>>; 4]);

        /// The extensions of the message `m`, each with its type.
        fn exts(m: &[u8]) -> Vec<(u16, &[u8])> {
            let mut v = Vec::new();
            let mut rest = &m[size_of::<SadbMsg>()..];
            while !rest.is_empty() {
                let len = 8 * usize::from(u16::from_ne_bytes([rest[0], rest[1]]));
                let (e, after) = rest.split_at(len);
                v.push((u16::from_ne_bytes([e[2], e[3]]), e));
                rest = after;
            }
            v
        }

        /// The message in `m` that a promiscuous socket got wrapped, or `m` itself.
        fn unwrapped(m: &mut [u8]) -> &mut [u8] {
            let start = if m[1] == SADB_X_PROMISC && m.len() > size_of::<SadbMsg>() {
                size_of::<SadbMsg>()
            } else {
                0
            };
            &mut m[start..]
        }

        /// What the kernel makes of `m`, written on socket `i`, for this side's outcome `b`: the
        /// same but for the rows of [`ANSWERED`], each added to `met`. `k` is the kernel's
        /// outcome, held here to what those rows say of it; what is returned must equal it.
        fn as_answered(
            i: usize,
            m: &[u8],
            b: Outcome,
            k: &Outcome,
            met: &RefCell<BTreeSet<u16>>,
        ) -> Outcome {
            let met = |row: u16| {
                met.borrow_mut().insert(row);
            };
            let Ok(h) = parser::pfkeyv2_parsemessage(m, PID) else {
                return b;
            };
            let (r, mut socks) = b;
            let ty = h.msg().sadb_msg_type;
            match (ty, r) {
                // The state of a reserved SA (782).
                (SADB_GETSPI, Ok(())) => {
                    const STATE: usize = size_of::<SadbMsg>() + offset_of!(SadbSa, sadb_sa_state);
                    for a in socks.iter_mut().flatten().map(|a| unwrapped(a)) {
                        if exts(a).first().is_some_and(|(t, _)| *t == SADB_EXT_SA) {
                            assert_eq!(a[STATE], SADB_SASTATE_MATURE);
                            a[STATE] = SADB_SASTATE_LARVAL;
                            met(782);
                        }
                    }
                }
                // Carried out here too, and its answer held back (780, 781).
                (SADB_ADD | SADB_UPDATE | SADB_GET, Err(Errno::EPERM)) => {
                    met(if ty == SADB_GET { 780 } else { 781 });
                    assert_eq!(k.0, Ok(()));
                    let mut answer = None;
                    for (j, (b, k)) in socks.iter().zip(&k.1).enumerate() {
                        // What was sent before the answer, the request to the promiscuous ones,
                        // then the answer to every socket of the domain.
                        let own = TABLES[j] == TABLES[i];
                        assert_eq!(k.len(), b.len() + usize::from(own), "socket {j}");
                        assert_eq!(k[..b.len()], b[..]);
                        if own {
                            let a = k.last().expect("the answer");
                            assert_eq!(answer.get_or_insert(a), &a);
                        }
                    }
                    let a = answer.expect("the answer");
                    assert_eq!(a[2], 0);
                    let told = exts(a);
                    let has = |t: u16| told.iter().any(|(u, _)| *u == t);
                    if ty == SADB_GET {
                        // The rest of it is what the dumps tell on both sides.
                        assert!(has(SADB_X_EXT_SA2) && has(SADB_X_EXT_DST2));
                        assert!(has(SADB_X_EXT_SATYPE2));
                    } else {
                        // The request without its keys, a new SA's flow masked.
                        let mut sent = exts(m);
                        sent.sort_by_key(|(t, _)| *t);
                        sent.retain(|(t, _)| {
                            ![SADB_EXT_KEY_AUTH, SADB_EXT_KEY_ENCRYPT].contains(t)
                        });
                        assert_eq!(told.len(), sent.len());
                        for ((t, a), (u, e)) in told.iter().zip(&sent) {
                            assert_eq!(t, u);
                            let flow = [SADB_X_EXT_SRC_FLOW, SADB_X_EXT_DST_FLOW].contains(t);
                            assert!(flow || a == e, "extension {t}");
                        }
                    }
                    return k.clone();
                }
                // The end of a dump (783): on both sides one message, the last, is numbered 0
                // there, and it comes alone when no SA was told.
                (SADB_DUMP, Ok(())) => {
                    let told = &k.1[i];
                    let end = told.last().expect("the end");
                    assert_eq!((ends(told), &end[8..12]), (1, &[0; 4][..]));
                    if ends(&socks[i]) == 0 {
                        met(783);
                    }
                    if end.len() == size_of::<SadbMsg>() {
                        // Before it, a promiscuous reader's copy of its own request alone.
                        assert_eq!(told[..told.len() - 1], socks[i][..]);
                        assert!(socks[i].len() <= 1);
                        for (j, (b, k)) in socks.iter_mut().zip(&k.1).enumerate() {
                            if k.len() == b.len() {
                                assert_ne!(j, i);
                                continue;
                            }
                            let mut last = k.last().expect("the end").clone();
                            assert_eq!(*unwrapped(&mut last), end[..], "socket {j}");
                            b.push(k.last().expect("the end").clone());
                        }
                    }
                }
                _ => {}
            }
            (r, socks)
        }

        /// The two sides, their sockets opened by the same process, and the SAs the kernel's
        /// pool lent before.
        struct Pair {
            bsd: [&'static Socket; 4],
            kernel: [nsock::SocketRef<G>; 4],
            nout: u64,
            /// The policies and the acquires the kernel's pools lent before.
            flows: (u64, u64),
            /// The rows of [`ANSWERED`] that its messages met.
            met: RefCell<BTreeSet<u16>>,
        }

        /// The rows that [`mended`] tells.
        const MENDED: [u16; 3] = [911, 912, 913];

        /// The rows that [`as_answered`] tells: decision 68 mends them in the kernel and not
        /// here.
        const ANSWERED: [u16; 4] = [780, 781, 782, 783];

        /// The policies and the acquires the kernel's pools lend.
        fn flows_out() -> (u64, u64) {
            let acquires = kspd::IPSEC_ACQUIRE_POOL.nout();
            (kspd::IPSEC_POLICY_POOL.nout(), acquires)
        }

        impl Pair {
            /// The network with a second routing domain, the kernel's SA tables and policies
            /// empty (this side's are since [`both`], and after each [`Pair::close`]), then the
            /// sockets.
            fn open() -> Pair {
                if !rtable_exists(1) {
                    hal::sync::klock::kernel_lock();
                    kernel::net::rtable::rtable_add(1).expect("a routing table");
                    kernel::net::rtable::rtable_l2set(1, 1, 0);
                    hal::sync::klock::kernel_unlock();
                }
                kspd::spd_test_reset();
                ki::tdb_test_reset();
                native::pfkey_init::<G>();
                native::pfkey_test_reset::<G>();
                let p = Pair {
                    nout: TDB_POOL.nout(),
                    flows: flows_out(),
                    met: RefCell::default(),
                    bsd: TABLES.map(|t| {
                        in_table(t, || {
                            socreate(i32::from(PF_KEY), SOCK_RAW, i32::from(PF_KEY_V2))
                                .expect("bsd's socket")
                        })
                    }),
                    kernel: TABLES.map(|t| in_table(t, native_socket)),
                };
                // Room for any dump: which messages of one a full buffer drops is its order's.
                for so in p.bsd.into_iter().chain(p.kernel.iter().map(|so| &**so)) {
                    nsock::soreserve(so, PFKEYSNDQ, 1 << 17).expect("a longer buffer");
                }
                p
            }

            /// `m` written on socket `i` of each side: the same outcome, which it returns as
            /// this side's messages say it.
            #[track_caller]
            fn send(&self, i: usize, m: &[u8], what: &str) -> Outcome {
                let b = (send(self.bsd[i], m), self.bsd.map(drain));
                let k = (
                    send(&self.kernel[i], m),
                    self.kernel.each_ref().map(|so| drain(so)),
                );
                let said = b.clone();
                let b = as_answered(i, m, b, &k, &self.met);
                assert_eq!(
                    (b.0, b.1.map(settled)),
                    (k.0, k.1.map(settled)),
                    "{what}: {m:02x?} from socket {i}"
                );
                said
            }

            /// `m` written on the first socket of each side, whose answers may differ: what each
            /// `write(2)` or its answer's `sadb_msg_errno` says, this side's first.
            #[track_caller]
            fn apart(&self, m: &[u8]) -> [Result<i32, Errno>; 2] {
                let b = (send(self.bsd[0], m), drain(self.bsd[0]));
                let k = (send(&self.kernel[0], m), drain(&self.kernel[0]));
                for so in &self.bsd[1..] {
                    drain(so);
                }
                for so in &self.kernel[1..] {
                    drain(so);
                }
                [b, k].map(|(r, v)| {
                    assert_eq!(v.len(), usize::from(r.is_ok()));
                    r.map(|()| i32::from(v[0][2]))
                })
            }

            /// The policies of both sides deleted, and their SAs, larval ones too, which no flush
            /// of a type finds; the kernel's pools have every one of their own back.
            fn empty(&self) {
                for rdomain in [0, 1] {
                    net_lock();
                    let r = spd_table_walk(rdomain, pfkeyv2_policy_flush);
                    assert_eq!(r, Ok(()));
                    let r = tdb_walk(rdomain, |tdb, _| {
                        tdb_delete(tdb);
                        Ok(())
                    });
                    net_unlock();
                    assert_eq!(r, Ok(()));
                    let w = NETLOCK.write();
                    let held = NetHeld::of(&w).expect("the net lock");
                    let r = kspd::spd_table_walk(&mut held.writer(), rdomain, |net, ipo| {
                        kspd::ipsec_delete_policy(net, ipo)?;
                        Err(Errno::EAGAIN)
                    });
                    assert_eq!(r, Ok(()));
                    let r = ki::tdb_walk(&mut held.writer(), rdomain, |net, tdb, _| {
                        ki::tdb_delete(net, tdb);
                        Ok(())
                    });
                    assert_eq!(r, Ok(()));
                }
                assert_eq!(TDB_POOL.nout(), self.nout, "an SA is still held");
                assert_eq!(
                    flows_out(),
                    self.flows,
                    "a flow or an acquire is still held"
                );
            }

            /// The SAs deleted and the sockets closed, the registered ones of both sides
            /// counted alike before it. The kernel's collector of identities, a timeout, goes
            /// with its tables.
            fn close(self) {
                self.empty();
                kspd::spd_test_reset();
                ki::tdb_test_reset();
                let (_, registered) = native::pfkeyv2_next_seq();
                let bsd = NREGISTERED.load(Ordering::Relaxed);
                assert_eq!(i64::from(registered), i64::from(bsd));
                for so in self.bsd {
                    assert_eq!(soclose(so, 0), Ok(()));
                }
                for so in &self.kernel {
                    assert_eq!(nsock::soclose(so, 0), Ok(()));
                }
                assert_eq!(native::pfkeyv2_next_seq().1, 0);
            }
        }

        /// The fixture with what the kernel's side and an SA's tag ask for: the kernel's pool
        /// of SAs and both sides' tables of `pf`'s tags.
        fn both() -> Guards {
            let g = setup();
            PF_TAGS.init();
            pf_pool_init::<PfTagname>(&PF_TAG_PL, IPL_SOFTNET, 0, "pftag");
            ktag::pf_tag_init().expect("the kernel's tags");
            ktag::pf_tag_test_reset();
            // Made once for the process: a later call's EBUSY leaves the pool as it is.
            let _ = TDB_POOL.init_recorded(IPL_SOFTNET, 0, "tdb");
            g
        }

        /// `f` as a process of routing table `table`.
        fn in_table<R>(table: u32, f: impl FnOnce() -> R) -> R {
            let p = curproc().expect("the fixture's thread").process();
            let own = p.ps_rtableid.swap(table, Ordering::Relaxed);
            let r = f();
            p.ps_rtableid.store(own, Ordering::Relaxed);
            r
        }

        /// What `socreate` makes of the kernel's protocol, which no domain table names yet.
        fn native_socket() -> nsock::SocketRef<G> {
            let so = nsock::soalloc(
                native::PfkeyDomain::<G>::NEW.protocols()[0],
                M_WAIT,
                nsock::SoInit {
                    so_type: SOCK_RAW,
                    state: SS_PRIV,
                    options: 0,
                    linger: 0,
                    timeo: 0,
                    euid: 0,
                    ruid: 0,
                    egid: 0,
                    rgid: 0,
                    cpid: PID,
                },
            )
            .expect("a socket");
            let mut w = nsock::solock(&so);
            let r = so
                .usrreqs()
                .attach(&so, &mut w, i32::from(PF_KEY_V2), M_WAIT);
            drop(w);
            r.expect("the kernel's socket");
            so
        }

        /// Every message queued on `so`.
        fn drain(so: &Socket) -> Vec<Vec<u8>> {
            let mut v = Vec::new();
            loop {
                match recv(so) {
                    Ok(m) => v.push(m),
                    Err(e) => {
                        assert_eq!(e, Errno::EAGAIN);
                        return v;
                    }
                }
            }
        }

        /// How many of a socket's messages end a dump: the answers numbered 0.
        fn ends(v: &Vec<Vec<u8>>) -> usize {
            v.iter()
                .filter(|m| m[1] == SADB_DUMP && m[8..12] == [0; 4])
                .count()
        }

        /// The messages of a socket without what is each side's own: when an SA was made, read
        /// from the clock twice, and the order of a dump, the hash key's, with the number that
        /// its last message has.
        fn settled(mut v: Vec<Vec<u8>>) -> Vec<Vec<u8>> {
            const HEADER: usize = size_of::<SadbMsg>();
            let mut dump = false;
            for m in &mut v {
                // A promiscuous socket's copy is the message after a header of its own.
                let start = if m[1] == SADB_X_PROMISC { HEADER } else { 0 };
                let Some(m) = m.get_mut(start..).filter(|m| m.len() >= HEADER) else {
                    continue;
                };
                if m[1] != SADB_GET && m[1] != SADB_DUMP {
                    continue;
                }
                if m[1] == SADB_DUMP {
                    dump = true;
                    m[8..12].fill(0);
                }
                let mut at = HEADER;
                while let Some(e) = m.get(at..at + 4) {
                    let len = usize::from(u16::from_ne_bytes([e[0], e[1]])) * 8;
                    if u16::from_ne_bytes([e[2], e[3]]) == SADB_EXT_LIFETIME_CURRENT {
                        let made = at + offset_of!(SadbLifetime, sadb_lifetime_addtime);
                        m[made..made + 8].fill(0);
                    }
                    assert_ne!(len, 0, "an extension of no length");
                    at += len;
                }
            }
            if dump {
                v.sort_unstable();
            }
            v
        }

        /// Whether an update would give an SA the destination of another one of its number and
        /// protocol, which the C does not look at and the kernel refuses (OPENBSD_BUGS row 785,
        /// [`an_update_onto_another_sa`]). Which of the two a later request finds here is then
        /// their order in a chain, which a rehash turns round when its random key has it run.
        fn makes_a_twin(h: &parser::Headers<'_>) -> bool {
            let (Some(sa), Some(to)) =
                (h.sa(parser::SaSlot::Sa), h.address(parser::AddrSlot::Proxy))
            else {
                return false;
            };
            let from = h.address(parser::AddrSlot::Dst).expect("a destination");
            if h.msg().sadb_msg_type != SADB_UPDATE || from.sockaddr() == to.sockaddr() {
                return false;
            }
            let mut dst = SockaddrUnion::default();
            native_convert::import_address(&mut dst, &to);
            net_lock();
            let there = [0, 1].into_iter().any(|rdomain| {
                [IPPROTO_IPIP, IPPROTO_TCP, IPPROTO_ESP]
                    .into_iter()
                    .any(|proto| {
                        let tdb = gettdb(rdomain, sa.sadb_sa_spi, &dst, proto as u8);
                        tdb_unref(tdb);
                        tdb.is_some()
                    })
            });
            net_unlock();
            there
        }

        /// The row of OPENBSD_BUGS that `h`, written on socket `i`, meets among the ones of the
        /// flows that decision 69 mends in the kernel and not here; the flows are the same on
        /// both sides before it. A static request that changes a flow leaves it static there
        /// (911); a wrong one leaves it as it was (912); one of no address family is refused
        /// (913).
        fn mended(i: usize, h: &parser::Headers<'_>) -> Option<u16> {
            let ftype = h.protocol(parser::ProtocolSlot::FlowType)?;
            if !(1..=2).contains(&ftype.sadb_protocol_direction) {
                return None;
            }
            let flow = native_convert::import_flow(h).ok()??;
            if flow.flow.sen_type() == 0 {
                return Some(913);
            }
            if h.msg().sadb_msg_type != SADB_X_ADDFLOW {
                return None;
            }
            let rdomain = h
                .rdomain()
                .map_or(TABLES[i], |r| r.sadb_x_rdomain_dom1.into());
            let shared = NETLOCK.read();
            let held = NetHeld::of(&shared).expect("the net lock");
            let net = held.reader();
            let ipo = kspd::spd_table_get(&net, rdomain)?
                .lookup(flow.flow.as_bytes(), Some(flow.flowmask.as_bytes()))?;
            let is_static = ftype.sadb_protocol_flags & SADB_X_POLICYFLAGS_POLICY != 0;
            if ipo.n.get(&net).ipo_flags & IPSP_POLICY_STATIC != 0 && !is_static {
                return None;
            }
            let ids = [parser::IdentSlot::Src, parser::IdentSlot::Dst].map(|s| h.ident(s));
            let nobody = ids.iter().all(Option::is_some)
                && ids.iter().flatten().any(|id| id.ident_type() == 0);
            if !(1..=6).contains(&ftype.sadb_protocol_proto) || nobody {
                return Some(912);
            }
            is_static.then_some(911)
        }

        /// Whether the two copies should answer `m`, written on socket `i`, alike: not when the
        /// SPI is drawn at random, when two SAs would have one name ([`makes_a_twin`]), or when
        /// the C's bug is mended here (OPENBSD_BUGS rows 583, a lifetime that stops the
        /// kernel, 631, a tag's name without its end, and 784, an SA given an interface while it
        /// is on the tables, which damages this side's; the flows that row 791 is about have a
        /// test of their own, [`two_flows_of_one_address`], and no generated message makes one;
        /// those of [`mended`] have theirs too, and
        /// [`the_same_answers_to_generated_messages`] counts the ones it leaves out).
        fn comparable(i: usize, m: &[u8]) -> bool {
            let Ok(h) = parser::pfkeyv2_parsemessage(m, PID) else {
                return true;
            };
            let no_table = |t: u16| !rtable_exists(t.into());
            if h.rdomain()
                .is_some_and(|r| no_table(r.sadb_x_rdomain_dom1) || no_table(r.sadb_x_rdomain_dom2))
            {
                return true;
            }
            match h.msg().sadb_msg_type {
                SADB_REGISTER | SADB_ACQUIRE | SADB_EXPIRE | SADB_X_PROMISC | SADB_X_SPDDUMP
                | SADB_DELETE | SADB_GET | SADB_DUMP | SADB_X_GRPSPIS | SADB_FLUSH
                | SADB_X_ASKPOLICY => true,
                SADB_X_ADDFLOW | SADB_X_DELFLOW => mended(i, &h).is_none(),
                SADB_GETSPI => h.spirange().is_some_and(|s| {
                    let (min, max) = (s.sadb_spirange_min, s.sadb_spirange_max);
                    min > max || min.max(256) >= max
                }),
                SADB_ADD | SADB_UPDATE => {
                    let bounds = [parser::LifetimeSlot::Hard, parser::LifetimeSlot::Soft];
                    (h.msg().sadb_msg_type == SADB_ADD || h.iface().is_none())
                        && !makes_a_twin(&h)
                        && h.tag().is_none_or(|name| name.contains(&0))
                        && bounds.iter().all(|&l| {
                            h.lifetime(l)
                                .is_none_or(|l| l.sadb_lifetime_addtime as i32 >= 0)
                        })
                }
                _ => false,
            }
        }

        /// A valid message that is about no SA and no policy, of any SA type and number: the
        /// extensions it must have and some that it may.
        fn handled(r: &mut Rng) -> Vec<u8> {
            let types = [SADB_REGISTER, SADB_ACQUIRE, SADB_EXPIRE, SADB_X_PROMISC];
            let ty = types[r.below(4) as usize];
            let satype = r.byte();
            let seq = r.next_u64() as u32;
            let mut b = Builder::new(ty, satype, PID).msg(|m| m.sadb_msg_seq = seq);
            for t in 1..=SADB_EXT_MAX as u16 {
                let has = |of: &[u64]| of[usize::from(ty)] >> t & 1 != 0;
                if has(&parser::SADB_EXTS_REQUIRED_IN)
                    || has(&parser::SADB_EXTS_ALLOWED_IN) && r.one_in(2)
                {
                    b = testmsg::valid_ext(r, b, t, ty, satype);
                }
            }
            b.build()
        }

        /// Address extension `t` of one of three addresses, an IPv6 one among them.
        fn addressed(r: &mut Rng, b: Builder, t: u16) -> Builder {
            let hdr = SadbAddress::default();
            match r.below(3) as u32 {
                0 => {
                    let mut a = testmsg::sin6(r, t);
                    a.sin6_addr.s6_addr = [0xfd; 16];
                    a.sin6_scope_id = 0;
                    b.ext(t, &hdr, &testmsg::pod_bytes(&a))
                }
                n => {
                    let mut a = testmsg::sin(r, t);
                    a.sin_addr.s_addr = htonl(0x0a00_0000 + n);
                    b.ext(t, &hdr, &testmsg::pod_bytes(&a))
                }
            }
        }

        /// A request about one of a few SAs, so that those of a run meet the SAs of the ones
        /// before: two numbers, three addresses, the routing domains 0 and 1.
        fn about_an_sa(r: &mut Rng) -> Vec<u8> {
            const REQUESTS: [u8; 16] = [
                SADB_GETSPI,
                SADB_GETSPI,
                SADB_ADD,
                SADB_ADD,
                SADB_ADD,
                SADB_ADD,
                SADB_UPDATE,
                SADB_UPDATE,
                SADB_UPDATE,
                SADB_DELETE,
                SADB_GET,
                SADB_GET,
                SADB_FLUSH,
                SADB_DUMP,
                SADB_X_GRPSPIS,
                SADB_X_GRPSPIS,
            ];
            const ESP: u8 = SADB_SATYPE_ESP;
            const AH: u8 = SADB_SATYPE_AH;
            const SATYPES: [u8; 8] = [TCP, TCP, AH, ESP, ESP, IPIP, IPIP, 3];
            // `SADB_*AALG_*` and the bits of its key, `SADB_*EALG_*` and those of its own.
            const ALGS: [(u8, u16, u8, u16); 8] = [
                (3, 160, 12, 128),
                (5, 256, 12, 256),
                (7, 512, 13, 160),
                (2, 128, 3, 192),
                (8, 160, 6, 128),
                (6, 384, 7, 448),
                (0, 0, 20, 288),
                (0, 0, 22, 288),
            ];
            const ANY: [u8; 4] = [AH, AH, SADB_X_SATYPE_IPCOMP, 0];
            let ty = REQUESTS[r.below(16) as usize];
            let satype = if r.one_in(16) {
                ANY[r.below(4) as usize]
            } else {
                SATYPES[r.below(8) as usize]
            };
            let seq = r.next_u64() as u32;
            let has = |of: &[u64], t: u16| of[usize::from(ty)] >> t & 1 != 0;
            let (flow, flow6) = (r.one_in(4), r.one_in(4));
            // Most of the new ESP and AH SAs have algorithms with their own keys (AH's encrypts
            // nothing); the others are refused.
            let algs = ([ESP, AH].contains(&satype) && !r.one_in(8)).then(|| {
                let (auth, bits, encrypt, key) = ALGS[r.below(8) as usize];
                if satype == ESP {
                    (auth, bits, encrypt, key)
                } else {
                    (auth, bits, 0, 0)
                }
            });
            let mut b = Builder::new(ty, satype, PID).msg(|m| m.sadb_msg_seq = seq);
            for t in 1..=SADB_EXT_MAX as u16 {
                let odds = match t {
                    // Most of a flow, or none of it.
                    SADB_X_EXT_SRC_MASK..=SADB_X_EXT_DST_FLOW if flow => 1,
                    SADB_X_EXT_SRC_MASK..=SADB_X_EXT_DST_FLOW => 0,
                    SADB_EXT_KEY_AUTH | SADB_EXT_KEY_ENCRYPT if algs.is_some() => {
                        let (_, auth, _, encrypt) = algs.unwrap_or_default();
                        let bits = if t == SADB_EXT_KEY_AUTH {
                            auth
                        } else {
                            encrypt
                        };
                        // A mature SA's update may have none.
                        let wanted = bits != 0 && (ty == SADB_ADD || r.one_in(2));
                        u64::from(wanted)
                    }
                    SADB_EXT_KEY_AUTH if ty == SADB_ADD => 1,
                    // What refuses the request, or here its answer (OPENBSD_BUGS row 781).
                    SADB_X_EXT_LIFETIME_LASTUSE
                    | SADB_X_EXT_REPLAY
                    | SADB_X_EXT_COUNTER
                    | SADB_X_EXT_UDPENCAP => 24,
                    SADB_EXT_IDENTITY_SRC | SADB_EXT_IDENTITY_DST => 6,
                    _ => 3,
                };
                let may = has(&parser::SADB_EXTS_ALLOWED_IN, t);
                if !(has(&parser::SADB_EXTS_REQUIRED_IN, t) || may && odds != 0 && r.one_in(odds)) {
                    continue;
                }
                b = match t {
                    SADB_EXT_SA | SADB_X_EXT_SA2 => {
                        let mut sa = testmsg::sa(r, ty);
                        sa.sadb_sa_spi = htonl(0x1000 + r.below(2) as u32);
                        if let Some((auth, _, encrypt, _)) = algs {
                            (sa.sadb_sa_auth, sa.sadb_sa_encrypt) = (auth, encrypt);
                        }
                        b.ext(t, &sa, &[])
                    }
                    SADB_EXT_ADDRESS_SRC
                    | SADB_EXT_ADDRESS_DST
                    | SADB_EXT_ADDRESS_PROXY
                    | SADB_X_EXT_DST2 => addressed(r, b, t),
                    SADB_X_EXT_SRC_MASK | SADB_X_EXT_DST_MASK | SADB_X_EXT_SRC_FLOW
                    | SADB_X_EXT_DST_FLOW => {
                        let a = if flow6 {
                            testmsg::pod_bytes(&testmsg::sin6(r, t))
                        } else {
                            testmsg::pod_bytes(&testmsg::sin(r, t))
                        };
                        b.ext(t, &SadbAddress::default(), &a)
                    }
                    SADB_EXT_LIFETIME_CURRENT | SADB_EXT_LIFETIME_HARD | SADB_EXT_LIFETIME_SOFT => {
                        let mut some = || if r.one_in(2) { 0 } else { r.below(1 << 31) };
                        let l = SadbLifetime {
                            sadb_lifetime_allocations: some() as u32,
                            sadb_lifetime_bytes: some() << 8,
                            sadb_lifetime_addtime: some(),
                            sadb_lifetime_usetime: some(),
                            ..SadbLifetime::default()
                        };
                        b.ext(t, &l, &[])
                    }
                    SADB_EXT_KEY_AUTH | SADB_EXT_KEY_ENCRYPT if algs.is_some() => {
                        let (_, auth, _, encrypt) = algs.unwrap_or_default();
                        let bits = if t == SADB_EXT_KEY_AUTH {
                            auth
                        } else {
                            encrypt
                        };
                        let key = SadbKey {
                            sadb_key_bits: bits,
                            ..SadbKey::default()
                        };
                        b.ext(t, &key, &r.bytes(usize::from(bits) / 8))
                    }
                    SADB_EXT_KEY_AUTH if !r.one_in(8) => {
                        let key = SadbKey {
                            sadb_key_bits: 128,
                            ..SadbKey::default()
                        };
                        b.ext(t, &key, &r.bytes(16))
                    }
                    SADB_EXT_SPIRANGE => {
                        let spi = 0x1000 + r.below(2) as u32;
                        let (min, max) =
                            [(spi, spi), (spi, spi), (spi, 1), (0, 255)][r.below(4) as usize];
                        let s = SadbSpirange {
                            sadb_spirange_min: min,
                            sadb_spirange_max: max,
                            ..SadbSpirange::default()
                        };
                        b.ext(t, &s, &[])
                    }
                    SADB_X_EXT_SATYPE2 => {
                        let p = SadbProtocol {
                            sadb_protocol_proto: SATYPES[r.below(8) as usize],
                            ..SadbProtocol::default()
                        };
                        b.ext(t, &p, &[])
                    }
                    SADB_X_EXT_RDOMAIN => {
                        let d = SadbXRdomain {
                            sadb_x_rdomain_dom1: r.below(2) as u16,
                            sadb_x_rdomain_dom2: r.below(2) as u16,
                            ..SadbXRdomain::default()
                        };
                        b.ext(t, &d, &[])
                    }
                    SADB_X_EXT_TAG => {
                        let name = [&b"in\0\0\0\0\0\0"[..], b"\0nothing", b"a longer name\0\0\0"]
                            [r.below(3) as usize];
                        let tag = SadbXTag {
                            sadb_x_tag_taglen: name.len() as u32,
                            ..SadbXTag::default()
                        };
                        b.ext(t, &tag, name)
                    }
                    _ => testmsg::valid_ext(r, b, t, ty, satype),
                };
            }
            b.build()
        }

        /// A flow as a message names it: `ftype`, `dir` and `flags` of its flow type extension,
        /// the transport protocol, and its networks, of `len` bytes of 10.1.x.0 and 10.2.x.0 (or
        /// of 2001:db8:1:: and 2001:db8:2::), `x` the number `net`.
        #[derive(Clone, Copy)]
        struct AFlow {
            ftype: u8,
            dir: u8,
            flags: u8,
            proto: u8,
            v6: bool,
            net: u8,
            len: usize,
            /// Its addresses are of family 0.
            none: bool,
        }

        impl AFlow {
            /// The flow out of type use between 10.1.0.0 and 10.2.0.0, two networks of `len`
            /// bytes.
            const fn of(len: usize) -> AFlow {
                AFlow {
                    ftype: 1,
                    dir: IPSP_DIRECTION_OUT,
                    flags: 0,
                    proto: 0,
                    v6: false,
                    net: 0,
                    len,
                    none: false,
                }
            }

            /// The extension's socket address for the network `side`, 0 for its mask.
            fn sockaddr(&self, side: u8) -> Vec<u8> {
                if self.none {
                    return vec![0; 16];
                }
                let mut a = [0; 16];
                if side == 0 {
                    a[..self.len].fill(0xff);
                } else if self.v6 {
                    a[..6].copy_from_slice(&[0x20, 1, 0xd, 0xb8, self.net, side]);
                } else {
                    a[..3].copy_from_slice(&[10, side, self.net]);
                }
                if self.v6 {
                    testmsg::pod_bytes(&SockaddrIn6 {
                        sin6_len: 28,
                        sin6_family: AF_INET6,
                        sin6_addr: In6Addr::new(a),
                        ..SockaddrIn6::default()
                    })
                } else {
                    testmsg::pod_bytes(&sin([a[0], a[1], a[2], a[3]]))
                }
            }

            /// Its six extensions after those of `b`.
            fn on(&self, mut b: Builder) -> Builder {
                let transport = SadbProtocol {
                    sadb_protocol_proto: self.proto,
                    ..SadbProtocol::default()
                };
                let ftype = SadbProtocol {
                    sadb_protocol_proto: self.ftype,
                    sadb_protocol_direction: self.dir,
                    sadb_protocol_flags: self.flags,
                    ..SadbProtocol::default()
                };
                for t in [SADB_X_EXT_SRC_MASK, SADB_X_EXT_DST_MASK] {
                    b = b.ext(t, &SadbAddress::default(), &self.sockaddr(0));
                }
                b = b.ext(SADB_X_EXT_PROTOCOL, &transport, &[]);
                b = b.ext(SADB_X_EXT_FLOW_TYPE, &ftype, &[]);
                for (t, side) in [(SADB_X_EXT_SRC_FLOW, 1), (SADB_X_EXT_DST_FLOW, 2)] {
                    b = b.ext(t, &SadbAddress::default(), &self.sockaddr(side));
                }
                b
            }
        }

        /// A request about one of a few flows, with what it may have besides. A number of the
        /// networks has one length of mask, so that no two flows have one address
        /// (OPENBSD_BUGS row 791).
        fn about_a_flow(r: &mut Rng) -> Vec<u8> {
            let ty = [SADB_X_ADDFLOW, SADB_X_DELFLOW][r.below(2) as usize];
            let satype = [
                0,
                SADB_SATYPE_ESP,
                SADB_SATYPE_AH,
                IPIP,
                SADB_X_SATYPE_IPCOMP,
                TCP,
            ][r.below(6) as usize];
            let seq = r.next_u64() as u32;
            let v6 = r.one_in(3);
            let net = r.below(2) as u8;
            let flow = AFlow {
                ftype: if r.one_in(12) {
                    r.byte()
                } else {
                    1 + r.below(6) as u8
                },
                dir: if r.one_in(16) {
                    r.byte()
                } else {
                    1 + r.below(2) as u8
                },
                flags: u8::from(r.one_in(6)) * SADB_X_POLICYFLAGS_POLICY,
                proto: 17 * r.below(2) as u8,
                v6,
                net,
                len: usize::from(net) + if v6 { 6 } else { 2 },
                none: satype == TCP && r.one_in(4),
            };
            let mut b = Builder::new(ty, satype, PID).msg(|m| m.sadb_msg_seq = seq);
            for t in [SADB_EXT_ADDRESS_SRC, SADB_EXT_ADDRESS_DST] {
                if r.one_in(2) {
                    b = addressed(r, b, t);
                }
            }
            if r.one_in(3) {
                for t in [SADB_EXT_IDENTITY_SRC, SADB_EXT_IDENTITY_DST] {
                    b = testmsg::valid_ext(r, b, t, ty, satype);
                }
            }
            b = flow.on(b);
            if r.one_in(3) {
                let d = SadbXRdomain {
                    sadb_x_rdomain_dom1: r.below(2) as u16,
                    ..SadbXRdomain::default()
                };
                b = b.ext(SADB_X_EXT_RDOMAIN, &d, &[]);
            }
            b.build()
        }

        #[test]
        fn the_same_answers_to_the_tables() {
            let _g = both();
            let p = Pair::open();
            let new = |ty: u8, satype: u8| Builder::new(ty, satype, PID);
            let count = |o: &Outcome| o.1.each_ref().map(Vec::len);

            // Every SA type a socket may register for, the promiscuous flag on and off, from
            // each socket in turn.
            for satype in 0..=u8::MAX {
                let i = usize::from(satype) % 4;
                let o = p.send(i, &new(SADB_REGISTER, satype).build(), "register");
                assert_eq!(o.0, Ok(()));
                assert_eq!(count(&o), if i == 3 { [0, 0, 0, 1] } else { [1, 1, 1, 0] });
            }
            // This copy keeps the types modulo 32 (OPENBSD_BUGS row 618); the kernel's bits
            // are its own test's.
            for (i, so) in p.bsd.iter().enumerate() {
                let kp = sotokeycb(so).expect("a control block");
                assert_eq!(kp.kcb_reg.load(Ordering::Relaxed), 0x1111_1111 << i);
            }
            for (i, satype) in [(2, 1), (3, 9), (2, 1), (0, 1), (0, 0), (0, 0), (1, 0)] {
                let o = p.send(i, &new(SADB_X_PROMISC, satype).build(), "promisc");
                assert_eq!(o.0, Ok(()));
            }

            // Sockets 2 and 3 are promiscuous from here on.
            let o = p.send(0, &new(SADB_ACQUIRE, SADB_SATYPE_ESP).build(), "acquire");
            assert_eq!((o.0, count(&o)), (Ok(()), [1, 1, 2, 0]));
            let o = p.send(3, &new(SADB_ACQUIRE, 0).build(), "acquire");
            assert_eq!((o.0, count(&o)), (Ok(()), [0, 0, 0, 2]));
            let o = p.send(0, &new(SADB_X_SPDDUMP, 0).build(), "spddump");
            assert_eq!((o.0, count(&o)), (Err(Errno::EINVAL), [0, 0, 1, 0]));
            let inner = new(SADB_ACQUIRE, 0).build();
            let o = p.send(0, &new(SADB_X_PROMISC, 0).raw(&inner).build(), "relay");
            assert_eq!((o.0, count(&o)), (Err(Errno::EINVAL), [0; 4]));

            // A routing table that does not exist, in every message that may name one.
            let mut r = Rng(0x6d);
            for ty in 1..=SADB_X_SPDDUMP {
                let bits = |t: u16, of: &[u64]| of[usize::from(ty)] >> t & 1 != 0;
                if !bits(SADB_X_EXT_RDOMAIN, &parser::SADB_EXTS_ALLOWED_IN) {
                    continue;
                }
                for (dom1, dom2) in [(2, 0), (0, 2), (1, u16::MAX)] {
                    let mut b = new(ty, SADB_SATYPE_ESP);
                    for t in (1..=SADB_EXT_MAX as u16)
                        .filter(|&t| bits(t, &parser::SADB_EXTS_REQUIRED_IN))
                    {
                        b = testmsg::valid_ext(&mut r, b, t, ty, SADB_SATYPE_ESP);
                    }
                    let x = SadbXRdomain {
                        sadb_x_rdomain_dom1: dom1,
                        sadb_x_rdomain_dom2: dom2,
                        ..SadbXRdomain::default()
                    };
                    let m = b.ext(SADB_X_EXT_RDOMAIN, &x, &[]).build();
                    let o = p.send(1, &m, "no such table");
                    assert_eq!((o.0, count(&o)), (Err(Errno::EINVAL), [0, 0, 1, 0]), "{ty}");
                }
            }

            // The parser's refusals, and the lengths before it.
            for (name, mut m, _) in testmsg::check_table() {
                testmsg::repid(&mut m, PID);
                let o = p.send(0, &m, name);
                assert_eq!((o.0, count(&o)), (Err(Errno::EINVAL), [0; 4]), "{name}");
            }
            for (len, e) in [
                (0, Errno::EINVAL),
                (4096, Errno::EINVAL),
                (4097, Errno::EMSGSIZE),
                (8192, Errno::EMSGSIZE),
                (8193, Errno::EMSGSIZE),
            ] {
                let o = p.send(0, &vec![0; len], "a length");
                assert_eq!((o.0, count(&o)), (Err(e), [0; 4]), "{len}");
            }
            p.close();
            teardown();
        }

        /// The life of a few SAs, request by request, with what each comes to on both sides.
        #[test]
        fn the_same_answers_about_sas() {
            let _g = both();
            let p = Pair::open();
            let mut r = Rng(0x5a);
            const A: u32 = 0x0a00_0001;
            const B: u32 = 0x0a00_0002;
            let new = |ty: u8, satype: u8| Builder::new(ty, satype, PID);
            let addr = |r: &mut Rng, b: Builder, t: u16, a: u32| {
                let mut sin = testmsg::sin(r, t);
                sin.sin_addr.s_addr = htonl(a);
                b.ext(t, &SadbAddress::default(), &testmsg::pod_bytes(&sin))
            };
            let sa = |b: Builder, t: u16, spi: u32| {
                let sa = SadbSa {
                    sadb_sa_spi: htonl(spi),
                    sadb_sa_state: SADB_SASTATE_MATURE,
                    sadb_sa_replay: 64,
                    ..SadbSa::default()
                };
                b.ext(t, &sa, &[])
            };
            let key = |b: Builder| {
                let k = SadbKey {
                    sadb_key_bits: 128,
                    ..SadbKey::default()
                };
                b.ext(SADB_EXT_KEY_AUTH, &k, &[0x5c; 16])
            };
            let spi = |b: Builder, min: u32, max: u32| {
                let s = SadbSpirange {
                    sadb_spirange_min: min,
                    sadb_spirange_max: max,
                    ..SadbSpirange::default()
                };
                b.ext(SADB_EXT_SPIRANGE, &s, &[])
            };
            // A request from socket 0: what `write(2)` says, then the error in the answer, or
            // how many messages the socket got.
            let ask = |b: Builder, what: &str| {
                let m = b.build();
                let o = p.send(0, &m, what);
                o.0?;
                match o.1[0].iter().find(|a| a[1] == m[1] && a[2] != 0) {
                    Some(a) => Ok((i32::from(a[2]), 0)),
                    None => Ok((0, o.1[0].len())),
                }
            };
            let of = |r: &mut Rng, ty: u8, satype: u8, n: u32| {
                addr(
                    r,
                    sa(new(ty, satype), SADB_EXT_SA, n),
                    SADB_EXT_ADDRESS_DST,
                    B,
                )
            };
            let done = Ok((0, 1));
            let says = |e: Errno| Ok((e as i32, 0));

            for satype in [
                TCP,
                IPIP,
                SADB_SATYPE_ESP,
                SADB_SATYPE_AH,
                SADB_X_SATYPE_IPCOMP,
                3,
            ] {
                let mut reserve = |min: u32, max: u32| {
                    let b = addr(&mut r, new(SADB_GETSPI, satype), SADB_EXT_ADDRESS_SRC, A);
                    let b = addr(&mut r, b, SADB_EXT_ADDRESS_DST, B);
                    ask(spi(b, min, max), "an SPI")
                };
                // IPComp is off as the kernel boots, and type 3 has no SAs.
                if satype == 3 || satype == SADB_X_SATYPE_IPCOMP {
                    assert_eq!(reserve(0x1000, 0x1000), says(Errno::EOPNOTSUPP));
                    continue;
                }
                assert_eq!(reserve(0x1000, 0x1000), done);
                assert_eq!(reserve(0x1000, 0x1000), says(Errno::EEXIST));
                assert_eq!(reserve(0x1000, 1), Err(Errno::EINVAL));
                assert_eq!(reserve(0, 255), Err(Errno::EINVAL));
            }
            // A larval SA filled in, with the interface that a mature one may not be given (row
            // 784), changed, read, and refused another key.
            let iface = SadbXIface {
                sadb_x_iface_unit: 4,
                sadb_x_iface_direction: IPSP_DIRECTION_OUT,
                ..SadbXIface::default()
            };
            for satype in [TCP, IPIP] {
                let b = of(&mut r, SADB_UPDATE, satype, 0x1000);
                let b = key(addr(&mut r, b, SADB_EXT_ADDRESS_SRC, A));
                let b = b.ext(SADB_X_EXT_IFACE, &iface, &[]);
                assert_eq!(ask(b, "a reserved SA's update"), done);
                assert_eq!(ask(of(&mut r, SADB_GET, satype, 0x1000), "a get"), done);
                let l = SadbLifetime {
                    sadb_lifetime_addtime: 3600,
                    ..SadbLifetime::default()
                };
                let b = of(&mut r, SADB_UPDATE, satype, 0x1000);
                let b = addr(&mut r, b, SADB_EXT_ADDRESS_SRC, A);
                let b = b.ext(SADB_EXT_LIFETIME_HARD, &l, &[]);
                assert_eq!(ask(b, "a mature SA's update"), done);
                let b = of(&mut r, SADB_UPDATE, satype, 0x1000);
                let b = key(addr(&mut r, b, SADB_EXT_ADDRESS_SRC, A));
                assert_eq!(ask(b, "another key"), Err(Errno::EINVAL));
                assert_eq!(ask(of(&mut r, SADB_GET, satype, 0x1000), "a get"), done);

                let b = key(of(&mut r, SADB_ADD, satype, 0x1000));
                assert_eq!(ask(b, "an SA there is"), says(Errno::EEXIST));
                let b = key(of(&mut r, SADB_ADD, satype, 0x1001));
                assert_eq!(ask(b, "a new SA"), done);
            }
            // Installed, though this side's write says it is not allowed (OPENBSD_BUGS row 781).
            let b = key(of(&mut r, SADB_ADD, TCP, 0x1002));
            let b = b.ext(SADB_X_EXT_REPLAY, &SadbXReplay::default(), &[]);
            assert_eq!(ask(b, "an SA with a counter"), Err(Errno::EPERM));
            assert_eq!(ask(of(&mut r, SADB_GET, TCP, 0x1002), "a get"), done);

            // Bundled, once more, in a circle; a bundled SA is not read here (row 780).
            let mut bundle = |n: u32, m: u32| {
                let b = sa(of(&mut r, SADB_X_GRPSPIS, IPIP, n), SADB_X_EXT_SA2, m);
                let b = addr(&mut r, b, SADB_X_EXT_DST2, B);
                let p = SadbProtocol {
                    sadb_protocol_proto: TCP,
                    ..SadbProtocol::default()
                };
                ask(b.ext(SADB_X_EXT_SATYPE2, &p, &[]), "a bundle")
            };
            assert_eq!(bundle(0x1000, 0x1000), done);
            assert_eq!(bundle(0x1000, 0x1001), done);
            assert_eq!(bundle(0x1001, 0x1001), done);
            assert_eq!(bundle(0x1003, 0x1001), says(Errno::ESRCH));
            assert_eq!(bundle(0x1000, 0x1003), says(Errno::ESRCH));
            let b = of(&mut r, SADB_GET, IPIP, 0x1001);
            assert_eq!(ask(b, "a bundled SA"), Err(Errno::EPERM));

            // Seven SAs, a message each and the last numbered 0; then those of a type alone.
            let o = p.send(0, &new(SADB_DUMP, 0).build(), "a dump");
            assert_eq!((o.0, o.1[0].len(), ends(&o.1[0])), (Ok(()), 7, 1));
            assert_eq!(o.1[1..].iter().map(Vec::len).sum::<usize>(), 0);
            assert_eq!(ask(new(SADB_DUMP, TCP), "the TCP signatures"), Ok((0, 3)));
            assert_eq!(ask(new(SADB_FLUSH, IPIP), "a flush"), done);
            assert_eq!(ask(new(SADB_DUMP, IPIP), "nothing left"), Ok((0, 0)));
            assert_eq!(ask(of(&mut r, SADB_GET, TCP, 0x1001), "a get"), done);
            for e in [done, says(Errno::ESRCH)] {
                assert_eq!(ask(of(&mut r, SADB_DELETE, TCP, 0x1001), "a delete"), e);
            }
            // Another domain's requests do not find them.
            let o = p.send(3, &of(&mut r, SADB_GET, TCP, 0x1000).build(), "a get");
            assert_eq!((o.0, o.1[3][0][2]), (Ok(()), Errno::ESRCH as u8));
            assert!(p.met.borrow().iter().eq(&ANSWERED), "{:?}", p.met);
            p.close();
            teardown();
        }

        /// An SA moved to where another one has its number and its protocol: two of one name
        /// here, a refusal in the kernel (OPENBSD_BUGS row 785).
        #[test]
        fn an_update_onto_another_sa() {
            let _g = both();
            let p = Pair::open();
            let sa = |ty: u8, spi: u32, dst: u8, proxy: Option<u8>| {
                let sa = SadbSa {
                    sadb_sa_spi: htonl(spi),
                    sadb_sa_state: SADB_SASTATE_MATURE,
                    ..SadbSa::default()
                };
                let to = |a: u8| testmsg::pod_bytes(&sin([10, 0, 0, a]));
                let mut b = Builder::new(ty, IPIP, PID).ext(SADB_EXT_SA, &sa, &[]);
                if ty == SADB_UPDATE {
                    b = b.ext(SADB_EXT_ADDRESS_SRC, &SadbAddress::default(), &to(9));
                }
                b = b.ext(SADB_EXT_ADDRESS_DST, &SadbAddress::default(), &to(dst));
                if let Some(a) = proxy {
                    b = b.ext(SADB_EXT_ADDRESS_PROXY, &SadbAddress::default(), &to(a));
                }
                b.build()
            };
            for (spi, dst) in [(0x1000, 1), (0x1000, 2), (0x1001, 3)] {
                let o = p.send(0, &sa(SADB_ADD, spi, dst, None), "a new SA");
                assert_eq!((o.0, o.1[0][0][2]), (Ok(()), 0));
            }
            let there = Errno::EEXIST as i32;
            let moved = p.apart(&sa(SADB_UPDATE, 0x1000, 1, Some(2)));
            assert_eq!(moved, [Ok(0), Ok(there)]);
            // The kernel's is where it was; this side's first one is not.
            let gone = Errno::ESRCH as i32;
            let read = p.apart(&sa(SADB_GET, 0x1000, 1, None));
            assert_eq!(read, [Ok(gone), Ok(0)]);
            // Another number, or the SA's own destination, on both.
            let o = p.send(0, &sa(SADB_UPDATE, 0x1001, 3, Some(1)), "a free name");
            assert_eq!((o.0, o.1[0][0][2]), (Ok(()), 0));
            let o = p.send(0, &sa(SADB_UPDATE, 0x1001, 1, Some(1)), "its own name");
            assert_eq!((o.0, o.1[0][0][2]), (Ok(()), 0));
            p.close();
            teardown();
        }

        /// The dump of the flows of domain 0 on each side, whole: this side's and the kernel's.
        fn spd_dumps() -> [Vec<u8>; 2] {
            [0, 1].map(|side| {
                let (r, len) = dump(side, &[NET_KEY_SPD_DUMP], None);
                assert_eq!(r, Ok(()));
                assert_eq!(dump(side, &[NET_KEY_SPD_DUMP], Some(len)), (Ok(()), len));
                testutil::user_bytes(UDUMP, len).expect("the dump")
            })
        }

        /// Where a dump is written.
        const UDUMP: usize = testutil::USER_BASE + 0x2_8000;

        /// `sysctl(2)` below `net.key` on a side (0 is this one, 1 the kernel's) with `room`
        /// bytes at [`UDUMP`], or none: the answer and `*oldlenp` after it.
        fn dump(side: usize, name: &[i32], room: Option<usize>) -> (Result<(), Errno>, usize) {
            let mut len = room.unwrap_or(77);
            let oldp = room.map_or(0, |_| UDUMP);
            let r = if side == 0 {
                pfkeyv2_sysctl(name, oldp, &mut len, 0, 0)
            } else {
                let mut req = kernel::base::sysctl::SysctlReq {
                    oldp,
                    oldlenp: &mut len,
                    newp: 0,
                    newlen: 0,
                };
                native::pfkeyv2_sysctl::<G>(name, &mut req)
            };
            (r, len)
        }

        /// Two flows of one network address and masks of two lengths, in each order: what each
        /// side answers (OPENBSD_BUGS row 791). This one finds only the flow with the longer
        /// mask: the other is changed by nothing, though a repeated `ADDFLOW` answers 0, and is
        /// not there to delete until the longer one is gone. The kernel finds each.
        #[test]
        fn two_flows_of_one_address() {
            let _g = both();
            for v6 in [false, true] {
                let len = if v6 { 6 } else { 2 };
                let [wide, narrow] = [len, len + 1].map(|len| AFlow {
                    v6,
                    ..AFlow::of(len)
                });
                for order in [[wide, narrow], [narrow, wide]] {
                    let p = Pair::open();
                    let to =
                        |ty: u8, f: AFlow| f.on(Builder::new(ty, SADB_SATYPE_ESP, PID)).build();
                    let ask = |ty: u8, f: AFlow| {
                        let [b, k] = p.apart(&to(ty, f)).map(|r| r.expect("an answer"));
                        (b, k)
                    };
                    const GONE: i32 = Errno::ESRCH as i32;
                    // The dumped flows' types by the length of their masks.
                    let types = || {
                        spd_dumps().map(|d| {
                            let mut v = [0; 2];
                            for m in d.chunks(if v6 { 192 } else { 128 }) {
                                assert_eq!(m[16 + 2..16 + 4], SADB_X_EXT_FLOW_TYPE.to_ne_bytes());
                                let mask = m[16 + 16 + usize::from(m[32]) * 8..].iter();
                                let ones = mask.filter(|&&b| b == 0xff).count();
                                v[usize::from(ones / 2 != len)] = m[16 + 4];
                            }
                            v
                        })
                    };
                    for f in order {
                        assert_eq!(ask(SADB_X_ADDFLOW, f), (0, 0));
                    }
                    assert_eq!(types(), [[1, 1], [1, 1]]);
                    // Each asked again, of type require: the wider one's stays here.
                    for f in order {
                        let f = AFlow { ftype: 3, ..f };
                        assert_eq!(ask(SADB_X_ADDFLOW, f), (0, 0));
                    }
                    assert_eq!(types(), [[1, 3], [3, 3]]);
                    assert_eq!(ask(SADB_X_DELFLOW, wide), (GONE, 0));
                    assert_eq!(ask(SADB_X_DELFLOW, wide), (GONE, GONE));
                    assert_eq!(ask(SADB_X_DELFLOW, narrow), (0, 0));
                    assert_eq!(ask(SADB_X_DELFLOW, wide), (0, GONE));
                    assert_eq!(spd_dumps(), [vec![], vec![]]);
                    p.close();
                }
            }
            teardown();
        }

        /// The request of type `ty` about `f`, for SAs of ESP.
        fn about(ty: u8, f: AFlow) -> Vec<u8> {
            f.on(Builder::new(ty, SADB_SATYPE_ESP, PID)).build()
        }

        /// A flow changed by a static request, whether it was static or not: this side then lets
        /// any request delete it, the kernel only a static one (OPENBSD_BUGS row 911).
        #[test]
        fn a_flow_changed_by_a_static_request() {
            let _g = both();
            let p = Pair::open();
            let gone = Errno::ESRCH as i32;
            let of = |ftype: u8, flags: u8| AFlow {
                ftype,
                flags,
                ..AFlow::of(2)
            };
            for first in [SADB_X_POLICYFLAGS_POLICY, 0] {
                let changed = about(SADB_X_ADDFLOW, of(3, SADB_X_POLICYFLAGS_POLICY));
                assert_eq!(p.apart(&about(SADB_X_ADDFLOW, of(1, first))), [Ok(0); 2]);
                assert_eq!(p.apart(&changed), [Ok(0); 2]);
                let [ours, native] = spd_dumps();
                assert_eq!((native[16 + 4], &ours), (3, &native));

                assert_eq!(p.apart(&about(SADB_X_DELFLOW, of(3, 0))), [Ok(0); 2]);
                assert_eq!(spd_dumps(), [vec![], native]);
                let end = about(SADB_X_DELFLOW, of(3, SADB_X_POLICYFLAGS_POLICY));
                assert_eq!(p.apart(&end), [Ok(gone), Ok(0)]);
                assert_eq!(spd_dumps(), [vec![], vec![]]);
            }
            p.close();
            teardown();
        }

        /// A wrong request about a flow there is: refused alike on both sides, and on this one
        /// the flow is gone (OPENBSD_BUGS row 912).
        #[test]
        fn a_wrong_request_about_a_flow() {
            let _g = both();
            let p = Pair::open();
            let flow = AFlow::of(2);
            let mut nobody = Builder::new(SADB_X_ADDFLOW, SADB_SATYPE_ESP, PID);
            for t in [SADB_EXT_IDENTITY_SRC, SADB_EXT_IDENTITY_DST] {
                nobody = nobody.ext(t, &SadbIdent::default(), &[]);
            }
            let no_type = about(SADB_X_ADDFLOW, AFlow { ftype: 7, ..flow });
            for (m, e) in [
                (no_type, Errno::EINVAL),
                (flow.on(nobody).build(), Errno::ENOBUFS),
            ] {
                assert_eq!(p.apart(&about(SADB_X_ADDFLOW, flow)), [Ok(0); 2]);
                let [ours, native] = spd_dumps();
                assert_eq!(ours, native);
                assert_eq!(p.apart(&m), [Err(e); 2]);
                assert_eq!(spd_dumps(), [vec![], native]);
                let end = p.apart(&about(SADB_X_DELFLOW, flow));
                assert_eq!(end, [Ok(Errno::ESRCH as i32), Ok(0)]);
            }
            p.close();
            teardown();
        }

        /// A flow for TCP signatures whose addresses are of no family: this side has one of every
        /// packet, which no dump of the flows can tell, and the kernel refuses it
        /// (OPENBSD_BUGS row 913).
        #[test]
        fn a_flow_of_no_family() {
            let _g = both();
            let p = Pair::open();
            let none = AFlow {
                none: true,
                ..AFlow::of(2)
            };
            let ask = |ty: u8| p.apart(&none.on(Builder::new(ty, TCP, PID)).build());
            let size = |side: usize| dump(side, &[NET_KEY_SPD_DUMP], None);
            assert_eq!(ask(SADB_X_ADDFLOW), [Ok(0), Err(Errno::EINVAL)]);
            assert_eq!(size(0).0, Err(Errno::EINVAL));
            assert_eq!(size(1), (Ok(()), 0));
            assert_eq!(ask(SADB_X_DELFLOW), [Ok(0), Err(Errno::EINVAL)]);
            assert_eq!(size(0), (Ok(()), 0));
            let gone = Errno::ESRCH as i32;
            assert_eq!(ask(SADB_X_DELFLOW), [Ok(gone), Err(Errno::EINVAL)]);
            // For any other type of SA the parser refuses the family, on both sides.
            assert_eq!(
                p.apart(&about(SADB_X_ADDFLOW, none)),
                [Err(Errno::EINVAL); 2]
            );
            p.close();
            teardown();
        }

        /// The dumps of `sysctl(2)`: the same bytes and the same answers for any room, but where
        /// a flow's message misses 1 to 16 bytes of its room: this side writes it, and every flow
        /// after it, past the end, and answers 0 (OPENBSD_BUGS row 790).
        #[test]
        fn the_same_dumps() {
            let _g = both();
            let p = Pair::open();
            let add = |f: AFlow| {
                let m = f
                    .on(Builder::new(SADB_X_ADDFLOW, SADB_SATYPE_ESP, PID))
                    .build();
                assert_eq!(p.send(0, &m, "a flow").0, Ok(()));
            };
            for net in 0..2 {
                for dir in 1..=2 {
                    let f = AFlow {
                        dir,
                        net,
                        ..AFlow::of(3)
                    };
                    add(f);
                }
            }
            let [ours, native] = spd_dumps();
            assert_eq!(ours, native);
            let all = ours.len();
            let one = all / 4;
            for short in 0..=all {
                let room = all - short;
                let (fit, left) = (room / one, room % one);
                let short_of_one = one - left;
                let k = if short == 0 {
                    (Ok(()), all)
                } else {
                    (Err(Errno::ENOMEM), fit * one)
                };
                let b = if (1..=16).contains(&short_of_one) {
                    (Ok(()), all)
                } else {
                    k
                };
                assert_eq!(
                    dump(1, &[NET_KEY_SPD_DUMP], Some(room)),
                    k,
                    "{room} of {all}"
                );
                assert_eq!(
                    dump(0, &[NET_KEY_SPD_DUMP], Some(room)),
                    b,
                    "{room} of {all}"
                );
            }

            // The same names, with flows and SAs of every kind there, none of the addresses above
            // (their masks are others: row 791).
            p.empty();
            let mut r = Rng(0x5d);
            let mut n = 0;
            while n < 300 {
                let m = match r.below(3) {
                    0 => about_an_sa(&mut r),
                    _ => about_a_flow(&mut r),
                };
                let i = r.below(4) as usize;
                if m[1] == SADB_FLUSH || !comparable(i, &m) {
                    continue;
                }
                n += 1;
                let _ = p.send(i, &m, "a generated message");
            }
            for name in [
                &[][..],
                &[0],
                &[NET_KEY_SADB_DUMP],
                &[NET_KEY_SADB_DUMP, i32::from(TCP)],
                &[NET_KEY_SADB_DUMP, i32::from(SADB_SATYPE_ESP), 1],
                &[NET_KEY_SADB_DUMP, 0, 1],
                &[NET_KEY_SADB_DUMP, 0, 2],
                &[NET_KEY_SPD_DUMP],
                &[NET_KEY_SPD_DUMP, 0, 1],
                &[NET_KEY_SPD_DUMP, 9, 0],
                &[NET_KEY_SPD_DUMP, 0, 2],
                &[NET_KEY_SPD_DUMP, 0, 1, 0],
                &[3],
            ] {
                let size = dump(0, name, None);
                assert_eq!(dump(1, name, None), size, "{name:?}");
                if size.0.is_err() {
                    assert_eq!(dump(0, name, Some(64)), dump(1, name, Some(64)), "{name:?}");
                    continue;
                }
                let got = [0, 1].map(|side| {
                    let (r, len) = dump(side, name, Some(size.1));
                    assert_eq!(r, Ok(()), "{name:?}");
                    let v = testutil::user_bytes(UDUMP, len).expect("the dump");
                    let mut at = 0;
                    let mut messages = Vec::new();
                    while at < len {
                        let n = usize::from(u16::from_ne_bytes([v[at + 4], v[at + 5]])) * 8;
                        messages.push(v[at..at + n].to_vec());
                        at += n;
                    }
                    if name[0] == NET_KEY_SADB_DUMP {
                        // The SAs come in the order of the hash key, each side's own.
                        messages = settled(messages);
                    }
                    messages
                });
                assert_eq!(got[0], got[1], "{name:?}");
            }
            p.close();
            teardown();
        }

        /// The flows as somebody who is not root dumps them: the same but where a flow has
        /// identities, whose room this side counts and leaves in zeros (OPENBSD_BUGS row 910).
        #[test]
        fn the_dump_of_the_flows_for_anybody() {
            let _g = both();
            let p = Pair::open();
            for (net, ids) in [(0, false), (1, true)] {
                let mut b = Builder::new(SADB_X_ADDFLOW, SADB_SATYPE_ESP, PID);
                if ids {
                    for t in [SADB_EXT_IDENTITY_SRC, SADB_EXT_IDENTITY_DST] {
                        let id = SadbIdent {
                            sadb_ident_type: SADB_IDENTTYPE_FQDN,
                            ..SadbIdent::default()
                        };
                        b = b.ext(t, &id, b"a.host\0\0");
                    }
                }
                let f = AFlow {
                    net,
                    ..AFlow::of(3)
                };
                assert_eq!(p.send(0, &f.on(b).build(), "a flow").0, Ok(()));
            }
            let [ours, native] = spd_dumps();
            assert_eq!(ours, native);

            let mut user = kernel::proc::cred::Ucred::new();
            user.cr_uid.set(1000);
            let me = curproc().expect("the fixture's thread");
            let root = me.set_cred(kernel::proc::cred::CredRef::new(user));
            let [mut ours, native] = spd_dumps();
            drop(me.set_cred(root.expect("root's credentials")));

            // The second flow's message, the last: two identities of 16 bytes and 8.
            const IDS: usize = 2 * (16 + 8);
            assert_eq!(ours.len(), native.len() + IDS);
            let zeros = ours.split_off(native.len());
            assert_eq!(zeros, [0; IDS]);
            let at = native.len() / 2 + 4;
            let len = u16::from_ne_bytes([ours[at], ours[at + 1]]) - (IDS / 8) as u16;
            ours[at..at + 2].copy_from_slice(&len.to_ne_bytes());
            assert_eq!(ours, native);
            p.close();
            teardown();
        }

        /// The kernel asks for an SA on both sides, for the flow of each direction: the same
        /// `SADB_ACQUIRE` to who registered, and the same flow told to who asks which it was
        /// for, but for the number, which is each side's own.
        #[test]
        fn the_same_acquires_and_the_same_flow_for_each() {
            let _g = both();
            let p = Pair::open();
            let registers = Builder::new(SADB_REGISTER, SADB_SATYPE_ESP, PID).build();
            assert_eq!(p.send(1, &registers, "register").0, Ok(()));
            // The one flow of each side, asked an SA for. The local address, when it is told, is
            // the policy's own, empty or not: this side counts the room for it by the policy's.
            let acquire = |gw: &SockaddrUnion, local: bool| {
                net_lock();
                let b = spd_table_walk(0, |ipo, _| {
                    let src = ipo.ipo_src.get();
                    let laddr = local.then_some(&src);
                    ipsp_acquire_sa(ipo, gw, laddr, &ipo.ipo_addr.get(), None)
                });
                net_unlock();
                let shared = NETLOCK.read();
                let held = NetHeld::of(&shared).expect("the net lock");
                let k = kspd::spd_table_walk(&mut held.reader(), 0, |net, ipo| {
                    let laddr = local.then_some(&ipo.n.get(net).ipo_src);
                    kspd::ipsp_acquire_sa(net, ipo, gw, laddr, &ipo.ipo_addr)
                });
                assert_eq!((b, k), (Ok(()), Ok(())));
            };
            let number = |m: &mut Vec<u8>, at: usize| {
                let n = u32::from_ne_bytes([m[at], m[at + 1], m[at + 2], m[at + 3]]);
                m[at..at + 4].fill(0);
                n
            };
            let [peer, any] = [[10, 9, 0, 2], [0; 4]].map(|a| SockaddrUnion::from_sin(&sin(a)));
            for i in 0..24 {
                let f = AFlow {
                    dir: 1 + (i / 2 % 2) as u8,
                    v6: i >= 12,
                    proto: if i % 2 == 0 { 6 } else { 0 },
                    ..AFlow::of(if i >= 12 { 6 } else { 2 })
                };
                let request = |ty: u8| Builder::new(ty, SADB_SATYPE_ESP, PID);
                let mut b = request(SADB_X_ADDFLOW);
                // A local address told, one that the flow has not, and none told.
                if i % 3 == 0 {
                    let a = testmsg::pod_bytes(&sin([10, 9, 0, 1]));
                    b = b.ext(SADB_EXT_ADDRESS_SRC, &SadbAddress::default(), &a);
                }
                if i % 4 == 0 {
                    for t in [SADB_EXT_IDENTITY_SRC, SADB_EXT_IDENTITY_DST] {
                        let id = SadbIdent {
                            sadb_ident_type: SADB_IDENTTYPE_FQDN,
                            ..SadbIdent::default()
                        };
                        b = b.ext(t, &id, b"a.host\0\0");
                    }
                }
                // Without a gateway the acquire is for the packet's two hosts, not the flow.
                let gw = if i % 4 == 3 {
                    &any
                } else {
                    let a = testmsg::pod_bytes(&sin([10, 9, 0, 2]));
                    b = b.ext(SADB_EXT_ADDRESS_DST, &SadbAddress::default(), &a);
                    &peer
                };
                let m = f.on(b).build();
                assert_eq!(p.send(0, &m, "a flow").0, Ok(()));
                acquire(gw, i % 3 != 2);
                let one = |so: &Socket| {
                    let mut v = drain(so);
                    assert_eq!(v.len(), 1);
                    v.remove(0)
                };
                let (mut b, mut k) = (one(p.bsd[1]), one(&p.kernel[1]));
                assert_eq!((b[1], b[3]), (SADB_ACQUIRE, SADB_SATYPE_ESP));
                let (bseq, kseq) = (number(&mut b, 8), number(&mut k, 8));
                assert_eq!(b, k);
                let which = |seq: u32| {
                    let policy = SadbXPolicy {
                        sadb_x_policy_seq: seq,
                        ..SadbXPolicy::default()
                    };
                    request(SADB_X_ASKPOLICY)
                        .ext(SADB_X_EXT_POLICY, &policy, &[])
                        .build()
                };
                assert_eq!(send(p.bsd[0], &which(bseq)), Ok(()));
                assert_eq!(send(&p.kernel[0], &which(kseq)), Ok(()));
                let (mut b, mut k) = (one(p.bsd[0]), one(&p.kernel[0]));
                // `sadb_x_policy_seq` ends the answer's last extension.
                let at = b.len() - 4;
                assert_eq!((b[2], k.len()), (0, b.len()));
                assert_eq!((number(&mut b, at), number(&mut k, at)), (bseq, kseq));
                assert_eq!(b, k);
                for so in p.bsd {
                    drain(so);
                }
                for so in &p.kernel {
                    drain(so);
                }
                let m = f.on(request(SADB_X_DELFLOW)).build();
                assert_eq!(p.send(0, &m, "the flow's end").0, Ok(()));
            }
            p.close();
            teardown();
        }

        #[test]
        fn the_same_answers_to_generated_messages() {
            let _g = both();
            for seed in [0x6d, 20_261_222] {
                let p = Pair::open();
                let mut r = Rng(seed);
                let (mut answered, mut refused, mut n) = (0, 0, 0);
                let mut done = [0; SADB_MAX as usize + 1];
                let mut new_ah = 0;
                let mut left = std::collections::BTreeMap::new();
                while n < 9_000 {
                    let m = match r.below(10) {
                        0 => handled(&mut r),
                        1 | 2 => testmsg::message(&mut r, PID),
                        3 | 4 => about_a_flow(&mut r),
                        _ => about_an_sa(&mut r),
                    };
                    let i = r.below(4) as usize;
                    if !comparable(i, &m) {
                        let h = parser::pfkeyv2_parsemessage(&m, PID).expect("a request");
                        if let Some(row) = mended(i, &h) {
                            *left.entry(row).or_insert(0) += 1;
                        }
                        continue;
                    }
                    n += 1;
                    let o = p.send(i, &m, "a generated message");
                    match o.0 {
                        Ok(()) => answered += 1,
                        Err(_) => refused += 1,
                    }
                    if o.0.is_ok() && !o.1[i].iter().any(|a| a[1] == m[1] && a[2] != 0) {
                        done[usize::from(m[1])] += 1;
                        new_ah += u32::from(m[1] == SADB_ADD && m[3] == SADB_SATYPE_AH);
                    }
                }
                assert!(
                    answered > 500 && refused > 500,
                    "{answered} answered, {refused} refused"
                );
                // Not only errors: every request about an SA or a flow was carried out, many
                // times.
                for ty in [
                    SADB_GETSPI,
                    SADB_UPDATE,
                    SADB_ADD,
                    SADB_DELETE,
                    SADB_GET,
                    SADB_FLUSH,
                    SADB_DUMP,
                    SADB_X_GRPSPIS,
                    SADB_X_ADDFLOW,
                    SADB_X_DELFLOW,
                ] {
                    assert!(done[usize::from(ty)] >= 40, "type {ty}: {done:?}");
                }
                assert!(new_ah >= 10, "{new_ah} new SAs of AH");
                // Each mended bug of the flows was met, and only those were left out for one; so
                // was each of the answers'.
                assert!(left.keys().eq(&MENDED), "{left:?}");
                assert!(p.met.borrow().iter().eq(&ANSWERED), "{:?}", p.met);
                p.close();
            }
            teardown();
        }
    }
}
/* </TESTS> */
