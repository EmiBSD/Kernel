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
 * Copyright (c) 2010 Reyk Floeter <reyk@vantronix.net>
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
 * Copyright (c) 2010 Reyk Floeter <reyk@vantronix.net>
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
/* </LICENSES> */

/* <CODE> */
//! The encapsulating interface, `enc(4)`: `<net/if_enc.h>` and `net/if_enc.c`. `enc0` is
//! made at boot (`encattach`, a pseudo-device of GENERIC: option IPSEC needs it); more are
//! cloned. Each routing domain has a default enc interface, which IPsec traffic is accounted
//! to and which gives routes to a `PF_KEY` destination their interface address.
//!
//! Upstream: sys/net/if_enc.h @ 3ce1f3f79392
//! Upstream: sys/net/if_enc.c @ 3ce1f3f79392
//!
//! Status: `ported` (M9c).
//!
//! ## Deviations
//! - `struct enc_softc` is `#[repr(C)]` with the `struct ifnet` first, `malloc(M_DEVBUF)`'d
//!   as in C; `if_softc` points back at it, and [`enc_softc`] casts back after checking
//!   `if_type` is `IFT_ENC`.
//! - `enc_ifps` (by routing domain) and `enc_allifps` (by unit), arrays grown with
//!   `mallocarray(M_DEVBUF)` in C, are `Vec`s of `Option<&'static Ifnet>` in a `StaticCell`,
//!   under the net lock; `enc_max_rdomain`/`enc_max_unit` are their lengths minus one.
//! - `enc_output` and `enc_ioctl` are `unsafe fn`s, the signatures of `if_output` and
//!   `if_ioctl` (`net/if_var.rs`).
//! - `enc_clone_create` joins `enc0` to its group under the net lock, which the C (`if_addgroup`
//!   after `if_attach`, if_enc.c:94-96) does not take there: `if_addgroup` wants the lock's
//!   proof. Nothing sees the difference: unit 0 is made at boot, on
//!   one CPU with one thread, and cannot be destroyed.

use alloc::vec::Vec;
use core::cell::Cell;
use core::mem::size_of;
use core::ptr::{self, NonNull};

use crate::kern::kern_malloc::{free, malloc};
use crate::kern::subr_prf::{panic, snprintf};
use crate::kern::uipc_mbuf::m_freem;
use crate::net::bpf::{DLT_ENC, bpfattach};
use crate::net::if_::{
    IFF_RUNNING, IFF_UP, IFXF_CLONED, Ifreq, LINK_STATE_UNKNOWN, LINK_STATE_UP, if_addgroup,
    if_alloc_sadl, if_attach, if_clone_attach, if_detach,
};
use crate::net::if_dl::SockaddrDl;
use crate::net::if_types::IFT_ENC;
use crate::net::if_var::IfnetLegacy;
use crate::net::if_var::{IfClone, IfaddrLinked, IfaddrRef, Ifnet, LinkedIfa};
use crate::net::route::Rtentry;
use crate::netinet::ip_ipsp::{IpsecLevel, Tdb};
use crate::sys::errno::Errno;
use crate::sys::malloc::{M_DEVBUF, M_NOWAIT, M_ZERO};
use crate::sys::mbuf::{Mbuf, park};
use crate::sys::socket::{RT_TABLEID_MAX, Sockaddr};
use crate::sys::sockio::{SIOCSIFADDR, SIOCSIFDSTADDR, SIOCSIFFLAGS, SIOCSIFRDOMAIN};
use crate::sys::staticcell::StaticCell;
use crate::sys::systm::{net_assert_locked, net_lock, net_unlock};
use kernel::net::ipsec_hooks::{SpdError, TdbKey, TdbRef};

/// `<net/if_enc.h>`'s header and constants, `sysdefs`'s since N8.6c2a: one definition for
/// `bsd`'s IPsec and the kernel's.
pub use sysdefs::net::if_enc::{ENC_HDRLEN, ENCMTU, Enchdr};

/// `struct enc_softc`.
#[repr(C)]
pub struct EncSoftc {
    /// `sc_if`: virtual interface.
    pub sc_if: Ifnet,
    /// `sc_unit`.
    pub sc_unit: Cell<u32>,
    /// `sc_ifa`: needed to attach rtentry (the whole `struct ifaddr`, its references counted
    /// in its own `ifa_refcnt`: `kernel::net::if_var::IfaddrLinked`).
    pub sc_ifa: IfaddrLinked,
    /// The storage of `sc_ifa`'s address: the interface's link-level address, copied (the C
    /// points `ifa_addr` at `if_sadl`, which enc(4) never changes), so the kernel's routing
    /// reads it as every interface address's (`SaLink::read`).
    pub sc_addr: Cell<SockaddrDl>,
}

// SAFETY: the members change under the net lock, as in C.
unsafe impl Sync for EncSoftc {}

/// `ENC_MAX_UNITS`: XXX n per rdomain.
const ENC_MAX_UNITS: i32 = 4096;

/// `enc_ifps` (rdomain-mapped enc ifs) and `enc_allifps` (unit-mapped enc ifs), under the
/// net lock.
struct EncIfs {
    /// `enc_ifps`.
    by_rdomain: Vec<Option<&'static Ifnet>>,
    /// `enc_allifps`.
    by_unit: Vec<Option<&'static Ifnet>>,
}

static ENC_IFS: StaticCell<EncIfs> = StaticCell::new(EncIfs {
    by_rdomain: Vec::new(),
    by_unit: Vec::new(),
});

/// The enc interface tables; the net lock is held.
fn enc_ifs() -> &'static mut EncIfs {
    // SAFETY: the net lock serialises every access, and no caller keeps the reference past
    // the function that took it.
    unsafe { ENC_IFS.get_mut() }
}

/// `enc_cloner`.
pub static ENC_CLONER: IfClone = IfClone::new(b"enc", enc_clone_create, Some(enc_clone_destroy));

/// `encattach`: creates `enc0` and registers the cloner.
pub fn encattach(_count: i32) {
    // Create enc0 by default
    let _ = enc_clone_create(&ENC_CLONER, 0);

    if_clone_attach(&ENC_CLONER);
}

/// The softc of an `enc(4)` interface (`ifp->if_softc`).
pub fn enc_softc(ifp: &Ifnet) -> &'static EncSoftc {
    if ifp.if_type.get() != IFT_ENC {
        panic(format_args!("enc_softc: not an enc interface"));
    }
    // SAFETY: an `IFT_ENC` interface is the first member of the `EncSoftc` that
    // `enc_clone_create` allocated and pointed `if_softc` at; it lives until
    // `enc_clone_destroy`.
    unsafe { &*ifp.if_softc.get_mut().cast::<EncSoftc>() }
}

/// `enc_clone_create`: creates `enc<unit>`.
pub fn enc_clone_create(ifc: &'static IfClone, unit: i32) -> Result<(), Errno> {
    if unit > ENC_MAX_UNITS {
        return Err(Errno::EINVAL);
    }

    let Some(mem) = malloc(size_of::<EncSoftc>(), M_DEVBUF, M_NOWAIT | M_ZERO) else {
        return Err(Errno::ENOBUFS);
    };
    // SAFETY: a zero-filled block of the softc's size, aligned for it (malloc's chunks are
    // aligned to their size); the all-zero `Ifnet` and `IfaddrLinked` are valid (every member
    // a `hal` link, a reference count or an atomic: `hal`'s `an_all_zero_*` tests, and
    // `kernel::net::if_var`'s zero-validity table). It lives until `enc_clone_destroy`.
    let sc: &'static EncSoftc = unsafe { &*mem.as_ptr().cast::<EncSoftc>() };

    sc.sc_unit.set(unit as u32);

    let ifp = &sc.sc_if;
    ifp.if_softc.set(mem.as_ptr().cast());
    ifp.if_type.set(IFT_ENC);
    ifp.if_xflags.set(IFXF_CLONED);
    ifp.if_output().set(Some(enc_output));
    ifp.if_ioctl().set(Some(enc_ioctl));
    ifp.if_hdrlen.set(ENC_HDRLEN as u8);

    let mut xname = [0u8; 16];
    let _ = snprintf(
        &mut xname,
        format_args!("{}{}", crate::kern::subr_prf::Str(ifc.ifc_name), unit),
    );
    ifp.if_xname.set(xname);

    if_attach(ifp);
    if unit == 0 {
        net_lock();
        let _ = hal::sync::netlock::lend_detached(|net| if_addgroup(ifp, ifc.ifc_name, net));
        net_unlock();
    }
    // enc(4) does not have a link-layer address but rtrequest() wants an ifa for every route
    // entry. So let's setup a fake and empty ifa of type AF_LINK for this purpose.
    if_alloc_sadl(ifp);
    sc.sc_ifa.ifa_refcnt.init();
    sc.sc_ifa.ifa.ifa_ifp.set(Some(ifp));
    // ifa_addr = sdltosa(ifp->if_sadl): its bytes, published as the ifa's storage.
    if let Some(sdl) = ifp.sadl().as_deref() {
        sc.sc_addr.set(*sdl);
    }
    sc.sc_ifa
        .ifa_addr
        .set(crate::net::if_var::sa_token(), Some(&sc.sc_addr));
    sc.sc_ifa.ifa_netmask.clear();

    bpfattach(&ifp.if_bpf, ifp, DLT_ENC, ENC_HDRLEN as u32);
    net_lock();
    if let Err(error) = enc_setif(ifp, 0) {
        net_unlock();
        if_detach(ifp);
        free(mem, M_DEVBUF, size_of::<EncSoftc>());
        return Err(error);
    }

    let t = enc_ifs();
    let u = unit as usize;
    if t.by_unit.len() <= u {
        if t.by_unit.try_reserve(u + 1 - t.by_unit.len()).is_err() {
            net_unlock();
            return Err(Errno::ENOBUFS);
        }
        t.by_unit.resize(u + 1, None);
    }
    t.by_unit[u] = Some(ifp);
    net_unlock();

    Ok(())
}

/// `enc_clone_destroy`: destroys a cloned enc interface; `enc0` stays.
pub fn enc_clone_destroy(ifp: &'static Ifnet) -> Result<(), Errno> {
    let sc = enc_softc(ifp);

    // Protect users from removing enc0
    if sc.sc_unit.get() == 0 {
        return Err(Errno::EPERM);
    }

    net_lock();
    enc_ifs().by_unit[sc.sc_unit.get() as usize] = None;
    enc_unsetif(ifp);
    net_unlock();

    if_detach(ifp);
    if !sc.sc_ifa.ifa_refcnt.rele() {
        panic(format_args!(
            "enc_clone_destroy: ifa refcnt has {} refs",
            sc.sc_ifa.ifa_refcnt.read()
        ));
    }
    free(NonNull::from(sc).cast(), M_DEVBUF, size_of::<EncSoftc>());

    Ok(())
}

/// `enc_output`: drop packet.
///
/// # Safety
///
/// As for `if_output` (`IfOutputFn`).
pub unsafe fn enc_output(
    _ifp: &'static Ifnet,
    m: &'static Mbuf,
    _sa: *const Sockaddr,
    _rt: Option<&'static Rtentry>,
) -> Result<(), Errno> {
    m_freem(m); // drop packet
    Err(Errno::EAFNOSUPPORT)
}

/// `enc_ioctl`.
///
/// # Safety
///
/// As for `if_ioctl` (`IfIoctlFn`): `data` is the kernel copy of the command's structure.
pub unsafe fn enc_ioctl(ifp: &'static Ifnet, cmd: u64, data: *mut u8) -> Result<(), Errno> {
    match cmd {
        SIOCSIFADDR | SIOCSIFDSTADDR | SIOCSIFFLAGS => {
            if ifp.if_flags.get() & IFF_UP != 0 {
                ifp.if_flags.set(ifp.if_flags.get() | IFF_RUNNING);
            } else {
                ifp.if_flags.set(ifp.if_flags.get() & !IFF_RUNNING);
            }
        }
        SIOCSIFRDOMAIN => {
            // SAFETY: `SIOCSIFRDOMAIN` carries a `struct ifreq` (the caller's contract).
            let ifr = unsafe { &*data.cast::<Ifreq>() };
            enc_setif(ifp, ifr.ifr_rdomainid() as u32)?;
            // FALLTHROUGH
            return Err(Errno::ENOTTY);
        }
        _ => return Err(Errno::ENOTTY),
    }

    Ok(())
}

/// `enc_getif`: the enc interface `unit` (if it is in `rdomain`), or the default one of
/// `rdomain` for unit 0.
pub fn enc_getif(rdomain: u32, unit: u32) -> Option<&'static Ifnet> {
    net_assert_locked("enc_getif");
    let t = enc_ifs();

    // Check if the caller wants to get a non-default enc interface
    if unit > 0 {
        let ifp = (*t.by_unit.get(unit as usize)?)?;
        if ifp.if_rdomain.get() != rdomain {
            return None;
        }
        return Some(ifp);
    }

    // Otherwise return the default enc interface for this rdomain
    if t.by_rdomain.is_empty() || rdomain > RT_TABLEID_MAX {
        return None;
    }
    *t.by_rdomain.get(rdomain as usize)?
}

/// `enc_getifa`: the fake link address of the enc interface `enc_getif` finds, a counted
/// reference (`ifaref`, T4: the C's pointer is uncounted, kept alive by the softc, which
/// `enc_clone_destroy` frees only after its own reference was the last).
pub fn enc_getifa(rdomain: u32, unit: u32) -> Option<IfaddrRef> {
    let ifp = enc_getif(rdomain, unit)?;

    Some(IfaddrRef::Linked(LinkedIfa::new(&enc_softc(ifp).sc_ifa)))
}

/// The kernel's `Ipsec` bridge over enc(4) and IPsec (bridges.toml's `Ipsec` row, paid by
/// N8): `rtm_getifa`'s `enc_getifa` for a route to a `PF_KEY` destination, and the IPsec
/// points of the kernel's `ip_output` (N6.4a) and `ip6_output` (N6.5c) over `ip_output.rs`'s
/// and `ip6_output.rs`'s IPsec halves.
pub struct BsdIpsec;

/// The one [`BsdIpsec`], registered by `bsd`'s `ifinit`.
pub static BSD_IPSEC: BsdIpsec = BsdIpsec;

/// The key `register_ipsec` gave [`BSD_IPSEC`]'s registration, with which its legs make and
/// read [`TdbRef`]s.
pub static BSD_TDB_KEY: hal::sync::once::OnceStatic<&'static TdbKey> =
    hal::sync::once::OnceStatic::new();

/// The key, which every leg is called after (`ifinit` registered them and kept it).
pub(crate) fn tdb_key() -> &'static TdbKey {
    match BSD_TDB_KEY.get() {
        Some(k) => k,
        None => panic(format_args!("ipsec: a leg called before its registration")),
    }
}

/// The SA a [`TdbRef`] names (`bsd`'s `&'static Tdb` the lookup gave the kernel); `panic(9)`
/// for any other object, which no leg ever hands out.
pub(crate) fn tdb_of(t: &TdbRef) -> &'static Tdb {
    let any: &'static dyn core::any::Any = t.get(tdb_key());
    match any.downcast_ref::<Tdb>() {
        Some(tdb) => tdb,
        None => panic(format_args!("ipsec: a TdbRef that names no tdb")),
    }
}

impl kernel::net::ipsec_hooks::Ipsec for BsdIpsec {
    fn enc_getifa(&self, rtableid: u32, unit: u32) -> Option<IfaddrRef> {
        enc_getifa(rtableid, unit)
    }

    fn in_use(&self) -> bool {
        crate::netinet::ip_ipsp::IPSEC_IN_USE.load(core::sync::atomic::Ordering::Relaxed) != 0
    }

    fn ip_output_lookup(
        &self,
        m: &Mbuf,
        hlen: i32,
        seclevel: Option<&IpsecLevel>,
        ipsecflowinfo: u32,
    ) -> Result<Option<TdbRef>, SpdError> {
        use crate::netinet::ip_spd::SpdError as BsdSpdError;
        match crate::netinet::ip_output::ip_output_ipsec_lookup(m, hlen, seclevel, ipsecflowinfo) {
            Ok(t) => Ok(t.map(|t| TdbRef::new(tdb_key(), t))),
            Err(BsdSpdError::Drop) => Err(SpdError::Drop),
            Err(BsdSpdError::Errno(e)) => Err(SpdError::Errno(e)),
        }
    }

    fn ip_output_send(
        &self,
        tdb: &TdbRef,
        m: kernel::net::mbuf::MbufBox,
        ro: &mut kernel::net::route::Route,
        rtableid: u32,
        fwd: bool,
    ) -> Result<(), Errno> {
        crate::netinet::ip_output::ip_output_ipsec_send(
            tdb_of(tdb),
            park(m),
            Some(ro),
            rtableid,
            fwd,
        )
    }

    fn ip6_output_lookup(
        &self,
        m: &Mbuf,
        seclevel: Option<&IpsecLevel>,
    ) -> Result<Option<TdbRef>, SpdError> {
        use crate::netinet::ip_spd::SpdError as BsdSpdError;
        match crate::netinet6::ip6_output::ip6_output_ipsec_lookup(m, seclevel) {
            Ok(t) => Ok(t.map(|t| TdbRef::new(tdb_key(), t))),
            Err(BsdSpdError::Drop) => Err(SpdError::Drop),
            Err(BsdSpdError::Errno(e)) => Err(SpdError::Errno(e)),
        }
    }

    fn ip6_output_send(
        &self,
        tdb: &TdbRef,
        m: kernel::net::mbuf::MbufBox,
        ro: &mut kernel::net::route::Route,
        rtableid: u32,
        fwd: bool,
    ) -> Result<(), Errno> {
        crate::netinet6::ip6_output::ip6_output_ipsec_send(
            tdb_of(tdb),
            park(m),
            Some(ro),
            rtableid,
            fwd,
        )
    }

    fn tdb_unref(&self, tdb: TdbRef) {
        crate::netinet::ip_ipsp::tdb_unref(Some(tdb_of(&tdb)));
    }

    fn adjust_mtu(&self, m: &Mbuf, mtu: u32) {
        crate::netinet::ipsec_output::ipsec_adjust_mtu(m, mtu);
    }

    fn forward_check(&self, m: &Mbuf, hlen: i32, af: i32) -> bool {
        crate::netinet::ipsec_input::ipsec_forward_check(m, hlen, af).is_err()
    }

    fn local_check(&self, m: &Mbuf, hlen: i32, proto: i32, af: i32) -> bool {
        crate::netinet::ipsec_input::ipsec_local_check(m, hlen, proto, af).is_err()
    }

    /// `tcp_input`'s `#ifdef IPSEC` block for the kernel's TCP (N6.6a0): nothing while no SA
    /// or flow is configured (`ipsec_in_use`), else `ipsec_input_check`.
    fn spd_check_in(
        &self,
        m: &Mbuf,
        af: i32,
        hlen: i32,
        seclevel: Option<&IpsecLevel>,
    ) -> Result<(), SpdError> {
        use crate::netinet::ip_spd::SpdError as BsdSpdError;
        if crate::netinet::ip_ipsp::IPSEC_IN_USE.load(core::sync::atomic::Ordering::Relaxed) == 0 {
            return Ok(());
        }
        match crate::netinet::ipsec_input::ipsec_input_check(m, hlen, af, seclevel) {
            Ok(()) => Ok(()),
            Err(BsdSpdError::Drop) => Err(SpdError::Drop),
            Err(BsdSpdError::Errno(e)) => Err(SpdError::Errno(e)),
        }
    }

    /// `udp_input`'s `#ifdef IPSEC` block for the kernel's UDP (N6.6b0): nothing while no SA
    /// or flow is configured (`ipsec_in_use`: the flow 0), else `ipsec_input_check_flow`.
    fn spd_check_in_flow(
        &self,
        m: &Mbuf,
        af: i32,
        hlen: i32,
        seclevel: Option<&IpsecLevel>,
    ) -> Result<u32, SpdError> {
        use crate::netinet::ip_spd::SpdError as BsdSpdError;
        if crate::netinet::ip_ipsp::IPSEC_IN_USE.load(core::sync::atomic::Ordering::Relaxed) == 0 {
            return Ok(0);
        }
        match crate::netinet::ipsec_input::ipsec_input_check_flow(m, hlen, af, seclevel) {
            Ok(flow) => Ok(flow),
            Err(BsdSpdError::Drop) => Err(SpdError::Drop),
            Err(BsdSpdError::Errno(e)) => Err(SpdError::Errno(e)),
        }
    }

    /// The kernel's `udp_input` hands a UDP-encapsulated ESP datagram over (N6.6b0):
    /// `espstat_inc(esps_udpencin)`, then `ipsec_common_input(.., IPPROTO_ESP, 1, ns)` over
    /// the packet parked for it; the inner protocol's packet back in `*mp` when it answers
    /// one (`Protosw::input`'s hand-back).
    fn udpencap_input(
        &self,
        mp: &mut Option<kernel::net::mbuf::MbufBox>,
        skip: i32,
        protoff: i32,
        af: i32,
        ns: Option<&mut kernel::net::if_var::Netstack>,
    ) -> i32 {
        use crate::netinet::in_::{IPPROTO_DONE, IPPROTO_ESP};
        crate::netinet::ip_esp::espstat_inc(crate::netinet::ip_esp::EspstatCounters::EspsUdpencin);
        let mut m = mp.take().map(park);
        let nxt = crate::netinet::ipsec_input::ipsec_common_input(
            &mut m,
            skip,
            protoff,
            af,
            IPPROTO_ESP,
            true,
            ns,
        );
        if nxt != IPPROTO_DONE {
            *mp = m.map(crate::sys::mbuf::unpark);
        }
        nxt
    }

    /// `udpencap_ctlinput` over the ICMP message's bytes (N6.6b0).
    fn udpencap_ctlinput(&self, rdomain: u32, icmp: &[u8]) {
        crate::netinet::ipsec_input::udpencap_ctlinput(rdomain, icmp);
    }

    /// `gettdbbysrcdst(rdomain, 0, src, dst, IPPROTO_TCP)` for the kernel's TCP_SIGNATURE
    /// (N6.6a0): the unions taken whole, the lookup's reference in the `TdbRef`.
    fn tcp_signature_tdb(
        &self,
        rdomain: u32,
        src: &[u8; kernel::net::ipsec_hooks::SOCKADDR_UNION_LEN],
        dst: &[u8; kernel::net::ipsec_hooks::SOCKADDR_UNION_LEN],
    ) -> Option<TdbRef> {
        let union_of = |b: &[u8; kernel::net::ipsec_hooks::SOCKADDR_UNION_LEN]| {
            let mut su = crate::netinet::ip_ipsp::SockaddrUnion::new();
            *su.as_bytes_mut() = *b;
            su
        };
        crate::netinet::ip_ipsp::gettdbbysrcdst(
            rdomain,
            0,
            &union_of(src),
            &union_of(dst),
            crate::netinet::in_::IPPROTO_TCP as u8,
        )
        .map(|t| TdbRef::new(tdb_key(), t))
    }

    /// The SA's MD5 key lent to `f` (`tcp_signature`'s), the `TdbRef` keeping the SA.
    fn tdb_amxkey(&self, tdb: &TdbRef, f: &mut dyn FnMut(&[u8])) {
        crate::netinet::tcp_subr::tdb_amxkey_lend(tdb, f);
    }

    fn init(&self) {
        crate::netinet::ipsec_input::ipsec_init();
    }

    fn sysctl(
        &self,
        name: &[i32],
        req: &mut kernel::base::sysctl::SysctlReq<'_>,
    ) -> Result<(), Errno> {
        crate::netinet::ipsec_input::ipsec_sysctl(name, req.oldp, req.oldlenp, req.newp, req.newlen)
    }
}

/// `enc_setif`: makes `ifp` the default enc interface of `rdomain` if it has none.
pub fn enc_setif(ifp: &'static Ifnet, rdomain: u32) -> Result<(), Errno> {
    net_assert_locked("enc_setif");

    enc_unsetif(ifp);

    // There can only be one default encif per rdomain - Don't overwrite the existing enc
    // iface that is stored for this rdomain, so only the first enc interface that was added
    // for this rdomain becomes the default.
    if enc_getif(rdomain, 0).is_some() {
        return Ok(());
    }

    if rdomain > RT_TABLEID_MAX {
        return Err(Errno::EINVAL);
    }

    let t = enc_ifs();
    let r = rdomain as usize;
    if t.by_rdomain.len() <= r {
        if t.by_rdomain
            .try_reserve(r + 1 - t.by_rdomain.len())
            .is_err()
        {
            return Err(Errno::ENOBUFS);
        }
        t.by_rdomain.resize(r + 1, None);
    }

    t.by_rdomain[r] = Some(ifp);

    // Indicate that this interface is the rdomain default
    ifp.if_link_state.set(LINK_STATE_UP);

    Ok(())
}

/// `enc_unsetif`: if `ifp` is its routing domain's default, the next enc interface of the
/// domain takes over.
pub fn enc_unsetif(ifp: &'static Ifnet) {
    let rdomain = ifp.if_rdomain.get();

    match enc_getif(rdomain, 0) {
        Some(oifp) if ptr::eq(oifp, ifp) => {}
        _ => return,
    }

    // Clear slot for this rdomain
    let t = enc_ifs();
    t.by_rdomain[rdomain as usize] = None;
    ifp.if_link_state.set(LINK_STATE_UNKNOWN);

    // Now find the next available encif to be the default interface for this rdomain.
    for nifp in t.by_unit.iter().flatten() {
        if ptr::eq(*nifp, ifp) || nifp.if_rdomain.get() != rdomain {
            continue;
        }

        t.by_rdomain[rdomain as usize] = Some(*nifp);
        nifp.if_link_state.set(LINK_STATE_UP);
        break;
    }
}

/// Host tests: forgets the enc interfaces of the previous test (its memory is gone).
#[cfg(test)]
pub(crate) fn enc_reset() {
    let t = enc_ifs();
    t.by_rdomain.clear();
    t.by_unit.clear();
}
/* </CODE> */

/* <TESTS> */
#[cfg(test)]
mod tests {
    // The kernel's enc(4) (`kernel::net::if_enc`, unwired until N8.7) against this one, which
    // runs the image: the same random creations, destroys, routing domain moves and requests
    // on each, with the same answers, the same tables and the same interfaces after every
    // step. One after the other, since an interface's name is the layer's. Goes with this
    // file.

    use std::format;
    use std::string::String;
    use std::vec::Vec;

    use hal::sync::netlock::lend_detached;
    use kernel::net::if_var::Cloner;

    use super::*;
    use crate::sys::sockio::SIOCSIFMTU;

    /// One of the two implementations.
    struct Side {
        cloner: fn(i32) -> Result<(), Errno>,
        destroy: fn(&'static Ifnet) -> Result<(), Errno>,
        getif: fn(u32, u32) -> Option<&'static Ifnet>,
        getifa: fn(u32, u32) -> Option<IfaddrRef>,
    }

    static LEGACY: Side = Side {
        cloner: |unit| Cloner::create(&ENC_CLONER, unit),
        destroy: enc_clone_destroy,
        getif: enc_getif,
        getifa: enc_getifa,
    };

    static NATIVE: Side = Side {
        cloner: |unit| kernel::net::if_enc::ENC_CLONER.create(unit),
        destroy: kernel::net::if_enc::enc_clone_destroy,
        getif: |r, u| lend_detached(|net| kernel::net::if_enc::enc_getif(&net.reader(), r, u)),
        getifa: |r, u| lend_detached(|net| kernel::net::if_enc::enc_getifa(&net.reader(), r, u)),
    };

    /// What `side` shows of its interfaces, under the net lock.
    fn state(side: &Side, made: &[&'static Ifnet]) -> String {
        let name = |ifp: &Ifnet| {
            ifp.if_xname
                .with_str(|n| String::from_utf8_lossy(n).into_owned())
        };
        let mut s = String::new();
        for r in (0..5).chain([255, 256, u32::MAX]) {
            for u in (0..10).chain([4096, 4097, u32::MAX]) {
                if let Some(ifp) = (side.getif)(r, u) {
                    s += &format!("{r}/{u}={} ", name(ifp));
                }
                if let Some(ifa) = (side.getifa)(r, u) {
                    let sa = lend_detached(|net| {
                        assert!(ifa.ifa_netmask(net).is_none() && ifa.ifa_dstaddr(net).is_none());
                        ifa.ifa_addr(net).map(|sa| sa.as_bytes().to_vec())
                    });
                    let ifp = ifa.ifa_ifp.get().expect("its interface");
                    s += &format!("({} {} {sa:?}) ", name(ifp), ifa.count());
                }
            }
        }
        for ifp in made {
            s += &format!(
                "[{} {} {:#x} {:#x} {} {} {} {}] ",
                name(ifp),
                ifp.if_index.get(),
                ifp.if_flags.get(),
                ifp.if_xflags.get(),
                ifp.if_type.get(),
                ifp.if_hdrlen.get(),
                ifp.if_link_state.get(),
                ifp.if_rdomain.get(),
            );
        }
        s
    }

    /// 300 random steps on `side`: each one's answer and the state after it. `destroys` lets
    /// a few of them destroy another interface than enc0, about 0.3 s each (`if_detach`'s
    /// barriers wait for the SMR thread's pauses).
    fn script(side: &Side, seed: u64, destroys: bool) -> Vec<String> {
        let mut x = seed;
        let mut rnd = |n: u64| {
            x = x.wrapping_mul(0x5851_f42d_4c95_7f2d).wrapping_add(0x1405);
            (x >> 33) % n
        };
        let mut made: Vec<&'static Ifnet> = Vec::new();
        let mut units: Vec<i32> = Vec::new();
        let mut log = Vec::new();
        for _ in 0..300 {
            let pick = rnd(1 << 20) as usize;
            let r = match rnd(8) {
                0 | 1 => {
                    let unit = [0, 1, 2, 3, 5, 9, 4096, 4097][rnd(8) as usize];
                    if units.contains(&unit) {
                        continue;
                    }
                    let r = (side.cloner)(unit);
                    if r.is_ok() {
                        units.push(unit);
                        let name = format!("enc{unit}");
                        let ifp = crate::net::if_::if_unit(name.as_bytes()).expect("attached");
                        crate::net::if_::if_put(ifp);
                        made.push(ifp);
                    }
                    format!("create {unit}: {r:?}")
                }
                _ if made.is_empty() => continue,
                2 => {
                    let i = pick % made.len();
                    let (ifp, unit) = (made[i], units[i]);
                    if unit != 0 && !(destroys && rnd(4) == 0) {
                        continue;
                    }
                    // `if_detach` waits for the SMR thread and the softnets.
                    let r = kernel::net::if_::with_smr_thread(|| (side.destroy)(ifp));
                    assert_eq!(r.is_ok(), unit != 0, "enc0 stays");
                    if r.is_ok() {
                        // Its softc is gone: the legacy destroy frees it.
                        made.remove(i);
                        units.remove(i);
                    }
                    format!("destroy {unit}: {r:?}")
                }
                3 => {
                    let ifp = made[pick % made.len()];
                    let up = rnd(2) == 0;
                    ifp.if_flags.set(if up { IFF_UP } else { 0 });
                    let cmd =
                        [SIOCSIFADDR, SIOCSIFDSTADDR, SIOCSIFFLAGS, SIOCSIFMTU][rnd(4) as usize];
                    net_lock();
                    let r = kernel::net::if_::if_ioctl(ifp, cmd, &mut [0u8; 32]);
                    net_unlock();
                    format!("ioctl {cmd:#x}: {r:?}")
                }
                _ => {
                    let ifp = made[pick % made.len()];
                    let d = rnd(6) as i32 - 1;
                    net_lock();
                    let r = crate::net::if_::if_setrdomain(ifp, d);
                    net_unlock();
                    format!("rdomain {d}: {r:?}")
                }
            };
            net_lock();
            let s = state(side, &made);
            net_unlock();
            log.push(format!("{r}; {s}"));
        }
        log
    }

    #[test]
    fn both_enc_interfaces_do_the_same_with_the_same_requests() {
        let _g = crate::netinet::ip_input::tests::setup();
        hal::sync::klock::kernel_lock();
        for d in 1..=3 {
            assert_eq!(kernel::net::rtable::rtable_add(d), Ok(()));
            kernel::net::rtable::rtable_l2set(d, d, 0);
        }
        let mut handed_on = 0;
        for seed in 1..=8 {
            let mut logs = [&LEGACY, &NATIVE].map(|side| {
                kernel::net::if_::if_test_reset();
                enc_reset();
                kernel::net::if_enc::enc_test_reset();
                script(side, seed, seed > 6)
            });
            let native = core::mem::take(&mut logs[1]);
            assert_eq!(logs[0].len(), native.len());
            assert!(native.len() > 100, "steps");
            for (a, b) in logs[0].iter().zip(&native) {
                assert_eq!(a, b);
            }
            // The destroys of a domain's default that another interface took over.
            for w in native.windows(2) {
                let Some((unit, _)) = w[1]
                    .strip_prefix("destroy ")
                    .and_then(|l| l.split_once(": Ok"))
                else {
                    continue;
                };
                handed_on += (0..4)
                    .filter(|r| w[0].contains(&format!(" {r}/0=enc{unit} ")))
                    .filter(|r| w[1].contains(&format!(" {r}/0=enc")))
                    .count();
            }
        }
        hal::sync::klock::kernel_unlock();
        assert!(handed_on > 0, "a destroyed default handed its domain on");
    }
}
/* </TESTS> */
