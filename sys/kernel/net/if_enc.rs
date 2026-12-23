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
//! The encapsulating interface, enc(4): `net/if_enc.h` and `net/if_enc.c`. `enc0` is made at
//! boot (`encattach`, a pseudo-device of GENERIC: option IPSEC needs it); more are cloned
//! (`ifconfig enc1 create`). Each routing domain has a default enc interface, which IPsec
//! traffic is accounted and tapped on and which gives the routes to a `PF_KEY` destination
//! their interface address. Nothing is sent through one: a packet routed to it is dropped.
//!
//! Upstream: sys/net/if_enc.h @ 3ce1f3f79392
//! Upstream: sys/net/if_enc.c @ 3ce1f3f79392
//! LZ: sys/net/if_enc.rs@e8249449d905
//!
//! Status: unwired until N8.7 (decision 59): `bsd`'s copy runs the image, and its `encattach`
//! and `Ipsec::enc_getifa` leg are this module's callers then. The header a bpf(4) tap reads
//! (`struct enchdr`, `ENC_HDRLEN`) is `sysdefs::net::if_enc`'s.
//!
//! ## Deviations
//! - A destroyed interface's softc is not freed (the C frees it, if_enc.c:160), nor is one
//!   whose creation failed after `if_attach` (if_enc.c:116): the interface list, the index
//!   map and the address's handles lend it as `&'static`, as lo(4)'s and vlan(4)'s
//!   (docs/SCAFFOLDING.md). Only `vmstat -m`'s `devbuf` shows it.
//! - `enc_clone_create` undoes itself when the unit table cannot grow: the C returns
//!   `ENOBUFS` with the interface attached and missing from that table, past whose end its
//!   destroy then writes (if_enc.c:120-125, :151; docs/OPENBSD_BUGS.md row 570).
//! - `enc_setif` makes room in the new domain's table before the interface gives its old
//!   domain up: the C fails with `ENOBUFS` after it did (if_enc.c:247-264), so the
//!   interface stays in the old domain, which lost its default or changed it (row 571).
//! - A domain past `RT_TABLEID_MAX` is refused before the old one is left; the C refuses it
//!   after (if_enc.c:247, :258). Unreachable: `if_setrdomain` refuses it first (if.c:2074).
//! - `enc_clone_create` joins `enc0` to its group under the net lock, which the C's
//!   `if_addgroup` after `if_attach` (if_enc.c:94-96) does without: `if_addgroup` takes the
//!   lock's proof. Nothing sees the difference: unit 0 is made at boot, on one CPU with one
//!   thread, and cannot be destroyed.
//!
//! ## Redesign
//! - `struct enc_softc` cast from `if_softc` -> [`Enc`], the interface's [`NetDriver`]
//!   itself: `enc_output` and `enc_ioctl` are its methods and `if_softc`'s cast the
//!   downcast of the driver (as vlan(4)'s), so an interface of another driver is `panic(9)`.
//! - `enc_ifps`, `enc_allifps`, `enc_max_rdomain` and `enc_max_unit`, four globals (LZ: two
//!   `Vec`s in a `StaticCell` whose accessor lent `&'static mut`) -> [`ENC_TABLES`], one net
//!   cell: read with the net lock's shared witness, written with the exclusive one, so
//!   `NET_ASSERT_LOCKED()` is the argument. Each table is one `malloc(9)` array of
//!   `M_DEVBUF` that grows to exactly the slot asked for, as the C's `mallocarray`; a lookup
//!   is one indexed load. They hold softcs, not interfaces: `enc_getifa` needs no cast.
//! - `sc_ifa.ifa_addr = sdltosa(ifp->if_sadl)` stores nothing here: an [`IfaddrLinked`] with
//!   no address of its own reads its interface's link-level name (`IfaddrRef::ifa_addr`),
//!   which is what the C's pointer names. LZ kept a copy in the softc.
//!
//! **Lock and spl transitions** against the C: `enc_clone_create` takes the net lock once,
//! as the C, and for unit 0 (at boot) once more, for the group (the deviation above);
//! `enc_clone_destroy` once, as the C; `enc_ioctl`, `enc_getif` and `enc_getifa` none.
//! `bpfattach` takes the kernel lock's witness (bpf.rs's row).

use core::any::Any;

use hal::mem::malloc::{M_NOWAIT, MArray, MBox};
use hal::sync::netlock::{NetHeld, NetReader};
use hal::sync::rwlock::Guarded;
use sysdefs::base::errno::Errno;
use sysdefs::net::bpf::DLT_ENC;
use sysdefs::net::if_::{
    IFF_RUNNING, IFF_UP, IFT_ENC, IFXF_CLONED, Ifreq, LINK_STATE_UNKNOWN, LINK_STATE_UP,
};
use sysdefs::net::if_enc::ENC_HDRLEN;
use sysdefs::net::socket::RT_TABLEID_MAX;
use sysdefs::net::sockio::{SIOCSIFADDR, SIOCSIFDSTADDR, SIOCSIFFLAGS, SIOCSIFRDOMAIN};

use crate::assert::kpanic;
use crate::base::prf::Str;
use crate::net::bpf::bpfattach;
use crate::net::if_::{
    M_DEVBUF, clone_name, if_addgroup, if_alloc_sadl, if_attach, if_clone_attach, if_detach,
};
use crate::net::if_var::{Cloner, IfaddrLinked, IfaddrRef, Ifnet, LinkedIfa, NetDriver};
use crate::net::mbuf::MbufBox;
use crate::net::proto::SockaddrView;
use crate::net::route::Rtentry;

/// `ENC_MAX_UNITS`: the last unit a clone may have (XXX n per rdomain).
const ENC_MAX_UNITS: u32 = 4096;

/// `struct enc_softc`: one enc interface, its driver and its fake interface address.
pub struct Enc {
    /// `sc_if`: virtual interface.
    netif: Ifnet,
    /// `sc_unit`.
    unit: u32,
    /// `sc_ifa`: needed to attach rtentry; its address is the interface's link-level name.
    ifa: IfaddrLinked,
}

/// A table of softcs by a small number: `NULL` in the C until its first slot is needed.
type EncTable = Option<MArray<Option<&'static Enc>>>;

/// `enc_ifps` and `enc_allifps`.
struct EncTables {
    /// `enc_ifps`: each routing domain's default interface.
    by_rdomain: EncTable,
    /// `enc_allifps`: every interface, by unit.
    by_unit: EncTable,
}

impl EncTables {
    /// `enc_getif(rdomain, 0)`: the default interface of `rdomain`.
    fn default_of(&self, rdomain: u32) -> Option<&'static Enc> {
        slot(&self.by_rdomain, rdomain)
    }

    /// `enc_setif(ifp, rdomain)`: `sc` leaves its own domain ([`EncTables::unset`]) and is
    /// the default of `rdomain` unless that domain has one: only the first interface added
    /// for a domain becomes its default. `EINVAL` for a domain past `RT_TABLEID_MAX` and
    /// `ENOBUFS` without memory for the slot, both with nothing changed.
    fn set(&mut self, sc: &'static Enc, rdomain: u32) -> Result<(), Errno> {
        if rdomain > RT_TABLEID_MAX {
            return Err(Errno::EINVAL);
        }
        // A table too short for the domain has no default for it: the C grows it then too.
        grow(&mut self.by_rdomain, rdomain)?;

        self.unset(sc);

        if self.default_of(rdomain).is_none() {
            put(&mut self.by_rdomain, rdomain, Some(sc));
            // Indicate that this interface is the rdomain default
            sc.netif.if_link_state.set(LINK_STATE_UP);
        }
        Ok(())
    }

    /// `enc_unsetif(ifp)`: if `sc` is its routing domain's default, the next enc interface of
    /// the domain, in unit order, takes over.
    fn unset(&mut self, sc: &'static Enc) {
        let rdomain = sc.netif.if_rdomain.get();

        if !self
            .default_of(rdomain)
            .is_some_and(|d| core::ptr::eq(d, sc))
        {
            return;
        }

        sc.netif.if_link_state.set(LINK_STATE_UNKNOWN);

        let next = self
            .by_unit
            .iter()
            .flat_map(|t| t.iter())
            .flatten()
            .copied()
            .find(|n| !core::ptr::eq(*n, sc) && n.netif.if_rdomain.get() == rdomain);
        if let Some(n) = next {
            n.netif.if_link_state.set(LINK_STATE_UP);
        }
        put(&mut self.by_rdomain, rdomain, next);
    }
}

/// `struct if_clone enc_cloner`: the `enc` cloner.
pub struct EncCloner;

/// `enc_cloner`.
pub static ENC_CLONER: EncCloner = EncCloner;

/// The enc interfaces, `[N]`.
static ENC_TABLES: Guarded<EncTables> = Guarded::new_net(EncTables {
    by_rdomain: None,
    by_unit: None,
});

impl Cloner for EncCloner {
    fn name(&self) -> &'static [u8] {
        b"enc"
    }

    fn create(&'static self, unit: i32) -> Result<(), Errno> {
        enc_clone_create(unit)
    }

    fn has_destroy(&self) -> bool {
        true
    }

    fn destroy(&self, ifp: &'static Ifnet) -> Result<(), Errno> {
        enc_clone_destroy(ifp)
    }
}

impl NetDriver for Enc {
    /// `enc_output`: drop packet.
    fn output(
        &self,
        _ifp: &'static Ifnet,
        m: MbufBox,
        _dst: SockaddrView<'_>,
        _rt: Option<&Rtentry>,
    ) -> Result<(), Errno> {
        drop(m);
        Err(Errno::EAFNOSUPPORT)
    }

    fn ioctl(&self, ifp: &'static Ifnet, cmd: u64, data: &mut [u8]) -> Result<(), Errno> {
        enc_ioctl(enc_of(ifp), cmd, data)
    }

    fn as_any(&self) -> Option<&(dyn Any + Send + Sync)> {
        Some(self)
    }
}

/// `encattach(count)`: the pseudo-device's attach: `enc0` made, whose failure the C ignores,
/// and the cloner registered.
pub fn encattach(_count: i32) {
    // Create enc0 by default
    let _ = enc_clone_create(0);

    if_clone_attach(&ENC_CLONER);
}

/// `ifp->if_softc` of an enc interface: the [`Enc`] its driver is. `panic(9)` for an
/// interface of another driver (the C's cast would read another softc).
fn enc_of(ifp: &Ifnet) -> &'static Enc {
    let sc = ifp
        .if_driver
        .get()
        .and_then(|d| (**d).as_any())
        .and_then(|a| a.downcast_ref::<Enc>());
    match sc {
        Some(sc) => sc,
        None => ifp
            .if_xname
            .with_str(|n| kpanic(format_args!("{}: not an enc interface", Str(n)))),
    }
}

/// `f` with the net lock taken exclusively (`NET_LOCK()` .. `NET_UNLOCK()`).
fn net_locked<R>(f: impl FnOnce(&NetHeld<'_>) -> R) -> R {
    hal::sync::netlock::lock();
    let r = hal::sync::netlock::lend_detached(f);
    hal::sync::netlock::unlock();
    r
}

/// The entry `i` of `t`; `None` past its end, as for an empty slot.
fn slot(t: &EncTable, i: u32) -> Option<&'static Enc> {
    *t.as_ref()?.get(i as usize)?
}

/// Stores `sc` in the slot `i` of `t`, which [`grow`] made (nothing to clear otherwise).
fn put(t: &mut EncTable, i: u32, sc: Option<&'static Enc>) {
    if let Some(s) = t.as_mut().and_then(|t| t.get_mut(i as usize)) {
        *s = sc;
    }
}

/// `t` long enough for the slot `i`: the `mallocarray(i + 1, .., M_DEVBUF, M_NOWAIT |
/// M_ZERO)` of both tables, the old entries copied and the old array freed; `ENOBUFS`
/// without memory, `t` as it was.
fn grow(t: &mut EncTable, i: u32) -> Result<(), Errno> {
    let len = t.as_ref().map_or(0, |t| t.len());
    if (i as usize) < len {
        return Ok(());
    }
    let old = t.as_deref().unwrap_or(&[]);
    let new = MArray::new(M_DEVBUF, M_NOWAIT, i as usize + 1, |n| {
        old.get(n).copied().flatten()
    });
    *t = Some(new.ok_or(Errno::ENOBUFS)?);
    Ok(())
}

/// `enc_clone_create(ifc, unit)`: `enc<unit>` made and attached, its routing domain's
/// default if domain 0 has none (`enc0` in the `enc` group).
pub fn enc_clone_create(unit: i32) -> Result<(), Errno> {
    // A cloner's unit is never negative.
    let unit = u32::try_from(unit).map_err(|_| Errno::EINVAL)?;
    if unit > ENC_MAX_UNITS {
        return Err(Errno::EINVAL);
    }

    let sc = Enc {
        netif: Ifnet::new(),
        unit,
        ifa: IfaddrLinked::new(),
    };
    // Leaked: the deviation in the module's docs.
    let sc: &'static Enc = MBox::leak(MBox::new(M_DEVBUF, M_NOWAIT, sc).ok_or(Errno::ENOBUFS)?);

    let ifp = &sc.netif;
    ifp.if_type.set(IFT_ENC);
    ifp.if_xflags.set(IFXF_CLONED);
    // if_softc, if_output, if_ioctl: the driver's.
    if ifp.if_driver.set(sc).is_err() {
        kpanic(format_args!(
            "enc_clone_create: a fresh interface with a driver"
        ));
    }
    ifp.if_hdrlen.set(ENC_HDRLEN as u8);
    ifp.if_xname.set(clone_name(ENC_CLONER.name(), unit));

    if_attach(ifp);
    if unit == 0 {
        let _ = net_locked(|net| if_addgroup(ifp, ENC_CLONER.name(), net));
    }
    // A route needs an interface address (rtrequest) and enc(4) has none at the link level:
    // this empty AF_LINK one stands for it, reading the interface's link-level name.
    if_alloc_sadl(ifp);
    sc.ifa.ifa.ifa_ifp.set(Some(ifp));

    bpfattach(&ifp.if_bpf, ifp, DLT_ENC, ENC_HDRLEN as u32);

    let listed = net_locked(|net| {
        let mut w = net.writer();
        let t = ENC_TABLES.get_mut(&mut w);
        grow(&mut t.by_unit, unit)?;
        t.set(sc, 0)?;
        put(&mut t.by_unit, unit, Some(sc));
        Ok(())
    });
    if listed.is_err() {
        // In no table: only the interface to take back.
        if_detach(ifp);
    }
    listed
}

/// `enc_clone_destroy(ifp)`: a cloned enc interface out of the tables and detached; `EPERM`
/// for `enc0`. `panic(9)` when a route still holds its address (`if_detach` took them all).
pub fn enc_clone_destroy(ifp: &'static Ifnet) -> Result<(), Errno> {
    let sc = enc_of(ifp);

    // Protect users from removing enc0
    if sc.unit == 0 {
        return Err(Errno::EPERM);
    }

    net_locked(|net| {
        let mut w = net.writer();
        let t = ENC_TABLES.get_mut(&mut w);
        put(&mut t.by_unit, sc.unit, None);
        t.unset(sc);
    });

    if_detach(ifp);
    if !sc.ifa.ifa_refcnt.rele() {
        kpanic(format_args!(
            "enc_clone_destroy: ifa refcnt has {} refs",
            sc.ifa.ifa_refcnt.read()
        ));
    }
    // free(sc, M_DEVBUF, sizeof(*sc)): kept (the module's deviations).
    Ok(())
}

/// `enc_ioctl(ifp, cmd, data)`: running follows up; a change of routing domain moves the
/// interface between the domains' defaults and goes on (`ENOTTY`, which `if_setrdomain`
/// takes for success); `ENOTTY` for the rest.
fn enc_ioctl(sc: &'static Enc, cmd: u64, data: &mut [u8]) -> Result<(), Errno> {
    let ifp = &sc.netif;

    match cmd {
        SIOCSIFADDR | SIOCSIFDSTADDR | SIOCSIFFLAGS => {
            let flags = ifp.if_flags.get();
            ifp.if_flags.set(if flags & IFF_UP != 0 {
                flags | IFF_RUNNING
            } else {
                flags & !IFF_RUNNING
            });
            Ok(())
        }

        SIOCSIFRDOMAIN => {
            let ifr = hal::mem::pod::at::<Ifreq>(data, 0).ok_or(Errno::EINVAL)?;
            // `if_setrdomain`, the request's one source, holds the net lock.
            hal::sync::netlock::lend_detached(|net| {
                ENC_TABLES
                    .get_mut(&mut net.writer())
                    .set(sc, ifr.ifr_rdomainid() as u32)
            })?;
            Err(Errno::ENOTTY)
        }

        _ => Err(Errno::ENOTTY),
    }
}

/// [`enc_getif`]'s softc.
fn enc_lookup(net: &NetReader<'_>, rdomain: u32, unit: u32) -> Option<&'static Enc> {
    let t = ENC_TABLES.get(net);

    // Check if the caller wants to get a non-default enc interface
    if unit > 0 {
        return slot(&t.by_unit, unit).filter(|sc| sc.netif.if_rdomain.get() == rdomain);
    }

    // Otherwise return the default enc interface for this rdomain. A domain past
    // RT_TABLEID_MAX is past the table's end: `EncTables::set` never grows it that far.
    t.default_of(rdomain)
}

/// `enc_getif(rdomain, unit)`: the enc interface `unit`, if it is in `rdomain`, or the
/// default one of `rdomain` for unit 0. One load a packet; the reader is the C's
/// `NET_ASSERT_LOCKED()`.
pub fn enc_getif(net: &NetReader<'_>, rdomain: u32, unit: u32) -> Option<&'static Ifnet> {
    enc_lookup(net, rdomain, unit).map(|sc| &sc.netif)
}

/// `enc_getifa(rdomain, unit)`: the fake link address of the interface [`enc_getif`] finds,
/// a counted reference (the C's pointer is uncounted; the route that keeps it counts it).
pub fn enc_getifa(net: &NetReader<'_>, rdomain: u32, unit: u32) -> Option<IfaddrRef> {
    let sc = enc_lookup(net, rdomain, unit)?;

    Some(IfaddrRef::Linked(LinkedIfa::new(&sc.ifa)))
}

/// The enc interfaces forgotten, the tables never freed: they live in an earlier test's
/// memory (`testing.md`, the test resets).
#[cfg(any(test, feature = "doubles"))]
pub fn enc_test_reset() {
    net_locked(|net| {
        let mut w = net.writer();
        let t = ENC_TABLES.get_mut(&mut w);
        core::mem::forget(t.by_rdomain.take());
        core::mem::forget(t.by_unit.take());
    });
}
/* </CODE> */

/* <TESTS> */
#[cfg(test)]
mod tests {
    use std::sync::MutexGuard;
    use std::vec::Vec;

    use hal::sync::netlock::NETLOCK;
    use sysdefs::net::if_::{IFF_BROADCAST, IFF_MULTICAST};
    use sysdefs::net::sockio::SIOCSIFMTU;

    use super::*;
    use crate::net::if_::tests::{ioctl_setup, with_smr_thread};
    use crate::net::if_::{
        if_clone_destroy, if_ioctl, if_put, if_setrdomain, if_unit, test_ifnet, test_packet,
    };
    use crate::net::route::tests::sin;
    use crate::testutil::{fail_pages, malloc_out, malloc_requests};

    /// The interface layer, the routing table 0 and no enc interface.
    fn setup() -> MutexGuard<'static, ()> {
        let (g, _p) = ioctl_setup();
        static ONCE: std::sync::Once = std::sync::Once::new();
        ONCE.call_once(|| if_clone_attach(&ENC_CLONER));
        g
    }

    /// `f` under the kernel lock (the cloners' and the requests' context).
    fn klocked<R>(f: impl FnOnce() -> R) -> R {
        hal::sync::klock::kernel_lock();
        let r = f();
        hal::sync::klock::kernel_unlock();
        r
    }

    /// The interface `enc<unit>`, if it is attached.
    fn attached(unit: u32) -> Option<&'static Ifnet> {
        let ifp = klocked(|| if_unit(&clone_name(b"enc", unit)))?;
        if_put(Some(ifp));
        Some(ifp)
    }

    /// `ifconfig enc<unit> create`.
    fn create(unit: u32) -> &'static Ifnet {
        assert_eq!(klocked(|| ENC_CLONER.create(unit as i32)), Ok(()));
        attached(unit).expect("created")
    }

    /// `ifconfig enc<unit> destroy`.
    fn destroy(unit: u32) -> Result<(), Errno> {
        let name: Vec<u8> = clone_name(b"enc", unit)
            .iter()
            .copied()
            .take_while(|c| *c != 0)
            .collect();
        klocked(|| with_smr_thread(|| if_clone_destroy(&name)))
    }

    /// `f` with the net cells' reader, as the packet path has it.
    fn read<R>(f: impl FnOnce(&NetReader<'_>) -> R) -> R {
        let w = NETLOCK.read();
        let net = NetHeld::of(&w).expect("the net lock's witness");
        f(&net.reader())
    }

    /// The unit `enc_getif(rdomain, unit)` finds.
    fn getif(rdomain: u32, unit: u32) -> Option<u32> {
        read(|net| enc_getif(net, rdomain, unit)).map(|ifp| enc_of(ifp).unit)
    }

    /// `if_setrdomain`, as `ifioctl` calls it.
    fn setrdomain(ifp: &'static Ifnet, rdomain: u32) -> Result<(), Errno> {
        klocked(|| {
            hal::sync::netlock::lock();
            let r = if_setrdomain(ifp, rdomain as i32);
            hal::sync::netlock::unlock();
            r
        })
    }

    /// The driver's answer to a request, as `if_ioctl` asks it, under both locks.
    fn req(ifp: &'static Ifnet, cmd: u64, ifr: &mut Ifreq) -> Result<(), Errno> {
        klocked(|| {
            hal::sync::netlock::lock();
            let r = if_ioctl(
                ifp,
                cmd,
                hal::user::bytes_of_mut(core::slice::from_mut(ifr)),
            );
            hal::sync::netlock::unlock();
            r
        })
    }

    /// The lengths of the two tables (`enc_max_rdomain + 1`, `enc_max_unit + 1`).
    fn lens() -> (usize, usize) {
        read(|net| {
            let t = ENC_TABLES.get(net);
            let len = |t: &EncTable| t.as_ref().map_or(0, |t| t.len());
            (len(&t.by_rdomain), len(&t.by_unit))
        })
    }

    /// The routing domains 1 to 3, made as `rtable_add` makes them.
    fn domains() {
        for d in 1..=3 {
            klocked(|| {
                assert_eq!(crate::net::rtable::rtable_add(d), Ok(()));
                crate::net::rtable::rtable_l2set(d, d, 0);
            });
        }
    }

    #[test]
    fn enc0_is_attached_as_the_c_attaches_it_and_is_never_destroyed() {
        let _g = setup();
        assert_eq!(getif(0, 0), None, "no table yet");
        assert_eq!(getif(0, 1), None);
        let ifp = create(0);
        assert_eq!(ifp.if_xname.get()[..5], *b"enc0\0");
        assert_eq!(ifp.if_type.get(), IFT_ENC);
        assert_eq!(ifp.if_xflags.get(), IFXF_CLONED);
        assert_eq!(ifp.if_hdrlen.get(), 12);
        assert_eq!(ifp.if_mtu.get(), 0);
        assert_eq!(ifp.if_flags.get(), 0);
        assert_eq!(ifp.if_link_state.get(), LINK_STATE_UP, "the default of 0");
        assert!(ifp.groups().iter().any(|g| g.name() == b"enc"));
        assert_eq!(hal::sync::netlock::status(), 0, "let go of after the group");
        assert_eq!(getif(0, 0), Some(0));
        assert_eq!(destroy(0), Err(Errno::EPERM));
        assert!(attached(0).is_some());
        assert_eq!(getif(0, 0), Some(0));
    }

    #[test]
    fn a_softc_without_memory_is_enobufs_with_nothing_attached() {
        let _g = setup();
        fail_pages(0, 1);
        assert_eq!(klocked(|| enc_clone_create(0)), Err(Errno::ENOBUFS));
        fail_pages(0, 0);
        assert!(attached(0).is_none());
        assert_eq!(lens(), (0, 0));
    }

    #[test]
    fn units_past_4096_are_refused_and_4096_is_not() {
        let _g = setup();
        assert_eq!(
            klocked(|| ENC_CLONER.create(4097)),
            Err(Errno::EINVAL),
            "if_enc.c:75"
        );
        assert!(attached(4097).is_none());
        let ifp = create(4096);
        assert_eq!(ifp.if_xname.get()[..8], *b"enc4096\0");
        assert_eq!(lens(), (1, 4097));
        assert_eq!(getif(0, 4096), Some(4096));
        assert_eq!(getif(0, 4095), None, "an empty slot");
        assert_eq!(getif(0, 4097), None, "past the table");
        assert_eq!(getif(0, u32::MAX), None);
        assert_eq!(getif(u32::MAX, 0), None);
    }

    #[test]
    fn a_unit_is_found_in_its_own_domain_only() {
        let _g = setup();
        domains();
        create(0);
        let e2 = create(2);
        assert_eq!(e2.if_link_state.get(), LINK_STATE_UNKNOWN, "0 has enc0");
        assert_eq!(getif(0, 2), Some(2));
        assert_eq!(setrdomain(e2, 3), Ok(()));
        assert_eq!(e2.if_rdomain.get(), 3);
        assert_eq!(lens(), (4, 3));
        assert_eq!((getif(0, 2), getif(3, 2)), (None, Some(2)));
        assert_eq!(getif(3, 0), Some(2), "the default of its domain");
        assert_eq!((getif(1, 0), getif(2, 0), getif(4, 0)), (None, None, None));
        assert_eq!(e2.if_link_state.get(), LINK_STATE_UP);
    }

    #[test]
    fn a_default_that_leaves_gives_its_domain_to_the_next_unit() {
        let _g = setup();
        domains();
        let e0 = create(0);
        // Made out of order: the C looks for the next one by unit.
        let e5 = create(5);
        let e3 = create(3);
        assert_eq!(setrdomain(e0, 1), Ok(()));
        assert_eq!(getif(0, 0), Some(3));
        assert_eq!(e3.if_link_state.get(), LINK_STATE_UP);
        assert_eq!(e5.if_link_state.get(), LINK_STATE_UNKNOWN);
        assert_eq!(getif(1, 0), Some(0));
        assert_eq!(e0.if_link_state.get(), LINK_STATE_UP);

        // A second interface of a domain does not take the default over.
        assert_eq!(setrdomain(e5, 1), Ok(()));
        assert_eq!(getif(1, 0), Some(0));
        assert_eq!(e5.if_link_state.get(), LINK_STATE_UNKNOWN);

        // A default destroyed: the domain's next, then none.
        assert_eq!(destroy(3), Ok(()));
        assert_eq!((getif(0, 0), getif(0, 3)), (None, None));
        assert!(attached(3).is_none());
        assert_eq!(setrdomain(e0, 0), Ok(()));
        assert_eq!((getif(0, 0), getif(1, 0)), (Some(0), Some(5)));
        assert_eq!(destroy(5), Ok(()));
        assert_eq!((getif(1, 0), getif(1, 5)), (None, None));
        // The unit may be made again, in domain 0.
        create(5);
        assert_eq!((getif(0, 0), getif(0, 5)), (Some(0), Some(5)));
    }

    #[test]
    fn a_failed_growth_of_the_unit_table_takes_the_interface_back() {
        let _g = setup();
        let requests = || (0..150).map(|t| malloc_requests(t).0).sum::<u64>();
        create(0);
        create(1);
        let before = requests();
        create(2);
        // The unit table's growth is the creation's last request (domain 0 has its slot).
        let n = requests() - before;
        let state = lens();
        let bytes = malloc_out(M_DEVBUF);
        fail_pages(n as u32 - 1, 1);
        let r = klocked(|| with_smr_thread(|| ENC_CLONER.create(3)));
        fail_pages(0, 0);
        assert_eq!(r, Err(Errno::ENOBUFS));
        assert!(attached(3).is_none(), "the C leaves it attached (row 570)");
        assert_eq!(lens(), state);
        assert_eq!(getif(0, 3), None);
        assert_eq!(
            malloc_out(M_DEVBUF),
            bytes + size_of::<Enc>() as i64,
            "the leaked softc alone"
        );
        // And the same unit is made the next time.
        create(3);
        assert_eq!((getif(0, 0), getif(0, 3)), (Some(0), Some(3)));
    }

    #[test]
    fn a_failed_growth_of_the_domain_table_leaves_the_interface_where_it_was() {
        let _g = setup();
        domains();
        let e0 = create(0);
        let e1 = create(1);
        let mut ifr = Ifreq::zeroed();
        ifr.set_ifr_rdomainid(2);
        fail_pages(0, 1);
        let r = req(e0, SIOCSIFRDOMAIN, &mut ifr);
        fail_pages(0, 0);
        assert_eq!(r, Err(Errno::ENOBUFS));
        // The C gives domain 0 to enc1 here and leaves enc0, still in 0, no domain's (row 571).
        assert_eq!((getif(0, 0), getif(2, 0)), (Some(0), None));
        assert_eq!(e0.if_link_state.get(), LINK_STATE_UP);
        assert_eq!(e1.if_link_state.get(), LINK_STATE_UNKNOWN);
        // A domain past the last one, which `if_setrdomain` never sends.
        ifr.set_ifr_rdomainid(RT_TABLEID_MAX as i32 + 1);
        assert_eq!(req(e0, SIOCSIFRDOMAIN, &mut ifr), Err(Errno::EINVAL));
        ifr.set_ifr_rdomainid(-1);
        assert_eq!(req(e0, SIOCSIFRDOMAIN, &mut ifr), Err(Errno::EINVAL));
        assert_eq!(getif(0, 0), Some(0));
        ifr.set_ifr_rdomainid(RT_TABLEID_MAX as i32);
        assert_eq!(req(e0, SIOCSIFRDOMAIN, &mut ifr), Err(Errno::ENOTTY));
        assert_eq!(lens(), (256, 2));
        assert_eq!((getif(255, 0), getif(256, 0)), (Some(0), None));
    }

    #[test]
    fn running_follows_up_and_every_other_request_is_unknown() {
        let _g = setup();
        let ifp = create(1);
        let mut ifr = Ifreq::zeroed();
        for cmd in [SIOCSIFADDR, SIOCSIFDSTADDR, SIOCSIFFLAGS] {
            ifp.if_flags.set(IFF_UP | IFF_MULTICAST);
            assert_eq!(req(ifp, cmd, &mut ifr), Ok(()));
            assert_eq!(ifp.if_flags.get(), IFF_UP | IFF_MULTICAST | IFF_RUNNING);
            ifp.if_flags.set(IFF_RUNNING | IFF_BROADCAST);
            assert_eq!(req(ifp, cmd, &mut ifr), Ok(()));
            assert_eq!(ifp.if_flags.get(), IFF_BROADCAST);
        }
        assert_eq!(req(ifp, SIOCSIFMTU, &mut ifr), Err(Errno::ENOTTY));
        // A request shorter than its structure (no caller makes one).
        assert_eq!(
            enc_ioctl(enc_of(ifp), SIOCSIFRDOMAIN, &mut [0u8; 8]),
            Err(Errno::EINVAL)
        );
    }

    #[test]
    fn its_tap_shows_the_header_in_front_of_the_packet() {
        use sysdefs::base::types::makedev;
        use sysdefs::net::bpf::{
            BIOCGBLEN, BIOCGDLT, BIOCIMMEDIATE, BIOCSETIF, BPF_DIRECTION_IN, BpfHdr,
        };
        use sysdefs::net::if_enc::Enchdr;

        use crate::file::uio::{Iovec, Uio, UioRw, UioSeg};
        use crate::fs::spec::CLONE_SHIFT;
        use crate::fs::vnode::IO_NDELAY;
        use crate::net::bpf::{bpf_mtap_hdr, bpf_test_reset, bpfclose, bpfioctl, bpfopen, bpfread};
        use crate::net::unix::tests::G;

        /// The tests' user memory bpf's own tests read into (they hold the same lock).
        const UBUF: usize = crate::testutil::USER_BASE + 0x2_9000;

        let (_g, p) = ioctl_setup();
        klocked(bpf_test_reset);
        let ifp = create(1);
        let packet: Vec<u8> = (0..60).collect();
        let m = crate::net::mbuf::m_devget(&packet, 0).expect("a packet");
        let hdr = Enchdr {
            af: 2,
            spi: 0x0102_0304u32.to_be(),
            flags: u32::from(crate::net::mbuf::M_CONF),
        };
        let d = makedev(23, 9 << CLONE_SHIFT);
        let buf = klocked(|| {
            bpfopen::<G>(d, 0, 0, p).expect("bpfopen");
            let req = |cmd, arg: [u8; 4]| {
                let mut b = [0u8; 32];
                b[..4].copy_from_slice(&arg);
                bpfioctl::<G>(d, cmd, &mut b, 0, p).expect("bpfioctl");
                u32::from_ne_bytes([b[0], b[1], b[2], b[3]])
            };
            req(BIOCSETIF, *b"enc1");
            assert_eq!(req(BIOCGDLT, [0; 4]), DLT_ENC);
            req(BIOCIMMEDIATE, 1i32.to_ne_bytes());
            let blen = req(BIOCGBLEN, [0; 4]) as usize;
            assert!(ifp.if_bpf.is_set());
            assert!(!bpf_mtap_hdr(
                &ifp.if_bpf,
                &hdr.to_bytes(),
                &m,
                BPF_DIRECTION_IN
            ));
            let mut iov = [Iovec::new()];
            iov[0] = Iovec {
                iov_base: core::ptr::without_provenance_mut(UBUF),
                iov_len: blen,
            };
            let mut uio = Uio {
                uio_iov: &mut iov,
                uio_offset: 0,
                uio_resid: blen,
                uio_segflg: UioSeg::UIO_USERSPACE,
                uio_rw: UioRw::UIO_READ,
                uio_procp: Some(p),
            };
            bpfread::<G>(d, &mut uio, IO_NDELAY).expect("bpfread");
            let got = blen - uio.uio_resid;
            bpfclose::<G>(d, 0, 0, None).expect("bpfclose");
            crate::testutil::user_bytes(UBUF, got).expect("the buffer")
        });
        let bh: BpfHdr = hal::mem::pod::at(&buf, 0).expect("a header");
        assert_eq!((bh.bh_caplen, bh.bh_datalen), (72, 72));
        // A listener finds the packet at an aligned address, 12 bytes after the header's.
        let at = usize::from(bh.bh_hdrlen);
        assert!((at + 12).is_multiple_of(4));
        assert_eq!(buf[at..at + 12], hdr.to_bytes());
        assert_eq!(buf[at + 12..at + 72], packet);
    }

    #[test]
    fn a_packet_sent_through_it_is_dropped() {
        let _g = setup();
        let ifp = create(0);
        let dst = sin([10, 0, 0, 1]);
        let view = SockaddrView::new(&dst).expect("an address");
        let out = || crate::net::mbuf::MBUFPL.nout();
        let before = out();
        let m = test_packet(0, 60);
        assert_eq!(
            ifp.driver().output(ifp, m, view, None),
            Err(Errno::EAFNOSUPPORT)
        );
        assert_eq!(out(), before, "the packet is freed");
    }

    #[test]
    fn its_address_is_its_link_level_name_and_is_counted() {
        let _g = setup();
        let ifp = create(1);
        let sc = enc_of(ifp);
        assert!(read(|net| enc_getifa(net, 1, 0)).is_none());
        assert!(read(|net| enc_getifa(net, 0, 2)).is_none());
        for unit in [0, 1] {
            let ifa = read(|net| enc_getifa(net, 0, unit)).expect("enc1's address");
            assert!(ifa.is(&sc.ifa.ifa));
            assert_eq!(ifa.count(), 2);
            assert!(ifa.ifa_ifp.get().is_some_and(|i| core::ptr::eq(i, ifp)));
            let w = NETLOCK.read();
            let net = NetHeld::of(&w).expect("the net lock's witness");
            let sa = ifa.ifa_addr(&net).expect("an address");
            let sadl = ifp.sadl();
            let sdl = sadl.as_deref().expect("if_alloc_sadl's");
            let want = hal::user::bytes_of(core::slice::from_ref(sdl));
            assert_eq!(
                sa.as_bytes(),
                &want[..usize::from(sdl.sdl_len).min(want.len())]
            );
            assert_eq!(sa.family(), sysdefs::net::socket::AF_LINK);
            assert!(ifa.ifa_netmask(&net).is_none() && ifa.ifa_dstaddr(&net).is_none());
        }
        assert_eq!(sc.ifa.ifa_refcnt.read(), 1);
        assert_eq!(destroy(1), Ok(()));
    }

    #[test]
    #[should_panic(expected = "not an enc interface")]
    fn an_interface_of_another_driver_has_no_enc_softc() {
        let _g = setup();
        let (ifp, _d) = test_ifnet(b"tst0");
        let _ = enc_of(ifp);
    }
}
/* </TESTS> */
