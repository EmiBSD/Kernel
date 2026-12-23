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
 * Copyright 2001 Niels Provos <provos@citi.umich.edu>
 * All rights reserved.
 *
 * Redistribution and use in source and binary forms, with or without
 * modification, are permitted provided that the following conditions
 * are met:
 * 1. Redistributions of source code must retain the above copyright
 *    notice, this list of conditions and the following disclaimer.
 * 2. Redistributions in binary form must reproduce the above copyright
 *    notice, this list of conditions and the following disclaimer in the
 *    documentation and/or other materials provided with the distribution.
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

/*
 * The authors of this code are John Ioannidis (ji@tla.org),
 * Angelos D. Keromytis (kermit@csd.uch.gr) and
 * Niels Provos (provos@physnet.uni-hamburg.de).
 *
 * This code was written by John Ioannidis for BSD/OS in Athens, Greece,
 * in November 1995.
 *
 * Ported to OpenBSD and NetBSD, with additional transforms, in December 1996,
 * by Angelos D. Keromytis.
 *
 * Additional transforms and features in 1997 and 1998 by Angelos D. Keromytis
 * and Niels Provos.
 *
 * Copyright (C) 1995, 1996, 1997, 1998 by John Ioannidis, Angelos D. Keromytis
 * and Niels Provos.
 * Copyright (c) 2001, Angelos D. Keromytis, Niels Provos.
 * Copyright (c) 2002 - 2010 Henning Brauer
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
//! The packet filter's logging interface, pflog(4): `net/if_pflog.h` and `net/if_pflog.c`. pf
//! hands the packets its `log` rules match to [`pflog_packet`], which shows each, behind a
//! `struct pfloghdr` that says what was decided and by which rule, to the bpf(4) listeners of
//! the interface the rule names (`pflogd(8)`, `tcpdump(8)`). The interfaces are cloned
//! (`ifconfig pflog0 create`); nothing is sent through one: a packet routed to it is dropped.
//!
//! Upstream: sys/net/if_pflog.c @ 3ce1f3f79392, sys/net/if_pflog.h @ 3ce1f3f79392
//! LZ: sys/net/if_pflog.rs@e8249449d905
//!
//! Status: unwired until N8.7 (decision 59): `bsd`'s copy runs the image, and its
//! `pflogattach` and its pf's `PFLOG_PACKET`s are this module's callers then. The header a
//! listener reads (`struct pfloghdr`, `PFLOG_HDRLEN`) is `sysdefs::net::if_pflog`'s.
//!
//! ## Deviations
//! - A destroyed interface's softc is not freed (the C frees it, if_pflog.c:134): the interface
//!   list and the index map lend it as `&'static`, as enc(4)'s and vlan(4)'s
//!   (docs/SCAFFOLDING.md). Only `vmstat -m`'s `devbuf` shows it.
//! - The packets and bytes logged are counted per interface with atomic adds, where the C's
//!   plain increments of the shared words, under the net lock shared, lose counts between two
//!   CPUs (if_pflog.c:248-249; docs/OPENBSD_BUGS.md row 690).
//! - The packet's socket is looked up without pf's lock, which the lookup does not need and
//!   the C asserts there (row 600): the uid and the pid logged are the C's, and OpenBSD's
//!   `splassert: pf_socket_lookup` console lines are not printed.
//! - `PFLOGDEBUG` is not defined: `DPRINTF` expands to nothing and is not here.
//!
//! ## Redesign
//! - `struct pflog_softc` cast from `if_softc` -> [`Pflog`], the interface's [`NetDriver`]
//!   itself: `pflogoutput` and `pflogioctl` are its methods and `if_softc`'s cast the downcast
//!   of the driver, so an interface of another driver is `panic(9)`.
//! - `pflog_ifs`, a list searched by unit for every logged packet -> [`PFLOG_IFS`], a net cell
//!   of 256 slots, one per number a rule can name (`logif`, a `u_int8_t`): the lookup is one
//!   load with no bound to check. An interface past unit 255 is in no slot: it exists, and no
//!   rule reaches it, as in the C. Read with the net lock's shared witness and written with
//!   the exclusive one, so `NET_ASSERT_LOCKED()` is the argument.
//! - `pflog_packet` answers `false` for the C's -1 (a descriptor with no kif or no packet) and
//!   `true` for its 0; the rule and the descriptor are references. The C's `ruleset` is the
//!   anchor it belongs to: the logger reads its anchor's name alone, and the kernel's
//!   `PfRuleset` has no way back to its anchor; the main ruleset's has an empty name, which is
//!   what the C's NULL leaves in the header.
//! - The header is a [`Pfloghdr`] value tapped through its bytes ([`bytes_of`]).
//!
//! **Cost against the C**, a logged packet: one load for the list walk of `pflog_getif`; two
//! atomic adds for two plain ones. **Lock and spl transitions**: none of its own, as the C.

use core::any::Any;

use hal::mem::malloc::{M_WAITOK, MBox};
use hal::sync::netlock::NetHeld;
use hal::sync::rwlock::Guarded;
use hal::user::bytes_of;
use sysdefs::base::endian::htonl;
use sysdefs::base::errno::Errno;
use sysdefs::base::types::Uid;
use sysdefs::net::bpf::{BPF_DIRECTION_OUT, DLT_PFLOG};
use sysdefs::net::if_::{IFF_RUNNING, IFF_UP, IFT_PFLOG, IFXF_CLONED};
use sysdefs::net::if_pflog::{PFLOG_HDRLEN, PFLOG_REAL_HDRLEN, Pfloghdr};
use sysdefs::net::pfvar::{PF_DROP, PF_LOG_USER, PFRES_MATCH};
use sysdefs::net::sockio::SIOCSIFFLAGS;

use crate::assert::kpanic;
use crate::base::prf::Str;
use crate::net::bpf::{bpf_mtap_hdr, bpfattach};
use crate::net::if_::{
    M_DEVBUF, clone_name, if_alloc_sadl, if_attach, if_clone_attach, if_counters_alloc, if_detach,
};
use crate::net::if_var::{Cloner, IfCounters, Ifnet, NetDriver, counters_pkt};
use crate::net::mbuf::{MHLEN, MLEN, MbufBox};
use crate::net::pf::pd::{PfLoc, PfPdesc, pf_aneq};
use crate::net::pf::pfvar::{PfAnchor, PfRule, pf_addrcpy};
use crate::net::pf::rule_aux::pf_socket_lookup;
use crate::net::proto::SockaddrView;
use crate::net::route::Rtentry;
use crate::proc::{NO_PID, ProcGlue};

/// `PFLOGMTU`.
const PFLOGMTU: u32 = (32768 + MHLEN + MLEN) as u32;

/// The units a rule can name: `logif` is a `u_int8_t`.
const PFLOG_UNITS: usize = u8::MAX as usize + 1;

/// `struct pflog_softc`: one pflog interface, its own driver.
pub struct Pflog {
    /// `sc_if`.
    sc_if: Ifnet,
    /// `sc_unit`.
    sc_unit: i32,
}

/// `struct if_clone pflog_cloner`: the `pflog` cloner.
pub struct PflogCloner;

/// `pflog_cloner`.
pub static PFLOG_CLONER: PflogCloner = PflogCloner;

/// `pflog_ifs`, `[N]`: the interfaces by the number a rule names.
static PFLOG_IFS: Guarded<[Option<&'static Pflog>; PFLOG_UNITS]> =
    Guarded::new_net([None; PFLOG_UNITS]);

impl Cloner for PflogCloner {
    fn name(&self) -> &'static [u8] {
        b"pflog"
    }

    fn create(&'static self, unit: i32) -> Result<(), Errno> {
        pflog_clone_create(unit);
        Ok(())
    }

    fn has_destroy(&self) -> bool {
        true
    }

    fn destroy(&self, ifp: &'static Ifnet) -> Result<(), Errno> {
        pflog_clone_destroy(ifp);
        Ok(())
    }
}

impl NetDriver for Pflog {
    /// `pflogoutput`: drop packet.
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

    /// `pflogioctl`: running follows up; `ENOTTY` for any other request.
    fn ioctl(&self, ifp: &'static Ifnet, cmd: u64, _data: &mut [u8]) -> Result<(), Errno> {
        match cmd {
            SIOCSIFFLAGS => {
                let flags = ifp.if_flags.get();
                ifp.if_flags.set(if flags & IFF_UP != 0 {
                    flags | IFF_RUNNING
                } else {
                    flags & !IFF_RUNNING
                });
                Ok(())
            }
            _ => Err(Errno::ENOTTY),
        }
    }

    fn as_any(&self) -> Option<&(dyn Any + Send + Sync)> {
        Some(self)
    }
}

/// `ifp->if_softc` of a pflog interface: the [`Pflog`] its driver is. `panic(9)` for an
/// interface of another driver (the C's cast would read another softc).
fn pflog_of(ifp: &Ifnet) -> &'static Pflog {
    let sc = ifp
        .if_driver
        .get()
        .and_then(|d| (**d).as_any())
        .and_then(|a| a.downcast_ref::<Pflog>());
    match sc {
        Some(sc) => sc,
        None => ifp
            .if_xname
            .with_str(|n| kpanic(format_args!("{}: not a pflog interface", Str(n)))),
    }
}

/// `f` with the net lock taken exclusively (`NET_LOCK()` .. `NET_UNLOCK()`).
fn net_locked<R>(f: impl FnOnce(&NetHeld<'_>) -> R) -> R {
    hal::sync::netlock::lock();
    let r = hal::sync::netlock::lend_detached(f);
    hal::sync::netlock::unlock();
    r
}

/// The slot of the unit `unit` set to `sc`; a unit no rule can name has none.
fn pflog_list(unit: i32, sc: Option<&'static Pflog>) {
    if let Ok(i) = u8::try_from(unit) {
        net_locked(|net| PFLOG_IFS.get_mut(&mut net.writer())[usize::from(i)] = sc);
    }
}

/// `pflogattach(npflog)`: the pseudo-device's attach: the cloner registered.
pub fn pflogattach(_npflog: i32) {
    if_clone_attach(&PFLOG_CLONER);
}

/// `pflog_clone_create(ifc, unit)`: `pflog<unit>` made, attached and listed.
fn pflog_clone_create(unit: i32) {
    let sc = Pflog {
        sc_if: Ifnet::new(),
        sc_unit: unit,
    };
    let Some(b) = MBox::new(M_DEVBUF, M_WAITOK, sc) else {
        kpanic(format_args!("pflog_clone_create: out of memory"));
    };
    // Leaked: the deviation in the module's docs.
    let sc: &'static Pflog = MBox::leak(b);

    let ifp = &sc.sc_if;
    // A cloner's unit is never negative.
    let n = u32::try_from(unit).unwrap_or(0);
    ifp.if_xname.set(clone_name(PFLOG_CLONER.name(), n));
    // if_softc, if_ioctl, if_output: the driver's.
    if ifp.if_driver.set(sc).is_err() {
        kpanic(format_args!(
            "pflog_clone_create: a fresh interface with a driver"
        ));
    }
    ifp.if_mtu.set(PFLOGMTU);
    ifp.if_xflags.set(IFXF_CLONED);
    ifp.if_type.set(IFT_PFLOG);
    ifp.if_hdrlen.set(PFLOG_HDRLEN as u8);
    if_counters_alloc(ifp);
    if_attach(ifp);
    if_alloc_sadl(ifp);

    bpfattach(&ifp.if_bpf, ifp, DLT_PFLOG, PFLOG_HDRLEN as u32);

    pflog_list(unit, Some(sc));
}

/// `pflog_clone_destroy(ifp)`: the interface off the list, so no packet is logged to it any
/// more, and detached.
fn pflog_clone_destroy(ifp: &'static Ifnet) {
    pflog_list(pflog_of(ifp).sc_unit, None);

    if_detach(ifp);
    // free(sc, M_DEVBUF, sizeof(*sc)): kept (the module's deviations).
}

/// `pflog_packet(pd, reason, rm, am, ruleset, trigger)`: the packet of `pd` shown to the
/// listeners of the pflog interface `trigger` names (`rm` without one), with what pf decided
/// about it, the rule `rm`, in the anchor `anchor` whose rule `am` called it, and, for a rule
/// that logs users, the credentials of the packet's socket, looked up now if nobody has.
/// `false`, and nothing shown, for a descriptor without its kif or its packet. The proof is
/// the C's `NET_ASSERT_LOCKED()`; pf's lock may be held or not.
pub fn pflog_packet<G: ProcGlue>(
    net: &NetHeld<'_>,
    pd: &mut PfPdesc<'_>,
    reason: u8,
    rm: &PfRule,
    am: Option<&PfRule>,
    anchor: Option<&PfAnchor>,
    trigger: Option<&PfRule>,
) -> bool {
    let Some(kif) = pd.kif else {
        return false;
    };
    if pd.m.is_none() {
        return false;
    }
    let trigger = trigger.unwrap_or(rm);
    let sc = PFLOG_IFS.get(&net.reader())[usize::from(trigger.wire.logif)];
    let Some(ifn) = sc.map(|sc| &sc.sc_if).filter(|ifn| ifn.if_bpf.is_set()) else {
        return true;
    };

    let nr = rm.nr.get();
    let mut hdr = Pfloghdr {
        length: PFLOG_REAL_HDRLEN as u8,
        // Default rule does not pass packets dropped for other reasons.
        action: if nr == u32::MAX && u16::from(reason) != PFRES_MATCH {
            PF_DROP
        } else {
            rm.wire.action
        },
        reason,
        ifname: kif.pfik_name,
        rule_uid: rm.wire.cuid,
        rule_pid: rm.wire.cpid,
        uid: Uid::MAX,
        pid: NO_PID,
        dir: pd.dir,
        af: pd.af,
        naf: pd.naf,
        sport: pd.nsport,
        dport: pd.ndport,
        ..Pfloghdr::default()
    };

    if let Some(am) = am {
        hdr.rulenr = htonl(am.nr.get());
        hdr.subrulenr = htonl(nr);
        if let Some(a) = anchor {
            // strlcpy: the last byte stays 0.
            let room = hdr.ruleset.len() - 1;
            for (d, s) in hdr.ruleset[..room]
                .iter_mut()
                .zip(a.name.iter().take_while(|c| **c != 0))
            {
                *d = *s;
            }
        }
    } else {
        hdr.rulenr = htonl(nr);
        hdr.subrulenr = u32::MAX;
    }

    if trigger.wire.log & PF_LOG_USER != 0 {
        if pd.lookup.done == 0 {
            pd.lookup.done = if pf_socket_lookup::<G>(net, pd) {
                1
            } else {
                -1
            };
        }
        if pd.lookup.done > 0 {
            hdr.uid = pd.lookup.uid;
            hdr.pid = pd.lookup.pid;
        }
    }

    if pd.src != PfLoc::None
        && pd.dst != PfLoc::None
        && (pd.af != pd.naf
            || pf_aneq(&pd.ld_addr(pd.src), &pd.nsaddr, pd.naf)
            || pf_aneq(&pd.ld_addr(pd.dst), &pd.ndaddr, pd.naf)
            || pd.osport != pd.nsport
            || pd.odport != pd.ndport)
    {
        hdr.rewritten = 1;
    }
    pf_addrcpy(&mut hdr.saddr, &pd.nsaddr, pd.naf);
    pf_addrcpy(&mut hdr.daddr, &pd.ndaddr, pd.naf);

    let Some(m) = pd.m.as_deref() else {
        return false;
    };
    if let Some(c) = ifn.if_counters.get() {
        let len = m.m_pkthdr().len.get();
        counters_pkt(
            c,
            IfCounters::IfcOpackets,
            IfCounters::IfcObytes,
            len as u64,
        );
    }

    let _ = bpf_mtap_hdr(
        &ifn.if_bpf,
        bytes_of(core::slice::from_ref(&hdr)),
        m,
        BPF_DIRECTION_OUT,
    );

    true
}

/// The pflog interfaces forgotten: they live in an earlier test's memory (`testing.md`, the
/// test resets).
#[cfg(any(test, feature = "doubles"))]
pub fn pflog_test_reset() {
    net_locked(|net| *PFLOG_IFS.get_mut(&mut net.writer()) = [None; PFLOG_UNITS]);
}
/* </CODE> */

/* <TESTS> */
#[cfg(test)]
pub(crate) mod tests {
    use std::sync::MutexGuard;
    use std::vec::Vec;

    use hal::sync::netlock::NETLOCK;
    use sysdefs::base::syslimits::PATH_MAX;
    use sysdefs::base::types::{Dev, makedev};
    use sysdefs::net::bpf::{BIOCGBLEN, BIOCGDIRFILT, BIOCGDLT, BIOCIMMEDIATE, BIOCSETIF, BpfHdr};
    use sysdefs::net::if_::{IFF_MULTICAST, IfData, Ifreq};
    use sysdefs::net::pfvar::{
        PF_ANCHOR_NAME_SIZE, PF_IN, PF_LOG, PF_MATCH, PF_OUT, PF_PASS, PFRES_BADOFF, PfAddr,
        PfRuleWire,
    };
    use sysdefs::net::socket::{AF_INET, AF_INET6};
    use sysdefs::net::sockio::SIOCSIFMTU;

    use super::*;
    use crate::file::uio::{Iovec, Uio, UioRw, UioSeg};
    use crate::fs::spec::CLONE_SHIFT;
    use crate::fs::vnode::IO_NDELAY;
    use crate::net::bpf::tests::test_revoke_install;
    use crate::net::bpf::{bpf_test_reset, bpfclose, bpfioctl, bpfopen, bpfread};
    use crate::net::if_::tests::with_smr_thread;
    use crate::net::if_::{
        if_clone_destroy, if_getdata, if_ioctl, if_put, if_unit, test_ifnet, test_packet,
    };
    use crate::net::pf::pd::testpd::{TCP, UDP, desc, ip, port};
    use crate::net::pf::pfvar::{PfRuleRef, PfiKif};
    use crate::net::pf::pfvar_priv::testpf;
    use crate::net::route::tests::sin;
    use crate::net::socket::{SoInit, soalloc};
    use crate::netinet::in_pcb::{in_pcballoc, in_pcbset_addr, testinet};
    use crate::netinet::tcp_subr::testtcp;
    use crate::netinet::udp_usrreq::{testudp, udp_init};
    use crate::proc::Thread;

    type G = testinet::G;

    /// The tests' user memory bpf's own tests read into (they hold the same lock).
    const UBUF: usize = crate::testutil::USER_BASE + 0x2_9000;

    const A: [u8; 16] = [0x20, 1, 0xd, 0xb8, 0, 1, 0, 2, 0, 3, 0, 4, 0, 5, 0xff, 0xfe];
    const B: [u8; 16] = [0xfd, 3, 0xe, 0xb9, 9, 9, 8, 8, 7, 7, 6, 6, 5, 5, 0x12, 0x34];

    /// pf's turn (the first), then the network fixture's lock.
    type Held = (MutexGuard<'static, ()>, MutexGuard<'static, ()>);

    /// The pf pools, the interface layer, the control block tables and no pflog interface.
    fn setup() -> (Held, &'static Thread<G>) {
        let turn = testpf::setup();
        let (g, p) = testtcp::setup();
        udp_init::<G>();
        reset();
        ((turn, g), p)
    }

    /// No pflog interface, and no listener of bpf's.
    fn reset() {
        klocked(bpf_test_reset);
        test_revoke_install();
        pflog_test_reset();
        static ONCE: std::sync::Once = std::sync::Once::new();
        ONCE.call_once(|| pflogattach(1));
    }

    /// `pflog0` with somebody who listens, for a test that holds the turns that [`setup`] takes;
    /// both go with it.
    #[cfg(feature = "pflog")]
    pub(crate) struct Log(Option<Listener>);

    #[cfg(feature = "pflog")]
    impl Log {
        pub(crate) fn new(p: &'static Thread<G>) -> Self {
            reset();
            create(0);
            Self(Some(Listener::new(9, b"pflog0", p)))
        }

        /// The records since the last call.
        pub(crate) fn read(&self) -> Vec<(Pfloghdr, Vec<u8>)> {
            self.0.as_ref().map_or_else(Vec::new, Listener::read)
        }
    }

    #[cfg(feature = "pflog")]
    impl Drop for Log {
        fn drop(&mut self) {
            self.0 = None;
            if !std::thread::panicking() {
                assert_eq!(destroy(0), Ok(()));
            }
        }
    }

    /// Gives a lock back when it goes, also when a test fails under it: the next test's setup
    /// would wait for it for ever.
    struct Back(fn());

    impl Drop for Back {
        fn drop(&mut self) {
            (self.0)();
        }
    }

    /// `f` under the kernel lock (the cloners' and the requests' context).
    fn klocked<R>(f: impl FnOnce() -> R) -> R {
        hal::sync::klock::kernel_lock();
        let _back = Back(hal::sync::klock::kernel_unlock);
        f()
    }

    /// The interface `pflog<unit>`, if it is attached.
    fn attached(unit: u32) -> Option<&'static Ifnet> {
        let ifp = klocked(|| if_unit(&clone_name(b"pflog", unit)))?;
        if_put(Some(ifp));
        Some(ifp)
    }

    /// `ifconfig pflog<unit> create`.
    fn create(unit: u32) -> &'static Ifnet {
        assert_eq!(klocked(|| PFLOG_CLONER.create(unit as i32)), Ok(()));
        attached(unit).expect("created")
    }

    /// `ifconfig pflog<unit> destroy`.
    fn destroy(unit: u32) -> Result<(), Errno> {
        let name: Vec<u8> = clone_name(b"pflog", unit)
            .iter()
            .copied()
            .take_while(|c| *c != 0)
            .collect();
        klocked(|| with_smr_thread(|| if_clone_destroy(&name)))
    }

    /// `f` with the net lock shared, as the packet path has it.
    fn read<R>(f: impl FnOnce(&NetHeld<'_>) -> R) -> R {
        let w = NETLOCK.read();
        f(&NetHeld::of(&w).expect("the net lock's witness"))
    }

    /// Whether the number `n` finds an interface.
    fn listed(n: u8) -> bool {
        read(|net| PFLOG_IFS.get(&net.reader())[usize::from(n)].is_some())
    }

    /// The packets and bytes sent, as `netstat -I` reads them (`if_getdata`).
    fn sent(ifp: &Ifnet) -> (u64, u64) {
        let mut d: IfData = hal::user::zeroed();
        if_getdata(ifp, &mut d);
        (d.ifi_opackets, d.ifi_obytes)
    }

    /// A `bpf(4)` descriptor on an interface.
    struct Listener {
        dev: Dev,
        blen: usize,
        p: &'static Thread<G>,
    }

    impl Listener {
        fn new(minor: u32, ifname: &[u8], p: &'static Thread<G>) -> Self {
            let dev = makedev(23, minor << CLONE_SHIFT);
            let req = |cmd, arg: &[u8]| {
                let mut b = [0u8; 32];
                b[..arg.len()].copy_from_slice(arg);
                klocked(|| bpfioctl::<G>(dev, cmd, &mut b, 0, p)).expect("bpfioctl");
                u32::from_ne_bytes([b[0], b[1], b[2], b[3]])
            };
            klocked(|| bpfopen::<G>(dev, 0, 0, p)).expect("bpfopen");
            req(BIOCSETIF, ifname);
            assert_eq!(req(BIOCGDLT, &[]), DLT_PFLOG);
            assert_eq!(req(BIOCGDIRFILT, &[]), 0);
            req(BIOCIMMEDIATE, &1i32.to_ne_bytes());
            let blen = req(BIOCGBLEN, &[]) as usize;
            Self { dev, blen, p }
        }

        /// The records waiting, each the logger's header and the packet's bytes.
        fn read(&self) -> Vec<(Pfloghdr, Vec<u8>)> {
            let mut iov = [Iovec::new()];
            iov[0] = Iovec {
                iov_base: core::ptr::without_provenance_mut(UBUF),
                iov_len: self.blen,
            };
            let mut uio = Uio {
                uio_iov: &mut iov,
                uio_offset: 0,
                uio_resid: self.blen,
                uio_segflg: UioSeg::UIO_USERSPACE,
                uio_rw: UioRw::UIO_READ,
                uio_procp: Some(self.p),
            };
            match klocked(|| bpfread::<G>(self.dev, &mut uio, IO_NDELAY)) {
                Err(Errno::EWOULDBLOCK) => return Vec::new(),
                r => r.expect("bpfread"),
            }
            let got = self.blen - uio.uio_resid;
            let buf = crate::testutil::user_bytes(UBUF, got).expect("the buffer");
            let mut all = Vec::new();
            let mut at = 0;
            while at < buf.len() {
                let bh: BpfHdr = hal::mem::pod::at(&buf, at).expect("a header");
                assert_eq!(bh.bh_caplen, bh.bh_datalen);
                let from = at + usize::from(bh.bh_hdrlen);
                let end = from + bh.bh_caplen as usize;
                // pflogd and tcpdump read the header where bpf puts it, aligned.
                assert!((from + PFLOG_HDRLEN).is_multiple_of(4));
                let h = hal::mem::pod::at(&buf, from).expect("a pfloghdr");
                all.push((h, buf[from + PFLOG_HDRLEN..end].to_vec()));
                at = end.next_multiple_of(4);
            }
            all
        }
    }

    impl Drop for Listener {
        fn drop(&mut self) {
            let _ = klocked(|| bpfclose::<G>(self.dev, 0, 0, None));
        }
    }

    /// A rule numbered `nr` logging to pflog`logif` with the flags `log`, loaded by user `u`,
    /// process `u + 1`.
    fn rule(nr: u32, action: u8, log: u8, logif: u8, u: u32) -> PfRuleRef {
        let mut wire = PfRuleWire::zeroed();
        (wire.action, wire.log, wire.logif) = (action, log, logif);
        (wire.cuid, wire.cpid) = (u, u as i32 + 1);
        let r = testpf::rule_of(wire, |_| {});
        r.nr.set(nr);
        r
    }

    /// A segment of 28 bytes from port `s` to port `d`.
    fn segment(s: u16, d: u16) -> Vec<u8> {
        let mut b = std::vec![0u8; 28];
        b[..2].copy_from_slice(&s.to_be_bytes());
        b[2..4].copy_from_slice(&d.to_be_bytes());
        b[12] = 5 << 4;
        b
    }

    /// The descriptor of `b` on `kif`, not translated.
    fn pdesc<'a>(b: &[u8], kif: Option<&'a PfiKif>, dir: u8) -> PfPdesc<'a> {
        let mut pd: PfPdesc<'a> = desc(b);
        (pd.kif, pd.dir) = (kif, dir);
        let off = pd.off as usize;
        let p = |i: usize| u16::from_ne_bytes([b[off + i], b[off + i + 1]]);
        (pd.osport, pd.odport) = (p(0), p(2));
        (pd.nsport, pd.ndport) = (pd.osport, pd.odport);
        pd
    }

    /// An anchor whose name is `name`.
    fn anchor(name: &[u8]) -> PfAnchor {
        let mut n = [0u8; PF_ANCHOR_NAME_SIZE];
        n[..name.len()].copy_from_slice(name);
        PfAnchor::new(None, n, [0; PATH_MAX])
    }

    /// The name `n` in a field of 16 bytes.
    fn name16(n: &[u8]) -> [u8; 16] {
        let mut b = [0u8; 16];
        b[..n.len()].copy_from_slice(n);
        b
    }

    /// What every table row starts from: the packet of [`pdesc`] going out, the rule 7 of
    /// user 100 passing it, no anchor.
    fn base(af: u8, saddr: PfAddr, daddr: PfAddr) -> Pfloghdr {
        Pfloghdr {
            length: 100,
            af,
            action: PF_PASS,
            reason: 0,
            ifname: name16(b"em0"),
            ruleset: [0; 16],
            rulenr: 7u32.to_be(),
            subrulenr: u32::MAX,
            uid: u32::MAX,
            pid: NO_PID,
            rule_uid: 100,
            rule_pid: 101,
            dir: PF_OUT,
            rewritten: 0,
            naf: af,
            pad: [0],
            saddr,
            daddr,
            sport: port(1234),
            dport: port(80),
        }
    }

    /// The header of each kind of logged packet, in both families: what the C's fields say,
    /// written out.
    #[test]
    fn the_header_says_what_was_decided_and_by_which_rule() {
        let (_g, p) = setup();
        create(1);
        create(2);
        let l1 = Listener::new(9, b"pflog1", p);
        let l2 = Listener::new(10, b"pflog2", p);
        let em0 = testpf::kif("em0");
        let long = [b'x'; 63];

        for af in [AF_INET, AF_INET6] {
            let b = ip(af, TCP, &A, &B, &segment(1234, 80));
            let desc = || pdesc(&b, Some(&em0), PF_OUT);
            let (src, dst) = (desc().nsaddr, desc().ndaddr);
            let want = base(af, src, dst);
            // `log` for `pd` and `reason`: its one record, on `l`.
            let one = |l: &Listener,
                       mut pd: PfPdesc<'_>,
                       reason: u16,
                       (rm, am, a, t): (
                &PfRule,
                Option<&PfRule>,
                Option<&PfAnchor>,
                Option<&PfRule>,
            )| {
                assert!(read(|net| pflog_packet::<G>(
                    net,
                    &mut pd,
                    reason as u8,
                    rm,
                    am,
                    a,
                    t
                )));
                let mut got = l.read();
                assert_eq!(got.len(), 1);
                assert!(l1.read().is_empty() && l2.read().is_empty());
                let (h, data) = got.remove(0);
                assert_eq!(data, b, "the packet follows its header");
                h
            };
            let r7 = rule(7, PF_PASS, PF_LOG, 1, 100);

            assert_eq!(one(&l1, desc(), PFRES_MATCH, (&r7, None, None, None)), want);

            // The direction, the reason and the rule's action.
            let r9 = rule(9, PF_DROP, PF_LOG, 1, 100);
            let mut pd = desc();
            pd.dir = PF_IN;
            assert_eq!(
                one(&l1, pd, PFRES_BADOFF, (&r9, None, None, None)),
                Pfloghdr {
                    dir: PF_IN,
                    reason: 1,
                    action: PF_DROP,
                    rulenr: 9u32.to_be(),
                    ..want
                }
            );

            // The default rule passes, but not a packet dropped for another reason.
            let all = rule(u32::MAX, PF_PASS, PF_LOG, 1, 100);
            for (reason, action) in [(PFRES_MATCH, PF_PASS), (PFRES_BADOFF, PF_DROP)] {
                assert_eq!(
                    one(&l1, desc(), reason, (&all, None, None, None)),
                    Pfloghdr {
                        action,
                        reason: reason as u8,
                        rulenr: u32::MAX,
                        ..want
                    }
                );
            }

            // In an anchor: its rule, the rule inside, and the anchor's name, cut at 15.
            let r3 = rule(3, PF_PASS, 0, 2, 500);
            for (a, ruleset) in [
                (Some(anchor(b"ftp-proxy")), name16(b"ftp-proxy")),
                (Some(anchor(&long)), name16(&long[..15])),
                (Some(anchor(b"")), [0; 16]),
                (None, [0; 16]),
            ] {
                assert_eq!(
                    one(&l1, desc(), PFRES_MATCH, (&r7, Some(&r3), a.as_ref(), None)),
                    Pfloghdr {
                        ruleset,
                        rulenr: 3u32.to_be(),
                        subrulenr: 7u32.to_be(),
                        ..want
                    }
                );
            }
            // Without the anchor's rule its name is not logged.
            let ftp = anchor(b"ftp-proxy");
            assert_eq!(
                one(&l1, desc(), PFRES_MATCH, (&r7, None, Some(&ftp), None)),
                want
            );

            // The rule that asked for the log chooses the interface, and nothing else.
            let r5 = rule(5, PF_MATCH, PF_LOG, 2, 900);
            assert_eq!(
                one(&l2, desc(), PFRES_MATCH, (&r7, None, None, Some(&r5))),
                want
            );

            // Translated: an address or a port of either end.
            let mut other = dst;
            other.addr8[3] ^= 1;
            let edit: [(fn(&mut PfPdesc<'_>, PfAddr), fn(&mut Pfloghdr, PfAddr)); 4] = [
                (|pd, a| pd.nsaddr = a, |h, a| h.saddr = a),
                (|pd, a| pd.ndaddr = a, |h, a| h.daddr = a),
                (|pd, _| pd.nsport = port(5), |h, _| h.sport = port(5)),
                (|pd, _| pd.ndport = port(6), |h, _| h.dport = port(6)),
            ];
            for (f, g) in edit {
                let mut pd = desc();
                f(&mut pd, other);
                let mut want = Pfloghdr {
                    rewritten: 1,
                    ..want
                };
                g(&mut want, other);
                assert_eq!(one(&l1, pd, PFRES_MATCH, (&r7, None, None, None)), want);
            }
            // A packet whose addresses are not known yet is never called translated.
            let mut pd = desc();
            pd.src = PfLoc::None;
            pd.nsport = port(5);
            assert_eq!(
                one(&l1, pd, PFRES_MATCH, (&r7, None, None, None)),
                Pfloghdr {
                    sport: port(5),
                    ..want
                }
            );

            // The other family: rewritten, the new addresses in the new family.
            let mut pd = desc();
            pd.naf = if af == AF_INET { AF_INET6 } else { AF_INET };
            (pd.nsaddr, pd.ndaddr) = (PfAddr { addr8: B }, PfAddr { addr8: A });
            let naf = pd.naf;
            let cut = |a: [u8; 16]| {
                let mut b = [0u8; 16];
                let n = if naf == AF_INET { 4 } else { 16 };
                b[..n].copy_from_slice(&a[..n]);
                PfAddr { addr8: b }
            };
            assert_eq!(
                one(&l1, pd, PFRES_MATCH, (&r7, None, None, None)),
                Pfloghdr {
                    naf,
                    rewritten: 1,
                    saddr: cut(B),
                    daddr: cut(A),
                    ..want
                }
            );
        }
    }

    /// Row 600: the user of the packet's socket, looked up with pf's lock not held; once per
    /// packet, and only for a rule that logs users.
    #[test]
    fn a_rule_that_logs_users_logs_the_sockets() {
        let (_g, p) = setup();
        create(0);
        let l = Listener::new(9, b"pflog0", p);
        let em0 = testpf::kif("em0");
        let (us, them) = ([10, 0, 2, 15], [10, 0, 2, 2]);
        let so = soalloc(
            &testudp::UdpProto,
            crate::net::mbuf::M_WAIT,
            SoInit {
                so_type: sysdefs::net::socket::SOCK_DGRAM,
                state: 0,
                options: 0,
                linger: 0,
                timeo: 0,
                euid: 1001,
                ruid: 7,
                egid: 8,
                rgid: 9,
                cpid: 1003,
            },
        )
        .expect("a socket");
        let inp = in_pcballoc(
            &so,
            crate::netinet::udp_usrreq::udbtable::<G>(),
            crate::net::mbuf::M_WAIT,
        )
        .expect("a control block");
        in_pcbset_addr(&inp, &testudp::sin(them, 80), &testudp::sin(us, 1234), 0).expect("bound");

        let pad = |a: [u8; 4]| {
            let mut b = [0u8; 16];
            b[..4].copy_from_slice(&a);
            b
        };
        let ours = ip(AF_INET, UDP, &pad(us), &pad(them), &segment(1234, 80));
        let nobodys = ip(AF_INET, UDP, &pad(us), &pad(them), &segment(1235, 80));
        let user = rule(1, PF_PASS, PF_LOG | PF_LOG_USER, 0, 100);
        let plain = rule(2, PF_PASS, PF_LOG, 0, 100);
        // The packet, the lookup's state before, the rule matched and the one that logs; the
        // ids logged and the state after.
        let nobody = (u32::MAX, NO_PID);
        let rows: [(&[u8], i32, &PfRule, Option<&PfRule>, (u32, i32), i32); 7] = [
            (&ours, 0, &user, None, (1001, 1003), 1),
            (&nobodys, 0, &user, None, nobody, -1),
            (&ours, 0, &plain, None, nobody, 0),
            // The one that asked for the log says whether users are logged.
            (&ours, 0, &plain, Some(&user), (1001, 1003), 1),
            (&ours, 0, &user, Some(&plain), nobody, 0),
            // Looked up while the rules were evaluated: not again.
            (&nobodys, 1, &user, None, (55, 66), 1),
            (&ours, -1, &user, None, nobody, -1),
        ];
        for (i, (b, done, rm, trigger, ids, after)) in rows.into_iter().enumerate() {
            let mut pd = pdesc(b, Some(&em0), PF_OUT);
            (pd.lookup.uid, pd.lookup.pid, pd.lookup.done) = (55, 66, done);
            assert!(read(|net| pflog_packet::<G>(
                net, &mut pd, 0, rm, None, None, trigger
            )));
            let got = l.read();
            assert_eq!(got.len(), 1, "row {i}");
            let h = got[0].0;
            assert_eq!((h.uid, h.pid), ids, "row {i}");
            assert_eq!(pd.lookup.done, after, "row {i}");
            assert_eq!((h.rule_uid, h.rule_pid), (100, 101));
        }
        testinet::release(so, inp);
    }

    #[test]
    fn a_descriptor_without_its_interface_or_its_packet_is_not_logged() {
        let (_g, p) = setup();
        let ifp = create(0);
        let l = Listener::new(9, b"pflog0", p);
        let em0 = testpf::kif("em0");
        let r = rule(1, PF_PASS, PF_LOG, 0, 100);
        let b = ip(AF_INET, TCP, &A, &B, &segment(1, 2));
        let log =
            |pd: &mut PfPdesc<'_>| read(|net| pflog_packet::<G>(net, pd, 0, &r, None, None, None));
        assert!(!log(&mut pdesc(&b, None, PF_IN)));
        let mut pd = pdesc(&b, Some(&em0), PF_IN);
        pd.m = None;
        assert!(!log(&mut pd));
        assert!(l.read().is_empty());
        assert_eq!(sent(ifp), (0, 0));
    }

    /// Only a packet a listener sees is counted (`if_pflog.c:211`); the counts are what
    /// `netstat -I` reads.
    #[test]
    fn packets_are_counted_when_somebody_listens() {
        let (_g, p) = setup();
        let ifp = create(3);
        let em0 = testpf::kif("em0");
        let r = rule(1, PF_PASS, PF_LOG, 3, 100);
        let b = ip(AF_INET, TCP, &A, &B, &segment(1, 2));
        let log = || {
            read(|net| {
                let mut pd = pdesc(&b, Some(&em0), PF_IN);
                pflog_packet::<G>(net, &mut pd, 0, &r, None, None, None)
            })
        };
        let counts = || sent(ifp);
        assert!(log(), "no listener");
        assert_eq!(counts(), (0, 0));
        let l = Listener::new(9, b"pflog3", p);
        for _ in 0..3 {
            assert!(log());
        }
        assert_eq!(counts(), (3, 3 * b.len() as u64));
        assert_eq!(l.read().len(), 3);
        // A packet is the header's and its own bytes to the listener, its own to the count.
        drop(l);
        assert!(log(), "the listener gone");
        assert_eq!(counts(), (3, 3 * b.len() as u64));
    }

    #[test]
    fn an_interface_is_made_as_the_c_makes_it_and_found_until_it_is_destroyed() {
        let (_g, p) = setup();
        assert!(!listed(0) && attached(0).is_none());
        let ifp = create(0);
        assert_eq!(ifp.if_xname.get()[..7], *b"pflog0\0");
        assert_eq!(ifp.if_type.get(), IFT_PFLOG);
        assert_eq!(ifp.if_xflags.get(), IFXF_CLONED);
        assert_eq!(ifp.if_hdrlen.get(), 100);
        assert_eq!(ifp.if_mtu.get(), 33136, "what ifconfig shows");
        assert_eq!(ifp.if_flags.get(), 0);
        assert!(listed(0) && !listed(1));
        // Every number a rule can name, and no further: pflog300 exists, and is not 44.
        create(255);
        assert!(listed(255));
        create(300);
        assert!(!listed(44) && attached(300).is_some());

        let l = Listener::new(9, b"pflog0", p);
        assert_eq!(destroy(0), Ok(()));
        assert!(attached(0).is_none() && !listed(0));
        let em0 = testpf::kif("em0");
        let r = rule(1, PF_PASS, PF_LOG, 0, 100);
        let b = ip(AF_INET, TCP, &A, &B, &segment(1, 2));
        let mut pd = pdesc(&b, Some(&em0), PF_IN);
        assert!(read(|net| pflog_packet::<G>(
            net, &mut pd, 0, &r, None, None, None
        )));
        drop(l);
        for unit in [255, 300] {
            assert_eq!(destroy(unit), Ok(()));
            assert!(attached(unit).is_none());
        }
        assert!(!listed(255));
        // The unit may be made again.
        create(0);
        assert!(listed(0));
    }

    /// The driver's answer to a request, as `if_ioctl` asks it, under both locks.
    fn req(ifp: &'static Ifnet, cmd: u64) -> Result<(), Errno> {
        let mut ifr = Ifreq::zeroed();
        klocked(|| {
            hal::sync::netlock::lock();
            let _back = Back(hal::sync::netlock::unlock);
            if_ioctl(
                ifp,
                cmd,
                hal::user::bytes_of_mut(core::slice::from_mut(&mut ifr)),
            )
        })
    }

    #[test]
    fn running_follows_up_and_nothing_is_sent_through_it() {
        let (_g, _p) = setup();
        let ifp = create(1);
        ifp.if_flags.set(IFF_UP | IFF_MULTICAST);
        assert_eq!(req(ifp, SIOCSIFFLAGS), Ok(()));
        assert_eq!(ifp.if_flags.get(), IFF_UP | IFF_MULTICAST | IFF_RUNNING);
        ifp.if_flags.set(IFF_RUNNING | IFF_MULTICAST);
        assert_eq!(req(ifp, SIOCSIFFLAGS), Ok(()));
        assert_eq!(ifp.if_flags.get(), IFF_MULTICAST);
        assert_eq!(req(ifp, SIOCSIFMTU), Err(Errno::ENOTTY));

        let dst = sin([10, 0, 0, 1]);
        let view = SockaddrView::new(&dst).expect("an address");
        let before = crate::net::mbuf::MBUFPL.nout();
        let m = test_packet(0, 60);
        assert_eq!(
            ifp.driver().output(ifp, m, view, None),
            Err(Errno::EAFNOSUPPORT)
        );
        assert_eq!(
            crate::net::mbuf::MBUFPL.nout(),
            before,
            "the packet is freed"
        );
    }

    #[test]
    #[should_panic(expected = "not a pflog interface")]
    fn an_interface_of_another_driver_has_no_pflog_softc() {
        let (_g, _p) = setup();
        let (ifp, _d) = test_ifnet(b"tst0");
        let _ = pflog_of(ifp);
    }
}
/* </TESTS> */
