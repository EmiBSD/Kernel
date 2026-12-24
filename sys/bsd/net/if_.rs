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
 * Copyright (c) 1982, 1986, 1989, 1993
 *	The Regents of the University of California.  All rights reserved.
 *
 * Redistribution and use in source and binary forms, with or without
 * modification, are permitted provided that the following conditions
 * are met:
 * 1. Redistributions of source code must retain the above copyright
 *    notice, this list of conditions and the following disclaimer.
 * 2. Redistributions in binary form must reproduce the above copyright
 *    notice, this list of conditions and the following disclaimer in the
 *    documentation and/or other materials provided with the distribution.
 * 3. Neither the name of the University nor the names of its contributors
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
 *
 *	@(#)if.h	8.1 (Berkeley) 6/10/93
 */

/*
 * Copyright (C) 1995, 1996, 1997, and 1998 WIDE Project.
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
 * 3. Neither the name of the project nor the names of its contributors
 *    may be used to endorse or promote products derived from this software
 *    without specific prior written permission.
 *
 * THIS SOFTWARE IS PROVIDED BY THE PROJECT AND CONTRIBUTORS ``AS IS'' AND
 * ANY EXPRESS OR IMPLIED WARRANTIES, INCLUDING, BUT NOT LIMITED TO, THE
 * IMPLIED WARRANTIES OF MERCHANTABILITY AND FITNESS FOR A PARTICULAR PURPOSE
 * ARE DISCLAIMED.  IN NO EVENT SHALL THE PROJECT OR CONTRIBUTORS BE LIABLE
 * FOR ANY DIRECT, INDIRECT, INCIDENTAL, SPECIAL, EXEMPLARY, OR CONSEQUENTIAL
 * DAMAGES (INCLUDING, BUT NOT LIMITED TO, PROCUREMENT OF SUBSTITUTE GOODS
 * OR SERVICES; LOSS OF USE, DATA, OR PROFITS; OR BUSINESS INTERRUPTION)
 * HOWEVER CAUSED AND ON ANY THEORY OF LIABILITY, WHETHER IN CONTRACT, STRICT
 * LIABILITY, OR TORT (INCLUDING NEGLIGENCE OR OTHERWISE) ARISING IN ANY WAY
 * OUT OF THE USE OF THIS SOFTWARE, EVEN IF ADVISED OF THE POSSIBILITY OF
 * SUCH DAMAGE.
 */

/*
 * Copyright (c) 1980, 1986, 1993
 *	The Regents of the University of California.  All rights reserved.
 *
 * Redistribution and use in source and binary forms, with or without
 * modification, are permitted provided that the following conditions
 * are met:
 * 1. Redistributions of source code must retain the above copyright
 *    notice, this list of conditions and the following disclaimer.
 * 2. Redistributions in binary form must reproduce the above copyright
 *    notice, this list of conditions and the following disclaimer in the
 *    documentation and/or other materials provided with the distribution.
 * 3. Neither the name of the University nor the names of its contributors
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
 *
 *	@(#)if.c	8.3 (Berkeley) 1/4/94
 */
/* </LICENSES> */

/* <CODE> */
//! Network interfaces for `bsd`'s network code: `net/if.c` is the kernel's since N6.3a
//! (`kernel::net::if_`, with `<net/if.h>` in `sysdefs::net::if_`), re-exported here under LZ's
//! paths, with the forwards that turn the parked mbufs of `bsd`'s drivers into the kernel's
//! boxes; what stays `bsd`'s is what names `bsd`'s types: the
//! implementation of the kernel's `NetDriver` for `bsd`'s drivers' tables
//! ([`LegacyNetDriver`]), the `Inet` leg that lends the proof of the net lock, and the raw
//! entry [`ifioctl`] of the callers that hold a request
//! as a structure of their own (D-N6.3a-12). The wrappers that only `bsd`'s pf, IPsec and
//! pseudo-interfaces called went with them (N8.7).
//!
//! Upstream: sys/net/if.h @ 3ce1f3f79392
//! Upstream: sys/net/if.c @ 3ce1f3f79392
//!
//! `if` is a Rust keyword, so the module is `if_` (`docs/C_TO_RUST.md`).
//!
//! ## Deviations
//! - The kernel's deviations (`kernel::net::if_`) are this module's for what it forwards.
//! - [`ifioctl`] keeps LZ's raw form (`struct socket *` a raw pointer, NULL for the kernel's
//!   own requests, and `caddr_t data` a raw pointer) for `nfs_boot.rs` and `selftest.rs`
//!   until they move (N6.7a, N9): an `unsafe fn` whose contract is the caller's structure,
//!   forwarded as its `IOCPARM_LEN(cmd)` bytes to the kernel's (D-N6.3a-12).
//! - The functions whose C arguments are socket addresses (`ifa_ifwithaddr`,
//!   `ifaof_ifpforaddr`) keep LZ's `unsafe fn` signatures over `*const Sockaddr` for their callers: each views the
//!   address's `sa_len` bytes and forwards (the kernel compares bytes).
//! - The two lookups
//!   `panic(9)` at the start of their walk when the net lock is not held, where the C's
//!   `NET_ASSERT_LOCKED()` (a splassert) only prints and goes on: the kernel's copy of an
//!   address needs the proof (`hal::sync::netlock::NetHeld`, N6.3a1 review 1 B2, review 2 S-a);
//!   every caller the C has holds the lock.
//! - Calls into files that are not ported report themselves with `unported!` and go on as
//!   the C would with an empty subsystem: `inet_ntop` for `AF_INET` (`ifa_print_all`;
//!   `AF_INET6` prints with nd6's `In6Ntop`).
//! - `ifa_print_all` (`DDB`) takes a proof of the net lock (`hal::sync::netlock::NetHeld`) where the
//!   C's ddb walks the address lists with no lock at all: since N6.5e the lists are net cells,
//!   read only under a witness. ddb, which runs with the machine stopped and holds no lock,
//!   cannot give one, so a ddb command that prints the addresses (none calls this yet; LZ has
//!   none) needs a reader of its own made for the stopped machine, the decision of the
//!   milestone that ports one (N6.5e's 5e1 review).

use core::ffi::c_void;
use core::slice;

use crate::kern::proc_glue::BsdProcGlue;
use crate::kern::subr_prf::{Str, panic, printf};
use crate::net::bpf::{BpfTap, bpf_mtap_ether};
use crate::net::if_var::{IfnetHead, IfnetLegacy, LegacyNetDriver};
use crate::net::route::as_static;
#[cfg(feature = "inet6")]
use crate::netinet6::nd6::In6Ntop;
use crate::sys::errno::Errno;
use crate::sys::ioccom::iocparm_len;
use crate::sys::mbuf::{Mbuf, MbufList, park, unpark};
use crate::sys::proc::Proc;
use crate::sys::socket::Sockaddr;
use crate::sys::socketvar::Socket;
use crate::{kassert, unported};

pub use kernel::net::if_::{
    ETHER_ADDR_LEN as IF_ETHER_ADDR_LEN, IFQ_CONGESTION, NET_TASKQ, Softnet, if_addgroup,
    if_alloc_sadl, if_attach_iqueues, if_attach_queues, if_clone_create, if_clone_destroy,
    if_congested, if_congestion, if_counters_alloc, if_counters_free, if_creategroup,
    if_createrdomain, if_deactivate, if_delgroup, if_detach, if_downall, if_free_sadl, if_get,
    if_getdata, if_group_egress_build, if_isconnected, if_link_state_change, if_ref,
    if_rxhprio_l2_check, if_rxhprio_l3_check, if_rxr_get, if_rxr_info_ioctl, if_rxr_init,
    if_rxr_ioctl, if_rxr_livelocked, if_setlladdr, if_setrdomain, if_txhprio_l2_check,
    if_txhprio_l3_check, if_unit, ifa_add, ifa_del, ifg_head, ifnewlladdr, ifpromisc, ifsetlro,
    net_sn, net_tq, net_tq_barriers, softnet_count, softnet_init, softnet_percpu, unhandled_af,
};
pub use kernel::net::if_var::{counters_inc, counters_pkt};
pub use sysdefs::net::if_::*;

/// `ifnetlist`: all attached interfaces (the kernel's list), in LZ's tuple shape.
pub static IFNETLIST: IfnetHead = IfnetHead(&kernel::net::if_::IFNETLIST);

pub use kernel::net::if_::IF_TMPLIST_LOCK;

impl kernel::net::if_var::NetDriver for LegacyNetDriver {
    fn start(&self, ifp: &'static Ifnet) {
        if let Some(start) = self.if_start.get() {
            start(ifp);
        }
    }

    fn qstart(&self, ifq: &'static Ifqueue) {
        match self.if_qstart.get() {
            Some(qstart) => qstart(ifq),
            // if_attach_common's if_qstart_compat for a driver without IFXF_MPSAFE.
            None => kernel::net::if_::if_qstart_compat(self, ifq),
        }
    }

    fn ioctl(&self, ifp: &'static Ifnet, cmd: u64, data: &mut [u8]) -> Result<(), Errno> {
        // The handler reads and writes the command's structure, `IOCPARM_LEN(cmd)` bytes: a
        // shorter request is refused before the call (the C's callers always pass the
        // command's whole structure).
        if data.len() < iocparm_len(cmd) as usize {
            return Err(Errno::EINVAL);
        }
        let Some(ioctl) = self.if_ioctl.get() else {
            return Err(Errno::ENOTTY);
        };
        // The handlers view the request as its structure (an `Ifreq` is aligned to 8) and some
        // read past it (`ether_multiaddr` takes a `sockaddr_in6` out of a 32-byte `ifreq`, as
        // the C's handlers read `in6_ifreq`s through `struct ifreq *`): a request of up to 64
        // bytes runs on an aligned, zeroed copy of 64, copied back after; a longer one must be
        // aligned already (sys_ioctl's buffers are), or it is refused (review 2's B5-r).
        let mut copy = [0u64; 8];
        let small = data.len() <= size_of_val(&copy);
        let req = if small {
            let bytes = hal::user::bytes_of_mut(&mut copy[..]);
            bytes[..data.len()].copy_from_slice(data);
            bytes.as_mut_ptr()
        } else if data.as_ptr().addr().is_multiple_of(align_of::<u64>()) {
            data.as_mut_ptr()
        } else {
            return Err(Errno::EINVAL);
        };
        // SAFETY: `req` is aligned to 8 (a `[u64; 8]`, or `data` checked above) and names at
        // least `IOCPARM_LEN(cmd)` readable and writable bytes (`data`'s length is checked
        // above; the copy is 64 bytes, zero past `data`'s), followed, for a request of up to 64
        // bytes, by zeroed bytes up to 64, so a handler's view of the command's structure, or
        // of the longer address an `ifreq`'s union carries, stays inside it. Nothing else reads
        // or writes those bytes during the call (`copy` is this frame's, `data` is borrowed
        // exclusively). That is the handlers' contract (`IfIoctlFn`).
        let r = unsafe { ioctl(ifp, cmd, req) };
        if small {
            let n = data.len();
            data.copy_from_slice(&hal::user::bytes_of(&copy[..])[..n]);
        }
        r
    }

    fn has_watchdog(&self) -> bool {
        self.if_watchdog.get().is_some()
    }

    fn watchdog(&self, ifp: &'static Ifnet) {
        if let Some(watchdog) = self.if_watchdog.get() {
            watchdog(ifp);
        }
    }

    fn wol(&self, ifp: &'static Ifnet, on: bool) -> Option<Result<(), Errno>> {
        self.if_wol.get().map(|wol| wol(ifp, on))
    }

    fn enqueue(&self, ifp: &'static Ifnet, m: kernel::net::mbuf::MbufBox) -> Result<(), Errno> {
        match self.if_enqueue.get() {
            Some(enqueue) => enqueue(ifp, park(m)),
            None => kernel::net::if_::if_enqueue_ifq(ifp, m),
        }
    }

    fn input(&self, ifp: &'static Ifnet, m: kernel::net::mbuf::MbufBox, ns: Option<&mut Netstack>) {
        match self.if_input.get() {
            Some(input) => input(ifp, park(m), ns),
            // The link layer's (ether_input, set by ether_ifattach), else panic(9).
            None => kernel::net::if_var::link_input(ifp, m, ns),
        }
    }

    fn bpf_mtap(&self, if_bpf: &BpfTap, m: &Mbuf, dir: u32) -> bool {
        match self.if_bpf_mtap.get() {
            Some(mtap) => mtap(if_bpf, m, dir),
            None => bpf_mtap_ether(if_bpf, m, dir),
        }
    }

    fn rtrequest(
        &self,
        ifp: &'static Ifnet,
        req: u8,
        rt: Option<&kernel::net::route::Rtentry>,
        net: &hal::sync::netlock::NetHeld<'_>,
    ) {
        match self.if_rtrequest.get() {
            Some(rtrequest) => rtrequest(ifp, i32::from(req), rt.map(as_static)),
            // The link layer's (ether_rtrequest), else nothing: if_rtrequest_dummy.
            None => kernel::net::if_var::link_rtrequest(ifp, req, rt, net),
        }
    }

    fn output(
        &self,
        ifp: &'static Ifnet,
        m: kernel::net::mbuf::MbufBox,
        dst: kernel::net::proto::SockaddrView<'_>,
        rt: Option<&kernel::net::route::Rtentry>,
    ) -> Result<(), Errno> {
        let Some(output) = self.if_output.get() else {
            // The link layer's (ether_output, which ether_ifattach installs when the driver
            // set none), else panic(9).
            return kernel::net::if_var::link_output(ifp, m, dst, rt);
        };
        let dst = dst.bytes();
        // SAFETY: `dst` is a `SockaddrView`'s bytes, at least its `sa_len` of them (the
        // view's invariant) and borrowed for the call, so the handler reads a socket address
        // valid for its `sa_len` bytes, `IfOutputFn`'s contract; the packet is parked for it
        // (`bsd`'s handlers take a `&'static Mbuf` they free or queue).
        unsafe { output(ifp, park(m), dst.as_ptr().cast(), rt.map(as_static)) }
    }

    fn as_any(&self) -> Option<&(dyn core::any::Any + Send + Sync)> {
        Some(self)
    }
}

/// The legs of the subsystems `if.c` and `if_ethersubr.c` call that are still `bsd`'s: the
/// internet protocols (`Inet`), registered by [`ifinit`] (the link layers are the kernel's
/// since N6.3c2).
pub struct BsdNetLegs;

/// The one [`BsdNetLegs`].
pub static BSD_NET_LEGS: BsdNetLegs = BsdNetLegs;

impl kernel::net::if_::Inet for BsdNetLegs {
    fn with_net_held(&self, f: &mut dyn FnMut(&hal::sync::netlock::NetHeld<'_>)) {
        f(net_held("if_input_proto").net());
    }
}

/// `ifinit`: the kernel's interface layer made (its index map) and the legs of `bsd`'s
/// subsystems registered (a second call, a test's, keeps the first).
pub fn ifinit() {
    let _ = kernel::net::if_::register_inet(&BSD_NET_LEGS);
    kernel::net::if_::ifinit();
}

/// `if_attach_common`'s check of `if_start`/`if_qstart` against `IFXF_MPSAFE`, before the
/// kernel attaches.
fn if_attach_legacy(ifp: &'static Ifnet) {
    // KASSERT(ifp->if_ioctl != NULL): every driver answers requests (review nit: a missing
    // handler answered ENOTTY where the C stops the attach).
    kassert!(ifp.if_ioctl().get().is_some());
    // if_rtrequest_dummy is the empty slot's answer (LegacyNetDriver::rtrequest), so the link
    // layer ether_ifattach sets later still gets the routes (N6.3c2).
    if ifp.if_xflags.get() & IFXF_MPSAFE == 0 {
        // KASSERTMSG: "%s: if_qstart set without MPSAFE set".
        kassert!(ifp.if_qstart().get().is_none());
    } else {
        // KASSERTMSG: "%s: if_start set with MPSAFE set".
        kassert!(ifp.if_start().get().is_none());
        // KASSERTMSG: "%s: if_qstart not set with MPSAFE set".
        kassert!(ifp.if_qstart().get().is_some());
    }
}

/// `if_attach(ifp)`: a network interface attached to the system (the kernel's, after
/// `bsd`'s table's defaults).
pub fn if_attach(ifp: &'static Ifnet) {
    if_attach_legacy(ifp);
    kernel::net::if_::if_attach(ifp);
}

/// `if_start(ifp)`: the start routine of a driver without `IFXF_MPSAFE`.
pub fn if_start(ifp: &'static Ifnet) {
    kernel::net::if_::if_start(ifp);
}

/// `if_enqueue(ifp, m)`: a finished packet handed to the interface for transmission.
pub fn if_enqueue(ifp: &'static Ifnet, m: &'static Mbuf) -> Result<(), Errno> {
    kernel::net::if_::if_enqueue(ifp, unpark(m))
}

/// `if_input(ifp, ml)`: a driver's received packets, onto its first input queue.
pub fn if_input(ifp: &'static Ifnet, ml: &MbufList) {
    ml.change(|l| kernel::net::if_::if_input(ifp, l));
}

/// `if_put(ifp)`: one reference less (NULL is nothing).
pub fn if_put<'a>(ifp: impl Into<Option<&'a Ifnet>>) {
    kernel::net::if_::if_put(ifp.into());
}

/// A socket address's `sa_len` bytes.
///
/// Its two header bytes at least, whatever `sa_len` says: the C reads `sa_family` of an
/// address of `sa_len` 0 or 1 too, and `equal()` then compares no byte (review nit).
///
/// # Safety
///
/// `sa` points at a readable socket address of its two header bytes and its `sa_len`
/// bytes, which live for `'a`.
unsafe fn sa_bytes<'a>(sa: *const Sockaddr) -> &'a [u8] {
    // SAFETY: the caller's contract.
    unsafe { slice::from_raw_parts(sa.cast::<u8>(), usize::from((*sa).sa_len).max(2)) }
}

/// The proof that `bsd`'s caller holds the net lock, lent for the life of the guard returned
/// (its proof `NetLend::net`), for one call into the kernel: `hal`'s lend through the
/// `SaToken` (the C's `NET_ASSERT_LOCKED()`, made exact: the running process's write holding,
/// which cannot be let go while the guard lives, or a read share the guard joins);
/// `panic(9)` without the lock, where the C's splassert would only print.
pub(crate) fn net_held(what: &str) -> hal::sync::netlock::NetLend {
    match crate::net::if_var::sa_token().lend_net() {
        Some(lend) => lend,
        None => panic(format_args!("{what}: the net lock is not held")),
    }
}

/// `ifaof_ifpforaddr(addr, ifp)`: the address of `ifp` that best matches `addr`, a counted
/// handle (T4, as [`ifa_ifwithaddr`]).
///
/// # Safety
///
/// As for [`ifa_ifwithaddr`].
pub unsafe fn ifaof_ifpforaddr(addr: *const Sockaddr, ifp: &Ifnet) -> Option<IfaddrRef> {
    let lend = net_held("ifaof_ifpforaddr");
    let net = lend.net();
    // SAFETY: the caller's contract.
    kernel::net::if_::ifaof_ifpforaddr(net, &net.reader(), unsafe { sa_bytes(addr) }, ifp).cloned()
}

pub use crate::net::if_var::{Ifaddr, IfaddrRef, Ifnet, Netstack};
pub use kernel::net::ifq::{Ifqueue, ifq_is_oactive};

/// `if_up(ifp)` under `bsd`'s net lock (the kernel's, the proof lent through the token).
pub fn if_up(ifp: &'static Ifnet) {
    kernel::net::if_::if_up(ifp, net_held("if_up").net());
}

/// `ifioctl(so, cmd, data, p)` for `bsd`'s callers that hold the request as a structure of
/// their own and the socket as a raw pointer (`nfs_boot_init`'s, the boot self-test's; NULL:
/// a request of the kernel itself): the kernel's [`kernel::net::if_::ifioctl`] on the
/// request's `IOCPARM_LEN(cmd)` bytes (D-N6.3a-12, until those callers move).
///
/// # Safety
///
/// `data` points at `IOCPARM_LEN(cmd)` readable and writable bytes (the command's structure,
/// which the caller owns and nothing else uses during the call); `so` is NULL or a socket
/// that lives across the call.
pub unsafe fn ifioctl(so: *const c_void, cmd: u64, data: *mut u8, p: &Proc) -> Result<(), Errno> {
    // SAFETY: the caller's contract: `so` is NULL (`as_ref` answers `None`) or a live socket,
    // borrowed shared for the call as the kernel's own references to it are; `data` names
    // `IOCPARM_LEN(cmd)` bytes the caller owns and lends exclusively for the call, so the
    // mutable slice over them is the only reference to them while it lives (the kernel's
    // `ifioctl` keeps none past the call).
    let (so, data) = unsafe {
        (
            so.cast::<Socket>().as_ref(),
            slice::from_raw_parts_mut(data, iocparm_len(cmd) as usize),
        )
    };
    kernel::net::if_::ifioctl::<BsdProcGlue>(so, cmd, data, p)
}

/// `ifa_print_all` (`DDB`): debug function, can be called from ddb>. The addresses are read
/// under the net lock `net` proves (N6.5e: the lists are net cells; the C's ddb walks them
/// unlocked, and no ddb command calls this yet).
pub fn ifa_print_all(net: &hal::sync::netlock::NetHeld<'_>) {
    let r = net.reader();
    for ifp in IFNETLIST.0.iter() {
        for ifa in ifp.if_addrlist().iter(&r) {
            if let Some(_ia) = kernel::netinet::in_var::InIfaddr::of(ifa) {
                // printf("%s", inet_ntop(AF_INET, &satosin(ifa->ifa_addr)->sin_addr, ...)):
                // inet_ntop (lib/libkern) is not ported.
                let _ = unported!("inet_ntop");
            }
            #[cfg(feature = "inet6")]
            if let Some(ia6) = kernel::netinet6::in6_var::In6Ifaddr::of(ifa) {
                printf(format_args!("{}", In6Ntop(ia6.ia_addr.addr())));
            }
            printf(format_args!(" on {}\n", Str(&ifp.if_xname.get())));
        }
    }
}
/* </CODE> */

/* <TESTS> */
#[cfg(test)]
pub(crate) mod tests {
    use core::mem::MaybeUninit;
    use core::ptr;

    use super::*;
    use crate::reftest::{assert_complete, assert_defines};
    use crate::sys::mbuf::mtod;
    use crate::sys::socket::AF_INET6;
    use crate::sys::sockio::*;
    use crate::sys::systm::{net_lock, net_unlock};
    use hal::sysbytes::IfreqAddr;

    // net/if.c

    use std::boxed::Box;
    use std::sync::MutexGuard;

    use crate::kern::uipc_mbuf::m_gethdr;
    use crate::sys::mbuf::{M_DONTWAIT, MT_DATA};

    /// Real memory, `mbinit`, a fresh index map (`ifinit`), and no interfaces, groups or pf kifs:
    /// everything from earlier tests lives in their own (leaked) memory, so nothing may be grown
    /// from it.
    pub(crate) fn setup_net() -> MutexGuard<'static, ()> {
        let guard = crate::kern::uipc_mbuf::tests::setup();
        // Before any hash is kept: a pcb's flow, a state's key.
        kernel::testutil::stoeplitz_key();
        ifinit();
        // A fresh index map, no interfaces or groups from earlier tests (the kernel's), nor pf
        // kifs (pfi_attach_ifgroup).
        kernel::net::if_::if_test_reset();
        kernel::net::pf::pf_if::pfi_test_reset();
        // Nor the names of its tags and queues.
        kernel::net::pf::tag::pf_tag_test_reset();
        // Nor enc(4) interfaces or bpf(4) taps of interfaces that are gone.
        kernel::net::if_enc::enc_test_reset();
        crate::net::bpf::bpf_test_reset();
        // Nor IGMP's router records (N6.4a): a later test that detaches the same index would
        // free an earlier test's record (`rti_delete`) into this test's memory. (The address
        // and membership records are counted handles since N6.5e: no free list to forget.)
        kernel::netinet::igmp::igmp_test_reset();
        // Nor the kernel's TCP's SYN cache sets, debug ring and rate limiters (N6.6a5: bsd's
        // tests run the kernel's TCP over their glue).
        kernel::netinet::tcp_subr::tcp_test_reset::<crate::kern::proc_glue::BsdProcGlue>();
        kernel::netinet::if_ether::arp_test_reset();
        // ND's neighbor cache and DAD records (N6.5b), as ARP's.
        kernel::netinet6::nd6::nd6_test_reset();
        kernel::netinet6::nd6_nbr::dad_test_reset();
        kernel::netinet6::frag6::frag6_test_reset();
        kernel::netinet6::icmp6::icmp6_test_reset();
        kernel::netinet6::ip6_input::ip6_test_reset();
        // And IPv4's, whose send queue has what an earlier test's pf answered (N8.5g2): the next
        // `diff_sent` freed it into this test's memory.
        kernel::netinet::ip_input::ipq_test_reset();
        // Nor vlan(4)'s tag tables (N7.8d): their records live in an earlier test's memory.
        kernel::net::if_vlan::vlan_test_reset();
        guard
    }

    #[test]
    fn the_raw_entry_reaches_the_kernel_s_ifioctl_with_its_socket() {
        use crate::sys::sockio::{SIOCGIFADDR, SIOCGIFFLAGS, SIOCGLIFPHYADDR};
        let (_g, _t, p) = crate::netinet::in_pcb::tests::setup();
        // The C holds the kernel lock across an attach (bpf_ifattach asserts it).
        hal::sync::klock::kernel_lock();
        crate::net::if_loop::loop_clone_create(&crate::net::if_loop::LOOP_CLONER, 0).expect("lo0");
        hal::sync::klock::kernel_unlock();
        // A raw socket, whose pru_control is in_control.
        let so = crate::kern::uipc_socket::soalloc(
            &kernel::netinet::in_proto::PfsyncProtocol::<BsdProcGlue>::NEW,
            crate::sys::socket::SOCK_RAW,
            crate::sys::mbuf::M_WAIT,
        )
        .unwrap();
        let sop = ptr::from_ref(so).cast::<c_void>();

        // A request longer than STK_PARAMS (536 bytes, sys_ioctl's heap buffer) on an
        // interface that is not there.
        let mut laddr = [0u64; 68];
        hal::user::bytes_of_mut(&mut laddr[..])[..8].copy_from_slice(b"nosuch0\0");
        // SAFETY: 544 writable bytes of a local, ours for the call; `so` lives across it.
        let r = unsafe { ifioctl(sop, SIOCGLIFPHYADDR, laddr.as_mut_ptr().cast(), p) };
        assert_eq!(r, Err(Errno::ENXIO));

        // A request of the kernel itself (no socket) on the interface.
        let mut ifr = Ifreq::zeroed();
        ifr.ifr_name[..3].copy_from_slice(b"lo0");
        // SAFETY: a local `ifreq`, SIOCGIFFLAGS's structure, ours for the call.
        let r = unsafe { ifioctl(ptr::null(), SIOCGIFFLAGS, ptr::from_mut(&mut ifr).cast(), p) };
        assert_eq!(r, Ok(()));
        assert_eq!(i32::from(ifr.ifr_flags()) & IFF_LOOPBACK, IFF_LOOPBACK);

        // Through the socket's protocol, which gets the interface (`in_control`): it has no
        // address.
        // SAFETY: as above, for SIOCGIFADDR.
        let r = unsafe { ifioctl(sop, SIOCGIFADDR, ptr::from_mut(&mut ifr).cast(), p) };
        assert_eq!(r, Err(Errno::EADDRNOTAVAIL));
        crate::netinet::in_pcb::tests::teardown();
    }
}
/* </TESTS> */
