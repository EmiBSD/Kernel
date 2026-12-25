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
//! boxes; what stays `bsd`'s is what names `bsd`'s types: the `Inet` leg that lends the proof of the net lock, and the raw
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
use crate::net::if_var::IfnetHead;
use crate::sys::errno::Errno;
use crate::sys::ioccom::iocparm_len;
use crate::sys::mbuf::{Mbuf, unpark};
use crate::sys::proc::Proc;
use crate::sys::socket::Sockaddr;
use crate::sys::socketvar::Socket;
use crate::unported;
use kernel::assert::kpanic;
use kernel::base::prf::{Str, printf};
#[cfg(feature = "inet6")]
use kernel::netinet6::nd6::In6Ntop;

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

/// `if_enqueue(ifp, m)`: a finished packet handed to the interface for transmission.
pub fn if_enqueue(ifp: &'static Ifnet, m: &'static Mbuf) -> Result<(), Errno> {
    kernel::net::if_::if_enqueue(ifp, unpark(m))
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
        None => kpanic(format_args!("{what}: the net lock is not held")),
    }
}

/// `ifaof_ifpforaddr(addr, ifp)`: the address of `ifp` that best matches `addr`, a counted
/// handle (T4).
///
/// # Safety
///
/// `addr` points at a readable socket address of its two header bytes and its `sa_len` bytes.
pub unsafe fn ifaof_ifpforaddr(addr: *const Sockaddr, ifp: &Ifnet) -> Option<IfaddrRef> {
    let lend = net_held("ifaof_ifpforaddr");
    let net = lend.net();
    // SAFETY: the caller's contract.
    kernel::net::if_::ifaof_ifpforaddr(net, &net.reader(), unsafe { sa_bytes(addr) }, ifp).cloned()
}

pub use crate::net::if_var::{Ifaddr, IfaddrRef, Ifnet, Netstack};
pub use kernel::net::ifq::{Ifqueue, ifq_is_oactive};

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
    use core::ptr;

    use super::*;
    use crate::machine::Machine;
    use crate::machine::cpu::Cpu;

    // net/if.c

    use std::sync::MutexGuard;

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

    /// [`setup_net`] with what sockets need: a thread with credentials made `curproc` (sockets
    /// read it), the socket pool, the kernel's control blocks and the protocols' tables. With
    /// the timeouts' lock, taken after the network's.
    pub(crate) fn setup() -> (
        MutexGuard<'static, ()>,
        MutexGuard<'static, ()>,
        &'static Proc,
    ) {
        let g = setup_net();
        let t = crate::kern::kern_timeout::tests::LOCK
            .lock()
            .unwrap_or_else(|e| e.into_inner());
        crate::kern::kern_timeout::timeout_startup();
        // The interface queues name their softnet task queue (no thread runs it here).
        softnet_init();
        // The kernel's tables and labels of an earlier test live in the memory just reset.
        kernel::net::rtable::rtable_test_reset();
        kernel::net::route::rtlabel_test_reset();
        crate::net::rtable::rtable_init();
        kernel::net::route::route_init();
        crate::kern::proc_glue::procinit();
        let p = crate::kern::proc_glue::test_proc(1, crate::kern::kern_prot::crget());
        Machine::set_curproc(Machine::curcpu(), Some(p));
        crate::kern::uipc_socket::soinit();
        crate::kern::uipc_domain::net_tables_for_tests();
        kernel::netinet::in_pcb::in_init::<BsdProcGlue>();
        (g, t, p)
    }

    /// Undoes what outlives the reset memory: `curproc`.
    pub(crate) fn teardown() {
        Machine::set_curproc(Machine::curcpu(), None);
    }

    #[test]
    fn the_raw_entry_reaches_the_kernel_s_ifioctl_with_its_socket() {
        use crate::sys::sockio::{SIOCGIFADDR, SIOCGIFFLAGS, SIOCGLIFPHYADDR};
        let (_g, _t, p) = setup();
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
        let sop = hal::mem::pool::PoolArc::as_ptr(&so).cast::<c_void>();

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
        teardown();
    }
}
/* </TESTS> */
