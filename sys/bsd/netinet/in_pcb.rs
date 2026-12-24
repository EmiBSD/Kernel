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
 * Copyright (c) 1982, 1986, 1990, 1993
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
 *	@(#)in_pcb.h	8.1 (Berkeley) 6/10/93
 */

/*
 * Copyright (c) 1982, 1986, 1991, 1993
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
/* </LICENSES> */

/* <CODE> */
//! Internet protocol control blocks: `<netinet/in_pcb.h>` and `netinet/in_pcb.c`, as `bsd`'s
//! transports reach them.
//!
//! Upstream: sys/netinet/in_pcb.h @ 3ce1f3f79392
//! Upstream: sys/netinet/in_pcb.c @ 3ce1f3f79392
//!
//! The control blocks are the kernel's since N6.4c1 (`kernel::netinet::in_pcb`): this module
//! re-exports them for `bsd`'s importers and keeps the shape LZ's callers used, for the
//! `kern.file` sysctl and `bsd`'s own tests (the transports moved at N6.6, pf at N8.7): a control block is a `&'static Inpcb` held
//! by a count of the kernel's pcb (`in_pcbunref` gives it back, the C's `inp_refcnt`), the
//! kernel's counted answers (lookups, the iterator) become such references here, the
//! kernel's functions choose the family themselves since N6.5c (`in_pcbbind_locked`,
//! `in_pcbconnect`, `in_pcbrtentry`; the flow id too since N6.6a1), the
//! socket-address writers and `in_pcbset_addr` send an `INP_IPV6` pcb to
//! `netinet6/in6_pcb.rs`'s adapters, and the members `bsd` keeps (the IPv4 options, the ICMPv6
//! filter) are read here; the IPv4 multicast options are the kernel's since N6.4c1, the IPv6
//! packet and multicast options since N6.5c (`Inpcb::outputopts6`, `Inpcb::moptions6`).
//!
//! ## Deviations
//! - `sotoinpcb` panics on a socket of neither `inetdomain` nor `inet6domain` (the C macro
//!   casts `so_pcb` blindly).
//! - `in_pcbunref`'s three `KASSERT`s that the links are cleared are the kernel's pinned
//!   lists' own check (an element dropped while linked is `panic(9)`).
//! - The `DIAGNOSTIC` `in_pcbnotifymiss` printfs are not made.

use core::mem::size_of;
use core::pin::Pin;
use core::ptr;

use hal::sync::once::OnceStatic;
use kernel::netinet::in_pcb as k;

use crate::kern::proc_glue::BsdProcGlue;
use crate::kern::subr_prf::panic;
use crate::net::if_::net_held;
use crate::net::route::{Rtentry, as_static};
use crate::netinet::in_::{InAddr, SockaddrIn};
#[cfg(feature = "inet6")]
use crate::netinet6::in6_pcb::{in6_pcbset_addr, in6_setpeeraddr, in6_setsockaddr};
use crate::sys::errno::Errno;
use crate::sys::mbuf::{Mbuf, mtod};
use crate::sys::proc::Proc;
use crate::sys::socket::AF_INET;
#[cfg(feature = "inet6")]
use crate::sys::socket::AF_INET6;
use crate::sys::socketvar::Socket;
use sysdefs::netinet::ip_ipsp::SockaddrUnion;

pub use kernel::netinet::in_pcb::{
    Addr6, BADDYNAMICPORTS, Baddynamicports, DEFBADDYNAMICPORTS_TCP, DEFBADDYNAMICPORTS_UDP,
    DEFROOTONLYPORTS_TCP, DEFROOTONLYPORTS_UDP, DP_MAPBITS, DP_MAPSIZE, Hdr6, IN_PCBLOCK_GRAB,
    IN_PCBLOCK_HOLD, IN6P_ANONPORT, IN6P_AUTOFLOWLABEL, IN6P_CONTROLOPTS, IN6P_DSTOPTS,
    IN6P_HIGHPORT, IN6P_HOPLIMIT, IN6P_HOPOPTS, IN6P_LOWPORT, IN6P_MINMTU, IN6P_MTU, IN6P_PKTINFO,
    IN6P_RECVDSTPORT, IN6P_RFC2292, IN6P_RTHDR, IN6P_TCLASS, INP_CONTROLOPTS, INP_HDRINCL,
    INP_HIGHPORT, INP_HOPLIMIT, INP_IPSECFLOWINFO, INP_IPV6, INP_LOWPORT, INP_RECVDSTADDR,
    INP_RECVDSTPORT, INP_RECVIF, INP_RECVOPTS, INP_RECVRETOPTS, INP_RECVRTABLE, INP_RECVTTL,
    INP_RXDSTOPTS, INP_RXHOPOPTS, INP_RXINFO, INP_RXSRCRT, INPLOOKUP_IPV6, INPLOOKUP_SETLOCAL,
    INPLOOKUP_WILDCARD, IPPORT_FIRSTAUTO, IPPORT_LASTAUTO, Inpaddru, InpcbRef, LegacyKey,
    ROOTONLYPORTS, ZEROIN_ADDR, ZEROIN46_ADDR, dp_clr, dp_isset, dp_set, in_baddynamic,
    in_pcb_is_iterator, in_pcbhash, in_pcblhash, in_rootonly, ipport_hifirstauto,
    ipport_hilastauto,
};

/// `struct inpcb` of `bsd`'s sockets.
pub type Inpcb = k::Inpcb<BsdProcGlue>;
/// `struct inpcbtable` of `bsd`'s transports.
pub type Inpcbtable = k::Inpcbtable<BsdProcGlue>;
/// The table mutex held.
pub type InpGuard<'a> = k::InpGuard<'a, BsdProcGlue>;

/// The per-pcb hook of `in_pcbnotifyall` and the protocols' `ctlinput`s: the control block
/// and the errno of the event (`None` for 0).
pub type InpNotifyFn = fn(&'static Inpcb, Option<Errno>);

/// The [`LegacyKey`] `in_init` took at boot.
static LEGACY_KEY: OnceStatic<&'static LegacyKey> = OnceStatic::new();

/// The kernel pcb's key for `bsd`'s counts, taken by the first `in_init` (the boot's; the
/// host tests, which have no boot, by their first setup). `panic(9)` when another took it.
pub(crate) fn legacy_key() -> &'static LegacyKey {
    if let Some(k) = LEGACY_KEY.get() {
        return k;
    }
    if let Some(k) = LegacyKey::take() {
        let _ = LEGACY_KEY.set(k);
    }
    for _ in 0..(1u32 << 20) {
        if let Some(k) = LEGACY_KEY.get() {
            return k;
        }
        core::hint::spin_loop();
    }
    panic(format_args!(
        "in_pcb: the kernel's legacy key was taken outside bsd"
    ))
}

/// A control block as the `&'static Inpcb` LZ's callers keep.
pub fn inp_static(inp: &Inpcb) -> &'static Inpcb {
    // SAFETY: `inp` is the value of an item of the kernel's "inpcb" pool (a `PoolArc` item:
    // its value stays in place until its last handle's drop), which `bsd` reaches only while
    // a count keeps it: a count of `inp_refcnt` (the socket's, until `in_pcbdetach`, or one
    // `in_pcbref` took), whose anchor handle the item holds while the count is above zero, or
    // a handle of the kernel's lent for the call (a lookup's answer, the iterator's). Every
    // `bsd` caller uses the reference under those conventions, the C's: no further than its
    // `in_pcbunref`, or than the socket lock it holds while the socket is attached.
    unsafe { &*ptr::from_ref(inp) }
}

/// A kernel answer held as `bsd` holds a control block: one count of `inp_refcnt` taken for
/// it with the table's guard `g` still held (the C's `in_pcbref` before `mtx_leave`), the
/// handle dropped.
pub(crate) fn legacy_hold(h: InpcbRef<BsdProcGlue>, g: &InpGuard<'_>) -> &'static Inpcb {
    h.legacy_ref_locked(g);
    inp_static(&h)
}

/// `in_init`: the kernel's `inpcb` pool, and the key `bsd`'s `in_pcbunref` needs.
pub fn in_init() {
    k::in_init::<BsdProcGlue>();
    let _ = legacy_key();
}

/// `sotoinpcb(so)`: the control block of an Internet socket, `None` once detached.
pub fn sotoinpcb(so: &Socket) -> Option<&'static Inpcb> {
    let family = so.dom_family();
    #[cfg(feature = "inet6")]
    let inet6 = family == i32::from(AF_INET6);
    #[cfg(not(feature = "inet6"))]
    let inet6 = false;
    if family != i32::from(AF_INET) && !inet6 {
        panic(format_args!(
            "sotoinpcb: socket {:p} of family {}",
            so,
            so.dom_family()
        ));
    }
    let p = ptr::with_exposed_provenance::<Inpcb>(so.legacy_pcb());
    // SAFETY: an `inetdomain` or `inet6domain` socket's `so_pcb` is 0 or the exposed address
    // of the kernel pcb `in_pcballoc` made for it, whose `inp_refcnt` keeps the socket's count
    // (and so the item, through its anchor) until `in_pcbdetach` clears the word first; the
    // callers hold the socket lock, which `in_pcbdetach`'s caller holds too.
    unsafe { p.as_ref() }
}

/// `in_pcbinit`: sets up `table` with hash tables of `hashsize` buckets and fresh keys.
pub fn in_pcbinit(table: &Inpcbtable, hashsize: i32) {
    k::in_pcbinit(table, hashsize);
}

/// `in_pcballoc`: a new control block for `so` in `table`.
pub fn in_pcballoc(
    so: &'static Socket,
    table: &'static Inpcbtable,
    wait: i32,
) -> Result<(), Errno> {
    k::in_pcballoc(so, table, wait).map(drop)
}

/// `in_pcbbind_locked`: binds `inp` to the address in `nam` (or `laddr` and a port picked
/// here when `nam` is `None`), with the table mutex held (`g`); the kernel's, for both
/// families.
pub fn in_pcbbind_locked(
    g: &mut InpGuard<'_>,
    inp: &'static Inpcb,
    nam: Option<&Mbuf>,
    laddr: &Inpaddru,
    p: &Proc,
) -> Result<(), Errno> {
    k::in_pcbbind_locked(g, inp, nam, laddr, p, net_held("in_pcbbind").net())
}

/// `in_pcbbind`: binds `inp` to `nam`, or to a port picked here.
pub fn in_pcbbind(inp: &'static Inpcb, nam: Option<&Mbuf>, p: &Proc) -> Result<(), Errno> {
    // keep lookup, modification, and rehash in sync
    let mut g = inp.table().lock();
    in_pcbbind_locked(&mut g, inp, nam, &ZEROIN46_ADDR, p)
}

/// `in_pcbconnect`: connects `inp` to the address in `nam`; both address and port must be
/// specified. If the socket has no local address yet, one is picked. The kernel's, for both
/// families (it sets the flow id, `NSTOEPLITZ`).
pub fn in_pcbconnect(inp: &'static Inpcb, nam: &Mbuf) -> Result<(), Errno> {
    let p = curproc_or_panic("in_pcbconnect");
    k::in_pcbconnect(inp, nam, p, net_held("in_pcbconnect").net())
}

/// `curproc`, which the socket requests run as.
fn curproc_or_panic(func: &str) -> &'static Proc {
    match crate::machine::cpu::curproc() {
        Some(p) => p,
        None => panic(format_args!("{}: no curproc", func)),
    }
}

/// `in_pcbdetach`: unlinks `inp` from its socket and its table and drops the socket's
/// reference.
pub fn in_pcbdetach(inp: &'static Inpcb) {
    let Some(h) = hal::mem::pool::PoolArc::from_ref(inp) else {
        panic(format_args!("in_pcbdetach: inpcb {inp:p} not a pool item"));
    };
    k::in_pcbdetach(h, net_held("in_pcbdetach").net());
}

/// `in_pcbunref`: drops a reference to `inp`; the last one releases the socket and the
/// control block.
pub fn in_pcbunref(inp: Option<&Inpcb>) {
    let Some(inp) = inp else {
        return;
    };
    drop(inp.legacy_rele(legacy_key()));
}

/// `in_pcb_iterator`: the control block after `iter`'s place in `table` (the first one when
/// the walk starts), referenced, with `iter` marking the place; drops the reference to the
/// previous answer `inp`. `None` ends the walk. `g` is the table mutex, held around every
/// call; `iter` is a pinned `Inpcb::marker()` that lives until the walk ends.
pub fn in_pcb_iterator(
    table: &Inpcbtable,
    g: &mut InpGuard<'_>,
    inp: Option<&Inpcb>,
    iter: Pin<&Inpcb>,
) -> Option<&'static Inpcb> {
    let next = k::in_pcb_iterator(table, g, None, iter);
    in_pcbunref(inp);
    next.map(|h| legacy_hold(h, g))
}

/// `in_pcb_iterator_abort`: ends a walk before `in_pcb_iterator` returned `None`.
pub fn in_pcb_iterator_abort(
    table: &Inpcbtable,
    g: &mut InpGuard<'_>,
    inp: Option<&Inpcb>,
    iter: Pin<&Inpcb>,
) {
    k::in_pcb_iterator_abort(table, g, None, iter);
    in_pcbunref(inp);
}

/// Writes `sin` as the address in `nam`.
fn set_nam(nam: &Mbuf, sin: SockaddrIn) {
    nam.m_len().set(size_of::<SockaddrIn>() as u32);
    // SAFETY: `nam` is an `MT_SONAME` mbuf of `MLEN` bytes, more than a `sockaddr_in`;
    // written unaligned (mbuf data need not be aligned).
    unsafe { mtod::<SockaddrIn>(nam).write_unaligned(sin) };
}

/// `in_setsockaddr`: the local address of `inp` into `nam`.
pub fn in_setsockaddr(inp: &Inpcb, nam: &Mbuf) {
    #[cfg(feature = "inet6")]
    if inp.has_flags(INP_IPV6) {
        in6_setsockaddr(inp, nam);
        return;
    }
    set_nam(nam, k::in_setsockaddr(inp));
}

/// `in_setpeeraddr`: the foreign address of `inp` into `nam`.
pub fn in_setpeeraddr(inp: &Inpcb, nam: &Mbuf) {
    #[cfg(feature = "inet6")]
    if inp.has_flags(INP_IPV6) {
        in6_setpeeraddr(inp, nam);
        return;
    }
    set_nam(nam, k::in_setpeeraddr(inp));
}

/// `in_pcblookup_local_lock`: the control block of `table` bound to local port `lport` and
/// address `laddrp` with the fewest wildcards, referenced; `IN_PCBLOCK_GRAB` only (a caller
/// holding the table mutex calls the kernel's `in_pcblookup_local` with its guard).
pub fn in_pcblookup_local_lock(
    table: &Inpcbtable,
    laddrp: &Inpaddru,
    lport: u16,
    flags: i32,
    rtable: u32,
    lock: i32,
) -> Option<&'static Inpcb> {
    if lock != IN_PCBLOCK_GRAB {
        panic(format_args!(
            "in_pcblookup_local_lock: lock {lock} without a guard"
        ));
    }
    // The answer's count taken before the mutex is let go (in_pcb.c's order).
    let mut g = table.lock();
    let inp = k::in_pcblookup_local(&mut g, table, laddrp, lport, flags, rtable);
    let inp = inp.map(|h| legacy_hold(h, &g));
    drop(g);
    inp
}

/// `in_pcbrtentry`: the route to the foreign address of `inp`, from its cache (the kernel's,
/// for both families).
pub fn in_pcbrtentry(inp: &Inpcb) -> Option<&'static Rtentry> {
    crate::kern::uipc_socket2::soassertlocked(inp.socket());
    // The cache keeps its own handle while `bsd`'s caller uses the route (`as_static`).
    k::in_pcbrtentry(inp, net_held("in_pcbrtentry").net()).map(|rt| as_static(&rt))
}

/// `in_pcblookup`: the connected control block for `faddr.fport <-> laddr.lport`,
/// referenced.
pub fn in_pcblookup(
    table: &Inpcbtable,
    faddr: InAddr,
    fport: u16,
    laddr: InAddr,
    lport: u16,
    rtable: u32,
) -> Option<&'static Inpcb> {
    // The answer's count taken before the mutex is let go (in_pcb.c:1220-1221): a pcb a
    // concurrent detach and last in_pcbunref would free is still held then.
    // The hash before the mutex (in_pcb.c:1208-1212).
    let rdomain = kernel::net::rtable::rtable_l2(rtable);
    let hash = k::in_pcbhash(table, rdomain, &faddr, fport, &laddr, lport);
    let mut g = table.lock();
    let inp = k::in_pcbhash_lookup(&mut g, hash, rdomain, &faddr, fport, &laddr, lport);
    let inp = inp.map(|h| legacy_hold(h, &g));
    drop(g);
    inp
}

/// `in_pcblookup_listen`: the listening control block for `laddr.lport`, referenced.
pub fn in_pcblookup_listen(
    table: &Inpcbtable,
    laddr: InAddr,
    lport_arg: u16,
    m: Option<&Mbuf>,
    rtable: u32,
) -> Option<&'static Inpcb> {
    // pf's divert key before the mutex, the count before it is let go (in_pcb.c:1304-1305).
    // pf's divert key and the first hash before the mutex (in_pcb.c:1292-1294).
    let l = k::in_pcblookup_listen_keys(table, laddr, lport_arg, m, rtable)?;
    let mut g = table.lock();
    let inp = k::in_pcblookup_listen_held(&mut g, table, &l);
    let inp = inp.map(|h| legacy_hold(h, &g));
    drop(g);
    inp
}

/// `in_pcbset_addr`: gives `inp` both addresses at once (a connection accepted from a
/// listener), unless another control block has them.
pub fn in_pcbset_addr(
    inp: &'static Inpcb,
    fsa: &SockaddrUnion,
    lsa: &SockaddrUnion,
    rtableid: u32,
) -> Result<(), Errno> {
    #[cfg(feature = "inet6")]
    if inp.has_flags(INP_IPV6) {
        crate::kassert!(fsa.sa_family() == AF_INET6);
        crate::kassert!(lsa.sa_family() == AF_INET6);
        return in6_pcbset_addr(inp, &su_sin6(fsa), &su_sin6(lsa), rtableid);
    }
    crate::kassert!(fsa.sa_family() == AF_INET);
    crate::kassert!(lsa.sa_family() == AF_INET);
    k::in_pcbset_addr(inp, &fsa.sin(), &lsa.sin(), rtableid)
}

/// `satosin6_const(sa)` of a generic socket address image, read out of it (`hal::mem::pod`'s copy
/// of its first `sizeof(struct sockaddr_in6)` bytes).
#[cfg(feature = "inet6")]
fn su_sin6(su: &SockaddrUnion) -> sysdefs::netinet6::in6::SockaddrIn6 {
    match hal::mem::pod::at::<sysdefs::netinet6::in6::SockaddrIn6>(su.as_bytes(), 0) {
        Some(sin6) => sin6,
        None => panic(format_args!(
            "su_sin6: a socket address union shorter than sockaddr_in6"
        )),
    }
}

/// `in_pcbunset_laddr`: forgets both addresses (the local port stays).
pub fn in_pcbunset_laddr(inp: &'static Inpcb) {
    k::in_pcbunset_laddr(inp);
}
/* </CODE> */

/* <TESTS> */
#[cfg(test)]
pub(crate) mod tests {
    // `kern.file`'s Internet fields over the kernel's control blocks (`fill_file`, which is
    // `bsd`'s until N9.6), and the fixture they share with `net::if_`'s test: a network with
    // no interface, a thread with credentials made `curproc` (sockets read it), the socket
    // pool and the protocols' tables. [`teardown`] clears `curproc`. The control blocks' own
    // tests are the kernel's.

    use std::boxed::Box;
    use std::sync::MutexGuard;
    use std::{assert_eq, ptr};

    use super::*;
    use crate::kern::kern_prot::crget;
    use crate::kern::kern_sysctl::fill_file;
    use crate::kern::uipc_socket::{soalloc, soinit, sorele};
    use crate::kern::uipc_socket2::{solock, sounlock};
    use crate::machine::Machine;
    use crate::machine::cpu::Cpu;
    use crate::netinet::in_::IPPROTO_UDP;
    use crate::sys::endian::htons;
    use crate::sys::mbuf::M_WAIT;
    use crate::sys::socket::{AF_INET, SOCK_DGRAM};
    use crate::sys::socketvar::{SS_NOFDREF, soref};
    use crate::sys::sysctl::KinfoFile;
    use kernel::netinet::in_proto::UdpProtocol;

    /// The network setup, a `curproc` with credentials, sockets and control blocks.
    pub(crate) fn setup() -> (
        MutexGuard<'static, ()>,
        MutexGuard<'static, ()>,
        &'static Proc,
    ) {
        let g = crate::net::if_::tests::setup_net();
        let t = crate::kern::kern_timeout::tests::LOCK
            .lock()
            .unwrap_or_else(|e| e.into_inner());
        crate::kern::kern_timeout::timeout_startup();
        // The interface queues name their softnet task queue (no thread runs it here).
        crate::net::if_::softnet_init();
        // The kernel's tables and labels of an earlier test live in the memory just reset.
        kernel::net::rtable::rtable_test_reset();
        kernel::net::route::rtlabel_test_reset();
        crate::net::rtable::rtable_init();
        kernel::net::route::route_init();
        crate::kern::proc_glue::procinit();
        let p = crate::kern::proc_glue::test_proc(1, crget());
        Machine::set_curproc(Machine::curcpu(), Some(p));
        soinit();
        crate::kern::uipc_domain::net_tables_for_tests();
        in_init();
        (g, t, p)
    }

    /// Undoes what outlives the reset memory: `curproc`.
    pub(crate) fn teardown() {
        Machine::set_curproc(Machine::curcpu(), None);
    }

    /// A UDP socket with a control block in a table of its own.
    fn pcb() -> &'static Inpcb {
        let t: &'static Inpcbtable = Box::leak(Box::new(Inpcbtable::new()));
        in_pcbinit(t, 16);
        let so = soalloc(&UdpProtocol::<BsdProcGlue>::NEW, SOCK_DGRAM, M_WAIT).expect("socket");
        in_pcballoc(so, t, M_WAIT).expect("in_pcballoc");
        sotoinpcb(so).expect("attached")
    }

    /// Detaches the control block and lets the socket go, as `udp_detach` and `soclose` do
    /// (holding a reference of their own across the unlock).
    fn release(inp: &'static Inpcb) {
        let so = inp.socket();
        let _ = soref(Some(so));
        solock(so);
        so.set_state_legacy(SS_NOFDREF);
        in_pcbdetach(inp);
        sounlock(so);
        sorele(so);
    }

    #[test]
    fn kern_file_reports_an_inet_socket() {
        // kern.file's Internet fields of a socket over the kernel's pcb (`fill_file_socket`
        // through the accessors): the addresses, ports and table always, the pcb's address
        // (`so_pcb`) and the per-protocol pcb's (`inp_ppcb`) only under show_pointers, and no
        // count of the pcb anywhere.
        let (_g, _t, p) = setup();
        let addr = |a: [u8; 4]| InAddr {
            s_addr: u32::from_ne_bytes(a),
        };
        let inp = pcb();
        let so = inp.socket();
        {
            let g = inp.table().lock();
            inp.set_laddr(&g, addr([10, 0, 2, 15]));
            inp.set_lport(&g, htons(5353));
            inp.set_faddr(&g, addr([10, 0, 2, 2]));
            inp.set_fport(&g, htons(53));
        }
        solock(so);
        let mut kf = hal::user::zeroed::<KinfoFile>();
        let mut kfp = hal::user::zeroed::<KinfoFile>();
        {
            // The holding fill_file is handed, as kern.file's walk hands it its own.
            let lend = crate::net::if_::net_held("kern.file");
            let mut w = kernel::net::socket::solocked_legacy(so, Some(lend.net()));
            fill_file(
                &mut kf,
                None,
                None,
                0,
                None,
                None,
                p,
                Some((so, &mut w)),
                false,
            );
            fill_file(
                &mut kfp,
                None,
                None,
                0,
                None,
                None,
                p,
                Some((so, &mut w)),
                true,
            );
        }
        sounlock(so);

        assert_eq!(kf.so_family, u32::from(AF_INET));
        assert_eq!(kf.so_protocol, IPPROTO_UDP as u32);
        assert_eq!(kf.inp_lport, u32::from(htons(5353)));
        assert_eq!(kf.inp_laddru[0], u32::from_ne_bytes([10, 0, 2, 15]));
        assert_eq!(kf.inp_fport, u32::from(htons(53)));
        assert_eq!(kf.inp_faddru[0], u32::from_ne_bytes([10, 0, 2, 2]));
        assert_eq!(kf.inp_rtableid, 0);
        assert_eq!(kf.so_pcb, -1i64 as u64, "no pointers without show_pointers");
        assert_eq!(kf.inp_ppcb, 0);
        assert_eq!(
            kfp.so_pcb,
            ptr::from_ref(inp).addr() as u64,
            "so_pcb: the pcb"
        );
        assert_eq!(
            kfp.inp_ppcb, 0,
            "inp_ppcb: a UDP pcb has no per-protocol block (the C's NULL)"
        );
        assert_eq!(inp.legacy_count(), 1, "the socket's count only");

        release(inp);
        teardown();
    }

    #[test]
    #[cfg(feature = "inet6")]
    fn kern_file_reports_an_inet6_socket() {
        use crate::kern::uipc_socket::{soclose, socreate};
        use crate::sys::socket::AF_INET6;
        use sysdefs::netinet6::in6::In6Addr;

        let (_g, _t, p) = setup();
        kernel::netinet::udp_usrreq::udp_init::<crate::kern::proc_glue::BsdProcGlue>();
        let so = socreate(i32::from(AF_INET6), SOCK_DGRAM, 0).expect("socket");
        let inp = sotoinpcb(so).expect("attached");
        // fd00:77::1, as a bind sets it.
        let mut ours = In6Addr::default();
        ours.s6_addr[..4].copy_from_slice(&[0xfd, 0, 0, 0x77]);
        ours.s6_addr[15] = 1;
        {
            let g = inp.table().lock();
            inp.set_laddr6(&g, ours);
            inp.set_lport(&g, htons(5353));
        }
        solock(so);
        let mut kf = hal::user::zeroed::<KinfoFile>();
        {
            let lend = crate::net::if_::net_held("kern.file");
            let mut w = kernel::net::socket::solocked_legacy(so, Some(lend.net()));
            fill_file(
                &mut kf,
                None,
                None,
                0,
                None,
                None,
                p,
                Some((so, &mut w)),
                false,
            );
        }
        sounlock(so);

        assert_eq!(kf.so_family, u32::from(AF_INET6));
        assert_eq!(kf.inp_lport, u32::from(htons(5353)));
        for (i, w) in kf.inp_laddru.iter().enumerate() {
            assert_eq!(*w, ours.s6_addr32(i), "inp_laddru[{i}]");
        }
        assert_eq!(kf.inp_faddru, [0; 4]);
        assert_eq!(kf.inp_ppcb, 0, "no pointers without show_pointers");

        soclose(so, 0).expect("close");
        teardown();
    }
}
/* </TESTS> */
