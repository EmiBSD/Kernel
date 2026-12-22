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
//! The `PF_KEY` socket (`net/pfkeyv2.c` and the kernel's half of `net/pfkeyv2.h`, whose
//! structures are `sysdefs`'s; RFC 2367 with OpenBSD's extensions): the key
//! management domain, its one protocol and the requests on its sockets. A key management
//! process (`ipsecctl(8)`, `iked(8)`, `isakmpd(8)`) writes one message at a time to such a
//! socket and reads the kernel's answers and announcements from it.
//!
//! Upstream: sys/net/pfkeyv2.h @ 3ce1f3f79392
//! Upstream: sys/net/pfkeyv2.c @ 3ce1f3f79392
//! LZ: sys/net/pfkeyv2.rs@e8249449d905
//!
//! Only root opens one (`SS_PRIV`, [`pfkeyv2_attach`]'s first test), so nothing here asks
//! again who writes.
//!
//! The members' locks are the C's: \[I\] immutable after creation, \[l\] the list's lock,
//! \[s\] the socket's lock. The order is the socket's lock, then `pkp_lk` or `pfkeyv2_mtx`;
//! the senders take `pkp_lk` with no socket's lock, then each receiver's buffer mutex.
//!
//! Status: unwired until N8.7 (decision 59): `bsd`'s copy runs the image.
//!
//! ## Deviations
//! - The sender's mbuf chain, which holds the keys as `sosend` copied them in, is freed with
//!   `M_ZEROIZE` on every path; the C frees it as it is (`pfkeyv2.c:352`, `:408`;
//!   docs/OPENBSD_BUGS.md row 616).
//! - `pfkey_init` makes the control blocks' pool alone: the pools of policies and acquires
//!   are N8.6b2's and `rn_init` has no global here (each radix tree keeps its masks).
//!
//! ## Redesign
//! - `struct pkpcb` is [`Pkpcb`], an item of the pool `"pkpcb"` held by the socket's
//!   protocol slot, the routing socket's shape (`rtsock.rs`): `sotokeycb` is a read of the
//!   slot, `kcb_socket` a counted handle the detach breaks. `kcb_flags` and `kcb_reg` are
//!   atomics that only a holder of the socket's lock writes (its witness is an argument),
//!   since the senders read them without it, as the C's `READ_ONCE`. The item is larger than
//!   the C's 40 bytes (the pinned list entry and the handle's home): `vmstat -m`'s `Size` of
//!   the `pkpcb` row.
//! - `struct pkptable` is [`PfkeyTables`] of the glue (`NetTables`); `nregistered` and
//!   `npromisc` are `Counts` inside the mutex that guards them.
//! - `pfkeydomain`, `pfkeysw[]` and `pfkeyv2_usrreqs` are the types [`PfkeyDomain`],
//!   [`PfkeyProto`] and [`PfkeyUsrreqs`] (decision 46). The requests the C leaves NULL are
//!   the traits' defaults (`EOPNOTSUPP`), but `pru_rcvd` (never asked: the protocol has no
//!   `PR_WANTRCVD`) and `pru_abort` (`panic(9)`, the C's call through NULL).

use core::sync::atomic::{AtomicU32, Ordering};

use hal::cpu::intr::{IPL_MPFLOOR, IPL_SOFTNET};
use hal::ds::pinlist::{PinEntry, PinList};
use hal::mem::malloc::M_NOWAIT;
use hal::mem::pool::{PR_NOWAIT, PR_WAITOK, PoolArc, PoolHome, TypedPool};
use hal::sync::mutex::Mutexed;
use hal::sync::rwlock::RawRwlock;
use sysdefs::base::errno::Errno;
use sysdefs::base::types::Pid;
use sysdefs::net::pfkeyv2::PF_KEY_V2;
use sysdefs::net::socket::{PF_KEY, SO_USELOOPBACK, SOCK_RAW};

use super::pfkeyv2_convert::PfkeyBuf;
use super::rtsock::{curpid, currtable};
use crate::assert::{kassert, kpanic};
use crate::base::prf::unported;
use crate::base::sysctl::SysctlReq;
use crate::net::domain::{Domain, net};
use crate::net::mbuf::{M_PKTHDR, M_WAIT, M_ZEROIZE, Mbuf, MbufBox, m_copydata};
use crate::net::proto::{PR_ADDR, PR_ATOMIC, Protocol, Usrreqs};
use crate::net::rtable::rtable_l2;
use crate::net::sockbuf::{SS_NOFDREF, SS_PRIV};
use crate::net::socket::{
    SoLocked, Socket, SocketRef, socantsendmore, soisconnected, soisdisconnected, soref, soreserve,
};
use crate::proc::ProcGlue;

/// `PFKEYSNDQ`: a socket's send buffer.
const PFKEYSNDQ: u64 = 8192;
/// `PFKEYRCVQ`: a socket's receive buffer.
const PFKEYRCVQ: u64 = 8192;

/// `PFKEY_MSG_MAXSZ`: the longest message a process may write.
const PFKEY_MSG_MAXSZ: i32 = 4096;

/// `PFKEYV2_SOCKETFLAGS_REGISTERED`: the socket sent a `SADB_REGISTER`.
const PFKEYV2_SOCKETFLAGS_REGISTERED: u32 = 1;
/// `PFKEYV2_SOCKETFLAGS_PROMISC`: the socket asked for every message (`SADB_X_PROMISC`).
const PFKEYV2_SOCKETFLAGS_PROMISC: u32 = 2;

/// `pfkey_addr`: the address every message comes from, `{ 2, PF_KEY }`.
const PFKEY_ADDR: [u8; 2] = [2, PF_KEY];

/// `struct pkpcb`: a `PF_KEY` socket's control block, an item of the pool `"pkpcb"`.
pub struct Pkpcb<G: ProcGlue> {
    /// The item's place in `pkpcb_pool`.
    home: PoolHome<Self>,
    /// \[I\] `kcb_socket`: its socket (counted; the detach clears the socket's slot).
    kcb_socket: SocketRef<G>,
    /// \[l\] `kcb_list`: on `pkptable.pkp_list`.
    kcb_list: PinEntry<Self>,
    /// \[s\] `kcb_flags`: `PFKEYV2_SOCKETFLAGS_*`, read by the senders without the lock.
    kcb_flags: AtomicU32,
    /// \[s\] `kcb_reg`: the SA types it registered for, a bit each, read as `kcb_flags`.
    kcb_reg: AtomicU32,
    /// \[I\] `kcb_pid`: the process that opened the socket.
    kcb_pid: Pid,
    /// \[I\] `kcb_rdomain`: that process's routing domain, whose messages the socket gets.
    kcb_rdomain: u32,
}

hal::pool_home!(impl[G: ProcGlue] Pkpcb<G>, home);

hal::pin_adapter!(
    /// `pkptable.pkp_list`: every `PF_KEY` socket, through `kcb_list`.
    impl[G: ProcGlue] pub PkpList<G>: Pkpcb<G>, kcb_list
);

impl<G: ProcGlue> Pkpcb<G> {
    /// Whether one of `bits` is set in `kcb_flags`.
    fn has_flags(&self, bits: u32) -> bool {
        self.kcb_flags.load(Ordering::Relaxed) & bits != 0
    }
}

/// `struct pkptable` and `pkpcb_pool` of one glue (a member of its `NetTables`).
pub struct PfkeyTables<G: ProcGlue> {
    /// `pkpcb_pool`.
    pool: TypedPool<Pkpcb<G>>,
    /// `pkp_lk`: the list's lock.
    pkp_lk: RawRwlock,
    /// `pkp_list`: every `PF_KEY` socket, in the order they were opened.
    pkp_list: PinList<PkpList<G>>,
}

impl<G: ProcGlue> PfkeyTables<G> {
    /// The empty tables, before [`pfkey_init`].
    pub const fn new() -> Self {
        Self {
            pool: TypedPool::new(),
            pkp_lk: RawRwlock::new("pfkey"),
            pkp_list: PinList::new(),
        }
    }
}

impl<G: ProcGlue> Default for PfkeyTables<G> {
    fn default() -> Self {
        Self::new()
    }
}

/// What `pfkeyv2_mtx` guards.
struct Counts {
    /// `nregistered`: the registered sockets.
    nregistered: u32,
    /// `npromisc`: the promiscuous sockets.
    npromisc: u32,
}

/// `pfkeydomain`: the key management domain (a type without data, one per glue).
pub struct PfkeyDomain<G>(core::marker::PhantomData<fn() -> G>);

impl<G: ProcGlue> PfkeyDomain<G> {
    /// `pfkeydomain`.
    pub const NEW: Self = Self(core::marker::PhantomData);
    /// The domain, as its protocol names it.
    const DOMAIN: &'static dyn Domain<G> = &Self(core::marker::PhantomData);
    /// `pfkeysw[]`: the domain's one protocol.
    const PROTOSW: &'static [&'static dyn Protocol<G>] =
        &[&PfkeyProto::<G>(core::marker::PhantomData)];
}

/// `pfkeysw[0]`: the raw protocol `PF_KEY_V2`.
pub struct PfkeyProto<G>(core::marker::PhantomData<fn() -> G>);

/// `pfkeyv2_usrreqs`: a `PF_KEY` socket's requests.
pub struct PfkeyUsrreqs<G>(core::marker::PhantomData<fn() -> G>);

impl<G: ProcGlue> PfkeyUsrreqs<G> {
    /// `&pfkeyv2_usrreqs`.
    const USR: &'static dyn Usrreqs<G> = &Self(core::marker::PhantomData);
}

/// `pfkeyv2_mtx` and the counters it guards.
static PFKEYV2: Mutexed<Counts> = Mutexed::new(
    IPL_MPFLOOR,
    Counts {
        nregistered: 0,
        npromisc: 0,
    },
);

/// The glue's `PF_KEY` tables.
#[inline]
fn tables<G: ProcGlue>() -> &'static PfkeyTables<G> {
    &net::<G>().pfkey
}

/// `M_ZEROIZE` on every mbuf of the chain `m`, whose data holds or may hold keys. On each,
/// not on the first alone as the C's: `m_free` carries the flag along a chain it frees, but
/// a socket buffer here frees its records mbuf by mbuf.
fn zeroize_chain(m: &Mbuf) {
    let mut next = Some(m);
    while let Some(m) = next {
        m.m_flags().set(m.flags() | M_ZEROIZE);
        next = m.m_next().get();
    }
}

/// `pfkey_init()`: the control blocks' pool (a second call, a test's, keeps it).
pub fn pfkey_init<G: ProcGlue>() {
    let _ = tables::<G>()
        .pool
        .init_recorded(IPL_SOFTNET, PR_WAITOK, "pkpcb");
}

/// `pfkeyv2_attach(so, proto, wait)`: a socket opened by root only (`EACCES`, before
/// anything is reserved) gets its buffers and its control block, is connected and joins the
/// list.
fn pfkeyv2_attach<G: ProcGlue>(
    so: &Socket<G>,
    w: &mut SoLocked<'_>,
    wait: i32,
) -> Result<(), Errno> {
    if !so.has_state(SS_PRIV) {
        return Err(Errno::EACCES);
    }

    soreserve(so, PFKEYSNDQ, PFKEYRCVQ)?;

    let t = tables::<G>();
    let flags = if wait == M_WAIT { PR_WAITOK } else { PR_NOWAIT };
    let (pid, rdomain) = (curpid::<G>(), rtable_l2(currtable::<G>()));
    let Some(kp) = t.pool.get_homed(flags, || Pkpcb {
        home: PoolHome::new(),
        kcb_socket: soref(so),
        kcb_list: PinEntry::new(),
        kcb_flags: AtomicU32::new(0),
        kcb_reg: AtomicU32::new(0),
        kcb_pid: pid,
        kcb_rdomain: rdomain,
    }) else {
        return Err(Errno::ENOBUFS);
    };
    drop(so.set_pcb(w, Some(PoolArc::erase(kp.clone()))));

    so.set_options(w, SO_USELOOPBACK, true);
    soisconnected(so);

    let mut g = t.pkp_lk.write();
    t.pkp_list.insert_tail(&mut g, kp.as_pin());

    Ok(())
}

/// `sotokeycb(so)`, counted: the control block of a `PF_KEY` socket (`None` before its
/// attach and after its detach).
fn sotokeycb<G: ProcGlue>(so: &Socket<G>) -> Option<PoolArc<Pkpcb<G>>> {
    let pcb = so.pcb_read();
    let kp = pcb.as_ref()?.downcast_ref::<Pkpcb<G>>()?;
    PoolArc::from_ref(kp)
}

/// `pfkeyv2_detach(so)`: the control block out of the counters and off the list, then freed;
/// `ENOTCONN` without one.
fn pfkeyv2_detach<G: ProcGlue>(so: &Socket<G>, w: &mut SoLocked<'_>) -> Result<(), Errno> {
    let Some(kp) = sotokeycb(so) else {
        return Err(Errno::ENOTCONN);
    };

    if kp.has_flags(PFKEYV2_SOCKETFLAGS_REGISTERED | PFKEYV2_SOCKETFLAGS_PROMISC) {
        let mut c = PFKEYV2.lock();
        if kp.has_flags(PFKEYV2_SOCKETFLAGS_REGISTERED) {
            c.nregistered -= 1;
        }
        if kp.has_flags(PFKEYV2_SOCKETFLAGS_PROMISC) {
            c.npromisc -= 1;
        }
    }

    let t = tables::<G>();
    let mut g = t.pkp_lk.write();
    t.pkp_list.remove(&mut g, &kp);
    drop(g);

    drop(so.set_pcb(w, None));
    kassert!(!so.has_state(SS_NOFDREF));

    Ok(())
}

/// `pfkeyv2_send(so, m, nam, control)`: a message written to the socket, handled by
/// [`pfkeyv2_output`]; `EOPNOTSUPP` with control data, `EISCONN` with an address. The message
/// is wiped when it is freed, whatever the answer.
fn pfkeyv2_send<G: ProcGlue>(
    so: &Socket<G>,
    w: &mut SoLocked<'_>,
    m: Option<MbufBox>,
    nam: Option<&Mbuf>,
    control: Option<MbufBox>,
) -> Result<(), Errno> {
    if let Some(m) = &m {
        zeroize_chain(m);
    }
    if control.as_ref().is_some_and(|c| c.m_len().get() != 0) {
        return Err(Errno::EOPNOTSUPP);
    }
    if nam.is_some() {
        return Err(Errno::EISCONN);
    }
    drop(control);

    pfkeyv2_output(m, so, w)
}

/// `pfkeyv2_peeraddr(so, nam)`: minimal support, just a fake peer address.
fn pfkeyv2_peeraddr(nam: &mut Mbuf) {
    nam.m_len().set(PFKEY_ADDR.len() as u32);
    match nam.data_mut() {
        Some(d) => d.copy_from_slice(&PFKEY_ADDR),
        None => kpanic(format_args!("pfkeyv2_peeraddr: a read-only address mbuf")),
    }
}

/// `pfkeyv2_output(mbuf, so)`: the message copied out of its mbufs into a buffer of its own
/// and handled with the socket's lock let go. `EINVAL` for what is no packet (the C's
/// `DIAGNOSTIC`), `EMSGSIZE` past `PFKEY_MSG_MAXSZ`, `ENOMEM` without a buffer.
fn pfkeyv2_output<G: ProcGlue>(
    m: Option<MbufBox>,
    _so: &Socket<G>,
    w: &mut SoLocked<'_>,
) -> Result<(), Errno> {
    let Some(m) = m.filter(|m| m.flags() & M_PKTHDR != 0) else {
        return Err(Errno::EINVAL);
    };
    let len = m.m_pkthdr().len.get();
    if len > PFKEY_MSG_MAXSZ {
        return Err(Errno::EMSGSIZE);
    }

    let mut message = PfkeyBuf::new(len as usize, M_NOWAIT)?;
    m_copydata(&m, 0, &mut message);

    // The descriptor's reference, which the writer holds, keeps the socket open meanwhile.
    w.unlocked(|| Err(unported!("pfkeyv2_dosend")))
}

impl<G: ProcGlue> Domain<G> for PfkeyDomain<G> {
    fn family(&self) -> i32 {
        i32::from(PF_KEY)
    }
    fn name(&self) -> &'static str {
        "pfkey"
    }
    fn init(&self) {
        pfkey_init::<G>();
    }
    fn protocols(&self) -> &'static [&'static dyn Protocol<G>] {
        Self::PROTOSW
    }
}

impl<G: ProcGlue> Protocol<G> for PfkeyProto<G> {
    fn domain(&self) -> &'static dyn Domain<G> {
        PfkeyDomain::<G>::DOMAIN
    }
    fn ty(&self) -> i16 {
        SOCK_RAW as i16
    }
    fn protocol(&self) -> i16 {
        i16::from(PF_KEY_V2)
    }
    fn flags(&self) -> i16 {
        PR_ATOMIC | PR_ADDR
    }
    fn usrreqs(&self) -> Option<&'static dyn Usrreqs<G>> {
        Some(PfkeyUsrreqs::<G>::USR)
    }
    /// `pfkeysw[0].pr_sysctl`: `pfkeyv2_sysctl`.
    fn has_sysctl(&self) -> bool {
        true
    }
    /// The dumps of the SAs and of the policies: N8.6d's run C.
    fn sysctl(&self, _name: &[i32], _req: &mut SysctlReq<'_>) -> Result<(), Errno> {
        Err(unported!("pfkeyv2_sysctl"))
    }
}

impl<G: ProcGlue> Usrreqs<G> for PfkeyUsrreqs<G> {
    fn attach(
        &self,
        so: &Socket<G>,
        w: &mut SoLocked<'_>,
        _proto: i32,
        wait: i32,
    ) -> Result<(), Errno> {
        pfkeyv2_attach(so, w, wait)
    }
    fn detach(&self, so: &Socket<G>, w: &mut SoLocked<'_>) -> Result<(), Errno> {
        pfkeyv2_detach(so, w)
    }
    fn disconnect(&self, so: &Socket<G>, _w: &mut SoLocked<'_>) -> Result<(), Errno> {
        soisdisconnected(so);
        Ok(())
    }
    fn shutdown(&self, so: &Socket<G>, _w: &mut SoLocked<'_>) -> Result<(), Errno> {
        socantsendmore(so);
        Ok(())
    }
    fn rcvd(&self, _so: &Socket<G>, _w: &mut SoLocked<'_>) {
        // pfkeyv2_usrreqs has no pru_rcvd, and pfkeysw no PR_WANTRCVD that would ask for it.
    }
    fn send(
        &self,
        so: &Socket<G>,
        w: &mut SoLocked<'_>,
        top: Option<MbufBox>,
        addr: Option<&Mbuf>,
        control: Option<MbufBox>,
    ) -> Result<(), Errno> {
        pfkeyv2_send(so, w, top, addr, control)
    }
    fn abort(&self, _so: &Socket<G>, _w: &mut SoLocked<'_>) {
        // pfkeyv2_usrreqs has no pru_abort: the C's call through NULL.
        kpanic(format_args!("pru_abort of a PF_KEY socket"));
    }
    /// `pfkeyv2_sockaddr`: a `PF_KEY` socket has no address.
    fn sockaddr(
        &self,
        _so: &Socket<G>,
        _w: &mut SoLocked<'_>,
        _addr: &mut Mbuf,
    ) -> Result<(), Errno> {
        Err(Errno::EINVAL)
    }
    fn peeraddr(
        &self,
        _so: &Socket<G>,
        _w: &mut SoLocked<'_>,
        addr: &mut Mbuf,
    ) -> Result<(), Errno> {
        pfkeyv2_peeraddr(addr);
        Ok(())
    }
}
/* </CODE> */

/* <TESTS> */
#[cfg(test)]
pub(crate) mod tests {
    //! The `PF_KEY` socket over the UNIX domain tests' glue and root thread: sockets opened
    //! with `socreate` in three routing tables of two routing domains, written with `sosend`
    //! and read with `soreceive`; every test ends with the pools, the message buffers and the
    //! two counters as it found them ([`Fix::done`]).

    use std::sync::MutexGuard;
    use std::vec::Vec;
    use std::{assert, assert_eq, vec};

    use super::*;
    use crate::net::if_::tests::as_user;
    use crate::net::mbuf::tests::shared_zero;
    use crate::net::mbuf::{
        M_COPYALL, M_DONTWAIT, MBUFPL, MCLBYTES, MT_CONTROL, MT_SONAME, m_copym, m_devget, m_get,
        mcl_nout,
    };
    use crate::net::rtable::{rtable_add, rtable_init_doms, rtable_l2set, rtable_test_reset};
    use crate::net::sockbuf::{SS_CANTSENDMORE, SS_ISCONNECTED, SS_NOFDREF, SS_PRIV};
    use crate::net::socket::{SoInit, soalloc, soclose, socreate, solock, soshutdown};
    use crate::net::unix::tests::{G, So, send};
    use crate::proc::Thread;
    use crate::testutil::{fail_pages, fail_pool, malloc_out};

    /// `M_PFKEY`.
    const M_PFKEY: i32 = 74;

    /// What a test must give back.
    #[derive(Debug, PartialEq, Eq)]
    struct Held {
        /// `pkpcb`'s items out, and `sockpl`'s.
        pcbs: (u64, u64),
        /// The mbufs and clusters out.
        mbufs: (u64, u64),
        /// The bytes of `M_PFKEY` out.
        pfkey: i64,
        /// `nregistered`, `npromisc`.
        counts: (u32, u32),
    }

    impl Held {
        fn now() -> Held {
            let c = PFKEYV2.lock();
            let counts = (c.nregistered, c.npromisc);
            drop(c);
            Held {
                pcbs: (tables::<G>().pool.nout(), net::<G>().sockpl.nout()),
                mbufs: (MBUFPL.nout(), mcl_nout()),
                pfkey: malloc_out(M_PFKEY),
                counts,
            }
        }
    }

    /// The fixture: root's thread, the routing tables 0, 1 and 3 (1 and 3 of domain 1; there
    /// is no table 2), and what was out at the start.
    pub(crate) struct Fix {
        _g: MutexGuard<'static, ()>,
        pub(crate) p: &'static Thread<G>,
        held: Held,
    }

    impl Fix {
        pub(crate) fn new() -> Fix {
            let (g, p) = crate::net::unix::tests::setup();
            rtable_test_reset();
            crate::net::route::route_init();
            rtable_init_doms(&crate::net::route::tests::ROUTE_DOMS);
            hal::sync::klock::kernel_lock();
            for (table, domain) in [(1, 1), (3, 1)] {
                assert_eq!(rtable_add(table), Ok(()));
                rtable_l2set(table, domain, 0);
            }
            hal::sync::klock::kernel_unlock();
            Fix {
                _g: g,
                p,
                held: Held::now(),
            }
        }

        /// A socket opened by a process of routing table `table`.
        pub(crate) fn open(&self, table: u32) -> So {
            let own = self.p.process().ps_rtableid.swap(table, Ordering::Relaxed);
            let so = socreate(self.p, i32::from(PF_KEY), SOCK_RAW, i32::from(PF_KEY_V2));
            self.p.process().ps_rtableid.store(own, Ordering::Relaxed);
            so.expect("a PF_KEY socket")
        }

        /// Everything is back.
        pub(crate) fn back(&self) {
            assert_eq!(Held::now(), self.held);
        }

        /// The end of a test: the sockets closed, everything back.
        pub(crate) fn done(self, socks: Vec<So>) {
            for so in socks {
                assert_eq!(soclose(&so, 0), Ok(()));
            }
            self.back();
            rtable_test_reset();
        }
    }

    /// `f` with the socket locked, its answer once the lock is let go.
    fn locked<R>(so: &So, f: impl FnOnce(&mut SoLocked<'_>) -> R) -> R {
        let mut w = solock(so);
        f(&mut w)
    }

    /// A socket of the protocol without its attach, opened with `state`.
    fn bare(state: u32) -> So {
        soalloc(
            PfkeyDomain::<G>::NEW.protocols()[0],
            M_WAIT,
            SoInit {
                so_type: SOCK_RAW,
                state,
                options: 0,
                linger: 0,
                timeo: 0,
                euid: 0,
                ruid: 0,
                egid: 0,
                rgid: 0,
                cpid: 1,
            },
        )
        .expect("a socket")
    }

    /// A packet of `len` bytes in as many clusters as it needs, each shared with the second
    /// chain, which tells whether the first was wiped when it was freed ([`wiped`]).
    fn shared(len: usize) -> (MbufBox, MbufBox) {
        assert!(len >= MCLBYTES, "too short for clusters");
        let mut m = m_devget(&vec![0x5a; len], 0).expect("a packet");
        let copy = m_copym(&mut m, 0, M_COPYALL, M_DONTWAIT).expect("a copy");
        (m, copy)
    }

    /// Whether each mbuf of the chain that [`shared`] its clusters with `copy` was wiped.
    fn wiped(copy: &Mbuf) -> Vec<bool> {
        let mut v = Vec::new();
        let mut m = Some(copy);
        while let Some(n) = m {
            v.push(shared_zero(n));
            m = n.m_next().get();
        }
        v
    }

    #[test]
    fn only_root_opens_a_pf_key_socket() {
        let f = Fix::new();
        let r = as_user(f.p, || {
            socreate(f.p, i32::from(PF_KEY), SOCK_RAW, i32::from(PF_KEY_V2)).map(drop)
        });
        assert_eq!(r, Err(Errno::EACCES));
        f.back();

        // The refusal comes before anything is reserved or joined.
        for (state, want) in [
            (0, Err(Errno::EACCES)),
            (SS_ISCONNECTED, Err(Errno::EACCES)),
        ] {
            let so = bare(state);
            let r = locked(&so, |w| so.usrreqs().attach(&so, w, 0, M_WAIT));
            assert_eq!(r, want);
            assert_eq!((so.so_snd.hiwat(), so.so_rcv.hiwat()), (0, 0));
            assert!(!so.has_pcb());
            assert_eq!(tables::<G>().pool.nout(), f.held.pcbs.0);
            drop(so);
        }
        f.done(vec![]);
    }

    #[test]
    fn an_open_socket_is_connected_looped_back_and_on_the_list() {
        let f = Fix::new();
        // The control block's domain is its process's table's, not the table.
        let socks = [(0, 0), (1, 1), (3, 1)].map(|(table, domain)| {
            let so = f.open(table);
            let kp = sotokeycb(&so).expect("a control block");
            assert_eq!(kp.kcb_rdomain, domain);
            assert_eq!(kp.kcb_pid, f.p.process().ps_pid);
            assert_eq!(kp.kcb_flags.load(Ordering::Relaxed), 0);
            assert_eq!(kp.kcb_reg.load(Ordering::Relaxed), 0);
            assert!(core::ptr::eq(&*kp.kcb_socket, &*so));
            assert!(so.has_state(SS_ISCONNECTED));
            assert!(so.has_options(SO_USELOOPBACK));
            assert_eq!((so.so_snd.hiwat(), so.so_rcv.hiwat()), (8192, 8192));
            so
        });
        let t = tables::<G>();
        let g = t.pkp_lk.read();
        let listed: Vec<_> = t
            .pkp_list
            .iter(&g)
            .map(|kp| core::ptr::from_ref(&*kp.kcb_socket))
            .collect();
        drop(g);
        assert_eq!(
            listed,
            socks.each_ref().map(|so| core::ptr::from_ref(&**so))
        );
        f.done(Vec::from(socks));
        let g = t.pkp_lk.read();
        assert!(t.pkp_list.is_empty(&g));
    }

    #[test]
    fn a_socket_without_a_control_block_is_neither_joined_nor_detached() {
        let f = Fix::new();
        let so = bare(SS_PRIV);
        fail_pool("pkpcb", 1);
        let r = locked(&so, |w| so.usrreqs().attach(&so, w, 0, M_DONTWAIT));
        fail_pool("pkpcb", 0);
        assert_eq!(r, Err(Errno::ENOBUFS));
        assert_eq!(
            locked(&so, |w| so.usrreqs().detach(&so, w)),
            Err(Errno::ENOTCONN)
        );
        so.st_set(SS_NOFDREF);
        drop(so);
        f.done(vec![]);
    }

    #[test]
    fn a_detach_leaves_the_counters_it_was_in() {
        let f = Fix::new();
        for flags in 0..4 {
            let so = f.open(0);
            let kp = sotokeycb(&so).expect("a control block");
            kp.kcb_flags.store(flags, Ordering::Relaxed);
            let mut c = PFKEYV2.lock();
            c.nregistered += u32::from(flags & PFKEYV2_SOCKETFLAGS_REGISTERED != 0);
            c.npromisc += u32::from(flags & PFKEYV2_SOCKETFLAGS_PROMISC != 0);
            drop(c);
            drop(kp);
            assert_eq!(soclose(&so, 0), Ok(()));
            drop(so);
            f.back();
        }
        f.done(vec![]);
    }

    #[test]
    fn requests_answer_as_the_c_s() {
        let f = Fix::new();
        let so = f.open(0);
        let ask = |m: Option<MbufBox>, nam: Option<&Mbuf>, control: Option<MbufBox>| {
            locked(&so, |w| so.usrreqs().send(&so, w, m, nam, control))
        };
        let msg = |len: usize| m_devget(&vec![0u8; len], 0);
        let with_len = |ty: i32, len: u32| {
            let m = m_get(M_DONTWAIT, ty).expect("an mbuf");
            m.m_len().set(len);
            m
        };
        let nam = with_len(MT_SONAME, 2);

        // Control data first, then an address, then the message.
        assert_eq!(
            ask(msg(4104), Some(&nam), Some(with_len(MT_CONTROL, 1))),
            Err(Errno::EOPNOTSUPP)
        );
        assert_eq!(
            ask(msg(4104), Some(&nam), Some(with_len(MT_CONTROL, 0))),
            Err(Errno::EISCONN)
        );
        assert_eq!(ask(msg(4104), None, None), Err(Errno::EMSGSIZE));
        assert_eq!(ask(msg(4097), None, None), Err(Errno::EMSGSIZE));
        assert_eq!(ask(None, None, None), Err(Errno::EINVAL));
        assert_eq!(ask(m_get(M_DONTWAIT, 1), None, None), Err(Errno::EINVAL));
        fail_pages(0, 1);
        let r = ask(msg(16), None, None);
        fail_pages(0, 0);
        assert_eq!(r, Err(Errno::ENOMEM));
        assert_eq!(send(f.p, &so, &[0u8; 4097], 0), Err(Errno::EMSGSIZE));

        let mut addr = m_get(M_DONTWAIT, MT_SONAME).expect("an mbuf");
        assert_eq!(
            locked(&so, |w| so.usrreqs().sockaddr(&so, w, &mut addr)),
            Err(Errno::EINVAL)
        );
        assert_eq!(
            locked(&so, |w| so.usrreqs().peeraddr(&so, w, &mut addr)),
            Ok(())
        );
        assert_eq!(addr.data(), [2, 30]);
        // The requests the C leaves NULL.
        assert_eq!(
            locked(&so, |w| so.usrreqs().listen(&so, w)),
            Err(Errno::EOPNOTSUPP)
        );
        assert_eq!(
            locked(&so, |w| so.usrreqs().connect(&so, w, &nam)),
            Err(Errno::EOPNOTSUPP)
        );
        drop((addr, nam));

        assert_eq!(soshutdown(&so, sysdefs::net::socket::SHUT_WR), Ok(()));
        assert!(so.so_snd.has_state(SS_CANTSENDMORE));
        f.done(vec![so]);
    }

    #[test]
    fn a_refused_message_is_wiped() {
        let f = Fix::new();
        let so = f.open(0);
        let control = m_get(M_DONTWAIT, MT_CONTROL).expect("an mbuf");
        control.m_len().set(4);
        let nam = m_get(M_DONTWAIT, MT_SONAME).expect("an mbuf");
        // (length, an address, control data, the answer)
        for (len, nam, control, want) in [
            (4104, None, Some(control), Errno::EOPNOTSUPP),
            (4104, Some(&*nam), None, Errno::EISCONN),
            (6000, None, None, Errno::EMSGSIZE),
        ] {
            let (m, copy) = shared(len);
            let mbufs = wiped(&copy).len();
            assert!(mbufs > 1, "the flag of the first mbuf alone would do");
            assert_eq!(wiped(&copy), vec![false; mbufs]);
            let r = locked(&so, |w| so.usrreqs().send(&so, w, Some(m), nam, control));
            assert_eq!(r, Err(want));
            assert_eq!(wiped(&copy), vec![true; mbufs], "{want:?}");
        }
        drop(nam);
        f.done(vec![so]);
    }
}
/* </TESTS> */
