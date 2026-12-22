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
//! - A message to send is a [`Reply`]: a `struct sadb_msg` and at most one extension of each
//!   type, where the C (and LZ's `SadbHeaders`) passes `void *headers[]`. Its extensions come
//!   out of a [`Headers`] only, so each is whole and carries its own type, and
//!   `pfkeyv2_sendmessage` has nothing to write back into the caller's extensions
//!   (`pfkeyv2.c:474`).
//! - `pfkeyv2_sendmessage`'s `mode`, `so` and `satype` are one [`Mode`], each variant with the
//!   argument the C reads in it; `count`, which it never reads, is gone. Its five loops over
//!   the sockets are `sendup_all`, each with its test, and `pfkey_sendup`'s `more` is the copy
//!   that function makes for each receiver.
//! - `pfdatatopacket` flags every mbuf it makes `M_ZEROIZE`, the C the first alone: `m_free`
//!   carries the flag down a chain it frees, but a socket buffer here holds a record's mbufs
//!   apart and frees each by itself, so a message of several clusters would lose it.

use core::sync::atomic::{AtomicU32, Ordering};

use hal::cpu::intr::{IPL_MPFLOOR, IPL_SOFTNET};
use hal::ds::pinlist::{PinEntry, PinList};
use hal::mem::malloc::M_NOWAIT;
use hal::mem::pod;
use hal::mem::pool::{PR_NOWAIT, PR_WAITOK, PoolArc, PoolHome, TypedPool};
use hal::sync::mutex::Mutexed;
use hal::sync::rwlock::RawRwlock;
use sysdefs::base::errno::Errno;
use sysdefs::base::types::Pid;
use sysdefs::net::pfkeyv2::{PF_KEY_V2, SADB_EXT_MAX, SADB_X_PROMISC, SadbMsg};
use sysdefs::net::socket::{PF_KEY, SO_USELOOPBACK, SOCK_RAW};

use super::pfkeyv2_convert::PfkeyBuf;
use super::pfkeyv2_parsemessage::Headers;
use super::rtsock::{curpid, currtable};
use crate::assert::{kassert, kpanic};
use crate::base::prf::unported;
use crate::base::sysctl::SysctlReq;
use crate::net::domain::{Domain, net};
use crate::net::mbuf::{
    M_DONTWAIT, M_PKTHDR, M_WAIT, M_ZEROIZE, Mbuf, MbufBox, m_copydata, m_devget, m_dup_pkt,
};
use crate::net::proto::{PR_ADDR, PR_ATOMIC, Protocol, Usrreqs};
use crate::net::rtable::rtable_l2;
use crate::net::sockbuf::{SS_NOFDREF, SS_PRIV};
use crate::net::socket::{
    SoLocked, Socket, SocketRef, socantsendmore, soisconnected, soisdisconnected, soref, soreserve,
    sorwakeup,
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

/// `sizeof(struct sadb_msg)`.
const SADB_MSG: usize = size_of::<SadbMsg>();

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

/// `PFKEYV2_SENDMESSAGE_*`: which sockets of a routing domain a message is for.
pub enum Mode<'k, G: ProcGlue> {
    /// `PFKEYV2_SENDMESSAGE_UNICAST`: this socket (whatever its domain); the promiscuous
    /// ones but it get the message wrapped in a `SADB_X_PROMISC`.
    Unicast(&'k Pkpcb<G>),
    /// `PFKEYV2_SENDMESSAGE_REGISTERED`: the sockets registered for this SA type (0: for
    /// any); the promiscuous ones that are not registered get the message wrapped.
    Registered(u8),
    /// `PFKEYV2_SENDMESSAGE_BROADCAST`: every socket.
    Broadcast,
}

/// A message to send (the C's `headers[]` once its message was parsed): the header and at
/// most one extension of each type, lent by the messages they were taken from. It starts as
/// a request, or as a message of the kernel's own, and a handler clears what the answer must
/// not carry and takes what it adds.
pub struct Reply<'a> {
    /// `headers[0]`: the message header; its length is written when the message is sent.
    msg: SadbMsg,
    /// `headers[t]`: the whole extension of type `t`.
    ext: [Option<&'a [u8]>; SADB_EXT_MAX + 1],
}

impl<'a> Reply<'a> {
    /// The message `h`, to send it on or to answer it.
    pub fn of(h: &Headers<'a>) -> Reply<'a> {
        let mut r = Reply {
            msg: h.msg(),
            ext: [None; SADB_EXT_MAX + 1],
        };
        r.take(h);
        r
    }

    /// `headers[t] = NULL`: the message goes without extension `t`.
    pub fn clear(&mut self, t: u16) {
        if let Some(e) = self.ext.get_mut(usize::from(t)) {
            *e = None;
        }
    }

    /// `headers[t] = p` for each extension of `h`, in the place of one of its type.
    pub fn take(&mut self, h: &Headers<'a>) {
        for (t, raw) in h.iter() {
            if let Some(e) = self.ext.get_mut(usize::from(t)) {
                *e = Some(raw);
            }
        }
    }

    /// The answer to a request that failed with `e`: its header with `sadb_msg_errno`, and no
    /// extension.
    pub fn error(&mut self, e: Errno) {
        self.ext = [None; SADB_EXT_MAX + 1];
        self.msg.sadb_msg_errno = (e as i32).unsigned_abs() as u8;
    }

    /// `seen`: the bitmap of the extensions (bit `t` for type `t`; the header has no bit).
    pub fn seen(&self) -> u64 {
        self.ext
            .iter()
            .enumerate()
            .filter(|(_, e)| e.is_some())
            .fold(0, |seen, (t, _)| seen | 1 << t)
    }

    /// The message's length in bytes.
    fn len(&self) -> usize {
        SADB_MSG + self.ext.iter().flatten().map(|e| e.len()).sum::<usize>()
    }

    /// The message written at the start of `buf`, which holds [`Reply::len`] bytes: the
    /// header with `sadb_msg_len`, then the extensions by ascending type.
    fn write(&self, buf: &mut [u8]) {
        let mut msg = self.msg;
        msg.sadb_msg_len = msg_len(self.len());
        pod::put(buf, 0, &msg);
        let mut off = SADB_MSG;
        for e in self.ext.iter().flatten() {
            buf[off..off + e.len()].copy_from_slice(e);
            off += e.len();
        }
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

/// `sadb_msg_len` of a message of `len` bytes, in 8-byte units. A message is a request of at
/// most `PFKEY_MSG_MAXSZ` bytes and what a handler adds, far below the 512 KB that fit.
fn msg_len(len: usize) -> u16 {
    (len / size_of::<u64>()) as u16
}

/// The bit of an SA type in `kcb_reg`, `1 << satype`. A process may register for a type past
/// 31, where C's shift is undefined: the machine's shift takes the count modulo 32
/// (`pfkeyv2.c:1649`; docs/OPENBSD_BUGS.md row 618).
fn satype_bit(satype: u8) -> u32 {
    1u32.wrapping_shl(u32::from(satype))
}

/// `pfdatatopacket(data, len, packet)`: `data` in a packet whose every mbuf is wiped when it
/// is freed; `ENOMEM` without mbufs.
fn pfdatatopacket(data: &[u8]) -> Result<MbufBox, Errno> {
    let packet = m_devget(data, 0).ok_or(Errno::ENOMEM)?;
    zeroize_chain(&packet);
    Ok(packet)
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

/// `pfkey_sendup(kp, m, 0)`: `m` queued on the socket and its readers woken; a message the
/// receive buffer has no room for is lost (`ENOBUFS`, which no caller looks at).
fn pfkey_sendup<G: ProcGlue>(kp: &Pkpcb<G>, m: MbufBox) -> Result<(), Errno> {
    let so = &*kp.kcb_socket;

    let mut rg = so.so_rcv.lock();
    let queued = rg.sbappendaddr(&PFKEY_ADDR, Some(m), None);
    drop(rg);
    if queued.is_err() {
        return Err(Errno::ENOBUFS);
    }

    sorwakeup(so);
    Ok(())
}

/// A copy of the packet `m` queued on every socket of routing domain `rdomain` that `wants`
/// it (the C's five loops over `pkptable` with `pfkey_sendup(kp, m, 1)`). A socket that gets
/// none, for want of an mbuf or of room, is passed over in silence, as the C's.
fn sendup_all<G: ProcGlue>(m: &Mbuf, rdomain: u32, wants: impl Fn(&Pkpcb<G>) -> bool) {
    let t = tables::<G>();
    let g = t.pkp_lk.read();
    for kp in t.pkp_list.iter(&g) {
        if kp.kcb_rdomain == rdomain
            && wants(kp)
            && let Some(copy) = m_dup_pkt(m, 0, M_DONTWAIT)
        {
            let _ = pfkey_sendup(kp, copy);
        }
    }
}

/// The message in `buffer` after its first `SADB_MSG` bytes, wrapped for the promiscuous
/// sockets: a `SADB_X_PROMISC` header numbered `seq` written in those bytes, the whole buffer
/// in a packet.
fn promisc_wrap(buffer: &mut PfkeyBuf, seq: u32) -> Result<MbufBox, Errno> {
    let smsg = SadbMsg {
        sadb_msg_version: PF_KEY_V2,
        sadb_msg_type: SADB_X_PROMISC,
        sadb_msg_len: msg_len(buffer.len()),
        sadb_msg_seq: seq,
        ..SadbMsg::default()
    };
    pod::put(buffer, 0, &smsg);
    pfdatatopacket(buffer)
}

/// `pfkeyv2_sendmessage(headers, mode, so, satype, count, rdomain)`: the message `r` sent to
/// the sockets of routing domain `rdomain` that `mode` names. `ENOMEM` when the message, or
/// the copy the promiscuous sockets get, cannot be built.
pub fn pfkeyv2_sendmessage<G: ProcGlue>(
    r: &Reply<'_>,
    mode: &Mode<'_, G>,
    rdomain: u32,
) -> Result<(), Errno> {
    // Room for the wrapping header before the message.
    let mut buffer = PfkeyBuf::new(SADB_MSG + r.len(), M_NOWAIT)?;
    r.write(&mut buffer[SADB_MSG..]);
    let packet = pfdatatopacket(&buffer[SADB_MSG..])?;

    match *mode {
        Mode::Unicast(to) => {
            let _ = pfkey_sendup(to, packet);
            let packet = promisc_wrap(&mut buffer, 0)?;
            sendup_all::<G>(&packet, rdomain, |kp| {
                !core::ptr::eq(kp, to) && kp.has_flags(PFKEYV2_SOCKETFLAGS_PROMISC)
            });
        }
        Mode::Registered(satype) => {
            sendup_all::<G>(&packet, rdomain, |kp| {
                kp.has_flags(PFKEYV2_SOCKETFLAGS_REGISTERED)
                    && (satype == 0 || kp.kcb_reg.load(Ordering::Relaxed) & satype_bit(satype) != 0)
            });
            drop(packet);
            let packet = promisc_wrap(&mut buffer, 0)?;
            sendup_all::<G>(&packet, rdomain, |kp| {
                let flags = kp.kcb_flags.load(Ordering::Relaxed);
                flags & (PFKEYV2_SOCKETFLAGS_PROMISC | PFKEYV2_SOCKETFLAGS_REGISTERED)
                    == PFKEYV2_SOCKETFLAGS_PROMISC
            });
        }
        Mode::Broadcast => sendup_all::<G>(&packet, rdomain, |_| true),
    }

    Ok(())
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

    use sysdefs::net::pfkeyv2::{
        SADB_EXT_IDENTITY_DST, SADB_EXT_IDENTITY_SRC, SADB_EXT_KEY_AUTH, SADB_EXT_SA,
        SADB_SATYPE_AH, SADB_SATYPE_ESP, SadbIdent, SadbKey, SadbSa,
    };
    use sysdefs::net::socket::MSG_DONTWAIT;

    use super::super::pfkeyv2_convert::{ExtWriter, put};
    use super::super::pfkeyv2_parsemessage::pfkeyv2_parsemessage;
    use super::super::pfkeyv2_parsemessage::testmsg::{TABLE_PID, ident, key, update};
    use super::*;
    use crate::net::if_::tests::as_user;
    use crate::net::mbuf::tests::shared_zero;
    use crate::net::mbuf::{
        M_COPYALL, MBUFPL, MCLBYTES, MT_CONTROL, MT_SONAME, m_copym, m_get, mcl_nout,
    };
    use crate::net::rtable::{rtable_add, rtable_init_doms, rtable_l2set, rtable_test_reset};
    use crate::net::sockbuf::{SS_CANTSENDMORE, SS_ISCONNECTED};
    use crate::net::socket::{SoInit, soalloc, soclose, socreate, solock, soshutdown};
    use crate::net::unix::tests::{G, So, recvc, send};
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

    /// Every message queued on `so`, read with `recvmsg(2)`: each comes from `{ 2, PF_KEY }`,
    /// and every mbuf of it waited in the buffer flagged to be wiped when it is freed.
    pub(crate) fn drain(f: &Fix, so: &So) -> Vec<Vec<u8>> {
        let rg = so.so_rcv.lock();
        for m in rg.data().mbufs() {
            assert!(
                i32::from(m.m_type().get()) == MT_SONAME || m.flags() & M_ZEROIZE != 0,
                "an mbuf of a queued message that is not wiped"
            );
        }
        drop(rg);
        let mut v = Vec::new();
        loop {
            match recvc(f.p, so, 8192, MSG_DONTWAIT, 0) {
                Ok((bytes, _, _, from)) => {
                    assert_eq!(from.expect("an address").data(), PFKEY_ADDR);
                    v.push(bytes);
                }
                Err(e) => {
                    assert_eq!(e, Errno::EAGAIN);
                    return v;
                }
            }
        }
    }

    /// `len` bytes in the 8-byte units of PF_KEY's lengths.
    fn units(len: usize) -> u16 {
        assert_eq!(len % 8, 0);
        u16::try_from(len / 8).expect("a short message")
    }

    /// A message header by the bytes of C's `struct sadb_msg`.
    pub(crate) fn header(ty: u8, errno: u8, satype: u8, len: usize, seq: u32, pid: u32) -> Vec<u8> {
        let mut v = vec![2, ty, errno, satype];
        v.extend(units(len).to_ne_bytes());
        v.extend([0; 2]);
        v.extend(seq.to_ne_bytes());
        v.extend(pid.to_ne_bytes());
        v
    }

    /// `m` as a promiscuous socket gets it.
    pub(crate) fn wrap(m: &[u8], seq: u32) -> Vec<u8> {
        let mut v = header(11, 0, 0, 16 + m.len(), seq, 0);
        v.extend(m);
        v
    }

    /// `so` as if it had sent the messages that give it `flags` and `reg`.
    fn mark(so: &So, flags: u32, reg: u32) {
        let kp = sotokeycb(so).expect("a control block");
        kp.kcb_flags.store(flags, Ordering::Relaxed);
        kp.kcb_reg.store(reg, Ordering::Relaxed);
        let mut c = PFKEYV2.lock();
        c.nregistered += u32::from(flags & PFKEYV2_SOCKETFLAGS_REGISTERED != 0);
        c.npromisc += u32::from(flags & PFKEYV2_SOCKETFLAGS_PROMISC != 0);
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
            mark(&so, flags, 0);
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

    /// The bytes [`Reply::write`] sends.
    fn wire(r: &Reply<'_>) -> Vec<u8> {
        let mut v = vec![0xaa; r.len()];
        r.write(&mut v);
        v
    }

    #[test]
    fn a_reply_is_the_request_less_some_extensions_plus_others() {
        let _f = Fix::new();
        // The parser takes the extensions in any order; a reply has them by ascending type.
        let request = update(1, |b| ident(key(b, 64, 0, 8), 2, 0, b"ab\0\0\0\0\0\0"));
        let h = pfkeyv2_parsemessage(&request, TABLE_PID).expect("a valid message");
        let ext = |t: u16| h.raw(t).expect("in the request").to_vec();
        let of = |types: &[u16]| {
            let body: Vec<u8> = types.iter().flat_map(|&t| ext(t)).collect();
            let mut v = header(
                2,
                0,
                SADB_SATYPE_ESP,
                16 + body.len(),
                7,
                TABLE_PID.cast_unsigned(),
            );
            v.extend(body);
            v
        };
        let mut r = Reply::of(&h);
        assert_eq!(wire(&r), of(&[1, 5, 6, 8, 10]));
        assert_eq!(r.seen(), 1 << 1 | 1 << 5 | 1 << 6 | 1 << 8 | 1 << 10);

        // A key cut from the answer, as ADD and UPDATE do; what is not there, or no type.
        for t in [SADB_EXT_KEY_AUTH, SADB_EXT_IDENTITY_DST, 0, 41, u16::MAX] {
            r.clear(t);
            assert_eq!(wire(&r), of(&[1, 5, 6, 10]), "{t}");
        }

        // An extension of the kernel's in the place of the request's, and one more.
        let mut buf = PfkeyBuf::new(16 + 16 + 24, M_NOWAIT).expect("memory");
        let mut w = ExtWriter::new(&mut buf).expect("room");
        let sa = SadbSa {
            sadb_sa_spi: 0x0102_0304,
            ..SadbSa::default()
        };
        assert_eq!(put(&mut w, SADB_EXT_SA, &sa, &[]), Ok(()));
        let id = SadbIdent::default();
        assert_eq!(
            put(&mut w, SADB_EXT_IDENTITY_DST, &id, &[b"12345678"]),
            Ok(())
        );
        let made = w.finish(&SadbMsg::default());
        r.take(&made);
        let mut want = of(&[1, 5, 6, 10]);
        want[16..32].copy_from_slice(&made.raw(SADB_EXT_SA).expect("written")[..16]);
        want.extend(made.raw(SADB_EXT_IDENTITY_DST).expect("written"));
        let len = units(want.len());
        want[4..6].copy_from_slice(&len.to_ne_bytes());
        assert_eq!(want[20..24], 0x0102_0304_u32.to_ne_bytes());
        assert_eq!(wire(&r), want);

        // An error's answer is the header alone.
        r.error(Errno::ESRCH);
        assert_eq!(
            wire(&r),
            header(2, 3, SADB_SATYPE_ESP, 16, 7, TABLE_PID.cast_unsigned())
        );
        assert_eq!(r.seen(), 0);
    }

    /// What a socket of the receivers' table gets.
    #[derive(Clone, Copy, Debug, PartialEq, Eq)]
    enum Got {
        /// Nothing.
        No,
        /// The message.
        Msg,
        /// The message in a `SADB_X_PROMISC` of number 0.
        Wrap,
    }

    #[test]
    fn a_message_reaches_the_sockets_its_mode_names() {
        use Got::{Msg, No, Wrap};
        const REG: u32 = PFKEYV2_SOCKETFLAGS_REGISTERED;
        const PROMISC: u32 = PFKEYV2_SOCKETFLAGS_PROMISC;
        let f = Fix::new();
        let socks: Vec<So> = [
            (0, 0, 0),
            (0, REG, 1 << SADB_SATYPE_ESP),
            (0, PROMISC, 0),
            (0, REG | PROMISC, 1 << SADB_SATYPE_AH),
            (3, REG | PROMISC, u32::MAX),
        ]
        .into_iter()
        .map(|(table, flags, reg)| {
            let so = f.open(table);
            mark(&so, flags, reg);
            so
        })
        .collect();
        let kps: Vec<_> = socks
            .iter()
            .map(|so| sotokeycb(so).expect("a control block"))
            .collect();

        // An answer that holds a key, longer than a cluster: the socket a unicast is for gets
        // the message's own chain, whose second mbuf is flagged too ([`drain`]).
        let mut buf = PfkeyBuf::new(16 + 16 + 3016, M_NOWAIT).expect("memory");
        let mut w = ExtWriter::new(&mut buf).expect("room");
        let k = SadbKey::default();
        assert_eq!(put(&mut w, SADB_EXT_KEY_AUTH, &k, &[&[0x5a; 8]]), Ok(()));
        let id = SadbIdent::default();
        assert_eq!(
            put(&mut w, SADB_EXT_IDENTITY_SRC, &id, &[&[0x41; 3000]]),
            Ok(())
        );
        let h = w.finish(&SadbMsg {
            sadb_msg_version: 2,
            sadb_msg_type: 5,
            sadb_msg_satype: SADB_SATYPE_ESP,
            sadb_msg_seq: 9,
            ..SadbMsg::default()
        });
        let r = Reply::of(&h);
        let msg = h.bytes().to_vec();
        assert_eq!(msg[..16], header(5, 0, 2, 3048, 9, 0));

        let table: [(Mode<'_, G>, u32, [Got; 5]); 12] = [
            (Mode::Unicast(&kps[0]), 0, [Msg, No, Wrap, Wrap, No]),
            (Mode::Unicast(&kps[2]), 0, [No, No, Msg, Wrap, No]),
            (Mode::Unicast(&kps[4]), 0, [No, No, Wrap, Wrap, Msg]),
            (Mode::Unicast(&kps[0]), 1, [Msg, No, No, No, Wrap]),
            (Mode::Registered(0), 0, [No, Msg, Wrap, Msg, No]),
            (
                Mode::Registered(SADB_SATYPE_ESP),
                0,
                [No, Msg, Wrap, No, No],
            ),
            (Mode::Registered(SADB_SATYPE_AH), 0, [No, No, Wrap, Msg, No]),
            // The shift is the machine's (OPENBSD_BUGS row 618).
            (
                Mode::Registered(32 + SADB_SATYPE_ESP),
                0,
                [No, Msg, Wrap, No, No],
            ),
            (Mode::Registered(9), 1, [No, No, No, No, Msg]),
            (Mode::Broadcast, 0, [Msg, Msg, Msg, Msg, No]),
            (Mode::Broadcast, 1, [No, No, No, No, Msg]),
            (Mode::Broadcast, 2, [No; 5]),
        ];
        for (row, (mode, rdomain, want)) in table.iter().enumerate() {
            assert_eq!(pfkeyv2_sendmessage(&r, mode, *rdomain), Ok(()));
            for (i, so) in socks.iter().enumerate() {
                let want = match want[i] {
                    No => vec![],
                    Msg => vec![msg.clone()],
                    Wrap => vec![wrap(&msg, 0)],
                };
                assert!(drain(&f, so) == want, "row {row}, socket {i}");
            }
        }

        // No memory: for the message, none is sent; for the wrap, the message is.
        fail_pages(0, 1);
        let e = pfkeyv2_sendmessage::<G>(&r, &Mode::Broadcast, 0);
        fail_pages(0, 0);
        assert_eq!(e, Err(Errno::ENOMEM));
        for mode in [Mode::Registered(0), Mode::Unicast(&kps[0])] {
            fail_pool("mbufpl", 1);
            assert_eq!(pfkeyv2_sendmessage(&r, &mode, 0), Err(Errno::ENOMEM));
        }
        fail_pool("mbufpl", 0);
        assert!(socks.iter().all(|so| drain(&f, so).is_empty()));

        // A socket whose buffer is full loses the message, the others do not.
        for _ in 0..3 {
            assert_eq!(pfkeyv2_sendmessage::<G>(&r, &Mode::Broadcast, 0), Ok(()));
            drain(&f, &socks[1]);
        }
        assert_eq!(drain(&f, &socks[0]).len(), 2);
        for so in &socks {
            drain(&f, so);
        }
        drop((buf, kps));
        f.done(socks);
    }
}
/* </TESTS> */
