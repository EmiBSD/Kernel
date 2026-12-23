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
//! ## Deviations
//! - The sender's mbuf chain, which holds the keys as `sosend` copied them in, is freed with
//!   `M_ZEROIZE` whatever the request answers, one with `MSG_OOB` too; the C frees it as it is
//!   (`pfkeyv2.c:352`, `:408`; `sys/protosw.h:381`; docs/OPENBSD_BUGS.md row 616). What
//!   `sosend` frees before it asks the protocol, the part copied in before a fault, is not
//!   wiped, as in the C.
//! - `pfkey_init` does no `rn_init`, which has no global here (each radix tree keeps its
//!   masks); it also registers what IPsec calls ([`PfkeyEvents`]), the C's direct calls.
//! - A `SADB_REGISTER` without the memory for its answer records nothing in `kcb_reg`; the C,
//!   which allocates the answer's three lists apart, has recorded the SA type when only the
//!   last is refused. `ENOMEM` both ways.
//!
//! ## Redesign
//! - `struct pkpcb` is [`Pkpcb`], an item of the pool `"pkpcb"` held by the socket's
//!   protocol slot, the routing socket's shape (`rtsock.rs`): `sotokeycb` is a read of the
//!   slot, `kcb_socket` a counted handle the detach breaks. `kcb_flags` and `kcb_reg` are
//!   atomics, since the senders read them without the socket's lock, as the C's `READ_ONCE`;
//!   their writers are methods of [`LockedPcb`], the control block with that lock held
//!   (`keylock`, whose drop is `keyunlock`). The item is larger than the C's 40 bytes (the
//!   pinned list entry and the handle's home): `vmstat -m`'s `Size` of the `pkpcb` row.
//! - `struct pkptable` is [`PfkeyTables`] of the glue (`NetTables`); `pfkeyv2_seq`,
//!   `nregistered` and `npromisc` are `Counts` inside the mutex that guards them.
//! - `pfkeydomain`, `pfkeysw[]` and `pfkeyv2_usrreqs` are the types [`PfkeyDomain`],
//!   [`PfkeyProto`] and [`PfkeyUsrreqs`] (decision 46). The requests the C leaves NULL are
//!   the traits' defaults (`EOPNOTSUPP`), but `pru_sendoob` (the same answer, the message
//!   wiped), `pru_rcvd` (never asked: the protocol has no `PR_WANTRCVD`) and `pru_abort`
//!   (`panic(9)`, the C's call through NULL).
//! - A message to send is a [`Reply`]: a `struct sadb_msg` and at most one extension of each
//!   type, where the C (and LZ's `SadbHeaders`) passes `void *headers[]`. Its extensions come
//!   out of a [`Headers`] only, so each is whole and carries its own type, and
//!   `pfkeyv2_sendmessage` has nothing to write back into the caller's extensions
//!   (`pfkeyv2.c:476`).
//! - `pfkeyv2_sendmessage`'s `mode`, `so` and `satype` are one [`Mode`], each variant with the
//!   argument the C reads in it; `count`, which it never reads, is gone. Its five loops over
//!   the sockets are `sendup_all`, each with its test, and `pfkey_sendup`'s `more` is the copy
//!   that function makes for each receiver.
//! - `pfkeyv2_dosend`'s frame is one function and each message type it handles another, which
//!   changes the [`Reply`] and says how it went (the ones about SAs in `pfkeyv2_sa.rs`);
//!   `goto ret` and `goto realret` are the one `match` after them. `freeme`, `freeme2` and
//!   `freeme3` are one buffer, which the frame owns and lends to the handler and the reply.
//!
//! The locks an operation takes, against the C's (each a pair of `spl` changes where it is a
//! mutex):
//!
//! | Operation | C | Here |
//! |---|---|---|
//! | attach | `pkp_lk` written | the same |
//! | detach | `pfkeyv2_mtx` if registered or promiscuous, `pkp_lk` written | the same |
//! | a message | `pfkeyv2_mtx`; `pkp_lk` read per walk; per receiver `sb_mtx` and the wakeup | the same |
//! | `SADB_REGISTER` | the socket's lock twice, `pfkeyv2_mtx` the first time | the same |
//! | `SADB_X_PROMISC` | the socket's lock, `pfkeyv2_mtx` on a change | the same |
//!
//! Above the C's: one reference to the control block taken and given back per message (two
//! atomics), which keeps it while the socket's lock is let go.

use core::sync::atomic::{AtomicU32, Ordering};

use hal::cpu::intr::{IPL_MPFLOOR, IPL_SOFTNET};
use hal::ds::pinlist::{PinEntry, PinList};
use hal::mem::malloc::M_NOWAIT;
use hal::mem::pod;
use hal::mem::pool::{PR_NOWAIT, PR_WAITOK, PoolArc, PoolHome, TypedPool};
use hal::sync::mutex::Mutexed;
use hal::sync::rwlock::RawRwlock;
use hal::user::bytes_of;
use sysdefs::base::errno::Errno;
use sysdefs::base::types::Pid;
use sysdefs::net::pfkeyv2::{
    PF_KEY_V2, SADB_AALG_MD5HMAC, SADB_AALG_SHA1HMAC, SADB_ACQUIRE, SADB_ADD, SADB_DELETE,
    SADB_DUMP, SADB_EALG_3DESCBC, SADB_EALG_NULL, SADB_EXPIRE, SADB_EXT_MAX,
    SADB_EXT_SUPPORTED_AUTH, SADB_EXT_SUPPORTED_ENCRYPT, SADB_FLUSH, SADB_GET, SADB_GETSPI,
    SADB_REGISTER, SADB_SATYPE_UNSPEC, SADB_UPDATE, SADB_X_AALG_RIPEMD160HMAC,
    SADB_X_AALG_SHA2_256, SADB_X_AALG_SHA2_384, SADB_X_AALG_SHA2_512, SADB_X_ADDFLOW,
    SADB_X_ASKPOLICY, SADB_X_CALG_DEFLATE, SADB_X_DELFLOW, SADB_X_EALG_AES, SADB_X_EALG_AESCTR,
    SADB_X_EALG_AESGCM16, SADB_X_EALG_AESGMAC, SADB_X_EALG_BLF, SADB_X_EALG_CAST,
    SADB_X_EALG_CHACHA20POLY1305, SADB_X_EXT_SUPPORTED_COMP, SADB_X_GRPSPIS, SADB_X_PROMISC,
    SadbAlg, SadbMsg, SadbSupported,
};
use sysdefs::net::socket::{NET_KEY_SADB_DUMP, NET_KEY_SPD_DUMP, PF_KEY, SO_USELOOPBACK, SOCK_RAW};

use super::pfkeyv2_convert::{ExtSink, ExtSizer, ExtWriter, PfkeyBuf, put};
use super::pfkeyv2_parsemessage::{
    Headers, SADB_EXTS_ALLOWED_OUT, SADB_EXTS_REQUIRED_OUT, pfkeyv2_parsemessage,
};
use super::pfkeyv2_sa::{
    SysctlWalk, net_locked, pfkeyv2_add, pfkeyv2_delete, pfkeyv2_dump, pfkeyv2_flush,
    pfkeyv2_get_sa, pfkeyv2_getspi, pfkeyv2_grpspis, pfkeyv2_sysctl_walker, pfkeyv2_update,
};
use super::pfkeyv2_spd::{PfkeyEvents, pfkeyv2_askpolicy, pfkeyv2_dump_policies, pfkeyv2_flow};
use super::rtsock::{curpid, currtable};
use crate::assert::{kassert, kpanic};
use crate::base::sysctl::SysctlReq;
use crate::net::domain::{Domain, net};
use crate::net::mbuf::{
    M_DONTWAIT, M_PKTHDR, M_WAIT, M_ZEROIZE, Mbuf, MbufBox, m_copydata, m_devget, m_dup_pkt,
};
use crate::net::proto::{PR_ADDR, PR_ATOMIC, Protocol, Usrreqs};
use crate::net::rtable::{rtable_exists, rtable_l2};
use crate::net::sockbuf::{SS_NOFDREF, SS_PRIV};
use crate::net::socket::{
    SoLocked, Socket, SocketRef, socantsendmore, soisconnected, soisdisconnected, solock, soref,
    soreserve, sorwakeup,
};
use crate::netinet::ip_ipsp::{KEY_EVENTS, tdb_walk};
use crate::netinet::ip_spd::spd_init;
use crate::proc::{ProcGlue, suser};

/// `PFKEYSNDQ`: a socket's send buffer.
const PFKEYSNDQ: u64 = 8192;
/// `PFKEYRCVQ`: a socket's receive buffer.
const PFKEYRCVQ: u64 = 8192;

/// `ealgs[]`: the encryption algorithms a `SADB_REGISTER` is answered with. A counter mode's
/// key ends with the 32 bits of its nonce.
const EALGS: [SadbAlg; 9] = [
    alg(SADB_EALG_NULL, 0, 0, 0),
    alg(SADB_EALG_3DESCBC, 64, 192, 192),
    alg(SADB_X_EALG_BLF, 64, 40, BLF_MAXBITS),
    alg(SADB_X_EALG_CAST, 64, 40, 128),
    alg(SADB_X_EALG_AES, 128, 128, 256),
    alg(SADB_X_EALG_AESCTR, 128, 128 + 32, 256 + 32),
    alg(SADB_X_EALG_AESGCM16, 64, 128 + 32, 256 + 32),
    alg(SADB_X_EALG_AESGMAC, 64, 128 + 32, 256 + 32),
    alg(SADB_X_EALG_CHACHA20POLY1305, 64, 256 + 32, 256 + 32),
];

/// `aalgs[]`: the authentication algorithms.
const AALGS: [SadbAlg; 6] = [
    alg(SADB_AALG_SHA1HMAC, 0, 160, 160),
    alg(SADB_AALG_MD5HMAC, 0, 128, 128),
    alg(SADB_X_AALG_RIPEMD160HMAC, 0, 160, 160),
    alg(SADB_X_AALG_SHA2_256, 0, 256, 256),
    alg(SADB_X_AALG_SHA2_384, 0, 384, 384),
    alg(SADB_X_AALG_SHA2_512, 0, 512, 512),
];

/// `calgs[]`: the compression algorithms.
const CALGS: [SadbAlg; 1] = [alg(SADB_X_CALG_DEFLATE, 0, 0, 0)];

/// `BLF_MAXKEYLEN * 8`: Blowfish's longest key, in bits.
pub(super) const BLF_MAXBITS: u16 = ::crypto::cipher::blf::BLF_MAXKEYLEN as u16 * 8;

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

    /// `keylock(kp)`: its socket locked, until the guard is dropped (`keyunlock(kp)`).
    fn keylock(&self) -> LockedPcb<'_, G> {
        LockedPcb {
            kp: self,
            _w: solock(&self.kcb_socket),
        }
    }
}

/// A control block whose own socket is locked ([`Pkpcb::keylock`]): what alone writes
/// `kcb_flags` and `kcb_reg`.
struct LockedPcb<'a, G: ProcGlue> {
    kp: &'a Pkpcb<G>,
    _w: SoLocked<'a>,
}

impl<G: ProcGlue> LockedPcb<'_, G> {
    /// Sets or clears `bit` of `kcb_flags`; whether that changed it.
    fn set_flag(&mut self, bit: u32, on: bool) -> bool {
        if self.kp.has_flags(bit) == on {
            return false;
        }
        let flags = self.kp.kcb_flags.load(Ordering::Relaxed);
        self.kp.kcb_flags.store(flags ^ bit, Ordering::Relaxed);
        true
    }

    /// Adds `satype` to the SA types of `kcb_reg`.
    fn register_for(&mut self, satype: u8) {
        let reg = self.kp.kcb_reg.load(Ordering::Relaxed) | satype_bit(satype);
        self.kp.kcb_reg.store(reg, Ordering::Relaxed);
    }
}

/// `struct pkptable` and `pkpcb_pool` of one glue (a member of its `NetTables`).
pub(crate) struct PfkeyTables<G: ProcGlue> {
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
pub(crate) struct Reply<'a> {
    /// `headers[0]`: the message header; its length is written when the message is sent.
    pub(super) msg: SadbMsg,
    /// `headers[t]`: the whole extension of type `t`.
    ext: [Option<&'a [u8]>; SADB_EXT_MAX + 1],
}

impl<'a> Reply<'a> {
    /// The message that is `msg` alone.
    pub fn header(msg: SadbMsg) -> Reply<'a> {
        Reply {
            msg,
            ext: [None; SADB_EXT_MAX + 1],
        }
    }

    /// The message `h`, to send it on or to answer it.
    pub fn of(h: &Headers<'a>) -> Reply<'a> {
        let mut r = Reply::header(h.msg());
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

    /// Whether the message has no extension that an answer of its type may not carry and
    /// every one that it must (`sadb_exts_allowed_out`, `sadb_exts_required_out`).
    pub(crate) fn is_complete(&self) -> bool {
        let (ty, seen) = (usize::from(self.msg.sadb_msg_type), self.seen());
        SADB_EXTS_ALLOWED_OUT
            .get(ty)
            .is_some_and(|a| seen & !a == 0)
            && SADB_EXTS_REQUIRED_OUT
                .get(ty)
                .is_some_and(|r| r & !seen == 0)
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
    /// `pfkeyv2_seq`: the number of the next message that is the kernel's own.
    seq: u32,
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
pub(crate) struct PfkeyProto<G>(core::marker::PhantomData<fn() -> G>);

/// `pfkeyv2_usrreqs`: a `PF_KEY` socket's requests.
pub(crate) struct PfkeyUsrreqs<G>(core::marker::PhantomData<fn() -> G>);

impl<G: ProcGlue> PfkeyUsrreqs<G> {
    /// `&pfkeyv2_usrreqs`.
    const USR: &'static dyn Usrreqs<G> = &Self(core::marker::PhantomData);
}

/// `pfkeyv2_mtx` and the counters it guards.
static PFKEYV2: Mutexed<Counts> = Mutexed::new(
    IPL_MPFLOOR,
    Counts {
        seq: 1,
        nregistered: 0,
        npromisc: 0,
    },
);

/// The glue's `PF_KEY` tables.
#[inline]
fn tables<G: ProcGlue>() -> &'static PfkeyTables<G> {
    &net::<G>().pfkey
}

/// `sadb_msg_len` of a message of `len` bytes, in 8-byte units. A message is a request of at
/// most `PFKEY_MSG_MAXSZ` bytes and what a handler adds, far below the 512 KB that fit.
pub(super) fn msg_len(len: usize) -> u16 {
    (len / size_of::<u64>()) as u16
}

/// A row of the algorithm tables: an initialisation vector's bits and the shortest and
/// longest key's.
const fn alg(id: u8, ivlen: u8, minbits: u16, maxbits: u16) -> SadbAlg {
    SadbAlg {
        sadb_alg_id: id,
        sadb_alg_ivlen: ivlen,
        sadb_alg_minbits: minbits,
        sadb_alg_maxbits: maxbits,
        sadb_alg_reserved: 0,
    }
}

/// The bit of an SA type in `kcb_reg`, `1 << satype`. A process may register for a type past
/// 31, where C's shift is undefined: the machine's shift takes the count modulo 32
/// (`pfkeyv2.c:1650`; docs/OPENBSD_BUGS.md row 618).
fn satype_bit(satype: u8) -> u32 {
    1u32.wrapping_shl(u32::from(satype))
}

/// `pfdatatopacket(data, len, packet)`: `data` in a packet that is wiped when it is freed (the
/// first mbuf's `M_ZEROIZE` goes with the chain); `ENOMEM` without mbufs.
fn pfdatatopacket(data: &[u8]) -> Result<MbufBox, Errno> {
    let packet = m_devget(data, 0).ok_or(Errno::ENOMEM)?;
    packet.m_flags().set(packet.flags() | M_ZEROIZE);
    Ok(packet)
}

/// `pfkey_init()`: the pools of the control blocks, the policies and the acquires, and
/// `PF_KEY`'s two upcalls for IPsec (a second call, a test's, keeps them).
pub(crate) fn pfkey_init<G: ProcGlue>() {
    let _ = tables::<G>()
        .pool
        .init_recorded(IPL_SOFTNET, PR_WAITOK, "pkpcb");
    spd_init();
    let _ = KEY_EVENTS.set(PfkeyEvents::<G>::EVENTS);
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
        m.m_flags().set(m.flags() | M_ZEROIZE);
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
    so: &Socket<G>,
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
    w.unlocked(|| pfkeyv2_dosend(so, &message))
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
pub(crate) fn pfkeyv2_sendmessage<G: ProcGlue>(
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

/// `pfkeyv2_dosend(so, message, len)`: a message from a process, handled and answered. What
/// is wrong with the message itself, and a want of memory, is `write(2)`'s error (`EINVAL`,
/// `ENOMEM`, `ENOBUFS`); any other failure is told in the answer, the request's header with
/// `sadb_msg_errno`. The answer goes to every socket of the sender's routing domain, a
/// `SADB_GET`'s keys too, whatever the C means by a mode that its error paths set too late to
/// matter (`pfkeyv2.c:1587`, `:1609`; docs/OPENBSD_BUGS.md row 615).
fn pfkeyv2_dosend<G: ProcGlue>(so: &Socket<G>, message: &[u8]) -> Result<(), Errno> {
    let promisc_listeners = PFKEYV2.lock().npromisc != 0;

    // Verify that we received this over a legitimate pfkeyv2 socket.
    let Some(kp) = sotokeycb(so) else {
        return Err(Errno::EINVAL);
    };

    // Validate message format.
    let pid = curpid::<G>();
    let request = pfkeyv2_parsemessage(message, pid)?;

    // If we have any promiscuous listeners, send them a copy of the message.
    if promisc_listeners {
        let mut buffer = PfkeyBuf::new(SADB_MSG + message.len(), M_NOWAIT)?;
        buffer[SADB_MSG..].copy_from_slice(message);
        let packet = promisc_wrap(&mut buffer, pid.cast_unsigned())?;
        sendup_all::<G>(&packet, kp.kcb_rdomain, |bkp| {
            bkp.has_flags(PFKEYV2_SOCKETFLAGS_PROMISC)
        });
    }

    // The routing domain an SA or a policy is of, and is looked up in: that of the first table
    // the message names, else the sender's. Both tables have to exist, and the first need not be
    // a domain of its own (docs/OPENBSD_BUGS.md row 966); the second is the one an SA's packets
    // go on in, whatever its domain.
    let mut rdomain = kp.kcb_rdomain;
    if let Some(r) = request.rdomain() {
        rdomain = r.sadb_x_rdomain_dom1.into();
        if !(rtable_exists(rdomain) && rtable_exists(r.sadb_x_rdomain_dom2.into())) {
            return Err(Errno::EINVAL);
        }
        rdomain = rtable_l2(rdomain);
    }

    let smsg = request.msg();
    // What a handler adds to the answer (`freeme`): it outlives the reply that borrows it.
    let mut freeme = None;
    let mut reply = Reply::of(&request);
    let handled = match smsg.sadb_msg_type {
        SADB_GETSPI => pfkeyv2_getspi(&request, rdomain, &mut reply, &mut freeme),
        SADB_UPDATE => pfkeyv2_update(&request, rdomain, &mut reply, &mut freeme),
        SADB_ADD => pfkeyv2_add(&request, rdomain, &mut reply, &mut freeme),
        SADB_DELETE => pfkeyv2_delete(&request, rdomain),
        SADB_GET => pfkeyv2_get_sa(&request, rdomain, &mut reply, &mut freeme),
        SADB_FLUSH => pfkeyv2_flush(smsg.sadb_msg_satype, rdomain),
        SADB_DUMP => match pfkeyv2_dump(&kp, rdomain, &smsg) {
            // The SAs were the answer.
            Ok(()) => return Ok(()),
            // The C forgets a want of memory here and answers as if nothing had failed
            // (docs/OPENBSD_BUGS.md row 783).
            Err(e) => Err(e),
        },
        SADB_X_GRPSPIS => pfkeyv2_grpspis(&request, rdomain),
        SADB_X_ADDFLOW => pfkeyv2_flow(&request, rdomain, false, &mut reply, &mut freeme),
        SADB_X_DELFLOW => pfkeyv2_flow(&request, rdomain, true, &mut reply, &mut freeme),
        SADB_X_ASKPOLICY => pfkeyv2_askpolicy(&request, &mut reply, &mut freeme),
        SADB_REGISTER => pfkeyv2_register(&kp, smsg.sadb_msg_satype, &mut reply, &mut freeme),
        // Nothing to handle: the message goes to every socket.
        SADB_ACQUIRE | SADB_EXPIRE => Ok(()),
        SADB_X_PROMISC => pfkeyv2_promisc(&kp, &smsg, message),
        // SADB_X_SPDDUMP, which only the sysctl answers.
        _ => Err(Errno::EINVAL),
    };
    match handled {
        Ok(()) if reply.is_complete() => {}
        Ok(()) => return Err(Errno::EPERM),
        Err(e @ (Errno::EINVAL | Errno::ENOMEM | Errno::ENOBUFS)) => return Err(e),
        Err(e) => reply.error(e),
    }

    pfkeyv2_sendmessage(&reply, &Mode::<G>::Broadcast, kp.kcb_rdomain)
}

/// The three `sadb_supported` extensions of the answer to a `SADB_REGISTER`.
fn export_supported<S: ExtSink>(s: &mut S) -> Result<(), Errno> {
    let ssup = SadbSupported::default();
    put(s, SADB_EXT_SUPPORTED_AUTH, &ssup, &[bytes_of(&AALGS)])?;
    put(s, SADB_EXT_SUPPORTED_ENCRYPT, &ssup, &[bytes_of(&EALGS)])?;
    put(s, SADB_X_EXT_SUPPORTED_COMP, &ssup, &[bytes_of(&CALGS)])
}

/// `SADB_REGISTER`: the socket gets the messages for the registered ones from now on, those
/// about `satype` (its bit adds to the earlier ones'); answered with the algorithms.
fn pfkeyv2_register<'a, G: ProcGlue>(
    kp: &Pkpcb<G>,
    satype: u8,
    reply: &mut Reply<'a>,
    freeme: &'a mut Option<PfkeyBuf>,
) -> Result<(), Errno> {
    let mut locked = kp.keylock();
    if locked.set_flag(PFKEYV2_SOCKETFLAGS_REGISTERED, true) {
        PFKEYV2.lock().nregistered += 1;
    }
    drop(locked);

    let mut size = ExtSizer::new();
    export_supported(&mut size)?;
    let buffer = freeme.insert(PfkeyBuf::new(size.total(), M_NOWAIT)?);

    // Keep track what this socket has registered for.
    kp.keylock().register_for(satype);

    let mut out = ExtWriter::new(buffer)?;
    export_supported(&mut out)?;
    reply.take(&out.finish(&SadbMsg::default()));
    Ok(())
}

/// `SADB_X_PROMISC`: a header alone makes the socket promiscuous (`sadb_msg_satype` not 0) or
/// stops it. One with a message after it hands that message on to the other sockets of the
/// domain when its number is 0 or the sender's pid; the parser lets no such message through
/// (`sadb_exts_allowed_in` is empty for the type), so no process reaches that half
/// (`pfkeyv2.c:2015-2034`; docs/OPENBSD_BUGS.md row 617).
fn pfkeyv2_promisc<G: ProcGlue>(
    kp: &Pkpcb<G>,
    smsg: &SadbMsg,
    message: &[u8],
) -> Result<(), Errno> {
    if message.len() >= 2 * SADB_MSG {
        let packet = pfdatatopacket(message)?;
        let seq = smsg.sadb_msg_seq;
        if seq == 0 || seq == kp.kcb_pid.cast_unsigned() {
            sendup_all::<G>(&packet, kp.kcb_rdomain, |bkp| !core::ptr::eq(bkp, kp));
        }
        return Ok(());
    }
    if message.len() != SADB_MSG {
        return Err(Errno::EINVAL);
    }

    let on = smsg.sadb_msg_satype != 0;
    let mut locked = kp.keylock();
    if locked.set_flag(PFKEYV2_SOCKETFLAGS_PROMISC, on) {
        let mut c = PFKEYV2.lock();
        if on {
            c.npromisc += 1;
        } else {
            c.npromisc -= 1;
        }
    }
    Ok(())
}

/// `pfkeyv2_seq++` and `nregistered`, in the one hold of `pfkeyv2_mtx` that
/// `pfkeyv2_acquire` reads both in (`pfkeyv2.c:2163-2168`; `pfkeyv2_expire` wants the number
/// alone, `:2413`): the number of a message of the kernel's own, and how many sockets are
/// registered to get it.
pub(crate) fn pfkeyv2_next_seq() -> (u32, u32) {
    let mut c = PFKEYV2.lock();
    let seq = c.seq;
    c.seq = seq.wrapping_add(1);
    (seq, c.nregistered)
}

/// `pfkeyv2_sysctl(name, namelen, oldp, oldlenp, new, newlen)`: the dumps of `net.key`, each a
/// run of whole `PF_KEY` messages: `sadb_dump` the SAs, which only root may read (`EPERM`), with
/// their keys, and `spd_dump` the policies, which anybody may. `name[1]` is the SA type wanted of
/// the first (0: any) and `name[2]` the routing table (`ENOENT` for none), else the caller's
/// own. Without room given the answer is the room it takes; what does not fit is `ENOMEM`, and
/// `*oldlenp` says how much was written before it, as after any error of the walk.
pub(crate) fn pfkeyv2_sysctl<G: ProcGlue>(
    name: &[i32],
    req: &mut SysctlReq<'_>,
) -> Result<(), Errno> {
    if req.newp != 0 {
        return Err(Errno::EPERM);
    }
    let Some(&op) = name.first() else {
        return Err(Errno::EINVAL);
    };
    let mut w = SysctlWalk {
        w_where: req.oldp,
        w_len: if req.oldp != 0 { *req.oldlenp } else { 0 },
        w_satype: name.get(1).map_or(SADB_SATYPE_UNSPEC, |t| *t as u8),
    };
    let tableid = if let &[_, _, table] = name {
        let table = table.cast_unsigned();
        if !rtable_exists(table) {
            return Err(Errno::ENOENT);
        }
        table
    } else {
        currtable::<G>()
    };
    let rdomain = rtable_l2(tableid);

    let dumped = match op {
        NET_KEY_SADB_DUMP => {
            G::with_curproc(|p| p.map_or(Err(Errno::EPERM), suser))?;
            net_locked(|net| {
                tdb_walk(net, rdomain, |net, tdb| {
                    pfkeyv2_sysctl_walker(net, tdb, &mut w)
                })
            })
        }
        NET_KEY_SPD_DUMP => pfkeyv2_dump_policies::<G>(rdomain, &mut w),
        _ => return Err(Errno::EINVAL),
    };
    *req.oldlenp = if req.oldp != 0 {
        w.w_where - req.oldp
    } else {
        w.w_len
    };
    dumped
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
    fn sysctl(&self, name: &[i32], req: &mut SysctlReq<'_>) -> Result<(), Errno> {
        pfkeyv2_sysctl::<G>(name, req)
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
    /// The C has no `pru_sendoob`, and its wrapper refuses and frees the message (`sys/protosw.h`):
    /// here it is wiped, as [`pfkeyv2_send`]'s.
    fn sendoob(
        &self,
        _so: &Socket<G>,
        _w: &mut SoLocked<'_>,
        top: Option<MbufBox>,
        _addr: Option<&Mbuf>,
        _control: Option<MbufBox>,
    ) -> Result<(), Errno> {
        if let Some(m) = &top {
            m.m_flags().set(m.flags() | M_ZEROIZE);
        }
        Err(Errno::EOPNOTSUPP)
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

/// The sockets an earlier test left open (it panicked) off the list and out of the counters:
/// forgotten, never freed (`testing.md`'s reset rule: they are that test's memory).
#[cfg(test)]
pub(crate) fn pfkey_test_reset<G: ProcGlue>() {
    let t = tables::<G>();
    let mut g = t.pkp_lk.write();
    while t.pkp_list.remove_first(&mut g) {}
    drop(g);
    let mut c = PFKEYV2.lock();
    c.nregistered = 0;
    c.npromisc = 0;
}
/* </CODE> */

/* <TESTS> */
#[cfg(test)]
pub(crate) mod tests {
    //! The `PF_KEY` socket over the UNIX domain tests' glue and root thread: sockets opened
    //! with `socreate` in three routing tables of two routing domains, written with `sosend`
    //! and read with `soreceive`; every test ends with the pools, the message buffers and the
    //! two counters as it found them ([`Fix::done`]).

    use std::sync::{MutexGuard, PoisonError};
    use std::vec::Vec;
    use std::{assert, assert_eq, vec};

    use sysdefs::net::pfkeyv2::{
        SADB_EXT_ADDRESS_DST, SADB_EXT_ADDRESS_SRC, SADB_EXT_IDENTITY_DST, SADB_EXT_IDENTITY_SRC,
        SADB_EXT_KEY_AUTH, SADB_EXT_SA, SADB_SATYPE_AH, SADB_SATYPE_ESP, SADB_X_EXT_RDOMAIN,
        SADB_X_SPDDUMP, SadbAddress, SadbIdent, SadbKey, SadbSa, SadbXRdomain,
    };
    use sysdefs::net::socket::{MSG_DONTWAIT, MSG_OOB};

    use super::super::pfkeyv2_parsemessage::SADB_EXTS_REQUIRED_IN;
    use super::super::pfkeyv2_parsemessage::testmsg::{
        Builder, Rng, TABLE_PID, ident, key, sa_state, update, v4, valid_ext,
    };
    use super::*;
    use crate::net::if_::tests::as_user;
    use crate::net::mbuf::tests::shared_zero;
    use crate::net::mbuf::{
        M_COPYALL, MBUFPL, MCLBYTES, MINCLSIZE, MT_CONTROL, MT_SONAME, m_copym, m_get, mcl_nout,
    };
    use crate::net::pf::tag::pf_tag_test_setup;
    use crate::net::rtable::{rtable_add, rtable_init_doms, rtable_l2set, rtable_test_reset};
    use crate::net::sockbuf::{SS_CANTSENDMORE, SS_ISCONNECTED};
    use crate::net::socket::{SoInit, soalloc, soclose, socreate, sofree, soshutdown};
    use crate::net::unix::tests::{G, So, recvc, send};
    use crate::netinet::ip_ipsp::{TDB_POOL, testipsec};
    use crate::netinet::ip_spd::{IPSEC_ACQUIRE_POOL, IPSEC_POLICY_POOL};
    use crate::proc::Thread;
    use crate::testutil::{fail_pages, fail_pool, malloc_out};
    use crate::time::timeout;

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
        /// The SAs out, the policies and the acquires.
        tdbs: u64,
        flows: (u64, u64),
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
                tdbs: TDB_POOL.nout(),
                flows: (IPSEC_POLICY_POOL.nout(), IPSEC_ACQUIRE_POOL.nout()),
                counts,
            }
        }
    }

    /// The fixture: root's thread, the routing tables 0, 1 and 3 (1 and 3 of domain 1; there
    /// is no table 2), no SA and no policy, and what was out at the start. Its locks are taken
    /// in every test's order: the timeouts', which an SA's lifetimes arm, the memory's, then
    /// IPsec's; [`Fix::tagged`] takes the pf tags' turn after the timeouts'.
    pub(crate) struct Fix {
        _tags: Option<MutexGuard<'static, ()>>,
        _ipsec: testipsec::Turn,
        _locks: [MutexGuard<'static, ()>; 2],
        pub(crate) p: &'static Thread<G>,
        held: Held,
    }

    impl Fix {
        pub(crate) fn new() -> Fix {
            Self::with(|| None)
        }

        /// [`Fix::new`] for a test that names a pf tag.
        pub(crate) fn tagged() -> Fix {
            Self::with(|| Some(pf_tag_test_setup()))
        }

        fn with(tags: impl FnOnce() -> Option<MutexGuard<'static, ()>>) -> Fix {
            // Before the others: it takes the clock's lock, which ND's fixture holds as it
            // waits for the memory's.
            testipsec::clock();
            let wheel = timeout::tests::LOCK
                .lock()
                .unwrap_or_else(PoisonError::into_inner);
            timeout::startup(100, 10_000, 10_000_000);
            let tags = tags();
            let (memory, p) = crate::net::unix::tests::setup();
            let ipsec = testipsec::setup_held(&memory);
            rtable_test_reset();
            crate::net::route::route_init();
            rtable_init_doms(&crate::net::route::tests::ROUTE_DOMS);
            hal::sync::klock::kernel_lock();
            for (table, domain) in [(1, 1), (3, 1)] {
                assert_eq!(rtable_add(table), Ok(()));
                rtable_l2set(table, domain, 0);
            }
            hal::sync::klock::kernel_unlock();
            pfkey_test_reset::<G>();
            Fix {
                _tags: tags,
                _ipsec: ipsec,
                _locks: [memory, wheel],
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

        /// No mbuf and no message buffer is left, the sockets still open.
        pub(crate) fn no_buffers(&self) {
            let now = Held::now();
            assert_eq!((now.mbufs, now.pfkey), (self.held.mbufs, self.held.pfkey));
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

    /// `so`, which [`bare`] made, freed as `socreate` frees a socket whose attach failed: its
    /// last handle alone does not free a socket.
    fn free_bare(so: So) {
        so.st_set(SS_NOFDREF);
        let kept = sofree(&so, solock(&so), false);
        assert!(kept.is_none());
    }

    /// A packet longer than any message, in clusters alone (`m_devget` puts less than
    /// `MINCLSIZE` in an mbuf without one), each shared with the second chain, which tells
    /// whether the first was wiped when it was freed ([`wiped`]).
    fn shared() -> (MbufBox, MbufBox) {
        const LEN: usize = 2 * MCLBYTES + MINCLSIZE;
        const { assert!(LEN > PFKEY_MSG_MAXSZ.cast_unsigned() as usize) };
        let mut m = m_devget(&vec![0x5a; LEN], 0).expect("a packet");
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
    /// and waited in the buffer with the mark that has it wiped as it is read, on the first
    /// mbuf after that address (the socket buffer hands it to the next ones).
    pub(crate) fn drain(f: &Fix, so: &So) -> Vec<Vec<u8>> {
        let rg = so.so_rcv.lock();
        let mut after_name = false;
        for m in rg.data().mbufs() {
            assert!(
                !after_name || m.flags() & M_ZEROIZE != 0,
                "a queued message that is not wiped"
            );
            after_name = i32::from(m.m_type().get()) == MT_SONAME;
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
            free_bare(so);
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
        free_bare(so);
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
        assert_eq!(send(f.p, &so, &[0u8; 16], MSG_OOB), Err(Errno::EOPNOTSUPP));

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
        // (out of band, an address, control data, the answer)
        for (oob, nam, control, want) in [
            (false, None, Some(control), Errno::EOPNOTSUPP),
            (false, Some(&*nam), None, Errno::EISCONN),
            (false, None, None, Errno::EMSGSIZE),
            (true, None, None, Errno::EOPNOTSUPP),
        ] {
            let (m, copy) = shared();
            let mbufs = wiped(&copy).len();
            assert!(mbufs > 1, "one mbuf does not show that the mark is carried");
            assert_eq!(wiped(&copy), vec![false; mbufs]);
            let r = locked(&so, |w| {
                if oob {
                    so.usrreqs().sendoob(&so, w, Some(m), nam, control)
                } else {
                    so.usrreqs().send(&so, w, Some(m), nam, control)
                }
            });
            assert_eq!(r, Err(want));
            assert_eq!(wiped(&copy), vec![true; mbufs], "{want:?}, {oob}");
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

    #[test]
    fn an_answer_has_the_extensions_its_type_wants() {
        let sa = [1u16, 5, 6];
        // (type, extensions, whether the answer may go out)
        for (ty, exts, ok) in [
            (SADB_REGISTER, &[14u16, 15, 30][..], true),
            (SADB_REGISTER, &[14, 15], false),
            (SADB_REGISTER, &[14, 15, 30, 1], false),
            (SADB_ACQUIRE, &[], true),
            (SADB_EXPIRE, &sa, true),
            (SADB_EXPIRE, &sa[..2], false),
            (SADB_X_PROMISC, &[], true),
            (SADB_X_PROMISC, &[1], false),
            // An ADD's answer with the key it came with, or without its destination.
            (SADB_ADD, &sa, true),
            (SADB_ADD, &[1, 5, 6, 8], false),
            (SADB_ADD, &[1, 5], false),
            // Past SADB_MAX.
            (17, &[], false),
        ] {
            let mut r = Reply {
                msg: SadbMsg {
                    sadb_msg_type: ty,
                    ..SadbMsg::default()
                },
                ext: [None; SADB_EXT_MAX + 1],
            };
            for &t in exts {
                r.ext[usize::from(t)] = Some(&[]);
            }
            assert_eq!(r.is_complete(), ok, "type {ty}, {exts:?}");
        }
    }

    /// What `write(2)` of a message comes to.
    #[derive(Debug)]
    enum Want {
        /// This answer to every socket of the sender's domain.
        Answer(Vec<u8>),
        /// `EINVAL`: no answer, though the promiscuous sockets have seen the message.
        Seen,
        /// `EINVAL`: no socket gets anything.
        Refused,
    }

    #[test]
    fn a_message_is_answered_as_the_c_s() {
        use Want::{Answer, Refused, Seen};
        let f = Fix::new();
        let pid = f.p.process().ps_pid;
        // The sender, another socket, a promiscuous one, and one of the other domain.
        let socks = [0, 0, 0, 1].map(|table| f.open(table));
        mark(&socks[2], PFKEYV2_SOCKETFLAGS_PROMISC, 0);
        mark(&socks[3], PFKEYV2_SOCKETFLAGS_PROMISC, 0);

        let new = |ty: u8| Builder::new(ty, SADB_SATYPE_ESP, pid);
        let answer = |ty: u8, errno: u8, len: usize| {
            header(ty, errno, SADB_SATYPE_ESP, len, 7, pid.cast_unsigned())
        };
        let a = SadbAddress::default();
        let src = |b: Builder| b.ext(SADB_EXT_ADDRESS_SRC, &a, &v4());
        let dst = |b: Builder| b.ext(SADB_EXT_ADDRESS_DST, &a, &v4());
        let sa = |b: Builder| b.ext(SADB_EXT_SA, &sa_state(1), &[]);
        let domains = |d1: u16, d2: u16| {
            let x = SadbXRdomain {
                sadb_x_rdomain_dom1: d1,
                sadb_x_rdomain_dom2: d2,
                ..SadbXRdomain::default()
            };
            sa(dst(new(SADB_DELETE)))
                .ext(SADB_X_EXT_RDOMAIN, &x, &[])
                .build()
        };

        let expire = dst(src(sa(new(SADB_EXPIRE)))).build();
        let mut rows = vec![
            // Echoed: a bare message, one in order, one whose extensions come back in order.
            (new(SADB_ACQUIRE).build(), Answer(answer(6, 0, 16))),
            (expire.clone(), Answer(expire.clone())),
            (sa(src(dst(new(SADB_EXPIRE)))).build(), Answer(expire)),
            // The routing domains a message names: both have to exist, 0, 1 and 3 do (and no
            // SA is there to delete).
            (domains(1, 0), Answer(answer(4, 3, 16))),
            (domains(0, 3), Answer(answer(4, 3, 16))),
            (domains(2, 0), Seen),
            (domains(0, 2), Seen),
            (domains(2, 2), Seen),
            // Nobody handles it.
            (new(SADB_X_SPDDUMP).build(), Seen),
            // What the parser refuses: no header, half of one, a length that is not the
            // message's, another's pid, an error, no type, an unknown one, an extension
            // missing, one not allowed.
            (vec![], Refused),
            (new(SADB_ACQUIRE).build()[..8].to_vec(), Refused),
            (new(SADB_ACQUIRE).build_len(3), Refused),
            (new(SADB_ACQUIRE).build_len(1), Refused),
            (Builder::new(SADB_ACQUIRE, 2, pid + 1).build(), Refused),
            (
                new(SADB_ACQUIRE).msg(|m| m.sadb_msg_errno = 1).build(),
                Refused,
            ),
            (new(0).build(), Refused),
            (new(17).build(), Refused),
            (dst(src(new(SADB_EXPIRE))).build(), Refused),
            (sa(new(SADB_REGISTER)).build(), Refused),
        ];
        // Each with the extensions it must have: an SA or an acquire that is not there
        // (`pfkeyv2_sa.rs` and `pfkeyv2_spd.rs` test the rest).
        let mut rng = Rng(0x6d);
        for (ty, errno) in [(SADB_UPDATE, 3), (SADB_GET, 3), (SADB_X_ASKPOLICY, 3)] {
            let mut b = new(ty);
            for t in 1..=SADB_EXT_MAX as u16 {
                if SADB_EXTS_REQUIRED_IN[usize::from(ty)] & 1 << t != 0 {
                    b = valid_ext(&mut rng, b, t, ty, SADB_SATYPE_ESP);
                }
            }
            rows.push((b.build(), Answer(answer(ty, errno, 16))));
        }

        for (msg, want) in rows {
            let r = send(f.p, &socks[0], &msg, 0);
            let relayed = wrap(&msg, pid.cast_unsigned());
            let (ok, plain, promisc) = match &want {
                Answer(a) => (true, vec![a.clone()], vec![relayed, a.clone()]),
                Seen => (false, vec![], vec![relayed]),
                Refused => (false, vec![], vec![]),
            };
            let ret = if ok {
                Ok(msg.len())
            } else {
                Err(Errno::EINVAL)
            };
            assert_eq!(r, ret, "{msg:?}");
            assert_eq!(drain(&f, &socks[0]), plain, "the sender: {msg:?}");
            assert_eq!(drain(&f, &socks[1]), plain, "the other: {msg:?}");
            assert_eq!(drain(&f, &socks[2]), promisc, "the promiscuous: {msg:?}");
            assert!(drain(&f, &socks[3]).is_empty(), "the other domain: {msg:?}");
            f.no_buffers();
        }
        f.done(Vec::from(socks));
    }

    /// The extensions of the answer to `SADB_REGISTER`, by the numbers of `pfkeyv2.c:95-122`.
    fn supported() -> Vec<u8> {
        let list = |t: u16, algs: &[(u8, u8, u16, u16)]| {
            let mut v = Vec::from(units(8 + 8 * algs.len()).to_ne_bytes());
            v.extend(t.to_ne_bytes());
            v.extend([0; 4]);
            for &(id, iv, min, max) in algs {
                v.extend([id, iv]);
                v.extend(min.to_ne_bytes());
                v.extend(max.to_ne_bytes());
                v.extend([0; 2]);
            }
            v
        };
        let auth = [
            (3, 0, 160, 160),
            (2, 0, 128, 128),
            (8, 0, 160, 160),
            (5, 0, 256, 256),
            (6, 0, 384, 384),
            (7, 0, 512, 512),
        ];
        let encrypt = [
            (11, 0, 0, 0),
            (3, 64, 192, 192),
            (7, 64, 40, 448),
            (6, 64, 40, 128),
            (12, 128, 128, 256),
            (13, 128, 160, 288),
            (20, 64, 160, 288),
            (21, 64, 160, 288),
            (22, 64, 288, 288),
        ];
        [
            list(14, &auth),
            list(15, &encrypt),
            list(30, &[(2, 0, 0, 0)]),
        ]
        .concat()
    }

    #[test]
    fn a_registered_socket_counts_once_and_keeps_its_sa_types() {
        let f = Fix::new();
        let pid = f.p.process().ps_pid;
        let socks = [0, 0, 1].map(|table| f.open(table));
        let kps = socks.each_ref().map(|so| sotokeycb(so).expect("a pcb"));
        let (nreg, body) = (f.held.counts.0, supported());
        // (SA type, `kcb_reg` after it): the bits add up, and past 31 the shift is the
        // machine's, modulo 32 (OPENBSD_BUGS row 618).
        for (satype, reg) in [
            (SADB_SATYPE_ESP, 0b100),
            (SADB_SATYPE_AH, 0b110),
            (SADB_SATYPE_ESP, 0b110),
            (0, 0b111),
            (32 + 3, 0b1111),
        ] {
            let msg = Builder::new(SADB_REGISTER, satype, pid).build();
            assert_eq!(send(f.p, &socks[0], &msg, 0), Ok(16));
            let len = 16 + body.len();
            let mut want = header(7, 0, satype, len, 7, pid.cast_unsigned());
            want.extend(&body);
            assert_eq!(drain(&f, &socks[0]), vec![want.clone()]);
            assert_eq!(drain(&f, &socks[1]), vec![want]);
            assert!(drain(&f, &socks[2]).is_empty());
            assert_eq!(kps[0].kcb_reg.load(Ordering::Relaxed), reg, "{satype}");
            assert!(kps[0].has_flags(PFKEYV2_SOCKETFLAGS_REGISTERED));
            assert_eq!(kps[1].kcb_reg.load(Ordering::Relaxed), 0);
            assert_eq!(PFKEYV2.lock().nregistered, nreg + 1);
            f.no_buffers();
        }
        // The kernel's own messages are numbered one after another.
        let (seq, n) = pfkeyv2_next_seq();
        assert_eq!(n, nreg + 1);
        assert_eq!(pfkeyv2_next_seq(), (seq + 1, n));
        assert_ne!(seq, 0, "the first is 1");
        drop(kps);
        f.done(Vec::from(socks));
    }

    #[test]
    fn a_promiscuous_socket_counts_once_and_sees_every_message() {
        let f = Fix::new();
        let pid = f.p.process().ps_pid;
        let upid = pid.cast_unsigned();
        let socks = [0, 0, 1].map(|table| f.open(table));
        let held = f.held.counts.1;
        // (SA type, promiscuous after it, whether the sender sees its own message): the
        // listeners are counted before the message changes them.
        for (satype, on, seen) in [
            (0, false, false),
            (1, true, false),
            (255, true, true),
            (0, false, true),
            (0, false, false),
        ] {
            let msg = Builder::new(SADB_X_PROMISC, satype, pid).build();
            assert_eq!(send(f.p, &socks[0], &msg, 0), Ok(16));
            let mut want = vec![msg.clone()];
            if seen {
                want.insert(0, wrap(&msg, upid));
            }
            assert_eq!(drain(&f, &socks[0]), want);
            assert_eq!(drain(&f, &socks[1]), vec![msg]);
            assert!(drain(&f, &socks[2]).is_empty());
            let kp = sotokeycb(&socks[0]).expect("a control block");
            assert_eq!(kp.has_flags(PFKEYV2_SOCKETFLAGS_PROMISC), on);
            assert_eq!(PFKEYV2.lock().npromisc, held + u32::from(on));
            f.no_buffers();
        }

        // A message inside: refused before it gets anywhere (OPENBSD_BUGS row 617).
        let inner = Builder::new(SADB_ACQUIRE, SADB_SATYPE_ESP, pid).build();
        let msg = Builder::new(SADB_X_PROMISC, 0, pid).raw(&inner).build();
        assert_eq!(send(f.p, &socks[0], &msg, 0), Err(Errno::EINVAL));
        assert!(socks.iter().all(|so| drain(&f, so).is_empty()));

        // The relay behind the parser: number 0 or the sender's pid, to the others of the
        // domain; and the lengths it tells apart.
        let kp = sotokeycb(&socks[0]).expect("a control block");
        for (seq, relayed) in [(0, true), (upid, true), (upid + 1, false)] {
            let smsg = SadbMsg {
                sadb_msg_seq: seq,
                ..SadbMsg::default()
            };
            assert_eq!(pfkeyv2_promisc(&kp, &smsg, &msg), Ok(()));
            assert!(drain(&f, &socks[0]).is_empty());
            let want = if relayed { vec![msg.clone()] } else { vec![] };
            assert_eq!(drain(&f, &socks[1]), want, "{seq}");
            assert!(drain(&f, &socks[2]).is_empty());
        }
        for len in [0, 8, 15, 17, 24, 31] {
            let r = pfkeyv2_promisc(&kp, &SadbMsg::default(), &msg[..len]);
            assert_eq!(r, Err(Errno::EINVAL), "{len}");
        }
        drop(kp);
        f.done(Vec::from(socks));
    }

    #[test]
    fn a_message_without_memory_or_socket_is_not_answered() {
        let f = Fix::new();
        let pid = f.p.process().ps_pid;
        let socks = [0, 0].map(|table| f.open(table));
        // The write, its `n`th allocation of a buffer refused.
        let without = |n: u32, ty: u8| {
            let m = m_devget(&Builder::new(ty, SADB_SATYPE_ESP, pid).build(), 0);
            fail_pages(n, 1);
            let so = &socks[0];
            let r = locked(so, |w| so.usrreqs().send(so, w, m, None, None));
            fail_pages(0, 0);
            assert!(socks.iter().all(|so| drain(&f, so).is_empty()));
            f.no_buffers();
            r
        };
        let state = || {
            let kp = sotokeycb(&socks[0]).expect("a control block");
            let flags = kp.kcb_flags.load(Ordering::Relaxed);
            (flags, kp.kcb_reg.load(Ordering::Relaxed))
        };
        // The message's own buffer, the answer's lists, the message sent.
        assert_eq!(without(0, SADB_REGISTER), Err(Errno::ENOMEM));
        assert_eq!(state(), (0, 0));
        assert_eq!(without(1, SADB_REGISTER), Err(Errno::ENOMEM));
        assert_eq!(state(), (PFKEYV2_SOCKETFLAGS_REGISTERED, 0));
        assert_eq!(without(2, SADB_REGISTER), Err(Errno::ENOMEM));
        assert_eq!(state(), (PFKEYV2_SOCKETFLAGS_REGISTERED, 0b100));
        // The promiscuous sockets' copy: the message is not handled.
        mark(&socks[1], PFKEYV2_SOCKETFLAGS_PROMISC, 0);
        assert_eq!(without(1, SADB_X_PROMISC), Err(Errno::ENOMEM));
        assert_eq!(state(), (PFKEYV2_SOCKETFLAGS_REGISTERED, 0b100));

        let so = bare(SS_PRIV);
        let msg = Builder::new(SADB_ACQUIRE, 0, pid).build();
        assert_eq!(pfkeyv2_dosend(&so, &msg), Err(Errno::EINVAL));
        free_bare(so);
        f.done(Vec::from(socks));
    }

    #[test]
    fn a_test_that_panics_leaves_no_socket_to_the_next() {
        // What the unwinding of a test drops: its handles and its fixture, no socket closed.
        let f = Fix::new();
        let left = [0, 1].map(|table| f.open(table));
        let both = PFKEYV2_SOCKETFLAGS_REGISTERED | PFKEYV2_SOCKETFLAGS_PROMISC;
        mark(&left[0], both, 1);
        drop((left, f));

        let f = Fix::new();
        let t = tables::<G>();
        assert!(t.pkp_list.is_empty(&t.pkp_lk.read()));
        assert_eq!(f.held.counts, (0, 0));
        let so = f.open(0);
        let msg = Builder::new(SADB_REGISTER, 0, f.p.process().ps_pid).build();
        assert_eq!(send(f.p, &so, &msg, 0), Ok(16));
        assert_eq!(drain(&f, &so).len(), 1);
        assert_eq!(PFKEYV2.lock().nregistered, 1);
        f.done(vec![so]);
    }
}
/* </TESTS> */
