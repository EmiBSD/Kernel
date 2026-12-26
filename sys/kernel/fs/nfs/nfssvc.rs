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
 * Copyright (c) 1989, 1993
 *	The Regents of the University of California.  All rights reserved.
 *
 * This code is derived from software contributed to Berkeley by
 * Rick Macklem at The University of Guelph.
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
 *	@(#)nfs_syscalls.c	8.5 (Berkeley) 3/30/95
 */

/*
 * Copyright (c) 1989, 1993, 1995
 *	The Regents of the University of California.  All rights reserved.
 *
 * This code is derived from software contributed to Berkeley by
 * Rick Macklem at The University of Guelph.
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
 *	@(#)nfs.h	8.4 (Berkeley) 5/1/95
 */
/* </LICENSES> */

/* <CODE> */
//! The NFS server's daemons and sockets (N6.7b2): `nfs.h`'s server structures (the socket a
//! server receives on, `struct nfssvc_sock`; an nfsd, `struct nfsd`; a request,
//! `struct nfsrv_descript`) and their flags, and `nfs_syscalls.c`'s server half: the
//! `nfssvc(2)` system call, the sockets it adds, the nfsds' loop and the tables they share.
//! Built beside `bsd`'s server (N6.7b2) and the server since N6.7b4 (D-9): the entry of
//! system call 155 (`kernel::api::fs::nfssvc`) calls [`sys_nfssvc`], `nfs_init` makes the tables, and `bsd`'s `sys/nfs/` is gone.
//!
//! Upstream: sys/nfs/nfs_syscalls.c @ 3ce1f3f79392
//! Upstream: sys/nfs/nfs.h @ 3ce1f3f79392
//! LZ: sys/nfs/nfs_syscalls.rs@e8249449d905
//! LZ: sys/nfs/nfs.rs@e8249449d905
//!
//! `option NFSSERVER` only: the module is behind the kernel's `nfsserver` feature (D-16).
//!
//! ## Deviations
//! - `nfsd_procp` is the nfsd's thread id; the nfsd's own frame holds its `&Thread` and hands
//!   it to each procedure. `nfsd_nd`, a record of the descriptor the nfsd serves that nothing
//!   reads, is gone: the frame owns the descriptor.
//! - `ns_nam`, the client's address of a connected socket, is kept as its bytes and lent to
//!   a request as a name mbuf (the socket's own, made once; a copy when another nfsd holds
//!   it): the C points every request of the socket at one mbuf, which `nfsrv_zapsock` frees
//!   under a request still using it. The address of a datagram socket is never read (every
//!   datagram's record carries its sender), so `NFSSVC_ADDSOCK` keeps none for one.
//! - `nfsrv3_procs[]` is `nfs_serv`'s (N6.7b3), handed to `sys_nfssvc` and the nfsds' loop
//!   (`procs`) by `sysent[155]`'s row (N6.7b4): the C's global table is a value the call is
//!   given.
//! - `sys_nfssvc` answers `ENOMEM` when no `struct nfsd` is to be had, and `nfssvc_addsock`
//!   `ENOMEM` or `ENOBUFS` when no record or option mbuf is (LZ's; the C's `M_WAIT` cannot
//!   fail).
//! - A procedure's reply that comes with an error is freed; the C leaks it.
//! - `nfsrv_slpderef` never frees the datagram socket's record (LZ's): the C frees it and
//!   leaves `nfs_udpsock` pointing at the freed record for the next `NFSSVC_ADDSOCK`.
//! - `nfsrv_init` leaves `nfsd_head` as it is (the C's `TAILQ_INIT`): no nfsd is on it when
//!   the last one out calls it, and a list of pinned nfsds is not dropped from under them.
//! - `nfsrv_zapsock` also frees the fragments of a record being assembled (`ns_frag`), which
//!   the C leaks.
//! - `nfsrv_init` makes the new datagram socket's record before it clears `SLP_INIT` and wakes
//!   the system calls waiting on "nfsd init": the C makes it after (`nfs_syscalls.c:571`,
//!   then `:577`), while its `malloc(M_WAITOK)` may sleep, so a woken `NFSSVC_ADDSOCK` of a
//!   datagram socket reads `nfs_udpsock`, the record `nfsrv_init(1)` has just freed.
//! - An nfsd takes the socket's next record until one is a request (`next_request`): the C ends
//!   its pass at the first record `nfs_getreq` refuses (`nfs_syscalls.c:371`), and each pass
//!   moves all that the socket holds into `ns_rec`, so the records behind a refused one stay
//!   queued, more at each pass, with nothing that bounds them.
//! - The stream sockets are at most a quarter of `maxfiles` ([`max_streams`]; the C has no
//!   limit). Each holds a file for as long as its client keeps the connection, before any
//!   check of who asks, and nfsd(8)'s master ends when its accept(2) finds no file left, as
//!   any open(2) of the machine fails then. At the limit the idlest one is dropped for the
//!   newest ([`drop_idlest`]): a connection that has asked for nothing but a ping first, the
//!   oldest of them, then the one whose last request is the oldest. Its client sees the
//!   connection closed, connects again and sends again what has no answer, as after a
//!   restart of the server; what the server had done for a reply that was lost it does again,
//!   since the duplicate request cache answers no connection (the C's, `nfs_srvcache.c:140`):
//!   a `REMOVE` may then say `ENOENT`, a `CREATE` `EEXIST`.
//! - A connection the server drops itself with replies its client has not taken ends with a
//!   reset ([`nfsrv_dropsock`]), and with a line in the log, one in ten seconds at most: an
//!   orderly close keeps them for as long as the client answers TCP's probes.
//! - While the mbufs are short (`sbchecklowmem`) the connections that hold some and have made no
//!   progress for [`STALLED`] seconds are dropped, the idlest first ([`stalled`]: the beginning
//!   of a record its client does not finish, or replies it does not take): both are bounded for
//!   each connection (`NFS_MAXPACKET`), not for all of them. A timeout looks once a second while
//!   there is a connection ([`nfsrv_timo`]). It ends them on the `softclock` thread, each under
//!   its socket's lock and the net lock, so the machine's other timeouts that need a process
//!   and the kernel lock wait for as many as one run ends: [`RELIEF_MAX`] at most.
//! - No nfsd waits for a client (docs/OPENBSD_BUGS.md, row 1039): in the C a reply that finds
//!   no room in a stream's send buffer keeps its nfsd in `sosend`, and those with the next
//!   replies of that connection in `nfs_sndlock`, for as long as the client reads nothing.
//!   Here such a reply waits in a queue of the connection ([`NsRep`]) and its nfsd goes on.
//!   The socket's upcall tells when the first one fits (`SB_UPCALL`), and an nfsd then sends
//!   what fits, in order. While a reply waits, no request of the connection is taken and its
//!   socket is not read, so a queue holds one reply for each nfsd at most, and a client that
//!   reads slowly is served to the end. The queues of all the connections hold [`QUEUED_MAX`]
//!   bytes together; past them the connection whose first reply has waited longest is dropped.
//! - A reply longer than the send buffer, which TCP makes smaller while the mbufs are short
//!   (`tcp_update_sndspace`), waits for the buffer to be empty and makes it as large as
//!   `nfssvc_addsock` did; the C's `sosend` refuses it (`EMSGSIZE`) and the reply is lost
//!   without a word (docs/OPENBSD_BUGS.md, row 1045). One refused because TCP made
//!   the buffer smaller meanwhile is the first of the queue again; one refused twice with room
//!   seen ends the connection, so that its client asks again.
//! - The nfsd that a signal ends gives the socket it had been handed meanwhile to another
//!   ([`nfsd_leave`]); the C frees the nfsd with it, and the socket waits for the next upcall.
//!
//! ## Redesign
//! - LZ's `nfssvc_sock` and `nfsd` were `malloc(9)` blocks cast to `&'static` (two `unsafe`
//!   each to make and free), linked on `TailqHead`s in `Sync` wrappers (three `unsafe impl`,
//!   four raw links), with `Cell` members, parked mbufs and a raw `*const Proc`. Here a
//!   socket is an [`MArc`] of `M_NFSSVC` pinned on `nfssvc_sockhead`, a `hal::ds::pinlist` list
//!   bound to the kernel lock (the C's lock for all of the server, D-11): the list's
//!   membership holds one handle (`ns_self`, set at the insert, taken at the unlink), an nfsd
//!   holds one while it serves the socket, and `ns_sref` stays the C's count that decides the
//!   unlink. An nfsd is an [`hal::mem::malloc::MBox`] of `M_NFSD` its system call's frame owns, pinned on
//!   `nfsd_head`, its address the channel it sleeps on. The words the C changes under the
//!   kernel lock are relaxed atomics (`ns_flag`, `ns_sref`, `nfsd_flag`; `ns_solock` is
//!   `nfs_sndlock`'s flag word, its address the channel); the handles a list or a waker
//!   reaches are kernel-lock cells. The mbufs a socket queues (`ns_raw`, `ns_frag`, `ns_rec`,
//!   `ns_cc`, `ns_reclen`) are one [`NsRcv`] in a [`LoanSlot`]: an mbuf is `Send` and not
//!   `Sync`, and the C changes them only under the kernel lock, in stretches without a sleep,
//!   so a stretch is one claim of the slot (two atomics, no spl), and the one stretch that
//!   sleeps (a record split by `m_copym(M_WAIT)`) works on the state taken out of the slot.
//! - LZ's `nfsrv_descript` was a pool item cast to `&mut`, its request a parked chain and its
//!   cursor a raw pointer into it (`nd_md`, `nd_dpos`). Here [`NfsrvDescript`] is a
//!   [`hal::mem::pool::PoolBox`] of "ndscpl" the nfsd owns for one request: `nd_mrep` owns the chain, the
//!   cursor is the bytes consumed of it (`nd_off`, read again with `XdrReader::at`, as the
//!   client's `Reply`), and the address mbufs are owned (`nd_nam2`, the datagram's) or lent
//!   (`nd_nam`, the connection's).
//! - `nfsrv3_procs[]` is an array of one function type, [`NfsrvProc`], indexed by
//!   `nd_procnum`: no operations table.
//! - The socket's `so_upcallarg` (LZ: the record's address exposed into a word, cast back by
//!   the upcall) is one more handle of the record, erased (`MArc::erase`; N6.7b4, D-10):
//!   `nfssvc_addsock` gives it to the socket, `nfsrv_zapsock` takes it back with the C's
//!   `so_upcall = NULL`, so a socket never names a freed record and the record never keeps
//!   its socket alive through a cycle once zapped.

use core::ffi::c_void;
use core::mem::size_of;
use core::ptr;
use core::sync::atomic::{AtomicI32, AtomicI64, AtomicU32, AtomicUsize, Ordering};

use hal::cpu::intr::IPL_NONE;
use hal::ds::pin::pin_static;
use hal::ds::pinlist::{PinEntry, PinList};
use hal::mem::malloc::{M_WAITOK, MArc, MBox};
use hal::mem::pool::{BoxPool, PR_WAITOK, PoolBox};
use hal::sync::klock;
use hal::sync::mutex::Mutexed;
use hal::sync::rwlock::Guarded;
use hal::sync::sleep::{INFSLP, PCATCH, tsleep_nsec, wakeup};
use hal::sync::slot::LoanSlot;
use hal::user::UserPtr;
use sysdefs::base::errno::Errno;
use sysdefs::base::syslog::LOG_NOTICE;
use sysdefs::base::types::Pid;
use sysdefs::net::mbuf::{M_WAIT, MT_SONAME, MT_SOOPTS};
use sysdefs::net::socket::{
    AF_INET, MSG_DONTWAIT, SHUT_RDWR, SO_KEEPALIVE, SO_LINGER, SOCK_DGRAM, SOCK_STREAM, SOL_SOCKET,
};
use sysdefs::netinet::in_::{IPPORT_RESERVED, IPPROTO_TCP, IPPROTO_UDP, InAddr};
use sysdefs::netinet::tcp::TCP_NODELAY;
use sysdefs::time::_time::Timespec;

use super::nfs::{NFSSVC_ADDSOCK, NFSSVC_NFSD, NfsdArgs, NfsdSrvargs};
use super::nfs_socket::{nfs_send, nfs_sndlock, nfs_sndunlock};
use super::nfs_srvcache::{
    RC_DOIT, RC_DROPIT, RC_REPLY, nfsrv_cleancache, nfsrv_getcache, nfsrv_updatecache,
};
use super::nfs_srvsocket::{MbufStream, nfsrv_dorec, nfsrv_rcv, nfsrv_wakenfsd};
use super::nfs_subs::NFSSTATS;
use super::nfsm_subs::XdrReader;
use super::nfsmount::NfsNam;
use super::nfsproto::{
    NFS_MAXDATA, NFS_MAXDGRAMDATA, NFS_MAXPACKET, NFS_NPROCS, NFS_V2MAXDATA, NFSX_UNSIGNED,
};
use crate::assert::kpanic;
use crate::file::descrip::closef;
use crate::file::{File, FileGlue, FileRef, FileSlot};
use crate::fs::subr::vfs;
use crate::net::mbuf::{Mbuf, MbufBox, MbufList, m_get, m_prepend};
use crate::net::proto::PR_CONNREQUIRED;
use crate::net::sockbuf::{PSOCK, SB_NOINTR, SB_UPCALL, SS_CANTSENDMORE, mbcnt, sbchecklowmem};
use crate::net::socket::{
    Socket, SocketRef, solock_shared, soreserve, sosend_packet, sosetopt, soshutdown,
};
use crate::net::syscalls::{getsock, sockargs};
use crate::netinet::if_ether::InAddrFmt;
use crate::netinet::in_::in_nam2sin;
use crate::proc::cred::UcredCell;
use crate::proc::fork::ratecheck;
use crate::proc::{ProcGlue, Thread, suser};
use crate::time::tc::getuptime;
use crate::time::timeout::{KCLOCK_NONE, TIMEOUT_PROC, Timeout};

/// `M_NFSD`: NFS server daemon structures (`<sys/malloc.h>`'s 52, "NFS daemon").
pub use sysdefs::base::malloc::M_NFSD;
/// `M_NFSSVC`: NFS server structures (`<sys/malloc.h>`'s 50, "NFS srvsock").
pub use sysdefs::base::malloc::M_NFSSVC;

/// `SLP_VALID`: connection is usable; bits for `ns_flag`.
pub const SLP_VALID: i32 = 0x01;
/// `SLP_DOREC`: receive operation required.
pub const SLP_DOREC: i32 = 0x02;
/// `SLP_NEEDQ`: connection has data to queue from socket.
pub const SLP_NEEDQ: i32 = 0x04;
/// `SLP_DISCONN`: connection is closed.
pub const SLP_DISCONN: i32 = 0x08;
/// `SLP_GETSTREAM`: extracting RPC from TCP connection.
pub const SLP_GETSTREAM: i32 = 0x10;
/// `SLP_LASTFRAG`: last fragment received on TCP connection.
pub const SLP_LASTFRAG: i32 = 0x20;
/// `SLP_ALLFLAGS`: convenience.
pub const SLP_ALLFLAGS: i32 = 0xff;

/// `SLP_INIT`: NFS data undergoing initialization; a bit of `nfssvc_sockhead_flag`.
pub const SLP_INIT: i32 = 0x01;
/// `SLP_WANTINIT`: thread waiting on NFS initialization.
pub const SLP_WANTINIT: i32 = 0x02;

/// `NFSD_WAITING`: bits for `nfsd_flag`.
pub const NFSD_WAITING: i32 = 0x01;
/// `NFSD_REQINPROG`.
pub const NFSD_REQINPROG: i32 = 0x02;

/// `ND_NFSV3`: bits for `nd_flag`.
pub const ND_NFSV3: i32 = 0x08;

/// `NFSD_CHECKSLP`: a bit of `nfsd_head_flag`.
pub const NFSD_CHECKSLP: i32 = 0x01;

/// `SLP_ROOM` (native): an nfsd has been told that the first reply that waits fits.
pub const SLP_ROOM: i32 = 0x40;

/// What the replies that wait on all the connections may hold of the mbufs together, in
/// bytes: sixteen megabytes, an eighth of what arm64 gives the mbufs by default (65,536
/// clusters), is some 220 of the largest replies, so 55 connections with one for each of
/// four nfsds, while a client that reads leaves none for longer than its network takes.
const QUEUED_MAX: usize = if cfg!(test) { 64 * 1024 } else { 16 << 20 };

/// The seconds after which a connection that has made no progress is one the server may drop
/// while the mbufs are short: three segments lost in a row cost TCP seven (1, 2 and 4), and a
/// client that takes a full send buffer in that time needs no more than 52 kbit/s.
const STALLED: i64 = 10;

/// The connections one run of [`nfsrv_timo`] drops at most: a full one holds 128 KB in its
/// socket's buffers, so the mbufs of a machine come back in seconds, while the thread that all
/// the timeouts of the machine share is kept for no more than 64 walks of the list.
const RELIEF_MAX: u32 = 64;

/// A counted handle to a server socket.
pub type NfssvcSockRef<G> = MArc<NfssvcSock<G>>;

/// The mbufs a server socket queues (`ns_raw` .. `ns_reclen`), changed in stretches without
/// a sleep under the kernel lock, each one claim of the socket's slot.
#[derive(Default)]
pub struct NsRcv {
    /// `ns_raw`, `ns_rawend`: the stream's bytes not yet parsed into records.
    pub ns_raw: MbufStream,
    /// `ns_frag`: the fragments of the record being assembled.
    pub ns_frag: MbufStream,
    /// The bytes in `ns_frag` (native: the record's bound, `nfsrv_getstream`).
    pub ns_fraglen: usize,
    /// `ns_rec`, `ns_recend`: queued RPC records (a datagram's begins with its sender's
    /// `MT_SONAME` mbuf).
    pub ns_rec: MbufList,
    /// `ns_cc`: actual chars queued in `ns_raw`.
    pub ns_cc: i32,
    /// `ns_reclen`: length of first queued record fragment.
    pub ns_reclen: i32,
    /// The uptime since which it holds the beginning of the record it holds now (native).
    pub since: i64,
}

impl NsRcv {
    /// Whether it holds the beginning of a record.
    pub(super) fn unfinished(&self) -> bool {
        self.ns_cc > 0 || self.ns_fraglen > 0
    }
}

/// The replies of a connection that wait for room in its send buffer, in order, and how fast
/// its client takes those that are in it (native).
#[derive(Default)]
pub struct NsRep {
    /// Each a packet with its record mark.
    list: MbufList,
    /// The bytes of mbufs they hold, as in the table's `nfsrv_queued`.
    held: usize,
    /// The bytes of the replies ever put in the send buffer.
    sent: u64,
    /// What `sent` was at `since`.
    mark: u64,
    /// The uptime at which the client was last seen to have taken all that the buffer held at
    /// the time before.
    since: i64,
}

impl NsRep {
    /// `len` more bytes go behind the `cc` that the send buffer holds at `now`.
    fn pace(&mut self, cc: u64, len: u64, now: i64) {
        let taken = self.sent.saturating_sub(cc);
        self.sent += len;
        if taken >= self.mark {
            self.mark = self.sent;
            self.since = now;
        }
    }
}

/// The handles of a server socket, under the kernel lock.
pub struct NsLinks<G: ProcGlue> {
    /// The list's membership: the handle `nfssvc_sockhead` holds (set at the insert, taken
    /// at the unlink), which a list walker or a waker clones to hand the socket on.
    pub ns_self: Option<NfssvcSockRef<G>>,
    /// `ns_fp`: fp from the...
    pub ns_fp: FileSlot<G::FileGlue>,
    /// `ns_so`: ...socket this struct wraps.
    pub ns_so: Option<SocketRef<G>>,
}

/// `struct nfssvc_sock`: a socket the server receives requests on (the module's Redesign).
pub struct NfssvcSock<G: ProcGlue> {
    /// `ns_chain`: list of all `nfssvc_sock`s (the kernel lock).
    pub ns_chain: PinEntry<NfssvcSock<G>>,
    /// `ns_self`, `ns_fp`, `ns_so`.
    pub ns_k: Guarded<NsLinks<G>>,
    /// `ns_so->so_type`, set with `ns_so` (`nfsrv_fhtovp`'s port 20 test reads it with no
    /// witness).
    pub ns_sotype: AtomicI32,
    /// `ns_nam`: `MT_SONAME` of client (a connected socket's; the module's Deviations).
    pub ns_nam: Option<NfsNam>,
    /// `ns_nam` as a name mbuf, made at its first use and lent to each request.
    pub ns_namm: LoanSlot<Option<MbufBox>>,
    /// `ns_raw` .. `ns_reclen`.
    pub ns_rcv: LoanSlot<NsRcv>,
    /// `ns_flag`: socket status flags (`SLP_*`).
    pub ns_flag: AtomicI32,
    /// `ns_solock`: lock for connected socket (`nfs_sndlock`'s word; its address the
    /// channel).
    pub ns_solock: AtomicI32,
    /// `ns_sref`: # of refs to this struct.
    pub ns_sref: AtomicU32,
    /// The uptime at which the last request that is no ping was served, 0 before the first
    /// (native: which connection is the idlest, [`drop_idlest`]).
    pub ns_used: AtomicI64,
    /// The replies that wait for room (native).
    pub ns_rep: LoanSlot<NsRep>,
    /// The length of the first of them, 0 when none waits (native).
    pub ns_need: AtomicU32,
    /// The uptime since which it is the first (native: whose client has made no progress for
    /// the longest, [`drop_stalled`]).
    pub ns_since: AtomicI64,
}

hal::pin_adapter!(
    /// `TAILQ_HEAD(, nfssvc_sock) nfssvc_sockhead`: the server's sockets, through `ns_chain`.
    impl[G: ProcGlue] pub NsChain<G>: NfssvcSock<G>, ns_chain
);

impl<G: ProcGlue> NfssvcSock<G> {
    /// A socket with every member cleared (`malloc(M_ZERO)`), the client's address `nam`
    /// (a connected socket's) kept.
    pub fn new(nam: Option<NfsNam>) -> Self {
        Self {
            ns_chain: PinEntry::new(),
            ns_k: Guarded::new_kernel(NsLinks {
                ns_self: None,
                ns_fp: FileSlot::new(),
                ns_so: None,
            }),
            ns_sotype: AtomicI32::new(0),
            ns_nam: nam,
            ns_namm: LoanSlot::new(None),
            ns_rcv: LoanSlot::new(NsRcv::default()),
            ns_flag: AtomicI32::new(0),
            ns_solock: AtomicI32::new(0),
            ns_sref: AtomicU32::new(0),
            ns_used: AtomicI64::new(0),
            ns_rep: LoanSlot::new(NsRep::default()),
            ns_need: AtomicU32::new(0),
            ns_since: AtomicI64::new(0),
        }
    }

    /// `slp->ns_flag`.
    #[inline]
    pub fn flag(&self) -> i32 {
        self.ns_flag.load(Ordering::Relaxed)
    }

    /// `slp->ns_flag |= bits`.
    #[inline]
    pub fn set_flags(&self, bits: i32) {
        self.ns_flag.fetch_or(bits, Ordering::Relaxed);
    }

    /// `slp->ns_flag &= ~bits`.
    #[inline]
    pub fn clear_flags(&self, bits: i32) {
        self.ns_flag.fetch_and(!bits, Ordering::Relaxed);
    }

    /// `slp->ns_so->so_type`.
    #[inline]
    pub fn sotype(&self) -> i32 {
        self.ns_sotype.load(Ordering::Relaxed)
    }

    /// The length of the first reply that waits for room, 0 when none does.
    #[inline]
    pub fn need(&self) -> u32 {
        self.ns_need.load(Ordering::Relaxed)
    }
}

/// `struct nfsd`: one of these structures is allocated for each nfsd (the module's
/// Redesign).
pub struct Nfsd<G: ProcGlue> {
    /// `nfsd_chain`: list of all nfsd's (the kernel lock).
    pub nfsd_chain: PinEntry<Nfsd<G>>,
    /// `nfsd_flag`: `NFSD_` flags.
    pub nfsd_flag: AtomicI32,
    /// `nfsd_slp`: current socket, as `nfsrv_wakenfsd` hands it to a waiting nfsd (counted
    /// in its `ns_sref`); the nfsd takes it into its frame (`nfsrv_getslp`). A slot: the
    /// waker fills it while it walks `nfsd_head` under the kernel lock's reader.
    pub nfsd_slp: LoanSlot<Option<NfssvcSockRef<G>>>,
    /// `nfsd_procp`: the nfsd's thread, by its id.
    pub nfsd_procp: Pid,
}

hal::pin_adapter!(
    /// `TAILQ_HEAD(nfsdhead, nfsd) nfsd_head`: every nfsd, through `nfsd_chain`.
    impl[G: ProcGlue] pub NfsdChain<G>: Nfsd<G>, nfsd_chain
);

impl<G: ProcGlue> Nfsd<G> {
    /// The nfsd of thread `tid`, every other member cleared (`malloc(M_ZERO)`).
    pub fn new(tid: Pid) -> Self {
        Self {
            nfsd_chain: PinEntry::new(),
            nfsd_flag: AtomicI32::new(0),
            nfsd_slp: LoanSlot::new(None),
            nfsd_procp: tid,
        }
    }

    /// `nfsd->nfsd_flag`.
    #[inline]
    pub fn flag(&self) -> i32 {
        self.nfsd_flag.load(Ordering::Relaxed)
    }
}

/// `struct nfsrv_descript`: used by the server for describing each request; the nfsd that
/// took the request owns it (the module's Redesign).
#[derive(Default)]
pub struct NfsrvDescript {
    /// `nd_mrep`: request mbuf list.
    pub nd_mrep: Option<MbufBox>,
    /// `nd_md` and `nd_dpos`: the bytes of `nd_mrep` dissected so far.
    pub nd_off: usize,
    /// `nd_nam` when it is the connection's address (`slp->ns_nam`), lent for the request.
    pub nd_nam: Option<MbufBox>,
    /// `nd_nam2`: return socket addr (a datagram's sender).
    pub nd_nam2: Option<MbufBox>,
    /// `nd_procnum`: RPC #.
    pub nd_procnum: usize,
    /// `nd_flag`: `ND_*`.
    pub nd_flag: i32,
    /// `nd_repstat`: reply status (an errno or an NFS status).
    pub nd_repstat: i32,
    /// `nd_retxid`: reply xid, in host order.
    pub nd_retxid: u32,
    /// `nd_cr`: credentials.
    pub nd_cr: UcredCell,
}

impl NfsrvDescript {
    /// `nd->nd_nam`: the client's address, the datagram's sender (`nd_nam2`) or the
    /// connection's.
    pub fn nam(&self) -> Option<&Mbuf> {
        self.nd_nam2.as_deref().or(self.nd_nam.as_deref())
    }

    /// A dissection cursor at `nd_md`/`nd_dpos`: `nd_off` bytes into the request (`EBADRPC`
    /// past its end, or with no request); the caller stores `offset()` back into `nd_off`.
    pub fn reader(&self) -> Result<XdrReader<'_>, Errno> {
        nd_reader(&self.nd_mrep, self.nd_off)
    }
}

/// [`NfsrvDescript::reader`] over the two members alone (`nd_reader(&nd.nd_mrep,
/// nd.nd_off)`), so that the other members stay writable while the cursor lives.
pub fn nd_reader(nd_mrep: &Option<MbufBox>, nd_off: usize) -> Result<XdrReader<'_>, Errno> {
    match nd_mrep.as_deref() {
        Some(m) => XdrReader::at(m, nd_off),
        None => Err(Errno::EBADRPC),
    }
}

/// One of `nfsrv3_procs[]`: a server procedure (`nfs_serv.c`), given the request, the socket
/// it came on and the nfsd's thread; it answers the reply it built (the C's `*mrq`, `None`
/// for none) and the C's `int` (an errno, or 0).
pub type NfsrvProc<G> =
    fn(&mut NfsrvDescript, &NfssvcSock<G>, &Thread<G>) -> (Option<MbufBox>, i32);

/// The server's tables (`nfs_syscalls.c`'s and `nfs.h`'s globals) of a glue, under the
/// kernel lock.
pub struct NfsrvTables<G: ProcGlue> {
    /// `nfssvc_sockhead`.
    pub nfssvc_sockhead: PinList<NsChain<G>>,
    /// `nfssvc_sockhead_flag` (`SLP_INIT`, `SLP_WANTINIT`); its list's address is the
    /// channel of `"nfsd init"`.
    pub nfssvc_sockhead_flag: AtomicI32,
    /// `nfsd_head`.
    pub nfsd_head: PinList<NfsdChain<G>>,
    /// `nfsd_head_flag` (`NFSD_CHECKSLP`).
    pub nfsd_head_flag: AtomicI32,
    /// `nfs_udpsock`: the datagram socket's record, made by `nfsrv_init`.
    pub nfs_udpsock: Guarded<Option<NfssvcSockRef<G>>>,
    /// `nfs_numnfsd`: the nfsds running.
    pub nfs_numnfsd: AtomicI32,
    /// `nfsd_waiting`: the nfsds asleep in `nfsrv_getslp`.
    pub nfsd_waiting: AtomicI32,
    /// `nfsrv_descript_pl` ("ndscpl"): the request descriptors.
    pub nfsrv_descript_pl: BoxPool<NfsrvDescript>,
    /// The bytes of mbufs in the connections' `ns_rep` (native; at most [`QUEUED_MAX`]).
    pub nfsrv_queued: AtomicUsize,
    /// [`nfsrv_timo`]'s (native), pending while the server has a connection.
    pub nfsrv_timer: Timeout,
    /// The duplicate request cache (`nfs_srvcache.c`'s globals).
    pub cache: super::nfs_srvcache::NfsrvCacheState,
}

impl<G: ProcGlue> NfsrvTables<G> {
    /// No socket, no nfsd, the pool not made.
    pub const fn new() -> Self {
        Self {
            nfssvc_sockhead: PinList::new(),
            nfssvc_sockhead_flag: AtomicI32::new(0),
            nfsd_head: PinList::new(),
            nfsd_head_flag: AtomicI32::new(0),
            nfs_udpsock: Guarded::new_kernel(None),
            nfs_numnfsd: AtomicI32::new(0),
            nfsd_waiting: AtomicI32::new(0),
            nfsrv_descript_pl: BoxPool::new(),
            nfsrv_queued: AtomicUsize::new(0),
            nfsrv_timer: Timeout::new_flags(
                nfsrv_timo::<G>,
                ptr::null_mut(),
                KCLOCK_NONE,
                TIMEOUT_PROC,
            ),
            cache: super::nfs_srvcache::NfsrvCacheState::new(),
        }
    }
}

impl<G: ProcGlue> Default for NfsrvTables<G> {
    fn default() -> Self {
        Self::new()
    }
}

/// `sys_nfssvc(p, v, retval)`: the NFS server's pseudo system call for the nfsds. Based on
/// the flag value it either adds a socket to the selection list (`NFSSVC_ADDSOCK`, a
/// `struct nfsd_args` at `argp`) or remains in the kernel as an nfsd (`NFSSVC_NFSD`, a
/// `struct nfsd_srvargs` at `argp`, read and dropped) until a signal; anything else is
/// `EINVAL`. Must be super user (`suser`, first); waits while the server's tables are
/// being made again ("nfsd init"). `EINTR` and `ERESTART` (the nfsd's end) are success.
/// `procs` is `nfsrv3_procs[]` (`nfs_serv`'s, which `sysent[155]`'s row hands it).
pub fn sys_nfssvc<G: ProcGlue>(
    p: &Thread<G>,
    flag: i32,
    argp: usize,
    procs: &[NfsrvProc<G>; NFS_NPROCS],
) -> Result<(), Errno> {
    // Must be super user
    suser(p)?;

    let t = &vfs::<G>().nfsrv;
    while t.nfssvc_sockhead_flag.load(Ordering::Relaxed) & SLP_INIT != 0 {
        t.nfssvc_sockhead_flag
            .fetch_or(SLP_WANTINIT, Ordering::Relaxed);
        let _ = tsleep_nsec(
            ptr::from_ref(&t.nfssvc_sockhead),
            PSOCK,
            "nfsd init",
            INFSLP,
        );
    }

    let error = match flag {
        NFSSVC_ADDSOCK => {
            let nfsdarg = UserPtr::<NfsdArgs>::new(argp).copyin()?;
            let fp = getsock(p, nfsdarg.sock)?;
            // Get the client address for connected sockets.
            let nam = if nfsdarg.name == 0 || nfsdarg.namelen == 0 {
                None
            } else {
                // A negative `int` is a huge `size_t` to the C's sockargs: EINVAL.
                let len = usize::try_from(nfsdarg.namelen).unwrap_or(usize::MAX);
                match sockargs(UserPtr::new(nfsdarg.name), len, MT_SONAME) {
                    Ok(nam) => Some(nam),
                    Err(e) => {
                        let _ = fp.frele(Some(p));
                        return Err(e);
                    }
                }
            };
            let error = nfssvc_addsock(&fp, nam, p);
            let _ = fp.frele(Some(p));
            error
        }
        NFSSVC_NFSD => {
            let _nsd: NfsdSrvargs = UserPtr::<NfsdSrvargs>::new(argp).copyin()?;
            let Some(nfsd) = MBox::new(M_NFSD, M_WAITOK, Nfsd::new(p.p_tid.get())) else {
                return Err(Errno::ENOMEM);
            };
            nfssvc_nfsd(&nfsd, p, procs)
        }
        _ => Err(Errno::EINVAL),
    };

    match error {
        Err(Errno::EINTR | Errno::ERESTART) => Ok(()),
        e => e,
    }
}

/// `(struct socket *)fp->f_data` of a file `getsock` found: `panic(9)` for another.
fn so_of_file<G: ProcGlue>(fp: &File<G::FileGlue>) -> &SocketRef<G> {
    match fp.data().and_then(<G::FileGlue as FileGlue>::socket_of) {
        Some(so) => so,
        None => kpanic(format_args!(
            "nfssvc: file {:#x} is not a socket",
            fp.addr()
        )),
    }
}

/// The socket a server socket wraps (`slp->ns_so`), counted for the caller's use.
fn so_of<G: ProcGlue>(slp: &NfssvcSock<G>) -> Option<SocketRef<G>> {
    slp.ns_k.get(&klock::reader()).ns_so.clone()
}

/// `*mtod(m, int32_t *) = 1; m->m_len = sizeof(int32_t)`: an option's value for `sosetopt`.
fn set_mtod_one(m: &mut Mbuf) {
    m.m_len().set(size_of::<i32>() as u32);
    if let Some(d) = m.data_mut() {
        d.copy_from_slice(&1i32.to_ne_bytes());
    }
}

/// The space of a stream's buffers: a packet and a `u_long`.
const STREAM_SPACE: usize = NFS_MAXPACKET + size_of::<u64>();

/// The stream sockets the server may hold at a time: a quarter of `maxfiles`, so that three
/// quarters are left for everything else (1,757 connections by default, and a client has one
/// for each file system it mounts).
fn max_streams<G: ProcGlue>() -> usize {
    usize::try_from(G::FileGlue::maxfiles() / 4)
        .unwrap_or(0)
        .max(1)
}

/// The stream sockets that serve, one step of the list each (the server's list has no count,
/// and a connection's handshake costs more than the walk).
fn streams<G: ProcGlue>() -> usize {
    let t = &vfs::<G>().nfsrv;
    let r = klock::reader();
    t.nfssvc_sockhead
        .iter(&r)
        .filter(|s| s.flag() & SLP_VALID != 0 && s.sotype() == SOCK_STREAM)
        .count()
}

/// `ratecheck`'s state of [`nfsrv_dropsock`]'s message, and its interval.
static LAST_DROP: Mutexed<Timespec> = Mutexed::new(IPL_NONE, Timespec::ZERO);
/// One message in ten seconds (as `fork_tfmrate`).
const DROP_RATE: Timespec = Timespec::new(10, 0);

/// [`nfsrv_zapsock`] of a connection the server ends itself, `why` in the log. With replies
/// its client has not taken the close sends a reset (`SO_LINGER` with 0): an orderly one
/// keeps them until the client reads, which it may never do.
fn nfsrv_dropsock<G: ProcGlue>(slp: &NfssvcSock<G>, why: &str) {
    if ratecheck(&mut LAST_DROP.lock(), &DROP_RATE) {
        // `satosin(nam)->sin_addr`.
        let from = slp
            .ns_nam
            .as_ref()
            .and_then(|n| n.bytes().get(4..)?.first_chunk::<4>())
            .map_or(0, |b| u32::from_ne_bytes(*b));
        G::log(
            LOG_NOTICE,
            format_args!(
                "nfsd: connection of {} dropped: {why}\n",
                InAddrFmt(InAddr { s_addr: from })
            ),
        );
    }
    if let Some(so) = so_of(slp)
        && so.so_snd.cc() != 0
    {
        reset_at_close(&so);
    }
    nfsrv_zapsock(slp);
}

/// The last close of `so` sends a reset and frees what its send buffer holds.
fn reset_at_close<G: ProcGlue>(so: &Socket<G>) {
    let w = solock_shared(so);
    so.set_options(&w, SO_LINGER, true);
    so.set_linger(0);
}

/// Drops the connection `why` of those that `pick` answers a key for, the least one (the first
/// of the list, so the oldest, of equals); whether there was one. A step for each connection,
/// so `maxfiles / 4` of them at most (1,757 by default), under the kernel lock alone.
fn drop_least<G: ProcGlue>(
    why: &str,
    pick: impl Fn(&NfssvcSock<G>, &klock::KernelReader) -> Option<i64>,
) -> bool {
    let least = {
        let r = klock::reader();
        vfs::<G>()
            .nfsrv
            .nfssvc_sockhead
            .iter(&r)
            .filter(|s| s.flag() & SLP_VALID != 0 && s.sotype() == SOCK_STREAM)
            .filter_map(|s| Some((pick(s, &r)?, s)))
            .min_by_key(|(key, _)| *key)
            .and_then(|(_, s)| s.ns_k.get(&r).ns_self.clone())
    };
    let Some(slp) = least else {
        return false;
    };
    slp.ns_sref.fetch_add(1, Ordering::Relaxed);
    nfsrv_dropsock(&slp, why);
    nfsrv_slpderef(slp);
    true
}

/// Whether `slp` has held mbufs for [`STALLED`] seconds with no progress: the beginning of a
/// record that its client does not finish, or replies in its send buffer that its client does
/// not take (what waits for room waits behind them). Data in flight is neither.
fn stalled<G: ProcGlue>(slp: &NfssvcSock<G>, r: &klock::KernelReader) -> bool {
    let now = getuptime();
    if slp
        .ns_rcv
        .update(|q| q.unfinished() && now - q.since >= STALLED)
    {
        return true;
    }
    let Some(cc) = slp.ns_k.get(r).ns_so.as_ref().map(|so| so.so_snd.cc()) else {
        return false;
    };
    slp.ns_rep.update(|q| {
        q.pace(cc, 0, now);
        cc != 0 && now - q.since >= STALLED
    })
}

/// Drops the idlest connection that no nfsd serves (with `holding`, of those that hold mbufs
/// and make no progress, [`stalled`]), and says whether there was one: the oldest of those
/// that have asked for nothing yet, else the one whose last request is the oldest.
fn drop_idlest<G: ProcGlue>(holding: bool) -> bool {
    let why = if holding {
        "the mbufs are short"
    } else {
        "too many connections"
    };
    drop_least::<G>(why, |s, r| {
        (s.ns_sref.load(Ordering::Relaxed) == 0 && (!holding || stalled(s, r)))
            .then(|| s.ns_used.load(Ordering::Relaxed))
    })
}

/// The server's look at the mbufs, each second while it has a connection: while they are short
/// (`sbchecklowmem`) the stalled connections go, the idlest first. A timeout, for nothing else
/// comes when no client reads: a blocked connection brings no request, TCP's persist timer
/// runs no upcall, and the nfsds may all wait for an mbuf.
fn nfsrv_timo<G: ProcGlue>(_arg: *mut c_void) {
    for _ in 0..RELIEF_MAX {
        if !sbchecklowmem() || !drop_idlest::<G>(true) {
            break;
        }
    }
    if streams::<G>() != 0 {
        pin_static(&vfs::<G>().nfsrv.nfsrv_timer).add_sec(1);
    }
}

/// Drops the connection whose first reply has waited longest for room, whether an nfsd serves
/// it or not (that one finds it closed, as after any `nfsrv_zapsock`): progress is a whole
/// reply that got into the socket, so a client that takes a byte at a time makes none.
fn drop_stalled<G: ProcGlue>() -> bool {
    drop_least::<G>("its client takes no reply", |s, _| {
        (s.need() != 0).then(|| s.ns_since.load(Ordering::Relaxed))
    })
}

/// The bytes of mbufs the chain `m` holds.
fn held(m: &Mbuf) -> usize {
    core::iter::successors(Some(m), |m| m.m_next.get())
        .map(|m| usize::try_from(mbcnt(m)).unwrap_or(usize::MAX))
        .sum()
}

/// `m->m_pkthdr.len`.
fn pktlen(m: &Mbuf) -> u32 {
    m.pkthdr()
        .and_then(|h| u32::try_from(h.len.get()).ok())
        .unwrap_or(0)
}

/// The reply `m` queued behind those that wait on `slp`.
fn queue_reply<G: ProcGlue>(slp: &NfssvcSock<G>, m: MbufBox) {
    let (len, bytes) = (pktlen(&m), held(&m));
    let first = slp.ns_rep.update(|r| {
        let first = r.list.is_empty();
        r.list.push_tail(m);
        r.held += bytes;
        first
    });
    vfs::<G>()
        .nfsrv
        .nfsrv_queued
        .fetch_add(bytes, Ordering::Relaxed);
    if first {
        slp.ns_need.store(len, Ordering::Relaxed);
        slp.ns_since.store(getuptime(), Ordering::Relaxed);
    }
}

/// The reply `m`, just taken off the queue of `slp`, put back at its head: it is the first
/// since `since`, as before.
fn requeue_reply<G: ProcGlue>(slp: &NfssvcSock<G>, m: MbufBox, since: i64) {
    let (len, bytes) = (pktlen(&m), held(&m));
    slp.ns_rep.update(|r| {
        r.list.push_head(m);
        r.held += bytes;
    });
    vfs::<G>()
        .nfsrv
        .nfsrv_queued
        .fetch_add(bytes, Ordering::Relaxed);
    slp.ns_need.store(len, Ordering::Relaxed);
    slp.ns_since.store(since, Ordering::Relaxed);
}

/// The first reply that waits on `slp` taken off its queue.
fn unqueue_reply<G: ProcGlue>(slp: &NfssvcSock<G>) -> Option<MbufBox> {
    let (m, bytes, next) = slp.ns_rep.update(|r| {
        let m = r.list.pop_head()?;
        let bytes = held(&m);
        r.held -= bytes;
        Some((m, bytes, r.list.first().map_or(0, pktlen)))
    })?;
    vfs::<G>()
        .nfsrv
        .nfsrv_queued
        .fetch_sub(bytes, Ordering::Relaxed);
    slp.ns_need.store(next, Ordering::Relaxed);
    slp.ns_since.store(getuptime(), Ordering::Relaxed);
    Some(m)
}

/// Whether a reply of `len` bytes on `so` can be sent now, or never: there is room, or the
/// connection has ended. A buffer smaller than the reply has room for it once it is empty,
/// when it can be made larger ([`send_queued`]).
pub(super) fn reply_fits<G: ProcGlue>(so: &Socket<G>, len: u32) -> bool {
    let room = if u64::from(len) > so.so_snd.hiwat() {
        so.so_snd.cc() == 0
    } else {
        so.so_snd.space_unlocked() >= i64::from(len)
    };
    room || so.so_snd.has_state(SS_CANTSENDMORE) || so.error().is_some()
}

/// `nfs_send` of a reply on the connection `slp`, without waiting: the errors `nfs_send` keeps
/// to itself are kept here too. The reply comes back when it found no room after all, since TCP
/// may make the buffer smaller between the caller's look and `sosend`'s; nothing of it was sent
/// then, for `sosend` hands it to TCP whole or not at all.
fn send_now<G: ProcGlue>(
    slp: &NfssvcSock<G>,
    so: &Socket<G>,
    m: MbufBox,
) -> Result<Option<MbufBox>, Errno> {
    let (cc, len) = (so.so_snd.cc(), pktlen(&m));
    match sosend_packet(so, m, MSG_DONTWAIT) {
        Err((Errno::EWOULDBLOCK | Errno::EMSGSIZE, Some(m))) => {
            // `sosend` may have slept: a connection dropped meanwhile queues nothing.
            if slp.flag() & SLP_VALID == 0 {
                return Err(Errno::EPIPE);
            }
            return Ok(Some(m));
        }
        Err((e @ (Errno::EPIPE | Errno::EWOULDBLOCK | Errno::EMSGSIZE), _)) => return Err(e),
        _ => {}
    }
    slp.ns_rep
        .update(|r| r.pace(cc, u64::from(len), getuptime()));
    Ok(None)
}

/// Sends the replies that wait on `slp` for as long as they fit, in order (the caller holds
/// its send lock). When one does not, the socket is asked to run the upcall for room: under the
/// buffer's mutex with the test, so the room an ACK makes is seen here or by the upcall, which
/// waits for the kernel lock held here. A reply that `sosend` refuses all the same is the first
/// again and is looked at once more; refused twice with room seen, it is `EWOULDBLOCK`.
fn send_queued<G: ProcGlue>(slp: &NfssvcSock<G>, so: &Socket<G>) -> Result<(), Errno> {
    slp.clear_flags(SLP_ROOM);
    let mut refused = false;
    while slp.need() != 0 {
        {
            let mut snd = so.so_snd.lock();
            if !reply_fits(so, slp.need()) {
                snd.set_flags(SB_UPCALL);
                return Ok(());
            }
            if u64::from(slp.need()) > so.so_snd.hiwat() {
                let _ = snd.sbreserve(STREAM_SPACE as u64);
            }
            snd.clear_flags(SB_UPCALL);
        }
        let since = slp.ns_since.load(Ordering::Relaxed);
        let Some(m) = unqueue_reply(slp) else {
            break;
        };
        match send_now(slp, so, m)? {
            None => refused = false,
            Some(_) if refused => return Err(Errno::EWOULDBLOCK),
            Some(m) => {
                requeue_reply(slp, m, since);
                refused = true;
            }
        }
    }
    Ok(())
}

/// The connection `slp` ended for `sosend`'s error `e` on a reply.
fn end_on<G: ProcGlue>(slp: &NfssvcSock<G>, e: Errno) {
    if e == Errno::EPIPE {
        nfsrv_zapsock(slp);
    } else {
        nfsrv_dropsock(slp, "a reply found no room");
    }
}

/// An nfsd's first step on `slp`: the replies that wait on it sent if they fit. Whether none is
/// left, so that its requests may be taken.
fn no_reply_waits<G: ProcGlue>(slp: &NfssvcSock<G>) -> bool {
    if slp.need() != 0 {
        let _ = nfs_sndlock::<G>(&slp.ns_solock, None);
        if let Some(so) = so_of(slp)
            && let Err(e) = send_queued(slp, &so)
        {
            end_on(slp, e);
        }
        nfs_sndunlock(&slp.ns_solock);
    }
    slp.need() == 0
}

/// The reply `m` (with its record mark) sent on the connection `slp`, behind those that wait;
/// `EPIPE` when it is no longer valid, or its client has gone. The caller holds the send lock,
/// which is never held for a client: nobody else adds to the send buffer.
fn send_in_order<G: ProcGlue>(
    slp: &NfssvcSock<G>,
    so: &Socket<G>,
    mut m: MbufBox,
) -> Result<(), Errno> {
    if slp.flag() & SLP_VALID == 0 {
        drop(m);
        return Err(Errno::EPIPE);
    }
    let waited = slp.need() != 0;
    if !waited && so.so_snd.space_unlocked() >= i64::from(pktlen(&m)) {
        let Some(back) = send_now(slp, so, m)? else {
            return Ok(());
        };
        m = back;
    }
    queue_reply(slp, m);
    send_queued(slp, so)?;
    // The requests nobody took meanwhile are for the next nfsd; no upcall comes for them now.
    if waited && slp.need() == 0 {
        nfsrv_wakenfsd(slp);
    }
    Ok(())
}

/// `nfssvc_addsock(fp, mynam)`: adds a socket to the list for servicing by nfsds: the one
/// datagram socket (`EPERM` while it serves one already) or a connected stream with its
/// client's address `mynam`; IPv4 UDP and TCP only (`EINVAL`). Its buffers are reserved for
/// `NFS_MAXPACKET`, a stream's keep-alive and `TCP_NODELAY` set, its receives and sends made
/// uninterruptible and without a time limit, and an nfsd woken for it. A stream past
/// [`max_streams`] takes the place of the idlest one; `ENFILE` when an nfsd serves each of the
/// others.
pub fn nfssvc_addsock<G: ProcGlue>(
    fp: &FileRef<G::FileGlue>,
    mynam: Option<MbufBox>,
    p: &Thread<G>,
) -> Result<(), Errno> {
    let t = &vfs::<G>().nfsrv;
    let so = so_of_file::<G>(fp);
    let mut tslp = None;

    // Add it to the list, as required.
    if i32::from(so.proto().protocol()) == IPPROTO_UDP {
        let Some(udp) = t.nfs_udpsock.get(&klock::reader()).clone() else {
            kpanic(format_args!("nfssvc_addsock: nfsrv_init has not run"));
        };
        if udp.flag() & SLP_VALID != 0 {
            drop(mynam);
            return Err(Errno::EPERM);
        }
        tslp = Some(udp);
    }
    // Allow only IPv4 UDP and TCP sockets.
    let sotype = so.so_type();
    if (sotype != SOCK_STREAM && sotype != SOCK_DGRAM) || so.dom_family() != i32::from(AF_INET) {
        drop(mynam);
        return Err(Errno::EINVAL);
    }

    let siz = if sotype == SOCK_STREAM {
        STREAM_SPACE
    } else {
        NFS_MAXPACKET
    };
    let reserved = {
        let _l = solock_shared(so);
        soreserve(so, siz as u64, siz as u64)
    };
    if let Err(e) = reserved {
        drop(mynam);
        return Err(e);
    }

    // Set protocol specific options { for now TCP only } and reserve some space. For datagram
    // sockets, this can get called repeatedly for the same socket, but that isn't harmful.
    if sotype == SOCK_STREAM {
        let Some(mut m) = m_get(M_WAIT, MT_SOOPTS) else {
            return Err(Errno::ENOBUFS);
        };
        set_mtod_one(&mut m);
        let _ = sosetopt(so, p, SOL_SOCKET, SO_KEEPALIVE, Some(&mut m));
    }
    if so.dom_family() == i32::from(AF_INET) && i32::from(so.proto().protocol()) == IPPROTO_TCP {
        let Some(mut m) = m_get(M_WAIT, MT_SOOPTS) else {
            return Err(Errno::ENOBUFS);
        };
        set_mtod_one(&mut m);
        let _ = sosetopt(so, p, IPPROTO_TCP, TCP_NODELAY, Some(&mut m));
    }
    {
        let _l = solock_shared(so);
        let mut rcv = so.so_rcv.lock();
        rcv.clear_flags(SB_NOINTR);
        rcv.set_timeo_nsecs(INFSLP);
        drop(rcv);
        let mut snd = so.so_snd.lock();
        snd.clear_flags(SB_NOINTR);
        snd.set_timeo_nsecs(INFSLP);
    }

    // A connected socket's record keeps its client's address; the datagram socket's never
    // reads one (the module's Deviations).
    let slp = if let Some(slp) = tslp {
        drop(mynam);
        slp
    } else {
        while streams::<G>() >= max_streams::<G>() {
            if !drop_idlest::<G>(false) {
                return Err(Errno::ENFILE);
            }
        }
        let nam = mynam.as_deref().and_then(|m| NfsNam::new(m.data()));
        let Some(slp) = MArc::new(M_NFSSVC, M_WAITOK, NfssvcSock::new(nam)) else {
            return Err(Errno::ENOMEM);
        };
        let mut w = klock::witness();
        t.nfssvc_sockhead.insert_tail(&mut w, slp.as_pin());
        slp.ns_k.get_mut(&mut w).ns_self = Some(slp.clone());
        slp
    };
    slp.ns_sotype.store(sotype, Ordering::Relaxed);
    let old_fp = {
        let mut w = klock::witness();
        let k = slp.ns_k.get_mut(&mut w);
        k.ns_so = Some(so.clone());
        k.ns_fp.replace(fp.fref())
    };
    drop(old_fp);
    // so->so_upcallarg = slp; so->so_upcall = nfsrv_rcv: the record's handle, counted (the
    // function is the glue's registered one, nfs_srvsocket's nfsrv_rcv_upcall). What the slot
    // held (this record again, for a datagram socket added twice) is not the last handle.
    drop(so.set_upcall(Some(MArc::erase(slp.clone()))));
    slp.ns_flag.store(SLP_VALID | SLP_NEEDQ, Ordering::Relaxed);
    if sotype == SOCK_STREAM && !t.nfsrv_timer.pending() {
        pin_static(&t.nfsrv_timer).add_sec(1);
    }
    nfsrv_wakenfsd(&slp);
    Ok(())
}

/// `nfssvc_checknam(nam)`: whether the client's address is acceptable: an IPv4 address with
/// a reserved source port.
pub fn nfssvc_checknam(nam: Option<&Mbuf>) -> bool {
    let Some(nam) = nam else {
        return false;
    };
    match in_nam2sin(nam) {
        Ok(sin) => i32::from(u16::from_be(sin.sin_port)) < IPPORT_RESERVED,
        Err(_) => false,
    }
}

/// `nfssvc_nfsd(nfsd)`: called by `nfssvc()` for nfsds. Just loops around servicing rpc
/// requests until it is killed by a signal: a socket found (`nfsrv_getslp`), its data
/// received if it has some (under its send lock), a record taken (`nfsrv_dorec`), the cache
/// asked (`nfsrv_getcache`), a request from an unreserved port dropped (but for the NULL
/// procedure), the procedure run, the cache told, the reply sent (a record mark first on a
/// stream, under the socket's send lock), the socket zapped on `EPIPE`. The nfsd's own frame
/// holds its socket and its request; the last nfsd out makes the tables again
/// (`nfsrv_init(1)`).
pub fn nfssvc_nfsd<G: ProcGlue>(
    nfsd: &MBox<Nfsd<G>>,
    p: &Thread<G>,
    procs: &[NfsrvProc<G>; NFS_NPROCS],
) -> Result<(), Errno> {
    nfsd_enter(nfsd);
    let mut frame = NfsdFrame::default();
    let error = loop {
        if let Err(e) = nfsd_step(nfsd, p, procs, &mut frame) {
            break e;
        }
    };
    // done:
    nfsd_leave(nfsd);
    Err(error)
}

/// The socket an nfsd serves (`nfsd->nfsd_slp` while it holds a request) and the request it
/// holds (`nd`): its loop's frame, from one pass to the next.
pub struct NfsdFrame<G: ProcGlue> {
    /// The socket of the request in progress (`NFSD_REQINPROG`).
    pub cur: Option<NfssvcSockRef<G>>,
    /// The request taken (`nfsrv_dorec`'s).
    pub nd: Option<PoolBox<NfsrvDescript>>,
}

impl<G: ProcGlue> Default for NfsdFrame<G> {
    fn default() -> Self {
        Self {
            cur: None,
            nd: None,
        }
    }
}

/// `nfssvc_nfsd`'s start: the nfsd on `nfsd_head`, counted in `nfs_numnfsd`.
pub fn nfsd_enter<G: ProcGlue>(nfsd: &MBox<Nfsd<G>>) {
    let t = &vfs::<G>().nfsrv;
    {
        let mut w = klock::witness();
        t.nfsd_head.insert_tail(&mut w, nfsd.as_pin());
    }
    t.nfs_numnfsd.fetch_add(1, Ordering::Relaxed);
}

/// `nfssvc_nfsd`'s `done:`: the nfsd off `nfsd_head` (the caller frees it), the socket it was
/// handed as the signal came given to another, and the tables made again when it was the last
/// (`nfsrv_init(1)`).
pub fn nfsd_leave<G: ProcGlue>(nfsd: &MBox<Nfsd<G>>) {
    let t = &vfs::<G>().nfsrv;
    {
        let mut w = klock::witness();
        t.nfsd_head.remove(&mut w, nfsd);
    }
    if let Some(slp) = nfsd.nfsd_slp.take() {
        nfsrv_wakenfsd(&slp);
        nfsrv_slpderef(slp);
    }
    if t.nfs_numnfsd.fetch_sub(1, Ordering::Relaxed) == 1 {
        nfsrv_init::<G>(true); // Reinitialize everything
    }
}

/// The next request of `slp`: [`nfsrv_dorec`], called again past a record that is no request
/// (`nfs_getreq`'s error; `nfsrv_dorec` freed the record), so that no such record stays queued
/// behind this one. At most the records queued at the call are taken: those another nfsd adds
/// while this one gives the CPU up are for that nfsd's own pass. `EWOULDBLOCK` while a reply
/// waits for room on the socket: its requests wait too. `ENOBUFS` when the socket holds
/// no record or is not valid any more; the last record's error when none was a request.
fn next_request<G: ProcGlue>(slp: &NfssvcSock<G>) -> Result<PoolBox<NfsrvDescript>, Errno> {
    if slp.need() != 0 {
        return Err(Errno::EWOULDBLOCK);
    }
    let mut left = slp.ns_rcv.update(|r| r.ns_rec.len());
    loop {
        match nfsrv_dorec(slp) {
            Err(e) if e != Errno::ENOBUFS && left > 1 => left -= 1,
            res => return res,
        }
        crate::sched::sched_pause::<G>();
    }
}

/// One pass of `nfssvc_nfsd`'s loop, from its `loop:` to its next `goto loop`: `Err` is its
/// `goto done` with the error the nfsd ends with.
pub fn nfsd_step<G: ProcGlue>(
    nfsd: &Nfsd<G>,
    p: &Thread<G>,
    procs: &[NfsrvProc<G>; NFS_NPROCS],
    frame: &mut NfsdFrame<G>,
) -> Result<(), Errno> {
    let mut error = Ok(());
    let slp = if nfsd.flag() & NFSD_REQINPROG == 0 {
        // attach an nfssvc_sock to nfsd
        let slp = nfsrv_getslp(nfsd)?;
        if slp.flag() & SLP_VALID != 0 && no_reply_waits(&slp) {
            if slp.flag() & (SLP_DISCONN | SLP_NEEDQ) == SLP_NEEDQ {
                slp.clear_flags(SLP_NEEDQ);
                let _ = nfs_sndlock::<G>(&slp.ns_solock, None);
                if slp.need() != 0 {
                    // One came to wait while the lock was another's: the upcall for its room
                    // finds the data still to be received.
                    slp.set_flags(SLP_NEEDQ);
                } else if let Some(so) = so_of(&slp) {
                    nfsrv_rcv(&so, &slp, M_WAIT);
                }
                nfs_sndunlock(&slp.ns_solock);
            }
            if slp.flag() & SLP_DISCONN != 0 {
                nfsrv_zapsock(&slp);
            }
            match next_request(&slp) {
                Ok(n) => frame.nd = Some(n),
                Err(e) => error = Err(e),
            }
            nfsd.nfsd_flag.fetch_or(NFSD_REQINPROG, Ordering::Relaxed);
        } else {
            error = Err(Errno::EWOULDBLOCK);
        }
        slp
    } else {
        match frame.cur.take() {
            Some(s) => s,
            None => kpanic(format_args!(
                "nfssvc_nfsd: a request in progress, no socket"
            )),
        }
    };

    if error.is_err() || slp.flag() & SLP_VALID == 0 {
        frame.nd = None;
        nfsd.nfsd_flag.fetch_and(!NFSD_REQINPROG, Ordering::Relaxed);
        nfsrv_slpderef(slp);
        return Ok(());
    }

    let Some(so) = so_of(&slp) else {
        kpanic(format_args!("nfssvc_nfsd: a valid socket wraps no socket"));
    };
    let sotype = so.so_type();
    let connected = so.pr_flags(PR_CONNREQUIRED);
    let Some(mut req) = frame.nd.take() else {
        kpanic(format_args!("nfssvc_nfsd: no request descriptor"));
    };
    if req.nd_nam2.is_none() {
        // nd->nd_nam = slp->ns_nam: the socket's name mbuf lent (a copy while another nfsd
        // holds it).
        req.nd_nam = slp
            .ns_namm
            .take()
            .or_else(|| slp.ns_nam.as_ref().and_then(|n| n.mbuf(M_WAIT)));
    }

    let (cacherep, mut mreq) = nfsrv_getcache(&mut req, &slp);
    let mut send = cacherep == RC_REPLY;
    if cacherep == RC_DOIT {
        // Unless this is a null request (server ping), make sure that the client is using a
        // reserved source port.
        if req.nd_procnum != 0 && !nfssvc_checknam(req.nam()) {
            // drop it
            req.nd_mrep = None;
            req.nd_nam2 = None;
        } else {
            let Some(proc_fn) = procs.get(req.nd_procnum) else {
                kpanic(format_args!(
                    "nfssvc_nfsd: procedure {} past the table",
                    req.nd_procnum
                ));
            };
            if req.nd_procnum != 0 {
                slp.ns_used.store(getuptime(), Ordering::Relaxed);
            }
            let (m, err) = proc_fn(&mut req, &slp, p);
            mreq = m;
            if mreq.is_none() {
                req.nd_nam2 = None;
                req.nd_mrep = None;
            } else if err != 0 {
                NFSSTATS.srv_errs.fetch_add(1, Ordering::Relaxed);
                nfsrv_updatecache::<G>(&req, false, mreq.as_deref_mut());
                req.nd_nam2 = None;
                mreq = None;
            } else {
                NFSSTATS.srvrpccnt[req.nd_procnum].fetch_add(1, Ordering::Relaxed);
                nfsrv_updatecache::<G>(&req, true, mreq.as_deref_mut());
                req.nd_mrep = None;
                send = true;
            }
        }
    } else if cacherep == RC_DROPIT {
        req.nd_mrep = None;
        req.nd_nam2 = None;
    }

    if send {
        let Some(m) = mreq.take() else {
            kpanic(format_args!("nfssvc_nfsd: a reply to send is missing"));
        };
        let err = nfsrv_send_reply(&slp, &so, sotype, connected, &mut req, m);
        if let Err(e @ (Errno::EINTR | Errno::ERESTART)) = err {
            drop(slp.ns_namm.replace(req.nd_nam.take()));
            drop(req);
            nfsrv_slpderef(slp);
            return Err(e);
        }
    }

    // The connection's name back for the next request; the descriptor to its pool.
    if req.nd_nam.is_some() {
        drop(slp.ns_namm.replace(req.nd_nam.take()));
    }
    drop(req);

    if let Ok(n) = next_request(&slp) {
        frame.nd = Some(n);
        frame.cur = Some(slp);
    } else {
        nfsd.nfsd_flag.fetch_and(!NFSD_REQINPROG, Ordering::Relaxed);
        nfsrv_slpderef(slp);
    }
    Ok(())
}

/// `nfssvc_nfsd`'s `RC_REPLY` case: the reply `m` sized (`panic(9)` for an empty one or one
/// past `NFS_MAXPACKET`, as the C), a Sun RPC record mark prepended on a stream, sent to the
/// request's sender unless the socket is no longer valid (`EPIPE`), the request's mbufs freed.
/// On a connection it is sent under the socket's send lock, or waits its turn there without this
/// nfsd ([`send_in_order`]); the socket is zapped on `EPIPE`. A reply that waits may be one too
/// many for the server: [`QUEUED_MAX`].
fn nfsrv_send_reply<G: ProcGlue>(
    slp: &NfssvcSock<G>,
    so: &Socket<G>,
    sotype: i32,
    connected: bool,
    req: &mut NfsrvDescript,
    m: MbufBox,
) -> Result<(), Errno> {
    let mut siz = 0usize;
    let mut c: Option<&Mbuf> = Some(&m);
    while let Some(mm) = c {
        siz += mm.m_len().get() as usize;
        c = mm.m_next.get();
    }
    if siz == 0 || siz > NFS_MAXPACKET {
        kpanic(format_args!("bad nfs svc reply, siz = {siz}"));
    }
    // `siz <= NFS_MAXPACKET`: an `int`.
    if let Some(h) = m.pkthdr() {
        h.len.set(siz as i32);
        h.ph_ifidx.set(0);
    }

    // For stream protocols, prepend a Sun RPC Record Mark.
    let m = if sotype == SOCK_STREAM {
        m_prepend(m, NFSX_UNSIGNED as i32, M_WAIT).map(|mut m| {
            if let Some(d) = m.data_mut() {
                d[..NFSX_UNSIGNED].copy_from_slice(&(0x8000_0000u32 | siz as u32).to_be_bytes());
            }
            m
        })
    } else {
        Some(m)
    };

    // m_prepend found no mbuf (it frees the reply): the C's M_WAIT cannot fail.
    let Some(m) = m else {
        req.nd_nam2 = None;
        req.nd_mrep = None;
        return Err(Errno::ENOBUFS);
    };
    if !connected {
        let error = if slp.flag() & SLP_VALID != 0 {
            nfs_send(Some(so), req.nd_nam2.as_deref(), m, None)
        } else {
            drop(m);
            Err(Errno::EPIPE)
        };
        req.nd_nam2 = None;
        req.nd_mrep = None;
        if error == Err(Errno::EPIPE) {
            nfsrv_zapsock(slp);
        }
        return error;
    }

    let _ = nfs_sndlock::<G>(&slp.ns_solock, None);
    let error = send_in_order(slp, so, m);
    req.nd_nam2 = None;
    req.nd_mrep = None;
    if let Err(e) = error {
        end_on(slp, e);
    }
    nfs_sndunlock(&slp.ns_solock);
    // Each connection dropped gives a reply back at least, so this ends.
    let queued = &vfs::<G>().nfsrv.nfsrv_queued;
    while queued.load(Ordering::Relaxed) > QUEUED_MAX && drop_stalled::<G>() {}
    error
}

/// `nfsrv_zapsock(slp)`: shuts down a socket associated with an `nfssvc_sock` structure.
/// Should be called with the send lock set, if required. The trick here is to increment the
/// sref at the start, so that the nfsds will stop using it and clear `ns_flag` at the end so
/// that it will not be reassigned during cleanup: its flags cleared, the file it holds closed
/// (the socket shut down first), the client's address and every mbuf it queued freed. The end
/// of a connection with replies that wait is a reset: its client never gets them.
pub fn nfsrv_zapsock<G: ProcGlue>(slp: &NfssvcSock<G>) {
    slp.clear_flags(SLP_ALLFLAGS);
    let (fp, so) = {
        let mut w = klock::witness();
        let k = slp.ns_k.get_mut(&mut w);
        (k.ns_fp.take(), k.ns_so.clone())
    };
    let Some(fp) = fp else {
        return;
    };
    let rep = slp.ns_rep.take();
    slp.ns_need.store(0, Ordering::Relaxed);
    vfs::<G>()
        .nfsrv
        .nfsrv_queued
        .fetch_sub(rep.held, Ordering::Relaxed);
    if let Some(so) = so {
        if !rep.list.is_empty() {
            so.so_snd.lock().clear_flags(SB_UPCALL);
            reset_at_close(&so);
        }
        // so->so_upcall = NULL: the socket's handle of this record goes (never its last: the
        // caller holds the record, and the list's membership holds one).
        drop(so.set_upcall(None));
        let _ = soshutdown(&so, SHUT_RDWR);
    }
    let _ = closef(fp, None);
    drop(slp.ns_namm.take());
    drop(slp.ns_rcv.take());
    drop(rep);
}

/// `nfsrv_slpderef(slp)`: dereferences a server socket structure (the caller's handle, which
/// goes). If it has no more references and is no longer valid, it leaves the list and is
/// freed with its last handle; the datagram socket's record stays for the next
/// `NFSSVC_ADDSOCK` (LZ's).
pub fn nfsrv_slpderef<G: ProcGlue>(slp: NfssvcSockRef<G>) {
    let t = &vfs::<G>().nfsrv;
    let sref = slp.ns_sref.fetch_sub(1, Ordering::Relaxed).wrapping_sub(1);
    if sref == 0 && slp.flag() & SLP_VALID == 0 {
        let member = {
            let mut w = klock::witness();
            let udp = t
                .nfs_udpsock
                .get(&w)
                .as_ref()
                .is_some_and(|u| MArc::ptr_eq(u, &slp));
            if udp {
                None
            } else {
                t.nfssvc_sockhead.remove(&mut w, &slp);
                slp.ns_k.get_mut(&mut w).ns_self.take()
            }
        };
        drop(member);
    }
    drop(slp);
}

/// `nfsrv_init(terminating)`: initializes the data structures for the server, handshaking
/// with any new nfsds starting up to avoid any chance of corruption (`SLP_INIT`, "nfsd
/// init"): when `terminating`, every socket zapped and freed and the cache cleaned; then the
/// datagram socket's record made, and at boot the descriptors' pool.
pub fn nfsrv_init<G: ProcGlue>(terminating: bool) {
    let t = &vfs::<G>().nfsrv;
    if t.nfssvc_sockhead_flag.load(Ordering::Relaxed) & SLP_INIT != 0 {
        kpanic(format_args!("nfsd init"));
    }
    t.nfssvc_sockhead_flag.fetch_or(SLP_INIT, Ordering::Relaxed);
    if terminating {
        loop {
            let slp = {
                let r = klock::reader();
                let Some(first) = t.nfssvc_sockhead.first(&r) else {
                    break;
                };
                match first.ns_k.get(&r).ns_self.clone() {
                    Some(s) => s,
                    None => kpanic(format_args!(
                        "nfsrv_init: a socket on the list without its handle"
                    )),
                }
            };
            if slp.flag() & SLP_VALID != 0 {
                nfsrv_zapsock(&slp);
            }
            let member = {
                let mut w = klock::witness();
                t.nfssvc_sockhead.remove(&mut w, &slp);
                slp.ns_k.get_mut(&mut w).ns_self.take()
            };
            drop(member);
            drop(slp);
        }
        nfsrv_cleancache::<G>(); // And clear out server cache
    }

    // The datagram socket's record, made while SLP_INIT still holds `nfssvc(2)` back (the
    // module's Deviations: the C makes it after the wakeup, a window in which an
    // NFSSVC_ADDSOCK reads the record it freed).
    let Some(udp) = MArc::new(M_NFSSVC, M_WAITOK, NfssvcSock::new(None)) else {
        kpanic(format_args!(
            "nfsrv_init: no memory for the datagram socket"
        ));
    };
    let old = {
        let mut w = klock::witness();
        t.nfssvc_sockhead.insert_head(&mut w, udp.as_pin());
        udp.ns_k.get_mut(&mut w).ns_self = Some(udp.clone());
        t.nfs_udpsock.get_mut(&mut w).replace(udp)
    };
    drop(old);

    t.nfssvc_sockhead_flag
        .fetch_and(!SLP_INIT, Ordering::Relaxed);
    if t.nfssvc_sockhead_flag.load(Ordering::Relaxed) & SLP_WANTINIT != 0 {
        t.nfssvc_sockhead_flag
            .fetch_and(!SLP_WANTINIT, Ordering::Relaxed);
        wakeup(ptr::from_ref(&t.nfssvc_sockhead));
    }

    t.nfsd_head_flag
        .fetch_and(!NFSD_CHECKSLP, Ordering::Relaxed);

    if !terminating {
        let _ = t.nfsrv_descript_pl.init(IPL_NONE, PR_WAITOK, "ndscpl");
    }
}

/// `nfsrv_getslp(nfsd)`: finds an `nfssvc_sock` for the nfsd, sleeping if needed ("nfsd",
/// interruptible: a signal's error ends the nfsd): the socket a waker handed it, or one
/// marked `SLP_DOREC` when `NFSD_CHECKSLP` says some wait. The handle comes into the nfsd's
/// frame, counted in the socket's `ns_sref`.
pub fn nfsrv_getslp<G: ProcGlue>(nfsd: &Nfsd<G>) -> Result<NfssvcSockRef<G>, Errno> {
    let t = &vfs::<G>().nfsrv;
    loop {
        // again:
        while nfsd.nfsd_slp.update(|s| s.is_none())
            && t.nfsd_head_flag.load(Ordering::Relaxed) & NFSD_CHECKSLP == 0
        {
            nfsd.nfsd_flag.fetch_or(NFSD_WAITING, Ordering::Relaxed);
            t.nfsd_waiting.fetch_add(1, Ordering::Relaxed);
            let error = tsleep_nsec(ptr::from_ref(nfsd), PSOCK | PCATCH, "nfsd", INFSLP);
            t.nfsd_waiting.fetch_sub(1, Ordering::Relaxed);
            error?;
        }

        if nfsd.nfsd_slp.update(|s| s.is_none())
            && t.nfsd_head_flag.load(Ordering::Relaxed) & NFSD_CHECKSLP != 0
        {
            let r = klock::reader();
            let found = t
                .nfssvc_sockhead
                .iter(&r)
                .find(|slp| slp.flag() & (SLP_VALID | SLP_DOREC) == SLP_VALID | SLP_DOREC);
            match found.and_then(|slp| slp.ns_k.get(&r).ns_self.clone()) {
                Some(slp) => {
                    slp.clear_flags(SLP_DOREC);
                    slp.ns_sref.fetch_add(1, Ordering::Relaxed);
                    drop(nfsd.nfsd_slp.replace(Some(slp)));
                }
                None => {
                    t.nfsd_head_flag
                        .fetch_and(!NFSD_CHECKSLP, Ordering::Relaxed);
                }
            }
        }

        if let Some(slp) = nfsd.nfsd_slp.take() {
            return Ok(slp);
        }
    }
}

/// `NFS_SRVMAXDATA(n)`: the largest data a server reply may carry.
pub fn nfs_srvmaxdata(n: &NfsrvDescript) -> usize {
    if n.nd_flag & ND_NFSV3 != 0 {
        if n.nd_nam2.is_some() {
            NFS_MAXDGRAMDATA
        } else {
            NFS_MAXDATA
        }
    } else {
        NFS_V2MAXDATA
    }
}

/// The host tests' reset of a test glue's server tables (testing.md's `*_test_reset`): the
/// sockets and nfsds an earlier test left linked unlinked and forgotten with their handles
/// (their memory is gone with that test's), the flags and counts back to the C's start, the
/// cache's reset. Nothing is freed. The caller holds the kernel lock (the set-ups'):
/// `vfs_test_reset` calls it.
#[cfg(any(test, feature = "doubles"))]
pub(crate) fn nfsrv_test_reset<G: ProcGlue>() {
    let t = &vfs::<G>().nfsrv;
    {
        let mut w = klock::witness();
        while t.nfssvc_sockhead.remove_first(&mut w) {}
        while t.nfsd_head.remove_first(&mut w) {}
        core::mem::forget(t.nfs_udpsock.get_mut(&mut w).take());
    }
    t.nfssvc_sockhead_flag.store(0, Ordering::Relaxed);
    t.nfsd_head_flag.store(0, Ordering::Relaxed);
    t.nfs_numnfsd.store(0, Ordering::Relaxed);
    t.nfsd_waiting.store(0, Ordering::Relaxed);
    t.nfsrv_queued.store(0, Ordering::Relaxed);
    let _ = t.nfsrv_timer.del();
    super::nfs_srvcache::nfsrv_cache_test_reset::<G>();
}

const _: () = {
    assert!(NFS_NPROCS == 23);
};
/* </CODE> */

/* <TESTS> */
#[cfg(test)]
mod tests {
    // Host tests of the server's structures: the flags against the C header, the largest
    // reply data, the descriptor's address and cursor.

    use super::*;
    use crate::fs::nfs::nfsm_subs::test_chain;

    #[test]
    fn the_largest_reply_data_follows_the_version_and_the_transport() {
        let _g = crate::net::mbuf::tests::setup();
        let mut nd = NfsrvDescript::default();
        assert_eq!(nfs_srvmaxdata(&nd), NFS_V2MAXDATA);
        nd.nd_flag = ND_NFSV3;
        assert_eq!(nfs_srvmaxdata(&nd), NFS_MAXDATA);
        nd.nd_nam2 = Some(test_chain(&[&[16, 2, 0, 1, 127, 0, 0, 1]]));
        assert_eq!(nfs_srvmaxdata(&nd), NFS_MAXDGRAMDATA);
    }

    #[test]
    fn the_address_is_the_datagram_sender_first_then_the_connection() {
        let _g = crate::net::mbuf::tests::setup();
        let mut nd = NfsrvDescript::default();
        assert!(nd.nam().is_none());
        nd.nd_nam = Some(test_chain(&[&[16, 2, 3, 4]]));
        assert_eq!(nd.nam().map(|m| m.data()[2]), Some(3));
        nd.nd_nam2 = Some(test_chain(&[&[16, 2, 8, 9]]));
        assert_eq!(nd.nam().map(|m| m.data()[2]), Some(8));
    }

    #[test]
    fn the_cursor_starts_where_the_last_dissection_stopped() {
        let _g = crate::net::mbuf::tests::setup();
        let mut nd = NfsrvDescript::default();
        assert_eq!(nd.reader().err(), Some(Errno::EBADRPC));
        nd.nd_mrep = Some(test_chain(&[&[0, 0, 0, 1], &[0, 0, 0, 2, 0, 0, 0, 3]]));
        nd.nd_off = 4;
        let mut r = nd.reader().expect("in the chain");
        assert_eq!(r.u32(), Ok(2));
        nd.nd_off = 13;
        assert_eq!(nd.reader().err(), Some(Errno::EBADRPC));
    }

    #[test]
    #[ignore = "needs OPENBSD_SRC (just test-ref)"]
    fn constants_match_the_c_headers() {
        let nfs = crate::reftest::defines("sys/nfs/nfs.h");
        let ours: &[(&str, i32)] = &[
            ("SLP_VALID", SLP_VALID),
            ("SLP_DOREC", SLP_DOREC),
            ("SLP_NEEDQ", SLP_NEEDQ),
            ("SLP_DISCONN", SLP_DISCONN),
            ("SLP_GETSTREAM", SLP_GETSTREAM),
            ("SLP_LASTFRAG", SLP_LASTFRAG),
            ("SLP_ALLFLAGS", SLP_ALLFLAGS),
            ("NFSD_WAITING", NFSD_WAITING),
            ("NFSD_REQINPROG", NFSD_REQINPROG),
            ("ND_NFSV3", ND_NFSV3),
            ("NFSD_CHECKSLP", NFSD_CHECKSLP),
        ];
        for (name, value) in ours {
            assert_eq!(
                crate::reftest::int(&nfs, name),
                Some(i64::from(*value)),
                "{name}"
            );
        }
        let malloc = crate::reftest::defines("sys/sys/malloc.h");
        assert_eq!(
            crate::reftest::int(&malloc, "M_NFSSVC"),
            Some(i64::from(M_NFSSVC))
        );
        assert_eq!(
            crate::reftest::int(&malloc, "M_NFSD"),
            Some(i64::from(M_NFSD))
        );
    }

    // The server over real kernel sockets on lo0 (the nfs client's fixture, `testnfs`): the
    // nfsd's loop driven pass by pass in the test's thread (`nfsd_step`; a host sleep has no
    // signal to end it), the socket's upcall made by hand where a test drives it (the
    // datagram test also lets the registered one run), the client a
    // kernel socket of the same glue; then nfssvc(2)'s errnos.

    mod sock {
        use core::cell::Cell;
        use std::vec::Vec;

        use sysdefs::net::socket::{AF_INET, MSG_DONTWAIT, SO_LINGER, SOCK_DGRAM, SOCK_STREAM};
        use sysdefs::netinet::in_::SockaddrIn;

        use super::super::*;
        use crate::file::descrip::{fdinit, sys_close};
        use crate::fs::nfs::nfs_srvsocket::nfs_rephead;
        use crate::fs::nfs::nfsm_subs::test_bytes;
        use crate::fs::nfs::testnfs::{self, Fixture, G, lo_sin, name, pump};
        use crate::net::mbuf::{MBUFPL, m_gethdr, mclget};
        use crate::net::sockbuf::SB_MAX_VAR;
        use crate::net::socket::{
            sobind, soclose, soconnect, socreate, solisten, solock, soreceive, sosend,
        };
        use crate::net::syscalls::{sys_bind, sys_socket};
        use crate::proc::resource::{Plimit, PlimitRef};
        use crate::testutil::USER_BASE;
        use sysdefs::net::mbuf::{M_WAIT, MHLEN, MT_DATA};
        use sysdefs::proc::resource::{RLIM_INFINITY, RLIMIT_NOFILE};

        /// The server's port.
        const PORT: u16 = 2049;
        /// Where the tests put `struct nfsd_args` and the client's address in user memory.
        const UARGS: usize = USER_BASE + 0x2_0000;
        /// The client's name in user memory.
        const UNAME: usize = USER_BASE + 0x2_0100;

        std::thread_local! {
            /// The client's port each procedure of the test table saw (`nd.nam()`).
            static SEEN: Cell<Option<u16>> = const { Cell::new(None) };
        }

        /// What a `READ` answers beside the number, more than half of [`QUEUED_MAX`].
        const DATA: usize = 32 * 1024;
        /// `NFSPROC_READ`.
        const READ: u32 = 6;

        /// The test table's procedure: a reply of the RPC header and the procedure's number
        /// (and [`DATA`] bytes of `READ`), the sender's port noted.
        fn tproc(
            nd: &mut NfsrvDescript,
            slp: &NfssvcSock<G>,
            _p: &Thread<G>,
        ) -> (Option<MbufBox>, i32) {
            let port = nd
                .nam()
                .map(|m| u16::from_be_bytes([m.data()[2], m.data()[3]]));
            SEEN.with(|s| s.set(port));
            let mut w = nfs_rephead(4, nd, slp, 0);
            w.u32(nd.nd_procnum as u32);
            if nd.nd_procnum as u32 == READ {
                for i in 0..DATA / 4 {
                    w.u32(i as u32);
                }
            }
            (Some(w.into_chain()), 0)
        }

        const PROCS: [NfsrvProc<G>; NFS_NPROCS] = [tproc; NFS_NPROCS];

        /// A version 3 call of procedure `proc_`, xid `xid`, AUTH_UNIX as root.
        fn call(xid: u32, proc_: u32) -> Vec<u8> {
            let w: [u32; 15] = [xid, 0, 2, 100_003, 3, proc_, 1, 20, 0, 0, 0, 0, 0, 0, 0];
            w.iter().flat_map(|x| x.to_be_bytes()).collect()
        }

        /// [`call`] as a record of a stream.
        fn marked(xid: u32, proc_: u32) -> Vec<u8> {
            let c = call(xid, proc_);
            let mut s = (0x8000_0000u32 | c.len() as u32).to_be_bytes().to_vec();
            s.extend(&c);
            s
        }

        /// The fixture as root, with a descriptor table, the server's tables made afresh.
        fn server() -> Fixture {
            let fx = testnfs::setup(0);
            let pr = fx.user.process();
            pr.set_fd(fdinit());
            let mut limits = Plimit::new();
            for l in &mut limits.pl_rlimit {
                l.rlim_cur = RLIM_INFINITY;
                l.rlim_max = RLIM_INFINITY;
            }
            limits.pl_rlimit[RLIMIT_NOFILE].rlim_cur = 64;
            drop(pr.set_limit(PlimitRef::new(limits)));
            crate::testutil::set_test_maxfiles(4096);
            // `testnfs::setup`'s `vfs_test_reset` reset the server's tables, and its
            // `nfs_init` made them again (`nfsrv_init(0)`, `nfsrv_initcache`).
            fx
        }

        /// A socket descriptor of type `ty` bound to 127.0.0.1:`port`.
        fn bound(fx: &Fixture, ty: i32, port: u16) -> i32 {
            let fd = sys_socket(fx.user, i32::from(AF_INET), ty, 0).expect("a socket");
            let sin = lo_sin(port);
            UserPtr::<SockaddrIn>::new(UNAME)
                .copyout(&sin)
                .expect("user memory");
            sys_bind(fx.user, fd, UserPtr::new(UNAME), 16).expect("bind");
            fd
        }

        /// `NFSSVC_ADDSOCK` of descriptor `fd` (with the client's address `nam`).
        fn addsock(fx: &Fixture, fd: i32, nam: Option<&SockaddrIn>) -> Result<(), Errno> {
            let mut a = NfsdArgs {
                sock: fd,
                ..NfsdArgs::default()
            };
            if let Some(sin) = nam {
                UserPtr::<SockaddrIn>::new(UNAME)
                    .copyout(sin)
                    .expect("user memory");
                a.name = UNAME;
                a.namelen = 16;
            }
            UserPtr::<NfsdArgs>::new(UARGS)
                .copyout(&a)
                .expect("user memory");
            sys_nfssvc(fx.user, NFSSVC_ADDSOCK, UARGS, &PROCS)
        }

        /// The record of the socket of descriptor `fd`.
        fn record(fd_so: &SocketRef<G>) -> NfssvcSockRef<G> {
            let t = &vfs::<G>().nfsrv;
            let r = klock::reader();
            let found = t.nfssvc_sockhead.iter(&r).find(|s| {
                s.ns_k
                    .get(&r)
                    .ns_so
                    .as_ref()
                    .is_some_and(|so| core::ptr::eq::<Socket<G>>(&**so, &**fd_so))
            });
            match found.and_then(|s| s.ns_k.get(&r).ns_self.clone()) {
                Some(s) => s,
                None => panic!("no record for the socket"),
            }
        }

        /// The socket at descriptor `fd`.
        fn sock_of(fx: &Fixture, fd: i32) -> SocketRef<G> {
            let fp = crate::net::syscalls::getsock(fx.user, fd).expect("a socket");
            let so = so_of_file::<G>(&fp).clone();
            let _ = fp.frele(Some(fx.user));
            so
        }

        /// Sends `b` on `so` (to `to`), without waiting.
        fn send(so: &SocketRef<G>, to: Option<&MbufBox>, b: &[u8]) {
            let mut m = m_gethdr(M_WAIT, MT_DATA).expect("an mbuf");
            if b.len() > MHLEN {
                mclget(&mut m, M_WAIT);
            }
            m.m_len().set(b.len() as u32);
            m.m_pkthdr().len.set(b.len() as i32);
            m.data_mut().expect("room").copy_from_slice(b);
            assert_eq!(
                sosend(so, to.map(|t| &**t), None, Some(m), None, MSG_DONTWAIT),
                Ok(())
            );
        }

        /// The bytes waiting on `so` (one datagram, or the stream's), without waiting.
        fn recv(so: &SocketRef<G>) -> Option<Vec<u8>> {
            recv_some(so, 1 << 20)
        }

        /// [`recv`] of `n` bytes at most.
        fn recv_some(so: &SocketRef<G>, n: usize) -> Option<Vec<u8>> {
            let mut uio = crate::fs::nfs::nfs_socket::count_uio::<G>(n, None);
            let (mut m, mut flags) = (None, MSG_DONTWAIT);
            soreceive(so, None, &mut uio, Some(&mut m), None, Some(&mut flags), 0).ok()?;
            m.as_deref().map(test_bytes)
        }

        /// A client socket of type `ty` bound to 127.0.0.1:`port`.
        fn client(fx: &Fixture, ty: i32, port: u16) -> SocketRef<G> {
            let so = socreate(fx.user, i32::from(AF_INET), ty, 0).expect("a socket");
            let nam = name(&lo_sin(port));
            let mut w = solock(&so);
            sobind(&so, &mut w, &nam, fx.user).expect("bind");
            drop(w);
            so
        }

        /// Closes `so` with a zero linger (a reset, no TIME_WAIT left behind).
        fn abort(so: &SocketRef<G>) {
            {
                let w = solock(so);
                so.set_options(&w, SO_LINGER, true);
            }
            let _ = soclose(so, 0);
        }

        /// A connection to the server's port from a client on `port`: the listener's descriptor
        /// and socket, the client's socket, and the server's end at a descriptor of its own
        /// (nfsd(8)'s accept).
        fn accepted(fx: &Fixture, port: u16) -> (i32, SocketRef<G>, SocketRef<G>, i32) {
            let (lfd, l) = listening(fx);
            let (c, afd) = connected(fx, lfd, port);
            (lfd, l, c, afd)
        }

        /// The listener: its descriptor and socket.
        fn listening(fx: &Fixture) -> (i32, SocketRef<G>) {
            let lfd = bound(fx, SOCK_STREAM, PORT);
            let l = sock_of(fx, lfd);
            {
                let mut w = solock(&l);
                solisten(&l, &mut w, 5).expect("listen");
            }
            (lfd, l)
        }

        /// A client on `port` connected to the listener `lfd`: its socket, and the descriptor
        /// of the server's end.
        fn connected(fx: &Fixture, lfd: i32, port: u16) -> (SocketRef<G>, i32) {
            let c = client(fx, SOCK_STREAM, port);
            {
                let mut w = solock(&c);
                soconnect(&c, &mut w, &name(&lo_sin(PORT))).expect("connect");
            }
            for _ in 0..4 {
                pump(fx.lo);
            }
            // accept(2) sleeps when nothing is queued, and this thread has the memory's lock: a
            // connection that failed must not hang every other test.
            assert_eq!(sock_of(fx, lfd).qlen(), 1, "no connection to accept");
            // The server's end of the connection, at a descriptor of its own (nfsd(8)'s
            // accept), then added with the client's address.
            UserPtr::<u32>::new(UARGS + 0x200)
                .copyout(&16)
                .expect("user memory");
            let afd = crate::net::syscalls::sys_accept(
                fx.user,
                lfd,
                UserPtr::new(UARGS + 0x100),
                UserPtr::new(UARGS + 0x200),
            )
            .expect("a connection");
            (c, afd)
        }

        /// A fresh nfsd of the test's thread.
        fn nfsd(fx: &Fixture) -> MBox<Nfsd<G>> {
            MBox::new(M_NFSD, M_WAITOK, Nfsd::new(fx.user.p_tid.get())).expect("an nfsd")
        }

        #[test]
        fn a_datagram_request_is_answered_and_the_last_nfsd_out_resets_the_server() {
            let fx = server();
            let t = &vfs::<G>().nfsrv;
            let fd = bound(&fx, SOCK_DGRAM, PORT);
            assert_eq!(addsock(&fx, fd, None), Ok(()));
            let so = sock_of(&fx, fd);
            let udp = t
                .nfs_udpsock
                .get(&klock::reader())
                .clone()
                .expect("the record");
            // No nfsd waits yet: the socket is also marked for the first that looks.
            assert_eq!(udp.flag(), SLP_VALID | SLP_NEEDQ | SLP_DOREC);
            // A second datagram socket is refused while the first serves.
            let fd2 = bound(&fx, SOCK_DGRAM, PORT + 1);
            assert_eq!(addsock(&fx, fd2, None), Err(Errno::EPERM));

            // A client on a reserved port asks for procedure 1, another on 1024 for
            // procedure 1 too (dropped) and for the NULL procedure (answered).
            let c = client(&fx, SOCK_DGRAM, 700);
            let c2 = client(&fx, SOCK_DGRAM, 1024);
            let to = name(&lo_sin(PORT));
            send(&c, Some(&to), &call(11, 1));
            send(&c2, Some(&to), &call(12, 1));
            send(&c2, Some(&to), &call(13, 0));
            pump(fx.lo);
            // The upcall: no nfsd waits, so the socket is marked for the next that looks.
            nfsrv_rcv(&so, &udp, sysdefs::net::mbuf::M_DONTWAIT);
            assert_ne!(udp.flag() & SLP_DOREC, 0);
            assert_ne!(t.nfsd_head_flag.load(Ordering::Relaxed) & NFSD_CHECKSLP, 0);

            let n = nfsd(&fx);
            nfsd_enter(&n);
            let mut frame = NfsdFrame::default();
            // Pass 1: the socket found by the walk, its datagrams received, the first served.
            assert_eq!(nfsd_step(&n, fx.user, &PROCS, &mut frame), Ok(()));
            assert_eq!(SEEN.with(Cell::take), Some(700));
            assert!(frame.cur.is_some(), "more records queued");
            // Pass 2: the unreserved request dropped; pass 3: the NULL one answered.
            assert_eq!(nfsd_step(&n, fx.user, &PROCS, &mut frame), Ok(()));
            assert_eq!(SEEN.with(Cell::take), None);
            assert_eq!(nfsd_step(&n, fx.user, &PROCS, &mut frame), Ok(()));
            assert_eq!(SEEN.with(Cell::take), Some(1024));
            assert!(frame.cur.is_none() && frame.nd.is_none());
            assert_eq!(n.flag() & NFSD_REQINPROG, 0);
            assert_eq!(udp.ns_sref.load(Ordering::Relaxed), 0);
            pump(fx.lo);

            let r = recv(&c).expect("a reply");
            assert_eq!(&r[..4], &11u32.to_be_bytes());
            assert_eq!(&r[r.len() - 4..], &1u32.to_be_bytes());
            let r2 = recv(&c2).expect("the NULL reply");
            assert_eq!(&r2[..4], &13u32.to_be_bytes());
            assert!(recv(&c2).is_none(), "no reply from an unreserved port");
            assert!(recv(&c).is_none());

            // A retransmission of the served (idempotent) request is done again. No call of
            // nfsrv_rcv by hand: the socket's upcall (`nfs_init` registered it,
            // `nfssvc_addsock` set it with the record's handle) marks the socket.
            assert_eq!(udp.flag() & SLP_NEEDQ, 0);
            assert!(
                so.upcall_arg().is_some_and(|a| a
                    .downcast_ref::<NfssvcSock<G>>()
                    .is_some_and(|s| core::ptr::eq(s, &*udp))),
                "so_upcallarg is the record"
            );
            send(&c, Some(&to), &call(11, 1));
            pump(fx.lo);
            assert_ne!(udp.flag() & SLP_NEEDQ, 0, "the upcall marked the socket");
            assert_eq!(nfsd_step(&n, fx.user, &PROCS, &mut frame), Ok(()));
            assert_eq!(SEEN.with(Cell::take), Some(700));
            pump(fx.lo);
            assert!(recv(&c).is_some());

            // The last nfsd out: every socket zapped, a fresh datagram record.
            nfsd_leave(&n);
            drop(n);
            assert_eq!(udp.flag(), 0);
            assert!(so.upcall_arg().is_none(), "zapped: so_upcall is NULL");
            let fresh = t
                .nfs_udpsock
                .get(&klock::reader())
                .clone()
                .expect("a new record");
            assert!(!MArc::ptr_eq(&fresh, &udp));
            assert_eq!(t.nfs_numnfsd.load(Ordering::Relaxed), 0);
            assert_eq!(t.nfssvc_sockhead_flag.load(Ordering::Relaxed) & SLP_INIT, 0);

            // A restart: the second datagram socket, refused before, is the fresh record's
            // (the old one, zapped and off the list, stays untouched), and an nfsd serves it.
            assert_eq!(addsock(&fx, fd2, None), Ok(()));
            assert_eq!(udp.flag(), 0);
            assert_eq!(fresh.flag() & SLP_VALID, SLP_VALID);
            let so2 = sock_of(&fx, fd2);
            send(&c, Some(&name(&lo_sin(PORT + 1))), &call(31, 1));
            pump(fx.lo);
            nfsrv_rcv(&so2, &fresh, sysdefs::net::mbuf::M_DONTWAIT);
            let n = nfsd(&fx);
            nfsd_enter(&n);
            let mut frame = NfsdFrame::default();
            assert_eq!(nfsd_step(&n, fx.user, &PROCS, &mut frame), Ok(()));
            assert_eq!(SEEN.with(Cell::take), Some(700));
            pump(fx.lo);
            let r = recv(&c).expect("the restarted server's reply");
            assert_eq!(&r[..4], &31u32.to_be_bytes());
            nfsd_leave(&n);
            drop(n);
            assert_eq!(fresh.flag(), 0);
            drop((fresh, udp, so, so2));
            abort(&c);
            abort(&c2);
            assert_eq!(sys_close(fx.user, fd), Ok(()));
            assert_eq!(sys_close(fx.user, fd2), Ok(()));
        }

        /// The descriptors in use of the server's pool.
        fn descripts() -> u64 {
            vfs::<G>().nfsrv.nfsrv_descript_pl.nout()
        }

        /// A record long enough for a call's header that is none (its message type is 7).
        fn no_call() -> Vec<u8> {
            let mut b = call(99, 1);
            b[7] = 7;
            b
        }

        #[test]
        fn a_datagram_request_behind_records_that_are_none_is_served_in_the_same_pass() {
            const N: usize = 20;
            let fx = server();
            let fd = bound(&fx, SOCK_DGRAM, PORT);
            assert_eq!(addsock(&fx, fd, None), Ok(()));
            let so = sock_of(&fx, fd);
            let udp = record(&so);
            let c = client(&fx, SOCK_DGRAM, 700);
            let to = name(&lo_sin(PORT));
            let before = descripts();
            let n = nfsd(&fx);
            nfsd_enter(&n);
            let mut frame = NfsdFrame::default();

            // Behind N of them, a request; behind the request, N more.
            for _ in 0..N {
                send(&c, Some(&to), &no_call());
            }
            send(&c, Some(&to), &call(41, 1));
            for _ in 0..N {
                send(&c, Some(&to), &no_call());
            }
            pump(fx.lo);
            assert_eq!(nfsd_step(&n, fx.user, &PROCS, &mut frame), Ok(()));
            assert_eq!(SEEN.with(Cell::take), Some(700));
            let idle = |frame: &NfsdFrame<G>| {
                assert!(frame.cur.is_none() && frame.nd.is_none());
                assert_eq!(udp.ns_rcv.update(|r| r.ns_rec.len()), 0);
                assert_eq!(udp.ns_sref.load(Ordering::Relaxed), 0);
                assert_eq!(n.flag() & NFSD_REQINPROG, 0);
                assert_eq!(descripts(), before);
                assert_eq!(udp.flag() & (SLP_VALID | SLP_NEEDQ), SLP_VALID);
            };
            idle(&frame);
            pump(fx.lo);
            let r = recv(&c).expect("a reply");
            assert_eq!(&r[..4], &41u32.to_be_bytes());

            // None of them a request: nothing stays queued.
            for _ in 0..N {
                send(&c, Some(&to), &no_call());
            }
            pump(fx.lo);
            assert_eq!(nfsd_step(&n, fx.user, &PROCS, &mut frame), Ok(()));
            assert_eq!(SEEN.with(Cell::take), None);
            idle(&frame);
            pump(fx.lo);
            assert!(recv(&c).is_none());

            // Two nfsds on the socket: the second takes what came while the first had one
            // request served and one in hand.
            let n2 = nfsd(&fx);
            nfsd_enter(&n2);
            let mut frame2 = NfsdFrame::default();
            for b in [no_call(), call(51, 1), no_call(), call(52, 1)] {
                send(&c, Some(&to), &b);
            }
            pump(fx.lo);
            assert_eq!(nfsd_step(&n, fx.user, &PROCS, &mut frame), Ok(()));
            assert!(frame.cur.is_some());
            for b in [no_call(), no_call(), call(53, 1)] {
                send(&c, Some(&to), &b);
            }
            pump(fx.lo);
            assert_eq!(nfsd_step(&n2, fx.user, &PROCS, &mut frame2), Ok(()));
            assert!(frame2.cur.is_none() && frame2.nd.is_none());
            assert_eq!(n2.flag() & NFSD_REQINPROG, 0);
            assert_eq!(udp.ns_sref.load(Ordering::Relaxed), 1, "the first's");
            assert_eq!(nfsd_step(&n, fx.user, &PROCS, &mut frame), Ok(()));
            idle(&frame);
            pump(fx.lo);
            for xid in [51u32, 53, 52] {
                assert_eq!(&recv(&c).expect("a reply")[..4], &xid.to_be_bytes());
            }
            nfsd_leave(&n2);
            drop(n2);

            nfsd_leave(&n);
            drop(n);
            drop((udp, so));
            abort(&c);
            assert_eq!(sys_close(fx.user, fd), Ok(()));
        }

        /// More datagrams than a pass takes: the pass ends with the socket marked, and the next
        /// takes the rest.
        #[test]
        fn a_pass_takes_a_socketful_of_datagrams() {
            let fx = server();
            let fd = bound(&fx, SOCK_DGRAM, PORT);
            assert_eq!(addsock(&fx, fd, None), Ok(()));
            let so = sock_of(&fx, fd);
            let udp = record(&so);
            let c = client(&fx, SOCK_DGRAM, 700);
            let to = name(&lo_sin(PORT));
            let n = nfsd(&fx);
            nfsd_enter(&n);
            let mut frame = NfsdFrame::default();
            // A buffer that eight of them fill, as they are counted, and that holds more.
            let each = no_call().len() as u64 + sysdefs::net::mbuf::MSIZE as u64;
            {
                let _l = solock_shared(&so);
                assert_eq!(soreserve(&so, 4096, 8 * each), Ok(()));
            }
            for _ in 0..9 {
                send(&c, Some(&to), &no_call());
            }
            send(&c, Some(&to), &call(61, 1));
            pump(fx.lo);
            assert_eq!(nfsd_step(&n, fx.user, &PROCS, &mut frame), Ok(()));
            assert_eq!(SEEN.with(Cell::take), None);
            let marked = SLP_VALID | SLP_NEEDQ | SLP_DOREC;
            assert_eq!(udp.flag() & marked, marked);
            assert_eq!(udp.ns_sref.load(Ordering::Relaxed), 0);
            assert_eq!(nfsd_step(&n, fx.user, &PROCS, &mut frame), Ok(()));
            assert_eq!(SEEN.with(Cell::take), Some(700));
            assert_eq!(udp.flag() & marked, SLP_VALID);
            assert_eq!(udp.ns_rcv.update(|r| r.ns_rec.len()), 0);
            pump(fx.lo);
            assert_eq!(&recv(&c).expect("a reply")[..4], &61u32.to_be_bytes());

            nfsd_leave(&n);
            drop(n);
            drop((udp, so));
            abort(&c);
            assert_eq!(sys_close(fx.user, fd), Ok(()));
        }

        #[test]
        fn stream_records_are_answered_with_their_marks_to_the_connections_client() {
            let fx = server();
            let (lfd, l, c, afd) = accepted(&fx, 701);
            let acc = sock_of(&fx, afd);
            let peer = lo_sin(701);
            assert_eq!(addsock(&fx, afd, Some(&peer)), Ok(()));
            let slp = record(&acc);
            assert_eq!(slp.sotype(), SOCK_STREAM);
            assert!(slp.ns_nam.is_some());

            // Two records, the second in two fragments, cut across segments.
            let mut s = Vec::new();
            let r1 = call(21, 1);
            s.extend((0x8000_0000u32 | r1.len() as u32).to_be_bytes());
            s.extend(&r1);
            let r2 = call(22, 4);
            s.extend((10u32).to_be_bytes());
            s.extend(&r2[..10]);
            s.extend((0x8000_0000u32 | (r2.len() - 10) as u32).to_be_bytes());
            s.extend(&r2[10..]);
            // No Nagle on the client: both segments leave at once.
            let mut opt =
                crate::net::mbuf::m_get(M_WAIT, sysdefs::net::mbuf::MT_SOOPTS).expect("an mbuf");
            set_mtod_one(&mut opt);
            assert_eq!(
                sosetopt(
                    &c,
                    fx.user,
                    sysdefs::netinet::in_::IPPROTO_TCP,
                    sysdefs::netinet::tcp::TCP_NODELAY,
                    Some(&mut opt)
                ),
                Ok(())
            );
            send(&c, None, &s[..7]);
            send(&c, None, &s[7..]);
            for _ in 0..4 {
                pump(fx.lo);
            }
            nfsrv_rcv(&acc, &slp, sysdefs::net::mbuf::M_DONTWAIT);

            let n = nfsd(&fx);
            nfsd_enter(&n);
            let mut frame = NfsdFrame::default();
            assert_eq!(nfsd_step(&n, fx.user, &PROCS, &mut frame), Ok(()));
            // The connection's client, as the address the procedure sees.
            assert_eq!(SEEN.with(Cell::take), Some(701));
            assert!(frame.cur.is_some());
            assert_eq!(nfsd_step(&n, fx.user, &PROCS, &mut frame), Ok(()));
            assert_eq!(SEEN.with(Cell::take), Some(701));
            assert!(frame.cur.is_none());
            for _ in 0..3 {
                pump(fx.lo);
            }
            let got = recv(&c).expect("the replies");
            // Records that are no request, then one that is: served in the pass that finds
            // them, and none stays.
            let mut s = Vec::new();
            for b in (0..20).map(|_| no_call()).chain([call(23, 1)]) {
                s.extend((0x8000_0000u32 | b.len() as u32).to_be_bytes());
                s.extend(&b);
            }
            send(&c, None, &s);
            for _ in 0..4 {
                pump(fx.lo);
            }
            nfsrv_rcv(&acc, &slp, sysdefs::net::mbuf::M_DONTWAIT);
            assert_eq!(nfsd_step(&n, fx.user, &PROCS, &mut frame), Ok(()));
            assert_eq!(SEEN.with(Cell::take), Some(701));
            assert!(frame.cur.is_none() && frame.nd.is_none());
            assert_eq!(slp.ns_rcv.update(|r| r.ns_rec.len()), 0);
            assert_eq!(slp.ns_sref.load(Ordering::Relaxed), 0);
            for _ in 0..3 {
                pump(fx.lo);
            }
            let r = recv(&c).expect("the reply");
            assert_eq!(&r[4..8], &23u32.to_be_bytes());
            // Two records, each with its mark (last fragment) and the procedure's word.
            let len1 = u32::from_be_bytes(got[..4].try_into().unwrap());
            assert_ne!(len1 & 0x8000_0000, 0);
            let len1 = (len1 & 0x7fff_ffff) as usize;
            assert_eq!(&got[4..8], &21u32.to_be_bytes());
            assert_eq!(&got[4 + len1 - 4..4 + len1], &1u32.to_be_bytes());
            let rest = &got[4 + len1..];
            assert_eq!(&rest[4..8], &22u32.to_be_bytes());
            assert_eq!(&rest[rest.len() - 4..], &4u32.to_be_bytes());

            // The client goes (a reset); the last nfsd out zaps the connection.
            abort(&c);
            for _ in 0..3 {
                pump(fx.lo);
            }
            nfsd_leave(&n);
            drop(n);
            assert_eq!(slp.flag(), 0);
            drop((slp, acc));
            assert_eq!(sys_close(fx.user, afd), Ok(()));
            drop(l);
            assert_eq!(sys_close(fx.user, lfd), Ok(()));
        }

        /// Whether the socket of record `slp` serves.
        fn serves(slp: &NfssvcSockRef<G>) -> bool {
            slp.flag() & SLP_VALID != 0
        }

        #[test]
        fn a_connection_past_the_limit_takes_the_place_of_the_idlest() {
            let fx = server();
            let fds: Vec<i32> = (0..6)
                .map(|i| bound(&fx, SOCK_STREAM, PORT + 10 + i))
                .collect();
            let add = |i: usize| -> NfssvcSockRef<G> {
                assert_eq!(addsock(&fx, fds[i], None), Ok(()));
                record(&sock_of(&fx, fds[i]))
            };
            // A quarter of twelve files.
            crate::testutil::set_test_maxfiles(12);
            assert_eq!(max_streams::<G>(), 3);
            let (a, b, c) = (add(0), add(1), add(2));
            a.ns_used.store(7, Ordering::Relaxed);
            b.ns_used.store(3, Ordering::Relaxed);
            assert!(serves(&a) && serves(&b) && serves(&c));
            // The one that has asked for nothing goes first, though it came last.
            let d = add(3);
            assert_eq!(streams::<G>(), 3);
            assert!(serves(&a) && serves(&b) && !serves(&c) && serves(&d));
            // Then the one whose last request is the oldest.
            d.ns_used.store(9, Ordering::Relaxed);
            let e = add(4);
            assert_eq!(streams::<G>(), 3);
            assert!(serves(&a) && !serves(&b) && serves(&d) && serves(&e));
            // One an nfsd serves is never dropped: with all three served the newest is refused.
            for s in [&a, &d, &e] {
                s.ns_sref.fetch_add(1, Ordering::Relaxed);
            }
            assert_eq!(addsock(&fx, fds[5], None), Err(Errno::ENFILE));
            assert!(serves(&a) && serves(&d) && serves(&e));
            for s in [&a, &d, &e] {
                s.ns_sref.fetch_sub(1, Ordering::Relaxed);
            }
            // The datagram socket is no connection: it is added past the limit.
            let udp = bound(&fx, SOCK_DGRAM, PORT);
            assert_eq!(addsock(&fx, udp, None), Ok(()));
            assert_eq!(streams::<G>(), 3);

            let n = nfsd(&fx);
            nfsd_enter(&n);
            nfsd_leave(&n);
            drop((a, b, c, d, e));
            crate::testutil::set_test_maxfiles(4096);
            for fd in fds.into_iter().chain([udp]) {
                assert_eq!(sys_close(fx.user, fd), Ok(()));
            }
        }

        #[test]
        fn an_unfinished_record_is_dropped_while_the_mbufs_are_short() {
            let fx = server();
            let fds: Vec<i32> = (0..4)
                .map(|i| bound(&fx, SOCK_STREAM, PORT + 10 + i))
                .collect();
            let slps: Vec<NfssvcSockRef<G>> = fds
                .iter()
                .map(|fd| {
                    assert_eq!(addsock(&fx, *fd, None), Ok(()));
                    record(&sock_of(&fx, *fd))
                })
                .collect();
            // Three hold the beginning of a record, one of them for a moment only; the idlest,
            // the last, holds nothing.
            for (s, used) in slps.iter().zip([5, 2, 1, 0]) {
                s.ns_used.store(used, Ordering::Relaxed);
            }
            let long_ago = getuptime() - STALLED;
            slps[0]
                .ns_rcv
                .update(|r| (r.ns_cc, r.since) = (4, long_ago));
            slps[1]
                .ns_rcv
                .update(|r| (r.ns_fraglen, r.since) = (4, long_ago));
            slps[2]
                .ns_rcv
                .update(|r| (r.ns_cc, r.since) = (4, getuptime()));
            let left = || slps.iter().map(serves).collect::<Vec<bool>>();

            // Nothing goes while there are mbufs.
            let timer = &vfs::<G>().nfsrv.nfsrv_timer;
            assert!(timer.del(), "armed with the first connection");
            nfsrv_timo::<G>(ptr::null_mut());
            assert_eq!(left(), [true; 4]);
            while_short(|| {
                // An nfsd serves the first.
                slps[0].ns_sref.fetch_add(1, Ordering::Relaxed);
                nfsrv_timo::<G>(ptr::null_mut());
                assert_eq!(left(), [true, false, true, true]);
                slps[0].ns_sref.fetch_sub(1, Ordering::Relaxed);
                nfsrv_timo::<G>(ptr::null_mut());
                assert_eq!(left(), [false, false, true, true]);
            });
            // It looks again while there is a connection.
            assert!(timer.pending());
            let n = nfsd(&fx);
            nfsd_enter(&n);
            nfsd_leave(&n);
            assert!(timer.del());
            nfsrv_timo::<G>(ptr::null_mut());
            assert!(!timer.pending());
            drop((n, slps));
            for fd in fds {
                assert_eq!(sys_close(fx.user, fd), Ok(()));
            }
        }

        /// Runs `f` with the mbufs over their limit.
        fn while_short(f: impl FnOnce()) {
            // Something to be over with: a test that sends nothing holds no mbuf.
            let mut held = m_gethdr(M_WAIT, MT_DATA).expect("an mbuf");
            mclget(&mut held, M_WAIT);
            let limit = crate::net::mbuf::nmbclust();
            crate::net::mbuf::nmbclust_update(1).expect("a limit");
            assert!(sbchecklowmem());
            f();
            crate::net::mbuf::nmbclust_update(limit).expect("the limit");
            assert!(!sbchecklowmem());
        }

        #[test]
        fn one_look_at_the_mbufs_ends_no_more_than_its_share() {
            let fx = server();
            let some = RELIEF_MAX as usize + 6;
            let slps: Vec<NfssvcSockRef<G>> = (0..some)
                .map(|i| {
                    let fd = bound(&fx, SOCK_STREAM, PORT + 10 + i as u16);
                    assert_eq!(addsock(&fx, fd, None), Ok(()));
                    let slp = record(&sock_of(&fx, fd));
                    // As nfsd(8) does.
                    assert_eq!(sys_close(fx.user, fd), Ok(()));
                    slp
                })
                .collect();
            let long_ago = getuptime() - STALLED;
            for s in &slps {
                s.ns_rcv.update(|r| (r.ns_cc, r.since) = (4, long_ago));
            }
            let left = || slps.iter().filter(|s| serves(s)).count();
            while_short(|| {
                let start = std::time::Instant::now();
                nfsrv_timo::<G>(ptr::null_mut());
                std::println!("{RELIEF_MAX} connections ended in {:?}", start.elapsed());
                assert_eq!(left(), 6);
                nfsrv_timo::<G>(ptr::null_mut());
                assert_eq!(left(), 0);
            });
            let n = nfsd(&fx);
            nfsd_enter(&n);
            nfsd_leave(&n);
        }

        /// Sends from `acc` until neither its buffer nor its client's, which reads nothing,
        /// has room for four bytes more; the bytes sent.
        fn fill(fx: &Fixture, acc: &SocketRef<G>) -> usize {
            let mut bytes = 0;
            let put = |len: u32| {
                let mut m = m_gethdr(M_WAIT, MT_DATA).expect("an mbuf");
                if len > 4 {
                    mclget(&mut m, M_WAIT);
                }
                m.m_len().set(len);
                m.m_pkthdr().len.set(len as i32);
                m.data_mut().expect("room").fill(0);
                sosend(acc, None, None, Some(m), None, MSG_DONTWAIT)
            };
            for _ in 0..64 {
                let mut sent = 0;
                while put(2048).is_ok() {
                    sent += 2048;
                }
                bytes += sent;
                if sent == 0 {
                    while put(4).is_ok() {
                        bytes += 4;
                    }
                    return bytes;
                }
                for _ in 0..4 {
                    pump(fx.lo);
                }
            }
            panic!("the client's window never closed");
        }

        #[test]
        fn a_dropped_connection_gives_back_what_its_client_never_read() {
            let fx = server();
            let (lfd, l, c, afd) = accepted(&fx, 702);
            let acc = sock_of(&fx, afd);
            assert_eq!(addsock(&fx, afd, Some(&lo_sin(702))), Ok(()));
            let slp = record(&acc);
            fill(&fx, &acc);
            let full = MBUFPL.nout();
            assert!(drop_idlest::<G>(false));
            assert!(!serves(&slp));
            // nfsd(8) has closed its descriptor long ago.
            assert_eq!(sys_close(fx.user, afd), Ok(()));
            assert!(
                !acc.has_pcb(),
                "TCP keeps the connection for its client to read"
            );
            drop((slp, acc));
            for _ in 0..4 {
                pump(fx.lo);
            }
            assert_eq!(c.error(), Some(Errno::ECONNRESET));
            let left = MBUFPL.nout();
            assert!(left + 20 < full, "{left} mbufs of {full} left");

            abort(&c);
            drop(l);
            assert_eq!(sys_close(fx.user, lfd), Ok(()));
        }

        /// The server's end of a connection.
        struct Conn {
            c: SocketRef<G>,
            afd: i32,
            acc: SocketRef<G>,
            slp: NfssvcSockRef<G>,
        }

        /// A connection from `port` that the server serves, its client's requests `ask` sent
        /// and, when `full`, its buffers filled with bytes (how many) that the client does not
        /// read.
        fn conn(fx: &Fixture, lfd: i32, port: u16, ask: &[u8], full: bool) -> (Conn, usize) {
            let (c, afd) = connected(fx, lfd, port);
            let acc = sock_of(fx, afd);
            assert_eq!(addsock(fx, afd, Some(&lo_sin(port))), Ok(()));
            let slp = record(&acc);
            send(&c, None, ask);
            for _ in 0..4 {
                pump(fx.lo);
            }
            let junk = if full { fill(fx, &acc) } else { 0 };
            (Conn { c, afd, acc, slp }, junk)
        }

        impl Conn {
            /// The client gone with a reset, the server's descriptor closed.
            fn end(self, fx: &Fixture) {
                abort(&self.c);
                for _ in 0..3 {
                    pump(fx.lo);
                }
                drop((self.c, self.acc, self.slp));
                assert_eq!(sys_close(fx.user, self.afd), Ok(()));
            }
        }

        /// The bytes of the replies that wait on all the connections.
        fn queued() -> usize {
            vfs::<G>().nfsrv.nfsrv_queued.load(Ordering::Relaxed)
        }

        /// The xids of the records in `s`, whole ones only.
        fn xids(mut s: &[u8]) -> Vec<u32> {
            let word = |b: &[u8]| u32::from_be_bytes([b[0], b[1], b[2], b[3]]);
            let mut v = Vec::new();
            while !s.is_empty() {
                let mark = word(s);
                assert!(mark & 0x8000_0000 != 0, "a mark: {mark:#x}");
                let len = (mark & 0x7fff_ffff) as usize;
                v.push(word(&s[4..]));
                s = &s[4 + len..];
            }
            v
        }

        #[test]
        fn no_nfsd_waits_for_a_client_that_does_not_read() {
            let fx = server();
            let (lfd, l) = listening(&fx);
            let ask = [marked(21, READ), marked(22, 1), marked(23, READ)].concat();
            let (one, junk) = conn(&fx, lfd, 701, &ask, true);
            let (two, _) = conn(&fx, lfd, 702, &marked(31, 1), false);
            let n = nfsd(&fx);
            nfsd_enter(&n);
            let mut frame = NfsdFrame::default();
            let mut step = || {
                assert_eq!(nfsd_step(&n, fx.user, &PROCS, &mut frame), Ok(()));
                frame.cur.is_some()
            };

            // The first reply waits and its nfsd does not, nor does it take the next request.
            assert!(!step());
            assert_eq!(SEEN.with(Cell::take), Some(701));
            assert!(serves(&one.slp) && one.slp.need() as usize > DATA);
            assert_eq!(one.slp.ns_solock.load(Ordering::Relaxed), 0);
            assert_eq!(one.slp.ns_sref.load(Ordering::Relaxed), 0);
            assert_eq!(one.slp.ns_rcv.update(|r| r.ns_rec.len()), 2);
            assert!(one.acc.so_snd.has_flags(SB_UPCALL));
            assert!(queued() > DATA);

            // The other connection is served meanwhile.
            while step() {}
            assert_eq!(SEEN.with(Cell::take), Some(702));
            for _ in 0..4 {
                pump(fx.lo);
            }
            assert_eq!(xids(&recv(&two.c).expect("a reply")), [31]);

            // More requests, and a client that reads a little at a time: no nfsd is told until
            // the whole reply fits.
            send(&one.c, None, &marked(24, 1));
            for _ in 0..4 {
                pump(fx.lo);
            }
            assert_eq!(one.slp.flag() & (SLP_DOREC | SLP_ROOM), 0);
            let mut got = Vec::new();
            let mut reads = 0;
            while one.slp.flag() & SLP_ROOM == 0 {
                assert!(!reply_fits(&one.acc, one.slp.need()));
                assert_eq!(one.slp.flag() & SLP_DOREC, 0);
                got.extend(recv_some(&one.c, 2048).unwrap_or_default());
                for _ in 0..2 {
                    pump(fx.lo);
                }
                reads += 1;
                assert!(reads < 200, "no room is ever told");
            }
            assert!(reads > 2, "told at once");
            assert!(reply_fits(&one.acc, one.slp.need()));
            assert!(one.slp.flag() & SLP_DOREC != 0);

            // It reads on, and gets every reply, whole and in order.
            let mut more = false;
            for _ in 0..200 {
                while more || one.slp.flag() & SLP_DOREC != 0 {
                    more = step();
                }
                got.extend(recv_some(&one.c, 4096).unwrap_or_default());
                pump(fx.lo);
            }
            assert_eq!(xids(&got[junk..]), [21, 22, 23, 24]);
            assert_eq!((one.slp.need(), queued()), (0, 0));
            assert!(!one.acc.so_snd.has_flags(SB_UPCALL));
            assert!(serves(&one.slp));

            nfsd_leave(&n);
            one.end(&fx);
            two.end(&fx);
            drop(l);
            assert_eq!(sys_close(fx.user, lfd), Ok(()));
        }

        #[test]
        fn past_the_total_the_connection_that_waits_longest_is_dropped() {
            let fx = server();
            let (lfd, l) = listening(&fx);
            let (one, _) = conn(&fx, lfd, 701, &marked(21, READ), true);
            let (two, _) = conn(&fx, lfd, 702, &marked(31, READ), true);
            let n = nfsd(&fx);
            nfsd_enter(&n);
            let mut frame = NfsdFrame::default();
            assert_eq!(nfsd_step(&n, fx.user, &PROCS, &mut frame), Ok(()));
            let held = queued();
            assert!(held > DATA && held <= QUEUED_MAX);
            // The first of the list has taken a reply since the second one began to wait.
            one.slp.ns_since.fetch_add(5, Ordering::Relaxed);
            assert_eq!(nfsd_step(&n, fx.user, &PROCS, &mut frame), Ok(()));
            assert!(serves(&one.slp) && !serves(&two.slp));
            assert_eq!((queued(), two.slp.need()), (held, 0));
            assert_eq!(two.slp.ns_sref.load(Ordering::Relaxed), 0);
            // Its client is told, and nothing it did not read stays.
            assert_eq!(sys_close(fx.user, two.afd), Ok(()));
            assert!(!two.acc.has_pcb());
            for _ in 0..4 {
                pump(fx.lo);
            }
            assert_eq!(two.c.error(), Some(Errno::ECONNRESET));
            abort(&two.c);

            // The end of the last nfsd frees what still waits, once.
            nfsd_leave(&n);
            assert!(!serves(&one.slp));
            assert_eq!(queued(), 0);
            one.end(&fx);
            drop(l);
            assert_eq!(sys_close(fx.user, lfd), Ok(()));
        }

        #[test]
        fn a_client_that_goes_while_its_reply_waits_leaves_nothing() {
            let fx = server();
            let (lfd, l) = listening(&fx);
            let (one, _) = conn(&fx, lfd, 701, &marked(21, READ), true);
            let (n, other) = (nfsd(&fx), nfsd(&fx));
            nfsd_enter(&n);
            nfsd_enter(&other);
            let mut frame = NfsdFrame::default();
            assert_eq!(nfsd_step(&n, fx.user, &PROCS, &mut frame), Ok(()));
            assert!(queued() > DATA);

            // Its reset is told to an nfsd that sleeps, which a signal ends before it runs:
            // the socket is the next one's.
            other.nfsd_flag.fetch_or(NFSD_WAITING, Ordering::Relaxed);
            abort(&one.c);
            for _ in 0..3 {
                pump(fx.lo);
            }
            assert!(other.nfsd_slp.update(|s| s.is_some()));
            assert_eq!(one.slp.ns_sref.load(Ordering::Relaxed), 1);
            nfsd_leave(&other);
            assert_eq!(one.slp.ns_sref.load(Ordering::Relaxed), 0);
            assert!(one.slp.flag() & SLP_DOREC != 0);

            assert_eq!(nfsd_step(&n, fx.user, &PROCS, &mut frame), Ok(()));
            assert!(!serves(&one.slp));
            assert_eq!((queued(), one.slp.need()), (0, 0));
            nfsd_leave(&n);
            drop((one.acc, one.slp, one.c));
            assert_eq!(sys_close(fx.user, one.afd), Ok(()));
            drop(l);
            assert_eq!(sys_close(fx.user, lfd), Ok(()));
        }

        #[test]
        fn while_the_mbufs_are_short_a_client_that_takes_its_replies_is_spared() {
            let fx = server();
            let (lfd, l) = listening(&fx);
            let (honest, _) = conn(&fx, lfd, 701, &marked(21, READ), false);
            let ask: Vec<u8> = (31..35).flat_map(|x| marked(x, READ)).collect();
            let (holder, _) = conn(&fx, lfd, 702, &ask, false);
            let both = [&honest, &holder];
            let n = nfsd(&fx);
            nfsd_enter(&n);
            let mut frame = NfsdFrame::default();
            // Every request that can be taken is served.
            let mut serve = || {
                while both.iter().any(|s| s.slp.flag() & SLP_DOREC != 0) || frame.cur.is_some() {
                    assert_eq!(nfsd_step(&n, fx.user, &PROCS, &mut frame), Ok(()));
                }
            };
            let look = || while_short(|| nfsrv_timo::<G>(ptr::null_mut()));

            // The replies of both are in flight, some of the second one's wait for room.
            serve();
            assert!(honest.acc.so_snd.cc() > DATA as u64 && holder.slp.need() != 0);
            look();
            assert!(both.iter().all(|s| serves(&s.slp)));

            // The first client reads, the second one does not: its window closes.
            let mut got = Vec::new();
            for _ in 0..50 {
                pump(fx.lo);
                got.extend(recv(&honest.c).unwrap_or_default());
                serve();
            }
            assert_eq!(honest.acc.so_snd.cc(), 0);
            assert!(holder.slp.need() != 0);
            look();
            assert!(both.iter().all(|s| serves(&s.slp)));

            // Ten seconds later the first is the idlest, and has a reply in flight again.
            for s in both {
                s.slp.ns_rep.update(|r| r.since -= STALLED);
            }
            send(&honest.c, None, &marked(22, READ));
            for _ in 0..4 {
                pump(fx.lo);
            }
            serve();
            assert!(honest.acc.so_snd.cc() > DATA as u64);
            honest.slp.ns_used.store(1, Ordering::Relaxed);
            holder.slp.ns_used.store(2, Ordering::Relaxed);
            look();
            assert!(serves(&honest.slp) && !serves(&holder.slp));
            assert_eq!(queued(), 0);
            for _ in 0..50 {
                pump(fx.lo);
                got.extend(recv(&honest.c).unwrap_or_default());
            }
            assert_eq!(xids(&got), [21, 22]);

            nfsd_leave(&n);
            honest.end(&fx);
            holder.end(&fx);
            drop(l);
            assert_eq!(sys_close(fx.user, lfd), Ok(()));
        }

        /// `b` as a reply, a short one.
        fn packet(b: &[u8]) -> MbufBox {
            let mut m = m_gethdr(M_WAIT, MT_DATA).expect("an mbuf");
            m.m_len().set(b.len() as u32);
            m.m_pkthdr().len.set(b.len() as i32);
            m.data_mut().expect("room").copy_from_slice(b);
            m
        }

        #[test]
        fn a_reply_that_fits_does_not_pass_one_that_waits() {
            let fx = server();
            let (lfd, l) = listening(&fx);
            let (one, junk) = conn(&fx, lfd, 701, &marked(21, READ), true);
            let (slp, acc) = (&one.slp, &one.acc);
            let n = nfsd(&fx);
            nfsd_enter(&n);
            let mut frame = NfsdFrame::default();
            assert_eq!(nfsd_step(&n, fx.user, &PROCS, &mut frame), Ok(()));
            let need = slp.need();
            assert!(need as usize > DATA);

            // The client reads until a short reply has room and the one that waits has none.
            let b = marked(99, 1);
            let mut got = Vec::new();
            for _ in 0..200 {
                if acc.so_snd.space_unlocked() >= b.len() as i64 {
                    break;
                }
                got.extend(recv_some(&one.c, 2048).unwrap_or_default());
                for _ in 0..2 {
                    pump(fx.lo);
                }
            }
            assert!(acc.so_snd.space_unlocked() >= b.len() as i64 && !reply_fits(acc, need));

            // Another nfsd, which had its request before the first reply waited, ends it now.
            nfs_sndlock::<G>(&slp.ns_solock, None).expect("the send lock");
            assert_eq!(send_in_order(slp, acc, packet(&b)), Ok(()));
            nfs_sndunlock(&slp.ns_solock);
            assert_eq!(slp.need(), need);

            for _ in 0..200 {
                while slp.flag() & SLP_DOREC != 0 || frame.cur.is_some() {
                    assert_eq!(nfsd_step(&n, fx.user, &PROCS, &mut frame), Ok(()));
                }
                got.extend(recv(&one.c).unwrap_or_default());
                pump(fx.lo);
            }
            assert_eq!(xids(&got[junk..]), [21, 99]);
            assert_eq!((slp.need(), queued()), (0, 0));
            nfsd_leave(&n);
            one.end(&fx);
            drop(l);
            assert_eq!(sys_close(fx.user, lfd), Ok(()));
        }

        #[test]
        fn a_reply_refused_for_room_keeps_its_place() {
            let fx = server();
            let (lfd, l) = listening(&fx);
            let ask = [marked(21, READ), marked(22, 1)].concat();
            let (one, junk) = conn(&fx, lfd, 701, &ask, true);
            let (slp, acc) = (&one.slp, &one.acc);
            let n = nfsd(&fx);
            nfsd_enter(&n);
            let mut frame = NfsdFrame::default();
            assert_eq!(nfsd_step(&n, fx.user, &PROCS, &mut frame), Ok(()));
            let b = marked(99, 1);
            queue_reply(slp, packet(&b));
            slp.ns_since.fetch_sub(5, Ordering::Relaxed);
            let (need, held, since) = (slp.need(), queued(), slp.ns_since.load(Ordering::Relaxed));

            // No room, then a buffer smaller than the reply: it comes back whole.
            let m = unqueue_reply(slp).expect("the first");
            assert_eq!(slp.need() as usize, b.len());
            let Ok(Some(m)) = send_now(slp, acc, m) else {
                panic!("sent without room");
            };
            acc.so_snd.lock().sbreserve(16384).expect("reserve");
            let Ok(Some(m)) = send_now(slp, acc, m) else {
                panic!("sent in a buffer smaller than it");
            };
            assert_eq!(pktlen(&m), need);
            requeue_reply(slp, m, since);
            assert_eq!((slp.need(), queued()), (need, held));
            assert_eq!(slp.ns_since.load(Ordering::Relaxed), since);

            // No nfsd is told while such a buffer holds a byte.
            assert!(acc.so_snd.cc() != 0 && !reply_fits(acc, need));
            nfsrv_rcv(acc, slp, sysdefs::net::mbuf::M_DONTWAIT);
            assert_eq!(slp.flag() & (SLP_ROOM | SLP_DOREC), 0);

            let mut got = Vec::new();
            for _ in 0..200 {
                while slp.flag() & SLP_DOREC != 0 || frame.cur.is_some() {
                    assert_eq!(nfsd_step(&n, fx.user, &PROCS, &mut frame), Ok(()));
                }
                got.extend(recv(&one.c).unwrap_or_default());
                pump(fx.lo);
            }
            assert_eq!(xids(&got[junk..]), [21, 99, 22]);
            assert_eq!((slp.need(), queued()), (0, 0));
            nfsd_leave(&n);
            one.end(&fx);
            drop(l);
            assert_eq!(sys_close(fx.user, lfd), Ok(()));
        }

        #[test]
        fn a_reply_no_buffer_can_hold_ends_its_connection() {
            let fx = server();
            let (lfd, l) = listening(&fx);
            let (one, _) = conn(&fx, lfd, 701, &marked(21, READ), false);
            one.acc.so_snd.lock().sbreserve(16384).expect("reserve");
            // `sb_max` lowered since the connection was added.
            let max = SB_MAX_VAR.swap(16384, Ordering::Relaxed);
            let n = nfsd(&fx);
            nfsd_enter(&n);
            let mut frame = NfsdFrame::default();
            let res = nfsd_step(&n, fx.user, &PROCS, &mut frame);
            SB_MAX_VAR.store(max, Ordering::Relaxed);
            assert_eq!(res, Ok(()));
            assert!(!serves(&one.slp));
            assert_eq!((queued(), one.slp.need()), (0, 0));
            nfsd_leave(&n);
            one.end(&fx);
            drop(l);
            assert_eq!(sys_close(fx.user, lfd), Ok(()));
        }

        #[test]
        fn a_reply_longer_than_a_buffer_made_smaller_is_sent() {
            let fx = server();
            let (lfd, l) = listening(&fx);
            let (one, _) = conn(&fx, lfd, 701, &marked(21, READ), false);
            // What `tcp_update_sndspace` leaves while the mbufs are short.
            one.acc.so_snd.lock().sbreserve(16384).expect("reserve");
            let n = nfsd(&fx);
            nfsd_enter(&n);
            let mut frame = NfsdFrame::default();
            assert_eq!(nfsd_step(&n, fx.user, &PROCS, &mut frame), Ok(()));
            assert_eq!((queued(), one.slp.need()), (0, 0));
            let mut got = Vec::new();
            for _ in 0..50 {
                pump(fx.lo);
                got.extend(recv(&one.c).unwrap_or_default());
            }
            assert_eq!(xids(&got), [21]);
            nfsd_leave(&n);
            one.end(&fx);
            drop(l);
            assert_eq!(sys_close(fx.user, lfd), Ok(()));
        }

        #[test]
        fn nfssvc_refuses_as_the_c_refuses() {
            let fx = server();
            // Not the super user: EPERM, before anything else.
            let user = fx.user;
            let mut c = crate::proc::cred::Ucred::new();
            c.cr_uid.set(1000);
            let root = user.set_cred(crate::proc::cred::CredRef::new(c));
            assert_eq!(
                sys_nfssvc(user, NFSSVC_ADDSOCK, UARGS, &PROCS),
                Err(Errno::EPERM)
            );
            assert_eq!(sys_nfssvc(user, 0x10, UARGS, &PROCS), Err(Errno::EPERM));
            drop(user.set_cred(root.expect("root's credential")));
            // An unknown flag; unreadable arguments; a descriptor that is no socket.
            assert_eq!(sys_nfssvc(user, 0x10, UARGS, &PROCS), Err(Errno::EINVAL));
            assert_eq!(
                sys_nfssvc(user, NFSSVC_ADDSOCK, 8, &PROCS),
                Err(Errno::EFAULT)
            );
            assert_eq!(sys_nfssvc(user, NFSSVC_NFSD, 8, &PROCS), Err(Errno::EFAULT));
            UserPtr::<NfsdArgs>::new(UARGS)
                .copyout(&NfsdArgs {
                    sock: 40,
                    ..NfsdArgs::default()
                })
                .expect("user memory");
            assert_eq!(
                sys_nfssvc(user, NFSSVC_ADDSOCK, UARGS, &PROCS),
                Err(Errno::EBADF)
            );
            // A name longer than a sockaddr may be (sockargs' UCHAR_MAX): EINVAL.
            let fd = bound(&fx, SOCK_STREAM, PORT + 2);
            let a = NfsdArgs {
                sock: fd,
                name: UNAME,
                namelen: 256,
                ..NfsdArgs::default()
            };
            UserPtr::<NfsdArgs>::new(UARGS)
                .copyout(&a)
                .expect("user memory");
            assert_eq!(
                sys_nfssvc(user, NFSSVC_ADDSOCK, UARGS, &PROCS),
                Err(Errno::EINVAL)
            );
            assert_eq!(sys_close(fx.user, fd), Ok(()));
            // A socket that is neither a stream nor a datagram one (raw IP): EINVAL.
            let raw = sys_socket(
                fx.user,
                i32::from(AF_INET),
                sysdefs::net::socket::SOCK_RAW,
                255,
            )
            .expect("a raw socket");
            assert_eq!(addsock(&fx, raw, None), Err(Errno::EINVAL));
            assert_eq!(sys_close(fx.user, raw), Ok(()));
        }

        #[test]
        fn checknam_wants_an_inet_address_on_a_reserved_port() {
            let _fx = server();
            assert!(!nfssvc_checknam(None));
            assert!(nfssvc_checknam(Some(&name(&lo_sin(1023)))));
            assert!(!nfssvc_checknam(Some(&name(&lo_sin(1024)))));
            let mut sin = lo_sin(700);
            sin.sin_family = 0;
            assert!(!nfssvc_checknam(Some(&name(&sin))));
        }
    }
}
/* </TESTS> */
