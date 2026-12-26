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
//! `PF_KEY`'s messages about security associations (the SA half of `net/pfkeyv2.c`): the
//! requests that reserve, add, change, read, delete, flush, dump and bundle them, over the SA
//! database (`ip_ipsp.rs`). [`pfkeyv2_dosend`](super::pfkeyv2) hands each its parsed message
//! and sends what it leaves in the [`Reply`]. The dump of `sysctl(2)` walks the same list of
//! what a message tells ([`pfkeyv2_sysctl_walker`]), and [`pfkeyv2_expire`] tells key
//! management of an SA whose lifetime ran out.
//!
//! Upstream: sys/net/pfkeyv2.h @ 3ce1f3f79392
//! Upstream: sys/net/pfkeyv2.c @ 3ce1f3f79392
//! LZ: sys/net/pfkeyv2.rs@e8249449d905
//!
//! Every function here that reads or changes an SA has the exclusive net lock, as the C's
//! `NET_LOCK()` around each: the SA database stays still from the lookup to the answer.
//!
//! What a handler takes for granted is what the parser checked: the extensions its message
//! type must have (`SADB_EXTS_REQUIRED_IN`), whole and of their length. One that is missing
//! all the same is `EINVAL`, where the C would read through `NULL`.
//!
//! ## Deviations
//! - The user's decision 68, each a row of docs/OPENBSD_BUGS.md:
//!   - The answer to a `SADB_GETSPI` says the SA is larval, which it is until its
//!     `SADB_UPDATE`. The C exports an SA of its own making, all zero but the SPI, which reads
//!     as mature (`pfkeyv2.c:1232-1237`; row 782).
//!   - A `SADB_DUMP` always ends with a message numbered 0: the last SA told, whatever the
//!     walk meets after it, or a message without extensions when there is none to tell. The C
//!     numbers the walk's last SA so, when it tells it (`:985-1001`; row 783).
//!   - A `SADB_UPDATE` that moves a mature SA to a destination where another SA has its SPI and
//!     its protocol is `EEXIST` and changes nothing; the C makes the two (`:1400-1410`; row
//!     785).
//!   - A `SADB_UPDATE` of a mature SA that was used already starts again its lifetimes counted
//!     from the first use, for what is left of them ([`tdb_update_timeouts`]); the C arms only
//!     the other two (`:1399`; row 581).
//!   - The tables of what may go out let the C's own answers out (rows 780 and 781:
//!     `pfkeyv2_parsemessage.rs`).
//! - A message that names a routing table that is no domain of its own is about the SAs and the
//!   flows of the domain the table belongs to, and an SA whose packets go on in such a table
//!   tells its end to that domain's sockets. The C keeps such an SA under the table's number,
//!   where no packet looks for it (`:1187-1193`), and tells its end to nobody there (`:2437`;
//!   row 966, by the user's decision of 2026-12-23 on it).
//! - The user's decision 70, each a row too:
//!   - The lifetimes counted from an SA's establishment run out when the two say, however often
//!     a `SADB_UPDATE` changes it: only those the message brings start again, for what is left
//!     of them. The C starts both whole at every update (`:1399`; row 878). So a message that
//!     brings a current lifetime without the time of the establishment, 0, leaves the SA's as
//!     it was, where the C stores the 0.
//!   - An SA added, or made mature, by a message that says when it was first used starts its
//!     lifetimes counted from that time ([`tdb_addtimeouts`]); the C never does (row 964).
//!   - The last SPI of a range that a `SADB_GETSPI` asks for is tried too (row 879).
//!   - A `SADB_DUMP` cut short by a want of memory is the `write(2)`'s `ENOMEM` or `ENOBUFS`,
//!     as that of any other message; the C answers it with the request echoed, which says
//!     nothing of the SAs that are missing (`:1728`; row 783).
//! - A new SA with a flow is refused with `ENOMEM` when there is no memory for the flow's
//!   masked addresses, which go back in the answer: the C masks them where they lie, in the
//!   message it read (`import_flow`), which is only lent here.
//!
//! Kept as the C, though a key manager can see it: no error says that a dump's messages found
//! the socket's receive buffer full (8,192 bytes unless `SO_RCVBUF` says more), which a reader
//! that writes the request and only then reads loses, the one numbered 0 among them (row 783);
//! an SA added without a source is not found by one (row 965).
//!
//! ## Redesign
//! - The arms of `pfkeyv2_dosend`'s `switch` are functions of the request, the routing domain
//!   it is about and the [`Reply`]; the net lock is a closure's ([`net_locked`]), so no path
//!   leaves with it held, and the references to the SAs found are given back inside it. The
//!   C takes the net lock once more at the end of every message for that (`:2106-2108`).
//! - The two copies of the sequence that makes an SA, `SADB_ADD`'s and the larval
//!   `SADB_UPDATE`'s, are [`new_sa`], which is told only which way round the identities are.
//!   The SA it gives up on frees itself, its keys and its references with it (`tdb_unref` on
//!   each of the C's error paths).
//! - The keys are lent from the message to the transform and copied once, into the SA's own
//!   `SaKey`; the [`Reply`], which starts as the request, loses its key extensions before the
//!   SA is on a table, so no path answers with them.
//! - `pfkeyv2_get`'s two lists of the same extensions, their sizes and then their bytes, are
//!   one, [`export_tdb`], run twice over an `ExtSink`; its callers get the message as an
//!   `ExtWriter`, whose buffer is the caller's and wipes itself (the C's `explicit_bzero` in
//!   each). [`GetSizer`] keeps the one size that the C's first list has of its own, a tag's.
//! - `struct dump_state` is the walk's closure, which holds each SA to tell back until the next
//!   one, so that the last is known when it is sent.
//! - The walker of the `sysctl(2)` copies a message out in one `copyout(9)`, header and
//!   extensions, where the C takes two: the process sees the same bytes, and after a fault
//!   the same error. It copies when the walk is done and the net lock free
//!   ([`pfkeyv2_dump_sadb`]); the C copies each message as it comes to its SA, and the pager
//!   lets the lock go when the copy faults on a page of a file, in the middle of the walk. It
//!   is `ENOMEM`, with nothing copied, when there are no pages for the buffer.
//! - `struct tdb *sa1`, an SA allocated to carry a `SADB_GETSPI`'s SPI into its answer, is the
//!   extension itself, written by hand.
//! - The bundle of `SADB_X_GRPSPIS` is `tdb_bundle` (`ip_ipsp.rs`), which gives back the
//!   references that the C leaks (docs/OPENBSD_BUGS.md row 585).

use core::sync::atomic::{AtomicI32, Ordering};

use hal::mem::explicit_bzero;
use hal::mem::kmbuf::KmBuf;
use hal::mem::malloc::M_NOWAIT;
use hal::mem::pod::view;
use hal::mem::pool::PoolArc;
use hal::sync::netlock::{NETLOCK, NetHeld, NetWriter};
use hal::sync::rwlock::Witness;
use hal::user::UserPtr;
use sysdefs::base::errno::Errno;
use sysdefs::net::pfkeyv2::{
    PF_KEY_V2, SADB_DUMP, SADB_EXPIRE, SADB_EXT_ADDRESS_DST, SADB_EXT_ADDRESS_SRC,
    SADB_EXT_IDENTITY_DST, SADB_EXT_IDENTITY_SRC, SADB_EXT_KEY_AUTH, SADB_EXT_KEY_ENCRYPT,
    SADB_EXT_LIFETIME_SOFT, SADB_EXT_SA, SADB_EXT_SENSITIVITY, SADB_EXT_SPIRANGE,
    SADB_SASTATE_LARVAL, SADB_SASTATE_MATURE, SADB_SATYPE_AH, SADB_SATYPE_ESP, SADB_SATYPE_UNSPEC,
    SADB_X_EXT_DST2, SADB_X_EXT_LOCAL_AUTH, SADB_X_EXT_REMOTE_AUTH, SADB_X_EXT_TAG,
    SADB_X_EXT_UDPENCAP, SADB_X_SATYPE_IPCOMP, SADB_X_SATYPE_IPIP, SADB_X_SATYPE_TCPSIGNATURE,
    SadbMsg, SadbSa,
};
use sysdefs::net::pfvar::PF_TAG_NAME_SIZE;
use sysdefs::netinet::in_::{IPPROTO_AH, IPPROTO_ESP, IPPROTO_IPCOMP, IPPROTO_IPIP, IPPROTO_TCP};
use sysdefs::netinet::ip_ipsp::{
    IPSP_IPSEC_USE, SockaddrUnion, TDBF_FIRSTUSE, TDBF_IFACE, TDBF_INVALID, TDBF_SOFT_FIRSTUSE,
    TDBF_SOFT_TIMER, TDBF_TIMER, XF_AH, XF_ESP, XF_IP4, XF_IPCOMP, XF_TCPSIGNATURE,
};

use super::pfkeyv2::{Mode, Pkpcb, Reply, pfkeyv2_next_seq, pfkeyv2_sendmessage};
use super::pfkeyv2_convert::{
    ExtSink, ExtSizer, ExtWriter, Flow, PfkeyBuf, export_address, export_counter, export_flow,
    export_identities, export_iface, export_key, export_lifetime, export_mtu, export_rdomain,
    export_replay, export_sa, export_satype, export_tag, export_tap, export_udpencap,
    import_address, import_flow, import_identities, import_iface, import_key, import_lifetime,
    import_rdomain, import_sa, import_tag, import_tap, import_udpencap, put, sunion_of,
};
use super::pfkeyv2_parsemessage::{
    AddrSlot, AddressExt, BITMAP_X_FLOW, Headers, KeySlot, LifetimeSlot, ProtocolSlot, SaSlot,
};
use super::pfkeyv2_spd::pfkeyv2_policy_flush;
use crate::assert::kpanic;
use crate::net::rtable::rtable_l2;
use crate::netinet::ip_ipsp::{
    IpsecInit, Tdb, gettdb, puttdb, reserve_spi, tdb_addtimeouts, tdb_alloc, tdb_bundle,
    tdb_delete, tdb_init, tdb_onext, tdb_readdress, tdb_update_timeouts, tdb_walk,
};
use crate::netinet::ip_spd::spd_table_walk;
use crate::netinet::ipsec_input::{AH_ENABLE, ESP_ENABLE, IPCOMP_ENABLE};
use crate::netinet::ipsec_output::UDPENCAP_ENABLE;
use crate::proc::ProcGlue;
use crate::vm::km::request_pages;

/// The lifetimes a request sets, in the C's order.
const LIFETIMES: [LifetimeSlot; 3] = [
    LifetimeSlot::Current,
    LifetimeSlot::Soft,
    LifetimeSlot::Hard,
];

/// The size of [`pfkeyv2_get`]'s buffer: [`ExtSizer`]'s, but a tag counts as one of the
/// longest name whatever its own (`pfkeyv2.c:838`). The `sysctl(2)` that asks how much room a
/// dump needs is told this one.
struct GetSizer(ExtSizer);

impl ExtSink for GetSizer {
    fn ext(&mut self, t: u16, fixed: &[u8], tail: &[&[u8]]) -> Result<(), Errno> {
        if t == SADB_X_EXT_TAG {
            return self.0.ext(t, fixed, &[&[0; PF_TAG_NAME_SIZE]]);
        }
        self.0.ext(t, fixed, tail)
    }
}

/// The buffer `net.key.sadb_dump` begins with: some two hundred SAs.
const SADB_DUMP_ROOM: usize = 64 * 1024;

/// `struct pfkeyv2_sysctl_walk`: how far the dump that a `sysctl(2)` asked for got.
#[allow(
    clippy::struct_field_names,
    reason = "the fields keep the C struct pfkeyv2_sysctl_walk's w_* names so the C can be grepped"
)]
pub(crate) struct SysctlWalk {
    /// `w_where`: the user address that the next message goes to; 0 to count alone.
    pub w_where: usize,
    /// `w_len`: the room left there; without one, the room the messages need so far.
    pub w_len: usize,
    /// `w_satype`: the type of the SAs wanted, `SADB_SATYPE_UNSPEC` for every one.
    pub w_satype: u8,
}

impl SysctlWalk {
    /// The next message copied out whole, or `ENOMEM` and nothing written when the room left
    /// is less.
    pub(super) fn copyout(&mut self, message: &[u8]) -> Result<(), Errno> {
        let left = self.w_len.checked_sub(message.len()).ok_or(Errno::ENOMEM)?;
        UserPtr::<u8>::new(self.w_where).copyout_slice(message)?;
        self.w_where += message.len();
        self.w_len = left;
        Ok(())
    }
}

/// The messages of `net.key.sadb_dump`, wiped when it goes.
struct DumpBuf(KmBuf);

impl Drop for DumpBuf {
    fn drop(&mut self) {
        explicit_bzero(&mut self.0);
    }
}

/// `tdb_walk(rdomain, pfkeyv2_sysctl_walker, w)` with the net lock: `net.key.sadb_dump`'s
/// messages at the process's address, or the room they need. They wait in a buffer of the
/// kernel's, wiped when it goes, until the lock is free: a copy that faults on a page of a file
/// may not hold it. The buffer is no longer than the process's room, and grows, with the walk
/// done again, only when messages have filled it.
pub(crate) fn pfkeyv2_dump_sadb(rdomain: u32, w: &mut SysctlWalk) -> Result<(), Errno> {
    let satype = w.w_satype;
    if w.w_where == 0 {
        return net_locked(|net| {
            tdb_walk(net, rdomain, |net, tdb| {
                w.w_len += pfkeyv2_sysctl_size(net, tdb, satype)?;
                Ok(())
            })
        });
    }

    let mut room = w.w_len.min(SADB_DUMP_ROOM);
    let (buffer, used, walked) = loop {
        let mut buffer = DumpBuf(request_pages(room)?);
        let (mut used, mut full) = (0, 0);
        let walked = net_locked(|net| {
            tdb_walk(net, rdomain, |net, tdb| {
                pfkeyv2_sysctl_walker(net, tdb, satype, |message| {
                    let end = used + message.len();
                    if end > w.w_len {
                        return Err(Errno::ENOMEM);
                    }
                    let Some(to) = buffer.0.get_mut(used..end) else {
                        full = end;
                        return Err(Errno::ENOMEM);
                    };
                    to.copy_from_slice(message);
                    used = end;
                    Ok(())
                })
            })
        });
        if full == 0 {
            break (buffer, used, walked);
        }
        room = room.saturating_mul(4).max(full).min(w.w_len);
    };

    // Each by itself, so that after a fault the process learns how many it has.
    let mut left = &buffer.0[..used];
    while let Some(msg) = view::<SadbMsg>(left, 0) {
        let len = usize::from(msg.sadb_msg_len) * size_of::<u64>();
        let Some((message, rest)) = left.split_at_checked(len.max(size_of::<SadbMsg>())) else {
            break;
        };
        w.copyout(message)?;
        left = rest;
    }
    walked
}

/// `f` with the net lock written (`NET_LOCK()` .. `NET_UNLOCK()`).
pub(super) fn net_locked<R>(f: impl FnOnce(&mut NetWriter<'_>) -> R) -> R {
    let w = NETLOCK.write();
    let Some(net) = NetHeld::of(&w) else {
        kpanic(format_args!("pfkeyv2: no net lock"));
    };
    f(&mut net.writer())
}

/// `SADB_X_GETSPROTO(satype)`: the IPsec protocol of the SAs of an SA type, `IPPROTO_IPIP` for
/// any that is not one of the other four.
pub(crate) const fn sadb_x_getsproto(satype: u8) -> u8 {
    let proto = match satype {
        SADB_SATYPE_AH => IPPROTO_AH,
        SADB_SATYPE_ESP => IPPROTO_ESP,
        SADB_X_SATYPE_TCPSIGNATURE => IPPROTO_TCP,
        SADB_X_SATYPE_IPCOMP => IPPROTO_IPCOMP,
        _ => IPPROTO_IPIP,
    };
    proto as u8
}

/// All that a message tells of `tdb`, keys included, and of `onext`, the SA bundled after it:
/// the one list that [`pfkeyv2_get`] sizes and writes, in the C's order. `EINVAL` for an SA
/// whose flow is of no family.
fn export_tdb<S: ExtSink, W: Witness + ?Sized>(
    s: &mut S,
    net: &W,
    tdb: &Tdb,
    onext: Option<&Tdb>,
) -> Result<(), Errno> {
    let n = tdb.n.get(net);
    export_sa(s, net, tdb, SaSlot::Sa)?;

    // Lifetimes where applicable: the values count, not whether the SA checks them.
    export_lifetime(s, net, tdb, LifetimeSlot::Current)?;
    if n.tdb_soft_allocations != 0
        || n.tdb_soft_bytes != 0
        || n.tdb_soft_first_use != 0
        || n.tdb_soft_timeout != 0
    {
        export_lifetime(s, net, tdb, LifetimeSlot::Soft)?;
    }
    if n.tdb_exp_allocations != 0
        || n.tdb_exp_bytes != 0
        || n.tdb_exp_first_use != 0
        || n.tdb_exp_timeout != 0
    {
        export_lifetime(s, net, tdb, LifetimeSlot::Hard)?;
    }
    if tdb.tdb_last_used.load(Ordering::Relaxed) != 0 {
        export_lifetime(s, net, tdb, LifetimeSlot::LastUse)?;
    }

    export_address(s, SADB_EXT_ADDRESS_SRC, &n.tdb_src)?;
    export_address(s, SADB_EXT_ADDRESS_DST, &n.tdb_dst)?;
    if let Some(ids) = &n.tdb_ids {
        export_identities(s, ids, n.tdb_ids_swapped)?;
    }
    if n.tdb_amxkey.is_some() {
        export_key(s, net, tdb, KeySlot::Auth)?;
    }
    if n.tdb_emxkey.is_some() {
        export_key(s, net, tdb, KeySlot::Encrypt)?;
    }
    if n.tdb_filter.sen_type() != 0 {
        export_flow(s, IPSP_IPSEC_USE, &n.tdb_filter, &n.tdb_filtermask)?;
    }

    if let Some(onext) = onext {
        export_sa(s, net, onext, SaSlot::Sa2)?;
        export_address(s, SADB_X_EXT_DST2, &onext.n.get(net).tdb_dst)?;
        export_satype(s, net, onext)?;
    }

    if n.tdb_udpencap_port != 0 {
        export_udpencap(s, net, tdb)?;
    }
    export_replay(s, tdb)?;
    if tdb.tdb_mtu.load(Ordering::Relaxed) > 0 {
        export_mtu(s, tdb)?;
    }
    if tdb.tdb_rdomain != n.tdb_rdomain_post {
        export_rdomain(s, net, tdb)?;
    }
    if n.tdb_tag() != 0 {
        export_tag(s, net, tdb)?;
    }
    if n.tdb_tap != 0 {
        export_tap(s, net, tdb)?;
    }
    if tdb.has_flags(TDBF_IFACE) {
        export_iface(s, net, tdb)?;
    }
    export_counter(s, tdb)
}

/// `pfkeyv2_get(tdb, headers, buffer, ..)`: all the information contained in `tdb`, keys
/// included, in `buffer`, which the caller keeps for as long as it reads the message and whose
/// drop wipes it. `ENOMEM` without the memory.
///
/// The exclusive net lock keeps what is exported still between the two passes; an SA that
/// changed all the same could not write past the buffer (`ENOBUFS`).
fn pfkeyv2_get<'b>(
    net: &NetWriter<'_>,
    tdb: &Tdb,
    buffer: &'b mut Option<PfkeyBuf>,
) -> Result<ExtWriter<'b>, Errno> {
    let onext = tdb_onext(tdb);

    // Find how much space we need.
    let mut size = GetSizer(ExtSizer::new());
    export_tdb(&mut size, net, tdb, onext.as_deref())?;

    let buffer = buffer.insert(PfkeyBuf::new(size.0.total(), M_NOWAIT)?);
    let mut out = ExtWriter::new(buffer)?;
    export_tdb(&mut out, net, tdb, onext.as_deref())?;
    Ok(out)
}

/// `pfkeyv2_dump_walker(tdb, state, last)`'s message: all of `tdb` under the header `msg`, sent
/// to the socket `kp`.
fn pfkeyv2_dump_sa<G: ProcGlue>(
    net: &NetWriter<'_>,
    tdb: &Tdb,
    kp: &Pkpcb<G>,
    msg: &SadbMsg,
) -> Result<(), Errno> {
    let mut buffer = None;
    let out = pfkeyv2_get(net, tdb, &mut buffer)?;
    let sa = Reply::of(&out.finish(msg));
    pfkeyv2_sendmessage(&sa, &Mode::Unicast(kp), tdb.tdb_rdomain)
}

/// `pfkeyv2_get_proto_alg(satype, sproto, alg)`: the IPsec protocol and the transform (`XF_*`)
/// of a new SA of type `satype`; `EOPNOTSUPP` for a type there is none of, or that a sysctl
/// switches off.
fn pfkeyv2_get_proto_alg(satype: u8) -> Result<(u8, u16), Errno> {
    let on = |switch: &AtomicI32| switch.load(Ordering::Relaxed) != 0;
    let alg = match satype {
        SADB_SATYPE_AH if on(&AH_ENABLE) => XF_AH,
        SADB_SATYPE_ESP if on(&ESP_ENABLE) => XF_ESP,
        SADB_X_SATYPE_IPIP => XF_IP4,
        SADB_X_SATYPE_IPCOMP if on(&IPCOMP_ENABLE) => XF_IPCOMP,
        SADB_X_SATYPE_TCPSIGNATURE => XF_TCPSIGNATURE,
        _ => return Err(Errno::EOPNOTSUPP),
    };
    Ok((sadb_x_getsproto(satype), alg))
}

/// The address extension `a` as a new SA's address (`import_address` over zeros).
fn imported(a: &AddressExt<'_>) -> SockaddrUnion {
    let mut sa = SockaddrUnion::new();
    import_address(&mut sa, a);
    sa
}

/// The SA that `request` names: the SPI of its extension `sa` with the destination `dst` and
/// the protocol of `satype`, in `rdomain`; with a reference, and `None` when there is none.
fn find_sa(
    net: &NetWriter<'_>,
    request: &Headers<'_>,
    rdomain: u32,
    (sa, dst, satype): (SaSlot, AddrSlot, u8),
) -> Result<Option<PoolArc<Tdb>>, Errno> {
    let (Some(ssa), Some(dst)) = (request.sa(sa), request.address(dst)) else {
        return Err(Errno::EINVAL);
    };
    let sproto = sadb_x_getsproto(satype);
    Ok(gettdb(
        net,
        rdomain,
        ssa.sadb_sa_spi,
        &sunion_of(&dst),
        sproto,
    ))
}

/// The SA a request is about, by its `SADB_EXT_SA` and `SADB_EXT_ADDRESS_DST`; as [`find_sa`].
fn find_requested(
    net: &NetWriter<'_>,
    request: &Headers<'_>,
    rdomain: u32,
) -> Result<Option<PoolArc<Tdb>>, Errno> {
    let satype = request.msg().sadb_msg_satype;
    find_sa(net, request, rdomain, (SaSlot::Sa, AddrSlot::Dst, satype))
}

/// `SADB_GETSPI`: reserves an SPI of the range asked for, a larval SA that waits for its
/// `SADB_UPDATE`; answered with it. `EEXIST` when the range has none free, `EINVAL` when it has
/// only reserved ones. Without the memory for the answer the SPI stays reserved, as in the C.
pub(super) fn pfkeyv2_getspi<'a>(
    request: &Headers<'a>,
    rdomain: u32,
    reply: &mut Reply<'a>,
    freeme: &'a mut Option<PfkeyBuf>,
) -> Result<(), Errno> {
    let (sproto, _) = pfkeyv2_get_proto_alg(request.msg().sadb_msg_satype)?;
    let (Some(src), Some(dst), Some(range)) = (
        request.address(AddrSlot::Src),
        request.address(AddrSlot::Dst),
        request.spirange(),
    ) else {
        return Err(Errno::EINVAL);
    };
    let (min, max) = (range.sadb_spirange_min, range.sadb_spirange_max);
    let (src, dst) = (imported(&src), imported(&dst));

    // Find an unused SA identifier.
    let spi = net_locked(|net| reserve_spi(net, rdomain, min, max, &src, &dst, sproto))?;

    // Send a message back telling what the SA (the SPI really) is.
    let sa = SadbSa {
        sadb_sa_spi: spi,
        sadb_sa_state: SADB_SASTATE_LARVAL,
        ..SadbSa::default()
    };
    let mut size = ExtSizer::new();
    put(&mut size, SADB_EXT_SA, &sa, &[])?;
    let buffer = freeme.insert(PfkeyBuf::new(size.total(), M_NOWAIT)?);
    let mut out = ExtWriter::new(buffer)?;
    put(&mut out, SADB_EXT_SA, &sa, &[])?;
    reply.clear(SADB_EXT_SPIRANGE);
    reply.take(&out.finish(&SadbMsg::default()));
    Ok(())
}

/// The checks that `SADB_ADD` and `SADB_UPDATE` make before they look the SA up: either all or
/// none of a flow must be included, and UDP encapsulation has to be enabled and is only
/// supported for ESP. `EINVAL` otherwise.
fn check_sa_request(request: &Headers<'_>) -> Result<(), Errno> {
    if !matches!(request.seen() & BITMAP_X_FLOW, 0 | BITMAP_X_FLOW) {
        return Err(Errno::EINVAL);
    }
    if request.has(SADB_X_EXT_UDPENCAP)
        && (UDPENCAP_ENABLE.load(Ordering::Relaxed) == 0
            || request.msg().sadb_msg_satype != SADB_SATYPE_ESP)
    {
        return Err(Errno::EINVAL);
    }
    Ok(())
}

/// The two addresses of the flow that `request` carries, as the C answers them: `import_flow`
/// masks them in place in the message, `sa_len` bytes of each, and leaves the bytes after.
pub(super) fn export_masked_flow<S: ExtSink>(
    s: &mut S,
    request: &Headers<'_>,
    flow: &Flow,
) -> Result<(), Errno> {
    for (slot, masked) in [
        (AddrSlot::SrcFlow, &flow.src),
        (AddrSlot::DstFlow, &flow.dst),
    ] {
        if let Some(a) = request.address(slot) {
            let masked = masked.sa_bytes();
            let rest = a.sockaddr().get(masked.len()..).unwrap_or_default();
            put(s, slot as u16, &a.header(), &[masked, rest])?;
        }
    }
    Ok(())
}

/// The new SA of a `SADB_ADD`, or of the `SADB_UPDATE` of a larval one (`update`), on no table
/// yet: all that the message says of it, its transform set up with the keys. What must not go
/// back out, the keys, is taken off the answer. `EINVAL` when the transform refuses it.
///
/// The keys are lent from the message to the transform, which keeps its own copy (`SaKey`,
/// wiped when it goes); the message's buffer is wiped by its own drop.
fn new_sa<'a>(
    net: &mut NetWriter<'_>,
    request: &Headers<'a>,
    rdomain: u32,
    update: bool,
    reply: &mut Reply<'a>,
    freeme: &'a mut Option<PfkeyBuf>,
) -> Result<PoolArc<Tdb>, Errno> {
    let smsg = request.msg();
    let (sproto, alg) = pfkeyv2_get_proto_alg(smsg.sadb_msg_satype)?;

    // Create new TDB.
    let tdb = tdb_alloc(rdomain);
    let n = tdb.n.get_mut(net);
    n.tdb_satype = smsg.sadb_msg_satype;
    n.tdb_sproto = sproto;

    // Initialize SA.
    let mut ii = IpsecInit::default();
    import_sa(net, &tdb, request, Some(&mut ii));
    let n = tdb.n.get_mut(net);
    if let Some(src) = request.address(AddrSlot::Src) {
        import_address(&mut n.tdb_src, &src);
    }
    if let Some(dst) = request.address(AddrSlot::Dst) {
        import_address(&mut n.tdb_dst, &dst);
    }
    for which in LIFETIMES {
        import_lifetime(net, &tdb, request, which);
    }
    import_key(&mut ii, request, KeySlot::Auth);
    import_key(&mut ii, request, KeySlot::Encrypt);
    let ids = import_identities(request, update);
    let n = tdb.n.get_mut(net);
    n.tdb_ids_swapped = update; // only on TDB_UPDATE
    n.tdb_ids = ids;
    if let Some(flow) = import_flow(request)? {
        n.tdb_filter = flow.flow;
        n.tdb_filtermask = flow.flowmask;
        // A flow of no family is not masked.
        if flow.flow.sen_type() != 0 {
            let mut size = ExtSizer::new();
            export_masked_flow(&mut size, request, &flow)?;
            let buffer = freeme.insert(PfkeyBuf::new(size.total(), M_NOWAIT)?);
            let mut out = ExtWriter::new(buffer)?;
            export_masked_flow(&mut out, request, &flow)?;
            reply.take(&out.finish(&SadbMsg::default()));
        }
    }
    import_udpencap(net, &tdb, request);
    import_rdomain(net, &tdb, request);
    import_tag(net, &tdb, request);
    import_tap(net, &tdb, request);
    import_iface(net, &tdb, request);

    // Exclude sensitive data from reply message.
    for t in [
        SADB_EXT_KEY_AUTH,
        SADB_EXT_KEY_ENCRYPT,
        SADB_X_EXT_LOCAL_AUTH,
        SADB_X_EXT_REMOTE_AUTH,
    ] {
        reply.clear(t);
    }

    tdb.n.get_mut(net).tdb_seq = smsg.sadb_msg_seq;

    tdb_init(net, &tdb, alg, &ii).map_err(|_| Errno::EINVAL)?;
    Ok(tdb)
}

/// `SADB_UPDATE`: gives a larval SA what the message says, as a new SA in its place; of a
/// mature one it changes the lifetimes, the source address, the destination
/// (`SADB_EXT_ADDRESS_PROXY`) and what pf(4), enc(4) and sec(4) read, and refuses keys and
/// identities (`EINVAL`) and a destination where its number is another SA's (`EEXIST`). `ESRCH`
/// when there is no such SA.
pub(super) fn pfkeyv2_update<'a>(
    request: &Headers<'a>,
    rdomain: u32,
    reply: &mut Reply<'a>,
    freeme: &'a mut Option<PfkeyBuf>,
) -> Result<(), Errno> {
    check_sa_request(request)?;
    net_locked(|net| {
        let tdb = find_requested(net, request, rdomain)?.ok_or(Errno::ESRCH)?;

        // If this is a reserved SA.
        if tdb.has_flags(TDBF_INVALID) {
            let newsa = new_sa(net, request, rdomain, true, reply, freeme)?;
            let used = tdb.tdb_cur_allocations.load(Ordering::Relaxed);
            newsa.tdb_cur_allocations.store(used, Ordering::Relaxed);

            // Delete old version of the SA, insert new one.
            tdb_delete(net, &tdb);
            tdb_addtimeouts(net, &newsa);
            puttdb(net, &newsa);
            return Ok(());
        }

        // The SA is already initialized, so we're only allowed to change lifetimes and some
        // other information; we're not allowed to change keys or identities.
        if [
            SADB_EXT_KEY_AUTH,
            SADB_EXT_KEY_ENCRYPT,
            SADB_EXT_IDENTITY_SRC,
            SADB_EXT_IDENTITY_DST,
            SADB_EXT_SENSITIVITY,
        ]
        .into_iter()
        .any(|t| request.has(t))
        {
            return Err(Errno::EINVAL);
        }

        let n = tdb.n.get(net);
        let over = |mut sa: SockaddrUnion, a: AddressExt<'_>| {
            import_address(&mut sa, &a);
            sa
        };
        let src = request.address(AddrSlot::Src).map(|a| over(n.tdb_src, a));
        let dst = request.address(AddrSlot::Proxy).map(|a| over(n.tdb_dst, a));
        // The destination, the SPI and the protocol name one SA (docs/OPENBSD_BUGS.md row 785).
        if let Some(dst) = &dst
            && gettdb(net, rdomain, n.tdb_spi, dst, n.tdb_sproto)
                .is_some_and(|there| !core::ptr::eq(&raw const *there, &raw const *tdb))
        {
            return Err(Errno::EEXIST);
        }

        let established = n.tdb_established;
        import_sa(net, &tdb, request, None);
        for which in LIFETIMES {
            import_lifetime(net, &tdb, request, which);
        }
        // A current lifetime of 0 does not say when the SA was established: it is as it was.
        let n = tdb.n.get_mut(net);
        if n.tdb_established == 0 {
            n.tdb_established = established;
        }
        import_udpencap(net, &tdb, request);
        import_tag(net, &tdb, request);
        import_tap(net, &tdb, request);
        import_iface(net, &tdb, request);

        // Those the message brings, and all of them when it says anew when the SA was
        // established and first used (docs/OPENBSD_BUGS.md rows 581, 878 and 964).
        let hard = TDBF_TIMER | TDBF_FIRSTUSE;
        let soft = TDBF_SOFT_TIMER | TDBF_SOFT_FIRSTUSE;
        let given = [
            (LifetimeSlot::Hard, hard),
            (LifetimeSlot::Soft, soft),
            (LifetimeSlot::Current, hard | soft),
        ]
        .into_iter()
        .filter(|(which, _)| request.lifetime(*which).is_some())
        .fold(0, |given, (_, flag)| given | flag);
        tdb_update_timeouts(net, &tdb, given);

        if src.is_some() || dst.is_some() {
            tdb_readdress(net, &tdb, src.as_ref(), dst.as_ref());
        }
        Ok(())
    })
}

/// `SADB_ADD`: a new SA, with its keys. `EEXIST` when the SPI, the destination and the protocol
/// name one already, a larval one too.
pub(super) fn pfkeyv2_add<'a>(
    request: &Headers<'a>,
    rdomain: u32,
    reply: &mut Reply<'a>,
    freeme: &'a mut Option<PfkeyBuf>,
) -> Result<(), Errno> {
    check_sa_request(request)?;
    net_locked(|net| {
        // We can't add an existing SA!
        if find_requested(net, request, rdomain)?.is_some() {
            return Err(Errno::EEXIST);
        }
        // We can only add "mature" SAs.
        if request
            .sa(SaSlot::Sa)
            .is_none_or(|sa| sa.sadb_sa_state != SADB_SASTATE_MATURE)
        {
            return Err(Errno::EINVAL);
        }

        let newsa = new_sa(net, request, rdomain, false, reply, freeme)?;
        tdb_addtimeouts(net, &newsa);

        // Add TDB in table.
        puttdb(net, &newsa);
        Ok(())
    })
}

/// `SADB_DELETE`: takes the SA out of the database; `ESRCH` when there is none.
pub(super) fn pfkeyv2_delete(request: &Headers<'_>, rdomain: u32) -> Result<(), Errno> {
    net_locked(|net| {
        let tdb = find_requested(net, request, rdomain)?.ok_or(Errno::ESRCH)?;
        tdb_delete(net, &tdb);
        Ok(())
    })
}

/// `SADB_GET`: the answer tells all of the SA, its keys too; `ESRCH` when there is none.
pub(super) fn pfkeyv2_get_sa<'a>(
    request: &Headers<'a>,
    rdomain: u32,
    reply: &mut Reply<'a>,
    freeme: &'a mut Option<PfkeyBuf>,
) -> Result<(), Errno> {
    net_locked(|net| {
        let tdb = find_requested(net, request, rdomain)?.ok_or(Errno::ESRCH)?;
        let out = pfkeyv2_get(net, &tdb, freeme)?;
        reply.take(&out.finish(&SadbMsg::default()));
        Ok(())
    })
}

/// `SADB_FLUSH`: deletes the SAs of type `satype` of `rdomain`, and for `SADB_SATYPE_UNSPEC`
/// its policies and then every SA; `EINVAL` for a type that has none.
pub(super) fn pfkeyv2_flush(satype: u8, rdomain: u32) -> Result<(), Errno> {
    match satype {
        SADB_SATYPE_UNSPEC
        | SADB_SATYPE_AH
        | SADB_SATYPE_ESP
        | SADB_X_SATYPE_IPIP
        | SADB_X_SATYPE_IPCOMP
        | SADB_X_SATYPE_TCPSIGNATURE => {}
        _ => return Err(Errno::EINVAL),
    }
    net_locked(|net| {
        // As the C, no answer of a walk is looked at: neither has anything to refuse.
        if satype == SADB_SATYPE_UNSPEC {
            let _ = spd_table_walk(net, rdomain, |net, ipo| pfkeyv2_policy_flush(net, ipo));
        }
        let _ = tdb_walk(net, rdomain, |net, tdb| {
            pfkeyv2_sa_flush(net, tdb, satype);
            Ok(())
        });
    });
    Ok(())
}

/// `pfkeyv2_sa_flush(tdb, satype_vp, last)`: deletes `tdb` when it is of type `satype`, or
/// whatever its type for `SADB_SATYPE_UNSPEC`.
fn pfkeyv2_sa_flush(net: &NetWriter<'_>, tdb: &Tdb, satype: u8) {
    if satype == SADB_SATYPE_UNSPEC || tdb.n.get(net).tdb_satype == satype {
        tdb_delete(net, tdb);
    }
}

/// `SADB_DUMP`: every SA of `rdomain`, or those of the type that the request `msg` asks for,
/// each in a message of its own to the socket `kp` alone, and then no answer. They are numbered
/// as the request but for the last, which says 0; without an SA to tell, `msg` alone says it. A
/// failure stops it, the messages sent so far staying sent, and is the request's own.
pub(super) fn pfkeyv2_dump<G: ProcGlue>(
    kp: &Pkpcb<G>,
    rdomain: u32,
    msg: &SadbMsg,
) -> Result<(), Errno> {
    let end = SadbMsg {
        sadb_msg_seq: 0,
        ..*msg
    };
    net_locked(|net| {
        // The SA met last, sent once it is known whether another one comes.
        let mut held: Option<PoolArc<Tdb>> = None;
        tdb_walk(net, rdomain, |net, tdb| {
            // If no satype was specified, dump all TDBs.
            let satype = msg.sadb_msg_satype;
            if satype != SADB_SATYPE_UNSPEC && tdb.n.get(net).tdb_satype != satype {
                return Ok(());
            }
            match held.replace(tdb.clone()) {
                Some(before) => pfkeyv2_dump_sa(net, &before, kp, msg),
                None => Ok(()),
            }
        })?;
        match held {
            Some(last) => pfkeyv2_dump_sa(net, &last, kp, &end),
            None => pfkeyv2_sendmessage(&Reply::header(end), &Mode::Unicast(kp), rdomain),
        }
    })
}

/// `SADB_X_GRPSPIS`: bundles two SAs, the second to be applied after the first on output. The
/// second is looked up in the domain of the message's second table, when it names them. `ESRCH`
/// without either, or when the first comes after the second already.
pub(super) fn pfkeyv2_grpspis(request: &Headers<'_>, rdomain: u32) -> Result<(), Errno> {
    let Some(satype2) = request.protocol(ProtocolSlot::Satype2) else {
        return Err(Errno::EINVAL);
    };
    let rdomain2 = request
        .rdomain()
        .map_or(rdomain, |r| rtable_l2(r.sadb_x_rdomain_dom2.into()));
    let second = (SaSlot::Sa2, AddrSlot::Dst2, satype2.sadb_protocol_proto);
    net_locked(|net| {
        // Both are on the tables until this hold of the net lock ends, as `tdb_bundle` asks.
        let tdb1 = find_requested(net, request, rdomain)?.ok_or(Errno::ESRCH)?;
        let tdb2 = find_sa(net, request, rdomain2, second)?.ok_or(Errno::ESRCH)?;
        tdb_bundle(net, &tdb1, &tdb2)
    })
}

/// What a `SADB_EXPIRE` tells of `tdb`: the SA, how much of it was used, the lifetime `which`
/// that ran out, and its addresses.
fn export_expired<S: ExtSink, W: Witness + ?Sized>(
    s: &mut S,
    net: &W,
    tdb: &Tdb,
    which: LifetimeSlot,
) -> Result<(), Errno> {
    let n = tdb.n.get(net);
    export_sa(s, net, tdb, SaSlot::Sa)?;
    export_lifetime(s, net, tdb, LifetimeSlot::Current)?;
    export_lifetime(s, net, tdb, which)?;
    export_address(s, SADB_EXT_ADDRESS_SRC, &n.tdb_src)?;
    export_address(s, SADB_EXT_ADDRESS_DST, &n.tdb_dst)
}

/// `pfkeyv2_expire(tdb, type)`: tells key management, every socket of the SA's routing domain
/// and then of the one its packets go on in, that a lifetime of `tdb` ran out: the soft one
/// (`SADB_EXT_LIFETIME_SOFT`) or the hard one. `EOPNOTSUPP` for an SA of a protocol that is
/// not IPsec's; `ENOMEM` when the message cannot be built, which nobody is told of.
pub(crate) fn pfkeyv2_expire<G: ProcGlue, W: Witness + ?Sized>(
    net: &W,
    tdb: &Tdb,
    exttype: u16,
) -> Result<(), Errno> {
    let n = tdb.n.get(net);
    if !matches!(
        i32::from(n.tdb_sproto),
        IPPROTO_AH | IPPROTO_ESP | IPPROTO_IPIP | IPPROTO_IPCOMP | IPPROTO_TCP
    ) {
        return Err(Errno::EOPNOTSUPP);
    }
    let which = if exttype == SADB_EXT_LIFETIME_SOFT {
        LifetimeSlot::Soft
    } else {
        LifetimeSlot::Hard
    };

    let mut size = ExtSizer::new();
    export_expired(&mut size, net, tdb, which)?;
    let mut buffer = PfkeyBuf::new(size.total(), M_NOWAIT)?;

    let (seq, _) = pfkeyv2_next_seq();
    let msg = SadbMsg {
        sadb_msg_version: PF_KEY_V2,
        sadb_msg_type: SADB_EXPIRE,
        sadb_msg_satype: n.tdb_satype,
        sadb_msg_seq: seq,
        ..SadbMsg::default()
    };
    let mut out = ExtWriter::new(&mut buffer)?;
    export_expired(&mut out, net, tdb, which)?;
    let expire = Reply::of(&out.finish(&msg));

    pfkeyv2_sendmessage(&expire, &Mode::<G>::Broadcast, tdb.tdb_rdomain)?;
    // The sockets are of a domain, and the packets may go on in a table that is none.
    let post = rtable_l2(n.tdb_rdomain_post);
    if tdb.tdb_rdomain != post {
        pfkeyv2_sendmessage(&expire, &Mode::<G>::Broadcast, post)?;
    }
    Ok(())
}

/// `pfkeyv2_sysctl_walker(tdb, w, last)` when the `sysctl(2)` only asks how much room it needs:
/// the size of the message of one SA of the type `satype`, 0 for another.
fn pfkeyv2_sysctl_size(net: &NetWriter<'_>, tdb: &Tdb, satype: u8) -> Result<usize, Errno> {
    if satype != SADB_SATYPE_UNSPEC && satype != tdb.n.get(net).tdb_satype {
        return Ok(0);
    }
    let mut size = GetSizer(ExtSizer::new());
    export_tdb(&mut size, net, tdb, tdb_onext(tdb).as_deref())?;
    Ok(size.0.total())
}

/// `pfkeyv2_sysctl_walker(tdb, w, last)`: one SA of `net.key.sadb_dump`, for [`tdb_walk`]: `f`
/// with its message when it is of the type `wanted`, the extensions in the order
/// [`pfkeyv2_get`] writes them.
fn pfkeyv2_sysctl_walker(
    net: &NetWriter<'_>,
    tdb: &Tdb,
    wanted: u8,
    f: impl FnOnce(&[u8]) -> Result<(), Errno>,
) -> Result<(), Errno> {
    let satype = tdb.n.get(net).tdb_satype;
    if wanted != SADB_SATYPE_UNSPEC && wanted != satype {
        return Ok(());
    }

    let msg = SadbMsg {
        sadb_msg_version: PF_KEY_V2,
        sadb_msg_type: SADB_DUMP,
        sadb_msg_satype: satype,
        ..SadbMsg::default()
    };
    let mut buffer = None;
    let out = pfkeyv2_get(net, tdb, &mut buffer)?;
    f(out.finish(&msg).bytes())
}
/* </CODE> */

/* <TESTS> */
#[cfg(test)]
pub(crate) mod tests {
    //! The messages as a process writes them to a `PF_KEY` socket, over the socket's fixture
    //! ([`Fix`]) and an empty SA database: what each answers, byte by byte from the C's
    //! structures, and what it leaves on the tables. Every test gives back the SAs, the mbufs
    //! and the message buffers it took ([`Fix::done`]).

    use std::sync::MutexGuard;
    use std::vec::Vec;
    use std::{assert, assert_eq, vec};

    use hal::arch::host::copy::{USER_BASE, USER_LEN};
    use hal::sync::klock::{kernel_lock, kernel_unlock};
    use sysdefs::base::endian::htonl;
    use sysdefs::net::pfkeyv2::{
        SADB_ADD, SADB_DELETE, SADB_EXT_ADDRESS_PROXY, SADB_EXT_LIFETIME_CURRENT,
        SADB_EXT_LIFETIME_HARD, SADB_FLUSH, SADB_GET, SADB_GETSPI, SADB_IDENTTYPE_FQDN,
        SADB_UPDATE, SADB_X_AALG_SHA2_256, SADB_X_EALG_AES, SADB_X_EXT_COUNTER,
        SADB_X_EXT_DST_FLOW, SADB_X_EXT_DST_MASK, SADB_X_EXT_FLOW_TYPE, SADB_X_EXT_IFACE,
        SADB_X_EXT_LIFETIME_LASTUSE, SADB_X_EXT_PROTOCOL, SADB_X_EXT_RDOMAIN, SADB_X_EXT_REPLAY,
        SADB_X_EXT_SA2, SADB_X_EXT_SATYPE2, SADB_X_EXT_SRC_FLOW, SADB_X_EXT_SRC_MASK,
        SADB_X_EXT_TAP, SADB_X_GRPSPIS, SADB_X_PROMISC, SADB_X_SAFLAGS_TUNNEL, SadbAddress,
        SadbIdent, SadbKey, SadbLifetime, SadbProtocol, SadbSpirange, SadbXCounter, SadbXIface,
        SadbXRdomain, SadbXReplay, SadbXTag, SadbXTap, SadbXUdpencap,
    };
    use sysdefs::net::socket::AF_INET;
    use sysdefs::netinet::ip_ipsp::{
        SENT_IP4, TDBF_SOFT_BYTES, TDBF_SOFT_FIRSTUSE, TDBF_TIMER, TDBF_TUNNELING, TdbCounters,
    };

    use super::super::pfkeyv2::tests::{Fix, drain, header, wrap};
    use super::super::pfkeyv2_parsemessage::testmsg::Builder;
    use super::*;
    use crate::crypto::crypto::{crypto_test_reset, crypto_unregister};
    use crate::crypto::cryptodev::CRYPTO_AES_CBC;
    use crate::crypto::cryptosoft::swcr_init;
    use crate::crypto::xform::{auth_hash_hmac_sha2_256_128, enc_xform_aes};
    use crate::net::pf::tag::{pf_tag_unref, pf_tagname2tag};
    use crate::net::socket::soclose;
    use crate::net::unix::tests::{G, So, send};
    use crate::netinet::ip_esp::testxform::chain;
    use crate::netinet::ip_ipsp::testipsec::{self, su};
    use crate::netinet::ip_ipsp::{
        SaKey, TDB_POOL, gettdbbydst, gettdbbysrc, gettdbbysrcdst, tdb_arm_firstuse, tdb_set_tag,
        tdb_test_reset, tdbstat_add,
    };
    use crate::netinet::ipsec_input::ipsec_common_input;
    use crate::testutil::pages_out;
    use crate::testutil::{crypto_serial, fail_pages, user_bytes};
    use crate::time::clock::{TICKS, ticks};
    use crate::time::tc;
    use crate::time::timeout::{self, Timeout};
    use sysdefs::time::_time::Timespec;

    pub(crate) const A: u32 = 0x0a00_0001;
    pub(crate) const B: u32 = 0x0a00_0002;
    const C: u32 = 0x0a00_0003;
    /// The SA type whose transform the kernel has whatever slice is merged.
    pub(crate) const TCP: u8 = SADB_X_SATYPE_TCPSIGNATURE;
    pub(crate) const ESP: u8 = SADB_SATYPE_ESP;

    /// `EEXIST`, `ESRCH` and `EOPNOTSUPP` in `sadb_msg_errno`.
    pub(crate) const E_EXIST: u8 = 17;
    pub(crate) const E_SRCH: u8 = 3;
    const E_OPNOTSUPP: u8 = 45;

    /// A process of routing table 0 with one socket.
    pub(crate) struct Proc {
        pub(crate) f: Fix,
        pub(crate) so: So,
    }

    impl Proc {
        pub(crate) fn new() -> Proc {
            Self::on(Fix::new())
        }

        /// [`Proc::new`] for a test that names a pf tag.
        fn tagged() -> Proc {
            Self::on(Fix::tagged())
        }

        fn on(f: Fix) -> Proc {
            let so = f.open(0);
            Proc { f, so }
        }

        /// A message of this process's, numbered 7.
        pub(crate) fn msg(&self, ty: u8, satype: u8) -> Builder {
            Builder::new(ty, satype, self.f.p.process().ps_pid)
        }

        /// The answer to a message of type `ty`: its header with `errno`, then `exts`.
        pub(crate) fn answer(&self, ty: u8, errno: u8, satype: u8, exts: &[Vec<u8>]) -> Vec<u8> {
            let len = 16 + exts.iter().map(Vec::len).sum::<usize>();
            let pid = self.f.p.process().ps_pid.cast_unsigned();
            let mut v = header(ty, errno, satype, len, 7, pid);
            v.extend(exts.concat());
            v
        }

        /// `m` written, whose answer is `want`.
        #[track_caller]
        pub(crate) fn answered(&self, m: Builder, want: Vec<u8>) {
            let m = m.build();
            assert_eq!(send(self.f.p, &self.so, &m, 0), Ok(m.len()));
            assert_eq!(drain(&self.f, &self.so), vec![want]);
            self.f.no_buffers();
        }

        /// `m` written, answered with itself.
        #[track_caller]
        pub(crate) fn echoed(&self, m: Builder) {
            let m = m.build();
            assert_eq!(send(self.f.p, &self.so, &m, 0), Ok(m.len()));
            assert_eq!(drain(&self.f, &self.so), vec![m]);
            self.f.no_buffers();
        }

        /// `m` written, answered with itself without its extensions of the types `ts`.
        #[track_caller]
        pub(crate) fn stripped(&self, m: Builder, ts: &[u16]) {
            let m = m.build();
            assert_eq!(send(self.f.p, &self.so, &m, 0), Ok(m.len()));
            assert_eq!(drain(&self.f, &self.so), vec![without(&m, ts)]);
            self.f.no_buffers();
        }

        /// `m` written, refused with `e` and not answered.
        #[track_caller]
        pub(crate) fn refused(&self, m: Builder, e: Errno) {
            assert_eq!(send(self.f.p, &self.so, &m.build(), 0), Err(e));
            assert!(drain(&self.f, &self.so).is_empty());
            self.f.no_buffers();
        }

        pub(crate) fn done(self) {
            self.f.done(vec![self.so]);
        }
    }

    /// The `sockaddr_in` of the address `a`.
    pub(crate) fn sin(a: u32) -> Vec<u8> {
        su(a).sa_bytes().to_vec()
    }

    /// An extension by its bytes after `sadb_ext_len` and `sadb_ext_type`.
    pub(crate) fn ext(t: u16, parts: &[&[u8]]) -> Vec<u8> {
        let body = parts.concat();
        assert_eq!((4 + body.len()) % 8, 0);
        let units = u16::try_from((4 + body.len()) / 8).expect("a short extension");
        [&units.to_ne_bytes()[..], &t.to_ne_bytes(), &body].concat()
    }

    /// A `sadb_sa` extension: SPI (host order), replay window, state, algorithms, flags.
    fn sa_ext(t: u16, spi: u32, [wnd, state, auth, encrypt]: [u8; 4], flags: u32) -> Vec<u8> {
        let algs = [wnd, state, auth, encrypt];
        ext(t, &[&spi.to_be_bytes(), &algs, &flags.to_ne_bytes()])
    }

    /// An address extension of the address `a`.
    pub(crate) fn addr_ext(t: u16, a: u32) -> Vec<u8> {
        ext(t, &[&[0; 4], &sin(a)])
    }

    pub(crate) fn addr(b: Builder, t: u16, a: u32) -> Builder {
        b.ext(t, &SadbAddress::default(), &sin(a))
    }

    /// The SA extension of a request about the SA `spi`.
    pub(crate) fn sa(b: Builder, t: u16, spi: u32) -> Builder {
        let sa = SadbSa {
            sadb_sa_spi: htonl(spi),
            sadb_sa_state: SADB_SASTATE_MATURE,
            ..SadbSa::default()
        };
        b.ext(t, &sa, &[])
    }

    pub(crate) fn rdomain(b: Builder, dom1: u16, dom2: u16) -> Builder {
        let r = SadbXRdomain {
            sadb_x_rdomain_dom1: dom1,
            sadb_x_rdomain_dom2: dom2,
            ..SadbXRdomain::default()
        };
        b.ext(SADB_X_EXT_RDOMAIN, &r, &[])
    }

    /// An SA `spi` to `dst` put on the tables of `domain` without a message, made at the epoch,
    /// whatever the tests' clock says.
    pub(crate) fn put_sa(domain: u32, satype: u8, spi: u32, dst: u32) -> PoolArc<Tdb> {
        net_locked(|net| {
            let tdb = tdb_alloc(domain);
            let n = tdb.n.get_mut(net);
            n.tdb_satype = satype;
            n.tdb_sproto = sadb_x_getsproto(satype);
            n.tdb_spi = htonl(spi);
            n.tdb_src = su(A);
            n.tdb_dst = su(dst);
            n.tdb_established = 0;
            puttdb(net, &tdb);
            tdb
        })
    }

    /// The SPIs on the tables of `domain`, in order.
    pub(crate) fn spis(domain: u32) -> Vec<u32> {
        let mut v = Vec::new();
        net_locked(|net| {
            tdb_walk(net, domain, |net, tdb| {
                v.push(u32::from_be(tdb.n.get(net).tdb_spi));
                Ok(())
            })
        })
        .expect("a walk that refuses nothing");
        v.sort_unstable();
        v
    }

    /// Every SA of `domain` deleted.
    pub(crate) fn empty(domain: u32) {
        net_locked(|net| {
            let _ = tdb_walk(net, domain, |net, tdb| {
                tdb_delete(net, tdb);
                Ok(())
            });
        });
    }

    #[test]
    fn an_sa_type_has_its_protocol_and_transform() {
        let _f = Fix::new();
        // (SA type, IPPROTO_*, the transform or the answer): netinet/in.h and ip_ipsp.h.
        for (satype, proto, alg) in [
            (0u8, 4u8, Err(Errno::EOPNOTSUPP)),
            (1, 51, Ok(2)),
            (2, 50, Ok(3)),
            (3, 4, Err(Errno::EOPNOTSUPP)),
            (7, 4, Ok(1)),
            (8, 6, Ok(5)),
            (9, 108, Err(Errno::EOPNOTSUPP)),
            (10, 4, Err(Errno::EOPNOTSUPP)),
            (255, 4, Err(Errno::EOPNOTSUPP)),
        ] {
            assert_eq!(sadb_x_getsproto(satype), proto, "{satype}");
            let want = alg.map(|a: u16| (proto, a));
            assert_eq!(pfkeyv2_get_proto_alg(satype), want, "{satype}");
        }
        // The administrator's switches: AH and ESP on, IPComp off as the kernel boots.
        for (satype, switch, boots, alg) in [
            (1, &AH_ENABLE, 1, (51, 2)),
            (2, &ESP_ENABLE, 1, (50, 3)),
            (9, &IPCOMP_ENABLE, 0, (108, 6)),
        ] {
            assert_eq!(switch.swap(0, Ordering::Relaxed), boots, "{satype}");
            assert_eq!(pfkeyv2_get_proto_alg(satype), Err(Errno::EOPNOTSUPP));
            switch.store(1, Ordering::Relaxed);
            assert_eq!(pfkeyv2_get_proto_alg(satype), Ok(alg));
            switch.store(boots, Ordering::Relaxed);
        }
    }

    #[test]
    fn an_spi_is_reserved_and_told() {
        let p = Proc::new();
        let ask = |satype: u8, min: u32, max: u32| {
            let r = SadbSpirange {
                sadb_spirange_min: min,
                sadb_spirange_max: max,
                ..SadbSpirange::default()
            };
            let b = addr(p.msg(SADB_GETSPI, satype), SADB_EXT_ADDRESS_SRC, A);
            addr(b, SADB_EXT_ADDRESS_DST, B).ext(SADB_EXT_SPIRANGE, &r, &[])
        };
        // The state is SADB_SASTATE_LARVAL (docs/OPENBSD_BUGS.md row 782).
        let told = |spi: u32| {
            [
                sa_ext(1, spi, [0, 0, 0, 0], 0),
                addr_ext(5, A),
                addr_ext(6, B),
            ]
        };
        let error = |satype: u8, errno: u8| p.answer(SADB_GETSPI, errno, satype, &[]);

        // A range of one: that SPI, without the range, then no more of them.
        p.answered(
            ask(TCP, 0x1000, 0x1000),
            p.answer(SADB_GETSPI, 0, TCP, &told(0x1000)),
        );
        p.answered(ask(TCP, 0x1000, 0x1000), error(TCP, E_EXIST));
        // Another protocol's SPIs are its own.
        p.answered(
            ask(ESP, 0x1000, 0x1000),
            p.answer(SADB_GETSPI, 0, ESP, &told(0x1000)),
        );
        // The SA waits for its update: larval, of no type yet, between the two addresses.
        let tdb = net_locked(|net| gettdb(net, 0, htonl(0x1000), &su(B), 6)).expect("the SA");
        assert!(tdb.has_flags(TDBF_INVALID));
        net_locked(|net| {
            let n = tdb.n.get(net);
            assert_eq!((n.tdb_satype, n.tdb_src, n.tdb_dst), (0, su(A), su(B)));
            tdb_delete(net, &tdb);
        });
        drop(tdb);

        // Reserved numbers alone, and a range backwards: the write's own error.
        for (min, max) in [(0, 255), (1, 1), (0x2000, 0x1000)] {
            p.refused(ask(TCP, min, max), Errno::EINVAL);
        }
        // A type without SAs, or switched off.
        p.answered(ask(0, 0x1000, 0x1000), error(0, E_OPNOTSUPP));
        let on = ESP_ENABLE.swap(0, Ordering::Relaxed);
        p.answered(ask(ESP, 0x1001, 0x1001), error(ESP, E_OPNOTSUPP));
        ESP_ENABLE.store(on, Ordering::Relaxed);
        const IPCOMP: u8 = SADB_X_SATYPE_IPCOMP;
        p.answered(ask(IPCOMP, 0x1001, 0x1001), error(IPCOMP, E_OPNOTSUPP));
        assert_eq!(spis(0), [0x1000]);

        // AH, and IPComp once it is on, whose numbers are 16 bits long, the last ones private.
        let on = IPCOMP_ENABLE.swap(1, Ordering::Relaxed);
        for satype in [SADB_SATYPE_AH, IPCOMP] {
            p.answered(
                ask(satype, 0x1000, 0x1000),
                p.answer(SADB_GETSPI, 0, satype, &told(0x1000)),
            );
            p.answered(ask(satype, 0x1000, 0x1000), error(satype, E_EXIST));
        }
        p.refused(ask(IPCOMP, 0x1001, 0xf000), Errno::EINVAL);
        IPCOMP_ENABLE.store(on, Ordering::Relaxed);
        empty(0);

        // Without memory for the answer the SPI stays reserved, as in the C: the message's
        // buffer is the first allocation, the answer's the second.
        fail_pages(1, 1);
        p.refused(ask(TCP, 0x2000, 0x2000), Errno::ENOMEM);
        fail_pages(0, 0);
        assert_eq!(spis(0), [0x2000]);
        empty(0);

        // A range: each number in it once, the last one too (docs/OPENBSD_BUGS.md row 879); a
        // hundred tries do not miss one of four.
        let mut got = Vec::new();
        for _ in 0..4 {
            let m = ask(TCP, 0x3000, 0x3003).build();
            assert_eq!(send(p.f.p, &p.so, &m, 0), Ok(m.len()));
            let a = drain(&p.f, &p.so).remove(0);
            let spi = u32::from_be_bytes([a[20], a[21], a[22], a[23]]);
            assert_eq!(a, p.answer(SADB_GETSPI, 0, TCP, &told(spi)));
            got.push(spi);
        }
        p.answered(ask(TCP, 0x3000, 0x3003), error(TCP, E_EXIST));
        got.sort_unstable();
        assert_eq!(got, [0x3000, 0x3001, 0x3002, 0x3003]);
        assert_eq!(spis(0), got);
        empty(0);
        // The range may end at the last number there is.
        p.answered(
            ask(TCP, u32::MAX, u32::MAX),
            p.answer(SADB_GETSPI, 0, TCP, &told(u32::MAX)),
        );
        let m = ask(TCP, 0, u32::MAX).build();
        assert_eq!(send(p.f.p, &p.so, &m, 0), Ok(m.len()));
        assert_eq!(drain(&p.f, &p.so).len(), 1);
        empty(0);
        // The reserved numbers of a range are passed over: 256 is the one left of 0 to 256.
        p.answered(ask(TCP, 0, 256), p.answer(SADB_GETSPI, 0, TCP, &told(256)));
        p.answered(ask(TCP, 0, 256), error(TCP, E_EXIST));
        empty(0);
        p.done();
    }

    #[test]
    fn a_deleted_sa_is_gone() {
        let p = Proc::new();
        let ask = |satype: u8, spi: u32, dst: u32| {
            let b = sa(p.msg(SADB_DELETE, satype), SADB_EXT_SA, spi);
            addr(b, SADB_EXT_ADDRESS_DST, dst)
        };
        let gone = |satype: u8| p.answer(SADB_DELETE, E_SRCH, satype, &[]);
        let out = TDB_POOL.nout();
        for (domain, satype, spi, dst) in [
            (0, ESP, 0x1000, B),
            (0, TCP, 0x1000, B),
            (0, ESP, 0x1000, C),
            (1, ESP, 0x1000, B),
        ] {
            drop(put_sa(domain, satype, spi, dst));
        }
        assert_eq!(TDB_POOL.nout(), out + 4);

        // The protocol, the SPI and the destination name it.
        p.answered(ask(ESP, 0x1001, B), gone(ESP));
        p.answered(ask(SADB_X_SATYPE_IPIP, 0x1000, B), gone(SADB_X_SATYPE_IPIP));
        p.echoed(ask(ESP, 0x1000, B));
        assert_eq!(TDB_POOL.nout(), out + 3);
        p.answered(ask(ESP, 0x1000, B), gone(ESP));
        // The message's own domain, not the sender's.
        p.echoed(rdomain(ask(ESP, 0x1000, B), 1, 0));
        p.answered(rdomain(ask(ESP, 0x1000, B), 1, 0), gone(ESP));
        assert_eq!((spis(0), spis(1)), (vec![0x1000; 2], vec![]));
        // A type with no protocol of its own is looked up as IPIP.
        drop(put_sa(0, SADB_X_SATYPE_IPIP, 0x1000, B));
        p.echoed(ask(3, 0x1000, B));
        empty(0);
        p.done();
    }

    #[test]
    fn a_flush_deletes_the_sas_of_its_type() {
        let p = Proc::new();
        let types = [SADB_SATYPE_AH, ESP, SADB_X_SATYPE_IPIP, TCP, 9];
        let fill = || {
            for (i, satype) in (0x1000..).zip(types) {
                drop(put_sa(0, satype, i, B));
                drop(put_sa(0, satype, i + 0x100, B));
                drop(put_sa(1, satype, i, B));
            }
        };
        fill();
        let other = spis(1);
        for (n, satype) in types.into_iter().enumerate() {
            p.echoed(p.msg(SADB_FLUSH, satype));
            assert_eq!(spis(0).len(), 2 * (types.len() - n - 1), "{satype}");
            assert!(!spis(0).contains(&(0x1000 + n as u32)));
        }
        assert_eq!(spis(1), other, "the other domain's stay");
        // Nothing to flush is no error; a type without SAs is.
        p.echoed(p.msg(SADB_FLUSH, ESP));
        p.refused(p.msg(SADB_FLUSH, 3), Errno::EINVAL);
        p.refused(p.msg(SADB_FLUSH, 10), Errno::EINVAL);
        // A reserved SPI has no type yet: it goes with everything, or not at all.
        net_locked(|net| reserve_spi(net, 0, 0x2000, 0x2000, &su(A), &su(B), 6)).expect("an SPI");
        for satype in types {
            p.echoed(p.msg(SADB_FLUSH, satype));
        }
        assert_eq!(spis(0), [0x2000]);
        // The flush of everything is of all the SAs, whatever their type.
        for (satype, spi) in [(ESP, 0x1000), (TCP, 0x1001)] {
            drop(put_sa(0, satype, spi, B));
        }
        p.echoed(p.msg(SADB_FLUSH, 0));
        assert!(spis(0).is_empty());
        empty(1);
        p.done();
    }

    #[test]
    fn two_sas_are_bundled_once_and_never_in_a_circle() {
        let p = Proc::new();
        let group = |(satype, spi): (u8, u32), (satype2, spi2): (u8, u32)| {
            let b = sa(p.msg(SADB_X_GRPSPIS, satype), SADB_EXT_SA, spi);
            let b = addr(b, SADB_EXT_ADDRESS_DST, B);
            let b = sa(b, SADB_X_EXT_SA2, spi2);
            let proto = SadbProtocol {
                sadb_protocol_proto: satype2,
                ..SadbProtocol::default()
            };
            let b = addr(b, SADB_X_EXT_DST2, B);
            b.ext(SADB_X_EXT_SATYPE2, &proto, &[])
        };
        let out = TDB_POOL.nout();
        let (esp, ah) = (put_sa(0, ESP, 0x1000, B), put_sa(0, 1, 0x1001, B));
        let far = put_sa(1, 1, 0x1002, B);
        let next = |tdb: &Tdb| tdb_onext(tdb).map(|t| core::ptr::from_ref(&*t));
        let gone = || p.answer(SADB_X_GRPSPIS, E_SRCH, ESP, &[]);

        for (one, two) in [
            ((ESP, 0x1001), (1, 0x1001)),
            ((ESP, 0x1000), (1, 0x1000)),
            ((ESP, 0x1000), (1, 0x1002)),
            // An SA after itself.
            ((ESP, 0x1000), (ESP, 0x1000)),
        ] {
            p.answered(group(one, two), gone());
            assert_eq!(next(&esp), None);
        }
        // Answered with the message as sent, its extensions being in the order of their types.
        p.echoed(group((ESP, 0x1000), (1, 0x1001)));
        assert_eq!(next(&esp), Some(core::ptr::from_ref(&*ah)));
        // The circle: ESRCH, and the bundle stays.
        p.answered(
            group((1, 0x1001), (ESP, 0x1000)),
            p.answer(SADB_X_GRPSPIS, E_SRCH, 1, &[]),
        );
        assert_eq!(next(&esp), Some(core::ptr::from_ref(&*ah)));
        assert_eq!(next(&ah), None);
        // The same bundle again leaks no reference (OPENBSD_BUGS row 585).
        p.echoed(group((ESP, 0x1000), (1, 0x1001)));
        // The second SA in the message's second domain.
        p.echoed(rdomain(group((ESP, 0x1000), (1, 0x1002)), 0, 1));
        assert_eq!(next(&esp), Some(core::ptr::from_ref(&*far)));
        // Named by a table of that domain which is none (docs/OPENBSD_BUGS.md row 966).
        p.echoed(group((ESP, 0x1000), (1, 0x1001)));
        assert_eq!(next(&esp), Some(core::ptr::from_ref(&*ah)));
        p.echoed(rdomain(group((ESP, 0x1000), (1, 0x1002)), 0, 3));
        assert_eq!(next(&esp), Some(core::ptr::from_ref(&*far)));

        drop((esp, ah, far));
        empty(0);
        empty(1);
        assert_eq!(TDB_POOL.nout(), out);
        p.done();
    }

    /// A key extension of `key`.
    fn key(b: Builder, t: u16, key: &[u8]) -> Builder {
        let k = SadbKey {
            sadb_key_bits: u16::try_from(8 * key.len()).expect("a short key"),
            ..SadbKey::default()
        };
        b.ext(t, &k, key)
    }

    /// A lifetime extension.
    fn lifetime(b: Builder, t: u16, [allocations, bytes, addtime, usetime]: [u64; 4]) -> Builder {
        let l = SadbLifetime {
            sadb_lifetime_allocations: allocations as u32,
            sadb_lifetime_bytes: bytes,
            sadb_lifetime_addtime: addtime,
            sadb_lifetime_usetime: usetime,
            ..SadbLifetime::default()
        };
        b.ext(t, &l, &[])
    }

    /// The two identities of a message, `src` and `dst`.
    fn identities(b: Builder, src: &[u8], dst: &[u8]) -> Builder {
        let i = SadbIdent {
            sadb_ident_type: SADB_IDENTTYPE_FQDN,
            ..SadbIdent::default()
        };
        b.ext(SADB_EXT_IDENTITY_SRC, &i, src)
            .ext(SADB_EXT_IDENTITY_DST, &i, dst)
    }

    fn udpencap(b: Builder) -> Builder {
        let u = SadbXUdpencap {
            sadb_x_udpencap_port: 4500u16.to_be(),
            ..SadbXUdpencap::default()
        };
        b.ext(SADB_X_EXT_UDPENCAP, &u, &[])
    }

    /// The message `m` without its extensions of the types `ts`.
    fn without(m: &[u8], ts: &[u16]) -> Vec<u8> {
        let mut v = m[..16].to_vec();
        let mut rest = &m[16..];
        while !rest.is_empty() {
            let len = 8 * usize::from(u16::from_ne_bytes([rest[0], rest[1]]));
            let (e, after) = rest.split_at(len);
            if !ts.contains(&u16::from_ne_bytes([e[2], e[3]])) {
                v.extend_from_slice(e);
            }
            rest = after;
        }
        let units = u16::try_from(v.len() / 8).expect("a message");
        v[4..6].copy_from_slice(&units.to_ne_bytes());
        v
    }

    /// The SA `spi` to `dst` of `domain`, of the protocol of `satype`.
    #[track_caller]
    fn found(domain: u32, satype: u8, spi: u32, dst: u32) -> Option<PoolArc<Tdb>> {
        let sproto = sadb_x_getsproto(satype);
        net_locked(|net| gettdb(net, domain, htonl(spi), &su(dst), sproto))
    }

    /// The six extensions of a flow from 10.1.2.3 port 99 to 10.9.8.7 port 80, of the networks
    /// 10.1/16 and 10.9.8/24 with the source's port left open; all but type `skip`.
    fn flow(mut b: Builder, skip: u16) -> Builder {
        let sin = |port: u16, a: [u8; 4]| {
            let mut v = vec![16, 2];
            v.extend(port.to_be_bytes());
            v.extend(a);
            v.resize(16, 0);
            v
        };
        let a = SadbAddress::default();
        let proto = |proto: u8, direction: u8| SadbProtocol {
            sadb_protocol_proto: proto,
            sadb_protocol_direction: direction,
            ..SadbProtocol::default()
        };
        for t in SADB_X_EXT_SRC_MASK..=SADB_X_EXT_DST_FLOW {
            if t == skip {
                continue;
            }
            b = match t {
                SADB_X_EXT_SRC_MASK => b.ext(t, &a, &sin(0, [255, 255, 0, 0])),
                SADB_X_EXT_DST_MASK => b.ext(t, &a, &sin(0xffff, [255, 255, 255, 0])),
                SADB_X_EXT_PROTOCOL => b.ext(t, &proto(6, 0), &[]),
                SADB_X_EXT_FLOW_TYPE => b.ext(t, &proto(1, 2), &[]),
                SADB_X_EXT_SRC_FLOW => b.ext(t, &a, &sin(99, [10, 1, 2, 3])),
                _ => b.ext(t, &a, &sin(80, [10, 9, 8, 7])),
            };
        }
        b
    }

    /// `SADB_ADD` of the SA `spi` from [`A`] to [`B`].
    fn add(p: &Proc, satype: u8, spi: u32) -> Builder {
        let b = sa(p.msg(SADB_ADD, satype), SADB_EXT_SA, spi);
        addr(addr(b, SADB_EXT_ADDRESS_SRC, A), SADB_EXT_ADDRESS_DST, B)
    }

    /// `SADB_UPDATE` of the same.
    fn update(p: &Proc, satype: u8, spi: u32) -> Builder {
        add(p, satype, spi).msg(|m| m.sadb_msg_type = SADB_UPDATE)
    }

    pub(crate) const KEYS: [u16; 2] = [SADB_EXT_KEY_AUTH, SADB_EXT_KEY_ENCRYPT];

    #[test]
    fn a_new_sa_is_added_and_its_key_never_told() {
        let p = Proc::new();
        let out = TDB_POOL.nout();
        let secret = [0x5c; 20];
        let error = |errno: u8, satype: u8| p.answer(SADB_ADD, errno, satype, &[]);

        // Every socket gets the message back, but for the keys.
        let b = sa(p.msg(SADB_ADD, TCP), SADB_EXT_SA, 0x1000);
        let b = lifetime(b, SADB_EXT_LIFETIME_CURRENT, [3, 5, 1_600_000_000, 0]);
        let b = lifetime(b, SADB_EXT_LIFETIME_HARD, [0, 1 << 33, 3600, 0]);
        let b = lifetime(b, SADB_EXT_LIFETIME_SOFT, [7, 0, 0, 60]);
        let b = addr(addr(b, SADB_EXT_ADDRESS_SRC, A), SADB_EXT_ADDRESS_DST, B);
        let b = key(
            key(b, SADB_EXT_KEY_AUTH, &secret),
            SADB_EXT_KEY_ENCRYPT,
            &[9; 8],
        );
        p.stripped(identities(b, b"left\0", b"right\0"), &KEYS);

        let tdb = found(0, TCP, 0x1000, B).expect("the new SA");
        net_locked(|net| {
            let n = tdb.n.get(net);
            assert_eq!((n.tdb_satype, n.tdb_sproto, n.tdb_seq), (TCP, 6, 7));
            assert_eq!((n.tdb_src, n.tdb_dst), (su(A), su(B)));
            assert_eq!(n.tdb_amxkey.as_deref(), Some(&secret[..]));
            assert_eq!((n.tdb_exp_bytes, n.tdb_exp_timeout), (1 << 33, 3600));
            assert_eq!((n.tdb_soft_allocations, n.tdb_soft_first_use), (7, 60));
            assert_eq!(n.tdb_established, 1_600_000_000);
            assert!(!n.tdb_ids_swapped);
            let ids = n.tdb_ids.as_ref().expect("the identities");
            assert_eq!(ids.id_local().data(), b"left\0\0\0\0");
        });
        assert_eq!(tdb.tdb_cur_allocations.load(Ordering::Relaxed), 3);
        assert!(!tdb.has_flags(TDBF_INVALID));
        // The one timeout that is counted from now: the tables', the timer's, ours.
        assert!(tdb.has_flags(TDBF_TIMER));
        assert_eq!(PoolArc::count(&tdb), 3);

        // There is one already, a larval one too: it stays as it was.
        let again = || key(add(&p, TCP, 0x1000), SADB_EXT_KEY_AUTH, b"another");
        p.answered(again(), error(E_EXIST, TCP));
        net_locked(|net| {
            assert_eq!(tdb.n.get(net).tdb_amxkey.as_deref(), Some(&secret[..]));
            tdb_delete(net, &tdb);
            let r = reserve_spi(net, 0, 0x1000, 0x1000, &su(A), &su(B), 6);
            assert_eq!(r, Ok(htonl(0x1000)));
        });
        drop(tdb);
        p.answered(again(), error(E_EXIST, TCP));
        let larval = found(0, TCP, 0x1000, B).expect("the reserved SA");
        assert!(larval.has_flags(TDBF_INVALID));
        drop(larval);
        empty(0);
        assert_eq!(TDB_POOL.nout(), out);

        // What the transform refuses: no key at all, one that is too long. What the parser
        // does: a state other than mature.
        p.refused(add(&p, TCP, 0x1000), Errno::EINVAL);
        p.refused(
            key(add(&p, TCP, 0x1000), SADB_EXT_KEY_AUTH, &[1; 88]),
            Errno::EINVAL,
        );
        let larval = SadbSa {
            sadb_sa_spi: htonl(0x1000),
            sadb_sa_state: SADB_SASTATE_LARVAL,
            ..SadbSa::default()
        };
        let b = p.msg(SADB_ADD, TCP).ext(SADB_EXT_SA, &larval, &[]);
        p.refused(addr(b, SADB_EXT_ADDRESS_DST, B), Errno::EINVAL);
        // A type without SAs, two switched off, and one that its transform refuses.
        p.answered(add(&p, 3, 0x1000), error(E_OPNOTSUPP, 3));
        let on = ESP_ENABLE.swap(0, Ordering::Relaxed);
        p.answered(add(&p, ESP, 0x1000), error(E_OPNOTSUPP, ESP));
        ESP_ENABLE.store(on, Ordering::Relaxed);
        let ipcomp = add(&p, SADB_X_SATYPE_IPCOMP, 0x1000);
        p.answered(ipcomp, error(E_OPNOTSUPP, SADB_X_SATYPE_IPCOMP));
        p.refused(add(&p, SADB_SATYPE_AH, 0x1000), Errno::EINVAL);
        assert!(spis(0).is_empty());

        // The SA is the message's domain's, and its packets go on in the second.
        let b = key(add(&p, TCP, 0x1000), SADB_EXT_KEY_AUTH, &secret);
        p.stripped(rdomain(b, 1, 3), &KEYS);
        let tdb = found(1, TCP, 0x1000, B).expect("the SA of domain 1");
        let post = net_locked(|net| tdb.n.get(net).tdb_rdomain_post);
        assert_eq!((tdb.tdb_rdomain, post), (1, 3));
        assert!(spis(0).is_empty());
        drop(tdb);
        empty(1);
        assert_eq!(TDB_POOL.nout(), out);
        // The collector's timeout for the unused identities is this test's.
        tdb_test_reset();
        p.done();
    }

    /// A larval SA's `SADB_UPDATE` makes it another SA, with what the reserved one counted.
    #[test]
    fn a_reserved_sa_is_filled_in() {
        let p = Proc::new();
        let out = TDB_POOL.nout();
        let reserve = |spi: u32| {
            net_locked(|net| reserve_spi(net, 0, spi, spi, &su(A), &su(B), 6)).expect("an SPI");
            found(0, TCP, spi, B).expect("the reserved SA")
        };
        let full = |spi: u32| {
            let b = key(update(&p, TCP, spi), SADB_EXT_KEY_AUTH, b"secret");
            identities(b, b"left\0", b"right\0")
        };
        let gone = p.answer(SADB_UPDATE, E_SRCH, TCP, &[]);
        p.answered(full(0x1000), gone.clone());

        let old = reserve(0x1000);
        old.tdb_cur_allocations.store(5, Ordering::Relaxed);
        // Refused by the transform: the reserved one stays.
        p.refused(update(&p, TCP, 0x1000), Errno::EINVAL);
        assert_eq!(TDB_POOL.nout(), out + 1);
        // Five of the flow's six extensions.
        p.refused(flow(full(0x1000), SADB_X_EXT_PROTOCOL), Errno::EINVAL);
        assert_eq!(PoolArc::count(&old), 3, "its embryonic life goes on");

        p.stripped(full(0x1000), &KEYS);
        let new = found(0, TCP, 0x1000, B).expect("the SA");
        assert!(!core::ptr::eq(&*old, &*new));
        assert!(!new.has_flags(TDBF_INVALID | TDBF_TIMER));
        assert_eq!(new.tdb_cur_allocations.load(Ordering::Relaxed), 5);
        assert_eq!(PoolArc::count(&old), 1, "neither on a table nor timed");
        net_locked(|net| {
            let n = new.n.get(net);
            assert_eq!(n.tdb_amxkey.as_deref(), Some(&b"secret"[..]));
            // The SA is the peer's half: the local identity is the destination's.
            assert!(n.tdb_ids_swapped);
            let ids = n.tdb_ids.as_ref().expect("the identities");
            assert_eq!(ids.id_local().data(), b"right\0\0\0");
        });
        drop(old);
        assert_eq!(TDB_POOL.nout(), out + 1);

        // It is mature now: no keys and no identities any more.
        p.refused(full(0x1000), Errno::EINVAL);
        drop(new);
        empty(0);
        assert_eq!(TDB_POOL.nout(), out);
        tdb_test_reset();
        p.done();
    }

    /// The SA of a message that names a routing table which is no domain of its own is of the
    /// domain the table belongs to (docs/OPENBSD_BUGS.md row 966). It is iked's case, run in
    /// such a table: its `SADB_GETSPI`, which names none, is of its socket's domain; the
    /// `SADB_UPDATE` that names its own table finds the SPI reserved there, and a packet of the
    /// table, or of the domain, finds the SA. Table 3 is of domain 1; there is no table 2.
    #[test]
    fn an_sa_is_of_the_domain_that_the_table_named_belongs_to() {
        let p = Proc::new();
        let _crypto = software_crypto();
        let out = TDB_POOL.nout();
        let iked = p.f.open(3);
        let ends = [&sin(A)[..], &sin(B)[..]];
        let one = SadbSpirange {
            sadb_spirange_min: 0x1000,
            sadb_spirange_max: 0x1000,
            ..SadbSpirange::default()
        };
        let b = addr(p.msg(SADB_GETSPI, ESP), SADB_EXT_ADDRESS_SRC, A);
        let b = addr(b, SADB_EXT_ADDRESS_DST, B).ext(SADB_EXT_SPIRANGE, &one, &[]);
        let ask = |b: Builder| {
            let m = b.build();
            assert_eq!(send(p.f.p, &iked, &m, 0), Ok(m.len()));
            let mut got = drain(&p.f, &iked);
            assert_eq!(got.len(), 1);
            // `sadb_msg_errno`.
            assert_eq!(got.remove(0)[2], 0);
        };
        ask(b);
        assert_eq!((spis(0), spis(1), spis(3)), (vec![], vec![0x1000], vec![]));
        let update = |b: Builder| b.msg(|m| m.sadb_msg_type = SADB_UPDATE);
        // Its packets go on in domain 0, where the policy's traffic is.
        ask(rdomain(update(esp(&p, 0x1000, ends, 0)), 3, 0));
        let tdb = found(1, ESP, 0x1000, B).expect("the SA");
        assert!(!tdb.has_flags(TDBF_INVALID));
        let domains = || {
            (
                tdb.tdb_rdomain,
                net_locked(|net| tdb.n.get(net).tdb_rdomain_post),
            )
        };
        assert_eq!(domains(), (1, 0));
        // An SA added by the table and one by the domain are the same.
        for table in [1, 3] {
            let b = rdomain(esp(&p, 0x1000, ends, 0), table, 0);
            p.answered(b, p.answer(SADB_ADD, E_EXIST, ESP, &[]));
        }

        // A packet too short for its transform, which drops it once the SA was found.
        let received = || tdb.counter(TdbCounters::TdbIpackets);
        let mut packet = [0u8; 36];
        (packet[0], packet[3], packet[9]) = (0x45, 36, 50);
        packet[12..16].copy_from_slice(&A.to_be_bytes());
        packet[16..20].copy_from_slice(&B.to_be_bytes());
        packet[20..24].copy_from_slice(&0x1000u32.to_be_bytes());
        for (table, hit) in [(3, 1), (1, 1), (0, 0)] {
            let m = chain(&[&packet]);
            m.m_pkthdr().ph_rtableid.set(table);
            let before = received();
            let lock = NETLOCK.read();
            let net = NetHeld::of(&lock).expect("the net lock's witness");
            let (af, esp) = (
                i32::from(AF_INET),
                i32::from(tdb.n.get(&net.reader()).tdb_sproto),
            );
            let mut m = Some(m);
            ipsec_common_input(&mut m, 20, 9, af, esp, false, &net);
            drop(lock);
            assert!(m.is_none());
            assert_eq!(received() - before, hit, "{table}");
        }

        // The answers to a request by either say the SA's own domain, 1. A request by the
        // sender's domain, 0, does not find it.
        let by = |table: u16| {
            let b = sa(p.msg(SADB_DELETE, ESP), SADB_EXT_SA, 0x1000);
            rdomain(addr(b, SADB_EXT_ADDRESS_DST, B), table, 0)
        };
        p.answered(by(0), p.answer(SADB_DELETE, E_SRCH, ESP, &[]));
        for table in [1, 3] {
            let m = by(table).msg(|m| m.sadb_msg_type = SADB_GET).build();
            assert_eq!(send(p.f.p, &p.so, &m, 0), Ok(m.len()));
            let got = drain(&p.f, &p.so).remove(0);
            let said = ext(37, &[&1u16.to_ne_bytes(), &0u16.to_ne_bytes()]);
            assert!(got.windows(8).any(|w| w == said), "{table}");
        }
        p.echoed(by(3));
        assert!(spis(1).is_empty());
        drop(tdb);
        assert_eq!(TDB_POOL.nout(), out);

        // A second table that is no domain is kept as it is: the packets are routed by it. One
        // that does not exist, first or second, is refused.
        p.stripped(rdomain(esp(&p, 0x1000, ends, 0), 1, 3), &KEYS);
        let tdb = found(1, ESP, 0x1000, B).expect("the SA");
        assert_eq!(net_locked(|net| tdb.n.get(net).tdb_rdomain_post), 3);
        drop(tdb);
        empty(1);
        for (first, second) in [(2, 0), (0, 2)] {
            p.refused(
                rdomain(esp(&p, 0x1000, ends, 0), first, second),
                Errno::EINVAL,
            );
        }
        assert_eq!(TDB_POOL.nout(), out);
        drain(&p.f, &iked);
        let Proc { f, so } = p;
        f.done(vec![so, iked]);
    }

    /// The keys of [`esp`].
    pub(crate) const ENCKEY: [u8; 16] = *b"0123456789abcdef";
    pub(crate) const AUTHKEY: [u8; 32] = *b"an authentication key, 32 bytes.";

    /// `SADB_ADD` of the ESP tunnel SA `spi` between the socket addresses `ends` (source,
    /// destination), as ipsecctl(8) asks for one: AES-128-CBC with HMAC-SHA2-256.
    pub(crate) fn esp(p: &Proc, spi: u32, ends: [&[u8]; 2], replay: u8) -> Builder {
        let sa = SadbSa {
            sadb_sa_spi: htonl(spi),
            sadb_sa_replay: replay,
            sadb_sa_state: SADB_SASTATE_MATURE,
            sadb_sa_auth: SADB_X_AALG_SHA2_256,
            sadb_sa_encrypt: SADB_X_EALG_AES,
            sadb_sa_flags: SADB_X_SAFLAGS_TUNNEL,
            ..SadbSa::default()
        };
        let a = SadbAddress::default();
        let b = p.msg(SADB_ADD, ESP).ext(SADB_EXT_SA, &sa, &[]);
        let b = b
            .ext(SADB_EXT_ADDRESS_SRC, &a, ends[0])
            .ext(SADB_EXT_ADDRESS_DST, &a, ends[1]);
        key(
            key(b, SADB_EXT_KEY_AUTH, &AUTHKEY),
            SADB_EXT_KEY_ENCRYPT,
            &ENCKEY,
        )
    }

    /// The software crypto driver alone, for a test whose SAs have keys. After [`Fix`].
    pub(crate) fn software_crypto() -> MutexGuard<'static, ()> {
        let turn = crypto_serial();
        crypto_test_reset();
        kernel_lock();
        swcr_init();
        kernel_unlock();
        turn
    }

    /// An SA refused by crypto(9), once its keys were copied: they are wiped, and the message
    /// with them ([`Proc::refused`]).
    #[test]
    fn a_refused_sa_leaves_no_key() {
        let p = Proc::new();
        let _crypto = software_crypto();
        let out = TDB_POOL.nout();
        kernel_lock();
        assert_eq!(crypto_unregister(0, CRYPTO_AES_CBC), Ok(()));
        kernel_unlock();
        testipsec::keys_dropped();
        p.refused(esp(&p, 0x1000, [&sin(A), &sin(B)], 0), Errno::EINVAL);
        let mut keys = testipsec::keys_dropped();
        keys.sort_unstable();
        assert_eq!(keys, [(16, true), (32, true)]);
        assert!(spis(0).is_empty());
        assert_eq!(TDB_POOL.nout(), out);
        p.done();
    }

    /// The parser lets an address of no family through in a message about TCP signatures, as
    /// long as the longest there is: a longer one is refused before anything is done.
    #[test]
    fn an_sa_may_be_between_addresses_of_no_family() {
        let p = Proc::new();
        let zero = |fill: u8, len: u8| {
            let mut a = vec![fill; usize::from(len)];
            (a[0], a[1]) = (len, 0);
            a
        };
        let a = SadbAddress::default();
        let ask = |src: &[u8], dst: &[u8]| {
            let r = SadbSpirange {
                sadb_spirange_min: 0x1000,
                sadb_spirange_max: 0x1000,
                ..SadbSpirange::default()
            };
            let b = p.msg(SADB_GETSPI, TCP).ext(SADB_EXT_ADDRESS_SRC, &a, src);
            b.ext(SADB_EXT_ADDRESS_DST, &a, dst)
                .ext(SADB_EXT_SPIRANGE, &r, &[])
        };
        let (src, dst) = (zero(0x51, 28), zero(0xd5, 28));
        for long in [29, 56, 200, u8::MAX] {
            let bad = zero(0x99, long);
            p.refused(ask(&bad, &dst), Errno::EINVAL);
            p.refused(ask(&src, &bad), Errno::EINVAL);
        }
        assert!(spis(0).is_empty());

        let padded = |t: u16, a: &[u8]| ext(t, &[&[0; 4], a, &[0; 4]]);
        let told = [
            sa_ext(1, 0x1000, [0, 0, 0, 0], 0),
            padded(5, &src),
            padded(6, &dst),
        ];
        p.answered(ask(&src, &dst), p.answer(SADB_GETSPI, 0, TCP, &told));
        let one =
            |ty: u8| sa(p.msg(ty, TCP), SADB_EXT_SA, 0x1000).ext(SADB_EXT_ADDRESS_DST, &a, &dst);
        let m = one(SADB_GET).build();
        assert_eq!(send(p.f.p, &p.so, &m, 0), Ok(m.len()));
        let got = exts(&drain(&p.f, &p.so)[0]);
        assert!(told[1..].iter().all(|e| got.contains(e)), "{got:?}");
        p.echoed(one(SADB_DELETE));
        assert!(spis(0).is_empty());
        p.done();
    }

    /// The `SADB_UPDATE` of a mature SA: what it may change, and what it may not.
    #[test]
    fn a_mature_sa_is_changed_in_place() {
        let p = Proc::tagged();
        let out = TDB_POOL.nout();
        let tdb = put_sa(0, ESP, 0x1000, B);
        net_locked(|net| tdb.n.get_mut(net).tdb_amxkey = SaKey::new(b"mine", M_NOWAIT));

        // Keys, identities and a sensitivity are refused before anything is changed.
        let hard = |b: Builder| lifetime(b, SADB_EXT_LIFETIME_HARD, [0, 0, 3600, 0]);
        let upd = || {
            let b = sa(p.msg(SADB_UPDATE, ESP), SADB_EXT_SA, 0x1000);
            addr(
                addr(hard(b), SADB_EXT_ADDRESS_SRC, C),
                SADB_EXT_ADDRESS_DST,
                B,
            )
        };
        let i = SadbIdent {
            sadb_ident_type: SADB_IDENTTYPE_FQDN,
            ..SadbIdent::default()
        };
        for m in [
            key(upd(), SADB_EXT_KEY_AUTH, b"theirs"),
            key(upd(), SADB_EXT_KEY_ENCRYPT, b"theirs"),
            upd().ext(SADB_EXT_IDENTITY_SRC, &i, b"x\0"),
            upd().ext(SADB_EXT_IDENTITY_DST, &i, b"x\0"),
        ] {
            p.refused(m, Errno::EINVAL);
        }
        assert_eq!(tdb.tdb_flags(), 0);

        // The lifetimes, the source, and what pf, enc and sec read.
        let tag = SadbXTag::default();
        let tap = SadbXTap {
            sadb_x_tap_unit: 9,
            ..SadbXTap::default()
        };
        let iface = SadbXIface {
            sadb_x_iface_unit: 4,
            sadb_x_iface_direction: 1,
            ..SadbXIface::default()
        };
        let tagged = |name: &[u8]| {
            upd()
                .ext(SADB_X_EXT_TAG, &tag, name)
                .ext(SADB_X_EXT_TAP, &tap, &[])
                .ext(SADB_X_EXT_IFACE, &iface, &[])
        };
        p.echoed(tagged(b"web\0"));
        let id = net_locked(|net| {
            let n = tdb.n.get(net);
            assert_eq!((n.tdb_src, n.tdb_dst), (su(C), su(B)));
            assert_eq!((n.tdb_exp_timeout, n.tdb_tap), (3600, 9));
            assert_eq!((n.tdb_iface, n.tdb_iface_dir), (4, 1));
            assert_eq!(n.tdb_amxkey.as_deref(), Some(&b"mine"[..]));
            n.tdb_tag()
        });
        assert!(tdb.has_flags(TDBF_TIMER) && tdb.has_flags(TDBF_IFACE));
        assert_eq!(PoolArc::count(&tdb), 3, "the tables', the timer's, ours");
        // The tag it had is given back (docs/OPENBSD_BUGS.md row 632).
        let known = |name: &[u8]| {
            let mut n = [0; PF_TAG_NAME_SIZE];
            n[..name.len()].copy_from_slice(name);
            pf_tagname2tag(&n, false)
        };
        assert_ne!(id, 0);
        p.echoed(tagged(b"mail\0"));
        assert_eq!(known(b"web"), 0);
        let mail = known(b"mail");
        assert_ne!(mail, 0);
        pf_tag_unref(mail);

        // A flow of a mature SA is looked at, and neither kept nor masked in the answer.
        p.echoed(flow(upd(), 0));
        assert_eq!(net_locked(|net| tdb.n.get(net).tdb_filter.sen_type()), 0);

        // Another destination: the SA is found by it alone, and by its source.
        let b = sa(p.msg(SADB_UPDATE, ESP), SADB_EXT_SA, 0x1000);
        let b = addr(addr(b, SADB_EXT_ADDRESS_SRC, A), SADB_EXT_ADDRESS_DST, B);
        p.echoed(addr(b, SADB_EXT_ADDRESS_PROXY, C));
        assert!(found(0, ESP, 0x1000, B).is_none());
        let moved = found(0, ESP, 0x1000, C).expect("the SA by its new address");
        assert!(core::ptr::eq(&*moved, &*tdb));
        p.answered(upd(), p.answer(SADB_UPDATE, E_SRCH, ESP, &[]));

        // Not to where another SA has its number and its protocol: refused, and nothing of the
        // message is taken (docs/OPENBSD_BUGS.md row 785). A reserved one has the number too.
        let to_b = || {
            let b = sa(p.msg(SADB_UPDATE, ESP), SADB_EXT_SA, 0x1000);
            let b = lifetime(b, SADB_EXT_LIFETIME_HARD, [0, 0, 60, 0]);
            let b = addr(addr(b, SADB_EXT_ADDRESS_SRC, B), SADB_EXT_ADDRESS_DST, C);
            addr(b, SADB_EXT_ADDRESS_PROXY, B)
        };
        let there = || p.answer(SADB_UPDATE, E_EXIST, ESP, &[]);
        let twin = put_sa(0, ESP, 0x1000, B);
        for reserved in [false, true] {
            if reserved {
                net_locked(|net| {
                    tdb_delete(net, &twin);
                    reserve_spi(net, 0, 0x1000, 0x1000, &su(A), &su(B), 50)
                })
                .expect("the SPI");
            }
            p.answered(to_b(), there());
            net_locked(|net| {
                let n = tdb.n.get(net);
                assert_eq!((n.tdb_src, n.tdb_dst), (su(A), su(C)));
                assert_eq!(n.tdb_exp_timeout, 3600);
            });
        }
        drop((moved, twin));
        // Its own destination again, and one where the number is another protocol's or another
        // domain's, are free.
        net_locked(|net| {
            let larval = gettdb(net, 0, htonl(0x1000), &su(B), 50).expect("the reserved SA");
            tdb_delete(net, &larval);
        });
        drop(put_sa(0, TCP, 0x1000, B));
        drop(put_sa(1, ESP, 0x1000, B));
        let b = sa(p.msg(SADB_UPDATE, ESP), SADB_EXT_SA, 0x1000);
        let b = addr(addr(b, SADB_EXT_ADDRESS_SRC, A), SADB_EXT_ADDRESS_DST, C);
        p.echoed(addr(b, SADB_EXT_ADDRESS_PROXY, C));
        p.echoed(to_b());
        let n = net_locked(|net| (tdb.n.get(net).tdb_src, tdb.n.get(net).tdb_dst));
        assert_eq!(n, (su(B), su(B)));
        drop(tdb);
        empty(1);
        empty(0);
        assert_eq!(known(b"mail"), 0, "the SA's tag went with it");
        assert_eq!(TDB_POOL.nout(), out);
        p.done();
    }

    /// The seconds a timeout has left; the tests' clock does not tick.
    fn left(to: &Timeout) -> Option<i32> {
        let ticks = to.time().wrapping_sub(ticks());
        to.pending().then(|| (ticks - 1) / timeout::hz())
    }

    /// An SA whose message says when it was first used starts the lifetimes counted from that
    /// time, added whole or made mature; one that was not used leaves them to its first packet
    /// (docs/OPENBSD_BUGS.md row 964).
    #[test]
    fn a_new_sa_that_was_used_already_runs_out_by_its_first_use() {
        const NOW: i64 = 1_700_000_000;
        testipsec::clock();
        let _tc = tc::tests::LOCK
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let p = Proc::new();
        tc::tc_setrealtimeclock(&Timespec::new(NOW, 0));
        let out = TDB_POOL.nout();
        // [established, first used] and what is left of [600, 300, 90, 40] seconds: the hard and
        // the soft lifetime from the establishment, whole for a new SA, then from the first use.
        for (current, want) in [
            (None, [Some(600), Some(300), None, None]),
            (Some([NOW, 0]), [Some(600), Some(300), None, None]),
            (
                Some([NOW - 60, NOW - 50]),
                [Some(600), Some(300), Some(40), Some(0)],
            ),
            (
                Some([NOW - 200, NOW - 100]),
                [Some(600), Some(300), Some(0), Some(0)],
            ),
            (
                Some([NOW, NOW + 1000]),
                [Some(600), Some(300), Some(90), Some(40)],
            ),
        ] {
            for larval in [false, true] {
                let mut ty = SADB_ADD;
                if larval {
                    net_locked(|net| reserve_spi(net, 0, 0x1000, 0x1000, &su(A), &su(B), 6))
                        .expect("a reserved SPI");
                    ty = SADB_UPDATE;
                }
                // The extensions in the order of their types, as the answer has them.
                let mut b = sa(p.msg(ty, TCP), SADB_EXT_SA, 0x1000);
                if let Some(c) = current {
                    let [e, f] = c.map(i64::cast_unsigned);
                    b = lifetime(b, SADB_EXT_LIFETIME_CURRENT, [0, 0, e, f]);
                }
                let b = lifetime(b, SADB_EXT_LIFETIME_HARD, [0, 0, 600, 90]);
                let b = lifetime(b, SADB_EXT_LIFETIME_SOFT, [0, 0, 300, 40]);
                let b = addr(addr(b, SADB_EXT_ADDRESS_SRC, A), SADB_EXT_ADDRESS_DST, B);
                p.stripped(key(b, SADB_EXT_KEY_AUTH, b"secret"), &KEYS);
                let tdb = found(0, TCP, 0x1000, B).expect("the new SA");
                let got = testipsec::timeouts(&tdb).map(left);
                assert_eq!(got, want, "{current:?} {larval}");
                drop(tdb);
                empty(0);
                assert_eq!(TDB_POOL.nout(), out);
            }
        }
        p.done();
    }

    /// The lifetimes counted from an SA's first use: a `SADB_UPDATE` of one that was used gives
    /// them what is left of the new ones (docs/OPENBSD_BUGS.md row 581), and one of an SA that
    /// was not leaves them to its first packet. Those counted from its establishment get what is
    /// left too, and an update that brings none leaves them alone (row 878).
    #[test]
    fn a_used_sa_s_lifetimes_follow_its_update() {
        const NOW: i64 = 1_700_000_000;
        // Nothing sets the clock beside the test: its lock before the fixture's.
        testipsec::clock();
        let _tc = tc::tests::LOCK
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let p = Proc::new();
        tc::tc_setrealtimeclock(&Timespec::new(NOW, 0));
        let out = TDB_POOL.nout();
        let tdb = put_sa(0, ESP, 0x1000, B);
        let timeouts = testipsec::timeouts(&tdb);
        let first = || (left(timeouts[2]), left(timeouts[3]));
        let now = || (left(timeouts[0]), left(timeouts[1]));
        // An update with the bounds [from now, from the first use], the hard ones first.
        let bound = |[hard, first]: [u64; 2], [soft, sfirst]: [u64; 2]| {
            let b = sa(p.msg(SADB_UPDATE, ESP), SADB_EXT_SA, 0x1000);
            let b = lifetime(b, SADB_EXT_LIFETIME_HARD, [0, 0, hard, first]);
            let b = lifetime(b, SADB_EXT_LIFETIME_SOFT, [0, 0, soft, sfirst]);
            let b = addr(b, SADB_EXT_ADDRESS_SRC, A);
            p.echoed(addr(b, SADB_EXT_ADDRESS_DST, B));
        };
        bound([0, 60], [0, 40]);
        assert_eq!(first(), (None, None), "not used yet");
        net_locked(|net| tdb_arm_firstuse(net, &tdb));
        assert_eq!(first(), (Some(60), Some(40)));

        // Ten seconds later the bounds are raised.
        tc::tc_setrealtimeclock(&Timespec::new(NOW + 10, 0));
        bound([0, 3600], [0, 1800]);
        assert_eq!(first(), (Some(3590), Some(1790)));
        // Past already: at once. No bound any more: its handler finds no flag.
        bound([0, 5], [0, 0]);
        assert_eq!(first().0, Some(0));
        assert!(!tdb.has_flags(TDBF_SOFT_FIRSTUSE));
        // A clock set back counts from now.
        tc::tc_setrealtimeclock(&Timespec::new(NOW - 100, 0));
        bound([0, 50], [0, 20]);
        assert_eq!(first(), (Some(50), Some(20)));
        // An update that names no lifetime leaves them as they run, though the clock was put
        // long past the first use since.
        tc::tc_setrealtimeclock(&Timespec::new(NOW + 86_400, 0));
        p.echoed(update(&p, ESP, 0x1000));
        assert_eq!(first(), (Some(50), Some(20)));

        // The two that count from the establishment: whole when the SA has none, 0.
        bound([600, 0], [300, 0]);
        assert_eq!(now(), (Some(600), Some(300)));
        // A hundred seconds ago.
        net_locked(|net| tdb.n.get_mut(net).tdb_established = NOW);
        tc::tc_setrealtimeclock(&Timespec::new(NOW + 100, 0));
        bound([600, 0], [300, 0]);
        assert_eq!(now(), (Some(500), Some(200)));
        assert_eq!(PoolArc::count(&tdb), 6, "the tables', four timeouts', ours");
        // Ten seconds of ticks, which no wheel runs, and an update that names no lifetime, as
        // iked's of an address: they run on.
        TICKS.fetch_add(1000, Ordering::Relaxed);
        p.echoed(update(&p, ESP, 0x1000));
        assert_eq!(now(), (Some(490), Some(190)));
        TICKS.fetch_sub(1000, Ordering::Relaxed);
        // The hard one alone: the soft one runs on.
        let with = |t: u16, addtime: u64, usetime: u64| {
            let b = sa(p.msg(SADB_UPDATE, ESP), SADB_EXT_SA, 0x1000);
            let b = lifetime(b, t, [0, 0, addtime, usetime]);
            let b = addr(b, SADB_EXT_ADDRESS_SRC, A);
            p.echoed(addr(b, SADB_EXT_ADDRESS_DST, B));
        };
        with(SADB_EXT_LIFETIME_HARD, 1100, 0);
        assert_eq!(now(), (Some(1000), Some(200)));
        // A lifetime past already runs out at the next tick, by its own handler.
        bound([100, 0], [50, 0]);
        assert_eq!(now(), (Some(0), Some(0)));
        // A message that says anew when the SA was established and first used starts all four
        // from there, though it brings no bound; one that says it was not used, the first two.
        bound([600, 90], [300, 80]);
        let since = |established: i64, first: i64| {
            let was = [established, first].map(i64::cast_unsigned);
            with(SADB_EXT_LIFETIME_CURRENT, was[0], was[1]);
        };
        since(NOW + 60, NOW + 70);
        assert_eq!(now(), (Some(560), Some(260)));
        assert_eq!(first(), (Some(60), Some(50)));
        since(NOW + 80, 0);
        assert_eq!(now(), (Some(580), Some(280)));
        assert_eq!(first(), (Some(60), Some(50)), "as they were armed");
        // One that says neither, 0, leaves the establishment as it was.
        since(0, 0);
        assert_eq!(now(), (Some(580), Some(280)));
        let established = net_locked(|net| tdb.n.get(net).tdb_established);
        assert_eq!(established, NOW + 80);

        drop(tdb);
        empty(0);
        assert_eq!(TDB_POOL.nout(), out, "every timeout gave its handle back");
        p.done();
    }

    /// An SA that an update gives an interface leaves the tables that a packet's policy is
    /// matched with, and goes whole when it is deleted (docs/OPENBSD_BUGS.md row 784).
    #[test]
    fn an_sa_given_an_interface_is_found_by_its_number_alone() {
        let p = Proc::new();
        let out = TDB_POOL.nout();
        let by_address = || {
            net_locked(|net| {
                let (a, b) = (su(A), su(B));
                [
                    gettdbbydst(net, 0, &b, 50, None, None, None),
                    gettdbbysrc(net, 0, &a, 50, None, None, None),
                    gettdbbysrcdst(net, 0, 0, &a, &b, 50),
                ]
                .map(|t| t.is_some())
            })
        };
        drop(put_sa(0, ESP, 0x1000, B));
        assert_eq!(by_address(), [true; 3]);
        let i = SadbXIface::default();
        p.echoed(update(&p, ESP, 0x1000).ext(SADB_X_EXT_IFACE, &i, &[]));
        assert_eq!(by_address(), [false; 3]);
        assert!(found(0, ESP, 0x1000, B).is_some());
        let b = sa(p.msg(SADB_DELETE, ESP), SADB_EXT_SA, 0x1000);
        p.echoed(addr(b, SADB_EXT_ADDRESS_DST, B));
        assert_eq!(TDB_POOL.nout(), out);
        // The buckets are as they were: another SA of the same names is found and goes.
        drop(put_sa(0, ESP, 0x1000, B));
        assert_eq!(by_address(), [true; 3]);
        empty(0);
        assert_eq!(by_address(), [false; 3]);
        p.done();
    }

    /// The counters that the parser lets into a request and that nothing imports: the request is
    /// carried out and its answer says them again, where the C's `write(2)` is `EPERM` and
    /// nobody is told (docs/OPENBSD_BUGS.md row 781).
    #[test]
    fn a_request_with_an_sa_s_counters_is_answered_with_them() {
        let p = Proc::new();
        let replay = |b: Builder| b.ext(SADB_X_EXT_REPLAY, &SadbXReplay::default(), &[]);
        let counter = |b: Builder| b.ext(SADB_X_EXT_COUNTER, &SadbXCounter::default(), &[]);
        let last = |b: Builder| lifetime(b, SADB_X_EXT_LIFETIME_LASTUSE, [0, 0, 0, 9]);
        let new = |spi: u32| key(add(&p, TCP, spi), SADB_EXT_KEY_AUTH, b"secret");
        for (spi, b) in
            (0x1000..).zip([replay(new(0x1000)), counter(new(0x1001)), last(new(0x1002))])
        {
            p.stripped(b, &KEYS);
            assert!(found(0, TCP, spi, B).is_some(), "{spi:x}");
        }
        for (n, more) in (1..).zip([&replay as &dyn Fn(Builder) -> Builder, &counter]) {
            let b = sa(p.msg(SADB_UPDATE, TCP), SADB_EXT_SA, 0x1000);
            let b = lifetime(b, SADB_EXT_LIFETIME_HARD, [n, 0, 0, 0]);
            let b = addr(b, SADB_EXT_ADDRESS_SRC, A);
            p.echoed(more(addr(b, SADB_EXT_ADDRESS_DST, B)));
            let tdb = found(0, TCP, 0x1000, B).expect("the SA");
            let bound = net_locked(|net| tdb.n.get(net).tdb_exp_allocations);
            assert_eq!(u64::from(bound), n);
        }
        // An update has no place for a last use: the parser's refusal, nothing done.
        let b = lifetime(
            update(&p, TCP, 0x1000),
            SADB_EXT_LIFETIME_HARD,
            [9, 0, 0, 0],
        );
        p.refused(last(b), Errno::EINVAL);
        let tdb = found(0, TCP, 0x1000, B).expect("the SA");
        assert_eq!(net_locked(|net| tdb.n.get(net).tdb_exp_allocations), 2);
        drop(tdb);
        empty(0);
        p.done();
    }

    /// The flow of a new SA: whole or not at all, stored masked, and masked in the answer.
    #[test]
    fn a_flow_comes_whole_and_goes_back_masked() {
        let p = Proc::new();
        let secret = |b: Builder| key(b, SADB_EXT_KEY_AUTH, b"secret");
        for skip in SADB_X_EXT_SRC_MASK..=SADB_X_EXT_DST_FLOW {
            p.refused(flow(secret(add(&p, TCP, 0x1000)), skip), Errno::EINVAL);
            p.refused(flow(update(&p, ESP, 0x1000), skip), Errno::EINVAL);
        }
        assert!(spis(0).is_empty());

        let sent = flow(secret(add(&p, TCP, 0x1000)), 0).build();
        let mut want = without(&sent, &KEYS);
        // 10.1.2.3 port 99 under 255.255.0.0 port 0, and 10.9.8.7 port 80 under
        // 255.255.255.0 port 0xffff.
        for (was, masked) in [
            ([0u8, 99, 10, 1, 2, 3], [0u8, 0, 10, 1, 0, 0]),
            ([0, 80, 10, 9, 8, 7], [0, 80, 10, 9, 8, 0]),
        ] {
            let at = want
                .windows(6)
                .position(|w| w == was)
                .expect("the flow's address");
            want[at..at + 6].copy_from_slice(&masked);
        }
        assert_eq!(send(p.f.p, &p.so, &sent, 0), Ok(sent.len()));
        assert_eq!(drain(&p.f, &p.so), vec![want]);
        p.f.no_buffers();
        let tdb = found(0, TCP, 0x1000, B).expect("the SA");
        net_locked(|net| {
            let n = tdb.n.get(net);
            assert_eq!(n.tdb_filter.sen_type(), SENT_IP4);
            assert_eq!(n.tdb_filter.sen_ip_src().s_addr, htonl(0x0a01_0000));
            assert_eq!(n.tdb_filter.sen_ip_dst().s_addr, htonl(0x0a09_0800));
            assert_eq!(n.tdb_filter.sen_dport(), 80u16.to_be());
            assert_eq!(n.tdb_filtermask.sen_ip_src().s_addr, htonl(0xffff_0000));
        });
        drop(tdb);
        empty(0);

        // IPv6, and the four bytes after a sockaddr_in6 come back as they were sent.
        let sin6 = |port: u16, a: [u8; 16], pad: u8| {
            let mut v = vec![28, 24];
            v.extend(port.to_be_bytes());
            v.extend([0; 4]);
            v.extend(a);
            v.extend([0; 4]);
            v.extend([pad; 4]);
            v
        };
        let mut a6 = [0x11; 16];
        a6[0] = 0x20;
        let mut m6 = [0; 16];
        m6[..5].fill(0xff);
        let mut r6 = [0; 16];
        r6[..5].copy_from_slice(&a6[..5]);
        let a = SadbAddress::default();
        let six = |b: Builder, src: &[u8], dst: &[u8]| {
            b.ext(SADB_X_EXT_SRC_MASK, &a, &sin6(0, m6, 0))
                .ext(SADB_X_EXT_DST_MASK, &a, &sin6(0, m6, 0))
                .ext(SADB_X_EXT_PROTOCOL, &SadbProtocol::default(), &[])
                .ext(SADB_X_EXT_FLOW_TYPE, &SadbProtocol::default(), &[])
                .ext(SADB_X_EXT_SRC_FLOW, &a, src)
                .ext(SADB_X_EXT_DST_FLOW, &a, dst)
        };
        let m = secret(add(&p, TCP, 0x1000));
        let m = six(m, &sin6(99, a6, 0x77), &sin6(80, a6, 0x88)).build();
        let want = six(add(&p, TCP, 0x1000), &sin6(0, r6, 0x77), &sin6(0, r6, 0x88));
        assert_eq!(send(p.f.p, &p.so, &m, 0), Ok(m.len()));
        assert_eq!(drain(&p.f, &p.so), vec![want.build()]);
        empty(0);

        // No memory for the masked addresses, or for the SA's key: no SA, and nothing kept. None
        // for the answer: the SA is there all the same, as in the C.
        let out = TDB_POOL.nout();
        let (mut refused, mut unanswered) = (0, 0);
        for skip in 0.. {
            fail_pages(skip, 1);
            let r = send(p.f.p, &p.so, &sent, 0);
            fail_pages(0, 0);
            if r.is_ok() {
                break;
            }
            assert!(
                matches!(r, Err(Errno::ENOMEM | Errno::EINVAL | Errno::ENOBUFS)),
                "{r:?}"
            );
            assert!(drain(&p.f, &p.so).is_empty());
            p.f.no_buffers();
            if spis(0).is_empty() {
                assert_eq!(unanswered, 0, "{skip}: {r:?}");
                refused += 1;
            } else {
                unanswered += 1;
                empty(0);
            }
            assert_eq!(TDB_POOL.nout(), out, "{skip}: {r:?}");
        }
        assert!(refused >= 2, "the message's buffer and the flow's");
        assert!(unanswered >= 1, "the answer's");
        drain(&p.f, &p.so);
        empty(0);
        p.done();
    }

    /// UDP encapsulation is ESP's, and has its switch.
    #[test]
    fn udp_encapsulation_is_esp_s_and_switched() {
        let p = Proc::new();
        let gone = || p.answer(SADB_UPDATE, E_SRCH, ESP, &[]);
        let on = UDPENCAP_ENABLE.swap(1, Ordering::Relaxed);
        // Past the check there is no such SA.
        p.answered(udpencap(update(&p, ESP, 0x1000)), gone());
        p.refused(udpencap(update(&p, TCP, 0x1000)), Errno::EINVAL);
        let b = key(add(&p, TCP, 0x1000), SADB_EXT_KEY_AUTH, b"secret");
        p.refused(udpencap(b), Errno::EINVAL);
        let tdb = put_sa(0, ESP, 0x1000, B);
        p.echoed(udpencap(update(&p, ESP, 0x1000)));
        let port = net_locked(|net| tdb.n.get(net).tdb_udpencap_port);
        assert_eq!(port, 4500u16.to_be());
        UDPENCAP_ENABLE.store(0, Ordering::Relaxed);
        p.refused(udpencap(update(&p, ESP, 0x1000)), Errno::EINVAL);
        p.refused(udpencap(add(&p, ESP, 0x1001)), Errno::EINVAL);
        UDPENCAP_ENABLE.store(on, Ordering::Relaxed);
        drop(tdb);
        empty(0);
        p.done();
    }

    /// Where the dumps of `net.key` go in the double's user memory: bpf(4)'s tests' range,
    /// under the memory lock that the fixture holds too.
    pub(crate) const UDUMP: usize = crate::testutil::USER_BASE + 0x2_8000;
    /// `SADB_X_AALG_SHA2_256`, `SADB_X_EALG_AES`.
    const ALGS: [u8; 2] = [5, 12];

    /// An SA `spi` of type ESP to `dst` with everything a message may tell of it but
    /// identities and a flow ([`an_added_sa_is_told_back`]).
    fn put_full(spi: u32, dst: u32, tag: u16) -> PoolArc<Tdb> {
        let tdb = put_sa(0, ESP, spi, dst);
        net_locked(|net| {
            {
                let mut g = tdb.lock();
                g.tdb_rpl = 0x1111_2222_3333;
                // SADB_X_SAFLAGS_TUNNEL is 0x4.
                g.set_flags(TDBF_IFACE | TDBF_TUNNELING | TDBF_SOFT_BYTES | TDBF_TIMER);
            }
            tdb.tdb_cur_allocations.store(3, Ordering::Relaxed);
            tdb.tdb_cur_bytes.store(1 << 33, Ordering::Relaxed);
            tdb.tdb_first_use.store(1_600_000_100, Ordering::Relaxed);
            tdb.tdb_last_used.store(1_700_000_001, Ordering::Relaxed);
            tdb.tdb_mtu.store(1280, Ordering::Relaxed);
            tdbstat_add(&tdb, TdbCounters::TdbIpackets, 2);
            tdbstat_add(&tdb, TdbCounters::TdbOdrops, 9);
            tdb_set_tag(net, &tdb, tag);
            let n = tdb.n.get_mut(net);
            n.tdb_established = 1_600_000_000;
            n.tdb_wnd = 64;
            n.tdb_soft_bytes = 1 << 40;
            // A bound that the SA does not check is told as 0.
            n.tdb_soft_timeout = 77;
            n.tdb_exp_timeout = 3600;
            n.tdb_authalgxform = Some(&auth_hash_hmac_sha2_256_128);
            n.tdb_encalgxform = Some(&enc_xform_aes);
            n.tdb_amxkey = SaKey::new(&[0x61; 32], M_NOWAIT);
            n.tdb_emxkey = SaKey::new(&[0x62; 20], M_NOWAIT);
            n.tdb_udpencap_port = 4500u16.to_be();
            n.tdb_rdomain_post = 1;
            n.tdb_tap = 7;
            n.tdb_iface = 8;
            n.tdb_iface_dir = 1;
        });
        tdb
    }

    /// A lifetime extension of a message.
    fn lt_ext(t: u16, allocations: u32, [bytes, addtime, usetime]: [u64; 3]) -> Vec<u8> {
        ext(
            t,
            &[
                &allocations.to_ne_bytes(),
                &bytes.to_ne_bytes(),
                &addtime.to_ne_bytes(),
                &usetime.to_ne_bytes(),
            ],
        )
    }

    fn replay_ext(count: u64) -> Vec<u8> {
        ext(39, &[&[0; 4], &count.to_ne_bytes()])
    }

    /// The counters' extension: packets in, and packets dropped on output.
    fn counter_ext(ipackets: u64, odrops: u64) -> Vec<u8> {
        let mut c = [0; 8];
        c[0] = ipackets;
        c[5] = odrops;
        let c: Vec<u8> = c.iter().flat_map(|v: &u64| v.to_ne_bytes()).collect();
        ext(36, &[&[0; 4], &c])
    }

    /// The extensions of [`put_full`]'s SA in the order [`pfkeyv2_get`] writes them, with the
    /// tag `web`: numbers and layouts of `net/pfkeyv2.h`.
    fn full_exts(spi: u32, dst: u32) -> Vec<Vec<u8>> {
        vec![
            sa_ext(1, spi, [64, 1, ALGS[0], ALGS[1]], 0x4),
            lt_ext(2, 3, [1 << 33, 1_600_000_000, 1_600_000_100]),
            lt_ext(4, 0, [1 << 40, 0, 0]),
            lt_ext(3, 0, [0, 3600, 0]),
            lt_ext(32, 0, [0, 0, 1_700_000_001]),
            addr_ext(5, A),
            addr_ext(6, dst),
            ext(8, &[&256u16.to_ne_bytes(), &[0; 2], &[0x61; 32]]),
            ext(9, &[&160u16.to_ne_bytes(), &[0; 2], &[0x62; 20], &[0; 4]]),
            ext(31, &[&4500u16.to_be_bytes(), &[0; 2]]),
            replay_ext(0x1111_2222_3333),
            ext(38, &[&1280u32.to_ne_bytes()]),
            ext(37, &[&0u16.to_ne_bytes(), &1u16.to_ne_bytes()]),
            ext(33, &[&4u32.to_ne_bytes(), b"web\0", &[0; 4]]),
            ext(34, &[&7u32.to_ne_bytes()]),
            ext(40, &[&8u32.to_ne_bytes(), &[1], &[0; 7]]),
            counter_ext(2, 9),
        ]
    }

    /// The extensions of an SA that [`put_sa`] made.
    fn plain_exts(spi: u32, dst: u32) -> Vec<Vec<u8>> {
        vec![
            sa_ext(1, spi, [0, 1, 0, 0], 0),
            lt_ext(2, 0, [0; 3]),
            addr_ext(5, A),
            addr_ext(6, dst),
            replay_ext(0),
            counter_ext(0, 0),
        ]
    }

    /// The extensions of the message `m`.
    pub(crate) fn exts(m: &[u8]) -> Vec<Vec<u8>> {
        let mut v = Vec::new();
        let mut rest = &m[16..];
        while !rest.is_empty() {
            let len = 8 * usize::from(u16::from_ne_bytes([rest[0], rest[1]]));
            let (e, after) = rest.split_at(len);
            v.push(e.to_vec());
            rest = after;
        }
        v
    }

    /// In the order of their types, as a message to a socket has them.
    pub(crate) fn by_type(mut exts: Vec<Vec<u8>>) -> Vec<Vec<u8>> {
        exts.sort_by_key(|e| u16::from_ne_bytes([e[2], e[3]]));
        exts
    }

    /// The tag `name` of pf's, with a reference.
    fn pf_tag(name: &[u8]) -> u16 {
        let mut n = [0; PF_TAG_NAME_SIZE];
        n[..name.len()].copy_from_slice(name);
        pf_tagname2tag(&n, true)
    }

    fn get(p: &Proc, satype: u8, spi: u32, dst: u32) -> Builder {
        let b = sa(p.msg(SADB_GET, satype), SADB_EXT_SA, spi);
        addr(b, SADB_EXT_ADDRESS_DST, dst)
    }

    /// `SADB_GET`: every byte of the answer, against the C's structures.
    #[test]
    fn a_get_tells_all_of_an_sa() {
        let p = Proc::tagged();
        let out = TDB_POOL.nout();
        let gone = p.answer(SADB_GET, E_SRCH, ESP, &[]);
        p.answered(get(&p, ESP, 0x1000, B), gone.clone());

        let full = put_full(0x1000, B, pf_tag(b"web"));
        let want = p.answer(SADB_GET, 0, ESP, &by_type(full_exts(0x1000, B)));
        p.answered(get(&p, ESP, 0x1000, B), want.clone());
        // The C sends the keys to every socket of the domain (docs/OPENBSD_BUGS.md row 615).
        let other = p.f.open(0);
        let m = get(&p, ESP, 0x1000, B).build();
        assert_eq!(send(p.f.p, &p.so, &m, 0), Ok(m.len()));
        for so in [&p.so, &other] {
            assert_eq!(drain(&p.f, so), vec![want.clone()]);
        }
        assert_eq!(soclose(&other, 0), Ok(()));
        drop(other);

        // What is not there is not told.
        drop(put_sa(0, TCP, 0x1000, B));
        let plain = by_type(plain_exts(0x1000, B));
        p.answered(get(&p, TCP, 0x1000, B), p.answer(SADB_GET, 0, TCP, &plain));
        // What the message said and the SA does not stays in the answer: its two domains.
        drop(put_sa(1, TCP, 0x1000, C));
        let mut far = plain_exts(0x1000, C);
        far.push(ext(37, &[&1u16.to_ne_bytes(), &3u16.to_ne_bytes()]));
        p.answered(
            rdomain(get(&p, TCP, 0x1000, C), 1, 3),
            p.answer(SADB_GET, 0, TCP, &by_type(far)),
        );

        // No memory for the answer, then a flow of no family: the write's own error.
        fail_pages(1, 1);
        p.refused(get(&p, ESP, 0x1000, B), Errno::ENOMEM);
        fail_pages(0, 0);
        net_locked(|net| full.n.get_mut(net).tdb_filter.set_sen_type(77));
        p.refused(get(&p, ESP, 0x1000, B), Errno::EINVAL);
        net_locked(|net| full.n.get_mut(net).tdb_filter.set_sen_type(0));

        // An SA bundled with a next one is told with that one's name, which the C's own table
        // does not let out (docs/OPENBSD_BUGS.md row 780).
        let next = put_sa(0, ESP, 0x1001, B);
        net_locked(|net| tdb_bundle(net, &full, &next)).expect("a bundle");
        let mut exts = full_exts(0x1000, B);
        exts.push(sa_ext(23, 0x1001, [0, 1, 0, 0], 0));
        exts.push(addr_ext(24, B));
        exts.push(ext(35, &[&[ESP, 0, 0, 0]]));
        p.answered(
            get(&p, ESP, 0x1000, B),
            p.answer(SADB_GET, 0, ESP, &by_type(exts)),
        );
        p.answered(
            get(&p, ESP, 0x1001, B),
            p.answer(SADB_GET, 0, ESP, &by_type(plain_exts(0x1001, B))),
        );
        // Deleted, it is not found any more.
        drop((full, next));
        empty(0);
        empty(1);
        p.answered(get(&p, ESP, 0x1000, B), gone);
        assert_eq!(TDB_POOL.nout(), out);
        p.done();
    }

    /// What a `SADB_ADD` said comes back in the answer to a `SADB_GET`, keys, identities and
    /// the masked flow with it.
    #[test]
    fn an_added_sa_is_told_back() {
        let p = Proc::new();
        let b = sa(p.msg(SADB_ADD, TCP), SADB_EXT_SA, 0x1000);
        let b = lifetime(b, SADB_EXT_LIFETIME_CURRENT, [3, 5, 1_600_000_000, 0]);
        let b = lifetime(b, SADB_EXT_LIFETIME_HARD, [0, 1 << 33, 3600, 0]);
        let b = lifetime(b, SADB_EXT_LIFETIME_SOFT, [7, 0, 0, 60]);
        let b = addr(addr(b, SADB_EXT_ADDRESS_SRC, A), SADB_EXT_ADDRESS_DST, B);
        let b = key(b, SADB_EXT_KEY_AUTH, b"a secret");
        let m = flow(identities(b, b"left\0", b"right\0"), 0).build();
        assert_eq!(send(p.f.p, &p.so, &m, 0), Ok(m.len()));
        let told = drain(&p.f, &p.so).remove(0);

        // The ADD's own answer, the keys and what every SA has added.
        let mut want = exts(&told);
        want.push(ext(8, &[&64u16.to_ne_bytes(), &[0; 2], b"a secret"]));
        want.push(replay_ext(0));
        want.push(counter_ext(0, 0));
        p.answered(
            get(&p, TCP, 0x1000, B),
            p.answer(SADB_GET, 0, TCP, &by_type(want)),
        );
        empty(0);
        tdb_test_reset();
        p.done();
    }

    /// The SPIs of the SAs on the tables of domain 0, in the order a walk meets them.
    fn walked() -> Vec<u32> {
        let mut v = Vec::new();
        net_locked(|net| {
            tdb_walk(net, 0, |net, tdb| {
                v.push(u32::from_be(tdb.n.get(net).tdb_spi));
                Ok(())
            })
        })
        .expect("a walk that refuses nothing");
        v
    }

    /// `SADB_DUMP`: a message for each SA, to the socket that asked and, wrapped, to the
    /// promiscuous ones; no answer of its own.
    #[test]
    fn a_dump_sends_an_sa_a_message() {
        let p = Proc::tagged();
        let (other, promisc) = (p.f.open(0), p.f.open(0));
        let on = p.msg(SADB_X_PROMISC, 1).build();
        assert_eq!(send(p.f.p, &promisc, &on, 0), Ok(16));
        let quiet = || {
            for so in [&p.so, &other, &promisc] {
                drain(&p.f, so);
            }
        };
        quiet();
        let pid = p.f.p.process().ps_pid.cast_unsigned();
        let dump = |satype: u8| {
            let m = p.msg(SADB_DUMP, satype).build();
            assert_eq!(send(p.f.p, &p.so, &m, 0), Ok(16));
            let got = drain(&p.f, &p.so);
            assert!(drain(&p.f, &other).is_empty());
            // The request, then each message, wrapped with number 0.
            let mut wrapped = vec![wrap(&m, pid)];
            wrapped.extend(got.iter().map(|g| wrap(g, 0)));
            assert_eq!(drain(&p.f, &promisc), wrapped);
            p.f.no_buffers();
            got
        };
        // The end alone, of an empty database (docs/OPENBSD_BUGS.md row 783).
        let end = |satype: u8| header(SADB_DUMP, 0, satype, 16, 0, pid);
        assert_eq!(dump(0), [end(0)]);

        drop(put_full(0x1000, B, pf_tag(b"web")));
        for (satype, spi) in [(ESP, 0x1001), (TCP, 0x1002), (TCP, 0x1003)] {
            drop(put_sa(0, satype, spi, B));
        }
        drop(put_sa(1, ESP, 0x1004, B));
        // The answer to the request for `satype`: the SAs in the walk's order, each numbered
        // as the request but the last one told, whatever the walk has after it (row 783 too).
        // The messages carry the request's type.
        let want = |satype: u8, keep: &dyn Fn(u32) -> bool| {
            let kept: Vec<u32> = walked().into_iter().filter(|&spi| keep(spi)).collect();
            let last = kept.last().copied();
            let told = kept.iter().map(|&spi| {
                let exts = by_type(if spi == 0x1000 {
                    full_exts(spi, B)
                } else {
                    plain_exts(spi, B)
                });
                let len = 16 + exts.iter().map(Vec::len).sum::<usize>();
                let seq = if Some(spi) == last { 0 } else { 7 };
                let mut v = header(SADB_DUMP, 0, satype, len, seq, pid);
                v.extend(exts.concat());
                v
            });
            told.collect::<Vec<_>>()
        };
        let all = dump(0);
        assert_eq!(all, want(0, &|_| true));
        assert_eq!(all.len(), 4);
        // Of one type.
        assert_eq!(dump(ESP), want(ESP, &|spi| spi < 0x1002));
        assert_eq!(dump(TCP), want(TCP, &|spi| spi >= 0x1002));
        assert_eq!(dump(9), [end(9)]);

        // Short of memory the dump stops where it is, and the write says so, whatever it was
        // that found none: the reader knows that SAs may be missing (row 783). Nobody else is
        // told of it.
        let m = p.msg(SADB_DUMP, 0).build();
        let mut told = 0;
        for skip in 0.. {
            fail_pages(skip, 1);
            let r = send(p.f.p, &p.so, &m, 0);
            fail_pages(0, 0);
            let got = drain(&p.f, &p.so);
            assert!(drain(&p.f, &other).is_empty(), "{skip}");
            quiet();
            p.f.no_buffers();
            if r.is_ok() {
                assert_eq!(got, all, "{skip}");
                break;
            }
            assert!(
                matches!(r, Err(Errno::ENOMEM | Errno::ENOBUFS)),
                "{skip}: {r:?}"
            );
            assert!(got.len() < all.len(), "{skip}");
            assert_eq!(got, all[..got.len()], "{skip}");
            told += usize::from(!got.is_empty());
        }
        assert!(told > 0, "no dump stopped after its first message");

        // An SA that cannot be told ends the dump with its error.
        net_locked(|net| {
            tdb_walk(net, 0, |net, tdb| {
                tdb.n.get_mut(net).tdb_filter.set_sen_type(77);
                Ok(())
            })
        })
        .expect("a walk that refuses nothing");
        assert_eq!(send(p.f.p, &p.so, &m, 0), Err(Errno::EINVAL));
        assert!(drain(&p.f, &p.so).is_empty());
        quiet();
        p.f.no_buffers();
        empty(0);
        empty(1);
        let Proc { f, so } = p;
        f.done(vec![so, other, promisc]);
    }

    /// `net.key.sadb_dump`'s walk: the size asked first, then the messages whole and in the
    /// order the C lays them out, or `ENOMEM` and not a byte of the one that does not fit.
    #[test]
    fn the_sysctl_s_walk_copies_whole_messages() {
        let p = Proc::tagged();
        let walk = |w_where: usize, w_len: usize, w_satype: u8| {
            let mut w = SysctlWalk {
                w_where,
                w_len,
                w_satype,
            };
            let r = pfkeyv2_dump_sadb(0, &mut w);
            (r, w.w_where, w.w_len)
        };
        assert_eq!(walk(0, 0, 0), (Ok(()), 0, 0));
        drop(put_full(0x1000, B, pf_tag(b"web")));
        drop(put_sa(0, TCP, 0x1001, B));
        let message = |satype: u8, exts: &[Vec<u8>]| {
            let exts = exts.concat();
            let mut v = header(SADB_DUMP, 0, satype, 16 + exts.len(), 0, 0);
            v.extend(exts);
            v
        };
        let full = message(ESP, &full_exts(0x1000, B));
        let plain = message(TCP, &plain_exts(0x1001, B));

        // The tag counts as the longest: 72 bytes for the 16 of `web`.
        assert_eq!(walk(0, 0, ESP), (Ok(()), 0, full.len() + 72 - 16));
        assert_eq!(walk(0, 0, TCP), (Ok(()), 0, plain.len()));
        let both = full.len() + plain.len();
        assert_eq!(walk(0, 0, 0), (Ok(()), 0, both + 72 - 16));

        for (satype, m) in [(ESP, &full), (TCP, &plain)] {
            assert_eq!(
                walk(UDUMP, m.len() + 3, satype),
                (Ok(()), UDUMP + m.len(), 3)
            );
            assert_eq!(user_bytes(UDUMP, m.len()), Some(m.clone()));
            // A byte short: nothing is written.
            let room = vec![0xaa; m.len()];
            assert_eq!(UserPtr::<u8>::new(UDUMP).copyout_slice(&room), Ok(()));
            assert_eq!(
                walk(UDUMP, m.len() - 1, satype),
                (Err(Errno::ENOMEM), UDUMP, m.len() - 1)
            );
            assert_eq!(user_bytes(UDUMP, m.len()), Some(room));
        }
        assert_eq!(walk(UDUMP, both, 0), (Ok(()), UDUMP + both, 0));
        let first = walked()[0] == 0x1000;
        let want = if first { [full, plain] } else { [plain, full] };
        assert_eq!(user_bytes(UDUMP, both), Some(want.concat()));
        // An address that is not the process's.
        assert_eq!(walk(8, both, 0), (Err(Errno::EFAULT), 8, both));
        // The process's memory ends inside the second message: the first is there and counted.
        let one = want[0].len();
        let end = USER_BASE + USER_LEN - one - 8;
        assert_eq!(
            walk(end, both, 0),
            (Err(Errno::EFAULT), end + one, both - one)
        );
        assert_eq!(user_bytes(end, one), Some(want[0].clone()));
        // No memory for them.
        fail_pages(0, 1);
        assert_eq!(walk(UDUMP, both, 0), (Err(Errno::ENOMEM), UDUMP, both));
        p.f.no_buffers();
        empty(0);
        p.done();
    }

    /// More SAs than the first buffer holds: every one is there, once, and the buffers go.
    #[test]
    fn a_dump_grows_until_every_sa_fits() {
        let p = Proc::tagged();
        let put = |spi| drop(put_sa(0, TCP, 0x2000 + spi, B));
        put(0);
        let size = |w_where, w_len| SysctlWalk {
            w_where,
            w_len,
            w_satype: 0,
        };
        let mut w = size(0, 0);
        pfkeyv2_dump_sadb(0, &mut w).unwrap();
        let one = w.w_len;
        let sas = SADB_DUMP_ROOM / one + 20;
        (1..sas as u32).for_each(put);
        let all = sas * one;
        assert!(all > SADB_DUMP_ROOM && UDUMP + all < USER_BASE + USER_LEN);
        let (pages, spis) = (pages_out(), walked());
        let spi_at = |i: usize| {
            let b = user_bytes(UDUMP + i * one + 16 + 4, 4).unwrap();
            u32::from_be_bytes(b.try_into().unwrap())
        };
        for room in [all, all - 1, SADB_DUMP_ROOM + one] {
            let mut w = size(UDUMP, room);
            let r = pfkeyv2_dump_sadb(0, &mut w);
            assert_eq!(r.is_ok(), room == all);
            let got = (w.w_where - UDUMP) / one;
            assert_eq!(got, room / one);
            assert!((0..got).map(spi_at).eq(spis[..got].iter().copied()));
        }
        // The second buffer cannot be had: nothing was given.
        fail_pages(1, 1);
        let mut w = size(UDUMP, all);
        assert_eq!(pfkeyv2_dump_sadb(0, &mut w), Err(Errno::ENOMEM));
        assert_eq!((w.w_where, w.w_len), (UDUMP, all));
        assert_eq!(pages_out(), pages);
        empty(0);
        p.done();
    }

    /// `SADB_EXPIRE`: the bytes of the message, who gets it and its number.
    #[test]
    fn an_expired_sa_is_told_to_key_management() {
        let p = Proc::tagged();
        let far = p.f.open(1);
        let expire =
            |tdb: &Tdb, exttype: u16| net_locked(|net| pfkeyv2_expire::<G, _>(net, tdb, exttype));
        let message = |satype: u8, seq: u32, exts: &[Vec<u8>]| {
            let len = 16 + exts.iter().map(Vec::len).sum::<usize>();
            let mut v = header(SADB_EXPIRE, 0, satype, len, seq, 0);
            v.extend(exts.concat());
            v
        };
        let (mut seq, _) = pfkeyv2_next_seq();

        // Bounds that ran out are told by what the SA checks; both domains get the message.
        let tdb = put_full(0x1000, B, 0);
        for (exttype, bound) in [(3u16, [0, 3600, 0]), (4, [1 << 40, 0, 0])] {
            assert_eq!(expire(&tdb, exttype), Ok(()));
            seq += 1;
            let want = message(
                ESP,
                seq,
                &[
                    sa_ext(1, 0x1000, [64, 1, ALGS[0], ALGS[1]], 0x4),
                    lt_ext(2, 3, [1 << 33, 1_600_000_000, 1_600_000_100]),
                    lt_ext(exttype, 0, bound),
                    addr_ext(5, A),
                    addr_ext(6, B),
                ],
            );
            assert_eq!(drain(&p.f, &p.so), vec![want.clone()]);
            assert_eq!(drain(&p.f, &far), vec![want]);
        }

        // The packets go on in table 3, which is none of its own but domain 1's: its sockets
        // are told (docs/OPENBSD_BUGS.md row 966), once when that is the SA's domain too.
        for domain in [0, 1] {
            let tdb = put_sa(domain, TCP, 0x1002, B);
            net_locked(|net| tdb.n.get_mut(net).tdb_rdomain_post = 3);
            assert_eq!(expire(&tdb, SADB_EXT_LIFETIME_HARD), Ok(()));
            seq += 1;
            assert_eq!(drain(&p.f, &p.so).len(), usize::from(domain == 0));
            assert_eq!(drain(&p.f, &far).len(), 1, "{domain}");
        }
        empty(1);

        // An SA whose packets stay in its domain is told there alone.
        let near = put_sa(0, TCP, 0x1001, B);
        assert_eq!(expire(&near, SADB_EXT_LIFETIME_HARD), Ok(()));
        seq += 1;
        let want = message(
            TCP,
            seq,
            &[
                sa_ext(1, 0x1001, [0, 1, 0, 0], 0),
                lt_ext(2, 0, [0; 3]),
                lt_ext(3, 0, [0; 3]),
                addr_ext(5, A),
                addr_ext(6, B),
            ],
        );
        assert_eq!(drain(&p.f, &p.so), vec![want]);
        assert!(drain(&p.f, &far).is_empty());

        // Neither a protocol that is not IPsec's nor a want of memory for the message takes a
        // number.
        net_locked(|net| near.n.get_mut(net).tdb_sproto = 17);
        assert_eq!(
            expire(&near, SADB_EXT_LIFETIME_HARD),
            Err(Errno::EOPNOTSUPP)
        );
        net_locked(|net| near.n.get_mut(net).tdb_sproto = 6);
        fail_pages(0, 1);
        assert_eq!(expire(&near, SADB_EXT_LIFETIME_HARD), Err(Errno::ENOMEM));
        fail_pages(0, 0);
        assert_eq!(pfkeyv2_next_seq().0, seq + 1);
        assert!(drain(&p.f, &p.so).is_empty());

        p.f.no_buffers();
        drop((tdb, near));
        empty(0);
        let Proc { f, so } = p;
        f.done(vec![so, far]);
    }
}
/* </TESTS> */
