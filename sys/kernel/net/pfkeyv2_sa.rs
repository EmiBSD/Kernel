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
//! requests that reserve, add, change, delete, flush and bundle them, over the SA database
//! (`ip_ipsp.rs`). [`pfkeyv2_dosend`](super::pfkeyv2) hands each its parsed message and sends
//! what it leaves in the [`Reply`].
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
//! Status: unwired until N8.7 (decision 59): `bsd`'s copy runs the image.
//!
//! ## Deviations
//! - Not here yet, each a visible `unported!`: a `SADB_FLUSH` of every type
//!   (`SADB_SATYPE_UNSPEC`), which flushes the policies first (N8.6d's run C), and the SA types
//!   AH and IPComp of a `SADB_GETSPI` or a new SA, whose switches `ah_enable` and
//!   `ipcomp_enable` are still `bsd`'s (N8.6c2c moves them). Such a message is answered with
//!   `ENOSYS` in `sadb_msg_errno`, and nothing was changed.
//! - The answer to a `SADB_GETSPI` says the SA is mature, though it is larval until its
//!   `SADB_UPDATE`: the C exports an SA of its own making, all zero but the SPI
//!   (`pfkeyv2.c:1233-1240`; docs/OPENBSD_BUGS.md row 782).
//! - A `SADB_UPDATE` that gives a mature SA a lifetime counted from its first use does not
//!   start its timeout when the SA was used already (`:1392`), as in the C: `tdb_addtimeouts`
//!   arms the two that are counted from now (docs/OPENBSD_BUGS.md row 581, the user's to
//!   settle).
//! - A new SA with a flow is refused with `ENOMEM` when there is no memory for the flow's
//!   masked addresses, which go back in the answer: the C masks them where they lie, in the
//!   message it read (`import_flow`), which is only lent here.
//!
//! The parser lets some extensions into a `SADB_ADD` or a `SADB_UPDATE` that their answer may
//! not carry (`SADB_X_EXT_REPLAY`, `X_COUNTER`): the SA is installed or changed, the
//! `write(2)` says `EPERM` and nobody is told, here as in the C (docs/OPENBSD_BUGS.md row
//! 781).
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
//! - `struct tdb *sa1`, an SA allocated to carry a `SADB_GETSPI`'s SPI into its answer, is the
//!   extension itself, written by hand.
//! - The bundle of `SADB_X_GRPSPIS` is `tdb_bundle` (`ip_ipsp.rs`), which gives back the
//!   references that the C leaks (docs/OPENBSD_BUGS.md row 585).

use core::sync::atomic::Ordering;

use hal::mem::malloc::M_NOWAIT;
use hal::mem::pool::PoolArc;
use hal::sync::netlock::{NETLOCK, NetHeld, NetWriter};
use sysdefs::base::errno::Errno;
use sysdefs::net::pfkeyv2::{
    SADB_EXT_IDENTITY_DST, SADB_EXT_IDENTITY_SRC, SADB_EXT_KEY_AUTH, SADB_EXT_KEY_ENCRYPT,
    SADB_EXT_SA, SADB_EXT_SENSITIVITY, SADB_EXT_SPIRANGE, SADB_SASTATE_MATURE, SADB_SATYPE_AH,
    SADB_SATYPE_ESP, SADB_SATYPE_UNSPEC, SADB_X_EXT_LOCAL_AUTH, SADB_X_EXT_REMOTE_AUTH,
    SADB_X_EXT_UDPENCAP, SADB_X_SATYPE_IPCOMP, SADB_X_SATYPE_IPIP, SADB_X_SATYPE_TCPSIGNATURE,
    SadbMsg, SadbSa,
};
use sysdefs::netinet::in_::{IPPROTO_AH, IPPROTO_ESP, IPPROTO_IPCOMP, IPPROTO_IPIP, IPPROTO_TCP};
use sysdefs::netinet::ip_ipsp::{SockaddrUnion, TDBF_INVALID, XF_ESP, XF_IP4, XF_TCPSIGNATURE};

use super::ipsec_hooks::{ESP_ENABLE, UDPENCAP_ENABLE};
use super::pfkeyv2::Reply;
use super::pfkeyv2_convert::{
    ExtSink, ExtSizer, ExtWriter, Flow, PfkeyBuf, import_address, import_flow, import_identities,
    import_iface, import_key, import_lifetime, import_rdomain, import_sa, import_tag, import_tap,
    import_udpencap, put, sunion_of,
};
use super::pfkeyv2_parsemessage::{
    AddrSlot, AddressExt, BITMAP_X_FLOW, Headers, KeySlot, LifetimeSlot, ProtocolSlot, SaSlot,
};
use crate::assert::kpanic;
use crate::base::prf::unported;
use crate::netinet::ip_ipsp::{
    IpsecInit, Tdb, gettdb, puttdb, reserve_spi, tdb_addtimeouts, tdb_alloc, tdb_bundle,
    tdb_delete, tdb_init, tdb_readdress, tdb_walk,
};

/// The lifetimes a request sets, in the C's order.
const LIFETIMES: [LifetimeSlot; 3] = [
    LifetimeSlot::Current,
    LifetimeSlot::Soft,
    LifetimeSlot::Hard,
];

/// `f` with the net lock written (`NET_LOCK()` .. `NET_UNLOCK()`).
fn net_locked<R>(f: impl FnOnce(&mut NetWriter<'_>) -> R) -> R {
    let w = NETLOCK.write();
    let Some(net) = NetHeld::of(&w) else {
        kpanic(format_args!("pfkeyv2: no net lock"));
    };
    f(&mut net.writer())
}

/// `SADB_X_GETSPROTO(satype)`: the IPsec protocol of the SAs of an SA type, `IPPROTO_IPIP` for
/// any that is not one of the other four.
pub const fn sadb_x_getsproto(satype: u8) -> u8 {
    let proto = match satype {
        SADB_SATYPE_AH => IPPROTO_AH,
        SADB_SATYPE_ESP => IPPROTO_ESP,
        SADB_X_SATYPE_TCPSIGNATURE => IPPROTO_TCP,
        SADB_X_SATYPE_IPCOMP => IPPROTO_IPCOMP,
        _ => IPPROTO_IPIP,
    };
    proto as u8
}

/// `pfkeyv2_get_proto_alg(satype, sproto, alg)`: the IPsec protocol and the transform (`XF_*`)
/// of a new SA of type `satype`; `EOPNOTSUPP` for a type there is none of, or that a sysctl
/// switches off.
fn pfkeyv2_get_proto_alg(satype: u8) -> Result<(u8, u16), Errno> {
    let alg = match satype {
        SADB_SATYPE_ESP if ESP_ENABLE.load(Ordering::Relaxed) != 0 => XF_ESP,
        SADB_X_SATYPE_IPIP => XF_IP4,
        SADB_X_SATYPE_TCPSIGNATURE => XF_TCPSIGNATURE,
        // N8.6c2c moves their switches here: `ah_enable` and `ipcomp_enable`.
        SADB_SATYPE_AH => return Err(unported!("pfkeyv2: a new SA of type AH")),
        SADB_X_SATYPE_IPCOMP => return Err(unported!("pfkeyv2: a new SA of type IPComp")),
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
        sadb_sa_state: SADB_SASTATE_MATURE,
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
fn export_masked_flow<S: ExtSink>(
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
/// identities (`EINVAL`). `ESRCH` when there is no such SA.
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

        import_sa(net, &tdb, request, None);
        for which in LIFETIMES {
            import_lifetime(net, &tdb, request, which);
        }
        import_udpencap(net, &tdb, request);
        import_tag(net, &tdb, request);
        import_tap(net, &tdb, request);
        import_iface(net, &tdb, request);

        // The lifetimes counted from the first use are not started again (the module's
        // Deviations; docs/OPENBSD_BUGS.md row 581).
        tdb_addtimeouts(net, &tdb);

        let (src, dst) = (
            request.address(AddrSlot::Src),
            request.address(AddrSlot::Proxy),
        );
        if src.is_some() || dst.is_some() {
            let n = tdb.n.get(net);
            let over = |mut sa: SockaddrUnion, a: AddressExt<'_>| {
                import_address(&mut sa, &a);
                sa
            };
            let src = src.map(|a| over(n.tdb_src, a));
            let dst = dst.map(|a| over(n.tdb_dst, a));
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

/// `SADB_FLUSH`: deletes the SAs of type `satype` of `rdomain`, and for `SADB_SATYPE_UNSPEC`
/// its policies and then every SA; `EINVAL` for a type that has none.
pub(super) fn pfkeyv2_flush(satype: u8, rdomain: u32) -> Result<(), Errno> {
    match satype {
        // The policies go first (`spd_table_walk(rdomain, pfkeyv2_policy_flush, NULL)`): N8.6d's
        // run C.
        SADB_SATYPE_UNSPEC => return Err(unported!("pfkeyv2: SADB_FLUSH of the policies")),
        SADB_SATYPE_AH
        | SADB_SATYPE_ESP
        | SADB_X_SATYPE_IPIP
        | SADB_X_SATYPE_IPCOMP
        | SADB_X_SATYPE_TCPSIGNATURE => {}
        _ => return Err(Errno::EINVAL),
    }
    net_locked(|net| {
        // As the C, no answer of the walk is looked at: `pfkeyv2_sa_flush` never refuses.
        let _ = tdb_walk(net, rdomain, |net, tdb, _last| {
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

/// `SADB_X_GRPSPIS`: bundles two SAs, the second to be applied after the first on output. The
/// second is looked up in the message's second routing domain, when it names them. `ESRCH`
/// without either, or when the first comes after the second already.
pub(super) fn pfkeyv2_grpspis(request: &Headers<'_>, rdomain: u32) -> Result<(), Errno> {
    let Some(satype2) = request.protocol(ProtocolSlot::Satype2) else {
        return Err(Errno::EINVAL);
    };
    let rdomain2 = request
        .rdomain()
        .map_or(rdomain, |r| r.sadb_x_rdomain_dom2.into());
    let second = (SaSlot::Sa2, AddrSlot::Dst2, satype2.sadb_protocol_proto);
    net_locked(|net| {
        // Both are on the tables until this hold of the net lock ends, as `tdb_bundle` asks.
        let tdb1 = find_requested(net, request, rdomain)?.ok_or(Errno::ESRCH)?;
        let tdb2 = find_sa(net, request, rdomain2, second)?.ok_or(Errno::ESRCH)?;
        tdb_bundle(net, &tdb1, &tdb2)
    })
}
/* </CODE> */

/* <TESTS> */
#[cfg(test)]
mod tests {
    //! The messages as a process writes them to a `PF_KEY` socket, over the socket's fixture
    //! ([`Fix`]) and an empty SA database: what each answers, byte by byte from the C's
    //! structures, and what it leaves on the tables. Every test gives back the SAs, the mbufs
    //! and the message buffers it took ([`Fix::done`]).

    use std::vec::Vec;
    use std::{assert, assert_eq, vec};

    use sysdefs::base::endian::htonl;
    use sysdefs::net::pfkeyv2::{
        SADB_ADD, SADB_DELETE, SADB_EXT_ADDRESS_DST, SADB_EXT_ADDRESS_PROXY, SADB_EXT_ADDRESS_SRC,
        SADB_EXT_LIFETIME_CURRENT, SADB_EXT_LIFETIME_HARD, SADB_EXT_LIFETIME_SOFT, SADB_FLUSH,
        SADB_GETSPI, SADB_IDENTTYPE_FQDN, SADB_SASTATE_LARVAL, SADB_UPDATE, SADB_X_EXT_DST_FLOW,
        SADB_X_EXT_DST_MASK, SADB_X_EXT_DST2, SADB_X_EXT_FLOW_TYPE, SADB_X_EXT_IFACE,
        SADB_X_EXT_PROTOCOL, SADB_X_EXT_RDOMAIN, SADB_X_EXT_SA2, SADB_X_EXT_SATYPE2,
        SADB_X_EXT_SRC_FLOW, SADB_X_EXT_SRC_MASK, SADB_X_EXT_TAG, SADB_X_EXT_TAP, SADB_X_GRPSPIS,
        SadbAddress, SadbIdent, SadbKey, SadbLifetime, SadbProtocol, SadbSpirange, SadbXIface,
        SadbXRdomain, SadbXTag, SadbXTap, SadbXUdpencap,
    };
    use sysdefs::net::pfvar::PF_TAG_NAME_SIZE;
    use sysdefs::netinet::ip_ipsp::{SENT_IP4, TDBF_IFACE, TDBF_TIMER};

    use super::super::pfkeyv2::tests::{Fix, drain, header};
    use super::super::pfkeyv2_parsemessage::testmsg::Builder;
    use super::*;
    use crate::net::pf::tag::{pf_tag_test_setup, pf_tag_unref, pf_tagname2tag};
    use crate::net::unix::tests::{So, send};
    use crate::netinet::ip_ipsp::testipsec::su;
    use crate::netinet::ip_ipsp::{SaKey, TDB_POOL, tdb_onext, tdb_test_reset};
    use crate::testutil::fail_pages;

    const A: u32 = 0x0a00_0001;
    const B: u32 = 0x0a00_0002;
    const C: u32 = 0x0a00_0003;
    /// The SA type whose transform the kernel has whatever slice is merged.
    const TCP: u8 = SADB_X_SATYPE_TCPSIGNATURE;
    const ESP: u8 = SADB_SATYPE_ESP;

    /// `EEXIST`, `ESRCH`, `EOPNOTSUPP` and `ENOSYS` in `sadb_msg_errno`.
    const E_EXIST: u8 = 17;
    const E_SRCH: u8 = 3;
    const E_OPNOTSUPP: u8 = 45;
    const E_NOSYS: u8 = 78;

    /// A process of routing table 0 with one socket.
    struct Proc {
        f: Fix,
        so: So,
    }

    impl Proc {
        fn new() -> Proc {
            let f = Fix::new();
            let so = f.open(0);
            Proc { f, so }
        }

        /// A message of this process's, numbered 7.
        fn msg(&self, ty: u8, satype: u8) -> Builder {
            Builder::new(ty, satype, self.f.p.process().ps_pid)
        }

        /// The answer to a message of type `ty`: its header with `errno`, then `exts`.
        fn answer(&self, ty: u8, errno: u8, satype: u8, exts: &[Vec<u8>]) -> Vec<u8> {
            let len = 16 + exts.iter().map(Vec::len).sum::<usize>();
            let pid = self.f.p.process().ps_pid.cast_unsigned();
            let mut v = header(ty, errno, satype, len, 7, pid);
            v.extend(exts.concat());
            v
        }

        /// `m` written, whose answer is `want`.
        #[track_caller]
        fn answered(&self, m: Builder, want: Vec<u8>) {
            let m = m.build();
            assert_eq!(send(self.f.p, &self.so, &m, 0), Ok(m.len()));
            assert_eq!(drain(&self.f, &self.so), vec![want]);
            self.f.no_buffers();
        }

        /// `m` written, answered with itself.
        #[track_caller]
        fn echoed(&self, m: Builder) {
            let m = m.build();
            assert_eq!(send(self.f.p, &self.so, &m, 0), Ok(m.len()));
            assert_eq!(drain(&self.f, &self.so), vec![m]);
            self.f.no_buffers();
        }

        /// `m` written, answered with itself without its extensions of the types `ts`.
        #[track_caller]
        fn stripped(&self, m: Builder, ts: &[u16]) {
            let m = m.build();
            assert_eq!(send(self.f.p, &self.so, &m, 0), Ok(m.len()));
            assert_eq!(drain(&self.f, &self.so), vec![without(&m, ts)]);
            self.f.no_buffers();
        }

        /// `m` written, refused with `e` and not answered.
        #[track_caller]
        fn refused(&self, m: Builder, e: Errno) {
            assert_eq!(send(self.f.p, &self.so, &m.build(), 0), Err(e));
            assert!(drain(&self.f, &self.so).is_empty());
            self.f.no_buffers();
        }

        fn done(self) {
            self.f.done(vec![self.so]);
        }
    }

    /// The `sockaddr_in` of the address `a`.
    fn sin(a: u32) -> Vec<u8> {
        su(a).sa_bytes().to_vec()
    }

    /// An extension by its bytes after `sadb_ext_len` and `sadb_ext_type`.
    fn ext(t: u16, parts: &[&[u8]]) -> Vec<u8> {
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
    fn addr_ext(t: u16, a: u32) -> Vec<u8> {
        ext(t, &[&[0; 4], &sin(a)])
    }

    fn addr(b: Builder, t: u16, a: u32) -> Builder {
        b.ext(t, &SadbAddress::default(), &sin(a))
    }

    /// The SA extension of a request about the SA `spi`.
    fn sa(b: Builder, t: u16, spi: u32) -> Builder {
        let sa = SadbSa {
            sadb_sa_spi: htonl(spi),
            sadb_sa_state: SADB_SASTATE_MATURE,
            ..SadbSa::default()
        };
        b.ext(t, &sa, &[])
    }

    fn rdomain(b: Builder, dom1: u16, dom2: u16) -> Builder {
        let r = SadbXRdomain {
            sadb_x_rdomain_dom1: dom1,
            sadb_x_rdomain_dom2: dom2,
            ..SadbXRdomain::default()
        };
        b.ext(SADB_X_EXT_RDOMAIN, &r, &[])
    }

    /// An SA `spi` to `dst` put on the tables of `domain` without a message.
    fn put_sa(domain: u32, satype: u8, spi: u32, dst: u32) -> PoolArc<Tdb> {
        net_locked(|net| {
            let tdb = tdb_alloc(domain);
            let n = tdb.n.get_mut(net);
            n.tdb_satype = satype;
            n.tdb_sproto = sadb_x_getsproto(satype);
            n.tdb_spi = htonl(spi);
            n.tdb_src = su(A);
            n.tdb_dst = su(dst);
            puttdb(net, &tdb);
            tdb
        })
    }

    /// The SPIs on the tables of `domain`, in order.
    fn spis(domain: u32) -> Vec<u32> {
        let mut v = Vec::new();
        net_locked(|net| {
            tdb_walk(net, domain, |net, tdb, _| {
                v.push(u32::from_be(tdb.n.get(net).tdb_spi));
                Ok(())
            })
        })
        .expect("a walk that refuses nothing");
        v.sort_unstable();
        v
    }

    /// Every SA of `domain` deleted.
    fn empty(domain: u32) {
        net_locked(|net| {
            let _ = tdb_walk(net, domain, |net, tdb, _| {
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
            (1, 51, Err(Errno::ENOSYS)),
            (2, 50, Ok(3)),
            (3, 4, Err(Errno::EOPNOTSUPP)),
            (7, 4, Ok(1)),
            (8, 6, Ok(5)),
            (9, 108, Err(Errno::ENOSYS)),
            (10, 4, Err(Errno::EOPNOTSUPP)),
            (255, 4, Err(Errno::EOPNOTSUPP)),
        ] {
            assert_eq!(sadb_x_getsproto(satype), proto, "{satype}");
            let want = alg.map(|a: u16| (proto, a));
            assert_eq!(pfkeyv2_get_proto_alg(satype), want, "{satype}");
        }
        let on = ESP_ENABLE.swap(0, Ordering::Relaxed);
        assert_eq!(pfkeyv2_get_proto_alg(2), Err(Errno::EOPNOTSUPP));
        ESP_ENABLE.store(on, Ordering::Relaxed);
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
        let told = |spi: u32| {
            [
                sa_ext(1, spi, [0, 1, 0, 0], 0),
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
        for satype in [SADB_SATYPE_AH, SADB_X_SATYPE_IPCOMP] {
            p.answered(ask(satype, 0x1000, 0x1000), error(satype, E_NOSYS));
        }

        // Without memory for the answer the SPI stays reserved, as in the C: the message's
        // buffer is the first allocation, the answer's the second.
        assert_eq!(spis(0), [0x1000]);
        fail_pages(1, 1);
        p.refused(ask(TCP, 0x2000, 0x2000), Errno::ENOMEM);
        fail_pages(0, 0);
        assert_eq!(spis(0), [0x1000, 0x2000]);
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
        // The flush of everything waits for the policies': nothing is touched.
        let one = put_sa(0, ESP, 0x1000, B);
        p.answered(p.msg(SADB_FLUSH, 0), p.answer(SADB_FLUSH, E_NOSYS, 0, &[]));
        assert_eq!(spis(0), [0x1000]);
        net_locked(|net| pfkeyv2_sa_flush(net, &one, 0));
        assert!(spis(0).is_empty());
        drop(one);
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

    const KEYS: [u16; 2] = [SADB_EXT_KEY_AUTH, SADB_EXT_KEY_ENCRYPT];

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
        // A type without SAs, one switched off, and those that wait for their switches.
        p.answered(add(&p, 3, 0x1000), error(E_OPNOTSUPP, 3));
        let on = ESP_ENABLE.swap(0, Ordering::Relaxed);
        p.answered(add(&p, ESP, 0x1000), error(E_OPNOTSUPP, ESP));
        ESP_ENABLE.store(on, Ordering::Relaxed);
        for satype in [SADB_SATYPE_AH, SADB_X_SATYPE_IPCOMP] {
            p.answered(add(&p, satype, 0x1000), error(E_NOSYS, satype));
        }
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

    /// The `SADB_UPDATE` of a mature SA: what it may change, and what it may not.
    #[test]
    fn a_mature_sa_is_changed_in_place() {
        let p = Proc::new();
        let _tags = pf_tag_test_setup();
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
        assert_ne!(known(b"mail"), 0);
        pf_tag_unref(known(b"mail"));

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
        drop((moved, tdb));
        empty(0);
        assert_eq!(known(b"mail"), 0, "the SA's tag went with it");
        assert_eq!(TDB_POOL.nout(), out);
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

        // No memory for the masked addresses, or for the SA's key: no SA, and nothing kept.
        let out = TDB_POOL.nout();
        let mut failed = 0;
        for skip in 0.. {
            fail_pages(skip, 1);
            let r = send(p.f.p, &p.so, &sent, 0);
            fail_pages(0, 0);
            if r.is_ok() {
                break;
            }
            failed += 1;
            assert!(
                matches!(r, Err(Errno::ENOMEM | Errno::EINVAL | Errno::ENOBUFS)),
                "{r:?}"
            );
            assert_eq!(TDB_POOL.nout(), out, "{skip}: {r:?}");
            assert!(drain(&p.f, &p.so).is_empty());
            p.f.no_buffers();
        }
        assert!(failed >= 2, "the message's buffer and the flow's");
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
}
/* </TESTS> */
