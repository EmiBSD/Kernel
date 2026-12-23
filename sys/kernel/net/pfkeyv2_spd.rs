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
//! `PF_KEY`'s messages about policies, the flows of ipsec.conf(5) (the policy half of
//! `net/pfkeyv2.c`): the requests that add, change and delete one, over the policy database
//! (`ip_spd.rs`), and the one that asks which flow an SA was wanted for.
//! [`pfkeyv2_dosend`](super::pfkeyv2) hands each its parsed message and sends what it leaves in
//! the [`Reply`]. Here are also [`pfkeyv2_acquire`], which asks key management for the SA that a
//! policy needs, the object IPsec calls it and `pfkeyv2_expire` through ([`PfkeyEvents`]), and
//! the dump of the policies of `sysctl(2)`.
//!
//! Upstream: sys/net/pfkeyv2.h @ 3ce1f3f79392
//! Upstream: sys/net/pfkeyv2.c @ 3ce1f3f79392
//! LZ: sys/net/pfkeyv2.rs@e8249449d905
//!
//! Every function here that changes the policies has the exclusive net lock, as the C's
//! `NET_LOCK()` around each. What a handler takes for granted is what the parser checked; an
//! extension that is missing all the same is `EINVAL`, as in `pfkeyv2_sa.rs`.
//!
//! ## Deviations
//! - An existing flow is looked up by its addresses and its masks. The C looks for the longest
//!   match and compares it, so of two flows of one address it finds only the one with the
//!   longer mask; and a policy that could not be inserted is told, `ENOMEM`, where the C answers
//!   that all went well (docs/OPENBSD_BUGS.md row 791, decision 65).
//! - A request about a flow is refused with `ENOMEM`, nothing done, when there is no memory for
//!   the flow's masked addresses, which go back in the answer: the C masks them where they lie,
//!   in the message it read, which is only lent here (as `pfkeyv2_sa.rs`'s new SAs).
//! - The dump of the flows asks whether the whole of a message fits in the room left, its header
//!   too: `ENOMEM`, and nothing of it written. The C leaves the header out of the question, so
//!   it writes up to 16 bytes past the room, answers 0 and, its count of what is left having
//!   wrapped, writes every flow after it too (docs/OPENBSD_BUGS.md row 790, decision 65).
//!
//! A dump of the flows that is cut short always says so: it is the `sysctl(2)`'s own, whose
//! error is `ENOMEM` for a room or a buffer that is missing (a `SADB_DUMP`, the SAs' over the
//! socket, is echoed without an errno then; there is none of the flows, `SADB_X_SPDDUMP` being
//! `EINVAL`). What was copied before stays with the caller, `*oldlenp` its length.
//!
//! The room for a flow's identities is counted only for root, who alone is told them: the C counts
//! it for anybody, whose message then ends in zeros and tells their length
//! (docs/OPENBSD_BUGS.md row 910, decision 69).
//!
//! A flow that is changed is a static one if the request says so, as a new one: the C forgets it,
//! so a static flow changed by a static request may then be changed or deleted by any
//! (docs/OPENBSD_BUGS.md row 911, decision 69).
//!
//! A request that is refused for its type of flow or its identities leaves the flow that is there
//! as it was: the C, which has written a part of it by then, deletes it, and the flow's traffic
//! goes in the clear (docs/OPENBSD_BUGS.md row 912, decision 69).
//!
//! A request for TCP signatures whose flow has addresses of family 0, which the parser lets through
//! in any message about them, is refused with `EINVAL`. The C has no case for that family: it
//! makes the flow of every packet of the routing domain, in and out, that no other flow matches,
//! and no dump of the flows gets to its end while it is there (docs/OPENBSD_BUGS.md row 913,
//! decision 69).
//!
//! ## Redesign
//! - The arm that `SADB_X_ADDFLOW` and `SADB_X_DELFLOW` share in `pfkeyv2_dosend`'s `switch` is
//!   [`pfkeyv2_flow`]. What a request says of its policy is one value, [`IpoN`], made whole by
//!   [`requested_policy`] before a new policy is allocated or an existing one written, where
//!   the C writes field by field into the policy that packets will read. So a request that is
//!   wrong while no memory is left for a policy says what is wrong with it, not `ENOMEM`.
//! - The policy that could not go into the database frees itself, its identities with it.
//! - Each message's list of extensions is one function run twice over an `ExtSink`, for its size
//!   and for its bytes, where the C has two lists: [`export_acquire`] (`pfkeyv2_policy`, whose
//!   sixteen branches by family and direction are one argument, which half of the flow an
//!   extension tells), [`export_wanted`] (`pfkeyv2_acquire`) and [`export_policy`]
//!   (`pfkeyv2_dump_policy`).
//! - `SADB_X_ASKPOLICY` holds the net lock for its lookup alone: what it reads of the acquire is
//!   written once, before it is on any list, and the handle keeps it.
//! - `pfkeyv2_acquire`'s twelve local copies of the sysctls are read in [`proposed`], after the
//!   test of whether anybody listens.
//! - A dumped policy is copied out in one `copyout(9)`, header and extensions, where the C takes
//!   two (as `pfkeyv2_sa.rs`'s walker).

use core::sync::atomic::{AtomicI32, Ordering};

use hal::mem::malloc::M_NOWAIT;
use hal::mem::pod;
use hal::mem::pool::PR_NOWAIT;
use hal::sync::netlock::{NETLOCK, NetHeld, NetReader, NetWriter};
use hal::sync::rwlock::Witness;
use hal::user::bytes_of;
use sysdefs::base::errno::Errno;
use sysdefs::net::pfkeyv2::{
    PF_KEY_V2, SADB_AALG_MD5HMAC, SADB_AALG_SHA1HMAC, SADB_ACQUIRE, SADB_EALG_3DESCBC,
    SADB_EXT_ADDRESS_DST, SADB_EXT_ADDRESS_SRC, SADB_EXT_IDENTITY_DST, SADB_EXT_IDENTITY_SRC,
    SADB_EXT_PROPOSAL, SADB_SAFLAGS_PFS, SADB_SATYPE_AH, SADB_SATYPE_ESP, SADB_SATYPE_UNSPEC,
    SADB_X_AALG_RIPEMD160HMAC, SADB_X_AALG_SHA2_256, SADB_X_AALG_SHA2_384, SADB_X_AALG_SHA2_512,
    SADB_X_CALG_DEFLATE, SADB_X_EALG_AES, SADB_X_EALG_AESCTR, SADB_X_EALG_BLF, SADB_X_EALG_CAST,
    SADB_X_EXT_DST_FLOW, SADB_X_EXT_DST_MASK, SADB_X_EXT_FLOW_TYPE, SADB_X_EXT_SRC_FLOW,
    SADB_X_EXT_SRC_MASK, SADB_X_FLOW_TYPE_ACQUIRE, SADB_X_FLOW_TYPE_BYPASS, SADB_X_FLOW_TYPE_DENY,
    SADB_X_FLOW_TYPE_DONTACQ, SADB_X_FLOW_TYPE_REQUIRE, SADB_X_FLOW_TYPE_USE,
    SADB_X_POLICYFLAGS_POLICY, SADB_X_SATYPE_IPCOMP, SADB_X_SATYPE_IPIP, SADB_X_SPDDUMP, SadbComb,
    SadbMsg, SadbProp, SadbProtocol,
};
use sysdefs::net::socket::{AF_INET, AF_INET6, AF_UNSPEC};
use sysdefs::netinet::in_::{IPPROTO_AH, IPPROTO_ESP, IPPROTO_IPCOMP, IPPROTO_IPIP};
use sysdefs::netinet::ip_ipsp::{
    IPSEC_AUTH_HMAC_RIPEMD160, IPSEC_AUTH_HMAC_SHA1, IPSEC_AUTH_MD5, IPSEC_AUTH_SHA2_256,
    IPSEC_AUTH_SHA2_384, IPSEC_AUTH_SHA2_512, IPSEC_COMP_DEFLATE, IPSEC_ENC_3DES, IPSEC_ENC_AES,
    IPSEC_ENC_AESCTR, IPSEC_ENC_BLOWFISH, IPSEC_ENC_CAST128, IPSP_DENY, IPSP_DIRECTION_IN,
    IPSP_DIRECTION_OUT, IPSP_IPSEC_ACQUIRE, IPSP_IPSEC_DONTACQ, IPSP_IPSEC_REQUIRE, IPSP_IPSEC_USE,
    IPSP_PERMIT, IPSP_POLICY_STATIC, SENT_IP4, SENT_IP6, SockaddrEncap, SockaddrUnion,
};

use super::pfkeyv2::{BLF_MAXBITS, Mode, Reply, msg_len, pfkeyv2_next_seq, pfkeyv2_sendmessage};
use super::pfkeyv2_convert::{
    ExtSink, ExtSizer, ExtWriter, Flow, PfkeyBuf, export_address, export_encap, export_flow,
    export_identities, import_flow, import_identities, put, sunion_of,
};
use super::pfkeyv2_parsemessage::{AddrSlot, Headers, ProtocolSlot};
use super::pfkeyv2_sa::{
    SysctlWalk, export_masked_flow, net_locked, pfkeyv2_expire, sadb_x_getsproto,
};
use crate::assert::kpanic;
use crate::netinet::ip_ipsp::{IpoN, IpsecAcquire, IpsecPolicy, KeyEvents, Tdb};
use crate::netinet::ip_spd::{
    IPSEC_POLICY_POOL, ipsec_delete_policy, ipsec_get_acquire, ipsec_policy_changed,
    ipsec_policy_insert, spd_table_add, spd_table_walk,
};
use crate::netinet::ipsec_input::{
    IPSEC_DEF_AUTH, IPSEC_DEF_COMP, IPSEC_DEF_ENC, IPSEC_EXP_ALLOCATIONS, IPSEC_EXP_BYTES,
    IPSEC_EXP_FIRST_USE, IPSEC_EXP_TIMEOUT, IPSEC_REQUIRE_PFS, IPSEC_SOFT_ALLOCATIONS,
    IPSEC_SOFT_BYTES, IPSEC_SOFT_FIRST_USE, IPSEC_SOFT_TIMEOUT,
};
use crate::proc::{ProcGlue, suser};

/// `pfkeyv2_expire` and `pfkeyv2_acquire`, the two that IPsec calls, for a glue whose `PF_KEY`
/// sockets get what they send: the object `pfkey_init` registers (`KEY_EVENTS`).
pub(crate) struct PfkeyEvents<G>(core::marker::PhantomData<fn() -> G>);

impl<G: ProcGlue> PfkeyEvents<G> {
    /// The object.
    pub const EVENTS: &'static dyn KeyEvents = &Self(core::marker::PhantomData);
}

/// What `request`, a `SADB_X_ADDFLOW` for SAs of type `satype`, says of its policy. `EINVAL`
/// for a type of flow there is none of, `ENOBUFS` when the two identities cannot be had.
fn requested_policy(request: &Headers<'_>, satype: u8) -> Result<IpoN, Errno> {
    let sab = request
        .protocol(ProtocolSlot::FlowType)
        .ok_or(Errno::EINVAL)?;
    let ipo_type = match sab.sadb_protocol_proto {
        SADB_X_FLOW_TYPE_USE => IPSP_IPSEC_USE,
        SADB_X_FLOW_TYPE_ACQUIRE => IPSP_IPSEC_ACQUIRE,
        SADB_X_FLOW_TYPE_REQUIRE => IPSP_IPSEC_REQUIRE,
        SADB_X_FLOW_TYPE_DENY => IPSP_DENY,
        SADB_X_FLOW_TYPE_BYPASS => IPSP_PERMIT,
        SADB_X_FLOW_TYPE_DONTACQ => IPSP_IPSEC_DONTACQ,
        _ => return Err(Errno::EINVAL),
    };
    let address = |slot: AddrSlot| {
        request
            .address(slot)
            .map_or_else(SockaddrUnion::new, |a| sunion_of(&a))
    };
    let ipo_ids = if request.has(SADB_EXT_IDENTITY_SRC) && request.has(SADB_EXT_IDENTITY_DST) {
        Some(import_identities(request, false).ok_or(Errno::ENOBUFS)?)
    } else {
        None
    };
    Ok(IpoN {
        ipo_src: address(AddrSlot::Src),
        ipo_dst: address(AddrSlot::Dst),
        ipo_flags: if sab.sadb_protocol_flags & SADB_X_POLICYFLAGS_POLICY != 0 {
            IPSP_POLICY_STATIC
        } else {
            0
        },
        ipo_type,
        ipo_sproto: sadb_x_getsproto(satype),
        ipo_ids,
    })
}

/// The flow of `request` masked in the answer to it, in a buffer of its own; `ENOMEM` without
/// the memory.
fn answer_masked<'a>(
    request: &Headers<'_>,
    flow: &Flow,
    reply: &mut Reply<'a>,
    freeme: &'a mut Option<PfkeyBuf>,
) -> Result<(), Errno> {
    let mut size = ExtSizer::new();
    export_masked_flow(&mut size, request, flow)?;
    let buffer = freeme.insert(PfkeyBuf::new(size.total(), M_NOWAIT)?);
    let mut out = ExtWriter::new(buffer)?;
    export_masked_flow(&mut out, request, flow)?;
    reply.take(&out.finish(&SadbMsg::default()));
    Ok(())
}

/// `SADB_X_ADDFLOW`, and `SADB_X_DELFLOW` with `delete`: the policy of the flow that `request`
/// names, in the routing domain `rdomain`, made, changed to what the request says, or deleted.
/// A static policy is changed or deleted only by a request that says it is about one; to
/// another the answer is that all went well, and nothing is done. `ESRCH` when there is no such
/// flow to delete, `EINVAL` for a direction or a type of flow there is none of and for addresses
/// of no family, `ENOBUFS` for identities that cannot be had, `ENOMEM` without memory for a new
/// policy.
pub(super) fn pfkeyv2_flow<'a>(
    request: &Headers<'a>,
    rdomain: u32,
    delete: bool,
    reply: &mut Reply<'a>,
    freeme: &'a mut Option<PfkeyBuf>,
) -> Result<(), Errno> {
    net_locked(|net| {
        let rnh = spd_table_add(net, rdomain).ok_or(Errno::ENOMEM)?;
        let sab = request
            .protocol(ProtocolSlot::FlowType)
            .ok_or(Errno::EINVAL)?;
        if !matches!(
            sab.sadb_protocol_direction,
            IPSP_DIRECTION_IN | IPSP_DIRECTION_OUT
        ) {
            return Err(Errno::EINVAL);
        }

        // If the security protocol wasn't specified, pretend it was ESP; the answer says so too.
        if reply.msg.sadb_msg_satype == SADB_SATYPE_UNSPEC {
            reply.msg.sadb_msg_satype = SADB_SATYPE_ESP;
        }
        let satype = reply.msg.sadb_msg_satype;

        let flow = import_flow(request)?.ok_or(Errno::EINVAL)?;
        // An SA for TCP signatures may do without a flow, whose addresses are of family 0 then;
        // a policy is of one.
        if !matches!(flow.flow.sen_type(), SENT_IP4 | SENT_IP6) {
            return Err(Errno::EINVAL);
        }
        answer_masked(request, &flow, reply, freeme)?;

        // Determine whether the exact same SPD entry already exists.
        let ipo = rnh
            .lookup(flow.flow.as_bytes(), Some(flow.flowmask.as_bytes()))
            .cloned();

        // If the existing policy is static, only delete or update it if the new one is also
        // static.
        if let Some(ipo) = &ipo
            && ipo.n.get(net).ipo_flags & IPSP_POLICY_STATIC != 0
            && sab.sadb_protocol_flags & SADB_X_POLICYFLAGS_POLICY == 0
        {
            return Ok(());
        }

        if delete {
            return ipsec_delete_policy(net, &*ipo.ok_or(Errno::ESRCH)?);
        }

        // Nothing is made or changed before the whole of the request is known to be right.
        let n = requested_policy(request, satype)?;
        let Some(ipo) = ipo else {
            let ipo = IPSEC_POLICY_POOL
                .get_homed(PR_NOWAIT, || {
                    IpsecPolicy::new(flow.flow, flow.flowmask, rdomain, n)
                })
                .ok_or(Errno::ENOMEM)?;
            return ipsec_policy_insert(net, ipo);
        };
        *ipo.n.get_mut(net) = n;
        ipsec_policy_changed(net, &ipo);
        Ok(())
    })
}

/// The answer to `SADB_X_ASKPOLICY`: the flow of the acquire `ipa` and its mask, the source
/// that of the end that asked: this one's half first for a flow out, the other half for one in.
fn export_acquire<S: ExtSink>(s: &mut S, ipa: &IpsecAcquire) -> Result<(), Errno> {
    let (info, mask) = (&ipa.ipa_info, &ipa.ipa_mask);
    let (direction, proto) = match info.sen_type() {
        SENT_IP4 => (info.sen_direction(), (info.sen_proto(), mask.sen_proto())),
        SENT_IP6 => (
            info.sen_ip6_direction(),
            (info.sen_ip6_proto(), mask.sen_ip6_proto()),
        ),
        _ => return Err(Errno::EINVAL),
    };
    let out = direction == IPSP_DIRECTION_OUT;
    export_encap(s, info, SADB_X_EXT_SRC_FLOW, out)?;
    export_encap(s, mask, SADB_X_EXT_SRC_MASK, out)?;
    export_encap(s, info, SADB_X_EXT_DST_FLOW, !out)?;
    export_encap(s, mask, SADB_X_EXT_DST_MASK, !out)?;
    let ftype = SadbProtocol {
        // Only a flow of one protocol says which.
        sadb_protocol_proto: if proto.1 != 0 { proto.0 } else { 0 },
        sadb_protocol_direction: direction,
        ..SadbProtocol::default()
    };
    put(s, SADB_X_EXT_FLOW_TYPE, &ftype, &[])
}

/// `SADB_X_ASKPOLICY`: the answer tells the flow that the kernel asked an SA for with the
/// `SADB_ACQUIRE` of the number that `request` names (`pfkeyv2_policy`); `ESRCH` when none is
/// pending.
pub(super) fn pfkeyv2_askpolicy<'a>(
    request: &Headers<'a>,
    reply: &mut Reply<'a>,
    freeme: &'a mut Option<PfkeyBuf>,
) -> Result<(), Errno> {
    let seq = request.policy().ok_or(Errno::EINVAL)?.sadb_x_policy_seq;
    // An acquire never changes: its handle is enough to read it.
    let ipa = net_locked(|net| ipsec_get_acquire(net, seq)).ok_or(Errno::ESRCH)?;

    let mut size = ExtSizer::new();
    export_acquire(&mut size, &ipa)?;
    let buffer = freeme.insert(PfkeyBuf::new(size.total(), M_NOWAIT)?);
    let mut out = ExtWriter::new(buffer)?;
    export_acquire(&mut out, &ipa)?;
    reply.take(&out.finish(&SadbMsg::default()));
    Ok(())
}

/// `sadb_msg_satype` of a message about a policy of protocol `sproto`: 0 for one that is not
/// ESP's, AH's or IPComp's.
fn satype_of(sproto: u8) -> u8 {
    match i32::from(sproto) {
        IPPROTO_ESP => SADB_SATYPE_ESP,
        IPPROTO_AH => SADB_SATYPE_AH,
        IPPROTO_IPCOMP => SADB_X_SATYPE_IPCOMP,
        _ => SADB_SATYPE_UNSPEC,
    }
}

/// The one combination of algorithms and lifetimes that is proposed for an SA of `sproto`: what
/// the sysctls of `net.inet.ip.ipsec-*` say. XXX Should actually ask the crypto layer what's
/// supported.
fn proposed(sproto: u8) -> SadbComb {
    let int = |v: &AtomicI32| v.load(Ordering::Relaxed);
    // The C stores an `int` in each field: a negative one, sign extended, is a huge bound.
    let quad = |v: &AtomicI32| i64::from(int(v)).cast_unsigned();

    let (encrypt, encrypt_minbits, encrypt_maxbits) = match i32::from(sproto) {
        // A counter mode's key ends with the 32 bits of its nonce.
        IPPROTO_ESP => match int(&IPSEC_DEF_ENC) {
            IPSEC_ENC_AES => (SADB_X_EALG_AES, 128, 256),
            IPSEC_ENC_AESCTR => (SADB_X_EALG_AESCTR, 128 + 32, 256 + 32),
            IPSEC_ENC_3DES => (SADB_EALG_3DESCBC, 192, 192),
            IPSEC_ENC_BLOWFISH => (SADB_X_EALG_BLF, 40, BLF_MAXBITS),
            IPSEC_ENC_CAST128 => (SADB_X_EALG_CAST, 40, 128),
            _ => (0, 0, 0),
        },
        IPPROTO_IPCOMP if int(&IPSEC_DEF_COMP) == IPSEC_COMP_DEFLATE => (SADB_X_CALG_DEFLATE, 0, 0),
        _ => (0, 0, 0),
    };
    let (auth, auth_bits) = match int(&IPSEC_DEF_AUTH) {
        IPSEC_AUTH_HMAC_SHA1 => (SADB_AALG_SHA1HMAC, 160),
        IPSEC_AUTH_HMAC_RIPEMD160 => (SADB_X_AALG_RIPEMD160HMAC, 160),
        IPSEC_AUTH_MD5 => (SADB_AALG_MD5HMAC, 128),
        IPSEC_AUTH_SHA2_256 => (SADB_X_AALG_SHA2_256, 256),
        IPSEC_AUTH_SHA2_384 => (SADB_X_AALG_SHA2_384, 384),
        IPSEC_AUTH_SHA2_512 => (SADB_X_AALG_SHA2_512, 512),
        _ => (0, 0),
    };
    SadbComb {
        sadb_comb_auth: auth,
        sadb_comb_encrypt: encrypt,
        sadb_comb_flags: if int(&IPSEC_REQUIRE_PFS) != 0 {
            SADB_SAFLAGS_PFS as u16
        } else {
            0
        },
        sadb_comb_auth_minbits: auth_bits,
        sadb_comb_auth_maxbits: auth_bits,
        sadb_comb_encrypt_minbits: encrypt_minbits,
        sadb_comb_encrypt_maxbits: encrypt_maxbits,
        sadb_comb_reserved: 0,
        sadb_comb_soft_allocations: int(&IPSEC_SOFT_ALLOCATIONS).cast_unsigned(),
        sadb_comb_hard_allocations: int(&IPSEC_EXP_ALLOCATIONS).cast_unsigned(),
        sadb_comb_soft_bytes: quad(&IPSEC_SOFT_BYTES),
        sadb_comb_hard_bytes: quad(&IPSEC_EXP_BYTES),
        sadb_comb_soft_addtime: quad(&IPSEC_SOFT_TIMEOUT),
        sadb_comb_hard_addtime: quad(&IPSEC_EXP_TIMEOUT),
        sadb_comb_soft_usetime: quad(&IPSEC_SOFT_FIRST_USE),
        sadb_comb_hard_usetime: quad(&IPSEC_EXP_FIRST_USE),
    }
}

/// What a `SADB_ACQUIRE` tells of the SA wanted for a policy configured as `n`: its two ends,
/// the identities it must have and a proposal.
fn export_wanted<S: ExtSink>(
    s: &mut S,
    n: &IpoN,
    gw: &SockaddrUnion,
    laddr: Option<&SockaddrUnion>,
    comb: &SadbComb,
) -> Result<(), Errno> {
    if let Some(laddr) = laddr {
        export_address(s, SADB_EXT_ADDRESS_SRC, laddr)?;
    }
    export_address(s, SADB_EXT_ADDRESS_DST, gw)?;
    if let Some(ids) = &n.ipo_ids {
        export_identities(s, ids, false)?;
    }
    let prop = SadbProp {
        sadb_prop_num: 1, // XXX One proposal only
        ..SadbProp::default()
    };
    let combs = bytes_of(core::slice::from_ref(comb));
    put(s, SADB_EXT_PROPOSAL, &prop, &[combs])
}

/// `pfkeyv2_acquire(ipo, gw, laddr, seq, ddst)`: asks key management, the sockets registered for
/// the policy's protocol, for an SA to `gw` (from `laddr`, `None` when the policy leaves it
/// open). `seq` gets the message's number, whatever comes of it. `ESRCH` when no socket is
/// registered at all; `ENOMEM` without memory for the message.
///
/// The C is given the packet's flow, `ddst`, too, and never reads it.
pub(crate) fn pfkeyv2_acquire<G: ProcGlue>(
    net: &NetReader<'_>,
    ipo: &IpsecPolicy,
    gw: &SockaddrUnion,
    laddr: Option<&SockaddrUnion>,
    seq: &mut u32,
) -> Result<(), Errno> {
    let (number, registered) = pfkeyv2_next_seq();
    *seq = number;
    if registered == 0 {
        return Err(Errno::ESRCH);
    }

    let n = ipo.n.get(net);
    let comb = proposed(n.ipo_sproto);
    let mut size = ExtSizer::new();
    export_wanted(&mut size, n, gw, laddr, &comb)?;
    let mut buffer = PfkeyBuf::new(size.total(), M_NOWAIT)?;
    let satype = satype_of(n.ipo_sproto);
    let msg = SadbMsg {
        sadb_msg_version: PF_KEY_V2,
        sadb_msg_type: SADB_ACQUIRE,
        sadb_msg_satype: satype,
        sadb_msg_seq: number,
        ..SadbMsg::default()
    };
    let mut out = ExtWriter::new(&mut buffer)?;
    export_wanted(&mut out, n, gw, laddr, &comb)?;

    // Send the ACQUIRE message to all compliant registered listeners.
    let wanted = Reply::of(&out.finish(&msg));
    pfkeyv2_sendmessage(&wanted, &Mode::<G>::Registered(satype), ipo.ipo_rdomain)
}

/// `pfkeyv2_policy_flush(ipo, arg, tableid)`, for [`spd_table_walk`]: deletes the policy, and
/// has the walk start over.
pub(super) fn pfkeyv2_policy_flush(
    net: &mut NetWriter<'_>,
    ipo: &IpsecPolicy,
) -> Result<(), Errno> {
    ipsec_delete_policy(net, ipo)?;
    Err(Errno::EAGAIN)
}

/// All that a message tells of a policy, `pfkeyv2_dump_policy`'s one list: its two addresses,
/// when it has them, its flow, and its identities if `ids`. `EINVAL` for a policy whose flow or
/// addresses are of no family that is known.
fn export_policy<S: ExtSink, W: Witness + ?Sized>(
    s: &mut S,
    net: &W,
    ipo: &IpsecPolicy,
    ids: bool,
) -> Result<(), Errno> {
    let n = ipo.n.get(net);
    // Local address and remote address, might be zeroed.
    for (t, sa) in [
        (SADB_EXT_ADDRESS_SRC, &n.ipo_src),
        (SADB_EXT_ADDRESS_DST, &n.ipo_dst),
    ] {
        match sa.sa_family() {
            AF_UNSPEC => {}
            AF_INET | AF_INET6 => export_address(s, t, sa)?,
            _ => return Err(Errno::EINVAL),
        }
    }
    // Get actual flow.
    export_flow(s, n.ipo_type, &ipo.ipo_addr, &ipo.ipo_mask)?;
    match &n.ipo_ids {
        Some(pair) if ids => export_identities(s, pair, false),
        _ => Ok(()),
    }
}

/// `pfkeyv2_sysctl_policydumper(ipo, w, tableid)`: one policy of `net.key.spd_dump`: its message
/// copied out, or its size added when the `sysctl(2)` only asks how much room it needs. Only
/// root is told the identities, and that there are any (`## Deviations`). `ENOMEM`, and not a
/// byte of the message written, when it does not fit.
fn pfkeyv2_sysctl_policydumper<G: ProcGlue, W: Witness + ?Sized>(
    net: &W,
    ipo: &IpsecPolicy,
    w: &mut SysctlWalk,
) -> Result<(), Errno> {
    // Add ids only when we are root.
    let root = G::with_curproc(|p| p.is_some_and(|p| suser(p).is_ok()));
    let mut size = ExtSizer::new();
    export_policy(&mut size, net, ipo, root)?;
    if w.w_where == 0 {
        w.w_len += size.total();
        return Ok(());
    }

    let mut buffer = PfkeyBuf::new(size.total(), M_NOWAIT)?;
    export_policy(&mut ExtWriter::new(&mut buffer)?, net, ipo, root)?;
    let n = ipo.n.get(net);
    let msg = SadbMsg {
        sadb_msg_version: PF_KEY_V2,
        sadb_msg_type: SADB_X_SPDDUMP,
        sadb_msg_satype: if i32::from(n.ipo_sproto) == IPPROTO_IPIP {
            SADB_X_SATYPE_IPIP
        } else {
            satype_of(n.ipo_sproto)
        },
        sadb_msg_len: msg_len(buffer.len()),
        ..SadbMsg::default()
    };
    pod::put(&mut buffer, 0, &msg);
    w.copyout(&buffer)
}

/// The dump of the policies of `rdomain` into `w` (`net.key.spd_dump`), under the shared net
/// lock.
pub(super) fn pfkeyv2_dump_policies<G: ProcGlue>(
    rdomain: u32,
    w: &mut SysctlWalk,
) -> Result<(), Errno> {
    let r = NETLOCK.read();
    let Some(net) = NetHeld::of(&r) else {
        kpanic(format_args!("pfkeyv2: no net lock"));
    };
    spd_table_walk(&mut net.reader(), rdomain, |net, ipo| {
        pfkeyv2_sysctl_policydumper::<G, _>(net, ipo, w)
    })
}

impl<G: ProcGlue> KeyEvents for PfkeyEvents<G> {
    fn expire(&self, net: &NetReader<'_>, tdb: &Tdb, exttype: u16) {
        let _ = pfkeyv2_expire::<G, _>(net, tdb, exttype);
    }
    fn acquire(
        &self,
        net: &NetReader<'_>,
        ipo: &IpsecPolicy,
        gw: &SockaddrUnion,
        laddr: Option<&SockaddrUnion>,
        seq: &mut u32,
        _ddst: &SockaddrEncap,
    ) -> Result<(), Errno> {
        pfkeyv2_acquire::<G>(net, ipo, gw, laddr, seq)
    }
}
/* </CODE> */

/* <TESTS> */
#[cfg(test)]
mod tests {
    //! The messages as a process writes them to a `PF_KEY` socket, over the fixture of the
    //! ones about SAs ([`Proc`]) and an empty policy database: what each answers, byte by byte
    //! from the C's structures, and the policies it leaves. Every test gives back the policies,
    //! the mbufs and the message buffers it took.

    use std::net::IpAddr;
    use std::vec::Vec;
    use std::{assert, assert_eq, vec};

    use hal::mem::pool::PoolArc;
    use hal::sync::klock::{kernel_lock, kernel_unlock};
    use hal::user::UserPtr;
    use sysdefs::net::pfkeyv2::{
        SADB_ADD, SADB_DELETE, SADB_EXT_SA, SADB_FLUSH, SADB_GET, SADB_IDENTTYPE_FQDN,
        SADB_REGISTER, SADB_X_ADDFLOW, SADB_X_ASKPOLICY, SADB_X_DELFLOW, SADB_X_EXT_POLICY,
        SADB_X_EXT_PROTOCOL, SadbAddress, SadbIdent, SadbXPolicy,
    };
    use sysdefs::netinet::ip_ipsp::{TDBF_INVALID, TDBF_TUNNELING, XF_ESP};

    use super::super::pfkeyv2::pfkeyv2_sysctl;
    use super::super::pfkeyv2::tests::{drain, header};
    use super::super::pfkeyv2_parsemessage::testmsg::Builder;
    use super::super::pfkeyv2_sa::tests::{
        A, AUTHKEY, B, E_EXIST, E_SRCH, ENCKEY, ESP, KEYS, Proc, TCP, UDUMP, addr, addr_ext,
        by_type, empty, esp, ext, exts, put_sa, rdomain, sa, sin, software_crypto, spis,
    };
    use super::*;
    use crate::base::sysctl::SysctlReq;
    use crate::crypto::cryptodev::{CRYPTO_AES_CBC, CRYPTO_SHA2_256_HMAC};
    use crate::net::if_::tests::as_user;
    use crate::net::mbuf::m_devget;
    use crate::net::unix::tests::{G, So, send};
    use crate::netinet::ip_ipsp::testipsec::{acquired, su};
    use crate::netinet::ip_ipsp::{IPO_TDB_MTX, IPSEC_IN_USE, gettdb, ipsp_ids_lookup};
    use crate::netinet::ip_spd::SpdError;
    use crate::netinet::ip_spd::{ipsp_acquire_sa, ipsp_spd_lookup};
    use crate::testutil::{fail_pages, fail_pool, user_bytes};

    const IN: u8 = IPSP_DIRECTION_IN;
    const OUT: u8 = IPSP_DIRECTION_OUT;
    /// `SADB_X_FLOW_TYPE_*`.
    const USE: u8 = 1;
    const REQUIRE: u8 = 3;
    const STATIC: u8 = SADB_X_POLICYFLAGS_POLICY;

    /// A flow as a request names it: the socket addresses of its four address extensions, its
    /// type, direction and flags.
    #[derive(Clone)]
    struct Ask {
        ftype: u8,
        dir: u8,
        flags: u8,
        /// The transport protocol, 0 for any.
        proto: u8,
        src: Vec<u8>,
        dst: Vec<u8>,
        mask: Vec<u8>,
    }

    impl Ask {
        /// The flow of type use between the `/len` networks 10.1 and 10.2.
        fn v4(dir: u8, len: u32) -> Ask {
            let mask = u32::MAX << (32 - len);
            Ask {
                ftype: USE,
                dir,
                flags: 0,
                proto: 0,
                src: sin(0x0a01_0000 & mask),
                dst: sin(0x0a02_0000 & mask),
                mask: sin(mask),
            }
        }

        /// The flow of type use between the networks 2001:db8:1:: and 2001:db8:2:: of `len`
        /// bytes.
        fn v6(dir: u8, len: usize) -> Ask {
            let net = |n: u8| {
                let mut a = [0; 16];
                a[..6].copy_from_slice(&[0x20, 1, 0xd, 0xb8, 0, n]);
                a
            };
            let mut mask = [0; 16];
            mask[..len].fill(0xff);
            Ask {
                ftype: USE,
                dir,
                flags: 0,
                proto: 0,
                src: sin6(net(1)),
                dst: sin6(net(2)),
                mask: sin6(mask),
            }
        }

        fn of_type(&self, ftype: u8) -> Ask {
            Ask {
                ftype,
                ..self.clone()
            }
        }

        fn with(&self, flags: u8) -> Ask {
            Ask {
                flags,
                ..self.clone()
            }
        }

        /// The six extensions after those of `b`, in the order of their types.
        fn on(&self, b: Builder) -> Builder {
            let a = SadbAddress::default();
            let ftype = SadbProtocol {
                sadb_protocol_proto: self.ftype,
                sadb_protocol_direction: self.dir,
                sadb_protocol_flags: self.flags,
                ..SadbProtocol::default()
            };
            let transport = SadbProtocol {
                sadb_protocol_proto: self.proto,
                ..SadbProtocol::default()
            };
            b.ext(SADB_X_EXT_SRC_MASK, &a, &self.mask)
                .ext(SADB_X_EXT_DST_MASK, &a, &self.mask)
                .ext(SADB_X_EXT_PROTOCOL, &transport, &[])
                .ext(SADB_X_EXT_FLOW_TYPE, &ftype, &[])
                .ext(SADB_X_EXT_SRC_FLOW, &a, &self.src)
                .ext(SADB_X_EXT_DST_FLOW, &a, &self.dst)
        }

        fn add(&self, p: &Proc) -> Builder {
            self.on(p.msg(SADB_X_ADDFLOW, ESP))
        }

        fn del(&self, p: &Proc) -> Builder {
            self.on(p.msg(SADB_X_DELFLOW, ESP))
        }
    }

    /// The `sockaddr_in6` of `a`, padded.
    fn sin6(a: [u8; 16]) -> Vec<u8> {
        let mut v = vec![28, 24, 0, 0, 0, 0, 0, 0];
        v.extend(a);
        v.extend([0; 8]);
        v
    }

    /// A policy of the database, as the tests compare it.
    #[derive(Debug, Clone, PartialEq, Eq)]
    struct Policy {
        dir: u8,
        /// The bits of its source's mask.
        len: u32,
        ipo_type: u8,
        flags: u8,
        sproto: u8,
        src: SockaddrUnion,
        dst: SockaddrUnion,
        /// The local identity and the remote one.
        ids: Option<[Vec<u8>; 2]>,
    }

    impl Policy {
        /// What `ask` for ESP makes, with no gateway.
        fn of(ask: &Ask, len: u32) -> Policy {
            Policy {
                dir: ask.dir,
                len,
                // USE, ACQUIRE, REQUIRE, BYPASS, DENY, DONTACQ: `IPSP_IPSEC_USE` 0, `_ACQUIRE`
                // 1, `_REQUIRE` 2, `IPSP_PERMIT` 3, `IPSP_DENY` 4, `IPSP_IPSEC_DONTACQ` 5.
                ipo_type: ask.ftype - 1,
                flags: 0,
                sproto: 50,
                src: SockaddrUnion::new(),
                dst: SockaddrUnion::new(),
                ids: None,
            }
        }
    }

    /// The policies of `domain`, the ones of the shortest mask first.
    fn policies(domain: u32) -> Vec<Policy> {
        let mut v = Vec::new();
        net_locked(|net| {
            spd_table_walk(net, domain, |net, ipo| {
                let n = ipo.n.get(net);
                let (dir, len) = match ipo.ipo_addr.sen_type() {
                    SENT_IP4 => (
                        ipo.ipo_addr.sen_direction(),
                        ipo.ipo_mask.sen_ip_src().s_addr.count_ones(),
                    ),
                    SENT_IP6 => {
                        let m = ipo.ipo_mask.sen_ip6_src().s6_addr;
                        let ones = m.iter().map(|b| b.count_ones()).sum();
                        (ipo.ipo_addr.sen_ip6_direction(), ones)
                    }
                    t => std::panic!("a policy of type {t}"),
                };
                assert_eq!(ipo.ipo_rdomain, domain);
                v.push(Policy {
                    dir,
                    len,
                    ipo_type: n.ipo_type,
                    flags: n.ipo_flags,
                    sproto: n.ipo_sproto,
                    src: n.ipo_src,
                    dst: n.ipo_dst,
                    ids: n
                        .ipo_ids
                        .as_ref()
                        .map(|i| [i.id_local().data().to_vec(), i.id_remote().data().to_vec()]),
                });
                Ok(())
            })
        })
        .expect("a walk that refuses nothing");
        v.sort_by_key(|p| (p.len, p.dir));
        v
    }

    /// The two identities of a message.
    fn ids(b: Builder, ty: u16, src: &[u8], dst: &[u8]) -> Builder {
        let i = SadbIdent {
            sadb_ident_type: ty,
            ..SadbIdent::default()
        };
        b.ext(SADB_EXT_IDENTITY_SRC, &i, src)
            .ext(SADB_EXT_IDENTITY_DST, &i, dst)
    }

    #[test]
    fn a_flow_of_each_type_and_direction_comes_and_goes() {
        let p = Proc::new();
        for (ask, len) in [
            (Ask::v4(OUT, 16), 16),
            (Ask::v4(IN, 16), 16),
            (Ask::v6(OUT, 6), 48),
            (Ask::v6(IN, 6), 48),
        ] {
            for ftype in 1..=6 {
                let ask = ask.of_type(ftype);
                p.echoed(ask.add(&p));
                assert_eq!(policies(0), [Policy::of(&ask, len)]);
                // The same flow of another type is the same policy, changed.
                let other = ask.of_type(ftype % 6 + 1);
                p.echoed(other.add(&p));
                assert_eq!(policies(0), [Policy::of(&other, len)]);
                // Its type does not matter to delete it, nor whether there is one.
                p.echoed(ask.of_type(77).del(&p));
                assert!(policies(0).is_empty());
                p.answered(ask.del(&p), p.answer(SADB_X_DELFLOW, E_SRCH, ESP, &[]));
            }
        }
        p.done();
    }

    /// The SA type of the request is the policy's protocol, ESP when it says none, which the
    /// answer then says.
    #[test]
    fn a_flow_has_the_protocol_of_the_requests_sa_type() {
        let p = Proc::new();
        let ask = Ask::v4(OUT, 16);
        for (satype, proto) in [(1, 51), (2, 50), (7, 4), (8, 6), (9, 108), (3, 4)] {
            p.echoed(ask.on(p.msg(SADB_X_ADDFLOW, satype)));
            assert_eq!(policies(0)[0].sproto, proto);
        }
        for ty in [SADB_X_ADDFLOW, SADB_X_DELFLOW, SADB_X_DELFLOW] {
            let there = !policies(0).is_empty();
            let mut want = ask.on(p.msg(ty, ESP)).build();
            if !there {
                want = p.answer(ty, E_SRCH, ESP, &[]);
            }
            p.answered(ask.on(p.msg(ty, 0)), want);
            assert!(policies(0).iter().all(|i| i.sproto == 50));
        }
        p.done();
    }

    #[test]
    fn a_flow_keeps_its_gateway_and_its_identities() {
        let p = Proc::new();
        let ask = Ask::v4(OUT, 16);
        let add = |src: Option<u32>, dst: Option<u32>, pair: Option<[&[u8]; 2]>| {
            let mut b = p.msg(SADB_X_ADDFLOW, ESP);
            if let Some(a) = src {
                b = addr(b, SADB_EXT_ADDRESS_SRC, a);
            }
            if let Some(a) = dst {
                b = addr(b, SADB_EXT_ADDRESS_DST, a);
            }
            if let Some([l, r]) = pair {
                b = ids(b, SADB_IDENTTYPE_FQDN, l, r);
            }
            p.echoed(ask.on(b));
            let v = policies(0);
            assert_eq!(v.len(), 1);
            let none = SockaddrUnion::new();
            assert_eq!(v[0].src, src.map_or(none, su));
            assert_eq!(v[0].dst, dst.map_or(none, su));
            assert_eq!(v[0].ids, pair.map(|p| p.map(<[u8]>::to_vec)));
        };
        let (l, r) = (&b"here.org"[..], &b"there.example\0\0\0"[..]);
        let l = &[l, &[0; 8]].concat()[..];
        // New, and changed: what the next request does not say is gone.
        add(Some(A), Some(B), Some([l, r]));
        add(None, Some(B), Some([r, l]));
        add(Some(A), None, None);
        add(None, None, Some([l, r]));
        add(None, None, Some([l, r]));
        p.echoed(ask.del(&p));
        p.done();
    }

    #[test]
    fn a_wrong_request_changes_no_policy() {
        let p = Proc::new();
        let ask = Ask::v4(OUT, 16);
        for dir in [0, 3, 255] {
            let wrong = Ask { dir, ..ask.clone() };
            p.refused(wrong.add(&p), Errno::EINVAL);
            p.refused(wrong.del(&p), Errno::EINVAL);
        }
        for wrong in [0, 7, 255] {
            p.refused(ask.of_type(wrong).add(&p), Errno::EINVAL);
        }
        // Identities of a kind there is none of (`import_identities`).
        let nobody = |p: &Proc| ask.on(ids(p.msg(SADB_X_ADDFLOW, ESP), 0, b"", b""));
        p.refused(nobody(&p), Errno::ENOBUFS);
        assert!(policies(0).is_empty());

        // The same requests about a flow there is leave it as it was, all of it, static or not,
        // and the SA it found for its last packet with it (docs/OPENBSD_BUGS.md row 912).
        for flags in [0, STATIC] {
            let ask = ask.of_type(REQUIRE).with(flags);
            let ends = |a: u32, b: u32| {
                let m = addr(p.msg(SADB_X_ADDFLOW, ESP), SADB_EXT_ADDRESS_SRC, a);
                addr(m, SADB_EXT_ADDRESS_DST, b)
            };
            let who = |ty: u16, m: Builder| ids(m, ty, b"here.org\0\0\0\0\0\0\0\0", b"there.x\0");
            p.echoed(ask.on(who(SADB_IDENTTYPE_FQDN, ends(A, B))));
            let was = policies(0);
            assert_eq!(
                (was.len(), was[0].dst, was[0].ids.is_some()),
                (1, su(B), true)
            );
            // A packet of the flow takes an SA of its identities, which the flow then caches.
            let ipo = the_policy(0);
            let tdb = put_sa(0, ESP, 0x1000, B);
            net_locked(|net| {
                let ids = ipo.n.get(net).ipo_ids.as_ref().expect("the identities");
                let flow = ids.id_flow();
                tdb.n.get_mut(net).tdb_ids = ipsp_ids_lookup(flow);
            });
            assert!(taken_by(&ipo, &tdb));
            for wrong in [0, 7, 255] {
                p.refused(ask.of_type(wrong).on(ends(B, A)), Errno::EINVAL);
                assert_eq!(policies(0), was);
                assert!(caches(&ipo, &tdb), "after a flow of type {wrong}");
            }
            p.refused(ask.of_type(USE).on(who(0, ends(B, A))), Errno::ENOBUFS);
            assert_eq!(policies(0), was);
            assert!(caches(&ipo, &tdb), "after identities of no kind");
            // One that is carried out has the flow look for an SA again.
            p.echoed(ask.on(who(SADB_IDENTTYPE_FQDN, ends(A, B))));
            assert!(!caches(&ipo, &tdb));
            drop((ipo, tdb));
            empty(0);
            p.echoed(ask.del(&p));
        }
        // A wrong direction names no flow.
        p.echoed(ask.add(&p));
        p.refused(
            Ask {
                dir: 3,
                ..ask.clone()
            }
            .add(&p),
            Errno::EINVAL,
        );
        assert_eq!(policies(0).len(), 1);
        p.echoed(ask.del(&p));
        p.done();
    }

    /// Whether `ipo` caches `tdb`.
    fn caches(ipo: &IpsecPolicy, tdb: &Tdb) -> bool {
        let held = IPO_TDB_MTX.lock();
        ipo.ipo_tdb
            .get(&held)
            .is_some_and(|t| core::ptr::eq(t, tdb))
    }

    /// Whether a packet from 10.1.0.1 to 10.2.0.1, which goes out, takes `tdb`, and `ipo` has
    /// it from then on.
    fn taken_by(ipo: &IpsecPolicy, tdb: &Tdb) -> bool {
        let mut h = vec![
            0x45, 0, 0, 0, 0, 0, 0, 0, 64, 1, 0, 0, 10, 1, 0, 1, 10, 2, 0, 1,
        ];
        h.extend([8, 0, 0, 0]);
        let m = m_devget(&h, 0).expect("a packet");
        let found = shared(|net| {
            let inet = i32::from(AF_INET);
            ipsp_spd_lookup(net, &m, inet, 20, OUT, None, None, true, None)
        });
        matches!(found, Ok(Some(t)) if core::ptr::eq(&*t, tdb)) && caches(ipo, tdb)
    }

    /// The parser lets an address of family 0 through in a message about TCP signatures; a flow
    /// of that family is none (docs/OPENBSD_BUGS.md row 913), and the other addresses may be.
    #[test]
    fn a_flow_without_a_family_is_refused() {
        let p = Proc::new();
        let other = Ask::v4(IN, 16);
        p.echoed(other.add(&p));
        let none = Ask {
            src: vec![0; 16],
            dst: vec![0; 16],
            mask: vec![0; 16],
            ..Ask::v4(OUT, 16)
        };
        for satype in [ESP, TCP] {
            for ty in [SADB_X_ADDFLOW, SADB_X_DELFLOW] {
                p.refused(none.on(p.msg(ty, satype)), Errno::EINVAL);
            }
        }
        assert_eq!(policies(0), [Policy::of(&other, 16)]);
        assert_eq!(sysctl(&[SPD], None).0, Ok(()));
        p.echoed(other.del(&p));

        // A flow for TCP signatures of a known family, its gateway of none.
        let ask = Ask::v4(OUT, 16);
        let nowhere = |b: Builder, t: u16| b.ext(t, &SadbAddress::default(), &[0; 16]);
        let b = nowhere(p.msg(SADB_X_ADDFLOW, TCP), SADB_EXT_ADDRESS_SRC);
        p.echoed(ask.on(nowhere(b, SADB_EXT_ADDRESS_DST)));
        let want = Policy {
            sproto: 6,
            ..Policy::of(&ask, 16)
        };
        assert_eq!(policies(0), [want]);
        p.echoed(ask.on(p.msg(SADB_X_DELFLOW, TCP)));
        p.done();
    }

    #[test]
    fn a_static_flow_is_touched_by_static_requests_alone() {
        let p = Proc::new();
        let ask = Ask::v4(OUT, 16);
        let policy = |ftype: u8, flags: u8| Policy {
            flags,
            ..Policy::of(&ask.of_type(ftype), 16)
        };
        p.echoed(ask.with(STATIC).add(&p));
        assert_eq!(policies(0), [policy(USE, IPSP_POLICY_STATIC)]);
        // Both are told that all went well.
        p.echoed(ask.of_type(REQUIRE).add(&p));
        p.echoed(ask.del(&p));
        assert_eq!(policies(0), [policy(USE, IPSP_POLICY_STATIC)]);

        // Changed by a static one, it is static still (docs/OPENBSD_BUGS.md row 911), and one that
        // was not is from then on.
        for first in [STATIC, 0] {
            p.echoed(ask.with(first).add(&p));
            p.echoed(ask.of_type(REQUIRE).with(STATIC).add(&p));
            assert_eq!(policies(0), [policy(REQUIRE, IPSP_POLICY_STATIC)]);
            p.echoed(ask.add(&p));
            p.echoed(ask.del(&p));
            assert_eq!(policies(0), [policy(REQUIRE, IPSP_POLICY_STATIC)]);
            p.echoed(ask.with(STATIC).del(&p));
            assert!(policies(0).is_empty());
        }
        p.done();
    }

    #[test]
    fn a_flow_is_of_the_routing_domain_the_message_names() {
        let p = Proc::new();
        let ask = Ask::v4(OUT, 16);
        p.echoed(rdomain(ask.add(&p), 1, 0));
        p.echoed(ask.of_type(REQUIRE).add(&p));
        assert_eq!(policies(1), [Policy::of(&ask, 16)]);
        assert_eq!(policies(0), [Policy::of(&ask.of_type(REQUIRE), 16)]);
        p.echoed(ask.del(&p));
        assert_eq!(policies(1).len(), 1);
        p.echoed(rdomain(ask.del(&p), 1, 0));
        assert!(policies(1).is_empty());
        // Table 3 is no domain but domain 1's: the flow is of it (docs/OPENBSD_BUGS.md row 966).
        p.echoed(rdomain(ask.add(&p), 3, 0));
        assert_eq!(policies(1), [Policy::of(&ask, 16)]);
        p.echoed(rdomain(ask.del(&p), 1, 0));
        assert!(policies(1).is_empty());
        p.done();
    }

    /// The flow is stored masked, and goes back masked in the answers of both requests.
    #[test]
    fn a_flow_goes_back_masked() {
        let p = Proc::new();
        let masked = Ask::v4(OUT, 16);
        let sent = Ask {
            src: sin(0x0a01_0203),
            dst: sin(0x0a02_0908),
            ..masked.clone()
        };
        p.answered(sent.add(&p), masked.add(&p).build());
        assert_eq!(policies(0), [Policy::of(&masked, 16)]);
        p.echoed(masked.of_type(REQUIRE).add(&p));
        p.answered(sent.del(&p), masked.del(&p).build());
        assert!(policies(0).is_empty());
        // Refused, the answer has the header alone.
        p.answered(sent.del(&p), p.answer(SADB_X_DELFLOW, E_SRCH, ESP, &[]));

        let masked = Ask::v6(IN, 6);
        let mut sent = masked.clone();
        sent.src[23] = 0x99;
        sent.dst[20] = 0x99;
        p.answered(sent.add(&p), masked.add(&p).build());
        p.answered(sent.del(&p), masked.del(&p).build());
        p.done();
    }

    /// The policy of `domain`, of which there is one.
    fn the_policy(domain: u32) -> PoolArc<IpsecPolicy> {
        let mut v = Vec::new();
        net_locked(|net| {
            spd_table_walk(net, domain, |_, ipo| {
                v.push(ipo.clone());
                Ok(())
            })
        })
        .expect("a walk that refuses nothing");
        assert_eq!(v.len(), 1);
        v.remove(0)
    }

    /// `f` with a shared holder's reader, as a packet's path has it.
    fn shared<R>(f: impl FnOnce(&NetReader<'_>) -> R) -> R {
        let r = NETLOCK.read();
        let held = NetHeld::of(&r).expect("the net lock");
        f(&held.reader())
    }

    /// An address extension of the socket address `sa`.
    fn sa_ext(t: u16, sa: &[u8]) -> Vec<u8> {
        ext(t, &[&[0; 4], sa])
    }

    /// An identity extension: `struct sadb_ident` by its bytes.
    fn ident_ext(t: u16, id: &[u8]) -> Vec<u8> {
        ext(t, &[&SADB_IDENTTYPE_FQDN.to_ne_bytes(), &[0; 10], id])
    }

    /// `SADB_X_ASKPOLICY` about the message numbered `seq`.
    fn askpolicy(p: &Proc, seq: u32) -> Builder {
        let policy = SadbXPolicy {
            sadb_x_policy_seq: seq,
            ..SadbXPolicy::default()
        };
        p.msg(SADB_X_ASKPOLICY, ESP)
            .ext(SADB_X_EXT_POLICY, &policy, &[])
    }

    /// A flow is told as this end sees it: of a flow in, the source is the peer's network,
    /// which the policy has as its destination.
    #[test]
    fn the_flow_an_sa_was_asked_for_is_told() {
        let p = Proc::new();
        for (ask, proto) in [
            (Ask::v4(OUT, 16), 0),
            (Ask::v4(IN, 16), 0),
            (Ask::v4(IN, 24), 6),
            (Ask::v6(OUT, 6), 17),
            (Ask::v6(IN, 6), 0),
        ] {
            let ask = Ask { proto, ..ask };
            p.echoed(ask.on(addr(p.msg(SADB_X_ADDFLOW, ESP), SADB_EXT_ADDRESS_DST, B)));
            let ipo = the_policy(0);
            acquired();
            // The kernel wants an SA with the gateway for the policy.
            assert_eq!(
                shared(|net| ipsp_acquire_sa(net, &ipo, &su(B), None, &ipo.ipo_addr)),
                Ok(())
            );
            let seq = acquired().remove(0).seq;
            let (src, dst) = if ask.dir == OUT {
                (&ask.src, &ask.dst)
            } else {
                (&ask.dst, &ask.src)
            };
            let told = [
                sa_ext(17, &ask.mask),
                sa_ext(18, &ask.mask),
                ext(20, &[&[ask.proto, ask.dir, 0, 0]]),
                sa_ext(21, src),
                sa_ext(22, dst),
                ext(25, &[&seq.to_ne_bytes()]),
            ];
            p.answered(
                askpolicy(&p, seq),
                p.answer(SADB_X_ASKPOLICY, 0, ESP, &told),
            );
            // No other number names it.
            p.answered(
                askpolicy(&p, seq + 1),
                p.answer(SADB_X_ASKPOLICY, E_SRCH, ESP, &[]),
            );
            // The message's buffer is the first allocation, the answer's the second.
            fail_pages(1, 1);
            p.refused(askpolicy(&p, seq), Errno::ENOMEM);
            fail_pages(0, 0);
            // The policy's acquires go with it.
            drop(ipo);
            p.echoed(ask.del(&p));
            p.answered(
                askpolicy(&p, seq),
                p.answer(SADB_X_ASKPOLICY, E_SRCH, ESP, &[]),
            );
        }
        p.done();
    }

    /// `SADB_REGISTER` on `so` for `satype`.
    fn register(p: &Proc, so: &So, satype: u8) {
        let m = p.msg(SADB_REGISTER, satype).build();
        assert_eq!(send(p.f.p, so, &m, 0), Ok(m.len()));
    }

    /// The proposal of a `SADB_ACQUIRE`: the algorithms `[auth, encrypt]`, the bits of each
    /// one's keys, least and most, and whether PFS is asked; the lifetimes as the kernel boots
    /// (`netinet/ip_ipsp.h`).
    fn proposal(algs: [u8; 2], bits: [u16; 4], pfs: u16) -> Vec<u8> {
        let bits: Vec<u8> = bits.iter().flat_map(|b| b.to_ne_bytes()).collect();
        let times = [0u64, 0, 80_000, 86_400, 3600, 7200];
        let times: Vec<u8> = times.iter().flat_map(|t| t.to_ne_bytes()).collect();
        ext(
            13,
            &[
                &[1, 0, 0, 0],
                &algs,
                &pfs.to_ne_bytes(),
                &bits,
                &[0; 12],
                &times,
            ],
        )
    }

    #[test]
    fn an_sa_is_asked_of_who_registered_for_its_type() {
        let p = Proc::new();
        let ask = Ask::v4(OUT, 16);
        let (l, r) = (&b"here.org"[..], &b"there.example\0\0\0"[..]);
        let l = &[l, &[0; 8]].concat()[..];
        let b = ids(p.msg(SADB_X_ADDFLOW, ESP), SADB_IDENTTYPE_FQDN, l, r);
        p.echoed(ask.on(b));
        let ipo = the_policy(0);
        let mut seq = 0;
        let mut acquire = |laddr: Option<&SockaddrUnion>| {
            let r = shared(|net| pfkeyv2_acquire::<G>(net, &ipo, &su(B), laddr, &mut seq));
            (r, seq)
        };

        // Nobody is registered: the number is taken all the same.
        let (e, first) = acquire(None);
        assert_eq!(e, Err(Errno::ESRCH));

        // Registered: for ESP in both domains, for another type, and not at all.
        let [far, other, none] = [1, 0, 0].map(|table| p.f.open(table));
        register(&p, &p.so, ESP);
        register(&p, &far, ESP);
        register(&p, &other, TCP);
        // Every socket of the domain gets the answer to one's request.
        let got = [&p.so, &other, &none, &far].map(|so| drain(&p.f, so).len());
        assert_eq!(got, [2, 2, 2, 1]);
        let want = |satype: u8, seq: u32, laddr: bool, prop: Vec<u8>| {
            let mut exts = vec![addr_ext(6, B), ident_ext(10, l), ident_ext(11, r), prop];
            if laddr {
                exts.insert(0, addr_ext(5, A));
            }
            let exts = exts.concat();
            let mut v = header(6, 0, satype, 16 + exts.len(), seq, 0);
            v.extend(exts);
            v
        };
        // As the kernel boots: AES, HMAC-SHA1 and PFS.
        let boots = || proposal([3, 12], [160, 160, 128, 256], 1);
        assert_eq!(acquire(Some(&su(A))), (Ok(()), first + 1));
        assert_eq!(drain(&p.f, &p.so), [want(ESP, first + 1, true, boots())]);
        assert_eq!(acquire(None), (Ok(()), first + 2));
        assert_eq!(drain(&p.f, &p.so), [want(ESP, first + 2, false, boots())]);
        for so in [&far, &other, &none] {
            assert!(drain(&p.f, so).is_empty());
        }

        // A policy of no protocol of IPsec's asks everybody who registered, of its domain.
        for (sproto, satype) in [(51, 1), (108, 9), (6, 0)] {
            net_locked(|net| ipo.n.get_mut(net).ipo_sproto = sproto);
            let (e, seq) = acquire(None);
            assert_eq!(e, Ok(()));
            // Neither encrypts; IPComp has its compression.
            let prop = proposal([3, if sproto == 108 { 2 } else { 0 }], [160, 160, 0, 0], 1);
            let m = want(satype, seq, false, prop);
            for so in [&p.so, &other] {
                let got = drain(&p.f, so);
                if satype == 0 {
                    assert_eq!(got, [m.clone()]);
                } else {
                    assert!(got.is_empty());
                }
            }
            assert!(drain(&p.f, &far).is_empty());
        }
        net_locked(|net| ipo.n.get_mut(net).ipo_sproto = 50);

        // Without memory nothing goes out, and the number is taken.
        let (_, before) = acquire(None);
        drain(&p.f, &p.so);
        fail_pages(0, 1);
        let got = acquire(None);
        fail_pages(0, 0);
        assert_eq!(got, (Err(Errno::ENOMEM), before + 1));
        assert!(drain(&p.f, &p.so).is_empty());

        // The object that `pfkey_init` registers sends both messages.
        let events = PfkeyEvents::<G>::EVENTS;
        let mut n = 0;
        let r = shared(|net| events.acquire(net, &ipo, &su(B), None, &mut n, &ipo.ipo_addr));
        assert_eq!((r, n), (Ok(()), before + 2));
        assert_eq!(drain(&p.f, &p.so), [want(ESP, before + 2, false, boots())]);
        let tdb = put_sa(0, ESP, 0x1000, B);
        shared(|net| events.expire(net, &tdb, 3));
        for so in [&p.so, &other, &none] {
            let got = drain(&p.f, so);
            assert_eq!((got.len(), got[0][1]), (1, 8));
        }
        drop(tdb);
        empty(0);

        p.f.no_buffers();
        drop(ipo);
        // This answer too goes to every socket of the domain, whose close frees it.
        let m = ask.del(&p).build();
        assert_eq!(send(p.f.p, &p.so, &m, 0), Ok(m.len()));
        assert_eq!(drain(&p.f, &p.so), vec![m]);
        let Proc { f, so } = p;
        f.done(vec![so, far, other, none]);
    }

    /// What is proposed follows the sysctls, and each algorithm its keys' bounds.
    #[test]
    fn a_proposal_is_what_the_administrator_says() {
        let p = Proc::new();
        let with = |v: &AtomicI32, new: i32, f: &dyn Fn()| {
            let boots = v.swap(new, Ordering::Relaxed);
            f();
            v.store(boots, Ordering::Relaxed);
        };
        // IPSEC_ENC_*, SADB_*EALG_*, the least and the most bits.
        for (alg, encrypt, min, max) in [
            (IPSEC_ENC_AES, 12, 128, 256),
            (IPSEC_ENC_AESCTR, 13, 160, 288),
            (IPSEC_ENC_3DES, 3, 192, 192),
            (IPSEC_ENC_BLOWFISH, 7, 40, 448),
            (IPSEC_ENC_CAST128, 6, 40, 128),
            (5, 0, 0, 0),
        ] {
            with(&IPSEC_DEF_ENC, alg, &|| {
                let c = proposed(50);
                assert_eq!(
                    (
                        c.sadb_comb_encrypt,
                        c.sadb_comb_encrypt_minbits,
                        c.sadb_comb_encrypt_maxbits
                    ),
                    (encrypt, min, max)
                );
                assert_eq!(proposed(51).sadb_comb_encrypt, 0);
            });
        }
        for (alg, auth, bits) in [
            (IPSEC_AUTH_HMAC_SHA1, 3, 160),
            (IPSEC_AUTH_HMAC_RIPEMD160, 8, 160),
            (IPSEC_AUTH_MD5, 2, 128),
            (IPSEC_AUTH_SHA2_256, 5, 256),
            (IPSEC_AUTH_SHA2_384, 6, 384),
            (IPSEC_AUTH_SHA2_512, 7, 512),
            (6, 0, 0),
        ] {
            with(&IPSEC_DEF_AUTH, alg, &|| {
                for sproto in [50, 51, 108, 4] {
                    let c = proposed(sproto);
                    assert_eq!(
                        (
                            c.sadb_comb_auth,
                            c.sadb_comb_auth_minbits,
                            c.sadb_comb_auth_maxbits
                        ),
                        (auth, bits, bits)
                    );
                }
            });
        }
        with(&IPSEC_DEF_COMP, 1, &|| {
            assert_eq!(proposed(108).sadb_comb_encrypt, 0);
        });
        with(&IPSEC_REQUIRE_PFS, 0, &|| {
            assert_eq!(proposed(50).sadb_comb_flags, 0);
        });
        // Each bound in its field.
        let bounds = [
            &IPSEC_SOFT_ALLOCATIONS,
            &IPSEC_EXP_ALLOCATIONS,
            &IPSEC_SOFT_BYTES,
            &IPSEC_EXP_BYTES,
            &IPSEC_SOFT_TIMEOUT,
            &IPSEC_EXP_TIMEOUT,
            &IPSEC_SOFT_FIRST_USE,
            &IPSEC_EXP_FIRST_USE,
        ];
        let read = || {
            let c = proposed(50);
            [
                u64::from(c.sadb_comb_soft_allocations),
                u64::from(c.sadb_comb_hard_allocations),
                c.sadb_comb_soft_bytes,
                c.sadb_comb_hard_bytes,
                c.sadb_comb_soft_addtime,
                c.sadb_comb_hard_addtime,
                c.sadb_comb_soft_usetime,
                c.sadb_comb_hard_usetime,
            ]
        };
        let boots = read();
        assert_eq!(boots, [0, 0, 0, 0, 80_000, 86_400, 3600, 7200]);
        for (i, v) in bounds.into_iter().enumerate() {
            with(v, 1234, &|| {
                let mut want = boots;
                want[i] = 1234;
                assert_eq!(read(), want);
            });
        }
        p.done();
    }

    /// `SADB_FLUSH` of every type takes the policies too, those of its routing domain, static
    /// ones among them; of one type, no policy.
    #[test]
    fn a_flush_of_every_type_takes_the_policies() {
        let p = Proc::new();
        let flush = |satype: u8| p.msg(SADB_FLUSH, satype);
        let fill = || {
            for ask in [Ask::v4(OUT, 16), Ask::v4(IN, 24), Ask::v6(OUT, 6)] {
                p.echoed(ask.add(&p));
                p.echoed(rdomain(ask.add(&p), 1, 0));
            }
            p.echoed(Ask::v4(OUT, 24).with(STATIC).add(&p));
            drop(put_sa(0, ESP, 0x1000, B));
            drop(put_sa(0, TCP, 0x1001, B));
        };
        fill();
        p.echoed(flush(ESP));
        assert_eq!((policies(0).len(), spis(0)), (4, vec![0x1001]));
        p.echoed(flush(0));
        assert_eq!((policies(0).len(), spis(0)), (0, vec![]));
        assert_eq!(policies(1).len(), 3);
        // Nothing to flush is no error.
        p.echoed(flush(0));
        // The domain is the socket's.
        let far = p.f.open(1);
        let m = flush(0).build();
        assert_eq!(send(p.f.p, &far, &m, 0), Ok(m.len()));
        assert_eq!(drain(&p.f, &far), vec![m]);
        assert!(policies(1).is_empty());
        let Proc { f, so } = p;
        f.done(vec![so, far]);
    }

    /// `sysctl(2)` below `net.key`, by a process that gives `room` bytes at [`UDUMP`], or none:
    /// the answer, and `*oldlenp` after it.
    fn sysctl(name: &[i32], room: Option<usize>) -> (Result<(), Errno>, usize) {
        let mut len = room.unwrap_or(77);
        let mut req = SysctlReq {
            oldp: room.map_or(0, |_| UDUMP),
            oldlenp: &mut len,
            newp: 0,
            newlen: 0,
        };
        let r = pfkeyv2_sysctl::<G>(name, &mut req);
        (r, len)
    }

    const SADB: i32 = 1;
    const SPD: i32 = 2;

    #[test]
    fn the_dumps_are_asked_as_the_c_does() {
        let p = Proc::new();
        drop(put_sa(0, ESP, 0x1000, B));
        drop(put_sa(0, TCP, 0x1001, B));
        drop(put_sa(1, TCP, 0x1002, B));
        // A new value is refused before anything is looked at.
        let mut len = 5;
        let mut req = SysctlReq {
            oldp: 0,
            oldlenp: &mut len,
            newp: UDUMP,
            newlen: 4,
        };
        assert_eq!(pfkeyv2_sysctl::<G>(&[], &mut req), Err(Errno::EPERM));
        assert_eq!(len, 5);
        for (name, e) in [
            (&[][..], Errno::EINVAL),
            (&[0], Errno::EINVAL),
            (&[3], Errno::EINVAL),
            (&[3, 0, 0], Errno::EINVAL),
            // There is no routing table 2, whatever is asked of it.
            (&[SADB, 0, 2], Errno::ENOENT),
            (&[SPD, 0, 2], Errno::ENOENT),
            (&[3, 0, 2], Errno::ENOENT),
        ] {
            assert_eq!(sysctl(name, Some(64)), (Err(e), 64), "{name:?}");
            assert_eq!(sysctl(name, None), (Err(e), 77), "{name:?}");
        }

        // The SAs: those of the type, of the domain of the table named or of the caller's.
        let one = sysctl(&[SADB, 2], None).1;
        assert!(one > 16);
        for (name, n) in [
            (&[SADB][..], 2),
            (&[SADB, 0], 2),
            (&[SADB, 2], 1),
            (&[SADB, 9], 0),
            (&[SADB, 0, 0], 2),
            // Table 3 is of domain 1.
            (&[SADB, 0, 3], 1),
            (&[SADB, 2, 3], 0),
            // A name of four parts names no table.
            (&[SADB, 0, 3, 0], 2),
        ] {
            assert_eq!(sysctl(name, None), (Ok(()), n * one), "{name:?}");
            assert_eq!(sysctl(name, Some(4096)), (Ok(()), n * one), "{name:?}");
        }
        let own = p.f.p.process().ps_rtableid.swap(3, Ordering::Relaxed);
        assert_eq!(sysctl(&[SADB], None), (Ok(()), one));
        p.f.p.process().ps_rtableid.store(own, Ordering::Relaxed);
        // What did not fit is not told, and what did is counted.
        assert_eq!(
            sysctl(&[SADB], Some(2 * one - 1)),
            (Err(Errno::ENOMEM), one)
        );
        assert_eq!(sysctl(&[SADB], Some(0)), (Err(Errno::ENOMEM), 0));
        // Their keys are for root alone.
        for room in [None, Some(4096)] {
            let r = as_user(p.f.p, || sysctl(&[SADB], room));
            assert_eq!(r, (Err(Errno::EPERM), room.unwrap_or(77)));
        }
        empty(0);
        empty(1);
        p.done();
    }

    /// The message of `net.key.spd_dump` about the policy that `ask` for `satype` made, the
    /// extensions in the order `pfkeyv2_dump_policy` writes them.
    fn dumped(ask: &Ask, satype: u8, ends: &[Vec<u8>], ids: &[Vec<u8>]) -> Vec<u8> {
        let exts = [
            ends.concat(),
            ext(20, &[&[ask.ftype, ask.dir, 0, 0]]),
            ext(19, &[&[ask.proto, 0, 0, 0]]),
            sa_ext(21, &ask.src),
            sa_ext(17, &ask.mask),
            sa_ext(22, &ask.dst),
            sa_ext(18, &ask.mask),
            ids.concat(),
        ]
        .concat();
        let mut v = header(16, 0, satype, 16 + exts.len(), 0, 0);
        v.extend(exts);
        v
    }

    /// `net.key.spd_dump` of a flow of each kind: the size asked first, then the message.
    #[test]
    fn a_dumped_flow_is_what_was_added() {
        let p = Proc::new();
        assert_eq!(sysctl(&[SPD], None), (Ok(()), 0));
        assert_eq!(sysctl(&[SPD], Some(0)), (Ok(()), 0));
        let check = |m: &[u8]| {
            assert_eq!(sysctl(&[SPD], None), (Ok(()), m.len()));
            assert_eq!(sysctl(&[SPD], Some(m.len())), (Ok(()), m.len()));
            assert_eq!(user_bytes(UDUMP, m.len()).as_deref(), Some(m));
        };
        for ask in [
            Ask::v4(OUT, 16),
            Ask::v4(IN, 24),
            Ask::v6(OUT, 6),
            Ask::v6(IN, 7),
        ] {
            for ftype in 1..=6 {
                let ask = Ask {
                    proto: 17 * (ftype % 2),
                    ..ask.of_type(ftype)
                };
                p.echoed(ask.add(&p));
                check(&dumped(&ask, ESP, &[], &[]));
                p.echoed(ask.del(&p));
            }
        }
        // The SA types that have a protocol, and one that has none but TCP's.
        let ask = Ask::v4(OUT, 16);
        for (asked, told) in [(1, 1), (2, 2), (7, 7), (9, 9), (8, 0)] {
            p.echoed(ask.on(p.msg(SADB_X_ADDFLOW, asked)));
            check(&dumped(&ask, told, &[], &[]));
        }
        for (src, dst) in [(true, true), (true, false), (false, true)] {
            let mut b = p.msg(SADB_X_ADDFLOW, ESP);
            let mut ends = vec![];
            for (t, a, there) in [(5, A, src), (6, B, dst)] {
                if there {
                    b = addr(b, t, a);
                    ends.push(addr_ext(t, a));
                }
            }
            p.echoed(ask.on(b));
            check(&dumped(&ask, ESP, &ends, &[]));
        }
        p.echoed(ask.del(&p));
        p.done();
    }

    /// Anybody may read the flows; the identities are for root, and the others are not told
    /// that there are any (docs/OPENBSD_BUGS.md row 910).
    #[test]
    fn the_identities_of_a_flow_are_root_s() {
        let p = Proc::new();
        let ask = Ask::v4(OUT, 16);
        let (l, r) = (&b"here.org"[..], &b"there.example\0\0\0"[..]);
        let l = &[l, &[0; 8]].concat()[..];
        let b = ids(p.msg(SADB_X_ADDFLOW, ESP), SADB_IDENTTYPE_FQDN, l, r);
        p.echoed(ask.on(b));
        let pair = [ident_ext(10, l), ident_ext(11, r)];
        let whole = dumped(&ask, ESP, &[], &pair);
        let n = whole.len();
        assert_eq!(sysctl(&[SPD], Some(n)), (Ok(()), n));
        assert_eq!(user_bytes(UDUMP, n), Some(whole));

        // The size asked and the message are those of a flow that has none.
        let shown = dumped(&ask, ESP, &[], &[]);
        let m = shown.len();
        assert_eq!(n - m, pair.concat().len());
        let clean = vec![0xaa; n];
        assert_eq!(UserPtr::<u8>::new(UDUMP).copyout_slice(&clean), Ok(()));
        for (room, answer) in [
            (None, (Ok(()), m)),
            (Some(m - 1), (Err(Errno::ENOMEM), 0)),
            (Some(m), (Ok(()), m)),
            (Some(n), (Ok(()), m)),
        ] {
            assert_eq!(as_user(p.f.p, || sysctl(&[SPD], room)), answer);
        }
        assert_eq!(
            user_bytes(UDUMP, n),
            Some([shown, vec![0xaa; n - m]].concat())
        );
        p.echoed(ask.del(&p));
        p.done();
    }

    /// A message goes out whole or not at all: with too little room nothing of it is written,
    /// however little is missing, nor anything of the ones after it (docs/OPENBSD_BUGS.md row
    /// 790: of the last 16 bytes the C does not ask).
    #[test]
    fn a_dump_never_writes_past_its_room() {
        let p = Proc::new();
        let asks = [Ask::v4(OUT, 16), Ask::v4(OUT, 24), Ask::v4(IN, 16)];
        for ask in &asks {
            p.echoed(ask.add(&p));
        }
        let one = dumped(&asks[0], ESP, &[], &[]).len();
        let all = asks.len() * one;
        assert_eq!(sysctl(&[SPD], Some(all)), (Ok(()), all));
        let whole = user_bytes(UDUMP, all).expect("the dump");
        for ask in &asks {
            let m = dumped(ask, ESP, &[], &[]);
            assert!(whole.chunks(one).any(|c| c == m));
        }

        let clean = vec![0xaa; all + 64];
        for fit in 0..asks.len() {
            for short in [1, 8, 15, 16, 17, one - 16, one - 1, one] {
                assert_eq!(UserPtr::<u8>::new(UDUMP).copyout_slice(&clean), Ok(()));
                let room = (fit + 1) * one - short;
                assert_eq!(
                    sysctl(&[SPD], Some(room)),
                    (Err(Errno::ENOMEM), fit * one),
                    "{fit} fit, {short} bytes short"
                );
                let got = user_bytes(UDUMP, all + 64).expect("the room and more");
                assert_eq!(got[..fit * one], whole[..fit * one]);
                assert!(got[fit * one..].iter().all(|b| *b == 0xaa));
            }
        }
        // More room than it takes is no trouble.
        assert_eq!(sysctl(&[SPD], Some(all + 5)), (Ok(()), all));
        // Without memory for the messages the dump says so: it never looks complete.
        fail_pages(0, 1);
        let r = sysctl(&[SPD], Some(all));
        fail_pages(0, 0);
        assert_eq!(r, (Err(Errno::ENOMEM), 0));

        // Of another domain, by its table.
        assert_eq!(sysctl(&[SPD, 0, 3], None), (Ok(()), 0));
        p.echoed(rdomain(asks[0].add(&p), 1, 0));
        assert_eq!(sysctl(&[SPD, 0, 3], None), (Ok(()), one));
        p.echoed(rdomain(asks[0].del(&p), 1, 0));
        p.echoed(p.msg(SADB_FLUSH, 0));
        p.done();
    }

    /// Of two flows of one address and two masks each is found by its own, whichever came first
    /// (docs/OPENBSD_BUGS.md row 791).
    #[test]
    fn two_flows_of_one_address_are_two() {
        const DENY: u8 = 5;
        let p = Proc::new();
        for [wide, narrow] in [
            [(Ask::v4(OUT, 16), 16), (Ask::v4(OUT, 24), 24)],
            [(Ask::v6(IN, 6), 48), (Ask::v6(IN, 7), 56)],
        ] {
            let there = |wide_type: u8, narrow_type: u8| {
                [(&wide, wide_type), (&narrow, narrow_type)]
                    .map(|((ask, len), ftype)| Policy::of(&ask.of_type(ftype), *len))
            };
            for order in [[&wide, &narrow], [&narrow, &wide]] {
                for wide_first in [true, false] {
                    for (ask, _) in order {
                        p.echoed(ask.add(&p));
                    }
                    assert_eq!(policies(0), there(USE, USE));
                    // Asked again, each changes alone.
                    p.echoed(wide.0.of_type(REQUIRE).add(&p));
                    assert_eq!(policies(0), there(REQUIRE, USE));
                    p.echoed(narrow.0.of_type(DENY).add(&p));
                    assert_eq!(policies(0), there(REQUIRE, DENY));
                    // Each goes alone.
                    let (gone, left) = if wide_first {
                        (&wide.0, &narrow.0)
                    } else {
                        (&narrow.0, &wide.0)
                    };
                    p.echoed(gone.del(&p));
                    let [w, n] = there(REQUIRE, DENY);
                    assert_eq!(policies(0), [if wide_first { n } else { w }]);
                    p.answered(gone.del(&p), p.answer(SADB_X_DELFLOW, E_SRCH, ESP, &[]));
                    p.echoed(left.del(&p));
                    assert!(policies(0).is_empty());
                }
            }
        }
        p.done();
    }

    /// Without memory nothing is done, or all of it is and the answer is missing.
    #[test]
    fn a_want_of_memory_leaves_a_flow_or_none() {
        let p = Proc::new();
        let ask = Ask::v4(OUT, 16);
        // The policies' pool has none to give, though the request is right.
        fail_pool("ipsec policy", 1);
        p.refused(ask.add(&p), Errno::ENOMEM);
        fail_pool("ipsec policy", 0);
        assert!(policies(0).is_empty());

        let m = ask.add(&p).build();
        let (mut refused, mut unanswered, mut done) = (0, 0, 0);
        for skip in 0..12 {
            fail_pages(skip, 1);
            let r = send(p.f.p, &p.so, &m, 0);
            fail_pages(0, 0);
            let answer = drain(&p.f, &p.so);
            p.f.no_buffers();
            let there = !policies(0).is_empty();
            match r {
                // A pool may do without the page it asked for.
                Ok(_) => {
                    assert!(there, "{skip}");
                    assert_eq!(answer, [m.clone()], "{skip}");
                    done += 1;
                }
                Err(e) => {
                    assert_eq!((e, answer), (Errno::ENOMEM, vec![]), "{skip}");
                    if there {
                        unanswered += 1;
                    } else {
                        refused += 1;
                    }
                }
            }
            if there {
                p.echoed(ask.del(&p));
            }
        }
        assert!(refused >= 2, "the message's buffer and the flow's");
        assert!(unanswered >= 1, "the answer's");
        assert!(done >= 1, "all of them");
        p.done();
    }

    /// The IP header of an empty UDP datagram from `src` to `dst`, and the datagram.
    fn udp(src: &str, dst: &str) -> Vec<u8> {
        let udp = [0, 9, 0, 9, 0, 8, 0, 0];
        match (src.parse(), dst.parse()) {
            (Ok(IpAddr::V4(s)), Ok(IpAddr::V4(d))) => {
                let h = [0x45, 0, 0, 28, 0, 0, 0, 0, 64, 17, 0, 0];
                [&h[..], &s.octets(), &d.octets(), &udp].concat()
            }
            (Ok(IpAddr::V6(s)), Ok(IpAddr::V6(d))) => {
                let h = [0x60, 0, 0, 0, 0, 8, 17, 64];
                [&h[..], &s.octets(), &d.octets(), &udp].concat()
            }
            _ => std::panic!("{src} to {dst}"),
        }
    }

    /// The SPI of the SA that the policies have the packet `b` take in direction `dir`.
    fn taken(dir: u8, b: &[u8]) -> Result<Option<u32>, SpdError> {
        let (af, hlen) = match b[0] >> 4 {
            4 => (AF_INET, 20),
            _ => (AF_INET6, 40),
        };
        let m = m_devget(b, 0).expect("a packet");
        shared(|net| {
            let tdb = ipsp_spd_lookup(net, &m, af.into(), hlen, dir, None, None, true, None)?;
            Ok(tdb.map(|t| u32::from_be(t.n.get(net).tdb_spi)))
        })
    }

    /// What ipsecctl(8) loads for a rule, with one SA: an `SADB_ADD` of an ESP SA between
    /// `ends`, and an `SADB_X_ADDFLOW` of `ask` through the second. The first of `packets` is
    /// one of the flow's; the others are not.
    fn an_sa_and_its_flow(ends: [Vec<u8>; 2], (ask, len): (Ask, u32), packets: [Vec<u8>; 3]) {
        const SPI: u32 = 0x1000;
        let p = Proc::new();
        let _crypto = software_crypto();
        let ask = ask.of_type(REQUIRE).with(STATIC);
        let far = SadbAddress::default();
        let add = || esp(&p, SPI, [&ends[0], &ends[1]], 64);

        p.stripped(add(), &KEYS);
        let union = |sa: &[u8]| {
            let mut u = SockaddrUnion::new();
            let len = usize::from(sa[0]);
            u.as_bytes_mut()[..len].copy_from_slice(&sa[..len]);
            u
        };
        let (src, dst) = (union(&ends[0]), union(&ends[1]));
        let tdb = net_locked(|net| gettdb(net, 0, SPI.to_be(), &dst, 50)).expect("the SA");
        assert!(tdb.has_flags(TDBF_TUNNELING) && !tdb.has_flags(TDBF_INVALID));
        shared(|net| {
            let n = tdb.n.get(net);
            assert_eq!(n.tdb_xform.map(|x| x.xf_type()), Some(XF_ESP));
            assert_eq!((n.tdb_src, n.tdb_dst, n.tdb_wnd), (src, dst, 64));
            let algs = (n.tdb_encalgxform, n.tdb_authalgxform);
            assert_eq!(
                (algs.0.map(|x| x.type_), algs.1.map(|x| x.type_)),
                (Some(CRYPTO_AES_CBC), Some(CRYPTO_SHA2_256_HMAC))
            );
            assert_eq!(n.tdb_emxkey.as_deref(), Some(&ENCKEY[..]));
            assert_eq!(n.tdb_amxkey.as_deref(), Some(&AUTHKEY[..]));
        });
        drop(tdb);
        p.answered(add(), p.answer(SADB_ADD, E_EXIST, ESP, &[]));

        // Without a policy no packet takes it.
        assert_eq!(taken(OUT, &packets[0]), Ok(None));
        let through = p.msg(SADB_X_ADDFLOW, ESP);
        p.echoed(ask.on(through.ext(SADB_EXT_ADDRESS_DST, &far, &ends[1])));
        let want = Policy {
            flags: IPSP_POLICY_STATIC,
            dst,
            ..Policy::of(&ask, len)
        };
        assert_eq!(policies(0), [want]);
        assert_eq!(IPSEC_IN_USE.load(Ordering::Relaxed), 1);
        assert_eq!(taken(OUT, &packets[0]), Ok(Some(SPI)));
        assert_eq!(taken(IN, &packets[0]), Ok(None));
        for other in &packets[1..] {
            assert_eq!(taken(OUT, other), Ok(None));
        }

        // The SA told back, keys and all, to a socket as in the dump.
        let one =
            |ty: u8| sa(p.msg(ty, ESP), SADB_EXT_SA, SPI).ext(SADB_EXT_ADDRESS_DST, &far, &ends[1]);
        let m = one(SADB_GET).build();
        assert_eq!(send(p.f.p, &p.so, &m, 0), Ok(m.len()));
        let told = drain(&p.f, &p.so).remove(0);
        let got = exts(&told);
        for e in [
            sa_ext(SADB_EXT_ADDRESS_SRC, &ends[0]),
            sa_ext(SADB_EXT_ADDRESS_DST, &ends[1]),
            ext(8, &[&256u16.to_ne_bytes(), &[0; 2], &AUTHKEY]),
            ext(9, &[&128u16.to_ne_bytes(), &[0; 2], &ENCKEY]),
        ] {
            assert!(got.contains(&e), "{e:?} in {got:?}");
        }
        let (r, size) = sysctl(&[SADB], Some(8192));
        assert_eq!((r, size), (Ok(()), told.len()));
        let dump = user_bytes(UDUMP, size).expect("the dump");
        // `sysctl(2)` copies the extensions as they are written, a socket has them by type.
        assert_eq!(by_type(exts(&dump)), exts(&told));

        // The SA deleted, the flow's packets wait for another; the flow goes with everything.
        p.echoed(one(SADB_DELETE));
        assert!(spis(0).is_empty());
        assert_ne!(taken(OUT, &packets[0]), Ok(Some(SPI)));
        assert_eq!(acquired().len(), 1, "key management asked for one");
        p.echoed(p.msg(SADB_FLUSH, 0));
        assert!(policies(0).is_empty());
        assert_eq!(IPSEC_IN_USE.load(Ordering::Relaxed), 0);
        p.done();
    }

    #[test]
    fn an_added_sa_protects_the_packets_of_an_added_flow() {
        an_sa_and_its_flow(
            [sin(A), sin(B)],
            (Ask::v4(OUT, 16), 16),
            [
                udp("10.1.0.5", "10.2.0.9"),
                udp("10.3.0.5", "10.2.0.9"),
                udp("2001:db8:1::5", "2001:db8:2::9"),
            ],
        );
    }

    #[test]
    fn an_added_ipv6_sa_protects_the_packets_of_an_added_flow() {
        let end = |n: u8| {
            let mut a = [0; 16];
            a[..4].copy_from_slice(&[0x20, 1, 0xd, 0xb8]);
            a[15] = n;
            sin6(a)
        };
        an_sa_and_its_flow(
            [end(1), end(2)],
            (Ask::v6(OUT, 6), 48),
            [
                udp("2001:db8:1::5", "2001:db8:2::9"),
                udp("2001:db8:3::5", "2001:db8:2::9"),
                udp("10.1.0.5", "10.2.0.9"),
            ],
        );
    }

    /// The far end of a tunnel: this host, 10.0.2.15 on an Ethernet and 10.77.2.1 on lo0, its
    /// default route through 10.0.2.2, the peer, behind which 10.77.1.0/24 is. The SAs and the
    /// flows are the ones `PF_KEY` messages make.
    mod tunnel {
        use sysdefs::net::if_arp::ARPOP_REQUEST;
        use sysdefs::net::sockio::SIOCAIFADDR;
        use sysdefs::netinet::ip_ipsp::TdbCounters;

        use super::*;
        use crate::net::if_::{if_get, if_put};
        use crate::net::if_ethersubr::ether_input;
        use crate::net::if_loop::LOOP_CLONER;
        use crate::net::if_var::{Cloner, Ifnet};
        use crate::net::ifq::ifiq_test_take;
        use crate::net::mbuf::{MbufBox, ml_dequeue};
        use crate::net::rtable::rtable_loindex;
        use crate::netinet::if_ether::arpinit;
        use crate::netinet::if_ether::tests::{
            ADDR, GATEWAY, OURS, PEER, arp_bytes, ether, receive, sent,
        };
        use crate::netinet::ip_input::tests::{bytes, cksum, ips};
        use crate::netinet::ip_input::{ip_forwarding, ip_send_test_run_held, ipintr};
        use crate::netinet::ip_var::IpstatCounters;
        use crate::netinet::ipsec_input::esp46_input;
        use crate::netinet::ipsec_output::{ipsp_process_packet, testout};

        const HERE: [u8; 4] = [10, 77, 2, 1];
        const THERE: [u8; 4] = [10, 77, 1, 1];

        struct Host {
            eth: &'static Ifnet,
            lo: &'static Ifnet,
            enc: &'static Ifnet,
        }

        /// `f` with the net lock shared, as a softnet has it.
        fn softnet<R>(f: impl FnOnce(&NetHeld<'_>) -> R) -> R {
            let w = NETLOCK.read();
            f(&NetHeld::of(&w).expect("the net lock"))
        }

        /// `net.inet.ip.forwarding` 1 while it lives.
        struct Gateway(());

        impl Gateway {
            fn on() -> Gateway {
                ip_forwarding.store(1, Ordering::Relaxed);
                Gateway(())
            }
        }

        impl Drop for Gateway {
            fn drop(&mut self) {
                ip_forwarding.store(0, Ordering::Relaxed);
            }
        }

        /// The interfaces, their addresses and the default route, in the memory of a [`Proc`].
        fn host() -> Host {
            crate::net::if_::tests::fresh();
            crate::net::route::tests::fresh();
            crate::netinet::ip_input::tests::fresh();
            crate::netinet::if_ether::arp_test_reset();
            arpinit::<G>();
            let (eth, _) = ether(b"vio0");
            kernel_lock();
            assert_eq!(LOOP_CLONER.create(0), Ok(()));
            kernel_unlock();
            let lo = if_get(rtable_loindex(0)).expect("lo0");
            if_put(Some(lo));
            // ifconfig lo0 inet alias 10.77.2.1/32
            let mut req = [0; 64];
            req[16..18].copy_from_slice(&[16, AF_INET]);
            req[20..24].copy_from_slice(&HERE);
            req[48..50].copy_from_slice(&[16, AF_INET]);
            req[52..56].copy_from_slice(&[255; 4]);
            crate::netinet::in_::in_ioctl(SIOCAIFADDR, &mut req, Some(lo), true)
                .expect("the address");
            let enc = testout::enc(0);
            let gw = su(u32::from_be_bytes(GATEWAY));
            testout::route_add(&su(0), 0, &gw);
            // The peer asks who we are, so that we know who it is.
            receive(eth, &arp_bytes(ARPOP_REQUEST, PEER, GATEWAY, [0; 6], ADDR));
            assert_eq!(sent(eth).len(), 1, "our answer");
            Host { eth, lo, enc }
        }

        /// An echo request from behind the peer to lo0's address.
        fn echo(seq: u8) -> Vec<u8> {
            let mut p = vec![0; 44];
            p[0] = 0x45;
            p[3] = 44;
            p[8..10].copy_from_slice(&[64, 1]);
            p[12..16].copy_from_slice(&THERE);
            p[16..20].copy_from_slice(&HERE);
            let sum = cksum(&p[..20]);
            p[10..12].copy_from_slice(&sum.to_be_bytes());
            p[20] = 8;
            p[24..28].copy_from_slice(&[0x12, 0x34, 0, seq]);
            p[28..].copy_from_slice(b"through the tun!");
            let sum = cksum(&p[20..]);
            p[22..24].copy_from_slice(&sum.to_be_bytes());
            p
        }

        /// Checks that the packet `p` is the answer to [`echo`]`(seq)`.
        #[track_caller]
        fn answers(p: &[u8], seq: u8) {
            let ask = echo(seq);
            assert_eq!((p.len(), p[9], p[20]), (44, 1, 0), "an echo reply");
            assert_eq!((&p[12..16], &p[16..20]), (&HERE[..], &THERE[..]));
            assert_eq!(p[24..], ask[24..]);
            assert_eq!((cksum(&p[..20]), cksum(&p[20..])), (0, 0));
        }

        impl Host {
            /// The packet `ip` received from the peer over the Ethernet, as `if_input_process`
            /// and `if_netisr` have it done, and what ICMP then has to send sent.
            fn wire(&self, ip: &[u8]) {
                let frame = [&OURS[..], &PEER, &[8, 0], ip].concat();
                let m = m_devget(&frame, 0).expect("a frame");
                m.m_pkthdr().ph_ifidx.set(self.eth.if_index.get());
                softnet(|net| {
                    ether_input(self.eth, m, None, Some(net));
                    ipintr::<G>(net);
                });
                softnet(ip_send_test_run_held);
            }

            /// The IP packet of the one frame sent to the peer.
            #[track_caller]
            fn out(&self) -> Vec<u8> {
                let v = sent(self.eth);
                assert_eq!(v.len(), 1, "one frame sent");
                assert_eq!(v[0][..14], [&PEER[..], &OURS, &[8, 0]].concat());
                v[0][14..].to_vec()
            }

            /// [`echo`]`(seq)` as the peer sends it through the SA `tdb`: applied here, where
            /// it is looped to lo0 (its destination is ours).
            fn protected(&self, tdb: &Tdb, seq: u8) -> Vec<u8> {
                let m = m_devget(&echo(seq), 0).expect("a packet");
                softnet(|net| {
                    kernel_lock();
                    let r = ipsp_process_packet(m, tdb, AF_INET.into(), false, 1, net);
                    kernel_unlock();
                    assert_eq!(r, Ok(()));
                });
                let mut queued = ifiq_test_take(self.lo.ifiq(0));
                let m: MbufBox = ml_dequeue(&mut queued).expect("the ESP packet");
                assert!(ml_dequeue(&mut queued).is_none());
                let mut b = bytes(&m);
                assert_eq!(b[9], 50);
                // Its header's checksum was left to the interface.
                b[10..12].fill(0);
                let sum = cksum(&b[..20]);
                b[10..12].copy_from_slice(&sum.to_be_bytes());
                b
            }
        }

        /// The ESP packet `b` opened by its SA, the tunnel's header left out.
        fn opened(h: &Host, b: &[u8]) -> Vec<u8> {
            assert_eq!(
                (b[9], &b[12..16], &b[16..20]),
                (50, &ADDR[..], &GATEWAY[..])
            );
            let m = m_devget(b, 0).expect("a packet");
            m.m_pkthdr().ph_ifidx.set(h.eth.if_index.get());
            let (mut mp, mut off) = (Some(m), 20);
            let nxt =
                softnet(|net| esp46_input::<G>(&mut mp, &mut off, 50, AF_INET.into(), None, net));
            assert_eq!((nxt, off), (4, 20));
            bytes(&mp.expect("the packet"))[20..].to_vec()
        }

        /// An echo request comes in through ESP, is decapsulated, moves to enc0, passes the
        /// inbound policy and is answered through the reverse SA, on a host as on a gateway;
        /// in the clear it is refused as long as the policy wants ESP.
        #[test]
        fn an_echo_request_is_answered_through_the_reverse_sa() {
            let p = Proc::new();
            let _crypto = software_crypto();
            let h = host();
            let [us, gw] = [ADDR, GATEWAY].map(|a| sin(u32::from_be_bytes(a)));
            p.stripped(esp(&p, 0x1001, [&gw, &us], 0), &KEYS);
            p.stripped(esp(&p, 0x1002, [&us, &gw], 0), &KEYS);
            let [here, there] = [0x0a4d_0200, 0x0a4d_0100].map(sin);
            for (dir, src, dst) in [(OUT, &here, &there), (IN, &there, &here)] {
                let ask = Ask {
                    src: src.clone(),
                    dst: dst.clone(),
                    mask: sin(0xffff_ff00),
                    ..Ask::v4(dir, 24).of_type(REQUIRE)
                };
                let b = p.msg(SADB_X_ADDFLOW, ESP);
                p.echoed(ask.on(b.ext(SADB_EXT_ADDRESS_DST, &SadbAddress::default(), &gw)));
            }
            let sa = |spi: u32, dst: [u8; 4]| {
                let dst = su(u32::from_be_bytes(dst));
                net_locked(|net| gettdb(net, 0, spi.to_be(), &dst, 50)).expect("the SA")
            };
            let (to_us, to_gw) = (sa(0x1001, ADDR), sa(0x1002, GATEWAY));
            let packets = || {
                (
                    to_us.counter(TdbCounters::TdbIpackets),
                    to_gw.counter(TdbCounters::TdbOpackets),
                )
            };
            let on_enc = || (h.enc.if_ipackets().get(), h.enc.if_opackets().get());
            let wrongif = ips(IpstatCounters::IpsWrongif);

            // A host: what comes out of the tunnel is enc0's, which is not vio0's, so lo0's
            // address is not "the wrong interface". enc0 counts the request made here too.
            h.wire(&h.protected(&to_us, 1));
            assert_eq!((packets(), on_enc()), ((1, 1), (1, 2)));
            assert_eq!(ips(IpstatCounters::IpsWrongif), wrongif);
            answers(&opened(&h, &h.out()), 1);

            let gateway = Gateway::on();
            h.wire(&h.protected(&to_us, 2));
            assert_eq!(packets(), (2, 2));
            answers(&opened(&h, &h.out()), 2);

            // The same request in the clear: a packet of the inbound flow that no SA brought.
            let refused = ips(IpstatCounters::IpsCantforward);
            h.wire(&echo(3));
            assert!(sent(h.eth).is_empty());
            assert_eq!(ips(IpstatCounters::IpsCantforward), refused + 1);
            assert_eq!(packets(), (2, 2));

            // Without the flows and the SAs it is any request, answered as it came.
            drop((to_us, to_gw));
            p.echoed(p.msg(SADB_FLUSH, 0));
            h.wire(&echo(4));
            answers(&h.out(), 4);
            drop(gateway);
            p.done();
        }
    }
}
/* </TESTS> */
