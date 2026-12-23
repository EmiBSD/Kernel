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
//! (`ip_spd.rs`). [`pfkeyv2_dosend`](super::pfkeyv2) hands each its parsed message and sends
//! what it leaves in the [`Reply`].
//!
//! Upstream: sys/net/pfkeyv2.h @ 3ce1f3f79392
//! Upstream: sys/net/pfkeyv2.c @ 3ce1f3f79392
//! LZ: sys/net/pfkeyv2.rs@e8249449d905
//!
//! Every function here that changes the policies has the exclusive net lock, as the C's
//! `NET_LOCK()` around each. What a handler takes for granted is what the parser checked; an
//! extension that is missing all the same is `EINVAL`, as in `pfkeyv2_sa.rs`.
//!
//! Status: unwired until N8.7 (decision 59): `bsd`'s copy runs the image.
//!
//! ## Deviations
//! - An existing flow is looked up by its addresses and its masks. The C looks for the longest
//!   match and compares it, so of two flows of one address it finds only the one with the
//!   longer mask; and a policy that could not be inserted is told, `ENOMEM`, where the C answers
//!   that all went well (docs/OPENBSD_BUGS.md row 791, decision 65).
//! - A request about a flow is refused with `ENOMEM`, nothing done, when there is no memory for
//!   the flow's masked addresses, which go back in the answer: the C masks them where they lie,
//!   in the message it read, which is only lent here (as `pfkeyv2_sa.rs`'s new SAs).
//!
//! A flow that is there loses its mark of a static rule when it is changed, by a request that
//! has the mark too (docs/OPENBSD_BUGS.md row 911), and it is deleted when the request that
//! changes it is refused for its type of flow or its identities (row 912), as in the C.
//!
//! ## Redesign
//! - The arm that `SADB_X_ADDFLOW` and `SADB_X_DELFLOW` share in `pfkeyv2_dosend`'s `switch` is
//!   [`pfkeyv2_flow`]. What a request says of its policy is one value, [`IpoN`], made whole by
//!   [`requested_policy`] before a new policy is allocated or an existing one written, where
//!   the C writes field by field into the policy that packets will read. So a request that is
//!   wrong while no memory is left for a policy says what is wrong with it, not `ENOMEM`.
//! - The policy that could not go into the database frees itself, its identities with it.

use hal::mem::malloc::M_NOWAIT;
use hal::mem::pool::PR_NOWAIT;
use sysdefs::base::errno::Errno;
use sysdefs::net::pfkeyv2::{
    SADB_EXT_IDENTITY_DST, SADB_EXT_IDENTITY_SRC, SADB_SATYPE_ESP, SADB_SATYPE_UNSPEC,
    SADB_X_FLOW_TYPE_ACQUIRE, SADB_X_FLOW_TYPE_BYPASS, SADB_X_FLOW_TYPE_DENY,
    SADB_X_FLOW_TYPE_DONTACQ, SADB_X_FLOW_TYPE_REQUIRE, SADB_X_FLOW_TYPE_USE,
    SADB_X_POLICYFLAGS_POLICY, SadbMsg,
};
use sysdefs::netinet::ip_ipsp::{
    IPSP_DENY, IPSP_DIRECTION_IN, IPSP_DIRECTION_OUT, IPSP_IPSEC_ACQUIRE, IPSP_IPSEC_DONTACQ,
    IPSP_IPSEC_REQUIRE, IPSP_IPSEC_USE, IPSP_PERMIT, IPSP_POLICY_STATIC, SockaddrUnion,
};

use super::pfkeyv2::Reply;
use super::pfkeyv2_convert::{
    ExtSizer, ExtWriter, Flow, PfkeyBuf, import_flow, import_identities, sunion_of,
};
use super::pfkeyv2_parsemessage::{AddrSlot, Headers, ProtocolSlot};
use super::pfkeyv2_sa::{export_masked_flow, net_locked, sadb_x_getsproto};
use crate::netinet::ip_ipsp::{IpoN, IpsecPolicy};
use crate::netinet::ip_spd::{
    IPSEC_POLICY_POOL, ipsec_delete_policy, ipsec_policy_changed, ipsec_policy_insert,
    spd_table_add,
};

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
/// flow to delete, `EINVAL` for a direction or a type of flow there is none of, `ENOBUFS` for
/// identities that cannot be had, `ENOMEM` without memory for a new policy.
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

        let Some(ipo) = ipo else {
            let n = requested_policy(request, satype)?;
            let ipo = IPSEC_POLICY_POOL
                .get_homed(PR_NOWAIT, || {
                    IpsecPolicy::new(flow.flow, flow.flowmask, rdomain, n)
                })
                .ok_or(Errno::ENOMEM)?;
            return ipsec_policy_insert(net, ipo);
        };
        match requested_policy(request, satype) {
            Ok(n) => {
                // The flags too are what a new search starts from (row 911).
                *ipo.n.get_mut(net) = IpoN { ipo_flags: 0, ..n };
                ipsec_policy_changed(net, &ipo);
                Ok(())
            }
            Err(e) => {
                ipsec_delete_policy(net, &ipo)?;
                Err(e)
            }
        }
    })
}
/* </CODE> */

/* <TESTS> */
#[cfg(test)]
mod tests {
    //! The messages as a process writes them to a `PF_KEY` socket, over the fixture of the
    //! ones about SAs ([`Proc`]) and an empty policy database: what each answers, byte by byte
    //! from the C's structures, and the policies it leaves. Every test gives back the policies,
    //! the mbufs and the message buffers it took.

    use std::vec::Vec;
    use std::{assert, assert_eq, vec};

    use sysdefs::net::pfkeyv2::{
        SADB_IDENTTYPE_FQDN, SADB_X_ADDFLOW, SADB_X_DELFLOW, SADB_X_EXT_PROTOCOL, SadbAddress,
        SadbIdent,
    };

    use super::super::pfkeyv2::tests::drain;
    use super::super::pfkeyv2_parsemessage::testmsg::Builder;
    use super::super::pfkeyv2_sa::tests::{A, B, E_SRCH, ESP, Proc, addr, rdomain, sin};
    use super::*;
    use crate::net::unix::tests::send;
    use crate::netinet::ip_ipsp::testipsec::su;
    use crate::netinet::ip_spd::spd_table_walk;
    use crate::testutil::{fail_pages, fail_pool};
    use sysdefs::net::pfkeyv2::{
        SADB_EXT_ADDRESS_DST, SADB_EXT_ADDRESS_SRC, SADB_X_EXT_DST_FLOW, SADB_X_EXT_DST_MASK,
        SADB_X_EXT_FLOW_TYPE, SADB_X_EXT_SRC_FLOW, SADB_X_EXT_SRC_MASK, SadbProtocol,
    };
    use sysdefs::netinet::ip_ipsp::{SENT_IP4, SENT_IP6};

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
    fn a_wrong_request_leaves_no_policy() {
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

        // The same requests about a flow there is take it away (docs/OPENBSD_BUGS.md row 912).
        p.echoed(ask.add(&p));
        p.refused(ask.of_type(7).add(&p), Errno::EINVAL);
        assert!(policies(0).is_empty());
        p.echoed(ask.add(&p));
        p.refused(nobody(&p), Errno::ENOBUFS);
        assert!(policies(0).is_empty());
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

        // Changed by a static one, it is static no more (docs/OPENBSD_BUGS.md row 911).
        p.echoed(ask.of_type(REQUIRE).with(STATIC).add(&p));
        assert_eq!(policies(0), [policy(REQUIRE, 0)]);
        p.echoed(ask.del(&p));
        assert!(policies(0).is_empty());

        p.echoed(ask.with(STATIC).add(&p));
        p.echoed(ask.with(STATIC).del(&p));
        assert!(policies(0).is_empty());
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
}
/* </TESTS> */
