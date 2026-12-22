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
 * Copyright (c) 2001 Daniel Hartmeier
 * Copyright (c) 2002 - 2013 Henning Brauer <henning@openbsd.org>
 * All rights reserved.
 *
 * Redistribution and use in source and binary forms, with or without
 * modification, are permitted provided that the following conditions
 * are met:
 *
 *    - Redistributions of source code must retain the above copyright
 *      notice, this list of conditions and the following disclaimer.
 *    - Redistributions in binary form must reproduce the above
 *      copyright notice, this list of conditions and the following
 *      disclaimer in the documentation and/or other materials provided
 *      with the distribution.
 *
 * THIS SOFTWARE IS PROVIDED BY THE COPYRIGHT HOLDERS AND CONTRIBUTORS
 * "AS IS" AND ANY EXPRESS OR IMPLIED WARRANTIES, INCLUDING, BUT NOT
 * LIMITED TO, THE IMPLIED WARRANTIES OF MERCHANTABILITY AND FITNESS
 * FOR A PARTICULAR PURPOSE ARE DISCLAIMED. IN NO EVENT SHALL THE
 * COPYRIGHT HOLDERS OR CONTRIBUTORS BE LIABLE FOR ANY DIRECT, INDIRECT,
 * INCIDENTAL, SPECIAL, EXEMPLARY, OR CONSEQUENTIAL DAMAGES (INCLUDING,
 * BUT NOT LIMITED TO, PROCUREMENT OF SUBSTITUTE GOODS OR SERVICES;
 * LOSS OF USE, DATA, OR PROFITS; OR BUSINESS INTERRUPTION) HOWEVER
 * CAUSED AND ON ANY THEORY OF LIABILITY, WHETHER IN CONTRACT, STRICT
 * LIABILITY, OR TORT (INCLUDING NEGLIGENCE OR OTHERWISE) ARISING IN
 * ANY WAY OUT OF THE USE OF THIS SOFTWARE, EVEN IF ADVISED OF THE
 * POSSIBILITY OF SUCH DAMAGE.
 *
 * Effort sponsored in part by the Defense Advanced Research Projects
 * Agency (DARPA) and Air Force Research Laboratory, Air Force
 * Materiel Command, USAF, under agreement number F30602-01-2-0537.
 *
 */
/* </LICENSES> */

/* <CODE> */
//! A state as pfsync(4), pflow(4) and pfctl(8) see it (`pf.c`, N8.5e): the wire image of a
//! state and of its peers, both ways, and the time a state has left. A state made from its
//! image (`pf_state_import`) comes with the state's removal.
//!
//! Upstream: sys/net/pf.c @ 3ce1f3f79392
//! LZ: sys/net/pf.rs@e8249449d905
//!
//! ## Deviations
//! - Behind the kernel's `pflog` feature (off until N8.5i turns it on; the flip of N8.7 needs
//!   it), as the C's `#if NPFLOG > 0`: `pf_state_export`'s copy of the state's `log`.
//! - A state with no key on a side is a `panic(9)` that says so; the C reads through NULL.
//!
//! ## Redesign
//! - `pf_state_alloc_scrub_memory` gives the peer its record itself: `pf_normalize_tcp_alloc`
//!   is one pool item (`pf_norm.c:1118`, N8.5f's).
//! - The state is read with no lock, relaxed words, as the C reads it; what does not change
//!   once it is shared is plain.

use hal::mem::pool::PR_NOWAIT;
use sysdefs::base::endian::{htonl, htons, ntohl, ntohs};
use sysdefs::base::errno::Errno;
use sysdefs::net::pfvar::{
    PF_SK_STACK, PF_SK_WIRE, PFSS_TIMESTAMP, PFSTATE_ACK, PFSYNC_FLAG_SRCNODE,
    PFSYNC_SCRUB_FLAG_VALID, PFTM_ADAPTIVE_END, PFTM_ADAPTIVE_START, PFTM_MAX, PfsyncState,
    PfsyncStateKey, PfsyncStatePeer, PfsyncStateScrub,
};

use core::sync::atomic::Ordering;

use crate::assert::kpanic;
use crate::net::pf::pfvar::{
    PF_STATE_SCRUB_PL, PF_STATUS, PfRuleRef, PfStatePeer, PfStateScrub, cstr,
};
use crate::net::pf::pfvar_priv::PfState;
use crate::net::pf::rule::{PF_DEFAULT_TIMEOUT, pf_rule_timeout};
use crate::time::tc::getuptime;

/// `pf_state_peer_hton`: a state's peer into its wire image.
pub fn pf_state_peer_hton(s: &PfStatePeer, d: &mut PfsyncStatePeer) {
    d.seqlo = htonl(s.seqlo.get());
    d.seqhi = htonl(s.seqhi.get());
    d.seqdiff = htonl(s.seqdiff.get());
    d.max_win = htons(s.max_win.get());
    d.mss = htons(s.mss.get());
    d.state = s.state.get();
    d.wscale = s.wscale.get();
    if let Some(scrub) = s.scrub.get() {
        d.scrub = PfsyncStateScrub {
            pfss_flags: htons(scrub.pfss_flags.get() & PFSS_TIMESTAMP),
            pfss_ttl: scrub.pfss_ttl.get(),
            scrub_flag: PFSYNC_SCRUB_FLAG_VALID,
            pfss_ts_mod: htonl(scrub.pfss_ts_mod.get()),
        };
    }
}

/// `pf_state_peer_ntoh`: a peer's wire image into a state's peer; its scrub part only when
/// the peer has a record for it ([`pf_state_alloc_scrub_memory`]).
pub fn pf_state_peer_ntoh(s: &PfsyncStatePeer, d: &PfStatePeer) {
    d.seqlo.set(ntohl(s.seqlo));
    d.seqhi.set(ntohl(s.seqhi));
    d.seqdiff.set(ntohl(s.seqdiff));
    d.max_win.set(ntohs(s.max_win));
    d.mss.set(ntohs(s.mss));
    d.state.set(s.state);
    d.wscale.set(s.wscale);
    let w = s.scrub;
    if w.scrub_flag == PFSYNC_SCRUB_FLAG_VALID
        && let Some(scrub) = d.scrub.get()
    {
        scrub.pfss_flags.set(ntohs(w.pfss_flags) & PFSS_TIMESTAMP);
        scrub.pfss_ttl.set(w.pfss_ttl);
        scrub.pfss_ts_mod.set(ntohl(w.pfss_ts_mod));
    }
}

/// `pf_state_counter_hton`: a 64-bit count as its high and low words.
fn counter_hton(v: u64) -> [u32; 2] {
    [htonl((v >> 32) as u32), htonl(v as u32)]
}

/// The number of a rule in its ruleset, -1 for none.
fn rule_nr(r: Option<&PfRuleRef>) -> u32 {
    htonl(r.map_or(u32::MAX, |r| r.nr.get()))
}

/// `pf_state_export`: the wire image of `st` in `sp`, every byte of it.
pub fn pf_state_export(sp: &mut PfsyncState, st: &PfState) {
    *sp = PfsyncState::default();

    let key = |i: usize| match st.key[i].get() {
        Some(k) => k,
        None => kpanic(format_args!("pf_state_export: a state with no key {i}")),
    };
    let wire = |i: usize| {
        let k = key(i);
        PfsyncStateKey {
            addr: k.addr,
            port: k.port,
            rdomain: htons(k.rdomain),
            af: k.af,
            pad: 0,
        }
    };
    let mut keys = sp.key;
    let mut rtableid = sp.rtableid;
    for i in [PF_SK_WIRE, PF_SK_STACK] {
        keys[i] = wire(i);
        rtableid[i] = st.conf.rtableid[i].to_be();
    }
    sp.key = keys;
    sp.rtableid = rtableid;
    sp.proto = key(PF_SK_WIRE).proto;
    sp.af = key(PF_SK_WIRE).af;

    let conf = &st.conf;
    let name = cstr(&st.kif.pfik_name);
    let n = name.len().min(sp.ifname.len() - 1);
    sp.ifname[..n].copy_from_slice(&name[..n]);
    sp.rt = conf.rt;
    sp.rt_addr = conf.rt_addr;
    let now = getuptime();
    // The C's `int32_t` times: the low word of the difference.
    sp.creation = htonl((now - i64::from(conf.creation)) as u32);
    let timeout = st.timeout();
    let expire = i64::from(pf_state_expires(st, timeout));
    sp.expire = if expire <= now {
        0
    } else {
        htonl((expire - now) as u32)
    };

    sp.direction = conf.direction;
    #[cfg(feature = "pflog")]
    {
        sp.log = conf.log;
    }
    sp.timeout = timeout;
    let mut flags = st.state_flags();
    if st.sync.deferred.load(Ordering::Relaxed) {
        flags |= PFSTATE_ACK;
    }
    sp.state_flags = htons(flags);
    if st.src_nodes().next().is_some() {
        sp.sync_flags |= PFSYNC_FLAG_SRCNODE;
    }

    // In network order already.
    sp.id = st.id.get();
    sp.creatorid = st.creatorid.get();
    let (mut src, mut dst) = (sp.src, sp.dst);
    pf_state_peer_hton(&st.src, &mut src);
    pf_state_peer_hton(&st.dst, &mut dst);
    (sp.src, sp.dst) = (src, dst);

    sp.rule = rule_nr(Some(&st.rule));
    sp.anchor = rule_nr(st.anchor.as_ref());
    // Left for compatibility: there are no nat rules any more.
    sp.nat_rule = rule_nr(None);

    sp.packets = [0, 1].map(|i: usize| counter_hton(st.packets[i].get()));
    sp.bytes = [0, 1].map(|i: usize| counter_hton(st.bytes[i].get()));

    sp.max_mss = htons(conf.max_mss);
    sp.min_ttl = conf.min_ttl;
    sp.set_tos = conf.set_tos;
    sp.set_prio = conf.set_prio;
}

/// `pf_state_alloc_scrub_memory`: a scrub record for the peer `d` when its image `s` has
/// one and `d` none yet.
pub fn pf_state_alloc_scrub_memory(s: &PfsyncStatePeer, d: &PfStatePeer) -> Result<(), Errno> {
    if s.scrub.scrub_flag != 0 && !d.scrub.is_set() {
        let scrub = PF_STATE_SCRUB_PL
            .get(PR_NOWAIT, PfStateScrub::default)
            .ok_or(Errno::ENOMEM)?;
        // The state is not shared yet: nobody set it meanwhile.
        drop(d.scrub.set(scrub));
    }
    Ok(())
}

/// `pf_state_expires`: when `st` expires under the timeout `stimeout` (`PFTM_*`), scaled down
/// when there are many states (`adaptive.start`, `adaptive.end`); 0 for at once.
///
/// The purge reads a state while it changes, so the caller reads the state's timeout once,
/// checks it and passes it here: a stale one only delays the state's removal to the purge's
/// next pass.
pub fn pf_state_expires(st: &PfState, stimeout: u8) -> i32 {
    let i = usize::from(stimeout);
    if i >= PFTM_MAX {
        return 0;
    }
    let r: &PfRuleRef = &st.rule;
    let dflt = |i: usize| PF_DEFAULT_TIMEOUT[i].get();
    let mut timeout = match pf_rule_timeout(r, i) {
        0 => dflt(i),
        t => t,
    };
    let (start, end, states) = match pf_rule_timeout(r, PFTM_ADAPTIVE_START) {
        0 => (
            dflt(PFTM_ADAPTIVE_START),
            dflt(PFTM_ADAPTIVE_END),
            PF_STATUS.states(),
        ),
        start => (start, pf_rule_timeout(r, PFTM_ADAPTIVE_END), r.states_cur()),
    };
    if end != 0 && states > start && start < end {
        if states >= end {
            return 0;
        }
        // Less than `timeout`: it fits.
        timeout = (u64::from(timeout) * u64::from(end - states) / u64::from(end - start)) as u32;
    }
    st.expire.get().wrapping_add(timeout as i32)
}
/* </CODE> */

/* <TESTS> */
#[cfg(test)]
mod tests {
    use hal::ds::owned::OwnedList;
    use hal::user::bytes_of;
    use sysdefs::net::pfvar::{
        PF_OUT, PF_SN_NONE, PFTM_TCP_ESTABLISHED, PFTM_UDP_SINGLE, PFTM_UNLINKED, PfAddr,
        PfRuleWire,
    };
    use sysdefs::net::socket::AF_INET;

    use super::*;
    use crate::net::pf::pfvar::{
        PF_SN_ITEM_PL, PF_SRC_TREE_PL, PfSnHead, PfSnItem, PfSrcNode, PfSrcNodeKey,
    };
    use crate::net::pf::pfvar_priv::{PfStateRef, pf_lock, testpf};
    use crate::net::pf::rule::{PF_DEFAULT_RULE, pf_default_rule_init, pf_default_timeout_set};

    /// A state of the rule `r`, out of `em0`, its members told apart by value.
    fn state(r: &PfRuleRef) -> PfStateRef {
        state_with(r, None, OwnedList::new())
    }

    /// [`state`] in the anchor `anchor` names, with the source nodes `src_nodes`.
    fn state_with(
        r: &PfRuleRef,
        anchor: Option<PfRuleRef>,
        src_nodes: OwnedList<PfSnHead>,
    ) -> PfStateRef {
        use crate::net::pf::pfvar_priv::{PF_STATE_PL, PfStateConf, PfStateHandles};
        let mut rt_addr = sysdefs::net::pfvar::PfAddr::zeroed();
        rt_addr.addr8 = core::array::from_fn(|i| 0xa0 + i as u8);
        let conf = PfStateConf {
            direction: PF_OUT,
            rt_addr,
            creation: getuptime() as i32 - 0x0102,
            rtableid: [3, -1],
            log: 0x44,
            min_ttl: 0x55,
            set_tos: 0x66,
            set_prio: [0x71, 0x72],
            max_mss: 0x1234,
            rt: 0x33,
            ..PfStateConf::default()
        };
        let h = PfStateHandles {
            rule: r.clone(),
            anchor,
            natrule: None,
            kif: testpf::kif("em0"),
            match_rules: OwnedList::new(),
            src_nodes,
        };
        PF_STATE_PL
            .get_homed(PR_NOWAIT, || PfState::new(conf, h, 2, 0x0208))
            .unwrap()
    }

    /// Every byte of the image: the C's `struct pfsync_state`, field by field in network order
    /// (built here by hand from `pf.c:1600-1672`, not by the code under test).
    #[test]
    fn a_state_s_image_is_the_c_s_byte_for_byte() {
        let _t = testpf::setup();
        pf_default_rule_init(&mut pf_lock()).unwrap();
        let mut w = PfRuleWire::zeroed();
        w.nr = 0x0a0b;
        w.timeout[2] = 0x0300;
        let r = testpf::rule_of(w, |_| {});
        let st = state(&r);
        st.id.set(u64::from_ne_bytes([1, 2, 3, 4, 5, 6, 7, 8]));
        st.creatorid
            .set(u32::from_ne_bytes([0xc1, 0xc2, 0xc3, 0xc4]));
        st.expire.set(getuptime() as i32);
        let wire = testpf::key(
            u32::from_ne_bytes([10, 0, 0, 1]),
            u16::from_ne_bytes([0x11, 0x12]),
            u32::from_ne_bytes([10, 0, 0, 2]),
            u16::from_ne_bytes([0x13, 0x14]),
            9,
        );
        let stack = testpf::key(
            u32::from_ne_bytes([192, 168, 0, 1]),
            u16::from_ne_bytes([0x21, 0x22]),
            u32::from_ne_bytes([192, 168, 0, 2]),
            u16::from_ne_bytes([0x23, 0x24]),
            9,
        );
        assert!(st.key[PF_SK_WIRE].set(wire).is_ok());
        assert!(st.key[PF_SK_STACK].set(stack).is_ok());
        st.packets[0].set(0x0000_0001_0000_0002);
        st.packets[1].set(3);
        st.bytes[0].set(0x0405_0607_0809_0a0b);
        st.bytes[1].set(4);
        for (p, b) in [(&st.src, 0u32), (&st.dst, 0x4000_0000)] {
            p.seqlo.set(b + 0x0102_0304);
            p.seqhi.set(b + 0x0506_0708);
            p.seqdiff.set(b + 0x090a_0b0c);
            p.max_win.set(0x0d0e);
            p.mss.set(0x0f10);
            p.state.set(4);
            p.wscale.set(0x87);
        }
        // Only the destination is scrubbed.
        let img = PfsyncStatePeer {
            scrub: PfsyncStateScrub {
                scrub_flag: 1,
                ..Default::default()
            },
            ..Default::default()
        };
        pf_state_alloc_scrub_memory(&img, &st.dst).unwrap();
        pf_state_alloc_scrub_memory(&img, &st.dst).unwrap();
        pf_state_alloc_scrub_memory(&PfsyncStatePeer::default(), &st.src).unwrap();
        assert!(st.dst.scrub.is_set() && !st.src.scrub.is_set());
        let s = st.dst.scrub.get().unwrap();
        s.pfss_flags.set(0xffff);
        s.pfss_ttl.set(0x77);
        s.pfss_ts_mod.set(0x1122_3344);

        let mut sp = PfsyncState {
            updates: 9,
            ..Default::default()
        };
        let before = getuptime();
        pf_state_export(&mut sp, &st);
        // The clock may have ticked between: the image's own times are checked apart.
        let slack = (getuptime() - before) as u32;
        let (creation, expire) = (u32::from_be(sp.creation), u32::from_be(sp.expire));
        assert!((0x0102..=0x0102 + slack + 1).contains(&creation));
        assert!((0x0300 - slack - 1..=0x0300).contains(&expire));

        let mut b: std::vec::Vec<u8> = std::vec::Vec::new();
        b.extend([1, 2, 3, 4, 5, 6, 7, 8]); // id
        b.extend(b"em0\0\0\0\0\0\0\0\0\0\0\0\0\0"); // ifname
        for (a, p) in [
            ([10, 0, 0, 1, 10, 0, 0, 2], [0x11, 0x12, 0x13, 0x14]),
            ([192, 168, 0, 1, 192, 168, 0, 2], [0x21, 0x22, 0x23, 0x24]),
        ] {
            b.extend(&a[..4]);
            b.extend([0; 12]);
            b.extend(&a[4..]);
            b.extend([0; 12]);
            b.extend(p);
            b.extend([0, 0, 2, 0]); // rdomain, af, pad
        }
        for (hi, scrub) in [(0, [0; 8]), (0x40, [0, 1, 0x77, 1, 0x11, 0x22, 0x33, 0x44])] {
            b.extend(scrub);
            b.extend([hi + 1, 2, 3, 4, hi + 5, 6, 7, 8, hi + 9, 0xa, 0xb, 0xc]);
            b.extend([0xd, 0xe, 0xf, 0x10, 4, 0x87, 0, 0, 0, 0, 0, 0]);
        }
        b.extend((0xa0..0xb0).collect::<std::vec::Vec<u8>>()); // rt_addr
        b.extend([0, 0, 0x0a, 0x0b]); // rule
        b.extend([0xff; 8]); // anchor, nat_rule
        b.extend(creation.to_be_bytes());
        b.extend(expire.to_be_bytes());
        b.extend([0, 0, 0, 1, 0, 0, 0, 2, 0, 0, 0, 0, 0, 0, 0, 3]); // packets
        b.extend([4, 5, 6, 7, 8, 9, 0xa, 0xb, 0, 0, 0, 0, 0, 0, 0, 4]); // bytes
        b.extend([0xc1, 0xc2, 0xc3, 0xc4]); // creatorid
        b.extend([0, 0, 0, 3, 0xff, 0xff, 0xff, 0xff]); // rtableid
        b.extend([0x12, 0x34, 2, 6, PF_OUT]); // max_mss, af, proto, direction
        b.push(if cfg!(feature = "pflog") { 0x44 } else { 0 }); // log
        b.extend([0x33, 2, 0, 0, 0x55, 0x66]); // rt, timeout, sync_flags, updates, ttl, tos
        b.extend([0x02, 0x08, 0x71, 0x72]); // state_flags, set_prio
        assert_eq!(bytes_of(core::slice::from_ref(&sp)), &b[..]);

        // A deferred first packet.
        st.sync.deferred.store(true, Ordering::Relaxed);
        pf_state_export(&mut sp, &st);
        assert_eq!({ sp.state_flags }, htons(0x0208 | PFSTATE_ACK));
    }

    /// The anchor's number, and the flag of a state that tracks its source, gone with the
    /// node (`pf.c:1643-1656`).
    #[test]
    fn an_image_has_the_anchor_s_number_and_tells_of_a_source_node() {
        let _t = testpf::setup();
        pf_default_rule_init(&mut pf_lock()).unwrap();
        let numbered = |nr| {
            let mut w = PfRuleWire::zeroed();
            w.nr = nr;
            testpf::rule_of(w, |_| {})
        };
        let (r, anchor) = (numbered(0x0a0b), numbered(0x0001_0203));
        let node = PF_SRC_TREE_PL
            .get_homed(PR_NOWAIT, || {
                PfSrcNode::new(PfSrcNodeKey {
                    addr: PfAddr::zeroed(),
                    rule: r.clone(),
                    kif: None,
                    creation: 0,
                    af: AF_INET,
                    naf: 0,
                    type_: PF_SN_NONE as u8,
                })
            })
            .unwrap();
        let mut src_nodes = OwnedList::new();
        let item = PF_SN_ITEM_PL.get(PR_NOWAIT, || PfSnItem::new(node.clone()));
        src_nodes.push(item.unwrap());
        let st = state_with(&r, Some(anchor), src_nodes);
        for i in [PF_SK_WIRE, PF_SK_STACK] {
            assert!(st.key[i].set(testpf::key(1, 2, 3, 4, 0)).is_ok());
        }
        // Each time an image of its own: the flag is or-ed in, as the C's.
        let export = || {
            let mut sp = PfsyncState::default();
            pf_state_export(&mut sp, &st);
            sp
        };
        let sp = export();
        assert_eq!({ sp.rule }.to_ne_bytes(), [0, 0, 0x0a, 0x0b]);
        assert_eq!({ sp.anchor }.to_ne_bytes(), [0, 1, 2, 3]);
        assert_eq!({ sp.nat_rule }, u32::MAX);
        assert_eq!(sp.sync_flags, PFSYNC_FLAG_SRCNODE);

        let w = pf_lock();
        node.run.get(&*w).states.set(1);
        st.rm_src_node(&w, &node);
        assert_eq!(node.run.get(&*w).states.get(), 0);
        drop(w);
        let sp = export();
        assert_eq!(sp.sync_flags, 0);
        assert_eq!({ sp.anchor }.to_ne_bytes(), [0, 1, 2, 3]);
    }

    /// A peer's image back into a peer, with and without a scrub record.
    #[test]
    fn a_peer_comes_back_from_its_image() {
        let _t = testpf::setup();
        let img = PfsyncStatePeer {
            scrub: PfsyncStateScrub {
                pfss_flags: 0xffff,
                pfss_ttl: 9,
                scrub_flag: 1,
                pfss_ts_mod: htonl(77),
            },
            seqlo: htonl(1),
            seqhi: htonl(2),
            seqdiff: htonl(3),
            max_win: htons(4),
            mss: htons(5),
            state: 6,
            wscale: 7,
            pad: [0; 6],
        };
        let d = PfStatePeer::default();
        pf_state_peer_ntoh(&img, &d);
        assert!(!d.scrub.is_set());
        pf_state_alloc_scrub_memory(&img, &d).unwrap();
        pf_state_peer_ntoh(&img, &d);
        let mut back = PfsyncStatePeer::default();
        pf_state_peer_hton(&d, &mut back);
        let mut want = img;
        want.scrub.pfss_flags = htons(PFSS_TIMESTAMP);
        assert_eq!(
            bytes_of(core::slice::from_ref(&back)),
            bytes_of(core::slice::from_ref(&want))
        );
        // An image with another flag value than "valid" asks for a record, and fills none.
        let mut odd = img;
        odd.scrub.scrub_flag = 2;
        let e = PfStatePeer::default();
        pf_state_alloc_scrub_memory(&odd, &e).unwrap();
        pf_state_peer_ntoh(&odd, &e);
        assert_eq!(e.scrub.get().unwrap().pfss_ttl.get(), 0);
    }

    #[test]
    fn a_state_expires_by_its_rule_s_timeout_scaled_by_the_states() {
        let _t = testpf::setup();
        let mut pf = pf_lock();
        pf_default_rule_init(&mut pf).unwrap();
        let est = PFTM_TCP_ESTABLISHED as u8;
        let mut w = PfRuleWire::zeroed();
        w.timeout[PFTM_TCP_ESTABLISHED] = 1000;
        w.timeout[PFTM_ADAPTIVE_START] = 10;
        w.timeout[PFTM_ADAPTIVE_END] = 20;
        let r = testpf::rule_of(w, |_| {});
        let st = state(&r);
        st.expire.set(5);
        // Past the timeouts there is nothing to wait for (PFTM_PURGE, PFTM_UNLINKED).
        for t in PFTM_MAX as u8..=PFTM_UNLINKED as u8 {
            assert_eq!(pf_state_expires(&st, t), 0);
        }
        // The rule's own, and the default's where the rule has none.
        assert_eq!(pf_state_expires(&st, est), 1005);
        assert_eq!(pf_state_expires(&st, PFTM_UDP_SINGLE as u8), 35);
        for n in 1..=21u32 {
            r.states_inc(&pf);
            let want = match n {
                0..=10 => 1005,
                11..=19 => 5 + (1000 * (20 - n) / 10) as i32,
                _ => 0,
            };
            assert_eq!(pf_state_expires(&st, est), want, "{n} states");
        }
        // Without an end, or an end at or before the start, nothing scales.
        for end in [0, 10, 9] {
            let mut w2 = w;
            w2.timeout[PFTM_ADAPTIVE_END] = end;
            let r2 = testpf::rule_of(w2, |_| {});
            for _ in 0..15 {
                r2.states_inc(&pf);
            }
            assert_eq!(pf_state_expires(&state_at(&r2, 5), est), 1005, "end {end}");
        }
        // The default rule as the state's: its timeouts and, once `adaptive.start` is set,
        // its own count of states, not the system's.
        let d = PF_DEFAULT_RULE.get().unwrap();
        let st = state_at(d, 5);
        assert_eq!(pf_state_expires(&st, est), 86405);
        let cur = d.states_cur();
        pf_default_timeout_set(&pf, PFTM_ADAPTIVE_START, cur + 1);
        pf_default_timeout_set(&pf, PFTM_ADAPTIVE_END, cur + 3);
        d.states_inc(&pf);
        d.states_inc(&pf);
        assert_eq!(pf_state_expires(&st, est), 43205);
        d.states_dec(&pf);
        d.states_dec(&pf);
        // A rule with none of its own scales by the system's count of states.
        let r = testpf::rule();
        let st = state_at(&r, 0);
        let sys = PF_STATUS.states();
        pf_default_timeout_set(&pf, PFTM_ADAPTIVE_START, sys);
        pf_default_timeout_set(&pf, PFTM_ADAPTIVE_END, sys + 2);
        assert_eq!(pf_state_expires(&st, est), 86400);
        PF_STATUS.states_inc(&pf);
        assert_eq!(pf_state_expires(&st, est), 43200);
        PF_STATUS.states_dec(&pf);
        pf_default_rule_init(&mut pf).unwrap();
        // The sum wraps as the C's `int32_t`.
        let st = state_at(&r, i32::MAX);
        assert_eq!(pf_state_expires(&st, PFTM_UDP_SINGLE as u8), i32::MIN + 29);
    }

    fn state_at(r: &PfRuleRef, expire: i32) -> PfStateRef {
        let st = state(r);
        st.expire.set(expire);
        st
    }
}
/* </TESTS> */
