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
//! state and of its peers, both ways, a state made from its image, and the time a state has
//! left.
//!
//! Upstream: sys/net/pf.c @ 3ce1f3f79392
//! LZ: sys/net/pf.rs@e8249449d905
//!
//! ## Deviations
//! - Behind the kernel's `pflog` feature (on by default since N8.5i), as the C's
//!   `#if NPFLOG > 0`: `pf_state_export`'s copy of the state's `log`.
//! - A state with no key on a side is a `panic(9)` that says so; the C reads through NULL.
//! - `pf_state_import` is compiled with or without pfsync(4), whose `#if NPFSYNC > 0` the C
//!   has around it: only the call into pfsync is behind the kernel's `pfsync` feature (on by
//!   default since N8.5j), and `DIOCADDSTATE`, which reaches it, keeps the C's condition.
//! - `pf_state_import` refuses a timeout past `PFTM_MAX` itself, where the C indexes the
//!   rule's timeouts by it on the strength of its callers' checks (OPENBSD_BUGS 654).
//! - `pf_state_import` refuses an image that sets a priority past `IFQ_MAXPRIO`, as
//!   `pf_rule_copyin` refuses such a rule; the C takes it, and the packets of the state then
//!   index their interface's queues by it (OPENBSD_BUGS 658).
//! - The log line of an unknown interface prints at most the 16 bytes of its name; the C's
//!   `%s` reads on to a NUL (OPENBSD_BUGS 655).
//! - `pf_state_import` lets go of the interface of a state it then skips or refuses when
//!   nothing else needs it; the C leaves the one it made on the list, with no count, until
//!   something counts on that name (OPENBSD_BUGS 656, fixed by the user's decision 63).
//!
//! ## Redesign
//! - `pf_state_import` reads the image first and makes the state whole: what the C writes
//!   into a zeroed state before it is shared is [`PfStateConf`]'s and the keys' plain values.
//!   The pools are still asked in the C's order, before the check of the families, and what
//!   was taken goes back by its handle's drop.
//! - The state is read with no lock, relaxed words, as the C reads it; what does not change
//!   once it is shared is plain.

use hal::ds::owned::OwnedList;
use hal::mem::pool::{PR_LIMITFAIL, PR_NOWAIT, PR_WAITOK, PoolArc};
use sysdefs::base::endian::{htonl, htons, ntohl, ntohs};
use sysdefs::base::errno::Errno;
use sysdefs::base::types::SaFamily;
use sysdefs::net::if_::IFQ_MAXPRIO;
use sysdefs::net::pfvar::{
    PF_OUT, PF_SK_STACK, PF_SK_WIRE, PF_TCPS_PROXY_DST, PFI_KIF_REF_NONE, PFSS_TIMESTAMP,
    PFSTATE_ACK, PFSTATE_SETPRIO, PFSYNC_FLAG_SRCNODE, PFSYNC_SCRUB_FLAG_VALID, PFTM_ADAPTIVE_END,
    PFTM_ADAPTIVE_START, PFTM_MAX, PfsyncState, PfsyncStateKey, PfsyncStatePeer, PfsyncStateScrub,
};
use sysdefs::net::socket::{AF_INET, AF_INET6};
use sysdefs::netinet::in_::{IPPROTO_ICMP, IPPROTO_ICMPV6};

use core::sync::atomic::Ordering;

use crate::assert::kpanic;
use crate::base::log::LOG_NOTICE;
use crate::base::prf::Str;
use crate::net::pf::pd::{pf_aneq, pf_pkt_hash};
use crate::net::pf::pf_if::{pfi_kif_get, pfi_kif_unref};
use crate::net::pf::pf_norm::pf_normalize_tcp_alloc;
use crate::net::pf::pf_ruleset::{dpfprintf, pf_main_ruleset};
use crate::net::pf::pfvar::{PF_STATUS, PfRuleRef, PfStatePeer, PfiKifRef, cstr};
use crate::net::pf::pfvar_priv::{
    PF_STATE_PL, PfState, PfStateConf, PfStateHandles, PfStateKeyRef, PfStateRt, PfWrite,
};
use crate::net::pf::rule::{PF_DEFAULT_RULE, PF_DEFAULT_TIMEOUT, pf_rule_timeout};
use crate::net::pf::state::{PfStateKeyCmp, pf_alloc_state_key, pf_state_insert};
use crate::time::tc::getuptime;

/// `PFSYNC_SI_IOCTL`: [`pf_state_import`]'s image is `DIOCADDSTATE`'s.
pub const PFSYNC_SI_IOCTL: i32 = 0x01;
/// `PFSYNC_SI_CKSUM`: it is of a pfsync(4) peer whose ruleset has this one's checksum.
pub const PFSYNC_SI_CKSUM: i32 = 0x02;
/// `PFSYNC_SI_ACK`: nothing sets it nor reads it, in the C neither.
pub const PFSYNC_SI_ACK: i32 = 0x04;
/// `PFSYNC_SI_PFSYNC`: it is of a pfsync(4) peer.
pub const PFSYNC_SI_PFSYNC: i32 = 0x08;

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
    let route = st.rt();
    sp.rt = route.rt;
    sp.rt_addr = route.addr;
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
fn pf_state_alloc_scrub_memory(s: &PfsyncStatePeer, d: &PfStatePeer) -> Result<(), Errno> {
    if s.scrub.scrub_flag != 0 && !d.scrub.is_set() {
        return pf_normalize_tcp_alloc(d);
    }
    Ok(())
}

/// The rule a state's image names by its number, for an image that comes from the ioctl or
/// from a peer of the same rules (`flags`); the default one for any other.
fn rule_of_image(w: &PfWrite, sp: &PfsyncState, flags: i32) -> PfRuleRef {
    let nr = ntohl(sp.rule);
    if nr != u32::MAX
        && sp.anchor == htonl(u32::MAX)
        && flags & (PFSYNC_SI_IOCTL | PFSYNC_SI_CKSUM) != 0
        && let Some(main) = pf_main_ruleset()
    {
        let active = &main.ruleset.rules.get(&**w).active;
        let q = &main.ruleset.queues[usize::from(active.ptr.get())];
        if nr < active.rcount.get()
            && let Some(r) = q.iter(&**w).nth(nr as usize)
        {
            // Every rule of a queue is an item of `PF_RULE_PL`, which is recorded.
            return match PoolArc::from_ref(r) {
                Some(r) => r,
                None => kpanic(format_args!("pf: a rule not in its pool")),
            };
        }
    }
    match PF_DEFAULT_RULE.get() {
        Some(r) => r.clone(),
        None => kpanic(format_args!("pf_state_import: before pfattach")),
    }
}

/// The two keys of a state's image, stack and wire: one key twice when the sides differ in
/// nothing. `ENOMEM` when there is no memory for them.
fn keys_of_image(sp: &PfsyncState, pool_flags: i32) -> Result<[PfStateKeyRef; 2], Errno> {
    let keys = sp.key;
    let (wire, stack) = (&keys[PF_SK_WIRE], &keys[PF_SK_STACK]);
    let af_of = |k: &PfsyncStateKey| if k.af == 0 { sp.af } else { k.af };
    let key = |k: &PfsyncStateKey, proto: u8| {
        let af = af_of(k);
        let cmp = PfStateKeyCmp {
            addr: k.addr,
            port: k.port,
            rdomain: ntohs(k.rdomain),
            hash: pf_pkt_hash(af, proto, &k.addr[0], &k.addr[1], k.port[0], k.port[1]),
            af,
            proto,
        };
        pf_alloc_state_key(pool_flags, &cmp).ok_or(Errno::ENOMEM)
    };

    let skw = key(wire, sp.proto)?;
    let two = (wire.af != 0 && wire.af != stack.af)
        || pf_aneq(&wire.addr[0], &stack.addr[0], sp.af)
        || pf_aneq(&wire.addr[1], &stack.addr[1], sp.af)
        || wire.port != stack.port
        || wire.rdomain != stack.rdomain;
    let sks = if two {
        // A state translated between the families has each one's ICMP on its side.
        let proto = match i32::from(sp.proto) {
            IPPROTO_ICMP if af_of(stack) != skw.af => IPPROTO_ICMPV6 as u8,
            IPPROTO_ICMPV6 if af_of(stack) != skw.af => IPPROTO_ICMP as u8,
            _ => sp.proto,
        };
        key(stack, proto)?
    } else {
        skw.clone()
    };
    Ok([skw, sks])
}

/// Whether the image `sp` is of a state that may be here: what `pfsync_in_ins` asks of a peer's
/// before `pf_state_import`, and `DIOCADDSTATE` of a program's (`docs/OPENBSD_BUGS.md` 903).
pub fn pf_state_image_ok(sp: &PfsyncState) -> bool {
    let known = |af: SaFamily| af == AF_INET || af == AF_INET6;
    let (keys, src, dst) = (sp.key, sp.src, sp.dst);
    let [a, b] = [keys[0].af, keys[1].af];
    usize::from(sp.timeout) < PFTM_MAX
        && src.state <= PF_TCPS_PROXY_DST
        && dst.state <= PF_TCPS_PROXY_DST
        && sp.direction <= PF_OUT
        && known(sp.af)
        && (a == 0 && b == 0 || known(a) && known(b))
}

/// `pf_state_import`: a state as its image `sp` has it, into the state table: a pfsync(4)
/// peer's, or `DIOCADDSTATE`'s with `PFSYNC_SI_IOCTL` in `flags` (which may then sleep). The
/// state belongs to the main ruleset's rule of the image's number when the rules are known to
/// be the same, to the default one otherwise, and to no anchor.
///
/// An image of no family is skipped (`Ok`), as is, but for the ioctl, one of an interface there
/// is no memory for. `EINVAL` for one of no creator, of a timeout that is none, that sets a
/// priority there is no queue for, or with a key that is neither IPv4 nor IPv6; `ENOMEM` when
/// the rule has all its states (`max`) or there is no memory; `EEXIST` when its place is
/// taken. Nothing is left of an image skipped or refused.
pub fn pf_state_import(w: &mut PfWrite, sp: &PfsyncState, flags: i32) -> Result<(), Errno> {
    if sp.creatorid == 0 {
        dpfprintf(
            LOG_NOTICE,
            format_args!("pf_state_import: invalid creator id: 00000000"),
        );
        return Err(Errno::EINVAL);
    }
    if usize::from(sp.timeout) >= PFTM_MAX {
        return Err(Errno::EINVAL);
    }
    if ntohs(sp.state_flags) & PFSTATE_SETPRIO != 0
        && sp.set_prio.iter().any(|&p| u32::from(p) > IFQ_MAXPRIO)
    {
        return Err(Errno::EINVAL);
    }
    let ifname = sp.ifname;
    let Some(kif) = pfi_kif_get(w, &ifname) else {
        dpfprintf(
            LOG_NOTICE,
            format_args!("pf_state_import: unknown interface: {}", Str(&ifname)),
        );
        return if flags & PFSYNC_SI_IOCTL != 0 {
            Err(Errno::EINVAL)
        } else {
            Ok(())
        };
    };
    let made = if sp.af == 0 {
        Ok(())
    } else {
        state_of_image(w, sp, kif.clone(), flags)
    };
    // One made for this image goes with it, unless the state counts on it now.
    pfi_kif_unref(w, &kif, PFI_KIF_REF_NONE);
    made
}

/// The rest of [`pf_state_import`], past its door: the state of `sp` on `kif`, made whole and
/// put into the table.
fn state_of_image(
    w: &mut PfWrite,
    sp: &PfsyncState,
    kif: PfiKifRef,
    flags: i32,
) -> Result<(), Errno> {
    let r = rule_of_image(w, sp, flags);
    if r.wire.max_states != 0 && r.states_cur() >= r.wire.max_states {
        return Err(Errno::ENOMEM);
    }

    let now = getuptime();
    let rtableid = sp.rtableid;
    let conf = PfStateConf {
        direction: sp.direction,
        creation: (now - i64::from(ntohl(sp.creation))) as i32,
        rtableid: rtableid.map(i32::from_be),
        log: sp.log,
        min_ttl: sp.min_ttl,
        set_tos: sp.set_tos,
        set_prio: sp.set_prio,
        max_mss: ntohs(sp.max_mss),
        ..PfStateConf::default()
    };
    let h = PfStateHandles {
        rule: r,
        anchor: None,
        natrule: None,
        kif,
        match_rules: OwnedList::new(),
    };
    let pool_flags = PR_LIMITFAIL
        | if flags & PFSYNC_SI_IOCTL != 0 {
            PR_WAITOK
        } else {
            PR_NOWAIT
        };
    let st = PF_STATE_PL
        .get_homed(pool_flags, || {
            PfState::new(conf, h, sp.timeout, ntohs(sp.state_flags))
        })
        .ok_or(Errno::ENOMEM)?;
    st.set_rt(PfStateRt {
        rt: sp.rt,
        addr: sp.rt_addr,
    });
    let [skw, sks] = keys_of_image(sp, pool_flags)?;
    let (src, dst) = (sp.src, sp.dst);
    pf_state_alloc_scrub_memory(&src, &st.src)?;
    pf_state_alloc_scrub_memory(&dst, &st.dst)?;
    let known = |af: SaFamily| af == AF_INET || af == AF_INET6;
    if !known(skw.af) || !known(sks.af) {
        return Err(Errno::EINVAL);
    }

    let mut expire = now as u32;
    let left = ntohl(sp.expire);
    if left != 0 {
        let i = usize::from(sp.timeout);
        let timeout = match pf_rule_timeout(&st.rule, i) {
            0 => PF_DEFAULT_TIMEOUT[i].get(),
            t => t,
        };
        // The export may have scaled it: more than the timeout is a time to come.
        expire = expire.wrapping_sub(timeout.wrapping_sub(left));
    }
    st.expire.set(expire as i32);
    // In network order, as they stay.
    st.id.set(sp.id);
    st.creatorid.set(sp.creatorid);
    pf_state_peer_ntoh(&src, &st.src);
    pf_state_peer_ntoh(&dst, &st.dst);

    // STATE_INC_COUNTERS counts anchors too: an imported state has none.
    st.rule.states_inc(w);
    let tot = &st.rule.run.get(&**w).states_tot;
    tot.set(tot.get().wrapping_add(1));

    st.sync.time.set(now);
    #[cfg(feature = "pfsync")]
    crate::net::if_pfsync::pfsync_init_state(&st, &skw, flags);

    let inserted = pf_state_insert(w, skw, sks, &st);
    if inserted.is_err() {
        st.rule.states_dec(w);
    }
    inserted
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
        PF_OUT, PF_SN_NONE, PFI_IFLAG_SKIP, PFTM_TCP_ESTABLISHED, PFTM_UDP_SINGLE, PFTM_UNLINKED,
        PfAddr, PfRuleWire,
    };

    use super::*;
    use crate::net::pf::pf_if::{pfi_clear_flags, pfi_kif_find, pfi_set_flags};
    use crate::net::pf::pf_ruleset::pf_init_ruleset;
    use crate::net::pf::pfvar::{
        PF_SN_ITEM_PL, PF_SRC_TREE_PL, PF_STATE_SCRUB_PL, PFI_KIF_PL, PfSnHead, PfSnItem,
        PfSrcNode, PfSrcNodeKey, pf_rule_link, pf_rule_unlink,
    };
    use crate::net::pf::pfvar_priv::{
        PF_STATE_ITEM_PL, PF_STATE_KEY_PL, PfStateRef, pf_lock, pf_state_read, testpf,
    };
    use crate::net::pf::purge::teststate;
    use crate::net::pf::rule::{pf_default_rule_init, pf_default_timeout_set};
    use crate::net::pf::state::pf_find_state_byid;
    use crate::testutil::{fail_pool, printf_count_here};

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
            creation: getuptime() as i32 - 0x0102,
            rtableid: [3, -1],
            log: 0x44,
            min_ttl: 0x55,
            set_tos: 0x66,
            set_prio: [0x71, 0x72],
            max_mss: 0x1234,
            ..PfStateConf::default()
        };
        let h = PfStateHandles {
            rule: r.clone(),
            anchor,
            natrule: None,
            kif: testpf::kif("em0"),
            match_rules: OwnedList::new(),
        };
        let st = PF_STATE_PL
            .get_homed(PR_NOWAIT, || PfState::new(conf, h, 2, 0x0208))
            .unwrap();
        st.set_rt(PfStateRt {
            rt: 0x33,
            addr: rt_addr,
        });
        st.set_src_nodes(src_nodes);
        st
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

    /// The main ruleset's active rules are `rules`, in their order.
    fn main_rules(rules: &[PfRuleRef]) {
        pf_init_ruleset().unwrap();
        let rs = &pf_main_ruleset().unwrap().ruleset;
        let mut w = pf_lock();
        let active = &rs.rules.get(&*w).active;
        let q = &rs.queues[usize::from(active.ptr.get())];
        active.rcount.set(rules.len() as u32);
        while let Some(r) = q.first(&*w).and_then(PoolArc::from_ref) {
            drop(pf_rule_unlink(&mut w, q, &r));
        }
        for r in rules {
            pf_rule_link(&mut w, q, r);
        }
    }

    /// Three rules of the main ruleset, `established` 1,000, 2,000 and 3,000 seconds.
    fn three_rules() -> [PfRuleRef; 3] {
        let rules = [0, 1, 2].map(|nr| {
            let mut w = PfRuleWire::zeroed();
            w.nr = nr;
            w.timeout[PFTM_TCP_ESTABLISHED] = 1000 * (nr + 1);
            testpf::rule_of(w, |_| {})
        });
        main_rules(&rules);
        rules
    }

    fn wire_key(af: SaFamily, host: u8, rdomain: u16) -> PfsyncStateKey {
        let mut k = PfsyncStateKey {
            port: [htons(1000 + u16::from(host)), htons(80)],
            rdomain: htons(rdomain),
            af,
            ..Default::default()
        };
        let n = if af == AF_INET { 4 } else { 16 };
        for (i, a) in k.addr.iter_mut().enumerate() {
            a.addr8[..n].fill(0x20 + i as u8);
            a.addr8[n - 1] = host;
        }
        k
    }

    /// An established connection's image, every member of it that an import takes set, of the
    /// main ruleset's rule 1 on `em7`.
    fn image(stack: PfsyncStateKey, wire: PfsyncStateKey, proto: i32) -> PfsyncState {
        let mut keys = [PfsyncStateKey::default(); 2];
        (keys[PF_SK_STACK], keys[PF_SK_WIRE]) = (stack, wire);
        let peer = |b: u32, scrub: PfsyncStateScrub| PfsyncStatePeer {
            scrub,
            seqlo: htonl(b + 1),
            seqhi: htonl(b + 2),
            seqdiff: htonl(b + 3),
            max_win: htons(b as u16 + 4),
            mss: htons(b as u16 + 5),
            state: 4,
            wscale: b as u8 + 6,
            pad: [0; 6],
        };
        let scrub = PfsyncStateScrub {
            pfss_flags: htons(PFSS_TIMESTAMP),
            pfss_ttl: 61,
            scrub_flag: PFSYNC_SCRUB_FLAG_VALID,
            pfss_ts_mod: htonl(0x0102_0304),
        };
        let mut rt_addr = PfAddr::zeroed();
        rt_addr.addr8 = core::array::from_fn(|i| 0xa0 + i as u8);
        let mut ifname = [0; 16];
        ifname[..3].copy_from_slice(b"em7");
        PfsyncState {
            id: u64::from_ne_bytes([1, 2, 3, 4, 5, 6, 7, 8]),
            ifname,
            key: keys,
            src: peer(0x10, PfsyncStateScrub::default()),
            dst: peer(0x20, scrub),
            rt_addr,
            rule: htonl(1),
            anchor: htonl(u32::MAX),
            nat_rule: htonl(u32::MAX),
            creation: htonl(55),
            expire: htonl(77),
            creatorid: htonl(0xc0de),
            rtableid: [3i32.to_be(), (-1i32).to_be()],
            max_mss: htons(1400),
            af: wire.af,
            proto: proto as u8,
            direction: PF_OUT,
            rt: 2,
            timeout: PFTM_TCP_ESTABLISHED as u8,
            min_ttl: 9,
            set_tos: 10,
            set_prio: [7, 6],
            state_flags: htons(PFSTATE_SETPRIO | 0x0008),
            ..Default::default()
        }
    }

    fn import(sp: &PfsyncState, flags: i32) -> Result<(), Errno> {
        pf_state_import(&mut pf_lock(), sp, flags)
    }

    /// How many items the pools an import takes from have out.
    fn nouts() -> [u64; 4] {
        [
            PF_STATE_PL.nout(),
            PF_STATE_KEY_PL.nout(),
            PF_STATE_ITEM_PL.nout(),
            PF_STATE_SCRUB_PL.nout(),
        ]
    }

    /// Whether pf has an interface or a name `name`.
    fn has_kif(name: &[u8]) -> bool {
        pfi_kif_find(&pf_lock(), name).is_some()
    }

    /// The image written by hand, the state it makes, and that state's image: the same bytes,
    /// for one key and for two, of one family and across the two.
    #[test]
    fn a_state_comes_back_from_its_image() {
        let _t = teststate::setup();
        pf_default_rule_init(&mut pf_lock()).unwrap();
        let rules = three_rules();
        let start = (nouts(), PFI_KIF_PL.nout());
        let k4 = |host| wire_key(AF_INET, host, 0);
        let k6 = |host| wire_key(AF_INET6, host, 7);
        for (stack, wire, proto, keys, protos) in [
            (k4(1), k4(1), 6, 1, [6, 6]),
            (k4(1), k4(2), 6, 2, [6, 6]),
            (k6(1), k6(1), 17, 1, [17, 17]),
            (k6(3), k6(1), IPPROTO_ICMPV6, 2, [58, 58]),
            (k4(1), k6(1), IPPROTO_ICMPV6, 2, [1, 58]),
            (k6(1), k4(1), IPPROTO_ICMP, 2, [58, 1]),
            (k6(1), k4(1), 6, 2, [6, 6]),
            (k4(1), wire_key(AF_INET, 1, 5), 6, 2, [6, 6]),
        ] {
            let mut sp = image(stack, wire, proto);
            sp.log = 3;
            let tot = rules[1].run.get(&*pf_lock()).states_tot.get();
            let before = getuptime();
            import(&sp, PFSYNC_SI_IOCTL).unwrap();
            assert_eq!(nouts()[1], start.0[1] + keys);
            assert_eq!(rules.each_ref().map(|r| r.states_cur()), [0, 1, 0]);
            assert_eq!(rules[1].run.get(&*pf_lock()).states_tot.get(), tot + 1);

            let st = teststate::listed().pop().unwrap();
            {
                let r = pf_state_read();
                let found = pf_find_state_byid(&*r, sp.id, sp.creatorid).unwrap();
                assert!(core::ptr::eq(found, &*st));
            }
            assert!(PoolArc::ptr_eq(&st.rule, &rules[1]) && st.anchor.is_none());
            assert_eq!((st.conf.log, st.conf.rtableid), (3, [3, -1]));
            let side = |i: usize| st.key[i].get().unwrap();
            assert_eq!([side(PF_SK_STACK).proto, side(PF_SK_WIRE).proto], protos);
            assert!(st.dst.scrub.is_set() && !st.src.scrub.is_set());
            for (i, k) in [(PF_SK_STACK, stack), (PF_SK_WIRE, wire)] {
                let s = side(i);
                assert_eq!((s.addr, s.port, s.af), (k.addr, k.port, k.af));
                let hash = pf_pkt_hash(s.af, s.proto, &s.addr[0], &s.addr[1], s.port[0], s.port[1]);
                assert_eq!((s.hash, s.rdomain), (hash, ntohs(k.rdomain)));
            }

            let mut back = PfsyncState::default();
            pf_state_export(&mut back, &st);
            // The clock may have ticked between.
            let slack = (getuptime() - before) as u32;
            let (creation, expire) = (ntohl(back.creation), ntohl(back.expire));
            assert!((55..=55 + slack).contains(&creation), "{creation}");
            assert!((77 - slack..=77).contains(&expire), "{expire}");
            (back.creation, back.expire) = (sp.creation, sp.expire);
            back.log = sp.log;
            assert_eq!(
                bytes_of(core::slice::from_ref(&back)),
                bytes_of(core::slice::from_ref(&sp))
            );
            drop(st);
            teststate::end_all();
            assert_eq!(rules[1].states_cur(), 0);
        }
        assert_eq!((nouts(), PFI_KIF_PL.nout()), start);
        main_rules(&[]);
    }

    /// A half open connection that comes as an image counts in `states_halfopen` as one made
    /// here, and goes out of it as one (`docs/OPENBSD_BUGS.md` 908).
    #[test]
    fn a_half_open_image_counts_as_a_state_made_here() {
        use sysdefs::net::pfvar::PF_PEER_SRC;
        use sysdefs::netinet::tcp_fsm::{TCPS_ESTABLISHED, TCPS_SYN_SENT};

        use crate::net::pf::pfvar::PF_STATUS;
        use crate::net::pf::state::pf_set_protostate;
        let _t = teststate::setup();
        pf_default_rule_init(&mut pf_lock()).unwrap();
        let open = || PF_STATUS.states_halfopen.load(Ordering::Relaxed);
        let none = open();
        let k = |host| wire_key(AF_INET, host, 0);
        for flags in [PFSYNC_SI_IOCTL, PFSYNC_SI_CKSUM] {
            for (proto, state, counts) in [(6, TCPS_SYN_SENT, 1), (6, 4, 0), (17, 2, 0)] {
                for established in [true, false] {
                    let mut sp = image(k(1), k(2), proto);
                    sp.src.state = state as u8;
                    import(&sp, flags).unwrap();
                    assert_eq!(open(), none + counts);
                    // The same image again is refused, and counts nothing.
                    assert_eq!(import(&sp, flags), Err(Errno::EEXIST));
                    assert_eq!(open(), none + counts);
                    if established {
                        let st = teststate::listed().pop().unwrap();
                        pf_set_protostate(&st, PF_PEER_SRC, TCPS_ESTABLISHED as u8);
                        assert_eq!(open(), none);
                    }
                    teststate::end_all();
                    assert_eq!(open(), none);
                }
            }
        }
    }

    /// The rule of the image's number is the state's only for the same rules' states, and only
    /// when there is one of that number outside the anchors.
    #[test]
    fn an_image_names_its_rule_only_among_the_same_rules() {
        let _t = teststate::setup();
        pf_default_rule_init(&mut pf_lock()).unwrap();
        let rules = three_rules();
        let dflt = PF_DEFAULT_RULE.get().unwrap();
        let none = u32::MAX;
        for (rule, anchor, flags, want) in [
            (0, none, PFSYNC_SI_IOCTL, Some(0)),
            (2, none, PFSYNC_SI_IOCTL, Some(2)),
            (2, none, PFSYNC_SI_CKSUM, Some(2)),
            (2, none, 0, None),
            (3, none, PFSYNC_SI_IOCTL, None),
            (none - 1, none, PFSYNC_SI_IOCTL, None),
            (none, none, PFSYNC_SI_IOCTL, None),
            (1, 0, PFSYNC_SI_IOCTL, None),
            (1, 0, PFSYNC_SI_CKSUM, None),
        ] {
            let k = wire_key(AF_INET, 1, 0);
            let mut sp = image(k, k, 6);
            (sp.rule, sp.anchor) = (htonl(rule), htonl(anchor));
            let cur = dflt.states_cur();
            import(&sp, flags).unwrap();
            let st = teststate::listed().pop().unwrap();
            let r = want.map_or(dflt, |i: usize| &rules[i]);
            assert!(PoolArc::ptr_eq(&st.rule, r), "{rule} {anchor} {flags}");
            assert_eq!(dflt.states_cur(), cur + u32::from(want.is_none()));
            drop(st);
            teststate::end_all();
            assert_eq!(dflt.states_cur(), cur);
        }
        main_rules(&[]);
    }

    /// The time left is the image's, also when it is more than the timeout; an image with none
    /// left has the whole timeout again. The rule's timeout, or the default one.
    #[test]
    fn an_image_s_time_left_is_the_state_s() {
        let _t = teststate::setup();
        pf_default_rule_init(&mut pf_lock()).unwrap();
        let rules = three_rules();
        for (rule, left, want) in [
            (0, 1, 1),
            (0, 999, 999),
            (0, 1000, 1000),
            (0, 5000, 5000),
            (0, 0, 1000),
            (2, 0, 3000),
            (u32::MAX, 7, 7),
            (u32::MAX, 0, 86400),
            (0, 1000 | 1 << 31, 1000 - (1i64 << 31)),
        ] {
            let k = wire_key(AF_INET, 1, 0);
            let mut sp = image(k, k, 6);
            (sp.rule, sp.expire) = (htonl(rule), htonl(left));
            let before = getuptime();
            import(&sp, PFSYNC_SI_IOCTL).unwrap();
            let slack = getuptime() - before;
            let st = teststate::listed().pop().unwrap();
            // The sum wraps as the C's `int32_t`.
            let got = pf_state_expires(&st, st.timeout()).wrapping_sub(before as i32);
            let got = i64::from(got);
            assert!((want..=want + slack).contains(&got), "{rule} {left}: {got}");
            drop(st);
            teststate::end_all();
        }
        drop(rules);
        main_rules(&[]);
    }

    /// Sixteen bytes with no NUL are a name of fifteen: nothing past the image is read.
    #[test]
    fn an_image_s_interface_name_need_not_end() {
        let _t = teststate::setup();
        pf_default_rule_init(&mut pf_lock()).unwrap();
        let k = wire_key(AF_INET, 1, 0);
        let mut sp = image(k, k, 6);
        sp.ifname = *b"abcdefghijklmnop";
        import(&sp, PFSYNC_SI_IOCTL).unwrap();
        let st = teststate::listed().pop().unwrap();
        assert_eq!(&st.kif.pfik_name, b"abcdefghijklmno\0");
        assert!(core::ptr::eq(
            pfi_kif_find(&pf_lock(), b"abcdefghijklmno").unwrap(),
            &*st.kif
        ));
        drop(st);
        teststate::end_all();
        assert!(pfi_kif_find(&pf_lock(), b"abcdefghijklmno").is_none());
    }

    /// Every refusal and every skip: no item of any pool stays out, the rule and the system
    /// count nothing, and the interface made for the image is gone; one that something else
    /// counts on stays as it was.
    #[test]
    fn a_refused_image_leaves_nothing() {
        let _t = teststate::setup();
        pf_default_rule_init(&mut pf_lock()).unwrap();
        let mut w = PfRuleWire::zeroed();
        w.nr = 1;
        w.max_states = 1;
        let rules = [testpf::rule(), testpf::rule_of(w, |_| {})];
        main_rules(&rules);
        let kifs = PFI_KIF_PL.nout();
        let start = nouts();
        let (a, b) = (wire_key(AF_INET, 1, 0), wire_key(AF_INET, 2, 0));
        let good = image(a, b, 6);
        let with = |f: &dyn Fn(&mut PfsyncState)| {
            let mut sp = good;
            f(&mut sp);
            sp
        };
        let key = |i: usize, af| {
            let mut sp = good;
            let mut keys = sp.key;
            keys[i].af = af;
            sp.key = keys;
            sp
        };
        let both = |af| {
            let mut sp = image(a, a, 6);
            let mut keys = sp.key;
            (keys[0].af, keys[1].af) = (af, af);
            sp.key = keys;
            sp
        };
        let (inval, nomem) = (Err(Errno::EINVAL), Err(Errno::ENOMEM));
        // The image and its answer, the ioctl's and a peer's.
        let refusals = [
            (with(&|sp| sp.creatorid = 0), inval),
            (with(&|sp| sp.timeout = PFTM_MAX as u8), inval),
            (with(&|sp| sp.timeout = 255), inval),
            (with(&|sp| sp.set_prio = [8, 0]), inval),
            (with(&|sp| sp.set_prio = [0, 8]), inval),
            (with(&|sp| sp.set_prio = [255; 2]), inval),
            (with(&|sp| sp.af = 0), Ok(())),
            (key(PF_SK_WIRE, 1), inval),
            (key(PF_SK_STACK, 255), inval),
            (both(1), inval),
        ];
        let refused = |sp: &PfsyncState, flags, want, why: &str| {
            assert_eq!(import(sp, flags), want, "{why}");
            assert_eq!(nouts(), start, "{why}");
            assert_eq!(rules[1].states_cur(), 0, "{why}");
            teststate::none();
        };
        for (i, (sp, want)) in refusals.iter().enumerate() {
            for flags in [PFSYNC_SI_IOCTL, PFSYNC_SI_CKSUM] {
                let why = std::format!("refusal {i}, flags {flags}");
                refused(sp, flags, *want, &why);
                assert!(!has_kif(b"em7"), "{why}");
                assert_eq!(PFI_KIF_PL.nout(), kifs, "{why}");
                // A name of `set skip`, whose count is not the image's to take.
                pfi_set_flags(&mut pf_lock(), b"em7", PFI_IFLAG_SKIP).unwrap();
                refused(sp, flags, *want, &why);
                {
                    let w = pf_lock();
                    let skipped = pfi_kif_find(&w, b"em7").expect(&why);
                    assert_eq!(skipped.run.get(&*w).pfik_flagrefs.get(), 1, "{why}");
                }
                pfi_clear_flags(&mut pf_lock(), b"em7", PFI_IFLAG_SKIP).unwrap();
            }
        }

        // No memory, at each of the C's allocations: how many more items there are to have.
        let mut two = good;
        two.src.scrub = two.dst.scrub;
        for flags in [PFSYNC_SI_IOCTL, PFSYNC_SI_CKSUM] {
            let pools: [(&dyn Fn(u32), u64, u32); 3] = [
                (&|n| PF_STATE_PL.set_hardlimit(n).unwrap(), start[0], 1),
                (&|n| PF_STATE_KEY_PL.set_hardlimit(n).unwrap(), start[1], 2),
                (
                    &|n| PF_STATE_SCRUB_PL.set_hardlimit(n).unwrap(),
                    start[3],
                    2,
                ),
            ];
            for (i, (limit, out, items)) in pools.iter().enumerate() {
                for room in 0..*items {
                    limit(u32::try_from(*out).unwrap() + room);
                    let got = import(&two, flags);
                    limit(u32::MAX);
                    assert_eq!(got, nomem, "pool {i}, room for {room}");
                    assert_eq!(nouts(), start, "pool {i}, room for {room}");
                    assert_eq!(rules[1].states_cur(), 0);
                    assert!(!has_kif(b"em7"));
                }
            }
            // The interface's own: only the ioctl hears of it.
            PFI_KIF_PL
                .set_hardlimit(u32::try_from(kifs).unwrap())
                .unwrap();
            let got = import(&good, flags);
            PFI_KIF_PL.set_hardlimit(u32::MAX).unwrap();
            let want = if flags == PFSYNC_SI_IOCTL {
                inval
            } else {
                Ok(())
            };
            assert_eq!((got, nouts()), (want, start));
            assert!(!has_kif(b"em7"));
        }

        // The rule has its one state: `max` refuses the next, whatever its place.
        import(&good, PFSYNC_SI_IOCTL).unwrap();
        let mut other = image(wire_key(AF_INET, 3, 0), wire_key(AF_INET, 4, 0), 6);
        other.id = htonl(9).into();
        assert_eq!(import(&other, PFSYNC_SI_IOCTL), nomem);
        assert_eq!((rules[1].states_cur(), PF_STATUS.states()), (1, 1));
        // The interface is the first state's.
        assert!(has_kif(b"em7"));
        // Of the default rule, it has a place, and without the flag that sets them its
        // priorities are nobody's; the state's own image again has none, by its keys or, with
        // others, by its id.
        other.rule = htonl(u32::MAX);
        (other.state_flags, other.set_prio) = (htons(0x0008), [255, 8]);
        import(&other, PFSYNC_SI_IOCTL).unwrap();
        let dflt = PF_DEFAULT_RULE.get().unwrap();
        let (cur, out) = (dflt.states_cur(), nouts());
        let mut same_keys = good;
        (same_keys.rule, same_keys.id) = (htonl(u32::MAX), 10);
        let mut same_id = image(wire_key(AF_INET, 5, 0), wire_key(AF_INET, 6, 0), 6);
        same_id.rule = htonl(u32::MAX);
        for sp in [&same_keys, &same_id] {
            assert_eq!(import(sp, PFSYNC_SI_IOCTL), Err(Errno::EEXIST));
            assert_eq!((dflt.states_cur(), nouts()), (cur, out));
            assert_eq!((rules[1].states_cur(), PF_STATUS.states()), (1, 2));
        }
        teststate::end_all();
        assert_eq!((nouts(), PFI_KIF_PL.nout()), (start, kifs));
        main_rules(&[]);
    }

    #[test]
    #[ignore = "needs OPENBSD_SRC (just test-ref)"]
    fn the_import_flags_match_the_c_header() {
        let defs = crate::reftest::defines("sys/net/if_pfsync.h");
        let ours = crate::reftest::assert_defines!(defs;
            PFSYNC_SI_IOCTL, PFSYNC_SI_CKSUM, PFSYNC_SI_ACK, PFSYNC_SI_PFSYNC,
        );
        crate::reftest::assert_complete(&defs, "PFSYNC_SI_", &ours);
    }

    /// The line about an interface there is no memory for prints the image's name to its NUL
    /// or its sixteenth byte, never past (OPENBSD_BUGS 655).
    #[test]
    fn an_unknown_interface_is_named_to_its_field_s_end() {
        let _t = teststate::setup();
        pf_default_rule_init(&mut pf_lock()).unwrap();
        let k = wire_key(AF_INET, 1, 0);
        let debug = PF_STATUS.debug.get();
        PF_STATUS.debug.set(LOG_NOTICE as u32);
        for (ifname, shown) in [
            (*b"abcdefghijklmnop", "abcdefghijklmnop"),
            (*b"em9\0junk\0\0\0\0\0\0\0\0", "em9"),
        ] {
            let mut sp = image(k, k, 6);
            sp.ifname = ifname;
            fail_pool("pfikif", 1);
            assert_eq!(import(&sp, PFSYNC_SI_IOCTL), Err(Errno::EINVAL));
            let line = std::format!("<5>pf: pf_state_import: unknown interface: {shown}\n");
            assert_eq!(printf_count_here(&line), 1, "{shown}");
        }
        PF_STATUS.debug.set(debug);
    }
}
/* </TESTS> */
