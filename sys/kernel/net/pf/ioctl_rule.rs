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
 * Copyright (c) 2002 - 2018 Henning Brauer <henning@openbsd.org>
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
//! pf's rules between `/dev/pf` and their ruleset (`pf_ioctl.c`, N8.5h): a rule of userland
//! checked and copied in, given the interfaces, tables, addresses and anchor it names, and
//! copied out again; a ruleset's transaction (begin, roll back, commit) with the checksum of
//! the main one; and the transactions of the device's openers, the walks of `DIOCGETRULE`.
//!
//! A rule on its way in is a [`PfRuleNew`], which nothing shares: dropping it gives back all
//! that [`pf_rule_copyin`] took. [`pf_rule_setup`] makes a [`PfRuleRef`] of it, and from there
//! `pf_rm_rule` alone gives back what the rule took (`net::pf::rule`).
//!
//! Lock order: [`PF_IOCTL`], then the net lock, then `PF_LOCK`.
//!
//! Upstream: sys/net/pf_ioctl.c @ 3ce1f3f79392
//! LZ: sys/net/pf_ioctl.rs@e8249449d905
//!
//! ## Deviations
//! - A rule refused after its tags were found gives them back (`docs/OPENBSD_BUGS.md` 834). The
//!   C keeps the reference, and the tag's id with it, for ever.
//! - A ruleset is open while [`pf_begin_rules`] empties it, so it stays on the trees when its
//!   last rule called an anchor under it (`docs/OPENBSD_BUGS.md` 657). The C frees it and
//!   goes on.
//! - A rule copied out carries no kernel address: the high halves of a skip step and of an
//!   interface operand's count, where the C leaves its pointers', are the number's own
//!   (`docs/OPENBSD_BUGS.md` 838).
//! - A transaction on the main ruleset starts with none of the limiters and queues of one that
//!   nobody ended (decision 68, `docs/OPENBSD_BUGS.md` 836). The C empties the rules alone, and
//!   the new load meets the rest.
//! - The `nat` and `rdr` addresses of an `af-to` rule are set up in the family it translates to
//!   (`docs/OPENBSD_BUGS.md` 952). The C sets them up in the packet's, and an interface's first
//!   address, `(em0:0)`, is then none.
//! - Kept as the C (`docs/OPENBSD_BUGS.md` 837): the checksum takes the id of a rule's route
//!   label with its name.
//! - Kept as the C: a rule's queue ids are counted when it names them and never given back
//!   (the C's `pf_qid_unref` has no caller, so it is not here).
//!
//! ## Redesign
//! - The C fills an item of the rules' pool in steps, sharing it at the last. A kernel rule is
//!   made whole, so the steps work on its wire image, off the stack, and the item is taken when
//!   everything it names is there. The pool has no hard limit: taking it last changes no errno.
//! - A setup that fails half way still makes the rule, for `pf_rm_rule` to give back what it
//!   has, as the C.
//! - The tag references a new rule holds are values ([`TagHold`]) that give themselves back.
//! - `pf_validate_range` takes the ports in host order; its callers know which theirs are.
//! - `struct pf_trans`, a type tag over a union, is an enum in its list's node; its drop is
//!   `pf_free_trans` with `pf_cleanup_tgetrule`, and an unknown type cannot exist. The rule a
//!   walk goes on from is a handle, so it is never freed memory; that one and the anchor's
//!   have their types erased, or the pinned items' types would pin the node with them.
//! - `pfioctl_rw`, the list, the counts and the next ticket are one [`PF_IOCTL`]: the lock owns
//!   what it guards.

use core::sync::atomic::Ordering;

use ::crypto::hash::md5::Md5Ctx;
use hal::mem::malloc::{M_WAITOK, MBox};
use hal::mem::pool::{AnyArc, PR_WAITOK, PoolArc};
use hal::sync::netlock::NetHeld;
use hal::sync::rwlock::Rwlocked;
use libkern::string::strlcpy::strlcpy;
use sysdefs::base::endian::ntohs;
use sysdefs::base::errno::Errno;
use sysdefs::base::types::{Pid, SaFamily, Uid};
use sysdefs::net::if_::IFQ_MAXPRIO;
use sysdefs::net::pfvar::{
    PF_ADDR_ADDRMASK, PF_ADDR_DYNIFTL, PF_ADDR_RTLABEL, PF_ADDR_TABLE, PF_ANCHOR_STACK_MAX,
    PF_LIMITER_BLOCK, PF_LIMITER_NOMATCH, PF_MD5_DIGEST_LENGTH, PF_OP_IRG, PF_OP_RRG, PF_OP_XRG,
    PF_OPTIMIZER_TABLE_PFX, PF_TAG_NAME_SIZE, PF_THRESHOLD_MULT, PFI_KIF_REF_RULE,
    PFR_TFLAG_ACTIVE, PFRULE_AFTO, PFSTATE_SETPRIO, PfAddrWrapWire, PfPoolWire, PfRuleAddrWire,
    PfRuleWire, PfThreshold, PfiocRule,
};
use sysdefs::net::socket::{AF_INET, AF_INET6, RT_TABLEID_MAX};

use crate::assert::{kassert, kpanic};
use crate::fs::spec::{CLONE_MAPSZ, CLONE_SHIFT};
use crate::net::pf::ioctl_limit::{
    main_ruleset, pf_sourcelim_check, pf_sourcelim_commit, pf_sourcelim_rollback,
    pf_statelim_commit, pf_statelim_rollback,
};
use crate::net::pf::ioctl_queue::{pf_commit_queues, pf_free_queues};
use crate::net::pf::pf_if::{
    PfiKifNew, pfi_dynaddr_copyout, pfi_dynaddr_setup, pfi_kif_alloc, pfi_kif_insert, pfi_kif_ref,
};
use crate::net::pf::pf_ioctl::PfTransSet;
use crate::net::pf::pf_ruleset::{
    PfAnchorCall, pf_anchor_copyout, pf_anchor_setup, pf_find_or_create_ruleset, pf_find_ruleset,
    pf_remove_if_empty_ruleset,
};
use crate::net::pf::pf_table_ioctl::pfr_attach_table;
use crate::net::pf::pfvar::{
    M_PF, PF_QUEUES_INACTIVE, PF_RULE_PL, PF_STATUS, PfAddrHandle, PfAnchor, PfAnchorRef, PfName,
    PfPool, PfRule, PfRuleHandles, PfRuleRef, PfRuleset, PfiKifRef, cstr, pf_rule_link,
};
use crate::net::pf::pfvar_priv::PfWrite;
use crate::net::pf::rule::{pf_calc_skip_steps, pf_rm_rule, pf_tbladdr_copyout, pf_tbladdr_setup};
use crate::net::pf::tag::{pf_qname2qid, pf_tag_unref, pf_tagname2tag};
use crate::net::route::{rtlabel_id2name, rtlabel_name2id};
use crate::net::rtable::rtable_exists;

/// `M_TEMP` (`<sys/malloc.h>`): a new rule's image.
const M_TEMP: i32 = 127;
/// `PF_ANCHOR_STACK_MAX * 8`: the transactions one opener may have.
const PF_TRANS_MAX: u32 = PF_ANCHOR_STACK_MAX as u32 * 8;

/// One reference to a tag, given back with it unless [`TagHold::into_id`] takes it out. 0 is no
/// tag.
struct TagHold(u16);

impl TagHold {
    /// The tag `name`, made when there is none, no reference for an empty name; `EBUSY` when no
    /// id is left.
    fn new(name: &[u8; PF_TAG_NAME_SIZE]) -> Result<Self, Errno> {
        if name[0] == 0 {
            return Ok(Self(0));
        }
        match pf_tagname2tag(name, true) {
            0 => Err(Errno::EBUSY),
            tag => Ok(Self(tag)),
        }
    }

    /// The id, whose reference is the caller's now.
    fn into_id(mut self) -> u16 {
        core::mem::take(&mut self.0)
    }
}

impl Drop for TagHold {
    fn drop(&mut self) {
        pf_tag_unref(self.0);
    }
}

/// A rule on its way in: its image, checked, and what [`pf_rule_copyin`] took for it. Its drop
/// is `pf_rule_free`, and gives the tags back too.
pub(crate) struct PfRuleNew {
    wire: MBox<PfRuleWire>,
    kif: Option<PfiKifNew>,
    rcv_kif: Option<PfiKifNew>,
    rdr: Option<PfiKifNew>,
    nat: Option<PfiKifNew>,
    route: Option<PfiKifNew>,
    tag: TagHold,
    match_tag: TagHold,
}

impl PfRuleNew {
    /// The rule's image, the ids of its tags not in it.
    pub fn wire(&self) -> &PfRuleWire {
        &self.wire
    }

    /// `rule->cuid`, `rule->cpid`: who loads the rule.
    pub(crate) fn set_owner(&mut self, cuid: Uid, cpid: Pid) {
        self.wire.cuid = cuid;
        self.wire.cpid = cpid;
    }
}

/// An operand as userland gave it, its pointer left out.
fn rule_addr_copyin(from: &PfRuleAddrWire) -> PfRuleAddrWire {
    let mut to = *from;
    to.addr.p = 0;
    to
}

/// `pf_pool_copyin`: a pool as userland gave it, its pointers left out.
fn pf_pool_copyin(from: &PfPoolWire) -> PfPoolWire {
    let mut to = *from;
    to.kif = 0;
    to.addr.p = 0;
    to
}

/// `pf_validate_range`: whether some port can be in the range `port`, in host order, under
/// `op`; for `<>`, whether some port is not. The C answers the opposite.
fn pf_validate_range(op: u8, port: [u16; 2]) -> bool {
    let [a, b] = port;
    match op {
        PF_OP_RRG | PF_OP_XRG => a <= b,
        PF_OP_IRG => a < b,
        _ => true,
    }
}

/// `pf_chk_limiter_action`: whether pf knows `action`. The C answers the opposite.
fn pf_chk_limiter_action(action: i32) -> bool {
    matches!(action, PF_LIMITER_NOMATCH | PF_LIMITER_BLOCK)
}

/// The kif a rule names, made beside the tree; none for no name. May sleep.
fn kif_alloc(name: &[u8]) -> Result<Option<PfiKifNew>, Errno> {
    if name[0] == 0 {
        return Ok(None);
    }
    let kif = pfi_kif_alloc(name, PR_WAITOK).ok_or(Errno::ENOMEM)?;
    Ok(Some(kif))
}

/// `pf_rule_copyin`: the rule `from` of userland, checked, with its interfaces, its queues' ids
/// and its tags. What the kernel alone writes in a rule is zero, whatever `from` says. The
/// errors are the C's, and so is their order. May sleep; no lock is held.
pub(crate) fn pf_rule_copyin(from: &PfRuleWire) -> Result<PfRuleNew, Errno> {
    let prio = from.set_prio.map(u32::from);
    if from.scrub_flags & PFSTATE_SETPRIO != 0 && prio.iter().any(|&p| p > IFQ_MAXPRIO) {
        return Err(Errno::EINVAL);
    }

    let mut new = PfRuleNew {
        wire: MBox::new(M_TEMP, M_WAITOK, PfRuleWire::zeroed()).ok_or(Errno::ENOMEM)?,
        kif: None,
        rcv_kif: None,
        rdr: None,
        nat: None,
        route: None,
        tag: TagHold(0),
        match_tag: TagHold(0),
    };
    let to = &mut *new.wire;

    to.src = rule_addr_copyin(&from.src);
    to.dst = rule_addr_copyin(&from.dst);
    for a in [&to.src, &to.dst] {
        if !pf_validate_range(a.port_op, a.port.map(ntohs)) {
            return Err(Errno::EINVAL);
        }
    }

    to.label = *PfName::new(&from.label)?.array();
    to.ifname = *PfName::new(&from.ifname)?.array();
    to.rcv_ifname = *PfName::new(&from.rcv_ifname)?.array();
    to.qname = *PfName::new(&from.qname)?.array();
    to.pqname = *PfName::new(&from.pqname)?.array();
    to.tagname = *PfName::new(&from.tagname)?.array();
    to.match_tagname = *PfName::new(&from.match_tagname)?.array();
    to.overload_tblname = *PfName::new(&from.overload_tblname)?.array();

    to.nat = pf_pool_copyin(&from.nat);
    to.rdr = pf_pool_copyin(&from.rdr);
    to.route = pf_pool_copyin(&from.route);
    if !pf_validate_range(to.rdr.port_op, to.rdr.proxy_port) {
        return Err(Errno::EINVAL);
    }

    new.kif = kif_alloc(&to.ifname)?;
    new.rcv_kif = kif_alloc(&to.rcv_ifname)?;
    new.rdr = kif_alloc(&to.rdr.ifname)?;
    new.nat = kif_alloc(&to.nat.ifname)?;
    new.route = kif_alloc(&to.route.ifname)?;

    to.os_fingerprint = from.os_fingerprint;
    to.rtableid = from.rtableid;
    if u32::try_from(to.rtableid).is_ok_and(|id| !rtable_exists(id)) {
        return Err(Errno::EBUSY);
    }
    to.onrdomain = from.onrdomain;
    if to.onrdomain != -1 && !u32::try_from(to.onrdomain).is_ok_and(|d| d <= RT_TABLEID_MAX) {
        return Err(Errno::EINVAL);
    }

    to.timeout = from.timeout;
    to.states_tot = from.states_tot;
    to.max_states = from.max_states;
    to.max_src_nodes = from.max_src_nodes;
    to.max_src_states = from.max_src_states;
    to.max_src_conn = from.max_src_conn;
    to.max_src_conn_rate = from.max_src_conn_rate;
    // The ioctl's numbers: the rule's own cells start from them (`PfRule::new`).
    to.pktrate = PfThreshold {
        limit: from.pktrate.limit,
        seconds: from.pktrate.seconds,
        count: 0,
        last: 0,
    };

    if to.qname[0] != 0 {
        to.qid = qid(&to.qname)?;
        to.pqid = if to.pqname[0] != 0 {
            qid(&to.pqname)?
        } else {
            to.qid
        };
    }
    to.rt_listid = from.rt_listid;
    to.prob = from.prob;
    to.return_icmp = from.return_icmp;
    to.return_icmp6 = from.return_icmp6;
    to.max_mss = from.max_mss;
    new.tag = TagHold::new(&to.tagname)?;
    new.match_tag = TagHold::new(&to.match_tagname)?;
    to.scrub_flags = from.scrub_flags;
    to.delay = from.delay;
    to.uid = from.uid;
    to.gid = from.gid;
    to.rule_flag = from.rule_flag;
    to.action = from.action;
    to.direction = from.direction;
    to.log = from.log;
    // pflog(4) is always there.
    to.logif = if from.log != 0 { from.logif } else { 0 };
    to.quick = from.quick;
    to.ifnot = from.ifnot;
    to.rcvifnot = from.rcvifnot;
    to.match_tag_not = from.match_tag_not;
    to.keep_state = from.keep_state;
    to.af = from.af;
    to.naf = from.naf;
    to.proto = from.proto;
    to.type_ = from.type_;
    to.code = from.code;
    to.flags = from.flags;
    to.flagset = from.flagset;
    to.min_ttl = from.min_ttl;
    to.allow_opts = from.allow_opts;
    to.rt = from.rt;
    to.return_ttl = from.return_ttl;
    to.tos = from.tos;
    to.set_tos = from.set_tos;
    to.flush = from.flush;
    to.divert = from.divert;
    to.prio = from.prio;
    to.set_prio = from.set_prio;
    to.statelim = from.statelim;
    to.sourcelim = from.sourcelim;
    // `anchor_relative` and `anchor_wildcard`, which the C copies too, are the setup's.

    if [to.statelim, to.sourcelim]
        .iter()
        .any(|l| !pf_chk_limiter_action(l.limiter_action))
    {
        return Err(Errno::EINVAL);
    }
    Ok(new)
}

/// The id of the queue `name`, `EBUSY` when no queue has it.
fn qid(name: &[u8; PF_TAG_NAME_SIZE]) -> Result<u32, Errno> {
    match pf_qname2qid(name, false) {
        0 => Err(Errno::EBUSY),
        id => Ok(u32::from(id)),
    }
}

/// `pf_rule_checkaf`: `EPFNOSUPPORT` for a family pf does not know, and for `af-to` but from
/// one family to the other.
pub(crate) fn pf_rule_checkaf(r: &PfRuleWire) -> Result<(), Errno> {
    let naf = match r.af {
        _ if r.rule_flag & PFRULE_AFTO == 0 => 0,
        AF_INET => AF_INET6,
        AF_INET6 => AF_INET,
        _ => return Err(Errno::EPFNOSUPPORT),
    };
    if !matches!(r.af, 0 | AF_INET | AF_INET6) || r.naf != naf {
        return Err(Errno::EPFNOSUPPORT);
    }
    Ok(())
}

/// `pf_kif_setup`: the interface of `kif`'s name, `kif` itself when it is new, counted as a
/// rule's.
pub(crate) fn pf_kif_setup(w: &mut PfWrite, kif: Option<PfiKifNew>) -> Option<PfiKifRef> {
    let kif = pfi_kif_insert(w, kif?);
    pfi_kif_ref(w, &kif, PFI_KIF_REF_RULE);
    Some(kif)
}

/// `pf_rtlabel_add`: the operand `aw` names a route label by its id from here on, one more
/// reference to it. `EINVAL`, and the id 0, for an empty name or no memory.
fn pf_rtlabel_add(aw: &mut PfAddrWrapWire) -> Result<(), Errno> {
    if aw.type_ != PF_ADDR_RTLABEL {
        return Ok(());
    }
    let id = rtlabel_name2id(aw.v.rtlabelname());
    aw.v.set_rtlabel(u32::from(id));
    if id == 0 { Err(Errno::EINVAL) } else { Ok(()) }
}

/// `pf_rtlabel_copyout`: the name of the route label `aw` names by its id, `?` for one that is
/// not there.
fn pf_rtlabel_copyout(aw: &mut PfAddrWrapWire) {
    if aw.type_ != PF_ADDR_RTLABEL || aw.v.rtlabel() == 0 {
        return;
    }
    // An id: `rtlabel_name2id`'s, 16 bits.
    let id = aw.v.rtlabel() as u16;
    if rtlabel_id2name(id, aw.v.rtlabelname_mut()).is_none() {
        strlcpy(aw.v.rtlabelname_mut(), b"?");
    }
}

/// `pf_addr_setup`: what the operand `aw` of a rule of the ruleset `rs` names: a dynamic
/// address, a table, or a route label, whose id goes in `aw`. `EINVAL` when it cannot be had.
fn pf_addr_setup(
    w: &mut PfWrite,
    net: &NetHeld<'_>,
    rs: &PfAnchorRef,
    aw: &mut PfAddrWrapWire,
    af: SaFamily,
) -> Result<PfAddrHandle, Errno> {
    let h = match aw.type_ {
        PF_ADDR_DYNIFTL => pfi_dynaddr_setup(w, net, aw, af, PR_WAITOK),
        PF_ADDR_TABLE => pf_tbladdr_setup(w, rs, aw, PR_WAITOK),
        _ => Some(PfAddrHandle::None),
    };
    pf_rtlabel_add(aw)?;
    h.ok_or(Errno::EINVAL)
}

/// `pf_addr_copyout`: what userland reads of the object `h` that the operand `aw` names: how
/// many addresses it has, or the route label's name.
fn pf_addr_copyout(w: &PfWrite, h: &PfAddrHandle, aw: &mut PfAddrWrapWire) {
    pfi_dynaddr_copyout(w, h, aw);
    pf_tbladdr_copyout(h, aw);
    pf_rtlabel_copyout(aw);
}

/// A new rule's pool: `addr` and `kif` as they were set up, and the place its picks start from,
/// which userland gave.
fn pool_new(w: &PfWrite, p: &PfPoolWire, addr: PfAddrHandle, kif: Option<PfiKifRef>) -> PfPool {
    let pool = PfPool::new(addr, kif, p.weight);
    let run = pool.run.get(&**w);
    run.counter.set(p.counter);
    run.tblidx.set(p.tblidx);
    run.states.set(p.states);
    run.curweight.set(p.curweight);
    pool
}

/// The part `DIOCADDRULE` and `DIOCCHANGERULE` share: `new` as a rule of the ruleset `rs`, on no
/// queue yet, with its interfaces, its overload table, its addresses and its call of the anchor
/// `anchor_call`. Everything is tried, as the C does, and one failure is `EINVAL`: what the rule
/// took goes back. May sleep with the locks held.
pub(crate) fn pf_rule_setup(
    w: &mut PfWrite,
    net: &NetHeld<'_>,
    rs: &PfAnchorRef,
    new: PfRuleNew,
    anchor_call: &[u8],
) -> Result<PfRuleRef, Errno> {
    let mut wire = new.wire;
    let mut error = Ok(());

    let kif = pf_kif_setup(w, new.kif);
    let rcv_kif = pf_kif_setup(w, new.rcv_kif);
    let rdr_kif = pf_kif_setup(w, new.rdr);
    let nat_kif = pf_kif_setup(w, new.nat);
    let route_kif = pf_kif_setup(w, new.route);

    let mut overload_tbl = None;
    if wire.overload_tblname[0] != 0 {
        overload_tbl = pfr_attach_table(w, rs, &wire.overload_tblname, PR_WAITOK);
        match &overload_tbl {
            Some(t) => t.pfrkt_flags.set(t.pfrkt_flags.get() | PFR_TFLAG_ACTIVE),
            None => error = Err(Errno::EINVAL),
        }
    }

    let af = wire.af;
    // The addresses `af-to` translates to are of the other family (`pf_rule_checkaf`: `naf` is
    // of no other rule). The route is of the packet's own.
    let naf = if wire.naf == 0 { af } else { wire.naf };
    let mut addr = |w: &mut PfWrite, aw: &mut PfAddrWrapWire, af| {
        pf_addr_setup(w, net, rs, aw, af).unwrap_or_else(|e| {
            error = Err(e);
            PfAddrHandle::None
        })
    };
    let src = addr(w, &mut wire.src.addr, af);
    let dst = addr(w, &mut wire.dst.addr, af);
    let rdr = addr(w, &mut wire.rdr.addr, naf);
    let nat = addr(w, &mut wire.nat.addr, naf);
    let route = addr(w, &mut wire.route.addr, af);
    let call = pf_anchor_setup(w, rs, anchor_call).unwrap_or_else(|e| {
        error = Err(e);
        PfAnchorCall {
            anchor: None,
            relative: 0,
            wildcard: 0,
        }
    });

    wire.anchor_relative = call.relative;
    wire.anchor_wildcard = call.wildcard;
    wire.tag = new.tag.into_id();
    wire.match_tag = new.match_tag.into_id();
    let handles = PfRuleHandles {
        src,
        dst,
        rdr: pool_new(w, &wire.rdr, rdr, rdr_kif),
        nat: pool_new(w, &wire.nat, nat, nat_kif),
        route: pool_new(w, &wire.route, route, route_kif),
        kif,
        rcv_kif,
        anchor: call.anchor,
        overload_tbl,
    };
    // The pool has no limit and may sleep: it gives an item, or was never made.
    let Some(rule) = PF_RULE_PL.get_homed(PR_WAITOK, || PfRule::new(*wire, handles)) else {
        kpanic(format_args!("pf: no pool of rules"));
    };
    let run = rule.run.get(&**w);
    run.states_tot.set(rule.wire.states_tot);

    if let Err(e) = error {
        pf_rm_rule(w, None, &rule);
        return Err(e);
    }
    Ok(rule)
}

/// The end of `DIOCADDRULE`: `rule` is the last of the inactive rules of `rs`, numbered after
/// the one before it.
pub(crate) fn pf_rule_append(w: &mut PfWrite, rs: &PfAnchorRef, rule: &PfRuleRef) {
    let inactive = &rs.ruleset.rules.get(&**w).inactive;
    let q = &rs.ruleset.queues[usize::from(inactive.ptr.get())];
    let nr = q.last(&**w).map_or(0, |tail| tail.nr.get().wrapping_add(1));
    rule.nr.set(nr);
    inactive.rcount.set(inactive.rcount.get() + 1);
    pf_rule_link(w, q, rule);
}

/// `DIOCGETRULE`'s answer: `rule`, of the ruleset `rs`, as userland reads it, in `pr`, with its
/// number and its call of an anchor; then its counters zeroed when `clear`. `EBUSY` when the
/// anchor is not where the rule's `../` say.
pub(crate) fn pf_rule_copyout(
    w: &PfWrite,
    rs: &PfAnchor,
    rule: &PfRule,
    clear: bool,
    pr: &mut PfiocRule,
) -> Result<(), Errno> {
    let run = rule.run.get(&**w);
    let to = &mut pr.rule;
    // No pointer is in the image: a kernel rule keeps its handles beside it.
    *to = rule.wire;
    to.rule_flag = rule.rule_flag.load(Ordering::Relaxed);
    to.exptime = rule.exptime.get();
    to.nr = rule.nr.get();
    to.evaluations = run.evaluations.get();
    to.packets = [rule.packets[0].get(), rule.packets[1].get()];
    to.bytes = [rule.bytes[0].get(), rule.bytes[1].get()];
    to.states_cur = rule.states_cur();
    to.states_tot = run.states_tot.get();
    to.src_nodes = run.src_nodes.get();
    // The limit the rule runs with, which is not the one given when that wrapped.
    to.pktrate.limit = rule.pktrate.limit.get() / PF_THRESHOLD_MULT;
    to.pktrate.count = rule.pktrate.count.get();
    to.pktrate.last = rule.pktrate.last.get();
    for (p, pool) in [
        (&mut to.rdr, &rule.rdr),
        (&mut to.nat, &rule.nat),
        (&mut to.route, &rule.route),
    ] {
        let run = pool.run.get(&**w);
        p.counter = run.counter.get();
        p.tblidx = run.tblidx.get();
        p.states = run.states.get();
        p.curweight = run.curweight.get();
        p.weight = run.weight.get();
    }

    pf_anchor_copyout(rs, rule, &mut pr.anchor_call)?;

    pf_addr_copyout(w, &rule.src, &mut to.src.addr);
    pf_addr_copyout(w, &rule.dst, &mut to.dst.addr);
    pf_addr_copyout(w, &rule.rdr.addr, &mut to.rdr.addr);
    pf_addr_copyout(w, &rule.nat.addr, &mut to.nat.addr);
    pf_addr_copyout(w, &rule.route.addr, &mut to.route.addr);
    for (to, step) in to.skip.iter_mut().zip(&rule.skip) {
        let nr = step.get(&**w).as_ref().map_or(u32::MAX, |r| r.nr.get());
        *to = u64::from(nr);
    }

    if clear {
        run.evaluations.set(0);
        for c in rule.packets.iter().chain(&rule.bytes) {
            c.set(0);
        }
        run.states_tot.set(0);
    }
    pr.nr = rule.nr.get();
    Ok(())
}

/// Takes every rule off the queue `i` of `rs`.
fn empty_queue(w: &mut PfWrite, rs: &PfAnchorRef, i: u8) {
    let q = &rs.ruleset.queues[usize::from(i)];
    while let Some(rule) = q.first(&**w) {
        let Some(rule) = PoolArc::from_ref(rule) else {
            kpanic(format_args!("pf: a rule not in its pool"));
        };
        pf_rm_rule(w, Some(q), &rule);
    }
}

/// `pf_begin_rules`: opens a transaction on the ruleset at `anchor`, made when there is none, its
/// inactive rules emptied; its ticket. `EINVAL` for a path that cannot be. On the main ruleset it
/// forgets the limiters and the queues of a transaction nobody ended, as its rollback does.
pub(crate) fn pf_begin_rules(
    w: &mut PfWrite,
    net: &NetHeld<'_>,
    anchor: &[u8],
) -> Result<u32, Errno> {
    let rs = pf_find_or_create_ruleset(w, anchor).ok_or(Errno::EINVAL)?;
    let inactive = &rs.ruleset.rules.get(&**w).inactive;
    // First, so that the last rule cannot take the ruleset off the trees with it.
    inactive.open.set(1);
    let ptr = inactive.ptr.get();
    empty_queue(w, &rs, ptr);
    let inactive = &rs.ruleset.rules.get(&**w).inactive;
    inactive.rcount.set(0);
    inactive.version.set(inactive.version.get().wrapping_add(1));
    let version = inactive.version.get();
    if PoolArc::ptr_eq(&rs, main_ruleset()) {
        forget_main(w, net);
    }
    Ok(version)
}

/// The limiters and the queues of the main ruleset's transaction are forgotten.
fn forget_main(w: &mut PfWrite, net: &NetHeld<'_>) {
    pf_statelim_rollback(w, net);
    pf_sourcelim_rollback(w, net);
    pf_free_queues(w, &PF_QUEUES_INACTIVE);
}

/// The ruleset at `anchor`, when `version` is the ticket of its open transaction.
fn open_ruleset(w: &PfWrite, version: u32, anchor: &[u8]) -> Option<PfAnchorRef> {
    let rs = pf_find_ruleset(w, anchor)?;
    let inactive = &rs.ruleset.rules.get(&**w).inactive;
    let ours = inactive.open.get() != 0 && inactive.version.get() == version;
    ours.then_some(rs)
}

/// `pf_rollback_rules`: ends the transaction `version` of the ruleset at `anchor`, its rules
/// gone, and for the main one its limiters and queues. Nothing for a ticket that is not the
/// open transaction's.
pub(crate) fn pf_rollback_rules(w: &mut PfWrite, net: &NetHeld<'_>, version: u32, anchor: &[u8]) {
    let Some(rs) = open_ruleset(w, version, anchor) else {
        return;
    };
    let ptr = rs.ruleset.rules.get(&**w).inactive.ptr.get();
    empty_queue(w, &rs, ptr);
    let inactive = &rs.ruleset.rules.get(&**w).inactive;
    inactive.rcount.set(0);
    inactive.open.set(0);

    // The limiters and the queues are the main ruleset's.
    if cstr(anchor).is_empty() {
        forget_main(w, net);
    }
}

/// `pf_commit_rules`: the inactive rules of the ruleset at `anchor` are the active ones, and the
/// old ones go; for the main ruleset the limiters and the queues follow. `EBUSY` when `version`
/// is not the ticket of its open transaction, and when a source limiter in use would change,
/// with nothing done; an error of the queues leaves the rules and the limiters committed.
pub(crate) fn pf_commit_rules(
    w: &mut PfWrite,
    net: &NetHeld<'_>,
    version: u32,
    anchor: &[u8],
) -> Result<(), Errno> {
    let rs = open_ruleset(w, version, anchor).ok_or(Errno::EBUSY)?;
    if PoolArc::ptr_eq(&rs, main_ruleset()) {
        pf_sourcelim_check(w, net)?;
        pf_calc_chksum(w, &rs.ruleset);
    }

    let rules = rs.ruleset.rules.get(&**w);
    let (active, inactive) = (&rules.active, &rules.inactive);
    active.ptr.swap(&inactive.ptr);
    active.rcount.set(inactive.rcount.get());
    active.version.set(inactive.version.get());
    let (new, old) = (active.ptr.get(), inactive.ptr.get());
    pf_calc_skip_steps(w, &rs.ruleset.queues[usize::from(new)]);

    empty_queue(w, &rs, old);
    let inactive = &rs.ruleset.rules.get(&**w).inactive;
    inactive.rcount.set(0);
    inactive.open.set(0);
    pf_remove_if_empty_ruleset(w, rs);

    // The limiters and the queues are the main ruleset's.
    if !cstr(anchor).is_empty() {
        return Ok(());
    }
    pf_statelim_commit(w, net);
    pf_sourcelim_commit(w, net);
    pf_commit_queues(w)
}

/// `pf_hash_rule_addr`: the bytes of an operand that `pfsync(4)`'s peers must have alike.
fn pf_hash_rule_addr(ctx: &mut Md5Ctx, a: &PfRuleAddrWire) {
    let aw = &a.addr;
    ctx.update(&[aw.type_]);
    match aw.type_ {
        PF_ADDR_DYNIFTL => {
            ctx.update(aw.v.ifname());
            ctx.update(&[aw.iflags]);
        }
        PF_ADDR_TABLE => {
            // pfctl's own tables have another name in each load.
            if !aw.v.tblname().starts_with(PF_OPTIMIZER_TABLE_PFX) {
                ctx.update(aw.v.tblname());
            }
        }
        PF_ADDR_ADDRMASK => {
            ctx.update(&aw.v.addr().addr8);
            ctx.update(&aw.v.mask().addr8);
        }
        PF_ADDR_RTLABEL => ctx.update(aw.v.rtlabelname()),
        _ => {}
    }
    for port in a.port {
        ctx.update(&port.to_ne_bytes());
    }
    ctx.update(&[a.neg, a.port_op]);
}

/// `pf_hash_rule`: the bytes of a rule that `pfsync(4)`'s peers must have alike, in the order
/// every OpenBSD hashes them.
fn pf_hash_rule(ctx: &mut Md5Ctx, rule: &PfRule) {
    let r = &rule.wire;
    pf_hash_rule_addr(ctx, &r.src);
    pf_hash_rule_addr(ctx, &r.dst);
    ctx.update(cstr(&r.label));
    ctx.update(cstr(&r.ifname));
    ctx.update(cstr(&r.rcv_ifname));
    ctx.update(cstr(&r.match_tagname));
    ctx.update(&r.match_tag.to_be_bytes());
    ctx.update(&r.os_fingerprint.to_be_bytes());
    ctx.update(&r.prob.to_be_bytes());
    for uid in r.uid.uid {
        ctx.update(&uid.to_be_bytes());
    }
    ctx.update(&[r.uid.op]);
    for gid in r.gid.gid {
        ctx.update(&gid.to_be_bytes());
    }
    ctx.update(&[r.gid.op]);
    ctx.update(&rule.rule_flag.load(Ordering::Relaxed).to_be_bytes());
    ctx.update(&[r.action, r.direction, r.af, r.quick, r.ifnot, r.rcvifnot]);
    ctx.update(&[r.match_tag_not, r.keep_state, r.proto]);
    ctx.update(&r.type_.to_ne_bytes());
    ctx.update(&r.code.to_ne_bytes());
    ctx.update(&[r.flags, r.flagset, r.allow_opts, r.rt, r.tos]);
}

/// `pf_calc_chksum`: the MD5 of the inactive rules of `rs` is pf's checksum (`pfctl -s info -v`),
/// by which pfsync's peers know they have the same rules.
fn pf_calc_chksum(w: &PfWrite, rs: &PfRuleset) {
    let mut ctx = Md5Ctx::new();
    let inactive = &rs.rules.get(&**w).inactive;
    for rule in rs.queues[usize::from(inactive.ptr.get())].iter(&**w) {
        pf_hash_rule(&mut ctx, rule);
    }
    let mut digest = [0; PF_MD5_DIGEST_LENGTH];
    ctx.finalize(&mut digest);
    PF_STATUS.pf_chksum.set(digest);
}

/// What a transaction of `/dev/pf` is (`pft_type` and the union it tells apart).
pub(crate) enum PfTransKind {
    /// `PF_TRANS_GETRULE`.
    GetRule(PfRuleWalk),
}

/// A walk of `DIOCGETRULE` over the active rules of a ruleset. Its handles have their types
/// erased: a typed one of a pinned item would pin the transaction it is in, which its list
/// (`MBox`es, each owning the next) has to change.
pub(crate) struct PfRuleWalk {
    /// `pftgr_anchor`: whose rules, the main ruleset's anchor included.
    anchor: AnyArc,
    /// `pftgr_version`: `rules.active.version` when the walk began.
    version: u32,
    /// `pftgr_rule`: the rule the next call answers; `None` after the last one.
    rule: Option<AnyArc>,
}

impl PfRuleWalk {
    /// `pf_init_tgetrule`: a walk of the rules of `anchor`, of the version `version`, from
    /// `rule` on.
    pub fn new(anchor: PfAnchorRef, version: u32, rule: Option<PfRuleRef>) -> Self {
        Self {
            anchor: PoolArc::erase(anchor),
            version,
            rule: rule.map(PoolArc::erase),
        }
    }

    /// The anchor whose rules these are.
    pub fn anchor(&self) -> &PfAnchor {
        match self.anchor.downcast_ref() {
            Some(anchor) => anchor,
            None => kpanic(format_args!("pf: a walk of no anchor")),
        }
    }

    /// The version of the rules when the walk began.
    pub fn version(&self) -> u32 {
        self.version
    }

    /// The rule the next call answers.
    pub fn rule(&self) -> Option<&PfRule> {
        self.rule.as_ref()?.downcast_ref()
    }

    /// The walk goes on from `rule`.
    pub(crate) fn set_rule(&mut self, rule: Option<PfRuleRef>) {
        self.rule = rule.map(PoolArc::erase);
    }
}

/// `struct pf_trans`. Its drop is `pf_free_trans`.
pub(crate) struct PfTrans {
    /// `pft_entry`.
    next: Option<MBox<PfTrans>>,
    /// `pft_unit`: the minor of the device it was opened by.
    unit: u32,
    /// `pft_ticket`.
    ticket: u64,
    /// `pft_type` and its union.
    pub kind: PfTransKind,
}

/// Transactions, the latest first. The drop takes them one by one: 512 of them do not nest.
pub(crate) struct PfTransList(Option<MBox<PfTrans>>);

impl PfTransList {
    const fn new() -> Self {
        Self(None)
    }

    fn push(&mut self, mut t: MBox<PfTrans>) {
        t.next = self.0.take();
        self.0 = Some(t);
    }

    /// Takes the first transaction `which` picks off the list, looking from the start.
    fn take(&mut self, which: impl Fn(&PfTrans) -> bool) -> Option<MBox<PfTrans>> {
        let mut p = &mut self.0;
        while p.as_ref().is_some_and(|t| !which(t)) {
            p = &mut p.as_mut()?.next;
        }
        let mut t = p.take()?;
        *p = t.next.take();
        Some(t)
    }
}

impl Drop for PfTransList {
    fn drop(&mut self) {
        while self.take(|_| true).is_some() {}
    }
}

/// What `pfioctl_rw` guards.
pub(crate) struct PfIoctl {
    /// `pf_ioctl_trans`.
    trans: PfTransList,
    /// `pf_tcount`: the transactions of each clone of the device.
    tcount: [u32; CLONE_MAPSZ * 8],
    /// `pf_open_trans`'s `ticket`: the next one.
    ticket: u64,
    /// `pf_trans_set`: the settings the next commit applies.
    pub(super) trans_set: PfTransSet,
}

/// `pfioctl_rw`, every ioctl's lock: one that changes something holds it for writing.
pub(crate) static PF_IOCTL: Rwlocked<PfIoctl> = Rwlocked::new(
    "pfioctl_rw",
    PfIoctl {
        trans: PfTransList::new(),
        tcount: [0; CLONE_MAPSZ * 8],
        ticket: 1,
        trans_set: PfTransSet::new(),
    },
);

impl PfIoctl {
    /// `pf_tcount[pf_unit2idx(unit)]`.
    fn count(&mut self, unit: u32) -> &mut u32 {
        // `spec_open_clone` gives no clone a number past its bitmap.
        let idx = (unit >> CLONE_SHIFT) as usize;
        kassert!(idx < self.tcount.len());
        &mut self.tcount[idx]
    }

    /// `pf_open_trans` with `pf_init_tgetrule`: a new transaction `kind` of the minor `unit`;
    /// its ticket. `None` when the unit has 512 open; `kind` is dropped then, its handles with
    /// it. May sleep.
    pub(crate) fn open_trans(&mut self, unit: u32, kind: PfTransKind) -> Option<u64> {
        if *self.count(unit) >= PF_TRANS_MAX {
            return None;
        }
        let ticket = self.ticket;
        let t = PfTrans {
            next: None,
            unit,
            ticket,
            kind,
        };
        self.trans.push(MBox::new(M_PF, M_WAITOK, t)?);
        self.ticket += 1;
        *self.count(unit) += 1;
        Some(ticket)
    }

    /// `pf_find_trans`: the transaction `ticket` of the minor `unit`; another unit's is not
    /// found.
    pub(crate) fn find_trans(&mut self, unit: u32, ticket: u64) -> Option<&mut PfTrans> {
        let mut p = self.trans.0.as_deref_mut();
        while let Some(t) = p {
            if t.ticket == ticket && t.unit == unit {
                return Some(t);
            }
            p = t.next.as_deref_mut();
        }
        None
    }

    /// `pf_find_trans`, then `pf_rollback_trans` (`DIOCXEND`): ends the transaction `ticket` of
    /// the minor `unit`; whether there was one.
    pub(crate) fn rollback_trans(&mut self, unit: u32, ticket: u64) -> bool {
        let ours = |t: &PfTrans| t.ticket == ticket && t.unit == unit;
        let found = self.trans.take(ours).is_some();
        if found {
            *self.count(unit) -= 1;
        }
        found
    }

    /// The transactions of the minor `unit`, off the list.
    fn take_unit(&mut self, unit: u32) -> PfTransList {
        let mut dead = PfTransList::new();
        let mut p = &mut self.trans.0;
        loop {
            if p.as_ref().is_some_and(|t| t.unit == unit) {
                if let Some(mut t) = p.take() {
                    *p = t.next.take();
                    dead.push(t);
                }
                continue;
            }
            match p {
                Some(t) => p = &mut t.next,
                None => break,
            }
        }
        *self.count(unit) = 0;
        dead
    }
}

/// `pfclose`: the transactions of the minor `unit` end with its last close, once the lock is
/// free.
pub(crate) fn pf_close_trans(unit: u32) {
    let dead = PF_IOCTL.write().take_unit(unit);
    drop(dead);
}

/// No transaction is open: those an earlier test left are forgotten, never freed (`testing.md`'s
/// reset rule: what they hold is that test's memory). The next ticket goes on.
#[cfg(test)]
pub(crate) fn pf_ioctl_test_reset() {
    let mut g = PF_IOCTL.write();
    core::mem::forget(core::mem::replace(&mut g.trans, PfTransList::new()));
    g.tcount.fill(0);
}
/* </CODE> */

/* <TESTS> */
#[cfg(test)]
mod tests {
    use std::boxed::Box;
    use std::vec::Vec;

    use hal::sync::netlock::NETLOCK;
    use hal::user::{bytes_of_mut, zeroed};
    use sysdefs::net::pfvar::{PF_PASS, PF_SKIP_DIR, PfAddr, PfiocRate, PfiocStatelim};

    use super::*;
    use crate::net::pf::ioctl_limit::pf_statelim_add;
    use crate::net::pf::pd::testpd::Rng;
    use crate::net::pf::pf_lb::{PfPoolSel, PfSns, pf_map_addr};
    use crate::net::pf::pf_ruleset::{pf_find_anchor, pf_main_ruleset};
    use crate::net::pf::pf_table::{pfr_dynaddr_update, pfr_insert_kentry};
    use crate::net::pf::pf_table_ioctl::testtable::{pf4, pf6};
    use crate::net::pf::pfvar::{PF_ANCHOR_PL, PF_ANCHORS, PFI_ADDR_PL, PFI_KIF_PL, PFR_KTABLE_PL};
    use crate::net::pf::pfvar_priv::{PF_STATELIM_LIST_INACTIVE, pf_lock, testpf};
    use crate::net::pf::rule::testrule;
    use crate::net::pf::tag::pf_tag2tagname;

    /// The rules' fixture with no anchor there; the pools' items before the test are those
    /// after it.
    struct Fix {
        out: [i64; 5],
        _setup: testrule::Setup,
    }

    fn nout() -> [i64; 5] {
        [
            PF_RULE_PL.nout(),
            PFI_KIF_PL.nout(),
            PFI_ADDR_PL.nout(),
            PFR_KTABLE_PL.nout(),
            PF_ANCHOR_PL.nout(),
        ]
        .map(|n| i64::try_from(n).unwrap())
    }

    fn setup() -> Fix {
        let setup = testrule::setup();
        pf_ioctl_test_reset();
        assert!(PF_ANCHORS.is_empty(&*pf_lock()));
        Fix {
            out: nout(),
            _setup: setup,
        }
    }

    impl Drop for Fix {
        fn drop(&mut self) {
            if !std::thread::panicking() {
                assert_eq!(nout(), self.out);
                assert!(PF_ANCHORS.is_empty(&*pf_lock()));
            }
        }
    }

    /// `f` with the network's and pf's locks.
    fn under<R>(f: impl FnOnce(&mut PfWrite, &NetHeld<'_>) -> R) -> R {
        let net = NETLOCK.write();
        let net = NetHeld::of(&net).unwrap();
        f(&mut pf_lock(), &net)
    }

    fn name<const N: usize>(s: &str) -> [u8; N] {
        let mut n = [0; N];
        n[..s.len()].copy_from_slice(s.as_bytes());
        n
    }

    /// Whether the tag `s` is there.
    fn tag_there(s: &str) -> bool {
        let id = pf_tagname2tag(&name(s), false);
        // The reference the search took.
        pf_tag_unref(id);
        id != 0
    }

    /// The operand `s` of the kind `type_`.
    fn named(type_: u8, s: &str) -> PfAddrWrapWire {
        let mut aw = PfAddrWrapWire {
            type_,
            ..PfAddrWrapWire::default()
        };
        aw.v.tblname_mut()[..s.len()].copy_from_slice(s.as_bytes());
        aw
    }

    /// `pass all`.
    fn pass() -> Box<PfRuleWire> {
        let mut r = Box::new(PfRuleWire::zeroed());
        (r.rtableid, r.onrdomain) = (-1, -1);
        r.action = PF_PASS;
        r
    }

    /// A rule that names one of everything.
    fn all() -> Box<PfRuleWire> {
        let mut r = pass();
        r.label = name("lbl");
        r.ifname = name("rif0");
        r.rcv_ifname = name("rif1");
        r.tagname = name("rt1");
        r.match_tagname = name("rt2");
        r.overload_tblname = name("over");
        r.src.addr = named(PF_ADDR_DYNIFTL, "rdyn0");
        r.dst.addr = named(PF_ADDR_TABLE, "dst");
        r.rdr.addr = named(PF_ADDR_RTLABEL, "lab1");
        r.nat.addr = named(PF_ADDR_TABLE, "nat");
        r.route.addr = named(PF_ADDR_DYNIFTL, "rdyn1");
        r.rdr.ifname = name("rif2");
        r.nat.ifname = name("rif3");
        r.route.ifname = name("rif4");
        r.nat.counter.set_addr32(0, 7);
        (r.nat.tblidx, r.nat.states) = (3, 9);
        (r.nat.curweight, r.nat.weight) = (0x1_0002, 5);
        r.route.curweight = -3;
        r.af = AF_INET;
        r.states_tot = 11;
        (r.pktrate.limit, r.pktrate.seconds) = (10, 60);
        r
    }

    /// `wire` set up as a rule of `rs`.
    fn rule_in(rs: &PfAnchorRef, wire: &PfRuleWire, call: &[u8]) -> Result<PfRuleRef, Errno> {
        let new = pf_rule_copyin(wire).unwrap();
        under(|w, net| pf_rule_setup(w, net, rs, new, call))
    }

    /// `wire` added to the transaction of `rs`.
    fn add(rs: &PfAnchorRef, wire: &PfRuleWire, call: &[u8]) {
        let r = rule_in(rs, wire, call).unwrap();
        pf_rule_append(&mut pf_lock(), rs, &r);
    }

    fn begin(anchor: &[u8]) -> (PfAnchorRef, u32) {
        under(|w, net| {
            let version = pf_begin_rules(w, net, anchor).unwrap();
            (pf_find_ruleset(w, anchor).unwrap(), version)
        })
    }

    fn commit(version: u32, anchor: &[u8]) -> Result<(), Errno> {
        under(|w, net| pf_commit_rules(w, net, version, anchor))
    }

    fn rollback(version: u32, anchor: &[u8]) {
        under(|w, net| pf_rollback_rules(w, net, version, anchor));
    }

    /// The numbers and actions of the active rules (0) or the inactive ones (1), with the
    /// count kept beside them checked.
    fn rules(rs: &PfAnchorRef, which: usize) -> Vec<(u32, u8)> {
        let w = pf_lock();
        let r = rs.ruleset.rules.get(&*w);
        let q = [&r.active, &r.inactive][which];
        let of: Vec<_> = rs.ruleset.queues[usize::from(q.ptr.get())]
            .iter(&*w)
            .map(|r| (r.nr.get(), r.wire.action))
            .collect();
        assert_eq!(usize::try_from(q.rcount.get()).unwrap(), of.len());
        of
    }

    fn copyout(rs: &PfAnchor, r: &PfRule, clear: bool) -> Result<Box<PfiocRule>, Errno> {
        let mut pr = Box::new(zeroed::<PfiocRule>());
        pf_rule_copyout(&pf_lock(), rs, r, clear, &mut pr).map(|()| pr)
    }

    /// What spoils a rule, and what for.
    type Spoil = (fn(&mut PfRuleWire), Errno);

    /// Every refusal of the copy-in, in the C's order: alone, and with all that come after it
    /// in the same rule. Nothing the rule took is left.
    #[test]
    fn a_rule_is_refused_for_the_first_thing_wrong() {
        fn port(op: u8, a: u16, b: u16) -> PfRuleAddrWire {
            PfRuleAddrWire {
                port_op: op,
                port: [a.to_be(), b.to_be()],
                ..PfRuleAddrWire::default()
            }
        }
        let _fix = setup();
        assert_ne!(pf_qname2qid(&name("rq"), true), 0);
        let spoils: [Spoil; 18] = [
            (
                |r| {
                    r.scrub_flags |= PFSTATE_SETPRIO;
                    r.set_prio[1] = IFQ_MAXPRIO as u8 + 1;
                },
                Errno::EINVAL,
            ),
            // In network order: read as it lies, 256 is under 2.
            (|r| r.src = port(PF_OP_RRG, 256, 2), Errno::EINVAL),
            (|r| r.dst = port(PF_OP_IRG, 5, 5), Errno::EINVAL),
            (|r| r.label.fill(b'x'), Errno::ENAMETOOLONG),
            (|r| r.ifname.fill(b'x'), Errno::ENAMETOOLONG),
            (|r| r.rcv_ifname.fill(b'x'), Errno::ENAMETOOLONG),
            (|r| r.qname.fill(b'x'), Errno::ENAMETOOLONG),
            (|r| r.pqname.fill(b'x'), Errno::ENAMETOOLONG),
            (|r| r.tagname.fill(b'x'), Errno::ENAMETOOLONG),
            (|r| r.match_tagname.fill(b'x'), Errno::ENAMETOOLONG),
            (|r| r.overload_tblname.fill(b'x'), Errno::ENAMETOOLONG),
            (
                |r| (r.rdr.port_op, r.rdr.proxy_port) = (PF_OP_RRG, [2, 1]),
                Errno::EINVAL,
            ),
            (|r| r.rtableid = 200, Errno::EBUSY),
            (|r| r.onrdomain = -2, Errno::EINVAL),
            (|r| r.onrdomain = 256, Errno::EINVAL),
            (|r| r.qname = name("nope"), Errno::EBUSY),
            (
                |r| (r.qname, r.pqname) = (name("rq"), name("nope")),
                Errno::EBUSY,
            ),
            (|r| r.sourcelim.limiter_action = 2, Errno::EINVAL),
        ];
        for (i, (spoil, errno)) in spoils.iter().enumerate() {
            let mut r = all();
            spoil(&mut r);
            assert_eq!(pf_rule_copyin(&r).err(), Some(*errno), "{i} alone");
            let mut r = all();
            // The one under test last: two of them may spoil the same member.
            for (later, _) in spoils[i..].iter().rev() {
                later(&mut r);
            }
            assert_eq!(pf_rule_copyin(&r).err(), Some(*errno), "{i} and the rest");
            assert!(!tag_there("rt1") && !tag_there("rt2"), "{i} left a tag");
        }
        // One that no setup follows gives all back too.
        drop(pf_rule_copyin(&all()).unwrap());
        assert!(!tag_there("rt1") && !tag_there("rt2"));
    }

    /// Whatever the bytes are, a rule is refused or taken, and what the kernel alone writes in
    /// it is zero.
    #[test]
    fn no_bytes_of_userland_reach_the_kernel_s_members() {
        let _fix = setup();
        let mut rng = Rng(0x5a17);
        let mut taken = 0;
        for i in 0..2000 {
            let mut r = pass();
            for b in bytes_of_mut(core::slice::from_mut(&mut *r)) {
                *b = rng.next() as u8;
            }
            if i % 2 == 0 {
                // Close enough to be taken.
                r.scrub_flags = 0;
                (r.src.port_op, r.dst.port_op, r.rdr.port_op) = (0, 0, 0);
                (r.label, r.qname, r.pqname) = ([0; _], [0; _], [0; _]);
                (r.ifname, r.rcv_ifname) = ([0; _], [0; _]);
                (r.tagname, r.match_tagname) = ([0; _], [0; _]);
                r.overload_tblname = [0; _];
                (r.rtableid, r.onrdomain) = (-1, 255);
                (r.statelim.limiter_action, r.sourcelim.limiter_action) = (0, 1);
            }
            let Ok(new) = pf_rule_copyin(&r) else {
                assert_ne!(i % 2, 0);
                continue;
            };
            taken += 1;
            let to = new.wire();
            assert_eq!([to.src.addr.p, to.dst.addr.p], [0; 2]);
            for p in [&to.nat, &to.rdr, &to.route] {
                assert_eq!([p.addr.p, p.kif], [0; 2]);
            }
            assert_eq!([to.kif, to.rcv_kif, to.anchor, to.overload_tbl], [0; 4]);
            assert_eq!((to.skip, to.entries), ([0; _], [0; 2]));
            assert_eq!((to.evaluations, to.packets, to.bytes), (0, [0; 2], [0; 2]));
            assert_eq!([to.states_cur, to.src_nodes, to.nr, to.cuid], [0; 4]);
            assert_eq!([to.qid, to.pqid, to.pktrate.count], [0; 3]);
            assert_eq!((to.cpid, to.exptime, to.tag, to.match_tag), (0, 0, 0, 0));
            assert_eq!((to.anchor_relative, to.anchor_wildcard), (0, 0));
        }
        assert!(taken >= 1000);
    }

    #[test]
    fn ranges_and_families_are_the_c_s() {
        for (op, port, some) in [
            (PF_OP_RRG, [1, 1], true),
            (PF_OP_RRG, [2, 1], false),
            (PF_OP_IRG, [1, 2], true),
            (PF_OP_IRG, [1, 1], false),
            (PF_OP_XRG, [1, 1], true),
            (PF_OP_XRG, [2, 1], false),
            (0, [2, 1], true),
        ] {
            assert_eq!(pf_validate_range(op, port), some, "{op} {port:?}");
        }
        for (af, naf, afto, ok) in [
            (0, 0, false, true),
            (0, 0, true, false),
            (0, AF_INET, false, false),
            (AF_INET, 0, false, true),
            (AF_INET, AF_INET6, false, false),
            (AF_INET, AF_INET6, true, true),
            (AF_INET, AF_INET, true, false),
            (AF_INET, 0, true, false),
            (AF_INET6, 0, false, true),
            (AF_INET6, AF_INET, true, true),
            (AF_INET6, AF_INET6, true, false),
            (1, 0, false, false),
            (1, 0, true, false),
        ] {
            let mut r = pass();
            (r.af, r.naf) = (af, naf);
            r.rule_flag = if afto { PFRULE_AFTO } else { 0 };
            let want = if ok { Ok(()) } else { Err(Errno::EPFNOSUPPORT) };
            assert_eq!(pf_rule_checkaf(&r), want, "{af} {naf} {afto}");
        }
    }

    /// A rule that names everything reads back as it was given, with counts for the objects and
    /// no kernel address, and gives everything back.
    #[test]
    fn a_rule_reads_back_as_it_was_given() {
        let _fix = setup();
        let rs = pf_main_ruleset().unwrap();
        let mut wire = all();
        wire.src.addr.p = 0xdead;
        wire.nat.kif = 0xdead;
        let mut new = pf_rule_copyin(&wire).unwrap();
        new.set_owner(77, 88);
        let r = under(|w, net| pf_rule_setup(w, net, rs, new, b"called/*")).unwrap();
        let (tag, match_tag) = (r.wire.tag, r.wire.match_tag);
        let mut tagname = [0; PF_TAG_NAME_SIZE];
        pf_tag2tagname(match_tag, &mut tagname);
        assert_eq!(cstr(&tagname), b"rt2");
        {
            let w = pf_lock();
            let over = r.overload_tbl.as_ref().unwrap();
            assert_ne!(over.pfrkt_flags.get() & PFR_TFLAG_ACTIVE, 0);
            for (kif, n) in [
                (&r.kif, "rif0"),
                (&r.rcv_kif, "rif1"),
                (&r.rdr.kif, "rif2"),
                (&r.nat.kif, "rif3"),
                (&r.route.kif, "rif4"),
            ] {
                let kif = kif.as_ref().unwrap();
                assert_eq!(cstr(&kif.pfik_name), n.as_bytes());
                assert_eq!(kif.run.get(&*w).pfik_rules.get(), 1);
            }
            r.run.get(&*w).evaluations.set(5);
            r.packets[1].set(6);
            r.bytes[0].set(7);
        }

        let pr = copyout(rs, &r, true).unwrap();
        assert_eq!(cstr(&pr.anchor_call), b"called/*");
        let mut want = wire.clone();
        want.src.addr.p = 0;
        want.nat.kif = 0;
        want.skip = [u64::from(u32::MAX); _];
        (want.tag, want.match_tag) = (tag, match_tag);
        (want.cuid, want.cpid) = (77, 88);
        (want.anchor_relative, want.anchor_wildcard) = (1, 1);
        (want.evaluations, want.packets, want.bytes) = (5, [0, 6], [7, 0]);
        want.pktrate.last = pr.rule.pktrate.last;
        // No table is active, nor has a root: the count is -1.
        for a in [&mut want.dst.addr, &mut want.nat.addr] {
            a.set_cnt(-1);
        }
        assert!(pr.rule == *want, "{:?}\n{want:?}", pr.rule);

        // Zeroed after they were read.
        let pr = copyout(rs, &r, false).unwrap().rule;
        assert_eq!((pr.evaluations, pr.states_tot), (0, 0));
        assert_eq!((pr.packets, pr.bytes), ([0; 2], [0; 2]));
        assert_eq!(pr.pktrate.limit, 10);

        pf_rm_rule(&mut pf_lock(), None, &r);
        assert!(!tag_there("rt1") && !tag_there("rt2"));
        assert!(rtlabel_id2name(1, &mut [0; 32]).is_none(), "a pool's label");
        assert!(pf_find_anchor(&pf_lock(), b"called").is_none());
    }

    /// The pools of `af-to` have the interface's addresses of the family they translate to, the
    /// others those of the rule's; without `af-to` all are the rule's.
    #[test]
    fn the_pools_of_af_to_are_of_the_new_family() {
        let _fix = setup();
        let rs = pf_main_ruleset().unwrap();
        for (af, naf) in [(AF_INET6, AF_INET), (AF_INET, AF_INET6), (AF_INET6, 0)] {
            let mut wire = pass();
            (wire.af, wire.naf) = (af, naf);
            wire.rule_flag = if naf == 0 { 0 } else { PFRULE_AFTO };
            for (i, aw) in [
                &mut wire.src.addr,
                &mut wire.dst.addr,
                &mut wire.route.addr,
                &mut wire.nat.addr,
                &mut wire.rdr.addr,
            ]
            .into_iter()
            .enumerate()
            {
                *aw = named(
                    PF_ADDR_DYNIFTL,
                    ["rdyn0", "rdyn1", "rdyn2", "rdyn3", "rdyn4"][i],
                );
                // A whole IPv4 address, as pfctl gives it.
                aw.v.set_mask(&pf4([255; 4]));
            }
            let r = rule_in(rs, &wire, b"").unwrap();
            let to = if naf == 0 { af } else { naf };
            for (h, af) in [
                (&r.src, af),
                (&r.dst, af),
                (&r.route.addr, af),
                (&r.nat.addr, to),
                (&r.rdr.addr, to),
            ] {
                let PfAddrHandle::Dyn(d) = h else {
                    panic!("no dynamic address");
                };
                let net = if af == AF_INET { 128 } else { 32 };
                assert_eq!((d.pfid_af, d.pfid_net), (af, net), "{af} {naf}");
            }

            // The interface gets an address: a pool of one address (`(rdyn3:0)`) gives it.
            let ours = |af| match af {
                AF_INET => pf4([10, 0, 0, 9]),
                _ => pf6([0x2001, 0xdb8, 0, 0, 0, 0, 0, 9]),
            };
            let w = &mut pf_lock();
            for (h, sel) in [(&r.nat.addr, PfPoolSel::Nat), (&r.rdr.addr, PfPoolSel::Rdr)] {
                let PfAddrHandle::Dyn(d) = h else {
                    unreachable!();
                };
                for (af, len) in [(AF_INET, 32), (AF_INET6, 128)] {
                    pfr_insert_kentry(&d.pfid_kt, af, &ours(af), len, 0).unwrap();
                }
                pfr_dynaddr_update(w, &d.pfid_kt, d);
                let from = ours(af);
                let got = pf_map_addr(w, to, &r, &from, None, &mut PfSns::default(), sel);
                assert_eq!(got, Ok(ours(to)), "{af} {naf}");
            }
            pf_rm_rule(w, None, &r);
        }
    }

    /// A setup that fails, in its first step or its last, gives back all it took.
    #[test]
    fn a_failed_setup_leaves_nothing() {
        let _fix = setup();
        let rs = pf_main_ruleset().unwrap();
        for i in 0..3 {
            let mut wire = all();
            let mut call = &b"called"[..];
            match i {
                0 => wire.src.addr = named(PF_ADDR_RTLABEL, ""),
                1 => wire.route.addr = named(PF_ADDR_RTLABEL, ""),
                _ => call = b"../called",
            }
            assert_eq!(rule_in(rs, &wire, call).err(), Some(Errno::EINVAL), "{i}");
            assert!(!tag_there("rt1") && !tag_there("rt2"));
            assert!(rtlabel_id2name(1, &mut [0; 32]).is_none());
        }
    }

    /// Begin, add, roll back and commit, each with a wrong ticket too.
    #[test]
    fn a_transaction_swaps_the_rules_or_forgets_them() {
        let _fix = setup();
        let (rs, v) = begin(b"a/b");
        let mut wire = all();
        add(&rs, &wire, b"");
        wire.direction = 1;
        add(&rs, &wire, b"");
        let rule = |nr| (nr, PF_PASS);
        assert_eq!(rules(&rs, 1), [rule(0), rule(1)]);
        assert_eq!(commit(v + 1, b"a/b"), Err(Errno::EBUSY));
        rollback(v + 1, b"a/b");
        assert_eq!(rules(&rs, 1).len(), 2);
        assert_eq!(commit(v, b"a/none"), Err(Errno::EBUSY));

        commit(v, b"a/b").unwrap();
        assert_eq!(rules(&rs, 0), [rule(0), rule(1)]);
        assert!(rules(&rs, 1).is_empty());
        let first = {
            let w = pf_lock();
            let rules = rs.ruleset.rules.get(&*w);
            assert_eq!(rules.active.version.get(), v);
            let q = &rs.ruleset.queues[usize::from(rules.active.ptr.get())];
            PoolArc::from_ref(q.first(&*w).unwrap()).unwrap()
        };
        // The skip steps, as userland reads them: the direction differs, the rest does not.
        let skip = copyout(&rs, &first, false).unwrap().rule.skip;
        assert_eq!(skip[PF_SKIP_DIR], 1);
        // Whole words, and so is the count of an interface's addresses: in the C the high half
        // of each is a kernel pointer's (`docs/OPENBSD_BUGS.md` 838).
        let end = u64::from(u32::MAX);
        assert_eq!(skip.iter().filter(|&&n| n == end).count(), skip.len() - 1);
        assert!(matches!(first.src, PfAddrHandle::Dyn(_)));
        assert_eq!(copyout(&rs, &first, false).unwrap().rule.src.addr.p, 0);
        drop(first);
        // Its transaction ended.
        assert_eq!(commit(v, b"a/b"), Err(Errno::EBUSY));

        // A second load that ends in nothing.
        let (_, v) = begin(b"a/b");
        add(&rs, &wire, b"");
        rollback(v, b"a/b");
        assert_eq!((rules(&rs, 0).len(), rules(&rs, 1).len()), (2, 0));
        assert_eq!(commit(v, b"a/b"), Err(Errno::EBUSY));

        // One begun twice forgets the first's rules and its ticket.
        let (_, old) = begin(b"a/b");
        add(&rs, &wire, b"");
        let (_, v) = begin(b"a/b");
        assert_eq!(v, old + 1);
        assert!(rules(&rs, 1).is_empty());
        assert_eq!(commit(old, b"a/b"), Err(Errno::EBUSY));

        // An empty one takes the rules, the tables and the anchors away.
        commit(v, b"a/b").unwrap();
        assert!(pf_find_anchor(&pf_lock(), b"a").is_none());
        assert!(!tag_there("rt1"));
        assert_eq!(
            under(|w, net| pf_begin_rules(w, net, &[b'x'; 200])),
            Err(Errno::EINVAL)
        );
    }

    /// `docs/OPENBSD_BUGS.md` 657: a rule added to a ruleset with no transaction open calls the
    /// one anchor under it. Emptying it must not take the ruleset away.
    #[test]
    fn a_ruleset_stays_while_its_transaction_begins() {
        let _fix = setup();
        let rs = pf_find_or_create_ruleset(&mut pf_lock(), b"a").unwrap();
        add(&rs, &pass(), b"b");
        assert!(pf_find_anchor(&pf_lock(), b"a/b").is_some());
        let (again, v) = begin(b"a");
        assert!(PoolArc::ptr_eq(&again, &rs));
        assert!(pf_find_anchor(&pf_lock(), b"a/b").is_none());
        add(&rs, &pass(), b"");
        commit(v, b"a").unwrap();
        assert_eq!(rules(&rs, 0).len(), 1);
        drop((again, rs));
        let (_, v) = begin(b"a");
        commit(v, b"a").unwrap();
    }

    /// The digest of three rules, every member of the first distinct, against the MD5 of the
    /// bytes `pf_hash_rule` and `pf_hash_rule_addr` of the C feed it (`pf_ioctl.c:803-871`),
    /// written out by hand from the C and hashed by another program.
    #[test]
    fn the_checksum_is_of_the_c_s_bytes_in_the_c_s_order() {
        let _fix = setup();
        let mut a = PfRuleWire::zeroed();
        a.src.addr = named(PF_ADDR_DYNIFTL, "em0");
        a.src.addr.iflags = 3;
        (a.src.port, a.src.neg, a.src.port_op) = ([80, 443].map(u16::to_be), 1, 2);
        a.dst.addr.v.set_addr(&PfAddr {
            addr8: core::array::from_fn(|i| i as u8 + 1),
        });
        a.dst.addr.v.set_mask(&PfAddr {
            addr8: core::array::from_fn(|i| i as u8 + 17),
        });
        (a.dst.port, a.dst.port_op) = ([1024, 65535].map(u16::to_be), 9);
        a.label = name("one");
        a.ifname = name("em0");
        a.rcv_ifname = name("em1");
        a.match_tagname = name("mark");
        (a.match_tag, a.os_fingerprint, a.prob) = (0x1234, 0x0102_0304, 0x0506_0708);
        (a.uid.uid, a.uid.op) = ([1000, 2000], 3);
        (a.gid.gid, a.gid.op) = ([3000, 4000], 4);
        a.rule_flag = 0x0001_0001;
        (a.action, a.direction, a.af, a.quick) = (11, 12, 13, 14);
        (a.ifnot, a.rcvifnot, a.match_tag_not) = (15, 16, 17);
        (a.keep_state, a.proto) = (18, 19);
        (a.type_, a.code) = (0x0114, 0x0215);
        (a.flags, a.flagset, a.allow_opts, a.rt, a.tos) = (22, 23, 24, 25, 26);
        // What pfsync's peers may have different.
        (a.nr, a.tag, a.cpid, a.log) = (7, 8, 9, 1);
        let mut b = PfRuleWire::zeroed();
        b.src.addr = named(PF_ADDR_TABLE, "tbl");
        b.dst.addr = named(PF_ADDR_RTLABEL, "lab");
        let mut c = PfRuleWire::zeroed();
        c.src.addr = named(PF_ADDR_TABLE, "__automatic_1");
        c.dst.addr = named(PF_ADDR_TABLE, "__automatic_2");

        let mut ctx = Md5Ctx::new();
        for wire in [a, b, c] {
            pf_hash_rule(&mut ctx, &testpf::rule_of(wire, |_| {}));
        }
        let mut digest = [0; PF_MD5_DIGEST_LENGTH];
        ctx.finalize(&mut digest);
        let want = 0x8e39_6e09_42fd_f4d9_e7f8_55ba_afc2_0b25_u128;
        assert_eq!(digest, want.to_be_bytes());
    }

    /// The checksum is the main ruleset's, and so are the limiters.
    #[test]
    fn the_main_ruleset_has_the_checksum_and_the_limiters() {
        let _fix = setup();
        let limiter = |ticket| {
            let mut l = zeroed::<PfiocStatelim>();
            (l.ticket, l.id, l.limit) = (ticket, 1, 10);
            l.name = name("lim");
            l.rate = PfiocRate {
                limit: 1,
                seconds: 1,
            };
            pf_statelim_add(&l)
        };
        let limiters = || PF_STATELIM_LIST_INACTIVE.iter(&*pf_lock()).count();
        let sum = || PF_STATUS.pf_chksum.get();
        let load = |wires: &[&PfRuleWire]| {
            let (rs, v) = begin(b"");
            for wire in wires {
                add(&rs, wire, b"");
            }
            commit(v, b"").unwrap();
            sum()
        };

        let empty = load(&[]);
        // The MD5 of nothing.
        assert_eq!(empty[..4], [0xd4, 0x1d, 0x8c, 0xd9]);
        let (mut a, mut b) = (pass(), pass());
        a.label = name("one");
        b.src.addr = named(PF_ADDR_TABLE, "__automatic_1");
        let ab = load(&[&a, &b]);
        assert_ne!(ab, empty);
        assert_ne!(load(&[&b, &a]), ab, "the order counts");
        b.src.addr = named(PF_ADDR_TABLE, "__automatic_2");
        assert_eq!(load(&[&a, &b]), ab, "pfctl's own table names do not");
        b.src.addr = named(PF_ADDR_TABLE, "mine");
        assert_ne!(load(&[&a, &b]), ab);

        let main = load(&[&a]);
        let (rs, _) = begin(b"a");
        let (_, v) = begin(b"");
        limiter(v).unwrap();
        assert_eq!(limiter(v), Err(Errno::EBUSY));
        // A transaction nobody ended leaves the next one nothing (decision 68,
        // `docs/OPENBSD_BUGS.md` 836); another ruleset's begin is none of its business.
        let (_, anchor) = begin(b"a");
        assert_eq!(limiters(), 1);
        let (_, again) = begin(b"");
        assert_eq!((again, limiters()), (v + 1, 0));
        assert_eq!(
            limiter(v),
            Err(Errno::EBUSY),
            "the ticket of the one before"
        );
        limiter(again).unwrap();
        let v = again;
        // Another ruleset's end leaves the main one's.
        rollback(anchor, b"a");
        let (_, anchor) = begin(b"a");
        add(&rs, &b, b"");
        commit(anchor, b"a").unwrap();
        assert_eq!((sum(), limiters()), (main, 1));
        rollback(v, b"");
        assert_eq!((sum(), limiters()), (main, 0));

        for anchor in [&b"a"[..], b""] {
            let (_, v) = begin(anchor);
            commit(v, anchor).unwrap();
        }
    }

    /// Two units, each with its own transactions: another's ticket is not found, a unit has 512
    /// at most, and its close ends them all.
    #[test]
    fn a_transaction_is_its_opener_s() {
        let _fix = setup();
        let (a, b) = (3 << CLONE_SHIFT, 5 << CLONE_SHIFT);
        let rs = pf_find_or_create_ruleset(&mut pf_lock(), b"walked").unwrap();
        add(&rs, &pass(), b"");
        let walk = || PfTransKind::GetRule(PfRuleWalk::new(rs.clone(), 1, None));
        let count = PoolArc::count(&rs);
        let open = |unit| PF_IOCTL.write().open_trans(unit, walk());

        let (ta, tb) = (open(a).unwrap(), open(b).unwrap());
        assert_eq!(tb, ta + 1);
        assert_eq!(PoolArc::count(&rs), count + 2);
        {
            let mut g = PF_IOCTL.write();
            assert!(g.find_trans(b, ta).is_none());
            let PfTransKind::GetRule(walk) = &mut g.find_trans(a, ta).unwrap().kind;
            assert!(core::ptr::eq(walk.anchor(), &*rs) && walk.rule().is_none());
            assert_eq!(walk.version(), 1);
            // The walk goes on where the last call left it.
            let w = pf_lock();
            let q = &rs.ruleset.queues[1];
            walk.set_rule(PoolArc::from_ref(q.first(&*w).unwrap()));
            drop(w);
            assert!(!g.rollback_trans(b, ta));
            assert!(g.rollback_trans(b, tb));
            assert!(!g.rollback_trans(b, tb));
        }

        // The rule goes while a walk holds it.
        let v = under(|w, net| pf_begin_rules(w, net, b"walked")).unwrap();
        {
            let mut g = PF_IOCTL.write();
            let PfTransKind::GetRule(walk) = &g.find_trans(a, ta).unwrap().kind;
            let rule = walk.rule().unwrap();
            assert!(!rule.entries.is_linked());
            assert_eq!(rule.nr.get(), u32::MAX);
        }
        commit(v, b"walked").unwrap();
        assert!(pf_find_anchor(&pf_lock(), b"walked").is_none());

        for _ in 1..512 {
            open(a).unwrap();
        }
        let kept = PoolArc::count(&rs);
        assert_eq!(open(a), None);
        assert_eq!(PoolArc::count(&rs), kept, "a refused walk holds nothing");
        let tb = open(b).unwrap();
        pf_close_trans(a);
        assert!(PF_IOCTL.write().find_trans(b, tb).is_some());
        assert!(PF_IOCTL.write().find_trans(a, ta).is_none());
        assert!(open(a).is_some());
        pf_close_trans(a);
        pf_close_trans(b);
        assert_eq!(PoolArc::count(&rs), 1);
    }
}
/* </TESTS> */
