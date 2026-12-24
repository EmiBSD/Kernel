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
//! A state's end (`pf.c`, N8.5e): its removal, which takes it out of every index a packet looks
//! in, its release, which takes it off the state list and gives back what it counted itself in,
//! and the purge that does both for the states whose time is over. With it, the other purge
//! ([`PF_PURGE_TASK`], N8.5f): every `set timeout interval`, the source nodes, the limiters'
//! sources and the datagrams in reassembly that are over.
//!
//! The two steps are apart because `pfs_rwl`, the state list's links, is taken before
//! `PF_LOCK`: whoever holds `PF_LOCK` alone (an ioctl, a packet that replaces a state) removes,
//! and only the purge, which starts from the list, releases.
//!
//! Upstream: sys/net/pf.c @ 3ce1f3f79392
//! LZ: sys/net/pf.rs@e8249449d905
//!
//! ## Deviations
//! - `pf_purge_expired_states` counts every state it looked at. The C does not count the one it
//!   stopped at, so with one state and `set timeout interval 1` its scan of one state answers 0,
//!   and `pf_purge_states`, which has one left to scan, runs again at once, for ever
//!   (`docs/OPENBSD_BUGS.md` 653).
//!
//! ## Redesign
//! - The states a call collects are an array of counted handles of its own, as long as the
//!   most a call may collect ([`PF_PURGE_STATES_COLLECT`]); the C links them through a member
//!   every state has (`gc_list`).
//! - Where the next call goes on is a counted handle ([`PF_PURGE`]), taken out while a call
//!   runs. The C keeps a bare pointer, right as long as one task alone takes states off the
//!   list. Here a cursor that left the list is seen and the walk starts again, and of two calls
//!   that collected the same state the second finds it off the list and leaves it.
//! - The task's function names the process glue, for the scheduler's word that the CPU is
//!   wanted (`SPCF_SHOULDYIELD`), so the task is set up at boot ([`pf_purge_init`]).

use core::ffi::c_void;
use core::ptr;
use core::sync::atomic::{AtomicU32, Ordering};

use hal::ds::pin::pin_static;
use hal::mem::pool::PoolArc;
use hal::sync::rwlock::WriteWitness;
use sysdefs::net::pfvar::{
    FCNT_STATE_REMOVALS, PF_PEER_BOTH, PF_SK_STACK, PF_SK_WIRE, PF_TCPS_PROXY_DST,
    PFI_KIF_REF_STATE, PFTM_INTERVAL, PFTM_UNLINKED,
};
use sysdefs::netinet::in_::IPPROTO_TCP;
use sysdefs::netinet::tcp::{TH_ACK, TH_RST};
use sysdefs::netinet::tcp_fsm::TCPS_CLOSED;

use crate::assert::kassert;
use crate::base::task::{SYSTQMP, Task, task_add};
use crate::net::pf::export::pf_state_expires;
use crate::net::pf::limiter::{pf_source_purge, pf_unwire_limiters};
use crate::net::pf::pf_if::pfi_kif_unref;
use crate::net::pf::pf_lb::pf_postprocess_addr;
use crate::net::pf::pf_norm::pf_purge_expired_fragments;
use crate::net::pf::pfvar::{PF_STATUS, PfRuleRef};
use crate::net::pf::pfvar_priv::{
    PF_PURGE, PF_STATE_LIST, PF_STATE_LIST_MTX, PF_STATE_LIST_RWL, PfState, PfStateRef, PfWrite,
    StWrite, TREE_ID, pf_lock,
};
use crate::net::pf::rule::{PF_DEFAULT_TIMEOUT, pf_rm_rule};
use crate::net::pf::src_node::{pf_purge_expired_src_nodes, pf_src_tree_remove_state};
use crate::net::pf::state::{pf_detach_state, pf_set_protostate, pf_state_list_remove};
use crate::net::pf::tag::pf_tag_unref;
use crate::net::pf::translate::{PfTcpSeg, pf_send_tcp};
use crate::proc::ProcGlue;
use crate::time::tc::getuptime;
use crate::time::timeout::Timeout;

/// `pf_purge_states_collect`: how many states a call of the purge may end with the locks held.
pub const PF_PURGE_STATES_COLLECT: u32 = 64;

/// `pf_remove_state`: no packet finds `st` any more. It is out of the state table and the id
/// tree, off its limiters and its source nodes; it stays on the state list, unlinked, for the
/// purge to release ([`pf_free_state`]). A state already unlinked is left as it is.
pub fn pf_remove_state(w: &mut StWrite<'_>, st: &PfStateRef) {
    if !st.mtx_enter().set_unlinked() {
        return;
    }
    pf_postprocess_addr(w.pf_mut(), st);

    if st.src.state.get() == PF_TCPS_PROXY_DST {
        reset_proxied(st);
    }
    let stack = st.key[PF_SK_STACK].get();
    if stack.is_some_and(|k| i32::from(k.proto) == IPPROTO_TCP) {
        pf_set_protostate(st, PF_PEER_BOTH, TCPS_CLOSED as u8);
    }
    st.end_half_open();
    pf_unwire_limiters(w.pf_mut(), st);

    TREE_ID.remove(&mut **w, st);
    if st.state_flags() & sysdefs::net::pfvar::PFSTATE_PFLOW != 0 {
        crate::net::if_pflow::export_pflow(st);
    }
    crate::net::if_pfsync::pfsync_delete_state(st);
    pf_src_tree_remove_state(w.pf(), st);
    // The keys' references of the state: never the last, the caller holds `st`.
    drop(pf_detach_state(w, st));
}

/// The server never answered the connection pf opened to it for a client (`synproxy`): it is
/// told to forget it.
fn reset_proxied(st: &PfState) {
    let Some(k) = st.key[PF_SK_WIRE].get() else {
        return;
    };
    let seg = PfTcpSeg {
        af: k.af,
        saddr: k.addr[1],
        daddr: k.addr[0],
        sport: k.port[1],
        dport: k.port[0],
        seq: st.src.seqhi.get(),
        ack: st.src.seqlo.get().wrapping_add(1),
        flags: TH_RST | TH_ACK,
        tag: true,
        rtag: st.conf.tag,
        rdom: u32::from(k.rdomain),
        ..PfTcpSeg::default()
    };
    pf_send_tcp(Some(&st.rule), &seg, None);
}

/// `pf_free_state`: `st`, which [`pf_remove_state`] unlinked, off the state list (`links`, its
/// links lock written), and its counts given back: its rules', any of which goes if `st` was
/// all that kept it, its interface's and its tag's. Its memory goes with its last handle.
pub fn pf_free_state(w: &mut PfWrite, links: &mut WriteWitness<'_>, st: &PfStateRef) {
    if crate::net::if_pfsync::pfsync_state_in_use(st) {
        return;
    }

    kassert!(usize::from(st.timeout()) == PFTM_UNLINKED);
    kassert!(st.linkage.get(&**w).is_empty());
    rele_rule(w, &st.rule);
    if let Some(anchor) = &st.anchor {
        rele_rule(w, anchor);
    }
    // The last one matched first.
    let mut ri = st.match_rules.last();
    while let Some(i) = ri {
        rele_rule(w, &i.r);
        ri = st.match_rules.prev(i);
    }
    pfi_kif_unref(w, &st.kif, PFI_KIF_REF_STATE);
    // The list's reference: never the last, the caller holds `st`.
    drop(pf_state_list_remove(links, st));
    if st.conf.tag != 0 {
        pf_tag_unref(st.conf.tag);
    }
    PF_STATUS.fcounters.inc(FCNT_STATE_REMOVALS);
    PF_STATUS.states_dec(w);
}

/// One state less of `rule`, which goes if it is on no ruleset and that was the last thing
/// that kept it.
fn rele_rule(w: &mut PfWrite, rule: &PfRuleRef) {
    rule.states_dec(w);
    if rule.states_cur() == 0 {
        // With source nodes it stays: `pf_rm_rule` looks.
        pf_rm_rule(w, None, rule);
    }
}

/// `pf_purge_expired_states`: looks at up to `limit` states of the list, from where the last
/// call stopped, and ends those whose time is over, `collect` of them at most
/// ([`PF_PURGE_STATES_COLLECT`] whatever it says). How many states it looked at, or `limit`
/// when there are none.
///
/// The list is read with its links lock shared, and the locks a state's end needs are taken
/// once, after it, for the states found; between calls none is held. A call stops at the
/// list's end as it was at its start, and when the CPU is wanted.
pub fn pf_purge_expired_states<G: ProcGlue>(limit: u32, collect: u32) -> u32 {
    let mut gcl = [const { None }; PF_PURGE_STATES_COLLECT as usize];
    let collect = (collect as usize).min(gcl.len());
    let mut collected = 0;
    let mut scanned = 0;

    let cur = PF_PURGE.lock().take();
    let next = {
        let links = PF_STATE_LIST_RWL.read();
        let mut ends = PF_STATE_LIST_MTX.lock();
        let resumed = cur
            .as_deref()
            .and_then(|c| PF_STATE_LIST.span_from(&links, &mut ends, c));
        let mut span = resumed.unwrap_or_else(|| PF_STATE_LIST.span(&links, &mut ends));
        drop(ends);

        let mut next = span.next();
        if next.is_none() {
            return limit;
        }
        let now = getuptime();
        while let Some(st) = next
            && scanned < limit
        {
            scanned += 1;
            // Read once: a packet may change it meanwhile.
            let timeout = st.timeout();
            if usize::from(timeout) == PFTM_UNLINKED
                || i64::from(pf_state_expires(&st, timeout)) <= now
            {
                // Every state is an item of `PF_STATE_PL`, which is recorded.
                gcl[collected] = PoolArc::from_ref(&*st);
                collected += 1;
            }
            next = span.next();
            if collected >= collect || crate::sched::should_yield::<G>() {
                break;
            }
        }
        next.and_then(|st| PoolArc::from_ref(&*st))
    };
    // A state may go with the old cursor, or with one another call left meanwhile.
    let left = core::mem::replace(&mut *PF_PURGE.lock(), next);
    drop((cur, left));

    if collected == 0 {
        return scanned;
    }
    {
        let mut links = PF_STATE_LIST_RWL.write();
        let mut pf = pf_lock();
        let mut w = pf.state_write();
        for st in gcl[..collected].iter().rev().flatten() {
            if !st.entry_list.is_linked() {
                continue;
            }
            pf_remove_state(&mut w, st);
            pf_free_state(w.pf_mut(), &mut links, st);
        }
    }
    // The states' last handles, with no lock held.
    drop(gcl);
    scanned
}

/// `pf_purge_states_limit`: how many states are left to look at in this second.
static PF_PURGE_STATES_LIMIT: AtomicU32 = AtomicU32::new(0);

/// `pf_purge_states_task`.
pub(super) static PF_PURGE_STATES_TASK: Task = Task::unset();

/// `pf_purge_states_to`: the purge's every second, which `DIOCSTART` starts.
pub(crate) static PF_PURGE_STATES_TO: Timeout = Timeout::new(pf_purge_states_tick, ptr::null_mut());

/// The purge's task, made ready for `G`'s threads (`pf_purge_states_task`'s
/// `TASK_INITIALIZER`), before pf is first enabled.
pub(crate) fn pf_purge_init<G: ProcGlue>() {
    PF_PURGE_STATES_TASK.set(pf_purge_states::<G>, ptr::null_mut());
}

/// How many of `states` a second's purge looks at, so that all of them have been in `interval`
/// seconds.
fn second_s_share(states: u32, interval: u32) -> u32 {
    if interval > 1 {
        states / interval
    } else {
        states
    }
}

/// `pf_purge_states_tick`: a second's share of the states for the purge to look at.
fn pf_purge_states_tick(_null: *mut c_void) {
    let states = PF_STATUS.states();
    if states == 0 {
        again_in_a_second();
        return;
    }
    let interval = PF_DEFAULT_TIMEOUT[PFTM_INTERVAL].get();
    PF_PURGE_STATES_LIMIT.store(second_s_share(states, interval), Ordering::Relaxed);
    let _ = task_add(&SYSTQMP, pin_static(&PF_PURGE_STATES_TASK));
}

/// `pf_purge_states`: one call of the purge, and another at once while the second's share is
/// not done.
fn pf_purge_states<G: ProcGlue>(_null: *mut c_void) {
    let limit = PF_PURGE_STATES_LIMIT.load(Ordering::Relaxed);
    let limit = limit.max(PF_PURGE_STATES_COLLECT);
    let scanned = pf_purge_expired_states::<G>(limit, PF_PURGE_STATES_COLLECT);
    // Read again: `DIOCSTART` may have started another second meanwhile.
    let share = PF_PURGE_STATES_LIMIT.load(Ordering::Relaxed);
    if scanned >= share {
        again_in_a_second();
        return;
    }
    PF_PURGE_STATES_LIMIT.store(share - scanned, Ordering::Relaxed);
    let _ = task_add(&SYSTQMP, pin_static(&PF_PURGE_STATES_TASK));
}

/// `timeout_add_sec(&pf_purge_states_to, 1)`.
fn again_in_a_second() {
    let _ = pin_static(&PF_PURGE_STATES_TO).add_sec(1);
}

/// `pf_purge_to`: the end of the time between two runs of [`PF_PURGE_TASK`]. `DIOCSTART`
/// starts it.
pub(crate) static PF_PURGE_TO: Timeout = Timeout::new(pf_purge_tick, ptr::null_mut());

/// `pf_purge_task`: the purge of what is not a state, which a shorter interval brings forward
/// (`DIOCXCOMMIT`).
pub(crate) static PF_PURGE_TASK: Task = Task::new(pf_purge, ptr::null_mut());

/// `pf_purge_tick`.
fn pf_purge_tick(_null: *mut c_void) {
    let _ = task_add(&SYSTQMP, pin_static(&PF_PURGE_TASK));
}

/// `pf_purge`: the source nodes, the limiters' sources and the datagrams in reassembly whose
/// time is over, and the next run once the interval has passed with nothing done.
fn pf_purge(_null: *mut c_void) {
    let interval = PF_DEFAULT_TIMEOUT[PFTM_INTERVAL].get().max(1);
    {
        let mut w = pf_lock();
        pf_purge_expired_src_nodes(&mut w);
        pf_source_purge(&mut w);
    }
    // The fragments have a lock of their own, never taken with `PF_LOCK` held.
    pf_purge_expired_fragments();
    // An `int` in `DIOCSETTIMEOUT`, which refuses a negative one.
    let secs = i32::try_from(interval).unwrap_or(i32::MAX);
    let _ = pin_static(&PF_PURGE_TO).add_sec(secs);
}

/// States that live and end, for the tests of whatever makes one.
#[cfg(test)]
pub(crate) mod teststate {
    use std::vec::Vec;

    use hal::ds::owned::{OwnedEntry, OwnedList};
    use hal::mem::pool::{PR_NOWAIT, PoolArc};
    use sysdefs::base::errno::Errno;
    use sysdefs::net::pfvar::PF_IN;

    use super::{pf_free_state, pf_remove_state};
    use crate::net::pf::pfvar::{PF_RULE_ITEM_PL, PF_STATUS, PfRuleItem, PfRuleRef, PfiKifRef};
    use crate::net::pf::pfvar_priv::{
        PF_STATE_LIST, PF_STATE_LIST_MTX, PF_STATE_LIST_RWL, PF_STATE_PL, PF_STATETBL, PfState,
        PfStateConf, PfStateHandles, PfStateKeyRef, PfStateRef, TREE_ID, pf_lock, pf_state_read,
        testpf,
    };
    use crate::net::pf::state::{pf_state_insert, pf_test_reset};
    use crate::time::tc::getuptime;

    /// The pf tests' turn, with no state anywhere.
    pub(crate) fn setup() -> std::sync::MutexGuard<'static, ()> {
        let turn = testpf::setup();
        pf_test_reset();
        none();
        turn
    }

    /// No state is left in any index.
    pub(crate) fn none() {
        let r = pf_state_read();
        assert!(PF_STATETBL.is_empty(&*r) && TREE_ID.is_empty(&*r));
        drop(r);
        assert!(listed().is_empty() && PF_STATUS.states() == 0);
    }

    /// The states of the list, in its order.
    pub(crate) fn listed() -> Vec<PfStateRef> {
        let links = PF_STATE_LIST_RWL.read();
        let span = {
            let mut ends = PF_STATE_LIST_MTX.lock();
            PF_STATE_LIST.span(&links, &mut ends)
        };
        span.map(|st| PoolArc::from_ref(&*st).unwrap()).collect()
    }

    /// An incoming state on `kif` of `rule`, `anchor` and `matched`, whose time is over in
    /// `secs` seconds.
    pub(crate) fn state(
        kif: &PfiKifRef,
        rule: &PfRuleRef,
        anchor: Option<&PfRuleRef>,
        matched: &[&PfRuleRef],
        secs: i32,
    ) -> PfStateRef {
        let mut match_rules = OwnedList::new();
        for r in matched {
            let item = PF_RULE_ITEM_PL.get(PR_NOWAIT, || PfRuleItem {
                entry: OwnedEntry::new(),
                r: (*r).clone(),
            });
            match_rules.push(item.unwrap());
        }
        let conf = PfStateConf {
            direction: PF_IN,
            ..PfStateConf::default()
        };
        let h = PfStateHandles {
            rule: rule.clone(),
            anchor: anchor.cloned(),
            natrule: None,
            kif: kif.clone(),
            match_rules,
        };
        let st = PF_STATE_PL.get_homed(PR_NOWAIT, || PfState::new(conf, h, 0, 0));
        let st = st.unwrap();
        due(&st, secs);
        st
    }

    /// `st`'s time is over in `secs` seconds, whatever timeouts the system has.
    pub(crate) fn due(st: &PfState, secs: i32) {
        // Past every default timeout, which an earlier test may have set.
        const DAYS: i32 = 40 * 86_400;
        let far = if secs > 0 { secs + DAYS } else { secs - DAYS };
        st.expire.set(getuptime() as i32 + far);
    }

    /// `st` inserted by its keys and counted in its rules, as `pf_create_state` does.
    pub(crate) fn insert(
        st: &PfStateRef,
        skw: PfStateKeyRef,
        sks: PfStateKeyRef,
    ) -> Result<(), Errno> {
        let mut w = pf_lock();
        pf_state_insert(&mut w, skw, sks, st)?;
        let matched = st.match_rules.iter().map(|i| &i.r);
        for r in [&st.rule].into_iter().chain(&st.anchor).chain(matched) {
            r.states_inc(&w);
        }
        Ok(())
    }

    /// `st` out of every index but the list, as an ioctl does.
    pub(crate) fn remove(st: &PfStateRef) {
        let mut pf = pf_lock();
        pf_remove_state(&mut pf.state_write(), st);
    }

    /// Ends every state of the list; how many there were.
    pub(crate) fn end_all() -> usize {
        let left = listed();
        for st in &left {
            let mut links = PF_STATE_LIST_RWL.write();
            let mut pf = pf_lock();
            let mut w = pf.state_write();
            pf_remove_state(&mut w, st);
            pf_free_state(w.pf_mut(), &mut links, st);
        }
        let n = left.len();
        drop(left);
        none();
        n
    }
}
/* </CODE> */

/* <TESTS> */
#[cfg(test)]
mod tests {
    use std::collections::{BTreeMap, BTreeSet};
    use std::vec::Vec;

    use hal::mem::pool::PR_NOWAIT;
    use sysdefs::net::pfvar::{
        FCNT_STATE_INSERT, PF_IN, PF_PASS, PF_REASS_ENABLED, PF_SN_NONE, PFTM_FRAG,
        PFTM_TCP_FIRST_PACKET, PfAddr,
    };
    use sysdefs::net::socket::AF_INET;
    use sysdefs::netinet::in_::IPPROTO_UDP;
    use sysdefs::netinet::ip::IP_MF;
    use sysdefs::netinet::tcp_fsm::{TCPS_ESTABLISHED, TCPS_SYN_SENT, TCPS_TIME_WAIT};

    use super::*;
    use crate::base::task::{systqmp_hold, task_del};
    use crate::net::pf::limiter::testlim;
    use crate::net::pf::pd::PfPdesc;
    use crate::net::pf::pd::testpd::{self, Rng};
    use crate::net::pf::pf_norm::{pf_norm_test_reset, pf_normalize_init, pf_normalize_ip};
    use crate::net::pf::pf_ruleset::pf_main_ruleset;
    use crate::net::pf::pfvar::{PF_RULE_ITEM_PL, PF_RULE_PL};
    use crate::net::pf::pfvar_priv::{
        PF_SOURCELIM_ID_TREE_ACTIVE, PF_STATE_ITEM_PL, PF_STATE_KEY_PL, PF_STATE_PL, PF_STATETBL,
        PfStateKey, PfStateKeyRef, pf_state_read, testpf,
    };
    use crate::net::pf::rule::{pf_default_rule_init, pf_default_timeout_set, testrule};
    use crate::net::pf::src_node::pf_insert_src_node;
    use crate::net::pf::state::{pf_find_state_byid, pf_state_key_isvalid};
    use crate::netinet::ip_input::ip_send_test_take;
    use crate::time::clock::ticks;
    use crate::time::timeout;

    use super::teststate::{due, end_all, insert, listed, none, remove, setup, state};

    crate::test_file_glue!(Files, Procs);
    crate::test_proc_glue!(Procs, Files);

    /// Threads whose CPU is wanted by others.
    mod wanted {
        crate::test_file_glue!(Files, Procs);
        crate::test_proc_glue!(Procs, Files);

        /// The running CPU, asked to yield.
        pub(super) fn ask() {
            let n = hal::cpu::cpu_number();
            let t = <Procs as crate::proc::ProcGlue>::sched();
            if t.cpu(n).is_none() {
                crate::sched::sched_init_cpu::<Procs>(n);
            }
            t.cpu(n)
                .unwrap()
                .set_schedflags(crate::sched::SPCF_SHOULDYIELD);
        }
    }

    /// One call of the purge.
    fn purge(limit: u32, collect: u32) -> u32 {
        pf_purge_expired_states::<Procs>(limit, collect)
    }

    /// The key of the `n`th connection.
    fn key(n: u16) -> PfStateKeyRef {
        testpf::key(0x0a00_0001, n, 0x0a00_0002, 80, n)
    }

    /// `n` states of one rule, inserted, the `i`th due in `secs(i)` seconds.
    fn states(n: u16, secs: impl Fn(u16) -> i32) -> Vec<PfStateRef> {
        let (kif, rule) = (testpf::TreeKif::new("em0"), testpf::rule());
        (0..n)
            .map(|i| {
                let st = state(&kif, &rule, None, &[], secs(i));
                let k = key(i);
                insert(&st, k.clone(), k).unwrap();
                st
            })
            .collect()
    }

    /// Which of `sts` are on the list.
    fn on_list(sts: &[PfStateRef]) -> Vec<usize> {
        let l = listed();
        (0..sts.len())
            .filter(|&i| l.iter().any(|st| PoolArc::ptr_eq(st, &sts[i])))
            .collect()
    }

    /// The items of the pools a state takes from.
    fn nouts() -> [u64; 5] {
        [
            PF_STATE_PL.nout(),
            PF_STATE_KEY_PL.nout(),
            PF_STATE_ITEM_PL.nout(),
            PF_RULE_PL.nout(),
            PF_RULE_ITEM_PL.nout(),
        ]
    }

    #[test]
    fn a_state_is_removed_once_and_released_after() {
        let _t = setup();
        let nout = nouts();
        let kif = testpf::TreeKif::new("em0");
        let rules = [(); 3].map(|()| testpf::rule());
        let [rule, anchor, matched] = &rules;
        let cur = || rules.each_ref().map(|r| r.states_cur());
        let on_kif = || kif.run.get(&*pf_lock()).pfik_states.get();
        let count = |i| PF_STATUS.fcounters.read()[i];
        let (ins, rem) = (count(FCNT_STATE_INSERT), count(FCNT_STATE_REMOVALS));
        for two in [false, true] {
            let st = state(&kif, rule, Some(anchor), &[matched, matched], 100);
            let (skw, sks) = (key(1), key(2));
            let sks = if two { sks } else { skw.clone() };
            insert(&st, skw.clone(), sks.clone()).unwrap();
            assert_eq!((cur(), on_kif(), PF_STATUS.states()), ([1, 1, 2], 1, 1));
            assert_ne!(st.id.get(), 0);
            assert_eq!(st.creatorid.get(), PF_STATUS.hostid.get());
            assert_eq!(listed().len(), 1);
            assert!(pf_state_key_isvalid(Some(&skw)) && pf_state_key_isvalid(Some(&sks)));
            {
                let r = pf_state_read();
                let found = pf_find_state_byid(&*r, st.id.get(), st.creatorid.get());
                assert!(core::ptr::eq(found.unwrap(), &*st));
            }

            // Removed: found no more, but on the list and in every count.
            for _ in 0..2 {
                remove(&st);
                let r = pf_state_read();
                assert!(PF_STATETBL.is_empty(&*r) && TREE_ID.is_empty(&*r));
                drop(r);
                assert_eq!(usize::from(st.timeout()), PFTM_UNLINKED);
                assert!(!pf_state_key_isvalid(Some(&skw)) && !pf_state_key_isvalid(Some(&sks)));
                assert_eq!((cur(), on_kif(), PF_STATUS.states()), ([1, 1, 2], 1, 1));
                assert_eq!(on_list(core::slice::from_ref(&st)), [0]);
                assert_eq!(PoolArc::count(&st), 2, "the test's and the list's");
            }
            // An unlinked state is over, whatever time it had.
            assert_eq!(purge(64, 64), 1);
            assert_eq!((cur(), on_kif(), PF_STATUS.states()), ([0, 0, 0], 0, 0));
            assert_eq!(PoolArc::count(&st), 1);
            none();
        }
        assert_eq!(count(FCNT_STATE_INSERT), ins + 2);
        assert_eq!(count(FCNT_STATE_REMOVALS), rem + 2);
        drop(rules);
        assert_eq!(nouts(), nout);
    }

    /// The states of a test that fails end with the next one's setup, and are not its failure.
    #[test]
    fn a_failed_test_leaves_its_states_to_no_other() {
        let failed = std::thread::spawn(|| {
            let _t = setup();
            let kif = testpf::TreeKif::new("em0");
            let st = state(&kif, &testpf::rule(), None, &[], 100);
            insert(&st, key(1), key(2)).unwrap();
            testpf::MEANT_TO_STAY.store(1, Ordering::Relaxed);
            panic!("a test that fails, as this one is asked to");
        });
        assert!(failed.join().is_err());
        let _t = setup();
        none();
    }

    /// The rules a state holds go with it when they are on no ruleset any more: its rule, its
    /// anchor's and the ones it matched on the way.
    #[test]
    fn the_last_state_of_a_dead_rule_releases_it() {
        let _t = testrule::setup();
        crate::net::pf::state::pf_test_reset();
        let rs = pf_main_ruleset().unwrap();
        let kif = testpf::TreeKif::new("em0");
        for part in 0..3 {
            let mut w = pf_lock();
            let (dead, held) = testrule::full(&mut w, rs, part == 1);
            drop(w);
            let plain = testpf::rule();
            let sts = [1u16, 2].map(|n| {
                let st = match part {
                    0 => state(&kif, &dead, None, &[], 1),
                    1 => state(&kif, &plain, Some(&dead), &[], 1),
                    _ => state(&kif, &plain, None, &[&dead, &plain], 1),
                };
                insert(&st, key(n), key(n + 10)).unwrap();
                st
            });
            pf_rm_rule(&mut pf_lock(), None, &dead);
            for (left, st) in [1u32, 0].into_iter().zip(&sts) {
                remove(st);
                assert!(held.all(&pf_lock()), "the count goes with the release");
                purge(64, 64);
                assert_eq!(dead.states_cur(), left);
                let w = pf_lock();
                assert_eq!((held.all(&w), held.none(&w)), (left == 1, left == 0));
            }
            none();
        }
        // The default rule is never released, however often its last state goes.
        pf_default_rule_init(&mut pf_lock()).unwrap();
        let dflt = crate::net::pf::rule::PF_DEFAULT_RULE.get().unwrap();
        for _ in 0..2 {
            let st = state(&kif, dflt, None, &[], 0);
            insert(&st, key(1), key(2)).unwrap();
            assert_eq!(purge(64, 64), 1);
            assert_eq!(dflt.states_cur(), 0);
        }
        none();
    }

    /// A client's connection through `synproxy` that its server never answered: the server's
    /// side is reset, as pf's own packet, in the state's routing domain.
    #[test]
    fn a_proxied_connection_is_reset_towards_its_server() {
        let _s = testpd::setup();
        crate::net::pf::state::pf_test_reset();
        let kif = testpf::TreeKif::new("em0");
        drop(ip_send_test_take());
        for (proxied, want) in [(false, 0), (true, 1)] {
            let st = state(&kif, &testpf::rule(), None, &[], 1);
            insert(&st, key(9), key(10)).unwrap();
            if proxied {
                st.src.state.set(PF_TCPS_PROXY_DST);
            }
            st.src.seqhi.set(0x0102_0304);
            st.src.seqlo.set(u32::MAX);
            remove(&st);
            let mut ml = ip_send_test_take();
            let mut sent = Vec::new();
            while let Some(m) = crate::net::mbuf::ml_dequeue(&mut ml) {
                sent.push(testpd::contents(&m));
            }
            assert_eq!(sent.len(), want);
            if let Some(b) = sent.first() {
                let k = st.key[PF_SK_WIRE].get().unwrap();
                assert_eq!(b[12..16], k.addr[1].addr8[..4], "from the client");
                assert_eq!(b[16..20], k.addr[0].addr8[..4], "to the server");
                assert_eq!(b[20..22], k.port[1].to_ne_bytes());
                assert_eq!(b[22..24], k.port[0].to_ne_bytes());
                assert_eq!(b[24..32], [1, 2, 3, 4, 0, 0, 0, 0]);
                assert_eq!(b[33], TH_RST | TH_ACK);
            }
            // Both ends of a TCP state are closed.
            assert_eq!(
                [&st.src, &st.dst].map(|p| p.state.get()),
                [TCPS_CLOSED as u8; 2]
            );
            end_all();
        }
    }

    #[test]
    fn a_purge_with_nothing_over_changes_nothing() {
        let _t = setup();
        assert_eq!(purge(100, 64), 100, "no state: its share is done");
        let sts = states(5, |_| 100);
        assert_eq!(purge(100, 64), 5);
        assert!(
            PF_PURGE.lock().is_none(),
            "the end: the next starts at the front"
        );
        assert_eq!(purge(2, 64), 2);
        assert_eq!(purge(2, 64), 2);
        assert!(PoolArc::ptr_eq(PF_PURGE.lock().as_ref().unwrap(), &sts[4]));
        assert_eq!(purge(2, 64), 1);
        assert!(PF_PURGE.lock().is_none());
        assert_eq!(purge(0, 64), 0);
        assert_eq!(on_list(&sts), [0, 1, 2, 3, 4]);
        assert!(
            sts.iter()
                .all(|st| usize::from(st.timeout()) == PFTM_TCP_FIRST_PACKET)
        );
        end_all();
    }

    /// A call ends the states it found over, `collect` at most, and the next goes on where it
    /// stopped; the locks were let go between them, so what is there may have changed.
    #[test]
    fn a_purge_goes_on_where_it_stopped() {
        let _t = setup();
        let nout = nouts();
        let odd = |i| if i % 2 == 1 { 0 } else { 100 };
        let sts = states(12, odd);
        // Two over among the first four.
        assert_eq!(purge(100, 2), 4);
        assert_eq!(on_list(&sts), [0, 2, 4, 5, 6, 7, 8, 9, 10, 11]);
        assert_eq!(PF_STATUS.states(), 10);

        // Between two calls: a state before the cursor is over, the cursor's own is removed by
        // an ioctl (it stays on the list), and one is inserted.
        due(&sts[0], 0);
        remove(&sts[4]);
        let more = state(&testpf::TreeKif::new("em0"), &testpf::rule(), None, &[], 0);
        insert(&more, key(50), key(51)).unwrap();
        // From the fifth on: itself, unlinked, and the sixth.
        assert_eq!(purge(100, 2), 2);
        assert_eq!(on_list(&sts), [0, 2, 6, 7, 8, 9, 10, 11]);

        // Between two calls the cursor's state left the list: from the front.
        due(&sts[6], 0);
        let cur = PF_PURGE.lock().take();
        assert!(PoolArc::ptr_eq(cur.as_ref().unwrap(), &sts[6]));
        assert_eq!(purge(100, 1), 1, "another caller, with no cursor");
        assert_eq!(on_list(&sts), [2, 6, 7, 8, 9, 10, 11]);
        assert_eq!(purge(100, 1), 2);
        assert_eq!(on_list(&sts), [2, 7, 8, 9, 10, 11]);
        drop(core::mem::replace(&mut *PF_PURGE.lock(), cur));
        assert_eq!(purge(100, 1), 2);
        assert_eq!(on_list(&sts), [2, 8, 9, 10, 11]);

        // The rest: the eighth's place is the cursor's.
        assert_eq!(purge(100, 64), 5);
        assert_eq!(on_list(&sts), [2, 8, 10]);
        assert_eq!(PoolArc::count(&more), 1);
        assert!(PF_PURGE.lock().is_none());
        end_all();
        drop((sts, more));
        assert_eq!(nouts(), nout);
    }

    /// Never more than the array holds, whatever is asked.
    #[test]
    fn a_purge_ends_sixty_four_states_at_most() {
        let _t = setup();
        let sts = states(150, |_| 0);
        for (done, left) in [(64, 86), (64, 22), (22, 0)] {
            assert_eq!(purge(1000, u32::MAX), done);
            assert_eq!(on_list(&sts).len(), left);
        }
        none();
    }

    #[test]
    fn a_purge_lets_go_of_a_wanted_cpu() {
        let _t = setup();
        let sts = states(4, |i| if i == 1 { 0 } else { 100 });
        wanted::ask();
        for (n, cursor) in [(1, Some(1)), (1, Some(2)), (1, Some(3)), (1, None)] {
            assert_eq!(pf_purge_expired_states::<wanted::Procs>(100, 64), n);
            let cur = PF_PURGE.lock().clone();
            let at = cur.map(|c| sts.iter().position(|st| PoolArc::ptr_eq(st, &c)).unwrap());
            assert_eq!(at, cursor);
        }
        assert_eq!(on_list(&sts), [0, 2, 3]);
        end_all();
    }

    /// Three callers at once over the same states, while a fourth thread inserts: every state
    /// that is over is ended once, and nobody waits on anybody for ever.
    #[test]
    fn purges_at_once_end_a_state_once() {
        let _t = setup();
        let nout = nouts();
        let rem = PF_STATUS.fcounters.read()[FCNT_STATE_REMOVALS];
        let (kif, rule) = (testpf::TreeKif::new("em0"), testpf::rule());
        let mk = |n: u16, secs| {
            let st = state(&kif, &rule, None, &[], secs);
            let k = key(n);
            insert(&st, k.clone(), k).unwrap();
        };
        (0..300).for_each(|n| mk(n, if n % 10 == 0 { 100 } else { 0 }));
        std::thread::scope(|s| {
            for _ in 0..3 {
                s.spawn(|| {
                    for _ in 0..200 {
                        purge(64, 16);
                    }
                });
            }
            s.spawn(|| (300..400).for_each(|n| mk(n, 0)));
        });
        while PF_STATUS.states() > 30 {
            purge(64, 64);
        }
        assert_eq!(listed().len(), 30);
        assert_eq!(rule.states_cur(), 30);
        assert_eq!(kif.run.get(&*pf_lock()).pfik_states.get(), 30);
        let ended = PF_STATUS.fcounters.read()[FCNT_STATE_REMOVALS] - rem;
        assert_eq!(ended, 370);
        end_all();
        drop(PF_PURGE.lock().take());
        drop(rule);
        assert_eq!(nouts(), nout);
    }

    /// A state counts in `states_halfopen` no more once it is removed, whatever a peer's update
    /// that had found it writes in it meanwhile (`docs/OPENBSD_BUGS.md` 908).
    #[test]
    fn a_removed_state_is_half_open_no_more() {
        const SYN: u8 = TCPS_SYN_SENT as u8;
        let _t = setup();
        let (kif, rule) = (testpf::TreeKif::new("em0"), testpf::rule());
        let open = || PF_STATUS.states_halfopen.load(Ordering::Relaxed);
        let none = open();
        let made = || {
            let st = state(&kif, &rule, None, &[], 100);
            st.src.state.set(SYN);
            insert(&st, key(1), key(2)).unwrap();
            assert_eq!(open(), none + 1);
            st
        };

        // The last word is the peer's.
        let st = made();
        st.uncount_half_open();
        assert_eq!(open(), none + 1);
        for _ in 0..2 {
            st.end_half_open();
            assert_eq!(open(), none);
        }
        drop(st);
        end_all();
        assert_eq!(open(), none);

        // The removal asks nobody: a state that counts, and whose peers it does not write (it
        // writes a TCP state's alone), is as one that a peer's update wrote after it. The race
        // itself is a few instructions wide, and no thread beside the removal meets it.
        let st = state(&kif, &rule, None, &[], 100);
        st.src.state.set(SYN);
        let udp = |n| {
            let k = [PfAddr::default(); 2];
            let k = PfStateKey::new(k, [n, 53], 0, n, AF_INET, IPPROTO_UDP as u8);
            PF_STATE_KEY_PL.get_homed(PR_NOWAIT, || k).unwrap()
        };
        insert(&st, udp(1), udp(2)).unwrap();
        assert_eq!(open(), none);
        testpf::count_half_open(&st);
        assert_eq!(open(), none + 1);
        remove(&st);
        assert_eq!(st.src.state.get(), SYN);
        assert_eq!(open(), none);
        drop(st);
        end_all();
        assert_eq!(open(), none);
    }

    /// The states against a map: connections come, meet others on either key, close, are
    /// removed, time out and are purged, in a seeded order; whatever a lookup or the list
    /// answers is what the map says.
    #[test]
    fn the_state_table_agrees_with_a_model() {
        const KEYS: usize = 12;
        #[derive(Clone)]
        struct Model {
            st: PfStateRef,
            keys: [u16; 2],
            kif: usize,
        }
        let _t = setup();
        let nout = nouts();
        let kifs = ["em0", "em1"].map(testpf::TreeKif::new);
        let rule = testpf::rule();
        let mut r = Rng(0x5e2);
        // By id, those a packet can find; every one on the list; how many met another.
        let mut live: BTreeMap<u64, Model> = BTreeMap::new();
        let mut list: Vec<PfStateRef> = Vec::new();
        let (mut refused, mut reused) = (0, 0);
        for step in 0..4000 {
            let pick = |r: &mut Rng, live: &BTreeMap<u64, Model>| {
                let n = r.below(live.len().max(1));
                live.values().nth(n).cloned()
            };
            match r.below(10) {
                0..=4 => {
                    let kif = r.below(2);
                    let a = r.below(KEYS) as u16;
                    // Half have one key; two keys are never equal.
                    let b = if r.below(2) == 0 {
                        a
                    } else {
                        (a + 1 + r.below(KEYS - 1) as u16) % KEYS as u16
                    };
                    let st = state(&kifs[kif], &rule, None, &[], 100);
                    for p in [&st.src, &st.dst] {
                        p.state.set(TCPS_ESTABLISHED as u8);
                    }
                    let skw = key(a);
                    let sks = if a == b { skw.clone() } else { key(b) };
                    let got = insert(&st, skw, sks).is_ok();
                    // On each key at most one state of an interface: a closed one makes way.
                    let mut ok = true;
                    let sides = if a == b { &[a][..] } else { &[a, b] };
                    for &k in sides {
                        let hit = live
                            .iter()
                            .find(|(_, m)| m.kif == kif && m.keys.contains(&k))
                            .map(|(&id, m)| (id, m.st.dst.state.get()));
                        // The insertion closed it, if it was in the way and reusable.
                        match hit {
                            Some((id, s)) if s == TCPS_CLOSED as u8 => {
                                live.remove(&id);
                                reused += 1;
                            }
                            Some(_) => {
                                ok = false;
                                refused += 1;
                                break;
                            }
                            None => {}
                        }
                    }
                    assert_eq!(got, ok, "step {step}");
                    if got {
                        let keys = [a, b];
                        list.push(st.clone());
                        live.insert(st.id.get(), Model { st, keys, kif });
                    } else {
                        assert_eq!(PoolArc::count(&st), 1);
                    }
                }
                5 | 6 => {
                    if let Some(m) = pick(&mut r, &live) {
                        for p in [&m.st.src, &m.st.dst] {
                            p.state.set(TCPS_TIME_WAIT as u8);
                        }
                    }
                }
                7 => {
                    if let Some(m) = pick(&mut r, &live) {
                        live.remove(&m.st.id.get());
                        remove(&m.st);
                    }
                }
                8 => {
                    if let Some(m) = pick(&mut r, &live) {
                        due(&m.st, 0);
                    }
                }
                _ => {
                    let (limit, collect) = (r.below(30) as u32, 1 + r.below(8) as u32);
                    let scanned = purge(limit, collect);
                    assert!(scanned <= limit);
                    let left: BTreeSet<_> = listed().iter().map(PoolArc::as_ptr).collect();
                    let over = |st: &PfStateRef| {
                        usize::from(st.timeout()) == PFTM_UNLINKED
                            || i64::from(st.expire.get()) < getuptime()
                    };
                    let before = list.len();
                    list.retain(|st| {
                        let stays = left.contains(&PoolArc::as_ptr(st));
                        assert!(stays || over(st), "a state whose time is not over");
                        if !stays {
                            assert_eq!(usize::from(st.timeout()), PFTM_UNLINKED);
                            live.remove(&st.id.get());
                        }
                        stays
                    });
                    assert!(before - list.len() <= collect as usize);
                }
            }
            let l = listed();
            assert_eq!(l.len(), list.len());
            assert!(l.iter().zip(&list).all(|(a, b)| PoolArc::ptr_eq(a, b)));
            assert_eq!(PF_STATUS.states() as usize, list.len());
            assert_eq!(rule.states_cur() as usize, list.len());
            let rd = pf_state_read();
            let ids: Vec<u64> = TREE_ID.iter(&*rd).map(|st| st.id.get()).collect();
            assert!(ids.iter().eq(live.keys()), "step {step}");
            let used: BTreeSet<u16> = live.values().flat_map(|m| m.keys).collect();
            assert_eq!(PF_STATETBL.iter(&*rd).count(), used.len());
            for m in live.values() {
                let f = pf_find_state_byid(&*rd, m.st.id.get(), m.st.creatorid.get());
                assert!(core::ptr::eq(f.unwrap(), &*m.st));
            }
        }
        assert!(refused > 100 && reused > 100, "{refused} {reused}");
        for st in &list {
            due(st, 0);
        }
        while PF_STATUS.states() != 0 {
            purge(1000, 64);
        }
        none();
        drop((live, list, rule));
        assert_eq!(nouts(), nout);
    }

    /// A second looks at `1/interval` of the states; with none, or its share done, the next
    /// second comes, and one state is done in one call (`docs/OPENBSD_BUGS.md` 653).
    #[test]
    fn the_purge_runs_every_second() {
        let _t = setup();
        pf_purge_init::<Procs>();
        assert!(PF_PURGE_STATES_TASK.is_fixed() || PF_PURGE_STATES_TASK.work().is_some());
        for (states, interval, want) in [
            (1000, 0, 1000),
            (1000, 1, 1000),
            (1000, 10, 100),
            (9, 10, 0),
            (1, 1, 1),
        ] {
            assert_eq!(second_s_share(states, interval), want);
        }
        let armed = || {
            let to = pin_static(&PF_PURGE_STATES_TO);
            let was = to.pending();
            let _ = to.del();
            was && !PF_PURGE_STATES_TASK.pending()
        };
        pf_purge_states_tick(ptr::null_mut());
        assert!(armed(), "no state");
        let sts = states(1, |_| 100);
        for share in [0, 1] {
            PF_PURGE_STATES_LIMIT.store(share, Ordering::Relaxed);
            pf_purge_states::<Procs>(ptr::null_mut());
            assert!(armed(), "one state, one call");
        }
        drop(sts);
        end_all();
    }

    /// A run of the other purge ends the source nodes, the limiters' sources and the datagrams
    /// in reassembly that are over, each kind by its own time, and those alone. The next is an
    /// interval after it, which is a second at the least; its timeout's tick queues the task.
    #[test]
    fn every_interval_the_rest_that_is_over_goes() {
        // The wheel's clock stands still.
        let _w = timeout::tests::LOCK
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        timeout::startup(100, 10_000, 10_000_000);
        let _s = testpd::setup();
        let _queue = systqmp_hold();
        pf_normalize_init(64 * 1024).unwrap();
        pf_default_rule_init(&mut pf_lock()).unwrap();
        pf_norm_test_reset();
        PF_STATUS.reass.set(PF_REASS_ENABLED);
        let addr = |n| {
            let mut a = PfAddr::zeroed();
            a.addr8[..4].copy_from_slice(&[10, 0, n, 1]);
            a
        };
        let rule = testpf::rule();
        let mut w = pf_lock();
        let lim = testlim::sourcelim(&mut w, 7);
        let nodes = [0, 1].map(|n| {
            let (mut sn, src) = (None, addr(n));
            let made = pf_insert_src_node(
                &mut w, &mut sn, &rule, PF_SN_NONE, AF_INET, &src, None, None,
            );
            assert!(made);
            sn.unwrap()
        });
        let sources = [2, 3].map(|n| testlim::source(&mut w, &lim, AF_INET, 0, &addr(n)));
        // The `i`th node and the `i`th source were over so long ago, or are in so long.
        let over = |w: &PfWrite, i: usize, ago: i64| {
            nodes[i]
                .run
                .get(&**w)
                .expire
                .set((getuptime() - ago) as i32);
            sources[i]
                .run
                .get(&**w)
                .pfsr_empty_ts
                .set(getuptime() - ago);
        };
        over(&w, 0, 1000);
        over(&w, 1, -1000);
        drop(w);
        // The first fragment of a datagram, waiting for the others.
        let b = testpd::frag4(7, 0, IP_MF, &[0; 8]);
        let mut pd = PfPdesc {
            m: Some(testpd::mbuf(&b, true)),
            dir: PF_IN,
            af: AF_INET,
            ..PfPdesc::default()
        };
        assert_eq!(pf_normalize_ip(&mut pd, &mut 0), PF_PASS);
        assert!(pd.m.is_none() && PF_STATUS.fragments.get() == 1);

        let there = || {
            let on = nodes.each_ref().map(|n| n.entry.is_linked());
            // The limiter's own handle.
            let kept = sources.each_ref().map(|s| PoolArc::count(s) > 1);
            (on, kept, PF_STATUS.fragments.get())
        };
        // How long until the next run.
        let run = |interval| {
            pf_default_timeout_set(&pf_lock(), PFTM_INTERVAL, interval);
            pf_purge(ptr::null_mut());
            let due = PF_PURGE_TO.time().wrapping_sub(ticks());
            assert!(PF_PURGE_TO.del() && !PF_PURGE_TASK.pending());
            due
        };
        assert_eq!(run(30), 30 * 100 + 1);
        assert_eq!(there(), ([false, true], [false, true], 1));
        pf_default_timeout_set(&pf_lock(), PFTM_FRAG, 0);
        assert_eq!(run(0), 100 + 1);
        assert_eq!(there(), ([false, true], [false, true], 0));
        over(&pf_lock(), 1, 1000);
        assert_eq!(run(1), 100 + 1);
        assert_eq!(there(), ([false; 2], [false; 2], 0));

        pf_purge_tick(ptr::null_mut());
        assert!(PF_PURGE_TASK.pending() && !PF_PURGE_TO.pending());
        assert!(task_del(&SYSTQMP, &PF_PURGE_TASK));

        let mut w = pf_lock();
        PF_SOURCELIM_ID_TREE_ACTIVE.remove(&mut *w, &lim);
        pf_default_rule_init(&mut w).unwrap();
    }
}
/* </TESTS> */
