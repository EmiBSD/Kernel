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
/* </LICENSES> */

/* <CODE> */
//! Host microbenchmarks of pf's per-packet paths (decision 43; D-13, N6.7b1; U16, N8.0c):
//! what `pfr_match_addr`, `pf_test` and the state purge cost, over bsd's pool(9), malloc(9)
//! and mbufs on host memory and the kernel crate's doubles. Never part of a kernel image; it
//! measures and changes nothing. The same file ran before and after pf's tables moved from
//! bsd's `radix.rs` onto the kernel's radix tree (N6.7b1); its `pf.test.*` and `pf.purge.*`
//! rows are N8's "before" (N8.0c): the lane that moves pf out of `bsd` deletes this file and
//! writes the same op names over the kernel's shape in `sys/kernel/benches/`.
//!
//! `cargo bench -p bsd --bench legacy_pf` (release: the `bench` profile) or with
//! `--profile dev`. Arguments: `list`; the names of the benches to run (all by default).
//!
//! The world is the boot's order (`init_main`): the page system and malloc(9), `mbinit`
//! (which registers pf's hooks with the kernel's network code), `procinit`, the timeout wheel,
//! `ifinit` and the softnets, the routing tables, then the pseudo-devices `pf` and `loop` as
//! GENERIC lists them, under the kernel lock (`pfattach`, then `loopattach`, whose `lo0` gets
//! its kif from pf's hook).
//! Rules are loaded as pfctl(8) loads them, `DIOCXBEGIN`, `DIOCADDRULE` and `DIOCXCOMMIT` on
//! `/dev/pf` (`pfioctl`, under the kernel lock), and pf is started with `DIOCSTART`; the two
//! purge timeouts that `DIOCSTART` arms are taken off again (`timeout_del`), so no purge but
//! the bench's runs.
//!
//! What an op is, and its cost against the C:
//! - `pf.table.match`: `pfr_match_addr` of an IPv4 address inside one of the 1,000 /24
//!   networks of an active table (the key built, the radix match, the negation test, the
//!   match counter).
//! - `pf.table.stats`: `pfr_update_stats` of a passed packet to the same address, the table
//!   keeping counters and the entry's block installed (N8.5b: the kernel's `benches/pf.rs`
//!   has the same row).
//! - `pf.test.state-hit.in`: `pf_test(AF_INET, PF_IN, lo0, &mut m)` of a TCP ACK of an
//!   established connection (10.0.0.2:40000 -> 10.0.0.1:22, the state made by its SYN under
//!   `pass proto tcp keep state`, pfctl's default `flags S/SA`), the state table holding
//!   1,000 states. The mbuf is rebuilt per op from a 40-byte template (`m_gethdr`,
//!   `m_copyback`) and freed after (`m_freem`): that rebuild is inside the timed loop, and
//!   the kernel's version of this row must keep it there for the comparison to hold. The C:
//!   one RB lookup in the state tree (`pf_find_state`, `pf.c:1411-1470`), the TCP window
//!   check, no allocation (`pf_test`, `pf.c:8300`); its lock transitions are lane 5a's table,
//!   not asserted here.
//! - `pf.test.state-hit.out`: the same connection's ACK the other way, `PF_OUT`. A fresh
//!   mbuf carries no cached state key (`pf_mbuf_statekey`, set only on a packet pf saw come
//!   in, the forwarding path) and no inpcb (no socket here), so this is the out direction's
//!   RB lookup, as for a locally generated packet whose socket has not cached its key yet.
//! - `pf.purge.scan-1k`: `pf_purge_expired_states(1000, 64)` (64: the C's
//!   `pf_purge_states_collect`) over the 1,000 live states, none expired: the whole list
//!   walked from its head to its tail once per op. The C: one `TAILQ_NEXT` per state under
//!   the state list's read lock, the list mutex only for the head and tail snapshot
//!   (`pf.c:2274-2335`): O(n) a call, O(1) a step.
//! - `pf.test.rules-32`: `pf_test(AF_INET, PF_IN, lo0, &mut m)` of a TCP SYN that matches no
//!   state (an RB lookup that misses over the same 1,000 states) against a ruleset of 32
//!   rules `pass in proto tcp to port P no state`, P = 1001..1032, the packet to 1032: only
//!   the last rule matches. The rules differ only in their destination port, so each rule's
//!   skip step on that field points at the next rule and the walk visits the 32, as on a
//!   real ruleset whose rules differ there (`pf_calc_skip_steps`). Same mbuf rebuild as
//!   above. It runs after the rows above: it replaces the ruleset.
//! - `pf.rule.*` (N8.5g1; the kernel's `benches/pf.rs` has the same rows): `pf_test_rule` of a
//!   TCP SYN from 10.0.0.2 to 10.0.0.1:50 coming in on `lo0`, a member of the group `lo`: the
//!   same mbuf rebuild, `pf_setup_pdesc`, `PF_LOCK` taken, the rules asked, `PF_LOCK` given back
//!   and the mbuf freed, all of it in the timed loop, under one shared holding of the net lock.
//!   - `pf.rule.walk-32`: the 32 rules above, none of which matches, then `pass in proto tcp no
//!     state`: the walk visits the 33.
//!   - `pf.rule.walk-32.anchors`: the same 32 in four anchors of eight, called one after the
//!     other, and the last rule after them.
//!   - `pf.rule.walk-group`: the one rule `pass in on lo proto tcp no state`.
//!   - `pf.rule.create-state`: the one rule `pass in proto tcp keep state flags S/SA`: a state
//!     made for each of 1,000 source ports, beside the 1,000 there are. Their removal, between
//!     the runs of 1,000, is not timed.

#![forbid(unsafe_code)]

use std::boxed::Box;
use std::hint::black_box;
use std::sync::atomic::Ordering;
use std::time::{Duration, Instant};
use std::vec::Vec;

use bsd::kern::kern_malloc::kmeminit;
use bsd::kern::kern_rwlock::{rw_enter_write, rw_exit_write};
use bsd::kern::kern_timeout::{timeout_del, timeout_startup};
use bsd::kern::proc_glue::{BsdProcGlue, BsdProcessG, BsdThreadG, procinit};
use bsd::kern::uipc_mbuf::{m_copyback, m_freem, m_gethdr, mbinit};
use bsd::kern::vm_bsd::{uvm_page_init, uvm_page_physload};
use bsd::machine::Machine;
use bsd::machine::cons::consinit;
use bsd::machine::pmap::Pmap;
use bsd::net::if_::{ifinit, softnet_init};
use bsd::net::pf::{
    PF_PURGE_STATES_TO, PF_PURGE_TO, PF_STATE_LIST, PF_STATUS, pf_free_state,
    pf_purge_expired_states, pf_remove_state, pf_setup_pdesc, pf_test, pf_test_rule,
};
use bsd::net::pf_if::pfi_kif_get;
use bsd::net::pf_ioctl::{PF_DEFAULT_RULE, pfattach, pfioctl};
use bsd::net::pf_ruleset::pf_main_ruleset;
use bsd::net::pf_table::{
    PFR_KTABLES, PfrBuf, pfr_add_addrs, pfr_add_tables, pfr_lookup_table, pfr_match_addr,
    pfr_update_stats,
};
use bsd::net::pfvar::{
    DIOCADDRULE, DIOCGETRULE, DIOCGETRULES, DIOCSTART, DIOCXBEGIN, DIOCXCOMMIT, DIOCXEND,
    PF_ADDR_ADDRMASK, PF_ADDR_NONE, PF_IN, PF_OP_EQ, PF_OUT, PF_PASS, PF_STATE_NORMAL,
    PF_TRANS_RULESET, PFR_TFLAG_COUNTERS, PfAddr, PfRule, PfiKif, PfiocRule, PfiocTrans,
    PfiocTransE, PfrAddr, PfrTable, pf_abi_bytes, pf_abi_read, pf_abi_zeroed,
};
use bsd::net::pfvar_priv::{PfPdesc, PfState, pf_lock, pf_unlock};
use bsd::net::rtable::rtable_init;
use bsd::netinet::in_::InAddr;
use bsd::sys::ioctl::ioctl_ret;
use bsd::sys::mbuf::{M_DONTWAIT, MT_DATA};
use bsd::sys::param::{PAGE_MASK, PAGE_SIZE};
use bsd::sys::proc::{Proc, ProcExt, Process};
use bsd::sys::socket::AF_INET;
use bsd::sys::systm::{
    PHYSMEM, kernel_lock, kernel_unlock, net_lock, net_lock_shared, net_unlock, net_unlock_shared,
};
use bsd::sys::types::Vaddr;
use hal::vm::param::atop;
use hal::vm::uvmexp::UVMEXP;
use kernel::net::if_::IFNETLIST;
use kernel::net::if_loop::loopattach;
use kernel::proc::cred::crget;
use libkern::string::strlcpy::strlcpy;
use sysdefs::file::fcntl::{FREAD, FWRITE};
use sysdefs::netinet::in_::IPPROTO_TCP;
use sysdefs::netinet::tcp::{TH_ACK, TH_SYN};

/// Ops per measurement of the sub-microsecond rows.
const OPS: usize = 1_000_000;

/// Ops per measurement of `pf_test`, which costs about a microsecond or more.
const OPS_TEST: usize = 200_000;

/// Ops per measurement of the purge scan (a walk of 1,000 states per op).
const OPS_PURGE: usize = 20_000;

/// Repetitions per bench.
const REPS: usize = 7;

/// The host memory loaded as the physical memory.
const BLOCK_BYTES: usize = 32 << 20;

/// The networks of the table.
const NETS: u32 = 1000;

/// The states of the state table.
const STATES: u16 = 1000;

/// The rules of `pf.test.rules-32`.
const RULES: u16 = 32;

/// The host side of the connections (pf sees them on `lo0`).
const LOCAL: [u8; 4] = [10, 0, 0, 1];

/// The peer of the connections.
const PEER: [u8; 4] = [10, 0, 0, 2];

/// ns per op of `REPS` repetitions of `f` (which returns the time of `ops` ops): min, median,
/// max.
fn measure(ops: usize, mut f: impl FnMut() -> Duration) -> (f64, f64, f64) {
    black_box(f());
    let mut v: Vec<f64> = (0..REPS)
        .map(|_| f().as_nanos() as f64 / ops as f64)
        .collect();
    v.sort_by(f64::total_cmp);
    (v[0], v[v.len() / 2], v[v.len() - 1])
}

/// A block of host memory as the physical memory, the page system and `kmeminit`, as bsd's
/// host tests bring them up (`setup_real_memory`), once for the process.
fn host_memory() {
    kernel::testutil::install();
    UVMEXP.pagesize.store(PAGE_SIZE as i32, Ordering::Relaxed);
    kernel::vm::page::uvm_setpagesize();
    let block: &'static mut [u8] = std::vec![0u8; BLOCK_BYTES + PAGE_SIZE].leak();
    let base = (block.as_ptr() as usize + PAGE_MASK) & !PAGE_MASK;
    let (start, end) = (atop(base), atop(base + BLOCK_BYTES));
    uvm_page_physload(start, end, start, end, 0);
    PHYSMEM.store(end - start, Ordering::Relaxed);
    let (mut s, mut e) = (Vaddr::new(0), Vaddr::new(0));
    uvm_page_init(&mut s, &mut e);
    <Machine as Pmap>::pmap_bootstrap_lazy();
    kmeminit();
    consinit();
}

/// The network and pf, in `init_main`'s order (the module's doc); `lo0`.
fn network() -> &'static kernel::net::if_var::Ifnet {
    kernel::sched::sched_init_cpu::<BsdProcGlue>(hal::cpu::cpu_number());
    timeout_startup();
    mbinit();
    procinit();
    ifinit();
    softnet_init();
    rtable_init();
    kernel::net::route::route_init();
    // The pseudo-devices attach under the kernel lock, as `init_main` holds it then.
    kernel_lock();
    pfattach(1);
    loopattach(1);
    kernel_unlock();
    PFR_KTABLES.init();
    match IFNETLIST.iter().next() {
        Some(lo0) => lo0,
        None => fail("lo0 was not attached"),
    }
}

/// Stops the run with `why`.
fn fail(why: &str) -> ! {
    eprintln!("legacy_pf: {why}");
    std::process::exit(1);
}

/// A thread of a root process (leaked: it lives for the run), for `/dev/pf`.
fn thread() -> &'static Proc {
    let pr: &'static Process = Box::leak(Box::new(Process::new(1, BsdProcessG::new())));
    let p: &'static Proc = Box::leak(Box::new(Proc::new_static(pr, BsdThreadG::new())));
    p.place();
    drop(p.set_cred(crget()));
    drop(pr.set_ucred(crget()));
    p
}

/// `ioctl(/dev/pf, cmd, data)` opened read-write, under the kernel lock as `sys_ioctl`'s
/// device switch calls it.
fn ioctl(cmd: u64, data: &mut [u8], p: &Proc) {
    kernel_lock();
    let r = pfioctl(0, cmd, data, FREAD | FWRITE, p);
    kernel_unlock();
    if let Err(e) = r {
        fail(&std::format!("pfioctl {cmd:#x}: {e:?}"));
    }
}

/// A rule as pfctl(8) sends `pass [in] proto tcp [to port P] keep state | no state`: `dir`
/// 0 for both directions, `dport` 0 for any; keep state with pfctl's default `flags S/SA`.
fn rule(dir: u8, dport: u16, keep: bool) -> Box<PfiocRule> {
    let mut pr = pf_abi_zeroed::<PfiocRule>();
    pr.rule.action = PF_PASS;
    pr.rule.direction = dir;
    pr.rule.af = AF_INET;
    pr.rule.proto = IPPROTO_TCP as u8;
    if keep {
        pr.rule.keep_state = PF_STATE_NORMAL;
        pr.rule.flags = TH_SYN;
        pr.rule.flagset = TH_SYN | TH_ACK;
    }
    pr.rule.rtableid = -1;
    pr.rule.onrdomain = -1;
    pr.rule.src.addr.type_.set(PF_ADDR_ADDRMASK);
    pr.rule.dst.addr.type_.set(PF_ADDR_ADDRMASK);
    if dport != 0 {
        pr.rule.dst.port[0].set(dport.to_be());
        pr.rule.dst.port_op.set(PF_OP_EQ);
    }
    pr.rule.nat.addr.type_.set(PF_ADDR_NONE);
    pr.rule.rdr.addr.type_.set(PF_ADDR_NONE);
    pr.rule.route.addr.type_.set(PF_ADDR_NONE);
    pr
}

/// Installs `rules` as the main ruleset, in one transaction, as pfctl(8) does.
fn load(rules: &mut [Box<PfiocRule>], p: &Proc) {
    load_sets(&mut [(b"", rules)], p);
}

/// Installs the rulesets `sets`, each with the path of its anchor, in one transaction.
fn load_sets(sets: &mut [(&[u8], &mut [Box<PfiocRule>])], p: &Proc) {
    let mut es: Vec<PfiocTransE> = sets
        .iter()
        .map(|(path, _)| {
            let mut anchor = [0; bsd::sys::syslimits::PATH_MAX];
            anchor[..path.len()].copy_from_slice(path);
            PfiocTransE {
                type_: PF_TRANS_RULESET,
                anchor,
                ticket: 0,
            }
        })
        .collect();
    let io = PfiocTrans {
        size: es.len() as i32,
        esize: size_of::<PfiocTransE>() as i32,
        array: es.as_mut_ptr() as usize,
    };
    let mut data = std::vec![0u8; size_of::<PfiocTrans>()];
    ioctl_ret(&mut data, &io);
    ioctl(DIOCXBEGIN, &mut data, p);
    for ((_, rules), e) in sets.iter_mut().zip(&es) {
        for r in rules.iter_mut() {
            (r.ticket, r.anchor) = (e.ticket, e.anchor);
            let mut d = pf_abi_bytes(&**r).to_vec();
            ioctl(DIOCADDRULE, &mut d, p);
        }
    }
    let mut data = std::vec![0u8; size_of::<PfiocTrans>()];
    ioctl_ret(&mut data, &io);
    ioctl(DIOCXCOMMIT, &mut data, p);
}

/// The packet counters (`packets[in]`, `packets[out]`) of rule `nr` of the main ruleset, as
/// `pfctl -vsr` reads them: `DIOCGETRULES` for the walk's ticket, `DIOCGETRULE` up to rule
/// `nr`, `DIOCXEND`.
fn rule_packets(nr: u32, p: &Proc) -> [u64; 2] {
    let mut data = pf_abi_bytes(&*pf_abi_zeroed::<PfiocRule>()).to_vec();
    ioctl(DIOCGETRULES, &mut data, p);
    let walk = pf_abi_read::<PfiocRule>(&data);
    if walk.nr <= nr {
        fail(&std::format!("no rule {nr} in a ruleset of {}", walk.nr));
    }
    let mut got = pf_abi_zeroed::<PfiocRule>();
    for _ in 0..=nr {
        let mut d = pf_abi_bytes(&*walk).to_vec();
        ioctl(DIOCGETRULE, &mut d, p);
        got = pf_abi_read::<PfiocRule>(&d);
    }
    if got.nr != nr {
        fail(&std::format!("DIOCGETRULE gave rule {}, not {nr}", got.nr));
    }
    let mut end = (walk.ticket as i32).to_ne_bytes();
    ioctl(DIOCXEND, &mut end, p);
    [got.rule.packets[0].get(), got.rule.packets[1].get()]
}

/// The default rule's packet counter of direction `dir`: it moves only when a packet
/// matched no state and no rule (`pf_counters_inc` counts the rule that decided).
fn default_packets(dir: u8) -> u64 {
    PF_DEFAULT_RULE.packets[usize::from(dir == PF_OUT)].get()
}

/// The one's-complement sum of `b` as 16-bit big-endian words, folded.
fn csum(mut sum: u32, b: &[u8]) -> u32 {
    for w in b.chunks(2) {
        let hi = u32::from(w[0]) << 8;
        sum += hi | w.get(1).map_or(0, |&lo| u32::from(lo));
    }
    while sum > 0xffff {
        sum = (sum & 0xffff) + (sum >> 16);
    }
    sum
}

/// An IPv4 TCP segment `src:sport -> dst:dport`, no payload, its two checksums right.
fn tcp4(
    src: [u8; 4],
    dst: [u8; 4],
    sport: u16,
    dport: u16,
    seq: u32,
    ack: u32,
    flags: u8,
) -> [u8; 40] {
    let mut b = [0u8; 40];
    b[0] = 0x45;
    b[2..4].copy_from_slice(&40u16.to_be_bytes());
    b[8] = 64;
    b[9] = IPPROTO_TCP as u8;
    b[12..16].copy_from_slice(&src);
    b[16..20].copy_from_slice(&dst);
    let ip = !csum(0, &b[..20]) as u16;
    b[10..12].copy_from_slice(&ip.to_be_bytes());
    b[20..22].copy_from_slice(&sport.to_be_bytes());
    b[22..24].copy_from_slice(&dport.to_be_bytes());
    b[24..28].copy_from_slice(&seq.to_be_bytes());
    b[28..32].copy_from_slice(&ack.to_be_bytes());
    b[32] = 5 << 4;
    b[33] = flags;
    b[34..36].copy_from_slice(&65535u16.to_be_bytes());
    let mut pseudo = [0u8; 12];
    pseudo[..4].copy_from_slice(&src);
    pseudo[4..8].copy_from_slice(&dst);
    pseudo[9] = IPPROTO_TCP as u8;
    pseudo[10..12].copy_from_slice(&20u16.to_be_bytes());
    let th = !csum(csum(0, &pseudo), &b[20..]) as u16;
    b[36..38].copy_from_slice(&th.to_be_bytes());
    b
}

/// `pf_test(AF_INET, dir, ifp)` of a packet header mbuf made from `bytes`, as a driver's
/// receive or the stack's send hands one over; the action, the mbuf freed whatever pf did.
fn test4(dir: u8, ifp: &'static kernel::net::if_var::Ifnet, bytes: &[u8]) -> u8 {
    let Some(m) = m_gethdr(M_DONTWAIT, MT_DATA) else {
        fail("no mbuf");
    };
    if m_copyback(m, 0, bytes, M_DONTWAIT).is_err() {
        fail("m_copyback");
    }
    let mut m0 = Some(m);
    let action = pf_test(AF_INET, dir, ifp, &mut m0);
    m_freem(m0);
    action
}

/// One op of `pf.rule.*`: the packet `bytes` coming in on `kif`; the rule that decided and the
/// state made.
fn judge(
    kif: Option<&'static PfiKif>,
    bytes: &[u8],
) -> (Option<&'static PfRule>, Option<&'static PfState>) {
    let Some(m) = m_gethdr(M_DONTWAIT, MT_DATA) else {
        fail("no mbuf");
    };
    if m_copyback(m, 0, bytes, M_DONTWAIT).is_err() {
        fail("m_copyback");
    }
    let (mut pd, mut reason) = (PfPdesc::new(), 0);
    if pf_setup_pdesc(&mut pd, AF_INET, PF_IN, kif, m, &mut reason) != PF_PASS {
        fail("the packet was not described");
    }
    let (mut r, mut st, mut a, mut ruleset) = (None, None, None, None);
    pf_lock();
    let action = pf_test_rule(&mut pd, &mut r, &mut st, &mut a, &mut ruleset, &mut reason);
    pf_unlock();
    if action != PF_PASS {
        fail("the packet was not passed");
    }
    m_freem(pd.m);
    (r, st)
}

/// The states `made` ended and freed, as `DIOCKILLSTATES` does.
fn end(made: &mut Vec<&'static PfState>) {
    rw_enter_write(&PF_STATE_LIST.pfs_rwl);
    pf_lock();
    for st in made.drain(..) {
        pf_remove_state(st);
        pf_free_state(st);
    }
    pf_unlock();
    rw_exit_write(&PF_STATE_LIST.pfs_rwl);
}

/// The rows of `pf.rule.*` that `wanted` names.
fn rule_rows(
    names: &[&str],
    wanted: &dyn Fn(&str) -> bool,
    report: &dyn Fn(&str, (f64, f64, f64)),
    p: &Proc,
) {
    net_lock();
    pf_lock();
    let kif = pfi_kif_get(b"lo0", None);
    pf_unlock();
    net_unlock();
    let ports =
        || -> Vec<Box<PfiocRule>> { (1..=RULES).map(|i| rule(PF_IN, 1000 + i, false)).collect() };
    let any = |keep| rule(PF_IN, 0, keep);
    let syn = |sport| tcp4(PEER, LOCAL, sport, 50, 7, 0, TH_SYN);
    let bytes = syn(50_000);
    // The last rule of the main ruleset decides each op, and makes no state.
    let walk = |name: &str, last: u32| {
        net_lock_shared();
        let r = measure(OPS_TEST, || {
            let t = Instant::now();
            for _ in 0..OPS_TEST {
                let (r, st) = judge(kif, black_box(&bytes));
                if st.is_some() || r.map(|r| r.nr.get()) != Some(last) {
                    fail("another rule decided");
                }
            }
            t.elapsed()
        });
        net_unlock_shared();
        report(name, r);
    };

    if wanted(names[0]) {
        let mut rules = ports();
        rules.push(any(false));
        load(&mut rules, p);
        walk(names[0], u32::from(RULES));
    }
    if wanted(names[1]) {
        let anchors: [&[u8]; 4] = [b"a0", b"a1", b"a2", b"a3"];
        let mut main: Vec<Box<PfiocRule>> = anchors
            .iter()
            .map(|call| {
                let mut r = any(false);
                (r.rule.af, r.rule.proto) = (0, 0);
                r.anchor_call[..call.len()].copy_from_slice(call);
                r
            })
            .collect();
        main.push(any(false));
        let mut rules = ports();
        let each = rules.len() / anchors.len();
        let mut sets = std::vec![(&b""[..], &mut main[..])];
        sets.extend(anchors.into_iter().zip(rules.chunks_mut(each)));
        load_sets(&mut sets, p);
        walk(names[1], anchors.len() as u32);
        let mut none: [Vec<Box<PfiocRule>>; 5] = Default::default();
        let paths = [&b""[..]].into_iter().chain(anchors);
        let mut sets: Vec<(&[u8], &mut [Box<PfiocRule>])> = paths
            .zip(&mut none)
            .map(|(at, rules)| (at, &mut rules[..]))
            .collect();
        load_sets(&mut sets, p);
    }
    if wanted(names[2]) {
        let mut r = any(false);
        r.rule.ifname[..2].copy_from_slice(b"lo");
        load(&mut [r], p);
        walk(names[2], 0);
    }
    if wanted(names[3]) {
        load(&mut [any(true)], p);
        let syns: Vec<[u8; 40]> = (0..STATES).map(|i| syn(1024 + i)).collect();
        let mut made: Vec<&'static PfState> = Vec::with_capacity(syns.len());
        let runs = OPS_TEST / syns.len();
        let r = measure(runs * syns.len(), || {
            let mut spent = Duration::ZERO;
            for _ in 0..runs {
                net_lock_shared();
                let t = Instant::now();
                for bytes in &syns {
                    made.extend(judge(kif, black_box(bytes)).1);
                }
                spent += t.elapsed();
                net_unlock_shared();
                if made.len() != syns.len() {
                    fail("a SYN made no state");
                }
                end(&mut made);
            }
            spent
        });
        report(names[3], r);
    }
}

/// The table description `name` in the main ruleset.
fn table(name: &str) -> PfrTable {
    let mut t = PfrTable::zeroed();
    strlcpy(&mut t.pfrt_name, name.as_bytes());
    t
}

/// An IPv4 address of the table's form.
fn pf4(a: [u8; 4]) -> PfAddr {
    PfAddr::from_v4(InAddr {
        s_addr: u32::from_ne_bytes(a),
    })
}

fn main() {
    let args: Vec<String> = std::env::args()
        .skip(1)
        .filter(|a| a != "--bench")
        .collect();
    let names = [
        "pf.table.match",
        "pf.test.state-hit.in",
        "pf.test.state-hit.out",
        "pf.purge.scan-1k",
        "pf.test.rules-32",
        "pf.table.stats",
        "pf.rule.walk-32",
        "pf.rule.walk-32.anchors",
        "pf.rule.walk-group",
        "pf.rule.create-state",
    ];
    if args.first().map(String::as_str) == Some("list") {
        for n in names {
            println!("{n}");
        }
        return;
    }
    let wanted = |n: &str| args.is_empty() || args.iter().any(|a| a == n);

    host_memory();
    let lo0 = network();
    let p = thread();

    // One table of 1,000 /24s: 10.0.0.0/24 .. 10.3.231.0/24.
    let mut tables = std::vec![table("bench")];
    tables[0].pfrt_flags.set(PFR_TFLAG_COUNTERS);
    let mut nadd = 0;
    let added = pfr_add_tables(&PfrBuf::Kernel(&mut tables), 1, Some(&mut nadd), 0);
    let mut addrs: Vec<PfrAddr> = (0..NETS)
        .map(|i| {
            let [_, _, a, b] = i.to_be_bytes();
            PfrAddr {
                pfra_u: pf4([10, a, b, 0]),
                pfra_af: AF_INET,
                pfra_net: 24,
                ..PfrAddr::default()
            }
        })
        .collect();
    let mut tbl = table("bench");
    let mut naddr = 0;
    let filled = added.and_then(|()| {
        pfr_add_addrs(
            &mut tbl,
            &mut PfrBuf::Kernel(&mut addrs),
            NETS as i32,
            Some(&mut naddr),
            0,
        )
    });
    let Some(kt) = pfr_lookup_table(&tbl).filter(|_| filled.is_ok() && naddr == NETS as i32) else {
        fail(&std::format!(
            "the table could not be made ({filled:?}, {nadd}, {naddr})"
        ));
    };
    let inside = pf4([10, 2, 3, 77]);
    let outside = pf4([192, 168, 0, 1]);
    if !pfr_match_addr(kt, &inside, AF_INET) || pfr_match_addr(kt, &outside, AF_INET) {
        fail("the table answers wrongly");
    }

    // pass proto tcp keep state (flags S/SA), started.
    load(&mut [rule(0, 0, true)], p);
    ioctl(DIOCSTART, &mut [], p);
    timeout_del(&PF_PURGE_STATES_TO);
    timeout_del(&PF_PURGE_TO);

    // The established connection: SYN in, SYN-ACK out, ACK in.
    let (cport, sport) = (40000u16, 22u16);
    let (cseq, sseq) = (1000u32, 5000u32);
    let handshake = [
        (PF_IN, tcp4(PEER, LOCAL, cport, sport, cseq, 0, TH_SYN)),
        (
            PF_OUT,
            tcp4(LOCAL, PEER, sport, cport, sseq, cseq + 1, TH_SYN | TH_ACK),
        ),
        (
            PF_IN,
            tcp4(PEER, LOCAL, cport, sport, cseq + 1, sseq + 1, TH_ACK),
        ),
    ];
    for (dir, pkt) in &handshake {
        if test4(*dir, lo0, pkt) != PF_PASS {
            fail("the handshake was not passed");
        }
    }
    // 999 more states, one SYN each from distinct source ports.
    for i in 1..STATES {
        let syn = tcp4(PEER, LOCAL, 1024 + i, sport, 7, 0, TH_SYN);
        if test4(PF_IN, lo0, &syn) != PF_PASS {
            fail("a SYN was not passed");
        }
    }
    if PF_STATUS.states.get() != u32::from(STATES) {
        fail(&std::format!(
            "{} states, not {STATES}",
            PF_STATUS.states.get()
        ));
    }
    let ack_in = tcp4(PEER, LOCAL, cport, sport, cseq + 1, sseq + 1, TH_ACK);
    let ack_out = tcp4(LOCAL, PEER, sport, cport, sseq + 1, cseq + 1, TH_ACK);
    for (dir, pkt) in [(PF_IN, &ack_in), (PF_OUT, &ack_out)] {
        if test4(dir, lo0, pkt) != PF_PASS {
            fail("an ACK of the connection was not passed");
        }
    }
    if PF_STATUS.states.get() != u32::from(STATES) {
        fail("an ACK made a state");
    }

    println!("# bench min median max ns/op, spread (max-min)/median, reps {REPS}");
    let report = |name: &str, (min, med, max): (f64, f64, f64)| {
        println!(
            "{:<30} {:>12.1} {:>12.1} {:>12.1} {:>6.1}%",
            name,
            min,
            med,
            max,
            (max - min) / med * 100.0
        );
    };

    if wanted(names[0]) {
        let r = measure(OPS, || {
            let t = Instant::now();
            for _ in 0..OPS {
                black_box(pfr_match_addr(kt, black_box(&inside), AF_INET));
            }
            t.elapsed()
        });
        report(names[0], r);
    }

    if wanted(names[5]) {
        let mut pd = PfPdesc::new();
        (pd.af, pd.dir, pd.tot_len) = (AF_INET, PF_OUT, 1500);
        let r = measure(OPS, || {
            let t = Instant::now();
            for _ in 0..OPS {
                pfr_update_stats(kt, black_box(&inside), black_box(&pd), PF_PASS, false);
            }
            t.elapsed()
        });
        report(names[5], r);
    }

    // Each pf_test op of the timed loops, counted on the rule that decided it: the warm-up
    // call of `measure` and its `REPS`.
    let tested = (OPS_TEST * (REPS + 1)) as u64;
    for (name, dir, pkt) in [(names[1], PF_IN, &ack_in), (names[2], PF_OUT, &ack_out)] {
        if wanted(name) {
            // A state hit counts on the state's rule (rule 0); a miss would fall to the rule
            // walk and, the ACK matching no `flags S/SA` rule, pass on the default rule.
            let (def0, rule0) = (default_packets(dir), rule_packets(0, p));
            let r = measure(OPS_TEST, || {
                let t = Instant::now();
                for _ in 0..OPS_TEST {
                    black_box(test4(dir, lo0, black_box(pkt)));
                }
                t.elapsed()
            });
            let d = usize::from(dir == PF_OUT);
            if default_packets(dir) != def0 {
                fail(&std::format!(
                    "{name}: the default rule passed a packet: no state hit"
                ));
            }
            if rule_packets(0, p)[d] - rule0[d] != tested {
                fail(&std::format!("{name}: not every op hit the state"));
            }
            report(name, r);
        }
    }

    if wanted(names[3]) {
        // A whole walk from the head to the tail answers `STATES - 1` (the C's `scanned`,
        // `pf.c:2312-2331`): a yield or a cursor left mid-list would shorten it.
        let mut short = 0usize;
        let r = measure(OPS_PURGE, || {
            let t = Instant::now();
            for _ in 0..OPS_PURGE {
                short += usize::from(
                    pf_purge_expired_states(black_box(1000), 64) != u32::from(STATES - 1),
                );
            }
            t.elapsed()
        });
        if short != 0 {
            fail(&std::format!("{short} purge walks were not whole"));
        }
        if PF_STATUS.states.get() != u32::from(STATES) {
            fail("the purge took a live state");
        }
        report(names[3], r);
    }

    if wanted(names[4]) {
        let mut rules: Vec<Box<PfiocRule>> =
            (1..=RULES).map(|i| rule(PF_IN, 1000 + i, false)).collect();
        load(&mut rules, p);
        if pf_main_ruleset().active.rcount.get() != u32::from(RULES) {
            fail("the 32 rules were not loaded");
        }
        let syn = tcp4(PEER, LOCAL, 50000, 1000 + RULES, 9, 0, TH_SYN);
        if test4(PF_IN, lo0, &syn) != PF_PASS || PF_STATUS.states.get() != u32::from(STATES) {
            fail("the last rule did not pass the SYN without a state");
        }
        // The last rule decides each op, never the default rule.
        let (def0, last0) = (
            default_packets(PF_IN),
            rule_packets(u32::from(RULES) - 1, p),
        );
        let r = measure(OPS_TEST, || {
            let t = Instant::now();
            for _ in 0..OPS_TEST {
                black_box(test4(PF_IN, lo0, black_box(&syn)));
            }
            t.elapsed()
        });
        if default_packets(PF_IN) != def0 {
            fail("pf.test.rules-32: the default rule passed a packet: no rule matched");
        }
        if rule_packets(u32::from(RULES) - 1, p)[0] - last0[0] != tested {
            fail("pf.test.rules-32: not every op matched the last rule");
        }
        report(names[4], r);
    }

    if names[6..].iter().any(|n| wanted(n)) {
        rule_rows(&names[6..], &wanted, &report, p);
    }
}
/* </CODE> */
