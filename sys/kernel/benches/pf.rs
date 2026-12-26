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
//! Host microbenchmarks of pf on the kernel's shape (N8.5b, decision 43: the packet path;
//! N8.5e: the state purge),
//! the op names and the world of `sys/bsd/benches/legacy_pf.rs`, whose rows are the "before": it
//! went with `bsd`'s pf at N8.7, and is run at 30409e148, the last commit that builds it. Over
//! the doubles (feature `doubles`), a pool(9) and a malloc(9) that recycle their items as
//! benches/net.rs's do. Never part of a kernel image; it measures and changes nothing.
//!
//! `cargo bench -p kernel --features doubles --bench pf` (release: the `bench` profile) or
//! with `--profile dev`. Arguments: the names of the benches to run (all by default).
//!
//! What an op is:
//! - `pf.table.match`: `pfr_match_addr` of an IPv4 address inside one of the 1,000 /24
//!   networks of an active table (the key built, the tree's lock shared, the radix match, the
//!   negation test, the match counter).
//! - `pf.table.stats`: `pfr_update_stats` of a passed packet to the same address, the table
//!   keeping counters and the entry's block installed: the lookup again, two additions on the
//!   table and two on the entry.
//! - `pf.purge.scan-1k`: `pf_purge_expired_states(1000, 64)` over 1,000 live states, none
//!   expired: the whole list walked from its head to its tail, the C's `TAILQ_NEXT` a state
//!   under the list's read lock, and `pf_state_expires` of each. The states are those of the
//!   rows below.
//! - `pf.test.state-hit.in`, `pf.test.state-hit.out`, `pf.test.rules-32` (N8.5g2): `pf_test` of
//!   the packets, over the states and the rules, that `legacy_pf.rs` describes: an ACK of an
//!   established connection each way among 1,000 states, made by their SYNs under `pass proto
//!   tcp keep state`, and a SYN that no state and the last of 32 rules matches. The mbuf is made
//!   from 40 bytes and freed in every op, as there. The rules are linked as a commit leaves
//!   them: `/dev/pf`'s requests are N8.5h's.
//! - `pf.syncookie.validate` (N8.5g2): `pf_syncookie_validate` of an ACK that brings back no
//!   cookie while some are out, what each packet of an ACK flood costs before the rules: the MAC
//!   computed and compared. It has no "before" row, as `pf.test.icmp-error` has none: `pf_test`
//!   of an ICMP error about a packet of the connection of `state-hit`.
//! - `pf.pflog.packet` (N8.5i): `pflog_packet` of a packet that a rule logs to `pflog0`, with
//!   no listener on it: the interface found by the rule's number, no record built. It has no
//!   "before" row. With a listener the record's cost is bpf(4)'s.
//! - `pf.rule.*` (N8.5g1): `pf_test_rule` of a TCP SYN from 10.0.0.2 to 10.0.0.1:50 coming in
//!   on `bnch0`, a member of the group `bench`: the mbuf made from a 40-byte template
//!   (`m_gethdr`, `m_copyback`), `pf_setup_pdesc`, `PF_LOCK` taken, the rules asked, `PF_LOCK`
//!   given back and the mbuf freed, all of it in the timed loop on both sides, under one
//!   shared holding of the net lock.
//!   - `pf.rule.walk-32`: 32 rules `pass in proto tcp to port P no state`, P = 1001..1032,
//!     none of which matches, then `pass in proto tcp no state`. Each rule's skip step on the
//!     port is the next rule, so the walk visits the 33.
//!   - `pf.rule.walk-32.anchors`: the same 32 in four anchors of eight, called one after the
//!     other, and the last rule after them.
//!   - `pf.rule.walk-group`: the one rule `pass in on bench proto tcp no state`.
//!   - `pf.rule.create-state`: the one rule `pass in proto tcp keep state flags S/SA`: a
//!     state made for each of 1,000 source ports, beside the 1,000 of `pf.purge.scan-1k`.
//!     Their removal, between the runs of 1,000, is not timed.

#![forbid(unsafe_code)]
// The proof that an mbuf is `Send` runs through all of pf's objects (sys/kernel/lib.rs).
#![recursion_limit = "256"]

use std::boxed::Box;
use std::hint::black_box;
use std::ptr::NonNull;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Mutex, MutexGuard};
use std::time::{Duration, Instant};
use std::vec::Vec;

use hal::mem::pool::{ArcSlot, PR_NOWAIT, PageSource, PoolBackend, PoolHome, RawPool};
use hal::sync::klock::{kernel_lock, kernel_unlock};
use hal::sync::netlock::{NETLOCK, NetHeld};
use kernel::net::if_::{if_test_reset, test_ifnet, test_packet};
use kernel::net::if_pflog::{PFLOG_CLONER, pflog_packet};
use kernel::net::if_var::{Cloner, Ifnet};
use kernel::net::mbuf::{MbufBox, m_copyback, m_gethdr, mbinit};
use kernel::net::pf::hdr::pf_setup_pdesc;
use kernel::net::pf::link::PfInp;
use kernel::net::pf::pd::PfPdesc;
use kernel::net::pf::pf_if::pfi_attach_ifnet;
use kernel::net::pf::pf_ioctl::pf_attach_pools;
use kernel::net::pf::pf_ruleset::{pf_init_ruleset, pf_main_ruleset};
use kernel::net::pf::pf_syncookies::{pf_syncookie_validate, pf_syncookies_init};
use kernel::net::pf::pf_table::{pfr_match_addr, pfr_update_stats};
use kernel::net::pf::pf_table_ioctl::{PfrBuf, pfr_add_addrs, pfr_add_tables, pfr_lookup_table};
use kernel::net::pf::pf_test::pf_test;
use kernel::net::pf::pfvar::{
    PF_RULE_PL, PF_STATUS, PfAddrHandle, PfPool, PfRule, PfRuleHandles, PfRuleRef, PfiKif,
    pf_rule_link,
};
use kernel::net::pf::pfvar_priv::{PfStateKey, pf_lock};
use kernel::net::pf::purge::{PF_PURGE_STATES_COLLECT, pf_purge_expired_states};
use kernel::net::pf::rule::{
    PF_DEFAULT_RULE, pf_calc_skip_steps, pf_default_rule_init, pf_rm_rule,
};
use kernel::testutil;
use sysdefs::base::errno::Errno;
use sysdefs::net::mbuf::{M_DONTWAIT, MT_DATA};
use sysdefs::net::pfvar::{
    PF_ADDR_ADDRMASK, PF_ADDR_NONE, PF_IN, PF_OP_EQ, PF_OUT, PF_PASS, PF_STATE_NORMAL,
    PFR_TFLAG_COUNTERS, PfAddr, PfRuleWire, PfrAddr, PfrTable,
};
use sysdefs::net::socket::AF_INET;
use sysdefs::netinet::in_::{IPPROTO_ICMP, IPPROTO_TCP};
use sysdefs::netinet::tcp::{TH_ACK, TH_SYN};

kernel::test_file_glue!(BenchFiles, BenchGlue);
kernel::test_proc_glue!(BenchGlue, BenchFiles);

/// Ops per repetition.
const OPS: usize = 1_000_000;

/// Ops per repetition of `pf_test`, which costs about a microsecond.
const OPS_TEST: usize = 200_000;

/// Ops per repetition of the rows of `pf.rule.*`, which cost about a microsecond or more.
const OPS_RULE: usize = 200_000;

/// Ops per repetition of the purge scan (a walk of 1,000 states per op).
const OPS_PURGE: usize = 20_000;

/// The states of the state table.
const STATES: u16 = 1000;

/// Repetitions per bench.
const REPS: usize = 7;

/// The networks of the table.
const NETS: u32 = 1000;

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

/// A page of the host.
const PAGE: usize = 4096;

/// A free list of items of one size, as addresses (the provenance exposed when they were
/// carved or given back).
struct FreeList {
    stride: usize,
    free: Mutex<Vec<usize>>,
}

impl FreeList {
    const fn new(stride: usize) -> Self {
        Self {
            stride,
            free: Mutex::new(Vec::new()),
        }
    }

    fn lock(&self) -> MutexGuard<'_, Vec<usize>> {
        self.free
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
    }

    /// An item: one given back, or one of a fresh slab.
    fn get(&self) -> Option<NonNull<u8>> {
        let mut free = self.lock();
        if free.is_empty() {
            let per = (64 * 1024 / self.stride).max(1);
            let slab = fresh(per * self.stride);
            // As pool(9) lists a page's items (`subr_pool.c:962-972`): each at the head or at
            // the tail, by chance. In one direction alone the addresses would favour or defeat
            // the CPU's prefetcher in a walk of the items (`pf.purge.scan-1k`: 4.6 or 8.4 us).
            let mut chance = 0x9e37_79b9_7f4a_7c15u64;
            let mut page = std::collections::VecDeque::new();
            for item in slab.chunks_exact_mut(self.stride) {
                let p = NonNull::from(item).cast::<u8>();
                let p = p.as_ptr().expose_provenance();
                chance ^= chance << 13;
                chance ^= chance >> 7;
                chance ^= chance << 17;
                if chance & 1 == 0 {
                    page.push_front(p);
                } else {
                    page.push_back(p);
                }
            }
            free.extend(page);
        }
        NonNull::new(std::ptr::with_exposed_provenance_mut::<u8>(free.pop()?))
    }

    fn put(&self, item: NonNull<u8>) {
        self.lock().push(item.as_ptr().expose_provenance());
    }
}

/// `len` bytes of fresh, zeroed, page-aligned memory, leaked.
fn fresh(len: usize) -> &'static mut [u8] {
    // A byte block one page longer, cut at its first page boundary.
    let block: &'static mut [u8] = vec![0u8; len + PAGE].leak();
    let skip = block.as_ptr().addr().next_multiple_of(PAGE) - block.as_ptr().addr();
    let (_, tail) = block.split_at_mut(skip);
    let (run, _) = tail.split_at_mut(len);
    run
}

/// One pool of the recycling double.
struct BenchPool {
    items: FreeList,
    size: usize,
    nout: AtomicU64,
}

impl RawPool for BenchPool {
    fn get(&self, _flags: i32) -> Option<(NonNull<u8>, usize)> {
        let p = self.items.get()?;
        self.nout.fetch_add(1, Ordering::Relaxed);
        Some((p, self.size))
    }

    fn put(&self, item: NonNull<u8>) {
        self.nout.fetch_sub(1, Ordering::Relaxed);
        self.items.put(item);
    }

    fn nout(&self) -> u64 {
        self.nout.load(Ordering::Relaxed)
    }

    fn size(&self) -> usize {
        self.size
    }

    fn set_hiwat(&self, _n: u32) {}

    fn cache_init(&self) {}
}

/// The recycling pool backend.
struct BenchPools;

impl PoolBackend for BenchPools {
    fn create(
        &self,
        size: usize,
        align: usize,
        _ipl: i32,
        _flags: i32,
        _wchan: &'static str,
    ) -> Option<&'static dyn RawPool> {
        if align > PAGE {
            return None;
        }
        let size = size.max(1);
        let stride = size.next_multiple_of(align.max(16));
        Some(Box::leak(Box::new(BenchPool {
            items: FreeList::new(stride),
            size,
            nout: AtomicU64::new(0),
        })))
    }

    /// No pool of this bench names a page source.
    fn create_with(
        &self,
        size: usize,
        align: usize,
        ipl: i32,
        flags: i32,
        wchan: &'static str,
        _source: &'static dyn PageSource,
    ) -> Option<&'static dyn RawPool> {
        self.create(size, align, ipl, flags, wchan)
    }
}

/// The smallest and the largest size class of [`BenchMalloc`] (`malloc(9)`'s buckets: 16
/// bytes to 64 KiB, by powers of two).
const MALLOC_MIN: usize = 16;
/// See [`MALLOC_MIN`].
const MALLOC_CLASSES: usize = 13;

/// A `malloc(9)` double that recycles its blocks, by size class (`kmembuckets`): the
/// doubles' `malloc` takes fresh zeroed pages for every block, which would put each radix node on
/// a page of its own.
/// Registered before the doubles; blocks above the largest class are fresh host memory.
struct BenchMalloc {
    classes: [FreeList; MALLOC_CLASSES],
}

/// The size class of a block of `size` bytes, and its size.
fn malloc_class(size: usize) -> Option<(usize, usize)> {
    let sz = size.max(MALLOC_MIN).next_power_of_two();
    let i = (sz.trailing_zeros() - MALLOC_MIN.trailing_zeros()) as usize;
    (i < MALLOC_CLASSES).then_some((i, sz))
}

impl hal::mem::malloc::Malloc for BenchMalloc {
    fn malloc(&self, size: usize, _ty: i32, _flags: i32) -> Option<(NonNull<u8>, usize)> {
        match malloc_class(size) {
            Some((i, sz)) => Some((self.classes[i].get()?, sz)),
            None => Some((NonNull::from(fresh(size)).cast::<u8>(), size)),
        }
    }

    fn free(&self, ptr: NonNull<u8>, _ty: i32, size: usize) {
        if let Some((i, _)) = malloc_class(size) {
            self.classes[i].put(ptr);
        }
    }
}

/// The one [`BenchMalloc`].
static BENCH_MALLOC: BenchMalloc = BenchMalloc {
    classes: [
        FreeList::new(16),
        FreeList::new(32),
        FreeList::new(64),
        FreeList::new(128),
        FreeList::new(256),
        FreeList::new(512),
        FreeList::new(1024),
        FreeList::new(2048),
        FreeList::new(4096),
        FreeList::new(8192),
        FreeList::new(16384),
        FreeList::new(32768),
        FreeList::new(65536),
    ],
};

/// The one pool backend.
static BENCH_POOLS: BenchPools = BenchPools;

/// `kern.maxclusters`, for `mbinit`.
static NMBCLUST: core::sync::atomic::AtomicI64 = core::sync::atomic::AtomicI64::new(4096);

/// Stops the run with `why`.
fn fail(why: &str) -> ! {
    eprintln!("pf: {why}");
    std::process::exit(1);
}

/// The IPv4 address `a`.
fn pf4(a: [u8; 4]) -> PfAddr {
    let mut x = PfAddr::zeroed();
    x.addr8[..4].copy_from_slice(&a);
    x
}

/// One active table of 1,000 /24s, 10.0.0.0/24 .. 10.3.231.0/24, that keeps counters.
fn fill(mut t: PfrTable) -> Result<i32, Errno> {
    pf_attach_pools()?;
    pf_init_ruleset()?;
    pfr_add_tables(&PfrBuf::Kernel(&mut [t]), 1, 0)?;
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
    t.pfrt_flags = 0;
    pfr_add_addrs(&mut t, &mut PfrBuf::Kernel(&mut addrs), NETS as i32, 0)
}

/// The host side of the connections (pf sees them on `lo0`), their peer, and the ports and the
/// first sequence numbers of the one that is established.
const LOCAL: [u8; 4] = [10, 0, 0, 1];
/// See [`LOCAL`].
const PEER: [u8; 4] = [10, 0, 0, 2];
/// See [`LOCAL`].
const PORTS: (u16, u16) = (40000, 22);
/// See [`LOCAL`].
const SEQS: (u32, u32) = (1000, 5000);

/// The rules of `pf.test.rules-32` and of `pf.rule.walk-32`.
const RULES: u16 = 32;

/// A pcb, which no packet here has.
struct NoInp {
    home: PoolHome<NoInp>,
    inp_pf_sk: ArcSlot<PfStateKey>,
}

hal::pool_home!(NoInp, home);

impl PfInp for NoInp {
    fn inp_pf_sk(&self) -> &ArcSlot<PfStateKey> {
        &self.inp_pf_sk
    }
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

/// A packet header mbuf of `bytes`, as a driver's receive or the stack's send hands one over.
fn packet(bytes: &[u8]) -> MbufBox {
    let Some(mut m) = m_gethdr(M_DONTWAIT, MT_DATA) else {
        fail("no mbuf");
    };
    if m_copyback(&mut m, 0, bytes, M_DONTWAIT).is_err() {
        fail("m_copyback");
    }
    m
}

/// `pf_test(AF_INET, dir, lo0)` of a packet of `bytes`; the action, the mbuf freed whatever pf
/// did.
fn test4(dir: u8, lo0: &'static Ifnet, bytes: &[u8], net: &NetHeld<'_>) -> u8 {
    let (action, m) = pf_test::<BenchGlue, NoInp>(AF_INET, dir, lo0, packet(bytes), net);
    drop(m);
    action
}

/// `pass [in] proto tcp [to port P] keep state | no state`, as `legacy_pf.rs`'s rule of the same
/// name.
fn rule(dir: u8, dport: u16, keep: bool) -> PfRuleRef {
    let mut w = PfRuleWire::zeroed();
    (w.action, w.direction) = (PF_PASS, dir);
    (w.af, w.proto) = (AF_INET, IPPROTO_TCP as u8);
    if keep {
        w.keep_state = PF_STATE_NORMAL;
        (w.flags, w.flagset) = (TH_SYN, TH_SYN | TH_ACK);
    }
    (w.rtableid, w.onrdomain) = (-1, -1);
    for a in [&mut w.src, &mut w.dst] {
        a.addr.type_ = PF_ADDR_ADDRMASK;
    }
    if dport != 0 {
        (w.dst.port[0], w.dst.port_op) = (dport.to_be(), PF_OP_EQ);
    }
    for p in [&mut w.nat, &mut w.rdr, &mut w.route] {
        p.addr.type_ = PF_ADDR_NONE;
    }
    let none = || PfPool::new(PfAddrHandle::None, None, 0);
    let h = PfRuleHandles {
        src: PfAddrHandle::None,
        dst: PfAddrHandle::None,
        nat: none(),
        rdr: none(),
        route: none(),
        kif: None,
        rcv_kif: None,
        anchor: None,
        overload_tbl: None,
    };
    match PF_RULE_PL.get_homed(PR_NOWAIT, || PfRule::new(w, h)) {
        Some(r) => r,
        None => fail("no rule"),
    }
}

/// `rules` as the main ruleset, in the place of `old`, as a commit leaves them.
fn load(rules: &[PfRuleRef], old: &[PfRuleRef]) {
    let mut w = pf_lock();
    let Some(rs) = pf_main_ruleset() else {
        fail("no main ruleset");
    };
    let at = usize::from(rs.ruleset.rules.get(&*w).active.ptr.get());
    let q = &rs.ruleset.queues[at];
    for r in old {
        pf_rm_rule(&mut w, Some(q), r);
    }
    for (n, r) in (0..).zip(rules) {
        r.nr.set(n);
        pf_rule_link(&mut w, q, r);
    }
    pf_calc_skip_steps(&mut w, q);
}

/// The network, `lo0` on it, and pf running over the rule `pass proto tcp keep state`; the
/// interface and the rule.
fn network() -> (&'static Ifnet, PfRuleRef) {
    std::mem::forget(testutil::pages_install(64 << 20));
    testutil::kernel_maps_install();
    mbinit(&NMBCLUST);
    if_test_reset();
    let ready = pf_attach_pools().and_then(|()| pf_default_rule_init(&mut pf_lock()));
    if ready.is_err() {
        fail("no pools or no rule");
    }
    let (lo0, _) = test_ifnet(b"lo0");
    let w = NETLOCK.write();
    let Some(net) = NetHeld::of(&w) else {
        fail("the net lock is not held");
    };
    pfi_attach_ifnet(&net, lo0);
    pf_syncookies_init();
    let r = rule(0, 0, true);
    load(std::slice::from_ref(&r), &[]);
    PF_STATUS.running.set(1);
    (lo0, r)
}

/// One established connection, by its handshake, and 999 more states, by a SYN each.
fn connect(lo0: &'static Ifnet, net: &NetHeld<'_>) {
    let ((cport, sport), (cseq, sseq)) = (PORTS, SEQS);
    for (dir, pkt) in [
        (PF_IN, tcp4(PEER, LOCAL, cport, sport, cseq, 0, TH_SYN)),
        (
            PF_OUT,
            tcp4(LOCAL, PEER, sport, cport, sseq, cseq + 1, TH_SYN | TH_ACK),
        ),
        (
            PF_IN,
            tcp4(PEER, LOCAL, cport, sport, cseq + 1, sseq + 1, TH_ACK),
        ),
    ] {
        if test4(dir, lo0, &pkt, net) != PF_PASS {
            fail("the handshake was not passed");
        }
    }
    for i in 1..STATES {
        let syn = tcp4(PEER, LOCAL, 1024 + i, sport, 7, 0, TH_SYN);
        if test4(PF_IN, lo0, &syn, net) != PF_PASS {
            fail("a SYN was not passed");
        }
    }
    if PF_STATUS.states() != u32::from(STATES) {
        fail(&std::format!("{} states", PF_STATUS.states()));
    }
}

/// The row `name`: `pf_test` of the packet `pkt`, going `dir`, each op counted by the rule `by`.
fn packet_row(
    name: &str,
    report: &dyn Fn(&str, (f64, f64, f64)),
    (lo0, net): (&'static Ifnet, &NetHeld<'_>),
    (dir, pkt): (u8, &[u8]),
    by: &PfRule,
) {
    let packets = &by.packets[usize::from(dir == PF_OUT)];
    let before = packets.get();
    let r = measure(OPS_TEST, || {
        let t = Instant::now();
        for _ in 0..OPS_TEST {
            black_box(test4(dir, lo0, black_box(pkt), net));
        }
        t.elapsed()
    });
    // The warm-up call of `measure` and its `REPS`.
    if packets.get() - before != (OPS_TEST * (REPS + 1)) as u64 {
        fail(&std::format!("{name}: not every op was the rule's"));
    }
    if PF_STATUS.states() != u32::from(STATES) {
        fail(&std::format!("{name}: a packet made or ended a state"));
    }
    report(name, r);
}

/// An ICMP error of a router's about the packet `quoted`, its first 28 bytes.
fn unreachable(quoted: &[u8]) -> [u8; 56] {
    let mut b = [0u8; 56];
    b[..20].copy_from_slice(&tcp4([10, 0, 0, 9], LOCAL, 0, 0, 0, 0, 0)[..20]);
    (b[3], b[9]) = (56, IPPROTO_ICMP as u8);
    b[10..12].fill(0);
    let ip = !csum(0, &b[..20]) as u16;
    b[10..12].copy_from_slice(&ip.to_be_bytes());
    (b[20], b[21]) = (3, 1);
    b[28..].copy_from_slice(&quoted[..28]);
    let sum = !csum(0, &b[20..]) as u16;
    b[22..24].copy_from_slice(&sum.to_be_bytes());
    b
}

/// The row `name`: an ACK that no cookie of pf's made, while one of each key is out.
fn syncookie_row(name: &str, report: &dyn Fn(&str, (f64, f64, f64))) {
    for n in &PF_STATUS.syncookies_inflight {
        n.set(1);
    }
    let kif = PfiKif::new(*b"bnch0\0\0\0\0\0\0\0\0\0\0\0");
    let ack = tcp4(PEER, LOCAL, 50000, 22, 1, 0x1234_5678, TH_ACK);
    let mut reason = 0;
    let (action, pd) = pf_setup_pdesc(AF_INET, PF_IN, Some(&kif), packet(&ack), &mut reason);
    if action != PF_PASS {
        fail("the ACK was refused");
    }
    let mut valid = false;
    let r = measure(OPS, || {
        let t = Instant::now();
        for _ in 0..OPS {
            valid |= pf_syncookie_validate(black_box(&pd));
        }
        t.elapsed()
    });
    if valid {
        fail("a cookie nobody sent");
    }
    report(name, r);
}

/// The row `name`: a packet logged by a rule of `pflog0`, on which nobody listens.
fn pflog_row(name: &str, report: &dyn Fn(&str, (f64, f64, f64))) {
    // The cloners' context; a packet is logged without it.
    kernel_lock();
    let made = PFLOG_CLONER.create(0);
    kernel_unlock();
    if made.is_err() {
        fail("no pflog0");
    }
    let Some(rule) = PF_DEFAULT_RULE.get() else {
        fail("no rule");
    };
    let kif = PfiKif::new(*b"bnch0\0\0\0\0\0\0\0\0\0\0\0");
    let mut pd = PfPdesc {
        kif: Some(&kif),
        m: Some(test_packet(3, 60)),
        ..PfPdesc::default()
    };
    let w = NETLOCK.read();
    let Some(net) = NetHeld::of(&w) else {
        fail("the net lock is not held");
    };
    let r = measure(OPS, || {
        let t = Instant::now();
        for _ in 0..OPS {
            let pd = black_box(&mut pd);
            black_box(pflog_packet::<BenchGlue>(
                &net, pd, 0, rule, None, None, None,
            ));
        }
        t.elapsed()
    });
    report(name, r);
}

/// The rows of `pf.rule.*`: rules in anchors and on groups, and `pf_test_rule` alone.
mod rules {
    use hal::mem::pool::PoolArc;
    use hal::sync::netlock::NetReader;
    use kernel::net::if_::if_addgroup;
    use kernel::net::pf::pf_if::{
        pfi_attach_ifgroup, pfi_group_addmember, pfi_kif_get, pfi_kif_ref,
    };
    use kernel::net::pf::pf_ruleset::{pf_anchor_setup, pf_find_or_create_ruleset};
    use kernel::net::pf::pfvar_priv::{PF_STATE_LIST_RWL, PfStateRef};
    use kernel::net::pf::purge::{pf_free_state, pf_remove_state};
    use kernel::net::pf::rule_eval::{PfTestOut, pf_test_rule};
    use sysdefs::net::pfvar::PFI_KIF_REF_RULE;

    use super::*;

    /// The SYN from 10.0.0.2:`sport` to 10.0.0.1:50.
    fn syn(sport: u16) -> [u8; 40] {
        tcp4(PEER, LOCAL, sport, 50, 7, 0, TH_SYN)
    }

    /// A rule to load: `pass in proto tcp [to port P] no state` with `dport` 0 for any, or with
    /// `keep` `keep state flags S/SA`; `on` an interface or group, `call` an anchor.
    #[derive(Clone, Copy, Default)]
    struct Spec {
        dport: u16,
        keep: bool,
        on: &'static [u8],
        call: &'static [u8],
    }

    /// The rules `specs` at the end of the ruleset of the anchor `path`, as a commit leaves them.
    fn load(path: &[u8], specs: &[Spec]) {
        let mut w = pf_lock();
        let w = &mut w;
        let rs = if path.is_empty() {
            pf_main_ruleset().cloned()
        } else {
            pf_find_or_create_ruleset(w, path)
        };
        let Some(rs) = rs else {
            fail("no ruleset");
        };
        let at = usize::from(rs.ruleset.rules.get(&**w).active.ptr.get());
        let q = &rs.ruleset.queues[at];
        let there = q.iter(&**w).count();
        for (n, s) in (there..).zip(specs) {
            let Ok(call) = pf_anchor_setup(w, &rs, s.call) else {
                fail("no anchor");
            };
            let mut wire = PfRuleWire::zeroed();
            (wire.action, wire.direction) = (PF_PASS, PF_IN);
            (wire.onrdomain, wire.rtableid) = (-1, -1);
            for p in [&mut wire.nat, &mut wire.rdr, &mut wire.route] {
                p.addr.type_ = PF_ADDR_NONE;
            }
            (wire.anchor_wildcard, wire.anchor_relative) = (call.wildcard, call.relative);
            if s.call.is_empty() {
                (wire.af, wire.proto) = (AF_INET, IPPROTO_TCP as u8);
            }
            if s.dport != 0 {
                (wire.dst.port_op, wire.dst.port) = (PF_OP_EQ, [s.dport.to_be(); 2]);
            }
            if s.keep {
                wire.keep_state = PF_STATE_NORMAL;
                (wire.flags, wire.flagset) = (TH_SYN, TH_SYN | TH_ACK);
            }
            let kif = if s.on.is_empty() {
                None
            } else {
                pfi_kif_get(w, s.on)
            };
            if let Some(kif) = &kif {
                pfi_kif_ref(w, kif, PFI_KIF_REF_RULE);
            }
            let none = || PfPool::new(PfAddrHandle::None, None, 0);
            let handles = PfRuleHandles {
                src: PfAddrHandle::None,
                dst: PfAddrHandle::None,
                nat: none(),
                rdr: none(),
                route: none(),
                kif,
                rcv_kif: None,
                anchor: call.anchor,
                overload_tbl: None,
            };
            let Some(r) = PF_RULE_PL.get_homed(PR_NOWAIT, || PfRule::new(wire, handles)) else {
                fail("no rule");
            };
            r.nr.set(n as u32);
            pf_rule_link(w, q, &r);
        }
        pf_calc_skip_steps(w, q);
    }

    /// The rules of the `anchors` gone, and the main ruleset's.
    fn unload(anchors: &[&[u8]]) {
        let mut w = pf_lock();
        let w = &mut w;
        for path in anchors.iter().chain(&[&b""[..]]) {
            let rs = if path.is_empty() {
                pf_main_ruleset().cloned()
            } else {
                pf_find_or_create_ruleset(w, path)
            };
            let Some(rs) = rs else {
                fail("no ruleset");
            };
            for q in &rs.ruleset.queues {
                while let Some(r) = q.first(&**w).and_then(PoolArc::from_ref) {
                    pf_rm_rule(w, Some(q), &r);
                }
            }
        }
    }

    /// One op of `pf.rule.*`: the packet `bytes` on `kif`, with the rule that decided and the state
    /// made.
    fn judge(net: &NetHeld<'_>, nr: &NetReader<'_>, kif: &PfiKif, bytes: &[u8]) -> PfTestOut {
        let mut reason = 0;
        let (v, mut pd) = pf_setup_pdesc(AF_INET, PF_IN, Some(kif), packet(bytes), &mut reason);
        if v != PF_PASS {
            fail("the packet was not described");
        }
        let (v, out) = pf_test_rule::<BenchGlue>(&mut pf_lock(), net, nr, &mut pd, &mut reason);
        if v != PF_PASS {
            fail("the packet was not passed");
        }
        out
    }

    /// The states `made` ended and freed, as `DIOCKILLSTATES` does.
    fn end(made: &mut Vec<PfStateRef>) {
        let mut links = PF_STATE_LIST_RWL.write();
        let mut w = pf_lock();
        let mut w = w.state_write();
        for st in made.drain(..) {
            pf_remove_state(&mut w, &st);
            pf_free_state(w.pf_mut(), &mut links, &st);
        }
    }

    /// The rows of `pf.rule.*` that `wanted` names.
    pub fn rule_rows(
        names: &[&str],
        wanted: &dyn Fn(&str) -> bool,
        report: &dyn Fn(&str, (f64, f64, f64)),
    ) {
        // The rules of the rows before.
        unload(&[]);
        let (ifp, _) = test_ifnet(b"bnch0");
        {
            let w = NETLOCK.write();
            let Some(net) = NetHeld::of(&w) else {
                fail("the net lock is not held");
            };
            pfi_attach_ifnet(&net, ifp);
            if if_addgroup(ifp, b"bench", &net).is_err() {
                fail("no group");
            }
            for g in ifp.groups().refs() {
                pfi_attach_ifgroup(g);
            }
            pfi_group_addmember(&net, b"bench");
        }
        let Some(kif) = pfi_kif_get(&mut pf_lock(), b"bnch0") else {
            fail("no kif");
        };

        let w = NETLOCK.read();
        let Some(net) = NetHeld::of(&w) else {
            fail("the net lock is not held");
        };
        let nr = net.reader();
        let any = Spec::default();
        let ports: Vec<Spec> = (1..=RULES)
            .map(|i| Spec {
                dport: 1000 + i,
                ..any
            })
            .collect();
        let bytes = syn(50_000);
        // The last rule of the main ruleset decides each op, and makes no state.
        let walk = |name: &str, last: u32| {
            let r = measure(OPS_RULE, || {
                let t = Instant::now();
                for _ in 0..OPS_RULE {
                    let out = judge(&net, &nr, &kif, black_box(&bytes));
                    if out.st.is_some() || out.r.as_ref().map(|r| r.nr.get()) != Some(last) {
                        fail("another rule decided");
                    }
                }
                t.elapsed()
            });
            report(name, r);
        };

        if wanted(names[0]) {
            load(b"", &ports);
            load(b"", &[any]);
            walk(names[0], u32::from(RULES));
            unload(&[]);
        }
        if wanted(names[1]) {
            let anchors: [&'static [u8]; 4] = [b"a0", b"a1", b"a2", b"a3"];
            let calls = anchors.map(|call| Spec { call, ..any });
            load(b"", &calls);
            load(b"", &[any]);
            for (at, rules) in anchors
                .iter()
                .zip(ports.chunks(ports.len() / anchors.len()))
            {
                load(at, rules);
            }
            walk(names[1], anchors.len() as u32);
            unload(&anchors);
        }
        if wanted(names[2]) {
            load(
                b"",
                &[Spec {
                    on: b"bench",
                    ..any
                }],
            );
            walk(names[2], 0);
            unload(&[]);
        }
        if wanted(names[3]) {
            load(b"", &[Spec { keep: true, ..any }]);
            let syns: Vec<[u8; 40]> = (0..STATES).map(|i| syn(1024 + i)).collect();
            let mut made: Vec<PfStateRef> = Vec::with_capacity(syns.len());
            let runs = OPS_RULE / syns.len();
            let r = measure(runs * syns.len(), || {
                let mut spent = Duration::ZERO;
                for _ in 0..runs {
                    let t = Instant::now();
                    for bytes in &syns {
                        made.extend(judge(&net, &nr, &kif, black_box(bytes)).st);
                    }
                    spent += t.elapsed();
                    if made.len() != syns.len() {
                        fail("a SYN made no state");
                    }
                    end(&mut made);
                }
                spent
            });
            report(names[3], r);
            unload(&[]);
        }
    }
}

fn main() {
    let args: Vec<String> = std::env::args()
        .skip(1)
        .filter(|a| a != "--bench")
        .collect();
    let names = [
        "pf.table.match",
        "pf.table.stats",
        "pf.purge.scan-1k",
        "pf.pflog.packet",
        "pf.test.state-hit.in",
        "pf.test.state-hit.out",
        "pf.test.icmp-error",
        "pf.test.rules-32",
        "pf.syncookie.validate",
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
    let _ = hal::bridges::register_pool_backend(&BENCH_POOLS);
    let _ = hal::bridges::register_malloc(&BENCH_MALLOC);
    testutil::install();

    let mut t = PfrTable::zeroed();
    t.pfrt_name[..5].copy_from_slice(b"bench");
    t.pfrt_flags = PFR_TFLAG_COUNTERS;
    let filled = fill(t);
    if filled != Ok(NETS as i32) {
        fail(&std::format!("the table could not be made ({filled:?})"));
    }
    let Some(kt) = pfr_lookup_table(&pf_lock(), &t) else {
        fail("no table");
    };
    let inside = pf4([10, 2, 3, 77]);
    let outside = pf4([192, 168, 0, 1]);
    if !pfr_match_addr(&kt, &inside, AF_INET) || pfr_match_addr(&kt, &outside, AF_INET) {
        fail("the table answers wrongly");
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
                black_box(pfr_match_addr(&kt, black_box(&inside), AF_INET));
            }
            t.elapsed()
        });
        report(names[0], r);
    }
    if wanted(names[1]) {
        let r = measure(OPS, || {
            let t = Instant::now();
            for _ in 0..OPS {
                // What a packet decides is no constant of the call, as in `bsd`'s row.
                let (af, out, len) = black_box((AF_INET, true, 1500));
                let (op, notrule) = black_box((PF_PASS, false));
                pfr_update_stats(&kt, &[(black_box(&inside), af)], out, len, op, notrule);
            }
            t.elapsed()
        });
        report(names[1], r);
    }

    let (lo0, keep) = network();
    {
        let w = NETLOCK.write();
        let Some(net) = NetHeld::of(&w) else {
            fail("the net lock is not held");
        };
        connect(lo0, &net);
        let ((cport, sport), (cseq, sseq)) = (PORTS, SEQS);
        let ack_in = tcp4(PEER, LOCAL, cport, sport, cseq + 1, sseq + 1, TH_ACK);
        let ack_out = tcp4(LOCAL, PEER, sport, cport, sseq + 1, cseq + 1, TH_ACK);
        let error = unreachable(&ack_out);
        let on = (lo0, &net);
        for (name, way) in [
            (names[4], (PF_IN, &ack_in[..])),
            (names[5], (PF_OUT, &ack_out[..])),
            (names[6], (PF_IN, &error[..])),
        ] {
            if wanted(name) {
                packet_row(name, &report, on, way, &keep);
            }
        }
        if wanted(names[7]) {
            let rules: Vec<_> = (1..=RULES).map(|i| rule(PF_IN, 1000 + i, false)).collect();
            load(&rules, std::slice::from_ref(&keep));
            let syn = tcp4(PEER, LOCAL, 50000, 1000 + RULES, 9, 0, TH_SYN);
            packet_row(names[7], &report, on, (PF_IN, &syn), &rules[31]);
        }
    }
    if wanted(names[8]) {
        syncookie_row(names[8], &report);
    }
    if wanted(names[2]) {
        let r = measure(OPS_PURGE, || {
            let t = Instant::now();
            for _ in 0..OPS_PURGE {
                let n = pf_purge_expired_states::<BenchGlue>(
                    black_box(u32::from(STATES)),
                    PF_PURGE_STATES_COLLECT,
                );
                if n != u32::from(STATES) {
                    fail("the purge did not walk every state");
                }
            }
            t.elapsed()
        });
        if PF_STATUS.states() != u32::from(STATES) {
            fail("the purge ended a live state");
        }
        report(names[2], r);
    }
    if wanted(names[3]) {
        pflog_row(names[3], &report);
    }
    if names[9..].iter().any(|n| wanted(n)) {
        rules::rule_rows(&names[9..], &wanted, &report);
    }
}
/* </CODE> */
