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
//! Host microbenchmarks of pf's send queue conditioners (decision 43; N8.5d): what a packet
//! through an interface's send queue costs under LZ's `hfsc.rs` and `fq_codel.rs`, over bsd's
//! pool(9), malloc(9) and mbufs on host memory and the kernel crate's doubles. Never part of a
//! kernel image; it measures and changes nothing. Its rows are the "before" of the rows of the
//! same names in `sys/kernel/benches/net.rs`; N8.7, which deletes the two files, deletes this
//! one.
//!
//! `cargo bench -p bsd --bench legacy_ifq` (release: the `bench` profile) or with
//! `--profile dev`. Arguments: `list`; the names of the benches to run (all by default).
//!
//! An op is one packet `ifq_enqueue`d on the empty send queue and `ifq_dequeue`d, the same
//! packet every time, so that its class and its flow become active and passive again:
//! - `ifq.hfsc.enq.deq`: HFSC over a root queue (1 Gbit/s) and two link-share leaves (3:1), the
//!   packet the first leaf's. The C: the class by its slot in the table, `hfsc_init_vf` and
//!   `hfsc_update_vf` over the leaf and the root queue, two reads of the clock.
//! - `ifq.hfsc.fq.enq.deq`: the same tree, that leaf with a flow queue of 64 flows
//!   (`queue ... flows 64`).
//! - `ifq.fqcodel.enq.deq`: FQ-CoDel of 64 flows alone (a root queue with `flows` only).

#![forbid(unsafe_code)]

use std::boxed::Box;
use std::ffi::c_void;
use std::hint::black_box;
use std::sync::atomic::Ordering;
use std::time::{Duration, Instant};
use std::vec::Vec;

use bsd::kern::kern_malloc::kmeminit;
use bsd::kern::kern_timeout::timeout_startup;
use bsd::kern::proc_glue::{BsdProcGlue, procinit};
use bsd::kern::uipc_mbuf::{m_freem, m_gethdr, mbinit};
use bsd::kern::vm_bsd::{uvm_page_init, uvm_page_physload};
use bsd::machine::Machine;
use bsd::machine::cons::consinit;
use bsd::machine::pmap::Pmap;
use bsd::net::fq_codel::{IFQ_FQCODEL_OPS, PFQ_FQCODEL_OPS};
use bsd::net::hfsc::{IFQ_HFSC_OPS, PFQ_HFSC_OPS, hfsc_initialize};
use bsd::net::if_::{ifinit, softnet_init};
use bsd::net::ifq::{IfqOps, ifq_attach, ifq_attach_priq, ifq_dequeue, ifq_enqueue};
use bsd::net::pfvar::{PFQS_DEFAULT, PFQS_FLOWQUEUE, PfQueuespec, PfiKif, PfqOps, pf_abi_zeroed};
use bsd::sys::mbuf::{M_DONTWAIT, MT_DATA};
use bsd::sys::param::{PAGE_MASK, PAGE_SIZE};
use bsd::sys::systm::{PHYSMEM, kernel_lock, kernel_unlock};
use bsd::sys::types::Vaddr;
use hal::vm::param::atop;
use hal::vm::uvmexp::UVMEXP;
use kernel::net::if_::test_ifnet;
use kernel::net::if_var::Ifnet;

/// Ops per measurement.
const OPS: usize = 1_000_000;

/// Repetitions per bench.
const REPS: usize = 7;

/// The host memory loaded as the physical memory.
const BLOCK_BYTES: usize = 32 << 20;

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

/// Stops the run with `why`.
fn fail(why: &str) -> ! {
    eprintln!("legacy_ifq: {why}");
    std::process::exit(1);
}

/// Queue `qid` under `parent_qid` on `kif` as `DIOCADDQUEUE` hands it over (leaked: pf keeps it),
/// its link-share curve a line of `ls` bits a second.
fn queue(
    kif: &'static PfiKif,
    (qid, parent_qid): (u32, u32),
    ls: u64,
    flags: u32,
) -> &'static PfQueuespec {
    let mut q = pf_abi_zeroed::<PfQueuespec>();
    q.qid = qid;
    q.parent_qid = parent_qid;
    q.linkshare.m2.absolute = ls;
    q.flags = flags;
    if flags & PFQS_FLOWQUEUE != 0 {
        q.flowqueue.flows = 64;
    }
    q.set_kif(Some(kif));
    Box::leak(q)
}

/// A conditioner of `ops` on `ifp` with `queues`, as `pf_create_queues` makes it.
fn conditioner(ops: &PfqOps, ifp: &'static Ifnet, queues: &[&'static PfQueuespec]) -> *mut c_void {
    let disc = (ops.pfq_alloc)(ifp);
    for &q in queues {
        if let Err(e) = (ops.pfq_addqueue)(disc, q) {
            fail(&std::format!("queue {}: {e:?}", q.qid));
        }
    }
    disc
}

fn main() {
    let args: Vec<String> = std::env::args()
        .skip(1)
        .filter(|a| a != "--bench")
        .collect();
    let names = [
        "ifq.hfsc.enq.deq",
        "ifq.hfsc.fq.enq.deq",
        "ifq.fqcodel.enq.deq",
    ];
    if args.first().map(String::as_str) == Some("list") {
        for n in names {
            println!("{n}");
        }
        return;
    }
    let wanted = |n: &str| args.is_empty() || args.iter().any(|a| a == n);

    host_memory();
    kernel::sched::sched_init_cpu::<BsdProcGlue>(hal::cpu::cpu_number());
    timeout_startup();
    mbinit();
    procinit();
    ifinit();
    softnet_init();
    hfsc_initialize();

    let (ifp, _) = test_ifnet(b"bnch0");
    let ifq = ifp.if_snd();
    let kif: &'static PfiKif = Box::leak(pf_abi_zeroed::<PfiKif>());
    kif.set_pfik_ifp(Some(ifp));

    println!("# bench min median max ns/op, spread (max-min)/median, reps {REPS}");
    for (n, name) in names.into_iter().enumerate() {
        if !wanted(name) {
            continue;
        }
        let tree = |leaf| {
            [
                queue(kif, (1, 0), 1_000_000_000, 0),
                queue(kif, (2, 1), 750_000_000, leaf),
                queue(kif, (3, 1), 250_000_000, PFQS_DEFAULT),
            ]
        };
        let (ops, disc): (&'static IfqOps, *mut c_void) = match n {
            0 => (IFQ_HFSC_OPS, conditioner(PFQ_HFSC_OPS, ifp, &tree(0))),
            1 => (
                IFQ_HFSC_OPS,
                conditioner(PFQ_HFSC_OPS, ifp, &tree(PFQS_FLOWQUEUE)),
            ),
            _ => (
                IFQ_FQCODEL_OPS,
                conditioner(
                    PFQ_FQCODEL_OPS,
                    ifp,
                    &[queue(kif, (1, 0), 0, PFQS_FLOWQUEUE)],
                ),
            ),
        };
        ifq_attach(ifq, ops, disc);

        let Some(mut m) = m_gethdr(M_DONTWAIT, MT_DATA) else {
            fail("no mbuf");
        };
        m.m_pkthdr().len.set(60);
        m.m_pkthdr().pf.qid.set(2);
        let (min, med, max) = measure(OPS, || {
            let t = Instant::now();
            for _ in 0..OPS {
                if ifq_enqueue(ifq, black_box(m)).is_err() {
                    fail("ifq_enqueue refused the packet");
                }
                let Some(n) = ifq_dequeue(ifq) else {
                    fail("no packet to send");
                };
                m = n;
            }
            t.elapsed()
        });
        m_freem(m);
        println!(
            "{:<30} {:>12.1} {:>12.1} {:>12.1} {:>6.1}%",
            name,
            min,
            med,
            max,
            (max - min) / med * 100.0
        );

        // Freed with the kernel lock, as pf does.
        kernel_lock();
        ifq_attach_priq(ifq);
        kernel_unlock();
    }
}
/* </CODE> */
