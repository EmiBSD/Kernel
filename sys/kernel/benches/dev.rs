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
//! Host microbenchmarks of the virtio core's paths (N7.3a, decision 43: the virtqueue is on
//! the I/O path): a request through a queue, a transport's interrupt on an empty queue, and a
//! kernel-locked driver's state cell (`kernel::dev::pv::virtio`), over a fake transport and
//! leaked host pages (`FakeTransport`, `FakeDma`; feature `doubles`). Never part of a kernel
//! image; it measures and changes nothing.
//!
//! `cargo bench -p kernel --features doubles --bench dev` (release: the `bench` profile) or
//! with `--profile dev`. Arguments: the names of the benches to run (all by default).
//!
//! What an op is (the "before" of each `Bench:` line is `bsd`'s `benches/legacy_virtio.rs`,
//! the same loop over LZ's `virtio.rs`):
//! - `virtq.cycle1`: one request of one descriptor (`enqueue_prep`, `enqueue_reserve`,
//!   `enqueue` of one segment, `enqueue_commit` with its kick), the device's answer written
//!   in the used ring, `check`, `dequeue`, `dequeue_commit`: viornd's request.
//! - `virtq.cycle3-indirect`: the same with three segments in the slot's indirect table.
//! - `virtio.intr-empty`: the transport's interrupt for a queue the device used nothing of
//!   (`ChildRef::check_vq`: the erased call, the state's lock, `check`).
//! - `virtio.state-lock`: the state's `Mutexed` at `IPL_NET` taken and released (what a
//!   kernel-locked driver's `splnet` section costs here, P33).
//!
//! vio(4)'s rows (N7.3b), over a vio attached to a fake transport of 256-slot queues offering
//! the address, the status, the checksums and indirect descriptors (no control queue, no
//! merged buffers: the 10-byte header, so the zeroed buffers the device "writes" are packets),
//! and a `FakeDmaTag` (a segment per page of the data's own address). No "before" row exists:
//! LZ's vio has no host harness; the before and after is the close's QEMU `just bench`
//! (tcpbench over vio1), and these rows the baseline for N7.3d.
//! - `vio.tx.1500`: a 1,514-byte frame queued on the send queue, the driver's `qstart`
//!   (`vio_start`: the header, the map's load, the descriptors, the commit, the notify), the
//!   device's answer, the transmit queue's interrupt (`vio_tx_intr`: the unload, the free).
//! - `vio.rx.1500`: the device's answer to a receive buffer (1,510 bytes), the receive
//!   queue's interrupt (`vio_rx_intr`: the unload, the packet, `ifiq_input`, the refill's
//!   cluster, load and commit), the input queue's packet taken back and freed.
//! - `vio.intr.empty`: a queue's interrupt when the device used nothing (U41: the queue's
//!   section, `check`).
//! - `mbufmap.cycle`: an `MbufMap` loaded with a cluster for the device, synced and unloaded
//!   (`kernel::dev::bus_dma`).

#![forbid(unsafe_code)]

use std::cell::RefCell;
use std::hint::black_box;
use std::time::{Duration, Instant};
use std::vec::Vec;

use hal::cpu::intr::IPL_NET;
use hal::dev::dma::DmaSeg;
use hal::mem::malloc::{M_NOWAIT, MArc};
use hal::sync::mutex::Mutexed;
use kernel::dev::bus_dma::{Dir, FakeDmaTag, MapReq, MbufMap};
use kernel::dev::device::{ConfigRow, DriverOps};
use kernel::dev::pv::if_vio::{
    VIO, VIRTIO_NET_F_CSUM, VIRTIO_NET_F_MAC, VIRTIO_NET_F_STATUS, vio_device_use, vio_init,
    vio_test_attach,
};
use kernel::dev::pv::virtio::{
    ChildRef, FakeTransport, Features, VirtioChild, VirtioTransport, Virtqueue, test_node,
};
use kernel::dev::pv::virtioreg::{VIRTIO_F_RING_EVENT_IDX, VIRTIO_F_RING_INDIRECT_DESC};
use kernel::testutil;

/// The calls of a primitive per timed call.
const PRIM: usize = 1000;

/// `M_DEVBUF`.
const M_DEVBUF: i32 = 2;

/// ns per op of `reps` repetitions of about `target` of wall time each: min, median, max.
fn measure(mut f: impl FnMut(), reps: usize, target: Duration) -> (f64, f64, f64) {
    let mut calls = 1usize;
    loop {
        let t = Instant::now();
        for _ in 0..calls * PRIM {
            f();
        }
        let wall = t.elapsed();
        if wall >= target / 4 || calls >= 1 << 20 {
            let per = wall.as_secs_f64() / calls as f64;
            calls = ((target.as_secs_f64() / per.max(1e-9)) as usize).max(3);
            break;
        }
        calls *= 4;
    }
    let mut v = Vec::with_capacity(reps);
    for _ in 0..reps {
        let t = Instant::now();
        for _ in 0..calls * PRIM {
            f();
        }
        v.push(t.elapsed().as_nanos() as f64 / (calls * PRIM) as f64);
    }
    v.sort_by(f64::total_cmp);
    (v[0], v[v.len() / 2], v[v.len() - 1])
}

/// One request of `segs` through `vq` and back.
fn cycle(t: &dyn VirtioTransport, vq: &mut Virtqueue, segs: &[DmaSeg]) {
    let Ok(slot) = vq.enqueue_prep() else {
        return;
    };
    if vq.enqueue_reserve(slot, segs.len()).is_err() {
        return;
    }
    vq.enqueue(slot, segs, false);
    vq.enqueue_commit(t, Some(slot), true);
    vq.device().use_slot(u32::from(slot), 16);
    if vq.check()
        && let Ok((s, len)) = vq.dequeue()
    {
        black_box(len);
        vq.dequeue_commit(s);
    }
}

/// A child of one queue in a `Mutexed` at `IPL_NET`, as viornd's state.
struct BenchChild {
    vq: Mutexed<Virtqueue>,
}

impl VirtioChild for BenchChild {
    fn vq_intr(&self, _index: usize) -> i32 {
        let mut vq = self.vq.lock();
        if !vq.check() {
            return 0;
        }
        1
    }
}

/// The bench child's row: constants only.
struct BenchRow;

impl ConfigRow for BenchRow {
    fn driver(&'static self) -> &'static dyn DriverOps {
        unreachable!("the bench's node is never attached")
    }
    fn parents(&self) -> &'static [i16] {
        &[]
    }
    fn starunit1(&self) -> i16 {
        0
    }
    fn unit(&self) -> i16 {
        0
    }
    fn set_unit(&self, _unit: i16) {}
    fn fstate(&self) -> i16 {
        0
    }
    fn set_fstate(&self, _fstate: i16) {}
}

static BENCH_ROW: BenchRow = BenchRow;

/// The vio rows' `vio* at virtio?` row.
struct VioRow;

impl ConfigRow for VioRow {
    fn driver(&'static self) -> &'static dyn DriverOps {
        &VIO
    }
    fn parents(&self) -> &'static [i16] {
        &[]
    }
    fn starunit1(&self) -> i16 {
        0
    }
    fn unit(&self) -> i16 {
        0
    }
    fn set_unit(&self, _unit: i16) {}
    fn fstate(&self) -> i16 {
        0
    }
    fn set_fstate(&self, _fstate: i16) {}
}

static VIO_ROW: VioRow = VioRow;

/// The vio rows' `nmbclust`.
static BENCH_NMBCLUST: std::sync::atomic::AtomicI64 = std::sync::atomic::AtomicI64::new(256 * 1024);

/// The names of vio's rows.
const VIO_ROWS: [&str; 4] = [
    "vio.tx.1500",
    "vio.rx.1500",
    "vio.intr.empty",
    "mbufmap.cycle",
];

/// vio(4)'s rows (the module's documentation), each as `report` prints it.
fn vio_rows(wanted: &dyn Fn(&str) -> bool, report: &dyn Fn(&str, (f64, f64, f64))) {
    use kernel::net::if_var::NetDriver;
    use kernel::net::ifq::{ifiq_test_take, ifq_enqueue};
    use kernel::net::mbuf::{M_DONTWAIT, MCLBYTES, m_clget_hdr};

    if !VIO_ROWS.iter().any(|n| wanted(n)) {
        return;
    }
    let _g = testutil::pages_install(64 << 20);
    testutil::kernel_maps_install();
    kernel::net::mbuf::mbinit(&BENCH_NMBCLUST);
    kernel::net::if_::if_test_reset();

    let host = VIRTIO_NET_F_MAC
        | VIRTIO_NET_F_STATUS
        | VIRTIO_NET_F_CSUM
        | VIRTIO_F_RING_EVENT_IDX
        | VIRTIO_F_RING_INDIRECT_DESC;
    let t = FakeTransport::make(256, host);
    t.qsize[1].store(256, std::sync::atomic::Ordering::Relaxed);
    let parent = test_node(&BENCH_ROW, "virtio30");
    let sc = vio_test_attach(&parent, &VIO_ROW, 1).expect("vio0 attached");
    vio_init(sc).expect("vio0 up");
    let (child, _) = t
        .child
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner)
        .clone()
        .expect("attach_finish");
    let ifp = sc.ifp();
    let ifq = ifp.ifq(0);
    let ifiq = ifp.ifiq(0);

    if wanted(VIO_ROWS[0]) {
        report(
            VIO_ROWS[0],
            measure(
                || {
                    let m = m_clget_hdr(M_DONTWAIT, MCLBYTES as u32).expect("a cluster");
                    m.m_len().set(1514);
                    m.m_pkthdr().len.set(1514);
                    let _ = ifq_enqueue(ifq, m);
                    sc.qstart(ifq);
                    let _ = vio_device_use(sc, 1, 0);
                    black_box(child.check_vq(1));
                },
                7,
                Duration::from_millis(300),
            ),
        );
    }
    if wanted(VIO_ROWS[1]) {
        report(
            VIO_ROWS[1],
            measure(
                || {
                    let _ = vio_device_use(sc, 0, 1510);
                    black_box(child.check_vq(0));
                    drop(ifiq_test_take(ifiq));
                },
                7,
                Duration::from_millis(300),
            ),
        );
    }
    if wanted(VIO_ROWS[2]) {
        report(
            VIO_ROWS[2],
            measure(
                || {
                    black_box(child.check_vq(0));
                },
                7,
                Duration::from_millis(300),
            ),
        );
    }
    if wanted(VIO_ROWS[3]) {
        let tag = FakeDmaTag::make();
        let req = MapReq {
            size: MCLBYTES,
            nsegments: 2,
            maxsegsz: MCLBYTES,
            nowait: true,
            allocnow: true,
            dma64: true,
            ..MapReq::default()
        };
        let map = RefCell::new(MbufMap::create(&tag, &req).expect("a map"));
        let held = RefCell::new(Some({
            let m = m_clget_hdr(M_DONTWAIT, MCLBYTES as u32).expect("a cluster");
            m.m_len().set(MCLBYTES as u32);
            m.m_pkthdr().len.set(MCLBYTES as i32);
            m
        }));
        report(
            VIO_ROWS[3],
            measure(
                || {
                    let mut map = map.borrow_mut();
                    let Some(m) = held.borrow_mut().take() else {
                        return;
                    };
                    if map.load(m, Dir::FromDevice, true).is_ok() {
                        map.sync(hal::dev::dma::DmaSync::PREREAD);
                        map.sync(hal::dev::dma::DmaSync::POSTREAD);
                        *held.borrow_mut() = map.unload();
                    }
                },
                7,
                Duration::from_millis(300),
            ),
        );
    }
}

fn main() {
    let args: Vec<String> = std::env::args()
        .skip(1)
        .filter(|a| a != "--bench")
        .collect();
    testutil::install();

    let t = FakeTransport::make(256, VIRTIO_F_RING_INDIRECT_DESC);
    let plain = Features::default();
    let indirect = Features::of_active(VIRTIO_F_RING_INDIRECT_DESC);
    let one = RefCell::new(Virtqueue::alloc(&t, &plain, 0, 1, "bench").expect("a queue"));
    let three = RefCell::new(Virtqueue::alloc(&t, &indirect, 0, 4, "bench").expect("a queue"));
    let seg = [DmaSeg {
        addr: 0x9000,
        len: 16,
    }];
    let segs3 = [
        DmaSeg {
            addr: 0x9000,
            len: 16,
        },
        DmaSeg {
            addr: 0xa000,
            len: 512,
        },
        DmaSeg {
            addr: 0xb000,
            len: 1,
        },
    ];
    let child = MArc::new(
        M_DEVBUF,
        M_NOWAIT,
        BenchChild {
            vq: Mutexed::new(
                IPL_NET,
                Virtqueue::alloc(&t, &plain, 0, 1, "bench").expect("a queue"),
            ),
        },
    )
    .expect("the child's state");
    let node = test_node(&BENCH_ROW, "vbench0");
    let cref = ChildRef::of(&child, &node);
    let lock = Mutexed::new(IPL_NET, 0u64);

    let benches: [(&str, &dyn Fn()); 4] = [
        ("virtq.cycle1", &|| cycle(&t, &mut one.borrow_mut(), &seg)),
        ("virtq.cycle3-indirect", &|| {
            cycle(&t, &mut three.borrow_mut(), &segs3);
        }),
        ("virtio.intr-empty", &|| {
            black_box(cref.check_vq(0));
        }),
        ("virtio.state-lock", &|| {
            *lock.lock() += 1;
        }),
    ];

    let reps = 7;
    let target = Duration::from_millis(300);
    let wanted = |name: &str| args.is_empty() || args.iter().any(|x| x == name);
    println!("# bench min median max ns/op, reps {reps}");
    for (name, f) in benches {
        if !wanted(name) {
            continue;
        }
        let (min, med, max) = measure(f, reps, target);
        println!("{name:<30} {min:>12.1} {med:>12.1} {max:>12.1}");
    }
    vio_rows(&wanted, &|name, (min, med, max)| {
        println!("{name:<30} {min:>12.1} {med:>12.1} {max:>12.1}");
    });
    std::process::exit(0);
}
/* </CODE> */
