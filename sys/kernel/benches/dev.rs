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
//! What an op is (the "before" of each `Bench:` line was `bsd`'s `benches/legacy_virtio.rs`,
//! the same loop over LZ's `virtio.rs`, deleted with `bsd`'s virtio core at N7.3d: its
//! numbers are the `Bench:` lines of commit a3afc91f, N7.3a):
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
//!
//! vioblk(4)'s row (N7.4c, U130), over a vioblk made ready on a fake transport of a 256-slot
//! queue with indirect descriptors (QEMU's virtio-blk offers them), a `FakeDmaTag` and the
//! kernel's SCSI midlayer (a link as the kernel's scsibus makes it). No "before" row exists:
//! LZ's vioblk has no host harness; the before and after is the close's QEMU `just bench`
//! (`fileread`), and this row the baseline for the block path:
//! - `vioblk.rw`: a READ(10) of 64 KB end to end: `scsi_xs_get` (the slot from the io
//!   pool), `scsi_xs_exec` (`vioblk_scsi_cmd`: the decode, the load, the trim, the header,
//!   the syncs, the descriptors, the commit and its notify, the inline check of
//!   `sc_queued`), the device's answer, the queue's interrupt (`vioblk_vq_done`: the syncs,
//!   the unload, `scsi_done`), the transfer's `done`, `scsi_xs_put` (the slot back).
//!
//! virtio_pci's rows (N7.3d), over a 1.0 function of two queues of 8 behind the tests' fake
//! host bridge, BAR 1 four host pages mapped by the transport's own attach steps
//! (`VirtioPciBench`, feature `doubles`), a child of one queue as `virtio.intr-empty`'s and a
//! `FakeDmaTag`. No "before" row exists (the legacy transports had no host bench): the close
//! reads them beside `virtio.intr-empty`, and N12's kick token (`docs/ROADMAP.md`) measures
//! `virtio_pci.kick` first:
//! - `virtio_pci.kick`: `virtio_pci_kick` of queue 1 through the child's
//!   `Box<dyn VirtioTransport>`: the call, the doorbell's bound and atomic, the BAR's store.
//! - `virtio_pci.queue-intr`: queue 0's MSI-X vector as its controller runs it
//!   (`virtio_pci_queue_intr`): the record's downcast, the set-once load of the child, the
//!   child's erased `vq_intr` (its state's lock, `check` of a queue the device used nothing
//!   of).
//!
//! wscons's rows (N7.9b2, U73; console output is not on decision 43's list), whose "before"
//! was the same loop over `bsd`'s copy, run by `bsd`'s `#[ignore]`d twins (`legacy_wscons_*`:
//! `bsd`'s emulator and queue were reached only through `unsafe` entry points, which a
//! `forbid(unsafe_code)` bench target cannot call); the twins went with that copy at N7.9b5,
//! and their numbers stay in N7.9b2's commit:
//! - `wscons.vt100_output_4k`: 4,096 bytes of text (lines of 78 characters and `CR LF`)
//!   through `output` of a vt100 screen of 25 x 80 whose emulops only count their calls
//!   (`NullScreen`): the parser, the character sets, the wrap and the jump scroll, the
//!   emulator's own cost per character.
//! - `wscons.event_put_read`: 16 events put one at a time under the queue's mutex, as a
//!   driver's `ws_put`, then one `wsevent_read` of 16 events into a buffer
//!   (`kernel::dev::wscons::wsevent`).
//!
//! rasops's rows (N7.9ac2, U84; console output is not on decision 43's list), over an info
//! for a 640 x 480 frame buffer of 32 bits (30 rows of 80 cells of Spleen 8x16) drawing into
//! a `FrameBuf` over host pages (`FakeDma`); the "before" was `bsd`'s
//! `benches/legacy_rasops.rs` (deleted at the flip, N7.9ac4, its numbers kept in that commit):
//! - `rasops.putchar32`: `putchar` of `A` (white on blue) at a cell of the middle row: 16 rows
//!   of the two-pixel table, four 64-bit stores a row (`rasops32_putchar`).
//! - `rasops.eraserows32`: `eraserows` of one row of cells: 16 lines of 640 pixels filled.
//! - `rasops.scroll_vcons`: a hidden virtual screen's `copyrows(1, 0, 29)`, the vt100's
//!   scroll of a whole screen: the scrollback's five screens and the shown one moved up a
//!   row in the cell store (14,320 cells, `Cells::copy_within`), nothing drawn. On the host
//!   the twin moves `bsd`'s store with the Mac's libc `memmove`, which the kernel never had
//!   on arm64 (libkern's byte loop): that row's "before" is not the target's.
//!
//! The kernel's DMA tag's rows (N7.11c, decision 43: `bus_dmamap_sync` and the loads are on
//! every I/O path), over mainbus0's tag (`kernel::dev::machine::bus_dma::MAINBUS_DMA_TAG`, not
//! coherent, so a sync walks its segments). On the host the pmap's direct map answers
//! `kernel_frame` and the cache operations are empty, so a row measures the tag's own code:
//! the page lookup and the coalescing test per page of a load, the walk of a sync.
//! `mbufmap.cycle` over `FakeDmaTag` (no page lookup) is the floor the first row reads
//! against. No "before" row exists on the host (`bsd`'s arm64 `bus_dma` never built there);
//! the before and after of the real path are the close's QEMU `just bench` rows over vio
//! and vioblk (measured at the N7 close):
//! - `busdma.mbuf-cycle`: an `MbufMap` loaded with one cluster packet of 1,500 bytes for the
//!   device to write, synced `PREREAD` and `POSTREAD`, unloaded.
//! - `busdma.xs-64k`: a 64 KiB transfer's data loaded through an `XsMap` (vioblk's
//!   `SEG_MAX` of 17 segments), synced `PREREAD` and `POSTREAD`, unloaded: vioblk's map
//!   half of `vioblk.rw` alone.
//! - `busdma.sync-walk`: one `PREREAD` sync of a loaded map of 16 segments of a page each
//!   (64 KiB, `maxsegsz` one page): the walk and one cache call per segment.
//!
//! rnd(4)'s rows (N7.13; `random(4)` is not on decision 43's list, but `arc4random` and
//! `enqueue_randomness` sit under exec, fork, the network and every driver's interrupt), over
//! the kernel's own generator (`kernel::dev::rnd`, not the tests' `hal::random` double) after
//! `cold` (the first sample stirs, the others take the warm path). No "before" row exists:
//! LZ's rnd has no host harness; these rows are the baseline for N12's messybits:
//! - `rnd.arc4random`: one word: `rndlock`'s `Mutexed` pair at `IPL_HIGH`, the reseed count,
//!   four bytes of the buffered keystream copied and wiped (a rekey, one ChaCha20 refill of
//!   1 KB, every 246 words).
//! - `rnd.arc4random_buf.256`: 256 bytes, `getentropy(2)`'s largest request, under one pair.
//! - `rnd.enqueue`: `enqueue_randomness` warm: `cpu_rnd_messybits` (the counter read and its
//!   bit reversal), the ring's slot, the timeout's pending test.
//!
//! The interrupt handler's call (N7.14a, decision 43: every device interrupt goes through
//! it), `kernel::dev::intr::IntrHandler::call` as a controller's dispatch makes it, the
//! handler a trivial one so the row reads the call's own cost: the match on the arm, the
//! indirect call, the argument. Written in the commit before N7.14a deletes the `Raw` arm (a
//! three-arm match becomes a two-arm one), so the close reads them against that commit
//! (decision 50, measured at the close):
//! - `intr.call.shared`: a `Shared` handler that names its softc back by its type
//!   (`AnyArc::downcast_ref`), as `ampintc`'s IPI handler and every native driver's do.
//! - `intr.call.frame`: a `Frame` handler that reads the frame (`ClockFrame::pc`), as the
//!   generic timer's does.
//!
//! The device switch (N9.1, decision 43: every read of a device goes through it). No "before"
//! row exists here: `benches/fs.rs`'s `spec.cdev-read` has the path from the vnode, which the
//! close compares; this one is the dispatch alone (one load and one indirect call in the C):
//! - `devsw.dispatch`: `DevSwitch::bdev_psize` of a major of a full table whose row answers at
//!   once (`NotDef`): the bound, the row, the call.

#![forbid(unsafe_code)]
// The proof that an mbuf is `Send` runs through all of pf's objects (sys/kernel/lib.rs).
#![recursion_limit = "256"]

use std::boxed::Box;
use std::cell::RefCell;
use std::hint::black_box;
use std::time::{Duration, Instant};
use std::vec::Vec;

use hal::cpu::clock::ClockFrame;
use hal::cpu::intr::{IPL_NET, InIrq};
use hal::dev::dma::{DmaBuf, DmaReq, DmaSeg};
use hal::dev::fb::FrameBuf;
use hal::mem::malloc::{M_NOWAIT, MArc, MArray};
use hal::mem::pool::AnyArc;
use hal::sync::mutex::Mutexed;
use kernel::dev::bus_dma::{Dir, FakeDma, FakeDmaTag, MapReq, MbufMap, XsMap};
use kernel::dev::conf::NotDef;
use kernel::dev::device::{ConfigRow, DriverOps};
use kernel::dev::intr::IntrHandler;
use kernel::dev::machine::bus_dma::MAINBUS_DMA_TAG;
use kernel::dev::pci::virtio_pci::VirtioPciBench;
use kernel::dev::pv::if_vio::{
    VIO, VIRTIO_NET_F_CSUM, VIRTIO_NET_F_MAC, VIRTIO_NET_F_STATUS, vio_device_use, vio_init,
    vio_test_attach,
};
use kernel::dev::pv::vioblk::{VIOBLK, vioblk_device_use, vioblk_test_attach, vioblk_test_link};
use kernel::dev::pv::virtio::{
    ChildRef, FakeTransport, Features, VirtioChild, VirtioTransport, Virtqueue, test_node,
};
use kernel::dev::pv::virtioreg::{VIRTIO_F_RING_EVENT_IDX, VIRTIO_F_RING_INDIRECT_DESC};
use kernel::dev::rasops::rasops::{
    RI_VCONS, RasopsCfg, RasopsInfo, rasops_alloc_screen, rasops_init,
};
use kernel::dev::rnd;
use kernel::dev::scsi::scsi_base::{scsi_xs_exec, scsi_xs_get, scsi_xs_put};
use kernel::dev::scsi::scsi_disk::{READ_10, ScsiRw10};
use kernel::dev::scsi::scsiconf::{Done, SCSI_DATA_IN, SCSI_NOSLEEP, XsBox, XsData};
use kernel::dev::wscons::wsemul::{WSATTR_WSCOLORS, WsEmulOps, WsEmulator, WsscreenDescr};
use kernel::dev::wscons::wsemul_vt100::WSEMUL_VT100_OPS;
use kernel::dev::wscons::wsevent::Wseventvar;
use kernel::file::uio::UioMove;
use kernel::fs::spec::DevSwitch;
use kernel::testutil;
use sysdefs::base::errno::Errno;
use sysdefs::base::malloc::M_DEVBUF;
use sysdefs::dev::wscons::io::WsconsEvent;
use sysdefs::time::_time::Timespec;

/// The calls of a primitive per timed call.
const PRIM: usize = 1000;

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

/// The vioblk row's `vioblk* at virtio?` row.
struct VioblkRow;

impl ConfigRow for VioblkRow {
    fn driver(&'static self) -> &'static dyn DriverOps {
        &VIOBLK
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

static VIOBLK_ROW: VioblkRow = VioblkRow;

/// The name of vioblk's row.
const VIOBLK_RW: &str = "vioblk.rw";

/// The bytes of the row's READ(10).
const VIOBLK_RW_LEN: usize = 64 * 1024;

std::thread_local! {
    /// The row's transfer, back from `scsi_done`.
    static VIOBLK_BACK: RefCell<Option<XsBox>> = const { RefCell::new(None) };
}

/// The row's transfers' `done`: kept for the loop to put back.
fn vioblk_back(xs: XsBox) {
    VIOBLK_BACK.with(|b| *b.borrow_mut() = Some(xs));
}

/// `virtio_pci.kick`.
const VIRTIO_PCI_KICK: &str = "virtio_pci.kick";
/// `virtio_pci.queue-intr`.
const VIRTIO_PCI_QUEUE_INTR: &str = "virtio_pci.queue-intr";

/// virtio_pci's rows: the function's transport, a child of queue 0 and queue 1 set up.
fn virtio_pci_rows(wanted: &dyn Fn(&str) -> bool, report: &dyn Fn(&str, (f64, f64, f64))) {
    if !wanted(VIRTIO_PCI_KICK) && !wanted(VIRTIO_PCI_QUEUE_INTR) {
        return;
    }
    let _g = testutil::pages_install(64 << 20);
    testutil::kernel_maps_install();

    let dmat: &'static &'static FakeDmaTag = Box::leak(Box::new(FakeDmaTag::make()));
    let mut pci = VirtioPciBench::make(dmat).expect("a 1.0 function");
    let t = pci.transport();
    let plain = Features::default();
    let mut q0 = Virtqueue::alloc(&*t, &plain, 0, 1, "bench").expect("queue 0");
    let mut q1 = Virtqueue::alloc(&*t, &plain, 1, 1, "bench").expect("queue 1");
    let setups = [q0.setup(), q1.setup()];
    let child = MArc::new(
        M_DEVBUF,
        M_NOWAIT,
        BenchChild {
            vq: Mutexed::new(IPL_NET, q0),
        },
    )
    .expect("the child's state");
    let node = test_node(&BENCH_ROW, "vbenchc0");
    pci.finish(ChildRef::of(&child, &node), &setups)
        .expect("the queues set up");

    if wanted(VIRTIO_PCI_KICK) {
        report(
            VIRTIO_PCI_KICK,
            measure(|| t.kick(1), 7, Duration::from_millis(300)),
        );
    }
    if wanted(VIRTIO_PCI_QUEUE_INTR) {
        report(
            VIRTIO_PCI_QUEUE_INTR,
            measure(
                || {
                    black_box(pci.queue_intr());
                },
                7,
                Duration::from_millis(300),
            ),
        );
    }
    // Told to the device: its ring is never freed (the queue says so if dropped).
    std::mem::forget(q1);
}

/// vioblk(4)'s row (the module's documentation), as `report` prints it.
fn vioblk_rows(wanted: &dyn Fn(&str) -> bool, report: &dyn Fn(&str, (f64, f64, f64))) {
    if !wanted(VIOBLK_RW) {
        return;
    }
    let _g = testutil::pages_install(64 << 20);
    testutil::kernel_maps_install();

    let t = FakeTransport::make(256, VIRTIO_F_RING_INDIRECT_DESC);
    let parent = test_node(&BENCH_ROW, "virtio29");
    let core = vioblk_test_attach(&parent, &VIOBLK_ROW).expect("vioblk0 ready");
    let link = vioblk_test_link(&core).expect("a link");
    let (child, _) = t
        .child
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner)
        .clone()
        .expect("attach_finish");
    let data = RefCell::new(Some(
        MArray::new(M_DEVBUF, M_NOWAIT, VIOBLK_RW_LEN, |_| 0u8).expect("the data"),
    ));
    let mut cdb = ScsiRw10 {
        opcode: READ_10,
        ..ScsiRw10::default()
    };
    cdb.length = ((VIOBLK_RW_LEN / 512) as u16).to_be_bytes();

    // The transfers recycled, as `pool(9)` does: the double's own get is a fresh page of the
    // host's, zeroed and leaked, which was most of the row and moved with the host's memory.
    testutil::set_pool_recycle_here(true);
    hal::sync::klock::kernel_lock();
    report(
        VIOBLK_RW,
        measure(
            || {
                let Some(mut xs) = scsi_xs_get(&link, SCSI_NOSLEEP) else {
                    return;
                };
                xs.set_cmd(&cdb);
                xs.cmdlen = size_of::<ScsiRw10>();
                xs.flags |= SCSI_DATA_IN;
                if let Some(d) = data.borrow_mut().take() {
                    xs.data = XsData::Owned(d);
                }
                xs.datalen = VIOBLK_RW_LEN;
                xs.done = Done::Call(vioblk_back);
                scsi_xs_exec(xs);
                let _ = vioblk_device_use(&core, 0, VIOBLK_RW_LEN as u32 + 1);
                black_box(child.check_vq(0));
                if let Some(mut xs) = VIOBLK_BACK.with(|b| b.borrow_mut().take()) {
                    if let XsData::Owned(d) = std::mem::replace(&mut xs.data, XsData::None) {
                        *data.borrow_mut() = Some(d);
                    }
                    scsi_xs_put(xs);
                }
            },
            7,
            Duration::from_millis(300),
        ),
    );
    testutil::set_pool_recycle_here(false);
    hal::sync::klock::kernel_unlock();
}

/// The names of the kernel's DMA tag's rows.
const BUSDMA_ROWS: [&str; 3] = ["busdma.mbuf-cycle", "busdma.xs-64k", "busdma.sync-walk"];

/// The kernel's DMA tag's rows (the module's documentation), each as `report` prints it.
fn busdma_rows(wanted: &dyn Fn(&str) -> bool, report: &dyn Fn(&str, (f64, f64, f64))) {
    use hal::dev::dma::DmaSync;
    use kernel::net::mbuf::m_clget_hdr;
    use sysdefs::net::mbuf::{M_DONTWAIT, MCLBYTES};

    if !BUSDMA_ROWS.iter().any(|n| wanted(n)) {
        return;
    }
    let _g = testutil::pages_install(64 << 20);
    testutil::kernel_maps_install();
    kernel::net::mbuf::mbinit(&BENCH_NMBCLUST);
    let tag = &MAINBUS_DMA_TAG;

    if wanted(BUSDMA_ROWS[0]) {
        let req = MapReq {
            size: MCLBYTES,
            nsegments: 2,
            maxsegsz: MCLBYTES,
            nowait: true,
            allocnow: true,
            ..MapReq::default()
        };
        let map = RefCell::new(MbufMap::create(tag, &req).expect("a map"));
        let held = RefCell::new(Some({
            let m = m_clget_hdr(M_DONTWAIT, MCLBYTES as u32).expect("a cluster");
            m.m_len().set(1500);
            m.m_pkthdr().len.set(1500);
            m
        }));
        report(
            BUSDMA_ROWS[0],
            measure(
                || {
                    let mut map = map.borrow_mut();
                    let Some(m) = held.borrow_mut().take() else {
                        return;
                    };
                    match map.load(m, Dir::FromDevice, true) {
                        Ok(()) => {
                            map.sync(DmaSync::PREREAD);
                            map.sync(DmaSync::POSTREAD);
                            *held.borrow_mut() = map.unload();
                        }
                        Err((m, _)) => *held.borrow_mut() = Some(m),
                    }
                },
                7,
                Duration::from_millis(300),
            ),
        );
    }
    if !wanted(BUSDMA_ROWS[1]) && !wanted(BUSDMA_ROWS[2]) {
        return;
    }

    // A transfer needs a SCSI link: vioblk's, made as its row makes it.
    let _t = FakeTransport::make(256, VIRTIO_F_RING_INDIRECT_DESC);
    let parent = test_node(&BENCH_ROW, "virtio31");
    let core = vioblk_test_attach(&parent, &VIOBLK_ROW).expect("vioblk ready");
    let link = vioblk_test_link(&core).expect("a link");
    let transfer = || {
        let mut xs = scsi_xs_get(&link, SCSI_NOSLEEP).expect("a transfer");
        let data = MArray::new(M_DEVBUF, M_NOWAIT, VIOBLK_RW_LEN, |_| 0u8).expect("the data");
        xs.data = XsData::Owned(data);
        xs.datalen = VIOBLK_RW_LEN;
        xs
    };
    let page = sysdefs::base::param::PAGE_SIZE;

    if wanted(BUSDMA_ROWS[1]) {
        let req = MapReq {
            size: VIOBLK_RW_LEN,
            nsegments: VIOBLK_RW_LEN / page + 1,
            maxsegsz: VIOBLK_RW_LEN,
            nowait: true,
            allocnow: true,
            ..MapReq::default()
        };
        let map = RefCell::new(XsMap::create(tag, &req).expect("a map"));
        let held = RefCell::new(Some(transfer()));
        report(
            BUSDMA_ROWS[1],
            measure(
                || {
                    let mut map = map.borrow_mut();
                    let Some(xs) = held.borrow_mut().take() else {
                        return;
                    };
                    match map.load(xs, VIOBLK_RW_LEN, Dir::FromDevice) {
                        Ok(()) => {
                            map.sync(DmaSync::PREREAD);
                            map.sync(DmaSync::POSTREAD);
                            *held.borrow_mut() = map.unload();
                        }
                        Err((xs, _)) => *held.borrow_mut() = Some(xs),
                    }
                },
                7,
                Duration::from_millis(300),
            ),
        );
        if let Some(xs) = held.borrow_mut().take() {
            scsi_xs_put(xs);
        }
    }
    if wanted(BUSDMA_ROWS[2]) {
        let req = MapReq {
            size: VIOBLK_RW_LEN,
            nsegments: VIOBLK_RW_LEN / page,
            maxsegsz: page,
            nowait: true,
            allocnow: true,
            ..MapReq::default()
        };
        let mut map = XsMap::create(tag, &req).expect("a map");
        if map
            .load(transfer(), VIOBLK_RW_LEN, Dir::FromDevice)
            .is_err()
        {
            return;
        }
        assert_eq!(map.segs().len(), VIOBLK_RW_LEN / page);
        report(
            BUSDMA_ROWS[2],
            measure(|| map.sync(DmaSync::PREREAD), 7, Duration::from_millis(300)),
        );
        if let Some(xs) = map.unload() {
            scsi_xs_put(xs);
        }
    }
}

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
    use kernel::net::mbuf::m_clget_hdr;
    use sysdefs::net::mbuf::{M_DONTWAIT, MCLBYTES};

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

/// A display whose emulops only count their calls (`wscons.vt100_output_4k`).
struct NullScreen {
    calls: std::sync::atomic::AtomicU64,
}

impl NullScreen {
    /// One emulop call counted (a relaxed load and store, no read-modify-write: the
    /// legacy twin's `+= 1`).
    fn count(&self) -> Result<(), Errno> {
        use std::sync::atomic::Ordering::Relaxed;
        self.calls.store(self.calls.load(Relaxed) + 1, Relaxed);
        Ok(())
    }
}

impl WsEmulOps for NullScreen {
    fn cursor(&self, _on: bool, _row: i32, _col: i32) -> Result<(), Errno> {
        self.count()
    }
    fn mapchar(&self, c: i32) -> (u32, i32) {
        (c as u32, 5)
    }
    fn putchar(&self, _row: i32, _col: i32, _uc: u32, _attr: u32) -> Result<(), Errno> {
        self.count()
    }
    fn copycols(&self, _row: i32, _src: i32, _dst: i32, _n: i32) -> Result<(), Errno> {
        self.count()
    }
    fn erasecols(&self, _row: i32, _col: i32, _n: i32, _attr: u32) -> Result<(), Errno> {
        self.count()
    }
    fn copyrows(&self, _src: i32, _dst: i32, _n: i32) -> Result<(), Errno> {
        self.count()
    }
    fn eraserows(&self, _row: i32, _n: i32, _attr: u32) -> Result<(), Errno> {
        self.count()
    }
    fn pack_attr(&self, fg: i32, bg: i32, flags: i32) -> Result<u32, Errno> {
        Ok(((fg as u32 & 0xff) << 24) | ((bg as u32 & 0xff) << 16) | (flags as u32 & 0xffff))
    }
    fn unpack_attr(&self, attr: u32) -> (i32, i32, i32) {
        ((attr >> 24) as i32, ((attr >> 16) & 0xff) as i32, 0)
    }
}

/// The 4,096 bytes of `wscons.vt100_output_4k` (and of its legacy twin): lines of 78
/// printable characters ending in `CR LF`, cut at 4,096.
fn console_text() -> Vec<u8> {
    let body = b"the quick brown fox jumps over the lazy dog 0123456789 ABCDEFGHIJKLMNOPQRSTUV";
    let mut v = Vec::with_capacity(4096);
    let mut line = 0u32;
    while v.len() < 4096 {
        let head = std::format!("{line:04}: ");
        v.extend_from_slice(head.as_bytes());
        v.extend_from_slice(&body[..78 - head.len()]);
        v.extend_from_slice(b"\r\n");
        line += 1;
    }
    v.truncate(4096);
    v
}

// The glue of `wscons.event_put_read`'s queue: the kernel's test glue, no member of bsd's.
kernel::test_file_glue!(BenchFiles, BenchGlue);
kernel::test_proc_glue!(BenchGlue, BenchFiles);

/// The events of one `wscons.event_put_read` op.
const EVENTS: usize = 16;

/// A `UIO_SYSSPACE`-like read sink of `EVENTS` events.
struct Sink {
    buf: [u8; EVENTS * size_of::<WsconsEvent>()],
    pos: usize,
}

impl UioMove for Sink {
    fn resid(&self) -> usize {
        self.buf.len() - self.pos
    }
    fn uiomove(&mut self, buf: &mut [u8]) -> Result<(), Errno> {
        let n = buf.len().min(self.resid());
        self.buf[self.pos..self.pos + n].copy_from_slice(&buf[..n]);
        self.pos += n;
        Ok(())
    }
    fn nonblock(&self) -> bool {
        false
    }
    fn is_write(&self) -> bool {
        false
    }
    fn set_resid(&mut self, resid: usize) {
        self.pos = self.buf.len().saturating_sub(resid);
    }
}

/// One `wscons.event_put_read` op on the open queue `ev`.
fn event_put_read(ev: &Wseventvar<BenchGlue>, sink: &mut Sink) {
    for v in 0..EVENTS as i32 {
        black_box(ev.lock().push(WsconsEvent {
            type_: 2,
            value: v,
            time: Timespec::default(),
        }));
    }
    sink.pos = 0;
    black_box(ev.wsevent_read(sink, 0).is_ok());
}

/// The names of rnd(4)'s rows.
const RND_ROWS: [&str; 3] = ["rnd.arc4random", "rnd.arc4random_buf.256", "rnd.enqueue"];

/// rnd(4)'s rows (the module's documentation), each as `report` prints it.
fn rnd_rows(wanted: &dyn Fn(&str) -> bool, report: &dyn Fn(&str, (f64, f64, f64))) {
    if !RND_ROWS.iter().any(|n| wanted(n)) {
        return;
    }
    // After `cold`: the first sample stirs and leaves `rnd_cold`, the rest are the warm path.
    kernel::base::reboot::COLD.store(false, std::sync::atomic::Ordering::Relaxed);
    rnd::enqueue_randomness(0);
    let buf = RefCell::new([0u8; 256]);
    let benches: [(&str, &dyn Fn()); 3] = [
        (RND_ROWS[0], &|| {
            black_box(rnd::arc4random());
        }),
        (RND_ROWS[1], &|| {
            rnd::arc4random_buf(&mut buf.borrow_mut()[..]);
            black_box(&buf);
        }),
        (RND_ROWS[2], &|| rnd::enqueue_randomness(black_box(0x5eed))),
    ];
    for (name, f) in benches {
        if wanted(name) {
            report(name, measure(f, 7, Duration::from_millis(300)));
        }
    }
}

/// The names of rasops's rows.
const RASOPS_ROWS: [&str; 3] = [
    "rasops.putchar32",
    "rasops.eraserows32",
    "rasops.scroll_vcons",
];

/// The memory of the rasops rows' frame buffers: leaked host pages.
static FB_DMA: FakeDma = FakeDma::new();

/// An info for a 640 x 480 frame buffer of 32 bits with the flags `flg`, 30 rows of 80
/// cells of Spleen 8x16, drawing into a fresh `FrameBuf` over host pages.
fn rasops_fixture(flg: i32) -> &'static RasopsInfo {
    let cfg = RasopsCfg {
        depth: 32,
        width: 640,
        height: 480,
        stride: 640 * 4,
        flg,
        ..RasopsCfg::default()
    };
    let d = DmaBuf::alloc(
        &FB_DMA,
        &DmaReq {
            size: (cfg.stride * cfg.height) as usize,
            ..DmaReq::default()
        },
    )
    .expect("a frame buffer");
    let ri: &'static RasopsInfo = Box::leak(Box::new(RasopsInfo::new()));
    rasops_init(ri, &cfg, FrameBuf::from_dma(d), 30, 80).expect("rasops_init");
    ri
}

/// rasops's rows (the module's documentation), each as `report` prints it.
fn rasops_rows(wanted: &dyn Fn(&str) -> bool, report: &dyn Fn(&str, (f64, f64, f64))) {
    if !RASOPS_ROWS.iter().any(|n| wanted(n)) {
        return;
    }
    let ri = rasops_fixture(0);
    let attr = ri.pack_attr(7, 4, WSATTR_WSCOLORS).expect("an attribute");
    // The first screen is shown; a second one is not, so its `copyrows` only moves cells.
    let vri = rasops_fixture(RI_VCONS);
    let hidden = rasops_alloc_screen(vri).expect("a second screen").ops;
    let benches: [(&str, &dyn Fn()); 3] = [
        (RASOPS_ROWS[0], &|| {
            black_box(ri.putchar(15, 40, u32::from(b'A'), attr).is_ok());
        }),
        (RASOPS_ROWS[1], &|| {
            black_box(ri.eraserows(15, 1, attr).is_ok());
        }),
        (RASOPS_ROWS[2], &|| {
            black_box(hidden.copyrows(1, 0, 29).is_ok());
        }),
    ];
    for (name, f) in benches {
        if wanted(name) {
            report(name, measure(f, 7, Duration::from_millis(300)));
        }
    }
}

/// The names of the interrupt handler's rows.
const INTR_ROWS: [&str; 2] = ["intr.call.shared", "intr.call.frame"];

/// A shared handler: its softc named back by its type, nonzero when it is the device's.
fn intr_by_softc(arg: &AnyArc, _irq: &InIrq) -> i32 {
    match arg.downcast_ref::<u64>() {
        Some(v) => i32::from(*v != 0),
        None => 0,
    }
}

/// A frame handler: it reads the interrupted pc, as the clock's does.
fn intr_by_frame(frame: &ClockFrame) -> i32 {
    i32::from(black_box(frame.pc()) == 0)
}

/// The interrupt handler's rows (the module's documentation), each as `report` prints it.
fn intr_rows(wanted: &dyn Fn(&str) -> bool, report: &dyn Fn(&str, (f64, f64, f64))) {
    if !INTR_ROWS.iter().any(|n| wanted(n)) {
        return;
    }
    let frame = ClockFrame::default();
    let irq = InIrq::host();
    let softc = MArc::erase(MArc::new(M_DEVBUF, M_NOWAIT, 1u64).expect("a softc"));
    let shared = IntrHandler::Shared(intr_by_softc, softc);
    let by_frame = IntrHandler::Frame(intr_by_frame);
    let benches: [(&str, &dyn Fn()); 2] = [
        (INTR_ROWS[0], &|| {
            black_box(black_box(&shared).call(&frame, &irq));
        }),
        (INTR_ROWS[1], &|| {
            black_box(black_box(&by_frame).call(&frame, &irq));
        }),
    ];
    for (name, f) in benches {
        if wanted(name) {
            report(name, measure(f, 7, Duration::from_millis(300)));
        }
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

    let scr = NullScreen {
        calls: std::sync::atomic::AtomicU64::new(0),
    };
    let descr = WsscreenDescr {
        name: [0; _],
        ncols: 80,
        nrows: 25,
        fontwidth: 8,
        fontheight: 16,
        capabilities: 0,
    };
    let vt = WSEMUL_VT100_OPS
        .attach(false, Some(&descr), &scr, 0, 0, 0)
        .expect("a vt100 screen");
    let text = console_text();
    let ev = MArc::new(M_DEVBUF, M_NOWAIT, Wseventvar::<BenchGlue>::new()).expect("a queue");
    ev.wsevent_init().expect("an open queue");
    let sink = RefCell::new(Sink {
        buf: [0; EVENTS * size_of::<WsconsEvent>()],
        pos: 0,
    });

    let sw = DevSwitch::<kernel::Kern>::of_rows(101, &[], &NotDef, 19, &[], &NotDef);

    let benches: [(&str, &dyn Fn()); 7] = [
        ("devsw.dispatch", &|| {
            black_box(black_box(&sw).bdev_psize(black_box(0x400)));
        }),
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
        ("wscons.vt100_output_4k", &|| {
            black_box(vt.output(&scr, None, &text, false));
        }),
        ("wscons.event_put_read", &|| {
            event_put_read(&ev, &mut sink.borrow_mut());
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
    virtio_pci_rows(&wanted, &|name, (min, med, max)| {
        println!("{name:<30} {min:>12.1} {med:>12.1} {max:>12.1}");
    });
    vio_rows(&wanted, &|name, (min, med, max)| {
        println!("{name:<30} {min:>12.1} {med:>12.1} {max:>12.1}");
    });
    vioblk_rows(&wanted, &|name, (min, med, max)| {
        println!("{name:<30} {min:>12.1} {med:>12.1} {max:>12.1}");
    });
    busdma_rows(&wanted, &|name, (min, med, max)| {
        println!("{name:<30} {min:>12.1} {med:>12.1} {max:>12.1}");
    });
    rasops_rows(&wanted, &|name, (min, med, max)| {
        println!("{name:<30} {min:>12.1} {med:>12.1} {max:>12.1}");
    });
    rnd_rows(&wanted, &|name, (min, med, max)| {
        println!("{name:<30} {min:>12.1} {med:>12.1} {max:>12.1}");
    });
    intr_rows(&wanted, &|name, (min, med, max)| {
        println!("{name:<30} {min:>12.1} {med:>12.1} {max:>12.1}");
    });
    std::process::exit(0);
}
/* </CODE> */
