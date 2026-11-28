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
 * Copyright (c) 2012 Talypov Dinar <dinar@i-nk.ru>
 * Copyright (c) 2010 Minoura Makoto.
 * All rights reserved.
 *
 * Redistribution and use in source and binary forms, with or without
 * modification, are permitted provided that the following conditions
 * are met:
 * 1. Redistributions of source code must retain the above copyright
 *    notice, this list of conditions and the following disclaimer.
 * 2. Redistributions in binary form must reproduce the above copyright
 *    notice, this list of conditions and the following disclaimer in the
 *    documentation and/or other materials provided with the distribution.
 *
 * THIS SOFTWARE IS PROVIDED BY THE AUTHOR ``AS IS'' AND ANY EXPRESS OR
 * IMPLIED WARRANTIES, INCLUDING, BUT NOT LIMITED TO, THE IMPLIED WARRANTIES
 * OF MERCHANTABILITY AND FITNESS FOR A PARTICULAR PURPOSE ARE DISCLAIMED.
 * IN NO EVENT SHALL THE AUTHOR BE LIABLE FOR ANY DIRECT, INDIRECT,
 * INCIDENTAL, SPECIAL, EXEMPLARY, OR CONSEQUENTIAL DAMAGES (INCLUDING, BUT
 * NOT LIMITED TO, PROCUREMENT OF SUBSTITUTE GOODS OR SERVICES; LOSS OF USE,
 * DATA, OR PROFITS; OR BUSINESS INTERRUPTION) HOWEVER CAUSED AND ON ANY
 * THEORY OF LIABILITY, WHETHER IN CONTRACT, STRICT LIABILITY, OR TORT
 * (INCLUDING NEGLIGENCE OR OTHERWISE) ARISING IN ANY WAY OUT OF THE USE OF
 * THIS SOFTWARE, EVEN IF ADVISED OF THE POSSIBILITY OF SUCH DAMAGE.
 */
/* </LICENSES> */

/* <CODE> */
//! `viomb(4)` in the kernel: the virtio memory balloon (`viomb* at virtio?`).
//!
//! Upstream: sys/dev/pv/viomb.c @ 3ce1f3f79392
//! LZ: sys/dev/pv/viomb.rs@e8249449d905
//!
//! The host sets the balloon's desired size in pages (`num_pages` in the device
//! configuration) and raises a configuration change; the driver's task then compares it with
//! the current size (`actual`) and inflates (takes pages from UVM and hands their frame numbers
//! to the host on the inflate queue) or deflates (hands frames back on the deflate queue and
//! returns the pages to UVM), at most [`PGS_PER_REQ`] pages (1 MB) a request. Each request's
//! interrupt writes the new `actual` and queues the task again while there is work left. Two
//! sensors, `hw.sensors.viomb0.raw0` (desired) and `raw1` (current), give the sizes in bytes as
//! the task last saw them.
//!
//! The C's quirks are kept: the sensors are updated by the task only, so they show `actual`
//! as it was before the last request completed; a deflate that runs out of balloon pages
//! records `i - 1` entries; the requests' lengths are always `nvpages` words; and the frame
//! number arrays, which the device reads, are queued device-writable (`VRING_READ` is 0,
//! `virtio_enqueue_p`'s `write` false, which sets `VRING_DESC_F_WRITE`).
//!
//! ## Deviations
//! - U13 (the user's decision of 2026-11-28): one `DmaBuf::alloc` stands for the C's
//!   `dma_alloc`, `bus_dmamap_create` and `bus_dmamap_load` of the frame number array, so
//!   `: dmamap creation failed.` and `: dmamap load failed.` read `: Can't alloc DMA memory.`.
//!   They print only when memory runs out during the attach.
//! - The array is a page of its own (`DmaBuf`'s granule) where the C takes 1,024 bytes of
//!   `dma_alloc` (P40); the device is told each request's `4 * nvpages` bytes, as the C's map.
//! - A failed `virtio_attach_finish` tells the device each queue is gone (`setup_queue` of
//!   address 0, the C's `virtio_free_vq`) and marks the child failed, but the array and the
//!   queues' rings stay with the child's state, which the transport's `ChildRef` holds
//!   (nothing detaches a virtio child): the C `dma_free`s the array, destroys its map and
//!   frees the queues. The task queue and the sensors stay installed, as the C's.
//! - U29 (the user's "no quiero bugs", 2026-11-28): one request at a time. The C lets the
//!   worker run again while a request is out: a configuration change only queues the task
//!   (`viomb_config_change`, viomb.c:243-249), the worker reads `actual` unchanged (the
//!   interrupt that raises it has not run) and inflates again, `uvm_pglistalloc` onto the
//!   request's list that still holds the first request's pages (viomb.c:292-299; only the
//!   deflate clears it, :344), which `uvm_pmr_getpages` asserts empty under `DIAGNOSTIC`
//!   (uvm_pmemrange.c:878, GENERIC's), and the array is written again while the device reads
//!   it: the first request's frames go to the host twice and the second's never. Reachable
//!   when the device answers after the notify returns (KVM's ioeventfd, an iothread). Here
//!   [`ViombCore::inflate`] and [`ViombCore::deflate`] return at once while a request is out
//!   (`BalloonReq::inflight`, set at the commit, cleared by the interrupt's dequeue), and
//!   each interrupt queues the worker again whenever the desired size still differs from
//!   `actual` (the C: only when it differs the same way, viomb.c:439,472), so a change the
//!   worker skipped is done after the completion. With one request in flight the C's answer
//!   is the same: a request that completes before the next change, the usual case, behaves as
//!   the C's.
//! - `TAILQ_INIT(&b->bl_pglist)` at the start of a deflate (viomb.c:344): LZ calls
//!   `TailqHead::init`, the C's forget of whatever the list holds; this tree's adaptation to
//!   the kernel's pages (8eb2f482) made it `kassert!(b.pglist.is_empty())`. With U29's guard
//!   no request is out when a deflate starts, and every completed or failed request emptied
//!   the list (the inflate's interrupt joins it to the balloon, the deflate frees it at once
//!   or in its interrupt, a failed request frees it or gives it back), so the assertion
//!   (`DIAGNOSTIC`) states the invariant the guard keeps; nothing is forgotten.
//! - A request's `bus_dmamap_sync` covers at most the array: a deflate that found the balloon
//!   empty records -1 entries, which its interrupt reads as the C's `u_int64_t`, so the C
//!   syncs `4 * nvpages` bytes wrapped to all of its map (its sync stops at the map's end);
//!   here the length is bounded by the array, the same bytes. `actual` is then written as the
//!   C's arithmetic gives it (one more), in 64 bits truncated to the register's 32.
//! - `VIRTIO_PAGE_SIZE != PAGE_SIZE` is a compile-time assertion (the C's `#error`); the
//!   attach's run-time check is kept, after the claim as the C's, and never fires. How many pages one request moves is
//!   [`viomb_nvpages`], host-tested; the C computes it inline in both directions.
//!   `VIOMBDEBUG` is empty unless `VIRTIO_DEBUG` (0, as the C's); its messages are compiled
//!   behind `if VIRTIO_DEBUG > 0`, and [`viomb_feature_names`] is empty unless
//!   `VIRTIO_DEBUG`. The `dequeue failed` message prints the errno's number, as the C's `%d`.
//!
//! ## Redesign
//! - LZ's `struct viomb_softc` was the C's (a `#[repr(C)]` softc of `Cell`s behind an
//!   `unsafe impl Softc`, the parent's softc cast from its header, `bl_pages` a raw pointer to
//!   a `dma_alloc`ed array written volatile, its map created and loaded by hand, `vq_done` and
//!   `sc_config_change` casting `vq_owner`'s `sc_child` back to the softc, the task's argument
//!   the softc's address). Every member is now the core's, [`ViombCore`], a counted block
//!   built whole at attach (P37) that the task, the transport's `ChildRef` and the node's
//!   softc ([`Viomb`]) hold: the transport (`sc_virtio`, a `Box<dyn VirtioTransport>`), the
//!   negotiated features (`virtio_has_feature(vsc, ..)`), the task queue and the task, the
//!   sensors (one leaked block: `sensor_attach` keeps `&'static`, P39), and the two queues,
//!   the sizes, the request (`struct balloon_req`: the array a `DmaBuf`, its pages) and the
//!   balloon's pages in a `Mutexed` at `IPL_BIO` ([`ViombState`]), the C's `splbio()`
//!   section of the worker and the transport's interrupt at `sc_ipl` (P33). The interrupt
//!   reads no set-once value.
//! - The lock's cost against the C: the worker's `splbio()`/`splx()` pair becomes
//!   `st.lock()`, which raises to `IPL_MPFLOOR` (`IPL_TTY`) where the C stays at `IPL_BIO`
//!   and adds two uncontended atomics; each queue's interrupt adds one section where the C
//!   runs `vq_done` with no `spl` of its own (the transport's handler runs at `IPL_BIO`):
//!   one `splraise`/`splx` pair (under TCG an `ICC_PMR` write each way) and two atomics per
//!   queue per interrupt, the empty queue of a shared vector included, a request a megabyte.
//!   The worker's section covers what the C's `splbio()` section covers, an
//!   `uvm_pglistalloc` or `uvm_pglistfree` of up to 256 pages (the free list's `FREE` mutex
//!   at `IPL_VM`, nested inside), and so does the deflate's interrupt (`uvm_pglistfree`); the
//!   lock is held across them, so the device's interrupt on another CPU spins for that long,
//!   where in the C it waits as long for the kernel lock the worker holds (and it waits for
//!   that lock here too, first).
//!   Until U18 (the machine's answer to the tag's `BUS_DMA_COHERENT`, before N7.3b) the
//!   legacy transports' memory answers "not coherent", so the array's `PREWRITE` sync of a
//!   request runs the per-line `dc cvac` loop over its `4 * nvpages` bytes (its `POSTWRITE`
//!   does nothing on a non-coherent tag, `hal::dev::dma`'s `sync`), as do the queues' own
//!   syncs, where the C's coherent tag issues one barrier each: at most 1 KB of the array a
//!   request, nothing measurable at a megabyte a request.
//! - `viomb_ca`/`viomb_cd` -> [`VIOMB`], a [`DriverOps`] whose probe reads the transport's
//!   [`VirtioArgs`] back from [`Aux::Typed`]; `cfdata[]`'s row 70 names it (`Cfdata::native`)
//!   with a stub `Cfdriver` of the name (`bsd`'s `conf/ioconf.rs`).
//! - `viomb_inflate_intr` and `viomb_deflate_intr` are [`ViombCore`]'s `VirtioChild::vq_intr`
//!   of queue 0 and 1 (with `virtio_check_vq`'s test of the queue first),
//!   `viomb_config_change` its `VirtioChild::config_change`, `viomb_worker` a shared task
//!   function; `viomb_inflate`, `viomb_deflate`, `viomb_read_config` and `viomb_vq_dequeue`
//!   the core's methods over the locked state.

use alloc::boxed::Box;

use hal::cpu::intr::IPL_BIO;
use hal::dev::dma::{DmaBuf, DmaReq, DmaSeg, DmaSync};
use hal::mem::malloc::{M_NOWAIT, MArc, MBox};
use hal::mem::pool::AnyArc;
use hal::sync::mutex::Mutexed;
use hal::sync::once::OnceStatic;
use sysdefs::base::errno::Errno;
use sysdefs::base::param::{PAGE_SHIFT, PAGE_SIZE};
use sysdefs::base::types::Paddr;
use sysdefs::dev::sensors::SENSOR_INTEGER;

use crate::assert::{kassert, kpanic};
use crate::base::prf::printf;
use crate::base::task::{Task, TaskqRef, task_add, taskq_create};
use crate::dev::device::{
    Aux, DV_DULL, DevRef, Devclass, DriverOps, Ident, M_DEVBUF, Match, UnitTable,
};
use crate::dev::pv::virtio::{
    ChildRef, Features, QueueSetup, VIRTIO_DEBUG, VirtioArgs, VirtioChild, VirtioFeatureName,
    VirtioTransport, Virtqueue, virtio_attach_finish,
};
use crate::dev::pv::virtioreg::{PCI_PRODUCT_VIRTIO_BALLOON, VIRTIO_PAGE_SIZE};
use crate::dev::sensors::{Ksensor, Ksensordev, sensor_attach, sensordev_install};
use crate::vm::init::machine;
use crate::vm::page::{Pglist, uvm_pglistalloc, uvm_pglistfree};
use crate::vm::types::UVM_PLA_NOWAIT;

// flags used to specify kind of operation, actually should be moved to virtiovar.h
/// `VRING_READ`: the device reads the buffer (queued as `virtio_enqueue_p`'s `write` false).
pub const VRING_READ: bool = false;
/// `VRING_WRITE`: the device writes the buffer.
pub const VRING_WRITE: bool = true;

// notify or don't notify
/// `VRING_NO_NOTIFY`.
pub const VRING_NO_NOTIFY: bool = false;
/// `VRING_NOTIFY`.
pub const VRING_NOTIFY: bool = true;

// Configuration registers
/// `VIRTIO_BALLOON_CONFIG_NUM_PAGES`: 32bit.
pub const VIRTIO_BALLOON_CONFIG_NUM_PAGES: usize = 0;
/// `VIRTIO_BALLOON_CONFIG_ACTUAL`: 32bit.
pub const VIRTIO_BALLOON_CONFIG_ACTUAL: usize = 4;

// Feature bits
/// `VIRTIO_BALLOON_F_MUST_TELL_HOST`.
pub const VIRTIO_BALLOON_F_MUST_TELL_HOST: u64 = 1 << 0;
/// `VIRTIO_BALLOON_F_STATS_VQ`.
pub const VIRTIO_BALLOON_F_STATS_VQ: u64 = 1 << 1;

/// `viomb_feature_names[]` with `VIRTIO_DEBUG`.
static VIOMB_FEATURE_NAMES_DEBUG: [VirtioFeatureName; 2] = [
    VirtioFeatureName {
        bit: VIRTIO_BALLOON_F_MUST_TELL_HOST,
        name: "TellHost",
    },
    VirtioFeatureName {
        bit: VIRTIO_BALLOON_F_STATS_VQ,
        name: "StatVQ",
    },
];

/// `PGS_PER_REQ`: 1MB, 4KB/page.
pub const PGS_PER_REQ: u32 = 256;
/// `VQ_INFLATE`.
pub const VQ_INFLATE: usize = 0;
/// `VQ_DEFLATE`.
pub const VQ_DEFLATE: usize = 1;

/// The bytes of a request's frame number array.
const BL_PAGES_SIZE: usize = size_of::<u32>() * PGS_PER_REQ as usize;

/// The device's softc: its state, the core the attach builds (none when the attach failed
/// before it).
pub struct Viomb {
    /// The state the attach built.
    core: OnceStatic<MArc<ViombCore>>,
}

/// `struct viomb_softc` but `sc_dev`: what the attach builds whole, which the task, the
/// transport's interrupt and the node share.
pub struct ViombCore {
    /// `sc_virtio`: the transport.
    transport: Box<dyn VirtioTransport>,
    /// What the negotiation settled (`virtio_has_feature(vsc, ..)`).
    features: Features,
    /// `sc_dev.dv_xname`, for the messages.
    xname: [u8; 16],
    /// \[`IPL_BIO`\] the queues, the sizes, the request and the balloon (the C's `splbio()`
    /// and the transport's interrupt level: see the redesign).
    st: Mutexed<ViombState>,
    /// `sc_taskq`: "viomb", one thread, `IPL_BIO`, under the kernel lock.
    taskq: TaskqRef,
    /// `sc_task`: `viomb_worker`.
    task: MBox<Task>,
    /// `sc_sens`, `sc_sensdev`: leaked at attach (P39).
    sensors: &'static ViombSensors,
}

/// What the worker and the interrupts change: `sc_vq`, `sc_npages`, `sc_actual`, `sc_req`,
/// `sc_balloon_pages`.
pub struct ViombState {
    /// `sc_vq`: the inflate and deflate queues.
    vq: [Virtqueue; 2],
    /// `sc_npages`: desired pages.
    npages: u32,
    /// `sc_actual`: current pages.
    actual: u32,
    /// `sc_req`: the one request in flight.
    req: BalloonReq,
    /// `sc_balloon_pages`: the pages in the balloon.
    balloon: Pglist,
}

/// `struct balloon_req`.
pub struct BalloonReq {
    /// `bl_pages` with `bl_dmamap`: [`PGS_PER_REQ`] page frame numbers the device reads.
    pages: DmaBuf,
    /// `bl_pglist`: the pages of the request.
    pglist: Pglist,
    /// `bl_nentries`.
    nentries: i32,
    /// A request was committed and its interrupt has not taken it back (U29: one at a time).
    inflight: bool,
}

/// `sc_sens`: desired and current size, in bytes; `sc_sensdev`.
pub struct ViombSensors {
    /// `sc_sens`.
    sens: [Ksensor; 2],
    /// `sc_sensdev`.
    sensdev: Ksensordev,
}

impl ViombCore {
    /// `DEVNAME(sc)`.
    fn xname(&self) -> &str {
        let len = self.xname.iter().position(|&b| b == 0).unwrap_or(16);
        core::str::from_utf8(&self.xname[..len]).unwrap_or("?")
    }

    /// `task_add(sc->sc_taskq, &sc->sc_task)`.
    fn queue_worker(&self) {
        let _ = task_add(&self.taskq, self.task.as_pin());
    }

    /// `viomb_worker`: moves the balloon one request towards the desired size and updates
    /// the sensors.
    fn worker(&self) {
        let mut g = self.st.lock();
        let st = &mut *g;
        self.read_config(st);
        if st.npages > st.actual {
            if VIRTIO_DEBUG > 0 {
                printf(format_args!(
                    "{}: inflating balloon from {} to {}.\n",
                    self.xname(),
                    st.actual,
                    st.npages
                ));
            }
            self.inflate(st);
        } else if st.npages < st.actual {
            if VIRTIO_DEBUG > 0 {
                printf(format_args!(
                    "{}: deflating balloon from {} to {}.\n",
                    self.xname(),
                    st.actual,
                    st.npages
                ));
            }
            self.deflate(st);
        }

        self.sensors.set(st.npages, st.actual);
    }

    /// `viomb_inflate`: takes up to [`PGS_PER_REQ`] pages from UVM and gives their frame
    /// numbers to the host.
    fn inflate(&self, st: &mut ViombState) {
        // U29: the request out still holds the array and its pages (the module's deviations);
        // its interrupt queues the worker again.
        if st.req.inflight {
            return;
        }
        let vq = &mut st.vq[VQ_INFLATE];
        let b = &mut st.req;

        let nvpages = viomb_nvpages(st.npages, st.actual);

        if let Err(error) = uvm_pglistalloc(
            nvpages as usize * PAGE_SIZE,
            Paddr::new(0),
            machine().dma_constraint.ucr_high,
            Paddr::new(0),
            Paddr::new(0),
            &b.pglist,
            nvpages as i32,
            UVM_PLA_NOWAIT,
        ) {
            printf(format_args!(
                "{} unable to allocate {} physmem pages,error {}\n",
                self.xname(),
                nvpages,
                error as i32
            ));
            return;
        }

        b.nentries = nvpages as i32;
        let mut i = 0usize;
        for p in b.pglist.iter() {
            b.pages
                .write::<u32>(size_of::<u32>() * i, viomb_pfn(p.phys_addr()));
            i += 1;
        }

        kassert!(i == nvpages as usize);

        'err: {
            let Ok(slot) = vq.enqueue_prep() else {
                printf(format_args!(
                    "{}:virtio_enqueue_prep() vq_num {}\n",
                    self.xname(),
                    vq.num()
                ));
                break 'err;
            };
            if vq.enqueue_reserve(slot, 1).is_err() {
                printf(format_args!(
                    "{}:virtio_enqueue_reserve vq_num {}\n",
                    self.xname(),
                    vq.num()
                ));
                break 'err;
            }
            let len = size_of::<u32>() * nvpages as usize;
            b.pages.sync(0, len, DmaSync::PREWRITE);
            vq.enqueue_p(slot, b.seg(), 0, len as u32, VRING_READ);
            vq.enqueue_commit(&*self.transport, Some(slot), VRING_NOTIFY);
            b.inflight = true;
            return;
        }
        // err:
        uvm_pglistfree(&b.pglist);
    }

    /// `viomb_deflate`: takes up to [`PGS_PER_REQ`] pages out of the balloon and gives their
    /// frame numbers back to the host.
    fn deflate(&self, st: &mut ViombState) {
        // U29, as the inflate's.
        if st.req.inflight {
            return;
        }
        let vq = &mut st.vq[VQ_DEFLATE];
        let b = &mut st.req;

        let nvpages = viomb_nvpages(st.actual, st.npages);
        b.nentries = nvpages as i32;

        // TAILQ_INIT(&b->bl_pglist): no request is out, so every path emptied it (the
        // module's deviations).
        kassert!(b.pglist.is_empty());
        for i in 0..nvpages as usize {
            let Some(p) = st.balloon.first() else {
                b.nentries = i as i32 - 1;
                break;
            };
            st.balloon.remove(p);
            b.pglist.insert_tail(p);
            b.pages
                .write::<u32>(size_of::<u32>() * i, viomb_pfn(p.phys_addr()));
        }

        'err: {
            let Ok(slot) = vq.enqueue_prep() else {
                printf(format_args!(
                    "{}:virtio_get_slot(def) vq_num {}\n",
                    self.xname(),
                    vq.num()
                ));
                break 'err;
            };
            if vq.enqueue_reserve(slot, 1).is_err() {
                printf(format_args!(
                    "{}:virtio_enqueue_reserve() vq_num {}\n",
                    self.xname(),
                    vq.num()
                ));
                break 'err;
            }
            let len = size_of::<u32>() * nvpages as usize;
            b.pages.sync(0, len, DmaSync::PREWRITE);
            vq.enqueue_p(slot, b.seg(), 0, len as u32, VRING_READ);

            if !self.features.has(VIRTIO_BALLOON_F_MUST_TELL_HOST) {
                uvm_pglistfree(&b.pglist);
            }
            vq.enqueue_commit(&*self.transport, Some(slot), VRING_NOTIFY);
            b.inflight = true;
            return;
        }
        // err:
        st.balloon.concat(&b.pglist);
    }

    /// `viomb_read_config`: the desired and current sizes, from the device.
    fn read_config(&self, st: &mut ViombState) {
        (st.npages, st.actual) = viomb_read_config(&*self.transport, self.xname());
    }

    /// `viomb_vq_dequeue`: takes the finished request off `vq`.
    fn vq_dequeue(&self, vq: &mut Virtqueue) -> Result<(), Errno> {
        let slot = match vq.dequeue() {
            Ok((slot, _len)) => slot,
            Err(r) => {
                printf(format_args!(
                    "{}: dequeue failed, errno {}\n",
                    self.xname(),
                    r as i32
                ));
                return Err(r);
            }
        };
        let _ = vq.dequeue_commit(slot);
        Ok(())
    }

    /// `viomb_inflate_intr`: the host took the pages; they join the balloon.
    fn inflate_intr(&self, st: &mut ViombState) -> i32 {
        if self.vq_dequeue(&mut st.vq[VQ_INFLATE]).is_err() {
            return 1;
        }
        st.req.inflight = false;

        let b = &mut st.req;
        let nvpages = viomb_entries(b.nentries);
        b.pages.sync(0, viomb_sync_len(nvpages), DmaSync::POSTWRITE);
        st.balloon.concat(&b.pglist);
        let actual = u64::from(st.actual).wrapping_add(nvpages);
        if VIRTIO_DEBUG > 0 {
            printf(format_args!(
                "{}: updating sc->sc_actual from {} to {}\n",
                self.xname(),
                st.actual,
                actual
            ));
        }
        self.transport
            .write_config_4(VIRTIO_BALLOON_CONFIG_ACTUAL, actual as u32);
        self.read_config(st);

        // if we have more work to do, add it to the task list (either way: U29, a change the
        // worker skipped while this request was out)
        if st.npages != st.actual {
            self.queue_worker();
        }

        1
    }

    /// `viomb_deflate_intr`: the host gave the pages back.
    fn deflate_intr(&self, st: &mut ViombState) -> i32 {
        if self.vq_dequeue(&mut st.vq[VQ_DEFLATE]).is_err() {
            return 1;
        }
        st.req.inflight = false;

        let b = &mut st.req;
        let nvpages = viomb_entries(b.nentries);
        b.pages.sync(0, viomb_sync_len(nvpages), DmaSync::POSTWRITE);

        if self.features.has(VIRTIO_BALLOON_F_MUST_TELL_HOST) {
            uvm_pglistfree(&b.pglist);
        }

        let actual = u64::from(st.actual).wrapping_sub(nvpages);
        if VIRTIO_DEBUG > 0 {
            printf(format_args!(
                "{}: updating sc->sc_actual from {} to {}\n",
                self.xname(),
                st.actual,
                actual
            ));
        }
        self.transport
            .write_config_4(VIRTIO_BALLOON_CONFIG_ACTUAL, actual as u32);
        self.read_config(st);

        // if we have more work to do, add it to tasks list (either way: U29)
        if st.npages != st.actual {
            self.queue_worker();
        }

        1
    }
}

impl BalloonReq {
    /// `bl_dmamap->dm_segs[0]`: the array as its map loaded it, [`BL_PAGES_SIZE`] bytes.
    fn seg(&self) -> DmaSeg {
        DmaSeg {
            addr: self.pages.seg().addr,
            len: BL_PAGES_SIZE,
        }
    }
}

impl ViombSensors {
    /// The sensors' values for `npages` desired and `actual` current pages: their bytes, the
    /// shift done on the 32-bit counts, as the C's.
    fn set(&self, npages: u32, actual: u32) {
        self.sens[0].value.set(i64::from(npages << PAGE_SHIFT));
        self.sens[1].value.set(i64::from(actual << PAGE_SHIFT));
    }
}

/// `viomb_cd`'s `cd_devs`.
static VIOMB_UNITS: UnitTable = UnitTable::new();

/// `viomb_ca` with `viomb_cd`'s constants.
pub struct ViombDriver;

/// The driver `cfdata[]`'s `viomb* at virtio?` row names (`Cfdata::native`).
pub static VIOMB: ViombDriver = ViombDriver;

impl VirtioChild for ViombCore {
    const CONFIG_CHANGE: bool = true;

    /// `virtio_check_vq` of queue `index`, then its `vq_done`: `viomb_inflate_intr` for
    /// queue 0, `viomb_deflate_intr` for queue 1.
    fn vq_intr(&self, index: usize) -> i32 {
        let mut g = self.st.lock();
        let st = &mut *g;
        let Some(vq) = st.vq.get_mut(index) else {
            return 0;
        };
        if !vq.check() {
            return 0;
        }
        if index == VQ_INFLATE {
            self.inflate_intr(st)
        } else {
            self.deflate_intr(st)
        }
    }

    /// `viomb_config_change`: the host changed the desired size.
    fn config_change(&self) -> i32 {
        self.queue_worker();

        1
    }
}

/// `viomb_feature_names`: the table `virtio_negotiate_features` is given, empty unless
/// `VIRTIO_DEBUG`.
pub fn viomb_feature_names() -> &'static [VirtioFeatureName] {
    if VIRTIO_DEBUG > 0 {
        &VIOMB_FEATURE_NAMES_DEBUG
    } else {
        &[]
    }
}

/// `viomb_match`: the virtio memory balloon.
pub fn viomb_match(va: &VirtioArgs) -> i32 {
    i32::from(va.devid == PCI_PRODUCT_VIRTIO_BALLOON)
}

/// `viomb_attach`: claim the device, negotiate, the inflate and deflate queues, the sizes,
/// the frame number array, the task queue and its task, the sensors, then
/// `virtio_attach_finish`. Each failure after the claim marks the child failed (the
/// transport then prints "virtio configuration failed"), after the C's message.
pub fn viomb_attach(parent: &DevRef, dev: &DevRef, va: &VirtioArgs) {
    let t = (va.transport)(parent);

    if !t.claim(dev, IPL_BIO) {
        printf(format_args!(
            "child already attached for {}; something wrong...\n",
            parent.xname()
        ));
        return;
    }

    // fail on non-4K page size archs (never: a compile-time assertion; the C sets sc_child
    // after this test, the claim before it here)
    if VIRTIO_PAGE_SIZE != PAGE_SIZE {
        printf(format_args!(
            "non-4K page size arch found, needs {VIRTIO_PAGE_SIZE}, got {PAGE_SIZE}\n"
        ));
        return;
    }

    // err: what was made goes with its drop; the queues tell the device first.
    let Ok(f) = t.negotiate_features(VIRTIO_BALLOON_F_MUST_TELL_HOST, Some(viomb_feature_names()))
    else {
        t.child_failed();
        return;
    };

    let Ok(mut inflate) = Virtqueue::alloc(&*t, &f, VQ_INFLATE as u16, 1, "inflate") else {
        t.child_failed();
        return;
    };
    let Ok(mut deflate) = Virtqueue::alloc(&*t, &f, VQ_DEFLATE as u16, 1, "deflate") else {
        viomb_free_vqs(&*t, [inflate]);
        t.child_failed();
        return;
    };

    let _ = inflate.start_intr();
    let _ = deflate.start_intr();

    let (npages, actual) = viomb_read_config(&*t, dev.xname());
    // TAILQ_INIT(&sc->sc_balloon_pages): a new list is empty.

    let req = DmaReq {
        size: BL_PAGES_SIZE,
        nowait: true,
        zero: true,
        ..DmaReq::default()
    };
    let Ok(pages) = DmaBuf::alloc(t.dma(), &req) else {
        printf(format_args!("{}: Can't alloc DMA memory.\n", dev.xname()));
        viomb_free_vqs(&*t, [inflate, deflate]);
        t.child_failed();
        return;
    };

    let Some(taskq) = taskq_create(b"viomb", 1, IPL_BIO, 0) else {
        // err_dmamap: the array goes with its drop.
        drop(pages);
        viomb_free_vqs(&*t, [inflate, deflate]);
        t.child_failed();
        return;
    };

    let queues = [inflate.setup(), deflate.setup()];
    let (Some(task), Some(sensors)) = (
        MBox::new(M_DEVBUF, M_NOWAIT, Task::unset()),
        MBox::new(
            M_DEVBUF,
            M_NOWAIT,
            ViombSensors {
                sens: [Ksensor::new(), Ksensor::new()],
                sensdev: Ksensordev::new(),
            },
        ),
    ) else {
        kpanic(format_args!("viomb_attach: allocation of the softc failed"));
    };
    let Some(core) = MArc::new(
        M_DEVBUF,
        M_NOWAIT,
        ViombCore {
            transport: t,
            features: f,
            xname: *dev.xname_bytes(),
            st: Mutexed::new(
                IPL_BIO,
                ViombState {
                    vq: [inflate, deflate],
                    npages,
                    actual,
                    req: BalloonReq {
                        pages,
                        pglist: Pglist::new(),
                        nentries: 0,
                        inflight: false,
                    },
                    balloon: Pglist::new(),
                },
            ),
            taskq,
            task,
            sensors: MBox::leak(sensors),
        },
    ) else {
        kpanic(format_args!("viomb_attach: allocation of the softc failed"));
    };
    core.task
        .set_shared(viomb_worker, MArc::erase(core.clone()));

    viomb_sensors_install(core.sensors, dev, npages, actual);

    if let Some(sc) = dev.softc().downcast_ref::<Viomb>() {
        let _ = sc.core.set(core.clone());
    }

    printf(format_args!("\n"));
    if virtio_attach_finish(&*core.transport, va, ChildRef::of(&core, dev), &queues).is_err() {
        // err_dmamap, err: the device told the queues are gone, the child failed (the
        // module's deviations).
        for q in &queues {
            core.transport.setup_queue(&QueueSetup { addr: 0, ..*q });
        }
        core.transport.child_failed();
    }
}

/// `virtio_free_vq` of each queue an attach made before it failed: the device told it is
/// gone, its memory back.
fn viomb_free_vqs<const N: usize>(t: &dyn VirtioTransport, vqs: [Virtqueue; N]) {
    for vq in vqs {
        let _ = vq.free(t);
    }
}

/// The attach's sensors: `desired` and `current`, integers, their values from the sizes the
/// attach read, installed under the device's name.
fn viomb_sensors_install(s: &'static ViombSensors, dev: &DevRef, npages: u32, actual: u32) {
    s.sensdev.xname.set(*dev.xname_bytes());
    let names: [&[u8]; 2] = [b"desired", b"current"];
    for (sens, name) in s.sens.iter().zip(names) {
        let mut desc = [0u8; 32];
        desc[..name.len()].copy_from_slice(name);
        sens.desc.set(desc);
        sens.r#type.set(SENSOR_INTEGER);
        sensor_attach(&s.sensdev, sens);
    }
    s.set(npages, actual);

    sensordev_install(&s.sensdev);
}

/// `viomb_worker`'s task function: the core it holds moves the balloon.
fn viomb_worker(arg: &AnyArc) {
    if let Some(core) = arg.downcast_ref::<ViombCore>() {
        core.worker();
    }
}

/// The pages one request moves from `from` towards `to` (`to` past `from`): the difference,
/// at most [`PGS_PER_REQ`].
pub const fn viomb_nvpages(to: u32, from: u32) -> u32 {
    let n = to - from;
    if n > PGS_PER_REQ { PGS_PER_REQ } else { n }
}

/// `p->phys_addr / VIRTIO_PAGE_SIZE`: a page's frame number as the device reads it.
fn viomb_pfn(pa: Paddr) -> u32 {
    (pa.as_usize() / VIRTIO_PAGE_SIZE) as u32
}

/// `u_int64_t nvpages = b->bl_nentries`: the C's sign extension of the entries.
const fn viomb_entries(nentries: i32) -> u64 {
    nentries as i64 as u64
}

/// `sizeof(u_int32_t) * nvpages` bytes of the array to sync, as the C's 64-bit product, at
/// most the array (the module's deviations).
const fn viomb_sync_len(nvpages: u64) -> usize {
    let n = nvpages.wrapping_mul(size_of::<u32>() as u64);
    if n > BL_PAGES_SIZE as u64 {
        BL_PAGES_SIZE
    } else {
        n as usize
    }
}

/// `viomb_read_config` of the device behind `t`: its desired and current sizes.
fn viomb_read_config(t: &dyn VirtioTransport, xname: &str) -> (u32, u32) {
    // these values are explicitly specified as little-endian
    let npages = u32::from_le(t.read_config_4(VIRTIO_BALLOON_CONFIG_NUM_PAGES));
    let actual = u32::from_le(t.read_config_4(VIRTIO_BALLOON_CONFIG_ACTUAL));
    if VIRTIO_DEBUG > 0 {
        printf(format_args!(
            "{xname}: sc->sc_npages {npages}, sc->sc_actual {actual}\n"
        ));
    }
    (npages, actual)
}

impl DriverOps for ViombDriver {
    fn name(&self) -> &'static [u8] {
        b"viomb"
    }
    fn class(&self) -> Devclass {
        DV_DULL
    }
    fn mode(&self) -> i32 {
        0
    }
    fn units(&self) -> &'static UnitTable {
        &VIOMB_UNITS
    }
    fn make_softc(&self, _id: &Ident<'_>) -> AnyArc {
        match MArc::new(
            M_DEVBUF,
            M_NOWAIT,
            Viomb {
                core: OnceStatic::new(),
            },
        ) {
            Some(sc) => MArc::erase(sc),
            None => kpanic(format_args!(
                "config_make_softc: allocation for device softc failed"
            )),
        }
    }
    fn probe(&self, _parent: Option<&DevRef>, _m: &Match, aux: &Aux<'_>) -> i32 {
        VirtioArgs::of_aux(aux).map_or(0, viomb_match)
    }
    fn attach(&self, parent: Option<&DevRef>, dev: &DevRef, aux: &Aux<'_>) {
        let (Some(parent), Some(va)) = (parent, VirtioArgs::of_aux(aux)) else {
            kpanic(format_args!("{}: not a virtio device", dev.xname()));
        };
        viomb_attach(parent, dev, va);
    }
}

// The C's `#if VIRTIO_PAGE_SIZE!=PAGE_SIZE #error non-4K page sizes are not supported yet`.
const _: () = assert!(VIRTIO_PAGE_SIZE == PAGE_SIZE);
/* </CODE> */

/* <TESTS> */
#[cfg(test)]
mod tests {
    // Host tests of viomb(4): how many pages a request moves, the sensors' byte values, and
    // the driver over a FakeTransport and the host's page system: the attach (the claim at
    // IPL_BIO, the calls in order, the sensors), inflate and deflate through the task and the
    // queues' interrupts (the frame numbers, `actual` written, the task queued again past a
    // megabyte), a short deflate, and each attach failure.

    use core::sync::atomic::Ordering;
    use std::vec::Vec;
    use std::{assert, assert_eq};

    use super::*;
    use crate::base::task::taskq_barrier;
    use crate::dev::device::{ConfigRow, Device};
    use crate::dev::pv::virtio::{FakeEvent, FakeTransport, fake_transport, test_node};
    use crate::dev::pv::virtioreg::{VIRTIO_CONFIG_DEVICE_STATUS_DRIVER_OK, VRING_DESC_F_WRITE};
    use crate::testutil;

    #[test]
    fn a_request_moves_at_most_a_megabyte() {
        assert_eq!(viomb_nvpages(65536, 0), PGS_PER_REQ);
        assert_eq!(viomb_nvpages(65536, 65280), 256);
        assert_eq!(viomb_nvpages(65536, 65400), 136);
        assert_eq!(viomb_nvpages(1, 0), 1);
        assert_eq!(viomb_nvpages(7, 7), 0);
    }

    #[test]
    fn sensor_values_are_bytes_of_32_bit_page_counts() {
        // OpenBSD 8.0 on QEMU, `balloon 768` of 1024 MB: 65536 pages desired, the task last
        // saw 65280 (the last request's interrupt raises `actual` without updating the sensor).
        let s = ViombSensors {
            sens: [Ksensor::new(), Ksensor::new()],
            sensdev: Ksensordev::new(),
        };
        s.set(65536, 65280);
        assert_eq!(s.sens[0].value.get(), 268_435_456);
        assert_eq!(s.sens[1].value.get(), 267_386_880);
        s.set(256, 0x0010_0000);
        assert_eq!(s.sens[0].value.get(), 1_048_576);
        // As in C, the shift is done on the 32-bit count.
        assert_eq!(s.sens[1].value.get(), 0);
    }

    #[test]
    fn the_entries_and_the_sync_length_are_the_cs_64_bit_arithmetic() {
        assert_eq!(viomb_entries(256), 256);
        assert_eq!(viomb_entries(0), 0);
        assert_eq!(viomb_entries(-1), u64::MAX);
        assert_eq!(viomb_sync_len(0), 0);
        assert_eq!(viomb_sync_len(3), 12);
        assert_eq!(viomb_sync_len(256), BL_PAGES_SIZE);
        // -1 entries: the C's product wraps to all of its map.
        assert_eq!(viomb_sync_len(u64::MAX), BL_PAGES_SIZE);
    }

    /// A `viomb* at virtio?` row.
    struct Row;

    impl ConfigRow for Row {
        fn driver(&'static self) -> &'static dyn DriverOps {
            &VIOMB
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

    static ROW: Row = Row;

    /// A viomb attached by hand over a transport whose two queues have `qsize` slots: the
    /// transport and the node.
    struct Attached {
        t: &'static FakeTransport,
        dev: DevRef,
    }

    impl Attached {
        /// The core the attach built.
        fn core(&self) -> &MArc<ViombCore> {
            let sc = self.dev.softc().downcast_ref::<Viomb>().expect("viomb");
            sc.core.get().expect("a core")
        }

        /// The host sets the desired size and raises a configuration change; the worker it
        /// queues has run when this returns.
        fn host_wants(&self, npages: u32) {
            set_config(self.t, VIRTIO_BALLOON_CONFIG_NUM_PAGES, npages);
            let (child, _) = self.t.child.lock().unwrap().clone().expect("finished");
            assert_eq!(child.config_change(), Some(1));
            taskq_barrier(&self.core().taskq);
        }

        /// The device takes the request on queue `q`: the request's descriptor (address,
        /// length, flags) and the frame numbers the array holds, read before it answers.
        fn device_takes(&self, q: usize) -> (u64, u32, u16, Vec<u32>) {
            let core = self.core();
            let mut g = core.st.lock();
            let st = &mut *g;
            let words = (0..PGS_PER_REQ as usize)
                .map(|i| st.req.pages.read::<u32>(4 * i))
                .collect::<Vec<_>>();
            let mut d = st.vq[q].device();
            let last = d.avail_idx().wrapping_sub(1) & 7;
            let slot = d.avail_ring(last);
            let (addr, len, flags, _) = d.desc(slot);
            d.use_slot(u32::from(slot), 0);
            (addr, len, flags, words)
        }

        /// The pages of the request and of the balloon, in order.
        fn lists(&self) -> (Vec<u32>, Vec<u32>) {
            let g = self.core().st.lock();
            let pfns = |l: &Pglist| l.iter().map(|p| viomb_pfn(p.phys_addr())).collect();
            (pfns(&g.req.pglist), pfns(&g.balloon))
        }
    }

    /// The register `off` of the device's configuration, little-endian.
    fn set_config(t: &FakeTransport, off: usize, v: u32) {
        t.config.lock().unwrap()[off..off + 4].copy_from_slice(&v.to_le_bytes());
    }

    /// The register `off` of the device's configuration.
    fn config(t: &FakeTransport, off: usize) -> u32 {
        let c = t.config.lock().unwrap();
        u32::from_le_bytes([c[off], c[off + 1], c[off + 2], c[off + 3]])
    }

    /// A transport whose queues 0 and 1 have `qsize` slots, offering `host` features, and an
    /// unattached viomb node.
    fn prepare(qsize: u16, host: u64) -> (&'static FakeTransport, DevRef, DevRef, VirtioArgs) {
        testutil::install();
        let t = FakeTransport::make(qsize, host);
        t.qsize[1].store(qsize, Ordering::Relaxed);
        let parent = test_node(&ROW, "virtio27");
        let xname = *b"viomb0\0\0\0\0\0\0\0\0\0\0";
        let id = Ident {
            class: DV_DULL,
            unit: 0,
            xname: &xname,
            row: &ROW,
            parent: Some(&parent),
        };
        let dev = Device::new(&id, 0, VIOMB.make_softc(&id));
        let va = VirtioArgs {
            devid: PCI_PRODUCT_VIRTIO_BALLOON,
            nintr: 1,
            transport: fake_transport,
            legacy: 0,
        };
        (t, parent, dev, va)
    }

    fn attach(qsize: u16, host: u64) -> Attached {
        let (t, parent, dev, va) = prepare(qsize, host);
        VIOMB.attach(Some(&parent), &dev, &Aux::Typed(&va));
        Attached { t, dev }
    }

    #[test]
    fn the_probe_answers_the_balloon_only() {
        testutil::install();
        let m = Match::Row(&ROW);
        let mut va = VirtioArgs {
            devid: PCI_PRODUCT_VIRTIO_BALLOON,
            nintr: 1,
            transport: fake_transport,
            legacy: 0,
        };
        assert_eq!(VIOMB.probe(None, &m, &Aux::Typed(&va)), 1);
        va.devid = 4;
        assert_eq!(VIOMB.probe(None, &m, &Aux::Typed(&va)), 0);
        assert_eq!(VIOMB.probe(None, &m, &Aux::Legacy(0x1000)), 0);
        assert_eq!(VIOMB.probe(None, &m, &Aux::Typed(&5i32)), 0);
        assert_eq!(VIOMB.name(), b"viomb");
        assert_eq!(VIOMB.mode(), 0);
    }

    #[test]
    fn the_attach_claims_two_queues_at_ipl_bio_and_installs_two_sensors() {
        let (t, parent, dev, va) = prepare(8, VIRTIO_BALLOON_F_MUST_TELL_HOST);
        set_config(t, VIRTIO_BALLOON_CONFIG_NUM_PAGES, 3);
        set_config(t, VIRTIO_BALLOON_CONFIG_ACTUAL, 1);
        VIOMB.attach(Some(&parent), &dev, &Aux::Typed(&va));
        let a = Attached { t, dev };

        let (child, ipl) = t.claimed.lock().unwrap().clone().expect("claimed");
        assert!(MArc::ptr_eq(&child, &a.dev));
        assert_eq!(ipl, IPL_BIO);
        let ev = t.events();
        assert_eq!(ev[0], FakeEvent::Negotiate(VIRTIO_BALLOON_F_MUST_TELL_HOST));
        assert_eq!(ev[1], FakeEvent::AttachFinish(2));
        assert_eq!(ev[2], FakeEvent::SetupIntrs);
        assert!(matches!(ev[3], FakeEvent::SetupQueue(q) if q.index == 0 && q.num == 8));
        assert!(matches!(ev[4], FakeEvent::SetupQueue(q) if q.index == 1 && q.num == 8));
        assert_eq!(
            ev[5],
            FakeEvent::SetStatus(VIRTIO_CONFIG_DEVICE_STATUS_DRIVER_OK)
        );
        assert!(!t.failed.load(Ordering::Relaxed));
        let (c, queues) = t.child.lock().unwrap().clone().expect("finished");
        assert!(c.has_config_change());
        assert_eq!(queues, [0, 1]);

        let core = a.core();
        assert!(core.features.has(VIRTIO_BALLOON_F_MUST_TELL_HOST));
        let s = core.sensors;
        assert!(s.sensdev.is_installed());
        assert_eq!(&s.sensdev.xname.get()[..7], b"viomb0\0");
        assert_eq!(&s.sens[0].desc.get()[..8], b"desired\0");
        assert_eq!(&s.sens[1].desc.get()[..8], b"current\0");
        assert!(s.sens.iter().all(Ksensor::is_attached));
        assert_eq!(s.sens[0].value.get(), 3 << 12);
        assert_eq!(s.sens[1].value.get(), 1 << 12);
        let g = core.st.lock();
        assert_eq!((g.npages, g.actual), (3, 1));
        assert!(g.balloon.is_empty() && g.req.pglist.is_empty());
    }

    #[test]
    fn inflate_and_deflate_move_frames_and_write_actual() {
        let _mem = testutil::pages_install(64 * PAGE_SIZE);
        let a = attach(8, VIRTIO_BALLOON_F_MUST_TELL_HOST);
        let t = a.t;
        let core = a.core();
        let seg = core.st.lock().req.pages.seg().addr;

        // Inflate by three pages: one request on queue 0, kicked, device-writable (the C's
        // VRING_READ quirk), its 12 bytes the three frames of the request's pages.
        a.host_wants(3);
        assert_eq!(t.kicks.load(Ordering::Relaxed), 1);
        let (req, balloon) = a.lists();
        assert_eq!(req.len(), 3);
        assert!(balloon.is_empty());
        let (addr, len, flags, words) = a.device_takes(VQ_INFLATE);
        assert_eq!((addr, len, flags), (seg, 12, VRING_DESC_F_WRITE));
        assert_eq!(&words[..3], &req[..]);
        // The sensors as the task saw them: 3 desired, 0 current.
        assert_eq!(core.sensors.sens[0].value.get(), 3 << 12);
        assert_eq!(core.sensors.sens[1].value.get(), 0);

        // Its interrupt: the pages join the balloon, `actual` is 3, no more work.
        assert_eq!(t.interrupt(), 1);
        assert_eq!(config(t, VIRTIO_BALLOON_CONFIG_ACTUAL), 3);
        let (req2, balloon) = a.lists();
        assert!(req2.is_empty());
        assert_eq!(balloon, req);
        assert!(!core.task.pending());
        assert_eq!(t.interrupt(), 0, "one answer, one call");
        {
            let g = core.st.lock();
            assert_eq!((g.npages, g.actual), (3, 3));
            assert_eq!(g.vq[VQ_INFLATE].nfree(), 8, "the slot back");
        }

        // Deflate to one page: the first two balloon pages on queue 1, kept until the host
        // has them (MUST_TELL_HOST), then freed and `actual` 1.
        a.host_wants(1);
        assert_eq!(t.kicks.load(Ordering::Relaxed), 2);
        let (req3, balloon2) = a.lists();
        assert_eq!(req3, balloon[..2]);
        assert_eq!(balloon2, balloon[2..]);
        let (addr, len, flags, words) = a.device_takes(VQ_DEFLATE);
        assert_eq!((addr, len, flags), (seg, 8, VRING_DESC_F_WRITE));
        assert_eq!(&words[..2], &balloon[..2]);
        assert_eq!(t.interrupt(), 1);
        assert_eq!(config(t, VIRTIO_BALLOON_CONFIG_ACTUAL), 1);
        let (req4, balloon3) = a.lists();
        assert!(req4.is_empty(), "the pages back in UVM");
        assert_eq!(balloon3, balloon[2..]);
        // The sensors lag the last request: 1 desired, 3 current.
        assert_eq!(core.sensors.sens[0].value.get(), 1 << 12);
        assert_eq!(core.sensors.sens[1].value.get(), 3 << 12);
    }

    #[test]
    fn without_must_tell_host_a_deflate_frees_its_pages_at_once() {
        let _mem = testutil::pages_install(64 * PAGE_SIZE);
        let a = attach(8, 0);
        assert!(!a.core().features.has(VIRTIO_BALLOON_F_MUST_TELL_HOST));
        a.host_wants(2);
        let _ = a.device_takes(VQ_INFLATE);
        assert_eq!(a.t.interrupt(), 1);
        a.host_wants(0);
        let (req, balloon) = a.lists();
        assert!(
            req.is_empty() && balloon.is_empty(),
            "freed before the commit"
        );
        let (_, len, _, _) = a.device_takes(VQ_DEFLATE);
        assert_eq!(len, 8);
        assert_eq!(a.t.interrupt(), 1);
        assert_eq!(config(a.t, VIRTIO_BALLOON_CONFIG_ACTUAL), 0);
    }

    #[test]
    fn past_a_megabyte_the_interrupt_queues_the_task_again() {
        let _mem = testutil::pages_install(512 * PAGE_SIZE);
        let a = attach(8, VIRTIO_BALLOON_F_MUST_TELL_HOST);
        let t = a.t;
        a.host_wants(300);
        let (_, len, _, _) = a.device_takes(VQ_INFLATE);
        assert_eq!(len, 4 * PGS_PER_REQ);
        assert_eq!(t.interrupt(), 1);
        assert_eq!(config(t, VIRTIO_BALLOON_CONFIG_ACTUAL), 256);
        // The interrupt queued the worker: the remaining 44 pages.
        taskq_barrier(&a.core().taskq);
        let (req, balloon) = a.lists();
        assert_eq!((req.len(), balloon.len()), (44, 256));
        let (_, len, _, _) = a.device_takes(VQ_INFLATE);
        assert_eq!(len, 4 * 44);
        assert_eq!(t.interrupt(), 1);
        assert_eq!(config(t, VIRTIO_BALLOON_CONFIG_ACTUAL), 300);
        taskq_barrier(&a.core().taskq);
        assert_eq!(a.lists().1.len(), 300);
    }

    #[test]
    fn a_change_while_a_request_is_out_waits_for_its_completion() {
        // U29: the C would inflate again onto the request's list and rewrite the array the
        // device is reading.
        let _mem = testutil::pages_install(64 * PAGE_SIZE);
        let a = attach(8, VIRTIO_BALLOON_F_MUST_TELL_HOST);
        let t = a.t;
        let core = a.core();
        a.host_wants(3);
        assert_eq!(t.kicks.load(Ordering::Relaxed), 1);
        let (req, _) = a.lists();
        assert_eq!(req.len(), 3);
        let words0 = core.st.lock().req.pages.read::<u32>(0);

        // A change before the device answers: the worker runs, nothing new is queued.
        a.host_wants(5);
        assert_eq!(t.kicks.load(Ordering::Relaxed), 1, "no second request");
        assert_eq!(core.st.lock().vq[VQ_INFLATE].device().avail_idx(), 1);
        assert_eq!(a.lists().0, req, "the request's pages untouched");
        assert_eq!(core.st.lock().req.pages.read::<u32>(0), words0);
        // The sensors as the worker read them, as the C's.
        assert_eq!(core.sensors.sens[0].value.get(), 5 << 12);

        // The completion: `actual` 3, short of 5, so the worker runs again for the rest.
        let _ = a.device_takes(VQ_INFLATE);
        assert_eq!(t.interrupt(), 1);
        assert_eq!(config(t, VIRTIO_BALLOON_CONFIG_ACTUAL), 3);
        taskq_barrier(&core.taskq);
        assert_eq!(t.kicks.load(Ordering::Relaxed), 2);
        let (req2, balloon) = a.lists();
        assert_eq!((req2.len(), balloon.len()), (2, 3));
        let (_, len, _, _) = a.device_takes(VQ_INFLATE);
        assert_eq!(len, 8);
        assert_eq!(t.interrupt(), 1);
        assert_eq!(config(t, VIRTIO_BALLOON_CONFIG_ACTUAL), 5);

        // The other way: a deflate wanted while an inflate is out is done after it.
        a.host_wants(7);
        a.host_wants(4);
        assert_eq!(t.kicks.load(Ordering::Relaxed), 3, "only the inflate to 7");
        let _ = a.device_takes(VQ_INFLATE);
        assert_eq!(t.interrupt(), 1);
        assert_eq!(config(t, VIRTIO_BALLOON_CONFIG_ACTUAL), 7);
        taskq_barrier(&core.taskq);
        let (_, len, _, _) = a.device_takes(VQ_DEFLATE);
        assert_eq!(len, 12, "7 down to 4");
        assert_eq!(t.interrupt(), 1);
        assert_eq!(config(t, VIRTIO_BALLOON_CONFIG_ACTUAL), 4);
        taskq_barrier(&core.taskq);
        assert_eq!(t.kicks.load(Ordering::Relaxed), 4, "nothing left to do");
        assert_eq!(a.lists().1.len(), 4);
    }

    #[test]
    fn a_short_deflate_records_one_entry_less() {
        let _mem = testutil::pages_install(64 * PAGE_SIZE);
        let a = attach(8, VIRTIO_BALLOON_F_MUST_TELL_HOST);
        let t = a.t;
        a.host_wants(1);
        let _ = a.device_takes(VQ_INFLATE);
        assert_eq!(t.interrupt(), 1);
        // The host says three are in the balloon, which holds one.
        set_config(t, VIRTIO_BALLOON_CONFIG_ACTUAL, 3);
        a.host_wants(0);
        assert_eq!(a.core().st.lock().req.nentries, 0, "i - 1 for i = 1");
        let (_, len, _, _) = a.device_takes(VQ_DEFLATE);
        assert_eq!(len, 12, "the request's length is still nvpages words");
        assert_eq!(t.interrupt(), 1);
        assert_eq!(config(t, VIRTIO_BALLOON_CONFIG_ACTUAL), 3, "3 - 0");
        // 0 < 3: the worker again, with an empty balloon: -1 entries.
        taskq_barrier(&a.core().taskq);
        assert_eq!(a.core().st.lock().req.nentries, -1);
        let _ = a.device_takes(VQ_DEFLATE);
        assert_eq!(t.interrupt(), 1);
        assert_eq!(config(t, VIRTIO_BALLOON_CONFIG_ACTUAL), 4, "3 - (u64)-1");
        // Stop the host's game before the next worker's request is answered.
        set_config(t, VIRTIO_BALLOON_CONFIG_ACTUAL, 0);
        taskq_barrier(&a.core().taskq);
    }

    #[test]
    fn each_attach_failure_marks_the_child_failed() {
        // The negotiation.
        let (t, parent, dev, va) = prepare(8, 0);
        t.fail_negotiate.store(true, Ordering::Relaxed);
        VIOMB.attach(Some(&parent), &dev, &Aux::Typed(&va));
        assert!(t.failed.load(Ordering::Relaxed));
        let sc = dev.softc().downcast_ref::<Viomb>().expect("viomb");
        assert!(sc.core.get().is_none());

        // The deflate queue (the device has none): the inflate queue freed, the device told.
        let (t, parent, dev, va) = prepare(8, 0);
        t.qsize[1].store(0, Ordering::Relaxed);
        VIOMB.attach(Some(&parent), &dev, &Aux::Typed(&va));
        assert!(t.failed.load(Ordering::Relaxed));
        assert!(testutil::printf_count("virtqueue not exist, index 1 for deflate\n") >= 1);
        assert!(
            t.events()
                .iter()
                .any(|e| matches!(e, FakeEvent::SetupQueue(q) if q.index == 0 && q.addr == 0))
        );
        assert_eq!(t.dma.frees.load(Ordering::Relaxed), 1, "the ring back");

        // The array (U13's message): both queues freed, the device told.
        let (t, parent, dev, va) = prepare(8, 0);
        t.dma.skip.store(2, Ordering::Relaxed);
        t.dma.fail.store(1, Ordering::Relaxed);
        VIOMB.attach(Some(&parent), &dev, &Aux::Typed(&va));
        assert!(t.failed.load(Ordering::Relaxed));
        assert!(testutil::printf_count("viomb0: Can't alloc DMA memory.\n") >= 1);
        let gone = t
            .events()
            .iter()
            .filter(|e| matches!(e, FakeEvent::SetupQueue(q) if q.addr == 0))
            .count();
        assert_eq!(gone, 2);
        assert_eq!(t.dma.frees.load(Ordering::Relaxed), 2, "both rings back");

        // The task queue: the array and both queues freed, no message (the C's).
        let (t, parent, dev, va) = prepare(8, 0);
        testutil::fail_pool("taskqpl", 1);
        VIOMB.attach(Some(&parent), &dev, &Aux::Typed(&va));
        testutil::fail_pool("taskqpl", 0);
        assert!(t.failed.load(Ordering::Relaxed));
        assert_eq!(
            t.dma.frees.load(Ordering::Relaxed),
            3,
            "the array and both rings"
        );
        let sc = dev.softc().downcast_ref::<Viomb>().expect("viomb");
        assert!(sc.core.get().is_none());

        // virtio_attach_finish: the device told both queues are gone, the child failed.
        let (t, parent, dev, va) = prepare(8, 0);
        t.fail_finish.store(true, Ordering::Relaxed);
        VIOMB.attach(Some(&parent), &dev, &Aux::Typed(&va));
        assert!(t.failed.load(Ordering::Relaxed));
        let gone = t
            .events()
            .iter()
            .filter(|e| matches!(e, FakeEvent::SetupQueue(q) if q.addr == 0))
            .count();
        assert_eq!(gone, 2);
        let sc = dev.softc().downcast_ref::<Viomb>().expect("viomb");
        assert!(sc.core.get().is_some(), "the state kept");
    }

    #[test]
    fn a_second_child_is_refused_with_the_cs_message() {
        let (t, parent, dev, va) = prepare(8, 0);
        assert!(t.claim(&parent, 0));
        VIOMB.attach(Some(&parent), &dev, &Aux::Typed(&va));
        assert!(
            testutil::printf_count("child already attached for virtio27; something wrong...\n")
                >= 1
        );
        assert!(!t.failed.load(Ordering::Relaxed));
        assert!(t.events().is_empty());
    }
}
/* </TESTS> */
