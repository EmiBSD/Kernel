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
 * Copyright (c) 2013 Google Inc.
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
//! `vioscsi(4)` in the kernel: the virtio SCSI host adapter (`vioscsi* at virtio?`), a SCSI
//! adapter whose bus is the device's targets and logical units.
//!
//! Upstream: sys/dev/pv/vioscsi.c @ 3ce1f3f79392
//! LZ: sys/dev/pv/vioscsi.rs@e8249449d905
//!
//! Three virtqueues: control and event (allocated, never filled, as in the C) and the
//! request queue. Each request slot owns a block of [`ALLOC_SEGS`] descriptors reserved at
//! attach (or one indirect slot), its request and response headers in the device's one wire
//! buffer, and a map for the payload; the free slots are the adapter's `scsi_iopool`, so the
//! SCSI midlayer only issues a command once its slot exists. A command puts the CDB, the
//! LUN in the single-level format the specification demands and the payload on the queue;
//! the queue's interrupt completes the requests the device has used with the status, the
//! residual and the sense data of the response header. With `SCSI_POLL` the command polls
//! the interrupt handler for up to a second and resets the device when it times out.
//!
//! ## Deviations
//! - U13 (the user's decision of 2026-11-28): one `DmaBuf::alloc` (the wire buffer) stands
//!   for the C's `bus_dmamem_alloc` and `bus_dmamem_map` of the request slots and for each
//!   slot's `vr_control` map (create and load), so "bus_dmamem_map failed", "bus_dmamap_create
//!   vr_control failed" and "bus_dmamap_load vr_control failed" are gone: "bus_dmamem_alloc,
//!   size %zd, error %d" is printed for any of them, its size the wire's (`nreqs * 160`,
//!   where the C's is `nreqs * sizeof(struct vioscsi_req)`). The slots' kernel half (an
//!   array the device never sees) is kernel memory taken without failing. The other
//!   messages of `vioscsi_alloc_reqs` keep their text and their return (`return i` for a
//!   reservation, contiguity or payload map failure, the slots made so far kept).
//! - The poll's timeout (vioscsi.c:279-285) no longer completes a transfer the device still
//!   owns (a late completion then called `scsi_done` a second time on a freed transfer and
//!   the device could write into its freed data, docs/OPENBSD_BUGS.md): the device is reset
//!   to stop its DMA, the requests it had finished completed with their response, the
//!   others aborted with each payload map unloaded, the queues initialised again, every
//!   slot's descriptors reserved again (the C has no recovery at all: "TODO(matthew): Abort
//!   the request"), and the transfers completed only after `virtio_reinit_end`. What the
//!   midlayer sees for the polled transfer is the C's, `XS_TIMEOUT` with `resid = datalen`;
//!   the others in flight, which the C left to the device, finish `XS_RESET` (the midlayer
//!   retries both). A poll whose request completed between its last look and the recovery
//!   resets nothing. The recovery resets the whole device, so every LUN on the bus then
//!   reports a unit attention (the reset), which the C, resetting nothing, never causes.
//! - A used entry on the control or event queue (vioscsi.c:141-147, 343-370: the C's
//!   `vq_done` completes it as slot 0's request, `qe_vr_index` being 0 there) is dropped:
//!   no slot of the driver stands for it (U132, docs/OPENBSD_BUGS.md).
//! - The CDB copied into the request header is `xs->cmd`'s 16 bytes at most: for a `cmdlen`
//!   of 17 to 32 the C's `memcpy` reads past `xs->cmd` into the transfer's next fields; no
//!   issuer sends one (`scsi_ioctl` refuses a `cmdlen` past `struct scsi_generic`), and
//!   here the bytes past it are zero.
//! - A transfer with `SCSI_DATA_IN` or `SCSI_DATA_OUT` and no bytes (`datalen` 0) goes out
//!   with its headers only; the map holds it parked. The C loads `vr_data` with 0 bytes
//!   (vioscsi.c:225-230), and arm64's `_dmamap_load` (bus_dma.c:290-296) answers
//!   `dm_nsegs = 1` with `dm_segs[0]` left from the map's previous load: the device is
//!   handed the previous transfer's (possibly freed) buffer (docs/OPENBSD_BUGS.md).
//! - `vioscsi_alloc_reqs`'s `DPRINTF`s of the contiguity walk are gone with the walk
//!   (`Virtqueue::chain_contiguous`); `vioscsi_debug` is 0, as the C's.
//!
//! ## Redesign
//! - LZ's `VioscsiSoftc` was the C's (a `#[repr(C)]` softc of `Cell`s behind an `unsafe impl
//!   Softc`, the parent's softc cast from its header, `sc_child` and `sb_adapter_softc` cast
//!   back, the request slots `#[repr(C)]` in DMA memory with `vr_xs` and the maps beside the
//!   device's bytes, the free list an `SLIST` of raw pointers handed to the midlayer as
//!   `void *` io cookies). Now [`VioscsiCore`], a counted block built whole at attach that
//!   the transport's `ChildRef`, the adapter ([`VioscsiAdapter`]), the io source
//!   ([`VioscsiIo`]) and the node's softc ([`Vioscsi`]) hold: the transport, the attach's
//!   features, and the state in one `Mutexed` at `IPL_BIO` ([`VioscsiState`]: the three
//!   queues, the wire buffer, the slots and the free list), where the C has `splbio` and
//!   `sc_vr_mtx`, now merged.
//! - The device's bytes (`vr_req`, `vr_res`) live in one `DmaBuf` at a stride of 160 bytes
//!   per slot ([`WIRE_STRIDE`], LZ's `VR_DMA_END`), written and read as `VirtioScsiReqHdr`
//!   and `VirtioScsiResHdr`; the request header is written whole at each command (the C
//!   sets `id` and `task_attr` once at attach and the rest per command: the same bytes, the
//!   `id` following the slot's head after a recovery). The kernel's half of a slot
//!   ([`Slot`]) is an array the device never sees. The io is the slot's index plus one
//!   (`ScsiIo(i + 1)`, never 0); the free list is an index LIFO through `next_free`, O(1)
//!   each way as the C's `SLIST` (`docs/COLLECTIONS.md`), its order the C's.
//! - The transfer is owned by its slot's `XsMap` from the load to the completion (`vr_xs`
//!   with `vr_data`): one without data is parked there, so every transfer in flight is in
//!   one place, and nothing of it is lent while the device may reach its data. A
//!   completion takes it out under the lock and calls `scsi_done` after the lock is
//!   dropped; a poll waits on the slot's generation (bumped at each completion), the C's
//!   `vr->vr_xs != xs`, which also tells the slot's reuse from the request polled. The
//!   used entry's slot is the queue's `vr_index` (`qe_vr_index`).
//! - `vioscsi_xs_result` is pure: the response header and `datalen` in, the transfer's
//!   error, status, residual and sense length out ([`VioscsiResult`]); `vioscsi_req_done`
//!   applies it with the sense bytes.
//! - Locks against the C, per command: `io_get` and `io_put` one state section each (the
//!   C's `sc_vr_mtx`), `scsi_cmd` one (the C's two `splbio` sections, the trim's and the
//!   enqueue's), each completion one more (the C runs its interrupt at `IPL_BIO` without a
//!   lock), a poll step one; the section raises to `IPL_MPFLOOR` (an `ICC_PMR` write each
//!   way under TCG). No allocation, lookup or walk the C does not make.
//! - `vioscsi_ca`/`vioscsi_cd` -> [`VioscsiDriver`], a [`Driver`] on the [`Virtio`] bus
//!   ([`VIOSCSI`], which `cfdata[]`'s row 27 names with a stub `Cfdriver` of the name);
//!   `vioscsi_switch` -> [`VioscsiAdapter`]'s `ScsiAdapter` (`scsi_cmd` only, the others the
//!   trait's defaults, as the C's NULLs); `vioscsi_req_get`/`put` -> [`VioscsiIo`]'s
//!   `IoSource`; `vioscsi_vq_done` -> [`VioscsiCore`]'s `VirtioChild::vq_intr` (with
//!   `virtio_check_vq`'s test first).

use alloc::boxed::Box;
use core::slice;

use hal::cpu::intr::IPL_BIO;
use hal::dev::dma::{DmaBuf, DmaReq, DmaSync};
use hal::mem::malloc::{M_WAITOK, MArc, MArray};
use hal::sync::klock::kernel_assert_locked;
use hal::sync::mutex::Mutexed;
use hal::sync::once::OnceStatic;
use hal::sync::slot::LoanSlot;
use hal::user::{bytes_of, bytes_of_mut};
use sysdefs::base::param::PAGE_SIZE;

use crate::assert::kpanic;
use crate::base::prf::printf;
use crate::dev::autoconf::config_found;
use crate::dev::bus_dma::{Dir, MapReq, XsMap};
use crate::dev::device::{
    Aux, CD_COCOVM, DV_DULL, DevRef, Devclass, Driver, Ident, M_DEVBUF, Match, Typed, UnitTable,
};
use crate::dev::pv::vioscsireg::{
    VIRTIO_SCSI_CONFIG_CMD_PER_LUN, VIRTIO_SCSI_CONFIG_MAX_LUN, VIRTIO_SCSI_CONFIG_MAX_TARGET,
    VIRTIO_SCSI_CONFIG_SEG_MAX, VIRTIO_SCSI_S_OK, VIRTIO_SCSI_S_SIMPLE, VirtioScsiReqHdr,
    VirtioScsiResHdr,
};
use crate::dev::pv::virtio::{
    ChildRef, Features, Virtio, VirtioArgs, VirtioChild, VirtioTransport, Virtqueue,
    virtio_attach_finish, virtio_reinit_end, virtio_reinit_start, virtio_reset,
};
use crate::dev::pv::virtioreg::PCI_PRODUCT_VIRTIO_SCSI;
use crate::dev::scsi::scsi_all::{ScsiGeneric, ScsiSenseData};
use crate::dev::scsi::scsi_base::{scsi_done, scsi_iopool_init};
use crate::dev::scsi::scsiconf::{
    IoSource, SCSI_DATA_IN, SCSI_DATA_OUT, SCSI_POLL, SDEV_NO_ADAPTER_TARGET, ScsiAdapter, ScsiIo,
    ScsibusAttachArgs, XS_DRIVER_STUFFUP, XS_NOERROR, XS_RESET, XS_SENSE, XS_TIMEOUT, XsBox,
    scsiprint,
};
use crate::fs::buf::MAXPHYS;
use crate::time::clock::delay;

/// `vioscsi_debug`: `DPRINTF` prints when set.
const VIOSCSI_DEBUG: bool = false;

/// `SEG_MAX`: number of DMA segments for buffers that the device must support.
pub const SEG_MAX: usize = MAXPHYS / PAGE_SIZE + 1;
/// `ALLOC_SEGS`: in the virtqueue, we need space for header and footer, too.
pub const ALLOC_SEGS: usize = SEG_MAX + 2;

/// The bytes of a slot in the wire buffer: the request header, then the response header
/// (159 bytes), rounded as the C's `offsetof(struct vioscsi_req, vr_xs)`.
pub const WIRE_STRIDE: usize = 160;
/// The request header's offset in a slot (`offsetof(struct vioscsi_req, vr_req)`).
const WIRE_REQ: usize = 0;
/// The response header's offset in a slot (`offsetof(struct vioscsi_req, vr_res)`).
const WIRE_RES: usize = size_of::<VirtioScsiReqHdr>();

/// The `SCSI_POLL` bound: a thousand steps a millisecond apart.
pub const VIOSCSI_POLL_MS: u32 = 1000;

/// `&sc->sc_vqs[2]`: the request queue's index.
const VIOSCSI_REQUEST_VQ: usize = 2;

/// The device's softc: the core the attach builds (none when the attach failed before it).
pub struct Vioscsi {
    /// The state the attach built.
    core: OnceStatic<MArc<VioscsiCore>>,
}

/// `struct vioscsi_softc` but `sc_dev`: what the attach builds whole, which the transport's
/// interrupt, the adapter, the io pool and the node share.
pub struct VioscsiCore {
    /// The transport (`sc_dev.dv_parent`).
    t: Box<dyn VirtioTransport>,
    /// The features the attach negotiated (a reinit asks the same of the same device).
    feat: Features,
    /// `sc_dev.dv_xname`, for the messages.
    xname: [u8; 16],
    /// \[`IPL_BIO`\] the queues, the slots and their free list (the C's `splbio` and
    /// `sc_vr_mtx`).
    st: Mutexed<VioscsiState>,
}

/// What the commands, the interrupt and the io pool change: `sc_vqs`, `sc_reqs`,
/// `sc_freelist`.
pub struct VioscsiState {
    /// `sc_vqs`: control, event and request.
    vqs: [Virtqueue; 3],
    /// The slots' device bytes, [`WIRE_STRIDE`] each: the request header, then the
    /// response header.
    wire: DmaBuf,
    /// `sc_reqs`, `nreqs` long: the kernel's half of each slot.
    slots: MArray<Slot>,
    /// `sc_freelist`'s head.
    free: Option<u16>,
    /// The timeout's finished slots, first and last, completed after the reinit.
    done: Option<(u16, u16)>,
}

/// `struct vioscsi_req` but the device's bytes: one request slot.
struct Slot {
    /// `vr_qe_index`: the head of the slot's reserved descriptors.
    qe: u16,
    /// `vr_data` with `vr_xs`: the transfer in flight, its data loaded or parked.
    map: XsMap,
    /// `xs->flags & (SCSI_DATA_IN | SCSI_DATA_OUT)` of the transfer in flight.
    hasdata: bool,
    /// `xs->flags & SCSI_DATA_IN` of the transfer in flight.
    isread: bool,
    /// `vr_xs != NULL`: a request is in flight.
    busy: bool,
    /// Bumped at each completion: what a poll waits for.
    generation: u32,
    /// `vr_list`: the next free slot.
    next_free: Option<u16>,
    /// The timeout's verdict while the slot waits on `done`.
    finished: Option<Outcome>,
    /// The next slot on `done`.
    next_done: Option<u16>,
}

/// How a request ended.
#[derive(Clone, Copy)]
enum Outcome {
    /// The device used it: its response header.
    Device(VirtioScsiResHdr),
    /// The timeout's recovery aborted it: `XS_TIMEOUT` or `XS_RESET`.
    Aborted(i32),
}

/// A request taken out of its slot, its `scsi_done` to come with the lock dropped.
struct Finished {
    /// `vr_xs`.
    xs: XsBox,
    /// How it ended.
    outcome: Outcome,
}

impl VioscsiCore {
    /// `sc_dev.dv_xname`.
    fn xname(&self) -> &str {
        let len = self.xname.iter().position(|&b| b == 0).unwrap_or(16);
        core::str::from_utf8(&self.xname[..len]).unwrap_or("?")
    }

    /// The slot index of an io this core handed out (`ScsiIo(i + 1)`); `panic(9)` for any
    /// other.
    fn index(&self, io: Option<ScsiIo>, nreqs: usize) -> usize {
        match io.and_then(|io| io.0.checked_sub(1)) {
            Some(i) if i < nreqs => i,
            _ => kpanic(format_args!(
                "{}: bad request slot {:?}",
                self.xname(),
                io.map(|io| io.0)
            )),
        }
    }

    /// `vioscsi_scsi_cmd`: the checks the C makes before the queue, the request put on it
    /// (or the transfer finished at once as a stuffup), then the poll and, past its bound,
    /// the recovery.
    fn scsi_cmd(&self, xs: XsBox) {
        kernel_assert_locked();
        if VIOSCSI_DEBUG {
            printf(format_args!("vioscsi_scsi_cmd: enter\n"));
        }

        // TODO(matthew): Support bidirectional SCSI commands?
        let flags = xs.flags;
        if flags & (SCSI_DATA_IN | SCSI_DATA_OUT) == (SCSI_DATA_IN | SCSI_DATA_OUT) {
            return vioscsi_stuffup(xs);
        }
        let (target, lun) = (xs.link().target, xs.link().lun);
        let Some(lun) = vioscsi_lun(target, lun) else {
            return vioscsi_stuffup(xs);
        };
        let Some(cdb) = vioscsi_cdb(&xs.cmd, xs.cmdlen) else {
            return vioscsi_stuffup(xs);
        };

        let Some((i, generation)) = self.submit(xs, lun, cdb) else {
            return;
        };

        if flags & SCSI_POLL != 0 {
            if VIOSCSI_DEBUG {
                printf(format_args!("vioscsi_scsi_cmd: polling...\n"));
            }
            if !self.poll_done(i, generation, VIOSCSI_POLL_MS) {
                if VIOSCSI_DEBUG {
                    printf(format_args!("vioscsi_scsi_cmd: polling timeout\n"));
                }
                self.reset(i, generation);
            }
        }
    }

    /// The queue half of `vioscsi_scsi_cmd`, under the state lock: the payload loaded (or
    /// the transfer parked), the reservation trimmed, the request header written, the syncs
    /// and the descriptors in the C's order, the device notified. The slot and its
    /// generation at the send; `None` when the load failed and the transfer was finished as
    /// a stuffup.
    fn submit(&self, xs: XsBox, lun: [u8; 8], cdb: [u8; 32]) -> Option<(usize, u32)> {
        let mut g = self.st.lock();
        let st = &mut *g;
        let i = self.index(xs.io, st.slots.len());
        let slot = &mut st.slots[i];
        let qe = slot.qe;
        let flags = xs.flags;
        let isread = flags & SCSI_DATA_IN != 0;
        let hasdata = flags & (SCSI_DATA_IN | SCSI_DATA_OUT) != 0;

        if hasdata && xs.datalen > 0 {
            let dir = if isread {
                Dir::FromDevice
            } else {
                Dir::ToDevice
            };
            let datalen = xs.datalen;
            if let Err((xs, _)) = slot.map.load(xs, datalen, dir) {
                drop(g);
                vioscsi_stuffup(xs);
                return None;
            }
        } else {
            slot.map.park(xs);
        }
        let nsegs = slot.map.segs().len() + 2;

        // Adjust reservation to the number needed, or virtio gets upset. Note that it may
        // trim UP if 'xs' is being recycled w/o getting a new reservation!
        st.vqs[VIOSCSI_REQUEST_VQ].enqueue_trim(qe, nsegs);

        slot.hasdata = hasdata;
        slot.isread = isread;
        slot.busy = true;
        let req = i * WIRE_STRIDE + WIRE_REQ;
        let res = i * WIRE_STRIDE + WIRE_RES;
        st.wire.write(
            req,
            VirtioScsiReqHdr {
                lun,
                id: u64::from(qe),
                task_attr: VIRTIO_SCSI_S_SIMPLE,
                prio: 0,
                crn: 0,
                cdb,
            },
        );

        st.wire
            .sync(req, size_of::<VirtioScsiReqHdr>(), DmaSync::PREWRITE);
        st.wire
            .sync(res, size_of::<VirtioScsiResHdr>(), DmaSync::PREREAD);
        if hasdata {
            slot.map.sync(if isread {
                DmaSync::PREREAD
            } else {
                DmaSync::PREWRITE
            });
        }

        let seg = st.wire.seg();
        let vq = &mut st.vqs[VIOSCSI_REQUEST_VQ];
        vq.enqueue_p(
            qe,
            seg,
            req as u64,
            size_of::<VirtioScsiReqHdr>() as u32,
            true,
        );
        if flags & SCSI_DATA_OUT != 0 && !slot.map.segs().is_empty() {
            vq.enqueue(qe, slot.map.segs(), true);
        }
        vq.enqueue_p(
            qe,
            seg,
            res as u64,
            size_of::<VirtioScsiResHdr>() as u32,
            false,
        );
        if flags & SCSI_DATA_IN != 0 && !slot.map.segs().is_empty() {
            vq.enqueue(qe, slot.map.segs(), false);
        }
        vq.enqueue_commit(&*self.t, Some(qe), true);
        Some((i, slot.generation))
    }

    /// The `SCSI_POLL` loop: up to `ms` steps of the transport's interrupt handler, a
    /// millisecond apart, until slot `i` has completed since `generation`; whether it did
    /// (looked at once more after the last step, as the C's `vr->vr_xs == xs`).
    fn poll_done(&self, i: usize, generation: u32, ms: u32) -> bool {
        let done = || self.st.lock().slots[i].generation != generation;
        let mut timeout = ms;
        loop {
            let _ = self.t.poll_intr();
            if done() {
                return true;
            }
            delay(1000);
            timeout = timeout.saturating_sub(1);
            if timeout == 0 {
                break;
            }
        }
        done()
    }

    /// The poll's timeout recovered (the module's deviations): unless slot `i` completed
    /// since `generation`, the device reset to stop its DMA, the requests it finished taken
    /// with their response, the others aborted (`XS_TIMEOUT` for slot `i`, `XS_RESET` for
    /// the rest), the queues initialised again and every slot's descriptors reserved again,
    /// the device activated, and only then each transfer completed.
    fn reset(&self, i: usize, generation: u32) {
        {
            let mut g = self.st.lock();
            let st = &mut *g;
            if st.slots[i].generation != generation {
                return;
            }

            // reset device to stop DMA
            let mut f = self.feat;
            virtio_reset(&*self.t, &mut f);

            // finish requests that have been completed
            if st.vqs[VIOSCSI_REQUEST_VQ].check() {
                while let Ok((qe, _)) = st.vqs[VIOSCSI_REQUEST_VQ].dequeue() {
                    if let Some(j) = st.vqs[VIOSCSI_REQUEST_VQ].vr_index(qe).map(usize::from)
                        && st.slots[j].busy
                        && st.slots[j].finished.is_none()
                    {
                        let (xs, res) = st.retire(j);
                        st.hold(j, xs, Outcome::Device(res));
                    }
                }
            }

            // abort all remaining requests
            for j in 0..st.slots.len() {
                if !st.slots[j].busy || st.slots[j].finished.is_some() {
                    continue;
                }
                let Some(xs) = st.slots[j].map.unload() else {
                    kpanic(format_args!(
                        "{}: request slot {j} in flight without a transfer",
                        self.xname()
                    ));
                };
                let error = if j == i { XS_TIMEOUT } else { XS_RESET };
                st.hold(j, xs, Outcome::Aborted(error));
            }

            let [control, event, request] = &mut st.vqs;
            let _ = virtio_reinit_start(&*self.t, 0, &mut [control, event, request]);
            for j in 0..st.slots.len() {
                match vq_reserve(&mut st.vqs[VIOSCSI_REQUEST_VQ], j) {
                    Some(qe) => st.slots[j].qe = qe,
                    None => kpanic(format_args!(
                        "{}: request slot {j} cannot be reserved again",
                        self.xname()
                    )),
                }
            }
            virtio_reinit_end(&*self.t);
        }

        loop {
            let next = self.st.lock().take_done();
            let Some(f) = next else {
                break;
            };
            vioscsi_req_done(f);
        }
    }
}

impl VioscsiState {
    /// `vioscsi_req_done`'s syncs and unload, in the C's order, for slot `i` the device is
    /// done with: the request header, the response header, the payload; the transfer and
    /// the response the device wrote.
    fn retire(&mut self, i: usize) -> (XsBox, VirtioScsiResHdr) {
        let req = i * WIRE_STRIDE + WIRE_REQ;
        let res = i * WIRE_STRIDE + WIRE_RES;
        let slot = &mut self.slots[i];
        self.wire
            .sync(req, size_of::<VirtioScsiReqHdr>(), DmaSync::POSTWRITE);
        self.wire
            .sync(res, size_of::<VirtioScsiResHdr>(), DmaSync::POSTREAD);
        if slot.hasdata {
            slot.map.sync(if slot.isread {
                DmaSync::POSTREAD
            } else {
                DmaSync::POSTWRITE
            });
        }
        let Some(xs) = slot.map.unload() else {
            kpanic(format_args!("vioscsi: request slot {i} without a transfer"));
        };
        (xs, self.wire.read::<VirtioScsiResHdr>(res))
    }

    /// The used entry at descriptor `qe` of queue `index` completed: its slot's transfer
    /// taken out, the slot marked done; `None` for an entry no slot of this driver stands
    /// for (the control and event queues', U132).
    fn take_used(&mut self, index: usize, qe: u16) -> Option<Finished> {
        let i = usize::from(self.vqs[index].vr_index(qe)?);
        if !self.slots[i].busy {
            kpanic(format_args!("vioscsi: request slot {i} used while done"));
        }
        let (xs, res) = self.retire(i);
        let slot = &mut self.slots[i];
        slot.busy = false;
        slot.generation = slot.generation.wrapping_add(1);
        Some(Finished {
            xs,
            outcome: Outcome::Device(res),
        })
    }

    /// The timeout's verdict on slot `i`: its transfer parked again, the slot appended to
    /// `done` until the reinit is over.
    fn hold(&mut self, i: usize, xs: XsBox, outcome: Outcome) {
        let slot = &mut self.slots[i];
        slot.map.park(xs);
        slot.finished = Some(outcome);
        slot.next_done = None;
        let me = i as u16;
        self.done = match self.done {
            None => Some((me, me)),
            Some((first, last)) => {
                self.slots[usize::from(last)].next_done = Some(me);
                Some((first, me))
            }
        };
    }

    /// The first slot of `done` taken off it and completed.
    fn take_done(&mut self) -> Option<Finished> {
        let (first, last) = self.done?;
        let i = usize::from(first);
        let slot = &mut self.slots[i];
        self.done = if first == last {
            None
        } else {
            slot.next_done.map(|n| (n, last))
        };
        let Some(outcome) = slot.finished.take() else {
            kpanic(format_args!(
                "vioscsi: request slot {i} done without a verdict"
            ));
        };
        let Some(xs) = slot.map.unload() else {
            kpanic(format_args!(
                "vioscsi: request slot {i} done without a transfer"
            ));
        };
        slot.busy = false;
        slot.generation = slot.generation.wrapping_add(1);
        Some(Finished { xs, outcome })
    }
}

/// What a response header makes of a transfer (`vioscsi_req_done` from its test of
/// `vr_res.response` on).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct VioscsiResult {
    /// `xs->error`.
    pub error: i32,
    /// `xs->status`, `None` when the C leaves it as it was.
    pub status: Option<u8>,
    /// `xs->resid`.
    pub resid: usize,
    /// How many bytes of `vr_res.sense` go into `xs->sense`.
    pub sense_len: usize,
}

/// `vioscsi_switch`: the adapter the attach hands its `scsibus`; `scsi_cmd` only.
pub struct VioscsiAdapter(MArc<VioscsiCore>);

/// `vioscsi_req_get`/`vioscsi_req_put` with their cookie: the adapter's io pool's source.
pub struct VioscsiIo(MArc<VioscsiCore>);

/// `vioscsi_ca` with `vioscsi_cd`'s constants.
pub struct VioscsiDriver;

/// The driver `cfdata[]`'s `vioscsi* at virtio?` row names (`Cfdata::native`).
pub static VIOSCSI: Typed<VioscsiDriver> = Typed::NEW;

/// `vioscsi_cd`'s `cd_devs`.
static VIOSCSI_UNITS: UnitTable = UnitTable::new();

/// `vioscsi_vq_names[]`.
pub static VIOSCSI_VQ_NAMES: [&str; 3] = ["control", "event", "request"];

/// `vioscsi_match`: the virtio SCSI host adapter; 0 for any other.
pub fn vioscsi_match(va: &VirtioArgs) -> i32 {
    i32::from(va.devid == PCI_PRODUCT_VIRTIO_SCSI)
}

/// `vioscsi_attach`: claim the device, negotiate, the limits the device announces read and
/// the segments checked, the three queues and the request slots made, `virtio_attach_finish`,
/// then the `scsibus` attached with the adapter and its io pool. Each failure after the
/// claim marks the child failed after the C's message.
pub fn vioscsi_attach(parent: &DevRef, dev: &DevRef, sc: &Vioscsi, va: &VirtioArgs) {
    let t = (va.transport)(parent);
    if !t.claim(dev, IPL_BIO) {
        printf(format_args!(": parent already has a child\n"));
        return;
    }

    // TODO(matthew): Negotiate hotplug.

    // err: the child marked failed; what was made goes with its drop.
    let Ok(f) = t.negotiate_features(0, None) else {
        t.child_failed();
        return;
    };
    let cmd_per_lun = t.read_config_4(VIRTIO_SCSI_CONFIG_CMD_PER_LUN);
    let seg_max = t.read_config_4(VIRTIO_SCSI_CONFIG_SEG_MAX);
    let max_target = t.read_config_2(VIRTIO_SCSI_CONFIG_MAX_TARGET);
    let max_lun = t.read_config_4(VIRTIO_SCSI_CONFIG_MAX_LUN);

    if (seg_max as usize) < SEG_MAX {
        printf(format_args!(
            "\nMax number of segments {} too small\n",
            seg_max as i32
        ));
        t.child_failed();
        return;
    }

    let alloc = |i: usize| {
        let vq = Virtqueue::alloc(&*t, &f, i as u16, ALLOC_SEGS, VIOSCSI_VQ_NAMES[i]).ok();
        if vq.is_none() {
            printf(format_args!(": failed to allocate virtqueue {i}\n"));
        }
        vq
    };
    let Some(mut control) = alloc(0) else {
        t.child_failed();
        return;
    };
    let Some(mut event) = alloc(1) else {
        t.child_failed();
        return;
    };
    let Some(mut request) = alloc(2) else {
        t.child_failed();
        return;
    };

    let qsize = request.num();
    printf(format_args!(": qsize {qsize}\n"));

    let Some((wire, slots)) = vioscsi_alloc_reqs(&*t, &mut request) else {
        printf(format_args!("\nCan't alloc reqs\n"));
        t.child_failed();
        return;
    };
    let nreqs = slots.len();

    let queues = [control.setup(), event.setup(), request.setup()];
    let st = VioscsiState {
        vqs: [control, event, request],
        wire,
        // The last slot made heads the free list, as the C's SLIST_INSERT_HEAD leaves it.
        free: nreqs.checked_sub(1).map(|i| i as u16),
        slots,
        done: None,
    };
    let Some(core) = MArc::new(
        M_DEVBUF,
        M_WAITOK,
        VioscsiCore {
            t,
            feat: f,
            xname: *dev.xname_bytes(),
            st: Mutexed::new(IPL_BIO, st),
        },
    ) else {
        kpanic(format_args!(
            "vioscsi_attach: allocation of the softc failed"
        ));
    };
    let _ = sc.core.set(core.clone());

    let saa = vioscsi_saa(&core, nreqs, max_target, max_lun, cmd_per_lun);
    if virtio_attach_finish(&*core.t, va, ChildRef::of(&core, dev), &queues).is_err() {
        core.t.child_failed();
        return;
    }
    let _ = config_found(dev, &Aux::Typed(&saa), Some(&scsiprint));
}

/// The attach's `struct scsibus_attach_args` (vioscsi.c:163-171): the adapter and its io
/// pool over `core`, `max_target` targets of `MIN(UINT8_MAX, max_lun + 1)` luns, no adapter
/// target, `MIN(nreqs, cmd_per_lun)` openings.
fn vioscsi_saa(
    core: &MArc<VioscsiCore>,
    nreqs: usize,
    max_target: u16,
    max_lun: u32,
    cmd_per_lun: u32,
) -> ScsibusAttachArgs {
    let Some(pool) = scsi_iopool_init(Some(Box::new(VioscsiIo(core.clone()))), M_WAITOK) else {
        kpanic(format_args!(
            "vioscsi_attach: allocation of the io pool failed"
        ));
    };
    ScsibusAttachArgs {
        saa_adapter: LoanSlot::new(Some(Box::new(VioscsiAdapter(core.clone())))),
        saa_pool: Some(pool),
        saa_wwpn: 0,
        saa_wwnn: 0,
        saa_quirks: 0,
        saa_flags: 0,
        // At most `cmd_per_lun` and the queue size (a power of two of at most 32768), the
        // comparison unsigned as the C's.
        saa_openings: if nreqs as u32 > cmd_per_lun {
            cmd_per_lun as u16
        } else {
            nreqs as u16
        },
        saa_adapter_target: SDEV_NO_ADAPTER_TARGET,
        saa_adapter_buswidth: max_target,
        saa_luns: max_lun.wrapping_add(1).min(u32::from(u8::MAX)) as u8,
    }
}

/// The LUN field of a request for `target` and `lun`: "The only supported format for the LUN
/// field is: first byte set to 1, second byte set to target, third and fourth byte
/// representing a single level LUN structure, followed by four zero bytes." `None` when
/// the address does not fit.
pub fn vioscsi_lun(target: u16, lun: u16) -> Option<[u8; 8]> {
    if target >= 256 || lun >= 16384 {
        return None;
    }
    Some([
        1,
        target as u8,
        0x40 | (lun >> 8) as u8,
        lun as u8,
        0,
        0,
        0,
        0,
    ])
}

/// The request header's CDB for `cmd` of `cmdlen` bytes: `None` past the header's 32 bytes
/// (the C's stuffup); the bytes past `struct scsi_generic` zero (the module's deviations).
pub fn vioscsi_cdb(cmd: &ScsiGeneric, cmdlen: usize) -> Option<[u8; 32]> {
    let mut cdb = [0u8; 32];
    if cmdlen > cdb.len() {
        return None;
    }
    let bytes = bytes_of(slice::from_ref(cmd));
    let n = cmdlen.min(bytes.len());
    cdb[..n].copy_from_slice(&bytes[..n]);
    Some(cdb)
}

impl ScsiAdapter for VioscsiAdapter {
    /// `vioscsi_scsi_cmd`.
    fn scsi_cmd(&self, xs: XsBox) {
        self.0.scsi_cmd(xs);
    }
}

/// `vioscsi_scsi_cmd`'s `stuffup:`: the transfer finished with nothing moved.
fn vioscsi_stuffup(mut xs: XsBox) {
    xs.error = XS_DRIVER_STUFFUP;
    xs.resid = xs.datalen;
    if VIOSCSI_DEBUG {
        printf(format_args!("vioscsi_scsi_cmd: stuffup\n"));
    }
    scsi_done(xs);
}

/// `vioscsi_req_done` once the slot is done: the transfer's result from the response
/// header (or the recovery's verdict), the sense data copied, then `scsi_done`.
fn vioscsi_req_done(f: Finished) {
    let mut xs = f.xs;
    match f.outcome {
        Outcome::Device(res) => {
            let r = vioscsi_xs_result(&res, xs.datalen);
            let sense = res.sense;
            bytes_of_mut(slice::from_mut(&mut xs.sense))[..r.sense_len]
                .copy_from_slice(&sense[..r.sense_len]);
            xs.error = r.error;
            if let Some(status) = r.status {
                xs.status = status;
            }
            xs.resid = r.resid;
            if VIOSCSI_DEBUG {
                printf(format_args!(
                    "vioscsi_req_done: done {}, {}, {}\n",
                    xs.error, xs.status, xs.resid
                ));
            }
        }
        Outcome::Aborted(error) => {
            xs.error = error;
            xs.resid = xs.datalen;
        }
    }
    scsi_done(xs);
}

/// The response header's verdict on a transfer of `datalen` bytes: a response other than
/// `VIRTIO_SCSI_S_OK` is a driver stuffup with everything left over; otherwise the sense
/// data (at most `sizeof(xs->sense)`), `XS_SENSE` when there is any, the status and the
/// residual the device reported.
pub fn vioscsi_xs_result(res: &VirtioScsiResHdr, datalen: usize) -> VioscsiResult {
    let response = res.response;
    if response != VIRTIO_SCSI_S_OK {
        if VIOSCSI_DEBUG {
            printf(format_args!("vioscsi_req_done: stuffup: {response}\n"));
        }
        return VioscsiResult {
            error: XS_DRIVER_STUFFUP,
            status: None,
            resid: datalen,
            sense_len: 0,
        };
    }
    let sense_len = (res.sense_len as usize).min(size_of::<ScsiSenseData>());
    VioscsiResult {
        error: if sense_len == 0 { XS_NOERROR } else { XS_SENSE },
        status: Some(res.status),
        resid: res.residual as usize,
        sense_len,
    }
}

impl VirtioChild for VioscsiCore {
    /// `virtio_check_vq` of queue `index`, then `vioscsi_vq_done`: every request the device
    /// has used completed, each `scsi_done` with the lock dropped.
    fn vq_intr(&self, index: usize) -> i32 {
        let mut g = self.st.lock();
        if !g.vqs[index].check() {
            return 0;
        }

        // vioscsi_vq_done
        let mut ret = 0;
        while let Ok((qe, _len)) = g.vqs[index].dequeue() {
            if VIOSCSI_DEBUG {
                printf(format_args!("vioscsi_vq_done: slot={qe}\n"));
            }
            ret = 1;
            let Some(f) = g.take_used(index, qe) else {
                continue;
            };
            drop(g);
            vioscsi_req_done(f);
            g = self.st.lock();
        }
        ret
    }
}

impl IoSource for VioscsiIo {
    /// `vioscsi_req_get`: provides the SCSI layer with all the resources necessary to start
    /// an I/O on the device. Since the size of the I/O is unknown at this time the resources
    /// reserved must be sufficient for the largest I/O; `vioscsi_scsi_cmd` gives the excess
    /// back with `enqueue_trim`.
    fn io_get(&self) -> Option<ScsiIo> {
        kernel_assert_locked();
        let i = {
            let mut g = self.0.st.lock();
            let st = &mut *g;
            let i = st.free?;
            st.free = st.slots[usize::from(i)].next_free;
            usize::from(i)
        };
        if VIOSCSI_DEBUG {
            printf(format_args!("vioscsi_req_get: {i}\n"));
        }
        Some(ScsiIo(i + 1))
    }

    /// `vioscsi_req_put`: the slot back on the free list.
    fn io_put(&self, io: ScsiIo) {
        kernel_assert_locked();
        let mut g = self.0.st.lock();
        let st = &mut *g;
        let i = self.0.index(Some(io), st.slots.len());
        if VIOSCSI_DEBUG {
            printf(format_args!("vioscsi_req_put: {i}\n"));
        }
        // Do *NOT* call virtio_dequeue_commit()!
        //
        // Descriptors are permanently associated with the vioscsi_req and should not be
        // placed on the free list!
        st.slots[i].next_free = st.free;
        st.free = Some(i as u16);
    }
}

/// `vioscsi_alloc_reqs`: the slots (one per [`ALLOC_SEGS`] descriptors, or one per
/// descriptor with indirect descriptors), each with its descriptors reserved and its
/// payload map; the wire buffer and the slots made, `None` where the C returns 0 (its
/// messages; the module's deviations). Fewer slots than asked when a reservation or a map
/// fails, as the C's `return i`.
fn vioscsi_alloc_reqs(
    t: &dyn VirtioTransport,
    vq: &mut Virtqueue,
) -> Option<(DmaBuf, MArray<Slot>)> {
    let qsize = usize::from(vq.num());
    let nreqs = if vq.has_indirect() {
        qsize
    } else {
        qsize / ALLOC_SEGS
    };

    let allocsize = WIRE_STRIDE * nreqs;
    let req = DmaReq {
        size: allocsize,
        nowait: true,
        zero: true,
        dma64: true,
        ..DmaReq::default()
    };
    let wire = match DmaBuf::alloc(t.dma(), &req) {
        Ok(wire) => wire,
        Err(e) => {
            printf(format_args!(
                "bus_dmamem_alloc, size {allocsize}, error {}\n",
                e as i32
            ));
            return None;
        }
    };
    let Some(mut made) = MArray::new(M_DEVBUF, M_WAITOK, nreqs, |_| None::<Slot>) else {
        kpanic(format_args!(
            "vioscsi_alloc_reqs: allocation of the slots failed"
        ));
    };

    let data = MapReq {
        size: MAXPHYS,
        nsegments: SEG_MAX,
        maxsegsz: MAXPHYS,
        boundary: 0,
        nowait: true,
        allocnow: true,
        dma64: true,
    };
    let mut free = None;
    let mut n = nreqs;
    for i in 0..nreqs {
        // Assign descriptors and create the DMA maps for each allocated request.
        let Some(qe) = vq_reserve(vq, i) else {
            n = i;
            break;
        };
        let map = match XsMap::create(t.dma_maps(), &data) {
            Ok(map) => map,
            Err(e) => {
                printf(format_args!(
                    "bus_dmamap_create vr_data failed, error {}\n",
                    e as i32
                ));
                n = i;
                break;
            }
        };
        made[i] = Some(Slot {
            qe,
            map,
            hasdata: false,
            isread: false,
            busy: false,
            generation: 0,
            next_free: free,
            finished: None,
            next_done: None,
        });
        free = Some(i as u16);
    }
    if n == 0 {
        return None;
    }
    let Some(slots) = MArray::new(M_DEVBUF, M_WAITOK, n, |i| match made[i].take() {
        Some(slot) => slot,
        None => kpanic(format_args!("vioscsi_alloc_reqs: slot {i} missing")),
    }) else {
        kpanic(format_args!(
            "vioscsi_alloc_reqs: allocation of the slots failed"
        ));
    };
    Some((wire, slots))
}

/// The descriptors of slot `i` reserved on the request queue (`virtio_enqueue_prep`,
/// `virtio_enqueue_reserve` of [`ALLOC_SEGS`], the C's contiguity check, then
/// `qe_vr_index`): the head, `None` where the C's `vioscsi_alloc_reqs` returns `i`. The
/// attach's and the timeout's reinit's.
fn vq_reserve(vq: &mut Virtqueue, i: usize) -> Option<u16> {
    let qe = vq.enqueue_prep().ok()?;
    vq.enqueue_reserve(qe, ALLOC_SEGS).ok()?;
    // The reserved slots must be a contiguous block starting at vq_desc[slot].
    if !vq.has_indirect() && !vq.chain_contiguous(qe, ALLOC_SEGS) {
        return None;
    }
    // Slots and request counts are below the queue size, at most 32768.
    vq.set_vr_index(qe, i as u16);
    Some(qe)
}

impl Driver for VioscsiDriver {
    const NAME: &'static [u8] = b"vioscsi";
    const CLASS: Devclass = DV_DULL;
    const MODE: i32 = CD_COCOVM;
    type Bus = Virtio;
    type Softc = Vioscsi;
    fn units() -> &'static UnitTable {
        &VIOSCSI_UNITS
    }
    fn softc(_id: &Ident<'_>) -> Vioscsi {
        Vioscsi {
            core: OnceStatic::new(),
        }
    }
    fn probe(_parent: Option<&DevRef>, _m: &Match, va: &VirtioArgs) -> i32 {
        vioscsi_match(va)
    }
    fn attach(parent: Option<&DevRef>, dev: &DevRef, sc: &Vioscsi, va: &VirtioArgs) {
        let Some(parent) = parent else {
            kpanic(format_args!("{}: not a virtio device", dev.xname()));
        };
        vioscsi_attach(parent, dev, sc, va);
    }
}

const _: () = {
    assert!(WIRE_RES + size_of::<VirtioScsiResHdr>() <= WIRE_STRIDE);
    assert!(size_of::<ScsiSenseData>() <= 96);
};
/* </CODE> */

/* <TESTS> */
#[cfg(test)]
mod tests {
    // Host tests of vioscsi(4): the LUN encoding, the CDB bound and the response's verdict
    // (tables from the C), then the driver over a FakeTransport: the slot count with and
    // without indirect descriptors, the scsibus values, the io slots, a read, a write and a
    // command without data on the wire, the sense data, each stuffup, a used entry on the
    // control and event queues dropped, the poll, the timeout's recovery (the polled
    // transfer `XS_TIMEOUT`, the others `XS_RESET`, the finished one with its response,
    // each exactly once, the queue usable again) and each attach failure.

    use core::cell::RefCell;
    use core::sync::atomic::Ordering;
    use std::sync::MutexGuard;
    use std::vec::Vec;
    use std::{assert, assert_eq};

    use hal::dev::dma::DmaSeg;
    use hal::sync::klock::{kernel_lock, kernel_unlock};

    use super::*;
    use crate::dev::autoconf::tests::setup_root;
    use crate::dev::device::{ConfigRow, DriverOps};
    use crate::dev::pv::virtio::{FakeEvent, FakeTransport, fake_transport, test_node};
    use crate::dev::pv::virtioreg::{
        VIRTIO_CONFIG_DEVICE_STATUS_DRIVER_OK, VIRTIO_CONFIG_DEVICE_STATUS_RESET,
        VIRTIO_F_RING_INDIRECT_DESC, VRING_DESC_F_NEXT, VRING_DESC_F_WRITE,
    };
    use crate::dev::scsi::scsi_all::{INQUIRY, ScsiInquiry, TEST_UNIT_READY};
    use crate::dev::scsi::scsi_base::scsi_xs_exec;
    use crate::dev::scsi::scsi_base::scsi_xs_get;
    use crate::dev::scsi::scsi_base::scsi_xs_put;
    use crate::dev::scsi::scsi_base::tests::link_with;
    use crate::dev::scsi::scsi_disk::{READ_10, ScsiRw10, WRITE_10};
    use crate::dev::scsi::scsiconf::{Done, LinkRef, SCSI_NOSLEEP, XsData};
    use crate::testutil;

    #[test]
    fn the_lun_is_a_single_level_structure() {
        for (target, lun, want) in [
            (0, 0, Some([1, 0, 0x40, 0, 0, 0, 0, 0])),
            (1, 0, Some([1, 1, 0x40, 0, 0, 0, 0, 0])),
            (255, 0x1234, Some([1, 255, 0x52, 0x34, 0, 0, 0, 0])),
            (7, 16383, Some([1, 7, 0x7f, 0xff, 0, 0, 0, 0])),
            (256, 0, None),
            (0, 16384, None),
        ] {
            assert_eq!(vioscsi_lun(target, lun), want, "{target}:{lun}");
        }
    }

    #[test]
    fn the_cdb_is_bounded_by_the_header() {
        let mut g = ScsiGeneric::default();
        g.opcode = 0x28;
        for (k, b) in g.bytes.iter_mut().enumerate() {
            *b = k as u8 + 1;
        }
        let cdb = vioscsi_cdb(&g, 10).expect("fits");
        assert_eq!(&cdb[..10], &[0x28, 1, 2, 3, 4, 5, 6, 7, 8, 9]);
        assert!(cdb[10..].iter().all(|&b| b == 0));
        // Past `struct scsi_generic` the bytes are zero; past the header a stuffup.
        let cdb = vioscsi_cdb(&g, 32).expect("fits");
        assert_eq!(cdb[15], 15);
        assert!(cdb[16..].iter().all(|&b| b == 0));
        assert_eq!(vioscsi_cdb(&g, 33), None);
        assert_eq!(vioscsi_cdb(&g, 0), Some([0; 32]));
    }

    fn res(response: u8, status: u8, residual: u32, sense_len: u32) -> VirtioScsiResHdr {
        let mut sense = [0u8; 96];
        for (k, b) in sense.iter_mut().enumerate() {
            *b = 0x70 + k as u8;
        }
        VirtioScsiResHdr {
            sense_len,
            residual,
            status_qualifier: 0,
            status,
            response,
            sense,
        }
    }

    #[test]
    fn the_response_is_the_c_result() {
        for (r, datalen, want) in [
            (
                res(VIRTIO_SCSI_S_OK, 0, 0, 0),
                512,
                VioscsiResult {
                    error: XS_NOERROR,
                    status: Some(0),
                    resid: 0,
                    sense_len: 0,
                },
            ),
            (
                res(VIRTIO_SCSI_S_OK, 2, 100, 14),
                512,
                VioscsiResult {
                    error: XS_SENSE,
                    status: Some(2),
                    resid: 100,
                    sense_len: 14,
                },
            ),
            // More sense than `xs->sense` holds: cut to its 18 bytes.
            (
                res(VIRTIO_SCSI_S_OK, 2, 0, 96),
                0,
                VioscsiResult {
                    error: XS_SENSE,
                    status: Some(2),
                    resid: 0,
                    sense_len: 18,
                },
            ),
            (
                res(VIRTIO_SCSI_S_OK, 2, 0, u32::MAX),
                0,
                VioscsiResult {
                    error: XS_SENSE,
                    status: Some(2),
                    resid: 0,
                    sense_len: 18,
                },
            ),
            // A failed response: everything left over, the status untouched.
            (
                res(9, 2, 7, 14),
                4096,
                VioscsiResult {
                    error: XS_DRIVER_STUFFUP,
                    status: None,
                    resid: 4096,
                    sense_len: 0,
                },
            ),
        ] {
            assert_eq!(vioscsi_xs_result(&r, datalen), want);
        }
    }

    /// A `vioscsi* at virtio?` row.
    struct Row;

    impl ConfigRow for Row {
        fn driver(&'static self) -> &'static dyn DriverOps {
            &VIOSCSI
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
        fn flags(&self) -> i32 {
            0
        }
    }

    static ROW: Row = Row;

    /// A vioscsi attached by hand over a fresh transport, the machine's lock held (the
    /// attach's `config_found` walks `cfdata[]`).
    struct Attached {
        t: &'static FakeTransport,
        dev: DevRef,
        _mem: MutexGuard<'static, ()>,
    }

    impl Attached {
        /// The core the attach built.
        fn core(&self) -> &MArc<VioscsiCore> {
            let sc = self.dev.softc().downcast_ref::<Vioscsi>().expect("vioscsi");
            sc.core.get().expect("a core")
        }

        /// A link (target 1, lun 0) on this adapter and its io pool, as the kernel's
        /// scsibus makes it.
        fn link(&self) -> LinkRef {
            let core = self.core();
            let n = core.st.lock().slots.len() as u16;
            link_with(
                n,
                Some(Box::new(VioscsiIo(core.clone()))),
                Box::new(VioscsiAdapter(core.clone())),
                b"vioscsi0",
                0,
            )
        }
    }

    /// A transport whose three queues are `qsize` long and whose device has `host`
    /// features, the C's configuration (`seg_max` big enough, 255 targets, 16384 luns, 128
    /// commands per lun), and an unattached vioscsi node; the machine's lock.
    fn prepare(
        qsize: u16,
        host: u64,
    ) -> (
        MutexGuard<'static, ()>,
        &'static FakeTransport,
        DevRef,
        DevRef,
        VirtioArgs,
    ) {
        let mem = setup_root(&VIOSCSI);
        let t = FakeTransport::make(qsize, host);
        t.qsize[1].store(qsize, Ordering::Relaxed);
        t.qsize[2].store(qsize, Ordering::Relaxed);
        (&t).write_config_4(VIRTIO_SCSI_CONFIG_SEG_MAX, 254);
        (&t).write_config_2(VIRTIO_SCSI_CONFIG_MAX_TARGET, 255);
        (&t).write_config_4(VIRTIO_SCSI_CONFIG_MAX_LUN, 16383);
        (&t).write_config_4(VIRTIO_SCSI_CONFIG_CMD_PER_LUN, 128);
        let parent = test_node(&ROW, "virtio28");
        let xname = *b"vioscsi0\0\0\0\0\0\0\0\0";
        let id = Ident {
            class: DV_DULL,
            unit: 0,
            xname: &xname,
            row: &ROW,
            parent: Some(&parent),
        };
        let dev = crate::dev::device::Device::new(&id, 0, VIOSCSI.make_softc(&id));
        let va = VirtioArgs {
            devid: PCI_PRODUCT_VIRTIO_SCSI,
            nintr: 1,
            transport: fake_transport,
            legacy: 0,
        };
        (mem, t, parent, dev, va)
    }

    fn attach(qsize: u16, host: u64) -> Attached {
        let (mem, t, parent, dev, va) = prepare(qsize, host);
        VIOSCSI.attach(Some(&parent), &dev, &Aux::Typed(&va));
        assert!(!t.failed.load(Ordering::Relaxed), "attached");
        Attached { t, dev, _mem: mem }
    }

    std::thread_local! {
        /// The transfers `scsi_done` handed back, in order.
        static DONE: RefCell<Vec<XsBox>> = const { RefCell::new(Vec::new()) };
    }

    /// The transfers' `done`: kept for the test.
    fn record(xs: XsBox) {
        DONE.with(|d| d.borrow_mut().push(xs));
    }

    /// The transfers done so far, taken.
    fn done() -> Vec<XsBox> {
        DONE.with(|d| core::mem::take(&mut *d.borrow_mut()))
    }

    /// Each transfer back to its link (its slot back on the free list).
    fn put_all(xss: Vec<XsBox>) {
        for xs in xss {
            scsi_xs_put(xs);
        }
    }

    /// The transfer whose io is slot `i`'s, out of `back`.
    fn of(back: &[XsBox], i: usize) -> &XsBox {
        back.iter()
            .find(|xs| xs.io == Some(ScsiIo(i + 1)))
            .expect("the slot's transfer")
    }

    /// A transfer of `link` for `cdb` (`cmdlen` bytes) with `flags` (`SCSI_DATA_*`) and
    /// `datalen` bytes of the midlayer's own buffer; its slot.
    fn xfer<T: sysdefs::base::pod::AbiPod>(
        link: &LinkRef,
        cdb: &T,
        cmdlen: usize,
        flags: i32,
        datalen: usize,
    ) -> (XsBox, usize) {
        let mut xs = scsi_xs_get(link, SCSI_NOSLEEP).expect("a transfer");
        xs.set_cmd(cdb);
        xs.cmdlen = cmdlen;
        xs.flags |= flags;
        if datalen > 0 {
            xs.data =
                XsData::Owned(MArray::new(M_DEVBUF, M_WAITOK, datalen, |_| 0u8).expect("data"));
        }
        xs.datalen = datalen;
        xs.done = Done::Call(record);
        let i = xs.io.expect("an io").0 - 1;
        (xs, i)
    }

    /// READ(10) or WRITE(10) of `blocks` at `lba`.
    fn rw10(opcode: u8, lba: u32, blocks: u16) -> ScsiRw10 {
        let mut c = ScsiRw10 {
            opcode,
            ..ScsiRw10::default()
        };
        c.addr = lba.to_be_bytes();
        c.length = blocks.to_be_bytes();
        c
    }

    /// The device finishes slot `i` with the response `r`.
    fn device_done(a: &Attached, i: usize, r: VirtioScsiResHdr) {
        let core = a.core();
        let mut g = core.st.lock();
        let st = &mut *g;
        st.wire.write(i * WIRE_STRIDE + WIRE_RES, r);
        let qe = st.slots[i].qe;
        st.vqs[VIOSCSI_REQUEST_VQ]
            .device()
            .use_slot(u32::from(qe), 0);
    }

    #[test]
    fn the_slots_are_one_per_19_descriptors_or_one_per_indirect_table() {
        let a = attach(64, 0);
        assert_eq!(a.core().st.lock().slots.len(), 64 / ALLOC_SEGS);
        let (child, ipl) = a.t.claimed.lock().unwrap().clone().expect("claimed");
        assert!(MArc::ptr_eq(&child, &a.dev));
        assert_eq!(ipl, IPL_BIO);
        let ev = a.t.events();
        assert_eq!(
            ev[0],
            FakeEvent::Negotiate(0),
            "no driver features, as the C"
        );
        assert_eq!(ev[1], FakeEvent::AttachFinish(3));
        assert!(testutil::printf_count(": qsize 64\n") >= 1);
        assert!(testutil::printf_count("scsibus at vioscsi0") >= 1);
        drop(a);

        let a = attach(64, VIRTIO_F_RING_INDIRECT_DESC);
        let core = a.core();
        let g = core.st.lock();
        assert_eq!(g.slots.len(), 64);
        // Each slot's descriptors are its own on the request queue, none on the others.
        for (i, s) in g.slots.iter().enumerate() {
            assert_eq!(g.vqs[VIOSCSI_REQUEST_VQ].vr_index(s.qe), Some(i as u16));
            assert_eq!(g.vqs[0].vr_index(s.qe), None);
            assert!(!s.busy && !s.map.is_held());
        }
    }

    #[test]
    fn the_scsibus_gets_the_c_values() {
        let a = attach(64, 0);
        let saa = vioscsi_saa(a.core(), 3, 255, 16383, 128);
        assert_eq!(saa.saa_openings, 3, "fewer slots than commands per lun");
        assert_eq!(saa.saa_adapter_buswidth, 255);
        assert_eq!(saa.saa_luns, 255, "MIN(UINT8_MAX, max_lun + 1)");
        assert_eq!(saa.saa_adapter_target, SDEV_NO_ADAPTER_TARGET);
        assert_eq!(saa.saa_flags, 0);
        assert!(saa.saa_pool.is_some());
        let saa = vioscsi_saa(a.core(), 64, 1, 0, 8);
        assert_eq!((saa.saa_openings, saa.saa_luns), (8, 1));
        // max_lun + 1 wraps in 32 bits, as the C's.
        assert_eq!(vioscsi_saa(a.core(), 64, 1, u32::MAX, 8).saa_luns, 0);
        assert_eq!(vioscsi_saa(a.core(), 64, 1, 0, 0).saa_openings, 0);
    }

    #[test]
    fn the_io_slots_are_a_lifo_that_never_hands_out_0() {
        let a = attach(64, VIRTIO_F_RING_INDIRECT_DESC);
        let io = VioscsiIo(a.core().clone());
        kernel_lock();
        let got: Vec<usize> = (0..64).map(|_| io.io_get().expect("a slot").0).collect();
        assert_eq!(got[0], 64, "the last slot made first, as the C's SLIST");
        assert_eq!(got[63], 1);
        assert!(io.io_get().is_none(), "exhausted");
        io.io_put(ScsiIo(5));
        io.io_put(ScsiIo(9));
        assert_eq!(io.io_get(), Some(ScsiIo(9)));
        assert_eq!(io.io_get(), Some(ScsiIo(5)));
        kernel_unlock();
    }

    #[test]
    fn a_read_goes_out_as_request_response_payload_and_comes_back_with_sense() {
        let a = attach(64, 0);
        let core = a.core().clone();
        let link = a.link();
        let (xs, i) = xfer(&link, &rw10(READ_10, 0x1234, 8), 10, SCSI_DATA_IN, 4096);
        let addr = xs.data_kva().expect("data").0;
        let kicks = a.t.kicks.load(Ordering::Relaxed);
        scsi_xs_exec(xs);
        assert_eq!(a.t.kicks.load(Ordering::Relaxed), kicks + 1);
        {
            let mut g = core.st.lock();
            let st = &mut *g;
            assert!(st.slots[i].busy);
            let qe = st.slots[i].qe;
            let wire = st.wire.seg().addr;
            let req: VirtioScsiReqHdr = st.wire.read(i * WIRE_STRIDE);
            assert_eq!(req.lun, [1, 1, 0x40, 0, 0, 0, 0, 0]);
            assert_eq!({ req.id }, u64::from(qe));
            assert_eq!(req.task_attr, VIRTIO_SCSI_S_SIMPLE);
            assert_eq!(&req.cdb[..6], &[READ_10, 0, 0, 0, 0x12, 0x34]);
            assert!(req.cdb[10..].iter().all(|&b| b == 0));
            let segs: Vec<DmaSeg> = st.slots[i].map.segs().to_vec();
            assert_eq!(segs.first().map(|s| s.addr), Some(addr as u64));
            assert_eq!(segs.iter().map(|s| s.len).sum::<usize>(), 4096);
            let d = st.vqs[VIOSCSI_REQUEST_VQ].device();
            assert_eq!(
                d.desc(qe),
                (
                    wire + (i * WIRE_STRIDE) as u64,
                    51,
                    VRING_DESC_F_NEXT,
                    qe + 1
                )
            );
            let (ra, rlen, rflags, _) = d.desc(qe + 1);
            assert_eq!(
                (ra, rlen, rflags),
                (
                    wire + (i * WIRE_STRIDE + 51) as u64,
                    108,
                    VRING_DESC_F_NEXT | VRING_DESC_F_WRITE
                )
            );
            for (k, s) in segs.iter().enumerate() {
                let (pa, plen, pflags, _) = d.desc(qe + 2 + k as u16);
                assert_eq!((pa, plen as usize), (s.addr, s.len));
                assert_eq!(pflags & VRING_DESC_F_WRITE, VRING_DESC_F_WRITE);
            }
            assert_eq!(d.desc(qe + 1 + segs.len() as u16).2, VRING_DESC_F_WRITE);
        }
        assert!(done().is_empty(), "nothing used yet");
        assert_eq!(a.t.interrupt(), 0);

        device_done(&a, i, res(VIRTIO_SCSI_S_OK, 2, 512, 14));
        assert_eq!(a.t.interrupt(), 1);
        let back = done();
        assert_eq!(back.len(), 1);
        assert_eq!(
            (back[0].error, back[0].status, back[0].resid),
            (XS_SENSE, 2, 512)
        );
        let sense = bytes_of(slice::from_ref(&back[0].sense));
        assert_eq!(&sense[..14], &res(0, 0, 0, 0).sense[..14]);
        assert!(sense[14..].iter().all(|&b| b == 0));
        {
            let g = core.st.lock();
            assert!(!g.slots[i].busy && !g.slots[i].map.is_held());
            assert_eq!(g.slots[i].generation, 1);
        }
        put_all(back);
        assert_eq!(a.t.interrupt(), 0, "one answer, one call");
    }

    #[test]
    fn a_write_and_a_command_without_data_go_out_in_the_c_order() {
        let a = attach(64, 0);
        let core = a.core().clone();
        let link = a.link();
        let (xs, i) = xfer(&link, &rw10(WRITE_10, 7, 1), 10, SCSI_DATA_OUT, 512);
        scsi_xs_exec(xs);
        {
            let mut g = core.st.lock();
            let st = &mut *g;
            let qe = st.slots[i].qe;
            let n = st.slots[i].map.segs().len() as u16;
            let d = st.vqs[VIOSCSI_REQUEST_VQ].device();
            assert_eq!(d.desc(qe).1, 51);
            // The payload, device-readable, before the response.
            assert_eq!(d.desc(qe + 1).2, VRING_DESC_F_NEXT);
            let (_, rlen, rflags, _) = d.desc(qe + 1 + n);
            assert_eq!((rlen, rflags), (108, VRING_DESC_F_WRITE));
        }
        device_done(&a, i, res(VIRTIO_SCSI_S_OK, 0, 0, 0));
        assert_eq!(a.t.interrupt(), 1);
        let back = done();
        assert_eq!(
            (back[0].error, back[0].status, back[0].resid),
            (XS_NOERROR, 0, 0)
        );
        put_all(back);

        // TEST UNIT READY: the two headers only, the transfer parked in the slot.
        let tur = ScsiRw10 {
            opcode: TEST_UNIT_READY,
            ..ScsiRw10::default()
        };
        let (xs, i) = xfer(&link, &tur, 6, 0, 0);
        scsi_xs_exec(xs);
        {
            let mut g = core.st.lock();
            let st = &mut *g;
            assert!(st.slots[i].map.is_held() && st.slots[i].map.segs().is_empty());
            let qe = st.slots[i].qe;
            let d = st.vqs[VIOSCSI_REQUEST_VQ].device();
            assert_eq!((d.desc(qe).1, d.desc(qe).2), (51, VRING_DESC_F_NEXT));
            assert_eq!(
                (d.desc(qe + 1).1, d.desc(qe + 1).2),
                (108, VRING_DESC_F_WRITE)
            );
        }
        // A failed response: a stuffup with everything left over.
        device_done(&a, i, res(4, 0, 0, 0));
        assert_eq!(a.t.interrupt(), 1);
        let back = done();
        assert_eq!(back[0].error, XS_DRIVER_STUFFUP);
        put_all(back);

        // Data asked for and none given: the headers only (the C hands the device the
        // stale segment of the map's previous load, docs/OPENBSD_BUGS.md).
        let inq = ScsiInquiry {
            opcode: INQUIRY,
            ..ScsiInquiry::default()
        };
        let (xs, i) = xfer(&link, &inq, 6, SCSI_DATA_IN, 0);
        scsi_xs_exec(xs);
        assert!(core.st.lock().slots[i].busy);
        device_done(&a, i, res(VIRTIO_SCSI_S_OK, 0, 0, 0));
        assert_eq!(a.t.interrupt(), 1);
        let back = done();
        assert_eq!(back[0].error, XS_NOERROR);
        put_all(back);
    }

    #[test]
    fn each_stuffup_finishes_the_transfer_at_once() {
        let a = attach(64, 0);
        let link = a.link();
        let kicks = a.t.kicks.load(Ordering::Relaxed);
        let read = rw10(READ_10, 0, 1);

        // Bidirectional.
        let (xs, _) = xfer(&link, &read, 10, SCSI_DATA_IN | SCSI_DATA_OUT, 512);
        scsi_xs_exec(xs);
        // A CDB longer than the header's.
        let (mut xs, _) = xfer(&link, &read, 10, SCSI_DATA_IN, 512);
        xs.cmdlen = 33;
        scsi_xs_exec(xs);
        // The tag refuses the load.
        a.t.maps.refuse_load.store(true, Ordering::Relaxed);
        let (xs, i) = xfer(&link, &read, 10, SCSI_DATA_IN, 512);
        scsi_xs_exec(xs);
        a.t.maps.refuse_load.store(false, Ordering::Relaxed);

        let back = done();
        assert_eq!(back.len(), 3);
        for xs in &back {
            assert_eq!((xs.error, xs.resid), (XS_DRIVER_STUFFUP, 512));
        }
        assert!(!a.core().st.lock().slots[i].map.is_held());
        put_all(back);
        assert_eq!(
            a.t.kicks.load(Ordering::Relaxed),
            kicks,
            "the device never told"
        );
    }

    #[test]
    fn a_used_entry_on_the_control_or_event_queue_is_dropped() {
        let a = attach(64, 0);
        let core = a.core().clone();
        let link = a.link();
        let (xs, i) = xfer(&link, &rw10(READ_10, 0, 1), 10, SCSI_DATA_IN, 512);
        scsi_xs_exec(xs);
        for q in [0, 1] {
            core.st.lock().vqs[q].device().use_slot(0, 0);
            assert_eq!(core.vq_intr(q), 1, "the entry read");
            assert!(done().is_empty(), "and no request completed");
            assert!(core.st.lock().slots[i].busy);
        }
        device_done(&a, i, res(VIRTIO_SCSI_S_OK, 0, 0, 0));
        assert_eq!(a.t.interrupt(), 1);
        put_all(done());
    }

    #[test]
    fn a_poll_waits_for_its_slot() {
        let a = attach(64, 0);
        let core = a.core().clone();
        let link = a.link();
        let lun = vioscsi_lun(1, 0).expect("lun");
        let (xs, _) = xfer(&link, &rw10(READ_10, 0, 1), 10, SCSI_DATA_IN, 512);
        let (i, generation) = core.submit(xs, lun, [0; 32]).expect("sent");
        assert!(!core.poll_done(i, generation, 3), "the device is silent");
        device_done(&a, i, res(VIRTIO_SCSI_S_OK, 0, 0, 0));
        assert!(core.poll_done(i, generation, 3));
        let back = done();
        assert_eq!(back[0].error, XS_NOERROR);
        put_all(back);

        // The recovery of a poll whose request has completed resets nothing.
        let before = a.t.events().len();
        core.reset(i, generation);
        assert_eq!(a.t.events().len(), before);
        assert!(done().is_empty());
    }

    #[test]
    fn the_timeout_resets_and_completes_each_transfer_once() {
        let a = attach(64, 0);
        let core = a.core().clone();
        let link = a.link();
        let lun = vioscsi_lun(1, 0).expect("lun");
        let (xs1, _) = xfer(&link, &rw10(READ_10, 0, 2), 10, SCSI_DATA_IN, 1024);
        let (i1, g1) = core.submit(xs1, lun, [0; 32]).expect("sent");
        let (xs2, i2) = xfer(&link, &rw10(WRITE_10, 4, 1), 10, SCSI_DATA_OUT, 512);
        scsi_xs_exec(xs2);
        let (xs3, i3) = xfer(&link, &rw10(READ_10, 8, 1), 10, SCSI_DATA_IN, 512);
        scsi_xs_exec(xs3);
        assert!(done().is_empty());
        // The device finished the third, not the others, and raised no interrupt.
        device_done(&a, i3, res(VIRTIO_SCSI_S_OK, 0, 0, 0));
        let unloads = a.t.maps.unloads.load(Ordering::Relaxed);
        let before = a.t.events().len();

        core.reset(i1, g1);

        let ev = &a.t.events()[before..];
        assert_eq!(
            ev.first(),
            Some(&FakeEvent::SetStatus(VIRTIO_CONFIG_DEVICE_STATUS_RESET))
        );
        assert_eq!(
            ev.last(),
            Some(&FakeEvent::SetStatus(VIRTIO_CONFIG_DEVICE_STATUS_DRIVER_OK))
        );
        assert_eq!(a.t.maps.unloads.load(Ordering::Relaxed), unloads + 3);
        let back = done();
        assert_eq!(back.len(), 3, "each transfer exactly once");
        assert_eq!(back[0].io, Some(ScsiIo(i3 + 1)), "the finished one first");
        let x1 = of(&back, i1);
        assert_eq!((x1.error, x1.resid), (XS_TIMEOUT, 1024));
        let x2 = of(&back, i2);
        assert_eq!((x2.error, x2.resid), (XS_RESET, 512));
        let x3 = of(&back, i3);
        assert_eq!((x3.error, x3.resid), (XS_NOERROR, 0));
        {
            let g = core.st.lock();
            assert!(g.done.is_none());
            for (i, s) in g.slots.iter().enumerate() {
                assert!(!s.busy && !s.map.is_held() && s.finished.is_none());
                assert_eq!(
                    g.vqs[VIOSCSI_REQUEST_VQ].vr_index(s.qe),
                    Some(i as u16),
                    "reserved again"
                );
            }
        }
        put_all(back);
        assert_eq!(a.t.interrupt(), 0, "nothing left to complete");

        // The queue works again, the request header naming the slot's head.
        let (xs, i) = xfer(&link, &rw10(READ_10, 9, 1), 10, SCSI_DATA_IN, 512);
        scsi_xs_exec(xs);
        {
            let g = core.st.lock();
            let req: VirtioScsiReqHdr = g.wire.read(i * WIRE_STRIDE);
            assert_eq!({ req.id }, u64::from(g.slots[i].qe));
        }
        device_done(&a, i, res(VIRTIO_SCSI_S_OK, 0, 0, 0));
        assert_eq!(a.t.interrupt(), 1);
        let back = done();
        assert_eq!(back[0].error, XS_NOERROR);
        put_all(back);
    }

    #[test]
    fn each_attach_failure_marks_the_child_failed() {
        let fails = |qsize: u16, set: &dyn Fn(&'static FakeTransport)| {
            let (mem, t, parent, dev, va) = prepare(qsize, 0);
            set(t);
            VIOSCSI.attach(Some(&parent), &dev, &Aux::Typed(&va));
            assert!(t.failed.load(Ordering::Relaxed));
            drop(mem);
        };
        fails(64, &|t| (&t).write_config_4(VIRTIO_SCSI_CONFIG_SEG_MAX, 16));
        assert!(testutil::printf_count("\nMax number of segments 16 too small\n") >= 1);
        fails(64, &|t| t.qsize[1].store(0, Ordering::Relaxed));
        assert!(testutil::printf_count(": failed to allocate virtqueue 1\n") >= 1);
        // Too few descriptors for one direct slot.
        fails(16, &|_| {});
        assert!(testutil::printf_count("bus_dmamem_alloc, size 0, error 22\n") >= 1);
        assert!(testutil::printf_count("\nCan't alloc reqs\n") >= 1);
        fails(64, &|t| t.fail_negotiate.store(true, Ordering::Relaxed));

        // A transport that has a child already: said, and the child not marked failed.
        let (mem, t, parent, dev, va) = prepare(64, 0);
        assert!(t.claim(&parent, IPL_BIO));
        VIOSCSI.attach(Some(&parent), &dev, &Aux::Typed(&va));
        assert!(!t.failed.load(Ordering::Relaxed));
        assert!(testutil::printf_count(": parent already has a child\n") >= 1);
        drop(mem);
    }

    #[test]
    fn the_probe_answers_the_scsi_adapter_only() {
        testutil::install();
        let m = Match::Row(&ROW);
        let mut va = VirtioArgs {
            devid: PCI_PRODUCT_VIRTIO_SCSI,
            nintr: 1,
            transport: fake_transport,
            legacy: 0,
        };
        assert_eq!(VIOSCSI.probe(None, &m, &Aux::Typed(&va)), 1);
        va.devid = 2;
        assert_eq!(VIOSCSI.probe(None, &m, &Aux::Typed(&va)), 0);
        assert_eq!(VIOSCSI.name(), b"vioscsi");
        assert_eq!(VIOSCSI.mode(), CD_COCOVM);
        assert_eq!(VIOSCSI_VQ_NAMES, ["control", "event", "request"]);
    }
}
/* </TESTS> */
