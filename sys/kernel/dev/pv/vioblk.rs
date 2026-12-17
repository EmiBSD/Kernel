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
 * Copyright (c) 2012 Stefan Fritsch.
 * Copyright (c) 2010 Minoura Makoto.
 * Copyright (c) 1998, 2001 Manuel Bouyer.
 * All rights reserved.
 *
 * This code is based in part on the NetBSD ld_virtio driver and the
 * OpenBSD vdsk driver.
 *
 * Redistribution and use in source and binary forms, with or without
 * modification, are permitted provided that the following conditions
 * are met:
 * 1. Redistributions of source code must retain the above copyright
 *	notice, this list of conditions and the following disclaimer.
 * 2. Redistributions in binary form must reproduce the above copyright
 *	notice, this list of conditions and the following disclaimer in the
 *	documentation and/or other materials provided with the distribution.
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

/*
 * Copyright (c) 2009, 2011 Mark Kettenis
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
//! `vioblk(4)` in the kernel: the virtio block device (`vioblk* at virtio?`), presented to
//! the system as a SCSI adapter with one disk.
//!
//! Upstream: sys/dev/pv/vioblk.c @ 3ce1f3f79392
//! LZ: sys/dev/pv/vioblk.rs@e8249449d905
//!
//! One virtqueue carries the requests. Each request slot owns a block of [`ALLOC_SEGS`]
//! descriptors reserved at attach (or one indirect slot), its header and status byte in the
//! device's one wire buffer, and a map for the payload; the free slots are the adapter's
//! `scsi_iopool`, so the SCSI midlayer only issues a command once its slot exists. A
//! command turns READ/WRITE (6, 10, 12, 16) into `VIRTIO_BLK_T_IN`/`OUT` requests and
//! SYNCHRONIZE CACHE into `VIRTIO_BLK_T_FLUSH`, and answers INQUIRY, READ CAPACITY (10,
//! 16), TEST UNIT READY, START STOP and PREVENT ALLOW itself; the queue's interrupt
//! completes the requests the device has used. With `SCSI_POLL` the command polls the
//! interrupt handler for up to 15 seconds and resets the device when it times out.
//!
//! ## Deviations
//! - U13 (the user's decision of 2026-11-28): one `DmaBuf::alloc` (the wire buffer) stands
//!   for the C's `bus_dmamem_alloc` and `bus_dmamem_map` of the request slots and for each
//!   slot's `vr_cmdsts` map (create and load), so "DMA memory map failed", "cmd dmamap
//!   creation failed" and "command dmamap load failed" are gone: "DMA memory allocation
//!   failed, size %d, error %d" is printed for any of them, its size the wire's
//!   (`nreqs * 32`, where the C's is `nreqs * sizeof(struct virtio_blk_req)`). The slots'
//!   kernel half (an array the device never sees) is kernel memory taken without failing.
//!   The other messages of `vioblk_alloc_reqs` keep their text and their return (`return i`
//!   for a reservation or contiguity failure; 0 slots for a payload map's).
//! - The poll's timeout (vioblk.c:546-557) is recovered whole: the reset first, then the
//!   requests the device had finished completed with their status and the others aborted
//!   with each payload map unloaded and the slot marked done (the C's `vioblk_reset` does
//!   neither, so a second timeout before the slot's reuse completes the same transfer
//!   again, docs/OPENBSD_BUGS.md); the reinit, then every slot's descriptors reserved
//!   again (the C's `virtio_reinit_start` puts every descriptor back on the free list and
//!   its later `virtio_enqueue_p` writes descriptors the queue may hand out: the kernel's
//!   queue refuses an enqueue on an unreserved slot); the transfers completed only after
//!   `virtio_reinit_end`, so no `scsi_done` starts a command on a queue being rebuilt.
//! - A READ or WRITE whose length comes out 0 (`datalen` 0, or a sector count of 0) goes
//!   out as the header and the status byte alone, its transfer parked in the slot's map.
//!   The C loads the payload map with 0 bytes and enqueues `dm_nsegs` segments; arm64's
//!   `_dmamap_load` (bus_dma.c:290-296) answers `dm_nsegs = 1` with `dm_segs[0]` left from
//!   the map's previous load, so the device is handed the previous transfer's (possibly
//!   freed) buffer to read or write (docs/OPENBSD_BUGS.md).
//!   What the midlayer sees is the C's: each aborted transfer `XS_DRIVER_STUFFUP` with
//!   `resid = datalen`, the "SCSI_POLL timed out" line.
//! - `vioblk_rw_decode` reads the CDB by its length, as the C (not by opcode as
//!   `scsi_cmd_rw_decode`); the load's length is the C's `MIN(xs->datalen, sector_count *
//!   VIRTIO_BLK_SECTOR_SIZE)` with the product in 32 bits, as the C's `u_int32_t` (LZ
//!   widened it to 64).
//! - A READ CAPACITY reply is copied into the midlayer's buffer or a buffer's pages; a
//!   kernel range with data (a crash dump's write, never a READ CAPACITY) is `panic(9)`,
//!   as `scsi_copy_internal_data`'s.
//! - `vioblk_alloc_reqs`'s `DNPRINTF`s of the contiguity walk are gone with the walk
//!   (`Virtqueue::chain_contiguous`); `VIRTIO_DEBUG` is 0, as the C's.
//!
//! ## Redesign
//! - LZ's `VioblkSoftc` was the C's (a `#[repr(C)]` softc of `Cell`s behind an `unsafe impl
//!   Softc`, the parent's softc cast from its header, `sc_child` and
//!   `sb_adapter_softc` cast back, the request slots `#[repr(C)]` in DMA memory with
//!   `vr_xs` and the maps beside the device's bytes, the free list an `SLIST` of raw
//!   pointers handed to the midlayer as `void *` io cookies). Now [`VioblkCore`], a counted
//!   block built whole at attach that the transport's `ChildRef`, the adapter
//!   ([`VioblkAdapter`]), the io source ([`VioblkIo`]) and the node's softc ([`Vioblk`])
//!   hold: the transport, the attach's features, the capacity, and the state in one
//!   `Mutexed` at `IPL_BIO` ([`VioblkState`]: the queue, the wire buffer, the slots, the
//!   free list, `sc_queued`), where the C has `splbio` and `sc_vr_mtx`, now merged.
//! - The device's bytes (`vr_hdr`, `vr_status`) live in one `DmaBuf` at a stride of 32
//!   bytes per slot ([`WIRE_STRIDE`]), read and written as `VirtioBlkReqHdr` and a byte;
//!   the kernel's half of a slot ([`Slot`]) is an array the device never sees. The io is
//!   the slot's index plus one (`ScsiIo(i + 1)`, never 0); the free list is an index LIFO
//!   through `next_free`, O(1) each way as the C's `SLIST` (`docs/COLLECTIONS.md`), its
//!   order the C's (the last slot made is the first handed out).
//! - The transfer is owned by its slot's `XsMap` from the load to the completion (`vr_xs`
//!   with `vr_payload`): a SYNCHRONIZE CACHE is parked there, so every transfer in flight
//!   is in one place, and nothing of it is lent while the device may reach its data. A
//!   completion takes it out under the lock and calls `scsi_done` after the lock is
//!   dropped; a poll waits on the slot's generation (bumped at each completion), the C's
//!   `vr_len == VIOBLK_DONE`, which also tells the slot's reuse from the request polled.
//!   The used entry's slot is the queue's `vr_index` (`qe_vr_index`).
//! - Locks against the C, per read or write: `io_get` and `io_put` one state section each
//!   (the C's `sc_vr_mtx`), `scsi_cmd` one (the C's `splbio`), each completion one more
//!   (the C runs its interrupt at `IPL_BIO` without a lock), a poll step one; the section
//!   raises to `IPL_MPFLOOR` (an `ICC_PMR` write each way under TCG). No allocation,
//!   lookup or walk the C does not make; `benches/dev.rs`'s `vioblk.rw` measures it.
//! - `vioblk_ca`/`vioblk_cd` -> [`VioblkDriver`], a [`Driver`] on the [`Virtio`] bus
//!   ([`VIOBLK`], which `cfdata[]`'s row 5 names with a stub `Cfdriver` of the name);
//!   `vioblk_switch` -> [`VioblkAdapter`]'s `ScsiAdapter` (`scsi_cmd` only, the others the
//!   trait's defaults, as the C's NULLs); `vioblk_req_get`/`put` -> [`VioblkIo`]'s
//!   `IoSource`; `vioblk_vq_done` -> [`VioblkCore`]'s `VirtioChild::vq_intr` (with
//!   `virtio_check_vq`'s test first).

use alloc::boxed::Box;
use core::slice;

use hal::cpu::intr::IPL_BIO;
use hal::dev::dma::{DmaBuf, DmaReq, DmaSync};
use hal::mem::malloc::{M_WAITOK, MArc, MArray};
use hal::mem::pod;
use hal::sync::klock::kernel_assert_locked;
use hal::sync::mutex::Mutexed;
use hal::sync::once::OnceStatic;
use hal::sync::slot::LoanSlot;
use hal::user::bytes_of;
use sysdefs::base::param::PAGE_SIZE;

use crate::assert::kpanic;
use crate::base::prf::printf;
use crate::dev::autoconf::config_found;
use crate::dev::bus_dma::{Dir, MapReq, XsMap};
use crate::dev::device::{
    Aux, CD_COCOVM, DV_DULL, DevRef, Devclass, Driver, Ident, M_DEVBUF, Match, Typed, UnitTable,
};
use crate::dev::pv::vioblkreg::{
    VIRTIO_BLK_CONFIG_CAPACITY, VIRTIO_BLK_CONFIG_SEG_MAX, VIRTIO_BLK_CONFIG_SIZE_MAX,
    VIRTIO_BLK_F_BARRIER, VIRTIO_BLK_F_BLK_SIZE, VIRTIO_BLK_F_CONFIG_WCE, VIRTIO_BLK_F_DISCARD,
    VIRTIO_BLK_F_FLUSH, VIRTIO_BLK_F_GEOMETRY, VIRTIO_BLK_F_LIFETIME, VIRTIO_BLK_F_MQ,
    VIRTIO_BLK_F_RO, VIRTIO_BLK_F_SCSI, VIRTIO_BLK_F_SECURE_ERASE, VIRTIO_BLK_F_SEG_MAX,
    VIRTIO_BLK_F_SIZE_MAX, VIRTIO_BLK_F_TOPOLOGY, VIRTIO_BLK_F_WRITE_ZEROES, VIRTIO_BLK_S_OK,
    VIRTIO_BLK_SECTOR_SIZE, VIRTIO_BLK_T_FLUSH, VIRTIO_BLK_T_IN, VIRTIO_BLK_T_OUT, VirtioBlkReqHdr,
};
use crate::dev::pv::virtio::{
    ChildRef, Features, VIRTIO_DEBUG, Virtio, VirtioArgs, VirtioChild, VirtioFeatureName,
    VirtioTransport, Virtqueue, virtio_attach_finish, virtio_reinit_end, virtio_reinit_start,
    virtio_reset,
};
use crate::dev::pv::virtioreg::{PCI_PRODUCT_VIRTIO_BLOCK, VIRTIO_F_NOTIFY_ON_EMPTY};
use crate::dev::scsi::scsi_all::{
    INQUIRY, MODE_SENSE, MODE_SENSE_BIG, PREVENT_ALLOW, REPORT_LUNS, SI_EVPD, SID_CmdQue,
    SID_SCSI2_ALEN, SID_SCSI2_RESPONSE, START_STOP, ScsiGeneric, ScsiInquiry, ScsiInquiryData,
    ScsiReadCapData, ScsiReadCapData16, T_DIRECT, TEST_UNIT_READY,
};
use crate::dev::scsi::scsi_base::{scsi_copy_internal_data, scsi_done, scsi_iopool_init};
use crate::dev::scsi::scsi_disk::{
    READ_10, READ_12, READ_16, READ_CAPACITY, READ_CAPACITY_16, READ_COMMAND, SRW_TOPADDR,
    SYNCHRONIZE_CACHE, ScsiRw, ScsiRw10, ScsiRw12, ScsiRw16, WRITE_10, WRITE_12, WRITE_16,
    WRITE_COMMAND,
};
use crate::dev::scsi::scsiconf::{
    _2btol, _3btol, _4btol, _8btol, _lto4b, _lto8b, IoSource, SCSI_POLL, SCSI_REV_SPC3,
    SDEV_NO_ADAPTER_TARGET, SDEV_READONLY, ScsiAdapter, ScsiIo, ScsiXfer, ScsibusAttachArgs,
    XS_DRIVER_STUFFUP, XS_NOERROR, XsBox, XsData, scsiprint,
};
use crate::fs::buf::MAXPHYS;
use crate::time::clock::delay;

/// `SEG_MAX`: number of DMA segments for buffers that the device must support.
pub const SEG_MAX: usize = MAXPHYS / PAGE_SIZE + 1;
/// `ALLOC_SEGS`: in the virtqueue, we need space for header and footer, too.
pub const ALLOC_SEGS: usize = SEG_MAX + 2;

/// `sc_driver_features`: what the driver asks of the device.
pub const VIOBLK_DRIVER_FEATURES: u64 = VIRTIO_BLK_F_RO
    | VIRTIO_F_NOTIFY_ON_EMPTY
    | VIRTIO_BLK_F_SIZE_MAX
    | VIRTIO_BLK_F_SEG_MAX
    | VIRTIO_BLK_F_FLUSH;

/// A slot's bytes in the wire buffer: the header (16) and the status byte (1), rounded up.
pub const WIRE_STRIDE: usize = 32;
/// The header's offset in a slot's wire bytes (`vr_hdr`).
const WIRE_HDR: usize = 0;
/// The status byte's offset in a slot's wire bytes (`vr_status`).
const WIRE_STATUS: usize = size_of::<VirtioBlkReqHdr>();

/// The poll's bound: 15 seconds of 1 ms steps.
pub const VIOBLK_POLL_MS: u32 = 15 * 1000;

/// `vioblk_feature_names[]` with `VIRTIO_DEBUG`.
static VIOBLK_FEATURE_NAMES_DEBUG: [VirtioFeatureName; 15] = [
    VirtioFeatureName {
        bit: VIRTIO_BLK_F_BARRIER,
        name: "Barrier",
    },
    VirtioFeatureName {
        bit: VIRTIO_BLK_F_SIZE_MAX,
        name: "SizeMax",
    },
    VirtioFeatureName {
        bit: VIRTIO_BLK_F_SEG_MAX,
        name: "SegMax",
    },
    VirtioFeatureName {
        bit: VIRTIO_BLK_F_GEOMETRY,
        name: "Geometry",
    },
    VirtioFeatureName {
        bit: VIRTIO_BLK_F_RO,
        name: "RO",
    },
    VirtioFeatureName {
        bit: VIRTIO_BLK_F_BLK_SIZE,
        name: "BlkSize",
    },
    VirtioFeatureName {
        bit: VIRTIO_BLK_F_SCSI,
        name: "SCSI",
    },
    VirtioFeatureName {
        bit: VIRTIO_BLK_F_FLUSH,
        name: "Flush",
    },
    VirtioFeatureName {
        bit: VIRTIO_BLK_F_TOPOLOGY,
        name: "Topology",
    },
    VirtioFeatureName {
        bit: VIRTIO_BLK_F_CONFIG_WCE,
        name: "ConfigWCE",
    },
    VirtioFeatureName {
        bit: VIRTIO_BLK_F_MQ,
        name: "MQ",
    },
    VirtioFeatureName {
        bit: VIRTIO_BLK_F_DISCARD,
        name: "Discard",
    },
    VirtioFeatureName {
        bit: VIRTIO_BLK_F_WRITE_ZEROES,
        name: "Write0s",
    },
    VirtioFeatureName {
        bit: VIRTIO_BLK_F_LIFETIME,
        name: "Lifetime",
    },
    VirtioFeatureName {
        bit: VIRTIO_BLK_F_SECURE_ERASE,
        name: "SecErase",
    },
];

/// The device's softc: the core the attach builds (none when the attach failed before it).
pub struct Vioblk {
    /// The state the attach built.
    core: OnceStatic<MArc<VioblkCore>>,
}

/// `struct vioblk_softc` but `sc_dev`: what the attach builds whole, which the transport's
/// interrupt, the adapter, the io pool and the node share.
pub struct VioblkCore {
    /// `sc_virtio`: the transport.
    t: Box<dyn VirtioTransport>,
    /// The features the attach negotiated (`virtio_has_feature`'s answers; a reinit asks
    /// the same of the same device).
    feat: Features,
    /// `sc_capacity`: in 512-byte sectors.
    capacity: u64,
    /// `sc_notify_on_empty`.
    notify_on_empty: bool,
    /// `sc_dev.dv_xname`, for the messages.
    xname: [u8; 16],
    /// \[`IPL_BIO`\] the queue, the slots and their free list (the C's `splbio` and
    /// `sc_vr_mtx`).
    st: Mutexed<VioblkState>,
}

/// What the commands, the interrupt and the io pool change: `sc_vq`, `sc_reqs`,
/// `sc_freelist`, `sc_queued`.
pub struct VioblkState {
    /// `sc_vq[0]`: "I/O request".
    vq: Virtqueue,
    /// The slots' device bytes, [`WIRE_STRIDE`] each: the header, then the status byte.
    wire: DmaBuf,
    /// `sc_reqs`, `sc_nreqs` long: the kernel's half of each slot.
    slots: MArray<Slot>,
    /// `sc_freelist`'s head.
    free: Option<u16>,
    /// `sc_queued`: requests sent since the attach (never lowered, as the C's).
    queued: u32,
    /// The timeout's finished slots, first and last, completed after the reinit.
    done: Option<(u16, u16)>,
}

/// `struct virtio_blk_req` but the device's bytes: one request slot.
struct Slot {
    /// `vr_qe_index`: the head of the slot's reserved descriptors.
    qe: u16,
    /// `vr_payload` with `vr_xs`: the transfer in flight, its data loaded (a READ or a
    /// WRITE) or parked (a SYNCHRONIZE CACHE).
    map: XsMap,
    /// `vr_hdr.type`: `VIRTIO_BLK_T_*` of the request in flight.
    op: u32,
    /// `vr_len`: the payload's length in flight.
    len: usize,
    /// `vr_len != VIOBLK_DONE`: a request is in flight.
    busy: bool,
    /// Bumped at each completion: what a poll waits for.
    generation: u32,
    /// `vr_list`: the next free slot.
    next_free: Option<u16>,
    /// The timeout's verdict while the slot waits on `done`: the device's `OK` or not.
    finished: Option<bool>,
    /// The next slot on `done`.
    next_done: Option<u16>,
}

/// A request taken out of its slot, its `scsi_done` to come with the lock dropped.
struct Finished {
    /// `vr_xs`.
    xs: XsBox,
    /// `vr_status == VIRTIO_BLK_S_OK`.
    ok: bool,
    /// `vr_len`.
    len: usize,
}

impl VioblkCore {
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

    /// `vioblk_scsi_cmd` from the decode on: the request put on the queue, or the
    /// transfer finished at once when its data cannot be loaded; then the C's inline
    /// `virtio_check_vq`, or the poll and, past its bound, the reset.
    fn scsi_cmd(&self, xs: XsBox) {
        kernel_assert_locked();
        let opcode = xs.cmd.opcode;
        let (operation, isread) = match vioblk_scsi_op(opcode, self.feat.has(VIRTIO_BLK_F_FLUSH)) {
            VioblkCmd::Request { operation, isread } => (operation, isread),
            VioblkCmd::Inquiry => return vioblk_scsi_inq(xs),
            VioblkCmd::Capacity => {
                let rcd = vioblk_read_cap_data(self.capacity);
                return vioblk_scsi_capacity(xs, bytes_of(slice::from_ref(&rcd)));
            }
            VioblkCmd::Capacity16 => {
                let rcd = vioblk_read_cap_data_16(self.capacity);
                return vioblk_scsi_capacity(xs, bytes_of(slice::from_ref(&rcd)));
            }
            VioblkCmd::Done(error) => return vioblk_scsi_done(xs, error),
            VioblkCmd::Unknown => {
                printf(format_args!("vioblk_scsi_cmd cmd 0x{opcode:02x}\n"));
                return vioblk_scsi_done(xs, XS_DRIVER_STUFFUP);
            }
        };

        // READ/WRITE/SYNCHRONIZE commands.
        let (lba, sector_count) = vioblk_rw_decode(&xs.cmd, xs.cmdlen);
        let poll = xs.flags & SCSI_POLL != 0;
        let Some((i, generation, queued)) = self.submit(xs, operation, isread, lba, sector_count)
        else {
            return;
        };

        if !poll {
            // check if some xfers are done:
            if queued > 1 {
                let _ = self.vq_intr(0);
            }
            return;
        }

        if !self.poll_done(i, generation, VIOBLK_POLL_MS) {
            printf(format_args!("vioblk_scsi_cmd: SCSI_POLL timed out\n"));
            self.reset(i, generation);
        }
    }

    /// The queue half of `vioblk_scsi_cmd`, under the state lock: the payload loaded (or
    /// the transfer parked for a flush), the reservation trimmed, the header written, the
    /// syncs and the descriptors in the C's order, the device notified. The slot, its
    /// generation at the send and `sc_queued`; `None` when the load failed and the
    /// transfer was finished with `XS_DRIVER_STUFFUP`.
    fn submit(
        &self,
        xs: XsBox,
        operation: u32,
        isread: bool,
        lba: u64,
        sector_count: u32,
    ) -> Option<(usize, u32, u32)> {
        let mut g = self.st.lock();
        let st = &mut *g;
        let i = self.index(xs.io, st.slots.len());
        let slot = &mut st.slots[i];
        let qe = slot.qe;
        let len = if operation == VIRTIO_BLK_T_FLUSH {
            slot.map.park(xs);
            0
        } else {
            let want = sector_count.wrapping_mul(VIRTIO_BLK_SECTOR_SIZE) as usize;
            let len = xs.datalen.min(want);
            let dir = if isread {
                Dir::FromDevice
            } else {
                Dir::ToDevice
            };
            if len == 0 {
                // No bytes to move: the header and the status byte alone. The C loads
                // the map anyway, and arm64's `_dmamap_load` of 0 bytes answers one stale
                // segment that goes to the device (docs/OPENBSD_BUGS.md, the deviations).
                slot.map.park(xs);
            } else if let Err((xs, e)) = slot.map.load(xs, len, dir) {
                drop(g);
                printf(format_args!(
                    "vioblk_scsi_cmd: bus_dmamap_load: {}",
                    e as i32
                ));
                // out_done:
                vioblk_scsi_done(xs, XS_DRIVER_STUFFUP);
                return None;
            }
            len
        };
        let nsegs = slot.map.segs().len() + 2;

        // Adjust reservation to the number needed, or virtio gets upset. Note that it may
        // trim UP if 'xs' is being recycled w/o getting a new reservation!
        st.vq.enqueue_trim(qe, nsegs);

        slot.op = operation;
        slot.len = len;
        slot.busy = true;
        let hdr = i * WIRE_STRIDE + WIRE_HDR;
        let status = i * WIRE_STRIDE + WIRE_STATUS;
        st.wire.write(
            hdr,
            VirtioBlkReqHdr {
                r#type: operation,
                ioprio: 0,
                sector: lba,
            },
        );

        st.wire
            .sync(hdr, size_of::<VirtioBlkReqHdr>(), DmaSync::PREWRITE);
        if operation != VIRTIO_BLK_T_FLUSH {
            slot.map.sync(if isread {
                DmaSync::PREREAD
            } else {
                DmaSync::PREWRITE
            });
        }
        st.wire.sync(status, size_of::<u8>(), DmaSync::PREREAD);

        let seg = st.wire.seg();
        st.vq.enqueue_p(
            qe,
            seg,
            hdr as u64,
            size_of::<VirtioBlkReqHdr>() as u32,
            true,
        );
        if !slot.map.segs().is_empty() {
            st.vq.enqueue(qe, slot.map.segs(), !isread);
        }
        st.vq
            .enqueue_p(qe, seg, status as u64, size_of::<u8>() as u32, false);
        st.vq.enqueue_commit(&*self.t, Some(qe), true);
        st.queued = st.queued.wrapping_add(1);
        Some((i, slot.generation, st.queued))
    }

    /// The `SCSI_POLL` loop: up to `ms` steps of the transport's interrupt handler, a
    /// millisecond apart, until slot `i` has completed since `generation`; whether it did
    /// (looked at once more after the last step).
    ///
    /// The C holds `splbio` from the send through the poll (vioblk.c:484), so only
    /// `virtio_poll_intr` can complete the request, and it counts the request done when
    /// that call found work. Here no `spl` is held across the `delay`: the queue's
    /// interrupt may run on this CPU between two steps and complete the request itself,
    /// after which `poll_intr` finds nothing; so the slot's generation is read after every
    /// step, whatever `poll_intr` returned, as vioscsi's poll does.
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

    /// `vioblk_reset` with the reinit after it (vioblk.c:546-557), unless slot `i` completed
    /// since `generation` (the interrupt took it after the poll's last look): the device
    /// reset to stop its DMA, the requests it finished taken with their status, the others
    /// aborted, the queue initialised again and every slot's descriptors reserved again,
    /// the device activated, and only then each transfer completed (the module's
    /// deviations).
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
            if st.vq.check() {
                while let Ok((qe, _)) = st.vq.dequeue() {
                    if let Some(i) = st.vq.vr_index(qe).map(usize::from)
                        && st.slots[i].busy
                        && st.slots[i].finished.is_none()
                    {
                        let (xs, ok) = st.retire(i);
                        st.hold(i, xs, ok);
                    }
                }
            }

            // abort all remaining requests
            for i in 0..st.slots.len() {
                if !st.slots[i].busy || st.slots[i].finished.is_some() {
                    continue;
                }
                let Some(xs) = st.slots[i].map.unload() else {
                    kpanic(format_args!(
                        "{}: request slot {i} in flight without a transfer",
                        self.xname()
                    ));
                };
                st.hold(i, xs, false);
            }

            let _ = virtio_reinit_start(&*self.t, VIOBLK_DRIVER_FEATURES, &mut [&mut st.vq]);
            for i in 0..st.slots.len() {
                match vq_reserve(&mut st.vq, i) {
                    Some(qe) => st.slots[i].qe = qe,
                    None => kpanic(format_args!(
                        "{}: request slot {i} cannot be reserved again",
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
            vioblk_vq_done1(f);
        }
    }
}

impl VioblkState {
    /// `vioblk_vq_done1`'s syncs and reads, in the C's order, for slot `i` the device is
    /// done with: the header, the payload (unloaded), then the status byte; the transfer
    /// and whether the status is `VIRTIO_BLK_S_OK`.
    fn retire(&mut self, i: usize) -> (XsBox, bool) {
        let hdr = i * WIRE_STRIDE + WIRE_HDR;
        let status = i * WIRE_STRIDE + WIRE_STATUS;
        let slot = &mut self.slots[i];
        self.wire
            .sync(hdr, size_of::<VirtioBlkReqHdr>(), DmaSync::POSTWRITE);
        if slot.op != VIRTIO_BLK_T_FLUSH {
            slot.map.sync(if slot.op == VIRTIO_BLK_T_IN {
                DmaSync::POSTREAD
            } else {
                DmaSync::POSTWRITE
            });
        }
        let Some(xs) = slot.map.unload() else {
            kpanic(format_args!("vioblk: request slot {i} without a transfer"));
        };
        self.wire.sync(status, size_of::<u8>(), DmaSync::POSTREAD);
        (xs, self.wire.read::<u8>(status) == VIRTIO_BLK_S_OK)
    }

    /// The used entry at descriptor `qe` completed: its slot's transfer taken out, the
    /// slot marked done; `None` for an entry no slot of this driver stands for.
    fn take_used(&mut self, qe: u16) -> Option<Finished> {
        let i = usize::from(self.vq.vr_index(qe)?);
        if !self.slots[i].busy {
            kpanic(format_args!("vioblk: request slot {i} used while done"));
        }
        let (xs, ok) = self.retire(i);
        let slot = &mut self.slots[i];
        slot.busy = false;
        slot.generation = slot.generation.wrapping_add(1);
        Some(Finished {
            xs,
            ok,
            len: slot.len,
        })
    }

    /// The timeout's verdict on slot `i`: its transfer parked again, the slot appended to
    /// `done` until the reinit is over.
    fn hold(&mut self, i: usize, xs: XsBox, ok: bool) {
        let slot = &mut self.slots[i];
        slot.map.park(xs);
        slot.finished = Some(ok);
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
        let ok = slot.finished.take().unwrap_or(false);
        let Some(xs) = slot.map.unload() else {
            kpanic(format_args!(
                "vioblk: request slot {i} done without a transfer"
            ));
        };
        slot.busy = false;
        slot.generation = slot.generation.wrapping_add(1);
        Some(Finished {
            xs,
            ok,
            len: slot.len,
        })
    }
}

/// What `vioblk_scsi_cmd` does with a CDB, by opcode.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum VioblkCmd {
    /// A request on the queue: its `VIRTIO_BLK_T_*` type and whether it reads.
    Request {
        /// `operation`.
        operation: u32,
        /// `isread`.
        isread: bool,
    },
    /// INQUIRY: `vioblk_scsi_inq`.
    Inquiry,
    /// READ CAPACITY (10): `vioblk_scsi_capacity`.
    Capacity,
    /// READ CAPACITY (16): `vioblk_scsi_capacity16`.
    Capacity16,
    /// Finished at once with this `XS_*` error.
    Done(i32),
    /// An opcode the driver does not know: reported, then `XS_DRIVER_STUFFUP`.
    Unknown,
}

/// `vioblk_switch`: the adapter the attach hands its `scsibus`; `scsi_cmd` only.
pub struct VioblkAdapter(MArc<VioblkCore>);

/// `vioblk_req_get`/`vioblk_req_put` with their cookie: the adapter's io pool's source.
pub struct VioblkIo(MArc<VioblkCore>);

/// `vioblk_ca` with `vioblk_cd`'s constants.
pub struct VioblkDriver;

/// The driver `cfdata[]`'s `vioblk* at virtio?` row names (`Cfdata::native`).
pub static VIOBLK: Typed<VioblkDriver> = Typed::NEW;

/// `vioblk_cd`'s `cd_devs`.
static VIOBLK_UNITS: UnitTable = UnitTable::new();

/// `vioblk_feature_names`: the table `virtio_negotiate_features` is given, empty unless
/// `VIRTIO_DEBUG`.
fn vioblk_feature_names() -> &'static [VirtioFeatureName] {
    if VIRTIO_DEBUG > 0 {
        &VIOBLK_FEATURE_NAMES_DEBUG
    } else {
        &[]
    }
}

/// `vioblk_match`: the virtio block device; 0 for any other.
pub fn vioblk_match(va: &VirtioArgs) -> i32 {
    i32::from(va.devid == PCI_PRODUCT_VIRTIO_BLOCK)
}

/// `vioblk_attach`: the device made ready ([`vioblk_attach_virtio`]), then the `scsibus`
/// attached with the adapter and its io pool.
pub fn vioblk_attach(parent: &DevRef, dev: &DevRef, sc: &Vioblk, va: &VirtioArgs) {
    let Some((core, nreqs)) = vioblk_attach_virtio(parent, dev, sc, va) else {
        return;
    };
    let saa = vioblk_saa(&core, nreqs, core.feat.has(VIRTIO_BLK_F_RO));
    let _ = config_found(dev, &Aux::Typed(&saa), Some(&scsiprint));
}

/// `vioblk_attach` up to its `config_found`: claim the device, negotiate, the limits the
/// device announces checked, the capacity read, the queue and the request slots made,
/// `virtio_attach_finish`; the core and its slot count. Each failure marks the child failed
/// after the C's message.
fn vioblk_attach_virtio(
    parent: &DevRef,
    dev: &DevRef,
    sc: &Vioblk,
    va: &VirtioArgs,
) -> Option<(MArc<VioblkCore>, usize)> {
    let t = (va.transport)(parent);
    if !t.claim(dev, IPL_BIO) {
        kpanic(format_args!("already attached to something else"));
    }

    // err: the child marked failed; what was made goes with its drop.
    let Ok(f) = t.negotiate_features(VIOBLK_DRIVER_FEATURES, Some(vioblk_feature_names())) else {
        t.child_failed();
        return None;
    };

    if f.has(VIRTIO_BLK_F_SIZE_MAX) {
        let size_max = t.read_config_4(VIRTIO_BLK_CONFIG_SIZE_MAX);
        if (size_max as usize) < PAGE_SIZE {
            printf(format_args!("\nMax segment size {size_max} too low\n"));
            t.child_failed();
            return None;
        }
    }

    if f.has(VIRTIO_BLK_F_SEG_MAX) {
        let seg_max = t.read_config_4(VIRTIO_BLK_CONFIG_SEG_MAX);
        if (seg_max as usize) < SEG_MAX {
            printf(format_args!(
                "\nMax number of segments {} too small\n",
                seg_max as i32
            ));
            t.child_failed();
            return None;
        }
    }

    let capacity = t.read_config_8(VIRTIO_BLK_CONFIG_CAPACITY);

    let Ok(mut vq) = Virtqueue::alloc(&*t, &f, 0, ALLOC_SEGS, "I/O request") else {
        printf(format_args!("\nCan't alloc virtqueue\n"));
        t.child_failed();
        return None;
    };
    let qsize = vq.num();

    let notify_on_empty = f.has(VIRTIO_F_NOTIFY_ON_EMPTY);
    if notify_on_empty {
        vq.stop_intr();
    }

    let Some((wire, slots)) = vioblk_alloc_reqs(&*t, &mut vq) else {
        printf(format_args!("\nCan't alloc reqs\n"));
        t.child_failed();
        return None;
    };
    let nreqs = slots.len();
    if VIRTIO_DEBUG >= 1 {
        printf(format_args!("vioblk_attach: qsize: {qsize}\n"));
    }
    printf(format_args!("\n"));

    let queue = vq.setup();
    let st = VioblkState {
        vq,
        wire,
        // The last slot made heads the free list, as the C's SLIST_INSERT_HEAD leaves it.
        free: nreqs.checked_sub(1).map(|i| i as u16),
        slots,
        queued: 0,
        done: None,
    };
    let Some(core) = MArc::new(
        M_DEVBUF,
        M_WAITOK,
        VioblkCore {
            t,
            feat: f,
            capacity,
            notify_on_empty,
            xname: *dev.xname_bytes(),
            st: Mutexed::new(IPL_BIO, st),
        },
    ) else {
        kpanic(format_args!(
            "vioblk_attach: allocation of the softc failed"
        ));
    };
    let _ = sc.core.set(core.clone());

    if virtio_attach_finish(&*core.t, va, ChildRef::of(&core, dev), &[queue]).is_err() {
        core.t.child_failed();
        return None;
    }

    Some((core, nreqs))
}

/// The attach's `struct scsibus_attach_args` (vioblk.c:242-254): the adapter and its io
/// pool over `core`, one target with one lun, no adapter target, `nreqs` openings,
/// `SDEV_READONLY` for a read-only device.
fn vioblk_saa(core: &MArc<VioblkCore>, nreqs: usize, readonly: bool) -> ScsibusAttachArgs {
    let Some(pool) = scsi_iopool_init(Some(Box::new(VioblkIo(core.clone()))), M_WAITOK) else {
        kpanic(format_args!(
            "vioblk_attach: allocation of the io pool failed"
        ));
    };
    ScsibusAttachArgs {
        saa_adapter: LoanSlot::new(Some(Box::new(VioblkAdapter(core.clone())))),
        saa_pool: Some(pool),
        saa_wwpn: 0,
        saa_wwnn: 0,
        saa_quirks: 0,
        saa_flags: if readonly { SDEV_READONLY } else { 0 },
        // At most the queue size (a power of two of at most 32768), as in C.
        saa_openings: nreqs as u16,
        saa_adapter_target: SDEV_NO_ADAPTER_TARGET,
        saa_adapter_buswidth: 1,
        saa_luns: 1,
    }
}

impl IoSource for VioblkIo {
    /// `vioblk_req_get`: a free slot for the SCSI layer to start an I/O on (its
    /// descriptors reserved for the largest I/O; `vioblk_scsi_cmd` trims them).
    fn io_get(&self) -> Option<ScsiIo> {
        kernel_assert_locked();
        let i = {
            let mut g = self.0.st.lock();
            let st = &mut *g;
            let i = st.free?;
            st.free = st.slots[usize::from(i)].next_free;
            usize::from(i)
        };
        if VIRTIO_DEBUG >= 2 {
            printf(format_args!("vioblk_req_get: {i}\n"));
        }
        Some(ScsiIo(i + 1))
    }

    /// `vioblk_req_put`: the slot back on the free list.
    fn io_put(&self, io: ScsiIo) {
        kernel_assert_locked();
        let mut g = self.0.st.lock();
        let st = &mut *g;
        let i = self.0.index(Some(io), st.slots.len());
        if VIRTIO_DEBUG >= 2 {
            printf(format_args!("vioblk_req_put: {i}\n"));
        }
        // Do *NOT* call virtio_dequeue_commit()!
        //
        // Descriptors are permanently associated with the vioscsi_req and should not be
        // placed on the free list!
        st.slots[i].next_free = st.free;
        st.free = Some(i as u16);
    }
}

impl VirtioChild for VioblkCore {
    /// `virtio_check_vq` of the queue, then `vioblk_vq_done`: every request the device has
    /// used completed, each `scsi_done` with the lock dropped.
    fn vq_intr(&self, _index: usize) -> i32 {
        let mut g = self.st.lock();
        if !g.vq.check() {
            return 0;
        }

        // vioblk_vq_done
        let mut ret = 0;
        if !self.notify_on_empty {
            g.vq.stop_intr();
        }
        loop {
            let qe = if let Ok((qe, _len)) = g.vq.dequeue() {
                qe
            } else {
                if self.notify_on_empty {
                    break;
                }
                let _ = g.vq.start_intr();
                match g.vq.dequeue() {
                    Ok((qe, _len)) => qe,
                    Err(_) => break,
                }
            };
            ret = 1;
            let Some(f) = g.take_used(qe) else {
                continue;
            };
            drop(g);
            vioblk_vq_done1(f);
            g = self.st.lock();
        }
        ret
    }
}

/// `vioblk_vq_done1` once the slot is done: the transfer's result from the status byte,
/// then `scsi_done`.
fn vioblk_vq_done1(f: Finished) {
    let mut xs = f.xs;
    if f.ok {
        xs.error = XS_NOERROR;
        xs.resid = xs.datalen.saturating_sub(f.len);
    } else {
        if VIRTIO_DEBUG >= 1 {
            printf(format_args!("vioblk_vq_done1: EIO\n"));
        }
        xs.error = XS_DRIVER_STUFFUP;
        xs.resid = xs.datalen;
    }
    scsi_done(xs);
}

/// The opcode dispatch of `vioblk_scsi_cmd`: what to do with a command, given whether the
/// device negotiated `VIRTIO_BLK_F_FLUSH`.
pub fn vioblk_scsi_op(opcode: u8, has_flush: bool) -> VioblkCmd {
    match opcode {
        READ_COMMAND | READ_10 | READ_12 | READ_16 => VioblkCmd::Request {
            operation: VIRTIO_BLK_T_IN,
            isread: true,
        },
        WRITE_COMMAND | WRITE_10 | WRITE_12 | WRITE_16 => VioblkCmd::Request {
            operation: VIRTIO_BLK_T_OUT,
            isread: false,
        },

        SYNCHRONIZE_CACHE => {
            if has_flush {
                VioblkCmd::Request {
                    operation: VIRTIO_BLK_T_FLUSH,
                    isread: false,
                }
            } else {
                VioblkCmd::Done(XS_NOERROR)
            }
        }

        INQUIRY => VioblkCmd::Inquiry,
        READ_CAPACITY => VioblkCmd::Capacity,
        READ_CAPACITY_16 => VioblkCmd::Capacity16,

        TEST_UNIT_READY | START_STOP | PREVENT_ALLOW => VioblkCmd::Done(XS_NOERROR),

        MODE_SENSE | MODE_SENSE_BIG | REPORT_LUNS => VioblkCmd::Done(XS_DRIVER_STUFFUP),
        _ => VioblkCmd::Unknown,
    }
}

/// The CDB decoding of `vioblk_scsi_cmd`: `(lba, sector_count)` of a READ/WRITE/SYNCHRONIZE
/// command by its length (`(0, 0)` for another length). SYNCHRONIZE CACHE has the same
/// layout as the 10-byte READ/WRITE commands.
pub fn vioblk_rw_decode(cmd: &ScsiGeneric, cmdlen: usize) -> (u64, u32) {
    let bytes = bytes_of(slice::from_ref(cmd));
    let decoded = match cmdlen {
        6 => pod::at::<ScsiRw>(bytes, 0).map(|rw| {
            let lba = _3btol(&rw.addr) & ((u32::from(SRW_TOPADDR) << 16) | 0xffff);
            let sector_count = if rw.length != 0 {
                u32::from(rw.length)
            } else {
                0x100
            };
            (u64::from(lba), sector_count)
        }),
        10 => pod::at::<ScsiRw10>(bytes, 0)
            .map(|rw10| (u64::from(_4btol(&rw10.addr)), _2btol(&rw10.length))),
        12 => pod::at::<ScsiRw12>(bytes, 0)
            .map(|rw12| (u64::from(_4btol(&rw12.addr)), _4btol(&rw12.length))),
        16 => pod::at::<ScsiRw16>(bytes, 0).map(|rw16| (_8btol(&rw16.addr), _4btol(&rw16.length))),
        _ => None,
    };
    decoded.unwrap_or((0, 0))
}

impl ScsiAdapter for VioblkAdapter {
    /// `vioblk_scsi_cmd`.
    fn scsi_cmd(&self, xs: XsBox) {
        self.0.scsi_cmd(xs);
    }
}

/// The INQUIRY reply of `vioblk_scsi_inq`: a SPC-3 direct access device, "VirtIO" "Block
/// Device".
pub fn vioblk_inquiry_data() -> ScsiInquiryData {
    let mut inqd = ScsiInquiryData::new();

    inqd.device = T_DIRECT;
    inqd.version = SCSI_REV_SPC3;
    inqd.response_format = SID_SCSI2_RESPONSE;
    inqd.additional_length = SID_SCSI2_ALEN as u8;
    inqd.flags |= SID_CmdQue;
    inqd.vendor.copy_from_slice(b"VirtIO  ");
    inqd.product.copy_from_slice(b"Block Device    ");
    inqd
}

/// `vioblk_scsi_inq`: answers INQUIRY (not the vital product data pages).
fn vioblk_scsi_inq(mut xs: XsBox) {
    if xs.cmd_as::<ScsiInquiry>().flags & SI_EVPD != 0 {
        vioblk_scsi_done(xs, XS_DRIVER_STUFFUP);
        return;
    }

    let inqd = vioblk_inquiry_data();

    scsi_copy_internal_data(&mut xs, bytes_of(slice::from_ref(&inqd)));

    vioblk_scsi_done(xs, XS_NOERROR);
}

/// The READ CAPACITY (10) reply for a disk of `capacity` sectors: the last LBA (at most
/// `0xffffffff`) and the 512-byte block length.
pub fn vioblk_read_cap_data(capacity: u64) -> ScsiReadCapData {
    let mut rcd = ScsiReadCapData::default();

    let capacity = capacity.wrapping_sub(1).min(0xffff_ffff);

    _lto4b(capacity as u32, &mut rcd.addr);
    _lto4b(VIRTIO_BLK_SECTOR_SIZE, &mut rcd.length);
    rcd
}

/// The READ CAPACITY (16) reply for a disk of `capacity` sectors.
pub fn vioblk_read_cap_data_16(capacity: u64) -> ScsiReadCapData16 {
    let mut rcd = ScsiReadCapData16::default();

    _lto8b(capacity.wrapping_sub(1), &mut rcd.addr);
    _lto4b(VIRTIO_BLK_SECTOR_SIZE, &mut rcd.length);
    rcd
}

/// `vioblk_scsi_capacity` and `vioblk_scsi_capacity16` once the reply is built:
/// `bcopy(&rcd, xs->data, MIN(sizeof(rcd), xs->datalen))` (no `resid` change, as the C),
/// then `XS_NOERROR`.
fn vioblk_scsi_capacity(mut xs: XsBox, reply: &[u8]) {
    vioblk_copy_reply(&mut xs, reply);
    vioblk_scsi_done(xs, XS_NOERROR);
}

/// `bcopy(reply, xs->data, MIN(sizeof(reply), xs->datalen))`: into the midlayer's buffer or
/// the buffer's pages (the module's deviations).
fn vioblk_copy_reply(xs: &mut ScsiXfer, reply: &[u8]) {
    let datalen = xs.datalen;
    let dst: Option<&mut [u8]> = match &mut xs.data {
        XsData::Owned(a) => {
            let n = datalen.min(a.len());
            a.get_mut(..n)
        }
        XsData::Buf => xs.bp.as_mut().map(|bp| {
            let d = bp.data();
            let n = datalen.min(d.len());
            &mut d[..n]
        }),
        XsData::None | XsData::Range { .. } => None,
    };
    match dst {
        Some(dst) => {
            let n = reply.len().min(dst.len());
            dst[..n].copy_from_slice(&reply[..n]);
        }
        None if datalen == 0 => {}
        None => kpanic(format_args!(
            "vioblk: no bytes to copy a reply into for datalen {datalen}"
        )),
    }
}

/// `vioblk_scsi_done`: finishes `xs` with `error` (`XS_*`).
fn vioblk_scsi_done(mut xs: XsBox, error: i32) {
    xs.error = error;
    scsi_done(xs);
}

/// `vioblk_alloc_reqs`: the slots (one per [`ALLOC_SEGS`] descriptors, or one per
/// descriptor with indirect descriptors), each with its descriptors reserved and its
/// payload map; the wire buffer and the slots, `None` where the C returns 0 (its messages;
/// the module's deviations). Fewer slots than asked when a reservation fails, as the C's
/// `return i`.
fn vioblk_alloc_reqs(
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
                "DMA memory allocation failed, size {allocsize}, error {}\n",
                e as i32
            ));
            // err_none:
            return None;
        }
    };
    let Some(mut made) = MArray::new(M_DEVBUF, M_WAITOK, nreqs, |_| None::<Slot>) else {
        kpanic(format_args!(
            "vioblk_alloc_reqs: allocation of the slots failed"
        ));
    };

    let payload = MapReq {
        size: MAXPHYS,
        nsegments: SEG_MAX,
        maxsegsz: MAXPHYS,
        boundary: 0,
        nowait: true,
        allocnow: true,
        dma64: true,
    };
    let mut st_free = None;
    let mut n = nreqs;
    for i in 0..nreqs {
        // Assign descriptors and create the DMA maps for each allocated request.
        let Some(qe) = vq_reserve(vq, i) else {
            n = i;
            break;
        };
        let map = match XsMap::create(t.dma_maps(), &payload) {
            Ok(map) => map,
            Err(e) => {
                printf(format_args!(
                    "payload dmamap creation failed, err {}\n",
                    e as i32
                ));
                // err_reqs: the maps made go with `made`.
                return None;
            }
        };
        made[i] = Some(Slot {
            qe,
            map,
            op: 0,
            len: 0,
            busy: false,
            generation: 0,
            next_free: st_free,
            finished: None,
            next_done: None,
        });
        st_free = Some(i as u16);
    }
    if n == 0 {
        return None;
    }
    let Some(slots) = MArray::new(M_DEVBUF, M_WAITOK, n, |i| match made[i].take() {
        Some(slot) => slot,
        None => kpanic(format_args!("vioblk_alloc_reqs: slot {i} missing")),
    }) else {
        kpanic(format_args!(
            "vioblk_alloc_reqs: allocation of the slots failed"
        ));
    };
    Some((wire, slots))
}

/// The descriptors of slot `i` reserved on the queue (`virtio_enqueue_prep`,
/// `virtio_enqueue_reserve` of [`ALLOC_SEGS`], the C's contiguity check, then
/// `qe_vr_index`): the head, `None` where the C's `vioblk_alloc_reqs` returns `i`. The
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

impl Driver for VioblkDriver {
    const NAME: &'static [u8] = b"vioblk";
    const CLASS: Devclass = DV_DULL;
    const MODE: i32 = CD_COCOVM;
    type Bus = Virtio;
    type Softc = Vioblk;
    fn units() -> &'static UnitTable {
        &VIOBLK_UNITS
    }
    fn softc(_id: &Ident<'_>) -> Vioblk {
        Vioblk {
            core: OnceStatic::new(),
        }
    }
    fn probe(_parent: Option<&DevRef>, _m: &Match, va: &VirtioArgs) -> i32 {
        vioblk_match(va)
    }
    fn attach(parent: Option<&DevRef>, dev: &DevRef, sc: &Vioblk, va: &VirtioArgs) {
        let Some(parent) = parent else {
            kpanic(format_args!("{}: not a virtio device", dev.xname()));
        };
        vioblk_attach(parent, dev, sc, va);
    }
}

/// Host benches: `vioblk0` made ready by hand under `parent` (row `row`) over this thread's
/// `FakeTransport`, as autoconf would, under the kernel lock, without its `scsibus` (no
/// machine's `cfdata[]` to search); its core.
#[cfg(any(test, feature = "doubles"))]
pub fn vioblk_test_attach(
    parent: &DevRef,
    row: &'static dyn crate::dev::device::ConfigRow,
) -> Option<MArc<VioblkCore>> {
    use crate::dev::device::DriverOps;

    let xname = *b"vioblk0\0\0\0\0\0\0\0\0\0";
    let id = Ident {
        class: DV_DULL,
        unit: 0,
        xname: &xname,
        row,
        parent: Some(parent),
    };
    let dev = crate::dev::device::Device::new(&id, 0, VIOBLK.make_softc(&id));
    let va = VirtioArgs {
        devid: PCI_PRODUCT_VIRTIO_BLOCK,
        nintr: 1,
        transport: crate::dev::pv::virtio::fake_transport,
        legacy: 0,
    };
    let sc = dev.softc().downcast_ref::<Vioblk>()?;
    hal::sync::klock::kernel_lock();
    let core = vioblk_attach_virtio(parent, &dev, sc, &va);
    hal::sync::klock::kernel_unlock();
    core.map(|(core, _)| core)
}

/// Host benches: the link (target 0, lun 0) the kernel's scsibus would make on `core`'s
/// adapter and io pool, with the attach's values.
#[cfg(any(test, feature = "doubles"))]
pub fn vioblk_test_link(core: &MArc<VioblkCore>) -> Option<crate::dev::scsi::scsiconf::LinkRef> {
    use crate::dev::scsi::scsiconf::{BusShared, LinkRef, ScsiLink};

    crate::dev::scsi::scsi_base::scsi_init();
    let openings = core.st.lock().slots.len() as u16;
    let bus = BusShared {
        adapter: Box::new(VioblkAdapter(core.clone())),
        pool: None,
        adapter_xname: core.xname,
        quirks: 0,
        flags: 0,
        openings,
        buswidth: 1,
        adapter_target: SDEV_NO_ADAPTER_TARGET,
        luns: 1,
        bus_unit: 0,
    };
    let bus = MArc::new(M_DEVBUF, M_WAITOK, bus)?;
    let link = LinkRef::new(ScsiLink::new(bus, 0, 0), M_WAITOK)?;
    let pool = scsi_iopool_init(Some(Box::new(VioblkIo(core.clone()))), M_WAITOK)?;
    link.set_pool(pool).then_some(link)
}

/// Host tests and benches: the device answers the oldest request it has not used yet with
/// `status`, `len` bytes written; `false` when none is pending.
#[cfg(any(test, feature = "doubles"))]
pub fn vioblk_device_use(core: &VioblkCore, status: u8, len: u32) -> bool {
    let mut g = core.st.lock();
    let st = &mut *g;
    let mask = st.vq.num() - 1;
    let qe = {
        let d = st.vq.device();
        let next = d.used_idx();
        if next == d.avail_idx() {
            return false;
        }
        d.avail_ring(next & mask)
    };
    let Some(i) = st.vq.vr_index(qe).map(usize::from) else {
        return false;
    };
    st.wire.write::<u8>(i * WIRE_STRIDE + WIRE_STATUS, status);
    st.vq.device().use_slot(u32::from(qe), len);
    true
}

const _: () = assert!(WIRE_STATUS + size_of::<u8>() <= WIRE_STRIDE);
/* </CODE> */

/* <TESTS> */
#[cfg(test)]
mod tests {
    // Host tests of vioblk(4): the CDB decoding and the opcode dispatch (tables from the C),
    // the INQUIRY and READ CAPACITY replies, then the driver over a FakeTransport: the slot
    // count with and without indirect descriptors, the io slots (LIFO, never 0, exhaustion),
    // a read and a flush on the wire, a device error, a load failure, the inline check of
    // `sc_queued`, the emulated commands, the poll, the timeout's recovery (every transfer
    // done exactly once, the queue usable again) and each attach failure.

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
    use crate::dev::scsi::scsi_base::scsi_xs_exec;
    use crate::dev::scsi::scsi_base::scsi_xs_get;
    use crate::dev::scsi::scsi_base::scsi_xs_put;
    use crate::dev::scsi::scsi_base::tests::link_with;
    use crate::dev::scsi::scsiconf::{Done, LinkRef, SCSI_NOSLEEP};
    use crate::testutil;

    #[test]
    fn the_cdb_is_read_by_its_length() {
        let cdb = |b: &[u8]| {
            let mut g = ScsiGeneric::default();
            g.opcode = b[0];
            g.bytes[..b.len() - 1].copy_from_slice(&b[1..]);
            g
        };
        // READ(6): 21 bits of address, a length of 0 is 256 blocks.
        let r6 = cdb(&[READ_COMMAND, 0xff, 0x12, 0x34, 0, 0]);
        assert_eq!(vioblk_rw_decode(&r6, 6), (0x1f_1234, 0x100));
        let r6 = cdb(&[WRITE_COMMAND, 0x01, 0x00, 0x02, 9, 0]);
        assert_eq!(vioblk_rw_decode(&r6, 6), (0x1_0002, 9));
        // READ(10), WRITE(12), READ(16).
        let r10 = cdb(&[READ_10, 0, 0x12, 0x34, 0x56, 0x78, 0, 0x01, 0x02, 0]);
        assert_eq!(vioblk_rw_decode(&r10, 10), (0x1234_5678, 0x102));
        let w12 = cdb(&[WRITE_12, 0, 0, 0, 0x10, 0, 0, 1, 0, 0, 0, 0]);
        assert_eq!(vioblk_rw_decode(&w12, 12), (0x1000, 0x1_0000));
        let r16 = cdb(&[
            READ_16, 0, 0x01, 0, 0, 0, 0, 0, 0, 0x05, 0, 0, 0, 0x20, 0, 0,
        ]);
        assert_eq!(vioblk_rw_decode(&r16, 16), (0x0100_0000_0000_0005, 0x20));
        // SYNCHRONIZE CACHE is a 10-byte CDB; any other length decodes nothing.
        let sync = cdb(&[SYNCHRONIZE_CACHE, 0, 0, 0, 0, 7, 0, 0, 3, 0]);
        assert_eq!(vioblk_rw_decode(&sync, 10), (7, 3));
        assert_eq!(vioblk_rw_decode(&r10, 8), (0, 0));
        assert_eq!(vioblk_rw_decode(&r10, 0), (0, 0));
    }

    #[test]
    fn each_opcode_has_the_c_answer() {
        let rd = VioblkCmd::Request {
            operation: VIRTIO_BLK_T_IN,
            isread: true,
        };
        let wr = VioblkCmd::Request {
            operation: VIRTIO_BLK_T_OUT,
            isread: false,
        };
        for op in [READ_COMMAND, READ_10, READ_12, READ_16] {
            assert_eq!(vioblk_scsi_op(op, false), rd);
        }
        for op in [WRITE_COMMAND, WRITE_10, WRITE_12, WRITE_16] {
            assert_eq!(vioblk_scsi_op(op, true), wr);
        }
        assert_eq!(
            vioblk_scsi_op(SYNCHRONIZE_CACHE, false),
            VioblkCmd::Done(XS_NOERROR)
        );
        assert_eq!(
            vioblk_scsi_op(SYNCHRONIZE_CACHE, true),
            VioblkCmd::Request {
                operation: VIRTIO_BLK_T_FLUSH,
                isread: false,
            }
        );
        assert_eq!(vioblk_scsi_op(INQUIRY, false), VioblkCmd::Inquiry);
        assert_eq!(vioblk_scsi_op(READ_CAPACITY, false), VioblkCmd::Capacity);
        assert_eq!(
            vioblk_scsi_op(READ_CAPACITY_16, false),
            VioblkCmd::Capacity16
        );
        for op in [TEST_UNIT_READY, START_STOP, PREVENT_ALLOW] {
            assert_eq!(vioblk_scsi_op(op, false), VioblkCmd::Done(XS_NOERROR));
        }
        for op in [MODE_SENSE, MODE_SENSE_BIG, REPORT_LUNS] {
            assert_eq!(
                vioblk_scsi_op(op, false),
                VioblkCmd::Done(XS_DRIVER_STUFFUP)
            );
        }
        assert_eq!(vioblk_scsi_op(0xff, true), VioblkCmd::Unknown);
    }

    #[test]
    fn the_replies_are_the_c_bytes() {
        let inqd = vioblk_inquiry_data();
        let b = bytes_of(slice::from_ref(&inqd));
        assert_eq!(
            &b[..8],
            &[T_DIRECT, 0, SCSI_REV_SPC3, 2, 31, 0, 0, SID_CmdQue]
        );
        assert_eq!(&b[8..16], b"VirtIO  ");
        assert_eq!(&b[16..32], b"Block Device    ");
        assert!(b[32..].iter().all(|&x| x == 0));

        let rcd = vioblk_read_cap_data(131_072);
        assert_eq!(
            bytes_of(slice::from_ref(&rcd)),
            &[0, 1, 0xff, 0xff, 0, 0, 2, 0]
        );
        // Past 2^32 sectors the last LBA is clamped; an empty disk wraps as the C's.
        let rcd = vioblk_read_cap_data(0x1_2345_6789);
        assert_eq!(&rcd.addr, &[0xff; 4]);
        let rcd = vioblk_read_cap_data(0);
        assert_eq!(&rcd.addr, &[0xff; 4]);
        let rcd = vioblk_read_cap_data_16(0x1_2345_6789);
        assert_eq!(&rcd.addr, &[0, 0, 0, 1, 0x23, 0x45, 0x67, 0x88]);
        assert_eq!(&rcd.length, &[0, 0, 2, 0]);
        assert_eq!(rcd.p_type_prot, 0);
    }

    /// A `vioblk* at virtio?` row.
    struct Row;

    impl ConfigRow for Row {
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
        fn flags(&self) -> i32 {
            0
        }
    }

    static ROW: Row = Row;

    /// A vioblk attached by hand over a fresh transport, the machine's lock held (the
    /// attach's `config_found` walks `cfdata[]`).
    struct Attached {
        t: &'static FakeTransport,
        dev: DevRef,
        _mem: MutexGuard<'static, ()>,
    }

    impl Attached {
        /// The core the attach built.
        fn core(&self) -> &MArc<VioblkCore> {
            let sc = self.dev.softc().downcast_ref::<Vioblk>().expect("vioblk");
            sc.core.get().expect("a core")
        }

        /// A link on this adapter and its io pool, as the kernel's scsibus makes it.
        fn link(&self) -> LinkRef {
            let core = self.core();
            let n = core.st.lock().slots.len() as u16;
            link_with(
                n,
                Some(Box::new(VioblkIo(core.clone()))),
                Box::new(VioblkAdapter(core.clone())),
                b"vioblk0",
                0,
            )
        }
    }

    /// A transport of a queue of `qsize` whose device has `host` features and `capacity`
    /// sectors, and an unattached vioblk node; the machine's lock.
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
        let mem = setup_root(&VIOBLK);
        let t = FakeTransport::make(qsize, host);
        let parent = test_node(&ROW, "virtio29");
        let xname = *b"vioblk0\0\0\0\0\0\0\0\0\0";
        let id = Ident {
            class: DV_DULL,
            unit: 0,
            xname: &xname,
            row: &ROW,
            parent: Some(&parent),
        };
        let dev = crate::dev::device::Device::new(&id, 0, VIOBLK.make_softc(&id));
        let va = VirtioArgs {
            devid: PCI_PRODUCT_VIRTIO_BLOCK,
            nintr: 1,
            transport: fake_transport,
            legacy: 0,
        };
        (mem, t, parent, dev, va)
    }

    fn attach_with(qsize: u16, host: u64, capacity: u64) -> Attached {
        let (mem, t, parent, dev, va) = prepare(qsize, host);
        (&t).write_config_8(VIRTIO_BLK_CONFIG_CAPACITY, capacity);
        VIOBLK.attach(Some(&parent), &dev, &Aux::Typed(&va));
        assert!(!t.failed.load(Ordering::Relaxed), "attached");
        Attached { t, dev, _mem: mem }
    }

    fn attach(qsize: u16, host: u64) -> Attached {
        attach_with(qsize, host, 131_072)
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

    /// A transfer of `link` for `cdb` (`cmdlen` bytes) with `datalen` bytes of the
    /// midlayer's own buffer; its slot.
    fn xfer<T: sysdefs::base::pod::AbiPod>(
        link: &LinkRef,
        cdb: &T,
        cmdlen: usize,
        datalen: usize,
    ) -> (XsBox, usize) {
        let mut xs = scsi_xs_get(link, SCSI_NOSLEEP).expect("a transfer");
        xs.set_cmd(cdb);
        xs.cmdlen = cmdlen;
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
        _lto4b(lba, &mut c.addr);
        c.length = blocks.to_be_bytes();
        c
    }

    /// The device finishes slot `i` with `status`, having written `len` bytes.
    fn device_done(a: &Attached, i: usize, status: u8, len: u32) {
        let core = a.core();
        let mut g = core.st.lock();
        let st = &mut *g;
        st.wire.write::<u8>(i * WIRE_STRIDE + WIRE_STATUS, status);
        let qe = st.slots[i].qe;
        st.vq.device().use_slot(u32::from(qe), len);
    }

    #[test]
    fn the_slots_are_one_per_19_descriptors_or_one_per_indirect_table() {
        let a = attach(64, 0);
        assert_eq!(a.core().st.lock().slots.len(), 64 / ALLOC_SEGS);
        let (child, ipl) = a.t.claimed.lock().unwrap().clone().expect("claimed");
        assert!(MArc::ptr_eq(&child, &a.dev));
        assert_eq!(ipl, IPL_BIO);
        let ev = a.t.events();
        assert_eq!(ev[0], FakeEvent::Negotiate(VIOBLK_DRIVER_FEATURES));
        assert_eq!(ev[1], FakeEvent::AttachFinish(1));
        assert!(testutil::printf_count("scsibus at vioblk0") >= 1);
        drop(a);

        let a = attach(64, VIRTIO_F_RING_INDIRECT_DESC);
        let core = a.core();
        let g = core.st.lock();
        assert_eq!(g.slots.len(), 64);
        // Each slot's descriptors are its own: the queue names it back.
        for (i, s) in g.slots.iter().enumerate() {
            assert_eq!(g.vq.vr_index(s.qe), Some(i as u16));
            assert!(!s.busy && !s.map.is_held());
        }
    }

    #[test]
    fn the_scsibus_gets_the_c_values() {
        let a = attach(64, 0);
        let saa = vioblk_saa(a.core(), 3, false);
        assert_eq!(saa.saa_openings, 3);
        assert_eq!(saa.saa_adapter_buswidth, 1);
        assert_eq!(saa.saa_luns, 1);
        assert_eq!(saa.saa_adapter_target, SDEV_NO_ADAPTER_TARGET);
        assert_eq!(saa.saa_flags, 0);
        assert!(saa.saa_pool.is_some());
        assert_eq!(vioblk_saa(a.core(), 3, true).saa_flags, SDEV_READONLY);
        assert!(a.core().feat.active & VIRTIO_BLK_F_RO == 0);
        drop(a);
        let a = attach(64, VIRTIO_BLK_F_RO);
        assert!(a.core().feat.has(VIRTIO_BLK_F_RO));
    }

    #[test]
    fn the_io_slots_are_a_lifo_that_never_hands_out_0() {
        let a = attach(64, VIRTIO_F_RING_INDIRECT_DESC);
        let io = VioblkIo(a.core().clone());
        kernel_lock();
        let got: Vec<usize> = (0..64).map(|_| io.io_get().expect("a slot").0).collect();
        assert_eq!(got[0], 64, "the last slot made first, as the C's SLIST");
        assert_eq!(got[63], 1);
        assert!(got.iter().all(|&x| x != 0));
        assert!(io.io_get().is_none(), "exhausted");
        io.io_put(ScsiIo(5));
        io.io_put(ScsiIo(9));
        assert_eq!(io.io_get(), Some(ScsiIo(9)));
        assert_eq!(io.io_get(), Some(ScsiIo(5)));
        kernel_unlock();
    }

    #[test]
    fn a_read_goes_out_as_header_payload_status_and_comes_back_done() {
        let a = attach(64, 0);
        let core = a.core().clone();
        let link = a.link();
        let (xs, i) = xfer(&link, &rw10(READ_10, 0x1234, 8), 10, 4096);
        let addr = xs.data_kva().expect("data").0;
        let kicks = a.t.kicks.load(Ordering::Relaxed);
        scsi_xs_exec(xs);
        assert_eq!(a.t.kicks.load(Ordering::Relaxed), kicks + 1);
        {
            let mut g = core.st.lock();
            let st = &mut *g;
            assert!(st.slots[i].busy);
            assert_eq!(st.queued, 1);
            let qe = st.slots[i].qe;
            let wire = st.wire.seg().addr;
            let hdr: VirtioBlkReqHdr = st.wire.read(i * WIRE_STRIDE);
            assert_eq!(
                hdr,
                VirtioBlkReqHdr {
                    r#type: VIRTIO_BLK_T_IN,
                    ioprio: 0,
                    sector: 0x1234,
                }
            );
            let segs: Vec<DmaSeg> = st.slots[i].map.segs().to_vec();
            assert_eq!(segs.first().map(|s| s.addr), Some(addr as u64));
            assert_eq!(segs.iter().map(|s| s.len).sum::<usize>(), 4096);
            let d = st.vq.device();
            assert_eq!(
                d.desc(qe),
                (
                    wire + (i * WIRE_STRIDE) as u64,
                    16,
                    VRING_DESC_F_NEXT,
                    qe + 1
                )
            );
            for (k, s) in segs.iter().enumerate() {
                let (pa, plen, pflags, _) = d.desc(qe + 1 + k as u16);
                assert_eq!((pa, plen as usize), (s.addr, s.len));
                assert_eq!(pflags, VRING_DESC_F_NEXT | VRING_DESC_F_WRITE);
            }
            let (sa, slen, sflags, _) = d.desc(qe + 1 + segs.len() as u16);
            assert_eq!(
                (sa, slen, sflags),
                (
                    wire + (i * WIRE_STRIDE + WIRE_STATUS) as u64,
                    1,
                    VRING_DESC_F_WRITE
                )
            );
        }
        assert!(done().is_empty(), "nothing used yet");
        assert_eq!(a.t.interrupt(), 0);

        device_done(&a, i, VIRTIO_BLK_S_OK, 4097);
        assert_eq!(a.t.interrupt(), 1);
        let back = done();
        assert_eq!(back.len(), 1);
        assert_eq!((back[0].error, back[0].resid), (XS_NOERROR, 0));
        {
            let g = core.st.lock();
            assert!(!g.slots[i].busy && !g.slots[i].map.is_held());
            assert_eq!(g.slots[i].generation, 1);
        }
        put_all(back);
        assert_eq!(a.t.interrupt(), 0, "one answer, one call");
    }

    #[test]
    fn a_short_load_and_a_device_error_set_resid() {
        let a = attach(64, 0);
        let link = a.link();
        // 8 blocks asked, 1024 bytes of data: 1024 loaded, nothing left over.
        let (xs, i) = xfer(&link, &rw10(WRITE_10, 7, 8), 10, 1024);
        scsi_xs_exec(xs);
        assert_eq!(a.core().st.lock().slots[i].len, 1024);
        device_done(&a, i, VIRTIO_BLK_S_OK, 1);
        assert_eq!(a.t.interrupt(), 1);
        let back = done();
        assert_eq!((back[0].error, back[0].resid), (XS_NOERROR, 0));
        put_all(back);

        // An I/O error: the whole transfer is left over.
        let (xs, i) = xfer(&link, &rw10(READ_10, 7, 1), 10, 512);
        scsi_xs_exec(xs);
        device_done(&a, i, 1, 1);
        assert_eq!(a.t.interrupt(), 1);
        let back = done();
        assert_eq!((back[0].error, back[0].resid), (XS_DRIVER_STUFFUP, 512));
        put_all(back);

        // No data at all: the header and the status byte alone (the C hands the device
        // the stale segment of the map's previous load, docs/OPENBSD_BUGS.md).
        let (xs, i) = xfer(&link, &rw10(READ_10, 7, 1), 10, 0);
        scsi_xs_exec(xs);
        {
            let core = a.core();
            let mut g = core.st.lock();
            let st = &mut *g;
            assert!(st.slots[i].busy && st.slots[i].map.is_held());
            let qe = st.slots[i].qe;
            assert_eq!(st.vq.device().desc(qe + 1).1, 1, "the status byte next");
        }
        device_done(&a, i, VIRTIO_BLK_S_OK, 1);
        assert_eq!(a.t.interrupt(), 1);
        let back = done();
        assert_eq!((back[0].error, back[0].resid), (XS_NOERROR, 0));
        put_all(back);
    }

    #[test]
    fn a_second_command_completes_the_first_inline() {
        let a = attach(64, 0);
        let link = a.link();
        let (xs1, i1) = xfer(&link, &rw10(READ_10, 0, 1), 10, 512);
        scsi_xs_exec(xs1);
        device_done(&a, i1, VIRTIO_BLK_S_OK, 513);
        // sc_queued is now 1: the second command checks the queue itself.
        let (xs2, i2) = xfer(&link, &rw10(READ_10, 1, 1), 10, 512);
        scsi_xs_exec(xs2);
        let back = done();
        assert_eq!(back.len(), 1, "the first, done by the second's check");
        assert_eq!(back[0].io, Some(ScsiIo(i1 + 1)));
        assert!(a.core().st.lock().slots[i2].busy);
        put_all(back);
        device_done(&a, i2, VIRTIO_BLK_S_OK, 513);
        assert_eq!(a.t.interrupt(), 1);
        put_all(done());
    }

    #[test]
    fn a_flush_is_two_descriptors_or_nothing() {
        let a = attach(64, VIRTIO_BLK_F_FLUSH);
        let link = a.link();
        let mut sync = ScsiRw10 {
            opcode: SYNCHRONIZE_CACHE,
            ..ScsiRw10::default()
        };
        sync.length = [0, 0];
        let (xs, i) = xfer(&link, &sync, 10, 0);
        scsi_xs_exec(xs);
        {
            let core = a.core();
            let mut g = core.st.lock();
            let st = &mut *g;
            assert!(st.slots[i].map.is_held(), "parked");
            let hdr: VirtioBlkReqHdr = st.wire.read(i * WIRE_STRIDE);
            assert_eq!(hdr.r#type, VIRTIO_BLK_T_FLUSH);
            let qe = st.slots[i].qe;
            let d = st.vq.device();
            assert_eq!(d.desc(qe).2, VRING_DESC_F_NEXT);
            assert_eq!(d.desc(qe + 1).1, 1);
            assert_eq!(d.desc(qe + 1).2, VRING_DESC_F_WRITE);
        }
        device_done(&a, i, VIRTIO_BLK_S_OK, 1);
        assert_eq!(a.t.interrupt(), 1);
        let back = done();
        assert_eq!((back[0].error, back[0].resid), (XS_NOERROR, 0));
        put_all(back);
        drop(link);
        drop(a);

        // Without VIRTIO_BLK_F_FLUSH the command is done at once, the device not told.
        let a = attach(64, 0);
        let link = a.link();
        let (xs, _) = xfer(&link, &sync, 10, 0);
        let kicks = a.t.kicks.load(Ordering::Relaxed);
        scsi_xs_exec(xs);
        assert_eq!(a.t.kicks.load(Ordering::Relaxed), kicks);
        let back = done();
        assert_eq!(back[0].error, XS_NOERROR);
        put_all(back);
    }

    #[test]
    fn a_refused_load_finishes_the_transfer_as_a_stuffup() {
        let a = attach(64, 0);
        let link = a.link();
        a.t.maps.refuse_load.store(true, Ordering::Relaxed);
        let (xs, i) = xfer(&link, &rw10(READ_10, 0, 8), 10, 4096);
        let kicks = a.t.kicks.load(Ordering::Relaxed);
        scsi_xs_exec(xs);
        assert_eq!(a.t.kicks.load(Ordering::Relaxed), kicks);
        assert!(testutil::printf_count("vioblk_scsi_cmd: bus_dmamap_load: 12") >= 1);
        let back = done();
        assert_eq!(back[0].error, XS_DRIVER_STUFFUP);
        let g = a.core().st.lock();
        assert!(!g.slots[i].busy && !g.slots[i].map.is_held());
        drop(g);
        put_all(back);
    }

    #[test]
    fn the_emulated_commands_answer_at_once() {
        let a = attach_with(64, 0, 0x1_2345_6789);
        let link = a.link();
        let kicks = a.t.kicks.load(Ordering::Relaxed);

        let inq = ScsiInquiry {
            opcode: INQUIRY,
            length: [0, 64],
            ..ScsiInquiry::default()
        };
        let (xs, _) = xfer(&link, &inq, 6, 64);
        scsi_xs_exec(xs);
        let back = done();
        assert_eq!((back[0].error, back[0].resid), (XS_NOERROR, 0));
        let b = back[0].data_bytes().expect("bytes");
        assert_eq!(&b[8..16], b"VirtIO  ");
        assert_eq!(&b[16..32], b"Block Device    ");
        put_all(back);

        let evpd = ScsiInquiry {
            opcode: INQUIRY,
            flags: SI_EVPD,
            ..ScsiInquiry::default()
        };
        let (xs, _) = xfer(&link, &evpd, 6, 64);
        scsi_xs_exec(xs);
        let back = done();
        assert_eq!(back[0].error, XS_DRIVER_STUFFUP);
        put_all(back);

        // READ CAPACITY: the reply copied raw, resid as the midlayer left it.
        let rc = ScsiRw10 {
            opcode: READ_CAPACITY,
            ..ScsiRw10::default()
        };
        let (xs, _) = xfer(&link, &rc, 10, 8);
        scsi_xs_exec(xs);
        let back = done();
        assert_eq!((back[0].error, back[0].resid), (XS_NOERROR, 8));
        assert_eq!(
            back[0].data_bytes().expect("bytes"),
            &[0xff, 0xff, 0xff, 0xff, 0, 0, 2, 0]
        );
        put_all(back);
        let rc16 = ScsiRw16 {
            opcode: READ_CAPACITY_16,
            ..ScsiRw16::default()
        };
        let (xs, _) = xfer(&link, &rc16, 16, 32);
        scsi_xs_exec(xs);
        let back = done();
        assert_eq!(
            &back[0].data_bytes().expect("bytes")[..12],
            &[0, 0, 0, 1, 0x23, 0x45, 0x67, 0x88, 0, 0, 2, 0]
        );
        put_all(back);

        // TEST UNIT READY done; MODE SENSE refused silently; an unknown opcode said.
        for (op, err) in [
            (TEST_UNIT_READY, XS_NOERROR),
            (MODE_SENSE, XS_DRIVER_STUFFUP),
            (0xc1, XS_DRIVER_STUFFUP),
        ] {
            let c = ScsiRw {
                opcode: op,
                ..ScsiRw::default()
            };
            let (xs, _) = xfer(&link, &c, 6, 0);
            scsi_xs_exec(xs);
            let back = done();
            assert_eq!(back[0].error, err);
            put_all(back);
        }
        assert!(testutil::printf_count("vioblk_scsi_cmd cmd 0xc1\n") >= 1);
        assert_eq!(testutil::printf_count("vioblk_scsi_cmd cmd 0x1a\n"), 0);
        assert_eq!(
            a.t.kicks.load(Ordering::Relaxed),
            kicks,
            "the device never told"
        );
    }

    #[test]
    fn a_poll_waits_for_its_slot() {
        let a = attach(64, 0);
        let core = a.core().clone();
        let link = a.link();
        let (xs, _) = xfer(&link, &rw10(READ_10, 0, 1), 10, 512);
        let (i, generation, _) = core.submit(xs, VIRTIO_BLK_T_IN, true, 0, 1).expect("sent");
        assert!(!core.poll_done(i, generation, 3), "the device is silent");
        device_done(&a, i, VIRTIO_BLK_S_OK, 513);
        assert!(core.poll_done(i, generation, 3));
        let back = done();
        assert_eq!(back[0].error, XS_NOERROR);
        put_all(back);

        // The slot reused before the poll looks: still told from the request polled.
        let (xs, j) = xfer(&link, &rw10(READ_10, 0, 1), 10, 512);
        assert_eq!(j, i);
        let (_, g2, _) = core.submit(xs, VIRTIO_BLK_T_IN, true, 0, 1).expect("sent");
        assert_ne!(g2, generation);
        assert!(core.st.lock().slots[i].busy);
        device_done(&a, i, VIRTIO_BLK_S_OK, 513);
        assert_eq!(a.t.interrupt(), 1);
        put_all(done());
    }

    #[test]
    fn a_poll_sees_the_completion_its_interrupt_took() {
        let a = attach(64, 0);
        let core = a.core().clone();
        let link = a.link();
        let (xs, _) = xfer(&link, &rw10(READ_10, 0, 1), 10, 512);
        let (i, generation, _) = core.submit(xs, VIRTIO_BLK_T_IN, true, 0, 1).expect("sent");
        // The queue's interrupt runs on the polling CPU between two steps and completes
        // the request: the poll's next `poll_intr` finds nothing, and it is done all the
        // same.
        device_done(&a, i, VIRTIO_BLK_S_OK, 513);
        assert_eq!(a.t.interrupt(), 1);
        let back = done();
        assert_eq!(back.len(), 1);
        assert_eq!(back[0].error, XS_NOERROR);
        put_all(back);
        assert_eq!(a.t.poll_intr(), 0, "nothing left for the poll");
        assert!(core.poll_done(i, generation, 3));

        // A timeout's reset that finds the slot completed since leaves the device alone.
        let before = a.t.events().len();
        core.reset(i, generation);
        assert_eq!(a.t.events().len(), before, "no reset");
        assert!(done().is_empty());
    }

    #[test]
    fn the_timeout_resets_and_completes_each_transfer_once() {
        let a = attach(64, 0);
        let core = a.core().clone();
        let link = a.link();
        let (xs1, i1) = xfer(&link, &rw10(READ_10, 0, 2), 10, 1024);
        let (xs2, i2) = xfer(&link, &rw10(WRITE_10, 4, 1), 10, 512);
        scsi_xs_exec(xs1);
        scsi_xs_exec(xs2);
        assert!(done().is_empty());
        // The device finished the first, not the second, and raised no interrupt.
        device_done(&a, i1, VIRTIO_BLK_S_OK, 1025);
        let unloads = a.t.maps.unloads.load(Ordering::Relaxed);
        let before = a.t.events().len();
        let g2 = core.st.lock().slots[i2].generation;

        core.reset(i2, g2);

        let ev = &a.t.events()[before..];
        assert_eq!(
            ev.first(),
            Some(&FakeEvent::SetStatus(VIRTIO_CONFIG_DEVICE_STATUS_RESET))
        );
        assert_eq!(
            ev.last(),
            Some(&FakeEvent::SetStatus(VIRTIO_CONFIG_DEVICE_STATUS_DRIVER_OK))
        );
        assert_eq!(a.t.maps.unloads.load(Ordering::Relaxed), unloads + 2);
        let back = done();
        assert_eq!(back.len(), 2, "each transfer exactly once");
        assert_eq!(back[0].io, Some(ScsiIo(i1 + 1)));
        assert_eq!((back[0].error, back[0].resid), (XS_NOERROR, 0));
        assert_eq!(back[1].io, Some(ScsiIo(i2 + 1)));
        assert_eq!((back[1].error, back[1].resid), (XS_DRIVER_STUFFUP, 512));
        {
            let g = core.st.lock();
            assert!(g.done.is_none());
            for (i, s) in g.slots.iter().enumerate() {
                assert!(!s.busy && !s.map.is_held() && s.finished.is_none());
                assert_eq!(g.vq.vr_index(s.qe), Some(i as u16), "reserved again");
            }
        }
        put_all(back);
        assert_eq!(a.t.interrupt(), 0, "nothing left to complete");

        // The queue works again.
        let (xs, i) = xfer(&link, &rw10(READ_10, 9, 1), 10, 512);
        scsi_xs_exec(xs);
        device_done(&a, i, VIRTIO_BLK_S_OK, 513);
        assert_eq!(a.t.interrupt(), 1);
        let back = done();
        assert_eq!(back[0].error, XS_NOERROR);
        put_all(back);
    }

    #[test]
    fn each_attach_failure_marks_the_child_failed() {
        let fails = |qsize: u16, host: u64, cfg: &[(usize, u32)]| {
            let (mem, t, parent, dev, va) = prepare(qsize, host);
            for &(off, v) in cfg {
                (&t).write_config_4(off, v);
            }
            VIOBLK.attach(Some(&parent), &dev, &Aux::Typed(&va));
            assert!(t.failed.load(Ordering::Relaxed));
            drop(mem);
        };
        fails(
            64,
            VIRTIO_BLK_F_SIZE_MAX,
            &[(VIRTIO_BLK_CONFIG_SIZE_MAX, 512)],
        );
        assert!(testutil::printf_count("\nMax segment size 512 too low\n") >= 1);
        fails(64, VIRTIO_BLK_F_SEG_MAX, &[(VIRTIO_BLK_CONFIG_SEG_MAX, 16)]);
        assert!(testutil::printf_count("\nMax number of segments 16 too small\n") >= 1);
        fails(0, 0, &[]);
        assert!(testutil::printf_count("\nCan't alloc virtqueue\n") >= 1);
        // Too few descriptors for one direct slot.
        fails(16, 0, &[]);
        assert!(testutil::printf_count("\nCan't alloc reqs\n") >= 1);

        let (mem, t, parent, dev, va) = prepare(64, 0);
        t.fail_negotiate.store(true, Ordering::Relaxed);
        VIOBLK.attach(Some(&parent), &dev, &Aux::Typed(&va));
        assert!(t.failed.load(Ordering::Relaxed));
        drop(mem);

        // The limits the device announces, when big enough, pass.
        let (mem, t, parent, dev, va) = prepare(64, VIRTIO_BLK_F_SIZE_MAX | VIRTIO_BLK_F_SEG_MAX);
        (&t).write_config_4(VIRTIO_BLK_CONFIG_SIZE_MAX, 4096);
        (&t).write_config_4(VIRTIO_BLK_CONFIG_SEG_MAX, SEG_MAX as u32);
        VIOBLK.attach(Some(&parent), &dev, &Aux::Typed(&va));
        assert!(!t.failed.load(Ordering::Relaxed));
        drop(mem);
    }

    #[test]
    fn the_probe_answers_the_block_device_only() {
        testutil::install();
        let m = Match::Row(&ROW);
        let mut va = VirtioArgs {
            devid: PCI_PRODUCT_VIRTIO_BLOCK,
            nintr: 1,
            transport: fake_transport,
            legacy: 0,
        };
        assert_eq!(VIOBLK.probe(None, &m, &Aux::Typed(&va)), 1);
        va.devid = 4;
        assert_eq!(VIOBLK.probe(None, &m, &Aux::Typed(&va)), 0);
        assert_eq!(VIOBLK.name(), b"vioblk");
        assert_eq!(VIOBLK.mode(), CD_COCOVM);
        assert_eq!(VIOBLK_FEATURE_NAMES_DEBUG.len(), 15);
        assert!(vioblk_feature_names().is_empty());
    }
}
/* </TESTS> */
