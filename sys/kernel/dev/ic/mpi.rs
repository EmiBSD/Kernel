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
 * Copyright (c) 2005, 2006, 2009 David Gwynne <dlg@openbsd.org>
 * Copyright (c) 2005, 2008, 2009 Marco Peereboom <marco@openbsd.org>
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
 * Copyright (c) 2005 David Gwynne <dlg@openbsd.org>
 * Copyright (c) 2005 Marco Peereboom <marco@openbsd.org>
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
//! `mpi(4)`: the LSI Fusion-MPT (MPI 1.5) SCSI, Fibre Channel and SAS host adapter driver
//! (also QEMU's `mptsas1068`): IOC bring-up through the doorbell handshake, request and
//! reply frames, the scsibus adapter, configuration pages, event handling, the SPI domain
//! validation, bio(4) and the volume sensors; with `<dev/ic/mpivar.h>`, its state.
//!
//! Upstream: sys/dev/ic/mpi.c @ 3ce1f3f79392
//! Upstream: sys/dev/ic/mpivar.h @ 3ce1f3f79392
//! LZ: sys/dev/ic/mpi.rs@e8249449d905
//! LZ: sys/dev/ic/mpivar.rs@e8249449d905
//!
//! The bus front (`mpi_pci.rs`) maps the registers, establishes the interrupt and hands
//! [`mpi_attach`] an [`MpiAttach`]; the adapter's state is one counted [`MpiCore`], which
//! the front's softc holds once the frames exist, the scsibus holds through
//! [`MpiAdapter`] and the io pool through [`MpiIo`].
//!
//! ## Deviations
//! - `MPI_DEBUG` is not defined by the file: `mpi_debug`, `DPRINTF`, `DNPRINTF`,
//!   `MPI_PG_FMT` and the debug-only page 0 read of `mpi_ppr` are not written (as LZ).
//! - The sparc64 OpenFirmware read of the initiator id (`mpi_pci.c`) is not written: the
//!   target is the port's SCSI id, as on every other machine (as LZ).
//! - `mpi_timeout_xs` and its `timeout_set` are dropped: the C's function is empty and the
//!   timeout is never added (mpi.c:1515-1518); no command times out, as the C (row
//!   1115, kept).
//! - The C's bugs, rows 1101 to 1125 of `docs/OPENBSD_BUGS.md` (row 1100 + the bug's
//!   number):
//!   - 1101 (F1, fixed, the user's answer 2026-12-17): `mpi_ioctl_cache` reads the RAID
//!     action's status from the reply control block instead of the reply (mpi.c:3060);
//!     on LP64 that is part of `rcb_reply`'s pointer, never 0, so a `DIOCSCACHE` that
//!     reaches the IOC returns `EIO` whatever the IOC answers. Fixed: the reply's
//!     `action_status` is read, and an accepted change returns 0, as the C meant.
//!   - 1102: `mpi_bio_get_pg0_raid`, `mpi_ioctl_vol` and `mpi_ioctl_disk` index the volume
//!     list with `id > active_vols` as the bound and negative ids allowed (mpi.c:3099,
//!     :3228, :3322): `id == active_vols` reads an unused entry (or past the page when it
//!     lists no more); fixed: `0 <= id < active_vols`, `active_vols` capped by the page's
//!     length, `EINVAL` otherwise (the C's errno).
//!   - 1103: `mpi_ioctl_disk`'s `pdid > num_phys_disks` (mpi.c:3330); fixed: `pdid <
//!     num_phys_disks`, capped by the page's `max_physdisks`, `EINVAL` otherwise.
//!   - 1104, 1105, 1107: after a poll time-out the C loses the ccb (1104: `mpi_inq`,
//!     `mpi_portenable`, `mpi_fwupload`, the config calls, `mpi_ioctl_cache`), puts it back
//!     while the IOC still owns its frame (1105: `mpi_portfacts`' `err:`, mpi.c:2162 and
//!     :2203, and `mpi_scsi_cmd`'s `SCSI_POLL` path, mpi.c:1377, whose xfer the midlayer
//!     completes and puts), and that late reply then runs `mpi_poll_done` on the dead
//!     stack cookie (1107); fixed by the time-out policy T1: the slot becomes `Abandoned`,
//!     is never handed out again, and its late reply frees it. Kept (1105, part b): the IOC
//!     may still DMA into a completed transfer's pages; its fix, an IOC reset, falls under
//!     F3 (a later slice, the user's decision).
//!   - 1106: `mpi_fwupload` frees `sc_fw` while the IOC may still write it after a
//!     time-out (mpi.c:2647-2665); fixed: the buffer is kept.
//!   - 1108: `mpi_reply` trusts the reply's index and context id (mpi.c:943, :967); fixed:
//!     both are checked, a stray reply is dropped and `"%s: stray reply 0x%08x"` is printed
//!     once per adapter (LZ panicked).
//!   - 1109: `mpi_inq`'s SGE says 6 bytes (`sizeof(inq)`) for the inquiry data it reads
//!     (`sizeof(struct scsi_inquiry_data)`, about 96 bytes; mpi.c:804, :810); fixed: the
//!     data's length.
//!   - 1110 (F2, fixed, the user's answer 2026-12-17): `mpi_refresh_sensors` does not
//!     advance its volume index when a volume's fetch fails (mpi.c:3466), so every later
//!     link fetches the failed volume again and `hw.sensors` falls out of step with the
//!     volumes. Fixed: the index advances past a failed volume, whose sensor keeps its
//!     last state.
//!   - 1111: `sc_rpg0` is left with the uninitialised buffer after a failed fetch
//!     (mpi.c:3116); gone by shape: the page is returned owned, or nothing.
//!   - 1112: the reply area leaks on an attach failure (mpi.c:247, :256); gone by
//!     ownership.
//!   - 1113 (kept): `mpi_cfg_sas` returns 0 on its errors (mpi.c:828-857), the C's
//!     deliberate best effort (only `ENOMEM` fails); failing them would be visible to
//!     userland (the disks gone, `unable to configure sas`), so it stays as the C.
//!   - 1114: `request_frame_size`, `max_chain_depth`'s companions, `global_credits` and
//!     `reply_queue_depth` are trusted (mpi.c:2054-2067); fixed: a frame size that does not
//!     hold the SCSI IO message and one element, or exceeds `MPI_REQUEST_SIZE`, and a zero
//!     credit or reply depth are refused in [`mpi_iocfacts`] (`"unable to get iocfacts"`).
//!   - 1115 (kept): no command time-out (mpi.c:1515), as above; with the IOC reset it
//!     falls under F3 (a later slice, the user's decision).
//!   - 1116: an event's reply control block is overwritten by the next event, and the
//!     event, ack and detach completions dereference a NULL rcb on a context reply;
//!     fixed by shape: each event carries its reply's index, the detach takes its target
//!     from its own request, and such a context reply is dropped as 1108.
//!   - 1117: `mpi_pci_detach` unmaps the registers under a live scsibus, bio entry,
//!     sensors and io handlers; fixed: [`mpi_detach`] detaches them first, and a child
//!     that refuses its detach fails mpi's with its errno (`mpi_pci.rs`, its deviations).
//!   - 1118: the frame addresses are truncated to 32 bits while arm64's tag hands out the
//!     whole range; fixed: both frame areas are requested below 4 GiB and checked.
//!   - 1119: attach's failure paths free frames the operational IOC still holds
//!     (mpi.c:387-395), and `mpi_create_sensors`' `bad:` frees attached sensors; fixed: the
//!     core stays allocated (bounded, once per adapter) and the sensors are detached first.
//!   - 1120: attach panics when bio(4) refuses the registration or IOC page 2 cannot be
//!     had, one text saying "bio disabled" (mpi.c:327-345); fixed: the same text is printed
//!     as a line, bio is left off ([`mpi_ioctl`] answers `EINVAL`) and a registration made
//!     is taken back, so no dead `mpiN` outlives the device in bio's registry.
//!   - 1121: `mpi_run_ppr` walks IOC page 3's `no_phys_disks` entries whatever the page's
//!     length (mpi.c:541); fixed: the walk stops at the page's end.
//!   - 1122: `mpi_get_raid` reads `capabilities` from an IOC page 2 of any length
//!     (mpi.c:2735); fixed: a page too short to hold it leaves RAID off.
//!   - 1123: `mpi_cfg_sas` reads and writes `max_sata_q_depth` in a SAS IO unit page 1
//!     shorter than the field's offset (mpi.c:847); fixed: such a page is left as it is.
//!   - 1124: `mpi_refresh_sensors` indexes `sc_sensors[vol]` by the volumes it walks now,
//!     past `nsensors` when volumes appeared after `mpi_create_sensors` (mpi.c:3449ff);
//!     fixed: a volume without a sensor is skipped.
//!   - 1125: the IOC can panic the kernel: `mpi_reply` on a context reply whose type is not
//!     the initiator's (mpi.c:959), and `mpi_fwupload`, `mpi_req_cfg_header` and
//!     `mpi_ioctl_cache` on a context reply where a frame is expected (mpi.c:2653, :2810,
//!     :3062); fixed: the first is dropped as a stray reply (1108), the others fail with
//!     `EIO`, as `mpi_req_cfg_page` already does for the same reply (mpi.c:2920).
//! - `mpi_put_ccb`'s DIAGNOSTIC double free stays a `kpanic` (the driver's own bug, not
//!   the IOC's).
//! - A transfer's data map is always loaded without sleeping ([`XsMap::load`] is
//!   `BUS_DMA_NOWAIT`), where the C sleeps unless `SCSI_NOSLEEP` (mpi.c:1541-1542): the
//!   load runs under the slots' `IPL_BIO` mutex, and a load short of resources fails the
//!   command (`"error %d loading dmamap"`, `XS_DRIVER_STUFFUP`) instead of sleeping (the
//!   brief's answer 3).
//! - The core is never freed: after a failed second stage of the attach and after a
//!   detach the IOC may still own its frames.
//!
//! ## Redesign
//! - LZ's `MpiSoftc` (`&'static`, `Cell`s, `MpiDmamem` and the rcb and ccb arrays reached
//!   through raw addresses) is [`MpiCore`]: counted ([`MArc`]), with what the IOC answers in
//!   the first stage by value ([`Facts`]), what is learned later in atomics, and the
//!   frames, the slots and the event queues in one [`MpiState`] under `st`, an `IPL_BIO`
//!   mutex that takes the place of the C's three (`sc_ccb_mtx`, `sc_evt_ack_mtx`,
//!   `sc_evt_scan_mtx`). The C's `sc_lock` ("mpi_lock") is `raid`, an [`Rwlocked`] that
//!   owns IOC page 2's bytes.
//! - `struct mpi_dmamem` is [`DmaBuf`]: the requests (`maxcmds * MPI_REQUEST_SIZE`) and the
//!   replies (`repq * MPI_REPLY_SIZE`), each one allocation, written and read by offset;
//!   `struct mpi_rcb` is a reply's index (`u16`); the event queues are FIFOs of indices
//!   threaded through `rcb_next`, bounded by `repq`, so the interrupt allocates nothing.
//! - `struct mpi_ccb` is [`Ccb`], a slot of `MpiState::ccbs`: its `XsMap` (which holds the
//!   transfer while the IOC owns it), its [`CcbState`], and `ccb_done` with `ccb_cookie`
//!   as the closed enum [`Done`] with [`How`] it completes (decision 46: every value is one
//!   of this file's completions, so it is a `match`, not a trait). LZ's `MpiCookie` and
//!   `ccb_poll_rv` go: `mpi_poll` and `mpi_wait` read the slot's state under `st`.
//! - The reply path decodes under `st` and returns an owned [`Work`], which runs with no lock
//!   held: `scsi_done`, `scsi_io_put`, `scsi_ioh_add`, the hotplug requests, `task_add` and
//!   `wakeup_one`; `st` is never held across one of them, a sleep or the kernel lock.
//! - `struct scsi_adapter mpi_switch` is `impl ScsiAdapter for MpiAdapter`, the iopool's
//!   `mpi_get_ccb`/`mpi_put_ccb` are `impl IoSource for MpiIo` (an io is `ScsiIo(id + 1)`),
//!   the event handlers are `ScsiIohFn`s with the core as owner, bio's entry is the front's
//!   `BioIoctlFn`, the sensor task `sensor_task_register_shared`.
//! - The registers are [`Regs`]: the mapping, or in host tests a scripted IOC; the C's
//!   `mpi_read`/`mpi_write` and their barriers are its methods.
//! - The SGL is the pure [`build_sgl`], written to the frame in one pass; LZ's
//!   `MpiCfgHdrKind` and `MpiPod` go: a config header is the enum [`CfgHdr`], a page is a
//!   byte slice read with `pod::at`.
//! - The attach runs in two stages: the first owns only the registers (a failure drops
//!   everything, as the C); the second runs once the core exists and the IOC has been told
//!   where the frames are, and a failure there masks the IOC's interrupts and keeps the
//!   core.
//! - Cost against the C: a command takes four `IPL_BIO` mutex pairs on `st` (io get, the
//!   submit, the completion, io put) where the C takes two and submits and completes with
//!   none: the price of owning the frames and slots without a per-slot DMA owner, the N12
//!   line of `docs/ROADMAP.md`. Every walk is the C's: the free list and the event FIFOs
//!   are O(1) a step by index, a slot or a reply is found by index, the SGL is one pass.

use alloc::boxed::Box;
use core::mem::{offset_of, size_of};
use core::sync::atomic::{AtomicBool, AtomicI32, AtomicU8, AtomicU32, AtomicU64, Ordering};
use core::{ptr, slice};

use hal::cpu::intr::IPL_BIO;
use hal::cpu::start::barrier;
use hal::dev::dma::{DmaBuf, DmaReq, DmaSeg, DmaSync};
use hal::dev::mmio::{Mmio, RegBlock};
use hal::ds::pin::project;
use hal::mem::malloc::{M_CANFAIL, M_NOWAIT, M_WAITOK, MArc, MArray};
use hal::mem::pod;
use hal::mem::pool::AnyArc;
use hal::sync::klock::{kernel_lock, kernel_unlock};
use hal::sync::mutex::Mutexed;
use hal::sync::once::OnceStatic;
use hal::sync::rwlock::Rwlocked;
use hal::sync::sleep::{PRIBIO, wakeup_one};
use hal::sync::slot::LoanSlot;
use hal::user::{bytes_of, bytes_of_mut, zeroed};
use libkern::string::strlcpy::strlcpy;
use sysdefs::base::errno::Errno;
use sysdefs::base::param::PAGE_SIZE;
use sysdefs::base::pod::AbiPod;
use sysdefs::dev::biovar::{
    BIOC_SDFAILED, BIOC_SDINVALID, BIOC_SDOFFLINE, BIOC_SDONLINE, BIOC_SDSCRUB, BIOC_SVDEGRADED,
    BIOC_SVINVALID, BIOC_SVOFFLINE, BIOC_SVONLINE, BIOC_SVREBUILD, BIOCALARM, BIOCBLINK, BIOCDISK,
    BIOCINQ, BIOCSETSTATE, BIOCVOL, BiocDisk, BiocInq, BiocVol,
};
use sysdefs::dev::dkio::{DIOCGCACHE, DIOCSCACHE, DkCache};
use sysdefs::dev::sensors::{
    SENSOR_DRIVE, SENSOR_DRIVE_FAIL, SENSOR_DRIVE_ONLINE, SENSOR_DRIVE_PFAIL, SENSOR_DRIVE_REBUILD,
    SENSOR_S_CRIT, SENSOR_S_OK, SENSOR_S_UNKNOWN, SENSOR_S_WARN, SensorStatus,
};

use crate::assert::kpanic;
use crate::base::prf::printf;
use crate::base::task::{SYSTQ, Task, task_add, task_del};
use crate::dev::autoconf::{config_detach_children, config_found};
use crate::dev::bio::{BioIoctlFn, bio_register, bio_unregister};
use crate::dev::bus_dma::{Dir, MapReq, XsMap};
use crate::dev::device::{Aux, DETACH_FORCE, DVACT_DEACTIVATE, DevRef, M_DEVBUF};
#[allow(
    clippy::wildcard_imports,
    reason = "mpireg.h's registers, messages and pages, named as the C names them"
)]
use crate::dev::ic::mpireg::*;
use crate::dev::pci::pcivar::DmaRef;
use crate::dev::scsi::scsi_all::{
    INQUIRY, SCSI_BUSY, SCSI_CHECK, SCSI_OK, SCSI_QUEUE_FULL, SCSI_TERMINATED, SID_TYPE,
    SKEY_ILLEGAL_REQUEST, SSD_ERRCODE_CURRENT, SSD_ERRCODE_VALID, ScsiInquiry, ScsiInquiryData,
    ScsiSenseData, T_PROCESSOR,
};
use crate::dev::scsi::scsi_base::{
    scsi_done, scsi_io_get, scsi_io_put, scsi_ioh_add, scsi_ioh_set, scsi_iopool_init,
};
use crate::dev::scsi::scsiconf::{
    _lto2b, IoSource, LinkRef, PoolRef, SCSI_DATA_IN, SCSI_DATA_OUT, SCSI_NOSLEEP, SCSI_POLL,
    SDEV_ATAPI, SDEV_NOSYNC, SDEV_NOTAGS, SDEV_VIRTUAL, ScsiAdapter, ScsiIo, ScsiIohandler,
    ScsiLink, ScsibusAttachArgs, XS_BUSY, XS_DRIVER_STUFFUP, XS_NOERROR, XS_RESET, XS_SELTIMEOUT,
    XS_SENSE, XsBox, scsi_activate, scsi_detach_target, scsi_get_link, scsi_probe_target,
    scsi_req_detach, scsi_req_probe, scsi_strvis, scsiprint,
};
use crate::dev::sensors::{
    Ksensor, Ksensordev, SensorTaskRef, sensor_attach_pin, sensor_detach,
    sensor_task_register_shared, sensor_task_unregister, sensordev_deinstall,
    sensordev_install_pin,
};
use crate::fs::buf::MAXPHYS;
use crate::time::clock::delay;

/// `MPI_REQUEST_SIZE`: the bytes of one request frame (a slot's message, its SGL and its
/// sense buffer).
pub const MPI_REQUEST_SIZE: usize = 512;
/// `MPI_REPLY_SIZE`: the bytes of one reply frame.
pub const MPI_REPLY_SIZE: usize = 80;
/// `MPI_REPLYQ_DEPTH`: the most reply frames given to the IOC.
pub const MPI_REPLYQ_DEPTH: usize = 128;
/// `MPI_REPLY_COUNT`: reply frames per page.
pub const MPI_REPLY_COUNT: usize = PAGE_SIZE / MPI_REPLY_SIZE;
/// `MPI_MAX_SGL`: the SGL elements a request frame holds after its SCSI IO message.
pub const MPI_MAX_SGL: usize = 36;

/// `MPI_F_SPI`: a parallel SCSI (53C1030) adapter.
pub const MPI_F_SPI: u32 = 1 << 0;
/// `MPI_F_RAID`: the IOC has RAID volumes (IOC page 2's capabilities).
pub const MPI_F_RAID: u32 = 1 << 1;

/// `MPI_PG_EXTENDED`: an extended configuration page (`struct mpi_ecfg_hdr`).
pub const MPI_PG_EXTENDED: i32 = 1 << 0;
/// `MPI_PG_POLL`: the configuration request is polled, not slept on.
pub const MPI_PG_POLL: i32 = 1 << 1;

/// `M_TEMP` (`<sys/malloc.h>`): the configuration pages' scratch buffers.
const M_TEMP: i32 = 127;

/// `mpi_wait_eq`/`mpi_wait_ne`'s tries, a millisecond apart.
const MPI_WAIT_TRIES: u32 = 10000;
/// The polled configuration and port requests' time-out, in milliseconds.
const MPI_POLL_MS: u32 = 50000;
/// `mpi_inq`'s time-out, in milliseconds.
const MPI_INQ_MS: u32 = 5000;
/// The value of an empty reply queue register.
const MPI_REPLY_EMPTY: u32 = 0xffff_ffff;

/// The byte offset of a SCSI IO request's SGL in its frame (`mcb_sgl`).
const MCB_SGL: usize = size_of::<MpiMsgScsiIo>();
/// The byte offset of a SCSI IO request's sense buffer in its frame (`mcb_sense`).
const MCB_SENSE: usize = MCB_SGL + MPI_MAX_SGL * size_of::<MpiSge>();
/// The byte offset of a configuration request's page bounce (after the request).
const CFG_BOUNCE: usize = size_of::<MpiMsgConfigRequest>();

/// `mpi_inq`'s `struct inq_bundle`: the message, one SGE, the inquiry data and the sense.
const INQ_SGE: usize = size_of::<MpiMsgScsiIo>();
/// The inquiry data's offset in `mpi_inq`'s bundle.
const INQ_DATA: usize = INQ_SGE + size_of::<MpiSge>();
/// The sense buffer's offset in `mpi_inq`'s bundle.
const INQ_SENSE: usize = INQ_DATA + size_of::<ScsiInquiryData>();

/// The register block of the system interface (`MPI_DOORBELL` .. `MPI_PRIREQ_QUEUE`).
pub struct MpiRegs;

impl RegBlock for MpiRegs {
    const SIZE: usize = 0x4c;
}

/// The IOC's registers: the C's `mpi_read`/`mpi_write` and the bare accessors its macros
/// use. In host tests a scripted IOC answers in their place.
pub enum Regs {
    /// The mapped system interface registers.
    Hw(Mmio<MpiRegs>),
    /// A scripted IOC (host tests).
    #[cfg(test)]
    Fake(&'static tests::FakeIoc),
}

impl Regs {
    /// `bus_space_read_4` with no barrier (`mpi_read_intr`, `mpi_pop_reply`).
    fn read4(&self, r: usize) -> u32 {
        match self {
            Regs::Hw(m) => m.read_at::<u32>(r),
            #[cfg(test)]
            Regs::Fake(f) => f.read(r),
        }
    }

    /// `bus_space_write_4` with no barrier (`mpi_push_reply_db`, `MPI_REQ_QUEUE`).
    fn write4(&self, r: usize, v: u32) {
        match self {
            Regs::Hw(m) => m.write_at::<u32>(r, v),
            #[cfg(test)]
            Regs::Fake(f) => f.write(r, v),
        }
    }

    /// `mpi_read`: a read barrier, then the register.
    fn read(&self, r: usize) -> u32 {
        barrier();
        self.read4(r)
    }

    /// `mpi_write`: the register, then a write barrier.
    fn write(&self, r: usize, v: u32) {
        self.write4(r, v);
        barrier();
    }

    /// `mpi_read_db`.
    fn read_db(&self) -> u32 {
        self.read(MPI_DOORBELL)
    }

    /// `mpi_write_db`.
    fn write_db(&self, v: u32) {
        self.write(MPI_DOORBELL, v);
    }

    /// `mpi_read_intr`.
    fn read_intr(&self) -> u32 {
        self.read4(MPI_INTR_STATUS)
    }

    /// `mpi_write_intr`.
    fn write_intr(&self, v: u32) {
        self.write(MPI_INTR_STATUS, v);
    }

    /// `mpi_pop_reply`.
    fn pop_reply(&self) -> u32 {
        self.read4(MPI_REPLY_QUEUE)
    }

    /// `mpi_push_reply_db`.
    fn push_reply_db(&self, v: u32) {
        self.write4(MPI_REPLY_QUEUE, v);
    }

    /// `mpi_wait_eq`: `(reg & mask) == target` within ten seconds.
    fn wait_eq(&self, r: usize, mask: u32, target: u32) -> Result<(), Errno> {
        for _ in 0..MPI_WAIT_TRIES {
            if self.read(r) & mask == target {
                return Ok(());
            }
            delay(1000);
        }
        Err(Errno::ETIMEDOUT)
    }

    /// `mpi_wait_ne`: `(reg & mask) != target` within ten seconds.
    fn wait_ne(&self, r: usize, mask: u32, target: u32) -> Result<(), Errno> {
        for _ in 0..MPI_WAIT_TRIES {
            if self.read(r) & mask != target {
                return Ok(());
            }
            delay(1000);
        }
        Err(Errno::ETIMEDOUT)
    }

    /// `mpi_wait_db_int`: the doorbell interrupt is up.
    fn wait_db_int(&self) -> Result<(), Errno> {
        self.wait_ne(MPI_INTR_STATUS, MPI_INTR_STATUS_DOORBELL, 0)
    }

    /// `mpi_wait_db_ack`: the IOC took the doorbell word.
    fn wait_db_ack(&self) -> Result<(), Errno> {
        self.wait_eq(MPI_INTR_STATUS, MPI_INTR_STATUS_IOCDOORBELL, 0)
    }
}

/// What `mpi_iocfacts` learns, by value: the C's `sc_fw_*`, `sc_maxcmds`, `sc_maxchdepth`,
/// `sc_ioc_number`, `sc_buswidth`, `sc_fw_len`, `sc_repq` and the SGL geometry.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Facts {
    /// The firmware's version: major, minor, unit, dev.
    pub fw: [u8; 4],
    /// `global_credits`: the request slots.
    pub maxcmds: u16,
    /// `max_chain_depth` (ignored by the C, as here).
    pub maxchdepth: u8,
    /// `ioc_number`.
    pub ioc_number: u8,
    /// The targets on the bus: 16 on SPI, else `max_devices` (0 is 256).
    pub buswidth: u16,
    /// `fw_image_size` when the IOC boots from a downloaded image, else 0.
    pub fw_len: u32,
    /// The reply frames: `reply_queue_depth`, at most `MPI_REPLYQ_DEPTH`.
    pub repq: u16,
    /// The SGL elements after the SCSI IO message in the request frame.
    pub first_sgl_len: u16,
    /// The SGL elements of one chain frame.
    pub chain_len: u16,
    /// The data segments a transfer may have.
    pub max_sgl_len: u16,
}

/// The direction of a transfer's SGL (`MPI_SGE_FL_DIR_OUT` when the host writes).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum SglDir {
    /// The IOC writes host memory.
    In,
    /// The host's memory goes to the device.
    Out,
}

/// A request frame's SGL as `mpi_load_xs` lays it: the elements from `mcb_sgl[0]`, and the
/// SCSI IO message's `chain_offset` (32-bit words from the message's start, 0 for none).
#[derive(Clone, Copy)]
pub struct Sgl {
    /// The elements, the first `len` of them used.
    pub sge: [MpiSge; MPI_MAX_SGL],
    /// How many elements are written.
    pub len: usize,
    /// `chain_offset`.
    pub chain_offset: u8,
}

/// A configuration page header as `mpi_req_cfg_header` returns it: `struct mpi_cfg_hdr`, or
/// with `MPI_PG_EXTENDED`, `struct mpi_ecfg_hdr`.
#[derive(Clone, Copy)]
pub enum CfgHdr {
    /// A page's header.
    Basic(MpiCfgHdr),
    /// An extended page's header.
    Ext(MpiEcfgHdr),
}

impl CfgHdr {
    /// The page's length in bytes (`page_length`, or `ext_page_length`, in dwords).
    pub fn page_bytes(&self) -> usize {
        match self {
            CfgHdr::Basic(h) => usize::from(h.page_length) * 4,
            CfgHdr::Ext(h) => usize::from(u16::from_le(h.ext_page_length)) * 4,
        }
    }

    /// `MPI_PG_EXTENDED` when the header is an extended page's.
    fn flags(&self) -> i32 {
        match self {
            CfgHdr::Basic(_) => 0,
            CfgHdr::Ext(_) => MPI_PG_EXTENDED,
        }
    }
}

/// `ccb_state`, with the slot's owner: the C's `FREE`, `READY` (handed out, or answered) and
/// `QUEUED`, and the time-out policy's `Abandoned`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum CcbState {
    /// On the free list.
    Free,
    /// Handed out by `io_get`, not given to the IOC.
    Held,
    /// Given to the IOC (`mpi_start`).
    Queued,
    /// Answered: its reply, if any, is in `reply`.
    Ready,
    /// Polled past its time-out while the IOC still owns the frame: never handed out
    /// again; the late reply frees it if `io_put` came first (`put`), or makes it `Held`.
    Abandoned {
        /// `io_put` has been called.
        put: bool,
    },
}

/// `ccb_done` with `ccb_cookie`: the completion a slot's reply runs.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Done {
    /// `mpi_scsi_cmd_done`: the transfer is in the slot's map.
    Scsi,
    /// `mpi_empty_done`: the caller reads the reply itself.
    Empty,
    /// `mpi_eventnotify_done`: the event notification's slot, which stays queued.
    Event,
    /// `mpi_evt_sas_detach_done`: a target reset before the target is detached.
    SasDetach {
        /// The target the request reset.
        target: u8,
    },
    /// `mpi_eventack_done`.
    EventAck,
}

/// How a slot's reply is waited for: `mpi_start` alone, `mpi_poll` or `mpi_wait`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum How {
    /// The interrupt runs the completion.
    Intr,
    /// `mpi_poll` sees the slot `Ready` and runs it.
    Poll,
    /// `mpi_wait` sleeps on the slot and runs it.
    Wait,
}

/// `struct mpi_ccb`: one request slot. Its frame is `MPI_REQUEST_SIZE` bytes at
/// `id * MPI_REQUEST_SIZE` of `MpiState::requests`.
struct Ccb {
    /// `ccb_dmamap`: holds the transfer while the IOC owns the slot.
    map: XsMap,
    /// `ccb_state`.
    state: CcbState,
    /// `ccb_done`.
    done: Done,
    /// How the reply is waited for.
    how: How,
    /// `ccb_rcb`: the reply frame's index, or `None` for a context reply.
    reply: Option<u16>,
    /// The sync a loaded transfer's map takes at its completion (`POSTREAD` or
    /// `POSTWRITE`), none without data.
    post: Option<DmaSync>,
    /// The free list's link (`ccb_link`).
    next_free: Option<u16>,
}

/// A FIFO of reply indices threaded through `MpiState::rcb_next` (`SIMPLEQ`).
#[derive(Clone, Copy, Debug, Default)]
struct Fifo {
    /// The first index.
    head: Option<u16>,
    /// The last index.
    tail: Option<u16>,
}

impl Fifo {
    /// `SIMPLEQ_INSERT_TAIL` of frame `rcb`.
    fn push(&mut self, next: &mut [Option<u16>], rcb: u16) {
        next[usize::from(rcb)] = None;
        match self.tail {
            Some(t) => next[usize::from(t)] = Some(rcb),
            None => self.head = Some(rcb),
        }
        self.tail = Some(rcb);
    }

    /// `SIMPLEQ_FIRST` then `SIMPLEQ_REMOVE_HEAD`.
    fn pop(&mut self, next: &[Option<u16>]) -> Option<u16> {
        let rcb = self.head?;
        self.head = next[usize::from(rcb)];
        if self.head.is_none() {
            self.tail = None;
        }
        Some(rcb)
    }
}

/// What `st` guards: the frames, the slots, the reply queues and the firmware image.
struct MpiState {
    /// `sc_requests`: `maxcmds` request frames.
    requests: DmaBuf,
    /// `sc_replies`: `repq` reply frames.
    replies: DmaBuf,
    /// `sc_ccbs`.
    ccbs: MArray<Ccb>,
    /// `sc_ccb_free`'s head.
    free: Option<u16>,
    /// `rcb_link`: each reply frame's successor on its event FIFO.
    rcb_next: MArray<Option<u16>>,
    /// `sc_evt_ack_queue`: events whose ack is to be sent.
    ack_q: Fifo,
    /// `sc_evt_scan_queue`: SAS targets to reset and detach.
    scan_q: Fifo,
    /// `sc_fw`: the uploaded firmware image, kept for good.
    fw: Option<DmaBuf>,
}

/// The C's `sc_lock` data: IOC page 2's header and bytes (`sc_cfg_hdr`, `sc_vol_page`, with
/// `sc_vol_list` at its end).
struct Raid {
    /// `sc_cfg_hdr`.
    hdr: MpiCfgHdr,
    /// `sc_vol_page`: `hdr.page_length * 4` bytes, none until bio(4) is on.
    vol_page: Option<MArray<u8>>,
}

/// The adapter: `struct mpi_softc`, counted, never freed once the IOC knows its frames.
pub struct MpiCore {
    /// The registers.
    regs: Regs,
    /// `DEVNAME(sc)`.
    xname: [u8; 16],
    /// The first stage's answers.
    facts: Facts,
    /// `sc_dmat`.
    dmat: DmaRef,
    /// `sc_flags`: `MPI_F_SPI`, `MPI_F_RAID`.
    flags: AtomicU32,
    /// `sc_porttype`.
    porttype: AtomicU8,
    /// `sc_target`: -1 until `mpi_portfacts`.
    target: AtomicI32,
    /// `sc_port_wwn`.
    port_wwn: AtomicU64,
    /// `sc_node_wwn`.
    node_wwn: AtomicU64,
    /// The frames and slots (`IPL_BIO`).
    st: Mutexed<MpiState>,
    /// `sc_lock` ("mpi_lock"): IOC page 2.
    raid: Rwlocked<Raid>,
    /// `sc_scsibus`: none before `config_found` and after a detach.
    bus: Mutexed<Option<DevRef>>,
    /// `sc_iopool`.
    pool: OnceStatic<PoolRef>,
    /// `sc_evt_ack_handler`.
    evt_ack: ScsiIohandler,
    /// `sc_evt_scan_handler`.
    evt_detach: ScsiIohandler,
    /// `sc_evt_rescan`.
    rescan: Task,
    /// `sc_sensordev`.
    sensdev: Ksensordev,
    /// `sc_sensors`, one per RAID volume (every entry made once the array is set).
    sensors: OnceStatic<MArray<Option<MArc<Ksensor>>>>,
    /// The sensor task.
    task: Mutexed<Option<SensorTaskRef>>,
    /// `sc_ioctl == mpi_ioctl`: bio(4) is on.
    bio_on: AtomicBool,
    /// A stray reply has been reported.
    stray: AtomicBool,
}

/// What the bus front hands [`mpi_attach`].
pub struct MpiAttach<'a> {
    /// The adapter's device.
    pub dev: &'a DevRef,
    /// Its name.
    pub xname: [u8; 16],
    /// The system interface registers.
    pub regs: Regs,
    /// The bus's DMA tag (`sc_dmat`).
    pub dmat: DmaRef,
    /// A parallel SCSI adapter (`MPI_F_SPI`).
    pub spi: bool,
    /// The front's cell for the core, set once the IOC is told where the frames are.
    pub cell: &'a OnceStatic<MArc<MpiCore>>,
    /// The front's bio(4) entry.
    pub bio: BioIoctlFn,
}

/// The work a reply leaves to run with no lock held.
enum Work {
    /// `scsi_done` of a finished transfer.
    Scsi(XsBox),
    /// `mpi_eventnotify_done` of the event in reply frame `rcb`.
    Event {
        /// The reply frame (held until `mpi_eventnotify_free`).
        rcb: u16,
        /// The event's reply.
        enp: MpiMsgEventReply,
        /// Its data, read as a SAS device status change.
        ch: MpiEvtSasChange,
    },
    /// `mpi_evt_sas_detach_done`: detach `target`, then give the slot back.
    SasDetach {
        /// The target reset.
        target: u8,
        /// The slot.
        io: ScsiIo,
    },
    /// `scsi_io_put` of a finished internal request.
    Put(ScsiIo),
    /// `wakeup_one` of `mpi_wait`'s channel.
    Wake(*const Ccb),
    /// A reply no slot waits for (bug 1108): reported once.
    Stray(u32),
}

/// `mpi_switch`: the scsibus's adapter.
pub struct MpiAdapter(MArc<MpiCore>);

/// The io pool's source (`mpi_get_ccb`, `mpi_put_ccb`).
pub struct MpiIo(MArc<MpiCore>);

/// A SCSI IO request's outcome from its error reply (`mpi_scsi_cmd_done`).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct MpiXsResult {
    /// `xs->error`.
    pub error: i32,
    /// `xs->status`.
    pub status: u8,
    /// `xs->resid`.
    pub resid: usize,
    /// The sense is valid and copied.
    pub sense: bool,
}

/// `DEVNAME(sc)` of a name's bytes.
fn xname_str(xname: &[u8; 16]) -> &str {
    let len = xname.iter().position(|&b| b == 0).unwrap_or(xname.len());
    core::str::from_utf8(&xname[..len]).unwrap_or("?")
}

/// `DEVNAME(sc)`.
fn devname(core: &MpiCore) -> &str {
    xname_str(&core.xname)
}

/// The slot of `io` (`ScsiIo(id + 1)`); a value no `io_get` handed out is a panic.
fn mpi_io_id(core: &MpiCore, io: ScsiIo) -> usize {
    match io.0.checked_sub(1) {
        Some(id) if id < usize::from(core.facts.maxcmds) => id,
        _ => kpanic(format_args!("{}: bad request slot {}", devname(core), io.0)),
    }
}

/// `sc_iopool`, made before the core is shared.
fn mpi_pool(core: &MpiCore) -> &PoolRef {
    match core.pool.get() {
        Some(pool) => pool,
        None => kpanic(format_args!("{}: no io pool", devname(core))),
    }
}

/// `sc_scsibus`, if attached.
fn mpi_bus(core: &MpiCore) -> Option<DevRef> {
    core.bus.lock().clone()
}

/// The byte offset of slot `id`'s request frame.
const fn req_off(id: usize) -> usize {
    id * MPI_REQUEST_SIZE
}

/// `mpi_dvatosge`: an SGE's 64-bit address.
fn mpi_dvatosge(sge: &mut MpiSge, dva: u64) {
    sge.sg_addr_lo = (dva as u32).to_le();
    sge.sg_addr_hi = ((dva >> 32) as u32).to_le();
}

/// The bus address of slot `id`'s frame, plus `off` (`ccb_cmd_dva`; the frames lie below
/// 4 GiB, bug 1118).
fn mpi_cmd_dva(st: &MpiState, id: usize, off: usize) -> u32 {
    (st.requests.seg().addr as u32).wrapping_add((req_off(id) + off) as u32)
}

/// `mpi_attach`: the IOC brought to the operational state, its port configured, the
/// scsibus attached and the sensors made.
///
/// # Errors
///
/// `EIO` when a step fails, its line printed; after the IOC knows the frames, the core stays
/// in `a.cell` with the IOC's interrupts masked.
pub fn mpi_attach(a: MpiAttach<'_>) -> Result<(), Errno> {
    printf(format_args!("\n"));
    let name = xname_str(&a.xname);
    let regs = a.regs;

    // disable interrupts
    regs.write(MPI_INTR_MASK, MPI_INTR_MASK_REPLY | MPI_INTR_MASK_DOORBELL);

    if mpi_init(&regs).is_err() {
        printf(format_args!("{name}: unable to initialise\n"));
        return Err(Errno::EIO);
    }

    let Ok(facts) = mpi_iocfacts(&regs, a.spi) else {
        printf(format_args!("{name}: unable to get iocfacts\n"));
        return Err(Errno::EIO);
    };

    // error already printed
    let (requests, ccbs) = mpi_alloc_ccbs(name, a.dmat, &facts)?;

    let Some((replies, rcb_next)) = mpi_alloc_replies(a.dmat, &facts) else {
        printf(format_args!("{name}: unable to allocate reply space\n"));
        return Err(Errno::ENOMEM);
    };

    let Some(core) = mpi_core(
        regs,
        a.xname,
        facts,
        a.dmat,
        a.spi,
        (requests, ccbs),
        (replies, rcb_next),
    ) else {
        printf(format_args!("{name}: unable to allocate ccbs\n"));
        return Err(Errno::ENOMEM);
    };
    let _ = a.cell.set(core.clone());

    if let Err(e) = mpi_attach_ioc(&core, a.dev, a.bio) {
        // The IOC may own the frames: mask it and keep the core (bug 1119).
        core.regs
            .write(MPI_INTR_MASK, MPI_INTR_MASK_REPLY | MPI_INTR_MASK_DOORBELL);
        return Err(e);
    }
    Ok(())
}

/// The core of the IOC's first-stage answers and frames, with its io pool and its rescan
/// task: `None` when an allocation fails.
fn mpi_core(
    regs: Regs,
    xname: [u8; 16],
    facts: Facts,
    dmat: DmaRef,
    spi: bool,
    (requests, ccbs): (DmaBuf, MArray<Ccb>),
    (replies, rcb_next): (DmaBuf, MArray<Option<u16>>),
) -> Option<MArc<MpiCore>> {
    let free = ccbs.len().checked_sub(1).map(|i| i as u16);
    let st = MpiState {
        requests,
        replies,
        ccbs,
        free,
        rcb_next,
        ack_q: Fifo::default(),
        scan_q: Fifo::default(),
        fw: None,
    };
    let core = MArc::new(
        M_DEVBUF,
        M_WAITOK | M_CANFAIL,
        MpiCore {
            regs,
            xname,
            facts,
            dmat,
            flags: AtomicU32::new(if spi { MPI_F_SPI } else { 0 }),
            porttype: AtomicU8::new(0),
            target: AtomicI32::new(-1),
            port_wwn: AtomicU64::new(0),
            node_wwn: AtomicU64::new(0),
            st: Mutexed::new(IPL_BIO, st),
            raid: Rwlocked::new(
                "mpi_lock",
                Raid {
                    hdr: zeroed(),
                    vol_page: None,
                },
            ),
            bus: Mutexed::new(IPL_BIO, None),
            pool: OnceStatic::new(),
            evt_ack: ScsiIohandler::new(),
            evt_detach: ScsiIohandler::new(),
            rescan: Task::unset(),
            sensdev: Ksensordev::new(),
            sensors: OnceStatic::new(),
            task: Mutexed::new(IPL_BIO, None),
            bio_on: AtomicBool::new(false),
            stray: AtomicBool::new(false),
        },
    )?;
    let pool = scsi_iopool_init(Some(Box::new(MpiIo(core.clone()))), M_WAITOK | M_CANFAIL)?;
    let _ = core.pool.set(pool);
    core.rescan
        .set_shared(mpi_fc_rescan, MArc::erase(core.clone()));
    Some(core)
}

/// `mpi_attach`'s second stage, from `mpi_iocinit` on: every failure prints its line.
fn mpi_attach_ioc(core: &MArc<MpiCore>, dev: &DevRef, bio: BioIoctlFn) -> Result<(), Errno> {
    let name = devname(core);
    let fail = |what: &str| {
        printf(format_args!("{name}: {what}\n"));
        Err(Errno::EIO)
    };

    if mpi_iocinit(core).is_err() {
        return fail("unable to send iocinit");
    }

    // spin until we're operational
    if core
        .regs
        .wait_eq(MPI_DOORBELL, MPI_DOORBELL_STATE, MPI_DOORBELL_STATE_OPER)
        .is_err()
    {
        printf(format_args!(
            "{name}: state: 0x{:08x}\n",
            core.regs.read_db() & MPI_DOORBELL_STATE
        ));
        return fail("operational state timeout");
    }

    mpi_push_replies(core);

    if mpi_portfacts(core).is_err() {
        return fail("unable to get portfacts");
    }

    if mpi_cfg_coalescing(core).is_err() {
        return fail("unable to configure coalescing");
    }

    let porttype = core.porttype.load(Ordering::Relaxed);
    if porttype == MPI_PORTFACTS_PORTTYPE_SAS {
        scsi_ioh_set(
            &core.evt_detach,
            mpi_pool(core),
            mpi_evt_sas_detach,
            MArc::erase(core.clone()),
        );
    }
    if (porttype == MPI_PORTFACTS_PORTTYPE_SAS || porttype == MPI_PORTFACTS_PORTTYPE_FC)
        && mpi_eventnotify(core).is_err()
    {
        return fail("unable to enable events");
    }

    if mpi_portenable(core).is_err() {
        return fail("unable to enable port");
    }

    if mpi_fwupload(core).is_err() {
        return fail("unable to upload firmware");
    }

    if mpi_manufacturing(core).is_err() {
        return fail("unable to fetch manufacturing info");
    }

    match porttype {
        MPI_PORTFACTS_PORTTYPE_SCSI => {
            if mpi_cfg_spi_port(core).is_err() {
                return fail("unable to configure spi");
            }
            mpi_squash_ppr(core);
        }
        MPI_PORTFACTS_PORTTYPE_SAS if mpi_cfg_sas(core).is_err() => {
            return fail("unable to configure sas");
        }
        MPI_PORTFACTS_PORTTYPE_FC if mpi_cfg_fc(core).is_err() => {
            return fail("unable to configure fc");
        }
        _ => {}
    }

    // get raid pages
    mpi_get_raid(core);
    if core.flags.load(Ordering::Relaxed) & MPI_F_RAID != 0 {
        mpi_attach_bio(core, dev, bio);
    }

    let target = core.target.load(Ordering::Relaxed);
    let buswidth = core.facts.buswidth;
    let saa = ScsibusAttachArgs {
        saa_adapter: LoanSlot::new(Some(Box::new(MpiAdapter(core.clone())))),
        saa_pool: Some(mpi_pool(core).clone()),
        saa_wwpn: core.port_wwn.load(Ordering::Relaxed),
        saa_wwnn: core.node_wwn.load(Ordering::Relaxed),
        saa_quirks: 0,
        saa_flags: 0,
        saa_openings: (core.facts.maxcmds / buswidth).max(16),
        saa_adapter_target: target as u16,
        saa_adapter_buswidth: buswidth,
        saa_luns: 8,
    };
    let bus = config_found(dev, &Aux::Typed(&saa), Some(&scsiprint));
    *core.bus.lock() = bus;

    // do domain validation
    if porttype == MPI_PORTFACTS_PORTTYPE_SCSI {
        mpi_run_ppr(core);
    }

    // enable interrupts
    core.regs.write(MPI_INTR_MASK, MPI_INTR_MASK_DOORBELL);

    let _ = mpi_create_sensors(core);
    Ok(())
}

/// The bio(4) half of `mpi_attach`: the registration and IOC page 2. The C panics on each
/// failure; here its text is a line and bio stays off (bug 1120), the registration taken
/// back so no dead entry outlives the device (the registry looks up by name).
fn mpi_attach_bio(core: &MArc<MpiCore>, dev: &DevRef, bio: BioIoctlFn) {
    let name = devname(core);
    if bio_register(dev, bio).is_err() {
        printf(format_args!("{name}: controller registration failed\n"));
        return;
    }
    let pg2 = 'pg2: {
        let Ok(CfgHdr::Basic(hdr)) =
            mpi_req_cfg_header(core, MPI_CONFIG_REQ_PAGE_TYPE_IOC, 2, 0, MPI_PG_POLL)
        else {
            printf(format_args!("{name}: can't get IOC page 2 hdr\n"));
            break 'pg2 None;
        };
        let len = usize::from(hdr.page_length) * 4;
        let Some(mut page) = MArray::new(M_TEMP, M_WAITOK | M_CANFAIL, len, |_| 0u8) else {
            printf(format_args!(
                "{name}: can't get memory for IOC page 2, bio disabled\n"
            ));
            break 'pg2 None;
        };
        if mpi_req_cfg_page(core, 0, MPI_PG_POLL, &CfgHdr::Basic(hdr), true, &mut page).is_err() {
            printf(format_args!("{name}: can't get IOC page 2\n"));
            break 'pg2 None;
        }
        Some((hdr, page))
    };
    let Some((hdr, page)) = pg2 else {
        bio_unregister(dev);
        return;
    };
    let mut raid = core.raid.write();
    raid.hdr = hdr;
    raid.vol_page = Some(page);
    drop(raid);
    core.bio_on.store(true, Ordering::Release);
}

/// `mpi_cfg_spi_port`: the port's SCSI id, response ids and bus timer set to the
/// initiator's.
fn mpi_cfg_spi_port(core: &MArc<MpiCore>) -> Result<(), Errno> {
    let hdr = mpi_cfg_header(core, MPI_CONFIG_REQ_PAGE_TYPE_SCSI_SPI_PORT, 1, 0x0)?;
    let mut port: MpiCfgSpiPortPg1 = zeroed();
    mpi_cfg_page(core, 0x0, &hdr, true, &mut port)?;

    let target = core.target.load(Ordering::Relaxed);
    let resp_ids = (1u32.wrapping_shl(target as u32) as u16).to_le();
    if i32::from(port.port_scsi_id) == target
        && port.port_resp_ids == resp_ids
        && port.on_bus_timer_value != 0
    {
        return Ok(());
    }

    port.port_scsi_id = target as u8;
    port.port_resp_ids = resp_ids;
    port.on_bus_timer_value = 0x0700_0000u32.to_le(); // XXX magic

    if mpi_cfg_page(core, 0x0, &hdr, false, &mut port).is_err() {
        printf(format_args!(
            "{}: unable to configure port scsi id\n",
            devname(core)
        ));
        return Err(Errno::EIO);
    }
    Ok(())
}

/// `mpi_squash_ppr`: every target's requested transfer parameters cleared.
fn mpi_squash_ppr(core: &MArc<MpiCore>) {
    for i in 0..u32::from(core.facts.buswidth) {
        let Ok(hdr) = mpi_cfg_header(core, MPI_CONFIG_REQ_PAGE_TYPE_SCSI_SPI_DEV, 1, i) else {
            return;
        };
        let mut page: MpiCfgSpiDevPg1 = zeroed();
        if mpi_cfg_page(core, i, &hdr, true, &mut page).is_err() {
            return;
        }

        page.req_params1 = 0x0;
        page.req_offset = 0x0;
        page.req_period = 0x0;
        page.req_params2 = 0x0;
        page.configuration = 0;

        if mpi_cfg_page(core, i, &hdr, false, &mut page).is_err() {
            return;
        }
    }
}

/// `mpi_run_ppr`: domain validation of each target, then of each RAID physical disk.
fn mpi_run_ppr(core: &MArc<MpiCore>) {
    let Ok(hdr) = mpi_cfg_header(core, MPI_CONFIG_REQ_PAGE_TYPE_SCSI_SPI_PORT, 0, 0x0) else {
        return;
    };
    let mut port_pg: MpiCfgSpiPortPg0 = zeroed();
    if mpi_cfg_page(core, 0x0, &hdr, true, &mut port_pg).is_err() {
        return;
    }
    let (period, offset) = (port_pg.min_period, port_pg.max_offset);

    if let Some(bus) = mpi_bus(core) {
        for i in 0..i32::from(core.facts.buswidth) {
            let Some(link) = scsi_get_link(&bus, i, 0) else {
                continue;
            };

            // do not ppr volumes
            if link.flags_isset(SDEV_VIRTUAL) {
                continue;
            }

            let mut tries = 0;
            while mpi_ppr(core, Some(&link), None, period, offset, tries) == Err(Errno::EAGAIN) {
                tries += 1;
            }
        }
    }

    if core.flags.load(Ordering::Relaxed) & MPI_F_RAID == 0 {
        return;
    }

    let Ok(hdr) = mpi_cfg_header(core, MPI_CONFIG_REQ_PAGE_TYPE_IOC, 3, 0x0) else {
        return;
    };

    let pagelen = hdr.page_bytes(); // dwords to bytes
    let Some(mut physdisk_pg) = MArray::new(M_TEMP, M_WAITOK | M_CANFAIL, pagelen, |_| 0u8) else {
        return;
    };
    if mpi_req_cfg_page(core, 0, MPI_PG_POLL, &hdr, true, &mut physdisk_pg).is_err() {
        return;
    }

    let head = size_of::<MpiCfgIocPg3>();
    let no_phys_disks = physdisk_pg
        .get(offset_of!(MpiCfgIocPg3, no_phys_disks))
        .copied()
        .unwrap_or(0);
    for i in 0..usize::from(no_phys_disks) {
        let Some(physdisk) =
            pod::at::<MpiCfgRaidPhysdisk>(&physdisk_pg, head + i * size_of::<MpiCfgRaidPhysdisk>())
        else {
            break;
        };

        if physdisk.phys_disk_ioc != core.facts.ioc_number {
            continue;
        }

        let mut tries = 0;
        while mpi_ppr(core, None, Some(&physdisk), period, offset, tries) == Err(Errno::EAGAIN) {
            tries += 1;
        }
    }
}

/// `mpi_ppr`: one try (`try` 0 to 2: U320, U160, U80) of a target's, or a physical disk's,
/// transfer negotiation.
///
/// # Errors
///
/// `EAGAIN` when the IOC rejected the try's parameters, `EIO` otherwise.
fn mpi_ppr(
    core: &MArc<MpiCore>,
    link: Option<&ScsiLink>,
    physdisk: Option<&MpiCfgRaidPhysdisk>,
    period: u8,
    offset: u8,
    r#try: i32,
) -> Result<(), Errno> {
    if r#try >= 3 {
        return Err(Errno::EIO);
    }

    let (address, id, raid, quirks) = match (physdisk, link) {
        (Some(pd), _) => (
            (u32::from(pd.phys_disk_bus) << 8) | u32::from(pd.phys_disk_id),
            i32::from(pd.phys_disk_num),
            true,
            0,
        ),
        (None, Some(link)) => {
            if link.inqdata().device & SID_TYPE == T_PROCESSOR {
                return Err(Errno::EIO);
            }
            (
                u32::from(link.target),
                i32::from(link.target),
                false,
                link.quirks(),
            )
        }
        (None, None) => return Err(Errno::EIO),
    };

    let hdr0 = mpi_cfg_header(core, MPI_CONFIG_REQ_PAGE_TYPE_SCSI_SPI_DEV, 0, address)
        .map_err(|_| Errno::EIO)?;
    let hdr1 = mpi_cfg_header(core, MPI_CONFIG_REQ_PAGE_TYPE_SCSI_SPI_DEV, 1, address)
        .map_err(|_| Errno::EIO)?;

    let mut pg1: MpiCfgSpiDevPg1 = zeroed();
    mpi_cfg_page(core, address, &hdr1, true, &mut pg1).map_err(|_| Errno::EIO)?;

    pg1.req_params1 = 0;
    pg1.req_offset = offset;
    pg1.req_period = period;
    pg1.req_params2 &= !MPI_CFG_SPI_DEV_1_REQPARAMS_WIDTH;

    if raid || quirks & SDEV_NOSYNC == 0 {
        pg1.req_params2 |= MPI_CFG_SPI_DEV_1_REQPARAMS_WIDTH_WIDE;

        match r#try {
            1 => pg1.req_period = 0x09, // U160
            2 => pg1.req_period = 0x0a, // U80
            _ => {}                     // U320
        }

        if pg1.req_period < 0x09 {
            // Ultra320: enable QAS & PACKETIZED
            pg1.req_params1 |=
                MPI_CFG_SPI_DEV_1_REQPARAMS_QAS | MPI_CFG_SPI_DEV_1_REQPARAMS_PACKETIZED;
        }
        if pg1.req_period < 0xa {
            // >= Ultra160: enable dual xfers
            pg1.req_params1 |= MPI_CFG_SPI_DEV_1_REQPARAMS_DUALXFERS;
        }
    }

    mpi_cfg_page(core, address, &hdr1, false, &mut pg1).map_err(|_| Errno::EIO)?;
    mpi_cfg_page(core, address, &hdr1, true, &mut pg1).map_err(|_| Errno::EIO)?;

    mpi_inq(core, id as u16, raid).map_err(|_| Errno::EIO)?;

    let mut pg0: MpiCfgSpiDevPg0 = zeroed();
    mpi_cfg_page(core, address, &hdr0, true, &mut pg0).map_err(|_| Errno::EIO)?;

    let info = u32::from_le(pg0.information);
    // the C's `(info & 0x07) == 0`
    if info.trailing_zeros() >= 3 && r#try == 0 {
        // U320 ppr rejected
        return Err(Errno::EAGAIN);
    }
    if (info >> 8) & 0xff > 0x09 && r#try == 1 {
        // U160 ppr rejected
        return Err(Errno::EAGAIN);
    }
    if info & 0x0e != 0 {
        // ppr rejected
        return Err(Errno::EAGAIN);
    }

    let mhz = match pg0.neg_period {
        0x08 => 160,
        0x09 => 80,
        0x0a => 40,
        0x0b => 20,
        0x0c => 10,
        _ => 0,
    };
    let bit = |p: u8, f: u8| i32::from(p & f != 0);

    printf(format_args!(
        "{}: {} {} {} at {}MHz width {}bit offset {} QAS {} DT {} IU {}\n",
        devname(core),
        if raid { "phys disk" } else { "target" },
        id,
        if mhz != 0 { "Sync" } else { "Async" },
        mhz,
        if pg0.neg_params2 & MPI_CFG_SPI_DEV_0_NEGPARAMS_WIDTH_WIDE != 0 {
            16
        } else {
            8
        },
        pg0.neg_offset,
        bit(pg0.neg_params1, MPI_CFG_SPI_DEV_0_NEGPARAMS_QAS),
        bit(pg0.neg_params1, MPI_CFG_SPI_DEV_0_NEGPARAMS_DUALXFERS),
        bit(pg0.neg_params1, MPI_CFG_SPI_DEV_0_NEGPARAMS_PACKETIZED),
    ));

    Ok(())
}

/// The request frame of `mpi_inq`: an INQUIRY of `target` (a physical disk's through the
/// RAID pass-through) into the bundle's own inquiry data, with its sense after it. Its SGE
/// covers the inquiry data's length (bug 1109; the C gives the CDB's 6 bytes).
fn mpi_inq_frame(target: u16, physdisk: bool, cmd_dva: u64) -> (MpiMsgScsiIo, MpiSge) {
    let mut inq: ScsiInquiry = zeroed();
    inq.opcode = INQUIRY;
    _lto2b(size_of::<ScsiInquiryData>() as u32, &mut inq.length);

    let mut io: MpiMsgScsiIo = zeroed();
    io.function = if physdisk {
        MPI_FUNCTION_RAID_SCSI_IO_PASSTHROUGH
    } else {
        MPI_FUNCTION_SCSI_IO_REQUEST
    };
    // bus is always 0
    io.target_id = target as u8;
    io.cdb_length = size_of::<ScsiInquiry>() as u8;
    io.sense_buf_len = size_of::<ScsiSenseData>() as u8;
    io.msg_flags = MPI_SCSIIO_SENSE_BUF_ADDR_WIDTH_64;
    // always lun 0
    io.direction = MPI_SCSIIO_DIR_READ;
    io.tagging = MPI_SCSIIO_ATTR_NO_DISCONNECT;
    let cdb = bytes_of(slice::from_ref(&inq));
    io.cdb[..cdb.len()].copy_from_slice(cdb);
    io.data_length = (size_of::<ScsiInquiryData>() as u32).to_le();
    io.sense_buf_low_addr = (cmd_dva as u32).wrapping_add(INQ_SENSE as u32).to_le();

    let mut sge: MpiSge = zeroed();
    sge.sg_hdr = (MPI_SGE_FL_TYPE_SIMPLE
        | MPI_SGE_FL_SIZE_64
        | MPI_SGE_FL_LAST
        | MPI_SGE_FL_EOB
        | MPI_SGE_FL_EOL
        | size_of::<ScsiInquiryData>() as u32)
        .to_le();
    mpi_dvatosge(&mut sge, cmd_dva + INQ_DATA as u64);
    (io, sge)
}

/// `mpi_inq`: an INQUIRY of `target` (domain validation), polled.
fn mpi_inq(core: &MArc<MpiCore>, target: u16, physdisk: bool) -> Result<(), Errno> {
    let io = scsi_io_get(mpi_pool(core), SCSI_NOSLEEP).ok_or(Errno::EIO)?;
    let id = mpi_io_id(core, io);
    {
        let mut st = core.st.lock();
        let dva = st.requests.seg().addr + req_off(id) as u64;
        let (msg, sge) = mpi_inq_frame(target, physdisk, dva);
        st.requests.write(req_off(id), msg);
        st.requests.write(req_off(id) + INQ_SGE, sge);
        st.ccbs[id].done = Done::Empty;
    }

    if mpi_poll(core, id, MPI_INQ_MS).is_err() {
        // The slot is abandoned; putting it back is safe (bug 1104).
        scsi_io_put(mpi_pool(core), io);
        return Err(Errno::EIO);
    }

    mpi_take_reply(core, id, |_, _| ());
    scsi_io_put(mpi_pool(core), io);
    Ok(())
}

/// `mpi_cfg_sas`: SATA's queue depth set to 32 on the SAS IO unit. Its errors give 0, as
/// the C (bug 1113, kept).
fn mpi_cfg_sas(core: &MArc<MpiCore>) -> Result<(), Errno> {
    let Ok(ehdr) = mpi_ecfg_header(core, MPI_CONFIG_REQ_EXTPAGE_TYPE_SAS_IO_UNIT, 1, 0) else {
        return Ok(());
    };

    let pagelen = ehdr.page_bytes();
    let Some(mut pg) = MArray::new(M_TEMP, M_NOWAIT, pagelen, |_| 0u8) else {
        return Err(Errno::ENOMEM);
    };

    if mpi_req_cfg_page(core, 0, MPI_PG_POLL, &ehdr, true, &mut pg).is_err() {
        return Ok(());
    }

    let depth = offset_of!(MpiCfgSasIouPg1, max_sata_q_depth);
    if let Some(d) = pg.get_mut(depth)
        && *d != 32
    {
        *d = 32;
        let _ = mpi_req_cfg_page(core, 0, MPI_PG_POLL, &ehdr, false, &mut pg);
    }
    Ok(())
}

/// `mpi_cfg_fc`: the port's names read, and its page 1 set to report errors at once and
/// rescans verbosely.
fn mpi_cfg_fc(core: &MArc<MpiCore>) -> Result<(), Errno> {
    let name = devname(core);
    let fail = |what: &str| {
        printf(format_args!("{name}: {what}\n"));
        Err(Errno::EIO)
    };

    let Ok(hdr) = mpi_cfg_header(core, MPI_CONFIG_REQ_PAGE_TYPE_FC_PORT, 0, 0) else {
        return fail("unable to fetch FC port header 0");
    };
    let mut pg0: MpiCfgFcPortPg0 = zeroed();
    if mpi_cfg_page(core, 0, &hdr, true, &mut pg0).is_err() {
        return fail("unable to fetch FC port page 0");
    }

    core.port_wwn
        .store(u64::from_le(pg0.wwpn), Ordering::Relaxed);
    core.node_wwn
        .store(u64::from_le(pg0.wwnn), Ordering::Relaxed);

    // configure port config more to our liking
    let Ok(hdr) = mpi_cfg_header(core, MPI_CONFIG_REQ_PAGE_TYPE_FC_PORT, 1, 0) else {
        return fail("unable to fetch FC port header 1");
    };
    let mut pg1: MpiCfgFcPortPg1 = zeroed();
    if mpi_cfg_page(core, 0, &hdr, true, &mut pg1).is_err() {
        return fail("unable to fetch FC port page 1");
    }

    pg1.flags |=
        (MPI_CFG_FC_PORT_0_FLAGS_IMMEDIATE_ERROR | MPI_CFG_FC_PORT_0_FLAGS_VERBOSE_RESCAN).to_le();

    if mpi_cfg_page(core, 0, &hdr, false, &mut pg1).is_err() {
        return fail("unable to set FC port page 1");
    }
    Ok(())
}

/// `mpi_detach` (the C's is empty, bug 1117): the scsibus and its children detached, bio(4)
/// and the sensors taken off, the rescan task deleted and the IOC's interrupts masked. The
/// front disestablishes its interrupt after it; the core and its frames stay.
///
/// # Errors
///
/// A child's refusal to detach, from `config_detach_children`; nothing is taken off then.
pub fn mpi_detach(core: &MArc<MpiCore>, dev: &DevRef, flags: i32) -> Result<(), Errno> {
    config_detach_children(dev, flags)?;
    // The scsibus's handle is dropped outside the `IPL_BIO` mutex that held it.
    let bus = core.bus.lock().take();
    drop(bus);

    if core.bio_on.swap(false, Ordering::AcqRel) {
        bio_unregister(dev);
    }

    // The refresh holds its task's lock and takes `raid`: never unregister under `raid`.
    let task = core.task.lock().take();
    if let Some(task) = task {
        sensor_task_unregister(&task);
    }
    if let Some(sensors) = core.sensors.get() {
        for s in sensors.iter().flatten() {
            if s.is_attached() {
                sensor_detach(&core.sensdev, s);
            }
        }
        sensordev_deinstall(&core.sensdev);
    }

    task_del(&SYSTQ, &core.rescan);
    core.regs
        .write(MPI_INTR_MASK, MPI_INTR_MASK_REPLY | MPI_INTR_MASK_DOORBELL);
    Ok(())
}

/// `mpi_intr`: every reply the IOC posted, handled. 1 when there was one.
pub fn mpi_intr(core: &MArc<MpiCore>) -> i32 {
    if core.regs.read_intr() & MPI_INTR_STATUS_REPLY == 0 {
        return 0;
    }

    let mut rv = 0;
    loop {
        let reg = core.regs.pop_reply();
        if reg == MPI_REPLY_EMPTY {
            break;
        }
        if let Some(w) = mpi_reply(core, reg) {
            mpi_run(core, w);
        }
        rv = 1;
    }
    rv
}

/// `mpi_reply`: the reply `reg` decoded under `st` (an address reply's frame index, or a
/// context reply's slot; both checked, bug 1108), its slot made `Ready`, and the slot's
/// completion run when the interrupt owns it. What is left to do with no lock is returned.
fn mpi_reply(core: &MArc<MpiCore>, reg: u32) -> Option<Work> {
    let mut g = core.st.lock();
    let st = &mut *g;

    let (rcb, id) = if reg & MPI_REPLY_QUEUE_ADDRESS != 0 {
        let reply_dva = (reg & MPI_REPLY_QUEUE_ADDRESS_MASK) << 1;
        let off = reply_dva.wrapping_sub(st.replies.seg().addr as u32) as usize;
        let i = off / MPI_REPLY_SIZE;
        if !off.is_multiple_of(MPI_REPLY_SIZE) || i >= usize::from(core.facts.repq) {
            return Some(Work::Stray(reg));
        }
        st.replies.sync(off, MPI_REPLY_SIZE, DmaSync::POSTREAD);
        let reply: MpiMsgReply = st.replies.read(off);
        (Some(i as u16), u32::from_le(reply.msg_context) as usize)
    } else {
        match reg & MPI_REPLY_QUEUE_TYPE_MASK {
            MPI_REPLY_QUEUE_TYPE_INIT => (None, (reg & MPI_REPLY_QUEUE_CONTEXT) as usize),
            // The C panics on any other type; here the word is dropped as a stray reply
            // (bug 1125).
            _ => return Some(Work::Stray(reg)),
        }
    };

    let state = st.ccbs.get(id).map(|ccb| ccb.state);
    match state {
        Some(CcbState::Queued) => {}
        Some(CcbState::Abandoned { put }) => {
            // A late reply to a timed-out poll: the frame is the driver's again.
            if let Some(r) = rcb {
                mpi_push_reply(&core.regs, st, r);
            }
            st.requests.sync(
                req_off(id),
                MPI_REQUEST_SIZE,
                DmaSync::POSTREAD | DmaSync::POSTWRITE,
            );
            if put {
                mpi_free_slot(st, id);
            } else {
                st.ccbs[id].state = CcbState::Held;
            }
            return None;
        }
        _ => {
            if let Some(r) = rcb {
                mpi_push_reply(&core.regs, st, r);
            }
            return Some(Work::Stray(reg));
        }
    }

    st.requests.sync(
        req_off(id),
        MPI_REQUEST_SIZE,
        DmaSync::POSTREAD | DmaSync::POSTWRITE,
    );
    let ccb = &mut st.ccbs[id];
    ccb.state = CcbState::Ready;
    ccb.reply = rcb;

    match ccb.how {
        How::Poll => None,
        How::Wait => Some(Work::Wake(ptr::from_ref(&st.ccbs[id]))),
        How::Intr => mpi_done(core, st, id, reg),
    }
}

/// `ccb->ccb_done(ccb)`: slot `id`'s completion, under `st`.
fn mpi_done(core: &MArc<MpiCore>, st: &mut MpiState, id: usize, reg: u32) -> Option<Work> {
    match st.ccbs[id].done {
        Done::Scsi => Some(Work::Scsi(mpi_scsi_cmd_done(core, st, id))),
        Done::Empty => None,
        Done::Event => {
            // The notification's slot stays with the IOC for the next event.
            let ccb = &mut st.ccbs[id];
            ccb.state = CcbState::Queued;
            let Some(rcb) = ccb.reply.take() else {
                return Some(Work::Stray(reg));
            };
            let off = usize::from(rcb) * MPI_REPLY_SIZE;
            Some(Work::Event {
                rcb,
                enp: st.replies.read(off),
                ch: st.replies.read(off + size_of::<MpiMsgEventReply>()),
            })
        }
        Done::SasDetach { target } => {
            if let Some(r) = st.ccbs[id].reply.take() {
                mpi_push_reply(&core.regs, st, r);
            }
            Some(Work::SasDetach {
                target,
                io: ScsiIo(id + 1),
            })
        }
        Done::EventAck => {
            if let Some(r) = st.ccbs[id].reply.take() {
                mpi_push_reply(&core.regs, st, r);
            }
            Some(Work::Put(ScsiIo(id + 1)))
        }
    }
}

/// What a reply left to do, run with no lock held.
fn mpi_run(core: &MArc<MpiCore>, w: Work) {
    match w {
        Work::Scsi(xs) => scsi_done(xs),
        Work::Event { rcb, enp, ch } => mpi_eventnotify_done(core, rcb, &enp, &ch),
        Work::SasDetach { target, io } => mpi_evt_sas_detach_done(core, target, io),
        Work::Put(io) => scsi_io_put(mpi_pool(core), io),
        Work::Wake(chan) => wakeup_one(chan),
        Work::Stray(reg) => {
            if !core.stray.swap(true, Ordering::Relaxed) {
                printf(format_args!("{}: stray reply 0x{reg:08x}\n", devname(core)));
            }
        }
    }
}

/// `mpi_dmamem_alloc`: `size` bytes of zeroed DMA memory, below 4 GiB when the IOC takes a
/// 32-bit address of it (bug 1118).
fn mpi_dmamem_alloc(dmat: DmaRef, size: usize, below4g: bool) -> Option<DmaBuf> {
    let req = DmaReq {
        size,
        align: PAGE_SIZE,
        range: below4g.then_some((0, 0xffff_ffff)),
        nowait: true,
        zero: true,
        ..DmaReq::default()
    };
    let buf = DmaBuf::alloc(dmat.memory(), &req).ok()?;
    let seg = buf.seg();
    if below4g && seg.addr + seg.len as u64 > 0x1_0000_0000 {
        return None;
    }
    Some(buf)
}

/// `mpi_alloc_ccbs`: the request frames and the slots with their maps, all on the free
/// list. Its failures print the C's lines.
fn mpi_alloc_ccbs(name: &str, dmat: DmaRef, facts: &Facts) -> Result<(DmaBuf, MArray<Ccb>), Errno> {
    let n = usize::from(facts.maxcmds);
    let Some(mut maps) = MArray::new(M_DEVBUF, M_WAITOK | M_CANFAIL, n, |_| None::<XsMap>) else {
        printf(format_args!("{name}: unable to allocate ccbs\n"));
        return Err(Errno::ENOMEM);
    };

    let Some(requests) = mpi_dmamem_alloc(dmat, MPI_REQUEST_SIZE * n, true) else {
        printf(format_args!("{name}: unable to allocate ccb dmamem\n"));
        return Err(Errno::ENOMEM);
    };

    let req = MapReq {
        size: MAXPHYS,
        nsegments: usize::from(facts.max_sgl_len),
        maxsegsz: MAXPHYS,
        boundary: 0,
        nowait: true,
        allocnow: true,
        dma64: false,
    };
    for slot in maps.iter_mut() {
        let Ok(map) = XsMap::create(dmat, &req) else {
            printf(format_args!("{name}: unable to create dma map\n"));
            return Err(Errno::ENOMEM);
        };
        *slot = Some(map);
    }

    let Some(ccbs) = MArray::new(M_DEVBUF, M_WAITOK | M_CANFAIL, n, |i| Ccb {
        map: match maps[i].take() {
            Some(map) => map,
            None => kpanic(format_args!("{name}: dma map {i} missing")),
        },
        state: CcbState::Free,
        done: Done::Empty,
        how: How::Intr,
        reply: None,
        post: None,
        next_free: i.checked_sub(1).map(|j| j as u16),
    }) else {
        printf(format_args!("{name}: unable to allocate ccbs\n"));
        return Err(Errno::ENOMEM);
    };
    Ok((requests, ccbs))
}

/// Slot `id` back on the free list with its frame zeroed (`mpi_put_ccb`'s tail).
fn mpi_free_slot(st: &mut MpiState, id: usize) {
    let ccb = &mut st.ccbs[id];
    ccb.state = CcbState::Free;
    ccb.done = Done::Empty;
    ccb.how = How::Intr;
    ccb.reply = None;
    ccb.post = None;
    ccb.next_free = st.free;
    st.requests.zero(req_off(id), MPI_REQUEST_SIZE);
    st.free = Some(id as u16);
}

impl IoSource for MpiIo {
    /// `mpi_get_ccb`.
    fn io_get(&self) -> Option<ScsiIo> {
        let mut g = self.0.st.lock();
        let st = &mut *g;
        let id = st.free?;
        let ccb = &mut st.ccbs[usize::from(id)];
        st.free = ccb.next_free;
        ccb.state = CcbState::Held;
        Some(ScsiIo(usize::from(id) + 1))
    }

    /// `mpi_put_ccb`: an abandoned slot is only marked (the late reply frees it).
    fn io_put(&self, io: ScsiIo) {
        let core = &*self.0;
        let id = mpi_io_id(core, io);
        let mut g = core.st.lock();
        let st = &mut *g;
        match st.ccbs[id].state {
            CcbState::Free => kpanic(format_args!("mpi_put_ccb: double free")),
            CcbState::Abandoned { .. } => {
                st.ccbs[id].state = CcbState::Abandoned { put: true };
            }
            _ => mpi_free_slot(st, id),
        }
    }
}

/// `mpi_alloc_replies`: the reply frames and their FIFO links.
fn mpi_alloc_replies(dmat: DmaRef, facts: &Facts) -> Option<(DmaBuf, MArray<Option<u16>>)> {
    let n = usize::from(facts.repq);
    let next = MArray::new(M_DEVBUF, M_WAITOK | M_CANFAIL, n, |_| None)?;
    let replies = mpi_dmamem_alloc(dmat, n * MPI_REPLY_SIZE, true)?;
    Some((replies, next))
}

/// `mpi_push_reply`: reply frame `rcb` given back to the IOC.
fn mpi_push_reply(regs: &Regs, st: &MpiState, rcb: u16) {
    let off = usize::from(rcb) * MPI_REPLY_SIZE;
    st.replies.sync(off, MPI_REPLY_SIZE, DmaSync::PREREAD);
    regs.push_reply_db((st.replies.seg().addr as u32).wrapping_add(off as u32));
}

/// `mpi_push_replies`: every reply frame given to the IOC.
fn mpi_push_replies(core: &MArc<MpiCore>) {
    let st = core.st.lock();
    let n = usize::from(core.facts.repq);
    st.replies.sync(0, n * MPI_REPLY_SIZE, DmaSync::PREREAD);
    let base = st.replies.seg().addr as u32;
    for i in 0..n {
        core.regs
            .push_reply_db(base.wrapping_add((i * MPI_REPLY_SIZE) as u32));
    }
}

/// `mpi_start`: slot `id`'s request, with its context, given to the IOC.
fn mpi_start(regs: &Regs, st: &mut MpiState, id: usize) {
    st.requests.write(
        req_off(id) + offset_of!(MpiMsgRequest, msg_context),
        (id as u32).to_le(),
    );
    st.requests.sync(
        req_off(id),
        MPI_REQUEST_SIZE,
        DmaSync::PREREAD | DmaSync::PREWRITE,
    );
    st.ccbs[id].state = CcbState::Queued;
    regs.write4(MPI_REQ_QUEUE, mpi_cmd_dva(st, id, 0));
}

/// `mpi_poll`: slot `id` started and its reply waited for by popping the reply queue, a
/// millisecond apart, `timeout` times; then its completion run. After a time-out the slot
/// is `Abandoned` (T1).
///
/// # Errors
///
/// `ETIMEDOUT` after `"%s: timeout"`.
fn mpi_poll(core: &MArc<MpiCore>, id: usize, timeout: u32) -> Result<(), Errno> {
    {
        let mut st = core.st.lock();
        st.ccbs[id].how = How::Poll;
        mpi_start(&core.regs, &mut st, id);
    }

    let mut timeout = timeout;
    loop {
        if let Polled::Done(w) = mpi_poll_done(core, id) {
            if let Some(w) = w {
                mpi_run(core, w);
            }
            return Ok(());
        }

        let reg = core.regs.pop_reply();
        if reg == MPI_REPLY_EMPTY {
            if timeout == 0 {
                let mut g = core.st.lock();
                if g.ccbs[id].state == CcbState::Ready {
                    continue;
                }
                g.ccbs[id].state = CcbState::Abandoned { put: false };
                g.ccbs[id].how = How::Intr;
                drop(g);
                printf(format_args!("{}: timeout\n", devname(core)));
                return Err(Errno::ETIMEDOUT);
            }
            timeout -= 1;
            delay(1000);
            continue;
        }

        if let Some(w) = mpi_reply(core, reg) {
            mpi_run(core, w);
        }
    }
}

/// What [`mpi_poll_done`] found.
enum Polled {
    /// The slot is not `Ready` yet.
    Pending,
    /// Its completion ran under `st`; the work it left to run with no lock.
    Done(Option<Work>),
}

/// `mpi_poll_done`'s test: once slot `id` is `Ready`, its completion run under `st` and
/// what it leaves returned.
fn mpi_poll_done(core: &MArc<MpiCore>, id: usize) -> Polled {
    let mut g = core.st.lock();
    if g.ccbs[id].state != CcbState::Ready {
        return Polled::Pending;
    }
    g.ccbs[id].how = How::Intr;
    Polled::Done(mpi_done(core, &mut g, id, 0))
}

/// `mpi_wait`: slot `id` started and slept on (`"mpiwait"`, with `st` as the interlock)
/// until its reply came; then its completion run. Waits for ever, as the C.
fn mpi_wait(core: &MArc<MpiCore>, id: usize) {
    let mut g = core.st.lock();
    g.ccbs[id].how = How::Wait;
    mpi_start(&core.regs, &mut g, id);
    let chan: *const Ccb = ptr::from_ref(&g.ccbs[id]);
    while g.ccbs[id].state != CcbState::Ready {
        let _ = g.sleep(chan, PRIBIO, "mpiwait");
    }
    g.ccbs[id].how = How::Intr;
    let w = mpi_done(core, &mut g, id, 0);
    drop(g);
    if let Some(w) = w {
        mpi_run(core, w);
    }
}

/// Slot `id`'s reply handed to `f` (the frames and its offset), then given back to the
/// IOC. `None` for a context reply.
fn mpi_take_reply<R>(
    core: &MArc<MpiCore>,
    id: usize,
    f: impl FnOnce(&DmaBuf, usize) -> R,
) -> Option<R> {
    let mut g = core.st.lock();
    let st = &mut *g;
    let rcb = st.ccbs[id].reply.take()?;
    let v = f(&st.replies, usize::from(rcb) * MPI_REPLY_SIZE);
    mpi_push_reply(&core.regs, st, rcb);
    Some(v)
}

/// `mpi_scsi_cmd`: a transfer built into its slot's frame and started, or polled with
/// `SCSI_POLL`. Runs without the kernel lock, as the C.
fn mpi_scsi_cmd(core: &MArc<MpiCore>, mut xs: XsBox) {
    kernel_unlock();

    if xs.cmdlen > MPI_CDB_LEN {
        xs.sense = zeroed();
        xs.sense.error_code = SSD_ERRCODE_VALID | SSD_ERRCODE_CURRENT;
        xs.sense.flags = SKEY_ILLEGAL_REQUEST;
        xs.sense.add_sense_code = 0x20;
        xs.error = XS_SENSE;
        kernel_lock();
        scsi_done(xs);
        return;
    }

    let Some(io) = xs.io else {
        kpanic(format_args!("{}: a transfer without a slot", devname(core)));
    };
    let id = mpi_io_id(core, io);
    let flags = xs.flags;
    let timeout = u32::try_from(xs.timeout).unwrap_or(0);
    let porttype = core.porttype.load(Ordering::Relaxed);

    let mut msg: MpiMsgScsiIo = zeroed();
    msg.function = MPI_FUNCTION_SCSI_IO_REQUEST;
    // bus is always 0
    {
        let link = xs.link();
        msg.target_id = link.target as u8;
        msg.lun[0] = link.lun.to_be();
        msg.tagging = if porttype != MPI_PORTFACTS_PORTTYPE_SCSI && link.quirks() & SDEV_NOTAGS != 0
        {
            MPI_SCSIIO_ATTR_UNTAGGED
        } else {
            MPI_SCSIIO_ATTR_SIMPLE_Q
        };
    }
    msg.cdb_length = xs.cmdlen as u8;
    msg.sense_buf_len = size_of::<ScsiSenseData>() as u8;
    msg.msg_flags = MPI_SCSIIO_SENSE_BUF_ADDR_WIDTH_64;
    msg.direction = match flags & (SCSI_DATA_IN | SCSI_DATA_OUT) {
        SCSI_DATA_IN => MPI_SCSIIO_DIR_READ,
        SCSI_DATA_OUT => MPI_SCSIIO_DIR_WRITE,
        _ => MPI_SCSIIO_DIR_NONE,
    };
    let cdb = bytes_of(slice::from_ref(&xs.cmd));
    let n = xs.cmdlen.min(cdb.len());
    msg.cdb[..n].copy_from_slice(&cdb[..n]);
    msg.data_length = (xs.datalen as u32).to_le();

    {
        let mut g = core.st.lock();
        let st = &mut *g;
        msg.sense_buf_low_addr = mpi_cmd_dva(st, id, MCB_SENSE).to_le();
        st.ccbs[id].done = Done::Scsi;
        if let Err(mut xs) = mpi_load_xs(core, st, id, xs, &mut msg) {
            drop(g);
            xs.error = XS_DRIVER_STUFFUP;
            kernel_lock();
            scsi_done(xs);
            return;
        }
        st.requests.write(req_off(id), msg);
        if flags & SCSI_POLL == 0 {
            st.ccbs[id].how = How::Intr;
            mpi_start(&core.regs, st, id);
        }
    }

    if flags & SCSI_POLL != 0 && mpi_poll(core, id, timeout).is_err() {
        // T1: the transfer is completed now, its map unloaded; the slot stays abandoned.
        let xs = core.st.lock().ccbs[id].map.unload();
        let Some(mut xs) = xs else {
            kpanic(format_args!(
                "{}: slot {id} timed out without a transfer",
                devname(core)
            ));
        };
        xs.error = XS_DRIVER_STUFFUP;
        kernel_lock();
        scsi_done(xs);
        return;
    }

    kernel_lock();
}

/// `mpi_scsi_cmd_done`: slot `id`'s transfer taken back from its map and its result set
/// from the error reply, if any; the reply given back.
fn mpi_scsi_cmd_done(core: &MArc<MpiCore>, st: &mut MpiState, id: usize) -> XsBox {
    let ccb = &mut st.ccbs[id];
    if let Some(post) = ccb.post.take() {
        ccb.map.sync(post);
    }
    let Some(mut xs) = ccb.map.unload() else {
        kpanic(format_args!(
            "{}: slot {id} done without a transfer",
            devname(core)
        ));
    };

    xs.error = XS_NOERROR;
    xs.resid = 0;

    let Some(rcb) = ccb.reply.take() else {
        // no scsi error, we're ok so drop out early
        xs.status = SCSI_OK;
        return xs;
    };

    let sie: MpiMsgScsiIoError = st.replies.read(usize::from(rcb) * MPI_REPLY_SIZE);
    let r = mpi_xs_result(&sie, xs.datalen);
    xs.status = r.status;
    xs.error = r.error;
    xs.resid = r.resid;
    if r.sense {
        st.requests.copy_out(
            req_off(id) + MCB_SENSE,
            bytes_of_mut(slice::from_mut(&mut xs.sense)),
        );
    }

    mpi_push_reply(&core.regs, st, rcb);
    xs
}

/// The SCSI status's transfer error (`mpi_scsi_cmd_done`'s inner switch).
fn mpi_xs_status_error(status: u8) -> i32 {
    match status {
        SCSI_OK => XS_NOERROR,
        SCSI_CHECK => XS_SENSE,
        SCSI_BUSY | SCSI_QUEUE_FULL => XS_BUSY,
        _ => XS_DRIVER_STUFFUP,
    }
}

/// A SCSI IO error reply's outcome for a transfer of `datalen` bytes: status, error,
/// residue (as the C's `size_t` arithmetic) and whether the sense is valid.
pub fn mpi_xs_result(sie: &MpiMsgScsiIoError, datalen: usize) -> MpiXsResult {
    let status = if sie.scsi_state & MPI_SCSIIO_ERR_STATE_NO_SCSI_STATUS != 0 {
        SCSI_TERMINATED
    } else {
        sie.scsi_status
    };
    let mut resid = 0;

    let error = match u16::from_le(sie.ioc_status) {
        MPI_IOCSTATUS_SCSI_DATA_UNDERRUN => {
            resid = datalen.wrapping_sub(u32::from_le(sie.transfer_count) as usize);
            mpi_xs_status_error(status)
        }
        MPI_IOCSTATUS_SUCCESS | MPI_IOCSTATUS_SCSI_RECOVERED_ERROR => mpi_xs_status_error(status),
        MPI_IOCSTATUS_BUSY | MPI_IOCSTATUS_INSUFFICIENT_RESOURCES => XS_BUSY,
        MPI_IOCSTATUS_SCSI_INVALID_BUS
        | MPI_IOCSTATUS_SCSI_INVALID_TARGETID
        | MPI_IOCSTATUS_SCSI_DEVICE_NOT_THERE => XS_SELTIMEOUT,
        MPI_IOCSTATUS_SCSI_IOC_TERMINATED | MPI_IOCSTATUS_SCSI_EXT_TERMINATED => XS_RESET,
        _ => XS_DRIVER_STUFFUP,
    };

    MpiXsResult {
        error,
        status,
        resid,
        sense: sie.scsi_state & MPI_SCSIIO_ERR_STATE_AUTOSENSE_VALID != 0,
    }
}

/// `mpi_load_xs`: the transfer loaded into slot `id`'s map (or parked there without data),
/// its SGL written to the frame and `chain_offset` set in `msg`. The transfer comes back
/// on a failure.
fn mpi_load_xs(
    core: &MArc<MpiCore>,
    st: &mut MpiState,
    id: usize,
    xs: XsBox,
    msg: &mut MpiMsgScsiIo,
) -> Result<(), XsBox> {
    let sgl = req_off(id) + MCB_SGL;
    let datalen = xs.datalen;
    let flags = xs.flags;
    let ccb = &mut st.ccbs[id];

    if datalen == 0 {
        ccb.map.park(xs);
        ccb.post = None;
        let mut sge: MpiSge = zeroed();
        sge.sg_hdr =
            (MPI_SGE_FL_TYPE_SIMPLE | MPI_SGE_FL_LAST | MPI_SGE_FL_EOB | MPI_SGE_FL_EOL).to_le();
        st.requests.write(sgl, sge);
        return Ok(());
    }

    let out = flags & SCSI_DATA_OUT != 0;
    let dir = if out { Dir::ToDevice } else { Dir::FromDevice };
    if let Err((xs, e)) = ccb.map.load(xs, datalen, dir) {
        printf(format_args!(
            "{}: error {} loading dmamap\n",
            devname(core),
            e as i32
        ));
        return Err(xs);
    }

    let frame = st.requests.seg().addr + req_off(id) as u64;
    let built = build_sgl(
        ccb.map.segs(),
        usize::from(core.facts.first_sgl_len),
        usize::from(core.facts.chain_len),
        out,
        frame,
    );
    let Some(built) = built else {
        // The map's segments cannot exceed what `max_sgl_len` lets the frame hold.
        return Err(match ccb.map.unload() {
            Some(xs) => xs,
            None => kpanic(format_args!(
                "{}: slot {id} lost its transfer",
                devname(core)
            )),
        });
    };

    let (pre, post) = if flags & SCSI_DATA_IN != 0 {
        (DmaSync::PREREAD, DmaSync::POSTREAD)
    } else {
        (DmaSync::PREWRITE, DmaSync::POSTWRITE)
    };
    ccb.map.sync(pre);
    ccb.post = Some(post);

    msg.chain_offset = built.chain_offset;
    for (k, sge) in built.sge[..built.len].iter().enumerate() {
        st.requests.write(sgl + k * size_of::<MpiSge>(), *sge);
    }
    Ok(())
}

/// The SGL `mpi_load_xs` lays out for the data segments `segs` in a frame whose bus
/// address is `frame` (the request's message first, the elements from `mcb_sgl`): the first
/// `first_len - 1` data elements, then, while segments remain past a chain frame's
/// worth, a chain element every `chain_len` elements, the last element of each run flagged
/// `LAST` and the list's last `LAST | EOB | EOL`. `None` for no segments, a geometry under
/// two elements, or a list that would not fit `MPI_MAX_SGL` elements.
pub fn build_sgl(
    segs: &[DmaSeg],
    first_len: usize,
    chain_len: usize,
    out: bool,
    frame: u64,
) -> Option<Sgl> {
    if segs.is_empty() || first_len < 2 || chain_len < 2 {
        return None;
    }
    let nsegs = segs.len();
    let sge_size = size_of::<MpiSge>();
    let mut sgl = Sgl {
        sge: [zeroed(); MPI_MAX_SGL],
        len: 0,
        chain_offset: 0,
    };

    let mut flags = MPI_SGE_FL_TYPE_SIMPLE | MPI_SGE_FL_SIZE_64;
    if out {
        flags |= MPI_SGE_FL_DIR_OUT;
    }

    let mut ce = None;
    if nsegs > first_len {
        ce = Some(first_len - 1);
        sgl.chain_offset = ((MCB_SGL + (first_len - 1) * sge_size) / 4) as u8;
    }

    let mut nsge = 0;
    let mut last = 0;
    for (i, seg) in segs.iter().enumerate() {
        if Some(nsge) == ce {
            let chain = nsge;
            nsge += 1;
            if i > 0 {
                sgl.sge[last].sg_hdr |= MPI_SGE_FL_LAST.to_le();
            }

            let (nce, addr) = if nsegs - i > chain_len {
                let words = ((chain_len - 1) * sge_size / 4) as u32;
                (
                    Some(nsge + chain_len - 1),
                    (words << 16) | (sge_size * chain_len) as u32,
                )
            } else {
                (None, (sge_size * (nsegs - i)) as u32)
            };

            let e = sgl.sge.get_mut(chain)?;
            e.sg_hdr = (MPI_SGE_FL_TYPE_CHAIN | MPI_SGE_FL_SIZE_64 | addr).to_le();
            mpi_dvatosge(e, frame + (MCB_SGL + nsge * sge_size) as u64);

            ce = nce;
        }

        let e = sgl.sge.get_mut(nsge)?;
        e.sg_hdr = (flags | seg.len as u32).to_le();
        mpi_dvatosge(e, seg.addr);
        last = nsge;
        nsge += 1;
    }

    // terminate list
    sgl.sge[last].sg_hdr |= (MPI_SGE_FL_LAST | MPI_SGE_FL_EOB | MPI_SGE_FL_EOL).to_le();
    sgl.len = nsge;
    Some(sgl)
}

/// `mpi_scsi_probe_virtual`: a RAID volume's link marked `SDEV_VIRTUAL`.
fn mpi_scsi_probe_virtual(core: &MArc<MpiCore>, link: &ScsiLink) -> Result<(), Errno> {
    if core.flags.load(Ordering::Relaxed) & MPI_F_RAID == 0 {
        return Ok(());
    }

    if link.lun > 0 {
        return Ok(());
    }

    let Ok(hdr) = mpi_req_cfg_header(
        core,
        MPI_CONFIG_REQ_PAGE_TYPE_RAID_VOL,
        0,
        u32::from(link.target),
        MPI_PG_POLL,
    ) else {
        return Ok(());
    };

    let len = hdr.page_bytes();
    let Some(mut rp0) = MArray::new(M_TEMP, M_NOWAIT, len, |_| 0u8) else {
        return Err(Errno::ENOMEM);
    };

    if mpi_req_cfg_page(
        core,
        u32::from(link.target),
        MPI_PG_POLL,
        &hdr,
        true,
        &mut rp0,
    )
    .is_ok()
    {
        link.flags_set(SDEV_VIRTUAL);
    }
    Ok(())
}

/// `mpi_scsi_probe`: RAID volumes marked virtual, SAS ATAPI targets marked `SDEV_ATAPI`.
fn mpi_scsi_probe(core: &MArc<MpiCore>, link: &ScsiLink) -> Result<(), Errno> {
    mpi_scsi_probe_virtual(core, link)?;

    if link.flags_isset(SDEV_VIRTUAL) {
        return Ok(());
    }

    if core.porttype.load(Ordering::Relaxed) != MPI_PORTFACTS_PORTTYPE_SAS {
        return Ok(());
    }

    let address = MPI_CFG_SAS_DEV_ADDR_BUS | u32::from(link.target);

    let ehdr = mpi_ecfg_header(core, MPI_CONFIG_REQ_EXTPAGE_TYPE_SAS_DEVICE, 0, address)
        .map_err(|_| Errno::EIO)?;

    let mut pg0: MpiCfgSasDevPg0 = zeroed();
    if mpi_cfg_page(core, address, &ehdr, true, &mut pg0).is_err() {
        return Ok(());
    }

    if u32::from_le(pg0.device_info) & MPI_CFG_SAS_DEV_0_DEVINFO_ATAPI_DEVICE != 0 {
        link.flags_set(SDEV_ATAPI);
    }
    Ok(())
}

impl ScsiAdapter for MpiAdapter {
    fn scsi_cmd(&self, xs: XsBox) {
        mpi_scsi_cmd(&self.0, xs);
    }

    fn dev_probe(&self, link: &ScsiLink) -> Result<(), Errno> {
        mpi_scsi_probe(&self.0, link)
    }

    fn ioctl(&self, link: &ScsiLink, cmd: u64, data: &mut [u8], flag: i32) -> Result<(), Errno> {
        mpi_scsi_ioctl(&self.0, link, cmd, data, flag)
    }
}

/// `mpi_init`: the IOC out of reset and in the READY state, reset (soft, else hard) from
/// OPERATIONAL or FAULT, five tries; a PCI peer's IOC is left as it is.
fn mpi_init(regs: &Regs) -> Result<(), Errno> {
    // spin until the IOC leaves the RESET state
    regs.wait_ne(MPI_DOORBELL, MPI_DOORBELL_STATE, MPI_DOORBELL_STATE_RESET)?;

    // check current ownership
    let mut db = regs.read_db();
    if db & MPI_DOORBELL_WHOINIT == MPI_DOORBELL_WHOINIT_PCIPEER {
        return Ok(());
    }

    for _ in 0..5 {
        match db & MPI_DOORBELL_STATE {
            MPI_DOORBELL_STATE_READY => return Ok(()),
            MPI_DOORBELL_STATE_OPER | MPI_DOORBELL_STATE_FAULT => {
                if mpi_reset_soft(regs).is_err() {
                    mpi_reset_hard(regs);
                }
            }
            MPI_DOORBELL_STATE_RESET => {
                regs.wait_ne(MPI_DOORBELL, MPI_DOORBELL_STATE, MPI_DOORBELL_STATE_RESET)?;
            }
            _ => {}
        }
        db = regs.read_db();
    }

    Err(Errno::EIO)
}

/// `mpi_reset_soft`: a message unit reset through the doorbell.
fn mpi_reset_soft(regs: &Regs) -> Result<(), Errno> {
    if regs.read_db() & MPI_DOORBELL_INUSE != 0 {
        return Err(Errno::EBUSY);
    }

    regs.write_db(mpi_doorbell_function(u32::from(
        MPI_FUNCTION_IOC_MESSAGE_UNIT_RESET,
    )));
    regs.wait_eq(MPI_INTR_STATUS, MPI_INTR_STATUS_IOCDOORBELL, 0)?;
    regs.wait_eq(MPI_DOORBELL, MPI_DOORBELL_STATE, MPI_DOORBELL_STATE_READY)
}

/// `mpi_reset_hard`: the adapter reset through the diagnostic register.
fn mpi_reset_hard(regs: &Regs) {
    // enable diagnostic register
    regs.write(MPI_WRITESEQ, 0xff);
    regs.write(MPI_WRITESEQ, MPI_WRITESEQ_1);
    regs.write(MPI_WRITESEQ, MPI_WRITESEQ_2);
    regs.write(MPI_WRITESEQ, MPI_WRITESEQ_3);
    regs.write(MPI_WRITESEQ, MPI_WRITESEQ_4);
    regs.write(MPI_WRITESEQ, MPI_WRITESEQ_5);

    // reset ioc
    regs.write(MPI_HOSTDIAG, MPI_HOSTDIAG_RESET_ADAPTER);

    delay(10000);

    // disable diagnostic register
    regs.write(MPI_WRITESEQ, 0xff);
}

/// `mpi_handshake_send`: a request written through the doorbell, a dword at a time.
fn mpi_handshake_send(regs: &Regs, query: &[u8]) -> Result<(), Errno> {
    // make sure the doorbell is not in use.
    if regs.read_db() & MPI_DOORBELL_INUSE != 0 {
        return Err(Errno::EBUSY);
    }

    // clear pending doorbell interrupts
    if regs.read_intr() & MPI_INTR_STATUS_DOORBELL != 0 {
        regs.write_intr(0);
    }

    // the handshake function and the dword count first
    let dwords = query.len() / 4;
    regs.write_db(
        mpi_doorbell_function(u32::from(MPI_FUNCTION_HANDSHAKE))
            | mpi_doorbell_dwords(dwords as u32),
    );

    // the doorbell's interrupt, acked, then the IOC's acknowledgement
    regs.wait_db_int()?;
    regs.write_intr(0);
    regs.wait_db_ack()?;

    // write the query through the doorbell.
    for q in query.as_chunks::<4>().0 {
        regs.write_db(u32::from_le_bytes(*q));
        regs.wait_db_ack()?;
    }
    Ok(())
}

/// `mpi_handshake_recv_dword`: one reply dword, sixteen bits at a time.
fn mpi_handshake_recv_dword(regs: &Regs) -> Result<[u8; 4], Errno> {
    let mut dword = [0u8; 4];
    for half in dword.as_chunks_mut::<2>().0 {
        regs.wait_db_int()?;
        let word = (regs.read_db() & MPI_DOORBELL_DATA_MASK) as u16;
        half.copy_from_slice(&word.to_le_bytes());
        regs.write_intr(0);
    }
    Ok(dword)
}

/// `mpi_handshake_recv`: a reply read through the doorbell into `buf` (its length in
/// dwords from the reply's header; what does not fit is read and dropped).
fn mpi_handshake_recv(regs: &Regs, buf: &mut [u8]) -> Result<(), Errno> {
    let dwords = buf.len() / 4;

    // get the first dword so we can read the length out of the header.
    let first = mpi_handshake_recv_dword(regs)?;
    buf[..4].copy_from_slice(&first);
    let msg_length = usize::from(buf[offset_of!(MpiMsgReply, msg_length)]);

    let mut i = 1;
    while i < dwords.min(msg_length) {
        let d = mpi_handshake_recv_dword(regs)?;
        buf[i * 4..i * 4 + 4].copy_from_slice(&d);
        i += 1;
    }

    // if there's extra stuff to come off the ioc, discard it
    while i < msg_length {
        let _ = mpi_handshake_recv_dword(regs)?;
        i += 1;
    }

    // wait for the doorbell used bit to be reset and clear the intr
    regs.wait_db_int()?;
    regs.write_intr(0);
    Ok(())
}

/// What an IOC facts reply leaves for the attach, or `None` when its frame size, credits or
/// reply depth cannot be used (bug 1114: the C trusts them).
pub fn mpi_facts(ifp: &MpiMsgIocfactsReply, spi: bool) -> Option<Facts> {
    let frame = usize::from(u16::from_le(ifp.request_frame_size)) * 4;
    let maxcmds = u16::from_le(ifp.global_credits);
    let repq = u16::from_le(ifp.reply_queue_depth).min(MPI_REPLYQ_DEPTH as u16);
    let sge = size_of::<MpiSge>();
    if maxcmds == 0 || repq == 0 || frame > MPI_REQUEST_SIZE || frame < MCB_SGL + 2 * sge {
        return None;
    }

    // SG elements fit on the end of the io cmd up to the request frame size.
    let first_sgl_len = (frame - MCB_SGL) / sge;
    let chain_len = frame / sge;

    // the sgl tailing the io cmd loses an entry to the chain element, and each chain
    // loses one more (the C's int arithmetic)
    let max_sgl_len =
        (MPI_MAX_SGL as i32 - 1) - (MPI_MAX_SGL as i32 - first_sgl_len as i32) / chain_len as i32;

    // XXX we're ignoring the max chain depth
    Some(Facts {
        fw: [
            ifp.fw_version_maj,
            ifp.fw_version_min,
            ifp.fw_version_unit,
            ifp.fw_version_dev,
        ],
        maxcmds,
        maxchdepth: ifp.max_chain_depth,
        ioc_number: ifp.ioc_number,
        buswidth: if spi {
            16
        } else if ifp.max_devices == 0 {
            256
        } else {
            u16::from(ifp.max_devices)
        },
        fw_len: if u32::from(ifp.flags) & u32::from(MPI_IOCFACTS_FLAGS_FW_DOWNLOAD_BOOT) != 0 {
            u32::from_le(ifp.fw_image_size)
        } else {
            0
        },
        repq,
        first_sgl_len: first_sgl_len as u16,
        chain_len: chain_len as u16,
        max_sgl_len: max_sgl_len as u16,
    })
}

/// `mpi_iocfacts`: the IOC's facts through the doorbell handshake.
fn mpi_iocfacts(regs: &Regs, spi: bool) -> Result<Facts, Errno> {
    let mut ifq: MpiMsgIocfactsRequest = zeroed();
    ifq.function = MPI_FUNCTION_IOC_FACTS;
    ifq.chain_offset = 0;
    ifq.msg_flags = 0;
    ifq.msg_context = 0xdead_beefu32.to_le();

    mpi_handshake_send(regs, bytes_of(slice::from_ref(&ifq)))?;

    let mut ifp: MpiMsgIocfactsReply = zeroed();
    mpi_handshake_recv(regs, bytes_of_mut(slice::from_mut(&mut ifp)))?;

    mpi_facts(&ifp, spi).ok_or(Errno::EIO)
}

/// `mpi_iocinit`: the IOC told the reply frame size and the frames' high address.
fn mpi_iocinit(core: &MArc<MpiCore>) -> Result<(), Errno> {
    let mut iiq: MpiMsgIocinitRequest = zeroed();
    iiq.function = MPI_FUNCTION_IOC_INIT;
    iiq.whoinit = MPI_WHOINIT_HOST_DRIVER;

    let buswidth = core.facts.buswidth;
    iiq.max_devices = if buswidth == 256 { 0 } else { buswidth as u8 };
    iiq.max_buses = 1;

    iiq.msg_context = 0xd00f_d00fu32.to_le();

    iiq.reply_frame_size = (MPI_REPLY_SIZE as u16).to_le();

    let hi_addr = (core.st.lock().requests.seg().addr >> 32) as u32;
    iiq.host_mfa_hi_addr = hi_addr.to_le();
    iiq.sense_buffer_hi_addr = hi_addr.to_le();

    iiq.msg_version_maj = 0x01;
    iiq.msg_version_min = 0x02;

    iiq.hdr_version_unit = 0x0d;
    iiq.hdr_version_dev = 0x00;

    mpi_handshake_send(&core.regs, bytes_of(slice::from_ref(&iiq)))?;

    let mut iip: MpiMsgIocinitReply = zeroed();
    mpi_handshake_recv(&core.regs, bytes_of_mut(slice::from_mut(&mut iip)))
}

/// Slot `id`'s frame written with `msg` and its completion set to `done`.
fn mpi_frame<T: AbiPod>(core: &MpiCore, id: usize, msg: T, done: Done) {
    let mut st = core.st.lock();
    st.requests.write(req_off(id), msg);
    st.ccbs[id].done = done;
}

/// `mpi_portfacts`: the port's type, and the initiator's id when none was given.
fn mpi_portfacts(core: &MArc<MpiCore>) -> Result<(), Errno> {
    let pool = mpi_pool(core);
    let io = scsi_io_get(pool, SCSI_NOSLEEP).ok_or(Errno::EIO)?;
    let id = mpi_io_id(core, io);

    let mut pfq: MpiMsgPortfactsRequest = zeroed();
    pfq.function = MPI_FUNCTION_PORT_FACTS;
    pfq.chain_offset = 0;
    pfq.msg_flags = 0;
    pfq.port_number = 0;
    mpi_frame(core, id, pfq, Done::Empty);

    let rv = match mpi_poll(core, id, MPI_POLL_MS) {
        Err(e) => Err(e),
        Ok(()) => match mpi_take_reply(core, id, DmaBuf::read::<MpiMsgPortfactsReply>) {
            None => Err(Errno::EIO),
            Some(pfp) => {
                core.porttype.store(pfp.port_type, Ordering::Relaxed);
                let _ = core.target.compare_exchange(
                    -1,
                    i32::from(u16::from_le(pfp.port_scsi_id)),
                    Ordering::Relaxed,
                    Ordering::Relaxed,
                );
                Ok(())
            }
        },
    };
    scsi_io_put(pool, io);
    rv
}

/// `mpi_cfg_coalescing`: reply coalescing turned off in IOC page 1.
fn mpi_cfg_coalescing(core: &MArc<MpiCore>) -> Result<(), Errno> {
    let hdr = mpi_cfg_header(core, MPI_CONFIG_REQ_PAGE_TYPE_IOC, 1, 0)?;
    let mut pg: MpiCfgIocPg1 = zeroed();
    mpi_cfg_page(core, 0, &hdr, true, &mut pg)?;

    let flags = u32::from_le(pg.flags);
    if flags & MPI_CFG_IOC_1_REPLY_COALESCING == 0 {
        return Ok(());
    }

    pg.flags &= !MPI_CFG_IOC_1_REPLY_COALESCING.to_le();
    mpi_cfg_page(core, 0, &hdr, false, &mut pg)
}

/// `mpi_eventnotify`: events switched on; the request's slot stays with the IOC, which
/// answers each event through it.
fn mpi_eventnotify(core: &MArc<MpiCore>) -> Result<(), Errno> {
    let pool = mpi_pool(core);
    let io = scsi_io_get(pool, SCSI_NOSLEEP).ok_or(Errno::EIO)?;
    let id = mpi_io_id(core, io);

    scsi_ioh_set(&core.evt_ack, pool, mpi_eventack, MArc::erase(core.clone()));

    let mut enq: MpiMsgEventRequest = zeroed();
    enq.function = MPI_FUNCTION_EVENT_NOTIFICATION;
    enq.chain_offset = 0;
    enq.event_switch = MPI_EVENT_SWITCH_ON;

    let mut st = core.st.lock();
    st.requests.write(req_off(id), enq);
    st.ccbs[id].done = Done::Event;
    st.ccbs[id].how = How::Intr;
    mpi_start(&core.regs, &mut st, id);
    Ok(())
}

/// `mpi_eventnotify_done`: an event acted on, then its frame given back or queued for its
/// ack.
fn mpi_eventnotify_done(
    core: &MArc<MpiCore>,
    rcb: u16,
    enp: &MpiMsgEventReply,
    ch: &MpiEvtSasChange,
) {
    match u32::from_le(enp.event) {
        MPI_EVENT_SAS_DEVICE_STATUS_CHANGE => {
            if let Some(bus) = mpi_bus(core)
                && mpi_evt_sas(core, &bus, rcb, ch)
            {
                // reply is freed later on
                return;
            }
        }
        MPI_EVENT_RESCAN
            if mpi_bus(core).is_some()
                && core.porttype.load(Ordering::Relaxed) == MPI_PORTFACTS_PORTTYPE_FC =>
        {
            task_add(&SYSTQ, project(core.as_pin(), |c| &c.rescan));
        }
        // MPI_EVENT_EVENT_CHANGE and MPI_EVENT_SAS_PHY_LINK_STATUS are ignored, as the rest
        _ => {}
    }

    let ack = mpi_eventnotify_free(core, &mut core.st.lock(), rcb);
    if ack {
        scsi_ioh_add(project(core.as_pin(), |c| &c.evt_ack));
    }
}

/// `mpi_eventnotify_free`: event frame `rcb` queued for its ack (true: the ack handler is to
/// be added) or given back to the IOC.
fn mpi_eventnotify_free(core: &MpiCore, st: &mut MpiState, rcb: u16) -> bool {
    let enp: MpiMsgEventReply = st.replies.read(usize::from(rcb) * MPI_REPLY_SIZE);
    if enp.ack_required != 0 {
        st.ack_q.push(&mut st.rcb_next, rcb);
        true
    } else {
        mpi_push_reply(&core.regs, st, rcb);
        false
    }
}

/// `mpi_evt_sas`: a SAS device status change: a target probed, or deactivated and queued
/// for its reset and detach (true: the frame is kept for that).
fn mpi_evt_sas(core: &MArc<MpiCore>, bus: &DevRef, rcb: u16, ch: &MpiEvtSasChange) -> bool {
    if ch.bus != 0 {
        return false;
    }

    let target = i32::from(ch.target);
    match ch.reason {
        MPI_EVT_SASCH_REASON_ADDED | MPI_EVT_SASCH_REASON_NO_PERSIST_ADDED => {
            kernel_lock();
            if scsi_req_probe(bus, target, -1).is_err() {
                printf(format_args!(
                    "{}: unable to request attach of {}\n",
                    devname(core),
                    ch.target
                ));
            }
            kernel_unlock();
        }
        MPI_EVT_SASCH_REASON_NOT_RESPONDING => {
            kernel_lock();
            let _ = scsi_activate(bus, target, -1, DVACT_DEACTIVATE);
            kernel_unlock();

            {
                let mut g = core.st.lock();
                let st = &mut *g;
                st.scan_q.push(&mut st.rcb_next, rcb);
            }
            scsi_ioh_add(project(core.as_pin(), |c| &c.evt_detach));

            // we'll handle event ack later on
            return true;
        }
        MPI_EVT_SASCH_REASON_SMART_DATA
        | MPI_EVT_SASCH_REASON_UNSUPPORTED
        | MPI_EVT_SASCH_REASON_INTERNAL_RESET => {}
        reason => {
            printf(format_args!(
                "{}: unknown reason for SAS device status change: 0x{reason:02x}\n",
                devname(core)
            ));
        }
    }
    false
}

/// `mpi_evt_sas_detach` (the scan queue's io handler): the first queued target reset with
/// slot `io`, its event frame freed.
fn mpi_evt_sas_detach(owner: AnyArc, io: Option<ScsiIo>) {
    let Some(core) = owner.downcast_arc::<MpiCore>() else {
        kpanic(format_args!("mpi_evt_sas_detach: not mpi's core"));
    };
    let Some(io) = io else {
        return;
    };
    let id = mpi_io_id(&core, io);

    let (ack, more) = {
        let mut g = core.st.lock();
        let st = &mut *g;
        let Some(rcb) = st.scan_q.pop(&st.rcb_next) else {
            drop(g);
            scsi_io_put(mpi_pool(&core), io);
            return;
        };
        let off = usize::from(rcb) * MPI_REPLY_SIZE;
        let ch: MpiEvtSasChange = st.replies.read(off + size_of::<MpiMsgEventReply>());

        let mut str: MpiMsgScsiTaskRequest = zeroed();
        str.target_id = ch.target;
        str.bus = 0;
        str.function = MPI_FUNCTION_SCSI_TASK_MGMT;
        str.task_type = MPI_MSG_SCSI_TASK_TYPE_TARGET_RESET;
        st.requests.write(req_off(id), str);
        st.ccbs[id].done = Done::SasDetach { target: ch.target };
        st.ccbs[id].how = How::Intr;

        let ack = mpi_eventnotify_free(&core, st, rcb);
        mpi_start(&core.regs, st, id);
        (ack, st.scan_q.head.is_some())
    };

    if ack {
        scsi_ioh_add(project(core.as_pin(), |c| &c.evt_ack));
    }
    if more {
        scsi_ioh_add(project(core.as_pin(), |c| &c.evt_detach));
    }
}

/// `mpi_evt_sas_detach_done`: the reset target's detach requested, its slot given back.
/// The target is the request's (the C reads the reply's, which a context reply lacks, bug
/// 1116).
fn mpi_evt_sas_detach_done(core: &MArc<MpiCore>, target: u8, io: ScsiIo) {
    if let Some(bus) = mpi_bus(core) {
        kernel_lock();
        if scsi_req_detach(&bus, i32::from(target), -1, DETACH_FORCE).is_err() {
            printf(format_args!(
                "{}: unable to request detach of {target}\n",
                devname(core)
            ));
        }
        kernel_unlock();
    }

    scsi_io_put(mpi_pool(core), io);
}

/// `mpi_fc_rescan` (the rescan task): the FC devices walked through their page 0, new
/// targets probed and gone ones detached.
fn mpi_fc_rescan(owner: &AnyArc) {
    let Some(core) = owner.clone().downcast_arc::<MpiCore>() else {
        kpanic(format_args!("mpi_fc_rescan: not mpi's core"));
    };
    let Some(bus) = mpi_bus(&core) else {
        return;
    };
    let mut devmap = [0u8; 256 / 8];
    let mut id: u32 = 0xff_ffff;

    loop {
        let Ok(hdr) = mpi_req_cfg_header(&core, MPI_CONFIG_REQ_PAGE_TYPE_FC_DEV, 0, id, 0) else {
            printf(format_args!(
                "{}: header get for rescan of 0x{id:08x} failed\n",
                devname(&core)
            ));
            return;
        };

        let mut pg: MpiCfgFcDevicePg0 = zeroed();
        if mpi_req_cfg_page(
            &core,
            id,
            0,
            &hdr,
            true,
            bytes_of_mut(slice::from_mut(&mut pg)),
        )
        .is_err()
        {
            break;
        }

        if u32::from(pg.flags) & u32::from(MPI_CFG_FC_DEV_0_FLAGS_BUSADDR_VALID) != 0
            && pg.current_bus == 0
        {
            let t = usize::from(pg.current_target_id);
            devmap[t / 8] |= 1 << (t % 8);
        }

        id = u32::from_le(pg.port_id);
        if id > 0xff_0000 {
            break;
        }
    }

    for i in 0..usize::from(core.facts.buswidth) {
        let present = scsi_get_link(&bus, i as i32, 0).is_some();
        let found = devmap.get(i / 8).is_some_and(|b| b & (1 << (i % 8)) != 0);
        if found {
            if !present {
                let _ = scsi_probe_target(&bus, i as i32);
            }
        } else if present {
            let _ = scsi_activate(&bus, i as i32, -1, DVACT_DEACTIVATE);
            let _ = scsi_detach_target(&bus, i as i32, DETACH_FORCE);
        }
    }
}

/// `mpi_eventack` (the ack queue's io handler): the first queued event acked with slot
/// `io`, its frame given back.
fn mpi_eventack(owner: AnyArc, io: Option<ScsiIo>) {
    let Some(core) = owner.downcast_arc::<MpiCore>() else {
        kpanic(format_args!("mpi_eventack: not mpi's core"));
    };
    let Some(io) = io else {
        return;
    };
    let id = mpi_io_id(&core, io);

    let more = {
        let mut g = core.st.lock();
        let st = &mut *g;
        let Some(rcb) = st.ack_q.pop(&st.rcb_next) else {
            drop(g);
            scsi_io_put(mpi_pool(&core), io);
            return;
        };
        let enp: MpiMsgEventReply = st.replies.read(usize::from(rcb) * MPI_REPLY_SIZE);

        let mut eaq: MpiMsgEventackRequest = zeroed();
        eaq.function = MPI_FUNCTION_EVENT_ACK;
        eaq.event = enp.event;
        eaq.event_context = enp.event_context;
        st.requests.write(req_off(id), eaq);
        st.ccbs[id].done = Done::EventAck;
        st.ccbs[id].how = How::Intr;

        mpi_push_reply(&core.regs, st, rcb);
        mpi_start(&core.regs, st, id);
        st.ack_q.head.is_some()
    };

    if more {
        scsi_ioh_add(project(core.as_pin(), |c| &c.evt_ack));
    }
}

/// `mpi_portenable`: the port enabled, polled.
fn mpi_portenable(core: &MArc<MpiCore>) -> Result<(), Errno> {
    let pool = mpi_pool(core);
    let io = scsi_io_get(pool, SCSI_NOSLEEP).ok_or(Errno::EIO)?;
    let id = mpi_io_id(core, io);

    let mut peq: MpiMsgPortenableRequest = zeroed();
    peq.function = MPI_FUNCTION_PORT_ENABLE;
    peq.port_number = 0;
    mpi_frame(core, id, peq, Done::Empty);

    let rv = match mpi_poll(core, id, MPI_POLL_MS) {
        // The C keeps the slot after a time-out; it is abandoned and put back (bug 1104).
        Err(e) => Err(e),
        Ok(()) => mpi_take_reply(core, id, |_, _| ()).ok_or(Errno::EIO),
    };
    scsi_io_put(pool, io);
    rv
}

/// `mpi_fwupload`: the IOC's firmware image uploaded into host memory, which it boots
/// from; the buffer is kept, even after a time-out (bug 1106).
fn mpi_fwupload(core: &MArc<MpiCore>) -> Result<(), Errno> {
    let fw_len = core.facts.fw_len;
    if fw_len == 0 {
        return Ok(());
    }

    let fw = mpi_dmamem_alloc(core.dmat, fw_len as usize, false).ok_or(Errno::ENOMEM)?;
    let pool = mpi_pool(core);
    let io = scsi_io_get(pool, SCSI_NOSLEEP).ok_or(Errno::EIO)?;
    let id = mpi_io_id(core, io);

    let mut req: MpiMsgFwuploadRequest = zeroed();
    req.function = MPI_FUNCTION_FW_UPLOAD;
    req.image_type = MPI_FWUPLOAD_IMAGETYPE_IOC_FW;
    req.tce.details_length = 12;
    req.tce.image_size = fw_len.to_le();

    let mut sge: MpiSge = zeroed();
    sge.sg_hdr = (MPI_SGE_FL_TYPE_SIMPLE
        | MPI_SGE_FL_SIZE_64
        | MPI_SGE_FL_LAST
        | MPI_SGE_FL_EOB
        | MPI_SGE_FL_EOL
        | fw_len)
        .to_le();
    mpi_dvatosge(&mut sge, fw.seg().addr);

    {
        let mut st = core.st.lock();
        st.requests.write(req_off(id), req);
        st.requests
            .write(req_off(id) + size_of::<MpiMsgFwuploadRequest>(), sge);
        st.ccbs[id].done = Done::Empty;
        st.fw = Some(fw);
    }

    if let Err(e) = mpi_poll(core, id, MPI_POLL_MS) {
        scsi_io_put(pool, io);
        return Err(e);
    }

    // A context reply (no frame) fails the upload where the C panics (bug 1125).
    let status = mpi_take_reply(core, id, |r, off| {
        u16::from_le(r.read::<MpiMsgFwuploadReply>(off).ioc_status)
    });
    scsi_io_put(pool, io);
    match status {
        Some(MPI_IOCSTATUS_SUCCESS) => Ok(()),
        _ => Err(Errno::EIO),
    }
}

/// `mpi_manufacturing`: the board's name and the firmware's version printed.
fn mpi_manufacturing(core: &MArc<MpiCore>) -> Result<(), Errno> {
    let hdr = mpi_cfg_header(core, MPI_CONFIG_REQ_PAGE_TYPE_MANUFACTURING, 0, 0)?;

    let pagelen = hdr.page_bytes(); // dwords to bytes
    if pagelen < size_of::<MpiCfgManufacturingPg0>() {
        return Err(Errno::EIO);
    }

    let mut pg =
        MArray::new(M_TEMP, M_WAITOK | M_CANFAIL, pagelen, |_| 0u8).ok_or(Errno::ENOMEM)?;
    mpi_req_cfg_page(core, 0, MPI_PG_POLL, &hdr, true, &mut pg)?;
    let pg0 = pod::at::<MpiCfgManufacturingPg0>(&pg, 0).ok_or(Errno::EIO)?;

    let mut board_name = [0u8; 33];
    scsi_strvis(&mut board_name, &pg0.board_name);
    let len = board_name
        .iter()
        .position(|&b| b == 0)
        .unwrap_or(board_name.len());
    let board = core::str::from_utf8(&board_name[..len]).unwrap_or("?");

    let fw = core.facts.fw;
    printf(format_args!(
        "{}: {}, firmware {}.{}.{}.{}\n",
        devname(core),
        board,
        fw[0],
        fw[1],
        fw[2],
        fw[3]
    ));
    Ok(())
}

/// `mpi_get_raid`: `MPI_F_RAID` from IOC page 2's capabilities.
fn mpi_get_raid(core: &MArc<MpiCore>) {
    let Ok(hdr) = mpi_cfg_header(core, MPI_CONFIG_REQ_PAGE_TYPE_IOC, 2, 0) else {
        return;
    };

    let pagelen = hdr.page_bytes(); // dwords to bytes
    let Some(mut vol_page) = MArray::new(M_TEMP, M_WAITOK | M_CANFAIL, pagelen, |_| 0u8) else {
        return;
    };

    if mpi_req_cfg_page(core, 0, MPI_PG_POLL, &hdr, true, &mut vol_page).is_err() {
        return;
    }

    let Some(capabilities) = pod::at::<u32>(&vol_page, offset_of!(MpiCfgIocPg2, capabilities))
    else {
        return;
    };
    let capabilities = u32::from_le(capabilities);

    // don't walk list if there are no RAID capability
    if capabilities == 0xdead_beef {
        printf(format_args!(
            "{}: deadbeef in raid configuration\n",
            devname(core)
        ));
        return;
    }

    if capabilities & MPI_CFG_IOC_2_CAPABILITIES_RAID != 0 {
        core.flags.fetch_or(MPI_F_RAID, Ordering::Relaxed);
    }
}

/// `mpi_req_cfg_header`: a configuration page's header (`MPI_PG_EXTENDED`: an extended
/// page's), polled (`MPI_PG_POLL`) or slept on.
///
/// # Errors
///
/// `EIO`: no slot, a time-out, or the IOC's refusal.
fn mpi_req_cfg_header(
    core: &MArc<MpiCore>,
    r#type: u8,
    number: u8,
    address: u32,
    flags: i32,
) -> Result<CfgHdr, Errno> {
    let poll = flags & MPI_PG_POLL != 0;
    let ext = flags & MPI_PG_EXTENDED != 0;
    let pool = mpi_pool(core);
    let io = scsi_io_get(pool, if poll { SCSI_NOSLEEP } else { 0 }).ok_or(Errno::EIO)?;
    let id = mpi_io_id(core, io);

    let (page_type, ext_type) = if ext {
        (MPI_CONFIG_REQ_PAGE_TYPE_EXTENDED, r#type)
    } else {
        (r#type, 0)
    };

    let mut cq: MpiMsgConfigRequest = zeroed();
    cq.function = MPI_FUNCTION_CONFIG;
    cq.action = MPI_CONFIG_REQ_ACTION_PAGE_HEADER;
    cq.config_header.page_number = number;
    cq.config_header.page_type = page_type;
    cq.ext_page_type = ext_type;
    cq.page_address = address.to_le();
    cq.page_buffer.sg_hdr =
        (MPI_SGE_FL_TYPE_SIMPLE | MPI_SGE_FL_LAST | MPI_SGE_FL_EOB | MPI_SGE_FL_EOL).to_le();
    mpi_frame(core, id, cq, Done::Empty);

    if poll {
        if mpi_poll(core, id, MPI_POLL_MS).is_err() {
            scsi_io_put(pool, io);
            return Err(Errno::EIO);
        }
    } else {
        mpi_wait(core, id);
    }

    // A context reply (no frame) fails the request where the C panics (bug 1125).
    let cp = mpi_take_reply(core, id, DmaBuf::read::<MpiMsgConfigReply>);
    scsi_io_put(pool, io);
    let Some(cp) = cp else {
        return Err(Errno::EIO);
    };

    if u16::from_le(cp.ioc_status) != MPI_IOCSTATUS_SUCCESS {
        return Err(Errno::EIO);
    }
    if ext {
        let mut ehdr: MpiEcfgHdr = zeroed();
        ehdr.page_version = cp.config_header.page_version;
        ehdr.page_number = cp.config_header.page_number;
        ehdr.page_type = cp.config_header.page_type;
        ehdr.ext_page_length = cp.ext_page_length;
        ehdr.ext_page_type = cp.ext_page_type;
        Ok(CfgHdr::Ext(ehdr))
    } else {
        Ok(CfgHdr::Basic(cp.config_header))
    }
}

/// `mpi_req_cfg_page`: a configuration page read into, or written from, `page`, bounced
/// through the slot's frame after the request. `page` is at least the header's page
/// length and fits the frame.
///
/// # Errors
///
/// `EIO`: a length out of those bounds, no slot, a time-out, a context reply or the IOC's
/// refusal.
fn mpi_req_cfg_page(
    core: &MArc<MpiCore>,
    address: u32,
    flags: i32,
    hdr: &CfgHdr,
    read: bool,
    page: &mut [u8],
) -> Result<(), Errno> {
    let poll = flags & MPI_PG_POLL != 0;
    let len = page.len();
    let page_length = hdr.page_bytes();
    if len > MPI_REQUEST_SIZE - CFG_BOUNCE || len < page_length {
        return Err(Errno::EIO);
    }

    let pool = mpi_pool(core);
    let io = scsi_io_get(pool, if poll { SCSI_NOSLEEP } else { 0 }).ok_or(Errno::EIO)?;
    let id = mpi_io_id(core, io);

    let mut cq: MpiMsgConfigRequest = zeroed();
    cq.function = MPI_FUNCTION_CONFIG;
    cq.action = if read {
        MPI_CONFIG_REQ_ACTION_PAGE_READ_CURRENT
    } else {
        MPI_CONFIG_REQ_ACTION_PAGE_WRITE_CURRENT
    };
    match hdr {
        CfgHdr::Ext(e) => {
            cq.config_header.page_version = e.page_version;
            cq.config_header.page_number = e.page_number;
            cq.config_header.page_type = e.page_type;
            cq.ext_page_len = e.ext_page_length;
            cq.ext_page_type = e.ext_page_type;
        }
        CfgHdr::Basic(h) => cq.config_header = *h,
    }
    cq.config_header.page_type &= MPI_CONFIG_REQ_PAGE_TYPE_MASK;
    cq.page_address = address.to_le();
    cq.page_buffer.sg_hdr = (MPI_SGE_FL_TYPE_SIMPLE
        | MPI_SGE_FL_LAST
        | MPI_SGE_FL_EOB
        | MPI_SGE_FL_EOL
        | page_length as u32
        | if read {
            MPI_SGE_FL_DIR_IN
        } else {
            MPI_SGE_FL_DIR_OUT
        })
    .to_le();

    {
        let mut st = core.st.lock();
        // bounce the page via the request space to avoid more bus_dma games
        let dva = st.requests.seg().addr + (req_off(id) + CFG_BOUNCE) as u64;
        mpi_dvatosge(&mut cq.page_buffer, dva);
        st.requests.write(req_off(id), cq);
        if !read {
            st.requests.copy_in(req_off(id) + CFG_BOUNCE, page);
        }
        st.ccbs[id].done = Done::Empty;
    }

    if poll {
        if mpi_poll(core, id, MPI_POLL_MS).is_err() {
            scsi_io_put(pool, io);
            return Err(Errno::EIO);
        }
    } else {
        mpi_wait(core, id);
    }

    let rv = {
        let mut g = core.st.lock();
        let st = &mut *g;
        match st.ccbs[id].reply.take() {
            None => Err(Errno::EIO),
            Some(rcb) => {
                let cp: MpiMsgConfigReply = st.replies.read(usize::from(rcb) * MPI_REPLY_SIZE);
                let rv = if u16::from_le(cp.ioc_status) == MPI_IOCSTATUS_SUCCESS {
                    if read {
                        st.requests.copy_out(req_off(id) + CFG_BOUNCE, page);
                    }
                    Ok(())
                } else {
                    Err(Errno::EIO)
                };
                mpi_push_reply(&core.regs, st, rcb);
                rv
            }
        }
    };
    scsi_io_put(pool, io);
    rv
}

/// `mpi_cfg_header`: a page's header, polled.
fn mpi_cfg_header(
    core: &MArc<MpiCore>,
    r#type: u8,
    number: u8,
    address: u32,
) -> Result<CfgHdr, Errno> {
    mpi_req_cfg_header(core, r#type, number, address, MPI_PG_POLL)
}

/// `mpi_ecfg_header`: an extended page's header, polled.
fn mpi_ecfg_header(
    core: &MArc<MpiCore>,
    r#type: u8,
    number: u8,
    address: u32,
) -> Result<CfgHdr, Errno> {
    mpi_req_cfg_header(core, r#type, number, address, MPI_PG_POLL | MPI_PG_EXTENDED)
}

/// `mpi_cfg_page` and `mpi_ecfg_page`: page `T` read into, or written from, `page`,
/// polled.
fn mpi_cfg_page<T: AbiPod>(
    core: &MArc<MpiCore>,
    address: u32,
    hdr: &CfgHdr,
    read: bool,
    page: &mut T,
) -> Result<(), Errno> {
    mpi_req_cfg_page(
        core,
        address,
        MPI_PG_POLL | hdr.flags(),
        hdr,
        read,
        bytes_of_mut(slice::from_mut(page)),
    )
}

/// `mpi_scsi_ioctl`: the cache ioctls of a RAID volume, bio(4)'s when it is on.
fn mpi_scsi_ioctl(
    core: &MArc<MpiCore>,
    link: &ScsiLink,
    cmd: u64,
    data: &mut [u8],
    _flag: i32,
) -> Result<(), Errno> {
    match cmd {
        DIOCGCACHE | DIOCSCACHE => {
            if link.flags_isset(SDEV_VIRTUAL) {
                return mpi_ioctl_cache(core, link.target, cmd, data);
            }
        }
        _ => {
            if core.bio_on.load(Ordering::Acquire) {
                return mpi_ioctl(core, cmd, data);
            }
        }
    }
    Err(Errno::ENOTTY)
}

/// The bytes of RAID volume page 0 with its `max_physdisks` disk entries.
fn mpi_vol_pg0_len(max_physdisks: u8) -> usize {
    size_of::<MpiCfgRaidVolPg0>()
        + usize::from(max_physdisks) * size_of::<MpiCfgRaidVolPg0Physdisk>()
}

/// IOC page 2's head, read from the bytes `raid` holds.
fn mpi_vol_page(raid: &Raid) -> Option<MpiCfgIocPg2> {
    raid.vol_page
        .as_ref()
        .and_then(|p| pod::at::<MpiCfgIocPg2>(p, 0))
}

/// `mpi_ioctl_cache`: `DIOCGCACHE` reads the write cache setting of the volume at
/// `target`, `DIOCSCACHE` changes it with a RAID action, whose reply's status decides
/// (row 1101, F1, fixed).
fn mpi_ioctl_cache(
    core: &MArc<MpiCore>,
    target: u16,
    cmd: u64,
    data: &mut [u8],
) -> Result<(), Errno> {
    let target = u32::from(target);
    let hdr = mpi_req_cfg_header(
        core,
        MPI_CONFIG_REQ_PAGE_TYPE_RAID_VOL,
        0,
        target,
        MPI_PG_POLL,
    )
    .map_err(|_| Errno::EIO)?;

    // Without IOC page 2 (bio off, row 1120) there is no disk count to size the page.
    let max_physdisks = mpi_vol_page(&core.raid.read())
        .ok_or(Errno::EIO)?
        .max_physdisks;
    let len = mpi_vol_pg0_len(max_physdisks);
    let mut rpg0 = MArray::new(M_TEMP, M_NOWAIT, len, |_| 0u8).ok_or(Errno::ENOMEM)?;

    mpi_req_cfg_page(core, target, MPI_PG_POLL, &hdr, true, &mut rpg0).map_err(|_| Errno::EIO)?;
    let pg0 = pod::at::<MpiCfgRaidVolPg0>(&rpg0, 0).ok_or(Errno::EIO)?;

    let enabled = u16::from_le(pg0.settings.volume_settings)
        & MPI_CFG_RAID_VOL_0_SETTINGS_WRITE_CACHE_EN
        != 0;

    let mut dc = pod::at::<DkCache>(data, 0).ok_or(Errno::EINVAL)?;
    if cmd == DIOCGCACHE {
        dc.wrcache = u32::from(enabled);
        dc.rdcache = 0;
        let _ = pod::put(data, 0, &dc);
        return Ok(());
    } // else DIOCSCACHE

    if dc.rdcache != 0 {
        return Err(Errno::EOPNOTSUPP);
    }

    if (dc.wrcache != 0) == enabled {
        return Ok(());
    }

    let mut settings = pg0.settings;
    if dc.wrcache != 0 {
        settings.volume_settings |= MPI_CFG_RAID_VOL_0_SETTINGS_WRITE_CACHE_EN.to_le();
    } else {
        settings.volume_settings &= !MPI_CFG_RAID_VOL_0_SETTINGS_WRITE_CACHE_EN.to_le();
    }

    let pool = mpi_pool(core);
    let io = scsi_io_get(pool, SCSI_NOSLEEP).ok_or(Errno::ENOMEM)?;
    let id = mpi_io_id(core, io);

    let mut req: MpiMsgRaidActionRequest = zeroed();
    req.function = MPI_FUNCTION_RAID_ACTION;
    req.action = MPI_MSG_RAID_ACTION_CH_VOL_SETTINGS;
    req.vol_id = pg0.volume_id;
    req.vol_bus = pg0.volume_bus;
    let word = bytes_of(slice::from_ref(&settings));
    req.data_word = u32::from_ne_bytes([word[0], word[1], word[2], word[3]]);
    mpi_frame(core, id, req, Done::Empty);

    if mpi_poll(core, id, MPI_POLL_MS).is_err() {
        scsi_io_put(pool, io);
        return Err(Errno::EIO);
    }

    // F1 (row 1101), fixed: the status is the reply's, not the reply control block's.
    // A context reply (no frame) fails the change where the C panics (bug 1125).
    let status = mpi_take_reply(core, id, |r, off| {
        u16::from_le(r.read::<MpiMsgRaidActionReply>(off).action_status)
    });
    scsi_io_put(pool, io);

    match status {
        Some(MPI_RAID_ACTION_STATUS_OK) => Ok(()),
        _ => Err(Errno::EIO),
    }
}

/// `mpi_bio_get_pg0_raid`: IOC page 2 read again into `raid`, then volume `id`'s page 0
/// read and returned (the C keeps it in `sc_rpg0`, row 1111) with the volume's entry of the
/// list. `id` is checked against the volumes the page holds (row 1102).
///
/// # Errors
///
/// `EINVAL`, the C's for every failure.
fn mpi_bio_get_pg0_raid(
    core: &MArc<MpiCore>,
    raid: &mut Raid,
    id: i32,
) -> Result<(MArray<u8>, MpiCfgRaidVol), Errno> {
    let hdr = CfgHdr::Basic(raid.hdr);
    let page = raid.vol_page.as_mut().ok_or(Errno::EINVAL)?;

    // get IOC page 2
    mpi_req_cfg_page(core, 0, 0, &hdr, true, page).map_err(|_| Errno::EINVAL)?;
    let pg2 = pod::at::<MpiCfgIocPg2>(page, 0).ok_or(Errno::EINVAL)?;

    let listed = (page.len() - size_of::<MpiCfgIocPg2>()) / size_of::<MpiCfgRaidVol>();
    let active = usize::from(pg2.active_vols).min(listed);
    let id = usize::try_from(id).map_err(|_| Errno::EINVAL)?;
    if id >= active {
        return Err(Errno::EINVAL);
    }
    let vol = pod::at::<MpiCfgRaidVol>(
        page,
        size_of::<MpiCfgIocPg2>() + id * size_of::<MpiCfgRaidVol>(),
    )
    .ok_or(Errno::EINVAL)?;

    let len = mpi_vol_pg0_len(pg2.max_physdisks);
    let Some(mut rpg0) = MArray::new(M_DEVBUF, M_WAITOK | M_CANFAIL, len, |_| 0u8) else {
        printf(format_args!(
            "{}: can't get memory for RAID page 0, bio disabled\n",
            devname(core)
        ));
        return Err(Errno::EINVAL);
    };

    // get raid vol page 0
    let address = u32::from(vol.vol_id) | (u32::from(vol.vol_bus) << 8);
    let vhdr = mpi_req_cfg_header(core, MPI_CONFIG_REQ_PAGE_TYPE_RAID_VOL, 0, address, 0)
        .map_err(|_| Errno::EINVAL)?;
    mpi_req_cfg_page(core, address, 0, &vhdr, true, &mut rpg0).map_err(|_| Errno::EINVAL)?;
    Ok((rpg0, vol))
}

/// `mpi_ioctl`: bio(4)'s commands, under `sc_lock`.
///
/// # Errors
///
/// `EINVAL` while bio is off, `ENOTTY` for a command it does not handle, else the
/// command's.
pub fn mpi_ioctl(core: &MArc<MpiCore>, cmd: u64, addr: &mut [u8]) -> Result<(), Errno> {
    // make sure we have bio enabled
    if !core.bio_on.load(Ordering::Acquire) {
        return Err(Errno::EINVAL);
    }

    let mut raid = core.raid.write();
    match cmd {
        BIOCINQ => mpi_ioctl_inq(core, &mut raid, addr),
        BIOCVOL => mpi_ioctl_vol(core, &mut raid, addr),
        BIOCDISK => mpi_ioctl_disk(core, &mut raid, addr),
        BIOCALARM | BIOCBLINK => Ok(()),
        BIOCSETSTATE => mpi_ioctl_setstate(),
        _ => Err(Errno::ENOTTY),
    }
}

/// `mpi_ioctl_inq`: the volume and disk counts of IOC page 2, read again.
fn mpi_ioctl_inq(core: &MArc<MpiCore>, raid: &mut Raid, addr: &mut [u8]) -> Result<(), Errno> {
    let mut bi = pod::at::<BiocInq>(addr, 0).ok_or(Errno::EINVAL)?;
    if core.flags.load(Ordering::Relaxed) & MPI_F_RAID == 0 {
        bi.bi_novol = 0;
        bi.bi_nodisk = 0;
    }

    let hdr = CfgHdr::Basic(raid.hdr);
    let page = raid.vol_page.as_mut().ok_or(Errno::EINVAL)?;
    mpi_req_cfg_page(core, 0, MPI_PG_POLL, &hdr, true, page).map_err(|_| Errno::EINVAL)?;
    let pg2 = pod::at::<MpiCfgIocPg2>(page, 0).ok_or(Errno::EINVAL)?;

    bi.bi_novol = i32::from(pg2.active_vols);
    bi.bi_nodisk = i32::from(pg2.active_physdisks);
    strlcpy(&mut bi.bi_dev, &core.xname);
    let _ = pod::put(addr, 0, &bi);
    Ok(())
}

/// A RAID volume's `bv_status` from its page 0 state and status.
fn mpi_vol_status(state: u8, status: u8) -> i32 {
    // override status if scrubbing or something
    if status & MPI_CFG_RAID_VOL_0_STATUS_RESYNCING != 0 {
        return BIOC_SVREBUILD;
    }
    match state {
        MPI_CFG_RAID_VOL_0_STATE_OPTIMAL => BIOC_SVONLINE,
        MPI_CFG_RAID_VOL_0_STATE_DEGRADED => BIOC_SVDEGRADED,
        MPI_CFG_RAID_VOL_0_STATE_FAILED | MPI_CFG_RAID_VOL_0_STATE_MISSING => BIOC_SVOFFLINE,
        _ => BIOC_SVINVALID,
    }
}

/// A RAID volume's `bv_level` from its list entry's type.
fn mpi_vol_level(vol_type: u8) -> i32 {
    match vol_type {
        MPI_CFG_RAID_TYPE_RAID_IS => 0,
        MPI_CFG_RAID_TYPE_RAID_IME | MPI_CFG_RAID_TYPE_RAID_IM => 1,
        MPI_CFG_RAID_TYPE_RAID_5 => 5,
        MPI_CFG_RAID_TYPE_RAID_6 => 6,
        MPI_CFG_RAID_TYPE_RAID_10 => 10,
        MPI_CFG_RAID_TYPE_RAID_50 => 50,
        _ => -1,
    }
}

/// `mpi_ioctl_vol`: a volume's state, size, level and disks, and the name and vendor of
/// its scsibus link (the `bv_volid`-th virtual one).
fn mpi_ioctl_vol(core: &MArc<MpiCore>, raid: &mut Raid, addr: &mut [u8]) -> Result<(), Errno> {
    let mut bv = pod::at::<BiocVol>(addr, 0).ok_or(Errno::EINVAL)?;
    let (rpg0, vol) = mpi_bio_get_pg0_raid(core, raid, bv.bv_volid)?;
    let pg0 = pod::at::<MpiCfgRaidVolPg0>(&rpg0, 0).ok_or(Errno::EINVAL)?;

    bv.bv_status = mpi_vol_status(pg0.volume_state, pg0.volume_status);
    bv.bv_size = u64::from(u32::from_le(pg0.max_lba)) * 512;
    bv.bv_level = mpi_vol_level(vol.vol_type);
    bv.bv_nodisk = i32::from(pg0.num_phys_disks);

    if let Some(bus) = mpi_bus(core) {
        let mut nvol = -1;
        for i in 0..i32::from(core.facts.buswidth) {
            let Some(link) = scsi_get_link(&bus, i, 0) else {
                continue;
            };

            // skip if not a virtual disk
            if !link.flags_isset(SDEV_VIRTUAL) {
                continue;
            }

            nvol += 1;
            // are we it?
            if nvol == bv.bv_volid {
                // The C copies 32 bytes from the vendor on: vendor, product, revision
                // and the next 4 bytes of the inquiry data.
                let inq = link.inqdata();
                let at = offset_of!(ScsiInquiryData, vendor);
                let n = bv.bv_vendor.len();
                bv.bv_vendor
                    .copy_from_slice(&bytes_of(slice::from_ref(&inq))[at..at + n]);
                bv.bv_vendor[n - 1] = 0;
                if let Some(xname) = link.dev_xname() {
                    strlcpy(&mut bv.bv_dev, &xname);
                }
                break;
            }
        }
    }
    let _ = pod::put(addr, 0, &bv);
    Ok(())
}

/// A physical disk's `bd_status` from its page 0 state.
fn mpi_disk_status(state: u8) -> i32 {
    match state {
        MPI_CFG_RAID_PHYDISK_0_STATE_ONLINE => BIOC_SDONLINE,
        MPI_CFG_RAID_PHYDISK_0_STATE_MISSING | MPI_CFG_RAID_PHYDISK_0_STATE_FAILED => BIOC_SDFAILED,
        MPI_CFG_RAID_PHYDISK_0_STATE_HOSTFAIL
        | MPI_CFG_RAID_PHYDISK_0_STATE_OTHER
        | MPI_CFG_RAID_PHYDISK_0_STATE_OFFLINE => BIOC_SDOFFLINE,
        MPI_CFG_RAID_PHYDISK_0_STATE_INIT => BIOC_SDSCRUB,
        _ => BIOC_SDINVALID,
    }
}

/// The physical disk entry `pdid` of volume page 0 `rpg0`, if the volume has that many
/// disks and the page holds its entry (row 1103).
fn mpi_vol_physdisk(rpg0: &[u8], pdid: i32) -> Option<MpiCfgRaidVolPg0Physdisk> {
    let pg0 = pod::at::<MpiCfgRaidVolPg0>(rpg0, 0)?;
    let pdid = usize::try_from(pdid).ok()?;
    if pdid >= usize::from(pg0.num_phys_disks) {
        return None;
    }
    pod::at::<MpiCfgRaidVolPg0Physdisk>(
        rpg0,
        size_of::<MpiCfgRaidVolPg0>() + pdid * size_of::<MpiCfgRaidVolPg0Physdisk>(),
    )
}

/// `mpi_ioctl_disk`: a volume's physical disk's place, size, vendor and state.
fn mpi_ioctl_disk(core: &MArc<MpiCore>, raid: &mut Raid, addr: &mut [u8]) -> Result<(), Errno> {
    let mut bd = pod::at::<BiocDisk>(addr, 0).ok_or(Errno::EINVAL)?;
    let (rpg0, _) = mpi_bio_get_pg0_raid(core, raid, bd.bd_volid)?;
    let physdisk = mpi_vol_physdisk(&rpg0, bd.bd_diskid).ok_or(Errno::EINVAL)?;

    // get raid phys disk page 0
    let address = u32::from(physdisk.phys_disk_num);
    let hdr = mpi_cfg_header(core, MPI_CONFIG_REQ_PAGE_TYPE_RAID_PD, 0, address)
        .map_err(|_| Errno::EINVAL)?;
    let mut pdpg0: MpiCfgRaidPhysdiskPg0 = zeroed();
    if mpi_cfg_page(core, address, &hdr, true, &mut pdpg0).is_err() {
        bd.bd_status = BIOC_SDFAILED;
        let _ = pod::put(addr, 0, &bd);
        return Ok(());
    }
    bd.bd_channel = u16::from(pdpg0.phys_disk_bus);
    bd.bd_target = u16::from(pdpg0.phys_disk_id);
    bd.bd_lun = 0;
    bd.bd_size = u64::from(u32::from_le(pdpg0.max_lba)) * 512;
    // The C's strlcpy reads on past the 8-byte vendor id until a NUL: bounded here by
    // the page's end.
    let at = offset_of!(MpiCfgRaidPhysdiskPg0, vendor_id);
    strlcpy(&mut bd.bd_vendor, &bytes_of(slice::from_ref(&pdpg0))[at..]);
    bd.bd_status = mpi_disk_status(pdpg0.phys_disk_state);

    // XXX figure this out
    // bd_serial[32];
    // bd_procdev[16];

    let _ = pod::put(addr, 0, &bd);
    Ok(())
}

/// `mpi_ioctl_setstate`: not supported.
fn mpi_ioctl_setstate() -> Result<(), Errno> {
    Err(Errno::ENOTTY)
}

/// The scsibus's RAID volumes' links: the virtual ones, in target order.
fn mpi_virtual_links(bus: &DevRef, buswidth: u16) -> impl Iterator<Item = LinkRef> + '_ {
    (0..i32::from(buswidth))
        .filter_map(move |i| scsi_get_link(bus, i, 0))
        .filter(|link| link.flags_isset(SDEV_VIRTUAL))
}

/// `mpi_create_sensors`: one drive sensor per RAID volume, named after its disk, and the
/// refresh task every 10 s.
///
/// # Errors
///
/// `ENOMEM` for the sensors, `EIO` for the task (the C's 1); a failure leaves no sensor
/// attached (row 1119).
fn mpi_create_sensors(core: &MArc<MpiCore>) -> Result<(), Errno> {
    let Some(bus) = mpi_bus(core) else {
        return Ok(());
    };

    // count volumes
    let vols = mpi_virtual_links(&bus, core.facts.buswidth).count();
    mpi_attach_sensors(
        core,
        vols,
        mpi_virtual_links(&bus, core.facts.buswidth).map(|link| link.dev_xname()),
    )
}

/// `mpi_create_sensors`' second half: one drive sensor for each of the `vols` volumes, named
/// by `names` (each volume's disk, the bus's second walk), the refresh task and the sensor
/// device. A failed task detaches the sensors it attached (bug 1119).
fn mpi_attach_sensors(
    core: &MArc<MpiCore>,
    vols: usize,
    names: impl Iterator<Item = Option<[u8; 16]>>,
) -> Result<(), Errno> {
    if vols == 0 {
        return Ok(());
    }

    let sensors = MArray::new(M_DEVBUF, M_NOWAIT, vols, |_| {
        MArc::new(M_DEVBUF, M_NOWAIT, Ksensor::new())
    })
    .ok_or(Errno::ENOMEM)?;
    if sensors.iter().any(Option::is_none) {
        return Err(Errno::ENOMEM);
    }

    core.sensdev.xname.set(core.xname);

    for (s, name) in sensors.iter().flatten().zip(names) {
        let mut desc = [0u8; 32];
        if let Some(xname) = name {
            strlcpy(&mut desc, &xname);
        }
        s.desc.set(desc);
        s.r#type.set(SENSOR_DRIVE);
        s.status.set(SENSOR_S_UNKNOWN);
        sensor_attach_pin(&core.sensdev, s.as_pin());
    }

    let Some(task) =
        sensor_task_register_shared(MArc::erase(core.clone()), mpi_refresh_sensors, 10)
    else {
        for s in sensors.iter().flatten() {
            sensor_detach(&core.sensdev, s);
        }
        return Err(Errno::EIO);
    };
    *core.task.lock() = Some(task);
    let _ = core.sensors.set(sensors);

    sensordev_install_pin(project(core.as_pin(), |c| &c.sensdev));
    Ok(())
}

/// A RAID volume's drive sensor value and status from its page 0 state and status.
fn mpi_vol_sensor(state: u8, status: u8) -> (i64, SensorStatus) {
    // override status if scrubbing or something
    if status & MPI_CFG_RAID_VOL_0_STATUS_RESYNCING != 0 {
        return (SENSOR_DRIVE_REBUILD, SENSOR_S_WARN);
    }
    match state {
        MPI_CFG_RAID_VOL_0_STATE_OPTIMAL => (SENSOR_DRIVE_ONLINE, SENSOR_S_OK),
        MPI_CFG_RAID_VOL_0_STATE_DEGRADED => (SENSOR_DRIVE_PFAIL, SENSOR_S_WARN),
        MPI_CFG_RAID_VOL_0_STATE_FAILED | MPI_CFG_RAID_VOL_0_STATE_MISSING => {
            (SENSOR_DRIVE_FAIL, SENSOR_S_CRIT)
        }
        // unknown
        _ => (0, SENSOR_S_UNKNOWN),
    }
}

/// `mpi_refresh_sensors` (the sensor task's, every 10 s): each volume's sensor set from its
/// page 0, under `sc_lock`.
fn mpi_refresh_sensors(owner: &AnyArc) {
    let Some(core) = owner.clone().downcast_arc::<MpiCore>() else {
        kpanic(format_args!("mpi_refresh_sensors: not mpi's core"));
    };
    let Some(sensors) = core.sensors.get() else {
        return;
    };
    let Some(bus) = mpi_bus(&core) else {
        return;
    };

    let mut raid = core.raid.write();
    let vols = mpi_virtual_links(&bus, core.facts.buswidth).map(|_| ());
    mpi_refresh_volumes(&core, &mut raid, sensors, vols);
}

/// The refresh's walk: one step per RAID volume's link (`vols`), the `vol`-th volume's
/// page 0 fetched and its sensor set. Row 1110 (F2), fixed, the user's answer 2026-12-17:
/// a volume whose page cannot be had keeps its sensor's last state and the index moves
/// on (the C's `continue` skipped `vol++`).
fn mpi_refresh_volumes(
    core: &MArc<MpiCore>,
    raid: &mut Raid,
    sensors: &[Option<MArc<Ksensor>>],
    vols: impl Iterator<Item = ()>,
) {
    for (vol, ()) in vols.enumerate() {
        let Ok((rpg0, _)) = mpi_bio_get_pg0_raid(core, raid, vol as i32) else {
            continue;
        };

        let Some(pg0) = pod::at::<MpiCfgRaidVolPg0>(&rpg0, 0) else {
            break;
        };

        // determine status
        let (value, status) = mpi_vol_sensor(pg0.volume_state, pg0.volume_status);
        if let Some(s) = sensors.get(vol).and_then(Option::as_ref) {
            s.value.set(value);
            s.status.set(status);
        }
    }
}

/* </CODE> */

/* <TESTS> */
#[cfg(test)]
mod tests {
    // Host tests of mpi(4): the IOC facts and their refusals (row 1114), the handshake over a
    // scripted doorbell, the SGL (a table and every length up to the facts' bound), the SCSI
    // error reply's outcome, the inquiry's SGE (1109), the event FIFOs, the bio and sensor
    // tables and the disk bound (1103); then a core over a scripted IOC: an address reply
    // read and pushed back, a context reply, the time-out policy (1104, 1105, 1107), stray
    // replies (1108), an event acked and its context reply dropped (1116), the cache ioctls
    // with F1 fixed (1101), bio's volume and disk bounds (1102, 1103), the context replies
    // the C panics on (1125), bio taken back after a failed IOC page 2, the detach (1117),
    // a failed sensor task (1119) and a SAS target reset from its own request (1116).

    extern crate std;

    use std::boxed::Box;
    use std::collections::VecDeque;
    use std::sync::Mutex;
    use std::sync::atomic::{AtomicBool, AtomicU16};
    use std::vec::Vec;
    use std::{assert, assert_eq, assert_ne};

    use super::*;
    use crate::dev::bio::bio_registered;
    use crate::dev::bus_dma::FakeDmaTag;
    use crate::dev::device::{ConfigRow, DV_DULL, Device, DriverOps, Ident};
    use crate::dev::pv::virtio::test_node;
    use crate::dev::scsi::scsiconf::SCSIBUS;
    use crate::testutil;

    /// What a scripted IOC answers a posted request (its frame's bus address) with: a reply
    /// queue word, or nothing.
    type Responder = Box<dyn FnMut(u32) -> Option<u32> + Send>;

    /// The scripted IOC's registers and queues.
    #[derive(Default)]
    pub struct FakeIocState {
        /// The registers by offset (`MPI_INTR_STATUS` keeps its value: writes are acks).
        regs: [u32; MpiRegs::SIZE / 4],
        /// The doorbell's next reads, before its register.
        db_reads: VecDeque<u32>,
        /// Reply words posted, popped by `MPI_REPLY_QUEUE` reads.
        replies: VecDeque<u32>,
        /// Requests posted and not yet answered.
        pending: VecDeque<u32>,
        /// Every request posted.
        requests: Vec<u32>,
        /// Reply frames given back.
        pushed: Vec<u32>,
        /// Doorbell writes.
        db_writes: Vec<u32>,
    }

    /// A scripted IOC (`Regs::Fake`).
    #[derive(Default)]
    pub struct FakeIoc {
        st: Mutex<FakeIocState>,
        responder: Mutex<Option<Responder>>,
    }

    impl FakeIoc {
        /// A register read: the reply queue answers a pending request through the
        /// responder, the doorbell its script first.
        pub fn read(&self, off: usize) -> u32 {
            let req = {
                let mut st = self.st.lock().unwrap();
                if off != MPI_REPLY_QUEUE {
                    if off == MPI_DOORBELL
                        && let Some(v) = st.db_reads.pop_front()
                    {
                        return v;
                    }
                    return st.regs[off / 4];
                }
                if let Some(r) = st.replies.pop_front() {
                    return r;
                }
                st.pending.pop_front()
            };
            let Some(req) = req else {
                return MPI_REPLY_EMPTY;
            };
            let mut resp = self.responder.lock().unwrap();
            resp.as_mut()
                .and_then(|f| f(req))
                .unwrap_or(MPI_REPLY_EMPTY)
        }

        /// A register write.
        pub fn write(&self, off: usize, v: u32) {
            let mut st = self.st.lock().unwrap();
            match off {
                MPI_REPLY_QUEUE => st.pushed.push(v),
                MPI_REQ_QUEUE => {
                    st.requests.push(v);
                    st.pending.push_back(v);
                }
                MPI_INTR_STATUS => {}
                MPI_DOORBELL => {
                    st.db_writes.push(v);
                    st.regs[0] = v;
                }
                _ => st.regs[off / 4] = v,
            }
        }

        fn set(&self, off: usize, v: u32) {
            self.st.lock().unwrap().regs[off / 4] = v;
        }

        fn post(&self, reg: u32) {
            self.st.lock().unwrap().replies.push_back(reg);
        }

        fn requests(&self) -> usize {
            self.st.lock().unwrap().requests.len()
        }

        fn pushed(&self) -> Vec<u32> {
            self.st.lock().unwrap().pushed.clone()
        }

        fn answer(&self, f: Responder) {
            *self.responder.lock().unwrap() = Some(f);
        }
    }

    /// An IOC facts reply of `frame` request dwords, `credits` slots and `depth` replies.
    fn ifp(frame: u16, credits: u16, depth: u16) -> MpiMsgIocfactsReply {
        let mut r: MpiMsgIocfactsReply = zeroed();
        r.msg_length = (size_of::<MpiMsgIocfactsReply>() / 4) as u8;
        r.request_frame_size = frame.to_le();
        r.global_credits = credits.to_le();
        r.reply_queue_depth = depth.to_le();
        r.fw_version_maj = 1;
        r.fw_version_min = 2;
        r.fw_version_unit = 3;
        r.fw_version_dev = 4;
        r.max_chain_depth = 9;
        r.ioc_number = 1;
        r
    }

    #[test]
    fn the_facts_follow_the_ioc() {
        let f = mpi_facts(&ifp(32, 8, 16), false).expect("facts");
        assert_eq!(f.fw, [1, 2, 3, 4]);
        assert_eq!(
            (f.maxcmds, f.repq, f.maxchdepth, f.ioc_number),
            (8, 16, 9, 1)
        );
        // 128-byte frames: (128 - 48) / 12 after the message, 10 a chain frame.
        assert_eq!((f.first_sgl_len, f.chain_len), (6, 10));
        assert_eq!(f.max_sgl_len, 35 - (36 - 6) / 10);
        assert_eq!(f.buswidth, 256);
        assert_eq!(f.fw_len, 0);

        let mut r = ifp(128, 300, 500);
        r.max_devices = 32;
        r.flags = MPI_IOCFACTS_FLAGS_FW_DOWNLOAD_BOOT;
        r.fw_image_size = 0x1234u32.to_le();
        let f = mpi_facts(&r, false).expect("facts");
        assert_eq!(f.repq, MPI_REPLYQ_DEPTH as u16);
        assert_eq!(f.buswidth, 32);
        assert_eq!(f.fw_len, 0x1234);
        assert_eq!((f.first_sgl_len, f.chain_len), (38, 42));
        assert_eq!(mpi_facts(&r, true).expect("spi").buswidth, 16);
    }

    #[test]
    fn facts_that_cannot_be_used_are_refused() {
        // Row 1114: no slots, no replies, a frame too small for the message and two
        // elements, or larger than the slot's.
        let min = ((MCB_SGL + 2 * size_of::<MpiSge>()) / 4) as u16;
        for (frame, credits, depth, ok) in [
            (32, 0, 16, false),
            (32, 8, 0, false),
            (min - 1, 8, 16, false),
            (min, 8, 16, true),
            ((MPI_REQUEST_SIZE / 4) as u16, 8, 16, true),
            ((MPI_REQUEST_SIZE / 4) as u16 + 1, 8, 16, false),
            (0, 8, 16, false),
        ] {
            assert_eq!(
                mpi_facts(&ifp(frame, credits, depth), false).is_some(),
                ok,
                "{frame} {credits} {depth}"
            );
        }
    }

    /// A scripted IOC with the doorbell interrupt up and acked.
    fn ioc() -> &'static FakeIoc {
        let ioc: &'static FakeIoc = Box::leak(Box::default());
        ioc.set(MPI_INTR_STATUS, MPI_INTR_STATUS_DOORBELL);
        ioc
    }

    /// The doorbell reads that hand `reply` to the host, 16 bits at a time.
    fn script_reply(ioc: &FakeIoc, reply: &[u8]) {
        let mut st = ioc.st.lock().unwrap();
        st.db_reads.push_back(0); // the in-use check
        for h in reply.chunks_exact(2) {
            st.db_reads
                .push_back(u32::from(u16::from_le_bytes([h[0], h[1]])) | 0xabcd_0000);
        }
    }

    #[test]
    fn the_handshake_reads_the_facts() {
        let ioc = ioc();
        let r = ifp(32, 8, 16);
        script_reply(ioc, bytes_of(slice::from_ref(&r)));
        let regs = Regs::Fake(ioc);
        let f = mpi_iocfacts(&regs, false).expect("facts");
        assert_eq!(f, mpi_facts(&r, false).expect("facts"));
        let st = ioc.st.lock().unwrap();
        assert!(st.db_reads.is_empty());
        // The function and the dword count first, then the request.
        let dwords = size_of::<MpiMsgIocfactsRequest>() / 4;
        assert_eq!(
            st.db_writes[0],
            mpi_doorbell_function(u32::from(MPI_FUNCTION_HANDSHAKE))
                | mpi_doorbell_dwords(dwords as u32)
        );
        assert_eq!(st.db_writes.len(), 1 + dwords);
        assert_eq!(st.db_writes[1] >> 24, u32::from(MPI_FUNCTION_IOC_FACTS));
        assert_eq!(st.db_writes[3], 0xdead_beef);
    }

    #[test]
    fn a_longer_reply_is_drained_and_a_refused_one_fails() {
        // Two dwords more than the buffer: read and dropped.
        let ioc = ioc();
        let mut r = ifp(32, 8, 16);
        r.msg_length += 2;
        let mut bytes = Vec::from(bytes_of(slice::from_ref(&r)));
        bytes.extend_from_slice(&[0x55; 8]);
        script_reply(ioc, &bytes);
        let f = mpi_iocfacts(&Regs::Fake(ioc), false).expect("facts");
        assert_eq!(f.maxcmds, 8);
        assert!(ioc.st.lock().unwrap().db_reads.is_empty());

        // The doorbell in use.
        let ioc = self::ioc();
        ioc.set(MPI_DOORBELL, MPI_DOORBELL_INUSE);
        assert_eq!(mpi_iocfacts(&Regs::Fake(ioc), false), Err(Errno::EBUSY));

        // Facts row 1114 refuses.
        let ioc = self::ioc();
        script_reply(ioc, bytes_of(slice::from_ref(&ifp(32, 0, 16))));
        assert_eq!(mpi_iocfacts(&Regs::Fake(ioc), false), Err(Errno::EIO));
    }

    fn segs(n: usize) -> Vec<DmaSeg> {
        (0..n)
            .map(|i| DmaSeg {
                addr: 0x8000_0000 + (i as u64) * 0x1000,
                len: 0x100 + i,
            })
            .collect()
    }

    const FRAME: u64 = 0x10_0000;

    fn hdr(e: &MpiSge) -> u32 {
        u32::from_le(e.sg_hdr)
    }

    fn addr(e: &MpiSge) -> u64 {
        u64::from(u32::from_le(e.sg_addr_lo)) | (u64::from(u32::from_le(e.sg_addr_hi)) << 32)
    }

    #[test]
    fn the_sgl_has_the_c_layout() {
        // One segment: no chain, the element ends the list.
        let sgl = build_sgl(&segs(1), 6, 10, false, FRAME).expect("sgl");
        assert_eq!((sgl.len, sgl.chain_offset), (1, 0));
        assert_eq!(
            hdr(&sgl.sge[0]),
            MPI_SGE_FL_TYPE_SIMPLE
                | MPI_SGE_FL_SIZE_64
                | MPI_SGE_FL_LAST
                | MPI_SGE_FL_EOB
                | MPI_SGE_FL_EOL
                | 0x100
        );
        assert_eq!(addr(&sgl.sge[0]), 0x8000_0000);

        // As many as fit after the message: still no chain; a write sets DIR_OUT.
        let sgl = build_sgl(&segs(6), 6, 10, true, FRAME).expect("sgl");
        assert_eq!((sgl.len, sgl.chain_offset), (6, 0));
        assert!(
            sgl.sge[..6]
                .iter()
                .all(|e| hdr(e) & MPI_SGE_FL_DIR_OUT != 0)
        );

        // One more: a chain element at the first frame's last slot, its length the rest.
        let sgl = build_sgl(&segs(7), 6, 10, false, FRAME).expect("sgl");
        assert_eq!(sgl.len, 8);
        assert_eq!(
            usize::from(sgl.chain_offset) * 4,
            MCB_SGL + 5 * size_of::<MpiSge>()
        );
        assert_eq!(hdr(&sgl.sge[4]) & MPI_SGE_FL_LAST, MPI_SGE_FL_LAST);
        assert_eq!(
            hdr(&sgl.sge[5]),
            MPI_SGE_FL_TYPE_CHAIN | MPI_SGE_FL_SIZE_64 | (2 * size_of::<MpiSge>()) as u32
        );
        assert_eq!(
            addr(&sgl.sge[5]),
            FRAME + (MCB_SGL + 6 * size_of::<MpiSge>()) as u64
        );

        assert!(build_sgl(&[], 6, 10, false, FRAME).is_none());
        assert!(build_sgl(&segs(3), 1, 10, false, FRAME).is_none());
        assert!(build_sgl(&segs(3), 6, 1, false, FRAME).is_none());
    }

    #[test]
    fn every_length_up_to_the_facts_bound_lays_out() {
        for frame in [18u16, 20, 32, 64, 128] {
            let f = mpi_facts(&ifp(frame, 8, 16), false).expect("facts");
            let (first, chain) = (usize::from(f.first_sgl_len), usize::from(f.chain_len));
            for n in 1..=usize::from(f.max_sgl_len) {
                let sgs = segs(n);
                let sgl = build_sgl(&sgs, first, chain, false, FRAME)
                    .unwrap_or_else(|| std::panic!("frame {frame} n {n}"));
                assert!(sgl.len <= MPI_MAX_SGL);
                // The data elements are the segments, in order.
                let data: Vec<&MpiSge> = sgl.sge[..sgl.len]
                    .iter()
                    .filter(|e| hdr(e) & MPI_SGE_FL_TYPE == MPI_SGE_FL_TYPE_SIMPLE)
                    .collect();
                assert_eq!(data.len(), n);
                for (e, seg) in data.iter().zip(&sgs) {
                    assert_eq!(addr(e), seg.addr);
                    assert_eq!(hdr(e) & 0xff_ffff, seg.len as u32);
                }
                // Each chain points at the next element, and the first sits where
                // `chain_offset` says.
                for (i, e) in sgl.sge[..sgl.len].iter().enumerate() {
                    if hdr(e) & MPI_SGE_FL_TYPE == MPI_SGE_FL_TYPE_CHAIN {
                        assert_eq!(
                            addr(e),
                            FRAME + (MCB_SGL + (i + 1) * size_of::<MpiSge>()) as u64
                        );
                    }
                }
                if n > first {
                    assert_eq!(
                        usize::from(sgl.chain_offset) * 4,
                        MCB_SGL + (first - 1) * size_of::<MpiSge>()
                    );
                } else {
                    assert_eq!(sgl.chain_offset, 0);
                }
                let end = MPI_SGE_FL_LAST | MPI_SGE_FL_EOB | MPI_SGE_FL_EOL;
                assert_eq!(hdr(&sgl.sge[sgl.len - 1]) & end, end);
            }
        }
    }

    fn sie(ioc_status: u16, state: u8, status: u8, count: u32) -> MpiMsgScsiIoError {
        let mut e: MpiMsgScsiIoError = zeroed();
        e.ioc_status = ioc_status.to_le();
        e.scsi_state = state;
        e.scsi_status = status;
        e.transfer_count = count.to_le();
        e
    }

    #[test]
    fn an_error_reply_sets_the_transfer_as_the_c() {
        for (e, error, status, resid, sense) in [
            (
                sie(MPI_IOCSTATUS_SUCCESS, 0, SCSI_OK, 0),
                XS_NOERROR,
                SCSI_OK,
                0,
                false,
            ),
            (
                sie(MPI_IOCSTATUS_SCSI_DATA_UNDERRUN, 0, SCSI_OK, 0x30),
                XS_NOERROR,
                SCSI_OK,
                0x100 - 0x30,
                false,
            ),
            (
                sie(MPI_IOCSTATUS_SCSI_RECOVERED_ERROR, 1, SCSI_CHECK, 0),
                XS_SENSE,
                SCSI_CHECK,
                0,
                true,
            ),
            (
                sie(MPI_IOCSTATUS_SUCCESS, 0, SCSI_BUSY, 0),
                XS_BUSY,
                SCSI_BUSY,
                0,
                false,
            ),
            (sie(MPI_IOCSTATUS_BUSY, 0, 0, 0), XS_BUSY, 0, 0, false),
            (
                sie(MPI_IOCSTATUS_SCSI_DEVICE_NOT_THERE, 0, 0, 0),
                XS_SELTIMEOUT,
                0,
                0,
                false,
            ),
            (
                sie(MPI_IOCSTATUS_SCSI_IOC_TERMINATED, 0, 0, 0),
                XS_RESET,
                0,
                0,
                false,
            ),
            (
                sie(
                    MPI_IOCSTATUS_SUCCESS,
                    MPI_SCSIIO_ERR_STATE_NO_SCSI_STATUS,
                    SCSI_OK,
                    0,
                ),
                XS_DRIVER_STUFFUP,
                SCSI_TERMINATED,
                0,
                false,
            ),
            (sie(0x7fff, 0, 0, 0), XS_DRIVER_STUFFUP, 0, 0, false),
        ] {
            assert_eq!(
                mpi_xs_result(&e, 0x100),
                MpiXsResult {
                    error,
                    status,
                    resid,
                    sense
                }
            );
        }
    }

    #[test]
    fn the_inquiry_sge_covers_its_data() {
        // Row 1109: the C's SGE says 6 bytes for the 36 it reads.
        let (io, sge) = mpi_inq_frame(5, true, 0x2_0000);
        assert_eq!(io.function, MPI_FUNCTION_RAID_SCSI_IO_PASSTHROUGH);
        assert_eq!(io.target_id, 5);
        assert_eq!(io.cdb[0], INQUIRY);
        assert_eq!(
            u32::from_le(io.data_length) as usize,
            size_of::<ScsiInquiryData>()
        );
        assert_eq!(hdr(&sge) & 0xff_ffff, size_of::<ScsiInquiryData>() as u32);
        assert_eq!(addr(&sge), 0x2_0000 + INQ_DATA as u64);
        assert_eq!(
            u32::from_le(io.sense_buf_low_addr),
            0x2_0000 + INQ_SENSE as u32
        );
        let (io, _) = mpi_inq_frame(5, false, 0);
        assert_eq!(io.function, MPI_FUNCTION_SCSI_IO_REQUEST);
    }

    #[test]
    fn the_event_fifos_keep_their_order() {
        let mut next = [None; 8];
        let mut q = Fifo::default();
        assert_eq!(q.pop(&next), None);
        for r in [3, 1, 6] {
            q.push(&mut next, r);
        }
        assert_eq!(q.pop(&next), Some(3));
        q.push(&mut next, 3);
        assert_eq!(q.pop(&next), Some(1));
        assert_eq!(q.pop(&next), Some(6));
        assert_eq!(q.pop(&next), Some(3));
        assert_eq!(q.pop(&next), None);
        assert_eq!(q.tail, None);
    }

    #[test]
    fn the_bio_and_sensor_states_are_the_cs() {
        const RESYNC: u8 = MPI_CFG_RAID_VOL_0_STATUS_RESYNCING;
        for (state, status, bv, sensor) in [
            (
                MPI_CFG_RAID_VOL_0_STATE_OPTIMAL,
                0,
                BIOC_SVONLINE,
                (SENSOR_DRIVE_ONLINE, SENSOR_S_OK),
            ),
            (
                MPI_CFG_RAID_VOL_0_STATE_DEGRADED,
                0,
                BIOC_SVDEGRADED,
                (SENSOR_DRIVE_PFAIL, SENSOR_S_WARN),
            ),
            (
                MPI_CFG_RAID_VOL_0_STATE_FAILED,
                0,
                BIOC_SVOFFLINE,
                (SENSOR_DRIVE_FAIL, SENSOR_S_CRIT),
            ),
            (
                MPI_CFG_RAID_VOL_0_STATE_MISSING,
                0,
                BIOC_SVOFFLINE,
                (SENSOR_DRIVE_FAIL, SENSOR_S_CRIT),
            ),
            (0x7f, 0, BIOC_SVINVALID, (0, SENSOR_S_UNKNOWN)),
            (
                MPI_CFG_RAID_VOL_0_STATE_OPTIMAL,
                RESYNC,
                BIOC_SVREBUILD,
                (SENSOR_DRIVE_REBUILD, SENSOR_S_WARN),
            ),
        ] {
            assert_eq!(mpi_vol_status(state, status), bv);
            assert_eq!(mpi_vol_sensor(state, status), sensor);
        }
        for (t, level) in [
            (MPI_CFG_RAID_TYPE_RAID_IS, 0),
            (MPI_CFG_RAID_TYPE_RAID_IME, 1),
            (MPI_CFG_RAID_TYPE_RAID_IM, 1),
            (MPI_CFG_RAID_TYPE_RAID_5, 5),
            (MPI_CFG_RAID_TYPE_RAID_6, 6),
            (MPI_CFG_RAID_TYPE_RAID_10, 10),
            (MPI_CFG_RAID_TYPE_RAID_50, 50),
            (0x77, -1),
        ] {
            assert_eq!(mpi_vol_level(t), level);
        }
        for (state, bd) in [
            (MPI_CFG_RAID_PHYDISK_0_STATE_ONLINE, BIOC_SDONLINE),
            (MPI_CFG_RAID_PHYDISK_0_STATE_MISSING, BIOC_SDFAILED),
            (MPI_CFG_RAID_PHYDISK_0_STATE_FAILED, BIOC_SDFAILED),
            (MPI_CFG_RAID_PHYDISK_0_STATE_HOSTFAIL, BIOC_SDOFFLINE),
            (MPI_CFG_RAID_PHYDISK_0_STATE_OTHER, BIOC_SDOFFLINE),
            (MPI_CFG_RAID_PHYDISK_0_STATE_OFFLINE, BIOC_SDOFFLINE),
            (MPI_CFG_RAID_PHYDISK_0_STATE_INIT, BIOC_SDSCRUB),
            (MPI_CFG_RAID_PHYDISK_0_STATE_INCOMPAT, BIOC_SDINVALID),
        ] {
            assert_eq!(mpi_disk_status(state), bd);
        }
    }

    /// Volume page 0 with `disks` disks of which `entries` are in the page.
    fn vol_pg0(disks: u8, entries: usize) -> Vec<u8> {
        let mut pg0: MpiCfgRaidVolPg0 = zeroed();
        pg0.num_phys_disks = disks;
        pg0.volume_state = MPI_CFG_RAID_VOL_0_STATE_DEGRADED;
        pg0.max_lba = 1000u32.to_le();
        pg0.settings.volume_settings = MPI_CFG_RAID_VOL_0_SETTINGS_WRITE_CACHE_EN.to_le();
        let mut v = Vec::from(bytes_of(slice::from_ref(&pg0)));
        for i in 0..entries {
            let mut d: MpiCfgRaidVolPg0Physdisk = zeroed();
            d.phys_disk_num = 0x10 + i as u8;
            v.extend_from_slice(bytes_of(slice::from_ref(&d)));
        }
        v
    }

    #[test]
    fn a_disk_past_the_volume_or_the_page_is_refused() {
        // Row 1103: the C takes `pdid == num_phys_disks` and negative ids.
        let page = vol_pg0(2, 2);
        assert_eq!(
            mpi_vol_physdisk(&page, 0).map(|d| d.phys_disk_num),
            Some(0x10)
        );
        assert_eq!(
            mpi_vol_physdisk(&page, 1).map(|d| d.phys_disk_num),
            Some(0x11)
        );
        assert!(mpi_vol_physdisk(&page, 2).is_none());
        assert!(mpi_vol_physdisk(&page, -1).is_none());
        // A count the page does not hold.
        assert!(mpi_vol_physdisk(&vol_pg0(3, 2), 2).is_none());
        assert!(mpi_vol_physdisk(&page[..8], 0).is_none());
    }

    /// A core named `mpi<unit>` over a scripted IOC: 8 slots, 16 reply frames, 128-byte
    /// frames, the fake DMA tag.
    fn machine(unit: u8) -> (MArc<MpiCore>, &'static FakeIoc) {
        machine_with(unit, &ifp(32, 8, 16))
    }

    /// As [`machine`], with the IOC's facts `ifp`.
    fn machine_with(unit: u8, ifp: &MpiMsgIocfactsReply) -> (MArc<MpiCore>, &'static FakeIoc) {
        testutil::install();
        testutil::init_shared_once();
        let ioc = ioc();
        let tag: &'static &'static FakeDmaTag = Box::leak(Box::new(FakeDmaTag::make()));
        let dmat: DmaRef = tag;
        let facts = mpi_facts(ifp, false).expect("facts");
        let mut xname = [0u8; 16];
        let name = std::format!("mpi{unit}");
        xname[..name.len()].copy_from_slice(name.as_bytes());
        let ccbs = mpi_alloc_ccbs("mpi", dmat, &facts).expect("ccbs");
        let replies = mpi_alloc_replies(dmat, &facts).expect("replies");
        let core =
            mpi_core(Regs::Fake(ioc), xname, facts, dmat, false, ccbs, replies).expect("core");
        (core, ioc)
    }

    fn slot_of(core: &MpiCore, req: u32) -> usize {
        let base = core.st.lock().requests.seg().addr as u32;
        (req - base) as usize / MPI_REQUEST_SIZE
    }

    /// Reply frame `rcb` written with `frame`; the reply queue's word for it.
    fn reply<T: AbiPod>(core: &MpiCore, rcb: usize, frame: T) -> u32 {
        let mut st = core.st.lock();
        st.replies.write(rcb * MPI_REPLY_SIZE, frame);
        let dva = st.replies.seg().addr as u32 + (rcb * MPI_REPLY_SIZE) as u32;
        MPI_REPLY_QUEUE_ADDRESS | (dva >> 1)
    }

    fn get(core: &MpiCore) -> (ScsiIo, usize) {
        let io = scsi_io_get(mpi_pool(core), SCSI_NOSLEEP).expect("io");
        let id = mpi_io_id(core, io);
        (io, id)
    }

    fn free_slots(core: &MpiCore) -> usize {
        let mut ios = Vec::new();
        while let Some(io) = scsi_io_get(mpi_pool(core), SCSI_NOSLEEP) {
            ios.push(io);
        }
        let n = ios.len();
        for io in ios {
            scsi_io_put(mpi_pool(core), io);
        }
        n
    }

    #[test]
    fn port_facts_come_in_an_address_reply_given_back() {
        let (core, ioc) = machine(1);
        let c = core.clone();
        ioc.answer(Box::new(move |req| {
            let id = slot_of(&c, req);
            let mut r: MpiMsgPortfactsReply = zeroed();
            r.msg_context = (id as u32).to_le();
            r.port_type = MPI_PORTFACTS_PORTTYPE_SAS;
            r.port_scsi_id = 7u16.to_le();
            Some(reply(&c, 3, r))
        }));
        assert_eq!(mpi_portfacts(&core), Ok(()));
        assert_eq!(
            core.porttype.load(Ordering::Relaxed),
            MPI_PORTFACTS_PORTTYPE_SAS
        );
        assert_eq!(core.target.load(Ordering::Relaxed), 7);
        let base = core.st.lock().replies.seg().addr as u32;
        assert_eq!(ioc.pushed(), [base + 3 * MPI_REPLY_SIZE as u32]);
        assert_eq!(free_slots(&core), 8);

        // A target already given is kept.
        core.target.store(3, Ordering::Relaxed);
        assert_eq!(mpi_portfacts(&core), Ok(()));
        assert_eq!(core.target.load(Ordering::Relaxed), 3);
    }

    #[test]
    fn a_context_reply_completes_without_a_frame() {
        let (core, ioc) = machine(2);
        let c = core.clone();
        ioc.answer(Box::new(move |req| Some(slot_of(&c, req) as u32)));
        // An inquiry takes it; port enable and port facts fail as the C's NULL reply.
        assert_eq!(mpi_inq(&core, 2, false), Ok(()));
        assert_eq!(mpi_portenable(&core), Err(Errno::EIO));
        assert_eq!(mpi_portfacts(&core), Err(Errno::EIO));
        assert!(ioc.pushed().is_empty());
        assert_eq!(free_slots(&core), 8);
    }

    #[test]
    fn a_timed_out_slot_waits_for_its_late_reply() {
        // Rows 1104, 1105, 1107: the slot is never handed out while the IOC owns it.
        let (core, ioc) = machine(3);
        let (io, id) = get(&core);
        mpi_frame(&core, id, zeroed::<MpiMsgPortenableRequest>(), Done::Empty);
        assert_eq!(mpi_poll(&core, id, 3), Err(Errno::ETIMEDOUT));
        assert!(testutil::printf_count("mpi3: timeout\n") >= 1);
        assert_eq!(
            core.st.lock().ccbs[id].state,
            CcbState::Abandoned { put: false }
        );
        scsi_io_put(mpi_pool(&core), io);
        assert_eq!(
            core.st.lock().ccbs[id].state,
            CcbState::Abandoned { put: true }
        );
        assert_eq!(free_slots(&core), 7);

        // Its late reply frees it.
        ioc.set(MPI_INTR_STATUS, MPI_INTR_STATUS_REPLY);
        ioc.post(id as u32);
        assert_eq!(mpi_intr(&core), 1);
        assert_eq!(core.st.lock().ccbs[id].state, CcbState::Free);
        assert_eq!(free_slots(&core), 8);

        // A late reply before the put: the slot is the holder's again.
        let (io, id) = get(&core);
        assert_eq!(mpi_poll(&core, id, 0), Err(Errno::ETIMEDOUT));
        let r = reply(&core, 2, {
            let mut r: MpiMsgReply = zeroed();
            r.msg_context = (id as u32).to_le();
            r
        });
        ioc.post(r);
        assert_eq!(mpi_intr(&core), 1);
        assert_eq!(core.st.lock().ccbs[id].state, CcbState::Held);
        assert_eq!(ioc.pushed().len(), 1);
        scsi_io_put(mpi_pool(&core), io);
        assert_eq!(free_slots(&core), 8);
    }

    #[test]
    fn stray_replies_are_dropped_and_reported_once() {
        // Row 1108.
        let (core, ioc) = machine(5);
        ioc.set(MPI_INTR_STATUS, MPI_INTR_STATUS_REPLY);
        // A context past the slots, a free slot's, a misaligned frame, a frame past the
        // replies, and a free slot's address reply (its frame given back).
        let base = core.st.lock().replies.seg().addr as u32;
        ioc.post(200);
        ioc.post(0);
        ioc.post(MPI_REPLY_QUEUE_ADDRESS | ((base + 4) >> 1));
        ioc.post(MPI_REPLY_QUEUE_ADDRESS | ((base + 16 * MPI_REPLY_SIZE as u32) >> 1));
        let r = reply(&core, 2, zeroed::<MpiMsgReply>());
        ioc.post(r);
        assert_eq!(mpi_intr(&core), 1);
        assert_eq!(testutil::printf_count("mpi5: stray reply"), 1);
        assert_eq!(ioc.pushed(), [base + 2 * MPI_REPLY_SIZE as u32]);
        assert_eq!(free_slots(&core), 8);
        // Nothing posted: not ours.
        ioc.set(MPI_INTR_STATUS, 0);
        assert_eq!(mpi_intr(&core), 0);
    }

    #[test]
    fn an_event_is_acked_and_its_context_reply_dropped() {
        // Row 1116: each event carries its frame; a context reply to the notification is
        // a stray.
        let (core, ioc) = machine(6);
        ioc.set(MPI_INTR_STATUS, MPI_INTR_STATUS_REPLY);
        assert_eq!(mpi_eventnotify(&core), Ok(()));
        assert_eq!(ioc.requests(), 1);
        let req = ioc
            .st
            .lock()
            .unwrap()
            .pending
            .pop_front()
            .expect("notification");
        let id = slot_of(&core, req);

        let mut enp: MpiMsgEventReply = zeroed();
        enp.msg_context = (id as u32).to_le();
        enp.event = MPI_EVENT_EVENT_CHANGE.to_le();
        enp.event_context = 0x77u32.to_le();
        enp.ack_required = 1;
        let r = reply(&core, 5, enp);
        ioc.post(r);
        assert_eq!(mpi_intr(&core), 1);

        // The ack went out on another slot, the event's frame given back with it.
        assert_eq!(ioc.requests(), 2);
        let ack = ioc.st.lock().unwrap().requests[1];
        let aid = slot_of(&core, ack);
        assert_ne!(aid, id);
        let eaq: MpiMsgEventackRequest = core.st.lock().requests.read(req_off(aid));
        assert_eq!(eaq.function, MPI_FUNCTION_EVENT_ACK);
        assert_eq!(u32::from_le(eaq.event_context), 0x77);
        let base = core.st.lock().replies.seg().addr as u32;
        assert_eq!(ioc.pushed(), [base + 5 * MPI_REPLY_SIZE as u32]);
        assert_eq!(core.st.lock().ccbs[id].state, CcbState::Queued);

        // The ack's reply gives its slot back; the notification's stays queued.
        ioc.post(aid as u32);
        ioc.post(id as u32);
        assert_eq!(mpi_intr(&core), 1);
        assert_eq!(free_slots(&core), 7);
        assert_eq!(core.st.lock().ccbs[id].state, CcbState::Queued);
        assert_eq!(testutil::printf_count("mpi6: stray reply"), 1);
    }

    /// The RAID action status that makes [`config_ioc`] answer with a context reply.
    const CONTEXT_REPLY: u16 = u16::MAX;

    /// What the scripted IOC answers: config headers and pages from `pages` by page type
    /// (the page's bytes copied into the request's bounce), RAID actions with `status` (a
    /// context reply for [`CONTEXT_REPLY`]).
    fn config_ioc(
        core: &MArc<MpiCore>,
        ioc: &FakeIoc,
        pages: Vec<(u8, Vec<u8>)>,
        status: &'static AtomicU16,
    ) {
        let c = core.clone();
        ioc.answer(Box::new(move |req| {
            let id = slot_of(&c, req);
            let cq: MpiMsgConfigRequest = c.st.lock().requests.read(req_off(id));
            match cq.function {
                MPI_FUNCTION_CONFIG => {
                    let ty = cq.config_header.page_type & MPI_CONFIG_REQ_PAGE_TYPE_MASK;
                    let page = &pages.iter().find(|(t, _)| *t == ty)?.1;
                    let mut cp: MpiMsgConfigReply = zeroed();
                    cp.function = MPI_FUNCTION_CONFIG;
                    cp.msg_context = (id as u32).to_le();
                    cp.config_header = cq.config_header;
                    if cq.action == MPI_CONFIG_REQ_ACTION_PAGE_HEADER {
                        cp.config_header.page_length = (page.len() / 4) as u8;
                    } else {
                        let len = (cq.page_buffer.sg_hdr & 0xff_ffff) as usize;
                        c.st.lock()
                            .requests
                            .copy_in(req_off(id) + CFG_BOUNCE, &page[..len]);
                    }
                    Some(reply(&c, id, cp))
                }
                MPI_FUNCTION_RAID_ACTION if status.load(Ordering::Relaxed) == CONTEXT_REPLY => {
                    Some(id as u32)
                }
                MPI_FUNCTION_RAID_ACTION => {
                    let mut rp: MpiMsgRaidActionReply = zeroed();
                    rp.message_context = (id as u32).to_le();
                    rp.action_status = status.load(Ordering::Relaxed).to_le();
                    Some(reply(&c, id, rp))
                }
                _ => Some(id as u32),
            }
        }));
    }

    /// IOC page 2 with one volume of type `vol_type` and one disk.
    fn ioc_pg2(vol_type: u8) -> Vec<u8> {
        let mut pg2: MpiCfgIocPg2 = zeroed();
        pg2.active_vols = 1;
        pg2.max_vols = 1;
        pg2.active_physdisks = 1;
        pg2.max_physdisks = 1;
        let mut v = Vec::from(bytes_of(slice::from_ref(&pg2)));
        let mut vol: MpiCfgRaidVol = zeroed();
        vol.vol_type = vol_type;
        v.extend_from_slice(bytes_of(slice::from_ref(&vol)));
        v
    }

    /// `core`'s bio on with IOC page 2 `pg2`.
    fn bio_on(core: &MpiCore, pg2: &[u8]) {
        let mut raid = core.raid.write();
        raid.hdr.page_type = MPI_CONFIG_REQ_PAGE_TYPE_IOC;
        raid.hdr.page_number = 2;
        raid.hdr.page_length = (pg2.len() / 4) as u8;
        let mut page = MArray::new(M_TEMP, M_WAITOK, pg2.len(), |_| 0u8).expect("page");
        page.copy_from_slice(pg2);
        raid.vol_page = Some(page);
        drop(raid);
        core.flags.fetch_or(MPI_F_RAID, Ordering::Relaxed);
        core.bio_on.store(true, Ordering::Release);
    }

    fn cache(core: &MArc<MpiCore>, cmd: u64, wr: u32, rd: u32) -> (Result<(), Errno>, DkCache) {
        let mut data = [0u8; size_of::<DkCache>()];
        let _ = pod::put(
            &mut data,
            0,
            &DkCache {
                wrcache: wr,
                rdcache: rd,
            },
        );
        let r = mpi_ioctl_cache(core, 0, cmd, &mut data);
        (r, pod::at(&data, 0).expect("dk_cache"))
    }

    #[test]
    fn the_cache_ioctls_answer_the_actions_status() {
        let (core, ioc) = machine(7);
        bio_on(&core, &ioc_pg2(MPI_CFG_RAID_TYPE_RAID_IM));
        let status: &'static AtomicU16 =
            Box::leak(Box::new(AtomicU16::new(MPI_RAID_ACTION_STATUS_OK)));
        config_ioc(
            &core,
            ioc,
            Vec::from([(MPI_CONFIG_REQ_PAGE_TYPE_RAID_VOL, vol_pg0(1, 1))]),
            status,
        );

        let (r, dc) = cache(&core, DIOCGCACHE, 0, 7);
        assert_eq!(r, Ok(()));
        assert_eq!((dc.wrcache, dc.rdcache), (1, 0));

        // Already as asked: no action; a read cache: refused.
        let n = ioc.requests();
        assert_eq!(cache(&core, DIOCSCACHE, 1, 0).0, Ok(()));
        assert_eq!(cache(&core, DIOCSCACHE, 0, 1).0, Err(Errno::EOPNOTSUPP));
        assert_eq!(ioc.requests(), n + 4);

        // F1 (row 1101), fixed: the IOC's OK is 0, the C's EIO on LP64 gone.
        assert_eq!(cache(&core, DIOCSCACHE, 0, 0).0, Ok(()));
        assert_eq!(ioc.requests(), n + 7);
        // A refusal is EIO.
        status.store(0x0001, Ordering::Relaxed);
        assert_eq!(cache(&core, DIOCSCACHE, 0, 0).0, Err(Errno::EIO));
        assert_eq!(free_slots(&core), 8);

        // Without IOC page 2 (bio off) there is no page size: EIO.
        core.raid.write().vol_page = None;
        assert_eq!(cache(&core, DIOCGCACHE, 0, 0).0, Err(Errno::EIO));
    }

    /// `core`'s interrupt run by another thread until the returned flag is set (the
    /// sleeping config requests' completions).
    fn pump(
        core: &MArc<MpiCore>,
        ioc: &FakeIoc,
    ) -> (&'static AtomicBool, std::thread::JoinHandle<()>) {
        ioc.set(MPI_INTR_STATUS, MPI_INTR_STATUS_REPLY);
        let stop: &'static AtomicBool = Box::leak(Box::new(AtomicBool::new(false)));
        let c = core.clone();
        let h = std::thread::spawn(move || {
            while !stop.load(Ordering::Acquire) {
                let _ = mpi_intr(&c);
                std::thread::yield_now();
            }
        });
        (stop, h)
    }

    fn bioc<T: AbiPod>(core: &MArc<MpiCore>, cmd: u64, v: T) -> (Result<(), Errno>, T) {
        let mut data = Vec::from(bytes_of(slice::from_ref(&v)));
        let r = mpi_ioctl(core, cmd, &mut data);
        (r, pod::at(&data, 0).expect("bioc"))
    }

    #[test]
    fn bio_answers_within_the_volumes_and_disks() {
        let (core, ioc) = machine(4);
        let pg2 = ioc_pg2(MPI_CFG_RAID_TYPE_RAID_IM);
        let mut pd: MpiCfgRaidPhysdiskPg0 = zeroed();
        pd.phys_disk_state = MPI_CFG_RAID_PHYDISK_0_STATE_ONLINE;
        pd.phys_disk_bus = 0;
        pd.phys_disk_id = 3;
        pd.max_lba = 64u32.to_le();
        pd.vendor_id = *b"QEMU    ";
        pd.product_id = *b"QEMU HARDDISK   ";
        let pd = Vec::from(bytes_of(slice::from_ref(&pd)));
        config_ioc(
            &core,
            ioc,
            Vec::from([
                (MPI_CONFIG_REQ_PAGE_TYPE_IOC, pg2.clone()),
                (MPI_CONFIG_REQ_PAGE_TYPE_RAID_VOL, vol_pg0(1, 1)),
                (MPI_CONFIG_REQ_PAGE_TYPE_RAID_PD, pd),
            ]),
            Box::leak(Box::new(AtomicU16::new(MPI_RAID_ACTION_STATUS_OK))),
        );

        // bio off: EINVAL, as the C's sc_ioctl test.
        let inq: BiocInq = zeroed();
        assert_eq!(bioc(&core, BIOCINQ, inq).0, Err(Errno::EINVAL));
        bio_on(&core, &pg2);
        let (stop, h) = pump(&core, ioc);

        let (r, bi) = bioc(&core, BIOCINQ, inq);
        assert_eq!(r, Ok(()));
        assert_eq!((bi.bi_novol, bi.bi_nodisk), (1, 1));
        assert_eq!(&bi.bi_dev[..5], b"mpi4\0");

        let mut bv: BiocVol = zeroed();
        let (r, v) = bioc(&core, BIOCVOL, bv);
        assert_eq!(r, Ok(()));
        assert_eq!(v.bv_status, BIOC_SVDEGRADED);
        assert_eq!((v.bv_level, v.bv_nodisk, v.bv_size), (1, 1, 1000 * 512));
        // Row 1102: the C takes `id == active_vols` and negative ids.
        for id in [1, -1] {
            bv.bv_volid = id;
            assert_eq!(bioc(&core, BIOCVOL, bv).0, Err(Errno::EINVAL), "{id}");
        }

        let mut bd: BiocDisk = zeroed();
        let (r, d) = bioc(&core, BIOCDISK, bd);
        assert_eq!(r, Ok(()));
        assert_eq!(d.bd_status, BIOC_SDONLINE);
        assert_eq!(
            (d.bd_channel, d.bd_target, d.bd_lun, d.bd_size),
            (0, 3, 0, 64 * 512)
        );
        // The vendor runs into the product, as the C's strlcpy reads it.
        assert_eq!(&d.bd_vendor[..24], b"QEMU    QEMU HARDDISK   ");
        // Row 1103.
        for id in [1, -1] {
            bd.bd_diskid = id;
            assert_eq!(bioc(&core, BIOCDISK, bd).0, Err(Errno::EINVAL), "{id}");
        }

        assert_eq!(bioc(&core, BIOCALARM, inq).0, Ok(()));
        assert_eq!(bioc(&core, BIOCSETSTATE, inq).0, Err(Errno::ENOTTY));
        assert_eq!(bioc(&core, 0x1234, inq).0, Err(Errno::ENOTTY));

        stop.store(true, Ordering::Release);
        h.join().expect("pump");
        assert_eq!(free_slots(&core), 8);
    }

    #[test]
    fn a_failed_volume_keeps_the_sensors_aligned() {
        // F2 (row 1110), fixed: volume 0's page cannot be had; volume 1's state lands on
        // sensor 1 (the C retried volume 0 for every later link and set none).
        let (core, ioc) = machine(8);
        let mut pg2 = ioc_pg2(MPI_CFG_RAID_TYPE_RAID_IM);
        pg2[size_of::<MpiCfgHdr>() + 4] = 2; // active_vols
        let mut vol: MpiCfgRaidVol = zeroed();
        vol.vol_id = 1;
        pg2.extend_from_slice(bytes_of(slice::from_ref(&vol)));
        bio_on(&core, &pg2);
        let mut ok = vol_pg0(1, 1);
        ok[offset_of!(MpiCfgRaidVolPg0, volume_state)] = MPI_CFG_RAID_VOL_0_STATE_OPTIMAL;

        let c = core.clone();
        let pages = Vec::from([(MPI_CONFIG_REQ_PAGE_TYPE_IOC, pg2.clone())]);
        ioc.answer(Box::new(move |req| {
            let id = slot_of(&c, req);
            let cq: MpiMsgConfigRequest = c.st.lock().requests.read(req_off(id));
            let ty = cq.config_header.page_type & MPI_CONFIG_REQ_PAGE_TYPE_MASK;
            let mut cp: MpiMsgConfigReply = zeroed();
            cp.function = MPI_FUNCTION_CONFIG;
            cp.msg_context = (id as u32).to_le();
            cp.config_header = cq.config_header;
            let page = if ty == MPI_CONFIG_REQ_PAGE_TYPE_RAID_VOL {
                if u32::from_le(cq.page_address) == 0 {
                    cp.ioc_status = 0x0022u16.to_le(); // MPI_IOCSTATUS_CONFIG_INVALID_PAGE
                    return Some(reply(&c, id, cp));
                }
                &ok
            } else {
                &pages[0].1
            };
            if cq.action == MPI_CONFIG_REQ_ACTION_PAGE_HEADER {
                cp.config_header.page_length = (page.len() / 4) as u8;
            } else {
                let len = (u32::from_le(cq.page_buffer.sg_hdr) & 0xff_ffff) as usize;
                c.st.lock()
                    .requests
                    .copy_in(req_off(id) + CFG_BOUNCE, &page[..len]);
            }
            Some(reply(&c, id, cp))
        }));

        let sensors: Vec<Option<MArc<Ksensor>>> = (0..2)
            .map(|_| MArc::new(M_DEVBUF, M_WAITOK, Ksensor::new()))
            .collect();
        for s in sensors.iter().flatten() {
            s.status.set(SENSOR_S_UNKNOWN);
        }
        let (stop, h) = pump(&core, ioc);
        {
            let mut raid = core.raid.write();
            mpi_refresh_volumes(&core, &mut raid, &sensors, core::iter::repeat_n((), 2));
        }
        stop.store(true, Ordering::Release);
        h.join().expect("pump");

        let [Some(s0), Some(s1)] = &sensors[..] else {
            std::panic!("sensors");
        };
        assert_eq!((s0.value.get(), s0.status.get()), (0, SENSOR_S_UNKNOWN));
        assert_eq!(
            (s1.value.get(), s1.status.get()),
            (SENSOR_DRIVE_ONLINE, SENSOR_S_OK)
        );
        assert_eq!(free_slots(&core), 8);
    }

    #[test]
    fn context_replies_the_c_panics_on_fail_instead() {
        // Row 1125: a target or LAN context reply is a stray; a firmware upload, a config
        // header and a RAID settings change answered without a frame fail with EIO.
        let mut r = ifp(32, 8, 16);
        r.flags = MPI_IOCFACTS_FLAGS_FW_DOWNLOAD_BOOT;
        r.fw_image_size = 0x100u32.to_le();
        let (core, ioc) = machine_with(9, &r);
        ioc.set(MPI_INTR_STATUS, MPI_INTR_STATUS_REPLY);
        ioc.post(MPI_REPLY_QUEUE_TYPE_TARGET | 1);
        ioc.post(MPI_REPLY_QUEUE_TYPE_LAN | 2);
        assert_eq!(mpi_intr(&core), 1);
        assert_eq!(testutil::printf_count("mpi9: stray reply"), 1);
        assert_eq!(free_slots(&core), 8);

        ioc.set(MPI_INTR_STATUS, MPI_INTR_STATUS_DOORBELL);
        let c = core.clone();
        ioc.answer(Box::new(move |req| Some(slot_of(&c, req) as u32)));
        assert_eq!(mpi_fwupload(&core), Err(Errno::EIO));
        assert!(matches!(
            mpi_req_cfg_header(&core, MPI_CONFIG_REQ_PAGE_TYPE_IOC, 2, 0, MPI_PG_POLL),
            Err(Errno::EIO)
        ));
        assert_eq!(free_slots(&core), 8);

        bio_on(&core, &ioc_pg2(MPI_CFG_RAID_TYPE_RAID_IM));
        let status: &'static AtomicU16 = Box::leak(Box::new(AtomicU16::new(CONTEXT_REPLY)));
        config_ioc(
            &core,
            ioc,
            Vec::from([(MPI_CONFIG_REQ_PAGE_TYPE_RAID_VOL, vol_pg0(1, 1))]),
            status,
        );
        assert_eq!(cache(&core, DIOCSCACHE, 0, 0).0, Err(Errno::EIO));
        assert!(
            ioc.pushed().len() >= 2,
            "the volume page's frames given back"
        );
        assert_eq!(free_slots(&core), 8);
    }

    /// A row for the tests' hand-made nodes (its driver is never called).
    struct Row;

    impl ConfigRow for Row {
        fn driver(&'static self) -> &'static dyn DriverOps {
            &SCSIBUS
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

    /// An empty scsibus named `name`, outside the device tree.
    fn empty_bus(name: &str) -> DevRef {
        let mut xname = [0u8; 16];
        xname[..name.len()].copy_from_slice(name.as_bytes());
        let id = Ident {
            class: DV_DULL,
            unit: 0,
            xname: &xname,
            row: &ROW,
            parent: None,
        };
        Device::new(&id, 0, SCSIBUS.make_softc(&id))
    }

    fn no_bio(_dev: &DevRef, _cmd: u64, _addr: &mut [u8]) -> Result<(), Errno> {
        Ok(())
    }

    #[test]
    fn a_failed_ioc_page_2_takes_the_bio_registration_back() {
        // Row 1120 and the review's S4: no dead entry outlives the device.
        let (core, ioc) = machine(10);
        let dev = test_node(&ROW, "mpi10");
        let c = core.clone();
        ioc.answer(Box::new(move |req| Some(slot_of(&c, req) as u32)));
        mpi_attach_bio(&core, &dev, no_bio);
        assert_eq!(
            testutil::printf_count("mpi10: can't get IOC page 2 hdr\n"),
            1
        );
        assert!(!bio_registered(&dev));
        assert!(!core.bio_on.load(Ordering::Acquire));
        assert_eq!(free_slots(&core), 8);
    }

    #[test]
    fn detach_takes_back_what_attach_gave() {
        // Row 1117: the bus's handle, the bio entry and the interrupts, before the front
        // unmaps the registers.
        let (core, ioc) = machine(11);
        let dev = test_node(&ROW, "mpi11");
        let status: &'static AtomicU16 = Box::leak(Box::new(AtomicU16::new(0)));
        config_ioc(
            &core,
            ioc,
            Vec::from([(
                MPI_CONFIG_REQ_PAGE_TYPE_IOC,
                ioc_pg2(MPI_CFG_RAID_TYPE_RAID_IM),
            )]),
            status,
        );
        mpi_attach_bio(&core, &dev, no_bio);
        assert!(bio_registered(&dev));
        assert!(core.bio_on.load(Ordering::Acquire));
        *core.bus.lock() = Some(empty_bus("scsibus11"));

        assert_eq!(mpi_detach(&core, &dev, 0), Ok(()));
        assert!(!bio_registered(&dev));
        assert!(!core.bio_on.load(Ordering::Acquire));
        assert!(mpi_bus(&core).is_none());
        assert!(core.task.lock().is_none());
        assert_eq!(
            ioc.read(MPI_INTR_MASK),
            MPI_INTR_MASK_REPLY | MPI_INTR_MASK_DOORBELL
        );
        // A second detach finds nothing left.
        assert_eq!(mpi_detach(&core, &dev, 0), Ok(()));
        assert_eq!(free_slots(&core), 8);
    }

    #[test]
    fn a_failed_sensor_task_detaches_the_sensors() {
        // Row 1119: `mpi_create_sensors`' `bad:` freed attached sensors; here they are
        // detached and nothing is kept.
        let (core, _ioc) = machine(12);
        // The sensors' task queue exists before allocations are made to fail.
        let owner = MArc::erase(core.clone());
        let task = sensor_task_register_shared(owner, |_| {}, 10).expect("task");
        sensor_task_unregister(&task);

        let names = || [Some(*b"sd12\0\0\0\0\0\0\0\0\0\0\0\0"), None].into_iter();
        let mut failed = None;
        for skip in 0..8 {
            testutil::fail_pages(skip, 1);
            let r = mpi_attach_sensors(&core, 2, names());
            testutil::fail_pages(0, 0);
            if r == Err(Errno::EIO) {
                failed = Some(skip);
                break;
            }
            assert_eq!(r, Err(Errno::ENOMEM), "an allocation before the task's");
        }
        assert!(failed.is_some(), "the task's allocation failed");
        assert_eq!(core.sensdev.sensors_count.get(), 0);
        assert!(core.task.lock().is_none());
        assert!(core.sensors.get().is_none());
    }

    #[test]
    fn a_device_not_responding_is_reset_from_its_own_request() {
        // Row 1116: the SAS change is queued with its frame, the target reset takes the
        // target from that frame into its own completion, and a later reuse of the frame
        // does not change it.
        let (core, ioc) = machine(13);
        scsi_ioh_set(
            &core.evt_detach,
            mpi_pool(&core),
            mpi_evt_sas_detach,
            MArc::erase(core.clone()),
        );
        let bus = empty_bus("scsibus13");

        let rcb = 4u16;
        let at = usize::from(rcb) * MPI_REPLY_SIZE + size_of::<MpiMsgEventReply>();
        let mut ch: MpiEvtSasChange = zeroed();
        ch.target = 5;
        ch.reason = MPI_EVT_SASCH_REASON_NOT_RESPONDING;
        {
            let mut st = core.st.lock();
            st.replies.write(
                usize::from(rcb) * MPI_REPLY_SIZE,
                zeroed::<MpiMsgEventReply>(),
            );
            st.replies.write(at, ch);
        }
        assert!(mpi_evt_sas(&core, &bus, rcb, &ch), "the frame is kept");

        // The handler ran at once: a target reset on a slot, the event's frame given back.
        assert_eq!(ioc.requests(), 1);
        let req = ioc.st.lock().unwrap().requests[0];
        let id = slot_of(&core, req);
        let tm: MpiMsgScsiTaskRequest = core.st.lock().requests.read(req_off(id));
        assert_eq!(
            (tm.function, tm.task_type, tm.target_id),
            (
                MPI_FUNCTION_SCSI_TASK_MGMT,
                MPI_MSG_SCSI_TASK_TYPE_TARGET_RESET,
                5
            )
        );
        assert_eq!(core.st.lock().ccbs[id].done, Done::SasDetach { target: 5 });
        let base = core.st.lock().replies.seg().addr as u32;
        assert_eq!(
            ioc.pushed(),
            [base + u32::from(rcb) * MPI_REPLY_SIZE as u32]
        );

        // The IOC reuses the frame for another change before the reset completes.
        ch.target = 9;
        core.st.lock().replies.write(at, ch);
        let Some(w) = mpi_reply(&core, id as u32) else {
            std::panic!("the reset's completion");
        };
        assert!(matches!(w, Work::SasDetach { target: 5, .. }));
        mpi_run(&core, w);
        assert_eq!(free_slots(&core), 8);
    }
}
/* </TESTS> */
