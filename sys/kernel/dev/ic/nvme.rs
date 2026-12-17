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
 * Copyright (c) 2014 David Gwynne <dlg@openbsd.org>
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
//! `nvme(4)` in the kernel: the NVM Express controller driver, presented to the system as a
//! SCSI adapter with one target per namespace (`scsibus* at nvme?`, `sd* at scsibus?`).
//!
//! Upstream: sys/dev/ic/nvme.c @ 3ce1f3f79392
//! Upstream: sys/dev/ic/nvmevar.h @ 3ce1f3f79392
//! LZ: sys/dev/ic/nvme.rs@e8249449d905
//! LZ: sys/dev/ic/nvmevar.rs@e8249449d905
//!
//! The bus front (`kernel::dev::pci::nvme_pci`) maps the registers, establishes the
//! interrupt and calls [`nvme_attach`], which resets the controller, sets up the admin queue,
//! identifies the controller, creates one I/O queue pair and attaches a scsibus whose targets
//! are the namespaces ([`NvmeAdapter`]'s `dev_probe` identifies each one). A SCSI READ or
//! WRITE (6, 10, 12, 16) becomes an NVM read or write described by PRP entries (a PRP list
//! per slot for a transfer of more than two pages), SYNCHRONIZE CACHE a flush; INQUIRY and
//! READ CAPACITY (10, 16) are answered from the identify data. Completions are reaped from
//! the interrupt or by a poll (a command issued with `SCSI_POLL`, and every admin command).
//! The controller also registers with bio(4) (`bioctl nvme0`), takes the passthrough ioctl
//! (`NVME_PASSTHROUGH_CMD`) and reports its temperature, spare and wear through the sensors
//! framework.
//!
//! ## Deviations
//! - `HIBERNATE` is not configured: `nvme_hibernate_admin_cmd`, `nvme_hibernate_io` and the
//!   allocation of `sc_hib_q` are not compiled, as in a kernel without that option.
//!   `SMALL_KERNEL` is not defined (the sensors are compiled); `NBIO` is 1 (bio(4)).
//! - The functions that return the C's 0/1 (`nvme_ready`, `nvme_enable`, `nvme_disable`,
//!   `nvme_resume`, `nvme_identify`, `nvme_q_create`, `nvme_q_delete`) return `Result`; where
//!   the C hands back the completion flags of a failed admin command as an errno
//!   (`nvme_scsi_probe`) or a resume's 1 as `nvme_activate`'s answer, the error is `EIO`, as
//!   LZ's. `nvme_dumpregs`, a debugging aid the C calls from nowhere, is not written.
//! - The poll's time-out (nvme.c:1141-1151 returned the slot's previous flags and left the
//!   command on the controller with `nvme_poll_done` as its completion, so a late completion
//!   wrote through a dead stack frame and ran `done` on a slot back in the pool,
//!   docs/OPENBSD_BUGS.md 1306) is T1 (the user's decisions U266, U303): the caller sees a
//!   failure (`ETIMEDOUT`; a polled transfer ends `XS_DRIVER_STUFFUP`), the slot is
//!   quarantined until the late completion frees it, or a reset does (a disable that
//!   succeeds: the controller completes nothing more), and its buffer stays with it. A polled
//!   transfer's map is unloaded at the time-out, so a controller that still writes reaches
//!   the transfer's pages after `scsi_done`, as in the C (the controller reset that would
//!   stop it joins mpi's follow-up slice, N7.7c's F3).
//! - A completion whose command identifier is past the slots or names a slot not on the
//!   controller is dropped and printed once per controller (the C indexes `sc_ccbs` with it
//!   unchecked, LZ panicked; 1304). The interrupt before the queues exist, or after a failed
//!   resume, answers "not mine" (1303, 73: the C dereferences `sc_q`). As in the C, the
//!   completion's `sqid` is not read: both queues take their slots from one pool, so the
//!   identifier alone names the command (nvme.c:1217, :1417-1438).
//! - Every return of `nvme_scsi_probe` and `nvme_identify` gives its slot back (the C leaks
//!   it on `ENOMEM`, 1301, 1302); the passthrough gives its slot back to the pool
//!   (`scsi_io_put`, the C's `nvme_ccb_put` bypasses the pool's waiters, 1311).
//! - The identify data's shifts are bounded: the transfer limit (`(1 << mdts) * (1 <<
//!   mpsmin)`, undefined in C from `mdts` 31) saturates at `NVME_MAXPHYS` (1305); a namespace
//!   whose formatted block size READ CAPACITY's 32-bit length cannot carry (`lbads` 32 or
//!   more, where the C's `1 << f->lbads` is undefined) reports the length `0xffffffff`,
//!   which sd(4) refuses (not 0, which it would take for 512 bytes, sd.c:1779-1780; 1312);
//!   so it attaches, and its sd(4) is offline, as one below 512 bytes (`lbads` < 9, which
//!   the specification does not allow) or above 64 KB is in the C (sd.c:1776-1794, the
//!   kernel's `sd_get_parms`). nvme's own arithmetic holds for every shift: the transfers'
//!   block count against the data length is a checked shift that turns away every
//!   transfer of a block size of `1 << 64` or more (1317); `nn + 1`
//!   wrapping at `0xffffffff` and the namespace table follow the bus width the scsibus gets
//!   (1313); the bio(4) strings index the 16 LBA formats with a bound (1314) and `rpdesc`
//!   with the field's two bits (1316).
//! - From `nvme_enable` on, an attach failure disables the controller first and frees the
//!   DMA memory it was told of only when the disable succeeded; otherwise the memory is kept
//!   with the core (the C frees the admin queue of an enabled controller when the 64 slots
//!   cannot be made, 1308, and frees the created I/O queue when the sensor task cannot be
//!   registered, 1318, leaving the sensors attached: they are detached here). The C's
//!   unchecked PRP list memory (`nvme_ccbs_alloc`, 1307) fails the slots' allocation. The
//!   core of a controller that got past `nvme_enable` is kept for the kernel's life (its
//!   registers with it: the front cannot unmap them).
//! - The passthrough copies out at most the 20 bytes of `struct nvme_pt_status`, not
//!   `pt_statuslen` bytes of the kernel stack (1309).
//! - BIOCINQ's "Normal shutdown" and "Abrupt shutdown" read `CC.SHN` at bit 14, where
//!   `NVME_CC_SHN` writes it (the C's `NVME_CC_SHN_R` shifts by 15; docs/OPENBSD_BUGS.md
//!   1320, fixed: every attach and resume writes `CC.SHN` as none, and bit 16 is IOSQES's
//!   low bit, 0 for 6, so the strings differ from the C's only while a shutdown is asked
//!   for: after a suspend whose resume fails at the disable, bioctl(8) shows "Normal
//!   shutdown" here and nothing on OpenBSD).
//! - bio(4)'s argument (`caddr_t`) is the kernel copy of the ioctl's bytes: the structure is
//!   read out of it and written back.
//! - A READ or WRITE whose CDB block count, in the namespace's formatted block size, is not
//!   the data length ends `XS_DRIVER_STUFFUP` before it reaches the controller, and one of
//!   no blocks and no data completes `XS_NOERROR` with nothing sent (nvme.c:676, :740 send
//!   the CDB's count with `datalen`'s PRPs, so the controller could transfer past the mapped
//!   pages, and no blocks as `nlb` 0xffff; docs/OPENBSD_BUGS.md 1317, fixed, the user's
//!   answer F3 of 2026-12-17).
//! - `NVME_PASSTHROUGH_CMD` on a SCSI device needs the descriptor open for writing (`EPERM`
//!   otherwise), as `SCIOCCOMMAND`'s commands that are not read-safe (scsi_ioctl.c:318-321):
//!   the C passes it to the adapter with no check, so a read-only descriptor could send any
//!   command the passthrough allows (docs/OPENBSD_BUGS.md 1315, fixed, the user's answer F1
//!   of 2026-12-17). `Nvme::bioctl` answers `NVME_PASSTHROUGH_CMD` as the C's `nvme_bioctl`
//!   does, but no descriptor reaches it there: `bioioctl` delegates only its own commands
//!   and answers `ENOTTY` for any other (bio.c:122-123), so the passthrough is only the
//!   SCSI device's ioctl.
//! - The passthrough's buffer covers what the command itself transfers (an identify page,
//!   the log page's NUMD + 1 dwords, nothing for a self-test) or `pt_databuflen`, whichever
//!   is larger, and is described whole, PRP1 and PRP2 or, past two pages, the slot's PRP
//!   list; either length past the transfer limit (`sc_mdts`) is refused with `EINVAL`
//!   before anything is allocated or sent, and `pt_databuflen` bytes are copied out
//!   (nvme.c:988-997 allocates `pt_databuflen` and describes it with `prp[0]` alone, so the
//!   controller wrote past the buffer's first page, past a buffer shorter than the
//!   command's length, or at bus address 0 for a zero-length one; docs/OPENBSD_BUGS.md
//!   1310, fixed, the user's answer F2 of 2026-12-17). Every internal
//!   command's buffer goes through the same description (`poll_cmd`); the identify pages
//!   and the SMART log fit one page, so their entries are the C's.
//!
//! ## Redesign
//! - LZ's `NvmeSoftc` (nvmevar) was the C's: a `#[repr(C)]` softc of `Cell`s whose
//!   `sc_dev` header the front cast back from the device, the ccbs an array of records with
//!   raw `ccb_cookie`s (`NvmeCookie`) and `fn` pointers for `ccb_done`, two queues of raw
//!   DMA memory written through pointers, `nvme_dmamem` records of raw kernel addresses, the
//!   bus's `sb_adapter_softc` cast back in every SCSI entry point. Now [`Nvme`], a counted
//!   core built at attach and shared by the front's softc, the interrupt, the adapter
//!   ([`NvmeAdapter`]), the io pool ([`NvmePool`]) and the sensor task: the registers
//!   ([`Regs`]), the function's DMA tag (both halves: maps from it, memory from its
//!   `memory()`, so smmu(4) sees every address), the values the attach reads once, the
//!   identify data ([`OnceStatic`]), and one state lock at `IPL_BIO` ([`NvmeState`]: the
//!   slots, their free list, the PRP lists, both queues, the namespaces) where the C has
//!   `sc_ccb_mtx`, `q_sq_mtx` and `q_cq_mtx` (U301: four lock pairs per command, the C's
//!   count, on one lock instead of three; the C's finer locks buy nothing while its
//!   interrupt holds the kernel lock). `sc_lock` is [`Nvme`]'s `lock`.
//! - `struct nvme_ccb` is [`Slot`]: its transfer's map (`ccb_dmamap` with `ccb_cookie` as
//!   the transfer: [`XsMap`] owns the transfer from the load to the completion), a closed
//!   state (`Free`, `Held`, `Queued`, `Abandoned`), what its completion does (`ccb_done`:
//!   `nvme_scsi_io_done`, `nvme_scsi_sync_done`, `nvme_poll_done`; `nvme_empty_done` is the
//!   poll's caller), the completion flags a poll waits for (`nvme_poll_state`), the
//!   internal command's buffer, and the free list's link. The io handed to the midlayer is
//!   the slot's index plus one (`ScsiIo(i + 1)`); the free list is an index LIFO, O(1) each
//!   way, whose order is the C's `SIMPLEQ` (built in order, taken at the head, put back at
//!   the head). `ccb_id` is the index, `ccb_prpl` the slot's stride of the one PRP list
//!   buffer.
//! - The internal commands (identify, queue create and delete, the SMART log, the
//!   passthrough) take a slot as the C (the pool, or `nvme_ccb_get` directly where the C
//!   does), carry their submission entry by value and a buffer of their own from the tag
//!   (U302: a [`DmaBuf`] where the C loads a kernel address into a map); the slot holds the
//!   buffer while the controller may write it. The identify pages are kept as bytes
//!   ([`IdPage`]) behind bounded views.
//! - `nvme_q_submit` writes the whole entry once (zeroed, then the command with its
//!   identifier) between its syncs, as the C's `memset` and fill; `nvme_q_complete` is
//!   `reap`: under the state lock it walks the completion queue by phase, finishes each
//!   slot into a batch of at most 16 transfers (and two buffers), writes the head doorbell
//!   and drops the lock before `scsi_done`; the interrupt reaps again while a batch was full.
//!   The C's `mtx_enter_try` answer of -1 has no caller that needs it: the lock is taken.
//! - `struct nvme_ops` (`nvmevar.h:75`) is not a trait: its only other implementation, aplns
//!   (arch/arm64/dev/aplns.c), is not in the tree (U305, docs/ZERO_UNSAFE.md 0.11), so its
//!   hooks (`op_sq_enter`/`leave`, `op_cq_done`, `op_enable`, `op_q_alloc`, `op_q_free`) are
//!   the plain code of `submit`, `reap`, `enable` and `q_alloc`, the seam a later trait cuts
//!   along. `nvme_switch` is [`NvmeAdapter`]'s `ScsiAdapter`, `nvme_ccb_get`/`put` with the
//!   pool's cookie [`NvmePool`]'s `IoSource`. The core holds its own pool (the C's
//!   `sc_iopool`), and the pool's source holds the core: a cycle, which the core's life (the
//!   kernel's) makes harmless.
//! - The attach is in two stages (U265, U308): until the core exists it owns the registers
//!   and gives them back on failure, so the front unmaps them; from there the core is
//!   published to the front's softc first, so the interrupt can reach it.
//! - The passthrough copies the data buffer out in chunks of 512 bytes through the stack
//!   (the C's one `copyout` from its mapping; a `DmaBuf` lends no slice): the same bytes and
//!   the same O(n), with one copy more per chunk.
//! - Locks per command against the C: `io_get`, `scsi_cmd`'s submission, each reap and
//!   `io_put` one state section each (the C's four mutexes; U301); a poll's round one section
//!   (the C's `q_cq_mtx` try); READ CAPACITY one section for the namespace (the C reads it
//!   unlocked). No allocation, lookup or walk the C does not make.

use alloc::boxed::Box;
use core::sync::atomic::{Ordering, fence};

use hal::cpu::intr::IPL_BIO;
use hal::dev::dma::{DmaBuf, DmaReq, DmaSync};
use hal::dev::mmio::{Mmio, RegBlock};
use hal::ds::pin::project;
use hal::mem::malloc::{M_WAITOK, MArc, MArray};
use hal::mem::pod;
use hal::mem::pool::AnyArc;
use hal::sync::mutex::Mutexed;
use hal::sync::once::OnceStatic;
use hal::sync::rwlock::Rwlocked;
use hal::sync::slot::LoanSlot;
use hal::user::{UserPtr, bytes_of, bytes_of_mut, zeroed};
use libkern::string::strlcat::strlcat;
use libkern::string::strlcpy::strlcpy;
use sysdefs::base::errno::Errno;
use sysdefs::base::param::PAGE_SHIFT;
use sysdefs::dev::biovar::{
    BIO_MSG_INFO, BIO_MSG_LEN, BIO_STATUS_SUCCESS, BIOC_SDOFFLINE, BIOC_SDONLINE, BIOC_SDUNUSED,
    BIOC_SVINVALID, BIOC_SVOFFLINE, BIOC_SVONLINE, BIOCDISK, BIOCINQ, BIOCVOL, BioStatus, BiocDisk,
    BiocInq, BiocVol,
};
use sysdefs::dev::nvmeio::{NVME_PASSTHROUGH_CMD, NvmePtCmd, NvmePtStatus};
use sysdefs::dev::sensors::{
    SENSOR_PERCENT, SENSOR_S_CRIT, SENSOR_S_OK, SENSOR_S_UNKNOWN, SENSOR_TEMP,
};
use sysdefs::file::fcntl::FWRITE;

use crate::assert::kpanic;
use crate::base::log::snprintf;
use crate::base::prf::{Bitmask, Str, printf};
use crate::dev::autoconf::{config_activate_children, config_found};
use crate::dev::bio::{BioIoctlFn, bio_register, bio_status, bio_status_init};
use crate::dev::bus_dma::{Dir, MapReq, XsMap};
use crate::dev::device::Aux;
use crate::dev::device::{DVACT_POWERDOWN, DVACT_RESUME, DevRef, M_DEVBUF};
use crate::dev::ic::nvmereg::{
    NVM_ADMIN_ADD_IOCQ, NVM_ADMIN_ADD_IOSQ, NVM_ADMIN_DEL_IOCQ, NVM_ADMIN_DEL_IOSQ,
    NVM_ADMIN_GET_LOG_PG, NVM_ADMIN_IDENTIFY, NVM_ADMIN_SELFTEST, NVM_CMD_FLUSH, NVM_CMD_READ,
    NVM_CMD_WRITE, NVM_HEALTH_CW_SPARE, NVM_HEALTH_CW_TEMP, NVM_ID_CTRL_CTRATT_FMT,
    NVM_ID_CTRL_FNA_CRYPTOFORMAT, NVM_ID_CTRL_LPA_PE, NVM_ID_CTRL_OACS_FMT, NVM_ID_CTRL_ONCS_FMT,
    NVM_ID_CTRL_SANICAP_FMT, NVM_ID_CTRL_VWC_PRESENT, NVM_LOG_PAGE_SMART_HEALTH, NVM_SQE_CQ_IEN,
    NVM_SQE_Q_PC, NVME_ACQ, NVME_ADMIN_Q, NVME_AQA, NVME_ASQ, NVME_CAP, NVME_CC, NVME_CC_AMS_MASK,
    NVME_CC_AMS_RR, NVME_CC_CSS_MASK, NVME_CC_CSS_NVM, NVME_CC_EN, NVME_CC_IOCQES_MASK,
    NVME_CC_IOSQES_MASK, NVME_CC_MPS_MASK, NVME_CC_SHN_ABRUPT, NVME_CC_SHN_MASK, NVME_CC_SHN_NONE,
    NVME_CC_SHN_NORMAL, NVME_CQE_PHASE, NVME_CQE_SC_SUCCESS, NVME_CSTS, NVME_CSTS_CFS,
    NVME_CSTS_RDY, NVME_CSTS_SHST_DONE, NVME_CSTS_SHST_MASK, NVME_ID_NS_DPS_PIP,
    NVME_ID_NS_NSFEAT_FMT, NVME_ID_NS_NSFEAT_THIN_PROV, NVME_INTMC, NVME_INTMS, NVME_VS,
    NvmIdentifyController, NvmIdentifyNamespace, NvmSmartHealth, NvmeCqe, NvmeSqe, nvme_aqa_acqs,
    nvme_aqa_asqs, nvme_cap_dstrd, nvme_cap_mpsmax, nvme_cap_mpsmin, nvme_cap_to, nvme_cc_ams,
    nvme_cc_css, nvme_cc_css_r, nvme_cc_iocqes, nvme_cc_iosqes, nvme_cc_mps, nvme_cc_shn,
    nvme_cc_shn_r, nvme_cqe_sc, nvme_cqhdbl, nvme_id_ns_dps_type, nvme_id_ns_flbas, nvme_sqtdbl,
    nvme_vs_mjr, nvme_vs_mnr,
};
use crate::dev::pci::pcivar::DmaRef;
use crate::dev::scsi::scsi_all::{
    INQUIRY, PREVENT_ALLOW, READ_CAP_16_TPE, SCSI_OK, SI_EVPD, SID_CmdQue, SID_SCSI2_ALEN,
    SID_SCSI2_RESPONSE, START_STOP, ScsiInquiry, ScsiInquiryData, ScsiReadCapData,
    ScsiReadCapData16, T_DIRECT, TEST_UNIT_READY,
};
use crate::dev::scsi::scsi_base::{
    scsi_cmd_rw_decode, scsi_copy_internal_data, scsi_done, scsi_io_get, scsi_io_put,
    scsi_iopool_init,
};
use crate::dev::scsi::scsi_disk::{
    READ_10, READ_12, READ_16, READ_CAPACITY, READ_CAPACITY_16, READ_COMMAND, SYNCHRONIZE_CACHE,
    ScsiReadCapacity, ScsiReadCapacity16, WRITE_10, WRITE_12, WRITE_16, WRITE_COMMAND,
};
use crate::dev::scsi::scsiconf::{
    _lto2b, _lto4b, _lto8b, IoSource, PoolRef, SCSI_DATA_IN, SCSI_DATA_OUT, SCSI_NOSLEEP,
    SCSI_POLL, SCSI_REV_SPC4, SDEV_S_DYING, ScsiAdapter, ScsiIo, ScsiLink, ScsiXfer,
    ScsibusAttachArgs, XS_DRIVER_STUFFUP, XS_NOERROR, XsBox, XsData, scsi_get_link, scsi_strvis,
    scsiprint,
};
use crate::dev::scsi::sd::{SDF_DYING, SdSoftc};
use crate::dev::sensors::{
    Ksensor, Ksensordev, SensorTaskRef, sensor_attach_pin, sensor_detach,
    sensor_task_register_shared, sensordev_install_pin,
};
use crate::fs::buf::{Buf, MAXPHYS};
use crate::time::clock::delay;

/// `NVME_IO_Q`: the I/O queue's identifier.
pub const NVME_IO_Q: u16 = 1;
/// `NVME_HIB_Q`: the hibernate queue's identifier (`HIBERNATE` is not configured).
pub const NVME_HIB_Q: u16 = 2;
/// `NVME_MAXPHYS`: the largest transfer a controller is asked for.
pub const NVME_MAXPHYS: usize = 128 * 1024;

/// `NVME_TIMO_QOP`: ms to create and delete queues.
pub const NVME_TIMO_QOP: u32 = 5000;
/// `NVME_TIMO_PT`: ms to complete passthrough.
pub const NVME_TIMO_PT: u32 = 5000;
/// `NVME_TIMO_IDENT`: ms to probe and identify.
pub const NVME_TIMO_IDENT: u32 = 10000;
/// `NVME_TIMO_LOG_PAGE`: ms to read log pages.
pub const NVME_TIMO_LOG_PAGE: u32 = 5000;
/// `NVME_TIMO_DELAYNS`: the poll loop's step, in microseconds (the C's name says ns, its
/// `delay()` takes us).
pub const NVME_TIMO_DELAYNS: u32 = 10;

/// The admin queue's and the I/O queue's entries (`nvme_q_alloc`'s `128`).
const NVME_QUEUE_ENTRIES: u32 = 128;
/// The slots made before the controller is identified (`nvme_ccbs_alloc(sc, 16)`).
const NVME_INITIAL_CCBS: usize = 16;
/// The slots made once it is (`nvme_ccbs_alloc(sc, 64)`).
const NVME_CCBS: usize = 64;
/// `sc_openings`'s default.
const NVME_OPENINGS: u16 = 64;
/// `sizeof(struct nvme_sqe)`: the admin queue's entry, and the I/O queue's unless the front
/// asks for another.
const NVME_SQE_SIZE: usize = size_of::<NvmeSqe>();
/// `sizeof(struct nvme_cqe)`.
const NVME_CQE_SIZE: usize = size_of::<NvmeCqe>();
/// An identify page (`struct nvm_identify_controller`, `struct nvm_identify_namespace`).
const NVME_IDENTIFY_SIZE: usize = 4096;
/// The completions one reap finishes before it drops the lock to run them.
const REAP_BATCH: usize = 16;
/// The buffers of abandoned commands one reap frees after the lock.
const REAP_BUFS: usize = 2;
/// The passthrough's copy-out chunk.
const PT_CHUNK: usize = 512;

/// The controller's registers (`sc_ioh`, `sc_ios`): the block up to the admin queue's
/// addresses; the doorbells past it are reached at their computed offsets, inside the
/// mapping (`NVME_SQTDBL`, `NVME_CQHDBL`).
pub struct NvmeRegs;

impl RegBlock for NvmeRegs {
    const SIZE: usize = 0x40;
}

/// How the core reaches the registers: the mapping the front made, or (host tests) the
/// scripted controller.
pub enum Regs {
    /// `bus_space_read_4`/`write_4` through the front's mapping.
    Hw(Mmio<NvmeRegs>),
    /// The host tests' scripted controller.
    #[cfg(test)]
    Fake(&'static tests::FakeCtl),
}

impl Regs {
    /// `nvme_read4(sc, r)`.
    fn read4(&self, r: usize) -> u32 {
        match self {
            Regs::Hw(m) => m.read_at::<u32>(r),
            #[cfg(test)]
            Regs::Fake(f) => f.read4(r),
        }
    }

    /// `nvme_write4(sc, r, v)`.
    fn write4(&self, r: usize, v: u32) {
        match self {
            Regs::Hw(m) => m.write_at::<u32>(r, v),
            #[cfg(test)]
            Regs::Fake(f) => f.write4(r, v),
        }
    }

    /// `nvme_read8`: some controllers, at least Apple's, always require split transfers, so
    /// two 32-bit reads, the low word first.
    fn read8(&self, r: usize) -> u64 {
        u64::from(self.read4(r)) | (u64::from(self.read4(r + 4)) << 32)
    }

    /// `nvme_write8`: two 32-bit writes, the low word first.
    fn write8(&self, r: usize, v: u64) {
        self.write4(r, v as u32);
        self.write4(r + 4, (v >> 32) as u32);
    }

    /// `nvme_barrier(sc, o, l, f)`: a read and write barrier over the registers (arm64's
    /// `bus_space_barrier` is one `dsb sy` whatever the range).
    fn barrier() {
        hal::cpu::start::barrier();
    }
}

/// Which of the two queues (`sc_admin_q`, `sc_q`).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Which {
    /// `sc_admin_q`.
    Admin,
    /// `sc_q`.
    Io,
}

/// `struct nvme_queue`: a submission and completion queue pair in DMA memory and the
/// driver's positions in them.
struct Queue {
    /// `q_sq_dmamem`.
    sq: DmaBuf,
    /// `q_cq_dmamem`.
    cq: DmaBuf,
    /// `q_sqtdbl`.
    sqtdbl: usize,
    /// `q_cqhdbl`.
    cqhdbl: usize,
    /// `q_id`.
    id: u16,
    /// `q_entries`.
    entries: u32,
    /// `q_sq_tail`.
    sq_tail: u32,
    /// `q_cq_head`.
    cq_head: u32,
    /// `q_cq_phase`.
    cq_phase: u16,
    /// The submission entry's size (`nvme_q_submit`'s `sqe_size`).
    sqe_size: usize,
}

/// Where a slot is.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum SlotState {
    /// On the free list.
    Free,
    /// Handed out (an io of the pool, or an internal command's), not on the controller.
    Held,
    /// On the controller.
    Queued,
    /// On the controller after its poll timed out (T1): the late completion frees it, or
    /// gives it back to its holder when `put` is false (the holder has not put it yet).
    Abandoned {
        /// The holder put it back meanwhile.
        put: bool,
    },
}

/// `ccb_done`: what the completion of a queued slot does.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Done {
    /// `nvme_scsi_io_done`.
    Io,
    /// `nvme_scsi_sync_done`.
    Sync,
    /// `nvme_poll_done`: the flags recorded for the poll.
    Poll,
}

/// `struct nvme_ccb`: one command slot.
struct Slot {
    /// `ccb_dmamap` and `ccb_cookie`: the transfer in flight, its data loaded or parked.
    map: XsMap,
    /// Where the slot is.
    state: SlotState,
    /// `ccb_done`.
    done: Done,
    /// `ccb_cqe_flags` of the completion a poll waits for (`state.c.flags`).
    cqe: Option<u16>,
    /// An internal command's buffer, held while the controller may write it.
    buf: Option<DmaBuf>,
    /// `dm_nsegs` of the transfer loaded (the PRP list's syncs).
    nsegs: usize,
    /// The transfer reads from the device (`SCSI_DATA_IN`).
    isread: bool,
    /// `ccb_entry`: the next free slot.
    next_free: Option<u16>,
}

/// An identify page kept by the driver (`sc_identify`, `nvme_namespace.ident`): its 4096
/// bytes, aligned for the structures read in place.
pub struct IdPage(MArray<u64>);

impl IdPage {
    /// The page the controller wrote into `buf`.
    fn from_dma(buf: &DmaBuf) -> IdPage {
        let Some(mut a) = MArray::new(M_DEVBUF, M_WAITOK, NVME_IDENTIFY_SIZE / 8, |_| 0u64) else {
            kpanic(format_args!("nvme: allocation of an identify page failed"));
        };
        buf.copy_out(0, bytes_of_mut(&mut a));
        IdPage(a)
    }

    /// The page as `struct nvm_identify_controller`.
    fn ctrl(&self) -> &NvmIdentifyController {
        match pod::view(bytes_of(&self.0), 0) {
            Some(c) => c,
            None => kpanic(format_args!(
                "nvme: an identify page is not 4096 aligned bytes"
            )),
        }
    }

    /// The page as `struct nvm_identify_namespace`.
    fn ns(&self) -> &NvmIdentifyNamespace {
        match pod::view(bytes_of(&self.0), 0) {
            Some(n) => n,
            None => kpanic(format_args!(
                "nvme: an identify page is not 4096 aligned bytes"
            )),
        }
    }
}

/// What `nvme_identify` learnt: `sc_identify`, `sc_mdts`, `sc_nn`.
struct Ident {
    /// `sc_identify`.
    ctrl: IdPage,
    /// `sc_mdts`.
    mdts: usize,
    /// `sc_nn`.
    nn: u32,
}

/// What the commands, the interrupt and the io pool change (the C's `sc_ccb_mtx`,
/// `q_sq_mtx` and `q_cq_mtx`, merged; U301).
pub struct NvmeState {
    /// `sc_ccbs`.
    slots: MArray<Slot>,
    /// `sc_ccb_list`'s head.
    free: Option<u16>,
    /// `sc_ccb_prpls`: `max_prpl` entries per slot.
    prpls: Option<DmaBuf>,
    /// `sc_max_prpl`.
    max_prpl: usize,
    /// `sc_admin_q`.
    admin: Option<Queue>,
    /// `sc_q`.
    io: Option<Queue>,
    /// `sc_namespaces`: the identify page of each namespace the scsibus probed.
    ns: MArray<Option<IdPage>>,
    /// A stray completion has been printed.
    stray_said: bool,
}

/// `struct nvme_softc` but `sc_dev`: the controller's core.
pub struct Nvme {
    /// `sc_iot`/`sc_ioh`.
    regs: Regs,
    /// `sc_dmat`: maps from it, memory from its `memory()`.
    dmat: DmaRef,
    /// `sc_dev.dv_xname`.
    xname: [u8; 16],
    /// `sc_dev.dv_unit`.
    unit: i32,
    /// `sc_dstrd`.
    dstrd: u32,
    /// `sc_mps`.
    mps: usize,
    /// `sc_rdy_to`: ms.
    rdy_to: u32,
    /// `sc_sqe_size`: the I/O queue's entry size.
    sqe_size: usize,
    /// `sc_identify`, `sc_mdts`, `sc_nn`, once identified.
    ident: OnceStatic<Ident>,
    /// \[`IPL_BIO`\] the slots, the queues, the namespaces.
    st: Mutexed<NvmeState>,
    /// `sc_lock`: the passthrough and bio(4).
    lock: Rwlocked<()>,
    /// `sc_iopool`.
    pool: OnceStatic<PoolRef>,
    /// `sc_scsibus`.
    scsibus: OnceStatic<DevRef>,
    /// `sc_sensordev`.
    sensordev: Ksensordev,
    /// `sc_temp_sensor`.
    temp_sensor: Ksensor,
    /// `sc_usage_sensor`.
    usage_sensor: Ksensor,
    /// `sc_spare_sensor`.
    spare_sensor: Ksensor,
    /// The sensor task's handle.
    sensor_task: OnceStatic<SensorTaskRef>,
}

/// The completions a reap finished, run once the lock is dropped.
struct Batch {
    /// Transfers for `scsi_done`.
    xs: [Option<XsBox>; REAP_BATCH],
    /// How many.
    nxs: usize,
    /// Buffers of abandoned commands, freed.
    bufs: [Option<DmaBuf>; REAP_BUFS],
    /// How many.
    nbufs: usize,
}

impl Batch {
    /// An empty batch.
    fn new() -> Self {
        Batch {
            xs: [const { None }; REAP_BATCH],
            nxs: 0,
            bufs: [const { None }; REAP_BUFS],
            nbufs: 0,
        }
    }

    /// No more room for a completion of either kind.
    fn full(&self) -> bool {
        self.nxs == REAP_BATCH || self.nbufs == REAP_BUFS
    }

    /// `xs` to complete.
    fn push_xs(&mut self, xs: XsBox) {
        self.xs[self.nxs] = Some(xs);
        self.nxs += 1;
    }

    /// `buf` to free.
    fn push_buf(&mut self, buf: DmaBuf) {
        self.bufs[self.nbufs] = Some(buf);
        self.nbufs += 1;
    }

    /// `SIMPLEQ_FOREACH_SAFE(ccb, &done_list, ..) ccb->ccb_done(sc, ccb)`: each transfer
    /// completed, each buffer freed, in the reap's order.
    fn run(self) {
        for xs in self.xs.into_iter().flatten() {
            scsi_done(xs);
        }
        drop(self.bufs);
    }
}

/// A poll's end.
enum Waited {
    /// The completion came: its flags but the phase, the internal command's buffer and the
    /// polled transfer (its map unloaded).
    Done(u16, Option<DmaBuf>, Option<XsBox>),
    /// The time-out (T1): the slot is abandoned; the polled transfer, its map unloaded.
    TimedOut(Option<XsBox>),
}

/// `nvme_switch`: the adapter the attach hands its scsibus.
pub struct NvmeAdapter(MArc<Nvme>);

/// `nvme_ccb_get`/`nvme_ccb_put` with their cookie: the io pool's source.
pub struct NvmePool(MArc<Nvme>);

/// `nvme_dmamem_alloc(sc, size)`: `size` zeroed bytes aligned to the controller's page,
/// from the function's tag.
fn dmamem_alloc(dmat: DmaRef, mps: usize, size: usize) -> Option<DmaBuf> {
    let req = DmaReq {
        size,
        align: mps,
        zero: true,
        dma64: true,
        ..DmaReq::default()
    };
    DmaBuf::alloc(dmat.memory(), &req).ok()
}

/// `nvme_ready(sc, rdy)`: `CSTS.RDY` waited for to read `rdy`, a millisecond at a time, at
/// most `rdy_to` + 1 times.
fn nvme_ready(regs: &Regs, rdy_to: u32, rdy: u32) -> Result<(), Errno> {
    let mut i = 0u32;
    while regs.read4(NVME_CSTS) & NVME_CSTS_RDY != rdy {
        if i > rdy_to {
            return Err(Errno::ETIMEDOUT);
        }
        i += 1;
        delay(1000);
        Regs::barrier();
    }
    Ok(())
}

/// `nvme_disable(sc)`: unless it has failed, an enabled controller waited for, `CC.EN`
/// cleared and the controller waited for to stop.
fn nvme_disable(regs: &Regs, rdy_to: u32) -> Result<(), Errno> {
    let cc = regs.read4(NVME_CC);
    if cc & NVME_CC_EN != 0 {
        let csts = regs.read4(NVME_CSTS);
        if csts & NVME_CSTS_CFS == 0 {
            nvme_ready(regs, rdy_to, NVME_CSTS_RDY)?;
        }
    }

    regs.write4(NVME_CC, cc & !NVME_CC_EN);
    Regs::barrier();

    nvme_ready(regs, rdy_to, 0)
}

/// `nvme_q_alloc(sc, id, entries, dstrd)`: a queue pair of `entries` entries, zeroed, its
/// doorbells, its phase.
fn q_alloc(
    dmat: DmaRef,
    mps: usize,
    id: u16,
    entries: u32,
    dstrd: u32,
    sqe_size: usize,
) -> Option<Queue> {
    let n = entries as usize;
    let sq = dmamem_alloc(dmat, mps, sqe_size * n)?;
    let cq = dmamem_alloc(dmat, mps, NVME_CQE_SIZE * n)?;
    sq.sync(0, sq.len(), DmaSync::PREWRITE);
    cq.sync(0, cq.len(), DmaSync::PREREAD);
    Some(Queue {
        sq,
        cq,
        sqtdbl: nvme_sqtdbl(id, dstrd),
        cqhdbl: nvme_cqhdbl(id, dstrd),
        id,
        entries,
        sq_tail: 0,
        cq_head: 0,
        cq_phase: NVME_CQE_PHASE,
        sqe_size,
    })
}

/// `nvme_ccbs_alloc(sc, nccbs)`: `nccbs` slots, each with a map for a transfer of up to
/// `mdts` bytes in `max_prpl + 1` page-sized segments (the entry holds the first), and the
/// PRP lists' memory; `None` when the memory or a map cannot be made (the C goes on without
/// PRP list memory, 1307).
fn ccbs_alloc(
    dmat: DmaRef,
    mps: usize,
    nccbs: usize,
    mdts: usize,
    max_prpl: usize,
) -> Option<(MArray<Slot>, DmaBuf)> {
    let prpls = dmamem_alloc(dmat, mps, size_of::<u64>() * max_prpl * nccbs)?;
    let req = MapReq {
        size: mdts,
        nsegments: max_prpl + 1,
        maxsegsz: mps,
        boundary: mps,
        nowait: false,
        allocnow: true,
        dma64: true,
    };
    let Some(mut made) = MArray::new(M_DEVBUF, M_WAITOK, nccbs, |_| None::<XsMap>) else {
        kpanic(format_args!(
            "nvme_ccbs_alloc: allocation of the slots failed"
        ));
    };
    for m in made.iter_mut() {
        *m = Some(XsMap::create(dmat, &req).ok()?);
    }
    let Some(slots) = MArray::new(M_DEVBUF, M_WAITOK, nccbs, |i| {
        let Some(map) = made[i].take() else {
            kpanic(format_args!("nvme_ccbs_alloc: slot {i} without its map"));
        };
        Slot {
            map,
            state: SlotState::Free,
            done: Done::Poll,
            cqe: None,
            buf: None,
            nsegs: 0,
            isread: false,
            // SIMPLEQ_INSERT_TAIL in order: slot i is followed by i + 1.
            next_free: (i + 1 < nccbs).then(|| (i + 1) as u16),
        }
    }) else {
        kpanic(format_args!(
            "nvme_ccbs_alloc: allocation of the slots failed"
        ));
    };
    Some((slots, prpls))
}

/// `nvme_q_submit(sc, q, ccb, fill)` with the entry filled: the entry at the tail zeroed and
/// written with the slot's identifier between the C's syncs, the tail moved and rung
/// (`nvme_op_sq_enter` and `nvme_op_sq_leave`). The slot goes on the controller.
fn q_submit(regs: &Regs, q: &mut Queue, slot: &mut Slot, i: usize, sqe: &NvmeSqe) {
    let tail = q.sq_tail as usize;
    let off = tail * q.sqe_size;
    q.sq.sync(off, q.sqe_size, DmaSync::POSTWRITE);
    q.sq.zero(off, q.sqe_size);
    let mut e = *sqe;
    e.cid = (i as u16).to_le();
    q.sq.write(off, e);
    q.sq.sync(off, q.sqe_size, DmaSync::PREWRITE);

    let mut tail = q.sq_tail + 1;
    if tail >= q.entries {
        tail = 0;
    }
    q.sq_tail = tail;
    regs.write4(q.sqtdbl, tail);
    slot.state = SlotState::Queued;
}

/// `nvme_scsi_io_done`'s and the poll's half for a transfer: the PRP list and the payload
/// synced after the controller, the map unloaded; the transfer (`None`: the slot held none).
fn slot_unload(
    slot: &mut Slot,
    prpls: Option<&DmaBuf>,
    i: usize,
    max_prpl: usize,
) -> Option<XsBox> {
    if slot.nsegs > 2
        && let Some(p) = prpls
    {
        p.sync(
            i * max_prpl * size_of::<u64>(),
            size_of::<u64>() * (slot.nsegs - 1),
            DmaSync::POSTWRITE,
        );
    }
    slot.map.sync(if slot.isread {
        DmaSync::POSTREAD
    } else {
        DmaSync::POSTWRITE
    });
    slot.nsegs = 0;
    slot.map.unload()
}

/// The bytes a passthrough command makes the controller transfer: an identify page, a log
/// page of NUMD + 1 dwords (NUMDL in `cdw10`'s high half, NUMDU in `cdw11`'s low half), none
/// for a self-test. The opcodes are the ones `nvme_passthrough_cmd` admits.
fn nvme_pt_xfer_len(pt: &NvmePtCmd) -> u64 {
    match pt.pt_opcode {
        NVM_ADMIN_IDENTIFY => NVME_IDENTIFY_SIZE as u64,
        NVM_ADMIN_GET_LOG_PG => {
            let numd = (u64::from(pt.pt_cdw11 & 0xffff) << 16) | u64::from(pt.pt_cdw10 >> 16);
            (numd + 1) * 4
        }
        _ => 0,
    }
}

/// An internal command's buffer (one segment, aligned to the controller's page) described
/// by PRP entries: PRP1 its first page, PRP2 its second page or, past two pages, the list
/// of the pages after the first, written at entry `first` of the slots' PRP list memory
/// (`max` entries a slot). `EINVAL` when the list does not fit (the caller keeps the length
/// within the transfer limit, `sc_max_prpl` pages).
fn buf_prps(
    sqe: &mut NvmeSqe,
    b: &DmaBuf,
    mps: usize,
    prpls: Option<&mut DmaBuf>,
    first: usize,
    max: usize,
) -> Result<(), Errno> {
    let addr = b.seg().addr;
    let pages = b.len().div_ceil(mps);
    sqe.entry.set_prp(0, addr);
    match pages {
        0 | 1 => {}
        2 => sqe.entry.set_prp(1, addr + mps as u64),
        n => {
            let Some(p) = prpls else {
                return Err(Errno::EINVAL);
            };
            if n - 1 > max {
                return Err(Errno::EINVAL);
            }
            let off = first * size_of::<u64>();
            for k in 1..n {
                p.write(
                    off + (k - 1) * size_of::<u64>(),
                    (addr + (k * mps) as u64).to_le(),
                );
            }
            p.sync(off, size_of::<u64>() * (n - 1), DmaSync::PREWRITE);
            sqe.entry.set_prp(1, p.seg().addr + off as u64);
        }
    }
    Ok(())
}

/// The transfer's verdict from a completion's flags (`nvme_scsi_io_done`,
/// `nvme_scsi_sync_done`): `XS_NOERROR` for success, a stuffup otherwise; the status good,
/// nothing left over.
fn xs_complete(xs: &mut ScsiXfer, flags: u16) {
    xs.error = if nvme_cqe_sc(flags) == NVME_CQE_SC_SUCCESS {
        XS_NOERROR
    } else {
        XS_DRIVER_STUFFUP
    };
    xs.status = SCSI_OK;
    xs.resid = 0;
}

/// `nvme_scsi_io`'s and `nvme_scsi_cmd`'s `stuffup:`.
fn stuffup(mut xs: XsBox) {
    xs.error = XS_DRIVER_STUFFUP;
    scsi_done(xs);
}

/// `memcpy(xs->data, &rcd, MIN(sizeof(rcd), xs->datalen))`: into the midlayer's buffer or
/// the buffer's pages; `resid` untouched, as the C's.
fn copy_reply(xs: &mut ScsiXfer, reply: &[u8]) {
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
    if let Some(dst) = dst {
        let n = reply.len().min(dst.len());
        dst[..n].copy_from_slice(&reply[..n]);
    }
}

/// `nvme_scsi_size(ns)`: the namespace's blocks, its capacity when thinly provisioned and
/// smaller.
pub fn nvme_scsi_size(ns: &NvmIdentifyNamespace) -> u64 {
    let ncap = u64::from_le(ns.ncap); // Max allowed allocation.
    let nsze = u64::from_le(ns.nsze);
    if ns.nsfeat & NVME_ID_NS_NSFEAT_THIN_PROV != 0 && ncap < nsze {
        ncap
    } else {
        nsze
    }
}

/// The formatted LBA size's shift of `ns` (`ns->lbaf[NVME_ID_NS_FLBAS(ns->flbas)].lbads`).
fn ns_lbads(ns: &NvmIdentifyNamespace) -> u32 {
    let f = usize::from(nvme_id_ns_flbas(ns.flbas));
    ns.lbaf.get(f).map_or(0, |f| u32::from(f.lbads))
}

/// READ CAPACITY's block length of `ns`: `1 << lbads`, or `0xffffffff` when that does not
/// fit the 32-bit field (`lbads` 32 or more, undefined in the C), a length sd(4) refuses
/// (docs/OPENBSD_BUGS.md 1312).
fn ns_block_length(ns: &NvmIdentifyNamespace) -> u32 {
    1u64.checked_shl(ns_lbads(ns))
        .and_then(|b| u32::try_from(b).ok())
        .unwrap_or(u32::MAX)
}

/// The index of a namespace's formatted LBA size for bio(4), with the extended bits when it
/// has more than `extended_over` formats (the C's `(flbas >> 1) & 0x3f`).
fn nvme_ns_lbaf(idns: &NvmIdentifyNamespace, extended_over: usize) -> usize {
    let mut lbaf = usize::from(nvme_id_ns_flbas(idns.flbas));
    if usize::from(idns.nlbaf) > extended_over {
        lbaf |= usize::from((idns.flbas >> 1) & 0x3f);
    }
    lbaf
}

/// `idns->lbaf[lbaf].lbads`, 0 for a format past the 16 (1314).
fn nvme_ns_lbads(idns: &NvmIdentifyNamespace, lbaf: usize) -> u32 {
    idns.lbaf.get(lbaf).map_or(0, |f| u32::from(f.lbads))
}

/// `nvme_scsi_inquiry`'s data: a direct-access SPC-4 device with command queueing, vendor
/// `"NVMe"`, the controller's model and firmware as product and revision.
pub fn nvme_inquiry_data(mn: &[u8; 40], fr: &[u8; 8]) -> ScsiInquiryData {
    let mut inq: ScsiInquiryData = zeroed();
    inq.device = T_DIRECT;
    inq.version = SCSI_REV_SPC4;
    inq.response_format = SID_SCSI2_RESPONSE;
    inq.additional_length = SID_SCSI2_ALEN as u8;
    inq.flags |= SID_CmdQue;
    inq.vendor = *b"NVMe    ";
    inq.product.copy_from_slice(&mn[..16]);
    inq.revision.copy_from_slice(&fr[..4]);
    inq
}

/// `nvme_scsi_capacity16`'s data: the last block, the block size, thin provisioning.
pub fn nvme_read_cap_data_16(ns: &NvmIdentifyNamespace) -> ScsiReadCapData16 {
    let mut rcd: ScsiReadCapData16 = zeroed();
    _lto8b(nvme_scsi_size(ns).wrapping_sub(1), &mut rcd.addr);
    _lto4b(ns_block_length(ns), &mut rcd.length);
    _lto2b(u32::from(READ_CAP_16_TPE), &mut rcd.lowest_aligned);
    rcd
}

/// `nvme_scsi_capacity`'s data: the last block (at most `0xffffffff`), the block size.
pub fn nvme_read_cap_data(ns: &NvmIdentifyNamespace) -> ScsiReadCapData {
    let addr = nvme_scsi_size(ns).wrapping_sub(1).min(0xffff_ffff);
    let mut rcd = ScsiReadCapData::default();
    _lto4b(addr as u32, &mut rcd.addr);
    _lto4b(ns_block_length(ns), &mut rcd.length);
    rcd
}

/// The transfer limit `nvme_identify` derives from `mdts` (0: none, `MAXPHYS` stays) and
/// `mpsmin`, at most `NVME_MAXPHYS`; the shift saturates (1305: undefined in C from 31).
pub fn nvme_mdts(mdts: u8, mpsmin: u32) -> usize {
    if mdts == 0 {
        return MAXPHYS;
    }
    let shift = u32::from(mdts) + mpsmin;
    let bytes = 1u64.checked_shl(shift).unwrap_or(u64::MAX);
    bytes.min(NVME_MAXPHYS as u64) as usize
}

/// The bus width for `nn` namespaces: `nn + 1` modulo 65,536, as the C's
/// `saa_adapter_buswidth` (a `u_int16_t`) takes it; 0 when `nn + 1` is a multiple of
/// 65,536 (`nn` 0xffff, 0x1ffff, ..., 0xffffffff), and 1 for 0x10000 namespaces (1313).
pub fn nvme_buswidth(nn: u32) -> u16 {
    nn.wrapping_add(1) as u16
}

/// The namespace table's length: the targets the scsibus probes, `buswidth`, or the 8 it
/// takes for a width of 0 (scsiconf.c:227-228). The C's table is `nn + 1` long, which
/// wraps to 0 at `0xffffffff` (1313).
fn nvme_ns_slots(buswidth: u16) -> usize {
    match buswidth {
        0 => 8,
        w => usize::from(w),
    }
}

impl Nvme {
    /// `DEVNAME(sc)`.
    pub fn xname(&self) -> &str {
        let len = self.xname.iter().position(|&b| b == 0).unwrap_or(16);
        core::str::from_utf8(&self.xname[..len]).unwrap_or("?")
    }

    /// `sc_mdts`.
    fn mdts(&self) -> usize {
        self.ident.get().map_or(MAXPHYS, |i| i.mdts)
    }

    /// `sc_nn`.
    fn nn(&self) -> u32 {
        self.ident.get().map_or(0, |i| i.nn)
    }

    /// The slot index of an io this core handed out (`ScsiIo(i + 1)`); `panic(9)` for any
    /// other.
    fn index(&self, io: Option<ScsiIo>, n: usize) -> usize {
        match io.and_then(|io| io.0.checked_sub(1)) {
            Some(i) if i < n => i,
            _ => kpanic(format_args!(
                "{}: bad command slot {:?}",
                self.xname(),
                io.map(|io| io.0)
            )),
        }
    }

    /// `sc_iopool`.
    fn pool(&self) -> &PoolRef {
        match self.pool.get() {
            Some(p) => p,
            None => kpanic(format_args!("{}: no io pool", self.xname())),
        }
    }

    /// `scsi_io_get(&sc->sc_iopool, flags)`: a slot's index; `KASSERT(ccb != NULL)` when
    /// `flags` sleeps.
    fn io_get(&self, flags: i32) -> Option<usize> {
        let io = scsi_io_get(self.pool(), flags);
        if io.is_none() && flags & SCSI_NOSLEEP == 0 {
            kpanic(format_args!("{}: scsi_io_get returned NULL", self.xname()));
        }
        io.map(|io| io.0 - 1)
    }

    /// `scsi_io_put(&sc->sc_iopool, ccb)`.
    fn io_put(&self, i: usize) {
        scsi_io_put(self.pool(), ScsiIo(i + 1));
    }

    /// `nvme_ccb_get(sc)`: the free list's head.
    fn ccb_get(&self) -> Option<usize> {
        let mut g = self.st.lock();
        let st = &mut *g;
        let i = usize::from(st.free?);
        let slot = &mut st.slots[i];
        st.free = slot.next_free.take();
        slot.state = SlotState::Held;
        Some(i)
    }

    /// `nvme_ccb_put(sc, ccb)`: back at the free list's head; an abandoned slot is marked put
    /// and waits for its completion.
    fn ccb_put(&self, i: usize) {
        let mut g = self.st.lock();
        let st = &mut *g;
        let Some(slot) = st.slots.get_mut(i) else {
            kpanic(format_args!(
                "{}: bad command slot {i} put back",
                self.xname()
            ));
        };
        match slot.state {
            SlotState::Held => {
                slot.state = SlotState::Free;
                slot.next_free = st.free;
                st.free = Some(i as u16);
            }
            SlotState::Abandoned { put: false } => slot.state = SlotState::Abandoned { put: true },
            s => kpanic(format_args!(
                "{}: command slot {i} put back while {s:?}",
                self.xname()
            )),
        }
    }

    /// `nvme_q_complete(sc, q)`'s locked half: the completion queue walked by phase from its
    /// head, each slot's completion finished into `batch` until it is full, the head moved
    /// and rung; whether any entry was taken.
    fn reap(&self, st: &mut NvmeState, which: Which, batch: &mut Batch) -> bool {
        #[cfg(test)]
        if let Regs::Fake(f) = &self.regs {
            f.device_step(st);
        }
        let NvmeState {
            slots,
            free,
            prpls,
            max_prpl,
            admin,
            io,
            stray_said,
            ..
        } = st;
        let q = match which {
            Which::Admin => admin.as_mut(),
            Which::Io => io.as_mut(),
        };
        let Some(q) = q else {
            return false;
        };

        let mut head = q.cq_head;
        let mut rv = false;
        q.cq.sync(0, q.cq.len(), DmaSync::POSTREAD);
        while !batch.full() {
            let off = head as usize * NVME_CQE_SIZE;
            let cqe: NvmeCqe = q.cq.read(off);
            let flags = u16::from_le(cqe.flags);
            if flags & NVME_CQE_PHASE != q.cq_phase {
                break;
            }
            // membar_consumer: the entry's other words after its phase.
            fence(Ordering::Acquire);
            let cqe: NvmeCqe = q.cq.read(off);
            let flags = u16::from_le(cqe.flags);
            let cid = usize::from(u16::from_le(cqe.cid));
            // The identifier alone names the command: one pool of slots for both queues,
            // so `sqid` is not read (nvme.c:1217).
            match slots.get_mut(cid) {
                Some(slot) if slot.state == SlotState::Queued => match slot.done {
                    Done::Io | Done::Sync => {
                        slot.state = SlotState::Held;
                        if let Some(mut xs) = slot_unload(slot, prpls.as_ref(), cid, *max_prpl) {
                            xs_complete(&mut xs, flags);
                            batch.push_xs(xs);
                        }
                    }
                    Done::Poll => {
                        slot.state = SlotState::Held;
                        slot.cqe = Some(flags);
                    }
                },
                Some(slot) if matches!(slot.state, SlotState::Abandoned { .. }) => {
                    // The late completion of a poll that timed out (T1).
                    if let Some(buf) = slot.buf.take() {
                        batch.push_buf(buf);
                    }
                    slot.cqe = None;
                    if slot.state == (SlotState::Abandoned { put: true }) {
                        slot.state = SlotState::Free;
                        slot.next_free = *free;
                        *free = Some(cid as u16);
                    } else {
                        slot.state = SlotState::Held;
                    }
                }
                _ => {
                    if !*stray_said {
                        *stray_said = true;
                        printf(format_args!(
                            "{}: dropped a completion of command {cid} (not on the controller)\n",
                            Str(&self.xname)
                        ));
                    }
                }
            }

            head += 1;
            if head >= q.entries {
                head = 0;
                q.cq_phase ^= NVME_CQE_PHASE;
            }
            rv = true;
        }
        q.cq.sync(0, q.cq.len(), DmaSync::PREREAD);

        if rv {
            q.cq_head = head;
            self.regs.write4(q.cqhdbl, head);
        }
        rv
    }

    /// `nvme_q_complete(sc, q)`: every completion on `which` reaped, each transfer's
    /// `scsi_done` with the lock dropped; whether any entry was taken.
    fn complete(&self, which: Which) -> bool {
        let mut rv = false;
        loop {
            let mut batch = Batch::new();
            let (reaped, full) = {
                let mut g = self.st.lock();
                let r = self.reap(&mut g, which, &mut batch);
                (r, batch.full())
            };
            batch.run();
            rv |= reaped;
            if !full {
                return rv;
            }
        }
    }

    /// The completion slot `i` was polled for, taken: its flags but the phase, its buffer
    /// and its transfer (the map synced and unloaded).
    fn take_polled(st: &mut NvmeState, i: usize) -> Option<Waited> {
        let NvmeState {
            slots,
            prpls,
            max_prpl,
            ..
        } = st;
        let slot = &mut slots[i];
        let flags = slot.cqe.take()?;
        let buf = slot.buf.take();
        let xs = if slot.map.is_held() {
            slot_unload(slot, prpls.as_ref(), i, *max_prpl)
        } else {
            None
        };
        Some(Waited::Done(flags & !NVME_CQE_PHASE, buf, xs))
    }

    /// `nvme_poll`'s loop for slot `i`, submitted on `which`: one locked round each 10 us
    /// that reaps the queue and looks for the slot's completion, for `ms` ms (0: for ever).
    /// At the time-out the slot is abandoned (T1) and its transfer unloaded.
    fn wait(&self, which: Which, i: usize, ms: u32) -> Waited {
        let mut us = i64::from(ms) * 1000;
        while ms == 0 || us > 0 {
            let mut batch = Batch::new();
            let (reaped, got) = {
                let mut g = self.st.lock();
                let st = &mut *g;
                let reaped = self.reap(st, which, &mut batch);
                (reaped, Self::take_polled(st, i))
            };
            batch.run();
            if let Some(w) = got {
                return w;
            }
            if !reaped {
                delay(NVME_TIMO_DELAYNS);
            }
            Regs::barrier();
            us -= i64::from(NVME_TIMO_DELAYNS);
        }

        let mut g = self.st.lock();
        let st = &mut *g;
        if let Some(w) = Self::take_polled(st, i) {
            return w;
        }
        let NvmeState {
            slots,
            prpls,
            max_prpl,
            ..
        } = st;
        let slot = &mut slots[i];
        slot.state = SlotState::Abandoned { put: false };
        let xs = if slot.map.is_held() {
            slot_unload(slot, prpls.as_ref(), i, *max_prpl)
        } else {
            None
        };
        Waited::TimedOut(xs)
    }

    /// `nvme_poll(sc, q, ccb, nvme_sqe_fill, ms)` of an internal command on `which`: `sqe`
    /// submitted on slot `i` with `buf` (described by its PRPs, [`buf_prps`], and synced for
    /// the controller to write it), then the poll. The completion's flags but the phase (0:
    /// success) and the buffer; `ETIMEDOUT` (T1), `ENXIO` when the queue is gone, `EINVAL`
    /// when the buffer's PRP list does not fit the slot's.
    fn poll_cmd(
        &self,
        which: Which,
        i: usize,
        sqe: &NvmeSqe,
        buf: Option<DmaBuf>,
        ms: u32,
    ) -> Result<(u16, Option<DmaBuf>), Errno> {
        {
            let mut g = self.st.lock();
            let NvmeState {
                slots,
                prpls,
                max_prpl,
                admin,
                io,
                ..
            } = &mut *g;
            let q = match which {
                Which::Admin => admin.as_mut(),
                Which::Io => io.as_mut(),
            };
            let Some(q) = q else {
                return Err(Errno::ENXIO);
            };
            let mut sqe = *sqe;
            if let Some(b) = &buf {
                buf_prps(
                    &mut sqe,
                    b,
                    self.mps,
                    prpls.as_mut(),
                    i * *max_prpl,
                    *max_prpl,
                )?;
                b.sync(0, b.len(), DmaSync::PREREAD);
            }
            let slot = &mut slots[i];
            slot.buf = buf;
            slot.cqe = None;
            slot.done = Done::Poll;
            q_submit(&self.regs, q, slot, i, &sqe);
        }
        match self.wait(which, i, ms) {
            Waited::Done(flags, buf, _) => {
                if let Some(b) = &buf {
                    b.sync(0, b.len(), DmaSync::POSTREAD);
                }
                Ok((flags, buf))
            }
            Waited::TimedOut(_) => Err(Errno::ETIMEDOUT),
        }
    }

    /// `nvme_enable(sc)`: the admin queue's size and addresses written, then `CC` with the
    /// entry sizes, no shutdown, the NVM command set, round robin, the page size and `EN`;
    /// the controller waited for.
    fn enable(&self) -> Result<(), Errno> {
        let cc = self.regs.read4(NVME_CC);
        if cc & NVME_CC_EN != 0 {
            return nvme_ready(&self.regs, self.rdy_to, NVME_CSTS_RDY);
        }

        let (entries, asq, acq) = {
            let g = self.st.lock();
            let Some(q) = g.admin.as_ref() else {
                return Err(Errno::ENXIO);
            };
            (q.entries, q.sq.seg().addr, q.cq.seg().addr)
        };

        self.regs
            .write4(NVME_AQA, nvme_aqa_acqs(entries) | nvme_aqa_asqs(entries));
        Regs::barrier();
        self.regs.write8(NVME_ASQ, asq);
        Regs::barrier();
        self.regs.write8(NVME_ACQ, acq);
        Regs::barrier();

        let mut cc = cc
            & !(NVME_CC_IOCQES_MASK
                | NVME_CC_IOSQES_MASK
                | NVME_CC_SHN_MASK
                | NVME_CC_AMS_MASK
                | NVME_CC_MPS_MASK
                | NVME_CC_CSS_MASK);
        cc |= nvme_cc_iosqes(6); // Submission queue size == 2**6 (64)
        cc |= nvme_cc_iocqes(4); // Completion queue size == 2**4 (16)
        cc |= nvme_cc_shn(NVME_CC_SHN_NONE);
        cc |= nvme_cc_css(NVME_CC_CSS_NVM);
        cc |= nvme_cc_ams(NVME_CC_AMS_RR);
        cc |= nvme_cc_mps(self.mps.trailing_zeros());
        cc |= NVME_CC_EN;

        self.regs.write4(NVME_CC, cc);
        Regs::barrier();

        nvme_ready(&self.regs, self.rdy_to, NVME_CSTS_RDY)
    }

    /// `nvme_disable(sc)`. A disabled controller completes nothing more, so once the
    /// disable succeeds the slots abandoned by a timed-out poll (T1) are released as their
    /// late completion would have: given back to their holder, or to the free list when it
    /// put them back meanwhile, their buffers freed (the C never takes them back: they were
    /// already in the pool).
    fn disable(&self) -> Result<(), Errno> {
        nvme_disable(&self.regs, self.rdy_to)?;
        self.release_abandoned();
        Ok(())
    }

    /// The abandoned slots released after a reset: the set is read in one section, then
    /// each is released in its own and its buffer dropped with the lock released (a reset
    /// is rare; at most `NVME_CCBS` slots).
    fn release_abandoned(&self) {
        let mut set = 0u64;
        {
            let g = self.st.lock();
            for (i, slot) in g.slots.iter().enumerate().take(64) {
                if matches!(slot.state, SlotState::Abandoned { .. }) {
                    set |= 1 << i;
                }
            }
        }
        while set != 0 {
            let i = set.trailing_zeros() as usize;
            set &= set - 1;
            let buf = {
                let mut g = self.st.lock();
                let st = &mut *g;
                let slot = &mut st.slots[i];
                // Between the two sections the late completion may have released it, and
                // a new holder may already use its buffer: only a slot still abandoned is
                // touched.
                let SlotState::Abandoned { put } = slot.state else {
                    continue;
                };
                let buf = slot.buf.take();
                slot.cqe = None;
                if put {
                    slot.state = SlotState::Free;
                    slot.next_free = st.free;
                    st.free = Some(i as u16);
                } else {
                    slot.state = SlotState::Held;
                }
                buf
            };
            drop(buf);
        }
    }

    /// The attach's and the resume's unwinding once the controller may have been told of
    /// the memory (U308): disabled first; the memory freed only when that succeeded
    /// (`io` the I/O queue alone, or every queue and slot).
    fn unwind(&self, all: bool) {
        if self.disable().is_err() {
            return;
        }
        let mut g = self.st.lock();
        let st = &mut *g;
        let io = st.io.take();
        let (admin, prpls) = if all {
            (st.admin.take(), st.prpls.take())
        } else {
            (None, None)
        };
        drop(g);
        drop((io, admin, prpls));
    }

    /// `nvme_identify(sc, mpsmin)`: the controller's identify page read with a slot taken
    /// past the pool, its model, firmware and serial printed; the transfer limit, the
    /// namespace count and the page kept. The new `sc_mdts` and `sc_max_prpl`.
    fn identify(&self, mpsmin: u32) -> Result<(usize, usize), Errno> {
        let Some(i) = self.ccb_get() else {
            kpanic(format_args!("nvme_identify: nvme_ccb_get returned NULL"));
        };
        let Some(mem) = dmamem_alloc(self.dmat, self.mps, NVME_IDENTIFY_SIZE) else {
            self.ccb_put(i);
            return Err(Errno::ENOMEM);
        };
        let mut sqe = NvmeSqe::zeroed();
        sqe.opcode = NVM_ADMIN_IDENTIFY;
        sqe.cdw10 = 1u32.to_le();

        let r = self.poll_cmd(Which::Admin, i, &sqe, Some(mem), NVME_TIMO_IDENT);
        self.ccb_put(i);
        let mem = match r {
            Ok((0, Some(mem))) => mem,
            Ok(_) => return Err(Errno::EIO),
            Err(e) => return Err(e),
        };

        let page = IdPage::from_dma(&mem);
        let identify = page.ctrl();
        let mut sn = [0u8; 41];
        let mut mn = [0u8; 81];
        let mut fr = [0u8; 17];
        scsi_strvis(&mut sn, &identify.sn);
        scsi_strvis(&mut mn, &identify.mn);
        scsi_strvis(&mut fr, &identify.fr);
        printf(format_args!(
            "{}: {}, firmware {}, serial {}\n",
            self.xname(),
            Str(&mn),
            Str(&fr),
            Str(&sn)
        ));

        let (mdts, max_prpl) = if identify.mdts > 0 {
            let mdts = nvme_mdts(identify.mdts, mpsmin);
            (mdts, mdts / self.mps)
        } else {
            (MAXPHYS, MAXPHYS / self.mps)
        };

        let mut nn = u32::from_le(identify.nn);
        // At least one Apple NVMe device presents a second, bogus disk that is
        // inaccessible, so cap targets at 1.
        //
        // sd1 at scsibus1 targ 2 lun 0: <NVMe, APPLE SSD AP0512, 16.1> [..]
        // sd1: 0MB, 4096 bytes/sector, 2 sectors
        if nn > 1 && mn.starts_with(b"APPLE") {
            nn = 1;
        }

        if self
            .ident
            .set(Ident {
                ctrl: page,
                mdts,
                nn,
            })
            .is_err()
        {
            kpanic(format_args!("{}: identified twice", self.xname()));
        }
        Ok((mdts, max_prpl))
    }

    /// `nvme_q_create(sc, q)`: the I/O completion queue, then its submission queue, created
    /// on the controller.
    fn q_create(&self) -> Result<(), Errno> {
        let (id, entries, cq, sq) = {
            let g = self.st.lock();
            let Some(q) = g.io.as_ref() else {
                return Err(Errno::ENXIO);
            };
            (q.id, q.entries, q.cq.seg().addr, q.sq.seg().addr)
        };
        let Some(i) = self.io_get(0) else {
            return Err(Errno::ENOMEM);
        };
        let qsize = (entries - 1) as u16;

        let mut sqe = NvmeSqe::zeroed();
        let q = sqe.as_q_mut();
        q.opcode = NVM_ADMIN_ADD_IOCQ;
        q.prp1 = cq.to_le();
        q.qsize = qsize.to_le();
        q.qid = id.to_le();
        q.qflags = NVM_SQE_CQ_IEN | NVM_SQE_Q_PC;
        let mut rv = self.poll_ok(i, &sqe, NVME_TIMO_QOP);

        if rv.is_ok() {
            let mut sqe = NvmeSqe::zeroed();
            let q = sqe.as_q_mut();
            q.opcode = NVM_ADMIN_ADD_IOSQ;
            q.prp1 = sq.to_le();
            q.qsize = qsize.to_le();
            q.qid = id.to_le();
            q.cqid = id.to_le();
            q.qflags = NVM_SQE_Q_PC;
            rv = self.poll_ok(i, &sqe, NVME_TIMO_QOP);
        }

        self.io_put(i);
        rv
    }

    /// `nvme_q_delete(sc, q)`: the I/O submission queue, then its completion queue, deleted
    /// on the controller, then freed (and `sc_q` cleared, 73).
    fn q_delete(&self) -> Result<(), Errno> {
        let id = {
            let g = self.st.lock();
            let Some(q) = g.io.as_ref() else {
                return Err(Errno::ENXIO);
            };
            q.id
        };
        let Some(i) = self.io_get(0) else {
            return Err(Errno::ENOMEM);
        };

        let mut sqe = NvmeSqe::zeroed();
        let q = sqe.as_q_mut();
        q.opcode = NVM_ADMIN_DEL_IOSQ;
        q.qid = id.to_le();
        let mut rv = self.poll_ok(i, &sqe, NVME_TIMO_QOP);

        if rv.is_ok() {
            let mut sqe = NvmeSqe::zeroed();
            let q = sqe.as_q_mut();
            q.opcode = NVM_ADMIN_DEL_IOCQ;
            q.qid = id.to_le();
            rv = self.poll_ok(i, &sqe, NVME_TIMO_QOP);
        }

        if rv.is_ok() {
            let q = self.st.lock().io.take();
            if let Some(q) = q {
                q.cq.sync(0, q.cq.len(), DmaSync::POSTREAD);
                q.sq.sync(0, q.sq.len(), DmaSync::POSTWRITE);
            }
        }

        self.io_put(i);
        rv
    }

    /// An admin command without data polled on slot `i`: `EIO` for a failure status.
    fn poll_ok(&self, i: usize, sqe: &NvmeSqe, ms: u32) -> Result<(), Errno> {
        match self.poll_cmd(Which::Admin, i, sqe, None, ms)? {
            (0, _) => Ok(()),
            _ => Err(Errno::EIO),
        }
    }

    /// `nvme_q_alloc(sc, NVME_IO_Q, 128, sc->sc_dstrd)` into `sc_q`.
    fn io_q_alloc(&self) -> Result<(), Errno> {
        let q = q_alloc(
            self.dmat,
            self.mps,
            NVME_IO_Q,
            NVME_QUEUE_ENTRIES,
            self.dstrd,
            self.sqe_size,
        )
        .ok_or(Errno::ENOMEM)?;
        self.st.lock().io = Some(q);
        Ok(())
    }

    /// `nvme_scsi_cmd(xs)`.
    fn scsi_cmd(&self, xs: XsBox) {
        match xs.cmd.opcode {
            READ_COMMAND | READ_10 | READ_12 | READ_16 => self.scsi_io(xs, SCSI_DATA_IN),
            WRITE_COMMAND | WRITE_10 | WRITE_12 | WRITE_16 => self.scsi_io(xs, SCSI_DATA_OUT),
            SYNCHRONIZE_CACHE => self.scsi_sync(xs),
            INQUIRY => self.scsi_inq(xs),
            READ_CAPACITY_16 => self.scsi_capacity16(xs),
            READ_CAPACITY => self.scsi_capacity(xs),
            TEST_UNIT_READY | PREVENT_ALLOW | START_STOP => {
                let mut xs = xs;
                xs.error = XS_NOERROR;
                scsi_done(xs);
            }
            _ => stuffup(xs),
        }
    }

    /// `nvme_scsi_io(xs, dir)`: the payload loaded and described by PRP entries (the
    /// slot's PRP list past two segments), the NVM read or write submitted, or polled with
    /// `SCSI_POLL`. The CDB's block count must describe the data length in the namespace's
    /// blocks (a stuffup otherwise; the C sends the CDB's count with `datalen`'s PRPs), and
    /// a transfer of no blocks and no data completes with nothing sent (the C sends
    /// `nlb` 0xffff, 65,536 blocks; docs/OPENBSD_BUGS.md 1317, the user's answer F3).
    fn scsi_io(&self, xs: XsBox, dir: i32) {
        if xs.flags & (SCSI_DATA_IN | SCSI_DATA_OUT) != dir {
            return stuffup(xs);
        }
        let (lba, blocks) = scsi_cmd_rw_decode(&xs.cmd);
        if blocks == 0 && xs.datalen == 0 {
            let mut xs = xs;
            xs.error = XS_NOERROR;
            return scsi_done(xs);
        }
        let target = usize::from(xs.link().target);
        let nsid = u32::from(xs.link().target);
        let poll = xs.flags & SCSI_POLL != 0;
        let timeout = xs.timeout.cast_unsigned();
        let isread = dir == SCSI_DATA_IN;
        let datalen = xs.datalen;

        let i = {
            let mut g = self.st.lock();
            let NvmeState {
                slots,
                prpls,
                max_prpl,
                io,
                ns,
                ..
            } = &mut *g;
            let i = self.index(xs.io, slots.len());
            let Some(q) = io.as_mut() else {
                drop(g);
                return stuffup(xs);
            };
            // The CDB's blocks in the namespace's format, against the data's length (1317).
            let bytes = ns
                .get(target)
                .and_then(Option::as_ref)
                .and_then(|p| 1u64.checked_shl(ns_lbads(p.ns())))
                .and_then(|bs| u64::from(blocks).checked_mul(bs));
            if bytes != Some(datalen as u64) {
                drop(g);
                return stuffup(xs);
            }
            let slot = &mut slots[i];
            let loaded = if datalen > 0 {
                let d = if isread {
                    Dir::FromDevice
                } else {
                    Dir::ToDevice
                };
                slot.map.load(xs, datalen, d)
            } else {
                slot.map.park(xs);
                Ok(())
            };
            if let Err((xs, _)) = loaded {
                drop(g);
                return stuffup(xs);
            }
            slot.map.sync(if isread {
                DmaSync::PREREAD
            } else {
                DmaSync::PREWRITE
            });

            let mut sqe = NvmeSqe::zeroed();
            let segs = slot.map.segs();
            let nsegs = segs.len();
            {
                let e = sqe.as_io_mut();
                e.opcode = if isread { NVM_CMD_READ } else { NVM_CMD_WRITE };
                e.nsid = nsid.to_le();
                e.entry.set_prp(0, segs.first().map_or(0, |s| s.addr));
                if nsegs == 2 {
                    e.entry.set_prp(1, segs[1].addr);
                } else if nsegs > 2 {
                    // The PRP list: the segments past the first, at the slot's stride.
                    let Some(p) = prpls.as_mut() else {
                        kpanic(format_args!("{}: no PRP list memory", self.xname()));
                    };
                    let off = i * *max_prpl * size_of::<u64>();
                    for (k, s) in segs[1..].iter().enumerate() {
                        p.write(off + k * size_of::<u64>(), s.addr.to_le());
                    }
                    p.sync(off, size_of::<u64>() * (nsegs - 1), DmaSync::PREWRITE);
                    e.entry.set_prp(1, p.seg().addr + off as u64);
                }
                e.slba = lba.to_le();
                e.nlb = (blocks.wrapping_sub(1) as u16).to_le();
            }
            slot.nsegs = nsegs;
            slot.isread = isread;
            slot.cqe = None;
            slot.done = if poll { Done::Poll } else { Done::Io };
            q_submit(&self.regs, q, slot, i, &sqe);
            i
        };

        if poll {
            self.finish_polled(i, timeout);
        }
    }

    /// The end of a polled transfer: the poll, then `nvme_scsi_io_done`/`_sync_done`'s
    /// verdict, or a stuffup at the time-out (T1).
    fn finish_polled(&self, i: usize, ms: u32) {
        match self.wait(Which::Io, i, ms) {
            Waited::Done(flags, _, Some(mut xs)) => {
                xs_complete(&mut xs, flags);
                scsi_done(xs);
            }
            Waited::TimedOut(Some(xs)) => stuffup(xs),
            Waited::Done(_, _, None) | Waited::TimedOut(None) => {
                kpanic(format_args!(
                    "{}: polled slot {i} without its transfer",
                    self.xname()
                ));
            }
        }
    }

    /// `nvme_scsi_sync(xs)`: a flush of the namespace, submitted or polled.
    fn scsi_sync(&self, xs: XsBox) {
        let nsid = u32::from(xs.link().target);
        let poll = xs.flags & SCSI_POLL != 0;
        let timeout = xs.timeout.cast_unsigned();
        let i = {
            let mut g = self.st.lock();
            let NvmeState { slots, io, .. } = &mut *g;
            let i = self.index(xs.io, slots.len());
            let Some(q) = io.as_mut() else {
                drop(g);
                return stuffup(xs);
            };
            let slot = &mut slots[i];
            slot.map.park(xs);
            let mut sqe = NvmeSqe::zeroed();
            sqe.opcode = NVM_CMD_FLUSH;
            sqe.nsid = nsid.to_le();
            slot.nsegs = 0;
            slot.isread = false;
            slot.cqe = None;
            slot.done = if poll { Done::Poll } else { Done::Sync };
            q_submit(&self.regs, q, slot, i, &sqe);
            i
        };
        if poll {
            self.finish_polled(i, timeout);
        }
    }

    /// `nvme_scsi_inq(xs)`: standard INQUIRY data; no vital product data page.
    fn scsi_inq(&self, xs: XsBox) {
        let inq = *xs.cmd_as::<ScsiInquiry>();
        if inq.flags & SI_EVPD == 0 {
            return self.scsi_inquiry(xs);
        }
        // No vital product data page is answered (the C's empty switch on `pagecode`).
        stuffup(xs);
    }

    /// `nvme_scsi_inquiry(xs)`.
    fn scsi_inquiry(&self, mut xs: XsBox) {
        let Some(id) = self.ident.get() else {
            return stuffup(xs);
        };
        let c = id.ctrl.ctrl();
        let inq = nvme_inquiry_data(&c.mn, &c.fr);
        scsi_copy_internal_data(&mut xs, bytes_of(core::slice::from_ref(&inq)));
        xs.error = XS_NOERROR;
        scsi_done(xs);
    }

    /// The reply of READ CAPACITY for `xs`'s namespace, made under the state lock by `f`;
    /// `None` when the namespace was not probed.
    fn ns_reply<T>(&self, xs: &ScsiXfer, f: impl FnOnce(&NvmIdentifyNamespace) -> T) -> Option<T> {
        let g = self.st.lock();
        let ns = g.ns.get(usize::from(xs.link().target))?.as_ref()?;
        Some(f(ns.ns()))
    }

    /// `nvme_scsi_capacity16(xs)`.
    fn scsi_capacity16(&self, mut xs: XsBox) {
        if xs.cmdlen != size_of::<ScsiReadCapacity16>() {
            return stuffup(xs);
        }
        let Some(rcd) = self.ns_reply(&xs, nvme_read_cap_data_16) else {
            return stuffup(xs);
        };
        copy_reply(&mut xs, bytes_of(core::slice::from_ref(&rcd)));
        xs.error = XS_NOERROR;
        scsi_done(xs);
    }

    /// `nvme_scsi_capacity(xs)`.
    fn scsi_capacity(&self, mut xs: XsBox) {
        if xs.cmdlen != size_of::<ScsiReadCapacity>() {
            return stuffup(xs);
        }
        let Some(rcd) = self.ns_reply(&xs, nvme_read_cap_data) else {
            return stuffup(xs);
        };
        copy_reply(&mut xs, bytes_of(core::slice::from_ref(&rcd)));
        xs.error = XS_NOERROR;
        scsi_done(xs);
    }

    /// `nvme_scsi_probe(link)`: namespace `link->target` identified; kept when it has a
    /// size, `ENXIO` otherwise.
    fn scsi_probe(&self, link: &ScsiLink) -> Result<(), Errno> {
        let Some(i) = self.io_get(0) else {
            return Err(Errno::ENOMEM);
        };
        let Some(mem) = dmamem_alloc(self.dmat, self.mps, NVME_IDENTIFY_SIZE) else {
            self.io_put(i);
            return Err(Errno::ENOMEM);
        };

        let mut sqe = NvmeSqe::zeroed();
        sqe.opcode = NVM_ADMIN_IDENTIFY;
        sqe.nsid = u32::from(link.target).to_le();
        sqe.cdw10 = 0u32.to_le();

        let r = self.poll_cmd(Which::Admin, i, &sqe, Some(mem), NVME_TIMO_IDENT);
        self.io_put(i);
        let Ok((0, Some(mem))) = r else {
            return Err(Errno::EIO);
        };

        let page = IdPage::from_dma(&mem);
        let ns = page.ns();
        // Commit namespace if it has a size greater than zero; don't attach it otherwise.
        if nvme_scsi_size(ns) == 0 {
            return Err(Errno::ENXIO);
        }
        let mut g = self.st.lock();
        let Some(e) = g.ns.get_mut(usize::from(link.target)) else {
            return Err(Errno::ENXIO);
        };
        let old = e.replace(page);
        drop(g);
        drop(old);
        Ok(())
    }

    /// `nvme_scsi_free(link)`: the namespace's identify page forgotten.
    fn scsi_free(&self, link: &ScsiLink) {
        let old = {
            let mut g = self.st.lock();
            g.ns.get_mut(usize::from(link.target))
                .and_then(Option::take)
        };
        drop(old);
    }

    /// `nvme_passthrough_cmd(sc, pt, dv_unit, nsid)`: an identify, log page or self-test
    /// command from userland, its data copied out when it succeeded, then its status (at
    /// most `struct nvme_pt_status`'s 20 bytes, 1309); `ENOTTY` for any other opcode.
    fn passthrough(&self, pt: &NvmePtCmd, dv_unit: i32, nsid: i32) -> Result<(), Errno> {
        let Some(i) = self.io_get(0) else {
            return Err(Errno::ENOMEM);
        };
        let rv = self.passthrough_slot(i, pt, dv_unit, nsid);
        self.io_put(i);
        rv
    }

    /// `nvme_passthrough_cmd` on slot `i`.
    fn passthrough_slot(
        &self,
        i: usize,
        pt: &NvmePtCmd,
        dv_unit: i32,
        nsid: i32,
    ) -> Result<(), Errno> {
        let mut sqe = NvmeSqe::zeroed();
        sqe.opcode = pt.pt_opcode;
        sqe.nsid = pt.pt_nsid.to_le();
        sqe.cdw10 = pt.pt_cdw10.to_le();
        sqe.cdw11 = pt.pt_cdw11.to_le();
        sqe.cdw12 = pt.pt_cdw12.to_le();
        sqe.cdw13 = pt.pt_cdw13.to_le();
        sqe.cdw14 = pt.pt_cdw14.to_le();
        sqe.cdw15 = pt.pt_cdw15.to_le();

        match pt.pt_opcode {
            NVM_ADMIN_IDENTIFY | NVM_ADMIN_GET_LOG_PG | NVM_ADMIN_SELFTEST => {}
            _ => return Err(Errno::ENOTTY),
        }

        // The controller transfers the command's own length, not `pt_databuflen`: the
        // buffer is the larger of the two, described whole, PRP1 and PRP2 or the slot's PRP
        // list (by `poll_cmd`), and neither may pass the transfer limit; only
        // `pt_databuflen` bytes are copied out (the C allocates `pt_databuflen` and
        // describes it with PRP1 alone, a zero-length buffer as bus address 0;
        // docs/OPENBSD_BUGS.md 1310, the user's answer F2).
        let len = pt.pt_databuflen as usize;
        let xfer = nvme_pt_xfer_len(pt);
        let mdts = self.mdts();
        if len > mdts || xfer > mdts as u64 {
            return Err(Errno::EINVAL);
        }
        let size = len.max(xfer as usize);
        let mem = if size > 0 {
            Some(dmamem_alloc(self.dmat, self.mps, size).ok_or(Errno::ENOMEM)?)
        } else {
            None
        };

        let (flags, mem) = self.poll_cmd(Which::Admin, i, &sqe, mem, NVME_TIMO_PT)?;

        if let Some(mem) = &mem
            && flags == 0
            && len > 0
        {
            let mut chunk = [0u8; PT_CHUNK];
            let mut off = 0;
            while off < len {
                let n = (len - off).min(PT_CHUNK);
                mem.copy_out(off, &mut chunk[..n]);
                UserPtr::<u8>::new(pt.pt_databuf + off).copyout_slice(&chunk[..n])?;
                off += n;
            }
        }

        if pt.pt_statuslen > 0 {
            let pt_status = NvmePtStatus {
                ps_dv_unit: dv_unit,
                ps_nsid: nsid,
                ps_flags: i32::from(flags),
                ps_cc: self.regs.read4(NVME_CC),
                ps_csts: self.regs.read4(NVME_CSTS),
            };
            let bytes = bytes_of(core::slice::from_ref(&pt_status));
            let n = bytes.len().min(pt.pt_statuslen as usize);
            UserPtr::<u8>::new(pt.pt_status).copyout_slice(&bytes[..n])?;
        }
        Ok(())
    }

    /// `nvme_scsi_ioctl(link, cmd, addr, flag)`: the passthrough on the link's namespace
    /// (its identifier filled in when the command names none), under `sc_lock`. The
    /// descriptor must be open for writing (`EPERM` otherwise, as `SCIOCCOMMAND`'s
    /// commands that are not read-safe, scsi_ioctl.c:318-321; the C asks nothing,
    /// docs/OPENBSD_BUGS.md 1315, the user's answer F1).
    fn scsi_ioctl(
        &self,
        link: &ScsiLink,
        cmd: u64,
        addr: &mut [u8],
        flag: i32,
    ) -> Result<(), Errno> {
        if cmd != NVME_PASSTHROUGH_CMD {
            return Err(Errno::ENOTTY);
        }
        if flag & FWRITE == 0 {
            return Err(Errno::EPERM);
        }
        let Some(mut pt) = pod::at::<NvmePtCmd>(addr, 0) else {
            return Err(Errno::EINVAL);
        };
        // The C's `(pt_cdw10 & 0xff) == 0`: no CNS, the namespace is the link's.
        if pt.pt_cdw10.trailing_zeros() >= 8 {
            pt.pt_nsid = u32::from(link.target);
            let _ = pod::put(addr, 0, &pt);
        }

        let _w = self.lock.write();
        self.passthrough(&pt, self.unit, i32::from(link.target))
    }

    /// `nvme_shutdown(sc)`: interrupts masked, the I/O queue deleted, a normal shutdown
    /// asked for and waited for (4 s); the controller disabled when either fails.
    fn shutdown(&self) {
        self.regs.write4(NVME_INTMC, 0);

        if self.q_delete().is_err() {
            printf(format_args!(
                "{}: unable to delete q, disabling\n",
                self.xname()
            ));
            let _ = self.disable();
            return;
        }

        let cc = self.regs.read4(NVME_CC);
        let cc = (cc & !NVME_CC_SHN_MASK) | nvme_cc_shn(NVME_CC_SHN_NORMAL);
        self.regs.write4(NVME_CC, cc);

        for _ in 0..4000 {
            Regs::barrier();
            let csts = self.regs.read4(NVME_CSTS);
            if csts & NVME_CSTS_SHST_MASK == NVME_CSTS_SHST_DONE {
                return;
            }
            delay(1000);
        }

        printf(format_args!(
            "{}: unable to shutdown, disabling\n",
            self.xname()
        ));
        let _ = self.disable();
    }

    /// `nvme_resume(sc)`: the controller disabled, the admin queue reset, enabled again, a
    /// new I/O queue made and created, interrupts unmasked.
    fn resume(&self) -> Result<(), Errno> {
        if self.disable().is_err() {
            printf(format_args!(
                "{}: unable to disable controller\n",
                self.xname()
            ));
            return Err(Errno::EIO);
        }

        if self.q_reset_admin().is_err() {
            printf(format_args!(
                "{}: unable to reset admin queue\n",
                self.xname()
            ));
            return Err(Errno::EIO);
        }

        if self.enable().is_err() {
            printf(format_args!(
                "{}: unable to enable controller\n",
                self.xname()
            ));
            return Err(Errno::EIO);
        }

        if self.io_q_alloc().is_err() {
            printf(format_args!("{}: unable to allocate io q\n", self.xname()));
            let _ = self.disable();
            return Err(Errno::EIO);
        }

        if self.q_create().is_err() {
            printf(format_args!("{}: unable to create io q\n", self.xname()));
            self.unwind(false);
            return Err(Errno::EIO);
        }

        self.regs.write4(NVME_INTMC, 1);
        Ok(())
    }

    /// `nvme_q_reset(sc, sc->sc_admin_q)`: both rings zeroed, the positions and the phase
    /// back at the start.
    fn q_reset_admin(&self) -> Result<(), Errno> {
        let mut g = self.st.lock();
        let Some(q) = g.admin.as_mut() else {
            return Err(Errno::ENXIO);
        };
        let (sl, cl) = (q.sq.len(), q.cq.len());
        q.sq.zero(0, sl);
        q.cq.zero(0, cl);
        q.sq_tail = 0;
        q.cq_head = 0;
        q.cq_phase = NVME_CQE_PHASE;
        q.sq.sync(0, sl, DmaSync::PREWRITE);
        q.cq.sync(0, cl, DmaSync::PREREAD);
        Ok(())
    }

    /// `nvme_bioctl_sdname(sc, target)`: the name of the sd(4) on namespace `target`, unless
    /// the link or the disk is going or the registers read as all ones.
    fn bioctl_sdname(&self, target: u32) -> Option<[u8; 16]> {
        let bus = self.scsibus.get()?;
        let link = scsi_get_link(bus, i32::try_from(target).ok()?, 0)?;
        if link.state_isset(SDEV_S_DYING) {
            return None;
        }
        let sd = link.dev()?;
        if sd
            .softc()
            .downcast_ref::<SdSoftc>()
            .is_none_or(|s| s.isset(SDF_DYING))
        {
            return None;
        }
        if self.regs.read4(NVME_VS) == 0xffff_ffff {
            return None;
        }
        Some(*sd.xname_bytes())
    }

    /// `nvme_bioctl_inq(sc, bi)`: BIOCINQ: the namespaces up to the last configured one, the
    /// controller's identity, limits and state as five messages.
    fn bioctl_inq(&self, dev: &DevRef, bi: &mut BiocInq) {
        // Don't tell bioctl about namespaces > last configured namespace.
        let nn = {
            let g = self.st.lock();
            let top = (self.nn() as usize).min(g.ns.len().saturating_sub(1));
            (1..=top).rev().find(|&n| g.ns[n].is_some()).unwrap_or(0)
        };
        bi.bi_novol = nn as i32;
        bi.bi_nodisk = nn as i32;
        strlcpy(&mut bi.bi_dev, dev.xname().as_bytes());

        let bs = &mut bi.bi_bio.bio_status;
        bio_status_init(bs, dev);
        bs.bs_status = BIO_STATUS_SUCCESS;

        let Some(id) = self.ident.get() else {
            return;
        };
        let idctrl = id.ctrl.ctrl();
        let mut sn = [0u8; 41];
        let mut mn = [0u8; 81];
        let mut fr = [0u8; 17];
        scsi_strvis(&mut sn, &idctrl.sn);
        scsi_strvis(&mut mn, &idctrl.mn);
        scsi_strvis(&mut fr, &idctrl.fr);

        nvme_bio_status(bs, format_args!("{}, {}, {}", Str(&mn), Str(&fr), Str(&sn)));
        let flag = |set: bool, s: &'static str| if set { s } else { "" };
        nvme_bio_status(
            bs,
            format_args!(
                "Max i/o {} bytes{}{}{}, Sanitize 0x{}",
                id.mdts,
                flag(
                    idctrl.lpa & NVM_ID_CTRL_LPA_PE != 0,
                    ", Persistent Event Log"
                ),
                flag(
                    idctrl.fna & NVM_ID_CTRL_FNA_CRYPTOFORMAT != 0,
                    ", CryptoFormat"
                ),
                flag(
                    idctrl.vwc & NVM_ID_CTRL_VWC_PRESENT != 0,
                    ", Volatile Write Cache"
                ),
                Bitmask(
                    u64::from(u32::from_le(idctrl.sanicap)),
                    NVM_ID_CTRL_SANICAP_FMT
                )
            ),
        );

        if idctrl.ctratt != 0 {
            nvme_bio_status(
                bs,
                format_args!(
                    "Features 0x{}",
                    Bitmask(
                        u64::from(u32::from_le(idctrl.ctratt)),
                        NVM_ID_CTRL_CTRATT_FMT
                    )
                ),
            );
        }

        if idctrl.oacs != 0 || idctrl.oncs != 0 {
            nvme_bio_status(
                bs,
                format_args!(
                    "Admin commands 0x{}, NVM commands 0x{}",
                    Bitmask(u64::from(u16::from_le(idctrl.oacs)), NVM_ID_CTRL_OACS_FMT),
                    Bitmask(u64::from(u16::from_le(idctrl.oncs)), NVM_ID_CTRL_ONCS_FMT)
                ),
            );
        }

        let cc = self.regs.read4(NVME_CC);
        let csts = self.regs.read4(NVME_CSTS);
        let vs = self.regs.read4(NVME_VS);

        if vs == 0xffff_ffff {
            nvme_bio_status(bs, format_args!("Invalid PCIe register mapping"));
            return;
        }

        nvme_bio_status(
            bs,
            format_args!(
                "NVMe {}.{}{}{}{}abled, {}Ready{}{}{}{}",
                nvme_vs_mjr(vs),
                nvme_vs_mnr(vs),
                flag(
                    nvme_cc_css_r(cc) == NVME_CC_CSS_NVM,
                    ", NVM I/O command set"
                ),
                flag(nvme_cc_css_r(cc) == 0x7, ", Admin command set only"),
                if cc & NVME_CC_EN != 0 { ", En" } else { "Dis" },
                flag(csts & NVME_CSTS_RDY == 0, "Not "),
                flag(csts & NVME_CSTS_CFS != 0, ", Fatal Error, "),
                flag(nvme_cc_shn_r(cc) == NVME_CC_SHN_NORMAL, ", Normal shutdown"),
                flag(nvme_cc_shn_r(cc) == NVME_CC_SHN_ABRUPT, ", Abrupt shutdown"),
                flag(csts & NVME_CSTS_SHST_DONE != 0, " complete")
            ),
        );
    }

    /// `nvme_bioctl_vol(sc, bv)`: BIOCVOL: namespace `bv_volid + 1` as a volume.
    fn bioctl_vol(&self, bv: &mut BiocVol) {
        let target = bv.bv_volid.wrapping_add(1);
        if target as u32 > self.nn() {
            bv.bv_status = BIOC_SVINVALID;
            return;
        }

        bv.bv_level = i32::from(b'c');
        bv.bv_nodisk = 1;

        let size = {
            let g = self.st.lock();
            let Some(idns) = g.ns.get(target as usize).and_then(Option::as_ref) else {
                bv.bv_status = BIOC_SVINVALID;
                return;
            };
            let idns = idns.ns();
            let lbaf = nvme_ns_lbaf(idns, 16);
            nvme_scsi_size(idns)
                .checked_shl(nvme_ns_lbads(idns, lbaf))
                .unwrap_or(0)
        };
        bv.bv_size = size;

        match self.bioctl_sdname(target as u32) {
            Some(sd) => {
                strlcpy(&mut bv.bv_dev, &sd);
                bv.bv_status = BIOC_SVONLINE;
            }
            None => bv.bv_status = BIOC_SVOFFLINE,
        }
    }

    /// `nvme_bioctl_disk(sc, bd)`: BIOCDISK: namespace `bd_volid + 1` as a disk, its formats,
    /// features and protection as messages; `EINVAL` past the namespaces.
    fn bioctl_disk(&self, bd: &mut BiocDisk) -> Result<(), Errno> {
        let target = bd.bd_volid.wrapping_add(1);
        if target as u32 > self.nn() {
            return Err(Errno::EINVAL);
        }
        bd.bd_channel = self.scsibus.get().map_or(0, |b| b.unit() as u16);
        bd.bd_target = target as u16;
        bd.bd_lun = 0;
        snprintf(
            &mut bd.bd_procdev,
            format_args!("Namespace {}", target as u32),
        );

        let bs = &mut bd.bd_bio.bio_status;
        bs.bs_status = BIO_STATUS_SUCCESS;
        snprintf(
            &mut bs.bs_controller,
            format_args!("{:11}", bd.bd_diskid as u32),
        );

        let g = self.st.lock();
        let Some(page) = g.ns.get(target as usize).and_then(Option::as_ref) else {
            drop(g);
            bd.bd_status = BIOC_SDUNUSED;
            return Ok(());
        };
        let idns = page.ns();
        let report = nvme_disk_report(idns, &mut bd.bd_serial);
        let lbaf = nvme_ns_lbaf(idns, idns.lbaf.len());
        bd.bd_size = u64::from_le(idns.nsze)
            .checked_shl(nvme_ns_lbads(idns, lbaf))
            .unwrap_or(0);
        drop(g);

        let bs = &mut bd.bd_bio.bio_status;
        nvme_bio_status(bs, format_args!("Formats {}", Str(&report.formats)));
        if report.nsfeat != 0 {
            nvme_bio_status(
                bs,
                format_args!(
                    "Features 0x{}",
                    Bitmask(u64::from(report.nsfeat), NVME_ID_NS_NSFEAT_FMT)
                ),
            );
        }
        if let Some(msg) = &report.protection {
            nvme_bio_status(bs, format_args!("{}", Str(msg)));
        }

        bd.bd_status = if self.bioctl_sdname(target as u32).is_none() {
            BIOC_SDOFFLINE
        } else {
            BIOC_SDONLINE
        };
        Ok(())
    }

    /// `nvme_bioctl(self, cmd, data)`: bio(4)'s commands under `sc_lock`; the passthrough's
    /// arm is unreachable through bioioctl, which answers `ENOTTY` before it (kept as the C).
    pub fn bioctl(&self, dev: &DevRef, cmd: u64, data: &mut [u8]) -> Result<(), Errno> {
        let _w = self.lock.write();
        match cmd {
            BIOCINQ => {
                let mut bi = pod::at::<BiocInq>(data, 0).ok_or(Errno::EINVAL)?;
                self.bioctl_inq(dev, &mut bi);
                let _ = pod::put(data, 0, &bi);
                Ok(())
            }
            BIOCVOL => {
                let mut bv = pod::at::<BiocVol>(data, 0).ok_or(Errno::EINVAL)?;
                self.bioctl_vol(&mut bv);
                let _ = pod::put(data, 0, &bv);
                Ok(())
            }
            BIOCDISK => {
                let mut bd = pod::at::<BiocDisk>(data, 0).ok_or(Errno::EINVAL)?;
                let r = self.bioctl_disk(&mut bd);
                let _ = pod::put(data, 0, &bd);
                r
            }
            NVME_PASSTHROUGH_CMD => {
                let pt = pod::at::<NvmePtCmd>(data, 0).ok_or(Errno::EINVAL)?;
                self.passthrough(&pt, self.unit, -1)
            }
            _ => {
                printf(format_args!("nvme_bioctl() Unknown command ({cmd})\n"));
                Err(Errno::ENOTTY)
            }
        }
    }

    /// `nvme_refresh_sensors(sc)`'s body: the SMART / Health log page read into the
    /// temperature, spare and wear sensors; all three unknown when it cannot be.
    fn refresh_sensors(&self) {
        let ok = self.read_health();
        if !ok {
            self.temp_sensor.status.set(SENSOR_S_UNKNOWN);
            self.usage_sensor.status.set(SENSOR_S_UNKNOWN);
            self.spare_sensor.status.set(SENSOR_S_UNKNOWN);
        }
    }

    /// The log page read and the sensors set; whether it worked.
    fn read_health(&self) -> bool {
        let Some(i) = self.io_get(SCSI_NOSLEEP) else {
            return false;
        };
        let ok = self.read_health_slot(i);
        self.io_put(i);
        ok
    }

    /// The log page on slot `i`.
    fn read_health_slot(&self, i: usize) -> bool {
        let Some(mem) = dmamem_alloc(self.dmat, self.mps, size_of::<NvmSmartHealth>()) else {
            return false;
        };
        let dwlen = (size_of::<NvmSmartHealth>() >> 2) as u32 - 1;
        let mut sqe = NvmeSqe::zeroed();
        sqe.opcode = NVM_ADMIN_GET_LOG_PG;
        sqe.nsid = 0xffff_ffffu32.to_le();
        sqe.cdw10 = (dwlen << 16 | NVM_LOG_PAGE_SMART_HEALTH).to_le();

        let Ok((0, Some(mem))) =
            self.poll_cmd(Which::Admin, i, &sqe, Some(mem), NVME_TIMO_LOG_PAGE)
        else {
            return false;
        };
        let health: NvmSmartHealth = mem.read(0);
        let cw = health.critical_warning;

        self.temp_sensor
            .status
            .set(if cw & NVM_HEALTH_CW_TEMP != 0 {
                SENSOR_S_CRIT
            } else {
                SENSOR_S_OK
            });
        let temp = i64::from(u16::from_le(health.temperature));
        self.temp_sensor.value.set((temp * 1_000_000) + 150_000);

        self.spare_sensor
            .status
            .set(if cw & NVM_HEALTH_CW_SPARE != 0 {
                SENSOR_S_CRIT
            } else {
                SENSOR_S_OK
            });
        self.spare_sensor
            .value
            .set(i64::from(health.avail_spare) * 1000);

        self.usage_sensor.status.set(SENSOR_S_OK);
        self.usage_sensor
            .value
            .set(i64::from(health.percent_used) * 1000);
        true
    }
}

/// The bio(4) strings of a namespace (`nvme_bioctl_disk`): its formats, its features, its
/// data protection.
struct DiskReport {
    /// The `"Formats %s"` list.
    formats: [u8; BIO_MSG_LEN],
    /// `nsfeat`.
    nsfeat: u8,
    /// The data protection message, when `dps` is set.
    protection: Option<[u8; BIO_MSG_LEN]>,
}

/// `nvme_bioctl_disk`'s strings of `idns`, and its serial (the NGUID, else the EUI-64, as
/// hexadecimal words) written into `serial`.
fn nvme_disk_report(idns: &NvmIdentifyNamespace, serial: &mut [u8; 32]) -> DiskReport {
    const RPDESC: [&str; 4] = [" (Best)", " (Better)", " (Good)", " (Degraded)"];
    const PROTECTION: [&str; 4] = ["not enabled", "Type 1", "Type 2", "Type 3"];

    if idns.nguid != [0u8; 16] {
        let mut w = [0u8; 8];
        w.copy_from_slice(&idns.nguid[..8]);
        let id1 = u64::from_ne_bytes(w);
        w.copy_from_slice(&idns.nguid[8..]);
        let id2 = u64::from_ne_bytes(w);
        snprintf(serial, format_args!("{id1:08x}{id2:08x}"));
    } else if idns.eui64 != [0u8; 8] {
        let id1 = u64::from_ne_bytes(idns.eui64);
        snprintf(serial, format_args!("{id1:08x}"));
    }

    let lbaf = nvme_ns_lbaf(idns, idns.lbaf.len());
    let mut buf = [0u8; 32];
    let mut msg = [0u8; BIO_MSG_LEN];
    let strlen = |s: &[u8]| s.iter().position(|&c| c == 0).unwrap_or(s.len());
    // `i <= nlbaf`, at most the 16 formats there are (1314).
    for (i, f) in idns
        .lbaf
        .iter()
        .enumerate()
        .take(usize::from(idns.nlbaf) + 1)
    {
        if f.lbads == 0 {
            continue;
        }
        let n = snprintf(
            &mut buf,
            format_args!(
                "{}{}{}",
                if strlen(&msg) != 0 { ", " } else { "" },
                if i == lbaf { "*" } else { "" },
                1u64.checked_shl(u32::from(f.lbads)).unwrap_or(0) as u32
            ),
        );
        strlcat(&mut msg, &buf[..n.min(buf.len() - 1)]);
        let ms = u16::from_le(f.ms);
        if ms != 0 {
            let n = snprintf(&mut buf, format_args!("+{ms}"));
            strlcat(&mut msg, &buf[..n.min(buf.len() - 1)]);
        }
        // The relative performance is the field's two low bits (1316).
        strlcat(&mut msg, RPDESC[usize::from(f.rp & 0x3)].as_bytes());
    }

    let protection = (idns.dps != 0).then(|| {
        let dps = idns.dps;
        let mut p = [0u8; BIO_MSG_LEN];
        snprintf(
            &mut p,
            format_args!("Data Protection (0x{dps:02x}) Protection Data in "),
        );
        if dps & NVME_ID_NS_DPS_PIP != 0 {
            strlcat(&mut p, b"first");
        } else {
            strlcat(&mut p, b"last");
        }
        strlcat(&mut p, b"bytes of metadata, Protection ");
        match PROTECTION.get(usize::from(nvme_id_ns_dps_type(dps))) {
            Some(s) => strlcat(&mut p, s.as_bytes()),
            None => strlcat(&mut p, b"Type unknown"),
        };
        p
    });

    DiskReport {
        formats: msg,
        nsfeat: idns.nsfeat,
        protection,
    }
}

/// `nvme_bio_status(bs, fmt, ...)`: an informational message, not printed.
fn nvme_bio_status(bs: &mut BioStatus, args: core::fmt::Arguments<'_>) {
    bio_status(bs, false, BIO_MSG_INFO, args);
}

impl ScsiAdapter for NvmeAdapter {
    /// `nvme_scsi_cmd`.
    fn scsi_cmd(&self, xs: XsBox) {
        self.0.scsi_cmd(xs);
    }

    /// `nvme_minphys`: at most the controller's transfer limit.
    fn dev_minphys(&self, bp: &Buf, _link: &ScsiLink) -> bool {
        let mdts = self.0.mdts() as i64;
        if bp.bcount() > mdts {
            bp.set_bcount(mdts);
        }
        true
    }

    /// `nvme_scsi_probe`.
    fn dev_probe(&self, link: &ScsiLink) -> Result<(), Errno> {
        self.0.scsi_probe(link)
    }

    /// `nvme_scsi_free`.
    fn dev_free(&self, link: &ScsiLink) {
        self.0.scsi_free(link);
    }

    /// `nvme_scsi_ioctl`.
    fn ioctl(&self, link: &ScsiLink, cmd: u64, data: &mut [u8], flag: i32) -> Result<(), Errno> {
        self.0.scsi_ioctl(link, cmd, data, flag)
    }
}

impl IoSource for NvmePool {
    /// `nvme_ccb_get`.
    fn io_get(&self) -> Option<ScsiIo> {
        self.0.ccb_get().map(|i| ScsiIo(i + 1))
    }

    /// `nvme_ccb_put`.
    fn io_put(&self, io: ScsiIo) {
        match io.0.checked_sub(1) {
            Some(i) => self.0.ccb_put(i),
            None => kpanic(format_args!("{}: io 0 put back", self.0.xname())),
        }
    }
}

/// `nvme_intr(sc)`: the I/O queue's completions, then the admin queue's; 1 when there was
/// any. A controller whose queues do not exist (yet) answers 0 (1303).
pub fn nvme_intr(sc: &Nvme) -> i32 {
    let mut rv = 0;
    if sc.complete(Which::Io) {
        rv = 1;
    }
    if sc.complete(Which::Admin) {
        rv = 1;
    }
    rv
}

/// `nvme_intr_intx(sc)`: [`nvme_intr`] with the controller's interrupt masked around it.
pub fn nvme_intr_intx(sc: &Nvme) -> i32 {
    sc.regs.write4(NVME_INTMS, 1);
    let rv = nvme_intr(sc);
    sc.regs.write4(NVME_INTMC, 1);
    rv
}

/// `nvme_refresh_sensors(arg)`: the sensor task, its argument the core.
fn nvme_refresh_sensors(arg: &AnyArc) {
    match arg.downcast_ref::<Nvme>() {
        Some(sc) => sc.refresh_sensors(),
        None => kpanic(format_args!("nvme_refresh_sensors: not nvme's core")),
    }
}

/// `nvme_activate(sc, act)`: on power down the children first, then the controller shut
/// down; on resume the controller first, then the children.
pub fn nvme_activate(sc: &Nvme, dev: &DevRef, act: i32) -> Result<(), Errno> {
    match act {
        DVACT_POWERDOWN => {
            let rv = config_activate_children(dev, act);
            sc.shutdown();
            rv
        }
        DVACT_RESUME => {
            sc.resume()?;
            config_activate_children(dev, act)
        }
        _ => config_activate_children(dev, act),
    }
}

/// `nvme_attach(sc)`: what the front found (the registers, the function's DMA tag, the
/// submission entry size, 0 for the default), the core published into `core` once it
/// exists, and bio(4)'s entry for the front's softc. `Err(Some(regs))` when it failed before
/// the core existed (the front unmaps them), `Err(None)` after (the core is kept).
pub fn nvme_attach(
    dev: &DevRef,
    core: &OnceStatic<MArc<Nvme>>,
    regs: Regs,
    dmat: DmaRef,
    sqe_size: usize,
    bioctl: BioIoctlFn,
) -> Result<(), Option<Regs>> {
    let xname = dev.xname();

    let reg = regs.read4(NVME_VS);
    if reg == 0xffff_ffff {
        printf(format_args!("invalid mapping\n"));
        return Err(Some(regs));
    }

    printf(format_args!(
        "NVMe {}.{}\n",
        nvme_vs_mjr(reg),
        nvme_vs_mnr(reg)
    ));

    let cap = regs.read8(NVME_CAP);
    let dstrd = nvme_cap_dstrd(cap);
    let mpsmin = nvme_cap_mpsmin(cap);
    if mpsmin as usize > PAGE_SHIFT {
        printf(format_args!(
            "{xname}: NVMe minimum page size {} is greater than CPU page size {}\n",
            1u64 << mpsmin,
            1u64 << PAGE_SHIFT
        ));
        return Err(Some(regs));
    }
    let mpsmax = nvme_cap_mpsmax(cap);
    let mps = if (mpsmax as usize) < PAGE_SHIFT {
        1usize << mpsmax
    } else {
        1usize << PAGE_SHIFT
    };

    let rdy_to = nvme_cap_to(cap) as u32;
    let mdts = MAXPHYS;
    let max_prpl = mdts / mps;

    if nvme_disable(&regs, rdy_to).is_err() {
        printf(format_args!("{xname}: unable to disable controller\n"));
        return Err(Some(regs));
    }

    let Some(admin) = q_alloc(
        dmat,
        mps,
        NVME_ADMIN_Q,
        NVME_QUEUE_ENTRIES,
        dstrd,
        NVME_SQE_SIZE,
    ) else {
        printf(format_args!("{xname}: unable to allocate admin queue\n"));
        return Err(Some(regs));
    };

    let Some((slots, prpls)) = ccbs_alloc(dmat, mps, NVME_INITIAL_CCBS, mdts, max_prpl) else {
        printf(format_args!("{xname}: unable to allocate initial ccbs\n"));
        drop(admin);
        return Err(Some(regs));
    };

    let Some(ns) = MArray::new(M_DEVBUF, M_WAITOK, 0, |_| None::<IdPage>) else {
        kpanic(format_args!(
            "nvme_attach: allocation of the namespaces failed"
        ));
    };
    let st = NvmeState {
        slots,
        free: Some(0),
        prpls: Some(prpls),
        max_prpl,
        admin: Some(admin),
        io: None,
        ns,
        stray_said: false,
    };
    let Some(sc) = MArc::new(
        M_DEVBUF,
        M_WAITOK,
        Nvme {
            regs,
            dmat,
            xname: *dev.xname_bytes(),
            unit: dev.unit(),
            dstrd,
            mps,
            rdy_to,
            sqe_size: if sqe_size == 0 {
                NVME_SQE_SIZE
            } else {
                sqe_size
            },
            ident: OnceStatic::new(),
            st: Mutexed::new(IPL_BIO, st),
            lock: Rwlocked::new("nvme_lock", ()),
            pool: OnceStatic::new(),
            scsibus: OnceStatic::new(),
            sensordev: Ksensordev::new(),
            temp_sensor: Ksensor::new(),
            usage_sensor: Ksensor::new(),
            spare_sensor: Ksensor::new(),
            sensor_task: OnceStatic::new(),
        },
    ) else {
        kpanic(format_args!("nvme_attach: allocation of the softc failed"));
    };
    let Some(pool) = scsi_iopool_init(Some(Box::new(NvmePool(sc.clone()))), M_WAITOK) else {
        kpanic(format_args!(
            "nvme_attach: allocation of the io pool failed"
        ));
    };
    let _ = sc.pool.set(pool);
    if core.set(sc.clone()).is_err() {
        kpanic(format_args!("{xname}: attached twice"));
    }

    nvme_attach_core(dev, &sc, mpsmin, bioctl).map_err(|()| None)
}

/// `nvme_attach` from `nvme_enable` on, over the published core (U308: each failure
/// disables the controller before anything it knows of is freed).
fn nvme_attach_core(
    dev: &DevRef,
    sc: &MArc<Nvme>,
    mpsmin: u32,
    bioctl: BioIoctlFn,
) -> Result<(), ()> {
    let xname = sc.xname();
    if sc.enable().is_err() {
        printf(format_args!("{xname}: unable to enable controller\n"));
        sc.unwind(true);
        return Err(());
    }

    let Ok((mdts, max_prpl)) = sc.identify(mpsmin) else {
        printf(format_args!("{xname}: unable to identify controller\n"));
        sc.unwind(true);
        return Err(());
    };

    // We now know the real values of sc_mdts and sc_max_prpl.
    let Some((slots, prpls)) = ccbs_alloc(sc.dmat, sc.mps, NVME_CCBS, mdts, max_prpl) else {
        printf(format_args!("{xname}: unable to allocate ccbs\n"));
        sc.unwind(true);
        return Err(());
    };
    let old = {
        let mut g = sc.st.lock();
        let st = &mut *g;
        st.max_prpl = max_prpl;
        st.free = Some(0);
        (
            core::mem::replace(&mut st.slots, slots),
            st.prpls.replace(prpls),
        )
    };
    drop(old);

    if sc.io_q_alloc().is_err() {
        printf(format_args!("{xname}: unable to allocate io q\n"));
        sc.unwind(true);
        return Err(());
    }

    if sc.q_create().is_err() {
        printf(format_args!("{xname}: unable to create io q\n"));
        sc.unwind(true);
        return Err(());
    }

    sc.regs.write4(NVME_INTMC, 1);

    let nn = sc.nn();
    let buswidth = nvme_buswidth(nn);
    let Some(ns) = MArray::new(M_DEVBUF, M_WAITOK, nvme_ns_slots(buswidth), |_| {
        None::<IdPage>
    }) else {
        kpanic(format_args!(
            "nvme_attach: allocation of the namespaces failed"
        ));
    };
    let old = core::mem::replace(&mut sc.st.lock().ns, ns);
    drop(old);

    let saa = ScsibusAttachArgs {
        saa_adapter: LoanSlot::new(Some(Box::new(NvmeAdapter(sc.clone())))),
        saa_pool: Some(sc.pool().clone()),
        saa_wwpn: 0,
        saa_wwnn: 0,
        saa_quirks: 0,
        saa_flags: 0,
        saa_openings: NVME_OPENINGS,
        saa_adapter_target: 0,
        saa_adapter_buswidth: buswidth,
        saa_luns: 1,
    };

    sc.sensordev.xname.set(*dev.xname_bytes());

    sc.temp_sensor.r#type.set(SENSOR_TEMP);
    sc.temp_sensor.status.set(SENSOR_S_UNKNOWN);
    sensor_attach_pin(&sc.sensordev, project(sc.as_pin(), |c| &c.temp_sensor));

    let mut desc = [0u8; 32];
    sc.usage_sensor.r#type.set(SENSOR_PERCENT);
    sc.usage_sensor.status.set(SENSOR_S_UNKNOWN);
    strlcpy(&mut desc, b"endurance used");
    sc.usage_sensor.desc.set(desc);
    sensor_attach_pin(&sc.sensordev, project(sc.as_pin(), |c| &c.usage_sensor));

    let mut desc = [0u8; 32];
    sc.spare_sensor.r#type.set(SENSOR_PERCENT);
    sc.spare_sensor.status.set(SENSOR_S_UNKNOWN);
    strlcpy(&mut desc, b"available spare");
    sc.spare_sensor.desc.set(desc);
    sensor_attach_pin(&sc.sensordev, project(sc.as_pin(), |c| &c.spare_sensor));

    let Some(task) = sensor_task_register_shared(MArc::erase(sc.clone()), nvme_refresh_sensors, 60)
    else {
        sensor_detach(&sc.sensordev, &sc.temp_sensor);
        sensor_detach(&sc.sensordev, &sc.usage_sensor);
        sensor_detach(&sc.sensordev, &sc.spare_sensor);
        sc.unwind(true);
        return Err(());
    };
    let _ = sc.sensor_task.set(task);

    sensordev_install_pin(project(sc.as_pin(), |c| &c.sensordev));

    if let Some(bus) = config_found(dev, &Aux::Typed(&saa), Some(&scsiprint)) {
        let _ = sc.scsibus.set(bus);
    }
    if bio_register(dev, bioctl).is_err() {
        printf(format_args!("{xname}: unable to register bioctl\n"));
    }

    Ok(())
}

const _: () = {
    assert!(size_of::<NvmeCqe>() == 16 && size_of::<NvmeSqe>() == 64);
    assert!(size_of::<NvmIdentifyController>() == NVME_IDENTIFY_SIZE);
    assert!(size_of::<NvmIdentifyNamespace>() == NVME_IDENTIFY_SIZE);
    assert!(size_of::<NvmePtStatus>() == 20);
    assert!(PT_CHUNK <= 512);
    // `release_abandoned`'s set is one word.
    assert!(NVME_CCBS <= 64);
};
/* </CODE> */

/* <TESTS> */
#[cfg(test)]
mod tests {
    // Host tests of nvme(4): LZ's six (the size, READ CAPACITY, INQUIRY, the LBA format
    // index, the poll's flags, a long entry zeroed), the identify data's bounds (mdts, the
    // bus width, the block size, the bio(4) strings), then the driver over a scripted
    // controller (`FakeCtl`): the attach's commands and messages and each failure stage, the
    // io slots, reads of one, two and many segments with their PRP entries, a write, a
    // flush, a failed status, the poll's time-out and its late completion, stray
    // completions, the namespace probe, the passthrough, bio(4), the sensors, the INTx
    // mask, the power-down and the resume.

    use std::collections::BTreeMap;
    use std::string::String;
    use std::sync::{Mutex, MutexGuard, PoisonError};
    use std::vec::Vec;
    use std::{assert, assert_eq, vec};

    use super::*;
    use crate::dev::autoconf::config_rootfound;
    use crate::dev::bus_dma::FakeDmaTag;
    use crate::dev::device::{Bus, DV_DULL, Devclass, Driver, Match, Typed, UnitTable};
    use crate::dev::ic::nvmereg::{NVME_CQE_SC_INVALID_FIELD, NvmNamespaceFormat};
    use crate::dev::scsi::scsi_base::tests::link_with;
    use crate::dev::scsi::scsi_base::{scsi_xs_exec, scsi_xs_get, scsi_xs_put};
    use crate::dev::scsi::scsi_disk::ScsiRw10;
    use crate::dev::scsi::scsiconf::{Done as XsDone, LinkRef};
    use crate::dev::sensors::sensor_task_unregister;
    use crate::testutil;
    use sysdefs::file::fcntl::FREAD;

    /// The passthrough tests' user memory (`hal::arch::host::copy`'s ranges): the data at
    /// `0x3_b000`, the status at `0x3_b800`.
    const PT_DATA: usize = testutil::USER_BASE + 0x3_b000;
    const PT_STATUS: usize = testutil::USER_BASE + 0x3_b800;

    /// One queue as the controller sees it.
    #[derive(Clone, Copy, Default)]
    struct DevQ {
        /// The next entry it reads.
        head: u32,
        /// The tail the driver rang.
        tail: u32,
        /// The next completion it writes.
        cq_tail: u32,
        /// The phase of the completions it writes.
        phase: u16,
    }

    impl DevQ {
        fn new() -> Self {
            DevQ {
                phase: NVME_CQE_PHASE,
                ..DevQ::default()
            }
        }
    }

    /// The scripted controller's state.
    pub struct Ctl {
        regs: BTreeMap<usize, u32>,
        q: [DevQ; 2],
        /// Every entry read, with its queue.
        pub log: Vec<(u16, NvmeSqe)>,
        /// `CC.EN` never sets `CSTS.RDY`.
        no_ready: bool,
        /// `CC.EN` cleared never clears `CSTS.RDY`.
        stuck: bool,
        /// Commands of this queue and opcode answered with this status.
        fail: Option<(u16, u8, u16)>,
        /// Commands of this queue and opcode left unanswered.
        hold: Option<(u16, u8)>,
        /// The held commands' queue and identifier.
        held: Vec<(u16, u16)>,
        /// Answer the held commands at the next step.
        release: bool,
        /// Completions posted without a command: queue, identifier.
        inject: Vec<(u16, u16)>,
        /// The submission queue the injected completions name, when not their own.
        inject_sqid: Option<u16>,
        /// The identify controller page.
        ctrl: NvmIdentifyController,
        /// The namespaces' pages.
        ns: BTreeMap<u32, NvmIdentifyNamespace>,
        /// The SMART / Health page.
        health: NvmSmartHealth,
        /// `INTMS` and `INTMC` writes, in order.
        pub masks: Vec<(usize, u32)>,
    }

    /// A scripted NVMe controller: registers, and queues it serves when the driver reaps.
    pub struct FakeCtl(Mutex<Ctl>);

    fn padded<const N: usize>(s: &[u8]) -> [u8; N] {
        let mut a = [b' '; N];
        a[..s.len()].copy_from_slice(s);
        a
    }

    impl FakeCtl {
        /// QEMU's controller: NVMe 1.4, 4 KiB pages, mdts 5, one namespace of 0x1000 blocks of
        /// 512 bytes.
        pub fn make() -> &'static FakeCtl {
            let mut ctrl: NvmIdentifyController = zeroed();
            ctrl.mn = padded(b"QEMU NVMe Ctrl");
            ctrl.fr = padded(b"11.1");
            ctrl.sn = padded(b"deadbeef");
            ctrl.mdts = 5;
            ctrl.nn = 1u32.to_le();
            let mut ns = BTreeMap::new();
            ns.insert(1, ns_page(0x1000, 0x1000, 0, 9));
            let mut health: NvmSmartHealth = zeroed();
            health.temperature = 300u16.to_le();
            health.avail_spare = 100;
            health.percent_used = 3;
            let mut regs = BTreeMap::new();
            // CAP: 128 entries, 500 ms to ready, stride 4, pages 4 KiB to 4 KiB.
            regs.insert(NVME_CAP, 127 | (1 << 24));
            regs.insert(NVME_CAP + 4, 0);
            regs.insert(NVME_VS, 0x0001_0400);
            Box::leak(Box::new(FakeCtl(Mutex::new(Ctl {
                regs,
                q: [DevQ::new(); 2],
                log: Vec::new(),
                no_ready: false,
                stuck: false,
                fail: None,
                hold: None,
                held: Vec::new(),
                release: false,
                inject: Vec::new(),
                inject_sqid: None,
                ctrl,
                ns,
                health,
                masks: Vec::new(),
            }))))
        }

        /// The state, locked.
        pub fn ctl(&self) -> MutexGuard<'_, Ctl> {
            self.0.lock().unwrap_or_else(PoisonError::into_inner)
        }

        pub fn read4(&self, r: usize) -> u32 {
            self.ctl().regs.get(&r).copied().unwrap_or(0)
        }

        pub fn write4(&self, r: usize, v: u32) {
            let mut c = self.ctl();
            if r >= 0x1000 {
                // Doorbells: stride 4, the submission tail then the completion head per queue.
                let idx = (r - 0x1000) / 4;
                if idx % 2 == 0 && idx / 2 < 2 {
                    c.q[idx / 2].tail = v;
                }
                c.regs.insert(r, v);
                return;
            }
            match r {
                NVME_CC => {
                    let csts = c.regs.get(&NVME_CSTS).copied().unwrap_or(0);
                    let mut csts = csts;
                    if v & NVME_CC_EN != 0 {
                        if csts & NVME_CSTS_RDY == 0 {
                            c.q = [DevQ::new(); 2];
                        }
                        if !c.no_ready {
                            csts |= NVME_CSTS_RDY;
                        }
                    } else if !c.stuck {
                        csts &= !NVME_CSTS_RDY;
                    }
                    if v & NVME_CC_SHN_MASK == nvme_cc_shn(NVME_CC_SHN_NORMAL) {
                        csts |= NVME_CSTS_SHST_DONE;
                    }
                    c.regs.insert(NVME_CSTS, csts);
                }
                NVME_INTMS | NVME_INTMC => c.masks.push((r, v)),
                _ => {}
            }
            c.regs.insert(r, v);
        }

        /// The controller serves what the driver submitted: each new entry read and logged,
        /// answered by the script (identify pages, queue creation, the log page, I/O), and
        /// the held and injected completions posted.
        pub fn device_step(&self, st: &mut NvmeState) {
            let mut c = self.ctl();
            let c = &mut *c;
            let NvmeState {
                slots, admin, io, ..
            } = st;
            for qid in 0..2u16 {
                let qi = usize::from(qid);
                let q = if qid == 0 {
                    admin.as_mut()
                } else {
                    io.as_mut()
                };
                let Some(q) = q else { continue };
                while c.q[qi].head != c.q[qi].tail {
                    let head = c.q[qi].head;
                    let sqe: NvmeSqe = q.sq.read(head as usize * q.sqe_size);
                    c.q[qi].head = (head + 1) % q.entries;
                    c.log.push((qid, sqe));
                    let cid = u16::from_le(sqe.cid);
                    if c.hold == Some((qid, sqe.opcode)) {
                        c.held.push((qid, cid));
                        continue;
                    }
                    let mut sc = NVME_CQE_SC_SUCCESS;
                    if let Some((fq, op, s)) = c.fail
                        && fq == qid
                        && op == sqe.opcode
                    {
                        sc = s;
                    }
                    if sc == NVME_CQE_SC_SUCCESS && qid == 0 {
                        let buf = slots.get_mut(usize::from(cid)).and_then(|s| s.buf.as_mut());
                        let page: Option<Vec<u8>> = match sqe.opcode {
                            NVM_ADMIN_IDENTIFY if u32::from_le(sqe.cdw10) == 1 => {
                                Some(bytes_of(core::slice::from_ref(&c.ctrl)).to_vec())
                            }
                            NVM_ADMIN_IDENTIFY => Some(match c.ns.get(&u32::from_le(sqe.nsid)) {
                                Some(n) => bytes_of(core::slice::from_ref(n)).to_vec(),
                                None => vec![0u8; NVME_IDENTIFY_SIZE],
                            }),
                            NVM_ADMIN_GET_LOG_PG => {
                                Some(bytes_of(core::slice::from_ref(&c.health)).to_vec())
                            }
                            NVM_ADMIN_ADD_IOSQ | NVM_ADMIN_ADD_IOCQ => {
                                c.q[1] = DevQ::new();
                                None
                            }
                            _ => None,
                        };
                        if let (Some(page), Some(b)) = (page, buf) {
                            let n = b.len().min(page.len());
                            b.copy_in(0, &page[..n]);
                        }
                    }
                    post(q, &mut c.q[qi], cid, sc);
                }
            }
            if c.release {
                c.release = false;
                for (qid, cid) in core::mem::take(&mut c.held) {
                    let q = if qid == 0 {
                        admin.as_mut()
                    } else {
                        io.as_mut()
                    };
                    if let Some(q) = q {
                        post(q, &mut c.q[usize::from(qid)], cid, NVME_CQE_SC_SUCCESS);
                    }
                }
            }
            let sqid = c.inject_sqid;
            for (qid, cid) in core::mem::take(&mut c.inject) {
                let q = if qid == 0 {
                    admin.as_mut()
                } else {
                    io.as_mut()
                };
                if let Some(q) = q {
                    let dq = &mut c.q[usize::from(qid)];
                    post_as(q, dq, sqid.unwrap_or(q.id), cid, NVME_CQE_SC_SUCCESS);
                }
            }
        }
    }

    /// A completion of `cid` with status `sc` written at the controller's tail.
    fn post(q: &mut Queue, dq: &mut DevQ, cid: u16, sc: u16) {
        let sqid = q.id;
        post_as(q, dq, sqid, cid, sc);
    }

    /// `post`, the completion naming submission queue `sqid`.
    fn post_as(q: &mut Queue, dq: &mut DevQ, sqid: u16, cid: u16, sc: u16) {
        let cqe = NvmeCqe {
            cdw0: 0,
            _reserved: 0,
            sqhd: (dq.head as u16).to_le(),
            sqid: sqid.to_le(),
            cid: cid.to_le(),
            flags: (sc | dq.phase).to_le(),
        };
        q.cq.write(dq.cq_tail as usize * NVME_CQE_SIZE, cqe);
        dq.cq_tail += 1;
        if dq.cq_tail >= q.entries {
            dq.cq_tail = 0;
            dq.phase ^= NVME_CQE_PHASE;
        }
    }

    /// A namespace of `nsze` blocks (`ncap` allocatable) of `1 << lbads` bytes.
    fn ns_page(nsze: u64, ncap: u64, nsfeat: u8, lbads: u8) -> NvmIdentifyNamespace {
        let mut ns: NvmIdentifyNamespace = zeroed();
        ns.nsze = nsze.to_le();
        ns.ncap = ncap.to_le();
        ns.nsfeat = nsfeat;
        ns.lbaf[0].lbads = lbads;
        ns
    }

    /// The test root's bus: no arguments.
    struct RootBus;

    impl Bus for RootBus {
        type Args = ();
        const MISS: &'static str = "not nvme's tests' root";
    }

    /// The root the tests attach the core to: `nvme0`.
    struct RootDriver;

    static ROOT_UNITS: UnitTable = UnitTable::new();
    static ROOT: Typed<RootDriver> = Typed::NEW;

    impl Driver for RootDriver {
        const NAME: &'static [u8] = b"nvme";
        const CLASS: Devclass = DV_DULL;
        type Bus = RootBus;
        type Softc = ();
        fn units() -> &'static UnitTable {
            &ROOT_UNITS
        }
        fn softc(_id: &crate::dev::device::Ident<'_>) {}
        fn probe(_parent: Option<&DevRef>, _m: &Match, _args: &()) -> i32 {
            1
        }
        fn attach(_parent: Option<&DevRef>, _dev: &DevRef, _sc: &(), _args: &()) {}
    }

    /// bio(4)'s entry the tests register (the front's is the real one).
    fn test_bioctl(_dev: &DevRef, _cmd: u64, _data: &mut [u8]) -> Result<(), Errno> {
        Err(Errno::ENOTTY)
    }

    /// A machine with `nvme0` at its root, the memory lock held.
    struct Machine {
        ctl: &'static FakeCtl,
        dev: DevRef,
        core: &'static OnceStatic<MArc<Nvme>>,
        _mem: MutexGuard<'static, ()>,
    }

    impl Machine {
        /// The core the attach published.
        fn core(&self) -> &MArc<Nvme> {
            self.core.get().expect("a core")
        }

        /// A link (target 1, lun 0) on this controller and an io pool over its slots.
        fn link(&self) -> LinkRef {
            let core = self.core();
            link_with(
                NVME_OPENINGS,
                Some(Box::new(NvmePool(core.clone()))),
                Box::new(NvmeAdapter(core.clone())),
                b"nvme0",
                0,
            )
        }

        /// [`Machine::link`] with namespace 1 probed, as the scsibus does before sd(4)
        /// sends a transfer: its block size is what a READ or WRITE is checked against.
        fn io_link(&self) -> LinkRef {
            let link = self.link();
            NvmeAdapter(self.core().clone())
                .dev_probe(&link)
                .expect("namespace 1");
            link
        }

        /// The commands the controller read since `from`, but the sensors' log pages.
        fn cmds(&self, from: usize) -> Vec<(u16, NvmeSqe)> {
            self.ctl.ctl().log[from..]
                .iter()
                .filter(|(q, s)| !(*q == 0 && s.opcode == NVM_ADMIN_GET_LOG_PG))
                .copied()
                .collect()
        }
    }

    /// The machine before the attach, with `script` applied to the controller.
    fn machine(script: impl FnOnce(&mut Ctl)) -> Machine {
        let mem = crate::dev::autoconf::tests::setup_root(&ROOT);
        crate::dev::bio::bio_test_reset();
        crate::dev::sensors::sensors_test_reset();
        let Some(dev) = config_rootfound(b"nvme", &Aux::Typed(&())) else {
            panic!("nvme0");
        };
        let ctl = FakeCtl::make();
        script(&mut ctl.ctl());
        let core: &'static OnceStatic<MArc<Nvme>> = Box::leak(Box::new(OnceStatic::new()));
        Machine {
            ctl,
            dev,
            core,
            _mem: mem,
        }
    }

    /// `nvme_attach` on `m` with the controller's own entry size.
    fn attach_on(m: &Machine) -> Result<(), Option<Regs>> {
        let dmat: DmaRef = Box::leak(Box::new(FakeDmaTag::make()));
        let r = nvme_attach(&m.dev, m.core, Regs::Fake(m.ctl), dmat, 0, test_bioctl);
        // The refresh task is stopped (a run in flight ends first): the tests call it.
        if let Some(t) = m.core.get().and_then(|c| c.sensor_task.get()) {
            sensor_task_unregister(t);
        }
        r
    }

    /// An attached controller.
    fn attached() -> Machine {
        let m = machine(|_| {});
        assert!(attach_on(&m).is_ok(), "attached");
        m
    }

    #[test]
    fn size_is_capacity_only_when_thin_and_smaller() {
        for (nsze, ncap, nsfeat, want) in [
            (100, 50, 0, 100),
            (100, 50, NVME_ID_NS_NSFEAT_THIN_PROV, 50),
            (100, 200, NVME_ID_NS_NSFEAT_THIN_PROV, 100),
            (0, 0, NVME_ID_NS_NSFEAT_THIN_PROV, 0),
        ] {
            assert_eq!(nvme_scsi_size(&ns_page(nsze, ncap, nsfeat, 9)), want);
        }
    }

    #[test]
    fn read_capacity_replies() {
        let ns = ns_page(0x1000, 0x1000, 0, 9);
        let r = nvme_read_cap_data(&ns);
        assert_eq!(r.addr, [0, 0, 0x0f, 0xff]);
        assert_eq!(r.length, [0, 0, 2, 0]);
        let r = nvme_read_cap_data_16(&ns);
        assert_eq!(r.addr, [0, 0, 0, 0, 0, 0, 0x0f, 0xff]);
        assert_eq!(r.length, [0, 0, 2, 0]);
        assert_eq!(r.lowest_aligned, [0x80, 0]);
        // Past 2^32 blocks READ CAPACITY(10) says 0xffffffff; (16) the last block.
        let ns = ns_page(1 << 33, 1 << 33, 0, 12);
        assert_eq!(nvme_read_cap_data(&ns).addr, [0xff; 4]);
        assert_eq!(nvme_read_cap_data(&ns).length, [0, 0, 0x10, 0]);
        assert_eq!(
            nvme_read_cap_data_16(&ns).addr,
            [0, 0, 0, 1, 0xff, 0xff, 0xff, 0xff]
        );
    }

    #[test]
    fn inquiry_names_the_model_and_firmware() {
        let inq = nvme_inquiry_data(&padded(b"QEMU NVMe Ctrl"), &padded(b"11.1"));
        assert_eq!(inq.device, T_DIRECT);
        assert_eq!(inq.version, SCSI_REV_SPC4);
        assert_eq!(inq.response_format, SID_SCSI2_RESPONSE);
        assert_eq!(usize::from(inq.additional_length), SID_SCSI2_ALEN);
        assert!(inq.flags & SID_CmdQue != 0);
        assert_eq!(&inq.vendor, b"NVMe    ");
        assert_eq!(&inq.product, b"QEMU NVMe Ctrl  ");
        assert_eq!(&inq.revision, b"11.1");
    }

    #[test]
    fn formatted_lba_size_index() {
        let mut ns = ns_page(1, 1, 0, 9);
        ns.flbas = 0x21;
        ns.nlbaf = 3;
        assert_eq!(nvme_ns_lbaf(&ns, 16), 1);
        ns.nlbaf = 20;
        // The extended bits: (0x21 >> 1) & 0x3f = 0x10, | 1.
        assert_eq!(nvme_ns_lbaf(&ns, 16), 0x11);
        ns.lbaf[1].lbads = 12;
        assert_eq!(nvme_ns_lbads(&ns, 1), 12);
        assert_eq!(nvme_ns_lbads(&ns, 0x11), 0, "past the 16 formats (1314)");
    }

    #[test]
    fn the_transfer_limit_saturates() {
        for (mdts, mpsmin, want) in [
            (0, 12, MAXPHYS),
            (1, 12, 8192),
            (4, 12, 65536),
            (5, 12, NVME_MAXPHYS),
            (31, 12, NVME_MAXPHYS),
            (40, 12, NVME_MAXPHYS),
            (255, 15, NVME_MAXPHYS),
        ] {
            assert_eq!(nvme_mdts(mdts, mpsmin), want, "{mdts} {mpsmin}");
        }
    }

    #[test]
    fn the_bus_width_is_nn_plus_one_in_16_bits() {
        for (nn, want, slots) in [
            (0, 1, 1),
            (1, 2, 2),
            (0xfffe, 0xffff, 0xffff),
            (0xffff, 0, 8),
            (0x10000, 1, 1),
            (0x1ffff, 0, 8),
            (u32::MAX, 0, 8),
        ] {
            assert_eq!(nvme_buswidth(nn), want, "{nn}");
            assert_eq!(
                nvme_ns_slots(want),
                slots,
                "{nn}: the targets the scsibus probes"
            );
        }
    }

    #[test]
    fn a_bus_width_that_wraps_keeps_the_eight_targets_the_scsibus_probes() {
        // 1313: nn 0xffff gives the scsibus a width of 0, which it takes as 8; namespaces
        // 1 to 7 attach, as in the C.
        let m = machine(|c| {
            c.ctrl.nn = 0xffffu32.to_le();
            let page = *c.ns.get(&1).expect("namespace 1");
            c.ns.insert(7, page);
            c.ns.insert(8, page);
        });
        assert!(attach_on(&m).is_ok(), "attached");
        let core = m.core().clone();
        assert_eq!(core.st.lock().ns.len(), 8);
        let adapter = NvmeAdapter(core.clone());
        let bus = m.link().bus.clone();
        for target in [1u16, 7] {
            let link = ScsiLink::new(bus.clone(), target, 0);
            assert_eq!(adapter.dev_probe(&link), Ok(()), "namespace {target}");
        }
        let link = ScsiLink::new(bus, 8, 0);
        assert_eq!(
            adapter.dev_probe(&link),
            Err(Errno::ENXIO),
            "past the 8 targets"
        );
        assert!(core.st.lock().ns[7].is_some());
    }

    #[test]
    fn sqe_write_zeroes_a_long_slot() {
        let _m = machine(|_| {});
        let dmat: DmaRef = Box::leak(Box::new(FakeDmaTag::make()));
        let ctl = FakeCtl::make();
        let regs = Regs::Fake(ctl);
        let mut q = q_alloc(dmat, 4096, NVME_IO_Q, 4, 4, 128).expect("a queue");
        q.sq.copy_in(0, &[0xa5; 128]);
        let req = MapReq {
            size: 4096,
            nsegments: 1,
            maxsegsz: 4096,
            boundary: 4096,
            nowait: false,
            allocnow: true,
            dma64: true,
        };
        let mut slot = Slot {
            map: XsMap::create(dmat, &req).expect("a map"),
            state: SlotState::Held,
            done: Done::Io,
            cqe: None,
            buf: None,
            nsegs: 0,
            isread: false,
            next_free: None,
        };
        let mut sqe = NvmeSqe::zeroed();
        sqe.opcode = NVM_CMD_FLUSH;
        sqe.nsid = 7u32.to_le();
        q_submit(&regs, &mut q, &mut slot, 3, &sqe);
        let mut bytes = [0u8; 128];
        q.sq.copy_out(0, &mut bytes);
        assert_eq!(bytes[0], NVM_CMD_FLUSH);
        assert_eq!(&bytes[2..4], &3u16.to_le_bytes(), "the slot's identifier");
        assert_eq!(&bytes[4..8], &7u32.to_le_bytes());
        assert!(bytes[8..].iter().all(|&b| b == 0), "the 128 bytes zeroed");
        assert_eq!(q.sq_tail, 1);
        assert_eq!(slot.state, SlotState::Queued);
        assert_eq!(ctl.read4(nvme_sqtdbl(NVME_IO_Q, 4)), 1, "the tail rung");
        // The tail wraps at the queue's end.
        q.sq_tail = 3;
        q_submit(&regs, &mut q, &mut slot, 3, &sqe);
        assert_eq!(q.sq_tail, 0);
    }

    #[test]
    fn the_attach_identifies_and_creates_the_io_queue() {
        let m = machine(|_| {});
        let before =
            testutil::printf_count("nvme0: QEMU NVMe Ctrl, firmware 11.1, serial deadbeef\n");
        let nvme14 = testutil::printf_count("NVMe 1.4\n");
        assert!(attach_on(&m).is_ok(), "attached");
        assert_eq!(
            testutil::printf_count("nvme0: QEMU NVMe Ctrl, firmware 11.1, serial deadbeef\n"),
            before + 1
        );
        assert_eq!(testutil::printf_count("NVMe 1.4\n"), nvme14 + 1);
        let core = m.core();
        assert_eq!(core.mps, 4096);
        assert_eq!(core.rdy_to, 500);
        assert_eq!(core.sqe_size, 64);
        assert_eq!(core.mdts(), NVME_MAXPHYS, "1 << (5 + 12)");
        assert_eq!(core.nn(), 1);
        {
            let g = core.st.lock();
            assert_eq!(g.slots.len(), NVME_CCBS);
            assert_eq!(g.max_prpl, NVME_MAXPHYS / 4096);
            assert_eq!(g.ns.len(), 2, "nn + 1");
            assert!(g.admin.is_some() && g.io.is_some());
            assert!(g.slots.iter().all(|s| s.state == SlotState::Free));
        }
        let cmds = m.cmds(0);
        let ops: Vec<(u16, u8)> = cmds.iter().map(|(q, s)| (*q, s.opcode)).collect();
        assert_eq!(
            ops,
            [
                (0, NVM_ADMIN_IDENTIFY),
                (0, NVM_ADMIN_ADD_IOCQ),
                (0, NVM_ADMIN_ADD_IOSQ)
            ]
        );
        assert_eq!(u32::from_le(cmds[0].1.cdw10), 1);
        let mut add_cq = cmds[1].1;
        let q = *add_cq.as_q_mut();
        assert_eq!(u16::from_le(q.qid), NVME_IO_Q);
        assert_eq!(u16::from_le(q.qsize), 127);
        assert_eq!(q.qflags, NVM_SQE_CQ_IEN | NVM_SQE_Q_PC);
        let mut add_sq = cmds[2].1;
        let q = *add_sq.as_q_mut();
        assert_eq!(u16::from_le(q.cqid), NVME_IO_Q);
        assert_eq!(q.qflags, NVM_SQE_Q_PC);
        // Interrupts unmasked; CC as nvme_enable writes it.
        assert!(m.ctl.ctl().masks.contains(&(NVME_INTMC, 1)));
        let cc = m.ctl.read4(NVME_CC);
        assert_eq!(cc & NVME_CC_EN, NVME_CC_EN);
        assert_eq!(cc & NVME_CC_IOSQES_MASK, nvme_cc_iosqes(6));
        assert_eq!(cc & NVME_CC_IOCQES_MASK, nvme_cc_iocqes(4));
        assert_eq!(
            m.ctl.read4(NVME_AQA),
            nvme_aqa_acqs(128) | nvme_aqa_asqs(128)
        );
        assert!(core.sensor_task.is_set());
    }

    #[test]
    fn each_attach_failure_says_where_and_keeps_or_frees_as_it_must() {
        // Before the core: the registers come back.
        let m = machine(|c| {
            c.regs.insert(NVME_VS, 0xffff_ffff);
        });
        let n = testutil::printf_count("invalid mapping\n");
        assert!(matches!(attach_on(&m), Err(Some(_))));
        assert_eq!(testutil::printf_count("invalid mapping\n"), n + 1);
        assert!(!m.core.is_set());
        drop(m);

        let m = machine(|c| {
            c.regs.insert(NVME_CAP + 4, 1 << 16); // mpsmin 2^13
        });
        let n = testutil::printf_count(
            "nvme0: NVMe minimum page size 8192 is greater than CPU page size 4096\n",
        );
        assert!(matches!(attach_on(&m), Err(Some(_))));
        assert_eq!(
            testutil::printf_count(
                "nvme0: NVMe minimum page size 8192 is greater than CPU page size 4096\n"
            ),
            n + 1
        );
        drop(m);

        let m = machine(|c| {
            c.stuck = true;
            c.regs.insert(NVME_CC, NVME_CC_EN);
            c.regs.insert(NVME_CSTS, NVME_CSTS_RDY);
        });
        let n = testutil::printf_count("nvme0: unable to disable controller\n");
        assert!(matches!(attach_on(&m), Err(Some(_))));
        assert_eq!(
            testutil::printf_count("nvme0: unable to disable controller\n"),
            n + 1
        );
        drop(m);

        // From the enable on the core stays; the memory goes only when the disable works.
        let m = machine(|c| c.no_ready = true);
        let n = testutil::printf_count("nvme0: unable to enable controller\n");
        assert!(matches!(attach_on(&m), Err(None)));
        assert_eq!(
            testutil::printf_count("nvme0: unable to enable controller\n"),
            n + 1
        );
        assert!(
            m.core().st.lock().admin.is_some(),
            "kept: the controller would not stop"
        );
        drop(m);

        let m = machine(|c| c.fail = Some((0, NVM_ADMIN_IDENTIFY, NVME_CQE_SC_INVALID_FIELD)));
        let n = testutil::printf_count("nvme0: unable to identify controller\n");
        assert!(matches!(attach_on(&m), Err(None)));
        assert_eq!(
            testutil::printf_count("nvme0: unable to identify controller\n"),
            n + 1
        );
        {
            let g = m.core().st.lock();
            assert!(
                g.admin.is_none() && g.prpls.is_none(),
                "freed after the disable"
            );
        }
        assert_eq!(m.ctl.read4(NVME_CC) & NVME_CC_EN, 0);
        drop(m);

        let m = machine(|c| c.fail = Some((0, NVM_ADMIN_ADD_IOSQ, NVME_CQE_SC_INVALID_FIELD)));
        let n = testutil::printf_count("nvme0: unable to create io q\n");
        assert!(matches!(attach_on(&m), Err(None)));
        assert_eq!(
            testutil::printf_count("nvme0: unable to create io q\n"),
            n + 1
        );
        let g = m.core().st.lock();
        assert!(g.io.is_none() && g.admin.is_none());
    }

    #[test]
    fn the_io_slots_are_the_c_simpleq() {
        let m = attached();
        let pool = NvmePool(m.core().clone());
        let got: Vec<usize> = (0..NVME_CCBS)
            .map(|_| pool.io_get().expect("a slot").0)
            .collect();
        assert_eq!(got[0], 1, "slot 0 first, as the C's list built in order");
        assert_eq!(got[NVME_CCBS - 1], NVME_CCBS);
        assert!(pool.io_get().is_none(), "exhausted");
        pool.io_put(ScsiIo(5));
        pool.io_put(ScsiIo(9));
        assert_eq!(pool.io_get(), Some(ScsiIo(9)), "put back at the head");
        assert_eq!(pool.io_get(), Some(ScsiIo(5)));
    }

    std::thread_local! {
        /// The transfers `scsi_done` handed back, in order.
        static DONE: core::cell::RefCell<Vec<XsBox>> = const { core::cell::RefCell::new(Vec::new()) };
    }

    fn record(xs: XsBox) {
        DONE.with(|d| d.borrow_mut().push(xs));
    }

    fn done() -> Vec<XsBox> {
        DONE.with(|d| core::mem::take(&mut *d.borrow_mut()))
    }

    /// A transfer of `link` for `cdb` (`cmdlen` bytes), `flags`, `datalen` bytes of the
    /// midlayer's buffer; its slot.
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
        xs.done = XsDone::Call(record);
        let i = xs.io.expect("an io").0 - 1;
        (xs, i)
    }

    fn rw10(opcode: u8, lba: u32, blocks: u16) -> ScsiRw10 {
        let mut c = ScsiRw10 {
            opcode,
            ..ScsiRw10::default()
        };
        c.addr = lba.to_be_bytes();
        c.length = blocks.to_be_bytes();
        c
    }

    /// Slot `i`'s transfer submitted: its entry's PRPs are its map's segments, the list's
    /// at the slot's stride past two.
    fn check_prps(core: &Nvme, i: usize, sqe: &NvmeSqe) -> usize {
        let g = core.st.lock();
        let segs: Vec<u64> = g.slots[i].map.segs().iter().map(|s| s.addr).collect();
        assert!(!segs.is_empty());
        assert_eq!(u64::from_le(sqe.entry.prp(0)), segs[0]);
        match segs.len() {
            1 => assert_eq!(sqe.entry.prp(1), 0),
            2 => assert_eq!(u64::from_le(sqe.entry.prp(1)), segs[1]),
            n => {
                let p = g.prpls.as_ref().expect("the lists");
                let off = i * g.max_prpl * 8;
                assert_eq!(u64::from_le(sqe.entry.prp(1)), p.seg().addr + off as u64);
                for (k, s) in segs[1..].iter().enumerate() {
                    assert_eq!(u64::from_le(p.read::<u64>(off + k * 8)), *s);
                }
                assert_eq!(g.slots[i].nsegs, n);
            }
        }
        segs.len()
    }

    #[test]
    fn reads_of_one_two_and_many_pages_carry_their_prps() {
        let m = attached();
        let core = m.core().clone();
        let link = m.io_link();
        let mut seen = [false; 3];
        for (lba, blocks, len) in [(0x10, 1, 512), (0x20, 8, 4096), (0x30, 128, 65536)] {
            let from = m.ctl.ctl().log.len();
            let (xs, i) = xfer(&link, &rw10(READ_10, lba, blocks), 10, SCSI_DATA_IN, len);
            scsi_xs_exec(xs);
            let cmds = m.cmds(from);
            assert_eq!(cmds.len(), 0, "not read before a reap");
            // The controller reads the entry when the interrupt reaps.
            let sqe: NvmeSqe = {
                let g = core.st.lock();
                let q = g.io.as_ref().expect("io q");
                q.sq.read(((q.sq_tail + q.entries - 1) % q.entries) as usize * 64)
            };
            assert_eq!(u16::from_le(sqe.cid) as usize, i);
            let mut io = sqe;
            let e = *io.as_io_mut();
            assert_eq!(e.opcode, NVM_CMD_READ);
            assert_eq!(u32::from_le(e.nsid), 1);
            assert_eq!(u64::from_le(e.slba), u64::from(lba));
            assert_eq!(u16::from_le(e.nlb), blocks - 1);
            let n = check_prps(&core, i, &sqe);
            seen[n.min(3) - 1] = true;
            assert_eq!(nvme_intr(&core), 1);
            let back = done();
            assert_eq!(back.len(), 1);
            assert_eq!(back[0].error, XS_NOERROR);
            assert_eq!(back[0].status, SCSI_OK);
            assert_eq!(back[0].resid, 0);
            assert!(!core.st.lock().slots[i].map.is_held(), "unloaded");
            for xs in back {
                scsi_xs_put(xs);
            }
        }
        assert!(seen[2], "64 KiB takes a PRP list");
        assert_eq!(nvme_intr(&core), 0, "nothing more");
    }

    #[test]
    fn a_write_a_flush_and_a_failed_status() {
        let m = attached();
        let core = m.core().clone();
        let link = m.io_link();
        let from = m.ctl.ctl().log.len();
        let (xs, _) = xfer(&link, &rw10(WRITE_10, 7, 1), 10, SCSI_DATA_OUT, 512);
        scsi_xs_exec(xs);
        let mut sync = ScsiRw10::default();
        sync.opcode = SYNCHRONIZE_CACHE;
        let (xs, _) = xfer(&link, &sync, 10, 0, 0);
        scsi_xs_exec(xs);
        assert_eq!(nvme_intr(&core), 1);
        let cmds = m.cmds(from);
        assert_eq!(cmds.len(), 2);
        assert_eq!((cmds[0].0, cmds[0].1.opcode), (1, NVM_CMD_WRITE));
        assert_eq!((cmds[1].0, cmds[1].1.opcode), (1, NVM_CMD_FLUSH));
        assert_eq!(u32::from_le(cmds[1].1.nsid), 1);
        let back = done();
        assert_eq!(back.len(), 2);
        assert!(back.iter().all(|xs| xs.error == XS_NOERROR));
        for xs in back {
            scsi_xs_put(xs);
        }

        m.ctl.ctl().fail = Some((1, NVM_CMD_READ, NVME_CQE_SC_INVALID_FIELD));
        let (xs, _) = xfer(&link, &rw10(READ_10, 7, 1), 10, SCSI_DATA_IN, 512);
        scsi_xs_exec(xs);
        assert_eq!(nvme_intr(&core), 1);
        let back = done();
        assert_eq!(back[0].error, XS_DRIVER_STUFFUP);
        for xs in back {
            scsi_xs_put(xs);
        }

        // The wrong direction, and an unknown command: stuffups that reach no controller.
        let from = m.ctl.ctl().log.len();
        let (xs, _) = xfer(&link, &rw10(READ_10, 7, 1), 10, SCSI_DATA_OUT, 512);
        scsi_xs_exec(xs);
        let mut cdb = ScsiRw10::default();
        cdb.opcode = 0xff;
        let (xs, _) = xfer(&link, &cdb, 10, 0, 0);
        scsi_xs_exec(xs);
        let back = done();
        assert_eq!(back.len(), 2);
        assert!(back.iter().all(|xs| xs.error == XS_DRIVER_STUFFUP));
        for xs in back {
            scsi_xs_put(xs);
        }
        assert_eq!(nvme_intr(&core), 0);
        assert!(m.cmds(from).is_empty());
    }

    #[test]
    fn a_block_count_that_is_not_the_data_length_is_refused() {
        // docs/OPENBSD_BUGS.md 1317 (F3): the namespace's blocks are 512 bytes.
        let m = attached();
        let core = m.core().clone();
        let link = m.io_link();
        let from = m.ctl.ctl().log.len();
        for (op, dir, blocks, len) in [
            (READ_10, SCSI_DATA_IN, 2, 512),
            (READ_10, SCSI_DATA_IN, 1, 4096),
            (WRITE_10, SCSI_DATA_OUT, 0, 512),
            (WRITE_10, SCSI_DATA_OUT, 9, 4096),
        ] {
            let (xs, i) = xfer(&link, &rw10(op, 3, blocks), 10, dir, len);
            scsi_xs_exec(xs);
            let back = done();
            assert_eq!(back.len(), 1, "{blocks} blocks, {len} bytes");
            assert_eq!(
                back[0].error, XS_DRIVER_STUFFUP,
                "{blocks} blocks, {len} bytes"
            );
            assert!(!core.st.lock().slots[i].map.is_held(), "nothing loaded");
            for xs in back {
                scsi_xs_put(xs);
            }
        }
        // No blocks and no data: done, nothing sent (the C sent nlb 0xffff).
        for op in [READ_10, WRITE_10] {
            let dir = if op == READ_10 {
                SCSI_DATA_IN
            } else {
                SCSI_DATA_OUT
            };
            let (xs, _) = xfer(&link, &rw10(op, 3, 0), 10, dir, 0);
            scsi_xs_exec(xs);
            let back = done();
            assert_eq!(back.len(), 1);
            assert_eq!(back[0].error, XS_NOERROR);
            for xs in back {
                scsi_xs_put(xs);
            }
        }
        assert_eq!(nvme_intr(&core), 0);
        assert!(m.cmds(from).is_empty(), "nothing reached the controller");
        // The count that matches still goes through.
        let (xs, _) = xfer(&link, &rw10(READ_10, 3, 8), 10, SCSI_DATA_IN, 4096);
        scsi_xs_exec(xs);
        assert_eq!(nvme_intr(&core), 1);
        let cmds = m.cmds(from);
        assert_eq!(cmds.len(), 1);
        let mut sqe = cmds[0].1;
        assert_eq!(u16::from_le(sqe.as_io_mut().nlb), 7);
        let back = done();
        assert_eq!(back[0].error, XS_NOERROR);
        for xs in back {
            scsi_xs_put(xs);
        }
    }

    #[test]
    fn a_polled_command_takes_its_flags_without_the_phase() {
        let m = attached();
        let core = m.core().clone();
        let link = m.io_link();
        let (mut xs, i) = xfer(
            &link,
            &rw10(READ_10, 1, 1),
            10,
            SCSI_DATA_IN | SCSI_POLL,
            512,
        );
        xs.timeout = 1000;
        scsi_xs_exec(xs);
        let back = done();
        assert_eq!(back.len(), 1);
        assert_eq!(back[0].error, XS_NOERROR);
        assert_eq!(core.st.lock().slots[i].cqe, None, "taken");
        for xs in back {
            scsi_xs_put(xs);
        }
        // An internal command's flags come back without the phase bit, 0 for success.
        let i = core.io_get(0).expect("a slot");
        let mut sqe = NvmeSqe::zeroed();
        sqe.opcode = NVM_ADMIN_SELFTEST;
        let flags = |r: Result<(u16, Option<DmaBuf>), Errno>| r.map(|(f, b)| (f, b.is_some()));
        assert_eq!(
            flags(core.poll_cmd(Which::Admin, i, &sqe, None, 1000)),
            Ok((0, false))
        );
        m.ctl.ctl().fail = Some((0, NVM_ADMIN_SELFTEST, NVME_CQE_SC_INVALID_FIELD));
        assert_eq!(
            flags(core.poll_cmd(Which::Admin, i, &sqe, None, 1000)),
            Ok((NVME_CQE_SC_INVALID_FIELD, false))
        );
        core.io_put(i);
    }

    #[test]
    fn a_poll_that_times_out_quarantines_its_slot_until_the_late_completion() {
        let m = attached();
        let core = m.core().clone();
        let link = m.io_link();
        m.ctl.ctl().hold = Some((1, NVM_CMD_READ));
        let (mut xs, i) = xfer(
            &link,
            &rw10(READ_10, 1, 1),
            10,
            SCSI_DATA_IN | SCSI_POLL,
            512,
        );
        xs.timeout = 1;
        scsi_xs_exec(xs);
        let back = done();
        assert_eq!(back.len(), 1);
        assert_eq!(back[0].error, XS_DRIVER_STUFFUP, "T1: a failure");
        assert_eq!(
            core.st.lock().slots[i].state,
            SlotState::Abandoned { put: false }
        );
        assert!(
            !core.st.lock().slots[i].map.is_held(),
            "unloaded at the time-out"
        );
        for xs in back {
            scsi_xs_put(xs);
        }
        assert_eq!(
            core.st.lock().slots[i].state,
            SlotState::Abandoned { put: true },
            "put back, still on the controller"
        );
        assert_ne!(core.st.lock().free, Some(i as u16));
        {
            let mut c = m.ctl.ctl();
            c.hold = None;
            c.release = true;
        }
        assert_eq!(nvme_intr(&core), 1);
        assert!(done().is_empty(), "nothing completes twice");
        let g = core.st.lock();
        assert_eq!(g.slots[i].state, SlotState::Free);
        assert_eq!(g.free, Some(i as u16), "freed by its completion");
    }

    #[test]
    fn an_abandoned_internal_command_keeps_its_buffer_until_it_completes() {
        let m = attached();
        let core = m.core().clone();
        m.ctl.ctl().hold = Some((0, NVM_ADMIN_IDENTIFY));
        let i = core.io_get(0).expect("a slot");
        let mem = dmamem_alloc(core.dmat, core.mps, NVME_IDENTIFY_SIZE).expect("memory");
        let mut sqe = NvmeSqe::zeroed();
        sqe.opcode = NVM_ADMIN_IDENTIFY;
        assert!(matches!(
            core.poll_cmd(Which::Admin, i, &sqe, Some(mem), 1),
            Err(Errno::ETIMEDOUT)
        ));
        assert!(core.st.lock().slots[i].buf.is_some(), "held by the slot");
        {
            let mut c = m.ctl.ctl();
            c.hold = None;
            c.release = true;
        }
        assert_eq!(nvme_intr(&core), 1);
        let g = core.st.lock();
        assert!(g.slots[i].buf.is_none(), "freed with the completion");
        assert_eq!(
            g.slots[i].state,
            SlotState::Held,
            "its holder has not put it"
        );
        drop(g);
        core.io_put(i);
        assert_eq!(core.st.lock().slots[i].state, SlotState::Free);
    }

    #[test]
    fn a_reset_releases_the_slots_abandoned_by_a_timed_out_poll() {
        // A disabled controller completes nothing: the resume's disable gives the abandoned
        // slots back (to their holder, or to the free list) and frees their buffers.
        let m = attached();
        let core = m.core().clone();
        m.ctl.ctl().hold = Some((0, NVM_ADMIN_IDENTIFY));
        let held = core.io_get(0).expect("a slot");
        let put = core.io_get(0).expect("a slot");
        for i in [held, put] {
            let mem = dmamem_alloc(core.dmat, core.mps, NVME_IDENTIFY_SIZE).expect("memory");
            let mut sqe = NvmeSqe::zeroed();
            sqe.opcode = NVM_ADMIN_IDENTIFY;
            assert!(matches!(
                core.poll_cmd(Which::Admin, i, &sqe, Some(mem), 1),
                Err(Errno::ETIMEDOUT)
            ));
        }
        core.io_put(put);
        {
            let g = core.st.lock();
            assert_eq!(g.slots[held].state, SlotState::Abandoned { put: false });
            assert_eq!(g.slots[put].state, SlotState::Abandoned { put: true });
            assert!(g.slots[held].buf.is_some() && g.slots[put].buf.is_some());
        }
        m.ctl.ctl().hold = None;
        assert_eq!(nvme_activate(&core, &m.dev, DVACT_POWERDOWN), Ok(()));
        assert_eq!(nvme_activate(&core, &m.dev, DVACT_RESUME), Ok(()));
        {
            let g = core.st.lock();
            assert_eq!(g.slots[held].state, SlotState::Held, "back to its holder");
            assert_eq!(g.slots[put].state, SlotState::Free, "back on the free list");
            assert!(g.slots[held].buf.is_none() && g.slots[put].buf.is_none());
        }
        core.io_put(held);
        assert!(
            core.st
                .lock()
                .slots
                .iter()
                .all(|s| s.state == SlotState::Free),
            "every slot back"
        );
        // The pool hands every slot out again.
        let mut got = Vec::new();
        while let Some(i) = core.ccb_get() {
            got.push(i);
        }
        assert_eq!(got.len(), NVME_CCBS);
        for i in got {
            core.ccb_put(i);
        }
    }

    #[test]
    fn stray_completions_are_dropped_and_said_once() {
        let m = attached();
        let core = m.core().clone();
        let n = testutil::printf_count("nvme0: dropped a completion of command");
        m.ctl.ctl().inject = vec![(1, 200), (1, 3)];
        assert_eq!(nvme_intr(&core), 1);
        assert_eq!(
            testutil::printf_count("nvme0: dropped a completion of command"),
            n + 1
        );
        assert!(done().is_empty());
        // The queue still works.
        let link = m.io_link();
        let (xs, _) = xfer(&link, &rw10(READ_10, 1, 1), 10, SCSI_DATA_IN, 512);
        scsi_xs_exec(xs);
        assert_eq!(nvme_intr(&core), 1);
        let back = done();
        assert_eq!(back[0].error, XS_NOERROR);
        for xs in back {
            scsi_xs_put(xs);
        }
    }

    #[test]
    fn a_completion_naming_another_submission_queue_still_finishes_its_command() {
        // As the C: the identifier alone names the command (one pool for both queues), so a
        // completion of a queued READ's slot that names the admin submission queue
        // finishes it, and nothing is dropped.
        let m = attached();
        let core = m.core().clone();
        let link = m.io_link();
        m.ctl.ctl().hold = Some((1, NVM_CMD_READ));
        let (xs, i) = xfer(&link, &rw10(READ_10, 1, 1), 10, SCSI_DATA_IN, 512);
        scsi_xs_exec(xs);
        assert_eq!(core.st.lock().slots[i].state, SlotState::Queued);
        let n = testutil::printf_count("nvme0: dropped a completion of command");
        {
            let mut c = m.ctl.ctl();
            c.inject = vec![(1, i as u16)];
            c.inject_sqid = Some(NVME_ADMIN_Q);
        }
        assert_eq!(nvme_intr(&core), 1);
        assert_eq!(
            testutil::printf_count("nvme0: dropped a completion of command"),
            n,
            "nothing dropped"
        );
        {
            // The held command was answered: the controller forgets it.
            let mut c = m.ctl.ctl();
            c.inject_sqid = None;
            c.hold = None;
            c.held.clear();
        }
        let back = done();
        assert_eq!(back.len(), 1);
        assert_eq!(back[0].error, XS_NOERROR);
        for xs in back {
            scsi_xs_put(xs);
        }
    }

    #[test]
    fn the_namespace_probe_and_its_replies() {
        let m = attached();
        let core = m.core().clone();
        let link = m.link();
        let adapter = NvmeAdapter(core.clone());
        assert_eq!(adapter.dev_probe(&link), Ok(()));
        assert!(core.st.lock().ns[1].is_some());

        let rc10 = ScsiReadCapacity {
            opcode: READ_CAPACITY,
            ..ScsiReadCapacity::default()
        };
        let (xs, _) = xfer(&link, &rc10, size_of::<ScsiReadCapacity>(), SCSI_DATA_IN, 8);
        scsi_xs_exec(xs);
        let mut cdb16 = ScsiReadCapacity16::default();
        cdb16.opcode = READ_CAPACITY_16;
        let (xs, _) = xfer(
            &link,
            &cdb16,
            size_of::<ScsiReadCapacity16>(),
            SCSI_DATA_IN,
            32,
        );
        scsi_xs_exec(xs);
        let mut inq = ScsiInquiry::default();
        inq.opcode = INQUIRY;
        let (xs, _) = xfer(&link, &inq, size_of::<ScsiInquiry>(), SCSI_DATA_IN, 36);
        scsi_xs_exec(xs);
        let back = done();
        assert_eq!(back.len(), 3);
        assert!(back.iter().all(|xs| xs.error == XS_NOERROR));
        let data = |xs: &XsBox| match &xs.data {
            XsData::Owned(a) => a.to_vec(),
            _ => panic!("owned"),
        };
        assert_eq!(&data(&back[0])[..8], &[0, 0, 0x0f, 0xff, 0, 0, 2, 0]);
        assert_eq!(
            &data(&back[1])[..12],
            &[0, 0, 0, 0, 0, 0, 0x0f, 0xff, 0, 0, 2, 0]
        );
        assert_eq!(&data(&back[2])[8..16], b"NVMe    ");
        assert_eq!(&data(&back[2])[16..32], b"QEMU NVMe Ctrl  ");
        for xs in back {
            scsi_xs_put(xs);
        }

        // Freed: READ CAPACITY is a stuffup.
        adapter.dev_free(&link);
        assert!(core.st.lock().ns[1].is_none());
        let (xs, _) = xfer(&link, &rc10, size_of::<ScsiReadCapacity>(), SCSI_DATA_IN, 8);
        scsi_xs_exec(xs);
        let back = done();
        assert_eq!(back[0].error, XS_DRIVER_STUFFUP);
        for xs in back {
            scsi_xs_put(xs);
        }

        // Refused: no size, a failed identify. A block size sd(4) refuses attaches, as in
        // the C, with READ CAPACITY's length `1 << lbads` while it fits 32 bits and
        // 0xffffffff past them (1312), never 0, which sd(4) would take for 512 bytes.
        m.ctl.ctl().ns.insert(1, ns_page(0, 0, 0, 9));
        assert_eq!(adapter.dev_probe(&link), Err(Errno::ENXIO));
        for (lbads, length) in [
            (8, 0x100u32),
            (31, 0x8000_0000),
            (32, u32::MAX),
            (63, u32::MAX),
            (64, u32::MAX),
            (255, u32::MAX),
        ] {
            m.ctl.ctl().ns.insert(1, ns_page(8, 8, 0, lbads));
            assert_eq!(adapter.dev_probe(&link), Ok(()), "lbads {lbads}");
            let g = core.st.lock();
            let ns = g.ns[1].as_ref().expect("probed").ns();
            assert_eq!(nvme_read_cap_data(ns).length, length.to_be_bytes());
            assert_eq!(nvme_read_cap_data_16(ns).length, length.to_be_bytes());
        }
        // A block size of 1 << 255: every transfer is turned away (1317's checked shift).
        let (xs, _) = xfer(&link, &rw10(READ_10, 1, 1), 10, SCSI_DATA_IN, 512);
        scsi_xs_exec(xs);
        let back = done();
        assert_eq!(back[0].error, XS_DRIVER_STUFFUP);
        for xs in back {
            scsi_xs_put(xs);
        }
        m.ctl.ctl().fail = Some((0, NVM_ADMIN_IDENTIFY, NVME_CQE_SC_INVALID_FIELD));
        assert_eq!(adapter.dev_probe(&link), Err(Errno::EIO));
        assert!(
            core.st
                .lock()
                .slots
                .iter()
                .all(|s| s.state == SlotState::Free),
            "slots back"
        );
    }

    /// A passthrough command for `opcode` with `datalen` bytes of data and `statuslen` of
    /// status, as userland lays it out.
    fn pt(opcode: u8, cdw10: u32, datalen: u32, statuslen: u32) -> NvmePtCmd {
        let mut pt: NvmePtCmd = zeroed();
        pt.pt_opcode = opcode;
        pt.pt_cdw10 = cdw10;
        pt.pt_databuf = PT_DATA;
        pt.pt_databuflen = datalen;
        pt.pt_status = PT_STATUS;
        pt.pt_statuslen = statuslen;
        pt
    }

    fn clear_user() {
        UserPtr::<u8>::new(PT_DATA)
            .copyout_slice(&[0xee; 0x1000])
            .expect("user memory");
    }

    #[test]
    fn the_passthrough_copies_out_the_data_and_at_most_its_status() {
        let m = attached();
        let core = m.core().clone();
        let link = m.link();
        let adapter = NvmeAdapter(core.clone());
        for (statuslen, copied) in [(4usize, 4usize), (20, 20), (4096, 20)] {
            clear_user();
            let mut c = pt(NVM_ADMIN_IDENTIFY, 1, 0x800, statuslen as u32);
            let from = m.ctl.ctl().log.len();
            let r = adapter.ioctl(
                &link,
                NVME_PASSTHROUGH_CMD,
                bytes_of_mut(core::slice::from_mut(&mut c)),
                FWRITE,
            );
            assert_eq!(r, Ok(()));
            let cmds = m.cmds(from);
            assert_eq!(cmds.len(), 1);
            assert_eq!(
                u32::from_le(cmds[0].1.nsid),
                0,
                "cdw10 names a CNS: nsid kept"
            );
            let data = testutil::user_bytes(PT_DATA, 0x800).expect("data");
            assert_eq!(&data[24..64], &padded::<40>(b"QEMU NVMe Ctrl"));
            let status = testutil::user_bytes(PT_STATUS, 0x800).expect("status");
            let mut want = [0u8; 20];
            want[0..4].copy_from_slice(&0i32.to_ne_bytes());
            want[4..8].copy_from_slice(&1i32.to_ne_bytes());
            want[12..16].copy_from_slice(&m.ctl.read4(NVME_CSTS).to_ne_bytes());
            want[16..20].copy_from_slice(&m.ctl.read4(NVME_CC).to_ne_bytes());
            assert_eq!(&status[..copied], &want[..copied]);
            assert!(
                status[copied..].iter().all(|&b| b == 0xee),
                "nothing past {copied} (1309)"
            );
        }

        // cdw10's CNS 0: the namespace is the link's target, written back.
        let mut c = pt(NVM_ADMIN_IDENTIFY, 0, 0x800, 0);
        let from = m.ctl.ctl().log.len();
        let bytes = bytes_of_mut(core::slice::from_mut(&mut c));
        assert_eq!(
            adapter.ioctl(&link, NVME_PASSTHROUGH_CMD, bytes, FWRITE),
            Ok(())
        );
        assert_eq!(c.pt_nsid, 1);
        assert_eq!(u32::from_le(m.cmds(from)[0].1.nsid), 1);

        // Anything but identify, the log page and the self-test; any other ioctl.
        let mut c = pt(NVM_ADMIN_ADD_IOSQ, 1, 0, 0);
        let bytes = bytes_of_mut(core::slice::from_mut(&mut c));
        assert_eq!(
            adapter.ioctl(&link, NVME_PASSTHROUGH_CMD, bytes, FWRITE),
            Err(Errno::ENOTTY)
        );
        assert_eq!(adapter.ioctl(&link, 0, bytes, FWRITE), Err(Errno::ENOTTY));
        assert!(
            core.st
                .lock()
                .slots
                .iter()
                .all(|s| s.state == SlotState::Free),
            "slots back (1311)"
        );
    }

    #[test]
    fn the_passthrough_describes_its_whole_buffer() {
        // docs/OPENBSD_BUGS.md 1310 (F2): PRP1, then PRP2 or the slot's PRP list, up to the
        // transfer limit; EINVAL past it, before anything is allocated or sent.
        let m = attached();
        let core = m.core().clone();
        let link = m.link();
        let adapter = NvmeAdapter(core.clone());
        let mps = core.mps;
        for pages in [1usize, 2, 4] {
            let len = pages * mps;
            UserPtr::<u8>::new(PT_DATA)
                .copyout_slice(&vec![0xee; len])
                .expect("user memory");
            let mut c = pt(NVM_ADMIN_IDENTIFY, 0, len as u32, 0);
            let from = m.ctl.ctl().log.len();
            let bytes = bytes_of_mut(core::slice::from_mut(&mut c));
            assert_eq!(
                adapter.ioctl(&link, NVME_PASSTHROUGH_CMD, bytes, FWRITE),
                Ok(()),
                "{pages} pages"
            );
            let cmds = m.cmds(from);
            assert_eq!(cmds.len(), 1);
            let sqe = cmds[0].1;
            let i = usize::from(u16::from_le(sqe.cid));
            let prp1 = u64::from_le(sqe.entry.prp(0));
            let prp2 = u64::from_le(sqe.entry.prp(1));
            assert_ne!(prp1, 0);
            assert_eq!(prp1 % mps as u64, 0, "aligned to the page");
            match pages {
                1 => assert_eq!(prp2, 0),
                2 => assert_eq!(prp2, prp1 + mps as u64),
                n => {
                    let g = core.st.lock();
                    let p = g.prpls.as_ref().expect("the lists");
                    let off = i * g.max_prpl * 8;
                    assert_eq!(prp2, p.seg().addr + off as u64);
                    for k in 1..n {
                        assert_eq!(
                            u64::from_le(p.read::<u64>(off + (k - 1) * 8)),
                            prp1 + (k * mps) as u64
                        );
                    }
                }
            }
            // The namespace page lands at the start; the rest is the zeroed buffer.
            let data = testutil::user_bytes(PT_DATA, len).expect("data");
            let ns = {
                let c = m.ctl.ctl();
                bytes_of(core::slice::from_ref(c.ns.get(&1).expect("namespace 1"))).to_vec()
            };
            let n = ns.len().min(len);
            assert_eq!(&data[..n], &ns[..n]);
            assert!(data[n..].iter().all(|&b| b == 0));
        }

        // Past the transfer limit: EINVAL, nothing sent, the slot back.
        let from = m.ctl.ctl().log.len();
        let mut c = pt(NVM_ADMIN_IDENTIFY, 0, (core.mdts() + 1) as u32, 0);
        let bytes = bytes_of_mut(core::slice::from_mut(&mut c));
        assert_eq!(
            adapter.ioctl(&link, NVME_PASSTHROUGH_CMD, bytes, FWRITE),
            Err(Errno::EINVAL)
        );
        assert!(m.cmds(from).is_empty());
        assert!(
            core.st
                .lock()
                .slots
                .iter()
                .all(|s| s.state == SlotState::Free),
            "slots back"
        );
    }

    #[test]
    fn the_passthrough_buffer_covers_the_commands_own_length() {
        // docs/OPENBSD_BUGS.md 1310: the controller transfers the command's length, so the
        // buffer and its PRPs cover it whatever pt_databuflen says; only pt_databuflen
        // bytes reach the user.
        let m = attached();
        let core = m.core().clone();
        let link = m.link();
        let adapter = NvmeAdapter(core.clone());
        let mps = core.mps as u64;
        let send = |c: &mut NvmePtCmd| -> (Result<(), Errno>, Vec<(u16, NvmeSqe)>) {
            let from = m.ctl.ctl().log.len();
            let bytes = bytes_of_mut(core::slice::from_mut(c));
            let r = adapter.ioctl(&link, NVME_PASSTHROUGH_CMD, bytes, FWRITE);
            // The raw log: `cmds` leaves the log pages out (the sensors').
            (r, m.ctl.ctl().log[from..].to_vec())
        };
        let fill = || {
            UserPtr::<u8>::new(PT_DATA)
                .copyout_slice(&[0xee; 0x4000])
                .expect("user memory");
        };

        // IDENTIFY with no buffer: a page of the driver's own, nothing copied out.
        fill();
        let mut c = pt(NVM_ADMIN_IDENTIFY, 1, 0, 0);
        let (r, cmds) = send(&mut c);
        assert_eq!(r, Ok(()));
        assert_eq!(cmds.len(), 1);
        let prp1 = u64::from_le(cmds[0].1.entry.prp(0));
        assert!(prp1 != 0 && prp1 % mps == 0, "never bus address 0");
        assert_eq!(cmds[0].1.entry.prp(1), 0);
        let data = testutil::user_bytes(PT_DATA, 0x4000).expect("data");
        assert!(data.iter().all(|&b| b == 0xee), "nothing copied out");

        // GET LOG PAGE of two pages (NUMD 2047: 2048 dwords) into a one-page buffer.
        fill();
        let mut c = pt(NVM_ADMIN_GET_LOG_PG, (2047 << 16) | 2, 0x1000, 0);
        let (r, cmds) = send(&mut c);
        assert_eq!(r, Ok(()));
        let sqe = cmds[0].1;
        let prp1 = u64::from_le(sqe.entry.prp(0));
        assert_eq!(
            u64::from_le(sqe.entry.prp(1)),
            prp1 + mps,
            "the second page"
        );
        let data = testutil::user_bytes(PT_DATA, 0x4000).expect("data");
        let health = bytes_of(core::slice::from_ref(&m.ctl.ctl().health)).to_vec();
        assert_eq!(&data[..health.len()], &health[..]);
        assert!(
            data[0x1000..].iter().all(|&b| b == 0xee),
            "pt_databuflen only"
        );

        // Four pages (NUMDL 4095) into a one-page buffer: the slot's PRP list, written.
        let mut c = pt(NVM_ADMIN_GET_LOG_PG, (4095 << 16) | 2, 0x1000, 0);
        let (r, cmds) = send(&mut c);
        assert_eq!(r, Ok(()));
        let sqe = cmds[0].1;
        let i = usize::from(u16::from_le(sqe.cid));
        let prp1 = u64::from_le(sqe.entry.prp(0));
        {
            let g = core.st.lock();
            let p = g.prpls.as_ref().expect("the lists");
            let off = i * g.max_prpl * 8;
            assert_eq!(u64::from_le(sqe.entry.prp(1)), p.seg().addr + off as u64);
            for k in 1..4u64 {
                let e = u64::from_le(p.read::<u64>(off + (k as usize - 1) * 8));
                assert_eq!(e, prp1 + k * mps);
            }
        }

        // NUMDU set: a log page past the transfer limit is refused, nothing sent.
        let mut c = pt(NVM_ADMIN_GET_LOG_PG, 2, 0x1000, 0);
        c.pt_cdw11 = 1;
        let (r, cmds) = send(&mut c);
        assert_eq!(r, Err(Errno::EINVAL));
        assert!(cmds.is_empty());
        // A self-test moves no data: no buffer at all.
        let mut c = pt(NVM_ADMIN_SELFTEST, 1, 0, 0);
        let (r, cmds) = send(&mut c);
        assert_eq!(r, Ok(()));
        assert_eq!(cmds[0].1.entry.prp(0), 0);
    }

    #[test]
    fn the_passthrough_takes_a_length_at_the_transfer_limit_and_not_a_dword_more() {
        // docs/OPENBSD_BUGS.md 1310: the command's own length and pt_databuflen may each be
        // the transfer limit (`sc_mdts`) exactly; one dword past it is EINVAL, nothing sent.
        let m = attached();
        let core = m.core().clone();
        let link = m.link();
        let adapter = NvmeAdapter(core.clone());
        let mdts = core.mdts() as u32;
        let send = |c: &mut NvmePtCmd| -> (Result<(), Errno>, usize) {
            let from = m.ctl.ctl().log.len();
            let bytes = bytes_of_mut(core::slice::from_mut(c));
            let r = adapter.ioctl(&link, NVME_PASSTHROUGH_CMD, bytes, FWRITE);
            (r, m.ctl.ctl().log.len() - from)
        };
        // A GET LOG PAGE of `dwords` dwords into a one-page buffer.
        let log = |dwords: u32| {
            let numd = dwords - 1;
            let mut c = pt(NVM_ADMIN_GET_LOG_PG, ((numd & 0xffff) << 16) | 2, 0x1000, 0);
            c.pt_cdw11 = numd >> 16;
            c
        };
        let (r, sent) = send(&mut log(mdts / 4));
        assert_eq!(r, Ok(()), "the limit exactly");
        assert_eq!(sent, 1);
        let (r, sent) = send(&mut log(mdts / 4 + 1));
        assert_eq!(r, Err(Errno::EINVAL), "a dword past the limit");
        assert_eq!(sent, 0);
        // pt_databuflen a dword past the limit, for a command that moves no data.
        let mut c = pt(NVM_ADMIN_SELFTEST, 1, mdts + 4, 0);
        let (r, sent) = send(&mut c);
        assert_eq!(r, Err(Errno::EINVAL), "pt_databuflen past the limit");
        assert_eq!(sent, 0);
    }

    #[test]
    fn the_passthrough_needs_a_descriptor_open_for_writing() {
        // docs/OPENBSD_BUGS.md 1315 (F1): EPERM without FWRITE, before anything is read,
        // written back or sent; another ioctl is still ENOTTY.
        let m = attached();
        let core = m.core().clone();
        let link = m.link();
        let adapter = NvmeAdapter(core.clone());
        let from = m.ctl.ctl().log.len();
        for flag in [0, FREAD] {
            let mut c = pt(NVM_ADMIN_IDENTIFY, 0, 0x800, 20);
            let bytes = bytes_of_mut(core::slice::from_mut(&mut c));
            assert_eq!(
                adapter.ioctl(&link, NVME_PASSTHROUGH_CMD, bytes, flag),
                Err(Errno::EPERM)
            );
            assert_eq!(c.pt_nsid, 0, "nothing written back");
            let bytes = bytes_of_mut(core::slice::from_mut(&mut c));
            assert_eq!(adapter.ioctl(&link, 0, bytes, flag), Err(Errno::ENOTTY));
        }
        assert!(m.cmds(from).is_empty(), "nothing reached the controller");
        let mut c = pt(NVM_ADMIN_IDENTIFY, 0, 0x800, 20);
        let bytes = bytes_of_mut(core::slice::from_mut(&mut c));
        assert_eq!(
            adapter.ioctl(&link, NVME_PASSTHROUGH_CMD, bytes, FREAD | FWRITE),
            Ok(())
        );
        assert_eq!(m.cmds(from).len(), 1);
    }

    #[test]
    fn bioctl_answers_inq_vol_and_disk() {
        let m = attached();
        let core = m.core().clone();
        let link = m.link();
        NvmeAdapter(core.clone())
            .dev_probe(&link)
            .expect("namespace 1");

        let mut bi: BiocInq = zeroed();
        assert_eq!(
            core.bioctl(
                &m.dev,
                BIOCINQ,
                bytes_of_mut(core::slice::from_mut(&mut bi))
            ),
            Ok(())
        );
        assert_eq!((bi.bi_novol, bi.bi_nodisk), (1, 1));
        assert_eq!(&bi.bi_dev[..6], b"nvme0\0");
        assert_eq!(bi.bi_bio.bio_status.bs_status, BIO_STATUS_SUCCESS);

        let mut bv: BiocVol = zeroed();
        bv.bv_volid = 0;
        assert_eq!(
            core.bioctl(
                &m.dev,
                BIOCVOL,
                bytes_of_mut(core::slice::from_mut(&mut bv))
            ),
            Ok(())
        );
        assert_eq!(bv.bv_size, 0x1000 << 9);
        assert_eq!(bv.bv_level, i32::from(b'c'));
        assert_eq!(bv.bv_status, BIOC_SVOFFLINE, "no sd(4) attached");
        bv.bv_volid = 1;
        assert_eq!(
            core.bioctl(
                &m.dev,
                BIOCVOL,
                bytes_of_mut(core::slice::from_mut(&mut bv))
            ),
            Ok(())
        );
        assert_eq!(bv.bv_status, BIOC_SVINVALID);

        let mut bd: BiocDisk = zeroed();
        bd.bd_volid = 0;
        assert_eq!(
            core.bioctl(
                &m.dev,
                BIOCDISK,
                bytes_of_mut(core::slice::from_mut(&mut bd))
            ),
            Ok(())
        );
        assert_eq!(bd.bd_target, 1);
        assert_eq!(bd.bd_size, 0x1000 << 9);
        assert_eq!(&bd.bd_procdev[..12], b"Namespace 1\0");
        assert_eq!(bd.bd_status, BIOC_SDOFFLINE);
        bd.bd_volid = 1;
        assert_eq!(
            core.bioctl(
                &m.dev,
                BIOCDISK,
                bytes_of_mut(core::slice::from_mut(&mut bd))
            ),
            Err(Errno::EINVAL)
        );

        let n = testutil::printf_count("nvme_bioctl() Unknown command (7)\n");
        assert_eq!(core.bioctl(&m.dev, 7, &mut [0u8; 8]), Err(Errno::ENOTTY));
        assert_eq!(
            testutil::printf_count("nvme_bioctl() Unknown command (7)\n"),
            n + 1
        );
    }

    #[test]
    fn bioctl_names_the_shutdown_the_controller_was_asked_for() {
        // docs/OPENBSD_BUGS.md 1320: CC.SHN read at bit 14, where it is written.
        let m = attached();
        let core = m.core().clone();
        let en = m.ctl.read4(NVME_CC) & !NVME_CC_SHN_MASK;
        for (shn, normal, abrupt) in [
            (NVME_CC_SHN_NONE, false, false),
            (NVME_CC_SHN_NORMAL, true, false),
            (NVME_CC_SHN_ABRUPT, false, true),
        ] {
            m.ctl.write4(NVME_CC, en | nvme_cc_shn(shn));
            let mut bi: BiocInq = zeroed();
            assert_eq!(
                core.bioctl(
                    &m.dev,
                    BIOCINQ,
                    bytes_of_mut(core::slice::from_mut(&mut bi))
                ),
                Ok(())
            );
            let bs = &bi.bi_bio.bio_status;
            let msgs: Vec<String> = bs.bs_msgs[..bs.bs_msg_count as usize]
                .iter()
                .map(|m| {
                    let n = m
                        .bm_msg
                        .iter()
                        .position(|&b| b == 0)
                        .unwrap_or(m.bm_msg.len());
                    String::from_utf8_lossy(&m.bm_msg[..n]).into_owned()
                })
                .collect();
            let line = msgs
                .iter()
                .find(|l| l.starts_with("NVMe "))
                .expect("the version line");
            assert_eq!(line.contains(", Normal shutdown"), normal, "{shn}: {line}");
            assert_eq!(line.contains(", Abrupt shutdown"), abrupt, "{shn}: {line}");
        }
        m.ctl.write4(NVME_CC, en);
    }

    #[test]
    fn the_disk_strings_are_bounded() {
        let mut ns = ns_page(8, 8, 0, 9);
        ns.lbaf[1] = NvmNamespaceFormat {
            ms: 8u16.to_le(),
            lbads: 12,
            rp: 2,
        };
        ns.nlbaf = 1;
        ns.flbas = 1;
        ns.dps = NVME_ID_NS_DPS_PIP | 1;
        ns.eui64 = 0x1122u64.to_ne_bytes();
        let mut serial = [0u8; 32];
        let r = nvme_disk_report(&ns, &mut serial);
        let s = |b: &[u8]| {
            let n = b.iter().position(|&c| c == 0).unwrap_or(b.len());
            std::string::String::from_utf8(b[..n].to_vec()).expect("text")
        };
        assert_eq!(s(&r.formats), "512 (Best), *4096+8 (Good)");
        assert_eq!(
            s(&r.protection.expect("dps")),
            "Data Protection (0x09) Protection Data in firstbytes of metadata, Protection Type 1"
        );
        assert_eq!(s(&serial), "00001122");

        // 21 formats claimed and a relative performance of 7: the 16 there are, rp's two bits.
        for f in &mut ns.lbaf {
            *f = NvmNamespaceFormat {
                ms: 0,
                lbads: 9,
                rp: 7,
            };
        }
        ns.nlbaf = 20;
        ns.dps = 7;
        let r = nvme_disk_report(&ns, &mut serial);
        let f = s(&r.formats);
        assert_eq!(
            f.len(),
            BIO_MSG_LEN - 1,
            "cut at the message's size, as strlcat"
        );
        assert!(f.starts_with("512 (Degraded), *512 (Degraded), 512 (Degraded)"));
        assert!(!f.contains("Best") && !f.contains("Better") && !f.contains("Good"));
        assert!(s(&r.protection.expect("dps")).ends_with("Protection Type unknown"));
    }

    #[test]
    fn the_sensors_read_the_health_page() {
        let m = attached();
        let core = m.core().clone();
        {
            let mut c = m.ctl.ctl();
            c.health.critical_warning = NVM_HEALTH_CW_TEMP;
        }
        core.refresh_sensors();
        assert_eq!(core.temp_sensor.value.get(), 300 * 1_000_000 + 150_000);
        assert_eq!(core.temp_sensor.status.get(), SENSOR_S_CRIT);
        assert_eq!(core.spare_sensor.value.get(), 100_000);
        assert_eq!(core.spare_sensor.status.get(), SENSOR_S_OK);
        assert_eq!(core.usage_sensor.value.get(), 3000);
        m.ctl.ctl().fail = Some((0, NVM_ADMIN_GET_LOG_PG, NVME_CQE_SC_INVALID_FIELD));
        core.refresh_sensors();
        assert_eq!(core.temp_sensor.status.get(), SENSOR_S_UNKNOWN);
        assert_eq!(core.usage_sensor.status.get(), SENSOR_S_UNKNOWN);
    }

    #[test]
    fn the_intx_handler_masks_around_the_reap() {
        let m = attached();
        let core = m.core().clone();
        let from = m.ctl.ctl().masks.len();
        assert_eq!(nvme_intr_intx(&core), 0);
        assert_eq!(
            m.ctl.ctl().masks[from..],
            [(NVME_INTMS, 1), (NVME_INTMC, 1)]
        );
    }

    #[test]
    fn power_down_deletes_the_queue_and_resume_makes_it_again() {
        let m = attached();
        let core = m.core().clone();
        let from = m.ctl.ctl().log.len();
        assert_eq!(nvme_activate(&core, &m.dev, DVACT_POWERDOWN), Ok(()));
        let ops: Vec<u8> = m.cmds(from).iter().map(|(_, s)| s.opcode).collect();
        assert_eq!(ops, [NVM_ADMIN_DEL_IOSQ, NVM_ADMIN_DEL_IOCQ]);
        assert!(core.st.lock().io.is_none());
        assert_eq!(
            m.ctl.read4(NVME_CC) & NVME_CC_SHN_MASK,
            nvme_cc_shn(NVME_CC_SHN_NORMAL),
            "a normal shutdown asked for"
        );
        assert_eq!(nvme_intr(&core), 0, "no I/O queue: not mine (1303)");

        let from = m.ctl.ctl().log.len();
        assert_eq!(nvme_activate(&core, &m.dev, DVACT_RESUME), Ok(()));
        let ops: Vec<u8> = m.cmds(from).iter().map(|(_, s)| s.opcode).collect();
        assert_eq!(ops, [NVM_ADMIN_ADD_IOCQ, NVM_ADMIN_ADD_IOSQ]);
        assert!(core.st.lock().io.is_some());
        assert_eq!(m.ctl.read4(NVME_CC) & NVME_CC_EN, NVME_CC_EN);

        // A read goes through the new queue.
        let link = m.io_link();
        let (xs, _) = xfer(&link, &rw10(READ_10, 1, 1), 10, SCSI_DATA_IN, 512);
        scsi_xs_exec(xs);
        assert_eq!(nvme_intr(&core), 1);
        let back = done();
        assert_eq!(back[0].error, XS_NOERROR);
        for xs in back {
            scsi_xs_put(xs);
        }
    }
}
/* </TESTS> */
