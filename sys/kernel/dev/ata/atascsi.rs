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
 * Copyright (c) 2007 David Gwynne <dlg@openbsd.org>
 * Copyright (c) 2010 Conformal Systems LLC <info@conformal.com>
 * Copyright (c) 2010 Jonathan Matthew <jonathan@d14n.org>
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
//! `atascsi`: the SCSI to ATA translation layer of the SATA host controller drivers
//! (`ahci(4)`, ...). It attaches a scsibus for the controller (`scsibus* at scsi?`) whose
//! targets are the controller's ports and whose LUNs are the ports of a port multiplier, and
//! turns the SCSI commands of `sd(4)` and `cd(4)` into ATA commands: READ/WRITE into DMA
//! (LBA28, LBA48 or NCQ) commands, SYNCHRONIZE CACHE into FLUSH CACHE, START STOP UNIT into
//! FLUSH CACHE and STANDBY IMMEDIATE, WRITE SAME(16) and UNMAP into DATA SET MANAGEMENT (TRIM),
//! ATA PASS-THROUGH(12/16) into the command it carries; INQUIRY (with its VPD pages), READ
//! CAPACITY(10/16) and REQUEST SENSE are answered from the IDENTIFY data. ATAPI devices get
//! their SCSI command through the PACKET command; a port multiplier answers INQUIRY itself.
//!
//! Upstream: sys/dev/ata/atascsi.c @ 3ce1f3f79392, sys/dev/ata/atascsi.h @ 3ce1f3f79392
//! LZ: sys/dev/ata/atascsi.rs@e8249449d905
//!
//! `atascsi.h` (the ATA commands, the FIS layouts, `struct ata_xfer` and the interface a
//! controller driver offers, `struct atascsi_methods`) is [`super::atascsi_host`]. The
//! controller driver implements [`AtaHost`], calls [`atascsi_attach`] with it, and gives
//! every command it took back through [`ata_complete`] (or in place, from [`AtaHost::ata_cmd`]).
//!
//! ## Deviations
//! - Three paths of the C go on after completing the transfer and complete it a second time
//!   (bug 376): `atascsi_disk_unmap` with `SCSI_POLL` or a short CDB, and with a descriptor
//!   list shorter than one descriptor ("no work, no error"). Here they return after
//!   `atascsi_done` (as LZ).
//! - `ata_identify_blocks` returns the block count less one, which wraps for a device that
//!   identifies with 0 sectors (bug 377, the user's answer of 2026-12-17, F3): here it
//!   returns the count, and READ CAPACITY(10/16) of such a device ends `XS_SENSE` with NOT
//!   READY, MEDIUM NOT PRESENT (an empty medium) instead of announcing 2^64 - 1 blocks.
//! - The tag cleanup loop of `atascsi_probe` stops when `scsi_io_get(SCSI_NOSLEEP)` finds no
//!   io (bug 378; the C would dereference NULL); `atascsi_disk_sense` and
//!   `atascsi_pmp_sense` write the sense fields only within `datalen` (bug 379); the
//!   failure path of `atascsi_disk_unmap_task` freed `xa->data`, not yet the range list it
//!   allocated (bug 380): the list is an owned buffer here, dropped on every path.
//! - A failed probe of LUN 0 (no IDENTIFY answer) left the new host port record, its
//!   iopool and its port array allocated and published (bug 381): here the record is
//!   dropped unpublished. `atascsi_free` freed the host port only when the LUN freed was
//!   `ahp_nports - 1`, so a port multiplier with nothing on its last port leaked it at detach
//!   (bug 382): here the record goes with the last port record of the host port.
//! - The C builds every command in the controller's command table, where the members of the
//!   FIS a command does not set keep the slot's previous command's values (the `_exp` bytes
//!   of an LBA48 command under a later ATA PASS-THROUGH(12), bug 383): here every command's
//!   FIS starts zeroed (type `ATA_FIS_TYPE_H2D`, the port multiplier's port in `flags`).
//! - Kept as the C: the tag drop of `atascsi_probe` is partial (a tag at or above the
//!   device's queue depth that the loop does not take goes out without NCQ,
//!   atascsi.c:584-586); ATA PASS-THROUGH returns no sense ("XXX need to generate sense",
//!   atascsi.c:1474).
//! - A reply copied into a transfer whose data is an address range the kernel has not mapped
//!   (`XsData::Range`, a physio window) goes through `ScsiXfer::data_write`; a fault there
//!   ends the transfer `XS_DRIVER_STUFFUP` (the C's `bcopy` cannot fail).
//! - `atascsi_disk_start_stop_done` issues STANDBY IMMEDIATE on the port multiplier port the
//!   FLUSH CACHE went to, carried in the transfer; the C looks the port up again
//!   (`atascsi_xs_port`) and ends the transfer `XS_DRIVER_STUFFUP` if it is gone, which
//!   cannot happen while a command of the LUN is outstanding.
//!
//! ## Redesign
//! - `struct atascsi_methods` and its `void *` cookie -> the trait [`AtaHost`] (decision 46's
//!   table, U310), entry for entry, `aaa_minphys` its default method; `struct atascsi`,
//!   `atascsi_host_port` and `atascsi_port`, `malloc(9)`ed and linked by raw pointers in LZ,
//!   are counted records ([`AtascsiRef`], [`AtascsiHostPortRef`], [`AtascsiPortRef`]). The
//!   tables of host ports and ports are fixed arrays of `ReadMostly` cells (docs/IDIOMS.md,
//!   "A value read on a hot path"): a command finds its port with two counted reads and no
//!   lock, as the C's two loads; probe and free replace a cell at `IPL_BIO` (so no
//!   completion on the same CPU reads it meanwhile). A port's record is immutable once
//!   published: what a command needs of it ([`PortInfo`]) is copied out, what a reply needs
//!   of the IDENTIFY data is built while the cell is read.
//! - `struct ata_xfer`, the first member of the controller's command block that both layers
//!   write through one pointer -> [`AtaXfer`], an owned value atascsi builds, the controller
//!   holds in its slot while the command is on the chip and gives back whole (U311,
//!   docs/IDIOMS.md). `xa->complete` and `atascsi_private` -> the closed enum `AtaDone` and
//!   the transfer's `xs`; `xs->io` is the tag plus one. Its `fis` and `packetcmd` are values
//!   the controller copies into its command table; `task` and `stimeout` are gone (UNMAP's
//!   deferral is the host port's, the time-out the controller's slot's).
//! - Buffers that are not a transfer's own data (IDENTIFY, the TRIM range list) are `DmaBuf`s
//!   of the controller's tag ([`AtaData::Owned`], U312); the transfer's own data the
//!   controller loads through its `XsMap` ([`AtaData::Xs`]).
//! - The host port's iopool is fed by `PortSource` (an `IoSource`); UNMAP under
//!   `SCSI_NOSLEEP` waits in the host port's queue (an array indexed by tag and a ring of
//!   tags, O(1) each) and one task per host port on `systq` drains it (U315), where the C
//!   queues each transfer's own task.
//! - `atascsi_attach`'s scsibus is kept in a `Mutexed` slot and taken by `atascsi_detach`,
//!   which breaks the cycle between the adapter and the bus it attached; a host port's task
//!   holds its record (`Task::set_shared`) until the record is retired. A host port and its
//!   iopool's source hold the atascsi, which holds the host port while it is published: the
//!   cycle ends when the last port goes (`atascsi_free`) or at `atascsi_detach`, where the C
//!   frees them.
//! - N7.7b: `atascsi.h`, which LZ merged into this file, is [`super::atascsi_host`] again
//!   (the merged file passed the slice's 3,400 lines).
//! - An [`AtaXfer`] goes down and comes back in its place, `&mut Option<AtaXfer>` and
//!   `&mut AtaXfer`, and what a disk answers without a read or a write is in functions that
//!   are not inlined ([`atascsi_disk_cmd_not_io`]): a layer's own copy of it, or the page of
//!   an arm not taken, would be on the kernel stack under every read (N10.4.14).
//! - Cost against the C (named for N12): each command's [`AtaXfer`] (208 bytes) moves into the
//!   controller's slot and out of it, where the C writes in place, and its 20-byte FIS is
//!   copied into the command table; an UNMAP allocates its 512-byte range list
//!   (`DmaBuf::alloc`) where the C takes a `dma_alloc` item; the port lookup is four atomic
//!   operations where the C makes two loads. No lock or `spl` is added on a command's path.

use alloc::boxed::Box;
use core::cmp::min;
use core::sync::atomic::{AtomicUsize, Ordering};

use hal::cpu::intr::{IPL_BIO, splraise};
use hal::dev::dma::{DmaBuf, DmaReq};
use hal::ds::pin::project;
use hal::mem::malloc::{M_WAITOK, MArc, MArray};
use hal::mem::pool::AnyArc;
use hal::sync::mutex::Mutexed;
use hal::sync::slot::{LoanSlot, ReadMostly};
use hal::user::{bytes_of, zeroed};
use sysdefs::base::errno::Errno;

use crate::assert::kpanic;
use crate::base::prf::{Str, printf};
use crate::base::task::{SYSTQ, Task, task_add, task_del};
use crate::base::vers::OSRELEASE;
use crate::dev::ata::atascsi_host::{
    ASAA_CAP_NCQ, ASAA_CAP_NEEDS_RESERVED, ASAA_CAP_PMP_NCQ, ATA_C_DSM, ATA_C_FLUSH_CACHE,
    ATA_C_IDENTIFY, ATA_C_IDENTIFY_PACKET, ATA_C_PACKET, ATA_C_READ_FPDMA, ATA_C_READDMA,
    ATA_C_READDMA_EXT, ATA_C_SEC_FREEZE_LOCK, ATA_C_SET_FEATURES, ATA_C_STANDBY_IMMED,
    ATA_C_WRITE_FPDMA, ATA_C_WRITEDMA, ATA_C_WRITEDMA_EXT, ATA_DSM_TRIM, ATA_DSM_TRIM_MAX_LEN,
    ATA_F_DONE, ATA_F_GET_RFIS, ATA_F_NCQ, ATA_F_PACKET, ATA_F_PIO, ATA_F_POLL, ATA_F_READ,
    ATA_F_WRITE, ATA_H2D_DEVICE_LBA, ATA_H2D_FEATURES_DIR_READ, ATA_H2D_FEATURES_DIR_WRITE,
    ATA_H2D_FEATURES_DMA, ATA_H2D_FLAGS_CMD, ATA_ID_ADD_SUPPORT_DRT, ATA_ID_DATA_SET_MGMT_TRIM,
    ATA_ID_F87_WWN, ATA_ID_FORM_MASK, ATA_ID_LALIGN, ATA_ID_LALIGN_MASK, ATA_ID_LALIGN_VALID,
    ATA_ID_P2L_SECT_MASK, ATA_ID_P2L_SECT_SET, ATA_ID_P2L_SECT_SIZE, ATA_ID_P2L_SECT_SIZESET,
    ATA_ID_P2L_SECT_VALID, ATA_ID_VALIDINFO_ULTRADMA, ATA_IDENTIFY_LOOKAHEAD,
    ATA_IDENTIFY_WRITECACHE, ATA_SATACAP_NCQ, ATA_SF_LOOKAHEAD_EN, ATA_SF_WRITECACHE_EN,
    ATA_SF_XFERMODE, ATA_SF_XFERMODE_UDMA, AtaData, AtaDone, AtaFisH2d, AtaHost, AtaIdentify,
    AtaPortType, AtaState, AtaXfer, AtascsiAttachArgs, ata_dsm_trim_desc, ata_qdepth,
};
use crate::dev::ata::pmreg::{SATA_PMP_CONTROL_PORT, SATA_PMP_MAX_PORTS};
use crate::dev::autoconf::{config_detach, config_found};
use crate::dev::bus_dma::DmaTag;
use crate::dev::device::{Aux, DevRef, M_DEVBUF};
use crate::dev::scsi::scsi_all::{
    ATA_PASSTHRU_12, ATA_PASSTHRU_16, ATA_PASSTHRU_PROTO_MASK, ATA_PASSTHRU_PROTO_NON_DATA,
    ATA_PASSTHRU_PROTO_PIO_DATAIN, ATA_PASSTHRU_PROTO_PIO_DATAOUT, INQUIRY, PREVENT_ALLOW,
    READ_CAP_16_TPE, READ_CAP_16_TPRZ, REQUEST_SENSE, SI_EVPD, SI_PG_ATA, SI_PG_DEVID,
    SI_PG_SERIAL, SI_PG_SUPPORTED, SID_CmdQue, SID_SCSI2_ALEN, SID_SCSI2_RESPONSE,
    SKEY_ILLEGAL_REQUEST, SKEY_NO_SENSE, SKEY_NOT_READY, SSD_EOM, SSD_ERRCODE_CURRENT, SSD_ILI,
    START_STOP, ScsiAtaPassthru12, ScsiAtaPassthru16, ScsiInquiry, ScsiInquiryData,
    ScsiReadCapData, ScsiReadCapData16, ScsiSenseData, ScsiVpdAta, ScsiVpdDevidHdr, ScsiVpdHdr,
    ScsiVpdSerial, T_DIRECT, TEST_UNIT_READY, VPD_ATA_COMMAND_CODE_ATA, VPD_ATA_COMMAND_CODE_ATAPI,
    VPD_DEVID_ASSOC_LU, VPD_DEVID_CODE_ASCII, VPD_DEVID_CODE_BINARY, VPD_DEVID_TYPE_NAA,
    VPD_DEVID_TYPE_T10,
};
use crate::dev::scsi::scsi_base::{
    scsi_cmd_rw_decode, scsi_copy_internal_data, scsi_done, scsi_io_get, scsi_io_put,
    scsi_iopool_init,
};
use crate::dev::scsi::scsi_disk::{
    READ_10, READ_12, READ_16, READ_CAPACITY, READ_CAPACITY_16, READ_COMMAND, SI_PG_DISK_INFO,
    SI_PG_DISK_LIMITS, SI_PG_DISK_LIMITS_LEN_THIN, SI_PG_DISK_THIN, SSS_STOP, SYNCHRONIZE_CACHE,
    ScsiReadCapacity, ScsiReadCapacity16, ScsiStartStop, ScsiSynchronizeCache, ScsiUnmap,
    ScsiUnmapData, ScsiUnmapDesc, ScsiVpdDiskInfo, ScsiVpdDiskLimits, ScsiVpdDiskThin,
    ScsiWriteSame16, UNMAP, VPD_DISK_THIN_TPU, VPD_DISK_THIN_TPWS, WRITE_10, WRITE_12, WRITE_16,
    WRITE_COMMAND, WRITE_SAME_16, WRITE_SAME_F_UNMAP,
};
use crate::dev::scsi::scsiconf::{
    _2btol, _4btol, _8btol, _lto2b, _lto4b, _lto8b, IoSource, PoolRef, SCSI_DATA_IN, SCSI_DATA_OUT,
    SCSI_NOSLEEP, SCSI_POLL, SCSI_REV_SPC3, SDEV_ATAPI, SDEV_NO_ADAPTER_TARGET, ScsiAdapter,
    ScsiIo, ScsiLink, ScsiXfer, ScsibusAttachArgs, XS_DRIVER_STUFFUP, XS_NOERROR, XS_SENSE,
    XS_TIMEOUT, XsBox, scsiprint,
};
use crate::fs::buf::Buf;
use crate::time::clock::delay;

/// `ATA_PORT_F_NCQ` (`atascsi.c`).
pub const ATA_PORT_F_NCQ: i32 = 0x1;
/// `ATA_PORT_F_TRIM` (`atascsi.c`).
pub const ATA_PORT_F_TRIM: i32 = 0x2;

/// ASC 3Ah, MEDIUM NOT PRESENT: the sense of a disk that identifies with no sectors.
const ASC_MEDIUM_NOT_PRESENT: u8 = 0x3a;

/// The 16-bit words of [`AtaIdentify`] this layer reads (`struct ata_identify`'s members).
const W_SERIAL: usize = 10;
/// `firmware`: 4 words.
const W_FIRMWARE: usize = 23;
/// `model`: 20 words.
const W_MODEL: usize = 27;
/// `validinfo`.
const W_VALIDINFO: usize = 53;
/// `addrsec`: 2 words.
const W_ADDRSEC: usize = 60;
/// `add_support`.
const W_ADD_SUPPORT: usize = 69;
/// `qdepth`.
const W_QDEPTH: usize = 75;
/// `satacap`.
const W_SATACAP: usize = 76;
/// `cmdset82`.
const W_CMDSET82: usize = 82;
/// `cmdset83`.
const W_CMDSET83: usize = 83;
/// `features87`.
const W_FEATURES87: usize = 87;
/// `ultradma`.
const W_ULTRADMA: usize = 88;
/// `addrsecxt`: 4 words.
const W_ADDRSECXT: usize = 100;
/// `p2l_sect`.
const W_P2L_SECT: usize = 106;
/// `naa_ieee_oui`: the 4 words of the WWN.
const W_NAA_IEEE_OUI: usize = 108;
/// `words_lsec`: 2 words.
const W_WORDS_LSEC: usize = 117;
/// `form`.
const W_FORM: usize = 168;
/// `data_set_mgmt`.
const W_DATA_SET_MGMT: usize = 169;
/// `rpm`.
const W_RPM: usize = 207;
/// `logical_align`.
const W_LOGICAL_ALIGN: usize = 209;

/// What a command needs of its port, copied out of the port's record.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct PortInfo {
    /// `ap_type`.
    pub ty: AtaPortType,
    /// `ap_pmp_port`.
    pub pmp_port: u8,
    /// `ap_ncqdepth`.
    pub ncqdepth: i32,
    /// `ap_features`: `ATA_PORT_F_*`.
    pub features: i32,
}

impl PortInfo {
    /// `ap->ap_pmp_port` as the FIS's flags.
    fn pmp_flags(&self) -> u8 {
        ATA_H2D_FLAGS_CMD | self.pmp_port
    }
}

/// `struct atascsi_port`: any port (of the controller or of a port multiplier) and the
/// device on it; immutable once published.
pub struct AtascsiPort {
    /// The type, port multiplier port, queue depth and features.
    info: PortInfo,
    /// `ap_identify` (all zero for a port multiplier).
    identify: AtaIdentify,
}

/// A counted [`AtascsiPort`].
pub type AtascsiPortRef = MArc<AtascsiPort>;

/// The UNMAPs of a host port waiting for its task: the transfers by tag and the tags in
/// arrival order (a ring), so each step is O(1) and the order the C's task queue keeps.
struct UnmapQ {
    /// The waiting transfers, by tag.
    xs: MArray<Option<XsBox>>,
    /// The tags waiting, from `head`.
    ring: MArray<u8>,
    /// The first tag's index in `ring`.
    head: usize,
    /// The tags waiting.
    len: usize,
}

impl UnmapQ {
    /// A queue for tags below `ncmds`.
    fn new(ncmds: usize) -> Option<Self> {
        let n = ncmds.max(1);
        Some(Self {
            xs: MArray::new(M_DEVBUF, M_WAITOK, n, |_| None)?,
            ring: MArray::new(M_DEVBUF, M_WAITOK, n, |_| 0u8)?,
            head: 0,
            len: 0,
        })
    }

    /// `xs` queued behind the others; `panic(9)` for a tag out of range or already waiting.
    fn push(&mut self, xs: XsBox) {
        let tag = xs_tag(&xs);
        let n = self.xs.len();
        match self.xs.get_mut(usize::from(tag)) {
            Some(slot @ None) => *slot = Some(xs),
            _ => kpanic(format_args!("atascsi_disk_unmap: tag {tag} cannot wait")),
        }
        self.ring[(self.head + self.len) % n] = tag;
        self.len += 1;
    }

    /// The first transfer waiting.
    fn pop(&mut self) -> Option<XsBox> {
        if self.len == 0 {
            return None;
        }
        let tag = self.ring[self.head];
        self.head = (self.head + 1) % self.ring.len();
        self.len -= 1;
        self.xs.get_mut(usize::from(tag))?.take()
    }
}

/// `struct atascsi_host_port`: a port of the controller; published while a port record of
/// it is, and dropped with the last (see the module's redesign).
pub struct AtascsiHostPort {
    /// `ahp_as`.
    core: AtascsiRef,
    /// `ahp_port`.
    port: usize,
    /// `ahp_nports`: 1, or `SATA_PMP_MAX_PORTS` with a port multiplier.
    nports: usize,
    /// `ahp_iopool`: the port's commands, from the controller (`PortSource`).
    pool: PoolRef,
    /// `ahp_ports`: `nports` cells, indexed by LUN.
    ports: MArray<ReadMostly<Option<AtascsiPortRef>>>,
    /// The cells of `ports` that hold a record.
    live: AtomicUsize,
    /// The UNMAPs waiting for `unmap_task`.
    unmap: Mutexed<UnmapQ>,
    /// Runs `atascsi_disk_unmap_task` on `systq` (each `ata_xfer`'s `task` in the C); its
    /// argument is this record while it is published.
    unmap_task: Task,
}

/// A counted [`AtascsiHostPort`].
pub type AtascsiHostPortRef = MArc<AtascsiHostPort>;

/// `struct atascsi`: the layer over one controller.
pub struct Atascsi {
    /// `as_dev`'s name, for messages.
    xname: [u8; 16],
    /// `as_cookie` and `as_methods`: the controller.
    host: Box<dyn AtaHost>,
    /// The controller's DMA tag.
    dmat: &'static dyn DmaTag,
    /// `aaa_nports` (the bus width).
    nports: usize,
    /// `aaa_ncmds`: the tags of a port are below it.
    ncmds: usize,
    /// `as_capability`.
    capability: i32,
    /// `as_ncqdepth`.
    ncqdepth: i32,
    /// `as_host_ports`: `nports` cells, indexed by target.
    host_ports: MArray<ReadMostly<Option<AtascsiHostPortRef>>>,
    /// `as_scsibus`, taken by `atascsi_detach`.
    scsibus: Mutexed<Option<DevRef>>,
}

/// A counted [`Atascsi`]: what `atascsi_attach` gives the controller driver.
pub type AtascsiRef = MArc<Atascsi>;

impl Atascsi {
    /// `atascsi_lookup_port`: `f` on the host port and the port behind `link`, with both
    /// cells read (no lock; `f` must neither sleep nor probe or free a port); `None` when
    /// either is missing.
    fn with_port<R>(
        &self,
        link: &ScsiLink,
        f: impl FnOnce(&AtascsiHostPortRef, &AtascsiPort) -> R,
    ) -> Option<R> {
        let hp_cell = self.host_ports.get(usize::from(link.target))?;
        let hp = hp_cell.read();
        let hp = hp.as_ref()?;
        let ap = hp.ports.get(usize::from(link.lun))?.read();
        let ap = ap.as_ref()?;
        Some(f(hp, ap))
    }

    /// The controller's name.
    fn xname(&self) -> Str<'_> {
        let n = self
            .xname
            .iter()
            .position(|&b| b == 0)
            .unwrap_or(self.xname.len());
        Str(&self.xname[..n])
    }
}

/// `atascsi_switch` with its softc: the adapter the scsibus calls.
pub struct AtascsiAdapter(AtascsiRef);

/// `atascsi_io_get`/`atascsi_io_put` with a host port as their cookie: the host port's iopool
/// source, a tag of the controller's port (`ScsiIo(tag + 1)`).
struct PortSource {
    /// The atascsi.
    sc: AtascsiRef,
    /// The controller's port.
    port: usize,
}

/// `atascsi_attach`: attaches the scsibus of a SATA controller (`dev`), which this layer's
/// adapter serves over `aaa`'s controller; `None` when the memory cannot be had.
pub fn atascsi_attach(dev: &DevRef, aaa: AtascsiAttachArgs) -> Option<AtascsiRef> {
    let nports = aaa.aaa_nports;
    let sc = atascsi_new(*dev.xname_bytes(), aaa)?;

    let saa = ScsibusAttachArgs {
        saa_adapter: LoanSlot::new(Some(Box::new(AtascsiAdapter(sc.clone())))),
        saa_pool: None,
        saa_wwpn: 0,
        saa_wwnn: 0,
        saa_quirks: 0,
        saa_flags: 0,
        saa_openings: 1,
        saa_adapter_target: SDEV_NO_ADAPTER_TARGET,
        saa_adapter_buswidth: nports as u16,
        saa_luns: SATA_PMP_MAX_PORTS as u8,
    };

    if let Some(bus) = config_found(dev, &Aux::Typed(&saa), Some(&scsiprint)) {
        *sc.scsibus.lock() = Some(bus);
    }

    Some(sc)
}

/// `atascsi_attach`'s record: no host port yet.
fn atascsi_new(xname: [u8; 16], aaa: AtascsiAttachArgs) -> Option<AtascsiRef> {
    let host_ports = MArray::new(M_DEVBUF, M_WAITOK, aaa.aaa_nports.max(1), |_| {
        ReadMostly::new(None)
    })?;
    MArc::new(
        M_DEVBUF,
        M_WAITOK,
        Atascsi {
            xname,
            host: aaa.aaa_host,
            dmat: aaa.aaa_dmat,
            nports: aaa.aaa_nports,
            ncmds: aaa.aaa_ncmds,
            capability: aaa.aaa_capability,
            ncqdepth: aaa.aaa_ncmds as i32,
            host_ports,
            scsibus: Mutexed::new(IPL_BIO, None),
        },
    )
}

/// `atascsi_detach`: the scsibus detached (its links freed, `atascsi_free`), then every host
/// port left retired; the error of the bus's detach, which keeps it.
pub fn atascsi_detach(sc: &AtascsiRef, flags: i32) -> Result<(), Errno> {
    let bus = sc.scsibus.lock().clone();
    if let Some(bus) = bus {
        config_detach(bus, flags)?;
        let gone = sc.scsibus.lock().take();
        drop(gone);
    }

    for cell in sc.host_ports.iter() {
        if let Some(hp) = atascsi_publish(cell, None) {
            atascsi_host_port_retire(&hp);
        }
    }

    Ok(())
}

/// A cell of a port table replaced at `IPL_BIO` (no completion on this CPU reads it while it
/// is claimed); the old value, which the caller drops after.
fn atascsi_publish<T>(cell: &ReadMostly<Option<T>>, v: Option<T>) -> Option<T> {
    let _s = splraise(IPL_BIO);
    cell.replace(v)
}

/// A new host port record of `port` with `nports` port cells and its iopool; not published.
fn atascsi_host_port_new(sc: &AtascsiRef, port: usize, nports: usize) -> AtascsiHostPortRef {
    let src = PortSource {
        sc: sc.clone(),
        port,
    };
    let Some(pool) = scsi_iopool_init(Some(Box::new(src)), M_WAITOK) else {
        kpanic(format_args!(
            "atascsi_probe: scsi_iopool_init(M_WAITOK) failed"
        ));
    };
    let Some(ports) = MArray::new(M_DEVBUF, M_WAITOK, nports, |_| ReadMostly::new(None)) else {
        kpanic(format_args!("atascsi_probe: mallocarray(M_WAITOK) failed"));
    };
    let Some(unmap) = UnmapQ::new(sc.ncmds) else {
        kpanic(format_args!("atascsi_probe: mallocarray(M_WAITOK) failed"));
    };
    let hp = AtascsiHostPort {
        core: sc.clone(),
        port,
        nports,
        pool,
        ports,
        live: AtomicUsize::new(0),
        unmap: Mutexed::new(IPL_BIO, unmap),
        unmap_task: Task::unset(),
    };
    match MArc::new(M_DEVBUF, M_WAITOK, hp) {
        Some(hp) => hp,
        None => kpanic(format_args!("atascsi_probe: malloc(M_WAITOK) failed")),
    }
}

/// A host port taken out of its cell: its task off `systq` and its argument (the record)
/// given back, the UNMAPs still waiting ended `XS_DRIVER_STUFFUP`.
fn atascsi_host_port_retire(hp: &AtascsiHostPort) {
    task_del(&SYSTQ, &hp.unmap_task);
    hp.unmap_task.clear();
    loop {
        let xs = hp.unmap.lock().pop();
        match xs {
            Some(xs) => atascsi_done(xs, XS_DRIVER_STUFFUP),
            None => break,
        }
    }
}

/// `atascsi_probe`: the adapter's `dev_probe`: asks the controller what is on the port,
/// identifies the device and sets its transfer mode, NCQ depth, write cache and look-ahead,
/// and freezes its security state.
fn atascsi_probe(sc: &AtascsiRef, link: &ScsiLink) -> Result<(), Errno> {
    let port = usize::from(link.target);
    if port >= sc.nports {
        return Err(Errno::ENXIO);
    }
    let lun = usize::from(link.lun);

    // if this is a PMP port, check it's valid
    if lun > 0 {
        let valid = sc.host_ports[port]
            .read()
            .as_ref()
            .is_some_and(|hp| lun < hp.nports);
        if !valid {
            return Err(Errno::ENXIO);
        }
    }

    let ty = sc.host.ata_probe(port, lun);
    let unsupported = |rv: Errno| {
        sc.host.ata_free(port, lun);
        Err(rv)
    };
    match ty {
        AtaPortType::Disk => {}
        AtaPortType::Atapi => link.flags_set(SDEV_ATAPI),
        AtaPortType::Pm => {
            if lun != 0 {
                printf(format_args!(
                    "{}.{}.{}: Port multipliers cannot be nested\n",
                    sc.xname(),
                    port,
                    lun
                ));
                return unsupported(Errno::ENODEV);
            }
        }
        AtaPortType::None => return unsupported(Errno::ENODEV),
    }

    let (hp, new) = if lun == 0 {
        let nports = if ty == AtaPortType::Pm {
            SATA_PMP_MAX_PORTS as usize
        } else {
            1
        };
        (atascsi_host_port_new(sc, port, nports), true)
    } else {
        let hp = sc.host_ports[port].read().as_ref().cloned();
        match hp {
            Some(hp) => (hp, false),
            None => return unsupported(Errno::ENXIO),
        }
    };

    let pmp_port = if lun == 0 {
        if ty == AtaPortType::Pm {
            SATA_PMP_CONTROL_PORT as u8
        } else {
            0
        }
    } else {
        (lun - 1) as u8
    };
    let mut info = PortInfo {
        ty,
        pmp_port,
        ncqdepth: 0,
        features: 0,
    };

    // fetch the device info, except for port multipliers
    let identify = if ty == AtaPortType::Pm {
        AtaIdentify::zeroed()
    } else {
        match atascsi_probe_identify(sc, &hp, &info, lun) {
            Ok(id) => id,
            // A new host port goes unpublished (bug 381).
            Err(rv) => return unsupported(rv),
        }
    };

    if !link.set_pool(hp.pool.clone()) {
        kpanic(format_args!("atascsi_probe: the link has a pool already"));
    }

    if ty == AtaPortType::Disk {
        atascsi_probe_disk(sc, &hp, link, &mut info, &identify, lun);
    }

    let Some(ap) = MArc::new(M_DEVBUF, M_WAITOK, AtascsiPort { info, identify }) else {
        kpanic(format_args!("atascsi_probe: malloc(M_WAITOK) failed"));
    };
    let old = atascsi_publish(&hp.ports[lun], Some(ap));
    if old.is_none() {
        hp.live.fetch_add(1, Ordering::Relaxed);
    }
    drop(old);

    if new {
        hp.unmap_task
            .set_shared(atascsi_disk_unmap_task, MArc::erase(hp.clone()));
        if let Some(old) = atascsi_publish(&sc.host_ports[port], Some(hp)) {
            atascsi_host_port_retire(&old);
        }
    }

    Ok(())
}

/// `atascsi_probe`'s IDENTIFY: devices attached to port multipliers tend not to be spun up at
/// this point, and sometimes this prevents identification from working, so it is retried a
/// few times with a fairly long delay.
fn atascsi_probe_identify(
    sc: &Atascsi,
    hp: &AtascsiHostPort,
    info: &PortInfo,
    lun: usize,
) -> Result<AtaIdentify, Errno> {
    let Some(mut buf) = atascsi_dmabuf(sc, size_of::<[u8; 512]>()) else {
        kpanic(format_args!("atascsi_probe: dma_alloc(PR_WAITOK) failed"));
    };

    let mut count = if lun > 0 { 6 } else { 2 };
    let mut rv = Err(Errno::EIO);
    while count > 0 {
        count -= 1;
        let (r, back) = atascsi_port_identify(sc, hp, info, buf);
        buf = back;
        rv = r;
        if rv.is_ok() {
            let mut bytes = [0u8; 512];
            buf.copy_out(0, &mut bytes);
            return Ok(AtaIdentify::from_bytes(bytes));
        }
        if count > 0 {
            delay(5_000_000);
        }
    }

    match rv {
        Ok(()) => Err(Errno::EIO),
        Err(e) => Err(e),
    }
}

/// `atascsi_probe` for a disk: its transfer mode, NCQ depth and openings, TRIM, write cache
/// and look-ahead, and FREEZE LOCK.
fn atascsi_probe_disk(
    sc: &Atascsi,
    hp: &AtascsiHostPort,
    link: &ScsiLink,
    info: &mut PortInfo,
    id: &AtaIdentify,
    lun: usize,
) {
    // Early SATA drives (as well as PATA drives) need to have their transfer mode set
    // properly, otherwise commands that use DMA will time out.
    if id.word(W_VALIDINFO) & ATA_ID_VALIDINFO_ULTRADMA != 0 {
        let ultradma = id.word(W_ULTRADMA);
        if let Some(i) = (0..=7u8).rev().find(|i| ultradma & (1 << i) != 0) {
            let _ =
                atascsi_port_set_features(sc, hp, info, ATA_SF_XFERMODE, ATA_SF_XFERMODE_UDMA | i);
        }
    }

    if sc.capability & ASAA_CAP_NCQ != 0
        && id.word(W_SATACAP) & ATA_SATACAP_NCQ != 0
        && (lun == 0 || sc.capability & ASAA_CAP_PMP_NCQ != 0)
    {
        info.ncqdepth = ata_qdepth(id.word(W_QDEPTH));
        let mut qdepth = min(info.ncqdepth, sc.ncqdepth);
        if sc.capability & ASAA_CAP_NEEDS_RESERVED != 0 {
            qdepth -= 1;
        }

        if qdepth > 1 {
            info.features |= ATA_PORT_F_NCQ;

            // Raise the number of openings
            let openings = qdepth as u16;
            link.openings.store(openings, Ordering::Relaxed);

            // XXX for directly attached devices, throw away any xfers that have tag numbers
            // higher than what the device supports (kept: an io the loop does not take
            // stays in the pool, and its command goes out without NCQ).
            if lun == 0 {
                while qdepth > 0 {
                    qdepth -= 1;
                    let Some(io) = scsi_io_get(&hp.pool, SCSI_NOSLEEP) else {
                        break;
                    };
                    if io.0 - 1 < usize::from(openings) {
                        scsi_io_put(&hp.pool, io);
                    }
                }
            }
        }
    }

    if id.word(W_DATA_SET_MGMT) & ATA_ID_DATA_SET_MGMT_TRIM != 0 {
        info.features |= ATA_PORT_F_TRIM;
    }

    let cmdset = id.word(W_CMDSET82);

    // Enable write cache if supported
    if cmdset & ATA_IDENTIFY_WRITECACHE != 0 {
        // We don't care if it fails.
        let _ = atascsi_port_set_features(sc, hp, info, ATA_SF_WRITECACHE_EN, 0);
    }

    // Enable read lookahead if supported
    if cmdset & ATA_IDENTIFY_LOOKAHEAD != 0 {
        // We don't care if it fails.
        let _ = atascsi_port_set_features(sc, hp, info, ATA_SF_LOOKAHEAD_EN, 0);
    }

    // FREEZE LOCK the device so malicious users can't lock it on us. As there is no harm in
    // issuing this to devices that don't support the security feature set we just send it,
    // and don't bother checking if the device sends a command abort to tell us it doesn't
    // support it
    let tag = atascsi_port_xa(hp);
    let mut xa = AtaXfer::new(hp.port, info.pmp_port, tag, AtaDone::Polled);
    xa.fis.command = ATA_C_SEC_FREEZE_LOCK;
    xa.flags = ATA_F_POLL;
    xa.timeout = 1000;
    let _ = ata_polled(sc, hp, xa); // we don't care if it doesn't work
}

/// `scsi_io_get(&ahp->ahp_iopool, SCSI_NOSLEEP)` and the C's "no free xfers on a new port"
/// panic: a tag for an internal command.
fn atascsi_port_xa(hp: &AtascsiHostPort) -> u8 {
    match scsi_io_get(&hp.pool, SCSI_NOSLEEP) {
        Some(io) => io_tag(io),
        None => kpanic(format_args!("no free xfers on a new port")),
    }
}

/// `atascsi_free`: the adapter's `dev_free`: forgets a port, and its host port with the last
/// port of it.
fn atascsi_free(sc: &AtascsiRef, link: &ScsiLink) {
    let port = usize::from(link.target);
    let Some(cell) = sc.host_ports.get(port) else {
        return;
    };
    let Some(hp) = cell.read().as_ref().cloned() else {
        return;
    };

    let lun = usize::from(link.lun);
    let Some(pcell) = hp.ports.get(lun) else {
        return;
    };

    if atascsi_publish(pcell, None).is_some() {
        hp.live.fetch_sub(1, Ordering::Relaxed);
    }

    sc.host.ata_free(port, lun);

    if hp.live.load(Ordering::Relaxed) == 0 {
        // The last port of the host port is gone: the host port goes (bug 382), unless a
        // probe has published another meanwhile.
        let old = atascsi_publish(cell, None);
        match old {
            Some(old) if MArc::ptr_eq(&old, &hp) => atascsi_host_port_retire(&old),
            Some(other) => {
                let back = atascsi_publish(cell, Some(other));
                drop(back);
            }
            None => {}
        }
    }
}

/// `atascsi_cmd`: the adapter's `scsi_cmd`.
fn atascsi_cmd(sc: &AtascsiRef, xs: XsBox) {
    let Some(ap) = sc.with_port(xs.link(), |_, ap| ap.info) else {
        return atascsi_done(xs, XS_DRIVER_STUFFUP);
    };

    match ap.ty {
        AtaPortType::Disk => atascsi_disk_cmd(sc, &ap, xs),
        AtaPortType::Atapi => atascsi_atapi_cmd(sc, &ap, xs),
        AtaPortType::Pm => atascsi_pmp_cmd(xs),
        AtaPortType::None => atascsi_done(xs, XS_DRIVER_STUFFUP),
    }
}

/// The FIS of a read or write of `sector_count` blocks at `lba` by the transfer in slot
/// `tag`: NCQ when `ncq`, else LBA48 when the transfer needs it, else LBA28. `fis` keeps the
/// members the C does not set.
pub fn atascsi_disk_rw_fis(
    fis: &mut AtaFisH2d,
    pmp_flags: u8,
    write: bool,
    ncq: bool,
    tag: u8,
    lba: u64,
    sector_count: u32,
) {
    fis.flags = pmp_flags;
    fis.lba_low = (lba & 0xff) as u8;
    fis.lba_mid = ((lba >> 8) & 0xff) as u8;
    fis.lba_high = ((lba >> 16) & 0xff) as u8;

    if ncq {
        // Use NCQ
        fis.command = if write {
            ATA_C_WRITE_FPDMA
        } else {
            ATA_C_READ_FPDMA
        };
        fis.device = ATA_H2D_DEVICE_LBA;
        fis.lba_low_exp = ((lba >> 24) & 0xff) as u8;
        fis.lba_mid_exp = ((lba >> 32) & 0xff) as u8;
        fis.lba_high_exp = ((lba >> 40) & 0xff) as u8;
        fis.sector_count = tag << 3;
        fis.features = (sector_count & 0xff) as u8;
        fis.features_exp = ((sector_count >> 8) & 0xff) as u8;
    } else if sector_count > 0x100 || lba > 0xfffffff {
        // Use LBA48
        fis.command = if write {
            ATA_C_WRITEDMA_EXT
        } else {
            ATA_C_READDMA_EXT
        };
        fis.device = ATA_H2D_DEVICE_LBA;
        fis.lba_low_exp = ((lba >> 24) & 0xff) as u8;
        fis.lba_mid_exp = ((lba >> 32) & 0xff) as u8;
        fis.lba_high_exp = ((lba >> 40) & 0xff) as u8;
        fis.sector_count = (sector_count & 0xff) as u8;
        fis.sector_count_exp = ((sector_count >> 8) & 0xff) as u8;
    } else {
        // Use LBA
        fis.command = if write { ATA_C_WRITEDMA } else { ATA_C_READDMA };
        fis.device = ATA_H2D_DEVICE_LBA | ((lba >> 24) & 0x0f) as u8;
        fis.sector_count = (sector_count & 0xff) as u8;
    }
}

/// `atascsi_disk_cmd`: a command for a disk.
fn atascsi_disk_cmd(sc: &AtascsiRef, ap: &PortInfo, xs: XsBox) {
    let flags = match xs.cmd.opcode {
        READ_COMMAND | READ_10 | READ_12 | READ_16 => ATA_F_READ,
        // deal with io outside the switch
        WRITE_COMMAND | WRITE_10 | WRITE_12 | WRITE_16 => ATA_F_WRITE,

        _ => return atascsi_disk_cmd_not_io(sc, ap, xs),
    };

    let (lba, sector_count) = scsi_cmd_rw_decode(&xs.cmd);
    if (lba >> 48) != 0 || (sector_count >> 16) != 0 {
        return atascsi_done(xs, XS_DRIVER_STUFFUP);
    }

    let tag = xs_tag(&xs);
    let poll = xs.flags & SCSI_POLL != 0;
    let ncq = ap.features & ATA_PORT_F_NCQ != 0 && i32::from(tag) < ap.ncqdepth && !poll;

    let mut cmd = None;
    let xa = AtaXfer::place(&mut cmd, xs_port(&xs), ap.pmp_port, tag, AtaDone::DiskCmd);
    xa.flags = flags;
    if ncq {
        xa.flags |= ATA_F_NCQ;
    }
    atascsi_disk_rw_fis(
        &mut xa.fis,
        ap.pmp_flags(),
        flags & ATA_F_WRITE != 0,
        ncq,
        tag,
        lba,
        sector_count,
    );
    if poll {
        xa.flags |= ATA_F_POLL;
    }
    xa.data = AtaData::Xs;
    xa.datalen = xs.datalen;
    xa.timeout = xs.timeout.max(0) as u32;
    xa.xs = Some(xs);

    ata_exec(sc, &mut cmd);
}

/// `atascsi_disk_cmd`'s switch but for the reads and the writes. Not inlined: the pages and the
/// range lists that these build on the stack are not to be under every read and write.
#[inline(never)]
fn atascsi_disk_cmd_not_io(sc: &AtascsiRef, ap: &PortInfo, xs: XsBox) {
    match xs.cmd.opcode {
        WRITE_SAME_16 => atascsi_disk_write_same_16(sc, ap, xs),
        UNMAP => atascsi_disk_unmap(sc, xs),

        SYNCHRONIZE_CACHE => atascsi_disk_sync(sc, ap, xs),
        REQUEST_SENSE => atascsi_disk_sense(xs),
        INQUIRY => atascsi_disk_inq(sc, xs),
        READ_CAPACITY => atascsi_disk_capacity(sc, xs),
        READ_CAPACITY_16 => atascsi_disk_capacity16(sc, xs),

        ATA_PASSTHRU_12 => atascsi_passthru_12(sc, ap, xs),
        ATA_PASSTHRU_16 => atascsi_passthru_16(sc, ap, xs),

        START_STOP => atascsi_disk_start_stop(sc, ap, xs),

        TEST_UNIT_READY | PREVENT_ALLOW => atascsi_done(xs, XS_NOERROR),

        _ => atascsi_done(xs, XS_DRIVER_STUFFUP),
    }
}

/// The `XS_*` of a finished command, and the C's panic on any other state (`what` names the
/// completion).
fn atascsi_xs_error(state: AtaState, what: &str) -> i32 {
    match state {
        AtaState::Complete => XS_NOERROR,
        // fake sense?
        AtaState::Error => XS_DRIVER_STUFFUP,
        AtaState::Timeout => XS_TIMEOUT,
        s => kpanic(format_args!(
            "{what}: unexpected ata_xfer state ({})",
            s as i32
        )),
    }
}

/// `atascsi_disk_cmd_done`.
fn atascsi_disk_cmd_done(xa: &mut AtaXfer) {
    let mut xs = xa.take_xs("atascsi_disk_cmd_done");

    xs.error = atascsi_xs_error(xa.state, "atascsi_disk_cmd_done");
    xs.resid = xa.resid;

    scsi_done(xs);
}

/// `atascsi_disk_inq`: INQUIRY, standard or a VPD page.
fn atascsi_disk_inq(sc: &Atascsi, xs: XsBox) {
    if xs.cmdlen != size_of::<ScsiInquiry>() {
        return atascsi_done(xs, XS_DRIVER_STUFFUP);
    }

    let inq = *xs.cmd_as::<ScsiInquiry>();
    if inq.flags & SI_EVPD != 0 {
        match inq.pagecode {
            SI_PG_SUPPORTED => atascsi_disk_vpd_supported(sc, xs),
            SI_PG_SERIAL => atascsi_disk_vpd_serial(sc, xs),
            SI_PG_DEVID => atascsi_disk_vpd_ident(sc, xs),
            SI_PG_ATA => atascsi_disk_vpd_ata(sc, xs),
            SI_PG_DISK_LIMITS => atascsi_disk_vpd_limits(sc, xs),
            SI_PG_DISK_INFO => atascsi_disk_vpd_info(sc, xs),
            SI_PG_DISK_THIN => atascsi_disk_vpd_thin(sc, xs),
            _ => atascsi_done(xs, XS_DRIVER_STUFFUP),
        }
    } else {
        atascsi_disk_inquiry(sc, xs);
    }
}

/// `bcopy(&pg, xs->data, MIN(sizeof(pg), xs->datalen)); atascsi_done(xs, XS_NOERROR)`
/// (`XS_DRIVER_STUFFUP` when the data cannot be written: see the module's deviations).
fn atascsi_copy_reply(mut xs: XsBox, reply: &[u8]) {
    let n = min(reply.len(), xs.datalen);
    let error = if n == 0 || xs.data_write(0, &reply[..n]).is_ok() {
        XS_NOERROR
    } else {
        XS_DRIVER_STUFFUP
    };
    atascsi_done(xs, error);
}

/// The standard INQUIRY data of an ATA disk with IDENTIFY data `id`.
pub fn atascsi_inquiry_data(id: &AtaIdentify) -> ScsiInquiryData {
    let mut inq: ScsiInquiryData = zeroed();

    inq.device = T_DIRECT;
    inq.version = SCSI_REV_SPC3;
    inq.response_format = SID_SCSI2_RESPONSE;
    inq.additional_length = SID_SCSI2_ALEN as u8;
    inq.flags |= SID_CmdQue;
    inq.vendor.copy_from_slice(b"ATA     ");
    ata_swapcopy(id.field(W_MODEL, 40), &mut inq.product);
    ata_swapcopy(id.field(W_FIRMWARE, 8), &mut inq.revision);

    inq
}

/// `atascsi_disk_inquiry`: the standard INQUIRY data.
fn atascsi_disk_inquiry(sc: &Atascsi, mut xs: XsBox) {
    let Some(inq) = sc.with_port(xs.link(), |_, ap| atascsi_inquiry_data(&ap.identify)) else {
        return atascsi_done(xs, XS_DRIVER_STUFFUP);
    };

    scsi_copy_internal_data(&mut xs, bytes_of(core::slice::from_ref(&inq)));

    atascsi_done(xs, XS_NOERROR);
}

/// `atascsi_disk_vpd_supported`: VPD page 0, the supported pages.
fn atascsi_disk_vpd_supported(sc: &Atascsi, xs: XsBox) {
    let Some(features) = sc.with_port(xs.link(), |_, ap| ap.info.features) else {
        return atascsi_done(xs, XS_DRIVER_STUFFUP);
    };
    let fat = usize::from(features & ATA_PORT_F_TRIM == 0);

    // struct { struct scsi_vpd_hdr hdr; u_int8_t list[7]; }
    let hl = size_of::<ScsiVpdHdr>();
    let mut pg = [0u8; size_of::<ScsiVpdHdr>() + 7];
    let mut hdr: ScsiVpdHdr = zeroed();
    hdr.device = T_DIRECT;
    hdr.page_code = SI_PG_SUPPORTED;
    _lto2b(7 - fat as u32, &mut hdr.page_length);
    pg[..hl].copy_from_slice(bytes_of(core::slice::from_ref(&hdr)));
    pg[hl..].copy_from_slice(&[
        SI_PG_SUPPORTED,
        SI_PG_SERIAL,
        SI_PG_DEVID,
        SI_PG_ATA,
        SI_PG_DISK_LIMITS,
        SI_PG_DISK_INFO,
        SI_PG_DISK_THIN, // "trimmed" if fat. get it? tehe.
    ]);

    atascsi_copy_reply(xs, &pg[..pg.len() - fat]);
}

/// `atascsi_disk_vpd_serial`: VPD page 80h, the serial number.
fn atascsi_disk_vpd_serial(sc: &Atascsi, xs: XsBox) {
    let Some(pg) = sc.with_port(xs.link(), |_, ap| {
        let serial = ap.identify.field(W_SERIAL, 20);
        let mut pg: ScsiVpdSerial = zeroed();
        pg.hdr.device = T_DIRECT;
        pg.hdr.page_code = SI_PG_SERIAL;
        _lto2b(serial.len() as u32, &mut pg.hdr.page_length);
        ata_swapcopy(serial, &mut pg.serial[..serial.len()]);
        pg
    }) else {
        return atascsi_done(xs, XS_DRIVER_STUFFUP);
    };

    atascsi_copy_reply(xs, bytes_of(core::slice::from_ref(&pg)));
}

/// The device identification VPD page (83h) of an ATA disk: its WWN when it reports one,
/// else a T10 vendor identifier made of "ATA", the model and the serial number. Returns the
/// page and its length.
pub fn atascsi_vpd_ident_page(id: &AtaIdentify) -> ([u8; 76], usize) {
    // struct { struct scsi_vpd_hdr hdr; struct scsi_vpd_devid_hdr devid_hdr;
    //     u_int8_t devid[68]; }
    let mut pg = [0u8; 76];
    let hl = size_of::<ScsiVpdHdr>();
    let hdrs = hl + size_of::<ScsiVpdDevidHdr>();
    let mut devid_hdr: ScsiVpdDevidHdr = zeroed();
    let mut pg_len;

    if id.word(W_FEATURES87) & ATA_ID_F87_WWN != 0 {
        pg_len = 8;

        devid_hdr.pi_code = VPD_DEVID_CODE_BINARY;
        devid_hdr.flags = VPD_DEVID_ASSOC_LU | VPD_DEVID_TYPE_NAA;

        ata_swapcopy(
            id.field(W_NAA_IEEE_OUI, pg_len),
            &mut pg[hdrs..hdrs + pg_len],
        );
    } else {
        pg_len = 68;

        devid_hdr.pi_code = VPD_DEVID_CODE_ASCII;
        devid_hdr.flags = VPD_DEVID_ASSOC_LU | VPD_DEVID_TYPE_T10;

        let p = &mut pg[hdrs..];
        p[..8].copy_from_slice(b"ATA     ");
        ata_swapcopy(id.field(W_MODEL, 40), &mut p[8..48]);
        ata_swapcopy(id.field(W_SERIAL, 20), &mut p[48..68]);
    }

    devid_hdr.len = pg_len as u8;
    pg_len += size_of::<ScsiVpdDevidHdr>();

    let mut hdr: ScsiVpdHdr = zeroed();
    hdr.device = T_DIRECT;
    hdr.page_code = SI_PG_DEVID;
    _lto2b(pg_len as u32, &mut hdr.page_length);
    pg_len += hl;

    pg[..hl].copy_from_slice(bytes_of(core::slice::from_ref(&hdr)));
    pg[hl..hdrs].copy_from_slice(bytes_of(core::slice::from_ref(&devid_hdr)));

    (pg, pg_len)
}

/// `atascsi_disk_vpd_ident`: VPD page 83h, the device identification.
fn atascsi_disk_vpd_ident(sc: &Atascsi, xs: XsBox) {
    let Some((pg, pg_len)) = sc.with_port(xs.link(), |_, ap| atascsi_vpd_ident_page(&ap.identify))
    else {
        return atascsi_done(xs, XS_DRIVER_STUFFUP);
    };

    atascsi_copy_reply(xs, &pg[..pg_len]);
}

/// `memset(dst, ' ', sizeof(dst)); memcpy(dst, src, MIN(strlen(src), sizeof(dst)))`.
fn atascsi_pad(dst: &mut [u8], src: &[u8]) {
    dst.fill(b' ');
    let n = min(src.len(), dst.len());
    dst[..n].copy_from_slice(&src[..n]);
}

/// The ATA information VPD page (89h) of a port.
fn atascsi_vpd_ata_page(ap: &AtascsiPort) -> ScsiVpdAta {
    let mut pg: ScsiVpdAta = zeroed();

    pg.hdr.device = T_DIRECT;
    pg.hdr.page_code = SI_PG_ATA;
    _lto2b(
        (size_of::<ScsiVpdAta>() - size_of::<ScsiVpdHdr>()) as u32,
        &mut pg.hdr.page_length,
    );

    atascsi_pad(&mut pg.sat_vendor, b"OpenBSD");
    atascsi_pad(&mut pg.sat_product, b"atascsi");
    atascsi_pad(&mut pg.sat_revision, OSRELEASE.as_bytes());

    // XXX device signature

    match ap.info.ty {
        AtaPortType::Disk => pg.command_code = VPD_ATA_COMMAND_CODE_ATA,
        AtaPortType::Atapi => pg.command_code = VPD_ATA_COMMAND_CODE_ATAPI,
        AtaPortType::None | AtaPortType::Pm => {}
    }

    pg.identify.copy_from_slice(ap.identify.as_bytes());

    pg
}

/// `atascsi_disk_vpd_ata`: VPD page 89h, the ATA information.
fn atascsi_disk_vpd_ata(sc: &Atascsi, xs: XsBox) {
    let Some(pg) = sc.with_port(xs.link(), |_, ap| atascsi_vpd_ata_page(ap)) else {
        return atascsi_done(xs, XS_DRIVER_STUFFUP);
    };

    atascsi_copy_reply(xs, bytes_of(core::slice::from_ref(&pg)));
}

/// `atascsi_disk_vpd_limits`: VPD page B0h, the block limits.
fn atascsi_disk_vpd_limits(sc: &Atascsi, xs: XsBox) {
    let Some(pg) = sc.with_port(xs.link(), |_, ap| {
        let mut pg: ScsiVpdDiskLimits = zeroed();
        pg.hdr.device = T_DIRECT;
        pg.hdr.page_code = SI_PG_DISK_LIMITS;
        _lto2b(
            u32::from(SI_PG_DISK_LIMITS_LEN_THIN),
            &mut pg.hdr.page_length,
        );

        _lto2b(
            1 << ata_identify_block_l2p_exp(&ap.identify),
            &mut pg.optimal_xfer_granularity,
        );

        if ap.info.features & ATA_PORT_F_TRIM != 0 {
            // ATA only supports 65535 blocks per TRIM descriptor, so avoid having to split
            // UNMAP descriptors and overflow the page limit by using that as a max.
            _lto4b(ATA_DSM_TRIM_MAX_LEN, &mut pg.max_unmap_lba_count);
            _lto4b(512 / 8, &mut pg.max_unmap_desc_count);
        }
        pg
    }) else {
        return atascsi_done(xs, XS_DRIVER_STUFFUP);
    };

    atascsi_copy_reply(xs, bytes_of(core::slice::from_ref(&pg)));
}

/// `atascsi_disk_vpd_info`: VPD page B1h, the block device characteristics.
fn atascsi_disk_vpd_info(sc: &Atascsi, xs: XsBox) {
    let Some(pg) = sc.with_port(xs.link(), |_, ap| {
        let id = &ap.identify;
        let mut pg: ScsiVpdDiskInfo = zeroed();
        pg.hdr.device = T_DIRECT;
        pg.hdr.page_code = SI_PG_DISK_INFO;
        _lto2b(
            (size_of::<ScsiVpdDiskInfo>() - size_of::<ScsiVpdHdr>()) as u32,
            &mut pg.hdr.page_length,
        );

        _lto2b(u32::from(id.word(W_RPM)), &mut pg.rpm);
        pg.form_factor = (id.word(W_FORM) & ATA_ID_FORM_MASK) as u8;
        pg
    }) else {
        return atascsi_done(xs, XS_DRIVER_STUFFUP);
    };

    atascsi_copy_reply(xs, bytes_of(core::slice::from_ref(&pg)));
}

/// `atascsi_disk_vpd_thin`: VPD page B2h, logical block provisioning (TRIM).
fn atascsi_disk_vpd_thin(sc: &Atascsi, xs: XsBox) {
    let Some(features) = sc.with_port(xs.link(), |_, ap| ap.info.features) else {
        return atascsi_done(xs, XS_DRIVER_STUFFUP);
    };
    if features & ATA_PORT_F_TRIM == 0 {
        return atascsi_done(xs, XS_DRIVER_STUFFUP);
    }

    let mut pg: ScsiVpdDiskThin = zeroed();
    pg.hdr.device = T_DIRECT;
    pg.hdr.page_code = SI_PG_DISK_THIN;
    _lto2b(
        (size_of::<ScsiVpdDiskThin>() - size_of::<ScsiVpdHdr>()) as u32,
        &mut pg.hdr.page_length,
    );

    pg.flags = VPD_DISK_THIN_TPU | VPD_DISK_THIN_TPWS;

    atascsi_copy_reply(xs, bytes_of(core::slice::from_ref(&pg)));
}

/// `atascsi_disk_write_same_16`: WRITE SAME(16) with UNMAP, as one TRIM range.
fn atascsi_disk_write_same_16(sc: &Atascsi, ap: &PortInfo, mut xs: XsBox) {
    if xs.cmdlen != size_of::<ScsiWriteSame16>() {
        return atascsi_done(xs, XS_DRIVER_STUFFUP);
    }

    let cdb = *xs.cmd_as::<ScsiWriteSame16>();

    if cdb.flags & WRITE_SAME_F_UNMAP == 0 || ap.features & ATA_PORT_F_TRIM == 0 {
        // generate sense data
        return atascsi_done(xs, XS_DRIVER_STUFFUP);
    }

    if xs.datalen < 512 {
        // generate sense data
        return atascsi_done(xs, XS_DRIVER_STUFFUP);
    }

    let lba = _8btol(&cdb.lba);
    let length = _4btol(&cdb.length);

    if length > ATA_DSM_TRIM_MAX_LEN {
        // XXX we dont support requests over 65535 blocks
        return atascsi_done(xs, XS_DRIVER_STUFFUP);
    }

    // TRIM sends a list of blocks to discard in the databuf.
    let mut list = [0u8; 512];
    list[..8].copy_from_slice(&ata_dsm_trim_desc(lba, length).to_le_bytes());
    if xs.data_write(0, &list).is_err() {
        return atascsi_done(xs, XS_DRIVER_STUFFUP);
    }

    let tag = xs_tag(&xs);
    let mut cmd = None;
    let xa = AtaXfer::place(
        &mut cmd,
        xs_port(&xs),
        ap.pmp_port,
        tag,
        AtaDone::WriteSame16,
    );
    xa.data = AtaData::Xs;
    xa.datalen = 512;
    xa.flags = ATA_F_WRITE;
    if xs.flags & SCSI_POLL != 0 {
        xa.flags |= ATA_F_POLL;
    }
    xa.timeout = xs.timeout.max(45000) as u32;
    xa.fis.command = ATA_C_DSM;
    xa.fis.features = ATA_DSM_TRIM;
    xa.fis.sector_count = 1;
    xa.xs = Some(xs);

    ata_exec(sc, &mut cmd);
}

/// `atascsi_disk_write_same_16_done`.
fn atascsi_disk_write_same_16_done(xa: &mut AtaXfer) {
    let mut xs = xa.take_xs("atascsi_disk_write_same_16_done");

    xs.error = atascsi_xs_error(xa.state, "atascsi_disk_write_same_16_done");

    scsi_done(xs);
}

/// `atascsi_disk_unmap`: UNMAP, checked here and turned into TRIM ranges by
/// `atascsi_disk_unmap_trim`, on the host port's task when the transfer may not sleep.
fn atascsi_disk_unmap(sc: &AtascsiRef, xs: XsBox) {
    if xs.flags & SCSI_POLL != 0 || xs.cmdlen != size_of::<ScsiUnmap>() {
        return atascsi_done(xs, XS_DRIVER_STUFFUP);
    }

    let len = _2btol(&xs.cmd_as::<ScsiUnmap>().list_len) as usize;
    let hl = size_of::<ScsiUnmapData>();
    if xs.datalen != len || len < hl {
        return atascsi_done(xs, XS_DRIVER_STUFFUP);
    }

    let mut unmap = [0u8; size_of::<ScsiUnmapData>()];
    if xs.data_read(0, &mut unmap).is_err() || _2btol(&unmap[0..2]) as usize != len {
        return atascsi_done(xs, XS_DRIVER_STUFFUP);
    }

    let len = _2btol(&unmap[2..4]) as usize;
    if len != xs.datalen - hl {
        return atascsi_done(xs, XS_DRIVER_STUFFUP);
    }

    if len < size_of::<ScsiUnmapDesc>() {
        // no work, no error according to sbc3
        return atascsi_done(xs, XS_NOERROR);
    }

    if len > size_of::<ScsiUnmapDesc>() * 64 {
        // more work than we advertised
        return atascsi_done(xs, XS_DRIVER_STUFFUP);
    }

    // let's go
    if xs.flags & SCSI_NOSLEEP != 0 {
        let Some(hp) = sc.with_port(xs.link(), |hp, _| hp.clone()) else {
            return atascsi_done(xs, XS_DRIVER_STUFFUP);
        };
        hp.unmap.lock().push(xs);
        task_add(&SYSTQ, project(hp.as_pin(), |h| &h.unmap_task));
    } else {
        // we can already sleep for memory
        atascsi_disk_unmap_trim(sc, xs);
    }
}

/// `atascsi_disk_unmap_task`: a host port's task, which issues the UNMAPs waiting on it.
fn atascsi_disk_unmap_task(arg: &AnyArc) {
    let Some(hp) = arg.downcast_ref::<AtascsiHostPort>() else {
        kpanic(format_args!(
            "atascsi_disk_unmap_task: not a host port's task"
        ));
    };
    loop {
        let xs = hp.unmap.lock().pop();
        match xs {
            Some(xs) => atascsi_disk_unmap_trim(&hp.core, xs),
            None => break,
        }
    }
}

/// `atascsi_disk_unmap_task`'s work on one transfer: builds its TRIM ranges and issues them.
fn atascsi_disk_unmap_trim(sc: &AtascsiRef, xs: XsBox) {
    let Some(ap) = sc.with_port(xs.link(), |_, ap| ap.info) else {
        return atascsi_done(xs, XS_DRIVER_STUFFUP);
    };
    let Some(mut trims) = atascsi_dmabuf(sc, 512) else {
        return atascsi_done(xs, XS_DRIVER_STUFFUP);
    };

    let hl = size_of::<ScsiUnmapData>();
    let dl = size_of::<ScsiUnmapDesc>();
    let n = (xs.datalen - hl) / dl;
    let mut d = [0u8; size_of::<ScsiUnmapDesc>()];
    for i in 0..n {
        if xs.data_read(hl + i * dl, &mut d).is_err() {
            return atascsi_done(xs, XS_DRIVER_STUFFUP);
        }
        let blocks = _4btol(&d[8..12]);
        if blocks > ATA_DSM_TRIM_MAX_LEN {
            // fail: the list goes with `trims` (bug 380)
            return atascsi_done(xs, XS_DRIVER_STUFFUP);
        }

        let desc = ata_dsm_trim_desc(_8btol(&d[0..8]), blocks);
        // At most 64 descriptors (atascsi_disk_unmap checked): within the 512 bytes.
        trims.copy_in(i * 8, &desc.to_le_bytes());
    }

    let tag = xs_tag(&xs);
    let mut cmd = None;
    let xa = AtaXfer::place(&mut cmd, xs_port(&xs), ap.pmp_port, tag, AtaDone::Unmap);
    xa.data = AtaData::Owned(trims);
    xa.datalen = 512;
    xa.flags = ATA_F_WRITE;
    xa.timeout = xs.timeout.max(45000) as u32;
    xa.fis.command = ATA_C_DSM;
    xa.fis.features = ATA_DSM_TRIM;
    xa.fis.sector_count = 1;
    xa.xs = Some(xs);

    ata_exec(sc, &mut cmd);
}

/// `atascsi_disk_unmap_done`: the range list goes with the transfer.
fn atascsi_disk_unmap_done(xa: &mut AtaXfer) {
    let mut xs = xa.take_xs("atascsi_disk_unmap_done");

    xa.data = AtaData::None;

    xs.error = atascsi_xs_error(xa.state, "atascsi_disk_unmap_done");

    scsi_done(xs);
}

/// `atascsi_disk_sync`: SYNCHRONIZE CACHE as FLUSH CACHE.
fn atascsi_disk_sync(sc: &Atascsi, ap: &PortInfo, xs: XsBox) {
    if xs.cmdlen != size_of::<ScsiSynchronizeCache>() {
        return atascsi_done(xs, XS_DRIVER_STUFFUP);
    }

    let tag = xs_tag(&xs);
    let mut cmd = None;
    let xa = AtaXfer::place(&mut cmd, xs_port(&xs), ap.pmp_port, tag, AtaDone::Sync);
    xa.datalen = 0;
    xa.flags = ATA_F_READ;
    // Spec says flush cache can take >30 sec, so give it at least 45.
    xa.timeout = xs.timeout.max(45000) as u32;
    if xs.flags & SCSI_POLL != 0 {
        xa.flags |= ATA_F_POLL;
    }
    xa.fis.command = ATA_C_FLUSH_CACHE;
    xa.fis.device = 0;
    xa.xs = Some(xs);

    ata_exec(sc, &mut cmd);
}

/// `atascsi_disk_sync_done`.
fn atascsi_disk_sync_done(xa: &mut AtaXfer) {
    let mut xs = xa.take_xs("atascsi_disk_sync_done");

    xs.error = match xa.state {
        AtaState::Complete => XS_NOERROR,

        s @ (AtaState::Error | AtaState::Timeout) => {
            let timeout = s == AtaState::Timeout;
            printf(format_args!(
                "atascsi_disk_sync_done: {}\n",
                if timeout { "timeout" } else { "error" }
            ));
            if timeout {
                XS_TIMEOUT
            } else {
                XS_DRIVER_STUFFUP
            }
        }

        s => kpanic(format_args!(
            "atascsi_disk_sync_done: unexpected ata_xfer state ({})",
            s as i32
        )),
    };

    scsi_done(xs);
}

/// `ata_identify_blocks`: the device's block count (the C's `blocks - 1`, the last LBA, wraps
/// for 0 blocks: bug 377; READ CAPACITY subtracts the one itself).
pub fn ata_identify_blocks(id: &AtaIdentify) -> u64 {
    let mut blocks: u64 = 0;

    if id.word(W_CMDSET83) & 0x0400 != 0 {
        // LBA48 feature set supported
        for i in (0..4).rev() {
            blocks <<= 16;
            blocks += u64::from(id.word(W_ADDRSECXT + i));
        }
    } else {
        blocks = u64::from(id.word(W_ADDRSEC + 1));
        blocks <<= 16;
        blocks += u64::from(id.word(W_ADDRSEC));
    }

    blocks
}

/// `ata_identify_blocksize`: the logical sector size.
pub fn ata_identify_blocksize(id: &AtaIdentify) -> u32 {
    let mut blocksize: u32 = 512;
    let p2l_sect = id.word(W_P2L_SECT);

    if (p2l_sect & ATA_ID_P2L_SECT_MASK) == ATA_ID_P2L_SECT_VALID
        && p2l_sect & ATA_ID_P2L_SECT_SIZESET != 0
    {
        blocksize = u32::from(id.word(W_WORDS_LSEC + 1));
        blocksize <<= 16;
        blocksize += u32::from(id.word(W_WORDS_LSEC));
        blocksize <<= 1;
    }

    blocksize
}

/// `ata_identify_block_l2p_exp`: logical sectors per physical sector, as a shift.
pub fn ata_identify_block_l2p_exp(id: &AtaIdentify) -> u32 {
    let mut exponent = 0;
    let p2l_sect = id.word(W_P2L_SECT);

    if (p2l_sect & ATA_ID_P2L_SECT_MASK) == ATA_ID_P2L_SECT_VALID
        && p2l_sect & ATA_ID_P2L_SECT_SET != 0
    {
        exponent = u32::from(p2l_sect & ATA_ID_P2L_SECT_SIZE);
    }

    exponent
}

/// `ata_identify_block_logical_align`: the offset of the first logical sector in its
/// physical sector.
pub fn ata_identify_block_logical_align(id: &AtaIdentify) -> u32 {
    let mut align = 0;
    let p2l_sect = id.word(W_P2L_SECT);
    let logical_align = id.word(W_LOGICAL_ALIGN);

    if (p2l_sect & ATA_ID_P2L_SECT_MASK) == ATA_ID_P2L_SECT_VALID
        && p2l_sect & ATA_ID_P2L_SECT_SET != 0
        && (logical_align & ATA_ID_LALIGN_MASK) == ATA_ID_LALIGN_VALID
    {
        align = u32::from(logical_align & ATA_ID_LALIGN);
    }

    align
}

/// The READ CAPACITY(10) data of a device; `None` for one with no blocks.
pub fn atascsi_read_cap_data(id: &AtaIdentify) -> Option<ScsiReadCapData> {
    let blocks = ata_identify_blocks(id);
    let last = blocks.checked_sub(1)?;

    let mut rcd: ScsiReadCapData = zeroed();
    _lto4b(min(last, 0xffffffff) as u32, &mut rcd.addr);
    _lto4b(ata_identify_blocksize(id), &mut rcd.length);

    Some(rcd)
}

/// READ CAPACITY of a device that identifies with no blocks: NOT READY, MEDIUM NOT PRESENT
/// (bug 377).
fn atascsi_empty_medium(mut xs: XsBox) {
    let mut sd: ScsiSenseData = zeroed();
    sd.error_code = SSD_ERRCODE_CURRENT;
    sd.flags = SKEY_NOT_READY;
    sd.extra_len = (size_of::<ScsiSenseData>() - 8) as u8;
    sd.add_sense_code = ASC_MEDIUM_NOT_PRESENT;
    xs.sense = sd;
    atascsi_done(xs, XS_SENSE);
}

/// `atascsi_disk_capacity`: READ CAPACITY(10).
fn atascsi_disk_capacity(sc: &Atascsi, xs: XsBox) {
    let Some(rcd) = sc.with_port(xs.link(), |_, ap| atascsi_read_cap_data(&ap.identify)) else {
        return atascsi_done(xs, XS_DRIVER_STUFFUP);
    };
    if xs.cmdlen != size_of::<ScsiReadCapacity>() {
        return atascsi_done(xs, XS_DRIVER_STUFFUP);
    }

    match rcd {
        Some(rcd) => atascsi_copy_reply(xs, bytes_of(core::slice::from_ref(&rcd))),
        None => atascsi_empty_medium(xs),
    }
}

/// The READ CAPACITY(16) data of a port; `None` for a device with no blocks.
pub fn atascsi_read_cap_data_16(id: &AtaIdentify, features: i32) -> Option<ScsiReadCapData16> {
    let last = ata_identify_blocks(id).checked_sub(1)?;
    let mut rcd: ScsiReadCapData16 = zeroed();
    let mut lowest_aligned: u16 = 0;

    _lto8b(last, &mut rcd.addr);
    _lto4b(ata_identify_blocksize(id), &mut rcd.length);
    rcd.logical_per_phys = ata_identify_block_l2p_exp(id) as u8;
    let align = ata_identify_block_logical_align(id);
    if align > 0 {
        lowest_aligned = ((1u32 << rcd.logical_per_phys).wrapping_sub(align)) as u16;
    }

    if features & ATA_PORT_F_TRIM != 0 {
        lowest_aligned |= READ_CAP_16_TPE;

        if id.word(W_ADD_SUPPORT) & ATA_ID_ADD_SUPPORT_DRT != 0 {
            lowest_aligned |= READ_CAP_16_TPRZ;
        }
    }
    _lto2b(u32::from(lowest_aligned), &mut rcd.lowest_aligned);

    Some(rcd)
}

/// `atascsi_disk_capacity16`: READ CAPACITY(16).
fn atascsi_disk_capacity16(sc: &Atascsi, xs: XsBox) {
    let Some(rcd) = sc.with_port(xs.link(), |_, ap| {
        atascsi_read_cap_data_16(&ap.identify, ap.info.features)
    }) else {
        return atascsi_done(xs, XS_DRIVER_STUFFUP);
    };
    if xs.cmdlen != size_of::<ScsiReadCapacity16>() {
        return atascsi_done(xs, XS_DRIVER_STUFFUP);
    }

    match rcd {
        Some(rcd) => atascsi_copy_reply(xs, bytes_of(core::slice::from_ref(&rcd))),
        None => atascsi_empty_medium(xs),
    }
}

/// `atascsi_passthru_map`: the transfer's flags for an ATA PASS-THROUGH; `None` for a
/// protocol not supported yet (the C's 1).
fn atascsi_passthru_map(xs: &ScsiXfer, count_proto: u8) -> Option<u32> {
    let mut flags = 0;
    if xs.flags & SCSI_DATA_IN != 0 {
        flags |= ATA_F_READ;
    }
    if xs.flags & SCSI_DATA_OUT != 0 {
        flags |= ATA_F_WRITE;
    }
    if xs.flags & SCSI_POLL != 0 {
        flags |= ATA_F_POLL;
    }

    match count_proto & ATA_PASSTHRU_PROTO_MASK {
        ATA_PASSTHRU_PROTO_NON_DATA
        | ATA_PASSTHRU_PROTO_PIO_DATAIN
        | ATA_PASSTHRU_PROTO_PIO_DATAOUT => Some(flags | ATA_F_PIO),
        // we dont support this yet
        _ => None,
    }
}

/// An ATA PASS-THROUGH's transfer: the transfer's data, its flags, its time-out.
/// Built in `cmd`.
fn atascsi_passthru_xa<'a>(
    cmd: &'a mut Option<AtaXfer>,
    ap: &PortInfo,
    xs: XsBox,
    flags: u32,
) -> &'a mut AtaXfer {
    let tag = xs_tag(&xs);
    let xa = AtaXfer::place(cmd, xs_port(&xs), ap.pmp_port, tag, AtaDone::Passthru);
    xa.data = AtaData::Xs;
    xa.datalen = xs.datalen;
    xa.timeout = xs.timeout.max(0) as u32;
    xa.flags = flags;
    xa.xs = Some(xs);
    xa
}

/// `atascsi_passthru_12`: ATA PASS-THROUGH(12).
fn atascsi_passthru_12(sc: &Atascsi, ap: &PortInfo, xs: XsBox) {
    if xs.cmdlen != size_of::<ScsiAtaPassthru12>() {
        return atascsi_done(xs, XS_DRIVER_STUFFUP);
    }

    let cdb = *xs.cmd_as::<ScsiAtaPassthru12>();
    // validate cdb

    let Some(flags) = atascsi_passthru_map(&xs, cdb.count_proto) else {
        return atascsi_done(xs, XS_DRIVER_STUFFUP);
    };

    let mut cmd = None;
    let xa = atascsi_passthru_xa(&mut cmd, ap, xs, flags);
    let fis = &mut xa.fis;
    fis.command = cdb.command;
    fis.features = cdb.features;
    fis.lba_low = cdb.lba_low;
    fis.lba_mid = cdb.lba_mid;
    fis.lba_high = cdb.lba_high;
    fis.device = cdb.device;
    fis.sector_count = cdb.sector_count;

    ata_exec(sc, &mut cmd);
}

/// `atascsi_passthru_16`: ATA PASS-THROUGH(16).
fn atascsi_passthru_16(sc: &Atascsi, ap: &PortInfo, xs: XsBox) {
    if xs.cmdlen != size_of::<ScsiAtaPassthru16>() {
        return atascsi_done(xs, XS_DRIVER_STUFFUP);
    }

    let cdb = *xs.cmd_as::<ScsiAtaPassthru16>();
    // validate cdb

    let Some(flags) = atascsi_passthru_map(&xs, cdb.count_proto) else {
        return atascsi_done(xs, XS_DRIVER_STUFFUP);
    };

    let mut cmd = None;
    let xa = atascsi_passthru_xa(&mut cmd, ap, xs, flags);
    let fis = &mut xa.fis;
    fis.command = cdb.command;
    fis.features = cdb.features[1];
    fis.lba_low = cdb.lba_low[1];
    fis.lba_mid = cdb.lba_mid[1];
    fis.lba_high = cdb.lba_high[1];
    fis.device = cdb.device;
    fis.lba_low_exp = cdb.lba_low[0];
    fis.lba_mid_exp = cdb.lba_mid[0];
    fis.lba_high_exp = cdb.lba_high[0];
    fis.features_exp = cdb.features[0];
    fis.sector_count = cdb.sector_count[1];
    fis.sector_count_exp = cdb.sector_count[0];

    ata_exec(sc, &mut cmd);
}

/// `atascsi_passthru_done`.
fn atascsi_passthru_done(xa: &mut AtaXfer) {
    let mut xs = xa.take_xs("atascsi_passthru_done");

    // XXX need to generate sense if cdb wants it

    xs.error = match xa.state {
        AtaState::Complete => XS_NOERROR,
        AtaState::Error => XS_DRIVER_STUFFUP,
        AtaState::Timeout => {
            printf(format_args!("atascsi_passthru_done, timeout\n"));
            XS_TIMEOUT
        }
        s => kpanic(format_args!(
            "atascsi_atapi_cmd_done: unexpected ata_xfer state ({})",
            s as i32
        )),
    };

    xs.resid = xa.resid;

    scsi_done(xs);
}

/// The REQUEST SENSE answer of `atascsi_disk_sense` and `atascsi_pmp_sense`: no sense, the
/// data zeroed and its fields written within `datalen` (bug 379).
fn atascsi_no_sense(mut xs: XsBox) {
    const ZERO: [u8; 64] = [0; 64];
    let datalen = xs.datalen;
    let mut ok = true;
    let mut off = 0;
    while ok && off < datalen {
        let n = min(ZERO.len(), datalen - off);
        ok = xs.data_write(off, &ZERO[..n]).is_ok();
        off += n;
    }
    // check datalen > sizeof(struct scsi_sense_data)?
    let fields = [
        (
            core::mem::offset_of!(ScsiSenseData, error_code),
            SSD_ERRCODE_CURRENT,
        ),
        (core::mem::offset_of!(ScsiSenseData, flags), SKEY_NO_SENSE),
    ];
    for (at, v) in fields {
        if ok && at < datalen {
            ok = xs.data_write(at, &[v]).is_ok();
        }
    }

    atascsi_done(xs, if ok { XS_NOERROR } else { XS_DRIVER_STUFFUP });
}

/// `atascsi_disk_sense`: REQUEST SENSE.
fn atascsi_disk_sense(xs: XsBox) {
    atascsi_no_sense(xs);
}

/// `atascsi_disk_start_stop`: START STOP UNIT; a stop is FLUSH CACHE, then STANDBY
/// IMMEDIATE.
fn atascsi_disk_start_stop(sc: &AtascsiRef, ap: &PortInfo, xs: XsBox) {
    if xs.cmdlen != size_of::<ScsiStartStop>() {
        return atascsi_done(xs, XS_DRIVER_STUFFUP);
    }

    if xs.cmd_as::<ScsiStartStop>().how != SSS_STOP {
        return atascsi_done(xs, XS_NOERROR);
    }

    // A SCSI START STOP UNIT command with the START bit set to zero gets translated into an
    // ATA FLUSH CACHE command followed by an ATA STANDBY IMMEDIATE command.
    let tag = xs_tag(&xs);
    let mut cmd = None;
    let xa = AtaXfer::place(
        &mut cmd,
        xs_port(&xs),
        ap.pmp_port,
        tag,
        AtaDone::StartStop(sc.clone()),
    );
    xa.datalen = 0;
    xa.flags = ATA_F_READ;
    // Spec says flush cache can take >30 sec, so give it at least 45.
    xa.timeout = xs.timeout.max(45000) as u32;
    if xs.flags & SCSI_POLL != 0 {
        xa.flags |= ATA_F_POLL;
    }
    xa.fis.command = ATA_C_FLUSH_CACHE;
    xa.fis.device = 0;
    xa.xs = Some(xs);

    ata_exec(sc, &mut cmd);
}

/// `atascsi_disk_start_stop_done`: after FLUSH CACHE, STANDBY IMMEDIATE on the same slot. Not
/// inlined: its `AtaXfer` is not to be under every completion.
#[inline(never)]
fn atascsi_disk_start_stop_done(sc: &Atascsi, xa: &mut AtaXfer) {
    let mut xs = xa.take_xs("atascsi_disk_start_stop_done");

    match xa.state {
        AtaState::Complete => {}

        s @ (AtaState::Error | AtaState::Timeout) => {
            xs.error = if s == AtaState::Timeout {
                XS_TIMEOUT
            } else {
                XS_DRIVER_STUFFUP
            };
            xs.resid = xa.resid;
            return scsi_done(xs);
        }

        s => kpanic(format_args!(
            "atascsi_disk_start_stop_done: unexpected ata_xfer state ({})",
            s as i32
        )),
    }

    // The FLUSH CACHE command completed successfully; now issue the STANDBY IMMEDIATE
    // command.
    let mut cmd = None;
    let next = AtaXfer::place(&mut cmd, xa.port, xa.pmp_port, xa.tag, AtaDone::DiskCmd);
    next.datalen = 0;
    next.flags = ATA_F_READ;
    // Spec says flush cache can take >30 sec, so give it at least 45.
    next.timeout = xs.timeout.max(45000) as u32;
    if xs.flags & SCSI_POLL != 0 {
        next.flags |= ATA_F_POLL;
    }
    next.fis.command = ATA_C_STANDBY_IMMED;
    next.fis.device = 0;
    next.xs = Some(xs);

    ata_exec(sc, &mut cmd);
}

/// `atascsi_atapi_cmd`: a command for an ATAPI device, sent through PACKET. Not inlined: its
/// `AtaXfer` is not to be under a disk's commands.
#[inline(never)]
fn atascsi_atapi_cmd(sc: &Atascsi, ap: &PortInfo, xs: XsBox) {
    let mut flags = match xs.flags & (SCSI_DATA_IN | SCSI_DATA_OUT) {
        SCSI_DATA_IN => ATA_F_PACKET | ATA_F_READ,
        SCSI_DATA_OUT => ATA_F_PACKET | ATA_F_WRITE,
        _ => ATA_F_PACKET,
    };
    flags |= ATA_F_GET_RFIS;
    if xs.flags & SCSI_POLL != 0 {
        flags |= ATA_F_POLL;
    }

    let tag = xs_tag(&xs);
    let mut cmd = None;
    let xa = AtaXfer::place(&mut cmd, xs_port(&xs), ap.pmp_port, tag, AtaDone::Atapi);
    xa.flags = flags;
    xa.data = AtaData::Xs;
    xa.datalen = xs.datalen;
    xa.timeout = xs.timeout.max(0) as u32;

    let fis = &mut xa.fis;
    fis.command = ATA_C_PACKET;
    fis.device = 0;
    fis.sector_count = tag << 3;
    fis.features = ATA_H2D_FEATURES_DMA
        | if flags & ATA_F_WRITE != 0 {
            ATA_H2D_FEATURES_DIR_WRITE
        } else {
            ATA_H2D_FEATURES_DIR_READ
        };
    fis.lba_mid = 0x00;
    fis.lba_high = 0x20;

    // Copy SCSI command into ATAPI packet.
    let cdb = bytes_of(core::slice::from_ref(&xs.cmd));
    let len = min(min(xs.cmdlen, cdb.len()), xa.packetcmd.len());
    xa.packetcmd[..len].copy_from_slice(&cdb[..len]);
    xa.xs = Some(xs);

    ata_exec(sc, &mut cmd);
}

/// The sense data of a failed PACKET command, from the ATA error register.
pub fn atascsi_atapi_sense(sd: &mut ScsiSenseData, error: u8) {
    sd.error_code = SSD_ERRCODE_CURRENT;
    sd.flags = (error & 0xf0) >> 4;
    if error & 0x04 != 0 {
        sd.flags = SKEY_ILLEGAL_REQUEST;
    }
    if error & 0x02 != 0 {
        sd.flags |= SSD_EOM;
    }
    if error & 0x01 != 0 {
        sd.flags |= SSD_ILI;
    }
}

/// `atascsi_atapi_cmd_done`.
fn atascsi_atapi_cmd_done(xa: &mut AtaXfer) {
    let mut xs = xa.take_xs("atascsi_atapi_cmd_done");

    xs.error = match xa.state {
        AtaState::Complete => XS_NOERROR,
        AtaState::Error => {
            // Return PACKET sense data
            atascsi_atapi_sense(&mut xs.sense, xa.rfis.error);
            XS_SENSE
        }
        AtaState::Timeout => {
            printf(format_args!("atascsi_atapi_cmd_done, timeout\n"));
            XS_TIMEOUT
        }
        s => kpanic(format_args!(
            "atascsi_atapi_cmd_done: unexpected ata_xfer state ({})",
            s as i32
        )),
    };

    xs.resid = xa.resid;

    scsi_done(xs);
}

/// `atascsi_pmp_cmd`: a command for a port multiplier's control port.
fn atascsi_pmp_cmd(xs: XsBox) {
    match xs.cmd.opcode {
        REQUEST_SENSE => atascsi_pmp_sense(xs),
        INQUIRY => atascsi_pmp_inq(xs),

        TEST_UNIT_READY | PREVENT_ALLOW => atascsi_done(xs, XS_NOERROR),

        _ => atascsi_done(xs, XS_DRIVER_STUFFUP),
    }
}

/// `atascsi_pmp_sense`.
fn atascsi_pmp_sense(xs: XsBox) {
    atascsi_no_sense(xs);
}

/// `atascsi_pmp_inq`: a port multiplier's INQUIRY data.
fn atascsi_pmp_inq(mut xs: XsBox) {
    if xs.cmd_as::<ScsiInquiry>().flags & SI_EVPD != 0 {
        // any evpd pages we need to support here?
        return atascsi_done(xs, XS_DRIVER_STUFFUP);
    }

    let mut inq: ScsiInquiryData = zeroed();
    inq.device = 0x1E; // "well known logical unit" seems reasonable
    inq.version = SCSI_REV_SPC3;
    inq.response_format = SID_SCSI2_RESPONSE;
    inq.additional_length = SID_SCSI2_ALEN as u8;
    inq.flags |= SID_CmdQue;
    inq.vendor.copy_from_slice(b"ATA     ");

    // should use the data from atascsi_pmp_identify here? not sure how useful the chip id
    // is, but maybe it'd be nice to include the number of ports.
    inq.product.copy_from_slice(b"Port Multiplier\0");
    inq.revision.copy_from_slice(b"    ");

    scsi_copy_internal_data(&mut xs, bytes_of(core::slice::from_ref(&inq)));

    atascsi_done(xs, XS_NOERROR);
}

/// `atascsi_done`.
fn atascsi_done(mut xs: XsBox, error: i32) {
    xs.error = error;
    scsi_done(xs);
}

/// `ata_exec`: hands the command in `cmd` to the controller, and completes it if it is over
/// already.
fn ata_exec(sc: &Atascsi, cmd: &mut Option<AtaXfer>) {
    sc.host.ata_cmd(cmd);
    if let Some(xa) = cmd {
        ata_complete(xa);
    }
}

/// `xs->io` as the controller's tag.
fn xs_tag(xs: &ScsiXfer) -> u8 {
    match xs.io {
        Some(io) => io_tag(io),
        None => kpanic(format_args!("atascsi: a scsi_xfer without an xfer")),
    }
}

/// An io of a host port's pool as the controller's tag (`ScsiIo(tag + 1)`).
fn io_tag(io: ScsiIo) -> u8 {
    match io.0.checked_sub(1).and_then(|t| u8::try_from(t).ok()) {
        Some(tag) => tag,
        None => kpanic(format_args!("atascsi: io {} is not a tag", io.0)),
    }
}

/// The controller port of a transfer (its target).
fn xs_port(xs: &ScsiXfer) -> usize {
    usize::from(xs.link().target)
}

/// `size` zeroed bytes of DMA memory from the controller's tag (`dma_alloc(9)`).
fn atascsi_dmabuf(sc: &Atascsi, size: usize) -> Option<DmaBuf> {
    let req = DmaReq {
        size,
        zero: true,
        ..DmaReq::default()
    };
    DmaBuf::alloc(sc.dmat.memory(), &req).ok()
}

impl IoSource for PortSource {
    /// `atascsi_io_get`: a free command of the port.
    fn io_get(&self) -> Option<ScsiIo> {
        let tag = self.sc.host.ata_get_xfer(self.port)?;
        Some(ScsiIo(usize::from(tag) + 1))
    }

    /// `atascsi_io_put`.
    fn io_put(&self, io: ScsiIo) {
        self.sc.host.ata_put_xfer(self.port, io_tag(io));
    }
}

impl ScsiAdapter for AtascsiAdapter {
    /// `atascsi_cmd`.
    fn scsi_cmd(&self, xs: XsBox) {
        atascsi_cmd(&self.0, xs);
    }

    /// `aaa_minphys`, the controller's.
    fn dev_minphys(&self, bp: &Buf, link: &ScsiLink) -> bool {
        self.0.host.minphys(bp, link)
    }

    /// `atascsi_probe`.
    fn dev_probe(&self, link: &ScsiLink) -> Result<(), Errno> {
        atascsi_probe(&self.0, link)
    }

    /// `atascsi_free`.
    fn dev_free(&self, link: &ScsiLink) {
        atascsi_free(&self.0, link);
    }
}

/// `ata_polled`: an internal command issued and its result, its tag back in the host port's
/// pool; the transfer's data comes back for its caller. `panic(9)` when the controller did
/// not finish it (the C's "xa isn't complete").
fn ata_polled(sc: &Atascsi, hp: &AtascsiHostPort, xa: AtaXfer) -> (Result<(), Errno>, AtaData) {
    let mut xa = Some(xa);
    sc.host.ata_cmd(&mut xa);
    let Some(mut xa) = xa else {
        kpanic(format_args!("ata_polled: xa isn't complete"));
    };
    xa.flags |= ATA_F_DONE;

    let rv = match xa.state {
        AtaState::Complete => Ok(()),
        AtaState::Error | AtaState::Timeout => Err(Errno::EIO),
        s => kpanic(format_args!("ata_polled: xa state ({})", s as i32)),
    };

    scsi_io_put(&hp.pool, ScsiIo(usize::from(xa.tag) + 1));

    (rv, core::mem::replace(&mut xa.data, AtaData::None))
}

/// `ata_complete`: what the controller calls when a command it queued is over (and what
/// this layer calls for one that [`AtaHost::ata_cmd`] left in its place). What is left of `xa`
/// is the caller's to drop.
pub fn ata_complete(xa: &mut AtaXfer) {
    xa.flags |= ATA_F_DONE;
    match core::mem::replace(&mut xa.done, AtaDone::DiskCmd) {
        AtaDone::DiskCmd => atascsi_disk_cmd_done(xa),
        AtaDone::WriteSame16 => atascsi_disk_write_same_16_done(xa),
        AtaDone::Unmap => atascsi_disk_unmap_done(xa),
        AtaDone::Sync => atascsi_disk_sync_done(xa),
        AtaDone::Passthru => atascsi_passthru_done(xa),
        AtaDone::StartStop(sc) => atascsi_disk_start_stop_done(&sc, xa),
        AtaDone::Atapi => atascsi_atapi_cmd_done(xa),
        // ata_polled_complete: an internal command is given back by `ata_cmd`, never here.
        AtaDone::Polled => kpanic(format_args!("ata_polled: xa isn't complete")),
    }
}

/// `ata_swapcopy`: copies `src` into `dst` swapping the bytes of each 16-bit word (ATA
/// strings are big-endian words), `min` of the two lengths rounded down to a word.
pub fn ata_swapcopy(src: &[u8], dst: &mut [u8]) {
    let len = min(src.len(), dst.len()) / 2;

    for i in 0..len {
        dst[2 * i] = src[2 * i + 1];
        dst[2 * i + 1] = src[2 * i];
    }
}

/// `atascsi_port_identify`: IDENTIFY (PACKET) DEVICE into `buf` (512 bytes of DMA memory),
/// polled; the buffer comes back with the result.
fn atascsi_port_identify(
    sc: &Atascsi,
    hp: &AtascsiHostPort,
    info: &PortInfo,
    buf: DmaBuf,
) -> (Result<(), Errno>, DmaBuf) {
    let tag = atascsi_port_xa(hp);
    let mut xa = AtaXfer::new(hp.port, info.pmp_port, tag, AtaDone::Polled);
    xa.datalen = min(buf.len(), size_of::<[u8; 512]>());
    xa.data = AtaData::Owned(buf);
    xa.fis.command = if info.ty == AtaPortType::Disk {
        ATA_C_IDENTIFY
    } else {
        ATA_C_IDENTIFY_PACKET
    };
    xa.fis.device = 0;
    xa.flags = ATA_F_READ | ATA_F_PIO | ATA_F_POLL;
    xa.timeout = 1000;

    match ata_polled(sc, hp, xa) {
        (rv, AtaData::Owned(buf)) => (rv, buf),
        _ => kpanic(format_args!(
            "atascsi_port_identify: the controller kept the IDENTIFY buffer"
        )),
    }
}

/// `atascsi_port_set_features`: SET FEATURES `subcommand` with count `arg`, polled.
fn atascsi_port_set_features(
    sc: &Atascsi,
    hp: &AtascsiHostPort,
    info: &PortInfo,
    subcommand: u8,
    arg: u8,
) -> Result<(), Errno> {
    let tag = atascsi_port_xa(hp);
    let mut xa = AtaXfer::new(hp.port, info.pmp_port, tag, AtaDone::Polled);
    xa.fis.command = ATA_C_SET_FEATURES;
    xa.fis.features = subcommand;
    xa.fis.sector_count = arg;
    xa.flags = ATA_F_POLL;
    xa.timeout = 1000;
    ata_polled(sc, hp, xa).0
}

const _: () = {
    assert!(W_LOGICAL_ALIGN < 256);
};
/* </CODE> */

/* <TESTS> */
#[cfg(test)]
mod tests {
    // Host tests of atascsi: the IDENTIFY arithmetic, the FIS and page builders (LZ's
    // tests), then the layer over a FakeHost: the probes of a disk, an ATAPI device and a
    // port multiplier, NCQ and the tag drop, the commands through the adapter (read and
    // write, the pages, READ CAPACITY of an empty disk, UNMAP and WRITE SAME, SYNCHRONIZE
    // CACHE, START STOP, PASS-THROUGH, REQUEST SENSE), and the free and retire of a port.

    use core::cell::RefCell;
    use std::collections::VecDeque;
    use std::sync::{Arc, Mutex, MutexGuard, PoisonError};
    use std::vec::Vec;
    use std::{assert, assert_eq, assert_ne, vec};

    use super::*;
    use crate::dev::ata::atascsi_host::{ATA_FIS_TYPE_H2D, ATA_S_SETUP};
    use crate::dev::bus_dma::FakeDmaTag;
    use crate::dev::scsi::scsi_base::{scsi_init, scsi_xs_get, scsi_xs_put};
    use crate::dev::scsi::scsi_disk::{ScsiRw10, ScsiRw16};
    use crate::dev::scsi::scsiconf::{BusRef, BusShared, Done, LinkRef, XsData};
    use crate::testutil;
    use sysdefs::base::pod::AbiPod;

    /// IDENTIFY data with the given 16-bit words set.
    fn identify(words: &[(usize, u16)]) -> AtaIdentify {
        let mut bytes = [0u8; 512];
        for &(w, v) in words {
            bytes[2 * w..2 * w + 2].copy_from_slice(&v.to_le_bytes());
        }
        AtaIdentify::from_bytes(bytes)
    }

    /// Writes an ATA string (byte-swapped words) at word `w`.
    fn put_string(id: &mut AtaIdentify, w: usize, s: &[u8]) {
        let mut bytes = *id.as_bytes();
        ata_swapcopy(s, &mut bytes[2 * w..2 * w + s.len()]);
        *id = AtaIdentify::from_bytes(bytes);
    }

    fn lock<T>(m: &Mutex<T>) -> MutexGuard<'_, T> {
        m.lock().unwrap_or_else(PoisonError::into_inner)
    }

    /// One command as the fake controller saw it.
    #[derive(Clone)]
    struct Seen {
        tag: u8,
        fis: AtaFisH2d,
        flags: u32,
        datalen: usize,
        timeout: u32,
        packetcmd: [u8; 16],
        /// What the command sends (its buffer when it was issued).
        data: Vec<u8>,
    }

    /// The fake controller's state, shared with the test.
    #[derive(Default)]
    struct Shared {
        /// What `ata_probe` finds at (port, lun).
        types: Mutex<Vec<(usize, usize, AtaPortType)>>,
        /// Each port's free tags, taken from the front and put at the back (ahci's TAILQ).
        free: Mutex<Vec<VecDeque<u8>>>,
        seen: Mutex<Vec<Seen>>,
        /// The commands not polled, waiting for the test to finish them.
        queued: Mutex<VecDeque<AtaXfer>>,
        identify: Mutex<Vec<u8>>,
        /// IDENTIFY commands left to fail.
        identify_fails: AtomicUsize,
        /// Commands not polled left to fail at once, in their place.
        refuse: AtomicUsize,
        /// `ata_free`'s calls.
        frees: Mutex<Vec<(usize, usize)>>,
    }

    struct FakeHost(Arc<Shared>);

    impl AtaHost for FakeHost {
        fn ata_probe(&self, port: usize, lun: usize) -> AtaPortType {
            let types = lock(&self.0.types);
            let found = types.iter().find(|t| (t.0, t.1) == (port, lun));
            found.map_or(AtaPortType::None, |t| t.2)
        }

        fn ata_free(&self, port: usize, lun: usize) {
            lock(&self.0.frees).push((port, lun));
        }

        fn ata_get_xfer(&self, port: usize) -> Option<u8> {
            lock(&self.0.free)[port].pop_front()
        }

        fn ata_put_xfer(&self, port: usize, tag: u8) {
            let mut free = lock(&self.0.free);
            assert!(!free[port].contains(&tag), "tag {tag} put twice");
            free[port].push_back(tag);
        }

        fn ata_cmd(&self, place: &mut Option<AtaXfer>) {
            let mut xa = place.take().expect("a command");
            let mut data = vec![0u8; xa.datalen];
            match (&xa.data, &xa.xs) {
                (AtaData::Owned(b), _) => b.copy_out(0, &mut data),
                (AtaData::Xs, Some(xs)) if xa.datalen > 0 => {
                    xs.data_read(0, &mut data).expect("the transfer's data");
                }
                _ => {}
            }
            lock(&self.0.seen).push(Seen {
                tag: xa.tag,
                fis: xa.fis,
                flags: xa.flags,
                datalen: xa.datalen,
                timeout: xa.timeout,
                packetcmd: xa.packetcmd,
                data,
            });
            if xa.flags & ATA_F_POLL == 0 {
                if self.0.refuse.load(Ordering::Relaxed) > 0 {
                    self.0.refuse.fetch_sub(1, Ordering::Relaxed);
                    xa.state = AtaState::Error;
                    *place = Some(xa);
                    return;
                }
                lock(&self.0.queued).push_back(xa);
                return;
            }
            xa.state = AtaState::Complete;
            if matches!(xa.fis.command, ATA_C_IDENTIFY | ATA_C_IDENTIFY_PACKET) {
                let fails = &self.0.identify_fails;
                if fails.load(Ordering::Relaxed) > 0 {
                    fails.fetch_sub(1, Ordering::Relaxed);
                    xa.state = AtaState::Error;
                } else if let AtaData::Owned(b) = &mut xa.data {
                    b.copy_in(0, &lock(&self.0.identify));
                }
            }
            *place = Some(xa);
        }
    }

    std::thread_local! {
        /// The transfers `scsi_done` handed back, in order.
        static DONE: RefCell<Vec<XsBox>> = const { RefCell::new(Vec::new()) };
    }

    fn record(xs: XsBox) {
        DONE.with(|d| d.borrow_mut().push(xs));
    }

    /// The one transfer done since the last call, taken.
    fn done1() -> XsBox {
        let mut d = DONE.with(|d| core::mem::take(&mut *d.borrow_mut()));
        assert_eq!(d.len(), 1, "one transfer done");
        d.remove(0)
    }

    /// The disk the fake identifies by default: 0x2_0000 blocks of 512 bytes.
    fn disk_identify() -> AtaIdentify {
        identify(&[(W_ADDRSEC + 1, 2)])
    }

    /// An atascsi of `nports` ports and `ncmds` tags over a FakeHost, and its bus.
    struct Rig {
        sc: AtascsiRef,
        host: Arc<Shared>,
        bus: BusRef,
        _mem: MutexGuard<'static, ()>,
    }

    fn rig(ncmds: usize, cap: i32, types: &[(usize, usize, AtaPortType)], id: &AtaIdentify) -> Rig {
        let mem = testutil::memory();
        testutil::install();
        scsi_init();
        let nports = 2;
        let host = Arc::new(Shared::default());
        *lock(&host.types) = types.to_vec();
        *lock(&host.free) = (0..nports).map(|_| (0..ncmds as u8).collect()).collect();
        *lock(&host.identify) = id.as_bytes().to_vec();
        let aaa = AtascsiAttachArgs {
            aaa_host: Box::new(FakeHost(host.clone())),
            aaa_dmat: Box::leak(Box::new(FakeDmaTag::make())),
            aaa_nports: nports,
            aaa_ncmds: ncmds,
            aaa_capability: cap,
        };
        let sc = atascsi_new(*b"ahci0\0\0\0\0\0\0\0\0\0\0\0", aaa).expect("atascsi");
        let bus = BusShared {
            adapter: Box::new(AtascsiAdapter(sc.clone())),
            pool: None,
            adapter_xname: sc.xname,
            quirks: 0,
            flags: 0,
            openings: 1,
            buswidth: nports as u16,
            adapter_target: SDEV_NO_ADAPTER_TARGET,
            luns: SATA_PMP_MAX_PORTS as u8,
            bus_unit: 0,
        };
        let bus = MArc::new(M_DEVBUF, M_WAITOK, bus).expect("bus");
        Rig {
            sc,
            host,
            bus,
            _mem: mem,
        }
    }

    impl Rig {
        fn probe(&self, target: u16, lun: u16) -> (LinkRef, Result<(), Errno>) {
            let link = ScsiLink::new(self.bus.clone(), target, lun);
            let link = LinkRef::new(link, M_WAITOK).expect("link");
            let rv = AtascsiAdapter(self.sc.clone()).dev_probe(&link);
            (link, rv)
        }

        /// A disk probed at target 0.
        fn disk(&self) -> LinkRef {
            let (link, rv) = self.probe(0, 0);
            assert_eq!(rv, Ok(()));
            lock(&self.host.seen).clear();
            link
        }

        fn seen(&self) -> Vec<Seen> {
            core::mem::take(&mut *lock(&self.host.seen))
        }

        /// The first queued command finished with `state`.
        fn finish(&self, state: AtaState) {
            let mut xa = lock(&self.host.queued)
                .pop_front()
                .expect("a queued command");
            xa.state = state;
            ata_complete(&mut xa);
        }

        fn free_tags(&self, port: usize) -> usize {
            lock(&self.host.free)[port].len()
        }
    }

    impl Drop for Rig {
        fn drop(&mut self) {
            let _ = atascsi_detach(&self.sc, 0);
        }
    }

    /// A transfer of `link` for `cdb` (`cmdlen` bytes) with `datalen` bytes and `flags`.
    fn xfer<T: AbiPod>(link: &LinkRef, cdb: &T, cmdlen: usize, len: usize, flags: i32) -> XsBox {
        let mut xs = scsi_xs_get(link, SCSI_NOSLEEP).expect("a transfer");
        xs.set_cmd(cdb);
        xs.cmdlen = cmdlen;
        if len > 0 {
            xs.data = XsData::Owned(MArray::new(M_DEVBUF, M_WAITOK, len, |_| 0u8).expect("data"));
        }
        xs.datalen = len;
        xs.flags = flags;
        xs.done = Done::Call(record);
        xs
    }

    /// `cdb` issued on `link` through the adapter; the transfer if it is done already.
    fn run<T: AbiPod>(link: &LinkRef, cdb: &T, len: usize, flags: i32) -> Option<XsBox> {
        let xs = xfer(link, cdb, size_of::<T>(), len, flags);
        link.bus.adapter.scsi_cmd(xs);
        let mut d = DONE.with(|d| core::mem::take(&mut *d.borrow_mut()));
        d.pop()
    }

    #[test]
    fn swapcopy_swaps_word_bytes() {
        let mut dst = [0u8; 6];
        ata_swapcopy(b"EQUM  ", &mut dst);
        assert_eq!(&dst, b"QEMU  ");
        let mut short = [0u8; 3];
        ata_swapcopy(b"abcd", &mut short);
        assert_eq!(&short, b"ba\0");
    }

    #[test]
    fn identify_capacity() {
        // LBA28: words 60-61, the block count (the C's last LBA plus one, bug 377).
        assert_eq!(ata_identify_blocks(&disk_identify()), 0x2_0000);
        assert_eq!(ata_identify_blocks(&identify(&[])), 0);
        // LBA48 (word 83 bit 10): words 100-103.
        let id = identify(&[(83, 0x0400), (100, 0x5678), (101, 0x1234), (102, 1)]);
        assert_eq!(ata_identify_blocks(&id), 0x1_1234_5678);
        assert_eq!(ata_identify_blocksize(&id), 512);
        assert_eq!(ata_identify_block_l2p_exp(&id), 0);
        assert_eq!(ata_identify_block_logical_align(&id), 0);
        // 4 KB logical sectors (2048 words), 8 logical per physical, aligned at 1.
        let id = identify(&[
            (106, 0x4000 | 0x2000 | 0x1000 | 3),
            (117, 2048),
            (209, 0x4001),
        ]);
        assert_eq!(ata_identify_blocksize(&id), 4096);
        assert_eq!(ata_identify_block_l2p_exp(&id), 3);
        assert_eq!(ata_identify_block_logical_align(&id), 1);
    }

    #[test]
    fn read_capacity_data() {
        let id = identify(&[
            (60, 0x1000),
            (106, 0x4000 | 0x2000 | 3),
            (209, 0x4001),
            (69, 0x4000),
        ]);
        let rcd = atascsi_read_cap_data_16(&id, ATA_PORT_F_TRIM).expect("blocks");
        assert_eq!(_8btol(&rcd.addr), 0xfff);
        assert_eq!(_4btol(&rcd.length), 512);
        assert_eq!(rcd.logical_per_phys, 3);
        // (1 << 3) - 1 = 7, with TPE and TPRZ.
        let tp = READ_CAP_16_TPE | READ_CAP_16_TPRZ;
        assert_eq!(_2btol(&rcd.lowest_aligned) as u16, 7 | tp);
        let rcd = atascsi_read_cap_data_16(&identify(&[(60, 8)]), 0).expect("blocks");
        assert_eq!(_2btol(&rcd.lowest_aligned), 0);
        let rcd = atascsi_read_cap_data(&id).expect("blocks");
        assert_eq!((_4btol(&rcd.addr), _4btol(&rcd.length)), (0xfff, 512));
        // No blocks: no data (bug 377), where the C wrapped to 2^64 - 1.
        assert!(atascsi_read_cap_data(&identify(&[])).is_none());
        assert!(atascsi_read_cap_data_16(&identify(&[]), 0).is_none());
    }

    #[test]
    fn rw_fis_lba28_lba48_and_ncq() {
        let mut fis = AtaFisH2d::default();
        atascsi_disk_rw_fis(&mut fis, ATA_H2D_FLAGS_CMD, false, false, 3, 0x0123_4567, 8);
        assert_eq!(fis.command, ATA_C_READDMA);
        assert_eq!(fis.device, ATA_H2D_DEVICE_LBA | 0x1);
        assert_eq!((fis.lba_low, fis.lba_mid, fis.lba_high), (0x67, 0x45, 0x23));
        assert_eq!(fis.sector_count, 8);

        let mut fis = AtaFisH2d::default();
        atascsi_disk_rw_fis(
            &mut fis,
            ATA_H2D_FLAGS_CMD,
            true,
            false,
            3,
            0x12_3456_789a,
            0x200,
        );
        assert_eq!(fis.command, ATA_C_WRITEDMA_EXT);
        assert_eq!(fis.device, ATA_H2D_DEVICE_LBA);
        let exp = (fis.lba_low_exp, fis.lba_mid_exp, fis.lba_high_exp);
        assert_eq!(exp, (0x34, 0x12, 0x00));
        assert_eq!((fis.sector_count, fis.sector_count_exp), (0x00, 0x02));

        // 0x100 sectors still fit LBA28 (count 0 means 256).
        let mut fis = AtaFisH2d::default();
        atascsi_disk_rw_fis(&mut fis, ATA_H2D_FLAGS_CMD, true, false, 0, 0x10, 0x100);
        assert_eq!((fis.command, fis.sector_count), (ATA_C_WRITEDMA, 0));

        let mut fis = AtaFisH2d::default();
        atascsi_disk_rw_fis(&mut fis, ATA_H2D_FLAGS_CMD | 2, false, true, 5, 0x10, 0x180);
        assert_eq!(fis.command, ATA_C_READ_FPDMA);
        assert_eq!(fis.flags, ATA_H2D_FLAGS_CMD | 2);
        assert_eq!(fis.sector_count, 5 << 3);
        assert_eq!((fis.features, fis.features_exp), (0x80, 0x01));

        // A new transfer's FIS is zero but for its type and port (bug 383).
        let xa = AtaXfer::new(1, 3, 4, AtaDone::Polled);
        let want = AtaFisH2d {
            r#type: ATA_FIS_TYPE_H2D,
            flags: ATA_H2D_FLAGS_CMD | 3,
            ..AtaFisH2d::default()
        };
        assert_eq!((xa.fis, xa.state, xa.tag), (want, ATA_S_SETUP, 4));
    }

    #[test]
    fn inquiry_and_device_id() {
        let mut id = identify(&[]);
        put_string(&mut id, 27, b"QEMU HARDDISK                           ");
        put_string(&mut id, 23, b"2.5+    ");
        put_string(&mut id, 10, b"QM00001             ");

        let inq = atascsi_inquiry_data(&id);
        assert_eq!(inq.device, T_DIRECT);
        assert_eq!(&inq.vendor, b"ATA     ");
        assert_eq!(&inq.product, b"QEMU HARDDISK   ");
        assert_eq!(&inq.revision, b"2.5+");
        assert_ne!(inq.flags & SID_CmdQue, 0);

        // Without a WWN: a T10 identifier "ATA" + model + serial, 68 bytes.
        let (pg, len) = atascsi_vpd_ident_page(&id);
        assert_eq!(len, 4 + 4 + 68);
        assert_eq!(
            (pg[1], _2btol(&pg[2..4]), pg[4]),
            (SI_PG_DEVID, 72, VPD_DEVID_CODE_ASCII)
        );
        assert_eq!(pg[5], VPD_DEVID_ASSOC_LU | VPD_DEVID_TYPE_T10);
        assert_eq!(pg[7], 68);
        assert_eq!(&pg[8..16], b"ATA     ");
        assert_eq!(&pg[16..29], b"QEMU HARDDISK");
        assert_eq!(&pg[56..63], b"QM00001");

        // With one: the 8-byte NAA name of words 108-111.
        let id = identify(&[(87, ATA_ID_F87_WWN), (108, 0x5001), (109, 0x2345)]);
        let (pg, len) = atascsi_vpd_ident_page(&id);
        assert_eq!(len, 4 + 4 + 8);
        assert_eq!(pg[5], VPD_DEVID_ASSOC_LU | VPD_DEVID_TYPE_NAA);
        assert_eq!(&pg[8..12], &[0x50, 0x01, 0x23, 0x45]);
    }

    #[test]
    fn atapi_sense_from_the_error_register() {
        // Sense key 5 (illegal request) in the high nibble, ABRT.
        let mut sd: ScsiSenseData = zeroed();
        atascsi_atapi_sense(&mut sd, 0x54);
        assert_eq!(
            (sd.error_code, sd.flags),
            (SSD_ERRCODE_CURRENT, SKEY_ILLEGAL_REQUEST)
        );
        // Sense key 3 with EOM and ILI.
        let mut sd: ScsiSenseData = zeroed();
        atascsi_atapi_sense(&mut sd, 0x33);
        assert_eq!(sd.flags, 0x3 | SSD_EOM | SSD_ILI);
    }

    #[test]
    fn a_disk_probes_with_the_c_commands() {
        let id = identify(&[
            (W_ADDRSEC + 1, 2),
            (W_VALIDINFO, ATA_ID_VALIDINFO_ULTRADMA),
            (W_ULTRADMA, 0x003f),
            (W_CMDSET82, ATA_IDENTIFY_WRITECACHE | ATA_IDENTIFY_LOOKAHEAD),
        ]);
        let r = rig(32, 0, &[(1, 0, AtaPortType::Disk)], &id);
        let (link, rv) = r.probe(1, 0);
        assert_eq!(rv, Ok(()));
        let cmds: Vec<(u8, u8, u8)> = r
            .seen()
            .iter()
            .map(|s| (s.fis.command, s.fis.features, s.fis.sector_count))
            .collect();
        let sf = ATA_C_SET_FEATURES;
        let want = [
            (ATA_C_IDENTIFY, 0, 0),
            (sf, ATA_SF_XFERMODE, ATA_SF_XFERMODE_UDMA | 5),
            (sf, ATA_SF_WRITECACHE_EN, 0),
            (sf, ATA_SF_LOOKAHEAD_EN, 0),
            (ATA_C_SEC_FREEZE_LOCK, 0, 0),
        ];
        assert_eq!(cmds, want);
        // Every internal command gave its tag back; no NCQ, one opening.
        assert_eq!(r.free_tags(1), 32);
        assert_eq!(link.openings.load(Ordering::Relaxed), 1);
        assert!(link.has_pool());
        let info = r.sc.with_port(&link, |_, ap| ap.info).expect("published");
        assert_eq!(
            (info.ty, info.pmp_port, info.features),
            (AtaPortType::Disk, 0, 0)
        );
        // A target past the controller's ports is not there.
        assert_eq!(r.probe(2, 0).1, Err(Errno::ENXIO));
        assert_eq!(r.probe(0, 0).1, Err(Errno::ENODEV));
        assert_eq!(lock(&r.host.frees).as_slice(), &[(0, 0)]);
    }

    #[test]
    fn ncq_raises_the_openings_and_drops_the_tags_it_sees_past_them() {
        let id = identify(&[
            (W_ADDRSEC + 1, 2),
            (W_SATACAP, ATA_SATACAP_NCQ),
            (W_QDEPTH, 7),
        ]);
        let r = rig(32, ASAA_CAP_NCQ, &[(0, 0, AtaPortType::Disk)], &id);
        let (link, rv) = r.probe(0, 0);
        assert_eq!(rv, Ok(()));
        assert_eq!(link.openings.load(Ordering::Relaxed), 8);
        // IDENTIFY took tag 0, the loop tags 1 to 8: 8 is dropped, 9 to 31 are never seen
        // (the C's partial drop, kept).
        let free = lock(&r.host.free)[0].clone();
        assert_eq!(free.len(), 31);
        assert!(!free.contains(&8));
        let feat = r.sc.with_port(&link, |_, ap| ap.info).expect("published");
        assert_eq!((feat.ncqdepth, feat.features), (8, ATA_PORT_F_NCQ));
    }

    #[test]
    fn a_failed_identify_is_retried_and_the_new_host_port_is_dropped() {
        let r = rig(4, 0, &[(0, 0, AtaPortType::Disk)], &disk_identify());
        r.host.identify_fails.store(2, Ordering::Relaxed);
        let (link, rv) = r.probe(0, 0);
        assert_eq!(rv, Err(Errno::EIO));
        assert_eq!(r.seen().len(), 2, "two tries at lun 0");
        assert_eq!(lock(&r.host.frees).as_slice(), &[(0, 0)]);
        // Bug 381: nothing was published, and every tag is back.
        assert!(r.sc.host_ports[0].read().is_none());
        assert!(!link.has_pool());
        assert_eq!(r.free_tags(0), 4);
    }

    #[test]
    fn an_atapi_device_takes_packet_commands_and_its_sense() {
        let r = rig(4, 0, &[(0, 0, AtaPortType::Atapi)], &disk_identify());
        let (link, rv) = r.probe(0, 0);
        assert_eq!(rv, Ok(()));
        assert_ne!(link.flags.load(Ordering::Relaxed) & SDEV_ATAPI, 0);
        let s = r.seen();
        assert_eq!(s.len(), 1, "IDENTIFY PACKET only");
        assert_eq!(s[0].fis.command, ATA_C_IDENTIFY_PACKET);
        let inq = ScsiInquiry {
            opcode: INQUIRY,
            length: [0, 36],
            ..Default::default()
        };
        assert!(run(&link, &inq, 36, SCSI_DATA_IN).is_none());
        let s = r.seen().remove(0);
        assert_eq!(s.flags, ATA_F_PACKET | ATA_F_READ | ATA_F_GET_RFIS);
        assert_eq!(
            (s.fis.command, s.fis.sector_count),
            (ATA_C_PACKET, s.tag << 3)
        );
        let dir = ATA_H2D_FEATURES_DMA | ATA_H2D_FEATURES_DIR_READ;
        assert_eq!((s.fis.features, s.fis.lba_high), (dir, 0x20));
        assert_eq!(&s.packetcmd[..6], &[INQUIRY, 0, 0, 0, 36, 0]);
        let mut xa = lock(&r.host.queued).pop_front().expect("queued");
        xa.state = AtaState::Error;
        xa.rfis.error = 0x54;
        ata_complete(&mut xa);
        let xs = done1();
        assert_eq!((xs.error, xs.sense.flags), (XS_SENSE, SKEY_ILLEGAL_REQUEST));
        scsi_xs_put(xs);
        assert_eq!(r.free_tags(0), 4);
    }

    #[test]
    fn a_port_multiplier_serves_its_ports_and_goes_with_the_last() {
        let types = [
            (0, 0, AtaPortType::Pm),
            (0, 3, AtaPortType::Disk),
            (0, 2, AtaPortType::Pm),
        ];
        let r = rig(4, 0, &types, &disk_identify());
        let (pm, rv) = r.probe(0, 0);
        assert_eq!(rv, Ok(()));
        assert!(r.seen().is_empty(), "no IDENTIFY for a port multiplier");
        let info =
            r.sc.with_port(&pm, |hp, ap| (hp.nports, ap.info.pmp_port))
                .expect("pm");
        assert_eq!(info, (16, SATA_PMP_CONTROL_PORT as u8));
        let inq = ScsiInquiry {
            opcode: INQUIRY,
            length: [0, 36],
            ..Default::default()
        };
        let xs = run(&pm, &inq, 36, SCSI_DATA_IN).expect("emulated");
        assert_eq!(
            &xs.data_bytes().expect("data")[16..32],
            b"Port Multiplier\0"
        );
        scsi_xs_put(xs);

        let (disk, rv) = r.probe(0, 3);
        assert_eq!(rv, Ok(()));
        assert_eq!(
            r.seen()[0].fis.flags,
            ATA_H2D_FLAGS_CMD | 2,
            "pmp port lun - 1"
        );
        assert_eq!(r.probe(0, 2).1, Err(Errno::ENODEV), "nested");
        assert_eq!(r.probe(0, 16).1, Err(Errno::ENXIO));
        assert_eq!(r.probe(0, 1).1, Err(Errno::ENODEV), "nothing there");

        let adapter = AtascsiAdapter(r.sc.clone());
        adapter.dev_free(&disk);
        assert!(r.sc.host_ports[0].read().is_some());
        adapter.dev_free(&pm);
        // Bug 382: the host port goes with its last port.
        assert!(r.sc.host_ports[0].read().is_none());
        let frees = lock(&r.host.frees).clone();
        assert_eq!(frees, [(0, 2), (0, 1), (0, 3), (0, 0)]);
    }

    #[test]
    fn reads_and_writes_go_out_as_lba28_lba48_ncq_or_polled() {
        let id = identify(&[
            (W_ADDRSEC + 1, 2),
            (W_SATACAP, ATA_SATACAP_NCQ),
            (W_QDEPTH, 31),
        ]);
        let r = rig(32, ASAA_CAP_NCQ, &[(0, 0, AtaPortType::Disk)], &id);
        let link = r.disk();
        let mut rw = ScsiRw10 {
            opcode: READ_10,
            ..Default::default()
        };
        _lto4b(0x1234, &mut rw.addr);
        rw.length = 8u16.to_be_bytes();
        assert!(run(&link, &rw, 4096, SCSI_DATA_IN).is_none());
        let s = r.seen().remove(0);
        assert_eq!(
            (s.fis.command, s.flags),
            (ATA_C_READ_FPDMA, ATA_F_READ | ATA_F_NCQ)
        );
        assert_eq!(
            (s.fis.sector_count, s.fis.features, s.datalen),
            (s.tag << 3, 8, 4096)
        );
        r.finish(AtaState::Complete);
        let xs = done1();
        assert_eq!(xs.error, XS_NOERROR);
        scsi_xs_put(xs);

        // Polled: no NCQ, done when `scsi_cmd` returns.
        let mut w16 = ScsiRw16 {
            opcode: WRITE_16,
            ..Default::default()
        };
        _lto8b(0x1_0000_0000, &mut w16.addr);
        _lto4b(1, &mut w16.length);
        let xs = run(&link, &w16, 512, SCSI_DATA_OUT | SCSI_POLL).expect("polled");
        assert_eq!(xs.error, XS_NOERROR);
        scsi_xs_put(xs);
        let s = r.seen().remove(0);
        assert_eq!(
            (s.fis.command, s.flags),
            (ATA_C_WRITEDMA_EXT, ATA_F_WRITE | ATA_F_POLL)
        );
        assert_eq!(s.fis.lba_mid_exp, 1);

        // Past 48 bits: refused before the controller.
        _lto8b(1 << 48, &mut w16.addr);
        let xs = run(&link, &w16, 512, SCSI_DATA_OUT).expect("refused");
        assert_eq!(xs.error, XS_DRIVER_STUFFUP);
        scsi_xs_put(xs);
        assert!(r.seen().is_empty());
        assert_eq!(r.free_tags(0), 32);
    }

    #[test]
    fn the_pages_and_the_capacity_are_the_c_bytes() {
        let id = identify(&[
            (W_ADDRSEC + 1, 2),
            (W_DATA_SET_MGMT, ATA_ID_DATA_SET_MGMT_TRIM),
        ]);
        let r = rig(4, 0, &[(0, 0, AtaPortType::Disk)], &id);
        let link = r.disk();
        let page = |pagecode: u8, len: usize| {
            let inq = ScsiInquiry {
                opcode: INQUIRY,
                flags: SI_EVPD,
                pagecode,
                ..Default::default()
            };
            run(&link, &inq, len, SCSI_DATA_IN).expect("emulated")
        };
        let xs = page(SI_PG_SUPPORTED, 64);
        assert_eq!(
            &xs.data_bytes().expect("data")[..12],
            &[0, 0, 0, 7, 0, 0x80, 0x83, 0x89, 0xb0, 0xb1, 0xb2, 0]
        );
        scsi_xs_put(xs);
        let xs = page(SI_PG_ATA, 1024);
        let d = xs.data_bytes().expect("data");
        assert_eq!(
            (&d[8..16], &d[32..36], d[56]),
            (&b"OpenBSD "[..], &b"8.0 "[..], VPD_ATA_COMMAND_CODE_ATA)
        );
        assert_eq!(_2btol(&d[2..4]), 0x238);
        scsi_xs_put(xs);
        let xs = page(SI_PG_DISK_LIMITS, 64);
        assert_eq!(
            _4btol(&xs.data_bytes().expect("data")[20..24]),
            ATA_DSM_TRIM_MAX_LEN
        );
        scsi_xs_put(xs);
        let xs = page(0x42, 64);
        assert_eq!(xs.error, XS_DRIVER_STUFFUP);
        scsi_xs_put(xs);

        let rc = ScsiReadCapacity {
            opcode: READ_CAPACITY,
            ..Default::default()
        };
        let xs = run(&link, &rc, 8, SCSI_DATA_IN).expect("emulated");
        assert_eq!(
            xs.data_bytes().expect("data"),
            &[0, 1, 0xff, 0xff, 0, 0, 2, 0]
        );
        scsi_xs_put(xs);
        assert!(r.seen().is_empty());
        assert_eq!(r.free_tags(0), 4);
    }

    #[test]
    fn an_empty_disk_fails_read_capacity_as_no_medium() {
        let r = rig(4, 0, &[(0, 0, AtaPortType::Disk)], &identify(&[]));
        let link = r.disk();
        let rc = ScsiReadCapacity {
            opcode: READ_CAPACITY,
            ..Default::default()
        };
        let rc16 = ScsiReadCapacity16 {
            opcode: READ_CAPACITY_16,
            ..Default::default()
        };
        let check = |xs: Option<XsBox>| {
            let xs = xs.expect("emulated");
            assert_eq!(xs.error, XS_SENSE);
            let sense = (xs.sense.flags, xs.sense.add_sense_code);
            assert_eq!(sense, (SKEY_NOT_READY, ASC_MEDIUM_NOT_PRESENT));
            scsi_xs_put(xs);
        };
        check(run(&link, &rc, 8, SCSI_DATA_IN));
        check(run(&link, &rc16, 32, SCSI_DATA_IN));
    }

    /// An UNMAP of the (lba, blocks) ranges.
    fn unmap(link: &LinkRef, ranges: &[(u64, u32)], flags: i32) -> XsBox {
        let len = 8 + 16 * ranges.len();
        let mut cdb = ScsiUnmap {
            opcode: UNMAP,
            ..Default::default()
        };
        _lto2b(len as u32, &mut cdb.list_len);
        let mut xs = xfer(link, &cdb, size_of::<ScsiUnmap>(), len, flags);
        let mut list = vec![0u8; len];
        _lto2b(len as u32, &mut list[0..2]);
        _lto2b(16 * ranges.len() as u32, &mut list[2..4]);
        for (i, &(lba, n)) in ranges.iter().enumerate() {
            _lto8b(lba, &mut list[8 + 16 * i..]);
            _lto4b(n, &mut list[16 + 16 * i..]);
        }
        xs.data_write(0, &list).expect("list");
        xs
    }

    #[test]
    fn unmap_and_write_same_send_trim_ranges() {
        let id = identify(&[
            (W_ADDRSEC + 1, 2),
            (W_DATA_SET_MGMT, ATA_ID_DATA_SET_MGMT_TRIM),
        ]);
        let r = rig(4, 0, &[(0, 0, AtaPortType::Disk)], &id);
        let link = r.disk();
        let adapter = &link.bus.adapter;
        let issue = |xs: XsBox| {
            adapter.scsi_cmd(xs);
            DONE.with(|d| d.borrow_mut().pop())
        };
        // Refused: polled, and a range past 65535 blocks; none: done without a command.
        for (ranges, flags, err) in [
            (&[(1, 1)][..], SCSI_POLL, XS_DRIVER_STUFFUP),
            (&[(1, 0x1_0000)][..], 0, XS_DRIVER_STUFFUP),
            (&[][..], 0, XS_NOERROR),
        ] {
            let xs = issue(unmap(&link, ranges, flags)).expect("refused");
            assert_eq!(xs.error, err);
            scsi_xs_put(xs);
        }
        assert!(r.seen().is_empty());

        assert!(issue(unmap(&link, &[(0x10, 8), (0x2_0000_0000, 2)], 0)).is_none());
        let s = r.seen().remove(0);
        assert_eq!(
            (s.fis.command, s.fis.features, s.fis.sector_count),
            (ATA_C_DSM, ATA_DSM_TRIM, 1)
        );
        assert_eq!((s.flags, s.datalen, s.timeout), (ATA_F_WRITE, 512, 45000));
        assert_eq!(&s.data[..8], &ata_dsm_trim_desc(0x10, 8).to_le_bytes());
        assert_eq!(
            &s.data[8..16],
            &ata_dsm_trim_desc(0x2_0000_0000, 2).to_le_bytes()
        );
        assert!(s.data[16..].iter().all(|&b| b == 0));
        r.finish(AtaState::Complete);
        let xs = done1();
        assert_eq!(xs.error, XS_NOERROR);
        scsi_xs_put(xs);

        let mut ws = ScsiWriteSame16 {
            opcode: WRITE_SAME_16,
            flags: WRITE_SAME_F_UNMAP,
            ..Default::default()
        };
        _lto8b(0x99, &mut ws.lba);
        _lto4b(3, &mut ws.length);
        assert!(run(&link, &ws, 512, SCSI_DATA_OUT).is_none());
        let s = r.seen().remove(0);
        assert_eq!((s.fis.command, s.datalen), (ATA_C_DSM, 512));
        assert_eq!(&s.data[..8], &ata_dsm_trim_desc(0x99, 3).to_le_bytes());
        r.finish(AtaState::Error);
        let xs = done1();
        assert_eq!(xs.error, XS_DRIVER_STUFFUP);
        scsi_xs_put(xs);
        ws.flags = 0;
        let xs = run(&link, &ws, 512, SCSI_DATA_OUT).expect("refused");
        assert_eq!(xs.error, XS_DRIVER_STUFFUP);
        scsi_xs_put(xs);
        assert_eq!(r.free_tags(0), 4);
    }

    #[test]
    fn a_waiting_unmap_queue_is_fifo_and_its_retire_ends_them() {
        let r = rig(4, 0, &[(0, 0, AtaPortType::Disk)], &disk_identify());
        let link = r.disk();
        link.openings.store(4, Ordering::Relaxed);
        let hp = r.sc.host_ports[0]
            .read()
            .as_ref()
            .cloned()
            .expect("host port");
        let xss: Vec<XsBox> = (0..3)
            .map(|_| unmap(&link, &[(1, 1)], SCSI_NOSLEEP))
            .collect();
        let tags: Vec<u8> = xss.iter().map(|xs| xs_tag(xs)).collect();
        let mut q = UnmapQ::new(4).expect("queue");
        for xs in xss {
            q.push(xs);
        }
        let popped: Vec<XsBox> = core::iter::from_fn(|| q.pop()).collect();
        assert_eq!(popped.iter().map(|xs| xs_tag(xs)).collect::<Vec<_>>(), tags);
        for xs in popped {
            hp.unmap.lock().push(xs);
        }
        AtascsiAdapter(r.sc.clone()).dev_free(&link);
        assert!(r.sc.host_ports[0].read().is_none());
        drop(hp);
        let done = DONE.with(|d| core::mem::take(&mut *d.borrow_mut()));
        assert_eq!(done.len(), 3);
        for xs in done {
            assert_eq!(xs.error, XS_DRIVER_STUFFUP);
            scsi_xs_put(xs);
        }
        assert!(r.seen().is_empty());
        assert_eq!(r.free_tags(0), 4);
    }

    #[test]
    fn a_command_the_controller_fails_at_once_completes_once() {
        let r = rig(4, 0, &[(0, 0, AtaPortType::Disk)], &disk_identify());
        let link = r.disk();
        let tags = r.free_tags(0);
        let sync = ScsiSynchronizeCache {
            opcode: SYNCHRONIZE_CACHE,
            ..Default::default()
        };
        let read = ScsiRw10 {
            opcode: READ_10,
            length: [0, 1],
            ..Default::default()
        };
        r.host.refuse.store(2, Ordering::Relaxed);
        for io in [true, false] {
            // One at a time: the disk has one opening.
            let xs = if io {
                xfer(&link, &read, size_of::<ScsiRw10>(), 512, SCSI_DATA_IN)
            } else {
                xfer(&link, &sync, size_of::<ScsiSynchronizeCache>(), 0, 0)
            };
            link.bus.adapter.scsi_cmd(xs);
            assert_eq!(r.seen().len(), 1);
            assert!(lock(&r.host.queued).is_empty());
            let xs = done1();
            assert_eq!(xs.error, XS_DRIVER_STUFFUP);
            scsi_xs_put(xs);
        }
        assert_eq!(r.free_tags(0), tags);
    }

    #[test]
    fn a_completion_may_issue_on_a_slot_of_its_own_batch() {
        // ahci_run_done takes the finished commands off their slots and completes them one after
        // the other: a stop's FLUSH CACHE issues STANDBY IMMEDIATE on its own tag while the read that
        // finished with it is still to complete.
        let id = identify(&[
            (W_ADDRSEC + 1, 2),
            (W_SATACAP, ATA_SATACAP_NCQ),
            (W_QDEPTH, 7),
        ]);
        let r = rig(32, ASAA_CAP_NCQ, &[(0, 0, AtaPortType::Disk)], &id);
        let link = r.disk();
        let tags = r.free_tags(0);
        let stop = ScsiStartStop {
            opcode: START_STOP,
            how: SSS_STOP,
            ..Default::default()
        };
        let read = ScsiRw10 {
            opcode: READ_10,
            length: [0, 1],
            ..Default::default()
        };
        assert!(run(&link, &stop, 0, 0).is_none());
        assert!(run(&link, &read, 512, SCSI_DATA_IN).is_none());
        let mut batch: Vec<AtaXfer> = lock(&r.host.queued).drain(..).collect();
        let [flush, read] = &mut batch[..] else {
            panic!("two commands");
        };
        flush.state = AtaState::Complete;
        read.state = AtaState::Complete;
        r.seen();

        ata_complete(flush);
        let s = r.seen();
        assert_eq!(s.len(), 1);
        assert_eq!(
            (s[0].fis.command, s[0].tag),
            (ATA_C_STANDBY_IMMED, flush.tag)
        );
        assert_ne!(s[0].tag, read.tag);
        assert!(DONE.with(|d| d.borrow().is_empty()), "the stop goes on");

        ata_complete(read);
        let xs = done1();
        assert_eq!((xs.error, xs.cmd.opcode), (XS_NOERROR, READ_10));
        scsi_xs_put(xs);
        r.finish(AtaState::Complete);
        let xs = done1();
        assert_eq!((xs.error, xs.cmd.opcode), (XS_NOERROR, START_STOP));
        scsi_xs_put(xs);
        assert!(lock(&r.host.queued).is_empty());
        assert_eq!(r.free_tags(0), tags);
    }

    #[test]
    fn sync_start_stop_passthru_and_sense() {
        let r = rig(4, 0, &[(0, 0, AtaPortType::Disk)], &disk_identify());
        let link = r.disk();
        let sync = ScsiSynchronizeCache {
            opcode: SYNCHRONIZE_CACHE,
            ..Default::default()
        };
        assert!(run(&link, &sync, 0, 0).is_none());
        let s = r.seen().remove(0);
        assert_eq!(
            (s.fis.command, s.flags, s.timeout),
            (ATA_C_FLUSH_CACHE, ATA_F_READ, 45000)
        );
        r.finish(AtaState::Timeout);
        let xs = done1();
        assert_eq!(xs.error, XS_TIMEOUT);
        scsi_xs_put(xs);

        // A stop: FLUSH CACHE, then STANDBY IMMEDIATE on the same tag; a start: nothing.
        let mut ss = ScsiStartStop {
            opcode: START_STOP,
            how: SSS_STOP,
            ..Default::default()
        };
        assert!(run(&link, &ss, 0, 0).is_none());
        r.finish(AtaState::Complete);
        let s = r.seen();
        assert_eq!(
            (s[0].fis.command, s[1].fis.command),
            (ATA_C_FLUSH_CACHE, ATA_C_STANDBY_IMMED)
        );
        assert_eq!(s[0].tag, s[1].tag);
        r.finish(AtaState::Complete);
        let xs = done1();
        assert_eq!(xs.error, XS_NOERROR);
        scsi_xs_put(xs);
        ss.how = 1;
        let xs = run(&link, &ss, 0, 0).expect("emulated");
        assert_eq!(xs.error, XS_NOERROR);
        scsi_xs_put(xs);

        let mut pt = ScsiAtaPassthru16 {
            opcode: ATA_PASSTHRU_16,
            command: 0xec,
            ..Default::default()
        };
        pt.count_proto = ATA_PASSTHRU_PROTO_PIO_DATAIN;
        pt.lba_low = [0x12, 0x34];
        assert!(run(&link, &pt, 512, SCSI_DATA_IN).is_none());
        let s = r.seen().remove(0);
        assert_eq!((s.fis.command, s.flags), (0xec, ATA_F_READ | ATA_F_PIO));
        assert_eq!((s.fis.lba_low, s.fis.lba_low_exp), (0x34, 0x12));
        r.finish(AtaState::Complete);
        scsi_xs_put(done1());
        pt.count_proto = 0x0c; // ATA_PASSTHRU_PROTO_DMA
        let xs = run(&link, &pt, 512, SCSI_DATA_IN).expect("refused");
        assert_eq!(xs.error, XS_DRIVER_STUFFUP);
        scsi_xs_put(xs);

        // REQUEST SENSE writes within datalen (bug 379).
        let rs = ScsiInquiry {
            opcode: REQUEST_SENSE,
            ..Default::default()
        };
        for len in [1, 18] {
            let xs = run(&link, &rs, len, SCSI_DATA_IN).expect("emulated");
            assert_eq!(xs.error, XS_NOERROR);
            let d = xs.data_bytes().expect("data");
            assert_eq!((d[0], d.len()), (SSD_ERRCODE_CURRENT, len));
            scsi_xs_put(xs);
        }
        assert!(r.seen().is_empty());
        assert_eq!(r.free_tags(0), 4);
    }

    #[test]
    #[ignore = "needs OPENBSD_SRC (just test-ref)"]
    fn values_match_the_c_file() {
        let defs = crate::reftest::defines("sys/dev/ata/atascsi.c");
        let _ = crate::reftest::assert_defines!(defs; ATA_PORT_F_NCQ, ATA_PORT_F_TRIM);
    }
}
/* </TESTS> */
