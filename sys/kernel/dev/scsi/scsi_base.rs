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
 * Copyright (c) 1994, 1995, 1997 Charles M. Hannum.  All rights reserved.
 *
 * Redistribution and use in source and binary forms, with or without
 * modification, are permitted provided that the following conditions
 * are met:
 * 1. Redistributions of source code must retain the above copyright
 *    notice, this list of conditions and the following disclaimer.
 * 2. Redistributions in binary form must reproduce the above copyright
 *    notice, this list of conditions and the following disclaimer in the
 *    documentation and/or other materials provided with the distribution.
 * 3. All advertising materials mentioning features or use of this software
 *    must display the following acknowledgement:
 *	This product includes software developed by Charles M. Hannum.
 * 4. The name of the author may not be used to endorse or promote products
 *    derived from this software without specific prior written permission.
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
 * Originally written by Julian Elischer (julian@dialix.oz.au)
 * Detailed SCSI error printing Copyright 1997 by Matthew Jacob.
 */
/* </LICENSES> */

/* <CODE> */
//! The SCSI midlayer's common code: the I/O pools that meter an adapter's openings and the
//! handlers that wait on them, the allocation of transfers (`scsi_xs_get`/`scsi_xs_put`),
//! their execution (`scsi_xs_exec`, `scsi_done`, `scsi_xs_sync`), the error and sense
//! interpretation every device driver shares, and the commands every SCSI device answers
//! (TEST UNIT READY, INQUIRY, READ CAPACITY, MODE SENSE/SELECT, PREVENT ALLOW, START STOP,
//! REPORT LUNS).
//!
//! Upstream: sys/scsi/scsi_base.c @ 3ce1f3f79392
//! LZ: sys/scsi/scsi_base.rs@e8249449d905
//!
//! How a transfer flows: a device driver either asks for one synchronously with
//! [`scsi_xs_get`] (which may sleep for an opening of its link and of the adapter's pool) or
//! queues its [`ScsiXshandler`] with [`scsi_xsh_add`], whose function is later called with
//! a ready transfer. It fills `cmd`/`cmdlen` and the data, then either sets `done` and calls
//! [`scsi_xs_exec`], or calls [`scsi_xs_sync`], which sleeps (or, with `SCSI_NOSLEEP`, makes
//! the adapter poll) until the adapter has given the transfer back with [`scsi_done`],
//! retries while the error says `ERESTART`, and returns the transfer with its errno.
//! [`scsi_xs_put`] gives the transfer, the opening and the link's slot back.
//!
//! ## Deviations
//! - `scsi_plug_pool`, `scsi_req_probe`, `scsi_req_detach` and their tasks are `scsiconf.c`'s
//!   half's (N7.4a2): they call `scsi_probe` and `scsi_detach`.
//! - `SCSIDEBUG` is not configured: the `SC_DEBUG`, `SC_DEBUG_SENSE` and `#ifdef SCSIDEBUG`
//!   sites are comments, and the debug-only functions at the end of the C file
//!   (`scsi_show_*`, the `flagnames`/`quirknames`/`devicetypenames`/`scsidebug_*` tables)
//!   are not ported. `SCSI_DELAY` is not configured either. `SCSITERSE` is the cargo feature
//!   `scsiterse`.
//! - Functions returning 0 or an errno return `Result<(), Errno>`; `Err(ERESTART)` from an
//!   `interpret_sense` or [`scsi_delay`] means "retry", as the C's `ERESTART`.
//! - The movers' mutex (`struct scsi_io_mover`'s) is the pool's: a mover waits while its
//!   handler is linked on a queue and is given its io (or none) by being unlinked under the
//!   pool's mutex, with a `wakeup_one` on the handler's address ("scsiiomv"). So
//!   `scsi_link_shutdown` (after `pending` drained, as the C) and `scsi_iopool_destroy` give
//!   their collected movers no io by unlinking them under the pool's mutex, where the C calls
//!   `scsi_xs_get_done(cookie, NULL)` just after leaving it; a mover reads its io only once
//!   it holds that mutex again, so it sees the C's order.
//! - A handler of the pool's queue whose kind is a transfer handler is given its transfer
//!   from the pool's mutex: `scsi_xs_io`'s `pool_get(PR_NOWAIT)` runs under it, so a failure
//!   puts the handler back on its link's queue before anyone else sees it (the C's
//!   `scsi_xsh_ioh` re-adds it after the fact). The printf "scsi_xfer pool exhausted!" stays.
//! - `scsi_xs_get` returns `NULL` when the link starts dying between its first check and the
//!   queueing of its mover (the C's `scsi_xsh_add` returns 0 then, and its `scsi_move` would
//!   sleep for ever; the kernel lock makes it unreachable there).
//! - `scsi_xs_put` panics when the transfer holds no io (the C would pass NULL on).
//! - [`scsi_xsh_clear`] is new: it drops the owner a driver gave [`scsi_xsh_set`] (a softc
//!   that holds its own handler), for the driver's detach after [`scsi_xsh_del`].
//! - The common commands move their data through a buffer of the midlayer's own
//!   (`XsData::Owned`, `M_DEVBUF`), copied from and back into the caller's structure: a
//!   transfer holds no reference to its caller's memory. The buffer is made before
//!   `scsi_xs_get`, as the C's callers `dma_alloc` theirs, so no opening is held while it
//!   may sleep for memory (a swap disk's only opening against the pagedaemon). It is
//!   `M_WAITOK` and never fails, except under `SCSI_NOSLEEP` (`M_NOWAIT`), where no memory
//!   returns `ENOMEM` before any opening is taken: the case where the C's callers that
//!   `dma_alloc(PR_NOWAIT)` (cd(4)'s ioctls) already return `ENOMEM`.
//! - `scsi_copy_internal_data` copies into the midlayer's own buffer or the buffer's pages
//!   (`bp`), and prints its "not supported" line for `datalen == 0`, as the C; a transfer
//!   with data but no bytes to reach (no data, or a kernel range, which only crash dumps
//!   write from) panics, where the C would copy to the address.
//! - `scsi_mode_select` and `scsi_mode_select_big` send at most the list they are given,
//!   whatever its header's `data_length` (written by the device's MODE SENSE) claims
//!   (`docs/OPENBSD_BUGS.md` row 109: the C sends past the 254-byte buffer). `scsi_report_luns`
//!   asks for at most the size of its `data` (the C trusts `datalen`, which every caller
//!   gives as that size).
//! - `scsi_mode_sense_page` and `scsi_mode_sense_big_page` return the page's offset in the
//!   buffer, and none for a page whose `pg_length` bytes the header places past the
//!   buffer's 254 bytes, wholly or in part (`docs/OPENBSD_BUGS.md` row 110: the C returns a
//!   pointer there and its callers read the page from it).
//! - `scsi_done` panics for a transfer without a `done` (the C calls NULL);
//!   `scsi_decode_sense` returns its text by value (the C's `static char rqsbuf[132]`).
//!
//! ## Redesign
//! - N7.4a1: the pool's mutex owns the queues of handlers and the link's `running` and
//!   `pending` (`kernel::dev::scsi::scsiconf`'s redesign); a handler at the head of the pool's
//!   queue is dispatched in one critical section (`scsi_ioh_deq` and the mover's own mutex
//!   folded), its function called outside it with a clone of its owner. The kinds are an
//!   enum ([`IohKind`]): the handler-address compares and LZ's `is_xsh` flag go.
//! - Waiting is being linked: the movers of [`scsi_io_get`] and [`scsi_xs_get`] are
//!   handlers pinned on the caller's stack, made and bound only when the caller has to wait.
//! - Transfers are boxes ([`XsBox`]) that move (U97): `scsi_xs_get` gives one, `scsi_xs_put`
//!   takes it back; the adapter's `scsi_cmd` and `scsi_done` move it.
//! - `scsi_xs_sync`'s rendezvous (U98): the C's `struct mutex cookie` on the sleeper's stack
//!   and `xs->cookie` become the link's chain of finished transfers ([`ScsiLink::sync`],
//!   `IPL_BIO`): `scsi_xs_sync_done` pushes the transfer there and wakes its address, and
//!   the sleeper takes it back by that address under the same mutex (one mutex enter on
//!   each side, as the C). The sleeper owns no transfer while it waits, so it holds a clone
//!   of the link; [`scsi_xs_sync`] gives the transfer back with its errno.
//! - Costs against the C, named: [`scsi_xs_exec`] holds a clone of the bus across the
//!   adapter's `scsi_cmd` (the transfer, which reaches the bus through its link, moves into
//!   the call), and `scsi_xs_sync` and `scsi_xs_sync_done` a clone of the link: one atomic
//!   increment and decrement each per command, where the C reads the pointers. The common
//!   commands copy their data once each way (the Deviations). An adapter call that takes the
//!   bus by reference without the transfer's borrow is N12's (a `scsi_cmd(&BusShared, XsBox)`
//!   shape, with every adapter); nothing else of this module walks or searches more than the
//!   C: the chain of finished transfers holds the transfers of one link that finished and
//!   were not yet taken back, at most its openings.
//! - A [`LinkRef`] reaches its link through a checked downcast (an indirect `type_id`
//!   call; `scsiconf`'s redesign): each function on the I/O path (`scsi_xs_get`,
//!   `scsi_xs_io`, `scsi_xs_put`, `scsi_xs_sync` and its done, `scsi_xsh_add`/`_del`,
//!   `scsi_link_shutdown`, the dispatch's failure arm) binds `&ScsiLink` once and works on
//!   it; what remains is one such call per function where the C follows `xs->sc_link`, a
//!   cost for the close's bench to name (decision 43), removed with the erasure when
//!   `MArc` of a `!Unpin` value can live in an `Unpin` box.
//! - `scsi_xfer_pool` ("scxspl", `pool_setlowat(8)` and `pool_prime(8)` as the C, N7.4h's
//!   `BoxPool::set_lowat`/`prime`) is a `BoxPool<ScsiXfer>`: `vmstat -m`'s item size for it
//!   is this type's (272 bytes), not the C's `struct scsi_xfer` (216 bytes on arm64), as
//!   for `bufpl` (the pinned test `scxspl_items_are_the_measured_size`).
//! - The transfer handler's dispatch clones the link only when it gives the handler no
//!   transfer (the failure arm needs it once the queue's borrow ended); a transfer made
//!   holds its own clone, as the C's `xs->sc_link`.

use core::fmt;
use core::mem::size_of;
use core::pin::{Pin, pin};
use core::ptr;
use core::sync::atomic::{AtomicBool, Ordering};

use hal::cpu::intr::IPL_BIO;
use hal::ds::pin::project;
use hal::mem::malloc::{M_NOWAIT, M_WAITOK, MArc, MArray};
use hal::mem::pod;
use hal::mem::pool::{AnyArc, BoxPool, PR_NOWAIT, PR_WAITOK, PoolBox};
use hal::sync::klock::{kernel_lock, kernel_unlock};
use hal::sync::sleep::{PCATCH, PRIBIO, tsleep_nsec, wakeup_one};
use libkern::string::strlcpy::strlcpy;
use sysdefs::base::errno::Errno;

use crate::assert::kpanic;
use crate::base::log::snprintf;
use crate::base::prf::{Str, printf};
use crate::dev::device::M_DEVBUF;
use crate::dev::scsi::scsi_all::{
    INQUIRY, MODE_SELECT, MODE_SELECT_BIG, MODE_SENSE, MODE_SENSE_BIG, PREVENT_ALLOW, REPORT_LUNS,
    SENSE_BAD_MEDIUM, SENSE_BUS_DEVICE_RESET, SENSE_BUS_RESET, SENSE_CARTRIDGE_FAULT,
    SENSE_DEVICE_INTERNAL_RESET, SENSE_IT_NEXUS_LOSS, SENSE_MEDIUM_REMOVAL_PREVENTED,
    SENSE_NF_MEDIUM_INCOMPATIBLE_FORMAT, SENSE_NOMEDIUM, SENSE_NOMEDIUM_AUXMEM,
    SENSE_NOMEDIUM_LOADABLE, SENSE_NOMEDIUM_TCLOSED, SENSE_NOMEDIUM_TOPEN,
    SENSE_NOT_READY_BECOMING_READY, SENSE_NOT_READY_FORMAT, SENSE_NOT_READY_INIT_REQUIRED,
    SENSE_NOT_READY_INPROGRESS, SENSE_NOT_READY_LONGWRITE, SENSE_NOT_READY_REBUILD,
    SENSE_NOT_READY_RECALC, SENSE_NOT_READY_SELFTEST, SENSE_NR_MEDIUM_INCOMPATIBLE_FORMAT,
    SENSE_NR_MEDIUM_UNKNOWN_FORMAT, SENSE_NW_MEDIUM_AC_MISMATCH,
    SENSE_NW_MEDIUM_INCOMPATIBLE_FORMAT, SENSE_NW_MEDIUM_UNKNOWN_FORMAT, SENSE_POWER_ON,
    SENSE_POWER_RESET_OR_BUS, SENSE_TSC_CHANGE_LVD, SENSE_TSC_CHANGE_SE, SI_EVPD, SID_SCSI2_ALEN,
    SID_SCSI2_HDRLEN, SID_TYPE, SKEY_ABORTED_COMMAND, SKEY_BLANK_CHECK, SKEY_EQUAL,
    SKEY_HARDWARE_ERROR, SKEY_ILLEGAL_REQUEST, SKEY_MEDIUM_ERROR, SKEY_NO_SENSE, SKEY_NOT_READY,
    SKEY_RECOVERED_ERROR, SKEY_UNIT_ATTENTION, SKEY_VOLUME_OVERFLOW, SKEY_WRITE_PROTECT,
    SMS_PAGE_CODE, SSD_EOM, SSD_ERRCODE, SSD_ERRCODE_CURRENT, SSD_ERRCODE_DEFERRED,
    SSD_ERRCODE_VALID, SSD_FILEMARK, SSD_ILI, SSD_KEY, SSD_SCS_BIT_INDEX, SSD_SCS_CDB_ERROR,
    SSD_SCS_VALID, SSD_SCS_VALID_BIT_INDEX, START_STOP, ScsiBlkDesc, ScsiDirectBlkDesc,
    ScsiGeneric, ScsiInquiry, ScsiInquiryData, ScsiModeHeader, ScsiModeHeaderBig, ScsiModeSelect,
    ScsiModeSelectBig, ScsiModeSense, ScsiModeSenseBig, ScsiModeSenseBuf, ScsiPrevent,
    ScsiReadCapData, ScsiReadCapData16, ScsiReportLuns, ScsiReportLunsData, ScsiSenseData,
    ScsiSenseDataUnextended, ScsiTestUnitReady, T_SEQUENTIAL, TEST_UNIT_READY, asc_ascq,
    valid_mode_hdr, valid_mode_hdr_big,
};
use crate::dev::scsi::scsi_disk::{
    READ_10, READ_12, READ_16, READ_CAPACITY, READ_CAPACITY_16, READ_COMMAND, SRC16_SERVICE_ACTION,
    SRW_TOPADDR, SSS_START, ScsiReadCapacity, ScsiReadCapacity16, ScsiRw, ScsiRw10, ScsiRw12,
    ScsiRw16, ScsiStartStop, WRITE_10, WRITE_12, WRITE_16, WRITE_COMMAND,
};
use crate::dev::scsi::scsiconf::{
    _2btol, _3btol, _4btol, _8btol, _lto2b, _lto4b, ADEV_NODOORLOCK, Done, ITSDONE, IoSource,
    IohKind, LinkRef, PoolRef, RUNQ_IDLE, RUNQ_LINKQ, RUNQ_POOLQ, SCSI_AUTOCONF, SCSI_DATA_IN,
    SCSI_DATA_OUT, SCSI_IGNORE_ILLEGAL_REQUEST, SCSI_IGNORE_MEDIA_CHANGE, SCSI_IGNORE_NOT_READY,
    SCSI_IOPOOL_POISON, SCSI_NOSLEEP, SCSI_POLL, SCSI_REV_2, SCSI_SILENT, SDEV_ATAPI,
    SDEV_MEDIA_LOADED, SDEV_REMOVABLE, SDEV_S_DYING, SDEV_UMASS, ScsiIo, ScsiIohFn, ScsiIohandler,
    ScsiIopool, ScsiLink, ScsiRunq, ScsiXfer, ScsiXshandler, XS_BUSY, XS_DRIVER_STUFFUP,
    XS_NOERROR, XS_RESET, XS_SELTIMEOUT, XS_SENSE, XS_SHORTSENSE, XS_TIMEOUT, XsBox, XsData, XshFn,
    sid_ansii_rev,
};
use crate::sched::NOWAKE;
use crate::time::clock::{delay, sec_to_nsec};

/// `DECODE_SENSE_KEY`: `scsi_decode_sense` gives the sense key's name.
const DECODE_SENSE_KEY: i32 = 1;
/// `DECODE_ASC_ASCQ`: the additional sense code's description.
const DECODE_ASC_ASCQ: i32 = 2;
/// `DECODE_SKSV`: the sense key specific information.
const DECODE_SKSV: i32 = 3;

/// `sense_keys[]`: the names of the sense keys.
const SENSE_KEYS: [&str; 16] = [
    "No Additional Sense",
    "Soft Error",
    "Not Ready",
    "Media Error",
    "Hardware Error",
    "Illegal Request",
    "Unit Attention",
    "Write Protected",
    "Blank Check",
    "Vendor Unique",
    "Copy Aborted",
    "Aborted Command",
    "Equal Error",
    "Volume Overflow",
    "Miscompare Error",
    "Reserved",
];

/// `adesc[]`: the fixed descriptions of the additional sense codes and their qualifiers
/// (www.t10.org/lists/asc-num.txt as of 11/15/10). The C's `{ 0x00, 0x00, NULL }` terminator
/// is the end of the slice.
#[cfg(not(feature = "scsiterse"))]
const ADESC: &[(u8, u8, &str)] = &[
    (0x00, 0x00, "No Additional Sense Information"),
    (0x00, 0x01, "Filemark Detected"),
    (0x00, 0x02, "End-Of-Partition/Medium Detected"),
    (0x00, 0x03, "Setmark Detected"),
    (0x00, 0x04, "Beginning-Of-Partition/Medium Detected"),
    (0x00, 0x05, "End-Of-Data Detected"),
    (0x00, 0x06, "I/O Process Terminated"),
    (0x00, 0x11, "Audio Play Operation In Progress"),
    (0x00, 0x12, "Audio Play Operation Paused"),
    (0x00, 0x13, "Audio Play Operation Successfully Completed"),
    (0x00, 0x14, "Audio Play Operation Stopped Due to Error"),
    (0x00, 0x15, "No Current Audio Status To Return"),
    (0x00, 0x16, "Operation In Progress"),
    (0x00, 0x17, "Cleaning Requested"),
    (0x00, 0x18, "Erase Operation In Progress"),
    (0x00, 0x19, "Locate Operation In Progress"),
    (0x00, 0x1a, "Rewind Operation In Progress"),
    (0x00, 0x1b, "Set Capacity Operation In Progress"),
    (0x00, 0x1c, "Verify Operation In Progress"),
    (0x01, 0x00, "No Index/Sector Signal"),
    (0x02, 0x00, "No Seek Complete"),
    (0x03, 0x00, "Peripheral Device Write Fault"),
    (0x03, 0x01, "No Write Current"),
    (0x03, 0x02, "Excessive Write Errors"),
    (0x04, 0x00, "Logical Unit Not Ready, Cause Not Reportable"),
    (0x04, 0x01, "Logical Unit Is in Process Of Becoming Ready"),
    (
        0x04,
        0x02,
        "Logical Unit Not Ready, Initialization Command Required",
    ),
    (
        0x04,
        0x03,
        "Logical Unit Not Ready, Manual Intervention Required",
    ),
    (0x04, 0x04, "Logical Unit Not Ready, Format In Progress"),
    (0x04, 0x05, "Logical Unit Not Ready, Rebuild In Progress"),
    (
        0x04,
        0x06,
        "Logical Unit Not Ready, Recalculation In Progress",
    ),
    (0x04, 0x07, "Logical Unit Not Ready, Operation In Progress"),
    (0x04, 0x08, "Logical Unit Not Ready, Long Write In Progress"),
    (0x04, 0x09, "Logical Unit Not Ready, Self-Test In Progress"),
    (
        0x04,
        0x0a,
        "Logical Unit Not Accessible, Asymmetric Access State Transition",
    ),
    (
        0x04,
        0x0b,
        "Logical Unit Not Accessible, Target Port In Standby State",
    ),
    (
        0x04,
        0x0c,
        "Logical Unit Not Accessible, Target Port In Unavailable State",
    ),
    (
        0x04,
        0x0d,
        "Logical Unit Not Ready, Structure Check Required",
    ),
    (
        0x04,
        0x10,
        "Logical Unit Not Ready, Auxiliary Memory Not Accessible",
    ),
    (
        0x04,
        0x11,
        "Logical Unit Not Ready, Notify (Enable Spinup) Required",
    ),
    (0x04, 0x12, "Logical Unit Not Ready, Offline"),
    (
        0x04,
        0x13,
        "Logical Unit Not Ready, SA Creation In Progress",
    ),
    (
        0x04,
        0x14,
        "Logical Unit Not Ready, Space Allocation In Progress",
    ),
    (0x04, 0x15, "Logical Unit Not Ready, Robotics Disabled"),
    (0x04, 0x16, "Logical Unit Not Ready, Configuration Required"),
    (0x04, 0x17, "Logical Unit Not Ready, Calibration Required"),
    (0x04, 0x18, "Logical Unit Not Ready, A Door Is Open"),
    (
        0x04,
        0x19,
        "Logical Unit Not Ready, Operating In Sequential Mode",
    ),
    (
        0x04,
        0x1a,
        "Logical Unit Not Ready, Start Stop Unit Command In Progress",
    ),
    (0x05, 0x00, "Logical Unit Does Not Respond To Selection"),
    (0x06, 0x00, "No Reference Position Found"),
    (0x07, 0x00, "Multiple Peripheral Devices Selected"),
    (0x08, 0x00, "Logical Unit Communication Failure"),
    (0x08, 0x01, "Logical Unit Communication Timeout"),
    (0x08, 0x02, "Logical Unit Communication Parity Error"),
    (
        0x08,
        0x03,
        "Logical Unit Communication CRC Error (ULTRA-DMA/32)",
    ),
    (0x08, 0x04, "Unreachable Copy Target"),
    (0x09, 0x00, "Track Following Error"),
    (0x09, 0x01, "Tracking Servo Failure"),
    (0x09, 0x02, "Focus Servo Failure"),
    (0x09, 0x03, "Spindle Servo Failure"),
    (0x09, 0x04, "Head Select Fault"),
    (0x0a, 0x00, "Error Log Overflow"),
    (0x0b, 0x00, "Warning"),
    (0x0b, 0x01, "Warning - Specified Temperature Exceeded"),
    (0x0b, 0x02, "Warning - Enclosure Degraded"),
    (0x0b, 0x03, "Warning - Background Self-Test Failed"),
    (
        0x0b,
        0x04,
        "Warning - Background Pre-Scan Detected Medium Error",
    ),
    (
        0x0b,
        0x05,
        "Warning - Background Medium Scan Detected Medium Error",
    ),
    (0x0b, 0x06, "Warning - Non-Volatile Cache Now Volatile"),
    (0x0b, 0x07, "Warning - Degraded Power To Non-Volatile Cache"),
    (0x0b, 0x08, "Warning - Power Loss Expected"),
    (0x0c, 0x00, "Write Error"),
    (0x0c, 0x01, "Write Error Recovered with Auto Reallocation"),
    (0x0c, 0x02, "Write Error - Auto Reallocate Failed"),
    (0x0c, 0x03, "Write Error - Recommend Reassignment"),
    (0x0c, 0x04, "Compression Check Miscompare Error"),
    (0x0c, 0x05, "Data Expansion Occurred During Compression"),
    (0x0c, 0x06, "Block Not Compressible"),
    (0x0c, 0x07, "Write Error - Recovery Needed"),
    (0x0c, 0x08, "Write Error - Recovery Failed"),
    (0x0c, 0x09, "Write Error - Loss Of Streaming"),
    (0x0c, 0x0a, "Write Error - Padding Blocks Added"),
    (0x0c, 0x0b, "Auxiliary Memory Write Error"),
    (0x0c, 0x0c, "Write Error - Unexpected Unsolicited Data"),
    (0x0c, 0x0d, "Write Error - Not Enough Unsolicited Data"),
    (0x0c, 0x0f, "Defects In Error Window"),
    (
        0x0d,
        0x00,
        "Error Detected By Third Party Temporary Initiator",
    ),
    (0x0d, 0x01, "Third Party Device Failure"),
    (0x0d, 0x02, "Copy Target Device Not Reachable"),
    (0x0d, 0x03, "Incorrect Copy Target Device Type"),
    (0x0d, 0x04, "Copy Target Device Data Underrun"),
    (0x0d, 0x05, "Copy Target Device Data Overrun"),
    (0x0e, 0x00, "Invalid Information Unit"),
    (0x0e, 0x01, "Information Unit Too Short"),
    (0x0e, 0x02, "Information Unit Too Long"),
    (0x10, 0x00, "ID CRC Or ECC Error"),
    (0x10, 0x01, "Logical Block Guard Check Failed"),
    (0x10, 0x02, "Logical Block Application Tag Check Failed"),
    (0x10, 0x03, "Logical Block Reference Tag Check Failed"),
    (
        0x10,
        0x04,
        "Logical Block Protection Error On Recover Buffered Data",
    ),
    (0x10, 0x05, "Logical Block Protection Method Error"),
    (0x11, 0x00, "Unrecovered Read Error"),
    (0x11, 0x01, "Read Retries Exhausted"),
    (0x11, 0x02, "Error Too Long To Correct"),
    (0x11, 0x03, "Multiple Read Errors"),
    (
        0x11,
        0x04,
        "Unrecovered Read Error - Auto Reallocate Failed",
    ),
    (0x11, 0x05, "L-EC Uncorrectable Error"),
    (0x11, 0x06, "CIRC Unrecovered Error"),
    (0x11, 0x07, "Data Resynchronization Error"),
    (0x11, 0x08, "Incomplete Block Read"),
    (0x11, 0x09, "No Gap Found"),
    (0x11, 0x0a, "Miscorrected Error"),
    (
        0x11,
        0x0b,
        "Uncorrected Read Error - Recommend Reassignment",
    ),
    (
        0x11,
        0x0c,
        "Uncorrected Read Error - Recommend Rewrite The Data",
    ),
    (0x11, 0x0d, "De-Compression CRC Error"),
    (0x11, 0x0e, "Cannot Decompress Using Declared Algorithm"),
    (0x11, 0x0f, "Error Reading UPC/EAN Number"),
    (0x11, 0x10, "Error Reading ISRC Number"),
    (0x11, 0x11, "Read Error - Loss Of Streaming"),
    (0x11, 0x12, "Auxiliary Memory Read Error"),
    (0x11, 0x13, "Read Error - Failed Retransmission Request"),
    (
        0x11,
        0x14,
        "Read Error - LBA Marked Bad By Application Client",
    ),
    (0x12, 0x00, "Address Mark Not Found for ID Field"),
    (0x13, 0x00, "Address Mark Not Found for Data Field"),
    (0x14, 0x00, "Recorded Entity Not Found"),
    (0x14, 0x01, "Record Not Found"),
    (0x14, 0x02, "Filemark or Setmark Not Found"),
    (0x14, 0x03, "End-Of-Data Not Found"),
    (0x14, 0x04, "Block Sequence Error"),
    (0x14, 0x05, "Record Not Found - Recommend Reassignment"),
    (0x14, 0x06, "Record Not Found - Data Auto-Reallocated"),
    (0x14, 0x07, "Locate Operation Failure"),
    (0x15, 0x00, "Random Positioning Error"),
    (0x15, 0x01, "Mechanical Positioning Error"),
    (0x15, 0x02, "Positioning Error Detected By Read of Medium"),
    (0x16, 0x00, "Data Synchronization Mark Error"),
    (0x16, 0x01, "Data Sync Error - Data Rewritten"),
    (0x16, 0x02, "Data Sync Error - Recommend Rewrite"),
    (0x16, 0x03, "Data Sync Error - Data Auto-Reallocated"),
    (0x16, 0x04, "Data Sync Error - Recommend Reassignment"),
    (
        0x17,
        0x00,
        "Recovered Data With No Error Correction Applied",
    ),
    (0x17, 0x01, "Recovered Data With Retries"),
    (0x17, 0x02, "Recovered Data With Positive Head Offset"),
    (0x17, 0x03, "Recovered Data With Negative Head Offset"),
    (
        0x17,
        0x04,
        "Recovered Data With Retries and/or CIRC Applied",
    ),
    (0x17, 0x05, "Recovered Data Using Previous Sector ID"),
    (
        0x17,
        0x06,
        "Recovered Data Without ECC - Data Auto-Reallocated",
    ),
    (
        0x17,
        0x07,
        "Recovered Data Without ECC - Recommend Reassignment",
    ),
    (0x17, 0x08, "Recovered Data Without ECC - Recommend Rewrite"),
    (0x17, 0x09, "Recovered Data Without ECC - Data Rewritten"),
    (0x18, 0x00, "Recovered Data With Error Correction Applied"),
    (
        0x18,
        0x01,
        "Recovered Data With Error Correction & Retries Applied",
    ),
    (0x18, 0x02, "Recovered Data - Data Auto-Reallocated"),
    (0x18, 0x03, "Recovered Data With CIRC"),
    (0x18, 0x04, "Recovered Data With L-EC"),
    (0x18, 0x05, "Recovered Data - Recommend Reassignment"),
    (0x18, 0x06, "Recovered Data - Recommend Rewrite"),
    (0x18, 0x07, "Recovered Data With ECC - Data Rewritten"),
    (0x18, 0x08, "Recovered Data With Linking"),
    (0x19, 0x00, "Defect List Error"),
    (0x19, 0x01, "Defect List Not Available"),
    (0x19, 0x02, "Defect List Error in Primary List"),
    (0x19, 0x03, "Defect List Error in Grown List"),
    (0x1a, 0x00, "Parameter List Length Error"),
    (0x1b, 0x00, "Synchronous Data Transfer Error"),
    (0x1c, 0x00, "Defect List Not Found"),
    (0x1c, 0x01, "Primary Defect List Not Found"),
    (0x1c, 0x02, "Grown Defect List Not Found"),
    (0x1d, 0x00, "Miscompare During Verify Operation"),
    (0x1d, 0x01, "Miscompare Verify Of Unmapped Lba"),
    (0x1e, 0x00, "Recovered ID with ECC"),
    (0x1f, 0x00, "Partial Defect List Transfer"),
    (0x20, 0x00, "Invalid Command Operation Code"),
    (0x20, 0x01, "Access Denied - Initiator Pending-Enrolled"),
    (0x20, 0x02, "Access Denied - No Access rights"),
    (0x20, 0x03, "Access Denied - Invalid Mgmt ID Key"),
    (0x20, 0x04, "Illegal Command While In Write Capable State"),
    (0x20, 0x05, "Obsolete"),
    (0x20, 0x06, "Illegal Command While In Explicit Address Mode"),
    (0x20, 0x07, "Illegal Command While In Implicit Address Mode"),
    (0x20, 0x08, "Access Denied - Enrollment Conflict"),
    (0x20, 0x09, "Access Denied - Invalid LU Identifier"),
    (0x20, 0x0a, "Access Denied - Invalid Proxy Token"),
    (0x20, 0x0b, "Access Denied - ACL LUN Conflict"),
    (0x20, 0x0c, "Illegal Command When Not In Append-Only Mode"),
    (0x21, 0x00, "Logical Block Address Out of Range"),
    (0x21, 0x01, "Invalid Element Address"),
    (0x21, 0x02, "Invalid Address For Write"),
    (0x21, 0x03, "Invalid Write Crossing Layer Jump"),
    (
        0x22,
        0x00,
        "Illegal Function (Should 20 00, 24 00, or 26 00)",
    ),
    (0x24, 0x00, "Illegal Field in CDB"),
    (0x24, 0x01, "CDB Decryption Error"),
    (0x24, 0x02, "Obsolete"),
    (0x24, 0x03, "Obsolete"),
    (0x24, 0x04, "Security Audit Value Frozen"),
    (0x24, 0x05, "Security Working Key Frozen"),
    (0x24, 0x06, "Nonce Not Unique"),
    (0x24, 0x07, "Nonce Timestamp Out Of Range"),
    (0x24, 0x08, "Invalid XCDB"),
    (0x25, 0x00, "Logical Unit Not Supported"),
    (0x26, 0x00, "Invalid Field In Parameter List"),
    (0x26, 0x01, "Parameter Not Supported"),
    (0x26, 0x02, "Parameter Value Invalid"),
    (0x26, 0x03, "Threshold Parameters Not Supported"),
    (0x26, 0x04, "Invalid Release Of Persistent Reservation"),
    (0x26, 0x05, "Data Decryption Error"),
    (0x26, 0x06, "Too Many Target Descriptors"),
    (0x26, 0x07, "Unsupported Target Descriptor Type Code"),
    (0x26, 0x08, "Too Many Segment Descriptors"),
    (0x26, 0x09, "Unsupported Segment Descriptor Type Code"),
    (0x26, 0x0a, "Unexpected Inexact Segment"),
    (0x26, 0x0b, "Inline Data Length Exceeded"),
    (
        0x26,
        0x0c,
        "Invalid Operation For Copy Source Or Destination",
    ),
    (0x26, 0x0d, "Copy Segment Granularity Violation"),
    (0x26, 0x0e, "Invalid Parameter While Port Is Enabled"),
    (0x26, 0x0f, "Invalid Data-Out Buffer Integrity Check Value"),
    (0x26, 0x10, "Data Decryption Key Fail Limit Reached"),
    (0x26, 0x11, "Incomplete Key-Associated Data Set"),
    (0x26, 0x12, "Vendor Specific Key Reference Not Found"),
    (0x27, 0x00, "Write Protected"),
    (0x27, 0x01, "Hardware Write Protected"),
    (0x27, 0x02, "Logical Unit Software Write Protected"),
    (0x27, 0x03, "Associated Write Protect"),
    (0x27, 0x04, "Persistent Write Protect"),
    (0x27, 0x05, "Permanent Write Protect"),
    (0x27, 0x06, "Conditional Write Protect"),
    (0x27, 0x07, "Space Allocation Failed Write Protect"),
    (
        0x28,
        0x00,
        "Not Ready To Ready Transition (Medium May Have Changed)",
    ),
    (0x28, 0x01, "Import Or Export Element Accessed"),
    (0x28, 0x02, "Format-Layer May Have Changed"),
    (0x28, 0x03, "Import/Export Element Accessed, Medium Changed"),
    (0x29, 0x00, "Power On, Reset, or Bus Device Reset Occurred"),
    (0x29, 0x01, "Power On Occurred"),
    (0x29, 0x02, "SCSI Bus Reset Occurred"),
    (0x29, 0x03, "Bus Device Reset Function Occurred"),
    (0x29, 0x04, "Device Internal Reset"),
    (0x29, 0x05, "Transceiver Mode Changed to Single Ended"),
    (0x29, 0x06, "Transceiver Mode Changed to LVD"),
    (0x29, 0x07, "I_T Nexus Loss Occurred"),
    (0x2a, 0x00, "Parameters Changed"),
    (0x2a, 0x01, "Mode Parameters Changed"),
    (0x2a, 0x02, "Log Parameters Changed"),
    (0x2a, 0x03, "Reservations Preempted"),
    (0x2a, 0x04, "Reservations Released"),
    (0x2a, 0x05, "Registrations Preempted"),
    (0x2a, 0x06, "Asymmetric Access State Changed"),
    (
        0x2a,
        0x07,
        "Implicit Asymmetric Access State Transition Failed",
    ),
    (0x2a, 0x08, "Priority Changed"),
    (0x2a, 0x09, "Capacity Data Has Changed"),
    (0x2a, 0x0a, "Error History I_T Nexus Cleared"),
    (0x2a, 0x0b, "Error History Snapshot Released"),
    (0x2a, 0x0c, "Error Recovery Attributes Have Changed"),
    (0x2a, 0x0d, "Data Encryption Capabilities Changed"),
    (0x2a, 0x10, "Timestamp Changed"),
    (
        0x2a,
        0x11,
        "Data Encryption Parameters Changed By Another I_T Nexus",
    ),
    (
        0x2a,
        0x12,
        "Data Encryption Parameters Changed By Vendor Specific Event",
    ),
    (
        0x2a,
        0x13,
        "Data Encryption Key Instance Counter Has Changed",
    ),
    (0x2a, 0x14, "SA Creation Capabilities Data Has Changed"),
    (
        0x2b,
        0x00,
        "Copy Cannot Execute Since Host Cannot Disconnect",
    ),
    (0x2c, 0x00, "Command Sequence Error"),
    (0x2c, 0x01, "Too Many Windows Specified"),
    (0x2c, 0x02, "Invalid Combination of Windows Specified"),
    (0x2c, 0x03, "Current Program Area Is Not Empty"),
    (0x2c, 0x04, "Current Program Area Is Empty"),
    (0x2c, 0x05, "Illegal Power Condition Request"),
    (0x2c, 0x06, "Persistent Prevent Conflict"),
    (0x2c, 0x07, "Previous Busy Status"),
    (0x2c, 0x08, "Previous Task Set Full Status"),
    (0x2c, 0x09, "Previous Reservation Conflict Status"),
    (0x2c, 0x0a, "Partition Or Collection Contains User Objects"),
    (0x2c, 0x0b, "Not Reserved"),
    (0x2c, 0x0c, "ORWrite Generation Does Not Match"),
    (0x2d, 0x00, "Overwrite Error On Update In Place"),
    (0x2e, 0x00, "Insufficient Time For Operation"),
    (0x2f, 0x00, "Commands Cleared By Another Initiator"),
    (0x2f, 0x01, "Commands Cleared By Power Loss Notification"),
    (0x2f, 0x02, "Commands Cleared By Device Server"),
    (0x30, 0x00, "Incompatible Medium Installed"),
    (0x30, 0x01, "Cannot Read Medium - Unknown Format"),
    (0x30, 0x02, "Cannot Read Medium - Incompatible Format"),
    (0x30, 0x03, "Cleaning Cartridge Installed"),
    (0x30, 0x04, "Cannot Write Medium - Unknown Format"),
    (0x30, 0x05, "Cannot Write Medium - Incompatible Format"),
    (0x30, 0x06, "Cannot Format Medium - Incompatible Medium"),
    (0x30, 0x07, "Cleaning Failure"),
    (0x30, 0x08, "Cannot Write - Application Code Mismatch"),
    (0x30, 0x09, "Current Session Not Fixated For Append"),
    (0x30, 0x0a, "Cleaning Request Rejected"),
    (0x30, 0x10, "Medium Not Formatted"),
    (0x30, 0x11, "Incompatible Volume Type"),
    (0x30, 0x12, "Incompatible Volume Qualifier"),
    (0x30, 0x13, "Cleaning Volume Expired"),
    (0x31, 0x00, "Medium Format Corrupted"),
    (0x31, 0x01, "Format Command Failed"),
    (0x31, 0x02, "Zoned Formatting Failed Due To Spare Linking"),
    (0x32, 0x00, "No Defect Spare Location Available"),
    (0x32, 0x01, "Defect List Update Failure"),
    (0x33, 0x00, "Tape Length Error"),
    (0x34, 0x00, "Enclosure Failure"),
    (0x35, 0x00, "Enclosure Services Failure"),
    (0x35, 0x01, "Unsupported Enclosure Function"),
    (0x35, 0x02, "Enclosure Services Unavailable"),
    (0x35, 0x03, "Enclosure Services Transfer Failure"),
    (0x35, 0x04, "Enclosure Services Transfer Refused"),
    (0x36, 0x00, "Ribbon, Ink, or Toner Failure"),
    (0x37, 0x00, "Rounded Parameter"),
    (0x38, 0x00, "Event Status Notification"),
    (0x38, 0x02, "ESN - Power Management Class Event"),
    (0x38, 0x04, "ESN - Media Class Event"),
    (0x38, 0x06, "ESN - Device Busy Class Event"),
    (0x39, 0x00, "Saving Parameters Not Supported"),
    (0x3a, 0x00, "Medium Not Present"),
    (0x3a, 0x01, "Medium Not Present - Tray Closed"),
    (0x3a, 0x02, "Medium Not Present - Tray Open"),
    (0x3a, 0x03, "Medium Not Present - Loadable"),
    (
        0x3a,
        0x04,
        "Medium Not Present - Medium Auxiliary Memory Accessible",
    ),
    (0x3b, 0x00, "Sequential Positioning Error"),
    (0x3b, 0x01, "Tape Position Error At Beginning-of-Medium"),
    (0x3b, 0x02, "Tape Position Error At End-of-Medium"),
    (
        0x3b,
        0x03,
        "Tape or Electronic Vertical Forms Unit Not Ready",
    ),
    (0x3b, 0x04, "Slew Failure"),
    (0x3b, 0x05, "Paper Jam"),
    (0x3b, 0x06, "Failed To Sense Top-Of-Form"),
    (0x3b, 0x07, "Failed To Sense Bottom-Of-Form"),
    (0x3b, 0x08, "Reposition Error"),
    (0x3b, 0x09, "Read Past End Of Medium"),
    (0x3b, 0x0a, "Read Past Beginning Of Medium"),
    (0x3b, 0x0b, "Position Past End Of Medium"),
    (0x3b, 0x0c, "Position Past Beginning Of Medium"),
    (0x3b, 0x0d, "Medium Destination Element Full"),
    (0x3b, 0x0e, "Medium Source Element Empty"),
    (0x3b, 0x0f, "End Of Medium Reached"),
    (0x3b, 0x11, "Medium Magazine Not Accessible"),
    (0x3b, 0x12, "Medium Magazine Removed"),
    (0x3b, 0x13, "Medium Magazine Inserted"),
    (0x3b, 0x14, "Medium Magazine Locked"),
    (0x3b, 0x15, "Medium Magazine Unlocked"),
    (0x3b, 0x16, "Mechanical Positioning Or Changer Error"),
    (0x3b, 0x17, "Read Past End Of User Object"),
    (0x3b, 0x18, "Element Disabled"),
    (0x3b, 0x19, "Element Enabled"),
    (0x3b, 0x1a, "Data Transfer Device Removed"),
    (0x3b, 0x1b, "Data Transfer Device Inserted"),
    (0x3d, 0x00, "Invalid Bits In IDENTIFY Message"),
    (0x3e, 0x00, "Logical Unit Has Not Self-Configured Yet"),
    (0x3e, 0x01, "Logical Unit Failure"),
    (0x3e, 0x02, "Timeout On Logical Unit"),
    (0x3e, 0x03, "Logical Unit Failed Self-Test"),
    (0x3e, 0x04, "Logical Unit Unable To Update Self-Test Log"),
    (0x3f, 0x00, "Target Operating Conditions Have Changed"),
    (0x3f, 0x01, "Microcode Has Changed"),
    (0x3f, 0x02, "Changed Operating Definition"),
    (0x3f, 0x03, "INQUIRY Data Has Changed"),
    (0x3f, 0x04, "component Device Attached"),
    (0x3f, 0x05, "Device Identifier Changed"),
    (0x3f, 0x06, "Redundancy Group Created Or Modified"),
    (0x3f, 0x07, "Redundancy Group Deleted"),
    (0x3f, 0x08, "Spare Created Or Modified"),
    (0x3f, 0x09, "Spare Deleted"),
    (0x3f, 0x0a, "Volume Set Created Or Modified"),
    (0x3f, 0x0b, "Volume Set Deleted"),
    (0x3f, 0x0c, "Volume Set Deassigned"),
    (0x3f, 0x0d, "Volume Set Reassigned"),
    (0x3f, 0x0e, "Reported LUNs Data Has Changed"),
    (0x3f, 0x0f, "Echo Buffer Overwritten"),
    (0x3f, 0x10, "Medium Loadable"),
    (0x3f, 0x11, "Medium Auxiliary Memory Accessible"),
    (0x3f, 0x12, "iSCSI IP Address Added"),
    (0x3f, 0x13, "iSCSI IP Address Removed"),
    (0x3f, 0x14, "iSCSI IP Address Changed"),
    (0x40, 0x00, "RAM FAILURE (Should Use 40 NN)"),
    (0x41, 0x00, "Data Path FAILURE (Should Use 40 NN)"),
    (
        0x42,
        0x00,
        "Power-On or Self-Test FAILURE (Should Use 40 NN)",
    ),
    (0x43, 0x00, "Message Error"),
    (0x44, 0x00, "Internal Target Failure"),
    (0x44, 0x71, "ATA Device Failed Set Features"),
    (0x45, 0x00, "Select Or Reselect Failure"),
    (0x46, 0x00, "Unsuccessful Soft Reset"),
    (0x47, 0x00, "SCSI Parity Error"),
    (0x47, 0x01, "Data Phase CRC Error Detected"),
    (
        0x47,
        0x02,
        "SCSI Parity Error Detected During ST Data Phase",
    ),
    (0x47, 0x03, "Information Unit iuCRC Error Detected"),
    (
        0x47,
        0x04,
        "Asynchronous Information Protection Error Detected",
    ),
    (0x47, 0x05, "Protocol Service CRC Error"),
    (0x47, 0x06, "PHY Test Function In Progress"),
    (0x47, 0x7f, "Some Commands Cleared By iSCSI Protocol Event"),
    (0x48, 0x00, "Initiator Detected Error Message Received"),
    (0x49, 0x00, "Invalid Message Error"),
    (0x4a, 0x00, "Command Phase Error"),
    (0x4b, 0x00, "Data Phase Error"),
    (0x4b, 0x01, "Invalid Target Port Transfer Tag Received"),
    (0x4b, 0x02, "Too Much Write Data"),
    (0x4b, 0x03, "ACK/NAK Timeout"),
    (0x4b, 0x04, "NAK Received"),
    (0x4b, 0x05, "Data Offset Error"),
    (0x4b, 0x06, "Initiator Response Timeout"),
    (0x4b, 0x07, "Connection Lost"),
    (0x4c, 0x00, "Logical Unit Failed Self-Configuration"),
    (0x4e, 0x00, "Overlapped Commands Attempted"),
    (0x50, 0x00, "Write Append Error"),
    (0x50, 0x01, "Write Append Position Error"),
    (0x50, 0x02, "Position Error Related To Timing"),
    (0x51, 0x00, "Erase Failure"),
    (
        0x51,
        0x01,
        "Erase Failure - Incomplete Erase Operation Detected",
    ),
    (0x52, 0x00, "Cartridge Fault"),
    (0x53, 0x00, "Media Load or Eject Failed"),
    (0x53, 0x01, "Unload Tape Failure"),
    (0x53, 0x02, "Medium Removal Prevented"),
    (
        0x53,
        0x03,
        "Medium Removal Prevented By Data Transfer Element",
    ),
    (0x53, 0x04, "Medium Thread Or Unthread Failure"),
    (0x53, 0x05, "Volume Identifier Invalid"),
    (0x53, 0x06, "Volume Identifier Missing"),
    (0x53, 0x07, "Duplicate Volume Identifier"),
    (0x53, 0x08, "Element Status Unknown"),
    (0x54, 0x00, "SCSI To Host System Interface Failure"),
    (0x55, 0x00, "System Resource Failure"),
    (0x55, 0x01, "System Buffer Full"),
    (0x55, 0x02, "Insufficient Reservation Resources"),
    (0x55, 0x03, "Insufficient Resources"),
    (0x55, 0x04, "Insufficient Registration Resources"),
    (0x55, 0x05, "Insufficient Access Control Resources"),
    (0x55, 0x06, "Auxiliary Memory Out Of Space"),
    (0x55, 0x07, "Quota Error"),
    (
        0x55,
        0x08,
        "Maximum Number Of Supplemental Decryption Keys Exceeded",
    ),
    (0x55, 0x09, "Medium Auxiliary Memory Not Accessible"),
    (0x55, 0x0a, "Data Currently Unavailable"),
    (0x55, 0x0b, "Insufficient Power For Operation"),
    (0x57, 0x00, "Unable To Recover Table-Of-Contents"),
    (0x58, 0x00, "Generation Does Not Exist"),
    (0x59, 0x00, "Updated Block Read"),
    (0x5a, 0x00, "Operator Request or State Change Input"),
    (0x5a, 0x01, "Operator Medium Removal Requested"),
    (0x5a, 0x02, "Operator Selected Write Protect"),
    (0x5a, 0x03, "Operator Selected Write Permit"),
    (0x5b, 0x00, "Log Exception"),
    (0x5b, 0x01, "Threshold Condition Met"),
    (0x5b, 0x02, "Log Counter At Maximum"),
    (0x5b, 0x03, "Log List Codes Exhausted"),
    (0x5c, 0x00, "RPL Status Change"),
    (0x5c, 0x01, "Spindles Synchronized"),
    (0x5c, 0x02, "Spindles Not Synchronized"),
    (0x5d, 0x00, "Failure Prediction Threshold Exceeded"),
    (0x5d, 0x01, "Media Failure Prediction Threshold Exceeded"),
    (
        0x5d,
        0x02,
        "Logical Unit Failure Prediction Threshold Exceeded",
    ),
    (
        0x5d,
        0x03,
        "Spare Area Exhaustion Prediction Threshold Exceeded",
    ),
    (
        0x5d,
        0x10,
        "Hardware Impending Failure General Hard Drive Failure",
    ),
    (
        0x5d,
        0x11,
        "Hardware Impending Failure Drive Error Rate Too High",
    ),
    (
        0x5d,
        0x12,
        "Hardware Impending Failure Data Error Rate Too High",
    ),
    (
        0x5d,
        0x13,
        "Hardware Impending Failure Seek Error Rate Too High",
    ),
    (
        0x5d,
        0x14,
        "Hardware Impending Failure Too Many Block Reassigns",
    ),
    (
        0x5d,
        0x15,
        "Hardware Impending Failure Access Times Too High",
    ),
    (
        0x5d,
        0x16,
        "Hardware Impending Failure Start Unit Times Too High",
    ),
    (0x5d, 0x17, "Hardware Impending Failure Channel Parametrics"),
    (0x5d, 0x18, "Hardware Impending Failure Controller Detected"),
    (
        0x5d,
        0x19,
        "Hardware Impending Failure Throughput Performance",
    ),
    (
        0x5d,
        0x1a,
        "Hardware Impending Failure Seek Time Performance",
    ),
    (0x5d, 0x1b, "Hardware Impending Failure Spin-Up Retry Count"),
    (
        0x5d,
        0x1c,
        "Hardware Impending Failure Drive Calibration Retry Count",
    ),
    (
        0x5d,
        0x20,
        "Controller Impending Failure General Hard Drive Failure",
    ),
    (
        0x5d,
        0x21,
        "Controller Impending Failure Drive Error Rate Too High",
    ),
    (
        0x5d,
        0x22,
        "Controller Impending Failure Data Error Rate Too High",
    ),
    (
        0x5d,
        0x23,
        "Controller Impending Failure Seek Error Rate Too High",
    ),
    (
        0x5d,
        0x24,
        "Controller Impending Failure Too Many Block Reassigns",
    ),
    (
        0x5d,
        0x25,
        "Controller Impending Failure Access Times Too High",
    ),
    (
        0x5d,
        0x26,
        "Controller Impending Failure Start Unit Times Too High",
    ),
    (
        0x5d,
        0x27,
        "Controller Impending Failure Channel Parametrics",
    ),
    (
        0x5d,
        0x28,
        "Controller Impending Failure Controller Detected",
    ),
    (
        0x5d,
        0x29,
        "Controller Impending Failure Throughput Performance",
    ),
    (
        0x5d,
        0x2a,
        "Controller Impending Failure Seek Time Performance",
    ),
    (
        0x5d,
        0x2b,
        "Controller Impending Failure Spin-Up Retry Count",
    ),
    (
        0x5d,
        0x2c,
        "Controller Impending Failure Drive Calibration Retry Count",
    ),
    (
        0x5d,
        0x30,
        "Data Channel Impending Failure General Hard Drive Failure",
    ),
    (
        0x5d,
        0x31,
        "Data Channel Impending Failure Drive Error Rate Too High",
    ),
    (
        0x5d,
        0x32,
        "Data Channel Impending Failure Data Error Rate Too High",
    ),
    (
        0x5d,
        0x33,
        "Data Channel Impending Failure Seek Error Rate Too High",
    ),
    (
        0x5d,
        0x34,
        "Data Channel Impending Failure Too Many Block Reassigns",
    ),
    (
        0x5d,
        0x35,
        "Data Channel Impending Failure Access Times Too High",
    ),
    (
        0x5d,
        0x36,
        "Data Channel Impending Failure Start Unit Times Too High",
    ),
    (
        0x5d,
        0x37,
        "Data Channel Impending Failure Channel Parametrics",
    ),
    (
        0x5d,
        0x38,
        "Data Channel Impending Failure Controller Detected",
    ),
    (
        0x5d,
        0x39,
        "Data Channel Impending Failure Throughput Performance",
    ),
    (
        0x5d,
        0x3a,
        "Data Channel Impending Failure Seek Time Performance",
    ),
    (
        0x5d,
        0x3b,
        "Data Channel Impending Failure Spin-Up Retry Count",
    ),
    (
        0x5d,
        0x3c,
        "Data Channel Impending Failure Drive Calibration Retry Count",
    ),
    (
        0x5d,
        0x40,
        "Servo Impending Failure General Hard Drive Failure",
    ),
    (
        0x5d,
        0x41,
        "Servo Impending Failure Drive Error Rate Too High",
    ),
    (
        0x5d,
        0x42,
        "Servo Impending Failure Data Error Rate Too High",
    ),
    (
        0x5d,
        0x43,
        "Servo Impending Failure Seek Error Rate Too High",
    ),
    (
        0x5d,
        0x44,
        "Servo Impending Failure Too Many Block Reassigns",
    ),
    (0x5d, 0x45, "Servo Impending Failure Access Times Too High"),
    (
        0x5d,
        0x46,
        "Servo Impending Failure Start Unit Times Too High",
    ),
    (0x5d, 0x47, "Servo Impending Failure Channel Parametrics"),
    (0x5d, 0x48, "Servo Impending Failure Controller Detected"),
    (0x5d, 0x49, "Servo Impending Failure Throughput Performance"),
    (0x5d, 0x4a, "Servo Impending Failure Seek Time Performance"),
    (0x5d, 0x4b, "Servo Impending Failure Spin-Up Retry Count"),
    (
        0x5d,
        0x4c,
        "Servo Impending Failure Drive Calibration Retry Count",
    ),
    (
        0x5d,
        0x50,
        "Spindle Impending Failure General Hard Drive Failure",
    ),
    (
        0x5d,
        0x51,
        "Spindle Impending Failure Drive Error Rate Too High",
    ),
    (
        0x5d,
        0x52,
        "Spindle Impending Failure Data Error Rate Too High",
    ),
    (
        0x5d,
        0x53,
        "Spindle Impending Failure Seek Error Rate Too High",
    ),
    (
        0x5d,
        0x54,
        "Spindle Impending Failure Too Many Block Reassigns",
    ),
    (
        0x5d,
        0x55,
        "Spindle Impending Failure Access Times Too High",
    ),
    (
        0x5d,
        0x56,
        "Spindle Impending Failure Start Unit Times Too High",
    ),
    (0x5d, 0x57, "Spindle Impending Failure Channel Parametrics"),
    (0x5d, 0x58, "Spindle Impending Failure Controller Detected"),
    (
        0x5d,
        0x59,
        "Spindle Impending Failure Throughput Performance",
    ),
    (
        0x5d,
        0x5a,
        "Spindle Impending Failure Seek Time Performance",
    ),
    (0x5d, 0x5b, "Spindle Impending Failure Spin-Up Retry Count"),
    (
        0x5d,
        0x5c,
        "Spindle Impending Failure Drive Calibration Retry Count",
    ),
    (
        0x5d,
        0x60,
        "Firmware Impending Failure General Hard Drive Failure",
    ),
    (
        0x5d,
        0x61,
        "Firmware Impending Failure Drive Error Rate Too High",
    ),
    (
        0x5d,
        0x62,
        "Firmware Impending Failure Data Error Rate Too High",
    ),
    (
        0x5d,
        0x63,
        "Firmware Impending Failure Seek Error Rate Too High",
    ),
    (
        0x5d,
        0x64,
        "Firmware Impending Failure Too Many Block Reassigns",
    ),
    (
        0x5d,
        0x65,
        "Firmware Impending Failure Access Times Too High",
    ),
    (
        0x5d,
        0x66,
        "Firmware Impending Failure Start Unit Times Too High",
    ),
    (0x5d, 0x67, "Firmware Impending Failure Channel Parametrics"),
    (0x5d, 0x68, "Firmware Impending Failure Controller Detected"),
    (
        0x5d,
        0x69,
        "Firmware Impending Failure Throughput Performance",
    ),
    (
        0x5d,
        0x6a,
        "Firmware Impending Failure Seek Time Performance",
    ),
    (0x5d, 0x6b, "Firmware Impending Failure Spin-Up Retry Count"),
    (
        0x5d,
        0x6c,
        "Firmware Impending Failure Drive Calibration Retry Count",
    ),
    (0x5d, 0xff, "Failure Prediction Threshold Exceeded (false)"),
    (0x5e, 0x00, "Low Power Condition On"),
    (0x5e, 0x01, "Idle Condition Activated By Timer"),
    (0x5e, 0x02, "Standby Condition Activated By Timer"),
    (0x5e, 0x03, "Idle Condition Activated By Command"),
    (0x5e, 0x04, "Standby Condition Activated By Command"),
    (0x5e, 0x05, "IDLE_B Condition Activated By Timer"),
    (0x5e, 0x06, "IDLE_B Condition Activated By Command"),
    (0x5e, 0x07, "IDLE_C Condition Activated By Timer"),
    (0x5e, 0x08, "IDLE_C Condition Activated By Command"),
    (0x5e, 0x09, "STANDBY_Y Condition Activated By Timer"),
    (0x5e, 0x0a, "STANDBY_Y Condition Activated By Command"),
    (0x5e, 0x41, "Power State Change To Active"),
    (0x5e, 0x42, "Power State Change To Idle"),
    (0x5e, 0x43, "Power State Change To Standby"),
    (0x5e, 0x45, "Power State Change To Sleep"),
    (0x5e, 0x47, "Power State Change To Device Control"),
    (0x60, 0x00, "Lamp Failure"),
    (0x61, 0x00, "Video Acquisition Error"),
    (0x61, 0x01, "Unable To Acquire Video"),
    (0x61, 0x02, "Out Of Focus"),
    (0x62, 0x00, "Scan Head Positioning Error"),
    (0x63, 0x00, "End Of User Area Encountered On This Track"),
    (0x63, 0x01, "Packet Does Not Fit In Available Space"),
    (0x64, 0x00, "Illegal Mode For This Track"),
    (0x64, 0x01, "Invalid Packet Size"),
    (0x65, 0x00, "Voltage Fault"),
    (0x66, 0x00, "Automatic Document Feeder Cover Up"),
    (0x66, 0x01, "Automatic Document Feeder Lift Up"),
    (0x66, 0x02, "Document Jam In Automatic Document Feeder"),
    (
        0x66,
        0x03,
        "Document Miss Feed Automatic In Document Feeder",
    ),
    (0x67, 0x00, "Configuration Failure"),
    (
        0x67,
        0x01,
        "Configuration Of Incapable Logical Units Failed",
    ),
    (0x67, 0x02, "Add Logical Unit Failed"),
    (0x67, 0x03, "Modification Of Logical Unit Failed"),
    (0x67, 0x04, "Exchange Of Logical Unit Failed"),
    (0x67, 0x05, "Remove Of Logical Unit Failed"),
    (0x67, 0x06, "Attachment Of Logical Unit Failed"),
    (0x67, 0x07, "Creation Of Logical Unit Failed"),
    (0x67, 0x08, "Assign Failure Occurred"),
    (0x67, 0x09, "Multiply Assigned Logical Unit"),
    (0x67, 0x0a, "Set Target Port Groups Command Failed"),
    (0x67, 0x0b, "ATA Device Feature Not Enabled"),
    (0x68, 0x00, "Logical Unit Not Configured"),
    (0x69, 0x00, "Data Loss On Logical Unit"),
    (0x69, 0x01, "Multiple Logical Unit Failures"),
    (0x69, 0x02, "Parity/Data Mismatch"),
    (0x6a, 0x00, "Informational, Refer To Log"),
    (0x6b, 0x00, "State Change Has Occurred"),
    (0x6b, 0x01, "Redundancy Level Got Better"),
    (0x6b, 0x02, "Redundancy Level Got Worse"),
    (0x6c, 0x00, "Rebuild Failure Occurred"),
    (0x6d, 0x00, "Recalculate Failure Occurred"),
    (0x6e, 0x00, "Command To Logical Unit Failed"),
    (
        0x6f,
        0x00,
        "Copy Protection Key Exchange Failure - Authentication Failure",
    ),
    (
        0x6f,
        0x01,
        "Copy Protection Key Exchange Failure - Key Not Present",
    ),
    (
        0x6f,
        0x02,
        "Copy Protection Key Exchange Failure - Key Not Established",
    ),
    (
        0x6f,
        0x03,
        "Read Of Scrambled Sector Without Authentication",
    ),
    (
        0x6f,
        0x04,
        "Media Region Code Is Mismatched To Logical Unit Region",
    ),
    (
        0x6f,
        0x05,
        "Drive Region Must Be Permanent/Region Reset Count Error",
    ),
    (0x71, 0x00, "Decompression Exception Long Algorithm ID"),
    (0x72, 0x00, "Session Fixation Error"),
    (0x72, 0x01, "Session Fixation Error Writing Lead-In"),
    (0x72, 0x02, "Session Fixation Error Writing Lead-Out"),
    (
        0x72,
        0x03,
        "Session Fixation Error - Incomplete Track In Session",
    ),
    (0x72, 0x04, "Empty Or Partially Written Reserved Track"),
    (0x72, 0x05, "No More Track Reservations Allowed"),
    (0x72, 0x06, "RMZ Extension Is Not Allowed"),
    (0x72, 0x07, "No More Test Zone Extensions Are Allowed"),
    (0x73, 0x00, "CD Control Error"),
    (0x73, 0x01, "Power Calibration Area Almost Full"),
    (0x73, 0x02, "Power Calibration Area Is Full"),
    (0x73, 0x03, "Power Calibration Area Error"),
    (0x73, 0x04, "Program Memory Area Update Failure"),
    (0x73, 0x05, "Program Memory Area Is Full"),
    (0x73, 0x06, "RMA/PMA Is Almost Full"),
    (0x73, 0x10, "Current Power Calibration Area Almost Full"),
    (0x73, 0x11, "Current Power Calibration Area Is Full"),
    (0x73, 0x17, "RDZ Is Full"),
    (0x74, 0x00, "Security Error"),
    (0x74, 0x01, "Unable To Decrypt Data"),
    (0x74, 0x02, "Unencrypted Data Encountered While Decrypting"),
    (0x74, 0x03, "Incorrect Data Encryption Key"),
    (0x74, 0x04, "Cryptographic Integrity Validation Failed"),
    (0x74, 0x05, "Error Decrypting Data"),
    (0x74, 0x06, "Unknown Signature Verification Key"),
    (0x74, 0x07, "Encryption Parameters Not Useable"),
    (0x74, 0x08, "Digital Signature Validation Failure"),
    (0x74, 0x09, "Encryption Mode Mismatch On Read"),
    (0x74, 0x0a, "Encrypted Block Not Raw Read Enabled"),
    (0x74, 0x0b, "Incorrect Encryption Parameters"),
    (0x74, 0x0c, "Unable To Decrypt Parameter List"),
    (0x74, 0x0d, "Encryption Algorithm Disabled"),
    (0x74, 0x10, "SA Creation Parameter Value Invalid"),
    (0x74, 0x11, "SA Creation Parameter Value Rejected"),
    (0x74, 0x12, "Invalid SA Usage"),
    (0x74, 0x21, "Data Encryption Configuration Prevented"),
    (0x74, 0x30, "SA Creation Parameter Not Supported"),
    (0x74, 0x40, "Authentication Failed"),
    (
        0x74,
        0x61,
        "External Data Encryption Key Manager Access Error",
    ),
    (0x74, 0x62, "External Data Encryption Key Manager Error"),
    (0x74, 0x63, "External Data Encryption Key Not Found"),
    (
        0x74,
        0x64,
        "External Data Encryption Request Not Authorized",
    ),
    (0x74, 0x6e, "External Data Encryption Control Timeout"),
    (0x74, 0x6f, "External Data Encryption Control Error"),
    (0x74, 0x71, "Logical Unit Access Not Authorized"),
    (0x74, 0x79, "Security Conflict In Translated Device"),
];

/// `%#x` of the C's printf: `0` for zero, else `0x` and the hexadecimal digits.
struct AltHex(u32);

impl fmt::Display for AltHex {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        if self.0 == 0 {
            f.write_str("0")
        } else {
            write!(f, "{:#x}", self.0)
        }
    }
}

/// `scsi_xfer_pool`: the transfers.
static SCSI_XFER_POOL: BoxPool<ScsiXfer> = BoxPool::new();

/// `scsi_init`'s `static int scsi_init_done`.
static SCSI_INIT_DONE: AtomicBool = AtomicBool::new(false);

/// `scsi_init`: called when a scsibus is attached, to initialise the global data (once).
pub fn scsi_init() {
    if SCSI_INIT_DONE.swap(true, Ordering::Relaxed) {
        return;
    }
    // SCSI_DELAY (historical: older buses may need a moment to stabilize) is not configured.

    // Initialize the scsi_xfer pool, its reserve kept and made now (it also keeps the
    // interrupt-time PR_NOWAIT gets of the transfer handlers from failing under pressure).
    let _ = SCSI_XFER_POOL.init(IPL_BIO, 0, "scxspl");
    SCSI_XFER_POOL.set_lowat(8);
    // The C ignores pool_prime's result: the pool still works, only unprimed.
    let _ = SCSI_XFER_POOL.prime(8);
}

/// `scsi_pending_start`: counts one more runner of a queue in `running` (under its mutex);
/// whether the caller is the first, which runs the queue for every later one.
pub(crate) fn scsi_pending_start(running: &mut u32) -> bool {
    *running += 1;
    *running == 1
}

/// `scsi_pending_finish`: the runner is done; whether no one asked for another run meanwhile
/// (else `running` goes back to 1 and the runner runs the queue again).
pub(crate) fn scsi_pending_finish(running: &mut u32) -> bool {
    *running -= 1;
    if *running > 0 {
        *running = 1;
        return false;
    }
    true
}

/// `scsi_iopool_init(iopl, iocookie, io_get, io_put)`: a pool of the openings `src` hands
/// out (`None`: `scsi_default_get`/`scsi_default_put`, an opening per command), counted,
/// allocated with `mflags` (`M_DEVBUF`); `None` when `malloc` fails.
pub fn scsi_iopool_init(
    src: Option<alloc::boxed::Box<dyn IoSource>>,
    mflags: i32,
) -> Option<PoolRef> {
    MArc::new(M_DEVBUF, mflags, ScsiIopool::new(src))
}

/// `scsi_iopool_get`: an io from the pool's source, under the kernel lock.
fn scsi_iopool_get(iopl: &ScsiIopool) -> Option<ScsiIo> {
    kernel_lock();
    let io = match &iopl.src {
        Some(src) => src.io_get(),
        None => scsi_default_get(),
    };
    kernel_unlock();
    io
}

/// `scsi_iopool_put`: an io given back to the pool's source, under the kernel lock.
fn scsi_iopool_put(iopl: &ScsiIopool, io: ScsiIo) {
    kernel_lock();
    match &iopl.src {
        Some(src) => src.io_put(io),
        None => scsi_default_put(io),
    }
    kernel_unlock();
}

/// `scsi_iopool_destroy`: the pool goes; the movers waiting on it get no io.
pub fn scsi_iopool_destroy(iopl: &ScsiIopool) {
    let mut g = iopl.q.lock();
    loop {
        let (chan, mover) = {
            let Some(e) = iopl.queue.first(&g) else {
                break;
            };
            e.set_q_state(RUNQ_IDLE);
            e.io.store(0, Ordering::Relaxed);
            let mover = matches!(e.bound().kind, IohKind::IoMover);
            #[cfg(feature = "diagnostic")]
            if !mover {
                kpanic(format_args!("scsi_iopool_destroy: scsi_iohandler on pool"));
            }
            (ptr::from_ref(e), mover)
        };
        iopl.queue.remove_first(&mut g);
        if mover {
            wakeup_one(chan);
        }
    }
}

/// `scsi_default_get`: the io of a pool without a source, always there.
pub fn scsi_default_get() -> Option<ScsiIo> {
    Some(SCSI_IOPOOL_POISON)
}

/// `scsi_default_put`: the io of a pool without a source, given back.
pub fn scsi_default_put(io: ScsiIo) {
    #[cfg(feature = "diagnostic")]
    if io != SCSI_IOPOOL_POISON {
        kpanic(format_args!("unexpected opening returned"));
    }
    let _ = io;
}

/// `scsi_ioh_set(ioh, iopl, handler, cookie)`: binds an external handler (mpi(4)'s) to its
/// pool, its function and its owner, once.
pub fn scsi_ioh_set(ioh: &ScsiIohandler, iopl: &PoolRef, handler: ScsiIohFn, owner: AnyArc) {
    if !ioh.bind(iopl, IohKind::Handler(handler), Some(owner)) {
        kpanic(format_args!("scsi_ioh_set: handler set again"));
    }
}

/// `scsi_ioh_add`: queues the handler on its pool for the next io; whether it was idle.
pub fn scsi_ioh_add(ioh: Pin<&ScsiIohandler>) -> bool {
    let iopl = &ioh.bound().pool;
    let rv = {
        let mut g = iopl.q.lock();
        match ioh.q_state() {
            RUNQ_IDLE => {
                iopl.queue.insert_tail(&mut g, ioh);
                ioh.set_q_state(RUNQ_POOLQ);
                true
            }
            #[cfg(feature = "diagnostic")]
            RUNQ_POOLQ => false,
            #[cfg(feature = "diagnostic")]
            state => kpanic(format_args!("scsi_ioh_add: unexpected state {state}")),
            #[cfg(not(feature = "diagnostic"))]
            _ => false,
        }
    };

    // lets get some io up in the air
    scsi_iopool_run(iopl);

    rv
}

/// `scsi_ioh_del`: takes the handler off its pool's queue; whether it was on it.
pub fn scsi_ioh_del(ioh: &ScsiIohandler) -> bool {
    let iopl = &ioh.bound().pool;
    let mut g = iopl.q.lock();
    match ioh.q_state() {
        RUNQ_POOLQ => {
            iopl.queue.remove(&mut g, ioh);
            ioh.set_q_state(RUNQ_IDLE);
            true
        }
        #[cfg(feature = "diagnostic")]
        RUNQ_IDLE => false,
        #[cfg(feature = "diagnostic")]
        state => kpanic(format_args!("scsi_ioh_del: unexpected state {state}")),
        #[cfg(not(feature = "diagnostic"))]
        _ => false,
    }
}

/// What `scsi_iopool_run` does with an io once the pool's mutex is left.
enum Dispatched {
    /// The queue was empty: the io goes back.
    Empty,
    /// A mover was given it under the mutex.
    Moved,
    /// A transfer handler's function, with its owner and its transfer.
    Xsh(XshFn, AnyArc, XsBox),
    /// No transfer for the handler: the io goes back, the handler was put back on its link's
    /// queue (`scsi_xsh_ioh`'s failure).
    XsFailed(LinkRef),
    /// An external handler's function, with its owner and the io.
    Handler(ScsiIohFn, AnyArc, ScsiIo),
}

/// `scsi_ioh_deq` and the handler's call: the head of the pool's queue gets `io`, in one
/// critical section (the module's redesign).
fn scsi_ioh_dispatch(iopl: &ScsiIopool, io: ScsiIo) -> Dispatched {
    /// What the head of the queue turned out to be, its borrow ended.
    enum Head {
        Mover(*const ScsiIohandler),
        Xsh(XshFn, AnyArc, XsBox),
        XsFailed(LinkRef),
        Handler(ScsiIohFn, AnyArc),
    }

    let mut g = iopl.q.lock();
    let head = {
        let Some(e) = iopl.queue.first(&g) else {
            return Dispatched::Empty;
        };
        let b = e.bound();
        let owner = || match b.owner.get(&g) {
            Some(o) => o.clone(),
            None => kpanic(format_args!("scsi_iohandler: no owner")),
        };
        match &b.kind {
            IohKind::IoMover | IohKind::XsMover(_) => {
                e.io.store(io.0, Ordering::Relaxed);
                e.set_q_state(RUNQ_IDLE);
                Head::Mover(ptr::from_ref(e))
            }
            IohKind::Xsh(link, f) => {
                // scsi_xs_io(xsh->link, io, SCSI_NOSLEEP)
                let xs = SCSI_XFER_POOL.get(PR_NOWAIT, || {
                    ScsiXfer::new(link.clone(), SCSI_NOSLEEP, Some(io))
                });
                if let Some(xs) = xs {
                    e.set_q_state(RUNQ_IDLE);
                    Head::Xsh(*f, owner(), xs)
                } else {
                    e.set_q_state(RUNQ_LINKQ);
                    Head::XsFailed(link.clone())
                }
            }
            IohKind::Handler(f) => {
                e.set_q_state(RUNQ_IDLE);
                Head::Handler(*f, owner())
            }
        }
    };
    match head {
        Head::Mover(chan) => {
            // scsi_move_done, under the pool's mutex: the io was stored, the mover unlinked.
            iopl.queue.remove_first(&mut g);
            wakeup_one(chan);
            Dispatched::Moved
        }
        Head::Xsh(f, owner, xs) => {
            iopl.queue.remove_first(&mut g);
            Dispatched::Xsh(f, owner, xs)
        }
        Head::XsFailed(link) => {
            // scsi_xs_io's failure: scsi_link_close's pending--, then scsi_xsh_add.
            let l: &ScsiLink = &link;
            let lp = l.link_pool();
            let lq = lp.lq.get_mut(&mut g);
            lq.pending -= 1;
            let drained = lq.pending == 0;
            let dying = l.state_isset(SDEV_S_DYING);
            if dying && drained {
                wakeup_one(ptr::from_ref(&lp.lq));
            }
            if dying {
                if let Some(e) = iopl.queue.first(&g) {
                    e.set_q_state(RUNQ_IDLE);
                }
                iopl.queue.remove_first(&mut g);
            } else {
                iopl.queue.move_first_to(&mut g, &l.queue);
            }
            Dispatched::XsFailed(link)
        }
        Head::Handler(f, owner) => {
            iopl.queue.remove_first(&mut g);
            Dispatched::Handler(f, owner, io)
        }
    }
}

/// `scsi_iopool_run`: hands the pool's free ios to the handlers on its queue, in order, until
/// either runs out; one runner at a time, the others counted in `running`.
pub fn scsi_iopool_run(iopl: &ScsiIopool) {
    if !scsi_pending_start(&mut iopl.q.lock().running) {
        return;
    }
    loop {
        loop {
            // scsi_ioh_pending
            {
                let g = iopl.q.lock();
                if iopl.queue.is_empty(&g) {
                    break;
                }
            }
            let Some(io) = scsi_iopool_get(iopl) else {
                break;
            };
            match scsi_ioh_dispatch(iopl, io) {
                Dispatched::Empty => {
                    scsi_iopool_put(iopl, io);
                    break;
                }
                Dispatched::Moved => {}
                Dispatched::Xsh(f, owner, xs) => f(owner, xs),
                Dispatched::XsFailed(link) => {
                    scsi_io_put(iopl, io);
                    printf(format_args!("scsi_xfer pool exhausted!\n"));
                    scsi_xsh_runqueue(&link);
                }
                Dispatched::Handler(f, owner, io) => f(owner, Some(io)),
            }
        }
        if scsi_pending_finish(&mut iopl.q.lock().running) {
            break;
        }
    }
}

/// `scsi_move`: waits until the mover's handler was given its io (it is unlinked), and
/// returns it.
fn scsi_move(m: &ScsiIohandler) -> Option<ScsiIo> {
    let iopl = &m.bound().pool;
    let mut g = iopl.q.lock();
    while m.entry.is_linked() {
        // An uninterruptible sleep without a timeout ends only with the wakeup.
        let _ = g.sleep(ptr::from_ref(m), PRIBIO, "scsiiomv");
    }
    let io = m.io.load(Ordering::Relaxed);
    drop(g);
    (io != 0).then_some(ScsiIo(io))
}

/// `scsi_io_get`: an io from the pool, sleeping for one unless `SCSI_NOSLEEP`.
pub fn scsi_io_get(iopl: &PoolRef, flags: i32) -> Option<ScsiIo> {
    // try and sneak an io off the backend immediately
    if let Some(io) = scsi_iopool_get(iopl) {
        return Some(io);
    }
    if flags & SCSI_NOSLEEP != 0 {
        return None;
    }

    // otherwise sleep until we get one
    let m = pin!(ScsiIohandler::new());
    let _ = m.bind(iopl, IohKind::IoMover, None);
    scsi_ioh_add(m.as_ref());
    scsi_move(&m)
}

/// `scsi_io_put`: gives an io back and runs the pool's queue.
pub fn scsi_io_put(iopl: &ScsiIopool, io: ScsiIo) {
    scsi_iopool_put(iopl, io);
    scsi_iopool_run(iopl);
}

/// `scsi_xsh_set(xsh, link, handler)`: binds a driver's transfer handler to its link, its
/// function and its owner (the driver's softc, which [`scsi_xsh_clear`] lets go), once.
pub fn scsi_xsh_set(xsh: &ScsiXshandler, link: &LinkRef, handler: XshFn, owner: AnyArc) {
    let kind = IohKind::Xsh(link.clone(), handler);
    if !xsh.ioh.bind(link.pool(), kind, Some(owner)) {
        kpanic(format_args!("scsi_xsh_set: handler set again"));
    }
}

/// Lets go of the owner [`scsi_xsh_set`] gave the handler (a softc that holds its own
/// handler), for the driver's detach after [`scsi_xsh_del`]. The module's deviations.
pub fn scsi_xsh_clear(xsh: &ScsiXshandler) {
    let Some(b) = xsh.ioh.bind.get() else {
        return;
    };
    let old = {
        let mut g = b.pool.q.lock();
        b.owner.get_mut(&mut g).take()
    };
    drop(old);
}

/// The link of a transfer handler.
fn scsi_xsh_link(ioh: &ScsiIohandler) -> &LinkRef {
    match &ioh.bound().kind {
        IohKind::Xsh(link, _) | IohKind::XsMover(link) => link,
        _ => kpanic(format_args!("scsi_xshandler: not a transfer handler")),
    }
}

/// Queues a transfer handler (or `scsi_xs_get`'s mover) on its link's queue if it is idle and
/// the link is not dying; whether it was queued (`scsi_xsh_add` before its run).
fn scsi_xsh_enqueue(link: &ScsiLink, ioh: Pin<&ScsiIohandler>) -> bool {
    if link.state_isset(SDEV_S_DYING) {
        return false;
    }
    let mut g = link.pool().q.lock();
    if ioh.q_state() != RUNQ_IDLE {
        return false;
    }
    link.queue.insert_tail(&mut g, ioh);
    ioh.set_q_state(RUNQ_LINKQ);
    true
}

/// `scsi_xsh_add`: queues the driver's handler for a transfer of its link; whether it was
/// idle.
pub fn scsi_xsh_add(xsh: Pin<&ScsiXshandler>) -> bool {
    let ioh = project(xsh, |x| &x.ioh);
    let link: &ScsiLink = scsi_xsh_link(&ioh);
    let rv = scsi_xsh_enqueue(link, ioh);

    // lets get some io up in the air
    scsi_xsh_runqueue(link);

    rv
}

/// `scsi_xsh_del`: takes the driver's handler off whichever queue it is on; whether it was
/// on one.
pub fn scsi_xsh_del(xsh: &ScsiXshandler) -> bool {
    let ioh = &xsh.ioh;
    let link: &ScsiLink = scsi_xsh_link(ioh);
    let lp = link.link_pool();
    let mut g = lp.pool.q.lock();
    let rv = match ioh.q_state() {
        RUNQ_IDLE => false,
        RUNQ_LINKQ => {
            link.queue.remove(&mut g, ioh);
            true
        }
        RUNQ_POOLQ => {
            lp.pool.queue.remove(&mut g, ioh);
            let lq = lp.lq.get_mut(&mut g);
            lq.pending -= 1;
            if link.state_isset(SDEV_S_DYING) && lq.pending == 0 {
                wakeup_one(ptr::from_ref(&lp.lq));
            }
            true
        }
        state => kpanic(format_args!("unexpected xsh state {state}")),
    };
    ioh.set_q_state(RUNQ_IDLE);
    rv
}

/// `scsi_xsh_runqueue`: moves the link's handlers to its pool's queue while it has openings,
/// then runs the pool; one runner at a time, as `scsi_iopool_run`.
fn scsi_xsh_runqueue(link: &ScsiLink) {
    let lp = link.link_pool();
    let iopl = &lp.pool;
    {
        let mut g = iopl.q.lock();
        if !scsi_pending_start(&mut lp.lq.get_mut(&mut g).running) {
            return;
        }
    }
    loop {
        let mut runq = false;
        {
            let mut g = iopl.q.lock();
            while !link.state_isset(SDEV_S_DYING) && lp.lq.get(&g).pending < link.openings() {
                match link.queue.first(&g) {
                    Some(e) => e.set_q_state(RUNQ_POOLQ),
                    None => break,
                }
                lp.lq.get_mut(&mut g).pending += 1;
                link.queue.move_first_to(&mut g, &iopl.queue);
                runq = true;
            }
        }
        if runq {
            scsi_iopool_run(iopl);
        }
        let mut g = iopl.q.lock();
        if scsi_pending_finish(&mut lp.lq.get_mut(&mut g).running) {
            break;
        }
    }
}

/// `scsi_xs_get`: a transfer for `link`, sleeping for an opening of the link and an io of its
/// pool unless `SCSI_NOSLEEP`; `None` when the link is dying or nothing is free.
pub fn scsi_xs_get(link: &LinkRef, flags: i32) -> Option<XsBox> {
    // One checked deref of the handle for the whole call (the module's redesign).
    let l: &ScsiLink = link;
    if l.state_isset(SDEV_S_DYING) {
        return None;
    }
    let iopl = l.pool();

    let io = if !scsi_link_open(l) {
        if flags & SCSI_NOSLEEP != 0 {
            return None;
        }
        // really custom xs handler to avoid scsi_xsh_ioh
        let m = pin!(ScsiIohandler::new());
        let _ = m.bind(iopl, IohKind::XsMover(link.clone()), None);
        if !scsi_xsh_enqueue(l, m.as_ref()) {
            return None;
        }
        scsi_xsh_runqueue(l);
        scsi_move(&m)?
    } else if let Some(io) = scsi_iopool_get(iopl) {
        io
    } else {
        if flags & SCSI_NOSLEEP != 0 {
            scsi_link_close(l);
            return None;
        }
        let m = pin!(ScsiIohandler::new());
        let _ = m.bind(iopl, IohKind::XsMover(link.clone()), None);
        scsi_ioh_add(m.as_ref());
        scsi_move(&m)?
    };

    scsi_xs_io(link, l, io, flags)
}

/// `scsi_link_shutdown`: the link is dying: its waiting movers are collected, the caller
/// sleeps until every opening of the link came back ("pendxs"), and only then do the movers
/// get no io.
pub fn scsi_link_shutdown(link: &LinkRef) {
    let l: &ScsiLink = link;
    let lp = l.link_pool();
    let iopl = &lp.pool;
    // The collected movers stay linked here (so they keep sleeping) until pending drained.
    let sleepers = pin!(ScsiRunq::new());
    let mut g = iopl.q.lock();

    loop {
        let mover = {
            let Some(e) = l.queue.first(&g) else {
                break;
            };
            e.set_q_state(RUNQ_IDLE);
            let mover = matches!(e.bound().kind, IohKind::XsMover(_));
            #[cfg(feature = "diagnostic")]
            if !mover {
                kpanic(format_args!("scsi_link_shutdown: scsi_xshandler on link"));
            }
            mover
        };
        if mover {
            l.queue.move_first_to(&mut g, &sleepers);
        } else {
            l.queue.remove_first(&mut g);
        }
    }

    // The link's movers on the pool's queue, in one walk; the pending they held goes.
    let mut gone: u16 = 0;
    iopl.queue.move_where(
        &mut g,
        usize::MAX,
        |e| match &e.bound().kind {
            IohKind::XsMover(ml) if LinkRef::ptr_eq(ml, link) => {
                e.set_q_state(RUNQ_IDLE);
                gone += 1;
                true
            }
            #[cfg(feature = "diagnostic")]
            IohKind::Xsh(xl, _) if LinkRef::ptr_eq(xl, link) => {
                kpanic(format_args!("scsi_link_shutdown: scsi_xshandler on pool"))
            }
            _ => false,
        },
        &sleepers,
    );
    lp.lq.get_mut(&mut g).pending -= gone;

    while lp.lq.get(&g).pending > 0 {
        let _ = g.sleep(ptr::from_ref(&lp.lq), PRIBIO, "pendxs");
    }

    // scsi_xs_get_done(cookie, NULL) for each, in the order collected: unlinked with no io
    // under the pool's mutex, which the mover takes again before it reads its io.
    loop {
        let chan = {
            let Some(e) = sleepers.first(&g) else {
                break;
            };
            e.io.store(0, Ordering::Relaxed);
            ptr::from_ref(e)
        };
        sleepers.remove_first(&mut g);
        wakeup_one(chan);
    }
}

/// `scsi_link_open`: takes one of the link's openings; whether one was free.
pub fn scsi_link_open(link: &ScsiLink) -> bool {
    let lp = link.link_pool();
    let mut g = lp.pool.q.lock();
    let openings = link.openings();
    let lq = lp.lq.get_mut(&mut g);
    if lq.pending < openings {
        lq.pending += 1;
        return true;
    }
    false
}

/// `scsi_link_close`: gives one of the link's openings back and runs its queue.
pub fn scsi_link_close(link: &ScsiLink) {
    let lp = link.link_pool();
    {
        let mut g = lp.pool.q.lock();
        let lq = lp.lq.get_mut(&mut g);
        lq.pending -= 1;
        if link.state_isset(SDEV_S_DYING) && lq.pending == 0 {
            wakeup_one(ptr::from_ref(&lp.lq));
        }
    }
    scsi_xsh_runqueue(link);
}

/// `scsi_xs_io`: the transfer for an opening and an io of `link` (`l`, its link already
/// reached); `None` (both given back) when the pool has no item.
fn scsi_xs_io(link: &LinkRef, l: &ScsiLink, io: ScsiIo, flags: i32) -> Option<XsBox> {
    let pflags = if flags & SCSI_NOSLEEP != 0 {
        PR_NOWAIT
    } else {
        PR_WAITOK
    };
    let xs = SCSI_XFER_POOL.get(pflags, || ScsiXfer::new(link.clone(), flags, Some(io)));
    if xs.is_none() {
        scsi_io_put(l.pool(), io);
        scsi_link_close(l);
    }
    xs
}

/// `scsi_xs_put`: gives the transfer back to its pool, its io to the link's pool and its
/// opening to the link.
pub fn scsi_xs_put(mut xs: XsBox) {
    let link = xs.take_link();
    let io = xs.io.take();
    drop(xs);
    let Some(link) = link else {
        kpanic(format_args!("scsi_xs_put: a transfer without a link"));
    };
    let Some(io) = io else {
        kpanic(format_args!("scsi_xs_put: a transfer without an io"));
    };
    let l: &ScsiLink = &link;
    scsi_io_put(l.pool(), io);
    scsi_link_close(l);
}

/// The midlayer's own buffer for a command's data (the C's `dma_alloc`ed reply, or the
/// caller's page sent), `len` bytes made by `init`. Made before the transfer is asked for,
/// as the C's callers `dma_alloc` before `scsi_xs_get`: no opening is held while it may
/// sleep for memory. `M_NOWAIT` under `SCSI_NOSLEEP`, so `None` only then.
pub(crate) fn scsi_data_buf(
    flags: i32,
    len: usize,
    init: impl FnMut(usize) -> u8,
) -> Option<MArray<u8>> {
    let mflags = if flags & SCSI_NOSLEEP != 0 {
        M_NOWAIT
    } else {
        M_WAITOK
    };
    MArray::new(M_DEVBUF, mflags, len, init)
}

/// Copies the transfer's own buffer back into the caller's `dst` (the C's adapter wrote
/// there in place).
fn scsi_data_back(xs: &ScsiXfer, dst: &mut [u8]) {
    if let XsData::Owned(a) = &xs.data {
        let n = a.len().min(dst.len());
        dst[..n].copy_from_slice(&a[..n]);
    }
}

/// Runs a command whose data (in or out, as `xs.flags` say) is the midlayer's buffer `buf`,
/// and copies the buffer back into the caller's `data`.
pub(crate) fn scsi_xs_sync_data(
    mut xs: XsBox,
    buf: MArray<u8>,
    data: &mut [u8],
) -> Result<(), Errno> {
    xs.datalen = buf.len();
    xs.data = XsData::Owned(buf);
    let (xs, error) = scsi_xs_sync(xs);
    scsi_data_back(&xs, data);
    scsi_xs_put(xs);
    error
}

/// `scsi_test_unit_ready`: TEST UNIT READY with `retries`.
pub fn scsi_test_unit_ready(link: &LinkRef, retries: i32, flags: i32) -> Result<(), Errno> {
    let Some(mut xs) = scsi_xs_get(link, flags) else {
        return Err(Errno::ENOMEM);
    };
    xs.cmdlen = size_of::<ScsiTestUnitReady>();
    xs.retries = retries;
    xs.timeout = 10000;
    xs.cmd_mut::<ScsiTestUnitReady>().opcode = TEST_UNIT_READY;

    let (xs, error) = scsi_xs_sync(xs);
    scsi_xs_put(xs);
    error
}

/// `scsi_init_inquiry`: an INQUIRY CDB for `len` bytes of page `pagecode` (with `flags`,
/// `SI_EVPD`) into the transfer's data, `buf`.
pub fn scsi_init_inquiry(xs: &mut ScsiXfer, flags: u8, pagecode: u8, buf: MArray<u8>) {
    let len = buf.len();
    let cmd = xs.cmd_mut::<ScsiInquiry>();
    cmd.opcode = INQUIRY;
    cmd.flags = flags;
    cmd.pagecode = pagecode;
    _lto2b(len as u32, &mut cmd.length);
    xs.cmdlen = size_of::<ScsiInquiry>();
    xs.flags |= SCSI_DATA_IN;
    xs.data = XsData::Owned(buf);
    xs.datalen = len;
}

/// `scsi_inquire`: asks the device what it is (INQUIRY), into `inqbuf`: the basic 36 bytes
/// first, then once more for all the device says it has.
pub fn scsi_inquire(link: &LinkRef, inqbuf: &mut ScsiInquiryData, flags: i32) -> Result<(), Errno> {
    // Start by asking for only the basic 36 bytes of SCSI2 inquiry information. This avoids
    // problems with devices that choke trying to supply more.
    let mut bytes = SID_SCSI2_HDRLEN + SID_SCSI2_ALEN;
    let mut retries = 0;
    loop {
        bytes = bytes.min(size_of::<ScsiInquiryData>());
        let out = &mut hal::user::bytes_of_mut(core::slice::from_mut(inqbuf))[..bytes];
        let Some(buf) = scsi_data_buf(flags, bytes, |i| out[i]) else {
            return Err(Errno::ENOMEM);
        };
        let Some(mut xs) = scsi_xs_get(link, flags) else {
            return Err(Errno::EBUSY);
        };
        scsi_init_inquiry(&mut xs, 0, 0, buf);
        let (xs, error) = scsi_xs_sync(xs);
        let received = xs.datalen.saturating_sub(xs.resid);
        scsi_data_back(&xs, out);
        scsi_xs_put(xs);
        error?;

        if received < SID_SCSI2_HDRLEN {
            // SC_DEBUG: INQUIRE data < SID_SCSI2_HDRLEN.
            return Err(Errno::EINVAL);
        }
        let avail = SID_SCSI2_HDRLEN + usize::from(inqbuf.additional_length);
        if received < avail && retries == 0 {
            retries += 1;
            bytes = avail;
            continue;
        }
        // SCSIDEBUG (not configured): the data received, the header and the match.
        if avail > received {
            inqbuf.additional_length = (received - SID_SCSI2_HDRLEN) as u8;
        }
        return Ok(());
    }
}

/// `scsi_inquire_vpd`: the VPD page `page` into `buf` (`EJUSTRETURN` for USB mass storage,
/// which do not know VPD pages).
pub fn scsi_inquire_vpd(link: &LinkRef, buf: &mut [u8], page: u8, flags: i32) -> Result<(), Errno> {
    if link.flags_isset(SDEV_UMASS) {
        return Err(Errno::EJUSTRETURN);
    }
    let Some(data) = scsi_data_buf(flags, buf.len(), |i| buf[i]) else {
        return Err(Errno::ENOMEM);
    };
    let Some(mut xs) = scsi_xs_get(link, flags | SCSI_DATA_IN | SCSI_SILENT) else {
        return Err(Errno::ENOMEM);
    };
    xs.retries = 2;
    xs.timeout = 10000;
    scsi_init_inquiry(&mut xs, SI_EVPD, page, data);
    let (xs, error) = scsi_xs_sync(xs);
    scsi_data_back(&xs, buf);
    scsi_xs_put(xs);
    // SCSIDEBUG (not configured): the page received, or "not available".
    error
}

/// `scsi_read_cap_10`: READ CAPACITY (10) into `rdcap`.
pub fn scsi_read_cap_10(
    link: &LinkRef,
    rdcap: &mut ScsiReadCapData,
    flags: i32,
) -> Result<(), Errno> {
    let out = hal::user::bytes_of_mut(core::slice::from_mut(rdcap));
    let Some(buf) = scsi_data_buf(flags, out.len(), |i| out[i]) else {
        return Err(Errno::ENOMEM);
    };
    let Some(mut xs) = scsi_xs_get(link, flags | SCSI_DATA_IN | SCSI_SILENT) else {
        return Err(Errno::ENOMEM);
    };
    let mut cdb: ScsiReadCapacity = hal::user::zeroed();
    cdb.opcode = READ_CAPACITY;
    xs.set_cmd(&cdb);
    xs.cmdlen = size_of::<ScsiReadCapacity>();
    xs.timeout = 20000;
    // SCSIDEBUG (not configured): the data read.
    scsi_xs_sync_data(xs, buf, out)
}

/// `scsi_read_cap_16`: READ CAPACITY (16) into `rdcap`.
pub fn scsi_read_cap_16(
    link: &LinkRef,
    rdcap: &mut ScsiReadCapData16,
    flags: i32,
) -> Result<(), Errno> {
    let out = hal::user::bytes_of_mut(core::slice::from_mut(rdcap));
    let Some(buf) = scsi_data_buf(flags, out.len(), |i| out[i]) else {
        return Err(Errno::ENOMEM);
    };
    let Some(mut xs) = scsi_xs_get(link, flags | SCSI_DATA_IN | SCSI_SILENT) else {
        return Err(Errno::ENOMEM);
    };
    let mut cdb: ScsiReadCapacity16 = hal::user::zeroed();
    cdb.opcode = READ_CAPACITY_16;
    cdb.byte2 = SRC16_SERVICE_ACTION;
    _lto4b(size_of::<ScsiReadCapData16>() as u32, &mut cdb.length);
    xs.set_cmd(&cdb);
    xs.cmdlen = size_of::<ScsiReadCapacity16>();
    xs.timeout = 20000;
    scsi_xs_sync_data(xs, buf, out)
}

/// `scsi_prevent`: prevents or allows the removal of the media (`PR_PREVENT`, `PR_ALLOW`);
/// nothing for a device whose door does not lock.
pub fn scsi_prevent(link: &LinkRef, r#type: i32, flags: i32) -> Result<(), Errno> {
    if link.quirks() & ADEV_NODOORLOCK != 0 {
        return Ok(());
    }
    let Some(mut xs) = scsi_xs_get(link, flags) else {
        return Err(Errno::ENOMEM);
    };
    xs.cmdlen = size_of::<ScsiPrevent>();
    xs.retries = 2;
    xs.timeout = 5000;
    let cmd = xs.cmd_mut::<ScsiPrevent>();
    cmd.opcode = PREVENT_ALLOW;
    cmd.how = r#type as u8;

    let (xs, error) = scsi_xs_sync(xs);
    scsi_xs_put(xs);
    error
}

/// `scsi_start`: START STOP UNIT (`SSS_START`, `SSS_STOP`, with `SSS_LOEJ`).
pub fn scsi_start(link: &LinkRef, r#type: i32, flags: i32) -> Result<(), Errno> {
    let Some(mut xs) = scsi_xs_get(link, flags) else {
        return Err(Errno::ENOMEM);
    };
    xs.cmdlen = size_of::<ScsiStartStop>();
    xs.retries = 2;
    xs.timeout = if r#type == i32::from(SSS_START) {
        30000
    } else {
        10000
    };
    let cmd = xs.cmd_mut::<ScsiStartStop>();
    cmd.opcode = START_STOP;
    cmd.how = r#type as u8;

    let (xs, error) = scsi_xs_sync(xs);
    scsi_xs_put(xs);
    error
}

/// `scsi_mode_sense`: MODE SENSE (6) of page `pg_code` into `data`, cleared first so that
/// checks for bogus values of 0 work when the command fails; `EIO` for an invalid header.
pub fn scsi_mode_sense(
    link: &LinkRef,
    pg_code: i32,
    data: &mut ScsiModeSenseBuf,
    flags: i32,
) -> Result<(), Errno> {
    let len = size_of::<ScsiModeSenseBuf>();
    let Some(buf) = scsi_data_buf(flags, len, |_| 0) else {
        return Err(Errno::ENOMEM);
    };
    let Some(mut xs) = scsi_xs_get(link, flags | SCSI_DATA_IN) else {
        return Err(Errno::ENOMEM);
    };
    xs.cmdlen = size_of::<ScsiModeSense>();
    xs.timeout = 20000;
    *data = ScsiModeSenseBuf::new();
    let cmd = xs.cmd_mut::<ScsiModeSense>();
    cmd.opcode = MODE_SENSE;
    cmd.page = pg_code as u8;
    cmd.length = len.min(0xff) as u8;

    scsi_xs_sync_data(
        xs,
        buf,
        hal::user::bytes_of_mut(core::slice::from_mut(data)),
    )?;
    if !valid_mode_hdr(&data.hdr()) {
        return Err(Errno::EIO);
    }
    Ok(())
}

/// `scsi_mode_sense_big`: MODE SENSE (10) of page `pg_code` into `data`, cleared first;
/// `EIO` for an invalid header.
pub fn scsi_mode_sense_big(
    link: &LinkRef,
    pg_code: i32,
    data: &mut ScsiModeSenseBuf,
    flags: i32,
) -> Result<(), Errno> {
    let len = size_of::<ScsiModeSenseBuf>();
    let Some(buf) = scsi_data_buf(flags, len, |_| 0) else {
        return Err(Errno::ENOMEM);
    };
    let Some(mut xs) = scsi_xs_get(link, flags | SCSI_DATA_IN) else {
        return Err(Errno::ENOMEM);
    };
    xs.cmdlen = size_of::<ScsiModeSenseBig>();
    xs.timeout = 20000;
    *data = ScsiModeSenseBuf::new();
    let cmd = xs.cmd_mut::<ScsiModeSenseBig>();
    cmd.opcode = MODE_SENSE_BIG;
    cmd.page = pg_code as u8;
    _lto2b(len.min(0xffff) as u32, &mut cmd.length);

    scsi_xs_sync_data(
        xs,
        buf,
        hal::user::bytes_of_mut(core::slice::from_mut(data)),
    )?;
    if !valid_mode_hdr_big(&data.hdr_big()) {
        return Err(Errno::EIO);
    }
    Ok(())
}

/// The offset of page `pg_code` at `header_length` in a mode sense reply of `total_length`
/// bytes, if the reply holds `pg_length` bytes of it and they all lie inside the buffer
/// (`docs/OPENBSD_BUGS.md` row 110).
fn scsi_mode_page_at(
    buf: &ScsiModeSenseBuf,
    total_length: usize,
    header_length: usize,
    pg_code: i32,
    pg_length: i32,
) -> Option<usize> {
    if (total_length as i64 - header_length as i64) < i64::from(pg_length) {
        return None;
    }
    // The page code's byte and the `pg_length` bytes the caller reads.
    let end = header_length.checked_add(usize::try_from(pg_length).unwrap_or(0).max(1))?;
    if end > buf.buf.len() {
        return None;
    }
    if i32::from(buf.buf[header_length] & SMS_PAGE_CODE) != pg_code {
        return None;
    }
    Some(header_length)
}

/// `scsi_mode_sense_page`: the offset in `buf.buf` of page `pg_code` in a MODE SENSE (6)
/// reply, if the reply holds at least `pg_length` bytes of it.
pub fn scsi_mode_sense_page(buf: &ScsiModeSenseBuf, pg_code: i32, pg_length: i32) -> Option<usize> {
    let hdr = buf.hdr();
    let total_length = usize::from(hdr.data_length) + 1; // sizeof(hdr->data_length)
    let header_length = size_of::<ScsiModeHeader>() + usize::from(hdr.blk_desc_len);
    scsi_mode_page_at(buf, total_length, header_length, pg_code, pg_length)
}

/// `scsi_mode_sense_big_page`: the offset in `buf.buf` of page `pg_code` in a MODE SENSE
/// (10) reply, if the reply holds at least `pg_length` bytes of it.
pub fn scsi_mode_sense_big_page(
    buf: &ScsiModeSenseBuf,
    pg_code: i32,
    pg_length: i32,
) -> Option<usize> {
    let hdr = buf.hdr_big();
    let total_length = _2btol(&hdr.data_length) as usize + 2; // sizeof(hdr->data_length)
    let header_length = size_of::<ScsiModeHeaderBig>() + _2btol(&hdr.blk_desc_len) as usize;
    scsi_mode_page_at(buf, total_length, header_length, pg_code, pg_length)
}

/// `scsi_parse_blkdesc`: the density, block count and block size of the first block
/// descriptor of a mode sense reply (MODE SENSE (10) when `big`), into the outputs that are
/// `Some`; nothing when the reply has no (well-formed) block descriptor.
pub fn scsi_parse_blkdesc(
    link: &ScsiLink,
    buf: &ScsiModeSenseBuf,
    big: bool,
    density: Option<&mut u32>,
    block_count: Option<&mut u64>,
    block_size: Option<&mut u32>,
) {
    let (offset, blk_desc_len) = if big {
        (
            size_of::<ScsiModeHeaderBig>(),
            _2btol(&buf.hdr_big().blk_desc_len),
        )
    } else {
        (
            size_of::<ScsiModeHeader>(),
            u32::from(buf.hdr().blk_desc_len),
        )
    };

    // Both scsi_blk_desc and scsi_direct_blk_desc are 8 bytes.
    if blk_desc_len == 0 || blk_desc_len % 8 != 0 {
        return;
    }

    let (d, count, size) = if link.inqdata().device & SID_TYPE == T_SEQUENTIAL {
        // XXX What other device types return general block descriptors?
        let Some(general) = pod::at::<ScsiBlkDesc>(&buf.buf, offset) else {
            return;
        };
        (
            general.density,
            u64::from(_3btol(&general.nblocks)),
            _3btol(&general.blklen),
        )
    } else {
        let Some(direct) = pod::at::<ScsiDirectBlkDesc>(&buf.buf, offset) else {
            return;
        };
        (
            direct.density,
            u64::from(_4btol(&direct.nblocks)),
            _3btol(&direct.blklen),
        )
    };
    if let Some(density) = density {
        *density = u32::from(d);
    }
    if let Some(block_size) = block_size {
        *block_size = size;
    }
    if let Some(block_count) = block_count {
        *block_count = count;
    }
}

/// `scsi_do_mode_sense`: page `pg_code` by MODE SENSE (6) and, where the device may know it,
/// MODE SENSE (10): the page's offset in `buf.buf` (`None`: not in the reply) and whether
/// the reply is MODE SENSE (10)'s.
pub fn scsi_do_mode_sense(
    link: &LinkRef,
    pg_code: i32,
    buf: &mut ScsiModeSenseBuf,
    pg_length: i32,
    flags: i32,
) -> Result<(Option<usize>, bool), Errno> {
    let mut error = Ok(());
    if !link.flags_isset(SDEV_ATAPI) || link.inqdata().device & SID_TYPE == T_SEQUENTIAL {
        // Try 6 byte mode sense request first. Some devices don't distinguish between 6
        // and 10 byte MODE SENSE commands, returning 6 byte data for 10 byte requests.
        // ATAPI tape drives use MODE SENSE (6) even though ATAPI uses 10 byte everything
        // else. Don't bother with SMS_DBD. Check returned data length to ensure that at
        // least a header (3 additional bytes) is returned.
        error = scsi_mode_sense(link, pg_code, buf, flags);
        if error.is_ok() {
            // Page data may be invalid (e.g. all zeros) but we accept the device's word that
            // this is the best it can do. Some devices will freak out if their word is not
            // accepted and MODE_SENSE_BIG is attempted.
            return Ok((scsi_mode_sense_page(buf, pg_code, pg_length), false));
        }
    }

    // non-ATAPI, non-USB devices that don't support SCSI-2 commands (i.e. MODE SENSE (10))
    // are done.
    if !link.flags_isset(SDEV_ATAPI | SDEV_UMASS) && sid_ansii_rev(&link.inqdata()) < SCSI_REV_2 {
        return error.map(|()| (None, false));
    }

    // Try 10 byte mode sense request.
    scsi_mode_sense_big(link, pg_code, buf, flags)?;
    Ok((scsi_mode_sense_big_page(buf, pg_code, pg_length), true))
}

/// `scsi_mode_select`: MODE SELECT (6) of the mode parameter list `data` (a header and its
/// pages); the header's `data_length` is reserved and sent as 0, and the length it claimed
/// is kept inside `data` (the module's deviations).
pub fn scsi_mode_select(
    link: &LinkRef,
    byte2: i32,
    data: &mut [u8],
    flags: i32,
    timeout: i32,
) -> Result<(), Errno> {
    // 1 == sizeof(data_length)
    let len = (usize::from(data.first().copied().unwrap_or(0)) + 1).min(data.len());
    // The list as it goes, its reserved length zeroed.
    let Some(buf) = scsi_data_buf(flags, len, |i| if i == 0 { 0 } else { data[i] }) else {
        return Err(Errno::ENOMEM);
    };
    let Some(mut xs) = scsi_xs_get(link, flags | SCSI_DATA_OUT) else {
        return Err(Errno::ENOMEM);
    };
    xs.cmdlen = size_of::<ScsiModeSelect>();
    xs.timeout = timeout;
    let cmd = xs.cmd_mut::<ScsiModeSelect>();
    cmd.opcode = MODE_SELECT;
    cmd.byte2 = byte2 as u8;
    cmd.length = len as u8;

    // Length is reserved when doing mode select so zero it.
    if let Some(dl) = data.first_mut() {
        *dl = 0;
    }
    scsi_xs_sync_data(xs, buf, &mut data[..len])
}

/// `scsi_mode_select_big`: MODE SELECT (10) of the mode parameter list `data`; the
/// header's `data_length` is sent as 0, the length it claimed kept inside `data`.
pub fn scsi_mode_select_big(
    link: &LinkRef,
    byte2: i32,
    data: &mut [u8],
    flags: i32,
    timeout: i32,
) -> Result<(), Errno> {
    // 2 == sizeof data_length
    let len = (data.get(..2).map_or(0, _2btol) as usize + 2).min(data.len());
    // The list as it goes, its reserved length zeroed.
    let Some(buf) = scsi_data_buf(flags, len, |i| if i < 2 { 0 } else { data[i] }) else {
        return Err(Errno::ENOMEM);
    };
    let Some(mut xs) = scsi_xs_get(link, flags | SCSI_DATA_OUT) else {
        return Err(Errno::ENOMEM);
    };
    xs.cmdlen = size_of::<ScsiModeSelectBig>();
    xs.timeout = timeout;
    let cmd = xs.cmd_mut::<ScsiModeSelectBig>();
    cmd.opcode = MODE_SELECT_BIG;
    cmd.byte2 = byte2 as u8;
    _lto2b(len as u32, &mut cmd.length);

    // Length is reserved when doing mode select so zero it.
    if let Some(dl) = data.get_mut(..2) {
        dl.fill(0);
    }
    scsi_xs_sync_data(xs, buf, &mut data[..len])
}

/// `scsi_report_luns`: REPORT LUNS (`selectreport`) of `datalen` bytes (at most the size of
/// `data`) into `data`, cleared first.
pub fn scsi_report_luns(
    link: &LinkRef,
    selectreport: u8,
    data: &mut ScsiReportLunsData,
    datalen: u32,
    flags: i32,
    timeout: i32,
) -> Result<(), Errno> {
    let out = hal::user::bytes_of_mut(core::slice::from_mut(data));
    let n = (datalen as usize).min(out.len());
    let out = &mut out[..n];
    let Some(buf) = scsi_data_buf(flags, n, |_| 0) else {
        return Err(Errno::ENOMEM);
    };
    let Some(mut xs) = scsi_xs_get(link, flags | SCSI_DATA_IN) else {
        return Err(Errno::ENOMEM);
    };
    xs.cmdlen = size_of::<ScsiReportLuns>();
    xs.timeout = timeout;
    out.fill(0);
    let cmd = xs.cmd_mut::<ScsiReportLuns>();
    cmd.opcode = REPORT_LUNS;
    cmd.selectreport = selectreport;
    _lto4b(n as u32, &mut cmd.length);

    scsi_xs_sync_data(xs, buf, out)
}

/// `scsi_xs_exec`: hands the transfer to its adapter, which gives it back through
/// [`scsi_done`].
pub fn scsi_xs_exec(mut xs: XsBox) {
    xs.error = XS_NOERROR;
    xs.resid = xs.datalen;
    xs.status = 0;
    xs.flags &= !ITSDONE;

    // SCSIDEBUG (not configured): scsi_show_xs(xs).

    // The adapter's scsi_cmd() is responsible for calling scsi_done(). The bus is held
    // across the call: the transfer, which names it through its link, moves into it.
    let bus = xs.link().bus.clone();
    kernel_lock();
    bus.adapter.scsi_cmd(xs);
    kernel_unlock();
}

/// `scsi_copy_internal_data`: for adapters that fake SCSI commands: copies the reply `data`
/// into the transfer's data (the midlayer's own buffer or the buffer's pages) and sets
/// `resid`.
pub fn scsi_copy_internal_data(xs: &mut ScsiXfer, data: &[u8]) {
    // SC_DEBUG(xs->sc_link, SDEV_DB3, ("scsi_copy_internal_data\n")).
    let datalen = xs.datalen;
    if datalen == 0 {
        sc_print_addr(xs.link());
        printf(format_args!("uio internal data copy not supported\n"));
        return;
    }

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
        // A kernel range is a crash dump's write: no reply is ever copied into it.
        XsData::None | XsData::Range { .. } => None,
    };
    match dst {
        Some(dst) => {
            let copy_cnt = data.len().min(dst.len());
            dst[..copy_cnt].copy_from_slice(&data[..copy_cnt]);
            xs.resid = datalen - copy_cnt;
        }
        None => kpanic(format_args!(
            "scsi_copy_internal_data: no bytes to copy into for datalen {datalen}"
        )),
    }
}

/// `scsi_done`: the adapter gives the transfer back; its `done` gets it.
pub fn scsi_done(mut xs: XsBox) {
    // SCSIDEBUG (not configured): with SDEV_DB1, scsi_show_mem of the data that came in.
    xs.flags |= ITSDONE;
    kernel_lock();
    match xs.done {
        Done::Unset => kpanic(format_args!("scsi_done: a transfer without a done routine")),
        Done::Sync => scsi_xs_sync_done(xs),
        Done::Call(done) => done(xs),
    }
    kernel_unlock();
}

/// Takes the transfer at `chan` off the link's chain of finished synchronous transfers.
fn scsi_xs_sync_take(head: &mut Option<XsBox>, chan: *const ScsiXfer) -> Option<XsBox> {
    let mut cur = head;
    while cur
        .as_ref()
        .is_some_and(|xs| !ptr::eq(PoolBox::as_ptr(xs), chan))
    {
        cur = &mut cur.as_mut()?.next;
    }
    let mut xs = cur.take()?;
    *cur = xs.next.take();
    Some(xs)
}

/// `scsi_xs_sync`: executes the transfer and waits for it (with `SCSI_NOSLEEP`, the adapter
/// polls), retrying while its error says so; the transfer comes back with its errno.
pub fn scsi_xs_sync(mut xs: XsBox) -> (XsBox, Result<(), Errno>) {
    #[cfg(feature = "diagnostic")]
    if !matches!(xs.done, Done::Unset) {
        kpanic(format_args!("xs->done != NULL in scsi_xs_sync"));
    }

    // If we can't sleep while waiting for completion, get the adapter to complete it for us.
    if xs.flags & SCSI_NOSLEEP != 0 {
        xs.flags |= SCSI_POLL;
    }

    xs.done = Done::Sync;
    let link = xs.link().clone();
    let l: &ScsiLink = &link;
    loop {
        let chan = PoolBox::as_ptr(&xs);
        scsi_xs_exec(xs);
        let mut g = l.sync.lock();
        xs = loop {
            if let Some(xs) = scsi_xs_sync_take(&mut g, chan) {
                break xs;
            }
            // An uninterruptible sleep without a timeout ends only with the wakeup; while
            // cold it lets the interrupts in and returns.
            let _ = g.sleep(chan, PRIBIO, "syncxs");
        };
        drop(g);

        let error = scsi_xs_error(&mut xs);
        if error != Err(Errno::ERESTART) {
            return (xs, error);
        }
    }
}

/// `scsi_xs_sync_done`: the `done` of `scsi_xs_sync`: the transfer goes on its link's chain
/// and its sleeper is woken.
fn scsi_xs_sync_done(mut xs: XsBox) {
    let link = xs.link().clone();
    let l: &ScsiLink = &link;
    let chan = PoolBox::as_ptr(&xs);
    let nosleep = xs.flags & SCSI_NOSLEEP != 0;
    let mut g = l.sync.lock();
    xs.next = g.take();
    *g = Some(xs);
    if !nosleep {
        wakeup_one(chan);
    }
}

/// `scsi_xs_error`: the errno for a finished transfer, from its `XS_*` error (and sense);
/// `Err(ERESTART)` asks for a retry while `retries` lasts, then becomes `EIO`.
pub fn scsi_xs_error(xs: &mut ScsiXfer) -> Result<(), Errno> {
    // SC_DEBUG(xs->sc_link, SDEV_DB3, ("scsi_xs_error,err = 0x%x\n", xs->error)).
    if xs.link().state_isset(SDEV_S_DYING) {
        return Err(Errno::ENXIO);
    }

    let error = match xs.error {
        XS_NOERROR => Ok(()), // nearly always hit this one
        XS_SENSE | XS_SHORTSENSE => {
            // SC_DEBUG_SENSE(xs), and the result with SC_DEBUG: SCSIDEBUG is not configured.
            match xs.link().interpret_sense() {
                Some(interpret) => interpret(xs),
                None => scsi_interpret_sense(xs),
            }
        }
        XS_BUSY => scsi_delay(xs, 1),
        XS_TIMEOUT | XS_RESET => Err(Errno::ERESTART),
        XS_DRIVER_STUFFUP | XS_SELTIMEOUT => Err(Errno::EIO),
        other => {
            sc_print_addr(xs.link());
            printf(format_args!(
                "unknown error category (0x{:x}) from scsi driver\n",
                other as u32
            ));
            Err(Errno::EIO)
        }
    };

    if error == Err(Errno::ERESTART) {
        let retries = xs.retries;
        xs.retries -= 1;
        if retries < 1 {
            return Err(Errno::EIO);
        }
    }

    error
}

/// `scsi_delay`: waits `seconds` before a retry (busy-waits under `SCSI_POLL`, not at all
/// under `SCSI_NOSLEEP`); `Err(ERESTART)` to retry, `EIO` when a signal aborts the wait or
/// the flags make no sense.
pub fn scsi_delay(xs: &ScsiXfer, seconds: i32) -> Result<(), Errno> {
    match xs.flags & (SCSI_POLL | SCSI_NOSLEEP) {
        SCSI_POLL => {
            delay(1_000_000u32.wrapping_mul(seconds as u32));
            return Err(Errno::ERESTART);
        }
        SCSI_NOSLEEP => {
            // Retry the command immediately since we can't delay.
            return Err(Errno::ERESTART);
        }
        SCSI_AUTOCONF => {
            // Invalid combination!
            return Err(Errno::EIO);
        }
        _ => {}
    }

    let ret = tsleep_nsec(
        ptr::from_ref(&NOWAKE),
        PRIBIO | PCATCH,
        "scbusy",
        sec_to_nsec(seconds as u64),
    );
    // Signal == abort xs.
    if ret == Err(Errno::ERESTART) || ret == Err(Errno::EINTR) {
        return Err(Errno::EIO);
    }
    Err(Errno::ERESTART)
}

/// `scsi_interpret_sense`: the default error handler: looks at the returned sense and
/// determines the errno to pass back (`Ok`: report no error; `Err(ERESTART)`: retry).
pub fn scsi_interpret_sense(xs: &mut ScsiXfer) -> Result<(), Errno> {
    let sense = xs.sense;

    // Default sense interpretation.
    let serr = sense.error_code & SSD_ERRCODE;
    let skey = if serr != SSD_ERRCODE_CURRENT && serr != SSD_ERRCODE_DEFERRED {
        0xff // Invalid value, since key is 4 bit value.
    } else {
        sense.flags & SSD_KEY
    };

    // Interpret the key/asc/ascq information where appropriate.
    let error = match skey {
        SKEY_NO_SENSE | SKEY_RECOVERED_ERROR => {
            if xs.resid == xs.datalen {
                xs.resid = 0; // not short read
            }
            Ok(())
        }
        SKEY_BLANK_CHECK | SKEY_EQUAL => Ok(()),
        SKEY_NOT_READY => {
            if xs.flags & SCSI_IGNORE_NOT_READY != 0 {
                return Ok(());
            }
            let mut error = Err(Errno::EIO);
            if xs.retries != 0 {
                match asc_ascq(&sense) {
                    SENSE_NOT_READY_BECOMING_READY
                    | SENSE_NOT_READY_FORMAT
                    | SENSE_NOT_READY_REBUILD
                    | SENSE_NOT_READY_RECALC
                    | SENSE_NOT_READY_INPROGRESS
                    | SENSE_NOT_READY_LONGWRITE
                    | SENSE_NOT_READY_SELFTEST
                    | SENSE_NOT_READY_INIT_REQUIRED => {
                        // SC_DEBUG(link, SDEV_DB1, ("not ready (ASC_ASCQ == %#x)\n", ...)).
                        return scsi_delay(xs, 1);
                    }
                    SENSE_NOMEDIUM
                    | SENSE_NOMEDIUM_TCLOSED
                    | SENSE_NOMEDIUM_TOPEN
                    | SENSE_NOMEDIUM_LOADABLE
                    | SENSE_NOMEDIUM_AUXMEM => {
                        xs.link().flags_clr(SDEV_MEDIA_LOADED);
                        error = Err(Errno::ENOMEDIUM);
                    }
                    _ => {}
                }
            }
            error
        }
        SKEY_MEDIUM_ERROR => match asc_ascq(&sense) {
            SENSE_NOMEDIUM
            | SENSE_NOMEDIUM_TCLOSED
            | SENSE_NOMEDIUM_TOPEN
            | SENSE_NOMEDIUM_LOADABLE
            | SENSE_NOMEDIUM_AUXMEM => {
                xs.link().flags_clr(SDEV_MEDIA_LOADED);
                Err(Errno::ENOMEDIUM)
            }
            SENSE_BAD_MEDIUM
            | SENSE_NR_MEDIUM_UNKNOWN_FORMAT
            | SENSE_NR_MEDIUM_INCOMPATIBLE_FORMAT
            | SENSE_NW_MEDIUM_UNKNOWN_FORMAT
            | SENSE_NW_MEDIUM_INCOMPATIBLE_FORMAT
            | SENSE_NF_MEDIUM_INCOMPATIBLE_FORMAT
            | SENSE_NW_MEDIUM_AC_MISMATCH => Err(Errno::EMEDIUMTYPE),
            _ => Err(Errno::EIO),
        },
        SKEY_ILLEGAL_REQUEST => {
            if xs.flags & SCSI_IGNORE_ILLEGAL_REQUEST != 0 {
                return Ok(());
            }
            if asc_ascq(&sense) == SENSE_MEDIUM_REMOVAL_PREVENTED {
                return Err(Errno::EBUSY);
            }
            Err(Errno::EINVAL)
        }
        SKEY_UNIT_ATTENTION => {
            match asc_ascq(&sense) {
                SENSE_POWER_RESET_OR_BUS
                | SENSE_POWER_ON
                | SENSE_BUS_RESET
                | SENSE_BUS_DEVICE_RESET
                | SENSE_DEVICE_INTERNAL_RESET
                | SENSE_TSC_CHANGE_SE
                | SENSE_TSC_CHANGE_LVD
                | SENSE_IT_NEXUS_LOSS => return scsi_delay(xs, 1),
                _ => {}
            }
            let link = xs.link();
            if link.flags_isset(SDEV_REMOVABLE) {
                link.flags_clr(SDEV_MEDIA_LOADED);
            }
            if xs.flags & SCSI_IGNORE_MEDIA_CHANGE != 0
                // XXX Should reupload any transient state.
                || !link.flags_isset(SDEV_REMOVABLE)
            {
                return scsi_delay(xs, 1);
            }
            Err(Errno::EIO)
        }
        SKEY_WRITE_PROTECT => Err(Errno::EROFS),
        SKEY_ABORTED_COMMAND => Err(Errno::ERESTART),
        SKEY_VOLUME_OVERFLOW => Err(Errno::ENOSPC),
        SKEY_HARDWARE_ERROR => {
            if asc_ascq(&sense) == SENSE_CARTRIDGE_FAULT {
                return Err(Errno::EMEDIUMTYPE);
            }
            Err(Errno::EIO)
        }
        _ => Err(Errno::EIO),
    };

    // SCSIDEBUG would mean it has already been printed (it is not configured).
    if skey != 0 && xs.flags & SCSI_SILENT == 0 {
        scsi_print_sense(xs);
    }

    error
}

/// The bytes of a NUL-terminated buffer before the NUL.
fn cstr(buf: &[u8]) -> &[u8] {
    let len = buf.iter().position(|&b| b == 0).unwrap_or(buf.len());
    &buf[..len]
}

/// `sc_print_addr`: prints the link's address: `sd0(vioscsi0:0:0): `, or `probe(...)`
/// before a device driver has the link.
pub fn sc_print_addr(link: &ScsiLink) {
    let dev = link.dev_xname();
    printf(format_args!(
        "{}({}:{}:{}): ",
        Str(dev.as_ref().map_or(b"probe".as_slice(), |n| cstr(n))),
        Str(cstr(&link.bus.adapter_xname)),
        link.target,
        link.lun
    ));
}

/// `asc2ascii`: the additional sense code `asc` and its qualifier `ascq` as numbers into
/// `result` (`SCSITERSE`).
#[cfg(feature = "scsiterse")]
fn asc2ascii(asc: u8, ascq: u8, result: &mut [u8]) {
    snprintf(result, format_args!("ASC 0x{asc:02x} ASCQ 0x{ascq:02x}"));
}

/// `asc2ascii`: a description of the additional sense code `asc` and its qualifier `ascq`
/// into `result`.
#[cfg(not(feature = "scsiterse"))]
fn asc2ascii(asc: u8, ascq: u8, result: &mut [u8]) {
    // Check for a dynamically built description.
    match asc {
        0x40 if ascq >= 0x80 => {
            snprintf(
                result,
                format_args!("Diagnostic Failure on Component 0x{ascq:02x}"),
            );
            return;
        }
        0x4d => {
            snprintf(
                result,
                format_args!("Tagged Overlapped Commands (0x{ascq:02x} = TASK TAG)"),
            );
            return;
        }
        0x70 => {
            snprintf(
                result,
                format_args!("Decompression Exception Short Algorithm ID OF 0x{ascq:02x}"),
            );
            return;
        }
        _ => {}
    }

    // Check for a fixed description.
    if let Some(&(_, _, description)) = ADESC.iter().find(|&&(a, q, _)| a == asc && q == ascq) {
        strlcpy(result, description.as_bytes());
        return;
    }

    // Just print out the ASC and ASCQ values as a description.
    snprintf(result, format_args!("ASC 0x{asc:02x} ASCQ 0x{ascq:02x}"));
}

/// `scsi_print_sense`: prints the sense data of the transfer (after `sc_print_addr`).
pub fn scsi_print_sense(xs: &ScsiXfer) {
    let sense = &xs.sense;
    let serr = sense.error_code & SSD_ERRCODE;

    sc_print_addr(xs.link());

    // XXX For error 0x71, current opcode is not the relevant one.
    printf(format_args!(
        "{}Check Condition (error {}) on opcode 0x{:x}\n",
        if serr == SSD_ERRCODE_DEFERRED {
            "DEFERRED "
        } else {
            ""
        },
        AltHex(u32::from(serr)),
        xs.cmd.opcode
    ));

    if serr != SSD_ERRCODE_CURRENT && serr != SSD_ERRCODE_DEFERRED {
        if sense.error_code & SSD_ERRCODE_VALID != 0 {
            let bytes = hal::user::bytes_of(core::slice::from_ref(sense));
            if let Some(usense) = pod::at::<ScsiSenseDataUnextended>(bytes, 0) {
                printf(format_args!(
                    "   AT BLOCK #: {} (decimal)",
                    _3btol(&usense.block) as i32
                ));
            }
        }
        return;
    }

    printf(format_args!(
        "    SENSE KEY: {}\n",
        Str(cstr(&scsi_decode_sense(sense, DECODE_SENSE_KEY)))
    ));

    if sense.flags & (SSD_FILEMARK | SSD_EOM | SSD_ILI) != 0 {
        let mut pad = ' ';
        printf(format_args!("             "));
        if sense.flags & SSD_FILEMARK != 0 {
            printf(format_args!("{pad} Filemark Detected"));
            pad = ',';
        }
        if sense.flags & SSD_EOM != 0 {
            printf(format_args!("{pad} EOM Detected"));
            pad = ',';
        }
        if sense.flags & SSD_ILI != 0 {
            printf(format_args!("{pad} Incorrect Length Indicator Set"));
        }
        printf(format_args!("\n"));
    }

    // It is inconvenient to use device type to figure out how to format the info fields.
    // So print them as 32 bit integers.
    let info = _4btol(&sense.info);
    if info != 0 {
        printf(format_args!(
            "         INFO: 0x{:x} (VALID flag {})\n",
            info,
            if sense.error_code & SSD_ERRCODE_VALID != 0 {
                "on"
            } else {
                "off"
            }
        ));
    }

    if sense.extra_len < 4 {
        return;
    }

    let info = _4btol(&sense.cmd_spec_info);
    if info != 0 {
        printf(format_args!(" COMMAND INFO: 0x{info:x}\n"));
    }
    let sbs = scsi_decode_sense(sense, DECODE_ASC_ASCQ);
    if !cstr(&sbs).is_empty() {
        printf(format_args!("     ASC/ASCQ: {}\n", Str(cstr(&sbs))));
    }
    if sense.fru != 0 {
        printf(format_args!("     FRU CODE: 0x{:x}\n", sense.fru));
    }
    let sbs = scsi_decode_sense(sense, DECODE_SKSV);
    if !cstr(&sbs).is_empty() {
        printf(format_args!("         SKSV: {}\n", Str(cstr(&sbs))));
    }
}

/// `scsi_decode_sense`: the text for one part of the sense data (`DECODE_SENSE_KEY`,
/// `DECODE_ASC_ASCQ`, `DECODE_SKSV`), NUL-terminated (empty when there is nothing to say),
/// returned by value (the C's `static char rqsbuf[132]`).
fn scsi_decode_sense(sense: &ScsiSenseData, flag: i32) -> [u8; 132] {
    let mut rqsbuf = [0u8; 132];
    let skey = sense.flags & SSD_KEY;
    let spec_1 = sense.sense_key_spec_1;
    let count = _2btol(&[sense.sense_key_spec_2, sense.sense_key_spec_3]) as u16;

    match flag {
        DECODE_SENSE_KEY => {
            strlcpy(&mut rqsbuf, SENSE_KEYS[usize::from(skey)].as_bytes());
        }
        DECODE_ASC_ASCQ => {
            asc2ascii(sense.add_sense_code, sense.add_sense_code_qual, &mut rqsbuf);
        }
        DECODE_SKSV => {
            if sense.extra_len < 9 || spec_1 & SSD_SCS_VALID == 0 {
                return rqsbuf;
            }
            match skey {
                SKEY_ILLEGAL_REQUEST => {
                    let len = snprintf(
                        &mut rqsbuf,
                        format_args!(
                            "Error in {}, Offset {}",
                            if spec_1 & SSD_SCS_CDB_ERROR != 0 {
                                "CDB"
                            } else {
                                "Parameters"
                            },
                            count
                        ),
                    );
                    if len < rqsbuf.len() && spec_1 & SSD_SCS_VALID_BIT_INDEX != 0 {
                        snprintf(
                            &mut rqsbuf[len..],
                            format_args!(", bit {}", spec_1 & SSD_SCS_BIT_INDEX),
                        );
                    }
                }
                SKEY_RECOVERED_ERROR | SKEY_MEDIUM_ERROR | SKEY_HARDWARE_ERROR => {
                    snprintf(&mut rqsbuf, format_args!("Actual Retry Count: {count}"));
                }
                SKEY_NOT_READY => {
                    snprintf(&mut rqsbuf, format_args!("Progress Indicator: {count}"));
                }
                _ => {}
            }
        }
        _ => {}
    }

    rqsbuf
}

/// `scsi_cmd_rw_decode`: the block number and block count of a READ or WRITE CDB (6, 10, 12
/// or 16 bytes), for adapters that emulate SCSI. Panics on any other opcode.
pub fn scsi_cmd_rw_decode(cmd: &ScsiGeneric) -> (u64, u32) {
    let bytes = hal::user::bytes_of(core::slice::from_ref(cmd));
    let decoded = match cmd.opcode {
        READ_COMMAND | WRITE_COMMAND => pod::at::<ScsiRw>(bytes, 0).map(|rw| {
            let blkno = _3btol(&rw.addr) & ((u32::from(SRW_TOPADDR) << 16) | 0xffff);
            let nblks = if rw.length != 0 {
                u32::from(rw.length)
            } else {
                0x100
            };
            (u64::from(blkno), nblks)
        }),
        READ_10 | WRITE_10 => pod::at::<ScsiRw10>(bytes, 0)
            .map(|rw10| (u64::from(_4btol(&rw10.addr)), _2btol(&rw10.length))),
        READ_12 | WRITE_12 => pod::at::<ScsiRw12>(bytes, 0)
            .map(|rw12| (u64::from(_4btol(&rw12.addr)), _4btol(&rw12.length))),
        READ_16 | WRITE_16 => {
            pod::at::<ScsiRw16>(bytes, 0).map(|rw16| (_8btol(&rw16.addr), _4btol(&rw16.length)))
        }
        _ => None,
    };
    match decoded {
        Some(d) => d,
        None => kpanic(format_args!(
            "scsi_cmd_rw_decode: bad opcode 0x{:02x}",
            cmd.opcode
        )),
    }
}

// SCSIDEBUG (not configured): scsidebug_buses, scsidebug_targets, scsidebug_luns,
// scsidebug_level, flagnames, quirknames, devicetypenames, scsi_show_sense, scsi_show_xs,
// scsi_show_mem, scsi_show_flags, scsi_show_inquiry_header and scsi_show_inquiry_match.
/* </CODE> */

/* <TESTS> */
#[cfg(test)]
pub(crate) mod tests {
    // Host tests for `scsi_base.rs`: the pending-start protocol, the pools and their handlers
    // (order, openings, the transfer handler, an exhausted transfer pool, the movers across
    // threads and a link's shutdown under them).
    use super::*;
    use crate::dev::scsi::scsiconf::{
        BusShared, SCSI_NOSLEEP, SCSI_RETRIES, SDEV_NO_ADAPTER_TARGET, ScsiAdapter, ScsiLink,
        ScsiXshandler,
    };
    use alloc::boxed::Box;
    use alloc::vec::Vec;
    use hal::mem::malloc::M_WAITOK;
    use std::sync::Mutex;
    use std::vec;

    pub(super) struct NullAdapter;

    impl ScsiAdapter for NullAdapter {
        fn scsi_cmd(&self, _xs: XsBox) {}
    }

    /// An io source with a free list.
    struct Src {
        free: Mutex<Vec<usize>>,
    }

    impl IoSource for Src {
        fn io_get(&self) -> Option<ScsiIo> {
            self.free.lock().expect("free").pop().map(ScsiIo)
        }
        fn io_put(&self, io: ScsiIo) {
            self.free.lock().expect("free").push(io.0);
        }
    }

    /// What the handlers were given.
    #[derive(Default)]
    struct Rec {
        ios: Mutex<Vec<Option<ScsiIo>>>,
        xss: Mutex<Vec<XsBox>>,
    }

    fn rec() -> (MArc<Rec>, AnyArc) {
        let r = MArc::new(M_DEVBUF, M_WAITOK, Rec::default()).expect("rec");
        (r.clone(), MArc::erase(r))
    }

    fn rec_ioh(owner: AnyArc, io: Option<ScsiIo>) {
        owner
            .downcast_ref::<Rec>()
            .expect("rec")
            .ios
            .lock()
            .expect("ios")
            .push(io);
    }

    fn rec_xsh(owner: AnyArc, xs: XsBox) {
        owner
            .downcast_ref::<Rec>()
            .expect("rec")
            .xss
            .lock()
            .expect("xss")
            .push(xs);
    }

    fn setup() {
        crate::testutil::install();
        scsi_init();
    }

    /// A link with `openings`, on a pool of `src` (`None`: an opening per command).
    pub(super) fn link_on(openings: u16, src: Option<Box<dyn IoSource>>) -> LinkRef {
        link_with(openings, src, Box::new(NullAdapter), b"fake0", 0)
    }

    /// A link with `openings`, on a pool of `src`, on `adapter` called `xname`, whose bus
    /// has `quirks`.
    pub(crate) fn link_with(
        openings: u16,
        src: Option<Box<dyn IoSource>>,
        adapter: Box<dyn ScsiAdapter>,
        xname: &[u8],
        quirks: u16,
    ) -> LinkRef {
        setup();
        let mut adapter_xname = [0u8; 16];
        adapter_xname[..xname.len()].copy_from_slice(xname);
        let bus = BusShared {
            adapter,
            pool: None,
            adapter_xname,
            quirks,
            flags: 0,
            openings,
            buswidth: 8,
            adapter_target: SDEV_NO_ADAPTER_TARGET,
            luns: 8,
            bus_unit: 0,
        };
        let bus = MArc::new(M_DEVBUF, M_WAITOK, bus).expect("bus");
        let link = LinkRef::new(ScsiLink::new(bus, 1, 0), M_WAITOK).expect("link");
        assert!(link.set_pool(scsi_iopool_init(src, M_WAITOK).expect("pool")));
        link
    }

    fn pending(link: &LinkRef) -> u16 {
        let lp = link.link_pool();
        let g = lp.pool.q.lock();
        lp.lq.get(&g).pending
    }

    fn empty_src() -> Option<Box<dyn IoSource>> {
        Some(Box::new(Src {
            free: Mutex::new(Vec::new()),
        }))
    }

    #[test]
    fn pending_start_and_finish() {
        let mut running = 0;
        assert!(scsi_pending_start(&mut running));
        assert!(!scsi_pending_start(&mut running));
        assert!(!scsi_pending_start(&mut running));
        assert_eq!(running, 3);
        // Others came: run again, counted as one.
        assert!(!scsi_pending_finish(&mut running));
        assert_eq!(running, 1);
        assert!(scsi_pending_finish(&mut running));
        assert_eq!(running, 0);
    }

    #[test]
    fn iopool_serves_handlers_in_queue_order() {
        setup();
        let iopl = scsi_iopool_init(empty_src(), M_WAITOK).expect("pool");
        let (r, owner) = rec();
        let h1 = pin!(ScsiIohandler::new());
        let h2 = pin!(ScsiIohandler::new());
        scsi_ioh_set(&h1, &iopl, rec_ioh, owner.clone());
        scsi_ioh_set(&h2, &iopl, rec_ioh, owner);
        assert!(scsi_ioh_add(h1.as_ref()));
        assert!(!scsi_ioh_add(h1.as_ref()));
        assert!(scsi_ioh_add(h2.as_ref()));
        assert!(r.ios.lock().expect("ios").is_empty());

        scsi_io_put(&iopl, ScsiIo(7));
        assert_eq!(*r.ios.lock().expect("ios"), [Some(ScsiIo(7))]);
        assert_eq!(h1.q_state(), RUNQ_IDLE);
        assert_eq!(h2.q_state(), RUNQ_POOLQ);
        scsi_io_put(&iopl, ScsiIo(8));
        assert_eq!(
            *r.ios.lock().expect("ios"),
            [Some(ScsiIo(7)), Some(ScsiIo(8))]
        );
        assert!(!scsi_ioh_del(&h2));

        // Taken off before an io came, a handler gets none.
        assert!(scsi_ioh_add(h1.as_ref()));
        assert!(scsi_ioh_del(&h1));
        scsi_io_put(&iopl, ScsiIo(9));
        assert_eq!(r.ios.lock().expect("ios").len(), 2);
        assert_eq!(scsi_io_get(&iopl, SCSI_NOSLEEP), Some(ScsiIo(9)));
        assert_eq!(scsi_io_get(&iopl, SCSI_NOSLEEP), None);
    }

    #[test]
    fn xs_get_and_put_account_for_the_openings() {
        let link = link_on(2, None);
        let a = scsi_xs_get(&link, SCSI_NOSLEEP).expect("a");
        let b = scsi_xs_get(&link, SCSI_NOSLEEP).expect("b");
        assert_eq!(pending(&link), 2);
        assert!(scsi_xs_get(&link, SCSI_NOSLEEP).is_none());
        assert_eq!(
            (a.retries, a.timeout, a.io),
            (SCSI_RETRIES, 10000, Some(SCSI_IOPOOL_POISON))
        );
        assert!(LinkRef::ptr_eq(a.link(), &link));
        scsi_xs_put(a);
        assert_eq!(pending(&link), 1);
        let c = scsi_xs_get(&link, SCSI_NOSLEEP).expect("c");
        scsi_xs_put(b);
        scsi_xs_put(c);
        assert_eq!(pending(&link), 0);

        // A dying link gives no transfer.
        link.state_set(SDEV_S_DYING);
        assert!(scsi_xs_get(&link, 0).is_none());
    }

    #[test]
    fn an_io_source_without_io_fails_a_nosleep_get() {
        let link = link_on(4, empty_src());
        assert!(scsi_xs_get(&link, SCSI_NOSLEEP).is_none());
        assert_eq!(pending(&link), 0);
        scsi_io_put(link.pool(), ScsiIo(3));
        let xs = scsi_xs_get(&link, SCSI_NOSLEEP).expect("xs");
        assert_eq!(xs.io, Some(ScsiIo(3)));
        scsi_xs_put(xs);
        assert_eq!(scsi_io_get(link.pool(), SCSI_NOSLEEP), Some(ScsiIo(3)));
    }

    #[test]
    fn xsh_handler_gets_a_transfer_when_an_opening_frees() {
        let link = link_on(1, None);
        let (r, owner) = rec();
        let xsh = pin!(ScsiXshandler::new());
        scsi_xsh_set(&xsh, &link, rec_xsh, owner);

        let first = scsi_xs_get(&link, SCSI_NOSLEEP).expect("first");
        assert!(scsi_xsh_add(xsh.as_ref()));
        assert!(!scsi_xsh_add(xsh.as_ref()));
        assert_eq!(xsh.ioh.q_state(), RUNQ_LINKQ);
        assert!(r.xss.lock().expect("xss").is_empty());

        scsi_xs_put(first);
        let got = r.xss.lock().expect("xss").pop().expect("handler ran");
        assert_eq!(got.flags, SCSI_NOSLEEP);
        assert!(LinkRef::ptr_eq(got.link(), &link));
        assert_eq!(xsh.ioh.q_state(), RUNQ_IDLE);
        assert_eq!(pending(&link), 1);
        scsi_xs_put(got);
        assert_eq!(pending(&link), 0);

        // Deleted from the link's queue, it gets nothing.
        let first = scsi_xs_get(&link, SCSI_NOSLEEP).expect("first");
        assert!(scsi_xsh_add(xsh.as_ref()));
        assert!(scsi_xsh_del(&xsh));
        assert!(!scsi_xsh_del(&xsh));
        scsi_xs_put(first);
        assert!(r.xss.lock().expect("xss").is_empty());
        scsi_xsh_clear(&xsh);
        assert_eq!(pending(&link), 0);
    }

    #[test]
    fn an_exhausted_transfer_pool_puts_the_handler_back() {
        let link = link_on(1, None);
        let (r, owner) = rec();
        let xsh = pin!(ScsiXshandler::new());
        scsi_xsh_set(&xsh, &link, rec_xsh, owner);
        let before = crate::testutil::printf_count("scsi_xfer pool exhausted!\n");

        crate::testutil::fail_pool("scxspl", 1);
        assert!(scsi_xsh_add(xsh.as_ref()));
        crate::testutil::fail_pool("scxspl", 0);

        // The first transfer failed, the handler went back to its link and got the next.
        assert_eq!(
            crate::testutil::printf_count("scsi_xfer pool exhausted!\n"),
            before + 1
        );
        let got = r.xss.lock().expect("xss").pop().expect("handler ran");
        assert_eq!(pending(&link), 1);
        scsi_xs_put(got);
        assert_eq!(pending(&link), 0);
        scsi_xsh_clear(&xsh);
    }

    #[test]
    fn a_mover_sleeps_for_an_io() {
        setup();
        let iopl = scsi_iopool_init(empty_src(), M_WAITOK).expect("pool");
        let waiter = {
            let iopl = iopl.clone();
            std::thread::spawn(move || scsi_io_get(&iopl, 0))
        };
        while {
            let g = iopl.q.lock();
            iopl.queue.is_empty(&g)
        } {
            std::thread::yield_now();
        }
        scsi_io_put(&iopl, ScsiIo(5));
        assert_eq!(waiter.join().expect("waiter"), Some(ScsiIo(5)));
    }

    #[test]
    fn a_link_shutdown_releases_its_movers() {
        let link = link_on(1, None);
        let held = scsi_xs_get(&link, SCSI_NOSLEEP).expect("held");
        let waiter = {
            let link = link.clone();
            std::thread::spawn(move || scsi_xs_get(&link, 0).is_none())
        };
        while {
            let g = link.pool().q.lock();
            link.queue.is_empty(&g)
        } {
            std::thread::yield_now();
        }
        link.state_set(SDEV_S_DYING);
        scsi_xs_put(held);
        scsi_link_shutdown(&link);
        assert!(waiter.join().expect("waiter"));
        assert_eq!(pending(&link), 0);
    }

    #[test]
    fn a_link_shutdown_waits_for_its_transfers_before_its_movers() {
        let link = link_on(1, None);
        let held = scsi_xs_get(&link, SCSI_NOSLEEP).expect("held");
        let waiter = {
            let link = link.clone();
            std::thread::spawn(move || scsi_xs_get(&link, 0).is_none())
        };
        while {
            let g = link.pool().q.lock();
            link.queue.is_empty(&g)
        } {
            std::thread::yield_now();
        }
        link.state_set(SDEV_S_DYING);
        let shutdown = {
            let link = link.clone();
            std::thread::spawn(move || scsi_link_shutdown(&link))
        };
        // The shutdown collected the mover; with a transfer out it waits ("pendxs"), and
        // the mover with it.
        while {
            let g = link.pool().q.lock();
            !link.queue.is_empty(&g)
        } {
            std::thread::yield_now();
        }
        std::thread::sleep(std::time::Duration::from_millis(50));
        assert!(!shutdown.is_finished());
        assert!(!waiter.is_finished());

        scsi_xs_put(held);
        shutdown.join().expect("shutdown");
        assert!(waiter.join().expect("waiter"));
        assert_eq!(pending(&link), 0);
    }

    #[test]
    fn scxspl_items_are_the_measured_size() {
        // vmstat -m's scxspl item size: the C's struct scsi_xfer is 216 bytes on arm64; the
        // native transfer (272 bytes) carries the owned data, the owner, the `done` and the
        // chain link.
        setup();
        assert_eq!(SCSI_XFER_POOL.item_size(), Some(size_of::<ScsiXfer>()));
        assert_eq!(size_of::<ScsiXfer>(), 272);
    }

    // The commands, execution and sense: a fake adapter that records each CDB and answers
    // from a script, inline or from another thread.

    /// One command the fake adapter was given.
    #[derive(Clone, Debug)]
    pub(crate) struct Cmd {
        pub(crate) cdb: Vec<u8>,
        pub(crate) flags: i32,
        pub(crate) retries: i32,
        pub(crate) timeout: i32,
        pub(crate) datalen: usize,
        pub(crate) out: Vec<u8>,
    }

    /// One scripted answer.
    #[derive(Default)]
    pub(crate) struct Reply {
        pub(crate) error: i32,
        pub(crate) sense: ScsiSenseData,
        pub(crate) data: Vec<u8>,
    }

    /// The fake adapter's script and record.
    #[derive(Default)]
    pub(crate) struct FakeState {
        pub(crate) cmds: Mutex<Vec<Cmd>>,
        replies: Mutex<std::collections::VecDeque<Reply>>,
        deferred: AtomicBool,
    }

    impl FakeState {
        pub(crate) fn reply(&self, r: Reply) {
            self.replies.lock().expect("replies").push_back(r);
        }

        pub(crate) fn cmds(&self) -> Vec<Cmd> {
            self.cmds.lock().expect("cmds").clone()
        }
    }

    /// An adapter that completes every command from its script: at once, or from another
    /// thread when `deferred` (unless the command polls).
    struct FakeAdapter(MArc<FakeState>);

    impl ScsiAdapter for FakeAdapter {
        fn scsi_cmd(&self, mut xs: XsBox) {
            let s = &*self.0;
            let cdb = hal::user::bytes_of(core::slice::from_ref(&xs.cmd))[..xs.cmdlen].to_vec();
            s.cmds.lock().expect("cmds").push(Cmd {
                cdb,
                flags: xs.flags,
                retries: xs.retries,
                timeout: xs.timeout,
                datalen: xs.datalen,
                out: xs.data_bytes().map(<[u8]>::to_vec).unwrap_or_default(),
            });
            let r = s
                .replies
                .lock()
                .expect("replies")
                .pop_front()
                .unwrap_or_default();
            xs.error = r.error;
            xs.sense = r.sense;
            if !r.data.is_empty() {
                scsi_copy_internal_data(&mut xs, &r.data);
            }
            if s.deferred.load(Ordering::Relaxed) && xs.flags & SCSI_POLL == 0 {
                // The host's adapter interrupt: the transfer moves to another thread.
                std::thread::spawn(move || scsi_done(xs));
            } else {
                scsi_done(xs);
            }
        }
    }

    /// A link on a fake adapter called `xname`, with `quirks`.
    pub(crate) fn fake_link(xname: &[u8], quirks: u16) -> (MArc<FakeState>, LinkRef) {
        setup();
        let st = MArc::new(M_DEVBUF, M_WAITOK, FakeState::default()).expect("state");
        let link = link_with(4, None, Box::new(FakeAdapter(st.clone())), xname, quirks);
        (st, link)
    }

    pub(crate) fn sense(skey: u8, asc_ascq: u16) -> ScsiSenseData {
        let mut s = ScsiSenseData::new();
        s.error_code = SSD_ERRCODE_CURRENT;
        s.flags = skey;
        s.extra_len = 10;
        s.add_sense_code = (asc_ascq >> 8) as u8;
        s.add_sense_code_qual = asc_ascq as u8;
        s
    }

    #[test]
    fn test_unit_ready_completes_inline_and_from_another_thread() {
        let (st, link) = fake_link(b"fkt0", 0);
        assert_eq!(scsi_test_unit_ready(&link, 3, 0), Ok(()));
        st.deferred.store(true, Ordering::Relaxed);
        for _ in 0..8 {
            assert_eq!(scsi_test_unit_ready(&link, 3, 0), Ok(()));
        }
        let cmds = st.cmds();
        assert_eq!(cmds.len(), 9);
        assert_eq!(cmds[0].cdb, [TEST_UNIT_READY, 0, 0, 0, 0, 0]);
        assert_eq!((cmds[0].retries, cmds[0].timeout), (3, 10000));
        // Every opening came back.
        assert_eq!(pending(&link), 0);
        let held: Vec<XsBox> = (0..4)
            .map(|_| scsi_xs_get(&link, SCSI_NOSLEEP).expect("opening"))
            .collect();
        held.into_iter().for_each(scsi_xs_put);
    }

    #[test]
    fn a_nosleep_command_is_polled() {
        let (st, link) = fake_link(b"fkp0", 0);
        st.deferred.store(true, Ordering::Relaxed);
        assert_eq!(scsi_test_unit_ready(&link, 0, SCSI_NOSLEEP), Ok(()));
        assert_ne!(st.cmds()[0].flags & SCSI_POLL, 0);
    }

    #[test]
    fn xs_sync_retries_while_the_error_says_so() {
        let (st, link) = fake_link(b"fkr0", 0);
        for e in [XS_TIMEOUT, XS_RESET, XS_NOERROR] {
            st.reply(Reply {
                error: e,
                ..Reply::default()
            });
        }
        assert_eq!(scsi_test_unit_ready(&link, 5, 0), Ok(()));
        assert_eq!(st.cmds().len(), 3);

        // Out of retries: EIO.
        let (st, link) = fake_link(b"fkr1", 0);
        for _ in 0..3 {
            st.reply(Reply {
                error: XS_TIMEOUT,
                ..Reply::default()
            });
        }
        assert_eq!(scsi_test_unit_ready(&link, 1, 0), Err(Errno::EIO));
        assert_eq!(st.cmds().len(), 2);
    }

    #[test]
    fn inquire_asks_again_for_what_the_device_has() {
        let (st, link) = fake_link(b"fki0", 0);
        let mut first = vec![0u8; 36];
        first[0] = 0x05; // T_CDROM
        first[4] = 60; // additional_length: 65 bytes in all
        st.reply(Reply {
            data: first,
            ..Reply::default()
        });
        let mut second = vec![0u8; 50];
        second[0] = 0x05;
        second[4] = 60;
        second[8..16].copy_from_slice(b"QEMU    ");
        st.reply(Reply {
            data: second,
            ..Reply::default()
        });

        let mut inq = ScsiInquiryData::new();
        assert_eq!(scsi_inquire(&link, &mut inq, 0), Ok(()));
        let cmds = st.cmds();
        assert_eq!(cmds.len(), 2);
        assert_eq!(cmds[0].cdb, [INQUIRY, 0, 0, 0, 36, 0]);
        assert_eq!(cmds[1].cdb, [INQUIRY, 0, 0, 0, 65, 0]);
        assert_ne!(cmds[0].flags & SCSI_DATA_IN, 0);
        assert_eq!(inq.device, 0x05);
        assert_eq!(&inq.vendor, b"QEMU    ");
        // 50 bytes came of the 65 the device announced.
        assert_eq!(inq.additional_length, 45);

        // Less than a header: EINVAL.
        let (st, link) = fake_link(b"fki1", 0);
        st.reply(Reply {
            data: vec![0; 4],
            ..Reply::default()
        });
        assert_eq!(scsi_inquire(&link, &mut inq, 0), Err(Errno::EINVAL));
    }

    #[test]
    fn inquire_vpd_skips_usb_mass_storage() {
        let (st, link) = fake_link(b"fkv0", 0);
        st.reply(Reply {
            data: vec![0, 0x80, 0, 4, b'A', b'B', b'C', b'D'],
            ..Reply::default()
        });
        let mut page = [0u8; 8];
        assert_eq!(scsi_inquire_vpd(&link, &mut page, 0x80, 0), Ok(()));
        assert_eq!(page, [0, 0x80, 0, 4, b'A', b'B', b'C', b'D']);
        let c = &st.cmds()[0];
        assert_eq!(c.cdb, [INQUIRY, SI_EVPD, 0x80, 0, 8, 0]);
        assert_eq!(c.retries, 2);
        assert_ne!(c.flags & SCSI_SILENT, 0);

        link.flags_set(SDEV_UMASS);
        assert_eq!(
            scsi_inquire_vpd(&link, &mut page, 0x80, 0),
            Err(Errno::EJUSTRETURN)
        );
        assert_eq!(st.cmds().len(), 1);
    }

    #[test]
    fn the_common_commands_build_the_c_cdbs() {
        let (st, link) = fake_link(b"fkc0", 0);
        assert_eq!(scsi_prevent(&link, 1, 0), Ok(()));
        assert_eq!(scsi_start(&link, i32::from(SSS_START), 0), Ok(()));
        assert_eq!(scsi_start(&link, 0, 0), Ok(()));
        let mut cap: ScsiReadCapData16 = hal::user::zeroed();
        st.reply(Reply {
            data: vec![0, 0, 0, 0, 0, 0, 0x10, 0, 0, 0, 2, 0],
            ..Reply::default()
        });
        assert_eq!(scsi_read_cap_16(&link, &mut cap, 0), Ok(()));
        assert_eq!(_8btol(&cap.addr), 0x1000);
        assert_eq!(_4btol(&cap.length), 512);
        let mut cap10: ScsiReadCapData = hal::user::zeroed();
        assert_eq!(scsi_read_cap_10(&link, &mut cap10, 0), Ok(()));
        let mut luns: ScsiReportLunsData = hal::user::zeroed();
        assert_eq!(scsi_report_luns(&link, 2, &mut luns, 16, 0, 1000), Ok(()));

        let cmds = st.cmds();
        assert_eq!(cmds[0].cdb, [PREVENT_ALLOW, 0, 0, 0, 1, 0]);
        assert_eq!((cmds[0].retries, cmds[0].timeout), (2, 5000));
        assert_eq!(cmds[1].cdb, [START_STOP, 0, 0, 0, SSS_START, 0]);
        assert_eq!(cmds[1].timeout, 30000);
        assert_eq!(cmds[2].timeout, 10000);
        let mut rc16 = [0u8; 16];
        rc16[0] = READ_CAPACITY_16;
        rc16[1] = SRC16_SERVICE_ACTION;
        rc16[13] = size_of::<ScsiReadCapData16>() as u8;
        assert_eq!(cmds[3].cdb, rc16);
        assert_eq!(cmds[3].timeout, 20000);
        assert_ne!(cmds[3].flags & (SCSI_DATA_IN | SCSI_SILENT), 0);
        assert_eq!(cmds[4].cdb, [READ_CAPACITY, 0, 0, 0, 0, 0, 0, 0, 0, 0]);
        assert_eq!(cmds[5].cdb, [REPORT_LUNS, 0, 2, 0, 0, 0, 0, 0, 0, 16, 0, 0]);
        assert_eq!(cmds[5].datalen, 16);

        // A door that does not lock is not asked.
        let (st, link) = fake_link(b"fkc1", ADEV_NODOORLOCK);
        assert_eq!(scsi_prevent(&link, 1, 0), Ok(()));
        assert!(st.cmds().is_empty());
    }

    #[test]
    fn mode_sense_checks_the_header_and_finds_the_page() {
        let (st, link) = fake_link(b"fkm0", 0);
        // A header (data_length 11, one block descriptor), the descriptor, page 8 of 2 bytes.
        let mut reply = vec![13, 0, 0, 8, 0, 0, 0, 0, 0, 0, 2, 0, 0x08, 0x02];
        st.reply(Reply {
            data: reply.clone(),
            ..Reply::default()
        });
        let mut buf = ScsiModeSenseBuf::new();
        assert_eq!(scsi_mode_sense(&link, 8, &mut buf, 0), Ok(()));
        assert_eq!(st.cmds()[0].cdb, [MODE_SENSE, 0, 8, 0, 254, 0]);
        assert_eq!(scsi_mode_sense_page(&buf, 8, 2), Some(12));
        assert_eq!(scsi_mode_sense_page(&buf, 9, 2), None);
        assert_eq!(scsi_mode_sense_page(&buf, 8, 3), None);

        let mut count = 0;
        let mut size = 0;
        scsi_parse_blkdesc(&link, &buf, false, None, Some(&mut count), Some(&mut size));
        assert_eq!((count, size), (0, 512));

        // A reply shorter than a header: EIO.
        reply[0] = 2;
        st.reply(Reply {
            data: reply,
            ..Reply::default()
        });
        assert_eq!(scsi_mode_sense(&link, 8, &mut buf, 0), Err(Errno::EIO));

        // MODE SENSE (10).
        st.reply(Reply {
            data: vec![0, 10, 0, 0, 0, 0, 0, 0, 0x08, 0x02, 0, 0],
            ..Reply::default()
        });
        assert_eq!(scsi_mode_sense_big(&link, 8, &mut buf, 0), Ok(()));
        assert_eq!(
            st.cmds()[2].cdb,
            [MODE_SENSE_BIG, 0, 8, 0, 0, 0, 0, 0, 254, 0]
        );
        assert_eq!(scsi_mode_sense_big_page(&buf, 8, 2), Some(8));
    }

    #[test]
    fn a_mode_page_past_the_buffer_is_not_found() {
        // OPENBSD_BUGS: the header may point past the 254 bytes; the C reads there.
        let mut buf = ScsiModeSenseBuf::new();
        buf.buf[0] = 255; // data_length: 256 bytes in all
        buf.buf[3] = 250; // blk_desc_len: the page at 254
        assert_eq!(scsi_mode_sense_page(&buf, 0, 2), None);
        let mut big = ScsiModeSenseBuf::new();
        big.buf[0..2].copy_from_slice(&0xffffu16.to_be_bytes());
        big.buf[6..8].copy_from_slice(&0x1000u16.to_be_bytes());
        assert_eq!(scsi_mode_sense_big_page(&big, 0, 2), None);
        // The page starts inside the buffer but its pg_length bytes end past it.
        let mut part = ScsiModeSenseBuf::new();
        part.buf[0..2].copy_from_slice(&0x200u16.to_be_bytes());
        part.buf[6..8].copy_from_slice(&244u16.to_be_bytes()); // the page at 252
        part.buf[252] = 0x08;
        assert_eq!(scsi_mode_sense_big_page(&part, 8, 4), None);
        assert_eq!(scsi_mode_sense_big_page(&part, 8, 2), Some(252));
        let mut six = ScsiModeSenseBuf::new();
        six.buf[0] = 255;
        six.buf[3] = 248; // the page at 252
        six.buf[252] = 0x08;
        assert_eq!(scsi_mode_sense_page(&six, 8, 3), None);
        assert_eq!(scsi_mode_sense_page(&six, 8, 2), Some(252));
    }

    #[test]
    fn do_mode_sense_falls_back_to_the_big_command() {
        // An ATAPI link asks MODE SENSE (10) only.
        let (st, link) = fake_link(b"fkd0", 0);
        link.flags_set(SDEV_ATAPI);
        st.reply(Reply {
            data: vec![0, 10, 0, 0, 0, 0, 0, 0, 0x08, 0x02, 0, 0],
            ..Reply::default()
        });
        let mut buf = ScsiModeSenseBuf::new();
        assert_eq!(
            scsi_do_mode_sense(&link, 8, &mut buf, 2, 0),
            Ok((Some(8), true))
        );
        assert_eq!(st.cmds().len(), 1);
        assert_eq!(st.cmds()[0].cdb[0], MODE_SENSE_BIG);

        // A SCSI-1 device whose MODE SENSE (6) fails is done.
        let (st, link) = fake_link(b"fkd1", 0);
        st.reply(Reply {
            data: vec![0, 0, 0, 0],
            ..Reply::default()
        });
        assert_eq!(
            scsi_do_mode_sense(&link, 8, &mut buf, 2, 0),
            Err(Errno::EIO)
        );
        assert_eq!(st.cmds().len(), 1);
    }

    #[test]
    fn mode_select_sends_the_list_with_its_length_cleared() {
        let (st, link) = fake_link(b"fks0", 0);
        let mut data = [5u8, 1, 2, 3, 4, 5];
        assert_eq!(scsi_mode_select(&link, 0x10, &mut data, 0, 20000), Ok(()));
        let c = &st.cmds()[0];
        assert_eq!(c.cdb, [MODE_SELECT, 0x10, 0, 0, 6, 0]);
        assert_eq!(c.out, [0, 1, 2, 3, 4, 5]);
        assert_ne!(c.flags & SCSI_DATA_OUT, 0);
        assert_eq!(data[0], 0);

        // A header claiming more than the list holds: clamped to the list.
        let mut data = [0u8, 200, 7, 7];
        assert_eq!(scsi_mode_select_big(&link, 0, &mut data, 0, 20000), Ok(()));
        let c = &st.cmds()[1];
        assert_eq!(c.cdb, [MODE_SELECT_BIG, 0, 0, 0, 0, 0, 0, 0, 4, 0]);
        assert_eq!(c.out, [0, 0, 7, 7]);
    }

    #[test]
    fn xs_error_maps_the_categories() {
        let (_st, link) = fake_link(b"fke0", 0);
        let mut xs = scsi_xs_get(&link, SCSI_NOSLEEP).expect("xs");
        let mut e = |error: i32, retries: i32, flags: i32| {
            xs.error = error;
            xs.retries = retries;
            xs.flags = flags;
            scsi_xs_error(&mut xs)
        };
        assert_eq!(e(XS_NOERROR, 0, 0), Ok(()));
        assert_eq!(e(XS_TIMEOUT, 1, 0), Err(Errno::ERESTART));
        assert_eq!(e(XS_RESET, 0, 0), Err(Errno::EIO));
        assert_eq!(e(XS_DRIVER_STUFFUP, 3, 0), Err(Errno::EIO));
        assert_eq!(e(XS_SELTIMEOUT, 3, 0), Err(Errno::EIO));
        assert_eq!(e(XS_BUSY, 3, SCSI_NOSLEEP), Err(Errno::ERESTART));
        let msg = "unknown error category (0x63) from scsi driver\n";
        let before = crate::testutil::printf_count(msg);
        assert_eq!(e(99, 3, 0), Err(Errno::EIO));
        assert_eq!(crate::testutil::printf_count(msg), before + 1);
        assert_eq!(xs.retries, 3);
        link.state_set(SDEV_S_DYING);
        assert_eq!(scsi_xs_error(&mut xs), Err(Errno::ENXIO));
        scsi_xs_put(xs);
    }

    fn special_sense(xs: &mut ScsiXfer) -> Result<(), Errno> {
        xs.resid = 42;
        Err(Errno::EPERM)
    }

    #[test]
    fn xs_error_asks_the_link_s_interpret_sense() {
        let (_st, link) = fake_link(b"fkx0", 0);
        let mut xs = scsi_xs_get(&link, SCSI_NOSLEEP).expect("xs");
        xs.error = XS_SENSE;
        xs.flags |= SCSI_SILENT;
        xs.sense = sense(SKEY_WRITE_PROTECT, 0);
        assert_eq!(scsi_xs_error(&mut xs), Err(Errno::EROFS));
        link.set_interpret_sense(special_sense);
        xs.error = XS_SHORTSENSE;
        assert_eq!(scsi_xs_error(&mut xs), Err(Errno::EPERM));
        assert_eq!(xs.resid, 42);
        scsi_xs_put(xs);
    }

    #[test]
    fn interpret_sense_follows_the_c_table() {
        const IGNORE_NR: i32 = SCSI_IGNORE_NOT_READY;
        const IGNORE_IR: i32 = SCSI_IGNORE_ILLEGAL_REQUEST;
        const IGNORE_MC: i32 = SCSI_IGNORE_MEDIA_CHANGE;
        // (sense key, ASC/ASCQ, flags, retries, removable, the result)
        let table: &[(u8, u16, i32, i32, bool, Result<(), Errno>)] = &[
            (SKEY_NO_SENSE, 0, 0, 1, false, Ok(())),
            (SKEY_RECOVERED_ERROR, 0, 0, 1, false, Ok(())),
            (SKEY_BLANK_CHECK, 0, 0, 1, false, Ok(())),
            (SKEY_EQUAL, 0, 0, 1, false, Ok(())),
            (SKEY_NOT_READY, 0, IGNORE_NR, 1, false, Ok(())),
            (
                SKEY_NOT_READY,
                SENSE_NOT_READY_BECOMING_READY,
                0,
                1,
                false,
                Err(Errno::ERESTART),
            ),
            (
                SKEY_NOT_READY,
                SENSE_NOT_READY_BECOMING_READY,
                0,
                0,
                false,
                Err(Errno::EIO),
            ),
            (
                SKEY_NOT_READY,
                SENSE_NOMEDIUM,
                0,
                1,
                false,
                Err(Errno::ENOMEDIUM),
            ),
            (SKEY_NOT_READY, 0x9999, 0, 1, false, Err(Errno::EIO)),
            (
                SKEY_MEDIUM_ERROR,
                SENSE_NOMEDIUM_TOPEN,
                0,
                1,
                false,
                Err(Errno::ENOMEDIUM),
            ),
            (
                SKEY_MEDIUM_ERROR,
                SENSE_BAD_MEDIUM,
                0,
                1,
                false,
                Err(Errno::EMEDIUMTYPE),
            ),
            (SKEY_MEDIUM_ERROR, 0x1100, 0, 1, false, Err(Errno::EIO)),
            (
                SKEY_ILLEGAL_REQUEST,
                0x2400,
                0,
                1,
                false,
                Err(Errno::EINVAL),
            ),
            (SKEY_ILLEGAL_REQUEST, 0x2400, IGNORE_IR, 1, false, Ok(())),
            (
                SKEY_ILLEGAL_REQUEST,
                SENSE_MEDIUM_REMOVAL_PREVENTED,
                0,
                1,
                false,
                Err(Errno::EBUSY),
            ),
            (
                SKEY_UNIT_ATTENTION,
                SENSE_POWER_ON,
                0,
                1,
                true,
                Err(Errno::ERESTART),
            ),
            (
                SKEY_UNIT_ATTENTION,
                0x2800,
                0,
                1,
                false,
                Err(Errno::ERESTART),
            ),
            (SKEY_UNIT_ATTENTION, 0x2800, 0, 1, true, Err(Errno::EIO)),
            (
                SKEY_UNIT_ATTENTION,
                0x2800,
                IGNORE_MC,
                1,
                true,
                Err(Errno::ERESTART),
            ),
            (SKEY_WRITE_PROTECT, 0, 0, 1, false, Err(Errno::EROFS)),
            (SKEY_ABORTED_COMMAND, 0, 0, 1, false, Err(Errno::ERESTART)),
            (SKEY_VOLUME_OVERFLOW, 0, 0, 1, false, Err(Errno::ENOSPC)),
            (
                SKEY_HARDWARE_ERROR,
                SENSE_CARTRIDGE_FAULT,
                0,
                1,
                false,
                Err(Errno::EMEDIUMTYPE),
            ),
            (SKEY_HARDWARE_ERROR, 0x4400, 0, 1, false, Err(Errno::EIO)),
            (0x09, 0, 0, 1, false, Err(Errno::EIO)),
        ];
        let (_st, link) = fake_link(b"fkn0", 0);
        let mut xs = scsi_xs_get(&link, SCSI_NOSLEEP).expect("xs");
        for (i, &(skey, code, flags, retries, removable, want)) in table.iter().enumerate() {
            if removable {
                link.flags_set(SDEV_REMOVABLE);
            } else {
                link.flags_clr(SDEV_REMOVABLE);
            }
            link.flags_set(SDEV_MEDIA_LOADED);
            xs.flags = flags | SCSI_NOSLEEP | SCSI_SILENT;
            xs.retries = retries;
            xs.sense = sense(skey, code);
            assert_eq!(scsi_interpret_sense(&mut xs), want, "row {i}");
            let unloaded = want == Err(Errno::ENOMEDIUM)
                || (skey == SKEY_UNIT_ATTENTION && removable && code != SENSE_POWER_ON);
            assert_eq!(!link.flags_isset(SDEV_MEDIA_LOADED), unloaded, "row {i}");
        }

        // Not a current or deferred error: EIO.
        xs.sense = sense(SKEY_NO_SENSE, 0);
        xs.sense.error_code = 0x05;
        assert_eq!(scsi_interpret_sense(&mut xs), Err(Errno::EIO));

        // No sense and nothing moved: not a short read.
        xs.sense = sense(SKEY_NO_SENSE, 0);
        xs.datalen = 512;
        xs.resid = 512;
        assert_eq!(scsi_interpret_sense(&mut xs), Ok(()));
        assert_eq!(xs.resid, 0);
        xs.datalen = 0;
        scsi_xs_put(xs);
    }

    #[test]
    fn scsi_delay_follows_the_flags() {
        let (_st, link) = fake_link(b"fkw0", 0);
        let mut xs = scsi_xs_get(&link, SCSI_NOSLEEP).expect("xs");
        xs.flags = SCSI_NOSLEEP;
        assert_eq!(scsi_delay(&xs, 1), Err(Errno::ERESTART));
        xs.flags = SCSI_AUTOCONF;
        assert_eq!(scsi_delay(&xs, 1), Err(Errno::EIO));
        xs.flags = SCSI_POLL;
        assert_eq!(scsi_delay(&xs, 0), Err(Errno::ERESTART));
        scsi_xs_put(xs);
    }

    #[test]
    fn print_sense_prints_the_c_lines() {
        let (_st, link) = fake_link(b"fkps0", 0);
        let mut xs = scsi_xs_get(&link, SCSI_NOSLEEP).expect("xs");
        xs.cmd.opcode = INQUIRY;
        xs.sense = sense(SKEY_ILLEGAL_REQUEST, 0x2400);
        xs.sense.sense_key_spec_1 = SSD_SCS_VALID | SSD_SCS_CDB_ERROR | SSD_SCS_VALID_BIT_INDEX | 3;
        xs.sense.sense_key_spec_3 = 2;
        xs.sense.fru = 0x1f;
        let asc = if cfg!(feature = "scsiterse") {
            "     ASC/ASCQ: ASC 0x24 ASCQ 0x00\n"
        } else {
            "     ASC/ASCQ: Illegal Field in CDB\n"
        };
        // Each a printf of its own (other tests print between them).
        let lines = [
            "probe(fkps0:1:0): ",
            "Check Condition (error 0x70) on opcode 0x12\n",
            "    SENSE KEY: Illegal Request\n",
            "     FRU CODE: 0x1f\n",
            "         SKSV: Error in CDB, Offset 2, bit 3\n",
            asc,
        ];
        let before: Vec<usize> = lines
            .iter()
            .map(|l| crate::testutil::printf_count(l))
            .collect();
        // Through scsi_interpret_sense, which prints unless SCSI_SILENT.
        xs.flags = SCSI_NOSLEEP;
        assert_eq!(scsi_interpret_sense(&mut xs), Err(Errno::EINVAL));
        for (l, b) in lines.iter().zip(before) {
            assert_eq!(crate::testutil::printf_count(l), b + 1, "{l}");
        }
        scsi_xs_put(xs);
    }

    #[test]
    fn decode_sense_and_asc2ascii() {
        assert_eq!(std::format!("{}", AltHex(0)), "0");
        assert_eq!(std::format!("{}", AltHex(0x70)), "0x70");

        let mut s = sense(SKEY_RECOVERED_ERROR, 0);
        s.sense_key_spec_1 = SSD_SCS_VALID;
        s.sense_key_spec_2 = 1;
        s.sense_key_spec_3 = 2;
        assert_eq!(
            cstr(&scsi_decode_sense(&s, DECODE_SKSV)),
            b"Actual Retry Count: 258"
        );
        assert_eq!(
            cstr(&scsi_decode_sense(&s, DECODE_SENSE_KEY)),
            b"Soft Error"
        );
        s.flags = SKEY_NOT_READY;
        assert_eq!(
            cstr(&scsi_decode_sense(&s, DECODE_SKSV)),
            b"Progress Indicator: 258"
        );
        s.extra_len = 8;
        assert_eq!(cstr(&scsi_decode_sense(&s, DECODE_SKSV)), b"");
        assert_eq!(cstr(&scsi_decode_sense(&s, 9)), b"");

        let mut out = [0u8; 132];
        asc2ascii(0xff, 0xfe, &mut out);
        assert_eq!(cstr(&out), b"ASC 0xff ASCQ 0xfe");
        #[cfg(not(feature = "scsiterse"))]
        {
            let mut out = [0u8; 132];
            asc2ascii(0x40, 0x81, &mut out);
            assert_eq!(cstr(&out), b"Diagnostic Failure on Component 0x81");
            let mut out = [0u8; 132];
            asc2ascii(0x04, 0x01, &mut out);
            assert_eq!(cstr(&out), b"Logical Unit Is in Process Of Becoming Ready");
        }
    }

    #[test]
    fn copy_internal_data_needs_a_buffer() {
        let (_st, link) = fake_link(b"fkid0", 0);
        let mut xs = scsi_xs_get(&link, SCSI_NOSLEEP).expect("xs");
        let msg = "probe(fkid0:1:0): uio internal data copy not supported\n";
        let before = crate::testutil::printf_count(msg);
        scsi_copy_internal_data(&mut xs, &[1, 2, 3]);
        assert_eq!(crate::testutil::printf_count(msg), before + 1);

        xs.data = XsData::Owned(MArray::new(M_DEVBUF, M_WAITOK, 8, |_| 0).expect("buf"));
        xs.datalen = 8;
        scsi_copy_internal_data(&mut xs, &[1, 2, 3]);
        assert_eq!(xs.resid, 5);
        assert_eq!(xs.data_bytes(), Some([1, 2, 3, 0, 0, 0, 0, 0].as_slice()));
        scsi_xs_put(xs);
    }

    #[test]
    fn rw_decode_reads_the_four_cdbs() {
        let mut cmd: ScsiGeneric = hal::user::zeroed();
        let b = hal::user::bytes_of_mut(core::slice::from_mut(&mut cmd));
        b[..6].copy_from_slice(&[READ_COMMAND, 0xff, 0x12, 0x34, 0, 0]);
        assert_eq!(scsi_cmd_rw_decode(&cmd), (0x1f1234, 0x100));
        let b = hal::user::bytes_of_mut(core::slice::from_mut(&mut cmd));
        b[..10].copy_from_slice(&[WRITE_10, 0, 0, 1, 0, 0, 0, 0, 8, 0]);
        assert_eq!(scsi_cmd_rw_decode(&cmd), (0x10000, 8));
        let b = hal::user::bytes_of_mut(core::slice::from_mut(&mut cmd));
        b[..12].copy_from_slice(&[READ_12, 0, 0, 0, 0, 9, 0, 0, 1, 0, 0, 0]);
        assert_eq!(scsi_cmd_rw_decode(&cmd), (9, 0x100));
        let b = hal::user::bytes_of_mut(core::slice::from_mut(&mut cmd));
        b[..16].copy_from_slice(&[READ_16, 0, 0, 0, 0, 1, 0, 0, 0, 0, 0, 0, 0, 4, 0, 0]);
        assert_eq!(scsi_cmd_rw_decode(&cmd), (1 << 32, 4));
    }

    #[test]
    #[should_panic(expected = "scsi_cmd_rw_decode: bad opcode 0x12")]
    fn rw_decode_panics_on_another_opcode() {
        let mut cmd: ScsiGeneric = hal::user::zeroed();
        cmd.opcode = INQUIRY;
        let _ = scsi_cmd_rw_decode(&cmd);
    }
}
/* </TESTS> */
