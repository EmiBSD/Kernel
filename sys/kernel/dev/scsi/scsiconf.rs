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
 * Copyright (c) 1993, 1994, 1995 Charles Hannum.  All rights reserved.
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
 *	This product includes software developed by Charles Hannum.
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
 * Originally written by Julian Elischer (julian@tfs.com)
 * for TRW Financial Systems for use under the MACH(2.5) operating system.
 *
 * TRW Financial Systems, in accordance with their agreement with Carnegie
 * Mellon University, makes this software available to CMU to distribute
 * or use in any manner that they see fit as long as this message is kept with
 * the software. For this reason TFS also grants any other persons or
 * organisations permission to use or modify this software.
 *
 * TFS supplies this software to be publicly redistributed
 * on the understanding that TFS is not responsible for the correct
 * functioning of this software in any circumstances.
 *
 * Ported to run under 386BSD by Julian Elischer (julian@tfs.com) Sept 1992
 */

/*
 * Copyright (c) 1994 Charles Hannum.  All rights reserved.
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
 *	This product includes software developed by Charles Hannum.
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
 * Originally written by Julian Elischer (julian@tfs.com)
 * for TRW Financial Systems for use under the MACH(2.5) operating system.
 *
 * TRW Financial Systems, in accordance with their agreement with Carnegie
 * Mellon University, makes this software available to CMU to distribute
 * or use in any manner that they see fit as long as this message is kept with
 * the software. For this reason TFS also grants any other persons or
 * organisations permission to use or modify this software.
 *
 * TFS supplies this software to be publicly redistributed
 * on the understanding that TFS is not responsible for the correct
 * functioning of this software in any circumstances.
 *
 * Ported to run under 386BSD by Julian Elischer (julian@tfs.com) Sept 1992
 */
/* </LICENSES> */

/* <CODE> */
//! `<scsi/scsiconf.h>`: the SCSI midlayer's structures, which connect an adapter (host bus
//! adapter) driver, the `scsibus` above it and the device drivers (`sd`, `cd`, ...) attached
//! to its LUNs: the adapter's entry points ([`ScsiAdapter`]), one link per LUN
//! ([`ScsiLink`]), one transfer per command ([`ScsiXfer`]), the I/O pools and their handlers
//! that meter the adapter's openings ([`ScsiIopool`], [`ScsiIohandler`],
//! [`ScsiXshandler`]), the bus's attach arguments and the big-endian helpers (`_lto4b`,
//! `_4btol`, ...) every CDB uses. The functions the header declares are `scsi_base`'s (the
//! pools, the transfers, the common commands), `scsi_ioctl`'s and, for `scsiconf.c` (probe,
//! attach, detach, the quirk table), this file's second half (N7.4a2).
//!
//! Upstream: sys/scsi/scsiconf.h @ 3ce1f3f79392
//! Upstream: sys/scsi/scsiconf.c @ 3ce1f3f79392
//! LZ: sys/scsi/scsiconf.rs@e8249449d905
//!
//! ## Deviations
//! - `struct scsi_adapter` is the trait [`ScsiAdapter`]: the adapter's softc is the
//!   implementing value (`saa_adapter_softc` and `sb_adapter_softc` go), and a NULL entry
//!   point is the trait's default method, which does what the C does for NULL (`dev_probe`
//!   0, `ioctl` `ENOTTY` as `scsibusbioctl` and `scsi_do_ioctl` answer, nothing for
//!   `dev_minphys` and `dev_free`).
//! - `struct scsi_iopool`'s `io_get`/`io_put` and `iocookie` are the trait [`IoSource`],
//!   whose value is the cookie; a pool without one is `scsi_default_get`/
//!   `scsi_default_put`'s (an opening per command, the io [`SCSI_IOPOOL_POISON`]).
//! - The `void *` io (`io_get`'s result, `xs->io`) is [`ScsiIo`], a word only the adapter
//!   that made it interprets; 0 is never one (the C's NULL is `None`).
//! - A handler's `handler` and `cookie` are a closed set of kinds ([`IohKind`]): the two
//!   movers of `scsi_io_get` and `scsi_xs_get`, an [`ScsiXshandler`]'s `fn(owner, xs)` and an
//!   external handler's `fn(owner, io)` (mpi(4)'s), the owner a counted handle. The C tells
//!   them apart by comparing `handler` with `scsi_xs_get_done`/`scsi_xsh_ioh`; here the kind
//!   says it (LZ's `is_xsh` flag and its casts go). A handler is bound once
//!   (`scsi_ioh_set`, `scsi_xsh_set`): binding it again is a panic.
//! - `struct scsi_xfer` has no `stimeout` (no midlayer path arms it; an adapter keeps its
//!   timeout in its own command record until its native slice) and no `cookie`: the
//!   issuer's softc is [`ScsiXfer::owner`], a counted handle, and `scsi_xs_sync`'s
//!   rendezvous is the link's ([`ScsiLink::sync`]). `xfer_list` (`SIMPLEQ_ENTRY`) is gone: an
//!   adapter queues the boxes in its own structure.
//! - `xs->data`/`xs->datalen` are [`XsData`] and `datalen`: the midlayer's own buffer (the
//!   C's `dma_alloc`ed reply), the buffer of `xs->bp`, or an address range (a dump); an
//!   adapter reads the kernel address and length with [`ScsiXfer::data_kva`], the midlayer
//!   the bytes of its own buffer. No uio form, as the C (`scsi_copy_internal_data` prints
//!   "uio internal data copy not supported").
//! - `link->device_softc` is the attached device's [`DevRef`] ([`ScsiLink::set_dev`]), read
//!   by `sc_print_addr` for its name; a driver reaches its softc from a transfer through
//!   [`ScsiXfer::owner`].
//! - `link->bus` is the bus's shared words ([`BusShared`]), the adapter and its parent's name
//!   among them; the softc of `scsibus` holds the link chain (N7.4a2).
//! - `link->interpret_sense` is set once, by the driver that attaches (`sd`, `cd`, `ch`,
//!   `st`); unset, `scsi_base` uses `scsi_interpret_sense`, which `scsi_probe_link` sets.
//! - `link->pool` is set once, by the adapter's `dev_probe` (softraid(4)) or by
//!   `scsi_probe_link` (the bus's pool, else one of the link's own with `SDEV_OWN_IOPL`),
//!   with the link's `running` and `pending` beside it under the pool's mutex.
//! - `link->state`, `flags`, `quirks` and `openings` are atomics (the C writes them under the
//!   kernel lock, `state` with `atomic_setbits_int`); `inqdata`, `id` and `device_softc`
//!   are under an IPL_BIO mutex each and read as copies or counted handles.
//! - `struct devid` is a counted value ([`DevidRef`]) whose identifier bytes are its own
//!   array (LZ's trailing bytes, `d_refcount` and `d_len` go: [`Devid::d_len`] is the array's
//!   length); `devid_alloc`, `devid_copy` and `devid_free` are `scsiconf.c`'s (N7.4a2).
//! - `struct scsi_inquiry_pattern`'s strings are byte slices without the NUL.
//! - `_lto2b` ... `_8btol` take and return slices; they index the first 2..8 bytes (a
//!   shorter slice panics). `SID_ANSII_REV(x)` and `SID_RESPONSE_FORMAT(x)` are `const fn`s
//!   ([`sid_ansii_rev`], [`sid_response_format`]).
//! - The prototypes of the header are not repeated: Rust needs none.
//!
//! ## Redesign
//! - N7.4a1 (U97): a transfer is an owned box ([`XsBox`], a `scsi_xfer_pool` item) that moves
//!   from its issuer into the adapter (`scsi_cmd`), back through `scsi_done` into its
//!   [`Done`], and is given back by `scsi_xs_put`: one owner at a time, as every path of the
//!   C, so its fields are plain (LZ's `Cell`s, raw data pointer and `&'static ScsiXfer` go)
//!   and a second `scsi_done` cannot be written.
//! - The link is counted ([`LinkRef`]) and holds its pool ([`PoolRef`]) and its bus
//!   ([`BusRef`]): LZ's `&'static` links, pools and softcs, valid by the C's contract only,
//!   become handles that keep what they name alive. A link holds a handler queue (a
//!   `PinList`), so it is not `Unpin`, and an `MArc<ScsiLink>` in a transfer would take the
//!   box's `&mut` away: [`LinkRef`] is the link's erased handle, whose `Deref` checks the
//!   type at each call (one comparison of the type's identity through the handle's table,
//!   where the C reads `xs->sc_link`: the cost N7.4a1 accepts, named here).
//! - The pool's mutex (`iopl->mtx`, IPL_BIO) owns the pool's `running`; the pool's and the
//!   links' handler queues are `PinList`s bound to it; a link's `running` and `pending`
//!   ([`LinkQ`]) are guarded by the same mutex, as the C guards them. A handler's queue state
//!   and a mover's io are atomics written under it, so a handler at the head of a queue is
//!   read and delivered in one critical section.
//! - The synchronous wait (U98): a finished `scsi_xs_sync` transfer is pushed on its link's
//!   chain ([`ScsiLink::sync`], IPL_BIO) and found there by its address by the sleeper.

use alloc::boxed::Box;
use core::sync::atomic::{AtomicU8, AtomicU16, AtomicU32, AtomicU64, AtomicUsize, Ordering};

use hal::cpu::intr::IPL_BIO;
use hal::ds::pinlist::{PinEntry, PinList};
use hal::mem::malloc::{MArc, MArray};
use hal::mem::pod;
use hal::mem::pool::{AnyArc, PoolBox};
use hal::sync::mutex::Mutexed;
use hal::sync::once::OnceStatic;
use hal::sync::rwlock::Guarded;
use hal::sync::slot::LoanSlot;
use sysdefs::base::errno::Errno;
use sysdefs::base::pod::AbiPod;

use crate::assert::kpanic;
use crate::dev::device::{Bus, DevRef, M_DEVBUF};
use crate::dev::scsi::scsi_all::{
    SID_ANSII, SID_REMOVABLE, SID_RESPONSE_DATA_FMT, ScsiGeneric, ScsiInquiryData, ScsiSenseData,
    T_FIXED, T_REMOV,
};
use crate::fs::buf::{Buf, BufRef};

/// `DEVID_NONE`: no identifier.
pub const DEVID_NONE: u8 = 0;
/// `DEVID_NAA`: a Network Address Authority identifier.
pub const DEVID_NAA: u8 = 1;
/// `DEVID_EUI`: an IEEE EUI-64.
pub const DEVID_EUI: u8 = 2;
/// `DEVID_T10`: a T10 vendor identifier.
pub const DEVID_T10: u8 = 3;
/// `DEVID_SERIAL`: the unit serial number (VPD page 0x80).
pub const DEVID_SERIAL: u8 = 4;
/// `DEVID_WWN`: the port and node world wide names.
pub const DEVID_WWN: u8 = 5;

/// `DEVID_F_PRINT`: the identifier is printable.
pub const DEVID_F_PRINT: u8 = 1 << 0;

/// `SDEV_S_DYING` (`link->state`): the link is being detached.
pub const SDEV_S_DYING: u32 = 1 << 1;

/// `SDEV_REMOVABLE` (`link->flags`): the media can be removed.
pub const SDEV_REMOVABLE: u16 = 0x0001;
/// `SDEV_MEDIA_LOADED`: the device figures the media is loaded.
pub const SDEV_MEDIA_LOADED: u16 = 0x0002;
/// `SDEV_READONLY`: the device is read-only.
pub const SDEV_READONLY: u16 = 0x0004;
/// `SDEV_OPEN`: at least one open session.
pub const SDEV_OPEN: u16 = 0x0008;
/// `SDEV_DBX`: the debugging flags (`scsi_debug.h`).
pub const SDEV_DBX: u16 = 0x00f0;
/// `SDEV_EJECTING`: the media is being ejected.
pub const SDEV_EJECTING: u16 = 0x0100;
/// `SDEV_ATAPI`: the device is ATAPI.
pub const SDEV_ATAPI: u16 = 0x0200;
/// `SDEV_UMASS`: the device is a USB mass storage device.
pub const SDEV_UMASS: u16 = 0x0400;
/// `SDEV_VIRTUAL`: a virtual device (no real SCSI target behind it).
pub const SDEV_VIRTUAL: u16 = 0x0800;
/// `SDEV_OWN_IOPL`: the link's io pool is its own, made by `scsi_probe_link`.
pub const SDEV_OWN_IOPL: u16 = 0x1000;
/// `SDEV_UFI`: a USB floppy (UFI) device.
pub const SDEV_UFI: u16 = 0x2000;

/// `SDEV_AUTOSAVE` (`link->quirks`): do implicit SAVE POINTERS.
pub const SDEV_AUTOSAVE: u16 = 0x0001;
/// `SDEV_NOSYNC`: does not grok SDTR.
pub const SDEV_NOSYNC: u16 = 0x0002;
/// `SDEV_NOWIDE`: does not grok WDTR.
pub const SDEV_NOWIDE: u16 = 0x0004;
/// `SDEV_NOTAGS`: lies about having tagged queueing.
pub const SDEV_NOTAGS: u16 = 0x0008;
/// `SDEV_NOSYNCCACHE`: no SYNCHRONIZE CACHE.
pub const SDEV_NOSYNCCACHE: u16 = 0x0010;
/// `ADEV_NOSENSE`: no request sense: ATAPI.
pub const ADEV_NOSENSE: u16 = 0x0020;
/// `ADEV_LITTLETOC`: little-endian TOC: ATAPI.
pub const ADEV_LITTLETOC: u16 = 0x0040;
/// `ADEV_NOCAPACITY`: no READ CAPACITY.
pub const ADEV_NOCAPACITY: u16 = 0x0080;
/// `ADEV_NODOORLOCK`: no PREVENT ALLOW MEDIUM REMOVAL.
pub const ADEV_NODOORLOCK: u16 = 0x0100;

/// `SDEV_NO_ADAPTER_TARGET`: `saa_adapter_target` when the adapter is no target.
pub const SDEV_NO_ADAPTER_TARGET: u16 = 0xffff;

/// `SCSI_NOSLEEP` (`xs->flags`): do not sleep.
pub const SCSI_NOSLEEP: i32 = 0x00001;
/// `SCSI_POLL`: poll for completion.
pub const SCSI_POLL: i32 = 0x00002;
/// `SCSI_AUTOCONF`: `SCSI_NOSLEEP | SCSI_POLL`, the flags of autoconfiguration.
pub const SCSI_AUTOCONF: i32 = 0x00003;
/// `ITSDONE`: the transfer is completed.
pub const ITSDONE: i32 = 0x00008;
/// `SCSI_SILENT`: do not report errors to the console.
pub const SCSI_SILENT: i32 = 0x00020;
/// `SCSI_IGNORE_NOT_READY`: ignore NOT READY.
pub const SCSI_IGNORE_NOT_READY: i32 = 0x00040;
/// `SCSI_IGNORE_MEDIA_CHANGE`: ignore MEDIA CHANGE.
pub const SCSI_IGNORE_MEDIA_CHANGE: i32 = 0x00080;
/// `SCSI_IGNORE_ILLEGAL_REQUEST`: ignore ILLEGAL REQUEST.
pub const SCSI_IGNORE_ILLEGAL_REQUEST: i32 = 0x00100;
/// `SCSI_RESET`: reset the device in question.
pub const SCSI_RESET: i32 = 0x00200;
/// `SCSI_DATA_IN`: expect data to come in.
pub const SCSI_DATA_IN: i32 = 0x00800;
/// `SCSI_DATA_OUT`: expect data to flow out.
pub const SCSI_DATA_OUT: i32 = 0x01000;
/// `SCSI_TARGET`: this command is targeted to us.
pub const SCSI_TARGET: i32 = 0x02000;
/// `SCSI_ESCAPE`: an escape operation (`SCSI_OP_*`), not a command.
pub const SCSI_ESCAPE: i32 = 0x04000;
/// `SCSI_PRIVATE`: the flags the adapter may use as it likes.
pub const SCSI_PRIVATE: i32 = 0xf0000;

/// `SCSI_OP_TARGET`: an escape op-code.
pub const SCSI_OP_TARGET: i32 = 0x0001;
/// `SCSI_OP_RESET`: an escape op-code.
pub const SCSI_OP_RESET: i32 = 0x0002;
/// `SCSI_OP_BDINFO`: an escape op-code.
pub const SCSI_OP_BDINFO: i32 = 0x0003;

/// `XS_NOERROR` (`xs->error`): there is no error, (sense is invalid).
pub const XS_NOERROR: i32 = 0;
/// `XS_SENSE`: check the returned sense for the error.
pub const XS_SENSE: i32 = 1;
/// `XS_DRIVER_STUFFUP`: the driver failed to perform the operation.
pub const XS_DRIVER_STUFFUP: i32 = 2;
/// `XS_SELTIMEOUT`: the device timed out: turned off?
pub const XS_SELTIMEOUT: i32 = 3;
/// `XS_TIMEOUT`: the timeout was caught in the adapter.
pub const XS_TIMEOUT: i32 = 4;
/// `XS_BUSY`: the device busy, try again later?
pub const XS_BUSY: i32 = 5;
/// `XS_SHORTSENSE`: check the ATAPI sense for the error.
pub const XS_SHORTSENSE: i32 = 6;
/// `XS_RESET`: the bus was reset; possible retry the command.
pub const XS_RESET: i32 = 8;

/// `TEST_READY_RETRIES`: the retries of `scsi_test_unit_ready`'s callers.
pub const TEST_READY_RETRIES: i32 = 5;
/// `SCSI_RETRIES`: the retries `scsi_xs_get` gives a transfer.
pub const SCSI_RETRIES: i32 = 4;

/// `SCSI_REV_0`: the device conforms to no standard.
pub const SCSI_REV_0: u8 = 0x00;
/// `SCSI_REV_1`: SCSI-1.
pub const SCSI_REV_1: u8 = 0x01;
/// `SCSI_REV_2`: SCSI-2.
pub const SCSI_REV_2: u8 = 0x02;
/// `SCSI_REV_SPC`: SPC.
pub const SCSI_REV_SPC: u8 = 0x03;
/// `SCSI_REV_SPC2`: SPC-2.
pub const SCSI_REV_SPC2: u8 = 0x04;
/// `SCSI_REV_SPC3`: SPC-3.
pub const SCSI_REV_SPC3: u8 = 0x05;
/// `SCSI_REV_SPC4`: SPC-4.
pub const SCSI_REV_SPC4: u8 = 0x06;
/// `SCSI_REV_SPC5`: SPC-5.
pub const SCSI_REV_SPC5: u8 = 0x07;

/// `RUNQ_IDLE` (`ioh->q_state`): on no queue.
pub(crate) const RUNQ_IDLE: u8 = 0;
/// `RUNQ_LINKQ`: on its link's queue, waiting for an opening.
pub(crate) const RUNQ_LINKQ: u8 = 1;
/// `RUNQ_POOLQ`: on its pool's queue, waiting for an io.
pub(crate) const RUNQ_POOLQ: u8 = 2;

/// `SCSI_IOPOOL_POISON`: the io of a pool that has no io source (`scsi_default_get`), one
/// per opening the link's `openings` meter.
pub const SCSI_IOPOOL_POISON: ScsiIo = ScsiIo(0x5c5);

/// `struct devid`: a device identifier, counted ([`DevidRef`]); its bytes are its own.
pub struct Devid {
    /// `d_type`: `DEVID_*`.
    pub d_type: u8,
    /// `d_flags`: `DEVID_F_PRINT`.
    pub d_flags: u8,
    /// The identifier (the C's `d_len` bytes after the header).
    id: MArray<u8>,
}

impl Devid {
    /// A device identifier of `d_type` and `d_flags` over `id`'s bytes (`devid_alloc`'s
    /// value; the allocation is `scsiconf.c`'s).
    pub fn new(d_type: u8, d_flags: u8, id: MArray<u8>) -> Self {
        Self {
            d_type,
            d_flags,
            id,
        }
    }

    /// `d_len`: the identifier's length.
    pub fn d_len(&self) -> usize {
        self.id.len()
    }

    /// The identifier bytes (`(u_int8_t *)(d + 1)`).
    pub fn id(&self) -> &[u8] {
        &self.id
    }
}

/// A counted device identifier: `devid_copy` is a clone, `devid_free` a drop.
pub type DevidRef = MArc<Devid>;

/// `void *` io: the resource an [`IoSource`] hands out for one command (an adapter's command
/// control block, or [`SCSI_IOPOOL_POISON`]); a word only its maker interprets, never 0.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ScsiIo(pub usize);

/// `int (*interpret_sense)(struct scsi_xfer *)`: a device driver's own reading of a sense
/// (`sd_interpret_sense`, `cd_interpret_sense`): `Err(ERESTART)` to retry,
/// `Err(EJUSTRETURN)` to let `scsi_interpret_sense` decide.
pub type ScsiInterpretSenseFn = fn(xs: &mut ScsiXfer) -> Result<(), Errno>;

/// An [`ScsiXshandler`]'s `handler`: called with its owner (the driver's softc) and the
/// transfer the pool found for it (`sdstart`, `cdstart`).
pub type XshFn = fn(owner: AnyArc, xs: XsBox);

/// `void (*handler)(void *, void *)` of an external [`ScsiIohandler`]: called with its owner
/// and the io, `None` when the pool is destroyed under it.
pub type ScsiIohFn = fn(owner: AnyArc, io: Option<ScsiIo>);

/// A transfer: `scsi_xfer_pool`'s item, owned by one party at a time (the module's
/// redesign).
pub type XsBox = PoolBox<ScsiXfer>;

/// A counted io pool.
pub type PoolRef = MArc<ScsiIopool>;

/// The bus's shared words, counted: the bus's softc and each of its links hold one.
pub type BusRef = MArc<BusShared>;

/// `xs->data`/`xs->datalen`'s buffer.
pub enum XsData {
    /// No data (`xs->data == NULL`).
    None,
    /// The midlayer's own buffer: a reply it reads (INQUIRY, MODE SENSE, READ CAPACITY,
    /// the C's `dma_alloc`) or a page it sends (MODE SELECT).
    Owned(MArray<u8>),
    /// The buffer of `xs.bp` (`xs->data = bp->b_data`).
    Buf,
    /// A kernel address range the issuer keeps valid until the transfer is done (a crash
    /// dump's pages).
    Range {
        /// The kernel virtual address.
        addr: usize,
        /// The length in bytes.
        len: usize,
    },
}

/// `xs->done`: what `scsi_done` does with the transfer.
#[derive(Clone, Copy)]
pub enum Done {
    /// No routine set (the C's NULL `done`, which `scsi_done` would call): a panic.
    Unset,
    /// `scsi_xs_sync_done`: the transfer goes back to the sleeper of `scsi_xs_sync`.
    Sync,
    /// The issuer's routine (`sd_buf_done`, `cd_buf_done`), which owns the box from then on.
    Call(fn(XsBox)),
}

/// `struct scsi_xfer`: one command, its data and its result (the module's redesign: an
/// owned box, plain fields).
pub struct ScsiXfer {
    /// `flags`: `SCSI_*`, `ITSDONE`.
    pub flags: i32,
    /// `sc_link`: `None` only once `scsi_xs_put` took it.
    link: Option<LinkRef>,
    /// `retries`: the retries left.
    pub retries: i32,
    /// `timeout`: in milliseconds, for the adapter to arm.
    pub timeout: i32,
    /// `cmd`: the CDB.
    pub cmd: ScsiGeneric,
    /// `cmdlen`: its length.
    pub cmdlen: usize,
    /// `data`: the data buffer.
    pub data: XsData,
    /// `datalen`: the data's length.
    pub datalen: usize,
    /// `resid`: how much the adapter did not move.
    pub resid: usize,
    /// `error`: `XS_*`, the adapter's report.
    pub error: i32,
    /// `bp`: the buffer this command is for, if any.
    pub bp: Option<BufRef>,
    /// `sense`: the sense data of an `XS_SENSE`.
    pub sense: ScsiSenseData,
    /// `status`: the SCSI status byte.
    pub status: u8,
    /// The issuer's softc, for its `done` (the C's `xs->sc_link->device_softc` and
    /// `xs->cookie`).
    pub owner: Option<AnyArc>,
    /// `done`.
    pub done: Done,
    /// `io`: the opening the command runs in.
    pub io: Option<ScsiIo>,
    /// The next finished synchronous transfer on the link's chain ([`ScsiLink::sync`]).
    pub(crate) next: Option<XsBox>,
}

impl ScsiXfer {
    /// `scsi_xs_io`'s fresh transfer: zeroed (`PR_ZERO`), then `flags`, `sc_link`,
    /// `retries = SCSI_RETRIES`, `timeout = 10000` and `io`.
    pub(crate) fn new(link: LinkRef, flags: i32, io: Option<ScsiIo>) -> Self {
        Self {
            flags,
            link: Some(link),
            retries: SCSI_RETRIES,
            timeout: 10000,
            cmd: ScsiGeneric::default(),
            cmdlen: 0,
            data: XsData::None,
            datalen: 0,
            resid: 0,
            error: XS_NOERROR,
            bp: None,
            sense: ScsiSenseData::new(),
            status: 0,
            owner: None,
            done: Done::Unset,
            io,
            next: None,
        }
    }

    /// `xs->sc_link`.
    pub fn link(&self) -> &LinkRef {
        match &self.link {
            Some(link) => link,
            None => kpanic(format_args!("scsi_xfer without a link")),
        }
    }

    /// The link, taken for `scsi_xs_put` (the transfer goes back to its pool).
    pub(crate) fn take_link(&mut self) -> Option<LinkRef> {
        self.link.take()
    }

    /// `xs->data` and `xs->datalen` as a kernel address and length, for an adapter that maps
    /// the data or copies it: numbers, never a slice; `None` for no data.
    pub fn data_kva(&self) -> Option<(usize, usize)> {
        match &self.data {
            XsData::None => None,
            XsData::Owned(a) => Some((a.as_ptr().addr(), self.datalen.min(a.len()))),
            XsData::Buf => self
                .bp
                .as_ref()
                .map(|bp| (bp.buf().data_addr(), self.datalen)),
            XsData::Range { addr, len } => Some((*addr, self.datalen.min(*len))),
        }
    }

    /// The midlayer's own buffer, `datalen` bytes of it (`None` for any other data).
    pub fn data_bytes(&self) -> Option<&[u8]> {
        match &self.data {
            XsData::Owned(a) => a.get(..self.datalen.min(a.len())),
            _ => None,
        }
    }

    /// The midlayer's own buffer, writable (an adapter that fills a reply by copy,
    /// `scsi_copy_internal_data`).
    pub fn data_bytes_mut(&mut self) -> Option<&mut [u8]> {
        let n = self.datalen;
        match &mut self.data {
            XsData::Owned(a) => {
                let n = n.min(a.len());
                a.get_mut(..n)
            }
            _ => None,
        }
    }

    /// `memcpy(&xs->cmd, &cdb, sizeof(cdb))`: writes a CDB into the front of `cmd` (the
    /// caller sets `cmdlen`).
    pub fn set_cmd<T: AbiPod>(&mut self, cdb: &T) {
        if !pod::put(
            hal::user::bytes_of_mut(core::slice::from_mut(&mut self.cmd)),
            0,
            cdb,
        ) {
            kpanic(format_args!(
                "scsi_xfer: a CDB longer than struct scsi_generic"
            ));
        }
    }

    /// `(struct T *)&xs->cmd`: `cmd` read as the CDB `T`.
    pub fn cmd_as<T: AbiPod>(&self) -> &T {
        match pod::view(hal::user::bytes_of(core::slice::from_ref(&self.cmd)), 0) {
            Some(c) => c,
            None => kpanic(format_args!(
                "scsi_xfer: a CDB view longer than struct scsi_generic"
            )),
        }
    }

    /// `cmd = (struct T *)&xs->cmd; cmd->... = ...;`: `cmd` changed through a `T` view.
    pub fn cmd_mut<T: AbiPod>(&mut self) -> &mut T {
        match pod::view_mut(
            hal::user::bytes_of_mut(core::slice::from_mut(&mut self.cmd)),
            0,
        ) {
            Some(c) => c,
            None => kpanic(format_args!(
                "scsi_xfer: a CDB view longer than struct scsi_generic"
            )),
        }
    }
}

/// `struct scsi_link`'s `running` and `pending`, under its pool's mutex.
#[derive(Debug, Default)]
pub(crate) struct LinkQ {
    /// `running`: `scsi_xsh_runqueue`'s pending-start count.
    pub(crate) running: u32,
    /// `pending`: the openings in use or asked for.
    pub(crate) pending: u16,
}

/// `link->pool` with the link's words its mutex guards.
pub(crate) struct LinkPool {
    /// The pool.
    pub(crate) pool: PoolRef,
    /// `running`, `pending`.
    pub(crate) lq: Guarded<LinkQ>,
}

/// `struct scsi_link`: one LUN of a target on a bus, counted ([`LinkRef`]).
pub struct ScsiLink {
    /// `bus`.
    pub bus: BusRef,
    /// `target`.
    pub target: u16,
    /// `lun`.
    pub lun: u16,
    /// `state`: `SDEV_S_*`, changed with `atomic_setbits_int`.
    pub state: AtomicU32,
    /// `openings`: the commands the device may have outstanding.
    pub openings: AtomicU16,
    /// `flags`: `SDEV_*` (written under the kernel lock, as the C).
    pub flags: AtomicU16,
    /// `quirks`: `SDEV_*`/`ADEV_*` quirks.
    pub quirks: AtomicU16,
    /// `port_wwn`.
    pub port_wwn: AtomicU64,
    /// `node_wwn`.
    pub node_wwn: AtomicU64,
    /// `inqdata`: the INQUIRY reply the probe kept.
    pub inqdata: Mutexed<ScsiInquiryData>,
    /// `id`: the device identifier, if one was found.
    id: Mutexed<Option<DevidRef>>,
    /// `device_softc`: the attached device.
    dev: Mutexed<Option<DevRef>>,
    /// `interpret_sense`, set once by the attaching driver.
    interpret_sense: OnceStatic<ScsiInterpretSenseFn>,
    /// `pool`, `running`, `pending`, set once.
    pool: OnceStatic<LinkPool>,
    /// `queue`: the transfer handlers waiting for an opening, under the pool's mutex.
    pub(crate) queue: ScsiRunq,
    /// `scsi_xs_sync`'s finished transfers, chained through `next` (U98).
    pub(crate) sync: Mutexed<Option<XsBox>>,
}

impl ScsiLink {
    /// `scsi_probe_link`'s new link: `openings`, `flags` and `quirks` from the bus, nothing
    /// else set (the pool is set once, [`ScsiLink::set_pool`]).
    pub fn new(bus: BusRef, target: u16, lun: u16) -> Self {
        let (openings, flags, quirks) = (bus.openings, bus.flags, bus.quirks);
        Self {
            bus,
            target,
            lun,
            state: AtomicU32::new(0),
            openings: AtomicU16::new(openings),
            flags: AtomicU16::new(flags),
            quirks: AtomicU16::new(quirks),
            port_wwn: AtomicU64::new(0),
            node_wwn: AtomicU64::new(0),
            inqdata: Mutexed::new(IPL_BIO, ScsiInquiryData::new()),
            id: Mutexed::new(IPL_BIO, None),
            dev: Mutexed::new(IPL_BIO, None),
            interpret_sense: OnceStatic::new(),
            pool: OnceStatic::new(),
            queue: PinList::new(),
            sync: Mutexed::new(IPL_BIO, None),
        }
    }

    /// `ISSET(link->state, bits)`.
    pub fn state_isset(&self, bits: u32) -> bool {
        self.state.load(Ordering::Relaxed) & bits != 0
    }

    /// `atomic_setbits_int(&link->state, bits)`.
    pub fn state_set(&self, bits: u32) {
        self.state.fetch_or(bits, Ordering::SeqCst);
    }

    /// `link->flags`.
    pub fn flags(&self) -> u16 {
        self.flags.load(Ordering::Relaxed)
    }

    /// `ISSET(link->flags, bits)`.
    pub fn flags_isset(&self, bits: u16) -> bool {
        self.flags() & bits != 0
    }

    /// `SET(link->flags, bits)`.
    pub fn flags_set(&self, bits: u16) {
        self.flags.fetch_or(bits, Ordering::Relaxed);
    }

    /// `CLR(link->flags, bits)`.
    pub fn flags_clr(&self, bits: u16) {
        self.flags.fetch_and(!bits, Ordering::Relaxed);
    }

    /// `link->quirks`.
    pub fn quirks(&self) -> u16 {
        self.quirks.load(Ordering::Relaxed)
    }

    /// `link->openings`.
    pub fn openings(&self) -> u16 {
        self.openings.load(Ordering::Relaxed)
    }

    /// A copy of `link->inqdata`.
    pub fn inqdata(&self) -> ScsiInquiryData {
        *self.inqdata.lock()
    }

    /// `link->id`, a counted handle.
    pub fn id(&self) -> Option<DevidRef> {
        self.id.lock().clone()
    }

    /// `link->id = id`; the identifier it held is given back.
    pub fn set_id(&self, id: Option<DevidRef>) -> Option<DevidRef> {
        core::mem::replace(&mut *self.id.lock(), id)
    }

    /// `link->device_softc`: the attached device.
    pub fn dev(&self) -> Option<DevRef> {
        self.dev.lock().clone()
    }

    /// `link->device_softc = dev` (the attach; `None` at detach, which breaks the cycle
    /// link -> device -> softc -> link); the device it named is given back.
    pub fn set_dev(&self, dev: Option<DevRef>) -> Option<DevRef> {
        core::mem::replace(&mut *self.dev.lock(), dev)
    }

    /// The attached device's name, `None` while probing (`sc_print_addr`'s "probe").
    pub fn dev_xname(&self) -> Option<[u8; 16]> {
        self.dev.lock().as_ref().map(|d| *d.xname_bytes())
    }

    /// `link->interpret_sense`, `None` for `scsi_interpret_sense`.
    pub fn interpret_sense(&self) -> Option<ScsiInterpretSenseFn> {
        self.interpret_sense.get().copied()
    }

    /// `link->interpret_sense = f`, once, by the driver that attaches.
    pub fn set_interpret_sense(&self, f: ScsiInterpretSenseFn) {
        if self.interpret_sense.set(f).is_err() {
            kpanic(format_args!("scsi_link: interpret_sense set twice"));
        }
    }

    /// Whether `link->pool` is set.
    pub fn has_pool(&self) -> bool {
        self.pool.is_set()
    }

    /// `link->pool = pool`, once: by the adapter's `dev_probe` or by `scsi_probe_link`.
    /// `false` when it was set already.
    pub fn set_pool(&self, pool: PoolRef) -> bool {
        let lq = Guarded::new_mutexed(&pool.q, LinkQ::default());
        self.pool.set(LinkPool { pool, lq }).is_ok()
    }

    /// The link's pool with its words; a link has a pool before any transfer.
    pub(crate) fn link_pool(&self) -> &LinkPool {
        match self.pool.get() {
            Some(lp) => lp,
            None => kpanic(format_args!("scsi_link: no io pool")),
        }
    }

    /// `link->pool`.
    pub fn pool(&self) -> &PoolRef {
        &self.link_pool().pool
    }
}

/// A counted [`ScsiLink`]: an erased handle (the link is not `Unpin`, the module's
/// redesign), whose `Deref` checks the type.
#[derive(Clone)]
pub struct LinkRef(AnyArc);

impl LinkRef {
    /// `malloc(sizeof(*link), M_DEVBUF, mflags)` holding `link`; `None` when `malloc` fails.
    pub fn new(link: ScsiLink, mflags: i32) -> Option<Self> {
        MArc::new(M_DEVBUF, mflags, link).map(|a| Self(MArc::erase(a)))
    }

    /// Whether two handles name the same link (`xsh->link == link`).
    pub fn ptr_eq(a: &Self, b: &Self) -> bool {
        AnyArc::ptr_eq(&a.0, &b.0)
    }

    /// The link's address, for a debugger's print only.
    pub fn addr(&self) -> usize {
        self.0.addr()
    }
}

impl core::ops::Deref for LinkRef {
    type Target = ScsiLink;

    fn deref(&self) -> &ScsiLink {
        match self.0.downcast_ref::<ScsiLink>() {
            Some(link) => link,
            None => kpanic(format_args!("LinkRef: not a scsi_link")),
        }
    }
}

/// `scsi_iopool`'s words under its mutex.
#[derive(Debug, Default)]
pub(crate) struct PoolQ {
    /// `running`: `scsi_iopool_run`'s pending-start count.
    pub(crate) running: u32,
}

/// `struct scsi_iopool`: the openings of an adapter (or of one link), handed to the
/// handlers on its queue as they come back.
pub struct ScsiIopool {
    /// `io_get`/`io_put` with `iocookie`; `None`: `scsi_default_get`/`scsi_default_put`.
    pub(crate) src: Option<Box<dyn IoSource>>,
    /// `mtx` (IPL_BIO) and `running`.
    pub(crate) q: Mutexed<PoolQ>,
    /// `queue`: the handlers waiting for an io, under `q`.
    pub(crate) queue: ScsiRunq,
}

impl ScsiIopool {
    /// `scsi_iopool_init(iopl, iocookie, io_get, io_put)`'s pool, not yet counted.
    pub(crate) fn new(src: Option<Box<dyn IoSource>>) -> Self {
        Self {
            src,
            q: Mutexed::new(IPL_BIO, PoolQ::default()),
            queue: PinList::new(),
        }
    }
}

/// What a handler is: the C's `handler` and `cookie` as a closed set (the module's
/// deviations).
pub enum IohKind {
    /// `scsi_io_get`'s mover (`scsi_io_get_done`): a sleeper on its stack, given the io.
    IoMover,
    /// `scsi_xs_get`'s mover (`scsi_xs_get_done`) for its link: a sleeper given the io.
    XsMover(LinkRef),
    /// An [`ScsiXshandler`] of a link (`scsi_xsh_ioh`): given a transfer.
    Xsh(LinkRef, XshFn),
    /// An external handler (`scsi_ioh_set` by a driver): given the io.
    Handler(ScsiIohFn),
}

/// The pool, the kind and the owner of a handler, set once (`scsi_ioh_set`, `scsi_xsh_set`).
pub(crate) struct IohBind {
    /// `pool`.
    pub(crate) pool: PoolRef,
    /// `handler`.
    pub(crate) kind: IohKind,
    /// `cookie`: the owner the handler is called with, under the pool's mutex; cleared at
    /// detach (a cycle: the owner holds the handler).
    pub(crate) owner: Guarded<Option<AnyArc>>,
}

/// `struct scsi_iohandler`: a waiter for an io on a pool's queue (or a transfer handler on a
/// link's).
pub struct ScsiIohandler {
    /// `q_entry`.
    pub(crate) entry: PinEntry<ScsiIohandler>,
    /// `q_state`: `RUNQ_*`, written under the pool's mutex.
    pub(crate) q_state: AtomicU8,
    /// A mover's io, written under the pool's mutex before it is unlinked; 0 for none.
    pub(crate) io: AtomicUsize,
    /// `pool`, `handler`, `cookie`.
    pub(crate) bind: OnceStatic<IohBind>,
}

impl ScsiIohandler {
    /// A handler on no pool (`scsi_ioh_set` binds it).
    pub const fn new() -> Self {
        Self {
            entry: PinEntry::new(),
            q_state: AtomicU8::new(RUNQ_IDLE),
            io: AtomicUsize::new(0),
            bind: OnceStatic::new(),
        }
    }

    /// Binds the handler once; `false` when it was bound already.
    pub(crate) fn bind(&self, pool: &PoolRef, kind: IohKind, owner: Option<AnyArc>) -> bool {
        let owner = Guarded::new_mutexed(&pool.q, owner);
        self.bind
            .set(IohBind {
                pool: pool.clone(),
                kind,
                owner,
            })
            .is_ok()
    }

    /// The handler's binding; a handler is bound before it is queued.
    pub(crate) fn bound(&self) -> &IohBind {
        match self.bind.get() {
            Some(b) => b,
            None => kpanic(format_args!("scsi_iohandler: not set")),
        }
    }

    /// `ioh->q_state`.
    pub(crate) fn q_state(&self) -> u8 {
        self.q_state.load(Ordering::Relaxed)
    }

    /// `ioh->q_state = state`, under the pool's mutex.
    pub(crate) fn set_q_state(&self, state: u8) {
        self.q_state.store(state, Ordering::Relaxed);
    }
}

impl Default for ScsiIohandler {
    fn default() -> Self {
        Self::new()
    }
}

hal::pin_adapter!(
    /// A pool's or a link's queue of handlers, through `q_entry`.
    pub IohList: ScsiIohandler, entry
);

/// `TAILQ_HEAD(scsi_runq, scsi_iohandler)`: a queue of handlers, bound to its pool's mutex.
pub type ScsiRunq = PinList<IohList>;

/// `struct scsi_xshandler`: a device driver's transfer handler (`sc_xsh`), pinned in its
/// softc; `scsi_xsh_set` binds it to a link, a function and the softc.
pub struct ScsiXshandler {
    /// `ioh`: its place on the link's and the pool's queues.
    pub ioh: ScsiIohandler,
}

impl ScsiXshandler {
    /// A handler on no link.
    pub const fn new() -> Self {
        Self {
            ioh: ScsiIohandler::new(),
        }
    }
}

impl Default for ScsiXshandler {
    fn default() -> Self {
        Self::new()
    }
}

/// `struct scsi_inquiry_pattern`: matching information for `scsi_inqmatch()`; the more
/// things match, the higher the configuration priority.
#[derive(Clone, Copy, Debug)]
pub struct ScsiInquiryPattern {
    /// `type`: the device type (`T_*`).
    pub r#type: u8,
    /// `removable`: `T_REMOV` or `T_FIXED`.
    pub removable: i32,
    /// `vendor`.
    pub vendor: &'static [u8],
    /// `product`.
    pub product: &'static [u8],
    /// `revision`.
    pub revision: &'static [u8],
}

/// `struct scsibus_softc`'s words every link reads (`link->bus->...`): the adapter, the
/// bus's pool and the defaults `scsibusattach` takes from its attach arguments.
pub struct BusShared {
    /// `sb_adapter` with `sb_adapter_softc`.
    pub adapter: Box<dyn ScsiAdapter>,
    /// `sb_pool`: `None` gives each link a pool of its own.
    pub pool: Option<PoolRef>,
    /// `sc_dev.dv_parent->dv_xname`: the adapter's name, for `sc_print_addr`.
    pub adapter_xname: [u8; 16],
    /// `sb_quirks`.
    pub quirks: u16,
    /// `sb_flags`.
    pub flags: u16,
    /// `sb_openings`.
    pub openings: u16,
    /// `sb_adapter_buswidth` (8 when the adapter said 0).
    pub buswidth: u16,
    /// `sb_adapter_target`.
    pub adapter_target: u16,
    /// `sb_luns` (8 when the adapter said 0).
    pub luns: u8,
}

/// `struct scsibus_attach_args`: what an adapter tells `scsibus` when it attaches one
/// (`config_found(self, &saa, scsiprint)`), as the typed aux.
pub struct ScsibusAttachArgs {
    /// `saa_adapter` with `saa_adapter_softc`, taken by `scsibusattach`.
    pub saa_adapter: LoanSlot<Option<Box<dyn ScsiAdapter>>>,
    /// `saa_pool`.
    pub saa_pool: Option<PoolRef>,
    /// `saa_wwpn`.
    pub saa_wwpn: u64,
    /// `saa_wwnn`.
    pub saa_wwnn: u64,
    /// `saa_quirks`.
    pub saa_quirks: u16,
    /// `saa_flags`.
    pub saa_flags: u16,
    /// `saa_openings`.
    pub saa_openings: u16,
    /// `saa_adapter_target`.
    pub saa_adapter_target: u16,
    /// `saa_adapter_buswidth`.
    pub saa_adapter_buswidth: u16,
    /// `saa_luns`.
    pub saa_luns: u8,
}

/// `struct scsi_attach_args`: what `scsibus` passes to the driver of a link.
pub struct ScsiAttachArgs {
    /// `sa_sc_link`.
    pub sa_sc_link: LinkRef,
}

/// config(8)'s `scsibus` attribute: the bus a link's driver (sd, cd, ...) attaches to, for a
/// [`Driver`](crate::dev::device::Driver)'s `type Bus` (N7.4b2, cd(4)'s first; N7.4a2's
/// scsibus offers its links on it).
pub struct Scsibus;

impl Bus for Scsibus {
    type Args = ScsiAttachArgs;
    const MISS: &'static str = "not a scsi device";
}

/// `struct scsi_adapter`: the entry points the midlayer and the device drivers call in the
/// adapter driver; the implementing value is the adapter's softc (`saa_adapter_softc`).
pub trait ScsiAdapter: Send + Sync + 'static {
    /// `scsi_cmd(xs)`: run the command; the transfer comes back through `scsi_done`.
    fn scsi_cmd(&self, xs: XsBox);

    /// `dev_minphys(bp, link)`: trim `bp`'s count to what the adapter moves at once (a NULL
    /// entry: nothing).
    fn dev_minphys(&self, _bp: &Buf, _link: &ScsiLink) {}

    /// `dev_probe(link)`: whether the adapter has the link (a NULL entry: 0).
    fn dev_probe(&self, _link: &ScsiLink) -> Result<(), Errno> {
        Ok(())
    }

    /// `dev_free(link)`: the link is going (a NULL entry: nothing).
    fn dev_free(&self, _link: &ScsiLink) {}

    /// `ioctl(link, cmd, addr, flag, p)` (a NULL entry: `ENOTTY`).
    fn ioctl(
        &self,
        _link: &ScsiLink,
        _cmd: u64,
        _data: &mut [u8],
        _flag: i32,
    ) -> Result<(), Errno> {
        Err(Errno::ENOTTY)
    }
}

/// `io_get`/`io_put` with `iocookie`: an io pool's source of openings (the value is the
/// cookie).
pub trait IoSource: Send + Sync + 'static {
    /// `io_get(iocookie)`: an io, `None` when none is free (run under the kernel lock).
    fn io_get(&self) -> Option<ScsiIo>;

    /// `io_put(iocookie, io)`: the io given back (run under the kernel lock).
    fn io_put(&self, io: ScsiIo);
}

/// `_lto2b`: stores the low 16 bits of `val` big-endian in `bytes[0..2]`.
pub fn _lto2b(val: u32, bytes: &mut [u8]) {
    bytes[..2].copy_from_slice(&val.to_be_bytes()[2..]);
}

/// `_lto3b`: stores the low 24 bits of `val` big-endian in `bytes[0..3]`.
pub fn _lto3b(val: u32, bytes: &mut [u8]) {
    bytes[..3].copy_from_slice(&val.to_be_bytes()[1..]);
}

/// `_lto4b`: stores `val` big-endian in `bytes[0..4]`.
pub fn _lto4b(val: u32, bytes: &mut [u8]) {
    bytes[..4].copy_from_slice(&val.to_be_bytes());
}

/// `_lto8b`: stores `val` big-endian in `bytes[0..8]`.
pub fn _lto8b(val: u64, bytes: &mut [u8]) {
    bytes[..8].copy_from_slice(&val.to_be_bytes());
}

/// The big-endian number in `bytes[..n]`, `n <= 8`.
fn btol(bytes: &[u8], n: usize) -> u64 {
    bytes[..n].iter().fold(0, |v, &b| (v << 8) | u64::from(b))
}

/// `_2btol`: the big-endian 16-bit number in `bytes[0..2]`.
pub fn _2btol(bytes: &[u8]) -> u32 {
    u32::from(u16::from_be_bytes([bytes[0], bytes[1]]))
}

/// `_3btol`: the big-endian 24-bit number in `bytes[0..3]`.
pub fn _3btol(bytes: &[u8]) -> u32 {
    u32::from_be_bytes([0, bytes[0], bytes[1], bytes[2]])
}

/// `_4btol`: the big-endian 32-bit number in `bytes[0..4]`.
pub fn _4btol(bytes: &[u8]) -> u32 {
    u32::from_be_bytes([bytes[0], bytes[1], bytes[2], bytes[3]])
}

/// `_5btol`: the big-endian 40-bit number in `bytes[0..5]`.
pub fn _5btol(bytes: &[u8]) -> u64 {
    btol(bytes, 5)
}

/// `_8btol`: the big-endian 64-bit number in `bytes[0..8]`.
pub fn _8btol(bytes: &[u8]) -> u64 {
    btol(bytes, 8)
}

/// `DEVID_CMP(_a, _b)`: whether two device identifiers name the same device (both set, and
/// the same value or the same non-`DEVID_NONE` type, length and bytes).
pub fn devid_cmp(a: Option<&DevidRef>, b: Option<&DevidRef>) -> bool {
    let (Some(a), Some(b)) = (a, b) else {
        return false;
    };
    MArc::ptr_eq(a, b) || (a.d_type != DEVID_NONE && a.d_type == b.d_type && a.id() == b.id())
}

/// `SID_ANSII_REV(x)`: the SCSI version an INQUIRY reply claims (`SCSI_REV_*`).
pub const fn sid_ansii_rev(x: &ScsiInquiryData) -> u8 {
    x.version & SID_ANSII
}

/// `SID_RESPONSE_FORMAT(x)`: the INQUIRY response data format.
pub const fn sid_response_format(x: &ScsiInquiryData) -> u8 {
    x.response_format & SID_RESPONSE_DATA_FMT
}

impl AsRef<ScsiInquiryPattern> for ScsiInquiryPattern {
    fn as_ref(&self) -> &ScsiInquiryPattern {
        self
    }
}

/// `scsi_inqmatch`: the entry of `base` that best matches the INQUIRY reply `inqbuf`, and
/// its priority (2 plus the lengths of the vendor, product and revision prefixes that
/// matched; `None` and 0 when nothing does). An earlier entry wins a tie. `base` is a table
/// of patterns, or of structures that begin with one (the C's `matchsize`; here `AsRef`
/// finds the pattern).
pub fn scsi_inqmatch<'a, T: AsRef<ScsiInquiryPattern>>(
    inqbuf: &ScsiInquiryData,
    base: &'a [T],
) -> (Option<&'a T>, i32) {
    // Include the qualifier to catch vendor-unique types.
    let removable = if inqbuf.dev_qual2 & SID_REMOVABLE != 0 {
        T_REMOV
    } else {
        T_FIXED
    };
    // `bcmp(inqbuf->vendor, match->vendor, strlen(match->vendor))`: a pattern longer than
    // its field goes on comparing the fields that follow, as the C's does.
    let bytes = hal::user::bytes_of(core::slice::from_ref(inqbuf));
    let matches = |off: usize, pat: &[u8]| bytes.get(off..off + pat.len()) == Some(pat);

    let mut bestpriority = 0;
    let mut bestmatch = None;
    for entry in base {
        let pattern = entry.as_ref();
        if inqbuf.device != pattern.r#type || removable != pattern.removable {
            continue;
        }
        if !matches(
            core::mem::offset_of!(ScsiInquiryData, vendor),
            pattern.vendor,
        ) || !matches(
            core::mem::offset_of!(ScsiInquiryData, product),
            pattern.product,
        ) || !matches(
            core::mem::offset_of!(ScsiInquiryData, revision),
            pattern.revision,
        ) {
            continue;
        }
        let priority =
            2 + (pattern.vendor.len() + pattern.product.len() + pattern.revision.len()) as i32;

        // SCSIDEBUG (not configured): prints the match, and the quirks of a quirk entry.

        if priority > bestpriority {
            bestpriority = priority;
            bestmatch = Some(entry);
        }
    }
    (bestmatch, bestpriority)
}

// A transfer moves through `&mut` (U97): `PoolBox<ScsiXfer>` lends it only for `Unpin`.
const _: () = {
    const fn unpin<T: Unpin>() {}
    unpin::<ScsiXfer>();
};
/* </CODE> */

/* <TESTS> */
#[cfg(test)]
mod tests {
    // Host tests for the header half of `scsiconf.rs`: the big-endian helpers against the
    // C's byte order, DEVID_CMP's cases, the transfer's CDB and data views, the link's words.
    use super::*;
    use crate::dev::scsi::scsi_all::ScsiInquiry;
    use hal::mem::malloc::{M_NOWAIT, M_WAITOK};

    struct NullAdapter;

    impl ScsiAdapter for NullAdapter {
        fn scsi_cmd(&self, _xs: XsBox) {}
    }

    fn bus(openings: u16, flags: u16, quirks: u16) -> BusRef {
        crate::testutil::install();
        let shared = BusShared {
            adapter: Box::new(NullAdapter),
            pool: None,
            adapter_xname: *b"vioscsi0\0\0\0\0\0\0\0\0",
            quirks,
            flags,
            openings,
            buswidth: 8,
            adapter_target: SDEV_NO_ADAPTER_TARGET,
            luns: 8,
        };
        MArc::new(M_DEVBUF, M_WAITOK, shared).expect("bus")
    }

    #[test]
    fn big_endian_helpers_match_the_c() {
        let mut b = [0u8; 8];
        _lto2b(0x1234_5678, &mut b);
        assert_eq!(b[..2], [0x56, 0x78]);
        assert_eq!(_2btol(&b), 0x5678);
        _lto3b(0x1234_5678, &mut b);
        assert_eq!(b[..3], [0x34, 0x56, 0x78]);
        assert_eq!(_3btol(&b), 0x34_5678);
        _lto4b(0x1234_5678, &mut b);
        assert_eq!(b[..4], [0x12, 0x34, 0x56, 0x78]);
        assert_eq!(_4btol(&b), 0x1234_5678);
        _lto8b(0x0102_0304_0506_0708, &mut b);
        assert_eq!(b, [1, 2, 3, 4, 5, 6, 7, 8]);
        assert_eq!(_8btol(&b), 0x0102_0304_0506_0708);
        assert_eq!(_5btol(&b), 0x01_0203_0405);
        // Only the first bytes are read and written.
        let mut long = [0xffu8; 6];
        _lto2b(0, &mut long);
        assert_eq!(long, [0, 0, 0xff, 0xff, 0xff, 0xff]);
    }

    #[test]
    #[should_panic]
    fn a_short_slice_panics() {
        let _ = _4btol(&[1, 2, 3]);
    }

    fn devid(t: u8, bytes: &[u8]) -> DevidRef {
        let id = MArray::new(M_DEVBUF, M_WAITOK, bytes.len(), |i| bytes[i]).expect("id");
        MArc::new(M_DEVBUF, M_WAITOK, Devid::new(t, DEVID_F_PRINT, id)).expect("devid")
    }

    #[test]
    fn devid_cmp_is_the_macro() {
        crate::testutil::install();
        let a = devid(DEVID_NAA, b"\x60\x01\x02\x03");
        let b = devid(DEVID_NAA, b"\x60\x01\x02\x03");
        let c = devid(DEVID_EUI, b"\x60\x01\x02\x03");
        let d = devid(DEVID_NAA, b"\x60\x01\x02");
        let none1 = devid(DEVID_NONE, b"x");
        let none2 = devid(DEVID_NONE, b"x");
        assert!(devid_cmp(Some(&a), Some(&a.clone())));
        assert!(devid_cmp(Some(&a), Some(&b)));
        assert!(!devid_cmp(Some(&a), Some(&c)));
        assert!(!devid_cmp(Some(&a), Some(&d)));
        assert!(!devid_cmp(None, Some(&a)));
        assert!(!devid_cmp(Some(&a), None));
        // DEVID_NONE never matches another identifier, only itself.
        assert!(!devid_cmp(Some(&none1), Some(&none2)));
        assert!(devid_cmp(Some(&none1), Some(&none1)));
        assert_eq!(a.d_len(), 4);
    }

    #[test]
    fn a_link_takes_the_bus_defaults() {
        let bus = bus(4, SDEV_UMASS, SDEV_NOTAGS);
        let link = LinkRef::new(ScsiLink::new(bus, 3, 1), M_NOWAIT).expect("link");
        assert_eq!((link.target, link.lun), (3, 1));
        assert_eq!(link.openings(), 4);
        assert!(link.flags_isset(SDEV_UMASS));
        assert_eq!(link.quirks(), SDEV_NOTAGS);
        assert!(!link.has_pool());
        assert!(link.interpret_sense().is_none());
        assert!(link.dev_xname().is_none());
        assert!(link.id().is_none());
        link.flags_set(SDEV_OPEN);
        link.flags_clr(SDEV_UMASS);
        assert_eq!(link.flags(), SDEV_OPEN);
        assert!(!link.state_isset(SDEV_S_DYING));
        link.state_set(SDEV_S_DYING);
        assert!(link.state_isset(SDEV_S_DYING));
        let other = link.clone();
        assert!(LinkRef::ptr_eq(&link, &other));
        assert_eq!(link.addr(), other.addr());

        let pool = MArc::new(M_DEVBUF, M_WAITOK, ScsiIopool::new(None)).expect("pool");
        assert!(link.set_pool(pool.clone()));
        assert!(!link.set_pool(pool.clone()));
        assert!(MArc::ptr_eq(link.pool(), &pool));
    }

    fn sense_restart(_xs: &mut ScsiXfer) -> Result<(), Errno> {
        Err(Errno::ERESTART)
    }

    #[test]
    #[should_panic]
    fn interpret_sense_is_set_once() {
        let link = LinkRef::new(ScsiLink::new(bus(1, 0, 0), 0, 0), M_NOWAIT).expect("link");
        link.set_interpret_sense(sense_restart);
        assert!(link.interpret_sense().is_some());
        link.set_interpret_sense(sense_restart);
    }

    #[test]
    fn a_transfer_views_its_cdb_and_data() {
        let link = LinkRef::new(ScsiLink::new(bus(1, 0, 0), 0, 0), M_NOWAIT).expect("link");
        let mut xs = ScsiXfer::new(link, SCSI_DATA_IN, Some(SCSI_IOPOOL_POISON));
        assert_eq!((xs.retries, xs.timeout), (SCSI_RETRIES, 10000));
        assert!(matches!(xs.done, Done::Unset));
        assert_eq!(xs.io, Some(SCSI_IOPOOL_POISON));

        let mut inq: ScsiInquiry = hal::user::zeroed();
        inq.opcode = 0x12;
        inq.length = [0, 36];
        xs.set_cmd(&inq);
        xs.cmdlen = core::mem::size_of::<ScsiInquiry>();
        assert_eq!(xs.cmd.opcode, 0x12);
        assert_eq!(xs.cmd_as::<ScsiInquiry>().length, [0, 36]);
        xs.cmd_mut::<ScsiInquiry>().pagecode = 0x83;
        assert_eq!(xs.cmd.bytes[1], 0x83);

        assert!(xs.data_kva().is_none());
        assert!(xs.data_bytes().is_none());
        let buf = MArray::new(M_DEVBUF, M_WAITOK, 64, |i| i as u8).expect("buf");
        let addr = buf.as_ptr().addr();
        xs.data = XsData::Owned(buf);
        xs.datalen = 36;
        assert_eq!(xs.data_kva(), Some((addr, 36)));
        assert_eq!(xs.data_bytes().map(<[u8]>::len), Some(36));
        xs.data_bytes_mut().expect("owned")[0] = 0xaa;
        assert_eq!(xs.data_bytes().expect("owned")[0], 0xaa);
        xs.data = XsData::Range {
            addr: 0x1000,
            len: 16,
        };
        assert_eq!(xs.data_kva(), Some((0x1000, 16)));
        assert!(xs.data_bytes_mut().is_none());

        assert!(xs.take_link().is_some());
        assert!(xs.take_link().is_none());
    }

    #[test]
    fn inquiry_revisions() {
        let mut d = ScsiInquiryData::new();
        d.version = 0xf5;
        d.response_format = 0x12;
        assert_eq!(sid_ansii_rev(&d), SCSI_REV_SPC3);
        assert_eq!(sid_response_format(&d), 2);
    }

    #[test]
    fn a_handler_binds_once() {
        crate::testutil::install();
        let pool = MArc::new(M_DEVBUF, M_WAITOK, ScsiIopool::new(None)).expect("pool");
        let h = ScsiIohandler::new();
        assert_eq!(h.q_state(), RUNQ_IDLE);
        assert!(h.bind(&pool, IohKind::IoMover, None));
        assert!(!h.bind(&pool, IohKind::IoMover, None));
        assert!(matches!(h.bound().kind, IohKind::IoMover));
        assert!(MArc::ptr_eq(&h.bound().pool, &pool));
        h.set_q_state(RUNQ_POOLQ);
        assert_eq!(h.q_state(), RUNQ_POOLQ);
    }
}
/* </TESTS> */
