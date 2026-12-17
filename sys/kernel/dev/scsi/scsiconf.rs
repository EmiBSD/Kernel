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
//!   `dev_free`); `dev_minphys` answers whether the adapter has the entry, since its callers
//!   tell a NULL one apart (sd, cd and st apply `minphys` then; N7.4b1).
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
//! - `scsibus` is a native typed driver ([`SCSIBUS`], `scsibus_ca` and `scsibus_cd` in one):
//!   `struct scsibus_softc` is [`ScsibusSoftc`], the bus's words ([`BusShared`], made at
//!   attach with `M_WAITOK`, a panic when there is no memory: an allocation the C does not
//!   make, its words being in the softc) set once and the link chain under an IPL_BIO
//!   mutex; its attach arguments are typed ([`Scsi`] for `scsibus`, [`Scsibus`] for its
//!   children).
//! - `bio_register(9)`, `bio_unregister` reach bio(4) through the [`Bio`] bridge
//!   (`bridges.toml`) until bio(4) is the kernel's; with nothing registered the bus behaves
//!   as a kernel without `bio` (`NBIO == 0`). `scsibusbioctl` reads its argument as bytes.
//! - `scsi_activate_link` passes a link's NULL device on to `config_deactivate` or
//!   `config_suspend` when its driver has not attached yet (the window between
//!   `scsi_add_link` and `config_attach` in `scsi_probe_link`, where a TEST UNIT READY may
//!   sleep): here such a link is marked dying and nothing else is done (docs/OPENBSD_BUGS.md).
//! - `scsi_get_target_luns` reads as many entries as the device's REPORT LUNS length claims,
//!   past the 256 its buffer holds: here the count is bounded by them (docs/OPENBSD_BUGS.md).
//! - `scsi_plug` keeps the bus's softc as a raw pointer: a bus detached between
//!   `scsi_req_probe`/`scsi_req_detach` and the task is used after its free. Here the item
//!   holds a counted handle and the task does nothing for a bus that is no longer its unit's
//!   (docs/OPENBSD_BUGS.md). The item lives until the task has run, where the C puts it
//!   back before the call; the pool ("scsiplug", IPL_BIO) is made by the first `scsibus`
//!   attach, after `scsi_init`, as the C's.
//! - `scsi_devid_pg80` passes `devid_alloc` the identifier's length as a `u_int8_t`: a serial
//!   page longer than 231 bytes gives a truncated identifier. Kept as the C (the identifier
//!   reaches dmesg and the disk's identity; docs/OPENBSD_BUGS.md).
//! - The INQUIRY of LUN 1 of a USB device (`scsi_probe_link`) goes through a scratch link of
//!   LUN 1 sharing the link's pool, flags, quirks and openings, where the C sets the link's
//!   own `lun` to 1 and back (a link's LUN is fixed here). The adapter's `scsi_cmd` so sees
//!   another link object for that one command: same bus, target, pool, flags, quirks and
//!   openings, LUN 1, no device, no identifier and no inquiry data, where the C hands it the
//!   probed link itself (an adapter that keys per-link state on the link's address finds
//!   none for it).
//! - The probe's replies (REPORT LUNS, the VPD pages) are `malloc(9)` arrays of type
//!   `M_DEVBUF` (the serial identifier's scratch `M_TEMP`, as the C), where the C takes them
//!   from `dma_alloc(9)`: they are counted in `vmstat -m`'s `devbuf` line instead of the
//!   `dma<size>` pools' lines while the probe runs.
//! - `SCSIDEBUG` is not configured: its prints are comments at their places.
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
//! - N7.4a2: the bus's links (`sc_link_list`, an `SLIST` of `malloc`ed links) are an owned
//!   chain of nodes, each holding a counted link (docs/COLLECTIONS.md, owned chains), under
//!   the softc's mutex: `scsi_get_link` is the C's one walk with one clone, `scsi_add_link`
//!   a push at the front, `scsi_remove_link` a cursor walk that unhooks the node by the
//!   link's identity. The walks whose steps sleep (a device's detach, deactivate or
//!   suspend: `scsi_detach_bus`, `_target`, `scsi_activate_bus`, `_target`, the C's
//!   `SLIST_FOREACH_SAFE` under the kernel lock) copy the target's links as counted
//!   handles into one array under the mutex and walk it with nothing held (`scsi_links`):
//!   O(n) as the C's walk, plus two passes of the mutex and one `malloc(9)` per walk, the
//!   cost of holding no reference into the chain across a sleep (a node owned by the chain
//!   cannot be found again from its link in O(1)). Links added meanwhile are not seen, as
//!   the C's walk does not see a link inserted at the head behind it.
//! - The probe keeps the C's order step by step (`dev_probe`, the pool, the quirks cleared,
//!   TEST UNIT READY, INQUIRY, the qualifier, the identifier, the `dumbscan` check, the
//!   quirks, `config_search`, USB's LUN 1, the chain, TEST UNIT READY, `config_attach`); its
//!   `goto bad` is a labelled block whose one exit detaches the link with `DETACH_FORCE`.
//! - `scsi_inqmatch` is generic over the table's element (`AsRef<ScsiInquiryPattern>`)
//!   where the C passes an element size and casts; `devid_copy` and `devid_free` are the
//!   counted handle's clone and drop.
//! - The plug requests are items of a typed pool shared with their task
//!   (`TypedPool<ScsiPlug>`, `Task::set_shared`): the task's argument is the item itself.
//! - N7.10c: an adapter that moves a transfer's bytes itself (the C's `memcpy` to and from
//!   `xs->data`: umass(4)) gets them by kind: `ScsiXfer::data_slice`/`data_slice_mut` when
//!   the kernel owns or maps them (the midlayer's buffer, a mapped cache buffer: the C's one
//!   copy, no `hal`), `data_read`/`data_write` for any data, the address-only kinds (physio's
//!   window, a foreign buffer, a dump's range) through `hal`'s `XsKcopyToken`, which this
//!   module alone holds (`xs_kcopy_take`, at boot, as `kernel::file::uio` its window token).

use alloc::boxed::Box;
use core::mem::{offset_of, size_of};
use core::sync::atomic::{
    AtomicI32, AtomicU8, AtomicU16, AtomicU32, AtomicU64, AtomicUsize, Ordering,
};

use hal::cpu::intr::IPL_BIO;
use hal::ds::pin::project;
use hal::ds::pinlist::{PinEntry, PinList};
use hal::mem::malloc::{M_CANFAIL, M_NOWAIT, M_WAITOK, MArc, MArray, MBox};
use hal::mem::pod;
use hal::mem::pool::{AnyArc, PR_NOWAIT, PoolArc, PoolBox, TypedPool};
use hal::sync::mutex::Mutexed;
use hal::sync::once::OnceStatic;
use hal::sync::rwlock::Guarded;
use hal::sync::sleep::cold;
use hal::sync::slot::LoanSlot;
use hal::user::{XsKcopyToken, bytes_of, bytes_of_mut};
use sysdefs::base::errno::Errno;
use sysdefs::base::pod::AbiPod;
use sysdefs::dev::scsiio::{SBIOCDETACH, SBIOCPROBE, SbiocDevice};

use crate::assert::{kassert, kpanic};
use crate::base::prf::{Str, printf};
use crate::base::task::{SYSTQ, SharedTaskFn, Task, task_add};
use crate::dev::autoconf::{
    config_attach, config_deactivate, config_detach, config_search, config_suspend,
};
use crate::dev::device::{
    Aux, Bus, CD_COCOVM, DETACH_FORCE, DV_DULL, DVACT_DEACTIVATE, DevRef, Devclass, Driver, Ident,
    M_DEVBUF, Match, Typed, UNCONF, UnitTable,
};
use crate::dev::scsi::scsi_all::{
    REPORT_NORMAL, RPL_LUNDATA_SIZE, RPL_LUNDATA_T0LUN, SI_PG_DEVID, SI_PG_SERIAL, SI_PG_SUPPORTED,
    SID_ANSII, SID_CmdQue, SID_QUAL, SID_QUAL_BAD_LU, SID_QUAL_LU_OFFLINE, SID_QUAL_RSVD,
    SID_REMOVABLE, SID_RESPONSE_DATA_FMT, SID_SCSI2_HDRLEN, SID_Sync, SID_TYPE, SID_WBus16,
    ScsiGeneric, ScsiInquiryData, ScsiLunArray, ScsiReportLunsData, ScsiSenseData, ScsiVpdDevidHdr,
    ScsiVpdHdr, T_CDROM, T_DIRECT, T_FIXED, T_NODEVICE, T_REMOV, T_SEQUENTIAL, VPD_DEVID_ASSOC_LU,
    VPD_DEVID_CODE_ASCII, VPD_DEVID_CODE_UTF8, VPD_DEVID_TYPE_EUI64, VPD_DEVID_TYPE_NAA,
    VPD_DEVID_TYPE_T10, vpd_devid_assoc, vpd_devid_code, vpd_devid_type,
};
use crate::dev::scsi::scsi_base::{
    scsi_init, scsi_inquire, scsi_inquire_vpd, scsi_iopool_destroy, scsi_iopool_init,
    scsi_link_shutdown, scsi_report_luns, scsi_test_unit_ready,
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

    /// The data as a slice when the kernel owns it or maps it: [`XsData::Owned`], or
    /// [`XsData::Buf`] whose buffer is mapped (`BufRef::is_mapped`, a cache buffer); `datalen`
    /// bytes of it at most. `None` for no data, a buffer the kernel has only as an address
    /// (physio's window, a foreign buffer) and [`XsData::Range`]: those are read and written
    /// by [`ScsiXfer::data_read`] and [`ScsiXfer::data_write`].
    pub fn data_slice(&self) -> Option<&[u8]> {
        let n = self.datalen;
        match &self.data {
            XsData::Owned(a) => a.get(..n.min(a.len())),
            XsData::Buf => self.bp.as_ref().filter(|bp| bp.is_mapped()).map(|bp| {
                let b = bp.bytes();
                &b[..n.min(b.len())]
            }),
            XsData::None | XsData::Range { .. } => None,
        }
    }

    /// [`ScsiXfer::data_slice`], writable (an adapter that copies a reply into the data).
    pub fn data_slice_mut(&mut self) -> Option<&mut [u8]> {
        let n = self.datalen;
        match &mut self.data {
            XsData::Owned(a) => {
                let n = n.min(a.len());
                a.get_mut(..n)
            }
            XsData::Buf => self.bp.as_mut().filter(|bp| bp.is_mapped()).map(|bp| {
                let b = bp.data();
                let n = n.min(b.len());
                &mut b[..n]
            }),
            XsData::None | XsData::Range { .. } => None,
        }
    }

    /// `memcpy(dst, (char *)xs->data + off, dst.len())`: `dst.len()` bytes of the data from
    /// byte `off`, a slice copy when [`ScsiXfer::data_slice`] is one, else the midlayer's
    /// [`XsKcopyToken`] copy from the data's address; `EINVAL` past `datalen` (or for no
    /// data, or an address-only range whose address would wrap), `EFAULT` when a page of an
    /// address-only range faults.
    pub fn data_read(&self, off: usize, dst: &mut [u8]) -> Result<(), Errno> {
        let end = data_end(off, dst.len(), self.datalen)?;
        if let Some(s) = self.data_slice() {
            dst.copy_from_slice(s.get(off..end).ok_or(Errno::EINVAL)?);
            return Ok(());
        }
        let kva = self.data_addr(end)?;
        xs_kcopy().kcopy_in(kva.checked_add(off).ok_or(Errno::EINVAL)?, dst)
    }

    /// `memcpy((char *)xs->data + off, src, src.len())`: `src` into the data from byte `off`,
    /// as [`ScsiXfer::data_read`] the other way.
    pub fn data_write(&mut self, off: usize, src: &[u8]) -> Result<(), Errno> {
        let end = data_end(off, src.len(), self.datalen)?;
        if let Some(s) = self.data_slice_mut() {
            s.get_mut(off..end)
                .ok_or(Errno::EINVAL)?
                .copy_from_slice(src);
            return Ok(());
        }
        let kva = self.data_addr(end)?;
        xs_kcopy().kcopy_out(src, kva.checked_add(off).ok_or(Errno::EINVAL)?)
    }

    /// The data's address when the kernel has it only as one (a buffer it has not mapped, a
    /// range), covering `end` bytes at least; `EINVAL` otherwise.
    fn data_addr(&self, end: usize) -> Result<usize, Errno> {
        match self.data_kva() {
            Some((kva, len)) if end <= len && kva != 0 => Ok(kva),
            _ => Err(Errno::EINVAL),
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
    /// The legacy adapter edge's shadow of this link (`bsd`'s `scsi/scsi_native.rs`), made
    /// once and dropped with the link: what an adapter of `bsd` reads as its `scsi_link`.
    /// Scaffolding (docs/SCAFFOLDING.md) until the last legacy adapter is the kernel's.
    legacy_shadow: OnceStatic<AnyArc>,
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
            legacy_shadow: OnceStatic::new(),
        }
    }

    /// The slot of the legacy adapter edge's shadow of this link, set once (scaffolding:
    /// docs/SCAFFOLDING.md).
    pub fn legacy_shadow(&self) -> &OnceStatic<AnyArc> {
        &self.legacy_shadow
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
    /// `sc_dev.dv_unit`: the bus's unit, for `SCIOCIDENTIFY` (a link names its bus's words,
    /// not its node, which would hold the softc holding the link).
    pub bus_unit: i32,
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

/// `struct scsi_adapter`: the entry points the midlayer and the device drivers call in the
/// adapter driver; the implementing value is the adapter's softc (`saa_adapter_softc`).
pub trait ScsiAdapter: Send + Sync + 'static {
    /// `scsi_cmd(xs)`: run the command; the transfer comes back through `scsi_done`.
    fn scsi_cmd(&self, xs: XsBox);

    /// `dev_minphys(bp, link)`: trim `bp`'s count to what the adapter moves at once; `true`
    /// when the adapter has the entry. A NULL entry answers `false` and trims nothing: its
    /// callers apply their own default then, as the C's test of the pointer does (`minphys`
    /// in sd, cd and st).
    fn dev_minphys(&self, _bp: &Buf, _link: &ScsiLink) -> bool {
        false
    }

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

// `scsiconf.c`'s half (N7.4a2): the bus, its links, probe and detach, the device
// identifiers, the quirk table, the print routines, and `scsi_base.c`'s `scsi_plug` tasks.

/// `struct scsi_quirk_inquiry_pattern`: an inquiry pattern and the quirks of the devices it
/// matches.
#[derive(Clone, Copy, Debug)]
pub struct ScsiQuirkInquiryPattern {
    /// `pattern`.
    pub pattern: ScsiInquiryPattern,
    /// `quirks`: `SDEV_*`/`ADEV_*` quirk bits.
    pub quirks: u16,
}

impl AsRef<ScsiInquiryPattern> for ScsiInquiryPattern {
    fn as_ref(&self) -> &ScsiInquiryPattern {
        self
    }
}

impl AsRef<ScsiInquiryPattern> for ScsiQuirkInquiryPattern {
    fn as_ref(&self) -> &ScsiInquiryPattern {
        &self.pattern
    }
}

/// The `scsi` interface attribute: an adapter attaches its `scsibus` with
/// `config_found(self, &saa, scsiprint)`, handing it a [`ScsibusAttachArgs`].
pub struct Scsi;

impl Bus for Scsi {
    type Args = ScsibusAttachArgs;
    const MISS: &'static str = "not a scsibus_attach_args";
}

/// The `scsibus` interface attribute: what `scsibus` hands the driver of a link (`sd`, `cd`,
/// `ch`, `st`, ...), a [`ScsiAttachArgs`].
pub struct Scsibus;

impl Bus for Scsibus {
    type Args = ScsiAttachArgs;
    const MISS: &'static str = "not a scsi_attach_args";
}

/// One link on its bus's chain (`bus_list`, the C's `SLIST_ENTRY`), its own `malloc(9)`
/// block, made with the link (the C's link is the node).
struct LinkNode {
    /// The link.
    link: LinkRef,
    /// `SLIST_NEXT(link, bus_list)`.
    next: Option<MBox<LinkNode>>,
}

/// `struct scsibus_softc`: the bus's words every link reads ([`BusShared`], set once by
/// `scsibusattach`) and `sc_link_list`, the links newest first, an owned chain under an
/// IPL_BIO mutex (an adapter looks a link up from its interrupt handler: mpi(4)'s events).
pub struct ScsibusSoftc {
    /// `sb_adapter` .. `sb_luns`, shared with the links.
    bus: OnceStatic<BusRef>,
    /// `sc_link_list`.
    links: Mutexed<Option<MBox<LinkNode>>>,
}

impl ScsibusSoftc {
    /// The zeroed softc `config_make_softc` hands `scsibusattach`.
    const fn new() -> Self {
        Self {
            bus: OnceStatic::new(),
            links: Mutexed::new(IPL_BIO, None),
        }
    }

    /// The bus's shared words; `scsibusattach` sets them before anything reads them.
    pub fn bus(&self) -> &BusRef {
        match self.bus.get() {
            Some(b) => b,
            None => kpanic(format_args!("scsibus: not attached")),
        }
    }
}

impl Drop for ScsibusSoftc {
    fn drop(&mut self) {
        // One record at a time from the front, never a recursive drop (docs/COLLECTIONS.md).
        let mut head = self.links.get_mut().take();
        while let Some(mut node) = head {
            head = node.next.take();
        }
    }
}

/// `struct scsi_plug`: a probe or a detach `scsi_req_probe`/`scsi_req_detach` hand to
/// `systq` (a "scsiplug" pool item, which its task holds until it has run).
pub struct ScsiPlug {
    /// `task`.
    task: Task,
    /// `sb`: the bus, counted.
    bus: DevRef,
    /// `target`.
    target: i32,
    /// `lun`.
    lun: i32,
    /// `how`: the detach's flags.
    how: i32,
}

/// `scsibus_ca` with `scsibus_cd`: `scsibus` as a typed driver of the [`Scsi`] attribute.
pub struct ScsibusDriver;

impl Driver for ScsibusDriver {
    const NAME: &'static [u8] = b"scsibus";
    const CLASS: Devclass = DV_DULL;
    const MODE: i32 = CD_COCOVM;
    type Bus = Scsi;
    type Softc = ScsibusSoftc;
    fn units() -> &'static UnitTable {
        &SCSIBUS_UNITS
    }
    fn softc(_id: &Ident<'_>) -> ScsibusSoftc {
        ScsibusSoftc::new()
    }
    fn probe(parent: Option<&DevRef>, m: &Match, saa: &ScsibusAttachArgs) -> i32 {
        scsibusmatch(parent, m, saa)
    }
    fn attach(parent: Option<&DevRef>, dev: &DevRef, sb: &ScsibusSoftc, saa: &ScsibusAttachArgs) {
        scsibusattach(parent, dev, sb, saa);
    }
    fn detach(dev: &DevRef, _sb: &ScsibusSoftc, flags: i32) -> Result<(), Errno> {
        scsibusdetach(dev, flags)
    }
    fn activate(dev: &DevRef, _sb: &ScsibusSoftc, act: i32) -> Option<Result<(), Errno>> {
        Some(scsibusactivate(dev, act))
    }
}

/// `M_TEMP`: `malloc(9)`'s type of a short-lived buffer (`vmstat -m`).
const M_TEMP: i32 = 127;

/// `scsi_autoconf`: the flags of the probe's commands, `SCSI_AUTOCONF` while the machine is
/// cold, 0 once a bus attaches later (a hot-plugged adapter may sleep).
#[allow(non_upper_case_globals)] // the C's name, which sd(4) and cd(4) read
pub static scsi_autoconf: AtomicI32 = AtomicI32::new(SCSI_AUTOCONF);

/// `scsibus_ca` and `scsibus_cd`, for `cfdata[]`.
pub static SCSIBUS: Typed<ScsibusDriver> = Typed::NEW;

/// `scsibus_cd.cd_devs`.
static SCSIBUS_UNITS: UnitTable = UnitTable::new();

/// `scsi_plug_pool`: the probes and detaches waiting on `systq` ("scsiplug").
static SCSI_PLUG_POOL: TypedPool<ScsiPlug> = TypedPool::new();

/// bio(4)'s registry, through the [`Bio`] bridge.
static BIO: OnceStatic<&'static dyn Bio> = OnceStatic::new();

/// `hal`'s one [`XsKcopyToken`], the copies of a transfer's data the kernel has only as an
/// address ([`ScsiXfer::data_read`], [`ScsiXfer::data_write`]): taken at boot by
/// [`xs_kcopy_take`], private to this module, never lent.
static XS_KCOPY: OnceStatic<&'static XsKcopyToken> = OnceStatic::new();

/// One `scsi_quirk_patterns[]` entry.
const fn quirk(
    r#type: u8,
    removable: i32,
    vendor: &'static [u8],
    product: &'static [u8],
    revision: &'static [u8],
    quirks: u16,
) -> ScsiQuirkInquiryPattern {
    ScsiQuirkInquiryPattern {
        pattern: ScsiInquiryPattern {
            r#type,
            removable,
            vendor,
            product,
            revision,
        },
        quirks,
    }
}

/// `scsi_quirk_patterns[]`: the devices the probe knows to be odd.
pub static SCSI_QUIRK_PATTERNS: [ScsiQuirkInquiryPattern; 33] = [
    quirk(
        T_CDROM,
        T_REMOV,
        b"PLEXTOR",
        b"CD-ROM PX-40TS",
        b"1.01",
        SDEV_NOSYNC,
    ),
    quirk(
        T_DIRECT,
        T_FIXED,
        b"MICROP  ",
        b"1588-15MBSUN0669",
        b"",
        SDEV_AUTOSAVE,
    ),
    quirk(
        T_DIRECT,
        T_FIXED,
        b"DEC     ",
        b"RZ55     (C) DEC",
        b"",
        SDEV_AUTOSAVE,
    ),
    quirk(
        T_DIRECT,
        T_FIXED,
        b"EMULEX  ",
        b"MD21/S2     ESDI",
        b"A00",
        SDEV_AUTOSAVE,
    ),
    quirk(T_DIRECT, T_FIXED, b"IBMRAID ", b"0662S", b"", SDEV_AUTOSAVE),
    quirk(T_DIRECT, T_FIXED, b"IBM     ", b"0663H", b"", SDEV_AUTOSAVE),
    quirk(T_DIRECT, T_FIXED, b"IBM", b"0664", b"", SDEV_AUTOSAVE),
    quirk(
        T_DIRECT,
        T_FIXED,
        b"IBM     ",
        b"H3171-S2",
        b"",
        SDEV_AUTOSAVE,
    ),
    quirk(T_DIRECT, T_FIXED, b"IBM     ", b"KZ-C", b"", SDEV_AUTOSAVE),
    // Broken IBM disk
    quirk(T_DIRECT, T_FIXED, b"", b"DFRSS2F", b"", SDEV_AUTOSAVE),
    quirk(
        T_DIRECT,
        T_FIXED,
        b"QUANTUM ",
        b"ELS85S          ",
        b"",
        SDEV_AUTOSAVE,
    ),
    quirk(T_DIRECT, T_REMOV, b"iomega", b"jaz 1GB", b"", SDEV_NOTAGS),
    quirk(T_DIRECT, T_FIXED, b"MICROP", b"4421-07", b"", SDEV_NOTAGS),
    quirk(
        T_DIRECT,
        T_FIXED,
        b"SEAGATE",
        b"ST150176LW",
        b"0002",
        SDEV_NOTAGS,
    ),
    quirk(T_DIRECT, T_FIXED, b"HP", b"C3725S", b"", SDEV_NOTAGS),
    quirk(T_DIRECT, T_FIXED, b"IBM", b"DCAS", b"", SDEV_NOTAGS),
    quirk(
        T_SEQUENTIAL,
        T_REMOV,
        b"SONY    ",
        b"SDT-5000        ",
        b"3.",
        SDEV_NOSYNC | SDEV_NOWIDE,
    ),
    quirk(
        T_SEQUENTIAL,
        T_REMOV,
        b"WangDAT ",
        b"Model 1300      ",
        b"02.4",
        SDEV_NOSYNC | SDEV_NOWIDE,
    ),
    quirk(
        T_SEQUENTIAL,
        T_REMOV,
        b"WangDAT ",
        b"Model 2600      ",
        b"01.7",
        SDEV_NOSYNC | SDEV_NOWIDE,
    ),
    quirk(
        T_SEQUENTIAL,
        T_REMOV,
        b"WangDAT ",
        b"Model 3200      ",
        b"02.2",
        SDEV_NOSYNC | SDEV_NOWIDE,
    ),
    // ATAPI device quirks
    quirk(T_CDROM, T_REMOV, b"CR-2801TE", b"", b"1.07", ADEV_NOSENSE),
    quirk(
        T_CDROM,
        T_REMOV,
        b"CREATIVECD3630E",
        b"",
        b"AC101",
        ADEV_NOSENSE,
    ),
    quirk(T_CDROM, T_REMOV, b"FX320S", b"", b"q01", ADEV_NOSENSE),
    quirk(T_CDROM, T_REMOV, b"GCD-R580B", b"", b"1.00", ADEV_LITTLETOC),
    quirk(
        T_CDROM,
        T_REMOV,
        b"MATSHITA CR-574",
        b"",
        b"1.02",
        ADEV_NOCAPACITY,
    ),
    quirk(
        T_CDROM,
        T_REMOV,
        b"MATSHITA CR-574",
        b"",
        b"1.06",
        ADEV_NOCAPACITY,
    ),
    quirk(
        T_CDROM,
        T_REMOV,
        b"Memorex CRW-2642",
        b"",
        b"1.0g",
        ADEV_NOSENSE,
    ),
    quirk(
        T_CDROM,
        T_REMOV,
        b"SANYO CRD-256P",
        b"",
        b"1.02",
        ADEV_NOCAPACITY,
    ),
    quirk(
        T_CDROM,
        T_REMOV,
        b"SANYO CRD-254P",
        b"",
        b"1.02",
        ADEV_NOCAPACITY,
    ),
    quirk(
        T_CDROM,
        T_REMOV,
        b"SANYO CRD-S54P",
        b"",
        b"1.08",
        ADEV_NOCAPACITY,
    ),
    quirk(
        T_CDROM,
        T_REMOV,
        b"CD-ROM  CDR-S1",
        b"",
        b"1.70",
        ADEV_NOCAPACITY,
    ), // Sanyo
    quirk(
        T_CDROM,
        T_REMOV,
        b"CD-ROM  CDR-N16",
        b"",
        b"1.25",
        ADEV_NOCAPACITY,
    ), // Sanyo
    quirk(
        T_CDROM,
        T_REMOV,
        b"UJDCD8730",
        b"",
        b"1.14",
        ADEV_NODOORLOCK,
    ), // Acer
];

/// `bio_register(9)`'s ioctl: a controller's bio(4) commands, on its node.
pub type BioIoctlFn = fn(dev: &DevRef, cmd: u64, addr: &mut [u8]) -> Result<(), Errno>;

/// Bridge (`bridges.toml`): bio(4)'s registry of controllers (`bio_register`,
/// `bio_unregister`), `bsd`'s `dev/bio.rs` until bio moves into the kernel (N7.7e). Before
/// it is registered a bus registers nothing, as a kernel without bio(4) (`NBIO == 0`).
pub trait Bio: Sync {
    /// `bio_register(dev, ioctl)`: `ENOMEM` when the registry has no room.
    fn register(&self, dev: &DevRef, ioctl: BioIoctlFn) -> Result<(), Errno>;
    /// `bio_unregister(dev)`.
    fn unregister(&self, dev: &DevRef);
}

/// Registers bio(4)'s registry (the [`Bio`] bridge), once; `bsd` does it before any bus
/// attaches.
pub fn scsibus_bio_register(b: &'static dyn Bio) {
    let _ = BIO.set(b);
}

/// The `scsibus` softc of `dev`, a node [`SCSIBUS`] made.
fn softc(dev: &DevRef) -> &ScsibusSoftc {
    match dev.softc().downcast_ref::<ScsibusSoftc>() {
        Some(sb) => sb,
        None => kpanic(format_args!("{}: not a scsibus", dev.xname())),
    }
}

/// Takes `hal`'s one [`XsKcopyToken`] for the adapters' copies of address-only data:
/// `bsd`'s boot calls it in `hal_bridges_register` beside the other tokens (before any user
/// process runs, so no other module of any crate can take it first), the host tests' doubles
/// in `testutil::install`; another call keeps what is held. `panic(9)` when the token is gone
/// and was not stored here: someone else took it.
pub fn xs_kcopy_take() {
    if XS_KCOPY.get().is_some() {
        return;
    }
    match XsKcopyToken::take() {
        Some(t) => {
            let _ = XS_KCOPY.set(t);
        }
        None => kpanic(format_args!(
            "xs_kcopy_take: the SCSI data kcopy token was taken by another"
        )),
    }
}

/// The token [`xs_kcopy_take`] stored; `panic(9)` when the boot did not take it (an adapter
/// copying address-only data before `hal_bridges_register`, which nothing does).
fn xs_kcopy() -> &'static XsKcopyToken {
    match XS_KCOPY.get() {
        Some(t) => t,
        None => kpanic(format_args!(
            "scsi_xfer: the SCSI data kcopy token was not taken at boot"
        )),
    }
}

/// The end of `n` bytes from `off` of a transfer's `datalen` bytes; `EINVAL` past it.
fn data_end(off: usize, n: usize, datalen: usize) -> Result<usize, Errno> {
    match off.checked_add(n) {
        Some(end) if end <= datalen => Ok(end),
        _ => Err(Errno::EINVAL),
    }
}

/// `scsiprint`: the print function of the adapters' `config_found` (only `scsibus`es attach
/// to `scsi`s).
pub fn scsiprint(_aux: &Aux<'_>, pnp: Option<&[u8]>) -> i32 {
    if let Some(pnp) = pnp {
        printf(format_args!("scsibus at {}", Str(pnp)));
    }
    UNCONF
}

/// `scsibusmatch`: a scsibus attaches to every `scsi` attribute.
pub fn scsibusmatch(_parent: Option<&DevRef>, _m: &Match, _saa: &ScsibusAttachArgs) -> i32 {
    1
}

/// `scsibusattach`: the routine called by the adapter boards to get all their devices
/// configured in. The adapter moves out of the attach arguments into the bus's words.
pub fn scsibusattach(
    parent: Option<&DevRef>,
    dev: &DevRef,
    sb: &ScsibusSoftc,
    saa: &ScsibusAttachArgs,
) {
    if !cold() {
        scsi_autoconf.store(0, Ordering::Relaxed);
    }

    let Some(adapter) = saa.saa_adapter.take() else {
        kpanic(format_args!(
            "{}: an attach without an adapter",
            dev.xname()
        ));
    };
    let buswidth = match saa.saa_adapter_buswidth {
        0 => 8,
        w => w,
    };
    let luns = match saa.saa_luns {
        0 => 8,
        l => l,
    };
    let shared = BusShared {
        adapter,
        pool: saa.saa_pool.clone(),
        adapter_xname: parent.map_or([0; 16], |p| *p.xname_bytes()),
        quirks: saa.saa_quirks,
        flags: saa.saa_flags,
        openings: saa.saa_openings,
        buswidth,
        adapter_target: saa.saa_adapter_target,
        luns,
        bus_unit: dev.unit(),
    };
    let Some(bus) = MArc::new(M_DEVBUF, M_WAITOK, shared) else {
        kpanic(format_args!("{}: no memory for the bus", dev.xname()));
    };
    if sb.bus.set(bus).is_err() {
        kpanic(format_args!("{}: attached twice", dev.xname()));
    }

    printf(format_args!(": {buswidth} targets"));
    if saa.saa_adapter_target < buswidth {
        printf(format_args!(", initiator {}", saa.saa_adapter_target));
    }
    if saa.saa_wwpn != 0 && saa.saa_wwnn != 0 {
        printf(format_args!(
            ", WWPN {:016x}, WWNN {:016x}",
            saa.saa_wwpn, saa.saa_wwnn
        ));
    }
    printf(format_args!("\n"));

    // Initialize shared data.
    scsi_init();
    // `scsi_init`'s second pool, made at the first bus as the C makes it (EBUSY after).
    let _ = SCSI_PLUG_POOL.init(IPL_BIO, 0, "scsiplug");

    if let Some(bio) = BIO.get()
        && bio.register(dev, scsibusbioctl).is_err()
    {
        printf(format_args!("{}: unable to register bio\n", dev.xname()));
    }

    let _ = scsi_probe_bus(dev);
}

/// `scsibusactivate`: hands `act` to every device of the bus.
pub fn scsibusactivate(dev: &DevRef, act: i32) -> Result<(), Errno> {
    scsi_activate(dev, -1, -1, act)
}

/// `scsibusdetach`: detaches every link of the bus.
pub fn scsibusdetach(dev: &DevRef, flags: i32) -> Result<(), Errno> {
    if let Some(bio) = BIO.get() {
        bio.unregister(dev);
    }

    scsi_detach_bus(dev, flags)?;

    kassert!(softc(dev).links.lock().is_none());

    Ok(())
}

/// `scsibussubmatch`: checks the `target` and `lun` locators before the candidate's probe.
pub fn scsibussubmatch(parent: Option<&DevRef>, m: &Match, aux: &Aux<'_>) -> i32 {
    let Some(sa) = aux.downcast_ref::<ScsiAttachArgs>() else {
        return 0;
    };
    let link = &sa.sa_sc_link;
    let row = m.row();
    let differs = |i: usize, v: u16| row.loc(i).is_some_and(|l| l != -1 && l != i64::from(v));

    if differs(0, link.target) || differs(1, link.lun) {
        return 0;
    }

    row.driver().probe(parent, m, aux)
}

/// `scsibussubprint`: prints out autoconfiguration information for a subdevice.
///
/// This is a slight abuse of 'standard' autoconfiguration semantics, because 'print'
/// functions don't normally print the colon and device information. However, in this case
/// that's better than either printing redundant information before the attach message, or
/// having the device driver call a special function to print out the standard device
/// information.
pub fn scsibussubprint(aux: &Aux<'_>, pnp: Option<&[u8]>) -> i32 {
    if let Some(sa) = aux.downcast_ref::<ScsiAttachArgs>() {
        if let Some(pnp) = pnp {
            printf(format_args!("{}", Str(pnp)));
        }
        scsi_print_link(&sa.sa_sc_link);
    }
    UNCONF
}

/// `scsibusbioctl`: the bio(4) commands of a bus (`SBIOCPROBE`, `SBIOCDETACH`); `addr` is
/// the kernel copy of the argument.
pub fn scsibusbioctl(dev: &DevRef, cmd: u64, addr: &mut [u8]) -> Result<(), Errno> {
    match cmd {
        SBIOCPROBE => {
            let sdev = pod::at::<SbiocDevice>(addr, 0).ok_or(Errno::EINVAL)?;
            scsi_probe(dev, sdev.sd_target, sdev.sd_lun)
        }
        SBIOCDETACH => {
            let sdev = pod::at::<SbiocDevice>(addr, 0).ok_or(Errno::EINVAL)?;
            scsi_detach(dev, sdev.sd_target, sdev.sd_lun, 0)
        }
        _ => Err(Errno::ENOTTY),
    }
}

/// The bus's links of `target` (all of them for `None`), newest first as the chain holds
/// them, as counted handles: the walks whose steps sleep (a device's detach, deactivate or
/// suspend) hold no lock and no reference into the chain (the module's redesign). Two
/// passes of the mutex and one `malloc(9)` per walk; `None` for no link.
fn scsi_links(sb: &ScsibusSoftc, target: Option<i32>) -> Option<MArray<Option<LinkRef>>> {
    let wanted = |link: &LinkRef| target.is_none_or(|t| i32::from(link.target) == t);
    let count = || {
        let g = sb.links.lock();
        let mut n = 0;
        let mut cur = g.as_deref();
        while let Some(node) = cur {
            n += usize::from(wanted(&node.link));
            cur = node.next.as_deref();
        }
        n
    };
    let mut n = count();
    loop {
        if n == 0 {
            return None;
        }
        let Some(mut links) = MArray::new(M_DEVBUF, M_WAITOK, n, |_| None) else {
            kpanic(format_args!("scsi_links: no memory"));
        };
        let mut found = 0;
        {
            let g = sb.links.lock();
            let mut cur = g.as_deref();
            while let Some(node) = cur {
                if wanted(&node.link) {
                    if let Some(slot) = links.get_mut(found) {
                        *slot = Some(node.link.clone());
                    }
                    found += 1;
                }
                cur = node.next.as_deref();
            }
        }
        if found <= n {
            return Some(links);
        }
        // A probe added links meanwhile: the walk covers the bus as it is now.
        n = found;
    }
}

/// `scsi_activate`: hands `act` to the devices of the bus, of a target or of one LUN (-1:
/// all).
pub fn scsi_activate(bus: &DevRef, target: i32, lun: i32, act: i32) -> Result<(), Errno> {
    let sb = softc(bus);
    if target == -1 && lun == -1 {
        scsi_activate_bus(sb, act)
    } else if lun == -1 {
        scsi_activate_target(sb, target, act)
    } else {
        scsi_activate_lun(sb, target, lun, act)
    }
}

/// `scsi_activate_bus`: activates all links on the bus; the last error wins.
fn scsi_activate_bus(sb: &ScsibusSoftc, act: i32) -> Result<(), Errno> {
    let mut rv = Ok(());
    let links = scsi_links(sb, None);
    for link in links.iter().flat_map(|l| l.iter().flatten()) {
        let r = scsi_activate_link(link, act);
        if r.is_err() {
            rv = r;
        }
    }
    rv
}

/// `scsi_activate_target`: activates all links on the target.
fn scsi_activate_target(sb: &ScsibusSoftc, target: i32, act: i32) -> Result<(), Errno> {
    let mut rv = Ok(());
    let links = scsi_links(sb, Some(target));
    for link in links.iter().flat_map(|l| l.iter().flatten()) {
        let r = scsi_activate_link(link, act);
        if r.is_err() {
            rv = r;
        }
    }
    rv
}

/// `scsi_activate_lun`: activates the (target, lun) link.
fn scsi_activate_lun(sb: &ScsibusSoftc, target: i32, lun: i32, act: i32) -> Result<(), Errno> {
    match scsi_link_of(sb, target, lun) {
        Some(link) => scsi_activate_link(&link, act),
        None => Ok(()),
    }
}

/// `scsi_activate_link`: marks the link dying and deactivates its device, or suspends or
/// resumes the device. A link whose driver has not attached yet (the probe's last
/// TEST UNIT READY) has no device: it is marked dying all the same and nothing else is done,
/// where the C passes NULL on (the module's deviations).
fn scsi_activate_link(link: &ScsiLink, act: i32) -> Result<(), Errno> {
    let dev = link.dev();
    match act {
        DVACT_DEACTIVATE => {
            link.state_set(SDEV_S_DYING);
            if let Some(dev) = dev {
                // The C ignores the result.
                let _ = config_deactivate(&dev);
            }
            Ok(())
        }
        _ => match dev {
            Some(dev) => config_suspend(&dev, act),
            None => Ok(()),
        },
    }
}

/// `scsi_probe`: probes the bus, a target or one LUN (-1: all).
pub fn scsi_probe(bus: &DevRef, target: i32, lun: i32) -> Result<(), Errno> {
    if target == -1 && lun == -1 {
        scsi_probe_bus(bus)
    } else if lun == -1 {
        scsi_probe_target(bus, target)
    } else {
        scsi_probe_lun(bus, target, lun)
    }
}

/// `scsi_probe_bus`: probes all possible targets on the bus.
pub fn scsi_probe_bus(bus: &DevRef) -> Result<(), Errno> {
    let buswidth = softc(bus).bus().buswidth;
    let mut rv = Ok(());
    for target in 0..i32::from(buswidth) {
        let r = scsi_probe_target(bus, target);
        if matches!(r, Err(e) if e != Errno::EINVAL) {
            rv = r;
        }
    }
    rv
}

/// `scsi_probe_target`: probes the LUNs the target reports, or all of them.
pub fn scsi_probe_target(bus: &DevRef, target: i32) -> Result<(), Errno> {
    let sb = softc(bus);
    if target < 0 || target == i32::from(sb.bus().adapter_target) {
        return Err(Errno::EINVAL);
    }

    let lunarray = scsi_get_target_luns(bus, sb, target);
    if lunarray.count == 0 {
        return Err(Errno::EINVAL);
    }

    let count = usize::try_from(lunarray.count).unwrap_or(0);
    let mut rv = Ok(());
    for &lun in lunarray.luns.iter().take(count) {
        let r = scsi_probe_link(bus, sb, target, i32::from(lun), lunarray.dumbscan);
        if r == Err(Errno::EINVAL) && lunarray.dumbscan == 1 {
            return Ok(());
        }
        if matches!(r, Err(e) if e != Errno::EINVAL) {
            rv = r;
        }
    }
    rv
}

/// `scsi_probe_lun`: probes one LUN of the target (*not* a dumbscan).
pub fn scsi_probe_lun(bus: &DevRef, target: i32, lun: i32) -> Result<(), Errno> {
    let sb = softc(bus);
    if target < 0 || target == i32::from(sb.bus().adapter_target) || lun < 0 {
        return Err(Errno::EINVAL);
    }

    scsi_probe_link(bus, sb, target, lun, 0)
}

/// `scsi_probe_link`: makes a link for (target, lun), asks the device what it is, and
/// attaches the driver that wants it. `Err(EINVAL)` says there is nothing at LUN 0 or the
/// device does not tell its LUNs apart (`dumbscan`).
fn scsi_probe_link(
    bus: &DevRef,
    sb: &ScsibusSoftc,
    target: i32,
    lun: i32,
    dumbscan: i32,
) -> Result<(), Errno> {
    // Skip this slot if it is already attached and try the next LUN.
    if scsi_link_of(sb, target, lun).is_some() {
        return Ok(());
    }

    // The link and its place on the chain, both `M_NOWAIT` as the C's link: a failure is
    // "malloc(scsi_link) failed". The C's `u_int16_t` fields take the numbers as they come.
    let shared = sb.bus();
    let made = LinkRef::new(
        ScsiLink::new(shared.clone(), target as u16, lun as u16),
        M_NOWAIT,
    )
    .and_then(|link| {
        let node = LinkNode {
            link: link.clone(),
            next: None,
        };
        MBox::new(M_DEVBUF, M_NOWAIT, node).map(|node| (link, node))
    });
    let Some((link, node)) = made else {
        // SC_DEBUG(link, SDEV_DB2, ("malloc(scsi_link) failed.\n")).
        return Err(Errno::EINVAL);
    };
    // `link->pool = sb->sb_pool`, before the adapter sees the link, as the C. An adapter that
    // gives its links pools of their own in `dev_probe` (softraid(4)) has no bus pool
    // (`saa_pool` NULL), so the link's one setting is still the adapter's.
    if let Some(pool) = &shared.pool {
        let _ = link.set_pool(pool.clone());
    }
    // SC_DEBUG(link, SDEV_DB2, ("scsi_link created.\n")).

    // Ask the adapter if this will be a valid device.
    if shared.adapter.dev_probe(&link).is_err() {
        // SC_DEBUG(link, SDEV_DB2, ("dev_probe(link) failed.\n")) for LUN 0.
        return if lun == 0 { Err(Errno::EINVAL) } else { Ok(()) };
    }

    let flags = scsi_autoconf.load(Ordering::Relaxed);
    let rslt: Result<(), Errno> = 'bad: {
        // If we haven't been given an io pool by now (the bus's, or the adapter's from
        // `dev_probe`) then fall back to using link->openings.
        if !link.has_pool() {
            let Some(pool) = scsi_iopool_init(None, M_NOWAIT) else {
                // SC_DEBUG(link, SDEV_DB2, ("malloc(pool) failed.\n")).
                break 'bad Err(Errno::ENOMEM);
            };
            let _ = link.set_pool(pool);
            link.flags_set(SDEV_OWN_IOPL);
        }

        // Tell drivers that are paying attention to avoid sync/wide/tags until INQUIRY data
        // has been processed and the quirks information is complete. Some drivers set bits
        // in quirks before we get here, so just add NOTAGS, NOWIDE and NOSYNC.
        let devquirks = link.quirks();
        link.quirks.store(
            devquirks | SDEV_NOSYNC | SDEV_NOWIDE | SDEV_NOTAGS,
            Ordering::Relaxed,
        );

        // Ask the device what it is. (SCSIDEBUG, not configured: the scsidebug_buses,
        // _targets and _luns masks would set scsidebug_level in link->flags here.)

        if lun == 0 {
            // Clear any outstanding errors.
            let _ = scsi_test_unit_ready(
                &link,
                TEST_READY_RETRIES,
                flags
                    | SCSI_IGNORE_ILLEGAL_REQUEST
                    | SCSI_IGNORE_NOT_READY
                    | SCSI_IGNORE_MEDIA_CHANGE,
            );
        }

        // Now go ask the device all about itself, into a zeroed reply.
        let mut reply = ScsiInquiryData::new();
        if let Err(e) = scsi_inquire(&link, &mut reply, flags | SCSI_SILENT) {
            break 'bad Err(if lun == 0 { Errno::EINVAL } else { e });
        }
        // The bytes the device sent (`scsi_inquire` bounds `additional_length` by them);
        // the link keeps those, the rest zero, short fields as blanks.
        let inqbytes = (SID_SCSI2_HDRLEN + usize::from(reply.additional_length))
            .min(size_of::<ScsiInquiryData>());
        let mut inq = ScsiInquiryData::new();
        bytes_of_mut(core::slice::from_mut(&mut inq))[..inqbytes]
            .copy_from_slice(&bytes_of(core::slice::from_ref(&reply))[..inqbytes]);
        if inqbytes < offset_of!(ScsiInquiryData, vendor) {
            inq.vendor.fill(b' ');
        }
        if inqbytes < offset_of!(ScsiInquiryData, product) {
            inq.product.fill(b' ');
        }
        if inqbytes < offset_of!(ScsiInquiryData, revision) {
            inq.revision.fill(b' ');
        }
        if inqbytes < offset_of!(ScsiInquiryData, extra) {
            inq.extra.fill(b' ');
        }
        *link.inqdata.lock() = inq;

        let nodevice = inq.device & SID_TYPE == T_NODEVICE;
        match inq.device & SID_QUAL {
            SID_QUAL_RSVD | SID_QUAL_BAD_LU => break 'bad Ok(()),
            SID_QUAL_LU_OFFLINE => {
                if !(lun == 0 && nodevice) {
                    break 'bad Ok(());
                }
            }
            // SID_QUAL_LU_OK and the vendor-specific qualifiers.
            _ => {
                if nodevice {
                    break 'bad Ok(());
                }
            }
        }

        scsi_devid(&link);

        if lun != 0
            && let Some(link0) = scsi_link_of(sb, target, 0)
            && !link.flags_isset(SDEV_UMASS)
        {
            let id = link.id();
            if (id.is_none() || devid_cmp(link0.id().as_ref(), id.as_ref()))
                && dumbscan == 1
                && inq == link0.inqdata()
            {
                // The device doesn't distinguish between LUNs.
                // SC_DEBUG(link, SDEV_DB1, ("IDENTIFY not supported.\n")).
                break 'bad Err(Errno::EINVAL);
            }
        }

        // Restore what the device wanted.
        let mut quirks = devquirks;

        let (finger, priority) = scsi_inqmatch(&inq, &SCSI_QUIRK_PATTERNS);
        if priority != 0
            && let Some(finger) = finger
        {
            quirks |= finger.quirks;
        }

        match sid_ansii_rev(&inq) {
            SCSI_REV_0 | SCSI_REV_1 => {
                quirks |= SDEV_NOTAGS | SDEV_NOSYNC | SDEV_NOWIDE | SDEV_NOSYNCCACHE;
            }
            SCSI_REV_2 | SCSI_REV_SPC | SCSI_REV_SPC2 => {
                if inq.flags & SID_CmdQue == 0 {
                    quirks |= SDEV_NOTAGS;
                }
                if inq.flags & SID_Sync == 0 {
                    quirks |= SDEV_NOSYNC;
                }
                if inq.flags & SID_WBus16 == 0 {
                    quirks |= SDEV_NOWIDE;
                }
            }
            // By this time SID_Sync and SID_WBus16 were obsolete.
            SCSI_REV_SPC3 | SCSI_REV_SPC4 | SCSI_REV_SPC5 if inq.flags & SID_CmdQue == 0 => {
                quirks |= SDEV_NOTAGS;
            }
            _ => {}
        }
        link.quirks.store(quirks, Ordering::Relaxed);

        // If the device can't use tags, >1 opening may confuse it.
        if quirks & SDEV_NOTAGS != 0 {
            link.openings.store(1, Ordering::Relaxed);
        }

        // note what BASIC type of device it is
        if inq.dev_qual2 & SID_REMOVABLE != 0 {
            link.flags_set(SDEV_REMOVABLE);
        }

        let sa = ScsiAttachArgs {
            sa_sc_link: link.clone(),
        };
        let aux = Aux::Typed(&sa);

        let Some(m) = config_search(Some(&scsibussubmatch), bus, &aux) else {
            let _ = scsibussubprint(&aux, Some(&bus.xname_bytes()[..]));
            printf(format_args!(" not configured\n"));
            break 'bad Ok(());
        };

        // Braindead USB devices, especially some x-in-1 media readers, try to 'help' by
        // pretending any LUN is actually LUN 0 until they see a different LUN used in a
        // command. So do an INQUIRY on LUN 1 at this point to prevent such helpfulness before
        // it causes confusion. (The C points the link at LUN 1 for the command; here a
        // scratch link of LUN 1 shares the link's pool, flags, quirks and openings.)
        if lun == 0
            && link.flags_isset(SDEV_UMASS)
            && scsi_link_of(sb, target, 1).is_none()
            && shared.luns > 1
        {
            scsi_inquire_lun1(&link);
        }

        scsi_add_link(sb, node);

        // Generate a TEST_UNIT_READY command. This gives drivers waiting for valid quirks
        // data a chance to set wide/sync/tag options appropriately. It also clears any
        // outstanding ACA conditions that INQUIRY may leave behind.
        //
        // Do this now so that any messages generated by config_attach() do not have
        // negotiation messages inserted into their midst.
        let _ = scsi_test_unit_ready(
            &link,
            TEST_READY_RETRIES,
            flags | SCSI_IGNORE_ILLEGAL_REQUEST | SCSI_IGNORE_NOT_READY | SCSI_IGNORE_MEDIA_CHANGE,
        );

        let _ = config_attach(Some(bus), m, &aux, Some(&scsibussubprint));
        return Ok(());
    };

    // bad: the link is on no chain (its node goes with it) and no driver has it.
    let _ = scsi_detach_link(sb, &link, DETACH_FORCE);
    rslt
}

/// `scsi_probe_link`'s INQUIRY of LUN 1 for a USB device (the C sets `link->lun` to 1 and
/// back): a scratch link of LUN 1 on the same pool, with the link's flags, quirks and
/// openings, the reply thrown away. Nothing is done when its memory is not there, as the
/// C's `dma_alloc(M_NOWAIT)`.
fn scsi_inquire_lun1(link: &LinkRef) {
    let scratch = ScsiLink::new(link.bus.clone(), link.target, 1);
    scratch.flags.store(link.flags(), Ordering::Relaxed);
    scratch.quirks.store(link.quirks(), Ordering::Relaxed);
    scratch.openings.store(link.openings(), Ordering::Relaxed);
    let Some(scratch) = LinkRef::new(scratch, M_NOWAIT) else {
        return;
    };
    let _ = scratch.set_pool(link.pool().clone());
    let mut usbinq = ScsiInquiryData::new();
    let _ = scsi_inquire(
        &scratch,
        &mut usbinq,
        scsi_autoconf.load(Ordering::Relaxed) | SCSI_SILENT,
    );
}

/// `scsi_detach`: detaches the devices of the bus, of a target or of one LUN (-1: all).
pub fn scsi_detach(bus: &DevRef, target: i32, lun: i32, flags: i32) -> Result<(), Errno> {
    if target == -1 && lun == -1 {
        scsi_detach_bus(bus, flags)
    } else if lun == -1 {
        scsi_detach_target(bus, target, flags)
    } else {
        scsi_detach_lun(bus, target, lun, flags)
    }
}

/// `scsi_detach_bus`: detaches all links from the bus.
fn scsi_detach_bus(bus: &DevRef, flags: i32) -> Result<(), Errno> {
    let sb = softc(bus);
    let mut rv = Ok(());
    let links = scsi_links(sb, None);
    for link in links.iter().flat_map(|l| l.iter().flatten()) {
        let r = scsi_detach_link(sb, link, flags);
        if matches!(r, Err(e) if e != Errno::ENXIO) {
            rv = r;
        }
    }
    rv
}

/// `scsi_detach_target`: detaches all links from the target.
pub fn scsi_detach_target(bus: &DevRef, target: i32, flags: i32) -> Result<(), Errno> {
    let sb = softc(bus);
    let mut rv = Ok(());
    let links = scsi_links(sb, Some(target));
    for link in links.iter().flat_map(|l| l.iter().flatten()) {
        let r = scsi_detach_link(sb, link, flags);
        if matches!(r, Err(e) if e != Errno::ENXIO) {
            rv = r;
        }
    }
    rv
}

/// `scsi_detach_lun`: detaches the (target, lun) link; `Err(EINVAL)` when there is none.
pub fn scsi_detach_lun(bus: &DevRef, target: i32, lun: i32, flags: i32) -> Result<(), Errno> {
    let sb = softc(bus);
    let link = scsi_link_of(sb, target, lun).ok_or(Errno::EINVAL)?;

    scsi_detach_link(sb, &link, flags)
}

/// `scsi_detach_link`: detaching a device from scsibus is a five step process. On success
/// the link is off the bus and holds nothing (its device, pool, identifier); its memory goes
/// with its last handle. `Err(EBUSY)` for an open device without `DETACH_FORCE`.
fn scsi_detach_link(sb: &ScsibusSoftc, link: &LinkRef, flags: i32) -> Result<(), Errno> {
    if flags & DETACH_FORCE == 0 && link.flags_isset(SDEV_OPEN) {
        return Err(Errno::EBUSY);
    }

    // 1. Wake up processes sleeping for an xs.
    if link.has_pool() {
        scsi_link_shutdown(link);
    }

    // 2. Detach the device (the link's handle on it goes with it: a cycle through the
    // device's softc).
    if let Some(dev) = link.dev() {
        config_detach(dev, flags)?;
        let _ = link.set_dev(None);
    }

    // 3. If it's using the openings io allocator, clean that up.
    if link.has_pool() && link.flags_isset(SDEV_OWN_IOPL) {
        scsi_iopool_destroy(link.pool());
    }

    // 4. Free up its state in the adapter.
    link.bus.adapter.dev_free(link);

    // 5. Free up its state in the midlayer.
    let _ = link.set_id(None);
    let node = scsi_remove_link(sb, link);
    drop(node);

    Ok(())
}

/// `scsi_get_link`: the link of (target, lun) on the bus, counted, if any.
pub fn scsi_get_link(bus: &DevRef, target: i32, lun: i32) -> Option<LinkRef> {
    scsi_link_of(softc(bus), target, lun)
}

/// [`scsi_get_link`] on the softc: the C's walk, with one pass of the mutex and one clone.
fn scsi_link_of(sb: &ScsibusSoftc, target: i32, lun: i32) -> Option<LinkRef> {
    let g = sb.links.lock();
    let mut cur = g.as_deref();
    while let Some(node) = cur {
        let link = &node.link;
        if i32::from(link.target) == target && i32::from(link.lun) == lun {
            return Some(link.clone());
        }
        cur = node.next.as_deref();
    }
    None
}

/// `scsi_add_link`: puts the link (its node) at the head of its bus's chain.
fn scsi_add_link(sb: &ScsibusSoftc, mut node: MBox<LinkNode>) {
    let mut g = sb.links.lock();
    node.next = g.take();
    *g = Some(node);
}

/// `scsi_remove_link`: takes the link off its bus's chain, if it is there; its node comes
/// back, for the caller to drop after the mutex.
fn scsi_remove_link(sb: &ScsibusSoftc, link: &LinkRef) -> Option<MBox<LinkNode>> {
    let mut g = sb.links.lock();
    let mut cur: &mut Option<MBox<LinkNode>> = &mut g;
    while cur
        .as_ref()
        .is_some_and(|node| !LinkRef::ptr_eq(&node.link, link))
    {
        cur = &mut cur.as_mut()?.next;
    }
    let mut node = cur.take()?;
    *cur = node.next.take();
    Some(node)
}

/// `scsi_get_target_luns`: the LUNs to probe on the target: the type 0 LUNs REPORT LUNS
/// lists, or all `sb_luns` of them (`dumbscan`) when the device cannot say, and none when
/// there is no LUN 0. A reply that claims more LUNs than its 256 entries is read up to them
/// (the module's deviations).
fn scsi_get_target_luns(bus: &DevRef, sb: &ScsibusSoftc, target: i32) -> ScsiLunArray {
    let mut lunarray = ScsiLunArray {
        luns: [0; 256],
        count: 0,
        dumbscan: 0,
    };

    // LUN 0 *must* be present.
    let _ = scsi_probe_link(bus, sb, target, 0, 0);
    let Some(link0) = scsi_link_of(sb, target, 0) else {
        return lunarray;
    };

    // Initialize dumbscan result. Just in case.
    let nluns = link0.bus.luns;
    for i in 0..nluns {
        lunarray.luns[usize::from(i)] = i;
    }
    lunarray.count = i32::from(nluns);
    lunarray.dumbscan = 1;

    // ATAPI, USB and pre-SPC (i.e. pre-SCSI-3) devices can't ask for a report of valid LUNs.
    if link0.flags_isset(SDEV_UMASS | SDEV_ATAPI) || sid_ansii_rev(&link0.inqdata()) < SCSI_REV_SPC
    {
        return lunarray;
    }

    let size = size_of::<ScsiReportLunsData>();
    let Some(mut buf) = MArray::new(M_DEVBUF, M_WAITOK, size, |_| 0u8) else {
        return lunarray;
    };
    let Some(report) = pod::view_mut::<ScsiReportLunsData>(&mut buf, 0) else {
        return lunarray;
    };

    if scsi_report_luns(
        &link0,
        REPORT_NORMAL,
        report,
        size as u32,
        scsi_autoconf.load(Ordering::Relaxed)
            | SCSI_SILENT
            | SCSI_IGNORE_ILLEGAL_REQUEST
            | SCSI_IGNORE_NOT_READY
            | SCSI_IGNORE_MEDIA_CHANGE,
        10000,
    )
    .is_err()
    {
        return lunarray;
    }

    // XXX In theory we should check if data is full, which would indicate it needs to be
    // enlarged and REPORT LUNS tried again. Solaris tries up to 3 times with larger sizes for
    // data.

    // Return the reported Type-0 LUNs. Type-0 only!
    lunarray.count = 0;
    lunarray.dumbscan = 0;
    let nluns = (_4btol(&report.length) as usize / RPL_LUNDATA_SIZE).min(report.luns.len());
    let mut count = 0;
    for lun in &report.luns[..nluns] {
        if lun.lundata[0] != 0 {
            continue;
        }
        lunarray.luns[count] = lun.lundata[RPL_LUNDATA_T0LUN];
        count += 1;
    }
    lunarray.count = count as i32;

    lunarray
}

/// `scsi_strvis`: `src` made printable into `dst`, NUL-terminated: leading and trailing
/// whitespace and NULs trimmed, inner runs of them collapsed to one space, backslashes
/// doubled, other unprintable bytes as `\ooo`. `dst` needs `4 * src.len() + 1` bytes (the
/// C's contract); what does not fit is dropped, its NUL kept.
pub fn scsi_strvis(dst: &mut [u8], src: &[u8]) {
    let blank = |c: u8| matches!(c, b' ' | b'\t' | b'\n' | b'\0' | 0xff);

    // Trim leading and trailing whitespace and NULs.
    let start = src.iter().position(|&c| !blank(c)).unwrap_or(src.len());
    let end = src
        .iter()
        .rposition(|&c| !blank(c))
        .map_or(start, |i| i + 1);

    let Some(room) = dst.len().checked_sub(1) else {
        return;
    };
    let mut n = 0;
    let mut put = |c: u8| {
        if n < room {
            dst[n] = c;
            n += 1;
        }
    };

    let mut last = 0xff;
    for &c in &src[start..end] {
        if blank(c) {
            // Collapse whitespace and NULs to a single space.
            if last != b' ' {
                put(b' ');
            }
            last = b' ';
        } else if c == b'\\' {
            // Quote backslashes.
            put(b'\\');
            put(b'\\');
            last = b'\\';
        } else {
            if (0x20..0x80).contains(&c) {
                // Copy normal characters.
                put(c);
            } else {
                // Non-printable characters to octal.
                put(b'\\');
                put(((c & 0o300) >> 6) + b'0');
                put(((c & 0o070) >> 3) + b'0');
                put((c & 0o007) + b'0');
            }
            last = c;
        }
    }

    dst[n] = 0;
}

/// `scsi_print_link`: ` targ T lun L: <vendor, product, revision>`, then ` removable` and the
/// device identifier.
fn scsi_print_link(link: &ScsiLink) {
    let mut visbuf = [0u8; 65];
    let inq = link.inqdata();

    printf(format_args!(" targ {} lun {}: ", link.target, link.lun));

    scsi_strvis(&mut visbuf, &inq.vendor);
    printf(format_args!("<{}, ", Str(&visbuf)));
    scsi_strvis(&mut visbuf, &inq.product);
    printf(format_args!("{}, ", Str(&visbuf)));
    scsi_strvis(&mut visbuf, &inq.revision);
    printf(format_args!("{}>", Str(&visbuf)));

    // SCSIDEBUG (not configured): " ATAPI", " SCSI/%d", " SCSI/SPC" or " SCSI/SPC-%d".

    if link.flags_isset(SDEV_REMOVABLE) {
        printf(format_args!(" removable"));
    }

    if let Some(d) = link.id()
        && d.d_type != DEVID_NONE
    {
        let prefix = match d.d_type {
            DEVID_NAA => " naa.",
            DEVID_EUI => " eui.",
            DEVID_T10 => " t10.",
            DEVID_SERIAL => " serial.",
            DEVID_WWN => " wwn.",
            _ => "",
        };
        printf(format_args!("{prefix}"));

        let id = d.id();
        if d.d_flags & DEVID_F_PRINT != 0 {
            for (i, &c) in id.iter().enumerate() {
                if c == b'\0' || c == b' ' {
                    // skip leading blanks
                    // collapse multiple blanks into one
                    if i > 0 && id[i - 1] != c {
                        printf(format_args!("_"));
                    }
                } else if (0x20..0x80).contains(&c) {
                    // normal characters
                    printf(format_args!("{}", char::from(c)));
                } else {
                    // non-printable characters
                    printf(format_args!("~"));
                }
            }
        } else {
            for c in id {
                printf(format_args!("{c:02x}"));
            }
        }
    }
    // SCSIDEBUG (not configured): the link's state, luns, openings, flags and quirks.
}

/// `scsi_inqmatch`: the pattern of `base` that best matches the inquiry data, and its
/// priority (2 for type and removability, plus the length of each vendor, product and
/// revision prefix that matched; 0 and `None` when nothing does). An earlier pattern wins a
/// tie. `base` is any table of patterns, or of structures that begin with one (the C passes
/// the element size; here `AsRef` finds the pattern).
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
    let bytes = bytes_of(core::slice::from_ref(inqbuf));
    // `bcmp(inqbuf->vendor, match->vendor, strlen(match->vendor))`: a long pattern goes on
    // into the fields that follow, as in C.
    let matches = |off: usize, pat: &[u8]| bytes.get(off..off + pat.len()) == Some(pat);

    let mut bestpriority = 0;
    let mut bestmatch = None;
    for entry in base {
        let pattern = entry.as_ref();

        if inqbuf.device != pattern.r#type || removable != pattern.removable {
            continue;
        }
        if !matches(offset_of!(ScsiInquiryData, vendor), pattern.vendor)
            || !matches(offset_of!(ScsiInquiryData, product), pattern.product)
            || !matches(offset_of!(ScsiInquiryData, revision), pattern.revision)
        {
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

/// `scsi_devid`: finds the link's device identifier: from VPD page 0x83, else page 0x80,
/// else the node's world wide name.
fn scsi_devid(link: &LinkRef) {
    /// `struct { struct scsi_vpd_hdr hdr; u_int8_t list[32]; } __packed`.
    const PG_LIST: usize = 32;

    if link.id().is_some() {
        return;
    }

    if sid_ansii_rev(&link.inqdata()) >= SCSI_REV_2 {
        let mut pg = [0u8; size_of::<ScsiVpdHdr>() + PG_LIST];
        let flags = scsi_autoconf.load(Ordering::Relaxed);
        if scsi_inquire_vpd(link, &mut pg, SI_PG_SUPPORTED, flags).is_ok() {
            let len = PG_LIST.min(_2btol(&pg[2..4]) as usize);
            let list = &pg[size_of::<ScsiVpdHdr>()..][..len];
            let pg80 = list.contains(&SI_PG_SERIAL);
            let pg83 = list.contains(&SI_PG_DEVID);

            if pg83 && scsi_devid_pg83(link).is_ok() {
                return;
            }
            if pg80 && scsi_devid_pg80(link).is_ok() {
                return;
            }
        }
    }

    // wwn:
    let _ = scsi_devid_wwn(link);
}

/// `scsi_devid_pg83`: the logical unit's best designator in the device identification page
/// (NAA over EUI-64 over T10).
fn scsi_devid_pg83(link: &LinkRef) -> Result<(), Errno> {
    let flags = scsi_autoconf.load(Ordering::Relaxed);
    let hdrlen = size_of::<ScsiVpdHdr>();
    let dhdrlen = size_of::<ScsiVpdDevidHdr>();

    let mut hdr = [0u8; size_of::<ScsiVpdHdr>()];
    scsi_inquire_vpd(link, &mut hdr, SI_PG_DEVID, flags)?;

    let len = hdrlen + _2btol(&hdr[2..4]) as usize;
    let Some(mut pg) = MArray::new(M_DEVBUF, M_WAITOK, len, |_| 0u8) else {
        return Err(Errno::ENOMEM);
    };
    scsi_inquire_vpd(link, &mut pg, SI_PG_DEVID, flags)?;

    let mut pos = hdrlen;
    let mut idtype = 0;
    let mut chosen: Option<(ScsiVpdDevidHdr, usize)> = None;

    loop {
        if len - pos < dhdrlen {
            return Err(Errno::EIO);
        }
        let Some(dhdr) = pod::at::<ScsiVpdDevidHdr>(&pg, pos) else {
            return Err(Errno::EIO);
        };
        pos += dhdrlen;
        if len - pos < usize::from(dhdr.len) {
            return Err(Errno::EIO);
        }

        if vpd_devid_assoc(dhdr.flags) == VPD_DEVID_ASSOC_LU {
            let r#type = vpd_devid_type(dhdr.flags);
            if matches!(
                r#type,
                VPD_DEVID_TYPE_NAA | VPD_DEVID_TYPE_EUI64 | VPD_DEVID_TYPE_T10
            ) && r#type >= idtype
            {
                idtype = r#type;
                chosen = Some((dhdr, pos));
            }
            // Other types: skip.
        }

        pos += usize::from(dhdr.len);
        if idtype == VPD_DEVID_TYPE_NAA || len == pos {
            break;
        }
    }

    let Some((chdr, id)) = chosen else {
        return Err(Errno::ENODEV);
    };
    let d_type = match vpd_devid_type(chdr.flags) {
        VPD_DEVID_TYPE_NAA => DEVID_NAA,
        VPD_DEVID_TYPE_EUI64 => DEVID_EUI,
        // VPD_DEVID_TYPE_T10, the only other type chosen.
        _ => DEVID_T10,
    };
    let idflags = match vpd_devid_code(chdr.pi_code) {
        VPD_DEVID_CODE_ASCII | VPD_DEVID_CODE_UTF8 => DEVID_F_PRINT,
        _ => 0,
    };
    let _ = link.set_id(devid_alloc(d_type, idflags, chdr.len, &pg[id..]));

    Ok(())
}

/// `scsi_devid_pg80`: vendor, product and the unit serial number page, as a serial
/// identifier. Its length is a `u_int8_t` in `devid_alloc`: a page longer than 231 bytes
/// gives the identifier's first bytes only, as the C (the module's deviations).
fn scsi_devid_pg80(link: &LinkRef) -> Result<(), Errno> {
    let flags = scsi_autoconf.load(Ordering::Relaxed);
    let hdrlen = size_of::<ScsiVpdHdr>();

    let mut hdr = [0u8; size_of::<ScsiVpdHdr>()];
    scsi_inquire_vpd(link, &mut hdr, SI_PG_SERIAL, flags)?;

    let len = _2btol(&hdr[2..4]) as usize;
    if len == 0 {
        return Err(Errno::EINVAL);
    }

    let Some(mut pg) = MArray::new(M_DEVBUF, M_WAITOK, hdrlen + len, |_| 0u8) else {
        return Err(Errno::ENOMEM);
    };
    scsi_inquire_vpd(link, &mut pg, SI_PG_SERIAL, flags)?;

    let inq = link.inqdata();
    let (vlen, plen) = (inq.vendor.len(), inq.product.len());
    let idlen = vlen + plen + len;
    let Some(id) = MArray::new(M_TEMP, M_WAITOK, idlen, |i| {
        if i < vlen {
            inq.vendor[i]
        } else if i < vlen + plen {
            inq.product[i - vlen]
        } else {
            pg[hdrlen + i - vlen - plen]
        }
    }) else {
        return Err(Errno::ENOMEM);
    };

    // devid_alloc's length is a u_int8_t: the C passes the sum truncated.
    let _ = link.set_id(devid_alloc(DEVID_SERIAL, DEVID_F_PRINT, idlen as u8, &id));

    Ok(())
}

/// `scsi_devid_wwn`: the node's world wide name, for LUN 0; `Err(EOPNOTSUPP)` without one.
fn scsi_devid_wwn(link: &ScsiLink) -> Result<(), Errno> {
    let wwnn = link.node_wwn.load(Ordering::Relaxed);
    if link.lun != 0 || wwnn == 0 {
        return Err(Errno::EOPNOTSUPP);
    }

    let wwnn = wwnn.to_be_bytes();
    let _ = link.set_id(devid_alloc(DEVID_WWN, 0, wwnn.len() as u8, &wwnn));

    Ok(())
}

/// `devid_alloc`: a device identifier of the first `len` bytes of `id` (zero where `id` is
/// shorter), counted once; `None` when the memory is not there (`M_WAITOK | M_CANFAIL`).
/// `devid_copy` is a clone of the handle and `devid_free` its drop.
pub fn devid_alloc(r#type: u8, flags: u8, len: u8, id: &[u8]) -> Option<DevidRef> {
    let bytes = MArray::new(M_DEVBUF, M_WAITOK | M_CANFAIL, usize::from(len), |i| {
        id.get(i).copied().unwrap_or(0)
    })?;
    MArc::new(
        M_DEVBUF,
        M_WAITOK | M_CANFAIL,
        Devid::new(r#type, flags, bytes),
    )
}

/// `scsi_req_probe`: a probe of (target, lun) on the bus, run later on `systq`; `ENOMEM`
/// when the "scsiplug" pool has no item.
pub fn scsi_req_probe(bus: &DevRef, target: i32, lun: i32) -> Result<(), Errno> {
    scsi_plug_add(bus, target, lun, 0, scsi_plug_probe)
}

/// `scsi_req_detach`: a detach of (target, lun) on the bus with `how`, run later on
/// `systq`; `ENOMEM` when the "scsiplug" pool has no item.
pub fn scsi_req_detach(bus: &DevRef, target: i32, lun: i32, how: i32) -> Result<(), Errno> {
    scsi_plug_add(bus, target, lun, how, scsi_plug_detach)
}

/// The two requests' common half: the item from the pool (`PR_NOWAIT`), its task set to `f`
/// over the item itself, and queued.
fn scsi_plug_add(
    bus: &DevRef,
    target: i32,
    lun: i32,
    how: i32,
    f: SharedTaskFn,
) -> Result<(), Errno> {
    let Some(p) = SCSI_PLUG_POOL.get_shared(PR_NOWAIT, || ScsiPlug {
        task: Task::unset(),
        bus: bus.clone(),
        target,
        lun,
        how,
    }) else {
        return Err(Errno::ENOMEM);
    };
    p.task.set_shared(f, PoolArc::erase(p.clone()));
    let _ = task_add(&SYSTQ, project(p.as_pin(), |p| &p.task));
    Ok(())
}

/// The request a plug task runs with: the item's words, once its task let go of it (the
/// C's `pool_put` before the call). `None` for a bus that detached since the request: its
/// node is no longer the unit's (the module's deviations).
fn scsi_plug_take(arg: &AnyArc) -> Option<(DevRef, i32, i32, i32)> {
    let p = arg.downcast_ref::<ScsiPlug>()?;
    let req = (p.bus.clone(), p.target, p.lun, p.how);
    p.task.clear();
    let attached = SCSIBUS_UNITS
        .get(req.0.unit())
        .is_some_and(|dev| MArc::ptr_eq(&dev, &req.0));
    attached.then_some(req)
}

/// `scsi_plug_probe`: the task of [`scsi_req_probe`].
fn scsi_plug_probe(arg: &AnyArc) {
    if let Some((bus, target, lun, _)) = scsi_plug_take(arg) {
        let _ = scsi_probe(&bus, target, lun);
    }
}

/// `scsi_plug_detach`: the task of [`scsi_req_detach`].
fn scsi_plug_detach(arg: &AnyArc) {
    if let Some((bus, target, lun, how)) = scsi_plug_take(arg) {
        let _ = scsi_detach(&bus, target, lun, how);
    }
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
            bus_unit: 0,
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
    fn a_transfers_data_is_read_and_written_by_kind() {
        let link = LinkRef::new(ScsiLink::new(bus(1, 0, 0), 0, 0), M_NOWAIT).expect("link");
        let mut xs = ScsiXfer::new(link, SCSI_DATA_IN, Some(SCSI_IOPOOL_POISON));
        let mut four = [0u8; 4];

        // No data: no slice, and every copy is EINVAL.
        assert!(xs.data_slice().is_none());
        assert_eq!(xs.data_read(0, &mut four), Err(Errno::EINVAL));
        assert_eq!(xs.data_write(0, &four), Err(Errno::EINVAL));

        // The midlayer's own buffer: a slice of `datalen` bytes, copies bounded by it.
        let buf = MArray::new(M_DEVBUF, M_WAITOK, 64, |i| i as u8).expect("buf");
        xs.data = XsData::Owned(buf);
        xs.datalen = 8;
        assert_eq!(xs.data_slice().map(<[u8]>::len), Some(8));
        xs.data_read(4, &mut four).unwrap();
        assert_eq!(four, [4, 5, 6, 7]);
        xs.data_write(0, &[0xa0, 0xa1]).unwrap();
        assert_eq!(xs.data_slice().expect("owned")[..3], [0xa0, 0xa1, 2]);
        assert_eq!(xs.data_read(5, &mut four), Err(Errno::EINVAL));
        assert_eq!(xs.data_write(usize::MAX, &four), Err(Errno::EINVAL));
        xs.data_slice_mut().expect("owned")[7] = 0x77;
        xs.data_read(4, &mut four).unwrap();
        assert_eq!(four, [4, 5, 6, 0x77]);

        // A range the kernel has only as an address: no slice, copies through the token.
        let range: &'static mut [u8; 16] = Box::leak(Box::new([0u8; 16]));
        let addr = range.as_mut_ptr().expose_provenance();
        xs.data = XsData::Range { addr, len: 16 };
        xs.datalen = 12;
        assert!(xs.data_slice().is_none());
        assert!(xs.data_slice_mut().is_none());
        xs.data_write(8, &[1, 2, 3, 4]).unwrap();
        xs.data_read(8, &mut four).unwrap();
        assert_eq!(four, [1, 2, 3, 4]);
        assert_eq!(xs.data_write(9, &four), Err(Errno::EINVAL), "past datalen");
        // A range the kernel cannot reach faults.
        xs.data = XsData::Range {
            addr: 0x1000,
            len: 16,
        };
        assert_eq!(xs.data_read(0, &mut four), Err(Errno::EFAULT));
    }

    #[test]
    fn a_buffers_data_is_a_slice_only_when_mapped() {
        let _g = crate::testutil::bufcache_install(4 << 20, 64);
        let link = LinkRef::new(ScsiLink::new(bus(1, 0, 0), 0, 0), M_NOWAIT).expect("link");
        let mut xs = ScsiXfer::new(link, SCSI_DATA_OUT, Some(SCSI_IOPOOL_POISON));

        // A cache buffer is mapped: the C's one copy, through a slice.
        let t = crate::fs::bio::geteblk(4096);
        t.buf().set_bcount(4096);
        xs.data = XsData::Buf;
        xs.bp = Some(t);
        xs.datalen = 1024;
        assert_eq!(xs.data_slice().map(<[u8]>::len), Some(1024));
        xs.data_write(1020, &[9, 8, 7, 6]).unwrap();
        assert_eq!(xs.data_slice().expect("mapped")[1020..], [9, 8, 7, 6]);
        let mut four = [0u8; 4];
        xs.data_read(1020, &mut four).unwrap();
        assert_eq!(four, [9, 8, 7, 6]);
        if let Some(t) = xs.bp.take() {
            crate::fs::bio::brelse(t);
        }

        // A buffer with an address only (physio's window, a foreign buffer): the token.
        let page: &'static mut [u8; 64] = Box::leak(Box::new([0u8; 64]));
        let bp: &'static Buf = Box::leak(Box::new(Buf::new()));
        bp.set_data_addr(page.as_mut_ptr().expose_provenance());
        xs.bp = Some(BufRef::foreign(bp));
        xs.datalen = 64;
        assert!(xs.data_slice().is_none());
        xs.data_write(60, &[1, 2, 3, 4]).unwrap();
        xs.data_read(60, &mut four).unwrap();
        assert_eq!(four, [1, 2, 3, 4]);
        // Unmapped and with no address (b_data NULL): nothing to copy.
        bp.set_data_addr(0);
        assert_eq!(xs.data_read(0, &mut four), Err(Errno::EINVAL));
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

    // scsiconf.c's half: the print routines and the quirk table against the C's vectors,
    // then the bus over a scripted adapter on the autoconfiguration tests' machine.

    fn strvis(src: &[u8], room: usize) -> std::vec::Vec<u8> {
        let mut dst = std::vec![0xaau8; room];
        scsi_strvis(&mut dst, src);
        let n = dst.iter().position(|&c| c == 0).expect("a NUL");
        dst.truncate(n);
        dst
    }

    #[test]
    fn strvis_trims_collapses_and_quotes() {
        assert_eq!(strvis(b"QEMU    ", 33), b"QEMU");
        assert_eq!(strvis(b"  \0QEMU  HARDDISK\xff\xff", 65), b"QEMU HARDDISK");
        assert_eq!(strvis(b"a\t\n\0b", 21), b"a b");
        assert_eq!(strvis(b"a\\b", 13), b"a\\\\b");
        assert_eq!(strvis(b"x\x01\x80y", 17), b"x\\001\\200y");
        assert_eq!(strvis(b"", 1), b"");
        assert_eq!(strvis(b"    ", 17), b"");
        // A short destination keeps what fits and its NUL.
        assert_eq!(strvis(b"abcdef", 4), b"abc");
        // No room at all: nothing is written.
        let mut none: [u8; 0] = [];
        scsi_strvis(&mut none, b"abc");
    }

    fn inquiry(
        device: u8,
        removable: bool,
        vendor: &[u8],
        product: &[u8],
        rev: &[u8],
    ) -> ScsiInquiryData {
        let mut inq = ScsiInquiryData::new();
        inq.device = device;
        inq.dev_qual2 = if removable { SID_REMOVABLE } else { 0 };
        inq.vendor.fill(b' ');
        inq.product.fill(b' ');
        inq.revision.fill(b' ');
        inq.vendor[..vendor.len()].copy_from_slice(vendor);
        inq.product[..product.len()].copy_from_slice(product);
        inq.revision[..rev.len()].copy_from_slice(rev);
        inq
    }

    #[test]
    fn inqmatch_finds_the_quirks() {
        let inq = inquiry(T_CDROM, true, b"PLEXTOR ", b"CD-ROM PX-40TS", b"1.01");
        let (m, pri) = scsi_inqmatch(&inq, &SCSI_QUIRK_PATTERNS);
        assert_eq!(m.expect("PLEXTOR").quirks, SDEV_NOSYNC);
        assert_eq!(pri, 2 + 7 + 14 + 4);

        // A vendor pattern longer than the field runs on into the product, as the C's bcmp.
        let inq = inquiry(T_CDROM, true, b"MATSHITA", b" CR-574", b"1.06");
        let (m, pri) = scsi_inqmatch(&inq, &SCSI_QUIRK_PATTERNS);
        let m = m.expect("MATSHITA");
        assert_eq!(m.pattern.revision, b"1.06");
        assert_eq!(m.quirks, ADEV_NOCAPACITY);
        assert_eq!(pri, 2 + 15 + 4);

        // Removability and type must match.
        let inq = inquiry(T_CDROM, false, b"PLEXTOR ", b"CD-ROM PX-40TS", b"1.01");
        assert_eq!(scsi_inqmatch(&inq, &SCSI_QUIRK_PATTERNS).1, 0);
        let inq = inquiry(T_DIRECT, false, b"QEMU    ", b"QEMU HARDDISK", b"2.5+");
        let (m, pri) = scsi_inqmatch(&inq, &SCSI_QUIRK_PATTERNS);
        assert!(m.is_none());
        assert_eq!(pri, 0);
    }

    #[test]
    fn inqmatch_prefers_the_longest_match() {
        static PATTERNS: [ScsiInquiryPattern; 3] = [
            ScsiInquiryPattern {
                r#type: T_DIRECT,
                removable: T_FIXED,
                vendor: b"",
                product: b"",
                revision: b"",
            },
            ScsiInquiryPattern {
                r#type: T_DIRECT,
                removable: T_FIXED,
                vendor: b"IBM",
                product: b"",
                revision: b"",
            },
            ScsiInquiryPattern {
                r#type: T_DIRECT,
                removable: T_REMOV,
                vendor: b"IBM",
                product: b"DCAS",
                revision: b"",
            },
        ];
        let inq = inquiry(T_DIRECT, false, b"IBM     ", b"DCAS-32160", b"S65A");
        let (m, pri) = scsi_inqmatch(&inq, &PATTERNS);
        assert!(core::ptr::eq(m.expect("IBM"), &PATTERNS[1]));
        assert_eq!(pri, 5);
        // The generic pattern alone gives 2.
        assert_eq!(scsi_inqmatch(&inq, &PATTERNS[..1]).1, 2);
        // The quirk table: IBM DCAS is NOTAGS.
        let (m, _) = scsi_inqmatch(&inq, &SCSI_QUIRK_PATTERNS);
        assert_eq!(m.expect("DCAS").quirks, SDEV_NOTAGS);
    }

    #[test]
    fn devid_alloc_takes_len_bytes_and_counts() {
        crate::testutil::install();
        let d = devid_alloc(DEVID_SERIAL, DEVID_F_PRINT, 6, b"abc").expect("devid");
        assert_eq!(
            (d.d_type, d.d_flags, d.d_len()),
            (DEVID_SERIAL, DEVID_F_PRINT, 6)
        );
        assert_eq!(d.id(), b"abc\0\0\0");
        let d2 = devid_alloc(DEVID_SERIAL, DEVID_F_PRINT, 2, b"abc").expect("devid");
        assert_eq!(d2.id(), b"ab");
        // devid_copy is a clone, devid_free a drop.
        let copy = d.clone();
        assert!(devid_cmp(Some(&d), Some(&copy)));
        drop(copy);
        assert_eq!(MArc::count(&d), 1);
    }

    // ---- the bus ----

    use crate::dev::autoconf::config_rootfound;
    use crate::dev::autoconf::tests::{add_row, row_loc, setup_root};
    use crate::dev::device::{DVACT_SUSPEND, FSTATE_STAR};
    use crate::dev::scsi::scsi_all::{INQUIRY, REPORT_LUNS, SI_EVPD, T_PROCESSOR, TEST_UNIT_READY};
    use crate::dev::scsi::scsi_base::{scsi_copy_internal_data, scsi_done};
    use crate::testutil::printf_count;
    use std::string::String;
    use std::sync::atomic::AtomicUsize;
    use std::sync::{Arc, Mutex as StdMutex, PoisonError};
    use std::vec::Vec;

    /// A device the scripted adapter answers for.
    struct FakeDev {
        target: u16,
        /// `None`: every LUN of the target (a device that does not tell them apart).
        lun: Option<u16>,
        inq: Vec<u8>,
        /// The VPD pages, by page code.
        vpd: Vec<(u8, Vec<u8>)>,
        /// The REPORT LUNS reply, if it knows the command.
        luns: Option<Vec<u8>>,
    }

    /// What the adapter saw and did.
    #[derive(Default)]
    struct FakeBus {
        devs: StdMutex<Vec<FakeDev>>,
        /// (target, lun, opcode, EVPD page) of every command.
        cmds: StdMutex<Vec<(u16, u16, u8, Option<u8>)>>,
        probes: AtomicUsize,
        frees: AtomicUsize,
    }

    impl FakeBus {
        fn cmds(&self) -> Vec<(u16, u16, u8, Option<u8>)> {
            self.cmds
                .lock()
                .unwrap_or_else(PoisonError::into_inner)
                .clone()
        }
    }

    struct Fake(Arc<FakeBus>);

    impl ScsiAdapter for Fake {
        fn scsi_cmd(&self, mut xs: XsBox) {
            let (target, lun) = (xs.link().target, xs.link().lun);
            let cdb = [xs.cmd.opcode, xs.cmd.bytes[0], xs.cmd.bytes[1]];
            let page = (cdb[0] == INQUIRY && cdb[1] & SI_EVPD != 0).then_some(cdb[2]);
            self.0
                .cmds
                .lock()
                .unwrap_or_else(PoisonError::into_inner)
                .push((target, lun, cdb[0], page));
            let reply: Option<Option<Vec<u8>>> = {
                let devs = self.0.devs.lock().unwrap_or_else(PoisonError::into_inner);
                devs.iter()
                    .find(|d| d.target == target && d.lun.is_none_or(|l| l == lun))
                    .map(|d| match (cdb[0], page) {
                        (INQUIRY, None) => Some(d.inq.clone()),
                        (INQUIRY, Some(p)) => {
                            d.vpd.iter().find(|(c, _)| *c == p).map(|(_, b)| b.clone())
                        }
                        (REPORT_LUNS, _) => d.luns.clone(),
                        _ => Some(Vec::new()),
                    })
            };
            match reply {
                None => xs.error = XS_SELTIMEOUT,
                Some(None) => xs.error = XS_DRIVER_STUFFUP,
                Some(Some(data)) => {
                    xs.error = XS_NOERROR;
                    if !data.is_empty() {
                        scsi_copy_internal_data(&mut xs, &data);
                    }
                }
            }
            scsi_done(xs);
        }
        fn dev_probe(&self, _link: &ScsiLink) -> Result<(), Errno> {
            self.0.probes.fetch_add(1, Ordering::Relaxed);
            Ok(())
        }
        fn dev_free(&self, _link: &ScsiLink) {
            self.0.frees.fetch_add(1, Ordering::Relaxed);
        }
    }

    /// A 36-byte standard INQUIRY reply.
    fn std_inquiry(device: u8, version: u8, flags: u8, vendor: &[u8], product: &[u8]) -> Vec<u8> {
        let inq = inquiry(device, false, vendor, product, b"1.0");
        let mut b = bytes_of(core::slice::from_ref(&inq))[..36].to_vec();
        b[2] = version;
        b[4] = 31;
        b[7] = flags;
        b
    }

    fn dev(target: u16, lun: Option<u16>, inq: Vec<u8>) -> FakeDev {
        FakeDev {
            target,
            lun,
            inq,
            vpd: Vec::new(),
            luns: None,
        }
    }

    /// The test disk driver (`sd`'s stand-in): direct-access devices.
    struct Tsd;

    /// What the test disks were asked to do, by name.
    static TSD_LOG: StdMutex<Vec<String>> = StdMutex::new(Vec::new());
    static TSD_UNITS: UnitTable = UnitTable::new();
    static TSD: Typed<Tsd> = Typed::NEW;
    static TSD_PATTERNS: [ScsiInquiryPattern; 1] = [ScsiInquiryPattern {
        r#type: T_DIRECT,
        removable: T_FIXED,
        vendor: b"",
        product: b"",
        revision: b"",
    }];

    fn tsd_log(s: String) {
        TSD_LOG
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .push(s);
    }

    fn take_tsd_log() -> Vec<String> {
        core::mem::take(&mut *TSD_LOG.lock().unwrap_or_else(PoisonError::into_inner))
    }

    impl Driver for Tsd {
        const NAME: &'static [u8] = b"tsd";
        const CLASS: Devclass = DV_DULL;
        type Bus = Scsibus;
        type Softc = ();
        fn units() -> &'static UnitTable {
            &TSD_UNITS
        }
        fn softc(_id: &Ident<'_>) {}
        fn probe(_parent: Option<&DevRef>, _m: &Match, sa: &ScsiAttachArgs) -> i32 {
            scsi_inqmatch(&sa.sa_sc_link.inqdata(), &TSD_PATTERNS).1
        }
        fn attach(_parent: Option<&DevRef>, dev: &DevRef, _sc: &(), sa: &ScsiAttachArgs) {
            let _ = sa.sa_sc_link.set_dev(Some(dev.clone()));
            printf(format_args!("\n"));
        }
        fn detach(dev: &DevRef, _sc: &(), _flags: i32) -> Result<(), Errno> {
            tsd_log(std::format!("detach {}", dev.xname()));
            Ok(())
        }
        fn activate(dev: &DevRef, _sc: &(), act: i32) -> Option<Result<(), Errno>> {
            tsd_log(std::format!("activate {} {act}", dev.xname()));
            Some(Ok(()))
        }
    }

    /// The bio(4) double: what was registered.
    struct FakeBio(StdMutex<Vec<String>>);

    impl Bio for FakeBio {
        fn register(&self, dev: &DevRef, _ioctl: BioIoctlFn) -> Result<(), Errno> {
            self.0
                .lock()
                .unwrap_or_else(PoisonError::into_inner)
                .push(std::format!("register {}", dev.xname()));
            Ok(())
        }
        fn unregister(&self, dev: &DevRef) {
            self.0
                .lock()
                .unwrap_or_else(PoisonError::into_inner)
                .push(std::format!("unregister {}", dev.xname()));
        }
    }

    static FAKE_BIO: FakeBio = FakeBio(StdMutex::new(Vec::new()));

    /// The bus of a test: `scsibus0 at root` (`buswidth` targets, the adapter at
    /// `adapter_target`, the bus's `flags` and `luns`) over the devices `devs`, with `tsd*` at
    /// any target and LUN below it; the machine's guard, the adapter's record and the bus.
    fn attach_bus(
        devs: Vec<FakeDev>,
        buswidth: u16,
        adapter_target: u16,
        flags: u16,
        luns: u8,
    ) -> (std::sync::MutexGuard<'static, ()>, Arc<FakeBus>, DevRef) {
        let mem = setup_root(&SCSIBUS);
        add_row(row_loc(&TSD, &[0], &[-1, -1], 0, FSTATE_STAR, 0));
        scsibus_bio_register(&FAKE_BIO);
        let _ = take_tsd_log();
        let fake = Arc::new(FakeBus::default());
        *fake.devs.lock().unwrap_or_else(PoisonError::into_inner) = devs;
        let saa = ScsibusAttachArgs {
            saa_adapter: LoanSlot::new(Some(Box::new(Fake(fake.clone())))),
            saa_pool: None,
            saa_wwpn: 0,
            saa_wwnn: 0,
            saa_quirks: 0,
            saa_flags: flags,
            saa_openings: 4,
            saa_adapter_target: adapter_target,
            saa_adapter_buswidth: buswidth,
            saa_luns: luns,
        };
        let bus = config_rootfound(b"scsibus", &Aux::Typed(&saa)).expect("scsibus0");
        (mem, fake, bus)
    }

    /// Every link the adapter was asked about is freed in it by the time the bus is gone.
    fn detach_bus(fake: &FakeBus, bus: DevRef) {
        assert_eq!(crate::dev::autoconf::config_detach(bus, 0), Ok(()));
        assert_eq!(
            fake.probes.load(Ordering::Relaxed),
            fake.frees.load(Ordering::Relaxed)
        );
    }

    // The C's probe of a pre-SPC bus: the attach line, the LUN 0 disk attached with its
    // quirks from the revision, the other LUNs taken for the same device (dumbscan), the
    // links freed by the bus's detach after their device.
    #[test]
    fn probe_bus_attaches_lun0_and_detach_frees_every_link() {
        let attach_line = ": 4 targets, initiator 3\n";
        let line = "tsd0 at scsibus0 targ 1 lun 0: <EMIBSDA, FAKE DISK A, 1.0>\n";
        let (a0, l0) = (printf_count(attach_line), printf_count(line));
        let inq = std_inquiry(T_DIRECT, SCSI_REV_2, 0, b"EMIBSDA", b"FAKE DISK A");
        let (_mem, fake, bus) = attach_bus(std::vec![dev(1, None, inq)], 4, 3, 0, 8);
        assert_eq!(bus.xname(), "scsibus0");
        assert_eq!(printf_count(attach_line), a0 + 1);
        assert_eq!(printf_count(line), l0 + 1);
        assert_eq!(
            FAKE_BIO
                .0
                .lock()
                .unwrap_or_else(PoisonError::into_inner)
                .last()
                .map(String::as_str),
            Some("register scsibus0")
        );

        let link = scsi_get_link(&bus, 1, 0).expect("the disk");
        assert!(
            scsi_get_link(&bus, 1, 1).is_none(),
            "dumbscan stops at a copy of LUN 0"
        );
        assert!(scsi_get_link(&bus, 0, 0).is_none());
        // The adapter's own target was never asked about.
        assert!(fake.cmds().iter().all(|c| c.0 != 3));
        // SCSI-2 without CmdQue, Sync or WBus16: no tags, no sync, no wide, one opening.
        assert_eq!(link.quirks(), SDEV_NOTAGS | SDEV_NOSYNC | SDEV_NOWIDE);
        assert_eq!(link.openings(), 1);
        assert!(link.flags_isset(SDEV_OWN_IOPL));
        assert_eq!(link.bus.bus_unit, 0);
        assert_eq!(
            link.dev().map(|d| String::from(d.xname())).as_deref(),
            Some("tsd0")
        );

        // A suspend reaches the disk.
        assert_eq!(scsi_activate(&bus, -1, -1, DVACT_SUSPEND), Ok(()));
        assert_eq!(
            take_tsd_log(),
            [std::format!("activate tsd0 {DVACT_SUSPEND}")]
        );

        // An open device stays unless forced.
        link.flags_set(SDEV_OPEN);
        assert_eq!(scsi_detach(&bus, 1, 0, 0), Err(Errno::EBUSY));
        link.flags_clr(SDEV_OPEN);
        assert_eq!(
            scsi_detach(&bus, 2, 0, 0),
            Err(Errno::EINVAL),
            "no such link"
        );

        // config_detach(9) deactivates the disk before its detach.
        detach_bus(&fake, bus.clone());
        assert_eq!(
            take_tsd_log(),
            [
                std::format!("activate tsd0 {DVACT_DEACTIVATE}"),
                String::from("detach tsd0")
            ]
        );
        assert!(link.dev().is_none() && link.id().is_none());
        assert_eq!(
            FAKE_BIO
                .0
                .lock()
                .unwrap_or_else(PoisonError::into_inner)
                .last()
                .map(String::as_str),
            Some("unregister scsibus0")
        );
    }

    /// A REPORT LUNS reply of `luns` (type 0 unless the byte pair says otherwise) that claims
    /// `claimed` entries.
    fn report(luns: &[[u8; 2]], claimed: u32) -> Vec<u8> {
        let mut b = Vec::new();
        b.extend_from_slice(&(claimed * 8).to_be_bytes());
        b.extend_from_slice(&[0; 4]);
        for l in luns {
            b.extend_from_slice(&[l[0], l[1], 0, 0, 0, 0, 0, 0]);
        }
        b
    }

    // An SPC-3 target: REPORT LUNS picks the type 0 LUNs (a reply claiming more than its 256
    // entries is read up to them), LUN 0's NAA designator (VPD 0x83) and LUN 2's serial
    // (VPD 0x80) printed as the C prints them.
    #[test]
    fn report_luns_and_device_identifiers() {
        let mut lun0 = dev(
            0,
            Some(0),
            std_inquiry(
                T_DIRECT,
                SCSI_REV_SPC3,
                SID_CmdQue,
                b"EMIBSDB",
                b"FAKE DISK B",
            ),
        );
        lun0.vpd = std::vec![
            (
                SI_PG_SUPPORTED,
                std::vec![0, SI_PG_SUPPORTED, 0, 3, 0x00, 0x80, 0x83]
            ),
            (
                SI_PG_DEVID,
                std::vec![
                    0, 0x83, 0, 12, 0x01, 0x03, 0, 8, 0x60, 0x01, 0x40, 0x5a, 0, 0, 0, 1
                ],
            ),
        ];
        lun0.luns = Some(report(&[[0, 0], [0x40, 5], [0, 2]], 300));
        let mut lun2 = dev(
            0,
            Some(2),
            std_inquiry(
                T_DIRECT,
                SCSI_REV_SPC3,
                SID_CmdQue,
                b"EMIBSDB",
                b"FAKE DISK B",
            ),
        );
        lun2.vpd = std::vec![
            (
                SI_PG_SUPPORTED,
                std::vec![0, SI_PG_SUPPORTED, 0, 2, 0x00, 0x80]
            ),
            (
                SI_PG_SERIAL,
                std::vec![0, 0x80, 0, 4, b'S', b'E', b'R', b'2']
            ),
        ];
        let l0 = "targ 0 lun 0: <EMIBSDB, FAKE DISK B, 1.0> naa.6001405a00000001\n";
        let l2 = "targ 0 lun 2: <EMIBSDB, FAKE DISK B, 1.0> serial.EMIBSDB_FAKE_DISK_B_SER2\n";
        let (c0, c2) = (printf_count(l0), printf_count(l2));
        let (_mem, fake, bus) = attach_bus(std::vec![lun0, lun2], 1, SDEV_NO_ADAPTER_TARGET, 0, 8);
        assert_eq!(printf_count(l0), c0 + 1);
        assert_eq!(printf_count(l2), c2 + 1);
        assert!(scsi_get_link(&bus, 0, 2).is_some());
        // LUN 5 is not type 0 and LUN 1 was never listed: neither was asked about.
        assert!(fake.cmds().iter().all(|c| c.1 == 0 || c.1 == 2));
        // Tagged SPC-3: the bus's openings stay.
        let link = scsi_get_link(&bus, 0, 0).expect("LUN 0");
        assert_eq!((link.quirks(), link.openings()), (0, 4));
        assert_eq!(scsi_detach_target(&bus, 0, 0), Ok(()));
        assert!(scsi_get_link(&bus, 0, 0).is_none() && scsi_get_link(&bus, 0, 2).is_none());
        detach_bus(&fake, bus);
    }

    // A device no driver wants, whose INQUIRY stops before the vendor: printed with blanks
    // for the fields it did not send and "not configured", and no link kept.
    #[test]
    fn a_short_inquiry_no_driver_wants_is_not_configured() {
        let mut inq = std_inquiry(T_PROCESSOR, SCSI_REV_0, 0, b"", b"");
        inq.truncate(8);
        inq[4] = 3;
        let line = "scsibus0 targ 0 lun 0: <, , > not configured\n";
        let before = printf_count(line);
        let (_mem, fake, bus) = attach_bus(std::vec![dev(0, Some(0), inq)], 1, 7, 0, 1);
        assert_eq!(printf_count(line), before + 1);
        assert!(scsi_get_link(&bus, 0, 0).is_none());
        detach_bus(&fake, bus);
    }

    // A USB device's LUN 1 is asked an INQUIRY before LUN 0's driver attaches, and every LUN
    // is attached (no dumbscan check for USB).
    #[test]
    fn umass_lun1_is_asked_before_lun0_attaches() {
        let inq = std_inquiry(T_DIRECT, SCSI_REV_2, SID_CmdQue, b"EMIBSDC", b"FAKE STICK");
        let (_mem, fake, bus) = attach_bus(std::vec![dev(0, None, inq)], 1, 7, SDEV_UMASS, 2);
        let cmds = fake.cmds();
        let lun1 = cmds.iter().position(|c| c.1 == 1).expect("LUN 1 asked");
        let turs: Vec<usize> = cmds
            .iter()
            .enumerate()
            .filter(|(_, c)| c.1 == 0 && c.2 == TEST_UNIT_READY)
            .map(|(i, _)| i)
            .collect();
        assert_eq!(turs.len(), 2);
        assert_eq!(cmds[lun1].2, INQUIRY);
        assert!(
            lun1 < turs[1],
            "LUN 1's INQUIRY comes before LUN 0's last TUR"
        );
        // No VPD page for USB (`scsi_inquire_vpd`'s EJUSTRETURN) and both LUNs attached.
        assert!(cmds.iter().all(|c| c.3.is_none()));
        assert!(scsi_get_link(&bus, 0, 1).is_some());
        detach_bus(&fake, bus);
    }

    // bio(4)'s probe and detach of one LUN, and what the bus's ioctl refuses.
    #[test]
    fn bioctl_probes_and_detaches_one_lun() {
        let (_mem, fake, bus) = attach_bus(Vec::new(), 2, 7, 0, 1);
        fake.devs
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .push(dev(
                1,
                Some(0),
                std_inquiry(T_DIRECT, SCSI_REV_2, 0, b"EMIBSDD", b"LATE"),
            ));
        let sdev = SbiocDevice {
            sd_cookie: 0,
            sd_target: 1,
            sd_lun: 0,
        };
        let mut arg = bytes_of(core::slice::from_ref(&sdev)).to_vec();
        assert_eq!(scsibusbioctl(&bus, SBIOCPROBE, &mut arg), Ok(()));
        assert!(scsi_get_link(&bus, 1, 0).is_some());
        assert_eq!(scsibusbioctl(&bus, SBIOCDETACH, &mut arg), Ok(()));
        assert!(scsi_get_link(&bus, 1, 0).is_none());
        assert_eq!(
            scsibusbioctl(&bus, SBIOCDETACH, &mut arg),
            Err(Errno::EINVAL)
        );
        assert_eq!(
            scsibusbioctl(&bus, SBIOCPROBE, &mut arg[..4]),
            Err(Errno::EINVAL)
        );
        assert_eq!(scsibusbioctl(&bus, 0, &mut arg), Err(Errno::ENOTTY));
        detach_bus(&fake, bus);
    }

    // The plug requests run on systq: a probe, a detach, and nothing for a bus that has
    // gone since its request.
    #[test]
    fn plug_requests_run_on_systq() {
        crate::base::task::taskq_init_once();
        let (_mem, fake, bus) = attach_bus(Vec::new(), 2, 7, 0, 1);
        fake.devs
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .push(dev(
                1,
                Some(0),
                std_inquiry(T_DIRECT, SCSI_REV_2, 0, b"EMIBSDE", b"PLUG"),
            ));
        assert_eq!(scsi_req_probe(&bus, 1, 0), Ok(()));
        crate::base::task::taskq_barrier(&SYSTQ);
        assert!(scsi_get_link(&bus, 1, 0).is_some());
        assert_eq!(scsi_req_detach(&bus, 1, 0, 0), Ok(()));
        crate::base::task::taskq_barrier(&SYSTQ);
        assert!(scsi_get_link(&bus, 1, 0).is_none());

        detach_bus(&fake, bus.clone());
        let asked = fake.cmds().len();
        assert_eq!(scsi_req_probe(&bus, 1, 0), Ok(()));
        crate::base::task::taskq_barrier(&SYSTQ);
        assert_eq!(fake.cmds().len(), asked, "a gone bus is not probed");
    }

    // The locators: a row for target 2 LUN 5 takes that link only.
    #[test]
    fn submatch_checks_the_locators() {
        let (_mem, fake, bus) = attach_bus(Vec::new(), 1, 7, 0, 1);
        let row = row_loc(&TSD, &[0], &[2, 5], 0, FSTATE_STAR, 0);
        let link = |t, l| {
            let shared = softc(&bus).bus().clone();
            LinkRef::new(ScsiLink::new(shared, t, l), M_WAITOK).expect("link")
        };
        for (t, l, want) in [(2, 5, 2), (2, 4, 0), (1, 5, 0)] {
            let sa = ScsiAttachArgs {
                sa_sc_link: link(t, l),
            };
            assert_eq!(
                scsibussubmatch(Some(&bus), &Match::Row(row), &Aux::Typed(&sa)),
                want
            );
        }
        detach_bus(&fake, bus);
    }

    // A link whose driver has not attached is marked dying and nothing else happens (the C
    // passes NULL on).
    #[test]
    fn activate_a_link_without_a_device() {
        let shared = bus(1, 0, 0);
        let link = LinkRef::new(ScsiLink::new(shared, 0, 0), M_WAITOK).expect("link");
        assert_eq!(scsi_activate_link(&link, DVACT_SUSPEND), Ok(()));
        assert!(!link.state_isset(SDEV_S_DYING));
        assert_eq!(scsi_activate_link(&link, DVACT_DEACTIVATE), Ok(()));
        assert!(link.state_isset(SDEV_S_DYING));
    }
}
/* </TESTS> */
