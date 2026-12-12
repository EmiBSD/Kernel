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
//! The SCSI midlayer of OpenBSD's `sys/scsi/` as `bsd`'s adapters see it: the midlayer, sd(4)
//! and cd(4) are the kernel's (`kernel::dev::scsi`, N7.4); `scsi_native` is the legacy edge
//! the adapters in `bsd` still call through, and `sd`/`cd` the switch entries `conf.rs`
//! names.
//!
//! LZ's module paths stay for the adapters (`scsiconf`, `scsi_base`, `scsi_all`,
//! `scsi_disk`, `scsi_message`): each re-exports the kernel's module and, by name, the
//! edge's items of LZ's shape (a name imported by name takes precedence over the glob).
//! Scaffolding (docs/SCAFFOLDING.md) until the last adapter is the kernel's.

#[forbid(unsafe_code)]
pub mod cd;
pub mod scsi_native;
#[forbid(unsafe_code)]
pub mod sd;

/// LZ's `scsi/scsi_all.rs` path: the kernel's command and data formats, with the edge's
/// `ScsiWire` views.
pub mod scsi_all {
    pub use super::scsi_native::{ScsiWire, wire_mut, wire_ref};
    pub use kernel::dev::scsi::scsi_all::*;
}

/// LZ's `scsi/scsi_disk.rs` path: the kernel's disk commands and pages.
pub mod scsi_disk {
    pub use kernel::dev::scsi::scsi_disk::*;
}

/// LZ's `scsi/scsi_message.rs` path: the kernel's parallel bus messages.
pub mod scsi_message {
    pub use kernel::dev::scsi::scsi_message::*;
}

/// LZ's `scsi/scsi_base.rs` path: the edge's transfer and pool functions, and the kernel's
/// `scsi_cmd_rw_decode`.
pub mod scsi_base {
    pub use super::scsi_native::{
        scsi_copy_internal_data, scsi_done, scsi_io_get, scsi_io_put, scsi_ioh_add, scsi_ioh_del,
        scsi_ioh_set, scsi_iopool_init, scsi_req_detach, scsi_req_probe, scsi_xs_standalone,
        scsi_xs_standalone_free,
    };
    pub use kernel::dev::scsi::scsi_base::scsi_cmd_rw_decode;
}

/// LZ's `scsi/scsiconf.rs` path: the kernel's constants and helpers, with the edge's
/// structures and bus functions of LZ's shape.
pub mod scsiconf {
    pub(crate) use super::scsi_native::DmaBuf;
    pub use super::scsi_native::{
        SCSIBUS_CA, SCSIBUS_CD, ScsiAdapter, ScsiAdapterIoctlFn, ScsiDevProbeFn, ScsiIo,
        ScsiIoGetFn, ScsiIoPutFn, ScsiIohFn, ScsiIohandler, ScsiIopool, ScsiLink, ScsiXfer,
        ScsibusAttachArgs, ScsibusSoftc, scsi_activate, scsi_detach_lun, scsi_detach_target,
        scsi_get_link, scsi_link_sd, scsi_probe_lun, scsi_probe_target, scsiprint,
    };
    pub use kernel::dev::scsi::scsiconf::*;
}
/* </CODE> */
