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
//! The SCSI layer in the kernel: OpenBSD's `sys/scsi/`. First its wire formats (N7.4d): the
//! command descriptor blocks, the data and sense formats and the mode pages of
//! `<scsi/scsi_all.h>`, `<scsi/scsi_disk.h>` and `<scsi/cd.h>`, the parallel bus messages of
//! `<scsi/scsi_message.h>` and the debugging bits of `<scsi/scsi_debug.h>`, every structure
//! `AbiPod`; the midlayer and the drivers follow (N7.4).

pub mod cd;
pub mod scsi_all;
pub mod scsi_base;
pub mod scsi_debug;
pub mod scsi_disk;
pub mod scsi_ioctl;
pub mod scsi_message;
pub mod scsiconf;
pub mod sd;
/* </CODE> */
