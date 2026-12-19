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
//! The SCSI midlayer of OpenBSD's `sys/scsi/`: the midlayer, sd(4) and cd(4) are the
//! kernel's (`kernel::dev::scsi`, N7.4); `sd` and `cd` here are the names the device switch
//! (`conf.rs`) and `cfdata[]` know, bound to the kernel's drivers. The legacy adapter edge
//! (`scsi_native`) and LZ's module paths it was reached through (`scsiconf`, `scsi_base`,
//! `scsi_all`, `scsi_disk`, `scsi_message`) are gone since N7.7h: no adapter of the arm64
//! kernel is `bsd`'s, and amd64's (siop, vmwpvs, wdc's pool) are written native at N10.

#[forbid(unsafe_code)]
pub mod cd;
#[forbid(unsafe_code)]
pub mod sd;
/* </CODE> */
