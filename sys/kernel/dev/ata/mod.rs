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
//! ATA and SATA support in the kernel: OpenBSD's `sys/dev/ata/`. `atascsi` is the SCSI to ATA
//! translation layer of the SATA controllers, `atascsi_host` its interface with them
//! (`atascsi.h`), `pmreg` the SATA port multiplier's registers (N7.7b). Of the IDE controllers,
//! amd64's and the host tests', here are the SATA registers (`satareg`), N10.6.5's.

pub mod atareg;
pub mod atascsi;
pub mod atascsi_host;
pub mod pmreg;
#[cfg(any(not(target_os = "none"), target_arch = "x86_64"))]
pub mod satareg;
/* </CODE> */
