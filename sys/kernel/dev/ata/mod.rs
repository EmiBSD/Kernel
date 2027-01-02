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
//! (`atascsi.h`), `pmreg` the SATA port multiplier's registers (N7.7b). On an IDE controller, which
//! amd64 and the host tests have (N10.6.5), a disk is wd(4)'s (`wd`): `wdvar` is its transfer,
//! `ata_wdc` what its controller's channel does with one, `atavar` a drive and a command, `ata` the
//! commands that every drive has, and `satareg` the SATA registers.

#[cfg(any(not(target_os = "none"), target_arch = "x86_64"))]
#[allow(clippy::module_inception)] // OpenBSD's sys/dev/ata/ata.c
pub mod ata;
#[cfg(any(not(target_os = "none"), target_arch = "x86_64"))]
pub mod ata_wdc;
pub mod atareg;
pub mod atascsi;
pub mod atascsi_host;
#[cfg(any(not(target_os = "none"), target_arch = "x86_64"))]
pub mod atavar;
pub mod pmreg;
#[cfg(any(not(target_os = "none"), target_arch = "x86_64"))]
pub mod satareg;
#[cfg(any(not(target_os = "none"), target_arch = "x86_64"))]
pub mod wd;
#[cfg(any(not(target_os = "none"), target_arch = "x86_64"))]
pub mod wdvar;
/* </CODE> */
