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
//! Group `dev` of `sysdefs`: devices: disks, sensors, interrupt maps, soft interrupts, the
//! UEFI tables (`efi`), wscons's ABI data (`wscons`) and the SCSI, CD, tape and ATA ioctls
//! (`scsiio`, `cdio`, `mtio`, `ataio`), the audio(4) and mixer ioctls (`audioio`), bio(4)'s ioctls
//! (`biovar`), amd64's boot arguments (`biosvar`), nvme(4)'s passthrough ioctl (`nvmeio`),
//! softraid(4)'s on-disk metadata (`softraidvar`), mem(4)'s memory ranges (`memrange`) and spkr(4)'s
//! ioctls (`spkrio`).

#[forbid(unsafe_code)]
pub mod ataio;
#[forbid(unsafe_code)]
pub mod audioio;
#[forbid(unsafe_code)]
pub mod biosvar;
#[forbid(unsafe_code)]
pub mod biovar;
#[forbid(unsafe_code)]
pub mod cdio;
#[forbid(unsafe_code)]
pub mod disk;
#[forbid(unsafe_code)]
pub mod disklabel;
#[forbid(unsafe_code)]
pub mod dkio;
#[forbid(unsafe_code)]
pub mod efi;
#[forbid(unsafe_code)]
pub mod gpio;
#[forbid(unsafe_code)]
pub mod intrmap;
#[forbid(unsafe_code)]
pub mod ipmi;
#[forbid(unsafe_code)]
pub mod memrange;
#[forbid(unsafe_code)]
pub mod mtio;
#[forbid(unsafe_code)]
pub mod nvmeio;
#[forbid(unsafe_code)]
pub mod scsiio;
#[forbid(unsafe_code)]
pub mod sensors;
#[forbid(unsafe_code)]
pub mod softintr;
#[forbid(unsafe_code)]
pub mod softraidvar;
#[forbid(unsafe_code)]
pub mod spkrio;
#[forbid(unsafe_code)]
pub mod termios;
#[forbid(unsafe_code)]
pub mod tty;
#[forbid(unsafe_code)]
pub mod usb;
#[forbid(unsafe_code)]
pub mod vndioctl;
#[forbid(unsafe_code)]
pub mod wscons;
/* </CODE> */
