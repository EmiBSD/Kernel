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
//! The ISA bus (N10.4.13): isa(4) itself (`isa`), where the PC's devices are (`isareg`) and
//! the attachments of com(4) (`com_isa`), pckbc(4) (`pckbc_isa`, N10.6.1), lpt(4) (`lpt_isa`,
//! N10.6.4) and wdc(4) (`wdc_isa`, N10.6.5), amd64's, whose interrupts they ask for; the PC speaker, pcppi(4) (`pcppi`, with its bits of port B, `pcppireg`), and the
//! device that plays tunes on it, spkr(4) (`spkr`), amd64's and the host tests' (N10.6.1). The rest is
//! compiled for the host tests too.

#[cfg(target_arch = "x86_64")]
pub mod com_isa;
#[allow(clippy::module_inception)] // OpenBSD's sys/dev/isa/isa.c
pub mod isa;
pub mod isareg;
#[cfg(target_arch = "x86_64")]
pub mod lpt_isa;
#[cfg(target_arch = "x86_64")]
pub mod pckbc_isa;
#[cfg(any(not(target_os = "none"), target_arch = "x86_64"))]
pub mod pcppi;
pub mod pcppireg;
#[cfg(any(not(target_os = "none"), target_arch = "x86_64"))]
pub mod spkr;
#[cfg(target_arch = "x86_64")]
pub mod wdc_isa;
/* </CODE> */
