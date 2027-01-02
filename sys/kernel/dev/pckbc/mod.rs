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
//! The devices on the PC's keyboard controller (N10.6.1), OpenBSD's `sys/dev/pckbc/`: the PS/2
//! keyboard, pckbd(4) (`pckbd`), its commands and answers (`pckbdreg`) and its layouts
//! (`wskbdmap_mfii`); the PS/2 mouse and the touchpads, pms(4) (`pms`, with `pms_synaptics`,
//! `pms_alps` and `pms_elantech`), and their commands and answers (`pmsreg`).

pub mod pckbd;
pub mod pckbdreg;
pub mod pms;
mod pms_alps;
mod pms_elantech;
mod pms_synaptics;
pub mod pmsreg;
#[rustfmt::skip] // generated from the C, licence block verbatim
pub mod wskbdmap_mfii;
/* </CODE> */
