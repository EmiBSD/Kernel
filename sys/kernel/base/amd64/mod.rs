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
//! The machine itself, amd64: `machdep.c` (`machdep`), boot(9) ([`boot`], which the shared code
//! reaches as `base::boot`), what its crash dump
//! holds ([`dump`]), `machdep.*` ([`sysctl`]), its operation of sysarch(2)
//! (`sysarch`) and its screen and keyboard as the console (`wscons_machdep`). Its devices are `kernel::dev::amd64`'s, its half of the debugger
//! `kernel::ddb::amd64`'s. boot(9), the dump and `machdep.*` are the host's too, for their tests.

pub mod boot;
pub mod dump;
#[cfg(target_arch = "x86_64")]
pub mod machdep;
#[cfg(target_arch = "x86_64")]
pub mod sysarch;
pub mod sysctl;
#[cfg(target_arch = "x86_64")]
mod wscons_machdep;

#[cfg(target_arch = "x86_64")]
pub use machdep::init_x86_64 as machine_init;
/* </CODE> */
