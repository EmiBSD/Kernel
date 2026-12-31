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
//! What is left of the ISA bus's devices, OpenBSD `sys/dev/isa/`: the DMA controller (`isadma.c`,
//! `isadmareg.h`, `isadmavar.h`), the floppy (`fdc.c`, `fd.c`, `fdlink.h`, `fdreg.h`), `lpt(4)`'s,
//! `pckbc(4)`'s and `vga(4)`'s attachments (`lpt_isa.c`, `pckbc_isa.c`, `vga_isa.c`) and the speaker
//! (`pcppi.c`, `spkr.c`). The bus itself and `com(4)`'s attachment are in `sys/kernel/dev/isa/`
//! since N10.4.13.

#[cfg(machine_x86)]
pub mod fd;
#[cfg(machine_x86)]
pub mod fdc;
#[cfg(machine_x86)]
pub mod fdlink;
#[forbid(unsafe_code)]
pub mod fdreg;
pub mod isadma;
#[forbid(unsafe_code)]
pub mod isadmareg;
pub mod isadmavar;
pub mod lpt_isa;
#[cfg(machine_x86)]
pub mod pckbc_isa;
#[cfg(machine_x86)]
pub mod pcppi;
#[forbid(unsafe_code)]
pub mod pcppireg;
#[forbid(unsafe_code)]
pub mod pcppivar;
#[cfg(machine_x86)]
pub mod spkr;
pub mod spkrio;
#[cfg(machine_x86)]
pub mod vga_isa;
/* </CODE> */
