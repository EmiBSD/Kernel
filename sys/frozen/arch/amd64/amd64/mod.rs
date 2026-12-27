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
//! amd64 machine-dependent sources: OpenBSD `sys/arch/amd64/amd64/*.c` and `*.S`.
//!
//! `machdep` (boot, delay, the early init, the descriptor tables), `cpu` (the per-CPU pages
//! and MSRs), `locore` and `vector` (the assembly glue and the exception stubs), `trap`,
//! `bus_space`, `consinit`, `autoconf` (`cold`), `db_trace` and `db_interface` (ddb-lite)
//! are partial ports. `bus_dma` (M7b) is a whole port. `locore0` and `qemu` are `hal`'s since
//! N10.4.1 (`sys/hal/arch/amd64/`).

pub mod acpi_machdep;
pub mod apic;
pub mod autoconf;
pub mod bios;
pub mod bus_dma;
pub mod bus_space;
pub mod conf;
pub mod consinit;
pub mod copy;
pub mod cpu;
pub mod db_interface;
pub mod db_trace;
pub mod disksubr;
pub mod efifb;
pub mod fpu;
#[cfg(feature = "multiprocessor")]
pub mod gdt;
pub mod i8259;
pub mod identcpu;
pub mod intr;
pub mod ioapic;
#[cfg(feature = "multiprocessor")]
pub mod ipi;
#[cfg(feature = "multiprocessor")]
pub mod ipifuncs;
pub mod lapic;
pub mod locore;
pub mod machdep;
pub mod mainbus;
pub mod mem;
#[cfg(feature = "multiprocessor")]
pub mod mptramp;
pub mod spl;
pub mod sys_machdep;
pub mod trap;
pub mod tsc;
pub mod vector;
pub mod vm_machdep;
/* </CODE> */
