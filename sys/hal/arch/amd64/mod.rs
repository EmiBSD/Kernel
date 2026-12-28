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
//! amd64 machine code moved into the HAL.
//!
//! The files have arm64's names where the thing is the same. A function that no boot reaches
//! yet is a panic whose text names the step that writes it (`amd64 gap N10.4.<k>: ...`).

// The boot CPU's landing and what the loader left, `hal::boot`'s.
pub(crate) mod boot;
// The kernel's text, made what the processor needs while the machine starts.
pub mod codepatch;
// The user copies.
pub(crate) mod copy;
pub(crate) mod cpu;
// The instructions that touch a special register, one function each.
pub mod cpufunc;
// A fault as data and what the C prints for it, `hal::cpu::trap`'s.
pub mod fault;
// The floating point registers, a thread's or nobody's.
pub mod fpu;
// The descriptor tables: where each exception goes, and on which stack.
pub(crate) mod gdt;
// The general registers by name, which the ABI's system call convention reads (decision 53).
pub mod gpr;
pub mod include;
// The model specific registers, a function for each thing done with one.
pub mod msr;
pub(crate) mod pio;
pub mod pmap;
// A thread's user-visible registers, `hal::cpu::thread::read_regs`'s: N10.4.12's.
pub(crate) mod process_machdep;
// The emulator's exit, `hal::cpu::qemu::exit`'s, and the first console's port.
#[cfg(feature = "qemu")]
pub(crate) mod qemu;
// The signal frame, `hal::cpu::sig`'s: N10.4.12's.
#[forbid(unsafe_code)]
pub(crate) mod sig;
// The signal trampoline `exec` maps into every process, `hal::cpu::sig`'s.
pub(crate) mod sigcode;
// From boot(8)'s jump to the landing: protected mode, the first page tables, long mode.
mod start;
pub mod switch;
pub mod syscall;
// The clock interrupt's frame, `hal::cpu::clock`'s.
pub(crate) mod timer;
pub mod trap;
// A trap from user mode, behind the token the entry stubs pass (decision 56): N10.4.11's.
pub mod usertrap;
// The exceptions' entry points.
mod vector;

/// `<machine/param.h>` and `<machine/vmparam.h>` as `hal::arch::current` names them.
pub use self::include::{param, vmparam};
/* </CODE> */
