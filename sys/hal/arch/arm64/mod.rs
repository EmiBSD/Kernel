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
//! arm64 machine code moved into the HAL.

// The boot CPU's landing and what the loader left, `hal::boot`'s (N9.10).
pub(crate) mod boot;
// The user copies (N4.8b).
pub(crate) mod copy;
pub(crate) mod cpu;
// The UEFI runtime call, `hal::cpu::efi`'s transaction (N7.2b2a).
pub(crate) mod efi;
// The cache, TLB and idle instructions for the code outside the pmap (N4.8b).
pub mod cpufunc;
// The exception entry, the trap handlers and the system call entry (N4.8b).
pub mod exception;
// A fault as data and what the C prints for it, `hal::cpu::trap`'s (N10.3.2).
pub mod fault;
// The context switch and the FP state (N4.5a; `switch.rs`).
pub mod fpu;
// The GICv3 CPU interface's system registers (N7.2a3), `hal::cpu::icc`'s.
pub(crate) mod icc;
// The identification registers and `cpu_init`'s writes, `hal::cpu::ident`'s (N7.2c c2).
pub(crate) mod ident;
// The general registers by name, which the ABI's system call convention reads (decision 53).
pub mod gpr;
pub mod include;
pub mod pmap;
// The emulator's semihosting calls, `hal::cpu::qemu::exit`'s (N7.boot9) and `hal::boot`'s;
// without feature `qemu` their numbers alone, which `start.S` is assembled with.
pub(crate) mod qemu;
// A thread's user-visible registers (N8.9d), `hal::cpu::thread::read_regs`'s.
pub(crate) mod process_machdep;
// The SMCCC conduit, `hal::cpu::smccc`'s instruction (N7.2b2a).
pub(crate) mod smccc;
// The MMU bring-up and the secondary CPUs' entry and start, `hal::cpu::start`'s (N7.2c c1).
pub(crate) mod start;
// The signal frame (N4.8b): `hal::cpu::sig`'s, on the trap code's user frame.
#[forbid(unsafe_code)]
pub(crate) mod sig;
// The signal trampoline `exec` maps into every process (N8.9b), `hal::cpu::sig`'s.
pub(crate) mod sigcode;
pub mod switch;
pub mod syscall;
// The generic timer's registers and the clock frame (N4.8a), `hal::cpu::timer`'s and
// `hal::cpu::clock`'s (N7.2b2b).
pub(crate) mod timer;
pub mod trap;
// A trap from user mode, behind the token the EL0 entry passes (decision 56).
pub mod usertrap;

/// `<machine/param.h>` and `<machine/vmparam.h>` as `hal::arch::current` names them.
pub use self::include::{param, vmparam};
/* </CODE> */
