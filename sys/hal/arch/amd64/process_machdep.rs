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
//! A thread's user-visible registers on amd64 (`process_machdep.c`), `hal::cpu::thread::read_regs`'s:
//! a panic that names its step until N10.4.12, from the C, which LZ never ported.

use super::include::reg::{Fpreg, Reg};
use crate::assert::hal_panic;
use crate::cpu::thread::{MachineSlot, SchedHold};

/// `process_get_pacmask`: amd64 has no pointer authentication and no such note in a core dump.
pub(crate) const PACMASK: Option<u64> = None;

/// The running thread's.
pub(crate) fn running_regs() -> Option<(Reg, Fpreg)> {
    hal_panic(format_args!("amd64 gap N10.4.12: process_read_regs"))
}

/// Those of a thread that left its CPU.
pub(crate) fn parked_regs(_h: &SchedHold, _slot: &MachineSlot) -> Option<(Reg, Fpreg)> {
    hal_panic(format_args!(
        "amd64 gap N10.4.12: process_read_regs of another thread"
    ))
}
/* </CODE> */
