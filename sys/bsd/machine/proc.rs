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
//! `<machine/pcb.h>` as a trait: `struct pcb`, the process control block `struct user` holds
//! at the bottom of the kernel stack (`struct mdproc` is `hal`'s, in the thread's slot).

use crate::machine::Machine;

/// The machine-dependent process control block type.
pub trait MachineProc {
    /// `struct pcb`: the process control block.
    type Pcb: 'static;

    /// The `struct pcb` of a thread before `cpu_fork`: all zero.
    const PCB_INIT: Self::Pcb;
}

/// `struct pcb` on the selected machine.
pub type Pcb = <Machine as MachineProc>::Pcb;

/* </CODE> */
