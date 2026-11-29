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
//! The host double of the identification registers and `cpu_init` (`hal::cpu::ident`'s
//! machine half): one register file per test thread (a thread is a CPU of its own on the
//! host), which a test sets ([`set_regs`]) and the kernel's CPU driver reads; the cache
//! geometry answers from the file's table, `RNDR` from its value; `cpu_init` records what it
//! was asked ([`regs`]'s `enabled`) and writes nothing. No decision is made here (`arch.md`:
//! a double grows no logic).

// The host double alone links std outside the tests (rust-kernel.md: the host doubles).
extern crate std;

use core::cell::Cell;

use crate::cpu::CpuCore;
use crate::cpu::ident::{BhbMitigation, Enable, IdRegs, InitRefused};

/// The calling thread's CPU as the identification sees it.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct HostIdRegs {
    /// What [`read`] answers.
    pub id: IdRegs,
    /// `CCSIDR_EL1` per level (0 for L1), data or unified side, then the instruction side.
    pub ccsidr: [[u64; 2]; 7],
    /// What `RNDR` gives (`None`: the hardware has none to give now).
    pub rndr: Option<u64>,
    /// The last `cpu_init`'s `want`, `None` before one.
    pub enabled: Option<Enable>,
}

impl HostIdRegs {
    /// A CPU as a test thread starts: every register zero, no `cpu_init` yet.
    pub const INIT: Self = Self {
        id: IdRegs::ZERO,
        ccsidr: [[0; 2]; 7],
        rndr: None,
        enabled: None,
    };
}

impl Default for HostIdRegs {
    fn default() -> Self {
        Self::INIT
    }
}

std::thread_local! {
    /// The calling thread's register file.
    static REGS: Cell<HostIdRegs> = const { Cell::new(HostIdRegs::INIT) };
}

/// The calling thread's register file, for a test to read what `cpu_init` was asked.
pub fn regs() -> HostIdRegs {
    REGS.with(Cell::get)
}

/// Sets the calling thread's register file, for a test to say what the CPU answers.
pub fn set_regs(r: HostIdRegs) {
    REGS.with(|c| c.set(r));
}

/// The file's identification registers.
pub(crate) fn read() -> IdRegs {
    regs().id
}

/// The file's `CCSIDR_EL1` of `level`, its instruction side when `instruction`.
pub(crate) fn read_ccsidr(level: u32, instruction: bool) -> u64 {
    regs()
        .ccsidr
        .get(level as usize)
        .map_or(0, |l| l[usize::from(instruction)])
}

/// The file's `RNDR` value (the same for `RNDRRS`).
pub(crate) fn rndr(_reseeded: bool) -> Option<u64> {
    regs().rndr
}

/// `cpu_init`: the `want` recorded, nothing written; refused once a `want` is recorded (the
/// machine's once per CPU; a test's `set_regs` starts a CPU afresh).
pub(crate) fn cpu_init(want: Enable) -> Result<(), InitRefused> {
    REGS.with(|c| {
        let mut r = c.get();
        if r.enabled.is_some() {
            return Err(InitRefused);
        }
        r.enabled = Some(want);
        c.set(r);
        Ok(())
    })
}

/// The table choice recorded in `core` as its number plus one (the host has no
/// `trampoline.S`; 0 stays "none chosen yet").
pub fn set_bhb_mitigation(core: &CpuCore, m: BhbMitigation) {
    core.set_trampoline_vectors(m as usize + 1);
}

/// The choice [`set_bhb_mitigation`] recorded in `core`, `None` before one.
pub fn bhb_mitigation(core: &CpuCore) -> Option<BhbMitigation> {
    [
        BhbMitigation::None,
        BhbMitigation::Loop8,
        BhbMitigation::Loop11,
        BhbMitigation::Loop24,
        BhbMitigation::Loop32,
        BhbMitigation::Loop132,
        BhbMitigation::PsciHvc,
        BhbMitigation::PsciSmc,
        BhbMitigation::Clrbhb,
    ]
    .get(core.trampoline_vectors().checked_sub(1)?)
    .copied()
}
/* </CODE> */
