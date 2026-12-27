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
//! What an arm64 fault leaves behind when it comes back as data and not as a panic: its cause,
//! `ESR_EL1`, `FAR_EL1` and the faulting `ELR_EL1`, and the lines the C's trap code prints for it
//! (`arch/arm64/arm64/trap.c`: `kdata_abort`, `fault()` and `we_re_toast`).
//!
//! The one maker in the kernel's image is the trap code beside this file (`trap.rs`); shared code
//! gets a [`Faulted`] from ddb's checked reads and calls (`hal::cpu::trap`, which re-exports
//! these types), passes it along and prints it. The host's double compiles this file too: its
//! machine is arm64, as for the registers' names (`gpr.rs`).
//!
//! ## Redesign
//! - The types were in `cpu/trap.rs`, `hal`'s shared file, with arm64's registers for fields and
//!   arm64's lines for text (N10.3.2 moved them). Another machine has other registers there
//!   (amd64: the trap's number and error code, `%cr2` and `%rip`) and other lines, so each gives
//!   its own `fault` module with the same three names.

use core::fmt;

/// A kernel exception the trap reports and gives up on (the C's `we_re_toast` cases), with
/// the line the C's `fault()` prints for it.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum KernelException {
    /// `EXCP_FP_SIMD`, `EXCP_TRAP_FP`.
    Fp,
    /// `EXCP_BRANCH_TGT`.
    BranchTarget,
    /// `EXCP_FPAC`.
    PointerAuth,
    /// Any other class the kernel does not handle (its `ESR_ELx_EXCEPTION`).
    Unknown(u32),
}

impl fmt::Display for KernelException {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Fp => f.write_str("FP exception in kernel"),
            Self::BranchTarget => f.write_str("Branch target exception in kernel"),
            // The C's spelling.
            Self::PointerAuth => f.write_str("Pointher authentication failure in kernel"),
            Self::Unknown(class) => write!(f, "Unknown kernel exception 0x{class:02x}"),
        }
    }
}

/// Why a [`DbCallToken::call`](crate::cpu::trap::DbCallToken::call) was cut short: what the C prints before its debugger
/// recovers the same fault.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum FaultCause {
    /// An abort at a user address by an ordinary (privileged) access: the C's `kdata_abort`
    /// prints `attempt to %s user address 0x%llx from EL1` before it enters the debugger.
    UserAddress {
        /// An instruction fetch (`execute`), else a data access.
        exe: bool,
    },
    /// Any other abort: at a kernel address, or by an unprivileged access (`ldtr`/`sttr`)
    /// at a user one. The C prints nothing (it panics: U28's recorded deviation).
    Abort,
    /// A kernel exception: the C's `fault()` line, then `we_re_toast`'s syndrome line.
    Exception(KernelException),
}

/// A fault inside a [`DbCallToken::call`](crate::cpu::trap::DbCallToken::call): its cause and the trap's registers (`ESR_EL1`,
/// `FAR_EL1`, the faulting `ELR_EL1`). Its `Display` is what the C prints for it, for ddb
/// to print with `db_printf` (`hal` prints nothing on a recovered fault).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Faulted {
    /// What the C prints.
    pub cause: FaultCause,
    /// The syndrome.
    pub esr: u64,
    /// The faulting address.
    pub far: u64,
    /// The faulting instruction's address.
    pub elr: u64,
}

impl fmt::Display for Faulted {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self.cause {
            FaultCause::UserAddress { exe } => writeln!(
                f,
                "attempt to {} user address 0x{:x} from EL1",
                if exe { "execute" } else { "access" },
                self.far
            ),
            FaultCause::Abort => Ok(()),
            // `fault()`'s line, then `we_re_toast`'s, which the C prints without a newline
            // (its `db_error` line follows on the same line).
            FaultCause::Exception(k) => write!(
                f,
                "{k}\nesr 0x{:08x} far 0x{:016x} elr 0x{:016x}",
                self.esr, self.far, self.elr
            ),
        }
    }
}
/* </CODE> */

/* <TESTS> */
#[cfg(test)]
mod tests {
    use super::*;

    /// What ddb prints for each cause is the C's.
    #[test]
    fn a_fault_prints_the_lines_of_the_c() {
        let fault = |cause| Faulted {
            cause,
            esr: 0x8a00_0000,
            far: 0xffff_ff80_0010_0002,
            elr: 0xffff_ff80_0010_0002,
        };
        let toast = "\nesr 0x8a000000 far 0xffffff8000100002 elr 0xffffff8000100002";
        for (cause, line, more) in [
            (
                FaultCause::UserAddress { exe: true },
                "attempt to execute user address 0xffffff8000100002 from EL1\n",
                "",
            ),
            (
                FaultCause::UserAddress { exe: false },
                "attempt to access user address 0xffffff8000100002 from EL1\n",
                "",
            ),
            (FaultCause::Abort, "", ""),
            (
                FaultCause::Exception(KernelException::Fp),
                "FP exception in kernel",
                toast,
            ),
            (
                FaultCause::Exception(KernelException::BranchTarget),
                "Branch target exception in kernel",
                toast,
            ),
            (
                FaultCause::Exception(KernelException::PointerAuth),
                "Pointher authentication failure in kernel",
                toast,
            ),
            (
                FaultCause::Exception(KernelException::Unknown(0x2)),
                "Unknown kernel exception 0x02",
                toast,
            ),
        ] {
            assert_eq!(
                std::format!("{}", fault(cause)),
                std::format!("{line}{more}")
            );
        }
    }
}
/* </TESTS> */
