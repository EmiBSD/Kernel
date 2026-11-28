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
//! The emulator's exit (feature `qemu`): how a test kernel ends QEMU with a status the smokes
//! read. Not an OpenBSD interface: OpenBSD's kernel never leaves its machine; under QEMU the
//! end of a run (init's last check, a panic's "Please press any key to reboot") is the
//! emulator's process exit instead, with [`ExitStatus::qemu_status`] as its status.
//!
//! [`ExitStatus`] is always compiled (`bsd`'s `machine::Exit` names it on every build);
//! [`exit`] only under feature `qemu`, so an image built without it holds no exit
//! instruction. arm64's is the semihosting `SYS_EXIT` (`arch/arm64/qemu.rs`); the host's
//! double panics with the status (`arch/host/qemu.rs`); amd64's, `isa-debug-exit`'s one port
//! write, is N10's (decision 44). Nothing in the name or the type says semihosting: both
//! machines share this boundary.

/// The outcome a test kernel reports through [`exit`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ExitStatus {
    /// Everything the run set out to do happened.
    Success,
    /// The kernel gave up; the serial transcript says why when a console was available.
    Failure,
}

impl ExitStatus {
    /// The process exit status QEMU reports for this outcome. Odd numbers, because amd64's
    /// `isa-debug-exit` device can only produce `(v << 1) | 1`; arm64 passes the same values
    /// through semihosting so `xtask smoke` checks one number on both.
    pub const fn qemu_status(self) -> u32 {
        match self {
            ExitStatus::Success => 33,
            ExitStatus::Failure => 35,
        }
    }
}

/// Ends the emulator, whose process exits with `status`'s [`ExitStatus::qemu_status`]. Never
/// returns: a machine without the emulator's handler is left parked with its interrupts
/// masked.
#[cfg(all(
    feature = "qemu",
    any(not(target_os = "none"), target_arch = "aarch64")
))]
pub fn exit(status: ExitStatus) -> ! {
    crate::arch::current::qemu::exit(status.qemu_status())
}
/* </CODE> */

/* <TESTS> */
#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_two_statuses_are_odd_and_distinct() {
        assert_eq!(ExitStatus::Success.qemu_status(), 33);
        assert_eq!(ExitStatus::Failure.qemu_status(), 35);
        assert_eq!(ExitStatus::Success.qemu_status() % 2, 1);
        assert_eq!(ExitStatus::Failure.qemu_status() % 2, 1);
    }

    #[cfg(feature = "qemu")]
    #[test]
    #[should_panic(expected = "qemu exit 35")]
    fn the_host_double_reports_the_status() {
        exit(ExitStatus::Failure);
    }
}
/* </TESTS> */
