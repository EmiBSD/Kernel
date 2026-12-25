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
//! `<sys/ataio.h>`: the ATA pass-through ioctls (`ATAIOCCOMMAND`, `ATAIOGETTRACE`), which
//! `scsi_ioctl.c` turns into SCSI ATA PASS-THROUGH(12) commands.
//!
//! Upstream: sys/sys/ataio.h @ 3ce1f3f79392
//! LZ: sys/sys/ataio.rs@e8249449d905
//!
//! ## Deviations
//! - The header has no licence text, only its `$OpenBSD$` and `$NetBSD$` lines (not kept).
//! - `caddr_t databuf` and `void *buf` are `usize`: user addresses, only handed to
//!   `copyin`/`copyout`. The C compiler's holes are the named `_pad*` fields.
//! - `u_long` is `u64`, `u_short` `u16`, `u_char` `u8`; the `ATACMD_*` request flags are `u64`
//!   (they fill `flags`), its return statuses `u8` (they fill `retsts`).
//!
//! ## Redesign
//! - N7.4d: the header is `sysdefs`' (decision 54), for the kernel's `scsi_ioctl`; `bsd`'s
//!   `sys/ataio.rs` re-exports it (`scsi_ioctl.rs` and amd64's `wdc.rs` name it) until the
//!   SCSI flip deletes it. `atareq_t` and `struct atagettrace` are `AbiPod` through
//!   [`crate::abi_pod!`] (LZ: two `unsafe impl AbiPod`); sizes, alignments, member offsets and
//!   the ioctl numbers are pinned by table tests against the C compiler's values for arm64.
//! - N9.0.7: `c_abi!` binds every public item to its C name, and `crate::check` holds its value
//!   or layout to the header's in every build.

use crate::base::ioccom::_iowr;

crate::c_abi! {
    struct atareq = Atareq;
    struct atagettrace = Atagettrace;
}

/// `atareq_t` (`struct atareq`): a raw ATA command from user space (`ATAIOCCOMMAND`).
#[repr(C)]
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Atareq {
    /// `flags`: info about the request status and type (`ATACMD_*`).
    pub flags: u64,
    /// `command`: command code.
    pub command: u8,
    /// `features`: feature modifier bits for the command.
    pub features: u8,
    /// `sec_count`: sector count.
    pub sec_count: u8,
    /// `sec_num`: sector number.
    pub sec_num: u8,
    /// `head`: head number.
    pub head: u8,
    /// The C compiler's padding before `cylinder`.
    pub _pad0: u8,
    /// `cylinder`: cylinder/LBA address.
    pub cylinder: u16,
    /// `databuf`: user address of the I/O data buffer.
    pub databuf: usize,
    /// `datalen`: length of the data buffer.
    pub datalen: u64,
    /// `timeout`: command timeout.
    pub timeout: i32,
    /// `retsts`: return status for the command (`ATACMD_OK` ...).
    pub retsts: u8,
    /// `error`: error bits.
    pub error: u8,
    /// The C compiler's padding at the end.
    pub _pad1: [u8; 2],
}

crate::abi_pod!(Atareq {
    flags: u64,
    command: u8,
    features: u8,
    sec_count: u8,
    sec_num: u8,
    head: u8,
    _pad0: u8,
    cylinder: u16,
    databuf: usize,
    datalen: u64,
    timeout: i32,
    retsts: u8,
    error: u8,
    _pad1: [u8; 2],
});

// bit definitions for flags

/// `ATACMD_READ`: data comes in from the device.
pub const ATACMD_READ: u64 = 0x0000_0001;
/// `ATACMD_WRITE`: data goes out to the device.
pub const ATACMD_WRITE: u64 = 0x0000_0002;
/// `ATACMD_READREG`: read the registers back.
pub const ATACMD_READREG: u64 = 0x0000_0004;

// definitions for the return status (retsts)

/// `ATACMD_OK`.
pub const ATACMD_OK: u8 = 0x00;
/// `ATACMD_TIMEOUT`.
pub const ATACMD_TIMEOUT: u8 = 0x01;
/// `ATACMD_ERROR`.
pub const ATACMD_ERROR: u8 = 0x02;
/// `ATACMD_DF`: device fault.
pub const ATACMD_DF: u8 = 0x03;

/// `ATAIOCCOMMAND`: run a raw ATA command.
pub const ATAIOCCOMMAND: u64 = _iowr::<Atareq>(b'Q', 8);

/// `atagettrace_t` (`struct atagettrace`): a request for the ATA trace buffer.
#[repr(C)]
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Atagettrace {
    /// `buf_size`: length of the data buffer.
    pub buf_size: u32,
    /// The C compiler's padding before `buf`.
    pub _pad0: u32,
    /// `buf`: user address of the data buffer.
    pub buf: usize,
    /// `bytes_copied`: number of bytes copied to the buffer.
    pub bytes_copied: u32,
    /// `bytes_left`: number of bytes left.
    pub bytes_left: u32,
}

crate::abi_pod!(Atagettrace {
    buf_size: u32,
    _pad0: u32,
    buf: usize,
    bytes_copied: u32,
    bytes_left: u32,
});

/// `ATAIOGETTRACE`: read the ATA trace buffer.
pub const ATAIOGETTRACE: u64 = _iowr::<Atagettrace>(b'Q', 27);
/* </CODE> */

/* <TESTS> */
#[cfg(test)]
mod tests {
    use core::mem::{align_of, offset_of, size_of};

    use super::*;

    /// A row of a layout or ioctl table: the expression as written, its value, the C's.
    macro_rules! c {
        ($e:expr, $c:expr) => {
            (stringify!($e), $e, $c)
        };
    }

    #[test]
    fn layouts_match_the_c() {
        // (what, ours, the C compiler's for aarch64-unknown-openbsd)
        let table: &[(&str, usize, usize)] = &[
            c!(size_of::<Atareq>(), 40),
            c!(align_of::<Atareq>(), 8),
            c!(offset_of!(Atareq, flags), 0),
            c!(offset_of!(Atareq, command), 8),
            c!(offset_of!(Atareq, features), 9),
            c!(offset_of!(Atareq, sec_count), 10),
            c!(offset_of!(Atareq, sec_num), 11),
            c!(offset_of!(Atareq, head), 12),
            c!(offset_of!(Atareq, cylinder), 14),
            c!(offset_of!(Atareq, databuf), 16),
            c!(offset_of!(Atareq, datalen), 24),
            c!(offset_of!(Atareq, timeout), 32),
            c!(offset_of!(Atareq, retsts), 36),
            c!(offset_of!(Atareq, error), 37),
            c!(size_of::<Atagettrace>(), 24),
            c!(align_of::<Atagettrace>(), 8),
            c!(offset_of!(Atagettrace, buf_size), 0),
            c!(offset_of!(Atagettrace, buf), 8),
            c!(offset_of!(Atagettrace, bytes_copied), 16),
            c!(offset_of!(Atagettrace, bytes_left), 20),
        ];
        for &(what, ours, c) in table {
            assert_eq!(ours, c, "{what}");
        }
    }

    #[test]
    fn commands_have_openbsd_values() {
        let table: &[(&str, u64, u64)] =
            &[c!(ATAIOCCOMMAND, 0xc0285108), c!(ATAIOGETTRACE, 0xc018511b)];
        for &(name, ours, c) in table {
            assert_eq!(ours, c, "{name}");
        }
    }

    #[test]
    #[ignore = "needs OPENBSD_SRC (just test-ref)"]
    fn values_match_the_c_header() {
        let defs = crate::reftest::defines("sys/sys/ataio.h");
        let ours = crate::reftest::assert_defines!(defs;
            ATACMD_READ, ATACMD_WRITE, ATACMD_READREG, ATACMD_OK, ATACMD_TIMEOUT,
            ATACMD_ERROR, ATACMD_DF,
        );
        crate::reftest::assert_complete(&defs, "ATACMD_", &ours);
    }
}
/* </TESTS> */
