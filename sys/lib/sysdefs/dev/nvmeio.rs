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

/*
 * Copyright (c) 2023 Kenneth R Westerback <krw@openbsd.org>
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
//! `<dev/ic/nvmeio.h>`: the NVMe passthrough ioctl (`NVME_PASSTHROUGH_CMD`), through a
//! namespace's `sd(4)` raw device or bio(4).
//!
//! Upstream: sys/dev/ic/nvmeio.h @ 3ce1f3f79392
//! LZ: sys/dev/ic/nvmeio.rs@e8249449d905
//!
//! ## Deviations
//! - `caddr_t pt_status` and `pt_databuf` are user addresses, `usize`, as for the other
//!   ioctl structures; the holes of the LP64 layout are named `_pad*` members.
//!
//! ## Redesign
//! - N7.7a: the header is `sysdefs`' (decision 54), for the kernel's nvme(4); LZ's
//!   `bsd::dev::ic::nvmeio` goes. `struct nvme_pt_status` and `struct nvme_pt_cmd` are
//!   `AbiPod` through [`crate::abi_pod!`], which proves the tiling; LZ's
//!   `NvmePtStatus::to_bytes` (the 20 bytes in member order, by hand) is
//!   `hal::user::bytes_of` at the copyout. The sizes and member offsets are pinned by a
//!   table test against the C compiler's values for arm64 (LZ: compile-time asserts).
//! - N9.0.7: `c_abi!` binds every public item to its C name, and `crate::check` holds its value
//!   or layout to the header's in every build.

use crate::base::ioccom::_iowr;
use crate::dev::biovar::Bio;

crate::c_abi! {
    after "sys/types.h", "sys/ioccom.h", "dev/biovar.h";
    struct nvme_pt_status = NvmePtStatus;
    struct nvme_pt_cmd = NvmePtCmd;
}

/// `NVME_PASSTHROUGH_CMD`: `_IOWR('n', 0, struct nvme_pt_cmd)`.
pub const NVME_PASSTHROUGH_CMD: u64 = _iowr::<NvmePtCmd>(b'n', 0);

/// `struct nvme_pt_status`: what the passthrough copies out to `pt_status`.
#[repr(C)]
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct NvmePtStatus {
    /// `ps_dv_unit`.
    pub ps_dv_unit: i32,
    /// `ps_nsid`.
    pub ps_nsid: i32,
    /// `ps_flags`.
    pub ps_flags: i32,
    /// `ps_csts`.
    pub ps_csts: u32,
    /// `ps_cc`.
    pub ps_cc: u32,
}

crate::abi_pod!(NvmePtStatus {
    ps_dv_unit: i32,
    ps_nsid: i32,
    ps_flags: i32,
    ps_csts: u32,
    ps_cc: u32,
});

/// `struct nvme_pt_cmd`: one admin command from user space.
#[repr(C)]
#[derive(Clone, Copy, Debug)]
pub struct NvmePtCmd {
    /// `pt_bio`: commands may arrive via /dev/bio.
    pub pt_bio: Bio,

    // The sqe fields that the caller may specify.
    /// `pt_opcode`.
    pub pt_opcode: u8,
    /// The hole after `pt_opcode`.
    pub _pad0: [u8; 3],
    /// `pt_nsid`.
    pub pt_nsid: u32,
    /// `pt_cdw10`.
    pub pt_cdw10: u32,
    /// `pt_cdw11`.
    pub pt_cdw11: u32,
    /// `pt_cdw12`.
    pub pt_cdw12: u32,
    /// `pt_cdw13`.
    pub pt_cdw13: u32,
    /// `pt_cdw14`.
    pub pt_cdw14: u32,
    /// `pt_cdw15`.
    pub pt_cdw15: u32,

    /// `pt_status`: user space address of a `struct nvme_pt_status`.
    pub pt_status: usize,
    /// `pt_statuslen`.
    pub pt_statuslen: u32,
    /// The hole after `pt_statuslen`.
    pub _pad1: u32,

    /// `pt_databuf`: user space address.
    pub pt_databuf: usize,
    /// `pt_databuflen`: length of buffer.
    pub pt_databuflen: u32,
    /// The hole after `pt_databuflen`.
    pub _pad2: u32,
}

crate::abi_pod!(NvmePtCmd {
    pt_bio: Bio,
    pt_opcode: u8,
    _pad0: [u8; 3],
    pt_nsid: u32,
    pt_cdw10: u32,
    pt_cdw11: u32,
    pt_cdw12: u32,
    pt_cdw13: u32,
    pt_cdw14: u32,
    pt_cdw15: u32,
    pt_status: usize,
    pt_statuslen: u32,
    _pad1: u32,
    pt_databuf: usize,
    pt_databuflen: u32,
    _pad2: u32,
});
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
    fn passthrough_ioctl_number() {
        // _IOWR('n', 0, 760 bytes): IOC_INOUT | 760 << 16 | 'n' << 8 | 0.
        assert_eq!(
            NVME_PASSTHROUGH_CMD,
            0xc000_0000 | (760 << 16) | (0x6e << 8)
        );
    }

    #[test]
    fn layouts_match_the_c() {
        // (what, ours, the C compiler's for aarch64-unknown-openbsd)
        let table: &[(&str, usize, usize)] = &[
            c!(size_of::<Bio>(), 696),
            c!(size_of::<NvmePtCmd>(), 760),
            c!(align_of::<NvmePtCmd>(), 8),
            c!(offset_of!(NvmePtCmd, pt_opcode), 696),
            c!(offset_of!(NvmePtCmd, pt_nsid), 700),
            c!(offset_of!(NvmePtCmd, pt_cdw10), 704),
            c!(offset_of!(NvmePtCmd, pt_cdw15), 724),
            c!(offset_of!(NvmePtCmd, pt_status), 728),
            c!(offset_of!(NvmePtCmd, pt_statuslen), 736),
            c!(offset_of!(NvmePtCmd, pt_databuf), 744),
            c!(offset_of!(NvmePtCmd, pt_databuflen), 752),
            c!(size_of::<NvmePtStatus>(), 20),
            c!(align_of::<NvmePtStatus>(), 4),
        ];
        for &(what, ours, c) in table {
            assert_eq!(ours, c, "{what}");
        }
    }

    #[test]
    fn status_members_are_in_c_order() {
        // LZ's `status_bytes_are_in_member_order`: the 20 bytes copied out are the five
        // members in declaration order, 4 bytes each.
        let table: &[(&str, usize, usize)] = &[
            c!(offset_of!(NvmePtStatus, ps_dv_unit), 0),
            c!(offset_of!(NvmePtStatus, ps_nsid), 4),
            c!(offset_of!(NvmePtStatus, ps_flags), 8),
            c!(offset_of!(NvmePtStatus, ps_csts), 12),
            c!(offset_of!(NvmePtStatus, ps_cc), 16),
        ];
        for &(what, ours, c) in table {
            assert_eq!(ours, c, "{what}");
        }
    }
}
/* </TESTS> */
