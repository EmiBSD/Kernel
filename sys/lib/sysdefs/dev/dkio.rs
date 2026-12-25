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
 * Copyright (c) 1987, 1988, 1993
 *	The Regents of the University of California.  All rights reserved.
 *
 * Redistribution and use in source and binary forms, with or without
 * modification, are permitted provided that the following conditions
 * are met:
 * 1. Redistributions of source code must retain the above copyright
 *    notice, this list of conditions and the following disclaimer.
 * 2. Redistributions in binary form must reproduce the above copyright
 *    notice, this list of conditions and the following disclaimer in the
 *    documentation and/or other materials provided with the distribution.
 * 3. Neither the name of the University nor the names of its contributors
 *    may be used to endorse or promote products derived from this software
 *    without specific prior written permission.
 *
 * THIS SOFTWARE IS PROVIDED BY THE REGENTS AND CONTRIBUTORS ``AS IS'' AND
 * ANY EXPRESS OR IMPLIED WARRANTIES, INCLUDING, BUT NOT LIMITED TO, THE
 * IMPLIED WARRANTIES OF MERCHANTABILITY AND FITNESS FOR A PARTICULAR PURPOSE
 * ARE DISCLAIMED.  IN NO EVENT SHALL THE REGENTS OR CONTRIBUTORS BE LIABLE
 * FOR ANY DIRECT, INDIRECT, INCIDENTAL, SPECIAL, EXEMPLARY, OR CONSEQUENTIAL
 * DAMAGES (INCLUDING, BUT NOT LIMITED TO, PROCUREMENT OF SUBSTITUTE GOODS
 * OR SERVICES; LOSS OF USE, DATA, OR PROFITS; OR BUSINESS INTERRUPTION)
 * HOWEVER CAUSED AND ON ANY THEORY OF LIABILITY, WHETHER IN CONTRACT, STRICT
 * LIABILITY, OR TORT (INCLUDING NEGLIGENCE OR OTHERWISE) ARISING IN ANY WAY
 * OUT OF THE USE OF THIS SOFTWARE, EVEN IF ADVISED OF THE POSSIBILITY OF
 * SUCH DAMAGE.
 */
/* </LICENSES> */

/* <CODE> */
//! `<sys/dkio.h>`: disk-specific ioctls.
//!
//! Upstream: sys/sys/dkio.h @ 3ce1f3f79392
//! LZ: sys/sys/dkio.rs@e8249449d905
//!
//! ## Deviations
//! - `struct dk_diskmap`'s `char *device` is a `usize` (a user address, as in C, never
//!   dereferenced: `copyinstr` reads it).
//! - `DIOCGPART`'s `struct partinfo` (`<sys/disklabel.h>`: two kernel pointers, the label
//!   and the partition's entry in it) is [`Partinfo`], two words: the addresses as numbers,
//!   which no structure of this crate dereferences.
//!
//! ## Redesign
//! - N7.1d: the header is `hal`'s, so the kernel's diskmap(4) (`kernel::dev::diskmap`) and
//!   `bsd`'s drivers name one copy (`bsd`'s `sys/sys/dkio.rs` re-exports it); `dk_inquiry`,
//!   `dk_cache` and `dk_diskmap` are `AbiPod` through [`crate::abi_pod!`], so their ioctls
//!   copy them as bytes.
//! - N7.4d: `DIOCGPART` and [`Partinfo`] join the header (LZ: `bsd`'s, the structure with two
//!   raw pointers), for the kernel's sd and cd, which write `Disk`'s two label addresses as
//!   numbers; `bsd`'s `sys/dkio.rs` re-exports `DIOCGPART` from here (same number).
//! - N9.0.7: `c_abi!` binds every public item to its C name, and `crate::check` holds its value
//!   or layout to the header's in every build.

use crate::base::ioccom::{_io, _ior, _iow, _iowr};
use crate::dev::disklabel::Disklabel;

// get and set disklabel; DIOCGPART used internally

crate::c_abi! {
    after "sys/types.h", "sys/ioccom.h", "sys/disklabel.h";
    struct partinfo = Partinfo;
    struct dk_inquiry = DkInquiry;
    struct dk_cache = DkCache;
    struct dk_diskmap = DkDiskmap;
}

/// `DIOCGDINFO`: get.
pub const DIOCGDINFO: u64 = _ior::<Disklabel>(b'd', 101);
/// `DIOCSDINFO`: set.
pub const DIOCSDINFO: u64 = _iow::<Disklabel>(b'd', 102);
/// `DIOCWDINFO`: set, update disk.
pub const DIOCWDINFO: u64 = _iow::<Disklabel>(b'd', 103);

/// `struct partinfo` (`<sys/disklabel.h>`): what `DIOCGPART` answers, used internally.
#[repr(C)]
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Partinfo {
    /// `disklab`: the address of the disk's in-core label.
    pub disklab: usize,
    /// `part`: the address of the partition's entry in it.
    pub part: usize,
}

crate::abi_pod!(Partinfo {
    disklab: usize,
    part: usize,
});

/// `DIOCGPART`: get partition.
pub const DIOCGPART: u64 = _iow::<Partinfo>(b'd', 104);

/// `DIOCEJECT`: eject removable disk.
pub const DIOCEJECT: u64 = _io(b'd', 112);
/// `DIOCLOCK`: lock/unlock pack.
pub const DIOCLOCK: u64 = _iow::<i32>(b'd', 113);

/// `DIOCGPDINFO`: get physical.
pub const DIOCGPDINFO: u64 = _ior::<Disklabel>(b'd', 114);
/// `DIOCRLDINFO`: reload disklabel.
pub const DIOCRLDINFO: u64 = _io(b'd', 115);

/// `struct dk_inquiry`.
#[repr(C)]
#[derive(Clone, Copy, Debug)]
pub struct DkInquiry {
    /// `vendor`.
    pub vendor: [u8; 64],
    /// `product`.
    pub product: [u8; 128],
    /// `revision`.
    pub revision: [u8; 64],
    /// `serial`.
    pub serial: [u8; 64],
}

crate::abi_pod!(DkInquiry {
    vendor: [u8; 64],
    product: [u8; 128],
    revision: [u8; 64],
    serial: [u8; 64],
});

/// `DIOCINQ`.
pub const DIOCINQ: u64 = _ior::<DkInquiry>(b'd', 116);

/// `struct dk_cache`.
#[repr(C)]
#[derive(Clone, Copy, Debug, Default)]
pub struct DkCache {
    /// `wrcache`.
    pub wrcache: u32,
    /// `rdcache`.
    pub rdcache: u32,
}

crate::abi_pod!(DkCache {
    wrcache: u32,
    rdcache: u32,
});

/// `DIOCGCACHE`: get cache enabled.
pub const DIOCGCACHE: u64 = _ior::<DkCache>(b'd', 117);
/// `DIOCSCACHE`: set cache enabled.
pub const DIOCSCACHE: u64 = _iow::<DkCache>(b'd', 118);

/// `struct dk_diskmap`.
#[repr(C)]
#[derive(Clone, Copy, Debug)]
pub struct DkDiskmap {
    /// `device`: a user address.
    pub device: usize,
    /// `fd`.
    pub fd: i32,
    /// `flags`.
    pub flags: i32,
}

crate::abi_pod!(DkDiskmap {
    device: usize,
    fd: i32,
    flags: i32,
});

/// `DIOCMAP`.
pub const DIOCMAP: u64 = _iowr::<DkDiskmap>(b'd', 119);

/// `DIOCCACHESYNC`: sync cache (force?).
pub const DIOCCACHESYNC: u64 = _iow::<i32>(b'd', 120);
/* </CODE> */

/* <TESTS> */
#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn label_ioctls_carry_the_label_size() {
        // _IOR('d', 101, struct disklabel): out, 1172 bytes, group 'd', number 101.
        assert_eq!(
            DIOCGDINFO,
            0x4000_0000 | (1172 << 16) | (u64::from(b'd') << 8) | 101
        );
        assert_eq!(DIOCRLDINFO, 0x2000_0000 | (u64::from(b'd') << 8) | 115);
        // A struct dk_diskmap is a pointer and two ints; struct dk_inquiry 320 bytes.
        assert_eq!((DIOCMAP >> 16) & 0x1fff, 16);
        assert_eq!((DIOCINQ >> 16) & 0x1fff, 320);
        assert_eq!((DIOCGCACHE >> 16) & 0x1fff, 8);
    }

    #[test]
    fn diocgpart_carries_two_pointers() {
        // _IOW('d', 104, struct partinfo), the C compiler's value on arm64: a struct partinfo
        // is two pointers, 16 bytes, 8-aligned.
        assert_eq!(DIOCGPART, 0x8010_6468);
        assert_eq!((size_of::<Partinfo>(), align_of::<Partinfo>()), (16, 8));
        assert_eq!(core::mem::offset_of!(Partinfo, part), 8);
    }
}
/* </TESTS> */
