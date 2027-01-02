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
 * Copyright (c) 1998, 2001 Manuel Bouyer.
 *
 * Redistribution and use in source and binary forms, with or without
 * modification, are permitted provided that the following conditions
 * are met:
 * 1. Redistributions of source code must retain the above copyright
 *    notice, this list of conditions and the following disclaimer.
 * 2. Redistributions in binary form must reproduce the above copyright
 *    notice, this list of conditions and the following disclaimer in the
 *    documentation and/or other materials provided with the distribution.
 *
 * THIS SOFTWARE IS PROVIDED BY THE AUTHOR ``AS IS'' AND ANY EXPRESS OR
 * IMPLIED WARRANTIES, INCLUDING, BUT NOT LIMITED TO, THE IMPLIED WARRANTIES
 * OF MERCHANTABILITY AND FITNESS FOR A PARTICULAR PURPOSE ARE DISCLAIMED.
 * IN NO EVENT SHALL THE AUTHOR BE LIABLE FOR ANY DIRECT, INDIRECT,
 * INCIDENTAL, SPECIAL, EXEMPLARY, OR CONSEQUENTIAL DAMAGES (INCLUDING, BUT
 * NOT LIMITED TO, PROCUREMENT OF SUBSTITUTE GOODS OR SERVICES; LOSS OF USE,
 * DATA, OR PROFITS; OR BUSINESS INTERRUPTION) HOWEVER CAUSED AND ON ANY
 * THEORY OF LIABILITY, WHETHER IN CONTRACT, STRICT LIABILITY, OR TORT
 * (INCLUDING NEGLIGENCE OR OTHERWISE) ARISING IN ANY WAY OUT OF THE USE OF
 * THIS SOFTWARE, EVEN IF ADVISED OF THE POSSIBILITY OF SUCH DAMAGE.
 *
 */
/* </LICENSES> */

/* <CODE> */
//! A disk's read or write, as an IDE controller takes it ([`AtaBio`]).
//!
//! Upstream: sys/dev/ata/wdvar.h @ 3ce1f3f79392
//! LZ: sys/dev/ata/wdvar.rs@e8249449d905
//!
//! ## Deviations
//! - None.
//!
//! ## Redesign
//! - `struct ata_bio` owns the buffer it moves and comes back to its driver by value, with its end
//!   in an enum ([`AtaError`]): `ATA_POLL` is which function runs it, and `ATA_ITSDONE` is that it
//!   came back. Of the label it has the four numbers that it needs ([`Geom`]), copied when it is
//!   made, so that a label that changes does not change a transfer in course.
//! - `struct wd_softc` and its flags are [`wd`](crate::dev::ata::wd)'s. The states of a drive are
//!   [`DriveState`](crate::dev::ata::atavar::DriveState).

use crate::fs::buf::BufRef;

/// `ATA_SINGLE`: a sector at a time.
pub const ATA_SINGLE: u16 = 0x0008;
/// `ATA_LBA`: sectors by number.
pub const ATA_LBA: u16 = 0x0010;
/// `ATA_READ`: a read; otherwise a write.
pub const ATA_READ: u16 = 0x0020;
/// `ATA_CORR`: the drive corrected an error.
pub const ATA_CORR: u16 = 0x0040;
/// `ATA_LBA48`: sectors by a number of 48 bits.
pub const ATA_LBA48: u16 = 0x0080;

/// How a transfer ended (`error`).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum AtaError {
    /// `NOERROR`.
    None,
    /// `ERROR`: what the drive's error register says ([`AtaBio::r_error`]).
    Error,
    /// `ERR_DF`: drive fault.
    Df,
    /// `ERR_DMA`: DMA error.
    Dma,
    /// `TIMEOUT`.
    Timeout,
    /// `ERR_NODEV`: the drive is not there any more.
    NoDev,
    /// It cannot be: its buffer could not be read or written, or no command can say where it goes.
    Fault,
}

/// What a transfer needs of its disk's label.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Geom {
    /// `d_secsize`.
    pub secsize: u32,
    /// `d_nsectors`.
    pub nsectors: u32,
    /// `d_ntracks`.
    pub ntracks: u32,
    /// `d_ncylinders`.
    pub ncylinders: u32,
}

/// `struct ata_bio`.
pub struct AtaBio {
    /// `flags`: `ATA_*`.
    pub flags: u16,
    /// `C_DMA`: it goes by the controller's DMA engine, all at once.
    pub dma: bool,
    /// `multi`: the sectors of each step of a multi-sector transfer.
    pub multi: u8,
    /// `lp`: of the label, what is needed.
    pub geom: Geom,
    /// `blkno`: the next sector.
    pub blkno: u64,
    /// `blkdone`: the sectors done.
    pub blkdone: u32,
    /// `nblks`: the sectors of the step in course.
    pub nblks: u32,
    /// `nbytes`: its bytes.
    pub nbytes: usize,
    /// `bcount`: the bytes left (`c_bcount`).
    pub bcount: usize,
    /// `c_skip`: the bytes done.
    pub skip: usize,
    /// `databuf`: the buffer, this transfer's alone until it comes back.
    pub data: BufRef,
    /// `error`.
    pub error: AtaError,
    /// `r_error`: the drive's error register.
    pub r_error: u8,
}

impl AtaBio {
    /// A transfer of `bcount` bytes of `data` at sector `blkno`.
    pub fn new(data: BufRef, blkno: u64, bcount: usize, flags: u16, multi: u8, geom: Geom) -> Self {
        Self {
            flags,
            dma: false,
            multi,
            geom,
            blkno,
            blkdone: 0,
            nblks: 0,
            nbytes: 0,
            bcount,
            skip: 0,
            data,
            error: AtaError::None,
            r_error: 0,
        }
    }

    /// Whether any flag of `f` is set.
    pub fn isset(&self, f: u16) -> bool {
        self.flags & f != 0
    }
}
/* </CODE> */

/* <TESTS> */
#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    #[ignore = "needs OPENBSD_SRC (just test-ref)"]
    fn values_match_the_c_header() {
        let defs = crate::reftest::defines("sys/dev/ata/wdvar.h");
        let _ = crate::reftest::assert_defines!(defs;
            ATA_SINGLE, ATA_LBA, ATA_READ, ATA_CORR, ATA_LBA48,
        );
    }
}
/* </TESTS> */
