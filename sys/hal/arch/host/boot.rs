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
//! The host double of what the boot loader left (`hal::boot`'s machine half): no loader starts
//! the host, so the record has no value and nothing here runs.

use crate::boot::OutOfReach;
use crate::vm::pmap::KernelImage;
use sysdefs::base::types::{Paddr, Psize, Vaddr};

/// Never made.
pub enum BootRecord {}

impl BootRecord {
    pub(crate) fn image(&self) -> KernelImage {
        match *self {}
    }

    pub(crate) fn symbols_end(&self) -> Vaddr {
        match *self {}
    }

    pub(crate) fn load_block(&self) -> (Paddr, Psize) {
        match *self {}
    }

    pub(crate) fn direct_base(&self) -> Vaddr {
        match *self {}
    }

    pub(crate) fn direct_map(&self, _start: u64, _end: u64) -> bool {
        match *self {}
    }

    pub(crate) fn read_phys(&self, _pa: u64, _dst: &mut [u8]) -> Result<(), OutOfReach> {
        match *self {}
    }
}
/* </CODE> */
