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

/*-
 * Copyright (c) 1996, 1997, 1998 The NetBSD Foundation, Inc.
 * All rights reserved.
 *
 * This code is derived from software contributed to The NetBSD Foundation
 * by Charles M. Hannum and by Jason R. Thorpe of the Numerical Aerospace
 * Simulation Facility, NASA Ames Research Center.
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
 * THIS SOFTWARE IS PROVIDED BY THE NETBSD FOUNDATION, INC. AND CONTRIBUTORS
 * ``AS IS'' AND ANY EXPRESS OR IMPLIED WARRANTIES, INCLUDING, BUT NOT LIMITED
 * TO, THE IMPLIED WARRANTIES OF MERCHANTABILITY AND FITNESS FOR A PARTICULAR
 * PURPOSE ARE DISCLAIMED.  IN NO EVENT SHALL THE FOUNDATION OR CONTRIBUTORS
 * BE LIABLE FOR ANY DIRECT, INDIRECT, INCIDENTAL, SPECIAL, EXEMPLARY, OR
 * CONSEQUENTIAL DAMAGES (INCLUDING, BUT NOT LIMITED TO, PROCUREMENT OF
 * SUBSTITUTE GOODS OR SERVICES; LOSS OF USE, DATA, OR PROFITS; OR BUSINESS
 * INTERRUPTION) HOWEVER CAUSED AND ON ANY THEORY OF LIABILITY, WHETHER IN
 * CONTRACT, STRICT LIABILITY, OR TORT (INCLUDING NEGLIGENCE OR OTHERWISE)
 * ARISING IN ANY WAY OUT OF THE USE OF THIS SOFTWARE, EVEN IF ADVISED OF THE
 * POSSIBILITY OF SUCH DAMAGE.
 */

/*
 * The following is included because _bus_dma_uiomove is derived from
 * uiomove() in kern_subr.c.
 */

/*
 * Copyright (c) 1982, 1986, 1991, 1993
 *	The Regents of the University of California.  All rights reserved.
 * (c) UNIX System Laboratories, Inc.
 * All or some portions of this file are derived from material licensed
 * to the University of California by American Telephone and Telegraph
 * Co. or Unix System Laboratories, Inc. and are reproduced herein with
 * the permission of UNIX System Laboratories, Inc.
 *
 * Copyright (c) 1992, 1993
 *	The Regents of the University of California.  All rights reserved.
 *
 * This software was developed by the Computer Systems Engineering group
 * at Lawrence Berkeley Laboratory under DARPA contract BG 91-66 and
 * contributed to Berkeley.
 *
 * All advertising materials mentioning features or use of this software
 * must display the following acknowledgement:
 *	This product includes software developed by the University of
 *	California, Lawrence Berkeley Laboratory.
 *
 * Redistribution and use in source and binary forms, with or without
 * modification, are permitted provided that the following conditions
 * are met:
 * 1. Redistributions of source code must retain the above copyright
 *    notice, this list of conditions and the following disclaimer.
 * 2. Redistributions in binary form must reproduce the above copyright
 *    notice, this list of conditions and the following disclaimer in the
 *    documentation and/or other materials provided with the distribution.
 * 3. All advertising materials mentioning features or use of this software
 *    must display the following acknowledgement:
 *	This product includes software developed by the University of
 *	California, Berkeley and its contributors.
 * 4. Neither the name of the University nor the names of its contributors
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

/*-
 * Copyright (c) 1996, 1997 The NetBSD Foundation, Inc.
 * All rights reserved.
 *
 * This code is derived from software contributed to The NetBSD Foundation
 * by Jason R. Thorpe of the Numerical Aerospace Simulation Facility,
 * NASA Ames Research Center.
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
 * THIS SOFTWARE IS PROVIDED BY THE NETBSD FOUNDATION, INC. AND CONTRIBUTORS
 * ``AS IS'' AND ANY EXPRESS OR IMPLIED WARRANTIES, INCLUDING, BUT NOT LIMITED
 * TO, THE IMPLIED WARRANTIES OF MERCHANTABILITY AND FITNESS FOR A PARTICULAR
 * PURPOSE ARE DISCLAIMED.  IN NO EVENT SHALL THE FOUNDATION OR CONTRIBUTORS
 * BE LIABLE FOR ANY DIRECT, INDIRECT, INCIDENTAL, SPECIAL, EXEMPLARY, OR
 * CONSEQUENTIAL DAMAGES (INCLUDING, BUT NOT LIMITED TO, PROCUREMENT OF
 * SUBSTITUTE GOODS OR SERVICES; LOSS OF USE, DATA, OR PROFITS; OR BUSINESS
 * INTERRUPTION) HOWEVER CAUSED AND ON ANY THEORY OF LIABILITY, WHETHER IN
 * CONTRACT, STRICT LIABILITY, OR TORT (INCLUDING NEGLIGENCE OR OTHERWISE)
 * ARISING IN ANY WAY OUT OF THE USE OF THIS SOFTWARE, EVEN IF ADVISED OF THE
 * POSSIBILITY OF SUCH DAMAGE.
 */

/*
 * Copyright (c) 1996 Charles M. Hannum.  All rights reserved.
 * Copyright (c) 1996 Jason R. Thorpe.  All rights reserved.
 * Copyright (c) 1996 Christopher G. Demetriou.  All rights reserved.
 *
 * Redistribution and use in source and binary forms, with or without
 * modification, are permitted provided that the following conditions
 * are met:
 * 1. Redistributions of source code must retain the above copyright
 *    notice, this list of conditions and the following disclaimer.
 * 2. Redistributions in binary form must reproduce the above copyright
 *    notice, this list of conditions and the following disclaimer in the
 *    documentation and/or other materials provided with the distribution.
 * 3. All advertising materials mentioning features or use of this software
 *    must display the following acknowledgement:
 *	This product includes software developed by Christopher G. Demetriou
 *	for the NetBSD Project.
 * 4. The name of the author may not be used to endorse or promote products
 *    derived from this software without specific prior written permission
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
 */
/* </LICENSES> */

/* <CODE> */
//! amd64's `bus_dma(9)`: the tag that PCI's devices, and every other's, reach memory through, its
//! maps and its memory, and `bus_dma_init`.
//!
//! Upstream: sys/arch/amd64/amd64/bus_dma.c @ 3ce1f3f79392
//! Upstream: sys/arch/amd64/include/bus.h @ 3ce1f3f79392
//! LZ: sys/arch/amd64/amd64/bus_dma.rs@e8249449d905
//! LZ: sys/arch/amd64/include/bus.rs@e8249449d905
//!
//! A device's address of memory is the memory's own, and the processors' caches follow what a
//! device reads and writes, so a map's segments are the frames and a sync has nothing to do. The
//! loads are `kernel::dev::bus_dma_load`'s, which arm64 uses too; the memory is `kernel::vm::km`'s.
//!
//! A device that does not say it reaches 64 bits of address (`BUS_DMA_64BIT`) is given nothing above
//! `dma_constraint`, the first 4 GB. OpenBSD copies such a transfer through pages below it.
//!
//! ## Deviations
//! - The bounce pages are N10.6.3's: until then a load of memory above `dma_constraint` for a device
//!   that did not say `BUS_DMA_64BIT` is refused with a visible gap, and [`bus_dma_init`]
//!   says so once on a machine with such memory. No device is given an address it cannot reach.
//! - A guest whose memory is encrypted (SEV) copies every transfer: identcpu.c's half is N10.6's,
//!   and until then no guest is taken for one.
//! - The "dma" kstat of mainbus0 needs `kstat(4)`, which is not ported: said once.
//! - `_bus_dmamap_load_uio` and `_bus_dmamem_mmap` have no user in the kernel
//!   (`kernel::dev::bus_dma`'s doc).
//! - `_bus_dmamem_map`'s one segment has a mapping of its own, `km`'s, where the C lends the direct
//!   map's address.
//!
//! ## Redesign
//! - The C's `struct bus_dma_tag` is a table of functions that every bus fills with the same ones;
//!   it is one value here, [`MAINBUS_DMA_TAG`], and `pci_bus_dma_tag` a name of it.
//! - A map is `bus_dma_load`'s [`LoadMap`] and nothing more.
//! - A sync is the compiler's barrier alone. The C's does nothing either, but the call through the
//!   tag keeps the compiler from moving what is written to a ring across it.

use alloc::boxed::Box;

use hal::dev::dma::{DmaBlock, DmaMemory, DmaReq, DmaSeg, DmaSync, dma_order};
use sysdefs::base::errno::Errno;
use sysdefs::base::types::Paddr;

use crate::base::prf::unported;
use crate::dev::bus_dma::{Dir, DmaMap, DmaRef, DmaTag, MapReq, Owner};
use crate::dev::bus_dma_load::{LoadMap, Refused};
use crate::net::mbuf::Mbuf;
use crate::vm::km;
use crate::vm::types::UvmConstraintRange;

/// `struct bus_dma_tag` with `_bus_dmamap_create` and the others in it.
pub struct BusDmaTag;

/// `pci_bus_dma_tag` (`pci_machdep.c`), which every bus of the machine offers its devices.
pub static MAINBUS_DMA_TAG: BusDmaTag = BusDmaTag;

/// `struct bus_dmamap`; its drop is `_bus_dmamap_destroy`.
struct BusDmaMap(LoadMap);

impl BusDmaMap {
    /// What a load answers, with the bounce pages' visible gap for memory above the limit.
    fn answer(n: Result<usize, Refused>) -> Result<usize, Errno> {
        n.map_err(|e| match e {
            Refused::High => unported!("amd64 gap N10.6.3: bus_dma's bounce pages"),
            Refused::Error(e) => e,
        })
    }
}

/// `bus_dma_init()`: whether the machine has memory above `dma_constraint` (`bus_dma_high_pages`),
/// which a device may not reach.
pub fn bus_dma_init() {
    let dma = crate::vm::init::machine().dma_constraint;
    if crate::vm::page::uvm_pagecount(&above(dma)) > 0 {
        let _ = unported!("amd64 gap N10.6.3: bus_dma's bounce pages");
    }
    let _ = unported!("bus_dma_init: the mainbus0 dma kstat (subr_kstat.c)");
}

/// The memory above `dma`.
fn above(dma: &UvmConstraintRange) -> UvmConstraintRange {
    let all = km::NO_CONSTRAINT.ucr_high;
    let first = dma.ucr_high.as_usize().saturating_add(1);
    UvmConstraintRange {
        ucr_low: Paddr::new(first.min(all.as_usize())),
        ucr_high: all,
    }
}

impl BusDmaTag {
    /// `_bus_dmamap_create`: a device that reaches every address (`BUS_DMA_64BIT`) has no limit.
    fn new_map(req: &MapReq) -> Result<BusDmaMap, Errno> {
        let high = if req.dma64 {
            km::NO_CONSTRAINT.ucr_high
        } else {
            crate::vm::init::machine().dma_constraint.ucr_high
        };
        LoadMap::new(req, high.as_usize() as u64, true).map(BusDmaMap)
    }
}

impl DmaTag for BusDmaTag {
    fn map_create(&self, req: &MapReq) -> Result<Box<dyn DmaMap>, Errno> {
        Ok(Box::new(BusDmaTag::new_map(req)?))
    }

    fn memory(&'static self) -> &'static dyn DmaMemory {
        self
    }

    /// It is: a PC's devices see the processors' caches.
    fn coherent(&'static self) -> DmaRef {
        self
    }
}

// The provider's contract (`hal::dev::dma::DmaMemory`): `km`'s block, asked for with the range
// that the request means and given back as it came.
impl DmaMemory for BusDmaTag {
    /// `_bus_dmamem_alloc`, `_bus_dmamem_map`: from `dma_constraint`, or from all of memory for a
    /// device that reaches it (`BUS_DMA_64BIT`).
    fn alloc(&self, req: &DmaReq) -> Result<DmaBlock, Errno> {
        let mut req = *req;
        if req.dma64 && req.range.is_none() {
            let all = km::NO_CONSTRAINT;
            req.range = Some((
                all.ucr_low.as_usize() as u64,
                all.ucr_high.as_usize() as u64,
            ));
        }
        km::bus_dma_memory(true).alloc(&req)
    }

    /// `_bus_dmamem_unmap`, `_bus_dmamem_free`.
    fn free(&self, block: DmaBlock) {
        km::bus_dma_memory(true).free(block);
    }
}

impl DmaMap for BusDmaMap {
    /// `_bus_dmamap_load_mbuf`.
    fn load_mbuf(
        &mut self,
        _by: &Owner,
        m: &Mbuf,
        _dir: Dir,
        _nowait: bool,
        segs: &mut [DmaSeg],
    ) -> Result<usize, Errno> {
        Self::answer(self.0.load_chain(m, segs))
    }

    /// `_bus_dmamap_load_raw`.
    fn load_raw(
        &mut self,
        raw: &[DmaSeg],
        size: usize,
        _nowait: bool,
        segs: &mut [DmaSeg],
    ) -> Result<usize, Errno> {
        Self::answer(self.0.load_runs(raw, size, segs))
    }

    /// `_bus_dmamap_load`.
    fn load(
        &mut self,
        _by: &Owner,
        addr: usize,
        len: usize,
        _dir: Dir,
        _nowait: bool,
        segs: &mut [DmaSeg],
    ) -> Result<usize, Errno> {
        Self::answer(self.0.load_kva(addr, len, segs))
    }

    /// `_bus_dmamap_unload`: nothing to free, the map marked empty.
    fn unload(&mut self) {
        self.0.empty();
    }

    /// `_bus_dmamap_sync` of a map with no bounce page.
    fn sync(&self, _off: usize, _len: usize, _ops: DmaSync) {
        dma_order();
    }
}
/* </CODE> */

/* <TESTS> */
#[cfg(test)]
mod tests {
    // What is amd64's: the limit a device's request means, the gap above it, the memory's range,
    // and that a sync asks for nothing. The loads' arithmetic is `bus_dma_load`'s, and
    // `kernel::dev::bus_dma`'s self-test runs over this tag too.

    use std::{assert, assert_eq};

    use super::*;
    use crate::dev::bus_dma::bus_dma_selftest;
    use crate::net::mbuf::tests::setup;
    use crate::testutil;
    use sysdefs::base::param::PAGE_SIZE;

    const P: usize = PAGE_SIZE;
    const G4: u64 = 1 << 32;

    fn req(dma64: bool) -> MapReq {
        MapReq {
            size: 4 * P,
            nsegments: 4,
            maxsegsz: 4 * P,
            nowait: true,
            dma64,
            ..MapReq::default()
        }
    }

    #[test]
    fn a_device_is_given_no_address_that_it_did_not_say_it_reaches() {
        testutil::install();
        let limit = crate::vm::init::machine()
            .dma_constraint
            .ucr_high
            .as_usize() as u64;
        let mut segs = [DmaSeg::default(); 4];
        // A run that ends one page above the limit, whatever the machine's is (the host's double
        // may have none).
        if limit < u64::MAX - P as u64 {
            let run = [DmaSeg {
                addr: limit + 1 - P as u64,
                len: 2 * P,
            }];
            let mut low = MAINBUS_DMA_TAG
                .map_create(&req(false))
                .unwrap_or_else(|e| std::panic!("create: {e:?}"));
            assert_eq!(
                low.load_raw(&run, 2 * P, true, &mut segs),
                Err(Errno::ENOSYS)
            );
            assert_eq!(low.load_raw(&run, P, true, &mut segs), Ok(1));
        }
        let run = [DmaSeg {
            addr: G4 - P as u64,
            len: 2 * P,
        }];
        let mut all = MAINBUS_DMA_TAG
            .map_create(&req(true))
            .unwrap_or_else(|e| std::panic!("create: {e:?}"));
        assert_eq!(all.load_raw(&run, 2 * P, true, &mut segs), Ok(1));
        assert_eq!(segs[0], run[0]);
    }

    #[test]
    fn the_memory_above_a_range_is_counted_from_the_byte_after_it() {
        let range = |low: usize, high: usize| UvmConstraintRange {
            ucr_low: Paddr::new(low),
            ucr_high: Paddr::new(high),
        };
        let all = km::NO_CONSTRAINT.ucr_high.as_usize();
        let got = above(&range(0, 0xffff_ffff));
        assert_eq!(got.ucr_low.as_usize(), 0x1_0000_0000);
        assert_eq!(got.ucr_high.as_usize(), all);
        // No limit: no memory above it.
        assert_eq!(above(&range(0, all)).ucr_low.as_usize(), all);
    }

    #[test]
    fn the_boot_s_self_test_passes_over_amd64_s_tag() {
        let _g = setup();
        assert!(core::ptr::addr_eq(
            MAINBUS_DMA_TAG.coherent(),
            &MAINBUS_DMA_TAG
        ));
        let ok = "selftest: bus_dma ok (4 maps, 4 pages at ";
        let before = testutil::printf_count_here(ok);
        bus_dma_selftest(&MAINBUS_DMA_TAG);
        // The host's pages have no contents: the one check it cannot pass is that they are zero.
        let failed = testutil::printf_count_here("selftest: bus_dma FAILED");
        let unzeroed = testutil::printf_count_here(" not zeroed)\n");
        assert_eq!(failed, unzeroed, "a failure other than the zeroing");
        assert_eq!(testutil::printf_count_here(ok) + failed, before + 1);
    }
}
/* </TESTS> */
