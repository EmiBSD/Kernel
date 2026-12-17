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
 * Copyright (c) 2009 Dariusz Swiderski <sfires@sfires.net>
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
//! The softc of gcu(4), the EP80579 (Tolapai) Global Configuration Unit
//! (`<dev/pci/gcu_var.h>`).
//!
//! Upstream: sys/dev/pci/gcu_var.h @ 3ce1f3f79392
//! LZ: sys/dev/pci/gcu_var.rs@e8249449d905
//!
//! The whole header. em(4)'s `struct em_hw` points at it (`hw->gcu`) and `if_em_soc.c`
//! drives the GCU's MDIO registers under `mdio_mtx`. gcu(4) itself (`gcu.c`) is configured
//! only by i386 GENERIC and is not ported, so no `GcuSoftc` exists on amd64 or arm64.
//!
//! ## Deviations
//! - `addr` and `size` are the mapped window, `regs` the mapping.
//!
//! ## Redesign
//! - N7.8b part A: written into the kernel beside `bsd`'s copy (which stays until em(4)'s
//!   switch). LZ's `sc_dev`, `tag` and `handle` (a `Device` first, a bus space tag and
//!   handle) are the one `regs`, an untyped `Mmio` over the window, and `mdio_mtx`, a
//!   `Mutex`, is a `Mutexed<()>` at `IPL_NET` (the C's `mtx_init(&sc->mdio_mtx, IPL_NET)`).

use hal::cpu::intr::IPL_NET;
use hal::dev::mmio::{Mmio, Untyped};
use hal::sync::mutex::Mutexed;

/// `struct gcu_softc`.
pub struct GcuSoftc {
    /// `addr`.
    pub addr: u64,
    /// `size`.
    pub size: u64,
    /// `tag` and `handle`: the window's mapping.
    pub regs: Mmio<Untyped>,
    /// `mdio_mtx`: serialises the MDIO command and status registers.
    pub mdio_mtx: Mutexed<()>,
}

impl GcuSoftc {
    /// A GCU softc over the mapped window at `addr` of `size` bytes, its MDIO lock free.
    pub fn new(addr: u64, size: u64, regs: Mmio<Untyped>) -> Self {
        Self {
            addr,
            size,
            regs,
            mdio_mtx: Mutexed::new(IPL_NET, ()),
        }
    }
}
/* </CODE> */
