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
//! The CPU's I/O ports as the kernel hands them out: `bus_space_map` of `X86_BUS_SPACE_IO`.
//! Compiled for amd64, the machine that has ports, and for the host tests.
//!
//! The port space is one value of `hal`'s (`hal::dev::pio::PortSpace`), taken at boot by
//! [`port_space_take`] and private to this module; a driver gets a range of it as its registers,
//! through its bus (`pci_mapreg_map_regs`).
//!
//! ## Deviations
//! - Two drivers that ask for the same ports both get them. The C refuses the second
//!   (`extent_alloc_region` of `ioport_ex`, `amd64/bus_space.c`): that extent arrives with
//!   amd64's machine, N10.4. No machine that is built has ports until then.

use hal::dev::mmio::RegBlock;
use hal::dev::pio::{PortIo, PortSpace};
use hal::sync::once::OnceStatic;
use sysdefs::base::errno::Errno;

use crate::assert::kpanic;

/// `hal`'s one [`PortSpace`]: private to this module, never lent.
static PORTS: OnceStatic<PortSpace> = OnceStatic::new();

/// Takes `hal`'s one [`PortSpace`] for this module: the boot of a machine with ports calls it
/// before anything maps one, the host tests' doubles in `testutil::install`; another call keeps
/// what is held. `panic(9)` when the space is gone and was not stored here.
pub fn port_space_take() {
    if PORTS.is_set() {
        return;
    }
    match PortSpace::take() {
        Some(p) => {
            let _ = PORTS.set(p);
        }
        None => kpanic(format_args!(
            "port_space_take: the port space was taken by another"
        )),
    }
}

/// `bus_space_map(X86_BUS_SPACE_IO, base, size, 0, &h)`: the `size` ports from `base` as `R`'s
/// registers; `EINVAL` when they go past the last port or are fewer than `R::SIZE`. `panic(9)`
/// when the boot did not take the port space.
pub fn map<R: RegBlock>(base: u64, size: usize) -> Result<PortIo<R>, Errno> {
    let Some(ports) = PORTS.get() else {
        kpanic(format_args!("pio: the port space was not taken at boot"));
    };
    ports.map(u16::try_from(base).map_err(|_| Errno::EINVAL)?, size)
}
/* </CODE> */

/* <TESTS> */
#[cfg(test)]
mod tests {
    use super::*;
    use hal::dev::mmio::Untyped;
    use hal::dev::pio::{peek, port_test_reset};

    #[test]
    fn a_range_is_its_ports_and_ends_inside_the_space() {
        // It takes the port space, once for the process: a take beside it could find it gone from
        // `hal` and not stored here yet.
        crate::testutil::install();
        port_test_reset();
        let p = map::<Untyped>(0xc040, 0x20).unwrap();
        assert_eq!(p.len(), 0x20);
        p.write_at::<u16>(0x1e, 0x1234);
        assert_eq!((peek(0xc05e), peek(0xc05f)), (0x34, 0x12));
        // The last port is 0xffff, and a base past it is not cut to 16 bits.
        assert!(map::<Untyped>(0xffff, 1).is_ok());
        for (base, size) in [(0xffff, 2), (0x1_0000, 1), (0x1_c040, 0x20), (u64::MAX, 1)] {
            assert!(matches!(map::<Untyped>(base, size), Err(Errno::EINVAL)));
        }
        // Taken already: the second take keeps it.
        port_space_take();
        assert!(map::<Untyped>(0, 1).is_ok());
    }
}
/* </TESTS> */
