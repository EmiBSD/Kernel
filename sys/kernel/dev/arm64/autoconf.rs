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
 * Copyright (c) 2009 Miodrag Vallat.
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
//! arm64's `autoconf.c`: [`cpu_configure`] attaches the machine's devices and [`diskconf`]
//! chooses the root. What `kernel::dev::autoconf` reads of the machine is its tables
//! ([`ioconf`](super::ioconf)), its root bus and its swap device, by name.
//!
//! Upstream: sys/arch/arm64/arm64/autoconf.c @ 3ce1f3f79392
//! LZ: sys/arch/arm64/arm64/autoconf.rs@e8249449d905
//!
//! ## Redesign
//! - `bootmac` (LZ: an `Option` in a `StaticCell` that `machdep.c` writes) is [`BOOTMAC`], set
//!   once while the firmware's tree is read ([`set_bootmac`]) and private to this file.
//! - N10.2: `ioconf`, `user_config` and `KernConfig` are in `kernel::dev::autoconf`, one for
//!   every machine: `device_register` has no body in the C on arm64 or amd64.
//! - Another machine has its own `autoconf.rs` with functions of these names (amd64's
//!   `cpu_configure` attaches the I/O APICs and starts the clocks itself, and its `diskconf`
//!   matches the BIOS's disks); `main` calls the machine's.
//!
//! ## Deviations
//! - `unmap_startup` is not ported and says so at boot: the early boot code stays mapped, with
//!   `codepatch_disable`, which it calls.
//! - `HIBERNATE` and `CRYPTO` are not configured.
//! - Under the smokes (feature `qemu`), `cpu_configure` runs the check of `bus_dma(9)` over the
//!   machine's tag as soon as there is one.

use core::sync::atomic::Ordering;

use hal::cpu::intr::{IPL_HIGH, IPL_NONE, spllower, splraise_raw};
use hal::sync::once::OnceStatic;
#[cfg(feature = "nfsclient")]
use sysdefs::net::if_::IFT_ETHER;
use sysdefs::netinet::if_ether::ETHER_ADDR_LEN;
use sysdefs::proc::reboot::RB_USERREQ;

use crate::base::boot::dumpconf;
use crate::base::prf::unported;
use crate::base::reboot::COLD;
use crate::dev::autoconf::config_rootfound;
use crate::dev::device::Aux;
#[cfg(not(feature = "nfsclient"))]
use crate::dev::device::DevRef;
use crate::dev::disk::setroot;
use crate::kern::Kern;
#[cfg(feature = "nfsclient")]
use crate::net::if_::IFNETLIST;
#[cfg(feature = "nfsclient")]
use crate::net::if_ethersubr::arpcom_of;
#[cfg(feature = "nfsclient")]
use crate::net::if_var::Ifnet;

/// `bootmac`: the MAC address the machine booted from over the network, when it did (read with
/// `NFSCLIENT`).
static BOOTMAC: OnceStatic<[u8; ETHER_ADDR_LEN]> = OnceStatic::new();

/// Records the address the loader left in the device tree's `openbsd,bootmac` (efiboot, after a
/// PXE boot). `machdep.c` calls it once, while it reads the tree.
pub fn set_bootmac(lladdr: [u8; ETHER_ADDR_LEN]) {
    let _ = BOOTMAC.set(lladdr);
}

/// `cpu_configure()`: attaches the machine's devices, from mainbus(4) down, with every interrupt
/// blocked, and ends the cold start. Called once, by `main` on the boot processor.
pub fn cpu_configure() {
    splraise_raw(IPL_HIGH); // splhigh(), which the spl0() below ends.

    hal::cpu::softintr::init();
    super::bus_dma::bus_dma_init();
    #[cfg(feature = "qemu")]
    crate::dev::bus_dma::bus_dma_selftest(&super::bus_dma::MAINBUS_DMA_TAG);

    let _ = config_rootfound(b"mainbus", &Aux::Typed(&()));

    let _ = unported!("unmap_startup (M6)");

    super::cpu::cpu_identify_cleanup();

    COLD.store(false, Ordering::Relaxed);
    spllower(IPL_NONE);
}

/// `diskconf()`: chooses the root, swap and dump devices. The boot device is the interface the
/// machine booted from over the network, if it did; for a disk, [`setroot`] goes by the DUID the
/// loader gave. Called by `main` once every device has attached.
pub fn diskconf() {
    #[cfg(feature = "nfsclient")]
    let bootdv = BOOTMAC
        .get()
        .copied()
        .and_then(boot_interface)
        .and_then(|ifp| ifp.if_xname.with_str(|n| crate::dev::disk::parsedisk(n, 0)))
        .map(|(dv, _)| dv);
    #[cfg(not(feature = "nfsclient"))]
    let bootdv: Option<DevRef> = None;

    setroot::<Kern>(bootdv, 0, RB_USERREQ);
    dumpconf::<Kern>();
}

/// The Ethernet interface whose address is `mac`.
#[cfg(feature = "nfsclient")]
fn boot_interface(mac: [u8; ETHER_ADDR_LEN]) -> Option<&'static Ifnet> {
    IFNETLIST
        .iter()
        .find(|ifp| ifp.if_type.get() == IFT_ETHER && arpcom_of(ifp).ac_enaddr.get() == mac)
}
/* </CODE> */

/* <TESTS> */
#[cfg(test)]
mod tests {
    #[cfg(feature = "nfsclient")]
    use super::*;

    /// `diskconf` after a boot over the network: the interface with the loader's address, and
    /// none for another's. `lo0`, which the fixture has too, is not an Ethernet interface and
    /// is never asked for one.
    #[cfg(feature = "nfsclient")]
    #[test]
    fn the_boot_interface_is_the_one_with_the_loader_s_address() {
        use crate::net::if_ethersubr::tests::test_arpcom;
        use crate::net::route::tests::testroutes_setup;

        let _g = testroutes_setup();
        let ac = test_arpcom(b"tbt0");
        let mac = ac.ac_enaddr.get();
        let found = boot_interface(mac).expect("the interface");
        assert!(core::ptr::eq(found, &ac.ac_if));
        assert!(boot_interface([2, 0, 0, 0, 0, 1]).is_none());
    }
}
/* </TESTS> */
