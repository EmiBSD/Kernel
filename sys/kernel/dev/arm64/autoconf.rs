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
//! arm64's `autoconf.c`: [`cpu_configure`] attaches the machine's devices, [`diskconf`] chooses
//! the root, and [`KernConfig`] is what the machine gives `kernel::dev::autoconf`: the tables of
//! [`ioconf`](super::ioconf), as they are or as `boot -c` left them, its root bus and the boot
//! words `subr_autoconf.c` reads.
//!
//! Upstream: sys/arch/arm64/arm64/autoconf.c @ 3ce1f3f79392
//! LZ: sys/arch/arm64/arm64/autoconf.rs@e8249449d905
//!
//! ## Redesign
//! - `cfdata[]` is not written before autoconfiguration, as UKC does in the C (LZ: a
//!   `StaticCell` handed out once by an `unsafe fn`): the machine's tables are constant and
//!   [`user_config`] edits an owned copy, which it publishes once ([`EDITED`]). Without
//!   `boot -c` nothing is copied.
//! - `device_register` has no body in the C for this machine; [`KernConfig`]'s is empty.
//! - `bootmac` (LZ: an `Option` in a `StaticCell` that `machdep.c` writes) is [`BOOTMAC`], set
//!   once while the firmware's tree is read ([`set_bootmac`]) and private to this file.
//! - Another machine has its own `autoconf.rs` with functions of these names (amd64's
//!   `cpu_configure` attaches the I/O APICs and starts the clocks itself, and its `diskconf`
//!   matches the BIOS's disks); `main` calls the machine's.
//!
//! ## Deviations
//! - `boot -c` needs memory for its copy of the tables, which the C edits in place: without it
//!   the prompt does not start, and says so.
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

use super::conf::SWAPDEV;
use super::ioconf::IOCONF;
use super::mainbus::MAINBUS;
use crate::base::boot::dumpconf;
#[cfg(feature = "boot_config")]
use crate::base::prf::printf;
use crate::base::prf::unported;
use crate::base::reboot::{BOOTHOWTO, COLD};
use crate::dev::autoconf::{ConfigGlue, RowTable, config_rootfound};
use crate::dev::device::{Aux, DevRef, DriverOps, Ioconf, UnitTable};
use crate::dev::disk::{Nam2blk, setroot};
#[cfg(feature = "boot_config")]
use crate::dev::userconf::{self, IoconfEdit};
use crate::fs::init::rootvp;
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

/// The tables `boot -c` left, when the kernel was booted with it.
static EDITED: OnceStatic<Ioconf> = OnceStatic::new();

/// `ioconf.c`'s tables: `boot -c`'s once it has edited them, the machine's otherwise.
pub fn ioconf() -> &'static Ioconf {
    EDITED.get().unwrap_or(&IOCONF)
}

/// `user_config()`: `boot -c`'s `UKC>` prompt over a copy of the machine's tables, which are the
/// kernel's from then on. The machine's `cpu_startup` calls it once, before anything has read
/// [`ioconf`].
#[cfg(feature = "boot_config")]
pub fn user_config() {
    let Some(mut t) = IoconfEdit::new(&IOCONF) else {
        printf(format_args!("userconf: out of memory; continuing..\n"));
        return;
    };
    userconf::user_config(&mut t);
    let _ = EDITED.set(t.freeze());
}

/// The machine's side of `subr_autoconf.c`, for `config_init`.
pub struct KernConfig;

/// The one there is.
pub static KERN_CONFIG: KernConfig = KernConfig;

impl ConfigGlue for KernConfig {
    fn with_rows(&self, f: &mut dyn FnMut(&dyn RowTable)) {
        f(ioconf());
    }
    fn roots(&self) -> &'static [i16] {
        ioconf().roots
    }
    fn mainbus(&self) -> &'static UnitTable {
        MAINBUS.units()
    }
    fn device_register(&self, _dev: &DevRef, _aux: &Aux<'_>) {}
    fn boothowto(&self) -> i32 {
        BOOTHOWTO.load(Ordering::Relaxed)
    }
    fn root_mounted(&self) -> bool {
        rootvp::<Kern>().is_some()
    }
    fn nam2blk(&self) -> &'static [Nam2blk] {
        ioconf().nam2blk
    }
    fn swapdev(&self) -> i32 {
        SWAPDEV
    }
    fn boothowto_or(&self, flags: i32) {
        BOOTHOWTO.fetch_or(flags, Ordering::Relaxed);
    }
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
    use super::*;

    /// A kernel booted without `-c` reads the machine's own tables, copied nowhere.
    #[test]
    fn the_tables_are_the_machine_s_until_boot_c_edits_them() {
        assert!(core::ptr::eq(ioconf(), &IOCONF));
        KERN_CONFIG.with_rows(&mut |t| {
            assert_eq!(t.len(), IOCONF.cfdata.len());
            assert_eq!(t.row(0).driver().name(), b"mainbus");
        });
        assert_eq!(KERN_CONFIG.roots(), [0, 11]);
        assert_eq!(KERN_CONFIG.nam2blk().len(), 5);
        assert_eq!(KERN_CONFIG.swapdev(), SWAPDEV);
    }

    /// `disable viornd` at the prompt: the frozen copy's row is disabled, the machine's is not.
    #[cfg(feature = "boot_config")]
    #[test]
    fn an_edited_copy_leaves_the_machine_s_tables_alone() {
        use crate::dev::device::{ConfigRow, FSTATE_DSTAR, FSTATE_STAR};
        use crate::dev::userconf::UkcTables;

        const VIORND: usize = 71;
        let mut t = IoconfEdit::new(&IOCONF).unwrap();
        assert_eq!(t.name(VIORND), b"viornd");
        t.set_fstate(VIORND, FSTATE_DSTAR);
        t.set_pdev_count(0, -1);
        let edited = t.freeze();
        assert_eq!(edited.cfdata.len(), IOCONF.cfdata.len());
        assert_eq!(edited.cfdata[VIORND].fstate(), FSTATE_DSTAR);
        assert_eq!(edited.pdevinit[0].count, -1);
        assert_eq!(IOCONF.cfdata[VIORND].fstate(), FSTATE_STAR);
        assert_eq!(IOCONF.pdevinit[0].count, 1);
    }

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
