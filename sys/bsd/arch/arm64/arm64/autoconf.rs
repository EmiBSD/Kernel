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
//! Setup the system to run on the current machine: `arch/arm64/arm64/autoconf.c`.
//!
//! Upstream: sys/arch/arm64/arm64/autoconf.c @ 3ce1f3f79392
//!
//! Status: `wip`. `cpu_configure` runs autoconfiguration from `config_rootfound("mainbus")`
//! (M7b), which attaches the interrupt controller and the generic timer from the device
//! tree; `device_register`, `diskconf` and `nam2blk[]` are here; `unmap_startup` waits for
//! the boot-only text. `cold` lives in `sys/systm.rs`.
//!
//! ## Deviations
//! - `unmap_startup` (with its `codepatch_disable`) is reported; `cpu_identify_cleanup`
//!   (`cpu.rs`) runs since M11a.
//! - `diskconf`: `setroot` gets no boot device unless the boot MAC address ([`BOOTMAC`],
//!   `bootmac` of `NFSCLIENT`: the device tree's `openbsd,bootmac`, which efiboot writes
//!   after a PXE boot and `machdep.rs` reads) names an interface; `dumpconf` (`machdep.c`, crash dumps) is the
//!   kernel's since N7.boot9 (`kernel::base::boot::dumpconf`); `HIBERNATE` is not
//!   configured.

use core::ffi::c_void;
use core::ptr;
use core::sync::atomic::Ordering;

#[cfg(feature = "nfsclient")]
use crate::sys::staticcell::StaticCell;

use crate::arch::arm64::arm64::bus_dma::bus_dma_init;
use crate::arch::arm64::arm64::machdep::COLD;
use crate::kern::kern_softintr::softintr_init;
use crate::kern::subr_autoconf::config_rootfound;
use crate::machine::intr::{spl0, splhigh};
#[cfg(feature = "nfsclient")]
use crate::net::if_::IFNETLIST;
#[cfg(feature = "nfsclient")]
use crate::net::if_types::IFT_ETHER;
#[cfg(feature = "nfsclient")]
use crate::netinet::if_ether::{ETHER_ADDR_LEN, arpcom_of};
use crate::sys::device::{Device, Nam2blk};
use crate::unported;
#[cfg(feature = "nfsclient")]
use kernel::dev::disk::parsedisk;

/// `bootmac`: the MAC address the machine booted from over the network, the device tree's
/// `openbsd,bootmac` (efiboot's, after a PXE boot; `None` otherwise).
#[cfg(feature = "nfsclient")]
pub static BOOTMAC: StaticCell<Option<[u8; ETHER_ADDR_LEN]>> = StaticCell::new(None);

/// `diskconf`: `setroot` with the boot device (the interface of the boot MAC address with
/// `NFSCLIENT`, none otherwise).
pub fn diskconf() {
    #[cfg(feature = "nfsclient")]
    let mut bootdv: Option<kernel::dev::device::DevRef> = None;
    #[cfg(not(feature = "nfsclient"))]
    let bootdv: Option<kernel::dev::device::DevRef> = None;
    let part = 0;

    #[cfg(feature = "nfsclient")]
    // SAFETY: written only while the firmware's hand-over is read, before autoconfiguration
    // ends.
    if let Some(mac) = unsafe { BOOTMAC.read() } {
        let ifp = IFNETLIST
            .0
            .iter()
            .find(|ifp| ifp.if_type.get() == IFT_ETHER && arpcom_of(ifp).ac_enaddr.get() == mac);
        if let Some(ifp) = ifp {
            let xname = ifp.if_xname.get();
            let len = xname.iter().position(|&c| c == 0).unwrap_or(xname.len());
            bootdv = parsedisk(&xname[..len], 0).map(|(dv, _)| dv);
        }
    }

    kernel::dev::disk::setroot::<crate::kern::proc_glue::BsdProcGlue>(
        bootdv,
        part,
        crate::sys::reboot::RB_USERREQ,
    );
    // The kernel's (N7.boot9, machdep.c's, which LZ had not ported).
    kernel::base::boot::dumpconf::<crate::kern::proc_glue::BsdProcGlue>();
    // HIBERNATE: not configured.
}

/// `nam2blk[]`: the disk drivers' names and block majors.
pub static NAM2BLK: [Nam2blk; 5] = [
    Nam2blk {
        name: b"wd",
        maj: 0,
    },
    Nam2blk {
        name: b"sd",
        maj: 4,
    },
    Nam2blk {
        name: b"cd",
        maj: 6,
    },
    Nam2blk {
        name: b"vnd",
        maj: 14,
    },
    Nam2blk {
        name: b"rd",
        maj: 17,
    },
];

/// `cpu_configure`: determine i/o configuration for a machine.
pub fn cpu_configure() {
    splhigh();

    // Not in the C nor in LZ: under the smokes (feature `qemu`) the kernel's clock dispatch
    // checks that the uptime never steps back; bsd's N4.8a copy of agtimer_startclock
    // switched it on, the kernel's agtimer names no bsd feature (N7.2b2b; scaffolding until
    // N9). Before the first clock.
    kernel::time::clockintr::set_uptime_check(cfg!(feature = "qemu"));

    softintr_init();
    bus_dma_init();
    #[cfg(feature = "qemu")]
    crate::kern::selftest::bus_dma_check(&crate::arch::arm64::include::fdt::MAINBUS_DMA_TAG);

    // The kernel's mainbus and simplebus hand every offered node to bsd's legacy edge first
    // (the FdtOffer bridge, N7.2b1b): registered before the root attaches.
    crate::arch::arm64::include::fdt::register_fdt_offer();
    let _ = config_rootfound(b"mainbus", ptr::null_mut());

    let _ = unported!("unmap_startup (M6)");

    // The kernel's cpu(4) masks the views and computes hwcap/hwcap2 (P85): exec_elf's.
    let (hwcap, hwcap2) = kernel::dev::arm64::cpu::cpu_identify_cleanup();
    crate::kern::exec_elf::HWCAP.store(hwcap, Ordering::Relaxed);
    crate::kern::exec_elf::HWCAP2.store(hwcap2, Ordering::Relaxed);

    // CRYPTO: not configured.

    COLD.store(false, Ordering::Relaxed);
    spl0();
}

// diskconf: setroot, dumpconf and the boot device come with disks (parsedisk).

/// `device_register`: nothing to note on arm64.
pub fn device_register(_dev: &Device, _aux: *mut c_void) {}
/* </CODE> */
